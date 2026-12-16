//! The validator-facing endpoints under `/eth/v1/validator/`: what a validator
//! client asks a beacon node for in order to do its duties.
//!
//! Every answer is computed from the fork-choice head's post-state, read off
//! the shared `Store` the chain actor writes: the head row is refreshed on each
//! import and tick, so no message to the actor is needed.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::{SyncStatusController, metrics::SyncStatus};
use ethlambda_engine::EngineClient;
use ethlambda_storage::Store;
use ethlambda_types::{
    beacon::{
        containers::{
            BeaconState,
            shared::{AttestationData, Checkpoint},
        },
        fork::ForkName,
        fork_choice::PayloadStatus,
        preset,
        primitives::{BlsPubkey, CommitteeIndex, Epoch, ExecutionAddress, Slot, ValidatorIndex},
        signing::{compute_epoch_at_slot, compute_start_slot_at_epoch},
    },
    primitives::H256,
};
use serde::{Deserialize, Serialize};

use ethlambda_network_api::{AttachedValidators, RpcToP2PRef};
use ethlambda_state_transition::beacon::{
    fork_choice::{
        checkpoint_state, compute_shuffling_dependent_slot, get_current_store_epoch, get_head_node,
    },
    gossip::attestation::compute_subnet_for_attestation,
    gossip::pq::compute_subnet_for_attestation as pq_compute_subnet_for_attestation,
    helpers::accessors::{CommitteeCacheExt as _, get_block_root_at_slot},
    helpers::altair::compute_sync_committee_period,
    helpers::pq::get_aggregation_committee,
};

use crate::beacon::{ApiError, states::ApiPubkey};

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route(
            "/eth/v1/validator/duties/proposer/{epoch}",
            get(get_proposer_duties),
        )
        .route(
            "/eth/v2/validator/duties/proposer/{epoch}",
            get(get_proposer_duties_v2),
        )
        .route(
            "/eth/v1/validator/duties/attester/{epoch}",
            post(post_attester_duties),
        )
        .route(
            "/eth/v1/validator/duties/sync/{epoch}",
            post(post_sync_duties),
        )
        .route("/eth/v1/validator/liveness/{epoch}", post(post_liveness))
        .route(
            "/eth/v1/validator/attestation_data",
            get(get_attestation_data),
        )
        .route(
            "/eth/v1/validator/beacon_committee_subscriptions",
            post(post_committee_subscriptions),
        )
        .route(
            "/eth/v1/validator/prepare_beacon_proposer",
            post(post_prepare_beacon_proposer),
        )
}

#[derive(Debug, Serialize)]
struct SyncDuty {
    pubkey: BlsPubkey,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_index: ValidatorIndex,
    /// Every position the validator holds in the committee, quoted. A
    /// validator can hold more than one, since the committee is drawn with
    /// replacement.
    validator_sync_committee_indices: Vec<String>,
}

/// `POST /eth/v1/validator/duties/sync/{epoch}`.
///
/// Answered from the head state: its `current_sync_committee` for an epoch in
/// the head's own sync committee period, its `next_sync_committee` for the
/// period after. The upper bound is the wall clock's, as the Beacon API
/// defines it: the period after the current one. When the head lags the clock
/// across a period boundary, the later period is read from a copy of the head
/// advanced (through fork choice's checkpoint-state cache, on a blocking
/// thread) to the first epoch of the period before it. An earlier period than
/// the head's is refused rather than answered from a historical state, since
/// a validator client only ever asks about the current and next period.
///
/// A requested validator that holds no seat is left out of `data`, so an epoch
/// at or after the PQ fork, which removed sync committees, answers an empty
/// `data`. The answer is `503` while the node is syncing: the head state's
/// committees are not yet the chain's.
async fn post_sync_duties(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    Extension(sync_status): Extension<SyncStatusController>,
    Json(indices): Json<Vec<String>>,
) -> Response {
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    let computed = tokio::task::spawn_blocking(move || sync_duties(&store, &epoch, &indices)).await;
    duties_response(computed)
}

fn sync_duties(
    store: &Store,
    epoch: &str,
    indices: &[String],
) -> Result<serde_json::Value, ApiError> {
    let epoch = parse_epoch(epoch)?;
    let indices = indices
        .iter()
        .map(|index| index.parse::<ValidatorIndex>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ApiError::BadRequest("invalid validator index"))?;
    let (head_root, head_state) = head(store)?;

    // The PQ fork removed sync committees, so from it on no validator holds a
    // seat. That is an empty answer, not an error: a validator client that
    // still asks is told it has no duty rather than that its node failed.
    if store.config().fork_at_epoch(epoch) >= ForkName::Pq {
        return Ok(serde_json::json!({
            "execution_optimistic": crate::shared::optimistic::block_is_optimistic(store, head_root),
            "data": [],
        }));
    }

    // Bounded by the wall clock, as the Beacon API defines it: up to the
    // period after the current one. The head lags the clock at a period
    // boundary whose block is late or missing, so the head's own period only
    // sets the bound when it is ahead of the clock.
    let head_period = compute_sync_committee_period(compute_epoch_at_slot(head_state.slot()));
    let clock_period =
        compute_sync_committee_period(compute_epoch_at_slot(crate::beacon::node::wall_slot(store)));
    let requested_period = compute_sync_committee_period(epoch);
    if requested_period < head_period || requested_period > head_period.max(clock_period) + 1 {
        return Err(ApiError::BadRequest(
            "epoch is outside the sync committee periods the node serves duties for",
        ));
    }

    // The head state answers its own period and the next. A later one (the
    // head is behind the clock) is read from a copy of the head advanced to
    // the first epoch of the period before it, whose `next_sync_committee` is
    // the requested one.
    let state = if requested_period <= head_period + 1 {
        head_state
    } else {
        let first_epoch = (requested_period - 1) * preset::epochs_per_sync_committee_period();
        state_for_epoch(store, head_root, first_epoch)?
    };
    let state_period = compute_sync_committee_period(compute_epoch_at_slot(state.slot()));
    let (current, next) = state
        .sync_committees()
        .map_err(|_| ApiError::BadRequest("sync committees start at altair"))?;
    let committee = if requested_period == state_period {
        current
    } else {
        next
    };

    // One pass over the committee rather than one per requested validator:
    // the committee stores pubkeys, so that is what a validator is matched by.
    let mut positions: HashMap<BlsPubkey, Vec<String>> = HashMap::new();
    for (position, pubkey) in committee.pubkeys.iter().enumerate() {
        positions
            .entry(*pubkey)
            .or_default()
            .push(position.to_string());
    }

    let mut duties = Vec::new();
    for validator_index in indices {
        let validator = state
            .validator(validator_index)
            .map_err(|_| ApiError::BadRequest("unknown validator index"))?;
        if let Some(held) = positions.get(&validator.pubkey) {
            duties.push(SyncDuty {
                pubkey: validator.pubkey,
                validator_index,
                validator_sync_committee_indices: held.clone(),
            });
        }
    }

    Ok(serde_json::json!({
        "execution_optimistic": crate::shared::optimistic::block_is_optimistic(store, head_root),
        "data": duties,
    }))
}

#[derive(Debug, Serialize)]
struct Liveness {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    index: ValidatorIndex,
    is_live: bool,
}

/// `POST /eth/v1/validator/liveness/{epoch}`: whether this node saw each
/// validator act in `epoch`, which is what a validator client's doppelganger
/// protection asks before it signs anything.
///
/// The Beacon API leaves the source to the node's own view. A validator is
/// live if either:
/// - the head state credits it for `epoch` (a non-zero participation byte),
///   which covers everything already included on chain; or
/// - the node observed it act in `epoch`: an accepted gossip aggregate or
///   subnet attestation, an imported block's proposer, or a submission
///   through this API. That covers what no block has included yet, most of
///   the current epoch. See [`ethlambda_storage::ObservedLiveness`].
///
/// Answered for the store clock's previous, current and next epoch; the next
/// one is always `false`, and is accepted because a doppelganger check made
/// at an epoch boundary can land on it. Anything else, and an index outside
/// the head state's registry, is a `400`; the node syncing is a `503`.
async fn post_liveness(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    Extension(sync_status): Extension<SyncStatusController>,
    Json(indices): Json<Vec<String>>,
) -> Response {
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    match liveness(&store, &epoch, &indices) {
        Ok(body) => crate::json_response(body),
        Err(err) => err.into_response(),
    }
}

fn liveness(store: &Store, epoch: &str, indices: &[String]) -> Result<serde_json::Value, ApiError> {
    let epoch = parse_epoch(epoch)?;
    let indices = indices
        .iter()
        .map(|index| index.parse::<ValidatorIndex>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ApiError::BadRequest("invalid validator index"))?;

    let current = get_current_store_epoch(store, &store.config());
    if epoch + 1 < current || epoch > current + 1 {
        return Err(ApiError::BadRequest(
            "epoch is not the previous, current or next epoch",
        ));
    }

    let (_head_root, state) = head(store)?;
    let state_epoch = compute_epoch_at_slot(state.slot());
    // The head state's flags for `epoch`, if it keeps them: its own epoch's
    // and the one before. `None` before altair, which keeps no flags.
    let participation = state
        .altair_validator_lists()
        .ok()
        .and_then(|(previous, current, _)| {
            if epoch == state_epoch {
                Some(current)
            } else if epoch + 1 == state_epoch {
                Some(previous)
            } else {
                None
            }
        });

    let observed = store.observed_liveness();
    let mut data = Vec::with_capacity(indices.len());
    for index in indices {
        state
            .validator(index)
            .map_err(|_| ApiError::BadRequest("unknown validator index"))?;
        let credited = participation
            .and_then(|flags| flags.get(index as usize))
            .is_some_and(|flags| *flags != 0);
        data.push(Liveness {
            index,
            is_live: credited || observed.is_live(epoch, index),
        });
    }
    Ok(serde_json::json!({ "data": data }))
}

/// One entry of `beacon_committee_subscriptions`. `validator_index` is
/// recorded as attached to this node, and at a PQ slot it also names the
/// aggregator whose seat in the aggregation committee decides when its
/// aggregate is proved.
#[derive(Debug, Deserialize)]
struct CommitteeSubscription {
    /// Recorded as attached to this node, for validator custody.
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_index: ValidatorIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    committee_index: CommitteeIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    committees_at_slot: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: Slot,
    is_aggregator: bool,
}

/// `POST /eth/v1/validator/beacon_committee_subscriptions`.
///
/// Each aggregator's entry has the node join its committee's attestation
/// subnet until the end of that slot, so the committee's votes reach the pool
/// the aggregate endpoint answers from (phase0 `validator.md`, "Attestation
/// subnet subscription"). Non-aggregators' entries need nothing: publishing
/// reaches a subnet through gossipsub fanout without joining it.
///
/// Every entry's validator, aggregator or not, is recorded as attached to
/// this node: a validator client subscribes for each of its validators' duties
/// every epoch, which is what fulu validator custody counts.
async fn post_committee_subscriptions(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    attached: Option<Extension<AttachedValidators>>,
    Json(subscriptions): Json<Vec<CommitteeSubscription>>,
) -> Response {
    record_attached(
        &store,
        attached,
        subscriptions.iter().map(|entry| entry.validator_index),
    );
    let config = store.config();
    let is_pq_slot = |slot: Slot| config.fork_at_epoch(compute_epoch_at_slot(slot)) >= ForkName::Pq;
    let subnets: Vec<(u64, Slot)> = subscriptions
        .iter()
        .filter(|entry| entry.is_aggregator && !is_pq_slot(entry.slot))
        .map(|entry| {
            let subnet_id = compute_subnet_for_attestation(
                entry.committees_at_slot,
                entry.slot,
                entry.committee_index,
                &config,
            );
            (subnet_id, entry.slot)
        })
        .collect();
    // A PQ slot's committees travel on PQ's 16 subnets, and its aggregators
    // prove what this node collects for them (see `pq_aggregation`).
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64);
    let now = now_ms.saturating_sub(config.genesis_time.saturating_mul(1000))
        / config.slot_duration_ms.max(1);
    let pq_subnets: Vec<(u64, Slot)> = subscriptions
        .iter()
        .filter(|entry| entry.is_aggregator && is_pq_slot(entry.slot))
        .filter(|entry| {
            store.pq_signature_pool().subscribe(
                now,
                entry.slot,
                entry.committee_index,
                entry.validator_index,
            )
        })
        .map(|entry| {
            let subnet_id = pq_compute_subnet_for_attestation(
                entry.committees_at_slot,
                entry.slot,
                entry.committee_index,
                &config,
            );
            (subnet_id, entry.slot)
        })
        .collect();
    if ethlambda_telemetry::pq_events::is_enabled()
        && let Ok((_, state)) = head(&store)
    {
        for entry in subscriptions
            .iter()
            .filter(|entry| entry.is_aggregator && is_pq_slot(entry.slot))
        {
            if let Ok(members) =
                ethlambda_state_transition::beacon::helpers::pq::get_aggregation_committee(
                    &state,
                    entry.slot,
                    entry.committee_index,
                )
                && let Some(pos) = members.iter().position(|&v| v == entry.validator_index)
            {
                let _ = crate::beacon::pq_aggregation::schedule_committee_duty(
                    &config,
                    &state,
                    &store,
                    entry.slot,
                    entry.committee_index,
                    pos as u64,
                    entry.validator_index,
                );
            }
        }
    }
    if !subnets.is_empty() && p2p.subscribe_attestation_subnets(subnets).is_err() {
        return ApiError::Internal("the network actor is not running").into_response();
    }
    if !pq_subnets.is_empty() && p2p.subscribe_pq_attestation_subnets(pq_subnets).is_err() {
        return ApiError::Internal("the network actor is not running").into_response();
    }
    axum::http::StatusCode::OK.into_response()
}

pub(crate) use ethlambda_blockchain::FeeRecipients;

/// One entry of `prepare_beacon_proposer`.
#[derive(Debug, Deserialize)]
struct ProposerPreparation {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_index: ValidatorIndex,
    fee_recipient: ExecutionAddress,
}

/// `POST /eth/v1/validator/prepare_beacon_proposer`: record where each
/// validator's block rewards should be paid, and that each validator is
/// attached to this node (for validator custody).
async fn post_prepare_beacon_proposer(
    State(store): State<Store>,
    Extension(fee_recipients): Extension<FeeRecipients>,
    attached: Option<Extension<AttachedValidators>>,
    Json(preparations): Json<Vec<ProposerPreparation>>,
) -> Response {
    record_attached(
        &store,
        attached,
        preparations
            .iter()
            .map(|preparation| preparation.validator_index),
    );
    for preparation in &preparations {
        fee_recipients.insert(preparation.validator_index, preparation.fee_recipient);
    }
    if ethlambda_telemetry::pq_events::is_enabled()
        && let Ok((_, state)) = head(&store)
        && let BeaconState::Pq(inner) = state.as_ref()
    {
        let config = store.config();
        let start_slot = compute_start_slot_at_epoch(compute_epoch_at_slot(state.slot()));
        // A proposal whose slot has passed is not scheduled: nothing would
        // ever close it.
        let now_slot = crate::beacon::node::wall_slot(&store);
        let prepared: std::collections::HashSet<ValidatorIndex> =
            preparations.iter().map(|p| p.validator_index).collect();
        for (offset, &proposer) in inner.proposer_lookahead.iter().enumerate() {
            let slot = start_slot + offset as u64;
            if slot > 0 && slot >= now_slot && prepared.contains(&proposer) {
                let proposal_ns = u128::from(config.genesis_time)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(
                        u128::from(slot)
                            .saturating_mul(u128::from(config.slot_duration_ms) * 1_000_000),
                    );
                let _ = ethlambda_telemetry::pq_events::duty::schedule(
                    ethlambda_telemetry::pq_events::duty::proposal_key(slot),
                    serde_json::json!({
                        "kind": "proposal",
                        "slot": slot,
                        "scheduled_publish_unix_ns": proposal_ns.to_string(),
                    }),
                    Some(proposer),
                );
            }
        }
    }
    axum::http::StatusCode::OK.into_response()
}

/// Record `indices` as attached to this node at the wall clock's epoch.
///
/// The set is optional so a router built without it (a test's, say) still
/// answers both endpoints: without the p2p layer that reads it, nothing would.
fn record_attached(
    store: &Store,
    attached: Option<Extension<AttachedValidators>>,
    indices: impl IntoIterator<Item = ValidatorIndex>,
) {
    // The wall clock's epoch, the one validator custody expires the set by:
    // the store's clock trails it while the chain actor's mailbox is backed
    // up, and a mention stamped with it would be dropped as already old.
    if let Some(Extension(attached)) = attached {
        let epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(store));
        attached.record(indices, epoch);
    }
}

fn parse_epoch(epoch: &str) -> Result<Epoch, ApiError> {
    epoch
        .parse()
        .map_err(|_| ApiError::BadRequest("invalid epoch"))
}

/// The fork-choice head's block root and post-state.
pub(crate) fn head(store: &Store) -> Result<(H256, Arc<BeaconState>), ApiError> {
    let (_slot, root) = store
        .beacon_head()
        .ok_or(ApiError::Internal("no head block"))?;
    let state = store
        .get_state(&root)
        .map_err(|_| ApiError::Internal("store read failed"))?
        .ok_or(ApiError::Internal("head state not found"))?;
    Ok((root, state))
}

/// Refuses with a `503` while `root`'s execution payload is still unvalidated.
///
/// For the endpoints whose answer a validator signs over a block root:
/// `optimistic-sync.md` forbids an optimistic validator to attest, and the
/// Beacon API makes it the node's job to refuse ("A 503 error must be returned
/// if the block identified by the response `beacon_block_root` is
/// optimistic"). The validator client cannot tell on its own, since execution
/// status never reaches it, and a `503` is also what sends it to its next
/// beacon node.
///
/// Not a lasting refusal: a `VALID` from the execution client clears the root,
/// and the actor asks through `forkchoiceUpdated` at least once a slot.
pub(crate) fn require_validated(store: &Store, root: H256) -> Result<(), ApiError> {
    if crate::shared::optimistic::block_is_optimistic(store, root) {
        return Err(ApiError::ServiceUnavailable(
            "the block's execution payload has not been validated yet",
        ));
    }
    Ok(())
}

/// Refuses with a `503` on a node run without an execution client.
///
/// [`require_validated`]'s companion, for the same endpoints. Nothing
/// validates a payload on such a node: blocks import as
/// `PayloadValidity::NotRequired` and never join the optimistic set, so
/// [`require_validated`] alone would pass a block that nobody checked.
pub(crate) fn require_execution_client(engine: &Option<EngineClient>) -> Result<(), ApiError> {
    if engine.is_none() {
        return Err(ApiError::ServiceUnavailable(
            "no execution client configured to validate payloads with",
        ));
    }
    Ok(())
}

/// The newest epoch a duties request may name: one past the later of the wall
/// clock's epoch and the head's.
///
/// The Beacon API bounds duties by the current epoch, not the head's: at the
/// first slot of an epoch the head is still in the previous one until that
/// slot's block arrives, and a validator client asks for the next epoch's
/// duties right then. The head's epoch only matters when it is ahead of a
/// lagging clock, where refusing it would be a regression.
pub(crate) fn epoch_upper_bound(store: &Store, head_epoch: Epoch) -> Epoch {
    let clock_epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(store));
    head_epoch.max(clock_epoch) + 1
}

/// The head's post-state advanced through empty slots to the first slot of
/// `epoch`, from fork choice's checkpoint-state cache (the one
/// `attestation_data` reads) so a repeated request, or one for the epoch whose
/// start `attestation_data` already advanced to, does no epoch processing.
///
/// Runs `process_slots` on a miss, which is seconds on a mainnet registry, so
/// callers run on a blocking thread.
fn state_for_epoch(
    store: &Store,
    head_root: H256,
    epoch: Epoch,
) -> Result<Arc<BeaconState>, ApiError> {
    let target = Checkpoint {
        epoch,
        root: head_root,
    };
    checkpoint_state(store, &target, &store.config())
        .map_err(|_| ApiError::Internal("advancing the head state failed"))
}

/// Turns a duties computation run on a blocking thread into a response.
fn duties_response(
    computed: Result<Result<serde_json::Value, ApiError>, tokio::task::JoinError>,
) -> Response {
    match computed {
        Ok(Ok(body)) => crate::json_response(body),
        Ok(Err(err)) => err.into_response(),
        Err(_) => ApiError::Internal("computing the duties failed").into_response(),
    }
}

/// The root of the latest block at or before `slot`, on the chain ending in
/// `head_root`, whose post-state is `head_state`.
///
/// The Beacon API defines each duty's `dependent_root` as
/// `get_block_root_at_slot(state, slot)`, which only answers for a slot before
/// the state's own. A slot at or past the head's is one no block has filled
/// since the head, so the head itself is the latest block at or before it.
///
/// A slot older than the state's retained root window is an error rather than
/// a guess: a wrong `dependent_root` would let a validator client keep duties
/// a reorg has invalidated. A duty's dependent slot is at most two epochs back,
/// far inside the window, so this should never fire.
fn block_root_at_or_before(
    head_state: &BeaconState,
    head_root: H256,
    slot: Slot,
) -> Result<H256, ApiError> {
    if slot >= head_state.slot() {
        return Ok(head_root);
    }
    get_block_root_at_slot(head_state, slot)
        .map_err(|_| ApiError::Internal("dependent slot is outside the state's root window"))
}

#[derive(Debug, Serialize)]
struct ProposerDuty {
    pubkey: ApiPubkey,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_index: ValidatorIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: Slot,
}

/// `GET /eth/v1/validator/duties/proposer/{epoch}`.
///
/// `dependent_root` is v1's definition, the block root at
/// `compute_start_slot_at_epoch(epoch) - 1` (the genesis block's at epoch 0).
/// It is what `ethlambda validator` compares across fetches to notice a reorg.
async fn get_proposer_duties(Path(epoch): Path<String>, State(store): State<Store>) -> Response {
    let computed =
        tokio::task::spawn_blocking(move || proposer_duties(&store, &epoch, DependentRoot::V1))
            .await;
    duties_response(computed)
}

/// `GET /eth/v2/validator/duties/proposer/{epoch}`: the same duties as v1,
/// with v2's `dependent_root`.
///
/// Fulu fixes an epoch's proposers one epoch ahead (EIP-7917's lookahead), so
/// they depend on the chain as of the end of epoch `epoch - 2`, not
/// `epoch - 1` as v1 has it. A validator client that compares v1's root
/// across fetches sees a spurious reorg every epoch; Lighthouse asks for v2
/// by default and does not fall back to v1. `503` while syncing, as the
/// Beacon API lists.
async fn get_proposer_duties_v2(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    Extension(sync_status): Extension<SyncStatusController>,
) -> Response {
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    let computed =
        tokio::task::spawn_blocking(move || proposer_duties(&store, &epoch, DependentRoot::V2))
            .await;
    duties_response(computed)
}

/// Which definition of a proposer duty's `dependent_root` to answer with.
#[derive(Debug, Clone, Copy)]
enum DependentRoot {
    /// `get_block_root_at_slot(state, compute_start_slot_at_epoch(epoch) - 1)`.
    V1,
    /// `get_block_root_at_slot(state, compute_start_slot_at_epoch(epoch - 1) - 1)`.
    V2,
}

impl DependentRoot {
    /// The slot whose block root this definition names for `epoch`. Either
    /// definition names the genesis block where its subtraction would
    /// underflow, which is slot 0.
    fn slot(self, epoch: Epoch) -> Slot {
        match self {
            Self::V1 => compute_start_slot_at_epoch(epoch).saturating_sub(1),
            // The state transition's own definition, so the two cannot drift.
            Self::V2 => compute_shuffling_dependent_slot(epoch),
        }
    }
}

/// Proposer duties for `epoch`, with `dependent_root` the block at the slot
/// `dependent` names for it, which is all that differs between versions.
///
/// Read from the `proposer_lookahead` fulu introduced and gloas keeps, which
/// the state keeps for its own epoch and the next `MIN_SEED_LOOKAHEAD` epochs,
/// so any epoch in that window is answered without advancing a state. A later
/// epoch, up to one past the wall clock's, is read from a copy of the head
/// advanced to the first epoch whose lookahead covers it; an epoch before the
/// head's or past that bound is a 400. Runs on a blocking thread, since the
/// advance can be seconds.
fn proposer_duties(
    store: &Store,
    epoch: &str,
    dependent: DependentRoot,
) -> Result<serde_json::Value, ApiError> {
    let epoch = parse_epoch(epoch)?;
    let (head_root, head_state) = head(store)?;
    let head_epoch = compute_epoch_at_slot(head_state.slot());
    if epoch < head_epoch || epoch > epoch_upper_bound(store, head_epoch) {
        return Err(ApiError::BadRequest(
            "epoch is outside the range the node serves duties for",
        ));
    }

    // The lookahead holds the state's own epoch and the next `MIN_SEED_LOOKAHEAD`.
    // A later epoch the wall clock already allows (the head is behind it) is
    // read from the head advanced to the first epoch whose lookahead covers it.
    let state = if epoch > head_epoch + preset::MIN_SEED_LOOKAHEAD {
        state_for_epoch(store, head_root, epoch - preset::MIN_SEED_LOOKAHEAD)?
    } else {
        head_state.clone()
    };
    let state_epoch = compute_epoch_at_slot(state.slot());

    // Gloas keeps fulu's lookahead as it is, and `upgrade_to_gloas` carries it
    // over, so a fulu head already holds the first gloas epoch's proposers.
    // Heze and the PQ feature forks built on gloas keep the lookahead too.
    let proposer_lookahead = match state.as_ref() {
        BeaconState::Fulu(fulu) => &fulu.proposer_lookahead,
        BeaconState::Gloas(gloas) => &gloas.proposer_lookahead,
        BeaconState::Heze(heze) => &heze.proposer_lookahead,
        BeaconState::Eip8483(state) => &state.proposer_lookahead,
        BeaconState::Pq(state) => &state.proposer_lookahead,
        _ => {
            return Err(ApiError::BadRequest(
                "proposer duties are served from the proposer lookahead of fulu on",
            ));
        }
    };
    let offset = epoch
        .checked_sub(state_epoch)
        .filter(|offset| *offset <= preset::MIN_SEED_LOOKAHEAD)
        .ok_or(ApiError::Internal("epoch is outside the state's lookahead"))?;

    let first_slot = compute_start_slot_at_epoch(epoch);
    let window_start = (offset * preset::slots_per_epoch()) as usize;
    let proposers = &proposer_lookahead[window_start..][..preset::slots_per_epoch() as usize];
    let duties = proposers
        .iter()
        .zip(first_slot..)
        .map(|(&validator_index, slot)| {
            let validator = state
                .validator(validator_index)
                .map_err(|_| ApiError::Internal("lookahead names an unknown validator"))?;
            Ok(ProposerDuty {
                pubkey: ApiPubkey::of(&state, validator.pubkey),
                validator_index,
                slot,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;

    let dependent_root = block_root_at_or_before(&head_state, head_root, dependent.slot(epoch))?;
    Ok(serde_json::json!({
        "dependent_root": dependent_root,
        "execution_optimistic": store.is_beacon_optimistic(head_root),
        "data": duties,
    }))
}

#[derive(Debug, Serialize)]
struct AttesterDuty {
    pubkey: ApiPubkey,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_index: ValidatorIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    committee_index: CommitteeIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    committee_length: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    committees_at_slot: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_committee_index: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: Slot,
    /// At a PQ slot, whether the validator sits on its committee's
    /// aggregation committee, which is what makes a PQ aggregator (PQ
    /// `validator.md`, "Aggregation selection"); absent before PQ, where
    /// aggregators select themselves. Lighthouse's PQ branch's field.
    #[serde(skip_serializing_if = "Option::is_none")]
    is_aggregator: Option<bool>,
    /// A PQ aggregator's index in its aggregation committee, which staggers
    /// it: the `position` of `get_aggregation_cutoff_ms` and
    /// `get_aggregate_due_ms` (PQ `validator.md`, "Construct aggregate").
    /// Absent for a validator that is not one.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "quoted_position"
    )]
    aggregator_position: Option<u64>,
}

/// An aggregator's position as the Beacon API writes an integer: a decimal
/// string. Only called for `Some`, since `None` is skipped.
fn quoted_position<S: serde::Serializer>(
    position: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&position.unwrap_or_default())
}

/// `POST /eth/v1/validator/duties/attester/{epoch}`, with the validator
/// indices to report on as a JSON array of decimal strings.
///
/// The head state answers for its previous, current and next epoch as it is:
/// an epoch's committees depend only on its seed, whose RANDAO mix is fixed a
/// full epoch earlier, and on which validators are active in it, which the
/// registry records `MAX_SEED_LOOKAHEAD` epochs ahead. A later epoch is
/// computed from a copy of the head advanced with `process_slots` to the start
/// of the epoch before it (cached as fork choice's checkpoint state, run on a
/// blocking thread). The upper bound is the wall clock's, as the Beacon API
/// defines it: one past the current epoch (or the head's, if that is later),
/// since the head lags the clock until the boundary slot's block arrives and a
/// validator client asks for the next epoch's duties then. An epoch more than
/// one before the head's, or past that bound, is a 400.
///
/// `dependent_root` is the block root at
/// `compute_start_slot_at_epoch(epoch - 1) - 1` (the genesis block's on
/// underflow), per the endpoint's definition: the last block that could still
/// change this epoch's shuffling.
///
/// Every committee of the epoch is derived to find the requested validators,
/// which on a small registry is nothing but on mainnet is a full shuffle per
/// request. Caching the epoch's shuffle is a later optimization.
async fn post_attester_duties(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    Json(indices): Json<Vec<String>>,
) -> Response {
    let computed =
        tokio::task::spawn_blocking(move || attester_duties(&store, &epoch, &indices)).await;
    duties_response(computed)
}

fn attester_duties(
    store: &Store,
    epoch: &str,
    indices: &[String],
) -> Result<serde_json::Value, ApiError> {
    let epoch = parse_epoch(epoch)?;
    let wanted = indices
        .iter()
        .map(|index| index.parse::<ValidatorIndex>())
        .collect::<Result<std::collections::HashSet<_>, _>>()
        .map_err(|_| ApiError::BadRequest("invalid validator index"))?;
    let (head_root, head_state) = head(store)?;

    let head_epoch = compute_epoch_at_slot(head_state.slot());
    if epoch + 1 < head_epoch || epoch > epoch_upper_bound(store, head_epoch) {
        return Err(ApiError::BadRequest(
            "epoch is outside the range the node serves duties for",
        ));
    }

    // The head answers as it is up to its next epoch (see the endpoint's doc);
    // beyond that it is advanced to the start of the epoch before `epoch`.
    let state = if epoch > head_epoch + 1 {
        state_for_epoch(store, head_root, epoch - 1)?
    } else {
        head_state.clone()
    };

    let committees = store.committee_cache().committees(&state, epoch);
    let committees_at_slot = committees.committees_per_slot();
    let first_slot = compute_start_slot_at_epoch(epoch);
    let is_pq = store.config().fork_at_epoch(epoch) == ForkName::Pq;
    let mut duties = Vec::new();
    for slot in first_slot..first_slot + preset::slots_per_epoch() {
        for committee_index in 0..committees_at_slot {
            let committee = committees
                .committee(slot, committee_index)
                .map_err(|_| ApiError::Internal("committee computation failed"))?;
            for (position, &validator_index) in committee.iter().enumerate() {
                if !wanted.contains(&validator_index) {
                    continue;
                }
                let validator = state
                    .validator(validator_index)
                    .map_err(|_| ApiError::Internal("committee names an unknown validator"))?;
                // A state not yet at PQ (the fork's first epoch, asked
                // early) names no aggregation committee: not an aggregator.
                let aggregator_position = if is_pq {
                    get_aggregation_committee(&state, slot, committee_index)
                        .ok()
                        .and_then(|members| members.iter().position(|&m| m == validator_index))
                        .map(|seat| seat as u64)
                } else {
                    None
                };
                duties.push(AttesterDuty {
                    pubkey: ApiPubkey::of(&state, validator.pubkey),
                    validator_index,
                    committee_index,
                    committee_length: committee.len() as u64,
                    committees_at_slot,
                    validator_committee_index: position as u64,
                    slot,
                    is_aggregator: is_pq.then_some(aggregator_position.is_some()),
                    aggregator_position,
                });
            }
        }
    }

    let dependent_slot = compute_start_slot_at_epoch(epoch.saturating_sub(1)).saturating_sub(1);
    let dependent_root = block_root_at_or_before(&head_state, head_root, dependent_slot)?;
    Ok(serde_json::json!({
        "dependent_root": dependent_root,
        "execution_optimistic": store.is_beacon_optimistic(head_root),
        "data": duties,
    }))
}

#[derive(Debug, Deserialize)]
struct AttestationDataQuery {
    slot: Slot,
    /// Ignored, and optional since gloas's beacon-APIs dropped it: from electra
    /// on the committee travels outside `AttestationData`, whose `index` no
    /// longer names it, so every committee of a slot attests to the same data.
    /// Parsed rather than dropped so a malformed value is still a `400`.
    #[allow(dead_code)]
    committee_index: Option<CommitteeIndex>,
}

/// `GET /eth/v1/validator/attestation_data?slot&committee_index`.
///
/// Built as phase0's `validator.md` ("Attestation data") describes, with the
/// fork-choice head as `head_block` and `head_state` its post-state advanced
/// through empty slots to `slot`:
///
/// - `beacon_block_root` is the head block's root.
/// - `source` is that advanced state's `current_justified_checkpoint`. It can
///   only change at an epoch boundary, so the state is advanced no further
///   than the start of `slot`'s epoch, through fork choice's cached
///   `checkpoint_state`, and only when the head sits in an earlier epoch.
/// - `target` is `slot`'s epoch and its boundary block: the head itself when
///   no block has filled the boundary slot since, else the root the state
///   recorded there.
/// - `index` is zero, as electra requires. At a gloas slot it is the
///   payload-present flag instead; see [`payload_present_index`].
///
/// A slot before the head's, or more than one slot past the wall clock, is
/// refused: neither is a slot a validator is asked to attest to. So is an
/// optimistic head, with a `503` (see [`require_validated`]); because of the
/// first refusal, the head is always the `beacon_block_root` answered.
///
/// So is every request, with a `503`, on a node run without an execution
/// client (see [`require_execution_client`]). Block production refuses the
/// same way, for its own reason.
async fn get_attestation_data(
    Query(query): Query<AttestationDataQuery>,
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
) -> Response {
    if let Err(err) = require_execution_client(&engine) {
        return err.into_response();
    }
    match attestation_data(&store, query.slot) {
        Ok(data) => crate::json_response(serde_json::json!({ "data": data })),
        Err(err) => err.into_response(),
    }
}

fn attestation_data(store: &Store, slot: Slot) -> Result<AttestationData, ApiError> {
    let (head_root, state) = head(store)?;
    if slot < state.slot() {
        return Err(ApiError::BadRequest("slot is before the head block"));
    }
    if slot > crate::beacon::node::wall_slot(store) + 1 {
        return Err(ApiError::BadRequest("slot is in the future"));
    }
    require_validated(store, head_root)?;

    let epoch = compute_epoch_at_slot(slot);
    let epoch_start = compute_start_slot_at_epoch(epoch);
    let source = if compute_epoch_at_slot(state.slot()) == epoch {
        state.current_justified_checkpoint()
    } else {
        let boundary = Checkpoint {
            epoch,
            root: head_root,
        };
        checkpoint_state(store, &boundary, &store.config())
            .map_err(|_| ApiError::Internal("advancing the head state failed"))?
            .current_justified_checkpoint()
    };
    let target = Checkpoint {
        epoch,
        root: block_root_at_or_before(&state, head_root, epoch_start)?,
    };

    // From gloas on (heze and the PQ feature forks keep the rule) the index
    // says whether the head's payload is present.
    let index = if store.config().fork_at_epoch(epoch).has_payload_envelopes() {
        payload_present_index(store, &state, slot)?
    } else {
        0
    };

    Ok(AttestationData {
        slot,
        index,
        beacon_block_root: head_root,
        source,
        target,
    })
}

/// `data.index` of a gloas attestation for `slot` voting for the head block
/// whose post-state is `head_state` (`specs/gloas/validator.md`, "Attestation
/// data"): `0` when the head block is from `slot` itself, since its payload
/// cannot have been revealed yet, else `1` iff this node's fork choice holds
/// the head block's payload as FULL.
///
/// The head's payload status is the one fork choice recorded with its head
/// ([`Store::head_payload_status`]); it is `None` until this process has
/// computed a head, or while the recorded node is not the current head, and
/// then the walk is run once to find out. A pre-gloas head counts as FULL, the
/// boundary rule this node's fork choice applies too
/// (`docs/spec_deviations.md`), so the first gloas slots vote for the last
/// fulu block's payload.
fn payload_present_index(
    store: &Store,
    head_state: &BeaconState,
    slot: Slot,
) -> Result<u64, ApiError> {
    if head_state.slot() == slot {
        return Ok(0);
    }
    // A head before gloas carried its payload in the block; a head of gloas or
    // of any fork after it has a payload status.
    if !head_state.fork_name().has_payload_envelopes() {
        return Ok(1);
    }
    let status = match store.head_payload_status() {
        Some(status) => status,
        None => {
            get_head_node(store, &store.config())
                .map_err(|_| ApiError::Internal("fork choice head lookup failed"))?
                .payload_status
        }
    };
    Ok(u64::from(status == PayloadStatus::Full))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{beacon_store_at, idle_engine, slot_root};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ethlambda_state_transition::beacon::helpers::{
        fulu::{get_beacon_proposer_indices, initialize_proposer_lookahead},
        test_state::with_signing_validators_at,
    };
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::fork::ForkName;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    const COUNT: usize = 64;

    /// Each definition's slot where its subtraction saturates and past it. V2
    /// is beacon-APIs' `compute_start_slot_at_epoch(epoch - 1) - 1`, which the
    /// state transition's helper computes; an off-by-one there would still
    /// pass this node's own preference check and fail every other client's.
    #[test]
    fn each_dependent_root_names_the_slot_beacon_apis_defines() {
        let slots = preset::slots_per_epoch();
        assert_eq!(DependentRoot::V1.slot(0), 0);
        assert_eq!(DependentRoot::V1.slot(1), slots - 1);
        assert_eq!(DependentRoot::V1.slot(100), 100 * slots - 1);
        assert_eq!(DependentRoot::V2.slot(0), 0);
        assert_eq!(DependentRoot::V2.slot(1), 0);
        assert_eq!(DependentRoot::V2.slot(2), slots - 1);
        assert_eq!(DependentRoot::V2.slot(100), 99 * slots - 1);
    }

    /// A fulu state one epoch past genesis with its lookahead filled in, as
    /// every real fulu state has it, and distinct block roots per slot so a
    /// `dependent_root` taken from the wrong slot shows up.
    fn fulu_state() -> BeaconState {
        let mut state = with_signing_validators_at(ForkName::Fulu, COUNT);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.proposer_lookahead = lookahead.try_into().unwrap();
        for slot in 0..fulu.block_roots.len() {
            fulu.block_roots[slot] = slot_root(slot as u64);
        }
        state
    }

    async fn get(state: BeaconState, uri: &str) -> (StatusCode, serde_json::Value) {
        let (store, _root) = beacon_store_at(state);
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let app = routes()
            .with_state(store)
            .layer(Extension(SyncStatusController::default()));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn proposers_match_the_spec_computation_for_both_lookahead_epochs() {
        let state = fulu_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        for epoch in [state_epoch, state_epoch + 1] {
            let expected = get_beacon_proposer_indices(&state, epoch).unwrap();
            let (status, json) = get(
                state.clone(),
                &format!("/eth/v1/validator/duties/proposer/{epoch}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK);

            let duties = json["data"].as_array().unwrap();
            assert_eq!(duties.len(), preset::slots_per_epoch() as usize);
            for (offset, duty) in duties.iter().enumerate() {
                let index = expected[offset];
                let slot = compute_start_slot_at_epoch(epoch) + offset as u64;
                assert_eq!(duty["validator_index"], index.to_string());
                assert_eq!(duty["slot"], slot.to_string());
                let pubkey = state.validator(index).unwrap().pubkey;
                assert_eq!(duty["pubkey"], format!("0x{}", hex::encode(pubkey.0)));
            }
        }
    }

    #[tokio::test]
    async fn the_dependent_root_is_the_block_before_the_epoch() {
        let state = fulu_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let (_, json) = get(
            state.clone(),
            &format!("/eth/v1/validator/duties/proposer/{state_epoch}"),
        )
        .await;
        // The state sits at the first slot of its epoch, so the slot before it
        // is still in its root window.
        let before = compute_start_slot_at_epoch(state_epoch) - 1;
        let expected = get_block_root_at_slot(&state, before).unwrap();
        assert_eq!(json["dependent_root"], format!("{expected}"));
    }

    /// A PQ head whose validator `i` holds the XMSS key `[i + 1; 32]`, in the
    /// 48-byte request form the state keeps it in.
    fn pq_state() -> BeaconState {
        use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
        let mut state = with_validators_at(ForkName::Pq, COUNT);
        for index in 0..COUNT as u64 {
            state.validator_mut(index).unwrap().pubkey = pq_key(index).to_request_key();
        }
        state.apply_pending_mutations();
        state
    }

    fn pq_key(index: u64) -> ethlambda_types::beacon::primitives::XmssPubkey {
        ethlambda_types::beacon::primitives::XmssPubkey([index as u8 + 1; 32])
    }

    /// At PQ a duty names its validator by the 32-byte XMSS key, as
    /// Lighthouse's PQ validator client reads it, not by the request form.
    #[tokio::test]
    async fn pq_duties_name_each_validator_by_its_32_byte_key() {
        let state = pq_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let expected = |duty: &serde_json::Value| {
            let index: u64 = duty["validator_index"].as_str().unwrap().parse().unwrap();
            format!("0x{}", hex::encode(pq_key(index).0))
        };

        let (status, json) = get(
            state.clone(),
            &format!("/eth/v1/validator/duties/proposer/{epoch}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let duties = json["data"].as_array().unwrap();
        assert_eq!(duties.len(), preset::slots_per_epoch() as usize);
        for duty in duties {
            assert_eq!(duty["pubkey"], expected(duty));
        }

        let (status, json) = post(
            state,
            &format!("/eth/v1/validator/duties/attester/{epoch}"),
            serde_json::json!(["3", "17"]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let duties = json["data"].as_array().unwrap();
        assert_eq!(duties.len(), 2);
        for duty in duties {
            assert_eq!(duty["pubkey"], expected(duty));
        }
    }

    async fn get_v2(
        state: BeaconState,
        epoch: u64,
        sync_status: SyncStatusController,
    ) -> (StatusCode, serde_json::Value) {
        let (store, _root) = beacon_store_at(state);
        let request = Request::get(format!("/eth/v2/validator/duties/proposer/{epoch}"))
            .body(Body::empty())
            .unwrap();
        let app = routes().with_state(store).layer(Extension(sync_status));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// v2 changes only the dependent root: the duties are the same ones.
    #[tokio::test]
    async fn v2_proposer_duties_are_v1_s() {
        let state = fulu_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        for epoch in [state_epoch, state_epoch + 1] {
            let (_, v1) = get(
                state.clone(),
                &format!("/eth/v1/validator/duties/proposer/{epoch}"),
            )
            .await;
            let (status, v2) = get_v2(state.clone(), epoch, Default::default()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(v2["data"], v1["data"], "epoch {epoch}");
        }
    }

    /// v2's root is the block before the *previous* epoch: for the head's next
    /// epoch that is the block before the head's own epoch, v1's root for the
    /// head's epoch.
    #[tokio::test]
    async fn the_v2_dependent_root_is_the_block_before_the_previous_epoch() {
        let state = fulu_state();
        let next = compute_epoch_at_slot(state.slot()) + 1;
        let (_, json) = get_v2(state.clone(), next, Default::default()).await;
        let before = compute_start_slot_at_epoch(next - 1) - 1;
        let expected = get_block_root_at_slot(&state, before).unwrap();
        assert_eq!(json["dependent_root"], format!("{expected}"));
    }

    /// `compute_start_slot_at_epoch(epoch - 1) - 1` underflows for epochs 0
    /// and 1, where the spec names the genesis block instead.
    #[tokio::test]
    async fn the_v2_dependent_root_is_genesis_where_it_would_underflow() {
        let state = fulu_state();
        assert_eq!(
            compute_epoch_at_slot(state.slot()),
            1,
            "the fixture's epoch"
        );
        let (_, json) = get_v2(state.clone(), 1, Default::default()).await;
        let genesis = get_block_root_at_slot(&state, 0).unwrap();
        assert_eq!(json["dependent_root"], format!("{genesis}"));
    }

    #[tokio::test]
    async fn v2_proposer_duties_answer_503_while_syncing() {
        let state = fulu_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let syncing = SyncStatusController::new(SyncStatus::Syncing);
        let (status, _) = get_v2(state, epoch, syncing).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn the_next_epochs_dependent_block_is_the_head_itself() {
        // The last slot of the head's epoch has not happened yet, so the latest
        // block at or before it is the head.
        let state = fulu_state();
        let next = compute_epoch_at_slot(state.slot()) + 1;
        let (store, head_root) = beacon_store_at(state);
        let request = Request::get(format!("/eth/v1/validator/duties/proposer/{next}"))
            .body(Body::empty())
            .unwrap();
        let response = routes().with_state(store).oneshot(request).await.unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["dependent_root"], format!("{head_root}"));
    }

    async fn post(
        state: BeaconState,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let (store, _root) = beacon_store_at(state);
        post_to(store, uri, body).await
    }

    async fn post_to(
        store: Store,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = routes().with_state(store).oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn attester_duties_match_get_beacon_committee() {
        use ethlambda_state_transition::beacon::helpers::accessors::get_beacon_committee;

        let state = fulu_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let (status, json) = post(
            state.clone(),
            &format!("/eth/v1/validator/duties/attester/{epoch}"),
            serde_json::json!(["3", "17"]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let duties = json["data"].as_array().unwrap();
        // Every active validator attests exactly once per epoch.
        assert_eq!(duties.len(), 2);
        for duty in duties {
            let slot: u64 = duty["slot"].as_str().unwrap().parse().unwrap();
            let index: u64 = duty["committee_index"].as_str().unwrap().parse().unwrap();
            let position: usize = duty["validator_committee_index"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let committee = get_beacon_committee(&state, slot, index).unwrap();
            assert_eq!(
                committee[position].to_string(),
                duty["validator_index"].as_str().unwrap()
            );
            assert_eq!(duty["committee_length"], committee.len().to_string());
            assert_eq!(compute_epoch_at_slot(slot), epoch);
        }
    }

    #[tokio::test]
    async fn an_unknown_validator_has_no_duty() {
        let state = fulu_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let (status, json) = post(
            state,
            &format!("/eth/v1/validator/duties/attester/{epoch}"),
            serde_json::json!(["100000"]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(json["data"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_attester_dependent_root_is_the_block_before_the_previous_epoch() {
        // For the next epoch, the dependent slot is the one before the head's
        // own epoch, which is inside the state's root window.
        let state = fulu_state();
        let next = compute_epoch_at_slot(state.slot()) + 1;
        let (_, json) = post(
            state.clone(),
            &format!("/eth/v1/validator/duties/attester/{next}"),
            serde_json::json!(["0"]),
        )
        .await;
        let before = compute_start_slot_at_epoch(next - 1) - 1;
        let expected = get_block_root_at_slot(&state, before).unwrap();
        assert_eq!(json["dependent_root"], format!("{expected}"));
    }

    /// The state's own epoch, with the wall clock at the first slot of the
    /// epoch after it: the head is a slot behind the clock at an epoch
    /// boundary, which is when validator clients ask for the next epoch.
    fn boundary_store() -> (Store, BeaconState, Epoch) {
        let state = fulu_state();
        let head_epoch = compute_epoch_at_slot(state.slot());
        let clock_slot = compute_start_slot_at_epoch(head_epoch + 1);
        let (store, _root) = crate::test_utils::beacon_store_at_clock(state.clone(), clock_slot);
        (store, state, head_epoch)
    }

    #[tokio::test]
    async fn attester_duties_past_the_clocks_next_epoch_are_a_400() {
        // The old head-relative bound is gone: with the clock in the head's
        // epoch, two epochs ahead is exactly one past the clock and so is
        // refused, while the clock itself decides how far a request may reach.
        let state = fulu_state();
        let head_epoch = compute_epoch_at_slot(state.slot());
        let clock_slot = compute_start_slot_at_epoch(head_epoch);
        let (store, _root) = crate::test_utils::beacon_store_at_clock(state, clock_slot);
        let (status, _) = post_to(
            store,
            &format!("/eth/v1/validator/duties/attester/{}", head_epoch + 2),
            serde_json::json!(["0"]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn attester_duties_two_epochs_past_the_clock_are_a_400() {
        let (store, _state, head_epoch) = boundary_store();
        let clock_epoch = head_epoch + 1;
        let (status, _) = post_to(
            store,
            &format!("/eth/v1/validator/duties/attester/{}", clock_epoch + 2),
            serde_json::json!(["0"]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_next_epoch_past_a_lagging_head_is_served_from_an_advanced_state() {
        use ethlambda_state_transition::beacon::{
            helpers::accessors::get_beacon_committee, stf::process_slots,
        };

        let (store, state, head_epoch) = boundary_store();
        let epoch = head_epoch + 2;
        let (status, json) = post_to(
            store,
            &format!("/eth/v1/validator/duties/attester/{epoch}"),
            serde_json::json!(["3", "17"]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");

        // What the spec derives from the head advanced to the first epoch
        // that can derive `epoch`.
        let mut advanced = state.clone();
        let start = compute_start_slot_at_epoch(epoch - 1);
        process_slots(&mut advanced, start, &Config::mainnet()).unwrap();

        let duties = json["data"].as_array().unwrap();
        assert_eq!(duties.len(), 2);
        for duty in duties {
            let slot: u64 = duty["slot"].as_str().unwrap().parse().unwrap();
            let index: u64 = duty["committee_index"].as_str().unwrap().parse().unwrap();
            let position: usize = duty["validator_committee_index"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(compute_epoch_at_slot(slot), epoch);
            let committee = get_beacon_committee(&advanced, slot, index).unwrap();
            assert_eq!(
                committee[position].to_string(),
                duty["validator_index"].as_str().unwrap()
            );
            assert_eq!(duty["committee_length"], committee.len().to_string());
        }
    }

    #[tokio::test]
    async fn the_dependent_root_two_epochs_ahead_is_the_head_when_no_block_followed_it() {
        let (store, state, head_epoch) = boundary_store();
        let head_root = store.beacon_head().unwrap().1;
        let epoch = head_epoch + 2;
        assert!(compute_start_slot_at_epoch(epoch - 1) > state.slot());
        let (_, json) = post_to(
            store,
            &format!("/eth/v1/validator/duties/attester/{epoch}"),
            serde_json::json!(["0"]),
        )
        .await;
        assert_eq!(json["dependent_root"], format!("{head_root}"));
    }

    #[tokio::test]
    async fn proposer_duties_for_the_epoch_after_a_lagging_heads_next_are_served() {
        use ethlambda_state_transition::beacon::stf::process_slots;

        let (store, state, head_epoch) = boundary_store();
        let epoch = head_epoch + 2;
        let uri = format!("/eth/v1/validator/duties/proposer/{epoch}");
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let response = routes().with_state(store).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        let mut advanced = state.clone();
        process_slots(
            &mut advanced,
            compute_start_slot_at_epoch(head_epoch + 1),
            &Config::mainnet(),
        )
        .unwrap();
        let expected = get_beacon_proposer_indices(&advanced, epoch).unwrap();
        let data = json["data"].as_array().unwrap();
        assert_eq!(data.len() as u64, preset::slots_per_epoch());
        for (duty, (slot, proposer)) in data
            .iter()
            .zip((compute_start_slot_at_epoch(epoch)..).zip(expected))
        {
            assert_eq!(duty["slot"], slot.to_string());
            assert_eq!(duty["validator_index"], proposer.to_string());
        }
    }

    /// `fulu_state` moved `slots_past_boundary` slots into its epoch, with a
    /// current justified checkpoint distinct from the default so a source read
    /// from anywhere else shows up.
    fn fulu_state_at(slots_past_boundary: u64) -> BeaconState {
        let mut state = fulu_state();
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot += slots_past_boundary;
        fulu.current_justified_checkpoint = Checkpoint {
            epoch: 1,
            root: H256::repeat_byte(0xaa),
        };
        state
    }

    /// `attestation_data` for `slot`, from a node whose execution client is
    /// `engine`.
    async fn fetch_attestation_data(
        store: Store,
        slot: Slot,
        engine: Option<EngineClient>,
    ) -> (StatusCode, serde_json::Value) {
        let uri = format!("/eth/v1/validator/attestation_data?slot={slot}&committee_index=0");
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let app = routes().with_state(store).layer(Extension(engine));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn attestation_data_for(
        state: BeaconState,
        slot: Slot,
    ) -> (StatusCode, serde_json::Value, H256) {
        let (store, head_root) = beacon_store_at(state);
        let (status, json) = fetch_attestation_data(store, slot, idle_engine()).await;
        (status, json, head_root)
    }

    #[tokio::test]
    async fn at_the_boundary_the_head_is_the_target() {
        let state = fulu_state_at(0);
        let slot = state.slot();
        let (status, json, head_root) = attestation_data_for(state, slot).await;
        assert_eq!(status, StatusCode::OK);
        let data = &json["data"];
        assert_eq!(data["slot"], slot.to_string());
        assert_eq!(data["index"], "0");
        assert_eq!(data["beacon_block_root"], format!("{head_root}"));
        assert_eq!(
            data["target"]["epoch"],
            compute_epoch_at_slot(slot).to_string()
        );
        assert_eq!(data["target"]["root"], format!("{head_root}"));
        assert_eq!(data["source"]["epoch"], "1");
        assert_eq!(
            data["source"]["root"],
            format!("{}", H256::repeat_byte(0xaa))
        );
    }

    #[tokio::test]
    async fn past_the_boundary_the_target_is_the_recorded_boundary_block() {
        let state = fulu_state_at(3);
        let slot = state.slot() + 1;
        let boundary = compute_start_slot_at_epoch(compute_epoch_at_slot(slot));
        let expected = get_block_root_at_slot(&state, boundary).unwrap();
        let (status, json, head_root) = attestation_data_for(state, slot).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["target"]["root"], format!("{expected}"));
        assert_eq!(json["data"]["beacon_block_root"], format!("{head_root}"));
    }

    #[tokio::test]
    async fn a_head_in_the_previous_epoch_is_advanced_for_the_source() {
        // The head sits late in its epoch and the attestation is for the next
        // epoch's first slot, whose boundary no block has filled: the target is
        // the head, and the source comes from the head state advanced across
        // the boundary (unchanged here, since epoch processing leaves the
        // current justified checkpoint alone without votes).
        let state = fulu_state_at(preset::slots_per_epoch() - 1);
        let slot = state.slot() + 1;
        let (status, json, head_root) = attestation_data_for(state, slot).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json["data"]["target"]["epoch"],
            compute_epoch_at_slot(slot).to_string()
        );
        assert_eq!(json["data"]["target"]["root"], format!("{head_root}"));
        assert_eq!(
            json["data"]["source"]["root"],
            format!("{}", H256::repeat_byte(0xaa))
        );
    }

    /// No vote for a head the execution client has not validated, and an
    /// answer again once it has. The refusal is a 503, the status the Beacon
    /// API names and the one a validator client fails over on.
    #[tokio::test]
    async fn an_optimistic_head_is_a_503_until_it_is_validated() {
        let state = fulu_state_at(0);
        let slot = state.slot();
        let (mut store, head_root) = beacon_store_at(state);

        store.insert_beacon_optimistic_root(head_root, slot);
        let (status, json) = fetch_attestation_data(store.clone(), slot, idle_engine()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], 503);

        store.remove_beacon_optimistic_root(head_root);
        let (status, _) = fetch_attestation_data(store, slot, idle_engine()).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// Without an execution client no head is ever optimistic, since nothing
    /// was asked, so the optimistic check alone would answer. The node refuses
    /// outright instead.
    #[tokio::test]
    async fn a_node_without_an_execution_client_is_a_503() {
        let state = fulu_state_at(0);
        let slot = state.slot();
        let (store, head_root) = beacon_store_at(state);
        assert!(!store.is_beacon_optimistic(head_root));

        let (status, json) = fetch_attestation_data(store, slot, None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], 503);
    }

    /// `committee_index` is deprecated and optional, and gloas clients are
    /// told to omit it, so a request without one is answered. A malformed one
    /// is still refused.
    #[tokio::test]
    async fn committee_index_may_be_omitted() {
        let state = fulu_state_at(0);
        let slot = state.slot();
        let (store, _root) = beacon_store_at(state);
        let fetch = |uri: String| {
            let app = routes()
                .with_state(store.clone())
                .layer(Extension(idle_engine()));
            app.oneshot(Request::get(uri).body(Body::empty()).unwrap())
        };

        let response = fetch(format!("/eth/v1/validator/attestation_data?slot={slot}"));
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);
        let malformed = format!("/eth/v1/validator/attestation_data?slot={slot}&committee_index=x");
        let response = fetch(malformed);
        assert_eq!(response.await.unwrap().status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_slot_before_the_head_is_a_400() {
        let state = fulu_state_at(3);
        let slot = state.slot() - 1;
        let (status, _, _) = attestation_data_for(state, slot).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn subscriptions_and_preparations_are_acknowledged() {
        let subscription = serde_json::json!([{
            "validator_index": "1", "committee_index": "0", "committees_at_slot": "1",
            "slot": "33", "is_aggregator": false
        }]);
        let (status, _) = post_raw(
            "/eth/v1/validator/beacon_committee_subscriptions",
            subscription,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let preparation = serde_json::json!([{
            "validator_index": "1",
            "fee_recipient": "0x000000000000000000000000000000000000dead"
        }]);
        let (status, _) = post_raw("/eth/v1/validator/prepare_beacon_proposer", preparation).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_preparation_records_the_validators_fee_recipient() {
        let (store, _) = beacon_store_at(fulu_state());
        let fee_recipients = FeeRecipients::default();
        let app = routes()
            .with_state(store)
            .layer(Extension(fee_recipients.clone()));
        let body = serde_json::json!([
            { "validator_index": "7", "fee_recipient": format!("0x{}", "ab".repeat(20)) }
        ]);
        let request = Request::post("/eth/v1/validator/prepare_beacon_proposer")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::OK);
        assert_eq!(
            fee_recipients.prepared(7),
            Some(ExecutionAddress::from_slice(&[0xab; 20]))
        );
    }

    /// Both calls a validator client repeats every epoch record the validators
    /// they name as attached, at the wall clock's epoch: every subscription
    /// (an aggregator's or not) and every preparation.
    #[tokio::test]
    async fn subscriptions_and_preparations_record_the_attached_validators() {
        let (store, _) = beacon_store_at(fulu_state());
        let epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&store));
        let attached = AttachedValidators::default();
        let p2p: RpcToP2PRef = Arc::new(crate::test_utils::RecordingNetwork::default());
        let app = routes()
            .with_state(store)
            .layer(Extension(p2p))
            .layer(Extension(FeeRecipients::default()))
            .layer(Extension(attached.clone()));

        let subscriptions = serde_json::json!([
            { "validator_index": "4", "committee_index": "0", "committees_at_slot": "1",
              "slot": "33", "is_aggregator": false },
            { "validator_index": "2", "committee_index": "0", "committees_at_slot": "1",
              "slot": "33", "is_aggregator": true },
        ]);
        let preparations = serde_json::json!([
            { "validator_index": "9", "fee_recipient": format!("0x{}", "ab".repeat(20)) }
        ]);
        for (uri, body) in [
            (
                "/eth/v1/validator/beacon_committee_subscriptions",
                subscriptions,
            ),
            ("/eth/v1/validator/prepare_beacon_proposer", preparations),
        ] {
            let request = Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
        }

        assert_eq!(attached.at(epoch), vec![2, 4, 9]);
    }

    async fn post_raw(uri: &str, body: serde_json::Value) -> (StatusCode, axum::body::Bytes) {
        let (store, _) = beacon_store_at(fulu_state());
        let request = Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let network: RpcToP2PRef = Arc::new(crate::test_utils::RecordingNetwork::default());
        let app = routes()
            .with_state(store)
            .layer(Extension(network))
            .layer(Extension(FeeRecipients::default()));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        (
            status,
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    }

    /// An aggregator's entry joins its committee's subnet until its slot; a
    /// plain attester's joins nothing.
    #[tokio::test]
    async fn only_aggregators_join_their_committee_subnet() {
        let (store, _) = beacon_store_at(fulu_state());
        let network = Arc::new(crate::test_utils::RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let app = routes().with_state(store).layer(Extension(p2p));
        let body = serde_json::json!([
            { "validator_index": "1", "committee_index": "3", "committees_at_slot": "4",
              "slot": "34", "is_aggregator": true },
            { "validator_index": "2", "committee_index": "0", "committees_at_slot": "4",
              "slot": "34", "is_aggregator": false },
        ]);
        let request = Request::post("/eth/v1/validator/beacon_committee_subscriptions")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Slot 34 is offset 2 in its epoch: committee 3 of 4 per slot is the
        // epoch's committee 11.
        assert_eq!(*network.subscriptions.lock().unwrap(), vec![(11, 34)]);
    }

    /// Sends the request `request` builds to a store holding a fulu head under
    /// a schedule that puts gloas one epoch past the head's: the head's epoch
    /// is the last fulu one, and the next is the first gloas one. `request`
    /// gets the head's epoch and slot.
    async fn with_gloas_next_epoch(
        request: impl Fn(Epoch, Slot) -> Request<Body>,
    ) -> (StatusCode, serde_json::Value) {
        let state = fulu_state();
        let head_slot = state.slot();
        let head_epoch = compute_epoch_at_slot(head_slot);
        let config = ethlambda_types::beacon::config::Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, head_epoch + 1);
        let (store, _root) = crate::test_utils::beacon_store_with_config(state, config);
        let response = routes()
            .with_state(store)
            .layer(Extension(crate::test_utils::idle_engine()))
            .oneshot(request(head_epoch, head_slot))
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    fn get_request(uri: String) -> Request<Body> {
        Request::get(uri).body(Body::empty()).unwrap()
    }

    fn attestation_data_request(slot: Slot) -> Request<Body> {
        get_request(format!(
            "/eth/v1/validator/attestation_data?slot={slot}&committee_index=0"
        ))
    }

    #[tokio::test]
    async fn a_fulu_head_answers_the_first_gloas_epoch_for_every_duty() {
        let (status, _) = with_gloas_next_epoch(|head_epoch, _| {
            get_request(format!(
                "/eth/v1/validator/duties/proposer/{}",
                head_epoch + 1
            ))
        })
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _) = with_gloas_next_epoch(|head_epoch, _| {
            Request::post(format!(
                "/eth/v1/validator/duties/attester/{}",
                head_epoch + 1
            ))
            .header("content-type", "application/json")
            .body(Body::from("[\"0\"]"))
            .unwrap()
        })
        .await;
        assert_eq!(status, StatusCode::OK);

        // The head is a fulu block, which counts as FULL at the boundary.
        let (status, json) = with_gloas_next_epoch(|head_epoch, _| {
            attestation_data_request(compute_start_slot_at_epoch(head_epoch + 1))
        })
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["index"], "1");
    }

    #[tokio::test]
    async fn the_gloas_proposer_duties_match_the_lookahead_of_a_gloas_state() {
        let mut state = with_signing_validators_at(ForkName::Gloas, COUNT);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let BeaconState::Gloas(gloas) = &mut state else {
            unreachable!("built as gloas")
        };
        gloas.proposer_lookahead = lookahead.clone().try_into().unwrap();
        let epoch = compute_epoch_at_slot(state.slot());
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let (store, _) = crate::test_utils::beacon_store_with_config(state, config);
        let request = get_request(format!("/eth/v1/validator/duties/proposer/{epoch}"));
        let response = routes().with_state(store).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let proposers: Vec<u64> = json["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|duty| duty["validator_index"].as_str().unwrap().parse().unwrap())
            .collect();
        assert_eq!(proposers, lookahead[..preset::slots_per_epoch() as usize]);
    }

    /// A store whose head is a gloas state `slots_past_boundary` into its
    /// epoch, under a schedule with gloas from epoch 0, and the payload status
    /// fork choice recorded for that head.
    fn gloas_head(
        slots_past_boundary: u64,
        recorded: Option<PayloadStatus>,
    ) -> (Store, BeaconState) {
        let mut state = with_signing_validators_at(ForkName::Gloas, COUNT);
        let BeaconState::Gloas(gloas) = &mut state else {
            unreachable!("built as gloas")
        };
        gloas.slot += slots_past_boundary;
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let (store, head_root) = crate::test_utils::beacon_store_with_config(state.clone(), config);
        if let Some(status) = recorded {
            store.set_head_payload_status(head_root, status);
        }
        (store, state)
    }

    async fn gloas_index(store: Store, slot: Slot) -> (StatusCode, serde_json::Value) {
        // No `committee_index`: gloas's request omits it.
        let request = get_request(format!("/eth/v1/validator/attestation_data?slot={slot}"));
        let response = routes()
            .with_state(store)
            .layer(Extension(idle_engine()))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn a_gloas_vote_in_the_head_blocks_own_slot_has_index_zero() {
        let (store, state) = gloas_head(1, Some(PayloadStatus::Full));
        let (status, json) = gloas_index(store, state.slot()).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["data"]["index"], "0");
    }

    #[tokio::test]
    async fn a_gloas_vote_for_an_earlier_full_head_has_index_one() {
        let (store, state) = gloas_head(1, Some(PayloadStatus::Full));
        let (status, json) = gloas_index(store, state.slot() + 1).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["data"]["index"], "1");
    }

    #[tokio::test]
    async fn a_gloas_vote_for_an_earlier_empty_head_has_index_zero() {
        let (store, state) = gloas_head(1, Some(PayloadStatus::Empty));
        let (status, json) = gloas_index(store, state.slot() + 1).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["data"]["index"], "0");
    }

    #[tokio::test]
    async fn an_epoch_past_the_clocks_next_is_a_400() {
        // Adapted from a head-relative bound: the clock now decides, and the
        // request is two past it.
        let (store, _state, head_epoch) = boundary_store();
        for version in ["v1", "v2"] {
            let request = get_request(format!(
                "/eth/{version}/validator/duties/proposer/{}",
                head_epoch + 3
            ));
            let response = routes()
                .with_state(store.clone())
                .layer(Extension(SyncStatusController::default()))
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{version}");
        }
    }

    #[tokio::test]
    async fn an_epoch_before_the_head_is_a_400() {
        let state = fulu_state();
        let before = compute_epoch_at_slot(state.slot()) - 1;
        for version in ["v1", "v2"] {
            let uri = format!("/eth/{version}/validator/duties/proposer/{before}");
            let (status, _) = get(state.clone(), &uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{version}");
        }
    }

    // --- duties/sync -----------------------------------------------------

    mod sync_duties {
        use super::*;
        use ethlambda_types::beacon::containers::altair::SyncCommittee;

        /// A committee whose seat `i` belongs to validator `first + i % 8`, so
        /// each of those eight holds `SYNC_COMMITTEE_SIZE / 8` seats and every
        /// other validator holds none.
        fn committee_of(state: &BeaconState, first: u64) -> SyncCommittee {
            let pubkeys: Vec<BlsPubkey> = (0..preset::sync_committee_size() as u64)
                .map(|seat| state.validator(first + seat % 8).unwrap().pubkey)
                .collect();
            SyncCommittee {
                aggregate_pubkey: pubkeys[0],
                pubkeys: pubkeys.try_into().unwrap(),
            }
        }

        /// A fulu state whose current committee is validators 0-7 and whose
        /// next committee is validators 8-15, so an answer drawn from the
        /// wrong one shows up.
        fn state_with_committees() -> BeaconState {
            let mut state = fulu_state();
            let current = committee_of(&state, 0);
            let next = committee_of(&state, 8);
            let BeaconState::Fulu(fulu) = &mut state else {
                unreachable!("built as fulu")
            };
            fulu.current_sync_committee = current;
            fulu.next_sync_committee = next;
            state
        }

        async fn post_sync(
            state: BeaconState,
            epoch: u64,
            indices: &[&str],
            sync_status: SyncStatusController,
        ) -> (StatusCode, serde_json::Value) {
            let (store, _root) = beacon_store_at(state);
            let request = Request::post(format!("/eth/v1/validator/duties/sync/{epoch}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!(indices).to_string()))
                .unwrap();
            let app = routes().with_state(store).layer(Extension(sync_status));
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice(&body).unwrap_or_default())
        }

        /// The seats `validator` holds in [`committee_of`]`(_, first)`.
        fn seats(validator: u64, first: u64) -> Vec<String> {
            (0..preset::sync_committee_size() as u64)
                .filter(|seat| first + seat % 8 == validator)
                .map(|seat| seat.to_string())
                .collect()
        }

        #[tokio::test]
        async fn the_current_period_reads_the_current_committee() {
            let state = state_with_committees();
            let epoch = compute_epoch_at_slot(state.slot());
            let (status, json) =
                post_sync(state.clone(), epoch, &["3", "9", "20"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);

            // Validator 3 sits in the current committee; 9 only in the next;
            // 20 in neither, so only 3 is listed.
            let duties = json["data"].as_array().unwrap();
            assert_eq!(duties.len(), 1);
            assert_eq!(duties[0]["validator_index"], "3");
            let pubkey = state.validator(3).unwrap().pubkey;
            assert_eq!(duties[0]["pubkey"], format!("0x{}", hex::encode(pubkey.0)));
            assert_eq!(
                duties[0]["validator_sync_committee_indices"],
                serde_json::json!(seats(3, 0))
            );
            assert!(json["execution_optimistic"].is_boolean());
        }

        #[tokio::test]
        async fn the_next_period_reads_the_next_committee() {
            let state = state_with_committees();
            let next_period_epoch = preset::epochs_per_sync_committee_period()
                * (compute_sync_committee_period(compute_epoch_at_slot(state.slot())) + 1);
            let (status, json) =
                post_sync(state, next_period_epoch, &["3", "9"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);

            let duties = json["data"].as_array().unwrap();
            assert_eq!(duties.len(), 1);
            assert_eq!(duties[0]["validator_index"], "9");
            assert_eq!(
                duties[0]["validator_sync_committee_indices"],
                serde_json::json!(seats(9, 8))
            );
        }

        /// `post_sync` on a store whose wall clock is at `clock_slot`.
        async fn post_sync_at_clock(
            state: BeaconState,
            clock_slot: u64,
            epoch: u64,
            indices: &[&str],
        ) -> (StatusCode, serde_json::Value) {
            let (store, _root) = crate::test_utils::beacon_store_at_clock(state, clock_slot);
            let request = Request::post(format!("/eth/v1/validator/duties/sync/{epoch}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!(indices).to_string()))
                .unwrap();
            let app = routes()
                .with_state(store)
                .layer(Extension(SyncStatusController::default()));
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice(&body).unwrap_or_default())
        }

        /// Adapted from a head-relative bound: the wall clock now decides how
        /// far a request may reach, so the clock is pinned to the head's
        /// period, where the period after next is past it.
        #[tokio::test]
        async fn the_period_after_next_is_a_400() {
            let state = state_with_committees();
            let period = compute_sync_committee_period(compute_epoch_at_slot(state.slot()));
            let epoch = preset::epochs_per_sync_committee_period() * (period + 2);
            let clock_slot = state.slot();
            let (status, _) = post_sync_at_clock(state, clock_slot, epoch, &["3"]).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        /// The head in the last epoch of period 0, the wall clock at the first
        /// slot of period 1: a validator client asks for period 2, which only
        /// a state advanced across the boundary knows.
        fn lagging_head() -> (BeaconState, u64) {
            let mut state = state_with_committees();
            let BeaconState::Fulu(fulu) = &mut state else {
                unreachable!("built as fulu")
            };
            fulu.slot =
                (preset::epochs_per_sync_committee_period() - 1) * preset::slots_per_epoch();
            let boundary_slot =
                compute_start_slot_at_epoch(preset::epochs_per_sync_committee_period());
            (state, boundary_slot)
        }

        #[tokio::test]
        async fn a_head_lagging_a_period_boundary_serves_the_period_after_from_an_advanced_state() {
            let (state, boundary_slot) = lagging_head();
            let mut advanced = state.clone();
            ethlambda_state_transition::beacon::stf::process_slots(
                &mut advanced,
                boundary_slot,
                &ethlambda_types::beacon::config::Config::mainnet(),
            )
            .unwrap();
            let (_, expected) = advanced.sync_committees().unwrap();
            let (_, head_next) = state.sync_committees().unwrap();
            assert_ne!(
                expected.pubkeys, head_next.pubkeys,
                "the boundary must rotate the committee, or the test proves nothing"
            );

            let period_after = preset::epochs_per_sync_committee_period() * 2;
            let indices: Vec<String> = (0..COUNT as u64).map(|i| i.to_string()).collect();
            let refs: Vec<&str> = indices.iter().map(String::as_str).collect();
            let (status, json) =
                post_sync_at_clock(state.clone(), boundary_slot, period_after, &refs).await;
            assert_eq!(status, StatusCode::OK);

            let mut want = Vec::new();
            for index in 0..COUNT as u64 {
                let pubkey = advanced.validator(index).unwrap().pubkey;
                let held: Vec<String> = expected
                    .pubkeys
                    .iter()
                    .enumerate()
                    .filter(|(_, key)| **key == pubkey)
                    .map(|(seat, _)| seat.to_string())
                    .collect();
                if !held.is_empty() {
                    want.push((index.to_string(), held));
                }
            }
            assert!(!want.is_empty());
            let got: Vec<(String, Vec<String>)> = json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|duty| {
                    let seats = duty["validator_sync_committee_indices"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|seat| seat.as_str().unwrap().to_string())
                        .collect();
                    (duty["validator_index"].as_str().unwrap().to_string(), seats)
                })
                .collect();
            assert_eq!(got, want);
        }

        #[tokio::test]
        async fn a_head_lagging_a_period_boundary_still_refuses_two_periods_past_the_clock() {
            let (state, boundary_slot) = lagging_head();
            let epoch = preset::epochs_per_sync_committee_period() * 3;
            let (status, _) = post_sync_at_clock(state, boundary_slot, epoch, &["3"]).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn a_head_lagging_a_period_boundary_serves_the_clocks_own_period_from_the_head() {
            let (state, boundary_slot) = lagging_head();
            let epoch = preset::epochs_per_sync_committee_period();
            let (status, json) = post_sync_at_clock(state, boundary_slot, epoch, &["9"]).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(json["data"][0]["validator_index"], "9");
        }

        /// An earlier period would need a historical state, which a validator
        /// client never asks for; refused rather than answered wrongly.
        #[tokio::test]
        async fn an_earlier_period_is_a_400() {
            let mut state = state_with_committees();
            let BeaconState::Fulu(fulu) = &mut state else {
                unreachable!("built as fulu")
            };
            fulu.slot = preset::epochs_per_sync_committee_period() * preset::slots_per_epoch();
            let (status, _) = post_sync(state, 0, &["3"], Default::default()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn an_unknown_validator_is_a_400() {
            let state = state_with_committees();
            let epoch = compute_epoch_at_slot(state.slot());
            let unknown = (COUNT as u64).to_string();
            let (status, _) = post_sync(state, epoch, &[&unknown], Default::default()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn a_syncing_node_answers_503() {
            let state = state_with_committees();
            let epoch = compute_epoch_at_slot(state.slot());
            let syncing = SyncStatusController::new(SyncStatus::Syncing);
            let (status, _) = post_sync(state, epoch, &["3"], syncing).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    // --- liveness --------------------------------------------------------

    mod liveness {
        use super::*;

        /// The epoch every test's state and store clock sit in: far enough
        /// from genesis that the epoch two before it exists.
        const EPOCH: u64 = 5;

        /// A fulu state at [`EPOCH`]'s first slot in which validator 2 is
        /// credited for this epoch and validator 3 for the previous one.
        fn credited_state() -> BeaconState {
            let mut state = fulu_state();
            let BeaconState::Fulu(fulu) = &mut state else {
                unreachable!("built as fulu")
            };
            fulu.slot = compute_start_slot_at_epoch(EPOCH);
            fulu.current_epoch_participation[2] = 0b001;
            fulu.previous_epoch_participation[3] = 0b111;
            state
        }

        /// `state`'s store, its clock moved to `state`'s slot, as the chain
        /// actor's tick keeps it.
        fn store_for(state: BeaconState) -> Store {
            let slot = state.slot();
            let (mut store, _root) = beacon_store_at(state);
            let config = store.config();
            let now = config.genesis_time_ms() + slot * config.slot_duration_ms;
            store.set_time_ms(now).unwrap();
            store
        }

        async fn post_liveness(
            store: Store,
            epoch: u64,
            indices: &[&str],
            sync_status: SyncStatusController,
        ) -> (StatusCode, serde_json::Value) {
            let request = Request::post(format!("/eth/v1/validator/liveness/{epoch}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!(indices).to_string()))
                .unwrap();
            let app = routes().with_state(store).layer(Extension(sync_status));
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice(&body).unwrap_or_default())
        }

        /// `(index, is_live)` pairs, in the order answered.
        fn answers(json: &serde_json::Value) -> Vec<(String, bool)> {
            json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    (
                        entry["index"].as_str().unwrap().to_owned(),
                        entry["is_live"].as_bool().unwrap(),
                    )
                })
                .collect()
        }

        #[tokio::test]
        async fn a_participation_flag_makes_a_validator_live() {
            let store = store_for(credited_state());
            let (status, json) =
                post_liveness(store.clone(), EPOCH, &["2", "3"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                answers(&json),
                [("2".into(), true), ("3".into(), false)],
                "2 is credited for this epoch, 3 only for the previous one"
            );

            let (_, json) = post_liveness(store, EPOCH - 1, &["2", "3"], Default::default()).await;
            assert_eq!(answers(&json), [("2".into(), false), ("3".into(), true)]);
        }

        /// What no block has included yet: a validator the node saw act is
        /// live without any flag.
        #[tokio::test]
        async fn an_observed_validator_is_live_without_a_flag() {
            let store = store_for(credited_state());
            store.observed_liveness().record(EPOCH, 9);
            let (status, json) =
                post_liveness(store, EPOCH, &["9", "10"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(answers(&json), [("9".into(), true), ("10".into(), false)]);
        }

        #[tokio::test]
        async fn the_next_epoch_is_answered_and_nobody_is_live_in_it() {
            let store = store_for(credited_state());
            let (status, json) = post_liveness(store, EPOCH + 1, &["2"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(answers(&json), [("2".into(), false)]);
        }

        #[tokio::test]
        async fn epochs_outside_the_window_are_a_400() {
            for epoch in [EPOCH - 2, EPOCH + 2] {
                let store = store_for(credited_state());
                let (status, _) = post_liveness(store, epoch, &["2"], Default::default()).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "epoch {epoch}");
            }
        }

        #[tokio::test]
        async fn an_unknown_validator_is_a_400() {
            let store = store_for(credited_state());
            let unknown = (COUNT as u64).to_string();
            let (status, _) = post_liveness(store, EPOCH, &[&unknown], Default::default()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn a_syncing_node_answers_503() {
            let store = store_for(credited_state());
            let syncing = SyncStatusController::new(SyncStatus::Syncing);
            let (status, _) = post_liveness(store, EPOCH, &["2"], syncing).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        }
    }
}
