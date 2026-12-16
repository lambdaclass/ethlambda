//! `/eth/v1/beacon/rewards/*`: what a block or an epoch paid.
//!
//! The accounting is the state transition's
//! (`ethlambda_state_transition::beacon::rewards`); these routes find the state
//! it runs on, share its results between the requests that want them, and pick
//! out the validators asked for.
//!
//! # What is shared, and what is not
//!
//! Everything in [`RewardCache`] follows from a block root (and, for an epoch, a
//! slot its state is advanced to), so it never goes stale and a reorg just asks
//! for another key. A result is kept whole and never per filter: filters are
//! the client's to make up. The `execution_optimistic` and `finalized` of a
//! response do change, so they are read for each one.
//!
//! # Phase0
//!
//! A phase0 block pays its proposer at an epoch boundary and has no sync
//! committee, so it has no reward of its own to report: the block and sync
//! committee routes answer `400` rather than apply a later fork's formula.
//! Attestation rewards exist in every fork.

use std::{collections::HashSet, sync::Arc};

use axum::{
    Extension, Router,
    body::{Body, Bytes},
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_state_transition::beacon::rewards::{
    AttestationReward, AttestationRewardComponents, BlockRewardReport, EpochRewardSnapshot,
    RewardsError, SyncCommitteeReward, compute_attestation_rewards_from_accounting_state,
    compute_block_rewards, compute_sync_committee_member_rewards,
};
use ethlambda_storage::{Store, block_rewards::StoredBlockRewards};
use ethlambda_types::{
    beacon::{
        containers::{BeaconState, SignedBeaconBlock},
        fork::ForkName,
        preset::slots_per_epoch,
        primitives::BlsPubkey,
    },
    primitives::H256,
};

use super::{
    ApiError,
    admission::{MAX_IDS_FOR_MEDIUM_GATE, RpcAdmission, needs_medium_gate, permit_body_of},
    blocks::{is_finalized, locate},
    body_response,
    coalesce::SharedCache,
    json_bytes::{push_flagged_head, push_i64_quoted, push_u64_quoted},
    light_client::derivation_wait,
    parse_strict_u64,
    states::{ValidatorId, selected_indices},
    validator_ids::parse_unique_ids,
};
use crate::shared::{
    optimistic::block_is_optimistic,
    state_id::{StateFlags, base_state, canonical_block_before, state_at, state_flags},
};

pub(crate) fn routes() -> Router<Store> {
    // The two POST bodies are filters, JSON only, whose type is checked on
    // the headers before the body is read. Inside the `Accept` layer, so a
    // request refused on both is a `406`. A route layer, so a request of
    // another method is still the `405` it is, whatever its type.
    let json_body = || axum::middleware::from_fn(super::json_body_only);
    Router::new()
        .route(
            "/eth/v1/beacon/rewards/blocks/{block_id}",
            get(get_block_rewards),
        )
        .route(
            "/eth/v1/beacon/rewards/attestations/{epoch}",
            post(post_attestation_rewards).route_layer(json_body()),
        )
        .route(
            "/eth/v1/beacon/rewards/sync_committee/{block_id}",
            post(post_sync_committee_rewards).route_layer(json_body()),
        )
        .route_layer(axum::middleware::from_fn(super::json_only))
}

const MIB: usize = 1024 * 1024;

/// Which epoch's accounting: the block its state comes from, and the slot that
/// state is advanced to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct AccountingKey {
    block_root: H256,
    slot: u64,
}

/// The rewards computed for requests, each once for everyone wanting them at
/// the same time, and the last of them kept up to a budget per kind.
pub(crate) struct RewardCache {
    blocks: Arc<SharedCache<H256, BlockRewardReport>>,
    sync_committees: Arc<SharedCache<H256, Arc<[SyncReward]>>>,
    /// About 11 MiB per million validators each.
    epochs: Arc<SharedCache<AccountingKey, Arc<EpochAccounting>>>,
    /// The `data` of an epoch's response for every validator, about 95 MiB per
    /// million. One heavier than the budget is sent and not kept.
    whole_epochs: Arc<SharedCache<AccountingKey, Bytes>>,
    /// Run on the blocking pool as an epoch's response for every validator
    /// starts encoding, where a test parks it.
    #[cfg(test)]
    pub(crate) before_whole_epoch_encoding: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Default for RewardCache {
    fn default() -> Self {
        Self {
            blocks: Arc::new(SharedCache::new(4 * MIB, 4096)),
            sync_committees: Arc::new(SharedCache::new(8 * MIB, 256)),
            epochs: Arc::new(SharedCache::new(64 * MIB, 16)),
            whole_epochs: Arc::new(SharedCache::new(256 * MIB, 8)),
            #[cfg(test)]
            before_whole_epoch_encoding: None,
        }
    }
}

const NO_STATE: ApiError =
    ApiError::NotFound("the state these rewards are computed from is no longer held");

/// The answer for an accounting that could not run.
fn accounting_failed(root: H256, err: RewardsError) -> ApiError {
    match err {
        RewardsError::UnsupportedFork {
            fork: ForkName::Pq, ..
        } => PQ,
        RewardsError::UnsupportedFork { .. } => PHASE0,
        // A checkpoint anchor's state, advanced past the block asked about.
        RewardsError::StatePastBlock { .. } => NO_STATE,
        RewardsError::NotAnAccountingState { .. } | RewardsError::StateTransition(_) => {
            tracing::error!(%root, %err, "Computing rewards for the Beacon API failed");
            ApiError::Internal("computing the rewards failed")
        }
    }
}

const PHASE0: ApiError = ApiError::BadRequest("phase0 blocks carry no rewards of their own");

/// PQ pays rewards by its own rules (EIP-8558), which the accounting does not
/// model, so it refuses a PQ block or epoch rather than report electra's.
const PQ: ApiError =
    ApiError::BadRequest("PQ rewards follow their own rules, which these endpoints do not report");

fn storage_failed<E: std::fmt::Display>(err: E) -> ApiError {
    tracing::warn!(%err, "Reading rewards for the Beacon API failed");
    ApiError::Internal("store read failed")
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

/// Which validators a request asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Filter {
    /// Every one: no body, an empty one, or `[]`.
    All,
    /// The ones these ids name, of which there is at least one. Whether any of
    /// them exists is another matter: a list naming nobody is answered with
    /// nobody.
    Named(Vec<ValidatorId>),
}

impl Filter {
    pub(crate) fn parse(body: &[u8]) -> Result<Self, ApiError> {
        let ids = parse_unique_ids(body)?;
        Ok(if ids.is_empty() {
            Self::All
        } else {
            Self::Named(ids)
        })
    }

    /// A request's filter, parsed on the blocking pool before anything else is
    /// looked up. Its type was checked before any of it was read, by the
    /// route's [`super::json_body_only`] layer.
    async fn of_request(admission: &RpcAdmission, body: Bytes) -> Result<Self, ApiError> {
        if body.is_empty() {
            return Ok(Self::All);
        }
        admission
            .jobs
            .run_blocking(move || Self::parse(&body))
            .await?
    }
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

/// A block the two block routes are asked about.
#[derive(Clone, Copy)]
struct RewardedBlock {
    root: H256,
    slot: u64,
}

impl RewardedBlock {
    /// The imported block `block_id` names. An empty slot and a block that
    /// waits to be imported are a `404`, a phase0 or PQ block a `400`.
    fn locate(store: &Store, block_id: &str) -> Result<Self, ApiError> {
        let (root, slot, fork) = locate(store, block_id)?;
        match fork {
            ForkName::Phase0 => return Err(PHASE0),
            ForkName::Pq => return Err(PQ),
            _ => {}
        }
        Ok(Self { root, slot })
    }

    /// The start of a response about the block, with its flags as they are now.
    fn response_head(&self, store: &Store, out: &mut Vec<u8>) -> Result<(), ApiError> {
        let finalized = is_finalized(store, self.root, self.slot)?;
        push_flagged_head(out, block_is_optimistic(store, self.root), finalized);
        Ok(())
    }

    /// The block and its parent's post-state, which its rewards are computed
    /// from.
    async fn with_parent_state(
        self,
        store: &Store,
        admission: &RpcAdmission,
    ) -> Result<(SignedBeaconBlock, Arc<BeaconState>), ApiError> {
        let reader = store.clone();
        let block = admission
            .jobs
            .run_blocking(move || reader.get_admitted_block(&self.root))
            .await?
            .map_err(storage_failed)?
            .ok_or(ApiError::NotFound("block not found"))?;
        let state = base_state(store, admission, block.parent_root())
            .await
            .map_err(|err| match err {
                ApiError::NotFound(_) => NO_STATE,
                err => err,
            })?;
        Ok((block, state))
    }
}

/// `GET /eth/v1/beacon/rewards/blocks/{block_id}`: what the block's proposer
/// earned from the operations it included, in Gwei.
///
/// Computing it replays the block, so a canonical block's answer is also written
/// to storage, which is what answers for it once its parent's state is pruned.
async fn get_block_rewards(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    block_rewards(&store, &RpcAdmission::of(admission), block_id)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn block_rewards(
    store: &Store,
    admission: &RpcAdmission,
    block_id: String,
) -> Result<Response, ApiError> {
    let reader = store.clone();
    let rewards = Arc::clone(&admission.rewards);
    let block = admission
        .jobs
        .run_blocking(move || {
            let block = RewardedBlock::locate(&reader, &block_id)?;
            if rewards.blocks.cached(&block.root).is_none()
                && let Some(kept) = reader.block_rewards(&block.root).map_err(storage_failed)?
            {
                let report = report_of(kept);
                rewards
                    .blocks
                    .keep(block.root, report, size_of_val(&report));
            }
            Ok::<_, ApiError>(block)
        })
        .await??;

    let writer = store.clone();
    let compute = move |(signed_block, parent_state): (SignedBeaconBlock, Arc<BeaconState>)| {
        let report = compute_block_rewards(&parent_state, &signed_block, &writer.config())
            .map_err(|err| accounting_failed(block.root, err))?;
        persist_if_canonical(&writer, block, &report);
        Ok((report, size_of_val(&report)))
    };
    let report = admission
        .rewards
        .blocks
        .get_or_compute(
            &admission.jobs,
            derivation_wait(admission),
            block.root,
            block.with_parent_state(store, admission),
            compute,
        )
        .await?;

    // The flags are store reads, which can decode blocks: off the runtime.
    let reader = store.clone();
    let body = admission
        .jobs
        .run_blocking(move || {
            let mut body = Vec::with_capacity(256);
            block.response_head(&reader, &mut body)?;
            push_block_rewards(&mut body, &report)
                .map_err(|err| accounting_failed(block.root, err))?;
            body.push(b'}');
            Ok::<_, ApiError>(body)
        })
        .await??;
    Ok(json_response(body))
}

fn report_of(kept: StoredBlockRewards) -> BlockRewardReport {
    BlockRewardReport {
        proposer_index: kept.proposer_index,
        attestations: kept.attestations,
        sync_aggregate: kept.sync_aggregate,
        proposer_slashings: kept.proposer_slashings,
        attester_slashings: kept.attester_slashings,
    }
}

/// Keeps a canonical block's report for good. Only those: blocks of branches
/// that lost are unbounded, and nobody asks for them later. A failure costs the
/// row and not the response.
fn persist_if_canonical(store: &Store, block: RewardedBlock, report: &BlockRewardReport) {
    let written = store
        .canonical_root_at_slot(block.slot)
        .and_then(|canonical| {
            if canonical != Some(block.root) {
                return Ok(());
            }
            let kept = StoredBlockRewards {
                proposer_index: report.proposer_index,
                attestations: report.attestations,
                sync_aggregate: report.sync_aggregate,
                proposer_slashings: report.proposer_slashings,
                attester_slashings: report.attester_slashings,
            };
            store.put_block_rewards(&block.root, &kept)
        });
    if let Err(err) = written {
        tracing::warn!(root = %block.root, %err, "Keeping a block's rewards failed");
    }
}

fn push_block_rewards(out: &mut Vec<u8>, report: &BlockRewardReport) -> Result<(), RewardsError> {
    out.extend_from_slice(b"{\"proposer_index\":");
    push_u64_quoted(out, report.proposer_index);
    out.extend_from_slice(b",\"total\":");
    push_u64_quoted(out, report.total()?);
    out.extend_from_slice(b",\"attestations\":");
    push_u64_quoted(out, report.attestations);
    out.extend_from_slice(b",\"sync_aggregate\":");
    push_u64_quoted(out, report.sync_aggregate);
    out.extend_from_slice(b",\"proposer_slashings\":");
    push_u64_quoted(out, report.proposer_slashings);
    out.extend_from_slice(b",\"attester_slashings\":");
    push_u64_quoted(out, report.attester_slashings);
    out.push(b'}');
    Ok(())
}

fn json_response(body: Vec<u8>) -> Response {
    body_response(body.into(), crate::JSON_CONTENT_TYPE)
}

// ---------------------------------------------------------------------------
// Sync committees
// ---------------------------------------------------------------------------

/// What a sync committee member got, with the key it can be asked for by.
#[derive(Debug, Clone, Copy)]
struct SyncReward {
    pubkey: BlsPubkey,
    reward: SyncCommitteeReward,
}

/// `POST /eth/v1/beacon/rewards/sync_committee/{block_id}`: what the block's
/// sync aggregate paid or cost each committee member, in Gwei, in validator
/// order. A member whose seats cancel out is listed with zero; a validator
/// asked for that is not a member is left out.
async fn post_sync_committee_rewards(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    body: Bytes,
) -> Response {
    let admission = RpcAdmission::of(admission);
    let served = async {
        let filter = Filter::of_request(&admission, body).await?;
        sync_committee_rewards(&store, &admission, block_id, filter).await
    };
    served.await.unwrap_or_else(IntoResponse::into_response)
}

async fn sync_committee_rewards(
    store: &Store,
    admission: &RpcAdmission,
    block_id: String,
    filter: Filter,
) -> Result<Response, ApiError> {
    let reader = store.clone();
    let block = admission
        .jobs
        .run_blocking(move || RewardedBlock::locate(&reader, &block_id))
        .await??;

    let reader = store.clone();
    let compute = move |(signed_block, parent_state): (SignedBeaconBlock, Arc<BeaconState>)| {
        // Each member's key as the committee the rewards are computed for
        // holds it, never looked up in the parent's registry.
        let members = compute_sync_committee_member_rewards(
            &parent_state,
            &signed_block,
            &reader.config(),
            &reader.pubkey_index_cache(),
        )
        .map_err(|err| accounting_failed(block.root, err))?;
        let rewards: Arc<[_]> = members
            .into_iter()
            .map(|(pubkey, reward)| SyncReward { pubkey, reward })
            .collect();
        let bytes = size_of_val(&*rewards);
        Ok((rewards, bytes))
    };
    let rewards = admission
        .rewards
        .sync_committees
        .get_or_compute(
            &admission.jobs,
            derivation_wait(admission),
            block.root,
            block.with_parent_state(store, admission),
            compute,
        )
        .await?;

    let reader = store.clone();
    let body = admission
        .jobs
        .run_blocking(move || {
            let mut body = Vec::with_capacity(64 + rewards.len() * 64);
            block.response_head(&reader, &mut body)?;
            push_sync_rewards(&mut body, &rewards, &filter);
            body.push(b'}');
            Ok::<_, ApiError>(body)
        })
        .await??;
    Ok(json_response(body))
}

/// Appends the rows of the members `filter` asks for. Every member's index and
/// key are at hand, so no registry is searched for an id that names none.
fn push_sync_rewards(out: &mut Vec<u8>, rewards: &[SyncReward], filter: &Filter) {
    let named: Option<HashSet<ValidatorId>> = match filter {
        Filter::All => None,
        Filter::Named(ids) => Some(ids.iter().copied().collect()),
    };
    let is_asked_for = |member: &&SyncReward| {
        named.as_ref().is_none_or(|named| {
            named.contains(&ValidatorId::Index(member.reward.validator_index))
                || named.contains(&ValidatorId::Pubkey(member.pubkey))
        })
    };
    push_list(out, rewards.iter().filter(is_asked_for), |out, member| {
        out.extend_from_slice(b"{\"validator_index\":");
        push_u64_quoted(out, member.reward.validator_index);
        out.extend_from_slice(b",\"reward\":");
        push_i64_quoted(out, member.reward.reward);
        out.push(b'}');
    });
}

/// Appends a JSON array of `rows`, each written by `push`.
fn push_list<T>(
    out: &mut Vec<u8>,
    rows: impl Iterator<Item = T>,
    mut push: impl FnMut(&mut Vec<u8>, T),
) {
    out.push(b'[');
    for (position, row) in rows.enumerate() {
        if position > 0 {
            out.push(b',');
        }
        push(out, row);
    }
    out.push(b']');
}

// ---------------------------------------------------------------------------
// Attestations
// ---------------------------------------------------------------------------

/// An epoch's accounting, with the part of the response every request gets.
struct EpochAccounting {
    snapshot: EpochRewardSnapshot,
    /// The `ideal_rewards` array.
    ideal_rewards: Vec<u8>,
}

/// How many epoch accountings this process has computed, for the measurement
/// that concurrent requests share one.
#[cfg(test)]
pub(crate) static ACCOUNTINGS_COMPUTED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

impl EpochAccounting {
    fn of(state: &BeaconState, store: &Store) -> Result<Self, RewardsError> {
        #[cfg(test)]
        ACCOUNTINGS_COMPUTED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let snapshot = compute_attestation_rewards_from_accounting_state(state, &store.config())?;
        let mut ideal_rewards = Vec::new();
        push_list(
            &mut ideal_rewards,
            snapshot.ideal_rewards(),
            |out, ideal| {
                out.extend_from_slice(b"{\"effective_balance\":");
                push_u64_quoted(out, ideal.effective_balance);
                push_components(out, &ideal.components);
            },
        );
        Ok(Self {
            snapshot,
            ideal_rewards,
        })
    }

    fn bytes(&self) -> usize {
        size_of::<Self>() + self.snapshot.heap_bytes() + self.ideal_rewards.len()
    }

    /// Appends the response's `data`, with a row for each of `indices`, or
    /// every validator with rewards when there are none to pick by. An index
    /// past the registry has no row.
    fn push_data(&self, out: &mut Vec<u8>, indices: Option<&[u64]>) {
        out.extend_from_slice(b"{\"ideal_rewards\":");
        out.extend_from_slice(&self.ideal_rewards);
        out.extend_from_slice(b",\"total_rewards\":");
        let push_row = |out: &mut Vec<u8>, row: AttestationReward| {
            out.extend_from_slice(b"{\"validator_index\":");
            push_u64_quoted(out, row.validator_index);
            push_components(out, &row.components);
        };
        match indices {
            None => push_list(out, self.snapshot.rewards(), push_row),
            Some(indices) => {
                let rows = indices
                    .iter()
                    .filter_map(|index| self.snapshot.reward(*index));
                push_list(out, rows, push_row);
            }
        }
        out.push(b'}');
    }
}

/// Appends the components of a row begun with its first field, and its end.
/// `inclusion_delay` is phase0's alone.
fn push_components(out: &mut Vec<u8>, components: &AttestationRewardComponents) {
    let AttestationRewardComponents {
        source,
        target,
        head,
        inclusion_delay,
        inactivity,
    } = components;
    out.extend_from_slice(b",\"head\":");
    push_i64_quoted(out, *head);
    out.extend_from_slice(b",\"target\":");
    push_i64_quoted(out, *target);
    out.extend_from_slice(b",\"source\":");
    push_i64_quoted(out, *source);
    if let Some(inclusion_delay) = inclusion_delay {
        out.extend_from_slice(b",\"inclusion_delay\":");
        push_i64_quoted(out, *inclusion_delay);
    }
    out.extend_from_slice(b",\"inactivity\":");
    push_i64_quoted(out, *inactivity);
    out.push(b'}');
}

/// About the JSON size of one validator's row.
const ROW_BYTES: usize = 112;

/// `POST /eth/v1/beacon/rewards/attestations/{epoch}`: what each validator's
/// attestations of `epoch` earned and lost, in Gwei, and what a perfect one
/// would have at each effective balance.
///
/// Attestations of an epoch are included until the end of the next one, whose
/// last slot's state settles them: a `404` until the canonical chain is past it,
/// and once that state is no longer held.
///
/// With no filter, a row for every validator the epoch could pay or charge. With
/// one, a row for each registered validator it names, in validator order, all
/// zero where the epoch did neither.
async fn post_attestation_rewards(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    body: Bytes,
) -> Response {
    let admission = RpcAdmission::of(admission);
    let served = async {
        let epoch = parse_strict_u64(&epoch).ok_or(ApiError::BadRequest("invalid epoch"))?;
        let filter = Filter::of_request(&admission, body).await?;
        attestation_rewards(&store, &admission, epoch, filter).await
    };
    served.await.unwrap_or_else(IntoResponse::into_response)
}

const NOT_SETTLED: ApiError =
    ApiError::NotFound("the epoch's attestations are not settled, or its state is not held");

/// The last slot of the epoch after `epoch`. `None` for one no clock reaches.
fn accounting_slot(epoch: u64) -> Option<u64> {
    epoch
        .checked_add(2)?
        .checked_mul(slots_per_epoch())?
        .checked_sub(1)
}

async fn attestation_rewards(
    store: &Store,
    admission: &RpcAdmission,
    epoch: u64,
    filter: Filter,
) -> Result<Response, ApiError> {
    let slot = accounting_slot(epoch).ok_or(NOT_SETTLED)?;
    let unsettled = |err| match err {
        ApiError::NotFound(_) => NOT_SETTLED,
        err => err,
    };
    let block_root = canonical_block_before(store, admission, slot)
        .await
        .map_err(unsettled)?;
    let key = AccountingKey { block_root, slot };
    match filter {
        Filter::All => whole_epoch(store, admission, key).await,
        Filter::Named(ids) => named_validators(store, admission, key, ids).await,
    }
    .map_err(unsettled)
}

/// `key`'s accounting, done once whatever each request picks from it.
async fn accounting(
    store: &Store,
    admission: &RpcAdmission,
    key: AccountingKey,
) -> Result<Arc<EpochAccounting>, ApiError> {
    let reader = store.clone();
    let compute = move |state: Arc<BeaconState>| {
        let accounting = EpochAccounting::of(&state, &reader)
            .map_err(|err| accounting_failed(key.block_root, err))?;
        let bytes = accounting.bytes();
        Ok((Arc::new(accounting), bytes))
    };
    admission
        .rewards
        .epochs
        .get_or_compute(
            &admission.jobs,
            derivation_wait(admission),
            key,
            state_at(store, admission, key.block_root, key.slot),
            compute,
        )
        .await
}

/// The response for every validator. Its `data` is as long as the registry and
/// the same for everyone, so it is encoded once and kept while it fits; each
/// response is its own flags in front of those shared bytes, and holds a
/// large-response permit, taken before any of it exists, until it is sent.
///
/// The encoding shares that permit: it runs on the blocking pool to its end
/// whether or not this request is still there, so a request dropped while it
/// runs releases the permit only once the encoding has finished and the body
/// has let go of it too, never while the encoding's allocation exists.
async fn whole_epoch(
    store: &Store,
    admission: &RpcAdmission,
    key: AccountingKey,
) -> Result<Response, ApiError> {
    let held = Arc::new(admission.large_responses.enter().await?);
    let encoding_holds = Arc::clone(&held);
    #[cfg(test)]
    let before_encoding = admission.rewards.before_whole_epoch_encoding.clone();
    let encode = move |accounting: Arc<EpochAccounting>| {
        let _held = encoding_holds;
        #[cfg(test)]
        if let Some(hook) = before_encoding {
            hook();
        }
        let rows = accounting.snapshot.validator_count();
        let mut data = Vec::with_capacity(accounting.ideal_rewards.len() + rows * ROW_BYTES);
        accounting.push_data(&mut data, None);
        data.shrink_to_fit();
        let data = Bytes::from(data);
        let bytes = data.len();
        Ok((data, bytes))
    };
    let data = admission
        .rewards
        .whole_epochs
        .get_or_compute(
            &admission.jobs,
            // The one encoding it may first wait for the accounting itself.
            2 * derivation_wait(admission),
            key,
            accounting(store, admission, key),
            encode,
        )
        .await?;

    let flags = state_flags(store, admission, key.block_root, key.slot).await?;
    let parts = vec![response_head(flags).into(), data, Bytes::from_static(b"}")];
    let body = permit_body_of(parts, held);
    Ok(body_response(body, crate::JSON_CONTENT_TYPE))
}

fn response_head(flags: StateFlags) -> Vec<u8> {
    let mut head = Vec::with_capacity(64);
    push_flagged_head(&mut head, flags.execution_optimistic, flags.finalized);
    head
}

/// The response for the validators `ids` name, admitted by how many they are:
/// under a job permit alone, or also held under a memory gate until it is sent.
async fn named_validators(
    store: &Store,
    admission: &RpcAdmission,
    key: AccountingKey,
    ids: Vec<ValidatorId>,
) -> Result<Response, ApiError> {
    let held = if ids.len() > MAX_IDS_FOR_MEDIUM_GATE {
        Some(admission.large_responses.enter().await?)
    } else if needs_medium_gate(ids.len()) {
        Some(admission.medium_responses.enter().await?)
    } else {
        None
    };
    let accounting = accounting(store, admission, key).await?;
    // An index answers for itself. A key has to be looked up in the registry
    // the accounting is of.
    let has_keys = ids.iter().any(|id| matches!(id, ValidatorId::Pubkey(_)));
    let state = if has_keys {
        Some(state_at(store, admission, key.block_root, key.slot).await?)
    } else {
        None
    };
    let flags = state_flags(store, admission, key.block_root, key.slot).await?;

    let reader = store.clone();
    let encode = move || {
        let indices = match &state {
            Some(state) => selected_indices(&reader, state, &ids).into_iter().collect(),
            None => distinct_indices(&ids),
        };
        let mut body = response_head(flags);
        body.reserve(accounting.ideal_rewards.len() + indices.len() * ROW_BYTES + 64);
        accounting.push_data(&mut body, Some(&indices));
        body.push(b'}');
        body
    };
    let body = match held {
        None => Body::from(admission.jobs.run_blocking(encode).await?),
        Some(held) => {
            let (body, ()) = admission
                .run_held_body_with(held, move || Ok((encode(), ())))
                .await?;
            body
        }
    };
    Ok(body_response(body, crate::JSON_CONTENT_TYPE))
}

/// The indices `ids` give, ascending, each once.
fn distinct_indices(ids: &[ValidatorId]) -> Vec<u64> {
    let mut indices: Vec<u64> = ids
        .iter()
        .filter_map(|id| match id {
            ValidatorId::Index(index) => Some(*index),
            ValidatorId::Pubkey(_) => None,
        })
        .collect();
    indices.sort_unstable();
    indices.dedup();
    indices
}

#[cfg(test)]
mod tests;
