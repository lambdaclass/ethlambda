//! The sync committee endpoints of the Beacon API:
//! `POST /eth/v1/beacon/pool/sync_committees` (`submitPoolSyncCommitteeSignatures`),
//! `GET /eth/v1/validator/sync_committee_contribution`
//! (`produceSyncCommitteeContribution`),
//! `POST /eth/v1/validator/contribution_and_proofs` (`publishContributionAndProofs`)
//! and `POST /eth/v1/validator/sync_committee_subscriptions`
//! (`prepareSyncCommitteeSubnets`).
//!
//! All four are JSON only: beacon-APIs lists no SSZ body for any of them. A
//! request whose `Accept` refuses JSON is a `406`, a POST body sent as
//! anything but JSON a `415`, and a query or body that does not parse a `400`
//! with the Beacon API's JSON error, before anything is checked or published.
//!
//! Submissions are checked with the same rules this node applies to its peers'
//! gossip (`gossip::sync_committee`) before they are published, since a peer
//! that relays invalid messages is scored down. They are also pooled here,
//! because gossip never echoes a node its own messages and a block this node
//! proposes, or a contribution it serves, must include its validators' own.
//! None of it reaches the chain actor: sync committee votes have no
//! fork-choice effect.
//!
//! PQ has no sync committees (EIP-8390): from a PQ head the message and
//! contribution endpoints answer `400`, with nothing pooled or published.

use std::collections::BTreeMap;

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::{EventBus, SyncStatusController, metrics::SyncStatus};
use ethlambda_network_api::{GossipEvent, GossipEventKind, RpcToP2PRef};
use ethlambda_state_transition::beacon::{
    gossip::{
        IgnoreReason, Outcome, signatures,
        sync_committee::{
            SeenSyncContributions, check_contribution, check_contribution_unverified,
            check_submitted_message, check_submitted_message_unverified, contribution_cheap_checks,
        },
    },
    helpers::altair::compute_sync_committee_period,
    sync_committee_pool::SharedSyncCommitteePool,
};
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    config::Config,
    constants::SYNC_COMMITTEE_SUBNET_COUNT,
    containers::{
        BeaconState,
        altair::{
            SignedContributionAndProof, SyncCommitteeContribution, SyncCommitteeMessage,
            sync_subcommittee_size,
        },
    },
    fork::ForkName,
    preset,
    primitives::{Epoch, Root, Slot},
    signing::compute_epoch_at_slot,
};
use serde::{Deserialize, Deserializer, Serialize};
use tracing::{debug, warn};

use crate::beacon::{
    ApiError, admission::RpcAdmission, body_response, copy_if_listened, emit_accepted,
    node::wall_slot, to_json_bytes, validator::head,
};
use crate::shared::optimistic::block_is_optimistic;

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route(
            "/eth/v1/beacon/pool/sync_committees",
            post(post_pool_sync_committees),
        )
        .route(
            "/eth/v1/validator/sync_committee_contribution",
            get(get_sync_committee_contribution),
        )
        .route(
            "/eth/v1/validator/contribution_and_proofs",
            post(post_contribution_and_proofs),
        )
        .route(
            "/eth/v1/validator/sync_committee_subscriptions",
            post(post_sync_committee_subscriptions),
        )
        .route_layer(axum::middleware::from_fn(super::json_only))
}

/// One rejected item, in the Beacon API's `IndexedErrorMessage` shape: its
/// position in the submitted array, and why.
#[derive(Debug, Serialize)]
struct Failure {
    index: usize,
    message: String,
}

/// `200` when nothing failed, else the Beacon API's `IndexedErrorMessage`
/// naming each failed item by position; the rest were still published.
fn batch_response(failures: Vec<Failure>, message: &'static str) -> Response {
    if failures.is_empty() {
        return StatusCode::OK.into_response();
    }
    let body = serde_json::json!({ "code": 400, "message": message, "failures": failures });
    let mut response = crate::json_response(body);
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

/// An outcome's `"{outcome}: {reason}"` text, for a failure entry.
fn describe(outcome: &Outcome) -> String {
    let (kind, reason) = outcome.labels();
    format!("{kind}: {reason}")
}

const NO_SYNC_COMMITTEES: &str = "PQ has no sync committees";

/// Refuses a head at PQ, which holds no sync committee to judge a message or
/// a contribution by.
fn refuse_at_pq(state: &ethlambda_types::beacon::containers::BeaconState) -> Result<(), ApiError> {
    if state.fork_name() == ForkName::Pq {
        return Err(ApiError::BadRequest(NO_SYNC_COMMITTEES));
    }
    Ok(())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// `POST /eth/v1/beacon/pool/sync_committees`.
///
/// Every message is checked against the head state (the clock, the validator's
/// seats in the committee its slot names, its signature), pooled, then
/// published on each subnet its validator sits on. Not gated on syncing, like
/// the attestation submission: a node that is behind simply refuses what it
/// cannot check.
///
/// The checks run on the blocking pool under the API's submission gate
/// (`RpcAdmission::submission_jobs`, a `503` when it and its queue are full),
/// with every signature of the batch verified together
/// (`gossip::signatures::settle`), and the accepted messages pooled under one
/// lock of the pool. Each failure is the one a message checked alone gets.
async fn post_pool_sync_committees(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(pool): Extension<SharedSyncCommitteePool>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = super::require_json_content_type(&headers) {
        return err.into_response();
    }
    let Ok(messages) = serde_json::from_slice::<Vec<SyncCommitteeMessage>>(&body) else {
        return ApiError::BadRequest("invalid request body").into_response();
    };
    let batch = RpcAdmission::of(admission)
        .submission_jobs
        .run_blocking(move || -> Result<Vec<Failure>, ApiError> {
            let (_head_root, state) = head(&store)?;
            refuse_at_pq(&state)?;
            let config = store.config();
            let verdicts = check_messages(&state, &config, &messages, now_ms());
            let mut failures = Vec::new();
            let mut accepted = Vec::new();
            for (index, (message, verdict)) in messages.into_iter().zip(verdicts).enumerate() {
                let (slot, validator) = (message.slot, message.validator_index);
                match verdict {
                    Ok(seats) => accepted.push((index, message, seats)),
                    Err(outcome) => {
                        let reason = describe(&outcome);
                        warn!(%slot, validator, %reason, "Refused a submitted sync committee message");
                        failures.push(Failure {
                            index,
                            message: reason,
                        });
                    }
                }
            }
            {
                let mut pool = pool.lock().expect("sync committee pool lock poisoned");
                for (_, message, seats) in &accepted {
                    pool.insert_message(message, seats);
                }
            }
            for (index, message, seats) in accepted {
                let (slot, validator) = (message.slot, message.validator_index);
                // Every distinct subnet the validator sits on, ascending.
                let mut subnets: Vec<u64> = seats.iter().map(|&(subnet, _)| subnet).collect();
                subnets.sort_unstable();
                subnets.dedup();
                match p2p.publish_sync_committee_message(subnets, message) {
                    Ok(()) => {
                        debug!(%slot, validator, "Accepted sync committee message for gossip")
                    }
                    Err(_) => failures.push(Failure {
                        index,
                        message: "the network actor is not running".to_owned(),
                    }),
                }
            }
            // In request order, as one message at a time would list them.
            failures.sort_by_key(|failure| failure.index);
            Ok(failures)
        })
        .await;
    match batch {
        Ok(Ok(failures)) => batch_response(
            failures,
            "some sync committee messages failed validation and were not published",
        ),
        Ok(Err(err)) | Err(err) => err.into_response(),
    }
}

/// A message's `(subcommittee, position)` seats in its slot's committee.
type Seats = Vec<(u64, usize)>;

/// Every message's checks against `state` ([`check_submitted_message`]), in
/// order, with every signature of the batch verified together
/// (`signatures::settle`). A message whose checks fail with its signature
/// unverified is checked again with the signature verified where its rule
/// stands, so each verdict is the one a message checked alone gets.
fn check_messages(
    state: &BeaconState,
    config: &Config,
    messages: &[SyncCommitteeMessage],
    now_ms: u64,
) -> Vec<Result<Seats, Outcome>> {
    let mut verdicts: Vec<Option<Result<Seats, Outcome>>> = messages.iter().map(|_| None).collect();
    let mut unverified = Vec::new();
    let mut positions = Vec::new();
    for (position, message) in messages.iter().enumerate() {
        match check_submitted_message_unverified(state, config, message, now_ms) {
            Ok(held) => {
                unverified.push(held);
                positions.push(position);
            }
            Err(_) => {
                verdicts[position] = Some(check_submitted_message(state, config, message, now_ms));
            }
        }
    }
    for (position, verdict) in positions.into_iter().zip(signatures::settle(unverified)) {
        verdicts[position] = Some(verdict);
    }
    verdicts
        .into_iter()
        .map(|verdict| verdict.unwrap_or(Err(Outcome::Ignore(IgnoreReason::Internal))))
        .collect()
}

#[derive(Debug, Deserialize)]
struct ContributionQuery {
    slot: Slot,
    subcommittee_index: u64,
    beacon_block_root: Root,
}

/// `GET /eth/v1/validator/sync_committee_contribution`'s body.
#[derive(Serialize)]
struct ContributionResponse {
    data: SyncCommitteeContribution,
}

/// `GET /eth/v1/validator/sync_committee_contribution`: the best contribution
/// this node can assemble from what it has pooled for `(slot,
/// beacon_block_root)` on one subcommittee, a 404 when it has nothing.
///
/// `503` while syncing or when the voted block is optimistic: an aggregator
/// must not sign over a contribution this node cannot vouch for (optimistic
/// sync's "Participating in Sync Committees" rule), and a validator client
/// reads the status as "try the next node".
///
/// An aggregator's duty, so the work runs on the blocking pool under the duty
/// gate (`RpcAdmission::duty_jobs`), a `503` when it and its queue are full.
/// The pool's lock is held only to copy the subcommittee's signatures out
/// (`SyncCommitteePool::snapshot_contribution`); the BLS aggregation and the
/// encoding run after it is released, so gossip inserts never wait on them.
async fn get_sync_committee_contribution(
    State(store): State<Store>,
    Extension(pool): Extension<SharedSyncCommitteePool>,
    Extension(sync_status): Extension<SyncStatusController>,
    admission: Option<Extension<RpcAdmission>>,
    query: Result<Query<ContributionQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return ApiError::BadRequest(
            "slot, subcommittee_index and beacon_block_root are required: unsigned integers \
             and a 32-byte hex root",
        )
        .into_response();
    };
    if query.subcommittee_index >= SYNC_COMMITTEE_SUBNET_COUNT as u64 {
        return ApiError::BadRequest("subcommittee_index is out of range").into_response();
    }
    let slot_fork = store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(query.slot));
    if slot_fork == ForkName::Pq {
        return ApiError::BadRequest(NO_SYNC_COMMITTEES).into_response();
    }
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("node is syncing").into_response();
    }
    if block_is_optimistic(&store, query.beacon_block_root) {
        return ApiError::ServiceUnavailable("the block is unknown or optimistic").into_response();
    }
    let encoded = RpcAdmission::of(admission)
        .duty_jobs
        .run_blocking(move || {
            // Bound on its own line, so the pool's guard is dropped here,
            // before the aggregation below.
            let snapshot = pool
                .lock()
                .expect("sync committee pool lock poisoned")
                .snapshot_contribution(
                    query.slot,
                    query.beacon_block_root,
                    query.subcommittee_index,
                );
            let data = snapshot.aggregate().ok_or(ApiError::NotFound(
                "no sync committee messages to aggregate",
            ))?;
            to_json_bytes(&ContributionResponse { data })
        })
        .await;
    match encoded {
        Ok(Ok(body)) => body_response(body.into(), crate::JSON_CONTENT_TYPE),
        Ok(Err(err)) | Err(err) => err.into_response(),
    }
}

/// `POST /eth/v1/validator/contribution_and_proofs`: signed contributions,
/// validated with the `sync_committee_contribution_and_proof` gossip rules
/// (`gossip::sync_committee`), pooled for block production, then gossiped.
/// Each one the network actor took is reported on the
/// `contribution_and_proof` event, as a gossip accept is; it is copied for
/// the event only while something listens to that topic.
///
/// Each is checked against a fresh seen cache rather than P2P's, which holds
/// what peers sent: a node never receives its own messages, so it would say
/// nothing about these, and the validator client already signs one
/// contribution per aggregator and subnet.
///
/// The checks run on the blocking pool under the API's submission gate, with
/// every signature of the batch (three per contribution) verified together
/// and the accepted contributions pooled under one lock of the pool. Each
/// failure is the one a contribution checked alone gets.
async fn post_contribution_and_proofs(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(pool): Extension<SharedSyncCommitteePool>,
    events: Option<Extension<EventBus>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = super::require_json_content_type(&headers) {
        return err.into_response();
    }
    let Ok(contributions) = serde_json::from_slice::<Vec<SignedContributionAndProof>>(&body) else {
        return ApiError::BadRequest("invalid request body").into_response();
    };
    let batch = RpcAdmission::of(admission)
        .submission_jobs
        .run_blocking(move || -> Result<Vec<Failure>, ApiError> {
            let (_head_root, state) = head(&store)?;
            refuse_at_pq(&state)?;
            let config = store.config();
            let verdicts = check_contributions(&store, &state, &config, &contributions, now_ms());
            let mut failures = Vec::new();
            let mut accepted = Vec::new();
            for (index, (signed, outcome)) in contributions.into_iter().zip(verdicts).enumerate() {
                if outcome != Outcome::Accept {
                    let slot = signed.message.contribution.slot;
                    let aggregator = signed.message.aggregator_index;
                    let reason = describe(&outcome);
                    warn!(%slot, aggregator, %reason, "Refused a submitted sync contribution");
                    failures.push(Failure {
                        index,
                        message: reason,
                    });
                    continue;
                }
                accepted.push((index, signed));
            }
            {
                let mut pool = pool.lock().expect("sync committee pool lock poisoned");
                for (_, signed) in &accepted {
                    pool.insert_contribution(signed.message.contribution.clone());
                }
            }
            let events = events.as_deref();
            for (index, signed) in accepted {
                let slot = signed.message.contribution.slot;
                let aggregator = signed.message.aggregator_index;
                let for_event =
                    copy_if_listened(events, GossipEventKind::ContributionAndProof, &signed);
                match p2p.publish_sync_committee_contribution(signed) {
                    Ok(()) => {
                        if let Some(signed) = for_event {
                            emit_accepted(events, GossipEventKind::ContributionAndProof, || {
                                GossipEvent::ContributionAndProof(Box::new(signed))
                            });
                        }
                        debug!(%slot, aggregator, "Accepted sync contribution for gossip");
                    }
                    Err(_) => failures.push(Failure {
                        index,
                        message: "the network actor is not running".to_owned(),
                    }),
                }
            }
            // In request order, as one contribution at a time would list them.
            failures.sort_by_key(|failure| failure.index);
            Ok(failures)
        })
        .await;
    match batch {
        Ok(Ok(failures)) => batch_response(
            failures,
            "some sync contributions failed validation and were not published",
        ),
        Ok(Err(err)) | Err(err) => err.into_response(),
    }
}

/// Every contribution's checks ([`contribution_cheap_checks`], then
/// [`check_contribution`] against `state`), in order, with every signature
/// of the batch verified together (`signatures::settle`). One whose checks
/// fail with its signatures unverified is checked again with each signature
/// verified where its rule stands, so each verdict is the one a contribution
/// checked alone gets.
fn check_contributions(
    store: &Store,
    state: &BeaconState,
    config: &Config,
    contributions: &[SignedContributionAndProof],
    now_ms: u64,
) -> Vec<Outcome> {
    let capacity = std::num::NonZeroUsize::MIN;
    let mut verdicts: Vec<Option<Outcome>> = contributions.iter().map(|_| None).collect();
    let mut unverified = Vec::new();
    let mut positions = Vec::new();
    for (position, signed) in contributions.iter().enumerate() {
        let seen = SeenSyncContributions::new(capacity, capacity);
        if let Err(outcome) = contribution_cheap_checks(&seen, store, signed, now_ms) {
            verdicts[position] = Some(outcome);
            continue;
        }
        match check_contribution_unverified(state, config, signed) {
            Ok(held) => {
                unverified.push(held);
                positions.push(position);
            }
            Err(_) => verdicts[position] = Some(check_contribution(state, config, signed)),
        }
    }
    for (position, verdict) in positions.into_iter().zip(signatures::settle(unverified)) {
        verdicts[position] = Some(match verdict {
            Ok(()) => Outcome::Accept,
            Err(outcome) => outcome,
        });
    }
    verdicts
        .into_iter()
        .map(|verdict| verdict.unwrap_or(Outcome::Ignore(IgnoreReason::Internal)))
        .collect()
}

/// An integer the validator client may quote or not. beacon-APIs quotes
/// every integer, and clients differ in how strictly they follow it.
#[derive(Debug, Clone, Copy)]
struct Flexible(u64);

impl<'de> Deserialize<'de> for Flexible {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = Flexible;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an unsigned integer, quoted or not")
            }
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Flexible, E> {
                Ok(Flexible(value))
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Flexible, E> {
                value.trim().parse().map(Flexible).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// One entry of `prepareSyncCommitteeSubnets`' body.
#[derive(Debug, Deserialize)]
struct SyncCommitteeSubscription {
    /// Required, and this node has no use for it: the positions say which
    /// subnets to join. Parsed rather than dropped so a missing or malformed
    /// value is still a `400`, for the whole request, before anything is
    /// joined.
    #[allow(dead_code)]
    validator_index: Flexible,
    sync_committee_indices: Vec<Flexible>,
    until_epoch: Flexible,
}

/// `POST /eth/v1/validator/sync_committee_subscriptions`: join the subnets a
/// validator's committee positions sit on, until the epoch given.
///
/// The subnet of a position is `index / SYNC_SUBCOMMITTEE_SIZE`. Entries are
/// grouped by subnet keeping the latest `until_epoch`, which is clamped to the
/// end of the next sync committee period: a longer request would keep the node
/// validating a subnet's gossip well past anything a duty lookahead can need.
/// A position outside the committee is a `400` and nothing is joined.
async fn post_sync_committee_subscriptions(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = super::require_json_content_type(&headers) {
        return err.into_response();
    }
    let Ok(subscriptions) = serde_json::from_slice::<Vec<SyncCommitteeSubscription>>(&body) else {
        return ApiError::BadRequest("invalid request body").into_response();
    };
    let wall_epoch: Epoch = compute_epoch_at_slot(wall_slot(&store));
    let clamp = (compute_sync_committee_period(wall_epoch) + 2)
        .saturating_mul(preset::epochs_per_sync_committee_period());

    let mut until_by_subnet: BTreeMap<u64, Epoch> = BTreeMap::new();
    for subscription in subscriptions {
        let until = subscription.until_epoch.0.min(clamp);
        for Flexible(position) in subscription.sync_committee_indices {
            if position >= preset::sync_committee_size() as u64 {
                return ApiError::BadRequest("sync committee index is out of range")
                    .into_response();
            }
            let subnet = position / sync_subcommittee_size() as u64;
            let held = until_by_subnet.entry(subnet).or_insert(until);
            *held = (*held).max(until);
        }
    }
    if until_by_subnet.is_empty() {
        return StatusCode::OK.into_response();
    }
    let pairs: Vec<(u64, u64)> = until_by_subnet.into_iter().collect();
    match p2p.subscribe_sync_committee_subnets(pairs) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(_) => ApiError::Internal("the network actor is not running").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::test_utils::RecordingNetwork;
    use axum::{body::Body, http::Request};
    use ethlambda_state_transition::beacon::{
        bls,
        helpers::{
            sync_committee::{
                contribution_and_proof_signing_root, is_sync_committee_aggregator,
                sync_committee_for_slot, sync_committee_message_signing_root, sync_committee_seats,
                sync_selection_proof_signing_root,
            },
            test_state::{secret_key_for, sign_for, with_signing_validators_at},
        },
    };
    use ethlambda_types::beacon::{
        config::Config,
        containers::{
            BeaconState,
            altair::{ContributionAndProof, SyncCommittee, SyncCommitteeContribution},
        },
        fork::ForkName,
        primitives::{BlsPubkey, ValidatorIndex},
        signing::compute_start_slot_at_epoch,
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    /// The registry is larger than the 64 validators the committees are drawn
    /// from, so the rest are not members.
    const VALIDATORS: usize = 80;
    const MEMBERS: usize = 64;

    struct Fixture {
        store: Store,
        state: BeaconState,
        head_root: Root,
        network: Arc<RecordingNetwork>,
        pool: SharedSyncCommitteePool,
        sync_status: SyncStatusController,
    }

    /// A fulu head in the current wall-clock epoch with real sync committees:
    /// position `p` of the current committee is validator `p % MEMBERS`, of the
    /// next one validator `(p + 1) % MEMBERS`. Each member therefore holds
    /// several seats, spread over every subnet.
    fn fixture() -> Fixture {
        let mut state = with_signing_validators_at(ForkName::Fulu, VALIDATORS);
        let committee = |shift: usize| SyncCommittee {
            pubkeys: (0..preset::sync_committee_size())
                .map(|position| {
                    let index = (position + shift) % MEMBERS;
                    BlsPubkey(secret_key_for(index).sk_to_pk().to_bytes())
                })
                .collect::<Vec<_>>()
                .try_into()
                .expect("built at the committee's exact length"),
            aggregate_pubkey: Default::default(),
        };
        let (current, next) = state.sync_committees_mut().expect("fulu has committees");
        *current = committee(0);
        *next = committee(1);
        state.apply_pending_mutations();

        let config = Config::mainnet();
        let (probe, _) = crate::test_utils::beacon_store_with_config(state.clone(), config.clone());
        let wall_epoch = compute_epoch_at_slot(wall_slot(&probe));
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot = compute_start_slot_at_epoch(wall_epoch);
        let (store, head_root) = crate::test_utils::beacon_store_with_config(state.clone(), config);
        Fixture {
            store,
            state,
            head_root,
            network: Arc::new(RecordingNetwork::default()),
            pool: SharedSyncCommitteePool::default(),
            sync_status: SyncStatusController::new(SyncStatus::Synced),
        }
    }

    /// The wall slot, once at least a second of it is left, so a request does
    /// not straddle a slot boundary.
    async fn current_slot(store: &Store) -> Slot {
        let config = store.config();
        let into_slot_ms =
            now_ms().saturating_sub(config.genesis_time_ms()) % config.slot_duration_ms;
        if into_slot_ms + 1_000 > config.slot_duration_ms {
            tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        }
        wall_slot(store)
    }

    fn app(fixture: &Fixture) -> Router {
        let network: RpcToP2PRef = fixture.network.clone();
        routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(fixture.pool.clone()))
            .layer(Extension(fixture.sync_status.clone()))
    }

    async fn send(app: Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json = if body.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        (status, json)
    }

    async fn post_json(
        fixture: &Fixture,
        uri: &str,
        body: Vec<u8>,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        send(app(fixture), request).await
    }

    async fn submit(
        fixture: &Fixture,
        messages: &[SyncCommitteeMessage],
    ) -> (StatusCode, serde_json::Value) {
        let body = serde_json::to_vec(messages).unwrap();
        post_json(fixture, "/eth/v1/beacon/pool/sync_committees", body).await
    }

    /// `validator`'s correctly signed message for `slot` over the head.
    fn message(fixture: &Fixture, validator: ValidatorIndex, slot: Slot) -> SyncCommitteeMessage {
        let signing_root = sync_committee_message_signing_root(
            &fixture.store.config(),
            fixture.state.genesis_validators_root(),
            slot,
            fixture.head_root,
        );
        SyncCommitteeMessage {
            slot,
            beacon_block_root: fixture.head_root,
            validator_index: validator,
            signature: sign_for(validator as usize, signing_root),
        }
    }

    /// Every seat `validator` holds in the committee that signs at `slot`.
    fn seats_of(fixture: &Fixture, validator: ValidatorIndex, slot: Slot) -> Vec<(u64, usize)> {
        let pubkey = fixture.state.validator(validator).unwrap().pubkey;
        let committee = sync_committee_for_slot(&fixture.state, slot).unwrap();
        sync_committee_seats(committee, &pubkey)
    }

    fn subnets_of(seats: &[(u64, usize)]) -> Vec<u64> {
        let mut subnets: Vec<u64> = seats.iter().map(|&(subnet, _)| subnet).collect();
        subnets.dedup();
        subnets
    }

    #[tokio::test]
    async fn a_valid_message_is_pooled_and_published_on_every_subnet_of_its_seats() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let message = message(&fixture, 3, slot);
        let (status, _) = submit(&fixture, std::slice::from_ref(&message)).await;
        assert_eq!(status, StatusCode::OK);

        let seats = seats_of(&fixture, 3, slot);
        let published = fixture.network.sync_messages.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, subnets_of(&seats));
        assert!(
            published[0].0.len() > 1,
            "the fixture spreads seats over subnets"
        );
        assert_eq!(published[0].1, message);

        let pool = fixture.pool.lock().unwrap();
        for &(subnet, position) in &seats {
            let held = pool
                .contribution(slot, fixture.head_root, subnet)
                .expect("the message is pooled on every subnet it sits on");
            assert!(held.aggregation_bits.get(position).unwrap());
        }
    }

    #[tokio::test]
    async fn refused_messages_are_reported_by_position_and_not_published() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let mut forged = message(&fixture, 3, slot);
        forged.signature = message(&fixture, 4, slot).signature;
        let stale = message(&fixture, 5, slot - 3);
        let outsider = message(&fixture, MEMBERS as u64 + 1, slot);

        for (refused, expected) in [
            (forged, "bad_signature"),
            (stale, "not_current_slot"),
            (outsider, "not_in_committee"),
        ] {
            let (status, json) = submit(&fixture, &[refused]).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(json["code"], 400);
            assert_eq!(json["failures"][0]["index"], 0);
            let text = json["failures"][0]["message"].as_str().unwrap();
            assert!(text.contains(expected), "{text} should name {expected}");
        }
        assert!(fixture.network.sync_messages.lock().unwrap().is_empty());
        assert!(
            fixture
                .pool
                .lock()
                .unwrap()
                .contribution(slot, fixture.head_root, 0)
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_malformed_body_is_a_400_without_failures() {
        let fixture = fixture();
        let (status, json) = post_json(
            &fixture,
            "/eth/v1/beacon/pool/sync_committees",
            b"{\"not\": \"a list\"}".to_vec(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["code"], 400);
        assert!(json.get("failures").is_none());
    }

    #[tokio::test]
    async fn a_mixed_batch_publishes_only_the_valid_entries() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let mut bad = message(&fixture, 1, slot);
        bad.signature = message(&fixture, 2, slot).signature;
        let good = message(&fixture, 6, slot);
        let (status, json) = submit(&fixture, &[bad, good.clone()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let failures = json["failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["index"], 0);
        let published = fixture.network.sync_messages.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].1, good);
    }

    async fn get_contribution(
        fixture: &Fixture,
        slot: Slot,
        subcommittee: u64,
        root: Root,
    ) -> (StatusCode, serde_json::Value) {
        let uri = format!(
            "/eth/v1/validator/sync_committee_contribution?slot={slot}&subcommittee_index={subcommittee}&beacon_block_root={root}"
        );
        send(app(fixture), Request::get(uri).body(Body::empty()).unwrap()).await
    }

    #[tokio::test]
    async fn a_contribution_is_built_from_pooled_messages_and_verifies() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let validators = [3u64, 9, 20];
        let messages: Vec<_> = validators
            .iter()
            .map(|&validator| message(&fixture, validator, slot))
            .collect();
        let (status, _) = submit(&fixture, &messages).await;
        assert_eq!(status, StatusCode::OK);

        let subnet = 1;
        let (status, json) = get_contribution(&fixture, slot, subnet, fixture.head_root).await;
        assert_eq!(status, StatusCode::OK);
        assert!(json.get("version").is_none());
        let contribution: SyncCommitteeContribution =
            serde_json::from_value(json["data"].clone()).unwrap();
        assert_eq!(contribution.slot, slot);
        assert_eq!(contribution.subcommittee_index, subnet);
        assert_eq!(contribution.beacon_block_root, fixture.head_root);

        let mut expected: Vec<usize> = validators
            .iter()
            .flat_map(|&validator| seats_of(&fixture, validator, slot))
            .filter(|&(seat_subnet, _)| seat_subnet == subnet)
            .map(|(_, position)| position)
            .collect();
        expected.sort_unstable();
        let set: Vec<usize> = (0..sync_subcommittee_size())
            .filter(|&position| contribution.aggregation_bits.get(position).unwrap())
            .collect();
        assert_eq!(set, expected);

        let committee = sync_committee_for_slot(&fixture.state, slot).unwrap();
        let participants: Vec<_> = set
            .iter()
            .map(|&position| {
                committee.pubkeys[subnet as usize * sync_subcommittee_size() + position]
            })
            .collect();
        let signing_root = sync_committee_message_signing_root(
            &fixture.store.config(),
            fixture.state.genesis_validators_root(),
            slot,
            fixture.head_root,
        );
        assert!(bls::eth_fast_aggregate_verify(
            &participants,
            signing_root,
            &contribution.signature
        ));
    }

    #[tokio::test]
    async fn a_contribution_with_nothing_pooled_is_a_404() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let (status, json) = get_contribution(&fixture, slot, 0, fixture.head_root).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], 404);
    }

    #[tokio::test]
    async fn a_contribution_for_subcommittee_four_is_a_400() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let (status, _) = get_contribution(&fixture, slot, 4, fixture.head_root).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_contribution_while_syncing_or_for_an_unknown_block_is_a_503() {
        let mut fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let (status, _) = get_contribution(&fixture, slot, 0, Root::repeat_byte(9)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        fixture.sync_status = SyncStatusController::new(SyncStatus::Syncing);
        let (status, _) = get_contribution(&fixture, slot, 0, fixture.head_root).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// A contribution from `aggregator` on `subnet`, covering the aggregator's
    /// own seats there, with every signature a real one.
    fn contribution_from(
        fixture: &Fixture,
        aggregator: ValidatorIndex,
        subnet: u64,
        slot: Slot,
    ) -> SignedContributionAndProof {
        let config = fixture.store.config();
        let gvr = fixture.state.genesis_validators_root();
        let seats: Vec<_> = seats_of(fixture, aggregator, slot)
            .into_iter()
            .filter(|&(seat_subnet, _)| seat_subnet == subnet)
            .collect();
        let mut contribution = SyncCommitteeContribution {
            slot,
            beacon_block_root: fixture.head_root,
            subcommittee_index: subnet,
            aggregation_bits: Default::default(),
            signature: Default::default(),
        };
        let message_root =
            sync_committee_message_signing_root(&config, gvr, slot, fixture.head_root);
        let signatures: Vec<_> = seats
            .iter()
            .map(|&(_, position)| {
                contribution.aggregation_bits.set(position, true).unwrap();
                sign_for(aggregator as usize, message_root)
            })
            .collect();
        contribution.signature = bls::aggregate(&signatures).unwrap();
        let selection_proof = sign_for(
            aggregator as usize,
            sync_selection_proof_signing_root(&config, gvr, slot, subnet),
        );
        let message = ContributionAndProof {
            aggregator_index: aggregator,
            contribution,
            selection_proof,
        };
        let signature = sign_for(
            aggregator as usize,
            contribution_and_proof_signing_root(&config, gvr, &message),
        );
        SignedContributionAndProof { message, signature }
    }

    /// A `(validator, subnet)` pair whose selection proof does (or does not)
    /// select it, found by search: selection is a hash of the signature.
    fn pair_where_selected(fixture: &Fixture, slot: Slot, selected: bool) -> (u64, u64) {
        let config = fixture.store.config();
        let gvr = fixture.state.genesis_validators_root();
        (0..MEMBERS as u64)
            .flat_map(|validator| {
                (0..SYNC_COMMITTEE_SUBNET_COUNT as u64).map(move |subnet| (validator, subnet))
            })
            .find(|&(validator, subnet)| {
                let proof = sign_for(
                    validator as usize,
                    sync_selection_proof_signing_root(&config, gvr, slot, subnet),
                );
                is_sync_committee_aggregator(&proof) == selected
                    && seats_of(fixture, validator, slot)
                        .iter()
                        .any(|&(seat_subnet, _)| seat_subnet == subnet)
            })
            .expect("an eighth of the pairs are selected and most are not")
    }

    async fn post_contributions(
        fixture: &Fixture,
        contributions: &[SignedContributionAndProof],
    ) -> (StatusCode, serde_json::Value) {
        let body = serde_json::to_vec(contributions).unwrap();
        post_json(fixture, "/eth/v1/validator/contribution_and_proofs", body).await
    }

    #[tokio::test]
    async fn a_valid_contribution_is_pooled_and_published() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let (aggregator, subnet) = pair_where_selected(&fixture, slot, true);
        let signed = contribution_from(&fixture, aggregator, subnet, slot);
        let (status, json) = post_contributions(&fixture, std::slice::from_ref(&signed)).await;
        assert_eq!(status, StatusCode::OK, "{json}");

        assert_eq!(
            *fixture.network.sync_contributions.lock().unwrap(),
            vec![signed.clone()]
        );
        let pooled = fixture
            .pool
            .lock()
            .unwrap()
            .contribution(slot, fixture.head_root, subnet)
            .unwrap();
        assert_eq!(
            pooled.aggregation_bits,
            signed.message.contribution.aggregation_bits
        );
    }

    /// A contribution is reported on the `contribution_and_proof` event only
    /// once it was accepted and published: of a batch holding a forgery, the
    /// valid one alone, and nothing for one the network actor did not take.
    #[tokio::test]
    async fn only_a_published_contribution_is_reported_on_the_event_stream() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let (aggregator, subnet) = pair_where_selected(&fixture, slot, true);
        let valid = contribution_from(&fixture, aggregator, subnet, slot);
        let mut forged = valid.clone();
        forged.message.contribution.signature = sign_for(0, Root::repeat_byte(1));
        let events = EventBus::new(8);
        let mut received = events.subscribe();
        let post = |contributions: Vec<SignedContributionAndProof>| {
            let app = app(&fixture).layer(Extension(events.clone()));
            let body = serde_json::to_vec(&contributions).unwrap();
            async move {
                let request = Request::post("/eth/v1/validator/contribution_and_proofs")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap();
                app.oneshot(request).await.unwrap().status()
            }
        };

        let status = post(vec![forged, valid.clone()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "the forgery is refused");
        let Ok(ethlambda_blockchain::ChainEvent::BeaconContributionAndProof(reported)) =
            received.try_recv()
        else {
            panic!("expected the contribution_and_proof event");
        };
        assert_eq!(*reported, valid);
        assert!(received.try_recv().is_err(), "the forgery is not reported");

        fixture
            .network
            .fail_publishes
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let status = post(vec![valid]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "the publish failed");
        assert!(
            received.try_recv().is_err(),
            "a contribution that never went out is not reported"
        );
    }

    #[tokio::test]
    async fn an_unselected_aggregator_and_a_forged_signature_are_refused() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;

        let (aggregator, subnet) = pair_where_selected(&fixture, slot, false);
        let unselected = contribution_from(&fixture, aggregator, subnet, slot);
        let (status, json) = post_contributions(&fixture, &[unselected]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["failures"][0]["index"], 0);
        assert!(
            json["failures"][0]["message"]
                .as_str()
                .unwrap()
                .contains("not_aggregator")
        );

        let (aggregator, subnet) = pair_where_selected(&fixture, slot, true);
        let mut forged = contribution_from(&fixture, aggregator, subnet, slot);
        forged.message.contribution.signature = sign_for(0, Root::repeat_byte(1));
        // The envelope covers the contribution, so re-sign it: only the
        // aggregate signature is wrong.
        forged.signature = sign_for(
            aggregator as usize,
            contribution_and_proof_signing_root(
                &fixture.store.config(),
                fixture.state.genesis_validators_root(),
                &forged.message,
            ),
        );
        let (status, json) = post_contributions(&fixture, &[forged]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            json["failures"][0]["message"]
                .as_str()
                .unwrap()
                .contains("aggregate_signature")
        );
        assert!(
            fixture
                .network
                .sync_contributions
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    /// A batch of messages has its signatures verified together, and each
    /// refusal is still the one a message checked alone gets, at its own
    /// index: a forged signature, a stale slot, a validator outside the
    /// committee and a signature that does not decode, around one valid
    /// message, which alone is pooled and published.
    #[tokio::test]
    async fn a_batch_of_messages_names_each_refusal_exactly() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let mut forged = message(&fixture, 3, slot);
        forged.signature = message(&fixture, 4, slot).signature;
        let stale = message(&fixture, 5, slot - 3);
        let good = message(&fixture, 6, slot);
        let outsider = message(&fixture, MEMBERS as u64 + 1, slot);
        let mut undecodable = message(&fixture, 7, slot);
        undecodable.signature = Default::default();

        let (status, json) = submit(
            &fixture,
            &[forged, stale, good.clone(), outsider, undecodable],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let failures: Vec<(u64, String)> = json["failures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|failure| {
                (
                    failure["index"].as_u64().unwrap(),
                    failure["message"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        let named: Vec<(u64, bool)> = failures
            .iter()
            .zip([
                "bad_signature",
                "not_current_slot",
                "not_in_committee",
                "bad_signature",
            ])
            .map(|((index, text), expected)| (*index, text.contains(expected)))
            .collect();
        assert_eq!(
            named,
            [(0, true), (1, true), (3, true), (4, true)],
            "{failures:?}"
        );
        let published = fixture.network.sync_messages.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].1, good);
        let subnet = seats_of(&fixture, 6, slot)[0].0;
        assert!(
            fixture
                .pool
                .lock()
                .unwrap()
                .contribution(slot, fixture.head_root, subnet)
                .is_some()
        );
    }

    /// A batch of contributions has its signatures (three each) verified
    /// together, and each refusal is the one a contribution checked alone
    /// gets: a forged aggregate signature beside a valid contribution fails
    /// alone, at its own index, naming the aggregate signature.
    #[tokio::test]
    async fn a_batch_of_contributions_refuses_each_forgery_alone() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let (aggregator, subnet) = pair_where_selected(&fixture, slot, true);
        let valid = contribution_from(&fixture, aggregator, subnet, slot);
        let mut forged = valid.clone();
        forged.message.contribution.signature = sign_for(0, Root::repeat_byte(1));
        forged.signature = sign_for(
            aggregator as usize,
            contribution_and_proof_signing_root(
                &fixture.store.config(),
                fixture.state.genesis_validators_root(),
                &forged.message,
            ),
        );
        let (status, json) = post_contributions(&fixture, &[forged, valid.clone()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let failures = json["failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["index"], 0);
        assert!(
            failures[0]["message"]
                .as_str()
                .unwrap()
                .contains("aggregate_signature")
        );
        assert_eq!(
            *fixture.network.sync_contributions.lock().unwrap(),
            vec![valid]
        );
    }

    /// The submissions are admitted through the submission gate and the
    /// contribution read through the duty gate, each a `503` when its gate is
    /// full and unaffected when the other is; a malformed body and an
    /// out-of-range subcommittee are `400`s before either.
    #[tokio::test]
    async fn submissions_and_the_contribution_read_are_admitted_through_their_gates() {
        use crate::beacon::admission::Gate;
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let message = message(&fixture, 6, slot);
        let full = || Gate::new("full", 1, 0, std::time::Duration::ZERO);
        let submissions_full = RpcAdmission {
            submission_jobs: full(),
            ..RpcAdmission::default()
        };
        let duties_full = RpcAdmission {
            duty_jobs: full(),
            ..RpcAdmission::default()
        };
        let _submission = submissions_full.submission_jobs.try_enter().unwrap();
        let _duty = duties_full.duty_jobs.try_enter().unwrap();
        let with = |admission: &RpcAdmission| app(&fixture).layer(Extension(admission.clone()));
        let post = |body: Vec<u8>, uri: &str| {
            Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };
        let messages = serde_json::to_vec(std::slice::from_ref(&message)).unwrap();
        let pool_uri = "/eth/v1/beacon/pool/sync_committees";
        let contributions_uri = "/eth/v1/validator/contribution_and_proofs";

        let (status, _) = send(with(&submissions_full), post(messages.clone(), pool_uri)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _) = send(
            with(&submissions_full),
            post(b"[]".to_vec(), contributions_uri),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _) = send(with(&submissions_full), post(b"{".to_vec(), pool_uri)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = send(with(&duties_full), post(messages, pool_uri)).await;
        assert_eq!(status, StatusCode::OK);

        let subnet = seats_of(&fixture, 6, slot)[0].0;
        let contribution_uri = |subnet: u64| {
            format!(
                "/eth/v1/validator/sync_committee_contribution?slot={slot}&subcommittee_index={subnet}&beacon_block_root={}",
                fixture.head_root
            )
        };
        let get = |uri: String| Request::get(uri).body(Body::empty()).unwrap();
        let (status, _) = send(with(&duties_full), get(contribution_uri(subnet))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _) = send(with(&duties_full), get(contribution_uri(4))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, json) = send(with(&submissions_full), get(contribution_uri(subnet))).await;
        assert_eq!(status, StatusCode::OK);

        // The typed body is the value the `json!` it replaced wrote.
        let pooled = fixture
            .pool
            .lock()
            .unwrap()
            .contribution(slot, fixture.head_root, subnet)
            .unwrap();
        assert_eq!(json, serde_json::json!({ "data": pooled }));
    }

    async fn subscribe(
        fixture: &Fixture,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        post_json(
            fixture,
            "/eth/v1/validator/sync_committee_subscriptions",
            serde_json::to_vec(&body).unwrap(),
        )
        .await
    }

    #[tokio::test]
    async fn subscriptions_group_by_subnet_keep_the_latest_epoch_and_clamp_it() {
        let fixture = fixture();
        let size = sync_subcommittee_size();
        let wall_epoch = compute_epoch_at_slot(wall_slot(&fixture.store));
        let clamp = (compute_sync_committee_period(wall_epoch) + 2)
            * preset::epochs_per_sync_committee_period();
        let body = serde_json::json!([
            { "validator_index": "1", "sync_committee_indices": ["0", (size + 5).to_string()], "until_epoch": "100" },
            { "validator_index": "2", "sync_committee_indices": ["3"], "until_epoch": "250" },
            { "validator_index": "3", "sync_committee_indices": [(3 * size).to_string()], "until_epoch": (clamp + 1000).to_string() },
        ]);
        let (status, _) = subscribe(&fixture, body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            *fixture.network.sync_subscriptions.lock().unwrap(),
            vec![(0, 250.min(clamp)), (1, 100.min(clamp)), (3, clamp)]
        );
    }

    #[tokio::test]
    async fn a_subscription_past_the_committee_is_a_400_and_joins_nothing() {
        let fixture = fixture();
        let past = preset::sync_committee_size();
        let body = serde_json::json!([
            { "validator_index": "1", "sync_committee_indices": ["0", past.to_string()], "until_epoch": "100" },
        ]);
        let (status, _) = subscribe(&fixture, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            fixture
                .network
                .sync_subscriptions
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    // -- media types, queries and required fields ----------------------------

    const POST_ROUTES: [&str; 3] = [
        "/eth/v1/beacon/pool/sync_committees",
        "/eth/v1/validator/contribution_and_proofs",
        "/eth/v1/validator/sync_committee_subscriptions",
    ];

    /// Nothing reached the network actor.
    fn published_nothing(fixture: &Fixture) -> bool {
        let network = &fixture.network;
        network.sync_messages.lock().unwrap().is_empty()
            && network.sync_contributions.lock().unwrap().is_empty()
            && network.sync_subscriptions.lock().unwrap().is_empty()
    }

    /// A response with `expected` as its status and the Beacon API's
    /// `ErrorMessage` as its body.
    fn assert_error(answer: (StatusCode, serde_json::Value), expected: StatusCode, case: &str) {
        let (status, json) = answer;
        assert_eq!(status, expected, "{case}: {json}");
        assert_eq!(json["code"], expected.as_u16(), "{case}: {json}");
        assert!(json["message"].is_string(), "{case}: {json}");
    }

    #[tokio::test]
    async fn an_accept_that_refuses_json_is_a_406_on_every_route() {
        let fixture = fixture();
        let contribution = format!(
            "/eth/v1/validator/sync_committee_contribution?slot=1&subcommittee_index=0&beacon_block_root={}",
            fixture.head_root
        );
        for accept in ["application/octet-stream", "text/html"] {
            let get = Request::get(&contribution)
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let answer = send(app(&fixture), get).await;
            assert_error(answer, StatusCode::NOT_ACCEPTABLE, accept);
            for uri in POST_ROUTES {
                let post = Request::post(uri)
                    .header("accept", accept)
                    .header("content-type", "application/json")
                    .body(Body::from("[]"))
                    .unwrap();
                let answer = send(app(&fixture), post).await;
                assert_error(
                    answer,
                    StatusCode::NOT_ACCEPTABLE,
                    &format!("{uri} {accept}"),
                );
            }
        }
        assert!(published_nothing(&fixture));
    }

    #[tokio::test]
    async fn a_body_not_sent_as_json_is_a_415_on_every_post_route() {
        let fixture = fixture();
        let subscription =
            r#"[{"validator_index": "1", "sync_committee_indices": ["0"], "until_epoch": "100"}]"#;
        for content_type in ["application/octet-stream", "text/plain"] {
            for uri in POST_ROUTES {
                let post = Request::post(uri)
                    .header("content-type", content_type)
                    .body(Body::from(subscription))
                    .unwrap();
                let answer = send(app(&fixture), post).await;
                let case = format!("{uri} {content_type}");
                assert_error(answer, StatusCode::UNSUPPORTED_MEDIA_TYPE, &case);
            }
        }
        assert!(published_nothing(&fixture));

        // JSON, with a parameter or in another letter case, and a body with no
        // `Content-Type` at all, are still read.
        for content_type in [
            Some("application/json"),
            Some("application/json; charset=utf-8"),
            Some("Application/JSON"),
            None,
        ] {
            for uri in POST_ROUTES {
                let mut post = Request::post(uri);
                if let Some(content_type) = content_type {
                    post = post.header("content-type", content_type);
                }
                let (status, json) =
                    send(app(&fixture), post.body(Body::from("[]")).unwrap()).await;
                assert_eq!(status, StatusCode::OK, "{uri} {content_type:?}: {json}");
            }
        }
        let post = Request::post("/eth/v1/validator/sync_committee_subscriptions")
            .header("content-type", "application/json; charset=utf-8")
            .body(Body::from(subscription))
            .unwrap();
        let (status, json) = send(app(&fixture), post).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            *fixture.network.sync_subscriptions.lock().unwrap(),
            vec![(0, 100)]
        );
    }

    #[tokio::test]
    async fn a_contribution_query_that_does_not_parse_is_a_json_400() {
        let fixture = fixture();
        let root = fixture.head_root;
        for query in [
            String::new(),
            format!("subcommittee_index=0&beacon_block_root={root}"),
            format!("slot=1&beacon_block_root={root}"),
            "slot=1&subcommittee_index=0".to_owned(),
            format!("slot=abc&subcommittee_index=0&beacon_block_root={root}"),
            format!("slot=-1&subcommittee_index=0&beacon_block_root={root}"),
            format!("slot=18446744073709551616&subcommittee_index=0&beacon_block_root={root}"),
            "slot=1&subcommittee_index=0&beacon_block_root=0x1234".to_owned(),
        ] {
            let uri = format!("/eth/v1/validator/sync_committee_contribution?{query}");
            let response = app(&fixture)
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let content_type = response.headers()[axum::http::header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .to_owned();
            assert!(
                content_type.starts_with("application/json"),
                "{query}: {content_type}"
            );
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json = serde_json::from_slice(&body).unwrap();
            assert_error((status, json), StatusCode::BAD_REQUEST, &query);
        }
    }

    /// `validator_index` is required and a `Uint64`: an entry without a valid
    /// one refuses the whole request before any subnet is joined, the valid
    /// entries beside it included.
    #[tokio::test]
    async fn a_subscription_without_a_valid_validator_index_joins_nothing() {
        let fixture = fixture();
        let valid =
            r#"{"validator_index": "1", "sync_committee_indices": ["0"], "until_epoch": "100"}"#;
        let rest = r#""sync_committee_indices": ["3"], "until_epoch": "100""#;
        for bad in [
            format!("{{{rest}}}"),
            format!(r#"{{"validator_index": null, {rest}}}"#),
            format!(r#"{{"validator_index": "abc", {rest}}}"#),
            format!(r#"{{"validator_index": "-1", {rest}}}"#),
            format!(r#"{{"validator_index": -1, {rest}}}"#),
            format!(r#"{{"validator_index": 1.5, {rest}}}"#),
            format!(r#"{{"validator_index": "18446744073709551616", {rest}}}"#),
            format!(r#"{{"validator_index": 18446744073709551616, {rest}}}"#),
        ] {
            let body = format!("[{valid}, {bad}]");
            let answer = post_json(
                &fixture,
                "/eth/v1/validator/sync_committee_subscriptions",
                body.clone().into_bytes(),
            )
            .await;
            assert_error(answer, StatusCode::BAD_REQUEST, &body);
        }
        assert!(published_nothing(&fixture));

        // A quoted or a bare `Uint64` is read.
        let bare =
            r#"{"validator_index": 2, "sync_committee_indices": ["3"], "until_epoch": "120"}"#;
        let answer = post_json(
            &fixture,
            "/eth/v1/validator/sync_committee_subscriptions",
            format!("[{valid}, {bare}]").into_bytes(),
        )
        .await;
        assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
        assert_eq!(
            *fixture.network.sync_subscriptions.lock().unwrap(),
            vec![(0, 120)]
        );
    }
}
