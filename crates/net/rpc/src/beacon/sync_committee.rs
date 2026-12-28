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
//! The first-valid rules (`altair/p2p-interface.md`) are judged against the
//! seen caches the pool holds, which gossip admits through as well: a message
//! or contribution admitted once, by either path, is ignored when it comes
//! again, by either. A submitted contribution refused only because one
//! admitted already holds all of its bits is answered as a success that
//! publishes nothing, though (see [`post_contribution_and_proofs`]). A request
//! goes through three steps:
//!
//! 1. Every rule but the seen caches' runs, off the pool's lock, with the
//!    request's signatures verified together.
//! 2. Under one hold of the lock and in request order, each item's seen verdict
//!    is read, then its own verdict applies, and an item that passed is
//!    admitted: its keys are seen, and it is pooled
//!    ([`SyncCommitteePool::admit_submitted_message`]). So an item refused for
//!    its signature never blocks a later valid one, and one that passed makes a
//!    later copy seen, in the same request or in another one running beside it.
//!    This node's own votes are in its pool from here on, whatever becomes of
//!    their publish: a node no peer is connected to still packs them in its
//!    blocks and serves them to its aggregators.
//! 3. With the lock released, every admitted item is published. The network
//!    actor settles each publish in the pool by gossipsub's answer, before it
//!    answers here, so this only reports the answer. An item no peer was handed
//!    is reported as failed and is owed a publish: the same item submitted
//!    again is published again, and not pooled again. So is one gossipsub
//!    refused as a duplicate of a peer's copy, unless that copy is known to
//!    have been relayed from here: it may be still, and it may never be. A
//!    message's subnets are each settled apart.
//!
//! The steps run on a task of their own, so a client that hangs up leaves them
//! to run to their end.

use std::collections::BTreeMap;
use std::sync::MutexGuard;

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::{EventBus, SyncStatusController, metrics::SyncStatus};
use ethlambda_engine::EngineClient;
use ethlambda_network_api::{
    ActorError, GossipEvent, GossipEventKind, PublishOutcome, RpcToP2PRef,
};
use ethlambda_state_transition::beacon::{
    gossip::{
        IgnoreReason, Outcome, signatures,
        sync_committee::{
            check_contribution, check_contribution_unverified, check_submitted_message,
            check_submitted_message_unverified, contribution_stateless_checks,
        },
    },
    helpers::{
        altair::compute_sync_committee_period,
        sync_committee::{sync_committee_for_slot, sync_committee_seats},
    },
    sync_committee_pool::{SharedSyncCommitteePool, SyncCommitteePool},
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
    preset,
    primitives::{Epoch, HASH_SIZE, Root, Slot},
    signing::compute_epoch_at_slot,
};
use futures_util::future::join_all;
use serde::{Deserialize, Deserializer, Serialize};
use tracing::{debug, warn};

use crate::beacon::{
    ApiError,
    admission::RpcAdmission,
    body_response, emit_accepted,
    node::wall_slot,
    to_json_bytes,
    validator::{head, require_execution_client},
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
fn failures_response(failures: Vec<Failure>, message: &'static str) -> Response {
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

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// The failure entry of an item that passed its checks and that no peer was
/// handed, for `reason`.
fn not_published(reason: impl std::fmt::Display) -> String {
    format!("not published: {reason}")
}

/// The failure entry of an item whose publish had no answer in time, for
/// `reason`: the network actor may still run it, and peers may yet get it.
fn unconfirmed(reason: impl std::fmt::Display) -> String {
    format!("publish not confirmed: {reason}")
}

/// Run a submission to its end on a task of its own, and answer with it. The
/// request's own future is dropped when its client hangs up, which must not
/// keep an item that was admitted from being published.
async fn run_to_the_end(
    submission: impl Future<Output = Result<Vec<Failure>, ApiError>> + Send + 'static,
) -> Result<Vec<Failure>, ApiError> {
    tokio::spawn(submission).await.unwrap_or_else(|err| {
        warn!(%err, "A sync committee submission stopped before its end");
        Err(ApiError::Internal("the submission was not completed"))
    })
}

/// The pool, locked.
fn locked(pool: &SharedSyncCommitteePool) -> MutexGuard<'_, SyncCommitteePool> {
    pool.lock().expect("sync committee pool lock poisoned")
}

/// `POST /eth/v1/beacon/pool/sync_committees`.
///
/// Every message is checked against the head state (the clock, the validator's
/// seats in the committee its slot names, its signature) and the pool's seen
/// cache, then pooled, and published on each subnet its validator sits on. Not
/// gated on syncing, like the attestation submission: a node that is behind
/// simply refuses what it cannot check.
///
/// The checks run on the blocking pool under the API's submission gate
/// (`RpcAdmission::submission_jobs`, a `503` when it and its queue are full),
/// with the request's signatures verified together
/// (`gossip::signatures::settle`); then each message is admitted on its subnets
/// in order under one hold of the pool's lock ([`admit_messages`]), and the
/// messages published ([`publish_messages`]). A message fails with the reason
/// of the lowest of its subnets that failed, whatever became of the others.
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
    let admission = RpcAdmission::of(admission);
    let submission = async move {
        let admitting = pool.clone();
        let admitted = admission
            .submission_jobs
            .run_blocking(move || -> Result<Vec<AdmittedMessage>, ApiError> {
                let (_head_root, state) = head(&store)?;
                let checked = check_messages(&state, &store.config(), &messages, now_ms());
                Ok(admit_messages(&mut locked(&admitting), messages, checked))
            })
            .await??;
        Ok(publish_messages(&pool, &p2p, admitted).await)
    };
    match run_to_the_end(submission).await {
        Ok(failures) => failures_response(
            failures,
            "some sync committee messages were not published on every subnet of their validator",
        ),
        Err(err) => err.into_response(),
    }
}

/// A message's `(subcommittee, position)` seats in its slot's committee.
type Seats = Vec<(u64, usize)>;

/// A message's checks, every rule but the seen cache's.
struct CheckedMessage {
    /// The subnets its validator sits on at its slot, ascending: what the seen
    /// cache is keyed by. `None` when no seat could be found for it (an
    /// unknown validator, a non-member, a period the head state cannot
    /// answer for), which its verdict then names.
    subnets: Option<Vec<u64>>,
    verdict: Result<Seats, Outcome>,
}

/// Every distinct subnet of `seats`, ascending.
fn subnets_of_seats(seats: &[(u64, usize)]) -> Vec<u64> {
    let mut subnets: Vec<u64> = seats.iter().map(|&(subnet, _)| subnet).collect();
    subnets.sort_unstable();
    subnets.dedup();
    subnets
}

/// The subnets `message`'s validator sits on at its slot, read apart from its
/// verdict: a message whose signature fails still names them, and the seen
/// cache is read before the signature counts.
///
/// `None` too for the last slot a `u64` holds: the committee that signs at a
/// slot is the one of the slot after it, and there is none.
fn claimed_subnets(state: &BeaconState, message: &SyncCommitteeMessage) -> Option<Vec<u64>> {
    message.slot.checked_add(1)?;
    let validator = state.validator(message.validator_index).ok()?;
    let committee = sync_committee_for_slot(state, message.slot).ok()?;
    let seats = sync_committee_seats(committee, &validator.pubkey);
    (!seats.is_empty()).then(|| subnets_of_seats(&seats))
}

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
) -> Vec<CheckedMessage> {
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
    messages
        .iter()
        .zip(verdicts)
        .map(|(message, verdict)| {
            let verdict = verdict.unwrap_or(Err(Outcome::Ignore(IgnoreReason::Internal)));
            let subnets = match &verdict {
                Ok(seats) => Some(subnets_of_seats(seats)),
                Err(_) => claimed_subnets(state, message),
            };
            CheckedMessage { subnets, verdict }
        })
        .collect()
}

/// A message judged on each of its subnets, and admitted on those it passed.
struct AdmittedMessage {
    message: SyncCommitteeMessage,
    /// Each subnet its validator sits on, ascending: the publish that is to
    /// put it out there where it was admitted, else why it was not.
    subnets: Vec<(u64, Result<u64, Outcome>)>,
    /// Its verdict, when no seat could be found for it and so no subnet.
    unseated: Option<Outcome>,
}

/// Judge `messages` on each of their subnets in request order, and admit each
/// where it passes, the pool's lock held throughout
/// ([`SyncCommitteePool::admit_submitted_message`]).
///
/// For each subnet, in the order the gossip rule reads its seen cache (before
/// the clock and the signature): `Ignore(AlreadySeen)` when a message from the
/// same validator for the slot was admitted there, whatever root it signs,
/// unless it is this very message and no peer has it yet; then the message's
/// own verdict. Each subnet is judged as the gossip message it is, so one
/// already seen does not keep the message off the others.
fn admit_messages(
    pool: &mut SyncCommitteePool,
    messages: Vec<SyncCommitteeMessage>,
    checked: Vec<CheckedMessage>,
) -> Vec<AdmittedMessage> {
    let admit = |(message, checked): (SyncCommitteeMessage, CheckedMessage)| {
        let (seats, verdict) = match checked.verdict {
            Ok(seats) => (seats, Ok(())),
            Err(outcome) => (Seats::new(), Err(outcome)),
        };
        let unseated = checked.subnets.is_none().then(|| verdict.err()).flatten();
        let subnets = checked.subnets.into_iter().flatten();
        let subnets = subnets
            .map(|subnet| {
                let admitted = pool.admit_submitted_message(&message, subnet, &seats, verdict);
                (subnet, admitted)
            })
            .collect();
        AdmittedMessage {
            message,
            subnets,
            unseated,
        }
    };
    messages.into_iter().zip(checked).map(admit).collect()
}

/// Publish every message on the subnets it was admitted on, and report what
/// became of it on each.
///
/// Every publish is handed to the network actor, in request order, before any
/// answer is waited for, and the answers are waited for together, so an actor
/// that stopped answering costs the request one timeout and not one per
/// message. The actor has settled each publish in the pool when its answer
/// arrives, so none is settled here but one it did not run; see
/// [`may_still_run`].
async fn publish_messages(
    pool: &SharedSyncCommitteePool,
    p2p: &RpcToP2PRef,
    admitted: Vec<AdmittedMessage>,
) -> Vec<Failure> {
    let reported = join_all(admitted.into_iter().map(|item| {
        let fresh: Vec<u64> = item
            .subnets
            .iter()
            .filter(|(_, admitted)| admitted.is_ok())
            .map(|&(subnet, _)| subnet)
            .collect();
        let publish = (!fresh.is_empty())
            .then(|| p2p.publish_sync_committee_message_reporting(fresh, item.message.clone()));
        async move {
            let answer = match publish {
                Some(publish) => publish.await,
                None => Ok(Vec::new()),
            };
            report_message(pool, item, answer)
        }
    }))
    .await;
    failures_of_items(reported)
}

/// The failures among what each item of a request came to, by position.
fn failures_of_items(items: Vec<Option<String>>) -> Vec<Failure> {
    items
        .into_iter()
        .enumerate()
        .filter_map(|(index, failed)| failed.map(|message| Failure { index, message }))
        .collect()
}

/// Whether the network actor may still run the publish `answer` is for, this
/// request having stopped waiting for it: the actor then settles it in the
/// pool when it does, and nothing else may. Any other answer may be settled
/// here, which does nothing for a publish the actor settled, as it settles
/// every one it runs before it answers. What is left is one it did not run,
/// being stopped, and one an implementation with no gossipsub answered for, as
/// a test's recorder does.
fn may_still_run<T>(answer: &Result<T, ActorError>) -> bool {
    matches!(answer, Err(ActorError::RequestTimeout))
}

/// Why a message failed, if it did, given the network actor's `answer` to its
/// publish: the reason of its lowest subnet that failed, for its seen key, its
/// own verdict or its publish alike.
fn report_message(
    pool: &SharedSyncCommitteePool,
    item: AdmittedMessage,
    answer: Result<Vec<(u64, PublishOutcome)>, ActorError>,
) -> Option<String> {
    let AdmittedMessage {
        message,
        subnets,
        unseated,
    } = item;
    let (slot, validator) = (message.slot, message.validator_index);
    let mut failure = unseated.map(|outcome| describe(&outcome));
    let mut published = Vec::new();
    for (subnet, admitted) in subnets {
        let failed = match admitted {
            Err(outcome) => Some(describe(&outcome)),
            Ok(attempt) => {
                let outcome = match &answer {
                    Ok(outcomes) => outcomes
                        .iter()
                        .find(|(answered, _)| *answered == subnet)
                        .map_or_else(
                            || PublishOutcome::Failed("the network actor left it out".to_owned()),
                            |(_, outcome)| outcome.clone(),
                        ),
                    Err(err) => PublishOutcome::Failed(err.to_string()),
                };
                let running = may_still_run(&answer);
                if !running {
                    let broadcast = !outcome.failed();
                    locked(pool).finish_message_attempt(&message, subnet, attempt, broadcast);
                }
                match outcome {
                    PublishOutcome::Published | PublishOutcome::Duplicate => {
                        published.push(subnet);
                        None
                    }
                    PublishOutcome::Failed(reason) if running => Some(unconfirmed(reason)),
                    PublishOutcome::Failed(reason) => Some(not_published(reason)),
                }
            }
        };
        failure = failure.or(failed);
    }
    if let Some(reason) = &failure {
        warn!(
            %slot, validator, %reason, ?published,
            "A submitted sync committee message was not published on every subnet"
        );
    } else {
        debug!(%slot, validator, ?published, "Published a submitted sync committee message");
    }
    failure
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
/// reads the status as "try the next node". On a node with no execution client
/// too, where no block is ever optimistic because nothing checks one
/// ([`require_execution_client`]).
///
/// An aggregator's duty, so the work runs on the blocking pool under the duty
/// gate (`RpcAdmission::duty_jobs`), a `503` when it and its queue are full.
/// The pool's lock is held only to copy the subcommittee's signatures out
/// (`SyncCommitteePool::snapshot_contribution`); the BLS aggregation and the
/// encoding run after it is released, so gossip inserts never wait on them.
async fn get_sync_committee_contribution(
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
    Extension(pool): Extension<SharedSyncCommitteePool>,
    Extension(sync_status): Extension<SyncStatusController>,
    admission: Option<Extension<RpcAdmission>>,
    query: Result<Query<ContributionQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return ApiError::BadRequestDetail(format!(
            "slot, subcommittee_index and beacon_block_root are required: unsigned integers \
             and a {HASH_SIZE}-byte hex root"
        ))
        .into_response();
    };
    if query.subcommittee_index >= SYNC_COMMITTEE_SUBNET_COUNT as u64 {
        return ApiError::BadRequest("subcommittee_index is out of range").into_response();
    }
    if let Err(err) = require_execution_client(&engine) {
        return err.into_response();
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
/// (`gossip::sync_committee`), then gossiped and pooled for block production.
/// Each one the answer reports as published is reported on the
/// `contribution_and_proof` event too ([`publish_contributions`]).
///
/// The seen rules are judged against the pool's seen caches, which gossip
/// admits through too, so one admitted here is not admitted again on gossip.
/// One admitted here is pooled whatever becomes of its publish, and while no
/// peer has it, it may be submitted again to be published again.
///
/// # A covered contribution is a success
///
/// A contribution that passes every check of its own, but whose bits one
/// already admitted holds (by gossip or by this API, in this request or an
/// earlier one), is answered as a success that publishes nothing, as
/// Lighthouse answers it. Gossip would ignore it, and every bit it carries is
/// already held, which is what its validator client asked for. That is the
/// ordinary case, not an edge one: every aggregator of a subcommittee is
/// handed much the same contribution, a peer's copy often reaches this node
/// before its own client's does, and a client that signs one contribution
/// for each of its aggregators on a subnet sends equal ones in one request
/// (Lighthouse's does). Refused, each would be a `400` the client reads as a
/// missed duty.
///
/// The cover has to be one the network has (gossip admitted it, or a peer
/// took a submission of it), or one admitted earlier in the same request,
/// whose own failure, if any, is in the same answer and makes it a `400`
/// all the same. A contribution covered only by other requests' submissions
/// that no peer has yet, still being published or owed a publish, is still
/// refused as `covered_bits`: those may never reach a peer, and a success
/// would keep its client from trying another node. That includes a copy of
/// one being published (an immediate retry after a timeout); once that
/// publish is settled as unsent, a retry publishes it again.
///
/// It stays a refusal when the contribution fails any other check, so a
/// forgery is never a success. One whose aggregator was admitted for the slot
/// and subcommittee, with bits no admitted one covers, is still refused as
/// `already_seen`.
///
/// The checks run on the blocking pool under the API's submission gate, with
/// every signature of the request (three per contribution) verified together;
/// then its items are admitted in order under one hold of the pool's lock
/// ([`admit_contributions`]) and published ([`publish_contributions`]). Each
/// failure is the one the contribution gets when submitted alone, right after
/// the items before it.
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
    let admission = RpcAdmission::of(admission);
    let events = events.map(|Extension(events)| events);
    let submission = async move {
        let admitting = pool.clone();
        let admitted = admission
            .submission_jobs
            .run_blocking(move || admit_contributions(&store, &admitting, contributions, now_ms()))
            .await??;
        Ok(publish_contributions(&pool, &p2p, events.as_ref(), admitted).await)
    };
    match run_to_the_end(submission).await {
        Ok(failures) => failures_response(
            failures,
            "some sync contributions failed validation or could not be published",
        ),
        Err(err) => err.into_response(),
    }
}

/// What became of a contribution that was not refused.
enum Admitted {
    /// Admitted: the number of the publish that is to put it out.
    Publish(u64),
    /// Valid, and covered: a contribution admitted for the same slot, root and
    /// subcommittee holds every one of its bits, and is known to the network
    /// or admitted earlier in the same request
    /// ([`SyncCommitteePool::covered_by_broadcast`]). A success that publishes
    /// nothing (see [`post_contribution_and_proofs`]).
    Covered,
}

/// A contribution judged: what it came to when it was not refused.
type AdmittedContribution = (SignedContributionAndProof, Result<Admitted, Outcome>);

/// Judge `contributions` with the clock at `now_ms` ([`check_contributions`]),
/// then admit those that pass, in request order, the pool's lock held from
/// the first to the last ([`SyncCommitteePool::admit_submitted_contribution`]).
///
/// For each, in the order the gossip rule reads its seen caches (before the
/// clock and the signatures): `Ignore(CoveredBits)` when one contribution for
/// the same slot, root and subcommittee, whoever admitted it and whether or
/// not a peer has it, holds every one of its bits, then `Ignore(AlreadySeen)`
/// when its aggregator's was for the slot and subcommittee. The very
/// contribution an earlier request admitted and no peer has yet is neither:
/// it is published again. Then its own verdict applies.
///
/// One refused for covered bits alone, its own verdict an accept, is
/// [`Admitted::Covered`] when a contribution the network has covers it, or
/// one admitted earlier in this request, whose own failure, if any, is in
/// the same answer. Covered only by other requests' submissions no peer has
/// yet, being published or owed a publish, the refusal stands: they may never
/// reach a peer, and a success would keep the client from another node.
fn admit_contributions(
    store: &Store,
    pool: &SharedSyncCommitteePool,
    contributions: Vec<SignedContributionAndProof>,
    now_ms: u64,
) -> Result<Vec<AdmittedContribution>, ApiError> {
    let (_head_root, state) = head(store)?;
    let verdicts = check_contributions(&state, &store.config(), &contributions, now_ms);
    let mut pool = locked(pool);
    let mut admitted_here = Vec::new();
    let admitted = contributions
        .into_iter()
        .zip(verdicts)
        .map(|(signed, outcome)| {
            let verdict = match outcome {
                Outcome::Accept => Ok(()),
                refused => Err(refused),
            };
            let valid = verdict.is_ok();
            let admitted = match pool.admit_submitted_contribution(&signed, verdict) {
                Ok(attempt) => {
                    admitted_here.push(signed.clone());
                    Ok(Admitted::Publish(attempt))
                }
                Err(Outcome::Ignore(IgnoreReason::CoveredBits))
                    if valid && pool.covered_by_broadcast(&signed, &admitted_here) =>
                {
                    Ok(Admitted::Covered)
                }
                Err(refused) => Err(refused),
            };
            (signed, admitted)
        })
        .collect();
    Ok(admitted)
}

/// Publish every admitted contribution and report what became of it, as
/// [`publish_messages`] does with messages.
///
/// Each one the answer does not list as failed is reported on the
/// `contribution_and_proof` event of `events`, as a gossip accept is, when
/// something listens to that topic, except one [`Admitted::Covered`], whose
/// covering contribution was reported when it was admitted, if it was. No
/// other is: not one refused, nor one whose publish failed or had no answer
/// in time, though it stays pooled. A duplicate is published only when
/// gossipsub relayed a peer's copy in its place, and gossip reports neither a
/// copy it relays for a submission nor one whose key a submission took, so a
/// contribution is reported at most once, whichever path admitted it. One
/// listed as failed that the network gets all the same, from a publish
/// answered too late or a copy relayed after the answer, is never reported.
async fn publish_contributions(
    pool: &SharedSyncCommitteePool,
    p2p: &RpcToP2PRef,
    events: Option<&EventBus>,
    admitted: Vec<AdmittedContribution>,
) -> Vec<Failure> {
    let reported = join_all(admitted.into_iter().map(|(signed, admitted)| {
        let publish = admitted.map(|admitted| match admitted {
            Admitted::Publish(attempt) => {
                let publish = p2p.publish_sync_committee_contribution_reporting(signed.clone());
                Some((attempt, publish))
            }
            Admitted::Covered => None,
        });
        async move {
            let slot = signed.message.contribution.slot;
            let aggregator = signed.message.aggregator_index;
            let reason = match publish {
                Err(outcome) => describe(&outcome),
                Ok(None) => {
                    debug!(
                        %slot, aggregator,
                        "A submitted sync contribution's bits are all held already; not publishing it"
                    );
                    return None;
                }
                Ok(Some((attempt, publish))) => {
                    let answer = publish.await;
                    let outcome = match &answer {
                        Ok(outcome) => outcome.clone(),
                        Err(err) => PublishOutcome::Failed(err.to_string()),
                    };
                    let running = may_still_run(&answer);
                    if !running {
                        let broadcast = !outcome.failed();
                        locked(pool).finish_contribution_attempt(&signed, attempt, broadcast);
                    }
                    match outcome {
                        PublishOutcome::Published | PublishOutcome::Duplicate => {
                            debug!(%slot, aggregator, "Published a submitted sync contribution");
                            emit_accepted(events, GossipEventKind::ContributionAndProof, || {
                                GossipEvent::ContributionAndProof(Box::new(signed))
                            });
                            return None;
                        }
                        PublishOutcome::Failed(reason) if running => unconfirmed(reason),
                        PublishOutcome::Failed(reason) => not_published(reason),
                    }
                }
            };
            warn!(%slot, aggregator, %reason, "Refused a submitted sync contribution");
            Some(reason)
        }
    }))
    .await;
    failures_of_items(reported)
}

/// Every contribution's checks but the seen caches'
/// ([`contribution_stateless_checks`], then [`check_contribution`] against
/// `state`), in order, with every signature of the request verified together
/// (`signatures::settle`). One whose checks fail with its signatures
/// unverified is checked again with each signature verified where its rule
/// stands, so each verdict is the one a contribution checked alone gets.
fn check_contributions(
    state: &BeaconState,
    config: &Config,
    contributions: &[SignedContributionAndProof],
    now_ms: u64,
) -> Vec<Outcome> {
    let mut verdicts: Vec<Option<Outcome>> = contributions.iter().map(|_| None).collect();
    let mut unverified = Vec::new();
    let mut positions = Vec::new();
    for (position, signed) in contributions.iter().enumerate() {
        if let Err(outcome) = contribution_stateless_checks(config, signed, now_ms) {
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
/// end of the sync committee period after the wall clock's or the head's,
/// whichever is later: a longer request would keep the node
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
    // The later of the clock and the head: duties are read off the head state,
    // so a clock behind it must not cut short what they ask for, and a head
    // behind the clock must not either.
    // Without a readable head, the clock alone.
    let head_slot = store
        .try_beacon_head()
        .ok()
        .flatten()
        .map_or(0, |(slot, _)| slot);
    let epoch: Epoch = compute_epoch_at_slot(wall_slot(&store).max(head_slot));
    let clamp = (compute_sync_committee_period(epoch) + 2)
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
    use ethlambda_network_api::RpcToP2P as _;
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
        sync_committee_pool::Handoff,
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
        fixture_at(None)
    }

    /// [`fixture`] with its head at the start of `epoch`, for a test that sets
    /// the clock itself; in the wall clock's epoch without one.
    fn fixture_at(epoch: Option<Epoch>) -> Fixture {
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
        let epoch = epoch.unwrap_or_else(|| {
            let (probe, _) =
                crate::test_utils::beacon_store_with_config(state.clone(), config.clone());
            compute_epoch_at_slot(wall_slot(&probe))
        });
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot = compute_start_slot_at_epoch(epoch);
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
        app_over(fixture, fixture.network.clone())
    }

    /// [`app`] publishing through `network` instead of the fixture's.
    fn app_over(fixture: &Fixture, network: RpcToP2PRef) -> Router {
        app_with_engine(fixture, network, crate::test_utils::idle_engine())
    }

    /// [`app_over`] with the execution client named, `None` for a node run
    /// without one.
    fn app_with_engine(
        fixture: &Fixture,
        network: RpcToP2PRef,
        engine: Option<EngineClient>,
    ) -> Router {
        routes()
            .with_state(fixture.store.clone())
            .layer(Extension(engine))
            .layer(Extension(network))
            .layer(Extension(fixture.pool.clone()))
            .layer(Extension(fixture.sync_status.clone()))
    }

    /// A [`RecordingNetwork`] whose sync committee publishes end otherwise
    /// than published. It records what went out, or was a duplicate.
    #[derive(Default)]
    struct FlakyNetwork {
        inner: RecordingNetwork,
        /// While set, the network actor has stopped.
        failing: std::sync::atomic::AtomicBool,
        /// What gossipsub does with a message on these subnets.
        on_subnets: std::sync::Mutex<BTreeMap<u64, PublishOutcome>>,
        /// What gossipsub does with a contribution, when not taken.
        on_contributions: std::sync::Mutex<Option<PublishOutcome>>,
        /// When set, the next message's answer comes from here instead.
        held_answer: std::sync::Mutex<Option<HeldAnswer>>,
        /// How long an answer from there is waited for, as the request to the
        /// network actor is, when set.
        wait: std::sync::Mutex<Option<std::time::Duration>>,
    }

    type HeldAnswer = tokio::sync::oneshot::Receiver<Vec<(u64, PublishOutcome)>>;

    fn no_peers() -> PublishOutcome {
        PublishOutcome::Failed("NoPeersSubscribedToTopic".to_string())
    }

    impl FlakyNetwork {
        fn refuse_if_failing(&self) -> Result<(), spawned_concurrency::error::ActorError> {
            if self.failing.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(spawned_concurrency::error::ActorError::ActorStopped);
            }
            Ok(())
        }

        /// What became of a message on each of `subnet_ids`, recording it for
        /// those it did not fail on.
        fn answer(
            &self,
            subnet_ids: Vec<u64>,
            message: SyncCommitteeMessage,
        ) -> Result<Vec<(u64, PublishOutcome)>, spawned_concurrency::error::ActorError> {
            self.refuse_if_failing()?;
            let on_subnets = self.on_subnets.lock().unwrap().clone();
            let outcome_on = |subnet: u64| {
                let outcome = on_subnets.get(&subnet).cloned();
                (subnet, outcome.unwrap_or(PublishOutcome::Published))
            };
            let outcomes: Vec<_> = subnet_ids.into_iter().map(outcome_on).collect();
            let taken: Vec<u64> = outcomes
                .iter()
                .filter(|(_, outcome)| !outcome.failed())
                .map(|&(subnet, _)| subnet)
                .collect();
            if !taken.is_empty() {
                self.inner.publish_sync_committee_message(taken, message)?;
            }
            Ok(outcomes)
        }
    }

    impl ethlambda_network_api::RpcToP2P for FlakyNetwork {
        fn publish_beacon_attestation(
            &self,
            subnet_id: u64,
            attestation: ethlambda_types::beacon::containers::electra::SingleAttestation,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner
                .publish_beacon_attestation(subnet_id, attestation)
        }

        fn publish_beacon_aggregate(
            &self,
            aggregate: ethlambda_types::beacon::containers::SignedAggregateAndProof,
            attesting_indices: Vec<ValidatorIndex>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner
                .publish_beacon_aggregate(aggregate, attesting_indices)
        }

        fn publish_beacon_operation(
            &self,
            operation: ethlambda_types::beacon::operation::BeaconOperation,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner.publish_beacon_operation(operation)
        }

        fn subscribe_attestation_subnets(
            &self,
            subnets: Vec<(u64, u64)>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner.subscribe_attestation_subnets(subnets)
        }

        fn publish_sync_committee_message(
            &self,
            subnet_ids: Vec<u64>,
            message: SyncCommitteeMessage,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.refuse_if_failing()?;
            self.inner
                .publish_sync_committee_message(subnet_ids, message)
        }

        fn publish_sync_committee_message_reporting(
            &self,
            subnet_ids: Vec<u64>,
            message: SyncCommitteeMessage,
        ) -> spawned_concurrency::Response<Vec<(u64, PublishOutcome)>> {
            let answered = self.answer(subnet_ids, message);
            let wait = *self.wait.lock().unwrap();
            match (self.held_answer.lock().unwrap().take(), wait) {
                (Some(held), Some(wait)) => {
                    spawned_concurrency::Response::from_with_timeout(Ok(held), wait)
                }
                (Some(held), None) => spawned_concurrency::Response::from(Ok(held)),
                (None, _) => spawned_concurrency::Response::ready(answered),
            }
        }

        fn publish_sync_committee_contribution(
            &self,
            contribution: SignedContributionAndProof,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.refuse_if_failing()?;
            self.inner.publish_sync_committee_contribution(contribution)
        }

        fn publish_sync_committee_contribution_reporting(
            &self,
            contribution: SignedContributionAndProof,
        ) -> spawned_concurrency::Response<PublishOutcome> {
            let outcome = self.on_contributions.lock().unwrap().clone();
            let outcome = outcome.unwrap_or(PublishOutcome::Published);
            let recorded = if outcome.failed() {
                self.refuse_if_failing()
            } else {
                self.publish_sync_committee_contribution(contribution)
            };
            spawned_concurrency::Response::ready(recorded.map(|()| outcome))
        }

        fn subscribe_sync_committee_subnets(
            &self,
            subnets: Vec<(u64, u64)>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner.subscribe_sync_committee_subnets(subnets)
        }

        fn publish_beacon_block(
            &self,
            block: ethlambda_types::beacon::containers::SignedBeaconBlock,
            sidecars: Vec<ethlambda_types::beacon::containers::DataColumnSidecar>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner.publish_beacon_block(block, sidecars)
        }

        fn publish_execution_payload_envelope(
            &self,
            envelope: Box<
                ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadEnvelope,
            >,
            sidecars: Vec<ethlambda_types::beacon::containers::DataColumnSidecar>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner
                .publish_execution_payload_envelope(envelope, sidecars)
        }

        fn publish_execution_payload_bid(
            &self,
            bid: ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadBid,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner.publish_execution_payload_bid(bid)
        }

        fn publish_proposer_preferences(
            &self,
            preferences: ethlambda_types::beacon::containers::gloas::SignedProposerPreferences,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner.publish_proposer_preferences(preferences)
        }

        fn publish_payload_attestation_message(
            &self,
            message: ethlambda_types::beacon::containers::gloas::PayloadAttestationMessage,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.inner.publish_payload_attestation_message(message)
        }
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

    /// [`submit`], publishing through `network`.
    async fn submit_over(
        fixture: &Fixture,
        network: &Arc<FlakyNetwork>,
        messages: &[SyncCommitteeMessage],
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::post("/eth/v1/beacon/pool/sync_committees")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(messages).unwrap()))
            .unwrap();
        send(app_over(fixture, network.clone()), request).await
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
        message_over(fixture, validator, slot, fixture.head_root)
    }

    /// `validator`'s correctly signed message for `slot` over `root`.
    fn message_over(
        fixture: &Fixture,
        validator: ValidatorIndex,
        slot: Slot,
        root: Root,
    ) -> SyncCommitteeMessage {
        let signing_root = sync_committee_message_signing_root(
            &fixture.store.config(),
            fixture.state.genesis_validators_root(),
            slot,
            root,
        );
        SyncCommitteeMessage {
            slot,
            beacon_block_root: root,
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

    /// The last slot a `u64` holds has no slot after it, whose committee would
    /// sign at it. A message for it names no subnet and keeps the clock's
    /// verdict. Checked against a head in the first committee period, where a
    /// slot after it that wrapped to zero would find its committee.
    #[tokio::test]
    async fn a_message_for_the_last_slot_keeps_the_clocks_verdict() {
        let fixture = fixture();
        let mut state = fixture.state.clone();
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot = 0;
        let last = message(&fixture, 3, u64::MAX);
        assert_eq!(claimed_subnets(&state, &last), None);
        let config = fixture.store.config();
        let checked = check_messages(&state, &config, std::slice::from_ref(&last), now_ms());
        let not_current = Outcome::Ignore(IgnoreReason::NotCurrentSlot);
        assert_eq!(checked[0].verdict, Err(not_current));
        assert_eq!(checked[0].subnets, None);

        let (status, json) = submit(&fixture, &[last]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(failures_of(&json), vec![(0, describe(&not_current))]);
        assert!(published_nothing(&fixture));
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

    /// No block is optimistic on a node with no execution client, since nothing
    /// checks one, so the optimistic rule alone would hand an aggregator a
    /// contribution over a payload nobody validated. A request that names no
    /// contribution is still the caller's mistake there.
    #[tokio::test]
    async fn a_contribution_without_an_execution_client_is_a_503() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let (status, _) = submit(&fixture, &[message(&fixture, 3, slot)]).await;
        assert_eq!(status, StatusCode::OK);
        let (subcommittee, _) = seats_of(&fixture, 3, slot)[0];
        let ask = async |engine: Option<EngineClient>, subcommittee: u64| {
            let uri = format!(
                "/eth/v1/validator/sync_committee_contribution?slot={slot}&subcommittee_index={subcommittee}&beacon_block_root={}",
                fixture.head_root
            );
            let app = app_with_engine(&fixture, fixture.network.clone(), engine);
            send(app, Request::get(uri).body(Body::empty()).unwrap()).await
        };

        let (status, json) = ask(crate::test_utils::idle_engine(), subcommittee).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let (status, json) = ask(None, subcommittee).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            json["message"],
            "no execution client configured to validate payloads with"
        );
        let (status, _) = ask(None, 4).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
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
        let positions: Vec<usize> = seats_of(fixture, aggregator, slot)
            .into_iter()
            .filter(|&(seat_subnet, _)| seat_subnet == subnet)
            .map(|(_, position)| position)
            .collect();
        contribution_over(fixture, aggregator, subnet, slot, &positions)
    }

    /// The member sitting at `position` of `subnet`'s subcommittee in the
    /// committee that signs at `slot`.
    fn holder(fixture: &Fixture, subnet: u64, position: usize, slot: Slot) -> ValidatorIndex {
        let committee = sync_committee_for_slot(&fixture.state, slot).unwrap();
        let pubkey = committee.pubkeys[subnet as usize * sync_subcommittee_size() + position];
        (0..MEMBERS as u64)
            .find(|&validator| fixture.state.validator(validator).unwrap().pubkey == pubkey)
            .expect("every seat belongs to a member")
    }

    /// A contribution from `aggregator` on `subnet` with exactly `positions`
    /// set, each signed by the member sitting there, and every signature a
    /// real one.
    fn contribution_over(
        fixture: &Fixture,
        aggregator: ValidatorIndex,
        subnet: u64,
        slot: Slot,
        positions: &[usize],
    ) -> SignedContributionAndProof {
        let config = fixture.store.config();
        let gvr = fixture.state.genesis_validators_root();
        let mut contribution = SyncCommitteeContribution {
            slot,
            beacon_block_root: fixture.head_root,
            subcommittee_index: subnet,
            aggregation_bits: Default::default(),
            signature: Default::default(),
        };
        let message_root =
            sync_committee_message_signing_root(&config, gvr, slot, fixture.head_root);
        let signatures: Vec<_> = positions
            .iter()
            .map(|&position| {
                contribution.aggregation_bits.set(position, true).unwrap();
                sign_for(
                    holder(fixture, subnet, position, slot) as usize,
                    message_root,
                )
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
    /// once its publish went out: never one refused for its signature, nor
    /// one whose publish failed, though it is pooled and owed a publish, nor a
    /// copy its own bits cover, answered as a success. The one whose publish
    /// failed is reported when it is submitted again and goes out, once.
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
            let request = Request::post("/eth/v1/validator/contribution_and_proofs")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&contributions).unwrap()))
                .unwrap();
            send(app, request)
        };
        let stop_actor = |stopped: bool| {
            fixture
                .network
                .fail_publishes
                .store(stopped, std::sync::atomic::Ordering::Relaxed)
        };

        stop_actor(true);
        let (status, json) = post(vec![forged, valid.clone()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let failures = failures_of(&json);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert_eq!(failures[0].0, 0, "{failures:?}");
        assert_eq!(failures[1], (1, not_published("Actor stopped")));
        assert!(
            fixture
                .pool
                .lock()
                .unwrap()
                .holds_unbroadcast_contribution(&valid)
        );
        assert!(received.try_recv().is_err(), "nothing went out");

        stop_actor(false);
        let (status, json) = post(vec![valid.clone()]).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let Ok(ethlambda_blockchain::ChainEvent::BeaconContributionAndProof(reported)) =
            received.try_recv()
        else {
            panic!("expected the contribution_and_proof event");
        };
        assert_eq!(*reported, valid);
        assert!(received.try_recv().is_err(), "it is reported once");

        let (status, json) = post(vec![valid.clone()]).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(
            received.try_recv().is_err(),
            "a covered copy is not reported"
        );
        assert_eq!(
            *fixture.network.sync_contributions.lock().unwrap(),
            vec![valid],
            "nor published again"
        );
    }

    /// One request holding a valid contribution and a forgery of it, with the
    /// network actor publishing, fails for the forgery alone: the valid one
    /// is still published and reported on the `contribution_and_proof` event
    /// once, and the forgery is not reported. Sent first, the forgery is
    /// refused for its signature; sent after the valid one, as seen, the
    /// valid one's bits covering its own.
    #[tokio::test]
    async fn a_valid_contribution_beside_a_forgery_is_published_and_reported() {
        let covered_bits = describe(&Outcome::Ignore(IgnoreReason::CoveredBits));
        let forged_signature = describe(&Outcome::Reject(
            ethlambda_state_transition::beacon::gossip::RejectReason::AggregatorSignature,
        ));
        for (forged_at, reason) in [(1, covered_bits), (0, forged_signature)] {
            let fixture = fixture();
            let slot = current_slot(&fixture.store).await;
            let (aggregator, subnet) = pair_where_selected(&fixture, slot, true);
            let valid = contribution_from(&fixture, aggregator, subnet, slot);
            let mut forged = valid.clone();
            forged.message.contribution.signature = sign_for(0, Root::repeat_byte(1));
            let mut contributions = vec![valid.clone()];
            contributions.insert(forged_at as usize, forged);
            let events = EventBus::new(8);
            let mut received = events.subscribe();
            let app = app(&fixture).layer(Extension(events.clone()));
            let request = Request::post("/eth/v1/validator/contribution_and_proofs")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&contributions).unwrap()))
                .unwrap();

            let (status, json) = send(app, request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
            assert_eq!(failures_of(&json), [(forged_at, reason)]);
            assert_eq!(
                *fixture.network.sync_contributions.lock().unwrap(),
                vec![valid.clone()]
            );
            let Ok(ethlambda_blockchain::ChainEvent::BeaconContributionAndProof(reported)) =
                received.try_recv()
            else {
                panic!("expected the contribution_and_proof event");
            };
            assert_eq!(*reported, valid);
            assert!(received.try_recv().is_err(), "the forgery is not reported");
        }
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

    /// A clock still in the period before the head's does not cut short a
    /// subscription for the period after the head's, which the head state's
    /// duties already name.
    #[tokio::test]
    async fn a_clock_behind_the_head_does_not_cut_a_subscription_short() {
        let period = preset::epochs_per_sync_committee_period();
        let probe = fixture();
        let wall_epoch = compute_epoch_at_slot(wall_slot(&probe.store));
        let head_period = compute_sync_committee_period(wall_epoch) + 1;
        let fixture = fixture_at(Some(head_period * period));
        let until = (head_period + 2) * period;
        let body = serde_json::json!([
            { "validator_index": "1", "sync_committee_indices": ["0"], "until_epoch": until.to_string() },
        ]);
        let (status, _) = subscribe(&fixture, body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            *fixture.network.sync_subscriptions.lock().unwrap(),
            vec![(0, until)]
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

    // -- the seen caches and the order of admission --------------------------

    /// Each failure's `(index, message)`, in the order the response lists them.
    fn failures_of(json: &serde_json::Value) -> Vec<(u64, String)> {
        json["failures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|failure| {
                (
                    failure["index"].as_u64().unwrap(),
                    failure["message"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    /// The validators whose messages the fixture's network published.
    fn published_validators(fixture: &Fixture) -> Vec<ValidatorIndex> {
        let published = fixture.network.sync_messages.lock().unwrap();
        published
            .iter()
            .map(|(_, message)| message.validator_index)
            .collect()
    }

    /// Whether the pool holds a message from `validator` at any of its seats
    /// on `subnet`, for `slot` and `root`.
    fn pooled_on(
        fixture: &Fixture,
        validator: ValidatorIndex,
        slot: Slot,
        root: Root,
        subnet: u64,
    ) -> bool {
        let Some(held) = fixture
            .pool
            .lock()
            .unwrap()
            .contribution(slot, root, subnet)
        else {
            return false;
        };
        seats_of(fixture, validator, slot)
            .iter()
            .filter(|&&(seat_subnet, _)| seat_subnet == subnet)
            .any(|&(_, position)| held.aggregation_bits.get(position).unwrap())
    }

    #[tokio::test]
    async fn a_message_with_a_bad_signature_never_blocks_a_valid_copy_after_it() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let good = message(&fixture, 3, slot);
        let mut forged = good.clone();
        forged.signature = message(&fixture, 4, slot).signature;

        let (status, json) = submit(&fixture, &[forged, good.clone()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let failures = failures_of(&json);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].0, 0);
        assert!(failures[0].1.contains("bad_signature"), "{failures:?}");
        assert_eq!(published_validators(&fixture), vec![3]);
        assert_eq!(fixture.network.sync_messages.lock().unwrap()[0].1, good);
    }

    #[tokio::test]
    async fn a_copy_after_an_admitted_message_is_seen_even_with_a_bad_signature() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let good = message(&fixture, 3, slot);
        let mut forged = good.clone();
        forged.signature = message(&fixture, 4, slot).signature;

        let (status, json) = submit(&fixture, &[good, forged]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let failures = failures_of(&json);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].0, 1);
        assert!(failures[0].1.contains("already_seen"), "{failures:?}");
        assert_eq!(published_validators(&fixture), vec![3]);
    }

    /// The seen key is `(slot, validator, subnet)`: a second message from the
    /// same validator for the same slot over another root is ignored, and
    /// neither published nor pooled.
    #[tokio::test]
    async fn another_root_from_the_same_validator_and_slot_is_seen() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let other_root = Root::repeat_byte(0x42);
        let first = message(&fixture, 3, slot);
        let second = message_over(&fixture, 3, slot, other_root);

        let (status, json) = submit(&fixture, &[first, second]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let failures = failures_of(&json);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].0, 1);
        assert!(failures[0].1.contains("already_seen"), "{failures:?}");
        assert_eq!(published_validators(&fixture), vec![3]);
        for subnet in 0..SYNC_COMMITTEE_SUBNET_COUNT as u64 {
            assert!(!pooled_on(&fixture, 3, slot, other_root, subnet));
        }
    }

    #[tokio::test]
    async fn a_message_is_admitted_once_across_requests_and_concurrent_copies() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let first = message(&fixture, 3, slot);
        let (status, _) = submit(&fixture, std::slice::from_ref(&first)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, json) = submit(&fixture, std::slice::from_ref(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(failures_of(&json)[0].1.contains("already_seen"), "{json}");
        assert_eq!(published_validators(&fixture), vec![3]);

        // Two requests carrying the same message at once.
        let second = message(&fixture, 5, slot);
        let ((status_a, _), (status_b, _)) = tokio::join!(
            submit(&fixture, std::slice::from_ref(&second)),
            submit(&fixture, std::slice::from_ref(&second))
        );
        let mut statuses = [status_a, status_b];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::BAD_REQUEST]);
        assert_eq!(published_validators(&fixture), vec![3, 5]);
    }

    /// A validator's subnets are judged one by one: one already admitted
    /// (here by gossip, which claims through the same pool) is skipped, the
    /// others are published and pooled, and the message is still listed as
    /// failed.
    #[tokio::test]
    async fn a_message_seen_on_one_subnet_is_admitted_on_its_others() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let subnets = subnets_of(&seats_of(&fixture, 3, slot));
        assert!(subnets.len() > 1, "the fixture spreads seats over subnets");
        let gossiped = subnets[0];
        assert!(
            fixture
                .pool
                .lock()
                .unwrap()
                .claim_message(slot, 3, gossiped)
        );

        let (status, json) = submit(&fixture, &[message(&fixture, 3, slot)]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let failures = failures_of(&json);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].0, 0);
        assert!(failures[0].1.contains("already_seen"), "{failures:?}");

        let published = fixture.network.sync_messages.lock().unwrap().clone();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, subnets[1..].to_vec());
        assert!(!pooled_on(&fixture, 3, slot, fixture.head_root, gossiped));
        for &subnet in &subnets[1..] {
            assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
        }
    }

    /// Every subnet of a message is judged as the gossip message it is, in
    /// ascending order, and the message fails with the first reason found: the
    /// lowest subnet's that failed, whether for its seen key, the signature or
    /// its publish. The subnets that passed are published whatever the others
    /// did, and only they are admitted.
    #[tokio::test]
    async fn a_message_fails_with_the_reason_of_its_lowest_failed_subnet() {
        let already_seen = describe(&Outcome::Ignore(IgnoreReason::AlreadySeen));
        let bad_signature = describe(&Outcome::Reject(
            ethlambda_state_transition::beacon::gossip::RejectReason::BadSignature,
        ));
        let unheard = not_published("NoPeersSubscribedToTopic");
        // Per case: the subnets seen before, the ones no peer is on, whether
        // the signature is forged, the failure and the subnets published.
        for (seen, peerless, forged, expected, published) in [
            (vec![0], vec![], true, Some(&already_seen), vec![]),
            (vec![3], vec![], true, Some(&bad_signature), vec![]),
            (vec![0, 1, 2, 3], vec![], true, Some(&already_seen), vec![]),
            (vec![3], vec![], false, Some(&already_seen), vec![0, 1, 2]),
            (vec![0], vec![], false, Some(&already_seen), vec![1, 2, 3]),
            (vec![3], vec![0], false, Some(&unheard), vec![1, 2]),
            (vec![0], vec![3], false, Some(&already_seen), vec![1, 2]),
            (vec![], vec![1, 2], false, Some(&unheard), vec![0, 3]),
            (vec![], vec![], false, None, vec![0, 1, 2, 3]),
        ] {
            let case = format!("seen {seen:?}, no peer on {peerless:?}, forged {forged}");
            let fixture = fixture();
            let slot = current_slot(&fixture.store).await;
            let subnets = subnets_of(&seats_of(&fixture, 3, slot));
            assert_eq!(subnets, [0, 1, 2, 3], "the fixture spreads every member");
            let network = Arc::new(FlakyNetwork::default());
            for &subnet in &seen {
                assert!(fixture.pool.lock().unwrap().claim_message(slot, 3, subnet));
            }
            let peerless_outcomes = peerless.iter().map(|&subnet| (subnet, no_peers()));
            network.on_subnets.lock().unwrap().extend(peerless_outcomes);
            let mut submitted = message(&fixture, 3, slot);
            if forged {
                submitted.signature = message(&fixture, 4, slot).signature;
            }

            let requested = std::slice::from_ref(&submitted);
            let (status, json) = submit_over(&fixture, &network, requested).await;

            if let Some(expected) = expected {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{case}");
                assert_eq!(failures_of(&json), [(0, expected.clone())], "{case}");
            } else {
                assert_eq!(status, StatusCode::OK, "{case}: {json}");
            }
            let recorded = network.inner.sync_messages.lock().unwrap().clone();
            let sent: Vec<u64> = recorded.into_iter().flat_map(|(on, _)| on).collect();
            assert_eq!(sent, published, "{case}");
            for subnet in subnets {
                // Admitted and pooled where it passed, whatever became of its
                // publish there, which no peer took on the peerless ones.
                let admitted = !forged && !seen.contains(&subnet);
                let pool = fixture.pool.lock().unwrap();
                let taken = admitted || seen.contains(&subnet);
                assert_eq!(pool.message_seen(slot, 3, subnet), taken, "{case}");
                let unbroadcast = pool.holds_unbroadcast_message(&submitted, subnet);
                let owed = admitted && peerless.contains(&subnet);
                assert_eq!(unbroadcast, owed, "{case}");
                drop(pool);
                let pooled = pooled_on(&fixture, 3, slot, fixture.head_root, subnet);
                assert_eq!(pooled, admitted, "{case}");
            }
        }
    }

    /// Gossipsub's refusal arrives after the request's checks are done and its
    /// message pooled. It is owed a publish on the subnet it failed on, and a
    /// retry publishes it there and nowhere else; the retry is answered as what
    /// it is, a message already seen on the others. Then nothing is left to
    /// publish.
    #[tokio::test]
    async fn a_message_that_failed_on_one_subnet_is_retried_there() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let network = Arc::new(FlakyNetwork::default());
        let message = [message(&fixture, 3, slot)];
        network.on_subnets.lock().unwrap().insert(2, no_peers());

        let (status, json) = submit_over(&fixture, &network, &message).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let unheard = not_published("NoPeersSubscribedToTopic");
        assert_eq!(failures_of(&json), [(0, unheard)]);
        for subnet in 0..4 {
            assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
        }

        network.on_subnets.lock().unwrap().clear();
        let already_seen = describe(&Outcome::Ignore(IgnoreReason::AlreadySeen));
        for _ in 0..2 {
            let (status, json) = submit_over(&fixture, &network, &message).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(failures_of(&json), [(0, already_seen.clone())]);
        }
        let recorded = network.inner.sync_messages.lock().unwrap().clone();
        let sent: Vec<_> = recorded.into_iter().map(|(subnets, _)| subnets).collect();
        assert_eq!(sent, [vec![0, 1, 3], vec![2]]);
        for subnet in 0..4 {
            assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
        }
    }

    /// The network actor answers with a duplicate only for a message it knows
    /// it sent, or relayed a peer's copy of while the message was on its way to
    /// be published. That is no failure.
    #[tokio::test]
    async fn a_message_gossipsub_already_has_is_admitted() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let network = Arc::new(FlakyNetwork::default());
        let duplicate = (0..4).map(|subnet| (subnet, PublishOutcome::Duplicate));
        network.on_subnets.lock().unwrap().extend(duplicate);
        let (status, json) = submit_over(&fixture, &network, &[message(&fixture, 3, slot)]).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        for subnet in 0..4 {
            assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
        }
    }

    /// Gossipsub refuses a message as a duplicate of a peer's copy that was
    /// ignored before the request came, so no relay of it is ever confirmed.
    /// The network actor settles that as no broadcast and answers with a
    /// failure, and so does the request: a `400`, each time the message is
    /// submitted, with the message pooled and still owed its publish. Once a
    /// copy's relay is confirmed on every subnet, it is a message already seen
    /// and is not published again.
    #[tokio::test]
    async fn a_message_refused_as_a_duplicate_is_a_failure_until_a_copy_is_relayed() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let network = Arc::new(FlakyNetwork::default());
        let message = [message(&fixture, 3, slot)];
        let reason = "refused as a duplicate";
        let owed = || {
            let pool = fixture.pool.lock().unwrap();
            (0..4)
                .map(|subnet| pool.holds_unbroadcast_message(&message[0], subnet))
                .collect::<Vec<_>>()
        };
        for _ in 0..2 {
            let (answer, held) = tokio::sync::oneshot::channel();
            *network.held_answer.lock().unwrap() = Some(held);
            let network_actor = async {
                while network.held_answer.lock().unwrap().is_some() {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                let mut pool = fixture.pool.lock().unwrap();
                let outcomes = (0..4_u64).map(|subnet| {
                    let message_id = subnet.to_le_bytes();
                    let duplicate = Handoff::Duplicate {
                        message_id: &message_id,
                    };
                    assert!(!pool.settle_message_publish(&message[0], subnet, duplicate));
                    (subnet, PublishOutcome::Failed(reason.to_string()))
                });
                answer.send(outcomes.collect()).expect("waited for");
            };
            let submitted = submit_over(&fixture, &network, &message);
            let ((status, json), ()) = tokio::join!(submitted, network_actor);
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(failures_of(&json), [(0, not_published(reason))]);
            assert_eq!(owed(), [true; 4]);
            for subnet in 0..4 {
                assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
            }
        }
        assert_eq!(network.inner.sync_messages.lock().unwrap().len(), 2);

        {
            let mut pool = fixture.pool.lock().unwrap();
            for subnet in 0..4_u64 {
                let copy = subnet.to_le_bytes();
                let submitted = pool.take_duplicate_relay(&copy).expect("awaited");
                pool.confirm_relay(&copy, &submitted);
            }
        }
        assert_eq!(owed(), [false; 4]);
        let (status, json) = submit_over(&fixture, &network, &message).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let already_seen = describe(&Outcome::Ignore(IgnoreReason::AlreadySeen));
        assert_eq!(failures_of(&json), [(0, already_seen)]);
        assert_eq!(network.inner.sync_messages.lock().unwrap().len(), 2);
    }

    /// While a message is being published it is pooled and held against other
    /// requests, with the pool's lock free; and a client that hangs up
    /// meanwhile leaves its publish to run to its end all the same.
    #[tokio::test]
    async fn a_message_in_flight_is_held_and_settled_after_its_client_hangs_up() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let network = Arc::new(FlakyNetwork::default());
        let (answer, held) = tokio::sync::oneshot::channel();
        *network.held_answer.lock().unwrap() = Some(held);
        let message = [message(&fixture, 3, slot)];

        let in_flight = || network.held_answer.lock().unwrap().is_none();
        {
            let first = submit_over(&fixture, &network, &message);
            let published = async {
                while !in_flight() {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            };
            tokio::select! {
                _ = first => panic!("answered before its publish was"),
                () = published => {}
            }
            // The request is dropped here, as its client hanging up does.
        }
        let (status, json) = submit_over(&fixture, &network, &message).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let already_seen = describe(&Outcome::Ignore(IgnoreReason::AlreadySeen));
        assert_eq!(failures_of(&json), [(0, already_seen)]);
        assert_eq!(network.inner.sync_messages.lock().unwrap().len(), 1);
        for subnet in 0..4 {
            assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
        }

        let outcomes = (0..4).map(|subnet| (subnet, PublishOutcome::Published));
        answer.send(outcomes.collect()).expect("still waited for");
        let unbroadcast = || {
            let pool = fixture.pool.lock().unwrap();
            pool.holds_unbroadcast_message(&message[0], 3)
        };
        let settled = async {
            while unbroadcast() {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), settled)
            .await
            .expect("the submission runs to its end");
        for subnet in 0..4 {
            assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
        }
    }

    /// Gossip and the Beacon API admit through the same seen cache: a message
    /// gossip claimed on every subnet is refused here, and one admitted here
    /// is one gossip can no longer claim.
    #[tokio::test]
    async fn gossip_and_the_api_admit_a_message_exactly_once() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        for subnet in subnets_of(&seats_of(&fixture, 3, slot)) {
            assert!(fixture.pool.lock().unwrap().claim_message(slot, 3, subnet));
        }
        let (status, json) = submit(&fixture, &[message(&fixture, 3, slot)]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(failures_of(&json)[0].1.contains("already_seen"), "{json}");
        assert!(published_nothing(&fixture));

        let submitted = message(&fixture, 5, slot);
        let (status, _) = submit(&fixture, std::slice::from_ref(&submitted)).await;
        assert_eq!(status, StatusCode::OK);
        let mut pool = fixture.pool.lock().unwrap();
        for subnet in subnets_of(&seats_of(&fixture, 5, slot)) {
            assert!(!pool.claim_message(slot, 5, subnet));
        }
    }

    /// A publish no network actor runs leaves the message pooled and owed one,
    /// so the same message submitted again is published, and not pooled again.
    #[tokio::test]
    async fn a_message_the_network_actor_refused_is_published_on_retry() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let network = Arc::new(FlakyNetwork::default());
        network
            .failing
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let message = [message(&fixture, 3, slot)];

        let (status, json) = submit_over(&fixture, &network, &message).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(failures_of(&json), [(0, not_published("Actor stopped"))]);
        assert!(network.inner.sync_messages.lock().unwrap().is_empty());
        let subnets = subnets_of(&seats_of(&fixture, 3, slot));
        for &subnet in &subnets {
            assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
            let pool = fixture.pool.lock().unwrap();
            assert!(pool.message_seen(slot, 3, subnet));
            assert!(pool.holds_unbroadcast_message(&message[0], subnet));
        }

        network
            .failing
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let (status, json) = submit_over(&fixture, &network, &message).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(network.inner.sync_messages.lock().unwrap().len(), 1);
        for &subnet in &subnets {
            assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
        }
    }

    /// The positions set on `subnet` in what the pool offers for `slot` and
    /// `root`.
    fn positions_on(fixture: &Fixture, slot: Slot, root: Root, subnet: u64) -> Vec<usize> {
        let held = fixture
            .pool
            .lock()
            .unwrap()
            .contribution(slot, root, subnet);
        held.map_or_else(Vec::new, |held| {
            (0..sync_subcommittee_size())
                .filter(|&position| held.aggregation_bits.get(position).unwrap())
                .collect()
        })
    }

    /// The positions `validator` sits at on `subnet` at `slot`.
    fn seats_on(
        fixture: &Fixture,
        validator: ValidatorIndex,
        slot: Slot,
        subnet: u64,
    ) -> Vec<usize> {
        seats_of(fixture, validator, slot)
            .into_iter()
            .filter(|&(seat_subnet, _)| seat_subnet == subnet)
            .map(|(_, position)| position)
            .collect()
    }

    /// A node with no peer on any sync committee topic, as a single-node devnet
    /// is, still uses the votes its own validators submit: the request says
    /// they were not published, and the contribution endpoint serves them and
    /// block production packs them all the same.
    #[tokio::test]
    async fn an_isolated_node_serves_and_packs_the_messages_it_could_not_publish() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let network = Arc::new(FlakyNetwork::default());
        let peerless = (0..4).map(|subnet| (subnet, no_peers()));
        network.on_subnets.lock().unwrap().extend(peerless);
        let validators = [3u64, 9];
        let messages: Vec<_> = validators
            .iter()
            .map(|&validator| message(&fixture, validator, slot))
            .collect();

        let (status, json) = submit_over(&fixture, &network, &messages).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let unheard = not_published("NoPeersSubscribedToTopic");
        assert_eq!(failures_of(&json), [(0, unheard.clone()), (1, unheard)]);
        assert!(network.inner.sync_messages.lock().unwrap().is_empty());

        for subnet in 0..4 {
            let mut expected: Vec<usize> = validators
                .iter()
                .flat_map(|&validator| seats_on(&fixture, validator, slot, subnet))
                .collect();
            expected.sort_unstable();
            let (status, json) = get_contribution(&fixture, slot, subnet, fixture.head_root).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            let served = positions_on(&fixture, slot, fixture.head_root, subnet);
            assert_eq!(served, expected);
            let bits = json["data"]["aggregation_bits"].as_str().unwrap();
            assert!(
                bits.trim_start_matches("0x")
                    .chars()
                    .any(|digit| digit != '0')
            );
        }

        // What a block at the next slot over this head reads.
        let packed = fixture
            .pool
            .lock()
            .unwrap()
            .sync_aggregate(slot, fixture.head_root)
            .expect("the node's own votes");
        let committee = sync_committee_for_slot(&fixture.state, slot).unwrap();
        let pubkeys: Vec<BlsPubkey> = (0..preset::sync_committee_size())
            .filter(|&position| packed.sync_committee_bits.get(position).unwrap())
            .map(|position| committee.pubkeys[position])
            .collect();
        let held: usize = validators
            .iter()
            .map(|&validator| seats_of(&fixture, validator, slot).len())
            .sum();
        assert_eq!(pubkeys.len(), held);
        let signing_root = sync_committee_message_signing_root(
            &fixture.store.config(),
            fixture.state.genesis_validators_root(),
            slot,
            fixture.head_root,
        );
        assert!(bls::eth_fast_aggregate_verify(
            &pubkeys,
            signing_root,
            &packed.sync_committee_signature
        ));
    }

    /// Submitted again once a peer is on its topics, a message no peer was
    /// there to take is published on them and pooled once; with a peer holding
    /// it, it is seen, and published no more.
    #[tokio::test]
    async fn a_message_no_peer_took_is_published_once_a_peer_joins_and_pooled_once() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let network = Arc::new(FlakyNetwork::default());
        let peerless = (0..4).map(|subnet| (subnet, no_peers()));
        network.on_subnets.lock().unwrap().extend(peerless);
        let message = [message(&fixture, 3, slot)];
        let pooled = || -> Vec<Vec<usize>> {
            (0..4)
                .map(|subnet| positions_on(&fixture, slot, fixture.head_root, subnet))
                .collect()
        };
        let seats: Vec<Vec<usize>> = (0..4)
            .map(|subnet| seats_on(&fixture, 3, slot, subnet))
            .collect();

        let (status, _) = submit_over(&fixture, &network, &message).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(pooled(), seats);

        network.on_subnets.lock().unwrap().clear();
        let (status, json) = submit_over(&fixture, &network, &message).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(pooled(), seats);
        let published = network.inner.sync_messages.lock().unwrap().clone();
        assert_eq!(published, [(vec![0, 1, 2, 3], message[0].clone())]);

        let (status, json) = submit_over(&fixture, &network, &message).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let already_seen = describe(&Outcome::Ignore(IgnoreReason::AlreadySeen));
        assert_eq!(failures_of(&json), [(0, already_seen)]);
        assert_eq!(network.inner.sync_messages.lock().unwrap().len(), 1);
        assert_eq!(pooled(), seats);
    }

    /// A message no peer took keeps its key: one over another root is refused,
    /// not published and not pooled, and leaves it as it was, owed its
    /// publish.
    #[tokio::test]
    async fn a_message_over_another_root_never_replaces_one_no_peer_took() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let other_root = Root::repeat_byte(0x42);
        let network = Arc::new(FlakyNetwork::default());
        let peerless = (0..4).map(|subnet| (subnet, no_peers()));
        network.on_subnets.lock().unwrap().extend(peerless);

        let first = message(&fixture, 3, slot);
        let second = message_over(&fixture, 3, slot, other_root);
        let (status, _) = submit_over(&fixture, &network, std::slice::from_ref(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        network.on_subnets.lock().unwrap().clear();
        let (status, json) = submit_over(&fixture, &network, &[second]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let already_seen = describe(&Outcome::Ignore(IgnoreReason::AlreadySeen));
        assert_eq!(failures_of(&json), [(0, already_seen)]);
        assert!(network.inner.sync_messages.lock().unwrap().is_empty());
        for subnet in 0..4 {
            assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
            assert!(!pooled_on(&fixture, 3, slot, other_root, subnet));
            let pool = fixture.pool.lock().unwrap();
            assert!(pool.holds_unbroadcast_message(&first, subnet));
        }
    }

    /// A contribution no peer took keeps its aggregator and its mask: a larger
    /// one from the same aggregator is refused, not published and not pooled,
    /// and leaves it as it was, owed its publish.
    #[tokio::test]
    async fn a_larger_contribution_never_replaces_one_no_peer_took() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let network = Arc::new(FlakyNetwork::default());
        *network.on_contributions.lock().unwrap() = Some(no_peers());
        let already_seen = describe(&Outcome::Ignore(IgnoreReason::AlreadySeen));

        let (aggregator, subnet) = pair_where_selected(&fixture, slot, true);
        let held = contribution_over(&fixture, aggregator, subnet, slot, &[0]);
        let larger = contribution_over(&fixture, aggregator, subnet, slot, &[0, 1]);
        let post = |signed: &SignedContributionAndProof| {
            let body = serde_json::to_vec(std::slice::from_ref(signed)).unwrap();
            let request = Request::post("/eth/v1/validator/contribution_and_proofs")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            send(app_over(&fixture, network.clone()), request)
        };
        let (status, _) = post(&held).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        *network.on_contributions.lock().unwrap() = None;
        let (status, json) = post(&larger).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(failures_of(&json), [(0, already_seen)]);
        assert!(network.inner.sync_contributions.lock().unwrap().is_empty());
        let pool = fixture.pool.lock().unwrap();
        assert_eq!(
            pool.contribution(slot, fixture.head_root, subnet).as_ref(),
            Some(&held.message.contribution)
        );
        assert!(pool.holds_unbroadcast_contribution(&held));
    }

    /// A request that stops waiting for its publish answers that it was not
    /// confirmed, and touches nothing the network actor still has in hand: the
    /// message stays pooled and held off from a second publish until the actor
    /// settles the first, with what the swarm did with it.
    #[tokio::test]
    async fn a_request_that_stops_waiting_leaves_its_publish_to_the_network_actor() {
        let already_seen = describe(&Outcome::Ignore(IgnoreReason::AlreadySeen));
        for sent in [true, false] {
            let fixture = fixture();
            let slot = current_slot(&fixture.store).await;
            let network = Arc::new(FlakyNetwork::default());
            let (_answer, held) = tokio::sync::oneshot::channel();
            *network.held_answer.lock().unwrap() = Some(held);
            *network.wait.lock().unwrap() = Some(std::time::Duration::from_millis(50));
            let message = [message(&fixture, 3, slot)];

            let (status, json) = submit_over(&fixture, &network, &message).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let timed_out = unconfirmed("Request to Actor timed out");
            assert_eq!(failures_of(&json), [(0, timed_out)]);
            let (status, json) = submit_over(&fixture, &network, &message).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(failures_of(&json), [(0, already_seen.clone())]);
            for subnet in 0..4 {
                assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
            }

            // The swarm answers the actor, which settles each subnet.
            for subnet in 0..4 {
                let handoff = if sent {
                    Handoff::Sent { message_id: b"id" }
                } else {
                    Handoff::Unsent
                };
                let mut pool = fixture.pool.lock().unwrap();
                assert_eq!(
                    pool.settle_message_publish(&message[0], subnet, handoff),
                    sent
                );
            }
            *network.held_answer.lock().unwrap() = None;
            let recorded = network.inner.sync_messages.lock().unwrap().len();
            let (status, json) = submit_over(&fixture, &network, &message).await;
            let published = network.inner.sync_messages.lock().unwrap().len() - recorded;
            if sent {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(failures_of(&json), [(0, already_seen.clone())]);
                assert_eq!(published, 0);
            } else {
                assert_eq!(status, StatusCode::OK, "{json}");
                assert_eq!(published, 1);
            }
            for subnet in 0..4 {
                assert!(pooled_on(&fixture, 3, slot, fixture.head_root, subnet));
            }
        }
    }

    /// A fixture whose head is at the start of fulu's first epoch, and a slot
    /// of that epoch with a subnet two of whose members are selected to
    /// aggregate. The head, the keys and the slots looked through are all
    /// fixed, so every run finds the same ones; the wall clock has no part in
    /// it, and [`submit_contributions`] judges at that slot.
    struct TwoAggregators {
        fixture: Fixture,
        slot: Slot,
        subnet: u64,
        first: ValidatorIndex,
        second: ValidatorIndex,
    }

    fn two_aggregators() -> TwoAggregators {
        let epoch = Config::mainnet().fulu_fork_epoch;
        let fixture = fixture_at(Some(epoch));
        let config = fixture.store.config();
        let gvr = fixture.state.genesis_validators_root();
        let selected_on = |slot, subnet| -> Vec<ValidatorIndex> {
            let sits_there = |validator| {
                seats_of(&fixture, validator, slot)
                    .iter()
                    .any(|&(seat_subnet, _)| seat_subnet == subnet)
            };
            let selection_root = sync_selection_proof_signing_root(&config, gvr, slot, subnet);
            (0..MEMBERS as u64)
                .filter(|&validator| sits_there(validator))
                .filter(|&validator| {
                    is_sync_committee_aggregator(&sign_for(validator as usize, selection_root))
                })
                .take(2)
                .collect()
        };
        let first_slot = compute_start_slot_at_epoch(epoch);
        let (slot, subnet, selected) = (first_slot..first_slot + preset::slots_per_epoch())
            .flat_map(|slot| {
                (0..SYNC_COMMITTEE_SUBNET_COUNT as u64).map(move |subnet| (slot, subnet))
            })
            .map(|(slot, subnet)| (slot, subnet, selected_on(slot, subnet)))
            .find(|(_, _, selected)| selected.len() == 2)
            .expect("the fixed keys select two members of one subnet within the epoch");
        TwoAggregators {
            slot,
            subnet,
            first: selected[0],
            second: selected[1],
            fixture,
        }
    }

    /// Settle `contributions` as the endpoint does, with the clock half a
    /// second into `slot`: each failure's index and message.
    fn submit_contributions(
        fixture: &Fixture,
        slot: Slot,
        contributions: &[SignedContributionAndProof],
    ) -> Vec<(usize, String)> {
        let config = fixture.store.config();
        let now_ms = config.genesis_time_ms() + slot * config.slot_duration_ms + 500;
        let network: RpcToP2PRef = fixture.network.clone();
        let admitted = admit_contributions(
            &fixture.store,
            &fixture.pool,
            contributions.to_vec(),
            now_ms,
        )
        .unwrap_or_else(|_| panic!("the head is readable"));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the runtime builds")
            .block_on(publish_contributions(
                &fixture.pool,
                &network,
                None,
                admitted,
            ))
            .into_iter()
            .map(|failure| (failure.index, failure.message))
            .collect()
    }

    /// The validators whose contributions the fixture's network published,
    /// with the positions each set.
    fn published_contributions(fixture: &Fixture) -> Vec<(ValidatorIndex, Vec<usize>)> {
        fixture
            .network
            .sync_contributions
            .lock()
            .unwrap()
            .iter()
            .map(|signed| {
                let bits = &signed.message.contribution.aggregation_bits;
                let positions = (0..sync_subcommittee_size())
                    .filter(|&position| bits.get(position).unwrap())
                    .collect();
                (signed.message.aggregator_index, positions)
            })
            .collect()
    }

    #[tokio::test]
    async fn a_copy_after_an_admitted_contribution_is_seen_even_with_a_bad_signature() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let (aggregator, subnet) = pair_where_selected(&fixture, slot, true);
        let valid = contribution_from(&fixture, aggregator, subnet, slot);
        let mut forged = valid.clone();
        forged.signature = sign_for(0, Root::repeat_byte(1));

        let (status, json) = post_contributions(&fixture, &[valid.clone(), forged]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let failures = failures_of(&json);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].0, 1);
        assert!(failures[0].1.contains("covered_bits"), "{failures:?}");
        assert_eq!(
            *fixture.network.sync_contributions.lock().unwrap(),
            vec![valid]
        );
    }

    /// The two seen rules, in order, judged on one request from two
    /// aggregators of one subnet: equal bits and a strict subset of an admitted
    /// mask are covered, answered as successes and not published; a mask
    /// neither covered nor covering is admitted, masks never being merged; a
    /// larger mask from an aggregator already admitted is `already_seen`.
    #[test]
    fn covered_masks_succeed_seen_aggregators_fail_and_incomparable_masks_are_admitted() {
        let two = two_aggregators();
        let over = |aggregator, positions: &[usize]| {
            contribution_over(&two.fixture, aggregator, two.subnet, two.slot, positions)
        };
        let submissions = [
            over(two.first, &[0, 1]),
            over(two.second, &[0, 1]),
            over(two.second, &[1]),
            over(two.second, &[2]),
            over(two.first, &[0, 1, 2]),
        ];
        let already_seen = describe(&Outcome::Ignore(IgnoreReason::AlreadySeen));
        assert_eq!(
            submit_contributions(&two.fixture, two.slot, &submissions),
            [(4, already_seen)]
        );
        assert_eq!(
            published_contributions(&two.fixture),
            vec![(two.first, vec![0, 1]), (two.second, vec![2])]
        );
    }

    /// A contribution submitted again once a peer has it is a success that
    /// publishes nothing. Of two requests carrying the same contribution at
    /// once, one publishes it, and the other succeeds after that publish, or
    /// fails as covered while it is still running.
    #[test]
    fn a_contribution_is_admitted_once_across_requests_and_concurrent_copies() {
        let two = two_aggregators();
        let over = |aggregator, positions: &[usize]| {
            contribution_over(&two.fixture, aggregator, two.subnet, two.slot, positions)
        };
        let submit = |signed: &SignedContributionAndProof| {
            submit_contributions(&two.fixture, two.slot, std::slice::from_ref(signed))
        };
        let covered_bits = describe(&Outcome::Ignore(IgnoreReason::CoveredBits));
        let one = over(two.first, &[0]);
        assert_eq!(submit(&one), []);
        assert_eq!(submit(&one), []);

        // Two requests carrying the same contribution at once.
        let other = over(two.second, &[3]);
        let mut answers = std::thread::scope(|scope| {
            let requests = [(); 2].map(|()| scope.spawn(|| submit(&other)));
            requests.map(|request| request.join().unwrap())
        });
        answers.sort();
        assert_eq!(answers[0], [], "{answers:?}");
        let second_ok = answers[1].is_empty() || answers[1] == [(0, covered_bits)];
        assert!(second_ok, "{answers:?}");
        assert_eq!(
            published_contributions(&two.fixture),
            vec![(two.first, vec![0]), (two.second, vec![3])]
        );
    }

    /// A copy of a contribution another request is still publishing is not
    /// answered as a success: that publish may yet fail. Once it is settled as
    /// unsent, the copy publishes it again; once a peer has it, the copy is a
    /// success that publishes nothing.
    #[test]
    fn a_copy_of_a_contribution_still_being_published_fails_as_covered() {
        let two = two_aggregators();
        let signed = contribution_over(&two.fixture, two.first, two.subnet, two.slot, &[0, 1]);
        let submit = || submit_contributions(&two.fixture, two.slot, std::slice::from_ref(&signed));
        let attempt = two
            .fixture
            .pool
            .lock()
            .unwrap()
            .admit_submitted_contribution(&signed, Ok(()))
            .expect("the first copy is admitted");

        let covered_bits = describe(&Outcome::Ignore(IgnoreReason::CoveredBits));
        assert_eq!(submit(), [(0, covered_bits)]);
        assert!(published_nothing(&two.fixture));

        let mut pool = two.fixture.pool.lock().unwrap();
        pool.finish_contribution_attempt(&signed, attempt, false);
        drop(pool);
        assert_eq!(submit(), []);
        assert_eq!(
            published_contributions(&two.fixture),
            vec![(two.first, vec![0, 1])]
        );
        assert!(
            !two.fixture
                .pool
                .lock()
                .unwrap()
                .holds_unbroadcast_contribution(&signed)
        );

        assert_eq!(submit(), []);
        assert_eq!(published_contributions(&two.fixture).len(), 1);
    }

    /// A contribution covered by one admitted earlier in its own request is a
    /// success, even when that one's publish fails: the failure is in the same
    /// answer. Covered only by another request's that no peer has yet, it is
    /// refused as covered, so its client can try another node, and nothing is
    /// published. Once a peer has the covering one, it is a success.
    #[test]
    fn a_contribution_covered_only_by_an_unbroadcast_one_fails_until_a_peer_has_it() {
        let two = two_aggregators();
        let over = |aggregator, positions: &[usize]| {
            contribution_over(&two.fixture, aggregator, two.subnet, two.slot, positions)
        };
        let submit = |signed: &[SignedContributionAndProof]| {
            submit_contributions(&two.fixture, two.slot, signed)
        };
        let stop_actor = |stopped: bool| {
            two.fixture
                .network
                .fail_publishes
                .store(stopped, std::sync::atomic::Ordering::Relaxed)
        };
        let held = over(two.first, &[0, 1]);
        let covered = over(two.second, &[0]);

        stop_actor(true);
        let both = [held.clone(), covered.clone()];
        assert_eq!(submit(&both), [(0, not_published("Actor stopped"))]);
        stop_actor(false);
        assert!(
            two.fixture
                .pool
                .lock()
                .unwrap()
                .holds_unbroadcast_contribution(&held)
        );

        let covered_bits = describe(&Outcome::Ignore(IgnoreReason::CoveredBits));
        let alone = std::slice::from_ref(&covered);
        assert_eq!(submit(alone), [(0, covered_bits)]);
        assert!(published_nothing(&two.fixture));

        assert_eq!(submit(std::slice::from_ref(&held)), []);
        assert_eq!(submit(alone), []);
        assert_eq!(
            published_contributions(&two.fixture),
            vec![(two.first, vec![0, 1])]
        );
    }

    /// Gossip and the Beacon API admit through the same seen caches: a
    /// contribution gossip claimed is not admitted again here, but answered as
    /// a success that publishes nothing (the node already holds its bits), and
    /// one admitted here is one gossip can no longer claim.
    #[test]
    fn gossip_and_the_api_admit_a_contribution_exactly_once() {
        let two = two_aggregators();
        let over = |aggregator, positions: &[usize]| {
            contribution_over(&two.fixture, aggregator, two.subnet, two.slot, positions)
        };
        let covered = Outcome::Ignore(IgnoreReason::CoveredBits);
        let gossiped = over(two.first, &[0, 1]);
        let claimed = two
            .fixture
            .pool
            .lock()
            .unwrap()
            .claim_contribution(&gossiped);
        assert_eq!(claimed, Ok(()));
        assert_eq!(
            submit_contributions(&two.fixture, two.slot, std::slice::from_ref(&gossiped)),
            []
        );
        assert!(published_nothing(&two.fixture));
        // A forgery of it is still refused, as seen, the seen rules coming
        // before its signature, and is no success.
        let mut forged = gossiped.clone();
        forged.signature = sign_for(0, Root::repeat_byte(1));
        assert_eq!(
            submit_contributions(&two.fixture, two.slot, std::slice::from_ref(&forged)),
            [(0, describe(&covered))]
        );
        assert!(published_nothing(&two.fixture));

        let submitted = over(two.second, &[2]);
        assert_eq!(
            submit_contributions(&two.fixture, two.slot, std::slice::from_ref(&submitted)),
            []
        );
        let mut pool = two.fixture.pool.lock().unwrap();
        assert_eq!(pool.claim_contribution(&submitted), Err(covered));
    }

    /// A contribution whose publish failed, for a stopped actor or for a topic
    /// with no peer on it, is pooled all the same and owed a publish, and the
    /// same one submitted again is published. It is reported on the
    /// `contribution_and_proof` event then and only then, also when gossipsub
    /// answers with a duplicate of a peer's copy it relayed in its place, a
    /// copy gossip does not report.
    #[tokio::test]
    async fn a_contribution_no_peer_got_is_published_on_retry() {
        let fixture = fixture();
        let slot = current_slot(&fixture.store).await;
        let (aggregator, subnet) = pair_where_selected(&fixture, slot, true);
        let signed = contribution_from(&fixture, aggregator, subnet, slot);
        let network = Arc::new(FlakyNetwork::default());
        let events = EventBus::new(8);
        let mut received = events.subscribe();
        let app = || app_over(&fixture, network.clone()).layer(Extension(events.clone()));
        let body = || {
            Request::post("/eth/v1/validator/contribution_and_proofs")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(std::slice::from_ref(&signed)).unwrap(),
                ))
                .unwrap()
        };

        for (stopped, reason) in [(true, "Actor stopped"), (false, "NoPeersSubscribedToTopic")] {
            network
                .failing
                .store(stopped, std::sync::atomic::Ordering::Relaxed);
            *network.on_contributions.lock().unwrap() = (!stopped).then(no_peers);
            let (status, json) = send(app(), body()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(failures_of(&json), [(0, not_published(reason))]);
            assert!(received.try_recv().is_err(), "{reason}: nothing went out");
            let pool = fixture.pool.lock().unwrap();
            assert!(pool.holds_unbroadcast_contribution(&signed));
            assert_eq!(
                pool.contribution(slot, fixture.head_root, subnet).as_ref(),
                Some(&signed.message.contribution)
            );
        }

        *network.on_contributions.lock().unwrap() = Some(PublishOutcome::Duplicate);
        let (status, json) = send(app(), body()).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let Ok(ethlambda_blockchain::ChainEvent::BeaconContributionAndProof(reported)) =
            received.try_recv()
        else {
            panic!("expected the contribution_and_proof event");
        };
        assert_eq!(*reported, signed);
        assert!(received.try_recv().is_err(), "it is reported once");
        assert_eq!(
            *network.inner.sync_contributions.lock().unwrap(),
            vec![signed.clone()]
        );
        let pool = fixture.pool.lock().unwrap();
        assert!(!pool.holds_unbroadcast_contribution(&signed));
        assert_eq!(
            pool.contribution(slot, fixture.head_root, subnet).as_ref(),
            Some(&signed.message.contribution)
        );
    }
}
