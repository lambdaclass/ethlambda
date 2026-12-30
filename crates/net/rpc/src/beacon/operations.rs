//! The operation pool endpoints: how a validator client or an operator hands
//! this node a slashing, a voluntary exit or a BLS-to-execution change, and
//! how either reads the pool back.
//!
//! | Route | GET | POST |
//! |---|---|---|
//! | `/eth/v1/beacon/pool/proposer_slashings` | pool list | one `ProposerSlashing` |
//! | `/eth/v2/beacon/pool/attester_slashings` | pool list, with `version` and `Eth-Consensus-Version` | one electra `AttesterSlashing` |
//! | `/eth/v1/beacon/pool/voluntary_exits` | pool list | one `SignedVoluntaryExit` |
//! | `/eth/v1/beacon/pool/bls_to_execution_changes` | pool list | array of `SignedBLSToExecutionChange` |
//!
//! These are the operation pool routes `ethereum/beacon-APIs` specifies for
//! the forks this node serves. The v1 attester slashings route is omitted:
//! the specification (`ethereum/beacon-APIs@9341b5ce`) lists only v2, and
//! from electra on only electra-shaped slashings exist, which v1's phase0
//! container cannot carry.
//!
//! At PQ the two slashing routes take PQ's containers, signed with leanXMSS,
//! and the exit and BLS change routes refuse everything: exits are execution
//! requests at PQ and BLS credentials no longer exist. The pool lists serve
//! the fork of the wall clock.
//!
//! A POSTed operation is checked with the same rules gossip applies to a
//! peer's (`gossip::operations::validate`), on the blocking pool under the
//! API's submission gate. Gossip's first-per-validator rule holds across this API's
//! own requests through the [`SubmissionLedger`] (the node's gossip seen set
//! holds what peers sent, and a node never receives its own messages). An
//! operation already in the pool is a success that publishes nothing. A
//! different one under a key the pool holds (gossip delivered another
//! proposer slashing of the proposer, exit or BLS change for the validator),
//! or an attester slashing whose every validator the pool has seen slashed
//! (by slashings gossip or this API delivered, held or since pruned), is a
//! `400`, `ignore: already_seen`, and is never published: gossip would
//! ignore it. A valid
//! one is published, and only once the publish was handed to the network actor
//! is it pooled for block production, recorded and reported (see
//! `beacon::submissions`): a failed publish leaves nothing behind, so a retry
//! is published afresh. The last of those checks, the publish and the pooling
//! happen under the pool's lock, which gossip pools under too, so an
//! operation gossip delivers while this one is checked is seen before the
//! publish. An operation the pool has no room for (attester slashings have a
//! byte budget) is a `503` before it is published, likewise leaving nothing
//! behind. A retry of one published here and since pruned from the pool is
//! checked again and pooled, never republished, or a `503` while the pool is
//! full. Validating first is not optional: a peer that relays invalid
//! operations has its gossipsub score cut.
//!
//! A published attester slashing also reaches this node's fork choice: the
//! network actor hands it to the chain actor, which runs
//! `on_attester_slashing` on it, as it does for one accepted from gossip.
//! Nothing here touches fork choice itself.
//!
//! While EIP-8560 applies (the wall clock is at or past
//! `ATTESTER_SLASHINGS_DISABLED_EPOCH` and before Izar, and the node
//! runs without `--disable-eip-8560`), a POSTed attester slashing is a `400`,
//! `ignore: attester_slashings_disabled`, before any other check: it is
//! neither pooled, published, reported on the event stream nor handed to fork
//! choice, as gossip ignores one. From Izar on they are taken again.
//!
//! `POST /eth/v2/beacon/pool/attester_slashings` requires
//! `Eth-Consensus-Version` (electra, fulu, gloas, heze or izar), as the Beacon
//! API does.
//!
//! Every route answers JSON only, so an `Accept` that refuses it is a `406`,
//! and every `POST` reads a JSON body only, so another `Content-Type` is a
//! `415`.

use axum::{
    Extension, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_blockchain::EventBus;
use ethlambda_network_api::{GossipEvent, GossipEventKind, RpcToP2PRef};
use ethlambda_state_transition::beacon::gossip::{
    IgnoreReason, Outcome,
    operations::{SeenOperations, attester_slashings_disabled, validate},
};
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    containers::{capella::SignedBLSToExecutionChange, electra, pq, shared},
    fork::ForkName,
    operation::BeaconOperation,
    signing::compute_epoch_at_slot,
};
use serde::de::DeserializeOwned;
use tracing::{debug, warn};

use crate::beacon::{
    ApiError,
    admission::RpcAdmission,
    bids::require_consensus_version,
    copy_if_listened, emit_accepted,
    pool::{Failure, batch_response},
    submissions::{OperationClaim, Reservation, SubmissionLedger},
};
use crate::shared::content::with_consensus_version;

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route(
            "/eth/v1/beacon/pool/proposer_slashings",
            get(get_proposer_slashings).post(post_proposer_slashing),
        )
        .route(
            "/eth/v2/beacon/pool/attester_slashings",
            get(get_attester_slashings).post(post_attester_slashing),
        )
        .route(
            "/eth/v1/beacon/pool/voluntary_exits",
            get(get_voluntary_exits).post(post_voluntary_exit),
        )
        .route(
            "/eth/v1/beacon/pool/bls_to_execution_changes",
            get(get_bls_to_execution_changes).post(post_bls_to_execution_changes),
        )
        .route_layer(axum::middleware::from_fn(super::json_only))
}

/// The fork of the wall clock's current epoch, the Beacon API's "active
/// consensus version".
fn wall_clock_fork(store: &Store) -> ForkName {
    store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(crate::beacon::node::wall_slot(store)))
}

async fn get_proposer_slashings(State(store): State<Store>) -> Response {
    let data = if wall_clock_fork(&store) == ForkName::Pq {
        serde_json::to_value(store.operation_pool().pq_proposer_slashings())
    } else {
        serde_json::to_value(store.operation_pool().proposer_slashings())
    };
    let Ok(data) = data else {
        return ApiError::Internal("serializing the pool failed").into_response();
    };
    crate::json_response(serde_json::json!({ "data": data }))
}

/// The pool's attester slashings, versioned by the fork of the wall clock's
/// current epoch, as the Beacon API's "active consensus version" means. The
/// head's fork lags the clock at a fork boundary whose block is late or
/// missing, and a validator client would then decode the list as the wrong
/// fork's container.
///
/// The pool holds electra-shaped slashings. Their JSON is the same for every
/// fork up to heze (the containers differ only in the SSZ list bound of the
/// attesting indices), so no conversion is needed for the version to be
/// honest. PQ's, signed with leanXMSS, are held apart and listed at PQ.
async fn get_attester_slashings(State(store): State<Store>) -> Response {
    let fork = wall_clock_fork(&store);
    let data = if fork == ForkName::Pq {
        serde_json::to_value(store.operation_pool().pq_attester_slashings())
    } else {
        serde_json::to_value(store.operation_pool().attester_slashings())
    };
    let Ok(data) = data else {
        return ApiError::Internal("serializing the pool failed").into_response();
    };
    let response = crate::json_response(serde_json::json!({
        "version": fork.as_str(),
        "data": data,
    }));
    with_consensus_version(response, fork)
}

async fn get_voluntary_exits(State(store): State<Store>) -> Response {
    let data = store.operation_pool().voluntary_exits();
    crate::json_response(serde_json::json!({ "data": data }))
}

async fn get_bls_to_execution_changes(State(store): State<Store>) -> Response {
    let data = store.operation_pool().bls_to_execution_changes();
    crate::json_response(serde_json::json!({ "data": data }))
}

/// What every submission handler hands [`accept`] beside the operation.
struct Submission<'a> {
    store: &'a Store,
    p2p: &'a RpcToP2PRef,
    events: Option<&'a EventBus>,
    ledger: SubmissionLedger,
    admission: RpcAdmission,
}

impl<'a> Submission<'a> {
    fn new(
        store: &'a Store,
        p2p: &'a RpcToP2PRef,
        events: Option<&'a EventBus>,
        ledger: Option<Extension<SubmissionLedger>>,
        admission: Option<Extension<RpcAdmission>>,
    ) -> Self {
        Self {
            store,
            p2p,
            events,
            ledger: SubmissionLedger::of(ledger),
            admission: RpcAdmission::of(admission),
        }
    }
}

async fn post_proposer_slashing(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    events: Option<Extension<EventBus>>,
    ledger: Option<Extension<SubmissionLedger>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = super::require_json_content_type(&headers) {
        return err.into_response();
    }
    let events = events.map(|Extension(events)| events);
    let submission = Submission::new(&store, &p2p, events.as_ref(), ledger, admission);
    // PQ's headers are signed with leanXMSS, whose signature is longer than
    // BLS's, so a body is one or the other.
    if let Ok(slashing) = serde_json::from_slice::<pq::ProposerSlashing>(&body) {
        let operation = BeaconOperation::PqProposerSlashing(Box::new(slashing));
        return submit_operation(&submission, operation, "proposer slashing").await;
    }
    submit::<shared::ProposerSlashing>(
        &submission,
        &body,
        "proposer slashing",
        BeaconOperation::ProposerSlashing,
    )
    .await
}

async fn post_attester_slashing(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    events: Option<Extension<EventBus>>,
    ledger: Option<Extension<SubmissionLedger>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = super::require_json_content_type(&headers) {
        return err.into_response();
    }
    // The electra container serves every fork that takes this route up to
    // heze: gloas's and heze's have the same JSON, field for field. PQ's
    // carries one leanXMSS signature per attester.
    let fork = match require_consensus_version(
        &headers,
        &[
            ForkName::Electra,
            ForkName::Fulu,
            ForkName::Gloas,
            ForkName::Heze,
            ForkName::Pq,
        ],
    ) {
        Ok(fork) => fork,
        Err(err) => return err.into_response(),
    };
    let events = events.map(|Extension(events)| events);
    let submission = Submission::new(&store, &p2p, events.as_ref(), ledger, admission);
    if fork == ForkName::Pq {
        return submit::<pq::AttesterSlashing>(
            &submission,
            &body,
            "attester slashing",
            |slashing| BeaconOperation::PqAttesterSlashing(Box::new(slashing)),
        )
        .await;
    }
    submit::<electra::AttesterSlashing>(
        &submission,
        &body,
        "attester slashing",
        BeaconOperation::AttesterSlashing,
    )
    .await
}

async fn post_voluntary_exit(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    events: Option<Extension<EventBus>>,
    ledger: Option<Extension<SubmissionLedger>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = super::require_json_content_type(&headers) {
        return err.into_response();
    }
    if wall_clock_fork(&store) == ForkName::Pq {
        return ApiError::BadRequest(
            "PQ has no voluntary exit messages: an exit is an execution layer request",
        )
        .into_response();
    }
    let events = events.map(|Extension(events)| events);
    let submission = Submission::new(&store, &p2p, events.as_ref(), ledger, admission);
    submit::<shared::SignedVoluntaryExit>(
        &submission,
        &body,
        "voluntary exit",
        BeaconOperation::VoluntaryExit,
    )
    .await
}

async fn post_bls_to_execution_changes(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    events: Option<Extension<EventBus>>,
    ledger: Option<Extension<SubmissionLedger>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = super::require_json_content_type(&headers) {
        return err.into_response();
    }
    if wall_clock_fork(&store) == ForkName::Pq {
        return ApiError::BadRequest("PQ has no BLS withdrawal credentials to change")
            .into_response();
    }
    let events = events.map(|Extension(events)| events);
    let Ok(changes) = serde_json::from_slice::<Vec<SignedBLSToExecutionChange>>(&body) else {
        return ApiError::BadRequest("invalid request body").into_response();
    };
    let submission = Submission::new(&store, &p2p, events.as_ref(), ledger, admission);
    let mut failures = Vec::new();
    for (index, change) in changes.into_iter().enumerate() {
        let validator = change.message.validator_index;
        let operation = BeaconOperation::BlsToExecutionChange(change);
        match accept(&submission, operation, "BLS to execution change").await {
            Ok(()) => {}
            // The node cannot take work right now: no later item would fare
            // better, so the whole request says so.
            Err(Rejection::Api(err)) => return err.into_response(),
            Err(rejection) => {
                // An internal failure stays a failure entry, as a publish
                // failure does for the attestation pool.
                let message = rejection.message();
                warn!(validator, reason = %message, "Refused a submitted BLS to execution change");
                failures.push(Failure {
                    index,
                    message: message.to_string().into(),
                });
            }
        }
    }
    batch_response(
        failures,
        "some BLS to execution changes failed validation and were not published",
    )
}

/// Parses one operation of type `T`, then validates, publishes and pools it.
async fn submit<T: DeserializeOwned>(
    submission: &Submission<'_>,
    body: &[u8],
    kind: &'static str,
    wrap: fn(T) -> BeaconOperation,
) -> Response {
    let Ok(operation) = serde_json::from_slice::<T>(body) else {
        return ApiError::BadRequest("invalid request body").into_response();
    };
    submit_operation(submission, wrap(operation), kind).await
}

/// Validates, publishes and pools one decoded operation.
async fn submit_operation(
    submission: &Submission<'_>,
    operation: BeaconOperation,
    kind: &'static str,
) -> Response {
    match accept(submission, operation, kind).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(Rejection::Refused(message)) => {
            warn!(kind, reason = %message, "Refused a submitted operation");
            bad_request(message)
        }
        Err(Rejection::Internal(message)) => ApiError::Internal(message).into_response(),
        Err(Rejection::Api(err)) => err.into_response(),
    }
}

/// Why `accept` did not take an operation.
enum Rejection {
    /// The operation failed validation: the caller's fault, a 400.
    Refused(String),
    /// The node could not finish the job: a 500.
    Internal(&'static str),
    /// The node could not take the job on (its admission was saturated).
    Api(ApiError),
}

impl Rejection {
    fn message(&self) -> &str {
        match self {
            Self::Refused(message) => message,
            Self::Internal(message) => message,
            Self::Api(_) => "the node could not take the request",
        }
    }
}

/// Validates `operation` under the gossip rules, publishes it, and only then
/// pools it, records it and reports it on the event stream, as gossip's
/// accepts are. A failure at any step before the publish is handed over
/// leaves no record, so a retry is validated and published afresh. A retry
/// of an operation published here but not pooled is checked again and only
/// pooled: a success that publishes nothing, or a `503` while the pool has no
/// room for it.
async fn accept(
    submission: &Submission<'_>,
    operation: BeaconOperation,
    kind: &'static str,
) -> Result<(), Rejection> {
    let store = submission.store;
    // EIP-8560: while it applies at the wall clock's epoch, an attester
    // slashing outside a block is ignored, ahead of every other rule, so it
    // is refused before the pool, the ledger or the admission gates are
    // consulted: never pooled, published, reported or handed to fork choice,
    // even one the pool still holds from before the fork.
    if matches!(
        operation,
        BeaconOperation::AttesterSlashing(_) | BeaconOperation::PqAttesterSlashing(_)
    ) && attester_slashings_disabled(store, unix_now_ms())
    {
        return Err(refused_by_eip_8560(kind));
    }
    // The identical operation is already pooled (published through this API,
    // or accepted from gossip): nothing more to do, and nothing to republish.
    if store.operation_pool().contains(&operation) {
        debug!(kind, "Operation already pooled; not republishing");
        return Ok(());
    }
    let reservation = submission
        .ledger
        .check_operation(&operation)
        .map_err(|reason| Rejection::Refused(format!("{kind} refused: {reason}")))?;
    // Published through this API but no longer pooled (pruned since it went
    // out): this retry only pools it, and only while the pool has room.
    let published = matches!(reservation, Reservation::AlreadyPublished);
    if published && !store.operation_pool().has_budget_for(&operation) {
        return Err(pool_full(kind));
    }
    // The pool has seen another operation under its key, from gossip (the
    // ledger holds only this API's), or, for an attester slashing, every
    // validator it slashes, from either side: gossip's first-valid rule
    // ignores this one, so it is refused before its checks, and never
    // published. A repeat of one this API published stays a success, as
    // below.
    if !published && store.operation_pool().conflicts_with(&operation) {
        return Err(already_seen(kind));
    }

    let now_ms = unix_now_ms();
    // An attester slashing's key checks wait for the small thread pool they
    // run on. Its own gate is entered first, so slashings queued for that
    // pool hold none of the submission permits every other submission
    // needs, and only as many take one as the pool can run.
    // PQ's verifies one leanXMSS signature per attester, so it waits on the
    // same gate.
    let slashing_admission = match &operation {
        BeaconOperation::AttesterSlashing(_) | BeaconOperation::PqAttesterSlashing(_) => Some(
            submission
                .admission
                .attester_slashing_jobs
                .enter()
                .await
                .map_err(Rejection::Api)?,
        ),
        _ => None,
    };
    // The signature checks are pairings, so they run off the async threads.
    // The seen records were consulted by the ledger above. The slashing
    // gate's permit goes into the checks with the submission permit: a
    // request dropped while they run releases neither until they return, so
    // dropped requests cannot let more slashings into the submission permits
    // than the gate admits.
    let outcome = {
        let store = store.clone();
        let operation = operation.clone();
        submission
            .admission
            .submission_jobs
            .run_blocking(move || {
                let _slashing_admission = slashing_admission;
                validate(&SeenOperations::default(), &store, &operation, now_ms)
            })
            .await
            .map_err(Rejection::Api)?
    };
    if outcome != Outcome::Accept {
        let (verdict, reason) = outcome.labels();
        // A repeat of a published operation is a success, whatever its
        // checks say now (it may be on chain already); it is only not pooled.
        // Read again, not only from before the checks: an identical request
        // may have published it while this one was being checked.
        if published || submission.ledger.is_operation_published(&operation) {
            debug!(
                kind,
                verdict, reason, "Published operation not pooled on retry"
            );
            return Ok(());
        }
        return Err(Rejection::Refused(format!(
            "{kind} refused: {verdict}: {reason}"
        )));
    }
    // Asked again after the wait for the gate and the checks, which can take
    // seconds: a slashing submitted just before the rule applies is refused
    // once it does. Nothing below waits, so this answer still holds at the
    // publish.
    if matches!(
        operation,
        BeaconOperation::AttesterSlashing(_) | BeaconOperation::PqAttesterSlashing(_)
    ) && attester_slashings_disabled(store, unix_now_ms())
    {
        return Err(refused_by_eip_8560(kind));
    }
    if published {
        return pool_published(store, operation, kind);
    }
    let claim = match submission
        .ledger
        .claim_operation(&operation)
        .map_err(|reason| Rejection::Refused(format!("{kind} refused: {reason}")))?
    {
        OperationClaim::Claimed(claim) => claim,
        // An identical request published it while this one was being
        // checked: this one only pools it, as a retry would.
        OperationClaim::AlreadyPublished => return pool_published(store, operation, kind),
    };
    let kind_of_event = GossipEventKind::of_operation(&operation);
    let for_event = copy_if_listened(submission.events, kind_of_event, &operation);
    // Decided, published and pooled under the pool's lock, with no `.await`
    // in between: gossip pools what it accepts under the same lock, so
    // nothing it delivers can land between the checks below and the publish.
    // The publish is a send to the network actor's mailbox, which never
    // waits. A refusal or a failed publish drops the claim, which records
    // nothing.
    {
        let mut pool = store.operation_pool();
        // Gossip delivered the identical operation while this one was being
        // checked: pooled, and already on the network, so it is neither
        // published nor reported again.
        if pool.contains(&operation) {
            debug!(
                kind,
                "Operation pooled from gossip while being checked; not republishing"
            );
            return Ok(());
        }
        // Or a different one under its key: refused as above, with nothing
        // published.
        if pool.conflicts_with(&operation) {
            return Err(already_seen(kind));
        }
        // Published but never pooled, a block this node proposes would miss
        // it: an operation the pool has no room for is refused before it
        // goes out.
        if !pool.has_budget_for(&operation) {
            return Err(pool_full(kind));
        }
        submission
            .p2p
            .publish_beacon_operation(operation.clone())
            .map_err(|_| Rejection::Internal("the network actor is not running"))?;
        claim.commit();
        // Pooled as well as published: gossip never delivers a node its own
        // messages, so without this a block this node proposes would miss it.
        // The room was checked under this same lock, so the insert holds it.
        pool.insert(operation);
    }
    if let Some(operation) = for_event {
        emit_accepted(submission.events, kind_of_event, || {
            GossipEvent::Operation(Box::new(operation))
        });
    }
    debug!(kind, "Accepted operation for gossip");
    Ok(())
}

/// The wall clock, in Unix milliseconds: what the gossip rules read as now.
fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// Pools an operation already published through this API, publishing
/// nothing: a `503` while the pool has no room for it.
fn pool_published(
    store: &Store,
    operation: BeaconOperation,
    kind: &'static str,
) -> Result<(), Rejection> {
    let mut pool = store.operation_pool();
    if !pool.has_budget_for(&operation) {
        drop(pool);
        return Err(pool_full(kind));
    }
    pool.insert(operation);
    debug!(kind, "Operation already published; pooled it only");
    Ok(())
}

/// The `503` for an operation the pool has no room for, logged.
fn pool_full(kind: &'static str) -> Rejection {
    warn!(
        kind,
        "Refused a submitted operation: the operation pool is full"
    );
    Rejection::Api(ApiError::ServiceUnavailable(
        "the operation pool is full; retry later",
    ))
}

/// The `400` for an attester slashing while EIP-8560 applies, which gossip
/// ignores ahead of every other rule.
fn refused_by_eip_8560(kind: &'static str) -> Rejection {
    let (verdict, reason) = Outcome::Ignore(IgnoreReason::AttesterSlashingsDisabled).labels();
    Rejection::Refused(format!("{kind} refused: {verdict}: {reason}"))
}

/// The refusal of an operation the pool already holds another one for under
/// its key, worded as a failed check's: gossip's own verdict for it.
fn already_seen(kind: &'static str) -> Rejection {
    let (verdict, reason) = Outcome::Ignore(IgnoreReason::AlreadySeen).labels();
    Rejection::Refused(format!("{kind} refused: {verdict}: {reason}"))
}

/// The Beacon API's error body, with a message built at run time.
fn bad_request(message: String) -> Response {
    let body = serde_json::json!({ "code": 400, "message": message });
    let mut response = crate::json_response(body);
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::test_utils::{RecordingNetwork, beacon_store_at};
    use axum::{body::Body, http::Request};
    use ethlambda_state_transition::beacon::{
        hash::hash,
        helpers::{
            accessors::get_domain,
            misc::compute_domain,
            test_state::{sign_for, with_signing_validators_at},
        },
    };
    use ethlambda_types::{
        beacon::{
            constants::{
                DOMAIN_BEACON_PROPOSER, DOMAIN_BLS_TO_EXECUTION_CHANGE, DOMAIN_VOLUNTARY_EXIT,
            },
            containers::{BeaconState, capella::BLSToExecutionChange},
            fork::ForkName,
            primitives::ExecutionAddress,
            signing::{compute_epoch_at_slot, compute_signing_root, compute_start_slot_at_epoch},
        },
        primitives::HashTreeRoot as _,
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    struct Fixture {
        store: Store,
        state: BeaconState,
        network: Arc<RecordingNetwork>,
    }

    /// A fulu head state at the first slot of the wall clock's epoch, so the
    /// epochs the operations name are not in the future. Its validators are
    /// all active since epoch 0 and the wall epoch is far past
    /// `SHARD_COMMITTEE_PERIOD`, so any of them may exit. Validators 0 and 1
    /// hold BLS withdrawal credentials derived from their own key.
    fn fixture() -> Fixture {
        fixture_at(ForkName::Fulu)
    }

    /// [`fixture`] with a head state of `fork`.
    fn fixture_at(fork: ForkName) -> Fixture {
        fixture_under(fork, ethlambda_types::beacon::config::Config::mainnet())
    }

    /// [`fixture_at`] under the schedule `config`.
    fn fixture_under(fork: ForkName, config: ethlambda_types::beacon::config::Config) -> Fixture {
        let mut state = with_signing_validators_at(fork, 64);
        let (probe, _) = beacon_store_at(state.clone());
        let wall_epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&probe));
        *state.slot_mut() = compute_start_slot_at_epoch(wall_epoch);
        for index in 0..2u64 {
            let validator = state.validator_mut(index).unwrap();
            let mut credentials = hash(&validator.pubkey.0);
            credentials.0[0] = ethlambda_types::beacon::constants::BLS_WITHDRAWAL_PREFIX;
            validator.withdrawal_credentials = credentials;
        }
        let (store, _root) = crate::test_utils::beacon_store_with_config(state.clone(), config);
        Fixture {
            store,
            state,
            network: Arc::new(RecordingNetwork::default()),
        }
    }

    fn signed_exit(fixture: &Fixture, validator_index: u64) -> shared::SignedVoluntaryExit {
        signed_exit_at(
            fixture,
            validator_index,
            compute_epoch_at_slot(fixture.state.slot()),
        )
    }

    /// An exit for `validator_index` naming `epoch`, signed by its key.
    fn signed_exit_at(
        fixture: &Fixture,
        validator_index: u64,
        epoch: u64,
    ) -> shared::SignedVoluntaryExit {
        let exit = shared::VoluntaryExit {
            epoch,
            validator_index,
        };
        let domain = compute_domain(
            DOMAIN_VOLUNTARY_EXIT,
            fixture.store.config().capella_fork_version,
            fixture.state.genesis_validators_root(),
        );
        let signature = sign_for(
            validator_index as usize,
            compute_signing_root(exit.hash_tree_root(), domain),
        );
        shared::SignedVoluntaryExit {
            message: exit,
            signature,
        }
    }

    /// A change for `validator_index`, signed by `signer`'s key.
    fn signed_change(
        fixture: &Fixture,
        validator_index: u64,
        signer: usize,
    ) -> SignedBLSToExecutionChange {
        let message = BLSToExecutionChange {
            validator_index,
            from_bls_pubkey: fixture.state.validator(validator_index).unwrap().pubkey,
            to_execution_address: ExecutionAddress::ZERO,
        };
        let domain = compute_domain(
            DOMAIN_BLS_TO_EXECUTION_CHANGE,
            fixture.store.config().genesis_fork_version,
            fixture.state.genesis_validators_root(),
        );
        let signature = sign_for(
            signer,
            compute_signing_root(message.hash_tree_root(), domain),
        );
        SignedBLSToExecutionChange { message, signature }
    }

    async fn send(
        fixture: &Fixture,
        request: Request<Body>,
    ) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json = if body.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null)
        };
        (status, headers, json)
    }

    async fn post(fixture: &Fixture, uri: &str, body: Vec<u8>) -> (StatusCode, serde_json::Value) {
        let request = Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (status, _, json) = send(fixture, request).await;
        (status, json)
    }

    async fn get(
        fixture: &Fixture,
        uri: &str,
    ) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
        send(fixture, Request::get(uri).body(Body::empty()).unwrap()).await
    }

    const EXITS: &str = "/eth/v1/beacon/pool/voluntary_exits";
    const CHANGES: &str = "/eth/v1/beacon/pool/bls_to_execution_changes";

    /// Under a gloas head the rules are unchanged: the exit is pooled,
    /// published, and reported on the event stream like a gossip accept.
    #[tokio::test]
    async fn a_valid_exit_under_a_gloas_head_is_pooled_published_and_reported() {
        let fixture = fixture_at(ForkName::Gloas);
        let exit = signed_exit(&fixture, 3);
        let events = EventBus::new(8);
        let mut received = events.subscribe();
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(events));
        let request = Request::post(EXITS)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&exit).unwrap()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            fixture.store.operation_pool().voluntary_exits(),
            vec![exit.clone()]
        );
        assert_eq!(
            *fixture.network.operations.lock().unwrap(),
            vec![BeaconOperation::VoluntaryExit(exit.clone())]
        );
        let ethlambda_blockchain::ChainEvent::VoluntaryExit(reported) =
            received.try_recv().unwrap()
        else {
            panic!("expected the voluntary_exit event");
        };
        assert_eq!(*reported, exit);
    }

    #[tokio::test]
    async fn a_valid_exit_is_pooled_and_published() {
        let fixture = fixture();
        let exit = signed_exit(&fixture, 3);
        let body = serde_json::to_vec(&exit).unwrap();
        let (status, _) = post(&fixture, EXITS, body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            fixture.store.operation_pool().voluntary_exits(),
            vec![exit.clone()]
        );
        assert_eq!(
            *fixture.network.operations.lock().unwrap(),
            vec![BeaconOperation::VoluntaryExit(exit)]
        );
    }

    #[tokio::test]
    async fn a_valid_proposer_slashing_is_pooled_and_published() {
        let fixture = fixture();
        let proposer = 5u64;
        let slot = fixture.state.slot();
        let domain = get_domain(
            &fixture.state,
            DOMAIN_BEACON_PROPOSER,
            Some(compute_epoch_at_slot(slot)),
        );
        let signed_header = |parent_byte: u8| {
            let header = shared::BeaconBlockHeader {
                slot,
                proposer_index: proposer,
                parent_root: ethlambda_types::primitives::H256([parent_byte; 32]),
                ..Default::default()
            };
            let signature = sign_for(
                proposer as usize,
                compute_signing_root(header.hash_tree_root(), domain),
            );
            shared::SignedBeaconBlockHeader {
                message: header,
                signature,
            }
        };
        let slashing = shared::ProposerSlashing {
            signed_header_1: signed_header(1),
            signed_header_2: signed_header(2),
        };
        let body = serde_json::to_vec(&slashing).unwrap();
        let (status, json) = post(&fixture, "/eth/v1/beacon/pool/proposer_slashings", body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            fixture.store.operation_pool().proposer_slashings(),
            vec![slashing.clone()]
        );
        assert_eq!(
            *fixture.network.operations.lock().unwrap(),
            vec![BeaconOperation::ProposerSlashing(slashing)]
        );
    }

    /// An operation's checks run under the submission gate: reads holding
    /// every `jobs` permit, with its queue full, neither delay it nor answer
    /// it `503`.
    #[tokio::test]
    async fn a_saturated_job_gate_does_not_refuse_a_submission() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let fixture = fixture();
        let admission = RpcAdmission {
            jobs: Gate::new("jobs", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let _read = admission.jobs.try_enter().unwrap();
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(admission));
        let exit = signed_exit(&fixture, 3);
        let request = Request::post(EXITS)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&exit).unwrap()))
            .unwrap();
        assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::OK);
        assert_eq!(fixture.network.operations.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_down_network_actor_is_a_500() {
        let fixture = fixture();
        fixture
            .network
            .fail_operations
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let exit = signed_exit(&fixture, 3);
        let body = serde_json::to_vec(&exit).unwrap();
        let (status, _) = post(&fixture, EXITS, body).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// #687: an operation whose publish the network actor did not take is not
    /// pooled, recorded or reported, so the same router publishes the retry;
    /// once published, a repeat is a success that publishes nothing more.
    #[tokio::test]
    async fn a_failed_publish_leaves_nothing_behind_and_the_retry_goes_out() {
        let fixture = fixture();
        let exit = signed_exit(&fixture, 3);
        let events = EventBus::new(8);
        let mut received = events.subscribe();
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(events))
            .layer(Extension(SubmissionLedger::default()));
        let post_exit = || {
            let app = app.clone();
            let body = serde_json::to_vec(&exit).unwrap();
            async move {
                let request = Request::post(EXITS)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap();
                app.oneshot(request).await.unwrap().status()
            }
        };

        fixture
            .network
            .fail_operations
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(post_exit().await, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(fixture.store.operation_pool().voluntary_exits().is_empty());
        assert!(received.try_recv().is_err(), "not reported");

        fixture
            .network
            .fail_operations
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(post_exit().await, StatusCode::OK);
        assert_eq!(fixture.network.operations.lock().unwrap().len(), 1);
        assert_eq!(
            fixture.store.operation_pool().voluntary_exits(),
            vec![exit.clone()]
        );
        assert!(received.try_recv().is_ok(), "reported once it went out");

        assert_eq!(post_exit().await, StatusCode::OK, "a repeat is a success");
        assert_eq!(
            fixture.network.operations.lock().unwrap().len(),
            1,
            "and is not published again"
        );
    }

    /// An attester slashing the pool has no room for is a `503` before it is
    /// published: nothing goes out, nothing is pooled, nothing is recorded
    /// as published, so once room frees up the retry is published and pooled.
    /// Validator 3 voting twice for the fixture's epoch: a valid double-vote
    /// slashing.
    fn double_vote_slashing(fixture: &Fixture) -> electra::AttesterSlashing {
        double_vote_slashing_on(fixture, (1, 2))
    }

    /// Validator 3 voting for the blocks `blocks` names, in one epoch.
    fn double_vote_slashing_on(fixture: &Fixture, blocks: (u8, u8)) -> electra::AttesterSlashing {
        double_vote_slashing_by(fixture, &[3], blocks)
    }

    /// `validators` (ascending) voting together for the blocks `blocks`
    /// names, in one epoch: a valid double-vote slashing of every one.
    fn double_vote_slashing_by(
        fixture: &Fixture,
        validators: &[u64],
        blocks: (u8, u8),
    ) -> electra::AttesterSlashing {
        use ethlambda_types::beacon::{
            constants::DOMAIN_BEACON_ATTESTER, containers::shared::Checkpoint, primitives::Root,
        };
        let slot = fixture.state.slot();
        let epoch = compute_epoch_at_slot(slot);
        let domain = get_domain(&fixture.state, DOMAIN_BEACON_ATTESTER, Some(epoch));
        let vote = |block: u8| {
            let data = shared::AttestationData {
                slot,
                beacon_block_root: Root::repeat_byte(block),
                target: Checkpoint {
                    epoch,
                    root: Root::ZERO,
                },
                ..Default::default()
            };
            let signing_root = compute_signing_root(data.hash_tree_root(), domain);
            let signatures: Vec<_> = validators
                .iter()
                .map(|&validator| sign_for(validator as usize, signing_root))
                .collect();
            electra::IndexedAttestation {
                attesting_indices: validators.to_vec().try_into().unwrap(),
                data,
                signature: ethlambda_state_transition::beacon::bls::aggregate(&signatures).unwrap(),
            }
        };
        electra::AttesterSlashing {
            attestation_1: vote(blocks.0),
            attestation_2: vote(blocks.1),
        }
    }

    /// One router, with one ledger, over `fixture`, and a poster of
    /// `slashing` that answers with the status.
    fn slashing_poster(
        fixture: &Fixture,
        slashing: &electra::AttesterSlashing,
    ) -> impl Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = StatusCode>>> {
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(SubmissionLedger::default()));
        let body = serde_json::to_vec(slashing).unwrap();
        move || {
            let app = app.clone();
            let body = body.clone();
            Box::pin(async move {
                let request = Request::post("/eth/v2/beacon/pool/attester_slashings")
                    .header("content-type", "application/json")
                    .header("eth-consensus-version", "fulu")
                    .body(Body::from(body))
                    .unwrap();
                app.oneshot(request).await.unwrap().status()
            })
        }
    }

    /// A gloas head under a schedule that puts the wall clock past
    /// `ATTESTER_SLASHINGS_DISABLED_EPOCH`, where EIP-8560 applies to an attester slashing
    /// submitted on its own.
    fn eip_8560_fixture() -> Fixture {
        let config = ethlambda_types::beacon::config::Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_attester_slashings_disabled_epoch(0);
        fixture_under(ForkName::Gloas, config)
    }

    /// While EIP-8560 applies, a submitted attester slashing is a `400`
    /// before any other check: neither pooled, published (so never handed to
    /// fork choice), nor reported on the event stream, even a valid one, and
    /// even one the pool still holds from before the fork, which would
    /// otherwise be a success that publishes nothing.
    #[tokio::test]
    async fn eip_8560_refuses_a_submitted_attester_slashing_before_any_other_check() {
        let fixture = eip_8560_fixture();
        let fresh = double_vote_slashing_on(&fixture, (1, 2));
        let pooled = double_vote_slashing_by(&fixture, &[4], (1, 2));
        assert!(
            fixture
                .store
                .operation_pool()
                .insert(BeaconOperation::AttesterSlashing(pooled.clone()))
        );
        let events = EventBus::new(8);
        let mut received = events.subscribe();
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(events));
        for slashing in [&fresh, &pooled] {
            let request = Request::post("/eth/v2/beacon/pool/attester_slashings")
                .header("content-type", "application/json")
                .header("eth-consensus-version", "gloas")
                .body(Body::from(serde_json::to_vec(slashing).unwrap()))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                json["message"],
                "attester slashing refused: ignore: attester_slashings_disabled"
            );
        }
        assert!(fixture.network.operations.lock().unwrap().is_empty());
        assert!(received.try_recv().is_err());
        assert_eq!(
            fixture.store.operation_pool().attester_slashings(),
            vec![pooled],
            "nothing pooled"
        );
    }

    /// A slashing submitted before EIP-8560 applies, and still waiting for its
    /// checks when it starts to, is refused like one submitted then: neither
    /// pooled nor published.
    #[tokio::test]
    async fn eip_8560_refuses_an_attester_slashing_checked_across_the_fork() {
        use crate::beacon::admission::AdmissionLimits;
        const GLOAS_EPOCH: u64 = 420_000;
        let config = ethlambda_types::beacon::config::Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, GLOAS_EPOCH)
            .with_attester_slashings_disabled_epoch(GLOAS_EPOCH);
        let mut state = with_signing_validators_at(ForkName::Fulu, 64);
        *state.slot_mut() = compute_start_slot_at_epoch(GLOAS_EPOCH - 1);
        // The fork starts between three and four seconds from now.
        let fork_ms = compute_start_slot_at_epoch(GLOAS_EPOCH) * config.slot_duration_ms;
        let genesis_time = unix_now_ms() / 1000 + 4 - fork_ms / 1000;
        let (store, _root) =
            crate::test_utils::beacon_store_with_genesis(state.clone(), config, genesis_time);
        let fixture = Fixture {
            store,
            state,
            network: Arc::new(RecordingNetwork::default()),
        };
        let slashing = double_vote_slashing(&fixture);
        let admission = RpcAdmission::new(AdmissionLimits::default());
        let mut held = Vec::new();
        while let Ok(permit) = admission.attester_slashing_jobs.try_enter() {
            held.push(permit);
        }
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(admission.clone()));
        let request = Request::post("/eth/v2/beacon/pool/attester_slashings")
            .header("content-type", "application/json")
            .header("eth-consensus-version", "fulu")
            .body(Body::from(serde_json::to_vec(&slashing).unwrap()))
            .unwrap();
        let submitted = tokio::spawn(app.oneshot(request));
        // Queued for its gate, it is past the first reading of the clock.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while admission.attester_slashing_jobs.waiting() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the slashing is submitted before the rule applies");
        while !attester_slashings_disabled(&fixture.store, unix_now_ms()) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        drop(held);

        let response = submitted.await.unwrap().unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["message"],
            "attester slashing refused: ignore: attester_slashings_disabled"
        );
        assert!(fixture.network.operations.lock().unwrap().is_empty());
        assert!(
            fixture
                .store
                .operation_pool()
                .attester_slashings()
                .is_empty()
        );
    }

    /// With enforcement off, the same submission is checked, published and
    /// pooled as before EIP-8560.
    #[tokio::test]
    async fn eip_8560_disabled_takes_a_submitted_attester_slashing() {
        let mut fixture = eip_8560_fixture();
        fixture.store.set_enforce_eip_8560(false);
        let slashing = double_vote_slashing(&fixture);
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network));
        let request = Request::post("/eth/v2/beacon/pool/attester_slashings")
            .header("content-type", "application/json")
            .header("eth-consensus-version", "gloas")
            .body(Body::from(serde_json::to_vec(&slashing).unwrap()))
            .unwrap();
        assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::OK);
        assert_eq!(
            *fixture.network.operations.lock().unwrap(),
            vec![BeaconOperation::AttesterSlashing(slashing.clone())]
        );
        assert_eq!(
            fixture.store.operation_pool().attester_slashings(),
            vec![slashing]
        );
    }

    /// An attester slashing waits for its own gate before it takes a
    /// submission permit: while it waits there, `submission_jobs` is
    /// untouched and other submissions go through; once the gate frees, it
    /// is checked and published.
    #[tokio::test]
    async fn an_attester_slashing_takes_its_own_gate_before_a_submission_permit() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let fixture = fixture();
        let slashing = double_vote_slashing(&fixture);
        let admission = RpcAdmission {
            attester_slashing_jobs: Gate::new(
                "attester_slashing_jobs",
                1,
                1,
                std::time::Duration::from_secs(30),
            ),
            ..RpcAdmission::new(AdmissionLimits {
                submission_jobs: 1,
                ..AdmissionLimits::default()
            })
        };
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(SubmissionLedger::default()))
            .layer(Extension(admission.clone()));
        let post = |uri: &'static str, body: Vec<u8>, version: Option<&'static str>| {
            let app = app.clone();
            async move {
                let mut request = Request::post(uri).header("content-type", "application/json");
                if let Some(version) = version {
                    request = request.header("eth-consensus-version", version);
                }
                let request = request.body(Body::from(body)).unwrap();
                app.oneshot(request).await.unwrap().status()
            }
        };

        let held = admission.attester_slashing_jobs.try_enter().unwrap();
        let waiting_slashing = tokio::spawn(post(
            "/eth/v2/beacon/pool/attester_slashings",
            serde_json::to_vec(&slashing).unwrap(),
            Some("fulu"),
        ));
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while admission.attester_slashing_jobs.waiting() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the slashing queues for its gate");
        assert_eq!(
            admission.submission_jobs.available(),
            1,
            "a slashing waiting for its gate holds a submission permit"
        );
        let exit = serde_json::to_vec(&signed_exit(&fixture, 3)).unwrap();
        assert_eq!(
            post(EXITS, exit, None).await,
            StatusCode::OK,
            "others still pass"
        );

        drop(held);
        assert_eq!(waiting_slashing.await.unwrap(), StatusCode::OK);
        assert!(
            fixture
                .network
                .operations
                .lock()
                .unwrap()
                .contains(&BeaconOperation::AttesterSlashing(slashing))
        );
    }

    /// An attester slashing whose request is dropped while its checks are
    /// still to run keeps its gate's permit, with its submission permit,
    /// until the checks return: dropped requests cannot let more slashings
    /// into the submission permits than the gate admits. The runtime's only
    /// blocking thread is held first, so the checks are queued behind it when
    /// the request is dropped.
    #[test]
    fn a_dropped_attester_slashing_keeps_its_gate_until_its_checks_return() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        use std::time::Duration;

        /// Lets the held blocking thread go however the test ends, so a failed
        /// assertion fails the test rather than hanging the runtime's drop.
        struct OpenOnDrop(std::sync::mpsc::Sender<()>);
        impl Drop for OpenOnDrop {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("runtime");
        let (open, held) = std::sync::mpsc::channel::<()>();
        let _open = OpenOnDrop(open.clone());
        runtime.block_on(async move {
            let fixture = fixture();
            let slashing = double_vote_slashing(&fixture);
            let admission = RpcAdmission {
                attester_slashing_jobs: Gate::new(
                    "attester_slashing_jobs",
                    1,
                    1,
                    Duration::from_secs(30),
                ),
                ..RpcAdmission::new(AdmissionLimits {
                    submission_jobs: 1,
                    ..AdmissionLimits::default()
                })
            };
            let network: RpcToP2PRef = fixture.network.clone();
            let app = routes()
                .with_state(fixture.store.clone())
                .layer(Extension(network))
                .layer(Extension(SubmissionLedger::default()))
                .layer(Extension(admission.clone()));
            let request = Request::post("/eth/v2/beacon/pool/attester_slashings")
                .header("content-type", "application/json")
                .header("eth-consensus-version", "fulu")
                .body(Body::from(serde_json::to_vec(&slashing).unwrap()))
                .unwrap();

            let blocker = tokio::task::spawn_blocking(move || {
                let _ = held.recv();
            });
            let posted = tokio::spawn(app.oneshot(request));
            let both_taken = |admission: &RpcAdmission| {
                admission.attester_slashing_jobs.available() == 0
                    && admission.submission_jobs.available() == 0
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                while !both_taken(&admission) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the slashing takes both permits, its checks queued");

            posted.abort();
            assert!(
                posted.await.expect_err("aborted").is_cancelled(),
                "the request is dropped before its checks run"
            );
            assert_eq!(
                admission.attester_slashing_jobs.available(),
                0,
                "the dropped slashing gave its gate's permit back before its checks ran"
            );
            assert_eq!(admission.submission_jobs.available(), 0);

            open.send(()).expect("the held thread waits");
            blocker.await.expect("the held thread returns");
            tokio::time::timeout(Duration::from_secs(10), async {
                while admission.attester_slashing_jobs.available() == 0
                    || admission.submission_jobs.available() == 0
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("both permits come back once the checks return");
        });
    }

    #[tokio::test]
    async fn a_full_pool_refuses_an_attester_slashing_before_publishing_it() {
        use ethlambda_storage::pools::OperationPool;
        let fixture = fixture();
        let slashing = double_vote_slashing(&fixture);
        let post_slashing = slashing_poster(&fixture, &slashing);

        *fixture.store.operation_pool() = OperationPool::with_attester_slashing_budget(0);
        assert_eq!(post_slashing().await, StatusCode::SERVICE_UNAVAILABLE);
        assert!(fixture.network.operations.lock().unwrap().is_empty());
        assert!(
            fixture
                .store
                .operation_pool()
                .attester_slashings()
                .is_empty()
        );

        *fixture.store.operation_pool() = OperationPool::default();
        assert_eq!(post_slashing().await, StatusCode::OK);
        assert_eq!(
            *fixture.network.operations.lock().unwrap(),
            vec![BeaconOperation::AttesterSlashing(slashing.clone())],
            "nothing was recorded as published, so the retry goes out"
        );
        assert_eq!(
            fixture.store.operation_pool().attester_slashings(),
            vec![slashing.clone()]
        );
    }

    /// An attester slashing published while the pool had room, which gossip
    /// then filled before the slashing was pooled, is not refused as a
    /// second slashing on retry: a retry while the pool is still full is a
    /// `503`, and once room frees up it is checked again and pooled, never
    /// published a second time.
    #[tokio::test]
    async fn a_published_but_unpooled_attester_slashing_is_pooled_on_retry() {
        use ethlambda_storage::pools::OperationPool;
        let fixture = fixture();
        let slashing = double_vote_slashing(&fixture);
        let post_slashing = slashing_poster(&fixture, &slashing);
        let published = || fixture.network.operations.lock().unwrap().len();

        assert_eq!(post_slashing().await, StatusCode::OK);
        assert_eq!(published(), 1);
        // The state a full pool leaves behind: published, not pooled.
        *fixture.store.operation_pool() = OperationPool::with_attester_slashing_budget(0);

        assert_eq!(post_slashing().await, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            fixture
                .store
                .operation_pool()
                .attester_slashings()
                .is_empty()
        );

        *fixture.store.operation_pool() = OperationPool::default();
        assert_eq!(post_slashing().await, StatusCode::OK);
        assert_eq!(
            fixture.store.operation_pool().attester_slashings(),
            vec![slashing.clone()]
        );
        assert_eq!(post_slashing().await, StatusCode::OK);
        assert_eq!(published(), 1, "never published a second time");
    }

    /// Two identical submissions racing: this one passes its check, and
    /// while it waits for its signature checks the other publishes the same
    /// exit. Its claim then finds the exit published: a success that pools
    /// it and publishes nothing more, not a refusal as a second exit for the
    /// validator.
    #[tokio::test]
    async fn an_identical_operation_published_during_the_checks_is_pooled_not_refused() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let fixture = fixture();
        let exit = BeaconOperation::VoluntaryExit(signed_exit(&fixture, 3));
        let admission = RpcAdmission {
            submission_jobs: Gate::new("submission_jobs", 1, 8, std::time::Duration::from_secs(10)),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let ledger = SubmissionLedger::default();
        let network: RpcToP2PRef = fixture.network.clone();
        let submission = Submission {
            store: &fixture.store,
            p2p: &network,
            events: None,
            ledger: ledger.clone(),
            admission: admission.clone(),
        };

        let checks = admission.submission_jobs.try_enter().unwrap();
        let accepted = accept(&submission, exit.clone(), "voluntary exit");
        tokio::pin!(accepted);
        assert!(
            futures_util::poll!(accepted.as_mut()).is_pending(),
            "checked, then waiting for the submission gate"
        );
        // The racing request's publish, committed on the shared ledger.
        let OperationClaim::Claimed(claim) = ledger.claim_operation(&exit).unwrap() else {
            panic!("the racing request claims it first");
        };
        claim.commit();
        drop(checks);

        assert!(accepted.await.is_ok(), "a success, not a refusal");
        assert!(
            fixture.network.operations.lock().unwrap().is_empty(),
            "published once, by the racing request, never by this one"
        );
        assert!(fixture.store.operation_pool().contains(&exit));
    }

    /// Two identical exits race again, and this one's checks now fail
    /// (here a bad signature stands in for an exit that went on chain while
    /// it was checked). The racing request published it meanwhile, so this
    /// one is a repeat of a published operation: a success that pools and
    /// publishes nothing, not a `400`.
    #[tokio::test]
    async fn a_failed_check_after_an_identical_publish_is_a_success() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let fixture = fixture();
        let mut exit = signed_exit(&fixture, 3);
        exit.signature = sign_for(4, ethlambda_types::beacon::primitives::Root::ZERO);
        let exit = BeaconOperation::VoluntaryExit(exit);
        let admission = RpcAdmission {
            submission_jobs: Gate::new("submission_jobs", 1, 8, std::time::Duration::from_secs(10)),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let ledger = SubmissionLedger::default();
        let network: RpcToP2PRef = fixture.network.clone();
        let submission = Submission {
            store: &fixture.store,
            p2p: &network,
            events: None,
            ledger: ledger.clone(),
            admission: admission.clone(),
        };

        let checks = admission.submission_jobs.try_enter().unwrap();
        let accepted = accept(&submission, exit.clone(), "voluntary exit");
        tokio::pin!(accepted);
        assert!(
            futures_util::poll!(accepted.as_mut()).is_pending(),
            "checked against the ledger, then waiting for the submission gate"
        );
        let OperationClaim::Claimed(claim) = ledger.claim_operation(&exit).unwrap() else {
            panic!("the racing request claims it first");
        };
        claim.commit();
        drop(checks);

        assert!(
            accepted.await.is_ok(),
            "a repeat of a published operation, not a refusal"
        );
        assert!(fixture.network.operations.lock().unwrap().is_empty());
        assert!(!fixture.store.operation_pool().contains(&exit));
    }

    /// A [`Submission`] over `fixture` reporting to `events`, whose checks
    /// wait at a one-permit submission gate: the caller takes the permit to
    /// act while a submission's checks wait to run.
    fn gated_submission<'a>(
        fixture: &'a Fixture,
        network: &'a RpcToP2PRef,
        events: &'a EventBus,
    ) -> Submission<'a> {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        Submission {
            store: &fixture.store,
            p2p: network,
            events: Some(events),
            ledger: SubmissionLedger::default(),
            admission: RpcAdmission {
                submission_jobs: Gate::new(
                    "submission_jobs",
                    1,
                    8,
                    std::time::Duration::from_secs(10),
                ),
                ..RpcAdmission::new(AdmissionLimits::default())
            },
        }
    }

    /// Gossip pools the identical exit while this one's checks wait to run.
    /// Once they pass it is pooled and already on the network, so this one is
    /// a success that publishes and reports nothing more.
    #[tokio::test]
    async fn an_identical_operation_gossip_pools_during_the_checks_publishes_nothing() {
        let fixture = fixture();
        let exit = BeaconOperation::VoluntaryExit(signed_exit(&fixture, 3));
        let events = EventBus::new(8);
        let mut received = events.subscribe();
        let network: RpcToP2PRef = fixture.network.clone();
        let submission = gated_submission(&fixture, &network, &events);

        let checks = submission.admission.submission_jobs.try_enter().unwrap();
        let accepted = accept(&submission, exit.clone(), "voluntary exit");
        tokio::pin!(accepted);
        assert!(
            futures_util::poll!(accepted.as_mut()).is_pending(),
            "past the first pool checks, waiting for the submission gate"
        );
        assert!(
            fixture.store.operation_pool().insert(exit.clone()),
            "gossip"
        );
        drop(checks);

        assert!(accepted.await.is_ok(), "a success");
        assert!(
            fixture.network.operations.lock().unwrap().is_empty(),
            "not published again"
        );
        assert!(received.try_recv().is_err(), "not reported again");
        assert!(fixture.store.operation_pool().contains(&exit));
        assert!(!submission.ledger.is_operation_published(&exit));
    }

    /// Gossip pools a different exit for the validator while this one's
    /// checks wait to run: refused once they pass, as gossip would ignore it,
    /// with nothing published, reported or pooled, and gossip's kept.
    #[tokio::test]
    async fn a_different_operation_gossip_pools_during_the_checks_is_refused() {
        let fixture = fixture();
        let ours = signed_exit(&fixture, 3);
        let theirs =
            BeaconOperation::VoluntaryExit(signed_exit_at(&fixture, 3, ours.message.epoch + 1));
        let ours = BeaconOperation::VoluntaryExit(ours);
        let events = EventBus::new(8);
        let mut received = events.subscribe();
        let network: RpcToP2PRef = fixture.network.clone();
        let submission = gated_submission(&fixture, &network, &events);

        let checks = submission.admission.submission_jobs.try_enter().unwrap();
        let accepted = accept(&submission, ours.clone(), "voluntary exit");
        tokio::pin!(accepted);
        assert!(
            futures_util::poll!(accepted.as_mut()).is_pending(),
            "past the first pool checks, waiting for the submission gate"
        );
        assert!(
            fixture.store.operation_pool().insert(theirs.clone()),
            "gossip"
        );
        drop(checks);

        match accepted.await {
            Err(Rejection::Refused(message)) => {
                assert!(message.ends_with("ignore: already_seen"), "{message}")
            }
            Err(other) => panic!("refused otherwise: {}", other.message()),
            Ok(()) => panic!("accepted"),
        }
        assert!(fixture.network.operations.lock().unwrap().is_empty());
        assert!(received.try_recv().is_err(), "not reported");
        assert!(fixture.store.operation_pool().contains(&theirs));
        assert!(!fixture.store.operation_pool().contains(&ours));
        assert!(!submission.ledger.is_operation_published(&ours));
    }

    /// An attester slashing whose every validator was seen slashed, between
    /// this API and gossip: validator 3 by a slashing published here and
    /// pruned from the pool since (as once included), validator 4 by one
    /// gossip pooled. Valid on its own (4 is still slashable), it is what
    /// gossip ignores, so it is refused, with nothing published or reported.
    #[tokio::test]
    async fn an_attester_slashing_of_validators_this_api_and_gossip_saw_between_them_is_refused() {
        let fixture = fixture();
        let events = EventBus::new(8);
        let mut received = events.subscribe();
        let network: RpcToP2PRef = fixture.network.clone();
        let submission = gated_submission(&fixture, &network, &events);
        let slashing = |validators: &[u64], blocks| {
            BeaconOperation::AttesterSlashing(double_vote_slashing_by(&fixture, validators, blocks))
        };

        let by_api = slashing(&[3], (1, 2));
        assert!(
            accept(&submission, by_api.clone(), "attester slashing")
                .await
                .is_ok()
        );
        assert!(received.try_recv().is_ok(), "the first is reported");
        let mut included = fixture.state.clone();
        included.validator_mut(3).unwrap().slashed = true;
        fixture.store.operation_pool().prune(&included);
        assert!(!fixture.store.operation_pool().contains(&by_api));
        assert!(
            fixture
                .store
                .operation_pool()
                .insert(slashing(&[4], (3, 4))),
            "gossip"
        );

        let both = slashing(&[3, 4], (5, 6));
        match accept(&submission, both.clone(), "attester slashing").await {
            Err(Rejection::Refused(message)) => {
                assert!(message.ends_with("ignore: already_seen"), "{message}")
            }
            Err(other) => panic!("refused otherwise: {}", other.message()),
            Ok(()) => panic!("accepted"),
        }
        assert_eq!(
            *fixture.network.operations.lock().unwrap(),
            vec![by_api],
            "nothing more published"
        );
        assert!(received.try_recv().is_err(), "nothing more reported");
        assert!(!fixture.store.operation_pool().contains(&both));
    }

    /// `Accept` sent as two field lines is one list (RFC 9110): with
    /// `octet-stream` on one and `json` on the other, JSON is allowed in
    /// either order, on a `GET` and a `POST` alike. Two lines that both
    /// refuse JSON are still a `406`.
    #[tokio::test]
    async fn accept_on_two_lines_allowing_json_in_either_order_is_answered() {
        let fixture = fixture();
        let exit = serde_json::to_vec(&signed_exit(&fixture, 3)).unwrap();
        let orders = [
            ["application/octet-stream", "application/json"],
            ["application/json", "application/octet-stream"],
        ];
        for [first, second] in orders {
            let request = Request::get(EXITS)
                .header("accept", first)
                .header("accept", second)
                .body(Body::empty())
                .unwrap();
            let (status, _, json) = send(&fixture, request).await;
            assert_eq!(status, StatusCode::OK, "GET {first}, {second}: {json}");
            let request = Request::post(EXITS)
                .header("content-type", "application/json")
                .header("accept", first)
                .header("accept", second)
                .body(Body::from(exit.clone()))
                .unwrap();
            let (status, _, json) = send(&fixture, request).await;
            assert_eq!(status, StatusCode::OK, "POST {first}, {second}: {json}");
        }
        let request = Request::get(EXITS)
            .header("accept", "application/octet-stream")
            .header("accept", "application/json;q=0")
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = send(&fixture, request).await;
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
    }

    /// The attester slashing route requires `Eth-Consensus-Version`, as the
    /// Beacon API specifies, and refuses a fork before electra.
    #[tokio::test]
    async fn an_attester_slashing_needs_a_consensus_version() {
        let fixture = fixture();
        let uri = "/eth/v2/beacon/pool/attester_slashings";
        for version in [None, Some("deneb"), Some("bogus")] {
            let mut request = Request::post(uri).header("content-type", "application/json");
            if let Some(version) = version {
                request = request.header("eth-consensus-version", version);
            }
            let request = request.body(Body::from("{}")).unwrap();
            let (status, _, json) = send(&fixture, request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{version:?}");
            assert!(
                json["message"]
                    .as_str()
                    .unwrap()
                    .contains("Eth-Consensus-Version"),
                "{version:?}: {json}"
            );
        }
    }

    #[tokio::test]
    async fn an_exit_with_a_bad_signature_is_refused() {
        let fixture = fixture();
        let mut exit = signed_exit(&fixture, 3);
        exit.signature = sign_for(4, ethlambda_types::beacon::primitives::Root::ZERO);
        let body = serde_json::to_vec(&exit).unwrap();
        let (status, json) = post(&fixture, EXITS, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(json["message"].as_str().unwrap().contains("voluntary exit"));
        assert!(fixture.store.operation_pool().voluntary_exits().is_empty());
        assert!(fixture.network.operations.lock().unwrap().is_empty());
    }

    const PROPOSER_SLASHINGS: &str = "/eth/v1/beacon/pool/proposer_slashings";
    const ATTESTER_SLASHINGS: &str = "/eth/v2/beacon/pool/attester_slashings";

    /// A valid slashing of `proposer`: two headers for the fixture's slot,
    /// told apart by the bytes of their parent roots.
    fn signed_proposer_slashing(
        fixture: &Fixture,
        proposer: u64,
        parents: (u8, u8),
    ) -> shared::ProposerSlashing {
        let slot = fixture.state.slot();
        let domain = get_domain(
            &fixture.state,
            DOMAIN_BEACON_PROPOSER,
            Some(compute_epoch_at_slot(slot)),
        );
        let signed_header = |parent_byte: u8| {
            let header = shared::BeaconBlockHeader {
                slot,
                proposer_index: proposer,
                parent_root: ethlambda_types::primitives::H256([parent_byte; 32]),
                ..Default::default()
            };
            let signature = sign_for(
                proposer as usize,
                compute_signing_root(header.hash_tree_root(), domain),
            );
            shared::SignedBeaconBlockHeader {
                message: header,
                signature,
            }
        };
        shared::ProposerSlashing {
            signed_header_1: signed_header(parents.0),
            signed_header_2: signed_header(parents.1),
        }
    }

    /// [`signed_change`] for `validator_index`, signed by its own key, to an
    /// address of `address_byte`s.
    fn signed_change_to(
        fixture: &Fixture,
        validator_index: u64,
        address_byte: u8,
    ) -> SignedBLSToExecutionChange {
        let message = BLSToExecutionChange {
            validator_index,
            from_bls_pubkey: fixture.state.validator(validator_index).unwrap().pubkey,
            to_execution_address: ExecutionAddress::repeat_byte(address_byte),
        };
        let domain = compute_domain(
            DOMAIN_BLS_TO_EXECUTION_CHANGE,
            fixture.store.config().genesis_fork_version,
            fixture.state.genesis_validators_root(),
        );
        let signature = sign_for(
            validator_index as usize,
            compute_signing_root(message.hash_tree_root(), domain),
        );
        SignedBLSToExecutionChange { message, signature }
    }

    /// The route `operation` is posted to, and its body there: the BLS
    /// changes route takes an array.
    fn route_and_body(operation: &BeaconOperation) -> (&'static str, Vec<u8>) {
        match operation {
            BeaconOperation::ProposerSlashing(op) => {
                (PROPOSER_SLASHINGS, serde_json::to_vec(op).unwrap())
            }
            BeaconOperation::AttesterSlashing(op) => {
                (ATTESTER_SLASHINGS, serde_json::to_vec(op).unwrap())
            }
            BeaconOperation::VoluntaryExit(op) => (EXITS, serde_json::to_vec(op).unwrap()),
            BeaconOperation::BlsToExecutionChange(op) => {
                (CHANGES, serde_json::to_vec(&[op]).unwrap())
            }
            BeaconOperation::PqProposerSlashing(op) => {
                (PROPOSER_SLASHINGS, serde_json::to_vec(op).unwrap())
            }
            BeaconOperation::PqAttesterSlashing(op) => {
                (ATTESTER_SLASHINGS, serde_json::to_vec(op).unwrap())
            }
        }
    }

    /// An operation gossip delivered sits in the pool, which this API's
    /// ledger never saw. A different one under its key, valid on its own, is
    /// what gossip would ignore: a `400`, with nothing published or
    /// reported, and the pooled one kept.
    #[tokio::test]
    async fn a_different_operation_under_a_key_gossip_pooled_is_refused_unpublished() {
        // The operation gossip pooled, and a different one under its key.
        type Case = fn(&Fixture) -> (BeaconOperation, BeaconOperation);
        let cases: [Case; 4] = [
            |fixture| {
                let epoch = compute_epoch_at_slot(fixture.state.slot());
                (
                    BeaconOperation::VoluntaryExit(signed_exit(fixture, 3)),
                    BeaconOperation::VoluntaryExit(signed_exit_at(fixture, 3, epoch - 1)),
                )
            },
            |fixture| {
                (
                    BeaconOperation::ProposerSlashing(signed_proposer_slashing(fixture, 5, (1, 2))),
                    BeaconOperation::ProposerSlashing(signed_proposer_slashing(fixture, 5, (1, 3))),
                )
            },
            |fixture| {
                (
                    BeaconOperation::AttesterSlashing(double_vote_slashing(fixture)),
                    BeaconOperation::AttesterSlashing(double_vote_slashing_on(fixture, (3, 4))),
                )
            },
            |fixture| {
                (
                    BeaconOperation::BlsToExecutionChange(signed_change(fixture, 0, 0)),
                    BeaconOperation::BlsToExecutionChange(signed_change_to(fixture, 0, 0x42)),
                )
            },
        ];
        for case in cases {
            let fixture = fixture();
            let (pooled, different) = case(&fixture);
            assert_ne!(pooled, different);
            assert!(fixture.store.operation_pool().insert(pooled.clone()));
            let events = EventBus::new(8);
            let mut received = events.subscribe();
            let network: RpcToP2PRef = fixture.network.clone();
            let app = routes()
                .with_state(fixture.store.clone())
                .layer(Extension(network))
                .layer(Extension(events));
            let (uri, body) = route_and_body(&different);
            let request = Request::post(uri)
                .header("content-type", "application/json")
                .header("eth-consensus-version", "fulu")
                .body(Body::from(body))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {json}");
            assert!(
                json.to_string().contains("refused: ignore: already_seen"),
                "{uri}: {json}"
            );
            assert!(
                fixture.network.operations.lock().unwrap().is_empty(),
                "{uri}"
            );
            assert!(received.try_recv().is_err(), "{uri}: an event was reported");
            let pool = fixture.store.operation_pool();
            assert!(pool.contains(&pooled), "{uri}");
            assert!(!pool.contains(&different), "{uri}");
        }
    }

    /// Every route answers JSON only: an `Accept` that refuses it is a
    /// `406`, on a `GET` and a `POST` alike, and nothing is published.
    #[tokio::test]
    async fn an_accept_refusing_json_is_a_406_on_every_route() {
        let fixture = fixture();
        let exit = BeaconOperation::VoluntaryExit(signed_exit(&fixture, 3));
        let (_, body) = route_and_body(&exit);
        let mut answers = Vec::new();
        for uri in [PROPOSER_SLASHINGS, ATTESTER_SLASHINGS, EXITS, CHANGES] {
            for method in ["GET", "POST"] {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("accept", "application/octet-stream")
                    .header("content-type", "application/json")
                    .header("eth-consensus-version", "fulu")
                    .body(Body::from(body.clone()))
                    .unwrap();
                let (status, _, json) = send(&fixture, request).await;
                answers.push((method, uri, status, json["code"].clone()));
            }
        }
        let expected: Vec<_> = answers
            .iter()
            .map(|&(method, uri, _, _)| {
                (
                    method,
                    uri,
                    StatusCode::NOT_ACCEPTABLE,
                    serde_json::json!(406),
                )
            })
            .collect();
        assert_eq!(answers, expected);
        assert!(fixture.network.operations.lock().unwrap().is_empty());
    }

    /// Every `POST` reads a JSON body only: another `Content-Type` is a
    /// `415`, checked before the body is parsed, however valid the JSON in
    /// it.
    #[tokio::test]
    async fn a_body_that_is_not_json_is_a_415_on_every_post_route() {
        let fixture = fixture();
        let operations = [
            BeaconOperation::ProposerSlashing(signed_proposer_slashing(&fixture, 5, (1, 2))),
            BeaconOperation::AttesterSlashing(double_vote_slashing(&fixture)),
            BeaconOperation::VoluntaryExit(signed_exit(&fixture, 3)),
            BeaconOperation::BlsToExecutionChange(signed_change(&fixture, 0, 0)),
        ];
        let mut answers = Vec::new();
        for content_type in ["application/octet-stream", "text/plain"] {
            for operation in &operations {
                let (uri, body) = route_and_body(operation);
                let request = Request::post(uri)
                    .header("content-type", content_type)
                    .header("eth-consensus-version", "fulu")
                    .body(Body::from(body))
                    .unwrap();
                let (status, _, json) = send(&fixture, request).await;
                answers.push((content_type, uri, status, json["code"].clone()));
            }
        }
        let expected: Vec<_> = answers
            .iter()
            .map(|&(content_type, uri, _, _)| {
                (
                    content_type,
                    uri,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    serde_json::json!(415),
                )
            })
            .collect();
        assert_eq!(answers, expected);
        assert!(fixture.network.operations.lock().unwrap().is_empty());
        for operation in &operations {
            assert!(!fixture.store.operation_pool().contains(operation));
        }
    }

    #[tokio::test]
    async fn malformed_json_is_a_400() {
        let fixture = fixture();
        for uri in [
            EXITS,
            "/eth/v1/beacon/pool/proposer_slashings",
            "/eth/v2/beacon/pool/attester_slashings",
            CHANGES,
        ] {
            let (status, _) = post(&fixture, uri, b"{not json".to_vec()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        }
        assert!(fixture.network.operations.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn get_returns_what_was_inserted() {
        let fixture = fixture();
        let exit = signed_exit(&fixture, 3);
        let change = signed_change(&fixture, 0, 0);
        let indexed = electra::IndexedAttestation {
            attesting_indices: vec![5u64].try_into().unwrap(),
            data: shared::AttestationData::default(),
            signature: Default::default(),
        };
        let slashing = electra::AttesterSlashing {
            attestation_1: indexed.clone(),
            attestation_2: indexed,
        };
        let proposer_slashing = shared::ProposerSlashing::default();
        {
            let mut pool = fixture.store.operation_pool();
            pool.insert(BeaconOperation::VoluntaryExit(exit.clone()));
            pool.insert(BeaconOperation::BlsToExecutionChange(change.clone()));
            pool.insert(BeaconOperation::AttesterSlashing(slashing.clone()));
            pool.insert(BeaconOperation::ProposerSlashing(proposer_slashing.clone()));
        }

        let (status, _, json) = get(&fixture, EXITS).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"], serde_json::to_value([&exit]).unwrap());

        let (_, _, json) = get(&fixture, CHANGES).await;
        assert_eq!(json["data"], serde_json::to_value([&change]).unwrap());

        let (_, _, json) = get(&fixture, "/eth/v1/beacon/pool/proposer_slashings").await;
        assert_eq!(
            json["data"],
            serde_json::to_value([&proposer_slashing]).unwrap()
        );

        let (status, headers, json) = get(&fixture, "/eth/v2/beacon/pool/attester_slashings").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["eth-consensus-version"], "fulu");
        assert_eq!(json["version"], "fulu");
        assert_eq!(json["data"], serde_json::to_value([&slashing]).unwrap());
    }

    /// The head is before the fork boundary and the wall clock after it: the
    /// version is the clock's fork, not the head's.
    #[tokio::test]
    async fn the_attester_slashings_version_follows_the_wall_clock_not_the_head() {
        let mut fixture = fixture();
        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let config = fixture.store.config();
        let head_fork = config.fork_at_epoch(compute_epoch_at_slot(state.slot()));
        let wall_epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&fixture.store));
        let wall_fork = config.fork_at_epoch(wall_epoch);
        assert_ne!(
            head_fork, wall_fork,
            "the head must sit before a fork boundary the clock is past"
        );
        fixture.store = beacon_store_at(state).0;

        let (status, headers, json) = get(&fixture, "/eth/v2/beacon/pool/attester_slashings").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["eth-consensus-version"], wall_fork.as_str());
        assert_eq!(json["version"], wall_fork.as_str());
    }

    #[tokio::test]
    async fn a_mixed_bls_change_batch_pools_the_valid_one_and_reports_the_other() {
        let fixture = fixture();
        let good = signed_change(&fixture, 0, 0);
        // Validator 1's change signed by validator 2's key.
        let bad = signed_change(&fixture, 1, 2);
        let body = serde_json::to_vec(&[good.clone(), bad]).unwrap();
        let (status, json) = post(&fixture, CHANGES, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let failures = json["failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["index"], 1);
        assert_eq!(
            fixture.store.operation_pool().bls_to_execution_changes(),
            vec![good.clone()]
        );
        assert_eq!(
            *fixture.network.operations.lock().unwrap(),
            vec![BeaconOperation::BlsToExecutionChange(good)]
        );
    }
}
