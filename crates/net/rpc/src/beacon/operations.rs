//! The operation pool endpoints: how a validator client or an operator hands
//! this node a slashing, a voluntary exit or a BLS-to-execution change, and
//! how either reads the pool back.
//!
//! | Route | GET | POST |
//! |---|---|---|
//! | `/eth/v1/beacon/pool/proposer_slashings` | pool list | one `ProposerSlashing` (PQ's, at a PQ epoch) |
//! | `/eth/v2/beacon/pool/attester_slashings` | pool list, with `version` and `Eth-Consensus-Version` | one electra `AttesterSlashing` (PQ's, at a PQ epoch) |
//! | `/eth/v1/beacon/pool/voluntary_exits` | pool list | one `SignedVoluntaryExit` |
//! | `/eth/v1/beacon/pool/bls_to_execution_changes` | pool list | array of `SignedBLSToExecutionChange` |
//!
//! These are the routes Lighthouse and Prysm both serve. The v1 attester
//! slashings route is omitted: Prysm removed it, and fulu only has
//! electra-shaped slashings.
//!
//! A POSTed operation is checked with the same rules gossip applies to a
//! peer's (`gossip::operations::validate`), against a fresh seen set: the
//! node's own gossip seen set holds what peers sent, and a node never receives
//! its own messages. An accepted operation is pooled, for block production,
//! and published. Validating first is not optional: a peer that relays invalid
//! operations has its gossipsub score cut.
//!
//! While the wall clock is in a PQ epoch the two slashing routes speak the PQ
//! fork's containers instead (leanXMSS header signatures; a proof of each
//! vote's signatures), on both verbs: the pool keeps the two families apart,
//! and a PQ block packs only its own. A posted PQ slashing goes through PQ's
//! gossip rules (`gossip::pq`), which verify its signatures or proofs, one
//! submission at a time ([`PQ_SLASHING_CHECKS`]): the others wait, and one
//! that waited [`PQ_SLASHING_CHECK_WAIT`] is answered `503`.
//!
//! A published attester slashing also reaches this node's fork choice: the
//! network actor hands it to the chain actor, which runs
//! `on_attester_slashing` on it, as it does for one accepted from gossip.
//! Nothing here touches fork choice itself.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_blockchain::EventBus;
use ethlambda_network_api::{GossipEvent, PqGossipObject, RpcToP2PRef};
use ethlambda_state_transition::beacon::gossip::{
    self, Outcome,
    operations::{SeenOperations, validate},
};
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    containers::{capella::SignedBLSToExecutionChange, electra, pq, shared},
    fork::ForkName,
    operation::BeaconOperation,
    primitives::{Root, ValidatorIndex},
    signing::compute_epoch_at_slot,
};
use ethlambda_types::primitives::HashTreeRoot as _;
use serde::de::DeserializeOwned;
use tokio::sync::Semaphore;
use tracing::{debug, error, warn};

use crate::beacon::{
    ApiError, emit_accepted,
    pool::{Failure, batch_response},
};
use crate::shared::content::with_consensus_version;

pub(crate) fn routes() -> Router<Store> {
    let places = PqSlashingPlaces(Arc::new(Semaphore::new(PQ_SLASHING_SUBMISSIONS)));
    Router::new()
        .route(
            "/eth/v1/beacon/pool/proposer_slashings",
            get(get_proposer_slashings).post(post_proposer_slashing),
        )
        .route(
            "/eth/v2/beacon/pool/attester_slashings",
            get(get_attester_slashings)
                .post(post_attester_slashing)
                .layer(DefaultBodyLimit::max(MAX_ATTESTER_SLASHING_BODY_BYTES)),
        )
        .route(
            "/eth/v1/beacon/pool/voluntary_exits",
            get(get_voluntary_exits).post(post_voluntary_exit),
        )
        .route(
            "/eth/v1/beacon/pool/bls_to_execution_changes",
            get(get_bls_to_execution_changes).post(post_bls_to_execution_changes),
        )
        .layer(Extension(places))
}

/// The fork of the wall clock's current epoch, the Beacon API's "active
/// consensus version".
fn active_fork(store: &Store) -> ForkName {
    store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(crate::beacon::node::wall_slot(store)))
}

async fn get_proposer_slashings(State(store): State<Store>) -> Response {
    if active_fork(&store) == ForkName::Pq {
        let data = store.operation_pool().pq_proposer_slashings();
        return crate::json_response(serde_json::json!({ "data": data }));
    }
    let data = store.operation_pool().proposer_slashings();
    crate::json_response(serde_json::json!({ "data": data }))
}

/// The pool's attester slashings, versioned by the fork of the wall clock's
/// current epoch, as the Beacon API's "active consensus version" means. The
/// head's fork lags the clock at a fork boundary whose block is late or
/// missing, and a validator client would then decode the list as the wrong
/// fork's container.
///
/// The pool holds electra-shaped slashings. Their JSON is the same for every
/// fork (the containers differ only in the SSZ list bound of the attesting
/// indices), so no conversion is needed for the version to be honest. The PQ
/// fork's are another container, held apart, and listed at a PQ epoch
/// ([`pq_attester_slashing_list`]).
async fn get_attester_slashings(State(store): State<Store>) -> Response {
    let fork = active_fork(&store);
    let response = if fork == ForkName::Pq {
        match pq_attester_slashing_list(&store).await {
            Some(body) => {
                let mut response = body.into_response();
                let json = axum::http::HeaderValue::from_static(crate::JSON_CONTENT_TYPE);
                let headers = response.headers_mut();
                headers.insert(axum::http::header::CONTENT_TYPE, json);
                response
            }
            None => return ApiError::Internal("Could not list the pool").into_response(),
        }
    } else {
        let data = store.operation_pool().attester_slashings();
        crate::json_response(serde_json::json!({
            "version": fork.as_str(),
            "data": data,
        }))
    };
    with_consensus_version(response, fork)
}

/// The JSON body listing the PQ attester slashings the pool held when it was
/// written, and which those were.
type PqAttesterSlashingList = Option<(Vec<Root>, Bytes)>;

/// The last PQ attester slashing list written. One per process is right: the
/// body is a function of the slashings' roots alone.
static PQ_ATTESTER_SLASHING_LIST: tokio::sync::Mutex<PqAttesterSlashingList> =
    tokio::sync::Mutex::const_new(None);

/// The response body listing the pool's PQ attester slashings, `None` if it
/// could not be written.
///
/// A PQ attester slashing is up to 2.5 MiB, most of it proofs that JSON
/// writes as two characters a byte, and the pool holds up to 32. Written per
/// request, a handful of concurrent requests would each hold a copy of the
/// pool and a body twice its size. So the body is written once for the
/// slashings the pool holds and every request shares those bytes until the
/// pool holds others. The slashings are read from the pool as shared
/// handles, not copied under its lock, and written straight into the body on
/// the blocking pool, one writer at a time.
async fn pq_attester_slashing_list(store: &Store) -> Option<Bytes> {
    pq_attester_slashing_list_in(&PQ_ATTESTER_SLASHING_LIST, store).await
}

/// [`pq_attester_slashing_list`], with the last list written kept in
/// `written`.
///
/// The writer takes the lock on `written` with it and stores the body
/// itself. A request can be dropped while its body is being written (the
/// caller hung up); were the lock the request's, it would be released then
/// with the writer still running and its body going nowhere, and the next
/// request would start a second writer beside it. As it is, the next request
/// waits for that writer and is served what it wrote.
async fn pq_attester_slashing_list_in(
    written: &'static tokio::sync::Mutex<PqAttesterSlashingList>,
    store: &Store,
) -> Option<Bytes> {
    #[derive(serde::Serialize)]
    struct List<'a> {
        version: &'static str,
        data: Vec<&'a pq::AttesterSlashing>,
    }

    let mut written = written.lock().await;
    let held = store.operation_pool().shared_pq_attester_slashings();
    let roots: Vec<Root> = held.iter().map(|(root, _)| *root).collect();
    if let Some((listed, body)) = written.as_ref()
        && *listed == roots
    {
        return Some(body.clone());
    }
    let write = tokio::task::spawn_blocking(move || {
        let list = List {
            version: ForkName::Pq.as_str(),
            data: held.iter().map(|(_, slashing)| &**slashing).collect(),
        };
        let body = Bytes::from(serde_json::to_vec(&list)?);
        *written = Some((roots, body.clone()));
        Ok::<_, serde_json::Error>(body)
    });
    match write.await {
        Ok(Ok(body)) => Some(body),
        Ok(Err(err)) => {
            error!(%err, "Failed to write the PQ attester slashing list");
            None
        }
        Err(err) => {
            error!(%err, "The task writing the PQ attester slashing list failed");
            None
        }
    }
}

async fn get_voluntary_exits(State(store): State<Store>) -> Response {
    let data = store.operation_pool().voluntary_exits();
    crate::json_response(serde_json::json!({ "data": data }))
}

async fn get_bls_to_execution_changes(State(store): State<Store>) -> Response {
    let data = store.operation_pool().bls_to_execution_changes();
    crate::json_response(serde_json::json!({ "data": data }))
}

async fn post_proposer_slashing(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(places): Extension<PqSlashingPlaces>,
    events: Option<Extension<EventBus>>,
    body: Bytes,
) -> Response {
    if active_fork(&store) == ForkName::Pq {
        let wrap = |slashing| PqSlashing::Proposer(Box::new(slashing));
        return submit_pq::<pq::ProposerSlashing>(&store, &p2p, &body, wrap, &places.0).await;
    }
    let events = events.map(|Extension(events)| events);
    submit::<shared::ProposerSlashing>(
        &store,
        &p2p,
        events.as_ref(),
        &body,
        "proposer slashing",
        BeaconOperation::ProposerSlashing,
    )
    .await
}

async fn post_attester_slashing(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(places): Extension<PqSlashingPlaces>,
    events: Option<Extension<EventBus>>,
    body: Bytes,
) -> Response {
    if active_fork(&store) == ForkName::Pq {
        let wrap = |slashing| PqSlashing::Attester(Box::new(slashing));
        return submit_pq::<pq::AttesterSlashing>(&store, &p2p, &body, wrap, &places.0).await;
    }
    let events = events.map(|Extension(events)| events);
    submit::<electra::AttesterSlashing>(
        &store,
        &p2p,
        events.as_ref(),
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
    body: Bytes,
) -> Response {
    let events = events.map(|Extension(events)| events);
    submit::<shared::SignedVoluntaryExit>(
        &store,
        &p2p,
        events.as_ref(),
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
    body: Bytes,
) -> Response {
    let events = events.map(|Extension(events)| events);
    let Ok(changes) = serde_json::from_slice::<Vec<SignedBLSToExecutionChange>>(&body) else {
        return ApiError::BadRequest("invalid request body").into_response();
    };
    let mut failures = Vec::new();
    for (index, change) in changes.into_iter().enumerate() {
        let validator = change.message.validator_index;
        let operation = BeaconOperation::BlsToExecutionChange(change);
        if let Err(rejection) = accept(
            &store,
            &p2p,
            events.as_ref(),
            operation,
            "BLS to execution change",
        )
        .await
        {
            // An internal failure stays a failure entry, as a publish failure
            // does for the attestation pool.
            let message = rejection.message();
            warn!(validator, reason = %message, "Refused a submitted BLS to execution change");
            failures.push(Failure {
                index,
                message: message.to_string().into(),
            });
        }
    }
    batch_response(
        failures,
        "some BLS to execution changes failed validation and were not published",
    )
}

/// Parses one operation of type `T`, then validates, pools and publishes it.
async fn submit<T: DeserializeOwned>(
    store: &Store,
    p2p: &RpcToP2PRef,
    events: Option<&EventBus>,
    body: &[u8],
    kind: &'static str,
    wrap: fn(T) -> BeaconOperation,
) -> Response {
    let Ok(operation) = serde_json::from_slice::<T>(body) else {
        return ApiError::BadRequest("invalid request body").into_response();
    };
    match accept(store, p2p, events, wrap(operation), kind).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(Rejection::Refused(message)) => {
            warn!(kind, reason = %message, "Refused a submitted operation");
            bad_request(message)
        }
        Err(Rejection::Internal(message)) => ApiError::Internal(message).into_response(),
        Err(Rejection::Busy(message)) => ApiError::ServiceUnavailable(message).into_response(),
    }
}

/// Why `accept` did not take an operation.
enum Rejection {
    /// The operation failed validation: the caller's fault, a 400.
    Refused(String),
    /// The node could not finish the job: a 500.
    Internal(&'static str),
    /// The node is checking as many as it does at once, and this one's turn
    /// did not come in time: a 503, and the caller may try again.
    Busy(&'static str),
}

impl Rejection {
    fn message(&self) -> &str {
        match self {
            Self::Refused(message) => message,
            Self::Internal(message) | Self::Busy(message) => message,
        }
    }
}

/// The largest body the attester slashings route reads. A PQ attester
/// slashing is up to `MAX_ATTESTER_SLASHING_SIZE_PQ` (2.5 MiB) of SSZ, most
/// of it its two proofs, and JSON spends two characters on each of their
/// bytes and up to three per byte of a quoted index, so axum's 2 MiB default
/// would answer a valid one with 413.
const MAX_ATTESTER_SLASHING_BODY_BYTES: usize = 8 * 1024 * 1024;

/// How many PQ slashings submitted to the pool routes are validated at once.
///
/// A PQ attester slashing that names a slashable validator and two
/// conflicting votes has its two leanVM proofs verified, whoever sent it and
/// whatever the proofs hold, and a junk proof costs about as much to refuse
/// as an honest one to verify (leanEthereum/leanVM#1035). Gossip bounds those
/// checks with the p2p actor's permit pool; without a bound here the same
/// message posted to an exposed API port would run on every blocking thread
/// the runtime has, beside the prover. One at a time: an operator's slashing
/// is rare, and it waits its turn ([`PQ_SLASHING_CHECK_WAIT`]) rather than
/// being refused.
const PQ_SLASHING_CHECKS: usize = 1;

/// How long a submitted PQ slashing waits for its turn to be validated
/// before the node answers 503.
const PQ_SLASHING_CHECK_WAIT: Duration = Duration::from_secs(10);

/// The permits [`PQ_SLASHING_CHECKS`] counts.
static PQ_SLASHING_PERMITS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(PQ_SLASHING_CHECKS)));

/// How many submitted PQ slashings the node holds at once, the one being
/// validated and those waiting their turn.
///
/// A waiting submission keeps its request body and the slashing read from
/// it, megabytes for an attester slashing, for up to
/// [`PQ_SLASHING_CHECK_WAIT`]. Nothing else bounds how many wait, so one
/// past this many is answered 503 at once, before its body is parsed. The
/// bodies still arriving are the server's to bound, as for every route.
const PQ_SLASHING_SUBMISSIONS: usize = 4;

/// The places [`PQ_SLASHING_SUBMISSIONS`] counts, one set per router.
#[derive(Clone)]
struct PqSlashingPlaces(Arc<Semaphore>);

/// Validates `operation` under the gossip rules, then pools and publishes it,
/// and reports it on the event stream as gossip's accepts are.
async fn accept(
    store: &Store,
    p2p: &RpcToP2PRef,
    events: Option<&EventBus>,
    operation: BeaconOperation,
    kind: &'static str,
) -> Result<(), Rejection> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    // The signature checks are pairings, so they run off the async threads.
    let outcome = {
        let store = store.clone();
        let operation = operation.clone();
        tokio::task::spawn_blocking(move || {
            validate(&SeenOperations::default(), &store, &operation, now_ms)
        })
        .await
        .map_err(|err| {
            error!(%err, kind, "Operation validation task failed");
            Rejection::Internal("validation did not complete")
        })?
    };
    if outcome != Outcome::Accept {
        let (verdict, reason) = outcome.labels();
        return Err(Rejection::Refused(format!(
            "{kind} refused: {verdict}: {reason}"
        )));
    }
    // Pooled as well as published: gossip never delivers a node its own
    // messages, so without this a block this node proposes would miss it.
    store.operation_pool().insert(operation.clone());
    emit_accepted(events, || {
        GossipEvent::Operation(Box::new(operation.clone()))
    });
    p2p.publish_beacon_operation(operation)
        .map_err(|_| Rejection::Internal("the network actor is not running"))?;
    debug!(kind, "Accepted operation for gossip");
    Ok(())
}

/// A PQ slashing a caller submitted.
#[derive(Clone)]
enum PqSlashing {
    Proposer(Box<pq::ProposerSlashing>),
    Attester(Box<pq::AttesterSlashing>),
}

impl PqSlashing {
    fn kind(&self) -> &'static str {
        match self {
            Self::Proposer(_) => "PQ proposer slashing",
            Self::Attester(_) => "PQ attester slashing",
        }
    }

    /// PQ's gossip rules for it, against a fresh seen set (see the module
    /// documentation), and for an accepted attester slashing the validators
    /// fork choice is to stop counting. Verifies leanXMSS signatures or
    /// leanVM proofs.
    fn validate(&self, store: &Store) -> (Outcome, Vec<ValidatorIndex>) {
        let seen = SeenOperations::default();
        match self {
            Self::Proposer(slashing) => {
                let outcome = match gossip::pq::proposer_slashing_cheap_checks(&seen, slashing) {
                    Ok(()) => gossip::pq::proposer_slashing_stateful_checks(store, slashing),
                    Err(outcome) => outcome,
                };
                (outcome, Vec::new())
            }
            Self::Attester(slashing) => {
                match gossip::pq::attester_slashing_cheap_checks(&seen, slashing) {
                    Ok(()) => gossip::pq::attester_slashing_verdict(store, slashing),
                    Err(outcome) => (outcome, Vec::new()),
                }
            }
        }
    }

    /// Whether the pool holds it already: this attester slashing, or a
    /// slashing of this proposer. Such a submission was validated, and
    /// pooled after gossip delivered it or the p2p actor took it to publish,
    /// and is answered without doing any of it again, so repeating a request
    /// does not repeat its proof verification.
    fn is_pooled(&self, store: &Store) -> bool {
        let pool = store.operation_pool();
        match self {
            Self::Proposer(slashing) => {
                pool.holds_pq_proposer_slashing(slashing.signed_header_1.message.proposer_index)
            }
            Self::Attester(slashing) => pool.holds_pq_attester_slashing(&slashing.hash_tree_root()),
        }
    }
}

/// [`submit`] for one PQ slashing of type `T`, holding one of `places` from
/// before the body is parsed until the answer, and answering 503 when none
/// is free.
async fn submit_pq<T: DeserializeOwned>(
    store: &Store,
    p2p: &RpcToP2PRef,
    body: &[u8],
    wrap: fn(T) -> PqSlashing,
    places: &Semaphore,
) -> Response {
    let Ok(_place) = places.try_acquire() else {
        warn!("Too many submitted PQ slashings are held; refusing another");
        let busy = "the node is holding as many PQ slashings as it validates; try again";
        return ApiError::ServiceUnavailable(busy).into_response();
    };
    let Ok(slashing) = serde_json::from_slice::<T>(body) else {
        return ApiError::BadRequest("invalid request body").into_response();
    };
    let slashing = wrap(slashing);
    let kind = slashing.kind();
    match accept_pq(store, p2p, slashing).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(Rejection::Refused(message)) => {
            warn!(kind, reason = %message, "Refused a submitted operation");
            bad_request(message)
        }
        Err(Rejection::Internal(message)) => ApiError::Internal(message).into_response(),
        Err(Rejection::Busy(message)) => ApiError::ServiceUnavailable(message).into_response(),
    }
}

/// Validates `slashing` under PQ's gossip rules, then pools and publishes
/// it. The p2p actor also tells fork choice of an attester slashing's
/// validators, as it does for one a peer sent.
async fn accept_pq(
    store: &Store,
    p2p: &RpcToP2PRef,
    slashing: PqSlashing,
) -> Result<(), Rejection> {
    let permits = PQ_SLASHING_PERMITS.clone();
    accept_pq_within(store, p2p, slashing, permits, PQ_SLASHING_CHECK_WAIT).await
}

/// [`accept_pq`], validating under a permit of `permits` it waits at most
/// `wait` for.
async fn accept_pq_within(
    store: &Store,
    p2p: &RpcToP2PRef,
    slashing: PqSlashing,
    permits: Arc<Semaphore>,
    wait: Duration,
) -> Result<(), Rejection> {
    let kind = slashing.kind();
    if slashing.is_pooled(store) {
        debug!(kind, "A submitted PQ slashing is already pooled");
        return Ok(());
    }
    let Ok(Ok(permit)) = tokio::time::timeout(wait, permits.acquire_owned()).await else {
        warn!(kind, "Too many submitted PQ slashings are being validated");
        return Err(Rejection::Busy(
            "the node is validating other PQ slashings; try again",
        ));
    };
    // Asked again with the permit held: the same slashing submitted twice at
    // once waits here for the first one's check, and then finds it pooled.
    if slashing.is_pooled(store) {
        debug!(kind, "A submitted PQ slashing is already pooled");
        return Ok(());
    }
    // The checks verify signatures or proofs, so they run off the async
    // threads. The permit goes with them: a request dropped while its check
    // runs must not free the check's place before the check ends.
    let (outcome, equivocators) = {
        let store = store.clone();
        let slashing = slashing.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            slashing.validate(&store)
        })
        .await
        .map_err(|err| {
            error!(%err, kind, "Operation validation task failed");
            Rejection::Internal("validation did not complete")
        })?
    };
    if outcome != Outcome::Accept {
        let (verdict, reason) = outcome.labels();
        return Err(Rejection::Refused(format!(
            "{kind} refused: {verdict}: {reason}"
        )));
    }
    // Pooled as well as published, for the same reason as `accept`, and
    // only once the p2p actor has it to publish: a slashing pooled ahead of a
    // publish that failed would be answered as already pooled when the
    // caller tried again, and never be published. A valid slashing the pool
    // does not keep (it convicts nobody new, or the pool is full of
    // slashings convicting more) is published all the same: other nodes'
    // proposers may have room for it, and fork choice hears of it.
    let object = match &slashing {
        PqSlashing::Proposer(slashing) => PqGossipObject::ProposerSlashing(slashing.clone()),
        PqSlashing::Attester(slashing) => PqGossipObject::AttesterSlashing {
            slashing: slashing.clone(),
            equivocators,
        },
    };
    p2p.publish_pq_gossip(object)
        .map_err(|_| Rejection::Internal("the network actor is not running"))?;
    let pooled = match slashing {
        PqSlashing::Proposer(slashing) => store
            .operation_pool()
            .insert_pq_proposer_slashing(*slashing),
        PqSlashing::Attester(slashing) => gossip::pq::pool_attester_slashing(store, *slashing),
    };
    debug!(kind, pooled, "Accepted operation for gossip");
    Ok(())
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
    use ethlambda_types::beacon::{
        constants::{
            DOMAIN_BEACON_PROPOSER, DOMAIN_BLS_TO_EXECUTION_CHANGE, DOMAIN_VOLUNTARY_EXIT,
        },
        containers::{BeaconState, capella::BLSToExecutionChange},
        fork::ForkName,
        primitives::ExecutionAddress,
        signing::{compute_epoch_at_slot, compute_signing_root, compute_start_slot_at_epoch},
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
        let (store, _root) = beacon_store_at(state.clone());
        Fixture {
            store,
            state,
            network: Arc::new(RecordingNetwork::default()),
        }
    }

    fn signed_exit(fixture: &Fixture, validator_index: u64) -> shared::SignedVoluntaryExit {
        let exit = shared::VoluntaryExit {
            epoch: compute_epoch_at_slot(fixture.state.slot()),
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

    const PROPOSER_SLASHINGS: &str = "/eth/v1/beacon/pool/proposer_slashings";
    const ATTESTER_SLASHINGS: &str = "/eth/v2/beacon/pool/attester_slashings";

    /// A network that has been at PQ since genesis, so the wall clock's
    /// epoch is a PQ one.
    fn pq_fixture() -> Fixture {
        use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
        let config = ethlambda_types::beacon::config::Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Heze, 0)
            .with_fork_epoch(ForkName::Pq, 0);
        let state = with_validators_at(ForkName::Pq, 64);
        let (store, _root) = crate::test_utils::beacon_store_with_config(state.clone(), config);
        Fixture {
            store,
            state,
            network: Arc::new(RecordingNetwork::default()),
        }
    }

    /// Two headers of `proposer_index` at one slot, differing in `body_root`
    /// unless `same`. The signatures are empty.
    fn pq_proposer_slashing(proposer_index: u64, same: bool) -> pq::ProposerSlashing {
        let mut slashing = pq::ProposerSlashing::default();
        slashing.signed_header_1.message.proposer_index = proposer_index;
        slashing.signed_header_2.message.proposer_index = proposer_index;
        if !same {
            slashing.signed_header_2.message.body_root.0[0] = 1;
        }
        slashing
    }

    /// Two votes of `indices` for targets at `target_epochs`, with empty
    /// proofs: a double vote when the two epochs are equal and the data
    /// differs, which a differing `index` makes it do.
    fn pq_attester_slashing(indices: &[u64], target_epochs: [u64; 2]) -> pq::AttesterSlashing {
        let attestation = |target_epoch: u64, index: u64| {
            let mut attestation = pq::IndexedAttestation {
                attesting_indices: indices.to_vec().try_into().unwrap(),
                data: Default::default(),
                proof: Default::default(),
            };
            attestation.data.target.epoch = target_epoch;
            attestation.data.index = index;
            attestation
        };
        pq::AttesterSlashing {
            attestation_1: attestation(target_epochs[0], 0),
            attestation_2: attestation(target_epochs[1], 1),
        }
    }

    /// At a PQ epoch the two slashing routes list the PQ pool, which a PQ
    /// block packs from, and none of the other forks' slashings.
    #[tokio::test]
    async fn at_a_pq_epoch_the_slashing_routes_list_the_pq_pool() {
        let fixture = pq_fixture();
        let proposer = pq_proposer_slashing(3, false);
        let attester = pq_attester_slashing(&[4, 5], [2, 2]);
        assert!(gossip::pq::pool_attester_slashing(
            &fixture.store,
            attester.clone()
        ));
        {
            let mut pool = fixture.store.operation_pool();
            assert!(pool.insert_pq_proposer_slashing(proposer.clone()));
            assert!(pool.insert_proposer_slashing(Default::default()));
        }

        let (status, _, json) = get(&fixture, PROPOSER_SLASHINGS).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"], serde_json::to_value([&proposer]).unwrap());

        let (status, headers, json) = get(&fixture, ATTESTER_SLASHINGS).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["eth-consensus-version"], "pq");
        assert_eq!(json["version"], "pq");
        assert_eq!(json["data"], serde_json::to_value([&attester]).unwrap());

        // The list follows the pool: the body written for one set of
        // slashings is not served for another.
        let (_, _, again) = get(&fixture, ATTESTER_SLASHINGS).await;
        assert_eq!(again, json);
        let another = pq_attester_slashing(&[6], [3, 3]);
        let added = gossip::pq::pool_attester_slashing(&fixture.store, another.clone());
        assert!(added);
        let (_, _, json) = get(&fixture, ATTESTER_SLASHINGS).await;
        let listed = json["data"].as_array().expect("a list");
        assert_eq!(listed.len(), 2);
        for slashing in [&attester, &another] {
            assert!(listed.contains(&serde_json::to_value(slashing).unwrap()));
        }
    }

    /// A PQ slashing posted at a PQ epoch is read as the PQ container and
    /// judged by PQ's gossip rules: one that is no slashing is refused by
    /// name, and neither pooled nor published.
    #[tokio::test]
    async fn a_posted_pq_slashing_is_judged_by_the_pq_rules() {
        let fixture = pq_fixture();

        let same_headers = serde_json::to_vec(&pq_proposer_slashing(3, true)).unwrap();
        let (status, json) = post(&fixture, PROPOSER_SLASHINGS, same_headers).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let message = json["message"].as_str().unwrap();
        assert!(
            message.starts_with("PQ proposer slashing refused: reject"),
            "{message}"
        );

        // Targets two epochs apart with equal sources: neither a double vote
        // nor a surround vote.
        let unrelated = serde_json::to_vec(&pq_attester_slashing(&[4, 5], [2, 4])).unwrap();
        let (status, json) = post(&fixture, ATTESTER_SLASHINGS, unrelated).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let message = json["message"].as_str().unwrap();
        assert!(
            message.starts_with("PQ attester slashing refused: reject"),
            "{message}"
        );

        let pool = fixture.store.operation_pool();
        assert!(pool.pq_proposer_slashings().is_empty());
        assert!(pool.pq_attester_slashings().is_empty());
    }

    /// A double vote by slashable validators, with empty proofs: everything
    /// but the proofs holds, and the route refuses it, so a slashing is
    /// never pooled or published on its data alone.
    #[tokio::test]
    async fn a_posted_pq_slashing_with_no_valid_proof_is_refused() {
        use ethlambda_state_transition::beacon::helpers::predicates::is_slashable_validator;
        let fixture = pq_fixture();
        let slashing = pq_attester_slashing(&[4, 5], [2, 2]);
        let seen = SeenOperations::default();
        assert!(gossip::pq::attester_slashing_cheap_checks(&seen, &slashing).is_ok());
        let epoch = compute_epoch_at_slot(fixture.state.slot());
        for index in [4, 5] {
            let validator = fixture.state.validator(index).unwrap();
            assert!(is_slashable_validator(validator, epoch));
        }

        let body = serde_json::to_vec(&slashing).unwrap();
        let (status, json) = post(&fixture, ATTESTER_SLASHINGS, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(
            json["message"],
            "PQ attester slashing refused: reject: invalid_operation"
        );
        let pool = fixture.store.operation_pool();
        assert!(pool.pq_attester_slashings().is_empty());
    }

    /// A submitted PQ slashing is validated under a permit: while every
    /// permit is held it waits, and past its wait it is answered `Busy`
    /// without having been validated; with a permit free the same slashing
    /// reaches the rules (and is refused by them, being no slashing).
    #[tokio::test]
    async fn a_submitted_pq_slashing_waits_for_a_validation_permit() {
        let fixture = pq_fixture();
        let network: RpcToP2PRef = fixture.network.clone();
        let slashing = || PqSlashing::Proposer(Box::new(pq_proposer_slashing(3, true)));
        let permits = Arc::new(Semaphore::new(1));
        let wait = Duration::from_millis(50);

        let held = permits.clone().acquire_owned().await.unwrap();
        let busy =
            accept_pq_within(&fixture.store, &network, slashing(), permits.clone(), wait).await;
        assert!(matches!(busy, Err(Rejection::Busy(_))));

        drop(held);
        let judged =
            accept_pq_within(&fixture.store, &network, slashing(), permits.clone(), wait).await;
        assert!(matches!(judged, Err(Rejection::Refused(_))));
        assert_eq!(permits.available_permits(), 1, "the check gave it back");
    }

    /// The node holds a bounded number of submitted PQ slashings at once.
    /// One more is answered 503 before its body is parsed, where with a
    /// place free the same body is read and refused for what it is.
    #[tokio::test]
    async fn a_pq_slashing_submitted_with_no_place_free_is_turned_away_unread() {
        let fixture = pq_fixture();
        let network: RpcToP2PRef = fixture.network.clone();
        let wrap = |slashing| PqSlashing::Attester(Box::new(slashing));
        let submit = |places: Arc<Semaphore>| {
            let (store, network) = (fixture.store.clone(), network.clone());
            async move {
                let body = b"not a slashing";
                submit_pq::<pq::AttesterSlashing>(&store, &network, body, wrap, &places).await
            }
        };
        let places = Arc::new(Semaphore::new(1));

        let held = places.clone().acquire_owned().await.unwrap();
        let turned_away = submit(places.clone()).await;
        assert_eq!(turned_away.status(), StatusCode::SERVICE_UNAVAILABLE);

        drop(held);
        let read = submit(places.clone()).await;
        assert_eq!(read.status(), StatusCode::BAD_REQUEST);
        assert_eq!(places.available_permits(), 1, "the answer gave it back");
    }

    /// A list request dropped while its body is being written (the caller
    /// hung up) leaves the lock with the writer, which stores what it wrote:
    /// the next request waits for it and starts no second writer.
    #[tokio::test]
    async fn a_dropped_list_request_leaves_the_lock_and_the_list_to_its_writer() {
        let fixture = pq_fixture();
        let slashing = pq_attester_slashing(&[4, 5], [2, 2]);
        let root = slashing.hash_tree_root();
        assert!(gossip::pq::pool_attester_slashing(&fixture.store, slashing));
        let written: &'static tokio::sync::Mutex<PqAttesterSlashingList> =
            Box::leak(Box::new(tokio::sync::Mutex::new(None)));
        {
            let request = pq_attester_slashing_list_in(written, &fixture.store);
            tokio::pin!(request);
            // Polled once, which starts the writer, and dropped.
            tokio::select! {
                biased;
                _ = &mut request => {}
                () = std::future::ready(()) => {}
            }
        }
        let listed = written.lock().await;
        let (roots, _) = listed.as_ref().expect("the writer stored its list");
        assert_eq!(*roots, vec![root]);
    }

    /// The other forks' slashing has a BLS signature where PQ's has a proof,
    /// so at a PQ epoch it does not parse.
    #[tokio::test]
    async fn at_a_pq_epoch_an_electra_slashing_is_not_a_request_body() {
        let fixture = pq_fixture();
        let mut electra = serde_json::to_value(pq_attester_slashing(&[4, 5], [2, 2])).unwrap();
        for attestation in ["attestation_1", "attestation_2"] {
            let attestation = electra[attestation].as_object_mut().unwrap();
            attestation.remove("proof").expect("PQ's proof");
            let signature = format!("0x{}", "00".repeat(96));
            attestation.insert("signature".into(), signature.into());
        }
        let body = serde_json::to_vec(&electra).unwrap();
        let (status, json) = post(&fixture, ATTESTER_SLASHINGS, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["message"], "invalid request body");
    }

    /// From PQ on, a PQ attester slashing whose proofs verify is pooled and
    /// gossiped as PQ's, with the validators fork choice is to stop counting,
    /// and the pool list answers with it under `pq`. One whose proof fails is
    /// refused, and neither pooled nor gossiped. Submitted again, the pooled
    /// one is answered without being validated or gossiped a second time.
    #[tokio::test]
    async fn a_valid_pq_attester_slashing_is_pooled_and_published_once() {
        use ethlambda_crypto::lean_xmss;
        use ethlambda_state_transition::beacon::helpers::{
            pq::{attestation_message, xmss_message},
            test_state::with_validators_at,
        };
        use ethlambda_types::beacon::{
            config::Config,
            containers::shared::{AttestationData, Checkpoint},
            primitives::{Root, XmssPubkey, XmssSignature},
        };

        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Heze, 0)
            .with_fork_epoch(ForkName::Pq, 0);
        let mut state = with_validators_at(ForkName::Pq, 64);
        let slashed = 5;
        let slot = state.slot();
        let vote = |root_byte: u8| AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(root_byte),
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: compute_epoch_at_slot(slot),
                root: Root::ZERO,
            },
        };
        // A key over one leaf, which signs both votes: only a test signs
        // twice at a leaf.
        let leaf = 0;
        let secret = lean_xmss::SecretKey::pruned(&[7; 32], leaf..=leaf).unwrap();
        let BeaconState::Pq(inner) = &mut state else {
            unreachable!("built at PQ")
        };
        inner
            .validators
            .get_mut(slashed as usize)
            .unwrap()
            .record
            .pubkey = XmssPubkey(secret.public_key().to_bytes()).to_request_key();
        state.apply_pending_mutations();
        let indexed = |data: AttestationData, proven: bool| {
            let message = xmss_message(attestation_message(&state, &data));
            let proof = if proven {
                let signature: XmssSignature = secret.sign(&message, leaf).unwrap().into();
                signature.0.to_vec()
            } else {
                Vec::new()
            };
            pq::IndexedAttestation {
                attesting_indices: vec![slashed].try_into().unwrap(),
                data,
                proof: proof.try_into().unwrap(),
            }
        };
        let slashing = |proven| pq::AttesterSlashing {
            attestation_1: indexed(vote(1), true),
            attestation_2: indexed(vote(2), proven),
        };
        let (store, _root) = crate::test_utils::beacon_store_with_config(state.clone(), config);
        let fixture = Fixture {
            store,
            state: state.clone(),
            network: Arc::new(RecordingNetwork::default()),
        };

        let body = serde_json::to_vec(&slashing(false)).unwrap();
        let (status, json) = post(&fixture, ATTESTER_SLASHINGS, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["message"],
            "PQ attester slashing refused: reject: invalid_operation"
        );
        assert!(
            fixture
                .store
                .operation_pool()
                .pq_attester_slashings()
                .is_empty()
        );
        assert!(fixture.network.pq_gossip.lock().unwrap().is_empty());

        // With the p2p actor stopped a valid one is not published, and so
        // not pooled either: pooled, the retry would be answered from the
        // pool and the slashing never published.
        let body = serde_json::to_vec(&slashing(true)).unwrap();
        let stopped = &fixture.network.fail_operations;
        stopped.store(true, std::sync::atomic::Ordering::Relaxed);
        let (status, _) = post(&fixture, ATTESTER_SLASHINGS, body.clone()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            fixture
                .store
                .operation_pool()
                .pq_attester_slashings()
                .is_empty()
        );
        stopped.store(false, std::sync::atomic::Ordering::Relaxed);

        let (status, _) = post(&fixture, ATTESTER_SLASHINGS, body.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            fixture.store.operation_pool().pq_attester_slashings(),
            vec![slashing(true)]
        );
        assert!(
            fixture
                .store
                .operation_pool()
                .attester_slashings()
                .is_empty()
        );
        // The anchor is both head and justified checkpoint, so the slashing
        // holds on the justified state and its validator goes to fork choice.
        let published = fixture.network.pq_gossip.lock().unwrap().clone();
        assert!(
            matches!(
                &published[..],
                [PqGossipObject::AttesterSlashing { slashing: published, equivocators }]
                    if **published == slashing(true) && equivocators == &[slashed]
            ),
            "{published:?}"
        );

        let (status, headers, json) = get(&fixture, ATTESTER_SLASHINGS).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["eth-consensus-version"], "pq");
        assert_eq!(json["version"], "pq");
        assert_eq!(json["data"], serde_json::json!([slashing(true)]));

        // Again: answered from the pool.
        let (status, _) = post(&fixture, ATTESTER_SLASHINGS, body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fixture.network.pq_gossip.lock().unwrap().len(), 1);
    }

    /// The attester slashings route reads a body past axum's 2 MiB default,
    /// which a PQ slashing's two proofs exceed in JSON, and refuses one past
    /// its own limit before reading it.
    #[tokio::test]
    async fn the_attester_slashings_route_reads_a_pq_sized_body() {
        let fixture = pq_fixture();
        // Not a slashing, so it is refused as a body, having been read.
        let large = vec![b' '; 3 * 1024 * 1024];
        let (status, json) = post(&fixture, ATTESTER_SLASHINGS, large).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");

        let too_large = vec![b' '; MAX_ATTESTER_SLASHING_BODY_BYTES + 1];
        let (status, _) = post(&fixture, ATTESTER_SLASHINGS, too_large).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}
