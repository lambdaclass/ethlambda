//! The payload timeliness committee's validator-facing endpoints.
//!
//! - `POST /eth/v1/validator/duties/ptc/{epoch}`: which slot of an epoch each
//!   requested validator sits in the committee (`get_ptc_assignment`).
//! - `GET /eth/v1/validator/payload_attestation_data`: what a committee member
//!   signs for a slot.
//! - `POST /eth/v1/beacon/pool/payload_attestations`: a member's signed vote,
//!   validated as gossip would, pooled for block production and gossiped.
//! - `GET /eth/v1/beacon/pool/payload_attestations`: what the pool holds,
//!   aggregated per slot and data.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, PoisonError};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Path, Query, Request, State},
    handler::Handler as _,
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::metrics::SyncStatus;
use ethlambda_blockchain::{EventBus, SyncStatusController};
use ethlambda_engine::EngineClient;
use ethlambda_network_api::{GossipEvent, GossipEventKind, RpcToP2PRef};
use ethlambda_state_transition::beacon::{
    fork_choice::payload_due_ms_since_genesis,
    gloas_block_production::aggregate_payload_attestations,
    gossip::{
        IgnoreReason, Outcome, is_future_slot,
        payload_attestation::{
            SeenPayloadAttestations, cheap_checks, stateful_checks, stateful_checks_unverified,
        },
        signatures,
    },
    helpers::{accessors::get_block_root_at_slot, gloas::get_ptc_assignments},
    payload_attestation_pool::SharedPayloadAttestationPool,
    preset,
};
use ethlambda_storage::Store;
use ethlambda_types::{
    beacon::{
        containers::{
            self, BeaconState, SignedBeaconBlock,
            gloas::{PayloadAttestation, PayloadAttestationData, PayloadAttestationMessage},
        },
        fork::ForkName,
        primitives::{BlsSignature, Epoch, Slot, ValidatorIndex, XmssSignature},
        signing::{compute_epoch_at_slot, compute_start_slot_at_epoch},
    },
    primitives::H256,
};
use libssz::SszEncode;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::{
    CustodyColumns,
    beacon::{
        ApiError,
        admission::RpcAdmission,
        emit_accepted, parse_strict_u64, query_u64,
        submissions::{self, Kind, Reservation, SubmissionLedger, TryClaim},
        to_json_bytes,
        validator::{
            JsonObject, decode_strict_list, duties_response, head, json_body,
            require_execution_client, require_validated, state_for_epoch, strict_hex,
            strict_quoted,
        },
    },
    shared::content::{Encoding, ssz_response, with_consensus_version},
};

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        // A JSON body's `Content-Type` is checked on the headers before the
        // body is read (a `415` however long it is), inside the `Accept`
        // layer, so a request refused on both is a `406`.
        .route(
            "/eth/v1/validator/duties/ptc/{epoch}",
            post(post_ptc_duties)
                .route_layer(axum::middleware::from_fn(super::json_body_only))
                .route_layer(axum::middleware::from_fn(super::json_only)),
        )
        .route(
            "/eth/v1/validator/payload_attestation_data",
            get(get_payload_attestation_data),
        )
        // The POST's headers are judged before its body is read, by a layer
        // of the POST alone: the GET is served as before, and another method
        // is still a `405`.
        .route(
            "/eth/v1/beacon/pool/payload_attestations",
            get(get_pool_payload_attestations).post(
                post_pool_payload_attestations.layer(axum::middleware::from_fn(vote_headers)),
            ),
        )
}

// ---------------------------------------------------------------------------
// Duties
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct PtcDuty {
    pubkey: crate::beacon::validator::DutyPubkey,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_index: ValidatorIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: Slot,
}

/// `POST /eth/v1/validator/duties/ptc/{epoch}`.
///
/// The body is a JSON array of quoted validator indices, each an unsigned
/// decimal. Each answers with the first slot of `epoch` whose committee holds
/// it: a validator with several seats still gets one duty per epoch, and one
/// in no committee gets none. An index the head state's registry does not
/// hold is a `400`, whatever the epoch, a pre-gloas one included.
/// The answer is JSON only: an `Accept` refusing JSON is a `406`, and a body
/// under any `Content-Type` but JSON's a `415`.
///
/// `epoch` may be at most one past the wall clock's epoch (or the head's, if
/// that is later). A gloas epoch is answered
/// from the head state's `ptc_window`, which `get_ptc` can read for the
/// state's epoch, the one before and the next one. Anything else (the first
/// gloas epoch while the head is still fulu, or an epoch the head has not
/// caught up to) is answered from a copy of the head state advanced only to
/// the first slot of the earliest epoch whose window covers `epoch`:
/// `epoch - MIN_SEED_LOOKAHEAD`, or the gloas fork epoch when that is later,
/// crossing the gloas upgrade where it falls. So a head one epoch behind the
/// clock that is asked for the clock's next epoch is advanced across one
/// boundary, not two, and reads the entry the epoch precompute or an
/// attestation data request for the clock's epoch already holds; a fulu head
/// asked for the fork epoch or the one after crosses the upgrade once.
///
/// The body's indices are parsed, and the duties computed and encoded, under
/// the API's duty gate (`RpcAdmission::duty_jobs`, see [`duties_response`]),
/// on the blocking pool: on a large registry the epoch transitions are
/// seconds of work, not something to hold a runtime worker for, and a flood
/// of requests is a `503` rather than an unbounded pile of blocking tasks.
/// Nothing but the epoch in the path is read before the gate admits the
/// request, so a malformed body is a `400` only once admitted.
///
/// An epoch before gloas has no committee, so the answer is empty rather than
/// an error: a validator client asks every epoch and reads the empty list as
/// "no duty". This stays a `200`, not the `400` the fork epoch gets below.
///
/// The gloas fork epoch itself is refused with a `400` until its first slot
/// has started by the wall clock, allowing `MAXIMUM_GOSSIP_CLOCK_DISPARITY`
/// (the allowance for clock skew `p2p-interface.md` gives gossip's slot
/// checks), while the head is still before it. Its committee is
/// computed at the fork, by `upgrade_to_gloas`, from the effective balances the
/// last pre-gloas epoch ends with, so until then any answer is one the rest of
/// that epoch can change (beacon-APIs `ptc.yaml`: "Duties for this epoch are
/// not available before the fork").
///
/// `dependent_root` is the block root at `compute_start_slot_at_epoch(epoch - 1) - 1`
/// (the genesis block's at the start), the same definition the attester duties
/// use: the committee window is fixed by the state at the end of the epoch
/// before the previous one. The fork epoch is the exception, for the reason
/// above: its root is the block at `compute_start_slot_at_epoch(epoch) - 1`,
/// the last slot before the fork (the genesis block's when gloas starts at
/// genesis).
///
/// `503` while the node is syncing, as the Beacon API lists: the head
/// state's committees are not yet the chain's.
///
/// PQ's committee has `PTC_SIZE_IZAR` seats and is redrawn by the upgrade, so
/// its fork epoch is treated as gloas's is: not served before the upgrade,
/// with the last pre-upgrade block as its root, and read from a PQ state
/// rather than a pre-PQ head's window. A PQ duty names the 40-byte leanXMSS
/// key.
async fn post_ptc_duties(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    Extension(sync_status): Extension<SyncStatusController>,
    admission: Option<Extension<RpcAdmission>>,
    body: Bytes,
) -> Response {
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    let Some(epoch) = parse_strict_u64(&epoch) else {
        return ApiError::BadRequest("invalid epoch").into_response();
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64);
    duties_response(admission, move || {
        let wanted = parse_validator_indices(&body)?;
        to_json_bytes(&ptc_duties(&store, epoch, &wanted, now_ms)?)
    })
    .await
}

fn parse_validator_indices(body: &[u8]) -> Result<HashSet<ValidatorIndex>, ApiError> {
    let indices: Vec<String> = json_body(body)?;
    if indices.is_empty() {
        return Err(ApiError::BadRequest("no validator indices"));
    }
    let mut wanted = HashSet::with_capacity(indices.len());
    for index in &indices {
        let index: ValidatorIndex =
            parse_strict_u64(index).ok_or(ApiError::BadRequest("invalid validator index"))?;
        // The Beacon API types this route's body `uniqueItems`.
        if !wanted.insert(index) {
            return Err(ApiError::BadRequest("repeated validator index"));
        }
    }
    Ok(wanted)
}

/// The duties of [`post_ptc_duties`], with `now_ms` the wall clock the gloas
/// fork epoch's refusal is judged against.
fn ptc_duties(
    store: &Store,
    epoch: Epoch,
    wanted: &HashSet<ValidatorIndex>,
    now_ms: u64,
) -> Result<serde_json::Value, ApiError> {
    let config = store.config();
    let (head_root, head_state) = head(store)?;
    let state_epoch = compute_epoch_at_slot(head_state.slot());
    // Bounded by the wall clock, as the other duties are (see
    // `validator::epoch_upper_bound`): the store's tick-driven clock still reads
    // the previous epoch until the boundary slot's tick runs, which is when a
    // validator client asks for the next epoch.
    if epoch > crate::beacon::validator::epoch_upper_bound(store, state_epoch) {
        return Err(ApiError::BadRequest(
            "epoch is more than one past the current",
        ));
    }
    // Every index must name a validator of the head's registry, which any
    // state advanced from it below holds as well. Judged before an epoch
    // without a committee is answered empty, so an unknown index is a `400`
    // whatever the epoch, as for attester and sync duties.
    let known = head_state.validator_count();
    if wanted
        .iter()
        .any(|&index| !usize::try_from(index).is_ok_and(|index| index < known))
    {
        return Err(ApiError::BadRequest("unknown validator index"));
    }

    // The fork epoch's committee does not exist until the fork, so it is not
    // served before then (see the handler). Only while the head is before the
    // fork, which leaves a chain with gloas at genesis answerable before
    // genesis: its committee is in the genesis state already.
    let pq_fork_epoch = config.fork_epoch(ForkName::Pq);
    let fork_epoch = epoch == config.gloas_fork_epoch || epoch == pq_fork_epoch;
    let start_slot = compute_start_slot_at_epoch(epoch);
    if fork_epoch && state_epoch < epoch && is_future_slot(&config, start_slot, now_ms) {
        return Err(ApiError::BadRequest(
            "PTC duties for a fork epoch are not available until the fork",
        ));
    }

    // A gloas epoch more than one before the head state's is refused before
    // anything is read off the state: its committee is not in the state's
    // window. A pre-gloas epoch has no committee to read, so it is answered
    // (empty, below) as long as its dependent root still is.
    let gloas_epoch = epoch >= config.gloas_fork_epoch;
    if gloas_epoch && epoch.saturating_add(1) < state_epoch {
        return Err(ApiError::BadRequest(
            "epoch is more than one before the head state's",
        ));
    }

    // The fork epoch's committee is fixed by the last state before the fork,
    // every other epoch's by the end of the epoch before the previous one. Both
    // saturate to the genesis block's slot.
    let dependent_slot = if fork_epoch {
        start_slot.saturating_sub(1)
    } else {
        compute_start_slot_at_epoch(epoch.saturating_sub(1)).saturating_sub(1)
    };
    // Outside the state's root window only for an epoch far behind the head,
    // which is the caller's to fix (a `400`), not the node's failure.
    let dependent_root = if dependent_slot >= head_state.slot() {
        head_root
    } else {
        get_block_root_at_slot(&head_state, dependent_slot).map_err(|_| {
            ApiError::BadRequest(
                "epoch is too far before the head state for its dependent root to be known",
            )
        })?
    };
    let execution_optimistic =
        crate::shared::optimistic::head_at_is_optimistic(store, head_state.slot(), head_root);
    let respond = |duties: Vec<PtcDuty>| {
        serde_json::json!({
            "dependent_root": dependent_root,
            "execution_optimistic": execution_optimistic,
            "data": duties,
        })
    };

    // Before gloas there is no committee: an empty `200`, not an error, so a
    // client can ask every epoch.
    if !gloas_epoch {
        return Ok(respond(Vec::new()));
    }

    // A gloas, heze or PQ head carries the committee window; a pre-PQ head's
    // does not hold PQ's committee. Otherwise the head is advanced to the
    // first epoch whose window covers `epoch`, `MIN_SEED_LOOKAHEAD` before it.
    // Never before the gloas upgrade, which draws the first window, nor,
    // across the PQ upgrade, before that one, since it draws its epoch's and
    // the next's committees again. Advancing to `epoch` itself would run an
    // epoch transition more than the answer needs, and miss the entry the
    // epoch precompute leaves when the head is a slot short of the boundary.
    // Through fork choice's checkpoint-state cache (`attestation_data` and
    // the proposer and attester duties read the same entries), so a repeated
    // request does no epoch processing.
    let crosses_pq_upgrade =
        crate::beacon::validator::crosses_pq_upgrade(store, &head_state, epoch);
    let readable_from_head = head_state.gloas_family().is_some()
        && epoch <= state_epoch.saturating_add(preset::MIN_SEED_LOOKAHEAD)
        && !crosses_pq_upgrade;
    let state: Arc<BeaconState> = if readable_from_head {
        head_state
    } else {
        let mut window_epoch = epoch
            .saturating_sub(preset::MIN_SEED_LOOKAHEAD)
            .max(config.gloas_fork_epoch);
        if crosses_pq_upgrade {
            window_epoch = window_epoch.max(pq_fork_epoch);
        }
        state_for_epoch(store, head_root, window_epoch)?
    };

    let assignments = get_ptc_assignments(&state, epoch, wanted, &config)
        .map_err(|_| ApiError::Internal("the payload timeliness committee is unavailable"))?;
    let mut duties: Vec<PtcDuty> = assignments
        .into_iter()
        .filter_map(|(validator_index, slot)| {
            let pubkey = crate::beacon::validator::duty_pubkey(&state, validator_index).ok()?;
            Some(PtcDuty {
                pubkey,
                validator_index,
                slot,
            })
        })
        .collect();
    duties.sort_by_key(|duty| (duty.slot, duty.validator_index));
    Ok(respond(duties))
}

// ---------------------------------------------------------------------------
// Payload attestation data
// ---------------------------------------------------------------------------

/// `GET /eth/v1/validator/payload_attestation_data?slot`.
///
/// For the canonical block of `slot`, meaning the block of that very slot on
/// the head's chain (the head itself when it is one). A slot with no such block
/// answers 204, which tells the validator client to cast no vote: a member
/// votes on the block of its slot, and a slot that went empty has none.
///
/// - `payload_present`: an envelope for the block reached this node before
///   `get_payload_due_ms()` into the slot, the specification's rule, and
///   passes the gossip rules. Its columns and the execution client's verdict
///   do not count, as the specification's note says. A late envelope, or one
///   this node never saw, is `false`.
/// - `blob_data_available`: the bid commits to no blobs, or the payload is
///   already verified (which required them), or every column this node
///   custodies for the block is stored. Columns are verified on arrival, so
///   holding them is the evidence `is_data_available` asks for.
///
/// Refused with a `503`, like attestation data, when the block voted on has an
/// unvalidated execution payload behind it (see [`require_validated`]) and on
/// a node run without an execution client (see [`require_execution_client`]):
/// the answer is signed over the block's root, which an optimistic validator
/// must not do.
async fn get_payload_attestation_data(
    Query(pairs): Query<Vec<(String, String)>>,
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
    Extension(custody): Extension<CustodyColumns>,
    Extension(sync_status): Extension<SyncStatusController>,
    headers: HeaderMap,
) -> Response {
    let encoding = match crate::beacon::accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    // Required, named once, and an unsigned decimal ([`query_u64`]).
    let slot = match query_u64(&pairs, "slot") {
        Ok(Some(slot)) => slot,
        Ok(None) => return ApiError::BadRequest("slot is required").into_response(),
        Err(err) => return err.into_response(),
    };
    if let Err(err) = require_execution_client(&engine) {
        return err.into_response();
    }
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("node is syncing").into_response();
    }
    let data = match payload_attestation_data(&store, &custody.0, slot) {
        Ok(Some(data)) => data,
        Ok(None) => return StatusCode::NO_CONTENT.into_response(),
        Err(err) => return err.into_response(),
    };
    if let Err(err) = require_validated(&store, data.beacon_block_root) {
        return err.into_response();
    }
    let fork = super::envelope_era_fork(&store.config(), slot);
    let response = match encoding {
        Encoding::Ssz => ssz_response(data.to_ssz()),
        Encoding::Json => crate::json_response(serde_json::json!({
            "version": fork.as_str(),
            "data": data,
        })),
    };
    with_consensus_version(response, fork)
}

/// The number of blob commitments in a gloas or heze block's bid.
fn bid_commitment_count(block: &SignedBeaconBlock) -> Option<usize> {
    block
        .execution_payload_bid()
        .map(|bid| bid.blob_kzg_commitments.len())
}

/// The block of `slot` on the head's chain, if there is one.
fn canonical_block_at(store: &Store, slot: Slot) -> Result<Option<H256>, ApiError> {
    let (head_slot, head_root) = store
        .try_beacon_head()
        .map_err(|_| ApiError::Internal("store read failed"))?
        .ok_or(ApiError::Internal("no head block"))?;
    if slot > head_slot {
        return Ok(None);
    }
    if slot == head_slot {
        return Ok(Some(head_root));
    }
    let (_, state) = head(store)?;
    // The state records the latest block at or before the slot, which is the
    // block of a slot only when that slot was not skipped.
    let Ok(root) = get_block_root_at_slot(&state, slot) else {
        return Ok(None);
    };
    Ok(store
        .block_slot_and_state_root(&root)
        .filter(|(block_slot, _)| *block_slot == slot)
        .map(|_| root))
}

fn payload_attestation_data(
    store: &Store,
    custody_columns: &[u64],
    slot: Slot,
) -> Result<Option<PayloadAttestationData>, ApiError> {
    let config = store.config();
    if compute_epoch_at_slot(slot) < config.gloas_fork_epoch {
        return Err(ApiError::BadRequest("slot is before the gloas fork"));
    }
    let Some(root) = canonical_block_at(store, slot)? else {
        return Ok(None);
    };
    let block = store
        .get_signed_block(&root)
        .map_err(|_| ApiError::Internal("store read failed"))?;
    let Some(commitment_count) = block.as_ref().and_then(bid_commitment_count) else {
        return Ok(None);
    };

    // The chain actor records an envelope's arrival once it passes the
    // gossip rules (bid, signature, post-state, block hash), whether or not
    // its columns or the execution client's verdict have come in since.
    let due_ms = payload_due_ms_since_genesis(slot, &config);
    let payload_present = store
        .beacon_envelope_seen_ms(&root)
        .is_some_and(|seen_ms| seen_ms < due_ms);

    let blob_data_available = commitment_count == 0 || store.has_verified_payload(&root) || {
        let present = store
            .data_column_indices_for_strict(slot, &root)
            .map_err(|_| ApiError::Internal("store read failed"))?;
        custody_columns
            .iter()
            .all(|column| present.contains(column))
    };

    Ok(Some(PayloadAttestationData {
        beacon_block_root: root,
        slot,
        payload_present,
        blob_data_available,
    }))
}

// ---------------------------------------------------------------------------
// Pool
// ---------------------------------------------------------------------------

/// One rejected message, in the Beacon API's `IndexedErrorMessage` shape: its
/// position in the submitted array, and why.
#[derive(Debug, Serialize)]
struct Failure {
    index: usize,
    message: String,
}

/// A `PayloadAttestationMessage` as a JSON body must write it (beacon-APIs
/// `Gloas.PayloadAttestationMessage`), read by [`decode_strict_list`]: an
/// object whose `data` is an object too ([`JsonObject`]), every number a
/// quoted unsigned decimal ([`strict_quoted`]), the root and the signature
/// `0x` and the hex digits of their exact width ([`strict_hex`]). `S` is the
/// signature's scheme: BLS, or PQ's leanXMSS.
#[derive(Deserialize)]
#[serde(bound(deserialize = "S: strict_hex::Signature"))]
struct PayloadAttestationMessageJson<S> {
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    validator_index: ValidatorIndex,
    data: JsonObject<PayloadAttestationDataJson>,
    #[serde(deserialize_with = "strict_hex::signature")]
    signature: S,
}

/// The `data` of a [`PayloadAttestationMessageJson`].
#[derive(Deserialize)]
struct PayloadAttestationDataJson {
    #[serde(deserialize_with = "strict_hex::root")]
    beacon_block_root: H256,
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    slot: Slot,
    payload_present: bool,
    blob_data_available: bool,
}

impl From<JsonObject<PayloadAttestationDataJson>> for PayloadAttestationData {
    fn from(JsonObject(data): JsonObject<PayloadAttestationDataJson>) -> Self {
        Self {
            beacon_block_root: data.beacon_block_root,
            slot: data.slot,
            payload_present: data.payload_present,
            blob_data_available: data.blob_data_available,
        }
    }
}

impl From<PayloadAttestationMessageJson<BlsSignature>> for PayloadAttestationMessage {
    fn from(json: PayloadAttestationMessageJson<BlsSignature>) -> Self {
        Self {
            validator_index: json.validator_index,
            data: json.data.into(),
            signature: json.signature,
        }
    }
}

impl From<PayloadAttestationMessageJson<XmssSignature>>
    for containers::pq::PayloadAttestationMessage
{
    fn from(json: PayloadAttestationMessageJson<XmssSignature>) -> Self {
        Self {
            validator_index: json.validator_index,
            data: json.data.into(),
            signature: json.signature,
        }
    }
}

fn into_any_fork<T: Into<containers::PayloadAttestationMessage>>(
    list: Vec<T>,
) -> Vec<containers::PayloadAttestationMessage> {
    list.into_iter().map(Into::into).collect()
}

/// The forks a submitted payload attestation may name.
const VOTE_FORKS: &[ForkName] = &[ForkName::Gloas, ForkName::Heze, ForkName::Pq];

/// The headers of `POST /eth/v1/beacon/pool/payload_attestations`, judged
/// before any of the body is read: `Eth-Consensus-Version` first (missing, or
/// naming a fork that is not one of [`VOTE_FORKS`], a `400`), then `Content-Type`
/// ([`super::BodyEncoding::from_headers`], a `415`). A body past the size
/// limit is therefore answered for its headers, never with a `413` that would
/// hide them.
async fn vote_headers(request: Request, next: Next) -> Response {
    let headers = request.headers();
    let judged = crate::beacon::bids::require_consensus_version(headers, VOTE_FORKS)
        .and_then(|_| super::BodyEncoding::from_headers(headers));
    match judged {
        Ok(_) => next.run(request).await,
        Err(err) => err.into_response(),
    }
}

/// `POST /eth/v1/beacon/pool/payload_attestations`.
///
/// `Eth-Consensus-Version` is required, and must name gloas, or heze, which
/// keeps the container (this node's validator client names the fork of the
/// slot voted in), or PQ, which signs it with leanXMSS; it and
/// `Content-Type` are judged before the body is read ([`vote_headers`]). The
/// body is the SSZ `List[PayloadAttestationMessage, PTC_SIZE]`
/// (`PTC_SIZE_IZAR` at PQ) or a JSON array of the same messages
/// ([`PayloadAttestationMessageJson`]): more than that many of them is a `400`
/// before the pool or the ledger is read. Each
/// message goes through the checks gossip applies to a peer's
/// (`validate_payload_attestation_message_gossip`: the current slot, a known
/// block at the slot, committee membership, the signature), on the blocking
/// pool under the API's submission gate, since a vote that fails them is one every
/// peer would score this node down for relaying.
///
/// Gossip's "first valid payload attestation per validator and slot" holds
/// across this API's requests through the [`SubmissionLedger`]
/// (`beacon::submissions`), read before any check: a message already
/// published through it, or already pooled, is a success that publishes
/// nothing, and a different one from the same validator for the same slot
/// (other data, or another signature) is refused. A valid one is claimed,
/// gossiped (and handed to the chain actor by the publish path, gossip never
/// delivering a node its own messages), and only once that publish was handed
/// to the network actor is the claim committed and the message pooled and
/// reported: a failed publish gives the claim back and leaves nothing behind,
/// so a retry is published afresh. A request racing another's publish of the
/// identical message waits for its outcome. Failures are reported by position
/// and the rest still go out.
#[allow(clippy::too_many_arguments)]
async fn post_pool_payload_attestations(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(pool): Extension<SharedPayloadAttestationPool>,
    events: Option<Extension<EventBus>>,
    ledger: Option<Extension<SubmissionLedger>>,
    admission: Option<Extension<crate::beacon::admission::RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let fork = match crate::beacon::bids::require_consensus_version(&headers, VOTE_FORKS) {
        Ok(fork) => fork,
        Err(err) => return err.into_response(),
    };
    let (decoded, limit) = if fork == ForkName::Pq {
        let decoded = decode_strict_list::<
            containers::pq::PayloadAttestationMessage,
            PayloadAttestationMessageJson<XmssSignature>,
        >(&headers, &body)
        .map(into_any_fork);
        (decoded, preset::ptc_size_izar())
    } else {
        let decoded = decode_strict_list::<
            PayloadAttestationMessage,
            PayloadAttestationMessageJson<BlsSignature>,
        >(&headers, &body)
        .map(into_any_fork);
        (decoded, preset::ptc_size())
    };
    let messages = match decoded {
        Ok(messages) => messages,
        Err(err) => return err.into_response(),
    };
    if messages.len() > limit {
        return ApiError::BadRequest("more payload attestation messages than PTC_SIZE")
            .into_response();
    }
    let ledger = SubmissionLedger::of(ledger);
    let events = events.as_deref();

    // Before any check: what this API already published, and what the pool
    // already holds (from this API or from gossip), each read under one lock
    // for the whole batch. The pool holds no PQ vote: a PQ block carries no
    // payload attestations.
    //
    // A lock a panicking holder poisoned is taken over, here and below: a
    // pool change cut short anywhere still leaves whole, validated messages
    // (at worst a data entry with no vote yet), so what it holds is still
    // sound, and no request is to panic for another's.
    let pooled: Vec<bool> = {
        let pool = pool.lock().unwrap_or_else(PoisonError::into_inner);
        messages
            .iter()
            .map(|message| match message {
                containers::PayloadAttestationMessage::Gloas(message) => pool.contains(message),
                containers::PayloadAttestationMessage::Pq(_) => false,
            })
            .collect()
    };
    let roots: Vec<_> = messages
        .iter()
        .map(containers::PayloadAttestationMessage::signed_root)
        .collect();
    let held = ledger.check_all(
        Kind::PayloadAttestation,
        messages
            .iter()
            .zip(&roots)
            .map(|(message, root)| (message.data().slot, message.validator_index(), *root))
            .collect::<Vec<_>>(),
    );
    let mut failures = Vec::new();
    let mut pending = Vec::new();
    for (index, (((message, root), pooled), held)) in messages
        .into_iter()
        .zip(roots)
        .zip(pooled)
        .zip(held)
        .enumerate()
    {
        let slot = message.data().slot;
        let validator = message.validator_index();
        if pooled {
            debug!(%slot, validator, "Payload attestation already pooled; not republishing");
            continue;
        }
        match held {
            Ok(Reservation::AlreadyPublished) => {
                debug!(%slot, validator, "Payload attestation already published; not republishing");
            }
            Ok(Reservation::Fresh(_)) => pending.push((index, message, root)),
            Err(reason) => {
                warn!(%slot, validator, reason, "Refused a submitted payload attestation");
                failures.push(Failure {
                    index,
                    message: reason.to_owned(),
                });
            }
        }
    }

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    // Not P2P's seen cache: that holds what peers sent, and says nothing about
    // what this node's own validators submit. The ledger covers those. Every
    // signature of the batch is verified together (`check_messages`).
    let verdicts = {
        let store = store.clone();
        let batch: Vec<containers::PayloadAttestationMessage> = pending
            .iter()
            .map(|(_, message, _)| message.clone())
            .collect();
        crate::beacon::admission::RpcAdmission::of(admission)
            .submission_jobs
            .run_blocking(move || check_messages(&store, &batch, now_ms))
            .await
    };
    let verdicts = match verdicts {
        Ok(verdicts) => verdicts,
        Err(err) => return err.into_response(),
    };

    // What the checks passed, in request order, each to be claimed,
    // published and pooled.
    let mut accepted_by_checks = std::collections::VecDeque::new();
    for ((index, message, root), verdict) in pending.into_iter().zip(verdicts) {
        let slot = message.data().slot;
        let validator = message.validator_index();
        if verdict != Outcome::Accept {
            let (outcome, reason) = verdict.labels();
            warn!(%slot, validator, outcome, reason, "Refused a submitted payload attestation");
            failures.push(Failure {
                index,
                message: format!("{outcome}: {reason}"),
            });
            continue;
        }
        accepted_by_checks.push_back((index, message, root));
    }

    // Settled strictly in request order, in runs, as the attestation pool's
    // submissions are (`pool::post_pool_attestations`): a run ends before
    // the first message repeating a `(slot, validator)` of its own, its
    // claims are taken under one lock of the ledger up to the first one that
    // cannot be answered without waiting (the identical message in flight
    // for another request, or a full ledger), everything before that one is
    // published, committed and pooled, and only then, holding no claim, does
    // that one take the one-at-a-time path, which may wait.
    // Each run is scanned once: the messages after a blocked one are still
    // distinct, so they go on as the rest of the same run.
    let mut left_in_run = 0;
    while !accepted_by_checks.is_empty() {
        if left_in_run == 0 {
            left_in_run = submissions::distinct_run_len(
                accepted_by_checks
                    .iter()
                    .map(|(_, message, _)| Some((message.data().slot, message.validator_index()))),
            )
            .max(1);
        }
        let keys = accepted_by_checks
            .iter()
            .take(left_in_run)
            .map(|(_, message, root)| (message.data().slot, message.validator_index(), *root));
        let mut claims = ledger
            .try_claim_prefix(Kind::PayloadAttestation, keys)
            .into_iter();
        let mut committed = Vec::new();
        let mut accepted = Vec::new();
        let mut blocked = None;
        while left_in_run > 0 {
            let Some((index, message, root)) = accepted_by_checks.pop_front() else {
                break;
            };
            left_in_run -= 1;
            let slot = message.data().slot;
            let validator = message.validator_index();
            let claim = match claims.next() {
                Some(TryClaim::Settled(Ok(Reservation::Fresh(Some(claim))))) => claim,
                Some(TryClaim::Settled(Ok(
                    Reservation::Fresh(None) | Reservation::AlreadyPublished,
                ))) => {
                    debug!(%slot, validator, "Payload attestation already published; not republishing");
                    continue;
                }
                Some(TryClaim::Settled(Err(reason))) => {
                    warn!(%slot, validator, reason, "Refused a submitted payload attestation");
                    failures.push(Failure {
                        index,
                        message: reason.to_owned(),
                    });
                    continue;
                }
                Some(TryClaim::InFlight | TryClaim::Full) | None => {
                    blocked = Some((index, message, root));
                    break;
                }
            };
            if !hand_over(&p2p, &message, root) {
                // Dropping the claim gives the key back: a retry is published.
                drop(claim);
                failures.push(Failure {
                    index,
                    message: "the network actor is not running".to_string(),
                });
                continue;
            }
            committed.push(claim);
            accepted.push(message);
        }
        crate::beacon::submissions::Claim::commit_all(committed);
        {
            // Pooled for block production up to heze; a PQ block carries no
            // payload attestations, and its votes reach fork choice alone.
            let mut pool = pool.lock().unwrap_or_else(PoisonError::into_inner);
            for message in &accepted {
                if let containers::PayloadAttestationMessage::Gloas(message) = message {
                    pool.insert(message.clone());
                }
            }
        }
        for message in accepted {
            let (slot, validator) = (message.data().slot, message.validator_index());
            emit_accepted(events, GossipEventKind::PayloadAttestationMessage, || {
                GossipEvent::PayloadAttestationMessage(message)
            });
            debug!(%slot, validator, "Accepted payload attestation for gossip");
        }

        // One at a time: claim, publish, commit, with no `.await` once the
        // claim exists, and none held by this request while it waits.
        let Some((index, message, root)) = blocked else {
            continue;
        };
        let slot = message.data().slot;
        let validator = message.validator_index();
        let claim = match ledger
            .claim(Kind::PayloadAttestation, slot, validator, root)
            .await
        {
            Ok(Reservation::Fresh(Some(claim))) => claim,
            Ok(Reservation::Fresh(None) | Reservation::AlreadyPublished) => {
                debug!(%slot, validator, "Payload attestation already published; not republishing");
                continue;
            }
            Err(reason) => {
                warn!(%slot, validator, reason, "Refused a submitted payload attestation");
                failures.push(Failure {
                    index,
                    message: reason.to_owned(),
                });
                continue;
            }
        };
        if !hand_over(&p2p, &message, root) {
            drop(claim);
            failures.push(Failure {
                index,
                message: "the network actor is not running".to_string(),
            });
            continue;
        }
        claim.commit();
        if let containers::PayloadAttestationMessage::Gloas(message) = &message {
            pool.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(message.clone());
        }
        emit_accepted(events, GossipEventKind::PayloadAttestationMessage, || {
            GossipEvent::PayloadAttestationMessage(message)
        });
        debug!(%slot, validator, "Accepted payload attestation for gossip");
    }

    if failures.is_empty() {
        return StatusCode::OK.into_response();
    }
    failures.sort_by_key(|failure| failure.index);
    let body = serde_json::json!({
        "code": 400,
        "message": "some payload attestations failed validation and were not published",
        "failures": failures,
    });
    let mut response = crate::json_response(body);
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

/// Hand `message`, whose claim the caller holds, to the p2p actor to gossip,
/// with the `cl-ptc` profile's handoff when its slot is sampled: read here,
/// before the p2p actor's mailbox and everything after. `signed_root` is the
/// whole signed message's root, already computed for the submission ledger.
/// `false` when the actor is gone, whose refusal closes the publication as a
/// local failure.
fn hand_over(
    p2p: &RpcToP2PRef,
    message: &containers::PayloadAttestationMessage,
    signed_root: H256,
) -> bool {
    let data = message.data();
    let vote = ethlambda_telemetry::pq_events::ptc::Vote {
        slot: data.slot,
        validator_index: message.validator_index(),
        beacon_block_root: data.beacon_block_root.0,
        payload_present: data.payload_present,
        blob_data_available: data.blob_data_available,
    };
    let publication = ethlambda_telemetry::pq_events::ptc::publication(vote, || signed_root.0);
    let handed_over = p2p.publish_payload_attestation_message(message.clone(), publication.clone());
    if handed_over.is_err()
        && let Some(publication) = publication
    {
        publication.refused();
    }
    handed_over.is_ok()
}

/// Every message's checks ([`cheap_checks`], then [`stateful_checks`]), in
/// order, with every signature of the batch verified together
/// (`signatures::settle`). A message whose checks fail with its signature
/// unverified is checked again with the signature verified where its rule
/// stands, so each verdict is the one a message checked alone gets.
fn check_messages(
    store: &Store,
    messages: &[containers::PayloadAttestationMessage],
    now_ms: u64,
) -> Vec<Outcome> {
    let seen = SeenPayloadAttestations::new(std::num::NonZeroUsize::MIN);
    let mut verdicts: Vec<Option<Outcome>> = messages.iter().map(|_| None).collect();
    let mut unverified = Vec::new();
    let mut positions = Vec::new();
    for (position, message) in messages.iter().enumerate() {
        if let Err(outcome) = cheap_checks(&seen, store, message, now_ms) {
            verdicts[position] = Some(outcome);
            continue;
        }
        match stateful_checks_unverified(store, message) {
            Ok(held) => {
                unverified.push(held);
                positions.push(position);
            }
            Err(_) => verdicts[position] = Some(stateful_checks(store, message)),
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

/// `Eth-Consensus-Version` is optional here, and must name gloas, heze or PQ
/// when given: the container exists from gloas on, heze keeps it and PQ signs
/// it with leanXMSS. `Some(true)` when the header names PQ, `None` when there
/// is none.
pub(crate) fn require_gloas_or_absent(headers: &HeaderMap) -> Result<Option<bool>, ApiError> {
    let Some(value) = headers.get("eth-consensus-version") else {
        return Ok(None);
    };
    match value.to_str().ok().and_then(ForkName::parse) {
        Some(ForkName::Gloas | ForkName::Heze) => Ok(Some(false)),
        Some(ForkName::Pq) => Ok(Some(true)),
        _ => Err(ApiError::BadRequest(
            "Eth-Consensus-Version must name gloas, heze or izar",
        )),
    }
}

/// `GET /eth/v1/beacon/pool/payload_attestations?slot=`: the votes this node
/// holds as `PayloadAttestation`s, those of `slot` only when given.
///
/// The pool keeps the unaggregated messages (block production combines the
/// ones it needs), but the specification's response is the aggregate: one per
/// distinct `PayloadAttestationData`, its bitvector over the slot's committee
/// and one aggregated signature. Aggregated here with the logic block
/// production uses, against the head state, which can read the committee of
/// the slot it is in, the one before and the next one. A slot outside that
/// window has no readable committee, so its votes are left out rather than
/// listed unaggregated; the pool only ever accepts the current slot's votes,
/// so in practice that is a vote the head has since left far behind.
///
/// JSON by default, or on `Accept: application/octet-stream` the SSZ
/// `ProgressiveList[PayloadAttestation]`, which is a `Vec`'s encoding: the
/// pool can hold more than the `MAX_PAYLOAD_ATTESTATIONS` that a block body's
/// `PayloadAttestations` is limited to.
///
/// The pool's lock is held only to copy the matching votes out. The copy, the
/// aggregation (a signature aggregation per data) and the encoding run on the
/// blocking pool under the job gate, and the copy and the body are held under
/// the medium-response gate until the body has been sent
/// (`RpcAdmission::run_medium_body`), so a `503` when either gate is full.
async fn get_pool_payload_attestations(
    Query(pairs): Query<Vec<(String, String)>>,
    State(store): State<Store>,
    Extension(pool): Extension<SharedPayloadAttestationPool>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    // Optional, but named once and an unsigned decimal when given
    // ([`query_u64`]).
    let slot = match query_u64(&pairs, "slot") {
        Ok(slot) => slot,
        Err(err) => return err.into_response(),
    };
    let encoding = match crate::beacon::accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    // Tagged with the fork of the slot asked for, or of the wall clock's.
    let fork = super::envelope_era_fork(
        &store.config(),
        slot.unwrap_or_else(|| crate::beacon::node::wall_slot(&store)),
    );
    let encoded = RpcAdmission::of(admission)
        .run_medium_body(move || {
            let held = pool
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .all(slot);
            let data = aggregate_pool(&store, held)?;
            match encoding {
                // The whole pool, not a block's `PayloadAttestations`, so not
                // bounded by `MAX_PAYLOAD_ATTESTATIONS`.
                Encoding::Ssz => Ok(libssz_types::ProgressiveList::from(data).to_ssz()),
                Encoding::Json => to_json_bytes(&serde_json::json!({
                    "version": fork.as_str(),
                    "data": data,
                })),
            }
        })
        .await;
    match encoded {
        Ok(body) => {
            with_consensus_version(crate::beacon::encoded_body_response(body, encoding), fork)
        }
        Err(err) => err.into_response(),
    }
}

/// Group `held` by slot and aggregate each slot's votes against the head state.
fn aggregate_pool(
    store: &Store,
    held: Vec<PayloadAttestationMessage>,
) -> Result<Vec<PayloadAttestation>, ApiError> {
    let config = store.config();
    let (_, state) = head(store)?;
    let mut by_slot: BTreeMap<Slot, Vec<PayloadAttestationMessage>> = BTreeMap::new();
    for message in held {
        by_slot.entry(message.data.slot).or_default().push(message);
    }
    Ok(by_slot
        .into_iter()
        .flat_map(|(slot, messages)| {
            aggregate_payload_attestations(&state, slot, messages, &config)
        })
        .map(|(_, attestation)| attestation)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{RecordingNetwork, gloas_beacon_block, slot_root};
    use axum::http::header;
    use axum::{body::Body, http::Request};
    use ethlambda_state_transition::beacon::{
        constants::DOMAIN_PTC_ATTESTER,
        fork_choice::get_payload_due_ms,
        helpers::{
            accessors::get_domain,
            misc::compute_signing_root,
            test_state::{sign_for, with_signing_validators_at},
        },
    };
    use ethlambda_storage::{ForkCheckpoints, backend::InMemoryBackend};
    use ethlambda_types::beacon::{config::Config, primitives::KzgCommitment};
    use ethlambda_types::checkpoint::Checkpoint;
    use ethlambda_types::primitives::HashTreeRoot as _;
    use http_body_util::BodyExt as _;
    use libssz::SszDecode;
    use tower::ServiceExt as _;

    fn count() -> usize {
        preset::ptc_window_length()
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// A gloas state with every `ptc_window` entry naming its own window index
    /// as the whole committee, so the validator a slot's committee holds is
    /// readable straight off the window layout.
    fn gloas_state() -> BeaconState {
        let mut state = with_signing_validators_at(ForkName::Gloas, count());
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        // Distinct roots per slot, so a `dependent_root` read from the wrong
        // slot shows up.
        for slot in 0..inner.block_roots.len() {
            inner.block_roots[slot] = slot_root(slot as u64);
        }
        for index in 0..preset::ptc_window_length() {
            inner.ptc_window[index] = vec![index as u64; preset::ptc_size()]
                .try_into()
                .expect("built at exactly PTC_SIZE");
        }
        state
    }

    /// The window index (and so the validator, see [`gloas_state`]) of the
    /// `offset`th slot of `epoch`, for a state in `state_epoch`.
    fn window_index(state_epoch: Epoch, epoch: Epoch, offset: u64) -> u64 {
        (epoch + 1 - state_epoch) * preset::slots_per_epoch() + offset
    }

    /// A store whose head is a gloas block at `state`'s slot with
    /// `commitments` blob commitments in its bid, on a clock that has that
    /// slot running now (the gossip checks only take the current slot).
    fn store_with_head(state: BeaconState, config: Config, commitments: usize) -> (Store, H256) {
        let slot = state.slot();
        store_with_head_at_clock(state, config, commitments, slot)
    }

    /// [`store_with_head`] whose wall clock is at `clock_slot` while the store's
    /// own tick-driven time stays at the head's slot, as it does until the
    /// boundary slot's tick runs.
    fn store_with_head_at_clock(
        state: BeaconState,
        config: Config,
        commitments: usize,
        clock_slot: u64,
    ) -> (Store, H256) {
        let slot = state.slot();
        let mut block = gloas_beacon_block(slot, H256::ZERO, H256::ZERO, H256::repeat_byte(1));
        let SignedBeaconBlock::Gloas(inner) = &mut block else {
            unreachable!("built as gloas")
        };
        inner
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments = vec![KzgCommitment::default(); commitments]
            .try_into()
            .expect("a few commitments fit");
        let root = block.message_hash_tree_root();
        let slot_secs = config.slot_duration_ms / 1000;
        let genesis = now_secs() - clock_slot * slot_secs - 1;
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            genesis,
            config,
            root,
            Checkpoint { root, slot },
            slot,
        );
        let tick_ms = store.config().genesis_time_ms() + slot * store.config().slot_duration_ms;
        store.set_time_ms(tick_ms).unwrap();
        store.insert_signed_block(root, block).unwrap();
        store.insert_state(root, state).unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .unwrap();
        (store, root)
    }

    fn gloas_config() -> Config {
        Config::mainnet().with_fork_epoch(ForkName::Gloas, 0)
    }

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
    }

    impl Reply {
        fn json(&self) -> serde_json::Value {
            serde_json::from_slice(&self.body).unwrap()
        }
    }

    async fn send(
        store: Store,
        pool: SharedPayloadAttestationPool,
        network: Arc<RecordingNetwork>,
        custody: Vec<u64>,
        sync: SyncStatusController,
        request: Request<Body>,
    ) -> Reply {
        let p2p: RpcToP2PRef = network;
        let response = routes()
            .with_state(store)
            .layer(Extension(p2p))
            .layer(Extension(pool))
            .layer(Extension(CustodyColumns(custody)))
            .layer(Extension(crate::test_utils::idle_engine()))
            .layer(Extension(sync))
            .layer(Extension(RpcAdmission::default()))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn request(store: Store, request: Request<Body>) -> Reply {
        send(
            store,
            Default::default(),
            Default::default(),
            Vec::new(),
            Default::default(),
            request,
        )
        .await
    }

    fn duties_request(epoch: u64, body: &str) -> Request<Body> {
        Request::post(format!("/eth/v1/validator/duties/ptc/{epoch}"))
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    // ----- duties ----------------------------------------------------------

    #[tokio::test]
    async fn duties_are_read_from_the_window_for_the_previous_current_and_next_epoch() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let head_slot = state.slot();
        let (store, head_root) = store_with_head(state, gloas_config(), 0);
        for epoch in [state_epoch - 1, state_epoch, state_epoch + 1] {
            let validator = window_index(state_epoch, epoch, 3);
            let reply = request(
                store.clone(),
                duties_request(epoch, &format!(r#"["{validator}"]"#)),
            )
            .await;
            assert_eq!(reply.status, StatusCode::OK);
            let json = reply.json();
            // The validator sits in its slot.
            assert_eq!(json["data"].as_array().unwrap().len(), 1);
            assert_eq!(json["data"][0]["validator_index"], validator.to_string());
            assert_eq!(
                json["data"][0]["slot"],
                (compute_start_slot_at_epoch(epoch) + 3).to_string()
            );
            assert!(
                json["data"][0]["pubkey"]
                    .as_str()
                    .unwrap()
                    .starts_with("0x")
            );
            assert_eq!(json["execution_optimistic"], false);
            // The block before the previous epoch's start; the head itself
            // when that slot is not before the head's.
            let dependent_slot =
                compute_start_slot_at_epoch(epoch.saturating_sub(1)).saturating_sub(1);
            let expected = if dependent_slot >= head_slot {
                head_root
            } else {
                slot_root(dependent_slot)
            };
            assert_eq!(json["dependent_root"], format!("{expected:?}"));
        }
    }

    #[tokio::test]
    async fn a_validator_with_several_seats_gets_its_first_slot_once() {
        let mut state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        let early = window_index(state_epoch, state_epoch, 5) as usize;
        let late = window_index(state_epoch, state_epoch, 9) as usize;
        inner.ptc_window[early][1] = 77;
        inner.ptc_window[late][0] = 77;
        inner.ptc_window[late][1] = 77;
        let (store, _) = store_with_head(state, gloas_config(), 0);

        let reply = request(store, duties_request(state_epoch, r#"["77"]"#)).await;

        let json = reply.json();
        assert_eq!(json["data"].as_array().unwrap().len(), 1);
        assert_eq!(
            json["data"][0]["slot"],
            (compute_start_slot_at_epoch(state_epoch) + 5).to_string()
        );
    }

    #[tokio::test]
    async fn malformed_bodies_and_far_epochs_are_a_400() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let (store, _) = store_with_head(state, gloas_config(), 0);
        for body in [
            "[]",
            "not json",
            r#"["x"]"#,
            r#"[1]"#,
            r#"{"a":1}"#,
            r#"["0","0"]"#,
            r#"["3","9999","3"]"#,
        ] {
            let reply = request(store.clone(), duties_request(state_epoch, body)).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        }
        let reply = request(store.clone(), duties_request(state_epoch + 2, r#"["1"]"#)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        let reply = request(store, duties_request(u64::MAX, r#"["1"]"#)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }

    /// An index past the head state's registry is a `400` in the Beacon API's
    /// error shape, beside known ones and before an epoch without a
    /// committee is answered empty; the registry's last validator is
    /// answered.
    #[tokio::test]
    async fn an_unknown_validator_index_is_a_400_whatever_the_epoch() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let known = count() as u64;
        let pre_gloas = Config::mainnet().with_fork_epoch(ForkName::Gloas, state_epoch + 1);
        for config in [gloas_config(), pre_gloas] {
            let (store, _) = store_with_head(state.clone(), config, 0);
            for body in [
                format!(r#"["{known}"]"#),
                format!(r#"["1","{}"]"#, known + 9000),
                format!(r#"["{}"]"#, u64::MAX),
            ] {
                let reply = request(store.clone(), duties_request(state_epoch, &body)).await;
                assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
                assert_eq!(reply.json()["code"], 400, "{body}");
                assert_eq!(reply.json()["message"], "unknown validator index");
            }
            let last = format!(r#"["{}"]"#, known - 1);
            let reply = request(store, duties_request(state_epoch, &last)).await;
            assert_eq!(reply.status, StatusCode::OK);
        }
    }

    /// The duties answer JSON only and read a JSON body: an `Accept` refusing
    /// JSON is a `406`, another `Content-Type` a `415`, and an epoch or an
    /// index with a sign, or a body that is not UTF-8, a `400`, each in the
    /// Beacon API's error shape.
    #[tokio::test]
    async fn the_duties_request_is_json_with_unsigned_numbers() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let (store, _) = store_with_head(state, gloas_config(), 0);
        let uri = format!("/eth/v1/validator/duties/ptc/{state_epoch}");
        let cases = [
            ("accept", "text/html", StatusCode::NOT_ACCEPTABLE),
            (
                "accept",
                "application/octet-stream",
                StatusCode::NOT_ACCEPTABLE,
            ),
            (
                "content-type",
                "text/plain",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "content-type",
                "application/octet-stream",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            ("content-type", "application/json", StatusCode::OK),
        ];
        for (name, value, expected) in cases {
            let request = Request::post(uri.as_str())
                .header(name, value)
                .body(Body::from(r#"["1"]"#))
                .unwrap();
            let reply = request_to(&store, request).await;
            assert_eq!(reply.status, expected, "{name}: {value}");
            if expected != StatusCode::OK {
                assert_eq!(reply.json()["code"], expected.as_u16(), "{name}: {value}");
            }
        }
        // Judged on the headers before the body is read: a body past the size
        // limit under another type is a `415`, not the `413` reading it gives.
        let request = Request::post(uri.as_str())
            .header("content-type", "text/plain")
            .body(Body::from("[".repeat(3 * 1024 * 1024)))
            .unwrap();
        let reply = request_to(&store, request).await;
        assert_eq!(reply.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(reply.json()["code"], 415);
        for (path_epoch, body) in [
            (format!("+{state_epoch}"), r#"["1"]"#),
            (state_epoch.to_string(), r#"["+1"]"#),
            (state_epoch.to_string(), r#"["+0"]"#),
        ] {
            let request = Request::post(format!("/eth/v1/validator/duties/ptc/{path_epoch}"))
                .body(Body::from(body))
                .unwrap();
            let reply = request_to(&store, request).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path_epoch} {body}");
            assert_eq!(reply.json()["code"], 400);
        }
        let request = Request::post(uri.as_str())
            .body(Body::from(b"[\"1\xff\"]".as_slice()))
            .unwrap();
        let reply = request_to(&store, request).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(!reply.body.contains(&0xff));
        assert_eq!(reply.json()["message"], "invalid request body");
    }

    async fn request_to(store: &Store, built: Request<Body>) -> Reply {
        request(store.clone(), built).await
    }

    /// The devnet case: the wall clock is in the epoch after the head's while
    /// the store's own clock has not ticked past the head's, and the validator
    /// client asks for the epoch after that.
    #[tokio::test]
    async fn the_bound_is_the_wall_clock_not_the_stores_tick() {
        use ethlambda_state_transition::beacon::fork_choice::get_current_slot;

        let state = gloas_state();
        let head_epoch = compute_epoch_at_slot(state.slot());
        let clock_slot = compute_start_slot_at_epoch(head_epoch + 1);
        let (store, _) = store_with_head_at_clock(state, gloas_config(), 0, clock_slot);
        let tick_epoch = compute_epoch_at_slot(get_current_slot(&store, &store.config()));
        assert_eq!(
            tick_epoch, head_epoch,
            "the store's tick is behind the clock"
        );

        let reply = request(store.clone(), duties_request(head_epoch + 2, r#"["1"]"#)).await;
        assert_eq!(reply.status, StatusCode::OK);

        let reply = request(store, duties_request(head_epoch + 3, r#"["1"]"#)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }

    /// A head an epoch behind the clock answers the epoch after its next off
    /// the head advanced to its next epoch's start, the state that epoch's
    /// proposer and attester duties read too, not off a second epoch
    /// transition: that state's window already holds the committee, the very
    /// one the head advanced two epochs holds.
    #[tokio::test]
    async fn the_epoch_after_next_costs_one_epoch_transition() {
        let state = gloas_state();
        let head_epoch = compute_epoch_at_slot(state.slot());
        let epoch = head_epoch + 2;
        let config = gloas_config();
        let advanced_twice =
            ethlambda_state_transition::beacon::fork_choice::advance_to_epoch_start(
                &state, epoch, &config,
            )
            .unwrap();
        let everyone_set: HashSet<ValidatorIndex> = (0..count() as u64).collect();
        let mut expected: Vec<(Slot, ValidatorIndex)> =
            get_ptc_assignments(&advanced_twice, epoch, &everyone_set, &config)
                .unwrap()
                .into_iter()
                .map(|(validator, slot)| (slot, validator))
                .collect();
        expected.sort();
        assert!(!expected.is_empty(), "the committee seats some validators");
        let clock_slot = compute_start_slot_at_epoch(head_epoch + 1);
        let (store, head_root) = store_with_head_at_clock(state, config, 0, clock_slot);

        let reply = request(store.clone(), duties_request(epoch, &everyone())).await;

        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        let served: Vec<(Slot, ValidatorIndex)> = reply.json()["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|duty| {
                let slot = duty["slot"].as_str().unwrap().parse().unwrap();
                let validator = duty["validator_index"].as_str().unwrap().parse().unwrap();
                (slot, validator)
            })
            .collect();
        assert_eq!(served, expected);
        let cached = |epoch| {
            let key = ethlambda_storage::CacheKey::CheckpointState {
                epoch,
                root: head_root,
            };
            store.cached_state(key).is_some()
        };
        assert!(cached(head_epoch + 1), "read off the next epoch's start");
        assert!(!cached(epoch), "no second epoch transition");
    }

    #[tokio::test]
    async fn a_pre_gloas_epoch_is_answered_with_no_duties() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        // Gloas starts after the head's epoch, so the head's own epoch has no
        // committee even though the state happens to be gloas-shaped.
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, state_epoch + 1);
        let (store, _) = store_with_head(state, config, 0);

        let reply = request(store, duties_request(state_epoch, r#"["1","2"]"#)).await;

        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.json()["data"], serde_json::json!([]));
        assert!(reply.json()["dependent_root"].is_string());
    }

    /// While the head is still fulu, the first gloas epoch is answered from a
    /// copy of the head state advanced across the upgrade. The store's clock is
    /// mainnet's, long past the fork, so the fork epoch is not refused.
    #[tokio::test]
    async fn the_first_gloas_epoch_is_computed_from_a_fulu_head() {
        let state = fulu_state();
        let head_epoch = compute_epoch_at_slot(state.slot());
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, head_epoch + 1);
        let (store, head_root) = crate::test_utils::beacon_store_with_config(state, config);
        let everyone = everyone();

        let reply = request(store.clone(), duties_request(head_epoch + 1, &everyone)).await;

        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        // Advanced through fork choice's checkpoint-state cache, so a repeated
        // request (or attestation data for that epoch) does no epoch
        // processing again.
        let key = ethlambda_storage::CacheKey::CheckpointState {
            epoch: head_epoch + 1,
            root: head_root,
        };
        assert!(
            store.cached_state(key).is_some(),
            "the advanced state is cached"
        );
        let duties = reply.json()["data"].as_array().unwrap().clone();
        assert!(
            !duties.is_empty(),
            "the committee seats some of the registry"
        );
        let first_slot = compute_start_slot_at_epoch(head_epoch + 1);
        for duty in &duties {
            let slot: u64 = duty["slot"].as_str().unwrap().parse().unwrap();
            assert!((first_slot..first_slot + preset::slots_per_epoch()).contains(&slot));
        }
        // The fulu epoch itself has none.
        let reply = request(store, duties_request(head_epoch, &everyone)).await;
        assert_eq!(reply.json()["data"], serde_json::json!([]));
    }

    /// An epoch far enough back that its dependent slot has left the head
    /// state's root window is the caller's mistake, a 400, not a failure to
    /// read that window (a 500). The epoch before the head's is still served.
    #[tokio::test]
    async fn an_ancient_epoch_is_a_400_not_a_500() {
        let mut state = gloas_state();
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        let state_epoch = 300;
        inner.slot = compute_start_slot_at_epoch(state_epoch);
        let (store, _) = store_with_head(state, gloas_config(), 0);
        for epoch in [0, 10, state_epoch - 2] {
            let reply = request(store.clone(), duties_request(epoch, r#"["1"]"#)).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "epoch {epoch}");
            assert_eq!(reply.json()["code"], 400, "epoch {epoch}");
        }
        let reply = request(store, duties_request(state_epoch - 1, r#"["1"]"#)).await;
        assert_eq!(reply.status, StatusCode::OK);
    }

    /// A pre-gloas epoch more than one before the head's is still answered,
    /// empty, while its dependent root is in the head state's root window, as
    /// it was before gloas epochs were checked for age; one far enough back
    /// that the root has left the window is the caller's mistake, a 400, not
    /// a 500.
    #[tokio::test]
    async fn an_old_pre_gloas_epoch_is_empty_while_its_root_is_known() {
        let mut state = gloas_state();
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        let state_epoch = 300;
        inner.slot = compute_start_slot_at_epoch(state_epoch);
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 400);
        let recent = state_epoch - 2;
        let dependent_slot = compute_start_slot_at_epoch(recent - 1) - 1;
        let expected = get_block_root_at_slot(&state, dependent_slot).unwrap();
        let (store, _) = store_with_head(state, config, 0);

        let reply = request(store.clone(), duties_request(recent, r#"["1"]"#)).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(reply.json()["data"], serde_json::json!([]));
        assert_eq!(reply.json()["dependent_root"], format!("{expected:?}"));

        for ancient in [0, 10] {
            let reply = request(store.clone(), duties_request(ancient, r#"["1"]"#)).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "epoch {ancient}");
            assert_eq!(reply.json()["code"], 400, "epoch {ancient}");
        }
    }

    /// A gloas head built on a payload with no verdict is reported optimistic,
    /// though it never joined the optimistic set: the Beacon API's rule for
    /// the head block, which the other duties follow too.
    #[tokio::test]
    async fn a_head_on_an_unverified_payload_is_reported_optimistic() {
        let state = gloas_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let (store, _) = crate::test_utils::optimistic_gloas_head(state);
        let reply = request(store, duties_request(epoch, r#"["1"]"#)).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(reply.json()["execution_optimistic"], true);
    }

    /// A fulu state with a real proposer lookahead (epoch processing needs it
    /// to cross the gloas upgrade) and distinct `block_roots`.
    fn fulu_state() -> BeaconState {
        use ethlambda_state_transition::beacon::helpers::fulu::initialize_proposer_lookahead;
        let mut state = with_signing_validators_at(ForkName::Fulu, count());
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

    /// The fork epoch used by the boundary tests below.
    const FORK_EPOCH: Epoch = 2;

    /// A fulu head at the last slot before gloas at [`FORK_EPOCH`], on a clock
    /// whose slot `clock_slot` began a second ago.
    fn fulu_head_before_the_fork(clock_slot: Slot) -> (Store, H256) {
        let mut state = fulu_state();
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot = compute_start_slot_at_epoch(FORK_EPOCH) - 1;
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, FORK_EPOCH);
        store_with_head_at_clock(state, config, 0, clock_slot)
    }

    fn everyone() -> String {
        serde_json::to_string(
            &(0..count() as u64)
                .map(|i| i.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    /// The fork epoch's committee is fixed by the last state before the fork,
    /// so its `dependent_root` is the block at the fork's first slot minus one,
    /// not the generic rule's block an epoch earlier. The epoch after it keeps
    /// the generic rule, which names the same slot.
    #[tokio::test]
    async fn the_fork_epochs_dependent_root_is_the_last_block_before_the_fork() {
        let state = gloas_state();
        let fork_epoch = compute_epoch_at_slot(state.slot());
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, fork_epoch);
        let (store, _) = store_with_head(state, config, 0);
        let last_before_fork = compute_start_slot_at_epoch(fork_epoch) - 1;

        for epoch in [fork_epoch, fork_epoch + 1] {
            let reply = request(store.clone(), duties_request(epoch, r#"["1"]"#)).await;
            assert_eq!(reply.status, StatusCode::OK, "epoch {epoch}");
            assert_eq!(
                reply.json()["dependent_root"],
                format!("{:?}", slot_root(last_before_fork)),
                "epoch {epoch}"
            );
        }
        // The generic rule would have named the block an epoch earlier.
        assert_ne!(
            compute_start_slot_at_epoch(fork_epoch - 1).saturating_sub(1),
            last_before_fork
        );

        // A pre-gloas epoch is untouched: still an empty `200` on the generic
        // rule's root.
        let reply = request(store, duties_request(fork_epoch - 1, r#"["1"]"#)).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.json()["data"], serde_json::json!([]));
        assert_eq!(
            reply.json()["dependent_root"],
            format!("{:?}", slot_root(0))
        );
    }

    /// Before the fork the fork epoch's committee does not exist yet, so it is
    /// refused; from the boundary on it is served, from the head state advanced
    /// across the upgrade, and depends on the head: the last block before the
    /// fork.
    #[tokio::test]
    async fn the_fork_epoch_is_refused_before_the_fork_and_served_from_the_boundary() {
        let fork_start = compute_start_slot_at_epoch(FORK_EPOCH);

        let (store, _) = fulu_head_before_the_fork(fork_start - 1);
        let reply = request(store.clone(), duties_request(FORK_EPOCH, &everyone())).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        // The epoch before the fork is still an empty `200`.
        let reply = request(store, duties_request(FORK_EPOCH - 1, &everyone())).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.json()["data"], serde_json::json!([]));

        let (store, head_root) = fulu_head_before_the_fork(fork_start);
        let reply = request(store, duties_request(FORK_EPOCH, &everyone())).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        let json = reply.json();
        assert_eq!(json["dependent_root"], format!("{head_root:?}"));
        let duties = json["data"].as_array().unwrap();
        assert!(
            !duties.is_empty(),
            "the committee seats some of the registry"
        );
        for duty in duties {
            let slot: u64 = duty["slot"].as_str().unwrap().parse().unwrap();
            assert!((fork_start..fork_start + preset::slots_per_epoch()).contains(&slot));
        }
    }

    /// The refusal allows gossip's clock disparity: a request that far ahead of
    /// the fork's first slot is served, one a millisecond earlier is not.
    #[test]
    fn the_fork_epoch_is_served_within_the_clock_disparity() {
        use ethlambda_types::beacon::constants::MAXIMUM_GOSSIP_CLOCK_DISPARITY;
        let fork_start = compute_start_slot_at_epoch(FORK_EPOCH);
        let (store, _) = fulu_head_before_the_fork(fork_start - 1);
        let config = store.config();
        let fork_start_ms = config.genesis_time_ms() + fork_start * config.slot_duration_ms;
        let wanted = HashSet::from([1]);

        let earliest = fork_start_ms - MAXIMUM_GOSSIP_CLOCK_DISPARITY;
        assert!(ptc_duties(&store, FORK_EPOCH, &wanted, earliest).is_ok());
        let too_early = ptc_duties(&store, FORK_EPOCH, &wanted, earliest - 1);
        assert!(matches!(too_early, Err(ApiError::BadRequest(_))));
    }

    /// With gloas at genesis the fork epoch's committee is in the genesis
    /// state, so it is served before genesis too, as it was before the fork
    /// epoch was refused at all.
    #[test]
    fn a_chain_with_gloas_at_genesis_serves_its_first_epoch_before_genesis() {
        let mut state = gloas_state();
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        inner.slot = 0;
        let (store, head_root) = store_with_head_at_clock(state, gloas_config(), 0, 0);
        let before_genesis = store.config().genesis_time_ms() - 60_000;

        let answer = ptc_duties(&store, 0, &HashSet::from([1]), before_genesis);

        let Ok(json) = answer else {
            panic!("refused: {answer:?}")
        };
        assert_eq!(json["dependent_root"], format!("{head_root:?}"));
    }

    /// `state` advanced through empty slots to the first slot of `epoch`,
    /// beside the store, so the store's cache sees nothing of it.
    fn advanced_to(state: &BeaconState, epoch: Epoch, config: &Config) -> BeaconState {
        let mut advanced = state.clone();
        ethlambda_state_transition::beacon::stf::process_slots(
            &mut advanced,
            compute_start_slot_at_epoch(epoch),
            config,
        )
        .expect("the state advances");
        advanced
    }

    /// `(validator index, slot)` of every duty a reply lists, in its order.
    fn listed_duties(reply: &Reply) -> Vec<(u64, u64)> {
        reply.json()["data"]
            .as_array()
            .expect("a list of duties")
            .iter()
            .map(|duty| {
                let field = |name: &str| duty[name].as_str().unwrap().parse::<u64>().unwrap();
                (field("validator_index"), field("slot"))
            })
            .collect()
    }

    /// The duties of every validator `state` names for `epoch`, in the order
    /// a reply lists them.
    fn expected_duties(state: &BeaconState, epoch: Epoch, config: &Config) -> Vec<(u64, u64)> {
        let everyone: HashSet<ValidatorIndex> = (0..count() as u64).collect();
        let mut duties: Vec<(u64, u64)> = get_ptc_assignments(state, epoch, &everyone, config)
            .expect("the window covers the epoch")
            .into_iter()
            .collect();
        duties.sort_by_key(|&(validator_index, slot)| (slot, validator_index));
        duties
    }

    /// A head one epoch behind the clock asked for the clock's next epoch is
    /// advanced to the clock's epoch, the first whose window covers the one
    /// asked for, and no further: the entry the epoch precompute and the
    /// attestation data for the clock's epoch read, with one epoch transition
    /// and not two. The duties are those a state at the requested epoch
    /// names.
    #[tokio::test]
    async fn next_epoch_duties_advance_only_to_the_lookahead_boundary() {
        let state = gloas_state();
        let head_epoch = compute_epoch_at_slot(state.slot());
        let clock_epoch = head_epoch + 1;
        let requested = clock_epoch + 1;
        let expected = expected_duties(
            &advanced_to(&state, requested, &gloas_config()),
            requested,
            &gloas_config(),
        );
        let clock_slot = compute_start_slot_at_epoch(clock_epoch);
        let (store, head_root) = store_with_head_at_clock(state, gloas_config(), 0, clock_slot);

        let reply = request(store.clone(), duties_request(requested, &everyone())).await;

        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert!(
            !expected.is_empty(),
            "the committee seats some of the registry"
        );
        assert_eq!(listed_duties(&reply), expected);
        let at = |epoch| ethlambda_storage::CacheKey::CheckpointState {
            epoch,
            root: head_root,
        };
        assert!(
            store.cached_state(at(clock_epoch)).is_some(),
            "advanced to the lookahead boundary"
        );
        assert!(
            store.cached_state(at(requested)).is_none(),
            "and not to the requested epoch"
        );
    }

    /// A fulu head asked for the fork epoch and the one after is advanced to
    /// the fork epoch for both, crossing the upgrade once: the first gloas
    /// state's window covers the epoch after it. Both answers are those a
    /// state at the epoch after the fork names.
    #[tokio::test]
    async fn fork_crossing_duties_advance_only_to_the_fork_epoch() {
        let fork_start = compute_start_slot_at_epoch(FORK_EPOCH);
        let (store, head_root) = fulu_head_before_the_fork(fork_start);
        let config = store.config();
        let head_state = store.get_state(&head_root).unwrap().unwrap();
        let after_the_fork = advanced_to(&head_state, FORK_EPOCH + 1, &config);

        for epoch in [FORK_EPOCH, FORK_EPOCH + 1] {
            let reply = request(store.clone(), duties_request(epoch, &everyone())).await;
            assert_eq!(
                reply.status,
                StatusCode::OK,
                "epoch {epoch}: {:?}",
                reply.body
            );
            let expected = expected_duties(&after_the_fork, epoch, &config);
            assert!(!expected.is_empty(), "epoch {epoch}");
            assert_eq!(listed_duties(&reply), expected, "epoch {epoch}");
        }
        let at = |epoch| ethlambda_storage::CacheKey::CheckpointState {
            epoch,
            root: head_root,
        };
        assert!(
            store.cached_state(at(FORK_EPOCH)).is_some(),
            "advanced to the fork epoch"
        );
        assert!(
            store.cached_state(at(FORK_EPOCH + 1)).is_none(),
            "and not past it"
        );
    }

    /// The duties run under the duty gate and nothing else: with `duty_jobs`
    /// full the request is a `503`, a malformed body's too, since the body
    /// is read only once admitted, and with `jobs` full instead (what
    /// registry reads saturate) it is still answered, as JSON, with the
    /// fields the endpoint defines.
    #[tokio::test]
    async fn ptc_duties_are_admitted_through_the_duty_gate() {
        use crate::beacon::admission::Gate;
        let state = gloas_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let (store, _) = store_with_head(state, gloas_config(), 0);
        let full = || Gate::new("full", 1, 0, std::time::Duration::ZERO);
        let duties_full = RpcAdmission {
            duty_jobs: full(),
            ..RpcAdmission::default()
        };
        let jobs_full = RpcAdmission {
            jobs: full(),
            ..RpcAdmission::default()
        };
        let _duty = duties_full.duty_jobs.try_enter().unwrap();
        let _job = jobs_full.jobs.try_enter().unwrap();
        let send = |admission: RpcAdmission, body: &str| {
            routes()
                .with_state(store.clone())
                .layer(Extension(SyncStatusController::default()))
                .layer(Extension(admission))
                .oneshot(duties_request(epoch, body))
        };

        for body in [r#"["1"]"#, "not json"] {
            let refused = send(duties_full.clone(), body).await.unwrap();
            assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE, "{body}");
        }

        let answered = send(jobs_full.clone(), r#"["1"]"#).await.unwrap();
        assert_eq!(answered.status(), StatusCode::OK);
        assert_eq!(
            answered.headers()[header::CONTENT_TYPE],
            crate::JSON_CONTENT_TYPE
        );
        let body = answered.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["data", "dependent_root", "execution_optimistic"]);
        assert_eq!(jobs_full.jobs.available(), 0, "jobs stayed full throughout");
    }

    // ----- payload attestation data ----------------------------------------

    fn data_request(slot: u64, accept: Option<&str>) -> Request<Body> {
        let mut request = Request::get(format!(
            "/eth/v1/validator/payload_attestation_data?slot={slot}"
        ));
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        request.body(Body::empty()).unwrap()
    }

    fn due_ms(store: &Store, slot: u64) -> u64 {
        let config = store.config();
        slot * config.slot_duration_ms + get_payload_due_ms(&config)
    }

    /// `slot` is required, named once and an unsigned decimal: anything else
    /// is a `400` in the Beacon API's error shape, before any state is read.
    #[tokio::test]
    async fn the_data_slot_is_one_unsigned_decimal() {
        let state = gloas_state();
        let slot = state.slot();
        let (store, _) = store_with_head(state, gloas_config(), 0);
        for query in [
            String::new(),
            "?slot=".to_string(),
            format!("?slot=+{slot}"),
            format!("?slot=%2B{slot}"),
            format!("?slot={slot}&slot={slot}"),
            format!("?slot={slot},{slot}"),
            "?slot=soon".to_string(),
        ] {
            let request =
                Request::get(format!("/eth/v1/validator/payload_attestation_data{query}"))
                    .body(Body::empty())
                    .unwrap();
            let reply = request_to(&store, request).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{query:?}");
            assert_eq!(reply.json()["code"], 400, "{query:?}");
        }
        let reply = request_to(&store, data_request(slot, None)).await;
        assert_eq!(reply.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_data_names_the_head_block_and_defaults_to_nothing_seen() {
        let state = gloas_state();
        let slot = state.slot();
        let (store, root) = store_with_head(state, gloas_config(), 0);

        let reply = request(store, data_request(slot, None)).await;

        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.headers["eth-consensus-version"], "gloas");
        let json = reply.json();
        assert_eq!(json["version"], "gloas");
        assert_eq!(json["data"]["beacon_block_root"], format!("{root:?}"));
        assert_eq!(json["data"]["slot"], slot.to_string());
        assert_eq!(json["data"]["payload_present"], false);
        // No commitments, so there is no blob data to wait for.
        assert_eq!(json["data"]["blob_data_available"], true);
    }

    #[tokio::test]
    async fn payload_present_needs_an_envelope_seen_before_the_payload_deadline() {
        let slot = gloas_state().slot();
        let present_when_seen_at = |offset: i64| async move {
            let (mut store, root) = store_with_head(gloas_state(), gloas_config(), 0);
            let seen = (due_ms(&store, slot) as i64 + offset) as u64;
            store.insert_beacon_envelope_seen(root, slot, seen);
            request(store, data_request(slot, None)).await.json()["data"]["payload_present"].clone()
        };

        assert_eq!(present_when_seen_at(-1).await, true);
        // The deadline itself is already late.
        assert_eq!(present_when_seen_at(0).await, false);
        assert_eq!(present_when_seen_at(1_000).await, false);
    }

    /// An envelope the chain actor holds for its columns (or for the
    /// execution client's verdict) is recorded as seen from its arrival, with
    /// no verified payload. The two bits answer apart: present by arrival,
    /// available by columns.
    #[tokio::test]
    async fn an_envelope_seen_on_time_is_present_while_its_columns_are_missing() {
        let slot = gloas_state().slot();
        let data_when_seen_at = |offset: i64| async move {
            let (mut store, root) = store_with_head(gloas_state(), gloas_config(), 1);
            let seen = (due_ms(&store, slot) as i64 + offset) as u64;
            store.insert_beacon_envelope_seen(root, slot, seen);
            assert!(!store.has_verified_payload(&root));
            let reply = send(
                store,
                Default::default(),
                Default::default(),
                vec![0, 1],
                Default::default(),
                data_request(slot, None),
            )
            .await;
            let data = reply.json()["data"].clone();
            (
                data["payload_present"].clone(),
                data["blob_data_available"].clone(),
            )
        };

        assert_eq!(data_when_seen_at(-1).await, (true.into(), false.into()));
        assert_eq!(data_when_seen_at(0).await, (false.into(), false.into()));
    }

    #[tokio::test]
    async fn blob_availability_follows_the_custody_columns_unless_the_payload_is_verified() {
        let slot = gloas_state().slot();
        let ask = |store: Store| async move {
            send(
                store,
                Default::default(),
                Default::default(),
                vec![0, 1],
                Default::default(),
                data_request(slot, None),
            )
            .await
            .json()["data"]["blob_data_available"]
                .clone()
        };
        let (store, root) = store_with_head(gloas_state(), gloas_config(), 1);

        assert_eq!(ask(store.clone()).await, false);
        store
            .put_data_column_sidecar(slot, &root, 0, vec![1])
            .unwrap();
        assert_eq!(ask(store.clone()).await, false);
        store
            .put_data_column_sidecar(slot, &root, 1, vec![1])
            .unwrap();
        assert_eq!(ask(store.clone()).await, true);

        // A verified payload had its data, whatever columns are stored.
        let (mut store, root) = store_with_head(gloas_state(), gloas_config(), 1);
        let envelope = crate::test_utils::gloas_envelope(root, slot);
        store.insert_verified_payload(slot, &envelope.into());
        assert_eq!(ask(store).await, true);
    }

    #[tokio::test]
    async fn a_slot_without_a_block_is_a_204_and_a_pre_gloas_slot_a_400() {
        let state = gloas_state();
        let slot = state.slot();
        let (store, _) = store_with_head(state, gloas_config(), 0);
        for missing in [slot + 1, slot - 1] {
            let reply = request(store.clone(), data_request(missing, None)).await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "slot {missing}");
            assert!(reply.body.is_empty());
        }

        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 5);
        let (store, _) = store_with_head(gloas_state(), config, 0);
        let reply = request(store, data_request(slot, None)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_data_is_served_as_ssz_on_request_and_refused_while_syncing() {
        let state = gloas_state();
        let slot = state.slot();
        let (store, root) = store_with_head(state, gloas_config(), 0);

        let reply = request(
            store.clone(),
            data_request(slot, Some("application/octet-stream")),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.headers["eth-consensus-version"], "gloas");
        assert_eq!(reply.headers["content-type"], "application/octet-stream");
        let data = PayloadAttestationData::from_ssz_bytes(&reply.body).unwrap();
        assert_eq!(data.beacon_block_root, root);
        assert_eq!(data.slot, slot);

        let reply = send(
            store,
            Default::default(),
            Default::default(),
            Vec::new(),
            SyncStatusController::new(SyncStatus::Syncing),
            data_request(slot, None),
        )
        .await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The answer is signed over the block's root, so it follows attestation
    /// data's rule: no execution client is a `503`.
    #[tokio::test]
    async fn the_data_is_refused_without_an_execution_client() {
        let state = gloas_state();
        let slot = state.slot();
        let (store, _) = store_with_head(state, gloas_config(), 0);

        let p2p: RpcToP2PRef = Arc::new(RecordingNetwork::default());
        let response = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(p2p))
            .layer(Extension(CustodyColumns(Vec::new())))
            .layer(Extension(None::<EngineClient>))
            .layer(Extension(SyncStatusController::default()))
            .oneshot(data_request(slot, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    // ----- pool ------------------------------------------------------------

    /// A vote by `validator` on the head block at the head's slot, signed under
    /// the state's PTC domain unless `sign` is false.
    fn vote(
        state: &BeaconState,
        root: H256,
        validator: u64,
        sign: bool,
    ) -> PayloadAttestationMessage {
        let data = PayloadAttestationData {
            beacon_block_root: root,
            slot: state.slot(),
            payload_present: true,
            blob_data_available: true,
        };
        let domain = get_domain(
            state,
            DOMAIN_PTC_ATTESTER,
            Some(compute_epoch_at_slot(data.slot)),
        );
        let signing_root = compute_signing_root(data.hash_tree_root(), domain);
        PayloadAttestationMessage {
            validator_index: validator,
            data,
            signature: if sign {
                sign_for(validator as usize, signing_root)
            } else {
                Default::default()
            },
        }
    }

    fn submit(messages: &[PayloadAttestationMessage], version: Option<&str>) -> Request<Body> {
        let mut request = Request::post("/eth/v1/beacon/pool/payload_attestations");
        if let Some(version) = version {
            request = request.header("eth-consensus-version", version);
        }
        request
            .body(Body::from(serde_json::to_vec(messages).unwrap()))
            .unwrap()
    }

    async fn submit_to(
        store: Store,
        messages: &[PayloadAttestationMessage],
        version: Option<&str>,
    ) -> (Reply, SharedPayloadAttestationPool, Arc<RecordingNetwork>) {
        let pool = SharedPayloadAttestationPool::default();
        let network = Arc::new(RecordingNetwork::default());
        let reply = send(
            store,
            pool.clone(),
            network.clone(),
            Vec::new(),
            Default::default(),
            submit(messages, version),
        )
        .await;
        (reply, pool, network)
    }

    #[tokio::test]
    async fn a_valid_vote_is_pooled_and_published_once() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, member, true);

        let (reply, pool, network) =
            submit_to(store, &[message.clone(), message.clone()], Some("gloas")).await;

        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(pool.lock().unwrap().all(None), vec![message.clone()]);
        // The repeat is neither re-pooled nor re-gossiped.
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![message]);
    }

    /// `serde_json` reading bytes skips a member a vote does not define
    /// without checking that it is UTF-8 (RFC 8259, section 8.1). A JSON body
    /// is read as text first: a valid vote beside such a member is a JSON
    /// `400` that does not quote it, and nothing is pooled or published. The
    /// same vote with text in its place goes out.
    #[tokio::test]
    async fn a_vote_body_that_is_not_utf8_is_refused_and_pools_nothing() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, member, true);
        let entry = serde_json::to_string(&message).unwrap();
        let open = entry.strip_suffix('}').expect("a vote is a JSON object");
        let submit = |payload: &[u8]| {
            let mut body = format!(r#"[{open},"note":""#).into_bytes();
            body.extend_from_slice(payload);
            body.extend_from_slice(br#""}]"#);
            Request::post("/eth/v1/beacon/pool/payload_attestations")
                .header("eth-consensus-version", "gloas")
                .body(Body::from(body))
                .unwrap()
        };
        let pool = SharedPayloadAttestationPool::default();
        let network = Arc::new(RecordingNetwork::default());

        let reply = send(
            store.clone(),
            pool.clone(),
            network.clone(),
            Vec::new(),
            Default::default(),
            submit(b"\xff"),
        )
        .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(!reply.body.contains(&0xff));
        assert_eq!(reply.json()["code"], 400);
        assert_eq!(reply.json()["message"], "invalid request body");
        assert!(pool.lock().unwrap().all(None).is_empty());
        assert!(network.payload_attestations.lock().unwrap().is_empty());

        let reply = send(
            store,
            pool.clone(),
            network.clone(),
            Vec::new(),
            Default::default(),
            submit(b"text"),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(pool.lock().unwrap().all(None), vec![message.clone()]);
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![message]);
    }

    /// A pool submission's answer, through routes sharing `pool`, `network`
    /// and `ledger` across requests.
    async fn submit_with_ledger(
        store: Store,
        pool: &SharedPayloadAttestationPool,
        network: &Arc<RecordingNetwork>,
        ledger: &SubmissionLedger,
        request: Request<Body>,
    ) -> Reply {
        let p2p: RpcToP2PRef = network.clone();
        let response = routes()
            .with_state(store)
            .layer(Extension(p2p))
            .layer(Extension(pool.clone()))
            .layer(Extension(ledger.clone()))
            .layer(Extension(RpcAdmission::default()))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body,
        }
    }

    /// A gloas vote submission of `body` under `content_type`.
    fn vote_request(content_type: &str, body: impl Into<Body>) -> Request<Body> {
        Request::post("/eth/v1/beacon/pool/payload_attestations")
            .header("content-type", content_type)
            .header("eth-consensus-version", "gloas")
            .body(body.into())
            .unwrap()
    }

    /// A JSON body is read as beacon-APIs writes `PayloadAttestationMessage`:
    /// the message and its `data` objects, every number a quoted unsigned
    /// decimal, the root and the signature `0x` and their exact number of hex
    /// digits, and no member named twice at either level. A valid vote
    /// written any other way is a JSON `400` before any vote is judged (no
    /// `failures`), and nothing is pooled, published or claimed; written
    /// strictly, it goes out.
    #[tokio::test]
    async fn a_vote_is_read_from_strict_json_only() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, member, true);
        let strict = serde_json::to_value(&message).unwrap();
        let data = &strict["data"];
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
        let (validator, block_root, slot, signature) = (
            text(&strict["validator_index"]),
            text(&data["beacon_block_root"]),
            text(&data["slot"]),
            text(&strict["signature"]),
        );
        let with = |field: &str, value: serde_json::Value| {
            let mut entry = strict.clone();
            entry[field] = value;
            serde_json::json!([entry]).to_string()
        };
        let with_data = |field: &str, value: serde_json::Value| {
            let mut entry = strict.clone();
            entry["data"][field] = value;
            serde_json::json!([entry]).to_string()
        };
        let unprefixed = |hex: &str| hex.strip_prefix("0x").unwrap().to_owned();
        let mut loose = vec![
            serde_json::json!([[validator, data, signature]]).to_string(),
            with("data", serde_json::json!([block_root, slot, true, true])),
            with("validator_index", format!("+{validator}").into()),
            with("validator_index", format!(" {validator} ").into()),
            with("validator_index", member.into()),
            with_data("slot", format!("+{slot}").into()),
            with_data("slot", format!("{slot} ").into()),
            with_data("beacon_block_root", unprefixed(&block_root).into()),
            with_data(
                "beacon_block_root",
                format!("0X{}", unprefixed(&block_root)).into(),
            ),
            with_data("beacon_block_root", format!(" {block_root}").into()),
            with_data("beacon_block_root", format!("{block_root}00").into()),
            with("signature", unprefixed(&signature).into()),
            with("signature", format!("{signature} ").into()),
            with("signature", signature[..signature.len() - 2].into()),
        ];
        // Members named twice, which a JSON value cannot hold, so written
        // out: a known one and an unknown one, in the message and its data.
        let entry = strict.to_string();
        let data_text = data.to_string();
        let open_entry = entry.strip_suffix('}').unwrap();
        let open_data = data_text.strip_suffix('}').unwrap();
        let signed_with_data = |data: String| {
            format!(
                r#"[{{"validator_index":"{validator}","data":{data},"signature":"{signature}"}}]"#
            )
        };
        loose.extend([
            format!(r#"[{open_entry},"validator_index":"{validator}"}}]"#),
            format!(r#"[{open_entry},"note":"a","note":"b"}}]"#),
            signed_with_data(format!(r#"{open_data},"slot":"{slot}"}}"#)),
            signed_with_data(format!(r#"{open_data},"note":[],"note":{{}}}}"#)),
        ]);

        let pool = SharedPayloadAttestationPool::default();
        let network = Arc::new(RecordingNetwork::default());
        let ledger = SubmissionLedger::default();
        let room = ledger.room_for_test(Kind::PayloadAttestation);
        for body in loose {
            let request = vote_request("application/json", body.clone());
            let reply = submit_with_ledger(store.clone(), &pool, &network, &ledger, request).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
            let json = reply.json();
            assert_eq!(json["message"], "invalid request body", "{body}: {json}");
            assert!(json.get("failures").is_none(), "{body}: {json}");
            assert!(pool.lock().unwrap().all(None).is_empty(), "{body}");
            assert!(network.payload_attestations.lock().unwrap().is_empty());
            assert_eq!(ledger.room_for_test(Kind::PayloadAttestation), room);
        }

        let request = vote_request("application/json", format!("[{entry}]"));
        let reply = submit_with_ledger(store, &pool, &network, &ledger, request).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(pool.lock().unwrap().all(None), vec![message.clone()]);
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![message]);
    }

    /// The body is a `List[PayloadAttestationMessage, PTC_SIZE]`, in SSZ and
    /// in JSON alike: one message more is a `400` before any is judged, and
    /// nothing is pooled, published or claimed, though every one of them is
    /// valid. `PTC_SIZE` of them are taken.
    #[tokio::test]
    async fn more_votes_than_ptc_size_are_refused_whole() {
        use libssz::SszEncode as _;
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, member, true);
        let over = vec![message.clone(); preset::ptc_size() + 1];
        let pool = SharedPayloadAttestationPool::default();
        let network = Arc::new(RecordingNetwork::default());
        let ledger = SubmissionLedger::default();
        let room = ledger.room_for_test(Kind::PayloadAttestation);

        for request in [
            vote_request("application/json", serde_json::to_vec(&over).unwrap()),
            vote_request(crate::SSZ_CONTENT_TYPE, over.to_ssz()),
        ] {
            let reply = submit_with_ledger(store.clone(), &pool, &network, &ledger, request).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);
            let json = reply.json();
            assert_eq!(
                json["message"], "more payload attestation messages than PTC_SIZE",
                "{json}"
            );
            assert!(json.get("failures").is_none(), "{json}");
            assert!(pool.lock().unwrap().all(None).is_empty());
            assert!(network.payload_attestations.lock().unwrap().is_empty());
            assert_eq!(ledger.room_for_test(Kind::PayloadAttestation), room);
        }

        let full = vec![message.clone(); preset::ptc_size()];
        let request = vote_request(crate::SSZ_CONTENT_TYPE, full.to_ssz());
        let reply = submit_with_ledger(store, &pool, &network, &ledger, request).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(pool.lock().unwrap().all(None), vec![message.clone()]);
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![message]);
    }

    /// A request naming `Content-Type` more than once is a `415`, whichever
    /// line comes first and even when the lines agree, and the valid vote it
    /// carries is neither pooled nor published: a body is in one media type.
    #[tokio::test]
    async fn a_content_type_named_twice_is_a_415_and_pools_nothing() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, member, true);
        let body = serde_json::to_vec(std::slice::from_ref(&message)).unwrap();
        let pool = SharedPayloadAttestationPool::default();
        let network = Arc::new(RecordingNetwork::default());
        let ledger = SubmissionLedger::default();

        for lines in [
            ["application/json", crate::SSZ_CONTENT_TYPE],
            [crate::SSZ_CONTENT_TYPE, "application/json"],
            ["application/json", "text/plain"],
            ["application/json", "application/json"],
        ] {
            let mut request = vote_request(lines[0], body.clone());
            request.headers_mut().append(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static(lines[1]),
            );
            let reply = submit_with_ledger(store.clone(), &pool, &network, &ledger, request).await;
            assert_eq!(
                reply.status,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{lines:?}"
            );
            assert_eq!(reply.json()["code"], 415, "{lines:?}");
            assert!(pool.lock().unwrap().all(None).is_empty(), "{lines:?}");
            assert!(network.payload_attestations.lock().unwrap().is_empty());
        }

        let request = vote_request("application/json", body);
        let reply = submit_with_ledger(store, &pool, &network, &ledger, request).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![message]);
    }

    /// The POST's headers are judged before any of its body is read, so a
    /// body past the size limit is answered for them: `Content-Type` named on
    /// two lines is a `415`, and a missing `Eth-Consensus-Version`, or one
    /// naming another fork, a `400` (judged first), never the `413` the same
    /// body gets with sound headers. Nothing is pooled or published. The GET
    /// on the same path is served whatever those headers say, and a method
    /// the path does not serve is a `405`.
    #[tokio::test]
    async fn the_vote_headers_are_judged_before_an_oversized_body() {
        use axum::http::Method;

        let (store, _) = store_with_head(gloas_state(), gloas_config(), 0);
        let pool = SharedPayloadAttestationPool::default();
        let network = Arc::new(RecordingNetwork::default());
        let ledger = SubmissionLedger::default();
        let oversized = vec![b' '; 2 * 1024 * 1024 + 1];
        let request = |method: Method, content_types: &[&str], version: Option<&str>| {
            let mut request = Request::builder()
                .method(method)
                .uri("/eth/v1/beacon/pool/payload_attestations");
            for content_type in content_types {
                request = request.header(header::CONTENT_TYPE, *content_type);
            }
            if let Some(version) = version {
                request = request.header("eth-consensus-version", version);
            }
            request.body(Body::from(oversized.clone())).unwrap()
        };
        let send = |request| submit_with_ledger(store.clone(), &pool, &network, &ledger, request);
        let two_types = ["application/json", crate::SSZ_CONTENT_TYPE];

        let reply = send(request(Method::POST, &two_types, Some("gloas"))).await;
        assert_eq!(
            reply.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{:?}",
            reply.body
        );
        assert_eq!(reply.json()["code"], 415);
        let reply = send(request(Method::POST, &["application/json"], None)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);
        assert_eq!(reply.json()["message"], "Eth-Consensus-Version is required");
        let reply = send(request(Method::POST, &["application/json"], Some("fulu"))).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);
        let reply = send(request(Method::POST, &two_types, None)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);
        let reply = send(request(Method::POST, &["application/json"], Some("gloas"))).await;
        assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(pool.lock().unwrap().all(None).is_empty());
        assert!(network.payload_attestations.lock().unwrap().is_empty());

        let reply = send(request(Method::GET, &two_types, None)).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        for method in [Method::PUT, Method::DELETE] {
            let reply = send(request(method.clone(), &two_types, None)).await;
            assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        }
    }

    /// A pool lock poisoned by a panic elsewhere is taken over, not
    /// panicked on: a vote is still pooled and published, and the pool is
    /// still listed.
    #[tokio::test]
    async fn a_poisoned_pool_lock_is_taken_over() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, member, true);
        let pool = SharedPayloadAttestationPool::default();
        let poisoner = pool.clone();
        let panicked = std::thread::spawn(move || {
            let _held = poisoner.lock().unwrap();
            panic!("a holder of the pool's lock panics");
        })
        .join();
        assert!(panicked.is_err());
        assert!(pool.is_poisoned());
        let network = Arc::new(RecordingNetwork::default());

        let reply = send(
            store.clone(),
            pool.clone(),
            network.clone(),
            Vec::new(),
            Default::default(),
            submit(std::slice::from_ref(&message), Some("gloas")),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(
            pool.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .all(None),
            vec![message.clone()]
        );
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![message]);

        let listing = Request::get("/eth/v1/beacon/pool/payload_attestations")
            .body(Body::empty())
            .unwrap();
        let reply = send(
            store,
            pool,
            network,
            Vec::new(),
            Default::default(),
            listing,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(reply.json()["data"].as_array().map(Vec::len), Some(1));
    }

    #[tokio::test]
    async fn a_bad_vote_is_reported_by_position_and_the_rest_still_go_out() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let good = vote(&state, root, member, true);
        let unsigned = vote(&state, root, member, false);
        // Signed, but its sender sits in no committee of the slot.
        let outsider = vote(&state, root, 5, true);
        let mut unknown_block = vote(&state, root, member, true);
        unknown_block.data.beacon_block_root = H256::repeat_byte(0xee);

        let (reply, pool, network) = submit_to(
            store,
            &[unsigned, good.clone(), outsider, unknown_block],
            Some("gloas"),
        )
        .await;

        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        let json = reply.json();
        assert_eq!(json["code"], 400);
        let positions: Vec<u64> = json["failures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|failure| failure["index"].as_u64().unwrap())
            .collect();
        assert_eq!(positions, vec![0, 2, 3]);
        assert_eq!(pool.lock().unwrap().all(None), vec![good.clone()]);
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![good]);
    }

    /// The batch's signatures are verified together, and a vote whose
    /// signature decodes but does not verify (it signs other data) is still
    /// refused alone, at its own index, as a bad signature, while the valid
    /// vote beside it is pooled and published.
    #[tokio::test]
    async fn a_forged_vote_in_a_batch_is_refused_alone() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let good = vote(&state, root, member, true);
        let mut forged = good.clone();
        forged.data.payload_present = false;

        let (reply, pool, network) = submit_to(store, &[forged, good.clone()], Some("gloas")).await;

        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        let json = reply.json();
        let failures = json["failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["index"], 0);
        assert_eq!(failures[0]["message"], "reject: bad_signature");
        assert_eq!(pool.lock().unwrap().all(None), vec![good.clone()]);
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![good]);
    }

    #[tokio::test]
    async fn a_vote_for_another_slot_is_refused() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let mut stale = vote(&state, root, member, true);
        stale.data.slot -= 1;

        let (reply, pool, _) = submit_to(store, &[stale], Some("gloas")).await;

        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(pool.lock().unwrap().all(None).is_empty());
    }

    /// #687: a vote whose publish the network actor did not take is not
    /// pooled, so the retry is published rather than answered from the pool.
    #[tokio::test]
    async fn a_failed_vote_publish_leaves_nothing_behind_and_the_retry_goes_out() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, member, true);
        let pool = SharedPayloadAttestationPool::default();
        let network = Arc::new(RecordingNetwork::default());
        let post = || {
            send(
                store.clone(),
                pool.clone(),
                network.clone(),
                Vec::new(),
                Default::default(),
                submit(std::slice::from_ref(&message), Some("gloas")),
            )
        };

        network
            .fail_publishes
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let reply = post().await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            reply.json()["failures"][0]["message"],
            "the network actor is not running"
        );
        assert!(pool.lock().unwrap().all(None).is_empty(), "not pooled");

        network
            .fail_publishes
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let reply = post().await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(pool.lock().unwrap().all(None), vec![message.clone()]);
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![message]);
    }

    /// A competing vote from one validator for one slot (other data, so
    /// another root) is refused before it goes out: in the batch that
    /// published the first, and in a later request through the same ledger,
    /// where the identical vote is a success that publishes nothing.
    #[tokio::test]
    async fn a_competing_vote_for_a_published_slot_is_never_published() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let present = vote(&state, root, member, true);
        let mut absent = present.clone();
        absent.data.payload_present = false;
        let absent = {
            let domain = get_domain(
                &state,
                DOMAIN_PTC_ATTESTER,
                Some(compute_epoch_at_slot(absent.data.slot)),
            );
            let signing_root = compute_signing_root(absent.data.hash_tree_root(), domain);
            PayloadAttestationMessage {
                signature: sign_for(member as usize, signing_root),
                ..absent
            }
        };
        let pool = SharedPayloadAttestationPool::default();
        let network = Arc::new(RecordingNetwork::default());
        let ledger = SubmissionLedger::default();
        let post = |messages: Vec<PayloadAttestationMessage>| {
            let p2p: RpcToP2PRef = network.clone();
            let app = routes()
                .with_state(store.clone())
                .layer(Extension(p2p))
                .layer(Extension(pool.clone()))
                .layer(Extension(ledger.clone()))
                .layer(Extension(RpcAdmission::default()));
            async move {
                let response = app.oneshot(submit(&messages, Some("gloas"))).await.unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                (status, body)
            }
        };

        let (status, body) = post(vec![present.clone(), absent.clone()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["failures"][0]["index"], 1);
        assert_eq!(
            *network.payload_attestations.lock().unwrap(),
            vec![present.clone()]
        );

        // The pool forgets nothing here, so empty it to show the ledger alone
        // answers the next requests.
        pool.lock().unwrap().prune_before(u64::MAX);
        let (status, _) = post(vec![absent]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, body) = post(vec![present.clone()]).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![present]);
    }

    /// A vote its run cannot claim without waiting is claimed on its own once
    /// the request holds no claim: with the ledger at its bound it is refused
    /// as one too many, and behind the identical vote in flight for another
    /// request it waits, publishing nothing meanwhile, and goes out once that
    /// request gives its claim back.
    #[tokio::test]
    async fn a_vote_the_ledger_cannot_take_at_once_is_claimed_on_its_own() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, member, true);
        let post = |ledger: &SubmissionLedger, network: &Arc<RecordingNetwork>| {
            let p2p: RpcToP2PRef = network.clone();
            let app = routes()
                .with_state(store.clone())
                .layer(Extension(p2p))
                .layer(Extension(SharedPayloadAttestationPool::default()))
                .layer(Extension(ledger.clone()))
                .layer(Extension(RpcAdmission::default()));
            let messages = vec![message.clone()];
            async move {
                let response = app.oneshot(submit(&messages, Some("gloas"))).await.unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                (status, body)
            }
        };

        let full = SubmissionLedger::default();
        let room = full.room_for_test(Kind::PayloadAttestation);
        full.fill_for_test(Kind::PayloadAttestation, message.data.slot, 1_000_000, room);
        let network = Arc::new(RecordingNetwork::default());
        let (status, body) = post(&full, &network).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["failures"][0]["message"],
            "the node is handling too many payload attestations; retry later"
        );
        assert!(network.payload_attestations.lock().unwrap().is_empty());

        let ledger = SubmissionLedger::default();
        let elsewhere = match ledger
            .claim(
                Kind::PayloadAttestation,
                message.data.slot,
                member,
                message.hash_tree_root(),
            )
            .await
        {
            Ok(Reservation::Fresh(Some(claim))) => claim,
            other => panic!("expected a fresh claim, got {other:?}"),
        };
        let network = Arc::new(RecordingNetwork::default());
        let request = tokio::spawn(post(&ledger, &network));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            network.payload_attestations.lock().unwrap().is_empty(),
            "waiting on the other request"
        );
        drop(elsewhere);
        let (status, body) = request.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![message]);
    }

    /// The header is required and must name gloas.
    #[tokio::test]
    async fn the_consensus_version_must_be_gloas() {
        let state = gloas_state();
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, 0, false);
        let (reply, pool, _) = submit_to(store.clone(), std::slice::from_ref(&message), None).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(pool.lock().unwrap().all(None).is_empty());
        for version in ["electra", "fulu", "nonsense"] {
            let (reply, pool, _) =
                submit_to(store.clone(), std::slice::from_ref(&message), Some(version)).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{version}");
            assert!(pool.lock().unwrap().all(None).is_empty());
        }
        let reply = request(
            store,
            Request::post("/eth/v1/beacon/pool/payload_attestations")
                .body(Body::from("not json"))
                .unwrap(),
        )
        .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }

    /// Payload votes may be submitted as SSZ, as the Beacon API allows.
    #[tokio::test]
    async fn votes_are_accepted_as_ssz_and_other_content_types_are_a_415() {
        use libssz::SszEncode as _;
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let message = vote(&state, root, member, true);

        let pool = SharedPayloadAttestationPool::default();
        let network = Arc::new(RecordingNetwork::default());
        let ssz_request = Request::post("/eth/v1/beacon/pool/payload_attestations")
            .header("content-type", "application/octet-stream")
            .header("eth-consensus-version", "gloas")
            .body(Body::from(vec![message.clone()].to_ssz()))
            .unwrap();
        let reply = send(
            store.clone(),
            pool.clone(),
            network.clone(),
            Vec::new(),
            Default::default(),
            ssz_request,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(*network.payload_attestations.lock().unwrap(), vec![message]);

        let reply = request(
            store.clone(),
            Request::post("/eth/v1/beacon/pool/payload_attestations")
                .header("eth-consensus-version", "gloas")
                .header("content-type", "text/plain")
                .body(Body::from("[]"))
                .unwrap(),
        )
        .await;
        assert_eq!(reply.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // The header is required, as the Beacon API specifies.
        let reply = request(
            store,
            Request::post("/eth/v1/beacon/pool/payload_attestations")
                .body(Body::from("[]"))
                .unwrap(),
        )
        .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }

    /// The pool's `slot` filter is optional, but named once and an unsigned
    /// decimal when given: anything else is a `400` in the Beacon API's
    /// error shape.
    #[tokio::test]
    async fn the_pool_slot_filter_is_one_unsigned_decimal() {
        let state = gloas_state();
        let slot = state.slot();
        let (store, _) = store_with_head(state, gloas_config(), 0);
        let pool_request = |query: &str| {
            Request::get(format!("/eth/v1/beacon/pool/payload_attestations{query}"))
                .body(Body::empty())
                .unwrap()
        };
        for query in [
            "?slot=".to_string(),
            format!("?slot=+{slot}"),
            format!("?slot=%2B{slot}"),
            format!("?slot={slot}&slot={slot}"),
            "?slot=-1".to_string(),
        ] {
            let reply = request_to(&store, pool_request(&query)).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{query}");
            assert_eq!(reply.json()["code"], 400, "{query}");
        }
        for query in [String::new(), format!("?slot={slot}")] {
            let reply = request_to(&store, pool_request(&query)).await;
            assert_eq!(reply.status, StatusCode::OK, "{query}");
        }
    }

    #[tokio::test]
    async fn the_pool_is_listed_as_aggregates_by_slot() {
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let pool = SharedPayloadAttestationPool::default();
        let message = vote(&state, root, member, true);

        // The previous slot's committee is its own window entry, which names
        // the validator `slot % SLOTS_PER_EPOCH` here.
        let mut earlier_state = state.clone();
        let BeaconState::Gloas(inner) = &mut earlier_state else {
            unreachable!("built as gloas")
        };
        inner.slot -= 1;
        let earlier_member = earlier_state.slot() % preset::slots_per_epoch();
        let older = vote(&earlier_state, root, earlier_member, true);

        // Not in the head slot's committee: nothing to aggregate it into.
        let outsider = vote(&state, root, member + 1, true);
        for held in [&older, &message, &outsider] {
            pool.lock().unwrap().insert(held.clone());
        }
        let list = |uri: String| {
            let store = store.clone();
            let pool = pool.clone();
            async move {
                send(
                    store,
                    pool,
                    Default::default(),
                    Vec::new(),
                    Default::default(),
                    Request::get(uri).body(Body::empty()).unwrap(),
                )
                .await
            }
        };

        let all = list("/eth/v1/beacon/pool/payload_attestations".to_string()).await;
        assert_eq!(all.status, StatusCode::OK);
        assert_eq!(all.headers["eth-consensus-version"], "gloas");
        assert_eq!(all.json()["version"], "gloas");
        let data = all.json()["data"].as_array().unwrap().clone();
        assert_eq!(
            data.len(),
            2,
            "one aggregate per slot, the outsider's dropped"
        );
        // Oldest slot first, each an aggregate and not a message.
        assert_eq!(data[0]["data"]["slot"], older.data.slot.to_string());
        assert_eq!(data[1]["data"]["slot"], message.data.slot.to_string());
        for aggregate in &data {
            assert!(aggregate.get("validator_index").is_none());
            // The single seat-holder fills every position of the committee.
            let bits = aggregate["aggregation_bits"].as_str().unwrap();
            assert_eq!(bits, format!("0x{}", "ff".repeat(preset::ptc_size() / 8)));
        }

        // It is the aggregate block production would pack, which only keeps
        // one that verifies against the state.
        let expected = ethlambda_state_transition::beacon::gloas_block_production::aggregate_payload_attestations(
            &state,
            message.data.slot,
            [message.clone()],
            &gloas_config(),
        );
        assert_eq!(expected.len(), 1);
        assert_eq!(data[1], serde_json::to_value(&expected[0].1).unwrap());

        // The same list as SSZ.
        let ssz = send(
            store.clone(),
            pool.clone(),
            Default::default(),
            Vec::new(),
            Default::default(),
            Request::get("/eth/v1/beacon/pool/payload_attestations")
                .header(header::ACCEPT, "application/octet-stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(ssz.status, StatusCode::OK);
        assert_eq!(ssz.headers["eth-consensus-version"], "gloas");
        let decoded =
            <libssz_types::ProgressiveList<PayloadAttestation> as libssz::SszDecode>::from_ssz_bytes(
                &ssz.body,
            )
            .unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(serde_json::to_value(&decoded[1]).unwrap(), data[1]);

        let slot = message.data.slot;
        let one = list(format!(
            "/eth/v1/beacon/pool/payload_attestations?slot={slot}"
        ))
        .await;
        assert_eq!(one.status, StatusCode::OK, "{:?}", one.body);
        assert_eq!(one.json()["data"].as_array().unwrap().len(), 1);
        assert_eq!(one.json()["data"][0]["data"]["slot"], slot.to_string());
    }

    /// The listing is copied, aggregated and encoded under the job gate and
    /// held under the medium-response gate until it has been sent, a chunk
    /// the connection still holds included. With `jobs` full the request is
    /// a `503`. With the one medium permit held by the last chunk of a
    /// listing already sent, a second listing is a `503` too, and once that
    /// chunk is dropped a third is answered. Answers come in JSON or SSZ,
    /// tagged gloas.
    #[tokio::test]
    async fn the_pool_listing_is_admitted_through_the_medium_response_gate() {
        use crate::beacon::admission::Gate;
        let state = gloas_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let member = window_index(state_epoch, state_epoch, 0);
        let (store, root) = store_with_head(state.clone(), gloas_config(), 0);
        let pool = SharedPayloadAttestationPool::default();
        pool.lock()
            .unwrap()
            .insert(vote(&state, root, member, true));
        // A gate of `permits` that refuses at once when they are taken.
        let gate = |name, permits| Gate::new(name, permits, 0, std::time::Duration::ZERO);
        let send = |admission: RpcAdmission, accept: Option<&str>| {
            let mut request = Request::get("/eth/v1/beacon/pool/payload_attestations");
            if let Some(accept) = accept {
                request = request.header(header::ACCEPT, accept);
            }
            routes()
                .with_state(store.clone())
                .layer(Extension(pool.clone()))
                .layer(Extension(admission))
                .oneshot(request.body(Body::empty()).unwrap())
        };

        let jobs_full = RpcAdmission {
            jobs: gate("jobs", 1),
            ..RpcAdmission::default()
        };
        let _job = jobs_full.jobs.try_enter().unwrap();
        let refused = send(jobs_full.clone(), None).await.unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(jobs_full.jobs.available(), 0);

        let one_body = RpcAdmission {
            medium_responses: gate("medium_responses", 1),
            jobs: gate("jobs", 2),
            ..RpcAdmission::default()
        };
        let json = send(one_body.clone(), None).await.unwrap();
        assert_eq!(json.status(), StatusCode::OK);
        assert_eq!(
            json.headers()[header::CONTENT_TYPE],
            crate::JSON_CONTENT_TYPE
        );
        assert_eq!(json.headers()["eth-consensus-version"], "gloas");
        let mut body = json.into_body();
        let mut sent = Vec::new();
        let mut last = None;
        while let Some(frame) = body.frame().await {
            let chunk = frame.unwrap().into_data().expect("a data frame");
            sent.extend_from_slice(&chunk);
            // Each earlier chunk is dropped as the next replaces it.
            last = Some(chunk);
        }
        drop(body);
        let last = last.expect("at least one chunk");
        let listed: serde_json::Value = serde_json::from_slice(&sent).unwrap();
        assert_eq!(listed["version"], "gloas");
        assert_eq!(listed["data"].as_array().unwrap().len(), 1);

        let refused = send(one_body.clone(), None).await.unwrap();
        assert_eq!(
            refused.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "the retained chunk still holds the listing's permit"
        );

        drop(last);
        let ssz = send(one_body.clone(), Some("application/octet-stream"))
            .await
            .unwrap();
        assert_eq!(ssz.status(), StatusCode::OK, "the permit came back");
        assert_eq!(ssz.headers()[header::CONTENT_TYPE], crate::SSZ_CONTENT_TYPE);
        assert_eq!(ssz.headers()["eth-consensus-version"], "gloas");
        let body = ssz.into_body().collect().await.unwrap().to_bytes();
        let decoded =
            <libssz_types::ProgressiveList<PayloadAttestation> as SszDecode>::from_ssz_bytes(&body)
                .unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(
            serde_json::to_value(&decoded[0]).unwrap(),
            listed["data"][0]
        );
    }
}
