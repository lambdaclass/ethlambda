//! `POST /eth/v2/beacon/pool/attestations`, how a validator client hands this
//! node its attestations to gossip; `GET /eth/v2/validator/aggregate_attestation`,
//! how an aggregator gets them back combined; and
//! `POST /eth/v2/validator/aggregate_and_proofs`, how it publishes the result.
//!
//! Each attestation is checked against the `beacon_attestation_{subnet_id}`
//! gossip conditions through the very functions gossip runs
//! (`gossip::attestation::cheap_checks` and `checks_against_vote_state`):
//! against the voted block's own state rather than the head's, so a vote on a
//! competing branch is judged by its branch's committees; signature before any
//! committee is derived; target and finalized ancestry; and gloas's
//! payload-status rule at a gloas slot. Then it is published on its subnet.
//! Validating before publishing is not optional: a peer that relays invalid
//! attestations has its gossipsub score cut, and enough of that disconnects
//! it.
//!
//! Gossip's "first valid attestation from this validator for this target
//! epoch" holds across this API's requests through the
//! [`SubmissionLedger`]: a repeat of a published attestation is a success
//! that publishes nothing, and a different one for the same epoch is refused.
//! Nothing is pooled, marked live or reported before its publish was handed
//! to the network actor (see `beacon::submissions`). A submission the
//! attestation pool has no room for is refused before it is published, so it
//! is never published without being pooled; if gossip fills the pool between
//! that check and the insert, a retry of the published submission pools it
//! without publishing it again.

use std::borrow::Cow;

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::EventBus;
use ethlambda_engine::EngineClient;
use ethlambda_network_api::{GossipEvent, RpcToP2PRef};
use ethlambda_state_transition::beacon::gossip::{
    IgnoreReason, Outcome, RejectReason, aggregate, attestation,
};
use ethlambda_storage::{CacheKey, Store};
use ethlambda_types::{
    beacon::{
        containers::{
            SignedAggregateAndProof,
            electra::{self, SingleAttestation},
            gloas,
        },
        fork::ForkName,
        primitives::{CommitteeIndex, Root, Slot, ValidatorIndex},
        signing::compute_epoch_at_slot,
    },
    primitives::HashTreeRoot as _,
};
use libssz::SszEncode as _;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::beacon::{
    ApiError,
    admission::RpcAdmission,
    decode_list, emit_accepted,
    submissions::{Kind, Reservation, SubmissionLedger},
    validator::{require_execution_client, require_validated},
};
use crate::shared::content::{Encoding, with_consensus_version};

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route(
            "/eth/v2/beacon/pool/attestations",
            get(get_pool_attestations).post(post_pool_attestations),
        )
        .route(
            "/eth/v2/validator/aggregate_attestation",
            get(get_aggregate_attestation),
        )
        .route(
            "/eth/v2/validator/aggregate_and_proofs",
            post(post_aggregate_and_proofs),
        )
}

/// One rejected attestation, in the Beacon API's `IndexedErrorMessage` shape:
/// its position in the submitted array, and why.
#[derive(Debug, Serialize)]
pub(crate) struct Failure {
    pub(crate) index: usize,
    pub(crate) message: Cow<'static, str>,
}

async fn post_pool_attestations(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    events: Option<Extension<EventBus>>,
    ledger: Option<Extension<SubmissionLedger>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let header_fork = match submission_fork(&headers) {
        Ok(fork) => fork,
        Err(err) => return err.into_response(),
    };
    let attestations = match decode_list::<SingleAttestation>(&headers, &body) {
        Ok(attestations) => attestations,
        Err(err) => return err.into_response(),
    };
    let ledger = SubmissionLedger::of(ledger);
    let admission = RpcAdmission::of(admission);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);

    // The checks that read only the message and the clock, and the ledger's
    // record of what this API already published, before anything costs a
    // pairing.
    let mut failures = Vec::new();
    let mut pending = Vec::new();
    for (index, attestation) in attestations.into_iter().enumerate() {
        let slot = attestation.data.slot;
        let validator = attestation.attester_index;
        let data_root = attestation.data.hash_tree_root();
        let cheap = if header_matches_slot(&store, header_fork, slot) {
            attestation::cheap_checks(&no_seen_votes(), &store, &attestation, now_ms)
                .map_err(failure_message)
        } else {
            Err("Eth-Consensus-Version does not match the attestation slot's fork".into())
        };
        let held = cheap.and_then(|()| {
            ledger
                .check(
                    Kind::Attestation,
                    attestation.data.target.epoch,
                    validator,
                    data_root,
                )
                .map_err(Cow::Borrowed)
        });
        match held {
            Ok(Reservation::Fresh(_)) => pending.push((index, attestation, data_root, false)),
            // Published by an earlier request but not pooled (the pool had no
            // room then): checked again and pooled, never republished. The
            // ledger knows the vote by its data alone, so the checks are what
            // keep a different signature or committee out of the pool.
            Ok(Reservation::AlreadyPublished)
                if !store.attestation_pool().holds_vote(&attestation) =>
            {
                pending.push((index, attestation, data_root, true));
            }
            Ok(Reservation::AlreadyPublished) => {
                debug!(%slot, validator, "Attestation already published; not republishing");
            }
            Err(message) => {
                warn!(%slot, validator, reason = %message, "Refused a submitted attestation");
                failures.push(Failure { index, message });
            }
        }
    }

    // The checks against the voted block's state, signature first, on the
    // blocking pool under the API's submission gate.
    let checked = {
        let store = store.clone();
        let batch: Vec<_> = pending
            .iter()
            .map(|(_, attestation, _, _)| attestation.clone())
            .collect();
        admission
            .submission_jobs
            .run_blocking(move || {
                batch
                    .iter()
                    .map(|attestation| check_against_vote_state(&store, attestation))
                    .collect::<Vec<_>>()
            })
            .await
    };
    let checked = match checked {
        Ok(checked) => checked,
        Err(err) => return err.into_response(),
    };

    // Claim, check the pool has room, publish, commit, with no `.await` once
    // the claim exists, so neither a failed publish, a full pool nor a
    // cancelled request leaves a claim behind; only then is the attestation
    // pooled, marked live and reported. Taking the claim may await another
    // request's in-flight publish of the identical attestation, before this
    // one holds anything.
    for ((index, attestation, data_root, published), verdict) in pending.into_iter().zip(checked) {
        let slot = attestation.data.slot;
        let validator = attestation.attester_index;
        let epoch = attestation.data.target.epoch;
        let checked = match verdict {
            Ok(checked) => checked,
            // A repeat of a published attestation is a success, whatever its
            // checks say now; it is only not pooled.
            Err(message) if published => {
                debug!(%slot, validator, reason = %message, "Published attestation not pooled on retry");
                continue;
            }
            Err(message) => {
                warn!(%slot, validator, reason = %message, "Refused a submitted attestation");
                failures.push(Failure { index, message });
                continue;
            }
        };
        if published {
            debug!(%slot, validator, "Attestation already published; pooling it only");
            pool_published_attestation(&store, &attestation, &checked);
            continue;
        }
        let claim = match ledger
            .claim(Kind::Attestation, epoch, validator, data_root)
            .await
        {
            Ok(Reservation::Fresh(Some(claim))) => claim,
            Ok(Reservation::Fresh(None) | Reservation::AlreadyPublished) => {
                debug!(%slot, validator, "Attestation already published; not republishing");
                pool_published_attestation(&store, &attestation, &checked);
                continue;
            }
            Err(message) => {
                failures.push(Failure {
                    index,
                    message: message.into(),
                });
                continue;
            }
        };
        // A pool with no room for the vote refuses it before it goes out:
        // published but never pooled, this node's aggregators and blocks
        // would miss it, and the ledger would answer every retry as done.
        // Dropping the claim gives the key back.
        if !store
            .attestation_pool()
            .has_budget_for_attestation(&attestation, checked.committee_len)
        {
            drop(claim);
            warn!(%slot, validator, "Refused a submitted attestation: the attestation pool is full");
            failures.push(Failure {
                index,
                message: POOL_FULL.into(),
            });
            continue;
        }
        if p2p
            .publish_beacon_attestation(checked.subnet_id, attestation.clone())
            .is_err()
        {
            failures.push(Failure {
                index,
                message: "the network actor is not running".into(),
            });
            continue;
        }
        claim.commit();
        // Live for liveness too: gossip never delivers this node its own
        // validator clients' messages, so this is where it sees them.
        store.observed_liveness().record(epoch, validator);
        // Pooled as well as published, for the same reason: without this an
        // aggregator served by this node would miss its own client's votes.
        pool_published_attestation(&store, &attestation, &checked);
        // The `(from P2P or API)` half of `single_attestation`.
        emit_accepted(events.as_deref(), || {
            GossipEvent::SingleAttestation(Box::new(attestation))
        });
        debug!(%slot, validator, "Accepted attestation for gossip");
    }

    batch_response(
        failures,
        "some attestations failed validation and were not published",
    )
}

/// The failure a submission gets when the attestation pool has no room for
/// it: refused before it is published, so a retry once room frees up is
/// published and pooled.
const POOL_FULL: &str = "the attestation pool is full; retry later";

/// Pool `attestation`, published by this request or an earlier one, at the
/// committee position its checks resolved; a vote already held there stays.
/// The pool's room was checked before the publish, so a pool with none left
/// now was filled by gossip in between: the vote stays published but
/// unpooled, which is logged, and a retry once room frees up pools it
/// without publishing it again.
fn pool_published_attestation(
    store: &Store,
    attestation: &SingleAttestation,
    checked: &attestation::CheckedAttestation,
) {
    let mut pool = store.attestation_pool();
    if !pool.has_budget_for_attestation(attestation, checked.committee_len) {
        drop(pool);
        let slot = attestation.data.slot;
        let validator = attestation.attester_index;
        warn!(
            %slot,
            validator,
            "A published attestation was not pooled: the attestation pool is full"
        );
        return;
    }
    pool.insert(
        attestation,
        checked.committee_position,
        checked.committee_len,
    );
}

/// An empty seen cache for [`attestation::cheap_checks`]: the API applies
/// gossip's first-vote rule through its [`SubmissionLedger`] instead.
fn no_seen_votes() -> attestation::SeenAttestations {
    attestation::SeenAttestations::new(std::num::NonZeroUsize::MIN)
}

/// Gossip's stateful rules for `attestation`, against the voted block's own
/// post-state: the one in memory, or rebuilt from storage. A vote whose
/// target epoch is past that state's lookahead is refused rather than judged
/// by committees the state cannot give yet.
fn check_against_vote_state(
    store: &Store,
    attestation: &SingleAttestation,
) -> Result<attestation::CheckedAttestation, Cow<'static, str>> {
    let root = attestation.data.beacon_block_root;
    let held = store.try_has_block(&root).map_err(|err| {
        warn!(%err, "Reading a voted block failed");
        Cow::Borrowed("the voted block could not be read")
    })?;
    if !held {
        return Err("the voted block is unknown to this node".into());
    }
    let state = match store.cached_state(CacheKey::BlockState(root)) {
        Some(state) => state,
        None => store
            .get_state(&root)
            .map_err(|err| {
                warn!(%err, "Reading a voted block's state failed");
                Cow::Borrowed("the voted block's state could not be read")
            })?
            .ok_or("the voted block's state is not available")?,
    };
    if attestation.data.target.epoch > compute_epoch_at_slot(state.slot()) + 1 {
        return Err("the voted block is too far behind the target epoch to check".into());
    }
    attestation::checks_against_vote_state(store, &state, attestation, None)
        .map_err(failure_message)
}

/// Why a submitted attestation failed a gossip rule, in words a validator
/// client operator can act on.
fn failure_message(outcome: Outcome) -> Cow<'static, str> {
    let message = match outcome {
        Outcome::Reject(RejectReason::BadSignature) => "invalid signature",
        Outcome::Reject(RejectReason::NotInCommittee) => "attester is not in the named committee",
        Outcome::Reject(RejectReason::CommitteeIndex) => "committee index is out of range",
        Outcome::Reject(RejectReason::UnknownValidator) => "attester index is unknown",
        Outcome::Reject(RejectReason::TargetNotAncestor) => {
            "target root is not the voted block's checkpoint"
        }
        Outcome::Reject(RejectReason::EpochMismatch) => {
            "target epoch does not match the attestation slot"
        }
        Outcome::Reject(RejectReason::DataIndexOutOfRange) => {
            "data.index must be 0 or 1 from gloas on"
        }
        Outcome::Reject(RejectReason::NonZeroDataIndex) => {
            "data.index must be zero from electra on"
        }
        Outcome::Ignore(IgnoreReason::FutureSlot) => "attestation slot is in the future",
        Outcome::Ignore(IgnoreReason::OutsideEpochWindow) => {
            "attestation is older than the previous epoch"
        }
        Outcome::Ignore(IgnoreReason::FinalizedNotAncestor) => {
            "the voted block does not descend from the finalized checkpoint"
        }
        Outcome::Ignore(IgnoreReason::AncestryUnknown) => {
            "the voted block's ancestry could not be checked"
        }
        outcome @ (Outcome::Reject(RejectReason::SameSlotPayloadFlag)
        | Outcome::Ignore(IgnoreReason::PayloadEnvelopeUnseen)
        | Outcome::Ignore(IgnoreReason::PayloadOptimistic)) => payload_status_failure(outcome),
        other => {
            let (verdict, reason) = other.labels();
            return format!("{verdict}: {reason}").into();
        }
    };
    message.into()
}

/// Why a gloas vote failed gossip's payload-status rule
/// (`gossip::verify_attestation_payload_status`). The gossip
/// rule's `IGNORE`s are failures here too: a vote this node would not
/// propagate must not be published on a validator client's say-so.
fn payload_status_failure(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Reject(RejectReason::SameSlotPayloadFlag) => {
            "a same-slot attestation cannot vote for the payload"
        }
        Outcome::Ignore(IgnoreReason::PayloadEnvelopeUnseen) => {
            "the voted block's payload has not been seen and verified"
        }
        Outcome::Ignore(IgnoreReason::PayloadOptimistic) => {
            "the voted block's payload is optimistic"
        }
        _ => "the voted block's payload status could not be checked",
    }
}

/// The fork a submit endpoint's `Eth-Consensus-Version` names. The endpoints
/// take electra's containers, which fulu keeps, and gloas's, which are
/// electra's own for a `SingleAttestation` and a new shape for an aggregate;
/// anything earlier is refused.
fn submission_fork(headers: &HeaderMap) -> Result<ForkName, ApiError> {
    let fork = headers
        .get("eth-consensus-version")
        .and_then(|value| value.to_str().ok())
        .and_then(ForkName::parse);
    match fork {
        Some(fork @ (ForkName::Electra | ForkName::Fulu | ForkName::Gloas)) => Ok(fork),
        // `ForkName::parse` never returns Lean: it is absent from `ALL`.
        Some(
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Lean,
        )
        | None => Err(ApiError::BadRequest(
            "Eth-Consensus-Version must name electra, fulu or gloas",
        )),
    }
}

/// Whether `header` is a version the fork at `slot` accepts: gloas's slots need
/// the gloas header, and electra's and fulu's, whose containers are the same,
/// accept either of theirs.
fn header_matches_slot(store: &Store, header: ForkName, slot: Slot) -> bool {
    let slot_is_gloas =
        store.config().fork_at_epoch(compute_epoch_at_slot(slot)) == ForkName::Gloas;
    slot_is_gloas == (header == ForkName::Gloas)
}

/// `200` when nothing failed, else the Beacon API's `IndexedErrorMessage`
/// naming each failed item by position; the rest were still published.
pub(crate) fn batch_response(failures: Vec<Failure>, message: &'static str) -> Response {
    if failures.is_empty() {
        return StatusCode::OK.into_response();
    }
    let body = serde_json::json!({ "code": 400, "message": message, "failures": failures });
    let mut response = crate::json_response(body);
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

/// `POST /eth/v2/validator/aggregate_and_proofs`: a validator client's signed
/// aggregates, validated with the same `beacon_aggregate_and_proof` gossip
/// conditions this node applies to its peers' (`gossip::aggregate`), then
/// gossiped.
///
/// Each is checked against a fresh seen-cache rather than P2P's: that cache
/// holds what peers sent, and a node never receives its own messages, so it
/// would say nothing about these. Gossip's "first aggregate per aggregator
/// and target epoch" holds across this API's requests through the
/// [`SubmissionLedger`] instead: an aggregate already published through it is
/// a success that publishes nothing, and a different one from the same
/// aggregator for the same target epoch is refused before it goes out.
///
/// The body is decoded and every aggregate checked (three signatures each)
/// on the blocking pool under the API's submission gate. Then, per aggregate,
/// claim, publish and only then accept (`beacon::submissions`): only once the
/// publish was handed to the network actor is the claim committed, the
/// aggregator and its attesters marked live and the aggregate pooled for
/// block production, so a failed publish leaves nothing behind and a retry
/// is published afresh. An aggregate the attestation pool has no room for is
/// refused before it is published, likewise leaving nothing behind; one
/// published that the pool could not take after all (gossip filled it in
/// between) is pooled by a retry, which publishes nothing.
async fn post_aggregate_and_proofs(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    ledger: Option<Extension<SubmissionLedger>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let header_fork = match submission_fork(&headers) {
        Ok(fork) => fork,
        Err(err) => return err.into_response(),
    };
    let ledger = SubmissionLedger::of(ledger);
    let checking = (store.clone(), ledger.clone());
    let checked = RpcAdmission::of(admission)
        .submission_jobs
        .run_blocking(move || {
            let (store, ledger) = checking;
            check_aggregates(&store, &ledger, header_fork, &headers, &body)
        })
        .await;
    let checked = match checked {
        Ok(Ok(checked)) => checked,
        Ok(Err(err)) | Err(err) => return err.into_response(),
    };

    let mut failures = Vec::new();
    for (index, aggregate, verdict) in checked {
        let slot = aggregate.slot();
        let aggregator = aggregate.aggregator_index();
        let attesting_indices = match verdict {
            AggregateVerdict::Valid(attesting_indices) => attesting_indices,
            // The ledger knows an aggregate by its signed container's root, so
            // this is byte for byte the one validated and published: pooled
            // if it is not yet (the pool had no room then), never republished.
            AggregateVerdict::AlreadyPublished => {
                debug!(%slot, aggregator, "Aggregate already published; not republishing");
                pool_published_aggregate(&store, &aggregate);
                continue;
            }
            AggregateVerdict::Refused(message) => {
                failures.push(Failure {
                    index,
                    message: message.into(),
                });
                continue;
            }
        };
        let (epoch, _root) = aggregate.target();
        // Gossip's first aggregate per aggregator and target epoch, across
        // this API's requests: a different aggregate from the same
        // aggregator is refused before it goes out, the identical one is
        // answered as published. Claim, publish, commit, with no `.await`
        // once the claim exists.
        let root = aggregate_root(&aggregate);
        let claim = match ledger.claim(Kind::Aggregate, epoch, aggregator, root).await {
            Ok(Reservation::Fresh(Some(claim))) => claim,
            Ok(Reservation::Fresh(None) | Reservation::AlreadyPublished) => {
                debug!(%slot, aggregator, "Aggregate already published; not republishing");
                pool_published_aggregate(&store, &aggregate);
                continue;
            }
            Err(message) => {
                warn!(%slot, aggregator, reason = message, "Refused a submitted aggregate");
                failures.push(Failure {
                    index,
                    message: message.into(),
                });
                continue;
            }
        };
        // The pool holds electra's shape, which a gloas aggregate converts
        // to. Taken before the publish, which consumes the aggregate.
        let pooled = pooled_shape(&aggregate);
        // A pool with no room for the aggregate refuses it before it goes
        // out: published but never pooled, this node's blocks would miss it,
        // and the ledger would answer every retry as done. Dropping the
        // claim gives the key back.
        if pooled
            .as_ref()
            .is_some_and(|pooled| !store.attestation_pool().has_budget_for_aggregate(pooled))
        {
            drop(claim);
            warn!(%slot, aggregator, "Refused a submitted aggregate: the attestation pool is full");
            failures.push(Failure {
                index,
                message: POOL_FULL.into(),
            });
            continue;
        }
        // The chain actor applies the attesting indices the checks resolved,
        // once the network actor hands them over with the aggregate.
        if p2p
            .publish_beacon_aggregate(aggregate, attesting_indices.clone())
            .is_err()
        {
            // Dropping the claim gives the key back: a retry is published.
            drop(claim);
            failures.push(Failure {
                index,
                message: "the network actor is not running".into(),
            });
            continue;
        }
        claim.commit();
        // Published: the aggregator and every attester its signature
        // verified are live, as when P2P accepts a gossip aggregate, and the
        // aggregate is recorded for block production, which packs the
        // aggregates this node has validated.
        let live = std::iter::once(aggregator).chain(attesting_indices.iter().copied());
        store.observed_liveness().record_all(epoch, live);
        if let Some(pooled) = pooled {
            pool_aggregate(&store, pooled, slot, aggregator);
        }
        debug!(%slot, aggregator, "Accepted aggregate for gossip");
    }
    batch_response(
        failures,
        "some aggregates failed validation and were not published",
    )
}

/// The electra-shaped attestation the pool holds for `aggregate`: its own
/// from electra, gloas's converted. `None` for a shape the pool does not
/// take.
fn pooled_shape(aggregate: &SignedAggregateAndProof) -> Option<electra::Attestation> {
    match aggregate {
        SignedAggregateAndProof::Electra(signed) => Some(signed.message.aggregate.clone()),
        SignedAggregateAndProof::Gloas(signed) => {
            electra::Attestation::try_from(&signed.message.aggregate).ok()
        }
        SignedAggregateAndProof::Phase0(_) => None,
    }
}

/// Pool `pooled`, a published aggregate's attestation, if it covers more than
/// the one held. The pool's room was checked before the publish, so a pool
/// with none left now was filled by gossip in between: the aggregate stays
/// published but unpooled, which is logged, and a retry once room frees up
/// pools it without publishing it again.
fn pool_aggregate(store: &Store, pooled: electra::Attestation, slot: Slot, aggregator: u64) {
    let mut pool = store.attestation_pool();
    if !pool.has_budget_for_aggregate(&pooled) {
        drop(pool);
        warn!(
            %slot,
            aggregator,
            "A published aggregate was not pooled: the attestation pool is full"
        );
        return;
    }
    pool.insert_aggregate(pooled);
}

/// [`pool_aggregate`] for an aggregate a retry finds already published.
fn pool_published_aggregate(store: &Store, aggregate: &SignedAggregateAndProof) {
    if let Some(pooled) = pooled_shape(aggregate) {
        pool_aggregate(
            store,
            pooled,
            aggregate.slot(),
            aggregate.aggregator_index(),
        );
    }
}

/// What [`check_aggregates`] made of one submitted aggregate.
enum AggregateVerdict {
    /// It passed every check: the attesting indices they resolved.
    Valid(Vec<ValidatorIndex>),
    /// The identical aggregate was already published through this API.
    AlreadyPublished,
    /// Why it failed.
    Refused(&'static str),
}

/// One submitted aggregate's position, the aggregate, and its verdict.
type CheckedAggregate = (usize, SignedAggregateAndProof, AggregateVerdict);

/// The identity of a submitted aggregate: its signed container's root.
fn aggregate_root(aggregate: &SignedAggregateAndProof) -> Root {
    match aggregate {
        SignedAggregateAndProof::Phase0(signed) => signed.hash_tree_root(),
        SignedAggregateAndProof::Electra(signed) => signed.hash_tree_root(),
        SignedAggregateAndProof::Gloas(signed) => signed.hash_tree_root(),
    }
}

/// [`post_aggregate_and_proofs`]'s decode and checks, on the blocking pool.
/// A body that does not decode fails the request; an aggregate that fails a
/// check fails only itself. The ledger is read first, so an aggregate this
/// API already published costs no check, and a different one from the same
/// aggregator for the same target epoch is refused before any.
fn check_aggregates(
    store: &Store,
    ledger: &SubmissionLedger,
    header_fork: ForkName,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Vec<CheckedAggregate>, ApiError> {
    // Gloas's aggregate is its own container, so the header picks the decoder.
    let aggregates: Vec<SignedAggregateAndProof> = if header_fork == ForkName::Gloas {
        decode_list::<gloas::SignedAggregateAndProof>(headers, body)?
            .into_iter()
            .map(SignedAggregateAndProof::Gloas)
            .collect()
    } else {
        decode_list::<electra::SignedAggregateAndProof>(headers, body)?
            .into_iter()
            .map(SignedAggregateAndProof::Electra)
            .collect()
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    let capacity = std::num::NonZeroUsize::MIN;
    Ok(aggregates
        .into_iter()
        .enumerate()
        .map(|(index, aggregate)| {
            let slot = aggregate.slot();
            let aggregator = aggregate.aggregator_index();
            let seen = aggregate::SeenAggregates::new(capacity, capacity);
            let (epoch, _) = aggregate.target();
            let held = ledger.check(
                Kind::Aggregate,
                epoch,
                aggregator,
                aggregate_root(&aggregate),
            );
            // The stateful checks resolve the aggregate's bits to the
            // validators behind them.
            let verdict = match held {
                Ok(Reservation::AlreadyPublished) => AggregateVerdict::AlreadyPublished,
                Err(message) => {
                    warn!(%slot, aggregator, reason = message, "Refused a submitted aggregate");
                    AggregateVerdict::Refused(message)
                }
                Ok(Reservation::Fresh(_)) if !header_matches_slot(store, header_fork, slot) => {
                    AggregateVerdict::Refused(
                        "Eth-Consensus-Version does not match the aggregate slot's fork",
                    )
                }
                Ok(Reservation::Fresh(_)) => {
                    match aggregate::cheap_checks(&seen, store, &aggregate, now_ms)
                        .and_then(|()| aggregate::stateful_checks(store, &aggregate))
                    {
                        Ok(attesting_indices) => AggregateVerdict::Valid(attesting_indices),
                        Err(outcome) => {
                            warn!(%slot, aggregator, ?outcome, "Refused a submitted aggregate");
                            AggregateVerdict::Refused("aggregate failed validation")
                        }
                    }
                }
            };
            (index, aggregate, verdict)
        })
        .collect())
}

#[derive(Debug, Deserialize)]
struct AggregateQuery {
    attestation_data_root: Root,
    slot: Slot,
    committee_index: CommitteeIndex,
}

/// `GET /eth/v2/validator/aggregate_attestation`: every vote this node holds
/// for `attestation_data_root` from `committee_index`'s committee at `slot`,
/// aggregated. A 404 when it holds none, which is what the endpoint specifies
/// and what an aggregator reads as "nothing to publish".
///
/// A 503 when the aggregate votes for a block whose execution payload is still
/// unvalidated (see [`require_validated`]). That block is the one the votes
/// name, which need not be this node's head. Also a 503 on a node run without
/// an execution client (see [`require_execution_client`]), whose blocks all
/// go unvalidated. A query missing a parameter, or with one that does not
/// parse, is a 400 in the Beacon API's error shape.
///
/// JSON unless `Accept` asks for `application/octet-stream`, in which case
/// the body is the bare SSZ attestation (gloas's container at a gloas slot,
/// electra's before). Both carry `Eth-Consensus-Version`. An `Accept` that
/// refuses both, or names neither, is a 406 ([`Encoding::negotiate`]).
///
/// An aggregator's duty, so the work runs on the blocking pool under the
/// duty gate (`RpcAdmission::duty_jobs`): a `503` when that gate and its
/// queue are full, never held back by registry reads filling `jobs`. The
/// pool's lock is held only to copy the one bucket's votes out
/// ([`AttestationPool::snapshot_votes`]); the BLS aggregation, the
/// validation check and the encoding all run after it is released, so
/// gossip inserts never wait on them.
///
/// [`AttestationPool::snapshot_votes`]: ethlambda_storage::pools::AttestationPool::snapshot_votes
async fn get_aggregate_attestation(
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
    admission: Option<Extension<RpcAdmission>>,
    query: Result<Query<AggregateQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Ok(Query(query)) = query else {
        return ApiError::BadRequest(
            "attestation_data_root, slot and committee_index are required: a 32-byte hex root \
             and unsigned integers",
        )
        .into_response();
    };
    // Before anything is aggregated: an `Accept` refusing both encodings can
    // be answered no other way.
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    let Some(encoding) = Encoding::negotiate(accept) else {
        return ApiError::NotAcceptable(
            "Accept must allow application/json or application/octet-stream",
        )
        .into_response();
    };
    if let Err(err) = require_execution_client(&engine) {
        return err.into_response();
    }
    let fork = store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(query.slot));
    let encoded = RpcAdmission::of(admission)
        .duty_jobs
        .run_blocking(move || encode_aggregate(&store, &query, fork, encoding))
        .await;
    match encoded {
        Ok(Ok(body)) => {
            let content_type = match encoding {
                Encoding::Ssz => crate::SSZ_CONTENT_TYPE,
                Encoding::Json => crate::JSON_CONTENT_TYPE,
            };
            with_consensus_version(
                crate::beacon::body_response(body.into(), content_type),
                fork,
            )
        }
        Ok(Err(err)) | Err(err) => err.into_response(),
    }
}

/// `GET /eth/v2/validator/aggregate_attestation`'s body for `query`, in
/// `encoding`, tagged `fork`: the votes copied out of the pool under its lock,
/// aggregated after it is released. A 404 when the pool holds no vote for
/// the query, a 503 when the voted block is unvalidated.
///
/// Blocking: aggregates BLS signatures.
fn encode_aggregate(
    store: &Store,
    query: &AggregateQuery,
    fork: ForkName,
    encoding: Encoding,
) -> Result<Vec<u8>, ApiError> {
    let not_found = || ApiError::NotFound("no matching attestations to aggregate");
    // Bound on its own line, so the pool's guard is dropped here, before the
    // aggregation below.
    let snapshot = store.attestation_pool().snapshot_votes(
        query.attestation_data_root,
        query.slot,
        query.committee_index,
    );
    let aggregate = snapshot
        .ok_or_else(not_found)?
        .aggregate()
        .ok_or_else(not_found)?;
    require_validated(store, aggregate.data.beacon_block_root)?;
    // The pool holds electra-shaped votes; a gloas slot is served the same
    // vote in gloas's container, whose JSON is the same shape and whose SSZ is
    // gloas's own.
    let gloas = fork == ForkName::Gloas;
    match encoding {
        Encoding::Ssz if gloas => Ok(gloas::Attestation::from(&aggregate).to_ssz()),
        Encoding::Ssz => Ok(aggregate.to_ssz()),
        Encoding::Json if gloas => crate::beacon::to_json_bytes(&Versioned {
            version: fork.as_str(),
            data: gloas::Attestation::from(&aggregate),
        }),
        Encoding::Json => crate::beacon::to_json_bytes(&Versioned {
            version: fork.as_str(),
            data: aggregate,
        }),
    }
}

/// A fork-versioned body without the optimistic and finalized flags, which
/// the pool routes do not carry.
#[derive(Serialize)]
struct Versioned<T> {
    version: &'static str,
    data: T,
}

/// `GET /eth/v2/beacon/pool/attestations?slot=&committee_index=`: the best
/// aggregate the pool makes for every data and committee it holds votes or a
/// recorded aggregate for, narrowed by slot and by committee (the committee
/// each entry was pooled under, which from electra on is not `data.index`).
///
/// The version is the fork of `slot`, or of the current slot without one.
/// The pool takes votes only from electra on (it holds electra's container),
/// so an earlier fork's answer is empty; a gloas answer is the same votes in
/// gloas's container, whose JSON has the same shape. The pool's lock is held
/// only to copy the matching entries out; the copy and the aggregation run
/// on the blocking pool under the job gate, and the copy and the body are
/// held under the medium-response gate until the body has been sent
/// (`RpcAdmission::run_medium_body`), so a `503` when that gate is full.
async fn get_pool_attestations(
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    // JSON only; the route's POST half takes SSZ bodies, so the check is the
    // GET handler's own rather than a route layer.
    if let Err(err) = crate::beacon::require_json_accept(&headers) {
        return err.into_response();
    }
    let (slot, committee_index) = match (
        crate::beacon::query_u64(&pairs, "slot"),
        crate::beacon::query_u64(&pairs, "committee_index"),
    ) {
        (Ok(slot), Ok(committee_index)) => (slot, committee_index),
        (Err(err), _) | (_, Err(err)) => return err.into_response(),
    };
    let fork_slot = slot.unwrap_or_else(|| crate::beacon::node::wall_slot(&store));
    let fork = store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(fork_slot));
    let admission = RpcAdmission::of(admission);
    // Held under the medium-response gate from the copy until the body has
    // been sent: unfiltered, the copy and the body run to the pool's byte
    // budget, and even one slot's entries can be many, so concurrent readers
    // never hold more than that gate's count of them at once.
    let encoded = admission
        .run_medium_body(move || {
            // The copy runs here too, off the async workers: unfiltered, it
            // copies up to the pool's byte budget.
            let snapshot = if fork >= ForkName::Electra && fork != ForkName::Lean {
                store.attestation_pool().snapshot(slot, committee_index)
            } else {
                Vec::new()
            };
            let aggregates = snapshot
                .iter()
                .filter_map(ethlambda_storage::pools::PoolEntrySnapshot::best_aggregate);
            if fork == ForkName::Gloas {
                let data: Vec<gloas::Attestation> =
                    aggregates.map(|aggregate| (&aggregate).into()).collect();
                crate::beacon::to_json_bytes(&Versioned {
                    version: fork.as_str(),
                    data,
                })
            } else {
                let data: Vec<electra::Attestation> = aggregates.collect();
                crate::beacon::to_json_bytes(&Versioned {
                    version: fork.as_str(),
                    data,
                })
            }
        })
        .await;
    match encoded {
        Ok(body) => with_consensus_version(
            crate::beacon::body_response(body, crate::JSON_CONTENT_TYPE),
            fork,
        ),
        Err(err) => err.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::test_utils::{RecordingNetwork, idle_engine};
    use axum::{body::Body, http::Request};
    use ethlambda_state_transition::beacon::gossip::attestation::compute_subnet_for_attestation;
    use ethlambda_state_transition::beacon::helpers::accessors::CommitteeCacheExt as _;
    use ethlambda_state_transition::beacon::helpers::{
        accessors::{get_beacon_committee, get_domain_from_schedule},
        test_state::{sign_for, with_signing_validators_at},
    };
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::shared::{AttestationData, Checkpoint, Fork};
    use ethlambda_types::beacon::{
        constants::DOMAIN_BEACON_ATTESTER,
        containers::BeaconState,
        signing::{compute_signing_root, compute_start_slot_at_epoch},
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    struct Fixture {
        store: Store,
        state: BeaconState,
        head_root: Root,
        network: Arc<RecordingNetwork>,
        /// The `Eth-Consensus-Version` the fixture's fork submits under.
        version: &'static str,
    }

    /// A fulu head state, stored in the current wall-clock epoch so the
    /// submitted attestations are neither future nor stale.
    fn fixture() -> Fixture {
        fixture_at(ForkName::Fulu, 0)
    }

    /// A head of `fork`'s state (fulu, or gloas under a schedule with gloas
    /// from epoch 0) `slots_back` slots before the first slot of the wall
    /// clock's epoch. At zero the head is its own epoch's checkpoint block and
    /// the target root of a vote at its slot; further back, a vote in the
    /// wall-clock epoch's first slot is for an earlier block.
    fn fixture_at(fork: ForkName, slots_back: u64) -> Fixture {
        let mut state = with_signing_validators_at(fork, 64);
        let config = match fork {
            ForkName::Gloas => Config::mainnet().with_fork_epoch(ForkName::Gloas, 0),
            _ => Config::mainnet(),
        };
        let (probe, _) = crate::test_utils::beacon_store_with_config(state.clone(), config.clone());
        let wall_epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&probe));
        let head_slot = compute_start_slot_at_epoch(wall_epoch) - slots_back;
        match &mut state {
            BeaconState::Fulu(fulu) => fulu.slot = head_slot,
            BeaconState::Gloas(gloas) => gloas.slot = head_slot,
            _ => unreachable!("built as fulu or gloas"),
        }
        // The store finalizes its anchor at the anchor's own epoch
        // (`beacon_store_with_config`), so the state's history names the
        // anchor at that epoch's first slot, as a real checkpoint state's
        // history names its checkpoint block: what the finalized-ancestry rule
        // reads.
        let anchor_root =
            crate::test_utils::phase0_beacon_block(head_slot, Root::ZERO).message_hash_tree_root();
        let finalized_start = compute_start_slot_at_epoch(compute_epoch_at_slot(head_slot));
        if finalized_start < head_slot {
            let ring = ethlambda_types::beacon::preset::slots_per_historical_root();
            state.block_roots_mut()[finalized_start as usize % ring] = anchor_root;
        }
        let (store, head_root) = crate::test_utils::beacon_store_with_config(state.clone(), config);
        Fixture {
            store,
            state,
            head_root,
            network: Arc::new(RecordingNetwork::default()),
            version: if fork == ForkName::Gloas {
                "gloas"
            } else {
                "fulu"
            },
        }
    }

    /// A fulu head whose epoch is the last before a gloas fork the schedule
    /// places at the wall clock's epoch: what a node holds while the new
    /// fork's first slot has no block yet. The head sits at its epoch's first
    /// slot, as [`fixture`]'s does, so it is its own checkpoint. Its votes are
    /// gloas's, so it submits under that version.
    fn fork_boundary_fixture() -> Fixture {
        let mut state = with_signing_validators_at(ForkName::Fulu, 64);
        let (probe, _) = crate::test_utils::beacon_store_at(state.clone());
        let wall_epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&probe));
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, wall_epoch);
        *state.slot_mut() = compute_start_slot_at_epoch(wall_epoch - 1);
        *state.fork_mut() = Fork {
            previous_version: config.fork_version(ForkName::Electra),
            current_version: config.fork_version(ForkName::Fulu),
            epoch: config.fulu_fork_epoch,
        };
        let (store, head_root) = crate::test_utils::beacon_store_with_config(state.clone(), config);
        Fixture {
            store,
            state,
            head_root,
            network: Arc::new(RecordingNetwork::default()),
            version: "gloas",
        }
    }

    /// The first slot of the epoch after [`fork_boundary_fixture`]'s head.
    fn first_slot_of_the_fork(fixture: &Fixture) -> u64 {
        compute_start_slot_at_epoch(compute_epoch_at_slot(fixture.state.slot()) + 1)
    }

    /// A correctly signed attestation from `committee`'s member at `position`,
    /// voting for the head at the head's own slot.
    fn attestation(fixture: &Fixture, committee_index: u64, position: usize) -> SingleAttestation {
        let slot = fixture.state.slot();
        attestation_for(
            fixture,
            slot,
            (fixture.head_root, fixture.head_root),
            0,
            committee_index,
            position,
        )
    }

    /// A correctly signed vote at `slot` for the block and target roots in
    /// `(block, target)`, carrying `index` as its `data.index`. Signed the way
    /// a validator client does: under the domain its fork schedule names for
    /// the target epoch.
    fn attestation_for(
        fixture: &Fixture,
        slot: u64,
        (block, target): (Root, Root),
        index: u64,
        committee_index: u64,
        position: usize,
    ) -> SingleAttestation {
        let epoch = compute_epoch_at_slot(slot);
        let data = AttestationData {
            slot,
            index,
            beacon_block_root: block,
            source: fixture.state.current_justified_checkpoint(),
            target: Checkpoint {
                epoch,
                root: target,
            },
        };
        let committee = get_beacon_committee(&fixture.state, slot, committee_index).unwrap();
        let attester_index = committee[position];
        let domain = get_domain_from_schedule(
            &fixture.store.config(),
            &fixture.state,
            DOMAIN_BEACON_ATTESTER,
            epoch,
        );
        let signing_root = compute_signing_root(data.hash_tree_root(), domain);
        SingleAttestation {
            committee_index,
            attester_index,
            data,
            signature: sign_for(attester_index as usize, signing_root),
        }
    }

    async fn submit(
        fixture: &Fixture,
        attestations: &[SingleAttestation],
    ) -> (StatusCode, serde_json::Value) {
        submit_as(fixture, attestations, fixture.version).await
    }

    async fn submit_as(
        fixture: &Fixture,
        attestations: &[SingleAttestation],
        version: &str,
    ) -> (StatusCode, serde_json::Value) {
        submit_with_events(fixture, attestations, version, None).await
    }

    async fn submit_with_events(
        fixture: &Fixture,
        attestations: &[SingleAttestation],
        version: &str,
        events: Option<EventBus>,
    ) -> (StatusCode, serde_json::Value) {
        let network: RpcToP2PRef = fixture.network.clone();
        let mut app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network));
        if let Some(events) = events {
            app = app.layer(Extension(events));
        }
        let request = Request::post("/eth/v2/beacon/pool/attestations")
            .header("content-type", "application/json")
            .header("eth-consensus-version", version)
            .body(Body::from(serde_json::to_vec(attestations).unwrap()))
            .unwrap();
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

    /// An accepted attestation goes out on the event stream next to its
    /// publication; one that fails validation does not.
    #[tokio::test]
    async fn an_accepted_attestation_is_reported_on_the_event_stream() {
        let fixture = fixture();
        let good = attestation(&fixture, 0, 0);
        let mut bad = attestation(&fixture, 0, 1);
        bad.signature = Default::default();
        let events = EventBus::new(8);
        let mut stream = events.subscribe();

        let (status, _) = submit_with_events(
            &fixture,
            &[bad, good.clone()],
            fixture.version,
            Some(events),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let event = stream.try_recv().expect("the accepted attestation");
        let ethlambda_blockchain::ChainEvent::SingleAttestation(reported) = event else {
            panic!("expected a single_attestation event, got {event:?}");
        };
        assert_eq!(*reported, good);
        assert!(stream.try_recv().is_err(), "the refused one stays off");
    }

    #[tokio::test]
    async fn a_valid_attestation_is_published_on_its_subnet() {
        let fixture = fixture();
        let attestation = attestation(&fixture, 0, 0);
        let (status, _) = submit(&fixture, std::slice::from_ref(&attestation)).await;
        assert_eq!(status, StatusCode::OK);

        let published = fixture.network.published.lock().unwrap();
        assert_eq!(published.len(), 1);
        let epoch = attestation.data.target.epoch;
        let committees_per_slot = fixture
            .store
            .committee_cache()
            .committees(&fixture.state, epoch)
            .committees_per_slot();
        let expected_subnet = compute_subnet_for_attestation(
            committees_per_slot,
            attestation.data.slot,
            0,
            &fixture.store.config(),
        );
        assert_eq!(published[0], (expected_subnet, attestation));
    }

    #[tokio::test]
    async fn a_bad_signature_is_refused_and_not_published() {
        let fixture = fixture();
        let mut forged = attestation(&fixture, 0, 0);
        forged.signature = attestation(&fixture, 0, 1).signature;
        let (status, json) = submit(&fixture, &[forged]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["failures"][0]["index"], 0);
        assert_eq!(json["failures"][0]["message"], "invalid signature");
        assert!(fixture.network.published.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_attester_outside_its_committee_is_refused() {
        let fixture = fixture();
        let mut wrong = attestation(&fixture, 0, 0);
        let outsider = (0..64u64)
            .find(|index| {
                !get_beacon_committee(&fixture.state, wrong.data.slot, 0)
                    .unwrap()
                    .contains(index)
            })
            .expect("a 64-validator epoch spreads validators over several slots");
        // Signed by the outsider itself: the signature is checked first, as
        // gossip checks it, so only a valid one reaches the committee check.
        wrong.attester_index = outsider;
        let domain = get_domain_from_schedule(
            &fixture.store.config(),
            &fixture.state,
            DOMAIN_BEACON_ATTESTER,
            wrong.data.target.epoch,
        );
        let signing_root = compute_signing_root(wrong.data.hash_tree_root(), domain);
        wrong.signature = sign_for(outsider as usize, signing_root);
        let (status, json) = submit(&fixture, &[wrong]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["failures"][0]["message"],
            "attester is not in the named committee"
        );
    }

    #[tokio::test]
    async fn a_mixed_batch_publishes_the_valid_and_reports_the_rest_by_position() {
        let fixture = fixture();
        let good = attestation(&fixture, 0, 0);
        let mut bad = attestation(&fixture, 0, 1);
        bad.data.index = 1;
        let (status, json) = submit(&fixture, &[bad, good.clone()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let failures = json["failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["index"], 0);
        let published = fixture.network.published.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].1, good);
    }

    async fn get_aggregate(
        fixture: &Fixture,
        data_root: Root,
        slot: u64,
        committee: u64,
    ) -> (StatusCode, serde_json::Value) {
        get_aggregate_with(fixture, idle_engine(), data_root, slot, committee).await
    }

    /// [`get_aggregate`] from a node whose execution client is `engine`.
    async fn get_aggregate_with(
        fixture: &Fixture,
        engine: Option<EngineClient>,
        data_root: Root,
        slot: u64,
        committee: u64,
    ) -> (StatusCode, serde_json::Value) {
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(engine));
        let uri = format!(
            "/eth/v2/validator/aggregate_attestation?attestation_data_root={data_root}&slot={slot}&committee_index={committee}"
        );
        let response = app
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// The aggregator's round trip: its committee's submitted votes come back
    /// combined, with a signature that verifies over the attesters' keys.
    #[tokio::test]
    async fn submitted_attestations_come_back_aggregated() {
        let fixture = fixture();
        let committee = get_beacon_committee(&fixture.state, fixture.state.slot(), 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&fixture, 0, position))
            .collect();
        let (status, _) = submit(&fixture, &votes).await;
        assert_eq!(status, StatusCode::OK);

        let data = votes[0].data;
        let (status, json) = get_aggregate(&fixture, data.hash_tree_root(), data.slot, 0).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["version"], "fulu");

        let bits_hex = json["data"]["aggregation_bits"].as_str().unwrap();
        let bits = hex::decode(bits_hex.trim_start_matches("0x")).unwrap();
        let set: u32 = bits.iter().map(|byte| byte.count_ones()).sum();
        // Every member's bit, plus the bitlist's length-marker bit.
        assert_eq!(set as usize, committee.len() + 1);

        let pubkeys: Vec<_> = committee
            .iter()
            .map(|&index| fixture.state.validator(index).unwrap().pubkey)
            .collect();
        let signature: ethlambda_types::beacon::primitives::BlsSignature =
            serde_json::from_value(json["data"]["signature"].clone()).unwrap();
        let domain = get_domain_from_schedule(
            &fixture.store.config(),
            &fixture.state,
            DOMAIN_BEACON_ATTESTER,
            data.target.epoch,
        );
        let signing_root = compute_signing_root(data.hash_tree_root(), domain);
        assert!(
            ethlambda_state_transition::beacon::bls::fast_aggregate_verify(
                &pubkeys,
                signing_root,
                &signature
            )
        );
    }

    /// Pooled votes for an unvalidated block stay pooled, but are not handed
    /// to an aggregator to sign over until the execution client vouches for
    /// the block.
    #[tokio::test]
    async fn an_aggregate_voting_for_an_optimistic_block_is_a_503() {
        let fixture = fixture();
        let votes = [attestation(&fixture, 0, 0), attestation(&fixture, 0, 1)];
        let (status, _) = submit(&fixture, &votes).await;
        assert_eq!(status, StatusCode::OK);
        let data = votes[0].data;

        // The store is a handle: this clone shares the fixture's optimistic set.
        let mut store = fixture.store.clone();
        store.insert_beacon_optimistic_root(data.beacon_block_root, data.slot);
        let (status, json) = get_aggregate(&fixture, data.hash_tree_root(), data.slot, 0).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], 503);

        store.remove_beacon_optimistic_root(data.beacon_block_root);
        let (status, _) = get_aggregate(&fixture, data.hash_tree_root(), data.slot, 0).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// The aggregate endpoint's raw answer to `uri` with `accept`.
    async fn get_aggregate_raw(
        fixture: &Fixture,
        uri: &str,
        accept: Option<&str>,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(idle_engine()));
        let mut request = Request::get(uri);
        if let Some(accept) = accept {
            request = request.header(header::ACCEPT, accept);
        }
        let response = app
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body)
    }

    /// Asked for SSZ, the aggregate comes back as the bare container of the
    /// slot's fork, the same attestation the JSON answer carries, and both
    /// name the fork in `Eth-Consensus-Version`.
    #[tokio::test]
    async fn the_aggregate_is_served_as_ssz_on_request() {
        use libssz::SszDecode as _;
        for fork in [ForkName::Fulu, ForkName::Gloas] {
            let fixture = fixture_at(fork, 0);
            let votes = [attestation(&fixture, 0, 0), attestation(&fixture, 0, 1)];
            let (status, _) = submit(&fixture, &votes).await;
            assert_eq!(status, StatusCode::OK, "{fork:?}");
            let data = votes[0].data;
            let uri = format!(
                "/eth/v2/validator/aggregate_attestation?attestation_data_root={}&slot={}&committee_index=0",
                data.hash_tree_root(),
                data.slot
            );

            let (status, headers, json_body) = get_aggregate_raw(&fixture, &uri, None).await;
            assert_eq!(status, StatusCode::OK, "{fork:?}");
            assert_eq!(headers["eth-consensus-version"], fork.as_str());
            let json: serde_json::Value = serde_json::from_slice(&json_body).unwrap();

            let (status, headers, ssz) =
                get_aggregate_raw(&fixture, &uri, Some("application/octet-stream")).await;
            assert_eq!(status, StatusCode::OK, "{fork:?}");
            assert_eq!(headers["eth-consensus-version"], fork.as_str());
            assert_eq!(headers[header::CONTENT_TYPE], crate::SSZ_CONTENT_TYPE);
            let decoded = if fork == ForkName::Gloas {
                serde_json::to_value(gloas::Attestation::from_ssz_bytes(&ssz).unwrap()).unwrap()
            } else {
                serde_json::to_value(electra::Attestation::from_ssz_bytes(&ssz).unwrap()).unwrap()
            };
            assert_eq!(decoded, json["data"], "{fork:?}");
        }
    }

    /// `Accept` is negotiated, not guessed at: refusing both encodings (or
    /// naming neither) is a 406 in the Beacon API's shape, decided before any
    /// vote is looked at, and refusing JSON by name while accepting the
    /// `application/*` family serves SSZ.
    #[tokio::test]
    async fn the_aggregate_answers_406_when_accept_refuses_both_encodings() {
        let fixture = fixture();
        let votes = [attestation(&fixture, 0, 0)];
        let (status, _) = submit(&fixture, &votes).await;
        assert_eq!(status, StatusCode::OK);
        let data = votes[0].data;
        let uri = format!(
            "/eth/v2/validator/aggregate_attestation?attestation_data_root={}&slot={}&committee_index=0",
            data.hash_tree_root(),
            data.slot
        );

        for accept in [
            "application/json;q=0, application/octet-stream;q=0",
            "text/html",
        ] {
            let (status, _, body) = get_aggregate_raw(&fixture, &uri, Some(accept)).await;
            assert_eq!(status, StatusCode::NOT_ACCEPTABLE, "{accept}");
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["code"], 406, "{accept}");
        }

        let (status, headers, _) = get_aggregate_raw(
            &fixture,
            &uri,
            Some("application/json;q=0, application/*;q=1"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], crate::SSZ_CONTENT_TYPE);
    }

    /// A query missing a parameter or carrying one that does not parse is a
    /// 400 in the Beacon API's `{code, message}` shape, not axum's plain text.
    #[tokio::test]
    async fn a_malformed_aggregate_query_is_a_400_in_the_beacon_shape() {
        let fixture = fixture();
        let root = format!("0x{}", "11".repeat(32));
        for query in [
            format!("attestation_data_root={root}&slot=1"),
            format!("attestation_data_root={root}&slot=x&committee_index=0"),
            "attestation_data_root=0x12&slot=1&committee_index=0".to_string(),
            String::new(),
        ] {
            let uri = format!("/eth/v2/validator/aggregate_attestation?{query}");
            let (status, _, body) = get_aggregate_raw(&fixture, &uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["code"], 400, "{query}");
        }
    }

    /// With no execution client nothing is ever optimistic, so the check above
    /// would let every aggregate through. The node refuses outright instead,
    /// even with votes pooled for the block.
    #[tokio::test]
    async fn an_aggregate_from_a_node_without_an_execution_client_is_a_503() {
        let fixture = fixture();
        let votes = [attestation(&fixture, 0, 0)];
        let (status, _) = submit(&fixture, &votes).await;
        assert_eq!(status, StatusCode::OK);
        let data = votes[0].data;
        assert!(!fixture.store.is_beacon_optimistic(data.beacon_block_root));

        let (status, json) =
            get_aggregate_with(&fixture, None, data.hash_tree_root(), data.slot, 0).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], 503);
    }

    #[tokio::test]
    async fn an_aggregate_with_no_votes_is_a_404() {
        let fixture = fixture();
        let (status, _) =
            get_aggregate(&fixture, Root::repeat_byte(7), fixture.state.slot(), 0).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// The aggregate endpoint's raw answer to `uri` with `accept`, from a
    /// router whose admission is `admission`.
    async fn get_aggregate_admitted(
        fixture: &Fixture,
        uri: &str,
        accept: Option<&str>,
        admission: RpcAdmission,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(idle_engine()))
            .layer(Extension(admission));
        let mut request = Request::get(uri);
        if let Some(accept) = accept {
            request = request.header(header::ACCEPT, accept);
        }
        let response = app
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body)
    }

    /// Both encodings carry exactly the aggregate built by hand from the
    /// submitted votes, at fulu and at gloas: the SSZ byte for byte, and the
    /// JSON equal to what the endpoint answered before its body was typed (the
    /// same container through `serde_json::json!` under `version` and
    /// `data`), with the same content type and `Eth-Consensus-Version`.
    #[tokio::test]
    async fn the_aggregate_body_is_the_hand_built_aggregate_in_both_encodings() {
        use ethlambda_types::beacon::containers::electra::{AggregationBits, CommitteeBits};
        for fork in [ForkName::Fulu, ForkName::Gloas] {
            let fixture = fixture_at(fork, 0);
            let committee = get_beacon_committee(&fixture.state, fixture.state.slot(), 0).unwrap();
            let votes = [attestation(&fixture, 0, 0), attestation(&fixture, 0, 1)];
            let (status, _) = submit(&fixture, &votes).await;
            assert_eq!(status, StatusCode::OK, "{fork:?}");
            let data = votes[0].data;

            // The oracle, built from the votes rather than read from the pool.
            let mut aggregation_bits = AggregationBits::with_length(committee.len()).unwrap();
            aggregation_bits.set(0, true).unwrap();
            aggregation_bits.set(1, true).unwrap();
            let mut committee_bits = CommitteeBits::default();
            committee_bits.set(0, true).unwrap();
            let signatures = [votes[0].signature, votes[1].signature];
            let expected = electra::Attestation {
                aggregation_bits,
                data,
                signature: ethlambda_state_transition::beacon::bls::aggregate(&signatures).unwrap(),
                committee_bits,
            };
            let gloas_fork = fork == ForkName::Gloas;
            let (expected_data, expected_ssz) = if gloas_fork {
                let attestation = gloas::Attestation::from(&expected);
                (serde_json::json!(attestation), attestation.to_ssz())
            } else {
                (serde_json::json!(expected), expected.to_ssz())
            };
            let expected_json = serde_json::json!({
                "version": fork.as_str(),
                "data": expected_data,
            });

            let uri = format!(
                "/eth/v2/validator/aggregate_attestation?attestation_data_root={}&slot={}&committee_index=0",
                data.hash_tree_root(),
                data.slot
            );
            let (status, headers, body) =
                get_aggregate_admitted(&fixture, &uri, None, RpcAdmission::default()).await;
            assert_eq!(status, StatusCode::OK, "{fork:?}");
            assert_eq!(headers[header::CONTENT_TYPE], crate::JSON_CONTENT_TYPE);
            assert_eq!(headers["eth-consensus-version"], fork.as_str());
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json, expected_json, "{fork:?}");

            let (status, headers, body) = get_aggregate_admitted(
                &fixture,
                &uri,
                Some("application/octet-stream"),
                RpcAdmission::default(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{fork:?}");
            assert_eq!(headers[header::CONTENT_TYPE], crate::SSZ_CONTENT_TYPE);
            assert_eq!(headers["eth-consensus-version"], fork.as_str());
            assert_eq!(body.as_ref(), expected_ssz.as_slice(), "{fork:?}");
        }
    }

    /// The aggregate is an aggregator's duty and is admitted through the duty
    /// gate and nothing else: with `duty_jobs` full it is a `503`, and with
    /// `jobs` full instead (what registry reads saturate) it still answers.
    /// A malformed query and an unacceptable `Accept` are refused before the
    /// gate; a query matching no votes is a 404 from inside it.
    #[tokio::test]
    async fn the_aggregate_is_admitted_through_the_duty_gate() {
        use crate::beacon::admission::Gate;
        let fixture = fixture();
        let votes = [attestation(&fixture, 0, 0), attestation(&fixture, 0, 1)];
        let (status, _) = submit(&fixture, &votes).await;
        assert_eq!(status, StatusCode::OK);
        let data = votes[0].data;
        let uri = format!(
            "/eth/v2/validator/aggregate_attestation?attestation_data_root={}&slot={}&committee_index=0",
            data.hash_tree_root(),
            data.slot
        );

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

        let (status, _, body) =
            get_aggregate_admitted(&fixture, &uri, None, duties_full.clone()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], 503);
        // Refused before the gate: a malformed query and an unacceptable
        // `Accept` answer as ever with the duty gate full.
        let (status, _, _) = get_aggregate_admitted(
            &fixture,
            "/eth/v2/validator/aggregate_attestation?slot=1",
            None,
            duties_full.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, _) =
            get_aggregate_admitted(&fixture, &uri, Some("text/html"), duties_full).await;
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE);

        for accept in [None, Some("application/octet-stream")] {
            let (status, _, _) =
                get_aggregate_admitted(&fixture, &uri, accept, jobs_full.clone()).await;
            assert_eq!(status, StatusCode::OK, "{accept:?}");
        }
        let missing = format!(
            "/eth/v2/validator/aggregate_attestation?attestation_data_root={}&slot={}&committee_index=0",
            Root::repeat_byte(7),
            data.slot
        );
        let (status, _, _) =
            get_aggregate_admitted(&fixture, &missing, None, jobs_full.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(jobs_full.jobs.available(), 0, "jobs stayed full throughout");
    }

    /// A `SignedAggregateAndProof` from `aggregator` over `aggregate`, signed
    /// the way phase0's `validator.md` ("Construct aggregate") says.
    fn signed_aggregate(
        fixture: &Fixture,
        aggregator: u64,
        aggregate: electra::Attestation,
    ) -> electra::SignedAggregateAndProof {
        use ethlambda_types::beacon::constants::{
            DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_SELECTION_PROOF,
        };
        let slot = aggregate.data.slot;
        let epoch = compute_epoch_at_slot(slot);
        let config = fixture.store.config();
        let selection_domain =
            get_domain_from_schedule(&config, &fixture.state, DOMAIN_SELECTION_PROOF, epoch);
        let selection_proof = sign_for(
            aggregator as usize,
            compute_signing_root(slot.hash_tree_root(), selection_domain),
        );
        let message = electra::AggregateAndProof {
            aggregator_index: aggregator,
            aggregate,
            selection_proof,
        };
        let domain =
            get_domain_from_schedule(&config, &fixture.state, DOMAIN_AGGREGATE_AND_PROOF, epoch);
        let signature = sign_for(
            aggregator as usize,
            compute_signing_root(message.hash_tree_root(), domain),
        );
        electra::SignedAggregateAndProof { message, signature }
    }

    async fn submit_aggregates(
        fixture: &Fixture,
        aggregates: &[electra::SignedAggregateAndProof],
    ) -> (StatusCode, serde_json::Value) {
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network));
        let request = Request::post("/eth/v2/validator/aggregate_and_proofs")
            .header("content-type", "application/json")
            .header("eth-consensus-version", "fulu")
            .body(Body::from(serde_json::to_vec(aggregates).unwrap()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// [`submit_aggregates`] through a router that keeps `ledger` between
    /// requests, as the served API does.
    async fn submit_aggregates_to(
        fixture: &Fixture,
        ledger: &SubmissionLedger,
        aggregates: &[electra::SignedAggregateAndProof],
    ) -> (StatusCode, serde_json::Value) {
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(ledger.clone()));
        let request = Request::post("/eth/v2/validator/aggregate_and_proofs")
            .header("content-type", "application/json")
            .header("eth-consensus-version", "fulu")
            .body(Body::from(serde_json::to_vec(aggregates).unwrap()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// Gossip takes one aggregate per aggregator and target epoch: of two
    /// different valid aggregates from one aggregator, only the first is
    /// published, in one request or across two. The identical one again is a
    /// success that publishes nothing, and a failed publish leaves the key
    /// free, so its retry goes out.
    #[tokio::test]
    async fn one_aggregate_per_aggregator_and_epoch_is_published() {
        let fixture = fixture();
        let slot = fixture.state.slot();
        let committee = get_beacon_committee(&fixture.state, slot, 0).unwrap();
        let first_vote = attestation(&fixture, 0, 0);
        let data_root = first_vote.data.hash_tree_root();
        submit(&fixture, std::slice::from_ref(&first_vote)).await;
        let aggregate = || {
            fixture
                .store
                .attestation_pool()
                .aggregate(data_root, slot, 0)
                .unwrap()
        };
        let partial = aggregate();
        submit(&fixture, &[attestation(&fixture, 0, 1)]).await;
        let full = aggregate();
        assert_ne!(partial, full, "two different valid aggregates");
        let partial = signed_aggregate(&fixture, committee[0], partial);
        let full = signed_aggregate(&fixture, committee[0], full);
        let published = || fixture.network.aggregates.lock().unwrap().len();
        let ledger = SubmissionLedger::default();

        fixture
            .network
            .fail_publishes
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let (status, _) =
            submit_aggregates_to(&fixture, &ledger, std::slice::from_ref(&full)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        fixture
            .network
            .fail_publishes
            .store(false, std::sync::atomic::Ordering::Relaxed);

        let both = [full.clone(), partial.clone()];
        let (status, json) = submit_aggregates_to(&fixture, &ledger, &both).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let failures = json["failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["index"], 1);
        assert_eq!(published(), 1, "the retry went out, the competitor did not");

        let (status, json) = submit_aggregates_to(&fixture, &ledger, &[full]).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let (status, _) = submit_aggregates_to(&fixture, &ledger, &[partial]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(published(), 1);
    }

    /// An aggregator's whole slot through this node: its committee's votes in,
    /// the aggregate back out, and the signed aggregate published.
    #[tokio::test]
    async fn an_aggregator_can_publish_what_it_aggregated() {
        let fixture = fixture();
        let slot = fixture.state.slot();
        let committee = get_beacon_committee(&fixture.state, slot, 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&fixture, 0, position))
            .collect();
        submit(&fixture, &votes).await;
        let aggregate = fixture
            .store
            .attestation_pool()
            .aggregate(votes[0].data.hash_tree_root(), slot, 0)
            .unwrap();

        // With 64 validators a committee has two members, fewer than
        // TARGET_AGGREGATORS_PER_COMMITTEE, so every member is an aggregator.
        let signed = signed_aggregate(&fixture, committee[0], aggregate);
        let (status, json) = submit_aggregates(&fixture, std::slice::from_ref(&signed)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let published = fixture.network.aggregates.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, SignedAggregateAndProof::Electra(signed));
        // Every member voted, so the indices handed on for the chain actor to
        // apply are the whole committee.
        let mut attesting = published[0].1.clone();
        attesting.sort_unstable();
        let mut members = committee.clone();
        members.sort_unstable();
        assert_eq!(attesting, members);
    }

    #[tokio::test]
    async fn an_aggregate_signed_by_someone_else_is_refused() {
        let fixture = fixture();
        let slot = fixture.state.slot();
        let committee = get_beacon_committee(&fixture.state, slot, 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&fixture, 0, position))
            .collect();
        submit(&fixture, &votes).await;
        let aggregate = fixture
            .store
            .attestation_pool()
            .aggregate(votes[0].data.hash_tree_root(), slot, 0)
            .unwrap();

        let mut forged = signed_aggregate(&fixture, committee[0], aggregate.clone());
        forged.signature = signed_aggregate(&fixture, committee[1], aggregate).signature;
        let (status, json) = submit_aggregates(&fixture, &[forged]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["failures"][0]["index"], 0);
        assert!(fixture.network.aggregates.lock().unwrap().is_empty());
    }

    /// Gossip never delivers a node its own validator clients' messages, so a
    /// submission through this API is where the node sees them act.
    /// Posts `attestations` through `app`, a router shared across calls.
    async fn submit_through(
        app: &Router,
        attestations: &[SingleAttestation],
        version: &str,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::post("/eth/v2/beacon/pool/attestations")
            .header("content-type", "application/json")
            .header("eth-consensus-version", version)
            .body(Body::from(serde_json::to_vec(attestations).unwrap()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json = if body.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        (status, json)
    }

    /// A router that remembers its submissions across requests, as the
    /// node's does.
    fn ledgered_app(fixture: &Fixture, events: Option<EventBus>) -> Router {
        let network: RpcToP2PRef = fixture.network.clone();
        let mut app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(SubmissionLedger::default()));
        if let Some(events) = events {
            app = app.layer(Extension(events));
        }
        app
    }

    /// #687: a publish the network actor did not take leaves no trace (not
    /// pooled, not live, not reported, not recorded as published), so the
    /// retry is validated and published afresh.
    #[tokio::test]
    async fn a_failed_publish_leaves_nothing_behind_and_the_retry_goes_out() {
        let fixture = fixture();
        let vote = attestation(&fixture, 0, 0);
        let epoch = vote.data.target.epoch;
        let events = EventBus::new(8);
        let mut stream = events.subscribe();
        let app = ledgered_app(&fixture, Some(events));

        fixture
            .network
            .fail_publishes
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let (status, json) =
            submit_through(&app, std::slice::from_ref(&vote), fixture.version).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["failures"][0]["message"],
            "the network actor is not running"
        );
        let data_root = vote.data.hash_tree_root();
        let pooled = |store: &Store| {
            store
                .attestation_pool()
                .aggregate(data_root, vote.data.slot, vote.committee_index)
        };
        assert!(pooled(&fixture.store).is_none(), "not pooled");
        assert!(
            !fixture
                .store
                .observed_liveness()
                .is_live(epoch, vote.attester_index)
        );
        assert!(stream.try_recv().is_err(), "not reported");

        fixture
            .network
            .fail_publishes
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let (status, json) =
            submit_through(&app, std::slice::from_ref(&vote), fixture.version).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(fixture.network.published.lock().unwrap().len(), 1);
        assert!(pooled(&fixture.store).is_some());
        assert!(
            fixture
                .store
                .observed_liveness()
                .is_live(epoch, vote.attester_index)
        );
        assert!(stream.try_recv().is_ok(), "reported once it went out");
    }

    /// Gossip's first-vote rule across the API's requests: the same vote again
    /// is a success that publishes nothing, a different one for the epoch is
    /// refused.
    #[tokio::test]
    async fn a_repeat_publishes_nothing_and_a_second_vote_for_the_epoch_is_refused() {
        let fixture = fixture();
        let vote = attestation(&fixture, 0, 0);
        let app = ledgered_app(&fixture, None);
        let (status, _) = submit_through(&app, std::slice::from_ref(&vote), fixture.version).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = submit_through(&app, std::slice::from_ref(&vote), fixture.version).await;
        assert_eq!(status, StatusCode::OK, "a repeat is a success");
        assert_eq!(
            fixture.network.published.lock().unwrap().len(),
            1,
            "and is not published again"
        );

        // The same validator, another vote for the same target epoch: the
        // head is the only block, so vote for it from a later slot.
        let mut other = vote.clone();
        other.data.source = Checkpoint {
            epoch: other.data.source.epoch,
            root: Root::repeat_byte(9),
        };
        let (status, json) = submit_through(&app, &[other], fixture.version).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["failures"][0]["message"],
            "the validator already attested to this target epoch"
        );
        assert_eq!(fixture.network.published.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_published_attestation_marks_its_attester_live() {
        let fixture = fixture();
        let attestation = attestation(&fixture, 0, 0);
        let epoch = attestation.data.target.epoch;
        submit(&fixture, std::slice::from_ref(&attestation)).await;
        let observed = fixture.store.observed_liveness();
        assert!(observed.is_live(epoch, attestation.attester_index));
    }

    #[tokio::test]
    async fn a_refused_attestation_marks_nobody_live() {
        let fixture = fixture();
        let mut forged = attestation(&fixture, 0, 0);
        forged.signature = attestation(&fixture, 0, 1).signature;
        let epoch = forged.data.target.epoch;
        submit(&fixture, std::slice::from_ref(&forged)).await;
        assert!(
            !fixture
                .store
                .observed_liveness()
                .is_live(epoch, forged.attester_index)
        );
    }

    /// The aggregate is built on one node and submitted to a fresh one, so its
    /// attesters can only have been marked live by the aggregate itself, not
    /// by their own votes.
    #[tokio::test]
    async fn a_published_aggregate_marks_its_aggregator_and_attesters_live() {
        let builder = fixture();
        let slot = builder.state.slot();
        let committee = get_beacon_committee(&builder.state, slot, 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&builder, 0, position))
            .collect();
        submit(&builder, &votes).await;
        let aggregate = builder
            .store
            .attestation_pool()
            .aggregate(votes[0].data.hash_tree_root(), slot, 0)
            .unwrap();

        let fresh = fixture();
        let signed = signed_aggregate(&fresh, committee[0], aggregate);
        let (status, json) = submit_aggregates(&fresh, std::slice::from_ref(&signed)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let epoch = compute_epoch_at_slot(slot);
        let observed = fresh.store.observed_liveness();
        for validator in &committee {
            assert!(observed.is_live(epoch, *validator), "{validator}");
        }
    }

    /// Publish first, accept after: an aggregate whose publish fails is a
    /// failure, and leaves neither a liveness mark nor a pooled aggregate
    /// behind, so nothing reports a message that never went out.
    #[tokio::test]
    async fn a_failed_aggregate_publish_marks_nothing_live_and_pools_nothing() {
        let builder = fixture();
        let slot = builder.state.slot();
        let committee = get_beacon_committee(&builder.state, slot, 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&builder, 0, position))
            .collect();
        submit(&builder, &votes).await;
        let data_root = votes[0].data.hash_tree_root();
        let aggregate = builder
            .store
            .attestation_pool()
            .aggregate(data_root, slot, 0)
            .unwrap();

        let fresh = fixture();
        fresh
            .network
            .fail_publishes
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let signed = signed_aggregate(&fresh, committee[0], aggregate);
        let (status, json) = submit_aggregates(&fresh, std::slice::from_ref(&signed)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(
            json["failures"][0]["message"],
            "the network actor is not running"
        );
        assert!(fresh.network.aggregates.lock().unwrap().is_empty());
        let epoch = compute_epoch_at_slot(slot);
        let observed = fresh.store.observed_liveness();
        for validator in &committee {
            assert!(!observed.is_live(epoch, *validator), "{validator}");
        }
        assert!(
            fresh.store.attestation_pool().block_candidates().is_empty(),
            "nothing was pooled"
        );

        // The same aggregate, published, is accepted in full.
        fresh
            .network
            .fail_publishes
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let (status, json) = submit_aggregates(&fresh, std::slice::from_ref(&signed)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(observed.is_live(epoch, committee[0]));
        assert_eq!(fresh.store.attestation_pool().block_candidates().len(), 1);
    }

    /// A pool with no room for a vote refuses it before it is published:
    /// nothing goes out, nothing is recorded as published, nobody is marked
    /// live. Once room frees up the retry is published and pooled.
    #[tokio::test]
    async fn a_full_pool_refuses_an_attestation_before_publishing_it() {
        use ethlambda_storage::pools::AttestationPool;
        let fixture = fixture();
        let vote = attestation(&fixture, 0, 0);
        let epoch = vote.data.target.epoch;
        let app = ledgered_app(&fixture, None);
        *fixture.store.attestation_pool() = AttestationPool::with_byte_budget(0);

        let (status, json) =
            submit_through(&app, std::slice::from_ref(&vote), fixture.version).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["failures"][0]["message"], POOL_FULL);
        assert!(fixture.network.published.lock().unwrap().is_empty());
        assert!(
            !fixture
                .store
                .observed_liveness()
                .is_live(epoch, vote.attester_index)
        );

        *fixture.store.attestation_pool() = AttestationPool::default();
        let (status, json) =
            submit_through(&app, std::slice::from_ref(&vote), fixture.version).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            fixture.network.published.lock().unwrap().len(),
            1,
            "nothing was recorded as published, so the retry goes out"
        );
        assert!(fixture.store.attestation_pool().holds_vote(&vote));
        assert!(
            fixture
                .store
                .observed_liveness()
                .is_live(epoch, vote.attester_index)
        );
    }

    /// A published vote the pool lost (or never took) is pooled by a retry,
    /// which publishes nothing; a retry of one still pooled changes nothing.
    #[tokio::test]
    async fn a_retry_pools_a_published_attestation_without_republishing_it() {
        use ethlambda_storage::pools::AttestationPool;
        let fixture = fixture();
        let vote = attestation(&fixture, 0, 0);
        let app = ledgered_app(&fixture, None);
        let (status, _) = submit_through(&app, std::slice::from_ref(&vote), fixture.version).await;
        assert_eq!(status, StatusCode::OK);
        assert!(fixture.store.attestation_pool().holds_vote(&vote));

        *fixture.store.attestation_pool() = AttestationPool::default();
        let (status, json) =
            submit_through(&app, std::slice::from_ref(&vote), fixture.version).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(fixture.store.attestation_pool().holds_vote(&vote));
        let (status, _) = submit_through(&app, std::slice::from_ref(&vote), fixture.version).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            fixture.network.published.lock().unwrap().len(),
            1,
            "published once"
        );

        // A retry naming the published vote's data under another signature is
        // checked before anything is pooled: a success, as a repeat is, that
        // pools nothing.
        *fixture.store.attestation_pool() = AttestationPool::default();
        let mut forged = vote.clone();
        forged.signature = attestation(&fixture, 0, 1).signature;
        let (status, _) = submit_through(&app, &[forged.clone()], fixture.version).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!fixture.store.attestation_pool().holds_vote(&forged));
        assert!(
            fixture
                .store
                .attestation_pool()
                .block_candidates()
                .is_empty()
        );
        assert_eq!(fixture.network.published.lock().unwrap().len(), 1);
    }

    /// An aggregate the pool has no room for is refused before it is
    /// published and leaves nothing behind; once room frees up the retry is
    /// published and pooled, and a later retry after the pool lost it pools
    /// it again without publishing it a second time.
    #[tokio::test]
    async fn a_full_pool_refuses_an_aggregate_before_publishing_it() {
        use ethlambda_storage::pools::AttestationPool;
        let builder = fixture();
        let slot = builder.state.slot();
        let committee = get_beacon_committee(&builder.state, slot, 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&builder, 0, position))
            .collect();
        submit(&builder, &votes).await;
        let aggregate = builder
            .store
            .attestation_pool()
            .aggregate(votes[0].data.hash_tree_root(), slot, 0)
            .unwrap();

        let fresh = fixture();
        let ledger = SubmissionLedger::default();
        let signed = signed_aggregate(&fresh, committee[0], aggregate);
        let epoch = compute_epoch_at_slot(slot);
        *fresh.store.attestation_pool() = AttestationPool::with_byte_budget(0);
        let (status, json) =
            submit_aggregates_to(&fresh, &ledger, std::slice::from_ref(&signed)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["failures"][0]["message"], POOL_FULL);
        assert!(fresh.network.aggregates.lock().unwrap().is_empty());
        assert!(!fresh.store.observed_liveness().is_live(epoch, committee[0]));

        *fresh.store.attestation_pool() = AttestationPool::default();
        let (status, json) =
            submit_aggregates_to(&fresh, &ledger, std::slice::from_ref(&signed)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(fresh.network.aggregates.lock().unwrap().len(), 1);
        assert_eq!(fresh.store.attestation_pool().block_candidates().len(), 1);
        assert!(fresh.store.observed_liveness().is_live(epoch, committee[0]));

        *fresh.store.attestation_pool() = AttestationPool::default();
        let (status, json) =
            submit_aggregates_to(&fresh, &ledger, std::slice::from_ref(&signed)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            fresh.store.attestation_pool().block_candidates().len(),
            1,
            "pooled by the retry"
        );
        assert_eq!(
            fresh.network.aggregates.lock().unwrap().len(),
            1,
            "and not published again"
        );
    }

    #[tokio::test]
    async fn a_pre_electra_fork_header_is_refused() {
        let fixture = fixture();
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network));
        let request = Request::post("/eth/v2/beacon/pool/attestations")
            .header("eth-consensus-version", "deneb")
            .body(Body::from("[]"))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_gloas_header_needs_a_gloas_slot_and_the_older_ones_a_pre_gloas_slot() {
        let gloas = fixture_at(ForkName::Gloas, 0);
        let vote = attestation(&gloas, 0, 0);
        let (status, json) = submit_as(&gloas, std::slice::from_ref(&vote), "fulu").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["failures"][0]["message"],
            "Eth-Consensus-Version does not match the attestation slot's fork"
        );
        assert!(gloas.network.published.lock().unwrap().is_empty());

        let fulu = fixture();
        let vote = attestation(&fulu, 0, 0);
        let (status, _) = submit_as(&fulu, std::slice::from_ref(&vote), "gloas").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(fulu.network.published.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_gloas_vote_in_the_voted_blocks_own_slot_is_published_with_index_zero() {
        let fixture = fixture_at(ForkName::Gloas, 0);
        let vote = attestation(&fixture, 0, 0);
        let (status, json) = submit(&fixture, std::slice::from_ref(&vote)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(fixture.network.published.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_same_slot_gloas_vote_for_the_payload_is_refused() {
        let fixture = fixture_at(ForkName::Gloas, 0);
        let slot = fixture.state.slot();
        let roots = (fixture.head_root, fixture.head_root);
        let vote = attestation_for(&fixture, slot, roots, 1, 0, 0);
        let (status, json) = submit(&fixture, &[vote]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["failures"][0]["message"],
            "a same-slot attestation cannot vote for the payload"
        );
        assert!(fixture.network.published.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_gloas_index_past_one_is_refused() {
        let fixture = fixture_at(ForkName::Gloas, 3);
        let slot = fixture.state.slot() + 3;
        let roots = (fixture.head_root, fixture.head_root);
        let vote = attestation_for(&fixture, slot, roots, 2, 0, 0);
        let (status, json) = submit(&fixture, &[vote]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["failures"][0]["message"],
            "data.index must be 0 or 1 from gloas on"
        );
    }

    /// The voted block is the last pre-gloas one, whose payload this node
    /// treats as FULL, so a vote for it with `index` 1 is valid.
    #[tokio::test]
    async fn a_gloas_vote_for_an_earlier_pre_gloas_block_may_name_its_payload() {
        let fixture = fixture_at(ForkName::Gloas, 3);
        let slot = fixture.state.slot() + 3;
        let roots = (fixture.head_root, fixture.head_root);
        let vote = attestation_for(&fixture, slot, roots, 1, 0, 0);
        let (status, json) = submit(&fixture, &[vote]).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(fixture.network.published.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_gloas_vote_for_a_payload_never_seen_is_refused() {
        let mut fixture = fixture_at(ForkName::Gloas, 3);
        let head_slot = fixture.state.slot();
        let block = crate::test_utils::gloas_beacon_block(
            head_slot + 1,
            fixture.head_root,
            Root::repeat_byte(1),
            Root::repeat_byte(2),
        );
        let block_root = block.message_hash_tree_root();
        fixture
            .store
            .insert_signed_block(block_root, block)
            .expect("insert gloas block");
        // The block's post-state, which the votes are judged against: the
        // head's, one slot on, in the same epoch and so with its committees.
        let mut post = fixture.state.clone();
        *post.slot_mut() = head_slot + 1;
        post.latest_block_header_mut().slot = head_slot + 1;
        post.latest_block_header_mut().parent_root = fixture.head_root;
        fixture
            .store
            .insert_state(block_root, post)
            .expect("insert the block's state");
        let slot = head_slot + 3;
        let roots = (block_root, block_root);
        let empty = attestation_for(&fixture, slot, roots, 0, 0, 0);
        let full = attestation_for(&fixture, slot, roots, 1, 0, 1);
        let (status, json) = submit(&fixture, &[empty, full]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let failures = json["failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["index"], 1);
        assert_eq!(
            failures[0]["message"],
            "the voted block's payload has not been seen and verified"
        );
        fixture.network = Arc::new(RecordingNetwork::default());
    }

    /// `aggregate` as a gloas message, signed like [`signed_aggregate`].
    fn signed_gloas_aggregate(
        fixture: &Fixture,
        aggregator: u64,
        aggregate: &electra::Attestation,
    ) -> gloas::SignedAggregateAndProof {
        use ethlambda_types::beacon::constants::{
            DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_SELECTION_PROOF,
        };
        let slot = aggregate.data.slot;
        let epoch = compute_epoch_at_slot(slot);
        let config = fixture.store.config();
        let selection_domain =
            get_domain_from_schedule(&config, &fixture.state, DOMAIN_SELECTION_PROOF, epoch);
        let selection_proof = sign_for(
            aggregator as usize,
            compute_signing_root(slot.hash_tree_root(), selection_domain),
        );
        let message = gloas::AggregateAndProof {
            aggregator_index: aggregator,
            aggregate: gloas::Attestation::from(aggregate),
            selection_proof,
        };
        let domain =
            get_domain_from_schedule(&config, &fixture.state, DOMAIN_AGGREGATE_AND_PROOF, epoch);
        let signature = sign_for(
            aggregator as usize,
            compute_signing_root(message.hash_tree_root(), domain),
        );
        gloas::SignedAggregateAndProof { message, signature }
    }

    /// A gloas aggregator's slot: votes in, the aggregate out as gloas's
    /// container, and the signed gloas aggregate published and pooled.
    #[tokio::test]
    async fn a_gloas_aggregator_can_fetch_and_publish_its_aggregate() {
        let fixture = fixture_at(ForkName::Gloas, 0);
        let slot = fixture.state.slot();
        let committee = get_beacon_committee(&fixture.state, slot, 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&fixture, 0, position))
            .collect();
        let (status, json) = submit(&fixture, &votes).await;
        assert_eq!(status, StatusCode::OK, "{json}");

        let data = votes[0].data;
        let (status, json) = get_aggregate(&fixture, data.hash_tree_root(), slot, 0).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["version"], "gloas");
        let served: gloas::Attestation = serde_json::from_value(json["data"].clone()).unwrap();
        let pooled = fixture
            .store
            .attestation_pool()
            .aggregate(data.hash_tree_root(), slot, 0)
            .unwrap();
        assert_eq!(served, gloas::Attestation::from(&pooled));

        let signed = signed_gloas_aggregate(&fixture, committee[0], &pooled);
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network));
        let request = Request::post("/eth/v2/validator/aggregate_and_proofs")
            .header("content-type", "application/json")
            .header("eth-consensus-version", "gloas")
            .body(Body::from(
                serde_json::to_vec(std::slice::from_ref(&signed)).unwrap(),
            ))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(status, StatusCode::OK, "{body:?}");
        let published = fixture.network.aggregates.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, SignedAggregateAndProof::Gloas(signed));
    }

    /// A vote in a fork's first slot, before any block of that fork: checked
    /// against the previous fork's head state, signed under the new fork.
    #[tokio::test]
    async fn an_attestation_in_a_forks_first_empty_slot_is_published() {
        let fixture = fork_boundary_fixture();
        let slot = first_slot_of_the_fork(&fixture);
        let roots = (fixture.head_root, fixture.head_root);
        let vote = attestation_for(&fixture, slot, roots, 0, 0, 0);
        let (status, json) = submit(&fixture, std::slice::from_ref(&vote)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let published = fixture.network.published.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].1, vote);
    }

    /// The aggregate counterpart: its selection proof, its aggregator's
    /// signature and the aggregate's own signature are all the new fork's.
    #[tokio::test]
    async fn an_aggregate_in_a_forks_first_empty_slot_is_published() {
        let fixture = fork_boundary_fixture();
        let slot = first_slot_of_the_fork(&fixture);
        let committee = get_beacon_committee(&fixture.state, slot, 0).unwrap();
        let roots = (fixture.head_root, fixture.head_root);
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation_for(&fixture, slot, roots, 0, 0, position))
            .collect();
        let (status, json) = submit(&fixture, &votes).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let pooled = fixture
            .store
            .attestation_pool()
            .aggregate(votes[0].data.hash_tree_root(), slot, 0)
            .unwrap();

        // 64 validators give each committee fewer members than
        // TARGET_AGGREGATORS_PER_COMMITTEE, so every member is an aggregator.
        let signed = signed_gloas_aggregate(&fixture, committee[0], &pooled);
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network));
        let request = Request::post("/eth/v2/validator/aggregate_and_proofs")
            .header("content-type", "application/json")
            .header("eth-consensus-version", "gloas")
            .body(Body::from(
                serde_json::to_vec(std::slice::from_ref(&signed)).unwrap(),
            ))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(fixture.network.aggregates.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_gloas_aggregate_with_a_forged_signature_is_refused() {
        let fixture = fixture_at(ForkName::Gloas, 0);
        let slot = fixture.state.slot();
        let committee = get_beacon_committee(&fixture.state, slot, 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&fixture, 0, position))
            .collect();
        submit(&fixture, &votes).await;
        let pooled = fixture
            .store
            .attestation_pool()
            .aggregate(votes[0].data.hash_tree_root(), slot, 0)
            .unwrap();
        let mut forged = signed_gloas_aggregate(&fixture, committee[0], &pooled);
        forged.signature = signed_gloas_aggregate(&fixture, committee[1], &pooled).signature;
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network));
        let request = Request::post("/eth/v2/validator/aggregate_and_proofs")
            .header("eth-consensus-version", "gloas")
            .body(Body::from(serde_json::to_vec(&[forged]).unwrap()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(fixture.network.aggregates.lock().unwrap().is_empty());
    }

    /// POST `body` with an explicit content type, as a client that does not
    /// send JSON would.
    async fn post_raw(
        fixture: &Fixture,
        uri: &str,
        content_type: Option<&str>,
        version: &str,
        body: Vec<u8>,
    ) -> (StatusCode, serde_json::Value) {
        let network: RpcToP2PRef = fixture.network.clone();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network));
        let mut request = Request::post(uri).header("eth-consensus-version", version);
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = app
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// The SSZ submission the Beacon API allows (`Content-Type:
    /// application/octet-stream`).
    #[tokio::test]
    async fn attestations_are_accepted_as_ssz() {
        use libssz::SszEncode as _;
        let fixture = fixture();
        let attestation = attestation(&fixture, 0, 0);
        let (status, json) = post_raw(
            &fixture,
            "/eth/v2/beacon/pool/attestations",
            Some("application/octet-stream"),
            fixture.version,
            vec![attestation.clone()].to_ssz(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let published = fixture.network.published.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].1, attestation);
    }

    #[tokio::test]
    async fn an_unsupported_content_type_is_a_415_and_malformed_ssz_a_400() {
        let fixture = fixture();
        let uri = "/eth/v2/beacon/pool/attestations";
        let (status, json) =
            post_raw(&fixture, uri, Some("text/plain"), fixture.version, vec![]).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(json["code"], 415);

        let (status, _) = post_raw(
            &fixture,
            uri,
            Some("application/octet-stream"),
            fixture.version,
            vec![1, 2, 3],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // No content type at all is read as JSON, as it always was.
        let (status, _) = post_raw(&fixture, uri, None, fixture.version, b"[]".to_vec()).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// SSZ aggregates are accepted as the Beacon API allows: a client that
    /// sends SSZ first falls back to JSON only on a 415.
    #[tokio::test]
    async fn aggregates_are_accepted_as_ssz() {
        use libssz::SszEncode as _;
        let fixture = fixture();
        let slot = fixture.state.slot();
        let committee = get_beacon_committee(&fixture.state, slot, 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&fixture, 0, position))
            .collect();
        submit(&fixture, &votes).await;
        let aggregate = fixture
            .store
            .attestation_pool()
            .aggregate(votes[0].data.hash_tree_root(), slot, 0)
            .unwrap();
        // Two entries, so the list's offset table is exercised.
        let first = signed_aggregate(&fixture, committee[0], aggregate.clone());
        let second = signed_aggregate(&fixture, committee[1], aggregate);

        let (status, json) = post_raw(
            &fixture,
            "/eth/v2/validator/aggregate_and_proofs",
            Some("application/octet-stream"),
            "fulu",
            vec![first.clone(), second.clone()].to_ssz(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let published = fixture.network.aggregates.lock().unwrap();
        let published: Vec<_> = published.iter().map(|(signed, _)| signed.clone()).collect();
        assert_eq!(
            published,
            [
                SignedAggregateAndProof::Electra(first),
                SignedAggregateAndProof::Electra(second)
            ]
        );
    }

    #[tokio::test]
    async fn gloas_aggregates_are_accepted_as_ssz() {
        use libssz::SszEncode as _;
        let fixture = fixture_at(ForkName::Gloas, 0);
        let slot = fixture.state.slot();
        let committee = get_beacon_committee(&fixture.state, slot, 0).unwrap();
        let votes: Vec<SingleAttestation> = (0..committee.len())
            .map(|position| attestation(&fixture, 0, position))
            .collect();
        submit(&fixture, &votes).await;
        let pooled = fixture
            .store
            .attestation_pool()
            .aggregate(votes[0].data.hash_tree_root(), slot, 0)
            .unwrap();
        let signed = signed_gloas_aggregate(&fixture, committee[0], &pooled);

        let (status, json) = post_raw(
            &fixture,
            "/eth/v2/validator/aggregate_and_proofs",
            Some("application/octet-stream"),
            "gloas",
            vec![signed.clone()].to_ssz(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let published = fixture.network.aggregates.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, SignedAggregateAndProof::Gloas(signed));
    }

    mod pool_get {
        use super::*;
        use ethlambda_state_transition::beacon::helpers::test_state::{
            sign_for, with_signing_validators_at,
        };
        use ethlambda_types::beacon::{
            config::Config,
            containers::shared::{AttestationData, Checkpoint},
        };

        fn data(slot: Slot, index: u64) -> AttestationData {
            AttestationData {
                slot,
                index,
                beacon_block_root: Root::repeat_byte(1),
                source: Checkpoint::default(),
                target: Checkpoint {
                    epoch: 0,
                    root: Root::repeat_byte(2),
                },
            }
        }

        fn vote(attester: u64, committee_index: u64, data: AttestationData) -> SingleAttestation {
            SingleAttestation {
                committee_index,
                attester_index: attester,
                data,
                signature: sign_for(attester as usize, data.hash_tree_root()),
            }
        }

        /// A store on `fork` from epoch 0, its pool holding two votes for one
        /// committee at slot 3, one for another committee at slot 3, and one
        /// at slot 4.
        fn store_with_votes(fork: ForkName) -> Store {
            let config = Config::mainnet()
                .with_fork_epoch(ForkName::Electra, 0)
                .with_fork_epoch(fork, 0);
            let state = with_signing_validators_at(fork, 64);
            let (store, _) = crate::test_utils::beacon_store_with_config(state, config);
            let mut pool = store.attestation_pool();
            let payload_index = u64::from(fork == ForkName::Gloas);
            assert!(pool.insert(&vote(0, 1, data(3, payload_index)), 0, 4));
            assert!(pool.insert(&vote(1, 1, data(3, payload_index)), 2, 4));
            assert!(pool.insert(&vote(2, 5, data(3, payload_index)), 1, 3));
            assert!(pool.insert(&vote(3, 1, data(4, payload_index)), 0, 2));
            drop(pool);
            store
        }

        async fn get(store: &Store, query: &str) -> (StatusCode, HeaderMap, serde_json::Value) {
            let response = routes()
                .with_state(store.clone())
                .oneshot(
                    Request::get(format!("/eth/v2/beacon/pool/attestations{query}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, headers, serde_json::from_slice(&body).unwrap())
        }

        /// Every pool listing holds medium-response admission from its copy
        /// until its body has been sent: with that gate full, a `503`,
        /// filtered or not. The large-response gate, held full throughout,
        /// is never asked.
        #[tokio::test]
        async fn a_pool_listing_needs_memory_admission() {
            use crate::beacon::admission::{AdmissionLimits, Gate, RpcAdmission};
            let store = store_with_votes(ForkName::Electra);
            let saturated = RpcAdmission {
                medium_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
                large_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
                ..RpcAdmission::new(AdmissionLimits::default())
            };
            let _large_held = saturated.large_responses.try_enter().unwrap();
            let held = saturated.medium_responses.try_enter().unwrap();
            let status = |query: &'static str| {
                let app = routes()
                    .with_state(store.clone())
                    .layer(Extension(saturated.clone()));
                async move {
                    app.oneshot(
                        Request::get(format!("/eth/v2/beacon/pool/attestations{query}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status()
                }
            };
            for query in ["", "?slot=3", "?slot=3&committee_index=1"] {
                assert_eq!(
                    status(query).await,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{query}"
                );
            }
            drop(held);
            assert_eq!(status("").await, StatusCode::OK);
        }

        #[tokio::test]
        async fn the_pool_is_filtered_by_slot_and_committee_and_aggregated() {
            let store = store_with_votes(ForkName::Electra);
            let (status, headers, all) = get(&store, "?slot=3").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers.get("eth-consensus-version").unwrap(), "electra");
            assert_eq!(all["version"], "electra");
            assert_eq!(
                all["data"].as_array().unwrap().len(),
                2,
                "one per committee"
            );

            let (_, _, one) = get(&store, "?slot=3&committee_index=1").await;
            let entries = one["data"].as_array().unwrap();
            assert_eq!(entries.len(), 1);
            // Positions 0 and 2 of a 4-member committee: bits 0101 plus the
            // bitlist's length bit, so 0x15.
            assert_eq!(entries[0]["aggregation_bits"], "0x15");
            assert_eq!(entries[0]["data"]["slot"], "3");
            // Committee 1 named in the committee bits.
            assert!(
                entries[0]["committee_bits"]
                    .as_str()
                    .unwrap()
                    .starts_with("0x02")
            );
            let expected = ethlambda_state_transition::beacon::bls::aggregate(&[
                sign_for(0, data(3, 0).hash_tree_root()),
                sign_for(1, data(3, 0).hash_tree_root()),
            ])
            .unwrap();
            assert_eq!(
                entries[0]["signature"],
                format!("0x{}", hex::encode(expected.0))
            );

            let (_, _, by_committee) = get(&store, "?committee_index=1").await;
            assert_eq!(
                by_committee["data"].as_array().unwrap().len(),
                2,
                "slots 3 and 4"
            );
            let (_, _, none) = get(&store, "?slot=9").await;
            assert_eq!(none["data"], serde_json::json!([]));
            for query in ["?slot=x", "?committee_index=-1", "?slot=1&slot=2"] {
                let (status, _, _) = get(&store, query).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            }
        }

        /// At a gloas slot the same votes come back in gloas's container, the
        /// payload flag in `data.index` untouched, and filtering by committee
        /// still reads the committee the vote was pooled under.
        #[tokio::test]
        async fn a_gloas_slot_is_served_gloas_attestations() {
            let store = store_with_votes(ForkName::Gloas);
            let (status, headers, body) = get(&store, "?slot=3&committee_index=5").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers.get("eth-consensus-version").unwrap(), "gloas");
            assert_eq!(body["version"], "gloas");
            let entries = body["data"].as_array().unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0]["data"]["index"], "1");
        }

        /// The pool takes only electra-shaped votes, so a phase0 slot's
        /// answer is empty and versioned by that fork.
        #[tokio::test]
        async fn a_slot_before_electra_has_an_empty_pool() {
            let fixture = crate::test_utils::beacon_fixture(64);
            let (status, headers, body) = get(&fixture.store, "?slot=65").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers.get("eth-consensus-version").unwrap(), "phase0");
            assert_eq!(body["data"], serde_json::json!([]));
        }
    }
}
