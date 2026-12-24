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
//!
//! At PQ the endpoint takes PQ's `SingleAttestation`, signed with leanXMSS,
//! and checks it with the `beacon_attestation_{subnet_id}` rules this node
//! applies to its peers' (`gossip::pq_attestation`), signature included. An
//! accepted vote joins the pool block production aggregates from and is
//! published on its subnet (the network actor hands it to fork choice too).
//! There are no aggregates at PQ, so the aggregate endpoints refuse a PQ
//! slot.
//!
//! A PQ vote submitted again, as a client whose first request timed out sends
//! it, is answered as the first was without verifying it again: the pool
//! holds one vote per attester and target epoch, whichever of this endpoint
//! and gossip brought it. It is published again only when no peer was handed
//! it yet. A different vote for an attester and epoch the pool holds one for
//! is refused, as gossip ignores it.

use std::borrow::Cow;
use std::sync::Arc;

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::metrics::SyncStatus;
use ethlambda_blockchain::{EventBus, SyncStatusController};
use ethlambda_engine::EngineClient;
use ethlambda_network_api::{GossipEvent, GossipEventKind, RpcToP2PRef};
use ethlambda_state_transition::beacon::gossip::{
    IgnoreReason, Outcome, RejectReason, aggregate, attestation, pq_attestation, signatures,
};
use ethlambda_storage::{CacheKey, Store, pools::VerifiedVote};
use ethlambda_types::{
    beacon::{
        containers::{
            BeaconState, SignedAggregateAndProof,
            electra::{self, SingleAttestation},
            gloas, pq,
        },
        fork::ForkName,
        primitives::{CommitteeIndex, HASH_SIZE, Root, Slot, ValidatorIndex},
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
    submissions::{self, Kind, Reservation, SubmissionLedger, TryClaim},
    validator::require_execution_client,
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
    if header_fork == ForkName::Pq {
        let events = events.as_deref();
        return post_pq_attestations(&store, &p2p, events, &headers, &body).await;
    }
    let attestations = match decode_list::<SingleAttestation>(&headers, &body) {
        Ok(attestations) => attestations,
        Err(err) => return err.into_response(),
    };
    let ledger = SubmissionLedger::of(ledger);
    let admission = RpcAdmission::of(admission);
    let events = events.as_deref();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);

    // The checks that read only the message and the clock, and the ledger's
    // record of what this API already published (read under one lock for the
    // whole batch), before anything costs a pairing.
    let data_roots: Vec<Root> = attestations
        .iter()
        .map(|attestation| attestation.data.hash_tree_root())
        .collect();
    let held = ledger.check_all(
        Kind::Attestation,
        attestations
            .iter()
            .zip(&data_roots)
            .map(|(attestation, root)| {
                let key = (attestation.data.target.epoch, attestation.attester_index);
                (key.0, key.1, *root)
            }),
    );
    let mut failures = Vec::new();
    let mut pending = Vec::new();
    for (index, ((attestation, data_root), held)) in attestations
        .into_iter()
        .zip(data_roots)
        .zip(held)
        .enumerate()
    {
        let slot = attestation.data.slot;
        let validator = attestation.attester_index;
        let cheap = if header_matches_slot(&store, header_fork, slot) {
            attestation::cheap_checks(&no_seen_votes(), &store, &attestation, now_ms)
                .map_err(failure_message)
        } else {
            Err("Eth-Consensus-Version does not match the attestation slot's fork".into())
        };
        let held = cheap.and_then(|()| held.map_err(Cow::Borrowed));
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

    // The checks against the voted blocks' states, on the blocking pool under
    // the API's submission gate, every signature of a window of the batch
    // (at most `MAX_BATCH_STATES` voted blocks) verified together
    // (`check_against_vote_states`).
    let checked = {
        let store = store.clone();
        let batch: Vec<_> = pending
            .iter()
            .map(|(_, attestation, _, _)| attestation.clone())
            .collect();
        admission
            .submission_jobs
            .run_blocking(move || check_against_vote_states(&store, &batch))
            .await
    };
    let checked = match checked {
        Ok(checked) => checked,
        Err(err) => return err.into_response(),
    };

    // What the checks passed, in request order. A repeat of a published
    // attestation is a success, whatever its checks say now; it is only
    // pooled. Every other one is claimed, published and pooled.
    let mut later_failures = Vec::new();
    let mut steps = std::collections::VecDeque::new();
    for ((index, attestation, data_root, published), verdict) in pending.into_iter().zip(checked) {
        let slot = attestation.data.slot;
        let validator = attestation.attester_index;
        let checked = match verdict {
            Ok(checked) => checked,
            Err(message) if published => {
                debug!(%slot, validator, reason = %message, "Published attestation not pooled on retry");
                continue;
            }
            Err(message) => {
                warn!(%slot, validator, reason = %message, "Refused a submitted attestation");
                later_failures.push(Failure { index, message });
                continue;
            }
        };
        if published {
            debug!(%slot, validator, "Attestation already published; pooling it only");
            steps.push_back((index, AttestationStep::PoolOnly(attestation, checked)));
        } else {
            steps.push_back((
                index,
                AttestationStep::Claim(attestation, data_root, checked),
            ));
        }
    }

    // Settled strictly in request order, so the pool's room and the ledger's
    // go to the earlier attestation, as with one attestation at a time. The
    // attestations are taken in runs: up to (not including) the first that
    // repeats an `(target epoch, attester)` of its run, whose earlier vote
    // must settle first. A run's claims are taken under one lock of the
    // ledger, up to the first one that cannot be answered without waiting
    // (the identical vote in flight for another request, or a full ledger).
    // Everything before that one settles under one lock of the pool, its
    // claims committed or given back; only then, holding no claim, does that
    // one take the one-at-a-time path, which may wait for the other request,
    // and the rest of its run follows. Every step's ledger key is taken once,
    // and each pass claims from a slice of them, so a ledger that refuses
    // every run's first claim still costs one look per step, not a rescan of
    // the rest of the batch.
    let keys: Vec<_> = steps.iter().map(|(_, step)| step.claim_key()).collect();
    let mut cursor = 0;
    let mut run_end = 0;
    while !steps.is_empty() {
        // What is left of a run after its blocked step repeats no key of its
        // own, so a run is measured only once it has been settled whole.
        if cursor == run_end {
            run_end = cursor
                + submissions::distinct_run_len(
                    keys[cursor..]
                        .iter()
                        .map(|key| key.map(|(epoch, validator, _)| (epoch, validator))),
                );
        }
        let run_keys = keys[cursor..run_end].iter().flatten().copied();
        let mut claims = ledger
            .try_claim_prefix(Kind::Attestation, run_keys)
            .into_iter();
        let mut batch = Vec::new();
        let mut blocked = None;
        while cursor < run_end {
            let Some((index, step)) = steps.pop_front() else {
                break;
            };
            cursor += 1;
            let AttestationStep::Claim(attestation, data_root, checked) = step else {
                batch.push((index, step));
                continue;
            };
            let slot = attestation.data.slot;
            let validator = attestation.attester_index;
            match claims.next() {
                Some(TryClaim::Settled(Ok(Reservation::Fresh(Some(claim))))) => {
                    batch.push((index, AttestationStep::Publish(attestation, checked, claim)));
                }
                Some(TryClaim::Settled(Ok(
                    Reservation::Fresh(None) | Reservation::AlreadyPublished,
                ))) => {
                    debug!(%slot, validator, "Attestation already published; not republishing");
                    batch.push((index, AttestationStep::PoolOnly(attestation, checked)));
                }
                Some(TryClaim::Settled(Err(message))) => {
                    later_failures.push(Failure {
                        index,
                        message: message.into(),
                    });
                }
                Some(TryClaim::InFlight | TryClaim::Full) | None => {
                    blocked = Some((index, attestation, data_root, checked));
                    break;
                }
            }
        }

        // Check the pool has room, publish and pool, under one lock of the
        // pool for the run, with no `.await` while a claim exists; then the
        // claims committed together and every accepted attester marked live
        // under one lock. Each budget check sees the run's earlier inserts,
        // and no gossip insert can fill the pool between a check and its
        // insert.
        let accepted = publish_attestation_batch(&store, &p2p, batch, &mut later_failures);
        for attestation in accepted {
            // The `(from P2P or API)` half of `single_attestation`.
            emit_accepted(events, GossipEventKind::SingleAttestation, || {
                GossipEvent::SingleAttestation(Box::new(attestation))
            });
        }

        if let Some((index, attestation, data_root, checked)) = blocked
            && let Err(failure) = claim_and_publish_attestation(
                &store,
                &p2p,
                &ledger,
                events,
                index,
                attestation,
                data_root,
                checked,
            )
            .await
        {
            later_failures.push(failure);
        }
    }

    // The checks' failures in request order after the cheap ones, as one
    // attestation at a time would list them.
    later_failures.sort_by_key(|failure| failure.index);
    failures.extend(later_failures);
    batch_response(
        failures,
        "some attestations failed validation and were not published",
    )
}

/// What [`post_pool_attestations`] does with one checked attestation.
enum AttestationStep {
    /// Already published: pooled, never republished.
    PoolOnly(SingleAttestation, attestation::CheckedAttestation),
    /// To be claimed with the rest of its run, by its data root.
    Claim(SingleAttestation, Root, attestation::CheckedAttestation),
    /// Claimed: to be published and pooled.
    Publish(
        SingleAttestation,
        attestation::CheckedAttestation,
        crate::beacon::submissions::Claim,
    ),
}

impl AttestationStep {
    /// The ledger key `(target epoch, attester, data root)` this step is
    /// still to claim, if any.
    fn claim_key(&self) -> Option<(u64, ValidatorIndex, Root)> {
        match self {
            Self::Claim(attestation, data_root, _) => Some((
                attestation.data.target.epoch,
                attestation.attester_index,
                *data_root,
            )),
            Self::PoolOnly(..) | Self::Publish(..) => None,
        }
    }
}

/// The pool's half of [`post_pool_attestations`] for a batch whose claims
/// are taken, in request order, under one lock of the pool: a claimed
/// attestation the pool has room for is published and pooled, one it has no
/// room for is refused before it goes out, and an already published one is
/// only pooled. Then, with the pool released, the claims of everything
/// published are committed together, refused claims are given back, and
/// every published attester is marked live, one lock per target epoch.
///
/// Returns what was published, in request order, for its events.
fn publish_attestation_batch(
    store: &Store,
    p2p: &RpcToP2PRef,
    batch: Vec<(usize, AttestationStep)>,
    failures: &mut Vec<Failure>,
) -> Vec<SingleAttestation> {
    let mut committed = Vec::new();
    let mut given_back = Vec::new();
    let mut accepted = Vec::new();
    {
        let mut pool = store.attestation_pool();
        for (index, step) in batch {
            match step {
                AttestationStep::PoolOnly(attestation, checked) => {
                    pool_into(&mut pool, &attestation, &checked);
                }
                AttestationStep::Publish(attestation, checked, claim) => {
                    let slot = attestation.data.slot;
                    let validator = attestation.attester_index;
                    // A pool with no room for the vote refuses it before it
                    // goes out: published but never pooled, this node's
                    // aggregators and blocks would miss it, and the ledger
                    // would answer every retry as done. Giving the claim back
                    // frees the key.
                    if !pool.has_budget_for_attestation(&attestation, checked.committee_len) {
                        given_back.push(claim);
                        warn!(%slot, validator, "Refused a submitted attestation: the attestation pool is full");
                        failures.push(Failure {
                            index,
                            message: POOL_FULL.into(),
                        });
                        continue;
                    }
                    let publication = vote_publication(&attestation, &checked);
                    let handed_over = p2p.publish_beacon_attestation(
                        checked.subnet_id,
                        attestation.clone(),
                        publication.clone(),
                    );
                    if handed_over.is_err() {
                        if let Some(publication) = publication {
                            publication.refused();
                        }
                        given_back.push(claim);
                        failures.push(Failure {
                            index,
                            message: "the network actor is not running".into(),
                        });
                        continue;
                    }
                    // Pooled as well as published: without this an aggregator
                    // served by this node would miss its own client's votes.
                    // The room was checked under this same lock.
                    pool.insert(
                        &attestation,
                        checked.committee_position,
                        checked.committee_len,
                    );
                    committed.push(claim);
                    debug!(%slot, validator, "Accepted attestation for gossip");
                    accepted.push(attestation);
                }
                AttestationStep::Claim(..) => {}
            }
        }
    }
    // Outside the pool's lock: both take the ledger's.
    drop(given_back);
    crate::beacon::submissions::Claim::commit_all(committed);
    // Live for liveness too: gossip never delivers this node its own
    // validator clients' messages, so this is where it sees them.
    let mut by_epoch: std::collections::BTreeMap<u64, Vec<ValidatorIndex>> = Default::default();
    for attestation in &accepted {
        by_epoch
            .entry(attestation.data.target.epoch)
            .or_default()
            .push(attestation.attester_index);
    }
    for (epoch, validators) in by_epoch {
        store.observed_liveness().record_all(epoch, validators);
    }
    accepted
}

/// One attestation's claim, room check, publish and acceptance, on its own:
/// for one its run could not claim without waiting, because another request
/// holds the identical vote in flight or the ledger had no room until the
/// claims before it settled. Taking the claim may await the identical
/// attestation's in-flight publish, before this request holds any claim;
/// from the claim on there is no `.await`, so neither a failed publish, a
/// full pool nor a cancelled request leaves a claim behind.
#[allow(clippy::too_many_arguments)]
async fn claim_and_publish_attestation(
    store: &Store,
    p2p: &RpcToP2PRef,
    ledger: &SubmissionLedger,
    events: Option<&EventBus>,
    index: usize,
    attestation: SingleAttestation,
    data_root: Root,
    checked: attestation::CheckedAttestation,
) -> Result<(), Failure> {
    let slot = attestation.data.slot;
    let validator = attestation.attester_index;
    let epoch = attestation.data.target.epoch;
    let claim = match ledger
        .claim(Kind::Attestation, epoch, validator, data_root)
        .await
    {
        Ok(Reservation::Fresh(Some(claim))) => claim,
        Ok(Reservation::Fresh(None) | Reservation::AlreadyPublished) => {
            debug!(%slot, validator, "Attestation already published; not republishing");
            pool_published_attestation(store, &attestation, &checked);
            return Ok(());
        }
        Err(message) => {
            return Err(Failure {
                index,
                message: message.into(),
            });
        }
    };
    // A pool with no room for the vote refuses it before it goes out (see
    // `publish_attestation_batch`). Dropping the claim gives the key back.
    if !store
        .attestation_pool()
        .has_budget_for_attestation(&attestation, checked.committee_len)
    {
        drop(claim);
        warn!(%slot, validator, "Refused a submitted attestation: the attestation pool is full");
        return Err(Failure {
            index,
            message: POOL_FULL.into(),
        });
    }
    let publication = vote_publication(&attestation, &checked);
    let handed_over =
        p2p.publish_beacon_attestation(checked.subnet_id, attestation.clone(), publication.clone());
    if handed_over.is_err() {
        if let Some(publication) = publication {
            publication.refused();
        }
        return Err(Failure {
            index,
            message: "the network actor is not running".into(),
        });
    }
    claim.commit();
    store.observed_liveness().record(epoch, validator);
    pool_published_attestation(store, &attestation, &checked);
    emit_accepted(events, GossipEventKind::SingleAttestation, || {
        GossipEvent::SingleAttestation(Box::new(attestation))
    });
    debug!(%slot, validator, "Accepted attestation for gossip");
    Ok(())
}

/// The attestation profile's handoff of a vote about to be handed to the p2p
/// actor, when its slot is sampled: before the p2p actor's mailbox and
/// everything after.
fn vote_publication(
    attestation: &SingleAttestation,
    checked: &attestation::CheckedAttestation,
) -> Option<ethlambda_telemetry::pq_events::publication::Handoff> {
    ethlambda_telemetry::pq_events::attestation::publication(
        ethlambda_telemetry::pq_events::attestation::Vote {
            slot: attestation.data.slot,
            beacon_block_root: attestation.data.beacon_block_root.0,
            committee_index: attestation.committee_index,
            attester_index: attestation.attester_index,
        },
        checked.subnet_id,
        || attestation.hash_tree_root().0,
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
    pool_into(&mut store.attestation_pool(), attestation, checked);
}

/// [`pool_published_attestation`] into a pool whose lock the caller holds.
fn pool_into(
    pool: &mut ethlambda_storage::pools::AttestationPool,
    attestation: &SingleAttestation,
    checked: &attestation::CheckedAttestation,
) {
    if !pool.has_budget_for_attestation(attestation, checked.committee_len) {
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

/// The PQ half of `POST /eth/v2/beacon/pool/attestations`: PQ's
/// `SingleAttestation`s, each judged by the gossip rules unless the pool
/// already holds it byte for byte, then published unless a peer already has
/// it. The `single_attestation` event goes out with the first hand-over to
/// the network actor that gets through, whichever submission that is.
async fn post_pq_attestations(
    store: &Store,
    p2p: &RpcToP2PRef,
    events: Option<&EventBus>,
    headers: &HeaderMap,
    body: &[u8],
) -> Response {
    let attestations = match decode_list::<pq::SingleAttestation>(headers, body) {
        Ok(attestations) => attestations,
        Err(err) => return err.into_response(),
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    // One leanXMSS verification per new vote: off the async threads.
    let judged = {
        let store = store.clone();
        tokio::task::spawn_blocking(move || {
            attestations
                .into_iter()
                .map(|attestation| {
                    let verdict = take_pq_attestation(&store, &attestation, now_ms);
                    (attestation, verdict)
                })
                .collect::<Vec<_>>()
        })
        .await
    };
    let Ok(judged) = judged else {
        return ApiError::Internal("validating the attestations failed").into_response();
    };

    let mut failures = Vec::new();
    for (index, (attestation, verdict)) in judged.into_iter().enumerate() {
        let slot = attestation.data.slot;
        let validator = attestation.attester_index;
        let target_epoch = attestation.data.target.epoch;
        let published = verdict.and_then(|taken| {
            if taken == Taken::New {
                store.observed_liveness().record(target_epoch, validator);
            }
            let claimed = store
                .single_attestation_pool()
                .claim_publish(target_epoch, validator);
            // A peer has it, or another request is publishing it.
            let Some((vote, subnet_id)) = claimed else {
                return Ok(());
            };
            // The attestation profile's handoff of this vote, when its slot
            // is sampled: before the p2p actor's mailbox and everything after.
            let publication = ethlambda_telemetry::pq_events::attestation::publication(
                ethlambda_telemetry::pq_events::attestation::Vote {
                    slot: vote.attestation.data.slot,
                    beacon_block_root: vote.attestation.data.beacon_block_root.0,
                    committee_index: vote.attestation.committee_index,
                    attester_index: vote.attestation.attester_index,
                },
                subnet_id,
                || vote.attestation.hash_tree_root().0,
            );
            let handed_over = Box::new(vote.attestation.clone());
            p2p.publish_pq_attestation(subnet_id, handed_over, publication.clone())
                .map_err(|_| {
                    if let Some(publication) = publication {
                        publication.refused();
                    }
                    store
                        .single_attestation_pool()
                        .publish_settled(target_epoch, validator, false);
                    "the network actor is not running"
                })?;
            // The `(from P2P or API)` half of `single_attestation`, for the
            // vote held, once: a hand-over that failed announced nothing, so
            // the retry that gets through does.
            if store
                .single_attestation_pool()
                .announce(target_epoch, validator)
            {
                emit_accepted(events, GossipEventKind::SingleAttestation, || {
                    GossipEvent::PqSingleAttestation(Box::new(vote.attestation.clone()))
                });
            }
            Ok(())
        });
        match published {
            Ok(()) => debug!(%slot, validator, "Accepted attestation for gossip"),
            Err(message) => {
                warn!(%slot, validator, reason = message, "Refused a submitted attestation");
                failures.push(Failure {
                    index,
                    message: Cow::Borrowed(message),
                });
            }
        }
    }
    batch_response(
        failures,
        "some attestations failed validation and were not published",
    )
}

/// Whether a submitted PQ vote is the first of its attester and target epoch
/// this node holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taken {
    New,
    Held,
}

/// Pool a PQ vote that passes the gossip rules, or say why it does not. One
/// the pool already holds, signature included, is not verified again. Each
/// vote is pooled before the next is looked at, so one listed twice in a
/// batch is verified once too.
fn take_pq_attestation(
    store: &Store,
    attestation: &pq::SingleAttestation,
    now_ms: u64,
) -> Result<Taken, &'static str> {
    let slot_fork = store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(attestation.data.slot));
    if slot_fork != ForkName::Pq {
        return Err("Eth-Consensus-Version does not match the attestation slot's fork");
    }
    // A fresh seen-cache: the network actor's is its own, and what it has
    // accepted is in the pool, which says more than a key would.
    pq_attestation::cheap_checks(&no_seen_votes(), store, attestation, now_ms)
        .map_err(pq_attestation_failure)?;
    let held = |store: &Store| {
        let pool = store.single_attestation_pool();
        pool.get(attestation.data.target.epoch, attestation.attester_index)
    };
    if let Some(held) = held(store) {
        return resubmitted(store, &held.attestation, attestation);
    }
    let (pubkey, subnet_id) =
        pq_attestation::submission_rules(store, attestation).map_err(pq_attestation_failure)?;
    let vote = VerifiedVote {
        attestation: attestation.clone(),
        pubkey,
    };
    if store
        .single_attestation_pool()
        .insert_submitted(vote, subnet_id)
    {
        return Ok(Taken::New);
    }
    // Another request, or gossip, brought the attester's vote meanwhile.
    match held(store) {
        Some(held) => same_vote(&held.attestation, attestation),
        None => Err("attestation is too old to be included in a block"),
    }
}

/// A vote of an attester and target epoch the pool holds a vote of:
/// [`Taken::Held`] at once only when it is the `held` vote itself, signature
/// included. A vote that differs only in its signature is verified as a new
/// one would be, so a forged signature is refused rather than answered as
/// accepted; one signed again at another leaf is taken, and the vote held is
/// the one kept and published.
fn resubmitted(
    store: &Store,
    held: &pq::SingleAttestation,
    submitted: &pq::SingleAttestation,
) -> Result<Taken, &'static str> {
    if held == submitted {
        return Ok(Taken::Held);
    }
    same_vote(held, submitted)?;
    pq_attestation::submission_rules(store, submitted).map_err(pq_attestation_failure)?;
    Ok(Taken::Held)
}

/// [`Taken::Held`] when `submitted` votes as the `held` vote of the same
/// attester and target epoch does. The signature is not compared: a vote
/// signed again at another leaf is the same vote.
fn same_vote(
    held: &pq::SingleAttestation,
    submitted: &pq::SingleAttestation,
) -> Result<Taken, &'static str> {
    if held.data == submitted.data && held.committee_index == submitted.committee_index {
        return Ok(Taken::Held);
    }
    Err("another vote by this validator for this target epoch was already accepted")
}

/// Why a PQ vote failed the gossip rules, in a validator client's terms.
fn pq_attestation_failure(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Reject(RejectReason::BadSignature) => "invalid attestation signature",
        Outcome::Reject(RejectReason::NotInCommittee) => {
            "the attester is not in the attestation's committee"
        }
        Outcome::Reject(RejectReason::CommitteeIndex) => "committee index out of range",
        Outcome::Reject(RejectReason::UnknownValidator) => "the attester is unknown",
        Outcome::Reject(RejectReason::TargetNotAncestor) => {
            "the target is not the voted block's ancestor"
        }
        Outcome::Ignore(IgnoreReason::UnknownBlock) => "the voted block is unknown",
        Outcome::Ignore(IgnoreReason::BeforePqUpgrade) => "the target is before the PQ upgrade",
        Outcome::Ignore(IgnoreReason::FutureSlot) => "attestation slot is in the future",
        Outcome::Ignore(IgnoreReason::OutsideEpochWindow) => {
            "attestation is not from the current or previous epoch"
        }
        Outcome::Reject(_) | Outcome::Ignore(_) | Outcome::Accept | Outcome::Queue(_) => {
            "attestation failed validation"
        }
    }
}

/// An empty seen cache for [`attestation::cheap_checks`]: the API applies
/// gossip's first-vote rule through its [`SubmissionLedger`] instead.
fn no_seen_votes() -> attestation::SeenAttestations {
    attestation::SeenAttestations::new(std::num::NonZeroUsize::MIN)
}

/// Gossip's stateful rules for every attestation of a batch, in order, each
/// against the voted block's own post-state: the one in memory, or rebuilt
/// from storage, read once per voted block within a window of the batch
/// however many attestations vote for it. A vote whose target epoch is past
/// that state's lookahead is refused rather than judged by committees the
/// state cannot give yet.
///
/// The batch is checked in windows naming at most [`MAX_BATCH_STATES`]
/// voted blocks each ([`state_windows`]), and a window's states are dropped
/// before the next window loads any, so however many blocks a batch votes
/// for, it holds at most that many states at once. An honest batch votes for
/// one or two blocks and is one window.
///
/// Within a window, in two stages, as gossip orders its rules: first every
/// attester's signature, all verified together (`signatures::settle`: one
/// random-weighted pairing batch, falling back to one check at a time only
/// when it fails); then, only for the attestations whose signature verified,
/// the committee, subnet, ancestry and payload-status rules, which check no
/// signature. So a forged attestation costs no committee derivation, and
/// each verdict is exactly the one [`attestation::checks_against_vote_state`]
/// gives one attestation at a time.
fn check_against_vote_states(
    store: &Store,
    attestations: &[SingleAttestation],
) -> Vec<Result<attestation::CheckedAttestation, Cow<'static, str>>> {
    let mut verdicts: Vec<Option<Result<attestation::CheckedAttestation, Cow<'static, str>>>> =
        attestations.iter().map(|_| None).collect();
    let roots = attestations
        .iter()
        .map(|attestation| attestation.data.beacon_block_root);
    for window in state_windows(roots) {
        check_window_against_vote_states(store, attestations, window, &mut verdicts);
    }
    verdicts
        .into_iter()
        .map(|verdict| {
            verdict.unwrap_or_else(|| Err("the attestation's checks did not complete".into()))
        })
        .collect()
}

/// [`check_against_vote_states`] for the attestations at `window`'s
/// positions, which vote for at most [`MAX_BATCH_STATES`] blocks. Every
/// state it loads is dropped when it returns.
fn check_window_against_vote_states(
    store: &Store,
    attestations: &[SingleAttestation],
    window: std::ops::Range<usize>,
    verdicts: &mut [Option<Result<attestation::CheckedAttestation, Cow<'static, str>>>],
) {
    let mut states: BatchStateCache<Result<Arc<BeaconState>, Cow<'static, str>>> =
        BatchStateCache::new();
    let mut unverified = Vec::new();
    let mut waiting = Vec::new();
    for position in window {
        let attestation = &attestations[position];
        let root = attestation.data.beacon_block_root;
        let state = match states.get(&root) {
            Some(state) => state.clone(),
            None => {
                let state = vote_state(store, root);
                states.insert(root, state.clone());
                state
            }
        };
        let state = match state {
            Ok(state) => state,
            Err(message) => {
                verdicts[position] = Some(Err(message));
                continue;
            }
        };
        if attestation.data.target.epoch > compute_epoch_at_slot(state.slot()) + 1 {
            verdicts[position] = Some(Err(
                "the voted block is too far behind the target epoch to check".into(),
            ));
            continue;
        }
        match attestation::attester_signature_unverified(store, &state, attestation) {
            Ok(held) => {
                unverified.push(held);
                waiting.push((position, state));
            }
            // Failed before its signature was checked; checked again where
            // the rule stands, for the exact verdict.
            Err(_) => {
                verdicts[position] = Some(
                    attestation::attester_signature(store, &state, attestation)
                        .and_then(|verified| {
                            attestation::checks_after_signature(
                                store,
                                &state,
                                attestation,
                                verified,
                                None,
                            )
                        })
                        .map_err(failure_message),
                );
            }
        }
    }
    for ((position, state), verified) in waiting.into_iter().zip(signatures::settle(unverified)) {
        let attestation = &attestations[position];
        verdicts[position] = Some(
            verified
                .and_then(|verified| {
                    attestation::checks_after_signature(store, &state, attestation, verified, None)
                })
                .map_err(failure_message),
        );
    }
}

/// The most voted-block states one submission batch holds at once.
///
/// The store keeps a bounded cache of the states consensus needs; a batch
/// that kept every voted block's state it read until its last check would
/// pin as many as it names, cached or rebuilt, outside that bound, on behalf
/// of a request nobody has authenticated yet. An honest batch votes for the
/// head, or for the head and its parent around a slot boundary, so this
/// bound costs it nothing.
pub(crate) const MAX_BATCH_STATES: usize = 4;

/// The consecutive windows of a batch whose items name `roots`, in order,
/// each naming at most [`MAX_BATCH_STATES`] distinct roots: a window ends
/// before the item that would name one more. Together they cover every
/// position once; an empty batch has none.
fn state_windows(roots: impl IntoIterator<Item = Root>) -> Vec<std::ops::Range<usize>> {
    let mut windows = Vec::new();
    let mut named: Vec<Root> = Vec::with_capacity(MAX_BATCH_STATES);
    let mut start = 0;
    let mut len = 0;
    for (position, root) in roots.into_iter().enumerate() {
        if !named.contains(&root) {
            if named.len() == MAX_BATCH_STATES {
                windows.push(start..position);
                named.clear();
                start = position;
            }
            named.push(root);
        }
        len = position + 1;
    }
    if start < len {
        windows.push(start..len);
    }
    windows
}

/// A request's voted-block states (or why one could not be read), by block
/// root, never more than [`MAX_BATCH_STATES`] of them: inserting another
/// evicts the oldest. Used for one [`state_windows`] window at a time, which
/// never names more, so within a window nothing is evicted and every block is
/// read once.
struct BatchStateCache<V> {
    /// Oldest first.
    entries: Vec<(Root, V)>,
}

impl<V> BatchStateCache<V> {
    fn new() -> Self {
        Self {
            entries: Vec::with_capacity(MAX_BATCH_STATES),
        }
    }

    fn get(&self, root: &Root) -> Option<&V> {
        self.entries
            .iter()
            .find(|(held, _)| held == root)
            .map(|(_, value)| value)
    }

    /// Holds `value` for `root`, replacing what `root` held, and otherwise
    /// evicting the oldest entry when [`MAX_BATCH_STATES`] are held already.
    fn insert(&mut self, root: Root, value: V) {
        if let Some(entry) = self.entries.iter_mut().find(|(held, _)| *held == root) {
            entry.1 = value;
            return;
        }
        if self.entries.len() == MAX_BATCH_STATES {
            self.entries.remove(0);
        }
        self.entries.push((root, value));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// The voted block's post-state for an attestation's checks: the one in
/// memory, or rebuilt from storage.
fn vote_state(store: &Store, root: Root) -> Result<Arc<BeaconState>, Cow<'static, str>> {
    let held = store.try_has_block(&root).map_err(|err| {
        warn!(%err, "Reading a voted block failed");
        Cow::Borrowed("the voted block could not be read")
    })?;
    if !held {
        return Err("the voted block is unknown to this node".into());
    }
    match store.cached_state(CacheKey::BlockState(root)) {
        Some(state) => Ok(state),
        None => store
            .get_state(&root)
            .map_err(|err| {
                warn!(%err, "Reading a voted block's state failed");
                Cow::Borrowed("the voted block's state could not be read")
            })?
            .ok_or_else(|| "the voted block's state is not available".into()),
    }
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
/// electra's own for a `SingleAttestation` and a new shape for an aggregate,
/// and which heze keeps, and PQ's `SingleAttestation`, signed with leanXMSS;
/// anything earlier is refused, and the aggregate endpoint refuses PQ too.
fn submission_fork(headers: &HeaderMap) -> Result<ForkName, ApiError> {
    let fork = headers
        .get("eth-consensus-version")
        .and_then(|value| value.to_str().ok())
        .and_then(ForkName::parse);
    match fork {
        Some(
            fork @ (ForkName::Electra
            | ForkName::Fulu
            | ForkName::Gloas
            | ForkName::Heze
            | ForkName::Pq),
        ) => Ok(fork),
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
            "Eth-Consensus-Version must name electra, fulu, gloas, heze or izar",
        )),
    }
}

/// Whether `header` is a version the fork at `slot` accepts: a gloas or heze
/// slot needs a gloas or heze header (the two share their vote containers),
/// electra's and fulu's, whose containers are the same, accept either of
/// theirs, and a PQ slot or header matches only the other.
fn header_matches_slot(store: &Store, header: ForkName, slot: Slot) -> bool {
    let slot_fork = store.config().fork_at_epoch(compute_epoch_at_slot(slot));
    (slot_fork == ForkName::Pq) == (header == ForkName::Pq)
        && slot_fork.has_payload_envelopes() == header.has_payload_envelopes()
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
/// on the blocking pool under the API's submission gate, every signature of
/// a window of the batch (at most [`MAX_BATCH_STATES`] voted blocks; one for
/// an honest batch) verified together, each refusal still the one an
/// aggregate checked alone gets. Then claim, publish and only then accept
/// (`beacon::submissions`), the batch's claims under one lock of the ledger
/// and its publishes and pool inserts under one lock of the pool: only once
/// the publish was handed to the network actor is the claim committed, the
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
    if header_fork == ForkName::Pq {
        return ApiError::BadRequest("PQ has no aggregates: every vote is published on its own")
            .into_response();
    }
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

    // What the checks passed, in request order: an aggregate already
    // published is only pooled, every other valid one claimed, published
    // and pooled.
    let mut failures = Vec::new();
    let mut steps = std::collections::VecDeque::new();
    for (index, aggregate, root, verdict) in checked {
        let slot = aggregate.slot();
        let aggregator = aggregate.aggregator_index();
        match verdict {
            // The ledger knows an aggregate by its signed container's root, so
            // this is byte for byte the one validated and published: pooled
            // if it is not yet (the pool had no room then), never republished.
            AggregateVerdict::AlreadyPublished => {
                debug!(%slot, aggregator, "Aggregate already published; not republishing");
                steps.push_back((index, AggregateStep::PoolOnly(aggregate)));
            }
            AggregateVerdict::Refused(message) => failures.push(Failure {
                index,
                message: message.into(),
            }),
            AggregateVerdict::Valid(attesting_indices) => {
                steps.push_back((
                    index,
                    AggregateStep::Claim(aggregate, attesting_indices, root),
                ));
            }
        }
    }

    // Settled strictly in request order, in runs, as `post_pool_attestations`
    // settles its votes: a run ends before the first aggregate repeating an
    // `(target epoch, aggregator)` of its own, its claims are taken under one
    // lock of the ledger up to the first one that cannot be answered without
    // waiting, everything before that one settles under one lock of the
    // pool, and only then, holding no claim, does that one take the
    // one-at-a-time path, the rest of its run following it. The keys are
    // taken once and sliced per pass, as there, so a full ledger costs one
    // look per aggregate.
    let keys: Vec<_> = steps.iter().map(|(_, step)| step.claim_key()).collect();
    let mut cursor = 0;
    let mut run_end = 0;
    while !steps.is_empty() {
        if cursor == run_end {
            run_end = cursor
                + submissions::distinct_run_len(
                    keys[cursor..]
                        .iter()
                        .map(|key| key.map(|(epoch, aggregator, _)| (epoch, aggregator))),
                );
        }
        let run_keys = keys[cursor..run_end].iter().flatten().copied();
        let mut claims = ledger
            .try_claim_prefix(Kind::Aggregate, run_keys)
            .into_iter();
        let mut claimed = Vec::new();
        let mut blocked = None;
        while cursor < run_end {
            let Some((index, step)) = steps.pop_front() else {
                break;
            };
            cursor += 1;
            let AggregateStep::Claim(aggregate, attesting_indices, root) = step else {
                claimed.push((index, step));
                continue;
            };
            let slot = aggregate.slot();
            let aggregator = aggregate.aggregator_index();
            match claims.next() {
                Some(TryClaim::Settled(Ok(Reservation::Fresh(Some(claim))))) => {
                    claimed.push((
                        index,
                        AggregateStep::Publish(aggregate, attesting_indices, claim),
                    ));
                }
                Some(TryClaim::Settled(Ok(
                    Reservation::Fresh(None) | Reservation::AlreadyPublished,
                ))) => {
                    debug!(%slot, aggregator, "Aggregate already published; not republishing");
                    claimed.push((index, AggregateStep::PoolOnly(aggregate)));
                }
                Some(TryClaim::Settled(Err(message))) => {
                    warn!(%slot, aggregator, reason = message, "Refused a submitted aggregate");
                    failures.push(Failure {
                        index,
                        message: message.into(),
                    });
                }
                Some(TryClaim::InFlight | TryClaim::Full) | None => {
                    blocked = Some((index, aggregate, attesting_indices, root));
                    break;
                }
            }
        }
        publish_aggregate_batch(&store, &p2p, claimed, &mut failures);
        if let Some((index, aggregate, attesting_indices, root)) = blocked
            && let Err(failure) = claim_and_publish_aggregate(
                &store,
                &p2p,
                &ledger,
                index,
                aggregate,
                attesting_indices,
                root,
            )
            .await
        {
            failures.push(failure);
        }
    }
    // In request order, as one aggregate at a time would list them.
    failures.sort_by_key(|failure| failure.index);
    batch_response(
        failures,
        "some aggregates failed validation and were not published",
    )
}

/// What [`post_aggregate_and_proofs`] does with one checked aggregate.
enum AggregateStep {
    /// Already published: pooled, never republished.
    PoolOnly(SignedAggregateAndProof),
    /// To be claimed with the rest of its run; the attesting indices its
    /// checks resolved, and its root ([`aggregate_root`]), hashed with them
    /// on the blocking pool.
    Claim(SignedAggregateAndProof, Vec<ValidatorIndex>, Root),
    /// Claimed: to be published and pooled.
    Publish(
        SignedAggregateAndProof,
        Vec<ValidatorIndex>,
        crate::beacon::submissions::Claim,
    ),
}

impl AggregateStep {
    /// The ledger key `(target epoch, aggregator, root)` this step is still
    /// to claim, if any.
    fn claim_key(&self) -> Option<(u64, ValidatorIndex, Root)> {
        match self {
            Self::Claim(aggregate, _, root) => {
                let (epoch, _) = aggregate.target();
                Some((epoch, aggregate.aggregator_index(), *root))
            }
            Self::PoolOnly(_) | Self::Publish(..) => None,
        }
    }
}

/// The pool's half of [`post_aggregate_and_proofs`] for a batch whose claims
/// are taken, in request order, under one lock of the pool: a claimed
/// aggregate the pool has room for is published (with the attesting indices
/// the chain actor applies) and pooled, one it has no room for is refused
/// before it goes out, and an already published one is only pooled. Then,
/// with the pool released, the claims of everything published are committed
/// together, refused ones given back, and every aggregator and attester
/// marked live, one lock per target epoch.
fn publish_aggregate_batch(
    store: &Store,
    p2p: &RpcToP2PRef,
    batch: Vec<(usize, AggregateStep)>,
    failures: &mut Vec<Failure>,
) {
    let mut committed = Vec::new();
    let mut given_back = Vec::new();
    let mut live: std::collections::BTreeMap<u64, Vec<ValidatorIndex>> = Default::default();
    {
        let mut pool = store.attestation_pool();
        for (index, step) in batch {
            match step {
                AggregateStep::PoolOnly(aggregate) => {
                    if let Some(pooled) = pooled_shape(&aggregate) {
                        pool_aggregate_into(
                            &mut pool,
                            pooled,
                            aggregate.slot(),
                            aggregate.aggregator_index(),
                        );
                    }
                }
                AggregateStep::Publish(aggregate, attesting_indices, claim) => {
                    let slot = aggregate.slot();
                    let aggregator = aggregate.aggregator_index();
                    let (epoch, _) = aggregate.target();
                    // The pool holds electra's shape, which a gloas aggregate
                    // converts to. Taken before the publish, which consumes
                    // the aggregate. A pool with no room for it refuses it
                    // before it goes out: published but never pooled, this
                    // node's blocks would miss it, and the ledger would
                    // answer every retry as done.
                    let pooled = pooled_shape(&aggregate);
                    if pooled
                        .as_ref()
                        .is_some_and(|pooled| !pool.has_budget_for_aggregate(pooled))
                    {
                        given_back.push(claim);
                        warn!(%slot, aggregator, "Refused a submitted aggregate: the attestation pool is full");
                        failures.push(Failure {
                            index,
                            message: POOL_FULL.into(),
                        });
                        continue;
                    }
                    // The chain actor applies the attesting indices the
                    // checks resolved, once the network actor hands them over
                    // with the aggregate.
                    if p2p
                        .publish_beacon_aggregate(aggregate, attesting_indices.clone())
                        .is_err()
                    {
                        given_back.push(claim);
                        failures.push(Failure {
                            index,
                            message: "the network actor is not running".into(),
                        });
                        continue;
                    }
                    // Recorded for block production, which packs the
                    // aggregates this node has validated. The room was
                    // checked under this same lock.
                    if let Some(pooled) = pooled {
                        pool.insert_aggregate(pooled);
                    }
                    committed.push(claim);
                    // Published: the aggregator and every attester its
                    // signature verified are live, as when P2P accepts a
                    // gossip aggregate.
                    let validators = live.entry(epoch).or_default();
                    validators.push(aggregator);
                    validators.extend(attesting_indices);
                    debug!(%slot, aggregator, "Accepted aggregate for gossip");
                }
                AggregateStep::Claim(..) => {}
            }
        }
    }
    // Outside the pool's lock: both take the ledger's.
    drop(given_back);
    crate::beacon::submissions::Claim::commit_all(committed);
    for (epoch, validators) in live {
        store.observed_liveness().record_all(epoch, validators);
    }
}

/// One aggregate's claim, room check, publish and acceptance, on its own:
/// for one its run could not claim without waiting, because another request
/// holds the identical aggregate in flight or the ledger had no room until
/// the claims before it settled. Claim, publish, commit, with no `.await`
/// once the claim exists.
async fn claim_and_publish_aggregate(
    store: &Store,
    p2p: &RpcToP2PRef,
    ledger: &SubmissionLedger,
    index: usize,
    aggregate: SignedAggregateAndProof,
    attesting_indices: Vec<ValidatorIndex>,
    root: Root,
) -> Result<(), Failure> {
    let slot = aggregate.slot();
    let aggregator = aggregate.aggregator_index();
    let (epoch, _root) = aggregate.target();
    let claim = match ledger.claim(Kind::Aggregate, epoch, aggregator, root).await {
        Ok(Reservation::Fresh(Some(claim))) => claim,
        Ok(Reservation::Fresh(None) | Reservation::AlreadyPublished) => {
            debug!(%slot, aggregator, "Aggregate already published; not republishing");
            pool_published_aggregate(store, &aggregate);
            return Ok(());
        }
        Err(message) => {
            warn!(%slot, aggregator, reason = message, "Refused a submitted aggregate");
            return Err(Failure {
                index,
                message: message.into(),
            });
        }
    };
    let pooled = pooled_shape(&aggregate);
    if pooled
        .as_ref()
        .is_some_and(|pooled| !store.attestation_pool().has_budget_for_aggregate(pooled))
    {
        drop(claim);
        warn!(%slot, aggregator, "Refused a submitted aggregate: the attestation pool is full");
        return Err(Failure {
            index,
            message: POOL_FULL.into(),
        });
    }
    if p2p
        .publish_beacon_aggregate(aggregate, attesting_indices.clone())
        .is_err()
    {
        // Dropping the claim gives the key back: a retry is published.
        drop(claim);
        return Err(Failure {
            index,
            message: "the network actor is not running".into(),
        });
    }
    claim.commit();
    let live = std::iter::once(aggregator).chain(attesting_indices.iter().copied());
    store.observed_liveness().record_all(epoch, live);
    if let Some(pooled) = pooled {
        pool_aggregate(store, pooled, slot, aggregator);
    }
    debug!(%slot, aggregator, "Accepted aggregate for gossip");
    Ok(())
}

/// The electra-shaped attestation the pool holds for `aggregate`: its own
/// from electra, gloas's converted. `None` for a shape the pool does not
/// take.
fn pooled_shape(aggregate: &SignedAggregateAndProof) -> Option<electra::Attestation> {
    match aggregate {
        SignedAggregateAndProof::Electra(signed) => Some(signed.message.aggregate.clone()),
        SignedAggregateAndProof::Gloas(signed) => Some((&signed.message.aggregate).into()),
        SignedAggregateAndProof::Phase0(_) => None,
    }
}

/// Pool `pooled`, a published aggregate's attestation, if it covers more than
/// the one held. The pool's room was checked before the publish, so a pool
/// with none left now was filled by gossip in between: the aggregate stays
/// published but unpooled, which is logged, and a retry once room frees up
/// pools it without publishing it again.
fn pool_aggregate(store: &Store, pooled: electra::Attestation, slot: Slot, aggregator: u64) {
    pool_aggregate_into(&mut store.attestation_pool(), pooled, slot, aggregator);
}

/// [`pool_aggregate`] into a pool whose lock the caller holds.
fn pool_aggregate_into(
    pool: &mut ethlambda_storage::pools::AttestationPool,
    pooled: electra::Attestation,
    slot: Slot,
    aggregator: u64,
) {
    if !pool.has_budget_for_aggregate(&pooled) {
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

/// One submitted aggregate's position, the aggregate, its root
/// ([`aggregate_root`]), and its verdict.
type CheckedAggregate = (usize, SignedAggregateAndProof, Root, AggregateVerdict);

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
/// check fails only itself. The ledger is read first, under one lock for the
/// batch, so an aggregate this API already published costs no check, and a
/// different one from the same aggregator for the same target epoch is
/// refused before any.
fn check_aggregates(
    store: &Store,
    ledger: &SubmissionLedger,
    header_fork: ForkName,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Vec<CheckedAggregate>, ApiError> {
    // Gloas's aggregate is its own container (heze keeps it), so the header
    // picks the decoder.
    let aggregates: Vec<SignedAggregateAndProof> = if header_fork.has_payload_envelopes() {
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
    // Every aggregate's root, hashed once here, on the blocking pool, and
    // handed back with its verdict for the claims.
    let roots: Vec<Root> = aggregates.iter().map(aggregate_root).collect();
    // The ledger's record of every aggregate, under one lock.
    let held = ledger.check_all(
        Kind::Aggregate,
        aggregates
            .iter()
            .zip(&roots)
            .map(|(aggregate, root)| {
                let (epoch, _) = aggregate.target();
                (epoch, aggregate.aggregator_index(), *root)
            })
            .collect::<Vec<_>>(),
    );
    // The stateful checks resolve each aggregate's bits to the validators
    // behind them, in two stages, as gossip orders its rules. First every
    // aggregator's selection proof and envelope signature, all verified
    // together (`signatures::settle`); then, only for the aggregates whose
    // aggregator verified, the committee rules and the aggregate's own
    // signature, verified together again. So a forged aggregator costs no
    // committee derivation and no attester key. An aggregate whose stage
    // fails with its signatures unverified is checked again with each
    // signature verified where its rule stands, since one of them may be
    // what fails first: each verdict is the one an aggregate checked alone
    // gets.
    //
    // An aggregator that authenticated carries its vote block's state into
    // the second stage, so the aggregates that pass the cheap checks go
    // through both stages in windows naming at most `MAX_BATCH_STATES` vote
    // blocks each (`state_windows`), one window's states dropped before the
    // next's are read: however many blocks a batch votes for, it holds at
    // most that many states at once.
    let mut verdicts: Vec<Option<AggregateVerdict>> = aggregates.iter().map(|_| None).collect();
    let mut stateful = Vec::new();
    for (position, (aggregate, held)) in aggregates.iter().zip(held).enumerate() {
        let slot = aggregate.slot();
        let aggregator = aggregate.aggregator_index();
        let seen = aggregate::SeenAggregates::new(capacity, capacity);
        verdicts[position] = match held {
            Ok(Reservation::AlreadyPublished) => Some(AggregateVerdict::AlreadyPublished),
            Err(message) => {
                warn!(%slot, aggregator, reason = message, "Refused a submitted aggregate");
                Some(AggregateVerdict::Refused(message))
            }
            Ok(Reservation::Fresh(_)) if !header_matches_slot(store, header_fork, slot) => {
                Some(AggregateVerdict::Refused(
                    "Eth-Consensus-Version does not match the aggregate slot's fork",
                ))
            }
            Ok(Reservation::Fresh(_)) => {
                match aggregate::cheap_checks(&seen, store, aggregate, now_ms) {
                    Ok(()) => {
                        stateful.push(position);
                        None
                    }
                    Err(outcome) => Some(aggregate_verdict(aggregate, Err(outcome))),
                }
            }
        };
    }
    let vote_roots = stateful
        .iter()
        .map(|&position| aggregates[position].data().beacon_block_root);
    for window in state_windows(vote_roots) {
        check_aggregate_window(store, &aggregates, &stateful[window], &mut verdicts);
    }
    Ok(aggregates
        .into_iter()
        .zip(roots)
        .zip(verdicts)
        .enumerate()
        .map(|(index, ((aggregate, root), verdict))| {
            let verdict = verdict.unwrap_or(AggregateVerdict::Refused(
                "the aggregate's checks did not complete",
            ));
            (index, aggregate, root, verdict)
        })
        .collect())
}

/// Both stateful stages of [`check_aggregates`] for the aggregates at
/// `positions`, which passed the cheap checks and vote for at most
/// [`MAX_BATCH_STATES`] blocks. Every state an authenticated aggregator
/// carries is dropped when it returns.
fn check_aggregate_window(
    store: &Store,
    aggregates: &[SignedAggregateAndProof],
    positions: &[usize],
    verdicts: &mut [Option<AggregateVerdict>],
) {
    let mut unverified = Vec::new();
    let mut waiting = Vec::new();
    let mut authenticated = Vec::new();
    for &position in positions {
        let aggregate = &aggregates[position];
        match aggregate::aggregator_checks_unverified(store, aggregate) {
            Ok(held) => {
                unverified.push(held);
                waiting.push(position);
            }
            // The cheap checks passed already, and read only the aggregate
            // and the same clock: checked again with every signature
            // verified where its rule stands, for the exact verdict.
            Err(_) => match aggregate::aggregator_checks(store, aggregate) {
                Ok(verified) => authenticated.push((position, verified)),
                Err(outcome) => {
                    verdicts[position] = Some(aggregate_verdict(aggregate, Err(outcome)));
                }
            },
        }
    }
    for (position, settled) in waiting.into_iter().zip(signatures::settle(unverified)) {
        match settled {
            Ok(verified) => authenticated.push((position, verified)),
            Err(outcome) => {
                verdicts[position] = Some(aggregate_verdict(&aggregates[position], Err(outcome)));
            }
        }
    }
    let mut unverified = Vec::new();
    let mut waiting = Vec::new();
    for (position, verified) in authenticated {
        let aggregate = &aggregates[position];
        match aggregate::committee_checks_unverified(store, &verified, aggregate) {
            Ok(held) => {
                unverified.push(held);
                waiting.push(position);
            }
            Err(_) => {
                verdicts[position] = Some(aggregate_verdict(
                    aggregate,
                    aggregate::committee_checks(store, &verified, aggregate),
                ));
            }
        }
    }
    for (position, settled) in waiting.into_iter().zip(signatures::settle(unverified)) {
        verdicts[position] = Some(aggregate_verdict(&aggregates[position], settled));
    }
}

/// What the checks' answer for `aggregate` makes of it.
fn aggregate_verdict(
    aggregate: &SignedAggregateAndProof,
    checked: Result<Vec<ValidatorIndex>, Outcome>,
) -> AggregateVerdict {
    match checked {
        Ok(attesting_indices) => AggregateVerdict::Valid(attesting_indices),
        Err(outcome) => {
            let slot = aggregate.slot();
            let aggregator = aggregate.aggregator_index();
            warn!(%slot, aggregator, ?outcome, "Refused a submitted aggregate");
            AggregateVerdict::Refused("aggregate failed validation")
        }
    }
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
/// A 503 when the aggregate votes for an optimistic node (see
/// [`voted_node_is_optimistic`]). That node is the one the votes name, which
/// need not be this node's head. Also a 503 on a node run without an
/// execution client (see [`require_execution_client`]), whose blocks all go
/// unvalidated, and while the node is syncing, as the Beacon API lists. A
/// query missing a parameter, or with one that does not parse, is a 400 in
/// the Beacon API's error shape.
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
    Extension(sync_status): Extension<SyncStatusController>,
    admission: Option<Extension<RpcAdmission>>,
    query: Result<Query<AggregateQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Ok(Query(query)) = query else {
        return ApiError::BadRequestDetail(format!(
            "attestation_data_root, slot and committee_index are required: a {HASH_SIZE}-byte hex \
             root and unsigned integers"
        ))
        .into_response();
    };
    // Before anything is aggregated: an `Accept` refusing both encodings can
    // be answered no other way.
    let encoding = match crate::beacon::accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    if let Err(err) = require_execution_client(&engine) {
        return err.into_response();
    }
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    let fork = store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(query.slot));
    if fork == ForkName::Pq {
        return ApiError::BadRequest("PQ has no aggregates: every vote is published on its own")
            .into_response();
    }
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
/// the query, a 503 when the voted node is optimistic.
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
    let data = &aggregate.data;
    if voted_node_is_optimistic(store, fork, data.beacon_block_root, data.index) {
        return Err(ApiError::ServiceUnavailable(
            "the execution payload the attestations vote for has not been validated yet",
        ));
    }
    // The pool holds electra-shaped votes; a gloas or heze slot is served the
    // same vote in gloas's container, whose JSON is the same shape and whose
    // SSZ is gloas's own.
    let gloas = fork.has_payload_envelopes();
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

/// Whether the fork-choice node that votes naming `root` and `index`, at a
/// slot of `fork`, are for rests on a payload the execution client has not
/// validated: an aggregator must not sign over it (`optimistic-sync.md`).
///
/// From gloas `index` is the payload vote: `1` is for the block's FULL node,
/// which rests on the block's own payload alone
/// ([`crate::shared::optimistic::envelope_is_optimistic`]); `0` is for the
/// block itself, which rests on the payload it builds on
/// ([`crate::shared::optimistic::block_is_optimistic`]). Before gloas `index`
/// names a committee, and a block's payload is its own, which the block's
/// flag reads. A vote at the first gloas slots for the last pre-gloas block's
/// payload reads that block's own payload too, through the optimistic set.
fn voted_node_is_optimistic(store: &Store, fork: ForkName, root: Root, index: u64) -> bool {
    if fork >= ForkName::Gloas && index == 1 {
        crate::shared::optimistic::envelope_is_optimistic(store, root)
    } else {
        crate::shared::optimistic::block_is_optimistic(store, root)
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
/// gloas's container, whose JSON has the same shape. From PQ on the answer is
/// the pooled `SingleAttestation`s, each with its own leanXMSS signature. The pool's lock is held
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
            if fork == ForkName::Pq {
                let votes = store.single_attestation_pool().votes();
                let data: Vec<&pq::SingleAttestation> = votes
                    .iter()
                    .map(|vote| &vote.attestation)
                    .filter(|vote| {
                        slot.is_none_or(|slot| slot == vote.data.slot)
                            && committee_index.is_none_or(|index| index == vote.committee_index)
                    })
                    .collect();
                return crate::beacon::to_json_bytes(&Versioned {
                    version: fork.as_str(),
                    data,
                });
            }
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
            // Heze keeps gloas's attestation container.
            if fork.has_payload_envelopes() {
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
    use axum::{
        body::Body,
        http::{Request, header},
    };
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
            ForkName::Heze => Config::mainnet()
                .with_fork_epoch(ForkName::Gloas, 0)
                .with_fork_epoch(ForkName::Heze, 0),
            _ => Config::mainnet(),
        };
        let (probe, _) = crate::test_utils::beacon_store_with_config(state.clone(), config.clone());
        let wall_epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&probe));
        let head_slot = compute_start_slot_at_epoch(wall_epoch) - slots_back;
        match &mut state {
            BeaconState::Fulu(fulu) => fulu.slot = head_slot,
            BeaconState::Gloas(gloas) => gloas.slot = head_slot,
            BeaconState::Heze(heze) => heze.slot = head_slot,
            _ => unreachable!("built as fulu, gloas or heze"),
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
            version: match fork {
                ForkName::Gloas => "gloas",
                ForkName::Heze => "heze",
                _ => "fulu",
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

    #[test]
    fn what_a_submitted_vote_measures() {
        ethlambda_telemetry::pq_events::test_collector::run_alone(
            "beacon::pool::tests::a_submitted_votes_publication_is_recorded",
        );
    }

    /// A BLS fork's vote is measured as PQ's is: one publication for each that
    /// is handed to the network, in a sampled slot, with what the network
    /// answered, or that the network actor was gone. One that fails validation
    /// is never handed over.
    #[tokio::test]
    #[ignore = "installs the process's measurement recorder; `what_a_submitted_vote_measures` runs it"]
    async fn a_submitted_votes_publication_is_recorded() {
        use ethlambda_telemetry::pq_events::{
            self, Role, Selectors, StartParams,
            test_collector::{self, Collector},
        };
        use std::{sync::atomic::Ordering, time::Duration};

        let fixture = fixture();
        let slots_per_epoch = ethlambda_types::beacon::preset::slots_per_epoch();
        let collector = Collector::start().await;
        let selectors = Selectors {
            cl_attestation: true,
            ..Selectors::default()
        };
        let params = StartParams {
            slots_per_epoch,
            attestation_slots: Some(vec![fixture.state.slot() % slots_per_epoch]),
            ..test_collector::params(Role::BeaconNode, selectors, [1, 2, 3, 4])
        };
        pq_events::start(collector.config(&params)).unwrap();

        let votes = [0, 1].map(|position| attestation(&fixture, 0, position));
        let mut forged = attestation(&fixture, 0, 1);
        forged.signature = Default::default();
        let (status, _) = submit(&fixture, &[votes[0].clone(), forged]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "the forged one");
        fixture.network.stopped.store(true, Ordering::Relaxed);
        let (status, _) = submit(&fixture, std::slice::from_ref(&votes[1])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        pq_events::shutdown(Duration::from_secs(5)).await;

        collector.dump("bls-votes");
        let records = collector.records();
        let publications: Vec<_> = records
            .iter()
            .filter(|record| record.event_name == "eth.cl.object_publication")
            .map(|record| &record.data)
            .collect();
        assert_eq!(publications.len(), 2);
        for ((data, vote), [stage, reason]) in publications
            .iter()
            .zip(&votes)
            .zip([["network", "no_peers"], ["local", "shutdown"]])
        {
            let object = &data["object"];
            assert_eq!(data["object_kind"], "single_attestation");
            assert_eq!(object["attester_index"], vote.attester_index.to_string());
            assert_eq!(
                object["signed_vote_root"],
                format!("0x{}", hex::encode(vote.hash_tree_root().0))
            );
            assert_eq!(data["result"]["stage"], stage);
            assert_eq!(data["result"]["outcome"], "failed");
            assert_eq!(data["result"]["reason"], reason);
        }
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

    /// `attestation` with its data's source moved and signed again by its
    /// attester: a different, equally valid vote for the same target epoch.
    fn another_vote_of(fixture: &Fixture, attestation: &SingleAttestation) -> SingleAttestation {
        let mut other = attestation.clone();
        other.data.source.epoch += 1;
        let domain = get_domain_from_schedule(
            &fixture.store.config(),
            &fixture.state,
            DOMAIN_BEACON_ATTESTER,
            other.data.target.epoch,
        );
        let signing_root = compute_signing_root(other.data.hash_tree_root(), domain);
        other.signature = sign_for(other.attester_index as usize, signing_root);
        other
    }

    /// The batch's signatures are verified together, and each failure is
    /// still named exactly, at its own index: a forged signature among valid
    /// ones, one that does not even decode, and one on an attestation that
    /// would fail a later rule too (an attester outside its committee),
    /// which reports its signature, the rule it fails first, as one
    /// attestation at a time does. The valid ones are published and pooled.
    #[tokio::test]
    async fn a_batch_names_each_bad_signature_exactly() {
        let fixture = fixture();
        let good = attestation(&fixture, 0, 0);
        let other = attestation(&fixture, 0, 1);
        let mut forged = other.clone();
        forged.signature = good.signature;
        let mut undecodable = other.clone();
        undecodable.signature = Default::default();
        let committee = get_beacon_committee(&fixture.state, good.data.slot, 0).unwrap();
        let outsider = (0..64u64)
            .find(|index| !committee.contains(index))
            .expect("a 64-validator epoch spreads validators over several slots");
        let mut forged_outsider = good.clone();
        forged_outsider.attester_index = outsider;

        let (status, json) = submit(
            &fixture,
            &[forged, good.clone(), undecodable, forged_outsider],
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
        let invalid = "invalid signature".to_owned();
        assert_eq!(
            failures,
            [(0, invalid.clone()), (2, invalid.clone()), (3, invalid)]
        );
        let published: Vec<SingleAttestation> = fixture
            .network
            .published
            .lock()
            .unwrap()
            .iter()
            .map(|(_, attestation)| attestation.clone())
            .collect();
        assert_eq!(published, std::slice::from_ref(&good));
        assert!(fixture.store.attestation_pool().holds_vote(&good));
        assert!(
            fixture
                .store
                .observed_liveness()
                .is_live(good.data.target.epoch, good.attester_index)
        );

        // The failures held nothing: the attester's own vote goes out next.
        let (status, _) = submit(&fixture, std::slice::from_ref(&other)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fixture.network.published.lock().unwrap().len(), 2);
    }

    /// Two votes from one attester for one target epoch in one request are
    /// judged in request order, as one request each would be: the identical
    /// one again is a success that publishes nothing, a different one is
    /// refused, and only the first goes out.
    #[tokio::test]
    async fn a_request_repeating_an_attester_is_judged_in_order() {
        let fixture = fixture();
        let first = attestation(&fixture, 0, 0);
        let different = another_vote_of(&fixture, &first);
        let (status, json) = submit(&fixture, &[first.clone(), first.clone(), different]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["failures"].as_array().unwrap().len(), 1);
        assert_eq!(json["failures"][0]["index"], 2);
        assert_eq!(
            json["failures"][0]["message"],
            "the validator already attested to this target epoch"
        );
        let published = fixture.network.published.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].1, first);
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
            .layer(Extension(engine))
            .layer(Extension(SyncStatusController::default()));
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

    /// From gloas `data.index` is the payload vote, so an aggregate is refused
    /// by the node its votes are for: index `1` by the voted block's own
    /// payload alone, index `0` by the payload the block builds on.
    #[tokio::test]
    async fn a_gloas_aggregate_is_refused_by_the_node_its_votes_are_for() {
        use ethlambda_types::beacon::fork_choice::PayloadStatusEnum;
        let fixture = fixture_at(ForkName::Gloas, 3);
        let head_slot = fixture.state.slot();
        let block_slot = head_slot + 1;
        let block = crate::test_utils::gloas_beacon_block(
            block_slot,
            fixture.head_root,
            Root::repeat_byte(1),
            Root::repeat_byte(2),
        );
        let block_root = block.message_hash_tree_root();
        // The store is a handle: this clone shares the fixture's pools and
        // verdicts.
        let mut store = fixture.store.clone();
        store
            .insert_signed_block(block_root, block)
            .expect("insert gloas block");
        // As in `a_gloas_vote_for_a_payload_never_seen_is_refused`.
        let mut post = fixture.state.clone();
        *post.slot_mut() = block_slot;
        post.latest_block_header_mut().slot = block_slot;
        post.latest_block_header_mut().parent_root = fixture.head_root;
        store
            .insert_state(block_root, post)
            .expect("insert the block's state");
        // Its envelope verified and its payload `VALID`, so a vote for the
        // payload is pooled.
        store.insert_verified_payload(
            block_slot,
            &crate::test_utils::gloas_envelope(block_root, block_slot).into(),
        );
        store.insert_beacon_block_payload_status(block_root, block_slot, PayloadStatusEnum::Valid);
        let slot = head_slot + 3;
        let roots = (block_root, block_root);
        let block_vote = attestation_for(&fixture, slot, roots, 0, 0, 0);
        let payload_vote = attestation_for(&fixture, slot, roots, 1, 0, 1);
        let (status, json) = submit(&fixture, &[block_vote.clone(), payload_vote.clone()]).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let ask = |vote: &SingleAttestation| {
            let (fixture, root) = (&fixture, vote.data.hash_tree_root());
            async move { get_aggregate(fixture, root, slot, 0).await.0 }
        };
        assert_eq!(ask(&payload_vote).await, StatusCode::OK);
        assert_eq!(ask(&block_vote).await, StatusCode::OK);

        // The block's own payload `SYNCING`: the vote for it is refused, the
        // vote for the block, which rests on its parent's payload, is not.
        store.insert_beacon_block_payload_status(
            block_root,
            block_slot,
            PayloadStatusEnum::Syncing,
        );
        assert_eq!(ask(&payload_vote).await, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(ask(&block_vote).await, StatusCode::OK);

        // Its own `VALID`, and the payload it builds on, the pre-gloas head's,
        // unvalidated: the other way round.
        store.insert_beacon_block_payload_status(block_root, block_slot, PayloadStatusEnum::Valid);
        store.insert_beacon_optimistic_root(fixture.head_root, head_slot);
        assert_eq!(ask(&payload_vote).await, StatusCode::OK);
        assert_eq!(ask(&block_vote).await, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// An aggregate is a `503` while the node is syncing, as the Beacon API
    /// lists, and served once it is synced.
    #[tokio::test]
    async fn an_aggregate_is_a_503_while_syncing() {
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
        for (sync, expected) in [
            (SyncStatus::Syncing, StatusCode::SERVICE_UNAVAILABLE),
            (SyncStatus::Synced, StatusCode::OK),
        ] {
            let response = routes()
                .with_state(fixture.store.clone())
                .layer(Extension(idle_engine()))
                .layer(Extension(SyncStatusController::new(sync)))
                .oneshot(Request::get(uri.as_str()).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{sync:?}");
        }
    }

    /// The aggregate endpoint's raw answer to `uri` with `accept`.
    async fn get_aggregate_raw(
        fixture: &Fixture,
        uri: &str,
        accept: Option<&str>,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(Extension(idle_engine()))
            .layer(Extension(SyncStatusController::default()));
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
            .layer(Extension(SyncStatusController::default()))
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

    /// The batch's signatures, three per aggregate, are verified together,
    /// and each forgery is still refused alone at its own index: a forged
    /// envelope signature and a forged aggregate signature beside a valid
    /// aggregate leave the valid one published, with its aggregator and
    /// attesters marked live, and nothing else.
    #[tokio::test]
    async fn a_batch_of_aggregates_refuses_each_forgery_alone() {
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

        let valid = signed_aggregate(&fixture, committee[1], aggregate.clone());
        let mut forged_envelope = signed_aggregate(&fixture, committee[0], aggregate.clone());
        forged_envelope.signature = valid.signature;
        let mut wrong_signature = aggregate.clone();
        wrong_signature.signature = votes[0].signature;
        let forged_aggregate = signed_aggregate(&fixture, committee[0], wrong_signature);

        let (status, json) = submit_aggregates(
            &fixture,
            &[forged_envelope, valid.clone(), forged_aggregate],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let indices: Vec<u64> = json["failures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|failure| failure["index"].as_u64().unwrap())
            .collect();
        assert_eq!(indices, [0, 2]);
        let published = fixture.network.aggregates.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, SignedAggregateAndProof::Electra(valid));
        let epoch = aggregate.data.target.epoch;
        for validator in &committee {
            assert!(fixture.store.observed_liveness().is_live(epoch, *validator));
        }
    }

    /// A batch of aggregates voting for more blocks than one window holds is
    /// judged window by window, each aggregate exactly as it would be alone:
    /// those voting for unknown blocks and the one failing a cheap check are
    /// refused at their own positions, and the two valid aggregates, one in
    /// each window, are both published.
    #[tokio::test]
    async fn a_batch_of_aggregates_voting_for_many_blocks_is_judged_window_by_window() {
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
        let first = signed_aggregate(&fixture, committee[0], aggregate.clone());
        let second = signed_aggregate(&fixture, committee[1], aggregate.clone());
        let unknown = |byte: u8| {
            let mut voting_elsewhere = aggregate.clone();
            voting_elsewhere.data.beacon_block_root = Root::from([byte; 32]);
            signed_aggregate(&fixture, 32 + u64::from(byte), voting_elsewhere)
        };
        let mut nonzero_index = aggregate.clone();
        nonzero_index.data.index = 1;
        let cheap_failure = signed_aggregate(&fixture, 48, nonzero_index);
        let batch = [
            unknown(1),
            unknown(2),
            first.clone(),
            unknown(3),
            cheap_failure,
            unknown(4),
            unknown(5),
            unknown(6),
            second.clone(),
        ];
        let stateful_roots = batch
            .iter()
            .enumerate()
            .filter(|(position, _)| *position != 4)
            .map(|(_, signed)| signed.message.aggregate.data.beacon_block_root);
        assert_eq!(state_windows(stateful_roots).len(), 2, "two windows");

        let (status, json) = submit_aggregates(&fixture, &batch).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let refused: Vec<u64> = failure_list(&json)
            .into_iter()
            .map(|(index, _)| index)
            .collect();
        assert_eq!(refused, vec![0, 1, 3, 4, 5, 6, 7]);
        let published: Vec<SignedAggregateAndProof> = fixture
            .network
            .aggregates
            .lock()
            .unwrap()
            .iter()
            .map(|(aggregate, _)| aggregate.clone())
            .collect();
        assert_eq!(
            published,
            vec![
                SignedAggregateAndProof::Electra(first),
                SignedAggregateAndProof::Electra(second),
            ]
        );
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

    /// Each failure of a batch response as `(index, message)`.
    fn failure_list(json: &serde_json::Value) -> Vec<(u64, String)> {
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

    /// Every attestation published so far, in order.
    fn published_votes(fixture: &Fixture) -> Vec<SingleAttestation> {
        fixture
            .network
            .published
            .lock()
            .unwrap()
            .iter()
            .map(|(_, attestation)| attestation.clone())
            .collect()
    }

    /// An attestation pool with room for exactly one data and committee
    /// entry, the size `vote`'s takes.
    fn one_entry_pool(
        fixture: &Fixture,
        vote: &SingleAttestation,
    ) -> ethlambda_storage::pools::AttestationPool {
        use ethlambda_storage::pools::AttestationPool;
        let committee_len =
            get_beacon_committee(&fixture.state, vote.data.slot, vote.committee_index)
                .unwrap()
                .len();
        let mut probe = AttestationPool::default();
        assert!(probe.insert(vote, 0, committee_len));
        AttestationPool::with_byte_budget(probe.bytes())
    }

    /// A router keeping `ledger` between requests, as the served API does.
    fn app_with_ledger(fixture: &Fixture, ledger: &SubmissionLedger) -> Router {
        let network: RpcToP2PRef = fixture.network.clone();
        routes()
            .with_state(fixture.store.clone())
            .layer(Extension(network))
            .layer(Extension(ledger.clone()))
    }

    /// A request's votes settle strictly in request order, so the pool's last
    /// room goes to the earlier vote, as with one vote at a time: the
    /// attester's first vote fails to publish (its key given back), its second
    /// vote for the epoch, repeating the key, goes out and takes the room,
    /// and only then is a later attester's vote, for other data, refused for
    /// the full pool. Settled out of order, the later vote took the room and
    /// the repeat was the one refused.
    #[tokio::test]
    async fn a_repeated_attester_settles_before_the_votes_after_it_near_a_full_pool() {
        let fixture = fixture();
        let first = attestation(&fixture, 0, 0);
        let again = another_vote_of(&fixture, &first);
        let later = attestation(&fixture, 0, 1);
        assert_ne!(again.data, later.data, "two pool entries");
        *fixture.store.attestation_pool() = one_entry_pool(&fixture, &first);
        fixture
            .network
            .fail_next_publishes
            .store(1, std::sync::atomic::Ordering::Relaxed);
        let app = ledgered_app(&fixture, None);

        let votes = [first, again.clone(), later.clone()];
        let (status, json) = submit_through(&app, &votes, fixture.version).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(
            failure_list(&json),
            [
                (0, "the network actor is not running".to_owned()),
                (2, POOL_FULL.to_owned())
            ]
        );
        assert_eq!(published_votes(&fixture), std::slice::from_ref(&again));
        assert!(fixture.store.attestation_pool().holds_vote(&again));
        assert!(!fixture.store.attestation_pool().holds_vote(&later));
    }

    /// A vote whose identical copy another request has in flight settles
    /// before anything after it in its request: nothing behind it goes out
    /// while it waits, and once the other request gives its claim back (its
    /// publish failed) the vote takes the pool's last room, and the later
    /// vote is the one refused, as with one vote at a time.
    #[tokio::test]
    async fn a_vote_in_flight_elsewhere_settles_before_the_votes_after_it() {
        let fixture = fixture();
        let first = attestation(&fixture, 0, 0);
        let later = another_vote_of(&fixture, &attestation(&fixture, 0, 1));
        assert_ne!(first.data, later.data, "two pool entries");
        *fixture.store.attestation_pool() = one_entry_pool(&fixture, &first);
        let ledger = SubmissionLedger::default();
        let app = app_with_ledger(&fixture, &ledger);
        let elsewhere = match ledger
            .claim(
                Kind::Attestation,
                first.data.target.epoch,
                first.attester_index,
                first.data.hash_tree_root(),
            )
            .await
        {
            Ok(Reservation::Fresh(Some(claim))) => claim,
            other => panic!("expected a fresh claim, got {other:?}"),
        };

        let request = {
            let votes = [first.clone(), later.clone()];
            let version = fixture.version;
            tokio::spawn(async move { submit_through(&app, &votes, version).await })
        };
        // Long enough for the request's checks to finish and its first vote
        // to wait on the claim, well within the claim's own wait bound.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(
            published_votes(&fixture).is_empty(),
            "nothing after the waiting vote went out"
        );
        drop(elsewhere);

        let (status, json) = request.await.unwrap();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(failure_list(&json), [(1, POOL_FULL.to_owned())]);
        assert_eq!(published_votes(&fixture), std::slice::from_ref(&first));
        assert!(fixture.store.attestation_pool().holds_vote(&first));
    }

    /// Near the ledger's bound, the claim of a vote whose publish failed is
    /// room for the next vote of the same request: the later vote is
    /// published, never refused as one too many while the earlier one held
    /// the room it then gave back.
    #[tokio::test]
    async fn a_failed_publish_near_the_ledgers_bound_leaves_room_for_the_next_vote() {
        let fixture = fixture();
        let first = attestation(&fixture, 0, 0);
        let second = attestation(&fixture, 0, 1);
        let ledger = SubmissionLedger::default();
        let room = ledger.room_for_test(Kind::Attestation);
        ledger.fill_for_test(
            Kind::Attestation,
            first.data.target.epoch,
            1_000_000,
            room - 1,
        );
        fixture
            .network
            .fail_next_publishes
            .store(1, std::sync::atomic::Ordering::Relaxed);
        let app = app_with_ledger(&fixture, &ledger);

        let votes = [first, second.clone()];
        let (status, json) = submit_through(&app, &votes, fixture.version).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(
            failure_list(&json),
            [(0, "the network actor is not running".to_owned())]
        );
        assert_eq!(published_votes(&fixture), std::slice::from_ref(&second));
        assert_eq!(
            ledger.room_for_test(Kind::Attestation),
            0,
            "the later vote took the last room"
        );
    }

    /// A full ledger refuses every vote of a batch, a repeated attester in
    /// the middle included, each with the ledger's refusal and in request
    /// order: each run's first claim is the one-at-a-time path's, and the
    /// rest of the run follows it without the batch's keys taken again.
    #[tokio::test]
    async fn a_full_ledger_refuses_a_whole_batch_in_request_order() {
        const TOO_MANY: &str = "the node is handling too many attestations; retry later";
        let fixture = fixture();
        let first = attestation(&fixture, 0, 0);
        let second = attestation(&fixture, 0, 1);
        let ledger = SubmissionLedger::default();
        let room = ledger.room_for_test(Kind::Attestation);
        ledger.fill_for_test(Kind::Attestation, first.data.target.epoch, 1_000_000, room);
        let app = app_with_ledger(&fixture, &ledger);

        let votes = [first.clone(), second.clone(), first, second];
        let (status, json) = submit_through(&app, &votes, fixture.version).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let expected: Vec<_> = (0..votes.len() as u64)
            .map(|index| (index, TOO_MANY.to_owned()))
            .collect();
        assert_eq!(failure_list(&json), expected);
        assert!(published_votes(&fixture).is_empty(), "nothing went out");
        assert_eq!(ledger.room_for_test(Kind::Attestation), 0);
    }

    /// [`a_failed_publish_near_the_ledgers_bound_leaves_room_for_the_next_vote`]
    /// for aggregates: two aggregators' aggregates near the ledger's bound,
    /// the first failing to publish, and the second published.
    #[tokio::test]
    async fn a_failed_aggregate_publish_near_the_ledgers_bound_leaves_room_for_the_next() {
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
        let first = signed_aggregate(&fixture, committee[0], aggregate.clone());
        let second = signed_aggregate(&fixture, committee[1], aggregate.clone());
        let ledger = SubmissionLedger::default();
        let room = ledger.room_for_test(Kind::Aggregate);
        ledger.fill_for_test(
            Kind::Aggregate,
            aggregate.data.target.epoch,
            1_000_000,
            room - 1,
        );
        fixture
            .network
            .fail_next_publishes
            .store(1, std::sync::atomic::Ordering::Relaxed);

        let (status, json) =
            submit_aggregates_to(&fixture, &ledger, &[first, second.clone()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(
            failure_list(&json),
            [(0, "the network actor is not running".to_owned())]
        );
        let published = fixture.network.aggregates.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, SignedAggregateAndProof::Electra(second));
        assert_eq!(ledger.room_for_test(Kind::Aggregate), 0);
    }

    /// Whether the store's committee cache already held `epoch`'s committees
    /// as the fixture's state names them. Probing fills it, so ask once per
    /// fixture.
    fn committees_were_derived(fixture: &Fixture, epoch: u64) -> bool {
        use ethlambda_state_transition::beacon::helpers::accessors::{
            build_epoch_committees, get_block_root_at_slot,
        };
        use ethlambda_storage::{Lookup, ShufflingKey};
        let decision_slot = compute_start_slot_at_epoch(epoch.saturating_sub(1)).saturating_sub(1);
        let key = ShufflingKey {
            epoch,
            decision_root: get_block_root_at_slot(&fixture.state, decision_slot).unwrap(),
            attesting_set: false,
        };
        let (_, lookup) = fixture
            .store
            .committee_cache()
            .get_or_init(key, || build_epoch_committees(&fixture.state, epoch));
        lookup == Lookup::Hit
    }

    /// An aggregate of the fixture's whole first committee, built by hand
    /// rather than through the pool, so building it derives no committee
    /// through the store; its signature is the first vote's, valid for no
    /// aggregate of two.
    fn unpooled_aggregate(fixture: &Fixture) -> electra::Attestation {
        use ethlambda_types::beacon::containers::electra::{AggregationBits, CommitteeBits};
        let slot = fixture.state.slot();
        let committee = get_beacon_committee(&fixture.state, slot, 0).unwrap();
        let first = attestation(fixture, 0, 0);
        let mut aggregation_bits = AggregationBits::with_length(committee.len()).unwrap();
        for position in 0..committee.len() {
            aggregation_bits.set(position, true).unwrap();
        }
        let mut committee_bits = CommitteeBits::default();
        committee_bits.set(0, true).unwrap();
        electra::Attestation {
            aggregation_bits,
            data: first.data,
            signature: first.signature,
            committee_bits,
        }
    }

    /// An aggregator that does not authenticate itself (a selection proof,
    /// or an envelope signature, that does not verify) is refused on its
    /// signatures alone: no committee is derived for it and no attester key
    /// read, as gossip's order of rules has it. The control, an aggregator
    /// that does authenticate itself with an aggregate signature that does
    /// not verify, is refused only after its committee was derived.
    #[tokio::test]
    async fn an_unauthenticated_aggregator_is_refused_before_any_committee_is_derived() {
        for forge in ["selection proof", "envelope signature"] {
            let forging = fixture();
            let aggregate = unpooled_aggregate(&forging);
            let epoch = aggregate.data.target.epoch;
            let committee = get_beacon_committee(&forging.state, aggregate.data.slot, 0).unwrap();
            let mut forged = signed_aggregate(&forging, committee[0], aggregate);
            match forge {
                "selection proof" => {
                    forged.message.selection_proof = forged.signature;
                }
                _ => forged.signature = forged.message.selection_proof,
            }
            let (status, json) = submit_aggregates(&forging, &[forged]).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{forge}: {json}");
            assert_eq!(json["failures"][0]["index"], 0, "{forge}");
            assert!(forging.network.aggregates.lock().unwrap().is_empty());
            assert!(
                !committees_were_derived(&forging, epoch),
                "{forge}: refused before any committee was derived"
            );
        }

        let control = fixture();
        let aggregate = unpooled_aggregate(&control);
        let epoch = aggregate.data.target.epoch;
        let committee = get_beacon_committee(&control.state, aggregate.data.slot, 0).unwrap();
        let authenticated = signed_aggregate(&control, committee[0], aggregate);
        let (status, json) = submit_aggregates(&control, &[authenticated]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert!(control.network.aggregates.lock().unwrap().is_empty());
        assert!(
            committees_were_derived(&control, epoch),
            "an authenticated aggregator reaches the committee rules"
        );
    }

    /// An attestation whose signature does not verify is refused on it
    /// alone, before any committee is derived for it; one whose signature
    /// verifies reaches the committee rules.
    #[tokio::test]
    async fn an_unauthenticated_attestation_is_refused_before_any_committee_is_derived() {
        let forging = fixture();
        let mut forged = attestation(&forging, 0, 0);
        forged.signature = attestation(&forging, 0, 1).signature;
        let epoch = forged.data.target.epoch;
        let (status, json) = submit(&forging, &[forged]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["failures"][0]["message"], "invalid signature");
        assert!(!committees_were_derived(&forging, epoch));

        let control = fixture();
        let valid = attestation(&control, 0, 0);
        let (status, _) = submit(&control, &[valid]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(committees_were_derived(&control, epoch));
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

    /// Heze keeps gloas's vote containers and rules, so a heze slot's votes
    /// go through under the heze header, or the gloas one (the two name the
    /// same container), and not under an older fork's.
    #[tokio::test]
    async fn a_heze_vote_is_published_under_the_heze_header() {
        let fixture = fixture_at(ForkName::Heze, 0);
        let vote = attestation(&fixture, 0, 0);
        let (status, json) = submit(&fixture, std::slice::from_ref(&vote)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(fixture.network.published.lock().unwrap().len(), 1);

        let fixture = fixture_at(ForkName::Heze, 0);
        let vote = attestation(&fixture, 0, 0);
        let (status, json) = submit_as(&fixture, std::slice::from_ref(&vote), "gloas").await;
        assert_eq!(status, StatusCode::OK, "{json}");

        let fixture = fixture_at(ForkName::Heze, 0);
        let vote = attestation(&fixture, 0, 0);
        let (status, json) = submit_as(&fixture, std::slice::from_ref(&vote), "fulu").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["failures"][0]["message"],
            "Eth-Consensus-Version does not match the attestation slot's fork"
        );
        assert!(fixture.network.published.lock().unwrap().is_empty());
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

    /// However many blocks a batch votes for, its windows name at most
    /// `MAX_BATCH_STATES` of them each, keep the request order, and cover
    /// every position exactly once; an honest batch, voting for the head
    /// and its parent, is one window.
    #[test]
    fn a_batch_is_checked_in_windows_of_at_most_four_voted_blocks() {
        let root = |byte: u8| Root::from([byte; 32]);
        assert!(state_windows(Vec::<Root>::new()).is_empty());
        let honest: Vec<Root> = (0..64u8).map(|i| root(i % 2)).collect();
        assert_eq!(state_windows(honest), vec![0..64]);
        let named: Vec<Root> = [1, 2, 1, 3, 4, 4, 5, 1, 6, 7, 8, 9, 9].map(root).to_vec();
        assert_eq!(state_windows(named), vec![0..6, 6..10, 10..13]);

        let every_vote_distinct: Vec<Root> = (0..=200u8).map(root).collect();
        let windows = state_windows(every_vote_distinct.clone());
        let mut next = 0;
        for window in windows {
            assert_eq!(window.start, next, "contiguous, in request order");
            assert!(!window.is_empty());
            let distinct: std::collections::HashSet<_> =
                every_vote_distinct[window.clone()].iter().collect();
            assert!(distinct.len() <= MAX_BATCH_STATES, "{window:?}");
            next = window.end;
        }
        assert_eq!(next, every_vote_distinct.len(), "every position covered");
    }

    /// Fed more distinct blocks than `MAX_BATCH_STATES`, the cache never
    /// holds more than that many, evicts the oldest first, and releases what
    /// it evicts; holding a block again replaces its entry and evicts
    /// nothing.
    #[test]
    fn the_batch_state_cache_never_holds_more_than_four_states() {
        let root = |byte: u8| Root::from([byte; 32]);
        let state = Arc::new(());
        let mut cache = BatchStateCache::new();
        for byte in 0..10u8 {
            cache.insert(root(byte), Arc::clone(&state));
            assert!(cache.len() <= MAX_BATCH_STATES);
            assert!(
                Arc::strong_count(&state) - 1 <= MAX_BATCH_STATES,
                "an evicted state is released"
            );
        }
        assert_eq!(cache.len(), MAX_BATCH_STATES);
        assert!(cache.get(&root(5)).is_none(), "the oldest went first");
        for byte in 6..10u8 {
            assert!(cache.get(&root(byte)).is_some());
        }
        cache.insert(root(6), Arc::clone(&state));
        assert_eq!(cache.len(), MAX_BATCH_STATES);
        assert!(cache.get(&root(9)).is_some(), "a repeat evicts nothing");
    }

    /// A batch voting for more blocks than one window holds is judged window
    /// by window, each vote exactly as it would be alone: the votes for
    /// unknown blocks are refused at their own positions, and the valid
    /// votes, one in each window, are both published.
    #[tokio::test]
    async fn a_batch_voting_for_many_blocks_is_judged_window_by_window() {
        let fixture = fixture();
        let first = attestation(&fixture, 0, 0);
        let second = attestation(&fixture, 0, 1);
        let unknown = |byte: u8| {
            let mut vote = first.clone();
            vote.data.beacon_block_root = Root::from([byte; 32]);
            vote.attester_index = 32 + u64::from(byte);
            vote
        };
        let batch = [
            unknown(1),
            unknown(2),
            first.clone(),
            unknown(3),
            unknown(4),
            unknown(5),
            unknown(6),
            second.clone(),
        ];
        let roots = batch.iter().map(|vote| vote.data.beacon_block_root);
        assert_eq!(state_windows(roots).len(), 2, "two windows");

        let (status, json) = submit(&fixture, &batch).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let refused: Vec<u64> = failure_list(&json)
            .into_iter()
            .map(|(index, message)| {
                assert_eq!(message, "the voted block is unknown to this node");
                index
            })
            .collect();
        assert_eq!(refused, vec![0, 1, 3, 4, 5, 6]);
        assert_eq!(published_votes(&fixture), vec![first, second]);
    }
}
