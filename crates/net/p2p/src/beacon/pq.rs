//! Gossip on a PQ fork digest's topics whose container the fork reshapes:
//! decode by the topic's digest, the cheap rules inline, and the stateful ones
//! on a blocking thread. The rules are
//! `ethlambda_state_transition::beacon::gossip::pq`'s, and the bid and
//! preference rules gloas's own through their fork traits.
//!
//! An accepted message is relayed and recorded in the seen caches the other
//! forks' messages share (and its bid or preferences in the PQ builder
//! market). The chain actor then takes what fork choice reads: an aggregate's
//! vote and attesting indices, a payload attestation message, and an envelope
//! (queued ones too, as for gloas). Blocks and data column sidecars take the
//! shared path.

use std::time::{Duration, Instant};

use std::time::Instant as StdInstant;

use ethlambda_network_api::{AggregateArrival, BlockArrival};
use ethlambda_state_transition::beacon::builder_market::SharedPqBuilderMarket;
use ethlambda_state_transition::beacon::gossip::{self, IgnoreReason, Outcome};
use ethlambda_state_transition::beacon::helpers::pq::get_committee_indices;
use ethlambda_storage::{Store, pools::PooledPqAggregate};
use ethlambda_types::beacon::containers::{SignedExecutionPayloadEnvelope, pq};
use ethlambda_types::beacon::primitives::{Slot, ValidatorIndex};
use ethlambda_types::chain_config::ChainConfig;
use ethlambda_types::time::unix_now_ms;
use tracing::{debug, trace, warn};

use crate::beacon::decode::{self as beacon_decode, PqGossip};
use crate::beacon::topics as beacon_topics;
use crate::beacon::verdict::{Dispatch, Validated};
use crate::{P2PServer, metrics};

/// A PQ message whose stateful checks run on a blocking thread. The one
/// [`Validated`] variant for every PQ topic, so the shared variants, which
/// the chain actor, the pools and the event stream read, carry no PQ shape.
pub(crate) enum PqValidated {
    Aggregate {
        signed: Box<pq::SignedAggregateAndProof>,
        /// Filled in by [`Self::stateful_checks`] on `Accept`, in committee
        /// order: the order the proof pairs their signatures with keys in.
        attesting_indices: Vec<ValidatorIndex>,
        topic: String,
        pq_aggregate_id: Option<String>,
    },
    Attestation {
        attestation: Box<pq::SingleAttestation>,
        subnet_id: u64,
    },
    ProposerSlashing(Box<pq::ProposerSlashing>),
    AttesterSlashing {
        slashing: Box<pq::AttesterSlashing>,
        /// The validators fork choice is to stop counting. Filled in by
        /// [`Self::stateful_checks`] on `Accept`, and empty when the
        /// slashing does not hold on the justified state.
        equivocators: Vec<ValidatorIndex>,
    },
    PayloadAttestation(Box<pq::PayloadAttestationMessage>),
    /// Carries the market because the stateful checks receive only the store.
    ExecutionPayloadBid {
        bid: Box<pq::SignedExecutionPayloadBid>,
        market: SharedPqBuilderMarket,
    },
    ProposerPreferences(Box<pq::SignedProposerPreferences>),
    Envelope(Box<pq::SignedExecutionPayloadEnvelope>),
}

impl PqValidated {
    pub(crate) fn pq_aggregate_id(&self) -> Option<&str> {
        match self {
            Self::Aggregate {
                pq_aggregate_id, ..
            } => pq_aggregate_id.as_deref(),
            _ => None,
        }
    }

    pub(crate) fn on_not_forwarded(&self, outcome: Outcome) {
        if let Self::Aggregate {
            pq_aggregate_id: Some(gid),
            ..
        } = self
        {
            let (validation_outcome, reason) = map_pq_outcome(outcome);
            ethlambda_telemetry::pq_events::gossip::validation_failed(
                gid,
                validation_outcome,
                reason,
            );
        }
    }

    pub(crate) fn stateful_checks(&mut self, store: &Store) -> Outcome {
        match self {
            Self::Aggregate {
                signed,
                attesting_indices,
                pq_aggregate_id,
                ..
            } => {
                let _scope = pq_aggregate_id
                    .as_deref()
                    .and_then(ethlambda_telemetry::pq_events::gossip::started);
                let result = gossip::pq::aggregate_stateful_checks(store, signed);
                if let Some(gid) = pq_aggregate_id.as_deref() {
                    ethlambda_telemetry::pq_events::gossip::finished(gid);
                }
                match result {
                    Ok(indices) => {
                        *attesting_indices = indices;
                        Outcome::Accept
                    }
                    Err(outcome) => outcome,
                }
            }
            Self::Attestation {
                attestation,
                subnet_id,
            } => gossip::pq::attestation_stateful_checks(store, attestation, *subnet_id),
            Self::ProposerSlashing(slashing) => {
                gossip::pq::proposer_slashing_stateful_checks(store, slashing)
            }
            Self::AttesterSlashing {
                slashing,
                equivocators,
            } => {
                let (outcome, convicted) = gossip::pq::attester_slashing_verdict(store, slashing);
                *equivocators = convicted;
                outcome
            }
            Self::PayloadAttestation(message) => {
                gossip::pq::payload_attestation_stateful_checks(store, message)
            }
            Self::ExecutionPayloadBid { bid, market } => {
                gossip::execution_payload_bid::stateful_checks(store, &**market, &**bid)
            }
            Self::ProposerPreferences(preferences) => {
                gossip::proposer_preferences::stateful_checks(store, &**preferences)
            }
            Self::Envelope(envelope) => gossip::pq::envelope_stateful_checks(store, envelope),
        }
    }

    /// Record this message as the first valid one for its key, in the seen
    /// caches the other forks' messages of its topic share. `false` when
    /// another verdict recorded one first.
    pub(crate) fn record_seen(&self, server: &mut P2PServer) -> bool {
        match self {
            Self::Aggregate { signed, .. } => {
                let Some(key) = gossip::pq::aggregate_key(signed) else {
                    return false;
                };
                let bits = gossip::pq::aggregation_bits(signed);
                let mut seen = server
                    .seen_aggregates
                    .write()
                    .expect("seen aggregates lock poisoned");
                seen.record_parts(&key, &bits)
            }
            Self::Attestation { attestation, .. } => server
                .seen_attestations
                .record_key(attestation.data.target.epoch, attestation.attester_index),
            Self::ProposerSlashing(slashing) => server
                .seen_operations
                .record_proposer_slashing(slashing.signed_header_1.message.proposer_index),
            Self::AttesterSlashing { slashing, .. } => server
                .seen_operations
                .record_attester_slashing(&gossip::pq::slashed_indices(slashing)),
            Self::PayloadAttestation(message) => server
                .seen_payload_attestations
                .record(message.data.slot, message.validator_index),
            Self::ExecutionPayloadBid { bid, .. } => {
                server.pq_builder_market.record_bid((**bid).clone())
            }
            Self::ProposerPreferences(preferences) => server.pq_builder_market.record_preferences(
                (**preferences).clone(),
                crate::wall_clock_slot(&server.store),
            ),
            Self::Envelope(envelope) => {
                let recorded = server.seen_envelopes.record(
                    envelope.message.beacon_block_root,
                    envelope.message.builder_index,
                );
                if recorded {
                    // A PQ bid's parent payload is known once its envelope
                    // passed gossip, as a gloas bid's is.
                    server
                        .pq_builder_market
                        .record_pq_execution_payload(&envelope.message);
                }
                recorded
            }
        }
    }

    /// Record when in its slot an accepted attestation or aggregate reached
    /// this node, `received_at` being when it came off the wire.
    ///
    /// Only an accepted one is a sample. The offset is measured from the slot
    /// the message itself names, so observing a message that merely decodes
    /// would let any peer write the samples it likes: a slot long past reads
    /// as the time since genesis, and such a message is ignored, which costs
    /// its sender no score. An accepted vote is in the current or the
    /// previous epoch, signed by its validator, and the first one for its
    /// key, so a sample is a real vote's real arrival.
    fn observe_vote_arrival(&self, store: &Store, received_at: StdInstant) {
        let (kind, slot) = match self {
            Self::Aggregate { signed, .. } => (
                beacon_topics::BEACON_AGGREGATE_AND_PROOF,
                signed.message.aggregate.data.slot,
            ),
            Self::Attestation { attestation, .. } => (
                beacon_topics::BEACON_ATTESTATION_KIND,
                attestation.data.slot,
            ),
            _ => return,
        };
        let since_arrival_ms = received_at.elapsed().as_millis() as u64;
        let arrived_ms = unix_now_ms().saturating_sub(since_arrival_ms);
        let offset = arrival_offset(&store.config().time_grid(), slot, arrived_ms);
        metrics::observe_pq_gossip_arrival_offset(kind, offset);
    }

    /// Hand the parts fork choice reads to the chain actor, given the gossip
    /// `outcome`: an aggregate's vote and a payload attestation only when
    /// accepted, an envelope also when queued (the actor holds one whose block
    /// it has not imported), an accepted attester slashing's validators.
    /// Accepted slashings also go into the operation pool PQ block production
    /// packs from. Subnet attestations, bids and preferences stop at relay,
    /// as gloas's do.
    pub(crate) fn forward(
        self,
        server: &P2PServer,
        received_at: StdInstant,
        outcome: Outcome,
        cl: Option<ethlambda_telemetry::pq_events::cl::Correlation>,
    ) {
        if outcome == Outcome::Accept {
            self.observe_vote_arrival(&server.store, received_at);
        }
        if let Self::Aggregate {
            signed,
            attesting_indices,
            topic,
            pq_aggregate_id,
        } = &self
        {
            if outcome == Outcome::Accept {
                let pooled = pool_aggregate(&server.store, signed, attesting_indices);
                if let Some(gid) = pq_aggregate_id {
                    use ethlambda_storage::pools::PqPoolInsert;
                    // `usable` is stamped first, at the insertion it times.
                    ethlambda_telemetry::pq_events::gossip::pool_result(
                        gid,
                        match pooled {
                            Some(PqPoolInsert::Inserted) => "inserted",
                            Some(PqPoolInsert::Covered) => "covered",
                            Some(PqPoolInsert::BelowRetention) => "expired",
                            Some(PqPoolInsert::NotBetter) | None => "not_better",
                        },
                    );
                    ethlambda_telemetry::pq_events::duty::remember_message(
                        &signed.message.proof,
                        ethlambda_telemetry::pq_events::gossip::message(topic, gid),
                    );
                }
            } else if outcome == Outcome::Ignore(IgnoreReason::Overloaded)
                && let Some(gid) = pq_aggregate_id
            {
                ethlambda_telemetry::pq_events::gossip::queue_dropped(gid);
            }
        }
        if let Self::Attestation { attestation, .. } = &self
            && outcome == Outcome::Accept
            && let Some(wire) = server.wire.beacon()
        {
            let now = crate::gossipsub::beacon_wall_slot(wire);
            server.store.pq_signature_pool().insert(now, attestation);
        }
        if outcome == Outcome::Accept {
            self.pool_slashing(&server.store);
        }
        let Some(blockchain) = &server.blockchain else {
            return;
        };
        match self {
            Self::AttesterSlashing { equivocators, .. } if outcome == Outcome::Accept => {
                report_equivocators(blockchain, equivocators);
            }
            Self::Aggregate {
                signed,
                attesting_indices,
                ..
            } if outcome == Outcome::Accept => {
                let arrival = AggregateArrival {
                    decode_start: received_at,
                    handed_off: StdInstant::now(),
                };
                let data = signed.message.aggregate.data;
                let _ = blockchain
                    .new_pq_aggregate(data, attesting_indices, arrival)
                    .inspect_err(|err| warn!(%err, "Failed to forward a PQ aggregate"));
            }
            Self::PayloadAttestation(message) if outcome == Outcome::Accept => {
                let arrival = BlockArrival {
                    decode_start: Some(received_at),
                    handed_off: StdInstant::now(),
                    deferred_from: None,
                    cl: None,
                };
                let _ = blockchain
                    .new_pq_payload_attestation_message(message, arrival)
                    .inspect_err(|err| warn!(%err, "Failed to forward a PQ payload attestation"));
            }
            Self::Envelope(envelope) if matches!(outcome, Outcome::Accept | Outcome::Queue(_)) => {
                let arrival = BlockArrival {
                    decode_start: Some(received_at),
                    handed_off: StdInstant::now(),
                    deferred_from: None,
                    cl,
                };
                let envelope = Box::new(SignedExecutionPayloadEnvelope::Pq(envelope));
                let _ = blockchain
                    .new_execution_payload_envelope(envelope, arrival)
                    .inspect_err(|err| warn!(%err, "Failed to forward a PQ envelope"));
            }
            _ => {}
        }
    }

    /// Hold an accepted slashing for block production. Nothing for any other
    /// message.
    fn pool_slashing(&self, store: &Store) {
        let (kind, inserted) = match self {
            Self::ProposerSlashing(slashing) => (
                beacon_topics::PROPOSER_SLASHING,
                store
                    .operation_pool()
                    .insert_pq_proposer_slashing((**slashing).clone()),
            ),
            Self::AttesterSlashing { slashing, .. } => (
                beacon_topics::ATTESTER_SLASHING,
                gossip::pq::pool_attester_slashing(store, (**slashing).clone()),
            ),
            _ => return,
        };
        debug!(kind, inserted, "Pooled a PQ gossip slashing");
    }

    /// The permit pool its stateful checks draw from, as the matching gloas
    /// object's does.
    pub(crate) fn pool(&self) -> &'static str {
        match self {
            Self::Envelope(_) => "gossip",
            Self::Aggregate { .. } | Self::Attestation { .. } | Self::PayloadAttestation(_) => {
                "attestation"
            }
            Self::ProposerSlashing(_) | Self::AttesterSlashing { .. } => "operation",
            Self::ExecutionPayloadBid { .. } | Self::ProposerPreferences(_) => "builder",
        }
    }
}

/// Tell the chain actor which validators an accepted attester slashing
/// convicts, so fork choice stops counting their votes
/// (`on_attester_slashing`).
pub(crate) fn report_equivocators(
    blockchain: &ethlambda_network_api::P2PToBlockChainRef,
    slashed: Vec<ValidatorIndex>,
) {
    if slashed.is_empty() {
        return;
    }
    let _ = blockchain
        .new_pq_attester_slashing(slashed)
        .inspect_err(|err| warn!(%err, "Failed to hand over an attester slashing's validators"));
}

/// Hold an accepted aggregate for block production, which merges the proofs
/// of the ones it packs (PQ `validator.md`, "Proof"), and record its
/// attesters as broadcast, which this node's own aggregators compare theirs
/// against before broadcasting (`should_broadcast_aggregate`). Both the
/// aggregates gossip accepted and the ones this node published come through
/// here, with `signers`, their attesters in committee order.
fn pool_aggregate(
    store: &Store,
    signed: &pq::SignedAggregateAndProof,
    signers: &[ValidatorIndex],
) -> Option<ethlambda_storage::pools::PqPoolInsert> {
    let aggregate = &signed.message.aggregate;
    let committees = get_committee_indices(&aggregate.committee_bits);
    // Gossip validation accepts single-committee aggregates only.
    let [committee_index] = committees[..] else {
        return None;
    };
    store
        .pq_signature_pool()
        .note_broadcast(&aggregate.data, committee_index, signers);
    let mut attesting_indices = signers.to_vec();
    attesting_indices.sort_unstable();
    let pooled = PooledPqAggregate {
        attestation: aggregate.clone(),
        committee_index,
        attesting_indices,
        signers: signers.to_vec(),
        proof: signed.message.proof.clone(),
    };
    // Only the `pq` family reads why an aggregate was not kept.
    let classify = ethlambda_telemetry::pq_events::is_enabled();
    Some(store.pq_aggregate_pool().insert_outcome(pooled, classify))
}

pub(crate) fn map_pq_outcome(outcome: Outcome) -> (&'static str, &'static str) {
    match outcome {
        Outcome::Accept => ("accepted", "none"),
        Outcome::Reject(_) => ("rejected", "invalid"),
        Outcome::Queue(_) => ("deferred", "missing_state"),
        Outcome::Ignore(IgnoreReason::AlreadySeen | IgnoreReason::AlreadyStored) => {
            ("ignored", "duplicate")
        }
        Outcome::Ignore(IgnoreReason::CoveredBits) => ("ignored", "already_covered"),
        Outcome::Ignore(
            IgnoreReason::UnknownBlock
            | IgnoreReason::StateUnavailable
            | IgnoreReason::PayloadEnvelopeUnseen
            | IgnoreReason::PayloadOptimistic
            | IgnoreReason::AncestryUnknown,
        ) => ("ignored", "missing_state"),
        Outcome::Ignore(IgnoreReason::Overloaded) => ("dropped", "queue_full"),
        Outcome::Ignore(IgnoreReason::Internal) => ("error", "other"),
        Outcome::Ignore(IgnoreReason::OutsideEpochWindow | IgnoreReason::Finalized) => {
            ("ignored", "deadline")
        }
        Outcome::Ignore(_) => ("ignored", "early_gate"),
    }
}

fn build_aggregate_metadata(
    signed: &pq::SignedAggregateAndProof,
    ssz_bytes: usize,
    compressed_bytes: Option<usize>,
) -> ethlambda_telemetry::pq_events::gossip::AggregateMetadata {
    aggregate_metadata(
        &signed.message.aggregate,
        signed.message.proof.len(),
        Some(ssz_bytes),
        compressed_bytes,
    )
}

/// What telemetry records of an aggregate, whichever container carries it:
/// gossipsub's `SignedAggregateAndProof`, or a header and its proof on Waggle,
/// where no whole object travels and `ssz_bytes` is `None`.
pub(crate) fn aggregate_metadata(
    agg: &pq::Attestation,
    proof_bytes: usize,
    ssz_bytes: Option<usize>,
    compressed_bytes: Option<usize>,
) -> ethlambda_telemetry::pq_events::gossip::AggregateMetadata {
    use ethlambda_types::primitives::HashTreeRoot as _;
    use libssz::SszEncode as _;

    let committees = get_committee_indices(&agg.committee_bits);
    let committee_index = (committees.len() == 1).then(|| committees[0]);
    let data_root = format!("0x{}", hex::encode(agg.data.hash_tree_root().0));
    let bit_length = agg.aggregation_bits.len();
    let signers = (0..bit_length)
        .filter(|&i| agg.aggregation_bits.get(i).unwrap_or(false))
        .count();
    let bitlist_ssz = (bit_length
        <= ethlambda_telemetry::pq_events::gossip::MAX_RECORDED_AGGREGATION_BITS)
        .then(|| agg.aggregation_bits.to_ssz());
    let metadata = ethlambda_telemetry::pq_events::gossip::AggregateMetadata::decoded(
        agg.data.slot,
        committee_index,
        data_root,
        signers,
        bit_length,
        bitlist_ssz.as_deref(),
        ssz_bytes.unwrap_or(0),
        compressed_bytes,
        proof_bytes,
    );
    match ssz_bytes {
        Some(_) => metadata,
        None => metadata.without_gossipsub_sizes(),
    }
}

/// Decode a message from a PQ digest's topic `kind` and run its cheap rules,
/// or `None` when `kind` is not one whose container PQ reshapes (a block or a
/// data column sidecar), which the shared path takes.
///
/// A message that does not decode is ignored rather than rejected, as on
/// every topic of a fork this node does not follow: its containers are
/// modelled from a moving specification branch, and a peer must not be
/// scored down for this build's gap.
#[expect(clippy::too_many_arguments)]
pub(crate) fn triage(
    server: &P2PServer,
    topic: &str,
    kind: &str,
    payload: &[u8],
    compressed_len: usize,
    message_id: Option<&libp2p::gossipsub::MessageId>,
    cl_tracked: bool,
    received_at: Instant,
) -> Option<Dispatch> {
    if !beacon_decode::is_pq_reshaped(kind) {
        return None;
    }
    let pq_agg_id = (kind == beacon_topics::BEACON_AGGREGATE_AND_PROOF
        && ethlambda_telemetry::pq_events::is_enabled())
    .then(|| message_id.map(|id| format!("0x{}", hex::encode(&id.0))))
    .flatten();
    // The receipt was recorded before decompression by the gossip handler;
    // only the decompressed size is new here.
    if let Some(ref gid) = pq_agg_id {
        ethlambda_telemetry::pq_events::gossip::sizes(
            gid,
            Some(payload.len()),
            Some(compressed_len),
        );
    }
    // The `cl` family tracks the envelope topic; its receipt and decode start
    // were stamped by the gossip handler.
    let cl_gossip_id = (cl_tracked && kind == beacon_topics::EXECUTION_PAYLOAD)
        .then_some(message_id)
        .flatten()
        .map(|id| id.0.as_slice());
    let metric_kind = beacon_topics::metric_kind(kind).unwrap_or(kind);
    let decoded = match beacon_decode::decode_pq_gossip(kind, payload) {
        Ok(decoded) => decoded,
        Err(err) => {
            if let Some(ref gid) = pq_agg_id {
                ethlambda_telemetry::pq_events::gossip::decode_failed(gid);
            }
            // An SSZ decode failure: the attempt closes as a decode error,
            // whatever the verdict below says to gossipsub.
            if let Some(gossip_id) = cl_gossip_id {
                ethlambda_telemetry::pq_events::cl::decoded(gossip_id, None, None);
            }
            metrics::inc_beacon_gossip(metric_kind, "unsupported_fork");
            debug!(kind, %err, bytes = payload.len(), "PQ gossip decode failed");
            return Some(Dispatch::Report(Outcome::Ignore(
                IgnoreReason::UnsupportedFork,
            )));
        }
    };
    if let (Some(gid), PqGossip::Aggregate(signed)) = (&pq_agg_id, &decoded) {
        ethlambda_telemetry::pq_events::gossip::annotate(
            gid,
            build_aggregate_metadata(signed, payload.len(), Some(compressed_len)),
        );
    }
    if let (Some(gossip_id), PqGossip::Envelope(envelope)) = (cl_gossip_id, &decoded) {
        ethlambda_telemetry::pq_events::cl::decoded(
            gossip_id,
            None,
            Some(crate::beacon::cl_telemetry::envelope_object(
                &envelope.message.payload,
                envelope.message.beacon_block_root,
                envelope.message.builder_index,
            )),
        );
    }
    metrics::inc_beacon_gossip(metric_kind, "decoded");
    trace!(
        kind,
        bytes = payload.len(),
        elapsed_ms = received_at.elapsed().as_millis() as u64,
        "PQ gossip decoded"
    );
    let now_ms = unix_now_ms();
    if let Some(gossip_id) = cl_gossip_id {
        ethlambda_telemetry::pq_events::cl::validation_started(gossip_id);
    }
    let store = &server.store;
    let cheap = match &decoded {
        PqGossip::Aggregate(signed) => {
            let seen = server
                .seen_aggregates
                .read()
                .expect("seen aggregates lock poisoned");
            gossip::pq::aggregate_cheap_checks(&seen, store, signed, now_ms)
        }
        PqGossip::Attestation(attestation) => gossip::pq::attestation_cheap_checks(
            &server.seen_attestations,
            store,
            attestation,
            now_ms,
        ),
        PqGossip::ProposerSlashing(slashing) => {
            gossip::pq::proposer_slashing_cheap_checks(&server.seen_operations, slashing)
        }
        PqGossip::AttesterSlashing(slashing) => {
            gossip::pq::attester_slashing_cheap_checks(&server.seen_operations, slashing)
        }
        PqGossip::PayloadAttestation(message) => gossip::pq::payload_attestation_cheap_checks(
            &server.seen_payload_attestations,
            store,
            message,
            now_ms,
        ),
        PqGossip::ExecutionPayloadBid(bid) => gossip::execution_payload_bid::cheap_checks(
            &*server.pq_builder_market,
            store,
            &**bid,
            now_ms,
        ),
        PqGossip::ProposerPreferences(preferences) => gossip::proposer_preferences::cheap_checks(
            &*server.pq_builder_market,
            store,
            &**preferences,
            now_ms,
        ),
        PqGossip::Envelope(envelope) => {
            gossip::pq::envelope_cheap_checks(&server.seen_envelopes, store, envelope)
        }
    };
    if let Err(outcome) = cheap {
        if let Some(ref gid) = pq_agg_id {
            let (validation_outcome, reason) = map_pq_outcome(outcome);
            ethlambda_telemetry::pq_events::gossip::precheck_finished(
                gid,
                validation_outcome,
                reason,
            );
        }
        return Some(Dispatch::Report(outcome));
    }
    let object = match decoded {
        PqGossip::Aggregate(signed) => PqValidated::Aggregate {
            signed,
            attesting_indices: Vec::new(),
            topic: topic.to_owned(),
            pq_aggregate_id: pq_agg_id,
        },
        PqGossip::Attestation(attestation) => {
            let subnet_id = beacon_topics::attestation_subnet(kind)
                .expect("decode_pq_gossip decodes an attestation only off a subnet topic");
            PqValidated::Attestation {
                attestation,
                subnet_id,
            }
        }
        PqGossip::ProposerSlashing(slashing) => PqValidated::ProposerSlashing(slashing),
        PqGossip::AttesterSlashing(slashing) => PqValidated::AttesterSlashing {
            slashing,
            equivocators: Vec::new(),
        },
        PqGossip::PayloadAttestation(message) => PqValidated::PayloadAttestation(message),
        PqGossip::ExecutionPayloadBid(bid) => PqValidated::ExecutionPayloadBid {
            bid,
            market: server.pq_builder_market.clone(),
        },
        PqGossip::ProposerPreferences(preferences) => PqValidated::ProposerPreferences(preferences),
        PqGossip::Envelope(envelope) => PqValidated::Envelope(envelope),
    };
    Some(Dispatch::Validate(Validated::Pq(Box::new(object))))
}

/// How far into `slot` the wall clock read `arrived_ms`. Zero for a message
/// that arrived ahead of its slot, which gossip allows by the clock disparity.
pub(crate) fn arrival_offset(grid: &ChainConfig, slot: Slot, arrived_ms: u64) -> Duration {
    let slot_start_ms = grid
        .genesis_time_ms()
        .saturating_add(slot.saturating_mul(grid.milliseconds_per_slot));
    Duration::from_millis(arrived_ms.saturating_sub(slot_start_ms))
}

/// Gossip one of a validator client's PQ messages, which the Beacon API
/// validated with PQ's gossip rules, on its topic under the digest of its
/// slot, record it in the seen caches gossip validation reads, and hand the
/// chain actor what fork choice takes: gossip never delivers a node its own
/// messages.
pub(crate) fn publish_pq_gossip(
    server: &mut P2PServer,
    object: ethlambda_network_api::PqGossipObject,
) {
    use ethlambda_network_api::PqGossipObject;
    use libp2p::gossipsub::IdentTopic;
    use libssz::SszEncode as _;

    let Some(beacon) = server.wire.beacon() else {
        warn!("A PQ message reached a lean node; dropping it");
        return;
    };
    // A slashing's seen record and its report to fork choice need no topic,
    // so neither waits on a digest to publish under: a peer relaying the
    // slashing back is not validated again, and gossip never delivers a node
    // its own messages.
    match &object {
        PqGossipObject::ProposerSlashing(slashing) => {
            server
                .seen_operations
                .record_proposer_slashing(slashing.signed_header_1.message.proposer_index);
        }
        PqGossipObject::AttesterSlashing {
            slashing,
            equivocators,
        } => {
            server
                .seen_operations
                .record_attester_slashing(&gossip::pq::slashed_indices(slashing));
            if let Some(blockchain) = &server.blockchain {
                report_equivocators(blockchain, equivocators.clone());
            }
        }
        _ => {}
    }
    let slot = match &object {
        PqGossipObject::Attestation { attestation, .. } => attestation.data.slot,
        PqGossipObject::Aggregate { aggregate, .. } => aggregate.message.aggregate.data.slot,
        PqGossipObject::PayloadAttestation(message) => message.data.slot,
        PqGossipObject::ProposerPreferences(preferences) => preferences.message.proposal_slot,
        // A slashing names old slots, and is news now: it goes out under
        // the digest of the wall clock's slot.
        PqGossipObject::ProposerSlashing(_) | PqGossipObject::AttesterSlashing { .. } => {
            crate::gossipsub::beacon_wall_slot(beacon)
        }
    };
    let Some(digest) = beacon.publish_digest(slot) else {
        warn!(
            slot,
            "No held fork digest covers this PQ message's slot; not publishing"
        );
        if let PqGossipObject::Aggregate { aggregate, .. } = &object
            && let Some(proof_key) =
                ethlambda_telemetry::pq_events::duty::proof_key(&aggregate.message.proof)
        {
            ethlambda_telemetry::pq_events::duty::broadcast_refused(
                proof_key,
                aggregate.message.aggregator_index,
                "other",
            );
        }
        return;
    };
    let (topic, bytes, is_aggregate) = match &object {
        PqGossipObject::Attestation {
            subnet_id,
            attestation,
        } => {
            server
                .seen_attestations
                .record_key(attestation.data.target.epoch, attestation.attester_index);
            (
                beacon_topics::attestation_topic_name(digest, *subnet_id),
                attestation.to_ssz(),
                None,
            )
        }
        PqGossipObject::Aggregate {
            aggregate,
            attesting_indices,
            ..
        } => {
            // Gossip never hands a node its own aggregate back.
            let _ = pool_aggregate(&server.store, aggregate, attesting_indices);
            if let Some(key) = gossip::pq::aggregate_key(aggregate) {
                let bits = gossip::pq::aggregation_bits(aggregate);
                let mut seen = server
                    .seen_aggregates
                    .write()
                    .expect("seen aggregates lock poisoned");
                seen.record_parts(&key, &bits);
            }
            (
                beacon_topics::topic_name(digest, beacon_topics::BEACON_AGGREGATE_AND_PROOF),
                aggregate.to_ssz(),
                Some(&**aggregate),
            )
        }
        PqGossipObject::PayloadAttestation(message) => {
            server
                .seen_payload_attestations
                .record(message.data.slot, message.validator_index);
            (
                beacon_topics::topic_name(digest, beacon_topics::PAYLOAD_ATTESTATION_MESSAGE),
                message.to_ssz(),
                None,
            )
        }
        // The Beacon API recorded it in the PQ builder market it shares with
        // gossip validation, so a peer relaying it back is already seen.
        PqGossipObject::ProposerPreferences(preferences) => (
            beacon_topics::topic_name(digest, beacon_topics::PROPOSER_PREFERENCES),
            preferences.to_ssz(),
            None,
        ),
        // Recorded as seen above.
        PqGossipObject::ProposerSlashing(slashing) => (
            beacon_topics::topic_name(digest, beacon_topics::PROPOSER_SLASHING),
            slashing.to_ssz(),
            None,
        ),
        PqGossipObject::AttesterSlashing { slashing, .. } => (
            beacon_topics::topic_name(digest, beacon_topics::ATTESTER_SLASHING),
            slashing.to_ssz(),
            None,
        ),
    };
    let compressed = crate::gossipsub::compress_message(&bytes);
    let pq_hook = if let Some(agg) = is_aggregate
        && ethlambda_telemetry::pq_events::is_enabled()
    {
        let handoff = match &object {
            PqGossipObject::Aggregate { handoff, .. } => handoff.clone().map(Box::new),
            _ => None,
        };
        let metadata = build_aggregate_metadata(agg, bytes.len(), Some(compressed.len()));
        let extra = ethlambda_telemetry::pq_events::duty::publication_metadata(
            slot,
            Some(agg.message.aggregator_index),
            &agg.message.proof,
        );
        Some(Box::new(crate::swarm_adapter::PqPublishHook::Aggregate {
            slot,
            aggregator_index: agg.message.aggregator_index,
            metadata,
            extra,
            handoff,
            // Moved, not copied: the message ID is computed from it only
            // when `publish` does not return one.
            uncompressed: bytes,
            proof_key: ethlambda_telemetry::pq_events::duty::proof_key(&agg.message.proof),
        }))
    } else {
        None
    };
    server
        .swarm_handle
        .publish_with_pq(IdentTopic::new(topic), compressed, pq_hook);
    debug!(slot, "Published a validator client's PQ message");

    let Some(blockchain) = server.blockchain.clone() else {
        return;
    };
    match object {
        PqGossipObject::Attestation { .. } => {}
        PqGossipObject::Aggregate {
            aggregate,
            attesting_indices,
            ..
        } => {
            let arrival = AggregateArrival {
                decode_start: StdInstant::now(),
                handed_off: StdInstant::now(),
            };
            let _ = blockchain
                .new_pq_aggregate(aggregate.message.aggregate.data, attesting_indices, arrival)
                .inspect_err(|err| warn!(%err, "Failed to hand over a published PQ aggregate"));
        }
        PqGossipObject::PayloadAttestation(message) => {
            let _ = blockchain
                .new_pq_payload_attestation_message(message, BlockArrival::now())
                .inspect_err(
                    |err| warn!(%err, "Failed to hand over a published PQ payload attestation"),
                );
        }
        // Read by bid validation and block production, never by fork choice.
        PqGossipObject::ProposerPreferences(_) => {}
        // Fork choice has no rule for a proposer slashing, and was told of
        // an attester slashing's validators above.
        PqGossipObject::ProposerSlashing(_) | PqGossipObject::AttesterSlashing { .. } => {}
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_state_transition::beacon::gossip::RejectReason;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::shared::BeaconBlockHeader;
    use ethlambda_types::beacon::fork::ForkName;
    use libssz::SszEncode as _;

    use super::*;
    use crate::test_support::unconnected_beacon_server;

    fn config() -> Config {
        Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Eip8483, 0)
            .with_fork_epoch(ForkName::Pq, 0)
    }

    fn triage_now(server: &P2PServer, kind: &str, payload: &[u8]) -> Option<Dispatch> {
        let topic = format!("/eth2/00000000/{kind}/ssz_snappy");
        triage(
            server,
            &topic,
            kind,
            payload,
            payload.len(),
            None,
            false,
            Instant::now(),
        )
    }

    /// A vote's arrival is measured from the start of its own slot, not the
    /// wall clock's: an aggregate of slot 2 that arrives in slot 3 is 13 s in.
    #[test]
    fn a_votes_arrival_is_measured_from_its_own_slot() {
        let grid = ChainConfig::new(100, 12_000);
        let slot_2_ms = 100_000 + 2 * 12_000;
        let offset = |arrived_ms| arrival_offset(&grid, 2, arrived_ms);
        assert_eq!(offset(slot_2_ms + 7_300), Duration::from_millis(7_300));
        assert_eq!(offset(slot_2_ms + 13_000), Duration::from_secs(13));
        // Ahead of its slot, within the clock disparity gossip allows.
        assert_eq!(offset(slot_2_ms - 200), Duration::ZERO);
    }

    /// A message this build cannot decode under a PQ digest is this build's
    /// gap, as on every topic of a fork the node does not follow: ignored,
    /// so no peer is scored down for it.
    #[tokio::test]
    async fn an_undecodable_pq_message_is_ignored_not_rejected() {
        let server = unconnected_beacon_server(config(), 0).await;
        let dispatch = triage_now(
            &server,
            beacon_topics::BEACON_AGGREGATE_AND_PROOF,
            &[0xff; 9],
        );
        assert!(matches!(
            dispatch,
            Some(Dispatch::Report(Outcome::Ignore(
                IgnoreReason::UnsupportedFork
            )))
        ));
    }

    /// A vote's arrival is a sample only once gossip validation accepted it,
    /// under its topic kind. One that merely decodes names whatever slot its
    /// sender chose, so neither decoding it nor any other verdict records
    /// anything; nor does an accepted message that is not a vote.
    #[tokio::test]
    async fn only_an_accepted_votes_arrival_is_recorded() {
        let server = unconnected_beacon_server(config(), 0).await;
        let arrivals = || {
            [
                beacon_topics::BEACON_ATTESTATION_KIND,
                beacon_topics::BEACON_AGGREGATE_AND_PROOF,
            ]
            .map(|kind| {
                let series = format!(
                    r#"lean_beacon_pq_gossip_arrival_offset_seconds_count{{kind="{kind}"}}"#
                );
                ethlambda_metrics::series_value(&series).unwrap_or(0.0)
            })
        };
        let before = arrivals();

        let attestation = pq::SingleAttestation {
            committee_index: 0,
            attester_index: 0,
            data: Default::default(),
            signature: Default::default(),
        };
        let aggregate = pq::SignedAggregateAndProof {
            message: pq::AggregateAndProof {
                aggregator_index: 0,
                aggregate: pq::Attestation {
                    aggregation_bits: Default::default(),
                    data: Default::default(),
                    committee_bits: Default::default(),
                },
                proof: Default::default(),
            },
            signature: Default::default(),
        };
        let attestation_object = || PqValidated::Attestation {
            attestation: Box::new(attestation.clone()),
            subnet_id: 3,
        };
        let aggregate_object = || PqValidated::Aggregate {
            signed: Box::new(aggregate.clone()),
            attesting_indices: Vec::new(),
            topic: String::new(),
            pq_aggregate_id: None,
        };

        // Decoded off the wire, with the slot and signature a peer chose.
        let subnet_topic = format!("{}3", beacon_topics::BEACON_ATTESTATION_PREFIX);
        assert!(triage_now(&server, &subnet_topic, &attestation.to_ssz()).is_some());
        let aggregate_topic = beacon_topics::BEACON_AGGREGATE_AND_PROOF;
        assert!(triage_now(&server, aggregate_topic, &aggregate.to_ssz()).is_some());
        // Every verdict but `Accept` that reaches `forward`.
        for outcome in [
            Outcome::Ignore(IgnoreReason::Overloaded),
            Outcome::Queue(gossip::QueueReason::BlockUnknown),
        ] {
            attestation_object().forward(&server, Instant::now(), outcome, None);
            aggregate_object().forward(&server, Instant::now(), outcome, None);
        }
        // Accepted, and not a vote.
        PqValidated::ProposerSlashing(Box::default()).forward(
            &server,
            Instant::now(),
            Outcome::Accept,
            None,
        );
        assert_eq!(arrivals(), before);

        attestation_object().forward(&server, Instant::now(), Outcome::Accept, None);
        assert_eq!(arrivals(), [before[0] + 1.0, before[1]]);
        aggregate_object().forward(&server, Instant::now(), Outcome::Accept, None);
        assert_eq!(arrivals(), [before[0] + 1.0, before[1] + 1.0]);
    }

    /// A block or a column takes the shared path under a PQ digest too.
    #[tokio::test]
    async fn a_pq_digests_block_topic_is_not_triaged_here() {
        let server = unconnected_beacon_server(config(), 0).await;
        assert!(triage_now(&server, beacon_topics::BEACON_BLOCK, &[]).is_none());
    }

    /// A slashing that passes the cheap rules goes on to the stateful ones as
    /// a PQ object; one whose headers do not match is rejected inline.
    #[tokio::test]
    async fn a_pq_proposer_slashing_is_judged_as_pq() {
        let server = unconnected_beacon_server(config(), 0).await;
        let header = |state_root| pq::SignedBeaconBlockHeader {
            message: BeaconBlockHeader {
                slot: 5,
                proposer_index: 2,
                state_root,
                ..Default::default()
            },
            signature: Default::default(),
        };
        let slashing = pq::ProposerSlashing {
            signed_header_1: header(ethlambda_types::beacon::primitives::Root::repeat_byte(1)),
            signed_header_2: header(ethlambda_types::beacon::primitives::Root::repeat_byte(2)),
        };
        let dispatch = triage_now(
            &server,
            beacon_topics::PROPOSER_SLASHING,
            &slashing.to_ssz(),
        );
        assert!(matches!(
            dispatch,
            Some(Dispatch::Validate(Validated::Pq(ref object)))
                if matches!(**object, PqValidated::ProposerSlashing(_))
        ));

        let same = pq::ProposerSlashing {
            signed_header_1: slashing.signed_header_1.clone(),
            signed_header_2: slashing.signed_header_1,
        };
        assert!(matches!(
            triage_now(&server, beacon_topics::PROPOSER_SLASHING, &same.to_ssz()),
            Some(Dispatch::Report(Outcome::Reject(
                RejectReason::InvalidOperation
            )))
        ));
    }

    /// The PQ node does not follow PQ, so its head state is not a PQ one: a
    /// slashing that reaches the stateful rules is ignored.
    #[tokio::test]
    async fn a_pq_slashing_against_a_non_pq_head_is_ignored() {
        let server = unconnected_beacon_server(config(), 0).await;
        let mut object = PqValidated::ProposerSlashing(Box::default());
        assert_eq!(
            object.stateful_checks(&server.store),
            Outcome::Ignore(IgnoreReason::StateUnavailable)
        );
    }
}
