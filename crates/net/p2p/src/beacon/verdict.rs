//! The verdict plumbing between gossipsub and the beacon gossip rules.
//!
//! The rules live in `ethlambda_state_transition::beacon::gossip`; this module
//! decides where each half runs and what happens to the result. Cheap checks
//! run inline in the p2p actor. Stateful checks run on a `spawn_blocking`
//! thread, bounded by a pool chosen by the kind ([`pool_of`]): a block draws
//! from [`P2PServer::gossip_validation_permits`], a data column from
//! [`P2PServer::column_validation_permits`], an aggregate or a subnet
//! attestation from [`P2PServer::attestation_validation_permits`] (see that
//! field's own documentation for why they must not share one), an
//! attester slashing from [`P2PServer::attester_slashing_validation_permits`],
//! a sync committee message from
//! [`P2PServer::sync_message_validation_permits`] and a contribution from
//! [`P2PServer::sync_validation_permits`]. Columns and sync committee messages
//! are checked in batches ([`crate::beacon::batched`]). Either way
//! the blocking task sends a [`GossipVerdict`] back to the actor. Every beacon
//! gossip message ends in exactly one [`report`]: gossipsub holds each one
//! until then. A gloas data column sidecar judged `Queue` is reported later
//! than the rest, once its deferred validation decides, or when gossipsub's
//! message cache would have dropped it anyway; see
//! [`crate::beacon::deferred_columns`].

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::MutexGuard;
use std::time::Instant;

use ethlambda_network_api::{
    AggregateArrival, BlockAnnouncement, BlockArrival, BlockSource, EnvelopeColumns, GossipEvent,
    GossipEventKind,
};
use ethlambda_state_transition::beacon::builder_market::SharedBuilderMarket;
use ethlambda_state_transition::beacon::gossip::execution_payload_bid::committee_state;
use ethlambda_state_transition::beacon::gossip::{self, IgnoreReason, Outcome};
use ethlambda_state_transition::beacon::helpers::accessors::CommitteeCacheExt as _;
use ethlambda_state_transition::beacon::sync_committee_pool::{
    GossipSettlement, Submitted, SyncCommitteePool,
};
use ethlambda_storage::pools::VerifiedVote;
use ethlambda_storage::{CacheKey, Store};
use ethlambda_types::beacon::containers::altair::{
    SignedContributionAndProof, SyncCommitteeMessage,
};
use ethlambda_types::beacon::containers::electra::SingleAttestation;
use ethlambda_types::beacon::containers::{
    DataColumnSidecar, PayloadAttestationMessage, SignedAggregateAndProof, SignedBeaconBlock,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences, pq,
};
use ethlambda_types::beacon::operation::BeaconOperation;
use ethlambda_types::beacon::primitives::{Root, ValidatorIndex, XmssPubkey};
use libp2p::PeerId;
use libp2p::gossipsub::{MessageAcceptance, MessageId};
use spawned_concurrency::message::Message;
use spawned_concurrency::tasks::{Context, Handler, send_after};
use tracing::{debug, error, warn};

use crate::beacon::batched::Waiting;
use crate::beacon::parked_votes::{PARKED_VOTE_SWEEP_INTERVAL, ParkedVote, Parking};
use crate::beacon::sync_committee::{scheduled_contribution_id, scheduled_message_id};
use crate::beacon::{column_checks, deferred_columns, topics};
use crate::gossipsub::operation_kind;
use crate::swarm_adapter::OwedRelay;
use crate::{P2PServer, metrics, p2p_protocol};
use ethlambda_telemetry::pq_events::cl;

/// Which gossip message a verdict is for.
#[derive(Debug)]
pub(crate) struct GossipId {
    pub(crate) message_id: MessageId,
    pub(crate) propagation_source: PeerId,
    /// The payload came off the wire, before decompression.
    pub(crate) received_at: Instant,
    /// The topic kind, as a metric label. See [`crate::beacon::topics::metric_kind`].
    pub(crate) kind: &'static str,
    /// The `cl` measurement profile's processing attempt of this delivery (a
    /// block or envelope): its summary closes with the verdict. `None` for
    /// anything else, and while the profile is off.
    pub(crate) cl: Option<cl::ProcessingToken>,
}

/// An object whose stateful checks run on a blocking thread.
pub(crate) enum Validated {
    Block {
        // Boxed for the reason `BeaconGossip::Block` is (see `beacon::decode`):
        // unboxed, a `SignedBeaconBlock` would set the size of every `Validated`
        // this module moves through a channel and a `spawn_blocking` closure.
        block: Box<SignedBeaconBlock>,
        /// The block's root: `None` until [`Validated::stateful_checks`]
        /// computes it, on the blocking thread, before the rules that need it.
        /// Gossip triage runs on the p2p actor and leaves it unset, since it
        /// merkleizes the whole body and a block the cheap checks refuse
        /// should cost none of that. [`Validated::record_seen`] reads it only
        /// on `Accept`, which only follows those checks.
        block_root: Option<Root>,
    },
    // Boxed for the same reason `block` is: `DataColumnSidecar` carries a KZG
    // commitment and proof list plus a full cell, wide enough on its own to
    // set the enum's size.
    Column(Box<DataColumnSidecar>),
    /// A `beacon_aggregate_and_proof`.
    Aggregate {
        aggregate: Box<SignedAggregateAndProof>,
        /// The attesting indices its aggregate signature verified. Empty
        /// until [`Validated::stateful_checks`] fills it in on `Accept`;
        /// [`Validated::forward`] is what reads it, and only ever on that
        /// outcome, so an empty value here is never mistaken for a verified
        /// one.
        attesting_indices: Vec<ValidatorIndex>,
    },
    /// A `beacon_attestation_{subnet_id}`. Never forwarded to the chain actor
    /// (see [`Validated::forward`]'s doc comment), so nothing beyond the
    /// verdict and the seen cache is kept once its checks have run.
    Attestation {
        attestation: Box<SingleAttestation>,
        subnet_id: u64,
    },
    /// A PQ `beacon_attestation_{subnet_id}`. Unlike [`Self::Attestation`],
    /// an accepted one is forwarded to the chain actor and pooled: PQ has no
    /// aggregates, so this is the only way its vote reaches fork choice and a
    /// proposer.
    PqAttestation {
        attestation: Box<pq::SingleAttestation>,
        subnet_id: u64,
        /// The key its signature verified under. `None` until
        /// [`Validated::stateful_checks`] fills it in on `Accept`, like
        /// [`Self::Aggregate`]'s `attesting_indices`.
        pubkey: Option<XmssPubkey>,
    },
    /// A gloas `execution_payload`. Boxed for the reason `Block` is: it
    /// carries a whole execution payload.
    Envelope(Box<SignedExecutionPayloadEnvelope>),
    /// A gloas `execution_payload_bid`. Carries the market because
    /// `stateful_checks` receives only the store.
    ExecutionPayloadBid {
        bid: Box<SignedExecutionPayloadBid>,
        market: SharedBuilderMarket,
        /// The builder's bid limit its stateful checks compared the count
        /// with. Zero, which records nothing, until
        /// [`Validated::stateful_checks`] fills it in on `Accept`; recording
        /// compares it again, since bids are validated concurrently.
        bid_limit: u64,
    },
    /// A gloas `proposer_preferences`.
    ProposerPreferences(Box<SignedProposerPreferences>),
    /// A gloas `payload_attestation_message`.
    PayloadAttestation(PayloadAttestationMessage),
    /// One of the four operation topics. Boxed like the other wide payloads.
    Operation(Box<BeaconOperation>),
    /// A `sync_committee_{subnet_id}` message.
    SyncCommitteeMessage {
        message: SyncCommitteeMessage,
        subnet_id: u64,
        /// The `(subcommittee, position)` seats its signature verified for.
        /// Empty until [`Validated::stateful_checks`] fills it in on `Accept`,
        /// like [`Self::Aggregate`]'s `attesting_indices`.
        seats: Vec<(u64, usize)>,
    },
    /// A `sync_committee_contribution_and_proof`.
    SyncContribution(Box<SignedContributionAndProof>),
}

impl Validated {
    /// Run this object's stateful checks. `&mut self` rather than `&self`:
    /// [`Self::Aggregate`]'s `attesting_indices` starts empty and is filled in
    /// here on `Accept`, the one place its aggregate signature is checked and
    /// its attesting indices resolved, so [`Validated::forward`] finds them
    /// already in hand rather than having to re-verify the aggregate to learn
    /// them.
    pub(crate) fn stateful_checks(&mut self, store: &Store) -> Outcome {
        match self {
            Self::Block { block, block_root } => {
                let root = *block_root.get_or_insert_with(|| block.message_hash_tree_root());
                gossip::block::stateful_checks(store, block, root)
            }
            Self::Column(sidecar) => match &**sidecar {
                DataColumnSidecar::Fulu(sidecar) => gossip::column::stateful_checks(store, sidecar),
                DataColumnSidecar::Gloas(sidecar) => {
                    gossip::column::stateful_checks_gloas(store, sidecar)
                }
            },
            Self::Aggregate {
                aggregate,
                attesting_indices,
            } => match gossip::aggregate::stateful_checks(store, aggregate) {
                Ok(indices) => {
                    *attesting_indices = indices;
                    Outcome::Accept
                }
                Err(outcome) => outcome,
            },
            Self::Attestation {
                attestation,
                subnet_id,
            } => gossip::attestation::stateful_checks(store, attestation, *subnet_id),
            Self::PqAttestation {
                attestation,
                subnet_id,
                pubkey,
            } => match gossip::pq_attestation::stateful_rules(store, attestation, *subnet_id) {
                Ok(verified_under) => {
                    *pubkey = Some(verified_under);
                    Outcome::Accept
                }
                Err(outcome) => outcome,
            },
            Self::Envelope(envelope) => gossip::envelope::stateful_checks(store, envelope),
            Self::ExecutionPayloadBid {
                bid,
                market,
                bid_limit,
            } => {
                match gossip::execution_payload_bid::stateful_checks_with_limit(store, market, bid)
                {
                    Ok(limit) => {
                        *bid_limit = limit;
                        Outcome::Accept
                    }
                    Err(outcome) => outcome,
                }
            }
            Self::ProposerPreferences(preferences) => {
                gossip::proposer_preferences::stateful_checks(store, preferences)
            }
            Self::PayloadAttestation(message) => {
                gossip::payload_attestation::stateful_checks(store, message)
            }
            Self::Operation(operation) => gossip::operations::stateful_checks(store, operation),
            Self::SyncCommitteeMessage {
                message,
                subnet_id,
                seats,
            } => {
                match gossip::sync_committee::message_stateful_checks(store, message, *subnet_id) {
                    Ok(resolved) => {
                        *seats = resolved;
                        Outcome::Accept
                    }
                    Err(outcome) => outcome,
                }
            }
            Self::SyncContribution(signed) => {
                gossip::sync_committee::contribution_stateful_checks(store, signed)
            }
        }
    }

    /// The block an attestation or aggregate votes for. `None` for every
    /// other object.
    fn voted_block_root(&self) -> Option<Root> {
        match self {
            Self::Aggregate { aggregate, .. } => Some(aggregate.data().beacon_block_root),
            Self::Attestation { attestation, .. } => Some(attestation.data.beacon_block_root),
            Self::PqAttestation { attestation, .. } => Some(attestation.data.beacon_block_root),
            _ => None,
        }
    }

    /// Record this object as the first valid one for its key. `false` when
    /// another verdict recorded one first.
    fn record_seen(&self, server: &mut P2PServer) -> bool {
        match self {
            Self::Block { block, block_root } => match block_root {
                Some(root) => {
                    server
                        .seen_blocks
                        .record(block.slot(), block.proposer_index(), *root)
                }
                // Unreachable: an `Accept` comes only from the stateful checks,
                // which set the root first. Not recorded, rather than hashed
                // here on the actor, so it settles as already seen.
                None => {
                    error!(
                        slot = block.slot(),
                        proposer = block.proposer_index(),
                        "An accepted gossip block has no root; not recording it as seen"
                    );
                    false
                }
            },
            Self::Column(sidecar) => match &**sidecar {
                DataColumnSidecar::Fulu(sidecar) => {
                    let header = &sidecar.signed_block_header.message;
                    server
                        .seen_columns
                        .record(header.slot, header.proposer_index, sidecar.index)
                }
                DataColumnSidecar::Gloas(sidecar) => server
                    .seen_block_columns
                    .record(sidecar.beacon_block_root, sidecar.index),
            },
            Self::Aggregate { aggregate, .. } => server.seen_aggregates.record(aggregate),
            Self::Attestation { attestation, .. } => server.seen_attestations.record(attestation),
            Self::PqAttestation { attestation, .. } => server
                .seen_attestations
                .record_vote(attestation.data.target.epoch, attestation.attester_index),
            Self::Envelope(envelope) => {
                let recorded = server
                    .seen_envelopes
                    .record(envelope.beacon_block_root(), envelope.builder_index());
                if recorded {
                    // A bid's parent payload is known once its envelope passed
                    // gossip; the builder market judges bids against this.
                    server.builder_market.record_signed_envelope(envelope);
                }
                recorded
            }
            Self::ExecutionPayloadBid { bid, bid_limit, .. } => server
                .builder_market
                .record_bid_within((**bid).clone(), *bid_limit),
            Self::ProposerPreferences(preferences) => server.builder_market.record_preferences(
                (**preferences).clone(),
                crate::wall_clock_slot(&server.store),
            ),
            Self::PayloadAttestation(message) => server
                .seen_payload_attestations
                .record(message.data().slot, message.validator_index()),
            Self::Operation(operation) => server.seen_operations.record(operation),
            // In this actor's own caches, which follow the pool's: those are
            // the node's, and decide (see `settle_in_sync_pool`).
            Self::SyncCommitteeMessage {
                message, subnet_id, ..
            } => {
                server
                    .seen_sync_messages
                    .record(message.slot, message.validator_index, *subnet_id)
            }
            Self::SyncContribution(signed) => server.seen_sync_contributions.record(signed),
        }
    }

    /// Hand this object on towards the chain actor, given its gossip
    /// `outcome`.
    ///
    /// A block goes on only on `Accept` or `Queue`, the two outcomes that
    /// mean its proposer signature verified (see
    /// `gossip::block::queue_if_signed`). Its import runs the state transition,
    /// which judges it again, but a block that has to wait first (for its
    /// parent, then for its custody columns) is kept unjudged the whole time,
    /// so one whose signature nobody checked must never reach the actor:
    /// mainnet gossip carries altered copies of real blocks that no peer has
    /// columns for. Anything else (`Overloaded` included) is dropped, and a
    /// real block dropped here still arrives through a child's by-root fetch
    /// or range sync. A column
    /// goes straight there only on `Accept`: the chain actor keeps a column
    /// without checking it, so one gossip did not finish judging goes through
    /// [`column_checks`] first. An aggregate goes on only on `Accept`, and
    /// carries the attesting indices [`Self::stateful_checks`] resolved: the
    /// chain actor applies an aggregate without verifying it again, so one
    /// that never got a real `Accept` (`Overloaded`, `Ignore`, `Reject`) must
    /// never reach it.
    ///
    /// A subnet attestation goes on or not by its fork. Before PQ it never
    /// does, on any outcome: the aggregates carry the same votes, and nothing
    /// on the chain actor consumes a single one, matching a lighthouse
    /// follower with no validators, which verifies and relays its own backbone
    /// subnets but never calls `apply_attestation_to_fork_choice` for them
    /// either. From PQ on there are no aggregates, so every vote outside a
    /// block is one of `beacon_attestation_0`'s: an accepted one goes to the
    /// chain actor for fork choice, and into the pool block production packs
    /// from.
    ///
    /// An envelope goes on when accepted, and also when queued: the chain
    /// actor holds an envelope whose block it has not imported yet, which is
    /// exactly what `Queue` means, and its own checks judge it again once the
    /// block is there; a queued one has not had its signature checked, so the
    /// actor checks it before it parks one. Any other outcome keeps it away. A
    /// payload attestation goes on only when accepted: it is only valid within
    /// its own slot, and the specification makes queueing one optional.
    /// Accepted preferences go on as their proposal slot alone, for the
    /// actor's `payload_attributes` event; the market already holds them. A
    /// bid never does.
    ///
    /// An accepted operation goes into the operation pool. An attester
    /// slashing also goes on, only when accepted: fork choice adds the
    /// validators it slashes to its equivocation set as soon as it arrives,
    /// not when a block includes it, and one gossip refused must never
    /// change who counts.
    ///
    /// What an accepted subnet attestation does feed is the attestation pool,
    /// when its subnet is one a validator client's aggregator had this node
    /// join: that aggregator will ask for exactly these votes. See
    /// [`pool_aggregator_attestation`]. An accepted aggregate goes into the
    /// pool too, whatever else happens to it, so block production can pack
    /// other nodes' votes; see [`pool_gossip_aggregate`].
    ///
    /// Every accepted aggregate or subnet attestation also marks the
    /// validators it names as live for its target epoch; see
    /// [`record_liveness`].
    fn forward(self, server: &P2PServer, received_at: Instant, outcome: Outcome) {
        self.forward_measured(server, received_at, outcome, None);
    }

    /// [`Self::forward`], a block or envelope carrying the `cl` token of the
    /// processing attempt that accepted it.
    fn forward_measured(
        self,
        server: &P2PServer,
        received_at: Instant,
        outcome: Outcome,
        cl: Option<cl::Correlation>,
    ) {
        if outcome == Outcome::Accept {
            record_liveness(server, &self);
            publish_gossip_event(server, &self);
        }
        if let Self::Aggregate { aggregate, .. } = &self
            && outcome == Outcome::Accept
        {
            pool_gossip_aggregate(server, aggregate);
        }
        if let Self::Attestation {
            attestation,
            subnet_id,
        } = &self
            && outcome == Outcome::Accept
            && server.aggregator_subnets.contains_key(subnet_id)
        {
            pool_aggregator_attestation(server, attestation);
        }
        if let Self::PqAttestation {
            attestation,
            pubkey: Some(pubkey),
            ..
        } = &self
            && outcome == Outcome::Accept
        {
            // What block production packs: a PQ proposer builds its block's
            // attestations from the single votes it heard.
            server.store.single_attestation_pool().insert(VerifiedVote {
                attestation: (**attestation).clone(),
                pubkey: *pubkey,
            });
        }
        if let Self::Operation(operation) = &self {
            // Only an accepted operation is pooled. Of the four topics, the
            // chain actor consumes attester slashings alone, for fork
            // choice's equivocation set, so only those are forwarded to it,
            // whether or not the pool had room for them.
            if outcome == Outcome::Accept {
                let kind = operation_kind(operation);
                let inserted = server.store.operation_pool().insert((**operation).clone());
                debug!(kind, inserted, "Pooled a gossip operation");
                if let Some(blockchain) = &server.blockchain
                    && let Some(slashing) = operation.attester_slashing()
                {
                    let _ = blockchain.new_attester_slashing(slashing).inspect_err(
                        |err| warn!(%err, "Failed to forward a gossip attester slashing"),
                    );
                }
            }
            return;
        }
        // PQ's votes are not pooled: its blocks carry no payload attestations,
        // and the votes do not aggregate.
        if let Self::PayloadAttestation(PayloadAttestationMessage::Gloas(message)) = &self
            && outcome == Outcome::Accept
        {
            // Block production packs these, and a node with no chain actor
            // attached still serves `GET .../pool/payload_attestations`.
            server
                .payload_attestation_pool
                .lock()
                .expect("payload attestation pool lock")
                .insert(message.clone());
        }
        if let Self::SyncCommitteeMessage { message, seats, .. } = &self
            && outcome == Outcome::Accept
        {
            // Block production packs these through the pool; nothing on the
            // chain actor consumes a sync message, so it never goes further.
            server
                .sync_committee_pool
                .lock()
                .expect("sync committee pool lock poisoned")
                .insert_message(message, seats);
        }
        if let Self::SyncContribution(signed) = &self
            && outcome == Outcome::Accept
        {
            server
                .sync_committee_pool
                .lock()
                .expect("sync committee pool lock poisoned")
                .insert_contribution(signed.message.contribution.clone());
        }
        let Some(blockchain) = &server.blockchain else {
            return;
        };
        match self {
            Self::Block { block, .. } if matches!(outcome, Outcome::Accept | Outcome::Queue(_)) => {
                // `decode_start` is the wire arrival, so the import's decode
                // section spans the decode and gossip validation.
                let arrival = BlockArrival {
                    decode_start: Some(received_at),
                    handed_off: Instant::now(),
                    deferred_from: None,
                    cl,
                };
                // Only a block that passed validation is announced: one
                // forwarded on `Queue` still imports, but `block_gossip`
                // names blocks that passed the topic's rules.
                let announcement = if outcome == Outcome::Accept {
                    BlockAnnouncement::Announce
                } else {
                    BlockAnnouncement::Silent
                };
                let _ = blockchain
                    .new_block(*block, BlockSource::Gossip, arrival, announcement)
                    .inspect_err(|err| warn!(%err, "Failed to forward a gossip block"));
            }
            Self::Column(sidecar) if outcome == Outcome::Accept => {
                // Accept means gossip already ran every rule. This instant is
                // taken in `forward`, after the verdict's trip back through
                // the p2p actor, where `check_and_forward` takes the instant
                // its check finished.
                ethlambda_telemetry::emit(|| {
                    column_checks::passed_rows(
                        &sidecar,
                        column_checks::ColumnArrival::gossip(received_at),
                        Instant::now(),
                    )
                });
                let _ = blockchain
                    .new_data_column_sidecars(vec![*sidecar])
                    .inspect_err(|err| warn!(%err, "Failed to forward a data column sidecar"));
            }
            Self::Column(sidecar) => column_checks::check_and_forward(
                server,
                vec![*sidecar],
                column_checks::ColumnArrival::gossip(received_at),
            ),
            Self::Aggregate {
                aggregate,
                attesting_indices,
            } if outcome == Outcome::Accept => {
                let arrival = AggregateArrival {
                    decode_start: received_at,
                    handed_off: Instant::now(),
                };
                let _ = blockchain
                    .new_beacon_aggregate(aggregate, attesting_indices, arrival)
                    .inspect_err(|err| warn!(%err, "Failed to forward a gossip aggregate"));
            }
            Self::PqAttestation { attestation, .. } if outcome == Outcome::Accept => {
                let _ = blockchain
                    .new_pq_attestation(attestation)
                    .inspect_err(|err| warn!(%err, "Failed to forward a gossip vote"));
            }
            Self::Envelope(envelope) if matches!(outcome, Outcome::Accept | Outcome::Queue(_)) => {
                let arrival = BlockArrival {
                    decode_start: Some(received_at),
                    handed_off: Instant::now(),
                    deferred_from: None,
                    cl,
                };
                let _ = blockchain
                    .new_execution_payload_envelope(
                        envelope,
                        arrival,
                        EnvelopeColumns::NotHeld,
                    )
                    .inspect_err(|err| warn!(%err, "Failed to forward a gossip envelope"));
            }
            Self::PayloadAttestation(message) if outcome == Outcome::Accept => {
                let arrival = BlockArrival {
                    decode_start: Some(received_at),
                    handed_off: Instant::now(),
                    deferred_from: None,
                    cl: None,
                };
                let _ = blockchain
                    .new_payload_attestation_message(message, arrival)
                    .inspect_err(|err| warn!(%err, "Failed to forward a payload attestation"));
            }
            Self::ProposerPreferences(preferences) if outcome == Outcome::Accept => {
                // The market recorded them in `settle`; the actor only hears
                // that they exist, for its `payload_attributes` event.
                let proposal_slot = preferences.message().proposal_slot;
                let _ = blockchain
                    .new_proposer_preferences(proposal_slot)
                    .inspect_err(|err| warn!(%err, "Failed to report proposer preferences"));
            }
            Self::Block { .. }
            | Self::Aggregate { .. }
            | Self::Attestation { .. }
            | Self::PqAttestation { .. }
            | Self::Envelope(_)
            // Their events went out above, in `publish_gossip_event`.
            | Self::ExecutionPayloadBid { .. }
            | Self::ProposerPreferences(_)
            | Self::PayloadAttestation(_)
            | Self::Operation(_)
            | Self::SyncCommitteeMessage { .. }
            | Self::SyncContribution(_) => {}
        }
    }
}

/// The sync committee pool, locked: shared with the Beacon API and block
/// production.
pub(super) fn sync_pool(server: &P2PServer) -> MutexGuard<'_, SyncCommitteePool> {
    server
        .sync_committee_pool
        .lock()
        .expect("sync committee pool lock poisoned")
}

/// Report an accepted object on the Beacon API's event stream, for the topics
/// whose objects never reach the chain actor that publishes the rest (bids
/// and preferences stop here, the actor hearing only a preference's slot; a
/// payload attestation message only ever feeds fork choice, a subnet
/// attestation is relayed and nothing more, an operation goes to the pool,
/// an attester slashing to fork choice as well, which reports no event for
/// it, and a sync committee contribution goes to the sync committee pool).
///
/// Only on `Accept`, since each event names objects that passed the topic's
/// rules. A queued envelope has not, so `execution_payload_gossip` waits for
/// the copy that does. Each cloned payload is behind its own topic's
/// subscriber check (`has_subscribers_for`), so a node whose subscribers all
/// follow other topics (a validator client's `head` stream) clones nothing.
fn publish_gossip_event(server: &P2PServer, object: &Validated) {
    let Some(sink) = &server.gossip_events else {
        return;
    };
    let wanted = |kind| sink.has_subscribers_for(kind);
    let event = match object {
        Validated::Envelope(envelope) => GossipEvent::ExecutionPayloadGossip {
            slot: envelope.payload().slot_number,
            builder_index: envelope.builder_index(),
            block_hash: envelope.payload().block_hash,
            block_root: envelope.beacon_block_root(),
        },
        Validated::ExecutionPayloadBid { bid, .. }
            if wanted(GossipEventKind::ExecutionPayloadBid) =>
        {
            GossipEvent::ExecutionPayloadBid(bid.clone())
        }
        Validated::ProposerPreferences(preferences)
            if wanted(GossipEventKind::ProposerPreferences) =>
        {
            GossipEvent::ProposerPreferences(preferences.clone())
        }
        Validated::PayloadAttestation(message)
            if wanted(GossipEventKind::PayloadAttestationMessage) =>
        {
            GossipEvent::PayloadAttestationMessage(message.clone())
        }
        // The highest-rate event the node has (every attestation on its
        // backbone subnets), so nothing is cloned unless something follows
        // `single_attestation` itself.
        Validated::Attestation { attestation, .. }
            if wanted(GossipEventKind::SingleAttestation) =>
        {
            GossipEvent::SingleAttestation(attestation.clone())
        }
        Validated::PqAttestation { attestation, .. } if sink.has_subscribers() => {
            GossipEvent::PqSingleAttestation(attestation.clone())
        }
        // The four operation events, whatever the fork: an attester
        // slashing's JSON is the same in electra's container and gloas's.
        Validated::Operation(operation) if wanted(GossipEventKind::of_operation(operation)) => {
            GossipEvent::Operation(operation.clone())
        }
        Validated::SyncContribution(signed) if wanted(GossipEventKind::ContributionAndProof) => {
            GossipEvent::ContributionAndProof(signed.clone())
        }
        _ => return,
    };
    sink.emit(event);
}

/// Mark the validators an accepted aggregate or subnet attestation names as
/// live for its target epoch, for `/eth/v1/validator/liveness`.
///
/// An aggregate names its aggregator and every attester its aggregate
/// signature verified, which is what makes an aggregate worth more here than
/// the attestation subnets alone: this node joins only a few of those. A
/// block's proposer is recorded where the chain actor imports it instead, so
/// a block that reached it by range sync or through this node's own API
/// counts too.
fn record_liveness(server: &P2PServer, object: &Validated) {
    let observed = server.store.observed_liveness();
    match object {
        Validated::Aggregate {
            aggregate,
            attesting_indices,
        } => {
            let (epoch, _root) = aggregate.target();
            let aggregator = std::iter::once(aggregate.aggregator_index());
            observed.record_all(epoch, aggregator.chain(attesting_indices.iter().copied()));
        }
        Validated::Attestation { attestation, .. } => {
            observed.record(attestation.data.target.epoch, attestation.attester_index);
        }
        Validated::PqAttestation { attestation, .. } => {
            observed.record(attestation.data.target.epoch, attestation.attester_index);
        }
        Validated::Block { .. }
        | Validated::Column(_)
        | Validated::Envelope(_)
        | Validated::PayloadAttestation(_)
        | Validated::ExecutionPayloadBid { .. }
        | Validated::ProposerPreferences(_)
        | Validated::Operation(_)
        | Validated::SyncCommitteeMessage { .. }
        | Validated::SyncContribution(_) => {}
    }
}

/// Pool an accepted gossip aggregate for block production to pack.
///
/// Pooled here, on `Accept`, because this is where all three of its
/// signatures have just been verified, and one unverified attestation in a
/// block fails the whole block. Pooling on arrival also means a slot's
/// aggregates, published two thirds of the way through it, are in the pool
/// when the next slot's block is asked for at its start, rather than
/// waiting for the chain actor's next tick. The pool holds electra's shape, so
/// a gloas aggregate is converted to it first.
fn pool_gossip_aggregate(server: &P2PServer, aggregate: &SignedAggregateAndProof) {
    let pooled = match aggregate {
        SignedAggregateAndProof::Electra(signed) => signed.message.aggregate.clone(),
        SignedAggregateAndProof::Gloas(signed) => (&signed.message.aggregate).into(),
        SignedAggregateAndProof::Phase0(_) => return,
    };
    server.store.attestation_pool().insert_aggregate(pooled);
}

/// Pool an accepted subnet attestation for a validator client's aggregator.
///
/// The pool keys a vote by its position in its committee, which the gossip
/// checks resolved but do not return; it is read back from the same place
/// they read it, the voted block's cached post-state and the shared committee
/// cache, so nothing is derived twice.
fn pool_aggregator_attestation(server: &P2PServer, attestation: &SingleAttestation) {
    let data = &attestation.data;
    let Some(state) = server
        .store
        .cached_state(CacheKey::BlockState(data.beacon_block_root))
    else {
        return;
    };
    let Ok(advanced) = committee_state(
        &server.store,
        data.beacon_block_root,
        &state,
        data.target.epoch,
    ) else {
        return;
    };
    let committees = server
        .store
        .committee_cache()
        .committees(advanced.as_ref().unwrap_or(&state), data.target.epoch);
    let Ok(committee) = committees.committee(data.slot, attestation.committee_index) else {
        return;
    };
    let Some(position) = committee
        .iter()
        .position(|&member| member == attestation.attester_index)
    else {
        return;
    };
    server
        .store
        .attestation_pool()
        .insert(attestation, position, committee.len());
}

/// What to do with a beacon gossip message once the checks that read only the
/// message, the clock and the store's metadata (the `triage_*` functions in
/// [`crate::gossipsub::handler`]) have run.
///
/// Splits the decision from the action: a `triage_*` function decides and
/// returns one of these, and [`crate::gossipsub::handler::handle_beacon_gossip`]
/// is the single place that acts on it, reporting or spawning. That split is
/// what makes `triage_*` unit-testable with no actor in sight: a
/// `Context<P2PServer>` only exists once the actor has started, and deciding a
/// verdict needs no context at all.
pub(crate) enum Dispatch {
    /// A verdict is already known; nothing further to check.
    ///
    /// No cheap check ever answers `Queue`: a `Queue` verdict means "hold the
    /// object until its dependency arrives", which is a stateful check's call
    /// to make on the decoded object, not a cheap one's. `handle_beacon_gossip`'s
    /// `debug_assert!` enforces this invariant in debug builds rather than
    /// widening this variant to carry an object for a case that cannot happen;
    /// in release, a `Queue` reaching here would still be reported as IGNORE,
    /// with nothing forwarded, since this variant carries no object to
    /// forward it with.
    Report(Outcome),
    /// The object passed the cheap checks; its stateful checks decide.
    Validate(Validated),
}

/// A blocking task's verdict, sent back to the p2p actor.
pub(crate) struct GossipVerdict {
    pub(crate) id: GossipId,
    pub(crate) outcome: Outcome,
    pub(crate) object: Validated,
    pub(crate) check: Check,
}

impl Message for GossipVerdict {
    type Result = ();
}

/// Which check of its message a [`GossipVerdict`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    /// Its first, which may park a vote for a block that is not ready yet
    /// (see [`parked_votes`](crate::beacon::parked_votes)).
    First,
    /// The first check run once more at once, because the vote's block had
    /// been imported after all (see [`spawn_stateful_checks`]). Final: the
    /// vote is never parked.
    Repeated,
    /// The second check of a vote held for it ([`recheck`]). Final, and it
    /// gives back the vote's place under the parked-vote caps.
    Recheck,
}

/// Re-check the seen cache at verdict time: two copies of one key can be in
/// validation on separate blocking threads at once, and only the first
/// `Accept` to reach the actor stands, which is the specification's "first
/// valid". Any other outcome passes through unrecorded, since only an Accept
/// is a candidate for the seen cache in the first place.
///
/// EIP-8560 is asked again first: an attester slashing's key checks can take
/// seconds, so one that arrived before the rule applied can be accepted after
/// it does. It is then ignored as one arriving now is, and not recorded.
///
/// Not for a sync committee message or contribution, whose seen caches this
/// actor shares with the Beacon API: [`settle_in_sync_pool`] settles those.
fn settle(server: &mut P2PServer, outcome: Outcome, object: &Validated) -> Outcome {
    if outcome == Outcome::Accept
        && let Validated::Operation(operation) = object
        && matches!(
            **operation,
            BeaconOperation::AttesterSlashing(_) | BeaconOperation::PqAttesterSlashing(_)
        )
        && gossip::operations::attester_slashings_disabled(&server.store, crate::unix_now_ms())
    {
        return Outcome::Ignore(IgnoreReason::AttesterSlashingsDisabled);
    }
    if outcome == Outcome::Accept && !object.record_seen(server) {
        Outcome::Ignore(IgnoreReason::AlreadySeen)
    } else {
        outcome
    }
}

/// [`settle`] for the gossip message delivered as `message_id`.
///
/// An accepted column the execution-layer path published under the same id
/// keeps its `Accept` without being recorded: the key is taken by that very
/// column, and that publish sent nothing, so this copy is the only one
/// gossipsub can relay. See [`crate::beacon::engine_columns`]'s module doc.
///
/// A sync committee object is settled by the pool. The copy it relays in a
/// submission's place is marked seen here, as one it admits is, and stays an
/// `Ignore`, its key being taken: [`report`] is what accepts it, for the id
/// the pool awaits it under, which nothing but a prune of its slot drops
/// before then.
pub(crate) fn settle_message(
    server: &mut P2PServer,
    message_id: &MessageId,
    outcome: Outcome,
    object: &Validated,
) -> Outcome {
    if outcome == Outcome::Accept
        && matches!(object, Validated::Column(_))
        && server.engine_published_columns.take(message_id)
    {
        return Outcome::Accept;
    }
    match settle_in_sync_pool(server, message_id, outcome, object) {
        None => settle(server, outcome, object),
        Some(GossipSettlement::Claimed) => {
            object.record_seen(server);
            Outcome::Accept
        }
        Some(GossipSettlement::Relayed) => {
            object.record_seen(server);
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        }
        Some(GossipSettlement::Refused(outcome)) => outcome,
    }
}

/// Settle `object`, the gossip message `message_id`, in the sync committee
/// pool, when it is a sync committee message or contribution. `None` for every
/// other object.
///
/// The pool's lock is taken once, for the whole decision. The Beacon API admits
/// under it too, and may take the key at any moment until then, the cheap
/// checks' reading being older.
fn settle_in_sync_pool(
    server: &P2PServer,
    message_id: &MessageId,
    outcome: Outcome,
    object: &Validated,
) -> Option<GossipSettlement> {
    let message_id = &message_id.0[..];
    match object {
        Validated::SyncCommitteeMessage {
            message, subnet_id, ..
        } => {
            let scheduled = scheduled_message_id(server, message, *subnet_id);
            let scheduled = scheduled.as_ref().map(|id| &id.0[..]);
            Some(
                sync_pool(server)
                    .settle_gossip_message(message, *subnet_id, message_id, scheduled, outcome),
            )
        }
        Validated::SyncContribution(signed) => {
            let scheduled = scheduled_contribution_id(server, signed);
            let scheduled = scheduled.as_ref().map(|id| &id.0[..]);
            Some(
                sync_pool(server)
                    .settle_gossip_contribution(signed, message_id, scheduled, outcome),
            )
        }
        _ => None,
    }
}

impl Handler<GossipVerdict> for P2PServer {
    async fn handle(&mut self, msg: GossipVerdict, ctx: &Context<Self>) {
        // A queued gloas column's verdict waits for its deferred validation,
        // so gossipsub can still relay it. Taken ahead of `receive_verdict`:
        // a column is never parked, and settling leaves a `Queue` as it is.
        let msg = match msg {
            GossipVerdict {
                id,
                outcome: outcome @ Outcome::Queue(_),
                object: Validated::Column(sidecar),
                check,
            } if matches!(*sidecar, DataColumnSidecar::Gloas(_)) => {
                match deferred_columns::defer(self, ctx, id, outcome, sidecar) {
                    None => return,
                    Some((id, sidecar)) => GossipVerdict {
                        id,
                        outcome,
                        object: Validated::Column(sidecar),
                        check,
                    },
                }
            }
            msg => msg,
        };
        // Taken before `receive_verdict` consumes the object. Settling leaves
        // an `Ignore` as it is, and a vote ignored for its payload is never
        // parked, so its verdict is reported before the fetch below.
        let unverified_payload = (msg.outcome
            == Outcome::Ignore(IgnoreReason::PayloadEnvelopeUnseen))
        .then(|| msg.object.voted_block_root())
        .flatten();
        match receive_verdict(self, msg) {
            AfterVerdict::Done => {}
            AfterVerdict::ScheduleSweep => schedule_parked_vote_sweep(ctx),
            AfterVerdict::Recheck(vote) => spawn_rechecks(self, ctx, vec![*vote]),
        }
        if let Some(block_root) = unverified_payload {
            crate::req_resp::fetch_envelope_for_payload_vote(self, block_root).await;
        }
    }
}

/// What is left to do for a verdict once [`receive_verdict`] has done
/// everything that needs no [`Context`].
pub(crate) enum AfterVerdict {
    Done,
    /// A vote was parked into a queue with no expiry sweep scheduled yet.
    ScheduleSweep,
    /// A vote for a block whose state is already ready: check it again.
    Recheck(Box<ParkedVote>),
}

/// Take a stateful check's verdict: park the vote it is for when its block is
/// not ready yet (see [`parked_votes`](crate::beacon::parked_votes)), and settle, report and forward it
/// otherwise.
pub(crate) fn receive_verdict(server: &mut P2PServer, verdict: GossipVerdict) -> AfterVerdict {
    let GossipVerdict {
        id,
        outcome,
        object,
        check,
    } = verdict;
    if check == Check::Recheck {
        server.parked_votes.answered(&object);
    }
    let parkable = check == Check::First;
    let Some(root) = parkable.then(|| parkable_root(&object, outcome)).flatten() else {
        conclude(server, id, outcome, object);
        return AfterVerdict::Done;
    };
    let kind = id.kind;
    let vote = ParkedVote {
        id,
        object,
        outcome,
    };
    match server.parked_votes.park(root, vote) {
        Parking::Parked => {
            metrics::inc_parked_votes(kind, "parked");
            metrics::set_parked_votes(server.parked_votes.len());
            if server.parked_votes.claim_sweep() {
                AfterVerdict::ScheduleSweep
            } else {
                AfterVerdict::Done
            }
        }
        Parking::Ready(vote) => AfterVerdict::Recheck(Box::new(vote)),
        Parking::Full(vote) => {
            metrics::inc_parked_votes(kind, "full");
            conclude(server, vote.id, vote.outcome, vote.object);
            AfterVerdict::Done
        }
    }
}

/// The root of the block `object` votes for, when `outcome` says only that
/// block's post-state was missing: a subnet attestation or an aggregate
/// answered `Ignore(UnknownBlock)` or `Ignore(StateUnavailable)`. Nothing
/// else is ever parked.
fn parkable_root(object: &Validated, outcome: Outcome) -> Option<Root> {
    if !matches!(
        outcome,
        Outcome::Ignore(IgnoreReason::UnknownBlock | IgnoreReason::StateUnavailable)
    ) {
        return None;
    }
    match object {
        Validated::Attestation { attestation, .. } => Some(attestation.data.beacon_block_root),
        Validated::PqAttestation { attestation, .. } => Some(attestation.data.beacon_block_root),
        Validated::Aggregate { aggregate, .. } => Some(aggregate.data().beacon_block_root),
        _ => None,
    }
}

/// Settle `outcome` for `object`, report it to gossipsub, and hand the object
/// on when the outcome lets it go on: everything a verdict does once it is
/// final.
fn conclude(server: &mut P2PServer, id: GossipId, outcome: Outcome, object: Validated) {
    let outcome = settle_message(server, &id.message_id, outcome, &object);
    let received_at = id.received_at;
    let (forward, correlation) = report_measured(server, id, outcome);
    if forward {
        object.forward_measured(server, received_at, outcome, correlation);
    }
}

/// Check the votes parked under `block_root` again, now that its post-state
/// is ready.
pub(crate) fn release_parked_votes(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
    block_root: Root,
) {
    let votes = server.parked_votes.take_ready(block_root);
    if votes.is_empty() {
        return;
    }
    metrics::set_parked_votes(server.parked_votes.len());
    spawn_rechecks(server, ctx, votes);
}

/// Report the first verdict of every parked vote past its deadline. Returns
/// whether votes are still parked, so another sweep is due.
pub(crate) fn sweep_parked_votes(server: &mut P2PServer) -> bool {
    server.parked_votes.sweep_started();
    let expired = server.parked_votes.take_expired(Instant::now());
    if !expired.is_empty() {
        metrics::set_parked_votes(server.parked_votes.len());
    }
    for vote in expired {
        metrics::inc_parked_votes(vote.id.kind, "expired");
        conclude(server, vote.id, vote.outcome, vote.object);
    }
    !server.parked_votes.is_empty() && server.parked_votes.claim_sweep()
}

/// Schedule the next expiry sweep of the parked votes.
pub(crate) fn schedule_parked_vote_sweep(ctx: &Context<P2PServer>) {
    send_after(
        PARKED_VOTE_SWEEP_INTERVAL,
        ctx.clone(),
        p2p_protocol::SweepParkedVotes,
    );
}

/// Run the stateful checks of released votes again, a verdict each, in
/// blocking batches of up to [`RECHECK_BATCH`] votes of one kind.
///
/// Batched because a root's votes are released together, and run on a pool
/// of their own ([`P2PServer::recheck_permits`]): on the attestation pool, a
/// big release would take the permits of the votes arriving meanwhile, which
/// would then be ignored as overloaded, the very loss parking is there to
/// prevent. A batch waits for a permit rather than failing without one, and
/// each vote's deadline is checked again right before its turn (see
/// [`recheck`]), so a vote reached too late still gets its first verdict.
///
/// Every vote handed in is still held under the parked-vote caps, and gives
/// its place back once its final verdict is in ([`ParkedVotes::answered`]):
/// here for one already past its deadline, and otherwise when its
/// [`Check::Recheck`] verdict reaches [`receive_verdict`].
///
/// [`ParkedVotes::answered`]: crate::beacon::parked_votes::ParkedVotes::answered
fn spawn_rechecks(server: &mut P2PServer, ctx: &Context<P2PServer>, votes: Vec<ParkedVote>) {
    let now = Instant::now();
    let mut by_kind: HashMap<&'static str, Vec<ParkedVote>> = HashMap::new();
    for vote in votes {
        if vote.expired(now) {
            metrics::inc_parked_votes(vote.id.kind, "expired");
            server.parked_votes.answered(&vote.object);
            conclude(server, vote.id, vote.outcome, vote.object);
        } else {
            by_kind.entry(vote.id.kind).or_default().push(vote);
        }
    }
    for (kind, mut votes) in by_kind {
        while !votes.is_empty() {
            let rest = votes.split_off(votes.len().min(RECHECK_BATCH));
            spawn_recheck_batch(server, ctx, kind, votes);
            votes = rest;
        }
    }
}

/// One blocking batch of [`spawn_rechecks`], started once a
/// [`P2PServer::recheck_permits`] permit is free.
fn spawn_recheck_batch(
    server: &P2PServer,
    ctx: &Context<P2PServer>,
    kind: &'static str,
    votes: Vec<ParkedVote>,
) {
    let permits = server.recheck_permits.clone();
    let store = server.store.clone();
    let actor = ctx.actor_ref();
    tokio::spawn(async move {
        // `acquire_owned` fails only on a closed pool, and nothing closes
        // this one. The batch runs either way: each vote in it is held under
        // the parked-vote caps until its verdict reaches the actor, so each
        // must get one.
        let permit = permits.acquire_owned().await.ok();
        let in_use = metrics::PoolInUse::new(RECHECK_POOL);
        let task = metrics::BlockingTask::new(recheck_task_kind(kind));
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _in_use = in_use;
            let _run = task.start();
            for vote in votes {
                let verdict = recheck(&store, vote, Instant::now());
                if actor.send(verdict).is_err() {
                    warn!("P2P actor stopped before a rechecked vote's verdict arrived");
                    return;
                }
            }
        });
    });
}

/// Check a released vote again at `now`, or, past its deadline by then, give
/// it the outcome of its first check, since a second one could not reach
/// gossipsub in time. Either way the verdict may not park it again.
fn recheck(store: &Store, vote: ParkedVote, now: Instant) -> GossipVerdict {
    let late = vote.expired(now);
    let ParkedVote {
        id,
        mut object,
        outcome,
    } = vote;
    let outcome = if late {
        metrics::inc_parked_votes(id.kind, "expired");
        outcome
    } else {
        metrics::inc_parked_votes(id.kind, "rechecked");
        guarded(|| object.stateful_checks(store))
    };
    GossipVerdict {
        id,
        outcome,
        object,
        check: Check::Recheck,
    }
}

/// The label of [`P2PServer::recheck_permits`] (see
/// [`metrics::VALIDATION_POOLS`]).
const RECHECK_POOL: &str = "recheck";

/// The `kind` a batch of rechecked votes is timed under: its own, so the
/// blocking-task histograms keep a batch of up to [`RECHECK_BATCH`] checks
/// apart from the single checks of first arrivals.
fn recheck_task_kind(kind: &'static str) -> &'static str {
    match kind {
        "beacon_attestation" => "beacon_attestation_recheck",
        "beacon_aggregate_and_proof" => "beacon_aggregate_and_proof_recheck",
        other => other,
    }
}

/// How many released votes one blocking task checks again.
const RECHECK_BATCH: usize = 64;

/// How an outcome maps onto gossipsub, and whether the object still goes on
/// towards the chain actor (see [`Validated::forward`] for the route).
pub(crate) fn disposition(outcome: Outcome) -> (MessageAcceptance, bool) {
    match outcome {
        Outcome::Accept => (MessageAcceptance::Accept, true),
        Outcome::Queue(_) => (MessageAcceptance::Ignore, true),
        Outcome::Ignore(_) => (MessageAcceptance::Ignore, false),
        Outcome::Reject(_) => (MessageAcceptance::Reject, false),
    }
}

/// Report `outcome` for `id` to gossipsub and the metrics. Returns whether
/// the object goes on towards the chain actor.
///
/// One ignored message is accepted all the same: the copy of a sync committee
/// message or contribution the Beacon API admitted, when that copy is what
/// puts it out. Either gossipsub held the copy when the submission was
/// published and refused that publish as a duplicate of it, or no peer had the
/// submission when the copy's verdict came
/// ([`GossipSettlement::Relayed`]). The publish sent nothing, as with the
/// columns [`crate::beacon::engine_columns`] publishes, so this copy is the
/// only one gossipsub can relay, and the submission took its seen key. The
/// same bytes passed every check before they were submitted. The object is not
/// handed on: the submission is what is pooled.
///
/// Accepting the copy does not settle the submission. Gossipsub may have
/// dropped the copy from its message cache by now, and then relays nothing; so
/// the submission goes with the verdict, and is settled where gossipsub answers
/// it ([`OwedRelay`]).
pub(crate) fn report(server: &P2PServer, id: GossipId, outcome: Outcome) -> bool {
    report_measured(server, id, outcome).0
}

/// [`report`], also closing the `cl` processing summary of a tracked block or
/// envelope, whose disposition is fixed here: returns whether the object goes
/// on, and the token its native stages carry when it does.
pub(crate) fn report_measured(
    server: &P2PServer,
    id: GossipId,
    outcome: Outcome,
) -> (bool, Option<cl::Correlation>) {
    let submitted = take_duplicate_relay(server, &id);
    let accepted_instead = submitted.is_some() && matches!(outcome, Outcome::Ignore(_));
    let outcome = if accepted_instead {
        Outcome::Accept
    } else {
        outcome
    };
    let owed_relay = submitted
        .filter(|_| outcome == Outcome::Accept)
        .map(|submitted| OwedRelay {
            pool: server.sync_committee_pool.clone(),
            submitted,
        });
    let (acceptance, goes_on) = disposition(outcome);
    let forward = goes_on && !accepted_instead;
    let correlation = id.cl.and_then(|token| {
        cl::concluded(
            token,
            crate::beacon::cl_telemetry::disposition(outcome),
            forward,
        )
    });
    let (outcome_label, reason) = outcome.labels();
    metrics::observe_beacon_gossip_verdict(
        id.kind,
        outcome_label,
        reason,
        id.received_at.elapsed(),
    );
    match owed_relay {
        Some(owed_relay) => server.swarm_handle.relay_copy(
            id.message_id,
            id.propagation_source,
            id.kind,
            owed_relay,
        ),
        None => server.swarm_handle.report_validation(
            id.message_id,
            id.propagation_source,
            acceptance,
            id.kind,
        ),
    }
    (forward, correlation)
}

/// The submission the gossip copy `id` is awaited for relay in place of (see
/// [`report`]), forgetting it: whatever its verdict, it is the only one this
/// copy gets. Only the sync committee's topics have any, so no other kind takes
/// the pool's lock.
fn take_duplicate_relay(server: &P2PServer, id: &GossipId) -> Option<Submitted> {
    if !matches!(
        id.kind,
        topics::SYNC_COMMITTEE_KIND | topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF
    ) {
        return None;
    }
    sync_pool(server).take_duplicate_relay(&id.message_id.0)
}

/// The permit pool `object`'s stateful checks draw from: blocks and envelopes
/// from the gossip pool, everything the attesters send (and the operation
/// topics but one) from the attestation pool, and data columns, attester
/// slashings, sync committee messages and sync committee contributions each
/// from a pool of their own, so no burst starves another.
fn permits_for<'a>(
    server: &'a P2PServer,
    object: &Validated,
) -> &'a std::sync::Arc<tokio::sync::Semaphore> {
    match pool_of(object) {
        "gossip" => &server.gossip_validation_permits,
        "column" => &server.column_validation_permits,
        "sync_message" => &server.sync_message_validation_permits,
        "attestation" => &server.attestation_validation_permits,
        "attester_slashing" => &server.attester_slashing_validation_permits,
        "builder" => &server.builder_validation_permits,
        _ => &server.sync_validation_permits,
    }
}

/// The label (see [`metrics::VALIDATION_POOLS`]) of the permit pool
/// [`permits_for`] draws `object`'s permit from. The one `match` on the
/// object kind, so the pool metrics and the pool actually used cannot differ.
fn pool_of(object: &Validated) -> &'static str {
    match object {
        Validated::Block { .. } | Validated::Envelope(_) => "gossip",
        Validated::Column(_) => "column",
        // Before the other operations: see `ATTESTER_SLASHING_VALIDATION_PERMITS`.
        Validated::Operation(operation)
            if matches!(**operation, BeaconOperation::AttesterSlashing(_)) =>
        {
            "attester_slashing"
        }
        Validated::Aggregate { .. }
        | Validated::Attestation { .. }
        | Validated::PqAttestation { .. }
        | Validated::PayloadAttestation(_)
        | Validated::Operation(_) => "attestation",
        Validated::ExecutionPayloadBid { .. } | Validated::ProposerPreferences(_) => "builder",
        Validated::SyncCommitteeMessage { .. } => "sync_message",
        Validated::SyncContribution(_) => "sync",
    }
}

/// Run `object`'s stateful checks on a blocking thread, a data column's or a
/// sync committee message's in a batch with the others waiting (see
/// [`batched`](crate::beacon::batched)). The verdict comes back to the actor
/// as a [`GossipVerdict`].
///
/// A block draws its permit from
/// [`P2PServer::gossip_validation_permits`]; an aggregate or a subnet
/// attestation from [`P2PServer::attestation_validation_permits`], a pool of
/// its own so neither topic's per-slot burst can starve the other (see that
/// field's documentation).
///
/// With every permit taken, the object is reported `Ignore(Overloaded)`
/// instead of queued: queueing it would only make its verdict later than
/// gossipsub's cache can wait for, so it never propagates unvalidated. A
/// column still goes on, through [`column_checks`] (see
/// [`Validated::forward`]); dropping it here would leave the actor to learn of
/// it only through a by-root fetch, far slower than gossip. A block is
/// dropped: its signature went unchecked, and [`Validated::forward`] keeps
/// every such block off the chain actor. None was measured overloaded on the
/// mainnet followers over the 24 hours before this changed. An aggregate or a
/// subnet attestation is not forwarded on this outcome either: see
/// [`Validated::forward`]'s own documentation for why.
pub(crate) fn spawn_stateful_checks(
    server: &P2PServer,
    ctx: &Context<P2PServer>,
    id: GossipId,
    object: Validated,
) {
    let pool = pool_of(&object);
    let Ok(permit) = permits_for(server, &object).clone().try_acquire_owned() else {
        metrics::inc_validation_permit_exhausted(pool);
        let received_at = id.received_at;
        let outcome = Outcome::Ignore(IgnoreReason::Overloaded);
        report(server, id, outcome);
        object.forward(server, received_at, outcome);
        return;
    };
    let actor = ctx.actor_ref();
    let in_use = metrics::PoolInUse::new(pool);
    if let Some(queue) = server.batched_checks.queue_for(&object) {
        let waiting = Waiting {
            id,
            object,
            permit,
            in_use,
        };
        queue.push(&server.store, actor, waiting);
        return;
    }
    let store = server.store.clone();
    let task = metrics::BlockingTask::new(id.kind);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _in_use = in_use;
        let _run = task.start();
        let mut object = object;
        let mut check = Check::First;
        // One `guarded` around the probe too: `has_state` panics, rather
        // than returning an error, on a storage failure.
        let outcome = guarded(|| {
            let outcome = object.stateful_checks(&store);
            // A missing post-state means the block is still importing only
            // when it has no stored state either. With one, it was imported:
            // its state left the cache since, and no release will come for
            // it, or it landed while this check ran, and its release may
            // already be gone. Either way the vote is checked once more now
            // and not parked.
            let imported = outcome == Outcome::Ignore(IgnoreReason::StateUnavailable)
                && parkable_root(&object, outcome)
                    .is_some_and(|root| store.has_state(&root).is_ok_and(|stored| stored));
            if !imported {
                return outcome;
            }
            check = Check::Repeated;
            // An aggregate's votes go to fork choice, so for one the evicted
            // state is read back from storage, under the gates
            // `recheck_with_evicted_state` documents. A subnet attestation is
            // only relayed, and is not worth a load.
            if let Validated::Aggregate {
                aggregate,
                attesting_indices,
            } = &mut object
            {
                let pace = gossip::aggregate::evicted_state_pace(&store.config());
                return match gossip::aggregate::recheck_with_evicted_state(&store, aggregate, pace)
                {
                    Ok(indices) => {
                        crate::metrics::inc_evicted_state_rechecks("accepted");
                        *attesting_indices = indices;
                        Outcome::Accept
                    }
                    Err(outcome) => {
                        let unavailable =
                            outcome == Outcome::Ignore(IgnoreReason::StateUnavailable);
                        let result = if unavailable {
                            "unavailable"
                        } else {
                            "refused"
                        };
                        crate::metrics::inc_evicted_state_rechecks(result);
                        outcome
                    }
                };
            }
            object.stateful_checks(&store)
        });
        let _ = actor
            .send(GossipVerdict {
                id,
                outcome,
                object,
                check,
            })
            .inspect_err(|_| warn!("P2P actor stopped before a gossip verdict arrived"));
    });
}

/// `checks()`, with a panic turned into `Ignore(Internal)`.
///
/// A panic inside validation (a `Store` read's `.expect()` on a DB error, say)
/// must still produce a verdict, or gossipsub would hold the message until its
/// cache evicts it. The blocking thread's permit is unaffected either way: it
/// drops on unwind exactly as it would on a normal return.
pub(crate) fn guarded(checks: impl FnOnce() -> Outcome) -> Outcome {
    catch_unwind(AssertUnwindSafe(checks)).unwrap_or_else(|payload| {
        let panic_message = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string panic payload>");
        error!(
            panic_message,
            "Beacon gossip validation panicked; reporting Ignore(Internal)"
        );
        Outcome::Ignore(IgnoreReason::Internal)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ethlambda_network_api::P2PToBlockChain;
    use ethlambda_state_transition::beacon::gossip::{QueueReason, RejectReason};
    use ethlambda_state_transition::beacon::sync_committee_pool::Handoff;
    use ethlambda_types::attestation::{SignedAggregatedAttestation, SignedAttestation};
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::{
        AttestationData, Checkpoint, electra, gloas, phase0,
    };
    use ethlambda_types::beacon::operation::WireAttesterSlashing;
    use spawned_concurrency::error::ActorError;

    use super::*;
    use crate::test_support::{
        RecordingChain, envelope, unconnected_beacon_server, valid_shaped_sidecar,
    };

    /// A minimal fulu block for a given `(slot, proposer)`: `settle` and
    /// `record_seen` only ever read those two fields plus the root passed
    /// alongside, so nothing else about the block's shape matters here.
    fn fulu_block(slot: u64, proposer: u64) -> SignedBeaconBlock {
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: proposer,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        })
    }

    /// A minimal phase0 aggregate at `(slot, aggregator)`: only what
    /// `settle`/`record_seen` and `forward` read is meaningful, nothing here
    /// is signature-valid. Mirrors `beacon_aggregates`'s own test helper in
    /// `ethlambda-blockchain`.
    fn phase0_aggregate(slot: u64, aggregator: u64) -> SignedAggregateAndProof {
        SignedAggregateAndProof::Phase0(phase0::SignedAggregateAndProof {
            message: phase0::AggregateAndProof {
                aggregator_index: aggregator,
                aggregate: phase0::Attestation {
                    aggregation_bits: phase0::AggregationBits::with_length(1).unwrap(),
                    data: AttestationData {
                        slot,
                        index: 0,
                        beacon_block_root: Root::ZERO,
                        source: Checkpoint::default(),
                        target: Checkpoint {
                            epoch: slot / 32,
                            root: Root::ZERO,
                        },
                    },
                    signature: Default::default(),
                },
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        })
    }

    /// A one-member electra aggregate at `(slot, aggregator)`, from committee
    /// 0. Same reasoning as [`phase0_aggregate`]: `forward` runs after the
    /// stateful checks, so nothing here needs to be signature-valid.
    fn electra_aggregate(slot: u64, aggregator: u64) -> SignedAggregateAndProof {
        let mut aggregation_bits = electra::AggregationBits::with_length(1).unwrap();
        aggregation_bits.set(0, true).unwrap();
        let mut committee_bits = electra::CommitteeBits::default();
        committee_bits.set(0, true).unwrap();
        SignedAggregateAndProof::Electra(electra::SignedAggregateAndProof {
            message: electra::AggregateAndProof {
                aggregator_index: aggregator,
                aggregate: electra::Attestation {
                    aggregation_bits,
                    data: AttestationData {
                        slot,
                        index: 0,
                        beacon_block_root: Root::ZERO,
                        source: Checkpoint::default(),
                        target: Checkpoint {
                            epoch: slot / 32,
                            root: Root::ZERO,
                        },
                    },
                    signature: Default::default(),
                    committee_bits,
                },
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        })
    }

    /// A minimal electra `SingleAttestation` at `(slot, attester)`. Same
    /// reasoning as [`phase0_aggregate`].
    fn electra_attestation(slot: u64, attester: u64) -> SingleAttestation {
        SingleAttestation {
            committee_index: 0,
            attester_index: attester,
            data: AttestationData {
                slot,
                index: 0,
                beacon_block_root: Root::ZERO,
                source: Checkpoint::default(),
                target: Checkpoint {
                    epoch: slot / 32,
                    root: Root::ZERO,
                },
            },
            signature: Default::default(),
        }
    }

    #[tokio::test]
    async fn the_first_accept_for_a_block_key_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = Validated::Block {
            block: Box::new(fulu_block(5, 1)),
            block_root: Some(Root::repeat_byte(1)),
        };

        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
    }

    #[tokio::test]
    async fn a_queued_or_rejected_block_records_nothing() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = Validated::Block {
            block: Box::new(fulu_block(5, 1)),
            block_root: Some(Root::repeat_byte(1)),
        };

        assert_eq!(
            settle(
                &mut server,
                Outcome::Queue(QueueReason::ParentUnknown),
                &object
            ),
            Outcome::Queue(QueueReason::ParentUnknown)
        );
        assert_eq!(
            settle(
                &mut server,
                Outcome::Reject(RejectReason::BadSignature),
                &object
            ),
            Outcome::Reject(RejectReason::BadSignature)
        );
        // Neither the queue nor the reject recorded the key, so a later
        // Accept for it still stands.
        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
    }

    #[tokio::test]
    async fn the_first_accept_for_a_column_key_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = Validated::Column(Box::new(DataColumnSidecar::Fulu(valid_shaped_sidecar(
            5, 0,
        ))));

        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
    }

    #[tokio::test]
    async fn the_first_accept_for_an_aggregate_key_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = Validated::Aggregate {
            aggregate: Box::new(phase0_aggregate(5, 1)),
            attesting_indices: Vec::new(),
        };

        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
    }

    #[tokio::test]
    async fn the_first_accept_for_an_attestation_key_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = Validated::Attestation {
            attestation: Box::new(electra_attestation(5, 1)),
            subnet_id: 0,
        };

        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
    }

    /// `block_gossip` names blocks that passed validation. A queued block is
    /// still forwarded, to import once it can, but is not announced; one the
    /// validation pool never judged (`Overloaded`) is not forwarded at all.
    #[tokio::test]
    async fn only_an_accepted_gossip_block_is_announced() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let chain = Arc::new(RecordingChain::default());
        server.blockchain = Some(chain.clone());
        let block = || Validated::Block {
            block: Box::new(fulu_block(5, 1)),
            block_root: Some(Root::repeat_byte(1)),
        };

        block().forward(&server, Instant::now(), Outcome::Accept);
        block().forward(
            &server,
            Instant::now(),
            Outcome::Queue(QueueReason::ParentUnknown),
        );
        block().forward(
            &server,
            Instant::now(),
            Outcome::Ignore(IgnoreReason::Overloaded),
        );

        assert_eq!(
            *chain.announcements.lock().unwrap(),
            [BlockAnnouncement::Announce, BlockAnnouncement::Silent]
        );
    }

    /// The chain actor applies an aggregate without verifying it again, so
    /// one no check accepted must not reach it. `Overloaded` stands in for
    /// every outcome but `Accept`, the one `forward`'s guard lets through.
    #[tokio::test]
    async fn an_overloaded_aggregate_is_not_forwarded() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let chain = Arc::new(RecordingChain::default());
        server.blockchain = Some(chain.clone());
        let object = Validated::Aggregate {
            aggregate: Box::new(phase0_aggregate(5, 1)),
            attesting_indices: Vec::new(),
        };

        object.forward(
            &server,
            Instant::now(),
            Outcome::Ignore(IgnoreReason::Overloaded),
        );

        assert!(chain.aggregates.lock().unwrap().is_empty());
    }

    /// A block reaches the chain actor only on the outcomes that mean its
    /// signature verified: a block the validation pool had no permit for was
    /// never judged at all, so it is dropped rather than handed on.
    #[tokio::test]
    async fn only_an_accepted_or_queued_block_is_forwarded() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let forwarded = |server: &mut P2PServer, outcome: Outcome| {
            let chain = Arc::new(RecordingChain::default());
            server.blockchain = Some(chain.clone());
            let object = Validated::Block {
                block: Box::new(fulu_block(5, 1)),
                block_root: Some(Root::repeat_byte(5)),
            };
            object.forward(server, Instant::now(), outcome);
            !chain.announcements.lock().unwrap().is_empty()
        };

        assert!(forwarded(&mut server, Outcome::Accept));
        assert!(forwarded(
            &mut server,
            Outcome::Queue(QueueReason::ParentNotReady)
        ));
        assert!(!forwarded(
            &mut server,
            Outcome::Ignore(IgnoreReason::Overloaded)
        ));
        assert!(!forwarded(
            &mut server,
            Outcome::Ignore(IgnoreReason::SignatureUnverified)
        ));
        assert!(!forwarded(
            &mut server,
            Outcome::Reject(RejectReason::BadSignature)
        ));
    }

    /// An accepted electra aggregate is what block production packs other
    /// nodes' votes from, so `forward` has to put it in the pool; a phase0 one
    /// has no place there, since the pool holds electra attestations.
    #[tokio::test]
    async fn an_accepted_electra_aggregate_is_pooled_and_a_phase0_one_is_not() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let forward_accepted = |aggregate| {
            Validated::Aggregate {
                aggregate: Box::new(aggregate),
                attesting_indices: Vec::new(),
            }
            .forward(&server, Instant::now(), Outcome::Accept)
        };

        forward_accepted(phase0_aggregate(5, 1));
        assert!(
            server
                .store
                .attestation_pool()
                .block_candidates()
                .is_empty()
        );

        forward_accepted(electra_aggregate(5, 1));
        let SignedAggregateAndProof::Electra(expected) = electra_aggregate(5, 1) else {
            unreachable!("built as electra")
        };
        assert_eq!(
            server.store.attestation_pool().block_candidates(),
            vec![expected.message.aggregate]
        );
    }

    /// A gloas aggregate is pooled as the electra-shaped aggregate it converts
    /// to, since the pool holds electra's shape.
    #[tokio::test]
    async fn an_accepted_gloas_aggregate_is_pooled_in_the_pools_shape() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let SignedAggregateAndProof::Electra(electra_signed) = electra_aggregate(5, 1) else {
            unreachable!("built as electra")
        };
        let expected = electra_signed.message.aggregate;
        let gloas_signed = gloas::SignedAggregateAndProof {
            message: gloas::AggregateAndProof {
                aggregator_index: 1,
                aggregate: gloas::Attestation::from(&expected),
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        };
        Validated::Aggregate {
            aggregate: Box::new(SignedAggregateAndProof::Gloas(gloas_signed)),
            attesting_indices: Vec::new(),
        }
        .forward(&server, Instant::now(), Outcome::Accept);
        assert_eq!(
            server.store.attestation_pool().block_candidates(),
            vec![expected]
        );
    }

    /// An accepted aggregate names its aggregator and every attester its
    /// signature verified; all of them count as live for its target epoch.
    #[tokio::test]
    async fn an_accepted_aggregate_marks_its_aggregator_and_attesters_live() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let slot = 40;
        Validated::Aggregate {
            aggregate: Box::new(electra_aggregate(slot, 7)),
            attesting_indices: vec![11, 12],
        }
        .forward(&server, Instant::now(), Outcome::Accept);

        let observed = server.store.observed_liveness();
        let epoch = slot / 32;
        for validator in [7, 11, 12] {
            assert!(observed.is_live(epoch, validator), "{validator}");
        }
        assert!(!observed.is_live(epoch, 13));
    }

    #[tokio::test]
    async fn an_accepted_subnet_attestation_marks_its_attester_live() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        Validated::Attestation {
            attestation: Box::new(electra_attestation(40, 5)),
            subnet_id: 0,
        }
        .forward(&server, Instant::now(), Outcome::Accept);
        assert!(server.store.observed_liveness().is_live(40 / 32, 5));
    }

    /// Liveness rests on the same verdict the pool does: an object that was
    /// not accepted proves nothing about the validators it names.
    #[tokio::test]
    async fn an_object_that_was_not_accepted_marks_nobody_live() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        Validated::Aggregate {
            aggregate: Box::new(electra_aggregate(40, 7)),
            attesting_indices: vec![11],
        }
        .forward(
            &server,
            Instant::now(),
            Outcome::Ignore(IgnoreReason::Overloaded),
        );
        let observed = server.store.observed_liveness();
        assert!(!observed.is_live(1, 7));
        assert!(!observed.is_live(1, 11));
    }

    /// Only `Accept` means the signatures were verified; anything else must
    /// stay out of the pool, since one unverified attestation fails the
    /// whole block it is packed into.
    #[tokio::test]
    async fn an_aggregate_that_was_not_accepted_is_not_pooled() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        Validated::Aggregate {
            aggregate: Box::new(electra_aggregate(5, 1)),
            attesting_indices: Vec::new(),
        }
        .forward(
            &server,
            Instant::now(),
            Outcome::Ignore(IgnoreReason::Overloaded),
        );
        assert!(
            server
                .store
                .attestation_pool()
                .block_candidates()
                .is_empty()
        );
    }

    /// Before PQ a subnet attestation is never forwarded, on any outcome,
    /// `Accept` included: see `Validated::forward`'s own documentation for
    /// why.
    #[tokio::test]
    async fn a_subnet_attestation_is_never_forwarded_even_on_accept() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let chain = Arc::new(RecordingChain::default());
        server.blockchain = Some(chain.clone());
        let object = Validated::Attestation {
            attestation: Box::new(electra_attestation(5, 1)),
            subnet_id: 0,
        };

        object.forward(&server, Instant::now(), Outcome::Accept);

        assert!(chain.aggregates.lock().unwrap().is_empty());
    }

    /// A sink that keeps what p2p reported, with a switchable audience:
    /// subscribed to everything, or with `only`, to those kinds alone.
    #[derive(Default)]
    struct RecordingSink {
        subscribed: bool,
        only: Option<Vec<GossipEventKind>>,
        events: std::sync::Mutex<Vec<GossipEvent>>,
    }

    impl ethlambda_network_api::GossipEventSink for RecordingSink {
        fn has_subscribers(&self) -> bool {
            self.subscribed
        }

        fn has_subscribers_for(&self, kind: GossipEventKind) -> bool {
            match &self.only {
                Some(kinds) => kinds.contains(&kind),
                None => self.subscribed,
            }
        }

        fn emit(&self, event: GossipEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    /// The attestation's clone is asked for by its own topic: a sink whose
    /// subscribers follow other topics alone (it still has subscribers)
    /// gets nothing, one following `single_attestation` gets the event.
    #[tokio::test]
    async fn a_subnet_attestation_is_cloned_only_for_its_own_topic() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let forward = |server: &P2PServer| {
            Validated::Attestation {
                attestation: Box::new(electra_attestation(5, 1)),
                subnet_id: 0,
            }
            .forward(server, Instant::now(), Outcome::Accept)
        };

        let elsewhere = Arc::new(RecordingSink {
            subscribed: true,
            only: Some(vec![
                GossipEventKind::ExecutionPayloadBid,
                GossipEventKind::VoluntaryExit,
            ]),
            ..Default::default()
        });
        server.gossip_events = Some(elsewhere.clone());
        forward(&server);
        assert!(elsewhere.events.lock().unwrap().is_empty());

        let own = Arc::new(RecordingSink {
            subscribed: true,
            only: Some(vec![GossipEventKind::SingleAttestation]),
            ..Default::default()
        });
        server.gossip_events = Some(own.clone());
        forward(&server);
        let events = own.events.lock().unwrap();
        assert!(matches!(
            events.as_slice(),
            [GossipEvent::SingleAttestation(_)]
        ));
    }

    /// A subnet attestation reaches the event sink on `Accept` alone, and only
    /// when someone listens.
    #[tokio::test]
    async fn an_accepted_subnet_attestation_reaches_the_event_sink_only_when_listened_to() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let forward = |server: &P2PServer, outcome| {
            Validated::Attestation {
                attestation: Box::new(electra_attestation(5, 1)),
                subnet_id: 0,
            }
            .forward(server, Instant::now(), outcome)
        };

        // No subscriber: the `has_subscribers` guard keeps even an accepted
        // attestation from being cloned and sent.
        let silent = Arc::new(RecordingSink::default());
        server.gossip_events = Some(silent.clone());
        forward(&server, Outcome::Accept);
        assert!(silent.events.lock().unwrap().is_empty());

        let sink = Arc::new(RecordingSink {
            subscribed: true,
            ..Default::default()
        });
        server.gossip_events = Some(sink.clone());
        forward(&server, Outcome::Ignore(IgnoreReason::Overloaded));
        forward(&server, Outcome::Reject(RejectReason::BadSignature));
        assert!(sink.events.lock().unwrap().is_empty());
        forward(&server, Outcome::Accept);
        let events = sink.events.lock().unwrap();
        let [GossipEvent::SingleAttestation(attestation)] = events.as_slice() else {
            panic!("expected exactly one single attestation event, got {events:?}");
        };
        assert_eq!(**attestation, electra_attestation(5, 1));
    }

    /// What `forward` handed the chain actor, by method.
    #[derive(Debug, PartialEq)]
    enum Sent {
        Envelope(EnvelopeColumns),
        PayloadAttestation,
        ProposerPreferences(u64),
        PqAttestation(ValidatorIndex),
        AttesterSlashing(WireAttesterSlashing),
    }

    /// A chain actor stand-in that reports only the gloas deliveries and the
    /// attester slashings.
    struct GloasRecorder(tokio::sync::mpsc::UnboundedSender<Sent>);

    impl P2PToBlockChain for GloasRecorder {
        fn new_block(
            &self,
            _block: SignedBeaconBlock,
            _source: BlockSource,
            _arrival: BlockArrival,
            _announcement: BlockAnnouncement,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_attestation(&self, _attestation: SignedAttestation) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_aggregated_attestation(
            &self,
            _attestation: SignedAggregatedAttestation,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_data_column_sidecars(
            &self,
            _sidecars: Vec<DataColumnSidecar>,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn data_column_sidecars_awaiting_parent(
            &self,
            _sidecars: Vec<DataColumnSidecar>,
            _signature: ethlambda_network_api::HeaderSignature,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_beacon_aggregate(
            &self,
            _aggregate: Box<SignedAggregateAndProof>,
            _attesting_indices: Vec<ValidatorIndex>,
            _arrival: AggregateArrival,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_pq_attestation(
            &self,
            attestation: Box<pq::SingleAttestation>,
        ) -> Result<(), ActorError> {
            let _ = self.0.send(Sent::PqAttestation(attestation.attester_index));
            Ok(())
        }
        fn new_execution_payload_envelope(
            &self,
            _envelope: Box<SignedExecutionPayloadEnvelope>,
            _arrival: BlockArrival,
            columns: EnvelopeColumns,
        ) -> Result<(), ActorError> {
            let _ = self.0.send(Sent::Envelope(columns));
            Ok(())
        }
        fn new_payload_attestation_message(
            &self,
            _message: PayloadAttestationMessage,
            _arrival: BlockArrival,
        ) -> Result<(), ActorError> {
            let _ = self.0.send(Sent::PayloadAttestation);
            Ok(())
        }
        fn new_proposer_preferences(&self, proposal_slot: u64) -> Result<(), ActorError> {
            let _ = self.0.send(Sent::ProposerPreferences(proposal_slot));
            Ok(())
        }
        fn new_attester_slashing(&self, slashing: WireAttesterSlashing) -> Result<(), ActorError> {
            let _ = self.0.send(Sent::AttesterSlashing(slashing));
            Ok(())
        }
    }

    pub(crate) fn payload_attestation(slot: u64, validator: u64) -> PayloadAttestationMessage {
        let mut message = gloas::PayloadAttestationMessage {
            validator_index: validator,
            data: Default::default(),
            signature: Default::default(),
        };
        message.data.slot = slot;
        message.into()
    }

    #[tokio::test]
    async fn the_first_accept_for_an_envelope_key_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = Validated::Envelope(Box::new(envelope(1, 3)));

        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
        // A queued envelope records nothing, so a later accept still stands.
        let other = Validated::Envelope(Box::new(envelope(2, 3)));
        assert_eq!(
            settle(
                &mut server,
                Outcome::Queue(QueueReason::BlockUnknown),
                &other
            ),
            Outcome::Queue(QueueReason::BlockUnknown)
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &other),
            Outcome::Accept
        );
    }

    #[tokio::test]
    async fn the_first_accept_for_a_payload_attestation_key_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = Validated::PayloadAttestation(payload_attestation(5, 1));

        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
    }

    /// An envelope reaches the chain actor on `Accept` and on `Queue` (the
    /// actor holds it for its block), and on nothing else.
    #[tokio::test]
    async fn an_envelope_is_forwarded_on_accept_and_queue_only() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(GloasRecorder(sender)));

        let forward = |outcome| {
            Validated::Envelope(Box::new(envelope(1, 3))).forward(&server, Instant::now(), outcome)
        };
        forward(Outcome::Accept);
        assert_eq!(
            received.try_recv(),
            Ok(Sent::Envelope(EnvelopeColumns::NotHeld))
        );
        forward(Outcome::Queue(QueueReason::BlockUnknown));
        assert_eq!(
            received.try_recv(),
            Ok(Sent::Envelope(EnvelopeColumns::NotHeld))
        );
        forward(Outcome::Ignore(IgnoreReason::Overloaded));
        forward(Outcome::Reject(RejectReason::BadSignature));
        assert!(received.try_recv().is_err());
    }

    /// A payload attestation reaches the chain actor on `Accept` alone.
    #[tokio::test]
    async fn a_payload_attestation_is_forwarded_on_accept_only() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(GloasRecorder(sender)));

        let forward = |outcome| {
            Validated::PayloadAttestation(payload_attestation(5, 1)).forward(
                &server,
                Instant::now(),
                outcome,
            )
        };
        forward(Outcome::Ignore(IgnoreReason::UnknownBlock));
        forward(Outcome::Ignore(IgnoreReason::Overloaded));
        forward(Outcome::Reject(RejectReason::NotInPtc));
        assert!(received.try_recv().is_err());
        forward(Outcome::Accept);
        assert_eq!(received.try_recv(), Ok(Sent::PayloadAttestation));
    }

    /// An unsigned double vote by `validators`: only what `forward` reads is
    /// meaningful.
    fn attester_slashing(validators: &[u64]) -> electra::AttesterSlashing {
        let half = |head: u8| electra::IndexedAttestation {
            attesting_indices: validators.to_vec().try_into().expect("a short index list"),
            data: AttestationData {
                beacon_block_root: Root::repeat_byte(head),
                ..Default::default()
            },
            signature: Default::default(),
        };
        electra::AttesterSlashing {
            attestation_1: half(1),
            attestation_2: half(2),
        }
    }

    /// An attester slashing reaches the chain actor on `Accept` alone, for
    /// fork choice's equivocation set, and still does when the pool has no
    /// room for it, PQ's as well as electra's. No other operation reaches it.
    #[tokio::test]
    async fn an_attester_slashing_is_forwarded_on_accept_only() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(GloasRecorder(sender)));
        *server.store.operation_pool() =
            ethlambda_storage::pools::OperationPool::with_attester_slashing_budget(0);
        let slashing = attester_slashing(&[3, 5]);
        let pq_half = |head: u8| pq::IndexedAttestation {
            attesting_indices: vec![3u64, 5].try_into().expect("a short index list"),
            data: AttestationData {
                beacon_block_root: Root::repeat_byte(head),
                ..Default::default()
            },
            signature: Default::default(),
        };
        let pq_slashing = Box::new(pq::AttesterSlashing {
            attestation_1: pq_half(1),
            attestation_2: pq_half(2),
        });
        let forward = |operation, outcome| {
            Validated::Operation(Box::new(operation)).forward(&server, Instant::now(), outcome)
        };

        for outcome in [
            Outcome::Ignore(IgnoreReason::AlreadySeen),
            Outcome::Ignore(IgnoreReason::Overloaded),
            Outcome::Reject(RejectReason::InvalidOperation),
        ] {
            forward(BeaconOperation::AttesterSlashing(slashing.clone()), outcome);
            forward(
                BeaconOperation::PqAttesterSlashing(pq_slashing.clone()),
                outcome,
            );
        }
        let exit = ethlambda_types::beacon::containers::shared::SignedVoluntaryExit::default();
        forward(BeaconOperation::VoluntaryExit(exit), Outcome::Accept);
        forward(
            BeaconOperation::PqProposerSlashing(Default::default()),
            Outcome::Accept,
        );
        assert!(received.try_recv().is_err());

        forward(
            BeaconOperation::AttesterSlashing(slashing.clone()),
            Outcome::Accept,
        );
        assert_eq!(
            received.try_recv(),
            Ok(Sent::AttesterSlashing(WireAttesterSlashing::Electra(
                Box::new(slashing)
            )))
        );
        forward(
            BeaconOperation::PqAttesterSlashing(pq_slashing.clone()),
            Outcome::Accept,
        );
        assert_eq!(
            received.try_recv(),
            Ok(Sent::AttesterSlashing(WireAttesterSlashing::Pq(
                pq_slashing
            )))
        );
        let pool = server.store.operation_pool();
        assert!(
            pool.attester_slashings().is_empty() && pool.pq_attester_slashings().is_empty(),
            "the pool had no room for either"
        );
    }

    /// A slashing whose checks finished once EIP-8560 applied is ignored, not
    /// accepted: `forward` pools, reports and hands on only an `Accept`, and
    /// gossipsub relays nothing else. It is not recorded as seen either, and
    /// no other operation is touched.
    #[tokio::test]
    async fn eip_8560_ignores_an_attester_slashing_accepted_after_it_applies() {
        let config = Config::mainnet()
            .with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Gloas, 0)
            .with_attester_slashings_disabled_epoch(0);
        let mut server = unconnected_beacon_server(config, 0).await;
        let slashing = Validated::Operation(Box::new(BeaconOperation::AttesterSlashing(
            attester_slashing(&[3, 5]),
        )));
        assert_eq!(
            settle(&mut server, Outcome::Accept, &slashing),
            Outcome::Ignore(IgnoreReason::AttesterSlashingsDisabled)
        );
        let rejected = Outcome::Reject(RejectReason::BadSignature);
        assert_eq!(settle(&mut server, rejected, &slashing), rejected);
        let exit = Validated::Operation(Box::new(BeaconOperation::VoluntaryExit(
            ethlambda_types::beacon::containers::shared::SignedVoluntaryExit::default(),
        )));
        assert_eq!(settle(&mut server, Outcome::Accept, &exit), Outcome::Accept);

        server.store.set_enforce_eip_8560(false);
        assert_eq!(
            settle(&mut server, Outcome::Accept, &slashing),
            Outcome::Accept,
            "ignored above without being recorded"
        );
    }

    /// An accepted payload attestation is pooled for block production, with
    /// or without a chain actor attached; any other outcome stays out, since
    /// one unverified share fails the aggregate it is packed into.
    #[tokio::test]
    async fn an_accepted_payload_attestation_is_pooled_and_others_are_not() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let forward = |outcome| {
            Validated::PayloadAttestation(payload_attestation(5, 1)).forward(
                &server,
                Instant::now(),
                outcome,
            )
        };
        forward(Outcome::Ignore(IgnoreReason::Overloaded));
        forward(Outcome::Reject(RejectReason::NotInPtc));
        assert!(
            server
                .payload_attestation_pool
                .lock()
                .unwrap()
                .all(None)
                .is_empty()
        );
        forward(Outcome::Accept);
        assert_eq!(
            server
                .payload_attestation_pool
                .lock()
                .unwrap()
                .all(None)
                .into_iter()
                .map(PayloadAttestationMessage::from)
                .collect::<Vec<_>>(),
            vec![payload_attestation(5, 1)]
        );
    }

    /// The pool an aggregate or a subnet attestation draws its stateful-check
    /// permit from is not the pool a block or a column draws from: exhausting
    /// one must leave the other untouched, or a burst on this topic could
    /// make a block or a column answer `Ignore(Overloaded)` too.
    ///
    /// An envelope shares the block pool and a payload attestation the
    /// attestation pool, for the same reason: a slot's committee votes arrive
    /// in a burst that must not starve block validation.
    #[tokio::test]
    async fn the_block_column_and_attestation_permit_pools_are_independent() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let attestation_permits_before = server.attestation_validation_permits.available_permits();

        let same_pool = |a: &std::sync::Arc<tokio::sync::Semaphore>, b: &std::sync::Arc<_>| {
            std::sync::Arc::ptr_eq(a, b)
        };
        let envelope = Validated::Envelope(Box::new(envelope(1, 3)));
        let vote = Validated::PayloadAttestation(payload_attestation(5, 1));
        assert!(same_pool(
            permits_for(&server, &envelope),
            &server.gossip_validation_permits
        ));
        assert!(same_pool(
            permits_for(&server, &vote),
            &server.attestation_validation_permits
        ));

        let mut held = Vec::new();
        while let Ok(permit) = server.gossip_validation_permits.clone().try_acquire_owned() {
            held.push(permit);
        }
        assert_eq!(server.gossip_validation_permits.available_permits(), 0);

        assert_eq!(
            server.attestation_validation_permits.available_permits(),
            attestation_permits_before
        );
        assert!(server.attestation_validation_permits.try_acquire().is_ok());
    }

    /// Attester slashings draw from a small pool of their own, labelled for
    /// the pool metrics: a burst of them exhausting it leaves the block and
    /// column pool and the attestation pool (which the other operation
    /// topics still share) whole, and an object of each still gets a permit.
    #[tokio::test]
    async fn an_attester_slashing_burst_leaves_block_and_attestation_permits_free() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let slashing = Validated::Operation(Box::new(BeaconOperation::AttesterSlashing(
            attester_slashing(&[3, 5]),
        )));
        let exit = Validated::Operation(Box::new(BeaconOperation::VoluntaryExit(
            ethlambda_types::beacon::containers::shared::SignedVoluntaryExit::default(),
        )));
        let block_like = Validated::Envelope(Box::new(envelope(1, 3)));
        let vote = Validated::PayloadAttestation(payload_attestation(5, 1));

        let slashing_pool = &server.attester_slashing_validation_permits;
        assert!(Arc::ptr_eq(permits_for(&server, &slashing), slashing_pool));
        assert!(crate::metrics::VALIDATION_POOLS.contains(&pool_of(&slashing)));
        for other in [&exit, &block_like, &vote] {
            assert!(!Arc::ptr_eq(permits_for(&server, other), slashing_pool));
        }
        assert!(Arc::ptr_eq(
            permits_for(&server, &exit),
            &server.attestation_validation_permits
        ));

        let gossip_before = server.gossip_validation_permits.available_permits();
        let attestation_before = server.attestation_validation_permits.available_permits();
        let mut held = Vec::new();
        while let Ok(permit) = permits_for(&server, &slashing).clone().try_acquire_owned() {
            held.push(permit);
        }
        assert_eq!(held.len(), crate::ATTESTER_SLASHING_VALIDATION_PERMITS);
        assert_eq!(slashing_pool.available_permits(), 0);

        assert_eq!(
            server.gossip_validation_permits.available_permits(),
            gossip_before
        );
        assert_eq!(
            server.attestation_validation_permits.available_permits(),
            attestation_before
        );
        for other in [&exit, &block_like, &vote] {
            assert!(
                permits_for(&server, other)
                    .clone()
                    .try_acquire_owned()
                    .is_ok(),
                "a block, attestation or other operation still gets a permit"
            );
        }
    }

    /// A gossip block's root is computed by its stateful checks, on the
    /// thread they run on (the blocking worker), exactly once, and kept for
    /// the verdict's settlement.
    #[tokio::test]
    async fn the_stateful_checks_compute_a_gossip_blocks_root_once() {
        use ethlambda_types::beacon::containers::message_roots_computed;

        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let block = SignedBeaconBlock::Phase0(
            ethlambda_types::beacon::containers::phase0::SignedBeaconBlock {
                message: ethlambda_types::beacon::containers::phase0::BeaconBlock {
                    slot: 1,
                    proposer_index: 0,
                    parent_root: Root::repeat_byte(0x42),
                    state_root: Root::ZERO,
                    body: Default::default(),
                },
                signature: Default::default(),
            },
        );
        let root = block.message_hash_tree_root();
        let mut object = Validated::Block {
            block: Box::new(block),
            block_root: None,
        };

        let before = message_roots_computed::on_this_thread();
        object.stateful_checks(&server.store);
        assert_eq!(message_roots_computed::on_this_thread(), before + 1);
        let Validated::Block { block_root, .. } = &object else {
            unreachable!("built as a block");
        };
        assert_eq!(*block_root, Some(root));
        object.stateful_checks(&server.store);
        assert_eq!(
            message_roots_computed::on_this_thread(),
            before + 1,
            "the root is kept, not computed again"
        );
    }

    fn bid(slot: u64, builder_index: u64, value: u64) -> SignedExecutionPayloadBid {
        let mut bid = gloas::SignedExecutionPayloadBid::default();
        bid.message.slot = slot;
        bid.message.builder_index = builder_index;
        bid.message.value = value;
        bid.into()
    }

    fn preferences(proposal_slot: u64, validator: u64) -> SignedProposerPreferences {
        let mut preferences = gloas::SignedProposerPreferences::default();
        preferences.message.proposal_slot = proposal_slot;
        preferences.message.validator_index = validator;
        preferences.into()
    }

    /// A bid object as its stateful checks leave it on `Accept`, with a
    /// limit that never binds.
    fn bid_object(server: &P2PServer, bid: SignedExecutionPayloadBid) -> Validated {
        Validated::ExecutionPayloadBid {
            bid: Box::new(bid),
            market: server.builder_market.clone(),
            bid_limit: u64::MAX,
        }
    }

    /// Needs the real market (Agent A): its stub never records.
    #[tokio::test]
    async fn the_first_accept_for_a_bid_key_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = bid_object(&server, bid(5, 3, 10));

        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
        // Anything but an accept records nothing. The value must beat the
        // best one recorded for the same (slot, parent), or the spec's
        // highest-bid rule would ignore it on its own account.
        let other = bid_object(&server, bid(5, 4, 11));
        assert_eq!(
            settle(
                &mut server,
                Outcome::Ignore(IgnoreReason::StateUnavailable),
                &other
            ),
            Outcome::Ignore(IgnoreReason::StateUnavailable)
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &other),
            Outcome::Accept
        );
    }

    /// An accepted bid is pooled in the market the API and `produceBlockV4`
    /// read. Needs the real market (Agent A).
    #[tokio::test]
    async fn an_accepted_bid_is_pooled_in_the_shared_market() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let signed = bid(5, 3, 10);
        let object = bid_object(&server, signed.clone());
        assert!(!server.builder_market.contains_bid(&signed));

        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert!(server.builder_market.contains_bid(&signed));
        assert_eq!(
            server.builder_market.bids_for(
                5,
                signed.message().parent_block_root,
                signed.message().parent_block_hash
            ),
            vec![signed]
        );
    }

    /// Needs the real market (Agent A).
    #[tokio::test]
    async fn the_first_accept_for_a_preferences_key_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = Validated::ProposerPreferences(Box::new(preferences(40, 5)));

        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
        assert!(server.builder_market.preferences(40, Root::ZERO).is_some());
    }

    /// A bid never reaches the chain actor, on any outcome. Preferences reach
    /// it on `Accept` alone, and only as their proposal slot: the market holds
    /// them, and the actor's `payload_attributes` event reads them there.
    #[tokio::test]
    async fn only_accepted_preferences_reach_the_chain_actor_and_only_as_a_slot() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(GloasRecorder(sender)));

        for outcome in [
            Outcome::Accept,
            Outcome::Queue(QueueReason::BlockUnknown),
            Outcome::Ignore(IgnoreReason::Overloaded),
        ] {
            bid_object(&server, bid(5, 3, 10)).forward(&server, Instant::now(), outcome);
        }
        assert!(received.try_recv().is_err());

        for outcome in [
            Outcome::Queue(QueueReason::BlockUnknown),
            Outcome::Ignore(IgnoreReason::Overloaded),
            Outcome::Reject(RejectReason::BadSignature),
        ] {
            Validated::ProposerPreferences(Box::new(preferences(40, 5))).forward(
                &server,
                Instant::now(),
                outcome,
            );
        }
        assert!(received.try_recv().is_err());
        Validated::ProposerPreferences(Box::new(preferences(40, 5))).forward(
            &server,
            Instant::now(),
            Outcome::Accept,
        );
        assert_eq!(received.try_recv(), Ok(Sent::ProposerPreferences(40)));
    }

    /// Bids and preferences draw from a pool of their own, so a burst of them
    /// cannot starve blocks, columns or attestations, and the reverse.
    #[tokio::test]
    async fn the_builder_permit_pool_is_independent_of_the_others() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let bid = bid_object(&server, bid(5, 3, 10));
        let preferences = Validated::ProposerPreferences(Box::new(preferences(40, 5)));
        for object in [&bid, &preferences] {
            assert!(Arc::ptr_eq(
                permits_for(&server, object),
                &server.builder_validation_permits
            ));
        }

        let gossip_before = server.gossip_validation_permits.available_permits();
        let attestation_before = server.attestation_validation_permits.available_permits();
        let mut held = Vec::new();
        while let Ok(permit) = server
            .builder_validation_permits
            .clone()
            .try_acquire_owned()
        {
            held.push(permit);
        }
        // Exhausted: a bid's stateful checks would answer `Ignore(Overloaded)`.
        assert_eq!(server.builder_validation_permits.available_permits(), 0);
        assert!(
            permits_for(&server, &bid)
                .clone()
                .try_acquire_owned()
                .is_err()
        );
        assert_eq!(
            server.gossip_validation_permits.available_permits(),
            gossip_before
        );
        assert_eq!(
            server.attestation_validation_permits.available_permits(),
            attestation_before
        );
    }

    /// An accepted envelope is a known payload for bid validation. Needs the
    /// real market (Agent A).
    #[tokio::test]
    async fn an_accepted_envelope_becomes_a_known_payload() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let signed = envelope(1, 3);
        let hash = signed.payload().block_hash;
        assert!(server.builder_market.known_payload(hash).is_none());
        let object = Validated::Envelope(Box::new(signed));

        // A queued envelope has not been judged, so it is not known.
        settle(
            &mut server,
            Outcome::Queue(QueueReason::BlockUnknown),
            &object,
        );
        assert!(server.builder_market.known_payload(hash).is_none());

        settle(&mut server, Outcome::Accept, &object);
        assert!(server.builder_market.known_payload(hash).is_some());
    }

    /// The node's own envelope is known too, since gossip never echoes it.
    /// Needs the real market (Agent A).
    #[tokio::test]
    async fn a_published_envelope_becomes_a_known_payload() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let signed = envelope(2, 3);
        let hash = signed.payload().block_hash;
        assert!(server.builder_market.known_payload(hash).is_none());

        crate::gossipsub::publish_execution_payload_envelope(&mut server, signed, Vec::new(), None)
            .await;

        assert!(server.builder_market.known_payload(hash).is_some());
    }

    /// The chain actor is told when this node's own columns come with its own
    /// envelope, and only then.
    #[tokio::test]
    async fn a_published_envelope_says_whether_its_columns_come_with_it() {
        let sidecar = DataColumnSidecar::Gloas(Default::default());
        for (sidecars, columns) in [
            (vec![sidecar], EnvelopeColumns::HandedOver),
            (Vec::new(), EnvelopeColumns::NotHeld),
        ] {
            let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
            // Hold the digest of the envelope's epoch, or it is not published.
            crate::beacon::transition::apply(&mut server, 0);
            let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
            server.blockchain = Some(Arc::new(GloasRecorder(sender)));

            crate::gossipsub::publish_execution_payload_envelope(
                &mut server,
                envelope(2, 3),
                sidecars,
                None,
            )
            .await;

            assert_eq!(received.try_recv(), Ok(Sent::Envelope(columns)));
        }
    }

    #[test]
    fn only_accept_propagates_and_only_accept_or_queue_reaches_the_chain() {
        assert!(matches!(
            disposition(Outcome::Accept),
            (MessageAcceptance::Accept, true)
        ));
        assert!(matches!(
            disposition(Outcome::Queue(QueueReason::ParentUnknown)),
            (MessageAcceptance::Ignore, true)
        ));
        assert!(matches!(
            disposition(Outcome::Ignore(IgnoreReason::FutureSlot)),
            (MessageAcceptance::Ignore, false)
        ));
        assert!(matches!(
            disposition(Outcome::Reject(RejectReason::BadSignature)),
            (MessageAcceptance::Reject, false)
        ));
    }

    #[test]
    fn a_panicking_check_is_ignored_rather_than_propagated() {
        assert_eq!(
            guarded(|| panic!("a DB read failed")),
            Outcome::Ignore(IgnoreReason::Internal)
        );
        assert_eq!(guarded(|| Outcome::Accept), Outcome::Accept);
    }

    // -----------------------------------------------------------------
    // Parked votes: a verdict withheld until the voted block is ready
    // -----------------------------------------------------------------

    fn gossip_id(byte: u8, kind: &'static str, received_at: Instant) -> GossipId {
        GossipId {
            message_id: MessageId::new(&[byte]),
            propagation_source: PeerId::random(),
            received_at,
            kind,
            cl: None,
        }
    }

    fn attestation_verdict(attester: u64, outcome: Outcome, check: Check) -> GossipVerdict {
        GossipVerdict {
            id: gossip_id(attester as u8, "beacon_attestation", Instant::now()),
            outcome,
            object: Validated::Attestation {
                attestation: Box::new(electra_attestation(1, attester)),
                subnet_id: 0,
            },
            check,
        }
    }

    /// A PQ chain of one block on a live clock, two seconds into the block's
    /// slot.
    struct PqChain {
        config: Config,
        signers: ethlambda_state_transition::beacon::pq_test_chain::Signers,
        store: Store,
        block_root: Root,
        /// Every attester's vote for the block in its own slot.
        votes: Vec<pq::SingleAttestation>,
    }

    fn pq_chain() -> PqChain {
        use ethlambda_state_transition::beacon::pq_test_chain::{self as chain, Contents, Signers};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let config = chain::config(2 * spe, spe);
        let signers = Signers::new(4 * spe as usize, 8, 2 * spe);
        // Two seconds into slot 1.
        let slot_seconds = config.slot_duration_ms / 1000;
        let genesis_time = ethlambda_types::time::unix_now_ms() / 1000 - slot_seconds - 2;
        let anchor = chain::genesis(&signers, &config, &[]).at_genesis_time(genesis_time);
        let link = chain::build_block(&anchor.post, 1, &signers, &Contents::default(), &config);
        let mut store = chain::store(&anchor, &config);
        chain::import(&mut store, &link, &config);
        let data = chain::attestation_data(&link.post, 1, link.root);
        let votes = chain::single_attestations(&link.post, data, &signers, |_| true);
        PqChain {
            config,
            signers,
            store,
            block_root: link.root,
            votes,
        }
    }

    /// `vote` off the wire: its verdict, and the object when it reached the
    /// stateful checks.
    fn judge_pq_vote(
        server: &P2PServer,
        vote: &pq::SingleAttestation,
    ) -> (Outcome, Option<Validated>) {
        use libssz::SszEncode as _;

        let bytes = vote.to_ssz();
        match crate::gossipsub::triage_attestation_at(server, vote.data.slot, &bytes, 0) {
            Dispatch::Report(outcome) => (outcome, None),
            Dispatch::Validate(mut object) => (object.stateful_checks(&server.store), Some(object)),
        }
    }

    /// The store keeps a bounded number of states in memory. A vote for a
    /// block whose state, the head's here, has left them is judged on the
    /// state read back from storage, not ignored: at PQ nothing brings the
    /// vote back.
    #[tokio::test]
    async fn a_pq_vote_is_accepted_after_its_blocks_state_left_the_cache() {
        use ethlambda_storage::CacheKey;

        let chain = pq_chain();
        let mut server = unconnected_beacon_server(chain.config.clone(), 0).await;
        server.store = chain.store;
        let key = CacheKey::BlockState(chain.block_root);
        let state = server.store.cached_state(key).expect("just imported");
        let evict = || {
            for epoch in 1_000..1_100 {
                let other = CacheKey::CheckpointState {
                    epoch,
                    root: Root::ZERO,
                };
                server.store.cache_state(other, state.clone());
            }
        };
        // Until its write lands a state is also read from the write buffer,
        // which does not bring it back to the cache.
        evict();
        while server.store.cached_state(key).is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            server.store.get_state(&chain.block_root).unwrap();
        }
        evict();
        assert!(server.store.cached_state(key).is_none(), "evicted");

        let (outcome, _) = judge_pq_vote(&server, &chain.votes[0]);
        assert_eq!(outcome, Outcome::Accept);
        assert!(server.store.cached_state(key).is_some(), "read back once");
    }

    /// A submitted vote no peer was handed is owed a publish again, and one a
    /// peer has is not. However often it is published, the chain actor gets
    /// it once.
    #[tokio::test]
    async fn a_published_pq_vote_is_settled_by_whether_a_peer_was_handed_it() {
        use crate::swarm_adapter::{PublishOutcome, SwarmCommand, SwarmHandle};

        let chain = pq_chain();
        let mut server = unconnected_beacon_server(chain.config.clone(), 0).await;
        server.store = chain.store;
        let (swarm_handle, mut commands) = SwarmHandle::capturing();
        server.swarm_handle = swarm_handle;
        let crate::Wire::Beacon(beacon) = &mut server.wire else {
            panic!("a beacon server");
        };
        beacon.topics.fork_digest = beacon.digest_for_slot(1);
        let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(std::sync::Arc::new(GloasRecorder(sent)));
        let attestation = chain.votes[0].clone();
        let attester = attestation.attester_index;
        let vote = VerifiedVote {
            pubkey: chain.signers.pubkey(attester),
            attestation,
        };
        let store = server.store.clone();
        assert!(store.single_attestation_pool().insert_submitted(vote, 0));

        let no_peer = PublishOutcome::Failed("no peer is subscribed".to_string());
        for outcome in [no_peer, PublishOutcome::Published] {
            let claimed = store.single_attestation_pool().claim_publish(0, attester);
            let (vote, subnet_id) = claimed.expect("owed a publish");
            let attestation = Box::new(vote.attestation.clone());
            crate::gossipsub::publish_pq_attestation(&mut server, subnet_id, attestation, None)
                .await;
            let Ok(SwarmCommand::Publish {
                outcome_tx: Some(answer),
                ..
            }) = commands.try_recv()
            else {
                panic!("the vote is published, and its outcome asked for");
            };
            answer.send(outcome).expect("the publish is waited for");
            // The outcome is settled on a task of its own.
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
        }
        // Settled as delivered: a later answer cannot make it owed again.
        let mut pool = store.single_attestation_pool();
        pool.publish_settled(0, attester, false);
        assert!(pool.claim_publish(0, attester).is_none());
        assert_eq!(received.try_recv().unwrap(), Sent::PqAttestation(attester));
        assert!(received.try_recv().is_err(), "handed to the chain once");
    }

    /// Gossipsub's `Duplicate` hands the vote to no peer: after a publish
    /// that found every queue full, the retry meets the id that publish left
    /// in the duplicate cache. The vote stays owed until a publish gets
    /// through, while one a peer sent stays settled.
    #[tokio::test]
    async fn a_duplicate_publish_of_a_pq_vote_leaves_it_owed() {
        use crate::swarm_adapter::{PublishOutcome, SwarmCommand, SwarmHandle};

        let chain = pq_chain();
        let mut server = unconnected_beacon_server(chain.config.clone(), 0).await;
        server.store = chain.store;
        let (swarm_handle, mut commands) = SwarmHandle::capturing();
        server.swarm_handle = swarm_handle;
        let crate::Wire::Beacon(beacon) = &mut server.wire else {
            panic!("a beacon server");
        };
        beacon.topics.fork_digest = beacon.digest_for_slot(1);
        let store = server.store.clone();
        let submitted = chain.votes[0].clone();
        let heard = chain.votes[1].clone();
        for attestation in [&submitted, &heard] {
            let vote = VerifiedVote {
                pubkey: chain.signers.pubkey(attestation.attester_index),
                attestation: attestation.clone(),
            };
            assert!(store.single_attestation_pool().insert_submitted(vote, 0));
        }

        let full = PublishOutcome::Failed("every peer's queue is full".to_string());
        let outcomes = [
            (submitted.attester_index, full),
            (submitted.attester_index, PublishOutcome::Duplicate),
            (submitted.attester_index, PublishOutcome::Duplicate),
            (heard.attester_index, PublishOutcome::Duplicate),
        ];
        for (attester, outcome) in outcomes {
            let claimed = store.single_attestation_pool().claim_publish(0, attester);
            let (vote, subnet_id) = claimed.expect("owed a publish");
            if attester == heard.attester_index {
                // A peer's copy, accepted while the publish is under way.
                store.single_attestation_pool().insert(VerifiedVote {
                    pubkey: chain.signers.pubkey(attester),
                    attestation: heard.clone(),
                });
            }
            let attestation = Box::new(vote.attestation.clone());
            crate::gossipsub::publish_pq_attestation(&mut server, subnet_id, attestation, None)
                .await;
            let Ok(SwarmCommand::Publish {
                outcome_tx: Some(answer),
                ..
            }) = commands.try_recv()
            else {
                panic!("the vote is published, and its outcome asked for");
            };
            answer.send(outcome).expect("the publish is waited for");
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
        }
        let mut pool = store.single_attestation_pool();
        assert!(
            pool.claim_publish(0, submitted.attester_index).is_some(),
            "a duplicate is not a delivery"
        );
        assert!(
            pool.claim_publish(0, heard.attester_index).is_none(),
            "a peer's copy settled it"
        );
    }

    /// A PQ vote off the wire, end to end: decoded by its topic's fork,
    /// judged on a live clock, and on `Accept` pooled for block production
    /// with the key it verified under, handed to the chain actor, and counted
    /// for liveness. A forged one is refused and goes nowhere, and so is a
    /// second copy.
    #[tokio::test]
    async fn an_accepted_pq_vote_is_pooled_and_forwarded() {
        let chain = pq_chain();
        let mut server = unconnected_beacon_server(chain.config.clone(), 0).await;
        server.store = chain.store;
        let votes = chain.votes;
        let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(std::sync::Arc::new(GloasRecorder(sent)));
        let conclude_vote = |server: &mut P2PServer, vote: &pq::SingleAttestation| {
            let (outcome, object) = judge_pq_vote(server, vote);
            if let Some(object) = object {
                conclude(
                    server,
                    gossip_id(1, "beacon_attestation", Instant::now()),
                    outcome,
                    object,
                );
            }
            outcome
        };

        let mut forged = votes[1].clone();
        forged.signature.0[77] ^= 1;
        assert_eq!(
            conclude_vote(&mut server, &forged),
            Outcome::Reject(RejectReason::BadSignature)
        );
        assert!(server.store.single_attestation_pool().is_empty());
        assert!(received.try_recv().is_err());

        let vote = &votes[0];
        assert_eq!(conclude_vote(&mut server, vote), Outcome::Accept);
        let pooled = server.store.single_attestation_pool().votes();
        assert_eq!(pooled.len(), 1);
        assert_eq!(pooled[0].attestation, *vote);
        assert_eq!(pooled[0].pubkey, chain.signers.pubkey(vote.attester_index));
        assert_eq!(
            received.try_recv().unwrap(),
            Sent::PqAttestation(vote.attester_index)
        );
        assert!(
            server
                .store
                .observed_liveness()
                .is_live(0, vote.attester_index)
        );
        assert_eq!(
            conclude_vote(&mut server, vote),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
    }

    /// A released vote still in time has its checks run again; one past its
    /// deadline by its turn keeps the outcome of its first check. Neither
    /// verdict may park the vote a second time. The first outcome here is one
    /// the stateful checks never give, so a fresh check is told apart from it.
    #[tokio::test]
    async fn a_recheck_never_parks_again_and_keeps_the_first_outcome_past_the_deadline() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let first = Outcome::Ignore(IgnoreReason::Overloaded);
        let parked = |received_at| ParkedVote {
            id: gossip_id(1, "beacon_attestation", received_at),
            object: Validated::Attestation {
                attestation: Box::new(electra_attestation(1, 1)),
                subnet_id: 0,
            },
            outcome: first,
        };
        let arrived = Instant::now();

        let deadline = arrived + crate::beacon::parked_votes::PARKED_VOTE_DEADLINE;
        let late = recheck(&server.store, parked(arrived), deadline);
        assert_eq!(late.outcome, first);
        assert_eq!(late.check, Check::Recheck);

        let in_time = recheck(&server.store, parked(arrived), arrived);
        assert_ne!(in_time.outcome, first, "the checks ran again");
        assert_eq!(in_time.check, Check::Recheck);
    }

    /// The verdicts reported to gossipsub so far, in order, by name:
    /// `MessageAcceptance` has no `PartialEq`. Answered as a gossipsub that
    /// still holds every message answers, taking each relay a submission is
    /// owed.
    fn reported(
        commands: &mut tokio::sync::mpsc::UnboundedReceiver<crate::swarm_adapter::SwarmCommand>,
    ) -> Vec<&'static str> {
        use crate::swarm_adapter::SwarmCommand;
        let mut reported = Vec::new();
        while let Ok(command) = commands.try_recv() {
            if let SwarmCommand::RelayCopy {
                message_id,
                owed_relay,
                ..
            } = command
            {
                owed_relay.confirm(&message_id);
                reported.push("accept");
            } else if let SwarmCommand::ReportValidation { acceptance, .. } = command {
                reported.push(match acceptance {
                    MessageAcceptance::Accept => "accept",
                    MessageAcceptance::Ignore => "ignore",
                    MessageAcceptance::Reject => "reject",
                });
            }
        }
        reported
    }

    async fn capturing_server() -> (
        P2PServer,
        tokio::sync::mpsc::UnboundedReceiver<crate::swarm_adapter::SwarmCommand>,
    ) {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let (swarm_handle, commands) = crate::swarm_adapter::SwarmHandle::capturing();
        server.swarm_handle = swarm_handle;
        (server, commands)
    }

    #[tokio::test]
    async fn a_vote_for_a_block_not_ready_yet_is_parked_without_a_verdict() {
        let (mut server, mut commands) = capturing_server().await;

        for (attester, reason) in [
            (1, IgnoreReason::StateUnavailable),
            (2, IgnoreReason::UnknownBlock),
        ] {
            let verdict = attestation_verdict(attester, Outcome::Ignore(reason), Check::First);
            receive_verdict(&mut server, verdict);
        }
        let aggregate = GossipVerdict {
            id: gossip_id(9, "beacon_aggregate_and_proof", Instant::now()),
            outcome: Outcome::Ignore(IgnoreReason::StateUnavailable),
            object: Validated::Aggregate {
                aggregate: Box::new(electra_aggregate(1, 9)),
                attesting_indices: Vec::new(),
            },
            check: Check::First,
        };
        receive_verdict(&mut server, aggregate);

        assert_eq!(server.parked_votes.len(), 3);
        assert!(
            reported(&mut commands).is_empty(),
            "gossipsub still holds all three"
        );
    }

    #[tokio::test]
    async fn only_the_first_parked_vote_schedules_a_sweep() {
        let (mut server, _commands) = capturing_server().await;
        let outcome = Outcome::Ignore(IgnoreReason::StateUnavailable);

        let first = receive_verdict(&mut server, attestation_verdict(1, outcome, Check::First));
        let second = receive_verdict(&mut server, attestation_verdict(2, outcome, Check::First));

        assert!(matches!(first, AfterVerdict::ScheduleSweep));
        assert!(matches!(second, AfterVerdict::Done));
    }

    #[tokio::test]
    async fn a_vote_checked_again_or_refused_otherwise_is_reported_at_once() {
        let (mut server, mut commands) = capturing_server().await;
        let unavailable = Outcome::Ignore(IgnoreReason::StateUnavailable);

        // A second check may not park again.
        receive_verdict(
            &mut server,
            attestation_verdict(1, unavailable, Check::Repeated),
        );
        // Only a missing block or state parks.
        let reject = Outcome::Reject(RejectReason::BadSignature);
        receive_verdict(&mut server, attestation_verdict(2, reject, Check::First));
        let seen = Outcome::Ignore(IgnoreReason::AlreadySeen);
        receive_verdict(&mut server, attestation_verdict(3, seen, Check::First));
        // And only a vote: a block waits in the chain actor instead.
        let block = GossipVerdict {
            id: gossip_id(4, "beacon_block", Instant::now()),
            outcome: Outcome::Ignore(IgnoreReason::UnknownBlock),
            object: Validated::Block {
                block: Box::new(fulu_block(5, 1)),
                block_root: Some(Root::repeat_byte(1)),
            },
            check: Check::First,
        };
        receive_verdict(&mut server, block);

        assert!(server.parked_votes.is_empty());
        assert_eq!(
            reported(&mut commands),
            vec!["ignore", "reject", "ignore", "ignore"]
        );
    }

    #[tokio::test]
    async fn a_vote_whose_block_was_announced_first_is_checked_again_at_once() {
        let (mut server, mut commands) = capturing_server().await;
        // `electra_attestation` votes for the zero root.
        server.parked_votes.take_ready(Root::ZERO);

        let unavailable = Outcome::Ignore(IgnoreReason::StateUnavailable);
        let after = receive_verdict(
            &mut server,
            attestation_verdict(1, unavailable, Check::First),
        );

        assert!(matches!(after, AfterVerdict::Recheck(_)));
        assert!(server.parked_votes.is_empty());
        assert!(reported(&mut commands).is_empty());
    }

    /// A released vote keeps its place under the parked-vote caps until its
    /// second check's verdict reaches the actor, and that verdict gives the
    /// place back.
    #[tokio::test]
    async fn a_released_vote_is_held_until_its_recheck_answers() {
        let (mut server, mut commands) = capturing_server().await;
        let unavailable = Outcome::Ignore(IgnoreReason::StateUnavailable);
        receive_verdict(
            &mut server,
            attestation_verdict(1, unavailable, Check::First),
        );

        // `electra_attestation` votes for the zero root.
        let released = server.parked_votes.take_ready(Root::ZERO);
        assert_eq!(released.len(), 1);
        assert!(server.parked_votes.is_empty());
        assert_eq!(server.parked_votes.held(), 1);

        // Past its deadline, so the verdict is its first one, an IGNORE.
        let late = Instant::now() + crate::beacon::parked_votes::PARKED_VOTE_DEADLINE;
        for vote in released {
            let verdict = recheck(&server.store, vote, late);
            receive_verdict(&mut server, verdict);
        }
        assert_eq!(server.parked_votes.held(), 0);
        assert_eq!(reported(&mut commands), vec!["ignore"]);
    }

    #[tokio::test]
    async fn a_parked_vote_past_its_deadline_gets_its_first_verdict() {
        let (mut server, mut commands) = capturing_server().await;
        let unavailable = Outcome::Ignore(IgnoreReason::StateUnavailable);
        let mut verdict = attestation_verdict(1, unavailable, Check::First);
        verdict.id.received_at = Instant::now()
            .checked_sub(crate::beacon::parked_votes::PARKED_VOTE_DEADLINE)
            .expect("the clock is past the deadline");
        receive_verdict(&mut server, verdict);
        receive_verdict(
            &mut server,
            attestation_verdict(2, unavailable, Check::First),
        );

        let more_due = sweep_parked_votes(&mut server);

        assert!(more_due, "the vote within its deadline is still parked");
        assert_eq!(server.parked_votes.len(), 1);
        assert_eq!(reported(&mut commands), vec!["ignore"]);
    }

    #[tokio::test]
    async fn a_sweep_that_empties_the_queue_schedules_no_other() {
        let (mut server, _commands) = capturing_server().await;
        let unavailable = Outcome::Ignore(IgnoreReason::StateUnavailable);
        let mut verdict = attestation_verdict(1, unavailable, Check::First);
        verdict.id.received_at = Instant::now()
            .checked_sub(crate::beacon::parked_votes::PARKED_VOTE_DEADLINE)
            .expect("the clock is past the deadline");
        receive_verdict(&mut server, verdict);

        assert!(!sweep_parked_votes(&mut server));
        assert!(server.parked_votes.is_empty());
        // The next park schedules a sweep of its own.
        let after = receive_verdict(
            &mut server,
            attestation_verdict(2, unavailable, Check::First),
        );
        assert!(matches!(after, AfterVerdict::ScheduleSweep));
    }

    /// The compressed BLS12-381 G2 generator: a signature that decodes and
    /// combines, standing in for a verified one where the test is about
    /// pooling and not about verification.
    fn valid_looking_signature() -> ethlambda_types::beacon::primitives::BlsSignature {
        let bytes = hex::decode(
            "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049\
             334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051\
             c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
        )
        .expect("valid hex");
        ethlambda_types::beacon::primitives::BlsSignature(bytes.try_into().expect("96 bytes"))
    }

    fn sync_message(slot: u64, validator: u64) -> SyncCommitteeMessage {
        SyncCommitteeMessage {
            slot,
            beacon_block_root: Root::repeat_byte(7),
            validator_index: validator,
            signature: valid_looking_signature(),
        }
    }

    fn sync_message_object(
        slot: u64,
        validator: u64,
        subnet_id: u64,
        seats: Vec<(u64, usize)>,
    ) -> Validated {
        Validated::SyncCommitteeMessage {
            message: sync_message(slot, validator),
            subnet_id,
            seats,
        }
    }

    fn sync_contribution(
        slot: u64,
        aggregator: u64,
        subcommittee: u64,
    ) -> SignedContributionAndProof {
        let mut aggregation_bits =
            ethlambda_types::beacon::containers::altair::SyncSubcommitteeBits::default();
        aggregation_bits.set(0, true).expect("position 0 exists");
        SignedContributionAndProof {
            message: ethlambda_types::beacon::containers::altair::ContributionAndProof {
                aggregator_index: aggregator,
                contribution:
                    ethlambda_types::beacon::containers::altair::SyncCommitteeContribution {
                        slot,
                        beacon_block_root: Root::repeat_byte(7),
                        subcommittee_index: subcommittee,
                        aggregation_bits,
                        signature: valid_looking_signature(),
                    },
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        }
    }

    #[tokio::test]
    async fn the_first_accept_for_a_sync_message_key_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = sync_message_object(5, 11, 1, vec![(1, 0)]);

        assert_eq!(
            settle_scheduled(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle_scheduled(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
        // The same validator on another subnet is another key.
        let other_subnet = sync_message_object(5, 11, 2, vec![(2, 0)]);
        assert_eq!(
            settle_scheduled(&mut server, Outcome::Accept, &other_subnet),
            Outcome::Accept
        );
        // So is the same subnet in another slot.
        let other_slot = sync_message_object(6, 11, 1, vec![(1, 0)]);
        assert_eq!(
            settle_scheduled(&mut server, Outcome::Accept, &other_slot),
            Outcome::Accept
        );
    }

    #[tokio::test]
    async fn the_first_accept_for_a_sync_contribution_stands_and_the_second_is_marked_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let object = Validated::SyncContribution(Box::new(sync_contribution(5, 3, 1)));

        assert_eq!(
            settle_scheduled(&mut server, Outcome::Accept, &object),
            Outcome::Accept
        );
        assert_eq!(
            settle_scheduled(&mut server, Outcome::Accept, &object),
            Outcome::Ignore(IgnoreReason::CoveredBits)
        );
        // Anything but an accept records nothing.
        let other = Validated::SyncContribution(Box::new(sync_contribution(5, 4, 2)));
        assert_eq!(
            settle_scheduled(
                &mut server,
                Outcome::Reject(RejectReason::BadSignature),
                &other
            ),
            Outcome::Reject(RejectReason::BadSignature)
        );
        assert_eq!(
            settle_scheduled(&mut server, Outcome::Accept, &other),
            Outcome::Accept
        );
    }

    /// [`settle_message`] for `object` under the id it is published by.
    fn settle_scheduled(server: &mut P2PServer, outcome: Outcome, object: &Validated) -> Outcome {
        let message_id = scheduled_id(server, object);
        settle_message(server, &message_id, outcome, object)
    }

    /// The verdict of a sync committee object's stateful checks, on its way
    /// back to the actor for the gossip message `id`.
    fn sync_verdict(id: u8, outcome: Outcome, object: Validated) -> GossipVerdict {
        let kind = match object {
            Validated::SyncContribution(_) => "sync_committee_contribution_and_proof",
            _ => "sync_committee",
        };
        GossipVerdict {
            id: gossip_id(id, kind, Instant::now()),
            outcome,
            object,
            check: Check::First,
        }
    }

    /// The positions set in what the pool holds for slot 5, `root` and
    /// `subcommittee`.
    fn pooled_positions(server: &P2PServer, root: Root, subcommittee: u64) -> Vec<usize> {
        let pool = server.sync_committee_pool.lock().unwrap();
        let Some(held) = pool.contribution(5, root, subcommittee) else {
            return Vec::new();
        };
        let bits = held.aggregation_bits;
        let size = ethlambda_types::beacon::containers::altair::sync_subcommittee_size();
        (0..size)
            .filter(|&position| bits.get(position).unwrap())
            .collect()
    }

    /// [`capturing_server`] on the topics of the digest slot 5 is scheduled
    /// for, the ones a submission for it is published on.
    async fn capturing_server_at_slot_5() -> (
        P2PServer,
        tokio::sync::mpsc::UnboundedReceiver<crate::swarm_adapter::SwarmCommand>,
    ) {
        let (mut server, mut commands) = capturing_server().await;
        crate::beacon::transition::apply(&mut server, 0);
        assert!(reported(&mut commands).is_empty());
        (server, commands)
    }

    /// The id gossipsub knows a sync committee object by on its topic under
    /// the digest `slot` is scheduled for.
    fn id_under(server: &P2PServer, slot: u64, object: &Validated) -> MessageId {
        let wire = server.wire.beacon().expect("beacon wire");
        let digest = wire.digest_for_slot(slot);
        let (topic, ssz) = match object {
            Validated::SyncCommitteeMessage {
                message, subnet_id, ..
            } => (
                topics::sync_committee_topic_name(digest, *subnet_id),
                libssz::SszEncode::to_ssz(message),
            ),
            Validated::SyncContribution(signed) => (
                topics::topic_name(digest, topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF),
                libssz::SszEncode::to_ssz(&**signed),
            ),
            _ => unreachable!("a sync committee object"),
        };
        let topic = libp2p::gossipsub::IdentTopic::new(topic).hash();
        crate::published_message_id(&topic, &ssz)
    }

    /// [`id_under`] the digest of the object's own slot: the id it is
    /// published by.
    fn scheduled_id(server: &P2PServer, object: &Validated) -> MessageId {
        let slot = match object {
            Validated::SyncCommitteeMessage { message, .. } => message.slot,
            Validated::SyncContribution(signed) => signed.message.contribution.slot,
            _ => unreachable!("a sync committee object"),
        };
        id_under(server, slot, object)
    }

    /// The verdict on a copy of `object` under the id `message_id`.
    fn verdict_by(message_id: MessageId, outcome: Outcome, object: Validated) -> GossipVerdict {
        let mut verdict = sync_verdict(0, outcome, object);
        verdict.id.message_id = message_id;
        verdict
    }

    /// The verdict on a copy of `object` under the id this node publishes it
    /// by.
    fn scheduled_verdict(server: &P2PServer, outcome: Outcome, object: Validated) -> GossipVerdict {
        verdict_by(scheduled_id(server, &object), outcome, object)
    }

    /// [`capturing_server`] while a fork boundary's window is open, on the
    /// topics of both sides' digests, with the boundary's first slot.
    async fn capturing_server_at_a_boundary() -> (
        P2PServer,
        tokio::sync::mpsc::UnboundedReceiver<crate::swarm_adapter::SwarmCommand>,
        u64,
    ) {
        let config = Config::mainnet();
        let gloas = config.fulu_fork_epoch + 10;
        let boundary = gloas * ethlambda_types::beacon::preset::slots_per_epoch();
        let config = config.with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Gloas, gloas);
        let mut server = unconnected_beacon_server(config, 0).await;
        crate::beacon::transition::apply(&mut server, gloas - 1);
        let (swarm_handle, commands) = crate::swarm_adapter::SwarmHandle::capturing();
        server.swarm_handle = swarm_handle;
        let wire = server.wire.beacon().expect("beacon wire");
        let sides = [boundary - 1, boundary].map(|slot| wire.publish_digest(slot));
        assert!(sides[0].is_some() && sides[1].is_some() && sides[0] != sides[1]);
        (server, commands, boundary)
    }

    /// Have the Beacon API admit `submitted` and its publish end as `handoff`
    /// on subnet 1, at whose position 3 it sits.
    fn submitted_message(
        server: &P2PServer,
        submitted: &SyncCommitteeMessage,
        handoff: Handoff<'_>,
    ) {
        let mut pool = sync_pool(server);
        pool.admit_submitted_message(submitted, 1, &[(1, 3)], Ok(()))
            .expect("its key is free");
        pool.settle_message_publish(submitted, 1, handoff);
    }

    /// [`submitted_message`] for a contribution.
    fn submitted_contribution(
        server: &P2PServer,
        submitted: &SignedContributionAndProof,
        handoff: Handoff<'_>,
    ) {
        let mut pool = sync_pool(server);
        pool.admit_submitted_contribution(submitted, Ok(()))
            .expect("its key is free");
        pool.settle_contribution_publish(submitted, handoff);
    }

    /// The gossip copy of the very message the Beacon API published, when
    /// gossipsub refused that publish as a duplicate of it, is accepted, which
    /// relays it, once, and it is not pooled again: it is given a seat here
    /// that would show. Told by its message id alone: a message over another
    /// root for the same key is ignored before it and after it, and so is
    /// whatever comes under that id again.
    #[tokio::test]
    async fn the_copy_a_submitted_message_duplicated_is_relayed_once_and_not_pooled_again() {
        let (mut server, mut commands) = capturing_server_at_slot_5().await;
        let submitted = sync_message(5, 11);
        let id = scheduled_id(&server, &sync_message_object(5, 11, 1, Vec::new()));
        submitted_message(
            &server,
            &submitted,
            Handoff::Duplicate { message_id: &id.0 },
        );
        let mut on_subnet = |message: &SyncCommitteeMessage, subnet_id, position| {
            let object = Validated::SyncCommitteeMessage {
                message: message.clone(),
                subnet_id,
                seats: vec![(subnet_id, position)],
            };
            let verdict = scheduled_verdict(&server, Outcome::Accept, object);
            receive_verdict(&mut server, verdict);
            reported(&mut commands)
        };
        let mut conflicting = submitted.clone();
        conflicting.beacon_block_root = Root::repeat_byte(8);

        assert_eq!(on_subnet(&conflicting, 1, 5), ["ignore"]);
        assert_eq!(on_subnet(&submitted, 1, 5), ["accept"]);
        assert_eq!(on_subnet(&submitted, 1, 5), ["ignore"]);
        assert_eq!(on_subnet(&conflicting, 1, 5), ["ignore"]);
        // On a subnet the API did not publish it on, it is gossip's own:
        // admitted, relayed and pooled, then seen there.
        assert_eq!(on_subnet(&submitted, 2, 5), ["accept"]);
        assert_eq!(on_subnet(&submitted, 2, 5), ["ignore"]);
        assert_eq!(pooled_positions(&server, Root::repeat_byte(7), 1), [3]);
        assert!(pooled_positions(&server, Root::repeat_byte(8), 1).is_empty());
        assert_eq!(pooled_positions(&server, Root::repeat_byte(7), 2), [5]);
        assert!(
            server
                .sync_committee_pool
                .lock()
                .unwrap()
                .message_seen(5, 11, 2)
        );
    }

    /// The contribution topic's sibling of the test above: the aggregator's
    /// contribution over another root and a covered one from another
    /// aggregator stay ignored. The copy relayed in the submission's place is
    /// not reported on the `contribution_and_proof` event, which only an
    /// answer to the submission's own publish reports; one gossip admits is.
    #[tokio::test]
    async fn the_copy_a_submitted_contribution_duplicated_is_relayed_once_and_not_pooled_again() {
        let (mut server, mut commands) = capturing_server_at_slot_5().await;
        let sink = Arc::new(RecordingSink {
            subscribed: true,
            only: Some(vec![GossipEventKind::ContributionAndProof]),
            ..Default::default()
        });
        server.gossip_events = Some(sink.clone());
        let submitted = sync_contribution(5, 3, 1);
        let as_gossip = |signed: &SignedContributionAndProof| {
            Validated::SyncContribution(Box::new(signed.clone()))
        };
        let id = scheduled_id(&server, &as_gossip(&submitted));
        submitted_contribution(
            &server,
            &submitted,
            Handoff::Duplicate { message_id: &id.0 },
        );
        let mut on_gossip = |signed: &SignedContributionAndProof| {
            let verdict = scheduled_verdict(&server, Outcome::Accept, as_gossip(signed));
            receive_verdict(&mut server, verdict);
            reported(&mut commands)
        };
        let mut conflicting = submitted.clone();
        conflicting.message.contribution.beacon_block_root = Root::repeat_byte(8);
        let covered = sync_contribution(5, 4, 1);

        assert_eq!(on_gossip(&conflicting), ["ignore"]);
        assert_eq!(on_gossip(&covered), ["ignore"]);
        assert_eq!(on_gossip(&submitted), ["accept"]);
        assert_eq!(on_gossip(&submitted), ["ignore"]);
        assert_eq!(on_gossip(&covered), ["ignore"]);
        assert!(sink.events.lock().unwrap().is_empty());
        // One the API never published is gossip's own.
        let gossiped = sync_contribution(5, 4, 2);
        assert_eq!(on_gossip(&gossiped), ["accept"]);
        let events = sink.events.lock().unwrap();
        let [GossipEvent::ContributionAndProof(reported)] = events.as_slice() else {
            panic!("expected exactly one contribution_and_proof event, got {events:?}");
        };
        assert_eq!(**reported, gossiped);
        assert_eq!(pooled_positions(&server, Root::repeat_byte(7), 1), [0]);
        assert!(pooled_positions(&server, Root::repeat_byte(8), 1).is_empty());
        assert_eq!(pooled_positions(&server, Root::repeat_byte(7), 2), [0]);
        let pool = server.sync_committee_pool.lock().unwrap();
        assert_eq!(
            pool.contribution_seen(&gossiped),
            Err(Outcome::Ignore(IgnoreReason::CoveredBits))
        );
    }

    /// A copy of a submission no peer was there to take is what puts it out:
    /// its verdict relays it, once, whether its checks accepted it or ignored
    /// it, and pools nothing more, nor reports it on the
    /// `contribution_and_proof` event. An object conflicting with the
    /// submission, another root or a larger mask, is ignored and never pooled,
    /// whatever came of the submission's publish.
    #[tokio::test]
    async fn a_copy_of_an_unbroadcast_submission_is_relayed_and_a_conflicting_object_ignored() {
        let unavailable = Outcome::Ignore(IgnoreReason::StateUnavailable);
        for outcome in [Outcome::Accept, unavailable] {
            let (mut server, mut commands) = capturing_server_at_slot_5().await;
            let sink = Arc::new(RecordingSink {
                subscribed: true,
                only: Some(vec![GossipEventKind::ContributionAndProof]),
                ..Default::default()
            });
            server.gossip_events = Some(sink.clone());
            let message = sync_message(5, 11);
            let contribution = sync_contribution(5, 3, 1);
            submitted_message(&server, &message, Handoff::Unsent);
            submitted_contribution(&server, &contribution, Handoff::Unsent);
            let mut other_message = message.clone();
            other_message.beacon_block_root = Root::repeat_byte(8);
            let mut larger = contribution.clone();
            let bits = &mut larger.message.contribution.aggregation_bits;
            bits.set(1, true).expect("position 1 exists");
            let mut other_root = contribution.clone();
            other_root.message.contribution.beacon_block_root = Root::repeat_byte(8);

            let seats = vec![(1, 5)];
            let as_message = |message: &SyncCommitteeMessage| Validated::SyncCommitteeMessage {
                message: message.clone(),
                subnet_id: 1,
                seats: seats.clone(),
            };
            let as_contribution = |signed: &SignedContributionAndProof| {
                Validated::SyncContribution(Box::new(signed.clone()))
            };
            for (step, object, reports) in [
                (1, as_message(&other_message), "ignore"),
                (2, as_contribution(&larger), "ignore"),
                (3, as_contribution(&other_root), "ignore"),
                (4, as_message(&message), "accept"),
                (5, as_contribution(&contribution), "accept"),
                (6, as_message(&message), "ignore"),
                (7, as_contribution(&contribution), "ignore"),
            ] {
                let verdict = scheduled_verdict(&server, outcome, object);
                receive_verdict(&mut server, verdict);
                assert_eq!(reported(&mut commands), [reports], "{step} {outcome:?}");
            }
            assert_eq!(pooled_positions(&server, Root::repeat_byte(7), 1), [0, 3]);
            assert!(pooled_positions(&server, Root::repeat_byte(8), 1).is_empty());
            assert!(sink.events.lock().unwrap().is_empty(), "{outcome:?}");
            let pool = sync_pool(&server);
            assert!(!pool.holds_unbroadcast_message(&message, 1));
            assert!(!pool.holds_unbroadcast_contribution(&contribution));
        }
    }

    /// While a fork boundary's window is open this node holds both sides'
    /// topics, and the same bytes have another id on each. Only the copy on the
    /// digest a submission's slot is scheduled for, whichever side that is, is
    /// relayed for it and settles it: the other one is ignored for the key it
    /// finds taken, and leaves the publish owed.
    #[tokio::test]
    async fn only_a_copy_on_its_slots_digest_settles_a_submission() {
        let (mut server, mut commands, boundary) = capturing_server_at_a_boundary().await;
        for (slot, other_side) in [(boundary - 1, boundary), (boundary, boundary - 1)] {
            let message = sync_message(slot, 11);
            let contribution = sync_contribution(slot, 3, 1);
            submitted_message(&server, &message, Handoff::Unsent);
            submitted_contribution(&server, &contribution, Handoff::Unsent);
            let owed = |server: &P2PServer| {
                let pool = sync_pool(server);
                [
                    pool.holds_unbroadcast_message(&message, 1),
                    pool.holds_unbroadcast_contribution(&contribution),
                ]
            };
            let copies = || {
                let seats = Vec::new();
                [
                    sync_message_object(slot, 11, 1, seats),
                    Validated::SyncContribution(Box::new(contribution.clone())),
                ]
            };

            for object in copies() {
                let other_id = id_under(&server, other_side, &object);
                let verdict = verdict_by(other_id, Outcome::Accept, object);
                receive_verdict(&mut server, verdict);
            }
            assert_eq!(reported(&mut commands), ["ignore", "ignore"], "{slot}");
            assert_eq!(owed(&server), [true, true], "{slot}");

            for object in copies() {
                let verdict = scheduled_verdict(&server, Outcome::Accept, object);
                receive_verdict(&mut server, verdict);
            }
            assert_eq!(owed(&server), [true, true], "accepted is not relayed");
            assert_eq!(reported(&mut commands), ["accept", "accept"], "{slot}");
            assert_eq!(owed(&server), [false, false], "{slot}");
        }
    }

    /// Gossip may hear an object on the other side's topic before any copy of
    /// it comes by its own. That one is refused although its checks passed: it
    /// takes no key, in the pool or in this actor's caches, and is not pooled.
    /// So the object is still admitted, whichever path it then comes by: from
    /// the Beacon API, which publishes it on its slot's digest, or from gossip
    /// on that digest.
    #[tokio::test]
    async fn an_object_on_another_digest_leaves_its_key_to_the_scheduled_one() {
        for (before_the_fork, submitted) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let (mut server, mut commands, boundary) = capturing_server_at_a_boundary().await;
            let (slot, other_side) = if before_the_fork {
                (boundary - 1, boundary)
            } else {
                (boundary, boundary - 1)
            };
            let case = format!("before the fork: {before_the_fork}, submitted: {submitted}");
            let pooled =
                |server: &P2PServer| sync_pool(server).contribution(slot, Root::repeat_byte(7), 1);
            let message = sync_message(slot, 11);
            let contribution = sync_contribution(slot, 3, 1);
            let copies = || {
                [
                    sync_message_object(slot, 11, 1, vec![(1, 5)]),
                    Validated::SyncContribution(Box::new(contribution.clone())),
                ]
            };

            for object in copies() {
                let other_id = id_under(&server, other_side, &object);
                let verdict = verdict_by(other_id, Outcome::Accept, object);
                receive_verdict(&mut server, verdict);
            }
            assert_eq!(reported(&mut commands), ["reject", "reject"], "{case}");
            assert!(pooled(&server).is_none(), "{case}");
            assert!(!server.seen_sync_messages.contains(slot, 11, 1), "{case}");
            let seen = server.seen_sync_contributions.verdict(&contribution);
            assert_eq!(seen, Ok(()), "{case}");

            if submitted {
                let sent = Handoff::Sent { message_id: b"id" };
                submitted_message(&server, &message, sent);
                submitted_contribution(&server, &contribution, sent);
            }
            for object in copies() {
                let verdict = scheduled_verdict(&server, Outcome::Accept, object);
                receive_verdict(&mut server, verdict);
            }
            let reports = if submitted { "ignore" } else { "accept" };
            assert_eq!(reported(&mut commands), [reports, reports], "{case}");
            assert!(pooled(&server).is_some(), "{case}");
        }
    }

    /// The Beacon API may admit an object at any moment of the verdict on
    /// gossip's copy of it. Whichever is first, the copy is relayed, once: for
    /// gossip, which holds the key the submission then finds taken, or for the
    /// submission, whose publish, a duplicate of the copy, is then owed
    /// nothing. Only the first of the two is pooled.
    #[tokio::test]
    async fn a_copy_is_relayed_whenever_its_submission_comes_during_its_verdict() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (mut server, mut commands) = capturing_server_at_slot_5().await;
        let shared = server.sync_committee_pool.clone();
        let message = sync_message(5, 11);
        let contribution = sync_contribution(5, 3, 1);
        for race in 0..4_000 {
            let is_message = race % 2 == 0;
            let object = if is_message {
                sync_message_object(5, 11, 1, vec![(1, 5)])
            } else {
                Validated::SyncContribution(Box::new(contribution.clone()))
            };
            let id = scheduled_id(&server, &object);
            let verdict = verdict_by(id.clone(), Outcome::Accept, object);

            let (ready, settled) = (AtomicBool::new(false), AtomicBool::new(false));
            let admitted = std::thread::scope(|scope| {
                let submission = scope.spawn(|| {
                    ready.store(true, Ordering::Release);
                    // Until the verdict is seen to hold the pool, so that this
                    // is admitted as soon as it lets go of it.
                    while !settled.load(Ordering::Acquire) && shared.try_lock().is_ok() {
                        std::hint::spin_loop();
                    }
                    let mut pool = shared.lock().unwrap();
                    if is_message {
                        pool.admit_submitted_message(&message, 1, &[(1, 3)], Ok(()))
                    } else {
                        pool.admit_submitted_contribution(&contribution, Ok(()))
                    }
                });
                while !ready.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                receive_verdict(&mut server, verdict);
                settled.store(true, Ordering::Release);
                submission.join().unwrap().is_ok()
            });

            let case = format!("race {race}, admitted: {admitted}");
            assert_eq!(reported(&mut commands), ["accept"], "{case}");
            let mut pool = shared.lock().unwrap();
            if admitted {
                let duplicate = Handoff::Duplicate { message_id: &id.0 };
                let broadcast = if is_message {
                    pool.settle_message_publish(&message, 1, duplicate)
                } else {
                    pool.settle_contribution_publish(&contribution, duplicate)
                };
                assert!(broadcast, "{case}");
            }
            drop(pool);
            let position = match (is_message, admitted) {
                (true, true) => 3,
                (true, false) => 5,
                (false, _) => 0,
            };
            let root = Root::repeat_byte(7);
            assert_eq!(pooled_positions(&server, root, 1), [position], "{case}");
            sync_pool(&server).prune_before(6);
        }
    }

    /// The copy owed a relay gets it whatever it is ignored for, at triage or
    /// later, since its bytes were checked before they were published. Only an
    /// `IGNORE` becomes an `ACCEPT`, only under the sync committee's topics,
    /// and an `ACCEPT` of its own spends the relay. An upgraded verdict hands
    /// nothing on. The submission is settled with an `ACCEPT` alone: a
    /// `REJECT` spends the relay and leaves the publish owed.
    #[tokio::test]
    async fn only_an_ignored_copy_owed_a_relay_is_accepted_in_its_place() {
        let (server, mut commands) = capturing_server().await;
        let seen = Outcome::Ignore(IgnoreReason::AlreadySeen);
        let sync = "sync_committee";
        let contribution = "sync_committee_contribution_and_proof";
        for (kind, outcome, reports, goes_on) in [
            (sync, seen, "accept", false),
            (
                sync,
                Outcome::Ignore(IgnoreReason::StateUnavailable),
                "accept",
                false,
            ),
            (
                contribution,
                Outcome::Ignore(IgnoreReason::CoveredBits),
                "accept",
                false,
            ),
            (contribution, Outcome::Accept, "accept", true),
            (
                sync,
                Outcome::Reject(RejectReason::BadSignature),
                "reject",
                false,
            ),
            ("beacon_attestation", seen, "ignore", false),
        ] {
            let id = || gossip_id(1, kind, Instant::now());
            let submitted = sync_message(5, 11);
            let duplicate = Handoff::Duplicate {
                message_id: &id().message_id.0,
            };
            submitted_message(&server, &submitted, duplicate);
            assert_eq!(
                report(&server, id(), outcome),
                goes_on,
                "{kind} {outcome:?}"
            );
            assert_eq!(reported(&mut commands), [reports], "{kind} {outcome:?}");
            assert_eq!(
                sync_pool(&server).holds_unbroadcast_message(&submitted, 1),
                reports != "accept",
                "{kind} {outcome:?}"
            );
            // Spent by a sync committee verdict of any kind.
            assert!(!report(&server, id(), seen));
            assert_eq!(reported(&mut commands), ["ignore"], "{kind} {outcome:?}");
            server.sync_committee_pool.lock().unwrap().prune_before(6);
        }
    }

    /// The Beacon API may take a key while gossip's object for it is being
    /// checked, so the pool's seen rules are read again for the verdict,
    /// whatever the checks answered: the object is ignored for the reason
    /// those rules give, and not rejected for a signature that does not
    /// verify. One whose key is free keeps its own outcome and takes nothing.
    #[tokio::test]
    async fn an_object_seen_by_its_verdict_is_ignored_for_the_seen_rules_reason() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let sent = Handoff::Sent { message_id: b"id" };
        submitted_message(&server, &sync_message(5, 11), sent);
        submitted_contribution(&server, &sync_contribution(5, 3, 1), sent);
        let covered = sync_contribution(5, 4, 1);
        let mut larger = sync_contribution(5, 3, 1);
        let bits = &mut larger.message.contribution.aggregation_bits;
        bits.set(1, true).expect("position 1 exists");
        let mut other_root = sync_contribution(5, 3, 1);
        other_root.message.contribution.beacon_block_root = Root::repeat_byte(8);
        let mut other_message = sync_message(5, 11);
        other_message.signature = Default::default();
        let other_message = Validated::SyncCommitteeMessage {
            message: other_message,
            subnet_id: 1,
            seats: Vec::new(),
        };
        let contribution = |signed| Validated::SyncContribution(Box::new(signed));
        for (object, reason) in [
            (contribution(covered), IgnoreReason::CoveredBits),
            (contribution(larger), IgnoreReason::AlreadySeen),
            (contribution(other_root), IgnoreReason::AlreadySeen),
            (other_message, IgnoreReason::AlreadySeen),
        ] {
            for outcome in [
                Outcome::Accept,
                Outcome::Reject(RejectReason::BadSignature),
                Outcome::Reject(RejectReason::AggregateSignature),
                Outcome::Ignore(IgnoreReason::StateUnavailable),
            ] {
                assert_eq!(
                    settle_scheduled(&mut server, outcome, &object),
                    Outcome::Ignore(reason),
                    "{outcome:?}"
                );
            }
        }
        // Later ones stop at the cheap checks, which read the same record.
        assert!(server.seen_sync_messages.contains(5, 11, 1));
        assert_eq!(
            server
                .seen_sync_contributions
                .verdict(&sync_contribution(5, 4, 1)),
            Err(Outcome::Ignore(IgnoreReason::CoveredBits))
        );

        let free_message = sync_message_object(5, 12, 1, Vec::new());
        let free_contribution = contribution(sync_contribution(5, 4, 2));
        for object in [&free_message, &free_contribution] {
            let refused = Outcome::Reject(RejectReason::BadSignature);
            assert_eq!(settle_scheduled(&mut server, refused, object), refused);
            assert_eq!(
                settle_scheduled(&mut server, Outcome::Accept, object),
                Outcome::Accept
            );
        }
    }

    /// An accepted sync message lands in the pool at the seats its checks
    /// resolved; any other outcome stays out, since one unverified signature
    /// fails the aggregate it is packed into.
    #[tokio::test]
    async fn an_accepted_sync_message_is_pooled_and_others_are_not() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let root = Root::repeat_byte(7);
        let pooled = || {
            server
                .sync_committee_pool
                .lock()
                .unwrap()
                .contribution(5, root, 1)
        };
        let forward = |outcome| {
            sync_message_object(5, 11, 1, vec![(1, 3)]).forward(&server, Instant::now(), outcome)
        };
        forward(Outcome::Ignore(IgnoreReason::Overloaded));
        forward(Outcome::Reject(RejectReason::BadSignature));
        forward(Outcome::Queue(QueueReason::BlockUnknown));
        assert!(pooled().is_none());
        forward(Outcome::Accept);
        let contribution = pooled().expect("pooled on accept");
        assert!(contribution.aggregation_bits.get(3).unwrap());
        assert!(!contribution.aggregation_bits.get(0).unwrap());
    }

    #[tokio::test]
    async fn an_accepted_sync_contribution_is_pooled_and_others_are_not() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let root = Root::repeat_byte(7);
        let pooled = || {
            server
                .sync_committee_pool
                .lock()
                .unwrap()
                .contribution(5, root, 2)
        };
        let forward = |outcome| {
            Validated::SyncContribution(Box::new(sync_contribution(5, 3, 2))).forward(
                &server,
                Instant::now(),
                outcome,
            )
        };
        forward(Outcome::Ignore(IgnoreReason::Overloaded));
        forward(Outcome::Reject(RejectReason::AggregateSignature));
        assert!(pooled().is_none());
        forward(Outcome::Accept);
        assert_eq!(
            pooled().expect("pooled on accept"),
            sync_contribution(5, 3, 2).message.contribution
        );
    }

    /// An accepted contribution reaches the event sink as the
    /// `contribution_and_proof` event, and only when that topic is listened
    /// to: a sink with no subscriber, or whose subscribers follow other
    /// topics alone, gets no copy, and no outcome but `Accept` reports one.
    #[tokio::test]
    async fn an_accepted_sync_contribution_reaches_the_event_sink_only_when_listened_to() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let forward = |server: &P2PServer, outcome| {
            Validated::SyncContribution(Box::new(sync_contribution(5, 3, 2))).forward(
                server,
                Instant::now(),
                outcome,
            )
        };

        let silent = Arc::new(RecordingSink::default());
        server.gossip_events = Some(silent.clone());
        forward(&server, Outcome::Accept);
        assert!(silent.events.lock().unwrap().is_empty());

        let elsewhere = Arc::new(RecordingSink {
            subscribed: true,
            only: Some(vec![
                GossipEventKind::SingleAttestation,
                GossipEventKind::VoluntaryExit,
            ]),
            ..Default::default()
        });
        server.gossip_events = Some(elsewhere.clone());
        forward(&server, Outcome::Accept);
        assert!(elsewhere.events.lock().unwrap().is_empty());

        let sink = Arc::new(RecordingSink {
            subscribed: true,
            only: Some(vec![GossipEventKind::ContributionAndProof]),
            ..Default::default()
        });
        server.gossip_events = Some(sink.clone());
        for outcome in [
            Outcome::Ignore(IgnoreReason::Overloaded),
            Outcome::Reject(RejectReason::AggregateSignature),
            Outcome::Queue(QueueReason::BlockUnknown),
        ] {
            forward(&server, outcome);
        }
        assert!(sink.events.lock().unwrap().is_empty());
        forward(&server, Outcome::Accept);
        let events = sink.events.lock().unwrap();
        let [GossipEvent::ContributionAndProof(reported)] = events.as_slice() else {
            panic!("expected exactly one contribution_and_proof event, got {events:?}");
        };
        assert_eq!(**reported, sync_contribution(5, 3, 2));
    }

    /// Sync messages and contributions have no fork-choice effect, so nothing
    /// is handed to the chain actor on any outcome.
    #[tokio::test]
    async fn sync_committee_gossip_never_reaches_the_chain_actor() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(GloasRecorder(sender)));
        for outcome in [
            Outcome::Accept,
            Outcome::Queue(QueueReason::BlockUnknown),
            Outcome::Ignore(IgnoreReason::Overloaded),
            Outcome::Reject(RejectReason::BadSignature),
        ] {
            sync_message_object(5, 11, 1, vec![(1, 3)]).forward(&server, Instant::now(), outcome);
            Validated::SyncContribution(Box::new(sync_contribution(5, 3, 2))).forward(
                &server,
                Instant::now(),
                outcome,
            );
        }
        assert!(received.try_recv().is_err());
    }

    /// The sync pool is its own: exhausting it must not starve the block
    /// pool or the attestation pool, nor the other way round.
    #[tokio::test]
    async fn the_sync_permit_pool_is_independent_of_the_others() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let message = sync_message_object(5, 11, 1, Vec::new());
        let contribution = Validated::SyncContribution(Box::new(sync_contribution(5, 3, 1)));
        let sync = &server.sync_validation_permits;
        assert!(std::sync::Arc::ptr_eq(
            permits_for(&server, &contribution),
            sync
        ));
        // The messages, which are checked in batches, have one more.
        assert!(std::sync::Arc::ptr_eq(
            permits_for(&server, &message),
            &server.sync_message_validation_permits
        ));
        for object in [&message, &contribution] {
            assert!(crate::metrics::VALIDATION_POOLS.contains(&pool_of(object)));
        }
        assert!(!std::sync::Arc::ptr_eq(
            sync,
            &server.gossip_validation_permits
        ));
        assert!(!std::sync::Arc::ptr_eq(
            sync,
            &server.attestation_validation_permits
        ));

        // Draining the sync pool leaves the other two untouched.
        let gossip_before = server.gossip_validation_permits.available_permits();
        let attestation_before = server.attestation_validation_permits.available_permits();
        let held = sync
            .clone()
            .acquire_many_owned(sync.available_permits() as u32)
            .await
            .expect("the pool is open");
        assert!(sync.clone().try_acquire_owned().is_err());
        assert_eq!(
            server.gossip_validation_permits.available_permits(),
            gossip_before
        );
        assert_eq!(
            server.attestation_validation_permits.available_permits(),
            attestation_before
        );
        drop(held);
    }
}
