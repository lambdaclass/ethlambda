//! What `P2PServer` does with gossip, on either chain.
//!
//! One entry point and one dispatch, the shape `crate::req_resp::handlers` has:
//! the topic says which chain a message belongs to, so nothing above this module
//! branches on which chain the node follows. Handler names follow the same
//! convention as there, lean prefixed and beacon bare.

use std::time::Instant;

use ethlambda_network_api::{AggregateArrival, BlockAnnouncement, BlockArrival, BlockSource};
use ethlambda_state_transition::beacon::das;
use ethlambda_state_transition::beacon::gossip::{self, IgnoreReason, Outcome, RejectReason};
use ethlambda_telemetry::pq_events::{Stamp, attestation, cl, publication::Publication};
use ethlambda_types::{
    ShortRoot,
    attestation::{SignedAggregatedAttestation, SignedAttestation},
    beacon::containers::{DataColumnSidecar, SignedBeaconBlock, electra::SingleAttestation},
    beacon::fork::ForkName,
    beacon::operation::BeaconOperation,
    beacon::primitives::{ForkDigest, ValidatorIndex},
    block::SignedBlock,
    primitives::HashTreeRoot as _,
    time::unix_now_ms,
};
use libp2p::PeerId;
use libp2p::gossipsub::{IdentTopic, Message, MessageId};
use libssz::{SszDecode, SszEncode};
use spawned_concurrency::tasks::Context;
use tracing::{debug, error, info, trace, warn};

use super::{
    encoding::{DecompressError, compress_message, decompress_message, decompress_message_within},
    messages::{
        AGGREGATION_TOPIC_KIND, ATTESTATION_SUBNET_TOPIC_PREFIX, BLOCK_TOPIC_KIND,
        attestation_subnet_topic, topic_kind,
    },
};
use crate::beacon::cl_telemetry;
use crate::beacon::column_checks::{ColumnArrival, check_and_forward, passed_rows_under};
use crate::beacon::constants::ATTESTATION_SUBNET_COUNT;
use crate::beacon::decode::BeaconGossip;
use crate::beacon::verdict::{self, Dispatch, GossipId, Validated};
use crate::beacon::{BeaconWire, decode as beacon_decode, size_bounds, topics as beacon_topics};
use crate::swarm_adapter::PublishOutcome;
use crate::{P2PServer, metrics};

/// What `P2PServer` does with a gossip message, whichever chain it came from.
///
/// Read the topic's kind, undo the snappy framing, dispatch. None of those three
/// is chain-specific: the two wires name their topics disjointly
/// (`/leanconsensus/…/block` against `/eth2/…/beacon_block`) and frame with the
/// same raw snappy, so the topic alone says where a message goes and nothing
/// here asks `server.wire`. That mirrors req/resp, where the protocol id plays
/// the same part.
///
/// One match, with both chains' topics at the same level. Only the SSZ container
/// behind the decompressed bytes differs, and that is a handler's business.
/// Beacon topics get a verdict through [`crate::beacon::verdict`]: gossipsub
/// holds the message until `verdict::report` answers for it. Lean topics are
/// forwarded by gossipsub without one, since lean gossip validation is out of
/// scope here.
pub async fn handle_gossip_message(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
    propagation_source: PeerId,
    message_id: MessageId,
    message: Message,
) {
    // Taken before anything is done with the payload, so the decode a block
    // pays for is inside the span rather than before it. The lean block
    // handler uses it for its own import-arrival timing; every beacon topic
    // uses it too, via `GossipId::received_at`, since every beacon verdict is
    // timed from wire arrival. Lean's aggregation and attestation handlers
    // are the only paths that ignore it.
    let wire_at = Instant::now();
    let Some(kind) = topic_kind(message.topic.as_str()) else {
        trace!(topic = %message.topic, "Gossip on an unparseable topic");
        return;
    };
    // A beacon topic needs a verdict: gossipsub holds the message until
    // `verdict::report` answers for it. `None` for a lean topic, which the
    // lean wire forwards without asking.
    let mut beacon_id = beacon_topics::metric_kind(kind).map(|metric_kind| GossipId {
        message_id,
        propagation_source,
        received_at: wire_at,
        kind: metric_kind,
        cl: None,
    });
    trace!(
        kind,
        peer_count = server.connected_peers.len(),
        "P2P message received"
    );
    // The `cl` profile's receipt of a block or envelope, here: before
    // decompression, decode or any check. Its decode starts right after.
    if let Some(id) = beacon_id.as_mut()
        && let Some(object_kind) = cl_telemetry::tracked_kind(server, message.topic.as_str(), kind)
    {
        id.cl = cl::received(object_kind, message.topic.as_str(), &id.message_id.0);
        if let Some(token) = id.cl {
            cl::decode_started(token);
        }
    }
    // The attestation profile's reading of a vote's delivery, at the same
    // ingress; recorded once the decode exposes the vote.
    let vote_ingress = cl_telemetry::vote_ingress(kind);

    // Ahead of the decompression, which every other rule needs.
    if let Some(outcome) = verdict_before_reading(server, kind, unix_now_ms())
        && let Some(id) = beacon_id
    {
        verdict::report(server, id, outcome);
        return;
    }

    let compressed_len = message.data.len();
    let bound = beacon_payload_bound(server, message.topic.as_str(), kind);
    let payload = match decompress(&message.data, kind, bound) {
        Ok(payload) => payload,
        Err(err) => {
            if let Some(token) = beacon_id.as_ref().and_then(|id| id.cl) {
                cl::decoded(token, None, None);
            }
            if let Some(id) = beacon_id {
                let reason = match err {
                    DecompressError::TooLarge { .. } => RejectReason::Oversized,
                    DecompressError::Snap(_) => RejectReason::Decompress,
                };
                verdict::report(server, id, Outcome::Reject(reason));
            }
            return;
        }
    };

    match kind {
        BLOCK_TOPIC_KIND => handle_lean_block(server, &payload, compressed_len, wire_at).await,
        AGGREGATION_TOPIC_KIND => handle_lean_aggregation(server, &payload, compressed_len).await,
        kind if kind.starts_with(ATTESTATION_SUBNET_TOPIC_PREFIX) => {
            handle_lean_attestation(server, &payload, compressed_len).await
        }
        _ => match beacon_id {
            Some(id) => handle_beacon_gossip(
                server,
                ctx,
                id,
                message.topic.as_str(),
                kind,
                &payload,
                vote_ingress,
            ),
            None => trace!(topic = %message.topic, "Gossip on an unhandled topic"),
        },
    }
}

/// The verdict a beacon message on a topic of `kind` gets at `now_ms` without
/// its bytes being read, or `None` when they decide.
///
/// One rule answers here: on the `attester_slashing` topic, EIP-8560's
/// `[IGNORE]` comes before every other condition of the topic, so while it
/// applies ([`gossip::operations::attester_slashings_disabled`]: in gloas and
/// heze, not from Izar on) the message is ignored, and never relayed, before
/// it is decompressed or decoded. `None` on a lean node, which has no such
/// topic.
fn verdict_before_reading(server: &P2PServer, kind: &str, now_ms: u64) -> Option<Outcome> {
    server.wire.beacon()?;
    (kind == beacon_topics::ATTESTER_SLASHING
        && gossip::operations::attester_slashings_disabled(&server.store, now_ms))
    .then_some(Outcome::Ignore(IgnoreReason::AttesterSlashingsDisabled))
}

/// Undo the snappy framing both wires use.
///
/// The failure bookkeeping is the one asymmetric part, and stays that way:
/// beacon counts what it drops per topic kind, lean has no counterpart metric.
/// Both log.
///
/// Gated on [`beacon_topics::metric_kind`] rather than
/// [`beacon_topics::SUBSCRIBED_TOPIC_KINDS`] directly, and labelled with its
/// answer rather than the raw `kind`: a data column or attestation subnet's
/// `kind` is a per-subnet string (`data_column_sidecar_7`), and counting that
/// verbatim would give the metric one label value per subnet rather than one
/// per family, the same collapse every other beacon gossip counter already
/// does for those two families.
///
/// `bound` is the topic's type-specific byte bound, when it has one the SSZ
/// decoder does not enforce (see [`beacon_payload_bound`]).
fn decompress(data: &[u8], kind: &str, bound: Option<usize>) -> Result<Vec<u8>, DecompressError> {
    let decompressed = match bound {
        Some(bound) => decompress_message_within(data, bound),
        None => decompress_message(data),
    };
    decompressed.inspect_err(|err| {
        error!(%err, kind, "Failed to decompress gossipped message");
        if let Some(metric_kind) = beacon_topics::metric_kind(kind) {
            metrics::inc_beacon_gossip(metric_kind, "decompress_failed");
        }
    })
}

/// The byte bound a beacon gossip payload on `topic` must decompress within,
/// below `MAX_PAYLOAD_SIZE`: gloas's EIP-7688 bounds, by the fork of the
/// topic's own digest (see [`crate::beacon::size_bounds`]). `None` on a lean
/// node, and for every topic whose type bounds itself at decode.
fn beacon_payload_bound(server: &P2PServer, topic: &str, kind: &str) -> Option<usize> {
    let wire = server.wire.beacon()?;
    let topic_fork = beacon_topics::topic_digest(topic)
        .and_then(|digest| wire.schedule.fork_for_digest(digest))
        .unwrap_or(wire.fork);
    size_bounds::gossip_payload_bound(topic_fork, kind, &wire.config)
}

/// SSZ-decode a lean gossip payload, or `None` after logging why.
fn decode_lean<T: SszDecode>(payload: &[u8], what: &'static str) -> Option<T> {
    T::from_ssz_bytes(payload)
        .inspect_err(|err| error!(?err, what, "Failed to decode gossipped message"))
        .ok()
}

async fn handle_lean_block(
    server: &mut P2PServer,
    payload: &[u8],
    compressed_len: usize,
    wire_at: Instant,
) {
    metrics::observe_gossip_block_size(payload.len(), compressed_len);
    let Some(signed_block) = decode_lean::<SignedBlock>(payload, "block") else {
        return;
    };
    // No block root here: it merkleizes the whole body, and this runs on the
    // p2p actor for every block a peer gossips. The chain actor computes it
    // once on import, where it is logged.
    info!(
        slot = %signed_block.message.slot,
        proposer = signed_block.message.proposer_index,
        parent_root = %ShortRoot(&signed_block.message.parent_root.0),
        attestation_count = signed_block.message.body.attestations.len(),
        "Received block from gossip"
    );
    if let Some(ref blockchain) = server.blockchain {
        let arrival = BlockArrival {
            decode_start: Some(wire_at),
            handed_off: Instant::now(),
            deferred_from: None,
            cl: None,
        };
        let _ = blockchain
            .new_block(
                SignedBeaconBlock::Lean(signed_block),
                BlockSource::Gossip,
                arrival,
                BlockAnnouncement::Announce,
            )
            .inspect_err(|err| error!(%err, "Failed to forward block to blockchain"));
    }
}

async fn handle_lean_aggregation(server: &mut P2PServer, payload: &[u8], compressed_len: usize) {
    metrics::observe_gossip_aggregation_size(payload.len(), compressed_len);
    let Some(aggregation) = decode_lean::<SignedAggregatedAttestation>(payload, "aggregation")
    else {
        return;
    };
    info!(
        slot = %aggregation.data.slot,
        target_slot = aggregation.data.target.slot,
        target_root = %ShortRoot(&aggregation.data.target.root.0),
        source_slot = aggregation.data.source.slot,
        source_root = %ShortRoot(&aggregation.data.source.root.0),
        "Received aggregated attestation from gossip"
    );
    if let Some(ref blockchain) = server.blockchain {
        let _ = blockchain
            .new_aggregated_attestation(aggregation)
            .inspect_err(
                |err| error!(%err, "Failed to forward aggregated attestation to blockchain"),
            );
    }
}

async fn handle_lean_attestation(server: &mut P2PServer, payload: &[u8], compressed_len: usize) {
    metrics::observe_gossip_attestation_size(payload.len(), compressed_len);
    let Some(signed_attestation) = decode_lean::<SignedAttestation>(payload, "attestation") else {
        return;
    };
    trace!(
        slot = %signed_attestation.data.slot,
        validator = signed_attestation.validator_id,
        head_root = %ShortRoot(&signed_attestation.data.head.root.0),
        target_slot = signed_attestation.data.target.slot,
        target_root = %ShortRoot(&signed_attestation.data.target.root.0),
        source_slot = signed_attestation.data.source.slot,
        source_root = %ShortRoot(&signed_attestation.data.source.root.0),
        "Received attestation from gossip"
    );
    if let Some(ref blockchain) = server.blockchain {
        let _ = blockchain
            .new_attestation(signed_attestation)
            .inspect_err(|err| error!(%err, "Failed to forward attestation to blockchain"));
    }
}

/// Decide what to do with one beacon gossip message, then do it. Every path
/// ends in exactly one verdict for `id`, reported here or by the blocking
/// task a [`Dispatch::Validate`] spawns.
fn handle_beacon_gossip(
    server: &P2PServer,
    ctx: &Context<P2PServer>,
    id: GossipId,
    topic: &str,
    kind: &str,
    payload: &[u8],
    vote_ingress: Option<Stamp>,
) {
    let Some(wire) = server.wire.beacon() else {
        // Beacon topics are never subscribed on a lean node, whose gossipsub
        // holds nothing for a verdict.
        debug!(kind, "Beacon gossip arrived on a lean node");
        return;
    };
    // The fork comes from the topic's own digest: while a boundary's window is
    // open the node is subscribed under two, and `wire.fork` is only the one it
    // publishes under.
    let topic_digest = beacon_topics::topic_digest(topic);
    let topic_fork = topic_digest
        .and_then(|digest| wire.schedule.fork_for_digest(digest))
        .unwrap_or(wire.fork);
    let dispatch = if !topic_fork.is_followed() {
        // A topic of a fork whose containers this build has but whose rules it
        // does not: judging its messages would run another fork's rules on
        // them, and an honest peer on that fork must not be scored for it.
        metrics::inc_beacon_gossip(kind, "unsupported_fork");
        Dispatch::Report(Outcome::Ignore(IgnoreReason::UnsupportedFork))
    } else if !beacon_topics::exists_at(topic_fork, kind) {
        // A topic the fork removed. This node subscribes to none under that
        // fork's digest, so nothing should arrive on one.
        metrics::inc_beacon_gossip(kind, "unsupported_fork");
        Dispatch::Report(Outcome::Ignore(IgnoreReason::NoConsumer))
    } else if kind == beacon_topics::BEACON_BLOCK {
        triage_block_measured(server, wire, payload, id.cl)
    } else if let Some(subnet_id) = beacon_topics::data_column_subnet(kind) {
        triage_data_column(server, topic_fork, payload, subnet_id)
    } else if kind == beacon_topics::BEACON_AGGREGATE_AND_PROOF {
        triage_aggregate(server, wire, payload, id.received_at)
    } else if let Some(subnet_id) = beacon_topics::attestation_subnet(kind) {
        let delivery = vote_ingress.zip(topic_digest).map(|(received, digest)| {
            (
                cl_telemetry::VoteDelivery {
                    received,
                    topic,
                    gossip_id: &id.message_id.0,
                },
                digest,
            )
        });
        triage_attestation_measured(server, topic_fork, payload, subnet_id, delivery)
    } else if kind == beacon_topics::EXECUTION_PAYLOAD {
        triage_envelope_measured(server, topic_fork, payload, id.cl)
    } else if kind == beacon_topics::PAYLOAD_ATTESTATION_MESSAGE {
        let delivery = vote_ingress.zip(topic_digest).map(|(received, digest)| {
            (
                cl_telemetry::VoteDelivery {
                    received,
                    topic,
                    gossip_id: &id.message_id.0,
                },
                digest,
            )
        });
        triage_payload_attestation_measured(server, topic_fork, payload, delivery)
    } else if kind == beacon_topics::EXECUTION_PAYLOAD_BID {
        crate::beacon::builder_market::triage_execution_payload_bid(server, topic_fork, payload)
    } else if kind == beacon_topics::PROPOSER_PREFERENCES {
        crate::beacon::builder_market::triage_proposer_preferences(server, topic_fork, payload)
    } else if matches!(
        kind,
        beacon_topics::VOLUNTARY_EXIT
            | beacon_topics::PROPOSER_SLASHING
            | beacon_topics::ATTESTER_SLASHING
            | beacon_topics::BLS_TO_EXECUTION_CHANGE
    ) {
        triage_operation(server, wire, topic_fork, kind, payload)
    } else if let Some(subnet_id) = beacon_topics::sync_committee_subnet(kind) {
        triage_sync_committee_message(server, payload, subnet_id)
    } else if kind == beacon_topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF {
        triage_sync_contribution(server, payload)
    } else {
        triage_other(wire, kind, payload)
    };
    match dispatch {
        Dispatch::Report(outcome) => {
            // A cheap check never answers `Queue`: with no decoded object in
            // hand yet, there would be nothing here to forward. See
            // `Dispatch::Report`'s doc comment.
            debug_assert!(!matches!(outcome, Outcome::Queue(_)));
            verdict::report(server, id, outcome);
        }
        Dispatch::Validate(object) => verdict::spawn_stateful_checks(server, ctx, id, object),
    }
}

/// Decode a beacon block and run its cheap gossip checks: a verdict already,
/// or the object for [`verdict::spawn_stateful_checks`] to take further.
#[cfg(test)]
fn triage_block(server: &P2PServer, wire: &BeaconWire, payload: &[u8]) -> Dispatch {
    triage_block_measured(server, wire, payload, None)
}

/// [`triage_block`] for a delivery the `cl` profile tracks as the attempt
/// `cl_token` names: its decode's return and its first check are read here.
fn triage_block_measured(
    server: &P2PServer,
    wire: &BeaconWire,
    payload: &[u8],
    cl_token: Option<cl::ProcessingToken>,
) -> Dispatch {
    const KIND: &str = beacon_topics::BEACON_BLOCK;
    let decoded = beacon_decode::decode_block(&wire.config, payload);
    let decoded_at = cl_token.and_then(|_| cl::now());
    if let (Some(token), Err(_)) = (cl_token, &decoded) {
        cl::decoded(token, decoded_at, None);
    }
    let block = match decoded {
        Ok(block) => block,
        // A block at a fork this build has no rules for, as on the aggregate
        // topic: an honest peer must not be scored as a bad decoder.
        Err(beacon_decode::DecodeError::UnsupportedFork) => {
            metrics::inc_beacon_gossip(KIND, "unsupported_fork");
            return Dispatch::Report(Outcome::Ignore(IgnoreReason::UnsupportedFork));
        }
        Err(err) => {
            metrics::inc_beacon_gossip(KIND, "decode_failed");
            debug!(kind = KIND, %err, bytes = payload.len(), "Beacon gossip decode failed");
            return Dispatch::Report(Outcome::Reject(RejectReason::Decode));
        }
    };
    metrics::inc_beacon_gossip(KIND, "decoded");
    // The root merkleizes the whole body, so the p2p actor computes it only
    // when the `cl` profile measures this delivery, whose decoded event names
    // the block; it is then handed to the stateful checks rather than
    // computed again there.
    let measured_root = cl_token.map(|token| {
        let block_root = block.message_hash_tree_root();
        let object = cl_telemetry::block_object(&block, Some(block_root));
        cl::decoded(token, decoded_at, Some(object));
        cl::validation_started(token);
        block_root
    });
    info!(
        slot = block.slot(),
        proposer = block.proposer_index(),
        fork = block.fork_name().as_str(),
        bytes = payload.len(),
        "Beacon block decoded"
    );
    let now_ms = unix_now_ms();
    if let Err(outcome) =
        gossip::block::cheap_checks(&server.seen_blocks, &server.store, &block, now_ms)
    {
        return Dispatch::Report(outcome);
    }
    // No root yet, unless the `cl` profile asked for it above. It merkleizes
    // the whole body, execution payload included, which a block packed with
    // transactions makes costly, and this runs on the p2p actor: the root is
    // computed on the validation worker instead, once, and only for a block
    // these checks let through.
    Dispatch::Validate(Validated::Block {
        block: Box::new(block),
        block_root: measured_root,
    })
}

/// Decode a data column sidecar and run its cheap gossip checks. Same shape as
/// [`triage_block`].
///
/// Decodes first rather than gating on the clock: around a fork boundary the
/// node holds topics under two digests (see `beacon::transition`), so a late
/// but perfectly legitimate sidecar can still arrive on the old digest's
/// topic, and a clock check ahead of the decode would drop it, mistaking it for
/// the new fork's shape just because the clock has moved on. `fork` is the one
/// the message's own topic digest names, and it picks the container to decode
/// (fulu's and gloas's differ) and the cheap rules to run. On a decode failure
/// it also decides the verdict: a failure under a fork this build does not
/// follow is its own gap, so `Ignore`; under a followed fork it is the
/// sender's fault, so `Reject`.
fn triage_data_column(
    server: &P2PServer,
    fork: ForkName,
    payload: &[u8],
    subnet_id: u64,
) -> Dispatch {
    const KIND: &str = beacon_topics::DATA_COLUMN_SIDECAR_KIND;
    let sidecar = match beacon_decode::decode_data_column_sidecar(fork, payload) {
        Ok(sidecar) => sidecar,
        Err(err) => {
            if !fork.is_followed() {
                metrics::inc_beacon_gossip(KIND, "unsupported_fork");
                return Dispatch::Report(Outcome::Ignore(IgnoreReason::UnsupportedFork));
            }
            metrics::inc_beacon_gossip(KIND, "decode_failed");
            debug!(?err, "Dropping an undecodable data column sidecar");
            return Dispatch::Report(Outcome::Reject(RejectReason::Decode));
        }
    };
    metrics::inc_beacon_gossip(KIND, "decoded");
    let now_ms = unix_now_ms();
    let cheap = match &sidecar {
        DataColumnSidecar::Fulu(sidecar) => gossip::column::cheap_checks(
            &server.seen_columns,
            &server.store,
            sidecar,
            subnet_id,
            now_ms,
        ),
        DataColumnSidecar::Gloas(sidecar) => gossip::column::cheap_checks_gloas(
            &server.seen_block_columns,
            &server.store,
            sidecar,
            subnet_id,
            now_ms,
        ),
    };
    if let Err(outcome) = cheap {
        return Dispatch::Report(outcome);
    }
    Dispatch::Validate(Validated::Column(Box::new(sidecar)))
}

/// Decode a beacon aggregate and run its cheap gossip checks: a verdict
/// already, or the object for [`verdict::spawn_stateful_checks`] to take
/// further. Same shape as [`triage_block`]/[`triage_data_column`].
fn triage_aggregate(
    server: &P2PServer,
    wire: &BeaconWire,
    payload: &[u8],
    received_at: Instant,
) -> Dispatch {
    const KIND: &str = beacon_topics::BEACON_AGGREGATE_AND_PROOF;
    let aggregate = match beacon_decode::decode_aggregate_and_proof(&wire.config, payload) {
        Ok(aggregate) => aggregate,
        // An aggregate at a slot of a fork this build has no rules for, as a
        // block's in `triage_block`.
        Err(beacon_decode::DecodeError::UnsupportedFork) => {
            metrics::inc_beacon_gossip(KIND, "unsupported_fork");
            return Dispatch::Report(Outcome::Ignore(IgnoreReason::UnsupportedFork));
        }
        Err(err) => {
            metrics::inc_beacon_gossip(KIND, "decode_failed");
            debug!(kind = KIND, %err, bytes = payload.len(), "Beacon gossip decode failed");
            return Dispatch::Report(Outcome::Reject(RejectReason::Decode));
        }
    };
    metrics::inc_beacon_gossip(KIND, "decoded");
    metrics::observe_beacon_aggregate_decode(received_at.elapsed());

    let data = aggregate.data();
    let (target_epoch, target_root) = aggregate.target();
    // `debug` rather than `info`: a mainnet slot carries up to
    // `MAX_COMMITTEES_PER_SLOT * TARGET_AGGREGATORS_PER_COMMITTEE` of these,
    // and a line each at `info` buries every other line the node emits. What
    // an operator wants from this topic is the counters and the histograms,
    // not a per-message log.
    debug!(
        slot = data.slot,
        aggregator = aggregate.aggregator_index(),
        attesters = aggregate.attester_count(),
        target_epoch,
        target_root = %ShortRoot(&target_root.0),
        bytes = payload.len(),
        "Beacon aggregate attestation decoded"
    );

    if let Err(outcome) = gossip::aggregate::cheap_checks(
        &server.seen_aggregates,
        &server.store,
        &aggregate,
        unix_now_ms(),
    ) {
        return Dispatch::Report(outcome);
    }
    Dispatch::Validate(Validated::Aggregate {
        aggregate: Box::new(aggregate),
        attesting_indices: Vec::new(),
    })
}

/// Decode an unaggregated attestation off one of this node's backbone
/// subnets and run its cheap gossip checks. Same shape as [`triage_block`].
///
/// A phase0-shaped payload (see [`beacon_decode::Attestation`]) answers
/// `Ignore(NoConsumer)` without reaching [`gossip::attestation`] at all: that
/// module's rules are electra's `SingleAttestation` only, matching what every
/// subnet actually carries from electra onward, and a pre-electra shape has
/// never had a consumer on this node either way (see the module's earlier
/// transitional history).
///
/// Forwarding stays absent even once this topic gets a real verdict, before
/// PQ, whose votes [`triage_pq_attestation`] takes. See
/// [`crate::beacon::verdict::Validated::forward`] for why: `p2p-interface.md`
/// asks every beacon node to hold `SUBNETS_PER_NODE` of these subscriptions so
/// the subnets have a stable mesh for validators to publish into, and being in
/// that mesh, verifying and relaying what arrives, is the whole of what this
/// node owes it. A lighthouse node with no validators does exactly this too:
/// it verifies and re-propagates a subnet attestation but skips
/// `apply_attestation_to_fork_choice` unless a local aggregator duty or
/// `--import-all-attestations` says otherwise. Two subnets out of sixty-four
/// would in any case be a small slice of the votes the aggregate topic
/// already carries in full.
#[cfg(test)]
pub(crate) fn triage_attestation(
    server: &P2PServer,
    fork: ForkName,
    payload: &[u8],
    subnet_id: u64,
) -> Dispatch {
    triage_attestation_measured(server, fork, payload, subnet_id, None)
}

/// [`triage_attestation`] for a delivery whose ingress the attestation
/// profile read, under the topic's fork digest: its receipt is recorded once
/// the vote is decoded, before any check.
fn triage_attestation_measured(
    server: &P2PServer,
    fork: ForkName,
    payload: &[u8],
    subnet_id: u64,
    delivery: Option<(cl_telemetry::VoteDelivery<'_>, ForkDigest)>,
) -> Dispatch {
    const KIND: &str = beacon_topics::BEACON_ATTESTATION_KIND;
    let attestation = match beacon_decode::decode_attestation(fork, payload) {
        Ok(attestation) => attestation,
        Err(err) => {
            metrics::inc_beacon_gossip(KIND, "decode_failed");
            debug!(kind = KIND, %err, bytes = payload.len(), "Beacon gossip decode failed");
            return Dispatch::Report(Outcome::Reject(RejectReason::Decode));
        }
    };
    metrics::inc_beacon_gossip(KIND, "decoded");
    if let Some((delivery, digest)) = delivery {
        match &attestation {
            beacon_decode::Attestation::Electra(single) => {
                let vote = attestation::Vote {
                    slot: single.data.slot,
                    beacon_block_root: single.data.beacon_block_root.0,
                    committee_index: single.committee_index,
                    attester_index: single.attester_index,
                };
                cl_telemetry::vote_received(delivery, digest, subnet_id, vote, || {
                    single.hash_tree_root()
                });
            }
            beacon_decode::Attestation::Pq(single) => {
                let vote = attestation::Vote {
                    slot: single.data.slot,
                    beacon_block_root: single.data.beacon_block_root.0,
                    committee_index: single.committee_index,
                    attester_index: single.attester_index,
                };
                cl_telemetry::vote_received(delivery, digest, subnet_id, vote, || {
                    single.hash_tree_root()
                });
            }
            // A pre-electra singleton `Attestation`: outside this profile.
            beacon_decode::Attestation::Phase0(_) => {}
        }
    }
    let single = match attestation {
        beacon_decode::Attestation::Electra(single) => single,
        beacon_decode::Attestation::Pq(single) => {
            return triage_pq_attestation(server, single, subnet_id);
        }
        beacon_decode::Attestation::Phase0(_) => {
            return Dispatch::Report(Outcome::Ignore(IgnoreReason::NoConsumer));
        }
    };
    let data = single.data;
    trace!(
        slot = data.slot,
        subnet_id,
        target_epoch = data.target.epoch,
        target_root = %ShortRoot(&data.target.root.0),
        bytes = payload.len(),
        "Beacon attestation decoded"
    );

    if let Err(outcome) = gossip::attestation::cheap_checks(
        &server.seen_attestations,
        &server.store,
        &single,
        unix_now_ms(),
    ) {
        return Dispatch::Report(outcome);
    }
    Dispatch::Validate(Validated::Attestation {
        attestation: Box::new(single),
        subnet_id,
    })
}

/// Run PQ's cheap gossip checks on a decoded vote. Unlike the earlier forks'
/// subnet votes, an accepted one is this node's to use: PQ has no aggregates,
/// so it goes to fork choice and to the pool block production packs from.
fn triage_pq_attestation(
    server: &P2PServer,
    attestation: Box<ethlambda_types::beacon::containers::pq::SingleAttestation>,
    subnet_id: u64,
) -> Dispatch {
    trace!(
        slot = attestation.data.slot,
        subnet_id,
        attester = attestation.attester_index,
        target_epoch = attestation.data.target.epoch,
        target_root = %ShortRoot(&attestation.data.target.root.0),
        "Beacon attestation decoded"
    );
    if let Err(outcome) = gossip::pq_attestation::cheap_checks(
        &server.seen_attestations,
        &server.store,
        &attestation,
        unix_now_ms(),
    ) {
        return Dispatch::Report(outcome);
    }
    Dispatch::Validate(Validated::PqAttestation {
        attestation,
        subnet_id,
        pubkey: None,
    })
}

/// Decode an execution payload envelope and run its cheap gossip checks.
/// Same shape as [`triage_block`]. `fork` is the topic's digest's, which says
/// which fork's envelope the bytes are.
#[cfg(test)]
fn triage_envelope(server: &P2PServer, fork: ForkName, payload: &[u8]) -> Dispatch {
    triage_envelope_measured(server, fork, payload, None)
}

/// [`triage_envelope`] for a delivery the `cl` profile tracks as the attempt
/// `cl_token` names.
fn triage_envelope_measured(
    server: &P2PServer,
    fork: ForkName,
    payload: &[u8],
    cl_token: Option<cl::ProcessingToken>,
) -> Dispatch {
    const KIND: &str = beacon_topics::EXECUTION_PAYLOAD;
    let decoded = beacon_decode::decode_execution_payload_envelope(fork, payload);
    let decoded_at = cl_token.and_then(|_| cl::now());
    if let (Some(token), Err(_)) = (cl_token, &decoded) {
        cl::decoded(token, decoded_at, None);
    }
    let envelope = match decoded {
        Ok(envelope) => envelope,
        Err(err) => {
            metrics::inc_beacon_gossip(KIND, "decode_failed");
            debug!(kind = KIND, %err, bytes = payload.len(), "Beacon gossip decode failed");
            return Dispatch::Report(Outcome::Reject(RejectReason::Decode));
        }
    };
    metrics::inc_beacon_gossip(KIND, "decoded");
    debug!(
        slot = envelope.payload().slot_number,
        builder_index = envelope.builder_index(),
        block_root = %ShortRoot(&envelope.beacon_block_root().0),
        fork = fork.as_str(),
        bytes = payload.len(),
        "Beacon execution payload envelope decoded"
    );
    if let Some(token) = cl_token {
        let object = cl_telemetry::envelope_object(
            envelope.payload(),
            envelope.beacon_block_root(),
            envelope.builder_index(),
        );
        cl::decoded(token, decoded_at, Some(object));
        cl::validation_started(token);
    }
    if let Err(outcome) =
        gossip::envelope::cheap_checks(&server.seen_envelopes, &server.store, &envelope)
    {
        return Dispatch::Report(outcome);
    }
    Dispatch::Validate(Validated::Envelope(Box::new(envelope)))
}

/// Decode a payload attestation message and run its cheap gossip checks.
/// Same shape as [`triage_envelope`].
#[cfg(test)]
fn triage_payload_attestation(server: &P2PServer, fork: ForkName, payload: &[u8]) -> Dispatch {
    triage_payload_attestation_measured(server, fork, payload, None)
}

/// [`triage_payload_attestation`] for a delivery whose ingress the `cl-ptc`
/// profile read, under the topic's fork digest: its receipt is recorded once
/// the vote is decoded, before any check.
fn triage_payload_attestation_measured(
    server: &P2PServer,
    fork: ForkName,
    payload: &[u8],
    delivery: Option<(cl_telemetry::VoteDelivery<'_>, ForkDigest)>,
) -> Dispatch {
    const KIND: &str = beacon_topics::PAYLOAD_ATTESTATION_MESSAGE;
    let message = match beacon_decode::decode_payload_attestation_message(fork, payload) {
        Ok(message) => message,
        Err(err) => {
            metrics::inc_beacon_gossip(KIND, "decode_failed");
            debug!(kind = KIND, %err, bytes = payload.len(), "Beacon gossip decode failed");
            return Dispatch::Report(Outcome::Reject(RejectReason::Decode));
        }
    };
    metrics::inc_beacon_gossip(KIND, "decoded");
    if let Some((delivery, digest)) = delivery {
        cl_telemetry::ptc_vote_received(delivery, digest, &message);
    }
    // `trace` rather than `debug`: the committee votes in one burst per slot.
    trace!(
        slot = message.data().slot,
        validator = message.validator_index(),
        block_root = %ShortRoot(&message.data().beacon_block_root.0),
        "Beacon payload attestation message decoded"
    );
    if let Err(outcome) = gossip::payload_attestation::cheap_checks(
        &server.seen_payload_attestations,
        &server.store,
        &message,
        unix_now_ms(),
    ) {
        return Dispatch::Report(outcome);
    }
    Dispatch::Validate(Validated::PayloadAttestation(message))
}

/// Decode one of the four operation topics (`voluntary_exit`,
/// `proposer_slashing`, `attester_slashing`, `bls_to_execution_change`) and run
/// its cheap gossip checks: a verdict already, or the operation for
/// [`verdict::spawn_stateful_checks`] to take further.
///
/// An attester slashing is decoded in the container of `topic_fork`, the fork
/// of the topic's digest, since that, not the slot of the votes it carries,
/// sets the payload's type.
fn triage_operation(
    server: &P2PServer,
    wire: &BeaconWire,
    topic_fork: ForkName,
    kind: &str,
    payload: &[u8],
) -> Dispatch {
    if topic_fork == ForkName::Pq && kind == beacon_topics::PROPOSER_SLASHING {
        return match beacon_decode::decode_pq_proposer_slashing(payload) {
            Ok(slashing) => triage_decoded_operation(
                server,
                kind,
                payload.len(),
                BeaconOperation::PqProposerSlashing(Box::new(slashing)),
            ),
            Err(err) => undecodable_operation(kind, payload.len(), err),
        };
    }
    let decoded = if kind == beacon_topics::ATTESTER_SLASHING {
        beacon_decode::decode_attester_slashing(topic_fork, payload)
            .map(|slashing| BeaconGossip::AttesterSlashing(Box::new(slashing)))
    } else {
        beacon_decode::decode_gossip(&wire.config, kind, payload)
    };
    let operation = match decoded {
        Ok(BeaconGossip::VoluntaryExit(exit)) => BeaconOperation::VoluntaryExit(exit),
        Ok(BeaconGossip::ProposerSlashing(slashing)) => {
            BeaconOperation::ProposerSlashing(*slashing)
        }
        Ok(BeaconGossip::AttesterSlashing(slashing)) => match *slashing {
            beacon_decode::AttesterSlashing::Electra(slashing) => {
                BeaconOperation::AttesterSlashing(slashing)
            }
            // The pool, the rules and block production hold electra's shape,
            // which every gloas slashing converts to unless one of its
            // attestations names more than `MAX_VALIDATORS_PER_SLOT`
            // attesters, which gloas's `is_valid_indexed_attestation` rejects.
            beacon_decode::AttesterSlashing::Gloas(slashing) => {
                match ethlambda_types::beacon::containers::electra::AttesterSlashing::try_from(
                    &slashing,
                ) {
                    Ok(slashing) => BeaconOperation::AttesterSlashing(slashing),
                    Err(_) => {
                        return Dispatch::Report(Outcome::Reject(RejectReason::InvalidOperation));
                    }
                }
            }
            beacon_decode::AttesterSlashing::Pq(slashing) => {
                BeaconOperation::PqAttesterSlashing(Box::new(slashing))
            }
            // Electra is the earliest fork this node validates operations for.
            beacon_decode::AttesterSlashing::Phase0(_) => {
                return Dispatch::Report(Outcome::Ignore(IgnoreReason::NoConsumer));
            }
        },
        Ok(BeaconGossip::BlsToExecutionChange(change)) => {
            BeaconOperation::BlsToExecutionChange(change)
        }
        Ok(other) => {
            // `handle_beacon_gossip` routes only the four operation kinds
            // here, and `decode_gossip` answers by topic, so this is a bug.
            error!(
                kind,
                decoded = other.topic_kind(),
                "Operation topic decoded as another kind"
            );
            return Dispatch::Report(Outcome::Reject(RejectReason::Decode));
        }
        Err(err) => return undecodable_operation(kind, payload.len(), err),
    };
    triage_decoded_operation(server, kind, payload.len(), operation)
}

/// The verdict of an operation payload that does not decode.
fn undecodable_operation(kind: &str, bytes: usize, err: beacon_decode::DecodeError) -> Dispatch {
    metrics::inc_beacon_gossip(kind, "decode_failed");
    debug!(kind, %err, bytes, "Beacon gossip decode failed");
    Dispatch::Report(Outcome::Reject(RejectReason::Decode))
}

/// [`triage_operation`] once its payload is decoded.
fn triage_decoded_operation(
    server: &P2PServer,
    kind: &str,
    bytes: usize,
    operation: BeaconOperation,
) -> Dispatch {
    metrics::inc_beacon_gossip(kind, "decoded");
    // `debug` like the aggregate topic: operations are rare, but a per-message
    // line adds nothing the counters do not already say.
    debug!(kind, bytes, "Beacon operation decoded");

    if let Err(outcome) = gossip::operations::cheap_checks(
        &server.seen_operations,
        &server.store,
        &operation,
        unix_now_ms(),
    ) {
        return Dispatch::Report(outcome);
    }
    Dispatch::Validate(Validated::Operation(Box::new(operation)))
}

/// Decode `sync_committee_contribution_and_proof`, the one beacon topic with
/// nothing particular to report, and count it. Ignored rather than validated:
/// it has no consumer, so this always answers `Dispatch::Report`.
/// Decode a `sync_committee_{subnet_id}` message and run its cheap gossip
/// checks. Same shape as [`triage_block`]. The fork does not matter: the
/// container is the same everywhere it exists, and the stateful half picks
/// the signing domain from the message's own slot.
fn triage_sync_committee_message(server: &P2PServer, payload: &[u8], subnet_id: u64) -> Dispatch {
    const KIND: &str = beacon_topics::SYNC_COMMITTEE_KIND;
    let message = match beacon_decode::decode_sync_committee_message(payload) {
        Ok(message) => message,
        Err(err) => {
            metrics::inc_beacon_gossip(KIND, "decode_failed");
            debug!(kind = KIND, %err, bytes = payload.len(), "Beacon gossip decode failed");
            return Dispatch::Report(Outcome::Reject(RejectReason::Decode));
        }
    };
    metrics::inc_beacon_gossip(KIND, "decoded");
    // `trace` rather than `debug`: a subcommittee votes in one burst per slot.
    trace!(
        slot = message.slot,
        subnet_id,
        validator = message.validator_index,
        block_root = %ShortRoot(&message.beacon_block_root.0),
        "Beacon sync committee message decoded"
    );
    if let Err(outcome) = gossip::sync_committee::message_cheap_checks(
        &server.seen_sync_messages,
        &server.store,
        &message,
        subnet_id,
        unix_now_ms(),
    ) {
        return Dispatch::Report(outcome);
    }
    Dispatch::Validate(Validated::SyncCommitteeMessage {
        message,
        subnet_id,
        seats: Vec::new(),
    })
}

/// Decode a `sync_committee_contribution_and_proof` and run its cheap gossip
/// checks. Same shape as [`triage_block`].
fn triage_sync_contribution(server: &P2PServer, payload: &[u8]) -> Dispatch {
    const KIND: &str = beacon_topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF;
    let signed = match beacon_decode::decode_sync_committee_contribution(payload) {
        Ok(signed) => signed,
        Err(err) => {
            metrics::inc_beacon_gossip(KIND, "decode_failed");
            debug!(kind = KIND, %err, bytes = payload.len(), "Beacon gossip decode failed");
            return Dispatch::Report(Outcome::Reject(RejectReason::Decode));
        }
    };
    metrics::inc_beacon_gossip(KIND, "decoded");
    let contribution = &signed.message.contribution;
    debug!(
        slot = contribution.slot,
        subcommittee_index = contribution.subcommittee_index,
        aggregator = signed.message.aggregator_index,
        block_root = %ShortRoot(&contribution.beacon_block_root.0),
        bytes = payload.len(),
        "Beacon sync committee contribution decoded"
    );
    if let Err(outcome) = gossip::sync_committee::contribution_cheap_checks(
        &server.seen_sync_contributions,
        &server.store,
        &signed,
        unix_now_ms(),
    ) {
        return Dispatch::Report(outcome);
    }
    Dispatch::Validate(Validated::SyncContribution(Box::new(signed)))
}

/// Decode one of the four beacon topics with nothing particular to report,
/// and count it. Ignored rather than validated: none of the four has a
/// consumer, so this always answers `Dispatch::Report`.
fn triage_other(wire: &BeaconWire, kind: &str, payload: &[u8]) -> Dispatch {
    let outcome = match beacon_decode::decode_gossip(&wire.config, kind, payload) {
        Ok(decoded) => {
            metrics::inc_beacon_gossip(kind, "decoded");
            debug!(
                kind = decoded.topic_kind(),
                bytes = payload.len(),
                "Beacon gossip decoded"
            );
            Outcome::Ignore(IgnoreReason::NoConsumer)
        }
        // See `triage_aggregate`'s matching arm for why this scores as
        // `Ignore` rather than `Reject`.
        Err(beacon_decode::DecodeError::UnsupportedFork) => {
            metrics::inc_beacon_gossip(kind, "unsupported_fork");
            Outcome::Ignore(IgnoreReason::UnsupportedFork)
        }
        Err(err) => {
            metrics::inc_beacon_gossip(kind, "decode_failed");
            debug!(kind, %err, bytes = payload.len(), "Beacon gossip decode failed");
            Outcome::Reject(RejectReason::Decode)
        }
    };
    Dispatch::Report(outcome)
}

pub async fn publish_attestation(server: &mut P2PServer, attestation: SignedAttestation) {
    let slot = attestation.data.slot;
    let validator = attestation.validator_id;
    let Some(lean) = server.wire.lean() else {
        warn!("Publishing is suppressed on the beacon wire; dropping attestation");
        return;
    };
    let subnet_id = validator % lean.attestation_committee_count;

    // Encode to SSZ
    let ssz_bytes = attestation.to_ssz();

    // Compress with raw snappy
    let compressed = compress_message(&ssz_bytes);

    metrics::observe_gossip_attestation_size(ssz_bytes.len(), compressed.len());

    // Look up subscribed topic or construct on-the-fly for gossipsub fanout
    let topic = lean
        .attestation_topics
        .get(&subnet_id)
        .cloned()
        .unwrap_or_else(|| attestation_subnet_topic(subnet_id));

    server.swarm_handle.publish(topic, compressed);
    trace!(
        %slot,
        validator,
        subnet_id,
        target_slot = attestation.data.target.slot,
        target_root = %ShortRoot(&attestation.data.target.root.0),
        source_slot = attestation.data.source.slot,
        source_root = %ShortRoot(&attestation.data.source.root.0),
        "Published attestation to gossipsub"
    );
}

pub async fn publish_block(server: &mut P2PServer, signed_block: SignedBlock) {
    let slot = signed_block.message.slot;
    let proposer = signed_block.message.proposer_index;
    let block_root = signed_block.message.hash_tree_root();
    let parent_root = signed_block.message.parent_root;
    let attestation_count = signed_block.message.body.attestations.len();

    // Encode to SSZ
    let ssz_bytes = signed_block.to_ssz();

    // Compress with raw snappy
    let compressed = compress_message(&ssz_bytes);

    metrics::observe_gossip_block_size(ssz_bytes.len(), compressed.len());

    // Publish to gossipsub
    let Some(topic) = server.wire.lean().map(|lean| lean.block_topic.clone()) else {
        warn!("Publishing is suppressed on the beacon wire; dropping block");
        return;
    };
    server.swarm_handle.publish(topic, compressed);
    info!(
        %slot,
        proposer,
        block_root = %ShortRoot(&block_root.0),
        parent_root = %ShortRoot(&parent_root.0),
        attestation_count,
        "Published block to gossipsub"
    );
}

pub async fn publish_aggregated_attestation(
    server: &mut P2PServer,
    attestation: SignedAggregatedAttestation,
) {
    let slot = attestation.data.slot;

    // Encode to SSZ
    let ssz_bytes = attestation.to_ssz();

    // Compress with raw snappy
    let compressed = compress_message(&ssz_bytes);

    metrics::observe_gossip_aggregation_size(ssz_bytes.len(), compressed.len());

    // Publish to the aggregation topic
    let Some(topic) = server
        .wire
        .lean()
        .map(|lean| lean.aggregation_topic.clone())
    else {
        warn!("Publishing is suppressed on the beacon wire; dropping aggregate");
        return;
    };
    server.swarm_handle.publish(topic, compressed);
    info!(
        %slot,
        target_slot = attestation.data.target.slot,
        target_root = %ShortRoot(&attestation.data.target.root.0),
        source_slot = attestation.data.source.slot,
        source_root = %ShortRoot(&attestation.data.source.root.0),
        "Published aggregated attestation to gossipsub"
    );
}

/// Gossip one of a validator client's attestations, handed over by the Beacon
/// API, on its `beacon_attestation_{subnet_id}` topic.
///
/// The API has already validated the attestation and computed `subnet_id`; this
/// only refuses what would be a programming error on its side (a lean node, or
/// a subnet id past the last subnet) rather than publish to a topic no peer
/// listens on.
pub async fn publish_beacon_attestation(
    server: &mut P2PServer,
    subnet_id: u64,
    attestation: SingleAttestation,
    publication: Option<Box<Publication>>,
) {
    let publication = publication.and_then(Publication::at_opportunity);
    let slot = attestation.data.slot;
    let validator = attestation.attester_index;
    let refused = |publication: Option<Box<Publication>>| {
        if let Some(publication) = publication {
            publication.finish_locally("other");
        }
    };
    let Some(beacon) = server.wire.beacon() else {
        error!(%slot, validator, "A beacon attestation reached a lean node; dropping it");
        refused(publication);
        return;
    };
    if subnet_id >= ATTESTATION_SUBNET_COUNT {
        error!(%slot, validator, subnet_id, "Attestation subnet out of range; dropping it");
        refused(publication);
        return;
    }
    let Some(digest) = beacon.publish_digest(slot) else {
        warn!(%slot, validator, "No held fork digest covers this attestation's slot; not publishing");
        refused(publication);
        return;
    };
    let topic = IdentTopic::new(beacon_topics::attestation_topic_name(digest, subnet_id));
    let publication =
        publication.map(|publication| publication.on_topic(&topic.to_string(), digest));
    let compressed = compress_message(&attestation.to_ssz());
    let _ = server
        .swarm_handle
        .publish_measured(topic, compressed, publication, false);
    debug!(
        %slot,
        validator,
        subnet_id,
        target_epoch = attestation.data.target.epoch,
        target_root = %ShortRoot(&attestation.data.target.root.0),
        "Published attestation to gossipsub"
    );
}

/// Gossip one of a validator client's PQ votes, handed over by the Beacon API
/// after validation, on `beacon_attestation_{subnet_id}`, and pass it to the
/// chain actor: gossipsub never delivers a node its own messages, and at PQ
/// no aggregate brings the vote back.
///
/// The seen cache is marked as well, so a peer's echo is not validated,
/// relayed and counted again, and so a vote handed over a second time, whose
/// first publish reached no peer, goes to the chain actor once. The pool the
/// API claimed the publish from is told whether a peer was handed the vote,
/// which is what makes a later submission of it publish again or not.
///
/// Only a publish gossipsub answers `Published` hands the vote to a peer. A
/// `Duplicate` is no such answer: an earlier publish that found every peer's
/// queue full left the vote's id in gossipsub's duplicate cache without any
/// peer getting it, and its retry is refused the same way. So the vote stays
/// owed. One a peer did send this node was settled when gossip pooled it,
/// and stays settled.
pub async fn publish_pq_attestation(
    server: &mut P2PServer,
    subnet_id: u64,
    attestation: Box<ethlambda_types::beacon::containers::pq::SingleAttestation>,
    publication: Option<Box<Publication>>,
) {
    let publication = publication.and_then(Publication::at_opportunity);
    let slot = attestation.data.slot;
    let validator = attestation.attester_index;
    let target_epoch = attestation.data.target.epoch;
    let settled = {
        let store = server.store.clone();
        move |delivered: bool| {
            store
                .single_attestation_pool()
                .publish_settled(target_epoch, validator, delivered)
        }
    };
    let Some(beacon) = server.wire.beacon() else {
        error!(%slot, validator, "A beacon attestation reached a lean node; dropping it");
        if let Some(publication) = publication {
            publication.finish_locally("other");
        }
        return;
    };
    let Some(digest) = beacon.publish_digest(slot) else {
        warn!(%slot, validator, "No held fork digest covers this attestation's slot; not publishing");
        if let Some(publication) = publication {
            publication.finish_locally("other");
        }
        settled(false);
        return;
    };
    let topic = IdentTopic::new(beacon_topics::attestation_topic_name(digest, subnet_id));
    let publication =
        publication.map(|publication| publication.on_topic(&topic.to_string(), digest));
    let published = server.swarm_handle.publish_measured(
        topic,
        compress_message(&attestation.to_ssz()),
        publication,
        true,
    );
    // Off the actor: a slot's votes come in one burst, and waiting for each
    // answer in turn would hold up everything else in the mailbox.
    tokio::spawn(async move {
        let outcome = published.outcome().await;
        settled(matches!(outcome, PublishOutcome::Published));
        match outcome {
            PublishOutcome::Published => debug!(
                %slot,
                validator,
                subnet_id,
                target_epoch,
                "Published attestation to gossipsub"
            ),
            PublishOutcome::Duplicate => debug!(
                %slot,
                validator,
                "Gossipsub already holds this attestation, and no peer is known to have been \
                 handed it here; it stays owed a publish"
            ),
            PublishOutcome::Failed(err) => warn!(
                %slot,
                validator,
                %err,
                "No peer was handed this attestation; it is published again if it is submitted \
                 again"
            ),
        }
    });
    let first = server
        .seen_attestations
        .record_vote(target_epoch, validator);
    if first && let Some(ref blockchain) = server.blockchain {
        let _ = blockchain
            .new_pq_attestation(attestation)
            .inspect_err(|err| error!(%err, "Failed to hand the published vote to the chain"));
    }
}

/// Gossip one of a validator client's signed aggregates, handed over by the
/// Beacon API after validation, on `beacon_aggregate_and_proof`, and pass it
/// to the chain actor as an accepted gossip aggregate would be. This node is
/// subscribed to that topic, so it reaches the mesh rather than relying on
/// fanout; and gossipsub never delivers a node its own messages, so the
/// hand-off is the only way this node's fork choice and `attestation` event
/// stream see its own validator client's aggregates.
pub async fn publish_beacon_aggregate(
    server: &mut P2PServer,
    aggregate: ethlambda_types::beacon::containers::SignedAggregateAndProof,
    attesting_indices: Vec<ValidatorIndex>,
) {
    let slot = aggregate.slot();
    let aggregator = aggregate.aggregator_index();
    let Some(beacon) = server.wire.beacon() else {
        error!(%slot, aggregator, "A beacon aggregate reached a lean node; dropping it");
        return;
    };
    let Some(digest) = beacon.publish_digest(slot) else {
        warn!(%slot, aggregator, "No held fork digest covers this aggregate's slot; not publishing");
        return;
    };
    let topic = IdentTopic::new(beacon_topics::topic_name(
        digest,
        beacon_topics::BEACON_AGGREGATE_AND_PROOF,
    ));
    // Each fork's container encodes as itself on the wire; the enum is only
    // this node's way of holding either.
    let ssz = match &aggregate {
        ethlambda_types::beacon::containers::SignedAggregateAndProof::Phase0(signed) => {
            signed.to_ssz()
        }
        ethlambda_types::beacon::containers::SignedAggregateAndProof::Electra(signed) => {
            signed.to_ssz()
        }
        ethlambda_types::beacon::containers::SignedAggregateAndProof::Gloas(signed) => {
            signed.to_ssz()
        }
    };
    server.swarm_handle.publish(topic, compress_message(&ssz));
    debug!(%slot, aggregator, "Published aggregate to gossipsub");
    if let Some(ref blockchain) = server.blockchain {
        let _ = blockchain
            .new_beacon_aggregate(
                Box::new(aggregate),
                attesting_indices,
                AggregateArrival::now(),
            )
            .inspect_err(|err| error!(%err, "Failed to hand the published aggregate to the chain"));
    }
}

/// Gossip a block a validator client signed, handed over by the Beacon API,
/// on `beacon_block`, then each of its data column sidecars on its column
/// subnet (the proposer publishes all of them), and pass the block to the
/// chain actor as a gossiped block would be: gossipsub never delivers a node
/// its own messages, so this is the only way this node imports its own
/// proposal.
///
/// The block goes out before the columns so peers can start its state
/// transition while the columns arrive. The chain actor gets this node's
/// custody columns first and the block second: its mailbox is FIFO, so the
/// block finds its columns already stored and never waits in
/// `blocks_awaiting_columns`.
pub async fn publish_beacon_block(
    server: &mut P2PServer,
    block: SignedBeaconBlock,
    sidecars: Vec<DataColumnSidecar>,
    publication: Option<Box<Publication>>,
) {
    let slot = block.slot();
    let publication = publication.and_then(Publication::at_opportunity);
    let Some(beacon) = server.wire.beacon() else {
        error!(slot, "A beacon block reached a lean node; dropping it");
        if let Some(publication) = publication {
            publication.finish_locally("other");
        }
        return;
    };
    let Some(digest) = beacon.publish_digest(slot) else {
        warn!(
            slot,
            "No held fork digest covers this block's slot; not publishing"
        );
        if let Some(publication) = publication {
            publication.finish_locally("other");
        }
        return;
    };
    let topic = IdentTopic::new(beacon_topics::topic_name(
        digest,
        beacon_topics::BEACON_BLOCK,
    ));
    // This node's own block names no gossip attempt: its stages are its own.
    let own = publication.is_some().then_some(cl::Correlation::Local);
    let publication =
        publication.map(|publication| publication.on_topic(&topic.to_string(), digest));
    let _ = server.swarm_handle.publish_measured(
        topic,
        compress_message(&block.to_ssz()),
        publication,
        false,
    );
    info!(
        slot,
        proposer = block.proposer_index(),
        block_root = %ShortRoot(&block.message_hash_tree_root().0),
        "Published block to gossipsub"
    );
    // Under the block's own digest, like the block: the columns are for its
    // slot, whichever digest the node has switched to so far.
    for sidecar in &sidecars {
        let subnet = das::compute_subnet_for_data_column_sidecar(sidecar.index());
        let topic = IdentTopic::new(beacon_topics::data_column_topic_name(digest, subnet));
        server
            .swarm_handle
            .publish(topic, compress_message(&sidecar.to_ssz()));
    }
    if !sidecars.is_empty() {
        info!(
            slot,
            columns = sidecars.len(),
            "Published data columns to gossipsub"
        );
    }
    if let Some(ref blockchain) = server.blockchain {
        let custody: Vec<DataColumnSidecar> = sidecars
            .into_iter()
            .filter(|sidecar| beacon.custody_columns.contains(&sidecar.index()))
            .collect();
        if !custody.is_empty() {
            let now = Instant::now();
            // This node built these columns, so they are trusted without a check.
            // Every one is of this block, so its root is computed once.
            ethlambda_telemetry::emit(|| {
                let arrival = ColumnArrival::received("local", now);
                let block_root = custody[0].block_root().0;
                custody
                    .iter()
                    .flat_map(|sidecar| passed_rows_under(sidecar, block_root, arrival, now))
                    .collect()
            });
            let _ = blockchain
                .new_data_column_sidecars(custody)
                .inspect_err(|err| error!(%err, "Failed to hand the custody columns to the chain"));
        }
        let arrival = BlockArrival {
            cl: own.or_else(|| cl::is_enabled().then_some(cl::Correlation::Local)),
            ..BlockArrival::now()
        };
        let _ = blockchain
            .new_block(
                block,
                BlockSource::Gossip,
                arrival,
                BlockAnnouncement::Announce,
            )
            .inspect_err(|err| error!(%err, "Failed to hand the published block to the chain"));
    }
}

/// Gossip a gloas execution payload envelope a validator client signed,
/// handed over by the Beacon API, on `execution_payload`, its data column
/// sidecars on their subnets, and pass all of them to the chain actor.
///
/// Like [`publish_beacon_block`], the only way this node takes its own
/// envelope in, since gossipsub never delivers a node its own messages. The
/// envelope goes to the actor as it is. It is safe to hand over before the
/// block it reveals has been imported, which is the usual case (the validator
/// client publishes the envelope as soon as the block is on its way): the
/// actor holds an envelope for a block it has not imported (`awaiting_block`),
/// or for one it has stored but not imported (`awaiting_import`), and applies
/// it when the block's post-state exists.
///
/// The sidecars take the route every sidecar gossip did not accept takes, the
/// chain checks (`column_checks::check_and_forward`), which parks one whose
/// block is not imported yet and hands it back once it is. Their subnet
/// topics are published to whether or not this node custodies the subnet:
/// gossipsub sends to a topic it is not subscribed to through its fanout
/// peers.
pub async fn publish_execution_payload_envelope(
    server: &mut P2PServer,
    envelope: ethlambda_types::beacon::containers::SignedExecutionPayloadEnvelope,
    sidecars: Vec<DataColumnSidecar>,
    publication: Option<Box<Publication>>,
) {
    let publication = publication.and_then(Publication::at_opportunity);
    let slot = envelope.payload().slot_number;
    let block_root = envelope.beacon_block_root();
    // Gossip never echoes a node's own message, so its own envelope is a
    // known payload for bid validation only because it is recorded here.
    server.builder_market.record_signed_envelope(&envelope);
    let Some(beacon) = server.wire.beacon() else {
        error!(
            slot,
            "An execution payload envelope reached a lean node; dropping it"
        );
        if let Some(publication) = publication {
            publication.finish_locally("other");
        }
        return;
    };
    let Some(digest) = beacon.publish_digest(slot) else {
        warn!(
            slot,
            "No held fork digest covers this envelope's slot; not publishing"
        );
        if let Some(publication) = publication {
            publication.finish_locally("other");
        }
        return;
    };
    let topic = IdentTopic::new(beacon_topics::topic_name(
        digest,
        beacon_topics::EXECUTION_PAYLOAD,
    ));
    let publication =
        publication.map(|publication| publication.on_topic(&topic.to_string(), digest));
    // Read once the columns and the chain actor have their share: the publish
    // is queued now, in order, and only its answer waits.
    let envelope_published = server.swarm_handle.publish_measured(
        topic,
        compress_message(&envelope.to_ssz()),
        publication,
        true,
    );
    let builder_index = envelope.builder_index();

    let mut published_columns = 0usize;
    for sidecar in &sidecars {
        let DataColumnSidecar::Gloas(gloas_sidecar) = sidecar else {
            warn!(
                slot,
                "Skipping a non-gloas sidecar published with a gloas envelope"
            );
            continue;
        };
        let subnet_id = gloas_sidecar.index
            % ethlambda_types::beacon::constants::DATA_COLUMN_SIDECAR_SUBNET_COUNT;
        let topic = IdentTopic::new(beacon_topics::data_column_topic_name(digest, subnet_id));
        server
            .swarm_handle
            .publish(topic, compress_message(&gloas_sidecar.to_ssz()));
        published_columns += 1;
    }
    if published_columns > 0 {
        info!(
            slot,
            block_root = %ShortRoot(&block_root.0),
            columns = published_columns,
            "Published data column sidecars to gossipsub"
        );
    }

    if let Some(blockchain) = server.blockchain.clone() {
        // This node's own envelope names no gossip attempt.
        let arrival = BlockArrival {
            cl: cl::is_enabled().then_some(cl::Correlation::Local),
            ..BlockArrival::now()
        };
        let _ = blockchain
            .new_execution_payload_envelope(Box::new(envelope), arrival)
            .inspect_err(|err| error!(%err, "Failed to hand the published envelope to the chain"));
    }
    check_and_forward(
        server,
        sidecars,
        ColumnArrival::received("local", Instant::now()),
    );
    match envelope_published.outcome().await {
        PublishOutcome::Published => info!(
            slot,
            builder_index,
            block_root = %ShortRoot(&block_root.0),
            "Published execution payload envelope to gossipsub"
        ),
        PublishOutcome::Duplicate => debug!(
            slot,
            builder_index,
            block_root = %ShortRoot(&block_root.0),
            "Gossipsub already holds this execution payload envelope; not sent again"
        ),
        PublishOutcome::Failed(err) => warn!(
            slot,
            builder_index,
            block_root = %ShortRoot(&block_root.0),
            %err,
            "Failed to publish execution payload envelope to gossipsub"
        ),
    }
}

/// Gossip a payload attestation message a validator client signed, handed
/// over by the Beacon API, on `payload_attestation_message`, and pass it to
/// the chain actor.
///
/// The API validated it with the checks gossip would apply, so it goes out
/// as is. Gossipsub never delivers a node its own message, so the chain actor
/// is handed it here to count the vote in its fork choice. The seen cache is
/// marked as well: a peer that echoes the vote back would otherwise pass
/// triage and be validated and forwarded a second time.
pub async fn publish_payload_attestation_message(
    server: &mut P2PServer,
    message: ethlambda_types::beacon::containers::PayloadAttestationMessage,
    publication: Option<Box<Publication>>,
) {
    let publication = publication.and_then(Publication::at_opportunity);
    let slot = message.data().slot;
    let validator = message.validator_index();
    let Some(beacon) = server.wire.beacon() else {
        error!(
            slot,
            "A payload attestation reached a lean node; dropping it"
        );
        if let Some(publication) = publication {
            publication.finish_locally("other");
        }
        return;
    };
    let Some(digest) = beacon.publish_digest(slot) else {
        warn!(
            slot,
            "No held fork digest covers this payload attestation's slot; not publishing"
        );
        if let Some(publication) = publication {
            publication.finish_locally("other");
        }
        return;
    };
    let topic = IdentTopic::new(beacon_topics::topic_name(
        digest,
        beacon_topics::PAYLOAD_ATTESTATION_MESSAGE,
    ));
    let publication =
        publication.map(|publication| publication.on_topic(&topic.to_string(), digest));
    // Read once the chain actor has the vote: the publish is queued now, and
    // only its answer waits.
    let published = server.swarm_handle.publish_measured(
        topic,
        compress_message(&message.to_ssz()),
        publication,
        true,
    );
    server.seen_payload_attestations.record(slot, validator);
    let block_root = message.data().beacon_block_root;
    let payload_present = message.data().payload_present;
    if let Some(ref blockchain) = server.blockchain {
        let _ = blockchain
            .new_payload_attestation_message(message, BlockArrival::now())
            .inspect_err(
                |err| error!(%err, "Failed to hand the published payload attestation to the chain"),
            );
    }
    match published.outcome().await {
        PublishOutcome::Published => info!(
            slot,
            validator,
            block_root = %ShortRoot(&block_root.0),
            payload_present,
            "Published payload attestation to gossipsub"
        ),
        PublishOutcome::Duplicate => debug!(
            slot,
            validator,
            block_root = %ShortRoot(&block_root.0),
            payload_present,
            "Gossipsub already holds this payload attestation; not sent again"
        ),
        PublishOutcome::Failed(err) => warn!(
            slot,
            validator,
            block_root = %ShortRoot(&block_root.0),
            payload_present,
            %err,
            "Failed to publish payload attestation to gossipsub"
        ),
    }
}

/// The beacon wall-clock slot, from the wire's genesis and slot duration.
pub(crate) fn beacon_wall_slot(wire: &BeaconWire) -> u64 {
    wire.wall_slot()
}

/// Join the attestation subnets a validator client's aggregators need, per
/// phase0's `validator.md` ("Attestation subnet subscription": an aggregator
/// joins its committee's subnet for the slot), and remember until when.
///
/// A backbone subnet is already joined for good and is left alone. A subnet
/// named twice keeps the later slot.
pub fn join_aggregator_subnets(server: &mut P2PServer, subnets: Vec<(u64, u64)>) {
    let Some(wire) = server.wire.beacon() else {
        return;
    };
    let mut joined = Vec::new();
    for (subnet_id, slot) in subnets {
        if subnet_id >= ATTESTATION_SUBNET_COUNT || wire.attestation_subnets.contains(&subnet_id) {
            continue;
        }
        let until = server
            .aggregator_subnets
            .entry(subnet_id)
            .or_insert_with(|| {
                joined.push(subnet_id);
                slot
            });
        *until = (*until).max(slot);
    }
    // Under every digest the node holds whose fork has aggregators: while a
    // boundary's window is open, attestations are published on either side of
    // it.
    for &subnet_id in &joined {
        for digest in wire.digests_with_on_demand_subnets() {
            let topic = beacon_topics::attestation_topic_name(digest, subnet_id);
            server.swarm_handle.subscribe(IdentTopic::new(topic));
        }
    }
    if !joined.is_empty() {
        info!(?joined, "Joined attestation subnets for aggregation");
    }
}

/// Gossip one operation on its topic, handed over by the Beacon API after
/// validation. This node is subscribed to all four operation topics, so it
/// reaches the mesh rather than relying on fanout.
///
/// An attester slashing is also passed to the chain actor, as an accepted
/// gossip one would be: gossipsub never delivers a node its own messages, so
/// the hand-off is the only way one submitted here reaches this node's fork
/// choice before a block includes it.
pub async fn publish_beacon_operation(server: &mut P2PServer, operation: BeaconOperation) {
    let kind = operation_kind(&operation);
    let Some(beacon) = server.wire.beacon() else {
        error!(kind, "A beacon operation reached a lean node; dropping it");
        return;
    };
    // An operation names no slot, so it goes out under the digest of the
    // wall-clock slot: the one peers on the current fork listen on, even before
    // this node's own switch at a boundary has run.
    let digest = beacon
        .publish_digest(beacon_wall_slot(beacon))
        .unwrap_or(beacon.fork_digest);
    let topic = IdentTopic::new(beacon_topics::topic_name(digest, kind));
    server
        .swarm_handle
        .publish(topic, compress_message(&operation.to_ssz()));
    debug!(kind, "Published operation to gossipsub");
    if let Some(ref blockchain) = server.blockchain
        && let Some(slashing) = operation.attester_slashing()
    {
        let _ = blockchain.new_attester_slashing(slashing).inspect_err(
            |err| error!(%err, "Failed to hand the published attester slashing to the chain"),
        );
    }
}

/// The topic kind an operation travels on.
pub(crate) fn operation_kind(operation: &BeaconOperation) -> &'static str {
    match operation {
        BeaconOperation::ProposerSlashing(_) | BeaconOperation::PqProposerSlashing(_) => {
            beacon_topics::PROPOSER_SLASHING
        }
        BeaconOperation::AttesterSlashing(_) | BeaconOperation::PqAttesterSlashing(_) => {
            beacon_topics::ATTESTER_SLASHING
        }
        BeaconOperation::VoluntaryExit(_) => beacon_topics::VOLUNTARY_EXIT,
        BeaconOperation::BlsToExecutionChange(_) => beacon_topics::BLS_TO_EXECUTION_CHANGE,
    }
}

/// Drop pooled operations the head state has already made pointless.
///
/// Beacon wire only. Returns silently while there is no head or no state for
/// it, since the next sweep will find one.
pub fn prune_operation_pool(server: &P2PServer) {
    if server.wire.beacon().is_none() {
        return;
    }
    let Some((_slot, root)) = server.store.beacon_head() else {
        return;
    };
    let Ok(Some(state)) = server.store.get_state(&root) else {
        return;
    };
    server.store.operation_pool().prune(&state);
}

/// Drop attestation pool entries more than an epoch old.
///
/// Inserts prune as they go; this also runs on the aggregator-subnet sweep, so
/// a pool nothing is inserted into does not keep stale entries.
pub fn prune_attestation_pool(server: &P2PServer) {
    let Some(wire) = server.wire.beacon() else {
        return;
    };
    let now = beacon_wall_slot(wire);
    server.store.attestation_pool().prune_before(now);
}

/// Leave every aggregator subnet whose last slot has passed.
pub fn leave_expired_aggregator_subnets(server: &mut P2PServer) {
    let Some(wire) = server.wire.beacon() else {
        return;
    };
    let now = beacon_wall_slot(wire);
    let expired: Vec<u64> = server
        .aggregator_subnets
        .iter()
        .filter(|&(_, &until)| until < now)
        .map(|(&subnet_id, _)| subnet_id)
        .collect();
    for subnet_id in &expired {
        server.aggregator_subnets.remove(subnet_id);
        for digest in wire.digests_with_on_demand_subnets() {
            let topic = beacon_topics::attestation_topic_name(digest, *subnet_id);
            server.swarm_handle.unsubscribe(IdentTopic::new(topic));
        }
    }
    if !expired.is_empty() {
        debug!(
            ?expired,
            "Left attestation subnets whose aggregation slot has passed"
        );
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::{
        AttestationData, electra, gloas, phase0, pq, shared,
    };
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::operation::WireAttesterSlashing;
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::Slot;

    use super::*;
    use crate::test_support::{RecordingChain, unconnected_beacon_server, valid_shaped_sidecar};

    /// An electra-shaped aggregate at `slot` with `data.index` set to
    /// `data_index`. Only what [`gossip::aggregate::cheap_checks`]'s very
    /// first condition reads is meaningful; nothing here is signature-valid
    /// or has a real committee.
    fn electra_aggregate(slot: Slot, data_index: u64) -> electra::SignedAggregateAndProof {
        electra::SignedAggregateAndProof {
            message: electra::AggregateAndProof {
                aggregator_index: 0,
                aggregate: electra::Attestation {
                    aggregation_bits: Default::default(),
                    data: AttestationData {
                        slot,
                        index: data_index,
                        ..Default::default()
                    },
                    signature: Default::default(),
                    committee_bits: Default::default(),
                },
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        }
    }

    /// An electra-shaped `SingleAttestation` at `slot` with `data.index` set
    /// to `data_index`. Same reasoning as [`electra_aggregate`].
    fn electra_single_attestation(slot: Slot, data_index: u64) -> electra::SingleAttestation {
        electra::SingleAttestation {
            committee_index: 0,
            attester_index: 0,
            data: AttestationData {
                slot,
                index: data_index,
                ..Default::default()
            },
            signature: Default::default(),
        }
    }

    /// A phase0-shaped attestation at `slot`: a whole `Attestation` with one
    /// bit set, the pre-electra subnet shape.
    fn phase0_attestation(slot: Slot) -> phase0::Attestation {
        let mut aggregation_bits = phase0::AggregationBits::with_length(1).unwrap();
        aggregation_bits.set(0, true).unwrap();
        phase0::Attestation {
            aggregation_bits,
            data: AttestationData {
                slot,
                ..Default::default()
            },
            signature: Default::default(),
        }
    }

    /// A config whose schedule already has electra active at epoch 0, so a
    /// server built from it reports `wire.fork >= ForkName::Electra`
    /// (`unconnected_beacon_server` fixes `wire.fork` at
    /// `config.fork_at_epoch(0)`) and an electra-shaped aggregate at any slot
    /// decodes as such too (its own fork comes from its slot, under this same
    /// config).
    fn electra_at_epoch_zero() -> Config {
        Config::mainnet().with_fork_epoch(ForkName::Electra, 0)
    }

    #[tokio::test]
    async fn garbage_bytes_on_the_block_topic_are_rejected_as_undecodable() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");

        assert!(matches!(
            triage_block(&server, wire, &[0xff; 3]),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    /// Phase0-shaped bytes at `slot`: not a valid block at any later fork, so
    /// what `triage_block` answers depends on the fork `slot` names.
    fn mismatched_block_bytes(slot: Slot) -> Vec<u8> {
        phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: Default::default(),
                state_root: Default::default(),
                body: phase0::BeaconBlockBody::default(),
            },
            signature: Default::default(),
        }
        .to_ssz()
    }

    async fn triage_block_under(config: Config, payload: &[u8]) -> Dispatch {
        let server = unconnected_beacon_server(config, 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");
        triage_block(&server, wire, payload)
    }

    /// Triage computes no block root on the p2p actor's thread: not for a
    /// block a cheap rule refuses (finalized, already seen), and not for one
    /// it lets through, which reaches the stateful checks with its root still
    /// unset for the validation worker to compute.
    #[tokio::test]
    async fn triage_computes_no_block_root_on_the_actor() {
        use ethlambda_types::beacon::containers::message_roots_computed;

        // A phase0 block at slot 1, which mainnet's schedule decodes as such.
        let payload = mismatched_block_bytes(1);
        let finalized = unconnected_beacon_server(Config::mainnet(), 32).await;
        let mut seen = unconnected_beacon_server(Config::mainnet(), 0).await;
        seen.seen_blocks.record(
            1,
            0,
            ethlambda_types::beacon::primitives::Root::repeat_byte(1),
        );
        let fresh = unconnected_beacon_server(Config::mainnet(), 0).await;
        fn wire(server: &P2PServer) -> &crate::beacon::BeaconWire {
            server
                .wire
                .beacon()
                .expect("a beacon server has a beacon wire")
        }

        let before = message_roots_computed::on_this_thread();
        assert!(matches!(
            triage_block(&finalized, wire(&finalized), &payload),
            Dispatch::Report(Outcome::Ignore(IgnoreReason::Finalized))
        ));
        assert!(matches!(
            triage_block(&seen, wire(&seen), &payload),
            Dispatch::Report(Outcome::Ignore(IgnoreReason::AlreadySeen))
        ));
        match triage_block(&fresh, wire(&fresh), &payload) {
            Dispatch::Validate(Validated::Block { block_root, .. }) => {
                assert_eq!(block_root, None, "triage left the root to the worker")
            }
            _ => panic!("a fresh block at slot 1 passes the cheap checks"),
        }
        assert_eq!(
            message_roots_computed::on_this_thread(),
            before,
            "triage computed a block root on the actor"
        );
    }

    /// A gossiped lean block is decoded and handed to the chain actor with no
    /// root computed on the p2p actor's thread, of the block or of anything
    /// else: the chain actor computes the block's root once, on import. Lean
    /// merkleizes its `Block` through the convenience trait, which
    /// `message_roots_computed` does not see, so this counts every root.
    #[tokio::test]
    async fn a_lean_gossip_block_reaches_the_chain_with_no_root_computed_on_the_actor() {
        use ethlambda_types::block::{Block, BlockBody, MultiMessageAggregate};
        use ethlambda_types::primitives::{H256, hash_tree_roots_computed};

        let mut server = crate::req_resp::handlers::tests::unconnected_server().await;
        let chain = std::sync::Arc::new(RecordingChain::default());
        server.blockchain = Some(chain.clone());
        let payload = SignedBlock {
            message: Block {
                slot: 1,
                proposer_index: 0,
                parent_root: H256::repeat_byte(1),
                state_root: H256::ZERO,
                body: BlockBody::default(),
            },
            proof: MultiMessageAggregate::default(),
        }
        .to_ssz();

        let before = hash_tree_roots_computed::on_this_thread();
        handle_lean_block(&mut server, &payload, payload.len(), Instant::now()).await;
        assert_eq!(
            hash_tree_roots_computed::on_this_thread(),
            before,
            "a root was computed on the actor"
        );
        assert_eq!(
            *chain.announcements.lock().unwrap(),
            [BlockAnnouncement::Announce],
            "the block reached the chain actor"
        );
    }

    #[tokio::test]
    async fn an_undecodable_block_at_a_gloas_slot_is_rejected() {
        let mut config = Config::mainnet();
        config.gloas_fork_epoch = config.fulu_fork_epoch + 1;
        let slot = config.gloas_fork_epoch * preset::slots_per_epoch();

        assert!(matches!(
            triage_block_under(config, &mismatched_block_bytes(slot)).await,
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    /// A block at a PQ slot is decoded as PQ's container and goes on to PQ's
    /// rules: at a slot of the running epoch to the stateful ones, and at a
    /// far one no further than the clock.
    #[tokio::test]
    async fn a_block_at_a_pq_slot_is_judged_by_pqs_rules() {
        let mut config = ForkName::ALL
            .into_iter()
            .fold(Config::mainnet(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            });
        config.genesis_time = unix_now_ms() / 1_000 - 5 * config.slot_duration_ms / 1_000;
        let block_at = |slot| {
            let mut block = ethlambda_types::beacon::containers::pq::SignedBeaconBlock::default();
            block.message.slot = slot;
            block.to_ssz()
        };

        assert!(matches!(
            triage_block_under(config.clone(), &block_at(4)).await,
            Dispatch::Validate(Validated::Block { block, .. })
                if block.fork_name() == ForkName::Pq
        ));
        assert!(matches!(
            triage_block_under(config, &block_at(1_000_000)).await,
            Dispatch::Report(Outcome::Ignore(IgnoreReason::FutureSlot))
        ));
    }

    /// PQ's slashing topics carry its own containers, whatever slot the
    /// evidence is about, and its attester slashings are held to what a block
    /// can carry.
    #[tokio::test]
    async fn pq_slashings_are_decoded_by_the_topics_fork() {
        use ethlambda_types::beacon::containers::pq;

        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wire = server.wire.beacon().expect("beacon");
        let triage =
            |kind, bytes: &[u8]| triage_operation(&server, wire, ForkName::Pq, kind, bytes);
        let mut slashing = pq::ProposerSlashing::default();
        slashing.signed_header_2.message.proposer_index = 0;
        slashing.signed_header_2.message.state_root.0[0] = 1;
        assert!(matches!(
            triage(beacon_topics::PROPOSER_SLASHING, &slashing.to_ssz()),
            Dispatch::Validate(Validated::Operation(operation))
                if *operation == BeaconOperation::PqProposerSlashing(Box::new(slashing.clone()))
        ));
        let bls = shared::ProposerSlashing::default().to_ssz();
        assert!(matches!(
            triage(beacon_topics::PROPOSER_SLASHING, &bls),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));

        let too_many = preset::max_attester_slashing_signatures_per_block() + 1;
        let attestation = |indices: std::ops::Range<u64>| pq::IndexedAttestation {
            attesting_indices: indices.collect::<Vec<_>>().try_into().unwrap(),
            data: Default::default(),
            signature: Default::default(),
        };
        let slashing = pq::AttesterSlashing {
            attestation_1: attestation(0..too_many),
            attestation_2: attestation(0..0),
        };
        assert!(matches!(
            triage(beacon_topics::ATTESTER_SLASHING, &slashing.to_ssz()),
            Dispatch::Report(Outcome::Reject(RejectReason::TooManySignatures))
        ));
    }

    #[tokio::test]
    async fn garbage_bytes_are_still_rejected_once_gloas_is_active() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);

        assert!(matches!(
            triage_block_under(config, &[0xff; 3]).await,
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    #[tokio::test]
    async fn an_undecodable_block_at_a_fulu_slot_is_still_rejected_after_the_fork() {
        let mut config = Config::mainnet();
        config.gloas_fork_epoch = config.fulu_fork_epoch + 1;
        let slot = config.fulu_fork_epoch * preset::slots_per_epoch();

        assert!(matches!(
            triage_block_under(config, &mismatched_block_bytes(slot)).await,
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    #[tokio::test]
    async fn garbage_bytes_on_a_data_column_subnet_are_rejected_as_undecodable() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;

        assert!(matches!(
            triage_data_column(&server, ForkName::Fulu, &[0xff; 3], 0),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    #[tokio::test]
    async fn a_far_future_sidecar_is_ignored() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        // `is_future_slot` compares it with the clock's own slot, which no
        // real clock brings anywhere near `u64::MAX`, so its start time is
        // never computed.
        let sidecar = valid_shaped_sidecar(u64::MAX, 0);
        let payload = sidecar.to_ssz();

        assert!(matches!(
            triage_data_column(&server, ForkName::Fulu, &payload, 0),
            Dispatch::Report(Outcome::Ignore(IgnoreReason::FutureSlot))
        ));
    }

    #[tokio::test]
    async fn a_valid_shaped_sidecar_on_its_subnet_at_a_current_slot_goes_to_stateful_checks() {
        // Five real seconds before "now": comfortably not future under any
        // clock disparity, and past slot 0 so it clears the finalized check
        // against a store anchored there.
        let now_ms = unix_now_ms();
        let config = Config {
            genesis_time: now_ms / 1_000 - 5,
            slot_duration_ms: 1_000,
            ..Config::mainnet()
        };
        let server = unconnected_beacon_server(config, 0).await;
        let sidecar = valid_shaped_sidecar(4, 0);
        let payload = sidecar.to_ssz();

        assert!(matches!(
            triage_data_column(&server, ForkName::Fulu, &payload, 0),
            Dispatch::Validate(Validated::Column(_))
        ));
    }

    #[tokio::test]
    async fn a_gloas_sidecar_decodes_by_its_topics_fork_and_is_judged_by_gloas_rules() {
        let now_ms = unix_now_ms();
        let config = Config {
            genesis_time: now_ms / 1_000 - 5,
            slot_duration_ms: 1_000,
            ..Config::mainnet()
        };
        let server = unconnected_beacon_server(config, 0).await;
        let sidecar = ethlambda_types::beacon::containers::gloas::DataColumnSidecar {
            index: 0,
            slot: 4,
            ..Default::default()
        };
        let payload = sidecar.to_ssz();

        assert!(matches!(
            triage_data_column(&server, ForkName::Gloas, &payload, 0),
            Dispatch::Validate(Validated::Column(_))
        ));
        // Gloas's rule has no header to read a proposer from, but it does have
        // a subnet rule.
        assert!(matches!(
            triage_data_column(&server, ForkName::Gloas, &payload, 1),
            Dispatch::Report(Outcome::Reject(RejectReason::WrongSubnet))
        ));
        // The same bytes under fulu's topic are not a fulu sidecar.
        assert!(matches!(
            triage_data_column(&server, ForkName::Fulu, &payload, 0),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    #[tokio::test]
    async fn the_same_sidecar_asked_for_on_the_wrong_subnet_is_rejected() {
        let now_ms = unix_now_ms();
        let config = Config {
            genesis_time: now_ms / 1_000 - 5,
            slot_duration_ms: 1_000,
            ..Config::mainnet()
        };
        let server = unconnected_beacon_server(config, 0).await;
        let sidecar = valid_shaped_sidecar(4, 0);
        let payload = sidecar.to_ssz();

        assert!(matches!(
            triage_data_column(&server, ForkName::Fulu, &payload, 1),
            Dispatch::Report(Outcome::Reject(RejectReason::WrongSubnet))
        ));
    }

    #[tokio::test]
    async fn garbage_bytes_on_the_aggregate_topic_are_rejected_as_undecodable() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");

        assert!(matches!(
            triage_aggregate(&server, wire, &[0xff; 3], Instant::now()),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    /// A cheap-check rejection that needs no clock and no state: electra
    /// requires `data.index == 0`, and `gossip::aggregate::cheap_checks`
    /// checks that before it even looks at the seen cache.
    #[tokio::test]
    async fn an_electra_aggregate_with_a_nonzero_data_index_is_rejected() {
        let server = unconnected_beacon_server(electra_at_epoch_zero(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");
        let payload = electra_aggregate(4, 1).to_ssz();

        assert!(matches!(
            triage_aggregate(&server, wire, &payload, Instant::now()),
            Dispatch::Report(Outcome::Reject(RejectReason::NonZeroDataIndex))
        ));
    }

    /// Gloas repurposes `data.index` as the payload flag, so an honest `1`
    /// passes the index rule electra would reject it on; it is turned away
    /// later, here by the empty `committee_bits` of the test message.
    #[tokio::test]
    async fn a_gloas_aggregate_with_a_payload_flag_passes_the_index_rule() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let server = unconnected_beacon_server(config, 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");
        let payload = electra_aggregate(4, 1).to_ssz();

        assert!(matches!(
            triage_aggregate(&server, wire, &payload, Instant::now()),
            Dispatch::Report(Outcome::Reject(RejectReason::CommitteeBits))
        ));
    }

    #[tokio::test]
    async fn a_gloas_aggregate_with_a_data_index_above_one_is_rejected() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let server = unconnected_beacon_server(config, 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");
        let payload = electra_aggregate(4, 2).to_ssz();

        assert!(matches!(
            triage_aggregate(&server, wire, &payload, Instant::now()),
            Dispatch::Report(Outcome::Reject(RejectReason::DataIndexOutOfRange))
        ));
    }

    #[tokio::test]
    async fn garbage_bytes_on_an_attestation_subnet_are_rejected_as_undecodable() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");

        assert!(matches!(
            triage_attestation(&server, wire.fork, &[0xff; 3], 0),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    /// The other pre-electra shape a subnet can carry: unlike the aggregate
    /// topic, whose two shapes both have a validator
    /// (`gossip::aggregate` handles both `SignedAggregateAndProof` variants),
    /// `gossip::attestation`'s rules only understand electra's
    /// `SingleAttestation`. A phase0-shaped payload therefore never reaches
    /// them at all.
    #[tokio::test]
    async fn a_phase0_shaped_attestation_has_no_consumer() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");
        let payload = phase0_attestation(4).to_ssz();

        assert!(matches!(
            triage_attestation(&server, wire.fork, &payload, 0),
            Dispatch::Report(Outcome::Ignore(IgnoreReason::NoConsumer))
        ));
    }

    /// The same cheap, stateless rejection as the aggregate topic's, on its
    /// `SingleAttestation` sibling.
    #[tokio::test]
    async fn an_electra_attestation_with_a_nonzero_data_index_is_rejected() {
        let server = unconnected_beacon_server(electra_at_epoch_zero(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");
        let payload = electra_single_attestation(4, 1).to_ssz();

        assert!(matches!(
            triage_attestation(&server, wire.fork, &payload, 0),
            Dispatch::Report(Outcome::Reject(RejectReason::NonZeroDataIndex))
        ));
    }

    /// A gloas `SingleAttestation` has electra's bytes, but its `data.index`
    /// is the payload flag: an honest `1` must not be rejected as a nonzero
    /// index, while a value past the flag's range is.
    #[tokio::test]
    async fn a_gloas_attestation_is_judged_on_the_payload_flag_range() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let server = unconnected_beacon_server(config, 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");

        let flagged = electra_single_attestation(4, 1).to_ssz();
        // Past the index rule, and turned away by the clock instead: slot 4 is
        // long outside the epoch window of a mainnet genesis.
        assert!(matches!(
            triage_attestation(&server, wire.fork, &flagged, 0),
            Dispatch::Report(Outcome::Ignore(IgnoreReason::OutsideEpochWindow))
        ));
        let out_of_range = electra_single_attestation(4, 2).to_ssz();
        assert!(matches!(
            triage_attestation(&server, wire.fork, &out_of_range, 0),
            Dispatch::Report(Outcome::Reject(RejectReason::DataIndexOutOfRange))
        ));
    }

    #[tokio::test]
    async fn garbage_bytes_on_a_consumerless_topic_are_rejected_as_undecodable() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");

        assert!(matches!(
            triage_other(
                wire,
                beacon_topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF,
                &[0xff; 3]
            ),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    #[tokio::test]
    async fn garbage_bytes_on_the_voluntary_exit_topic_are_rejected_as_undecodable() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");

        assert!(matches!(
            triage_operation(
                &server,
                wire,
                wire.fork,
                beacon_topics::VOLUNTARY_EXIT,
                &[0xff; 3]
            ),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    /// A gloas topic carries gloas's container whatever the slot of the votes
    /// in it, and the slashing reaches the rules in electra's shape.
    #[tokio::test]
    async fn a_gloas_attester_slashing_is_decoded_by_the_topics_fork() {
        use ethlambda_types::beacon::containers::{electra, gloas};
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");
        // Two votes for one target epoch over different blocks: a double vote,
        // which the cheap checks pass on. Slot 0 is a phase0 slot by mainnet's
        // schedule, so decoding by the votes' slot would have read phase0's
        // container, which nothing consumes.
        let indexed = |indices: Vec<u64>, block: u8| electra::IndexedAttestation {
            attesting_indices: indices.try_into().unwrap(),
            data: ethlambda_types::beacon::containers::shared::AttestationData {
                beacon_block_root: ethlambda_types::beacon::primitives::Root::repeat_byte(block),
                ..Default::default()
            },
            signature: Default::default(),
        };
        let slashing = electra::AttesterSlashing {
            attestation_1: indexed(vec![1, 2], 1),
            attestation_2: indexed(vec![2, 3], 2),
        };
        let payload = gloas::AttesterSlashing::from(&slashing).to_ssz();

        let dispatch = triage_operation(
            &server,
            wire,
            ForkName::Gloas,
            beacon_topics::ATTESTER_SLASHING,
            &payload,
        );
        let Dispatch::Validate(Validated::Operation(operation)) = dispatch else {
            panic!("a decodable slashing goes on to the stateful checks");
        };
        assert_eq!(*operation, BeaconOperation::AttesterSlashing(slashing));
    }

    #[tokio::test]
    async fn a_decodable_voluntary_exit_goes_on_to_the_stateful_checks() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wire = server
            .wire
            .beacon()
            .expect("a beacon server has a beacon wire");
        let exit = shared::SignedVoluntaryExit {
            message: shared::VoluntaryExit {
                epoch: 0,
                validator_index: 0,
            },
            signature: Default::default(),
        };
        let payload = exit.to_ssz();

        assert!(matches!(
            triage_operation(
                &server,
                wire,
                wire.fork,
                beacon_topics::VOLUNTARY_EXIT,
                &payload
            ),
            Dispatch::Validate(Validated::Operation(_))
        ));
    }

    /// Gossip never delivers a node its own message, so the hand-off is the
    /// only way the chain actor sees an aggregate this node's validator client
    /// submitted, and it needs the indices the Beacon API resolved.
    #[tokio::test]
    async fn a_published_aggregate_is_handed_to_the_chain_with_its_indices() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        // The test server's digest is a placeholder, and an aggregate whose
        // slot no held digest covers is neither published nor handed on.
        let crate::Wire::Beacon(beacon) = &mut server.wire else {
            unreachable!("unconnected_beacon_server builds a beacon wire");
        };
        beacon.topics.fork_digest = beacon.digest_for_slot(5);
        let chain = std::sync::Arc::new(RecordingChain::default());
        server.blockchain = Some(chain.clone());
        let aggregate = ethlambda_types::beacon::containers::SignedAggregateAndProof::Electra(
            electra_aggregate(5, 0),
        );

        publish_beacon_aggregate(&mut server, aggregate.clone(), vec![3, 4]).await;

        assert_eq!(*chain.aggregates.lock().unwrap(), [(aggregate, vec![3, 4])]);
    }

    /// While EIP-8560 applies at the clock, a message on the
    /// `attester_slashing` topic is ignored before its bytes are read, through
    /// gloas and heze; before gloas, from Izar on, or with enforcement off,
    /// the bytes decide. The other operation topics are unchanged.
    #[tokio::test]
    async fn eip_8560_ignores_the_attester_slashing_topic_before_reading_it() {
        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Fulu, 0)
            .with_fork_epoch(ForkName::Gloas, 2)
            .with_fork_epoch(ForkName::Heze, 3)
            .with_fork_epoch(ForkName::Pq, 4);
        let mut server = unconnected_beacon_server(config.clone(), 0).await;
        let store_config = server.store.config();
        let start = |epoch: u64| {
            store_config.genesis_time_ms()
                + epoch * preset::slots_per_epoch() * config.slot_duration_ms
        };
        let ignored = Some(Outcome::Ignore(IgnoreReason::AttesterSlashingsDisabled));
        let topic = beacon_topics::ATTESTER_SLASHING;
        for (epoch, expected) in [(1, None), (2, ignored), (3, ignored), (4, None)] {
            let now_ms = start(epoch);
            assert_eq!(
                verdict_before_reading(&server, topic, now_ms),
                expected,
                "epoch {epoch}"
            );
            for other in [
                beacon_topics::PROPOSER_SLASHING,
                beacon_topics::VOLUNTARY_EXIT,
                beacon_topics::BEACON_BLOCK,
            ] {
                assert_eq!(verdict_before_reading(&server, other, now_ms), None);
            }
        }
        server.store.set_enforce_eip_8560(false);
        assert_eq!(verdict_before_reading(&server, topic, start(3)), None);
    }

    /// Gossip never delivers a node its own message, so the hand-off is the
    /// only way the chain actor sees an attester slashing submitted through
    /// the Beacon API before a block includes it, PQ's as well as electra's.
    /// No other operation is handed on.
    #[tokio::test]
    async fn a_published_attester_slashing_is_handed_to_the_chain() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let chain = std::sync::Arc::new(RecordingChain::default());
        server.blockchain = Some(chain.clone());
        let half = |head: u8| electra::IndexedAttestation {
            attesting_indices: vec![3u64, 5].try_into().expect("a short index list"),
            data: AttestationData {
                beacon_block_root: ethlambda_types::beacon::primitives::Root::repeat_byte(head),
                ..Default::default()
            },
            signature: Default::default(),
        };
        let slashing = electra::AttesterSlashing {
            attestation_1: half(1),
            attestation_2: half(2),
        };

        publish_beacon_operation(
            &mut server,
            BeaconOperation::VoluntaryExit(shared::SignedVoluntaryExit::default()),
        )
        .await;
        assert!(chain.attester_slashings.lock().unwrap().is_empty());

        publish_beacon_operation(
            &mut server,
            BeaconOperation::AttesterSlashing(slashing.clone()),
        )
        .await;
        let pq_half = |head: u8| pq::IndexedAttestation {
            attesting_indices: vec![3u64, 5].try_into().expect("a short index list"),
            data: AttestationData {
                beacon_block_root: ethlambda_types::beacon::primitives::Root::repeat_byte(head),
                ..Default::default()
            },
            signature: Default::default(),
        };
        let pq_slashing = Box::new(pq::AttesterSlashing {
            attestation_1: pq_half(1),
            attestation_2: pq_half(2),
        });
        publish_beacon_operation(
            &mut server,
            BeaconOperation::PqAttesterSlashing(pq_slashing.clone()),
        )
        .await;
        assert_eq!(
            *chain.attester_slashings.lock().unwrap(),
            [
                WireAttesterSlashing::Electra(Box::new(slashing)),
                WireAttesterSlashing::Pq(pq_slashing)
            ]
        );
    }

    /// A payload that does not decode as a gloas envelope is the sender's
    /// fault, on either gloas topic.
    #[tokio::test]
    async fn an_undecodable_gloas_message_is_rejected() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;

        assert!(matches!(
            triage_envelope(&server, ForkName::Gloas, &[0xff; 3]),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
        assert!(matches!(
            triage_payload_attestation(&server, ForkName::Gloas, &[0xff; 3]),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    /// An envelope that clears the cheap checks goes on to the stateful ones,
    /// and a second one for a key the seen cache holds is ignored before them.
    #[tokio::test]
    async fn an_envelope_passes_triage_unless_its_key_was_seen() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let envelope = crate::test_support::envelope(1, 3);
        let payload = envelope.to_ssz();

        assert!(matches!(
            triage_envelope(&server, ForkName::Gloas, &payload),
            Dispatch::Validate(Validated::Envelope(decoded)) if *decoded == envelope
        ));

        server
            .seen_envelopes
            .record(envelope.beacon_block_root(), envelope.builder_index());
        assert!(matches!(
            triage_envelope(&server, ForkName::Gloas, &payload),
            Dispatch::Report(Outcome::Ignore(IgnoreReason::AlreadySeen))
        ));
    }

    /// A payload attestation for a slot before gloas is rejected by the cheap
    /// checks; mainnet's gloas epoch is not zero, so slot zero is before it.
    #[tokio::test]
    async fn a_payload_attestation_before_gloas_is_rejected() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let message = gloas::PayloadAttestationMessage {
            validator_index: 1,
            data: Default::default(),
            signature: Default::default(),
        };

        assert!(matches!(
            triage_payload_attestation(&server, ForkName::Gloas, &message.to_ssz()),
            Dispatch::Report(Outcome::Reject(RejectReason::PreGloasSlot))
        ));
    }

    /// A payload attestation inside gloas but outside the current slot is
    /// ignored, and one in the current slot goes on to the stateful checks.
    #[tokio::test]
    async fn a_payload_attestation_is_judged_on_the_clock() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let server = unconnected_beacon_server(config, 0).await;
        let mut message = gloas::PayloadAttestationMessage {
            validator_index: 1,
            data: Default::default(),
            signature: Default::default(),
        };
        message.data.slot = 1_000_000;
        assert!(matches!(
            triage_payload_attestation(&server, ForkName::Gloas, &message.to_ssz()),
            Dispatch::Report(Outcome::Ignore(IgnoreReason::NotCurrentSlot))
        ));
    }

    fn sync_message_bytes(slot: Slot) -> Vec<u8> {
        ethlambda_types::beacon::containers::altair::SyncCommitteeMessage {
            slot,
            beacon_block_root: Default::default(),
            validator_index: 3,
            signature: Default::default(),
        }
        .to_ssz()
    }

    #[tokio::test]
    async fn garbage_on_a_sync_committee_subnet_is_rejected_as_undecodable() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;

        assert!(matches!(
            triage_sync_committee_message(&server, &[0xff; 3], 1),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    #[tokio::test]
    async fn garbage_on_the_contribution_topic_is_rejected_as_undecodable() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;

        assert!(matches!(
            triage_sync_contribution(&server, &[0xff; 3]),
            Dispatch::Report(Outcome::Reject(RejectReason::Decode))
        ));
    }

    #[tokio::test]
    async fn a_past_slot_sync_message_is_ignored_and_a_current_one_is_validated() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wall = server.wire.beacon().expect("beacon wire").wall_slot();

        assert!(matches!(
            triage_sync_committee_message(&server, &sync_message_bytes(wall - 5), 1),
            Dispatch::Report(Outcome::Ignore(IgnoreReason::NotCurrentSlot))
        ));
        assert!(matches!(
            triage_sync_committee_message(&server, &sync_message_bytes(wall), 1),
            Dispatch::Validate(Validated::SyncCommitteeMessage { subnet_id: 1, .. })
        ));
    }

    #[tokio::test]
    async fn a_sync_message_already_seen_on_its_subnet_is_ignored() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wall = server.wire.beacon().expect("beacon wire").wall_slot();
        server.seen_sync_messages.record(wall, 3, 1);

        assert!(matches!(
            triage_sync_committee_message(&server, &sync_message_bytes(wall), 1),
            Dispatch::Report(Outcome::Ignore(IgnoreReason::AlreadySeen))
        ));
        // Another subnet is another key.
        assert!(matches!(
            triage_sync_committee_message(&server, &sync_message_bytes(wall), 2),
            Dispatch::Validate(_)
        ));
    }
}
