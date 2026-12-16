//! The measurement events' hooks on the gossip path
//! (`ethlambda_telemetry::pq_events`): the `cl` profile's signed beacon
//! blocks and execution payload envelopes, and the attestation profile's
//! individual votes.
//!
//! A block or envelope delivery is tracked from its receipt in
//! [`crate::gossipsub::handle_gossip_message`], before decompression, through
//! decode and the gossip checks, to the verdict [`crate::beacon::verdict`]
//! reports, where its processing summary closes and, when the object goes on
//! to the chain actor, a token for its native stages is handed out. A vote's
//! receipt is read at the same ingress and recorded once its existing decode
//! exposes the vote.

use ethlambda_state_transition::beacon::gossip::{
    IgnoreReason, Outcome, QueueReason, RejectReason,
};
use ethlambda_telemetry::pq_events::{
    Stamp,
    attestation::{self, Delivery, Vote},
    cl::{self, Disposition, Object, ObjectKind},
};
use ethlambda_types::beacon::containers::{SignedBeaconBlock, gloas};
use ethlambda_types::beacon::primitives::{ForkDigest, Root};

use crate::P2PServer;
use crate::beacon::topics;

/// The `cl` object kind a gossip topic carries, when the profile is on and
/// the topic is a block or envelope topic under a digest whose fork reveals
/// its payloads in separate envelopes, the shape the profile describes.
pub(crate) fn tracked_kind(server: &P2PServer, topic: &str, kind: &str) -> Option<ObjectKind> {
    if !cl::is_enabled() {
        return None;
    }
    let object_kind = match kind {
        topics::BEACON_BLOCK => ObjectKind::BeaconBlock,
        topics::EXECUTION_PAYLOAD => ObjectKind::ExecutionPayloadEnvelope,
        _ => return None,
    };
    let wire = server.wire.beacon()?;
    let fork =
        topics::topic_digest(topic).and_then(|digest| wire.schedule.fork_for_digest(digest))?;
    fork.has_payload_envelopes().then_some(object_kind)
}

/// A gossip outcome as the application disposition `object_processed`
/// reports.
pub(crate) fn disposition(outcome: Outcome) -> Disposition {
    match outcome {
        Outcome::Accept => Disposition::Accepted,
        Outcome::Reject(RejectReason::Decompress | RejectReason::Decode) => {
            Disposition::DecodeError
        }
        Outcome::Reject(_) => Disposition::Rejected,
        Outcome::Queue(QueueReason::ParentUnknown | QueueReason::BlockUnknown) => {
            Disposition::Deferred
        }
        Outcome::Queue(_) => Disposition::Held,
        Outcome::Ignore(IgnoreReason::AlreadySeen | IgnoreReason::AlreadyStored) => {
            Disposition::Duplicate
        }
        Outcome::Ignore(IgnoreReason::Overloaded) => Disposition::Dropped,
        Outcome::Ignore(IgnoreReason::Internal) => Disposition::Error,
        Outcome::Ignore(_) => Disposition::Ignored,
    }
}

/// A block's identity. `root` is the unsigned block's root where the path
/// already computed it, `None` where only telemetry would.
pub(crate) fn block_object(block: &SignedBeaconBlock, root: Option<Root>) -> Object {
    Object::Block {
        slot: block.slot(),
        root: root.map(|root| root.0),
        proposer_index: block.proposer_index(),
    }
}

/// An envelope's identity from its message's fields, the signed envelope's
/// root left out: nothing on the gossip path computes it.
pub(crate) fn envelope_object(
    payload: &gloas::ExecutionPayload,
    beacon_block_root: Root,
    builder_index: u64,
) -> Object {
    Object::Envelope {
        slot: payload.slot_number,
        beacon_block_root: beacon_block_root.0,
        builder_index,
        execution_block_hash: payload.block_hash.0,
        signed_envelope_root: None,
    }
}

/// An individual vote's gossip delivery, read at ingress: what its receipt
/// is recorded from once the vote is decoded.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VoteDelivery<'a> {
    pub(crate) received: Stamp,
    pub(crate) topic: &'a str,
    pub(crate) gossip_id: &'a [u8],
}

/// The ingress reading of a gossip delivery on an attestation subnet topic,
/// while the attestation profile is on. Taken before decompression.
pub(crate) fn vote_ingress(kind: &str) -> Option<Stamp> {
    (attestation::is_enabled() && topics::attestation_subnet(kind).is_some()).then(Stamp::now)
}

/// Record a decoded vote's receipt on `subnet`'s route under the topic's
/// `fork_digest`. `signed_root` runs only for a receipt that is emitted.
pub(crate) fn vote_received(
    delivery: VoteDelivery<'_>,
    fork_digest: ForkDigest,
    subnet: u64,
    vote: Vote,
    signed_root: impl FnOnce() -> Root,
) {
    attestation::received(
        Delivery {
            received: delivery.received,
            topic: delivery.topic,
            gossip_id: delivery.gossip_id,
            fork_digest,
            subnet,
        },
        vote,
        || signed_root().0,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_gossip_outcome_maps_to_a_disposition_in_the_spec_vocabulary() {
        let cases = [
            (Outcome::Accept, ("accepted", "none")),
            (
                Outcome::Reject(RejectReason::Decompress),
                ("decode_error", "decode_error"),
            ),
            (
                Outcome::Reject(RejectReason::Decode),
                ("decode_error", "decode_error"),
            ),
            (
                Outcome::Reject(RejectReason::Malformed),
                ("rejected", "invalid"),
            ),
            (
                Outcome::Queue(QueueReason::ParentUnknown),
                ("deferred", "unknown_parent"),
            ),
            (
                Outcome::Queue(QueueReason::ParentPayloadUnverified),
                ("deferred", "other"),
            ),
            (
                Outcome::Ignore(IgnoreReason::AlreadySeen),
                ("ignored", "duplicate"),
            ),
            (
                Outcome::Ignore(IgnoreReason::Overloaded),
                ("dropped", "queue_full"),
            ),
            (Outcome::Ignore(IgnoreReason::Internal), ("error", "other")),
            (
                Outcome::Ignore(IgnoreReason::FutureSlot),
                ("ignored", "other"),
            ),
        ];
        for (outcome, labels) in cases {
            assert_eq!(disposition(outcome).labels(), labels, "{outcome:?}");
        }
    }
}
