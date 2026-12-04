//! The `cl` measurement family's hooks on the gossip path of signed beacon
//! blocks and execution payload envelopes (`ethlambda_telemetry::pq_events::cl`).
//!
//! A delivery is tracked from its receipt in
//! [`crate::gossipsub::handle_gossip_message`], before decompression, through
//! decode and the gossip checks, to the verdict [`crate::beacon::verdict`]
//! reports, where its processing summary closes and a token for the chain
//! actor's native stages is handed out.

use ethlambda_state_transition::beacon::gossip::{IgnoreReason, Outcome, RejectReason};
use ethlambda_telemetry::pq_events::cl::{self, Disposition, Object, ObjectKind};
use ethlambda_types::beacon::containers::{SignedBeaconBlock, gloas};
use ethlambda_types::beacon::primitives::Root;

use crate::P2PServer;
use crate::beacon::topics;

/// The `cl` object kind a gossip topic carries, when the family is on and the
/// topic is a block or envelope topic under a digest whose fork reveals its
/// payloads in separate envelopes, the model the family describes.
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

/// Whether a verdict on a topic of metric kind `kind` may close a `cl`
/// summary. Cheap enough to ask on every beacon verdict.
pub(crate) fn may_track(kind: &str) -> bool {
    cl::is_enabled() && matches!(kind, topics::BEACON_BLOCK | topics::EXECUTION_PAYLOAD)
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
        Outcome::Queue(_) => Disposition::Deferred,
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

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_state_transition::beacon::gossip::QueueReason;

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
