//! The beacon gossip decoders, `ethlambda_p2p::beacon::decode`, on hostile
//! payloads.
//!
//! Input: a topic byte, a flags byte (bit 7: the payload is raw-snappy
//! compressed, as gossip carries it; the low bits pick the fork of the topic's
//! digest), then the payload.
//!
//! The payload is bounded as the node's gossip handler bounds it, before any
//! decoder sees it: by the bound gloas sets for the topic's type
//! (`size_bounds::gossip_payload_bound`, at the fork of the topic's digest),
//! else `MAX_PAYLOAD_SIZE`, and decompressed by the handler's own
//! `decompress_message_within`. A raw payload is held to the same bound, so
//! neither path hands a decoder a payload the node refuses before decoding.
//!
//! Beyond not panicking, the cheap slot readers the handler routes by must
//! agree with the full decode: a payload that decodes as a block, an aggregate
//! or a slashing has the slot `block_slot`, `aggregate_slot` or
//! `attester_slashing_slot` read off its bytes, and a block decodes at the
//! fork that slot names.

use std::borrow::Cow;

use ethlambda_p2p::beacon::decode::{self, AttesterSlashing, BeaconGossip};
use ethlambda_p2p::beacon::{size_bounds, topics};
use ethlambda_p2p::{MAX_PAYLOAD_SIZE, decompress_message_within};
use ethlambda_types::beacon::fork::ForkName;

use crate::{Outcome, every_fork_config, fork_from};

pub fn fuzz_p2p_gossip_decode(data: &[u8]) -> Outcome {
    crate::select_preset();
    let [topic, flags, rest @ ..] = data else {
        return Outcome::Shallow;
    };
    let selector = topic % 14;
    let fork = fork_from(*flags);
    let config = every_fork_config();
    let (topic_fork, kind) = arrival_topic(selector, *flags, fork);
    let bound = size_bounds::gossip_payload_bound(topic_fork, &kind, &config);
    let Some(payload) = receive(*flags & 0x80 != 0, rest, bound) else {
        return Outcome::Shallow;
    };
    let payload = payload.as_ref();

    // Read on every input: they index into the payload by offsets it carries.
    let block_slot = decode::block_slot(payload);
    let aggregate_slot = decode::aggregate_slot(payload);
    let slashing_slot = decode::attester_slashing_slot(payload);

    let decoded = match selector {
        0..=6 => match decode::decode_gossip(&config, &kind, payload) {
            Ok(gossip) => {
                assert_eq!(gossip.topic_kind(), kind);
                check_gossip_slots(&gossip, block_slot, aggregate_slot, slashing_slot);
                true
            }
            Err(_) => false,
        },
        7 => {
            let unknown = decode::decode_gossip(&config, &kind, payload);
            assert_eq!(unknown, Err(decode::DecodeError::UnknownTopic));
            false
        }
        8 => match decode::decode_block(&config, payload) {
            Ok(block) => {
                assert_eq!(Ok(block.slot()), block_slot);
                assert_eq!(
                    block.fork_name(),
                    decode::fork_at_slot(&config, block.slot())
                );
                true
            }
            Err(_) => false,
        },
        9 => decode::decode_attestation(fork, payload).is_ok(),
        10 => decode::decode_data_column_sidecar(fork, payload).is_ok(),
        11 => match decode::decode_aggregate_and_proof(&config, payload) {
            Ok(aggregate) => {
                assert_eq!(Ok(aggregate.slot()), aggregate_slot);
                true
            }
            Err(_) => false,
        },
        12 => decode::decode_attester_slashing(fork, payload).is_ok(),
        _ => gloas_and_altair_topics(topic_fork, &kind, payload),
    };
    Outcome::from_deep(decoded)
}

/// The topic a payload for `selector` arrives on: the fork of its digest and
/// its kind, which together set the payload's size bound. One arm per arm of
/// the decode match in [`fuzz_p2p_gossip_decode`]: the kind `decode_gossip` is
/// handed, or the topic of the decoder the arm calls (subnet 0 for a subnet
/// family, whose subnets share one bound). Gloas's own topics are joined under
/// a gloas digest only, so they are always at gloas.
fn arrival_topic(selector: u8, flags: u8, fork: ForkName) -> (ForkName, Cow<'static, str>) {
    let topic = |kind: &'static str| (fork, Cow::Borrowed(kind));
    let subnet_zero = |prefix: &str| (fork, Cow::Owned(format!("{prefix}0")));
    let gloas_topic = |kind: &'static str| (ForkName::Gloas, Cow::Borrowed(kind));
    match selector {
        0..=6 => topic(topics::SUBSCRIBED_TOPIC_KINDS[usize::from(selector)]),
        7 => topic("not_a_topic"),
        8 => topic(topics::BEACON_BLOCK),
        9 => subnet_zero(topics::BEACON_ATTESTATION_PREFIX),
        10 => subnet_zero(topics::DATA_COLUMN_SIDECAR_PREFIX),
        11 => topic(topics::BEACON_AGGREGATE_AND_PROOF),
        12 => topic(topics::ATTESTER_SLASHING),
        _ => match flags % 6 {
            0 => gloas_topic(topics::EXECUTION_PAYLOAD),
            1 => gloas_topic(topics::EXECUTION_PAYLOAD_BID),
            2 => gloas_topic(topics::PROPOSER_PREFERENCES),
            3 => gloas_topic(topics::PAYLOAD_ATTESTATION_MESSAGE),
            4 => subnet_zero(topics::SYNC_COMMITTEE_PREFIX),
            _ => topic(topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF),
        },
    }
}

/// The decoders of the topics gloas adds, at the fork of the topic's digest,
/// and the fork-invariant sync committee ones, by the topic [`arrival_topic`]
/// picked for the last selector.
fn gloas_and_altair_topics(fork: ForkName, kind: &str, payload: &[u8]) -> bool {
    match kind {
        topics::EXECUTION_PAYLOAD => {
            decode::decode_execution_payload_envelope(fork, payload).is_ok()
        }
        topics::EXECUTION_PAYLOAD_BID => {
            decode::decode_execution_payload_bid(fork, payload).is_ok()
        }
        topics::PROPOSER_PREFERENCES => decode::decode_proposer_preferences(fork, payload).is_ok(),
        topics::PAYLOAD_ATTESTATION_MESSAGE => {
            decode::decode_payload_attestation_message(fork, payload).is_ok()
        }
        topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF => {
            decode::decode_sync_committee_contribution(payload).is_ok()
        }
        kind if topics::sync_committee_subnet(kind).is_some() => {
            decode::decode_sync_committee_message(payload).is_ok()
        }
        kind => unreachable!("arrival_topic picks no {kind} for the last selector"),
    }
}

/// A decoded payload's slot is the one its topic's slot reader found.
fn check_gossip_slots(
    gossip: &BeaconGossip,
    block_slot: Result<u64, decode::DecodeError>,
    aggregate_slot: Result<u64, decode::DecodeError>,
    slashing_slot: Result<u64, decode::DecodeError>,
) {
    match gossip {
        BeaconGossip::Block(block) => assert_eq!(Ok(block.slot()), block_slot),
        BeaconGossip::AggregateAndProof(aggregate) => {
            assert_eq!(Ok(aggregate.slot()), aggregate_slot);
        }
        BeaconGossip::AttesterSlashing(slashing) => {
            let slot = match slashing.as_ref() {
                AttesterSlashing::Phase0(slashing) => slashing.attestation_1.data.slot,
                AttesterSlashing::Electra(slashing) => slashing.attestation_1.data.slot,
                AttesterSlashing::Gloas(slashing) => slashing.attestation_1.data.slot,
                AttesterSlashing::Pq(slashing) => slashing.attestation_1.data.slot,
            };
            assert_eq!(Ok(slot), slashing_slot);
        }
        BeaconGossip::VoluntaryExit(_)
        | BeaconGossip::ProposerSlashing(_)
        | BeaconGossip::BlsToExecutionChange(_)
        | BeaconGossip::SyncCommitteeContribution(_) => {}
    }
}

/// The payload as the decoders see it, or `None` when the node's gossip
/// handler would refuse it first: larger than the topic's `bound`, or than
/// `MAX_PAYLOAD_SIZE` without one. A compressed payload goes through the
/// handler's own `decompress_message_within`, which checks the length snappy
/// declares before allocating anything; a raw one is held to the same bound
/// by its own length.
fn receive(compressed: bool, bytes: &[u8], bound: Option<usize>) -> Option<Cow<'_, [u8]>> {
    let max = bound.unwrap_or(MAX_PAYLOAD_SIZE).min(MAX_PAYLOAD_SIZE);
    if !compressed {
        return (bytes.len() <= max).then_some(Cow::Borrowed(bytes));
    }
    decompress_message_within(bytes, max).ok().map(Cow::Owned)
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::containers::gloas::{
        ExecutionPayloadBid, SignedExecutionPayloadBid,
    };
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::{BlsSignature, KzgCommitment};
    use libssz::SszEncode as _;

    use super::*;

    /// A bid carrying `commitments` blob commitments, SSZ-encoded. Built
    /// through the unchecked conversion, so a list past its limit can be
    /// encoded at all.
    fn bid_bytes(commitments: usize) -> Vec<u8> {
        let commitments = vec![KzgCommitment::default(); commitments];
        let bid = SignedExecutionPayloadBid {
            message: ExecutionPayloadBid {
                blob_kzg_commitments: libssz_types::ProgressiveList::from(commitments).into(),
                ..Default::default()
            },
            signature: BlsSignature([0; 96]),
        };
        bid.to_ssz()
    }

    /// The target's input for `payload` on the bid topic.
    fn bid_input(compressed: bool, payload: &[u8]) -> Vec<u8> {
        let selector = 13;
        let picks_bid = |flags: &u8| flags % 6 == 1 && (flags & 0x80 != 0) == compressed;
        let flags = (0..=u8::MAX)
            .find(picks_bid)
            .expect("a flags byte picks the bid");
        let payload = if compressed {
            snap::raw::Encoder::new()
                .compress_vec(payload)
                .expect("in-memory compression")
        } else {
            payload.to_vec()
        };
        [&[selector, flags][..], &payload].concat()
    }

    #[test]
    fn a_bid_at_its_topics_bound_decodes() {
        crate::select_preset();
        let bytes = bid_bytes(preset::MAX_BLOB_COMMITMENTS_PER_BLOCK);
        assert_eq!(bytes.len(), preset::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE);
        for compressed in [false, true] {
            let input = bid_input(compressed, &bytes);
            assert_eq!(fuzz_p2p_gossip_decode(&input), Outcome::Deep);
        }
    }

    #[test]
    fn a_bid_over_its_topics_bound_never_reaches_the_decoder() {
        crate::select_preset();
        let bytes = bid_bytes(preset::MAX_BLOB_COMMITMENTS_PER_BLOCK + 1);
        assert!(bytes.len() > preset::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE);
        assert!(bytes.len() < MAX_PAYLOAD_SIZE);
        // Since v1.7.0-beta.6 the commitments list has a `LIMIT` the decoder
        // enforces too; the topic's bound refuses the bid before it gets there.
        assert!(
            decode::decode_execution_payload_bid(ForkName::Gloas, &bytes).is_err(),
            "the decoder refuses it as well"
        );
        for compressed in [false, true] {
            let input = bid_input(compressed, &bytes);
            assert_eq!(fuzz_p2p_gossip_decode(&input), Outcome::Shallow);
        }
    }

    /// Every topic gloas bounds gets its bound through the kind
    /// [`arrival_topic`] names, under a gloas digest and not one fork
    /// earlier; the bid, a gloas-only topic, gets it whatever the flags say.
    #[test]
    fn the_topics_gloas_bounds_are_bounded_under_a_gloas_digest_only() {
        crate::select_preset();
        let config = every_fork_config();
        let bound = |selector, flags| {
            let (topic_fork, kind) = arrival_topic(selector, flags, fork_from(flags));
            size_bounds::gossip_payload_bound(topic_fork, &kind, &config)
        };
        let gloas = ForkName::ALL
            .iter()
            .position(|fork| *fork == ForkName::Gloas)
            .expect("gloas is a beacon fork") as u8;
        assert_eq!(fork_from(gloas), ForkName::Gloas);
        let fulu = gloas - 1;
        assert_eq!(fork_from(fulu), ForkName::Fulu);

        // Aggregate and attester slashing through `decode_gossip`, the column
        // sidecar, and the aggregate and attester slashing decoders.
        for selector in [1, 4, 10, 11, 12] {
            assert!(bound(selector, gloas).is_some(), "selector {selector}");
            assert_eq!(bound(selector, fulu), None, "selector {selector}");
        }
        for selector in [0, 2, 3, 5, 6, 7, 8, 9] {
            assert_eq!(bound(selector, gloas), None, "selector {selector}");
        }
        for flags in (0..=u8::MAX).filter(|flags| flags % 6 == 1) {
            assert_eq!(
                bound(13, flags),
                Some(preset::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE)
            );
        }
    }

    /// Every arm runs, under every flags byte, without panicking: an empty
    /// payload decodes as nothing, and the last selector's kinds are all ones
    /// [`gloas_and_altair_topics`] dispatches on.
    #[test]
    fn every_arm_refuses_an_empty_payload_without_panicking() {
        crate::select_preset();
        for selector in 0..14 {
            for flags in 0..=u8::MAX {
                assert_eq!(
                    fuzz_p2p_gossip_decode(&[selector, flags]),
                    Outcome::Shallow,
                    "selector {selector}, flags {flags:#04x}"
                );
            }
        }
    }
}
