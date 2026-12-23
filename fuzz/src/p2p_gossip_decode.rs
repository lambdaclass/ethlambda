//! The beacon gossip decoders, `ethlambda_p2p::beacon::decode`, on hostile
//! payloads.
//!
//! Input: a topic byte, a flags byte (bit 7: the payload is raw-snappy
//! compressed, as gossip carries it; the low bits pick the fork of the topic's
//! digest), then the payload.
//!
//! The payload is bounded as the node's gossip handler bounds it, before any
//! decoder sees it: by the topic's bound at the fork of its digest
//! (`size_bounds::gossip_payload_bound`), and decompressed by the handler's
//! own `decompress_message_within`, which also holds the compressed bytes to
//! `max_compressed_len(MAX_PAYLOAD_SIZE)`. A raw payload is held to the same
//! bound, so neither path hands a decoder a payload the node refuses for its
//! size. A topic its fork does not have (and the made-up kind of selector 7)
//! has no bound: the handler refuses its messages before decompressing them,
//! and the harness still feeds the payload to the decoders under
//! `MAX_PAYLOAD_SIZE`, so they meet every input.
//!
//! Beyond not panicking, the cheap slot readers must agree with the full
//! decode: a payload that decodes as a block, an aggregate or a slashing has
//! the slot `block_slot`, `aggregate_slot` or `attester_slashing_slot` read
//! off its bytes. A block or an aggregate decodes both ways the node decodes
//! one: at the fork its slot names (storage and req/resp) and in the
//! container of the topic's fork (gossip), which then names the fork of the
//! decoded value.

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
        8 => {
            let by_slot = match decode::decode_block(&config, payload) {
                Ok(block) => {
                    assert_eq!(Ok(block.slot()), block_slot);
                    assert_eq!(
                        block.fork_name(),
                        decode::fork_at_slot(&config, block.slot())
                    );
                    true
                }
                Err(_) => false,
            };
            let by_topic = match decode::decode_block_for_fork(fork, payload) {
                Ok(block) => {
                    assert_eq!(Ok(block.slot()), block_slot);
                    assert_eq!(block.fork_name(), fork);
                    true
                }
                Err(_) => false,
            };
            by_slot || by_topic
        }
        9 => decode::decode_attestation(fork, payload).is_ok(),
        10 => decode::decode_data_column_sidecar(fork, payload).is_ok(),
        11 => {
            let by_slot = match decode::decode_aggregate_and_proof(&config, payload) {
                Ok(aggregate) => {
                    assert_eq!(Ok(aggregate.slot()), aggregate_slot);
                    true
                }
                Err(_) => false,
            };
            let by_topic = match decode::decode_aggregate_for_fork(fork, payload) {
                Ok(aggregate) => {
                    assert_eq!(Ok(aggregate.slot()), aggregate_slot);
                    true
                }
                Err(_) => false,
            };
            by_slot || by_topic
        }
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
/// handler would refuse it for its size: larger than the topic's `bound`, or
/// than `MAX_PAYLOAD_SIZE` on a topic with none (one the handler refuses
/// outright, decoded here anyway). A compressed payload goes through the
/// handler's own `decompress_message_within`, which checks the compressed
/// length and the length snappy declares before allocating anything; a raw
/// one is held to the same bound by its own length.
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

    /// The longest bid there is, SSZ-encoded: one carrying as many blob
    /// commitments as its list may hold.
    fn longest_bid_bytes() -> Vec<u8> {
        let commitments = vec![KzgCommitment::default(); preset::MAX_BLOB_COMMITMENTS_PER_BLOCK];
        let bid = SignedExecutionPayloadBid {
            message: ExecutionPayloadBid {
                blob_kzg_commitments: commitments.try_into().expect("within the list's limit"),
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
        let bytes = longest_bid_bytes();
        assert_eq!(bytes.len(), preset::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE);
        for compressed in [false, true] {
            let input = bid_input(compressed, &bytes);
            assert_eq!(fuzz_p2p_gossip_decode(&input), Outcome::Deep);
        }
    }

    #[test]
    fn a_bid_over_its_topics_bound_never_reaches_the_decoder() {
        crate::select_preset();
        // The commitments are the encoding's tail, so one more is 48 more
        // bytes. The list's limit makes the decoder refuse it as well, so what
        // shows the bound came first is that nothing is handed on to decode.
        let mut bytes = longest_bid_bytes();
        bytes.extend_from_slice(&KzgCommitment::default().to_ssz());
        assert!(bytes.len() < MAX_PAYLOAD_SIZE);
        assert!(decode::decode_execution_payload_bid(ForkName::Gloas, &bytes).is_err());
        let bound = Some(preset::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE);
        for compressed in [false, true] {
            let input = bid_input(compressed, &bytes);
            assert!(receive(compressed, &input[2..], bound).is_none());
            assert_eq!(fuzz_p2p_gossip_decode(&input), Outcome::Shallow);
        }
    }

    /// Every topic [`arrival_topic`] names is bounded at every fork it exists
    /// at, in the preset the harness runs, and has no bound where it does not:
    /// a column subnet before fulu, a sync committee topic before altair, a
    /// credential change before capella, and the made-up kind of selector 7.
    #[test]
    fn every_topic_is_bounded_where_its_fork_has_it() {
        crate::select_preset();
        let config = every_fork_config();
        let bound = |selector, flags| {
            let (topic_fork, kind) = arrival_topic(selector, flags, fork_from(flags));
            size_bounds::gossip_payload_bound(topic_fork, &kind, &config)
        };
        let index = |fork| {
            ForkName::ALL
                .iter()
                .position(|known| *known == fork)
                .expect("a beacon fork") as u8
        };
        let (phase0, electra, fulu, gloas) = (
            index(ForkName::Phase0),
            index(ForkName::Electra),
            index(ForkName::Fulu),
            index(ForkName::Gloas),
        );
        assert_eq!(fork_from(gloas), ForkName::Gloas);

        for flags in [fulu, gloas] {
            for selector in (0..=6).chain(8..=12) {
                assert!(bound(selector, flags).is_some(), "selector {selector}");
            }
            assert_eq!(bound(7, flags), None);
        }
        assert_eq!(bound(10, electra), None, "no column subnet before fulu");
        assert_eq!(
            bound(5, phase0),
            None,
            "no credential change before capella"
        );
        assert_eq!(bound(6, phase0), None, "no contribution before altair");
        assert_eq!(
            bound(1, gloas),
            Some(preset::max_signed_aggregate_and_proof_size())
        );
        assert_eq!(
            bound(4, fulu),
            Some(preset::max_attester_slashing_size()),
            "electra's bound holds before gloas too"
        );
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
