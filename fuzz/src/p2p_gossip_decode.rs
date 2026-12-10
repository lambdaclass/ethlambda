//! The beacon gossip decoders, `ethlambda_p2p::beacon::decode`, on hostile
//! payloads.
//!
//! Input: a topic byte, a flags byte (bit 7: the payload is raw-snappy
//! compressed, as gossip carries it; the low bits pick the fork of the topic's
//! digest for the decoders that take one), then the payload.
//!
//! Beyond not panicking, the cheap slot readers the handler routes by must
//! agree with the full decode: a payload that decodes as a block, an aggregate
//! or a slashing has the slot `block_slot`, `aggregate_slot` or
//! `attester_slashing_slot` read off its bytes, and a block decodes at the
//! fork that slot names.

use std::borrow::Cow;

use ethlambda_p2p::MAX_PAYLOAD_SIZE;
use ethlambda_p2p::beacon::decode::{self, AttesterSlashing, BeaconGossip};
use ethlambda_p2p::beacon::topics;

use crate::{Outcome, every_fork_config, fork_from};

pub fn fuzz_p2p_gossip_decode(data: &[u8]) -> Outcome {
    crate::select_preset();
    let [topic, flags, rest @ ..] = data else {
        return Outcome::Shallow;
    };
    let Some(payload) = decompress(*flags & 0x80 != 0, rest) else {
        return Outcome::Shallow;
    };
    let payload = payload.as_ref();
    let fork = fork_from(*flags);
    let config = every_fork_config();

    // Read on every input: they index into the payload by offsets it carries.
    let block_slot = decode::block_slot(payload);
    let aggregate_slot = decode::aggregate_slot(payload);
    let slashing_slot = decode::attester_slashing_slot(payload);

    let decoded = match topic % 14 {
        kind @ 0..=6 => {
            let kind = topics::SUBSCRIBED_TOPIC_KINDS[usize::from(kind)];
            match decode::decode_gossip(&config, kind, payload) {
                Ok(gossip) => {
                    assert_eq!(gossip.topic_kind(), kind);
                    check_gossip_slots(&gossip, block_slot, aggregate_slot, slashing_slot);
                    true
                }
                Err(_) => false,
            }
        }
        7 => {
            let unknown = decode::decode_gossip(&config, "not_a_topic", payload);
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
        _ => gloas_and_altair_topics(*flags, payload),
    };
    Outcome::from_deep(decoded)
}

/// The fork-invariant decoders, picked by the flags byte's low bits.
fn gloas_and_altair_topics(flags: u8, payload: &[u8]) -> bool {
    match flags % 6 {
        0 => decode::decode_execution_payload_envelope(payload).is_ok(),
        1 => decode::decode_execution_payload_bid(payload).is_ok(),
        2 => decode::decode_proposer_preferences(payload).is_ok(),
        3 => decode::decode_payload_attestation_message(payload).is_ok(),
        4 => decode::decode_sync_committee_message(payload).is_ok(),
        _ => decode::decode_sync_committee_contribution(payload).is_ok(),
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
            };
            assert_eq!(Ok(slot), slashing_slot);
        }
        BeaconGossip::VoluntaryExit(_)
        | BeaconGossip::ProposerSlashing(_)
        | BeaconGossip::BlsToExecutionChange(_)
        | BeaconGossip::SyncCommitteeContribution(_) => {}
    }
}

/// The payload as the decoders see it: raw snappy decompressed under
/// `MAX_PAYLOAD_SIZE`, checked against the length snappy declares before
/// anything is allocated, as the node's gossip handler does.
fn decompress(compressed: bool, bytes: &[u8]) -> Option<Cow<'_, [u8]>> {
    if !compressed {
        return Some(Cow::Borrowed(bytes));
    }
    let declared = snap::raw::decompress_len(bytes).ok()?;
    if declared > MAX_PAYLOAD_SIZE {
        return None;
    }
    let mut out = vec![0u8; declared];
    let written = snap::raw::Decoder::new().decompress(bytes, &mut out).ok()?;
    out.truncate(written);
    Some(Cow::Owned(out))
}
