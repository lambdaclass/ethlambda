//! SSZ decode and re-encode of the containers that arrive from peers, a
//! checkpoint provider or the Beacon API, across every fork.
//!
//! The first byte picks the container (and, for fork-dependent ones, the
//! fork); the rest is the SSZ encoding. Bytes that decode must be the one
//! canonical encoding of the value they decode to: re-encoding gives the input
//! back exactly, decoding that again gives the same value, and the merkle root
//! is the same both times. Every other input must be refused without a panic.

use std::fmt::Debug;

use ethlambda_p2p::beacon::messages::{MetaDataV1, MetaDataV2, MetaDataV3, StatusV1, StatusV2};
use ethlambda_types::beacon::containers::{
    BeaconState, DataColumnSidecar, SignedBeaconBlock, altair, capella, electra, gloas, phase0,
    shared,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::primitives::HashTreeRoot;
use libssz::{SszDecode, SszEncode};

use crate::{Outcome, fork_from};

pub fn fuzz_ssz_roundtrip(data: &[u8]) -> Outcome {
    crate::select_preset();
    let Some((&selector, bytes)) = data.split_first() else {
        return Outcome::Shallow;
    };
    let fork = fork_from(selector >> 5);
    match selector % 32 {
        0 => signed_beacon_block(fork, bytes),
        1 => beacon_state(fork, bytes),
        2 => data_column_sidecar(fork, bytes),
        3 => merkleized::<shared::BeaconBlockHeader>(bytes),
        4 => merkleized::<shared::SignedBeaconBlockHeader>(bytes),
        5 => merkleized::<phase0::Attestation>(bytes),
        6 => merkleized::<electra::Attestation>(bytes),
        7 => merkleized::<gloas::Attestation>(bytes),
        8 => merkleized::<electra::SingleAttestation>(bytes),
        9 => merkleized::<phase0::AttesterSlashing>(bytes),
        10 => merkleized::<electra::AttesterSlashing>(bytes),
        11 => merkleized::<gloas::AttesterSlashing>(bytes),
        12 => merkleized::<shared::ProposerSlashing>(bytes),
        13 => merkleized::<shared::SignedVoluntaryExit>(bytes),
        14 => merkleized::<capella::SignedBLSToExecutionChange>(bytes),
        15 => merkleized::<gloas::SignedExecutionPayloadEnvelope>(bytes),
        16 => merkleized::<gloas::SignedExecutionPayloadBid>(bytes),
        17 => merkleized::<gloas::SignedProposerPreferences>(bytes),
        18 => merkleized::<gloas::PayloadAttestationMessage>(bytes),
        19 => merkleized::<altair::SignedContributionAndProof>(bytes),
        20 => merkleized::<altair::SyncCommitteeMessage>(bytes),
        21 => merkleized::<phase0::SignedAggregateAndProof>(bytes),
        22 => merkleized::<electra::SignedAggregateAndProof>(bytes),
        23 => merkleized::<gloas::SignedAggregateAndProof>(bytes),
        24 => merkleized::<shared::Deposit>(bytes),
        25 => merkleized::<electra::ExecutionRequests>(bytes),
        26 => encoded::<StatusV1>(bytes),
        27 => encoded::<StatusV2>(bytes),
        28 => encoded::<MetaDataV1>(bytes),
        29 => encoded::<MetaDataV2>(bytes),
        30 => encoded::<MetaDataV3>(bytes),
        _ => merkleized::<shared::Checkpoint>(bytes),
    }
}

/// Decodes `bytes` as `T` and checks the round trip.
pub(crate) fn decode_canonical<T>(bytes: &[u8]) -> Option<T>
where
    T: SszDecode + SszEncode + PartialEq + Debug,
{
    let value = T::from_ssz_bytes(bytes).ok()?;
    let encoded = value.to_ssz();
    assert_eq!(
        encoded,
        bytes,
        "{} decoded from bytes that are not its canonical encoding",
        std::any::type_name::<T>()
    );
    let again = T::from_ssz_bytes(&encoded).expect("a value's own encoding decodes");
    assert_eq!(again, value, "{}: re-decode", std::any::type_name::<T>());
    Some(value)
}

/// [`decode_canonical`] for a container with no merkle root of its own (the
/// req/resp messages).
fn encoded<T>(bytes: &[u8]) -> Outcome
where
    T: SszDecode + SszEncode + PartialEq + Debug,
{
    Outcome::from_deep(decode_canonical::<T>(bytes).is_some())
}

/// [`decode_canonical`], plus a merkle root that is the same for the decoded
/// value and its re-decoded copy.
fn merkleized<T>(bytes: &[u8]) -> Outcome
where
    T: SszDecode + SszEncode + HashTreeRoot + PartialEq + Debug,
{
    let Some(value) = decode_canonical::<T>(bytes) else {
        return Outcome::Shallow;
    };
    let again = T::from_ssz_bytes(bytes).expect("decoded once already");
    assert_eq!(
        HashTreeRoot::hash_tree_root(&value),
        HashTreeRoot::hash_tree_root(&again),
        "{}: merkle root",
        std::any::type_name::<T>()
    );
    Outcome::Deep
}

fn signed_beacon_block(fork: ForkName, bytes: &[u8]) -> Outcome {
    let Ok(block) = SignedBeaconBlock::from_ssz(fork, bytes) else {
        return Outcome::Shallow;
    };
    let encoded = block.to_ssz();
    assert_eq!(encoded, bytes, "{fork} block: not the canonical encoding");
    let again = SignedBeaconBlock::from_ssz(fork, &encoded).expect("its own encoding decodes");
    assert_eq!(again, block, "{fork} block: re-decode");
    assert_eq!(
        again.message_hash_tree_root(),
        block.message_hash_tree_root()
    );
    assert_eq!(again.body_root(), block.body_root());
    Outcome::Deep
}

fn beacon_state(fork: ForkName, bytes: &[u8]) -> Outcome {
    let Ok(state) = BeaconState::from_ssz(fork, bytes) else {
        return Outcome::Shallow;
    };
    let encoded = state.to_ssz();
    assert_eq!(encoded, bytes, "{fork} state: not the canonical encoding");
    let again = BeaconState::from_ssz(fork, &encoded).expect("its own encoding decodes");
    assert_eq!(again, state, "{fork} state: re-decode");
    assert_eq!(again.hash_tree_root(), state.hash_tree_root());
    Outcome::Deep
}

fn data_column_sidecar(fork: ForkName, bytes: &[u8]) -> Outcome {
    // Forks before fulu have no columns: refused, not a panic.
    let Ok(sidecar) = DataColumnSidecar::from_ssz(fork, bytes) else {
        return Outcome::Shallow;
    };
    let encoded = sidecar.to_ssz();
    assert_eq!(encoded, bytes, "{fork} sidecar: not the canonical encoding");
    let again = DataColumnSidecar::from_ssz(fork, &encoded).expect("its own encoding decodes");
    assert_eq!(again, sidecar, "{fork} sidecar: re-decode");
    assert_eq!(again.block_root(), sidecar.block_root());
    Outcome::Deep
}
