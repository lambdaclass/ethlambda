//! SSZ decode and re-encode of the containers that arrive from peers, a
//! checkpoint provider or the Beacon API, across every fork.
//!
//! The first byte, modulo `KINDS`, picks the kind of input. A kind whose
//! shape depends on the fork reads the fork from the second byte; the rest is
//! the SSZ encoding. Bytes that decode must be the one canonical encoding of
//! the value they decode to: re-encoding gives the input back exactly,
//! decoding that again gives the same value, and the merkle root is the same
//! both times. Every other input must be refused without a panic.
//!
//! Light client data also has to survive the Beacon API's JSON, decoded as
//! the same fork: neither encoding says which fork it is in. The last kind is
//! a whole SSZ `light_client/updates` response, split into chunks by the codec
//! the endpoint writes it with. The chunks have to be the ones a reading of
//! the Beacon API's description of that framing finds, written back they are
//! the response again, and an update in a chunk whose digest names a fork of
//! [`every_fork_config`] goes through that fork's round trip.

use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::LazyLock;

use ethlambda_p2p::beacon::messages::{MetaDataV1, MetaDataV2, MetaDataV3, StatusV1, StatusV2};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::{
    BeaconState, DataColumnSidecar, SignedBeaconBlock, altair, capella, electra, gloas, phase0,
    shared,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::fork_digest::compute_fork_digest;
use ethlambda_types::beacon::light_client::{
    LightClientBootstrap, LightClientFinalityUpdate, LightClientHeader,
    LightClientOptimisticUpdate, LightClientUpdate, push_update_chunk, split_update_chunks,
};
use ethlambda_types::beacon::primitives::{ForkDigest, Root};
use ethlambda_types::primitives::HashTreeRoot;
use libssz::{SszDecode, SszEncode};

use crate::{Outcome, every_fork_config, fork_from};

/// How many kinds of input there are: the fork-dependent ones (0 to 2 and 32
/// to 36), one container each (3 to 31), and an updates response (37).
const KINDS: u8 = 38;

pub fn fuzz_ssz_roundtrip(data: &[u8]) -> Outcome {
    crate::select_preset();
    let Some((&selector, rest)) = data.split_first() else {
        return Outcome::Shallow;
    };
    match selector % KINDS {
        kind @ (0..=2 | 32..=36) => {
            let Some((&fork, bytes)) = rest.split_first() else {
                return Outcome::Shallow;
            };
            forked(kind, fork_from(fork), bytes)
        }
        3 => merkleized::<shared::BeaconBlockHeader>(rest),
        4 => merkleized::<shared::SignedBeaconBlockHeader>(rest),
        5 => merkleized::<phase0::Attestation>(rest),
        6 => merkleized::<electra::Attestation>(rest),
        7 => merkleized::<gloas::Attestation>(rest),
        8 => merkleized::<electra::SingleAttestation>(rest),
        9 => merkleized::<phase0::AttesterSlashing>(rest),
        10 => merkleized::<electra::AttesterSlashing>(rest),
        11 => merkleized::<gloas::AttesterSlashing>(rest),
        12 => merkleized::<shared::ProposerSlashing>(rest),
        13 => merkleized::<shared::SignedVoluntaryExit>(rest),
        14 => merkleized::<capella::SignedBLSToExecutionChange>(rest),
        15 => merkleized::<gloas::SignedExecutionPayloadEnvelope>(rest),
        16 => merkleized::<gloas::SignedExecutionPayloadBid>(rest),
        17 => merkleized::<gloas::SignedProposerPreferences>(rest),
        18 => merkleized::<gloas::PayloadAttestationMessage>(rest),
        19 => merkleized::<altair::SignedContributionAndProof>(rest),
        20 => merkleized::<altair::SyncCommitteeMessage>(rest),
        21 => merkleized::<phase0::SignedAggregateAndProof>(rest),
        22 => merkleized::<electra::SignedAggregateAndProof>(rest),
        23 => merkleized::<gloas::SignedAggregateAndProof>(rest),
        24 => merkleized::<shared::Deposit>(rest),
        25 => merkleized::<electra::ExecutionRequests>(rest),
        26 => encoded::<StatusV1>(rest),
        27 => encoded::<StatusV2>(rest),
        28 => encoded::<MetaDataV1>(rest),
        29 => encoded::<MetaDataV2>(rest),
        30 => encoded::<MetaDataV3>(rest),
        31 => merkleized::<shared::Checkpoint>(rest),
        _ => light_client_updates(rest),
    }
}

/// A container whose shape depends on `fork`.
fn forked(kind: u8, fork: ForkName, bytes: &[u8]) -> Outcome {
    match kind {
        0 => signed_beacon_block(fork, bytes),
        1 => beacon_state(fork, bytes),
        2 => data_column_sidecar(fork, bytes),
        32 => light_client_header(fork, bytes),
        33 => light_client_bootstrap(fork, bytes),
        34 => light_client_update(fork, bytes),
        35 => light_client_finality_update(fork, bytes),
        36 => light_client_optimistic_update(fork, bytes),
        _ => unreachable!("{kind} does not depend on the fork"),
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

/// Defines the round trip of one kind of light client data. Phase0 has none,
/// and is refused rather than decoded as altair's.
macro_rules! light_client_round_trip {
    ($function:ident, $name:ident) => {
        fn $function(fork: ForkName, bytes: &[u8]) -> Outcome {
            const NAME: &str = stringify!($name);
            let Ok(value) = $name::from_ssz(fork, bytes) else {
                return Outcome::Shallow;
            };
            assert_eq!(value.fork_name(), fork, "{NAME}: its fork");
            let encoded = value.to_ssz();
            assert_eq!(encoded, bytes, "{fork} {NAME}: not the canonical encoding");
            let again = $name::from_ssz(fork, &encoded).expect("its own encoding decodes");
            assert_eq!(again, value, "{fork} {NAME}: re-decode");
            assert_eq!(
                again.hash_tree_root(),
                value.hash_tree_root(),
                "{fork} {NAME}: merkle root"
            );
            let json = serde_json::to_vec(&value).expect("a container serializes");
            let mut deserializer = serde_json::Deserializer::from_slice(&json);
            let back = $name::deserialize_for_fork(fork, &mut deserializer)
                .unwrap_or_else(|err| panic!("{fork} {NAME}: its own JSON does not parse: {err}"));
            assert_eq!(back, value, "{fork} {NAME}: JSON round trip");
            assert_eq!(back.to_ssz(), bytes, "{fork} {NAME}: JSON value's SSZ");
            Outcome::Deep
        }
    };
}

light_client_round_trip!(light_client_header, LightClientHeader);
light_client_round_trip!(light_client_bootstrap, LightClientBootstrap);
light_client_round_trip!(decoded_light_client_update, LightClientUpdate);
light_client_round_trip!(light_client_finality_update, LightClientFinalityUpdate);
light_client_round_trip!(light_client_optimistic_update, LightClientOptimisticUpdate);

/// An update's round trip, and whether its bytes decode told without decoding
/// them, as the updates route tells it.
fn light_client_update(fork: ForkName, bytes: &[u8]) -> Outcome {
    assert_eq!(
        LightClientUpdate::check_ssz(fork, bytes).is_ok(),
        LightClientUpdate::from_ssz(fork, bytes).is_ok(),
        "{fork} LightClientUpdate: checking disagrees with decoding"
    );
    decoded_light_client_update(fork, bytes)
}

/// The fork each digest of [`every_fork_config`] names, at the first epoch of
/// each fork.
static DIGEST_FORKS: LazyLock<HashMap<ForkDigest, ForkName>> = LazyLock::new(|| {
    let config = every_fork_config();
    (0..)
        .zip(ForkName::ALL)
        .map(|(epoch, fork)| (update_digest(&config, epoch), fork))
        .collect()
});

/// The digest of a chunk whose attested header is in `epoch`, on a chain of
/// [`every_fork_config`] with an all-zero validators root.
fn update_digest(config: &Config, epoch: u64) -> ForkDigest {
    compute_fork_digest(config, Root::ZERO, epoch)
}

fn light_client_updates(body: &[u8]) -> Outcome {
    let expected = chunks_as_described(body);
    let chunks = match (split_update_chunks(body), expected) {
        (Ok(chunks), Some(expected)) => {
            assert_eq!(chunks, expected, "updates response: its chunks");
            chunks
        }
        (Err(_), None) => return Outcome::Shallow,
        (Ok(_), None) => panic!("an updates response the Beacon API has no framing for was split"),
        (Err(err), Some(_)) => panic!("a well-framed updates response was refused: {err}"),
    };
    let mut reframed = Vec::with_capacity(body.len());
    for (digest, update) in &chunks {
        push_update_chunk(&mut reframed, *digest, update).expect("a chunk that was read fits one");
    }
    assert_eq!(
        reframed, body,
        "updates response: not the canonical framing"
    );

    let mut decoded = false;
    for (digest, update) in chunks {
        let Some(&fork) = DIGEST_FORKS.get(&digest) else {
            continue;
        };
        decoded |= light_client_update(fork, update) == Outcome::Deep;
    }
    Outcome::from_deep(decoded)
}

/// The chunks of an SSZ `light_client/updates` response, read from the Beacon
/// API's description of it: `length (u64, little-endian) | fork digest |
/// update` again and again, the length counting the digest and the update, at
/// most 128 times and nothing after the last.
fn chunks_as_described(body: &[u8]) -> Option<Vec<(ForkDigest, &[u8])>> {
    let mut chunks = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let length: [u8; 8] = body.get(at..at + 8)?.try_into().ok()?;
        let length = u64::from_le_bytes(length);
        let start = at as u128 + 8;
        let end = start + u128::from(length);
        if length < 4 || end > body.len() as u128 || chunks.len() == 128 {
            return None;
        }
        let (start, end) = (start as usize, end as usize);
        let digest = body[start..start + 4].try_into().ok()?;
        chunks.push((digest, &body[start + 4..end]));
        at = end;
    }
    Some(chunks)
}
