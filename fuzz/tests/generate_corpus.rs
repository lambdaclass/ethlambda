//! Writes the committed seed corpus, `fuzz/corpus/<target>/`.
//!
//! Ignored by a plain `cargo test`: it rewrites files. Regenerate with
//! `cargo test --locked --manifest-path fuzz/Cargo.toml --profile release-fast
//! --test generate_corpus -- --ignored`. Every seed is checked to reach the
//! outcome its name promises before it is written, so a seed that no longer
//! exercises what it was made for fails here rather than going quietly
//! shallow.

use std::path::Path;

use ethlambda_fuzz::{Outcome, TARGETS, every_fork_config, select_preset};
use ethlambda_p2p::beacon::encoding;
use ethlambda_p2p::beacon::messages::{BeaconBlocksByRangeRequest, MetaDataV3, StatusV2};
use ethlambda_p2p::beacon::protocols;
use ethlambda_p2p::beacon::topics;
use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
use ethlambda_types::beacon::containers::{
    DataColumnSidecar, SignedBeaconBlock, capella, electra, fulu, gloas, phase0, shared,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{BlsPubkey, BlsSignature, H160, Root};
use futures::executor::block_on;
use futures::io::Cursor;
use libssz::SszEncode;

struct Seed {
    target: &'static str,
    name: &'static str,
    bytes: Vec<u8>,
    expected: Outcome,
}

fn seed(target: &'static str, name: &'static str, bytes: Vec<u8>, expected: Outcome) -> Seed {
    Seed {
        target,
        name,
        bytes,
        expected,
    }
}

fn with_prefix(prefix: &[u8], body: &[u8]) -> Vec<u8> {
    [prefix, body].concat()
}

/// Deterministic filler, so a seed's bytes do not change between runs.
fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u8
        })
        .collect()
}

fn snappy(bytes: &[u8]) -> Vec<u8> {
    snap::raw::Encoder::new()
        .compress_vec(bytes)
        .expect("in-memory compression")
}

fn voluntary_exit() -> shared::SignedVoluntaryExit {
    shared::SignedVoluntaryExit {
        message: shared::VoluntaryExit {
            epoch: 3,
            validator_index: 7,
        },
        signature: BlsSignature([0xaa; 96]),
    }
}

fn phase0_block(slot: u64) -> phase0::SignedBeaconBlock {
    phase0::SignedBeaconBlock {
        message: phase0::BeaconBlock {
            slot,
            proposer_index: 3,
            parent_root: Root::repeat_byte(1),
            state_root: Root::repeat_byte(2),
            body: phase0::BeaconBlockBody {
                randao_reveal: BlsSignature::default(),
                eth1_data: shared::Eth1Data::default(),
                graffiti: Root::repeat_byte(9),
                proposer_slashings: Default::default(),
                attester_slashings: Default::default(),
                attestations: Default::default(),
                deposits: Default::default(),
                voluntary_exits: vec![voluntary_exit()].try_into().expect("one exit fits"),
            },
        },
        signature: BlsSignature::default(),
    }
}

fn electra_block(slot: u64) -> electra::SignedBeaconBlock {
    electra::SignedBeaconBlock {
        message: electra::BeaconBlock {
            slot,
            proposer_index: 5,
            parent_root: Root::repeat_byte(3),
            state_root: Root::repeat_byte(4),
            body: electra::BeaconBlockBody::empty(),
        },
        signature: BlsSignature::default(),
    }
}

fn ssz_seeds() -> Vec<Seed> {
    let target = "ssz_roundtrip";
    let phase0 = phase0_block(3).to_ssz();
    // The selector's low five bits pick the container, its top three the fork.
    let electra_selector = 5 << 5;
    let fulu_selector = 6 << 5;
    vec![
        seed(target, "empty", Vec::new(), Outcome::Shallow),
        seed(
            target,
            "phase0-block",
            with_prefix(&[0], &phase0),
            Outcome::Deep,
        ),
        seed(
            target,
            "phase0-block-truncated",
            with_prefix(&[0], &phase0[..phase0.len() - 5]),
            Outcome::Shallow,
        ),
        seed(
            target,
            "electra-block",
            with_prefix(&[electra_selector], &electra_block(41).to_ssz()),
            Outcome::Deep,
        ),
        seed(
            target,
            "voluntary-exit",
            with_prefix(&[13], &voluntary_exit().to_ssz()),
            Outcome::Deep,
        ),
        // Selector 1 at fork 0: a phase0 state.
        seed(
            target,
            "phase0-state",
            with_prefix(&[1], &with_validators_at(ForkName::Phase0, 1).to_ssz()),
            Outcome::Deep,
        ),
        // Selector 1 at fork 6: a fulu state, with the later-fork fields
        // (execution payload header, electra's pending lists, fulu's proposer
        // lookahead). Over 10 KB even at the minimal preset, which is why the
        // CI runs pass `-max_len`.
        seed(
            target,
            "fulu-state",
            with_prefix(
                &[fulu_selector | 1],
                &with_validators_at(ForkName::Fulu, 1).to_ssz(),
            ),
            Outcome::Deep,
        ),
    ]
}

fn gossip_seeds() -> Vec<Seed> {
    let target = "p2p_gossip_decode";
    let kind = |name: &str| {
        topics::SUBSCRIBED_TOPIC_KINDS
            .iter()
            .position(|kind| *kind == name)
            .expect("a subscribed kind") as u8
    };
    // A snappy stream declaring 2^32 - 1 bytes and carrying none of them.
    let bomb = [0xff, 0xff, 0xff, 0xff, 0x0f];
    vec![
        seed(
            target,
            "voluntary-exit-snappy",
            with_prefix(
                &[kind(topics::VOLUNTARY_EXIT), 0x80],
                &snappy(&voluntary_exit().to_ssz()),
            ),
            Outcome::Deep,
        ),
        seed(
            target,
            "phase0-block-topic",
            with_prefix(&[kind(topics::BEACON_BLOCK), 0], &phase0_block(3).to_ssz()),
            Outcome::Deep,
        ),
        seed(
            target,
            "electra-block-snappy",
            with_prefix(
                &[8, 0x80],
                &snappy(&electra_block(5 * preset::slots_per_epoch() + 1).to_ssz()),
            ),
            Outcome::Deep,
        ),
        seed(
            target,
            "snappy-length-bomb",
            with_prefix(&[8, 0x80], &bomb),
            Outcome::Shallow,
        ),
        seed(
            target,
            "unknown-topic",
            vec![7, 0, 1, 2, 3],
            Outcome::Shallow,
        ),
    ]
}

fn reqresp_seeds() -> Vec<Seed> {
    let target = "p2p_reqresp_decode";
    let config = every_fork_config();
    let blocks = vec![
        SignedBeaconBlock::Phase0(phase0_block(3)),
        SignedBeaconBlock::Electra(electra_block(5 * preset::slots_per_epoch() + 2)),
    ];
    let mut stream = Cursor::new(Vec::new());
    block_on(encoding::write_blocks_response(
        &mut stream,
        protocols::BLOCKS_BY_RANGE_V2,
        &config,
        Root::ZERO,
        &blocks,
    ))
    .expect("in-memory write");
    let stream = stream.into_inner();
    let status_v2 = StatusV2 {
        fork_digest: [1, 2, 3, 4],
        finalized_root: Root::repeat_byte(5),
        finalized_epoch: 6,
        head_root: Root::repeat_byte(7),
        head_slot: 64,
        earliest_available_slot: 32,
    };
    let metadata = MetaDataV3 {
        seq_number: 9,
        attnets: Default::default(),
        syncnets: Default::default(),
        custody_group_count: 4,
    };
    let range = BeaconBlocksByRangeRequest {
        start_slot: 10,
        count: 32,
        step: 1,
    };
    // SUCCESS, a context, then a length prefix of 2^32: over every bound.
    let overlong_length = vec![13, 0, 1, 2, 3, 4, 0x80, 0x80, 0x80, 0x80, 0x10];
    let sidecars = vec![
        DataColumnSidecar::Fulu(fulu::DataColumnSidecar {
            index: 3,
            column: Default::default(),
            kzg_commitments: Default::default(),
            kzg_proofs: Default::default(),
            signed_block_header: shared::SignedBeaconBlockHeader {
                message: shared::BeaconBlockHeader {
                    slot: 6 * preset::slots_per_epoch() + 1,
                    ..Default::default()
                },
                signature: BlsSignature::default(),
            },
            kzg_commitments_inclusion_proof: vec![
                Root::ZERO;
                preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
            ]
            .try_into()
            .expect("built at the proof's exact length"),
        }),
        DataColumnSidecar::Gloas(gloas::DataColumnSidecar {
            index: 5,
            column: Default::default(),
            kzg_proofs: Default::default(),
            slot: 7 * preset::slots_per_epoch() + 1,
            beacon_block_root: Root::repeat_byte(8),
        }),
    ];
    let mut sidecar_stream = Cursor::new(Vec::new());
    block_on(encoding::write_data_column_sidecars_response(
        &mut sidecar_stream,
        protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1,
        &config,
        Root::ZERO,
        &sidecars,
    ))
    .expect("in-memory write");
    vec![
        seed(
            target,
            "sidecars-response-two-forks",
            with_prefix(&[14], &sidecar_stream.into_inner()),
            Outcome::Deep,
        ),
        seed(
            target,
            "status-v2",
            with_prefix(&[1], &status_v2.to_ssz()),
            Outcome::Deep,
        ),
        seed(
            target,
            "metadata-v3",
            with_prefix(&[4], &metadata.to_ssz()),
            Outcome::Deep,
        ),
        seed(
            target,
            "blocks-by-range-request",
            with_prefix(&[5], &range.to_ssz()),
            Outcome::Deep,
        ),
        seed(
            target,
            "blocks-response-two-forks",
            with_prefix(&[13], &stream),
            Outcome::Deep,
        ),
        seed(
            target,
            "blocks-response-max-varint",
            overlong_length,
            Outcome::Shallow,
        ),
    ]
}

fn rpc_seeds() -> Vec<Seed> {
    let target = "rpc_parsers";
    let json = |value: &dyn erased::Json| value.to_json();
    let change = capella::SignedBLSToExecutionChange {
        message: capella::BLSToExecutionChange {
            validator_index: 4,
            from_bls_pubkey: BlsPubkey([0x11; 48]),
            to_execution_address: H160([0x22; 20]),
        },
        signature: BlsSignature([0x33; 96]),
    };
    let root = format!("0x{}", "ab".repeat(32));
    vec![
        seed(
            target,
            "voluntary-exit",
            with_prefix(&[5], &json(&voluntary_exit())),
            Outcome::Deep,
        ),
        seed(
            target,
            "bls-changes-array",
            with_prefix(&[0x80 | 9], &json(&vec![change])),
            Outcome::Deep,
        ),
        seed(
            target,
            "keystore-import",
            with_prefix(
                &[22],
                br#"{"keystores":["{\"version\":4}"],"passwords":["secret"]}"#,
            ),
            Outcome::Deep,
        ),
        seed(
            target,
            "gas-limit",
            with_prefix(&[27], br#"{"gas_limit":"30000000"}"#),
            Outcome::Deep,
        ),
        seed(
            target,
            "uint64-max",
            with_prefix(&[34], b"18446744073709551615"),
            Outcome::Deep,
        ),
        seed(
            target,
            "hex-root",
            with_prefix(&[33], root.as_bytes()),
            Outcome::Deep,
        ),
    ]
}

/// Serialization for the JSON seeds without naming each type's bound.
mod erased {
    pub trait Json {
        fn to_json(&self) -> Vec<u8>;
    }

    impl<T: serde::Serialize> Json for T {
        fn to_json(&self) -> Vec<u8> {
            serde_json::to_vec(self).expect("a container serializes")
        }
    }
}

fn stf_block_seeds() -> Vec<Seed> {
    let target = "stf_block_fuzz";
    let graffiti = [0u8; 32];
    // fork (bit 0: fulu), slot advance - 1, graffiti, number of edits, then
    // each edit's selector and bytes.
    let honest_attestation = [&[0, 1][..], &graffiti, &[1, 5, 0], &[0u8; 8]].concat();
    // One edit (a proposer or attester slashing) and its filler: the first
    // filler whose slashing the block applies, so the seed runs
    // `slash_validator`.
    let slashing = |op: u8| {
        (0..256)
            .map(|filler| [&[1, 9][..], &graffiti, &[1, op], &pseudo_random(filler, 64)].concat())
            .find(|bytes| ethlambda_fuzz::fuzz_stf_block_fuzz(bytes) == Outcome::Deep)
            .expect("some filler makes a valid slashing")
    };
    vec![
        seed(target, "electra-empty-block", vec![0, 3], Outcome::Deep),
        seed(target, "fulu-four-epochs", vec![1, 31], Outcome::Deep),
        // Slot 8 plus 21 crosses the fulu upgrade at epoch 3.
        seed(
            target,
            "electra-across-fulu-upgrade",
            vec![0, 20],
            Outcome::Deep,
        ),
        seed(
            target,
            "electra-honest-attestation",
            honest_attestation,
            Outcome::Deep,
        ),
        seed(target, "fulu-proposer-slashing", slashing(7), Outcome::Deep),
        seed(target, "fulu-attester-slashing", slashing(8), Outcome::Deep),
    ]
}

fn diff_seeds() -> Vec<Seed> {
    let target = "stf_forkchoice_diff";
    let part = |part: u8, seed_value: u64, len: usize| {
        let mut bytes = pseudo_random(seed_value, len);
        bytes[0] = (bytes[0] & 0xfe) | part;
        bytes
    };
    vec![
        seed(
            target,
            "participation-small",
            part(0, 1, 120),
            Outcome::Deep,
        ),
        seed(target, "participation-wide", part(0, 2, 600), Outcome::Deep),
        seed(
            target,
            "fork-choice-small-tree",
            part(1, 3, 120),
            Outcome::Deep,
        ),
        seed(
            target,
            "fork-choice-wide-tree",
            part(1, 4, 600),
            Outcome::Deep,
        ),
        seed(target, "empty", Vec::new(), Outcome::Deep),
    ]
}

#[test]
#[ignore = "rewrites fuzz/corpus; run with --ignored to regenerate"]
fn generate_seed_corpus() {
    select_preset();
    let seeds: Vec<Seed> = [
        ssz_seeds(),
        gossip_seeds(),
        reqresp_seeds(),
        rpc_seeds(),
        stf_block_seeds(),
        diff_seeds(),
    ]
    .into_iter()
    .flatten()
    .collect();

    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    for (target, _) in TARGETS {
        let dir = corpus.join(target);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).expect("remove the old corpus");
        }
        std::fs::create_dir_all(&dir).expect("create the corpus directory");
    }
    let mut total = 0;
    for seed in seeds {
        let (_, run) = TARGETS
            .into_iter()
            .find(|(name, _)| *name == seed.target)
            .expect("a known target");
        assert_eq!(
            run(&seed.bytes),
            seed.expected,
            "{}/{} does not reach its outcome",
            seed.target,
            seed.name
        );
        total += seed.bytes.len();
        std::fs::write(corpus.join(seed.target).join(seed.name), &seed.bytes)
            .expect("write the seed");
    }
    assert!(total < 64 * 1024, "the corpus is {total} bytes");
}
