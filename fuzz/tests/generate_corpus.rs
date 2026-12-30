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
    DataColumnSidecar, SignedBeaconBlock, altair, capella, deneb, electra, fulu, gloas, phase0,
    shared,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::fork_digest::compute_fork_digest;
use ethlambda_types::beacon::light_client::{
    self, GeneralizedIndex, LightClientBootstrap, LightClientFinalityUpdate, LightClientHeader,
    LightClientOptimisticUpdate, LightClientUpdate, floorlog2, push_update_chunk,
};
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{BlsPubkey, BlsSignature, Bytes32, H160, Root};
use futures::executor::block_on;
use futures::io::Cursor;
use libssz::SszEncode;

struct Seed {
    target: &'static str,
    name: String,
    bytes: Vec<u8>,
    expected: Outcome,
}

fn seed(target: &'static str, name: &str, bytes: Vec<u8>, expected: Outcome) -> Seed {
    seed_named(target, name.to_owned(), bytes, expected)
}

fn seed_named(target: &'static str, name: String, bytes: Vec<u8>, expected: Outcome) -> Seed {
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
                graffiti: Bytes32::repeat_byte(9),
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

/// The first bytes of an `ssz_roundtrip` input: the kind, and the fork of a
/// kind that depends on one.
fn ssz_kind(kind: u8, fork: Option<ForkName>) -> Vec<u8> {
    let fork = fork.map(|fork| {
        ForkName::ALL
            .iter()
            .position(|known| *known == fork)
            .expect("a beacon fork") as u8
    });
    [Some(kind), fork].into_iter().flatten().collect()
}

fn ssz_seeds() -> Vec<Seed> {
    let target = "ssz_roundtrip";
    let forked =
        |kind: u8, fork: ForkName, body: &[u8]| with_prefix(&ssz_kind(kind, Some(fork)), body);
    let phase0 = phase0_block(3).to_ssz();
    let electra_update = light_client_update(ForkName::Electra);
    let gloas_update = light_client_update(ForkName::Gloas);
    let capella_header = light_client_header(ForkName::Capella, 1).to_ssz();
    let mut bad_offset = capella_header.clone();
    // The header's one offset, of its execution payload header, after the
    // beacon header.
    bad_offset[112..116].copy_from_slice(&u32::MAX.to_le_bytes());
    let altair_bootstrap = light_client_bootstrap(ForkName::Altair).to_ssz();

    let digest = |fork: ForkName| {
        let epoch = u64::from(ssz_kind(0, Some(fork))[1]);
        compute_fork_digest(&every_fork_config(), Root::ZERO, epoch)
    };
    let response = |chunks: &[(ForkName, Vec<u8>)]| {
        let mut body = Vec::new();
        for (fork, update) in chunks {
            push_update_chunk(&mut body, digest(*fork), update).expect("an update fits a chunk");
        }
        with_prefix(&ssz_kind(37, None), &body)
    };
    let context_only = response(&[(ForkName::Altair, Vec::new())]);
    let too_many: Vec<(ForkName, Vec<u8>)> = vec![(ForkName::Altair, Vec::new()); 129];
    let lengths = |length: u64| with_prefix(&ssz_kind(37, None), &length.to_le_bytes());

    vec![
        seed(target, "empty", Vec::new(), Outcome::Shallow),
        seed(
            target,
            "phase0-block",
            forked(0, ForkName::Phase0, &phase0),
            Outcome::Deep,
        ),
        seed(
            target,
            "phase0-block-truncated",
            forked(0, ForkName::Phase0, &phase0[..phase0.len() - 5]),
            Outcome::Shallow,
        ),
        seed(
            target,
            "electra-block",
            forked(0, ForkName::Electra, &electra_block(41).to_ssz()),
            Outcome::Deep,
        ),
        seed(
            target,
            "voluntary-exit",
            with_prefix(&ssz_kind(13, None), &voluntary_exit().to_ssz()),
            Outcome::Deep,
        ),
        seed(
            target,
            "phase0-state",
            forked(
                1,
                ForkName::Phase0,
                &with_validators_at(ForkName::Phase0, 1).to_ssz(),
            ),
            Outcome::Deep,
        ),
        // A fulu state, with the later-fork fields (execution payload header,
        // electra's pending lists, fulu's proposer lookahead). Over 10 KB even
        // at the minimal preset, which is why the CI runs pass `-max_len`.
        seed(
            target,
            "fulu-state",
            forked(
                1,
                ForkName::Fulu,
                &with_validators_at(ForkName::Fulu, 1).to_ssz(),
            ),
            Outcome::Deep,
        ),
        seed(
            target,
            "light-client-header-fulu",
            forked(
                32,
                ForkName::Fulu,
                &light_client_header(ForkName::Fulu, 1).to_ssz(),
            ),
            Outcome::Deep,
        ),
        seed(
            target,
            "light-client-header-bad-offset",
            forked(32, ForkName::Capella, &bad_offset),
            Outcome::Shallow,
        ),
        seed(
            target,
            "light-client-bootstrap-altair",
            forked(33, ForkName::Altair, &altair_bootstrap),
            Outcome::Deep,
        ),
        // One node of the committee's branch short.
        seed(
            target,
            "light-client-bootstrap-short-branch",
            forked(
                33,
                ForkName::Altair,
                &altair_bootstrap[..altair_bootstrap.len() - 32],
            ),
            Outcome::Shallow,
        ),
        seed(
            target,
            "light-client-update-electra",
            forked(34, ForkName::Electra, &electra_update.to_ssz()),
            Outcome::Deep,
        ),
        seed(
            target,
            "light-client-update-gloas",
            forked(34, ForkName::Gloas, &gloas_update.to_ssz()),
            Outcome::Deep,
        ),
        // Electra's branches are shallower than gloas's, so its update is not
        // gloas's.
        seed(
            target,
            "light-client-update-wrong-schema",
            forked(34, ForkName::Gloas, &electra_update.to_ssz()),
            Outcome::Shallow,
        ),
        seed(
            target,
            "light-client-finality-update-deneb",
            forked(
                35,
                ForkName::Deneb,
                &LightClientFinalityUpdate::from(&light_client_update(ForkName::Deneb)).to_ssz(),
            ),
            Outcome::Deep,
        ),
        seed(
            target,
            "light-client-optimistic-update-bellatrix",
            forked(
                36,
                ForkName::Bellatrix,
                &LightClientOptimisticUpdate::from(&light_client_update(ForkName::Bellatrix))
                    .to_ssz(),
            ),
            Outcome::Deep,
        ),
        seed(
            target,
            "light-client-updates-two-forks",
            response(&[
                (
                    ForkName::Altair,
                    light_client_update(ForkName::Altair).to_ssz(),
                ),
                (ForkName::Gloas, gloas_update.to_ssz()),
            ]),
            Outcome::Deep,
        ),
        // The response of an empty range.
        seed(
            target,
            "light-client-updates-none",
            ssz_kind(37, None),
            Outcome::Shallow,
        ),
        seed(
            target,
            "light-client-updates-context-only",
            context_only.clone(),
            Outcome::Shallow,
        ),
        seed(
            target,
            "light-client-updates-trailing-byte",
            with_prefix(&context_only, &[0]),
            Outcome::Shallow,
        ),
        seed(
            target,
            "light-client-updates-zero-length",
            lengths(0),
            Outcome::Shallow,
        ),
        seed(
            target,
            "light-client-updates-max-length",
            lengths(u64::MAX),
            Outcome::Shallow,
        ),
        seed(
            target,
            "light-client-updates-129-chunks",
            response(&too_many),
            Outcome::Shallow,
        ),
    ]
}

/// A light client header of `fork`'s with every part of it set, down to an
/// execution payload's `extra_data`.
fn light_client_header(fork: ForkName, seed: u8) -> LightClientHeader {
    let beacon = shared::BeaconBlockHeader {
        slot: 41,
        proposer_index: 3,
        parent_root: Root::repeat_byte(seed),
        state_root: Root::repeat_byte(seed + 1),
        body_root: Root::repeat_byte(seed + 2),
    };
    let branch = |gindex: GeneralizedIndex| branch(gindex, seed + 3);
    let extra_data = || {
        b"light client"
            .to_vec()
            .try_into()
            .expect("at most 32 bytes")
    };
    match fork {
        ForkName::Altair => {
            LightClientHeader::Altair(light_client::altair::LightClientHeader { beacon })
        }
        ForkName::Bellatrix => {
            LightClientHeader::Bellatrix(light_client::altair::LightClientHeader { beacon })
        }
        ForkName::Capella => {
            let mut execution = capella::ExecutionPayloadHeader::empty();
            execution.block_hash = Root::repeat_byte(seed);
            execution.extra_data = extra_data();
            LightClientHeader::Capella(light_client::capella::LightClientHeader {
                beacon,
                execution,
                execution_branch: branch(light_client::EXECUTION_PAYLOAD_GINDEX)
                    .try_into()
                    .expect("as deep as its index"),
            })
        }
        ForkName::Deneb | ForkName::Electra | ForkName::Fulu => {
            let mut execution = deneb::ExecutionPayloadHeader::empty();
            execution.block_hash = Root::repeat_byte(seed);
            execution.extra_data = extra_data();
            execution.excess_blob_gas = 7;
            let header = light_client::deneb::LightClientHeader {
                beacon,
                execution,
                execution_branch: branch(light_client::EXECUTION_PAYLOAD_GINDEX)
                    .try_into()
                    .expect("as deep as its index"),
            };
            match fork {
                ForkName::Deneb => LightClientHeader::Deneb(header),
                ForkName::Electra => LightClientHeader::Electra(header),
                _ => LightClientHeader::Fulu(header),
            }
        }
        ForkName::Gloas => LightClientHeader::Gloas(light_client::gloas::LightClientHeader {
            beacon,
            execution_block_hash: Root::repeat_byte(seed),
            execution_branch: branch(light_client::EXECUTION_BLOCK_HASH_GINDEX_GLOAS)
                .try_into()
                .expect("as deep as its index"),
        }),
        ForkName::Heze => LightClientHeader::Heze(light_client::gloas::LightClientHeader {
            beacon,
            execution_block_hash: Root::repeat_byte(seed),
            execution_branch: branch(light_client::EXECUTION_BLOCK_HASH_GINDEX_GLOAS)
                .try_into()
                .expect("as deep as its index"),
        }),
        ForkName::Phase0 | ForkName::Pq | ForkName::Lean => {
            unreachable!("{fork} has no light client data")
        }
    }
}

/// As many nodes as a proof at `gindex` has, none of them zero.
fn branch(gindex: GeneralizedIndex, seed: u8) -> Vec<Root> {
    (0..floorlog2(gindex))
        .map(|level| Root::repeat_byte(seed + level as u8))
        .collect()
}

fn sync_committee(seed: u8) -> altair::SyncCommittee {
    let mut committee = altair::SyncCommittee::empty();
    committee.pubkeys[0] = BlsPubkey([seed; 48]);
    committee.aggregate_pubkey = BlsPubkey([seed + 1; 48]);
    committee
}

/// The current and next committee's and the finalized root's indices in
/// `fork`'s state.
fn state_gindices(fork: ForkName) -> [GeneralizedIndex; 3] {
    match light_client::schema(fork) {
        ForkName::Electra => [
            light_client::CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA,
            light_client::NEXT_SYNC_COMMITTEE_GINDEX_ELECTRA,
            light_client::FINALIZED_ROOT_GINDEX_ELECTRA,
        ],
        ForkName::Gloas => [
            light_client::CURRENT_SYNC_COMMITTEE_GINDEX_GLOAS,
            light_client::NEXT_SYNC_COMMITTEE_GINDEX_GLOAS,
            light_client::FINALIZED_ROOT_GINDEX_GLOAS,
        ],
        _ => [
            light_client::CURRENT_SYNC_COMMITTEE_GINDEX,
            light_client::NEXT_SYNC_COMMITTEE_GINDEX,
            light_client::FINALIZED_ROOT_GINDEX,
        ],
    }
}

fn light_client_bootstrap(fork: ForkName) -> LightClientBootstrap {
    let [current, _, _] = state_gindices(fork);
    LightClientBootstrap::new(
        light_client_header(fork, 1),
        sync_committee(2),
        branch(current, 3),
    )
    .expect("every part is of the fork's schema")
}

fn light_client_update(fork: ForkName) -> LightClientUpdate {
    let [_, next, finalized] = state_gindices(fork);
    let mut aggregate = altair::SyncAggregate::default();
    for seat in 0..22 {
        aggregate
            .sync_committee_bits
            .set(seat, true)
            .expect("a seat of the minimal committee");
    }
    aggregate.sync_committee_signature = BlsSignature([0x44; 96]);
    LightClientUpdate::new(
        light_client_header(fork, 1),
        Some((sync_committee(2), branch(next, 3))),
        Some((light_client_header(fork, 20), branch(finalized, 40))),
        aggregate,
        42,
    )
    .expect("every part is of the fork's schema")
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
    .into_iter()
    .chain(rewards_filter_seeds())
    .chain(parameter_seeds())
    .collect()
}

/// The validator filter of a rewards request: what it takes for everyone, for
/// a few validators, and for nothing at all.
fn rewards_filter_seeds() -> Vec<Seed> {
    let mixed = format!(r#"["7","0x{}","0"]"#, "ab".repeat(48));
    [
        ("rewards-filter-everyone", b"[]".to_vec(), Outcome::Deep),
        ("rewards-filter-null", b"null".to_vec(), Outcome::Shallow),
        ("rewards-filter-index", br#"["0"]"#.to_vec(), Outcome::Deep),
        (
            "rewards-filter-negative-index",
            br#"["-1"]"#.to_vec(),
            Outcome::Shallow,
        ),
        (
            "rewards-filter-signed-index",
            br#"["+1"]"#.to_vec(),
            Outcome::Shallow,
        ),
        (
            "rewards-filter-max-index",
            br#"["18446744073709551615"]"#.to_vec(),
            Outcome::Deep,
        ),
        (
            "rewards-filter-index-past-max",
            br#"["18446744073709551616"]"#.to_vec(),
            Outcome::Shallow,
        ),
        (
            "rewards-filter-leading-zeros",
            br#"["007"]"#.to_vec(),
            Outcome::Deep,
        ),
        (
            "rewards-filter-empty-key",
            br#"["0x"]"#.to_vec(),
            Outcome::Shallow,
        ),
        ("rewards-filter-number", b"[0]".to_vec(), Outcome::Shallow),
        (
            "rewards-filter-repeated",
            br#"["1","1"]"#.to_vec(),
            Outcome::Shallow,
        ),
        ("rewards-filter-mixed", mixed.into_bytes(), Outcome::Deep),
        (
            "rewards-filter-arabic-digits",
            "[\"\u{0663}\"]".as_bytes().to_vec(),
            Outcome::Shallow,
        ),
        (
            "rewards-filter-malformed-utf8",
            b"[\"\xff\"]".to_vec(),
            Outcome::Shallow,
        ),
        // ASCII whitespace that is not JSON's: refused, never a blank body.
        (
            "rewards-filter-form-feed",
            b"\x0c".to_vec(),
            Outcome::Shallow,
        ),
        (
            "rewards-filter-vertical-tab",
            b"\x0b".to_vec(),
            Outcome::Shallow,
        ),
    ]
    .into_iter()
    .map(|(name, body, expected)| seed("rpc_parsers", name, with_prefix(&[35], &body), expected))
    .collect()
}

/// The strict integers, the light client updates query, and the headers a
/// response and a request body are negotiated with.
fn parameter_seeds() -> Vec<Seed> {
    [
        (
            36,
            "strict-u64-max",
            b"18446744073709551615".as_slice(),
            Outcome::Deep,
        ),
        (
            36,
            "strict-u64-past-max",
            b"18446744073709551616".as_slice(),
            Outcome::Shallow,
        ),
        (36, "strict-u64-signed", b"+1".as_slice(), Outcome::Shallow),
        (
            37,
            "updates-query",
            b"start_period=3&count=128".as_slice(),
            Outcome::Deep,
        ),
        (
            37,
            "updates-query-percent-encoded",
            b"start%5Fperiod=%33&count=1".as_slice(),
            Outcome::Deep,
        ),
        (
            37,
            "updates-query-repeated",
            b"start_period=1&start_period=2&count=3".as_slice(),
            Outcome::Shallow,
        ),
        (
            37,
            "updates-query-empty-count",
            b"start_period=1&count=".as_slice(),
            Outcome::Shallow,
        ),
        (
            38,
            "accept-ssz",
            b"application/octet-stream".as_slice(),
            Outcome::Deep,
        ),
        (
            38,
            "accept-two-lines",
            b"application/json;q=0\napplication/octet-stream;q=0.5".as_slice(),
            Outcome::Deep,
        ),
        (
            38,
            "accept-neither",
            b"text/html".as_slice(),
            Outcome::Shallow,
        ),
        (
            38,
            "accept-unreadable",
            b"application/json\xff".as_slice(),
            Outcome::Shallow,
        ),
        (
            39,
            "content-type-json-with-charset",
            b"Application/JSON; charset=utf-8".as_slice(),
            Outcome::Deep,
        ),
        (
            39,
            "content-type-ssz",
            b"application/octet-stream".as_slice(),
            Outcome::Shallow,
        ),
    ]
    .into_iter()
    .map(|(parser, name, body, expected)| {
        seed("rpc_parsers", name, with_prefix(&[parser], body), expected)
    })
    .collect()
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

/// `prefix` in front of filler bytes, for a target that turns its input into
/// choices.
fn filled(prefix: &[u8], seed_value: u64, len: usize) -> Vec<u8> {
    with_prefix(prefix, &pseudo_random(seed_value, len))
}

fn proof_seeds() -> Vec<Seed> {
    let target = "light_client_proofs";
    // The part (a state, a header, a bootstrap) and the fork: altair,
    // bellatrix, capella, deneb, electra, fulu, gloas.
    [
        ("state-altair", [0, 0]),
        ("state-electra", [0, 4]),
        ("state-gloas", [0, 6]),
        ("header-bellatrix", [1, 1]),
        ("header-capella", [1, 2]),
        ("header-deneb", [1, 3]),
        ("header-gloas", [1, 6]),
        ("bootstrap-altair", [2, 0]),
        ("bootstrap-fulu", [2, 5]),
        ("bootstrap-gloas", [2, 6]),
    ]
    .into_iter()
    .zip(1..)
    .map(|((name, prefix), filler)| seed(target, name, filled(&prefix, filler, 400), Outcome::Deep))
    .collect()
}

fn ranking_seeds() -> Vec<Seed> {
    let target = "light_client_ranking";
    // A collected tree in which a reorg leaves a period a worse best update
    // than it had: the first filler that does.
    let reorg = |fork: u8| {
        (0..)
            .map(|filler| filled(&[1, fork], filler, 120))
            .find(|bytes| ethlambda_fuzz::fuzz_light_client_ranking(bytes) == Outcome::Deep)
            .expect("some tree has such a reorg")
    };
    vec![
        seed(target, "empty", Vec::new(), Outcome::Deep),
        seed(target, "ranking", filled(&[0], 1, 200), Outcome::Deep),
        seed(target, "ranking-more", filled(&[0], 2, 200), Outcome::Deep),
        seed(target, "reorg-altair", reorg(0), Outcome::Deep),
        seed(target, "reorg-gloas", reorg(1), Outcome::Deep),
    ]
}

fn reward_seeds() -> Vec<Seed> {
    let target = "rewards_diff";
    let names = [
        "phase0",
        "altair",
        "bellatrix",
        "capella",
        "deneb",
        "electra",
        "fulu",
        "gloas",
    ];
    // The fork, then the part: an epoch or a block.
    let epochs = (0u8..).zip(names).map(|(fork, name)| {
        seed_named(
            target,
            format!("epoch-{name}"),
            filled(&[fork, 0], u64::from(fork) + 1, 600),
            Outcome::Deep,
        )
    });
    // Altair's is the first of its fork, on a phase0 parent.
    let blocks = (1u8..).zip(&names[1..]).map(|(fork, name)| {
        let first_of_its_fork = u8::from(fork != 1) * 99;
        seed_named(
            target,
            format!("block-{name}"),
            filled(&[fork, 1, first_of_its_fork], u64::from(fork) + 20, 400),
            Outcome::Deep,
        )
    });
    epochs
        .chain(blocks)
        .chain([seed(
            target,
            "block-phase0-refused",
            vec![0, 1],
            Outcome::Shallow,
        )])
        .collect()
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
        proof_seeds(),
        ranking_seeds(),
        reward_seeds(),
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
        std::fs::write(corpus.join(seed.target).join(&seed.name), &seed.bytes)
            .expect("write the seed");
    }
    assert!(total < 64 * 1024, "the corpus is {total} bytes");
}
