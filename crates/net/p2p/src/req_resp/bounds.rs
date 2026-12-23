//! How many bytes each request and response payload may decompress to.
//!
//! A payload says its length before its snappy frames, and phase0's
//! `p2p-interface.md` ("Encoding strategies") has the reader check that length
//! against the size bounds of the payload's SSZ type, or `MAX_PAYLOAD_SIZE`
//! when that is lower, before it reads the frames. Without the type's bounds a
//! peer can have ten megabytes decompressed in place of an eight-byte `Ping`,
//! and only then refused by the SSZ decoder.
//!
//! Every bound here is the smallest and the largest encoding of its type,
//! computed from the type's layout and the constants that limit its lists. The
//! reader ([`decode_payload_within`]) applies `MAX_PAYLOAD_SIZE` on top, so a
//! type with no lower limit of its own names that.
//!
//! [`decode_payload_within`]: super::encoding::decode_payload_within

use std::ops::RangeInclusive;

use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::constants::XMSS_SIGNATURE_SIZE;
use ethlambda_types::beacon::containers::{
    altair, bellatrix, capella, deneb, electra, gloas, heze, phase0, pq, shared,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{ADDRESS_SIZE, BLS_SIGNATURE_SIZE};
use libssz::SszEncode;

use super::encoding::MAX_PAYLOAD_SIZE;
use crate::beacon::messages::{
    BeaconBlocksByRangeRequest, ExecutionPayloadEnvelopesByRangeRequest, Goodbye, MetaDataV1,
    MetaDataV2, MetaDataV3, MetaDataV4, Ping, StatusV1, StatusV2,
};
use crate::beacon::protocols::{
    self, MAX_REQUEST_BLOCKS, MAX_REQUEST_BLOCKS_DENEB, MAX_REQUEST_PAYLOADS,
};
use crate::beacon::size_bounds::{self, PresetSizes};
use crate::lean::messages::{LeanBlocksByRangeRequest, Status as LeanStatus};
use crate::lean::protocols as lean_protocols;

/// The fewest and the most bytes a payload may decompress to.
pub(crate) type SizeBounds = RangeInclusive<usize>;

/// `BYTES_PER_LENGTH_OFFSET`: the offset a container holds for each of its
/// variable-size fields, and a list for each of its variable-size items.
const OFFSET: usize = 4;

/// A `uint64`: `Slot`, `ValidatorIndex`, `ColumnIndex`, a count.
const UINT64: usize = 8;

/// A `Root`, or any other `Bytes32`.
const ROOT: usize = 32;

/// A `SignedBeaconBlock` without its body and its signature
/// ([`signature_size`]), the same at every fork: the offset to `message`, then
/// `slot`, `proposer_index`, `parent_root`, `state_root` and the offset to
/// `body`.
const SIGNED_BLOCK_AROUND_BODY: usize = OFFSET + 2 * UINT64 + 2 * ROOT + OFFSET;

/// The signature on a block or an envelope of `fork`: leanXMSS's from PQ on,
/// BLS's before.
fn signature_size(fork: ForkName) -> usize {
    if fork >= ForkName::Pq {
        XMSS_SIGNATURE_SIZE
    } else {
        BLS_SIGNATURE_SIZE
    }
}

/// Gloas's `ExecutionPayload` with every list empty: six 32-byte fields
/// (`parent_hash`, `state_root`, `receipts_root`, `prev_randao`,
/// `base_fee_per_gas`, `block_hash`), `fee_recipient`, `logs_bloom`, seven
/// `uint64`s (`block_number`, `gas_limit`, `gas_used`, `timestamp`,
/// `blob_gas_used`, `excess_blob_gas`, `slot_number`) and four offsets
/// (`extra_data`, `transactions`, `withdrawals`, `block_access_list`).
const EMPTY_GLOAS_PAYLOAD: usize =
    6 * ROOT + ADDRESS_SIZE + preset::BYTES_PER_LOGS_BLOOM + 7 * UINT64 + 4 * OFFSET;

/// A fixed-size container, whose one encoding length is both bounds.
fn exactly<T: SszEncode>() -> SizeBounds {
    debug_assert!(T::is_fixed_size());
    let size = T::fixed_size();
    size..=size
}

/// A list of at most `limit` items of at most `item` bytes each. It may be
/// empty, and an empty list encodes to nothing.
fn list(limit: u64, item: usize) -> SizeBounds {
    0..=limit as usize * item
}

/// The most roots a `beacon_blocks_by_root/2` request may name at `fork`:
/// `MAX_REQUEST_BLOCKS` until deneb lowered the list's limit to
/// `MAX_REQUEST_BLOCKS_DENEB`.
fn blocks_by_root_limit(fork: ForkName) -> u64 {
    if fork < ForkName::Deneb {
        MAX_REQUEST_BLOCKS
    } else {
        MAX_REQUEST_BLOCKS_DENEB
    }
}

/// The bounds of the request body on `protocol`, of either chain, while the
/// beacon chain is at `fork` (`None` on a lean node).
///
/// `None` for an id neither chain has, for the metadata protocols, whose
/// request has no body to bound, and for `beacon_blocks_by_root/2` with no
/// fork, since its limit is the fork's.
pub(super) fn request(protocol: &str, fork: Option<ForkName>) -> Option<SizeBounds> {
    // `List[ColumnIndex, NUMBER_OF_COLUMNS]`, which both column requests hold.
    let every_column = UINT64 * preset::NUMBER_OF_COLUMNS;
    let bounds = match protocol {
        lean_protocols::STATUS_V1 => exactly::<LeanStatus>(),
        // A container around the list of roots, so its offset is always there.
        lean_protocols::BLOCKS_BY_ROOT_V1 => {
            OFFSET..=OFFSET + lean_protocols::MAX_REQUEST_BLOCKS as usize * ROOT
        }
        lean_protocols::BLOCKS_BY_RANGE_V1 => exactly::<LeanBlocksByRangeRequest>(),

        protocols::STATUS_V1 => exactly::<StatusV1>(),
        protocols::STATUS_V2 => exactly::<StatusV2>(),
        protocols::PING_V1 => exactly::<Ping>(),
        protocols::GOODBYE_V1 => exactly::<Goodbye>(),
        protocols::BLOCKS_BY_RANGE_V2 => exactly::<BeaconBlocksByRangeRequest>(),
        protocols::BLOCKS_BY_ROOT_V2 => list(blocks_by_root_limit(fork?), ROOT),
        // `start_slot`, `count` and the offset to `columns`, then the columns.
        protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1 => {
            let fixed = 2 * UINT64 + OFFSET;
            fixed..=fixed + every_column
        }
        // Each identifier is variable-size, so the list holds an offset to it,
        // then `block_root`, the offset to `columns` and the columns.
        protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1 => list(
            MAX_REQUEST_BLOCKS_DENEB,
            OFFSET + ROOT + OFFSET + every_column,
        ),
        protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1 => {
            exactly::<ExecutionPayloadEnvelopesByRangeRequest>()
        }
        protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1 => list(MAX_REQUEST_PAYLOADS, ROOT),
        _ => return None,
    };
    Some(bounds)
}

/// The bounds of the success payload on a `protocol` that answers with one
/// chunk, of either chain. `None` for any other id.
pub(super) fn single_chunk_response(protocol: &str) -> Option<SizeBounds> {
    let bounds = match protocol {
        lean_protocols::STATUS_V1 => exactly::<LeanStatus>(),
        protocols::STATUS_V1 => exactly::<StatusV1>(),
        protocols::STATUS_V2 => exactly::<StatusV2>(),
        protocols::PING_V1 => exactly::<Ping>(),
        protocols::GOODBYE_V1 => exactly::<Goodbye>(),
        protocols::METADATA_V1 => exactly::<MetaDataV1>(),
        protocols::METADATA_V2 => exactly::<MetaDataV2>(),
        protocols::METADATA_V3 => exactly::<MetaDataV3>(),
        protocols::METADATA_V4 => exactly::<MetaDataV4>(),
        _ => return None,
    };
    Some(bounds)
}

/// The bounds of a `SignedBeaconBlock` at `fork`, or `None` for lean, which is
/// no beacon fork.
///
/// The smallest block has every list empty. Through altair each list's limit
/// is low enough to bound the block on its own; from bellatrix on a block
/// carries transactions, whose limits are far past `MAX_PAYLOAD_SIZE`, and
/// from gloas on a transaction and the deposit requests have none.
pub(crate) fn block(fork: ForkName) -> Option<SizeBounds> {
    let empty_body = match fork {
        ForkName::Phase0 => phase0::BeaconBlockBody::default().encoded_len(),
        ForkName::Altair => altair::BeaconBlockBody::default().encoded_len(),
        ForkName::Bellatrix => bellatrix::BeaconBlockBody::empty().encoded_len(),
        ForkName::Capella => capella::BeaconBlockBody::empty().encoded_len(),
        ForkName::Deneb => deneb::BeaconBlockBody::empty().encoded_len(),
        ForkName::Electra | ForkName::Fulu => electra::BeaconBlockBody::empty().encoded_len(),
        ForkName::Gloas => gloas::BeaconBlockBody::empty().encoded_len(),
        ForkName::Heze => heze::BeaconBlockBody::empty().encoded_len(),
        ForkName::Pq => pq::BeaconBlockBody::empty().encoded_len(),
        ForkName::Lean => return None,
    };
    let smallest = SIGNED_BLOCK_AROUND_BODY + signature_size(fork) + empty_body;
    let largest = if fork <= ForkName::Altair {
        smallest + every_phase0_operation(fork)
    } else {
        MAX_PAYLOAD_SIZE
    };
    Some(smallest..=largest)
}

/// The most bytes the operations of a phase0 or altair block may take: each of
/// its five lists at its limit, every item at its largest.
fn every_phase0_operation(fork: ForkName) -> usize {
    let sizes = PresetSizes::active();
    preset::MAX_PROPOSER_SLASHINGS * size_bounds::PROPOSER_SLASHING_SIZE
        + preset::MAX_ATTESTER_SLASHINGS * (OFFSET + sizes.attester_slashing(fork))
        + preset::MAX_ATTESTATIONS * (OFFSET + sizes.attestation(fork))
        + preset::MAX_DEPOSITS * shared::Deposit::fixed_size()
        + preset::MAX_VOLUNTARY_EXITS * size_bounds::SIGNED_VOLUNTARY_EXIT_SIZE
}

/// The bounds of a fulu `DataColumnSidecar` under `config`: `index`, three
/// offsets, the signed block header and the inclusion proof with no cell, up to
/// [`size_bounds::max_fulu_data_column_sidecar_size`].
pub(crate) fn fulu_data_column_sidecar(config: &Config) -> SizeBounds {
    let empty = UINT64
        + 3 * OFFSET
        + shared::SignedBeaconBlockHeader::fixed_size()
        + preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH * ROOT;
    empty..=size_bounds::max_fulu_data_column_sidecar_size(config)
}

/// The bounds of a gloas `DataColumnSidecar` under `config`: one with no cell,
/// up to [`size_bounds::max_data_column_sidecar_size`], which the blob
/// schedule puts far below what its lists' own limits allow.
pub(crate) fn gloas_data_column_sidecar(config: &Config) -> SizeBounds {
    gloas::DataColumnSidecar::default().encoded_len()
        ..=size_bounds::max_data_column_sidecar_size(config)
}

/// The bounds of `fork`'s `SignedExecutionPayloadEnvelope`: the offset to
/// `message` and the signature, then the offsets to `payload` and
/// `execution_requests`, `builder_index`, `beacon_block_root` and
/// `parent_beacon_block_root`, with every list of the payload and the requests
/// empty. Its transactions have no limit but `MAX_PAYLOAD_SIZE`. Heze carries
/// gloas's payload, and requests with two more lists (EIP-8483), so its empty
/// envelope is longer, and PQ's own requests and signature change it again; the
/// caller has checked `fork` carries envelopes.
pub(crate) fn execution_payload_envelope(fork: ForkName) -> SizeBounds {
    let message = 2 * OFFSET + UINT64 + 2 * ROOT;
    let empty_requests = if fork >= ForkName::Pq {
        pq::ExecutionRequests::default().encoded_len()
    } else if fork >= ForkName::Heze {
        heze::ExecutionRequests::default().encoded_len()
    } else {
        gloas::ExecutionRequests::default().encoded_len()
    };
    let empty = OFFSET + signature_size(fork) + message + EMPTY_GLOAS_PAYLOAD + empty_requests;
    empty..=MAX_PAYLOAD_SIZE
}

/// The blocks the bounds are checked against, shared with the codec's tests.
#[cfg(test)]
pub(crate) mod test_support {
    use ethlambda_types::beacon::containers::SignedBeaconBlock;
    use ethlambda_types::beacon::primitives::{Root, Slot};

    use super::*;

    /// Every request with a body, of either chain, and the fewest and the most
    /// bytes it may take from deneb on. Only `beacon_blocks_by_root/2`'s differ
    /// before deneb, where its list holds 1,024 roots rather than 128.
    pub(crate) const REQUEST_SIZES: [(&str, usize, usize); 13] = [
        (lean_protocols::STATUS_V1, 80, 80),
        (lean_protocols::BLOCKS_BY_ROOT_V1, 4, 32_772),
        (lean_protocols::BLOCKS_BY_RANGE_V1, 16, 16),
        (protocols::STATUS_V1, 84, 84),
        (protocols::STATUS_V2, 92, 92),
        (protocols::PING_V1, 8, 8),
        (protocols::GOODBYE_V1, 8, 8),
        (protocols::BLOCKS_BY_RANGE_V2, 24, 24),
        (protocols::BLOCKS_BY_ROOT_V2, 0, 4_096),
        (protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1, 20, 1_044),
        (protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1, 0, 136_192),
        (protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1, 16, 16),
        (protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1, 0, 4_096),
    ];

    /// Every protocol answered with one chunk, of either chain, and the bytes
    /// its success payload takes.
    pub(crate) const SINGLE_CHUNK_RESPONSE_SIZES: [(&str, usize); 9] = [
        (lean_protocols::STATUS_V1, 80),
        (protocols::STATUS_V1, 84),
        (protocols::STATUS_V2, 92),
        (protocols::PING_V1, 8),
        (protocols::GOODBYE_V1, 8),
        (protocols::METADATA_V1, 16),
        (protocols::METADATA_V2, 17),
        (protocols::METADATA_V3, 25),
        (protocols::METADATA_V4, 24),
    ];

    /// `$fork`'s block at `$slot` around `$body`.
    macro_rules! signed_block {
        ($fork:ident, $module:ident, $slot:expr, $body:expr) => {
            SignedBeaconBlock::$fork($module::SignedBeaconBlock {
                message: $module::BeaconBlock {
                    slot: $slot,
                    proposer_index: 0,
                    parent_root: Root::ZERO,
                    state_root: Root::ZERO,
                    body: $body,
                },
                signature: Default::default(),
            })
        };
    }

    /// `fork`'s smallest block: every list empty.
    pub(crate) fn smallest_block(fork: ForkName, slot: Slot) -> SignedBeaconBlock {
        match fork {
            ForkName::Phase0 => signed_block!(Phase0, phase0, slot, Default::default()),
            ForkName::Altair => signed_block!(Altair, altair, slot, Default::default()),
            ForkName::Bellatrix => {
                signed_block!(
                    Bellatrix,
                    bellatrix,
                    slot,
                    bellatrix::BeaconBlockBody::empty()
                )
            }
            ForkName::Capella => {
                signed_block!(Capella, capella, slot, capella::BeaconBlockBody::empty())
            }
            ForkName::Deneb => signed_block!(Deneb, deneb, slot, deneb::BeaconBlockBody::empty()),
            ForkName::Electra => {
                signed_block!(Electra, electra, slot, electra::BeaconBlockBody::empty())
            }
            ForkName::Fulu => signed_block!(Fulu, electra, slot, electra::BeaconBlockBody::empty()),
            ForkName::Gloas => signed_block!(Gloas, gloas, slot, gloas::BeaconBlockBody::empty()),
            ForkName::Heze => signed_block!(Heze, heze, slot, heze::BeaconBlockBody::empty()),
            ForkName::Pq => SignedBeaconBlock::Pq(Box::new(pq::SignedBeaconBlock {
                message: pq::BeaconBlock {
                    slot,
                    ..Default::default()
                },
                signature: Default::default(),
            })),
            ForkName::Lean => panic!("lean is no beacon fork"),
        }
    }

    /// Phase0's and altair's largest block: every list at its limit, every
    /// item at its largest.
    pub(crate) fn largest_block(fork: ForkName, slot: Slot) -> SignedBeaconBlock {
        let committee = PresetSizes::active().max_validators_per_committee;
        let attestation = phase0::Attestation {
            aggregation_bits: phase0::AggregationBits::with_length(committee)
                .expect("one committee's bits"),
            data: Default::default(),
            signature: Default::default(),
        };
        let indexed = phase0::IndexedAttestation {
            attesting_indices: vec![0; committee].try_into().expect("one committee"),
            data: Default::default(),
            signature: Default::default(),
        };
        let slashing = phase0::AttesterSlashing {
            attestation_1: indexed.clone(),
            attestation_2: indexed,
        };
        let body = phase0::BeaconBlockBody {
            proposer_slashings: vec![Default::default(); preset::MAX_PROPOSER_SLASHINGS]
                .try_into()
                .expect("at the limit"),
            attester_slashings: vec![slashing; preset::MAX_ATTESTER_SLASHINGS]
                .try_into()
                .expect("at the limit"),
            attestations: vec![attestation; preset::MAX_ATTESTATIONS]
                .try_into()
                .expect("at the limit"),
            deposits: vec![deposit(); preset::MAX_DEPOSITS]
                .try_into()
                .expect("at the limit"),
            voluntary_exits: vec![Default::default(); preset::MAX_VOLUNTARY_EXITS]
                .try_into()
                .expect("at the limit"),
            ..Default::default()
        };
        match fork {
            ForkName::Phase0 => signed_block!(Phase0, phase0, slot, body),
            ForkName::Altair => {
                let body = altair::BeaconBlockBody {
                    proposer_slashings: body.proposer_slashings,
                    attester_slashings: body.attester_slashings,
                    attestations: body.attestations,
                    deposits: body.deposits,
                    voluntary_exits: body.voluntary_exits,
                    ..Default::default()
                };
                signed_block!(Altair, altair, slot, body)
            }
            other => panic!("{other} blocks have no largest one within MAX_PAYLOAD_SIZE"),
        }
    }

    fn deposit() -> shared::Deposit {
        let branch = ethlambda_types::beacon::constants::DEPOSIT_CONTRACT_TREE_DEPTH + 1;
        shared::Deposit {
            proof: vec![Root::ZERO; branch].try_into().expect("a full branch"),
            data: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::containers::fulu::{self, Cell};
    use ethlambda_types::beacon::containers::fulu::{ColumnIndices, DataColumnsByRootIdentifier};
    use ethlambda_types::beacon::primitives::{KZG_POINT_SIZE, KzgCommitment, KzgProof, Root};
    use ethlambda_types::primitives::H256;

    use super::test_support::{
        REQUEST_SIZES, SINGLE_CHUNK_RESPONSE_SIZES, largest_block, smallest_block,
    };
    use super::*;
    use crate::beacon::encoding::test_support::{envelope, heze_envelope, pq_envelope};
    use crate::beacon::messages::{
        DataColumnsByRangeRequest, DataColumnsByRootIdentifiers, ExecutionPayloadEnvelopeRoots,
    };
    use crate::lean::messages::{BlocksByRootRequest, RequestedBlockRoots};

    fn every_column() -> ColumnIndices {
        ColumnIndices::try_from(vec![0; preset::NUMBER_OF_COLUMNS]).expect("every column")
    }

    /// Each bound as a number, and the lengths of the smallest and the largest
    /// request its type holds. A fixed-size request has one length, which
    /// `exactly` takes from the type itself.
    #[test]
    fn the_request_bounds_are_the_smallest_and_largest_requests() {
        let deneb = Some(ForkName::Deneb);
        for (protocol, smallest, largest) in REQUEST_SIZES {
            let bounds = request(protocol, deneb);
            assert_eq!(bounds, Some(smallest..=largest), "{protocol}");
        }

        let beacon_roots = |count: u64| {
            let roots = vec![H256::ZERO; count as usize];
            RequestedBlockRoots::try_from(roots)
                .expect("within the limit")
                .to_ssz()
                .len()
        };
        for (fork, limit) in [
            (ForkName::Capella, MAX_REQUEST_BLOCKS),
            (ForkName::Deneb, MAX_REQUEST_BLOCKS_DENEB),
        ] {
            let bounds = beacon_roots(0)..=beacon_roots(limit);
            let by_root = request(protocols::BLOCKS_BY_ROOT_V2, Some(fork));
            assert_eq!(by_root, Some(bounds), "{fork}");
        }

        let lean_roots = |count: u64| {
            let roots = vec![H256::ZERO; count as usize];
            BlocksByRootRequest {
                roots: roots.try_into().expect("within the limit"),
            }
            .to_ssz()
            .len()
        };
        let by_range = |columns: ColumnIndices| {
            DataColumnsByRangeRequest {
                start_slot: 0,
                count: 0,
                columns,
            }
            .to_ssz()
            .len()
        };
        let by_root = |count: usize| {
            let identifier = DataColumnsByRootIdentifier {
                block_root: Root::ZERO,
                columns: every_column(),
            };
            DataColumnsByRootIdentifiers::try_from(vec![identifier; count])
                .expect("within the limit")
                .to_ssz()
                .len()
        };
        let envelope_roots = |count: usize| {
            ExecutionPayloadEnvelopeRoots::try_from(vec![Root::ZERO; count])
                .expect("within the limit")
                .to_ssz()
                .len()
        };
        for (protocol, smallest, largest) in [
            (
                lean_protocols::BLOCKS_BY_ROOT_V1,
                lean_roots(0),
                lean_roots(lean_protocols::MAX_REQUEST_BLOCKS),
            ),
            (
                protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1,
                by_range(ColumnIndices::default()),
                by_range(every_column()),
            ),
            (
                protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1,
                by_root(0),
                by_root(MAX_REQUEST_BLOCKS_DENEB as usize),
            ),
            (
                protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1,
                envelope_roots(0),
                envelope_roots(MAX_REQUEST_PAYLOADS as usize),
            ),
        ] {
            let bounds = request(protocol, deneb);
            assert_eq!(bounds, Some(smallest..=largest), "{protocol}");
        }
    }

    /// `beacon_blocks_by_root/2`'s list holds 1,024 roots until deneb and 128
    /// from it, and has no bounds on a node with no beacon fork. No other
    /// request's bounds depend on the fork.
    #[test]
    fn only_the_by_root_request_bounds_follow_the_fork() {
        for fork in ForkName::ALL {
            let roots = if fork < ForkName::Deneb { 1_024 } else { 128 };
            let by_root = request(protocols::BLOCKS_BY_ROOT_V2, Some(fork));
            assert_eq!(by_root, Some(0..=roots * ROOT), "{fork}");
        }
        assert_eq!(request(protocols::BLOCKS_BY_ROOT_V2, None), None);

        let forks = ForkName::ALL.map(Some).into_iter().chain([None]);
        for fork in forks {
            for (protocol, smallest, largest) in REQUEST_SIZES {
                if protocol == protocols::BLOCKS_BY_ROOT_V2 {
                    continue;
                }
                let bounds = request(protocol, fork);
                assert_eq!(bounds, Some(smallest..=largest), "{protocol}, {fork:?}");
            }
        }
    }

    #[test]
    fn the_single_chunk_response_bounds_are_the_lengths_of_their_types() {
        for (protocol, size) in SINGLE_CHUNK_RESPONSE_SIZES {
            assert_eq!(
                single_chunk_response(protocol),
                Some(size..=size),
                "{protocol}"
            );
        }
    }

    /// A protocol this node registers with no request bounds would have every
    /// request on it refused as unknown. Only metadata's has no body.
    #[test]
    fn every_registered_request_with_a_body_has_bounds() {
        for fork in ForkName::ALL.map(Some) {
            for (protocol, _) in protocols::registrations() {
                let bodiless = matches!(
                    protocol.as_ref(),
                    protocols::METADATA_V1
                        | protocols::METADATA_V2
                        | protocols::METADATA_V3
                        | protocols::METADATA_V4
                );
                let unbounded = request(protocol.as_ref(), fork).is_none();
                assert_eq!(unbounded, bodiless, "{protocol}, {fork:?}");
            }
            let unknown = "/eth2/beacon_chain/req/unknown/1/ssz_snappy";
            assert_eq!(request(unknown, fork), None);
        }
    }

    #[test]
    fn the_block_bounds_are_the_smallest_and_largest_blocks() {
        for fork in ForkName::ALL {
            let largest = match fork {
                ForkName::Phase0 | ForkName::Altair => largest_block(fork, 0).to_ssz().len(),
                _ => MAX_PAYLOAD_SIZE,
            };
            assert_eq!(
                block(fork),
                Some(smallest_block(fork, 0).to_ssz().len()..=largest),
                "{fork}"
            );
            assert!(largest <= MAX_PAYLOAD_SIZE, "{fork}");
        }
        assert_eq!(block(ForkName::Lean), None);
    }

    #[test]
    fn the_envelope_bound_starts_at_the_envelope_with_every_list_empty() {
        let empty = envelope(Root::ZERO, 0, Root::ZERO).to_ssz().len();
        let bounds = execution_payload_envelope(ForkName::Gloas);
        assert_eq!(bounds, empty..=MAX_PAYLOAD_SIZE);
        let empty = heze_envelope(Root::ZERO, 0, Root::ZERO).to_ssz().len();
        let bounds = execution_payload_envelope(ForkName::Heze);
        assert_eq!(bounds, empty..=MAX_PAYLOAD_SIZE);
        let empty = pq_envelope(Root::ZERO, 0, Root::ZERO).to_ssz().len();
        let bounds = execution_payload_envelope(ForkName::Pq);
        assert_eq!(bounds, empty..=MAX_PAYLOAD_SIZE);
    }

    #[test]
    fn the_column_bounds_are_the_sidecars_of_no_blob_and_of_the_most_scheduled() {
        let config = Config::mainnet();
        let most = config
            .blob_schedule
            .iter()
            .map(|entry| entry.max_blobs_per_block)
            .fold(config.max_blobs_per_block_electra, u64::max) as usize;
        let cell = Cell::try_from(vec![0; preset::BYTES_PER_CELL]).expect("one cell's bytes");
        let fulu = |blobs: usize| {
            fulu::DataColumnSidecar {
                index: 0,
                column: vec![cell.clone(); blobs].try_into().expect("within limit"),
                kzg_commitments: vec![KzgCommitment([0; KZG_POINT_SIZE]); blobs]
                    .try_into()
                    .expect("within limit"),
                kzg_proofs: vec![KzgProof([0; KZG_POINT_SIZE]); blobs]
                    .try_into()
                    .expect("within limit"),
                signed_block_header: Default::default(),
                kzg_commitments_inclusion_proof: vec![
                    Root::ZERO;
                    preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
                ]
                .try_into()
                .expect("exactly the required depth"),
            }
            .to_ssz()
            .len()
        };
        let gloas = |blobs: usize| {
            gloas::DataColumnSidecar {
                column: vec![cell.clone(); blobs].try_into().expect("within limit"),
                kzg_proofs: vec![KzgProof([0; KZG_POINT_SIZE]); blobs]
                    .try_into()
                    .expect("within limit"),
                ..Default::default()
            }
            .to_ssz()
            .len()
        };
        assert_eq!(fulu_data_column_sidecar(&config), fulu(0)..=fulu(most));
        assert_eq!(gloas_data_column_sidecar(&config), gloas(0)..=gloas(most));
    }
}
