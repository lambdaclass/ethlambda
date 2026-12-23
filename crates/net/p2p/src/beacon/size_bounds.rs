//! The most bytes a beacon gossip payload may decompress to, per topic and
//! fork.
//!
//! A message's uncompressed size must not exceed `MAX_PAYLOAD_SIZE` or its
//! type's largest encoding, whichever is lower (`phase0/p2p-interface.md`,
//! "Encodings"). Every list a message holds carries a limit, so the SSZ decoder
//! would enforce the second bound on its own, but only after the payload was
//! decompressed in full. A gloas `DataColumnSidecar` has a lower bound than its
//! lists' limits give, `compute_max_data_column_sidecar_size`
//! (`gloas/p2p-interface.md`).
//!
//! [`gossip_payload_bound`] answers for every topic the gossip handler
//! subscribes to, at the fork of the topic's own digest, and the handler checks
//! it against the length snappy declares, before anything is decompressed or
//! decoded. Every bound is the largest encoding of the topic's type at that
//! fork, computed from the type's layout and the preset's constants
//! ([`PresetSizes`]), so one build answers for both presets.

use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::constants::{SYNC_COMMITTEE_SUBNET_COUNT, XMSS_SIGNATURE_SIZE};
use ethlambda_types::beacon::containers::{fulu, gloas};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset::{self, Preset};
use ethlambda_types::beacon::primitives::{
    ADDRESS_SIZE, BLS_PUBKEY_SIZE, BLS_SIGNATURE_SIZE, KZG_POINT_SIZE, Root,
};
use libssz::SszEncode as _;

use crate::beacon::decode::TopicKind;
use crate::beacon::topics;
use crate::req_resp::MAX_PAYLOAD_SIZE;

/// `BYTES_PER_LENGTH_OFFSET`: the offset a container holds for each of its
/// variable-size fields.
const OFFSET: usize = 4;

/// A `uint64`: `Slot`, `Epoch`, `ValidatorIndex`, `CommitteeIndex`, `Gwei`.
const UINT64: usize = 8;

/// A `Root`, or any other `Bytes32`.
const ROOT: usize = 32;

/// `AttestationData`: `slot`, `index`, `beacon_block_root`, and the `source`
/// and `target` checkpoints, an epoch and a root each.
const ATTESTATION_DATA: usize = UINT64 + UINT64 + ROOT + 2 * (UINT64 + ROOT);

/// `SignedBeaconBlockHeader`: `slot`, `proposer_index`, `parent_root`,
/// `state_root`, `body_root`, then the signature.
const SIGNED_BEACON_BLOCK_HEADER: usize = 2 * UINT64 + 3 * ROOT + BLS_SIGNATURE_SIZE;

/// The largest encoding of a `Bitlist[limit]`: every bit, plus the one that
/// marks the list's end.
const fn max_bitlist(limit: usize) -> usize {
    limit / 8 + 1
}

/// The encoding of a `Bitvector[length]`.
const fn bitvector(length: usize) -> usize {
    length.div_ceil(8)
}

/// `SignedVoluntaryExit`: `epoch`, `validator_index`, signature.
pub const SIGNED_VOLUNTARY_EXIT_SIZE: usize = UINT64 + UINT64 + BLS_SIGNATURE_SIZE;

/// `ProposerSlashing`: two signed block headers.
pub const PROPOSER_SLASHING_SIZE: usize = 2 * SIGNED_BEACON_BLOCK_HEADER;

/// `SignedBLSToExecutionChange`: `validator_index`, `from_bls_pubkey`,
/// `to_execution_address`, signature.
pub const SIGNED_BLS_TO_EXECUTION_CHANGE_SIZE: usize =
    UINT64 + BLS_PUBKEY_SIZE + ADDRESS_SIZE + BLS_SIGNATURE_SIZE;

/// `SyncCommitteeMessage`: `slot`, `beacon_block_root`, `validator_index`,
/// signature.
pub const SYNC_COMMITTEE_MESSAGE_SIZE: usize = UINT64 + ROOT + UINT64 + BLS_SIGNATURE_SIZE;

/// Electra's `SingleAttestation`, what every attestation subnet carries from
/// electra on: `committee_index`, `attester_index`, `data`, signature.
pub const SINGLE_ATTESTATION_SIZE: usize = UINT64 + UINT64 + ATTESTATION_DATA + BLS_SIGNATURE_SIZE;

/// Gloas's `PayloadAttestationMessage`: `validator_index`, then
/// `PayloadAttestationData` (`beacon_block_root`, `slot`, `payload_present`,
/// `blob_data_available`), then the signature.
pub const PAYLOAD_ATTESTATION_MESSAGE_SIZE: usize =
    UINT64 + (ROOT + UINT64 + 1 + 1) + BLS_SIGNATURE_SIZE;

/// Gloas's `SignedProposerPreferences`: `dependent_root`, `proposal_slot`,
/// `validator_index`, `fee_recipient`, `target_gas_limit`, then the signature.
pub const SIGNED_PROPOSER_PREFERENCES_SIZE: usize =
    ROOT + UINT64 + UINT64 + ADDRESS_SIZE + UINT64 + BLS_SIGNATURE_SIZE;

/// The preset values the payload bounds depend on.
///
/// The preset is chosen once per process, and every `preset::` accessor reads
/// the active one. A bound written as a function of these values instead can be
/// computed for either preset in the same process, which is how one test binary
/// pins both presets' numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetSizes {
    pub max_committees_per_slot: usize,
    pub max_validators_per_committee: usize,
    pub sync_committee_size: usize,
    pub max_blob_commitments_per_block: usize,
    pub bytes_per_cell: usize,
    pub kzg_commitments_inclusion_proof_depth: usize,
    pub max_signed_execution_payload_bid_size: usize,
    /// PQ's `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`.
    pub max_attester_slashing_signatures: usize,
}

impl PresetSizes {
    /// The mainnet preset's values.
    pub const MAINNET: Self = Self {
        max_committees_per_slot: preset::mainnet::MAX_COMMITTEES_PER_SLOT,
        max_validators_per_committee: preset::mainnet::MAX_VALIDATORS_PER_COMMITTEE,
        sync_committee_size: preset::mainnet::SYNC_COMMITTEE_SIZE,
        max_blob_commitments_per_block: preset::mainnet::MAX_BLOB_COMMITMENTS_PER_BLOCK,
        bytes_per_cell: preset::mainnet::BYTES_PER_CELL,
        kzg_commitments_inclusion_proof_depth:
            preset::mainnet::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH,
        max_signed_execution_payload_bid_size:
            preset::mainnet::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE,
        max_attester_slashing_signatures:
            preset::mainnet::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK as usize,
    };

    /// The minimal preset's values.
    pub const MINIMAL: Self = Self {
        max_committees_per_slot: preset::minimal::MAX_COMMITTEES_PER_SLOT,
        max_validators_per_committee: preset::minimal::MAX_VALIDATORS_PER_COMMITTEE,
        sync_committee_size: preset::minimal::SYNC_COMMITTEE_SIZE,
        max_blob_commitments_per_block: preset::minimal::MAX_BLOB_COMMITMENTS_PER_BLOCK,
        bytes_per_cell: preset::minimal::BYTES_PER_CELL,
        kzg_commitments_inclusion_proof_depth:
            preset::minimal::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH,
        max_signed_execution_payload_bid_size:
            preset::minimal::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE,
        max_attester_slashing_signatures:
            preset::minimal::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK as usize,
    };

    /// The values of the preset this process runs.
    pub fn active() -> Self {
        match Preset::active() {
            Preset::Mainnet => Self::MAINNET,
            Preset::Minimal => Self::MINIMAL,
        }
    }

    /// The largest `Attestation` at `fork`: the offset to `aggregation_bits`,
    /// `data` and the signature, then (from electra) `committee_bits`, then the
    /// bits, one committee's worth before electra and every committee of the
    /// slot from electra on (EIP-7549).
    pub fn attestation(&self, fork: ForkName) -> usize {
        let fixed = OFFSET + ATTESTATION_DATA + BLS_SIGNATURE_SIZE;
        if fork >= ForkName::Electra {
            fixed
                + bitvector(self.max_committees_per_slot)
                + max_bitlist(self.max_validators_per_committee * self.max_committees_per_slot)
        } else {
            fixed + max_bitlist(self.max_validators_per_committee)
        }
    }

    /// The largest `SignedAggregateAndProof` at `fork`: the offset to
    /// `message` and the signature, then `AggregateAndProof`'s
    /// `aggregator_index`, offset to `aggregate` and `selection_proof`, then
    /// the largest [`Self::attestation`].
    pub fn signed_aggregate_and_proof(&self, fork: ForkName) -> usize {
        OFFSET + BLS_SIGNATURE_SIZE + UINT64 + OFFSET + BLS_SIGNATURE_SIZE + self.attestation(fork)
    }

    /// The largest `AttesterSlashing` at `fork`: two offsets, then two
    /// `IndexedAttestation`s, each the offset to `attesting_indices`, `data`,
    /// the signature and the indices, at most one committee's before electra
    /// and every committee of the slot from electra on (EIP-7549).
    pub fn attester_slashing(&self, fork: ForkName) -> usize {
        let indices = if fork >= ForkName::Electra {
            self.max_validators_per_committee * self.max_committees_per_slot
        } else {
            self.max_validators_per_committee
        };
        let indexed = OFFSET + ATTESTATION_DATA + BLS_SIGNATURE_SIZE + UINT64 * indices;
        2 * OFFSET + 2 * indexed
    }

    /// The largest PQ attester slashing the topic accepts: two offsets, then
    /// two `IndexedAttestation`s, each two offsets and `data`, holding
    /// `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK` signatures between them,
    /// each with its attester's index.
    pub fn pq_attester_slashing(&self) -> usize {
        let empty = 2 * OFFSET + 2 * (2 * OFFSET + ATTESTATION_DATA);
        empty + self.max_attester_slashing_signatures * (UINT64 + XMSS_SIGNATURE_SIZE)
    }

    /// `SignedContributionAndProof`: `aggregator_index`, then
    /// `SyncCommitteeContribution` (`slot`, `beacon_block_root`,
    /// `subcommittee_index`, one subcommittee's `aggregation_bits`, signature),
    /// then `selection_proof` and the signature.
    pub fn signed_contribution_and_proof(&self) -> usize {
        let subcommittee_bits = bitvector(self.sync_committee_size / SYNC_COMMITTEE_SUBNET_COUNT);
        let contribution = UINT64 + ROOT + UINT64 + subcommittee_bits + BLS_SIGNATURE_SIZE;
        UINT64 + contribution + BLS_SIGNATURE_SIZE + BLS_SIGNATURE_SIZE
    }

    /// The largest fulu `DataColumnSidecar` the type allows: `index`, three
    /// offsets, the signed block header and the commitments' inclusion proof,
    /// then a cell, a commitment and a proof for each of
    /// `MAX_BLOB_COMMITMENTS_PER_BLOCK` blobs.
    pub fn fulu_data_column_sidecar(&self) -> usize {
        UINT64
            + 3 * OFFSET
            + SIGNED_BEACON_BLOCK_HEADER
            + self.kzg_commitments_inclusion_proof_depth * ROOT
            + self.max_blob_commitments_per_block * (self.bytes_per_cell + 2 * KZG_POINT_SIZE)
    }

    /// `compute_max_data_column_sidecar_size` for a gloas `DataColumnSidecar`:
    /// `index`, two offsets, `slot` and `beacon_block_root`, then a cell and a
    /// proof for each of the most blobs any block may carry under `config`
    /// (`MAX_BLOBS_PER_BLOCK_ELECTRA` or any blob schedule entry, whichever is
    /// largest, and never more than `MAX_BLOB_COMMITMENTS_PER_BLOCK`, the
    /// bid's own commitment limit), and never more than `MAX_PAYLOAD_SIZE`.
    pub fn gloas_data_column_sidecar(&self, config: &Config) -> usize {
        let blobs = max_blobs_ever(config).min(self.max_blob_commitments_per_block);
        (UINT64 + 2 * OFFSET + UINT64 + ROOT)
            .saturating_add(blobs.saturating_mul(self.bytes_per_cell + KZG_POINT_SIZE))
            .min(MAX_PAYLOAD_SIZE)
    }
}

/// The most bytes a gossip payload on a topic of `kind` may decompress to,
/// when the topic's digest is scheduled for `fork`, under the active preset.
/// See [`payload_bound`].
///
/// Public so the fuzz harness bounds a payload by the handler's own rule.
pub fn gossip_payload_bound(fork: ForkName, kind: &str, config: &Config) -> Option<usize> {
    payload_bound(&PresetSizes::active(), fork, kind, config)
}

/// The most bytes a gossip payload on a topic of `kind` may decompress to,
/// when the topic's digest is scheduled for `fork`: the largest encoding of the
/// topic's type at `fork`, or `MAX_PAYLOAD_SIZE` when that is lower.
///
/// `Some` for every topic that exists at `fork`, `MAX_PAYLOAD_SIZE` itself
/// included (a block, an execution payload envelope). `None` when no such
/// topic exists at `fork`: a gloas topic under an earlier digest, a column
/// subnet before fulu, a sync committee topic before altair, a credential
/// change before capella, a name no beacon topic has, and every lean fork. A
/// message on such a topic is not one the fork defines, so the caller refuses
/// it rather than decompressing it.
///
/// `kind` is read by [`TopicKind::parse`], so a subnet id `config` has no
/// subnet for, or one not spelled canonically, has no bound either.
pub fn payload_bound(
    sizes: &PresetSizes,
    fork: ForkName,
    kind: &str,
    config: &Config,
) -> Option<usize> {
    topic_bound(sizes, fork, TopicKind::parse(kind, config)?, config)
}

/// [`payload_bound`] for a kind already parsed under `config`, as the gossip
/// handler has it from its topic.
pub(crate) fn topic_bound(
    sizes: &PresetSizes,
    fork: ForkName,
    kind: TopicKind,
    config: &Config,
) -> Option<usize> {
    if fork == ForkName::Lean {
        return None;
    }
    if fork == ForkName::Pq {
        return pq_topic_bound(sizes, kind, config);
    }
    let gloas = fork >= ForkName::Gloas;
    let bound = match kind {
        TopicKind::Global(topics::BEACON_BLOCK) => MAX_PAYLOAD_SIZE,
        TopicKind::Global(topics::BEACON_AGGREGATE_AND_PROOF) => {
            sizes.signed_aggregate_and_proof(fork)
        }
        TopicKind::Global(topics::VOLUNTARY_EXIT) => SIGNED_VOLUNTARY_EXIT_SIZE,
        TopicKind::Global(topics::PROPOSER_SLASHING) => PROPOSER_SLASHING_SIZE,
        TopicKind::Global(topics::ATTESTER_SLASHING) => sizes.attester_slashing(fork),
        TopicKind::Global(topics::BLS_TO_EXECUTION_CHANGE) if fork >= ForkName::Capella => {
            SIGNED_BLS_TO_EXECUTION_CHANGE_SIZE
        }
        TopicKind::Global(topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF)
            if fork >= ForkName::Altair =>
        {
            sizes.signed_contribution_and_proof()
        }
        // The envelope carries the execution payload itself, whose
        // transactions only `MAX_PAYLOAD_SIZE` bounds, like a block's.
        TopicKind::Global(topics::EXECUTION_PAYLOAD) if gloas => MAX_PAYLOAD_SIZE,
        TopicKind::Global(topics::PAYLOAD_ATTESTATION_MESSAGE) if gloas => {
            PAYLOAD_ATTESTATION_MESSAGE_SIZE
        }
        TopicKind::Global(topics::EXECUTION_PAYLOAD_BID) if gloas => {
            sizes.max_signed_execution_payload_bid_size
        }
        TopicKind::Global(topics::PROPOSER_PREFERENCES) if gloas => {
            SIGNED_PROPOSER_PREFERENCES_SIZE
        }
        TopicKind::Attestation { .. } if fork >= ForkName::Electra => SINGLE_ATTESTATION_SIZE,
        TopicKind::Attestation { .. } => sizes.attestation(fork),
        TopicKind::SyncCommittee { .. } if fork >= ForkName::Altair => SYNC_COMMITTEE_MESSAGE_SIZE,
        TopicKind::DataColumn { .. } if gloas => sizes.gloas_data_column_sidecar(config),
        TopicKind::DataColumn { .. } if fork >= ForkName::Fulu => sizes.fulu_data_column_sidecar(),
        _ => return None,
    };
    Some(bound.min(MAX_PAYLOAD_SIZE))
}

/// [`topic_bound`] at PQ, whose signatures are leanXMSS ones (2,264 bytes) and
/// are not aggregated. The specification gives no numbers for its types, so
/// each is the encoding of the largest message its gossip rule can accept.
/// `None` for the topics PQ removes ([`topics::PQ_TOPIC_KINDS`]).
fn pq_topic_bound(sizes: &PresetSizes, kind: TopicKind, config: &Config) -> Option<usize> {
    let bound = match kind {
        TopicKind::Global(topics::BEACON_BLOCK | topics::EXECUTION_PAYLOAD) => MAX_PAYLOAD_SIZE,
        TopicKind::Global(topics::PROPOSER_SLASHING) => with_xmss(PROPOSER_SLASHING_SIZE, 2),
        TopicKind::Global(topics::ATTESTER_SLASHING) => sizes.pq_attester_slashing(),
        TopicKind::Global(topics::PAYLOAD_ATTESTATION_MESSAGE) => {
            with_xmss(PAYLOAD_ATTESTATION_MESSAGE_SIZE, 1)
        }
        TopicKind::Global(topics::EXECUTION_PAYLOAD_BID) => max_pq_execution_payload_bid_size(),
        TopicKind::Global(topics::PROPOSER_PREFERENCES) => {
            with_xmss(SIGNED_PROPOSER_PREFERENCES_SIZE, 1)
        }
        TopicKind::Attestation { .. } => with_xmss(SINGLE_ATTESTATION_SIZE, 1),
        TopicKind::DataColumn { .. } => sizes.gloas_data_column_sidecar(config),
        _ => return None,
    };
    Some(bound.min(MAX_PAYLOAD_SIZE))
}

/// The size of a container `bls` bytes long whose `signatures` BLS signatures
/// are leanXMSS ones instead.
const fn with_xmss(bls: usize, signatures: usize) -> usize {
    bls - signatures * BLS_SIGNATURE_SIZE + signatures * XMSS_SIGNATURE_SIZE
}

/// The largest signed bid: gloas's bound with the leanXMSS signature in place
/// of the BLS one.
pub(crate) const fn max_pq_execution_payload_bid_size() -> usize {
    with_xmss(preset::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE, 1)
}

/// `compute_max_data_column_sidecar_size`: the encoding of a gloas sidecar
/// holding a cell and a proof for each of the most blobs any block may carry,
/// under `MAX_BLOBS_PER_BLOCK_ELECTRA` or any blob schedule entry, whichever is
/// largest, whether or not that entry is in force yet. The bound a column
/// response chunk is read under; gossip reads
/// [`PresetSizes::gloas_data_column_sidecar`], the same number for any
/// schedule within `MAX_BLOB_COMMITMENTS_PER_BLOCK` blobs.
///
/// Computed from the empty sidecar's length rather than by encoding a full one,
/// since every column chunk asks for it: cells and proofs are fixed-size, so
/// each blob adds one of each to the empty encoding.
pub(crate) fn max_data_column_sidecar_size(config: &Config) -> usize {
    let empty = gloas::DataColumnSidecar::default().to_ssz().len();
    max_blobs_ever(config)
        .saturating_mul(preset::BYTES_PER_CELL + KZG_POINT_SIZE)
        .saturating_add(empty)
}

/// The fulu counterpart of [`max_data_column_sidecar_size`]: the encoding of
/// a fulu sidecar holding a cell, a commitment and a proof for each of the
/// most blobs any block may carry.
///
/// Not a specification bound, unlike gloas's: fulu's lists carry type limits,
/// which the decoder enforces, but those allow `MAX_BLOB_COMMITMENTS_PER_BLOCK`
/// blobs, megabytes a sidecar. A sidecar over this bound cannot be valid
/// (`verify_data_column_sidecar` refuses more commitments than the blob
/// schedule allows at its epoch), so refusing it unread only refuses
/// something that would fail its checks, and keeps a response of many chunks
/// to what a valid one can weigh.
pub(crate) fn max_fulu_data_column_sidecar_size(config: &Config) -> usize {
    let empty = fulu::DataColumnSidecar {
        index: 0,
        column: Default::default(),
        kzg_commitments: Default::default(),
        kzg_proofs: Default::default(),
        signed_block_header: Default::default(),
        kzg_commitments_inclusion_proof: vec![
            Root::ZERO;
            preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
        ]
        .try_into()
        .expect("exactly the inclusion proof's depth"),
    }
    .to_ssz()
    .len();
    max_blobs_ever(config)
        .saturating_mul(preset::BYTES_PER_CELL + 2 * KZG_POINT_SIZE)
        .saturating_add(empty)
}

/// The most blobs any block may carry under `config`:
/// `MAX_BLOBS_PER_BLOCK_ELECTRA` or any blob schedule entry, whichever is
/// largest, whether or not that entry is in force yet.
fn max_blobs_ever(config: &Config) -> usize {
    let max_blobs = config
        .blob_schedule
        .iter()
        .map(|entry| entry.max_blobs_per_block)
        .fold(config.max_blobs_per_block_electra, u64::max);
    usize::try_from(max_blobs).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::config::BlobScheduleEntry;
    use ethlambda_types::beacon::containers::fulu::Cell;
    use ethlambda_types::beacon::containers::pq;
    use ethlambda_types::beacon::primitives::KzgProof;

    use super::*;

    /// Heze's topics and PQ's are exactly the ones each fork has, so none of
    /// them is refused for want of a bound, and none it removed is read.
    #[test]
    fn a_topic_of_a_later_fork_has_a_bound_exactly_when_it_exists() {
        let config = Config::mainnet();
        let kinds = topics::SUBSCRIBED_TOPIC_KINDS
            .iter()
            .chain(&topics::GLOAS_TOPIC_KINDS)
            .copied()
            .chain([ATTESTATION_SUBNET, COLUMN_SUBNET]);
        for kind in kinds {
            for fork in [ForkName::Heze, ForkName::Pq] {
                assert_eq!(
                    gossip_payload_bound(fork, kind, &config).is_some(),
                    topics::exists_at(fork, kind),
                    "{kind} at {fork}"
                );
            }
            assert_eq!(
                gossip_payload_bound(ForkName::Heze, kind, &config),
                gossip_payload_bound(ForkName::Gloas, kind, &config),
                "{kind}"
            );
        }
        assert!(gossip_payload_bound(ForkName::Heze, SYNC_SUBNET, &config).is_some());
        assert_eq!(
            gossip_payload_bound(ForkName::Pq, SYNC_SUBNET, &config),
            None
        );
    }

    /// PQ's bounds are exactly the largest messages its rules accept: a
    /// slashing at the signature budget, and a bid at gloas's commitment
    /// limit with a leanXMSS signature.
    #[test]
    fn the_pq_bounds_are_the_largest_acceptable_encodings() {
        use ethlambda_types::beacon::containers::AttestationData;
        use ethlambda_types::beacon::primitives::XmssSignature;

        let config = Config::mainnet();
        let bound = |kind| gossip_payload_bound(ForkName::Pq, kind, &config);
        let half = preset::max_attester_slashing_signatures_per_block() / 2;
        let attestation = || pq::IndexedAttestation {
            attesting_indices: (0..half).collect::<Vec<_>>().try_into().unwrap(),
            data: AttestationData::default(),
            signature: vec![XmssSignature::default(); half as usize]
                .try_into()
                .unwrap(),
        };
        let slashing = pq::AttesterSlashing {
            attestation_1: attestation(),
            attestation_2: attestation(),
        };
        assert_eq!(
            bound(topics::ATTESTER_SLASHING),
            Some(slashing.to_ssz().len())
        );

        let message = gloas::ExecutionPayloadBid::default();
        let bls = gloas::SignedExecutionPayloadBid {
            message: message.clone(),
            signature: Default::default(),
        };
        let xmss = pq::SignedExecutionPayloadBid {
            message,
            signature: Default::default(),
        };
        assert_eq!(
            bound(topics::EXECUTION_PAYLOAD_BID).unwrap()
                - preset::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE,
            xmss.to_ssz().len() - bls.to_ssz().len()
        );
        assert_eq!(
            bound("data_column_sidecar_3"),
            Some(max_data_column_sidecar_size(&config))
        );
        assert_eq!(bound(topics::BEACON_BLOCK), Some(MAX_PAYLOAD_SIZE));
        assert_eq!(bound(topics::BEACON_AGGREGATE_AND_PROOF), None);

        let header = || pq::SignedBeaconBlockHeader {
            message: Default::default(),
            signature: Default::default(),
        };
        let proposer_slashing = pq::ProposerSlashing {
            signed_header_1: header(),
            signed_header_2: header(),
        };
        assert_eq!(
            bound(topics::PROPOSER_SLASHING),
            Some(proposer_slashing.to_ssz().len())
        );
        let vote = pq::SingleAttestation {
            committee_index: 0,
            attester_index: 0,
            data: AttestationData::default(),
            signature: Default::default(),
        };
        assert_eq!(bound(ATTESTATION_SUBNET), Some(vote.to_ssz().len()));
        let payload_vote = pq::PayloadAttestationMessage {
            validator_index: 0,
            data: Default::default(),
            signature: Default::default(),
        };
        assert_eq!(
            bound(topics::PAYLOAD_ATTESTATION_MESSAGE),
            Some(payload_vote.to_ssz().len())
        );
        let preferences = pq::SignedProposerPreferences {
            message: Default::default(),
            signature: Default::default(),
        };
        assert_eq!(
            bound(topics::PROPOSER_PREFERENCES),
            Some(preferences.to_ssz().len())
        );
    }

    #[test]
    fn the_column_bound_is_the_largest_sidecars_encoding() {
        let mut config = Config::mainnet();
        let schedule = vec![
            BlobScheduleEntry {
                epoch: 1,
                max_blobs_per_block: 15,
            },
            BlobScheduleEntry {
                epoch: 2,
                max_blobs_per_block: 21,
            },
        ];
        config.blob_schedule = schedule.try_into().expect("two entries fit");
        let cell = Cell::try_from(vec![0u8; preset::BYTES_PER_CELL]).expect("one cell's bytes");
        let largest = gloas::DataColumnSidecar {
            column: vec![cell; 21].try_into().unwrap(),
            kzg_proofs: vec![KzgProof([0; KZG_POINT_SIZE]); 21].try_into().unwrap(),
            ..Default::default()
        };
        assert_eq!(
            max_data_column_sidecar_size(&config),
            largest.to_ssz().len()
        );
    }

    #[test]
    fn the_fulu_column_bound_is_the_largest_fulu_sidecars_encoding() {
        use ethlambda_types::beacon::primitives::KzgCommitment;
        let mut config = Config::mainnet();
        let schedule = vec![BlobScheduleEntry {
            epoch: 1,
            max_blobs_per_block: 21,
        }];
        config.blob_schedule = schedule.try_into().expect("one entry fits");
        let cell = Cell::try_from(vec![0u8; preset::BYTES_PER_CELL]).expect("one cell's bytes");
        let largest = fulu::DataColumnSidecar {
            index: 0,
            column: vec![cell; 21].try_into().expect("21 cells fit"),
            kzg_commitments: vec![KzgCommitment([0; KZG_POINT_SIZE]); 21]
                .try_into()
                .expect("21 commitments fit"),
            kzg_proofs: vec![KzgProof([0; KZG_POINT_SIZE]); 21]
                .try_into()
                .expect("21 proofs fit"),
            signed_block_header: Default::default(),
            kzg_commitments_inclusion_proof: vec![
                Root::ZERO;
                preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
            ]
            .try_into()
            .expect("exactly the inclusion proof's depth"),
        };
        assert_eq!(
            max_fulu_data_column_sidecar_size(&config),
            largest.to_ssz().len()
        );
    }

    #[test]
    fn an_empty_schedule_falls_back_to_electras_blob_limit() {
        let mut config = Config::mainnet();
        config.blob_schedule = Vec::new().try_into().expect("empty fits");
        let empty = gloas::DataColumnSidecar::default().to_ssz().len();
        let per_blob = preset::BYTES_PER_CELL + KZG_POINT_SIZE;
        assert_eq!(
            max_data_column_sidecar_size(&config),
            empty + per_blob * config.max_blobs_per_block_electra as usize
        );
    }

    const ATTESTATION_SUBNET: &str = "beacon_attestation_5";
    const SYNC_SUBNET: &str = "sync_committee_2";
    const COLUMN_SUBNET: &str = "data_column_sidecar_9";

    /// Every topic's bound under one preset, as the specification's numbers
    /// for it: `(fork, kind, bound)`, `None` where the topic does not exist.
    fn table(
        aggregate: usize,
        attester_slashing: usize,
        contribution: usize,
        gloas_column: usize,
    ) -> Vec<(ForkName, &'static str, Option<usize>)> {
        let mut rows = Vec::new();
        for fork in [ForkName::Electra, ForkName::Fulu, ForkName::Gloas] {
            let gloas = fork == ForkName::Gloas;
            rows.extend([
                (fork, topics::BEACON_BLOCK, Some(10_485_760)),
                (fork, topics::BEACON_AGGREGATE_AND_PROOF, Some(aggregate)),
                (fork, ATTESTATION_SUBNET, Some(240)),
                (fork, topics::VOLUNTARY_EXIT, Some(112)),
                (fork, topics::PROPOSER_SLASHING, Some(416)),
                (fork, topics::ATTESTER_SLASHING, Some(attester_slashing)),
                (fork, topics::BLS_TO_EXECUTION_CHANGE, Some(172)),
                (fork, SYNC_SUBNET, Some(144)),
                (
                    fork,
                    topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF,
                    Some(contribution),
                ),
                (
                    fork,
                    topics::EXECUTION_PAYLOAD_BID,
                    gloas.then_some(196_932),
                ),
                (fork, topics::EXECUTION_PAYLOAD, gloas.then_some(10_485_760)),
                (
                    fork,
                    topics::PAYLOAD_ATTESTATION_MESSAGE,
                    gloas.then_some(146),
                ),
                (fork, topics::PROPOSER_PREFERENCES, gloas.then_some(172)),
            ]);
        }
        rows.extend([
            (ForkName::Electra, COLUMN_SUBNET, None),
            (
                ForkName::Fulu,
                COLUMN_SUBNET,
                Some(356 + 4096 * (2048 + 48 + 48)),
            ),
            (ForkName::Gloas, COLUMN_SUBNET, Some(gloas_column)),
        ]);
        rows
    }

    fn check_table(sizes: &PresetSizes, config: &Config, rows: &[(ForkName, &str, Option<usize>)]) {
        for &(fork, kind, expected) in rows {
            assert_eq!(
                payload_bound(sizes, fork, kind, config),
                expected,
                "{kind} at {fork:?}"
            );
        }
    }

    #[test]
    fn every_topic_has_the_specifications_bound_under_mainnet() {
        let rows = table(16_829, 2_097_616, 360, 44_072);
        check_table(&PresetSizes::MAINNET, &Config::mainnet(), &rows);
    }

    #[test]
    fn every_topic_has_the_specifications_bound_under_minimal() {
        let rows = table(1_462, 131_536, 345, 18_920);
        check_table(&PresetSizes::MINIMAL, &Config::minimal(), &rows);
    }

    /// The preset-dependent bounds follow the specification's formulas, with
    /// `MAX_COMMITTEES_PER_SLOT` as `C`, and agree with the preset module's
    /// constants for the two gloas types it has one for.
    #[test]
    fn the_preset_dependent_bounds_follow_their_formulas() {
        for (sizes, config, aggregate, attester_slashing) in [
            (
                PresetSizes::MAINNET,
                Config::mainnet(),
                preset::mainnet::MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE,
                preset::mainnet::MAX_ATTESTER_SLASHING_SIZE,
            ),
            (
                PresetSizes::MINIMAL,
                Config::minimal(),
                preset::minimal::MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE,
                preset::minimal::MAX_ATTESTER_SLASHING_SIZE,
            ),
        ] {
            let c = sizes.max_committees_per_slot;
            let v = sizes.max_validators_per_committee;
            for fork in [ForkName::Electra, ForkName::Fulu, ForkName::Gloas] {
                let expected_aggregate = 208 + 4 + 128 + 96 + c.div_ceil(8) + (v * c) / 8 + 1;
                assert_eq!(sizes.signed_aggregate_and_proof(fork), expected_aggregate);
                assert_eq!(sizes.signed_aggregate_and_proof(fork), aggregate);
                let expected_slashing = 8 + 2 * (4 + 128 + 96 + 8 * v * c);
                assert_eq!(sizes.attester_slashing(fork), expected_slashing);
                assert_eq!(sizes.attester_slashing(fork), attester_slashing);
            }
            let blobs = usize::try_from(
                config
                    .blob_schedule
                    .iter()
                    .map(|entry| entry.max_blobs_per_block)
                    .fold(config.max_blobs_per_block_electra, u64::max),
            )
            .expect("a small blob count");
            assert_eq!(
                sizes.gloas_data_column_sidecar(&config),
                MAX_PAYLOAD_SIZE.min(56 + 2096 * blobs.min(4096))
            );
            assert_eq!(
                sizes.max_signed_execution_payload_bid_size,
                preset::MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE
            );
        }
    }

    /// Before electra an attestation names one committee, so its bits and a
    /// slashing's indices are one committee's worth, in either preset.
    #[test]
    fn a_topic_before_electra_is_bounded_by_its_older_shape() {
        for sizes in [PresetSizes::MAINNET, PresetSizes::MINIMAL] {
            let config = Config::mainnet();
            let bound = |kind| payload_bound(&sizes, ForkName::Deneb, kind, &config);
            assert_eq!(bound(ATTESTATION_SUBNET), Some(485));
            assert_eq!(bound(topics::ATTESTER_SLASHING), Some(33_232));
            assert_eq!(bound(topics::BEACON_AGGREGATE_AND_PROOF), Some(208 + 485));
        }
    }

    /// A topic exists from the fork that introduced it: sync committee topics
    /// from altair, credential changes from capella, column subnets from fulu,
    /// gloas's four from gloas. No beacon topic exists under a lean fork, and
    /// a name no beacon topic has has no bound.
    #[test]
    fn a_topic_has_no_bound_before_its_fork_or_under_another_name() {
        let config = Config::mainnet();
        let bound = |fork, kind| payload_bound(&PresetSizes::MAINNET, fork, kind, &config);
        assert_eq!(bound(ForkName::Phase0, SYNC_SUBNET), None);
        assert_eq!(
            bound(
                ForkName::Phase0,
                topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF
            ),
            None
        );
        assert_eq!(bound(ForkName::Altair, SYNC_SUBNET), Some(144));
        assert_eq!(
            bound(ForkName::Bellatrix, topics::BLS_TO_EXECUTION_CHANGE),
            None
        );
        assert_eq!(
            bound(ForkName::Capella, topics::BLS_TO_EXECUTION_CHANGE),
            Some(172)
        );
        assert_eq!(bound(ForkName::Deneb, COLUMN_SUBNET), None);
        for kind in topics::GLOAS_TOPIC_KINDS {
            assert_eq!(bound(ForkName::Fulu, kind), None, "{kind}");
        }
        assert_eq!(
            bound(ForkName::Phase0, topics::BEACON_BLOCK),
            Some(MAX_PAYLOAD_SIZE)
        );
        assert_eq!(bound(ForkName::Lean, topics::BEACON_BLOCK), None);
        assert_eq!(bound(ForkName::Gloas, "not_a_topic"), None);
        assert_eq!(bound(ForkName::Fulu, "blob_sidecar_0"), None);
    }

    /// A subnet family is bounded up to the last subnet its network has, and
    /// the subnet after it is no topic: fewer attestation subnets and more
    /// column subnets than mainnet's here, and the other way round.
    #[test]
    fn a_subnet_the_network_does_not_have_has_no_bound() {
        for (attestations, columns) in [(32, 256), (128, 64)] {
            let mut config = Config::mainnet();
            config.attestation_subnet_count = attestations;
            config.data_column_sidecar_subnet_count = columns;
            let bound = |prefix: &str, subnet_id: u64| {
                gossip_payload_bound(ForkName::Fulu, &format!("{prefix}{subnet_id}"), &config)
            };
            let attestation = topics::BEACON_ATTESTATION_PREFIX;
            assert_eq!(bound(attestation, attestations - 1), Some(240));
            assert_eq!(bound(attestation, attestations), None);
            let column = topics::DATA_COLUMN_SIDECAR_PREFIX;
            assert_eq!(
                bound(column, columns - 1),
                Some(PresetSizes::active().fulu_data_column_sidecar())
            );
            assert_eq!(bound(column, columns), None);
            let sync_committee = topics::SYNC_COMMITTEE_PREFIX;
            assert_eq!(bound(sync_committee, 3), Some(144));
            assert_eq!(bound(sync_committee, 4), None);
        }
        let config = Config::mainnet();
        for kind in [
            "beacon_attestation_01",
            "beacon_attestation_",
            "sync_committee_x",
        ] {
            assert_eq!(gossip_payload_bound(ForkName::Fulu, kind, &config), None);
        }
    }

    /// A payload at its topic's bound decompresses, and one byte more is
    /// refused from the length snappy declares, for every topic of both
    /// presets.
    #[test]
    fn every_bound_admits_its_size_and_refuses_one_byte_more() {
        use crate::gossipsub::{DecompressError, compress_message, decompress_message_within};
        let mut bounds: Vec<usize> = Vec::new();
        for (sizes, config, rows) in [
            (
                PresetSizes::MAINNET,
                Config::mainnet(),
                table(16_829, 2_097_616, 360, 44_072),
            ),
            (
                PresetSizes::MINIMAL,
                Config::minimal(),
                table(1_462, 131_536, 345, 18_920),
            ),
        ] {
            for (fork, kind, _) in rows {
                bounds.extend(payload_bound(&sizes, fork, kind, &config));
            }
        }
        bounds.sort_unstable();
        bounds.dedup();
        for bound in bounds {
            let at = compress_message(&vec![0u8; bound]);
            assert_eq!(
                decompress_message_within(&at, bound)
                    .ok()
                    .map(|payload| payload.len()),
                Some(bound)
            );
            let over = compress_message(&vec![0u8; bound + 1]);
            assert!(
                matches!(
                    decompress_message_within(&over, bound),
                    Err(DecompressError::TooLarge { size, .. }) if size == bound + 1
                ),
                "{bound} + 1"
            );
        }
    }

    /// The bounds are the encodings of the largest values the active preset's
    /// types hold, which is mainnet's in this test binary.
    #[test]
    fn the_bounds_are_the_largest_encodings_of_their_types() {
        use ethlambda_types::beacon::containers::{altair, capella, electra, shared};
        use ethlambda_types::beacon::primitives::{BlsPubkey, ExecutionAddress, KzgCommitment};

        assert_eq!(Preset::active(), Preset::Mainnet);
        let sizes = PresetSizes::active();
        assert_eq!(sizes, PresetSizes::MAINNET);

        assert_eq!(
            shared::SignedVoluntaryExit::default().to_ssz().len(),
            SIGNED_VOLUNTARY_EXIT_SIZE
        );
        assert_eq!(
            shared::ProposerSlashing::default().to_ssz().len(),
            PROPOSER_SLASHING_SIZE
        );
        let change = capella::SignedBLSToExecutionChange {
            message: capella::BLSToExecutionChange {
                validator_index: 0,
                from_bls_pubkey: BlsPubkey([0; BLS_PUBKEY_SIZE]),
                to_execution_address: ExecutionAddress::default(),
            },
            signature: Default::default(),
        };
        assert_eq!(change.to_ssz().len(), SIGNED_BLS_TO_EXECUTION_CHANGE_SIZE);
        let message = altair::SyncCommitteeMessage {
            slot: 0,
            beacon_block_root: Root::ZERO,
            validator_index: 0,
            signature: Default::default(),
        };
        assert_eq!(message.to_ssz().len(), SYNC_COMMITTEE_MESSAGE_SIZE);
        let contribution = altair::SignedContributionAndProof {
            message: altair::ContributionAndProof {
                aggregator_index: 0,
                contribution: altair::SyncCommitteeContribution {
                    slot: 0,
                    beacon_block_root: Root::ZERO,
                    subcommittee_index: 0,
                    aggregation_bits: Default::default(),
                    signature: Default::default(),
                },
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        };
        assert_eq!(
            contribution.to_ssz().len(),
            sizes.signed_contribution_and_proof()
        );
        let single = electra::SingleAttestation {
            committee_index: 0,
            attester_index: 0,
            data: Default::default(),
            signature: Default::default(),
        };
        assert_eq!(single.to_ssz().len(), SINGLE_ATTESTATION_SIZE);
        let payload_attestation = gloas::PayloadAttestationMessage {
            validator_index: 0,
            data: Default::default(),
            signature: Default::default(),
        };
        assert_eq!(
            payload_attestation.to_ssz().len(),
            PAYLOAD_ATTESTATION_MESSAGE_SIZE
        );
        assert_eq!(
            gloas::SignedProposerPreferences::default().to_ssz().len(),
            SIGNED_PROPOSER_PREFERENCES_SIZE
        );

        let every_attester = sizes.max_validators_per_committee * sizes.max_committees_per_slot;
        let aggregate = electra::SignedAggregateAndProof {
            message: electra::AggregateAndProof {
                aggregator_index: 0,
                aggregate: electra::Attestation {
                    aggregation_bits: electra::AggregationBits::with_length(every_attester)
                        .expect("the slot's every attester fits"),
                    data: Default::default(),
                    signature: Default::default(),
                    committee_bits: Default::default(),
                },
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        };
        assert_eq!(
            aggregate.to_ssz().len(),
            sizes.signed_aggregate_and_proof(ForkName::Electra)
        );
        let indexed = || electra::IndexedAttestation {
            attesting_indices: vec![0u64; every_attester]
                .try_into()
                .expect("the slot's every attester fits"),
            data: Default::default(),
            signature: Default::default(),
        };
        let slashing = electra::AttesterSlashing {
            attestation_1: indexed(),
            attestation_2: indexed(),
        };
        assert_eq!(
            slashing.to_ssz().len(),
            sizes.attester_slashing(ForkName::Electra)
        );

        let blobs = sizes.max_blob_commitments_per_block;
        let cell = Cell::try_from(vec![0u8; sizes.bytes_per_cell]).expect("one cell's bytes");
        let column = fulu::DataColumnSidecar {
            index: 0,
            column: vec![cell; blobs]
                .try_into()
                .expect("a block's every blob fits"),
            kzg_commitments: vec![KzgCommitment([0; KZG_POINT_SIZE]); blobs]
                .try_into()
                .expect("a block's every commitment fits"),
            kzg_proofs: vec![KzgProof([0; KZG_POINT_SIZE]); blobs]
                .try_into()
                .expect("a block's every proof fits"),
            signed_block_header: Default::default(),
            kzg_commitments_inclusion_proof: vec![
                Root::ZERO;
                sizes.kzg_commitments_inclusion_proof_depth
            ]
            .try_into()
            .expect("exactly the inclusion proof's depth"),
        };
        assert_eq!(column.to_ssz().len(), sizes.fulu_data_column_sidecar());
    }
}
