//! Containers whose shape is specific to heze (consensus-specs
//! `specs/heze`, at `5b3e787519`, the commit hegota-devnet-0 names, with the
//! post-quantum material sizes of `eb29c6a900`, #5980, and EIP-8148's set
//! sweep threshold request list from the change that moves EIP-8148 out of
//! `specs/_features/eip8148` into heze).
//!
//! Heze is gloas with four EIPs:
//!
//! - **EIP-8015** removes the eth1 bridge's fields. [`BeaconBlockBody`] loses
//!   `eth1_data` and `deposits`; [`BeaconState`] loses `eth1_data`,
//!   `eth1_data_votes`, `eth1_deposit_index` and
//!   `deposit_requests_start_index`. Both are progressive containers
//!   (EIP-7495), so a removed field keeps its position: the fields after it do
//!   not move, and the position is marked inactive in the container's
//!   `active_fields`. That is why the two `#[ssz(...)]` attributes below spell
//!   a bit per position rather than leaving every field active.
//! - **EIP-8483** adds two execution-layer requests with which validators and
//!   builders register opaque post-quantum material. [`ExecutionRequests`]
//!   gains the two request lists, which reshapes every container holding one:
//!   [`BeaconBlockBody`] (`parent_execution_requests`) and so
//!   [`BeaconBlock`]/[`SignedBeaconBlock`], and [`ExecutionPayloadEnvelope`]
//!   and so [`SignedExecutionPayloadEnvelope`]. The state keeps at most one
//!   entry per validator, keyed by index, and one per builder, keyed by
//!   public key, since a builder index is reused once its builder has
//!   withdrawn. This fork gives the material no meaning beyond requiring its
//!   first 36 bytes to be unique; a later fork that moves to post-quantum
//!   signatures is what reads it.
//! - **EIP-8148** adds an execution-layer request with which a compounding
//!   validator sets its sweep threshold: [`ExecutionRequests`] gains an
//!   eighth list, [`SweepThresholdRequests`], which reshapes the same
//!   containers EIP-8483's lists do. The threshold itself lives in the
//!   validator's withdrawal credentials, so the state gains no field.
//! - **EIP-8365** changes no container: it is a rule of
//!   `apply_pending_deposit`.
//!
//! Every container not defined here is gloas's, unchanged.
//!
//! The sizes of the registered material (72 bytes for a validator, 36 for a
//! builder) are #5980's, which follows leanVM's 144-bit leanXMSS (a 36-byte
//! public key and a 36-byte VRF root); the commit hegota-devnet-0 first named
//! had 64 and 32. They are named once here ([`PqData`], [`BuilderPqData`],
//! [`PQ_PUBKEY_LENGTH`]) because they have moved before. Until a registration
//! is made, the two sizes give the same roots: an empty list's root does not
//! depend on its element type.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::ProgressiveList;

use super::altair::{SyncAggregate, SyncCommittee};
use super::fulu::ProposerLookahead;
use super::gloas::{
    Attestations, AttesterSlashings, BlsToExecutionChanges, BuilderDepositRequests,
    BuilderExitRequests, BuilderIndex, BuilderPendingPayments, BuilderPendingWithdrawals, Builders,
    ConsolidationRequests, DepositRequests, EpochParticipation, ExecutionPayload,
    ExecutionPayloadAvailability, ExecutionPayloadBid, InactivityScores, PayloadAttestations,
    PayloadTimelinessCommitteeWindow, PendingConsolidations, PendingDeposits,
    PendingPartialWithdrawals, ProposerSlashings, SignedExecutionPayloadBid, VoluntaryExits,
    WithdrawalRequests, Withdrawals,
};
use super::shared::{
    BeaconBlockHeader, BlockRoots, Checkpoint, Fork, HistoricalRoots, HistoricalSummaries,
    JustificationBits, ProgressiveBalances, ProgressiveValidators, RandaoMixes, Slashings,
    StateRoots,
};
use crate::beacon::primitives::{
    BlsPubkey, BlsSignature, Bytes32, Epoch, ExecutionAddress, ExecutionBlockHash, Gwei, Root,
    Slot, ValidatorIndex, WithdrawalIndex,
};

// ---------------------------------------------------------------------------
// Post-quantum material (EIP-8483)
// ---------------------------------------------------------------------------

/// How many leading bytes of a registration are the post-quantum public key.
///
/// They are the part that must be unique across registrations, and the part
/// the predeploy contract checks a proof of possession over. A validator's
/// remaining bytes are a RANDAO commitment, which may repeat.
pub const PQ_PUBKEY_LENGTH: usize = 36;

/// A validator's registered PQ material (`Bytes72`): a public key, then a
/// RANDAO commitment (a VRF root), 36 bytes each.
pub type PqData = [u8; 72];

/// A builder's registered PQ material (`Bytes36`): a public key alone, since
/// builders do not contribute to RANDAO.
pub type BuilderPqData = [u8; 36];

/// The validator PQ registration requests of one execution payload. At most
/// `MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD`, which the list does
/// not enforce: it is progressive, so the bound is checked where the requests
/// are read.
pub type ValidatorPqRegistrationRequests = ProgressiveList<ValidatorPqRegistrationRequest>;
/// The registered validator PQ material, at most one entry per validator.
pub type ValidatorPqRegistrations = ProgressiveList<ValidatorPqRegistration>;
/// The builder PQ registration requests of one execution payload. At most
/// `MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD`, checked like the
/// validator list's bound.
pub type BuilderPqRegistrationRequests = ProgressiveList<BuilderPqRegistrationRequest>;
/// The registered builder PQ material, at most one entry per builder.
pub type BuilderPqRegistrations = ProgressiveList<BuilderPqRegistration>;
/// The set sweep threshold requests of one execution payload (EIP-8148). At
/// most `MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD`, checked like the
/// registration lists' bounds.
pub type SweepThresholdRequests = ProgressiveList<SetSweepThresholdRequest>;

/// A validator's request to register PQ material. Its SSZ encoding is the
/// 140-byte record the validator predeploy contract returns.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct ValidatorPqRegistrationRequest {
    pub source_address: ExecutionAddress,
    pub validator_pubkey: BlsPubkey,
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub pq_data: PqData,
}

/// One validator's registered PQ material.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct ValidatorPqRegistration {
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub validator_index: ValidatorIndex,
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub pq_data: PqData,
}

/// A builder's request to register PQ material. Its SSZ encoding is the
/// 104-byte record the builder predeploy contract returns.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct BuilderPqRegistrationRequest {
    pub source_address: ExecutionAddress,
    pub builder_pubkey: BlsPubkey,
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub pq_data: BuilderPqData,
}

// By hand: `Default` is derived for arrays of at most 32 elements.
impl Default for BuilderPqRegistrationRequest {
    fn default() -> Self {
        Self {
            source_address: Default::default(),
            builder_pubkey: Default::default(),
            pq_data: [0; 36],
        }
    }
}

/// One builder's registered PQ material, keyed by the builder's BLS key
/// rather than its index: a builder index is reused once its builder has
/// withdrawn.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct BuilderPqRegistration {
    pub builder_pubkey: BlsPubkey,
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub pq_data: BuilderPqData,
}

// By hand, as for the request.
impl Default for BuilderPqRegistration {
    fn default() -> Self {
        Self {
            builder_pubkey: Default::default(),
            pq_data: [0; 36],
        }
    }
}

// ---------------------------------------------------------------------------
// Sweep thresholds (EIP-8148)
// ---------------------------------------------------------------------------

/// A compounding validator's request, from its withdrawal address, to have
/// the withdrawal sweep leave `threshold` rather than
/// `MAX_EFFECTIVE_BALANCE_ELECTRA` in its balance. Its SSZ encoding is the
/// 76-byte record the predeploy contract returns.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct SetSweepThresholdRequest {
    pub source_address: ExecutionAddress,
    pub validator_pubkey: BlsPubkey,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub threshold: Gwei,
}

// ---------------------------------------------------------------------------
// Execution requests and the payload envelope
// ---------------------------------------------------------------------------

/// Gloas's execution requests plus EIP-8483's two registration lists and
/// EIP-8148's sweep threshold list.
///
/// A different container from [`super::gloas::ExecutionRequests`] even when
/// both hold the same requests: the field count is mixed into a progressive
/// container's root. That is why the first heze block, whose parent's bid
/// committed to the gloas type, has its `parent_execution_requests` checked
/// against that type (see [`ExecutionRequests::to_gloas`]).
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
#[ssz(progressive_container)]
pub struct ExecutionRequests {
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub deposits: DepositRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub withdrawals: WithdrawalRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub consolidations: ConsolidationRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builder_deposits: BuilderDepositRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builder_exits: BuilderExitRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub validator_pq_registrations: ValidatorPqRegistrationRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builder_pq_registrations: BuilderPqRegistrationRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub sweep_thresholds: SweepThresholdRequests,
}

impl ExecutionRequests {
    /// These requests as gloas's container, or `None` when they carry a PQ
    /// registration or set sweep threshold request, which that container has
    /// no field for.
    ///
    /// For the block after the fork whose parent is a full gloas block:
    /// `process_parent_execution_payload` compares the root of this value with
    /// the parent bid's `execution_requests_root`.
    pub fn to_gloas(&self) -> Option<super::gloas::ExecutionRequests> {
        if !self.validator_pq_registrations.is_empty()
            || !self.builder_pq_registrations.is_empty()
            || !self.sweep_thresholds.is_empty()
        {
            return None;
        }
        Some(super::gloas::ExecutionRequests {
            deposits: self.deposits.clone(),
            withdrawals: self.withdrawals.clone(),
            consolidations: self.consolidations.clone(),
            builder_deposits: self.builder_deposits.clone(),
            builder_exits: self.builder_exits.clone(),
        })
    }
}

/// A gloas payload's requests in heze's container, with no PQ registration
/// or set sweep threshold request: what a proposer building on a full parent
/// from before the fork puts in `parent_execution_requests`.
impl From<super::gloas::ExecutionRequests> for ExecutionRequests {
    fn from(requests: super::gloas::ExecutionRequests) -> Self {
        Self {
            deposits: requests.deposits,
            withdrawals: requests.withdrawals,
            consolidations: requests.consolidations,
            builder_deposits: requests.builder_deposits,
            builder_exits: requests.builder_exits,
            validator_pq_registrations: Default::default(),
            builder_pq_registrations: Default::default(),
            sweep_thresholds: Default::default(),
        }
    }
}

/// Gloas's envelope, carrying heze's wider [`ExecutionRequests`].
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
#[ssz(progressive_container)]
pub struct ExecutionPayloadEnvelope {
    pub payload: ExecutionPayload,
    pub execution_requests: ExecutionRequests,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub builder_index: BuilderIndex,
    pub beacon_block_root: Root,
    pub parent_beacon_block_root: Root,
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct SignedExecutionPayloadEnvelope {
    pub message: ExecutionPayloadEnvelope,
    pub signature: BlsSignature,
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

/// Gloas's block body without `eth1_data` and `deposits` (EIP-8015), and with
/// `parent_execution_requests` now heze's [`ExecutionRequests`] (EIP-8483,
/// EIP-8148).
///
/// Thirteen positions, of which 1 (`eth1_data`) and 6 (`deposits`) are
/// inactive: the specification's `active_fields(width=13, gaps=(1, 6))`.
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
#[ssz(
    progressive_container,
    active_fields = [1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1]
)]
pub struct BeaconBlockBody {
    pub randao_reveal: BlsSignature,
    // Position 1 was `eth1_data`.
    pub graffiti: Bytes32,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub proposer_slashings: ProposerSlashings,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attester_slashings: AttesterSlashings,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attestations: Attestations,
    // Position 6 was `deposits`.
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub voluntary_exits: VoluntaryExits,
    pub sync_aggregate: SyncAggregate,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub bls_to_execution_changes: BlsToExecutionChanges,
    pub signed_execution_payload_bid: SignedExecutionPayloadBid,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub payload_attestations: PayloadAttestations,
    pub parent_execution_requests: ExecutionRequests,
}

impl BeaconBlockBody {
    /// An empty body, for parity with every earlier fork's `empty()`.
    pub fn empty() -> Self {
        Self::default()
    }
}

#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct BeaconBlock {
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub slot: Slot,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub proposer_index: ValidatorIndex,
    pub parent_root: Root,
    pub state_root: Root,
    pub body: BeaconBlockBody,
}

#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    SszEncode,
    SszDecode,
    HashTreeRoot,
)]
pub struct SignedBeaconBlock {
    pub message: BeaconBlock,
    pub signature: BlsSignature,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// The heze beacon state: gloas's 46 fields without the four EIP-8015
/// removes, then EIP-8483's two registration lists. 44 fields over 48
/// positions, in the specification's order.
///
/// Positions 8, 9 and 10 (`eth1_data`, `eth1_data_votes`,
/// `eth1_deposit_index`) and 28 (`deposit_requests_start_index`) are inactive:
/// the specification's `active_fields(width=48, gaps=(8, 9, 10, 28))`. Every
/// other field sits where gloas has it, so its generalized index is gloas's.
///
/// Not `#[derive(Default)]`, for the reason [`super::gloas::BeaconState`]
/// gives: several fields are vectors with no meaningful empty value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(
    progressive_container,
    active_fields = [
        1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    ]
)]
pub struct BeaconState {
    // -- Versioning --
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub genesis_time: u64,
    pub genesis_validators_root: Root,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub slot: Slot,
    pub fork: Fork,

    // -- History --
    pub latest_block_header: BeaconBlockHeader,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub block_roots: BlockRoots,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub state_roots: StateRoots,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub historical_roots: HistoricalRoots,

    // Positions 8 to 10 were `eth1_data`, `eth1_data_votes` and
    // `eth1_deposit_index`.

    // -- Registry --
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub validators: ProgressiveValidators,
    #[serde(with = "crate::beacon::serde_helpers::quoted_u64_seq")]
    pub balances: ProgressiveBalances,

    // -- Randomness --
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub randao_mixes: RandaoMixes,

    // -- Slashings --
    #[serde(with = "crate::beacon::serde_helpers::quoted_u64_seq")]
    pub slashings: Slashings,

    // -- Participation --
    #[serde(with = "crate::beacon::serde_helpers::quoted_u64_seq")]
    pub previous_epoch_participation: EpochParticipation,
    #[serde(with = "crate::beacon::serde_helpers::quoted_u64_seq")]
    pub current_epoch_participation: EpochParticipation,

    // -- Finality --
    #[serde(with = "crate::beacon::serde_helpers::ssz_hex")]
    pub justification_bits: JustificationBits,
    pub previous_justified_checkpoint: Checkpoint,
    pub current_justified_checkpoint: Checkpoint,
    pub finalized_checkpoint: Checkpoint,

    // -- Inactivity --
    #[serde(with = "crate::beacon::serde_helpers::quoted_u64_seq")]
    pub inactivity_scores: InactivityScores,

    // -- Sync committees --
    pub current_sync_committee: SyncCommittee,
    pub next_sync_committee: SyncCommittee,

    // -- Execution --
    pub latest_block_hash: ExecutionBlockHash,

    // -- Withdrawals --
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub next_withdrawal_index: WithdrawalIndex,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub next_withdrawal_validator_index: ValidatorIndex,

    // -- History (capella) --
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub historical_summaries: HistoricalSummaries,

    // Position 28 was `deposit_requests_start_index`.

    // -- Deposits, exits, and consolidations (electra) --
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub deposit_balance_to_consume: Gwei,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub exit_balance_to_consume: Gwei,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub earliest_exit_epoch: Epoch,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub consolidation_balance_to_consume: Gwei,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub earliest_consolidation_epoch: Epoch,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub pending_deposits: PendingDeposits,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub pending_partial_withdrawals: PendingPartialWithdrawals,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub pending_consolidations: PendingConsolidations,

    // -- Proposer lookahead (fulu) --
    #[serde(with = "crate::beacon::serde_helpers::quoted_u64_seq")]
    pub proposer_lookahead: ProposerLookahead,

    // -- Builders (gloas) --
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builders: Builders,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub next_withdrawal_builder_index: BuilderIndex,
    #[serde(with = "crate::beacon::serde_helpers::ssz_hex")]
    pub execution_payload_availability: ExecutionPayloadAvailability,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builder_pending_payments: BuilderPendingPayments,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builder_pending_withdrawals: BuilderPendingWithdrawals,
    pub latest_execution_payload_bid: ExecutionPayloadBid,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub payload_expected_withdrawals: Withdrawals,
    #[serde(serialize_with = "crate::beacon::serde_helpers::nested_quoted_u64_seq::serialize")]
    pub ptc_window: PayloadTimelinessCommitteeWindow,

    // -- Post-quantum registrations (EIP-8483) --
    /// The registered validator PQ material, at most one entry per validator.
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub validator_pq_registrations: ValidatorPqRegistrations,
    /// The registered builder PQ material, at most one entry per builder.
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builder_pq_registrations: BuilderPqRegistrations,
}

#[cfg(test)]
mod tests {
    use libssz::{SszDecode as _, SszEncode as _};

    use super::*;
    use crate::beacon::containers::gloas;
    use crate::beacon::containers::shared::Eth1Data;
    use crate::beacon::primitives::HashTreeRoot as _;

    fn validator_request(key: u8) -> ValidatorPqRegistrationRequest {
        let mut pq_data = [0; 72];
        pq_data[..PQ_PUBKEY_LENGTH].fill(key);
        ValidatorPqRegistrationRequest {
            source_address: Default::default(),
            validator_pubkey: Default::default(),
            pq_data,
        }
    }

    /// The predeploy contracts' record sizes the specification's notes give.
    #[test]
    fn request_records_have_the_predeploys_sizes() {
        let validator = validator_request(7);
        assert_eq!(validator.to_ssz().len(), 140);
        assert_eq!(BuilderPqRegistrationRequest::default().to_ssz().len(), 104);
        let decoded = ValidatorPqRegistrationRequest::from_ssz_bytes(&validator.to_ssz()).unwrap();
        assert_eq!(decoded, validator);
    }

    /// The state entries: an index and 72 bytes, a key and 36 bytes.
    #[test]
    fn registrations_have_fixed_sizes() {
        let validator = ValidatorPqRegistration {
            validator_index: 3,
            pq_data: [9; 72],
        };
        assert_eq!(validator.to_ssz().len(), 8 + 72);
        assert_eq!(BuilderPqRegistration::default().to_ssz().len(), 48 + 36);
        let decoded = ValidatorPqRegistration::from_ssz_bytes(&validator.to_ssz()).unwrap();
        assert_eq!(decoded, validator);
    }

    /// `Bytes72` merkleizes as three chunks, so two registrations that differ
    /// only in the last byte (in the third chunk, the RANDAO commitment's tail)
    /// have different roots, and so do two that differ in the key.
    #[test]
    fn both_halves_of_a_validators_material_are_committed_to() {
        let mut first = ValidatorPqRegistration {
            validator_index: 0,
            pq_data: [1; 72],
        };
        let root = first.hash_tree_root();
        first.pq_data[71] = 2;
        assert_ne!(first.hash_tree_root(), root);
        first.pq_data[71] = 1;
        first.pq_data[0] = 2;
        assert_ne!(first.hash_tree_root(), root);
    }

    /// A builder's material is a 36-byte hex string in JSON.
    #[test]
    fn a_builder_request_round_trips_through_json() {
        let request = BuilderPqRegistrationRequest {
            pq_data: [0xb7; 36],
            ..Default::default()
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["pq_data"], format!("0x{}", "b7".repeat(36)));
        let decoded: BuilderPqRegistrationRequest = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, request);
    }

    /// The same five lists merkleize differently under the two forks'
    /// containers: eight positions against five.
    #[test]
    fn empty_requests_have_a_different_root_than_gloas() {
        assert_ne!(
            ExecutionRequests::default().hash_tree_root(),
            gloas::ExecutionRequests::default().hash_tree_root()
        );
    }

    /// The root of an empty heze `ExecutionRequests`, eight lists wide
    /// (EIP-8148's `sweep_thresholds` included), as the specification's
    /// executable spec and the genesis tooling (eth-beacon-genesis,
    /// go-eth2-client) compute it. A genesis bid commits to it, so a client
    /// that disagrees cannot follow the chain from its first block.
    #[test]
    fn empty_requests_have_the_pinned_root() {
        assert_eq!(
            format!("{:x}", ExecutionRequests::default().hash_tree_root()),
            "881cec4af8c549b569691d3d5fdb45e294f1e60de8e261d2f8b3e325caf702df"
        );
    }

    /// The predeploy contract's record: a 20-byte address, a 48-byte key and
    /// an 8-byte threshold.
    #[test]
    fn a_sweep_threshold_request_is_the_predeploys_record() {
        let request = SetSweepThresholdRequest {
            source_address: ExecutionAddress::repeat_byte(0x11),
            validator_pubkey: BlsPubkey([0x22; 48]),
            threshold: 128_000_000_000,
        };
        let bytes = request.to_ssz();
        assert_eq!(bytes.len(), 20 + 48 + 8);
        assert_eq!(bytes[68..], 128_000_000_000u64.to_le_bytes());
        let decoded = SetSweepThresholdRequest::from_ssz_bytes(&bytes).unwrap();
        assert_eq!(decoded, request);
    }

    /// The threshold is a quoted integer in JSON, like every Beacon API
    /// `Gwei` (`WithdrawalRequest.amount` among them).
    #[test]
    fn a_sweep_threshold_request_round_trips_through_json() {
        let request = SetSweepThresholdRequest {
            source_address: ExecutionAddress::repeat_byte(0x11),
            validator_pubkey: BlsPubkey([0x22; 48]),
            threshold: 2_048_000_000_000,
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["threshold"], "2048000000000");
        assert_eq!(json["source_address"], format!("0x{}", "11".repeat(20)));
        let decoded: SetSweepThresholdRequest = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, request);
    }

    /// The new list changes the root even when it is the only one carrying a
    /// request, and comes out of JSON under its specification name.
    #[test]
    fn requests_carry_the_sweep_threshold_list() {
        let mut requests = ExecutionRequests::default();
        requests
            .sweep_thresholds
            .push(SetSweepThresholdRequest::default());
        assert_ne!(
            requests.hash_tree_root(),
            ExecutionRequests::default().hash_tree_root()
        );
        let decoded = ExecutionRequests::from_ssz_bytes(&requests.to_ssz()).unwrap();
        assert_eq!(decoded, requests);

        let json = serde_json::to_value(&requests).unwrap();
        assert_eq!(json["sweep_thresholds"][0]["threshold"], "0");
        let from_json: ExecutionRequests = serde_json::from_value(json).unwrap();
        assert_eq!(from_json, requests);
    }

    /// The conversion a proposer does at the fork boundary, and the check the
    /// first heze block's `parent_execution_requests` goes through.
    #[test]
    fn gloas_requests_convert_both_ways_unless_a_heze_request_is_present() {
        let gloas_requests = gloas::ExecutionRequests::default();
        let requests = ExecutionRequests::from(gloas_requests.clone());
        assert!(requests.validator_pq_registrations.is_empty());
        assert!(requests.builder_pq_registrations.is_empty());
        assert!(requests.sweep_thresholds.is_empty());
        assert_eq!(requests.to_gloas(), Some(gloas_requests));

        let mut with_sweep_threshold = ExecutionRequests::default();
        with_sweep_threshold
            .sweep_thresholds
            .push(SetSweepThresholdRequest::default());
        assert_eq!(with_sweep_threshold.to_gloas(), None);

        let mut with_validator = ExecutionRequests::default();
        with_validator
            .validator_pq_registrations
            .push(validator_request(1));
        assert_eq!(with_validator.to_gloas(), None);

        let mut with_builder = ExecutionRequests::default();
        with_builder
            .builder_pq_registrations
            .push(BuilderPqRegistrationRequest::default());
        assert_eq!(with_builder.to_gloas(), None);
    }

    /// EIP-8015: the two fields gloas's body carries and heze's does not take
    /// their bytes out of the encoding, and nothing else changes it.
    #[test]
    fn an_empty_body_is_gloas_without_eth1_data_and_deposits() {
        let heze = BeaconBlockBody::empty().to_ssz();
        let gloas = gloas::BeaconBlockBody::empty().to_ssz();
        // `eth1_data` is fixed-size, `deposits` an offset, and the wider
        // `ExecutionRequests` adds three offsets of its own.
        let eth1_data = Eth1Data::default().to_ssz().len();
        let offset = 4;
        assert_eq!(heze.len() + eth1_data + offset, gloas.len() + 3 * offset);

        let decoded = BeaconBlockBody::from_ssz_bytes(&heze).unwrap();
        assert_eq!(decoded, BeaconBlockBody::empty());
    }

    /// The inactive positions are part of what the root commits to, so a heze
    /// body and a gloas one never share a root.
    #[test]
    fn an_empty_body_has_a_different_root_than_gloas() {
        assert_ne!(
            BeaconBlockBody::empty().hash_tree_root(),
            gloas::BeaconBlockBody::empty().hash_tree_root()
        );
    }

    #[test]
    fn a_block_round_trips_through_ssz_and_json() {
        let mut block = SignedBeaconBlock::default();
        block.message.slot = 33;
        block.message.proposer_index = 5;
        block
            .message
            .body
            .parent_execution_requests
            .validator_pq_registrations
            .push(validator_request(4));

        let decoded = SignedBeaconBlock::from_ssz_bytes(&block.to_ssz()).unwrap();
        assert_eq!(decoded, block);

        let json = serde_json::to_value(&block).unwrap();
        let body = &json["message"]["body"];
        assert!(body.get("eth1_data").is_none());
        assert!(body.get("deposits").is_none());
        let request = &body["parent_execution_requests"]["validator_pq_registrations"][0];
        assert_eq!(
            request["pq_data"],
            format!("0x{}{}", "04".repeat(36), "00".repeat(36))
        );
        let from_json: SignedBeaconBlock = serde_json::from_value(json).unwrap();
        assert_eq!(from_json, block);
    }
}
