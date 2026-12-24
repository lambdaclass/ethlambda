//! Containers whose shape is specific to heze (consensus-specs
//! `specs/heze` at v1.7.3: the registration shape of #5987 and #5990, which
//! hegota-devnet-1 runs).
//!
//! Heze is gloas with three EIPs:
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
//!   first 40 bytes to be unique; a later fork that moves to post-quantum
//!   signatures is what reads it. A validator's request whose material starts
//!   with 32 zero bytes is instead a consolidation into the validator whose
//!   BLS key fills the rest (#5987), recorded with zeroed material and the
//!   target's index, for that later fork to apply. Every entry records the
//!   slot it was last written at (#5990), so that fork can take only
//!   finalized registrations, and a validator's entry the sweep threshold it
//!   asked for, which nothing reads in this fork either.
//! - **EIP-8365** changes no container: it is a rule of
//!   `apply_pending_deposit`.
//!
//! Every container not defined here is gloas's, unchanged.
//!
//! The sizes of the registered material (80 bytes for a validator, 40 for a
//! builder) follow leanVM 0.24's 160-bit leanXMSS: a 40-byte public key and a
//! 40-byte VRF root (consensus-specs #5987, ethereum/EIPs#12927).
//! hegota-devnet-0 ran #5980's 72 and 36, for 144-bit keys, and the commit it
//! first named had 64 and 32. They are named once here ([`PqData`],
//! [`BuilderPqData`], [`PQ_PUBKEY_LENGTH`]) because they keep moving. Until a
//! registration is made, every size gives the same roots: an empty list's
//! root does not depend on its element type.

use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::ProgressiveList;

use super::altair::{SyncAggregate, SyncCommittee};
use super::deneb::VersionedHashes;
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
use crate::beacon::constants::{VRF_ROOT_SIZE, XMSS_PUBLIC_KEY_SIZE};
use crate::beacon::preset::{self, Const};
use crate::beacon::preset_sized::PresetProgressiveList;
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
pub const PQ_PUBKEY_LENGTH: usize = XMSS_PUBLIC_KEY_SIZE;

/// How many leading zero bytes make a validator's request a consolidation
/// rather than a registration of material. The rest of its PQ data is the
/// target's BLS public key.
pub const CONSOLIDATION_PREFIX_LENGTH: usize = 32;

/// A validator's registered PQ material (`Bytes80`): a leanXMSS public key,
/// then a RANDAO commitment (a leanVRF root), 40 bytes each. In a
/// consolidation request, [`CONSOLIDATION_PREFIX_LENGTH`] zero bytes and then
/// the target's BLS key.
pub type PqData = [u8; PQ_PUBKEY_LENGTH + VRF_ROOT_SIZE];

/// A builder's registered PQ material (`Bytes40`): a leanXMSS public key
/// alone, since builders do not contribute to RANDAO.
pub type BuilderPqData = [u8; PQ_PUBKEY_LENGTH];

const _: () = assert!(size_of::<PqData>() == 80 && size_of::<BuilderPqData>() == 40);
// A consolidation request's target key is exactly what follows its prefix.
const _: () = assert!(
    size_of::<PqData>() - CONSOLIDATION_PREFIX_LENGTH == crate::beacon::primitives::BLS_PUBKEY_SIZE
);

/// The validator PQ registration requests of one execution payload, at most
/// `MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD`.
pub type ValidatorPqRegistrationRequests = PresetProgressiveList<
    ValidatorPqRegistrationRequest,
    Const<{ preset::MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD as usize }>,
>;
/// The registered validator PQ material, at most one entry per validator.
pub type ValidatorPqRegistrations = ProgressiveList<ValidatorPqRegistration>;
/// The builder PQ registration requests of one execution payload, at most
/// `MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD`.
pub type BuilderPqRegistrationRequests = PresetProgressiveList<
    BuilderPqRegistrationRequest,
    Const<{ preset::MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD as usize }>,
>;
/// The registered builder PQ material, at most one entry per builder.
pub type BuilderPqRegistrations = ProgressiveList<BuilderPqRegistration>;

/// A validator's request to register PQ material, or to consolidate into
/// another validator at the fork that moves to post-quantum signatures. Its
/// SSZ encoding is the 150-byte record the validator predeploy contract
/// returns.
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
    /// The sweep threshold the validator asks for, in ETH. Recorded, not
    /// read, in heze; a consolidation must ask for zero.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub sweep_threshold: u16,
}

impl ValidatorPqRegistrationRequest {
    /// The BLS key of the validator this request consolidates into, or `None`
    /// when it registers material: a request is a consolidation when its PQ
    /// data starts with [`CONSOLIDATION_PREFIX_LENGTH`] zero bytes.
    pub fn consolidation_target(&self) -> Option<BlsPubkey> {
        let (prefix, target) = self.pq_data.split_at(CONSOLIDATION_PREFIX_LENGTH);
        if prefix.iter().any(|&byte| byte != 0) {
            return None;
        }
        let target = target
            .try_into()
            .expect("the rest of the PQ data is one BLS key, as asserted above");
        Some(BlsPubkey(target))
    }
}

/// One validator's registered PQ material, or its registered consolidation.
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
    /// Zero for a consolidation.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub pq_data: PqData,
    /// `validator_index` itself for a registration of material, the
    /// validator consolidated into for a consolidation.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub target_index: ValidatorIndex,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub sweep_threshold: u16,
    /// The slot of the latest write to this entry.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub slot: Slot,
}

impl ValidatorPqRegistration {
    /// Whether this entry registers the validator's own material, rather than
    /// a consolidation into another validator.
    pub fn is_for_itself(&self) -> bool {
        self.target_index == self.validator_index
    }
}

/// A builder's request to register PQ material. Its SSZ encoding is the
/// 108-byte record the builder predeploy contract returns.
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
            pq_data: [0; PQ_PUBKEY_LENGTH],
        }
    }
}

/// One builder's registered PQ material, keyed by the builder's BLS key
/// rather than its index: a builder index is reused once its builder has
/// withdrawn. An exit keeps it, so a builder that later registers under the
/// same BLS key inherits it. Like a validator's, it records the slot it was
/// last written at.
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
    /// The slot of the latest write to this registration.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub slot: Slot,
}

// By hand, as for the request.
impl Default for BuilderPqRegistration {
    fn default() -> Self {
        Self {
            builder_pubkey: Default::default(),
            pq_data: [0; PQ_PUBKEY_LENGTH],
            slot: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Execution requests and the payload envelope
// ---------------------------------------------------------------------------

/// Gloas's execution requests plus EIP-8483's two registration lists.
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
}

impl ExecutionRequests {
    /// These requests as gloas's container, or `None` when they carry a PQ
    /// registration request, which that container has no field for.
    ///
    /// For the block after the fork whose parent is a full gloas block:
    /// `process_parent_execution_payload` compares the root of this value with
    /// the parent bid's `execution_requests_root`.
    pub fn to_gloas(&self) -> Option<super::gloas::ExecutionRequests> {
        if !self.validator_pq_registrations.is_empty() || !self.builder_pq_registrations.is_empty()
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
/// request: what a proposer building on a full parent from before the fork
/// puts in `parent_execution_requests`.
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
        }
    }
}

/// What a node hands its execution engine to validate a revealed payload:
/// gloas's request, carrying heze's wider [`ExecutionRequests`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct NewPayloadRequest {
    pub execution_payload: ExecutionPayload,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub versioned_hashes: VersionedHashes,
    pub parent_beacon_block_root: Root,
    pub execution_requests: ExecutionRequests,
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

/// The positions of [`BeaconBlockBody`]'s inactive fields, ascending: the
/// specification's `active_fields(width=13, gaps=(1, 6))`.
pub const BEACON_BLOCK_BODY_INACTIVE_FIELDS: [usize; 2] = [1, 6];

/// Gloas's block body without `eth1_data` and `deposits` (EIP-8015), and with
/// `parent_execution_requests` now heze's [`ExecutionRequests`] (EIP-8483).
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

/// The positions of [`BeaconState`]'s inactive fields, ascending: the
/// specification's `active_fields(width=48, gaps=(8, 9, 10, 28))`.
pub const BEACON_STATE_INACTIVE_FIELDS: [usize; 4] = [8, 9, 10, 28];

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
        let mut pq_data = [0; 80];
        pq_data[..PQ_PUBKEY_LENGTH].fill(key);
        ValidatorPqRegistrationRequest {
            source_address: Default::default(),
            validator_pubkey: Default::default(),
            pq_data,
            sweep_threshold: 0,
        }
    }

    fn validator_registration(validator_index: u64, byte: u8) -> ValidatorPqRegistration {
        ValidatorPqRegistration {
            validator_index,
            pq_data: [byte; 80],
            target_index: validator_index,
            sweep_threshold: 0,
            slot: 0,
        }
    }

    fn sha256(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        use sha2::{Digest as _, Sha256};
        Sha256::new()
            .chain_update(left)
            .chain_update(right)
            .finalize()
            .into()
    }

    /// `value` as one little-endian 32-byte chunk, as SSZ packs a `uint64`
    /// (or a `uint16`).
    fn uint64_chunk(value: u64) -> [u8; 32] {
        let mut chunk = [0; 32];
        chunk[..8].copy_from_slice(&value.to_le_bytes());
        chunk
    }

    /// The root of `bytes` as a `ByteVector`: its 32-byte chunks, the last
    /// zero-padded, merkleized over the next power of two.
    fn byte_vector_root(bytes: &[u8]) -> [u8; 32] {
        merkleize(
            bytes
                .chunks(32)
                .map(|chunk| {
                    let mut padded = [0; 32];
                    padded[..chunk.len()].copy_from_slice(chunk);
                    padded
                })
                .collect(),
        )
    }

    /// `chunks` merkleized over the next power of two.
    fn merkleize(mut layer: Vec<[u8; 32]>) -> [u8; 32] {
        layer.resize(layer.len().next_power_of_two(), [0; 32]);
        while layer.len() > 1 {
            layer = layer
                .chunks(2)
                .map(|pair| sha256(&pair[0], &pair[1]))
                .collect();
        }
        layer[0]
    }

    /// The predeploy contracts' record sizes the specification's notes give
    /// (and ethereum/EIPs#12927's contracts return): 20 + 48 + 80 + 2 and
    /// 20 + 48 + 40.
    #[test]
    fn request_records_have_the_predeploys_sizes() {
        let validator = validator_request(7);
        assert_eq!(validator.to_ssz().len(), 150);
        assert_eq!(BuilderPqRegistrationRequest::default().to_ssz().len(), 108);
        let decoded = ValidatorPqRegistrationRequest::from_ssz_bytes(&validator.to_ssz()).unwrap();
        assert_eq!(decoded, validator);
    }

    /// The sweep threshold is the record's last two bytes, little-endian, as
    /// the contract writes it after the PQ data.
    #[test]
    fn the_sweep_threshold_closes_the_validator_record() {
        let request = ValidatorPqRegistrationRequest {
            sweep_threshold: 0x0800,
            ..validator_request(7)
        };
        let bytes = request.to_ssz();
        assert_eq!(bytes[148..], [0x00, 0x08]);
        assert_eq!(bytes[68..68 + PQ_PUBKEY_LENGTH], [7; PQ_PUBKEY_LENGTH]);
    }

    /// The state entries: an index, 80 bytes, a target index, a threshold and
    /// a slot; a key, 40 bytes and a slot.
    #[test]
    fn registrations_have_fixed_sizes() {
        let validator = ValidatorPqRegistration {
            target_index: 5,
            sweep_threshold: 2_048,
            slot: 77,
            ..validator_registration(3, 9)
        };
        assert_eq!(validator.to_ssz().len(), 8 + 80 + 8 + 2 + 8);
        assert_eq!(BuilderPqRegistration::default().to_ssz().len(), 48 + 40 + 8);
        let decoded = ValidatorPqRegistration::from_ssz_bytes(&validator.to_ssz()).unwrap();
        assert_eq!(decoded, validator);
        // The slot is the last 8 bytes, little endian.
        assert_eq!(validator.to_ssz()[98..], 77u64.to_le_bytes());
    }

    /// A truncated or overlong record is refused, not read short: a 148-byte
    /// record (the one before #5987) included.
    #[test]
    fn a_registration_of_the_wrong_length_does_not_decode() {
        let bytes = BuilderPqRegistration::default().to_ssz();
        assert!(BuilderPqRegistration::from_ssz_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(BuilderPqRegistration::from_ssz_bytes(&longer).is_err());
        let request = validator_request(1).to_ssz();
        assert!(ValidatorPqRegistrationRequest::from_ssz_bytes(&request[..148]).is_err());
    }

    /// The root of a validator registration, merkleized by hand: five field
    /// roots padded to eight, `Bytes80` itself three chunks padded to four.
    #[test]
    fn a_validator_registration_merkleizes_as_the_specification_says() {
        let mut pq_data = [0; 80];
        for (i, byte) in pq_data.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let registration = ValidatorPqRegistration {
            validator_index: 0x0102_0304,
            pq_data,
            target_index: 0x0506,
            sweep_threshold: 0x0800,
            slot: 0xdead_beef,
        };
        let fields = vec![
            uint64_chunk(registration.validator_index),
            byte_vector_root(&pq_data),
            uint64_chunk(registration.target_index),
            uint64_chunk(registration.sweep_threshold.into()),
            uint64_chunk(registration.slot),
        ];
        assert_eq!(registration.hash_tree_root().0, merkleize(fields));
    }

    /// The same for a builder registration: a 48-byte key (two chunks), the
    /// 40-byte material (two chunks) and the slot.
    #[test]
    fn a_builder_registration_merkleizes_as_the_specification_says() {
        let registration = BuilderPqRegistration {
            builder_pubkey: BlsPubkey([0xab; 48]),
            pq_data: [0xcd; 40],
            slot: 9,
        };
        let fields = vec![
            byte_vector_root(&[0xab; 48]),
            byte_vector_root(&[0xcd; 40]),
            uint64_chunk(9),
        ];
        assert_eq!(registration.hash_tree_root().0, merkleize(fields));
    }

    /// `Bytes80` merkleizes as three chunks, so two registrations that differ
    /// only in the last byte (in the third chunk, the RANDAO commitment's tail)
    /// have different roots, and so do two that differ in the key. The fields
    /// #5987 and #5990 add are committed to as well.
    #[test]
    fn every_field_of_a_validators_registration_is_committed_to() {
        let first = validator_registration(0, 1);
        let root = first.hash_tree_root();
        let mut changed = first.clone();
        changed.pq_data[79] = 2;
        assert_ne!(changed.hash_tree_root(), root);
        let mut changed = first.clone();
        changed.pq_data[0] = 2;
        assert_ne!(changed.hash_tree_root(), root);
        for changed in [
            ValidatorPqRegistration {
                target_index: 1,
                ..first.clone()
            },
            ValidatorPqRegistration {
                sweep_threshold: 1,
                ..first.clone()
            },
            ValidatorPqRegistration {
                slot: 1,
                ..first.clone()
            },
        ] {
            assert_ne!(changed.hash_tree_root(), root);
        }
    }

    /// A request is a consolidation only when all 32 leading bytes are zero,
    /// and its target is the 48 bytes after them.
    #[test]
    fn a_zero_prefix_makes_a_request_a_consolidation() {
        assert_eq!(validator_request(7).consolidation_target(), None);

        let target = BlsPubkey([0x3c; 48]);
        let mut request = validator_request(0);
        request.pq_data[CONSOLIDATION_PREFIX_LENGTH..].copy_from_slice(&target.0);
        assert_eq!(request.consolidation_target(), Some(target));

        // One set byte anywhere in the prefix makes it a registration.
        request.pq_data[CONSOLIDATION_PREFIX_LENGTH - 1] = 1;
        assert_eq!(request.consolidation_target(), None);
    }

    #[test]
    fn a_registration_is_for_itself_when_it_targets_its_own_validator() {
        let own = validator_registration(4, 1);
        assert!(own.is_for_itself());
        let consolidation = ValidatorPqRegistration {
            target_index: 9,
            ..validator_registration(4, 0)
        };
        assert!(!consolidation.is_for_itself());
    }

    /// A builder's material is a 40-byte hex string in JSON, and its slot a
    /// quoted integer.
    #[test]
    fn a_builder_registration_round_trips_through_json() {
        let request = BuilderPqRegistrationRequest {
            pq_data: [0xb7; 40],
            ..Default::default()
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["pq_data"], format!("0x{}", "b7".repeat(40)));
        let decoded: BuilderPqRegistrationRequest = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, request);

        let registration = BuilderPqRegistration {
            pq_data: [0xb7; 40],
            slot: 12,
            ..Default::default()
        };
        let json = serde_json::to_value(&registration).unwrap();
        assert_eq!(json["pq_data"], format!("0x{}", "b7".repeat(40)));
        assert_eq!(json["slot"], "12");
        let decoded: BuilderPqRegistration = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, registration);
    }

    /// The sweep threshold is a quoted integer in JSON, like every other.
    #[test]
    fn a_validator_request_round_trips_through_json() {
        let request = ValidatorPqRegistrationRequest {
            sweep_threshold: 2_048,
            ..validator_request(0xb7)
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["sweep_threshold"], "2048");
        let decoded: ValidatorPqRegistrationRequest = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, request);
    }

    /// Material of the wrong width is refused from JSON, as from SSZ.
    #[test]
    fn material_of_the_wrong_width_does_not_parse_from_json() {
        let mut json = serde_json::to_value(BuilderPqRegistrationRequest::default()).unwrap();
        json["pq_data"] = format!("0x{}", "00".repeat(36)).into();
        assert!(serde_json::from_value::<BuilderPqRegistrationRequest>(json).is_err());
    }

    /// The same five lists merkleize differently under the two forks'
    /// containers: seven positions against five.
    #[test]
    fn empty_requests_have_a_different_root_than_gloas() {
        assert_ne!(
            ExecutionRequests::default().hash_tree_root(),
            gloas::ExecutionRequests::default().hash_tree_root()
        );
    }

    /// The root of a payload without requests, which every bid on one commits
    /// to, a genesis state's included. The value is consensus-specs v1.7.3's
    /// `ssz_static` vector (heze's and izar's `ExecutionRequests`, `ssz_nil`):
    /// a list more or less in the container is another root.
    #[test]
    fn empty_requests_have_the_specifications_root() {
        assert_eq!(
            hex::encode(ExecutionRequests::default().hash_tree_root().0),
            "0b80410cfa53bcf5287d3c0fe0a5aed81982300c242b365a7bb2ee5af2a5c661"
        );
    }

    /// The conversion a proposer does at the fork boundary, and the check the
    /// first heze block's `parent_execution_requests` goes through.
    #[test]
    fn gloas_requests_convert_both_ways_unless_a_pq_request_is_present() {
        let gloas_requests = gloas::ExecutionRequests::default();
        let requests = ExecutionRequests::from(gloas_requests.clone());
        assert!(requests.validator_pq_registrations.is_empty());
        assert!(requests.builder_pq_registrations.is_empty());
        assert_eq!(requests.to_gloas(), Some(gloas_requests));

        let mut with_validator = ExecutionRequests::default();
        with_validator
            .validator_pq_registrations
            .push(validator_request(1))
            .unwrap();
        assert_eq!(with_validator.to_gloas(), None);

        let mut with_builder = ExecutionRequests::default();
        with_builder
            .builder_pq_registrations
            .push(BuilderPqRegistrationRequest::default())
            .unwrap();
        assert_eq!(with_builder.to_gloas(), None);
    }

    /// EIP-8015: the two fields gloas's body carries and heze's does not take
    /// their bytes out of the encoding, and nothing else changes it.
    #[test]
    fn an_empty_body_is_gloas_without_eth1_data_and_deposits() {
        let heze = BeaconBlockBody::empty().to_ssz();
        let gloas = gloas::BeaconBlockBody::empty().to_ssz();
        // `eth1_data` is fixed-size, `deposits` an offset, and the wider
        // `ExecutionRequests` adds two offsets of its own.
        let eth1_data = Eth1Data::default().to_ssz().len();
        let offset = 4;
        assert_eq!(heze.len() + eth1_data + offset, gloas.len() + 2 * offset);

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
            .push(validator_request(4))
            .unwrap();

        let decoded = SignedBeaconBlock::from_ssz_bytes(&block.to_ssz()).unwrap();
        assert_eq!(decoded, block);

        let json = serde_json::to_value(&block).unwrap();
        let body = &json["message"]["body"];
        assert!(body.get("eth1_data").is_none());
        assert!(body.get("deposits").is_none());
        let request = &body["parent_execution_requests"]["validator_pq_registrations"][0];
        assert_eq!(
            request["pq_data"],
            format!("0x{}{}", "04".repeat(40), "00".repeat(40))
        );
        let from_json: SignedBeaconBlock = serde_json::from_value(json).unwrap();
        assert_eq!(from_json, block);
    }
}
