//! Containers whose shape is specific to the PQ fork (consensus-specs
//! `specs/pq`, at `eda0e51e7ff0411b57e2947a285225c4f5ad059a` on the
//! `pq-orbit` branch), which builds on heze.
//!
//! The fork replaces BLS with leanXMSS at 160 bits and makes every signature
//! stand alone:
//!
//! - **EIP-8530**: every signed container trades its `BLSSignature` for an
//!   [`XmssSignature`]; [`Validator`] and the builders hold an [`XmssPubkey`]
//!   where earlier forks hold a 48-byte BLS key, and a validator gains a
//!   [`VrfRoot`]; the RANDAO reveal becomes a [`VrfProof`]; BLS-to-execution
//!   changes and payload attestations leave the block body, and heze's
//!   registrations leave the state.
//! - **EIP-8558**: no aggregation. An [`Attestation`] carries one signature
//!   per attester ([`XmssSignatures`]), and the state holds the attesting sets
//!   (a core and an orbit) of three epochs ([`AttestingSets`]).
//! - **EIP-8205**: execution-layer preregistrations bind an XMSS key to its
//!   withdrawal credentials (and a validator's to its VRF root) ahead of its
//!   deposit.
//! - **EIP-8390**: no sync committee, in the body or the state.
//! - **EIP-8531**: voluntary exits come from the execution layer, not the
//!   block body.
//!
//! # Gaps
//!
//! The block body and the state are EIP-7495 progressive containers, so a
//! field the fork removes leaves a gap in the merkle tree rather than shifting
//! every later field. Each `active_fields` attribute below spells the
//! specification's `active_fields(width=.., gaps=(..))` out bit by bit.
//!
//! # Reshaped through a member
//!
//! The specification lists the containers it modifies; several more change
//! shape only because a member does, and get a PQ type of their own here:
//! [`ExecutionPayloadEnvelope`] and [`NewPayloadRequest`] (through
//! [`ExecutionRequests`]), [`BeaconBlock`] (through [`BeaconBlockBody`]),
//! [`ProposerSlashing`] (through [`SignedBeaconBlockHeader`]),
//! [`AttesterSlashing`] (through [`IndexedAttestation`]) and the PTC window
//! (through `PTC_SIZE_IZAR`). The execution-layer request containers the
//! specification re-declares with `Bytes48` keys and `Bytes96` signatures
//! encode and merkleize exactly as gloas's do, so gloas's are used.
//!
//! # Two registry records with the shared shape in memory
//!
//! [`Validator`] and the builders in [`Builders`] hold the specification's
//! 40-byte [`XmssPubkey`]. In memory they keep the earlier forks' records
//! ([`shared::Validator`], [`gloas::Builder`]) with the key in its 48-byte
//! request form, `XMSS_DEPOSIT_PREFIX` (8 zero bytes) then the XMSS key
//! ([`XmssPubkey::to_request_key`]): the form the specification itself writes
//! a validator's key into a pending deposit with, and compares an
//! execution-layer request's key against. Their SSZ encoding and
//! merkleization go through the specification's own field lists
//! ([`ValidatorRecord`], [`BuilderRecord`]), so their bytes and roots are the
//! PQ containers' exactly. Code that reads a validator's balance, epochs or
//! credentials can then read a PQ record as it reads any other fork's.
//!
//! The 48-byte form is lossless only while its prefix is zero, so a record
//! is only ever built from an [`XmssPubkey`] ([`ValidatorRecord`],
//! [`BuilderRecord`], [`Builders::push`]): the records are not public fields,
//! [`Builders`] hands out no mutable gloas list, and the wire conversion reads
//! the key back with [`XmssPubkey::from_registry_key`], which refuses a
//! non-zero prefix instead of dropping it. No rule writes a key once a record
//! exists, so encoding a registry and decoding it again gives back the
//! registry it encoded.

use libssz::{DecodeError, SszDecode, SszEncode};
use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_merkle::{Node, Sha256Hasher};
use libssz_types::{ProgressiveList, SszVector};

use super::deneb::VersionedHashes;
use super::electra::CommitteeBits;
use super::fulu::ProposerLookahead;
use super::gloas::{
    self, AggregationBits, AttestingIndices, BuilderDepositRequests, BuilderExitRequests,
    BuilderIndex, BuilderPendingPayments, BuilderPendingWithdrawals, ConsolidationRequests,
    DepositRequests, EpochParticipation, ExecutionPayload, ExecutionPayloadAvailability,
    ExecutionPayloadBid, InactivityScores, PayloadAttestationData, PendingConsolidations,
    PendingDeposits, PendingPartialWithdrawals, ProposerPreferences, WithdrawalRequests,
    Withdrawals,
};
use super::heze::{BuilderPqRegistrationRequests, ValidatorPqRegistrationRequests};
use super::shared::{
    self, AttestationData, BeaconBlockHeader, BlockRoots, Checkpoint, Fork, HistoricalRoots,
    HistoricalSummaries, JustificationBits, ProgressiveBalances, RandaoMixes, Slashings,
    StateRoots,
};
use crate::beacon::bounded_progressive::BoundedProgressiveList;
use crate::beacon::constants::VRF_TREE_DEPTH;
use crate::beacon::preset::{self, Const};
use crate::beacon::preset_sized::PresetVector;
use crate::beacon::primitives::{
    Bytes32, Bytes40, CommitteeIndex, Epoch, ExecutionAddress, ExecutionBlockHash, Gwei, Root,
    Slot, ValidatorIndex, VrfRoot, WithdrawalIndex, XmssPubkey, XmssSignature,
};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// The XMSS signatures of an attestation's participants, one per attester in
/// the order of their validator indices (`XMSSSignatures`, limited to
/// `MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT`).
pub type XmssSignatures = BoundedProgressiveList<XmssSignature, preset::MaxValidatorsPerSlot>;

/// A slot's VRF secret, then its leaf's Merkle branch: the PQ fork's RANDAO
/// reveal (`VRFProof`, `Vector[Bytes40, VRF_TREE_DEPTH + 1]`). A vector of
/// 40-byte values, not one byte vector: each value is a subtree of the root.
pub type VrfProof = SszVector<Bytes40, { VRF_TREE_DEPTH + 1 }>;

/// The attestations a block carries (`Attestations`, `LIMIT =
/// MAX_ATTESTATIONS_PQ`).
pub type Attestations = BoundedProgressiveList<Attestation, Const<{ preset::MAX_ATTESTATIONS_PQ }>>;
/// The attester slashings a block carries (`AttesterSlashings`, `LIMIT =
/// MAX_ATTESTER_SLASHINGS_PQ`, which the presets disagree on).
pub type AttesterSlashings =
    BoundedProgressiveList<AttesterSlashing, preset::MaxAttesterSlashingsPq>;
/// The proposer slashings a block carries: gloas's bound, PQ's element.
pub type ProposerSlashings =
    BoundedProgressiveList<ProposerSlashing, Const<{ preset::MAX_PROPOSER_SLASHINGS }>>;

/// The validator preregistration requests of one execution payload.
pub type ValidatorPreregistrationRequests = BoundedProgressiveList<
    ValidatorPreregistrationRequest,
    Const<{ preset::MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD as usize }>,
>;
/// The builder preregistration requests of one execution payload.
pub type BuilderPreregistrationRequests = BoundedProgressiveList<
    BuilderPreregistrationRequest,
    Const<{ preset::MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD as usize }>,
>;
/// The validator preregistrations the state holds (`LIMIT = None`; at most
/// `PREREGISTRATIONS_LIMIT`, which processing checks, not the type).
pub type ValidatorPreregistrations = ProgressiveList<ValidatorPreregistration>;
/// The builder preregistrations the state holds (`LIMIT = None`).
pub type BuilderPreregistrations = ProgressiveList<BuilderPreregistration>;
/// The voluntary exit requests of one execution payload.
pub type VoluntaryExitRequests = BoundedProgressiveList<
    VoluntaryExitRequest,
    Const<{ preset::MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD as usize }>,
>;

/// The set-sweep-threshold requests of one execution payload
/// (`SweepThresholdRequests`, Izar).
pub type SweepThresholdRequests = BoundedProgressiveList<
    SetSweepThresholdRequest,
    Const<{ preset::MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD as usize }>,
>;

/// The validator indices of a core or an orbit (`AttestingSetIndices`,
/// `LIMIT = ATTESTING_SET_LIMIT`).
pub type AttestingSetIndices =
    BoundedProgressiveList<ValidatorIndex, Const<{ preset::ATTESTING_SET_LIMIT }>>;
/// The attesting sets of the previous, current and next epochs, at the
/// position of the epoch modulo `ATTESTING_SET_EPOCHS`.
pub type AttestingSets = SszVector<AttestingSet, { preset::ATTESTING_SET_EPOCHS }>;

/// The payload timeliness committee of a slot, `PTC_SIZE_IZAR` members.
pub type PayloadTimelinessCommittee = PresetVector<ValidatorIndex, preset::PtcSizeIzar>;
/// The cached committees of the previous, current and lookahead epochs.
pub type PayloadTimelinessCommitteeWindow =
    PresetVector<PayloadTimelinessCommittee, preset::PtcWindowLength>;

/// The PQ validator registry: tree-backed and progressively merkleized like
/// gloas's [`shared::ProgressiveValidators`], over this fork's [`Validator`].
pub type Validators =
    ethlambda_ssz_tree::ProgressiveList<Validator, std::collections::BTreeMap<usize, Validator>>;

// ---------------------------------------------------------------------------
// The registry element
// ---------------------------------------------------------------------------

/// What a PQ validator's shared record holds for withdrawal credentials:
/// none. From Izar a validator has an execution address and a sweep
/// threshold instead (see [`Validator`]), and no rule reads credentials. The
/// shared record still has the field, so it holds this value, whose prefix
/// (`0xff`) no withdrawal credential has: every predicate on the prefix
/// answers no, and the credential helpers assert they are never handed it,
/// so an earlier fork's rule run on a PQ state by mistake fails in a debug
/// build instead of answering as if the validator held `0x00` credentials.
pub const NO_WITHDRAWAL_CREDENTIALS: Bytes32 = Bytes32::repeat_byte(0xff);

/// A PQ registry entry: the shared record, holding the XMSS key in its 48-byte
/// request form and [`NO_WITHDRAWAL_CREDENTIALS`], and the fields Izar adds:
/// the VRF root, the record version, the execution address and the maximum
/// effective balance. Built from a [`ValidatorRecord`] only, so the form's prefix is
/// always zero. See the module doc.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validator {
    /// Every field the earlier forks' records share, with `pubkey` as
    /// [`XmssPubkey::to_request_key`] of the validator's XMSS key and
    /// `withdrawal_credentials` as [`NO_WITHDRAWAL_CREDENTIALS`]. Written
    /// only by this crate's registry accessor, which no rule uses to write a
    /// key.
    pub(crate) record: shared::Validator,
    /// The root of the tree whose leaves commit to the validator's per-slot
    /// RANDAO secrets (`is_valid_vrf_proof`).
    vrf_root: VrfRoot,
    /// The record's version (Izar): 0 for every record the specification
    /// builds.
    version: u8,
    /// Where the validator's withdrawals pay out, and the only address whose
    /// execution-layer requests act on it (Izar). Zero for a validator whose
    /// credentials named no address, which the upgrade exits.
    execution_address: ExecutionAddress,
    /// The cap on the validator's effective balance, and the balance above
    /// which the withdrawal sweep pays it out (Izar, EIP-8148; the
    /// specification's `sweep_threshold` until consensus-specs #6023). A
    /// sweep threshold request sets it.
    max_effective_balance: Gwei,
}

impl Validator {
    /// The validator's XMSS public key.
    pub fn pubkey(&self) -> XmssPubkey {
        registry_key(&self.record.pubkey)
    }

    /// The root of the validator's VRF tree.
    pub fn vrf_root(&self) -> VrfRoot {
        self.vrf_root
    }

    /// The record's version.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The validator's execution address.
    pub fn execution_address(&self) -> ExecutionAddress {
        self.execution_address
    }

    /// The validator's maximum effective balance.
    pub fn max_effective_balance(&self) -> Gwei {
        self.max_effective_balance
    }

    /// Set the validator's maximum effective balance
    /// (`process_set_sweep_threshold_request`).
    pub fn set_max_effective_balance(&mut self, max_effective_balance: Gwei) {
        self.max_effective_balance = max_effective_balance;
    }

    /// The fields every earlier fork's validator has, in their shape: the key
    /// in its 48-byte request form, and [`NO_WITHDRAWAL_CREDENTIALS`].
    pub fn record(&self) -> &shared::Validator {
        &self.record
    }

    /// [`Self::record`], mutably: for the rules that write a validator's
    /// balance and epochs. Its key and credentials must be left as they are.
    pub fn record_mut(&mut self) -> &mut shared::Validator {
        &mut self.record
    }

    fn to_wire(&self) -> ValidatorRecord {
        let record = &self.record;
        ValidatorRecord {
            version: self.version,
            pubkey: registry_key(&record.pubkey),
            vrf_root: self.vrf_root,
            execution_address: self.execution_address,
            max_effective_balance: self.max_effective_balance,
            effective_balance: record.effective_balance,
            slashed: record.slashed,
            activation_eligibility_epoch: record.activation_eligibility_epoch,
            activation_epoch: record.activation_epoch,
            exit_epoch: record.exit_epoch,
            withdrawable_epoch: record.withdrawable_epoch,
        }
    }

    fn from_wire(wire: ValidatorRecord) -> Self {
        Self {
            record: shared::Validator {
                pubkey: wire.pubkey.to_request_key(),
                withdrawal_credentials: NO_WITHDRAWAL_CREDENTIALS,
                effective_balance: wire.effective_balance,
                slashed: wire.slashed,
                activation_eligibility_epoch: wire.activation_eligibility_epoch,
                activation_epoch: wire.activation_epoch,
                exit_epoch: wire.exit_epoch,
                withdrawable_epoch: wire.withdrawable_epoch,
            },
            vrf_root: wire.vrf_root,
            version: wire.version,
            execution_address: wire.execution_address,
            max_effective_balance: wire.max_effective_balance,
        }
    }
}

/// The specification's `Validator` container from Izar on, field for field:
/// what a [`Validator`] encodes and merkleizes as. A progressive container of
/// eleven active fields (`active_fields(width=11)`), with no withdrawal
/// credentials.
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
pub struct ValidatorRecord {
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub version: u8,
    pub pubkey: XmssPubkey,
    pub vrf_root: VrfRoot,
    pub execution_address: ExecutionAddress,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_effective_balance: Gwei,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub effective_balance: Gwei,
    pub slashed: bool,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub activation_eligibility_epoch: Epoch,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub activation_epoch: Epoch,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub exit_epoch: Epoch,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub withdrawable_epoch: Epoch,
}

impl From<ValidatorRecord> for Validator {
    fn from(wire: ValidatorRecord) -> Self {
        Self::from_wire(wire)
    }
}

impl From<&Validator> for ValidatorRecord {
    fn from(validator: &Validator) -> Self {
        validator.to_wire()
    }
}

impl SszEncode for Validator {
    fn is_fixed_size() -> bool {
        <ValidatorRecord as SszEncode>::is_fixed_size()
    }

    fn fixed_size() -> usize {
        <ValidatorRecord as SszEncode>::fixed_size()
    }

    fn encoded_len(&self) -> usize {
        <ValidatorRecord as SszEncode>::fixed_size()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.to_wire().ssz_append(buf);
    }
}

impl SszDecode for Validator {
    fn is_fixed_size() -> bool {
        <ValidatorRecord as SszDecode>::is_fixed_size()
    }

    fn fixed_size() -> usize {
        <ValidatorRecord as SszDecode>::fixed_size()
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        ValidatorRecord::from_ssz_bytes(bytes).map(Self::from_wire)
    }
}

impl libssz_merkle::HashTreeRoot for Validator {
    fn hash_tree_root(&self, hasher: &impl Sha256Hasher) -> Node {
        libssz_merkle::HashTreeRoot::hash_tree_root(&self.to_wire(), hasher)
    }
}

impl serde::Serialize for Validator {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_wire().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Validator {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        ValidatorRecord::deserialize(deserializer).map(Self::from_wire)
    }
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/// The specification's PQ `Builder` container, field for field: what each of
/// [`Builders`]' records encodes and merkleizes as.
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
pub struct BuilderRecord {
    pub pubkey: XmssPubkey,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub version: u8,
    pub execution_address: ExecutionAddress,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub balance: Gwei,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub deposit_epoch: Epoch,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub withdrawable_epoch: Epoch,
}

/// The key a registry record holds in its 48-byte form. The prefix is zero
/// for every record this module builds (see the module doc); a record with
/// another is a registry the wire cannot carry, and encoding it would drop
/// bytes, so it is refused here rather than truncated.
fn registry_key(key: &crate::beacon::primitives::BlsPubkey) -> XmssPubkey {
    XmssPubkey::from_registry_key(key).expect(
        "a PQ registry record is built from an XmssPubkey, so its 48-byte key has a zero prefix",
    )
}

impl From<&gloas::Builder> for BuilderRecord {
    fn from(builder: &gloas::Builder) -> Self {
        Self {
            pubkey: registry_key(&builder.pubkey),
            version: builder.version,
            execution_address: builder.execution_address,
            balance: builder.balance,
            deposit_epoch: builder.deposit_epoch,
            withdrawable_epoch: builder.withdrawable_epoch,
        }
    }
}

impl From<BuilderRecord> for gloas::Builder {
    fn from(record: BuilderRecord) -> Self {
        Self {
            pubkey: record.pubkey.to_request_key(),
            version: record.version,
            execution_address: record.execution_address,
            balance: record.balance,
            deposit_epoch: record.deposit_epoch,
            withdrawable_epoch: record.withdrawable_epoch,
        }
    }
}

/// The PQ builder registry: gloas's records in memory, each builder's XMSS key
/// in its 48-byte request form, encoded and merkleized as a
/// `ProgressiveList[Builder]` of [`BuilderRecord`]s. Derefs to the gloas list,
/// read-only, so builder code shared with gloas reads it unchanged; a builder
/// joins through [`Builders::push`], from its XMSS key, and only the gloas
/// family view (`gloas_family_mut`) writes an existing one's balance and
/// epochs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Builders(gloas::Builders);

impl Builders {
    /// The registry as the specification's records, in order.
    pub fn records(&self) -> ProgressiveList<BuilderRecord> {
        self.0
            .iter()
            .map(BuilderRecord::from)
            .collect::<Vec<_>>()
            .into()
    }

    /// Appends a builder, or overwrites the one at `index` when it is in the
    /// registry (`set_or_append_list`).
    pub fn set_or_append(&mut self, index: usize, builder: BuilderRecord) {
        let builder = gloas::Builder::from(builder);
        if index < self.0.len() {
            self.0[index] = builder;
        } else {
            self.0.push(builder);
        }
    }

    /// Appends a builder.
    pub fn push(&mut self, builder: BuilderRecord) {
        self.0.push(gloas::Builder::from(builder));
    }

    /// The gloas list, mutably, for the gloas family view alone: it writes
    /// balances and epochs, never a key.
    pub(crate) fn gloas_list_mut(&mut self) -> &mut gloas::Builders {
        &mut self.0
    }
}

impl From<Vec<BuilderRecord>> for Builders {
    fn from(records: Vec<BuilderRecord>) -> Self {
        let builders: Vec<gloas::Builder> = records.into_iter().map(Into::into).collect();
        Self(builders.into())
    }
}

impl core::ops::Deref for Builders {
    type Target = gloas::Builders;

    fn deref(&self) -> &gloas::Builders {
        &self.0
    }
}

impl SszEncode for Builders {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn encoded_len(&self) -> usize {
        self.0.len() * <BuilderRecord as SszEncode>::fixed_size()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        for builder in self.0.iter() {
            BuilderRecord::from(builder).ssz_append(buf);
        }
    }
}

impl SszDecode for Builders {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let records = ProgressiveList::<BuilderRecord>::from_ssz_bytes(bytes)?;
        Ok(records.iter().cloned().collect::<Vec<_>>().into())
    }
}

impl libssz_merkle::HashTreeRoot for Builders {
    fn hash_tree_root(&self, hasher: &impl Sha256Hasher) -> Node {
        libssz_merkle::HashTreeRoot::hash_tree_root(&self.records(), hasher)
    }
}

impl serde::Serialize for Builders {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(BuilderRecord::from))
    }
}

// ---------------------------------------------------------------------------
// Execution-layer requests (EIP-8205, EIP-8531)
// ---------------------------------------------------------------------------

/// A binding of an XMSS key to its withdrawal credentials and VRF root, which
/// a deposit for the key must match while it lasts. The system contract
/// verifies the binding is signed by the key before emitting it, so the
/// request carries no signature.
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
pub struct ValidatorPreregistrationRequest {
    pub pubkey: XmssPubkey,
    pub withdrawal_credentials: Bytes32,
    pub vrf_root: VrfRoot,
}

/// A stored validator preregistration, removed once `expiry_epoch` is no
/// longer ahead of the latest payload's epoch.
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
pub struct ValidatorPreregistration {
    pub pubkey: XmssPubkey,
    pub withdrawal_credentials: Bytes32,
    pub vrf_root: VrfRoot,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub expiry_epoch: Epoch,
}

/// A builder's counterpart of [`ValidatorPreregistrationRequest`], with no VRF
/// root: builders do not contribute to RANDAO.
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
pub struct BuilderPreregistrationRequest {
    pub pubkey: XmssPubkey,
    pub withdrawal_credentials: Bytes32,
}

/// A stored builder preregistration.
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
pub struct BuilderPreregistration {
    pub pubkey: XmssPubkey,
    pub withdrawal_credentials: Bytes32,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub expiry_epoch: Epoch,
}

/// A request to exit the validator of `pubkey`. The system contract verifies
/// the exit is signed by the key before emitting it, so the request carries
/// no signature.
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
pub struct VoluntaryExitRequest {
    pub pubkey: XmssPubkey,
}

/// A request from a validator's execution address to set its sweep threshold
/// (Izar, EIP-8148): the balance above which the withdrawal sweep pays the
/// validator out, and the cap on its effective balance. The system contract
/// checks only the fee, so every rule is the consensus layer's
/// (`process_set_sweep_threshold_request`).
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
    pub validator_pubkey: XmssPubkey,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub threshold: Gwei,
}

/// Heze's execution requests plus the two preregistration lists, the
/// voluntary exits and the sweep-threshold requests (Izar).
///
/// Heze's PQ registration lists are kept but no longer processed: they let
/// the first block after the upgrade carry the requests of a full parent from
/// before it, and are empty for every later parent, since the execution layer
/// no longer produces them.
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
    pub validator_preregistrations: ValidatorPreregistrationRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builder_preregistrations: BuilderPreregistrationRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub voluntary_exits: VoluntaryExitRequests,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub sweep_thresholds: SweepThresholdRequests,
}

impl ExecutionRequests {
    /// These requests as heze's container, or `None` when they carry a
    /// preregistration, voluntary exit or sweep-threshold request, which heze
    /// has no field for.
    ///
    /// For the first block after the upgrade on a full parent from before it:
    /// its bid committed to heze's container, so
    /// `compute_pre_fork_execution_requests_root` is this value's root. The
    /// request containers the specification re-declares with `Bytes48`/`Bytes96`
    /// are byte-for-byte heze's, so the lists carry over as they are.
    pub fn to_heze(&self) -> Option<super::heze::ExecutionRequests> {
        if !self.validator_preregistrations.is_empty()
            || !self.builder_preregistrations.is_empty()
            || !self.voluntary_exits.is_empty()
            || !self.sweep_thresholds.is_empty()
        {
            return None;
        }
        Some(super::heze::ExecutionRequests {
            deposits: self.deposits.clone(),
            withdrawals: self.withdrawals.clone(),
            consolidations: self.consolidations.clone(),
            builder_deposits: self.builder_deposits.clone(),
            builder_exits: self.builder_exits.clone(),
            validator_pq_registrations: self.validator_pq_registrations.clone(),
            builder_pq_registrations: self.builder_pq_registrations.clone(),
        })
    }
}

/// A heze payload's requests in PQ's container, with no preregistration,
/// voluntary exit or sweep-threshold request: what a proposer building on a full parent from
/// before the upgrade puts in `parent_execution_requests`.
impl From<super::heze::ExecutionRequests> for ExecutionRequests {
    fn from(requests: super::heze::ExecutionRequests) -> Self {
        Self {
            deposits: requests.deposits,
            withdrawals: requests.withdrawals,
            consolidations: requests.consolidations,
            builder_deposits: requests.builder_deposits,
            builder_exits: requests.builder_exits,
            validator_pq_registrations: requests.validator_pq_registrations,
            builder_pq_registrations: requests.builder_pq_registrations,
            validator_preregistrations: Default::default(),
            builder_preregistrations: Default::default(),
            voluntary_exits: Default::default(),
            sweep_thresholds: Default::default(),
        }
    }
}

/// A gloas payload's requests in PQ's container, the lists gloas has no field
/// for left empty.
impl From<super::gloas::ExecutionRequests> for ExecutionRequests {
    fn from(requests: super::gloas::ExecutionRequests) -> Self {
        super::heze::ExecutionRequests::from(requests).into()
    }
}

// ---------------------------------------------------------------------------
// The payload envelope and the bid
// ---------------------------------------------------------------------------

/// What a node hands its execution engine to validate a revealed payload,
/// carrying PQ's wider [`ExecutionRequests`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(progressive_container)]
pub struct NewPayloadRequest {
    pub execution_payload: ExecutionPayload,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub versioned_hashes: VersionedHashes,
    pub parent_beacon_block_root: Root,
    pub execution_requests: ExecutionRequests,
}

/// Gloas's envelope, carrying PQ's [`ExecutionRequests`].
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

/// An envelope signed by its builder, or by the proposer for a self-build,
/// with leanXMSS.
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
    pub signature: XmssSignature,
}

/// Gloas's bid, signed with leanXMSS. A self-built bid carries the all-zero
/// signature (`XMSSSignature()`, [`XmssSignature::default`]).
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
pub struct SignedExecutionPayloadBid {
    pub message: ExecutionPayloadBid,
    pub signature: XmssSignature,
}

/// Gloas's proposer preferences, signed with leanXMSS (PQ's
/// `p2p-interface.md`).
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
pub struct SignedProposerPreferences {
    pub message: ProposerPreferences,
    pub signature: XmssSignature,
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// An attestation as a block includes it: the attesters' bits and one XMSS
/// signature for each of them, in the order of their validator indices.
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
pub struct Attestation {
    #[serde(with = "crate::beacon::serde_helpers::ssz_hex")]
    pub aggregation_bits: AggregationBits,
    pub data: AttestationData,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub signature: XmssSignatures,
    #[serde(with = "crate::beacon::serde_helpers::ssz_hex")]
    pub committee_bits: CommitteeBits,
}

/// An attestation with its attesters named, and one XMSS signature for each
/// of `attesting_indices`, in the same order.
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
pub struct IndexedAttestation {
    #[serde(with = "crate::beacon::serde_helpers::quoted_u64_seq")]
    pub attesting_indices: AttestingIndices,
    pub data: AttestationData,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub signature: XmssSignatures,
}

/// Evidence that validators made two conflicting attestations: gloas's shape,
/// over PQ's [`IndexedAttestation`].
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
pub struct AttesterSlashing {
    pub attestation_1: IndexedAttestation,
    pub attestation_2: IndexedAttestation,
}

/// A block header signed with leanXMSS.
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
pub struct SignedBeaconBlockHeader {
    pub message: BeaconBlockHeader,
    pub signature: XmssSignature,
}

/// Evidence that a proposer signed two different headers for one slot:
/// phase0's shape, over PQ's [`SignedBeaconBlockHeader`].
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
pub struct ProposerSlashing {
    pub signed_header_1: SignedBeaconBlockHeader,
    pub signed_header_2: SignedBeaconBlockHeader,
}

/// One attester's vote, as the attestation subnet carries it, signed with
/// leanXMSS.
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
pub struct SingleAttestation {
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub committee_index: CommitteeIndex,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub attester_index: ValidatorIndex,
    pub data: AttestationData,
    pub signature: XmssSignature,
}

/// A payload timeliness committee member's vote, signed with leanXMSS. Not
/// aggregated: payload attestations left the block body.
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
pub struct PayloadAttestationMessage {
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub validator_index: ValidatorIndex,
    pub data: PayloadAttestationData,
    pub signature: XmssSignature,
}

// ---------------------------------------------------------------------------
// The attesting set (EIP-8558)
// ---------------------------------------------------------------------------

/// The validators that attest at `epoch`: the core, in core rank order (best
/// first) as of the last update that ranked it, and the orbit, sorted by
/// validator index, drawn from `orbit_candidate_count` candidates.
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
pub struct AttestingSet {
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub epoch: Epoch,
    #[serde(with = "crate::beacon::serde_helpers::quoted_u64_seq")]
    pub core: AttestingSetIndices,
    #[serde(with = "crate::beacon::serde_helpers::quoted_u64_seq")]
    pub orbit: AttestingSetIndices,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub orbit_candidate_count: u64,
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

/// Heze's block body with a VRF proof for its RANDAO reveal and without the
/// voluntary exits (EIP-8531), the sync aggregate (EIP-8390), the
/// BLS-to-execution changes and the payload attestations (EIP-8530).
///
/// Thirteen positions, of which 1 (`eth1_data`), 6 (`deposits`), 7
/// (`voluntary_exits`), 8 (`sync_aggregate`), 9 (`bls_to_execution_changes`)
/// and 11 (`payload_attestations`) are inactive: the specification's
/// `active_fields(width=13, gaps=(1, 6, 7, 8, 9, 11))`.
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
#[ssz(
    progressive_container,
    active_fields = [1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1]
)]
pub struct BeaconBlockBody {
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub randao_reveal: VrfProof,
    // Position 1 was `eth1_data`.
    pub graffiti: Bytes32,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub proposer_slashings: ProposerSlashings,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attester_slashings: AttesterSlashings,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attestations: Attestations,
    // Positions 6 to 9 were `deposits`, `voluntary_exits`, `sync_aggregate`
    // and `bls_to_execution_changes`.
    pub signed_execution_payload_bid: SignedExecutionPayloadBid,
    // Position 11 was `payload_attestations`.
    pub parent_execution_requests: ExecutionRequests,
}

impl BeaconBlockBody {
    /// An empty body, for parity with every earlier fork's `empty()`.
    pub fn empty() -> Self {
        Self::default()
    }
}

/// By hand: libssz's `SszVector` has no `Default`, so the all-zero VRF proof is
/// built at its length here.
impl Default for BeaconBlockBody {
    fn default() -> Self {
        Self {
            randao_reveal: empty_vrf_proof(),
            graffiti: Default::default(),
            proposer_slashings: Default::default(),
            attester_slashings: Default::default(),
            attestations: Default::default(),
            signed_execution_payload_bid: Default::default(),
            parent_execution_requests: Default::default(),
        }
    }
}

/// The all-zero VRF proof, `VRFProof()`.
pub fn empty_vrf_proof() -> VrfProof {
    vec![Bytes40::default(); VRF_TREE_DEPTH + 1]
        .try_into()
        .expect("built at exactly VRF_TREE_DEPTH + 1 values")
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

/// A block signed by its proposer with leanXMSS.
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
    pub signature: XmssSignature,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// The PQ beacon state: heze's without the sync committees (EIP-8390) and the
/// PQ registrations (EIP-8530), with the preregistrations (EIP-8205), the
/// attesting sets and the core entry budget (EIP-8558). 44 fields over 52
/// positions, in the specification's order: Izar's 42 (heze's reshaped, with
/// the preregistrations at 48 and 49), then PQ's two at 50 and 51.
///
/// Positions 8, 9 and 10 (`eth1_data`, `eth1_data_votes`,
/// `eth1_deposit_index`), 22 and 23 (`current_sync_committee`,
/// `next_sync_committee`), 28 (`deposit_requests_start_index`), 46 and 47
/// (`validator_pq_registrations`, `builder_pq_registrations`) are inactive:
/// the specification's
/// `active_fields(width=52, gaps=(8, 9, 10, 22, 23, 28, 46, 47))`. Every
/// other field sits where heze has it.
///
/// `validators` and `builders` hold each XMSS key in its 48-byte request form
/// in memory (see the module doc), and encode and merkleize as the
/// specification's records.
///
/// Not `#[derive(Default)]`, for the reason [`super::gloas::BeaconState`]
/// gives: several fields are vectors with no meaningful empty value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, SszEncode, SszDecode, HashTreeRoot)]
#[ssz(
    progressive_container,
    active_fields = [
        1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 0, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0,
        1, 1, 1, 1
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
    pub validators: Validators,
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

    // Positions 22 and 23 were `current_sync_committee` and
    // `next_sync_committee`.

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

    // Positions 46 and 47 were heze's `validator_pq_registrations` and
    // `builder_pq_registrations`.

    // -- Preregistrations (EIP-8205) --
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub validator_preregistrations: ValidatorPreregistrations,
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub builder_preregistrations: BuilderPreregistrations,

    // -- Attesting sets (EIP-8558) --
    #[serde(with = "crate::beacon::serde_helpers::seq")]
    pub attesting_sets: AttestingSets,
    /// The entry budget kept for waiting core entrants.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub core_entry_balance: Gwei,
}

#[cfg(test)]
pub(crate) mod tests {
    use libssz::{SszDecode as _, SszEncode as _};

    use super::*;
    use crate::beacon::constants::{self, VRF_PROOF_SIZE, XMSS_SIGNATURE_SIZE};
    use crate::beacon::containers::heze;
    use crate::beacon::primitives::{BlsPubkey, HashTreeRoot as _};

    fn sha256(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        use sha2::{Digest as _, Sha256};
        Sha256::new()
            .chain_update(left)
            .chain_update(right)
            .finalize()
            .into()
    }

    /// The root of `leaves`, padded with zero chunks to the next power of two.
    fn merkleize(mut layer: Vec<[u8; 32]>) -> [u8; 32] {
        layer.resize(layer.len().next_power_of_two().max(1), [0; 32]);
        while layer.len() > 1 {
            layer = layer
                .chunks(2)
                .map(|pair| sha256(&pair[0], &pair[1]))
                .collect();
        }
        layer[0]
    }

    /// The root of `bytes` as a `ByteVector`: its zero-padded 32-byte chunks,
    /// merkleized.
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

    fn uint64_chunk(value: u64) -> [u8; 32] {
        let mut chunk = [0; 32];
        chunk[..8].copy_from_slice(&value.to_le_bytes());
        chunk
    }

    fn xmss_pubkey(byte: u8) -> XmssPubkey {
        XmssPubkey(core::array::from_fn(|i| byte.wrapping_add(i as u8)))
    }

    fn validator(byte: u8) -> Validator {
        Validator::from(ValidatorRecord {
            version: 0,
            pubkey: xmss_pubkey(byte),
            vrf_root: VrfRoot([byte ^ 0xff; 40]),
            execution_address: ExecutionAddress::from([byte; 20]),
            max_effective_balance: 64_000_000_000,
            effective_balance: 32_000_000_000,
            slashed: true,
            activation_eligibility_epoch: 1,
            activation_epoch: 2,
            exit_epoch: 3,
            withdrawable_epoch: 4,
        })
    }

    /// EIP-7916's `merkleize_progressive`, written out: a zero chunk for no
    /// chunks, otherwise the root of the first `num_leaves` hashed with the
    /// root of the rest (each next subtree four times as wide).
    fn merkleize_progressive(chunks: &[[u8; 32]], num_leaves: usize) -> [u8; 32] {
        if chunks.is_empty() {
            return [0; 32];
        }
        let split = num_leaves.min(chunks.len());
        let mut first = chunks[..split].to_vec();
        first.resize(num_leaves, [0; 32]);
        let rest = merkleize_progressive(&chunks[split..], num_leaves * 4);
        sha256(&merkleize(first), &rest)
    }

    /// The registry element encodes and merkleizes as Izar's `Validator` (the
    /// derived [`ValidatorRecord`]), 158 bytes and a progressive container of
    /// eleven active fields, while memory holds the key in its 48-byte request
    /// form and no withdrawal credentials.
    #[test]
    fn a_validator_is_the_specifications_record_on_the_wire() {
        let validator = validator(7);
        let record = ValidatorRecord::from(&validator);
        assert_eq!(validator.to_ssz(), record.to_ssz());
        assert_eq!(
            validator.to_ssz().len(),
            1 + 40 + 40 + 20 + 8 + 8 + 1 + 4 * 8
        );
        assert_eq!(validator.to_ssz()[0], 0, "the version leads");
        assert_eq!(validator.hash_tree_root(), record.hash_tree_root());
        assert_eq!(
            Validator::from_ssz_bytes(&validator.to_ssz()).unwrap(),
            validator
        );

        assert_eq!(validator.pubkey(), xmss_pubkey(7));
        assert_eq!(validator.record.pubkey.0[..8], [0; 8]);
        assert_eq!(validator.record.pubkey.0[8..], xmss_pubkey(7).0);
        assert!(!XmssPubkey::is_legacy_request_key(&validator.record.pubkey));
        assert!(XmssPubkey::is_legacy_request_key(&BlsPubkey([0x80; 48])));

        assert_eq!(
            validator.record().withdrawal_credentials,
            NO_WITHDRAWAL_CREDENTIALS
        );
        assert_eq!(
            validator.execution_address(),
            ExecutionAddress::from([7; 20])
        );
        assert_eq!(validator.max_effective_balance(), 64_000_000_000);

        // `active_fields(width=11)`: eleven fields, merkleized progressively,
        // the eleven set bits mixed in.
        let mut address = [0; 32];
        address[..20].copy_from_slice(&[7; 20]);
        let fields = [
            uint64_chunk(0),
            byte_vector_root(&record.pubkey.0),
            byte_vector_root(&record.vrf_root.0),
            address,
            uint64_chunk(64_000_000_000),
            uint64_chunk(record.effective_balance),
            uint64_chunk(1),
            uint64_chunk(1),
            uint64_chunk(2),
            uint64_chunk(3),
            uint64_chunk(4),
        ];
        let mut active_fields = [0; 32];
        active_fields[..2].copy_from_slice(&[0xff, 0x07]);
        let expected = sha256(&merkleize_progressive(&fields, 1), &active_fields);
        assert_eq!(validator.hash_tree_root().0, expected);

        let json = serde_json::to_value(&validator).unwrap();
        assert_eq!(
            json["pubkey"],
            format!("0x{}", hex::encode(xmss_pubkey(7).0))
        );
        assert_eq!(json["effective_balance"], "32000000000");
        let decoded: Validator = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, validator);
    }

    #[test]
    fn the_registry_merkleizes_as_a_progressive_list_of_records() {
        let validators: Validators = vec![validator(1), validator(2), validator(3)].into();
        let records: ProgressiveList<ValidatorRecord> = (1..=3)
            .map(|byte| ValidatorRecord::from(&validator(byte)))
            .collect::<Vec<_>>()
            .into();
        assert_eq!(validators.to_ssz(), records.to_ssz());
        assert_eq!(validators.hash_tree_root(), records.hash_tree_root());
    }

    #[test]
    fn the_builders_are_the_specifications_records_on_the_wire() {
        let records = vec![
            BuilderRecord {
                pubkey: xmss_pubkey(9),
                version: 0,
                execution_address: ExecutionAddress::repeat_byte(0x33),
                balance: 7,
                deposit_epoch: 8,
                withdrawable_epoch: constants::FAR_FUTURE_EPOCH,
            },
            BuilderRecord {
                pubkey: xmss_pubkey(10),
                ..Default::default()
            },
        ];
        let builders = Builders::from(records.clone());
        let list: ProgressiveList<BuilderRecord> = records.clone().into();
        assert_eq!(builders.to_ssz(), list.to_ssz());
        assert_eq!(builders.to_ssz().len(), 2 * (40 + 1 + 20 + 8 + 8 + 8));
        assert_eq!(builders.hash_tree_root(), list.hash_tree_root());
        assert_eq!(
            Builders::from_ssz_bytes(&builders.to_ssz()).unwrap(),
            builders
        );
        // Memory holds gloas's records, keys in their request form.
        assert_eq!(builders[0].pubkey, xmss_pubkey(9).to_request_key());
        assert_eq!(builders.records()[1], records[1]);
        let json = serde_json::to_value(&builders).unwrap();
        assert_eq!(
            json[0]["pubkey"],
            format!("0x{}", hex::encode(xmss_pubkey(9).0))
        );
        // A truncated registry is refused.
        let bytes = builders.to_ssz();
        assert!(Builders::from_ssz_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    /// A 48-byte key form with a non-zero prefix holds bytes no 40-byte key
    /// carries back, so the registries refuse it instead of dropping them:
    /// [`XmssPubkey::from_registry_key`] answers `None` for it, while the
    /// specification's request reading ([`XmssPubkey::from_request_tail`])
    /// still takes the tail.
    #[test]
    fn a_registry_key_form_with_a_non_zero_prefix_is_refused_not_truncated() {
        let key = xmss_pubkey(5);
        assert_eq!(
            XmssPubkey::from_registry_key(&key.to_request_key()),
            Some(key)
        );
        let mut legacy = key.to_request_key();
        legacy.0[3] = 0x80;
        assert_eq!(XmssPubkey::from_registry_key(&legacy), None);
        assert_eq!(XmssPubkey::from_request_tail(&legacy), key);
    }

    /// Encoding a registry and decoding it again gives back the registry in
    /// memory, both forms of every key included, for validators and builders
    /// alike, and whichever way a builder joined.
    #[test]
    fn a_registry_round_trips_in_memory_through_its_encoding() {
        let validators: Validators = vec![validator(1), validator(0xf0)].into();
        let decoded = Validators::from_ssz_bytes(&validators.to_ssz()).unwrap();
        for index in 0..2 {
            let (before, after) = (validators.get(index), decoded.get(index));
            assert_eq!(before, after);
            assert_eq!(after.unwrap().record().pubkey.0[..8], [0; 8]);
        }

        let mut builders = Builders::default();
        builders.push(BuilderRecord {
            pubkey: xmss_pubkey(0xee),
            balance: 3,
            ..Default::default()
        });
        builders.set_or_append(
            1,
            BuilderRecord {
                pubkey: xmss_pubkey(0x11),
                ..Default::default()
            },
        );
        builders.set_or_append(
            0,
            BuilderRecord {
                pubkey: xmss_pubkey(0x22),
                ..Default::default()
            },
        );
        let decoded = Builders::from_ssz_bytes(&builders.to_ssz()).unwrap();
        assert_eq!(decoded, builders);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].pubkey, xmss_pubkey(0x22).to_request_key());
        assert_eq!(decoded.records()[1].pubkey, xmss_pubkey(0x11));
    }

    /// A record whose key form was given a non-zero prefix behind the
    /// registry's back is refused at the wire, not written out with its
    /// prefix dropped (which would decode into a different registry).
    #[test]
    #[should_panic(expected = "zero prefix")]
    fn encoding_a_record_with_a_non_zero_prefix_is_refused() {
        let mut tampered = validator(2);
        tampered.record.pubkey.0[0] = 0x80;
        let _ = tampered.to_ssz();
    }

    #[test]
    fn the_request_containers_have_the_specifications_sizes_and_roots() {
        let validator_request = ValidatorPreregistrationRequest {
            pubkey: xmss_pubkey(1),
            withdrawal_credentials: Bytes32::repeat_byte(2),
            vrf_root: VrfRoot([3; 40]),
        };
        assert_eq!(validator_request.to_ssz().len(), 40 + 32 + 40);
        let preregistration = ValidatorPreregistration {
            pubkey: xmss_pubkey(1),
            withdrawal_credentials: Bytes32::repeat_byte(2),
            vrf_root: VrfRoot([3; 40]),
            expiry_epoch: 99,
        };
        assert_eq!(preregistration.to_ssz().len(), 40 + 32 + 40 + 8);
        let expected = merkleize(vec![
            byte_vector_root(&xmss_pubkey(1).0),
            [2; 32],
            byte_vector_root(&[3; 40]),
            uint64_chunk(99),
        ]);
        assert_eq!(preregistration.hash_tree_root().0, expected);

        assert_eq!(BuilderPreregistrationRequest::default().to_ssz().len(), 72);
        assert_eq!(BuilderPreregistration::default().to_ssz().len(), 80);
        let exit = VoluntaryExitRequest {
            pubkey: xmss_pubkey(4),
        };
        assert_eq!(exit.to_ssz(), xmss_pubkey(4).0);
        assert_eq!(
            exit.hash_tree_root().0,
            merkleize(vec![byte_vector_root(&xmss_pubkey(4).0)])
        );
        for bytes in [&validator_request.to_ssz()[..111], &[0u8; 113][..]] {
            assert!(ValidatorPreregistrationRequest::from_ssz_bytes(bytes).is_err());
        }
    }

    /// `VRFProof` is a `Vector[Bytes40, 33]`: 1320 bytes on the wire, but 33
    /// element roots under its own, not one 1320-byte vector's chunks.
    #[test]
    fn a_vrf_proof_merkleizes_as_a_vector_of_forty_byte_values() {
        let values: Vec<Bytes40> = (0..33u8)
            .map(|i| {
                Bytes40(core::array::from_fn(|j| {
                    i.wrapping_mul(7).wrapping_add(j as u8)
                }))
            })
            .collect();
        let proof = VrfProof::try_from(values.clone()).unwrap();
        let bytes = proof.to_ssz();
        assert_eq!(bytes.len(), VRF_PROOF_SIZE);
        assert_eq!(VrfProof::from_ssz_bytes(&bytes).unwrap(), proof);
        assert!(VrfProof::from_ssz_bytes(&bytes[..1319]).is_err());

        let element_roots = values
            .iter()
            .map(|value| byte_vector_root(&value.0))
            .collect();
        assert_eq!(proof.hash_tree_root().0, merkleize(element_roots));
        assert_ne!(proof.hash_tree_root().0, byte_vector_root(&bytes));
    }

    #[test]
    fn a_signature_merkleizes_as_its_byte_vector() {
        let signature = XmssSignature(core::array::from_fn(|i| i as u8));
        assert_eq!(signature.to_ssz().len(), XMSS_SIGNATURE_SIZE);
        assert_eq!(signature.hash_tree_root().0, byte_vector_root(&signature.0));
        assert_eq!(signature.leaf_index(), u32::from_be_bytes([0, 1, 2, 3]));
        assert!(XmssSignature::from_ssz_bytes(&signature.0[..2263]).is_err());
    }

    fn data() -> AttestationData {
        AttestationData {
            slot: 5,
            index: 0,
            beacon_block_root: Root::repeat_byte(1),
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: 0,
                root: Root::repeat_byte(2),
            },
        }
    }

    fn attestation(signers: usize) -> Attestation {
        let mut aggregation_bits = AggregationBits::with_length(4);
        for index in 0..signers {
            aggregation_bits.set(index, true).unwrap();
        }
        let signatures: Vec<XmssSignature> = (0..signers)
            .map(|i| XmssSignature([i as u8 + 1; XMSS_SIGNATURE_SIZE]))
            .collect();
        let mut committee_bits = CommitteeBits::new();
        committee_bits.set(0, true).unwrap();
        Attestation {
            aggregation_bits,
            data: data(),
            signature: signatures.try_into().unwrap(),
            committee_bits,
        }
    }

    #[test]
    fn an_attestation_carries_one_signature_per_attester() {
        let attestation = attestation(3);
        let bytes = attestation.to_ssz();
        assert_eq!(Attestation::from_ssz_bytes(&bytes).unwrap(), attestation);
        assert!(bytes.len() > 3 * XMSS_SIGNATURE_SIZE);
        let json = serde_json::to_value(&attestation).unwrap();
        assert_eq!(json["signature"].as_array().unwrap().len(), 3);
        let decoded: Attestation = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, attestation);

        let indexed = IndexedAttestation {
            attesting_indices: vec![1, 2].try_into().unwrap(),
            data: data(),
            signature: attestation.signature.to_vec()[..2]
                .to_vec()
                .try_into()
                .unwrap(),
        };
        let slashing = AttesterSlashing {
            attestation_1: indexed.clone(),
            attestation_2: indexed,
        };
        assert_eq!(
            AttesterSlashing::from_ssz_bytes(&slashing.to_ssz()).unwrap(),
            slashing
        );
        assert_ne!(
            attestation.hash_tree_root(),
            gloas_shaped_root(&attestation)
        );
    }

    /// The root of the same attestation with gloas's BLS signature field, to
    /// show the signature list is part of what the root commits to.
    fn gloas_shaped_root(attestation: &Attestation) -> Root {
        gloas::Attestation {
            aggregation_bits: attestation.aggregation_bits.clone(),
            data: attestation.data,
            signature: Default::default(),
            committee_bits: attestation.committee_bits.clone(),
        }
        .hash_tree_root()
    }

    #[test]
    fn the_signed_operations_carry_an_xmss_signature() {
        let header = SignedBeaconBlockHeader {
            message: BeaconBlockHeader::default(),
            signature: XmssSignature([9; XMSS_SIGNATURE_SIZE]),
        };
        assert_eq!(header.to_ssz().len(), 112 + XMSS_SIGNATURE_SIZE);
        let slashing = ProposerSlashing {
            signed_header_1: header.clone(),
            signed_header_2: header,
        };
        assert_eq!(slashing.to_ssz().len(), 2 * (112 + XMSS_SIGNATURE_SIZE));
        assert_eq!(
            ProposerSlashing::from_ssz_bytes(&slashing.to_ssz()).unwrap(),
            slashing
        );

        let single = SingleAttestation {
            committee_index: 0,
            attester_index: 3,
            data: data(),
            signature: XmssSignature::default(),
        };
        assert_eq!(single.to_ssz().len(), 8 + 8 + 128 + XMSS_SIGNATURE_SIZE);
        let message = PayloadAttestationMessage {
            validator_index: 1,
            data: PayloadAttestationData::default(),
            signature: XmssSignature::default(),
        };
        assert_eq!(
            PayloadAttestationMessage::from_ssz_bytes(&message.to_ssz()).unwrap(),
            message
        );
        let bid = SignedExecutionPayloadBid::default();
        assert_eq!(bid.signature, XmssSignature::default());
        assert_eq!(
            SignedExecutionPayloadBid::from_ssz_bytes(&bid.to_ssz()).unwrap(),
            bid
        );
    }

    #[test]
    fn the_execution_requests_add_four_lists_to_hezes() {
        let empty = ExecutionRequests::default();
        assert_ne!(
            empty.hash_tree_root(),
            heze::ExecutionRequests::default().hash_tree_root()
        );
        // Eleven offsets, each list empty.
        assert_eq!(empty.to_ssz().len(), 11 * 4);

        let mut heze_requests = heze::ExecutionRequests::default();
        heze_requests
            .builder_pq_registrations
            .push(heze::BuilderPqRegistrationRequest::default());
        let requests = ExecutionRequests::from(heze_requests.clone());
        assert_eq!(requests.to_heze(), Some(heze_requests));

        for add in [
            |requests: &mut ExecutionRequests| {
                requests
                    .validator_preregistrations
                    .push(ValidatorPreregistrationRequest::default())
            },
            |requests: &mut ExecutionRequests| {
                requests
                    .builder_preregistrations
                    .push(BuilderPreregistrationRequest::default())
            },
            |requests: &mut ExecutionRequests| {
                requests
                    .voluntary_exits
                    .push(VoluntaryExitRequest::default())
            },
            |requests: &mut ExecutionRequests| {
                requests
                    .sweep_thresholds
                    .push(SetSweepThresholdRequest::default())
            },
        ] {
            let mut with_new = requests.clone();
            add(&mut with_new);
            assert_eq!(with_new.to_heze(), None);
            assert_eq!(
                ExecutionRequests::from_ssz_bytes(&with_new.to_ssz()).unwrap(),
                with_new
            );
        }
    }

    #[test]
    fn a_request_list_past_its_limit_does_not_decode() {
        let mut requests = ExecutionRequests::default();
        for _ in 0..preset::MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD + 1 {
            requests
                .builder_preregistrations
                .push(BuilderPreregistrationRequest::default());
        }
        assert!(ExecutionRequests::from_ssz_bytes(&requests.to_ssz()).is_err());
        requests.builder_preregistrations = Default::default();
        for _ in 0..preset::MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD {
            requests
                .voluntary_exits
                .push(VoluntaryExitRequest::default());
        }
        assert!(ExecutionRequests::from_ssz_bytes(&requests.to_ssz()).is_ok());
        requests
            .voluntary_exits
            .push(VoluntaryExitRequest::default());
        assert!(ExecutionRequests::from_ssz_bytes(&requests.to_ssz()).is_err());
    }

    /// The body: seven fields over thirteen positions. Its empty encoding is
    /// the VRF proof, the graffiti, the bid's offset and four list offsets.
    #[test]
    fn an_empty_body_has_the_seven_active_fields() {
        let body = BeaconBlockBody::empty();
        let bytes = body.to_ssz();
        assert_eq!(BeaconBlockBody::from_ssz_bytes(&bytes).unwrap(), body);
        let bid = SignedExecutionPayloadBid::default().to_ssz().len();
        let requests = ExecutionRequests::default().to_ssz().len();
        assert_eq!(
            bytes.len(),
            VRF_PROOF_SIZE + 32 + 4 + 4 + 4 + 4 + bid + 4 + requests
        );
        assert_ne!(
            body.hash_tree_root(),
            heze::BeaconBlockBody::empty().hash_tree_root()
        );

        let json = serde_json::to_value(&body).unwrap();
        for removed in [
            "eth1_data",
            "deposits",
            "voluntary_exits",
            "sync_aggregate",
            "bls_to_execution_changes",
            "payload_attestations",
        ] {
            assert!(json.get(removed).is_none(), "{removed}");
        }
        assert_eq!(json["randao_reveal"].as_array().unwrap().len(), 33);
    }

    #[test]
    fn a_block_round_trips_through_ssz_and_json() {
        let mut block = SignedBeaconBlock::default();
        block.message.slot = 40;
        block.message.body.attestations.push(attestation(2));
        block
            .message
            .body
            .parent_execution_requests
            .voluntary_exits
            .push(VoluntaryExitRequest {
                pubkey: xmss_pubkey(3),
            });
        block.signature = XmssSignature([0x42; XMSS_SIGNATURE_SIZE]);
        let decoded = SignedBeaconBlock::from_ssz_bytes(&block.to_ssz()).unwrap();
        assert_eq!(decoded, block);
        let json = serde_json::to_value(&block).unwrap();
        let from_json: SignedBeaconBlock = serde_json::from_value(json).unwrap();
        assert_eq!(from_json, block);
    }

    #[test]
    fn an_envelope_round_trips_and_differs_from_hezes() {
        let envelope = SignedExecutionPayloadEnvelope {
            message: ExecutionPayloadEnvelope {
                payload: super::super::json_tests::gloas_payload(),
                execution_requests: ExecutionRequests::default(),
                builder_index: 1,
                beacon_block_root: Root::repeat_byte(4),
                parent_beacon_block_root: Root::repeat_byte(5),
            },
            signature: XmssSignature([7; XMSS_SIGNATURE_SIZE]),
        };
        assert_eq!(
            SignedExecutionPayloadEnvelope::from_ssz_bytes(&envelope.to_ssz()).unwrap(),
            envelope
        );
        let heze_message = heze::ExecutionPayloadEnvelope {
            payload: super::super::json_tests::gloas_payload(),
            execution_requests: heze::ExecutionRequests::default(),
            builder_index: 1,
            beacon_block_root: Root::repeat_byte(4),
            parent_beacon_block_root: Root::repeat_byte(5),
        };
        assert_ne!(
            envelope.message.hash_tree_root(),
            heze_message.hash_tree_root()
        );
    }

    /// A PQ state with `count` validators, every vector at its preset length
    /// and every other field empty.
    pub(crate) fn small_state(count: usize) -> BeaconState {
        let zero_roots = || -> BlockRoots {
            vec![Root::ZERO; preset::slots_per_historical_root()]
                .try_into()
                .expect("built at its exact length")
        };
        let ptc: PayloadTimelinessCommittee = vec![0u64; preset::ptc_size_izar()]
            .try_into()
            .expect("built at exactly PTC_SIZE_IZAR");
        let attesting_set = |epoch| AttestingSet {
            epoch,
            core: (0..count as u64).collect::<Vec<_>>().try_into().unwrap(),
            orbit: Default::default(),
            orbit_candidate_count: 0,
        };
        BeaconState {
            genesis_time: 1,
            genesis_validators_root: Root::repeat_byte(9),
            slot: 2 * preset::slots_per_epoch(),
            fork: Default::default(),
            latest_block_header: Default::default(),
            block_roots: zero_roots(),
            state_roots: zero_roots(),
            historical_roots: Default::default(),
            validators: (0..count)
                .map(|i| validator(i as u8))
                .collect::<Vec<_>>()
                .into(),
            balances: vec![32_000_000_000; count].into(),
            randao_mixes: vec![Bytes32::ZERO; preset::epochs_per_historical_vector()]
                .try_into()
                .expect("built at its exact length"),
            slashings: vec![0; preset::epochs_per_slashings_vector()]
                .try_into()
                .expect("built at its exact length"),
            previous_epoch_participation: vec![0; count].into(),
            current_epoch_participation: vec![0; count].into(),
            justification_bits: Default::default(),
            previous_justified_checkpoint: Default::default(),
            current_justified_checkpoint: Default::default(),
            finalized_checkpoint: Default::default(),
            inactivity_scores: vec![0; count].into(),
            latest_block_hash: ExecutionBlockHash::ZERO,
            next_withdrawal_index: 0,
            next_withdrawal_validator_index: 0,
            historical_summaries: Default::default(),
            deposit_balance_to_consume: 0,
            exit_balance_to_consume: 0,
            earliest_exit_epoch: 0,
            consolidation_balance_to_consume: 0,
            earliest_consolidation_epoch: 0,
            pending_deposits: Default::default(),
            pending_partial_withdrawals: Default::default(),
            pending_consolidations: Default::default(),
            proposer_lookahead: vec![0; preset::proposer_lookahead_length()]
                .try_into()
                .expect("built at its exact length"),
            builders: Default::default(),
            next_withdrawal_builder_index: 0,
            execution_payload_availability: Default::default(),
            builder_pending_payments: vec![
                gloas::BuilderPendingPayment::default();
                preset::builder_pending_payments_length()
            ]
            .try_into()
            .expect("built at its exact length"),
            builder_pending_withdrawals: Default::default(),
            latest_execution_payload_bid: Default::default(),
            payload_expected_withdrawals: Default::default(),
            ptc_window: vec![ptc; preset::ptc_window_length()]
                .try_into()
                .expect("built at its exact length"),
            validator_preregistrations: Default::default(),
            builder_preregistrations: Default::default(),
            attesting_sets: vec![attesting_set(1), attesting_set(2), attesting_set(0)]
                .try_into()
                .expect("built at exactly ATTESTING_SET_EPOCHS"),
            core_entry_balance: 5,
        }
    }

    #[test]
    fn a_state_round_trips_through_ssz() {
        let state = small_state(3);
        let bytes = state.to_ssz();
        let decoded = BeaconState::from_ssz_bytes(&bytes).unwrap();
        assert_eq!(decoded, state);
        assert_eq!(decoded.hash_tree_root(), state.hash_tree_root());
        // The last field is the fixed-size core entry budget, at the end of
        // the fixed part, which the attesting sets' offset precedes.
        assert!(bytes.len() > 3 * 153);
        let json = serde_json::to_value(&state).unwrap();
        for removed in [
            "current_sync_committee",
            "next_sync_committee",
            "validator_pq_registrations",
            "builder_pq_registrations",
            "eth1_data",
        ] {
            assert!(json.get(removed).is_none(), "{removed}");
        }
        assert_eq!(json["core_entry_balance"], "5");
        assert_eq!(json["attesting_sets"].as_array().unwrap().len(), 3);
        assert_eq!(
            json["ptc_window"][0].as_array().unwrap().len(),
            preset::ptc_size_izar()
        );
    }

    /// Every field the root commits to moves it: a field after a gap (the
    /// attesting sets, after position 50) and the last one.
    #[test]
    fn the_state_root_commits_to_the_fields_after_the_gaps() {
        let state = small_state(2);
        let root = state.hash_tree_root();
        let mut changed = state.clone();
        changed.core_entry_balance = 6;
        assert_ne!(changed.hash_tree_root(), root);
        let mut changed = state.clone();
        changed.attesting_sets[0].orbit_candidate_count = 1;
        assert_ne!(changed.hash_tree_root(), root);
        let mut changed = state.clone();
        changed
            .builder_preregistrations
            .push(BuilderPreregistration::default());
        assert_ne!(changed.hash_tree_root(), root);
        let mut changed = state;
        changed.latest_block_hash = ExecutionBlockHash::repeat_byte(1);
        assert_ne!(changed.hash_tree_root(), root);
    }

    #[test]
    fn the_ptc_window_holds_pq_sized_committees() {
        let state = small_state(1);
        assert_eq!(state.ptc_window.len(), preset::ptc_window_length());
        assert_eq!(state.ptc_window[0].len(), preset::ptc_size_izar());
        assert!(
            PayloadTimelinessCommittee::try_from(vec![0u64; preset::ptc_size_izar() + 1]).is_err()
        );
    }

    #[test]
    fn an_attesting_set_past_its_limit_does_not_decode() {
        let set = AttestingSet {
            epoch: 1,
            core: vec![3, 1, 2].try_into().unwrap(),
            orbit: vec![4].try_into().unwrap(),
            orbit_candidate_count: 9,
        };
        assert_eq!(AttestingSet::from_ssz_bytes(&set.to_ssz()).unwrap(), set);
        let json = serde_json::to_value(&set).unwrap();
        assert_eq!(json["core"], serde_json::json!(["3", "1", "2"]));
        let decoded: AttestingSet = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, set);

        let mut over = AttestingSetIndices::default();
        for index in 0..=preset::ATTESTING_SET_LIMIT as u64 {
            over.push(index);
        }
        let too_large = AttestingSet { core: over, ..set };
        assert!(AttestingSet::from_ssz_bytes(&too_large.to_ssz()).is_err());
    }
}
