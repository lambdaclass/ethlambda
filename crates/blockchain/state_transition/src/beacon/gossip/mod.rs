//! Gossip validation for the beacon topics this node consumes.
//!
//! The rules are the specification's `validate_*_gossip` functions
//! (`p2p-interface.md`), split by cost. `cheap_checks` read only the message,
//! the clock and the store's own metadata, so the p2p actor runs them inline.
//! `stateful_checks` read states and verify signatures and proofs, so they run
//! on a blocking thread. The spec's conformance vectors run both, in order.

pub mod aggregate;
pub mod attestation;
pub mod block;
pub mod column;
pub mod envelope;
pub mod execution_payload_bid;
pub mod operations;
pub mod payload_attestation;
pub mod proposer_preferences;
pub mod signatures;
pub mod sync_committee;
#[cfg(test)]
pub(crate) mod test_support;

// Re-exported at the module's own top level, alongside `SeenBlocks` and
// `SeenColumns`: every seen cache lives at the same path regardless of which
// topic's submodule defines it.
pub use aggregate::SeenAggregates;
pub use attestation::SeenAttestations;
pub use envelope::SeenEnvelopes;
pub use payload_attestation::SeenPayloadAttestations;
pub use sync_committee::{SeenSyncCommitteeMessages, SeenSyncContributions};

use std::num::NonZeroUsize;

use ethlambda_storage::LiveChainAncestor;
use ethlambda_types::ShortRoot;
use lru::LruCache;
use tracing::warn;

use crate::beacon::config::Config;
use crate::beacon::constants::{GENESIS_EPOCH, MAXIMUM_GOSSIP_CLOCK_DISPARITY};
use crate::beacon::containers::{AttestationData, BeaconState, Checkpoint};
use crate::beacon::fork::ForkName;
use crate::beacon::fork_choice::{self, PayloadStatusEnum, Store};
use crate::beacon::helpers::accessors::get_block_root_at_slot;
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_start_slot_at_epoch};
use crate::beacon::lean_boundary::lean_fork_unreachable;
use crate::beacon::precheck::PrecheckError;
use crate::beacon::preset;
use crate::beacon::primitives::{Epoch, Root, Slot, ValidatorIndex};

/// A gossip message's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Propagate it, and hand the object to the chain.
    Accept,
    /// Do not propagate it, but hand the object to the chain, which parks it
    /// until what it is missing arrives: the specification's "MAY be queued".
    /// A column passes [`column::chain_checks`] on the way, since the chain
    /// keeps a column without checking it.
    Queue(QueueReason),
    /// Do not propagate it, and drop it. Not the sender's fault.
    Ignore(IgnoreReason),
    /// Do not propagate it, and drop it. The sender forwarded something invalid.
    Reject(RejectReason),
}

impl Outcome {
    /// `(outcome, reason)` metric label values. Both are fixed per variant, so
    /// a message's contents can never add a label value.
    pub fn labels(&self) -> (&'static str, &'static str) {
        match self {
            Self::Accept => ("accept", "valid"),
            Self::Queue(reason) => ("queue", reason.label()),
            Self::Ignore(reason) => ("ignore", reason.label()),
            Self::Reject(reason) => ("reject", reason.label()),
        }
    }
}

/// Why an object was queued rather than judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueReason {
    /// Its parent block has never been seen.
    ParentUnknown,
    /// Its parent is stored but has no cached post-state yet: held for its
    /// columns, still importing, or evicted from the state cache. Also used
    /// when the finalized-ancestry walk cannot finish above the finalized
    /// block's own slot: a `LiveChain` row is missing for a block on the way,
    /// as after a late `invalidate_subtree`. A row missing at or below that
    /// slot is a REJECT instead; see [`finalized_ancestry`].
    ParentNotReady,
    /// Its slot is outside the parent state's proposer lookahead.
    ShufflingUnavailable,
    /// A gloas sidecar names a block that has never been seen.
    BlockUnknown,
    /// A gloas sidecar names a block that is stored but has no post-state yet.
    BlockNotReady,
    /// A gloas envelope names a block whose post-state is stored but not in
    /// the cache the gossip checks read, as when the block was imported
    /// moments ago. See `envelope::stateful_checks` for why this is not an
    /// ignore.
    StateNotCached,
    /// A gloas block builds on its parent's full payload branch, but the
    /// parent's envelope has not been seen and verified yet. The
    /// specification IGNOREs it and lets it be queued until the envelope is;
    /// the chain actor holds it until then. An `Ignore` here would drop it
    /// instead, and it would come back only when a child named it.
    ParentPayloadUnverified,
}

impl QueueReason {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ParentUnknown => "parent_unknown",
            Self::ParentNotReady => "parent_not_ready",
            Self::ShufflingUnavailable => "shuffling_unavailable",
            Self::BlockUnknown => "block_unknown",
            Self::BlockNotReady => "block_not_ready",
            Self::StateNotCached => "state_not_cached",
            Self::ParentPayloadUnverified => "parent_payload_unverified",
        }
    }
}

/// Why a message was ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreReason {
    FutureSlot,
    /// An operation's epoch has not begun yet on the wall clock.
    FutureEpoch,
    Finalized,
    AlreadySeen,
    AlreadyStored,
    /// A topic this node subscribes to but has no validator for yet.
    NoConsumer,
    /// Every stateful-validation permit was taken.
    Overloaded,
    /// Validation panicked, or a store read it needed failed.
    Internal,
    /// The message's own fork is one this build does not validate or decode
    /// (currently gloas): not the sender's fault, and not malformed, so this
    /// is `Ignore` rather than `Reject`. A `Reject` down-scores the peer in
    /// gossipsub, and every honest peer on the network sends these once this
    /// node's own clock crosses that fork's activation, which would punish
    /// the whole mesh for a gap in this build rather than in the message.
    UnsupportedFork,
    /// An attestation's slot is in neither the current nor the previous epoch.
    OutsideEpochWindow,
    /// An aggregate adds no bit that one already accepted for the same data
    /// and committee does not have.
    CoveredBits,
    /// The block an attestation votes for has never been seen.
    UnknownBlock,
    /// The voted block is known but its post-state is not cached.
    StateUnavailable,
    /// The finalized checkpoint is not an ancestor of the voted block. IGNORE
    /// for attestations, where blocks and columns REJECT.
    FinalizedNotAncestor,
    /// An ancestor lies outside what the state's `block_roots` can answer, and,
    /// for a vote's finalized checkpoint, fork choice's block tree could not
    /// place it either (see [`vote_descends_from_finalized`]).
    AncestryUnknown,
    /// A block whose parent has no post-state yet, and whose proposer
    /// signature no cached state could check. Dropped rather than queued: a
    /// queued block goes on to the chain actor, which would keep it, unjudged,
    /// until its parent and then its columns arrive, and a forged one has no
    /// columns to wait for. Also a fulu data column sidecar in the same place,
    /// which would otherwise take one of its slot's parking places.
    SignatureUnverified,
    /// A gloas bid or proposer preferences names a slot before the fork.
    PreGloasSlot,
    /// A bid's slot is neither the current nor the next slot.
    NotCurrentOrNextSlot,
    /// A bid's value does not beat the best already seen for its slot and parent.
    NotHighestBid,
    /// A bid or preferences name a slot beyond the proposer lookahead.
    BeyondLookahead,
    /// No proposer preferences are known for a bid's slot and dependent root.
    PreferencesUnseen,
    /// A bid's fee recipient is not the one in the proposer's preferences.
    FeeRecipientMismatch,
    /// A bid's parent block hash is not a known execution payload.
    ParentPayloadUnknown,
    /// A bid's gas limit cannot reach the preferences' target from the parent's.
    GasLimitIncompatible,
    /// A bid is not compatible with this node's head branch.
    NotOnHeadBranch,
    /// A bid's builder cannot cover its value.
    BuilderCannotCover,
    /// A bid's builder exits in the parent payload.
    BuilderMayExit,
    /// Proposer preferences arrived after their proposal slot began.
    SlotStarted,
    /// Proposer preferences name a dependent root no chain here can have.
    ImpossibleDependentRoot,
    /// A bid builds on its parent's full payload, but the parent's envelope
    /// has not been seen and verified. A gloas block in the same position is
    /// queued instead ([`QueueReason::ParentPayloadUnverified`]).
    ParentPayloadUnverified,
    /// A gloas block builds on its parent's full payload branch, and the
    /// execution client found that payload invalid. Not queued, since nothing
    /// will verify it; IGNORE rather than REJECT, as the specification has
    /// it for a block whose parent passed validation but whose payload did
    /// not, so a peer that relayed it on an optimistic verdict is not
    /// penalized.
    ParentPayloadInvalid,
    /// A gloas vote names the full payload (`data.index == 1`) of a block whose
    /// envelope has not been seen and verified (the specification lets it be
    /// queued until it is).
    PayloadEnvelopeUnseen,
    /// A gloas vote names a payload the execution client has not validated.
    PayloadOptimistic,
    /// A payload attestation's slot is not the current slot.
    NotCurrentSlot,
    /// A payload attestation names a block that is not at the attested slot.
    BlockNotAtSlot,
    /// The head state's payload timeliness committee window cannot answer for
    /// the attested slot.
    PtcUnavailable,
    /// The wall clock is before the fork that introduced the topic's message.
    BeforeFork,
    /// A voluntary exit for a validator that has already initiated its exit.
    AlreadyExiting,
    /// A voluntary exit for a validator with pending partial withdrawals,
    /// which `process_voluntary_exit` would refuse (consensus-specs #5764).
    PendingPartialWithdrawals,
    /// A bid that arrived before the previous slot's payload attestation
    /// deadline (consensus-specs #5803).
    BeforePayloadAttestationDeadline,
    /// A builder already has as many bids for this slot and parent as its
    /// balance allows (consensus-specs #5805).
    BidLimitReached,
    /// The head state's sync committees cannot answer for the message's period.
    SyncCommitteeUnavailable,
    /// An attester slashing on its own (gossip or the Beacon API) while
    /// EIP-8560 applies at the wall clock's epoch: ignored before any other
    /// rule of the topic, never applied to fork choice, never relayed.
    AttesterSlashingsDisabled,
}

impl IgnoreReason {
    pub fn label(&self) -> &'static str {
        match self {
            Self::FutureSlot => "future_slot",
            Self::FutureEpoch => "future_epoch",
            Self::Finalized => "finalized",
            Self::AlreadySeen => "already_seen",
            Self::AlreadyStored => "already_stored",
            Self::NoConsumer => "no_consumer",
            Self::Overloaded => "overloaded",
            Self::Internal => "internal",
            Self::UnsupportedFork => "unsupported_fork",
            Self::OutsideEpochWindow => "outside_epoch_window",
            Self::CoveredBits => "covered_bits",
            Self::UnknownBlock => "unknown_block",
            Self::StateUnavailable => "state_unavailable",
            Self::FinalizedNotAncestor => "finalized_not_ancestor",
            Self::AncestryUnknown => "ancestry_unknown",
            Self::SignatureUnverified => "signature_unverified",
            Self::PreGloasSlot => "pre_gloas_slot",
            Self::NotCurrentOrNextSlot => "not_current_or_next_slot",
            Self::NotHighestBid => "not_highest_bid",
            Self::BeyondLookahead => "beyond_lookahead",
            Self::PreferencesUnseen => "preferences_unseen",
            Self::FeeRecipientMismatch => "fee_recipient_mismatch",
            Self::ParentPayloadUnknown => "parent_payload_unknown",
            Self::GasLimitIncompatible => "gas_limit_incompatible",
            Self::NotOnHeadBranch => "not_on_head_branch",
            Self::BuilderCannotCover => "builder_cannot_cover",
            Self::BuilderMayExit => "builder_may_exit",
            Self::SlotStarted => "slot_started",
            Self::ImpossibleDependentRoot => "impossible_dependent_root",
            Self::ParentPayloadUnverified => "parent_payload_unverified",
            Self::ParentPayloadInvalid => "parent_payload_invalid",
            Self::PayloadEnvelopeUnseen => "payload_envelope_unseen",
            Self::PayloadOptimistic => "payload_optimistic",
            Self::NotCurrentSlot => "not_current_slot",
            Self::BlockNotAtSlot => "block_not_at_slot",
            Self::PtcUnavailable => "ptc_unavailable",
            Self::BeforeFork => "before_fork",
            Self::AlreadyExiting => "already_exiting",
            Self::PendingPartialWithdrawals => "pending_partial_withdrawals",
            Self::BeforePayloadAttestationDeadline => "before_payload_attestation_deadline",
            Self::BidLimitReached => "bid_limit_reached",
            Self::SyncCommitteeUnavailable => "sync_committee_unavailable",
            Self::AttesterSlashingsDisabled => "attester_slashings_disabled",
        }
    }
}

/// Why a message was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    Decompress,
    /// The uncompressed payload is larger than its type can encode to, which a
    /// gloas topic checks before decompressing it.
    Oversized,
    Decode,
    WrongSubnet,
    Malformed,
    TooManyBlobs,
    NotAfterParent,
    WrongProposer,
    UnknownProposer,
    BadSignature,
    FinalizedNotAncestor,
    PayloadTimestamp,
    InclusionProof,
    Kzg,
    /// A gloas sidecar's slot is not the slot of the block it names.
    SlotMismatch,
    /// A gloas sidecar names a block of an earlier fork, which has no bid to
    /// take commitments from.
    BlockNotGloas,
    /// An attestation's target epoch is not its slot's epoch.
    EpochMismatch,
    /// An aggregate with no aggregation bit set.
    NoParticipants,
    /// Electra and later require `data.index` to be zero.
    NonZeroDataIndex,
    /// An aggregate's `committee_bits` does not name exactly one committee.
    CommitteeBits,
    /// The committee index is not below the slot's committee count.
    CommitteeIndex,
    /// `aggregation_bits` is not the committee's length.
    BitsLength,
    /// The selection proof does not select the aggregator.
    NotAggregator,
    /// The aggregator or attester is not a member of the named committee.
    NotInCommittee,
    /// A validator index the state has no validator for.
    UnknownValidator,
    /// The selection proof's signature is invalid.
    SelectionProof,
    /// The aggregator's signature over the `AggregateAndProof` is invalid.
    AggregatorSignature,
    /// The aggregate attestation's own signature is invalid.
    AggregateSignature,
    /// The target is not the voted block's ancestor at the target epoch.
    TargetNotAncestor,
    /// A bid promises a payment outside the bid value.
    ExecutionPaymentNonZero,
    /// A bid's block hash is its parent's.
    BlockHashEqualsParent,
    /// A bid's `prev_randao` is not the parent state's current mix.
    PrevRandao,
    /// A bid's builder index is not in the registry.
    UnknownBuilder,
    /// A bid's builder is not a payload builder.
    NotPayloadBuilder,
    /// A bid's builder is not active.
    InactiveBuilder,
    /// Preferences' dependent block is later than the shuffling's dependent slot.
    DependentRootTooLate,
    /// A gloas bid's `parent_block_root` is not the block's `parent_root`.
    BidParentMismatch,
    /// A gloas block builds on its parent's empty branch, but its bid's
    /// `parent_block_hash` is not the parent state's `latest_block_hash`.
    BidNotOnParentHead,
    /// A gloas vote's `data.index` is neither zero nor one.
    DataIndexOutOfRange,
    /// A gloas vote cast in its block's own slot claims the payload is present.
    SameSlotPayloadFlag,
    /// A gloas vote names a payload the execution client found invalid.
    PayloadInvalid,
    /// A gloas envelope's builder is not the one its block's bid committed to.
    BuilderIndexMismatch,
    /// A gloas envelope's payload block hash is not its bid's.
    BlockHashMismatch,
    /// The root of a gloas envelope's execution requests is not its bid's.
    ExecutionRequestsRootMismatch,
    /// A gloas envelope's parent beacon block root is not its block's parent
    /// root (consensus-specs #5821).
    ParentBeaconBlockRootMismatch,
    /// A gloas envelope's payload gas limit is not its bid's (#5821).
    GasLimitMismatch,
    /// A gloas envelope's payload carries more transactions than the parent
    /// payload's gas limit allows (#5802).
    TooManyTransactions,
    /// A gloas envelope's payload does not build on its block's post-state's
    /// execution head (#5821).
    ParentHashMismatch,
    /// A gloas envelope's payload carries an empty transaction (#5821).
    EmptyTransaction,
    /// A gloas envelope's payload withdrawals are not the ones its block's
    /// post-state expects (#5821).
    WithdrawalsMismatch,
    /// A gloas envelope's payload block hash is not the hash of the header
    /// its own fields describe (#5770).
    BlockHashIncorrect,
    /// A payload attestation's slot lies before the gloas fork.
    PreGloasSlot,
    /// A payload attestation's validator is not in its slot's payload
    /// timeliness committee.
    NotInPtc,
    /// A voluntary exit, slashing or credentials change that fails its gossip
    /// rule against the head state.
    InvalidOperation,
    /// A sync committee contribution's subcommittee index is not below
    /// `SYNC_COMMITTEE_SUBNET_COUNT`.
    SubcommitteeIndex,
    /// A block subject to EIP-8560 (its slot's epoch at or after
    /// `GLOAS_FORK_EPOCH`) whose body carries an attester slashing.
    AttesterSlashingsDisabled,
}

impl RejectReason {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Decompress => "decompress",
            Self::Oversized => "oversized",
            Self::Decode => "decode",
            Self::WrongSubnet => "wrong_subnet",
            Self::Malformed => "malformed",
            Self::TooManyBlobs => "too_many_blobs",
            Self::NotAfterParent => "not_after_parent",
            Self::WrongProposer => "wrong_proposer",
            Self::UnknownProposer => "unknown_proposer",
            Self::BadSignature => "bad_signature",
            Self::FinalizedNotAncestor => "finalized_not_ancestor",
            Self::PayloadTimestamp => "payload_timestamp",
            Self::InclusionProof => "inclusion_proof",
            Self::Kzg => "kzg",
            Self::SlotMismatch => "slot_mismatch",
            Self::BlockNotGloas => "block_not_gloas",
            Self::EpochMismatch => "epoch_mismatch",
            Self::NoParticipants => "no_participants",
            Self::NonZeroDataIndex => "non_zero_data_index",
            Self::CommitteeBits => "committee_bits",
            Self::CommitteeIndex => "committee_index",
            Self::BitsLength => "bits_length",
            Self::NotAggregator => "not_aggregator",
            Self::NotInCommittee => "not_in_committee",
            Self::UnknownValidator => "unknown_validator",
            Self::SelectionProof => "selection_proof",
            Self::AggregatorSignature => "aggregator_signature",
            Self::AggregateSignature => "aggregate_signature",
            Self::TargetNotAncestor => "target_not_ancestor",
            Self::ExecutionPaymentNonZero => "execution_payment_nonzero",
            Self::BlockHashEqualsParent => "block_hash_equals_parent",
            Self::PrevRandao => "prev_randao",
            Self::UnknownBuilder => "unknown_builder",
            Self::NotPayloadBuilder => "not_payload_builder",
            Self::InactiveBuilder => "inactive_builder",
            Self::DependentRootTooLate => "dependent_root_too_late",
            Self::BidParentMismatch => "bid_parent_mismatch",
            Self::BidNotOnParentHead => "bid_not_on_parent_head",
            Self::DataIndexOutOfRange => "data_index_out_of_range",
            Self::SameSlotPayloadFlag => "same_slot_payload_flag",
            Self::PayloadInvalid => "payload_invalid",
            Self::BuilderIndexMismatch => "builder_index_mismatch",
            Self::BlockHashMismatch => "block_hash_mismatch",
            Self::ExecutionRequestsRootMismatch => "execution_requests_root_mismatch",
            Self::ParentBeaconBlockRootMismatch => "parent_beacon_block_root_mismatch",
            Self::GasLimitMismatch => "gas_limit_mismatch",
            Self::TooManyTransactions => "too_many_transactions",
            Self::ParentHashMismatch => "parent_hash_mismatch",
            Self::EmptyTransaction => "empty_transaction",
            Self::WithdrawalsMismatch => "withdrawals_mismatch",
            Self::BlockHashIncorrect => "block_hash_incorrect",
            Self::PreGloasSlot => "pre_gloas_slot",
            Self::NotInPtc => "not_in_ptc",
            Self::InvalidOperation => "invalid_operation",
            Self::SubcommitteeIndex => "subcommittee_index",
            Self::AttesterSlashingsDisabled => "attester_slashings_disabled",
        }
    }
}

impl From<PrecheckError> for RejectReason {
    fn from(err: PrecheckError) -> Self {
        match err {
            PrecheckError::NotAfterParent { .. } => Self::NotAfterParent,
            PrecheckError::WrongProposer { .. } => Self::WrongProposer,
            PrecheckError::UnknownProposer { .. } => Self::UnknownProposer,
            PrecheckError::BadSignature => Self::BadSignature,
        }
    }
}

/// The first valid block per `(slot, proposer)`, the key the specification's
/// `seen.proposer_slots` uses.
///
/// Bounded by capacity rather than pruned on finality, so a slot fabricated far
/// in the future cannot grow it.
pub struct SeenBlocks(LruCache<(Slot, ValidatorIndex), Root>);

impl SeenBlocks {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self(LruCache::new(capacity))
    }

    pub fn contains(&self, slot: Slot, proposer: ValidatorIndex) -> bool {
        self.0.contains(&(slot, proposer))
    }

    /// Record `root` as the first valid block for its `(slot, proposer)`.
    /// Returns `false`, changing nothing, when one is already recorded.
    pub fn record(&mut self, slot: Slot, proposer: ValidatorIndex, root: Root) -> bool {
        if self.0.contains(&(slot, proposer)) {
            return false;
        }
        self.0.put((slot, proposer), root);
        true
    }
}

/// The first valid sidecar per `(slot, proposer, column index)`.
///
/// Bounded the same way as [`SeenBlocks`].
pub struct SeenColumns(LruCache<(Slot, ValidatorIndex, u64), ()>);

impl SeenColumns {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self(LruCache::new(capacity))
    }

    pub fn contains(&self, slot: Slot, proposer: ValidatorIndex, index: u64) -> bool {
        self.0.contains(&(slot, proposer, index))
    }

    /// Record the first valid sidecar for its key. Returns `false`, changing
    /// nothing, when one is already recorded.
    pub fn record(&mut self, slot: Slot, proposer: ValidatorIndex, index: u64) -> bool {
        if self.0.contains(&(slot, proposer, index)) {
            return false;
        }
        self.0.put((slot, proposer, index), ());
        true
    }
}

/// The first valid gloas sidecar per `(block root, column index)`: the
/// specification's modified `Seen.data_column_sidecar_tuples`.
///
/// A separate type from [`SeenColumns`] since the key differs: fulu's names the
/// proposer, which a gloas sidecar does not carry, and names the block by
/// `(slot, proposer)` where gloas names it by root. Bounded the same way.
pub struct SeenBlockColumns(LruCache<(Root, u64), ()>);

impl SeenBlockColumns {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self(LruCache::new(capacity))
    }

    pub fn contains(&self, block_root: Root, index: u64) -> bool {
        self.0.contains(&(block_root, index))
    }

    /// Record the first valid sidecar for its key. Returns `false`, changing
    /// nothing, when one is already recorded.
    pub fn record(&mut self, block_root: Root, index: u64) -> bool {
        if self.0.contains(&(block_root, index)) {
            return false;
        }
        self.0.put((block_root, index), ());
        true
    }
}

/// The specification's `compute_time_at_slot_ms`: the clock reading at the
/// start of `slot`.
pub(crate) fn slot_start_ms(config: &Config, slot: Slot) -> u64 {
    config
        .genesis_time_ms()
        .saturating_add(slot.saturating_mul(config.slot_duration_ms))
}

/// The slot the clock reads once the gossip clock disparity allowance is
/// added: `compute_slot_at_time_ms(genesis_time_ms, current_time_ms +
/// MAXIMUM_GOSSIP_CLOCK_DISPARITY)`, what `is_future_slot` and
/// `is_future_epoch` compare against (consensus-specs #5895). `None` while
/// that reading is still before genesis, which puts every slot and epoch in
/// the future.
///
/// The comparison runs on the clock's slot rather than on a slot's start
/// time, which `slot * slot_duration_ms` would overflow for a far-future
/// slot. The sum is taken in `u128`, so no clock reading overflows it either,
/// and a reading past slot `u64::MAX` answers `u64::MAX`, which no slot is
/// after. A slot duration of zero counts as one millisecond rather than
/// dividing by it.
fn slot_with_disparity(config: &Config, now_ms: u64) -> Option<Slot> {
    let now_ms = u128::from(now_ms) + u128::from(MAXIMUM_GOSSIP_CLOCK_DISPARITY);
    let since_genesis_ms = now_ms.checked_sub(u128::from(config.genesis_time_ms()))?;
    let slot = since_genesis_ms / u128::from(config.slot_duration_ms.max(1));
    Some(Slot::try_from(slot).unwrap_or(Slot::MAX))
}

/// The specification's `is_future_slot`: `slot` starts later than `now_ms`
/// plus the gossip clock disparity allowance. Every slot is in the future
/// before genesis.
pub fn is_future_slot(config: &Config, slot: Slot, now_ms: u64) -> bool {
    slot_with_disparity(config, now_ms).is_none_or(|current| current < slot)
}

/// The specification's `is_within_slot_range` (`phase0/p2p-interface.md`):
/// the clock, with the gossip clock disparity allowance on both ends, falls
/// within the inclusive slot range `[slot, slot + slot_range]`, whose far
/// edge is the start of the slot after it.
///
/// [`is_future_slot`] decides the near edge (consensus-specs #5895), so the
/// far edge is only computed for a slot the clock has reached, whose start
/// time a `u64` holds.
fn is_within_slot_range(config: &Config, slot: Slot, slot_range: u64, now_ms: u64) -> bool {
    if is_future_slot(config, slot, now_ms) {
        return false;
    }
    let end_slot = slot.saturating_add(slot_range).saturating_add(1);
    slot_start_ms(config, end_slot).saturating_add(MAXIMUM_GOSSIP_CLOCK_DISPARITY) >= now_ms
}

/// The specification's `is_current_slot` (`altair/p2p-interface.md`): the
/// clock, with the gossip clock disparity allowance on both ends, falls within
/// `slot`'s own span. That is `is_within_slot_range` with a range of zero, so
/// the far edge is the *next* slot's start.
pub(crate) fn is_current_slot(config: &Config, slot: Slot, now_ms: u64) -> bool {
    is_within_slot_range(config, slot, 0, now_ms)
}

/// The specification's `is_future_epoch`: the wall clock, with the gossip
/// clock disparity allowance, has not yet reached `epoch`. Every epoch is in
/// the future before genesis (consensus-specs #5895).
pub(crate) fn is_future_epoch(config: &Config, epoch: Epoch, now_ms: u64) -> bool {
    slot_with_disparity(config, now_ms).is_none_or(|current| compute_epoch_at_slot(current) < epoch)
}

/// The specification's `is_within_epoch` (`deneb/p2p-interface.md`): the
/// clock, with the gossip clock disparity allowance on both ends, falls
/// somewhere in `epoch`'s own span of slots. That is `is_within_slot_range`
/// from the epoch's first slot over `SLOTS_PER_EPOCH - 1` more, so the far
/// edge is the *next* epoch's first slot.
///
/// An epoch whose first slot a `u64` cannot hold starts after any clock
/// reading, so it is not the current one; its first slot is never computed,
/// which would wrap round to an early slot instead.
pub(crate) fn is_within_epoch(config: &Config, epoch: Epoch, now_ms: u64) -> bool {
    let slots_per_epoch = preset::slots_per_epoch();
    epoch
        .checked_mul(slots_per_epoch)
        .is_some_and(|start_slot| {
            is_within_slot_range(config, start_slot, slots_per_epoch - 1, now_ms)
        })
}

/// The specification's `is_current_or_previous_epoch` (`deneb/p2p-interface.md`):
/// whether the clock places `epoch` within the disparity-widened current or
/// previous epoch's window. Aggregates and subnet attestations both reject
/// (as an `IGNORE`) an epoch outside this pair, on top of
/// [`is_future_slot`]'s own per-slot check: a slot can be non-future yet still
/// name an epoch more than one boundary stale, which this catches instead.
pub(crate) fn is_current_or_previous_epoch(config: &Config, epoch: Epoch, now_ms: u64) -> bool {
    is_within_epoch(config, epoch, now_ms)
        || epoch
            .checked_add(1)
            .is_some_and(|next| is_within_epoch(config, next, now_ms))
}

/// Whether `slot` falls in gloas.
///
/// A gloas subnet attestation is the same `SingleAttestation` as electra's, so
/// the message's shape cannot say which rules apply; its slot's fork does.
/// (A gloas aggregate has its own container, which says so itself.)
pub(crate) fn is_gloas_slot(config: &Config, slot: Slot) -> bool {
    match config.fork_at_epoch(compute_epoch_at_slot(slot)) {
        ForkName::Gloas => true,
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra
        | ForkName::Fulu => false,
        ForkName::Lean => lean_fork_unreachable("gossip::is_gloas_slot"),
    }
}

/// Gloas's `verify_attestation_payload_status` (`specs/gloas/p2p-interface.md`):
/// the payload flag a vote carries in `data.index` must agree with what this
/// node knows of the voted block's payload.
///
/// The specification lets a vote on an unseen envelope be queued and asks the
/// node to request it by root; neither is done here, so it is an `IGNORE`. So
/// is a vote for a block whose row does not read back: this node cannot judge
/// it, and whoever sent it did nothing wrong.
pub fn verify_attestation_payload_status(
    store: &Store,
    data: &AttestationData,
) -> Result<(), Outcome> {
    let block_root = data.beacon_block_root;
    let block = store
        .try_block_entry(&block_root)
        .map_err(|err| unreadable_payload_status(block_root, &err))?;
    let Some((block_slot, _)) = block else {
        // The caller has already checked the block is known.
        return Err(Outcome::Ignore(IgnoreReason::UnknownBlock));
    };
    payload_vote_verdict(
        block_slot,
        data,
        || {
            fork_choice::is_payload_verified(store, block_root)
                .map_err(|err| unreadable_payload_status(block_root, &err))
        },
        || {
            fork_choice::block_payload_status(store, block_root)
                .map_err(|err| unreadable_payload_status(block_root, &err))
        },
    )
}

/// The verdict on a message about the payload of `block_root` when a store
/// read it needs fails.
pub(crate) fn unreadable_payload_status(block_root: Root, err: &dyn std::fmt::Display) -> Outcome {
    warn!(%err, block_root = %ShortRoot(&block_root.0), "A block's payload status does not read back");
    Outcome::Ignore(IgnoreReason::Internal)
}

/// The branches of [`verify_attestation_payload_status`], over the facts it
/// reads. The envelope and status lookups are lazy: only a vote for the full
/// payload needs either.
fn payload_vote_verdict(
    block_slot: Slot,
    data: &AttestationData,
    is_payload_verified: impl FnOnce() -> Result<bool, Outcome>,
    payload_status: impl FnOnce() -> Result<PayloadStatusEnum, Outcome>,
) -> Result<(), Outcome> {
    // [REJECT] For same-slot attestations, the payload cannot yet be present.
    if block_slot == data.slot && data.index != 0 {
        return Err(Outcome::Reject(RejectReason::SameSlotPayloadFlag));
    }
    if data.index != 1 {
        return Ok(());
    }
    // [IGNORE] The envelope has been seen and verified.
    if !is_payload_verified()? {
        return Err(Outcome::Ignore(IgnoreReason::PayloadEnvelopeUnseen));
    }
    let status = payload_status()?;
    // [IGNORE] The attested payload is optimistic.
    if status.is_not_validated() {
        return Err(Outcome::Ignore(IgnoreReason::PayloadOptimistic));
    }
    // [REJECT] The attested payload is processed and invalid.
    if status.is_invalidated() {
        return Err(Outcome::Reject(RejectReason::PayloadInvalid));
    }
    Ok(())
}

/// Which block `state`'s own history names as the ancestor at `slot`, given
/// that `state` is `at_block_root`'s post-state.
///
/// `get_block_root_at_slot` only answers for a slot strictly before the
/// state's own (a state cannot look up the `block_roots` entry its own block
/// is about to write). `at_block_root` is the right answer for its own slot
/// and, since every caller here only ever asks for a checkpoint at or before
/// the vote block, for anything at or after it too. `None` means the slot
/// lies outside `state`'s `SLOTS_PER_HISTORICAL_ROOT` window: this state
/// simply cannot answer, which is not the same as there being no ancestor,
/// so a caller must neither `REJECT` on it nor stop there when the slot can
/// legitimately be that far back.
///
/// Shared by [`aggregate`] and [`attestation`] for both of their ancestry
/// checks, since both read it off the same vote block's post-state; see that
/// state's choice documented on [`aggregate::stateful_checks`]. The target
/// checkpoint is always inside the window (its epoch is the vote's own, in
/// the clock's current or previous epoch); the finalized checkpoint is not
/// once finality lags, which is what [`vote_descends_from_finalized`]
/// answers past it.
pub(crate) fn ancestor_at(state: &BeaconState, at_block_root: Root, slot: Slot) -> Option<Root> {
    if slot >= state.slot() {
        Some(at_block_root)
    } else {
        get_block_root_at_slot(state, slot).ok()
    }
}

/// The verdict on a message whose place on the finalized chain cannot be told
/// because a store read fails: this node's fault, and no peer's.
fn unreadable_finalized_chain(err: ethlambda_storage::Error) -> Outcome {
    warn!(%err, "The finalized checkpoint or the block index does not read back");
    Outcome::Ignore(IgnoreReason::Internal)
}

/// The first slot of the store's finalized epoch. A finalized checkpoint that
/// does not read back is an `IGNORE`.
pub(crate) fn finalized_start_slot(store: &Store) -> Result<Slot, Outcome> {
    let finalized = store
        .try_beacon_finalized_checkpoint()
        .map_err(unreadable_finalized_chain)?;
    Ok(compute_start_slot_at_epoch(finalized.epoch))
}

/// The attestation and aggregate rule `[IGNORE] The current finalized_checkpoint
/// is an ancestor of the block defined by aggregate.data.beacon_block_root`:
/// `get_checkpoint_block(store, beacon_block_root, finalized.epoch) ==
/// store.finalized_checkpoint.root`, answered for a vote whose block's
/// post-state is `state`. Both failures are `IGNORE`, never the `REJECT` the
/// block and column rules give a block off the finalized chain.
///
/// Three sources, cheapest first, each consulted only when the one before
/// cannot answer:
///
/// 1. `state`'s own `block_roots` ([`ancestor_at`]), which reach
///    `SLOTS_PER_HISTORICAL_ROOT` slots back: 8,192 on mainnet (about 27
///    hours), 64 on minimal. While finality keeps up this is the only source
///    ever read.
/// 2. `state`'s own justification record ([`state_records_checkpoint`]): a
///    state's finalized and justified checkpoints are blocks of its own chain,
///    so one equal to the store's finalized checkpoint settles the question
///    at no cost. This is what answers a vote on the canonical chain once
///    finality lags past the window: its state still names the stalled
///    finalized checkpoint.
/// 3. Fork choice's block tree ([`finalized_ancestry`]), the specification's
///    own walk, down `LiveChain` by point reads from the vote block to the
///    finalized epoch's start, with its settled verdict cached per
///    `(finalized checkpoint, block root)`. It runs only for a vote whose
///    state is past the window and whose chain records a different finalized
///    and justified history than the store's: a vote on a branch the store
///    finalized past, or one whose state never caught up with a finalization
///    the store pulled up from another branch. A stalled finality makes that
///    walk long, so every vote for one block after the first is answered
///    from the cache rather than walking again.
///
/// Before this fell through to step 3, step 1 failing was `IGNORE` outright,
/// so once finality fell a window behind, every vote was dropped: not
/// forwarded, not pooled, not packed into a block, at the time votes are
/// most needed to restore finality.
pub(crate) fn vote_descends_from_finalized(
    store: &Store,
    state: &BeaconState,
    beacon_block_root: Root,
) -> Result<(), Outcome> {
    let finalized = store
        .try_beacon_finalized_checkpoint()
        .map_err(unreadable_finalized_chain)?;
    let finalized_start_slot = compute_start_slot_at_epoch(finalized.epoch);
    let descends = match ancestor_at(state, beacon_block_root, finalized_start_slot) {
        Some(finalized_block) => finalized_block == finalized.root,
        None if state_records_checkpoint(state, finalized) => true,
        None => match finalized_ancestry(store, beacon_block_root) {
            FinalizedAncestry::Descends => true,
            FinalizedAncestry::Conflicts => false,
            FinalizedAncestry::Unknown => {
                return Err(Outcome::Ignore(IgnoreReason::AncestryUnknown));
            }
        },
    };
    if descends {
        Ok(())
    } else {
        Err(Outcome::Ignore(IgnoreReason::FinalizedNotAncestor))
    }
}

/// Whether `state`'s finalized or one of its two justified checkpoints is
/// `checkpoint`, the store's finalized one, which makes `checkpoint` the
/// ancestor at its epoch of the block `state` is the post-state of.
///
/// Every root a state records as justified or finalized was read from its
/// own `block_roots` (`get_block_root`, the block at the epoch's start slot)
/// when its chain justified that epoch, so it names that epoch's checkpoint
/// block on the state's own chain, exactly what `get_checkpoint_block` would
/// walk to. Lighthouse's `is_finalized_checkpoint_or_descendant` reads its
/// proto-array nodes' copies of these checkpoints the same way before it
/// walks. All three are compared whole, epoch and root.
///
/// One exception: until its chain finalizes anything, a state's finalized
/// checkpoint is the genesis state's placeholder, epoch 0 with a zero root,
/// where the store holds its anchor's root (`get_forkchoice_store`'s
/// `anchor_checkpoint`). A store whose finalized epoch is still 0 is still
/// finalized at its anchor (finality only ever moves to a later epoch, and an
/// anchor in a later epoch starts the store there), and every state the
/// store holds was built on that anchor, so the anchor is an ancestor of the
/// block any of them is the post-state of. That is a network that has never
/// finalized, where this rule was first seen failing. The placeholder counts
/// only as the state's finalized record: a state still finalized at it can
/// hold it as justified too, never the other way round, so a placeholder in
/// a justified record beside some other finalized one is a state this
/// reasoning says nothing about, and it is left to the walk.
fn state_records_checkpoint(state: &BeaconState, checkpoint: Checkpoint) -> bool {
    let genesis_placeholder = Checkpoint {
        epoch: GENESIS_EPOCH,
        root: Root::ZERO,
    };
    let finalized = state.finalized_checkpoint();
    if finalized == genesis_placeholder && checkpoint.epoch == GENESIS_EPOCH {
        return true;
    }
    [
        finalized,
        state.current_justified_checkpoint(),
        state.previous_justified_checkpoint(),
    ]
    .contains(&checkpoint)
}

/// Where a block's chain stands relative to the finalized checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinalizedAncestry {
    /// The finalized checkpoint is an ancestor.
    Descends,
    /// The chain passes the finalized epoch at a different block: a fork.
    /// Also a walk that falls off `LiveChain` at a block other than the
    /// finalized one, at or below the finalized block's own slot: a fork that
    /// split off below the finalized block, whose rows pruning has dropped.
    Conflicts,
    /// The walk could not finish, and where it stopped says nothing about a
    /// fork: the block missing a `LiveChain` row sits above the finalized
    /// block's own slot, or one of the two has no stored block to read a slot
    /// from.
    Unknown,
}

impl FinalizedAncestry {
    /// What [`Store::settled_finalized_ancestry`] keeps: whether the
    /// finalized checkpoint is an ancestor, or `None` while that is unknown,
    /// which is never kept.
    fn settled(self) -> Option<bool> {
        match self {
            Self::Descends => Some(true),
            Self::Conflicts => Some(false),
            Self::Unknown => None,
        }
    }

    /// The verdict this ancestry alone dictates, shared by `block` and
    /// `column`'s `stateful_checks`.
    pub(crate) fn verdict(self) -> Result<(), Outcome> {
        match self {
            Self::Descends => Ok(()),
            Self::Conflicts => Err(Outcome::Reject(RejectReason::FinalizedNotAncestor)),
            Self::Unknown => Err(Outcome::Queue(QueueReason::ParentNotReady)),
        }
    }
}

/// Where `root`'s chain stands relative to the finalized checkpoint. The same
/// walk the chain actor's `parent_is_on_the_finalized_chain` does
/// (`fork_choice::get_checkpoint_block`), but three-way rather than a bool.
///
/// The walk fails when a block on the way has no `LiveChain` row, which
/// happens for two reasons that need opposite verdicts. The slot of the block
/// the walk could not look up tells them apart, measured against the
/// finalized block's own slot (both read from `BlockHeaders`, which is never
/// pruned):
///
/// - **At or below it**: the beacon arm of `Store::update_checkpoints` prunes
///   every row below the finalized block's own slot, so a chain that forked
///   off below the finalized block walks into a pruned row. Every descendant
///   of the finalized block has a strictly higher slot, so a different block
///   at or below that slot cannot be on the finalized chain, whatever removed
///   its row: [`FinalizedAncestry::Conflicts`], the specification's REJECT.
///   Lighthouse's `is_finalized_checkpoint_or_descendant` reads a walk that
///   falls off its own pruned tree the same way.
/// - **Above it**: pruning never reaches there, so the row went some other
///   way, as when `fork_choice::invalidate_subtree` deletes a late-invalidated
///   parent's rows while its cached state stays. That says nothing about
///   whether `root`'s chain has forked away from the finalized checkpoint:
///   [`FinalizedAncestry::Unknown`]. A caller that folded it into "not an
///   ancestor" would REJECT a child of a parent whose payload was
///   invalidated, penalizing peers who forwarded it before they learned of
///   the invalidation, where the specification asks for IGNORE.
///
/// If either block has no `BlockHeaders` row there is no slot to compare, so
/// that is `Unknown` too, and so is a walk that falls off at the finalized
/// block's own row, which pruning always keeps.
///
/// A row that does not read back, `LiveChain`'s, a block's or the finalized
/// checkpoint's, or a parent that is not below its child in slot
/// ([`LiveChainAncestor::Broken`]), leaves the message unjudged: an `IGNORE`,
/// as `Err`.
///
/// The walk is [`Store::live_chain_ancestor`]: point reads down the parent
/// links to the finalized epoch's start, never a scan of every `LiveChain`
/// row, which a stalled finality makes long. Blocks, columns and votes past
/// their state's `block_roots` window all ask it, many for the same root, so
/// its settled verdicts (`Descends`, `Conflicts`) are cached per
/// `(finalized checkpoint, root)` by [`Store::settled_finalized_ancestry`]:
/// a root asked about again costs a lookup, not a walk. `Unknown` and `Err`
/// are never cached, since a row arriving later can settle either. Every
/// `LiveChain` delete (finality pruning, `fork_choice::invalidate_subtree`, a
/// resume's head repair) forgets the cache, so a verdict read through a
/// removed row does not outlive it, and a finality advance changes the key.
pub(crate) fn try_finalized_ancestry(
    store: &Store,
    root: Root,
) -> Result<FinalizedAncestry, Outcome> {
    let finalized = store
        .try_beacon_finalized_checkpoint()
        .map_err(unreadable_finalized_chain)?;
    // Judged only when the cache does not answer, so `None` below is the walk's.
    let mut walked = Ok(FinalizedAncestry::Unknown);
    let settled = store.settled_finalized_ancestry(finalized, root, || {
        walked = walk_finalized_ancestry(store, finalized, root);
        walked.as_ref().ok().and_then(|ancestry| ancestry.settled())
    });
    match settled {
        Some(true) => Ok(FinalizedAncestry::Descends),
        Some(false) => Ok(FinalizedAncestry::Conflicts),
        None => walked.map_err(unreadable_finalized_chain),
    }
}

/// [`try_finalized_ancestry`] for a vote, whose rule ignores a chain that does
/// not read back as it does one it cannot place:
/// [`FinalizedAncestry::Unknown`].
pub(crate) fn finalized_ancestry(store: &Store, root: Root) -> FinalizedAncestry {
    try_finalized_ancestry(store, root).unwrap_or(FinalizedAncestry::Unknown)
}

/// [`try_finalized_ancestry`]'s walk, uncached.
fn walk_finalized_ancestry(
    store: &Store,
    finalized: Checkpoint,
    root: Root,
) -> Result<FinalizedAncestry, ethlambda_storage::Error> {
    let checkpoint_slot = compute_start_slot_at_epoch(finalized.epoch);
    match store.live_chain_ancestor(root, checkpoint_slot) {
        LiveChainAncestor::Found(ancestor) if ancestor == finalized.root => {
            Ok(FinalizedAncestry::Descends)
        }
        LiveChainAncestor::Found(_) => Ok(FinalizedAncestry::Conflicts),
        LiveChainAncestor::Missing {
            root: missing,
            slot: Some(missing_slot),
        } => missing_row_ancestry(store, finalized.root, missing, missing_slot),
        LiveChainAncestor::Missing { slot: None, .. } => Ok(FinalizedAncestry::Unknown),
        LiveChainAncestor::Broken(at) => Err(ethlambda_storage::Error::CorruptIndex(format!(
            "live chain at block {at}"
        ))),
    }
}

/// [`try_finalized_ancestry`]'s verdict for a walk that fell off `LiveChain` at
/// `missing`, a block at `missing_slot`. Reads the finalized block's slot out
/// of its block row without decoding it, which only a walk that has already
/// failed pays for.
fn missing_row_ancestry(
    store: &Store,
    finalized_root: Root,
    missing: Root,
    missing_slot: Slot,
) -> Result<FinalizedAncestry, ethlambda_storage::Error> {
    let Some(finalized_slot) = store.stored_block_slot(&finalized_root)? else {
        return Ok(FinalizedAncestry::Unknown);
    };
    if missing != finalized_root && missing_slot <= finalized_slot {
        Ok(FinalizedAncestry::Conflicts)
    } else {
        Ok(FinalizedAncestry::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_storage::{StorageBackend, Table};

    use super::test_support::{
        FINALIZED_EPOCH, GENESIS_TIME, PastAFork, empty_block, insert_indexed_block, store,
        store_finalized_past_a_fork, store_finalized_past_a_fork_on,
    };
    use super::*;

    fn capacity(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).expect("non-zero")
    }

    fn vote(slot: Slot, index: u64) -> AttestationData {
        AttestationData {
            slot,
            index,
            ..Default::default()
        }
    }

    fn never() -> Result<bool, Outcome> {
        unreachable!("a vote that does not claim the full payload reads no envelope")
    }

    fn no_status() -> Result<PayloadStatusEnum, Outcome> {
        unreachable!("a vote that does not claim the full payload reads no status")
    }

    #[test]
    fn a_same_slot_vote_for_the_payload_is_rejected() {
        assert_eq!(
            payload_vote_verdict(5, &vote(5, 1), never, no_status),
            Err(Outcome::Reject(RejectReason::SameSlotPayloadFlag))
        );
    }

    #[test]
    fn a_vote_without_the_payload_flag_reads_no_payload_state() {
        assert_eq!(
            payload_vote_verdict(5, &vote(5, 0), never, no_status),
            Ok(())
        );
        assert_eq!(
            payload_vote_verdict(4, &vote(5, 0), never, no_status),
            Ok(())
        );
    }

    /// A vote for a block whose row does not decode, or a block built on one,
    /// cannot be judged by this node, and is no fault of the peer that sent it:
    /// it is ignored, where reading the row panicked the validation. Read after
    /// a restart, which keeps no record of the block's fork in memory.
    #[test]
    fn a_vote_for_a_block_that_does_not_read_back_is_ignored() {
        let backend = Arc::new(InMemoryBackend::new());
        let block_root = Root::repeat_byte(0x42);
        let store = Store::init_beacon(
            backend.clone(),
            0,
            Config::active(),
            block_root,
            Default::default(),
            0,
        );
        let mut batch = backend.begin_write().unwrap();
        let row = (block_root.0.to_vec(), vec![0xab, 0xcd]);
        batch.put_batch(Table::BlockHeaders, vec![row]).unwrap();
        batch.commit().unwrap();

        let mut data = vote(5, 1);
        data.beacon_block_root = block_root;
        assert_eq!(
            verify_attestation_payload_status(&store, &data),
            Err(Outcome::Ignore(IgnoreReason::Internal))
        );
        for unreadable in [
            payload_vote_verdict(
                4,
                &data,
                || Err(unreadable_payload_status(block_root, &"cut")),
                no_status,
            ),
            payload_vote_verdict(
                4,
                &data,
                || Ok(true),
                || Err(unreadable_payload_status(block_root, &"cut")),
            ),
        ] {
            assert_eq!(unreadable, Err(Outcome::Ignore(IgnoreReason::Internal)));
        }
    }

    #[test]
    fn a_full_payload_vote_without_a_verified_envelope_is_ignored() {
        assert_eq!(
            payload_vote_verdict(4, &vote(5, 1), || Ok(false), no_status),
            Err(Outcome::Ignore(IgnoreReason::PayloadEnvelopeUnseen))
        );
    }

    #[test]
    fn a_full_payload_vote_judges_the_execution_verdict() {
        let verdict =
            |status| payload_vote_verdict(4, &vote(5, 1), || Ok(true), move || Ok(status));
        assert_eq!(verdict(PayloadStatusEnum::Valid), Ok(()));
        for status in [PayloadStatusEnum::Syncing, PayloadStatusEnum::Accepted] {
            assert_eq!(
                verdict(status),
                Err(Outcome::Ignore(IgnoreReason::PayloadOptimistic))
            );
        }
        for status in [
            PayloadStatusEnum::Invalid,
            PayloadStatusEnum::InvalidBlockHash,
        ] {
            assert_eq!(
                verdict(status),
                Err(Outcome::Reject(RejectReason::PayloadInvalid))
            );
        }
    }

    #[test]
    fn a_slot_is_future_only_past_the_clock_disparity() {
        let config = Config {
            genesis_time: 100,
            ..Config::mainnet()
        };
        let slot_start = 100_000 + config.slot_duration_ms;
        assert!(!is_future_slot(
            &config,
            1,
            slot_start - MAXIMUM_GOSSIP_CLOCK_DISPARITY
        ));
        assert!(is_future_slot(
            &config,
            1,
            slot_start - MAXIMUM_GOSSIP_CLOCK_DISPARITY - 1
        ));
    }

    /// A config whose genesis is a second past the zero clock, so a reading
    /// can sit before it, and the latest reading that is still before
    /// genesis once the clock disparity allowance is added.
    fn before_genesis() -> (Config, u64) {
        let config = Config {
            genesis_time: 1,
            ..Config::mainnet()
        };
        let latest_ms = config.genesis_time_ms() - MAXIMUM_GOSSIP_CLOCK_DISPARITY - 1;
        (config, latest_ms)
    }

    /// consensus-specs #5895: before genesis every epoch is in the future,
    /// rather than the clock reading as epoch 0.
    #[test]
    fn every_epoch_is_in_the_future_before_genesis() {
        let (config, latest_ms) = before_genesis();
        assert!(is_future_epoch(&config, 0, 0));
        assert!(is_future_epoch(&config, 0, latest_ms));
        assert!(!is_future_epoch(&config, 0, latest_ms + 1));
        assert!(is_future_epoch(&config, 1, latest_ms + 1));
    }

    #[test]
    fn every_slot_is_in_the_future_before_genesis() {
        let (config, latest_ms) = before_genesis();
        assert!(is_future_slot(&config, 0, latest_ms));
        assert!(!is_future_slot(&config, 0, latest_ms + 1));
    }

    /// Slots whose start time a `u64` cannot hold are in the future, and never
    /// the current slot, at any clock reading.
    #[test]
    fn a_slot_whose_start_overflows_is_in_the_future() {
        let config = Config {
            genesis_time: 100,
            ..Config::mainnet()
        };
        for slot in [1 << 63, u64::MAX] {
            for now_ms in [0, config.genesis_time_ms(), u64::MAX] {
                assert!(is_future_slot(&config, slot, now_ms), "{slot} {now_ms}");
                assert!(!is_current_slot(&config, slot, now_ms), "{slot} {now_ms}");
            }
        }
    }

    /// An epoch whose first slot overflows a `u64` is not the current or the
    /// previous one: its first slot must not wrap round to an early slot, nor
    /// the epoch after `u64::MAX` to epoch 0.
    #[test]
    fn an_epoch_whose_start_overflows_is_never_current_or_previous() {
        let config = Config {
            genesis_time: 0,
            ..Config::mainnet()
        };
        // In epoch 0.
        let now_ms = slot_start_ms(&config, 1);
        // The first epoch whose first slot is past `u64::MAX`.
        let wrapping = u64::MAX / preset::slots_per_epoch() + 1;
        for epoch in [wrapping, u64::MAX] {
            assert!(!is_within_epoch(&config, epoch, now_ms), "{epoch}");
            assert!(
                !is_current_or_previous_epoch(&config, epoch, now_ms),
                "{epoch}"
            );
        }
        assert!(is_current_or_previous_epoch(&config, 0, now_ms));
    }

    #[test]
    fn the_current_slot_holds_within_the_clock_disparity_at_either_edge() {
        let config = Config {
            genesis_time: 0,
            ..Config::mainnet()
        };
        let start_ms = slot_start_ms(&config, 3);
        let next_start_ms = slot_start_ms(&config, 4);
        assert!(is_current_slot(
            &config,
            3,
            start_ms - MAXIMUM_GOSSIP_CLOCK_DISPARITY
        ));
        assert!(!is_current_slot(
            &config,
            3,
            start_ms - MAXIMUM_GOSSIP_CLOCK_DISPARITY - 1
        ));
        assert!(is_current_slot(
            &config,
            3,
            next_start_ms + MAXIMUM_GOSSIP_CLOCK_DISPARITY
        ));
        assert!(!is_current_slot(
            &config,
            3,
            next_start_ms + MAXIMUM_GOSSIP_CLOCK_DISPARITY + 1
        ));
    }

    #[test]
    fn a_block_key_records_once() {
        let mut seen = SeenBlocks::new(capacity(4));
        assert!(!seen.contains(10, 3));
        assert!(seen.record(10, 3, Root::repeat_byte(1)));
        assert!(seen.contains(10, 3));
        // An equivocating second block for the same key does not replace it.
        assert!(!seen.record(10, 3, Root::repeat_byte(2)));
        assert!(!seen.contains(10, 4));
    }

    #[test]
    fn a_column_key_records_once_per_index() {
        let mut seen = SeenColumns::new(capacity(4));
        assert!(seen.record(10, 3, 0));
        assert!(!seen.record(10, 3, 0));
        assert!(seen.record(10, 3, 1));
    }

    #[test]
    fn a_block_column_key_records_once_per_root_and_index() {
        let mut seen = SeenBlockColumns::new(capacity(4));
        let root = Root::from([1; 32]);
        assert!(seen.record(root, 0));
        assert!(!seen.record(root, 0));
        assert!(seen.record(root, 1));
        assert!(seen.record(Root::from([2; 32]), 0));
    }

    #[test]
    fn the_caches_forget_their_oldest_entry_past_capacity() {
        let mut seen = SeenBlocks::new(capacity(2));
        seen.record(1, 0, Root::ZERO);
        seen.record(2, 0, Root::ZERO);
        seen.record(3, 0, Root::ZERO);
        assert!(!seen.contains(1, 0));
        assert!(seen.contains(3, 0));
    }

    #[test]
    fn labels_name_the_outcome_and_the_reason() {
        assert_eq!(Outcome::Accept.labels(), ("accept", "valid"));
        assert_eq!(
            Outcome::Queue(QueueReason::ParentUnknown).labels(),
            ("queue", "parent_unknown")
        );
        assert_eq!(
            Outcome::Reject(RejectReason::from(PrecheckError::BadSignature)).labels(),
            ("reject", "bad_signature")
        );
    }

    // -- finalized_ancestry --------------------------------------------------

    #[test]
    fn a_walk_off_the_pruned_tree_below_the_finalized_block_conflicts() {
        let PastAFork {
            store,
            finalized,
            descendant,
            fork_base,
            fork_tip,
        } = store_finalized_past_a_fork();

        assert_eq!(
            finalized_ancestry(&store, finalized),
            FinalizedAncestry::Descends
        );
        assert_eq!(
            finalized_ancestry(&store, descendant),
            FinalizedAncestry::Descends
        );
        // The walk from the tip falls off at `fork_base`, whose row the
        // advance pruned: a block below the finalized one, so not on its
        // chain. Before `LiveChain` was pruned on beacon, the same walk found
        // `fork_base` and answered `Conflicts` through the `Ok` arm.
        assert_eq!(
            finalized_ancestry(&store, fork_tip),
            FinalizedAncestry::Conflicts
        );
        assert_eq!(
            finalized_ancestry(&store, fork_base),
            FinalizedAncestry::Conflicts
        );
    }

    /// A `LiveChain` row, the finalized checkpoint's or a block's that does not
    /// read back says nothing about the block a message brought, and is no
    /// fault of the peer that sent it: gossip ignores the block, where reading
    /// it panicked the validation or held the block for its parent. A vote past
    /// its state's window is ignored too. No such answer is kept: the row back
    /// in place, the walk settles it.
    #[test]
    fn a_block_over_a_finalized_chain_that_does_not_read_back_is_ignored() {
        let ignored = Outcome::Ignore(IgnoreReason::Internal);
        // `indexed` leads to the finalized block; `unindexed`, whose row is
        // gone, falls off above it.
        let (indexed, unindexed) = (Root::repeat_byte(0x41), Root::repeat_byte(0x42));
        let finalized = Root::ZERO;
        let live_chain_key = [40u64.to_be_bytes().as_slice(), &indexed.0].concat();
        let cut = vec![0xab, 0xcd];
        for (case, table, key, value, root, whole) in [
            (
                "live chain",
                Table::LiveChain,
                live_chain_key.clone(),
                cut.clone(),
                indexed,
                FinalizedAncestry::Descends,
            ),
            (
                "live chain loop",
                Table::LiveChain,
                live_chain_key,
                indexed.0.to_vec(),
                indexed,
                FinalizedAncestry::Descends,
            ),
            (
                "block",
                Table::BlockHeaders,
                indexed.0.to_vec(),
                cut.clone(),
                indexed,
                FinalizedAncestry::Descends,
            ),
            (
                "finalized block",
                Table::BlockHeaders,
                finalized.0.to_vec(),
                cut.clone(),
                unindexed,
                FinalizedAncestry::Unknown,
            ),
            (
                "finalized checkpoint",
                Table::Metadata,
                b"latest_finalized".to_vec(),
                cut,
                indexed,
                FinalizedAncestry::Descends,
            ),
        ] {
            let backend = Arc::new(InMemoryBackend::new());
            let mut store = Store::init_beacon(
                backend.clone(),
                GENESIS_TIME,
                Config::active(),
                finalized,
                Default::default(),
                0,
            );
            insert_indexed_block(&mut store, 0, finalized, Root::repeat_byte(0xff));
            insert_indexed_block(&mut store, 40, indexed, finalized);
            store
                .insert_pending_block(unindexed, empty_block(41, indexed))
                .expect("insert pending block");
            let mut state = vote_state_at(past_the_window(0));
            for record in justification_records() {
                *record(&mut state) = Checkpoint {
                    epoch: 2,
                    root: Root::repeat_byte(0x55),
                };
            }
            let put = |value: Vec<u8>| {
                let mut batch = backend.begin_write().unwrap();
                batch.put_batch(table, vec![(key.clone(), value)]).unwrap();
                batch.commit().unwrap();
            };
            let row = backend.begin_read().unwrap().get(table, &key).unwrap();

            put(value);
            assert_eq!(try_finalized_ancestry(&store, root), Err(ignored), "{case}");
            let vote = vote_descends_from_finalized(&store, &state, root);
            let start = finalized_start_slot(&store);
            if table == Table::Metadata {
                assert_eq!(vote, Err(ignored));
                assert_eq!(start, Err(ignored));
                let now_ms = test_support::slot_start_ms(&store, 1);
                let seen = test_support::seen_blocks();
                assert_eq!(
                    block::cheap_checks(&seen, &store, &empty_block(1, root), now_ms),
                    Err(ignored)
                );
            } else {
                let unknown = Err(Outcome::Ignore(IgnoreReason::AncestryUnknown));
                assert_eq!(vote, unknown, "{case}");
                assert_eq!(start, Ok(0), "{case}");
            }

            put(row.expect("the row was there"));
            assert_eq!(try_finalized_ancestry(&store, root), Ok(whole), "{case}");
        }
    }

    #[test]
    fn a_walk_off_the_tree_above_the_finalized_block_is_unknown() {
        let PastAFork {
            mut store,
            descendant,
            ..
        } = store_finalized_past_a_fork();

        // What a late `INVALID` does to a block above finality: its
        // `LiveChain` row goes, its `BlockHeaders` row stays.
        assert_eq!(fork_choice::invalidate_subtree(&mut store, descendant), 1);
        assert_eq!(
            finalized_ancestry(&store, descendant),
            FinalizedAncestry::Unknown
        );
        // A root nothing ever stored has no slot to place it by.
        assert_eq!(
            finalized_ancestry(&store, Root::repeat_byte(0xee)),
            FinalizedAncestry::Unknown
        );
    }

    // -- vote_descends_from_finalized ----------------------------------------

    /// A root no block was ever stored under, so fork choice's block tree
    /// cannot place it: a vote for it passes only on what its state says.
    const UNPLACEABLE: Root = Root::repeat_byte(0xee);

    /// A state at `slot`, whose `block_roots` and justification record a test
    /// sets as it needs. Its own record starts as the genesis placeholder.
    fn vote_state_at(slot: Slot) -> BeaconState {
        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        *state.slot_mut() = slot;
        state
    }

    /// The first state slot whose `block_roots` no longer reach `slot`.
    fn past_the_window(slot: Slot) -> Slot {
        slot + preset::slots_per_historical_root() as Slot + 1
    }

    #[test]
    fn inside_the_window_the_vote_state_alone_answers() {
        let PastAFork {
            store, finalized, ..
        } = store_finalized_past_a_fork();
        let finalized_start = finalized_start_slot(&store).unwrap();
        let mut state = vote_state_at(finalized_start + 3);
        let ring_index = finalized_start as usize % preset::slots_per_historical_root();

        // The block tree cannot place the vote, so the ring is what answers.
        state.block_roots_mut()[ring_index] = finalized;
        assert_eq!(
            vote_descends_from_finalized(&store, &state, UNPLACEABLE),
            Ok(())
        );
        state.block_roots_mut()[ring_index] = Root::repeat_byte(0x77);
        assert_eq!(
            vote_descends_from_finalized(&store, &state, UNPLACEABLE),
            Err(Outcome::Ignore(IgnoreReason::FinalizedNotAncestor))
        );
    }

    /// Past the window, the walk decides when the state's own record does
    /// not name the finalized checkpoint. The genesis placeholder it holds
    /// here does not: the store has finalized epoch 1.
    #[test]
    fn past_the_window_the_block_tree_answers() {
        let PastAFork {
            store,
            descendant,
            fork_tip,
            ..
        } = store_finalized_past_a_fork();
        let state = vote_state_at(past_the_window(finalized_start_slot(&store).unwrap()));
        assert_eq!(
            ancestor_at(&state, descendant, finalized_start_slot(&store).unwrap()),
            None,
            "the vote state's own history must not reach the finalized block"
        );

        assert_eq!(
            vote_descends_from_finalized(&store, &state, descendant),
            Ok(())
        );
        // A fork that split off below the finalized block: IGNORE, as when
        // the ring names another block, never the blocks' REJECT.
        assert_eq!(
            vote_descends_from_finalized(&store, &state, fork_tip),
            Err(Outcome::Ignore(IgnoreReason::FinalizedNotAncestor))
        );
        assert_eq!(
            vote_descends_from_finalized(&store, &state, UNPLACEABLE),
            Err(Outcome::Ignore(IgnoreReason::AncestryUnknown))
        );
    }

    #[test]
    fn past_the_window_the_vote_states_own_record_answers_without_a_walk() {
        let PastAFork {
            store, finalized, ..
        } = store_finalized_past_a_fork();
        let finalized_checkpoint = store.beacon_finalized_checkpoint();
        assert_eq!(finalized_checkpoint.root, finalized);
        let record_slots: [fn(&mut BeaconState) -> &mut Checkpoint; 3] = [
            BeaconState::finalized_checkpoint_mut,
            BeaconState::current_justified_checkpoint_mut,
            BeaconState::previous_justified_checkpoint_mut,
        ];
        for record in record_slots {
            let mut state = vote_state_at(past_the_window(finalized_start_slot(&store).unwrap()));
            *record(&mut state) = finalized_checkpoint;
            assert_eq!(
                vote_descends_from_finalized(&store, &state, UNPLACEABLE),
                Ok(())
            );

            // The same root under another epoch is not the checkpoint: the
            // walk decides, and cannot place this vote.
            *record(&mut state) = Checkpoint {
                epoch: finalized_checkpoint.epoch + 1,
                root: finalized,
            };
            assert_eq!(
                vote_descends_from_finalized(&store, &state, UNPLACEABLE),
                Err(Outcome::Ignore(IgnoreReason::AncestryUnknown))
            );
        }
    }

    /// A network that never finalized: the store is still finalized at its
    /// genesis anchor, which every state it holds was built on, while the
    /// states still carry the genesis placeholder, a zero root.
    #[test]
    fn a_store_never_finalized_past_its_genesis_anchor_takes_the_placeholder() {
        let store = store_finalized_at_its_genesis_anchor();
        let state = vote_state_at(past_the_window(0));
        assert_eq!(state.finalized_checkpoint(), GENESIS_PLACEHOLDER);

        assert_eq!(
            vote_descends_from_finalized(&store, &state, UNPLACEABLE),
            Ok(())
        );
    }

    /// What a state that has justified nothing holds in all three records.
    const GENESIS_PLACEHOLDER: Checkpoint = Checkpoint {
        epoch: GENESIS_EPOCH,
        root: Root::ZERO,
    };

    /// A store of a network that has never finalized: finalized at its
    /// genesis anchor, epoch 0 under the anchor's own root.
    fn store_finalized_at_its_genesis_anchor() -> Store {
        let genesis = Root::repeat_byte(0x9e);
        Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            GENESIS_TIME,
            Config::mainnet().with_fork_epoch(ForkName::Fulu, 0),
            genesis,
            ethlambda_types::checkpoint::Checkpoint {
                root: genesis,
                slot: 0,
            },
            0,
        )
    }

    /// A state's finalized, current justified and previous justified records,
    /// each settable on its own.
    fn justification_records() -> [fn(&mut BeaconState) -> &mut Checkpoint; 3] {
        [
            BeaconState::finalized_checkpoint_mut,
            BeaconState::current_justified_checkpoint_mut,
            BeaconState::previous_justified_checkpoint_mut,
        ]
    }

    /// Once the store has finalized past genesis, the placeholder in any of a
    /// vote state's records stands for nothing the store holds: the walk
    /// decides, and cannot place this vote.
    #[test]
    fn a_store_finalized_past_genesis_never_takes_the_placeholder() {
        let PastAFork { store, .. } = store_finalized_past_a_fork();
        assert!(store.beacon_finalized_checkpoint().epoch > GENESIS_EPOCH);
        let elsewhere = Checkpoint {
            epoch: FINALIZED_EPOCH + 5,
            root: Root::repeat_byte(0x55),
        };
        for placeholder in justification_records() {
            let mut state = vote_state_at(past_the_window(finalized_start_slot(&store).unwrap()));
            for record in justification_records() {
                *record(&mut state) = elsewhere;
            }
            *placeholder(&mut state) = GENESIS_PLACEHOLDER;
            assert_eq!(
                vote_descends_from_finalized(&store, &state, UNPLACEABLE),
                Err(Outcome::Ignore(IgnoreReason::AncestryUnknown))
            );
        }
    }

    /// The placeholder stands for the genesis anchor only as a state's
    /// finalized record. In a justified one, beside a finalized record naming
    /// something else, it says nothing about the anchor, even while the store
    /// is still finalized there: the walk decides, and cannot place this vote.
    #[test]
    fn the_genesis_placeholder_counts_only_as_the_states_finalized_record() {
        let store = store_finalized_at_its_genesis_anchor();
        let elsewhere = Checkpoint {
            epoch: 2,
            root: Root::repeat_byte(0x55),
        };
        let [_, current_justified, previous_justified] = justification_records();
        for placeholder in [current_justified, previous_justified] {
            let mut state = vote_state_at(past_the_window(0));
            for record in justification_records() {
                *record(&mut state) = elsewhere;
            }
            *placeholder(&mut state) = GENESIS_PLACEHOLDER;
            assert_eq!(
                vote_descends_from_finalized(&store, &state, UNPLACEABLE),
                Err(Outcome::Ignore(IgnoreReason::AncestryUnknown))
            );
        }
    }

    /// A verdict the walk settles is cached, and a late `INVALID` that takes
    /// the vote block's `LiveChain` row takes the cached verdict with it. The
    /// gossip check asks through a clone of the store, as p2p's tasks do,
    /// while the chain actor's invalidation runs on the original.
    #[test]
    fn an_invalidated_subtree_takes_back_a_cached_ancestry() {
        let PastAFork {
            mut store,
            descendant,
            ..
        } = store_finalized_past_a_fork();
        let gossip_store = store.clone();
        let state = vote_state_at(past_the_window(finalized_start_slot(&store).unwrap()));
        for _ in 0..2 {
            assert_eq!(
                vote_descends_from_finalized(&gossip_store, &state, descendant),
                Ok(())
            );
        }

        assert_eq!(fork_choice::invalidate_subtree(&mut store, descendant), 1);
        assert_eq!(
            vote_descends_from_finalized(&gossip_store, &state, descendant),
            Err(Outcome::Ignore(IgnoreReason::AncestryUnknown))
        );
    }

    /// Every vote for a block after the first is answered from the cache
    /// rather than by walking again: with the vote block's `LiveChain` row
    /// removed behind the store's back, which a walk falls off above the
    /// finalized block, the cached verdict still answers. A finality advance
    /// asks afresh under its new checkpoint, even one that prunes nothing,
    /// and so forgets nothing.
    #[test]
    fn a_repeated_vote_is_answered_from_the_cache_until_finality_moves() {
        let backend = Arc::new(InMemoryBackend::new());
        let PastAFork {
            mut store,
            finalized,
            descendant,
            ..
        } = store_finalized_past_a_fork_on(Arc::clone(&backend));
        let first = store.beacon_finalized_checkpoint();
        // Past the window of the next epoch's start too, so that after the
        // advance below the walk is still what answers.
        let next_start = compute_start_slot_at_epoch(FINALIZED_EPOCH + 1);
        let state = vote_state_at(past_the_window(next_start));
        assert_eq!(
            vote_descends_from_finalized(&store, &state, descendant),
            Ok(())
        );

        // `LiveChain`'s own row layout: the block's slot, big-endian, then
        // its root, under its parent's root.
        let slot = store
            .stored_block_slot(&descendant)
            .expect("read")
            .expect("stored");
        let key = [slot.to_be_bytes().as_slice(), descendant.0.as_slice()].concat();
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .delete_batch(Table::LiveChain, vec![key.clone()])
            .expect("delete row");
        batch.commit().expect("commit");
        assert_eq!(
            walk_finalized_ancestry(&store, first, descendant).unwrap(),
            FinalizedAncestry::Unknown,
            "a walk now falls off at the vote block, above the finalized one"
        );
        assert_eq!(
            vote_descends_from_finalized(&store, &state, descendant),
            Ok(())
        );
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::LiveChain, vec![(key, finalized.0.to_vec())])
            .expect("put row back");
        batch.commit().expect("commit");

        // The chain that finalizes the next epoch has no block between the
        // finalized block and that epoch's start, so `descendant` is on a
        // branch it left. Nothing below the finalized block is left to prune.
        let next = Checkpoint {
            epoch: FINALIZED_EPOCH + 1,
            root: finalized,
        };
        fork_choice::update_checkpoints(&mut store, next, next).unwrap();
        assert_eq!(store.beacon_finalized_checkpoint(), next);
        assert_eq!(
            vote_descends_from_finalized(&store, &state, descendant),
            Err(Outcome::Ignore(IgnoreReason::FinalizedNotAncestor))
        );
    }

    /// The store's walk by point reads answers as fork choice's walk over the
    /// whole index does, from every block of the fixture, a pruned one and
    /// one never stored, to every slot around the finalized one.
    #[test]
    fn the_point_walk_answers_as_the_index_walk() {
        let PastAFork {
            store,
            finalized,
            descendant,
            fork_base,
            fork_tip,
        } = store_finalized_past_a_fork();
        let index = store.block_index();
        let epoch_start = compute_start_slot_at_epoch(FINALIZED_EPOCH);
        let roots = [
            Root::ZERO,
            finalized,
            descendant,
            fork_base,
            fork_tip,
            UNPLACEABLE,
        ];
        for root in roots {
            for slot in [0, 1, epoch_start - 1, epoch_start, epoch_start + 1] {
                let by_points = match store.live_chain_ancestor(root, slot) {
                    LiveChainAncestor::Found(ancestor) => Ok(ancestor),
                    LiveChainAncestor::Missing { root, .. } => Err(root),
                    LiveChainAncestor::Broken(at) => panic!("no row here is corrupt: {at:?}"),
                };
                assert_eq!(
                    by_points,
                    fork_choice::get_ancestor_or_missing(&index, root, slot),
                    "from {root:?} to slot {slot}"
                );
            }
        }
    }

    #[test]
    fn a_finalized_root_with_no_stored_block_leaves_a_failed_walk_unknown() {
        // `store(0)` finalizes `Root::ZERO` without storing a block for it,
        // so there is no finalized slot to measure the missing block against.
        let mut store = store(0);
        let missing = Root::repeat_byte(0x01);
        let tip = Root::repeat_byte(0x02);
        for (root, block) in [
            (missing, empty_block(0, Root::ZERO)),
            (tip, empty_block(5, missing)),
        ] {
            store
                .insert_pending_block(root, block)
                .expect("insert pending block");
        }
        store.insert_live_chain_entry(5, tip, missing);

        assert_eq!(finalized_ancestry(&store, tip), FinalizedAncestry::Unknown);
    }

    #[test]
    fn an_epoch_window_holds_only_within_the_clock_disparity_at_either_edge() {
        let config = Config {
            genesis_time: 0,
            ..Config::mainnet()
        };
        let epoch = 5;
        let start_ms = slot_start_ms(&config, compute_start_slot_at_epoch(epoch));
        let next_start_ms = slot_start_ms(&config, compute_start_slot_at_epoch(epoch + 1));

        // The near edge: the disparity allowance lets the clock run early.
        assert!(is_within_epoch(
            &config,
            epoch,
            start_ms - MAXIMUM_GOSSIP_CLOCK_DISPARITY
        ));
        assert!(!is_within_epoch(
            &config,
            epoch,
            start_ms - MAXIMUM_GOSSIP_CLOCK_DISPARITY - 1
        ));
        // The far edge: the same allowance lets the clock run late.
        assert!(is_within_epoch(
            &config,
            epoch,
            next_start_ms + MAXIMUM_GOSSIP_CLOCK_DISPARITY
        ));
        assert!(!is_within_epoch(
            &config,
            epoch,
            next_start_ms + MAXIMUM_GOSSIP_CLOCK_DISPARITY + 1
        ));
    }

    #[test]
    fn current_or_previous_epoch_covers_exactly_two_epochs() {
        use crate::beacon::preset;

        let config = Config {
            genesis_time: 0,
            ..Config::mainnet()
        };
        let epoch = 5;
        // Comfortably inside the epoch rather than at either boundary: right
        // at a boundary, the clock disparity allowance deliberately makes
        // the adjacent epoch's window overlap too (covered by
        // `an_epoch_window_holds_only_within_the_clock_disparity_at_either_edge`),
        // which would widen this to three epochs instead of the two this
        // test means to pin down.
        let now_ms = slot_start_ms(&config, compute_start_slot_at_epoch(epoch))
            + preset::slots_per_epoch() / 2 * config.slot_duration_ms;

        assert!(is_current_or_previous_epoch(&config, epoch, now_ms));
        assert!(is_current_or_previous_epoch(&config, epoch - 1, now_ms));
        assert!(!is_current_or_previous_epoch(&config, epoch - 2, now_ms));
        assert!(!is_current_or_previous_epoch(&config, epoch + 1, now_ms));
    }

    #[test]
    fn ancestor_at_answers_itself_at_or_after_its_own_slot_and_block_roots_before_it() {
        use crate::beacon::preset;

        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        let at_block_root = Root::repeat_byte(0xaa);
        let historical_slot = state.slot() - 1;
        let historical_root = Root::repeat_byte(0x11);
        state.block_roots_mut()[historical_slot as usize % preset::slots_per_historical_root()] =
            historical_root;

        // Strictly before the state's own slot: reads `block_roots`.
        assert_eq!(
            ancestor_at(&state, at_block_root, historical_slot),
            Some(historical_root)
        );
        // At, or after, the state's own slot: the block itself.
        assert_eq!(
            ancestor_at(&state, at_block_root, state.slot()),
            Some(at_block_root)
        );
        assert_eq!(
            ancestor_at(&state, at_block_root, state.slot() + 5),
            Some(at_block_root)
        );

        // Older than the state's `SLOTS_PER_HISTORICAL_ROOT` window: this
        // state cannot answer, so the ancestor is unknown rather than absent.
        *state.slot_mut() = preset::slots_per_historical_root() as Slot + 10;
        assert_eq!(ancestor_at(&state, at_block_root, 0), None);
    }
}
