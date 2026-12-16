//! Borrowed views of the gloas-family states: gloas and heze.
//!
//! The two forks' states are separate structs, since each derives its own SSZ
//! shape, but they share every field the ePBS (EIP-7732) machinery reads: the
//! builder registry, the payment queues, the latest bid, the payload timeliness
//! committee window, the progressive pending queues. [`GloasFamily`] and
//! [`GloasFamilyMut`] borrow exactly those fields, at one type whichever of the
//! two states they come from, so a rule gloas introduced and heze keeps can run
//! on both instead of existing once per fork. `fork` says which one it was, for
//! the places heze changes a rule.
//!
//! What is *not* here:
//!
//! - `validators` and `balances`, which the registry accessors on
//!   [`BeaconState`](super::BeaconState) already cover for every fork.
//! - The eth1 bridge's fields (`eth1_data`, `eth1_data_votes`,
//!   `eth1_deposit_index`, `deposit_requests_start_index`), which a heze state
//!   does not have (EIP-8015). A gloas rule that reads one goes through the
//!   state's own fallible accessor, which says so for heze.
//! - Heze's own tail (the post-quantum registrations), which only heze's code
//!   reads, off [`heze::BeaconState`] itself.

use super::altair::SyncCommittee;
use super::fulu::ProposerLookahead;
use super::gloas::{
    BuilderIndex, BuilderPendingPayments, BuilderPendingWithdrawals, Builders, EpochParticipation,
    ExecutionPayloadAvailability, ExecutionPayloadBid, InactivityScores,
    PayloadTimelinessCommitteeWindow, PendingConsolidations, PendingDeposits,
    PendingPartialWithdrawals, Withdrawals,
};
use super::shared::{
    BeaconBlockHeader, BlockRoots, Checkpoint, HistoricalRoots, HistoricalSummaries,
    JustificationBits, RandaoMixes, Slashings, StateRoots,
};
use super::{BeaconState, gloas, heze};
use crate::beacon::fork::ForkName;
use crate::beacon::primitives::{
    Epoch, ExecutionBlockHash, Gwei, Root, Slot, ValidatorIndex, WithdrawalIndex,
};

/// Declares both views over one field list, and their constructors from each
/// of the two states, so a field cannot be in one view and not the other.
macro_rules! gloas_family {
    ($($field:ident: $ty:ty),* $(,)?) => {
        /// The gloas-family fields of a gloas or heze state. See the module
        /// doc.
        pub struct GloasFamily<'a> {
            /// Which of the two forks the state is.
            pub fork: ForkName,
            $(pub $field: &'a $ty,)*
        }

        /// [`GloasFamily`], mutably.
        pub struct GloasFamilyMut<'a> {
            /// Which of the two forks the state is.
            pub fork: ForkName,
            $(pub $field: &'a mut $ty,)*
        }

        impl<'a> GloasFamily<'a> {
            fn of_gloas(state: &'a gloas::BeaconState) -> Self {
                Self { fork: ForkName::Gloas, $($field: &state.$field,)* }
            }

            fn of_heze(state: &'a heze::BeaconState) -> Self {
                Self { fork: ForkName::Heze, $($field: &state.$field,)* }
            }
        }

        impl<'a> GloasFamilyMut<'a> {
            fn of_gloas(state: &'a mut gloas::BeaconState) -> Self {
                Self { fork: ForkName::Gloas, $($field: &mut state.$field,)* }
            }

            fn of_heze(state: &'a mut heze::BeaconState) -> Self {
                Self { fork: ForkName::Heze, $($field: &mut state.$field,)* }
            }

            /// The same view, read-only, for a helper that takes a
            /// [`GloasFamily`] while this one is held.
            pub fn as_ref(&self) -> GloasFamily<'_> {
                GloasFamily { fork: self.fork, $($field: &*self.$field,)* }
            }
        }
    };
}

gloas_family!(
    genesis_time: u64,
    genesis_validators_root: Root,
    slot: Slot,
    latest_block_header: BeaconBlockHeader,
    block_roots: BlockRoots,
    state_roots: StateRoots,
    historical_roots: HistoricalRoots,
    randao_mixes: RandaoMixes,
    slashings: Slashings,
    previous_epoch_participation: EpochParticipation,
    current_epoch_participation: EpochParticipation,
    justification_bits: JustificationBits,
    previous_justified_checkpoint: Checkpoint,
    current_justified_checkpoint: Checkpoint,
    finalized_checkpoint: Checkpoint,
    inactivity_scores: InactivityScores,
    current_sync_committee: SyncCommittee,
    next_sync_committee: SyncCommittee,
    latest_block_hash: ExecutionBlockHash,
    next_withdrawal_index: WithdrawalIndex,
    next_withdrawal_validator_index: ValidatorIndex,
    historical_summaries: HistoricalSummaries,
    deposit_balance_to_consume: Gwei,
    exit_balance_to_consume: Gwei,
    earliest_exit_epoch: Epoch,
    consolidation_balance_to_consume: Gwei,
    earliest_consolidation_epoch: Epoch,
    pending_deposits: PendingDeposits,
    pending_partial_withdrawals: PendingPartialWithdrawals,
    pending_consolidations: PendingConsolidations,
    proposer_lookahead: ProposerLookahead,
    builders: Builders,
    next_withdrawal_builder_index: BuilderIndex,
    execution_payload_availability: ExecutionPayloadAvailability,
    builder_pending_payments: BuilderPendingPayments,
    builder_pending_withdrawals: BuilderPendingWithdrawals,
    latest_execution_payload_bid: ExecutionPayloadBid,
    payload_expected_withdrawals: Withdrawals,
    ptc_window: PayloadTimelinessCommitteeWindow,
);

macro_rules! from_state {
    ($state:ty, $ctor:ident) => {
        impl<'a> From<&'a $state> for GloasFamily<'a> {
            fn from(state: &'a $state) -> Self {
                GloasFamily::$ctor(state)
            }
        }

        impl<'a> From<&'a mut $state> for GloasFamilyMut<'a> {
            fn from(state: &'a mut $state) -> Self {
                GloasFamilyMut::$ctor(state)
            }
        }
    };
}

from_state!(gloas::BeaconState, of_gloas);
from_state!(heze::BeaconState, of_heze);

impl BeaconState {
    /// The gloas-family fields, or `None` before gloas (and for lean).
    ///
    /// Named arms rather than a catch-all, so a fork added after heze has to
    /// say here whether it is in the family.
    pub fn gloas_family(&self) -> Option<GloasFamily<'_>> {
        match self {
            BeaconState::Gloas(state) => Some(GloasFamily::of_gloas(state)),
            BeaconState::Heze(state) => Some(GloasFamily::of_heze(state)),
            BeaconState::Phase0(_)
            | BeaconState::Altair(_)
            | BeaconState::Bellatrix(_)
            | BeaconState::Capella(_)
            | BeaconState::Deneb(_)
            | BeaconState::Electra(_)
            | BeaconState::Fulu(_)
            | BeaconState::Lean(_) => None,
        }
    }

    /// [`Self::gloas_family`], mutably.
    pub fn gloas_family_mut(&mut self) -> Option<GloasFamilyMut<'_>> {
        match self {
            BeaconState::Gloas(state) => Some(GloasFamilyMut::of_gloas(state)),
            BeaconState::Heze(state) => Some(GloasFamilyMut::of_heze(state)),
            BeaconState::Phase0(_)
            | BeaconState::Altair(_)
            | BeaconState::Bellatrix(_)
            | BeaconState::Capella(_)
            | BeaconState::Deneb(_)
            | BeaconState::Electra(_)
            | BeaconState::Fulu(_)
            | BeaconState::Lean(_) => None,
        }
    }
}
