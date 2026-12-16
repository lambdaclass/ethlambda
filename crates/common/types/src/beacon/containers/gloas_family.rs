//! Borrowed views of the gloas-family states: gloas, heze, EIP-8483 and PQ.
//!
//! The four forks' states are separate structs, since each derives its own SSZ
//! shape, but they share every field the ePBS (EIP-7732) machinery reads: the
//! builder registry, the payment queues, the latest bid, the payload timeliness
//! committee window, the progressive pending queues. [`GloasFamily`] and
//! [`GloasFamilyMut`] borrow exactly those fields, at one type whichever of the
//! four states they come from, so a rule gloas introduced runs on all four
//! instead of existing once per fork. `fork` says which one it was, for the
//! places a later fork changes a rule.
//!
//! What is *not* here:
//!
//! - `validators` and `balances`, which the registry accessors on
//!   [`BeaconState`](super::BeaconState) already cover for every fork (and the
//!   PQ element differs).
//! - The eth1 bridge's fields (`eth1_data`, `eth1_data_votes`,
//!   `eth1_deposit_index`, `deposit_requests_start_index`), which a heze state
//!   does not have (EIP-8015). A gloas rule that reads one goes through the
//!   state's own fallible accessor, which says so for heze.
//! - The sync committees, which the PQ fork removes.
//! - Each later fork's own tail (heze's and EIP-8483's registrations, PQ's
//!   preregistrations and aggregation committee window), which only that
//!   fork's code reads, off its own state.
//!
//! The PQ state's builders are a [`super::pq::Builders`], which keeps gloas's
//! records in memory (see that type's doc); the view borrows the gloas list
//! inside it.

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
use super::{BeaconState, eip8483, gloas, heze, pq};
use crate::beacon::fork::ForkName;
use crate::beacon::primitives::{
    Epoch, ExecutionBlockHash, Gwei, Root, Slot, ValidatorIndex, WithdrawalIndex,
};

/// Declares both views over one field list, and their constructors from each
/// of the four states, so a field cannot be in one view and not the other.
macro_rules! gloas_family {
    ($($field:ident: $ty:ty),* $(,)?) => {
        /// The gloas-family fields of a gloas, heze, EIP-8483 or PQ state. See
        /// the module doc.
        pub struct GloasFamily<'a> {
            /// Which of the four forks the state is.
            pub fork: ForkName,
            /// The builder registry, gloas's records whichever fork.
            pub builders: &'a Builders,
            $(pub $field: &'a $ty,)*
        }

        /// [`GloasFamily`], mutably.
        pub struct GloasFamilyMut<'a> {
            /// Which of the four forks the state is.
            pub fork: ForkName,
            /// The builder registry, gloas's records whichever fork.
            pub builders: &'a mut Builders,
            $(pub $field: &'a mut $ty,)*
        }

        impl<'a> GloasFamily<'a> {
            fn of_gloas(state: &'a gloas::BeaconState) -> Self {
                Self { fork: ForkName::Gloas, builders: &state.builders, $($field: &state.$field,)* }
            }

            fn of_heze(state: &'a heze::BeaconState) -> Self {
                Self { fork: ForkName::Heze, builders: &state.builders, $($field: &state.$field,)* }
            }

            fn of_eip8483(state: &'a eip8483::BeaconState) -> Self {
                Self { fork: ForkName::Eip8483, builders: &state.builders, $($field: &state.$field,)* }
            }

            fn of_pq(state: &'a pq::BeaconState) -> Self {
                Self { fork: ForkName::Pq, builders: &state.builders.0, $($field: &state.$field,)* }
            }
        }

        impl<'a> GloasFamilyMut<'a> {
            fn of_gloas(state: &'a mut gloas::BeaconState) -> Self {
                Self {
                    fork: ForkName::Gloas,
                    builders: &mut state.builders,
                    $($field: &mut state.$field,)*
                }
            }

            fn of_heze(state: &'a mut heze::BeaconState) -> Self {
                Self {
                    fork: ForkName::Heze,
                    builders: &mut state.builders,
                    $($field: &mut state.$field,)*
                }
            }

            fn of_eip8483(state: &'a mut eip8483::BeaconState) -> Self {
                Self {
                    fork: ForkName::Eip8483,
                    builders: &mut state.builders,
                    $($field: &mut state.$field,)*
                }
            }

            fn of_pq(state: &'a mut pq::BeaconState) -> Self {
                Self {
                    fork: ForkName::Pq,
                    builders: &mut state.builders.0,
                    $($field: &mut state.$field,)*
                }
            }

            /// The same view, read-only, for a helper that takes a
            /// [`GloasFamily`] while this one is held.
            pub fn as_ref(&self) -> GloasFamily<'_> {
                GloasFamily { fork: self.fork, builders: &*self.builders, $($field: &*self.$field,)* }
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
from_state!(eip8483::BeaconState, of_eip8483);
from_state!(pq::BeaconState, of_pq);

impl BeaconState {
    /// The gloas-family fields, or `None` before gloas (and for lean).
    ///
    /// Named arms rather than a catch-all, so a fork added later has to say
    /// here whether it is in the family.
    pub fn gloas_family(&self) -> Option<GloasFamily<'_>> {
        match self {
            BeaconState::Gloas(state) => Some(GloasFamily::of_gloas(state)),
            BeaconState::Heze(state) => Some(GloasFamily::of_heze(state)),
            BeaconState::Eip8483(state) => Some(GloasFamily::of_eip8483(state)),
            BeaconState::Pq(state) => Some(GloasFamily::of_pq(state)),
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
            BeaconState::Eip8483(state) => Some(GloasFamilyMut::of_eip8483(state)),
            BeaconState::Pq(state) => Some(GloasFamilyMut::of_pq(state)),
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
