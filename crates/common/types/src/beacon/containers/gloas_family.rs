//! Borrowed views of the gloas-family states: gloas, heze and PQ.
//!
//! The three forks' states are separate structs, since each derives its own
//! SSZ shape, but they share every field the ePBS (EIP-7732) machinery reads:
//! the builder registry, the payment queues, the latest bid, the progressive
//! pending queues. [`GloasFamily`] and [`GloasFamilyMut`] borrow exactly those
//! fields, at one type whichever of the states they come from, so a rule gloas
//! introduced and a later fork keeps can run on all of them instead of
//! existing once per fork. `fork` says which one it was, for the places a
//! later fork changes a rule.
//!
//! What is *not* here:
//!
//! - `validators` and `balances`, which the registry accessors on
//!   [`BeaconState`](super::BeaconState) already cover for every fork.
//! - The eth1 bridge's fields (`eth1_data`, `eth1_data_votes`,
//!   `eth1_deposit_index`, `deposit_requests_start_index`), which a heze or
//!   PQ state does not have (EIP-8015). A gloas rule that reads one goes
//!   through the state's own fallible accessor, which says so for heze.
//! - The sync committees, which a PQ state does not have (EIP-8390), and the
//!   payload timeliness committee window, whose rows are `PTC_SIZE_IZAR` long at
//!   PQ (EIP-8530): [`BeaconState::ptc_window_row`] and
//!   [`BeaconState::set_ptc_window`] read and write the window at every one of
//!   the three forks.
//! - Each fork's own tail (heze's post-quantum registrations, PQ's attesting
//!   sets, core entry budget and deposit queue), which only that fork's code reads, off its
//!   own state.
//!
//! PQ's builders are its own registry type ([`pq::Builders`]), whose records
//! keep each XMSS key in its 48-byte form; the view borrows the gloas list
//! inside it, which the shared rules write balances and epochs of and never a
//! key.

use super::fulu::ProposerLookahead;
use super::gloas::{
    BuilderIndex, BuilderPendingPayments, BuilderPendingWithdrawals, Builders, EpochParticipation,
    ExecutionPayloadAvailability, ExecutionPayloadBid, InactivityScores, PendingConsolidations,
    PendingDeposits, PendingPartialWithdrawals, Withdrawals,
};
use super::shared::{
    BeaconBlockHeader, BlockRoots, Checkpoint, HistoricalRoots, HistoricalSummaries,
    JustificationBits, RandaoMixes, Slashings, StateRoots,
};
use super::{BeaconState, gloas, heze, pq};
use crate::beacon::fork::ForkName;
use crate::beacon::primitives::{
    Epoch, ExecutionBlockHash, Gwei, Root, Slot, ValidatorIndex, WithdrawalIndex,
};

/// Declares both views over one field list, and their constructors from each
/// of the three states, so a field cannot be in one view and not the other.
/// `builders` is outside the list: PQ's is the gloas list inside its own
/// registry type. So is `pending_deposits`, which PQ does not have.
macro_rules! gloas_family {
    ($($field:ident: $ty:ty),* $(,)?) => {
        /// The gloas-family fields of a gloas, heze or PQ state. See the
        /// module doc.
        pub struct GloasFamily<'a> {
            /// Which of the three forks the state is.
            pub fork: ForkName,
            pub builders: &'a Builders,
            /// `None` at PQ, which removes the queue (EIP-8394).
            pub pending_deposits: Option<&'a PendingDeposits>,
            $(pub $field: &'a $ty,)*
        }

        /// [`GloasFamily`], mutably.
        pub struct GloasFamilyMut<'a> {
            /// Which of the three forks the state is.
            pub fork: ForkName,
            pub builders: &'a mut Builders,
            /// `None` at PQ, which removes the queue (EIP-8394).
            pub pending_deposits: Option<&'a mut PendingDeposits>,
            $(pub $field: &'a mut $ty,)*
        }

        impl<'a> GloasFamily<'a> {
            fn of_gloas(state: &'a gloas::BeaconState) -> Self {
                Self {
                    fork: ForkName::Gloas,
                    builders: &state.builders,
                    pending_deposits: Some(&state.pending_deposits),
                    $($field: &state.$field,)*
                }
            }

            fn of_heze(state: &'a heze::BeaconState) -> Self {
                Self {
                    fork: ForkName::Heze,
                    builders: &state.builders,
                    pending_deposits: Some(&state.pending_deposits),
                    $($field: &state.$field,)*
                }
            }

            fn of_pq(state: &'a pq::BeaconState) -> Self {
                Self {
                    fork: ForkName::Pq,
                    builders: &state.builders,
                    pending_deposits: None,
                    $($field: &state.$field,)*
                }
            }
        }

        impl<'a> GloasFamilyMut<'a> {
            fn of_gloas(state: &'a mut gloas::BeaconState) -> Self {
                Self {
                    fork: ForkName::Gloas,
                    builders: &mut state.builders,
                    pending_deposits: Some(&mut state.pending_deposits),
                    $($field: &mut state.$field,)*
                }
            }

            fn of_heze(state: &'a mut heze::BeaconState) -> Self {
                Self {
                    fork: ForkName::Heze,
                    builders: &mut state.builders,
                    pending_deposits: Some(&mut state.pending_deposits),
                    $($field: &mut state.$field,)*
                }
            }

            fn of_pq(state: &'a mut pq::BeaconState) -> Self {
                Self {
                    fork: ForkName::Pq,
                    builders: state.builders.gloas_list_mut(),
                    pending_deposits: None,
                    $($field: &mut state.$field,)*
                }
            }

            /// The same view, read-only, for a helper that takes a
            /// [`GloasFamily`] while this one is held.
            pub fn as_ref(&self) -> GloasFamily<'_> {
                GloasFamily {
                    fork: self.fork,
                    builders: &*self.builders,
                    pending_deposits: self.pending_deposits.as_deref(),
                    $($field: &*self.$field,)*
                }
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
    pending_partial_withdrawals: PendingPartialWithdrawals,
    pending_consolidations: PendingConsolidations,
    proposer_lookahead: ProposerLookahead,
    next_withdrawal_builder_index: BuilderIndex,
    execution_payload_availability: ExecutionPayloadAvailability,
    builder_pending_payments: BuilderPendingPayments,
    builder_pending_withdrawals: BuilderPendingWithdrawals,
    latest_execution_payload_bid: ExecutionPayloadBid,
    payload_expected_withdrawals: Withdrawals,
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
from_state!(pq::BeaconState, of_pq);

impl BeaconState {
    /// The gloas-family fields, or `None` before gloas (and for lean).
    ///
    /// Named arms rather than a catch-all, so a fork added after PQ has to say
    /// here whether it is in the family.
    pub fn gloas_family(&self) -> Option<GloasFamily<'_>> {
        match self {
            BeaconState::Gloas(state) => Some(GloasFamily::of_gloas(state)),
            BeaconState::Heze(state) => Some(GloasFamily::of_heze(state)),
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

    /// How many slots the payload timeliness committee window holds, or
    /// `None` before gloas (and for lean).
    pub fn ptc_window_len(&self) -> Option<usize> {
        match self {
            BeaconState::Gloas(state) => Some(state.ptc_window.len()),
            BeaconState::Heze(state) => Some(state.ptc_window.len()),
            BeaconState::Pq(state) => Some(state.ptc_window.len()),
            _ => None,
        }
    }

    /// The payload timeliness committee at `index` of the window: `PTC_SIZE`
    /// members at gloas and heze, `PTC_SIZE_IZAR` at PQ. `None` past the
    /// window, and before gloas (and for lean).
    pub fn ptc_window_row(&self, index: usize) -> Option<&[ValidatorIndex]> {
        match self {
            BeaconState::Gloas(state) => state.ptc_window.get(index).map(|row| &row[..]),
            BeaconState::Heze(state) => state.ptc_window.get(index).map(|row| &row[..]),
            BeaconState::Pq(state) => state.ptc_window.get(index).map(|row| &row[..]),
            _ => None,
        }
    }

    /// Replaces the whole payload timeliness committee window with `rows`.
    /// Refused (the window left as it was) before gloas, and when `rows` is
    /// not the window's length or a row is not the fork's committee size.
    pub fn set_ptc_window(&mut self, rows: Vec<Vec<ValidatorIndex>>) -> Result<(), PtcWindowError> {
        fn rows_into<R, W>(rows: Vec<Vec<ValidatorIndex>>) -> Result<W, PtcWindowError>
        where
            R: TryFrom<Vec<ValidatorIndex>>,
            W: TryFrom<Vec<R>>,
        {
            let rows = rows
                .into_iter()
                .map(|row| R::try_from(row).map_err(|_| PtcWindowError::RowLength))
                .collect::<Result<Vec<R>, _>>()?;
            W::try_from(rows).map_err(|_| PtcWindowError::WindowLength)
        }
        match self {
            BeaconState::Gloas(state) => {
                state.ptc_window = rows_into::<gloas::PayloadTimelinessCommittee, _>(rows)?
            }
            BeaconState::Heze(state) => {
                state.ptc_window = rows_into::<gloas::PayloadTimelinessCommittee, _>(rows)?
            }
            BeaconState::Pq(state) => {
                state.ptc_window = rows_into::<pq::PayloadTimelinessCommittee, _>(rows)?
            }
            _ => return Err(PtcWindowError::NoWindow),
        }
        Ok(())
    }
}

/// Why [`BeaconState::set_ptc_window`] refused a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PtcWindowError {
    #[error("the state has no payload timeliness committee window")]
    NoWindow,
    #[error("a committee is not the fork's committee size")]
    RowLength,
    #[error("the window is not PTC_WINDOW_LENGTH committees")]
    WindowLength,
}
