//! Gloas-specific epoch processing.
//!
//! [`process_epoch`] is transcribed from `beacon-chain.md`'s own list, in the
//! order it gives them. Gloas inserts one new step,
//! [`process_builder_pending_payments`] (EIP-7732), between fulu's own
//! `process_pending_consolidations` and `process_effective_balance_updates`,
//! and appends another, [`process_ptc_window`] (EIP-7732), after
//! `process_proposer_lookahead`. [`process_pending_deposits`] is also modified
//! in place (EIP-8061: gloas's own activation-only churn budget, see its own
//! doc below); every other step is fulu's own step list, unmodified by
//! gloas's `beacon-chain.md`.
//!
//! Being unmodified in the specification text is not the same as being
//! callable unchanged, though. EIP-7688 makes `previous_epoch_participation`,
//! `current_epoch_participation`, `inactivity_scores`, `pending_deposits`,
//! and `pending_consolidations` progressive lists on a gloas state, each a
//! different Rust type from the same field's bounded list on every earlier
//! fork: the two participation lists, `inactivity_scores` and
//! `pending_deposits` are tree-backed `ethlambda_ssz_tree::ProgressiveList`s,
//! `pending_consolidations` a flat `libssz_types::ProgressiveList`. Each step
//! was checked against the real code rather than assumed, and falls into one
//! of three groups:
//!
//! - **Registry and balance steps** ([`super::electra::process_registry_updates`],
//!   [`super::electra::process_slashings`],
//!   [`super::electra::process_effective_balance_updates`]) touch only
//!   `validators` and `balances`, which [`crate::beacon::containers::BeaconState`]
//!   already reaches through element accessors generic over the bounded/tree-backed
//!   split (`iter_validators`, `validator_mut`, `push_validator`, ...). These
//!   call straight through, unchanged, on a gloas state.
//! - **Participation and inactivity steps**
//!   ([`super::altair::process_justification_and_finalization`],
//!   [`super::altair::process_inactivity_updates`],
//!   [`super::altair::process_rewards_and_penalties`]) reach
//!   `previous_epoch_participation`/`current_epoch_participation`/`inactivity_scores`
//!   through [`crate::beacon::containers::BeaconState::altair_validator_lists`]
//!   and [`crate::beacon::containers::BeaconState::inactivity_score_mut`],
//!   whose `ParticipationRef` and `InactivityScoresRef` answer for either list
//!   kind, so these call straight through too.
//! - **[`super::electra::process_pending_consolidations`]** takes the queue
//!   as a `Vec` and writes it back, through
//!   [`crate::beacon::helpers::electra::PendingQueueFields::take_pending_consolidations`] and
//!   [`crate::beacon::helpers::electra::PendingQueueFields::set_pending_consolidations`], which
//!   accept a gloas state.
//! - **[`super::fulu::process_proposer_lookahead`]** shifts the window
//!   through an accessor both forks share, and chooses the proposer draw by
//!   fork: gloas's `get_beacon_proposer_indices` excludes slashed validators
//!   (EIP-8045).
//! - Resets and other
//!   fixed-shape fields ([`super::process_eth1_data_reset`],
//!   [`super::process_slashings_reset`], [`super::process_randao_mixes_reset`],
//!   [`super::capella::process_historical_summaries_update`],
//!   [`super::altair::process_sync_committee_updates`]) call straight through,
//!   through accessors that already list gloas among the forks they serve.
//! - **[`process_pending_deposits`]** is spec-modified (EIP-8061: gloas's own
//!   activation-only churn budget), and that budget is all it changes: it
//!   passes it to `super::electra::drain_pending_deposits`, the loop electra
//!   and fulu run.
//! - **[`process_participation_flag_updates`] is gloas's own copy**, over
//!   [`gloas::BeaconState`] directly (through `helpers::gloas::gloas_state`).
//!   It is unmodified in the specification,
//!   but replaces the whole list (a new length, not an element write), which
//!   only the fork's own concrete container type can do: electra's and
//!   fulu's `EpochParticipation::repeat` is fallible where gloas's
//!   `ProgressiveList::repeat` is not, so there is no shared return type a
//!   `dispatch_state_from!` body could give both.

use crate::beacon::config::Config;
use crate::beacon::containers::{BeaconState, gloas};
use crate::beacon::error::{Error, Result};
use crate::beacon::helpers::accessors::{build_epoch_committees, get_current_epoch};
use crate::beacon::helpers::gloas::{
    compute_ptc_from_balances, get_activation_churn_limit, get_builder_payment_quorum_threshold,
    gloas_state, registry_effective_balances,
};
use crate::beacon::helpers::misc::compute_start_slot_at_epoch;
use crate::beacon::preset;
use crate::beacon::primitives::Gwei;

/// Gloas's epoch-boundary driver, and heze's, which is gloas's without
/// `process_eth1_data_reset` (EIP-8015) and with EIP-8365's rule inside
/// `apply_pending_deposit`: one step fewer and one rule more, so the two
/// forks share this driver rather than heze keeping a copy of it.
///
/// In the specification's own order
/// (`beacon-chain.md`'s "Modified `process_epoch`"): fulu's own step list,
/// with [`process_builder_pending_payments`] inserted right after
/// [`process_pending_consolidations`](super::electra::process_pending_consolidations)
/// and [`process_ptc_window`] appended after `process_proposer_lookahead`. See
/// this module's own doc for which steps below are shared and which are
/// gloas's own copy.
///
/// The steps from justification through the effective-balance updates, the
/// builder payments and this module's [`process_pending_deposits`] included,
/// run as one registry pass where the state allows it, the same driver
/// electra and fulu use; see `super::single_pass`. A heze state never fuses
/// (`single_pass::can_fuse`): it runs those steps one by one
/// (`super::electra::process_unfused_steps`), which leave out the eth1 data
/// reset for it and reach `initiate_validator_exit`, and with it the removal
/// of an ejected validator's post-quantum registration, on every ejection.
pub fn process_epoch(state: &mut BeaconState, config: &Config) -> Result<()> {
    super::single_pass::process_steps_through_effective_balances(state, config)?;
    super::process_slashings_reset(state)?;
    super::process_randao_mixes_reset(state)?;
    super::capella::process_historical_summaries_update(state)?;
    process_participation_flag_updates(state)?;
    super::altair::process_sync_committee_updates(state)?;
    super::fulu::process_proposer_lookahead(state)?;
    // [New in Gloas:EIP7732]
    process_ptc_window(state)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Participation flag updates
// ---------------------------------------------------------------------------

/// Rotates the current epoch's participation flags into the previous slot and
/// installs a fresh, all-zero current list, gloas's own copy of
/// [`crate::beacon::stf::epoch::altair::process_participation_flag_updates`]:
/// identical logic, writing gloas's own progressive lists through
/// [`gloas_state`] (an infallible `repeat`, unlike the bounded
/// `EpochParticipation`'s fallible one altair's version needs).
/// See this module's own doc for why that difference is what keeps this a
/// separate copy rather than a shared, `Vec`-level function the way
/// [`super::electra::process_pending_consolidations`] is.
pub fn process_participation_flag_updates(state: &mut BeaconState) -> Result<()> {
    let validator_count = state.validator_count();
    let inner = gloas_state(state, "process_participation_flag_updates")?;

    *inner.previous_epoch_participation = core::mem::take(&mut *inner.current_epoch_participation);
    // `repeat` rather than a zeroed `Vec`, for the reason given in altair's.
    *inner.current_epoch_participation = gloas::EpochParticipation::repeat(0, validator_count);

    Ok(())
}

// ---------------------------------------------------------------------------
// Pending deposits
// ---------------------------------------------------------------------------

/// `process_pending_deposits` (gloas `beacon-chain.md`).
///
/// Modified from electra's and fulu's (EIP-8061): the churn budget is
/// [`get_activation_churn_limit`]'s own, independent activation-only budget,
/// not electra's combined activation/exit one
/// (`crate::beacon::helpers::electra::get_activation_exit_churn_limit`); like fulu's,
/// the eth1-bridge-ahead-of-requests gate is gone outright (see
/// `crate::beacon::stf::epoch::fulu::process_pending_deposits`'s own doc for why
/// dropping it changes nothing observable once a chain has reached this far).
/// The drain itself is `super::electra::drain_pending_deposits`, the loop
/// electra and fulu run: the specification leaves everything but the churn
/// budget and the retired gate unmodified. The queue is gloas's progressive
/// one (EIP-7688), which
/// [`PendingQueueFields`](crate::beacon::helpers::electra::PendingQueueFields)
/// hands over as a `Vec` like the bounded one.
pub fn process_pending_deposits(state: &mut BeaconState, config: &Config) -> Result<()> {
    let churn_limit = get_activation_churn_limit(state, config)?;
    super::electra::drain_pending_deposits(state, config, churn_limit)
}

// ---------------------------------------------------------------------------
// Builder pending payments (EIP-7732)
// ---------------------------------------------------------------------------

/// `process_builder_pending_payments` (gloas `beacon-chain.md`).
///
/// New in gloas (EIP-7732). Settles or drops each of the previous epoch's
/// [`gloas::BuilderPendingPayment`]s, weighed against
/// [`get_builder_payment_quorum_threshold`], then shifts the fixed two-epoch
/// window (`builder_pending_payments`, `preset::BUILDER_PENDING_PAYMENTS_LENGTH`
/// long) down by one epoch, the builder-payment counterpart of
/// [`process_pending_deposits`]'s deposit queue.
///
/// The loop over `builder_pending_payments` borrows it immutably while
/// pushing to `builder_pending_withdrawals`; those are different fields of
/// the same `&mut gloas::BeaconState`, so this compiles with direct field
/// access rather than through methods that would each take `&mut *inner`
/// whole.
pub fn process_builder_pending_payments(state: &mut BeaconState) -> Result<()> {
    let quorum = get_builder_payment_quorum_threshold(state)?;
    settle_builder_pending_payments(state, quorum)
}

/// [`process_builder_pending_payments`] against a `quorum` the caller has
/// already computed.
///
/// The single pass needs this split: by the time it reaches this step it has
/// already applied most of the epoch's effective-balance updates, which the
/// specification runs only after it, so `get_total_active_balance` would no
/// longer give the total the quorum is defined over. It passes the quorum of
/// the total it scanned before the loop instead, which equals the
/// specification's here: nothing between the start of the epoch and this
/// step changes an effective balance or who is active this epoch.
pub(super) fn settle_builder_pending_payments(state: &mut BeaconState, quorum: Gwei) -> Result<()> {
    let inner = gloas_state(state, "process_builder_pending_payments")?;
    let epoch_len = preset::slots_per_epoch() as usize;

    for payment in &inner.builder_pending_payments[..epoch_len] {
        if payment.weight >= quorum {
            inner
                .builder_pending_withdrawals
                .push(payment.withdrawal.clone());
        }
    }

    for index in 0..epoch_len {
        inner.builder_pending_payments[index] =
            inner.builder_pending_payments[epoch_len + index].clone();
        inner.builder_pending_payments[epoch_len + index] = gloas::BuilderPendingPayment::default();
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// PTC window (EIP-7732)
// ---------------------------------------------------------------------------

/// `process_ptc_window` (gloas `beacon-chain.md`).
///
/// New in gloas (EIP-7732). Shifts the cached `ptc_window`
/// (`preset::PTC_WINDOW_LENGTH` slots long: the previous, current, and
/// `MIN_SEED_LOOKAHEAD`-epochs-ahead committees) down by one epoch, the same
/// fixed-window shift `super::fulu::process_proposer_lookahead` performs, and
/// fills the newly-visible epoch's slice with
/// [`compute_ptc`](crate::beacon::helpers::gloas::compute_ptc), one committee
/// per slot. The epoch's committees and the registry's effective balances are
/// built once and shared by every slot's draw; see `compute_ptc_from_balances`
/// for why neither goes through a
/// [`CommitteeCache`](crate::beacon::helpers::accessors::CommitteeCache) or the
/// registry's tree.
pub fn process_ptc_window(state: &mut BeaconState) -> Result<()> {
    let next_epoch = get_current_epoch(state) + preset::MIN_SEED_LOOKAHEAD + 1;
    let start_slot = compute_start_slot_at_epoch(next_epoch);
    let slots_per_epoch = preset::slots_per_epoch() as usize;

    let committees = build_epoch_committees(state, next_epoch);
    let effective_balances = registry_effective_balances(state);
    let mut new_slice = Vec::with_capacity(slots_per_epoch);
    for offset in 0..preset::slots_per_epoch() {
        let slot = start_slot
            .checked_add(offset)
            .ok_or(Error::ArithmeticOverflow(
                "process_ptc_window: start_slot + offset",
            ))?;
        new_slice.push(compute_ptc_from_balances(
            state,
            slot,
            &committees,
            &effective_balances,
        )?);
    }

    let window_len = state.ptc_window_len().ok_or(Error::UnsupportedForFork {
        function: "process_ptc_window",
        fork: state.fork_name(),
    })?;
    let mut window = Vec::with_capacity(window_len);
    for index in slots_per_epoch..window_len {
        let row = state
            .ptc_window_row(index)
            .expect("index is below the window's length");
        window.push(row.to_vec());
    }
    window.extend(new_slice);
    state.set_ptc_window(window).expect(
        "dropping SLOTS_PER_EPOCH entries and appending SLOTS_PER_EPOCH committees of the \
         state's own size preserves PTC_WINDOW_LENGTH",
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::constants::{self, FAR_FUTURE_EPOCH};
    use crate::beacon::containers::electra;
    use crate::beacon::fork::ForkName;
    use crate::beacon::helpers::accessors::CommitteeCache;
    use crate::beacon::helpers::accessors::get_total_active_balance;
    use crate::beacon::helpers::gloas::{compute_ptc, get_ptc};
    use crate::beacon::primitives::ValidatorIndex;

    /// A gloas state with `count` fully active, full-balance validators,
    /// positioned one epoch in, the same way
    /// `crate::beacon::helpers::test_state::with_validators` positions its phase0
    /// state.
    fn gloas_state_with_validators(count: usize) -> BeaconState {
        crate::beacon::helpers::test_state::with_validators_at(ForkName::Gloas, count)
    }

    fn gloas_inner(state: &BeaconState) -> &gloas::BeaconState {
        let BeaconState::Gloas(inner) = state else {
            panic!("the test state is a gloas state");
        };
        inner
    }

    fn gloas_inner_mut(state: &mut BeaconState) -> &mut gloas::BeaconState {
        let BeaconState::Gloas(inner) = state else {
            panic!("the test state is a gloas state");
        };
        inner
    }

    // -----------------------------------------------------------------------
    // process_epoch
    // -----------------------------------------------------------------------

    #[test]
    fn process_epoch_runs_every_step_without_error_on_a_fresh_state() {
        // 64, not fewer: `process_ptc_window` (a step of `process_epoch`)
        // needs enough validators that every slot's committee is non-empty;
        // see `compute_ptc_returns_ptc_size_active_indices_deterministically`
        // in `helpers::gloas`'s own tests for the same floor and why.
        let config = Config::mainnet();
        let mut state = gloas_state_with_validators(64);
        process_epoch(&mut state, &config).unwrap();
    }

    // -----------------------------------------------------------------------
    // process_participation_flag_updates
    // -----------------------------------------------------------------------

    #[test]
    fn participation_flag_updates_rotate_current_into_previous_and_reset_current() {
        let mut state = gloas_state_with_validators(4);
        gloas_inner_mut(&mut state).current_epoch_participation[0] = 5;
        gloas_inner_mut(&mut state).current_epoch_participation[1] = 7;
        let current_before = gloas_inner(&state).current_epoch_participation.to_vec();

        process_participation_flag_updates(&mut state).unwrap();

        let inner = gloas_inner(&state);
        assert_eq!(inner.previous_epoch_participation.to_vec(), current_before);
        assert_eq!(inner.current_epoch_participation.len(), 4);
        assert!(
            inner
                .current_epoch_participation
                .iter()
                .all(|&flags| flags == 0),
            "the fresh current list must start all-zero"
        );
    }

    // -----------------------------------------------------------------------
    // process_pending_deposits
    // -----------------------------------------------------------------------

    #[test]
    fn a_pending_deposit_for_an_already_withdrawn_validator_bypasses_churn() {
        let config = Config::mainnet();
        let mut state = gloas_state_with_validators(2);
        let next_epoch = get_current_epoch(&state) + 1;

        let (pubkey, withdrawal_credentials) = {
            let validator = state.validator_mut(0).unwrap();
            validator.exit_epoch = 0;
            validator.withdrawable_epoch = 0;
            (validator.pubkey, validator.withdrawal_credentials)
        };
        assert!(state.validator(0).unwrap().withdrawable_epoch < next_epoch);

        let churn_limit = get_activation_churn_limit(&state, &config).unwrap();
        // Deliberately larger than the whole churn budget: a withdrawn
        // validator's deposit must go through regardless of budget.
        let deposit_amount = churn_limit + preset::EFFECTIVE_BALANCE_INCREMENT;
        let deposit = electra::PendingDeposit {
            pubkey,
            withdrawal_credentials,
            amount: deposit_amount,
            signature: Default::default(),
            slot: constants::GENESIS_SLOT,
        };
        gloas_inner_mut(&mut state)
            .pending_deposits
            .push(deposit)
            .unwrap();

        let balance_before = state.balance(0).unwrap();
        process_pending_deposits(&mut state, &config).unwrap();

        assert_eq!(state.balance(0).unwrap(), balance_before + deposit_amount);
        let inner = gloas_inner(&state);
        assert_eq!(inner.deposit_balance_to_consume, 0);
        assert!(inner.pending_deposits.is_empty());
    }

    #[test]
    fn a_pending_deposit_for_an_exited_but_not_yet_withdrawn_validator_is_postponed_not_dropped() {
        let config = Config::mainnet();
        let mut state = gloas_state_with_validators(2);
        let next_epoch = get_current_epoch(&state) + 1;

        let (pubkey, withdrawal_credentials) = {
            let validator = state.validator_mut(0).unwrap();
            validator.exit_epoch = 0;
            validator.withdrawable_epoch = FAR_FUTURE_EPOCH;
            (validator.pubkey, validator.withdrawal_credentials)
        };
        assert!(state.validator(0).unwrap().withdrawable_epoch >= next_epoch);

        let deposit = electra::PendingDeposit {
            pubkey,
            withdrawal_credentials,
            amount: preset::EFFECTIVE_BALANCE_INCREMENT,
            signature: Default::default(),
            slot: constants::GENESIS_SLOT,
        };
        gloas_inner_mut(&mut state)
            .pending_deposits
            .push(deposit.clone())
            .unwrap();

        let balance_before = state.balance(0).unwrap();
        process_pending_deposits(&mut state, &config).unwrap();

        assert_eq!(state.balance(0).unwrap(), balance_before);
        let inner = gloas_inner(&state);
        assert_eq!(inner.pending_deposits.len(), 1);
        assert_eq!(inner.pending_deposits[0], deposit);
    }

    #[test]
    fn pending_deposits_stop_at_the_activation_only_churn_limit() {
        // A config whose gloas activation-churn quotient is deliberately
        // different from electra's combined one, with the floor zeroed so a
        // small registry does not flatten both to the same constant the way
        // `Config::mainnet()`'s much larger floor would: see the `assert_ne!`
        // below, which is what makes this test actually gloas-specific
        // rather than exercising whatever churn `process_pending_deposits`
        // happens to be handed.
        let config = Config {
            min_per_epoch_churn_limit_electra: 0,
            churn_limit_quotient: 4,
            churn_limit_quotient_gloas: 2,
            max_per_epoch_activation_exit_churn_limit: u64::MAX,
            max_per_epoch_activation_churn_limit_gloas: u64::MAX,
            ..Config::mainnet()
        };
        let mut state = gloas_state_with_validators(4);

        let total_active_balance = get_total_active_balance(&state).unwrap();
        let electra_combined_churn =
            crate::beacon::helpers::electra::get_balance_churn_limit(&state, &config).unwrap();
        let churn_limit = get_activation_churn_limit(&state, &config).unwrap();
        assert_ne!(
            churn_limit, electra_combined_churn,
            "the two quotients must actually diverge, or excluding electra's \
             combined churn below proves nothing gloas-specific"
        );
        // Computed independently of `get_activation_churn_limit`, straight
        // from its own formula (`beacon-chain.md`'s New `get_activation_churn_limit`):
        // floor at `min_per_epoch_churn_limit_electra`, round down to an
        // increment, cap at `max_per_epoch_activation_churn_limit_gloas`.
        let expected_churn_limit = {
            let churn = config
                .min_per_epoch_churn_limit_electra
                .max(total_active_balance / config.churn_limit_quotient_gloas);
            let churn = churn - churn % preset::EFFECTIVE_BALANCE_INCREMENT;
            config.max_per_epoch_activation_churn_limit_gloas.min(churn)
        };
        assert_eq!(churn_limit, expected_churn_limit);

        let (pubkey_0, credentials_0) = {
            let v = state.validator(0).unwrap();
            (v.pubkey, v.withdrawal_credentials)
        };
        let (pubkey_1, credentials_1) = {
            let v = state.validator(1).unwrap();
            (v.pubkey, v.withdrawal_credentials)
        };

        let first_amount = churn_limit / 2;
        let second_amount = churn_limit;
        let first = electra::PendingDeposit {
            pubkey: pubkey_0,
            withdrawal_credentials: credentials_0,
            amount: first_amount,
            signature: Default::default(),
            slot: constants::GENESIS_SLOT,
        };
        let second = electra::PendingDeposit {
            pubkey: pubkey_1,
            withdrawal_credentials: credentials_1,
            amount: second_amount,
            signature: Default::default(),
            slot: constants::GENESIS_SLOT,
        };
        {
            let inner = gloas_inner_mut(&mut state);
            inner.pending_deposits.push(first).unwrap();
            inner.pending_deposits.push(second.clone()).unwrap();
        }

        let balance_0_before = state.balance(0).unwrap();
        let balance_1_before = state.balance(1).unwrap();
        process_pending_deposits(&mut state, &config).unwrap();

        assert_eq!(state.balance(0).unwrap(), balance_0_before + first_amount);
        assert_eq!(
            state.balance(1).unwrap(),
            balance_1_before,
            "over budget: must not apply"
        );

        let inner = gloas_inner(&state);
        assert_eq!(inner.deposit_balance_to_consume, churn_limit - first_amount);
        assert_eq!(inner.pending_deposits.len(), 1);
        assert_eq!(inner.pending_deposits[0], second);
    }

    // -----------------------------------------------------------------------
    // process_pending_consolidations (shared: super::electra's own copy,
    // exercised here against a gloas state)
    // -----------------------------------------------------------------------

    #[test]
    fn an_eligible_pending_consolidation_moves_the_source_balance_to_the_target() {
        let config = Config::mainnet();
        let mut state = gloas_state_with_validators(2);
        state.validator_mut(0).unwrap().withdrawable_epoch = 0;

        let consolidation = electra::PendingConsolidation {
            source_index: 0,
            target_index: 1,
        };
        gloas_inner_mut(&mut state)
            .pending_consolidations
            .push(consolidation);

        let source_effective_balance = state.validator(0).unwrap().effective_balance;
        let source_balance_before = state.balance(0).unwrap();
        let target_balance_before = state.balance(1).unwrap();

        super::super::electra::process_pending_consolidations(&mut state, &config).unwrap();

        let moved = source_balance_before.min(source_effective_balance);
        assert_eq!(state.balance(0).unwrap(), source_balance_before - moved);
        assert_eq!(state.balance(1).unwrap(), target_balance_before + moved);
        assert!(gloas_inner(&state).pending_consolidations.is_empty());
    }

    #[test]
    fn a_pending_consolidation_from_a_slashed_source_is_dropped_from_the_queue() {
        let config = Config::mainnet();
        let mut state = gloas_state_with_validators(2);
        state.validator_mut(0).unwrap().slashed = true;

        let consolidation = electra::PendingConsolidation {
            source_index: 0,
            target_index: 1,
        };
        gloas_inner_mut(&mut state)
            .pending_consolidations
            .push(consolidation);

        let source_balance_before = state.balance(0).unwrap();
        let target_balance_before = state.balance(1).unwrap();
        super::super::electra::process_pending_consolidations(&mut state, &config).unwrap();

        assert_eq!(state.balance(0).unwrap(), source_balance_before);
        assert_eq!(state.balance(1).unwrap(), target_balance_before);
        assert!(gloas_inner(&state).pending_consolidations.is_empty());
    }

    // -----------------------------------------------------------------------
    // process_builder_pending_payments
    // -----------------------------------------------------------------------

    #[test]
    fn a_payment_at_or_above_quorum_settles_into_a_withdrawal_and_below_quorum_is_dropped() {
        let mut state = gloas_state_with_validators(64);
        let quorum = get_builder_payment_quorum_threshold(&state).unwrap();

        {
            let inner = gloas_inner_mut(&mut state);
            inner.builder_pending_payments[0] = gloas::BuilderPendingPayment {
                weight: quorum,
                withdrawal: gloas::BuilderPendingWithdrawal {
                    builder_index: 7,
                    amount: 100,
                    ..Default::default()
                },
                proposer_index: 0,
            };
            inner.builder_pending_payments[1] = gloas::BuilderPendingPayment {
                weight: quorum - 1,
                withdrawal: gloas::BuilderPendingWithdrawal {
                    builder_index: 9,
                    amount: 200,
                    ..Default::default()
                },
                proposer_index: 0,
            };
        }

        process_builder_pending_payments(&mut state).unwrap();

        let inner = gloas_inner(&state);
        assert_eq!(inner.builder_pending_withdrawals.len(), 1);
        assert_eq!(inner.builder_pending_withdrawals[0].builder_index, 7);
    }

    /// Unlike `settle_builder_payment`, which only pushes a withdrawal when
    /// `payment.withdrawal.amount > 0`, `process_builder_pending_payments`'s
    /// own gate is `payment.weight >= quorum` alone (`beacon-chain.md`'s own
    /// `if payment.weight >= quorum: ... append(payment.withdrawal)`, no
    /// amount check at all): a zero-amount payment that still cleared quorum
    /// is appended anyway.
    #[test]
    fn a_zero_amount_payment_at_quorum_is_still_appended() {
        use crate::beacon::helpers::gloas::settle_builder_payment;

        let mut state = gloas_state_with_validators(64);
        let quorum = get_builder_payment_quorum_threshold(&state).unwrap();

        let payment = gloas::BuilderPendingPayment {
            weight: quorum,
            withdrawal: gloas::BuilderPendingWithdrawal {
                builder_index: 7,
                amount: 0,
                ..Default::default()
            },
            proposer_index: 0,
        };
        gloas_inner_mut(&mut state).builder_pending_payments[0] = payment.clone();

        process_builder_pending_payments(&mut state).unwrap();

        let inner = gloas_inner(&state);
        assert_eq!(
            inner.builder_pending_withdrawals.len(),
            1,
            "process_builder_pending_payments must append even a zero-amount \
             payment once it clears quorum"
        );
        assert_eq!(inner.builder_pending_withdrawals[0].builder_index, 7);

        // The contrast: `settle_builder_payment` itself would have dropped
        // this same payment silently, since its own amount check gates on
        // `> 0` regardless of weight.
        let mut settle_state = gloas_state_with_validators(64);
        gloas_inner_mut(&mut settle_state).builder_pending_payments[0] = payment;
        settle_builder_payment(&mut gloas_state(&mut settle_state, "test").unwrap(), 0).unwrap();
        assert!(
            gloas_inner(&settle_state)
                .builder_pending_withdrawals
                .is_empty(),
            "settle_builder_payment drops a zero-amount withdrawal instead"
        );
    }

    #[test]
    fn process_builder_pending_payments_shifts_the_second_epoch_into_the_first_and_zeroes_the_rest()
    {
        let mut state = gloas_state_with_validators(4);
        let epoch_len = preset::slots_per_epoch() as usize;

        {
            let inner = gloas_inner_mut(&mut state);
            inner.builder_pending_payments[epoch_len] = gloas::BuilderPendingPayment {
                weight: 0,
                withdrawal: gloas::BuilderPendingWithdrawal {
                    builder_index: 3,
                    amount: 55,
                    ..Default::default()
                },
                proposer_index: 0,
            };
        }

        process_builder_pending_payments(&mut state).unwrap();

        let inner = gloas_inner(&state);
        assert_eq!(
            inner.builder_pending_payments[0].withdrawal.builder_index,
            3
        );
        assert_eq!(inner.builder_pending_payments[0].withdrawal.amount, 55);
        for payment in &inner.builder_pending_payments[epoch_len..] {
            assert_eq!(*payment, gloas::BuilderPendingPayment::default());
        }
    }

    // -----------------------------------------------------------------------
    // process_proposer_lookahead (shared: super::fulu's own copy, exercised
    // here against a gloas state)
    // -----------------------------------------------------------------------

    #[test]
    fn process_proposer_lookahead_shifts_the_window_and_excludes_a_slashed_validator() {
        let mut state = gloas_state_with_validators(64);
        let slots_per_epoch = preset::slots_per_epoch() as usize;

        // Distinct values in the existing window, so a shift that dropped or
        // reordered the carried-over slice (rather than moving it down by
        // exactly one epoch) would be caught: every slot in the default,
        // all-zero test state otherwise looks the same before and after.
        {
            let inner = gloas_inner_mut(&mut state);
            for (index, value) in inner.proposer_lookahead.iter_mut().enumerate() {
                *value = index as ValidatorIndex;
            }
        }
        let before = gloas_inner(&state).proposer_lookahead.to_vec();

        // Control: fulu's own, unfiltered draw (no EIP-8045 exclusion) on
        // this exact state, computed before anyone is slashed. Picking the
        // validator it actually names, rather than an arbitrary index,
        // guarantees the exclusion check below is not vacuous: an unfiltered
        // draw that happened to skip whichever index the test slashed would
        // let a broken filter (or none at all) pass just as easily.
        let new_epoch = get_current_epoch(&state) + preset::MIN_SEED_LOOKAHEAD + 1;
        let unfiltered =
            crate::beacon::helpers::fulu::get_beacon_proposer_indices(&state, new_epoch).unwrap();
        let slashed_index = *unfiltered
            .first()
            .expect("SLOTS_PER_EPOCH draws always name at least one proposer");
        state.validator_mut(slashed_index).unwrap().slashed = true;

        super::super::fulu::process_proposer_lookahead(&mut state).unwrap();

        let inner = gloas_inner(&state);
        assert_eq!(
            inner.proposer_lookahead.len(),
            preset::proposer_lookahead_length()
        );
        assert_eq!(
            inner.proposer_lookahead[..inner.proposer_lookahead.len() - slots_per_epoch],
            before[slots_per_epoch..],
            "the carried-over slice must shift down by exactly one epoch"
        );
        let new_slice =
            &inner.proposer_lookahead[inner.proposer_lookahead.len() - slots_per_epoch..];
        assert!(
            !new_slice.contains(&slashed_index),
            "the slashed validator must never be drawn into the new slice, even though \
             the unfiltered (fulu) draw above proves it would otherwise be"
        );
    }

    // -----------------------------------------------------------------------
    // process_ptc_window
    // -----------------------------------------------------------------------

    #[test]
    fn process_ptc_window_shifts_and_fills_a_fresh_lookahead_slice() {
        let mut state = gloas_state_with_validators(64);
        let window_len = preset::ptc_window_length();
        let slots_per_epoch = preset::slots_per_epoch() as usize;

        // Distinct values per window index, so a shift that scrambled order
        // (rather than moving each slice down by exactly one epoch) would be
        // caught: every slice in the default, all-zero test state is
        // otherwise identical and could not tell a correct shift from a
        // wrong one. Mirrors `helpers::gloas::tests::mark_ptc_window`.
        {
            let inner = gloas_inner_mut(&mut state);
            for window_index in 0..window_len {
                inner.ptc_window[window_index] = vec![window_index as u64; preset::ptc_size()]
                    .try_into()
                    .expect("built at exactly PTC_SIZE");
            }
        }
        let before = gloas_inner(&state).ptc_window.to_vec();

        let epoch_before = get_current_epoch(&state);
        process_ptc_window(&mut state).unwrap();

        let inner = gloas_inner(&state);
        assert_eq!(inner.ptc_window.len(), window_len);
        assert_eq!(
            inner.ptc_window[..window_len - slots_per_epoch],
            before[slots_per_epoch..],
            "the carried-over slices must shift down by exactly one epoch"
        );

        // The freshly-filled tail: one `compute_ptc` per slot of the
        // newly-visible epoch, matching `process_ptc_window`'s own fill loop.
        let next_epoch = epoch_before + preset::MIN_SEED_LOOKAHEAD + 1;
        let start_slot = compute_start_slot_at_epoch(next_epoch);
        let committees = CommitteeCache::default();
        for offset in 0..preset::slots_per_epoch() {
            let slot = start_slot + offset;
            let expected = compute_ptc(&state, slot, &committees).unwrap();
            let actual = &inner.ptc_window[window_len - slots_per_epoch + offset as usize];
            assert_eq!(&actual[..], &expected[..], "slot {slot}");
        }
    }

    #[test]
    fn get_ptc_reads_back_what_process_ptc_window_just_filled() {
        let mut state = gloas_state_with_validators(64);
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);

        let epoch_before = get_current_epoch(&state);
        process_ptc_window(&mut state).unwrap();

        // `get_ptc`'s future-epoch branch only accepts up to
        // `state_epoch + MIN_SEED_LOOKAHEAD`, so read the freshly-filled
        // slice back the way `process_epoch` actually leaves it for: after
        // the state's own slot has advanced into the next epoch, which is
        // what `process_slots` does once epoch processing finishes and is
        // what turns the slice this call just filled
        // (`epoch_before + MIN_SEED_LOOKAHEAD + 1`) into the new
        // `state_epoch + MIN_SEED_LOOKAHEAD` boundary.
        *state.slot_mut() += preset::slots_per_epoch();

        let next_epoch = epoch_before + preset::MIN_SEED_LOOKAHEAD + 1;
        let slot = compute_start_slot_at_epoch(next_epoch);
        let expected = {
            let committees = CommitteeCache::default();
            compute_ptc(&state, slot, &committees).unwrap()
        };
        let read_back = get_ptc(&state, slot, &config).unwrap();
        assert_eq!(&read_back[..], &expected[..]);
    }
}

/// Timings for a gloas state at mainnet registry size: the state root a block
/// pays (whole and per field) and each epoch-processing step.
///
/// Ignored: it builds a registry of millions and runs for tens of seconds.
/// The default registry is Hoodi-sized, 1,751,469 validators of which
/// 1,089,052 are active; `GLOAS_BENCH_VALIDATORS` and `GLOAS_BENCH_ACTIVE`
/// override it. The state's own queues are empty, so the fields whose length
/// the chain's queues set are timed apart, at `GLOAS_BENCH_QUEUE_ENTRIES`
/// entries each (100,000 by default).
///
/// ```text
/// cargo test --release -p ethlambda-state-transition --lib \
///     -- --ignored --nocapture --test-threads=1 gloas_bench
/// ```
///
/// Every line it prints starts with `gloas_bench`, so the numbers can be
/// grepped out of the harness's output.
#[cfg(test)]
mod bench {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::beacon::constants::FAR_FUTURE_EPOCH;
    use crate::beacon::containers::electra::{PendingConsolidation, PendingPartialWithdrawal};
    use crate::beacon::containers::shared::{Checkpoint, Validator};
    use crate::beacon::fork::ForkName;
    use crate::beacon::helpers::gloas::get_next_sync_committee_indices;
    use crate::beacon::helpers::test_state::with_validators_at;
    use crate::beacon::primitives::{Gwei, HashTreeRoot as _, Root};

    /// The epoch the state sits at the end of: far enough from genesis that
    /// justification runs, and not one before a sync committee period
    /// boundary, so the sync committee step is the cheap no-op most epochs
    /// see (its draw is timed on its own).
    const EPOCH: u64 = 100;

    fn env_or(name: &str, default: usize) -> usize {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    }

    /// The fastest of `runs` runs of `f`, printed under `label`.
    fn best_of<T>(label: &str, runs: usize, mut f: impl FnMut() -> T) -> T {
        let mut best = Duration::MAX;
        let mut last = None;
        for _ in 0..runs {
            let start = Instant::now();
            let value = f();
            best = best.min(start.elapsed());
            last = Some(value);
        }
        println!("gloas_bench {label}: {:.3} ms", best.as_secs_f64() * 1000.0);
        last.expect("at least one run")
    }

    /// A gloas state at the last slot of [`EPOCH`], finalizing normally (no
    /// inactivity leak), with `count` validators of which the first `active`
    /// are active and the rest exited and withdrawn. One in twenty active
    /// validators missed the epoch, one in fifty carries an inactivity score,
    /// and half of the previous epoch's builder payments reach the quorum.
    fn bench_state(count: usize, active: usize) -> BeaconState {
        let slots_per_epoch = preset::slots_per_epoch();
        let mut state = with_validators_at(ForkName::Gloas, count);
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("a gloas state")
        };
        inner.slot = EPOCH * slots_per_epoch + slots_per_epoch - 1;

        let validators: Vec<Validator> = (0..count)
            .map(|index| {
                if index < active {
                    Validator {
                        effective_balance: preset::MAX_EFFECTIVE_BALANCE,
                        activation_eligibility_epoch: 0,
                        activation_epoch: 0,
                        exit_epoch: FAR_FUTURE_EPOCH,
                        withdrawable_epoch: FAR_FUTURE_EPOCH,
                        ..Default::default()
                    }
                } else {
                    Validator {
                        effective_balance: 0,
                        activation_eligibility_epoch: 0,
                        activation_epoch: 0,
                        exit_epoch: 10,
                        withdrawable_epoch: 20,
                        ..Default::default()
                    }
                }
            })
            .collect();
        let balances: Vec<Gwei> = (0..count)
            .map(|index| {
                if index < active {
                    preset::MAX_EFFECTIVE_BALANCE + (index as Gwei % 1000) * 1_000
                } else {
                    0
                }
            })
            .collect();
        let flags: Vec<u8> = (0..count)
            .map(|index| u8::from(index < active && index % 20 != 0) * 0b111)
            .collect();
        let scores: Vec<u64> = (0..count)
            .map(|index| u64::from(index < active && index % 50 == 0) * 8)
            .collect();

        inner.validators = validators.into();
        inner.balances = balances.into();
        inner.previous_epoch_participation = flags.clone().into();
        inner.current_epoch_participation = flags.into();
        inner.inactivity_scores = scores.into();

        let checkpoint = |epoch: u64| Checkpoint {
            epoch,
            root: Root::ZERO,
        };
        inner.finalized_checkpoint = checkpoint(EPOCH - 2);
        inner.previous_justified_checkpoint = checkpoint(EPOCH - 2);
        inner.current_justified_checkpoint = checkpoint(EPOCH - 1);

        for (index, payment) in inner.builder_pending_payments.iter_mut().enumerate() {
            payment.weight = if index % 2 == 0 { Gwei::MAX / 2 } else { 0 };
            payment.withdrawal.amount = 1_000_000_000;
            payment.withdrawal.builder_index = index as u64;
        }
        state
    }

    #[test]
    #[ignore = "benchmark"]
    fn gloas_bench() {
        let count = env_or("GLOAS_BENCH_VALIDATORS", 1_751_469);
        let active = env_or("GLOAS_BENCH_ACTIVE", 1_089_052).min(count);
        println!("gloas_bench registry: {count} validators, {active} active");

        let start = Instant::now();
        let mut state = bench_state(count, active);
        state.apply_pending_mutations();
        println!(
            "gloas_bench build: {:.3} ms",
            start.elapsed().as_secs_f64() * 1000.0
        );

        // The state root.
        best_of("state_root cold", 1, || state.hash_tree_root());
        best_of("state_root warm, nothing written", 5, || {
            state.hash_tree_root()
        });
        {
            let BeaconState::Gloas(inner) = &state else {
                unreachable!("a gloas state")
            };
            macro_rules! field {
                ($($name:ident),+ $(,)?) => {
                    $(best_of(
                        concat!("field ", stringify!($name)),
                        5,
                        || inner.$name.hash_tree_root(),
                    );)+
                };
            }
            field!(
                validators,
                balances,
                previous_epoch_participation,
                current_epoch_participation,
                inactivity_scores,
                ptc_window,
                current_sync_committee,
                next_sync_committee,
                builder_pending_payments,
                builder_pending_withdrawals,
                builders,
                pending_deposits,
                pending_partial_withdrawals,
                pending_consolidations,
                execution_payload_availability,
                proposer_lookahead,
                latest_execution_payload_bid,
                payload_expected_withdrawals,
                block_roots,
                state_roots,
                randao_mixes,
                historical_summaries,
            );
        }

        // The fields every root hashes whole and whose length follows the
        // chain's queues rather than the registry, at a length of their own:
        // the state above leaves them empty. The bounded ones (the expected
        // withdrawals, the bid, the payments window) are timed above.
        {
            let entries = env_or("GLOAS_BENCH_QUEUE_ENTRIES", 100_000);
            let ids = 0..entries as u64;
            let partials: gloas::PendingPartialWithdrawals = ids
                .clone()
                .map(|id| PendingPartialWithdrawal {
                    validator_index: id,
                    amount: id,
                    withdrawable_epoch: id,
                })
                .collect::<Vec<_>>()
                .into();
            let consolidations: gloas::PendingConsolidations = ids
                .clone()
                .map(|id| PendingConsolidation {
                    source_index: id,
                    target_index: id + 1,
                })
                .collect::<Vec<_>>()
                .into();
            let builders: gloas::Builders = ids
                .clone()
                .map(|id| gloas::Builder {
                    balance: id,
                    deposit_epoch: id,
                    withdrawable_epoch: FAR_FUTURE_EPOCH,
                    ..Default::default()
                })
                .collect::<Vec<_>>()
                .into();
            let builder_withdrawals: gloas::BuilderPendingWithdrawals = ids
                .map(|id| gloas::BuilderPendingWithdrawal {
                    amount: id,
                    builder_index: id,
                    ..Default::default()
                })
                .collect::<Vec<_>>()
                .into();
            macro_rules! queue {
                ($($name:ident),+ $(,)?) => {
                    $(best_of(
                        &format!(concat!("queue ", stringify!($name), ", {} entries"), entries),
                        5,
                        || $name.hash_tree_root(),
                    );)+
                };
            }
            queue!(partials, consolidations, builders, builder_withdrawals);
        }

        // One block's writes: a slot's attesters credited in the current
        // epoch's flags, the sync committee's and proposer's balances, the
        // slot's roots, then the flush and the root.
        best_of("state_root after a block's writes", 5, || {
            let mut block = state.clone();
            let slot = block.slot() as usize;
            {
                let mut current = block.epoch_participation_mut(true).unwrap();
                for index in (slot % 32..active).step_by(32) {
                    assert!(current.set(index, 0b011));
                }
            }
            for index in (0..active).step_by(active / 513 + 1).take(513) {
                *block.balance_mut(index as u64).unwrap() += 1_000;
            }
            let BeaconState::Gloas(inner) = &mut block else {
                unreachable!("a gloas state")
            };
            inner.block_roots[slot % preset::slots_per_historical_root()] = Root::repeat_byte(1);
            inner.state_roots[slot % preset::slots_per_historical_root()] = Root::repeat_byte(2);
            block.apply_pending_mutations();
            block.hash_tree_root()
        });

        // Epoch processing, whole.
        let config = Config::mainnet();
        let mut processed = best_of("process_epoch total", 2, || {
            let mut epoch_state = state.clone();
            process_epoch(&mut epoch_state, &config).unwrap();
            epoch_state
        });
        best_of("state_root after process_epoch", 1, || {
            processed.apply_pending_mutations();
            processed.hash_tree_root()
        });
        best_of("steps 1-9 as process_epoch runs them", 2, || {
            let mut epoch_state = state.clone();
            super::super::single_pass::process_steps_through_effective_balances(
                &mut epoch_state,
                &config,
            )
            .unwrap();
            epoch_state
        });

        // Epoch processing, step by step in the specification's order.
        let mut stepped = state.clone();
        macro_rules! step {
            ($label:literal, $call:expr) => {
                best_of(concat!("step ", $label), 1, || $call(&mut stepped).unwrap());
            };
        }
        step!("justification_and_finalization", |s: &mut BeaconState| {
            super::super::altair::process_justification_and_finalization(s)
        });
        step!("inactivity_updates", |s: &mut BeaconState| {
            super::super::altair::process_inactivity_updates(s, &config)
        });
        step!("rewards_and_penalties", |s: &mut BeaconState| {
            super::super::altair::process_rewards_and_penalties(s, &config)
        });
        step!("registry_updates", |s: &mut BeaconState| {
            super::super::electra::process_registry_updates(s, &config)
        });
        step!("slashings", |s: &mut BeaconState| {
            super::super::electra::process_slashings(s, &config)
        });
        step!("eth1_data_reset", |s: &mut BeaconState| {
            super::super::process_eth1_data_reset(s)
        });
        step!("pending_deposits", |s: &mut BeaconState| {
            process_pending_deposits(s, &config)
        });
        step!("pending_consolidations", |s: &mut BeaconState| {
            super::super::electra::process_pending_consolidations(s, &config)
        });
        step!("builder_pending_payments", |s: &mut BeaconState| {
            process_builder_pending_payments(s)
        });
        step!("effective_balance_updates", |s: &mut BeaconState| {
            super::super::electra::process_effective_balance_updates(s)
        });
        step!("slashings_reset", |s: &mut BeaconState| {
            super::super::process_slashings_reset(s)
        });
        step!("randao_mixes_reset", |s: &mut BeaconState| {
            super::super::process_randao_mixes_reset(s)
        });
        step!("historical_summaries_update", |s: &mut BeaconState| {
            super::super::capella::process_historical_summaries_update(s)
        });
        step!("participation_flag_updates", |s: &mut BeaconState| {
            process_participation_flag_updates(s)
        });
        step!("sync_committee_updates", |s: &mut BeaconState| {
            super::super::altair::process_sync_committee_updates(s)
        });
        step!("proposer_lookahead", |s: &mut BeaconState| {
            super::super::fulu::process_proposer_lookahead(s)
        });
        step!("ptc_window", |s: &mut BeaconState| process_ptc_window(s));

        // Run every 256 epochs, at a sync committee period boundary.
        best_of("next sync committee indices", 1, || {
            get_next_sync_committee_indices(&state).unwrap()
        });

        stepped.apply_pending_mutations();
        assert_eq!(
            stepped.hash_tree_root(),
            processed.hash_tree_root(),
            "the steps one by one must reach process_epoch's state"
        );
    }
}
