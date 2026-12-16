//! Beacon state mutators.
//!
//! These are the specification's four functions that change a state in place:
//! the two balance adjustments, and the two ways a validator leaves.

use crate::beacon::ForkName;
use crate::beacon::config::Config;
use crate::beacon::constants::FAR_FUTURE_EPOCH;
use crate::beacon::containers::BeaconState;
use crate::beacon::error::{Error, Result};
use crate::beacon::lean_state_unreachable;
use crate::beacon::preset;
use crate::beacon::primitives::{BlsPubkey, Epoch, Gwei, ValidatorIndex};

use super::accessors::{
    ActiveBalanceCache, get_beacon_proposer_index, get_current_epoch, get_validator_churn_limit,
};
use super::misc::compute_activation_exit_epoch;

/// Adds `delta` to a validator's balance.
pub fn increase_balance(state: &mut BeaconState, index: ValidatorIndex, delta: Gwei) -> Result<()> {
    let balance = state.balance_mut(index)?;
    *balance = balance.saturating_add(delta);
    Ok(())
}

/// Subtracts `delta` from a validator's balance, flooring at zero.
///
/// Saturating rather than checked: the specification defines a balance as
/// unsigned and explicitly floors this at zero, since a penalty larger than the
/// remaining balance is normal rather than an error.
pub fn decrease_balance(state: &mut BeaconState, index: ValidatorIndex, delta: Gwei) -> Result<()> {
    let balance = state.balance_mut(index)?;
    *balance = balance.saturating_sub(delta);
    Ok(())
}

/// Applies reward and penalty vectors to every balance in one in-order pass.
///
/// Equivalent to calling [`increase_balance`] then [`decrease_balance`] for
/// every index, one `(rewards, penalties)` pair after another: each balance
/// depends on its own deltas only, so going index by index and pair by pair
/// within an index gives the same result as the specification's pair-by-pair
/// loop. The saturation stays per step, in spec order (`saturating_add` of the
/// reward, then `saturating_sub` of the penalty, for each pair): netting the
/// deltas first would let a reward mask a penalty that should have driven a low
/// balance to zero.
///
/// Goes through the balances' write cursor instead of a `get_mut` per call, so
/// nothing is buffered per element and a leaf whose balances all come out
/// unchanged keeps its hash. Every vector is indexed by validator index and
/// must cover the registry.
pub fn apply_balance_deltas(
    state: &mut BeaconState,
    deltas: &[(Vec<Gwei>, Vec<Gwei>)],
) -> Result<()> {
    let validator_count = state.validator_count();
    let balance_count = state.iter_balances().len();
    if balance_count < validator_count {
        return Err(Error::UnknownValidator(balance_count as ValidatorIndex));
    }
    state.try_update_balances(|balance| {
        let index = balance.index();
        // Balances past the registry are not the specification's to touch.
        if index >= validator_count {
            return Ok(());
        }
        let mut value = **balance;
        for (rewards, penalties) in deltas {
            value = value
                .saturating_add(rewards[index])
                .saturating_sub(penalties[index]);
        }
        balance.set(value);
        Ok(())
    })
}

/// Puts a validator into the exit queue.
///
/// Does nothing if it is already exiting, so this is safe to call more than once
/// for the same validator, which is what lets `slash_validator` call it
/// unconditionally.
///
/// The queue epoch is the later of the earliest permissible exit and the last
/// epoch already in use, pushed out by one more if that epoch is already at the
/// churn limit. Rate limiting exits is what stops a large fraction of the
/// validator set from leaving fast enough to strand finality.
pub fn initiate_validator_exit(
    state: &mut BeaconState,
    index: ValidatorIndex,
    config: &Config,
) -> Result<()> {
    if state.validator(index)?.exit_epoch != FAR_FUTURE_EPOCH {
        return Ok(());
    }

    let earliest = compute_activation_exit_epoch(get_current_epoch(state));
    let mut exit_queue_epoch = state
        .iter_validators()
        .map(|validator| validator.exit_epoch)
        .filter(|epoch| *epoch != FAR_FUTURE_EPOCH)
        .chain(core::iter::once(earliest))
        .max()
        .unwrap_or(earliest);

    let churn_at_that_epoch = state
        .iter_validators()
        .filter(|validator| validator.exit_epoch == exit_queue_epoch)
        .count() as u64;
    if churn_at_that_epoch >= get_validator_churn_limit(state, config) {
        exit_queue_epoch += 1;
    }

    // A validator already in the queue with an exit epoch just short of
    // `FAR_FUTURE_EPOCH` drags `exit_queue_epoch` up with it, and adding the
    // withdrawability delay to that overflows. The specification treats a `uint64`
    // overflow as invalid rather than wrapping, and wrapping here would be worse
    // than a rejection: it would produce a withdrawable epoch in the past and let
    // the validator withdraw immediately.
    let withdrawable = exit_queue_epoch
        .checked_add(config.min_validator_withdrawability_delay)
        .ok_or(Error::ArithmeticOverflow(
            "exit_queue_epoch + MIN_VALIDATOR_WITHDRAWABILITY_DELAY",
        ))?;
    let validator = state.validator_mut(index)?;
    validator.exit_epoch = exit_queue_epoch;
    validator.withdrawable_epoch = withdrawable;
    Ok(())
}

/// Starts `index`'s exit under the rules of the state's own fork.
///
/// Electra replaces [`initiate_validator_exit`] outright
/// ([`crate::beacon::helpers::electra::initiate_validator_exit`], EIP-7251): the exit
/// epoch comes from a balance-denominated churn budget rather than from
/// counting how many validators are already queued. Every other caller of
/// either version sits in a module that belongs to one fork and so names the
/// version it wants directly. [`slash_validator`] is the exception, being one
/// function that serves all seven forks, so it is the one place that has to
/// ask the state which rule applies.
///
/// Reaching for phase0's version here instead is not a quiet inaccuracy: a
/// slashing at electra would set a different `exit_epoch`, and leave the
/// state's churn cursor unadvanced, so every subsequent exit in the same epoch
/// would queue wrongly too.
///
/// `active_balances` reaches electra's churn limit, which reads the total
/// active balance (see
/// [`crate::beacon::helpers::electra::compute_exit_epoch_and_update_churn`]);
/// phase0's count-based limit has no use for it.
fn initiate_validator_exit_for_fork(
    state: &mut BeaconState,
    index: ValidatorIndex,
    config: &Config,
    active_balances: Option<&ActiveBalanceCache>,
) -> Result<()> {
    match state.fork_name() {
        // Gloas is not a redefinition of `initiate_validator_exit` (EIP-8061
        // touches only `compute_exit_epoch_and_update_churn`'s own churn
        // limit, by fork dispatch there), so it reaches electra's copy
        // unchanged, the same way pyspec's own unmodified
        // `initiate_validator_exit` does on a gloas state: the churn it
        // draws through `compute_exit_epoch_and_update_churn` is already
        // gloas's own by the time it gets here.
        //
        // Heze does redefine it, by one line: the exiting validator's
        // post-quantum registration is removed (EIP-8483). That line is the
        // last one of electra's copy, where it does nothing on a fork without
        // registrations. The EIP-8483 feature fork redefines it the same way,
        // and PQ, which holds no registration lists, not at all.
        ForkName::Electra
        | ForkName::Fulu
        | ForkName::Gloas
        | ForkName::Heze
        | ForkName::Eip8483
        | ForkName::Pq => crate::beacon::helpers::electra::initiate_validator_exit(
            state,
            index,
            config,
            active_balances,
        ),
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb => initiate_validator_exit(state, index, config),
        ForkName::Lean => lean_state_unreachable("initiate_validator_exit_for_fork"),
    }
}

/// `remove_validator_pq_registration` (heze, EIP-8483): drops the post-quantum
/// material `validator_index` registered, if any.
///
/// Called wherever a validator starts leaving the registry (an exit, or a
/// consolidation into another validator): from then on it cannot register
/// again either. A state before heze has no registrations, so this does
/// nothing there, which lets the callers that every fork from electra on
/// shares call it unconditionally.
///
/// The list's order is part of the state root, so the removal is the
/// specification's swap-and-pop, not an order-preserving one: the last entry
/// moves into the first matching entry's position and the list shrinks by one
/// (removing the last entry is a plain pop). Only that first match goes; the
/// list keeps at most one entry per validator anyway. A client that kept the
/// others in order would compute a different state root whenever the entry
/// removed was not the last.
///
/// The EIP-8483 feature fork (consensus-specs' `pq` branch) holds
/// registrations too, under its own rule: there the removal keeps the
/// remaining records' order, which its state root commits to. PQ adopted the
/// registrations and removed the lists, so it has nothing to remove.
pub fn remove_validator_pq_registration(state: &mut BeaconState, validator_index: ValidatorIndex) {
    match state {
        BeaconState::Heze(state) => {
            let registrations = &mut state.validator_pq_registrations;
            // Rebuilt only when there is an entry to drop: most exits are of
            // validators that never registered.
            if let Some(index) = registrations
                .iter()
                .position(|registration| registration.validator_index == validator_index)
            {
                let mut kept = core::mem::take(registrations).into_inner();
                kept.swap_remove(index);
                *registrations = kept.into();
            }
        }
        BeaconState::Eip8483(inner) => {
            let registrations = &inner.validator_pq_registrations;
            if !registrations
                .iter()
                .any(|registration| registration.validator_index == validator_index)
            {
                return;
            }
            let kept: Vec<_> = registrations
                .iter()
                .filter(|registration| registration.validator_index != validator_index)
                .cloned()
                .collect();
            inner.validator_pq_registrations = kept.into();
        }
        BeaconState::Phase0(_)
        | BeaconState::Altair(_)
        | BeaconState::Bellatrix(_)
        | BeaconState::Capella(_)
        | BeaconState::Deneb(_)
        | BeaconState::Electra(_)
        | BeaconState::Fulu(_)
        | BeaconState::Gloas(_)
        | BeaconState::Pq(_) => {}
        BeaconState::Lean(_) => lean_state_unreachable("remove_validator_pq_registration"),
    }
}

/// `remove_builder_pq_registration` (heze, EIP-8483): the builder counterpart
/// of [`remove_validator_pq_registration`], by public key, since a builder
/// index is reused once its builder has withdrawn. The same swap-and-pop of
/// the first match on heze, and the same order-preserving removal on the
/// EIP-8483 feature fork.
pub fn remove_builder_pq_registration(state: &mut BeaconState, builder_pubkey: &BlsPubkey) {
    match state {
        BeaconState::Heze(state) => {
            let registrations = &mut state.builder_pq_registrations;
            if let Some(index) = registrations
                .iter()
                .position(|registration| registration.builder_pubkey == *builder_pubkey)
            {
                let mut kept = core::mem::take(registrations).into_inner();
                kept.swap_remove(index);
                *registrations = kept.into();
            }
        }
        BeaconState::Eip8483(inner) => {
            let registrations = &inner.builder_pq_registrations;
            if !registrations
                .iter()
                .any(|registration| registration.builder_pubkey == *builder_pubkey)
            {
                return;
            }
            let kept: Vec<_> = registrations
                .iter()
                .filter(|registration| registration.builder_pubkey != *builder_pubkey)
                .cloned()
                .collect();
            inner.builder_pq_registrations = kept.into();
        }
        BeaconState::Phase0(_)
        | BeaconState::Altair(_)
        | BeaconState::Bellatrix(_)
        | BeaconState::Capella(_)
        | BeaconState::Deneb(_)
        | BeaconState::Electra(_)
        | BeaconState::Fulu(_)
        | BeaconState::Gloas(_)
        | BeaconState::Pq(_) => {}
        BeaconState::Lean(_) => lean_state_unreachable("remove_builder_pq_registration"),
    }
}

/// Slashes a validator: exits it, penalizes it, and pays the reporter.
///
/// The immediate penalty is only a fraction of the effective balance. The rest of
/// the punishment is applied at the epoch boundary and scales with how much of
/// the validator set was slashed around the same time, which is what makes a
/// coordinated attack far more expensive than an isolated mistake. Recording the
/// balance in `slashings` here is what lets that later computation see it.
///
/// `whistleblower_index` defaults to the current proposer when not given.
///
/// One copy of this function serves every fork. The immediate penalty's divisor
/// falls at altair, bellatrix, and electra, and the reporter's divisor rises at
/// electra, all without changing anything else here, so both are selected by
/// fork through [`preset::retuned`] rather than by redefining the function per
/// fork the way the specification does.
///
/// Altair does also restate `proposer_reward` as
/// `whistleblower_reward * PROPOSER_WEIGHT / WEIGHT_DENOMINATOR` in place of
/// phase0's division by `PROPOSER_REWARD_QUOTIENT`. Those two agree exactly for
/// every input, since `PROPOSER_WEIGHT / WEIGHT_DENOMINATOR` reduces to the same
/// fraction, so this keeps phase0's spelling for all forks rather than selecting
/// between two expressions that cannot disagree.
///
/// The exit it starts, however, is genuinely fork-dependent, which is what
/// [`initiate_validator_exit_for_fork`] exists to resolve.
///
/// Gloas modifies the function (EIP-7732, consensus-specs #5719, first in
/// v1.7.0-beta.4): it also empties every `builder_pending_payments` entry
/// whose proposer is the slashed validator, so a builder never pays for a
/// block from a slashed proposer, whichever slashing (proposer's or
/// attester's) caught it. That replaced gloas's own `process_proposer_slashing`,
/// which cleared only the slashed header's own slot's entry.
///
/// `active_balances` is block processing's cache, handed to that exit's churn
/// limit: every caller is a slashing operation in a block, so a block slashing
/// many validators reads the total active balance once rather than once per
/// validator. `None` computes it uncached.
pub fn slash_validator(
    state: &mut BeaconState,
    slashed_index: ValidatorIndex,
    whistleblower_index: Option<ValidatorIndex>,
    config: &Config,
    active_balances: Option<&ActiveBalanceCache>,
) -> Result<()> {
    let epoch = get_current_epoch(state);
    initiate_validator_exit_for_fork(state, slashed_index, config, active_balances)?;

    let effective_balance = state.validator(slashed_index)?.effective_balance;

    let validator = state.validator_mut(slashed_index)?;
    validator.slashed = true;
    validator.withdrawable_epoch = validator
        .withdrawable_epoch
        .max(epoch + preset::epochs_per_slashings_vector() as Epoch);

    let slot = epoch as usize % preset::epochs_per_slashings_vector();
    let slashings = state.slashings_mut();
    slashings[slot] = slashings[slot].saturating_add(effective_balance);

    let fork = state.fork_name();
    let penalty_quotient = preset::retuned::min_slashing_penalty_quotient(fork);
    decrease_balance(state, slashed_index, effective_balance / penalty_quotient)?;

    let proposer_index = get_beacon_proposer_index(state)?;
    let whistleblower_index = whistleblower_index.unwrap_or(proposer_index);
    let reward_quotient = preset::retuned::whistleblower_reward_quotient(fork);
    let whistleblower_reward = effective_balance / reward_quotient;
    let proposer_reward = whistleblower_reward / preset::PROPOSER_REWARD_QUOTIENT;

    increase_balance(state, proposer_index, proposer_reward)?;
    increase_balance(
        state,
        whistleblower_index,
        whistleblower_reward - proposer_reward,
    )?;

    // [New in Gloas:EIP7732] Remove pending builder payments for blocks
    // proposed by the slashed validator, whatever the slashing. A
    // gloas-family rule: heze, EIP-8483 and PQ keep it.
    if let Some(inner) = state.gloas_family_mut() {
        for payment in inner.builder_pending_payments.iter_mut() {
            if payment.proposer_index == slashed_index {
                *payment = crate::beacon::containers::gloas::BuilderPendingPayment::default();
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::containers::heze;

    #[test]
    fn decreasing_below_zero_floors_at_zero() {
        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        decrease_balance(&mut state, 0, Gwei::MAX).unwrap();
        assert_eq!(state.balance(0).unwrap(), 0);
    }

    #[test]
    fn increasing_and_decreasing_are_inverses() {
        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        let before = state.balance(1).unwrap();
        increase_balance(&mut state, 1, 500).unwrap();
        assert_eq!(state.balance(1).unwrap(), before + 500);
        decrease_balance(&mut state, 1, 500).unwrap();
        assert_eq!(state.balance(1).unwrap(), before);
    }

    #[test]
    fn an_unknown_validator_is_an_error() {
        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        assert!(increase_balance(&mut state, 99, 1).is_err());
        assert!(decrease_balance(&mut state, 99, 1).is_err());
    }

    #[test]
    fn initiating_an_exit_twice_leaves_the_first_one_alone() {
        let config = Config::mainnet();
        let mut state = crate::beacon::helpers::test_state::with_validators(8);

        initiate_validator_exit(&mut state, 0, &config).unwrap();
        let first = state.validator(0).unwrap().exit_epoch;
        assert_ne!(first, FAR_FUTURE_EPOCH);

        // A second call must not push the validator further out.
        initiate_validator_exit(&mut state, 0, &config).unwrap();
        assert_eq!(state.validator(0).unwrap().exit_epoch, first);
    }

    #[test]
    fn exit_sets_a_withdrawable_epoch_after_the_exit() {
        let config = Config::mainnet();
        let mut state = crate::beacon::helpers::test_state::with_validators(8);
        initiate_validator_exit(&mut state, 0, &config).unwrap();

        let validator = state.validator(0).unwrap();
        assert_eq!(
            validator.withdrawable_epoch,
            validator.exit_epoch + config.min_validator_withdrawability_delay
        );
    }

    #[test]
    fn slashing_marks_exits_penalizes_and_records() {
        let config = Config::mainnet();
        let mut state = crate::beacon::helpers::test_state::with_validators(32);
        let effective_balance = state.validator(3).unwrap().effective_balance;
        let balance_before = state.balance(3).unwrap();

        slash_validator(&mut state, 3, None, &config, None).unwrap();

        let validator = state.validator(3).unwrap();
        assert!(validator.slashed);
        assert_ne!(validator.exit_epoch, FAR_FUTURE_EPOCH);

        // The effective balance is recorded for the epoch boundary's
        // proportional penalty.
        let epoch = get_current_epoch(&state);
        assert_eq!(
            state.slashings()[epoch as usize % preset::epochs_per_slashings_vector()],
            effective_balance
        );

        // The immediate penalty is only a fraction of the effective balance, so
        // the validator keeps most of its balance for now.
        assert!(state.balance(3).unwrap() < balance_before);
        assert!(state.balance(3).unwrap() > balance_before / 2);
    }

    /// `initiate_validator_exit_for_fork` routes a gloas state to electra's
    /// `initiate_validator_exit` unchanged, which in turn calls
    /// `compute_exit_epoch_and_update_churn`, which is where the gloas and
    /// electra churn split lives (a per-epoch limit chosen by fork, not a
    /// separate gloas copy of the whole cursor update). This proves the
    /// split reaches all the way through: with `Config::minimal()` and 64
    /// validators, gloas's exit churn limit differs from electra's combined
    /// activation/exit limit (the test asserts they differ before relying
    /// on it), so the two leave a different `exit_balance_to_consume`
    /// behind for the same single exit.
    #[test]
    fn initiate_validator_exit_for_fork_uses_gloas_own_exit_churn_on_a_gloas_state() {
        let config = Config::minimal();
        let mut state = crate::beacon::helpers::test_state::with_validators_at(ForkName::Gloas, 64);

        let gloas_limit =
            crate::beacon::helpers::gloas::get_exit_churn_limit(&state, &config).unwrap();
        let electra_limit =
            crate::beacon::helpers::electra::get_activation_exit_churn_limit(&state, &config)
                .unwrap();
        assert_ne!(
            gloas_limit, electra_limit,
            "the fixture must actually discriminate between the two churn formulas"
        );

        let effective_balance = state.validator(0).unwrap().effective_balance;
        initiate_validator_exit_for_fork(&mut state, 0, &config, None).unwrap();

        let BeaconState::Gloas(inner) = &state else {
            unreachable!("built as Gloas");
        };
        assert_eq!(
            inner.exit_balance_to_consume,
            gloas_limit - effective_balance,
            "the exit must have consumed gloas's own churn budget, not electra's"
        );
    }

    /// A heze state whose validator PQ registrations are, in list order, one
    /// per index in `validator_indices`. Each entry's `pq_data` is filled
    /// with its index, so an entry that moves takes its material with it.
    fn heze_state_with_validator_registrations(
        validator_indices: &[ValidatorIndex],
    ) -> BeaconState {
        let mut state = crate::beacon::helpers::test_state::with_validators_at(ForkName::Heze, 8);
        let BeaconState::Heze(inner) = &mut state else {
            unreachable!("built as Heze");
        };
        for &validator_index in validator_indices {
            inner
                .validator_pq_registrations
                .push(heze::ValidatorPqRegistration {
                    validator_index,
                    pq_data: [validator_index as u8; 72],
                });
        }
        state
    }

    /// The registrations' validator indices in list order, after checking
    /// each entry still carries its own material.
    fn validator_registration_order(state: &BeaconState) -> Vec<ValidatorIndex> {
        let BeaconState::Heze(inner) = state else {
            unreachable!("built as Heze");
        };
        inner
            .validator_pq_registrations
            .iter()
            .map(|registration| {
                assert_eq!(
                    registration.pq_data,
                    [registration.validator_index as u8; 72]
                );
                registration.validator_index
            })
            .collect()
    }

    fn builder_pubkey(byte: u8) -> BlsPubkey {
        BlsPubkey([byte; 48])
    }

    /// A heze state whose builder PQ registrations are, in list order, one per
    /// pubkey byte in `pubkey_bytes`, with `pq_data` filled with that byte.
    fn heze_state_with_builder_registrations(pubkey_bytes: &[u8]) -> BeaconState {
        let mut state = crate::beacon::helpers::test_state::with_validators_at(ForkName::Heze, 8);
        let BeaconState::Heze(inner) = &mut state else {
            unreachable!("built as Heze");
        };
        for &byte in pubkey_bytes {
            inner
                .builder_pq_registrations
                .push(heze::BuilderPqRegistration {
                    builder_pubkey: builder_pubkey(byte),
                    pq_data: [byte; 36],
                });
        }
        state
    }

    /// The registrations' pubkey bytes in list order, after checking each
    /// entry still carries its own material.
    fn builder_registration_order(state: &BeaconState) -> Vec<u8> {
        let BeaconState::Heze(inner) = state else {
            unreachable!("built as Heze");
        };
        inner
            .builder_pq_registrations
            .iter()
            .map(|registration| {
                let byte = registration.builder_pubkey.0[0];
                assert_eq!(registration.builder_pubkey, builder_pubkey(byte));
                assert_eq!(registration.pq_data, [byte; 36]);
                byte
            })
            .collect()
    }

    /// consensus-specs' `remove_validator_pq_registration` moves the last
    /// entry into the removed one's slot and pops, so the list's order (part
    /// of the state root) is not the order-preserving removal's.
    #[test]
    fn removing_a_validator_registration_moves_the_last_one_into_its_place() {
        let mut state = heze_state_with_validator_registrations(&[3, 5, 1, 7]);
        remove_validator_pq_registration(&mut state, 5);
        assert_eq!(validator_registration_order(&state), [3, 7, 1]);

        // The first entry too.
        remove_validator_pq_registration(&mut state, 3);
        assert_eq!(validator_registration_order(&state), [1, 7]);
    }

    #[test]
    fn removing_the_last_validator_registration_pops_it() {
        let mut state = heze_state_with_validator_registrations(&[3, 5, 1]);
        remove_validator_pq_registration(&mut state, 1);
        assert_eq!(validator_registration_order(&state), [3, 5]);
    }

    #[test]
    fn removing_an_unregistered_validator_leaves_the_registrations_alone() {
        let mut state = heze_state_with_validator_registrations(&[3, 5, 1]);
        remove_validator_pq_registration(&mut state, 6);
        assert_eq!(validator_registration_order(&state), [3, 5, 1]);
    }

    /// The builder list follows the same swap-and-pop, matched by pubkey.
    #[test]
    fn removing_a_builder_registration_moves_the_last_one_into_its_place() {
        let mut state = heze_state_with_builder_registrations(&[0xa1, 0xb2, 0xc3, 0xd4]);
        remove_builder_pq_registration(&mut state, &builder_pubkey(0xb2));
        assert_eq!(builder_registration_order(&state), [0xa1, 0xd4, 0xc3]);

        // The first entry too.
        remove_builder_pq_registration(&mut state, &builder_pubkey(0xa1));
        assert_eq!(builder_registration_order(&state), [0xc3, 0xd4]);
    }

    #[test]
    fn removing_the_last_builder_registration_pops_it() {
        let mut state = heze_state_with_builder_registrations(&[0xa1, 0xb2, 0xc3]);
        remove_builder_pq_registration(&mut state, &builder_pubkey(0xc3));
        assert_eq!(builder_registration_order(&state), [0xa1, 0xb2]);
    }

    #[test]
    fn removing_an_unregistered_builder_leaves_the_registrations_alone() {
        let mut state = heze_state_with_builder_registrations(&[0xa1, 0xb2, 0xc3]);
        remove_builder_pq_registration(&mut state, &builder_pubkey(0xee));
        assert_eq!(builder_registration_order(&state), [0xa1, 0xb2, 0xc3]);
    }
}
