//! The PQ fork's epoch processing (consensus-specs `specs/izar/beacon-chain.md`,
//! "Epoch processing").
//!
//! The driver is heze's (gloas's without the eth1 vote reset) with two
//! changes: no sync committee update (EIP-8390), and the attesting set of the
//! epoch after next fixed after the proposer lookahead and before the PTC
//! window, which reads its committees (EIP-8558).
//!
//! The steps PQ modifies are written here, spec-literal: justification and
//! finalization (the core's target votes against the core's stake), the
//! inactivity scores and the rewards and penalties (participation weighed
//! against the previous epoch's attesting set, an orbit validator's rewards
//! and penalties scaled by its orbit's candidate count over its size, PQ's
//! flag weights), and the pending deposits (those of the post-quantum deposit
//! contract, matched by XMSS key). Every other step is the shared one, which reads the
//! attesting set wherever the specification's `get_active_validator_indices`
//! does (see `helpers::pq`).

use std::collections::{HashMap, HashSet};

use crate::beacon::config::Config;
use crate::beacon::constants::{self, FAR_FUTURE_EPOCH};
use crate::beacon::containers::{BeaconState, pq};
use crate::beacon::error::{Error, Result};
use crate::beacon::helpers::accessors::{get_current_epoch, get_previous_epoch};
use crate::beacon::helpers::electra::pending_queue_fields;
use crate::beacon::helpers::finality::is_in_inactivity_leak;
use crate::beacon::helpers::gloas::gloas_state;
use crate::beacon::helpers::izar;
use crate::beacon::helpers::misc::compute_start_slot_at_epoch;
use crate::beacon::helpers::mutators::{decrease_balance, increase_balance};
use crate::beacon::helpers::pq::{
    self as pq_helpers, compute_attesting_set, compute_core_indices_and_update_churn,
    compute_ranked_core, get_activation_churn_limit, get_attesting_set, get_core_target_balance,
    get_eligible_validator_indices, get_total_core_balance, get_unslashed_participating_indices,
    pq_state_mut, set_attesting_set, starts_core_size, total_balance_of,
};
use crate::beacon::preset;
use crate::beacon::primitives::{BlsPubkey, Gwei, ValidatorIndex};

/// `process_epoch` (modified in PQ), in the specification's order.
pub fn process_epoch(state: &mut BeaconState, config: &Config) -> Result<()> {
    process_justification_and_finalization(state)?;
    process_inactivity_updates(state, config)?;
    process_rewards_and_penalties(state, config)?;
    super::electra::process_registry_updates(state, config)?;
    super::electra::process_slashings(state, config)?;
    process_pending_deposits(state, config)?;
    super::electra::process_pending_consolidations(state, config)?;
    super::gloas::process_builder_pending_payments(state)?;
    super::electra::process_effective_balance_updates(state)?;
    super::process_slashings_reset(state)?;
    super::process_randao_mixes_reset(state)?;
    super::capella::process_historical_summaries_update(state)?;
    super::gloas::process_participation_flag_updates(state)?;
    // [Modified in PQ:EIP8390] Removed `process_sync_committee_updates`.
    super::fulu::process_proposer_lookahead(state)?;
    // [New in PQ:EIP8558]
    process_attesting_set_update(state, config)?;
    super::gloas::process_ptc_window(state)
}

// ---------------------------------------------------------------------------
// Justification and finalization
// ---------------------------------------------------------------------------

/// `process_justification_and_finalization` (modified in PQ): only the core's
/// target votes count, against the stake of the current epoch's core. The
/// first two epochs are skipped, as at every fork.
pub fn process_justification_and_finalization(state: &mut BeaconState) -> Result<()> {
    if get_current_epoch(state) <= constants::GENESIS_EPOCH + 1 {
        return Ok(());
    }
    let (total, previous, current) = core_justification_balances(state)?;
    super::justification::weigh_justification_and_finalization(state, total, previous, current)
}

/// The three balances PQ's justification weighs: the current epoch's core
/// stake, and the core's target votes in the previous and the current epoch.
pub fn core_justification_balances(state: &BeaconState) -> Result<(Gwei, Gwei, Gwei)> {
    Ok((
        get_total_core_balance(state)?,
        get_core_target_balance(state, get_previous_epoch(state))?,
        get_core_target_balance(state, get_current_epoch(state))?,
    ))
}

// ---------------------------------------------------------------------------
// Inactivity, rewards and penalties
// ---------------------------------------------------------------------------

/// `process_inactivity_updates` at PQ: altair's rule over PQ's eligible
/// validators (the previous epoch's attesting set and the slashed not yet
/// withdrawable) and its attesting-set participation.
pub fn process_inactivity_updates(state: &mut BeaconState, config: &Config) -> Result<()> {
    if get_current_epoch(state) == constants::GENESIS_EPOCH {
        return Ok(());
    }
    let previous_epoch = get_previous_epoch(state);
    let matching_target: HashSet<ValidatorIndex> = get_unslashed_participating_indices(
        state,
        constants::TIMELY_TARGET_FLAG_INDEX,
        previous_epoch,
    )?
    .into_iter()
    .collect();
    let leaking = is_in_inactivity_leak(state)?;
    let eligible = get_eligible_validator_indices(state)?;
    let family = gloas_state(state, "process_inactivity_updates")?;
    for index in eligible {
        let position = index as usize;
        let len = family.inactivity_scores.len();
        let score = family
            .inactivity_scores
            .get_mut(position)
            .ok_or(Error::IndexOutOfBounds {
                index: position,
                len,
            })?;
        if matching_target.contains(&index) {
            *score -= (*score).min(1);
        } else {
            *score = score.checked_add(config.inactivity_score_bias).ok_or(
                Error::ArithmeticOverflow(
                    "process_inactivity_updates: inactivity_scores[index] + INACTIVITY_SCORE_BIAS",
                ),
            )?;
        }
        if !leaking {
            *score -= (*score).min(config.inactivity_score_recovery_rate);
        }
    }
    Ok(())
}

/// `get_flag_index_deltas` (modified in PQ): participation in the previous
/// epoch weighed against the stake of the previous epoch's attesting set,
/// with PQ's flag weights; an unslashed orbit validator's reward and penalty
/// are scaled by the candidates its orbit was drawn from over the orbit's
/// size. A slashed validator pays the flag penalty every epoch, whether or not
/// it is in the orbit, so its penalty is not scaled.
pub fn get_flag_index_deltas(
    state: &BeaconState,
    flag_index: usize,
) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let count = state.validator_count();
    let mut rewards = vec![0 as Gwei; count];
    let mut penalties = vec![0 as Gwei; count];
    let previous_epoch = get_previous_epoch(state);
    let participating: Vec<ValidatorIndex> =
        get_unslashed_participating_indices(state, flag_index, previous_epoch)?;
    let weight = constants::PARTICIPATION_FLAG_WEIGHTS_IZAR[flag_index];
    let participating_increments =
        total_balance_of(state, participating.iter())? / preset::EFFECTIVE_BALANCE_INCREMENT;
    let attesting = pq_helpers::get_active_validator_indices(state, previous_epoch)?;
    let active_increments =
        total_balance_of(state, attesting.iter())? / preset::EFFECTIVE_BALANCE_INCREMENT;
    let participating: HashSet<ValidatorIndex> = participating.into_iter().collect();
    let leaking = is_in_inactivity_leak(state)?;
    let per_increment = pq_helpers::get_base_reward_per_increment(state);

    for index in get_eligible_validator_indices(state)? {
        let base_reward =
            pq_helpers::base_reward_with(state.validator(index)?.effective_balance, per_increment);
        let position = index as usize;
        if participating.contains(&index) {
            if !leaking {
                let numerator =
                    base_reward as u128 * weight as u128 * participating_increments as u128;
                let denominator = active_increments as u128 * constants::WEIGHT_DENOMINATOR as u128;
                rewards[position] += u64::try_from(numerator / denominator)
                    .map_err(|_| Error::ArithmeticOverflow("get_flag_index_deltas: reward"))?;
            }
        } else if flag_index != constants::TIMELY_HEAD_FLAG_INDEX {
            penalties[position] += base_reward * weight / constants::WEIGHT_DENOMINATOR;
        }
    }

    // [New in PQ:EIP8558]
    let set = get_attesting_set(state, previous_epoch)?;
    for index in set.orbit.iter() {
        if state.validator(*index)?.slashed {
            continue;
        }
        let position = *index as usize;
        let len = rewards.len();
        let reward = rewards.get_mut(position).ok_or(Error::IndexOutOfBounds {
            index: position,
            len,
        })?;
        *reward = pq_helpers::scale_for_orbit(*reward, set)?;
        penalties[position] = pq_helpers::scale_for_orbit(penalties[position], set)?;
    }
    Ok((rewards, penalties))
}

/// `get_inactivity_penalty_deltas` at PQ: bellatrix's rule over PQ's eligible
/// validators and attesting-set participation. Not scaled for the orbit.
pub fn get_inactivity_penalty_deltas(
    state: &BeaconState,
    config: &Config,
) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let count = state.validator_count();
    let rewards = vec![0 as Gwei; count];
    let mut penalties = vec![0 as Gwei; count];
    let previous_epoch = get_previous_epoch(state);
    let matching_target: HashSet<ValidatorIndex> = get_unslashed_participating_indices(
        state,
        constants::TIMELY_TARGET_FLAG_INDEX,
        previous_epoch,
    )?
    .into_iter()
    .collect();
    let (_, _, scores) = state.altair_validator_lists()?;
    let quotient = preset::retuned::inactivity_penalty_quotient(crate::beacon::fork::ForkName::Pq);
    let denominator = config.inactivity_score_bias as u128 * quotient as u128;
    for index in get_eligible_validator_indices(state)? {
        if matching_target.contains(&index) {
            continue;
        }
        let position = index as usize;
        let score = scores
            .get(position)
            .copied()
            .ok_or(Error::IndexOutOfBounds {
                index: position,
                len: scores.len(),
            })?;
        let numerator = state.validator(index)?.effective_balance as u128 * score as u128;
        penalties[position] += u64::try_from(numerator / denominator)
            .map_err(|_| Error::ArithmeticOverflow("get_inactivity_penalty_deltas: penalty"))?;
    }
    Ok((rewards, penalties))
}

/// `process_rewards_and_penalties` at PQ: each flag's deltas, then the
/// inactivity penalties, applied validator by validator in the
/// specification's order.
pub fn process_rewards_and_penalties(state: &mut BeaconState, config: &Config) -> Result<()> {
    if get_current_epoch(state) == constants::GENESIS_EPOCH {
        return Ok(());
    }
    let mut deltas = Vec::with_capacity(constants::PARTICIPATION_FLAG_WEIGHTS_IZAR.len() + 1);
    for flag_index in 0..constants::PARTICIPATION_FLAG_WEIGHTS_IZAR.len() {
        deltas.push(get_flag_index_deltas(state, flag_index)?);
    }
    deltas.push(get_inactivity_penalty_deltas(state, config)?);
    for (rewards, penalties) in deltas {
        for index in 0..state.validator_count() {
            let index_u64 = index as ValidatorIndex;
            if rewards[index] != 0 {
                increase_balance(state, index_u64, rewards[index])?;
            }
            if penalties[index] != 0 {
                decrease_balance(state, index_u64, penalties[index])?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pending deposits
// ---------------------------------------------------------------------------

/// `process_pending_deposits` (modified in Izar, EIP-8394): the deposits of the
/// post-quantum contract, within the activation churn, each matched to a
/// validator by its XMSS key. One for a known key tops its first holder up,
/// and another creates the validator it describes. One for an exiting
/// validator is postponed to the end of the queue.
pub fn process_pending_deposits(state: &mut BeaconState, config: &Config) -> Result<()> {
    let next_epoch = get_current_epoch(state) + 1;
    let churn_limit = get_activation_churn_limit(state, config)?;
    let finalized_slot = compute_start_slot_at_epoch(state.finalized_checkpoint().epoch);
    let available_for_processing = pending_queue_fields(state, "process_pending_deposits")?
        .deposit_balance_to_consume()
        .checked_add(churn_limit)
        .ok_or(Error::ArithmeticOverflow(
            "deposit_balance_to_consume + get_activation_churn_limit(state)",
        ))?;

    let mut queue = core::mem::take(
        &mut pq_state_mut(state, "process_pending_deposits")?.pending_validator_deposits,
    )
    .to_vec();

    // The registry's keys, by their 48-byte form: the first holder of each,
    // as `validator_pubkeys.index(pubkey)` reads it. Kept up to date as
    // deposits append validators, and not built when no deposit is due.
    let mut registry: HashMap<BlsPubkey, ValidatorIndex> = HashMap::new();
    if queue
        .first()
        .is_some_and(|deposit| deposit.slot <= finalized_slot)
    {
        for (index, validator) in state.iter_validators().enumerate() {
            registry
                .entry(validator.pubkey)
                .or_insert(index as ValidatorIndex);
        }
    }

    let mut processed_amount: Gwei = 0;
    let mut postponed = Vec::new();
    let mut processed = 0usize;
    let mut is_churn_limit_reached = false;

    for (position, deposit) in queue.iter().enumerate() {
        if deposit.slot > finalized_slot {
            break;
        }
        if position >= preset::MAX_PENDING_DEPOSITS_PER_EPOCH_IZAR as usize {
            break;
        }
        let key = deposit.pubkey.to_request_key();
        let holder = registry.get(&key).copied();
        let (is_validator_exited, is_validator_withdrawn) = match holder {
            Some(index) => {
                let validator = state.validator(index)?;
                (
                    validator.exit_epoch < FAR_FUTURE_EPOCH,
                    validator.withdrawable_epoch < next_epoch,
                )
            }
            None => (false, false),
        };

        if is_validator_exited && !is_validator_withdrawn {
            postponed.push(deposit.clone());
        } else {
            // A withdrawn validator's deposit never becomes active, so it
            // takes no churn.
            if !is_validator_withdrawn {
                match processed_amount.checked_add(deposit.amount) {
                    Some(sum) if sum <= available_for_processing => processed_amount = sum,
                    _ => {
                        is_churn_limit_reached = true;
                        break;
                    }
                }
            }
            match holder {
                Some(index) => increase_balance(state, index, deposit.amount)?,
                None => {
                    registry.insert(key, state.validator_count() as ValidatorIndex);
                    add_validator_to_registry(state, deposit)?;
                }
            }
        }
        processed = position + 1;
    }

    *pending_queue_fields(state, "process_pending_deposits")?.deposit_balance_to_consume_mut() =
        if is_churn_limit_reached {
            available_for_processing - processed_amount
        } else {
            0
        };
    queue.drain(..processed);
    queue.extend(postponed);
    pq_state_mut(state, "process_pending_deposits")?.pending_validator_deposits = queue.into();
    Ok(())
}

/// `get_validator_from_deposit` (modified in Izar): a fresh validator for the
/// deposit's keys, paying out to its address, with the maximum effective
/// balance it asks for ([`izar::deposit_max_effective_balance`]) and its
/// effective balance the amount rounded down to an increment and capped at
/// that maximum.
pub fn get_validator_from_deposit(deposit: &pq::PendingValidatorDeposit) -> pq::Validator {
    let maximum = izar::deposit_max_effective_balance(deposit.max_effective_balance);
    let amount = deposit.amount;
    pq::Validator::from(pq::ValidatorRecord {
        version: constants::PQ_VALIDATOR_VERSION,
        pubkey: deposit.pubkey,
        vrf_root: deposit.vrf_root,
        execution_address: deposit.execution_address,
        max_effective_balance: maximum,
        effective_balance: (amount - amount % preset::EFFECTIVE_BALANCE_INCREMENT).min(maximum),
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    })
}

/// `add_validator_to_registry` (modified in Izar): appends the deposit's
/// validator, its balance, and empty participation and inactivity entries.
pub fn add_validator_to_registry(
    state: &mut BeaconState,
    deposit: &pq::PendingValidatorDeposit,
) -> Result<()> {
    state.push_pq_validator(get_validator_from_deposit(deposit), deposit.amount)?;
    pending_queue_fields(state, "add_validator_to_registry")?
        .push_empty_participation_and_inactivity()
}

// ---------------------------------------------------------------------------
// Attesting sets
// ---------------------------------------------------------------------------

/// `process_attesting_set_update` (new in PQ, EIP-8558): fixes the attesting
/// set of the epoch after next, its core through
/// [`compute_core_indices_and_update_churn`], and its orbit drawn from the
/// other candidates. While the core size cycles, the core is ranked when a
/// size starts ([`compute_ranked_core`]) and the epoch before's otherwise.
pub fn process_attesting_set_update(state: &mut BeaconState, config: &Config) -> Result<()> {
    let epoch = get_current_epoch(state)
        .checked_add(preset::MIN_SEED_LOOKAHEAD + 1)
        .ok_or(Error::ArithmeticOverflow(
            "process_attesting_set_update: current_epoch + MIN_SEED_LOOKAHEAD + 1",
        ))?;
    // The specification's assertions on the sizes hold for every epoch, one that
    // only copies the core before it included.
    if config.compute_core_size(epoch).is_none() {
        return Err(Error::SpecAssert(
            "compute_core_size: CORE_SIZE_CYCLE_EPOCHS, CORE_SIZE_HOLD_EPOCHS and the core sizes",
        ));
    }
    let core = if !config.core_size_cycles() {
        compute_core_indices_and_update_churn(state, epoch, config)?
    } else if starts_core_size(epoch, config) {
        compute_ranked_core(state, epoch, config)?
    } else {
        get_attesting_set(state, epoch - 1)?.core.to_vec()
    };
    let set = compute_attesting_set(state, epoch, core, config)?;
    set_attesting_set(state, set)
}
