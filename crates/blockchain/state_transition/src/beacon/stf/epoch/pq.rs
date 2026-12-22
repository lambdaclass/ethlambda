//! The PQ fork's epoch processing (consensus-specs `specs/izar/beacon-chain.md`,
//! "Epoch processing").
//!
//! The driver is heze's (gloas's without the eth1 vote reset) with three
//! changes: no sync committee update (EIP-8390), the attesting set of the
//! epoch after next fixed after the proposer lookahead and before the PTC
//! window, which reads its committees (EIP-8558), and expired
//! preregistrations dropped last (EIP-8205).
//!
//! The steps PQ modifies are written here, spec-literal: justification and
//! finalization (the core's target votes against the core's stake), the
//! inactivity scores and the rewards and penalties (participation weighed
//! against the previous epoch's attesting set, an orbit validator's rewards
//! and penalties scaled by its orbit's candidate count over its size, PQ's
//! flag weights), and the pending deposit queue (XMSS keys, legacy deposits
//! exited at once). Every other step is the shared one, which reads the
//! attesting set wherever the specification's `get_active_validator_indices`
//! does (see `helpers::pq`).

use std::collections::{HashMap, HashSet};

use crate::beacon::config::Config;
use crate::beacon::constants::{self, FAR_FUTURE_EPOCH};
use crate::beacon::containers::{BeaconState, electra, pq};
use crate::beacon::error::{Error, Result};
use crate::beacon::helpers::accessors::{get_current_epoch, get_previous_epoch};
use crate::beacon::helpers::electra::pending_queue_fields;
use crate::beacon::helpers::finality::is_in_inactivity_leak;
use crate::beacon::helpers::gloas::{get_activation_churn_limit, gloas_state};
use crate::beacon::helpers::izar;
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_start_slot_at_epoch};
use crate::beacon::helpers::mutators::{decrease_balance, increase_balance};
use crate::beacon::helpers::pq::{
    self as pq_helpers, compute_attesting_set, compute_core_indices_and_update_churn,
    compute_deposit_pubkey, compute_deposit_vrf_root, get_attesting_set, get_core_target_balance,
    get_eligible_validator_indices, get_total_core_balance, get_unslashed_participating_indices,
    is_legacy_pubkey, pq_state_mut, set_attesting_set, total_balance_of,
};
use crate::beacon::preset;
use crate::beacon::primitives::{BlsPubkey, Gwei, ValidatorIndex, VrfRoot, XmssPubkey};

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
    super::gloas::process_ptc_window(state)?;
    // [New in PQ:EIP8205]
    process_preregistration_expiry(state)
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

/// `process_pending_deposits` (modified in PQ): gloas's activation churn and
/// queue, each deposit matched to a validator by the XMSS key it is for
/// (`compute_deposit_pubkey`), and applied by
/// [`apply_pending_deposit`].
pub fn process_pending_deposits(state: &mut BeaconState, config: &Config) -> Result<()> {
    let next_epoch = get_current_epoch(state) + 1;
    let churn_limit = get_activation_churn_limit(state, config)?;
    let finalized_slot = compute_start_slot_at_epoch(state.finalized_checkpoint().epoch);
    let (available_for_processing, deposits) = {
        let mut fields = pending_queue_fields(state, "process_pending_deposits")?;
        let available = fields
            .deposit_balance_to_consume()
            .checked_add(churn_limit)
            .ok_or(Error::ArithmeticOverflow(
                "deposit_balance_to_consume + get_activation_churn_limit(state)",
            ))?;
        (available, fields.take_pending_deposits())
    };

    // The registry's keys, by their 48-byte form: the first holder of each,
    // as `validator_pubkeys.index(pubkey)` reads it. Kept up to date as
    // deposits append validators.
    let mut registry: HashMap<BlsPubkey, ValidatorIndex> = HashMap::new();
    for (index, validator) in state.iter_validators().enumerate() {
        registry
            .entry(validator.pubkey)
            .or_insert(index as ValidatorIndex);
    }

    let mut processed_amount: Gwei = 0;
    let mut next_deposit_index = 0usize;
    let mut deposits_to_postpone: Vec<electra::PendingDeposit> = Vec::new();
    let mut is_churn_limit_reached = false;

    for deposit in &deposits {
        if deposit.slot > finalized_slot {
            break;
        }
        if next_deposit_index >= preset::MAX_PENDING_DEPOSITS_PER_EPOCH as usize {
            break;
        }
        let pubkey = compute_deposit_pubkey(&deposit.pubkey, &deposit.withdrawal_credentials);
        let (is_validator_exited, is_validator_withdrawn) =
            match registry.get(&pubkey.to_request_key()) {
                Some(&index) => {
                    let validator = state.validator(index)?;
                    (
                        validator.exit_epoch < FAR_FUTURE_EPOCH,
                        validator.withdrawable_epoch < next_epoch,
                    )
                }
                None => (false, false),
            };

        if is_validator_withdrawn {
            apply_pending_deposit(state, deposit, &mut registry, config)?;
        } else if is_validator_exited {
            deposits_to_postpone.push(deposit.clone());
        } else {
            match processed_amount.checked_add(deposit.amount) {
                Some(sum) if sum <= available_for_processing => {
                    processed_amount = sum;
                    apply_pending_deposit(state, deposit, &mut registry, config)?;
                }
                _ => {
                    is_churn_limit_reached = true;
                    break;
                }
            }
        }
        next_deposit_index += 1;
    }

    let remaining: Vec<electra::PendingDeposit> = deposits
        .into_iter()
        .skip(next_deposit_index)
        .chain(deposits_to_postpone)
        .collect();
    let deposit_balance_to_consume = if is_churn_limit_reached {
        available_for_processing - processed_amount
    } else {
        0
    };
    let mut fields = pending_queue_fields(state, "process_pending_deposits")?;
    fields.set_pending_deposits(remaining)?;
    *fields.deposit_balance_to_consume_mut() = deposit_balance_to_consume;
    Ok(())
}

/// `apply_pending_deposit` (modified in Izar): credits the validator holding
/// the XMSS key the deposit is for, or creates one, with no signature check
/// (an XMSS deposit's key was bound by its preregistration or the system
/// contract). No validator is created with BLS withdrawal credentials, and
/// one created by a legacy deposit is exited at once, without consuming exit
/// churn, so its balance is refunded through the sweep.
///
/// `registry` maps each held key's 48-byte form to its first holder; a new
/// validator is added to it.
pub fn apply_pending_deposit(
    state: &mut BeaconState,
    deposit: &electra::PendingDeposit,
    registry: &mut HashMap<BlsPubkey, ValidatorIndex>,
    config: &Config,
) -> Result<()> {
    let pubkey = compute_deposit_pubkey(&deposit.pubkey, &deposit.withdrawal_credentials);
    if let Some(&index) = registry.get(&pubkey.to_request_key()) {
        return increase_balance(state, index, deposit.amount);
    }
    // Do not create validators with BLS withdrawal credentials.
    if deposit.withdrawal_credentials.0[0] == constants::BLS_WITHDRAWAL_PREFIX {
        return Ok(());
    }
    let index = state.validator_count() as ValidatorIndex;
    add_validator_to_registry(
        state,
        pubkey,
        compute_deposit_vrf_root(deposit),
        deposit.withdrawal_credentials,
        deposit.amount,
    )?;
    registry.insert(pubkey.to_request_key(), index);
    if is_legacy_pubkey(&deposit.pubkey) {
        let epoch = get_current_epoch(state);
        let validator = state.validator_mut(index)?;
        validator.exit_epoch = epoch;
        validator.withdrawable_epoch = epoch
            .checked_add(config.min_validator_withdrawability_delay)
            .ok_or(Error::ArithmeticOverflow(
                "apply_pending_deposit: epoch + MIN_VALIDATOR_WITHDRAWABILITY_DELAY",
            ))?;
    }
    Ok(())
}

/// `get_validator_from_deposit` (modified in Izar): a fresh validator for
/// `pubkey` with `vrf_root`, paying out to the credentials' address, its
/// maximum effective balance the sweep threshold the credentials name in
/// bytes 1 and 2 (or the maximum, see [`izar::deposit_sweep_threshold`]),
/// and its effective balance the deposit rounded down to an increment and
/// capped at that threshold.
pub fn get_validator_from_deposit(
    pubkey: XmssPubkey,
    vrf_root: VrfRoot,
    withdrawal_credentials: crate::beacon::primitives::Bytes32,
    amount: Gwei,
) -> pq::Validator {
    let sweep_threshold = izar::deposit_sweep_threshold(&withdrawal_credentials);
    let effective_balance =
        (amount - amount % preset::EFFECTIVE_BALANCE_INCREMENT).min(sweep_threshold);
    pq::Validator::from(pq::ValidatorRecord {
        version: constants::VALIDATOR_RECORD_VERSION,
        pubkey,
        vrf_root,
        execution_address: crate::beacon::primitives::ExecutionAddress::from_slice(
            &withdrawal_credentials.0[12..],
        ),
        max_effective_balance: sweep_threshold,
        effective_balance,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    })
}

/// `add_validator_to_registry` (modified in PQ): appends a validator for
/// `pubkey` with `vrf_root`, its balance, and empty participation and
/// inactivity entries.
pub fn add_validator_to_registry(
    state: &mut BeaconState,
    pubkey: XmssPubkey,
    vrf_root: VrfRoot,
    withdrawal_credentials: crate::beacon::primitives::Bytes32,
    amount: Gwei,
) -> Result<()> {
    let validator = get_validator_from_deposit(pubkey, vrf_root, withdrawal_credentials, amount);
    state.push_pq_validator(validator, amount)?;
    pending_queue_fields(state, "add_validator_to_registry")?
        .push_empty_participation_and_inactivity()
}

// ---------------------------------------------------------------------------
// Attesting sets and preregistrations
// ---------------------------------------------------------------------------

/// `process_attesting_set_update` (new in PQ, EIP-8558): fixes the attesting
/// set of the epoch after next, its core through
/// [`compute_core_indices_and_update_churn`] and its orbit drawn from the
/// other candidates.
pub fn process_attesting_set_update(state: &mut BeaconState, config: &Config) -> Result<()> {
    let epoch = get_current_epoch(state)
        .checked_add(preset::MIN_SEED_LOOKAHEAD + 1)
        .ok_or(Error::ArithmeticOverflow(
            "process_attesting_set_update: current_epoch + MIN_SEED_LOOKAHEAD + 1",
        ))?;
    let core = compute_core_indices_and_update_churn(state, epoch, config)?;
    let set = compute_attesting_set(state, epoch, core, config)?;
    set_attesting_set(state, set)
}

/// `process_preregistration_expiry` (new in PQ, EIP-8205): drops the
/// validator and builder preregistrations whose expiry epoch is no longer
/// ahead of the latest payload bid's epoch (that payload's requests are
/// applied in the next block).
pub fn process_preregistration_expiry(state: &mut BeaconState) -> Result<()> {
    let inner = pq_state_mut(state, "process_preregistration_expiry")?;
    let latest_payload_epoch = compute_epoch_at_slot(inner.latest_execution_payload_bid.slot);
    let validators: Vec<pq::ValidatorPreregistration> = inner
        .validator_preregistrations
        .iter()
        .filter(|preregistration| latest_payload_epoch < preregistration.expiry_epoch)
        .cloned()
        .collect();
    inner.validator_preregistrations = validators.into();
    let builders: Vec<pq::BuilderPreregistration> = inner
        .builder_preregistrations
        .iter()
        .filter(|preregistration| latest_payload_epoch < preregistration.expiry_epoch)
        .cloned()
        .collect();
    inner.builder_preregistrations = builders.into();
    Ok(())
}
