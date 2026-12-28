//! Rewards and penalties.
//!
//! Every accounting pass here reads the attestations the previous epoch's
//! validators cast (buffered as `PendingAttestation`s and matched by slot,
//! target, and head in `super`) and turns them into one delta per validator: a
//! reward for a vote component that matched the canonical chain, a penalty for
//! one that did not, and, while the chain is failing to finalize, an
//! inactivity penalty that grows the longer finality stays stuck. Every reward
//! and penalty is proportional to [`get_base_reward`], itself inversely
//! proportional to the square root of the total active balance, so the
//! aggregate reward rate shrinks as the validator set grows rather than paying
//! a fixed amount per validator regardless of how many there are.
//!
//! [`process_rewards_and_penalties`] applies the results as two separate
//! saturating steps, rewards then penalties (see [`apply_balance_deltas`]),
//! rather than a single netted delta. That distinction is
//! load-bearing: a penalty floors at zero, and netting the two
//! before applying them would let a reward mask a penalty that should have
//! driven a low balance all the way down.
//!
//! # Why every component-delta function takes `config`
//!
//! None of phase0's own formulas below read a configuration value: every
//! divisor and threshold they use (`BASE_REWARD_FACTOR`,
//! `PROPOSER_REWARD_QUOTIENT`, `INACTIVITY_PENALTY_QUOTIENT`,
//! `MIN_EPOCHS_TO_INACTIVITY_PENALTY`) is a preset, resolved through
//! `crate::beacon::preset` with no argument needed. [`get_source_deltas`],
//! [`get_target_deltas`], [`get_head_deltas`], [`get_inclusion_delay_deltas`],
//! and [`get_inactivity_penalty_deltas`] still take `config: &Config` (unused
//! here, each parameter named `_config`), for two reasons: the `rewards`
//! fixture runner calls all five through one array and so needs them to share
//! exactly one signature, and altair's rewrite of this module (participation
//! flags instead of matched attestations, and configuration-scoped inactivity
//! score parameters) does need `Config` for the equivalent functions there.
//! Accepting the parameter now, unused, is what keeps this module's call shape
//! stable across that later rewrite.

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::BeaconState;
use crate::beacon::containers::phase0::PendingAttestation;
use crate::beacon::error::{Error, Result};
use crate::beacon::helpers::accessors::{
    CommitteeCache, get_current_epoch, get_previous_epoch, get_total_active_balance,
    get_total_balance,
};
use crate::beacon::helpers::finality::{
    get_eligible_validator_indices, get_finality_delay, is_in_inactivity_leak,
};
use crate::beacon::helpers::math::integer_squareroot;
use crate::beacon::helpers::mutators::apply_balance_deltas;
use crate::beacon::preset;
use crate::beacon::primitives::{Gwei, ValidatorIndex};

use super::{
    get_matching_head_attestations, get_matching_source_attestations,
    get_matching_target_attestations, get_unslashed_attesting_indices, unslashed_attesting_indices,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The base unit every attestation-component reward and inactivity penalty
/// scales from.
///
/// Scales with the validator's own effective balance, but divides by the
/// square root of the total active balance rather than the total itself: the
/// aggregate reward budget is meant to grow with the square root of stake, not
/// linearly with it, so adding validators dilutes each one's reward rate.
///
/// Scans the whole registry for that total on every call. The passes below,
/// which need every validator's, take them from [`base_rewards`] instead.
pub fn get_base_reward(state: &BeaconState, index: ValidatorIndex) -> Result<Gwei> {
    let total_balance = get_total_active_balance(state)?;
    let effective_balance = state.validator(index)?.effective_balance;
    Ok(base_reward(
        effective_balance,
        integer_squareroot(total_balance),
    ))
}

fn base_reward(effective_balance: Gwei, total_balance_sqrt: Gwei) -> Gwei {
    effective_balance * preset::BASE_REWARD_FACTOR
        / total_balance_sqrt
        / constants::BASE_REWARDS_PER_EPOCH
}

/// [`get_base_reward`] of every validator, by index, for two passes over the
/// registry in all: one per validator would make an epoch transition quadratic
/// in the registry.
fn base_rewards(state: &BeaconState) -> Result<Vec<Gwei>> {
    let total_balance_sqrt = integer_squareroot(get_total_active_balance(state)?);
    Ok(state
        .iter_validators()
        .map(|validator| base_reward(validator.effective_balance, total_balance_sqrt))
        .collect())
}

/// The proposer's cut of an attester's base reward for including its
/// attestation.
pub fn get_proposer_reward(state: &BeaconState, attesting_index: ValidatorIndex) -> Result<Gwei> {
    Ok(get_base_reward(state, attesting_index)? / preset::PROPOSER_REWARD_QUOTIENT)
}

/// Shared accounting for the source, target, and head components of the
/// attestation reward: every eligible validator that cast whichever vote
/// `attestations` names is rewarded, and every eligible validator that did not
/// is penalized one base reward.
///
/// Takes no `config`, unlike its five callers below, because nothing in the
/// shared formula reads one; see the module documentation for why the callers
/// carry it anyway.
///
/// During an inactivity leak, a matching validator is paid its full base
/// reward here rather than the balance-weighted share the non-leaking branch
/// computes, because [`get_inactivity_penalty_deltas`] is about to cancel
/// exactly that much back out; paying it in full first is what makes an
/// optimally participating validator's net reward during a leak come out
/// neutral rather than negative.
pub fn get_attestation_component_deltas(
    state: &BeaconState,
    attestations: &[PendingAttestation],
) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let mut rewards = vec![0; state.validator_count()];
    let mut penalties = vec![0; state.validator_count()];

    let total_balance = get_total_active_balance(state)?;
    let unslashed_attesting_indices = get_unslashed_attesting_indices(state, attestations)?;
    let attesting_balance = get_total_balance(state, &unslashed_attesting_indices)?;
    let base_rewards = base_rewards(state)?;
    let in_leak = is_in_inactivity_leak(state)?;

    for index in get_eligible_validator_indices(state) {
        if unslashed_attesting_indices.binary_search(&index).is_ok() {
            // Factored out of both totals below before the division, to keep
            // the numerator and denominator well clear of `u64::MAX` on a
            // large validator set.
            let increment = preset::EFFECTIVE_BALANCE_INCREMENT;
            if in_leak {
                rewards[index as usize] += base_rewards[index as usize];
            } else {
                let reward_numerator =
                    base_rewards[index as usize] * (attesting_balance / increment);
                rewards[index as usize] += reward_numerator / (total_balance / increment);
            }
        } else {
            penalties[index as usize] += base_rewards[index as usize];
        }
    }
    Ok((rewards, penalties))
}

// ---------------------------------------------------------------------------
// Components of attestation deltas
// ---------------------------------------------------------------------------

/// Attester micro-rewards/penalties for the source-vote component.
pub fn get_source_deltas(state: &BeaconState, _config: &Config) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let matching_source_attestations =
        get_matching_source_attestations(state, get_previous_epoch(state))?;
    get_attestation_component_deltas(state, &matching_source_attestations)
}

/// Attester micro-rewards/penalties for the target-vote component.
pub fn get_target_deltas(state: &BeaconState, _config: &Config) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let matching_target_attestations =
        get_matching_target_attestations(state, get_previous_epoch(state))?;
    get_attestation_component_deltas(state, &matching_target_attestations)
}

/// Attester micro-rewards/penalties for the head-vote component.
pub fn get_head_deltas(state: &BeaconState, _config: &Config) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let matching_head_attestations =
        get_matching_head_attestations(state, get_previous_epoch(state))?;
    get_attestation_component_deltas(state, &matching_head_attestations)
}

/// Proposer and inclusion-delay micro-rewards for each validator.
///
/// Unlike the three components above, there is no penalty side: attesting
/// late only shrinks the reward the attester and its including proposer
/// split, it never costs either of them a balance they would otherwise have
/// kept.
///
/// An attester that matches more than one retained source attestation (by
/// appearing in more than one of them) is paid only once, through whichever
/// reached the chain with the smallest `inclusion_delay`: the proposer who
/// included that one earns the proposer reward, and the attester's own reward
/// divides by that same delay, so being included again later cannot be used to
/// collect a second reward.
pub fn get_inclusion_delay_deltas(
    state: &BeaconState,
    _config: &Config,
) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let mut rewards = vec![0; state.validator_count()];

    let matching_source_attestations =
        get_matching_source_attestations(state, get_previous_epoch(state))?;

    // The earliest inclusion of each attester, found in one walk over the
    // attestations rather than one per attester, where the specification
    // writes it. Of several with the same delay the first in the list wins, as
    // it does in the specification's `min`. Every attestation here belongs to
    // the previous epoch, so one cache serves them all one shuffling.
    let committees = CommitteeCache::default();
    let mut earliest: Vec<Option<&PendingAttestation>> = vec![None; state.validator_count()];
    for attestation in &matching_source_attestations {
        let attesters =
            unslashed_attesting_indices(state, std::slice::from_ref(attestation), &committees)?;
        for index in attesters {
            let earliest = &mut earliest[index as usize];
            if earliest.is_none_or(|other| attestation.inclusion_delay < other.inclusion_delay) {
                *earliest = Some(attestation);
            }
        }
    }

    for (index, base_reward) in base_rewards(state)?.into_iter().enumerate() {
        let Some(attestation) = earliest[index] else {
            continue;
        };
        let proposer_reward = base_reward / preset::PROPOSER_REWARD_QUOTIENT;
        rewards[attestation.proposer_index as usize] += proposer_reward;
        let max_attester_reward = base_reward - proposer_reward;
        rewards[index] += max_attester_reward / attestation.inclusion_delay;
    }

    // No penalties are associated with inclusion delay.
    let penalties = vec![0; state.validator_count()];
    Ok((rewards, penalties))
}

/// Inactivity penalties for each validator; phase0 pays no separate inactivity
/// reward, only a penalty, so the reward side of the pair is always zero.
///
/// Outside a leak this is a no-op: the whole penalty exists to drain balance
/// from validators that are not helping the chain finalize while it is stuck,
/// and there is nothing to drain if it is not stuck. Inside a leak, every
/// eligible validator pays back the base reward
/// [`get_attestation_component_deltas`] already credited it, for a canceling
/// effect on an optimally participating validator, and a validator that also
/// missed the target vote pays an additional penalty that grows with
/// [`get_finality_delay`]: the longer finality stalls, the faster an inactive
/// validator's share of the stake shrinks.
pub fn get_inactivity_penalty_deltas(
    state: &BeaconState,
    _config: &Config,
) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let mut penalties = vec![0; state.validator_count()];

    if is_in_inactivity_leak(state)? {
        let matching_target_attestations =
            get_matching_target_attestations(state, get_previous_epoch(state))?;
        let matching_target_attesting_indices =
            get_unslashed_attesting_indices(state, &matching_target_attestations)?;
        let base_rewards = base_rewards(state)?;

        for index in get_eligible_validator_indices(state) {
            let base_reward = base_rewards[index as usize];
            let proposer_reward = base_reward / preset::PROPOSER_REWARD_QUOTIENT;
            penalties[index as usize] +=
                constants::BASE_REWARDS_PER_EPOCH * base_reward - proposer_reward;

            if matching_target_attesting_indices
                .binary_search(&index)
                .is_err()
            {
                let effective_balance = state.validator(index)?.effective_balance;
                // `get_finality_delay` grows without bound the longer a leak
                // lasts, so this product is checked rather than left to wrap:
                // the specification treats a `uint64` overflow here as an
                // invalid state, not as a penalty that silently wraps small.
                let penalty_numerator = effective_balance
                    .checked_mul(get_finality_delay(state)?)
                    .ok_or(Error::ArithmeticOverflow(
                    "scaling effective balance by the finality delay for the inactivity penalty",
                ))?;
                penalties[index as usize] +=
                    penalty_numerator / preset::inactivity_penalty_quotient();
            }
        }
    }

    // No rewards are associated with inactivity penalties.
    let rewards = vec![0; state.validator_count()];
    Ok((rewards, penalties))
}

// ---------------------------------------------------------------------------
// `get_attestation_deltas`
// ---------------------------------------------------------------------------

/// The combined attestation reward and penalty for each validator: the sum of
/// the source, target, head, and inclusion-delay rewards, and the sum of the
/// source, target, head, and inactivity penalties.
pub fn get_attestation_deltas(
    state: &BeaconState,
    config: &Config,
) -> Result<(Vec<Gwei>, Vec<Gwei>)> {
    let (source_rewards, source_penalties) = get_source_deltas(state, config)?;
    let (target_rewards, target_penalties) = get_target_deltas(state, config)?;
    let (head_rewards, head_penalties) = get_head_deltas(state, config)?;
    let (inclusion_delay_rewards, _) = get_inclusion_delay_deltas(state, config)?;
    let (_, inactivity_penalties) = get_inactivity_penalty_deltas(state, config)?;

    let validator_count = state.validator_count();
    let mut rewards = vec![0; validator_count];
    let mut penalties = vec![0; validator_count];
    for i in 0..validator_count {
        rewards[i] =
            source_rewards[i] + target_rewards[i] + head_rewards[i] + inclusion_delay_rewards[i];
        penalties[i] =
            source_penalties[i] + target_penalties[i] + head_penalties[i] + inactivity_penalties[i];
    }

    Ok((rewards, penalties))
}

/// Applies the epoch's attestation rewards and penalties to every validator's
/// balance.
///
/// Skipped entirely at the genesis epoch: rewards pay for attestations cast in
/// the previous epoch, and genesis has none. Rewards and penalties are two
/// separate saturating steps (see [`apply_balance_deltas`]), not one
/// netted delta, because a penalty floors at zero: netting first
/// would let a reward mask a penalty that should have driven a low balance all
/// the way down.
pub fn process_rewards_and_penalties(state: &mut BeaconState, config: &Config) -> Result<()> {
    if get_current_epoch(state) == constants::GENESIS_EPOCH {
        return Ok(());
    }

    let deltas = [get_attestation_deltas(state, config)?];
    apply_balance_deltas(state, &deltas)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::containers::AttestationData;
    use crate::beacon::containers::phase0::AggregationBits;
    use crate::beacon::helpers::accessors::CommitteeCacheExt;

    #[test]
    fn finality_delay_is_zero_on_a_fresh_state() {
        // `with_validators` positions the state at current epoch 1, previous
        // epoch 0, with the finalized checkpoint left at its default (epoch
        // 0): finality has not fallen behind at all.
        let state = crate::beacon::helpers::test_state::with_validators(4);
        assert_eq!(get_finality_delay(&state).unwrap(), 0);
    }

    #[test]
    fn finality_past_the_previous_epoch_is_an_error_not_a_wrap() {
        // Current epoch 1, previous epoch 0: finalizing epoch 1 would make the
        // delay `0 - 1`, an underflow the specification treats as invalid.
        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        state.finalized_checkpoint_mut().epoch = 1;
        assert!(matches!(
            get_finality_delay(&state),
            Err(Error::ArithmeticOverflow(_))
        ));
        assert!(is_in_inactivity_leak(&state).is_err());
    }

    #[test]
    fn current_finality_is_not_a_leak() {
        let state = crate::beacon::helpers::test_state::with_validators(4);
        assert!(!is_in_inactivity_leak(&state).unwrap());
    }

    #[test]
    fn finality_stalled_past_the_threshold_is_a_leak() {
        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        // The finalized checkpoint stays at its default (epoch 0); pushing the
        // slot far enough ahead pulls the previous epoch more than
        // `MIN_EPOCHS_TO_INACTIVITY_PENALTY` epochs ahead of it.
        *state.slot_mut() =
            preset::slots_per_epoch() * (preset::MIN_EPOCHS_TO_INACTIVITY_PENALTY + 10);
        assert!(is_in_inactivity_leak(&state).unwrap());
    }

    #[test]
    fn every_active_validator_is_eligible() {
        let state = crate::beacon::helpers::test_state::with_validators(6);
        assert_eq!(
            get_eligible_validator_indices(&state),
            (0..6).collect::<Vec<_>>()
        );
    }

    #[test]
    fn process_rewards_and_penalties_is_a_no_op_at_genesis() {
        let config = Config::mainnet();
        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        *state.slot_mut() = 0;
        let balances_before: Vec<Gwei> = state.iter_balances().collect();

        process_rewards_and_penalties(&mut state, &config).unwrap();

        assert_eq!(
            state.iter_balances().collect::<Vec<_>>(),
            balances_before,
            "the genesis epoch has no previous epoch to reward"
        );
    }

    /// [`get_inclusion_delay_deltas`]'s rewards as the specification writes
    /// them: every attester looks through every attestation.
    fn inclusion_delay_rewards_as_specified(state: &BeaconState) -> Vec<Gwei> {
        let attestations =
            get_matching_source_attestations(state, get_previous_epoch(state)).unwrap();
        let attesters: Vec<_> = attestations
            .iter()
            .map(|one| get_unslashed_attesting_indices(state, std::slice::from_ref(one)).unwrap())
            .collect();
        let mut rewards = vec![0; state.validator_count()];
        for index in get_unslashed_attesting_indices(state, &attestations).unwrap() {
            let (attestation, _) = attestations
                .iter()
                .zip(&attesters)
                .filter(|(_, attesters)| attesters.contains(&index))
                .min_by_key(|(attestation, _)| attestation.inclusion_delay)
                .unwrap();
            let proposer_reward = get_proposer_reward(state, index).unwrap();
            rewards[attestation.proposer_index as usize] += proposer_reward;
            let own = get_base_reward(state, index).unwrap() - proposer_reward;
            rewards[index as usize] += own / attestation.inclusion_delay;
        }
        rewards
    }

    /// 256 validators of uneven balances, one in seven slashed, whose previous
    /// epoch is attested to by overlapping halves of each committee, included
    /// at equal and at different delays by different proposers.
    fn state_with_overlapping_attestations() -> BeaconState {
        let mut state = crate::beacon::helpers::test_state::with_validators(256);
        for index in 0..256u64 {
            let validator = state.validator_mut(index).unwrap();
            validator.effective_balance -= (index % 5) * preset::EFFECTIVE_BALANCE_INCREMENT;
            validator.slashed = index % 7 == 0;
        }
        let committees = CommitteeCache::default();
        let mut attestations = Vec::new();
        for slot in 0..preset::slots_per_epoch() {
            let epoch_committees = committees.committees(&state, 0);
            let size = epoch_committees.committee(slot, 0).unwrap().len();
            // The same delay twice, then a shorter one, then a longer one.
            for (n, delay) in [3, 3, 1, 5].into_iter().enumerate() {
                let mut bits = AggregationBits::with_length(size).unwrap();
                for position in (0..size).filter(|position| (position + n) % 3 != 0) {
                    bits.set(position, true).unwrap();
                }
                attestations.push(PendingAttestation {
                    aggregation_bits: bits,
                    data: AttestationData {
                        slot,
                        ..Default::default()
                    },
                    inclusion_delay: delay,
                    proposer_index: slot * 4 + n as u64,
                });
            }
        }
        let BeaconState::Phase0(phase0) = &mut state else {
            unreachable!("with_validators builds a phase0 state")
        };
        phase0.previous_epoch_attestations = attestations.try_into().unwrap();
        state
    }

    #[test]
    fn inclusion_delay_rewards_are_the_specifications() {
        let state = state_with_overlapping_attestations();
        let (rewards, penalties) = get_inclusion_delay_deltas(&state, &Config::mainnet()).unwrap();
        assert_eq!(rewards, inclusion_delay_rewards_as_specified(&state));
        assert!(rewards.iter().any(|reward| *reward > 0));
        assert!(penalties.iter().all(|penalty| *penalty == 0));
    }

    #[test]
    fn base_rewards_are_each_validators_own() {
        let state = state_with_overlapping_attestations();
        let one_by_one: Vec<Gwei> = (0..256)
            .map(|index| get_base_reward(&state, index).unwrap())
            .collect();
        assert_eq!(base_rewards(&state).unwrap(), one_by_one);
        assert_ne!(one_by_one[0], one_by_one[1], "balances differ");
    }
}
