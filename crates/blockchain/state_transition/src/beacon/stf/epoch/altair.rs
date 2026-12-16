//! Altair-specific epoch processing.
//!
//! Altair keeps every phase0 step that does not touch attestation accounting
//! unchanged (registry updates, slashings, the four resets, the historical
//! roots roll-up) and replaces the rest: justification now reads participation
//! flags instead of `PendingAttestation`s, rewards score those same flags
//! instead of replaying attestations, and three steps are new outright:
//! [`process_inactivity_updates`] (the running per-validator score the leak
//! penalty scales from), [`process_participation_flag_updates`] (the rotation
//! that gives the reward accounting its two-epoch window), and
//! [`process_sync_committee_updates`] (rotating in the next sync committee at
//! each period boundary). [`process_epoch`] below is the driver, transcribed
//! from the specification's own list in the order it gives them; that order is
//! load-bearing in the same two places [`super`]'s phase0 driver documents,
//! plus one more altair adds: [`process_inactivity_updates`] must run before
//! [`process_rewards_and_penalties`], since the inactivity penalty scales by
//! the score the former just updated, not by whatever it held a step earlier.

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{BeaconState, EpochParticipation};
use crate::beacon::error::{Error, Result};
use crate::beacon::helpers::accessors::get_current_epoch;
use crate::beacon::helpers::altair::get_next_sync_committee;
use crate::beacon::helpers::finality::is_in_inactivity_leak;
use crate::beacon::helpers::math::saturating_sub;
use crate::beacon::helpers::participation::{
    EpochFlags, EpochSummary, ParticipationTotals, RewardContext,
};
use crate::beacon::preset;
use crate::beacon::primitives::{Gwei, ValidatorIndex};

use super::justification::weigh_justification_and_finalization;

/// Runs every altair epoch-boundary step, in the specification's order.
///
/// Delegates every step the specification does not modify in altair
/// (registry updates, slashings, the four resets, the historical roots
/// update) to the fork-shared functions in [`super`], and substitutes
/// altair's own version of the rest.
pub fn process_epoch(state: &mut BeaconState, config: &Config) -> Result<()> {
    process_participation_steps(state, config)?;
    super::registry::process_registry_updates(state, config)?;
    super::registry::process_slashings(state, config)?;
    super::process_eth1_data_reset(state)?;
    super::process_effective_balance_updates(state)?;
    super::process_slashings_reset(state)?;
    super::process_randao_mixes_reset(state)?;
    super::process_historical_roots_update(state)?;
    process_participation_flag_updates(state)?;
    process_sync_committee_updates(state)?;
    Ok(())
}

/// Updates justification and finality from how much active balance cast a
/// timely, correct target vote for the previous and current epoch.
///
/// The only difference from phase0's version: the two target balances come
/// from [`get_unslashed_participating_indices`] over the epoch's participation
/// flags rather than from matching stored `PendingAttestation`s against the
/// block root history. Once those two balances are in hand, the actual
/// bitfield and finality bookkeeping is identical, so this hands off to
/// [`weigh_justification_and_finalization`], the same function phase0 calls.
pub fn process_justification_and_finalization(state: &mut BeaconState) -> Result<()> {
    // Initial FFG checkpoint values have a `0x00` stub for `root`. Skip FFG
    // updates in the first two epochs to avoid corner cases that might result
    // in modifying this stub.
    if get_current_epoch(state) <= constants::GENESIS_EPOCH + 1 {
        return Ok(());
    }

    let totals = ParticipationTotals::compute(state)?;
    weigh_with_totals(state, &totals)
}

/// Feeds `totals` to [`weigh_justification_and_finalization`].
pub(super) fn weigh_with_totals(
    state: &mut BeaconState,
    totals: &ParticipationTotals,
) -> Result<()> {
    weigh_justification_and_finalization(
        state,
        totals.total_active_balance,
        totals.previous_epoch_flags[constants::TIMELY_TARGET_FLAG_INDEX],
        totals.current_epoch_target,
    )
}

// spec-ref: altair/beacon-chain.md#process_inactivity_updates
/// Updates every eligible validator's inactivity score from its previous
/// epoch's timely-target participation.
///
/// The score is a validator's own running memory of missed target votes: it
/// rises by [`Config::inactivity_score_bias`] for an epoch it misses, and
/// falls back down (by one for participating, and by
/// [`Config::inactivity_score_recovery_rate`] more whenever the chain is not
/// leaking) the moment it returns. That per-validator memory is what makes
/// [`crate::beacon::helpers::altair::get_inactivity_penalty_deltas`]'s leak penalty
/// proportional to an individual's own record of absence rather than to a
/// single chain-wide severity shared by everyone: two validators who have been
/// offline for different lengths of time pay different penalties even if the
/// leak itself is the same age for both.
///
/// Skipped at the genesis epoch, since the score update reads the previous
/// epoch's participation and genesis has none.
///
/// Shared by every fork from altair on, gloas included: reading
/// [`crate::beacon::containers::BeaconState::inactivity_score_mut`] rather than
/// [`crate::beacon::containers::BeaconState::altair_validator_lists_mut`] is what
/// makes that so, since this only ever writes a score in place and never
/// grows or replaces the list, and that narrower accessor extends to a gloas
/// state's progressive `inactivity_scores` where the wider one cannot (see
/// its own doc).
pub fn process_inactivity_updates(state: &mut BeaconState, config: &Config) -> Result<()> {
    if get_current_epoch(state) == constants::GENESIS_EPOCH {
        return Ok(());
    }

    let summary = EpochSummary::build(state, false)?;
    update_inactivity_scores(state, config, &summary)
}

/// Step 2 over an already-built summary.
///
/// The leak flag is read here, so a driver must call this after step 1.
fn update_inactivity_scores(
    state: &mut BeaconState,
    config: &Config,
    summary: &EpochSummary,
) -> Result<()> {
    let leaking = is_in_inactivity_leak(state)?;

    // Decided over an in-order walk of the scores and written afterwards: a
    // tree-backed list is read with an iterator (one descent per element would
    // dominate), and only a score that changes is written, since outside a
    // leak almost every score stays zero and a write of an equal value would
    // still unshare its leaf from the parent state's.
    let changes = {
        let (_, _, inactivity_scores) = state.altair_validator_lists()?;
        let score_count = inactivity_scores.len();
        let mut score_iter = inactivity_scores.iter();
        let mut changes: Vec<(usize, u64)> = Vec::new();
        for (index, (flags, _)) in summary.iter().enumerate() {
            // Advanced for ineligible validators too, to stay in step with `index`;
            // a score list shorter than the registry is an error only at the first
            // eligible validator without one.
            let score = score_iter.next().copied();
            if !flags.is_eligible() {
                continue;
            }
            let score = score.ok_or(Error::IndexOutOfBounds {
                index,
                len: score_count,
            })?;

            let updated = next_inactivity_score(score, flags, leaking, config)?;
            if updated != score {
                changes.push((index, updated));
            }
        }
        changes
    };

    for (index, updated) in changes {
        *state.inactivity_score_mut(index)? = updated;
    }
    Ok(())
}

/// One eligible validator's post-step-2 inactivity score.
///
/// Shared by the standalone step, the electra single pass and
/// [`crate::beacon::rewards`], so all apply the same rule and raise the same
/// overflow error. `leaking` must be read
/// after justification.
pub(crate) fn next_inactivity_score(
    score: u64,
    flags: EpochFlags,
    leaking: bool,
    config: &Config,
) -> Result<u64> {
    let mut updated = score;
    if flags.participated(constants::TIMELY_TARGET_FLAG_INDEX) {
        // `x -= min(1, x)`, written with `saturating_sub` so a
        // already-zero score cannot underflow.
        updated = saturating_sub(updated, 1);
    } else {
        // The specification treats a `uint64` overflow here as an invalid
        // state rather than a wrapped one, so this is checked rather than
        // left to release-mode wrapping.
        updated =
            updated
                .checked_add(config.inactivity_score_bias)
                .ok_or(Error::ArithmeticOverflow(
                    "inactivity_scores[index] + INACTIVITY_SCORE_BIAS",
                ))?;
    }
    if !leaking {
        updated = saturating_sub(updated, config.inactivity_score_recovery_rate);
    }
    Ok(updated)
}

/// Applies the epoch's flag-index and inactivity deltas to every validator's
/// balance.
///
/// Altair's version of this step: phase0 sums four attestation-shaped delta
/// functions (source, target, head, inclusion delay) plus one inactivity
/// penalty; altair instead sums one delta per participation flag (weighted by
/// [`constants::PARTICIPATION_FLAG_WEIGHTS`]) plus the same kind of inactivity
/// penalty, computed from [`crate::beacon::helpers::altair::get_inactivity_penalty_deltas`]
/// against the scores [`process_inactivity_updates`] just brought up to date.
/// Rewards and penalties are applied as separate saturating steps, in spec
/// order (see [`crate::beacon::helpers::mutators::apply_balance_deltas`]), not as one netted delta: that is
/// unchanged from phase0, and for the same reason: a penalty floors at zero,
/// so netting first would let a reward mask a penalty that should have driven
/// a low balance all the way down.
///
/// Skipped entirely at the genesis epoch: rewards pay for participation
/// recorded during the previous epoch, and genesis has none.
pub fn process_rewards_and_penalties(state: &mut BeaconState, config: &Config) -> Result<()> {
    if get_current_epoch(state) == constants::GENESIS_EPOCH {
        return Ok(());
    }

    let summary = EpochSummary::build(state, false)?;
    let context = RewardContext::new(state, summary.totals())?;
    apply_rewards_and_penalties(state, config, &summary, &context)
}

/// Step 3 over an already-built summary and reward context.
///
/// Reads the scores step 2 wrote, so a driver must call this after it. The new
/// balances are decided over one sequential walk and only the ones that
/// changed are written back, so an ineligible validator's leaf in the balances
/// tree stays shared with the parent state.
fn apply_rewards_and_penalties(
    state: &mut BeaconState,
    config: &Config,
    summary: &EpochSummary,
    context: &RewardContext,
) -> Result<()> {
    let (_, _, inactivity_scores) = state.altair_validator_lists()?;

    let mut balance_iter = state.iter_balances();
    let balance_count = balance_iter.len();
    let mut changes: Vec<(usize, Gwei)> = Vec::new();
    for (index, (flags, effective_balance)) in summary.iter().enumerate() {
        let balance = balance_iter.next();
        if !flags.is_eligible() {
            continue;
        }
        let deltas = context.deltas(
            flags,
            effective_balance,
            || {
                inactivity_scores
                    .get(index)
                    .copied()
                    .ok_or(Error::IndexOutOfBounds {
                        index,
                        len: inactivity_scores.len(),
                    })
            },
            config,
        )?;
        // A validator without a balance is only reported once every delta has
        // been computed, the order the specification's two phases fail in.
        if let Some(balance) = balance {
            let updated = deltas.apply(balance);
            if updated != balance {
                changes.push((index, updated));
            }
        }
    }
    if balance_count < summary.len() {
        // The specification touches every validator's balance, so a short list
        // fails at its first missing entry.
        return Err(Error::UnknownValidator(balance_count as ValidatorIndex));
    }

    // The iterator is opaque, so its borrow of `state` lasts until it drops.
    drop(balance_iter);
    // The changes are in index order, so one cursor pass applies them: nothing
    // is buffered per change, and the leaves it does not touch keep their hash.
    let mut changes = changes.into_iter().peekable();
    state.try_update_balances(|balance| {
        if let Some(&(index, updated)) = changes.peek()
            && index == balance.index()
        {
            balance.set(updated);
            changes.next();
        }
        Ok::<(), Error>(())
    })
}

/// Steps 1-3 of every altair-through-fulu epoch, over one registry scan.
///
/// The three steps are separate public functions for the fixtures, each
/// paying its own scan; the drivers call this instead so the scan, and the
/// summary it builds, is paid once. Same order and skip rules as running them
/// one after another: justification is skipped through the first two epochs,
/// the other two only at genesis, and the reward context is built after
/// justification because the leak flag reads the finalized checkpoint it may
/// have moved.
///
/// In debug builds, with a registry small enough to afford it, the
/// specification-shaped steps run on a clone and the outcomes are asserted
/// equal (`release-fast` keeps debug assertions, so every fixture checks it).
pub(super) fn process_participation_steps(state: &mut BeaconState, config: &Config) -> Result<()> {
    #[cfg(debug_assertions)]
    {
        /// Registries above this size skip the check: the reference is the
        /// slow path this replaces.
        const CHECK_LIMIT: usize = 4096;
        if state.validator_count() <= CHECK_LIMIT {
            let mut expected = state.clone();
            let expected_result =
                super::altair_reference::process_participation_steps(&mut expected, config);
            let result = run_participation_steps(state, config);
            assert_eq!(
                result.is_ok(),
                expected_result.is_ok(),
                "participation steps disagree with the reference: {result:?} vs {expected_result:?}"
            );
            if result.is_ok() {
                assert_participation_outcome_matches(state, &expected);
            }
            return result;
        }
    }
    run_participation_steps(state, config)
}

fn run_participation_steps(state: &mut BeaconState, config: &Config) -> Result<()> {
    let current_epoch = get_current_epoch(state);
    if current_epoch == constants::GENESIS_EPOCH {
        return Ok(());
    }

    let justifies = current_epoch > constants::GENESIS_EPOCH + 1;
    let summary = EpochSummary::build(state, justifies)?;
    if justifies {
        weigh_with_totals(state, summary.totals())?;
    }
    update_inactivity_scores(state, config, &summary)?;
    let context = RewardContext::new(state, summary.totals())?;
    apply_rewards_and_penalties(state, config, &summary, &context)
}

/// Asserts everything steps 1-3 write is identical between `state` and the
/// reference's `expected`.
#[cfg(debug_assertions)]
fn assert_participation_outcome_matches(state: &BeaconState, expected: &BeaconState) {
    assert!(
        state.iter_balances().eq(expected.iter_balances()),
        "balances"
    );
    let (_, _, scores) = state.altair_validator_lists().expect("altair lists");
    let (_, _, expected_scores) = expected.altair_validator_lists().expect("altair lists");
    assert_eq!(scores, expected_scores, "inactivity scores");
    assert_eq!(
        state.justification_bits(),
        expected.justification_bits(),
        "justification bits"
    );
    assert_eq!(
        state.previous_justified_checkpoint(),
        expected.previous_justified_checkpoint(),
        "previous justified checkpoint"
    );
    assert_eq!(
        state.current_justified_checkpoint(),
        expected.current_justified_checkpoint(),
        "current justified checkpoint"
    );
    assert_eq!(
        state.finalized_checkpoint(),
        expected.finalized_checkpoint(),
        "finalized checkpoint"
    );
}

/// Rotates the current epoch's participation flags into the previous slot and
/// installs a fresh, all-zero current list.
///
/// This is what gives the reward accounting a two-epoch window without
/// storing whole attestations the way phase0 does: a flag set at processing
/// time survives exactly one more epoch boundary (as
/// `previous_epoch_participation`, read by the next epoch's rewards and
/// justification) and then this drops it, so the state never holds more than
/// two epochs of participation regardless of how long the chain runs.
///
/// The fresh current list is sized to the validator registry, not left empty:
/// every validator (including one that just activated) needs a flag slot from
/// the moment it can be attested for, and `process_attestation` (not
/// implemented in this file) indexes into it directly rather than appending.
pub fn process_participation_flag_updates(state: &mut BeaconState) -> Result<()> {
    let validator_count = state.validator_count();
    let (previous_epoch_participation, current_epoch_participation, _) =
        state.altair_validator_lists_mut()?;

    *previous_epoch_participation = core::mem::take(current_epoch_participation);
    // `repeat` rather than a zeroed `Vec`: the `Vec` builds hundreds of
    // separate leaves that the next state root then hashes one by one, while
    // `repeat` shares one zero leaf and its cached hash among all of them.
    *current_epoch_participation = EpochParticipation::repeat(0, validator_count)?;

    Ok(())
}

// spec-ref: altair/beacon-chain.md#process_sync_committee_updates
/// Rotates in the next sync committee at each sync committee period boundary.
///
/// Only fires once every [`preset::EPOCHS_PER_SYNC_COMMITTEE_PERIOD`] epochs;
/// every other epoch this is a no-op, since `current_sync_committee` and
/// `next_sync_committee` are otherwise left exactly as they were. Computing
/// the new `next_sync_committee` before touching either field (rather than
/// computing it after `current_sync_committee` has already been overwritten)
/// matters because [`get_next_sync_committee`] reads the validator registry,
/// not either committee field, so the order is safe either way for
/// correctness; it is still done first here so the fallible call happens
/// before any mutation, leaving the state untouched if it errors.
pub fn process_sync_committee_updates(state: &mut BeaconState) -> Result<()> {
    let next_epoch = get_current_epoch(state) + 1;
    if next_epoch.is_multiple_of(preset::epochs_per_sync_committee_period()) {
        let next_committee = get_next_sync_committee(state)?;
        let (current_sync_committee, next_sync_committee) = state.sync_committees_mut()?;
        *current_sync_committee = core::mem::replace(next_sync_committee, next_committee);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::fork::ForkName;
    use crate::beacon::helpers::altair::add_flag;
    use crate::beacon::primitives::{BlsPubkey, Gwei};

    /// A deterministic but genuinely valid BLS public key for validator
    /// `index`.
    ///
    /// [`process_sync_committee_updates`] aggregates every validator's pubkey
    /// through [`get_next_sync_committee`], and a zero pubkey is not a curve
    /// point, so an all-default validator would make that aggregation fail
    /// rather than exercise the rotation this module is testing.
    fn pubkey_for(index: usize) -> BlsPubkey {
        let mut ikm = [0u8; 32];
        ikm[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        let secret = blst::min_pk::SecretKey::key_gen(&ikm, &[])
            .expect("32 bytes of input material is enough for key generation");
        BlsPubkey(secret.sk_to_pk().to_bytes())
    }

    /// An altair state with `count` fully active, full-balance validators,
    /// positioned one epoch in, the same way
    /// `crate::beacon::helpers::test_state::with_validators` positions its phase0
    /// state.
    ///
    /// Built on the shared fork-parameterised builder (see
    /// [`crate::beacon::helpers::test_state::with_validators_at`]) and then given
    /// real, distinguishable BLS pubkeys: [`process_sync_committee_updates`]
    /// aggregates every validator's pubkey through
    /// [`get_next_sync_committee`], and the shared builder's all-default
    /// pubkey is not a curve point, which would make that aggregation fail
    /// rather than exercise the rotation this module is testing.
    fn altair_state_with_validators(count: usize) -> BeaconState {
        let mut state =
            crate::beacon::helpers::test_state::with_validators_at(ForkName::Altair, count);
        for index in 0..count as ValidatorIndex {
            state.validator_mut(index).unwrap().pubkey = pubkey_for(index as usize);
        }
        state
    }

    // -----------------------------------------------------------------------
    // process_justification_and_finalization
    // -----------------------------------------------------------------------

    #[test]
    fn justification_near_genesis_is_a_no_op() {
        // Positioned at current epoch 1, still within the `GENESIS_EPOCH + 1`
        // guard.
        let mut state = altair_state_with_validators(4);
        let before = state.clone();

        process_justification_and_finalization(&mut state).unwrap();

        assert_eq!(state.justification_bits(), before.justification_bits());
        assert_eq!(
            state.current_justified_checkpoint(),
            before.current_justified_checkpoint()
        );
    }

    #[test]
    fn justification_reads_target_balance_from_participation_flags() {
        let mut state = altair_state_with_validators(4);
        *state.slot_mut() = preset::slots_per_epoch() * 2; // current epoch 2, previous epoch 1

        // Every validator cast a timely, correct target vote last epoch, but
        // none has yet this epoch: only the previous epoch should justify.
        {
            let (previous_epoch_participation, _, _) = state.altair_validator_lists_mut().unwrap();
            for index in 0..previous_epoch_participation.len() {
                let flags = &mut previous_epoch_participation[index];
                *flags = add_flag(*flags, constants::TIMELY_TARGET_FLAG_INDEX);
            }
        }

        process_justification_and_finalization(&mut state).unwrap();

        let bits = state.justification_bits();
        assert_eq!(bits.get(0), Some(false), "current epoch did not justify");
        assert_eq!(bits.get(1), Some(true), "previous epoch justified");
        assert_eq!(state.current_justified_checkpoint().epoch, 1);
    }

    // -----------------------------------------------------------------------
    // process_inactivity_updates
    // -----------------------------------------------------------------------

    #[test]
    fn inactivity_updates_are_a_no_op_at_genesis() {
        let mut state = altair_state_with_validators(4);
        *state.slot_mut() = 0;
        // Owned, not `.clone()`: `altair_validator_lists` now hands back a
        // slice borrowed from `state`, and `<&[u64]>::clone()` would just
        // copy the reference, not the contents, which could not outlive the
        // `&mut state` call below anyway.
        let (_, _, scores) = state.altair_validator_lists().unwrap();
        let before = scores.to_vec();

        process_inactivity_updates(&mut state, &Config::mainnet()).unwrap();

        let (_, _, scores) = state.altair_validator_lists().unwrap();
        assert_eq!(scores.to_vec(), before);
    }

    #[test]
    fn inactivity_updates_diverge_by_participation_during_a_leak() {
        let config = Config::mainnet();
        let mut state = altair_state_with_validators(4);
        // Push the previous epoch far enough past the (still-genesis)
        // finalized checkpoint to be a leak, matching how
        // `rewards.rs`'s `finality_stalled_past_the_threshold_is_a_leak` test
        // forces the same condition.
        *state.slot_mut() =
            preset::slots_per_epoch() * (preset::MIN_EPOCHS_TO_INACTIVITY_PENALTY + 10);

        {
            let (previous_epoch_participation, _, inactivity_scores) =
                state.altair_validator_lists_mut().unwrap();
            inactivity_scores[0] = 10;
            inactivity_scores[1] = 10;
            // Validator 0 participated last epoch; validator 1 did not.
            previous_epoch_participation[0] = add_flag(0, constants::TIMELY_TARGET_FLAG_INDEX);
        }

        process_inactivity_updates(&mut state, &config).unwrap();

        let (_, _, scores) = state.altair_validator_lists().unwrap();
        // Participating: score falls by one; during a leak nothing recovers
        // it further.
        assert_eq!(scores[0], 9);
        // Not participating: score rises by the configured bias.
        assert_eq!(scores[1], 10 + config.inactivity_score_bias);
    }

    #[test]
    fn inactivity_updates_recover_fully_outside_a_leak() {
        let config = Config::mainnet();
        let mut state = altair_state_with_validators(4);
        // The default position (current epoch 1, finalized checkpoint at
        // epoch 0) is not a leak: `get_finality_delay` is zero.

        {
            let (previous_epoch_participation, _, inactivity_scores) =
                state.altair_validator_lists_mut().unwrap();
            inactivity_scores[0] = 5;
            previous_epoch_participation[0] = add_flag(0, constants::TIMELY_TARGET_FLAG_INDEX);
        }

        process_inactivity_updates(&mut state, &config).unwrap();

        // One point off for participating, then the whole remainder recovers
        // because the recovery rate outpaces a score this small.
        let (_, _, scores) = state.altair_validator_lists().unwrap();
        assert_eq!(scores[0], 0);
    }

    /// Outside a leak a missed epoch adds the bias and recovery takes it back
    /// to zero, so every score ends where it started. The pass must then
    /// leave the list untouched, not just equal: a write of an equal value
    /// would still unshare the tree from the parent state's.
    #[test]
    fn inactivity_updates_that_change_nothing_leave_the_tree_shared() {
        let mut state = altair_state_with_validators(4);
        state.apply_pending_mutations();
        let before_state = state.clone();
        let (_, _, before) = before_state.altair_validator_lists().unwrap();

        process_inactivity_updates(&mut state, &Config::mainnet()).unwrap();

        let (_, _, scores) = state.altair_validator_lists().unwrap();
        assert!(!scores.has_pending_updates(), "no write was buffered");
        assert!(scores.ptr_eq(&before));
        assert_eq!(scores.to_vec(), vec![0; 4]);
    }

    #[test]
    fn inactivity_updates_buffer_only_the_scores_that_change() {
        let mut state = altair_state_with_validators(4);
        {
            let (previous_epoch_participation, _, scores) =
                state.altair_validator_lists_mut().unwrap();
            scores[2] = 3;
            // Validator 2 participates, so its score falls to zero; the rest
            // stay at zero.
            previous_epoch_participation[2] = add_flag(0, constants::TIMELY_TARGET_FLAG_INDEX);
        }
        state.apply_pending_mutations();

        process_inactivity_updates(&mut state, &Config::mainnet()).unwrap();

        let (_, _, scores) = state.altair_validator_lists().unwrap();
        assert!(scores.has_pending_updates());
        assert_eq!(scores.to_vec(), vec![0; 4]);
    }

    #[test]
    fn inactivity_updates_still_reject_an_overflowing_score() {
        let mut state = altair_state_with_validators(4);
        {
            let (_, _, scores) = state.altair_validator_lists_mut().unwrap();
            scores[1] = u64::MAX;
        }

        let result = process_inactivity_updates(&mut state, &Config::mainnet());

        assert!(matches!(result, Err(Error::ArithmeticOverflow(_))));
    }

    // -----------------------------------------------------------------------
    // process_rewards_and_penalties
    // -----------------------------------------------------------------------

    #[test]
    fn rewards_and_penalties_are_a_no_op_at_genesis() {
        let config = Config::mainnet();
        let mut state = altair_state_with_validators(4);
        *state.slot_mut() = 0;
        let balances_before: Vec<Gwei> = state.iter_balances().collect();

        process_rewards_and_penalties(&mut state, &config).unwrap();

        assert_eq!(
            state.iter_balances().collect::<Vec<_>>(),
            balances_before,
            "the genesis epoch has no previous epoch to reward"
        );
    }

    // -----------------------------------------------------------------------
    // process_participation_flag_updates
    // -----------------------------------------------------------------------

    #[test]
    fn participation_flag_updates_rotate_current_into_previous_and_reset_current() {
        let mut state = altair_state_with_validators(4);
        let current_before = {
            let (_, current_epoch_participation, _) = state.altair_validator_lists_mut().unwrap();
            current_epoch_participation[0] = add_flag(0, constants::TIMELY_SOURCE_FLAG_INDEX);
            current_epoch_participation[1] = add_flag(0, constants::TIMELY_HEAD_FLAG_INDEX);
            current_epoch_participation.to_vec()
        };

        process_participation_flag_updates(&mut state).unwrap();

        let (previous_epoch_participation, current_epoch_participation, _) =
            state.altair_validator_lists().unwrap();
        assert_eq!(previous_epoch_participation.to_vec(), current_before);
        assert_eq!(current_epoch_participation.len(), 4);
        assert!(
            current_epoch_participation.iter().all(|&flags| flags == 0),
            "the fresh current list must start all-zero"
        );
    }

    // -----------------------------------------------------------------------
    // process_sync_committee_updates
    // -----------------------------------------------------------------------

    #[test]
    fn sync_committee_updates_are_a_no_op_off_the_period_boundary() {
        // Current epoch 1: `next_epoch` (2) is not a multiple of
        // `EPOCHS_PER_SYNC_COMMITTEE_PERIOD` on either preset.
        let mut state = altair_state_with_validators(4);
        let (before_current, before_next) = {
            let (current, next) = state.sync_committees().unwrap();
            (current.clone(), next.clone())
        };

        process_sync_committee_updates(&mut state).unwrap();

        let (current, next) = state.sync_committees().unwrap();
        assert_eq!(*current, before_current);
        assert_eq!(*next, before_next);
    }

    #[test]
    fn sync_committee_updates_rotate_at_the_period_boundary() {
        let mut state = altair_state_with_validators(4);
        // One epoch before a period boundary, so `next_epoch` lands exactly on
        // it.
        *state.slot_mut() =
            preset::slots_per_epoch() * (preset::epochs_per_sync_committee_period() - 1);

        let old_next = state.sync_committees().unwrap().1.clone();
        let expected_next = get_next_sync_committee(&state).unwrap();

        process_sync_committee_updates(&mut state).unwrap();

        let (current, next) = state.sync_committees().unwrap();
        assert_eq!(
            *current, old_next,
            "the old next committee takes over as current"
        );
        assert_eq!(
            *next, expected_next,
            "a freshly drawn committee takes the next slot"
        );
    }
}
