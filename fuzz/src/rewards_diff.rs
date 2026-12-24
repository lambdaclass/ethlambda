//! Differential fuzzing: the Beacon API's reward accounting against the
//! reference `ethlambda-state-transition` checks its own tests with
//! ([`reference`]), and both against the balances the state transition leaves.
//!
//! The first byte's low bit picks the part:
//!
//! - An epoch. A fuzzed state at the last slot of an epoch, of any fork phase0
//!   to heze: validators that are not active yet, exited, slashed or
//!   withdrawable, effective balances of any number of increments and some of
//!   a fraction of one, inactivity scores near zero and far from it, every
//!   combination of votes, and finality on either side of the inactivity
//!   leak, which the epoch's own justification can end. Each validator's
//!   components, and phase0's inclusion rewards of each proposer, have to be
//!   the reference's, from the state as it is and from one the epoch's steps
//!   ahead of rewards have already run on. Then the epoch transition has to
//!   move every balance by exactly that much.
//! - A block. A fuzzed altair to heze block, some of them the first of their
//!   fork, with votes late and early, wrong and repeated, double proposals,
//!   double votes that overlap, and a sync committee whose members hold
//!   several seats and sign from some of them. What its proposer and its sync
//!   committee earned has to be the reference's, and every unslashed
//!   validator's balance has to move by exactly that much. A phase0 block is
//!   refused by name.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use ethlambda_state_transition::beacon::block_production::advance_to_slot;
use ethlambda_state_transition::beacon::helpers::accessors::{
    PubkeyIndexCache, get_beacon_committee, get_beacon_proposer_index, get_block_root,
    get_block_root_at_slot, get_committee_count_per_slot,
};
use ethlambda_state_transition::beacon::helpers::finality::get_eligible_validator_indices;
use ethlambda_state_transition::beacon::helpers::fulu::initialize_proposer_lookahead;
use ethlambda_state_transition::beacon::helpers::test_state::{
    with_signing_validators_at, with_validators_at,
};
use ethlambda_state_transition::beacon::rewards::reference::{
    self, ETH, HEAD, Operations, SOURCE, TARGET, Vote,
};
use ethlambda_state_transition::beacon::rewards::{
    AttestationReward, AttestationRewardComponents, EpochRewardSnapshot, RewardsError,
    SyncCommitteeReward, compute_attestation_rewards_from_accounting_state,
    compute_attestation_rewards_from_pre_epoch_state, compute_block_rewards,
    compute_sync_committee_rewards,
};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::constants;
use ethlambda_types::beacon::containers::phase0::{self, PendingAttestation};
use ethlambda_types::beacon::containers::shared::{AttestationData, Checkpoint};
use ethlambda_types::beacon::containers::{BeaconState, SignedBeaconBlock};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{BlsSignature, Epoch, Root, Slot, ValidatorIndex};

use crate::Outcome;
use crate::input::Input;

/// The forks with reward accounting: every beacon fork but PQ, whose epochs
/// and blocks the node refuses to account for and [`reference`] does not
/// model.
const FORKS: [ForkName; 9] = [
    ForkName::Phase0,
    ForkName::Altair,
    ForkName::Bellatrix,
    ForkName::Capella,
    ForkName::Deneb,
    ForkName::Electra,
    ForkName::Fulu,
    ForkName::Gloas,
    ForkName::Heze,
];

pub fn fuzz_rewards_diff(data: &[u8]) -> Outcome {
    crate::select_preset();
    let mut input = Input::new(data);
    let fork = FORKS[input.below(FORKS.len() as u64) as usize];
    if input.bool() {
        block_rewards(&mut input, fork)
    } else {
        epoch_rewards(&mut input, fork)
    }
}

/// A network that has been on `fork` since genesis, or from `epoch` on, and
/// schedules nothing after it.
fn config_from(fork: ForkName, epoch: Epoch) -> Config {
    ForkName::ALL
        .into_iter()
        .fold(Config::minimal(), |config, scheduled| {
            let epoch = match scheduled.cmp(&fork) {
                std::cmp::Ordering::Less => 0,
                std::cmp::Ordering::Equal => epoch,
                std::cmp::Ordering::Greater => u64::MAX,
            };
            config.with_fork_epoch(scheduled, epoch)
        })
}

/// The largest effective balance a validator can have in `fork`, in
/// increments.
fn max_increments(fork: ForkName) -> u64 {
    if fork >= ForkName::Electra { 2048 } else { 32 }
}

/// An effective balance: usually 32 increments or what a fuzzed count of them
/// makes, sometimes one that is not a whole number of them.
fn fuzzed_effective_balance(input: &mut Input, fork: ForkName) -> u64 {
    let increments = match input.below(4) {
        0 => 32,
        1 => input.below(33),
        _ => input.below(max_increments(fork) + 1),
    };
    let fraction = if input.chance(5) { ETH / 2 } else { 0 };
    increments * ETH + fraction
}

/// Validators that are in good standing whatever the input. Proposers, sync
/// committees and gloas's payload timeliness committees are drawn by balance
/// from validators that have to exist, the last of them from the committees of
/// each of the minimal preset's eight slots.
const SOUND: u64 = 8;

// ---------------------------------------------------------------------------
// Epochs
// ---------------------------------------------------------------------------

/// An epoch whose transition starts a sync committee period needs the
/// validators' real keys, which these states do not have.
fn fuzzed_epoch(input: &mut Input) -> Epoch {
    let period = preset::epochs_per_sync_committee_period();
    let epoch = 1 + input.below(2 * period - 2);
    if (epoch + 1).is_multiple_of(period) {
        epoch + 1
    } else {
        epoch
    }
}

fn epoch_rewards(input: &mut Input, fork: ForkName) -> Outcome {
    let config = config_from(fork, 0);
    let current = fuzzed_epoch(input);
    let state = accounting_state(input, fork, current);
    let name = format!("{fork}, epoch {current}");

    let mut settled = state.clone();
    let expected = reference::settle_epoch(&mut settled, &config)
        .and_then(|()| reference::attestation_rewards(&settled, &config));
    let snapshot = compute_attestation_rewards_from_accounting_state(&state, &config);
    let (components, proposers) = match (&expected, &snapshot) {
        (Ok(expected), Ok(_)) => expected,
        (Err(_), Err(_)) => return Outcome::Shallow,
        (Ok(_), Err(err)) => panic!("{name}: refused an epoch the reference accounts for: {err}"),
        (Err(err), Ok(_)) => panic!("{name}: accounted for an epoch the reference refuses: {err}"),
    };
    let snapshot = snapshot.expect("checked above");
    let from_settled = compute_attestation_rewards_from_pre_epoch_state(&settled, &config)
        .expect("the settled state is the accounting state's own");
    for snapshot in [&snapshot, &from_settled] {
        check_snapshot(&name, snapshot, &state, components, current - 1);
        let proposers: Vec<_> = proposers
            .iter()
            .map(|(&index, &gwei)| (index, gwei))
            .collect();
        assert_eq!(
            snapshot.proposer_inclusion_rewards(),
            proposers,
            "{name}: the proposers' inclusion rewards"
        );
    }
    if fork != ForkName::Phase0 {
        check_ideal_rewards(&name, &snapshot, &settled, components);
    }

    let next = advance_to_slot(&state, state.slot() + 1, &config)
        .expect("the epoch transition runs on a state its rewards can be computed for");
    for (index, reward) in (0..).zip(components) {
        let parts = [
            reward.source,
            reward.target,
            reward.head,
            reward.inclusion_delay.unwrap_or(0),
            reward.inactivity,
            proposers.get(&index).copied().unwrap_or(0) as i64,
        ];
        let penalties: i64 = parts.iter().filter(|part| **part < 0).sum();
        let before = state.balance(index).expect("a validator of the registry") as i64;
        // A balance that runs out stops at zero, wherever in the epoch it does.
        if before + penalties < 0 {
            continue;
        }
        let after = next.balance(index).expect("a validator of the registry") as i64;
        assert_eq!(
            after - before,
            parts.iter().sum::<i64>(),
            "{name}: validator {index}'s balance"
        );
    }
    Outcome::Deep
}

/// Every validator's rewards in `snapshot` against the reference's.
fn check_snapshot(
    name: &str,
    snapshot: &EpochRewardSnapshot,
    state: &BeaconState,
    components: &[AttestationRewardComponents],
    epoch: Epoch,
) {
    assert_eq!(snapshot.epoch(), epoch, "{name}: the rewarded epoch");
    assert_eq!(snapshot.validator_count(), components.len(), "{name}");
    for (validator_index, &components) in (0..).zip(components) {
        assert_eq!(
            snapshot.reward(validator_index),
            Some(AttestationReward {
                validator_index,
                components
            }),
            "{name}"
        );
    }
    assert_eq!(snapshot.reward(components.len() as u64), None, "{name}");
    let eligible: Vec<ValidatorIndex> = snapshot
        .rewards()
        .map(|reward| {
            assert_eq!(
                snapshot.reward(reward.validator_index),
                Some(reward),
                "{name}"
            );
            reward.validator_index
        })
        .collect();
    assert_eq!(
        eligible,
        get_eligible_validator_indices(state),
        "{name}: the eligible validators"
    );
}

/// From altair on, a validator whose three votes counted got the ideal rewards
/// of its balance, whatever became of everyone else.
fn check_ideal_rewards(
    name: &str,
    snapshot: &EpochRewardSnapshot,
    settled: &BeaconState,
    components: &[AttestationRewardComponents],
) {
    let ideal: Vec<_> = snapshot.ideal_rewards().collect();
    let increments = max_increments(settled.fork_name());
    assert_eq!(ideal.len() as u64, increments, "{name}: the ideal rewards");
    let (previous, _, _) = settled
        .altair_validator_lists()
        .expect("altair and later keep participation flags");
    let flags: Vec<u8> = previous.iter().copied().collect();
    let eligible = get_eligible_validator_indices(settled);
    for (index, validator) in (0u64..).zip(settled.iter_validators()) {
        let voted = flags[index as usize] & (SOURCE | TARGET | HEAD) == SOURCE | TARGET | HEAD;
        let balance = validator.effective_balance;
        let is_ideal = voted
            && !validator.slashed
            && eligible.contains(&index)
            && balance.is_multiple_of(ETH)
            && (1..=increments).contains(&(balance / ETH));
        if is_ideal {
            assert_eq!(
                components[index as usize],
                ideal[(balance / ETH) as usize - 1].components,
                "{name}: validator {index} against the ideal rewards of its balance"
            );
        }
    }
}

/// A state at the last slot of epoch `current`, whose previous epoch its
/// transition rewards.
fn accounting_state(input: &mut Input, fork: ForkName, current: Epoch) -> BeaconState {
    let count = SOUND as usize + 4 + input.below(57) as usize;
    let mut state = with_validators_at(fork, count);
    *state.slot_mut() = (current + 1) * preset::slots_per_epoch() - 1;
    for position in 0..preset::slots_per_historical_root() {
        let mut root = Root::repeat_byte(3);
        root.0[..8].copy_from_slice(&(position as u64).to_le_bytes());
        state.block_roots_mut()[position] = root;
    }

    let previous = current - 1;
    for index in 0..count as u64 {
        let near = |input: &mut Input| (previous + input.below(4)).saturating_sub(1);
        let sound = index < SOUND;
        let effective_balance = if sound {
            max_increments(fork) * ETH
        } else {
            fuzzed_effective_balance(input, fork)
        };
        let (activation_epoch, exit_epoch, slashed, withdrawable_epoch) = if sound {
            (
                0,
                constants::FAR_FUTURE_EPOCH,
                false,
                constants::FAR_FUTURE_EPOCH,
            )
        } else {
            let activation_epoch = match input.below(8) {
                0 => near(input),
                1 => constants::FAR_FUTURE_EPOCH,
                _ => 0,
            };
            let exit_epoch = match input.below(6) {
                0 => near(input),
                _ => constants::FAR_FUTURE_EPOCH,
            };
            let slashed = input.chance(15);
            let withdrawable_epoch = match input.below(3) {
                0 => near(input) + 1,
                _ => constants::FAR_FUTURE_EPOCH,
            };
            (activation_epoch, exit_epoch, slashed, withdrawable_epoch)
        };
        let validator = state
            .validator_mut(index)
            .expect("index is within the registry just built");
        validator.effective_balance = effective_balance;
        validator.activation_epoch = activation_epoch;
        validator.exit_epoch = exit_epoch;
        validator.slashed = slashed;
        validator.withdrawable_epoch = withdrawable_epoch;
        *state
            .balance_mut(index)
            .expect("index is within the registry just built") =
            effective_balance + input.below(2 * ETH);
    }
    fuzz_finality(input, &mut state, previous);
    if fork == ForkName::Phase0 {
        record_attestations(input, &mut state, current);
    } else {
        // Everyone voting is what can justify both epochs at once and end a
        // leak.
        let everyone = input.chance(25);
        for index in 0..count {
            for current in [false, true] {
                let flags = if everyone || input.bool() {
                    SOURCE | TARGET | HEAD
                } else {
                    input.u8() & (SOURCE | TARGET | HEAD)
                };
                let set = state
                    .epoch_participation_mut(current)
                    .expect("altair and later keep participation flags")
                    .set(index, flags);
                assert!(set, "the registry's lists are as long as it is");
            }
            *state
                .inactivity_score_mut(index)
                .expect("altair and later keep inactivity scores") = fuzzed_score(input);
        }
    }
    state.apply_pending_mutations();
    state
}

/// An inactivity score: often zero or what a few epochs of recovery bring back
/// to zero, sometimes what a long leak leaves.
fn fuzzed_score(input: &mut Input) -> u64 {
    match input.below(5) {
        0 => 0,
        1 => input.below(20),
        2 => 16,
        3 => input.below(200),
        _ => input.below(1 << 16),
    }
}

/// Finality anywhere from just behind the previous epoch to far enough for an
/// inactivity leak, and justification in between, some of which the epoch's
/// own votes can build on.
fn fuzz_finality(input: &mut Input, state: &mut BeaconState, previous: Epoch) {
    let checkpoint = |epoch: Epoch| Checkpoint {
        epoch,
        root: Root::repeat_byte(1 + epoch as u8),
    };
    let finalized = input.below(previous + 1);
    let previous_justified = finalized + input.below(previous - finalized + 1);
    let current_justified = previous_justified + input.below(previous - previous_justified + 1);
    *state.finalized_checkpoint_mut() = checkpoint(finalized);
    *state.previous_justified_checkpoint_mut() = checkpoint(previous_justified);
    *state.current_justified_checkpoint_mut() = checkpoint(current_justified);
    let bits = input.u8();
    for bit in 0..constants::JUSTIFICATION_BITS_LENGTH {
        state
            .justification_bits_mut()
            .set(bit, bits & (1 << bit) != 0)
            .expect("one of the justification bits");
    }
}

/// Phase0's votes: an attestation or two of each committee of both epochs,
/// by some of its members, for the right target and head or for others, and
/// included after a fuzzed delay by a fuzzed proposer.
fn record_attestations(input: &mut Input, state: &mut BeaconState, current: Epoch) {
    let slots = preset::slots_per_epoch();
    let count = state.validator_count() as u64;
    let mut pending = [Vec::new(), Vec::new()];
    for (in_current, epoch) in [(false, current - 1), (true, current)] {
        for slot in epoch * slots..((epoch + 1) * slots).min(state.slot()) {
            for index in 0..get_committee_count_per_slot(state, epoch) {
                let committee = get_beacon_committee(state, slot, index)
                    .expect("a committee of one of the last two epochs");
                if committee.is_empty() {
                    continue;
                }
                for _ in 0..input.below(3) {
                    let mut aggregation_bits =
                        phase0::AggregationBits::with_length(committee.len())
                            .expect("a committee fits the list");
                    let everyone = input.bool();
                    for position in 0..committee.len() {
                        let attests = everyone || input.bool();
                        aggregation_bits
                            .set(position, attests)
                            .expect("a member of the committee");
                    }
                    let matching = |input: &mut Input, root: Root| {
                        if input.chance(75) {
                            root
                        } else {
                            Root::repeat_byte(0xee)
                        }
                    };
                    let target = matching(
                        input,
                        get_block_root(state, epoch).expect("one of the last two epochs"),
                    );
                    let head = matching(
                        input,
                        get_block_root_at_slot(state, slot).expect("a slot of the last two epochs"),
                    );
                    pending[usize::from(in_current)].push(PendingAttestation {
                        aggregation_bits,
                        data: AttestationData {
                            slot,
                            index,
                            beacon_block_root: head,
                            source: Checkpoint::default(),
                            target: Checkpoint {
                                epoch,
                                root: target,
                            },
                        },
                        inclusion_delay: 1 + input.below(slots),
                        proposer_index: input.below(count),
                    });
                }
            }
        }
    }
    let BeaconState::Phase0(inner) = state else {
        unreachable!("only phase0 keeps pending attestations")
    };
    let [previous, current] = pending;
    inner.previous_epoch_attestations = previous.try_into().expect("a few per committee");
    inner.current_epoch_attestations = current.try_into().expect("a few per committee");
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

/// How many validators a block's parent has: enough for two committees of four
/// in every slot.
const VALIDATORS: u64 = 64;

/// One registry per fork with real keys, at the first slot of epoch 1, which
/// the input then changes.
static REGISTRIES: LazyLock<Vec<BeaconState>> = LazyLock::new(|| {
    FORKS
        .into_iter()
        .map(|fork| with_signing_validators_at(fork, VALIDATORS as usize))
        .collect()
});

fn block_rewards(input: &mut Input, fork: ForkName) -> Outcome {
    if fork == ForkName::Phase0 {
        check_phase0_block_is_refused(input);
        return Outcome::Shallow;
    }
    let epoch_slots = preset::slots_per_epoch();
    // Gloas's blocks build on a bid their parent's state has, which an
    // upgraded fulu state does not.
    let is_first_of_its_fork = fork < ForkName::Gloas && input.chance(25);
    let (config, parent_fork, parent_slot, slot) = if is_first_of_its_fork {
        let parent_fork = FORKS[fork_position(fork) - 1];
        let start = 2 * epoch_slots;
        (
            config_from(fork, 2),
            parent_fork,
            start - 1 - input.below(3),
            start + input.below(3),
        )
    } else {
        let parent_slot = epoch_slots + 1 + input.below(epoch_slots - 2);
        (
            config_from(fork, 0),
            fork,
            parent_slot,
            parent_slot + 1 + input.below(3),
        )
    };
    let mut parent = parent_state(input, parent_fork, parent_slot, &config);
    let mut state = advance_to_slot(&parent, slot, &config).expect("empty slots process");
    assert_eq!(state.fork_name(), fork, "the block's fork");
    // A slashed validator can be drawn to propose, and its block is refused.
    let mut proposer = get_beacon_proposer_index(&state).expect("sound validators to propose");
    while state
        .validator(proposer)
        .expect("a validator of the registry")
        .slashed
    {
        parent
            .validator_mut(proposer)
            .expect("a validator of the registry")
            .slashed = false;
        parent.apply_pending_mutations();
        state = advance_to_slot(&parent, slot, &config).expect("empty slots process");
        proposer = get_beacon_proposer_index(&state).expect("sound validators to propose");
    }
    let on_full_parent = fork.has_payload_envelopes() && input.bool();
    let operations = fuzzed_operations(input, &state, on_full_parent);

    let (block, post_state) = reference::block_on(&state, &operations, &config)
        .unwrap_or_else(|err| panic!("{fork}: a block of valid operations is refused: {err}"));
    let report = compute_block_rewards(&parent, &block, &config)
        .unwrap_or_else(|err| panic!("{fork}: no rewards of a valid block: {err}"));
    let cache = PubkeyIndexCache::default();
    let sync_rewards = compute_sync_committee_rewards(&parent, &block, &config, &cache)
        .unwrap_or_else(|err| panic!("{fork}: no sync rewards of a valid block: {err}"));
    let (expected_report, expected_sync_rewards) = reference::block_rewards(&state, &operations);
    assert_eq!(report, expected_report, "{fork}: the block's rewards");
    assert_eq!(
        sync_rewards, expected_sync_rewards,
        "{fork}: the sync committee's rewards"
    );

    let mut expected: Vec<i64> = state.iter_balances().map(|gwei| gwei as i64).collect();
    expected[report.proposer_index as usize] +=
        report.total().expect("a block's rewards add up") as i64;
    for SyncCommitteeReward {
        validator_index,
        reward,
    } in &sync_rewards
    {
        expected[*validator_index as usize] += reward;
    }
    for (index, expected) in (0..).zip(expected) {
        // A slashed validator's balance moves for its slashing too.
        let is_slashed = post_state
            .validator(index)
            .expect("a validator of the registry")
            .slashed;
        if !is_slashed {
            let balance = post_state
                .balance(index)
                .expect("a validator of the registry");
            assert_eq!(
                balance as i64, expected,
                "{fork}: validator {index}'s balance"
            );
        }
    }

    if input.chance(20) {
        check_later_state_is_refused(&parent, &block, &config);
    }
    Outcome::Deep
}

fn fork_position(fork: ForkName) -> usize {
    FORKS
        .iter()
        .position(|scheduled| *scheduled == fork)
        .expect("a fork with reward accounting")
}

/// The post-state of a block at `slot`, whose registry, votes so far and sync
/// committee the input picks.
fn parent_state(input: &mut Input, fork: ForkName, slot: Slot, config: &Config) -> BeaconState {
    let mut state = REGISTRIES[fork_position(fork)].clone();
    for index in 0..VALIDATORS {
        let sound = index < SOUND;
        let effective_balance = if sound {
            32 * ETH
        } else {
            fuzzed_effective_balance(input, fork).max(ETH)
        };
        // Slots here are in epochs 1 and 2.
        let near = |input: &mut Input| 1 + input.below(3);
        let exit_epoch = if !sound && input.chance(10) {
            near(input)
        } else {
            constants::FAR_FUTURE_EPOCH
        };
        let slashed = !sound && input.chance(10);
        let withdrawable_epoch = if !sound && input.chance(5) {
            near(input)
        } else {
            constants::FAR_FUTURE_EPOCH
        };
        let validator = state
            .validator_mut(index)
            .expect("index is within the registry");
        validator.effective_balance = effective_balance;
        validator.exit_epoch = exit_epoch;
        validator.slashed = slashed;
        validator.withdrawable_epoch = withdrawable_epoch;
        *state
            .balance_mut(index)
            .expect("index is within the registry") = effective_balance + input.below(ETH);
    }
    if fork != ForkName::Phase0 {
        for current in [false, true] {
            let mut participation = state
                .epoch_participation_mut(current)
                .expect("altair and later keep participation flags");
            for index in 0..VALIDATORS as usize {
                if input.chance(25) {
                    let set = participation.set(index, input.u8() & (SOURCE | TARGET | HEAD));
                    assert!(set, "the registry's lists are as long as it is");
                }
            }
        }
        // A few members in turn, so each holds several seats.
        let first = input.below(VALIDATORS - 8);
        let members = first..first + 1 + input.below(8);
        let committee = reference::committee_of(&state, members);
        *state
            .sync_committees_mut()
            .expect("altair and later have sync committees")
            .0 = committee;
    }
    if fork >= ForkName::Fulu {
        let lookahead = initialize_proposer_lookahead(&state)
            .expect("sound validators to propose")
            .try_into()
            .expect("the lookahead's length");
        match &mut state {
            BeaconState::Fulu(inner) => inner.proposer_lookahead = lookahead,
            BeaconState::Gloas(inner) => inner.proposer_lookahead = lookahead,
            BeaconState::Heze(inner) => inner.proposer_lookahead = lookahead,
            _ => unreachable!("a lookahead from fulu on"),
        }
    }
    state.apply_pending_mutations();
    reference::parent_at(&state, slot, config).expect("empty slots process")
}

/// Votes, double proposals and double votes for a block on `state`, which is
/// at its slot, all of them valid there.
fn fuzzed_operations(input: &mut Input, state: &BeaconState, on_full_parent: bool) -> Operations {
    let fork = state.fork_name();
    let epoch_slots = preset::slots_per_epoch();
    let epoch = state.slot() / epoch_slots;
    // The oldest slot a vote here can be for: of the previous epoch, and
    // before deneb no more than an epoch late.
    let first = if fork >= ForkName::Deneb {
        (epoch - 1) * epoch_slots
    } else {
        ((epoch - 1) * epoch_slots).max(state.slot() - epoch_slots)
    };
    let votes = (0..input.below(7))
        .map(|_| {
            let slot = first + input.below(state.slot() - first);
            let committee = get_beacon_committee(state, slot, 0)
                .expect("a committee of one of the last two epochs");
            let start = input.below(committee.len() as u64) as usize;
            let end = start + 1 + input.below((committee.len() - start) as u64) as usize;
            let mut vote = Vote::new(slot, start..end, 0);
            vote.wrong_target = input.chance(25);
            vote.payload_present = fork.has_payload_envelopes()
                && !reference::is_for_its_own_slot(state, slot)
                && input.bool();
            vote.earns = reference::earned_flags(state, &vote, on_full_parent);
            vote
        })
        .collect();

    let proposer = get_beacon_proposer_index(state).expect("sound validators to propose");
    let mut slashed = BTreeSet::from([proposer]);
    let can_be_slashed = |slashed: &BTreeSet<ValidatorIndex>, index: ValidatorIndex| {
        let validator = state
            .validator(index)
            .expect("index is within the registry");
        !slashed.contains(&index)
            && !validator.slashed
            && validator.activation_epoch <= epoch
            && epoch < validator.withdrawable_epoch
    };
    let pick = |input: &mut Input, slashed: &BTreeSet<ValidatorIndex>| {
        let first = input.below(VALIDATORS);
        (0..VALIDATORS)
            .map(|offset| (first + offset) % VALIDATORS)
            .find(|index| can_be_slashed(slashed, *index))
    };
    let mut double_proposals = Vec::new();
    for _ in 0..input.below(3) {
        if let Some(index) = pick(input, &slashed) {
            slashed.insert(index);
            double_proposals.push(index);
        }
    }
    let max_double_votes = if fork >= ForkName::Electra { 1 } else { 2 };
    let mut double_votes = Vec::new();
    for _ in 0..input.below(max_double_votes + 1) {
        // At least one voter in both that can still be slashed, beside any
        // number that cannot.
        let Some(index) = pick(input, &slashed) else {
            break;
        };
        let mut both = BTreeSet::from([index]);
        let mut only = [BTreeSet::new(), BTreeSet::new()];
        for _ in 0..input.below(6) {
            both.insert(input.below(VALIDATORS));
        }
        for voters in &mut only {
            for _ in 0..input.below(4) {
                voters.insert(input.below(VALIDATORS));
            }
        }
        let newly_slashed: Vec<_> = both
            .iter()
            .copied()
            .filter(|index| can_be_slashed(&slashed, *index))
            .collect();
        slashed.extend(newly_slashed);
        let voters = only.map(|only| only.union(&both).copied().collect::<Vec<_>>());
        double_votes.push(voters);
    }

    // One bit per seat of the minimal preset's committee.
    let turnout = input.u64();
    let everyone = input.chance(20);
    let sync_aggregate =
        reference::sync_aggregate(state, |seat| everyone || turnout & (1 << (seat % 64)) != 0);
    Operations {
        votes,
        double_proposals,
        double_votes,
        sync_aggregate,
        on_full_parent,
    }
}

/// Neither block accounting has anything to say of a phase0 block, and both
/// say so by name.
fn check_phase0_block_is_refused(input: &mut Input) {
    let parent = &REGISTRIES[fork_position(ForkName::Phase0)];
    let config = config_from(ForkName::Phase0, 0);
    let block = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
        message: phase0::BeaconBlock {
            slot: parent.slot() + input.below(3),
            proposer_index: input.below(VALIDATORS),
            parent_root: Root::from(input.array::<32>()),
            state_root: Root::ZERO,
            body: phase0::BeaconBlockBody::default(),
        },
        signature: BlsSignature::default(),
    });
    let refusals = [
        compute_block_rewards(parent, &block, &config).map(|_| ()),
        compute_sync_committee_rewards(parent, &block, &config, &PubkeyIndexCache::default())
            .map(|_| ()),
    ];
    for refusal in refusals {
        assert!(
            matches!(
                refusal,
                Err(RewardsError::UnsupportedFork {
                    fork: ForkName::Phase0
                })
            ),
            "a phase0 block: {refusal:?}"
        );
    }
}

/// A state already past the block is refused, whatever the block.
fn check_later_state_is_refused(parent: &BeaconState, block: &SignedBeaconBlock, config: &Config) {
    let past = advance_to_slot(parent, block.slot() + 1, config).expect("empty slots process");
    let refusals = [
        compute_block_rewards(&past, block, config).map(|_| ()),
        compute_sync_committee_rewards(&past, block, config, &PubkeyIndexCache::default())
            .map(|_| ()),
    ];
    for refusal in refusals {
        assert!(
            matches!(
                refusal,
                Err(RewardsError::StatePastBlock { state_slot, block_slot })
                    if state_slot == block.slot() + 1 && block_slot == block.slot()
            ),
            "a state past the block: {refusal:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_state_transition::beacon::helpers::finality::is_in_inactivity_leak;

    use super::*;

    /// Filler that does not change between runs.
    fn filler(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mixed = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                (mixed >> 56) as u8
            })
            .collect()
    }

    /// The epochs an input builds reach each side of what the accounting turns
    /// on: a leak that goes on, one the epoch's own votes end, no leak, and a
    /// score that recovers to zero.
    #[test]
    fn the_epochs_built_reach_every_side_of_the_leak() {
        crate::select_preset();
        let [mut goes_on, mut ends, mut none, mut recovers] = [false; 4];
        for seed in 0..400 {
            let bytes = filler(seed, 1200);
            let mut input = Input::new(&bytes);
            let fork = FORKS[1 + (seed % 7) as usize];
            let config = config_from(fork, 0);
            let current = fuzzed_epoch(&mut input);
            let state = accounting_state(&mut input, fork, current);
            let mut settled = state.clone();
            reference::settle_epoch(&mut settled, &config).expect("an epoch to settle");
            let leaking = |state: &BeaconState| is_in_inactivity_leak(state).expect("finality");
            match (leaking(&state), leaking(&settled)) {
                (true, true) => goes_on = true,
                (true, false) => ends = true,
                _ => none = true,
            }
            let scores = |state: &BeaconState| -> Vec<u64> {
                let (_, _, scores) = state.altair_validator_lists().expect("altair on");
                scores.iter().copied().collect()
            };
            recovers |= scores(&state)
                .into_iter()
                .zip(scores(&settled))
                .any(|(before, after)| before > 1 && after == 0);
        }
        assert!(goes_on && ends && none && recovers);
    }
}
