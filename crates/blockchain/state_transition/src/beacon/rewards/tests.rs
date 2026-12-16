//! Each accounting against a reference that shares none of its arithmetic.
//!
//! Block and sync committee rewards are checked against formulas written out
//! in [`reference`], with the specification's numbers as literals. Attestation
//! rewards are checked against the specification-shaped functions the epoch
//! transition keeps for the same purpose. Both are then checked against the
//! balances the state transition leaves behind, so what is reported is what
//! was paid.

use super::reference::{
    self, ETH, HEAD, Operations, SOURCE, TARGET, Vote, block_on, committee_of, parent_at,
    sync_aggregate,
};
use super::*;

use crate::beacon::containers::phase0::{self, PendingAttestation};
use crate::beacon::containers::shared::{AttestationData, Checkpoint, Validator};
use crate::beacon::helpers::accessors::{get_beacon_committee, get_committee_count_per_slot};
use crate::beacon::helpers::finality::{get_eligible_validator_indices, is_in_inactivity_leak};
use crate::beacon::helpers::fulu::initialize_proposer_lookahead;
use crate::beacon::helpers::test_state::with_signing_validators_at;
use crate::beacon::primitives::{BlsSignature, Root};

const VALIDATORS: u64 = 256;

/// A network that has been on `fork` since genesis and schedules nothing after.
fn config_on(fork: ForkName) -> Config {
    ForkName::ALL
        .into_iter()
        .fold(Config::active(), |config, scheduled| {
            let epoch = if scheduled <= fork { 0 } else { u64::MAX };
            config.with_fork_epoch(scheduled, epoch)
        })
}

/// A state at the first slot of epoch 1 whose validators have real keys and
/// many different effective balances, from electra on some above 32 ETH.
fn staked(fork: ForkName) -> BeaconState {
    let mut state = with_signing_validators_at(fork, VALIDATORS as usize);
    for index in 0..VALIDATORS {
        let increments = if fork >= ForkName::Electra && index % 7 == 0 {
            40 + index
        } else {
            17 + index % 16
        };
        state.validator_mut(index).unwrap().effective_balance = increments * ETH;
        *state.balance_mut(index).unwrap() = increments * ETH;
    }
    state
}

// -- Blocks -----------------------------------------------------------------

/// Sync committee members take turns in the seats, validator 0 first.
const MEMBERS: u64 = 4;

/// Slashed before the block, so nobody can be paid for slashing it again.
const ALREADY_SLASHED: ValidatorIndex = 255;

/// The post-state of a block at the fifth slot of epoch 1, with a few votes
/// credited already and a sync committee that [`MEMBERS`] validators share.
fn parent_of_a_block(fork: ForkName, config: &Config) -> BeaconState {
    let mut state = staked(fork);
    let lookahead = || initialize_proposer_lookahead(&state).unwrap().try_into();
    match fork {
        ForkName::Fulu => {
            let lookahead = lookahead().unwrap();
            let BeaconState::Fulu(inner) = &mut state else {
                unreachable!("built as fulu")
            };
            inner.proposer_lookahead = lookahead;
        }
        ForkName::Gloas => {
            let lookahead = lookahead().unwrap();
            let BeaconState::Gloas(inner) = &mut state else {
                unreachable!("built as gloas")
            };
            inner.proposer_lookahead = lookahead;
        }
        ForkName::Heze => {
            let lookahead = lookahead().unwrap();
            let BeaconState::Heze(inner) = &mut state else {
                unreachable!("built as heze")
            };
            inner.proposer_lookahead = lookahead;
        }
        _ => {}
    }
    *state.sync_committees_mut().unwrap().0 = committee_of(&state, 0..MEMBERS);
    state.validator_mut(ALREADY_SLASHED).unwrap().slashed = true;
    for current in [true, false] {
        let mut participation = state.epoch_participation_mut(current).unwrap();
        for index in (0..VALIDATORS as usize).step_by(5) {
            assert!(participation.set(index, SOURCE));
        }
    }
    parent_at(&state, preset::slots_per_epoch() + 4, config).unwrap()
}

/// Of the [`MEMBERS`], the first signs from every seat it holds, the second
/// from none, the third from every other one and the last from three in four.
fn mixed_turnout(seat: usize) -> bool {
    let turn = seat / MEMBERS as usize;
    match seat as u64 % MEMBERS {
        0 => true,
        1 => false,
        2 => turn.is_multiple_of(2),
        _ => !turn.is_multiple_of(4),
    }
}

/// Checks both block accountings of the block made of `operations` on `parent`
/// at `slot` against the reference, and the two together against the balances
/// the block leaves. Returns what was reported.
fn check_block(
    parent: &BeaconState,
    slot: Slot,
    operations: impl FnOnce(&BeaconState) -> Operations,
    config: &Config,
) -> (BlockRewardReport, Vec<SyncCommitteeReward>) {
    let state = advance_to_slot(parent, slot, config).unwrap();
    let fork = state.fork_name();
    let operations = operations(&state);
    let (block, post_state) = block_on(&state, &operations, config).unwrap();

    let report = compute_block_rewards(parent, &block, config).unwrap();
    let sync_rewards =
        compute_sync_committee_rewards(parent, &block, config, &PubkeyIndexCache::default())
            .unwrap();
    let (reference_report, reference_sync_rewards) = reference::block_rewards(&state, &operations);
    assert_eq!(report, reference_report, "{fork}");
    assert_eq!(sync_rewards, reference_sync_rewards, "{fork}");
    // Each member's key is the one the advanced state registers it under.
    let members =
        compute_sync_committee_member_rewards(parent, &block, config, &PubkeyIndexCache::default())
            .unwrap();
    assert_eq!(members.len(), sync_rewards.len(), "{fork}");
    for ((pubkey, member), reward) in members.iter().zip(&sync_rewards) {
        assert_eq!(member, reward, "{fork}");
        let registered = state.validator(member.validator_index).unwrap().pubkey;
        assert_eq!(*pubkey, registered, "{fork}");
    }

    // Nothing else in these blocks moves an unslashed validator's balance.
    assert!(!post_state.validator(report.proposer_index).unwrap().slashed);
    let mut expected: Vec<i64> = state.iter_balances().map(|gwei| gwei as i64).collect();
    expected[report.proposer_index as usize] += report.total().unwrap() as i64;
    for SyncCommitteeReward {
        validator_index,
        reward,
    } in &sync_rewards
    {
        expected[*validator_index as usize] += reward;
    }
    for (index, expected) in (0..VALIDATORS).zip(expected) {
        if !post_state.validator(index).unwrap().slashed {
            let balance = post_state.balance(index).unwrap() as i64;
            assert_eq!(balance, expected, "{fork}: validator {index}'s balance");
        }
    }
    (report, sync_rewards)
}

/// The votes of [`check_block_rewards`]'s block at `slot`, two slots after its
/// parent: one of each kind a block can be paid for.
fn votes_of_every_kind(fork: ForkName, slot: Slot) -> Vec<Vote> {
    let epoch_start = preset::slots_per_epoch();
    // One slot too late for the source vote, which has `isqrt` of an epoch.
    let late = slot - epoch_start.isqrt() - 1;

    // Cast in the empty slot after the parent, for the parent. A gloas or
    // heze block here builds on the parent's payload, so its voters saw that
    // too.
    let timely = |members| Vote {
        payload_present: fork.has_payload_envelopes(),
        ..Vote::new(slot - 1, members, SOURCE | TARGET | HEAD)
    };
    let mut votes = vec![
        timely(0..5),
        // The same vote again: only three of its six attesters are new.
        timely(2..8),
        Vote::new(slot - 2, 0..4, SOURCE | TARGET),
        Vote {
            wrong_target: true,
            ..Vote::new(slot - 2, 4..7, SOURCE)
        },
        // The same attesters on the right target, which they had not voted for.
        Vote::new(slot - 2, 4..8, SOURCE | TARGET),
        Vote::new(late, 0..3, TARGET),
        Vote::new(epoch_start - 1, 1..4, TARGET),
    ];
    if fork >= ForkName::Deneb {
        // Over an epoch late, which earlier forks do not include at all.
        votes.push(Vote::new(slot - epoch_start - 1, 0..2, TARGET));
    }
    votes
}

/// A block with every kind of reward, two slots after its parent.
fn check_block_rewards(fork: ForkName) {
    let config = config_on(fork);
    let parent = parent_of_a_block(fork, &config);
    let slot = parent.slot() + 2;
    let votes = votes_of_every_kind(fork, slot);

    // Validator 250 is slashed by the first operation and named again by the
    // next. 251 and 252 are named twice where a block has room for a second
    // attester slashing. 253 and 254 each signed only one of the two votes.
    let double_proposals = vec![250];
    let mut double_votes = vec![[
        vec![250, 251, 252, 253, ALREADY_SLASHED],
        vec![250, 251, 252, 254, ALREADY_SLASHED],
    ]];
    if fork < ForkName::Electra {
        double_votes.push([vec![249, 251, 252], vec![249, 251, 252]]);
    }

    let state = advance_to_slot(&parent, slot, &config).unwrap();
    let numerators = reference::proposer_reward_numerators(&state, &votes);
    let (report, sync_rewards) = check_block(
        &parent,
        slot,
        |state| Operations {
            double_proposals,
            double_votes,
            sync_aggregate: sync_aggregate(state, mixed_turnout),
            ..Operations::votes(votes)
        },
        &config,
    );

    // The scene is only worth something if each rule it is there for shows.
    assert!(
        numerators.iter().sum::<u64>() / 448 > report.attestations,
        "{fork}: rounding once for the whole block pays the same"
    );
    assert!(numerators.iter().all(|&numerator| numerator > 0), "{fork}");
    assert!(report.proposer_slashings > 0 && report.attester_slashings > 0);

    let [always, never, half, mostly] = sync_rewards[..] else {
        panic!("{fork}: every member has a row, whatever its reward");
    };
    let per_seat = always.reward / (preset::sync_committee_size() as i64 / MEMBERS as i64);
    assert!(per_seat > 0);
    assert_eq!(never.reward, -always.reward);
    assert_eq!((half.validator_index, half.reward), (2, 0));
    assert_eq!(mostly.reward, always.reward / 2);
    assert_ne!(mostly.reward, per_seat);

    check_refused_blocks(fork, &parent, slot, &config);
}

/// A state past the block's slot is refused by both accountings, whatever the
/// block.
fn check_refused_blocks(fork: ForkName, parent: &BeaconState, slot: Slot, config: &Config) {
    let state = advance_to_slot(parent, slot, config).unwrap();
    let (block, _) = block_on(&state, &Operations::votes(Vec::new()), config).unwrap();
    let past = advance_to_slot(parent, slot + 1, config).unwrap();
    let cache = PubkeyIndexCache::default();
    for refusal in [
        compute_block_rewards(&past, &block, config).map(|_| ()),
        compute_sync_committee_rewards(&past, &block, config, &cache).map(|_| ()),
    ] {
        assert!(
            matches!(
                refusal,
                Err(RewardsError::StatePastBlock { state_slot, block_slot })
                    if state_slot == slot + 1 && block_slot == slot
            ),
            "{fork}: {refusal:?}"
        );
    }
}

fn check_phase0_blocks_are_refused() {
    let config = config_on(ForkName::Phase0);
    let parent = staked(ForkName::Phase0);
    let block = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
        message: phase0::BeaconBlock {
            slot: parent.slot() + 1,
            proposer_index: 0,
            parent_root: Root::ZERO,
            state_root: Root::ZERO,
            body: phase0::BeaconBlockBody::default(),
        },
        signature: BlsSignature::default(),
    });
    for refusal in [
        compute_block_rewards(&parent, &block, &config).map(|_| ()),
        compute_sync_committee_rewards(&parent, &block, &config, &PubkeyIndexCache::default())
            .map(|_| ()),
    ] {
        assert!(
            matches!(
                refusal,
                Err(RewardsError::UnsupportedFork {
                    fork: ForkName::Phase0
                })
            ),
            "{refusal:?}"
        );
    }
}

// -- Epochs -----------------------------------------------------------------

/// The epoch the accounting states settle.
const REWARDED: Epoch = 7;

/// Votes for everything in every epoch here, and is included at once.
const VOTER: ValidatorIndex = 14;

/// Registered validators that [`REWARDED`] neither rewards nor penalizes: one
/// that exited before it, one that was never active, one that was slashed and
/// is withdrawable, and one that became active after it.
const INELIGIBLE: [ValidatorIndex; 4] = [20, 21, 22, 24];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Finality {
    /// Two epochs behind. Validators still carry inactivity scores from an
    /// earlier leak.
    Recent,
    /// Six epochs behind, and the votes do not change that: a leak.
    Stalled,
    /// As far behind as `Stalled`, until this epoch's votes finalize again. A
    /// leak only to a reader that skips justification.
    Resuming,
}

/// The votes validator `index` cast in [`REWARDED`], each on top of the one
/// before it as phase0 needs.
fn votes_of(index: ValidatorIndex, finality: Finality) -> u8 {
    const ALL: u8 = SOURCE | TARGET | HEAD;
    let votes = match finality {
        Finality::Recent | Finality::Stalled => {
            [0, 0, SOURCE, SOURCE, SOURCE | TARGET, ALL, ALL, ALL]
        }
        Finality::Resuming => [0, SOURCE, SOURCE | TARGET, ALL, ALL, ALL, ALL, ALL],
    };
    votes[index as usize % votes.len()]
}

/// The state at the last slot of the epoch after [`REWARDED`].
fn accounting_state(fork: ForkName, finality: Finality) -> BeaconState {
    let mut state = staked(fork);
    *state.slot_mut() = (REWARDED + 2) * preset::slots_per_epoch() - 1;
    for position in 0..preset::slots_per_historical_root() {
        let mut root = Root::repeat_byte(3);
        root.0[..8].copy_from_slice(&(position as u64).to_le_bytes());
        state.block_roots_mut()[position] = root;
    }

    let mut change = |index: ValidatorIndex, change: fn(&mut Validator)| {
        change(state.validator_mut(index).unwrap());
    };
    change(20, |validator| validator.exit_epoch = REWARDED);
    change(21, |validator| {
        validator.activation_epoch = constants::FAR_FUTURE_EPOCH;
    });
    change(22, |validator| {
        validator.slashed = true;
        validator.exit_epoch = REWARDED - 4;
        validator.withdrawable_epoch = REWARDED + 1;
    });
    change(24, |validator| validator.activation_epoch = REWARDED + 1);
    // Eligible, each in its own way: slashed and exited, slashed and active,
    // and active in the rewarded epoch alone.
    change(10, |validator| {
        validator.slashed = true;
        validator.exit_epoch = REWARDED - 2;
    });
    change(13, |validator| validator.slashed = true);
    change(23, |validator| validator.exit_epoch = REWARDED + 1);
    // Not a whole number of increments.
    change(30, |validator| {
        validator.effective_balance = 31 * ETH + ETH / 2
    });

    let checkpoint = |epoch: Epoch| Checkpoint {
        epoch,
        root: Root::repeat_byte(epoch as u8),
    };
    let (finalized, justified) = match finality {
        Finality::Recent => (5, 5),
        Finality::Stalled => (1, 1),
        Finality::Resuming => (1, 6),
    };
    *state.finalized_checkpoint_mut() = checkpoint(finalized);
    *state.previous_justified_checkpoint_mut() = checkpoint(finalized);
    *state.current_justified_checkpoint_mut() = checkpoint(justified);
    if finality == Finality::Resuming {
        state.justification_bits_mut().set(1, true).unwrap();
    }

    if fork == ForkName::Phase0 {
        record_pending_attestations(&mut state, finality);
    } else {
        for index in 0..VALIDATORS as usize {
            let votes = votes_of(index as u64, finality);
            assert!(
                state
                    .epoch_participation_mut(false)
                    .unwrap()
                    .set(index, votes)
            );
            if finality == Finality::Resuming {
                assert!(
                    state
                        .epoch_participation_mut(true)
                        .unwrap()
                        .set(index, votes)
                );
            }
            *state.inactivity_score_mut(index).unwrap() = 50 * (index as u64 % 4);
        }
    }
    state.apply_pending_mutations();
    state
}

/// [`votes_of`] as phase0 keeps them: a validator that missed a vote attested
/// to another root, and the ones that missed none are included three times.
fn record_pending_attestations(state: &mut BeaconState, finality: Finality) {
    let slots = preset::slots_per_epoch();
    let attestation = |state: &BeaconState,
                       slot: Slot,
                       index: u64,
                       attests: &dyn Fn(ValidatorIndex) -> bool,
                       [target, head]: [bool; 2],
                       inclusion_delay: u64| {
        let committee = get_beacon_committee(state, slot, index).unwrap();
        let mut aggregation_bits = phase0::AggregationBits::with_length(committee.len()).unwrap();
        for (position, &attester) in committee.iter().enumerate() {
            aggregation_bits.set(position, attests(attester)).unwrap();
        }
        let epoch = compute_epoch_at_slot(slot);
        let root = |matches: bool, root: Root| {
            if matches {
                root
            } else {
                Root::repeat_byte(0xee)
            }
        };
        PendingAttestation {
            aggregation_bits,
            data: AttestationData {
                slot,
                index,
                beacon_block_root: root(head, get_block_root_at_slot(state, slot).unwrap()),
                source: Checkpoint::default(),
                target: Checkpoint {
                    epoch,
                    root: root(target, get_block_root(state, epoch).unwrap()),
                },
            },
            inclusion_delay,
            proposer_index: 0,
        }
    };

    let mut previous = Vec::new();
    for slot in REWARDED * slots..(REWARDED + 1) * slots {
        for index in 0..get_committee_count_per_slot(state, REWARDED) {
            let voted = |votes: u8| move |attester| votes_of(attester, finality) == votes;
            let all = voted(SOURCE | TARGET | HEAD);
            let even = |attester: ValidatorIndex| all(attester) && attester.is_multiple_of(2);
            for (attests, matches, delay) in [
                (&voted(SOURCE) as &dyn Fn(_) -> _, [false, false], 2),
                (&voted(SOURCE | TARGET), [true, false], 2),
                // Found again sooner below, by the even ones alone.
                (&all, [true, true], 3),
                (&even, [true, true], 1),
                // As soon as the last one, which keeps the reward.
                (&all, [true, true], 1),
            ] {
                previous.push(attestation(state, slot, index, attests, matches, delay));
            }
        }
    }
    let mut current = Vec::new();
    if finality == Finality::Resuming {
        for slot in (REWARDED + 1) * slots..state.slot() {
            for index in 0..get_committee_count_per_slot(state, REWARDED + 1) {
                current.push(attestation(state, slot, index, &|_| true, [true, true], 1));
            }
        }
    }
    // Every inclusion has a proposer of its own, so that paying the wrong one
    // shows.
    for (position, attestation) in previous.iter_mut().enumerate() {
        attestation.proposer_index = position as u64 % VALIDATORS;
    }

    let BeaconState::Phase0(inner) = state else {
        unreachable!("only phase0 keeps pending attestations")
    };
    inner.previous_epoch_attestations = previous.try_into().unwrap();
    inner.current_epoch_attestations = current.try_into().unwrap();
}

fn check_epoch_rewards(fork: ForkName, finality: Finality) {
    let name = format!("{fork}, {finality:?}");
    let config = config_on(fork);
    let state = accounting_state(fork, finality);
    let snapshot = compute_attestation_rewards_from_accounting_state(&state, &config).unwrap();

    // The steps before rewards, one at a time, the way the specification runs
    // them.
    let mut settled = state.clone();
    reference::settle_epoch(&mut settled, &config).unwrap();
    let behind = finality != Finality::Recent;
    assert_eq!(is_in_inactivity_leak(&state).unwrap(), behind, "{name}");
    let leaking = finality == Finality::Stalled;
    assert_eq!(is_in_inactivity_leak(&settled).unwrap(), leaking, "{name}");

    let (components, proposers) = reference::attestation_rewards(&settled, &config).unwrap();
    let from_settled = compute_attestation_rewards_from_pre_epoch_state(&settled, &config).unwrap();
    for snapshot in [&snapshot, &from_settled] {
        assert_eq!(snapshot.epoch(), REWARDED);
        assert_eq!(snapshot.validator_count(), VALIDATORS as usize);
        for (validator_index, &components) in (0..).zip(&components) {
            assert_eq!(
                snapshot.reward(validator_index),
                Some(AttestationReward {
                    validator_index,
                    components
                }),
                "{name}"
            );
        }
        assert_eq!(snapshot.reward(VALIDATORS), None);
        let proposers: Vec<_> = proposers.clone().into_iter().collect();
        assert_eq!(snapshot.proposer_inclusion_rewards(), proposers, "{name}");

        let eligible: Vec<ValidatorIndex> = snapshot
            .rewards()
            .map(|reward| {
                assert_eq!(Some(reward), snapshot.reward(reward.validator_index));
                reward.validator_index
            })
            .collect();
        assert_eq!(eligible, get_eligible_validator_indices(&state), "{name}");
        for index in INELIGIBLE {
            assert!(!eligible.contains(&index), "{name}");
            let nothing = AttestationRewardComponents {
                source: 0,
                target: 0,
                head: 0,
                inclusion_delay: (fork == ForkName::Phase0).then_some(0),
                inactivity: 0,
            };
            assert_eq!(snapshot.reward(index).unwrap().components, nothing);
        }
    }

    // A validator with nothing to improve got the ideal rewards of its balance.
    let voter = components[VOTER as usize];
    let effective_balance = state.validator(VOTER).unwrap().effective_balance;
    let ideal: Vec<_> = snapshot.ideal_rewards().collect();
    assert_eq!(
        ideal.len(),
        if fork >= ForkName::Electra { 2048 } else { 32 }
    );
    for (increments, row) in (1..).zip(&ideal) {
        assert_eq!(row.effective_balance, increments * ETH);
    }
    assert_eq!(
        ideal[(effective_balance / ETH) as usize - 1].components,
        voter,
        "{name}"
    );

    // The scene is only worth something if each rule it is there for shows.
    let penalized = components.iter().any(|reward| reward.inactivity < 0);
    if fork == ForkName::Phase0 {
        assert_eq!(penalized, leaking);
        assert!(voter.source > 0 && voter.inclusion_delay > Some(0));
        assert!(!proposers.is_empty());
    } else {
        // In a leak or not: what is left of a score costs its validator.
        assert!(penalized, "{name}");
        assert_eq!(voter.source > 0, !leaking, "{name}");
    }
    if finality == Finality::Resuming {
        let without_the_steps =
            compute_attestation_rewards_from_pre_epoch_state(&state, &config).unwrap();
        assert_ne!(without_the_steps.reward(VOTER), snapshot.reward(VOTER));
    }

    check_epoch_balances(&state, &components, &proposers, &config);
    check_unsettled_states(&state, &config);
}

/// The epoch transition moves every balance by exactly the sum of the
/// components: nothing else in these epochs touches one.
fn check_epoch_balances(
    state: &BeaconState,
    components: &[AttestationRewardComponents],
    proposers: &BTreeMap<ValidatorIndex, Gwei>,
    config: &Config,
) {
    let next = advance_to_slot(state, state.slot() + 1, config).unwrap();
    for (index, reward) in (0..).zip(components) {
        let total = reward.source
            + reward.target
            + reward.head
            + reward.inclusion_delay.unwrap_or(0)
            + reward.inactivity
            + proposers.get(&index).copied().unwrap_or(0) as i64;
        let moved = next.balance(index).unwrap() as i64 - state.balance(index).unwrap() as i64;
        assert_eq!(moved, total, "{}: validator {index}", state.fork_name());
    }
}

/// Any other slot of the epoch is refused, and so is the first epoch, which
/// has no previous one.
fn check_unsettled_states(state: &BeaconState, config: &Config) {
    let slots = preset::slots_per_epoch();
    for slot in [state.slot() - 1, state.slot() + 1, 0, slots - 1] {
        let mut state = state.clone();
        *state.slot_mut() = slot;
        let refusal = compute_attestation_rewards_from_accounting_state(&state, config);
        assert!(
            matches!(refusal, Err(RewardsError::NotAnAccountingState { slot: refused }) if refused == slot),
            "slot {slot}"
        );
    }
}

// -- The tests --------------------------------------------------------------

/// Every fork the rewards endpoints serve: PQ's rewards are its own
/// (EIP-8558), and the accounting refuses a PQ state or block
/// ([`pq_is_refused`]).
fn rewarded_forks() -> impl Iterator<Item = ForkName> {
    ForkName::ALL
        .into_iter()
        .filter(|&fork| fork != ForkName::Pq)
}

#[test]
fn accounting_matches_reference_components_across_forks() {
    for fork in rewarded_forks() {
        for finality in [Finality::Recent, Finality::Stalled, Finality::Resuming] {
            check_epoch_rewards(fork, finality);
        }
        if fork == ForkName::Phase0 {
            check_phase0_blocks_are_refused();
        } else {
            check_block_rewards(fork);
        }
    }
}

/// PQ's rewards are its own (EIP-8558): the accounting refuses a PQ state
/// rather than reporting electra's arithmetic for it.
#[test]
fn pq_is_refused() {
    let config = config_on(ForkName::Pq);
    let state = accounting_state(ForkName::Pq, Finality::Recent);
    assert!(matches!(
        compute_attestation_rewards_from_accounting_state(&state, &config),
        Err(RewardsError::UnsupportedFork { fork: ForkName::Pq })
    ));
}

/// What each vote earns, written out for the scenes here, is what the
/// reference works out from the vote alone, which is how a vote nobody wrote
/// out is judged.
#[test]
fn votes_earn_what_their_scene_says() {
    for fork in rewarded_forks() {
        if fork == ForkName::Phase0 {
            continue;
        }
        let config = config_on(fork);
        let parent = parent_of_a_block(fork, &config);
        let slot = parent.slot() + 2;
        let state = advance_to_slot(&parent, slot, &config).unwrap();
        for vote in votes_of_every_kind(fork, slot) {
            assert_eq!(
                reference::earned_flags(&state, &vote, true),
                vote.earns,
                "{fork}: {vote:?}"
            );
        }
    }
}

/// Its parent's state is phase0's, and the votes it carries were cast in
/// phase0.
#[test]
fn the_first_altair_block_is_rewarded_as_an_altair_block() {
    let slot = 2 * preset::slots_per_epoch();
    let config = config_on(ForkName::Phase0).with_fork_epoch(ForkName::Altair, 2);
    let parent = parent_at(&staked(ForkName::Phase0), slot - 2, &config).unwrap();
    let (report, sync_rewards) = check_block(
        &parent,
        slot,
        |state| Operations {
            sync_aggregate: sync_aggregate(state, |seat| seat.is_multiple_of(3)),
            ..Operations::votes(vec![Vote::new(slot - 1, 0..6, SOURCE | TARGET | HEAD)])
        },
        &config,
    );
    assert!(report.attestations > 0 && report.sync_aggregate > 0);
    assert!(!sync_rewards.is_empty());
}

#[test]
fn the_first_block_of_a_sync_committee_period_is_judged_by_its_own_committee() {
    let config = config_on(ForkName::Altair);
    let slot = preset::epochs_per_sync_committee_period() * preset::slots_per_epoch();
    let mut state = staked(ForkName::Altair);
    *state.slot_mut() = slot - 1;
    let [current, next] = [0..4, 4..8].map(|members| committee_of(&state, members));
    let committees = state.sync_committees_mut().unwrap();
    (*committees.0, *committees.1) = (current, next);

    let parent = parent_at(&state, slot - 1, &config).unwrap();
    let (_, sync_rewards) = check_block(
        &parent,
        slot,
        |state| Operations {
            sync_aggregate: sync_aggregate(state, mixed_turnout),
            ..Operations::votes(Vec::new())
        },
        &config,
    );
    let members: Vec<_> = sync_rewards
        .iter()
        .map(|reward| reward.validator_index)
        .collect();
    assert_eq!(members, [4, 5, 6, 7]);
}

/// The same parent state serves a block that builds on the parent's payload
/// and one that does not. Which of them it is shows in the rewards: a head vote
/// in the empty slot between counts only if it saw the payload the way the
/// block did.
#[test]
fn a_gloas_parent_state_serves_blocks_on_its_full_and_its_empty_payload() {
    let config = config_on(ForkName::Gloas);
    let parent = parent_of_a_block(ForkName::Gloas, &config);
    let slot = parent.slot() + 2;
    let rewards = |on_full_parent: bool, payload_present: bool| {
        let earns = if on_full_parent == payload_present {
            SOURCE | TARGET | HEAD
        } else {
            SOURCE | TARGET
        };
        let vote = Vote {
            payload_present,
            ..Vote::new(slot - 1, 0..8, earns)
        };
        check_block(
            &parent,
            slot,
            |state| Operations {
                on_full_parent,
                sync_aggregate: sync_aggregate(state, mixed_turnout),
                ..Operations::votes(vec![vote])
            },
            &config,
        )
    };

    let (full, full_sync) = rewards(true, true);
    let (empty, empty_sync) = rewards(false, false);
    assert_eq!(full, empty);
    assert_eq!(full_sync, empty_sync);
    for on_full_parent in [true, false] {
        let (disagreeing, _) = rewards(on_full_parent, !on_full_parent);
        assert!(disagreeing.attestations < full.attestations);
    }
}

#[test]
fn a_state_that_is_not_the_blocks_parent_is_refused() {
    let config = config_on(ForkName::Deneb);
    let parent = parent_of_a_block(ForkName::Deneb, &config);
    let state = advance_to_slot(&parent, parent.slot() + 1, &config).unwrap();
    let (block, _) = block_on(&state, &Operations::votes(Vec::new()), &config).unwrap();
    let cache = PubkeyIndexCache::default();
    assert!(compute_sync_committee_rewards(&parent, &block, &config, &cache).is_ok());

    let mut other = parent;
    other.latest_block_header_mut().body_root = Root::repeat_byte(9);
    for refusal in [
        compute_block_rewards(&other, &block, &config).map(|_| ()),
        compute_sync_committee_rewards(&other, &block, &config, &cache).map(|_| ()),
    ] {
        assert!(matches!(refusal, Err(RewardsError::StateTransition(_))));
    }
}

/// Electra's first epoch settles deneb's last one: by electra's formulas, for
/// balances that could not exceed deneb's limit.
#[test]
fn ideal_rewards_stop_at_the_rewarded_epochs_largest_balance() {
    let config = config_on(ForkName::Deneb).with_fork_epoch(ForkName::Electra, REWARDED + 1);
    let mut state = accounting_state(ForkName::Electra, Finality::Recent);
    state.fork_mut().epoch = REWARDED + 1;
    let snapshot = compute_attestation_rewards_from_accounting_state(&state, &config).unwrap();
    assert_eq!(snapshot.ideal_rewards().len(), 32);

    let later = accounting_state(ForkName::Electra, Finality::Recent);
    let whole = compute_attestation_rewards_from_accounting_state(&later, &config).unwrap();
    assert_eq!(whole.ideal_rewards().len(), 2048);
    // A row or not, every validator is priced the same.
    assert!(whole.rewards().eq(snapshot.rewards()));
}
