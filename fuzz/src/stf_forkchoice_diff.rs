//! Differential fuzzing: production fast paths against specification-shaped
//! references, on fuzzer-built states.
//!
//! The first byte's low bit picks the part:
//!
//! - Part A, participation accounting. A fuzzed altair-or-later state
//!   (registry of 4 to 64 validators with fuzzed activation and exit epochs,
//!   slashed flags, effective and actual balances, inactivity scores, both
//!   epochs' participation flags, and the justification and finality around
//!   them). The one-pass accounting the epoch transition runs
//!   (`helpers::participation` and its projections in `helpers::altair`) must
//!   agree bit for bit with `helpers::participation_reference`, the
//!   specification-shaped code it replaced: participating sets, balance
//!   totals, every flag's rewards and penalties, and the inactivity
//!   penalties, errors included.
//! - Part B, fork choice. A fuzzed tree of 4 to 32 blocks over a fulu anchor,
//!   with random parents and slots, unrealized justifications, a justified
//!   checkpoint that may move up the tree, latest messages, equivocators and
//!   a proposer boost. The head the node computes (`fork_choice::get_head_node`,
//!   the cached bottom-up walk) must be the one this module's own transcription
//!   of the specification's `get_head` picks, and so must the crate's
//!   `compute_head`. The weights `compute_weights` gives the justified
//!   subtree must match the transcription's `get_weight` too.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ethlambda_state_transition::beacon::fork_choice::{
    compute_head, compute_weights, get_head_node, update_checkpoints,
};
use ethlambda_state_transition::beacon::helpers::accessors::{
    get_current_epoch, get_previous_epoch, get_total_active_balance, get_total_balance,
};
use ethlambda_state_transition::beacon::helpers::altair as production;
use ethlambda_state_transition::beacon::helpers::participation::ParticipationTotals;
use ethlambda_state_transition::beacon::helpers::participation_reference as reference;
use ethlambda_state_transition::beacon::helpers::test_state::{
    replace_balances, with_validators_at,
};
use ethlambda_storage::backend::InMemoryBackend;
use ethlambda_storage::{CacheKey, Store};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::constants;
use ethlambda_types::beacon::containers::shared::Checkpoint;
use ethlambda_types::beacon::containers::{BeaconState, SignedBeaconBlock, electra, shared};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::fork_choice::LatestMessage;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{
    Epoch, Gwei, HASH_SIZE, HashTreeRoot as _, Root, Slot, ValidatorIndex,
};
use ethlambda_types::beacon::signing::compute_epoch_at_slot;

use crate::Outcome;
use crate::input::Input;

pub fn fuzz_stf_forkchoice_diff(data: &[u8]) -> Outcome {
    crate::select_preset();
    let mut input = Input::new(data);
    if input.bool() {
        fork_choice(&mut input)
    } else {
        participation(&mut input)
    }
}

// ---------------------------------------------------------------------------
// Part A: participation accounting
// ---------------------------------------------------------------------------

const PARTICIPATION_FORKS: [ForkName; 5] = [
    ForkName::Altair,
    ForkName::Bellatrix,
    ForkName::Capella,
    ForkName::Electra,
    ForkName::Fulu,
];

fn participation(input: &mut Input) -> Outcome {
    let fork = PARTICIPATION_FORKS[input.below(PARTICIPATION_FORKS.len() as u64) as usize];
    let state = participation_state(input, fork);
    let config = Config::minimal();

    let previous = get_previous_epoch(&state);
    let current = get_current_epoch(&state);
    let flag_count = constants::PARTICIPATION_FLAG_WEIGHTS.len();
    let mut compared = false;

    for flag in 0..flag_count {
        for epoch in [previous, current] {
            let fast = production::get_unslashed_participating_indices(&state, flag, epoch);
            let slow = reference::get_unslashed_participating_indices(&state, flag, epoch);
            compared |= same_outcome("participating indices", &fast, &slow);
        }
        let fast = production::get_flag_index_deltas(&state, flag);
        let slow = reference::get_flag_index_deltas(&state, flag);
        compared |= same_outcome("flag index deltas", &fast, &slow);
    }
    let fast = production::get_inactivity_penalty_deltas(&state, &config);
    let slow = reference::get_inactivity_penalty_deltas(&state, &config);
    compared |= same_outcome("inactivity penalty deltas", &fast, &slow);

    compared |= totals_match_reference(&state, previous, current);
    Outcome::from_deep(compared)
}

/// Whether the two agree: both succeed with equal values, or both fail with
/// the same error. Panics otherwise. Answers whether there was a value to
/// compare.
fn same_outcome<T, E>(what: &str, fast: &Result<T, E>, slow: &Result<T, E>) -> bool
where
    T: PartialEq + std::fmt::Debug,
    E: std::fmt::Display,
{
    match (fast, slow) {
        (Ok(fast), Ok(slow)) => {
            assert_eq!(fast, slow, "{what}: one-pass and reference values differ");
            true
        }
        (Err(fast), Err(slow)) => {
            assert_eq!(
                fast.to_string(),
                slow.to_string(),
                "{what}: one-pass and reference errors differ"
            );
            false
        }
        (Ok(_), Err(slow)) => panic!("{what}: one-pass succeeded, reference failed: {slow}"),
        (Err(fast), Ok(_)) => panic!("{what}: one-pass failed, reference succeeded: {fast}"),
    }
}

/// The one-scan balance totals against the reference's sets, summed the
/// specification's way.
fn totals_match_reference(state: &BeaconState, previous: Epoch, current: Epoch) -> bool {
    let flag_count = constants::PARTICIPATION_FLAG_WEIGHTS.len();
    let previous_sets: Vec<_> = (0..flag_count)
        .map(|flag| reference::get_unslashed_participating_indices(state, flag, previous))
        .collect();
    let current_target = reference::get_unslashed_participating_indices(
        state,
        constants::TIMELY_TARGET_FLAG_INDEX,
        current,
    );
    let totals = ParticipationTotals::compute(state);

    // The scan reports the first error the reference meets, previous
    // epoch's list first.
    let expected_error = previous_sets
        .iter()
        .chain(std::iter::once(&current_target))
        .find_map(|set| set.as_ref().err());
    let totals = match (totals, expected_error) {
        (Err(actual), Some(expected)) => {
            assert_eq!(actual.to_string(), expected.to_string(), "totals error");
            return false;
        }
        (Ok(totals), None) => totals,
        (Ok(_), Some(expected)) => panic!("totals succeeded, reference failed: {expected}"),
        (Err(actual), None) => panic!("totals failed, reference succeeded: {actual}"),
    };
    let total = |set: &[ValidatorIndex]| get_total_balance(state, set).expect("indices exist");
    assert_eq!(
        totals.total_active_balance,
        get_total_active_balance(state).expect("a well-formed registry"),
        "total active balance"
    );
    for (flag, set) in previous_sets.iter().enumerate() {
        let set = set.as_ref().expect("checked above");
        assert_eq!(
            totals.previous_epoch_flags[flag],
            total(set),
            "previous epoch flag {flag} total"
        );
    }
    let current_target = current_target.as_ref().expect("checked above");
    assert_eq!(
        totals.current_epoch_target,
        total(current_target),
        "current epoch target total"
    );
    true
}

/// A state positioned at a fuzzed epoch with a fuzzed registry, built the way
/// the crate's own randomized equivalence test builds its states, with the
/// same value ranges: the extremes it reaches (scores and balances near
/// `u64::MAX`, short participation lists) are the ones the fast path claims
/// to reproduce, errors included.
fn participation_state(input: &mut Input, fork: ForkName) -> BeaconState {
    let count = 4 + input.below(61) as usize;
    let mut state = with_validators_at(fork, count);

    let epoch = match input.below(6) {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => preset::MIN_EPOCHS_TO_INACTIVITY_PENALTY + 3 + input.below(4),
        _ => 3 + input.below(40),
    };
    let offset = if input.chance(90) {
        1 + input.below(preset::slots_per_epoch() - 1)
    } else {
        0
    };
    *state.slot_mut() = epoch * preset::slots_per_epoch() + offset;

    let extreme = input.chance(15);
    let max_effective_balance = if matches!(fork, ForkName::Electra | ForkName::Fulu) {
        preset::MAX_EFFECTIVE_BALANCE_ELECTRA
    } else {
        preset::MAX_EFFECTIVE_BALANCE
    };
    for index in 0..count {
        let near = |input: &mut Input| (epoch + input.below(5)).saturating_sub(2);
        let activation_epoch = match input.below(10) {
            0 => near(input),
            1 => epoch + 1,
            _ => 0,
        };
        let exit_epoch = match input.below(10) {
            0 => near(input),
            1 => near(input) + 1,
            _ => constants::FAR_FUTURE_EPOCH,
        };
        let slashed = input.chance(10);
        let withdrawable_epoch = match input.below(4) {
            0 => near(input),
            1 => near(input) + 1,
            _ => constants::FAR_FUTURE_EPOCH,
        };
        let effective_balance = match input.below(10) {
            0 => 0,
            1 => input.below(max_effective_balance),
            2 => {
                (1 + input.below(max_effective_balance / preset::EFFECTIVE_BALANCE_INCREMENT))
                    * preset::EFFECTIVE_BALANCE_INCREMENT
            }
            _ => preset::MAX_EFFECTIVE_BALANCE,
        };
        let validator = state
            .validator_mut(index as ValidatorIndex)
            .expect("index is inside the registry just built");
        validator.activation_epoch = activation_epoch;
        validator.exit_epoch = exit_epoch;
        validator.slashed = slashed;
        validator.withdrawable_epoch = withdrawable_epoch;
        validator.effective_balance = effective_balance;
    }

    let balances: Vec<Gwei> = (0..count)
        .map(|index| {
            let effective = state
                .validator(index as ValidatorIndex)
                .expect("index is inside the registry")
                .effective_balance;
            match input.below(10) {
                0 => 0,
                1 => input.below(5_000),
                2 if extreme => u64::MAX - input.below(3),
                2 => input.below(2 * effective + 1),
                _ => effective,
            }
        })
        .collect();
    replace_balances(&mut state, balances);

    let participation_density = [0u8, 30, 70, 95, 100][input.below(5) as usize];
    let mut lists: Vec<Vec<u8>> = (0..2)
        .map(|_| {
            (0..count)
                .map(|_| {
                    if input.chance(participation_density) {
                        if input.bool() {
                            0b111 | (input.below(32) as u8) << 3
                        } else {
                            input.u8()
                        }
                    } else {
                        0
                    }
                })
                .collect()
        })
        .collect();
    let mut scores: Vec<u64> = (0..count)
        .map(|_| match input.below(10) {
            0 if extreme => u64::MAX - input.below(6),
            1 if extreme => u64::MAX / 2 + input.below(1 << 20),
            0..=2 => 0,
            3..=6 => input.below(64),
            _ => input.below(1 << 20),
        })
        .collect();

    // Short lists, which a live chain never has and the reference fails on.
    if input.chance(3) {
        let keep = input.below(count as u64) as usize;
        match input.below(3) {
            0 => lists[0].truncate(keep),
            1 => lists[1].truncate(keep),
            _ => scores.truncate(keep),
        }
    }
    let (previous, current, inactivity) =
        state.altair_validator_lists_mut().expect("altair or later");
    *current = lists.pop().expect("two lists").try_into().expect("bounded");
    *previous = lists.pop().expect("two lists").try_into().expect("bounded");
    *inactivity = scores.try_into().expect("bounded");

    // The finalized epoch stays at or behind the previous one, as in any
    // reachable state: `get_finality_delay` subtracts it from the previous
    // epoch.
    let checkpoint = |epoch: Epoch| Checkpoint {
        epoch,
        root: Root::ZERO,
    };
    let previous_epoch = get_previous_epoch(&state);
    *state.previous_justified_checkpoint_mut() = checkpoint(epoch.saturating_sub(input.below(4)));
    *state.current_justified_checkpoint_mut() = checkpoint(epoch.saturating_sub(input.below(3)));
    *state.finalized_checkpoint_mut() = if input.bool() {
        checkpoint(0)
    } else {
        checkpoint(previous_epoch.saturating_sub(input.below(3)))
    };
    for bit in 0..constants::JUSTIFICATION_BITS_LENGTH {
        let value = input.bool();
        state
            .justification_bits_mut()
            .set(bit, value)
            .expect("bit is inside the bitvector");
    }
    state
}

// ---------------------------------------------------------------------------
// Part B: fork choice
// ---------------------------------------------------------------------------

/// One generated fork-choice scenario, kept apart from the store so that the
/// reference reads nothing the production code wrote.
struct Scenario {
    /// Block root to `(slot, parent_root)`, anchor included.
    blocks: HashMap<Root, (Slot, Root)>,
    unrealized: HashMap<Root, Epoch>,
    justified: Checkpoint,
    /// The registry every block's state carries, at slot 0; each block is
    /// stored with a copy as its own post-state ([`post_state`]).
    state: BeaconState,
    /// The justified checkpoint's state: [`Self::state`] at the checkpoint
    /// epoch's first slot, where the votes are weighed.
    justified_state: BeaconState,
    votes: HashMap<ValidatorIndex, Root>,
    equivocators: HashSet<ValidatorIndex>,
    proposer_boost_root: Root,
    current_slot: Slot,
    config: Config,
}

fn fork_choice(input: &mut Input) -> Outcome {
    let scenario = scenario(input);
    let store = store_for(&scenario);

    let produced = get_head_node(&store, &scenario.config)
        .unwrap_or_else(|err| panic!("get_head_node failed on a well-formed store: {err}"));
    let expected = reference_head(&scenario);
    assert_eq!(
        produced.root, expected,
        "get_head_node and the specification's get_head disagree"
    );

    let index = store.block_index();
    let crate_reference = compute_head(&store, &index, &scenario.config)
        .unwrap_or_else(|err| panic!("compute_head failed on a well-formed store: {err}"));
    assert_eq!(
        crate_reference, expected,
        "compute_head and the specification's get_head disagree"
    );

    let weights = compute_weights(&store, &index, &scenario.config)
        .unwrap_or_else(|err| panic!("compute_weights failed on a well-formed store: {err}"));
    let justified_slot = scenario.blocks[&scenario.justified.root].0;
    for (&root, &(slot, _)) in &scenario.blocks {
        if slot <= justified_slot || !descends_from(&scenario, root, scenario.justified.root) {
            continue;
        }
        assert_eq!(
            weights.get(&root).copied().unwrap_or_default(),
            reference_weight(&scenario, root),
            "compute_weights and the specification's get_weight disagree"
        );
    }
    Outcome::Deep
}

/// Fulu from genesis, gloas never: the pre-gloas fork-choice rules.
fn fork_choice_config() -> Config {
    [
        ForkName::Altair,
        ForkName::Bellatrix,
        ForkName::Capella,
        ForkName::Deneb,
        ForkName::Electra,
        ForkName::Fulu,
    ]
    .into_iter()
    .fold(Config::minimal(), |config, fork| {
        config.with_fork_epoch(fork, 0)
    })
}

/// A non-zero root that sorts by `high` first, unique by `index`.
fn root(high: u8, index: usize) -> Root {
    let mut bytes = [0u8; HASH_SIZE];
    bytes[0] = high;
    bytes[1..9].copy_from_slice(&(index as u64 + 1).to_be_bytes());
    Root::from(bytes)
}

fn scenario(input: &mut Input) -> Scenario {
    let config = fork_choice_config();
    let slots_per_epoch = preset::slots_per_epoch();

    // The registry the justified balances are read from, active or not at
    // the justified epoch by the epochs below.
    let count = 4 + input.below(61) as usize;
    let mut state = with_validators_at(ForkName::Fulu, count);
    for index in 0..count {
        let effective_balance = match input.below(4) {
            0 => 0,
            1 => (1 + input.below(64)) * preset::EFFECTIVE_BALANCE_INCREMENT,
            _ => preset::MAX_EFFECTIVE_BALANCE,
        };
        let activation_epoch = if input.chance(10) { 2 } else { 0 };
        let exit_epoch = if input.chance(10) {
            1
        } else {
            constants::FAR_FUTURE_EPOCH
        };
        let slashed = input.chance(10);
        let validator = state
            .validator_mut(index as ValidatorIndex)
            .expect("index is inside the registry just built");
        validator.effective_balance = effective_balance;
        // Fork choice takes no more than 32 ETH from any other credential.
        if effective_balance > preset::MAX_EFFECTIVE_BALANCE {
            validator.withdrawal_credentials.0[0] = constants::COMPOUNDING_WITHDRAWAL_PREFIX;
        }
        validator.activation_epoch = activation_epoch;
        validator.exit_epoch = exit_epoch;
        validator.slashed = slashed;
    }
    // What `get_voting_source` reads for a block of the current epoch.
    *state.current_justified_checkpoint_mut() = Checkpoint {
        epoch: input.below(2),
        root: Root::ZERO,
    };
    *state.slot_mut() = 0;

    let anchor = root(input.u8(), 0);
    let mut roots = vec![anchor];
    let mut blocks = HashMap::from([(anchor, (0, Root::ZERO))]);
    let mut unrealized = HashMap::from([(anchor, 0)]);
    let block_count = 4 + input.below(29) as usize;
    for index in 1..=block_count {
        let parent = roots[input.below(roots.len() as u64) as usize];
        let slot = blocks[&parent].0 + 1 + input.below(4);
        let block_root = root(input.u8(), index);
        blocks.insert(block_root, (slot, parent));
        unrealized.insert(block_root, input.below(3));
        roots.push(block_root);
    }

    // A justified checkpoint above the anchor names a block at or before its
    // epoch's first slot, in an epoch the clock has reached, and its epoch is
    // above the anchor's: the store only ever raises its justified checkpoint.
    let justified = if input.chance(60) {
        let block_root = roots[1 + input.below(block_count as u64) as usize];
        let epoch = compute_epoch_at_slot(blocks[&block_root].0) + 1;
        Checkpoint {
            epoch,
            root: block_root,
        }
    } else {
        Checkpoint {
            epoch: 0,
            root: anchor,
        }
    };

    let mut votes = HashMap::new();
    let mut equivocators = HashSet::new();
    for validator in 0..count as ValidatorIndex {
        if input.chance(80) {
            votes.insert(validator, roots[input.below(roots.len() as u64) as usize]);
        }
        if input.u8() >= 236 {
            equivocators.insert(validator);
        }
    }
    let proposer_boost_root = if input.bool() {
        roots[1 + input.below(block_count as u64) as usize]
    } else {
        Root::ZERO
    };
    let highest_slot = blocks.values().map(|&(slot, _)| slot).max().unwrap_or(0);
    let justified_start = justified.epoch * slots_per_epoch;
    let current_slot = highest_slot.max(justified_start) + input.below(2 * slots_per_epoch);
    let (justified_block_slot, justified_parent) = blocks[&justified.root];
    let justified_state = post_state(
        &state,
        justified_block_slot,
        justified_parent,
        justified_start,
    );

    Scenario {
        blocks,
        unrealized,
        justified,
        state,
        justified_state,
        votes,
        equivocators,
        proposer_boost_root,
        current_slot,
        config,
    }
}

/// `state` as the post-state of a block at `block_slot` on `parent`, advanced
/// to `slot`, flushed (the store caches states behind an `Arc`, which can no
/// longer flush).
///
/// The header matters: the store's state writer places a state by its
/// `latest_block_header` (slot, and parent for the diff base), as every real
/// post-state carries its own block's header.
fn post_state(state: &BeaconState, block_slot: Slot, parent: Root, slot: Slot) -> BeaconState {
    let mut state = state.clone();
    *state.slot_mut() = slot;
    *state.latest_block_header_mut() = shared::BeaconBlockHeader {
        slot: block_slot,
        proposer_index: 0,
        parent_root: parent,
        state_root: Root::ZERO,
        body_root: electra::BeaconBlockBody::empty().hash_tree_root(),
    };
    state.apply_pending_mutations();
    state
}

/// The scenario written into a store the way the node's import path leaves
/// one: blocks and their states, unrealized justifications, the justified
/// checkpoint's state cached under its key, votes, equivocators, the boost
/// and the clock.
fn store_for(scenario: &Scenario) -> Store {
    let anchor_root = scenario
        .blocks
        .iter()
        .find(|(_, (slot, _))| *slot == 0)
        .map(|(&root, _)| root)
        .expect("the anchor is at slot 0");
    let anchor = Checkpoint {
        epoch: constants::GENESIS_EPOCH,
        root: anchor_root,
    };
    let mut store = Store::init_beacon(
        Arc::new(InMemoryBackend::new()),
        0,
        scenario.config.clone(),
        anchor_root,
        Store::beacon_checkpoint_as_stored(anchor),
        0,
    );
    // Parents before children, as an import inserts them.
    let mut ordered: Vec<(&Root, &(Slot, Root))> = scenario.blocks.iter().collect();
    ordered.sort_by_key(|(root, (slot, _))| (*slot, **root));
    for (&root, &(slot, parent)) in ordered {
        let block = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: parent,
                state_root: Root::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        });
        store
            .insert_signed_block(root, block)
            .expect("in-memory insert");
        store
            .insert_state(root, post_state(&scenario.state, slot, parent, slot))
            .expect("in-memory insert");
        store.set_unrealized_justification(
            root,
            slot,
            Checkpoint {
                epoch: scenario.unrealized[&root],
                root: Root::ZERO,
            },
        );
    }
    if scenario.justified != anchor {
        store.cache_state(
            CacheKey::CheckpointState {
                epoch: scenario.justified.epoch,
                root: scenario.justified.root,
            },
            Arc::new(scenario.justified_state.clone()),
        );
        let finalized = store.beacon_finalized_checkpoint();
        update_checkpoints(&mut store, scenario.justified, finalized)
            .expect("the scenario's checkpoints fit the store");
    }
    for (&validator, &vote_root) in &scenario.votes {
        let slot = scenario.blocks[&vote_root].0;
        store.set_latest_message(
            validator,
            LatestMessage {
                epoch: compute_epoch_at_slot(slot),
                slot,
                root: vote_root,
                payload_present: false,
            },
        );
    }
    for &validator in &scenario.equivocators {
        store.insert_equivocating_index(validator);
    }
    if !scenario.proposer_boost_root.is_zero() {
        store.set_proposer_boost_root(scenario.proposer_boost_root);
    }
    store
        .set_time_ms(scenario.current_slot * scenario.config.slot_duration_ms)
        .expect("in-memory write");
    store
}

// The specification's pre-gloas fork choice, transcribed over the scenario:
// consensus-specs' phase0 fork choice at the pinned release,
// <https://github.com/ethereum/consensus-specs/blob/v1.7.1/specs/phase0/fork-choice.md>
// (a file of that repository, not of this one). Recursive and quadratic on
// purpose: it reads like the text, which is what makes it a reference.

fn current_store_epoch(scenario: &Scenario) -> Epoch {
    compute_epoch_at_slot(scenario.current_slot)
}

fn get_ancestor(scenario: &Scenario, root: Root, slot: Slot) -> Root {
    let (block_slot, parent) = scenario.blocks[&root];
    if block_slot > slot {
        get_ancestor(scenario, parent, slot)
    } else {
        root
    }
}

fn descends_from(scenario: &Scenario, root: Root, ancestor: Root) -> bool {
    get_ancestor(scenario, root, scenario.blocks[&ancestor].0) == ancestor
}

fn get_voting_source(scenario: &Scenario, root: Root) -> Epoch {
    let block_epoch = compute_epoch_at_slot(scenario.blocks[&root].0);
    if current_store_epoch(scenario) > block_epoch {
        scenario.unrealized[&root]
    } else {
        scenario.state.current_justified_checkpoint().epoch
    }
}

/// `filter_block_tree`: adds `root` to `viable` when a leaf below it is
/// viable. The finalized checkpoint stays at genesis, which every leaf
/// satisfies.
fn filter_block_tree(scenario: &Scenario, root: Root, viable: &mut HashSet<Root>) -> bool {
    let children: Vec<Root> = scenario
        .blocks
        .iter()
        .filter(|(_, (_, parent))| *parent == root)
        .map(|(&child, _)| child)
        .collect();
    if !children.is_empty() {
        let results: Vec<bool> = children
            .into_iter()
            .map(|child| filter_block_tree(scenario, child, viable))
            .collect();
        if results.into_iter().any(|result| result) {
            viable.insert(root);
            return true;
        }
        return false;
    }
    let current_epoch = current_store_epoch(scenario);
    let voting_source = get_voting_source(scenario, root);
    let correct_justified = scenario.justified.epoch == constants::GENESIS_EPOCH
        || voting_source == scenario.justified.epoch
        || voting_source + 2 >= current_epoch;
    if correct_justified {
        viable.insert(root);
    }
    correct_justified
}

fn is_active(state: &BeaconState, index: ValidatorIndex, epoch: Epoch) -> bool {
    let validator = state
        .validator(index)
        .expect("index is inside the registry");
    validator.activation_epoch <= epoch && epoch < validator.exit_epoch
}

fn get_attestation_score(scenario: &Scenario, root: Root) -> Gwei {
    let state = &scenario.justified_state;
    let epoch = get_current_epoch(state);
    let slot = scenario.blocks[&root].0;
    (0..state.validator_count() as ValidatorIndex)
        .filter(|&index| is_active(state, index, epoch))
        .filter(|&index| !state.validator(index).expect("in registry").slashed)
        .filter(|index| !scenario.equivocators.contains(index))
        .filter(|index| {
            scenario
                .votes
                .get(index)
                .is_some_and(|&vote| get_ancestor(scenario, vote, slot) == root)
        })
        .map(|index| {
            state
                .validator(index)
                .expect("in registry")
                .effective_balance
        })
        .sum()
}

/// `compute_proposer_score`, which is `calculate_committee_fraction` with
/// `PROPOSER_SCORE_BOOST` (consensus-specs'
/// [phase0 fork choice](https://github.com/ethereum/consensus-specs/blob/v1.7.1/specs/phase0/fork-choice.md)
/// at the pinned release, v1.7.1): a share of the active,
/// **unslashed** balance of the justified state, floored at one
/// `EFFECTIVE_BALANCE_INCREMENT` as `get_total_balance` floors it.
fn compute_proposer_score(scenario: &Scenario) -> Gwei {
    let state = &scenario.justified_state;
    let epoch = get_current_epoch(state);
    let active_balance: Gwei = (0..state.validator_count() as ValidatorIndex)
        .filter(|&index| is_active(state, index, epoch))
        .filter(|&index| !state.validator(index).expect("in registry").slashed)
        .map(|index| {
            state
                .validator(index)
                .expect("in registry")
                .effective_balance
        })
        .sum();
    let total_active_balance = active_balance.max(preset::EFFECTIVE_BALANCE_INCREMENT);
    let committee_weight = total_active_balance / preset::slots_per_epoch();
    committee_weight * scenario.config.proposer_score_boost / 100
}

fn reference_weight(scenario: &Scenario, root: Root) -> Gwei {
    let attestation_score = get_attestation_score(scenario, root);
    if scenario.proposer_boost_root.is_zero() {
        return attestation_score;
    }
    let boosted = descends_from(scenario, scenario.proposer_boost_root, root);
    attestation_score
        + if boosted {
            compute_proposer_score(scenario)
        } else {
            0
        }
}

fn reference_head(scenario: &Scenario) -> Root {
    let mut viable = HashSet::new();
    filter_block_tree(scenario, scenario.justified.root, &mut viable);
    let mut head = scenario.justified.root;
    loop {
        let children: Vec<Root> = viable
            .iter()
            .copied()
            .filter(|child| scenario.blocks[child].1 == head)
            .collect();
        let Some(best) = children
            .into_iter()
            .max_by_key(|&child| (reference_weight(scenario, child), child))
        else {
            return head;
        };
        head = best;
    }
}
