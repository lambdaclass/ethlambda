//! What a block or an epoch paid each validator, as the Beacon API's
//! `rewards/*` endpoints report it.
//!
//! The state transition only ever moves balances, and a balance also moves for
//! withdrawals, deposits and penalties, so none of these amounts can be read
//! off a pair of states. Three accountings, all in Gwei:
//!
//! - [`compute_block_rewards`]: what a block's proposer earned from each kind
//!   of operation it included. Nothing is recomputed: the block is replayed on
//!   its parent's post-state and each operation reports what it credited, to a
//!   [`RewardCollector`].
//! - [`EpochRewardSnapshot`]: what each validator earned or lost for its
//!   attestations of one epoch, by component.
//! - [`compute_sync_committee_rewards`]: what a block's sync aggregate paid or
//!   cost each member of the sync committee, the proposer's share left out.
//!
//! # Phase0
//!
//! Phase0 pays a proposer for including an attestation at an epoch boundary,
//! not in the block, and the reward goes to whoever included the vote first. A
//! phase0 block therefore has no reward of its own to report, and it has no
//! sync committee either: both block accountings refuse one with
//! [`RewardsError::UnsupportedFork`]. Attestation rewards exist in every fork.

use std::collections::BTreeMap;

use crate::beacon::block_production::advance_to_slot;
use crate::beacon::config::Config;
use crate::beacon::constants::{
    self, TIMELY_HEAD_FLAG_INDEX, TIMELY_SOURCE_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX,
};
use crate::beacon::containers::{BeaconState, SignedBeaconBlock};
use crate::beacon::error::{Error, verify};
use crate::beacon::fork::ForkName;
use crate::beacon::helpers::accessors::{
    CommitteeCache, CommitteeCacheExt, PubkeyIndexCache, get_block_root, get_block_root_at_slot,
    get_current_epoch, get_previous_epoch, get_total_active_balance,
};
use crate::beacon::helpers::altair::base_reward_per_increment;
use crate::beacon::helpers::math::integer_squareroot;
use crate::beacon::helpers::misc::compute_epoch_at_slot;
use crate::beacon::helpers::participation::{EpochFlags, EpochSummary};
use crate::beacon::helpers::predicates::is_active_validator;
use crate::beacon::preset;
use crate::beacon::primitives::{BlsPubkey, Epoch, Gwei, HashTreeRoot as _, Slot, ValidatorIndex};
use crate::beacon::stf::altair::{sync_committee_indices, sync_participant_reward};
use crate::beacon::stf::block::BlockProcessingOptions;
use crate::beacon::stf::epoch::altair::next_inactivity_score;
use crate::beacon::stf::epoch::justification::JustificationState;
use crate::beacon::stf::epoch::{
    get_attesting_balance, get_matching_source_attestations, get_matching_target_attestations,
};
use crate::beacon::stf::{ExecutionEngine, OwnedBlockCaches, apply_block_with_rewards};
use crate::beacon::{lean_block_unreachable, lean_fork_unreachable, lean_state_unreachable};

/// Why a reward could not be computed.
#[derive(Debug, thiserror::Error)]
pub enum RewardsError {
    /// The block's fork does not define the reward asked for. The caller asked
    /// for something that does not exist, so an API answers this as a bad
    /// request and never with a later fork's formula.
    #[error("{fork} blocks carry no rewards of their own")]
    UnsupportedFork { fork: ForkName },

    /// The state given as the block's parent has been advanced past the block,
    /// so the block can no longer be applied to it.
    #[error("the parent state is at slot {state_slot}, past the block's slot {block_slot}")]
    StatePastBlock { state_slot: Slot, block_slot: Slot },

    /// The state is not at the last slot of an epoch that has a previous one,
    /// so the votes of that previous epoch are not all in, or do not exist.
    #[error("a state at slot {slot} does not settle an epoch's attestations")]
    NotAnAccountingState { slot: Slot },

    /// The state transition refused the block or the state.
    #[error(transparent)]
    StateTransition(#[from] Error),
}

/// This module's own results. The helpers below that only do arithmetic keep
/// the state transition's [`crate::beacon::Result`], which `?` converts.
pub type Result<T> = core::result::Result<T, RewardsError>;

// ---------------------------------------------------------------------------
// Block rewards
// ---------------------------------------------------------------------------

/// Is told what each operation of a block credits the block's proposer, while
/// the block is processed.
///
/// Block processing is generic over it, so importing a block, which passes
/// [`NoopRewardCollector`], compiles to the same code as if it did not exist:
/// the amounts reported are the ones the operations already computed to credit.
pub trait RewardCollector {
    /// One attestation's inclusion reward, rounded for that attestation.
    /// Never called for a phase0 block.
    fn attestation(&mut self, reward: Gwei) -> crate::beacon::Result<()>;
    /// The proposer's share of the sync aggregate's reward.
    fn sync_aggregate(&mut self, reward: Gwei) -> crate::beacon::Result<()>;
    /// One proposer slashing's whistleblower reward.
    fn proposer_slashing(&mut self, reward: Gwei) -> crate::beacon::Result<()>;
    /// One attester slashing's whistleblower rewards, over everyone it slashed.
    fn attester_slashing(&mut self, reward: Gwei) -> crate::beacon::Result<()>;
}

/// Keeps nothing. What every block is processed with unless its rewards were
/// asked for.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopRewardCollector;

impl RewardCollector for NoopRewardCollector {
    #[inline(always)]
    fn attestation(&mut self, _: Gwei) -> crate::beacon::Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn sync_aggregate(&mut self, _: Gwei) -> crate::beacon::Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn proposer_slashing(&mut self, _: Gwei) -> crate::beacon::Result<()> {
        Ok(())
    }

    #[inline(always)]
    fn attester_slashing(&mut self, _: Gwei) -> crate::beacon::Result<()> {
        Ok(())
    }
}

/// Sums what a block's operations credit its proposer, by kind.
#[derive(Debug, Clone, Copy, Default)]
pub struct BlockRewardCollector {
    attestations: Gwei,
    sync_aggregate: Gwei,
    proposer_slashings: Gwei,
    attester_slashings: Gwei,
}

impl BlockRewardCollector {
    /// What was collected, as the rewards of `proposer_index`. Only meaningful
    /// once the block has been processed without an error.
    pub fn into_report(self, proposer_index: ValidatorIndex) -> BlockRewardReport {
        BlockRewardReport {
            proposer_index,
            attestations: self.attestations,
            sync_aggregate: self.sync_aggregate,
            proposer_slashings: self.proposer_slashings,
            attester_slashings: self.attester_slashings,
        }
    }
}

impl RewardCollector for BlockRewardCollector {
    fn attestation(&mut self, reward: Gwei) -> crate::beacon::Result<()> {
        add(&mut self.attestations, reward)
    }

    fn sync_aggregate(&mut self, reward: Gwei) -> crate::beacon::Result<()> {
        add(&mut self.sync_aggregate, reward)
    }

    fn proposer_slashing(&mut self, reward: Gwei) -> crate::beacon::Result<()> {
        add(&mut self.proposer_slashings, reward)
    }

    fn attester_slashing(&mut self, reward: Gwei) -> crate::beacon::Result<()> {
        add(&mut self.attester_slashings, reward)
    }
}

fn add(total: &mut Gwei, reward: Gwei) -> crate::beacon::Result<()> {
    *total = total
        .checked_add(reward)
        .ok_or(Error::ArithmeticOverflow("block rewards"))?;
    Ok(())
}

/// What a block's proposer earned from the operations it included.
///
/// Consensus rewards only: not the execution payload's fees or a builder's
/// bid, and not what the proposer earned as an attester or a sync committee
/// member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRewardReport {
    pub proposer_index: u64,
    pub attestations: u64,
    pub sync_aggregate: u64,
    pub proposer_slashings: u64,
    pub attester_slashings: u64,
}

impl BlockRewardReport {
    /// The sum of every kind.
    pub fn total(&self) -> Result<u64> {
        let mut total = 0;
        for reward in [
            self.attestations,
            self.sync_aggregate,
            self.proposer_slashings,
            self.attester_slashings,
        ] {
            add(&mut total, reward)?;
        }
        Ok(total)
    }
}

/// What `block`'s proposer earned from including its operations.
///
/// `parent_post_state` is the post-state of the block's parent, at the
/// parent's slot or advanced through empty slots since, but not past the
/// block's. The block is applied to a copy of it in full, its signatures and
/// its state root checked, so an `Ok` also says that the state and the block
/// belong together. What is not checked is the execution payload: its validity
/// is the execution client's to judge and no reward depends on it.
///
/// An altair block on a phase0 parent is an altair block: the copy is upgraded
/// on the way to its slot.
///
/// A gloas parent has this one post-state, whether or not its payload was
/// revealed: a payload envelope is verified against it and changes nothing in
/// it. The payload is applied by the block that builds on it, as its first
/// step, and the block's own bid says whether it does. That can decide a
/// reward, since a head vote only counts if it agrees with the block about the
/// parent's payload, and replaying the block is what gets it right.
pub fn compute_block_rewards(
    parent_post_state: &BeaconState,
    block: &SignedBeaconBlock,
    config: &Config,
) -> Result<BlockRewardReport> {
    let mut state = advance_to_block(parent_post_state, block, config)?;
    let mut collector = BlockRewardCollector::default();
    apply_block_with_rewards(
        &mut state,
        block,
        true,
        config,
        &ExecutionEngine::valid(),
        OwnedBlockCaches::default().caches(),
        BlockProcessingOptions::default(),
        &mut collector,
    )?;
    Ok(collector.into_report(block.proposer_index()))
}

/// The state `block` is processed on: `parent_post_state` advanced to the
/// block's slot, across every epoch and fork boundary between them.
///
/// Refuses a phase0 block, a state already past the block, and a state that is
/// not the parent's: for a sync committee's rewards nothing downstream would
/// notice, and another branch's state gives plausible wrong numbers.
fn advance_to_block(
    parent_post_state: &BeaconState,
    block: &SignedBeaconBlock,
    config: &Config,
) -> Result<BeaconState> {
    match block.fork_name() {
        // The block's fork and not the state's: the first altair block has a
        // phase0 parent.
        // PQ's block processing is its own, and accounts for no rewards.
        fork @ (ForkName::Phase0 | ForkName::Pq) => {
            return Err(RewardsError::UnsupportedFork { fork });
        }
        ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra
        | ForkName::Fulu
        | ForkName::Gloas
        | ForkName::Heze => {}
        ForkName::Lean => lean_block_unreachable("beacon rewards"),
    }
    // Checked here because `advance_to_slot` hands such a state back as it is.
    if parent_post_state.slot() > block.slot() {
        return Err(RewardsError::StatePastBlock {
            state_slot: parent_post_state.slot(),
            block_slot: block.slot(),
        });
    }

    let state = advance_to_slot(parent_post_state, block.slot(), config)?;
    verify(
        state.fork_name() == block.fork_name(),
        "the block's fork matches the state's",
    )?;
    verify(
        block.parent_root() == state.latest_block_header().hash_tree_root(),
        "block.parent_root == hash_tree_root(state.latest_block_header)",
    )?;
    Ok(state)
}

// ---------------------------------------------------------------------------
// Sync committee rewards
// ---------------------------------------------------------------------------

/// What a block's sync aggregate paid (positive) or cost (negative) one
/// validator, over every committee seat it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncCommitteeReward {
    pub validator_index: ValidatorIndex,
    pub reward: i64,
}

/// What `block`'s sync aggregate paid or cost each member of the sync
/// committee, in ascending validator order.
///
/// `parent_post_state` is as in [`compute_block_rewards`]. The committee is
/// read once the state has reached the block's slot, so the first block of a
/// sync committee period is judged by the committee that period starts with.
/// Nothing in a block, a gloas parent's payload included, changes what is read
/// here: the committee, the effective balances and who is active now only move
/// between epochs.
///
/// The committee is drawn with replacement, so one validator can hold several
/// seats, and each one counts: a validator whose seats cancel out is reported
/// with a reward of zero, not left out. The amounts are nominal: a penalty is
/// reported in full even where the balance it was charged to had less to give.
/// The proposer's own share is part of [`BlockRewardReport::sync_aggregate`].
///
/// `pubkey_indices` resolves the committee's keys; whatever it cannot vouch for
/// is searched for in the registry. The block is not verified here.
pub fn compute_sync_committee_rewards(
    parent_post_state: &BeaconState,
    block: &SignedBeaconBlock,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<Vec<SyncCommitteeReward>> {
    let members =
        compute_sync_committee_member_rewards(parent_post_state, block, config, pubkey_indices)?;
    Ok(members.into_iter().map(|(_, reward)| reward).collect())
}

/// [`compute_sync_committee_rewards`], each member's reward beside the public
/// key its seats hold in the committee of the state the block is processed on.
///
/// The key comes from that committee, the one the rewards are computed for,
/// and never from a registry: the parent's could lack a member, since the
/// epoch boundaries between it and the block can append validators.
pub fn compute_sync_committee_member_rewards(
    parent_post_state: &BeaconState,
    block: &SignedBeaconBlock,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<Vec<(BlsPubkey, SyncCommitteeReward)>> {
    let state = advance_to_block(parent_post_state, block, config)?;
    let sync_aggregate = block.sync_aggregate().ok_or(Error::SpecAssert(
        "a block from altair on carries a sync aggregate",
    ))?;

    let participant_reward = sync_participant_reward(get_total_active_balance(&state)?)?;
    let participant_reward = signed(participant_reward)?;

    let (committee, _) = state.sync_committees()?;
    let seats = sync_committee_indices(&state, pubkey_indices)?;
    let mut keys: BTreeMap<ValidatorIndex, BlsPubkey> = BTreeMap::new();
    let mut rewards: BTreeMap<ValidatorIndex, i64> = BTreeMap::new();
    for (seat, (validator_index, pubkey)) in
        seats.into_iter().zip(committee.pubkeys.iter()).enumerate()
    {
        keys.entry(validator_index).or_insert(*pubkey);
        let participated = sync_aggregate
            .sync_committee_bits
            .get(seat)
            .unwrap_or(false);
        let seat_delta = if participated {
            participant_reward
        } else {
            -participant_reward
        };
        // Accumulated, not assigned: see above on repeated seats.
        let reward = rewards.entry(validator_index).or_default();
        *reward = reward
            .checked_add(seat_delta)
            .ok_or(Error::ArithmeticOverflow("sync committee rewards"))?;
    }

    rewards
        .into_iter()
        .map(|(validator_index, reward)| {
            let pubkey = keys
                .get(&validator_index)
                .copied()
                .ok_or(Error::SpecAssert("every rewarded validator holds a seat"))?;
            Ok((
                pubkey,
                SyncCommitteeReward {
                    validator_index,
                    reward,
                },
            ))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Attestation rewards
// ---------------------------------------------------------------------------

/// Number of votes an attestation carries: source, target and head, at the
/// positions the `TIMELY_*_FLAG_INDEX` constants name.
const VOTES: usize = constants::PARTICIPATION_FLAG_WEIGHTS.len();

/// One validator's attestation rewards (positive) and penalties (negative) for
/// an epoch, by component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationRewardComponents {
    pub source: i64,
    pub target: i64,
    pub head: i64,
    /// What the validator earned for its vote being included, more the sooner
    /// it was. Only phase0 accounting has it. What the including proposer
    /// earned for the same vote is not part of it: see
    /// [`EpochRewardSnapshot::proposer_inclusion_rewards`].
    pub inclusion_delay: Option<i64>,
    pub inactivity: i64,
}

/// An [`AttestationRewardComponents`] and whose it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationReward {
    pub validator_index: ValidatorIndex,
    pub components: AttestationRewardComponents,
}

/// What a validator with `effective_balance` would have got for voting
/// correctly and being included at once, in the epoch as it actually went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdealAttestationReward {
    pub effective_balance: Gwei,
    pub components: AttestationRewardComponents,
}

/// Everything one effective balance decides about a validator's rewards.
#[derive(Debug, Clone, Copy)]
struct BalanceRewards {
    effective_balance: Gwei,
    /// What each vote earns when it was cast in time and matched.
    cast: [i64; VOTES],
    /// What each vote costs when it was not; never positive.
    missed: [i64; VOTES],
    /// The inactivity component of a validator whose target vote counted, and
    /// of one whose target vote did not. From altair on the second also
    /// depends on the validator's own inactivity score, so it is zero here and
    /// [`VoteRecord::Altair`] completes it.
    inactivity: i64,
    inactivity_without_target: i64,
    /// What phase0 pays an attester included after the minimum delay. Zero in
    /// every other fork, which has no such component.
    inclusion_at_once: i64,
}

/// What an epoch's accounting keeps per validator beside its flags and its
/// effective balance, which is where the forks differ.
#[derive(Debug)]
enum VoteRecord {
    Phase0 {
        /// Each validator's own inclusion reward.
        inclusion_rewards: Box<[i64]>,
        /// What each proposer earned for the votes it was first to include,
        /// ascending by validator. At most one entry per block.
        proposer_inclusion_rewards: Box<[(ValidatorIndex, Gwei)]>,
    },
    Altair {
        /// Each validator's inactivity score, as the epoch's penalties read it.
        inactivity_scores: Box<[u64]>,
        /// `INACTIVITY_SCORE_BIAS * INACTIVITY_PENALTY_QUOTIENT`, for the fork.
        penalty_denominator: u128,
    },
}

/// In [`EpochRewardSnapshot::effective_balance_increments`], a validator whose
/// balance [`EpochRewardSnapshot::balance_rewards`] has no row for.
const UNTABLED: u16 = u16::MAX;

/// What every validator earned or lost for its attestations of one epoch.
///
/// Built once per epoch in one pass over the registry, then read many times: a
/// validator's rewards are a few array lookups, with no state behind them. It
/// holds eleven bytes per validator (about 10.5 MiB for a million), plus a
/// table with one row per whole-increment effective balance, since nothing but
/// its votes, its inactivity score and its effective balance tells two
/// validators apart.
///
/// Every row was checked to be representable when the snapshot was built, so
/// reading one cannot fail.
#[derive(Debug)]
pub struct EpochRewardSnapshot {
    epoch: Epoch,
    flags: Box<[EpochFlags]>,
    /// Each validator's row in `balance_rewards`, or [`UNTABLED`].
    effective_balance_increments: Box<[u16]>,
    /// Indexed by whole increments, from zero to the largest effective balance
    /// the epoch's fork allows.
    balance_rewards: Box<[BalanceRewards]>,
    /// The validators whose effective balance is not in the table, ascending by
    /// index: one above the table's end, or one that is not a whole number of
    /// increments, which rounding to a row would misprice. No chain produces
    /// either, so this is empty outside test vectors.
    untabled: Box<[(usize, BalanceRewards)]>,
    votes: VoteRecord,
}

/// The attestation rewards that `state` settles: those for the attestations of
/// its previous epoch.
///
/// `state` is the canonical state at the last slot of the epoch after the
/// rewarded one, after that slot's block if it had one, and before any epoch
/// processing. An attestation can be included throughout that epoch, so no
/// earlier state has all of them. Runs what epoch processing runs before it
/// pays anyone, justification and then the inactivity scores, and stops there:
/// no flag has been rotated and no balance moved.
///
/// The last slot's own `process_slot` is not needed first. It records the roots
/// of a slot nothing here asks about: an attestation's head is at an earlier
/// slot than the block including it, and a checkpoint's root is at its epoch's
/// first slot.
///
/// The formulas are those of `state`'s fork, which for the epoch before a fork
/// is the fork's, not the rewarded epoch's own.
pub fn compute_attestation_rewards_from_accounting_state(
    state: &BeaconState,
    config: &Config,
) -> Result<EpochRewardSnapshot> {
    let last_slot_of_epoch = preset::slots_per_epoch() - 1;
    if get_current_epoch(state) == constants::GENESIS_EPOCH
        || state.slot() % preset::slots_per_epoch() != last_slot_of_epoch
    {
        return Err(RewardsError::NotAnAccountingState { slot: state.slot() });
    }
    snapshot(state, config, EpochSteps::Run)
}

/// The attestation rewards and penalties `state` would be charged as it
/// stands, its finality and inactivity scores taken as already up to date.
///
/// What the specification's own delta functions (`get_flag_index_deltas` and
/// its siblings) compute from a state, and so what the official `rewards`
/// vectors check. For a state no epoch step has run on yet, use
/// [`compute_attestation_rewards_from_accounting_state`].
pub fn compute_attestation_rewards_from_pre_epoch_state(
    state: &BeaconState,
    config: &Config,
) -> Result<EpochRewardSnapshot> {
    snapshot(state, config, EpochSteps::AlreadyRun)
}

/// Whether the epoch steps that come before rewards, justification and the
/// inactivity updates, are still to be run on a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EpochSteps {
    Run,
    AlreadyRun,
}

impl EpochSteps {
    /// Whether justification is to be weighed: never in the first two epochs,
    /// where the specification skips it.
    fn weighs_justification(self, current_epoch: Epoch) -> bool {
        self == Self::Run && current_epoch > constants::GENESIS_EPOCH + 1
    }
}

fn snapshot(
    state: &BeaconState,
    config: &Config,
    steps: EpochSteps,
) -> Result<EpochRewardSnapshot> {
    match state.fork_name() {
        ForkName::Phase0 => phase0_snapshot(state, steps),
        ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra
        | ForkName::Fulu
        | ForkName::Gloas
        | ForkName::Heze => altair_snapshot(state, config, steps),
        // PQ's epoch processing is its own (`stf::pq`), with its own rewards,
        // which this accounting does not follow.
        fork @ ForkName::Pq => Err(RewardsError::UnsupportedFork { fork }),
        ForkName::Lean => lean_state_unreachable("attestation rewards"),
    }
}

impl EpochRewardSnapshot {
    /// The epoch whose attestations are rewarded.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// How many validators the registry held.
    pub fn validator_count(&self) -> usize {
        self.flags.len()
    }

    /// How many bytes the snapshot keeps on the heap, for a cache to charge it
    /// by.
    pub fn heap_bytes(&self) -> usize {
        let votes = match &self.votes {
            VoteRecord::Phase0 {
                inclusion_rewards,
                proposer_inclusion_rewards,
            } => size_of_val(&**inclusion_rewards) + size_of_val(&**proposer_inclusion_rewards),
            VoteRecord::Altair {
                inactivity_scores, ..
            } => size_of_val(&**inactivity_scores),
        };
        votes
            + size_of_val(&*self.flags)
            + size_of_val(&*self.effective_balance_increments)
            + size_of_val(&*self.balance_rewards)
            + size_of_val(&*self.untabled)
    }

    /// One validator's rewards, or `None` if the registry has no such
    /// validator. All zero for a registered validator that the epoch neither
    /// rewards nor penalizes (one not yet active, or already withdrawable).
    pub fn reward(&self, validator_index: ValidatorIndex) -> Option<AttestationReward> {
        let index = usize::try_from(validator_index).ok()?;
        let flags = *self.flags.get(index)?;
        Some(AttestationReward {
            validator_index,
            components: self.components(index, flags),
        })
    }

    /// Every eligible validator's rewards, in ascending validator order. One
    /// pass, nothing allocated.
    ///
    /// Eligible means active in the rewarded epoch, or slashed and not yet
    /// withdrawable; nobody else has rewards.
    pub fn rewards(&self) -> impl Iterator<Item = AttestationReward> + '_ {
        self.flags
            .iter()
            .enumerate()
            .filter(|(_, flags)| flags.is_eligible())
            .map(|(index, &flags)| AttestationReward {
                validator_index: index as ValidatorIndex,
                components: self.components(index, flags),
            })
    }

    /// The ideal rewards at each effective balance from one increment to the
    /// largest the rewarded epoch allowed, ascending.
    pub fn ideal_rewards(&self) -> impl ExactSizeIterator<Item = IdealAttestationReward> + '_ {
        // The row for zero prices validators, and is not a balance to aim for.
        self.balance_rewards[1..]
            .iter()
            .map(|balance| IdealAttestationReward {
                effective_balance: balance.effective_balance,
                components: AttestationRewardComponents {
                    source: balance.cast[TIMELY_SOURCE_FLAG_INDEX],
                    target: balance.cast[TIMELY_TARGET_FLAG_INDEX],
                    head: balance.cast[TIMELY_HEAD_FLAG_INDEX],
                    inclusion_delay: self.is_phase0().then_some(balance.inclusion_at_once),
                    inactivity: balance.inactivity,
                },
            })
    }

    /// What each proposer earned for including attestations, ascending by
    /// validator: phase0's epoch boundary pays them together with the
    /// attesters. Empty from altair on, where each block pays its own (see
    /// [`BlockRewardReport::attestations`]).
    pub fn proposer_inclusion_rewards(&self) -> &[(ValidatorIndex, Gwei)] {
        match &self.votes {
            VoteRecord::Phase0 {
                proposer_inclusion_rewards,
                ..
            } => proposer_inclusion_rewards,
            VoteRecord::Altair { .. } => &[],
        }
    }

    fn is_phase0(&self) -> bool {
        matches!(self.votes, VoteRecord::Phase0 { .. })
    }

    /// The row of the validator at `index`, which is in the registry.
    fn balance_rewards(&self, index: usize) -> &BalanceRewards {
        match self.effective_balance_increments[index] {
            UNTABLED => {
                let position = self
                    .untabled
                    .binary_search_by_key(&index, |(index, _)| *index)
                    .expect("every untabled validator has an entry");
                &self.untabled[position].1
            }
            increments => &self.balance_rewards[increments as usize],
        }
    }

    /// The rewards of the validator at `index`, which is in the registry and
    /// has `flags`.
    fn components(&self, index: usize, flags: EpochFlags) -> AttestationRewardComponents {
        if !flags.is_eligible() {
            return AttestationRewardComponents {
                source: 0,
                target: 0,
                head: 0,
                inclusion_delay: self.is_phase0().then_some(0),
                inactivity: 0,
            };
        }

        let balance = self.balance_rewards(index);
        let vote = |flag_index: usize| {
            if flags.participated(flag_index) {
                balance.cast[flag_index]
            } else {
                balance.missed[flag_index]
            }
        };
        let (inclusion_delay, inactivity) = match &self.votes {
            VoteRecord::Phase0 {
                inclusion_rewards, ..
            } => {
                let inactivity = if flags.participated(TIMELY_TARGET_FLAG_INDEX) {
                    balance.inactivity
                } else {
                    balance.inactivity_without_target
                };
                (Some(inclusion_rewards[index]), inactivity)
            }
            VoteRecord::Altair {
                inactivity_scores,
                penalty_denominator,
            } => {
                let inactivity = inactivity_penalty(
                    flags,
                    balance.effective_balance,
                    inactivity_scores[index],
                    *penalty_denominator,
                )
                .expect("computed for every validator when the snapshot was built");
                (None, inactivity)
            }
        };
        AttestationRewardComponents {
            source: vote(TIMELY_SOURCE_FLAG_INDEX),
            target: vote(TIMELY_TARGET_FLAG_INDEX),
            head: vote(TIMELY_HEAD_FLAG_INDEX),
            inclusion_delay,
            inactivity,
        }
    }

    /// Prices every validator of the epoch with `price`, which is the fork's
    /// reward formulas over one effective balance.
    fn build(
        state: &BeaconState,
        config: &Config,
        validators: impl ExactSizeIterator<Item = (EpochFlags, Gwei)>,
        price: impl Fn(Gwei) -> crate::beacon::Result<BalanceRewards>,
        votes: VoteRecord,
    ) -> Result<Self> {
        let epoch = get_previous_epoch(state);
        let largest = max_effective_balance(fork_of_rewarded_epoch(state, config));
        let balance_rewards = (0..=largest / preset::EFFECTIVE_BALANCE_INCREMENT)
            .map(|increments| price(increments * preset::EFFECTIVE_BALANCE_INCREMENT))
            .collect::<crate::beacon::Result<Box<[_]>>>()?;

        let mut flags = Vec::with_capacity(validators.len());
        let mut effective_balance_increments = Vec::with_capacity(validators.len());
        let mut untabled = Vec::new();
        for (index, (validator_flags, effective_balance)) in validators.enumerate() {
            flags.push(validator_flags);
            effective_balance_increments.push(
                match table_row(effective_balance, balance_rewards.len()) {
                    Some(row) => row,
                    None => {
                        untabled.push((index, price(effective_balance)?));
                        UNTABLED
                    }
                },
            );
            // Computed for the error alone: see the type's documentation. The
            // amounts in `balance_rewards` and `untabled` were checked as they
            // were priced, so this is the only one left.
            if let VoteRecord::Altair {
                inactivity_scores,
                penalty_denominator,
            } = &votes
            {
                inactivity_penalty(
                    validator_flags,
                    effective_balance,
                    inactivity_scores[index],
                    *penalty_denominator,
                )?;
            }
        }

        Ok(Self {
            epoch,
            flags: flags.into(),
            effective_balance_increments: effective_balance_increments.into(),
            balance_rewards,
            untabled: untabled.into(),
            votes,
        })
    }
}

/// The row an effective balance has in a table of `rows` whole-increment
/// balances, or `None` if it has none or its number does not fit.
fn table_row(effective_balance: Gwei, rows: usize) -> Option<u16> {
    if !effective_balance.is_multiple_of(preset::EFFECTIVE_BALANCE_INCREMENT) {
        return None;
    }
    let increments = effective_balance / preset::EFFECTIVE_BALANCE_INCREMENT;
    let row = u16::try_from(increments).ok()?;
    (row != UNTABLED && usize::from(row) < rows).then_some(row)
}

/// The fork of the epoch `state` settles, which is the state's own unless the
/// chain upgraded at the epoch boundary between them.
fn fork_of_rewarded_epoch(state: &BeaconState, config: &Config) -> ForkName {
    let epoch = get_previous_epoch(state);
    if epoch < state.fork().epoch {
        config.fork_at_epoch(epoch)
    } else {
        state.fork_name()
    }
}

fn max_effective_balance(fork: ForkName) -> Gwei {
    match fork {
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb => preset::MAX_EFFECTIVE_BALANCE,
        ForkName::Electra | ForkName::Fulu | ForkName::Gloas | ForkName::Heze => {
            preset::MAX_EFFECTIVE_BALANCE_ELECTRA
        }
        // [Modified in Izar:EIP8561]
        ForkName::Pq => preset::MAX_EFFECTIVE_BALANCE_IZAR,
        ForkName::Lean => lean_fork_unreachable("max_effective_balance"),
    }
}

/// The epoch-wide quantities every reward formula reads.
struct EpochTerms {
    total_active_balance: Gwei,
    /// Per vote, the unslashed balance that cast it.
    participating_balance: [Gwei; VOTES],
    /// Epochs since finality, after justification.
    finality_delay: Epoch,
}

impl EpochTerms {
    /// Whether the chain is in an inactivity leak.
    fn is_leaking(&self) -> bool {
        self.finality_delay > preset::MIN_EPOCHS_TO_INACTIVITY_PENALTY
    }

    fn active_increments(&self) -> u64 {
        self.total_active_balance / preset::EFFECTIVE_BALANCE_INCREMENT
    }

    fn participating_increments(&self, flag_index: usize) -> u64 {
        self.participating_balance[flag_index] / preset::EFFECTIVE_BALANCE_INCREMENT
    }
}

/// `get_finality_delay`, for a finalized epoch that justification may just have
/// moved in a copy of the state's checkpoints.
fn finality_delay(
    state: &BeaconState,
    justification: &JustificationState,
) -> crate::beacon::Result<Epoch> {
    get_previous_epoch(state)
        .checked_sub(justification.finalized_checkpoint.epoch)
        .ok_or(Error::ArithmeticOverflow(
            "get_previous_epoch(state) - finalized_checkpoint.epoch",
        ))
}

/// The product of `numerator` over the product of `denominator`, rounded down.
///
/// In `u128`, checked: the specification rejects a state whose `uint64`
/// arithmetic overflows, and a reward that wrapped would be reported as a
/// plausible number.
fn ratio(numerator: &[u64], denominator: &[u64]) -> crate::beacon::Result<u64> {
    let product = |factors: &[u64]| {
        factors.iter().try_fold(1u128, |product, &factor| {
            product.checked_mul(u128::from(factor))
        })
    };
    product(numerator)
        .zip(product(denominator))
        .and_then(|(numerator, denominator)| numerator.checked_div(denominator))
        .and_then(|quotient| u64::try_from(quotient).ok())
        .ok_or(Error::ArithmeticOverflow("attestation rewards"))
}

/// An amount as the positive side of a signed one.
fn signed(amount: Gwei) -> crate::beacon::Result<i64> {
    i64::try_from(amount).map_err(|_| Error::ArithmeticOverflow("a reward in i64"))
}

// -- Altair onward ----------------------------------------------------------

/// The accounting from altair on: participation flags, and inactivity
/// penalties that follow each validator's own score.
fn altair_snapshot(
    state: &BeaconState,
    config: &Config,
    steps: EpochSteps,
) -> Result<EpochRewardSnapshot> {
    let weighs_justification = steps.weighs_justification(get_current_epoch(state));
    let summary = EpochSummary::build(state, weighs_justification)?;
    let totals = summary.totals();

    // On a copy of the few fields it reads, so the state is never cloned.
    let mut justification = JustificationState::from_state(state);
    if weighs_justification {
        justification.weigh(
            totals.total_active_balance,
            totals.previous_epoch_flags[TIMELY_TARGET_FLAG_INDEX],
            totals.current_epoch_target,
            |epoch| get_block_root(state, epoch),
        )?;
    }
    let terms = EpochTerms {
        total_active_balance: totals.total_active_balance,
        participating_balance: totals.previous_epoch_flags,
        finality_delay: finality_delay(state, &justification)?,
    };

    let (_, _, scores) = state.altair_validator_lists()?;
    let score_count = scores.len();
    let mut scores = scores.iter().copied();
    let inactivity_scores = summary
        .iter()
        .enumerate()
        .map(|(index, (flags, _))| {
            let score = scores.next();
            if !flags.is_eligible() {
                // Nothing reads it, and the epoch leaves it alone too.
                return Ok(score.unwrap_or_default());
            }
            let score = score.ok_or(Error::IndexOutOfBounds {
                index,
                len: score_count,
            })?;
            match steps {
                EpochSteps::Run => next_inactivity_score(score, flags, terms.is_leaking(), config),
                EpochSteps::AlreadyRun => Ok(score),
            }
        })
        .collect::<crate::beacon::Result<Box<[_]>>>()?;
    let votes = VoteRecord::Altair {
        inactivity_scores,
        penalty_denominator: u128::from(config.inactivity_score_bias)
            * u128::from(preset::retuned::inactivity_penalty_quotient(
                state.fork_name(),
            )),
    };

    EpochRewardSnapshot::build(
        state,
        config,
        summary.iter(),
        |effective_balance| altair_balance_rewards(effective_balance, &terms),
        votes,
    )
}

/// Altair's flag rewards and penalties for one effective balance.
fn altair_balance_rewards(
    effective_balance: Gwei,
    terms: &EpochTerms,
) -> crate::beacon::Result<BalanceRewards> {
    let base_reward = ratio(
        &[
            effective_balance / preset::EFFECTIVE_BALANCE_INCREMENT,
            base_reward_per_increment(terms.total_active_balance),
        ],
        &[],
    )?;

    let mut cast = [0; VOTES];
    let mut missed = [0; VOTES];
    for flag_index in 0..VOTES {
        let weight = constants::PARTICIPATION_FLAG_WEIGHTS[flag_index];
        // A leak withholds every reward, rather than paying it and taking it
        // back as phase0 does.
        if !terms.is_leaking() {
            cast[flag_index] = signed(ratio(
                &[
                    base_reward,
                    weight,
                    terms.participating_increments(flag_index),
                ],
                &[terms.active_increments(), constants::WEIGHT_DENOMINATOR],
            )?)?;
        }
        // A missed head vote costs nothing.
        if flag_index != TIMELY_HEAD_FLAG_INDEX {
            missed[flag_index] = -signed(ratio(
                &[base_reward, weight],
                &[constants::WEIGHT_DENOMINATOR],
            )?)?;
        }
    }
    Ok(BalanceRewards {
        effective_balance,
        cast,
        missed,
        inactivity: 0,
        inactivity_without_target: 0,
        inclusion_at_once: 0,
    })
}

/// The inactivity penalty from altair on, as a negative amount: for an eligible
/// validator whose target vote did not count, leak or no leak, in proportion to
/// its score.
fn inactivity_penalty(
    flags: EpochFlags,
    effective_balance: Gwei,
    score: u64,
    denominator: u128,
) -> crate::beacon::Result<i64> {
    if !flags.is_eligible() || flags.participated(TIMELY_TARGET_FLAG_INDEX) {
        return Ok(0);
    }
    // Two 64-bit factors cannot overflow the product.
    let penalty = (u128::from(effective_balance) * u128::from(score))
        .checked_div(denominator)
        .and_then(|penalty| i64::try_from(penalty).ok())
        .ok_or(Error::ArithmeticOverflow("inactivity penalty"))?;
    Ok(-penalty)
}

// -- Phase0 -----------------------------------------------------------------

/// The inclusion that pays for a validator's vote: its first at the smallest
/// delay.
#[derive(Debug, Clone, Copy)]
struct Inclusion {
    delay: u64,
    proposer_index: ValidatorIndex,
}

/// Phase0's accounting: the previous epoch's pending attestations, replayed
/// against the block roots the state remembers.
///
/// Each attestation's committee is walked once, where the specification asks
/// for the attesters of each vote kind, and of each attestation, separately.
fn phase0_snapshot(state: &BeaconState, steps: EpochSteps) -> Result<EpochRewardSnapshot> {
    let current_epoch = get_current_epoch(state);
    let previous_epoch = get_previous_epoch(state);
    let validator_count = state.validator_count();

    let mut votes = vec![0u8; validator_count];
    let mut inclusions: Vec<Option<Inclusion>> = vec![None; validator_count];
    let committees = CommitteeCache::default();
    for attestation in get_matching_source_attestations(state, previous_epoch)? {
        let data = &attestation.data;
        // Each vote only counts if the one before it does.
        let mut cast = 1 << TIMELY_SOURCE_FLAG_INDEX;
        if data.target.root == get_block_root(state, previous_epoch)? {
            cast |= 1 << TIMELY_TARGET_FLAG_INDEX;
            if data.beacon_block_root == get_block_root_at_slot(state, data.slot)? {
                cast |= 1 << TIMELY_HEAD_FLAG_INDEX;
            }
        }

        let epoch_committees = committees.committees(state, compute_epoch_at_slot(data.slot));
        let committee = epoch_committees.committee(data.slot, data.index)?;
        for (position, &attester) in committee.iter().enumerate() {
            if !attestation.aggregation_bits.get(position).unwrap_or(false) {
                continue;
            }
            let attester = attester as usize;
            votes[attester] |= cast;
            // Strictly sooner: among equal delays the first one included wins.
            let inclusion = &mut inclusions[attester];
            if inclusion.is_none_or(|best| attestation.inclusion_delay < best.delay) {
                *inclusion = Some(Inclusion {
                    delay: attestation.inclusion_delay,
                    proposer_index: attestation.proposer_index,
                });
            }
        }
    }

    let mut total_active_balance: Gwei = 0;
    let mut participating_balance = [0 as Gwei; VOTES];
    let mut validators = Vec::with_capacity(validator_count);
    for (index, validator) in state.iter_validators().enumerate() {
        let effective_balance = validator.effective_balance;
        if is_active_validator(validator, current_epoch) {
            total_active_balance = total_active_balance.saturating_add(effective_balance);
        }
        // A slashed validator's votes count for nothing, not even its own
        // inclusion.
        if validator.slashed {
            votes[index] = 0;
            inclusions[index] = None;
        }
        for (flag_index, balance) in participating_balance.iter_mut().enumerate() {
            if votes[index] & (1 << flag_index) != 0 {
                *balance = balance.saturating_add(effective_balance);
            }
        }
        let eligible = is_active_validator(validator, previous_epoch)
            || (validator.slashed && previous_epoch + 1 < validator.withdrawable_epoch);
        validators.push((
            EpochFlags::from_votes(votes[index], eligible),
            effective_balance,
        ));
    }
    let floor = |balance: Gwei| balance.max(preset::EFFECTIVE_BALANCE_INCREMENT);
    let total_active_balance = floor(total_active_balance);
    let participating_balance = participating_balance.map(floor);

    let mut justification = JustificationState::from_state(state);
    if steps.weighs_justification(current_epoch) {
        let current_target = get_matching_target_attestations(state, current_epoch)?;
        justification.weigh(
            total_active_balance,
            participating_balance[TIMELY_TARGET_FLAG_INDEX],
            get_attesting_balance(state, &current_target)?,
            |epoch| get_block_root(state, epoch),
        )?;
    }
    let terms = EpochTerms {
        total_active_balance,
        participating_balance,
        finality_delay: finality_delay(state, &justification)?,
    };

    let mut inclusion_rewards = vec![0i64; validator_count];
    let mut proposer_inclusion_rewards: BTreeMap<ValidatorIndex, Gwei> = BTreeMap::new();
    for (index, inclusion) in inclusions.iter().enumerate() {
        let Some(inclusion) = inclusion else {
            continue;
        };
        if inclusion.proposer_index >= validator_count as u64 {
            return Err(Error::UnknownValidator(inclusion.proposer_index).into());
        }
        let shares = InclusionShares::of(phase0_base_reward(validators[index].1, &terms)?);
        inclusion_rewards[index] = signed(ratio(&[shares.attester], &[inclusion.delay])?)?;
        add(
            proposer_inclusion_rewards
                .entry(inclusion.proposer_index)
                .or_default(),
            shares.proposer,
        )?;
    }

    EpochRewardSnapshot::build(
        state,
        // Phase0 is the first fork, so the schedule is never asked which one
        // came before it.
        &Config::active(),
        validators.into_iter(),
        |effective_balance| phase0_balance_rewards(effective_balance, &terms),
        VoteRecord::Phase0 {
            inclusion_rewards: inclusion_rewards.into(),
            proposer_inclusion_rewards: proposer_inclusion_rewards.into_iter().collect(),
        },
    )
}

fn phase0_base_reward(effective_balance: Gwei, terms: &EpochTerms) -> crate::beacon::Result<Gwei> {
    let scaled = ratio(
        &[effective_balance, preset::BASE_REWARD_FACTOR],
        &[integer_squareroot(terms.total_active_balance)],
    )?;
    Ok(scaled / constants::BASE_REWARDS_PER_EPOCH)
}

/// How phase0 splits the base reward paid for a vote's inclusion.
struct InclusionShares {
    proposer: Gwei,
    /// What the attester gets when included at the minimum delay. A later
    /// inclusion divides it.
    attester: Gwei,
}

impl InclusionShares {
    fn of(base_reward: Gwei) -> Self {
        let proposer = base_reward / preset::PROPOSER_REWARD_QUOTIENT;
        Self {
            proposer,
            attester: base_reward - proposer,
        }
    }
}

/// Phase0's rewards and penalties for one effective balance.
fn phase0_balance_rewards(
    effective_balance: Gwei,
    terms: &EpochTerms,
) -> crate::beacon::Result<BalanceRewards> {
    let base_reward = phase0_base_reward(effective_balance, terms)?;
    let shares = InclusionShares::of(base_reward);

    let mut cast = [0; VOTES];
    for (flag_index, reward) in cast.iter_mut().enumerate() {
        *reward = signed(if terms.is_leaking() {
            // Paid in full, for the inactivity penalty below to take back.
            base_reward
        } else {
            ratio(
                &[base_reward, terms.participating_increments(flag_index)],
                &[terms.active_increments()],
            )?
        })?;
    }

    // What a leak takes back from everyone, and what it takes on top from a
    // validator that did not vote for the target.
    let (cancelled, leaked) = if terms.is_leaking() {
        let best_case = ratio(&[constants::BASE_REWARDS_PER_EPOCH, base_reward], &[])?;
        let leaked = ratio(
            &[effective_balance, terms.finality_delay],
            &[preset::inactivity_penalty_quotient()],
        )?;
        (signed(best_case - shares.proposer)?, signed(leaked)?)
    } else {
        (0, 0)
    };
    let without_target = cancelled
        .checked_add(leaked)
        .ok_or(Error::ArithmeticOverflow("inactivity penalty"))?;

    Ok(BalanceRewards {
        effective_balance,
        cast,
        missed: [-signed(base_reward)?; VOTES],
        inactivity: -cancelled,
        inactivity_without_target: -without_target,
        inclusion_at_once: signed(ratio(
            &[shares.attester],
            &[preset::MIN_ATTESTATION_INCLUSION_DELAY],
        )?)?,
    })
}

#[cfg(any(test, feature = "test-utils"))]
pub mod reference;
#[cfg(test)]
mod tests;
