//! A second accounting of rewards, and the blocks it accounts for.
//!
//! [`super`]'s reports are checked against this: formulas written out with the
//! specification's numbers as literals, and the specification-shaped delta
//! functions the epoch transition keeps as references. All it takes from the
//! module it checks is the shape of a report. The blocks come with it because
//! a proposer's reward depends on what the block carries, and what each vote
//! earns is only known to whoever made it.
//!
//! Compiled for this crate's tests and, through the `test-utils` feature, for
//! the fuzz harness.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use super::{AttestationRewardComponents, BlockRewardReport, SyncCommitteeReward};
use crate::beacon::block_production::{advance_to_slot, empty_sync_aggregate};
use crate::beacon::bls;
use crate::beacon::config::Config;
use crate::beacon::constants::{
    self, TIMELY_HEAD_FLAG_INDEX, TIMELY_SOURCE_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX,
};
use crate::beacon::containers::shared::{
    AttestationData, BeaconBlockHeader, Checkpoint, ProposerSlashing, SignedBeaconBlockHeader,
};
use crate::beacon::containers::{
    BeaconState, SignedBeaconBlock, altair, bellatrix, capella, deneb, electra, gloas, heze, phase0,
};
use crate::beacon::error::{Error, Result};
use crate::beacon::fork::ForkName;
use crate::beacon::helpers::accessors::{
    get_beacon_committee, get_beacon_proposer_index, get_block_root, get_block_root_at_slot,
    get_current_epoch, get_domain, get_previous_epoch, get_randao_mix, get_total_active_balance,
    get_total_balance,
};
use crate::beacon::helpers::finality::{get_eligible_validator_indices, is_in_inactivity_leak};
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_signing_root};
use crate::beacon::helpers::participation_reference;
use crate::beacon::helpers::test_state::sign_for;
use crate::beacon::lean_state_unreachable;
use crate::beacon::preset;
use crate::beacon::primitives::{
    BlsPubkey, BlsSignature, DomainType, Epoch, ExecutionBlockHash, Gwei, HashTreeRoot as _, Root,
    Slot, ValidatorIndex,
};
use crate::beacon::stf::bellatrix::compute_timestamp_at_slot;
use crate::beacon::stf::block::{BlockProcessingOptions, process_block};
use crate::beacon::stf::epoch::{
    get_matching_source_attestations, get_unslashed_attesting_indices, justification,
    rewards as phase0_reference,
};
use crate::beacon::stf::{ExecutionEngine, OwnedBlockCaches};

/// One increment of effective balance, in Gwei.
pub const ETH: Gwei = 1_000_000_000;

// -- Blocks -----------------------------------------------------------------

/// The votes an attestation can earn, by participation flag bit.
pub const SOURCE: u8 = 1 << 0;
pub const TARGET: u8 = 1 << 1;
pub const HEAD: u8 = 1 << 2;
/// The weights of the three votes, by flag bit.
const WEIGHTS: [u64; 3] = [14, 26, 14];

/// An attestation by some members of its slot's first committee, for the
/// block at that slot, or the last one before it.
#[derive(Debug, Clone)]
pub struct Vote {
    pub slot: Slot,
    pub members: Range<usize>,
    pub wrong_target: bool,
    /// Gloas and heze only: whether the attesters saw the attested block's
    /// payload.
    pub payload_present: bool,
    /// The flags the specification grants this vote in the block that carries
    /// it, whoever already holds them ([`earned_flags`] works them out).
    pub earns: u8,
}

impl Vote {
    pub fn new(slot: Slot, members: Range<usize>, earns: u8) -> Self {
        Self {
            slot,
            members,
            wrong_target: false,
            payload_present: false,
            earns,
        }
    }

    pub fn data(&self, state: &BeaconState) -> AttestationData {
        let epoch = compute_epoch_at_slot(self.slot);
        AttestationData {
            slot: self.slot,
            index: self.payload_present.into(),
            beacon_block_root: get_block_root_at_slot(state, self.slot).unwrap(),
            source: if epoch == get_current_epoch(state) {
                state.current_justified_checkpoint()
            } else {
                state.previous_justified_checkpoint()
            },
            target: Checkpoint {
                epoch,
                root: if self.wrong_target {
                    Root::repeat_byte(0xee)
                } else {
                    get_block_root(state, epoch).unwrap()
                },
            },
        }
    }

    pub fn attesters(&self, state: &BeaconState) -> Vec<ValidatorIndex> {
        get_beacon_committee(state, self.slot, 0).unwrap()[self.members.clone()].to_vec()
    }

    fn signature(&self, state: &BeaconState) -> BlsSignature {
        let data = self.data(state);
        sign_together(
            state,
            &self.attesters(state),
            constants::DOMAIN_BEACON_ATTESTER,
            data.target.epoch,
            data.hash_tree_root(),
        )
    }

    fn phase0(&self, state: &BeaconState) -> phase0::Attestation {
        let committee = get_beacon_committee(state, self.slot, 0).unwrap();
        let mut aggregation_bits = phase0::AggregationBits::with_length(committee.len()).unwrap();
        for position in self.members.clone() {
            aggregation_bits.set(position, true).unwrap();
        }
        phase0::Attestation {
            aggregation_bits,
            data: self.data(state),
            signature: self.signature(state),
        }
    }

    fn electra(&self, state: &BeaconState) -> electra::Attestation {
        let committee = get_beacon_committee(state, self.slot, 0).unwrap();
        let mut aggregation_bits = electra::AggregationBits::with_length(committee.len()).unwrap();
        for position in self.members.clone() {
            aggregation_bits.set(position, true).unwrap();
        }
        let mut committee_bits = electra::CommitteeBits::default();
        committee_bits.set(0, true).unwrap();
        electra::Attestation {
            aggregation_bits,
            data: self.data(state),
            signature: self.signature(state),
            committee_bits,
        }
    }
}

/// Whether an attestation at `slot` names the block proposed at that very slot,
/// as the block roots say (`is_attestation_same_slot`): in gloas it then has
/// no payload status to vote on, and claiming one refuses it.
pub fn is_for_its_own_slot(state: &BeaconState, slot: Slot) -> bool {
    slot == 0
        || get_block_root_at_slot(state, slot).unwrap()
            != get_block_root_at_slot(state, slot - 1).unwrap()
}

/// The flags the specification grants `vote` in a block at `state`'s slot
/// (`get_attestation_participation_flag_indices`), whoever already holds them.
///
/// [`Vote::data`] always names the right source and the canonical head, so what
/// is left to judge is the target, how late the vote is, and in gloas whether
/// it agrees with the block, which builds on its parent's payload or not
/// (`on_full_parent`), about that payload.
pub fn earned_flags(state: &BeaconState, vote: &Vote, on_full_parent: bool) -> u8 {
    let delay = state.slot() - vote.slot;
    let epoch_slots = preset::slots_per_epoch();
    // `isqrt(SLOTS_PER_EPOCH)`, by the definition of the square root.
    let source_window = (0..)
        .take_while(|slots| slots * slots <= epoch_slots)
        .last();
    let payload_matches =
        is_for_its_own_slot(state, vote.slot) || vote.payload_present == on_full_parent;

    let mut flags = 0;
    if delay <= source_window.unwrap_or(0) {
        flags |= SOURCE;
    }
    // Deneb dropped the target's deadline, which for earlier forks is how long
    // a vote can be included at all.
    if !vote.wrong_target && (state.fork_name() >= ForkName::Deneb || delay <= epoch_slots) {
        flags |= TARGET;
    }
    if !vote.wrong_target
        && delay == 1
        && (!state.fork_name().has_payload_envelopes() || payload_matches)
    {
        flags |= HEAD;
    }
    flags
}

/// What a block carries beside the fields every block has.
#[derive(Debug, Clone)]
pub struct Operations {
    pub votes: Vec<Vote>,
    /// Proposers caught signing two headers.
    pub double_proposals: Vec<ValidatorIndex>,
    /// The attesters of each of two conflicting attestations, each ascending.
    pub double_votes: Vec<[Vec<ValidatorIndex>; 2]>,
    pub sync_aggregate: altair::SyncAggregate,
    /// Gloas and heze only: whether the block builds on its parent's payload.
    pub on_full_parent: bool,
}

impl Operations {
    pub fn votes(votes: Vec<Vote>) -> Self {
        Self {
            votes,
            double_proposals: Vec::new(),
            double_votes: Vec::new(),
            sync_aggregate: empty_sync_aggregate(),
            on_full_parent: true,
        }
    }
}

fn sign(
    state: &BeaconState,
    signer: ValidatorIndex,
    domain_type: DomainType,
    epoch: Epoch,
    root: Root,
) -> BlsSignature {
    let domain = get_domain(state, domain_type, Some(epoch));
    sign_for(signer as usize, compute_signing_root(root, domain))
}

fn sign_together(
    state: &BeaconState,
    signers: &[ValidatorIndex],
    domain_type: DomainType,
    epoch: Epoch,
    root: Root,
) -> BlsSignature {
    let signatures: Vec<_> = signers
        .iter()
        .map(|&signer| sign(state, signer, domain_type, epoch, root))
        .collect();
    bls::aggregate(&signatures).unwrap()
}

fn double_proposal(state: &BeaconState, proposer_index: ValidatorIndex) -> ProposerSlashing {
    let signed_header = |body_root: u8| {
        let message = BeaconBlockHeader {
            slot: state.slot(),
            proposer_index,
            body_root: Root::repeat_byte(body_root),
            ..Default::default()
        };
        SignedBeaconBlockHeader {
            signature: sign(
                state,
                proposer_index,
                constants::DOMAIN_BEACON_PROPOSER,
                get_current_epoch(state),
                message.hash_tree_root(),
            ),
            message,
        }
    };
    ProposerSlashing {
        signed_header_1: signed_header(1),
        signed_header_2: signed_header(2),
    }
}

/// Two votes for the same target epoch and different heads, by `attesters[0]`
/// and `attesters[1]`.
fn double_vote(
    state: &BeaconState,
    attesters: &[Vec<ValidatorIndex>; 2],
) -> electra::AttesterSlashing {
    let epoch = get_current_epoch(state);
    let indexed = |attesters: &[ValidatorIndex], head: u8| {
        let data = AttestationData {
            beacon_block_root: Root::repeat_byte(head),
            target: Checkpoint {
                epoch,
                root: Root::ZERO,
            },
            ..Default::default()
        };
        electra::IndexedAttestation {
            attesting_indices: attesters.to_vec().try_into().unwrap(),
            data,
            signature: sign_together(
                state,
                attesters,
                constants::DOMAIN_BEACON_ATTESTER,
                epoch,
                data.hash_tree_root(),
            ),
        }
    };
    electra::AttesterSlashing {
        attestation_1: indexed(&attesters[0], 1),
        attestation_2: indexed(&attesters[1], 2),
    }
}

fn phase0_double_vote(slashing: electra::AttesterSlashing) -> phase0::AttesterSlashing {
    let indexed = |attestation: electra::IndexedAttestation| phase0::IndexedAttestation {
        attesting_indices: attestation.attesting_indices.to_vec().try_into().unwrap(),
        data: attestation.data,
        signature: attestation.signature,
    };
    phase0::AttesterSlashing {
        attestation_1: indexed(slashing.attestation_1),
        attestation_2: indexed(slashing.attestation_2),
    }
}

/// Runs `$body` on the signed block of whichever fork with block rewards this
/// is.
macro_rules! on_signed_block {
    ($block:expr, $signed:ident => $body:expr) => {
        match $block {
            SignedBeaconBlock::Altair($signed) => $body,
            SignedBeaconBlock::Bellatrix($signed) => $body,
            SignedBeaconBlock::Capella($signed) => $body,
            SignedBeaconBlock::Deneb($signed) => $body,
            SignedBeaconBlock::Electra($signed) => $body,
            SignedBeaconBlock::Fulu($signed) => $body,
            SignedBeaconBlock::Gloas($signed) => $body,
            SignedBeaconBlock::Heze($signed) => $body,
            SignedBeaconBlock::Phase0(_) | SignedBeaconBlock::Lean(_) => {
                unreachable!("has no block rewards")
            }
        }
    };
}

/// The block `state`'s proposer makes of `operations` on `state`, which is
/// already at the block's slot, and that block's post-state. Valid in full
/// when the operations are: the accounting verifies the block it is given.
pub fn block_on(
    state: &BeaconState,
    operations: &Operations,
    config: &Config,
) -> Result<(SignedBeaconBlock, BeaconState)> {
    let epoch = get_current_epoch(state);
    let proposer_index = get_beacon_proposer_index(state)?;
    let parent_root = state.latest_block_header().hash_tree_root();
    let prev_randao = get_randao_mix(state, epoch);
    let timestamp = compute_timestamp_at_slot(state, state.slot(), config);
    let randao_reveal = sign(
        state,
        proposer_index,
        constants::DOMAIN_RANDAO,
        epoch,
        epoch.hash_tree_root(),
    );
    let double_proposals: Vec<_> = operations
        .double_proposals
        .iter()
        .map(|&proposer| double_proposal(state, proposer))
        .collect();
    let double_votes = operations
        .double_votes
        .iter()
        .map(|attesters| double_vote(state, attesters));
    let votes = operations.votes.iter();
    // A gloas or heze proposer's own bid, on its parent's payload or not.
    let self_built_bid = || gloas::SignedExecutionPayloadBid {
        message: gloas::ExecutionPayloadBid {
            parent_block_hash: if operations.on_full_parent {
                PARENT_BLOCK_HASH
            } else {
                GRANDPARENT_BLOCK_HASH
            },
            parent_block_root: parent_root,
            block_hash: ExecutionBlockHash::repeat_byte(0x12),
            prev_randao,
            builder_index: constants::BUILDER_INDEX_SELF_BUILD,
            slot: state.slot(),
            ..Default::default()
        },
        signature: BlsSignature(bls::G2_POINT_AT_INFINITY),
    };

    macro_rules! unsigned {
        ($variant:ident, $container:ident, $body:expr, $attestations:expr, $slashings:expr) => {{
            let body = $container::BeaconBlockBody {
                randao_reveal,
                proposer_slashings: double_proposals.try_into().unwrap(),
                attester_slashings: $slashings.collect::<Vec<_>>().try_into().unwrap(),
                attestations: $attestations.collect::<Vec<_>>().try_into().unwrap(),
                sync_aggregate: operations.sync_aggregate.clone(),
                ..$body
            };
            SignedBeaconBlock::$variant($container::SignedBeaconBlock {
                message: $container::BeaconBlock {
                    slot: state.slot(),
                    proposer_index,
                    parent_root,
                    state_root: Root::ZERO,
                    body,
                },
                signature: BlsSignature::default(),
            })
        }};
    }
    macro_rules! with_payload {
        ($container:ident) => {{
            let mut body = $container::BeaconBlockBody::empty();
            body.execution_payload.prev_randao = prev_randao;
            body.execution_payload.timestamp = timestamp;
            body
        }};
    }
    let phase0_votes = votes.clone().map(|vote| vote.phase0(state));
    let electra_votes = votes.map(|vote| vote.electra(state));
    let phase0_double_votes = double_votes.clone().map(phase0_double_vote);
    let mut block = match state.fork_name() {
        ForkName::Altair => unsigned!(
            Altair,
            altair,
            altair::BeaconBlockBody::default(),
            phase0_votes,
            phase0_double_votes
        ),
        // Before its merge, a bellatrix chain's payloads are all empty.
        ForkName::Bellatrix => unsigned!(
            Bellatrix,
            bellatrix,
            bellatrix::BeaconBlockBody::empty(),
            phase0_votes,
            phase0_double_votes
        ),
        ForkName::Capella => unsigned!(
            Capella,
            capella,
            with_payload!(capella),
            phase0_votes,
            phase0_double_votes
        ),
        ForkName::Deneb => unsigned!(
            Deneb,
            deneb,
            with_payload!(deneb),
            phase0_votes,
            phase0_double_votes
        ),
        ForkName::Electra => unsigned!(
            Electra,
            electra,
            with_payload!(electra),
            electra_votes,
            double_votes
        ),
        ForkName::Fulu => unsigned!(
            Fulu,
            electra,
            with_payload!(electra),
            electra_votes,
            double_votes
        ),
        ForkName::Gloas => {
            let mut body = gloas::BeaconBlockBody::empty();
            body.signed_execution_payload_bid = self_built_bid();
            unsigned!(
                Gloas,
                gloas,
                body,
                electra_votes.map(|vote| gloas::Attestation::from(&vote)),
                double_votes.map(|slashing| gloas::AttesterSlashing::from(&slashing))
            )
        }
        // Gloas's block without eth1 data and deposits, on gloas's bid.
        ForkName::Heze => {
            let mut body = heze::BeaconBlockBody::empty();
            body.signed_execution_payload_bid = self_built_bid();
            unsigned!(
                Heze,
                heze,
                body,
                electra_votes.map(|vote| gloas::Attestation::from(&vote)),
                double_votes.map(|slashing| gloas::AttesterSlashing::from(&slashing))
            )
        }
        ForkName::Phase0 | ForkName::Lean => unreachable!("has no block rewards"),
    };

    let mut post_state = state.clone();
    process_block(
        &mut post_state,
        &block,
        config,
        &ExecutionEngine::valid(),
        OwnedBlockCaches::default().caches(),
        BlockProcessingOptions::default(),
    )?;
    post_state.apply_pending_mutations();
    let state_root = post_state.hash_tree_root();
    on_signed_block!(&mut block, signed => signed.message.state_root = state_root);
    let signature = sign(
        state,
        proposer_index,
        constants::DOMAIN_BEACON_PROPOSER,
        epoch,
        block.message_hash_tree_root(),
    );
    on_signed_block!(&mut block, signed => signed.signature = signature);
    Ok((block, post_state))
}

const GRANDPARENT_BLOCK_HASH: ExecutionBlockHash = ExecutionBlockHash::repeat_byte(0x10);
const PARENT_BLOCK_HASH: ExecutionBlockHash = ExecutionBlockHash::repeat_byte(0x11);

/// `state` advanced to `slot`, as the post-state of a block there, whose
/// payload a gloas or heze block can build on ([`Operations::on_full_parent`]).
pub fn parent_at(state: &BeaconState, slot: Slot, config: &Config) -> Result<BeaconState> {
    let mut state = advance_to_slot(state, slot, config)?;
    *state.latest_block_header_mut() = BeaconBlockHeader {
        slot,
        parent_root: Root::repeat_byte(1),
        body_root: Root::repeat_byte(2),
        ..Default::default()
    };
    let parent_bid = |execution_requests_root| gloas::ExecutionPayloadBid {
        parent_block_hash: GRANDPARENT_BLOCK_HASH,
        block_hash: PARENT_BLOCK_HASH,
        builder_index: constants::BUILDER_INDEX_SELF_BUILD,
        slot,
        execution_requests_root,
        ..Default::default()
    };
    match &mut state {
        BeaconState::Gloas(inner) => {
            inner.latest_block_hash = GRANDPARENT_BLOCK_HASH;
            inner.latest_execution_payload_bid =
                parent_bid(gloas::ExecutionRequests::default().hash_tree_root());
        }
        // Heze's requests list carries EIP-8483's two registration lists.
        BeaconState::Heze(inner) => {
            inner.latest_block_hash = GRANDPARENT_BLOCK_HASH;
            inner.latest_execution_payload_bid =
                parent_bid(heze::ExecutionRequests::default().hash_tree_root());
        }
        // Their blocks carry the payload itself, so there is no bid to set up.
        BeaconState::Phase0(_)
        | BeaconState::Altair(_)
        | BeaconState::Bellatrix(_)
        | BeaconState::Capella(_)
        | BeaconState::Deneb(_)
        | BeaconState::Electra(_)
        | BeaconState::Fulu(_) => {}
        BeaconState::Lean(_) => lean_state_unreachable("parent_at"),
    }
    Ok(state)
}

/// A sync committee whose seats go to `members` in turn.
pub fn committee_of(state: &BeaconState, members: Range<ValidatorIndex>) -> altair::SyncCommittee {
    let pubkeys: Vec<BlsPubkey> = members
        .cycle()
        .take(preset::sync_committee_size())
        .map(|member| state.validator(member).unwrap().pubkey)
        .collect();
    altair::SyncCommittee {
        aggregate_pubkey: bls::eth_aggregate_pubkeys(&pubkeys).unwrap(),
        pubkeys: pubkeys.try_into().unwrap(),
    }
}

/// The validator in each seat of `state`'s sync committee, looked up the way
/// the specification writes it.
pub fn seat_holders(state: &BeaconState) -> Vec<ValidatorIndex> {
    let index_of: HashMap<BlsPubkey, ValidatorIndex> = state
        .iter_validators()
        .zip(0..)
        .map(|(validator, index)| (validator.pubkey, index))
        .collect();
    let (committee, _) = state.sync_committees().unwrap();
    committee
        .pubkeys
        .iter()
        .map(|pubkey| index_of[pubkey])
        .collect()
}

/// `state`'s sync committee signing the previous slot's block, from the seats
/// `signs` names.
pub fn sync_aggregate(state: &BeaconState, signs: impl Fn(usize) -> bool) -> altair::SyncAggregate {
    let previous_slot = state.slot() - 1;
    let root = get_block_root_at_slot(state, previous_slot).unwrap();
    let mut aggregate = empty_sync_aggregate();
    let mut signers = Vec::new();
    for (seat, holder) in seat_holders(state).into_iter().enumerate() {
        if signs(seat) {
            aggregate.sync_committee_bits.set(seat, true).unwrap();
            signers.push(holder);
        }
    }
    // An aggregate nobody signed carries the infinity signature instead.
    if !signers.is_empty() {
        aggregate.sync_committee_signature = sign_together(
            state,
            &signers,
            constants::DOMAIN_SYNC_COMMITTEE,
            compute_epoch_at_slot(previous_slot),
            root,
        );
    }
    aggregate
}

/// `get_base_reward_per_increment`, and the increments behind it.
fn base_reward_per_increment(state: &BeaconState) -> (Gwei, u64) {
    let epoch = state.slot() / preset::slots_per_epoch();
    let active: Gwei = state
        .iter_validators()
        .filter(|validator| validator.activation_epoch <= epoch && epoch < validator.exit_epoch)
        .map(|validator| validator.effective_balance)
        .sum::<Gwei>()
        .max(ETH);
    (ETH * 64 / active.isqrt(), active / ETH)
}

/// Each vote's `proposer_reward_numerator`: what the flags it is the first to
/// set are worth.
pub fn proposer_reward_numerators(state: &BeaconState, votes: &[Vote]) -> Vec<u64> {
    let (base_reward_per_increment, _) = base_reward_per_increment(state);
    let (previous, current, _) = state.altair_validator_lists().unwrap();
    let mut held: [Vec<u8>; 2] = [previous, current].map(|flags| flags.iter().copied().collect());
    votes
        .iter()
        .map(|vote| {
            let in_current_epoch = compute_epoch_at_slot(vote.slot) == get_current_epoch(state);
            let held = &mut held[usize::from(in_current_epoch)];
            let mut numerator = 0;
            for attester in vote.attesters(state) {
                let gained = vote.earns & !held[attester as usize];
                held[attester as usize] |= gained;
                let weight: u64 = (0..WEIGHTS.len())
                    .filter(|flag| gained & (1 << flag) != 0)
                    .map(|flag| WEIGHTS[flag])
                    .sum();
                let increments = state.validator(attester).unwrap().effective_balance / ETH;
                numerator += increments * base_reward_per_increment * weight;
            }
            numerator
        })
        .collect()
}

/// What the block made of `operations` on `state` pays its proposer and its
/// sync committee, from the specification's formulas and the operations alone.
pub fn block_rewards(
    state: &BeaconState,
    operations: &Operations,
) -> (BlockRewardReport, Vec<SyncCommitteeReward>) {
    let whistleblower_quotient = if state.fork_name() >= ForkName::Electra {
        4096
    } else {
        512
    };
    let epoch = state.slot() / preset::slots_per_epoch();
    let mut slashed: BTreeSet<ValidatorIndex> = state
        .iter_validators()
        .zip(0..)
        .filter(|(validator, _)| validator.slashed)
        .map(|(_, index)| index)
        .collect();
    // A validator that is slashed already, not active yet or withdrawable pays
    // nothing for being named again.
    let mut slash = |index: ValidatorIndex| {
        let validator = state.validator(index).unwrap();
        let slashable = validator.activation_epoch <= epoch && epoch < validator.withdrawable_epoch;
        if slashable && slashed.insert(index) {
            validator.effective_balance / whistleblower_quotient
        } else {
            0
        }
    };
    let proposer_slashings = operations
        .double_proposals
        .iter()
        .map(|&index| slash(index))
        .sum();
    let attester_slashings = operations
        .double_votes
        .iter()
        .flat_map(|[first, second]| first.iter().filter(|index| second.contains(index)))
        .map(|&index| slash(index))
        .sum();

    let (base_reward_per_increment, active_increments) = base_reward_per_increment(state);
    let participant_reward = base_reward_per_increment * active_increments * 2
        / 64
        / preset::slots_per_epoch()
        / preset::sync_committee_size() as u64;
    let mut sync_rewards: BTreeMap<ValidatorIndex, i64> = BTreeMap::new();
    let mut signatures = 0;
    for (seat, holder) in seat_holders(state).into_iter().enumerate() {
        let signed = operations.sync_aggregate.sync_committee_bits.get(seat) == Some(true);
        signatures += u64::from(signed);
        *sync_rewards.entry(holder).or_insert(0) += if signed {
            participant_reward as i64
        } else {
            -(participant_reward as i64)
        };
    }

    let report = BlockRewardReport {
        proposer_index: get_beacon_proposer_index(state).unwrap(),
        attestations: proposer_reward_numerators(state, &operations.votes)
            .iter()
            .map(|numerator| numerator / 448)
            .sum(),
        sync_aggregate: signatures * (participant_reward * 8 / 56),
        proposer_slashings,
        attester_slashings,
    };
    let sync_rewards = sync_rewards
        .into_iter()
        .map(|(validator_index, reward)| SyncCommitteeReward {
            validator_index,
            reward,
        })
        .collect();
    (report, sync_rewards)
}

// -- Epochs -----------------------------------------------------------------

/// Runs on `state` what an epoch's transition does ahead of its attestation
/// rewards, one step at a time, the way the specification writes it:
/// justification, then the inactivity scores.
pub fn settle_epoch(state: &mut BeaconState, config: &Config) -> Result<()> {
    if state.fork_name() == ForkName::Phase0 {
        return justification::process_justification_and_finalization(state, config);
    }
    let previous = get_previous_epoch(state);
    let current = get_current_epoch(state);
    // Not in the first two epochs, whose checkpoints are placeholders.
    if current > constants::GENESIS_EPOCH + 1 {
        let on_target = |epoch| {
            participation_reference::get_unslashed_participating_indices(
                state,
                TIMELY_TARGET_FLAG_INDEX,
                epoch,
            )
        };
        let total = get_total_active_balance(state)?;
        let previous_target = get_total_balance(state, &on_target(previous)?)?;
        let current_target = get_total_balance(state, &on_target(current)?)?;
        justification::weigh_justification_and_finalization(
            state,
            total,
            previous_target,
            current_target,
        )?;
    }
    update_inactivity_scores(state)
}

/// `process_inactivity_updates`, whose own reference does not take a gloas
/// state.
fn update_inactivity_scores(state: &mut BeaconState) -> Result<()> {
    let on_target = participation_reference::get_unslashed_participating_indices(
        state,
        TIMELY_TARGET_FLAG_INDEX,
        get_previous_epoch(state),
    )?;
    let leaking = is_in_inactivity_leak(state)?;
    for index in get_eligible_validator_indices(state) {
        let score = state.inactivity_score_mut(index as usize)?;
        if on_target.contains(&index) {
            *score = score.saturating_sub(1);
        } else {
            *score = score
                .checked_add(4)
                .ok_or(Error::ArithmeticOverflow("inactivity score"))?;
        }
        if !leaking {
            *score = score.saturating_sub(16);
        }
    }
    Ok(())
}

/// Phase0's inclusion rewards: each attester's own, and what each proposer got
/// for including others. The specification's function adds both up in one list,
/// which the two are checked to give.
fn inclusion_rewards(
    state: &BeaconState,
    config: &Config,
) -> Result<(Vec<i64>, BTreeMap<ValidatorIndex, Gwei>)> {
    let attestations = get_matching_source_attestations(state, get_previous_epoch(state))?;
    let attesters = attestations
        .iter()
        .map(|attestation| {
            get_unslashed_attesting_indices(state, std::slice::from_ref(attestation))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut attester_rewards = vec![0i64; state.validator_count()];
    let mut proposer_rewards: BTreeMap<ValidatorIndex, Gwei> = BTreeMap::new();
    for (index, own_reward) in (0..).zip(attester_rewards.iter_mut()) {
        let Some((inclusion, _)) = attestations
            .iter()
            .zip(&attesters)
            .filter(|(_, attesters)| attesters.contains(&index))
            .min_by_key(|(attestation, _)| attestation.inclusion_delay)
        else {
            continue;
        };
        let base_reward = phase0_reference::get_base_reward(state, index)?;
        let proposer_share = base_reward / 8;
        *own_reward = ((base_reward - proposer_share) / inclusion.inclusion_delay) as i64;
        *proposer_rewards
            .entry(inclusion.proposer_index)
            .or_default() += proposer_share;
    }

    let (combined, _) = phase0_reference::get_inclusion_delay_deltas(state, config)?;
    for (index, (combined, own)) in combined.iter().zip(&attester_rewards).enumerate() {
        let as_proposer = proposer_rewards.get(&(index as u64)).copied().unwrap_or(0);
        assert_eq!(*combined as i64, own + as_proposer as i64);
    }
    Ok((attester_rewards, proposer_rewards))
}

/// Every validator's components and every proposer's inclusion rewards for the
/// attestations of `state`'s previous epoch, from the specification's delta
/// functions, in a state whose finality and inactivity scores are up to date
/// ([`settle_epoch`]).
pub fn attestation_rewards(
    state: &BeaconState,
    config: &Config,
) -> Result<(
    Vec<AttestationRewardComponents>,
    BTreeMap<ValidatorIndex, Gwei>,
)> {
    type Deltas = Result<(Vec<Gwei>, Vec<Gwei>)>;
    let net = |deltas: Deltas| -> Result<Vec<i64>> {
        let (rewards, penalties) = deltas?;
        Ok(rewards
            .into_iter()
            .zip(penalties)
            .map(|(reward, penalty)| reward as i64 - penalty as i64)
            .collect())
    };

    let (source, target, head, inactivity, inclusion) = if state.fork_name() == ForkName::Phase0 {
        (
            net(phase0_reference::get_source_deltas(state, config))?,
            net(phase0_reference::get_target_deltas(state, config))?,
            net(phase0_reference::get_head_deltas(state, config))?,
            net(phase0_reference::get_inactivity_penalty_deltas(
                state, config,
            ))?,
            Some(inclusion_rewards(state, config)?),
        )
    } else {
        let flag = |flag| net(participation_reference::get_flag_index_deltas(state, flag));
        (
            flag(TIMELY_SOURCE_FLAG_INDEX)?,
            flag(TIMELY_TARGET_FLAG_INDEX)?,
            flag(TIMELY_HEAD_FLAG_INDEX)?,
            net(participation_reference::get_inactivity_penalty_deltas(
                state, config,
            ))?,
            None,
        )
    };
    let (inclusion_delay, proposers) = inclusion.unzip();
    let components = (0..state.validator_count())
        .map(|index| AttestationRewardComponents {
            source: source[index],
            target: target[index],
            head: head[index],
            inclusion_delay: inclusion_delay
                .as_ref()
                .map(|rewards: &Vec<i64>| rewards[index]),
            inactivity: inactivity[index],
        })
        .collect();
    Ok((components, proposers.unwrap_or_default()))
}
