//! Which light client update is the best of its sync committee period.
//!
//! The first byte's low bit picks the part:
//!
//! - Ranking. Three updates A, B and C, in the schemas of three forks, with
//!   fuzzed participation, committee and finality halves and slots, many of
//!   them at period boundaries and at two thirds of the committee. The node's
//!   comparison ([`is_better_update`]) has to be a strict weak order over them
//!   and answer what this module's own transcription of the specification's
//!   `is_better_update` does, for every pair. Then the same for three updates
//!   known only by the facts kept beside a stored one ([`RankedFacts`]), with
//!   a committee of the mainnet preset's size.
//! - Collection. A fuzzed tree of blocks with sync aggregates, one of which
//!   becomes the head after another. After every move, the best update the
//!   node's collector ([`LightClientCollector`]) keeps for each period has to
//!   be the best of the canonical chain's, by the transcription: a reorg takes
//!   the old branch's updates away however well they rank.

use std::collections::BTreeMap;
use std::sync::Arc;

use ethlambda_blockchain::light_client::LightClientCollector;
use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
use ethlambda_state_transition::beacon::light_client::{
    LightClientHeader, LightClientUpdate, RankedFacts, StateGindices, UpdateRank, altair, deneb,
    floorlog2, gloas, has_sync_committee_supermajority, is_better_update, zero_branch,
};
use ethlambda_storage::backend::InMemoryBackend;
use ethlambda_storage::{ForkCheckpoints, Store};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::altair::{SyncAggregate, SyncCommittee};
use ethlambda_types::beacon::containers::deneb::ExecutionPayloadHeader;
use ethlambda_types::beacon::containers::{BeaconState, SignedBeaconBlock, shared};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{BlsPubkey, Bytes32, Root};
use ethlambda_types::checkpoint::Checkpoint;

use crate::Outcome;
use crate::input::Input;

pub fn fuzz_light_client_ranking(data: &[u8]) -> Outcome {
    crate::select_preset();
    let mut input = Input::new(data);
    if input.bool() {
        collection(&mut input)
    } else {
        ranking(&mut input);
        Outcome::Deep
    }
}

// ---------------------------------------------------------------------------
// The specification's ranking
// ---------------------------------------------------------------------------

/// What the specification's `is_better_update` reads of an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Facts {
    participants: u64,
    committee_size: u64,
    has_next_sync_committee: bool,
    has_finality: bool,
    attested_slot: u64,
    finalized_slot: u64,
    signature_slot: u64,
}

impl Facts {
    fn of(update: &LightClientUpdate) -> Self {
        let bits = &update.sync_aggregate().sync_committee_bits;
        let is_set = |branch: &[Bytes32]| branch.iter().any(|node| *node != Root::ZERO);
        Self {
            participants: (0..bits.len())
                .filter(|seat| bits.get(*seat) == Some(true))
                .count() as u64,
            committee_size: bits.len() as u64,
            has_next_sync_committee: is_set(update.next_sync_committee_branch()),
            has_finality: is_set(update.finality_branch()),
            attested_slot: update.attested_header().beacon().slot,
            finalized_slot: update.finalized_header().beacon().slot,
            signature_slot: update.signature_slot(),
        }
    }

    fn ranked(&self) -> RankedFacts {
        RankedFacts {
            participants: self.participants,
            committee_size: self.committee_size,
            has_next_sync_committee: self.has_next_sync_committee,
            has_finality: self.has_finality,
            attested_slot: self.attested_slot,
            finalized_slot: self.finalized_slot,
            signature_slot: self.signature_slot,
        }
    }
}

/// `compute_sync_committee_period_at_slot`.
fn period_of(slot: u64) -> u64 {
    slot / preset::slots_per_epoch() / preset::epochs_per_sync_committee_period()
}

/// The specification's `is_better_update`, rule for rule.
fn is_better(new: &Facts, old: &Facts) -> bool {
    let max_active_participants = new.committee_size;
    let has_supermajority = |facts: &Facts| facts.participants * 3 >= max_active_participants * 2;
    if has_supermajority(new) != has_supermajority(old) {
        return has_supermajority(new);
    }
    if !has_supermajority(new) && new.participants != old.participants {
        return new.participants > old.participants;
    }

    let has_relevant_sync_committee = |facts: &Facts| {
        facts.has_next_sync_committee
            && period_of(facts.attested_slot) == period_of(facts.signature_slot)
    };
    if has_relevant_sync_committee(new) != has_relevant_sync_committee(old) {
        return has_relevant_sync_committee(new);
    }

    if new.has_finality != old.has_finality {
        return new.has_finality;
    }
    if new.has_finality {
        let has_sync_committee_finality =
            |facts: &Facts| period_of(facts.finalized_slot) == period_of(facts.attested_slot);
        if has_sync_committee_finality(new) != has_sync_committee_finality(old) {
            return has_sync_committee_finality(new);
        }
    }

    if new.participants != old.participants {
        return new.participants > old.participants;
    }
    if new.attested_slot != old.attested_slot {
        return new.attested_slot < old.attested_slot;
    }
    new.signature_slot < old.signature_slot
}

// ---------------------------------------------------------------------------
// Ranking
// ---------------------------------------------------------------------------

fn ranking(input: &mut Input) {
    let updates: [LightClientUpdate; 3] = std::array::from_fn(|_| fuzzed_update(input));
    let facts = updates.each_ref().map(Facts::of);
    for (update, facts) in updates.iter().zip(&facts) {
        assert_eq!(RankedFacts::of(update), facts.ranked(), "an update's facts");
    }
    check_order(
        &facts,
        |new, old| is_better_update(&updates[new], &updates[old]),
        "updates",
    );

    let facts: [Facts; 3] = std::array::from_fn(|_| {
        // Mainnet's committee: two thirds of it is 342 of 512.
        fuzzed_facts(
            input,
            preset::mainnet::SYNC_COMMITTEE_SIZE as u64,
            &[340, 341, 342, 343],
        )
    });
    for facts in &facts {
        assert_eq!(
            has_sync_committee_supermajority(facts.participants, facts.committee_size),
            facts.participants * 3 >= facts.committee_size * 2,
            "two thirds of a committee"
        );
    }
    check_order(
        &facts,
        |new, old| UpdateRank::from(facts[new].ranked()) > UpdateRank::from(facts[old].ranked()),
        "stored updates",
    );
}

/// Checks that `is_better_than(new, old)` is what the specification says for
/// every two of `facts`, and what any comparison of updates has to be: no
/// update better than itself, no two each better than the other, and never a
/// cycle.
fn check_order(facts: &[Facts; 3], is_better_than: impl Fn(usize, usize) -> bool, what: &str) {
    let all = 0..facts.len();
    for new in all.clone() {
        for old in all.clone() {
            let better = is_better_than(new, old);
            assert_eq!(
                better,
                is_better(&facts[new], &facts[old]),
                "{what}: {:?} against {:?}",
                facts[new],
                facts[old]
            );
            assert!(
                !(better && is_better_than(old, new)),
                "{what}: each of two is better than the other"
            );
            if new == old {
                assert!(!better, "{what}: an update better than itself");
            }
            for third in all.clone() {
                if better && is_better_than(old, third) {
                    assert!(is_better_than(new, third), "{what}: not transitive");
                }
            }
        }
    }
}

/// How many of `committee_size` seats signed: often none, one, all, one of
/// `near` (the supermajority threshold), or anything.
fn fuzzed_participants(input: &mut Input, committee_size: u64, near: &[u64]) -> u64 {
    match input.below(8) {
        0 => 0,
        1 => 1,
        2 => committee_size,
        3 => committee_size - 1,
        4 | 5 => near[input.below(near.len() as u64) as usize],
        _ => input.below(committee_size + 1),
    }
}

/// A slot of the first few periods, often at either end of one.
fn fuzzed_slot(input: &mut Input) -> u64 {
    let slots_per_period = preset::slots_per_epoch() * preset::epochs_per_sync_committee_period();
    let offset = match input.below(5) {
        0 => 0,
        1 => 1,
        2 => slots_per_period - 1,
        3 => slots_per_period - 2,
        _ => input.below(slots_per_period),
    };
    input.below(4) * slots_per_period + offset
}

fn fuzzed_facts(input: &mut Input, committee_size: u64, near: &[u64]) -> Facts {
    Facts {
        participants: fuzzed_participants(input, committee_size, near),
        committee_size,
        has_next_sync_committee: input.bool(),
        has_finality: input.bool(),
        attested_slot: fuzzed_slot(input),
        finalized_slot: fuzzed_slot(input),
        signature_slot: fuzzed_slot(input),
    }
}

fn fuzzed_update(input: &mut Input) -> LightClientUpdate {
    // Two thirds of the minimal preset's 32 seats is 22.
    let size = preset::sync_committee_size() as u64;
    let facts = fuzzed_facts(input, size, &[20, 21, 22, 23]);
    let fork = [ForkName::Altair, ForkName::Electra, ForkName::Gloas][input.below(3) as usize];
    let gindices = StateGindices::of(fork);
    // Any nonzero node makes a half present.
    let branch = |gindex: u64, input: &mut Input| {
        let mut branch = vec![Root::ZERO; floorlog2(gindex)];
        let node = input.below(branch.len() as u64) as usize;
        branch[node] = Root::repeat_byte(1 + input.below(255) as u8);
        branch
    };
    let next_sync_committee = facts.has_next_sync_committee.then(|| {
        let mut committee = SyncCommittee::empty();
        committee.aggregate_pubkey = BlsPubkey(input.array());
        (committee, branch(gindices.next_sync_committee, input))
    });
    let finality = facts.has_finality.then(|| {
        (
            header_at(fork, facts.finalized_slot),
            branch(gindices.finalized_root, input),
        )
    });
    let update = LightClientUpdate::new(
        header_at(fork, facts.attested_slot),
        next_sync_committee,
        finality,
        aggregate(facts.participants as usize, input),
        facts.signature_slot,
    )
    .expect("every half is of the fork's schema");
    let expected = Facts {
        finalized_slot: if facts.has_finality {
            facts.finalized_slot
        } else {
            0
        },
        ..facts
    };
    assert_eq!(Facts::of(&update), expected, "the update's facts");
    update
}

/// A header of `fork`'s schema that says nothing of its execution.
fn header_at(fork: ForkName, slot: u64) -> LightClientHeader {
    let beacon = shared::BeaconBlockHeader {
        slot,
        ..Default::default()
    };
    match fork {
        ForkName::Altair => LightClientHeader::Altair(altair::LightClientHeader { beacon }),
        ForkName::Electra => LightClientHeader::Electra(deneb::LightClientHeader {
            beacon,
            execution: ExecutionPayloadHeader::empty(),
            execution_branch: zero_branch(),
        }),
        ForkName::Gloas => LightClientHeader::Gloas(gloas::LightClientHeader {
            beacon,
            execution_block_hash: Root::ZERO,
            execution_branch: zero_branch(),
        }),
        other => unreachable!("no update here is of {other}"),
    }
}

/// `participants` seats of a minimal committee, starting at a fuzzed one.
fn aggregate(participants: usize, input: &mut Input) -> SyncAggregate {
    let mut aggregate = SyncAggregate::default();
    let size = preset::sync_committee_size();
    let first = input.below(size as u64) as usize;
    for seat in 0..participants {
        aggregate
            .sync_committee_bits
            .set((first + seat) % size, true)
            .expect("a seat of the committee");
    }
    aggregate
}

// ---------------------------------------------------------------------------
// Collection
// ---------------------------------------------------------------------------

/// The most blocks a tree has beside its anchor, and how many times its head
/// moves: enough for a few branches over a few periods.
const MAX_BLOCKS: u64 = 12;
const MAX_MOVES: u64 = 6;

/// A block of the tree, as the collector's answer is predicted from it.
struct Block {
    root: Root,
    parent: usize,
    slot: u64,
    participants: u64,
    /// Whether its state's finalized checkpoint names the anchor, which is
    /// stored: an update attesting it then carries a finalized header.
    finalizes_anchor: bool,
}

fn collection(input: &mut Input) -> Outcome {
    let fork = if input.bool() {
        ForkName::Gloas
    } else {
        ForkName::Altair
    };
    let slots_per_period = preset::slots_per_epoch() * preset::epochs_per_sync_committee_period();
    // Never at slot zero, whose block a finalized checkpoint of zero names.
    let anchor_slot = 1 + input.below(2 * slots_per_period);
    let mut chain = Chain::new(fork, anchor_slot);
    for _ in 0..1 + input.below(MAX_BLOCKS) {
        let parent = input.below(chain.blocks.len() as u64) as usize;
        let slot = chain.blocks[parent].slot
            + match input.below(4) {
                0 => 1,
                1 => slots_per_period - 1,
                _ => 1 + input.below(slots_per_period),
            };
        let participants = fuzzed_participants(
            input,
            preset::sync_committee_size() as u64,
            &[20, 21, 22, 23],
        );
        chain.import(parent, slot, participants, input.bool());
    }

    let mut replaced_by_an_inferior_one = false;
    let mut best: BTreeMap<u64, Facts> = BTreeMap::new();
    for _ in 0..1 + input.below(MAX_MOVES) {
        let head = input.below(chain.blocks.len() as u64) as usize;
        chain.move_head(head);
        let expected = chain.best_updates(head);
        for period in 0..=chain.last_period() {
            let expected = expected.get(&period);
            let stored = chain
                .store
                .light_client_best_update(period)
                .expect("an in-memory read");
            let Some(stored) = stored else {
                assert!(
                    expected.is_none(),
                    "period {period}: no best update, where {expected:?} is canonical"
                );
                best.remove(&period);
                continue;
            };
            let Some((signature_root, facts)) = expected else {
                panic!("period {period}: a best update that is not canonical");
            };
            assert_eq!(
                stored.provenance.signature_root, *signature_root,
                "period {period}: the best update, {facts:?} by the specification"
            );
            let update = LightClientUpdate::from_ssz(stored.provenance.fork, &stored.ssz)
                .expect("a stored update decodes");
            assert_eq!(
                Facts::of(&update),
                *facts,
                "period {period}: the best update"
            );
            if let Some(before) = best.insert(period, *facts) {
                replaced_by_an_inferior_one |= is_better(&before, facts);
            }
        }
    }
    Outcome::from_deep(replaced_by_an_inferior_one)
}

/// Blocks of one fork on an anchor, each with its post-state, and the node's
/// collector following their head. No state transition runs: the states only
/// have to agree with their blocks.
struct Chain {
    store: Store,
    collector: LightClientCollector,
    fork: ForkName,
    /// The anchor first.
    blocks: Vec<Block>,
}

impl Chain {
    fn new(fork: ForkName, slot: u64) -> Self {
        let mut config = Config::minimal();
        for scheduled in ForkName::ALL {
            let epoch = if scheduled <= fork { 0 } else { u64::MAX };
            config = config.with_fork_epoch(scheduled, epoch);
        }
        let (root, block, state) = block_and_state(
            fork,
            slot,
            0,
            Root::repeat_byte(0xaa),
            shared::Checkpoint::default(),
            0,
        );
        let backend = Arc::new(InMemoryBackend::new());
        let mut store =
            Store::init_beacon(backend, 0, config, root, Checkpoint { root, slot }, slot);
        insert(&mut store, root, block, state);
        store.index_beacon_anchor(root).expect("an in-memory write");
        let collector = LightClientCollector::resume(&store);
        let mut chain = Self {
            store,
            collector,
            fork,
            blocks: vec![Block {
                root,
                parent: 0,
                slot,
                participants: 0,
                finalizes_anchor: false,
            }],
        };
        // Ahead of any block on the anchor: the collector takes only what
        // becomes canonical after the first head it sees.
        chain.move_head(0);
        chain
    }

    fn import(&mut self, parent: usize, slot: u64, participants: u64, finalizes_anchor: bool) {
        let anchor = &self.blocks[0];
        let finalized = if finalizes_anchor {
            shared::Checkpoint {
                epoch: anchor.slot / preset::slots_per_epoch(),
                root: anchor.root,
            }
        } else {
            // A block that is not stored.
            shared::Checkpoint {
                epoch: 1,
                root: Root::repeat_byte(0xbb),
            }
        };
        let (root, block, state) = block_and_state(
            self.fork,
            slot,
            self.blocks.len() as u64,
            self.blocks[parent].root,
            finalized,
            participants as usize,
        );
        insert(&mut self.store, root, block, state);
        self.blocks.push(Block {
            root,
            parent,
            slot,
            participants,
            finalizes_anchor,
        });
    }

    fn move_head(&mut self, head: usize) {
        self.store
            .update_checkpoints(ForkCheckpoints::head_only(self.blocks[head].root))
            .expect("an in-memory write");
        self.collector.collect(&self.store);
    }

    /// The best update of each period on the chain of `head`, with the block
    /// whose aggregate it carries, by the specification: the first of the
    /// best, in slot order.
    fn best_updates(&self, head: usize) -> BTreeMap<u64, (Root, Facts)> {
        let mut chain = Vec::new();
        let mut index = head;
        while index != 0 {
            chain.push(index);
            index = self.blocks[index].parent;
        }
        let mut best: BTreeMap<u64, (Root, Facts)> = BTreeMap::new();
        for index in chain.into_iter().rev() {
            let block = &self.blocks[index];
            let attested = &self.blocks[block.parent];
            let period = period_of(attested.slot);
            if block.participants == 0 || period != period_of(block.slot) {
                continue;
            }
            let facts = Facts {
                participants: block.participants,
                committee_size: preset::sync_committee_size() as u64,
                has_next_sync_committee: true,
                has_finality: attested.finalizes_anchor,
                attested_slot: attested.slot,
                finalized_slot: if attested.finalizes_anchor {
                    self.blocks[0].slot
                } else {
                    0
                },
                signature_slot: block.slot,
            };
            let is_best = best
                .get(&period)
                .is_none_or(|(_, incumbent)| is_better(&facts, incumbent));
            if is_best {
                best.insert(period, (block.root, facts));
            }
        }
        best
    }

    fn last_period(&self) -> u64 {
        let last = self.blocks.iter().map(|block| block.slot).max();
        period_of(last.expect("the anchor at least"))
    }
}

fn insert(store: &mut Store, root: Root, block: SignedBeaconBlock, state: BeaconState) {
    store
        .insert_signed_block(root, block)
        .expect("an in-memory write");
    store.insert_state(root, state).expect("an in-memory write");
}

/// A block and the state it commits to, finalizing `finalized`, that names the
/// block in its latest header, as an import leaves it.
fn block_and_state(
    fork: ForkName,
    slot: u64,
    seed: u64,
    parent_root: Root,
    finalized: shared::Checkpoint,
    participants: usize,
) -> (Root, SignedBeaconBlock, BeaconState) {
    let mut sync_aggregate = SyncAggregate::default();
    for seat in 0..participants {
        sync_aggregate
            .sync_committee_bits
            .set(seat, true)
            .expect("a seat of the committee");
    }
    let mut block = match fork {
        ForkName::Altair => {
            use ethlambda_types::beacon::containers::altair::{
                BeaconBlock, BeaconBlockBody, SignedBeaconBlock as Signed,
            };
            SignedBeaconBlock::Altair(Signed {
                message: BeaconBlock {
                    slot,
                    proposer_index: seed,
                    parent_root,
                    state_root: Root::ZERO,
                    body: BeaconBlockBody {
                        sync_aggregate,
                        ..Default::default()
                    },
                },
                signature: Default::default(),
            })
        }
        ForkName::Gloas => {
            use ethlambda_types::beacon::containers::gloas::{
                BeaconBlock, BeaconBlockBody, SignedBeaconBlock as Signed,
            };
            let mut body = BeaconBlockBody::empty();
            body.sync_aggregate = sync_aggregate;
            SignedBeaconBlock::Gloas(Signed {
                message: BeaconBlock {
                    slot,
                    proposer_index: seed,
                    parent_root,
                    state_root: Root::ZERO,
                    body,
                },
                signature: Default::default(),
            })
        }
        other => unreachable!("no chain here is of {other}"),
    };

    let mut state = with_validators_at(fork, 2);
    *state.slot_mut() = slot;
    *state.finalized_checkpoint_mut() = finalized;
    *state.current_justified_checkpoint_mut() = finalized;
    *state.latest_block_header_mut() = shared::BeaconBlockHeader {
        slot,
        proposer_index: seed,
        parent_root,
        state_root: Root::ZERO,
        body_root: block.body_root(),
    };
    state.apply_pending_mutations();
    let state_root = state.hash_tree_root();
    match &mut block {
        SignedBeaconBlock::Altair(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Gloas(block) => block.message.state_root = state_root,
        _ => unreachable!("built above"),
    }
    state.latest_block_header_mut().state_root = state_root;
    (block.message_hash_tree_root(), block, state)
}
