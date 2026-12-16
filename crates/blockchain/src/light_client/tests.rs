use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap},
    sync::atomic::{AtomicUsize, Ordering},
};

use ethlambda_state_transition::beacon::{
    fork_choice::get_forkchoice_store, helpers::test_state::with_validators_at,
};
use ethlambda_storage::{
    ForkCheckpoints, StorageBackend, StorageReadView, StorageWriteBatch, Table,
    backend::InMemoryBackend,
};
use ethlambda_types::{
    beacon::{
        config::Config,
        containers::{altair, electra, gloas, heze, shared, shared::BeaconBlockHeader},
        preset::epochs_per_sync_committee_period,
    },
    checkpoint::Checkpoint,
};

use super::*;
use crate::events::{EventBus, Topic};

/// Every seat of the committee.
const EVERYONE: usize = usize::MAX;

thread_local! {
    /// Whether this thread's reads of a [`TestBackend`] fail. Per thread, so
    /// the store's own writer thread never sees it.
    static FAIL_READS: Cell<bool> = const { Cell::new(false) };
}

type BackendError = Box<dyn std::error::Error + Send + Sync>;

/// An in-memory backend whose reads are counted, and fail on a thread that
/// asks them to.
struct TestBackend {
    inner: InMemoryBackend,
    reads: AtomicUsize,
}

impl TestBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryBackend::new(),
            reads: AtomicUsize::new(0),
        })
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn read(&self) -> Result<(), BackendError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if FAIL_READS.with(Cell::get) {
            return Err("a read failed".into());
        }
        Ok(())
    }
}

impl StorageBackend for TestBackend {
    fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
        self.read()?;
        self.inner.begin_read()
    }

    fn begin_snapshot_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
        self.read()?;
        self.inner.begin_snapshot_read()
    }

    fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
        self.inner.begin_write()
    }
}

/// Runs `work` with this thread's reads failing.
fn with_reads_failing<T>(work: impl FnOnce() -> T) -> T {
    FAIL_READS.with(|fail| fail.set(true));
    let outcome = work();
    FAIL_READS.with(|fail| fail.set(false));
    outcome
}

/// Blocks and states that agree with each other, without a state transition
/// having run, and the collector following them.
struct Chain {
    backend: Arc<TestBackend>,
    store: Store,
    collector: LightClientCollector,
    fork: ForkName,
    blocks: HashMap<H256, SignedBeaconBlock>,
    anchor: H256,
}

/// A network that has been on `fork` since genesis and schedules nothing after.
fn config_on(fork: ForkName) -> Config {
    ForkName::ALL
        .into_iter()
        .fold(Config::active(), |config, scheduled| {
            let epoch = if scheduled <= fork { 0 } else { u64::MAX };
            config.with_fork_epoch(scheduled, epoch)
        })
}

fn unsigned_block(
    fork: ForkName,
    slot: u64,
    seed: u64,
    parent_root: H256,
    state_root: H256,
    participants: usize,
) -> SignedBeaconBlock {
    let mut aggregate = altair::SyncAggregate::default();
    for seat in 0..participants.min(preset::sync_committee_size()) {
        aggregate.sync_committee_bits.set(seat, true).unwrap();
    }
    match fork {
        ForkName::Altair => SignedBeaconBlock::Altair(altair::SignedBeaconBlock {
            message: altair::BeaconBlock {
                slot,
                proposer_index: seed,
                parent_root,
                state_root,
                body: altair::BeaconBlockBody {
                    sync_aggregate: aggregate,
                    ..Default::default()
                },
            },
            signature: Default::default(),
        }),
        ForkName::Fulu => {
            let mut body = electra::BeaconBlockBody::empty();
            body.sync_aggregate = aggregate;
            SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
                message: electra::BeaconBlock {
                    slot,
                    proposer_index: seed,
                    parent_root,
                    state_root,
                    body,
                },
                signature: Default::default(),
            })
        }
        ForkName::Gloas => {
            let mut body = gloas::BeaconBlockBody::empty();
            body.sync_aggregate = aggregate;
            SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
                message: gloas::BeaconBlock {
                    slot,
                    proposer_index: seed,
                    parent_root,
                    state_root,
                    body,
                },
                signature: Default::default(),
            })
        }
        ForkName::Heze => {
            let mut body = heze::BeaconBlockBody::empty();
            body.sync_aggregate = aggregate;
            SignedBeaconBlock::Heze(heze::SignedBeaconBlock {
                message: heze::BeaconBlock {
                    slot,
                    proposer_index: seed,
                    parent_root,
                    state_root,
                    body,
                },
                signature: Default::default(),
            })
        }
        other => unreachable!("no test builds {other} blocks"),
    }
}

impl Chain {
    /// A chain of `fork` starting at `slot`, with the collector already running.
    fn new(fork: ForkName, slot: u64) -> Self {
        let mut chain = Self::without_collector(fork, slot);
        chain.collect();
        chain
    }

    fn without_collector(fork: ForkName, slot: u64) -> Self {
        let backend = TestBackend::new();
        let (root, block, state) =
            Self::block_and_state(fork, slot, 0, H256::repeat_byte(0xaa), (0, H256::ZERO), 0);
        let anchor = Checkpoint { root, slot };
        let mut store = Store::init_beacon(backend.clone(), 0, config_on(fork), root, anchor, slot);
        store.insert_signed_block(root, block.clone()).unwrap();
        store.index_beacon_anchor(root).unwrap();
        store.insert_state(root, state).unwrap();
        let collector = LightClientCollector::resume(&store);
        Self {
            backend,
            store,
            collector,
            fork,
            blocks: HashMap::from([(root, block)]),
            anchor: root,
        }
    }

    fn block_and_state(
        fork: ForkName,
        slot: u64,
        seed: u64,
        parent_root: H256,
        (finalized_epoch, finalized_root): (u64, H256),
        participants: usize,
    ) -> (H256, SignedBeaconBlock, BeaconState) {
        let mut state = with_validators_at(fork, 2);
        *state.slot_mut() = slot;
        let finalized = shared::Checkpoint {
            epoch: finalized_epoch,
            root: finalized_root,
        };
        *state.finalized_checkpoint_mut() = finalized;
        *state.current_justified_checkpoint_mut() = finalized;
        let build =
            |state_root| unsigned_block(fork, slot, seed, parent_root, state_root, participants);
        *state.latest_block_header_mut() = BeaconBlockHeader {
            slot,
            proposer_index: seed,
            parent_root,
            state_root: H256::ZERO,
            body_root: build(H256::ZERO).body_root(),
        };
        state.apply_pending_mutations();
        let state_root = state.compute_state_root();
        let block = build(state_root);
        // As an import leaves it.
        state.latest_block_header_mut().state_root = state_root;
        (block.message_hash_tree_root(), block, state)
    }

    /// Imports a block on `parent`, whose state finalizes `finalized`.
    fn import_finalizing(
        &mut self,
        parent: H256,
        slot: u64,
        participants: usize,
        finalized: (u64, H256),
    ) -> H256 {
        let seed = self.blocks.len() as u64;
        let (root, block, state) =
            Self::block_and_state(self.fork, slot, seed, parent, finalized, participants);
        self.store.insert_signed_block(root, block.clone()).unwrap();
        self.store.insert_state(root, state).unwrap();
        self.blocks.insert(root, block);
        root
    }

    fn import(&mut self, parent: H256, slot: u64, participants: usize) -> H256 {
        self.import_finalizing(parent, slot, participants, (0, H256::ZERO))
    }

    fn set_head(&mut self, head: H256) -> Vec<ChainEvent> {
        self.store
            .update_checkpoints(ForkCheckpoints::head_only(head))
            .unwrap();
        self.collect()
    }

    fn finalize(&mut self, head: H256, root: H256) -> Vec<ChainEvent> {
        let slot = next_epoch_start(self.blocks[&root].slot());
        self.store
            .update_checkpoints(ForkCheckpoints::new(
                head,
                None,
                Some(Checkpoint { root, slot }),
            ))
            .unwrap();
        self.store.prune_finalized_states().unwrap();
        self.collect()
    }

    fn collect(&mut self) -> Vec<ChainEvent> {
        self.collector.collect(&self.store)
    }

    fn restart(&mut self) {
        self.collector = LightClientCollector::resume(&self.store);
    }

    fn best(&self, period: u64) -> Option<UpdateProvenance> {
        let best = self.store.light_client_best_update(period).unwrap()?;
        // The row's provenance is the update's own.
        let update = LightClientUpdate::from_ssz(best.provenance.fork, &best.ssz).unwrap();
        assert_eq!(
            UpdateRank::of(&update),
            Candidate::stored(best.provenance).rank
        );
        Some(best.provenance)
    }

    fn best_root(&self, period: u64) -> Option<H256> {
        self.best(period).map(|best| best.signature_root)
    }

    /// The root of `slot`'s canonical block and its ancestors', newest first.
    fn branch(&self, head: H256) -> Vec<H256> {
        let mut root = head;
        let mut branch = Vec::new();
        while let Some(block) = self.blocks.get(&root) {
            branch.push(root);
            root = block.parent_root();
        }
        branch
    }

    fn candidates(&self) -> Vec<H256> {
        self.store
            .light_client_candidates()
            .unwrap()
            .into_iter()
            .map(|(_, candidate)| candidate.signature_root)
            .collect()
    }
}

fn period_start(period: u64) -> u64 {
    period * epochs_per_sync_committee_period() * slots_per_epoch()
}

fn topics(events: &[ChainEvent]) -> Vec<Topic> {
    events.iter().map(ChainEvent::topic).collect()
}

const FINALITY: Topic = Topic::LightClientFinalityUpdate;
const OPTIMISTIC: Topic = Topic::LightClientOptimisticUpdate;

/// A head with a signature on it publishes the update about its parent in both
/// encodings, whether or not anybody subscribed, and commits it.
#[test]
fn a_signed_head_publishes_its_parents_update() {
    for fork in [
        ForkName::Altair,
        ForkName::Fulu,
        ForkName::Gloas,
        ForkName::Heze,
    ] {
        let start = period_start(3);
        let mut chain = Chain::new(fork, start);
        assert!(
            chain
                .store
                .latest_light_client()
                .load()
                .optimistic
                .is_none()
        );

        let head = chain.import(chain.anchor, start + 1, EVERYONE);
        let events = chain.set_head(head);
        // Nothing is known to be finalized: genesis is not stored here.
        assert_eq!(topics(&events), [OPTIMISTIC], "{fork}");

        let latest = chain.store.latest_light_client().load_full();
        assert!(latest.finality.is_none());
        let update = latest.optimistic.clone().unwrap();
        assert_eq!(update.fork, fork);
        assert_eq!(update.attested_root, chain.anchor);
        assert_eq!(update.signature_slot, start + 1);
        assert_eq!(update.finalized_root, None);
        assert!(update.has_supermajority);

        let decoded = LightClientOptimisticUpdate::from_ssz(fork, &update.ssz).unwrap();
        let json = serde_json::to_vec(&Versioned::new(fork, &decoded)).unwrap();
        assert_eq!(update.json, json);
        let stored = chain.store.stored_latest_optimistic_update().unwrap();
        assert_eq!(stored.unwrap().ssz, update.ssz);
        // The event is the same bytes, not a copy of them.
        let sent = events[0].encoded_json().unwrap();
        assert_eq!(sent.as_ptr(), update.json.as_ptr());

        assert_eq!(chain.best_root(3), Some(head));
    }
}

/// Nothing is announced twice: a head whose attested and finalized headers the
/// stream already heard of replaces what is served without an event, and a
/// finality update is announced once more only when it first gains a
/// supermajority.
#[test]
fn events_announce_changes_only() {
    let start = period_start(3);
    let mut chain = Chain::new(ForkName::Altair, start);
    let two_thirds = (preset::sync_committee_size() * 2).div_ceil(3);
    let finalized = (start.div_ceil(slots_per_epoch()), chain.anchor);
    // Finality is read from the attested state, so the first block whose
    // child can prove it is the one after the anchor.
    let first = chain.import_finalizing(chain.anchor, start + 1, two_thirds - 1, finalized);
    let second = chain.import_finalizing(first, start + 2, two_thirds - 1, finalized);
    assert_eq!(topics(&chain.set_head(first)), [OPTIMISTIC]);
    assert_eq!(topics(&chain.set_head(second)), [FINALITY, OPTIMISTIC]);
    assert!(chain.collect().is_empty(), "the same head again");

    let third = chain.import_finalizing(second, start + 3, two_thirds - 1, finalized);
    assert_eq!(
        topics(&chain.set_head(third)),
        [OPTIMISTIC],
        "the same finalized header"
    );
    let fourth = chain.import_finalizing(third, start + 4, two_thirds, finalized);
    assert_eq!(
        topics(&chain.set_head(fourth)),
        [FINALITY, OPTIMISTIC],
        "its first supermajority"
    );
    let fifth = chain.import_finalizing(fourth, start + 5, two_thirds - 1, finalized);
    let sixth = chain.import_finalizing(fifth, start + 6, two_thirds, finalized);
    assert_eq!(topics(&chain.set_head(fifth)), [OPTIMISTIC]);
    assert_eq!(
        topics(&chain.set_head(sixth)),
        [OPTIMISTIC],
        "a supermajority is announced once"
    );

    // Another signature block over the same attested header is served, and is
    // no news.
    let sibling = chain.import_finalizing(fifth, start + 7, two_thirds, finalized);
    assert!(chain.set_head(sibling).is_empty());
    let latest = chain.store.latest_light_client().load_full();
    assert_eq!(
        latest.optimistic.as_ref().unwrap().signature_slot,
        start + 7
    );

    // A finalized header of its own is.
    let newer = (finalized.0 + 1, first);
    let seventh = chain.import_finalizing(sibling, start + 8, 1, newer);
    let eighth = chain.import_finalizing(seventh, start + 9, 1, newer);
    assert_eq!(topics(&chain.set_head(seventh)), [OPTIMISTIC]);
    assert_eq!(topics(&chain.set_head(eighth)), [FINALITY, OPTIMISTIC]);
}

/// A reorg takes everything the old branch signed, however well it ranks, and
/// rebuilds the best and latest updates from what is left and the new branch.
#[test]
fn a_reorg_displaces_better_updates_of_the_old_branch() {
    let start = period_start(3);
    let mut chain = Chain::new(ForkName::Fulu, start);
    let shared = chain.import(chain.anchor, start + 1, 10);
    let left = chain.import(shared, start + 2, EVERYONE);
    let left_tip = chain.import(left, start + 3, 3);
    chain.set_head(left_tip);
    assert_eq!(chain.best_root(3), Some(left));
    assert_eq!(chain.candidates().len(), 2, "both records");

    let right = chain.import(shared, start + 4, 5);
    let before = chain.store.latest_light_client().load().generation;
    let events = chain.set_head(right);
    // The attested header is the shared block again, which is a change from
    // the one last announced.
    assert_eq!(topics(&events), [OPTIMISTIC]);
    assert_eq!(chain.best_root(3), Some(shared), "the best one left");
    assert_eq!(chain.candidates(), [shared]);
    let latest = chain.store.latest_light_client().load_full();
    assert_eq!(latest.generation, before + 1);
    assert_eq!(latest.optimistic.as_ref().unwrap().attested_root, shared);

    // Onto a branch nobody has signed: the last signed ancestor's again.
    let unsigned = chain.import(chain.anchor, start + 5, 0);
    chain.set_head(unsigned);
    assert_eq!(chain.best_root(3), None);
    assert!(
        chain
            .store
            .latest_light_client()
            .load()
            .optimistic
            .is_none()
    );
    assert_eq!(
        chain.store.stored_latest_optimistic_update().unwrap(),
        None,
        "the row goes with it"
    );

    // And back: what was displaced is collected again.
    chain.set_head(left_tip);
    assert_eq!(chain.best_root(3), Some(left));
}

/// The head moving back to one of its ancestors is a reorg too, and the latest
/// update is found among that ancestor's, however many blocks since were
/// signed by nobody.
#[test]
fn a_head_moving_back_finds_the_last_signed_ancestor() {
    for unsigned in [1, 40] {
        let start = period_start(3);
        let mut chain = Chain::new(ForkName::Altair, start);
        let first = chain.import(chain.anchor, start + 1, 7);
        let mut quiet = first;
        for offset in 0..unsigned {
            quiet = chain.import(quiet, start + 2 + offset, 0);
        }
        let tip = chain.import(quiet, start + 2 + unsigned, 9);
        chain.set_head(tip);
        chain.set_head(quiet);
        let latest = chain.store.latest_light_client().load_full();
        let optimistic = latest.optimistic.as_ref().expect("an update is kept");
        assert_eq!(optimistic.signature_slot, start + 1, "{unsigned}");
        assert_eq!(chain.best_root(3), Some(first), "{unsigned}");
    }
}

/// A restarted node serves what it served, says nothing about it, and goes on
/// from where it stopped.
#[test]
fn a_restart_keeps_the_latest_updates_and_announces_nothing() {
    let start = period_start(3);
    let mut chain = Chain::new(ForkName::Fulu, start);
    let finalized = (start / slots_per_epoch(), chain.anchor);
    let first = chain.import_finalizing(chain.anchor, start + 1, EVERYONE, finalized);
    let second = chain.import_finalizing(first, start + 2, EVERYONE, finalized);
    chain.set_head(second);
    let before = chain.store.latest_light_client().load_full();

    chain.store.light_client_writer().publish(None, None);
    chain.restart();
    let after = chain.store.latest_light_client().load_full();
    assert_eq!(after.finality, before.finality);
    assert_eq!(after.optimistic, before.optimistic);
    assert!(chain.collect().is_empty());

    let third = chain.import_finalizing(second, start + 3, EVERYONE, finalized);
    assert_eq!(topics(&chain.set_head(third)), [OPTIMISTIC]);

    // A latest update the canonical chain left while the node was down is not
    // served.
    let other = chain.import_finalizing(second, start + 4, 0, finalized);
    chain
        .store
        .update_checkpoints(ForkCheckpoints::head_only(other))
        .unwrap();
    chain.store.light_client_writer().publish(None, None);
    chain.restart();
    assert!(
        chain
            .store
            .latest_light_client()
            .load()
            .optimistic
            .is_none()
    );
    chain.collect();
    let latest = chain.store.latest_light_client().load_full();
    assert_eq!(latest.optimistic.as_ref().unwrap().attested_root, first);
}

/// A row that does not read is repaired alone and the collector goes on, the
/// others kept as they were, rather than failing for good or losing them all.
#[test]
fn corrupt_rows_are_repaired_alone() {
    let start = period_start(3);
    let mut chain = Chain::new(ForkName::Altair, start);
    let first = chain.import(chain.anchor, start + 1, EVERYONE);
    chain.set_head(first);
    let corrupt = |chain: &Chain, key: &[u8]| {
        let mut batch = chain.backend.begin_write().unwrap();
        batch
            .put_batch(Table::Metadata, vec![(key.to_vec(), vec![1, 2, 3])])
            .unwrap();
        batch.commit().unwrap();
    };

    corrupt(&chain, b"beacon_api/v1/lc/latest_optimistic");
    chain.restart();
    assert_eq!(chain.store.stored_latest_optimistic_update().unwrap(), None);
    chain.collect();
    assert_eq!(chain.best_root(3), Some(first));
    let rederived = chain.store.stored_latest_optimistic_update().unwrap();
    assert_eq!(
        rederived.unwrap().provenance.signature_root,
        first,
        "derived again from the head"
    );

    let candidate = [
        b"beacon_api/v1/lc/candidate/".as_slice(),
        &3u64.to_be_bytes(),
        &first.0,
    ]
    .concat();
    corrupt(&chain, &candidate);
    let second = chain.import(first, start + 2, 4);
    chain.set_head(second);
    // The candidate is gone; the best update it stood for, which reads, is
    // kept, and still beats the newcomer.
    assert_eq!(chain.best_root(3), Some(first));
    assert!(chain.candidates().is_empty());
    chain.collect();
    assert_eq!(chain.best_root(3), Some(first));
    let latest = chain.store.latest_light_client().load_full();
    assert_eq!(
        latest.optimistic.as_ref().unwrap().signature_slot,
        start + 2,
        "collected again from the head"
    );
}

/// What a restart cannot read, a latest update that does not decode or a read
/// that fails, costs nothing finality settled: a bootstrap and a period's best
/// update whose states are pruned are still served after it.
#[test]
fn a_resume_that_cannot_read_keeps_what_finality_settled() {
    let start = period_start(3);
    let next = period_start(4);
    let mut chain = Chain::new(ForkName::Altair, start);
    let finalized = (start / slots_per_epoch(), chain.anchor);
    let first = chain.import_finalizing(chain.anchor, start + 1, EVERYONE, finalized);
    let crossing = chain.import_finalizing(first, next + 1, 5, finalized);
    let after = chain.import_finalizing(crossing, next + 2, 5, finalized);
    chain.set_head(after);
    chain.finalize(after, crossing);
    // Below the states left: nothing could derive these again.
    assert!(chain.store.states_pruned_below().unwrap() > start + 1);
    let bootstrap = chain.store.light_client_bootstrap(&chain.anchor).unwrap();
    assert!(bootstrap.is_some(), "the anchor's, settled");
    assert_eq!(chain.best_root(3), Some(first), "settled");
    let kept = |chain: &Chain| {
        let bootstrap_kept = chain.store.light_client_bootstrap(&chain.anchor).unwrap();
        assert_eq!(bootstrap_kept, bootstrap);
        assert_eq!(chain.best_root(3), Some(first));
    };

    // A latest row that does not read: deleted alone, then collected again.
    let mut batch = chain.backend.begin_write().unwrap();
    let garbage = (b"beacon_api/v1/lc/latest_finality".to_vec(), vec![7; 9]);
    batch.put_batch(Table::Metadata, vec![garbage]).unwrap();
    batch.commit().unwrap();
    chain.restart();
    kept(&chain);
    assert_eq!(chain.store.stored_latest_finality_update().unwrap(), None);

    // One whose row reads but whose update does not decode: the same.
    let mut truncated = chain
        .store
        .stored_latest_optimistic_update()
        .unwrap()
        .expect("the head's");
    truncated.ssz.truncate(10);
    let mut batch = LightClientBatch::default();
    batch.set_latest_optimistic(Some(&truncated));
    chain.store.light_client_writer().commit(batch).unwrap();
    chain.restart();
    kept(&chain);
    assert_eq!(chain.store.stored_latest_optimistic_update().unwrap(), None);
    assert!(
        chain
            .store
            .latest_light_client()
            .load()
            .optimistic
            .is_none()
    );

    // A read that fails: nothing is deleted, and the next collection reads it
    // all again.
    chain.collect();
    let served = chain.store.latest_light_client().load_full();
    assert!(served.optimistic.is_some());
    chain.store.light_client_writer().publish(None, None);
    with_reads_failing(|| chain.restart());
    kept(&chain);
    assert!(
        chain
            .store
            .latest_light_client()
            .load()
            .optimistic
            .is_none()
    );
    assert!(chain.collect().is_empty(), "nothing new to announce");
    let resumed = chain.store.latest_light_client().load_full();
    assert_eq!(resumed.optimistic, served.optimistic);
    assert_eq!(resumed.finality, served.finality);
    kept(&chain);
}

/// A directory that lost its index state row alone keeps every other row: a
/// bootstrap and a period's best update whose states are pruned are still
/// served, and the row is written again at this revision. A row of another
/// revision still has every row deleted.
#[test]
fn a_lost_index_state_row_keeps_what_finality_settled() {
    let start = period_start(3);
    let next = period_start(4);
    let mut chain = Chain::new(ForkName::Altair, start);
    let finalized = (start / slots_per_epoch(), chain.anchor);
    let first = chain.import_finalizing(chain.anchor, start + 1, EVERYONE, finalized);
    let crossing = chain.import_finalizing(first, next + 1, 5, finalized);
    let after = chain.import_finalizing(crossing, next + 2, 5, finalized);
    chain.set_head(after);
    chain.finalize(after, crossing);
    // Below the states left: nothing could derive these again.
    assert!(chain.store.states_pruned_below().unwrap() > start + 1);
    let bootstrap = chain.store.light_client_bootstrap(&chain.anchor).unwrap();
    assert!(bootstrap.is_some(), "the anchor's, settled");
    assert_eq!(chain.best_root(3), Some(first), "settled");
    let kept = |chain: &Chain| {
        let bootstrap_kept = chain.store.light_client_bootstrap(&chain.anchor).unwrap();
        assert_eq!(bootstrap_kept, bootstrap);
        assert_eq!(chain.best_root(3), Some(first));
    };

    let mut batch = chain.backend.begin_write().unwrap();
    let index_state = b"beacon_api/v1/lc/index_state".to_vec();
    batch
        .delete_batch(Table::Metadata, vec![index_state])
        .unwrap();
    batch.commit().unwrap();
    assert_eq!(chain.store.stored_light_client_index_state().unwrap(), None);

    chain.restart();
    kept(&chain);
    let index = chain.store.stored_light_client_index_state().unwrap();
    assert_eq!(
        index.map(|index| index.revision),
        Some(LIGHT_CLIENT_INDEX_REVISION),
        "written again"
    );

    chain.restart();
    kept(&chain);
    chain.collect();
    kept(&chain);

    let mut batch = LightClientBatch::default();
    let other_revision = IndexState {
        revision: LIGHT_CLIENT_INDEX_REVISION + 1,
        ..IndexState::default()
    };
    batch.set_index_state(&other_revision).unwrap();
    chain.store.light_client_writer().commit(batch).unwrap();
    chain.restart();
    assert_eq!(
        chain.store.light_client_bootstrap(&chain.anchor).unwrap(),
        None
    );
    assert_eq!(chain.best_root(3), None);
}

/// Finality leaves one candidate of those it covers, since an unfinalized best
/// can still be reorged out and that one is then the best again; and none in a
/// period it has left behind, whose best is kept for good.
#[test]
fn finality_keeps_the_candidate_a_reorg_can_fall_back_on() {
    let start = period_start(3) - slots_per_epoch();
    let mut chain = Chain::new(ForkName::Altair, start);
    let mut parent = chain.anchor;
    let mut records = Vec::new();
    for (offset, participants) in [(1, 2), (2, 4), (3, 3), (4, 6)] {
        parent = chain.import(parent, start + offset, participants);
        records.push(parent);
    }
    let fork_point = chain.import(parent, start + 5, 1);
    let best = chain.import(fork_point, start + 6, EVERYONE);
    chain.set_head(best);
    assert_eq!(chain.candidates().len(), 4, "2, 4, 6 and everyone");

    chain.finalize(best, fork_point);
    let mut left = chain.candidates();
    left.sort();
    let mut expected = vec![records[3], best];
    expected.sort();
    assert_eq!(left, expected);
    let other = chain.import(fork_point, start + 7, 1);
    chain.set_head(other);
    assert_eq!(chain.best_root(2), Some(records[3]));

    // Two blocks into the next period, with the first of them finalized.
    let next = period_start(3);
    let crossing = chain.import(other, next, EVERYONE);
    let after = chain.import(crossing, next + 1, 5);
    let last = chain.import(after, next + 2, 4);
    chain.set_head(last);
    chain.finalize(last, after);
    assert_eq!(chain.candidates(), [after]);
    assert_eq!(chain.best_root(2), Some(records[3]), "kept for good");
    assert_eq!(chain.best_root(3), Some(after));
}

/// The block that crosses into a period signs with that period's committee, so
/// it proves no next committee and is nobody's best, but is still the latest.
#[test]
fn a_signature_across_a_period_boundary_is_only_the_latest() {
    let boundary = period_start(4);
    let mut chain = Chain::new(ForkName::Altair, boundary - 1);
    let crossing = chain.import(chain.anchor, boundary, EVERYONE);
    chain.set_head(crossing);
    assert_eq!(chain.best_root(3), None);
    assert_eq!(chain.best_root(4), None);
    let latest = chain.store.latest_light_client().load_full();
    assert_eq!(
        latest.optimistic.as_ref().unwrap().attested_root,
        chain.anchor
    );
}

/// The last block before each epoch gets a bootstrap, a skipped boundary slot
/// included; finality deletes those of blocks that turned out not to be one.
#[test]
fn bootstraps_are_kept_for_finalized_checkpoint_blocks() {
    let epoch = slots_per_epoch();
    let start = period_start(3);
    let mut chain = Chain::new(ForkName::Gloas, start);
    let has_bootstrap = |chain: &Chain, root| {
        let kept = chain.store.light_client_bootstrap(&root).unwrap();
        if let Some(kept) = &kept {
            let bootstrap = LightClientBootstrap::from_ssz(kept.fork, &kept.ssz).unwrap();
            assert_eq!(bootstrap.header().beacon().slot, kept.slot);
        }
        kept.is_some()
    };
    let before = chain.import(chain.anchor, start + epoch - 2, 1);
    // The boundary slot is empty on this branch, so `before` is its checkpoint.
    let skipping = chain.import(before, start + epoch + 1, 1);
    chain.set_head(skipping);
    assert!(has_bootstrap(&chain, chain.anchor), "at a boundary itself");
    assert!(has_bootstrap(&chain, before));

    // On this one it is not.
    let boundary = chain.import(before, start + epoch, 1);
    let middle = chain.import(boundary, start + epoch + 2, 1);
    let last = chain.import(middle, start + 2 * epoch + 1, 1);
    chain.set_head(last);
    assert!(has_bootstrap(&chain, before), "finality has not judged it");
    assert!(has_bootstrap(&chain, boundary));
    assert!(has_bootstrap(&chain, middle));

    chain.finalize(last, boundary);
    assert!(!has_bootstrap(&chain, before));
    assert!(has_bootstrap(&chain, chain.anchor));
    assert!(has_bootstrap(&chain, boundary));
    assert_eq!(
        chain
            .store
            .unfinalized_light_client_bootstraps(u64::MAX)
            .unwrap()
            .len(),
        1,
        "only `middle` still waits"
    );
}

/// Blocks without light client data, or whose parent's state proves nothing,
/// are passed over in silence.
#[test]
fn a_block_that_allows_no_update_is_passed_over() {
    let start = period_start(3);
    let mut chain = Chain::new(ForkName::Altair, start);
    // A parent state advanced past its block, as a checkpoint anchor's can be.
    let mut advanced = (*chain.store.get_state(&chain.anchor).unwrap().unwrap()).clone();
    *advanced.slot_mut() += 1;
    chain.store.insert_state(chain.anchor, advanced).unwrap();
    let head = chain.import(chain.anchor, start + 2, EVERYONE);
    assert!(chain.set_head(head).is_empty());
    assert_eq!(chain.best_root(3), None);
    // The next block is judged on its own parent.
    let next = chain.import(head, start + 3, EVERYONE);
    assert_eq!(topics(&chain.set_head(next)), [OPTIMISTIC]);
    assert_eq!(chain.best_root(3), Some(next));
}

/// A directory whose blocks were imported before this node collected anything
/// ends up with what it would have had, however the batches fall and with the
/// head moving meanwhile.
#[test]
fn the_backfill_finds_what_a_running_collector_would_have() {
    let epoch = slots_per_epoch();
    let start = period_start(3) - 2 * epoch;
    let import_all = |chain: &mut Chain, live: bool| {
        let mut parent = chain.anchor;
        let mut random = Random(7);
        for offset in 1..4 * epoch {
            if random.below(4) == 0 {
                continue;
            }
            let participants = random.below(preset::sync_committee_size() as u64) as usize;
            parent = chain.import(parent, start + offset, participants);
            if live {
                chain.set_head(parent);
            }
        }
        chain
            .store
            .update_checkpoints(ForkCheckpoints::head_only(parent))
            .unwrap();
        parent
    };
    let mut live = Chain::new(ForkName::Altair, start);
    let head = import_all(&mut live, true);
    live.collect();

    for batch in [1, 5, usize::MAX] {
        let mut old = Chain::without_collector(ForkName::Altair, start);
        assert_eq!(import_all(&mut old, false), head);
        assert_eq!(
            backfill(&old.store, batch).unwrap(),
            LightClientBackfill::Waiting,
            "the collector takes the head first"
        );
        old.restart();
        old.collect();
        let mut moved = false;
        let mut head = head;
        loop {
            match backfill(&old.store, batch).unwrap() {
                LightClientBackfill::Complete => break,
                LightClientBackfill::Partial(visited) => assert!(visited <= batch),
                LightClientBackfill::Waiting => panic!("the collector has the head"),
            }
            if !std::mem::replace(&mut moved, true) {
                // A restart and a new head in the middle of it.
                old.restart();
                head = old.import(head, start + 4 * epoch, 1);
                old.set_head(head);
            }
        }
        for period in [2, 3] {
            assert_eq!(old.best(period), live.best(period), "period {period}");
        }
        for root in live.blocks.keys() {
            let kept = old.store.light_client_bootstrap(root).unwrap();
            if let Some(expected) = live.store.light_client_bootstrap(root).unwrap() {
                assert_eq!(kept, Some(expected));
            }
        }
        assert_eq!(
            backfill(&old.store, batch).unwrap(),
            LightClientBackfill::Complete
        );
        // Complete or not, the fallbacks are the same too.
        let mut fallbacks = old.candidates();
        let mut expected = live.candidates();
        fallbacks.sort();
        expected.sort();
        assert_eq!(fallbacks, expected);
    }
}

/// A build without a collector that moved the head too far for the last
/// collected one to be picked up again sends the backfill over the gap.
#[test]
fn a_gap_left_by_another_build_is_backfilled() {
    let start = period_start(3);
    let mut chain = Chain::new(ForkName::Altair, start);
    let first = chain.import(chain.anchor, start + 1, 3);
    chain.set_head(first);
    while backfill(&chain.store, 100).unwrap() != LightClientBackfill::Complete {}

    let mut parent = first;
    let mut best = first;
    for offset in 2..max_resume_slots() + 10 {
        let participants = if offset == 20 { EVERYONE } else { 1 };
        parent = chain.import(parent, start + offset, participants);
        if offset == 20 {
            best = parent;
        }
    }
    chain
        .store
        .update_checkpoints(ForkCheckpoints::head_only(parent))
        .unwrap();
    // The backfill can run before the restarted collector takes its first
    // head, and must not take the last run's "complete" for this one's.
    chain.restart();
    for _ in 0..2 {
        assert_eq!(
            backfill(&chain.store, 10).unwrap(),
            LightClientBackfill::Waiting
        );
    }
    chain.collect();
    assert_eq!(chain.best_root(3), Some(first), "kept across the gap");
    while backfill(&chain.store, 10).unwrap() != LightClientBackfill::Complete {}
    assert_eq!(chain.best_root(3), Some(best));
}

/// A run of empty slots costs a seek, never a read per slot: to the collector
/// following the head across one, and to the backfill, whose cursor moves from
/// block to block over it.
#[test]
fn empty_slots_cost_nothing_to_walk() {
    let start = period_start(3);
    let gap = 10_000;
    let bound = 1000;

    let mut chain = Chain::new(ForkName::Altair, start);
    let first = chain.import(chain.anchor, start + 1, 3);
    chain.set_head(first);
    let far = chain.import(first, start + 2 + gap, 3);
    let reads = chain.backend.reads();
    chain.set_head(far);
    let walked = chain.backend.reads() - reads;
    assert!(walked < bound, "{walked} reads to follow the head");
    let latest = chain.store.latest_light_client().load_full();
    assert_eq!(
        latest.optimistic.as_ref().unwrap().signature_slot,
        start + 2 + gap
    );

    let mut old = Chain::without_collector(ForkName::Altair, start);
    let first = old.import(old.anchor, start + 1, 3);
    let second = old.import(first, start + 2 + gap, 3);
    let head = old.import(second, start + 3 + gap, 3);
    old.store
        .update_checkpoints(ForkCheckpoints::head_only(head))
        .unwrap();
    old.restart();
    old.collect();
    let reads = old.backend.reads();
    assert_eq!(
        backfill(&old.store, 2).unwrap(),
        LightClientBackfill::Partial(2)
    );
    let index = old.store.light_client_index_state().unwrap();
    assert_eq!(index.cursor, Some(first.0.to_vec()));
    assert_eq!((index.indexed, index.complete), (2, false));
    assert_eq!(
        backfill(&old.store, 2).unwrap(),
        LightClientBackfill::Complete
    );
    let index = old.store.light_client_index_state().unwrap();
    assert_eq!(index.cursor, Some(second.0.to_vec()));
    assert_eq!((index.indexed, index.complete), (3, true));
    let walked = old.backend.reads() - reads;
    assert!(walked < bound, "{walked} reads to backfill");
}

struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound
    }
}

/// Random trees of blocks, random heads in them, restarts and finality: after
/// every step what is served is what a search of the canonical chain finds.
#[test]
fn what_is_kept_is_what_a_search_of_the_canonical_chain_finds() {
    for seed in 1..=12 {
        let mut random = Random(seed);
        // Crosses a period boundary early on.
        let start = period_start(3) - slots_per_epoch();
        let mut chain = Chain::new(ForkName::Altair, start);
        let mut finalized = chain.anchor;
        let mut heads = vec![chain.anchor];
        for step in 0..120 {
            let parent = heads[heads.len() - 1 - random.below(heads.len().min(6) as u64) as usize];
            // Past finality, a branch that leaves the finalized block out is
            // never followed.
            let parent = if chain.branch(parent).contains(&finalized) {
                parent
            } else {
                finalized
            };
            let slot = chain.blocks[&parent].slot() + 1 + random.below(3);
            let participants = match random.below(5) {
                0 => 0,
                1 => EVERYONE,
                _ => random.below(preset::sync_committee_size() as u64) as usize,
            };
            let block = chain.import(parent, slot, participants);
            heads.push(block);
            if random.below(3) == 0 {
                continue;
            }
            let head = block;
            chain.set_head(head);
            let branch = chain.branch(head);
            if random.below(8) == 0 && branch.len() > 12 {
                let candidate = branch[8];
                if chain.blocks[&candidate].slot() > chain.blocks[&finalized].slot() {
                    finalized = candidate;
                    chain.finalize(head, finalized);
                }
            }
            if random.below(10) == 0 {
                chain.restart();
                chain.collect();
            }

            let period = compute_sync_committee_period_at_slot;
            let mut best: BTreeMap<u64, (UpdateRank, H256)> = BTreeMap::new();
            let mut latest = None;
            for root in branch.iter().rev() {
                let block = &chain.blocks[root];
                let Some(parent) = chain.blocks.get(&block.parent_root()) else {
                    continue;
                };
                let participants = participants_of(block);
                if participants == 0 {
                    continue;
                }
                latest = Some((block.slot(), block.parent_root()));
                if period(parent.slot()) != period(block.slot()) {
                    continue;
                }
                let rank = UpdateRank::from(RankedFacts {
                    participants,
                    committee_size: preset::sync_committee_size() as u64,
                    has_next_sync_committee: true,
                    has_finality: false,
                    attested_slot: parent.slot(),
                    finalized_slot: 0,
                    signature_slot: block.slot(),
                });
                let held = best.entry(period(parent.slot())).or_insert((rank, *root));
                if rank > held.0 {
                    *held = (rank, *root);
                }
            }
            for period in 2..=4 {
                assert_eq!(
                    chain.best_root(period),
                    best.get(&period).map(|(_, root)| *root),
                    "seed {seed}, step {step}, period {period}"
                );
            }
            let served = chain.store.latest_light_client().load_full();
            assert_eq!(
                served
                    .optimistic
                    .as_ref()
                    .map(|update| (update.signature_slot, update.attested_root)),
                latest,
                "seed {seed}, step {step}"
            );
        }
        assert!(
            chain.candidates().len() < 25,
            "only records are kept: {}",
            chain.candidates().len()
        );
    }
}

/// The chain actor collects on every head computation, with nobody subscribed,
/// and a subscriber reads the bytes that are served.
#[tokio::test]
async fn the_chain_actor_publishes_without_and_for_subscribers() {
    let epoch = 4;
    let start = epoch * slots_per_epoch();
    let (anchor, block, state) = Chain::block_and_state(
        ForkName::Altair,
        start,
        0,
        H256::repeat_byte(0xaa),
        (0, H256::ZERO),
        0,
    );
    let backend = TestBackend::new();
    let store = get_forkchoice_store(
        backend.clone(),
        state,
        block.clone(),
        &config_on(ForkName::Altair),
    )
    .unwrap();
    let mut server = crate::tests::beacon_server(store.clone());
    let mut chain = Chain {
        collector: LightClientCollector::resume(&store),
        backend,
        store: store.clone(),
        fork: ForkName::Altair,
        blocks: HashMap::from([(anchor, block)]),
        anchor,
    };

    let head = chain.import_finalizing(anchor, start + 1, EVERYONE, (epoch, anchor));
    server.recompute_beacon_head().await;
    let latest = store.latest_light_client().load_full();
    assert_eq!(latest.optimistic.as_ref().unwrap().attested_root, anchor);

    let bus = EventBus::new(16);
    let mut subscription = bus.subscribe_topics(&[OPTIMISTIC]);
    server.events = crate::events::ChainEvents::new(bus, &store);
    chain.import_finalizing(head, start + 2, EVERYONE, (epoch, anchor));
    server.recompute_beacon_head().await;
    let Some(crate::events::Received::Event(event)) = subscription.recv().await else {
        panic!("expected the optimistic update");
    };
    let frame = event
        .sse_frame_with(|_| panic!("the payload is encoded already"))
        .unwrap();
    let served = store.latest_light_client().load_full();
    let update = served.optimistic.as_ref().unwrap();
    assert_eq!(update.attested_root, head);
    let expected = [
        b"event: light_client_optimistic_update\ndata: ".as_slice(),
        &update.json,
        b"\n\n",
    ]
    .concat();
    assert_eq!(frame.as_ref(), expected);
}
