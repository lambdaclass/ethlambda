//! What a crash leaves behind, and whether a node can start from it.
//!
//! Every [`StorageWriteBatch`] commits whole, and after a crash RocksDB replays
//! a prefix of its write-ahead log. So the directories a crash can leave are
//! the prefixes of the sequence of commits. Both tests here drive one beacon
//! chain through [`Store`] and look at such prefixes, with the same [`open`]
//! and the same [`check`]:
//!
//! - [`every_commit_prefix_reopens`] records every commit of the sequence and
//!   cuts it after each one, in memory;
//! - `killed_processes_reopen` (feature `rocksdb`, Unix) runs the sequence in a
//!   child process on a real RocksDB directory and kills it at random moments.
//!
//! The kill is a `SIGKILL`, so it tests process death. It says nothing about
//! power loss: what the process handed to the kernel survives it, synced or
//! not.
//!
//! The crash windows `docs/data_storage.md` documents are allowed for in
//! [`check`], each where it applies. Anything else is a bug.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ethlambda_storage::backend::InMemoryBackend;
use ethlambda_storage::{
    BeaconAnchor, ForkCheckpoints, StorageBackend, StorageReadView, StorageWriteBatch, Store, Table,
};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::{
    BeaconBlockHeader, BeaconState, Checkpoint, DataColumnSidecar, SignedBeaconBlock, gloas, phase0,
};
use ethlambda_types::beacon::preset::{self, Preset};
use ethlambda_types::primitives::H256;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// How many states can be handed to the state writer and not be on disk: its
/// queue of two and the one it is writing. The bound `Store::repair_head` uses.
const STATES_IN_FLIGHT: usize = 3;

/// How many slots of data columns the chain keeps: a stand-in for the
/// retention window, shorter than the chain.
const COLUMN_WINDOW: u64 = 12;

// ---------------------------------------------------------------------------
// The chain
// ---------------------------------------------------------------------------

struct Block {
    slot: u64,
    root: H256,
    signed: SignedBeaconBlock,
    state: BeaconState,
}

/// An anchor and the blocks to import after it, in order: the same on every
/// call, so a process can continue what another one began.
struct Chain {
    anchor: Block,
    blocks: Vec<Block>,
}

impl Chain {
    /// Blocks up to `last_slot`, anchored at epoch 1. Some slots are empty, an
    /// epoch's first slot among them, so that a checkpoint can name a block
    /// below its own slot. Some have two blocks: the head moves to the first,
    /// then reorgs to the second. Each epoch's first block justifies the epoch
    /// before and finalizes the one before that.
    fn new(last_slot: u64) -> Self {
        let slots_per_epoch = preset::slots_per_epoch();
        let anchor_slot = slots_per_epoch;
        let anchor = Block::new(anchor_slot, H256::ZERO, 0, [Checkpoint::default(); 2]);
        let checkpoint = |epoch, root| Checkpoint { epoch, root };
        // Each epoch's checkpoint. No block asks for epoch 0's own.
        let mut checkpoints = vec![checkpoint(1, anchor.root); 2];
        let mut parent = anchor.root;
        let mut blocks = Vec::new();
        for slot in anchor_slot + 1..=last_slot {
            let epoch = slot / slots_per_epoch;
            if slot % (2 * slots_per_epoch) != 0 && slot % 11 != 0 {
                let justified = checkpoints[epoch as usize - 1];
                let finalized = checkpoints[(epoch as usize).saturating_sub(2)];
                let block = |variant| Block::new(slot, parent, variant, [justified, finalized]);
                if slot % 7 == 3 {
                    blocks.push(block(1));
                }
                let canonical = block(0);
                parent = canonical.root;
                blocks.push(canonical);
            }
            if slot % slots_per_epoch == 0 {
                checkpoints.push(checkpoint(epoch, parent));
            }
        }
        Self { anchor, blocks }
    }

    fn all(&self) -> impl Iterator<Item = &Block> {
        std::iter::once(&self.anchor).chain(&self.blocks)
    }
}

impl Block {
    /// `variant` tells two blocks of one slot apart.
    fn new(
        slot: u64,
        parent_root: H256,
        variant: u64,
        [justified, finalized]: [Checkpoint; 2],
    ) -> Self {
        let mut message = gloas::BeaconBlock {
            slot,
            proposer_index: variant,
            parent_root,
            ..Default::default()
        };
        let mut state = state_after(slot, justified, finalized);
        *state.latest_block_header_mut() = BeaconBlockHeader {
            slot,
            proposer_index: variant,
            parent_root,
            ..Default::default()
        };
        // As an import does: the block commits to the state whose header has no
        // state root yet, and the stored state has it filled in.
        message.state_root = state.hash_tree_root();
        state.latest_block_header_mut().state_root = message.state_root;
        let signed = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message,
            signature: Default::default(),
        });
        Self {
            slot,
            root: signed.message_hash_tree_root(),
            signed,
            state,
        }
    }

    fn columns(&self) -> Vec<DataColumnSidecar> {
        (0..2)
            .map(|index| {
                DataColumnSidecar::Gloas(gloas::DataColumnSidecar {
                    index,
                    slot: self.slot,
                    beacon_block_root: self.root,
                    ..Default::default()
                })
            })
            .collect()
    }

    fn envelope(&self) -> gloas::SignedExecutionPayloadEnvelope {
        let payload = gloas::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .expect("exact length"),
            prev_randao: Default::default(),
            block_number: self.slot,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Default::default(),
            block_hash: Default::default(),
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: self.slot,
        };
        gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 0,
                beacon_block_root: self.root,
                parent_beacon_block_root: self.signed.parent_root(),
            },
            signature: Default::default(),
        }
    }
}

/// A phase0-shaped state, the one with the fewest fields to fill in: storage
/// writes, diffs and prunes every beacon fork's state alike.
fn state_after(slot: u64, justified: Checkpoint, finalized: Checkpoint) -> BeaconState {
    // Different at every slot, so no state equals its snapshot.
    let roots = |len: usize| {
        let mut roots = vec![H256::ZERO; len];
        roots[slot as usize % len] = H256::from_slice(&[slot as u8 + 1; 32]);
        roots
    };
    BeaconState::Phase0(phase0::BeaconState {
        genesis_time: 0,
        genesis_validators_root: H256::ZERO,
        slot,
        fork: Default::default(),
        latest_block_header: Default::default(),
        block_roots: roots(preset::slots_per_historical_root())
            .try_into()
            .expect("exact length"),
        state_roots: roots(preset::slots_per_historical_root())
            .try_into()
            .expect("exact length"),
        historical_roots: Default::default(),
        eth1_data: Default::default(),
        eth1_data_votes: Default::default(),
        eth1_deposit_index: 0,
        validators: Default::default(),
        balances: Default::default(),
        randao_mixes: roots(preset::epochs_per_historical_vector())
            .try_into()
            .expect("exact length"),
        slashings: vec![0; preset::epochs_per_slashings_vector()]
            .try_into()
            .expect("exact length"),
        previous_epoch_attestations: Default::default(),
        current_epoch_attestations: Default::default(),
        justification_bits: Default::default(),
        previous_justified_checkpoint: Default::default(),
        current_justified_checkpoint: justified,
        finalized_checkpoint: finalized,
    })
}

// ---------------------------------------------------------------------------
// The node
// ---------------------------------------------------------------------------

/// Opens a directory as `fetch_initial_beacon_state` and the chain actor's
/// start do: load it, check the anchors, repair the head, drop the parked
/// columns. An empty directory gets the anchor.
fn open(backend: Arc<dyn StorageBackend>, chain: &Chain) -> Store {
    let stored = Store::from_db_state(backend.clone()).expect("the directory loads");
    let Some(mut store) = stored else {
        let config = Config {
            fulu_fork_epoch: 0,
            gloas_fork_epoch: 0,
            ..Config::minimal()
        };
        let anchor = BeaconAnchor {
            root: chain.anchor.root,
            block: chain.anchor.signed.clone(),
            state: chain.anchor.state.clone(),
            checkpoint: Checkpoint {
                epoch: 1,
                root: chain.anchor.root,
            },
            time_ms: chain.anchor.slot * config.slot_duration_ms,
            gloas_timeliness: Some([true; 2]),
        };
        return Store::init_beacon_anchor(backend, config, anchor).expect("the anchor is written");
    };
    // The docs allow a justified or finalized checkpoint whose state the writer
    // had not committed. Here each names a block further behind the one that
    // justifies it than the writer's queue is long, so its state is there.
    store
        .verify_anchor_states()
        .expect("the justified and finalized states exist");
    store.repair_head().expect("the head is repaired");
    store
        .clear_pending_data_column_sidecars()
        .expect("the parked columns are cleared");
    store
}

/// Imports what the store lacks of the chain, block by block, as range sync
/// brings it to a restarted node.
fn run(store: &mut Store, chain: &Chain) {
    let head = store.head().expect("head");
    let past_head = (chain.blocks.iter())
        .position(|block| block.root == head)
        .map_or(0, |index| index + 1);
    for (index, block) in chain.blocks.iter().enumerate() {
        // The chain actor drops these, whether or not their states were pruned.
        if block.slot <= store.latest_finalized().expect("finalized").slot {
            continue;
        }
        // A block with a state is a duplicate: nothing about it is written
        // again, only fork choice sees it.
        if !store.has_state(&block.root).expect("read") {
            import(store, block);
        }
        // Fork choice never moves the head back to a block that lost.
        if index >= past_head {
            store
                .update_checkpoints(ForkCheckpoints::head_only(block.root))
                .expect("move the head");
        }
        prune(store, block.slot);
    }
}

/// One block's writes, in the order the column checks, `on_block` and the
/// envelope's arrival make them.
fn import(store: &mut Store, block: &Block) {
    let (slot, root) = (block.slot, block.root);
    let slot_ms = store.config().slot_duration_ms;
    store.set_time_ms(slot * slot_ms).expect("tick");

    let mut columns = block.columns();
    if slot % 3 == 0 {
        // The block and its columns came before their parent.
        store
            .insert_pending_block(root, block.signed.clone())
            .expect("park the block");
        for column in &columns {
            store.put_pending_data_column(column).expect("park");
        }
        for column in &mut columns {
            *column = store
                .take_pending_data_column(slot, &root, column.index())
                .expect("read")
                .expect("parked just above");
        }
    }
    let columns: Vec<_> = columns.iter().collect();
    store.put_data_columns(&columns).expect("store the columns");

    store
        .insert_signed_block(root, block.signed.clone())
        .expect("insert the block");
    store
        .insert_state(root, block.state.clone())
        .expect("insert the state");
    store.set_gloas_block_timeliness(root, [true; 2]);

    let justified = block.state.current_justified_checkpoint();
    let finalized = block.state.finalized_checkpoint();
    let newer = |checkpoint: Checkpoint, stored: Checkpoint| {
        (checkpoint.epoch > stored.epoch).then(|| Store::beacon_checkpoint_as_stored(checkpoint))
    };
    let justified_row = newer(justified, store.beacon_justified_checkpoint());
    let finalized_row = newer(finalized, store.beacon_finalized_checkpoint());
    if justified_row.is_some() || finalized_row.is_some() {
        let head = store.head().expect("head");
        store
            .update_checkpoints(ForkCheckpoints::new(head, justified_row, finalized_row))
            .expect("move the checkpoints");
    }
    store.set_unrealized_justification(root, slot, justified);
    store.set_beacon_unrealized_checkpoints(Some(justified), Some(finalized));
    store.insert_verified_payload(slot, &block.envelope());
}

/// What the chain actor prunes at its finality horizon.
fn prune(store: &mut Store, slot: u64) {
    store.prune_finalized_states().expect("prune the states");
    let finalized = store.latest_finalized().expect("finalized").root;
    let finalized_slot = (store.stored_block_slot(&finalized).expect("read")).expect("its block");
    let cutoff = finalized_slot.min(slot.saturating_sub(COLUMN_WINDOW));
    store
        .prune_data_columns_before(cutoff)
        .expect("prune the columns");
}

// ---------------------------------------------------------------------------
// The invariants
// ---------------------------------------------------------------------------

/// The blocks a crash caught mid-import, as [`check`] counts them.
#[derive(Debug, Default, PartialEq)]
struct Unfinished {
    /// Live blocks whose state was not committed.
    stateless: usize,
    /// Live blocks with a state and no unrealized justification.
    unjustified: usize,
}

/// Keys and values.
type Rows = Vec<(Box<[u8]>, Box<[u8]>)>;

fn rows(backend: &dyn StorageBackend, table: Table) -> Rows {
    let view = backend.begin_read().expect("read view");
    let rows = view.prefix_iterator(table, &[]).expect("iterator");
    rows.map(|row| row.expect("row")).collect()
}

/// A slot-major key's slot, and the rest of it.
fn split_key(key: &[u8]) -> (u64, &[u8]) {
    let (slot, rest) = key.split_at(8);
    (u64::from_be_bytes(slot.try_into().expect("8 bytes")), rest)
}

/// Checks a store [`open`] returned against the rows under it.
fn check(backend: &dyn StorageBackend, store: &Store, chain: &Chain) -> Unfinished {
    let known: HashMap<H256, &Block> = chain.all().map(|block| (block.root, block)).collect();
    // Whether the state is there; panics if it reads back as another.
    let has_state = |root: &H256| {
        let state = store
            .get_state_without_caching(root)
            .expect("a state reads");
        let slot = known[root].slot;
        state.is_some_and(|state| {
            assert!(*state == known[root].state, "slot {slot}'s state differs");
            true
        })
    };

    // The three pointers name blocks with states.
    let head = store.head().expect("head");
    let justified = store.beacon_justified_checkpoint();
    let finalized = store.beacon_finalized_checkpoint();
    for (what, root) in [
        ("head", head),
        ("justified", justified.root),
        ("finalized", finalized.root),
    ] {
        assert!(store.has_admitted_block(&root).expect("read"), "{what}");
        assert!(has_state(&root), "the {what} block has no state");
    }
    assert!(finalized.epoch <= justified.epoch);
    let finalized_slot = known[&finalized.root].slot;

    // The canonical index is the head's ancestry down to the anchor, whole and
    // with nothing else in it.
    let mut ancestry = BTreeMap::new();
    let mut root = head;
    loop {
        let (slot, parent) = store.block_entry(&root).expect("an ancestor's block");
        ancestry.insert(slot, root);
        if root == chain.anchor.root {
            break;
        }
        root = parent;
    }
    let canonical: BTreeMap<u64, H256> = rows(backend, Table::BlockRoots)
        .iter()
        .map(|(key, root)| (split_key(key).0, H256::from_slice(root)))
        .collect();
    assert_eq!(canonical, ancestry, "the canonical index");
    assert_eq!(ancestry.get(&finalized_slot), Some(&finalized.root));
    assert!(ancestry.values().any(|root| *root == justified.root));

    // Fork choice's index: every row has its block, and the finalized block and
    // the head are in it.
    //
    // Allowed: rows below the finalized block, which a crash between the
    // checkpoint's commit and the prune after it leaves until finality next
    // advances.
    let live = store.get_live_chain().expect("live chain");
    for (root, entry) in &live {
        assert_eq!(store.block_entry(root), Some(*entry), "a live row's block");
    }
    assert!(live.contains_key(&head) && live.contains_key(&finalized.root));

    // Allowed: live blocks whose state the writer had not committed, as many
    // as it can hold. No child of one has a state, since states commit in
    // import order; each is imported again.
    let above_finality = || live.iter().filter(|(_, (slot, _))| *slot >= finalized_slot);
    let stateless: HashSet<H256> = above_finality()
        .map(|(root, _)| *root)
        .filter(|root| !has_state(root))
        .collect();
    assert!(stateless.len() <= STATES_IN_FLIGHT, "{stateless:?}");
    for (root, (_, parent)) in &live {
        assert!(!stateless.contains(parent) || stateless.contains(root));
    }

    // Rows kept beside a block never outlive or precede it.
    let unrealized: HashSet<H256> = rows(backend, Table::BeaconUnrealizedJustifications)
        .iter()
        .map(|(key, _)| H256::from_slice(key))
        .collect();
    for root in &unrealized {
        assert!(store.has_block(root), "an unrealized row without its block");
    }
    for (key, _) in rows(backend, Table::BlockTimeliness) {
        let root = H256::from_slice(&key);
        assert!(store.has_block(&root), "a timeliness row without its block");
    }
    for (key, _) in rows(backend, Table::ExecutionPayloadEnvelopes) {
        let (slot, root) = split_key(&key);
        let block = store.block_entry(&H256::from_slice(root));
        assert_eq!(block.expect("an envelope's block").0, slot);
    }

    // The floors: neither passes the finalized block, nothing is left below
    // them, and nothing is missing above: every canonical block has its state
    // and its columns there, and every state reads back, so its snapshot is
    // there too.
    let states_floor = store.states_pruned_below().expect("read");
    let columns_floor = store.data_columns_pruned_below().expect("read");
    assert!(states_floor <= finalized_slot && columns_floor <= finalized_slot);
    for table in [Table::States, Table::StateDiffs] {
        for (key, _) in rows(backend, table) {
            let (slot, root) = split_key(&key);
            assert!(slot >= states_floor, "{table:?} below the floor");
            assert!(has_state(&H256::from_slice(root)));
        }
    }
    let mut columns: HashMap<H256, usize> = HashMap::new();
    for (key, _) in rows(backend, Table::DataColumns) {
        let (slot, rest) = split_key(&key);
        assert!(slot >= columns_floor, "a column below the floor");
        *columns.entry(H256::from_slice(&rest[..32])).or_default() += 1;
    }
    for (slot, root) in &ancestry {
        assert!(*slot < states_floor || has_state(root), "slot {slot}");
        // The anchor came without columns.
        assert!(
            *slot < columns_floor || *root == chain.anchor.root || columns.get(root) == Some(&2),
            "slot {slot} has lost columns"
        );
    }

    // The index of parked columns is in memory, so none may outlive a start.
    assert!(rows(backend, Table::PendingDataColumns).is_empty());

    Unfinished {
        stateless: stateless.len(),
        unjustified: above_finality()
            .filter(|(root, _)| !stateless.contains(root) && !unrealized.contains(root))
            .count(),
    }
}

/// What a run to the end of the chain comes to, however often it was cut.
type Outcome = (H256, [Checkpoint; 2], Rows, [u64; 2]);

fn outcome(backend: &dyn StorageBackend, store: &Store) -> Outcome {
    (
        store.head().expect("head"),
        [
            store.beacon_justified_checkpoint(),
            store.beacon_finalized_checkpoint(),
        ],
        rows(backend, Table::BlockRoots),
        [
            store.states_pruned_below().expect("read"),
            store.data_columns_pruned_below().expect("read"),
        ],
    )
}

// ---------------------------------------------------------------------------
// Cut at every commit
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Op {
    Put(Table, Vec<(Vec<u8>, Vec<u8>)>),
    Delete(Table, Vec<Vec<u8>>),
    DeleteRange(Table, Vec<u8>, Vec<u8>),
}

/// The batches committed so far, in the order they committed.
type Log = Arc<Mutex<Vec<Vec<Op>>>>;

/// An in-memory backend that logs each batch as it commits.
struct Recorder {
    inner: InMemoryBackend,
    log: Log,
    /// Makes the state writer thread slower than the importer, so that states
    /// commit as late as the writer's queue lets them.
    slow_state_writer: bool,
}

struct RecordedBatch {
    inner: Box<dyn StorageWriteBatch>,
    ops: Vec<Op>,
    log: Log,
    slow_state_writer: bool,
}

impl StorageBackend for Recorder {
    fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, Error> {
        self.inner.begin_read()
    }

    fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, Error> {
        Ok(Box::new(RecordedBatch {
            inner: self.inner.begin_write()?,
            ops: Vec::new(),
            log: self.log.clone(),
            slow_state_writer: self.slow_state_writer,
        }))
    }
}

impl StorageWriteBatch for RecordedBatch {
    fn put_batch(&mut self, table: Table, batch: Vec<(Vec<u8>, Vec<u8>)>) -> Result<(), Error> {
        self.ops.push(Op::Put(table, batch.clone()));
        self.inner.put_batch(table, batch)
    }

    fn delete_batch(&mut self, table: Table, keys: Vec<Vec<u8>>) -> Result<(), Error> {
        self.ops.push(Op::Delete(table, keys.clone()));
        self.inner.delete_batch(table, keys)
    }

    fn delete_range(&mut self, table: Table, from: &[u8], to: &[u8]) -> Result<(), Error> {
        self.ops
            .push(Op::DeleteRange(table, from.to_vec(), to.to_vec()));
        self.inner.delete_range(table, from, to)
    }

    fn commit(self: Box<Self>) -> Result<(), Error> {
        if self.slow_state_writer && std::thread::current().name() == Some("state-writer") {
            std::thread::sleep(Duration::from_millis(5));
        }
        // Held across the commit, so the log's order is the commits' order
        // whichever threads they come from.
        let mut log = self.log.lock().expect("log");
        self.inner.commit()?;
        log.push(self.ops);
        Ok(())
    }
}

/// A backend holding what `batches` wrote.
fn replay(batches: &[Vec<Op>]) -> Arc<InMemoryBackend> {
    let backend = Arc::new(InMemoryBackend::new());
    for ops in batches {
        let mut batch = backend.begin_write().expect("write batch");
        for op in ops.iter().cloned() {
            match op {
                Op::Put(table, entries) => batch.put_batch(table, entries),
                Op::Delete(table, keys) => batch.delete_batch(table, keys),
                Op::DeleteRange(table, from, to) => batch.delete_range(table, &from, &to),
            }
            .expect("replay");
        }
        batch.commit().expect("commit");
    }
    backend
}

#[test]
fn every_commit_prefix_reopens() {
    Preset::select(Preset::Minimal).expect("nothing read a preset before");
    // Ends mid-epoch: a block whose state is on disk is not imported again, so
    // checkpoints it had not moved yet wait for the next block.
    let chain = Chain::new(6 * preset::slots_per_epoch() + 5);

    for slow_state_writer in [false, true] {
        let log = Log::default();
        let recorder = Arc::new(Recorder {
            inner: InMemoryBackend::new(),
            log: log.clone(),
            slow_state_writer,
        });
        let mut store = open(recorder.clone(), &chain);
        run(&mut store, &chain);
        let expected = outcome(recorder.as_ref(), &store);
        // Joins the state writer, so the log is complete.
        drop(store);
        let log = std::mem::take(&mut *log.lock().expect("log"));

        let mut most = Unfinished::default();
        let mut repairs = 0;
        for cut in 0..=log.len() {
            let result = catch_unwind(AssertUnwindSafe(|| {
                let backend = replay(&log[..cut]);
                // Read before the repair writes a new one.
                let head_left = Store::from_db_state(backend.clone())
                    .expect("the directory loads")
                    .map(|store| store.head().expect("head"));
                let mut store = open(backend.clone(), &chain);
                let head = store.head().expect("head");
                let repaired = head_left.is_some_and(|left| left != head);
                let unfinished = check(backend.as_ref(), &store, &chain);
                // Documented: only the block being imported at the crash.
                assert!(unfinished.unjustified <= 1);
                run(&mut store, &chain);
                assert_eq!(outcome(backend.as_ref(), &store), expected);
                // Joins the state writer; then one more start.
                drop(store);
                let store = open(backend.clone(), &chain);
                assert_eq!(check(backend.as_ref(), &store, &chain).stateless, 0);
                (unfinished, repaired)
            }));
            let (unfinished, repaired) = result.unwrap_or_else(|panic| {
                eprintln!(
                    "slow_state_writer: {slow_state_writer}, cut after {cut} of {} commits",
                    log.len()
                );
                resume_unwind(panic)
            });
            repairs += usize::from(repaired);
            most.stateless = most.stateless.max(unfinished.stateless);
            most.unjustified = most.unjustified.max(unfinished.unjustified);
        }
        println!(
            "slow_state_writer: {slow_state_writer}, {} cuts, {repairs} heads repaired, most {most:?}",
            log.len() + 1
        );
        // Otherwise no head outran its state, and the repair went untested.
        assert!(!slow_state_writer || repairs > 0);
    }
}

// ---------------------------------------------------------------------------
// Real kills
// ---------------------------------------------------------------------------

#[cfg(all(unix, feature = "rocksdb"))]
mod kill {
    use super::*;

    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    use ethlambda_storage::backend::RocksDBBackend;

    const KILLS: usize = 36;

    /// The longest a child runs before its kill.
    const MAX_DELAY_MS: u64 = 120;

    /// Names the directory a child process writes to.
    const DIRECTORY_VAR: &str = "CRASH_TEST_DIRECTORY";

    /// Repeats a run's delays.
    const SEED_VAR: &str = "CRASH_TEST_SEED";

    const READY: &str = "crash test child is writing";

    fn chain() -> Chain {
        Preset::select(Preset::Minimal).expect("nothing read a preset before");
        Chain::new(120 * preset::slots_per_epoch() + 5)
    }

    fn open_rocksdb(directory: &std::path::Path) -> Arc<RocksDBBackend> {
        Arc::new(RocksDBBackend::open(directory).expect("RocksDB opens"))
    }

    /// The process to kill: not a test of its own, so ignored, and nothing at
    /// all without the directory `killed_processes_reopen` gives it.
    #[test]
    #[ignore = "run by killed_processes_reopen"]
    fn child() {
        let Some(directory) = std::env::var_os(DIRECTORY_VAR) else {
            return;
        };
        let chain = chain();
        let mut store = open(open_rocksdb(directory.as_ref()), &chain);
        println!("\n{READY}");
        run(&mut store, &chain);
    }

    fn spawn(directory: &std::path::Path) -> Child {
        Command::new(std::env::current_exe().expect("this test binary"))
            .args(["--ignored", "--exact", "kill::child", "--nocapture"])
            .env(DIRECTORY_VAR, directory)
            .stdout(Stdio::piped())
            .spawn()
            .expect("the child starts")
    }

    /// Kills a writing process over and over. Each child continues in the
    /// directory the last one was killed in, after this process has opened and
    /// checked it.
    #[test]
    fn killed_processes_reopen() {
        let seed = std::env::var(SEED_VAR).map_or_else(
            |_| {
                let now = SystemTime::now().duration_since(UNIX_EPOCH);
                now.expect("after 1970").as_nanos() as u64
            },
            |seed| seed.parse().expect("the seed is a number"),
        );
        println!("{SEED_VAR}={seed}");
        // SplitMix64.
        let mut state = seed;
        let mut random = |below: u64| {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut mixed = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (mixed ^ (mixed >> 31)) % below
        };

        let chain = chain();
        let mut directory = tempfile::tempdir().expect("a temporary directory");
        let mut most_stateless = 0;
        let mut directories = 1;
        let mut kills = 0;
        while kills < KILLS {
            let mut child = spawn(directory.path());
            // One in four dies wherever it is, its own start included.
            if random(4) != 0 {
                let stdout = child.stdout.as_mut().expect("piped");
                let mut lines = BufReader::new(stdout).lines();
                let ready = lines.any(|line| line.expect("the child's output") == READY);
                assert!(ready, "the child ended before it wrote");
            }
            std::thread::sleep(Duration::from_millis(random(MAX_DELAY_MS)));
            let finished = child.try_wait().expect("wait").is_some();
            child.kill().expect("kill");
            let status = child.wait().expect("wait");

            let backend = open_rocksdb(directory.path());
            let store = open(backend.clone(), &chain);
            let unfinished = check(backend.as_ref(), &store, &chain);
            most_stateless = most_stateless.max(unfinished.stateless);
            if finished {
                assert!(status.success(), "the child failed by itself");
                drop((store, backend));
                directory = tempfile::tempdir().expect("a temporary directory");
                directories += 1;
            } else {
                kills += 1;
            }
        }

        // What is left after the last kill still leads to the chain's end.
        let backend = open_rocksdb(directory.path());
        let mut store = open(backend.clone(), &chain);
        run(&mut store, &chain);
        let last = chain.blocks.last().expect("the chain has blocks");
        assert_eq!(store.head().expect("head"), last.root);
        drop(store);
        let store = open(backend.clone(), &chain);
        assert_eq!(check(backend.as_ref(), &store, &chain).stateless, 0);
        println!(
            "{kills} kills over {directories} directories, at most {most_stateless} live blocks without a state"
        );
    }
}
