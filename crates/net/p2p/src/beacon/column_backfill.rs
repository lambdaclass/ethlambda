//! Data column backfill: the column half of [`super::backfill`], which owns
//! the pacing, the peers and the one request in flight.
//!
//! It fills the columns this node custodies, downwards, over blocks already
//! held: first the ones below the checkpoint, which come right behind the
//! block backfill, and once the node custodies more groups, from a start or
//! while it runs, the new groups' older ones. What is missing is read off the store ([`plan`]), so a column
//! already held is never fetched or built again, whichever way it got here.
//!
//! No old state is needed. The block is held and its signature was verified,
//! and a sidecar is checked against it ([`history::columns_hold`]).
//!
//! A block's missing columns are fetched, or rebuilt from any half of its
//! matrix. A node that custodies half the columns or more fetches only up to
//! that half and builds the rest, which halves a supernode's download. One
//! that custodies fewer fetches them all, except when nobody has one of them:
//! then it gathers half the matrix, of whatever columns there are, and builds
//! what it lacked ([`FRUITLESS_BEFORE_WIDENING`]).

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use ethlambda_state_transition::beacon::column_reconstruction::reconstruct_missing_columns;
use ethlambda_state_transition::beacon::history;
use ethlambda_storage::{ColumnsBackfilled, Store};
use ethlambda_types::beacon::containers::DataColumnSidecar;
use ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS;
use ethlambda_types::primitives::H256;
use libp2p::PeerId;
use rand::seq::IteratorRandom as _;
use tracing::{debug, info, warn};

use super::handler::{column_floor_without_backfill, column_retention_start};
use crate::{P2PServer, metrics, wall_clock_slot};

/// How many columns determine the rest.
const HALF: usize = NUMBER_OF_COLUMNS / 2;

/// The most sidecars one request is made for: some 12 MB on mainnet, which a
/// peer has ten seconds to send.
const SIDECARS_PER_REQUEST: usize = 256;

/// Requests in a row that bring nothing before a block's columns are looked
/// for among all of them, not only the ones custodied.
const FRUITLESS_BEFORE_WIDENING: u32 = 10;

/// How long the columns are left alone once that brings nothing either. The
/// block backfill goes on meanwhile.
const STUCK_PAUSE: Duration = Duration::from_secs(300);

/// How long they are left alone when no peer can be asked right now.
const NO_PEER_PAUSE: Duration = Duration::from_secs(12);

/// One block's columns still to get.
#[derive(Debug, Clone)]
struct BlockColumns {
    slot: u64,
    root: H256,
    /// The columns in the store.
    held: BTreeSet<u64>,
    /// The custodied ones that are not.
    missing: BTreeSet<u64>,
    /// Sidecars not custodied, checked, that were fetched to build the missing
    /// ones from. They are not stored.
    extra: Vec<DataColumnSidecar>,
}

impl BlockColumns {
    fn has(&self, column: u64) -> bool {
        self.held.contains(&column) || self.extra.iter().any(|sidecar| sidecar.index() == column)
    }

    /// Whether something is missing and there is enough to build it from.
    fn can_be_rebuilt(&self) -> bool {
        !self.missing.is_empty() && self.held.len() + self.extra.len() >= HALF
    }

    /// The columns worth fetching, and how many of them are enough.
    fn wanted(&self, how: How) -> (Vec<u64>, usize) {
        let to_half = HALF.saturating_sub(self.held.len() + self.extra.len());
        match how {
            How::Fetch => {
                let missing: Vec<u64> = self.missing.iter().copied().collect();
                let enough = missing.len();
                (missing, enough)
            }
            How::Rebuild => (self.missing.iter().copied().collect(), to_half),
            How::Widened => {
                let all = 0..NUMBER_OF_COLUMNS as u64;
                (all.filter(|&column| !self.has(column)).collect(), to_half)
            }
        }
    }
}

/// How a block's missing columns are come by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// Every one is fetched.
    Fetch,
    /// Custodied ones are fetched up to half the matrix, the rest built.
    Rebuild,
    /// Any columns are fetched up to half the matrix, one block at a time.
    Widened,
}

/// The blocks between two slots with columns missing.
#[derive(Debug, Clone)]
pub(crate) struct ColumnBatch {
    /// The custody the batch was planned for. The set may grow while its
    /// columns are on their way, and they say nothing of the new ones.
    custody: Vec<u64>,
    joined_at: u64,
    /// Once `blocks` is empty, every custodied column is held from here on.
    from_slot: u64,
    blocks: Vec<BlockColumns>,
}

impl ColumnBatch {
    pub(crate) fn is_whole(&self) -> bool {
        self.blocks.is_empty()
    }

    pub(crate) fn is_for(&self, custody: &[u64], joined_at: u64) -> bool {
        self.custody == custody && self.joined_at == joined_at
    }
}

/// What one request asked for.
#[derive(Debug, Clone)]
pub(crate) struct Asked {
    pub(crate) start_slot: u64,
    pub(crate) end_slot: u64,
    pub(crate) columns: Vec<u64>,
}

/// The column backfill's state, all of it rebuilt from the store on a restart.
#[derive(Debug, Default)]
pub(crate) struct ColumnBackfill {
    pub(crate) batch: Option<ColumnBatch>,
    /// Requests in a row that brought nothing.
    fruitless: u32,
    /// Until when the columns are left alone.
    paused_until: Option<Instant>,
    done: bool,
}

/// Whether there are columns to get now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Due {
    /// From `from_slot` to just below `below`.
    Now { from_slot: u64, below: u64 },
    /// Not until older blocks are held, a block is finalized, or a pause ends.
    Later,
    /// Every column peers may ask for is held.
    Never,
}

/// What is due, with the block backfill down to `oldest_block`, and
/// `blocks_done` if it goes no further.
pub(crate) fn due(server: &mut P2PServer, oldest_block: u64, blocks_done: bool) -> Due {
    if server.column_backfill.done {
        return Due::Never;
    }
    let Some(wire) = server.wire.beacon() else {
        return Due::Never;
    };
    let store = &server.store;
    let joined_at = column_floor_without_backfill(store, wire);
    let held_from = store.columns_backfilled().map(|row| {
        row.and_then(|row| row.reaches(wire.custody_columns.len() as u64, joined_at))
            // The checkpoint's own block is one whose columns were not needed.
            .unwrap_or(joined_at.saturating_add(1))
    });
    let read = held_from.and_then(|below| {
        let pruned_below = store.data_columns_pruned_below()?;
        let finalized = store.latest_finalized()?.root;
        Ok((below, pruned_below, store.stored_block_slot(&finalized)?))
    });
    let (below, pruned_below, finalized_slot) = match read {
        Ok(read) => read,
        Err(err) => {
            warn!(%err, "Cannot tell which columns to backfill");
            return Due::Later;
        }
    };
    let target = column_retention_start(&wire.config, wall_clock_slot(store)).max(pruned_below);
    let from_slot = target.max(oldest_block);
    if below <= target || blocks_done && below <= from_slot || wire.custody_columns.is_empty() {
        server.column_backfill.done = true;
        info!(
            oldest_slot = below,
            "Column backfill complete: every column peers may ask for is held"
        );
        return Due::Never;
    }
    let paused = (server.column_backfill.paused_until).is_some_and(|until| Instant::now() < until);
    // Below the finalized block the chain no longer changes, and in gloas
    // every block has the child that says whether its payload is on it.
    if paused || below <= from_slot || finalized_slot.is_none_or(|slot| slot <= joined_at) {
        return Due::Later;
    }
    Due::Now { from_slot, below }
}

/// How the columns are to be come by, by how many are custodied and by how
/// little the last requests brought.
fn how(custodied: usize, fruitless: u32) -> How {
    if fruitless >= FRUITLESS_BEFORE_WIDENING {
        How::Widened
    } else if custodied >= HALF {
        How::Rebuild
    } else {
        How::Fetch
    }
}

/// The slots one batch covers: as many as one request may bring the columns of.
fn batch_slots(custodied: usize) -> u64 {
    (SIDECARS_PER_REQUEST / custodied.clamp(1, HALF)).clamp(1, 64) as u64
}

/// Read what is missing in the highest slots of `from_slot..below`. With
/// nothing missing there, record that and return `None`.
pub(crate) fn plan(
    store: &Store,
    custody: &[u64],
    joined_at: u64,
    from_slot: u64,
    below: u64,
) -> Result<Option<ColumnBatch>, String> {
    let from_slot = from_slot.max(below.saturating_sub(batch_slots(custody.len())));
    let window = store
        .canonical_blocks_with_payload(from_slot, below - 1)
        .map_err(|err| err.to_string())?;
    let mut blocks = Vec::new();
    for (slot, root) in window {
        let block = store
            .get_admitted_block(&root)
            .map_err(|err| err.to_string())?
            .ok_or_else(|| format!("the block at slot {slot} is not held"))?;
        if history::blob_commitments(&block).is_empty() {
            continue;
        }
        let held = store
            .data_column_indices_for_strict(slot, &root)
            .map_err(|err| err.to_string())?;
        let held = BTreeSet::from_iter(held);
        let missing: BTreeSet<u64> = custody
            .iter()
            .copied()
            .filter(|column| !held.contains(column))
            .collect();
        let mut block = BlockColumns {
            slot,
            root,
            held,
            missing,
            extra: Vec::new(),
        };
        // The custody set grew, or a run stopped between the fetch and this.
        if block.can_be_rebuilt() {
            rebuild(store, &mut block)?;
        }
        if !block.missing.is_empty() {
            blocks.push(block);
        }
    }
    let batch = ColumnBatch {
        custody: custody.to_vec(),
        joined_at,
        from_slot,
        blocks,
    };
    if batch.blocks.is_empty() {
        record(store, &batch)?;
        return Ok(None);
    }
    Ok(Some(batch))
}

/// Record that every column `batch` was planned for is held from its start on.
fn record(store: &Store, batch: &ColumnBatch) -> Result<(), String> {
    store
        .set_columns_backfilled(ColumnsBackfilled {
            group_count: batch.custody.len() as u64,
            joined_at: batch.joined_at,
            from_slot: batch.from_slot,
        })
        .map_err(|err| err.to_string())
}

/// The request to make next for the batch in hand, and of whom: the peer with
/// the most of the columns wanted, among those that say they serve the slots.
/// `None` with nobody to ask, which counts as a request that brought nothing.
pub(crate) fn next_request(
    server: &mut P2PServer,
    resting: impl Fn(&P2PServer, &PeerId) -> bool,
) -> Option<(PeerId, Asked)> {
    let custodied = server.wire.beacon()?.custody_columns.len();
    let how = how(custodied, server.column_backfill.fruitless);
    let batch = server.column_backfill.batch.as_ref()?;
    // A widened search is for many columns of one block.
    let blocks = match how {
        How::Widened => &batch.blocks[..1],
        How::Fetch | How::Rebuild => &batch.blocks[..],
    };
    let mut columns = BTreeSet::new();
    let mut enough = 0;
    for block in blocks {
        let (wanted, most) = block.wanted(how);
        columns.extend(wanted);
        enough = enough.max(most);
    }
    let (start_slot, end_slot) = (blocks.first()?.slot, blocks.last()?.slot);
    let chosen = server
        .connected_peers
        .keys()
        .filter(|peer| !resting(server, peer) && !server.lifecycles.is_closing(peer))
        .filter(|peer| server.custody_ledger.says_it_serves(peer, start_slot))
        .filter_map(|peer| {
            let custody = server.peer_custody.get(peer)?;
            let has = custody.iter().filter(|column| columns.contains(column));
            let has = has.count().min(enough);
            (has > 0).then_some((*peer, has))
        })
        .collect::<Vec<_>>();
    let best = chosen.iter().map(|(_, has)| *has).max()?;
    let (peer, _) = chosen
        .into_iter()
        .filter(|(_, has)| *has == best)
        .choose(&mut rand::thread_rng())?;
    let custody = &server.peer_custody[&peer];
    let columns = columns
        .into_iter()
        .filter(|column| custody.contains(column))
        .take(enough)
        .collect();
    let asked = Asked {
        start_slot,
        end_slot,
        columns,
    };
    Some((peer, asked))
}

/// Note what a request brought: whether it was anything wanted.
pub(crate) fn note_result(server: &mut P2PServer, useful: bool) {
    let state = &mut server.column_backfill;
    if useful {
        // A widened search goes on as one until its block is whole.
        if state.fruitless < FRUITLESS_BEFORE_WIDENING {
            state.fruitless = 0;
        } else {
            state.fruitless = FRUITLESS_BEFORE_WIDENING;
        }
        return;
    }
    state.fruitless += 1;
    if state.fruitless < 2 * FRUITLESS_BEFORE_WIDENING {
        return;
    }
    // Look again among the custodied ones first: a peer may have come.
    state.fruitless = 0;
    state.paused_until = Some(Instant::now() + STUCK_PAUSE);
    if let Some(block) = state.batch.as_ref().and_then(|batch| batch.blocks.first()) {
        warn!(
            slot = block.slot,
            block_root = %block.root,
            missing = block.missing.len(),
            "No peer asked has enough columns of a block for the column backfill to go on; \
             trying again in five minutes"
        );
    }
    // Planned again then, in case the retention window has left it behind.
    state.batch = None;
}

/// Leave the columns alone for a moment: there is nobody to ask.
pub(crate) fn note_nobody_to_ask(server: &mut P2PServer) {
    server.column_backfill.paused_until = Some(Instant::now() + NO_PEER_PAUSE);
    note_result(server, false);
}

/// What an answer brought.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Taken {
    pub(crate) fetched: u64,
    pub(crate) rebuilt: u64,
}

/// Take into the store the sidecars of an answer that `batch` wants, each
/// checked against its block, build the columns that can now be built, and
/// record the batch once nothing of it is missing. What is not wanted is
/// passed over. An error is an answer with a sidecar that does not hold, of
/// which nothing for that block is kept; the batch is then to be planned again.
pub(crate) fn take(
    store: &Store,
    batch: &mut ColumnBatch,
    sidecars: Vec<DataColumnSidecar>,
) -> Result<Taken, String> {
    let mut taken = Taken::default();
    let mut answer = sidecars.into_iter().peekable();
    // The answer is in slot order, with one block a slot.
    while let Some(slot) = answer.peek().map(DataColumnSidecar::slot) {
        let mut of_block = Vec::new();
        while let Some(sidecar) = answer.next_if(|sidecar| sidecar.slot() == slot) {
            of_block.push(sidecar);
        }
        let Some(block) = batch.blocks.iter_mut().find(|block| block.slot == slot) else {
            continue;
        };
        of_block.retain(|sidecar| !block.has(sidecar.index()));
        check(store, block, &of_block)?;
        taken.fetched += of_block.len() as u64;
        keep(store, block, of_block)?;
        if block.can_be_rebuilt() {
            taken.rebuilt += rebuild(store, block)?;
        }
    }
    batch.blocks.retain(|block| !block.missing.is_empty());
    if batch.blocks.is_empty() {
        record(store, batch)?;
    }
    Ok(taken)
}

fn check(
    store: &Store,
    block: &BlockColumns,
    sidecars: &[DataColumnSidecar],
) -> Result<(), String> {
    let signed = store
        .get_admitted_block(&block.root)
        .map_err(|err| err.to_string())?
        .ok_or("the block is no longer held")?;
    if !history::columns_hold(&store.config(), &signed, block.root, sidecars) {
        return Err(format!(
            "a column of the block at slot {} does not hold",
            block.slot
        ));
    }
    Ok(())
}

/// Store the custodied ones of `sidecars`, and put the others by.
fn keep(
    store: &Store,
    block: &mut BlockColumns,
    sidecars: Vec<DataColumnSidecar>,
) -> Result<(), String> {
    let (custodied, extra): (Vec<_>, Vec<_>) = sidecars
        .into_iter()
        .partition(|sidecar| block.missing.contains(&sidecar.index()));
    let stored = store
        .insert_column_history(&custodied)
        .map_err(|err| err.to_string())?;
    if !stored {
        // Pruned meanwhile: nobody may ask for them any more.
        block.missing.clear();
        return Ok(());
    }
    for sidecar in &custodied {
        block.missing.remove(&sidecar.index());
        block.held.insert(sidecar.index());
    }
    block.extra.extend(extra);
    Ok(())
}

/// Build `block`'s missing columns from the ones held and put by, and store
/// them. They are checked as fetched ones are.
fn rebuild(store: &Store, block: &mut BlockColumns) -> Result<u64, String> {
    let rows = store
        .data_column_rows_selected_strict(block.slot, &block.root, &block.held)
        .map_err(|err| err.to_string())?;
    let mut have = std::mem::take(&mut block.extra);
    for (_, encoded) in rows {
        let sidecar = store.decode_data_column_sidecar(block.slot, &encoded);
        have.push(sidecar.map_err(|err| err.to_string())?);
    }
    let missing: Vec<u64> = block.missing.iter().copied().collect();
    let started = Instant::now();
    let built = reconstruct_missing_columns(&have, &missing).map_err(|err| err.to_string())?;
    check(store, block, &built)?;
    let count = built.len() as u64;
    debug!(
        slot = block.slot,
        count,
        took = ?started.elapsed(),
        "Rebuilt columns for the backfill"
    );
    keep(store, block, built)?;
    Ok(count)
}

/// The custody set grew: the new columns are missing all the way down, even if
/// the old ones no longer were. A batch in hand is planned again
/// ([`ColumnBatch::is_for`]).
pub(crate) fn custody_grew(server: &mut P2PServer) {
    let state = &mut server.column_backfill;
    state.done = false;
    state.fruitless = 0;
    state.paused_until = None;
}

/// `batch` is whole and recorded: the next one starts afresh.
pub(crate) fn batch_done(server: &mut P2PServer) {
    let state = &mut server.column_backfill;
    state.fruitless = 0;
    state.paused_until = None;
    if let Some(batch) = state.batch.take() {
        metrics::set_backfill_oldest_column_slot(batch.from_slot);
        debug!(from_slot = batch.from_slot, "Backfilled a batch of columns");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ethlambda_state_transition::beacon::data_columns::unverified_sidecars;
    use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
    use ethlambda_state_transition::beacon::kzg;
    use ethlambda_storage::BeaconAnchor;
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::{Checkpoint, SignedBeaconBlock, electra};
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::preset::BYTES_PER_BLOB;
    use ethlambda_types::beacon::primitives::BlsSignature;

    use super::*;

    const ANCHOR: u64 = 6;
    /// The slots of the blocks with a blob. Slot 3 is empty.
    const WITH_BLOBS: [u64; 2] = [2, 5];

    /// A store with the blocks of slots 1 to [`ANCHOR`], checkpoint and
    /// backfilled history, and every column of the ones with a blob.
    fn chain() -> (Store, Vec<Vec<DataColumnSidecar>>) {
        let config = ForkName::ALL
            .into_iter()
            .filter(|fork| *fork <= ForkName::Fulu)
            .fold(Config::mainnet(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            });
        let mut blob = vec![0u8; BYTES_PER_BLOB];
        blob[33] = 7;
        let commitment = kzg::blob_to_kzg_commitment(&blob).unwrap();
        let (_, proofs) = kzg::compute_cells_and_kzg_proofs(&blob).unwrap();
        let (mut blocks, mut columns) = (Vec::new(), Vec::new());
        let mut parent_root = H256::ZERO;
        for slot in (1..=ANCHOR).filter(|&slot| slot != 3) {
            let mut body = electra::BeaconBlockBody::empty();
            if WITH_BLOBS.contains(&slot) {
                body.blob_kzg_commitments = vec![commitment].try_into().unwrap();
            }
            let block = electra::SignedBeaconBlock {
                message: electra::BeaconBlock {
                    slot,
                    proposer_index: 1,
                    parent_root,
                    state_root: H256::ZERO,
                    body,
                },
                signature: BlsSignature([slot as u8; 96]),
            };
            if WITH_BLOBS.contains(&slot) {
                let every: Vec<u64> = (0..NUMBER_OF_COLUMNS as u64).collect();
                let blobs = [blob.clone().try_into().unwrap()];
                let sidecars = unverified_sidecars(&block, &blobs, &proofs[..], &every).unwrap();
                columns.push(sidecars.into_iter().map(DataColumnSidecar::Fulu).collect());
            }
            let block = SignedBeaconBlock::Fulu(block);
            parent_root = block.message_hash_tree_root();
            blocks.push((parent_root, block));
        }
        let mut state = with_signing_validators_at(ForkName::Fulu, 4);
        *state.slot_mut() = ANCHOR;
        let (root, block) = blocks.pop().unwrap();
        let anchor = BeaconAnchor {
            root,
            block,
            state,
            checkpoint: Checkpoint { root, epoch: 0 },
            time_ms: 0,
            gloas_timeliness: None,
        };
        let store =
            Store::init_beacon_anchor(Arc::new(InMemoryBackend::new()), config, anchor).unwrap();
        assert!(store.insert_block_history(root, &blocks, &[]).unwrap());
        (store, columns)
    }

    fn planned(store: &Store, custody: &[u64]) -> ColumnBatch {
        let batch = plan(store, custody, ANCHOR, 1, ANCHOR + 1).unwrap();
        batch.expect("columns are missing")
    }

    fn backfilled(store: &Store, custody: &[u64]) -> Option<u64> {
        let row = store.columns_backfilled().unwrap();
        row.and_then(|row| row.reaches(custody.len() as u64, ANCHOR))
    }

    fn pick(
        columns: &[DataColumnSidecar],
        range: std::ops::Range<usize>,
    ) -> Vec<DataColumnSidecar> {
        columns[range].to_vec()
    }

    /// Two short answers fill two blocks. Nothing is claimed until the last
    /// column is stored, and a restart in between asks only for the rest.
    #[test]
    fn columns_are_claimed_once_every_one_is_held() {
        let (store, columns) = chain();
        let custody = [0, 1, 2, 3];
        let mut batch = planned(&store, &custody);
        let slots: Vec<u64> = batch.blocks.iter().map(|block| block.slot).collect();
        assert_eq!(slots, WITH_BLOBS, "only blocks with blobs have columns");

        let answer = [pick(&columns[0], 0..4), pick(&columns[1], 0..2)].concat();
        let taken = take(&store, &mut batch, answer).unwrap();
        assert_eq!(taken.fetched, 6);
        assert_eq!(backfilled(&store, &custody), None);

        let mut batch = planned(&store, &custody);
        assert_eq!(batch.blocks.len(), 1);
        assert_eq!(batch.blocks[0].wanted(How::Fetch), (vec![2, 3], 2));
        // One already held is passed over.
        let answer = pick(&columns[1], 1..4);
        let taken = take(&store, &mut batch, answer).unwrap();
        assert_eq!(taken.fetched, 2);
        assert!(batch.is_whole());
        assert_eq!(backfilled(&store, &custody), Some(1));
        // Of fewer groups that is as true. Of more, or joined elsewhere, it
        // says nothing.
        assert_eq!(backfilled(&store, &custody[..2]), Some(1));
        assert_eq!(backfilled(&store, &[0; 5]), None);
        let row = store.columns_backfilled().unwrap().unwrap();
        assert_eq!(row.reaches(4, ANCHOR + 1), None);
        assert!(
            plan(&store, &custody, ANCHOR, 1, ANCHOR + 1)
                .unwrap()
                .is_none()
        );
    }

    /// A supernode fetches half the matrix and builds the other half, which is
    /// what it would have been sent. Columns held already count towards the
    /// half and are left as they are. Its batches are of four slots, each
    /// going on where the last one ended.
    #[test]
    fn a_supernode_fetches_half_and_builds_the_rest() {
        let (store, columns) = chain();
        let custody: Vec<u64> = (0..NUMBER_OF_COLUMNS as u64).collect();
        assert_eq!(how(custody.len(), 0), How::Rebuild);
        assert!(store.insert_column_history(&columns[1][100..110]).unwrap());

        let mut batch = planned(&store, &custody);
        assert_eq!((batch.from_slot, batch.blocks.len()), (3, 1));
        assert_eq!(batch.blocks[0].wanted(How::Rebuild).1, HALF - 10);
        let answer = pick(&columns[1], 0..HALF - 10);
        let taken = take(&store, &mut batch, answer).unwrap();
        assert_eq!(taken.fetched, HALF as u64 - 10);
        assert_eq!(taken.rebuilt, HALF as u64);
        assert!(batch.is_whole());
        assert_eq!(backfilled(&store, &custody), Some(3));

        let mut batch = plan(&store, &custody, ANCHOR, 1, 3).unwrap().unwrap();
        assert_eq!(batch.blocks[0].wanted(How::Rebuild).1, HALF);
        let answer = pick(&columns[0], HALF..NUMBER_OF_COLUMNS);
        let taken = take(&store, &mut batch, answer).unwrap();
        assert_eq!((taken.fetched, taken.rebuilt), (HALF as u64, HALF as u64));
        assert_eq!(backfilled(&store, &custody), Some(1));

        for sidecar in columns.iter().flatten() {
            let held =
                store.get_data_column(sidecar.slot(), &sidecar.block_root(), sidecar.index());
            assert_eq!(held.unwrap().as_ref(), Some(sidecar));
        }
    }

    /// A custody set that grew past half the matrix finds the half on disk,
    /// and asks nobody.
    #[test]
    fn a_grown_custody_set_is_built_from_what_is_held() {
        let (store, columns) = chain();
        for block in &columns {
            assert!(store.insert_column_history(&block[..HALF]).unwrap());
        }
        let custody: Vec<u64> = (0..NUMBER_OF_COLUMNS as u64).collect();
        for (below, from) in [(ANCHOR + 1, 3), (3, 1)] {
            assert!(plan(&store, &custody, ANCHOR, 1, below).unwrap().is_none());
            assert_eq!(backfilled(&store, &custody), Some(from));
        }
        for sidecar in columns.iter().flatten() {
            assert!(store.has_data_column(sidecar.slot(), &sidecar.block_root(), sidecar.index()));
        }
    }

    /// An answer to a batch planned before the set grew claims the old set's
    /// columns alone. The grown one starts over from its own floor, fetches
    /// only what it adds, and reads what is held off the store.
    #[test]
    fn a_batch_from_before_a_growth_claims_nothing_for_the_grown_set() {
        let (store, columns) = chain();
        let (old, grown) = ([0, 1], [0, 1, 2]);
        let grown_from = ANCHOR + 1;
        let mut batch = planned(&store, &old);
        assert!(batch.is_for(&old, ANCHOR));
        assert!(!batch.is_for(&grown, grown_from));

        let answer = [pick(&columns[0], 0..2), pick(&columns[1], 0..2)].concat();
        take(&store, &mut batch, answer).unwrap();
        assert!(batch.is_whole());
        let row = store.columns_backfilled().unwrap().unwrap();
        assert_eq!(row.reaches(2, ANCHOR), Some(1));
        assert_eq!(row.reaches(3, grown_from), None);

        let plan = |below| plan(&store, &grown, grown_from, 1, below).unwrap();
        let mut batch = plan(grown_from + 1).expect("the new column is missing");
        for block in &batch.blocks {
            assert_eq!(block.wanted(How::Fetch), (vec![2], 1));
        }
        let answer = [pick(&columns[0], 2..3), pick(&columns[1], 2..3)].concat();
        assert_eq!(take(&store, &mut batch, answer).unwrap().fetched, 2);
        let row = store.columns_backfilled().unwrap().unwrap();
        assert_eq!(row.reaches(3, grown_from), Some(1));
    }

    /// With a custodied column nobody sends, any other half of the matrix
    /// gives it. The others are not kept.
    #[test]
    fn a_column_nobody_has_is_built_from_others() {
        let (store, columns) = chain();
        let custody = [0, 1];
        assert_eq!(
            how(custody.len(), FRUITLESS_BEFORE_WIDENING - 1),
            How::Fetch
        );
        assert_eq!(how(custody.len(), FRUITLESS_BEFORE_WIDENING), How::Widened);
        let mut batch = planned(&store, &custody);
        let mut answer = pick(&columns[0], 0..2);
        answer.extend(pick(&columns[1], 0..1));
        take(&store, &mut batch, answer).unwrap();

        let (wanted, enough) = batch.blocks[0].wanted(How::Widened);
        assert_eq!((wanted.len(), enough), (NUMBER_OF_COLUMNS - 1, HALF - 1));
        let first = pick(&columns[1], 60..100);
        take(&store, &mut batch, first).unwrap();
        assert_eq!(batch.blocks[0].wanted(How::Widened).1, HALF - 41);
        let rest = pick(&columns[1], 100..NUMBER_OF_COLUMNS);
        let taken = take(&store, &mut batch, rest).unwrap();
        assert_eq!(taken.rebuilt, 1);
        assert!(batch.is_whole());
        let root = columns[1][0].block_root();
        assert_eq!(
            store.data_column_indices_for_strict(5, &root).unwrap(),
            [0, 1]
        );
        assert_eq!(backfilled(&store, &custody), Some(1));
    }

    /// Each thing a peer could change is caught, and nothing of it is kept.
    #[test]
    fn a_column_that_is_not_the_blocks_is_refused() {
        type Change = fn(&mut ethlambda_types::beacon::containers::fulu::DataColumnSidecar);
        let changes: [(&str, Change); 6] = [
            ("signature", |s| s.signed_block_header.signature.0[0] ^= 1),
            ("header", |s| {
                s.signed_block_header.message.proposer_index += 1
            }),
            ("commitment", |s| s.kzg_commitments[0].0[0] ^= 1),
            ("inclusion proof", |s| {
                s.kzg_commitments_inclusion_proof[0] = H256::repeat_byte(9);
            }),
            ("cell", |s| s.column[0][31] ^= 1),
            ("index", |s| s.index = 1),
        ];
        let (store, columns) = chain();
        let custody = [0, 1];
        for (what, change) in &changes {
            let DataColumnSidecar::Fulu(mut sidecar) = columns[0][0].clone() else {
                panic!("a fulu chain");
            };
            change(&mut sidecar);
            let mut batch = planned(&store, &custody);
            let answer = vec![DataColumnSidecar::Fulu(sidecar)];
            let taken = take(&store, &mut batch, answer);
            assert!(taken.is_err(), "{what}");
            let root = columns[0][0].block_root();
            assert!(!store.has_data_column(2, &root, 0), "{what}");
        }
    }

    /// Columns the prune has passed are dropped, not stored where no prune
    /// would find them again.
    #[test]
    fn columns_below_the_pruned_floor_are_dropped() {
        let (store, columns) = chain();
        let custody = [0];
        let mut batch = planned(&store, &custody);
        store.prune_data_columns_before(4).unwrap();
        let answer = [pick(&columns[0], 0..1), pick(&columns[1], 0..1)].concat();
        take(&store, &mut batch, answer).unwrap();
        assert!(batch.is_whole());
        assert!(!store.has_data_column(2, &columns[0][0].block_root(), 0));
        assert!(store.has_data_column(5, &columns[1][0].block_root(), 0));
    }

    /// The peer with the most of what is wanted is asked, for that alone, and
    /// only once enough of it to rebuild from.
    #[tokio::test]
    async fn the_peer_with_the_most_columns_is_asked() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let (few, many, late) = (PeerId::random(), PeerId::random(), PeerId::random());
        let every: Vec<u64> = (0..NUMBER_OF_COLUMNS as u64).collect();
        for (peer, custody, from) in [
            (few, vec![1, 9], 0),
            (many, every.clone(), 0),
            (late, every, 9),
        ] {
            let inbound = crate::ConnectionDirection::Inbound;
            server.connected_peers.insert(peer, inbound);
            server.peer_custody.insert(peer, custody);
            server.custody_ledger.note_available_from(peer, from);
        }
        let block = |slot, missing: std::ops::Range<u64>| BlockColumns {
            slot,
            root: H256::ZERO,
            held: BTreeSet::new(),
            missing: missing.collect(),
            extra: Vec::new(),
        };
        let custody = |server: &mut P2PServer, count: u64| {
            let crate::Wire::Beacon(wire) = &mut server.wire else {
                panic!("a beacon server");
            };
            wire.custody_columns = (0..count).collect();
            server.column_backfill.batch = Some(ColumnBatch {
                custody: (0..count).collect(),
                joined_at: ANCHOR,
                from_slot: 1,
                blocks: vec![block(2, 0..count), block(5, 0..count)],
            });
        };
        custody(&mut server, 4);
        let (peer, asked) = next_request(&mut server, |_, _| false).unwrap();
        assert_eq!((peer, asked.columns), (many, vec![0, 1, 2, 3]));
        assert_eq!((asked.start_slot, asked.end_slot), (2, 5));
        let (peer, asked) = next_request(&mut server, |_, peer| *peer == many).unwrap();
        assert_eq!((peer, asked.columns), (few, vec![1]));

        custody(&mut server, NUMBER_OF_COLUMNS as u64);
        let (_, asked) = next_request(&mut server, |_, _| false).unwrap();
        assert_eq!(asked.columns.len(), HALF);

        custody(&mut server, 1);
        for _ in 0..FRUITLESS_BEFORE_WIDENING {
            note_result(&mut server, false);
        }
        let (_, asked) = next_request(&mut server, |_, _| false).unwrap();
        assert_eq!(asked.columns.len(), HALF);
        assert_eq!((asked.start_slot, asked.end_slot), (2, 2), "one block");
        for _ in 0..FRUITLESS_BEFORE_WIDENING {
            note_result(&mut server, false);
        }
        assert!(server.column_backfill.paused_until.is_some());
    }
}
