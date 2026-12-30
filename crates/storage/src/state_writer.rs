//! How a post-state is represented in storage, in both directions, and the
//! background thread that commits a write.
//!
//! Owns the write plan ([`StateWrite`], [`plan_lean_state_write`],
//! [`plan_beacon_state_write`]), the single read path ([`read_state`]) that
//! [`Store::get_state`](crate::store::Store::get_state) calls directly, the
//! cache type both sides share ([`StateCache`], keyed by [`CacheKey`]), and
//! the handoff buffer ([`PendingStates`]) that keeps a state readable between
//! the moment [`Store::insert_state`](crate::store::Store::insert_state)
//! hands it off and the moment its write lands.
//!
//! [`Store::insert_state`](crate::store::Store::insert_state) does not
//! execute the plan itself: it builds a [`StateWriteRequest`] and hands it to
//! [`StateWriterHandle`], returning once the state is cached and buffered.
//! [`StateWriter`] is what actually runs the plan and commits it, on a thread
//! of its own, and the contract a caller (or a future reader of this module)
//! needs to hold in mind is:
//!
//! - **One worker, never a pool.** A beacon state's delta is computed against
//!   the *encoded bytes of the nearest snapshot on its branch*, and that
//!   snapshot, like every ancestor, must already be committed when the delta is
//!   planned; the backend walks in [`read_state`] are likewise only safe because
//!   states are inserted parent-before-child *and committed in that same order*.
//!   A single thread draining one FIFO channel is what gives the second half of
//!   that for free; a pool would not.
//! - **The channel blocks when full**, at [`STATE_WRITE_QUEUE_CAPACITY`]
//!   entries, which is exactly what the write already did before it moved off
//!   the importer's thread: this can only ever degrade to that, never past it.
//! - **The handle joins the thread when the last `Store` clone drops** (see
//!   [`StateWriterHandle`]'s doc), which is what makes "dropped" and
//!   "settled" the same event for every test in this crate, and what makes a
//!   drop on an async executor's worker thread a blocking call elsewhere.
//! - **[`StateWriterHandle::flush`] is the only way to wait for a write.** It
//!   queues a marker behind every write handed off so far and blocks until
//!   the thread reaches it, which is how
//!   [`Store::prune_finalized_states`](crate::store::Store::prune_finalized_states)
//!   keeps a queued write below its cut from landing after its range delete.
//! - **A write that panics is not retried, hidden, or cleaned up after.** The
//!   entry stays in [`PendingStates`] (see its doc), and the next hand-off
//!   observes the closed channel and fails loudly, rather than silently
//!   losing states behind a worker that kept going.
//!
//! Reading and writing live in one module because they are one contract, not
//! two: a change to what a write produces, such as the diff format or the
//! snapshot boundary, is a change to what a reader must be able to find.
//! Splitting them apart would let the two drift until a reader silently
//! failed to reconstruct what a writer had actually written.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Instant;

use ethlambda_types::{
    ShortRoot,
    beacon::{containers::BeaconState, fork::ForkName},
    block::BlockHeader,
    primitives::{H256, HashTreeRoot as _},
    state::{HISTORICAL_ROOTS_LIMIT, State},
};
use libssz::{SszDecode, SszEncode};
use lru::LruCache;
use tracing::error;

use crate::api::{StorageBackend, StorageReadView, StorageReadViewExt, Table};
use crate::beacon_state_delta;
use crate::error::Error;
use crate::metrics::{RebuildRole, StateCacheMethod};
use crate::state_codec::{decode_lean_state_value, decode_state_value, encode_state_value};
use crate::state_diff::{HistoryHop, StateDiff};
use crate::store::{Chain, encode_slot_root_key, try_block_slot, try_block_slot_in};

/// What a state insert will write, decided but not yet committed.
///
/// At least one of `snapshot` and `diff` is always `Some`: a write that
/// persists nothing would silently drop the state.
pub(crate) struct StateWrite {
    /// `Table::States` value. `Some` at a snapshot anchor.
    pub snapshot: Option<Vec<u8>>,
    /// `Table::StateDiffs` value. `Some` for every lean state, and for a
    /// beacon state that is not an anchor.
    pub diff: Option<Vec<u8>>,
    /// Beacon only: `snapshot` also becomes the writer's snapshot memo, the
    /// base the next diffs are taken against. True exactly when a beacon state
    /// is written as a snapshot: only a snapshot is ever a diff base, so a
    /// diff's own bytes are never kept. False on the lean arm, which diffs in
    /// the field domain and never reads a base's bytes.
    ///
    /// A flag rather than a second copy of the bytes: the writer puts the
    /// snapshot into its batch from a borrow and then moves that same buffer
    /// into the memo, so a mainnet state is never held twice for it. The memo
    /// therefore keeps that buffer's spare capacity, the encoder's headroom
    /// (about 2 MiB on mainnet); `shrink_to_fit` would cost the copy this
    /// saves. Never true without `snapshot`, which the commit asserts in debug
    /// builds.
    pub memoize_snapshot: bool,
}

/// States handed to the writer but not yet committed to the backend.
///
/// The handoff buffer between [`Store::insert_state`](crate::store::Store::insert_state)
/// and the code that executes the write. Consulted by [`read_state`] after the
/// LRU and before the backend, so a state is readable from the instant
/// `insert_state` returns rather than from whenever the write lands.
///
/// An entry is removed only *after* its `commit()` has returned, so there is
/// no instant at which neither this buffer nor the backend can answer for a
/// root. That is the whole point of it: the LRU alone cannot serve this role,
/// because it may evict an entry whose write has not happened yet.
///
/// An entry that outlives a failed write is deliberate, not a leak. Removing
/// it on unwind would turn a durability failure into a correctness one: a
/// reader would be told `None` for a root the importer was already told was
/// persisted. Retaining it means the buffer goes on answering truthfully for
/// a state the backend never received.
#[derive(Default)]
pub(crate) struct PendingStates(Mutex<HashMap<H256, Arc<BeaconState>>>);

impl PendingStates {
    pub(crate) fn insert(&self, root: H256, state: Arc<BeaconState>) {
        self.0.lock().unwrap().insert(root, state);
    }

    pub(crate) fn get(&self, root: &H256) -> Option<Arc<BeaconState>> {
        self.0.lock().unwrap().get(root).cloned()
    }

    pub(crate) fn remove(&self, root: &H256) {
        self.0.lock().unwrap().remove(root);
    }
}

/// Block-state rebuilds under way, keyed by block root, so that concurrent
/// [`read_state`] misses for one root share a single rebuild.
///
/// A beacon rebuild reads a snapshot of over a hundred megabytes, folds a
/// delta into a second buffer of the same size and decodes a fresh registry:
/// about a second of CPU and several hundred megabytes at its peak. Callers
/// that miss on the same root at once used to each pay that in full. A late
/// block's custody columns arrive on gossip one message at a time, and each
/// one gossip queued is checked on a blocking task of its own (the column
/// checks share the parent state's read only among the sidecars of one
/// delivery), so a parent state that had left the cache was rebuilt once per
/// column, eight at a time, and the node's resident memory jumped by gigabytes
/// for it.
///
/// Each root under way has a [`OnceLock`]. The first miss runs the rebuild
/// inside `get_or_init`; every other miss on that root blocks in
/// `get_or_init` until it is done and takes the same result: the same `Arc`,
/// or the same error, a failed read aside (below). A rebuild that panics
/// leaves its cell empty, and `OnceLock` lets one of the blocked callers run
/// its own rebuild instead, so a panic never strands a waiter.
///
/// Every error is shared except a failed read ([`Error::Storage`]), which can
/// be transient: a caller only ever returns one from a read it ran itself. A
/// waiter handed one goes round again, through the map rather than straight
/// to storage, so the waiters retrying together share one read rather than
/// each paying for their own. Without that, a p2p column check's failed read
/// would reach fork choice's and the state writer's `.expect()` on a read
/// they never made, where before they would have read the state themselves.
/// A state that does not decode ([`Error::CorruptState`]) is shared, since
/// reading it again cannot help and is the expensive case: a late block's
/// eight custody columns are all dropped, not one, when their parent's state
/// is corrupt.
///
/// The first caller out of a settled rebuild removes its entry, so the map
/// holds rebuilds under way and never pins a state. A result outlives the
/// rebuild only for the moment between the cell being set and that removal:
/// a miss arriving then takes it (or, for a failed read, goes round again),
/// and any later miss reads storage again. An entry also counts the callers
/// inside it, and the last one out of a rebuild that never settled (its
/// leader panicked, no one took over) removes it, so a panic on a root never
/// asked for again leaves nothing behind; while a waiter is still inside, the
/// entry stays, so a miss arriving after the panic joins the waiter's rebuild
/// rather than starting a second one beside it.
#[derive(Default)]
pub(crate) struct StateRebuilds(Mutex<HashMap<H256, Rebuild>>);

/// One root's rebuild under way: its shared result, and how many callers have
/// joined it and not left yet.
struct Rebuild {
    cell: Arc<RebuildCell>,
    callers: usize,
}

/// A caller's place in one root's rebuild, given up when dropped, on every way
/// out of [`StateRebuilds::share`], a panic in the rebuild included.
struct Joined<'a> {
    rebuilds: &'a StateRebuilds,
    root: H256,
    cell: Arc<RebuildCell>,
}

impl Drop for Joined<'_> {
    /// Leave the rebuild: remove its entry when it has settled (the first
    /// caller out of a settled rebuild), or when this was the last caller in
    /// it. A later miss may have registered a fresh rebuild under the root,
    /// which a caller leaving an older one must not touch.
    fn drop(&mut self) {
        let mut rebuilds = self.rebuilds.lock();
        let Some(rebuild) = rebuilds.get_mut(&self.root) else {
            return;
        };
        if !Arc::ptr_eq(&rebuild.cell, &self.cell) {
            return;
        }
        rebuild.callers -= 1;
        if rebuild.callers == 0 || self.cell.get().is_some() {
            rebuilds.remove(&self.root);
        }
    }
}

/// One rebuild's shared result. The error is behind an `Arc` because `Error`
/// is not `Clone`; every caller that takes it, the one that ran the rebuild
/// included, gets it as [`Error::StateRebuild`].
type RebuildCell = OnceLock<Result<Option<Found>, Arc<Error>>>;

/// Where the caller leading a rebuild found the state.
#[derive(Clone)]
enum Found {
    /// Read and decoded from storage, and put in the state cache: the work
    /// [`StateRebuilds`] shares.
    Read(Arc<BeaconState>),
    /// Read and decoded from storage by a caller that keeps what it reads
    /// out of the state cache ([`Caching::Skip`]): the same shared work, left
    /// uncached, so a waiter that does cache what it reads caches it itself.
    ReadUncached(Arc<BeaconState>),
    /// Already cached or in the write buffer by the time the caller took the
    /// lead, so nothing was read.
    Settled(Arc<BeaconState>),
}

impl Found {
    fn into_state(self) -> Arc<BeaconState> {
        match self {
            Self::Read(state) | Self::ReadUncached(state) | Self::Settled(state) => state,
        }
    }
}

/// Whether a state read puts a state it rebuilt from storage in the state
/// cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Caching {
    /// Cache it, so the next read of the root is a hit: every consensus read
    /// ([`Store::get_state`](crate::store::Store::get_state), the writer's
    /// parent lookup).
    Cache,
    /// Leave the cache as it is: a read of a state nothing in consensus is
    /// about to need (a historical state the Beacon API serves), which would
    /// otherwise evict one that something is
    /// ([`Store::get_state_without_caching`](crate::store::Store::get_state_without_caching)).
    Skip,
}

impl Caching {
    /// The method a cache lookup made for this read is counted under.
    fn method(self) -> StateCacheMethod {
        match self {
            Self::Cache => StateCacheMethod::Get,
            Self::Skip => StateCacheMethod::GetWithoutCaching,
        }
    }
}

impl StateRebuilds {
    /// Runs `rebuild` for `root`, or waits for the rebuild of `root` already
    /// under way and returns its result.
    ///
    /// A waiter handed a failed read runs `rebuild` again, or waits on
    /// whoever does; see [`StateRebuilds`]. Each round's leader leaves with
    /// its own result, so a caller goes round until a read succeeds or its
    /// own fails.
    fn share(
        &self,
        root: H256,
        rebuild: impl Fn() -> Result<Option<Found>, Error>,
    ) -> Result<Option<Found>, Error> {
        loop {
            let joined = self.join(root);
            let mut led = false;
            let result = joined
                .cell
                .get_or_init(|| {
                    led = true;
                    rebuild().map_err(Arc::new)
                })
                .clone();
            drop(joined);
            match result {
                Err(err) if !led && matches!(*err, Error::Storage(_)) => continue,
                Err(err) => return Err(Error::StateRebuild(err)),
                Ok(found) => {
                    // Both roles count a state read from storage only, so
                    // every `joined` has the `led` it waited on beside it.
                    if let Some(Found::Read(_) | Found::ReadUncached(_)) = found {
                        let role = if led {
                            RebuildRole::Led
                        } else {
                            RebuildRole::Joined
                        };
                        crate::metrics::inc_state_rebuilds(role);
                    }
                    return Ok(found);
                }
            }
        }
    }

    /// Join the rebuild of `root` under way, or register a new one, counted
    /// as one more caller inside it until the returned place is dropped.
    fn join(&self, root: H256) -> Joined<'_> {
        let mut rebuilds = self.lock();
        let rebuild = rebuilds.entry(root).or_insert_with(|| Rebuild {
            cell: Arc::default(),
            callers: 0,
        });
        rebuild.callers += 1;
        Joined {
            rebuilds: self,
            root,
            cell: Arc::clone(&rebuild.cell),
        }
    }

    /// The map, poisoned or not: nothing panics while holding it, and a place
    /// is given up while unwinding, where a second panic would abort.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<H256, Rebuild>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What a cached state is keyed by.
///
/// One cache rather than two, so a single capacity bounds the total rather
/// than each kind separately overshooting it. A checkpoint state is keyed by
/// its epoch as well as its root because a checkpoint's root is the last block
/// at or before its boundary slot, so the same root can serve different epochs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheKey {
    /// A block's post-state, keyed by that block's root.
    BlockState(H256),
    /// The state advanced to a checkpoint's epoch boundary.
    CheckpointState { epoch: u64, root: H256 },
}

/// The shared state cache, memoizing post-states by block root.
pub(crate) type StateCache = Mutex<LruCache<CacheKey, Arc<BeaconState>>>;

/// Looks `key` up in `cache`, promoting it to most recently used, and counts
/// the lookup as `method`'s.
pub(crate) fn cache_get(
    cache: &StateCache,
    key: CacheKey,
    method: StateCacheMethod,
) -> Option<Arc<BeaconState>> {
    let state = cache.lock().unwrap().get(&key).cloned();
    crate::metrics::inc_state_cache_lookups(method, &key, state.is_some());
    state
}

/// Reads the post-state for `root`, from wherever it currently lives.
///
/// The single state read path, called both by
/// [`Store::get_state`](crate::store::Store::get_state) and by the writer
/// thread's own parent lookup, which is what lets the lean arm's parent fetch
/// run off the importer's thread while still hitting the shared LRU.
///
/// Lookup order is cache, then `pending`, then the backend. The cache and
/// `pending` hold the same `Arc` for a state in flight, so the order is not a
/// correctness question, only a cost one: every read consults the LRU anyway,
/// so putting it first means `pending` is reached only on a miss and stays a
/// safety net rather than a hot path.
///
/// The backend walks never have to consult `pending`, because states are
/// inserted parent before child *and committed in that same order*: any
/// descendant of a pending state is itself pending and is answered above, so
/// a diff chain can never run *through* a root the backend does not yet have.
/// The second half is what a single writer thread gives and a pool would not:
/// a grandchild committed while its ancestor is still pending would make this
/// walk return `Ok(None)` for a state that exists.
///
/// A miss on both goes to the backend through `rebuilds`, so concurrent
/// misses on one root read and decode it once; see [`StateRebuilds`].
///
/// `caching` decides whether a state read from storage is put in the cache.
/// Every read shares one rebuild of a root whatever it asks: a caller that
/// caches and waited on a rebuild led by one that does not caches the state
/// itself, so a [`Caching::Cache`] read leaves its state cached however the
/// rebuild it shared was led.
pub(crate) fn read_state(
    backend: &dyn StorageBackend,
    chain: Chain,
    cache: &StateCache,
    pending: &PendingStates,
    rebuilds: &StateRebuilds,
    root: &H256,
    caching: Caching,
) -> Result<Option<Arc<BeaconState>>, Error> {
    if let Some(state) = resident_state(cache, pending, root, Some(caching.method())) {
        return Ok(Some(state));
    }
    let found = rebuilds.share(*root, || {
        lead_rebuild(backend, chain, cache, pending, root, caching)
    })?;
    Ok(found.map(|found| match found {
        Found::ReadUncached(state) if caching == Caching::Cache => {
            let key = CacheKey::BlockState(*root);
            cache.lock().unwrap().put(key, state.clone());
            state
        }
        found => found.into_state(),
    }))
}

/// `root`'s state if it is in the cache or the write buffer, in the order
/// [`read_state`] explains. `count` names the method a cache lookup is
/// counted for, and is `None` for a re-check whose miss already was.
fn resident_state(
    cache: &StateCache,
    pending: &PendingStates,
    root: &H256,
    count: Option<StateCacheMethod>,
) -> Option<Arc<BeaconState>> {
    let key = CacheKey::BlockState(*root);
    let cached = match count {
        Some(method) => cache_get(cache, key, method),
        None => cache.lock().unwrap().get(&key).cloned(),
    };
    cached.or_else(|| pending.get(root))
}

/// What the one caller leading a rebuild of `root` runs: the cache and the
/// write buffer once more, then storage.
///
/// Checked again under the lead because a rebuild that finished between the
/// caller's miss and its taking the lead has already cached its state, and a
/// second read would be the very cost the lead exists to avoid. Not counted
/// as a lookup, since the miss before it already was.
///
/// A failed rebuild is logged here, once per read rather than once per caller
/// handed its error, since most callers report it as something else (a
/// missing state, an invalid signature) or not at all.
fn lead_rebuild(
    backend: &dyn StorageBackend,
    chain: Chain,
    cache: &StateCache,
    pending: &PendingStates,
    root: &H256,
    caching: Caching,
) -> Result<Option<Found>, Error> {
    if let Some(state) = resident_state(cache, pending, root, None) {
        return Ok(Some(Found::Settled(state)));
    }
    let found = match caching {
        Caching::Cache => Found::Read,
        Caching::Skip => Found::ReadUncached,
    };
    rebuild_state(backend, chain, cache, root, caching)
        .map(|state| state.map(found))
        .inspect_err(|err| {
            error!(block_root = %ShortRoot(&root.0), %err, "State rebuild failed");
        })
}

/// Reads `root`'s state from the backend, and caches it unless `caching` is
/// [`Caching::Skip`]: [`read_state`]'s path past the cache and the write
/// buffer, which [`StateRebuilds`] runs for one caller per root at a time.
///
/// An uncached state is still rebased onto a resident one and flushed, so it
/// shares the registry with the cached states and its roots stay cheap; only
/// the cache insert is skipped.
///
/// `Err` when a read fails or a beacon `BlockHeaders` row cannot name its slot
/// ([`Error::Storage`]), or a state, delta, diff or lean header it read does not
/// decode, is not its block's or does not fit the chain it is in
/// ([`Error::CorruptState`]), rather than a panic, so that a caller such as a
/// gossip check can give up on one message instead of unwinding.
fn rebuild_state(
    backend: &dyn StorageBackend,
    chain: Chain,
    cache: &StateCache,
    root: &H256,
    caching: Caching,
) -> Result<Option<Arc<BeaconState>>, Error> {
    let state = match chain {
        Chain::Lean => {
            // Anchor snapshot in `States`, otherwise reconstruct from the diff chain.
            // `States` is keyed by block slot then root, so a root with no
            // block row has no state to find.
            let (header, snapshot) = {
                let view = backend.begin_read()?;
                let Some(header) = read_lean_header(view.as_ref(), root, root)? else {
                    return Ok(None);
                };
                let key = encode_slot_root_key(header.slot, root);
                let snapshot = view
                    .read_with(Table::States, &key, decode_lean_state_value)?
                    .transpose()
                    .map_err(|reason| corrupt_state(root, reason))?;
                (header, snapshot)
            };
            let state = match snapshot {
                Some(mut state) => {
                    lean_snapshot_matches_block_header(&state, &header)
                        .map_err(|reason| corrupt_state(root, reason))?;
                    // Zero in a snapshot stored without it. A child's diff is
                    // written over the root this header hashes to, which has to
                    // be the block's.
                    state.latest_block_header.state_root = header.state_root;
                    state
                }
                None => match reconstruct_state(backend, root)? {
                    Some(state) => state,
                    None => return Ok(None),
                },
            };
            BeaconState::Lean(state)
        }
        Chain::Beacon => {
            // Decoded exactly once, after every delta in the chain has already
            // been folded in the byte domain; see
            // `reconstruct_beacon_state_bytes`'s doc comment for why an SSZ
            // decode per hop instead would be the whole cost that delta layer
            // exists to avoid. A snapshot root decodes straight from the
            // backend's buffer.
            let decode = |bytes: Cow<'_, [u8]>| {
                decode_state_value(&bytes).map_err(|reason| corrupt_state(root, reason))
            };
            let Some(mut state) = reconstruct_beacon_state_bytes(backend, root, decode)? else {
                return Ok(None);
            };
            rebase_onto_resident(cache, &mut state);
            state
        }
    };

    // A cached `Arc` cannot be flushed later, so every root taken through it
    // would pay the slow, uncached hashing path.
    let mut state = state;
    state.apply_pending_mutations();
    let state = Arc::new(state);
    // Cached before the lead is released, which is what lets a miss arriving
    // after the release find it on `read_state`'s re-check.
    if caching == Caching::Cache {
        let key = CacheKey::BlockState(*root);
        cache.lock().unwrap().put(key, state.clone());
    }
    Ok(Some(state))
}

/// The header in the lean `BlockHeaders` row of the block `block_root`, which is
/// `root` or a block its state is built on, `None` when there is no such row.
///
/// The row has to hash to `block_root`. Every other row of the state is held to
/// this header, and a rebuilt state takes it whole, so one damaged in a field
/// none of them repeats would otherwise pass for the block's.
fn read_lean_header(
    view: &dyn StorageReadView,
    root: &H256,
    block_root: &H256,
) -> Result<Option<BlockHeader>, Error> {
    let Some(header) = view
        .read_with(
            Table::BlockHeaders,
            &block_root.to_ssz(),
            BlockHeader::from_ssz_bytes,
        )?
        .transpose()
        .map_err(|err| {
            let reason = format!("the header of {block_root} does not decode: {err:?}");
            corrupt_state(root, reason)
        })?
    else {
        return Ok(None);
    };
    let header_root = header.hash_tree_root();
    if header_root != *block_root {
        let reason = format!("the header stored for {block_root} hashes to {header_root}");
        return Err(corrupt_state(root, reason));
    }
    Ok(Some(header))
}

/// Holds a lean snapshot to the block it is stored under, whose `BlockHeaders`
/// row is `stored`: its `latest_block_header` has to be that header. `Err` says
/// what is wrong.
///
/// The one difference allowed is a zero `state_root` in a snapshot still at its
/// block's slot, which is how the state transition leaves a post-state until the
/// next slot fills the root in. That snapshot has to hash to the root the block
/// commits to, and the caller fills it in.
///
/// The snapshot can be past its block, since an anchor state can be advanced over
/// empty slots, but not before it. No block commits to a zero root.
fn lean_snapshot_matches_block_header(
    snapshot: &State,
    stored: &BlockHeader,
) -> Result<(), String> {
    let header = &snapshot.latest_block_header;
    let unfilled = header.state_root == H256::ZERO;
    let differs = if header.slot != stored.slot {
        Some("slot")
    } else if header.proposer_index != stored.proposer_index {
        Some("proposer_index")
    } else if header.parent_root != stored.parent_root {
        Some("parent_root")
    } else if header.body_root != stored.body_root {
        Some("body_root")
    } else if header.state_root != stored.state_root && !unfilled {
        Some("state_root")
    } else {
        None
    };
    let problem = if let Some(field) = differs {
        format!("has another block's header: its {field} differs")
    } else if stored.state_root == H256::ZERO {
        "is of a block that commits to no state".to_owned()
    } else {
        match snapshot.slot.cmp(&stored.slot) {
            Ordering::Less => format!("is before it, at slot {}", snapshot.slot),
            Ordering::Greater if unfilled => {
                format!("is past it, at slot {}, with no root for it", snapshot.slot)
            }
            Ordering::Equal if unfilled && snapshot.hash_tree_root() != stored.state_root => {
                "is not the state the block commits to".to_owned()
            }
            _ => return Ok(()),
        }
    };
    Err(format!(
        "the snapshot of the block at slot {} {problem}",
        stored.slot
    ))
}

/// [`Error::CorruptState`] for the state of `root`, from a decoder's reason.
fn corrupt_state(root: &H256, reason: String) -> Error {
    Error::CorruptState {
        root: *root,
        reason,
    }
}

/// Makes a state just decoded from storage share memory with a resident one.
///
/// A decoded state's tree-backed fields (see `BeaconState::rebase_on`) are
/// fresh allocations, so without this every cache miss would hold a full
/// private copy of the registry next to cached states it is nearly identical
/// to. The parent's state is the closest relative when it is resident;
/// otherwise the most recently used state still shares nearly all of the
/// registry. The rebased state is equal to the decoded one: only which
/// allocations back it change.
///
/// The cache lock is released before rebasing, which walks the whole registry.
fn rebase_onto_resident(cache: &StateCache, state: &mut BeaconState) {
    let parent = CacheKey::BlockState(state.latest_block_header().parent_root);
    let base = {
        let cache = cache.lock().unwrap();
        cache
            .peek(&parent)
            .or_else(|| cache.iter().next().map(|(_, state)| state))
            .cloned()
    };
    if let Some(base) = base {
        state.rebase_on(&base);
    }
}

/// Reconstructs a beacon state's raw *encoded* bytes (see
/// [`encode_state_value`]) by walking `StateDiffs` back to the nearest
/// `States` snapshot and folding deltas forward, byte domain only.
///
/// Every frame names its own base, and that is all this walk follows. A diff
/// written by [`plan_beacon_state_write`] names the snapshot of its interval, so
/// the walk is one hop and the fold applies exactly one delta. A diff written
/// parent-linked by an earlier build names its parent instead, and the same walk
/// still reaches the snapshot and folds the longer chain. That is why moving the
/// base from the parent to the snapshot needed no `DB_VERSION` bump, and why
/// this function must keep following `base_root` rather than assume one hop.
///
/// Mirrors [`reconstruct_state`]'s walk-then-replay shape for lean, but
/// cannot share its body: a beacon `StateDiffs` record is a
/// [`beacon_state_delta::frame`]d byte delta, not a [`StateDiff`], so the
/// base root read off each hop comes from
/// [`beacon_state_delta::unframe`] instead of a `StateDiff`'s own field.
///
/// Hands the encoded bytes to `consume` rather than returning a decoded
/// [`BeaconState`], so that a caller that only needs the bytes is never made to
/// pay for a decode it will not use.
/// [`Store::get_state`](crate::store::Store::get_state)'s beacon arm is the
/// one caller that decodes, and it does so exactly once, after every delta
/// has already been folded.
///
/// `consume` gets [`Cow::Borrowed`] when `root` is itself a snapshot: the
/// backend's own buffer, never copied. Otherwise the first delta reads the
/// borrowed snapshot as its base, and `consume` gets the folded result as
/// [`Cow::Owned`], so taking ownership costs no further copy either way
/// beyond the one a borrowed snapshot needs.
///
/// Both tables are keyed by block slot then root, so each hop looks up its
/// own slot from that root's `BlockHeaders` row.
///
/// `Ok(None)` when `root` is unknown, or the chain runs off the retained
/// window before reaching a snapshot: a missing `StateDiffs` record below
/// the pruned boundary (see
/// [`Store::prune_finalized_states`](crate::store::Store::prune_finalized_states)),
/// matching how the lean walk in [`reconstruct_state`] handles both cases. A
/// hop whose block row is absent ends the walk the same way.
///
/// `Err` when a read fails, when a delta does not unframe or does not apply to
/// its base, when the frames do not lead anywhere a writer would have taken
/// them ([`DeltaWalk`]), all three [`Error::CorruptState`], or when `consume`
/// fails.
pub(crate) fn reconstruct_beacon_state_bytes<T>(
    backend: &dyn StorageBackend,
    root: &H256,
    consume: impl FnOnce(Cow<'_, [u8]>) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    let view = backend.begin_read()?;
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut consume = Some(consume);
    let mut cursor = *root;
    let mut walk = DeltaWalk::default();
    loop {
        let Some(slot) = try_block_slot_in(view.as_ref(), Chain::Beacon, &cursor)? else {
            return Ok(None);
        };
        walk.reach(slot)
            .map_err(|reason| corrupt_state(root, reason))?;
        let key = encode_slot_root_key(slot, &cursor);
        // The walk ends at the first snapshot, so the deltas collected so
        // far are folded onto it while it is still borrowed.
        let folded = view.read_with(Table::States, &key, |snapshot| {
            let consume = consume.take().expect("the walk ends at its first snapshot");
            // `records` runs target -> snapshot child; reverse to snapshot
            // child -> target, the order the chain was written in, so
            // folding forward replays it correctly.
            records.reverse();
            fold_beacon_state_deltas(root, snapshot, &records, consume)
        })?;
        if let Some(folded) = folded {
            return folded.map(Some);
        }
        let Some(diff_bytes) = view.get(Table::StateDiffs, &key)? else {
            return Ok(None);
        };
        let (base_root, _, _, _) = beacon_state_delta::unframe(&diff_bytes)
            .map_err(|reason| corrupt_state(root, reason))?;
        cursor = base_root;
        records.push(diff_bytes);
    }
}

/// The blocks a walk down `StateDiffs` frames has reached, checked against
/// what every writer kept to: a delta's base is an earlier block's state, and
/// the first state of each [`ForkName::snapshot_interval`] is a snapshot, so
/// even a chain an older build linked parent by parent has fewer deltas than
/// an interval has slots. A frame corrupt at rest can name any base, itself
/// included, and a walk that trusted it would go round for ever, on the
/// reading thread, collecting the same deltas.
#[derive(Default)]
struct DeltaWalk {
    /// The slot of the last block reached.
    child_slot: Option<u64>,
    /// How many deltas lead from the first block reached to the last.
    hops: u64,
}

impl DeltaWalk {
    /// Records the walk reaching a block at `slot`. `Err` with the reason when
    /// no writer would have led it there.
    fn reach(&mut self, slot: u64) -> Result<(), String> {
        let Some(child_slot) = self.child_slot.replace(slot) else {
            return Ok(());
        };
        if slot >= child_slot {
            return Err(format!(
                "a state delta at slot {child_slot} is based on slot {slot}"
            ));
        }
        self.hops += 1;
        let interval = ForkName::Phase0.snapshot_interval();
        if self.hops > interval {
            return Err(format!(
                "more than {interval} state deltas in a row lead to no snapshot"
            ));
        }
        Ok(())
    }
}

/// The root of the snapshot that `root`'s state belongs to, found by following
/// `StateDiffs` frames' `base_root` until a root has no diff row.
///
/// On a beacon directory a state is written as a snapshot xor a diff (see
/// [`plan_beacon_state_write`]), so a root with no `StateDiffs` row is a
/// snapshot. `States` is deliberately not probed to decide that: on RocksDB a
/// hit there materializes the whole blob value, which is over a hundred
/// megabytes, just to answer yes.
///
/// A diff written by this version names the snapshot directly, so the walk is
/// one hop. Following `base_root` all the way, rather than taking one hop and
/// trusting it, is what keeps a directory whose diffs were written
/// parent-linked by an older build working: that chain ends at the snapshot
/// too, only after more hops.
///
/// `None` when a root on the way has no block row, which is how a root the
/// store never heard of looks, and `Err` where
/// [`reconstruct_beacon_state_bytes`] has one for the same frames. Takes the
/// caller's view because opening a second one while holding the first can
/// deadlock on a backend whose read lock is not reentrant.
pub(crate) fn nearest_snapshot_root(
    view: &dyn StorageReadView,
    root: &H256,
) -> Result<Option<H256>, Error> {
    let mut cursor = *root;
    let mut walk = DeltaWalk::default();
    loop {
        let Some(slot) = try_block_slot_in(view, Chain::Beacon, &cursor)? else {
            return Ok(None);
        };
        walk.reach(slot)
            .map_err(|reason| corrupt_state(root, reason))?;
        let key = encode_slot_root_key(slot, &cursor);
        let base = view.read_with(Table::StateDiffs, &key, |frame| {
            beacon_state_delta::unframe(frame).map(|(base_root, _, _, _)| base_root)
        })?;
        match base.transpose() {
            Ok(Some(base_root)) => cursor = base_root,
            Ok(None) => return Ok(Some(cursor)),
            Err(reason) => return Err(corrupt_state(root, reason)),
        }
    }
}

/// Applies `records` (snapshot child first) to a borrowed `snapshot` and
/// hands the result to `consume`: the snapshot itself when there is nothing
/// to apply, otherwise the owned output of the last delta. A delta that does
/// not apply is [`Error::CorruptState`] for `root`, the state being read.
fn fold_beacon_state_deltas<T>(
    root: &H256,
    snapshot: &[u8],
    records: &[Vec<u8>],
    consume: impl FnOnce(Cow<'_, [u8]>) -> Result<T, Error>,
) -> Result<T, Error> {
    let apply = |record: &[u8], base: &[u8]| {
        beacon_state_delta::unframe(record)
            .and_then(|(_, _, target_len, delta)| {
                let target_len = usize::try_from(target_len).unwrap_or(usize::MAX);
                beacon_state_delta::try_decode(delta, base, target_len)
            })
            .map_err(|reason| corrupt_state(root, reason))
    };
    let mut records = records.iter();
    let Some(first) = records.next() else {
        return consume(Cow::Borrowed(snapshot));
    };
    let mut bytes = apply(first, snapshot)?;
    for record in records {
        bytes = apply(record, &bytes)?;
    }
    consume(Cow::Owned(bytes))
}

/// Reconstruct a state from diffs and the nearest ancestor snapshot.
///
/// Walks `base_root` pointers back until a snapshot is found, reading each
/// block's header on the way, and delegates the assembly to
/// [`state_diff::reconstruct`](crate::state_diff::reconstruct). Only the
/// target's diff and header are kept whole: of every diff before it the rebuild
/// needs the slot and base root alone, so the walk holds those and never a
/// second set of justification fields.
///
/// Lean directories only: the `BlockHeaders` read below assumes a bare
/// [`BlockHeader`], which is what a lean directory stores there. A beacon
/// directory tags that table with a fork selector ahead of a
/// `SignedBeaconBlock`, so calling this on one would fail decoding the wrong
/// shape rather than refuse explicitly.
/// Nothing does today: [`read_state`]'s `Chain::Lean` arm is this function's
/// only caller, so that invariant is enforced by having exactly one caller
/// rather than by a runtime check, unlike
/// [`Store::get_block_header`](crate::store::Store::get_block_header)'s
/// `lean_only` guard.
///
/// Returns `Ok(None)` when the root is unknown or the diff chain is broken,
/// and `Err` when a read fails, when a header, snapshot or diff on the way
/// does not decode, or when the rows do not add up to a state
/// ([`Error::CorruptState`]):
///
/// - A header that is not the one its block's root names (see
///   [`read_lean_header`]).
/// - A diff at another slot than its block's header, or with a `base_root` other
///   than the block's parent. The header is what the diff was written from, so a
///   link to any other block, an older ancestor included, would rebuild a state
///   the chain never had.
/// - A diff of a block whose header has a zero `state_root`. No block with a
///   state commits to one.
/// - A snapshot that is another block's (see
///   [`lean_snapshot_matches_block_header`]), or, under a diff, one past its
///   block's slot: a diff is taken from its parent's post-state.
/// - A block that is not older than the one built on it. Links between headers
///   that hash to their roots form no cycle, but nothing else about them makes
///   their slots go down.
/// - A block more than [`HISTORICAL_ROOTS_LIMIT`] slots before the target. A
///   state's history has an entry for each of those slots, so no such chain
///   rebuilds, and stopping there bounds the walk. The writer keeps a chain
///   inside one [`ForkName::snapshot_interval`], far below that.
pub(crate) fn reconstruct_state(
    backend: &dyn StorageBackend,
    root: &H256,
) -> Result<Option<State>, Error> {
    let corrupt = |reason: String| corrupt_state(root, reason);
    let view = backend.begin_read()?;
    // The target's own diff and header, from the walk's first hop.
    let mut target: Option<(StateDiff, BlockHeader)> = None;
    // The diffs before the target's, latest first.
    let mut hops: Vec<HistoryHop> = Vec::new();
    let mut cursor = *root;
    let mut first_slot = None;
    let mut child_slot = None;
    let snapshot = loop {
        let Some(header) = read_lean_header(view.as_ref(), root, &cursor)? else {
            return Ok(None);
        };
        let slot = header.slot;
        if let Some(child_slot) = child_slot.filter(|child_slot| slot >= *child_slot) {
            let reason = format!("a state diff at slot {child_slot} is based on slot {slot}");
            return Err(corrupt(reason));
        }
        child_slot = Some(slot);
        let target_slot = *first_slot.get_or_insert(slot);
        let span = target_slot.checked_sub(slot);
        if span.is_none_or(|span| span > HISTORICAL_ROOTS_LIMIT as u64) {
            let reason = format!(
                "state diffs from slot {slot} to {target_slot} take the history past its limit"
            );
            return Err(corrupt(reason));
        }

        let key = encode_slot_root_key(slot, &cursor);
        if let Some(mut snapshot) = view
            .read_with(Table::States, &key, decode_lean_state_value)?
            .transpose()
            .map_err(corrupt)?
        {
            lean_snapshot_matches_block_header(&snapshot, &header).map_err(corrupt)?;
            // For a caller that gets the snapshot itself, as in `rebuild_state`.
            snapshot.latest_block_header.state_root = header.state_root;
            if target.is_some() && snapshot.slot != slot {
                let reason = format!(
                    "the snapshot of the block at slot {slot} is at slot {}",
                    snapshot.slot
                );
                return Err(corrupt(reason));
            }
            break snapshot;
        }
        let Some(diff) = view
            .read_with(Table::StateDiffs, &key, StateDiff::from_ssz_bytes)?
            .transpose()
            .map_err(|err| corrupt(format!("a state diff does not decode: {err:?}")))?
        else {
            return Ok(None);
        };
        if diff.slot != slot || diff.base_root != header.parent_root {
            let reason = format!(
                "the state diff of the block at slot {slot} over {} is at slot {} over {}",
                header.parent_root, diff.slot, diff.base_root
            );
            return Err(corrupt(reason));
        }
        // Asked only of a block that has a diff. The header of one still waiting
        // for its parent is a peer's word, and that block has no state, whatever
        // root it names: `None`, not a damaged row.
        if header.state_root == H256::ZERO {
            let reason =
                format!("the block at slot {slot} has a state diff and commits to no state");
            return Err(corrupt(reason));
        }
        cursor = diff.base_root;
        if target.is_none() {
            target = Some((diff, header));
        } else {
            hops.push(HistoryHop {
                slot,
                base_root: diff.base_root,
            });
        }
    };
    drop(view);

    // `root` is a snapshot itself: nothing to replay. The caller looks for one
    // first, but the writer can commit it between that read and this walk.
    let Some((target, latest_block_header)) = target else {
        return Ok(Some(snapshot));
    };

    // `hops` runs target -> snapshot child; reverse to snapshot child -> target.
    hops.reverse();

    // The stored state caches the real state_root in its header, so the row
    // read off `BlockHeaders` equals the state's own byte-for-byte.
    crate::state_diff::reconstruct(snapshot, target, &hops, latest_block_header)
        .map(Some)
        .map_err(corrupt)
}

/// Whether a state at `slot` crosses an `interval` snapshot boundary relative
/// to its parent.
///
/// `parent_slot` is `None` for the store's first-ever beacon state, which has
/// no parent block on record and is therefore always a snapshot: there is no
/// base to diff against.
///
/// Split out from the planning functions because the beacon arm has to know
/// the answer *before* deciding whether to fetch a snapshot's encoded bytes at
/// all: at an anchor it never diffs, and fetching a base it will not use would
/// turn an avoided read into a mandatory one on every anchor.
pub(crate) fn is_anchor(slot: u64, parent_slot: Option<u64>, interval: u64) -> bool {
    match parent_slot {
        Some(parent_slot) => slot / interval > parent_slot / interval,
        None => true,
    }
}

/// The bytes a lean post-state writes, given its parent state.
///
/// A lean state records a `StateDiffs` entry; a snapshot is added only
/// when the block crosses a [`ForkName::snapshot_interval`] boundary. Takes
/// the post-state by value because [`StateDiff::from_states`] consumes it, and
/// the parent by reference because the diff only reads it.
///
/// The one state with no diff is the first child of a parent past its own block,
/// as an anchor advanced over empty slots is. What the child appended to its
/// history starts at that block's slot, and a diff would measure it from the
/// parent state's, so the child is written as a snapshot alone.
pub(crate) fn plan_lean_state_write(state: State, parent: &State) -> StateWrite {
    if parent.slot != parent.latest_block_header.slot {
        return StateWrite {
            snapshot: Some(encode_state_value(&BeaconState::Lean(state))),
            diff: None,
            memoize_snapshot: false,
        };
    }
    let interval = ForkName::Lean.snapshot_interval();
    // Serialize before `state` is consumed by the diff below.
    let snapshot = is_anchor(state.slot, Some(parent.slot), interval)
        .then(|| encode_state_value(&BeaconState::Lean(state.clone())));
    let diff = StateDiff::from_states(parent, state)
        .expect("state transition produced a non-append historical_block_hashes")
        .to_ssz();
    StateWrite {
        snapshot,
        diff: Some(diff),
        memoize_snapshot: false,
    }
}

/// The bytes a beacon post-state writes.
///
/// `base` is `Some((snapshot_root, snapshot_encoded_bytes))` for a state that
/// diffs, and `None` for an anchor. The base is the nearest snapshot on the
/// state's branch, not its parent: a diff then carries every change since that
/// snapshot, and reading any state back is one snapshot plus one delta however
/// far into the interval it sits. The frame names the snapshot as its
/// `base_root`. Carrying the anchor decision in this argument rather than in a
/// separate flag is what keeps a caller from fetching a base it will not use;
/// see [`is_anchor`].
///
/// `slot` is passed rather than read off `state` because the caller has
/// already computed it for [`is_anchor`], and because
/// [`BeaconState::slot`] panics on the lean arm: a signature that cannot
/// reach that panic is worth more than one that merely never does.
pub(crate) fn plan_beacon_state_write(
    state: &BeaconState,
    slot: u64,
    base: Option<(H256, &[u8])>,
) -> StateWrite {
    let target = encode_state_value(state);
    match base {
        None => StateWrite {
            snapshot: Some(target),
            diff: None,
            memoize_snapshot: true,
        },
        Some((snapshot_root, base)) => {
            let delta = beacon_state_delta::encode(&target, base);
            // Deliberately not weakened to a plain `assert`: this repo's
            // release-fast profile keeps debug assertions on in tests while
            // stripping them from shipped binaries, so this round trip is
            // exercised on every test run without costing anything in
            // production.
            debug_assert_eq!(
                beacon_state_delta::decode(&delta, base, target.len()),
                target,
                "a beacon state delta must decode back to its target"
            );
            let target_len = target.len() as u64;
            let framed = beacon_state_delta::frame(snapshot_root, slot, target_len, &delta);
            StateWrite {
                snapshot: None,
                diff: Some(framed),
                memoize_snapshot: false,
            }
        }
    }
}

/// How many handed-off states may wait in the channel.
///
/// Two, so one import overlaps the previous write without letting the queue
/// become a memory sink: a mainnet `BeaconState` is large enough that an
/// unbounded queue would turn a slow disk into an out-of-memory kill. With a
/// full channel the send blocks, which is exactly what the write did before it
/// moved off the importer's thread, so this can only ever degrade to today and
/// never past it.
///
/// This bounds the channel, not every state alive at once: up to three are
/// live at a time in the worst case, two queued plus one the worker is
/// currently writing, and each of those three is also held by `PendingStates`
/// and the LRU.
pub(crate) const STATE_WRITE_QUEUE_CAPACITY: usize = 2;

/// One state handed to the writer.
pub(crate) struct StateWriteRequest {
    pub root: H256,
    pub state: Arc<BeaconState>,
    /// The Beacon API's `beacon_api/v1/state/` row for this state: its
    /// canonical root and location. Committed in the batch that writes the
    /// state, so the row never names a state that was not written. `None` on
    /// lean.
    pub api_state: Option<(H256, crate::beacon_api_index::StateLocation)>,
}

/// What travels down the writer's channel, served strictly in order.
enum Message {
    Write(StateWriteRequest),
    /// Answered once every message queued before it has been served; see
    /// [`StateWriterHandle::flush`].
    Flush(SyncSender<()>),
    /// Test-only: parks the thread until the paired sender sends or drops.
    #[cfg(test)]
    Pause(Receiver<()>),
}

/// The writer thread's own state.
///
/// Holds the individual `Arc`s it needs rather than a `Store`, which would be
/// a reference cycle through the [`StateWriterHandle`] that is supposed to
/// join it.
struct StateWriter {
    backend: Arc<dyn StorageBackend>,
    chain: Chain,
    cache: Arc<StateCache>,
    pending: Arc<PendingStates>,
    /// Shared with the `Store`'s own reads, so a parent read here joins a
    /// rebuild a reader already has under way rather than starting another.
    rebuilds: Arc<StateRebuilds>,
    /// Root and [`encode_state_value`] bytes of the snapshot the newest beacon
    /// diffs are taken against, so a diff does not re-read a snapshot of over a
    /// hundred megabytes on every import.
    ///
    /// Set whenever this thread writes a beacon snapshot, and when it has to
    /// load one from the backend (after a restart, or a fork off an older
    /// interval). Thread-local and a plain `Option`, not a shared `Mutex`:
    /// requests are drained in order by this one thread.
    snapshot_memo: Option<(H256, Vec<u8>)>,
    /// The last beacon state this thread wrote and the snapshot root it
    /// belongs to (itself when it was a snapshot).
    ///
    /// Requests are drained in order, so the parent of the state being written
    /// is almost always this one, which answers "which snapshot does my parent
    /// belong to" without a read.
    last_base: Option<(H256, H256)>,
}

impl StateWriter {
    fn run(mut self, rx: Receiver<Message>) {
        for message in rx {
            match message {
                Message::Write(request) => {
                    self.write(&request);
                    // Only now, after the commit returned: until this line both
                    // the buffer and the backend can answer for this root, and
                    // after it the backend alone can. There is no instant where
                    // neither does.
                    self.pending.remove(&request.root);
                    crate::metrics::dec_state_write_queue_depth();
                }
                // The flusher may have given up waiting; nothing to do then.
                Message::Flush(done) => drop(done.send(())),
                #[cfg(test)]
                Message::Pause(resume) => drop(resume.recv()),
            }
        }
    }

    fn write(&mut self, request: &StateWriteRequest) {
        let _timing = crate::metrics::time_state_write();
        let root = request.root;
        let write = match &*request.state {
            BeaconState::Lean(lean) => {
                let parent_root = lean.latest_block_header.parent_root;
                let parent = read_state(
                    self.backend.as_ref(),
                    self.chain,
                    &self.cache,
                    &self.pending,
                    &self.rebuilds,
                    &parent_root,
                    Caching::Cache,
                )
                .expect("read parent state")
                .expect("parent state must exist to diff against");
                plan_lean_state_write(lean.clone(), parent.expect_lean())
            }
            beacon_state @ (BeaconState::Phase0(_)
            | BeaconState::Altair(_)
            | BeaconState::Bellatrix(_)
            | BeaconState::Capella(_)
            | BeaconState::Deneb(_)
            | BeaconState::Electra(_)
            | BeaconState::Fulu(_)
            | BeaconState::Gloas(_)
            | BeaconState::Heze(_)) => {
                let slot = beacon_state.slot();
                let parent_root = beacon_state.latest_block_header().parent_root;
                let interval = beacon_state.fork_name().snapshot_interval();
                // A state whose base cannot be told, a row of its parent's being
                // corrupt, is written whole: that needs nothing of the parent.
                let snapshot_root = self
                    .diff_base(slot, parent_root, interval)
                    .inspect_err(|err| {
                        error!(
                            slot,
                            parent_root = %ShortRoot(&parent_root.0),
                            %err,
                            "Writing a state as a snapshot: its parent's stored rows do not read"
                        );
                    })
                    .unwrap_or_default();
                let base = snapshot_root.map(|root| {
                    let (memo_root, bytes) = self
                        .snapshot_memo
                        .as_ref()
                        .expect("load_snapshot_base fills the memo");
                    debug_assert_eq!(*memo_root, root);
                    (root, bytes.as_slice())
                });
                plan_beacon_state_write(beacon_state, slot, base)
            }
        };

        debug_assert!(
            write.snapshot.is_some() || write.diff.is_some(),
            "a state write that persists nothing would silently drop the state"
        );
        // Keyed by the slot of the block the state belongs to, which is what a
        // reader holding only a root recovers from `BlockHeaders`. Not
        // `state.slot()`: a beacon anchor state can be advanced past its block.
        let block_slot = match &*request.state {
            BeaconState::Lean(lean) => lean.latest_block_header.slot,
            beacon_state @ (BeaconState::Phase0(_)
            | BeaconState::Altair(_)
            | BeaconState::Bellatrix(_)
            | BeaconState::Capella(_)
            | BeaconState::Deneb(_)
            | BeaconState::Electra(_)
            | BeaconState::Fulu(_)
            | BeaconState::Gloas(_)
            | BeaconState::Heze(_)) => beacon_state.latest_block_header().slot,
        };
        let key = encode_slot_root_key(block_slot, &root);
        let mut batch = self.backend.begin_write().expect("write batch");
        if let Some(diff) = write.diff {
            batch
                .put_batch(Table::StateDiffs, vec![(key.clone(), diff)])
                .expect("put state diff");
        }
        // A snapshot the memo keeps is put from a borrow, so the same buffer
        // can then move into the memo; any other value is handed over.
        debug_assert!(
            !write.memoize_snapshot || write.snapshot.is_some(),
            "a memoized snapshot needs a snapshot, or the memo is left stale"
        );
        let memo = match write.snapshot {
            Some(snapshot) if write.memoize_snapshot => {
                batch
                    .put(Table::States, &key, &snapshot)
                    .expect("put state snapshot");
                Some(snapshot)
            }
            Some(snapshot) => {
                batch
                    .put_batch(Table::States, vec![(key, snapshot)])
                    .expect("put state snapshot");
                None
            }
            None => None,
        };
        if let Some((state_root, location)) = &request.api_state {
            let entry = crate::beacon_api_index::state_entry(state_root, location);
            batch
                .put_batch(Table::Metadata, vec![entry])
                .expect("put beacon api state location");
        }
        batch.commit().expect("commit");

        if matches!(&*request.state, BeaconState::Lean(_)) {
            return;
        }
        match memo {
            // A snapshot is its own base, and the next diffs are taken against it.
            Some(encoded) => {
                self.snapshot_memo = Some((root, encoded));
                self.last_base = Some((root, root));
            }
            None => {
                let (snapshot_root, _) = self
                    .snapshot_memo
                    .as_ref()
                    .expect("a beacon diff is planned against the memoized snapshot");
                self.last_base = Some((root, *snapshot_root));
            }
        }
    }

    /// The root of the snapshot the state at `slot` over `parent_root` is
    /// diffed against, with `snapshot_memo` holding it; `None` when the state
    /// is a snapshot itself ([`is_anchor`]). `Err` when the parent's block row
    /// or deltas do not say.
    fn diff_base(
        &mut self,
        slot: u64,
        parent_root: H256,
        interval: u64,
    ) -> Result<Option<H256>, Error> {
        let parent_slot = try_block_slot(self.backend.as_ref(), Chain::Beacon, &parent_root)?;
        if is_anchor(slot, parent_slot, interval) {
            return Ok(None);
        }
        self.load_snapshot_base(parent_root).map(Some)
    }

    /// Makes `snapshot_memo` hold the snapshot that `parent_root`'s state
    /// belongs to, and returns that snapshot's root.
    ///
    /// The common case is free: `last_base` names the snapshot of the state
    /// this thread wrote last, which is almost always the parent, and the memo
    /// holds that snapshot's bytes. A miss (a restart, or a fork off an older
    /// block) resolves the snapshot with [`nearest_snapshot_root`] and, if the
    /// memo is for another snapshot, reads its `States` row and replaces the
    /// memo. `Err` when the parent's deltas do not lead to a snapshot, or lead
    /// to a block with no `States` row. Only a corrupt delta or a lost row does
    /// that: a state's snapshot is committed before the state itself, since this
    /// thread is the only writer and drains requests in order.
    fn load_snapshot_base(&mut self, parent_root: H256) -> Result<H256, Error> {
        let snapshot_root = match self.last_base {
            Some((last_root, snapshot_root)) if last_root == parent_root => snapshot_root,
            _ => {
                let view = self.backend.begin_read().expect("read view");
                let reached = nearest_snapshot_root(view.as_ref(), &parent_root)?;
                reached.ok_or_else(|| {
                    let reason = "its deltas name a block with no row".to_owned();
                    corrupt_state(&parent_root, reason)
                })?
            }
        };
        if self
            .snapshot_memo
            .as_ref()
            .is_some_and(|(root, _)| *root == snapshot_root)
        {
            return Ok(snapshot_root);
        }
        let view = self.backend.begin_read().expect("read view");
        let snapshot = match try_block_slot_in(view.as_ref(), Chain::Beacon, &snapshot_root)? {
            Some(slot) => {
                let key = encode_slot_root_key(slot, &snapshot_root);
                view.read_with(Table::States, &key, <[u8]>::to_vec)?
            }
            None => None,
        };
        let bytes = snapshot.ok_or_else(|| {
            let reason = "its deltas lead to a block with no snapshot".to_owned();
            corrupt_state(&parent_root, reason)
        })?;
        self.snapshot_memo = Some((snapshot_root, bytes));
        Ok(snapshot_root)
    }
}

/// Owns the writer thread and joins it on drop.
///
/// Lives behind an `Arc` inside [`Store`](crate::store::Store), which is
/// `Clone`: a `Drop` on `Store` itself would fire on every clone, so the join
/// hangs off this instead and runs once, when the last clone releases it.
///
/// # Blocking
///
/// Dropping the last `Store` clone joins the writer, which blocks the
/// dropping thread until the queue drains and the in-flight write commits.
/// A drop on an async executor's worker thread (e.g. replacing a `Store`
/// behind a `tokio::sync::RwLock`) therefore blocks that worker for the same
/// span, not just the caller.
pub(crate) struct StateWriterHandle {
    /// `Option` so [`Drop`] can take it. Dropping the sender is what ends the
    /// thread's `recv` loop, and it has to happen before the join or the join
    /// waits forever.
    tx: Option<SyncSender<Message>>,
    join: Option<JoinHandle<()>>,
}

impl StateWriterHandle {
    pub(crate) fn spawn(
        backend: Arc<dyn StorageBackend>,
        chain: Chain,
        cache: Arc<StateCache>,
        pending: Arc<PendingStates>,
        rebuilds: Arc<StateRebuilds>,
    ) -> Self {
        let (tx, rx) = sync_channel(STATE_WRITE_QUEUE_CAPACITY);
        let writer = StateWriter {
            backend,
            chain,
            cache,
            pending,
            rebuilds,
            snapshot_memo: None,
            last_base: None,
        };
        let join = std::thread::Builder::new()
            .name("state-writer".into())
            .spawn(move || writer.run(rx))
            .expect("spawn the state writer thread");
        Self {
            tx: Some(tx),
            join: Some(join),
        }
    }

    /// Hands a state to the writer, blocking while the queue is full.
    ///
    /// Returns the instants just before and just after the blocking `send`,
    /// so a caller can report the hand-off wait apart from the work around
    /// it. The span is near zero unless the queue was full.
    ///
    /// # Panics
    ///
    /// If the writer thread is gone, which only happens after it panicked. Its
    /// own panic message is already on the default hook; this is the importer
    /// learning about it, one state later.
    pub(crate) fn send(&self, request: StateWriteRequest) -> (Instant, Instant) {
        let start = Instant::now();
        self.send_message(Message::Write(request));
        (start, Instant::now())
    }

    /// Blocks until every state handed off before this call has committed.
    ///
    /// The marker queues behind those writes like any other message, so this
    /// waits for at most a full queue plus the write in flight, the same bound
    /// a blocked [`send`](Self::send) already has. The writer never waits on a
    /// caller, so this cannot deadlock.
    ///
    /// # Panics
    ///
    /// If the writer thread is gone or dies before reaching the marker, for
    /// the same reason [`send`](Self::send) does.
    pub(crate) fn flush(&self) {
        let (done_tx, done_rx) = sync_channel(1);
        self.send_message(Message::Flush(done_tx));
        done_rx
            .recv()
            .expect("the state writer thread died; see the logged panic above");
    }

    /// Test-only: parks the writer once it reaches this point in the queue,
    /// until the returned sender sends or is dropped.
    #[cfg(test)]
    pub(crate) fn pause(&self) -> SyncSender<()> {
        let (resume_tx, resume_rx) = sync_channel(1);
        self.send_message(Message::Pause(resume_rx));
        resume_tx
    }

    fn send_message(&self, message: Message) {
        self.tx
            .as_ref()
            .expect("the sender is taken only in Drop")
            .send(message)
            .expect("the state writer thread died; see the logged panic above");
    }
}

impl Drop for StateWriterHandle {
    fn drop(&mut self) {
        // Ends the thread's `recv` loop. Must precede the join.
        drop(self.tx.take());
        let Some(join) = self.join.take() else {
            return;
        };
        if join.join().is_err() {
            error!("the state writer thread panicked; queued state writes were lost");
            // Panicking during an unwind aborts the process, so the writer's
            // panic is re-raised here only when this drop is not itself
            // unwinding. Either way the thread's own panic message already
            // reached the default hook and the line above.
            assert!(
                std::thread::panicking(),
                "the state writer thread panicked; see the logged panic above"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ethlambda_types::block::BlockHeader;
    use ethlambda_types::state::{PUBLIC_KEY_SIZE, Validator};

    fn base_state() -> State {
        let validators = vec![Validator {
            attestation_pubkey: [7u8; PUBLIC_KEY_SIZE],
            proposal_pubkey: [9u8; PUBLIC_KEY_SIZE],
            index: 0,
        }];
        State::from_genesis(1_000, validators)
    }

    /// An edit that makes a sound state another one.
    type Change = fn(&mut State);

    /// `state`, at its block's own slot, with that block's `state_root` filled in,
    /// as every post-state is stored.
    fn with_root(mut state: State) -> State {
        state.latest_block_header.state_root = H256::ZERO;
        state.latest_block_header.state_root = state.hash_tree_root();
        state
    }

    /// A valid direct child of `parent` at `slot`, shaped the way an imported
    /// block's post-state is: the parent's block root appended to
    /// `historical_block_hashes`, zero-filled for any skipped slots, and
    /// `latest_block_header` set to this block's own header.
    fn child_state(parent: &State, slot: u64) -> State {
        let parent_root = parent.latest_block_header.hash_tree_root();
        let empty_slots = (slot - parent.slot - 1) as usize;

        let mut hbh = parent.historical_block_hashes.to_vec();
        hbh.push(parent_root);
        hbh.extend(std::iter::repeat_n(H256::ZERO, empty_slots));

        let mut child = parent.clone();
        child.slot = slot;
        child.historical_block_hashes = hbh.try_into().expect("within limit");
        child.latest_block_header = BlockHeader {
            slot,
            proposer_index: 0,
            parent_root,
            state_root: H256::ZERO,
            body_root: H256::ZERO,
        };
        with_root(child)
    }

    #[test]
    fn a_first_state_with_no_parent_is_always_an_anchor() {
        assert!(is_anchor(5, None, 1_024));
        assert!(is_anchor(0, None, 1_024));
    }

    #[test]
    fn an_anchor_is_a_crossing_of_the_interval_boundary() {
        assert!(is_anchor(1_024, Some(1_023), 1_024));
        assert!(!is_anchor(1_023, Some(1_022), 1_024));
        assert!(!is_anchor(1_025, Some(1_024), 1_024));
        assert!(
            is_anchor(3_072, Some(1_000), 1_024),
            "a jump across several intervals is still one anchor"
        );
    }

    #[test]
    fn a_lean_plan_writes_a_diff_and_snapshots_only_at_an_anchor() {
        let interval = ForkName::Lean.snapshot_interval();

        let mut parent = base_state();
        parent.slot = interval - 1;
        parent.latest_block_header.slot = interval - 1;

        let crossing = child_state(&parent, interval);
        let expected = encode_state_value(&BeaconState::Lean(crossing.clone()));
        let plan = plan_lean_state_write(crossing, &parent);
        assert!(plan.diff.is_some(), "an anchor records a diff too");
        assert_eq!(
            plan.snapshot.as_deref(),
            Some(expected.as_slice()),
            "the snapshot holds the anchored state's own bytes, not its parent's"
        );
        assert!(!plan.memoize_snapshot, "the lean arm keeps no encoded memo");

        let mut inside = base_state();
        inside.slot = interval;
        inside.latest_block_header.slot = interval;
        let non_crossing = child_state(&inside, interval + 1);
        let plan = plan_lean_state_write(non_crossing, &inside);
        assert!(plan.diff.is_some());
        assert!(
            plan.snapshot.is_none(),
            "staying inside the interval does not"
        );
    }

    #[test]
    fn a_beacon_plan_with_no_base_writes_a_snapshot_carrying_the_memo() {
        let state = BeaconState::Lean(base_state());
        let slot = state.expect_lean().slot;
        let plan = plan_beacon_state_write(&state, slot, None);
        assert!(
            plan.snapshot.is_some(),
            "no base means nothing to diff against"
        );
        assert!(plan.diff.is_none());
        assert!(
            plan.memoize_snapshot,
            "the snapshotted bytes become the memo"
        );
    }

    fn put_row(backend: &dyn StorageBackend, table: Table, key: Vec<u8>, value: Vec<u8>) {
        let mut batch = backend.begin_write().expect("write batch");
        batch.put_batch(table, vec![(key, value)]).expect("put row");
        batch.commit().expect("commit");
    }

    /// Stores `header` as its block's, and returns that block's root.
    fn put_header(backend: &dyn StorageBackend, header: &BlockHeader) -> H256 {
        let root = header.hash_tree_root();
        put_row(backend, Table::BlockHeaders, root.to_ssz(), header.to_ssz());
        root
    }

    /// Stores `state` as it is for a snapshot of the block of `header`.
    fn put_snapshot(backend: &dyn StorageBackend, header: &BlockHeader, state: &State) {
        let key = encode_slot_root_key(header.slot, &header.hash_tree_root());
        let value = encode_state_value(&BeaconState::Lean(state.clone()));
        put_row(backend, Table::States, key, value);
    }

    /// What `root`'s state reads as from `backend` alone, with nothing cached.
    fn cold_read(
        backend: &dyn StorageBackend,
        root: &H256,
    ) -> Result<Option<Arc<BeaconState>>, Error> {
        rebuild_state(backend, Chain::Lean, &state_cache(), root, Caching::Cache)
    }

    /// Stores `state`'s header and has a writer write `state`, its cache empty so
    /// that it reads the parent from `backend`. Returns the block's root once the
    /// write is down.
    fn write_over_a_cold_parent(
        backend: &Arc<crate::backend::InMemoryBackend>,
        state: &State,
    ) -> H256 {
        let root = put_header(backend.as_ref(), &state.latest_block_header);
        let writer = StateWriterHandle::spawn(
            backend.clone(),
            Chain::Lean,
            Arc::new(state_cache()),
            Arc::default(),
            Arc::default(),
        );
        writer.send(StateWriteRequest {
            root,
            state: Arc::new(BeaconState::Lean(state.clone())),
            api_state: None,
        });
        writer.flush();
        root
    }

    /// What a walk answers for a block at `slot` built on a block at slot 1 that
    /// has a header and no state: neither a snapshot nor a diff.
    fn rebuilt_over_a_block_with_no_state(slot: u64) -> Result<Option<State>, Error> {
        let parent = child_state(&base_state(), 1);
        let child = child_state(&parent, 2);
        let mut header = child.latest_block_header.clone();
        let mut diff = StateDiff::from_states(&parent, child).expect("diff");
        header.slot = slot;
        diff.slot = slot;

        let backend = crate::backend::InMemoryBackend::new();
        put_header(&backend, &parent.latest_block_header);
        let root = put_header(&backend, &header);
        let key = encode_slot_root_key(slot, &root);
        put_row(&backend, Table::StateDiffs, key, diff.to_ssz());
        reconstruct_state(&backend, &root)
    }

    /// A walk ends at the first block too far back for the target's history to
    /// reach, before it looks for that block's state: this one has none, which a
    /// walk that went on would answer `None` for, as it does one slot closer.
    #[test]
    fn a_lean_walk_ends_at_the_history_limit() {
        let limit = HISTORICAL_ROOTS_LIMIT as u64;
        assert!(matches!(
            rebuilt_over_a_block_with_no_state(limit + 1),
            Ok(None)
        ));
        for slot in [limit + 2, u64::MAX] {
            assert!(
                matches!(
                    rebuilt_over_a_block_with_no_state(slot),
                    Err(Error::CorruptState { .. })
                ),
                "a target at slot {slot} over a block at slot 1"
            );
        }
    }

    /// And at one that is not older than the block built on it, though both
    /// headers hash to their roots: rows that say so are damaged, not pruned.
    #[test]
    fn a_lean_walk_ends_at_a_block_that_is_not_older() {
        assert!(matches!(rebuilt_over_a_block_with_no_state(2), Ok(None)));
        for slot in [1, 0] {
            assert!(
                matches!(
                    rebuilt_over_a_block_with_no_state(slot),
                    Err(Error::CorruptState { .. })
                ),
                "a target at slot {slot} over a block at slot 1"
            );
        }
    }

    /// What the walk ends on has to fit its block like every diff before it: a
    /// snapshot at another slot than its header's would give a history of the
    /// wrong length, and a header that does not decode is a damaged row, not a
    /// failed read that is worth trying again.
    #[test]
    fn a_lean_walk_refuses_a_base_that_does_not_fit_its_block() {
        let base = child_state(&base_state(), 3);
        let child = child_state(&base, 6);
        let diff = StateDiff::from_states(&base, child.clone()).expect("diff");
        let backend = crate::backend::InMemoryBackend::new();
        let base_root = put_header(&backend, &base.latest_block_header);
        let root = put_header(&backend, &child.latest_block_header);
        let key = encode_slot_root_key(6, &root);
        put_row(&backend, Table::StateDiffs, key, diff.to_ssz());
        let put_base_at = |slot: u64| {
            let mut snapshot = base.clone();
            snapshot.slot = slot;
            put_snapshot(&backend, &base.latest_block_header, &snapshot);
        };
        let rebuilt = || reconstruct_state(&backend, &root);

        put_base_at(3);
        assert_eq!(rebuilt().expect("no error"), Some(child));

        for slot in [2, 4] {
            put_base_at(slot);
            assert!(
                matches!(rebuilt(), Err(Error::CorruptState { .. })),
                "a snapshot at slot {slot} for a block at slot 3"
            );
        }
        // With no diff over it, a state advanced past its block is still its
        // block's.
        let advanced = reconstruct_state(&backend, &base_root).expect("no error");
        assert_eq!(advanced.map(|state| state.slot), Some(4));

        put_base_at(3);
        let key = base_root.to_ssz();
        put_row(&backend, Table::BlockHeaders, key, vec![0xff]);
        assert!(matches!(rebuilt(), Err(Error::CorruptState { .. })));
    }

    /// A base at its block's slot is still another block's when its header is: the
    /// state of the block at slot 3 advanced to slot 4, stored as that of the
    /// block at slot 4, has the slot a diff over that block asks for and a
    /// history that block's state never had.
    #[test]
    fn a_lean_walk_refuses_a_base_with_another_blocks_header() {
        let older = child_state(&base_state(), 3);
        let base = child_state(&older, 4);
        let child = child_state(&base, 5);
        let diff = StateDiff::from_states(&base, child.clone()).expect("diff");
        let backend = crate::backend::InMemoryBackend::new();
        put_header(&backend, &base.latest_block_header);
        let root = put_header(&backend, &child.latest_block_header);
        let key = encode_slot_root_key(5, &root);
        put_row(&backend, Table::StateDiffs, key, diff.to_ssz());
        let rebuilt_over = |snapshot: &State| {
            put_snapshot(&backend, &base.latest_block_header, snapshot);
            reconstruct_state(&backend, &root)
        };

        assert_eq!(rebuilt_over(&base).expect("no error"), Some(child));

        let mut advanced = older;
        advanced.slot = 4;
        assert!(matches!(
            rebuilt_over(&advanced),
            Err(Error::CorruptState { .. })
        ));
    }

    /// Any field of the header tells two blocks apart, at the block's slot and past
    /// it, and nothing is a block's state before its slot. A `state_root` left
    /// zero is no difference at the block's slot, in the state the block commits
    /// to and in no other. Past it the state transition has filled the root in.
    #[test]
    fn a_lean_snapshot_is_held_to_every_field_of_its_blocks_header() {
        let mut state = base_state();
        state.slot = 4;
        state.latest_block_header = BlockHeader {
            slot: 4,
            proposer_index: 1,
            parent_root: H256([2u8; 32]),
            state_root: H256::ZERO,
            body_root: H256([4u8; 32]),
        };
        let state = with_root(state);
        let stored = state.latest_block_header.clone();
        let check = |slot: u64, change: Change| {
            let mut snapshot = state.clone();
            snapshot.slot = slot;
            change(&mut snapshot);
            lean_snapshot_matches_block_header(&snapshot, &stored)
        };
        let other_block: [Change; 5] = [
            |state| state.latest_block_header.slot = 5,
            |state| state.latest_block_header.proposer_index = 0,
            |state| state.latest_block_header.parent_root = H256::ZERO,
            |state| state.latest_block_header.body_root = H256::ZERO,
            |state| state.latest_block_header.state_root = H256([9u8; 32]),
        ];
        let unfilled: Change = |state| state.latest_block_header.state_root = H256::ZERO;
        for slot in [3, 4, 5] {
            assert_eq!(check(slot, |_| {}).is_ok(), slot >= 4, "slot {slot}");
            assert_eq!(check(slot, unfilled).is_ok(), slot == 4, "slot {slot}");
            for (field, change) in other_block.into_iter().enumerate() {
                assert!(check(slot, change).is_err(), "field {field} at slot {slot}");
            }
        }
        let another_state = check(4, |state| {
            state.latest_block_header.state_root = H256::ZERO;
            state.latest_justified.slot = 1;
        });
        assert!(another_state.is_err());

        // A block that commits to no state has none.
        let rootless = BlockHeader {
            state_root: H256::ZERO,
            ..stored.clone()
        };
        for change in [unfilled, |_| {}] {
            let mut snapshot = state.clone();
            change(&mut snapshot);
            assert!(lean_snapshot_matches_block_header(&snapshot, &rootless).is_err());
        }
    }

    /// A snapshot stored with no `state_root` in its header reads back with the
    /// one its block has, which is what lets a child be written on it: the
    /// child's diff is based on the root that header hashes to, and the writer
    /// panics on a history that names another.
    #[test]
    fn a_child_is_written_over_a_snapshot_stored_with_no_root_in_its_header() {
        let base = child_state(&base_state(), 3);
        let child = child_state(&base, 5);
        let mut unfilled = base.clone();
        unfilled.latest_block_header.state_root = H256::ZERO;
        assert!(StateDiff::from_states(&unfilled, child.clone()).is_err());

        let backend = Arc::new(crate::backend::InMemoryBackend::new());
        let base_root = put_header(backend.as_ref(), &base.latest_block_header);
        put_snapshot(backend.as_ref(), &base.latest_block_header, &unfilled);
        let read = |root: &H256| {
            cold_read(backend.as_ref(), root)
                .expect("no error")
                .expect("a state")
        };
        assert_eq!(read(&base_root).expect_lean(), &base);
        let walked = reconstruct_state(backend.as_ref(), &base_root);
        assert_eq!(walked.expect("no error").as_ref(), Some(&base));

        let child_root = write_over_a_cold_parent(&backend, &child);
        assert_eq!(read(&child_root).expect_lean(), &child);
    }

    /// The first child of a state advanced past its block appends its history from
    /// that block's slot, not from the state's, so no diff over the state holds
    /// it: it is written as a snapshot alone, which the next block's diff is then
    /// based on.
    #[test]
    fn the_first_child_of_an_advanced_snapshot_is_written_as_a_snapshot() {
        let base = child_state(&base_state(), 3);
        let mut advanced = base.clone();
        advanced.slot = 4;
        let child = child_state(&base, 6);
        let grandchild = child_state(&child, 7);
        assert!(StateDiff::from_states(&advanced, child.clone()).is_err());

        let backend = Arc::new(crate::backend::InMemoryBackend::new());
        let base_root = put_header(backend.as_ref(), &base.latest_block_header);
        put_snapshot(backend.as_ref(), &base.latest_block_header, &advanced);
        let read = |root: &H256| {
            cold_read(backend.as_ref(), root)
                .expect("no error")
                .expect("a state")
        };
        assert_eq!(read(&base_root).expect_lean(), &advanced);

        for (state, snapshot) in [(&child, true), (&grandchild, false)] {
            let root = write_over_a_cold_parent(&backend, state);
            let key = encode_slot_root_key(state.slot, &root);
            let view = backend.begin_read().expect("read view");
            for (table, written) in [(Table::States, snapshot), (Table::StateDiffs, !snapshot)] {
                assert_eq!(
                    view.contains(table, &key).expect("read"),
                    written,
                    "{table:?} at slot {}",
                    state.slot
                );
            }
            drop(view);
            assert_eq!(read(&root).expect_lean(), state);
        }
    }

    /// A snapshot its block cannot have, read with no diff over it, is an error on
    /// either path to it, and nothing is cached for the next read to find.
    #[test]
    fn a_lean_snapshot_its_block_cannot_have_is_refused_before_it_is_cached() {
        let state = child_state(&base_state(), 3);
        let header = &state.latest_block_header;
        let backend = crate::backend::InMemoryBackend::new();
        let root = put_header(&backend, header);
        let cache = state_cache();
        let read = |change: Change| {
            let mut snapshot = state.clone();
            change(&mut snapshot);
            put_snapshot(&backend, header, &snapshot);
            let walked = reconstruct_state(&backend, &root);
            let read = rebuild_state(&backend, Chain::Lean, &cache, &root, Caching::Cache);
            assert_eq!(read.is_ok(), walked.is_ok());
            read
        };

        let impossible: [(&str, Change); 4] = [
            ("before its block", |state| state.slot = 2),
            ("before its block, with no root", |state| {
                state.slot = 2;
                state.latest_block_header.state_root = H256::ZERO;
            }),
            ("past its block, with no root", |state| {
                state.slot = 4;
                state.latest_block_header.state_root = H256::ZERO;
            }),
            ("another state, with no root", |state| {
                state.latest_justified.slot = 1;
                state.latest_block_header.state_root = H256::ZERO;
            }),
        ];
        for (what, change) in impossible {
            let refused = matches!(read(change), Err(Error::CorruptState { .. }));
            assert!(refused, "a snapshot {what}");
            assert_eq!(cache.lock().unwrap().len(), 0, "a snapshot {what}");
        }
        // The same block's own state is read and cached.
        assert!(matches!(read(|_| {}), Ok(Some(_))));
        assert_eq!(cache.lock().unwrap().len(), 1);
    }

    /// A header row that hashes to another root than the one it is kept under is
    /// not that block's, whether its state is a snapshot read directly, the
    /// target of a walk or the base of one. No diff repeats the header's
    /// `body_root`, so nothing but the hash tells that one was changed.
    #[test]
    fn a_lean_header_that_does_not_hash_to_its_root_is_refused() {
        let base = child_state(&base_state(), 3);
        let child = child_state(&base, 5);
        let diff = StateDiff::from_states(&base, child.clone()).expect("diff");
        let backend = crate::backend::InMemoryBackend::new();
        let base_root = put_header(&backend, &base.latest_block_header);
        let child_root = put_header(&backend, &child.latest_block_header);
        put_snapshot(&backend, &base.latest_block_header, &base);
        let key = encode_slot_root_key(5, &child_root);
        put_row(&backend, Table::StateDiffs, key, diff.to_ssz());
        let refused = |root: &H256| {
            let read = rebuild_state(&backend, Chain::Lean, &state_cache(), root, Caching::Cache);
            match read {
                Ok(state) => {
                    assert!(state.is_some());
                    false
                }
                Err(err) => {
                    assert!(matches!(err, Error::CorruptState { .. }), "{err}");
                    true
                }
            }
        };
        assert!(!refused(&base_root) && !refused(&child_root));

        // A snapshot does repeat it, so the two are changed alike.
        let mut damaged = base.clone();
        damaged.latest_block_header.body_root = H256([0xDA; 32]);
        let row = damaged.latest_block_header.to_ssz();
        put_row(&backend, Table::BlockHeaders, base_root.to_ssz(), row);
        let key = encode_slot_root_key(3, &base_root);
        let value = encode_state_value(&BeaconState::Lean(damaged));
        put_row(&backend, Table::States, key, value);
        assert!(refused(&base_root) && refused(&child_root));

        put_header(&backend, &base.latest_block_header);
        put_snapshot(&backend, &base.latest_block_header, &base);
        let mut damaged = child.latest_block_header.clone();
        damaged.body_root = H256([0xDA; 32]);
        let row = damaged.to_ssz();
        put_row(&backend, Table::BlockHeaders, child_root.to_ssz(), row);
        assert!(!refused(&base_root) && refused(&child_root));
    }

    /// No block with a state commits to a zero root, so a header with one is
    /// refused under a diff as under a snapshot, though it hashes to the root it is
    /// kept under: the target's own, and that of a block on the way to the
    /// snapshot. A block waiting for its parent has a header and no state, and
    /// its header says whatever its sender wrote, so one with a zero root is still
    /// a block with no state, not a damaged row.
    #[test]
    fn a_lean_header_with_no_state_root_is_refused_on_every_diff_hop() {
        let base = child_state(&base_state(), 3);
        let sound = child_state(&base, 5);
        let mut rootless = sound.clone();
        rootless.latest_block_header.state_root = H256::ZERO;

        for (middle, refused) in [(sound, false), (rootless, true)] {
            let backend = crate::backend::InMemoryBackend::new();
            put_header(&backend, &base.latest_block_header);
            put_snapshot(&backend, &base.latest_block_header, &base);
            let target = child_state(&middle, 6);
            let mut parent = &base;
            for state in [&middle, &target] {
                let root = put_header(&backend, &state.latest_block_header);
                assert!(matches!(cold_read(&backend, &root), Ok(None)));

                let diff = StateDiff::from_states(parent, state.clone()).expect("diff");
                let key = encode_slot_root_key(state.slot, &root);
                put_row(&backend, Table::StateDiffs, key, diff.to_ssz());
                match cold_read(&backend, &root) {
                    Ok(read) => {
                        assert!(!refused, "slot {}", state.slot);
                        assert_eq!(read.expect("a state").expect_lean(), state);
                    }
                    Err(err) => {
                        assert!(refused, "slot {}: {err}", state.slot);
                        assert!(matches!(err, Error::CorruptState { .. }), "{err}");
                    }
                }
                parent = state;
            }
        }
    }

    /// A lean state stands in for a mainnet one here on purpose: the beacon
    /// write path diffs in the byte domain, so what it is fed is a `Vec<u8>`
    /// and nothing below `encode_state_value` knows or cares which fork
    /// produced it. That keeps this test free of a multi-megabyte fixture.
    #[test]
    fn a_beacon_delta_decodes_back_to_its_target() {
        let snapshot = base_state();
        let child = child_state(&snapshot, snapshot.slot + 1);
        let snapshot_root = snapshot.latest_block_header.hash_tree_root();

        let base = encode_state_value(&BeaconState::Lean(snapshot));
        let slot = child.slot;
        let state = BeaconState::Lean(child);
        let target = encode_state_value(&state);
        let plan = plan_beacon_state_write(&state, slot, Some((snapshot_root, &base)));

        assert!(
            plan.snapshot.is_none(),
            "a base means a diff, not a snapshot"
        );
        assert!(
            !plan.memoize_snapshot,
            "only a snapshot is a diff base, so a diff keeps no memo bytes"
        );
        let framed = plan.diff.expect("a non-anchor records a diff");
        let (read_base_root, framed_slot, target_len, delta) =
            beacon_state_delta::unframe(&framed).expect("a whole frame");
        assert_eq!(
            read_base_root, snapshot_root,
            "the frame names the snapshot it was diffed against"
        );
        assert_eq!(
            framed_slot, slot,
            "the frame carries the target state's slot"
        );
        assert_eq!(
            beacon_state_delta::decode(delta, &base, target_len as usize),
            target
        );
    }

    #[test]
    fn a_pending_state_is_readable_and_stops_being_pending_when_removed() {
        let pending = PendingStates::default();
        let state = Arc::new(BeaconState::Lean(base_state()));
        let root = H256([3u8; 32]);

        assert!(pending.get(&root).is_none());

        pending.insert(root, state.clone());
        // The hit is the same `Arc`, not a copy: this is the property
        // `read_state`'s doc leans on to say the buffer costs nothing beyond
        // an LRU miss even for a mainnet-sized state.
        assert!(Arc::ptr_eq(&pending.get(&root).unwrap(), &state));

        pending.remove(&root);
        assert!(pending.get(&root).is_none());
    }

    /// Blocks until `waiters` callers other than the leader are waiting on
    /// `root`'s rebuild: each holds a clone of its `Arc<RebuildCell>`, next to
    /// the map's and the leader's own.
    fn wait_for_waiters(rebuilds: &StateRebuilds, root: &H256, waiters: usize) {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let holders = rebuilds
                .0
                .lock()
                .unwrap()
                .get(root)
                .map_or(0, |rebuild| Arc::strong_count(&rebuild.cell));
            if holders == waiters + 2 {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "only {holders} holders of the rebuild, expected {}",
                waiters + 2
            );
            std::thread::yield_now();
        }
    }

    /// An in-memory backend that counts read views and holds each one until
    /// [`Self::open`], so a test can line callers up behind one rebuild's
    /// read before letting it finish.
    struct GatedBackend {
        inner: crate::backend::InMemoryBackend,
        open: Mutex<bool>,
        opened: std::sync::Condvar,
        reads: AtomicUsize,
    }

    impl GatedBackend {
        fn new(open: bool) -> Self {
            Self {
                inner: crate::backend::InMemoryBackend::new(),
                open: Mutex::new(open),
                opened: std::sync::Condvar::new(),
                reads: AtomicUsize::new(0),
            }
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }

        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }

        /// A lean `state` stored as its block's snapshot, with the
        /// `BlockHeaders` row a read finds its slot in. Returns the block's
        /// root.
        fn store_lean_state(&self, state: &State) -> H256 {
            let header = &state.latest_block_header;
            put_snapshot(&self.inner, header, state);
            put_header(&self.inner, header)
        }
    }

    impl StorageBackend for GatedBackend {
        fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, crate::api::Error> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
            drop(open);
            self.inner.begin_read()
        }

        fn begin_write(
            &self,
        ) -> Result<Box<dyn crate::api::StorageWriteBatch + 'static>, crate::api::Error> {
            self.inner.begin_write()
        }
    }

    /// Opens the gate when dropped, so a failed assertion that unwinds past it
    /// releases the callers held behind it rather than leaving the thread
    /// scope waiting on them forever.
    struct OpenOnDrop<'a>(&'a GatedBackend);

    impl Drop for OpenOnDrop<'_> {
        fn drop(&mut self) {
            self.0.open();
        }
    }

    fn state_cache() -> StateCache {
        Mutex::new(LruCache::new(
            std::num::NonZeroUsize::new(32).expect("non-zero"),
        ))
    }

    /// [`StateRebuilds::share`], with the state taken out of where it was
    /// found.
    fn shared_state(
        rebuilds: &StateRebuilds,
        root: H256,
        rebuild: impl Fn() -> Result<Option<Found>, Error>,
    ) -> Result<Option<Arc<BeaconState>>, Error> {
        rebuilds
            .share(root, rebuild)
            .map(|found| found.map(Found::into_state))
    }

    #[test]
    fn concurrent_get_state_misses_on_one_root_read_storage_once() {
        const WAITERS: usize = 7;
        let backend = GatedBackend::new(false);
        let root = backend.store_lean_state(&with_root(base_state()));
        let cache = state_cache();
        let pending = PendingStates::default();
        let rebuilds = StateRebuilds::default();

        let states: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..=WAITERS)
                .map(|_| {
                    scope.spawn(|| {
                        read_state(
                            &backend,
                            Chain::Lean,
                            &cache,
                            &pending,
                            &rebuilds,
                            &root,
                            Caching::Cache,
                        )
                    })
                })
                .collect();
            // The leader is held in its read view until every other caller is
            // waiting on its rebuild, so none of them can miss the cache after
            // the rebuild settles and read storage a second time.
            let gate = OpenOnDrop(&backend);
            wait_for_waiters(&rebuilds, &root, WAITERS);
            drop(gate);
            handles
                .into_iter()
                .map(|h| h.join().unwrap().expect("no error").expect("a state"))
                .collect()
        });

        assert_eq!(backend.reads(), 1, "eight misses, one read view");
        for state in &states {
            assert!(Arc::ptr_eq(state, &states[0]), "one state, not copies");
        }
        assert!(rebuilds.0.lock().unwrap().is_empty());
    }

    /// A read that skips the cache, leading a rebuild, leaves the state out
    /// of it; a caching read that waited on that rebuild takes the same
    /// state and caches it itself, so its own caching does not depend on who
    /// led.
    #[test]
    fn a_caching_read_caches_a_rebuild_led_by_one_that_skips_the_cache() {
        let backend = GatedBackend::new(false);
        let root = backend.store_lean_state(&with_root(base_state()));
        let cache = state_cache();
        let pending = PendingStates::default();
        let rebuilds = StateRebuilds::default();
        let read = |caching| {
            read_state(
                &backend,
                Chain::Lean,
                &cache,
                &pending,
                &rebuilds,
                &root,
                caching,
            )
        };

        let (skipped, cached) = std::thread::scope(|scope| {
            let gate = OpenOnDrop(&backend);
            let leader = scope.spawn(|| read(Caching::Skip));
            wait_for_waiters(&rebuilds, &root, 0);
            let waiter = scope.spawn(|| read(Caching::Cache));
            wait_for_waiters(&rebuilds, &root, 1);
            drop(gate);
            let skipped = leader.join().unwrap().expect("no error").expect("a state");
            let cached = waiter.join().unwrap().expect("no error").expect("a state");
            (skipped, cached)
        });

        assert_eq!(backend.reads(), 1, "one read for both");
        assert!(Arc::ptr_eq(&skipped, &cached));
        let resident = cache
            .lock()
            .unwrap()
            .peek(&CacheKey::BlockState(root))
            .cloned();
        assert!(resident.is_some_and(|state| Arc::ptr_eq(&state, &cached)));
    }

    /// Alone, a read that skips the cache reads storage and caches nothing,
    /// so the next one reads storage again.
    #[test]
    fn a_read_that_skips_the_cache_leaves_it_empty() {
        let backend = GatedBackend::new(true);
        let root = backend.store_lean_state(&with_root(base_state()));
        let cache = state_cache();
        let pending = PendingStates::default();
        let rebuilds = StateRebuilds::default();
        for reads in 1..=2 {
            let state = read_state(
                &backend,
                Chain::Lean,
                &cache,
                &pending,
                &rebuilds,
                &root,
                Caching::Skip,
            )
            .expect("no error");
            assert!(state.is_some());
            assert_eq!(backend.reads(), reads);
            assert_eq!(cache.lock().unwrap().len(), 0);
        }
    }

    #[test]
    fn a_lead_takes_a_state_settled_since_its_miss_without_reading() {
        let backend = GatedBackend::new(true);
        let root = H256([9u8; 32]);
        let state = Arc::new(BeaconState::Lean(base_state()));
        let cache = state_cache();
        let pending = PendingStates::default();

        // Cached by a rebuild that settled after this caller missed the
        // cache and before it took the lead.
        cache
            .lock()
            .unwrap()
            .put(CacheKey::BlockState(root), state.clone());
        let found = lead_rebuild(
            &backend,
            Chain::Lean,
            &cache,
            &pending,
            &root,
            Caching::Cache,
        )
        .expect("no error")
        .expect("the cached state");
        assert!(matches!(&found, Found::Settled(found) if Arc::ptr_eq(found, &state)));

        // Handed to the write buffer in that window, and already evicted.
        cache.lock().unwrap().clear();
        pending.insert(root, state.clone());
        let found = lead_rebuild(
            &backend,
            Chain::Lean,
            &cache,
            &pending,
            &root,
            Caching::Cache,
        )
        .expect("no error")
        .expect("the pending state");
        assert!(matches!(&found, Found::Settled(found) if Arc::ptr_eq(found, &state)));

        assert_eq!(backend.reads(), 0, "neither lead went to storage");
    }

    #[test]
    fn a_caller_leaving_an_old_rebuild_keeps_a_newer_one_registered() {
        let rebuilds = StateRebuilds::default();
        let root = H256([10u8; 32]);
        let built = Arc::new(BeaconState::Lean(base_state()));
        let calls = AtomicUsize::new(0);
        let rebuild = || {
            calls.fetch_add(1, Ordering::SeqCst);
            wait_for_waiters(&rebuilds, &root, 1);
            Ok(Some(Found::Read(built.clone())))
        };

        std::thread::scope(|scope| {
            let leader = scope.spawn(|| shared_state(&rebuilds, root, rebuild));
            wait_for_waiters(&rebuilds, &root, 0);
            // The last caller out of an earlier, settled rebuild of `root`
            // leaves only now, after the leader above registered a new one.
            drop(Joined {
                rebuilds: &rebuilds,
                root,
                cell: Arc::new(RebuildCell::new()),
            });
            let waiter = scope.spawn(|| shared_state(&rebuilds, root, rebuild));
            for caller in [leader, waiter] {
                let state = caller.join().unwrap().expect("no error").expect("a state");
                assert!(Arc::ptr_eq(&state, &built));
            }
        });

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the waiter joined the leader's rebuild rather than starting a second"
        );
    }

    #[test]
    fn concurrent_shares_of_one_root_run_one_rebuild() {
        const WAITERS: usize = 7;
        let rebuilds = StateRebuilds::default();
        let root = H256([5u8; 32]);
        let built = Arc::new(BeaconState::Lean(base_state()));
        let calls = AtomicUsize::new(0);
        let rebuild = || {
            calls.fetch_add(1, Ordering::SeqCst);
            // Held until every other caller is waiting, so none of them can
            // arrive after the lead is released and start a second rebuild.
            wait_for_waiters(&rebuilds, &root, WAITERS);
            Ok(Some(Found::Read(built.clone())))
        };

        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..=WAITERS)
                .map(|_| scope.spawn(|| shared_state(&rebuilds, root, rebuild)))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        assert_eq!(calls.load(Ordering::SeqCst), 1, "one caller rebuilt");
        for result in results {
            let state = result.expect("no error").expect("a state");
            assert!(
                Arc::ptr_eq(&state, &built),
                "every caller got the leader's own Arc, not a copy"
            );
        }
        assert!(
            rebuilds.0.lock().unwrap().is_empty(),
            "a settled rebuild deregisters its root"
        );
    }

    #[test]
    fn a_leader_that_panics_hands_the_rebuild_to_a_waiter() {
        let rebuilds = StateRebuilds::default();
        let root = H256([6u8; 32]);
        let built = Arc::new(BeaconState::Lean(base_state()));
        let calls = AtomicUsize::new(0);
        let rebuild = || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                wait_for_waiters(&rebuilds, &root, 1);
                panic!("the first rebuild fails");
            }
            Ok(Some(Found::Read(built.clone())))
        };

        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..2)
                .map(|_| scope.spawn(|| shared_state(&rebuilds, root, rebuild)))
                .collect();
            handles.into_iter().map(|h| h.join()).collect()
        });

        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the waiter rebuilt after the leader unwound"
        );
        let (panicked, returned): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_err);
        assert_eq!(panicked.len(), 1, "the leader's own panic is its own");
        let state = returned
            .into_iter()
            .next()
            .expect("the waiter returned")
            .unwrap()
            .expect("no error")
            .expect("a state");
        assert!(Arc::ptr_eq(&state, &built));
        assert!(rebuilds.0.lock().unwrap().is_empty());
    }

    /// A rebuild that panics with no one waiting on it leaves no entry
    /// behind, even if its root is never asked for again.
    #[test]
    fn a_rebuild_that_panics_alone_leaves_no_entry() {
        let rebuilds = StateRebuilds::default();
        let root = H256([11u8; 32]);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            shared_state(&rebuilds, root, || panic!("the rebuild fails"))
        }));
        assert!(
            panicked.is_err(),
            "the panic reaches the caller that ran it"
        );
        assert!(
            rebuilds.0.lock().unwrap().is_empty(),
            "an unsettled rebuild with no caller left in it is removed"
        );
    }

    /// A leader that panics while a waiter is inside its rebuild leaves the
    /// entry in place for that waiter, so a miss arriving after the panic
    /// joins the waiter's rebuild instead of starting a second one beside it,
    /// and the entry is gone once every caller has left.
    #[test]
    fn a_miss_after_a_leaders_panic_joins_the_waiter_that_took_over() {
        let rebuilds = StateRebuilds::default();
        let root = H256([12u8; 32]);
        let built = Arc::new(BeaconState::Lean(base_state()));
        let calls = AtomicUsize::new(0);
        let running = AtomicUsize::new(0);
        let most_running = AtomicUsize::new(0);
        let released = std::sync::atomic::AtomicBool::new(false);
        let callers = || rebuilds.lock().get(&root).map(|rebuild| rebuild.callers);
        let wait_until = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + std::time::Duration::from_secs(10);
            while !done() {
                assert!(Instant::now() < deadline, "{what}");
                std::thread::yield_now();
            }
        };
        let rebuild = || {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            most_running.fetch_max(now, Ordering::SeqCst);
            if call == 0 {
                // The leader: unwinds once the waiter is inside.
                wait_for_waiters(&rebuilds, &root, 1);
                running.fetch_sub(1, Ordering::SeqCst);
                panic!("the first rebuild fails");
            }
            // The waiter that took over: holds until the test lets it go.
            wait_until("never released", &|| released.load(Ordering::SeqCst));
            running.fetch_sub(1, Ordering::SeqCst);
            Ok(Some(Found::Read(built.clone())))
        };
        // Let go on every way out of the scope, a failed assertion included,
        // so a held rebuild never keeps the scope waiting.
        struct ReleaseOnDrop<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for ReleaseOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(&released);
            let leader = scope.spawn(|| shared_state(&rebuilds, root, rebuild));
            // Inside its rebuild, not only registered: a waiter spawned
            // before that could take the lead itself.
            wait_until("the leader never started", &|| {
                calls.load(Ordering::SeqCst) == 1
            });
            let waiter = scope.spawn(|| shared_state(&rebuilds, root, rebuild));
            assert!(leader.join().is_err(), "the leader's panic is its own");
            wait_until("the waiter never took over", &|| {
                calls.load(Ordering::SeqCst) == 2
            });
            // The leader is gone and the waiter is rebuilding in its place:
            // the entry is still there, held by the waiter alone.
            assert_eq!(
                callers(),
                Some(1),
                "the waiter keeps the entry after the leader unwound"
            );
            let late = scope.spawn(|| shared_state(&rebuilds, root, rebuild));
            wait_until("the late miss never joined", &|| callers() == Some(2));
            released.store(true, Ordering::SeqCst);
            for caller in [waiter, late] {
                let state = caller.join().unwrap().expect("no error").expect("a state");
                assert!(Arc::ptr_eq(&state, &built));
            }
        });

        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the late miss rebuilt nothing"
        );
        assert_eq!(
            most_running.load(Ordering::SeqCst),
            1,
            "one rebuild at a time"
        );
        assert!(rebuilds.lock().is_empty());
    }

    #[test]
    fn a_leader_error_is_handed_to_its_waiters_and_not_kept() {
        const WAITERS: usize = 3;
        let rebuilds = StateRebuilds::default();
        let root = H256([7u8; 32]);
        let built = Arc::new(BeaconState::Lean(base_state()));
        let calls = AtomicUsize::new(0);
        // Only the first call fails, so a waiter that read the state itself
        // instead of taking the leader's error would come back with a state.
        let rebuild = || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                wait_for_waiters(&rebuilds, &root, WAITERS);
                return Err(Error::CorruptState {
                    root,
                    reason: "truncated".to_owned(),
                });
            }
            Ok(Some(Found::Read(built.clone())))
        };

        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..=WAITERS)
                .map(|_| scope.spawn(|| shared_state(&rebuilds, root, rebuild)))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        assert_eq!(calls.load(Ordering::SeqCst), 1, "no waiter read it again");
        for result in results {
            let err = result.expect_err("every caller got the leader's error");
            assert!(
                matches!(
                    &err,
                    Error::StateRebuild(shared)
                        if matches!(**shared, Error::CorruptState { root: r, .. } if r == root)
                ),
                "got {err:?}"
            );
        }
        assert!(
            rebuilds.0.lock().unwrap().is_empty(),
            "a failed rebuild deregisters its root"
        );

        let state = shared_state(&rebuilds, root, rebuild)
            .expect("a later miss reads storage again rather than the old error")
            .expect("a state");
        assert!(Arc::ptr_eq(&state, &built));
    }

    /// A failed read can be transient, so it is not handed on: the waiters
    /// go round again and share one read of their own, and only the caller
    /// whose read failed returns the error.
    #[test]
    fn a_failed_read_is_retried_by_its_waiters_rather_than_shared() {
        const WAITERS: usize = 3;
        let rebuilds = StateRebuilds::default();
        let root = H256([11u8; 32]);
        let built = Arc::new(BeaconState::Lean(base_state()));
        let calls = AtomicUsize::new(0);
        let rebuild = || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                wait_for_waiters(&rebuilds, &root, WAITERS);
                return Err(Error::Storage("read failed".into()));
            }
            // The retry, led by one of the waiters and held until the others
            // have joined it, so a waiter that read on its own instead would
            // leave this waiting and fail the test.
            wait_for_waiters(&rebuilds, &root, WAITERS - 1);
            Ok(Some(Found::Read(built.clone())))
        };

        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..=WAITERS)
                .map(|_| scope.spawn(|| shared_state(&rebuilds, root, rebuild)))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the waiters retried the failed read once, together"
        );
        let (failed, read): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_err);
        assert_eq!(failed.len(), 1, "only the caller whose read failed erred");
        for result in failed {
            let err = result.expect_err("partitioned as an error");
            assert!(
                matches!(&err, Error::StateRebuild(shared) if matches!(**shared, Error::Storage(_))),
                "got {err:?}"
            );
        }
        for result in read {
            let state = result.expect("no error").expect("a state");
            assert!(Arc::ptr_eq(&state, &built));
        }
        assert!(rebuilds.0.lock().unwrap().is_empty());
    }
}
