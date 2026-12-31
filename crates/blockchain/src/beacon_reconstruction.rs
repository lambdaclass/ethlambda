//! Which data columns of each block are stored, and a supernode's
//! reconstruction of the ones that never arrived.
//!
//! # Column presence ([`ColumnMasks`])
//!
//! `NUMBER_OF_COLUMNS` is 128, so which columns of one block this node holds
//! fits one `u128`, bit `i` for column `i`. The chain actor is the only writer
//! of `Table::DataColumns`, so it keeps those bits in memory, loaded from the
//! table's keys the first time a block is looked at and updated as it writes:
//! "is this column already stored", "are the custody columns complete" and
//! "how many columns are held" are a lookup and a mask comparison, where each
//! used to be a prefix scan over the table (one per arriving column, which on
//! a supernode is 128 scans per block, each resolving every stored sidecar of
//! the block from its blob file). Entries at or below the finalized slot are
//! dropped at finality, and the map is capped, evicting the oldest slots, so a
//! long stretch without finality cannot grow it without bound; an evicted
//! entry is loaded again on its next look, or its next write. A load whose
//! read fails keeps no entry (a partial scan would call stored columns
//! missing for as long as it was kept): the look answers no column, which
//! every caller treats as columns to wait for, and the next look reads again.
//!
//! # Reconstruction
//!
//! Fulu `das-core.md`, "Reconstruction and cross-seeding": a node holding at
//! least half of a block's columns SHOULD rebuild the rest, MAY delay doing so
//! to let them arrive over the network, and MUST expose a rebuilt column as if
//! it had been received over the network. Gloas keeps the rule.
//!
//! Only a supernode does it: a node whose custody set is every column
//! (`custody_columns.len() == NUMBER_OF_COLUMNS`, which `--supernode`, a
//! `--custody-group-count` of `NUMBER_OF_CUSTODY_GROUPS`, or validators that
//! raised it there give). A node custodying 64 to 127 columns holds enough to
//! rebuild too, but it is not subscribed to every column subnet, so it could
//! not publish most of what it rebuilt, and it does not store columns outside
//! its custody set; see `docs/spec_deviations.md`.
//!
//! ```text
//! a column stored, 64 <= held < 128, finality not past the block (the
//! finalized block itself excepted), an attempt granted -> task:
//!   recent block: wait until the later of slot start + SLOT_DURATION / 6
//!                 and now + SLOT_DURATION / 12 (older block: no wait)
//!   take a permit (at most MAX_RECONSTRUCTIONS_IN_FLIGHT)
//!   finality passed it meanwhile? -> stop (counted `finalized`)
//!   all 128 held by now?          -> stop (counted `complete`)
//!   spawn_blocking: read the stored columns, recover every blob's cells and
//!                   proofs (rayon, one blob per task), build the missing
//!                   sidecars, run the chain checks on them (KZG included)
//!   block above the finalized checkpoint's epoch start (gossip carries it)
//!                 -> p2p, `SidecarOrigin::Reconstruction`: recorded as seen,
//!                    published on their subnets, forwarded
//!   the finalized block itself
//!                 -> straight to the chain actor's own mailbox: stored in one
//!                    batch, the held block or envelope released, nothing
//!                    gossiped
//! ```
//!
//! # Why it is shaped this way
//!
//! - **Attempts ([`Reconstructions`]).** A block gets one job at a time, and
//!   a job that ends for good (rebuilt and handed over, complete by then,
//!   every rebuilt column refused, columns that do not recover, finality
//!   past it) ends the block's tries: the outcome only depends on the
//!   columns already held. A job that fails for a reason that may pass (a
//!   store read, the blocking task, the hand-over, a read inside the chain
//!   checks of some rebuilt column, whose columns that passed are still
//!   handed over) gives the block another,
//!   claimed by the next column arrival or the once-a-slot redrive of a held
//!   block or envelope, up to [`MAX_RECONSTRUCTION_ATTEMPTS`] in all. Every
//!   job reports how it ended as it is dropped, so one that panics or is
//!   cancelled never leaves its block marked as running.
//! - **Bounded.** At most [`MAX_QUEUED_RECONSTRUCTIONS`] jobs are queued or
//!   running at once (each a sleeping task until it holds one of the
//!   [`MAX_RECONSTRUCTIONS_IN_FLIGHT`] permits); a block turned away for a
//!   full queue keeps its attempts and is claimed again later. The record
//!   of blocks is capped at [`MAX_TRACKED_RECONSTRUCTIONS`], and makes room by
//!   forgetting the oldest block with no job, so finality standing still for
//!   hours does not stop new blocks from being rebuilt.
//! - **Finality.** It forgets every block it passed and cancels their queued
//!   or running jobs, but keeps the finalized block's own record (a
//!   checkpoint anchor's gloas envelope can still wait on its columns, and
//!   its redrive would otherwise schedule a second job beside the first). A
//!   job that already holds a permit checks again that it is still wanted.
//! - **The delay.** A recent block waits until a sixth of the slot (2 s on
//!   mainnet) from the slot's start, and at least a twelfth of a slot (1 s)
//!   from the moment half its columns were in: on a healthy network the rest
//!   arrive by gossip in that time, and the presence check after the wait
//!   then skips the whole recovery. The grace is what covers columns that are
//!   published late in the slot by design (gloas's travel with the payload
//!   envelope, due half a slot in), which the slot-based point alone would
//!   rebuild while their other half was still in flight. A block of an older
//!   slot (range sync, a block that arrived late) has nothing left in flight,
//!   so it is rebuilt at once.
//! - **Published while gossip carries the block.** Whether the rebuilt
//!   columns go out on gossip is the gossip rule's own bound (a sidecar at or
//!   below the finalized checkpoint's epoch start is ignored), not the
//!   execution client ask's few-slot horizon: an unfinalized block well
//!   behind the clock is still one peers accept columns for.
//! - **Checked before it leaves.** Every stored column is one this node
//!   verified, the import of a held block trusts them, and a stored column
//!   keeps every other copy of itself out. So the rebuilt sidecars go through
//!   the same chain checks a fetched column gets (`beacon_blobs::check_built`),
//!   though the specification would let them be trusted; the KZG batch runs
//!   in parallel sub-batches. The checks' `AlreadyStored` rule also drops a
//!   column that arrived while the matrix was being rebuilt.
//! - **Off both actors.** The recovery is a few hundred milliseconds of CPU
//!   per block with blobs, run on the blocking pool and fanned out over
//!   rayon's; the chain actor only ever sees finished, checked sidecars, as
//!   for the execution client's columns.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ethlambda_network_api::{BlockChainToP2PRef, P2PToBlockChainRef, SidecarOrigin};
use ethlambda_state_transition::beacon::column_reconstruction::reconstruct_missing_columns;
use ethlambda_state_transition::beacon::fork_choice;
use ethlambda_storage::{Error as StorageError, Store};
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::containers::DataColumnSidecar;
use ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS;
use ethlambda_types::primitives::H256;
use ethlambda_types::time::unix_now_ms;
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use tracing::{debug, error, info, warn};

use crate::beacon_blobs::{self, BuiltColumns, CheckedBuilt};
use crate::{BlockChainServer, metrics};

// One bit per column.
const _: () = assert!(NUMBER_OF_COLUMNS == u128::BITS as usize);

/// The mask with every column set: a block whose mask is this has nothing
/// left to arrive or to rebuild.
pub(crate) const ALL_COLUMNS: u128 = u128::MAX;

/// How many columns must be held before the rest can be rebuilt: half.
pub(crate) const RECONSTRUCTION_THRESHOLD: u32 = (NUMBER_OF_COLUMNS / 2) as u32;

/// Into how many parts a slot is cut to find the reconstruction delay: a
/// block's missing columns are rebuilt no earlier than a sixth of a slot
/// (2 s on mainnet) after the slot starts.
pub(crate) const RECONSTRUCTION_DELAY_DIVISOR: u64 = 6;

/// Into how many parts a slot is cut to find the grace a recent block's
/// columns get after half of them are in: a twelfth of a slot (1 s on
/// mainnet). See [`reconstruction_wait`].
pub(crate) const RECONSTRUCTION_GRACE_DIVISOR: u64 = 12;

/// How many reconstructions may run at once. Each fans out over rayon's pool
/// (one blob per task), which block production and the other KZG work share,
/// so two keep the pool from being taken over by a backlog of them.
pub(crate) const MAX_RECONSTRUCTIONS_IN_FLIGHT: usize = 2;

/// How many reconstruction jobs may be queued (waiting out their delay or a
/// permit) or running at once. A block that would be one more is not
/// scheduled; a later column arrival or slot redrive schedules it once a
/// place is free. Each queued job is a sleeping task, so this bounds those
/// too, however many blocks reach half their columns while the permits are
/// taken.
pub(crate) const MAX_QUEUED_RECONSTRUCTIONS: usize = 64;

/// How many times a block is tried in all when its attempts fail for a reason
/// that may pass (a store read, the blocking task, the hand-over, a read
/// inside the chain checks of a rebuilt column). An attempt
/// that ends for good (see [`Outcome::Settled`]) is never repeated.
pub(crate) const MAX_RECONSTRUCTION_ATTEMPTS: u32 = 3;

/// How many blocks [`Reconstructions`] remembers between two finalizations.
/// Far past what a healthy network produces in that time (two epochs of
/// blocks), so the cap only binds when finality stops for hours. A new block
/// then takes the place of the oldest one with no job queued or running, which
/// is tried again if its columns are still wanted.
pub(crate) const MAX_TRACKED_RECONSTRUCTIONS: usize = 4096;

/// How many blocks [`ColumnMasks`] holds an entry for before it evicts the
/// oldest slot's. An entry is a few dozen bytes, and an evicted one is only
/// loaded again from the table's keys.
pub(crate) const MAX_COLUMN_MASKS: usize = 16_384;

/// The bit of column `index`, or `None` for an index outside the matrix.
pub(crate) fn column_bit(index: u64) -> Option<u128> {
    (index < NUMBER_OF_COLUMNS as u64).then(|| 1u128 << index)
}

/// The mask of `indices`, ignoring any outside the matrix.
pub(crate) fn mask_of(indices: impl IntoIterator<Item = u64>) -> u128 {
    indices
        .into_iter()
        .filter_map(column_bit)
        .fold(0, |mask, bit| mask | bit)
}

/// The columns of `custody` whose bit `present` lacks, in `custody`'s order.
pub(crate) fn missing_from(present: u128, custody: &[u64]) -> Vec<u64> {
    custody
        .iter()
        .copied()
        .filter(|&index| column_bit(index).is_none_or(|bit| present & bit == 0))
        .collect()
}

/// Whether `present` has every column of `custody`.
pub(crate) fn has_every_column(present: u128, custody: &[u64]) -> bool {
    let wanted = mask_of(custody.iter().copied());
    // An index outside the matrix can never be present.
    let out_of_range = custody.iter().any(|&index| column_bit(index).is_none());
    !out_of_range && present & wanted == wanted
}

/// The mask of the columns `store` holds for `(slot, root)`, from the keys of
/// `Table::DataColumns` alone. A read that fails is an error, never the mask
/// of whatever keys were read before it.
pub(crate) fn stored_mask(store: &Store, slot: u64, root: &H256) -> Result<u128, StorageError> {
    store.data_column_indices_for(slot, root).map(mask_of)
}

/// The stored columns of each block, one bit per column; see the module
/// documentation.
///
/// Behind a lock so a reconstruction task can read what the chain actor has
/// stored since it was scheduled without asking the actor or the table. Only
/// the actor writes.
///
/// An entry is only ever made from a complete read of the table: a read that
/// fails leaves the block without one, so the next look reads again, rather
/// than keeping a partial mask that would call stored columns missing until
/// finality swept it.
#[derive(Clone, Default)]
pub(crate) struct ColumnMasks(Arc<Mutex<HashMap<(u64, H256), u128>>>);

impl ColumnMasks {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(u64, H256), u128>> {
        // Nothing panics while holding the lock; a poisoned one still holds
        // masks that are right.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The mask held for `(slot, root)`, if loaded.
    pub(crate) fn get(&self, slot: u64, root: &H256) -> Option<u128> {
        self.lock().get(&(slot, *root)).copied()
    }

    /// The mask of `(slot, root)`, loaded from `store`'s keys if this is the
    /// first look at the block.
    ///
    /// A failed read is logged and answered with no column, without keeping
    /// an entry: every caller treats a missing column as one to wait for or
    /// fetch (a held block, a held envelope, a column written again), which a
    /// later look, reading the table again, corrects.
    pub(crate) fn get_or_load(&self, store: &Store, slot: u64, root: &H256) -> u128 {
        if let Some(mask) = self.get(slot, root) {
            return mask;
        }
        // Read outside the lock. The chain actor, the only writer of both the
        // table and the masks, is the caller, so nothing can store a column
        // of this block between the read and the insert.
        match stored_mask(store, slot, root) {
            Ok(loaded) => {
                let mut masks = self.lock();
                Self::make_room(&mut masks);
                *masks.entry((slot, *root)).or_insert(loaded)
            }
            Err(err) => {
                error!(%slot, block_root = %ShortRoot(&root.0), %err, "Failed to read which data columns are stored; taking none as stored");
                0
            }
        }
    }

    /// Record `bits` as stored for `(slot, root)`, whose rows the caller has
    /// just written, and return the block's new mask.
    ///
    /// A block with no entry (evicted since it was loaded, by a batch
    /// spanning more blocks than the map holds, or never loaded) is loaded
    /// from the table first, which holds the rows just written too: a fresh
    /// entry of `bits` alone would forget every column stored before them.
    /// The map stays at its cap either way. A failed read keeps no entry and
    /// answers `bits`, as [`Self::get_or_load`] answers no column.
    pub(crate) fn add(&self, store: &Store, slot: u64, root: &H256, bits: u128) -> u128 {
        if let Some(mask) = self.lock().get_mut(&(slot, *root)) {
            *mask |= bits;
            return *mask;
        }
        match stored_mask(store, slot, root) {
            Ok(loaded) => {
                let mut masks = self.lock();
                Self::make_room(&mut masks);
                let mask = masks.entry((slot, *root)).or_insert(loaded);
                *mask |= bits;
                *mask
            }
            Err(err) => {
                error!(%slot, block_root = %ShortRoot(&root.0), %err, "Failed to read which data columns are stored; counting only the ones just written");
                bits
            }
        }
    }

    /// Drop every entry at or below `finalized_slot`.
    pub(crate) fn prune_at_or_below(&self, finalized_slot: u64) {
        self.lock().retain(|&(slot, _), _| slot > finalized_slot);
    }

    /// Evict the oldest slot's entries while the map is at its cap.
    fn make_room(masks: &mut HashMap<(u64, H256), u128>) {
        while masks.len() >= MAX_COLUMN_MASKS {
            let Some(oldest) = masks.keys().map(|&(slot, _)| slot).min() else {
                return;
            };
            masks.retain(|&(slot, _), _| slot != oldest);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }

    /// Forget `(slot, root)`, so the next look loads it from the table again:
    /// for a test that writes columns straight into the store.
    #[cfg(test)]
    pub(crate) fn forget(&self, slot: u64, root: &H256) {
        self.lock().remove(&(slot, *root));
    }
}

/// How a reconstruction ended, as its task reports it to [`Reconstructions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// For good: the missing columns were rebuilt and handed over, the block
    /// was complete by the time it ran, every rebuilt column was refused, the
    /// stored columns do not recover, or finality passed the block. Another
    /// try would end the same way.
    Settled,
    /// For a reason that may pass: a store read, the blocking task, or the
    /// hand-over failed, or a read failed in the chain checks of some rebuilt
    /// column (or the task ended without reporting). The block may be tried
    /// again, up to [`MAX_RECONSTRUCTION_ATTEMPTS`] times in all.
    Transient,
}

/// Where a block stands in [`Reconstructions`].
enum Attempt {
    /// A job is queued (waiting out its delay or a permit) or running. `abort`
    /// cancels it, once [`Reconstructions::attach`] has recorded it.
    Active {
        job: u64,
        abort: Option<AbortHandle>,
    },
    /// Ended for good ([`Outcome::Settled`], or every attempt spent).
    Settled,
    /// The last attempt failed for a reason that may pass; another may be
    /// made.
    Failed,
}

struct Tracked {
    slot: u64,
    /// Attempts made so far, the active one included.
    attempts: u32,
    attempt: Attempt,
}

#[derive(Default)]
struct Registry {
    blocks: HashMap<H256, Tracked>,
    /// The id the next job gets, so a report from a job that has since been
    /// replaced is told apart from the current one's.
    next_job: u64,
    /// The finalized checkpoint (its epoch's first slot, and its root) the
    /// record was last pruned to.
    finalized: Option<(u64, H256)>,
}

impl Registry {
    /// Make room for one more block at the cap, by forgetting the oldest that
    /// has ended for good, or else the oldest waiting for another try. Never
    /// one with a job, which would let a second one start beside it: those are
    /// at most [`MAX_QUEUED_RECONSTRUCTIONS`], far below the cap.
    fn make_room(&mut self) {
        while self.blocks.len() >= MAX_TRACKED_RECONSTRUCTIONS {
            let oldest = self
                .blocks
                .iter()
                .filter_map(|(root, tracked)| match tracked.attempt {
                    Attempt::Settled => Some((false, tracked.slot, *root)),
                    Attempt::Failed => Some((true, tracked.slot, *root)),
                    Attempt::Active { .. } => None,
                })
                .min();
            let Some((_, _, root)) = oldest else {
                return;
            };
            self.blocks.remove(&root);
        }
    }

    fn active(&self) -> usize {
        self.blocks
            .values()
            .filter(|tracked| matches!(tracked.attempt, Attempt::Active { .. }))
            .count()
    }

    /// Whether `job` is still the active one for `root`.
    fn is_current(&self, root: &H256, job: u64) -> bool {
        self.blocks.get(root).is_some_and(|tracked| {
            matches!(tracked.attempt, Attempt::Active { job: active, .. } if active == job)
        })
    }
}

/// The blocks a reconstruction was scheduled for, the jobs queued or running
/// for them, and the permits that bound how many run at once.
///
/// Shared with the jobs themselves: a job reports how it ended
/// ([`Self::finish`]) and checks it is still wanted once it holds a permit
/// ([`Self::still_wanted`]). See the module documentation for the rules.
#[derive(Clone)]
pub(crate) struct Reconstructions {
    registry: Arc<Mutex<Registry>>,
    permits: Arc<Semaphore>,
}

impl Default for Reconstructions {
    fn default() -> Self {
        Self {
            registry: Arc::default(),
            permits: Arc::new(Semaphore::new(MAX_RECONSTRUCTIONS_IN_FLIGHT)),
        }
    }
}

impl Reconstructions {
    fn lock(&self) -> std::sync::MutexGuard<'_, Registry> {
        // Nothing panics while holding the lock.
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Claim an attempt for `(slot, root)`: the new job's id, or `None` when
    /// a job for it is queued or running, it has ended for good, its attempts
    /// are spent, or the queue is full.
    ///
    /// A full queue takes nothing from the block's attempts: a later column
    /// arrival, or the once-a-slot redrive of a held block or envelope, claims
    /// again. A full record makes room ([`Registry::make_room`]).
    fn claim(&self, slot: u64, root: H256) -> Option<u64> {
        let mut registry = self.lock();
        let attempts = match registry.blocks.get(&root) {
            Some(Tracked {
                attempt: Attempt::Failed,
                attempts,
                ..
            }) if *attempts < MAX_RECONSTRUCTION_ATTEMPTS => *attempts,
            Some(_) => return None,
            None => 0,
        };
        if registry.active() >= MAX_QUEUED_RECONSTRUCTIONS {
            metrics::inc_data_column_reconstructions("busy");
            return None;
        }
        if attempts == 0 {
            registry.make_room();
        }
        let job = registry.next_job;
        registry.next_job += 1;
        registry.blocks.insert(
            root,
            Tracked {
                slot,
                attempts: attempts + 1,
                attempt: Attempt::Active { job, abort: None },
            },
        );
        Some(job)
    }

    /// Record how to cancel `job`, unless it has already ended.
    fn attach(&self, root: &H256, job: u64, handle: AbortHandle) {
        let mut registry = self.lock();
        if let Some(Tracked {
            attempt: Attempt::Active { job: active, abort },
            ..
        }) = registry.blocks.get_mut(root)
            && *active == job
        {
            *abort = Some(handle);
        }
    }

    /// Record how `job` ended. A report from a job that is no longer the
    /// block's active one (finality dropped the block meanwhile) changes
    /// nothing.
    fn finish(&self, root: &H256, job: u64, outcome: Outcome) {
        let mut registry = self.lock();
        if !registry.is_current(root, job) {
            return;
        }
        let Some(tracked) = registry.blocks.get_mut(root) else {
            return;
        };
        tracked.attempt = match outcome {
            Outcome::Settled => Attempt::Settled,
            Outcome::Transient if tracked.attempts >= MAX_RECONSTRUCTION_ATTEMPTS => {
                warn!(
                    slot = tracked.slot,
                    block_root = %ShortRoot(&root.0),
                    attempts = tracked.attempts,
                    "Giving up on reconstructing a block's data columns"
                );
                Attempt::Settled
            }
            Outcome::Transient => Attempt::Failed,
        };
    }

    /// Whether `job` should still run: it is still `root`'s active job, and
    /// finality has not passed `slot` (the finalized block itself excepted).
    fn still_wanted(&self, slot: u64, root: &H256, job: u64) -> bool {
        let registry = self.lock();
        registry.is_current(root, job)
            && registry
                .finalized
                .is_none_or(|(finalized_slot, finalized_root)| {
                    slot > finalized_slot || *root == finalized_root
                })
    }

    /// Forget the blocks at or below `finalized_slot`, cancelling any job
    /// still queued or running for one, except the finalized block's own
    /// (`finalized_root`): a checkpoint anchor's gloas envelope can still
    /// wait on its columns, and forgetting it would let the envelope's
    /// redrive schedule a second job beside the first.
    pub(crate) fn prune_at_or_below(&self, finalized_slot: u64, finalized_root: H256) {
        let mut cancelled = Vec::new();
        {
            let mut registry = self.lock();
            registry.finalized = Some((finalized_slot, finalized_root));
            registry.blocks.retain(|root, tracked| {
                let keep = tracked.slot > finalized_slot || *root == finalized_root;
                if !keep && let Attempt::Active { abort, .. } = &mut tracked.attempt {
                    cancelled.extend(abort.take());
                }
                keep
            });
        }
        // Outside the lock: a cancelled job reports as it is dropped, and
        // that report takes the lock.
        for abort in cancelled {
            abort.abort();
        }
    }

    #[cfg(test)]
    pub(crate) fn was_tried(&self, root: &H256) -> bool {
        self.lock().blocks.contains_key(root)
    }
}

/// Reports a job's outcome when it is dropped: [`Outcome::Transient`] unless
/// the job settled it, so a job that returns early, panics or is cancelled
/// never leaves its block marked active (which would hold one of the queue's
/// [`MAX_QUEUED_RECONSTRUCTIONS`] places, and the block's try, forever).
struct JobReport {
    reconstructions: Reconstructions,
    root: H256,
    job: u64,
    outcome: Outcome,
}

impl JobReport {
    fn settle(&mut self) {
        self.outcome = Outcome::Settled;
    }
}

impl Drop for JobReport {
    fn drop(&mut self) {
        self.reconstructions
            .finish(&self.root, self.job, self.outcome);
    }
}

/// How long to wait, at `now_ms` (when the block's stored columns reached
/// half), before rebuilding a block of the slot that starts at
/// `slot_start_ms`.
///
/// A `recent` block (one whose columns are still on gossip) waits until the
/// later of two points: a sixth of the slot past its start, and a grace of a
/// twelfth of a slot (1 s on mainnet) past `now_ms`. The first lets a fulu
/// block's columns, published with the block, arrive on a healthy network;
/// the second covers columns published later than that, which is every gloas
/// block's (they travel with the payload envelope, due half a slot in), and a
/// late fulu block's: without it, half the columns landing after the first
/// point would be rebuilt at once while the other half were still in flight.
/// An older block has nothing left on gossip and is rebuilt at once.
pub(crate) fn reconstruction_wait(
    now_ms: u64,
    slot_start_ms: u64,
    slot_duration_ms: u64,
    recent: bool,
) -> Duration {
    if !recent {
        return Duration::ZERO;
    }
    let slot_point_ms =
        slot_start_ms.saturating_add(slot_duration_ms / RECONSTRUCTION_DELAY_DIVISOR);
    let grace_point_ms = now_ms.saturating_add(slot_duration_ms / RECONSTRUCTION_GRACE_DIVISOR);
    Duration::from_millis(slot_point_ms.max(grace_point_ms).saturating_sub(now_ms))
}

/// What a scheduled reconstruction needs once it runs.
struct Job {
    store: Store,
    masks: ColumnMasks,
    report: JobReport,
    permits: Arc<Semaphore>,
    p2p: Option<BlockChainToP2PRef>,
    chain: Option<P2PToBlockChainRef>,
    slot: u64,
    root: H256,
    wait: Duration,
}

impl BlockChainServer {
    /// Whether this node custodies every column: the only node that
    /// reconstructs (see the module documentation).
    pub(crate) fn is_supernode(&self) -> bool {
        self.custody_columns.len() == NUMBER_OF_COLUMNS
    }

    /// Schedule the reconstruction of `(slot, root)`'s missing columns, if
    /// this node is a supernode, `present` holds at least half of them and
    /// not all, finality has not passed the block (the finalized block itself
    /// excepted), and [`Reconstructions`] grants it an attempt.
    pub(crate) fn maybe_schedule_reconstruction(&mut self, slot: u64, root: H256, present: u128) {
        let held = present.count_ones();
        if !self.is_supernode() || held < RECONSTRUCTION_THRESHOLD || present == ALL_COLUMNS {
            return;
        }
        if self.p2p.is_none() && self.own.is_none() {
            // Nowhere to hand the rebuilt columns to: a harness with no p2p
            // layer and no mailbox.
            return;
        }
        let finalized = self
            .store
            .latest_finalized()
            .expect("finalized checkpoint exists");
        if slot <= finalized.slot && root != finalized.root {
            return;
        }
        let Some(job) = self.reconstructions.claim(slot, root) else {
            return;
        };
        let config = self.store.config();
        let slot_start_ms = config
            .genesis_time
            .saturating_mul(1000)
            .saturating_add(slot.saturating_mul(config.slot_duration_ms));
        let current_slot = fork_choice::get_current_slot(&self.store, &config);
        let recent = beacon_blobs::recent_enough_to_ask(slot, current_slot);
        let wait = reconstruction_wait(
            unix_now_ms(),
            slot_start_ms,
            config.slot_duration_ms,
            recent,
        );
        debug!(
            %slot,
            block_root = %ShortRoot(&root.0),
            held,
            wait_ms = wait.as_millis() as u64,
            "Scheduling data column reconstruction"
        );
        metrics::inc_data_column_reconstructions("scheduled");
        let report = JobReport {
            reconstructions: self.reconstructions.clone(),
            root,
            job,
            outcome: Outcome::Transient,
        };
        let handle = tokio::spawn(run(Job {
            store: self.store.clone(),
            masks: self.column_masks.clone(),
            report,
            permits: Arc::clone(&self.reconstructions.permits),
            p2p: self.p2p.clone(),
            chain: self.own.clone(),
            slot,
            root,
            wait,
        }));
        self.reconstructions
            .attach(&root, job, handle.abort_handle());
    }
}

/// Wait out the delay, take a permit, and rebuild and hand over whatever is
/// still missing. The job's outcome is reported as `report` drops: settled
/// where the job says so, transient on every other way out.
async fn run(job: Job) {
    let Job {
        store,
        masks,
        mut report,
        permits,
        p2p,
        chain,
        slot,
        root,
        wait,
    } = job;
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
    let Ok(permit) = permits.acquire_owned().await else {
        return;
    };
    // Finality may have passed the block while this waited; the prune that
    // recorded it cancels a waiting job, but not one already past its wait.
    if !report.reconstructions.still_wanted(slot, &root, report.job) {
        metrics::inc_data_column_reconstructions("finalized");
        report.settle();
        return;
    }
    // The cheap check first: the columns that arrived during the wait (or
    // while this waited for a permit) are in the masks the actor keeps.
    let held = masks.get(slot, &root).unwrap_or(0);
    if held == ALL_COLUMNS {
        metrics::inc_data_column_reconstructions("complete");
        report.settle();
        return;
    }

    let started = Instant::now();
    let task_store = store.clone();
    let work = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        rebuild(&task_store, slot, root)
    })
    .await;
    let CheckedBuilt {
        kept: sidecars,
        retry,
    } = match work {
        Ok(Ok(checked)) => checked,
        Ok(Err(not_rebuilt)) => {
            metrics::inc_data_column_reconstructions(not_rebuilt.label());
            if not_rebuilt.outcome() == Outcome::Settled {
                report.settle();
            }
            return;
        }
        Err(err) => {
            error!(%slot, block_root = %ShortRoot(&root.0), %err, "Data column reconstruction task failed");
            metrics::inc_data_column_reconstructions("task_failed");
            return;
        }
    };
    metrics::observe_data_column_reconstruction(started.elapsed());
    if sidecars.is_empty() {
        if retry {
            // Some rebuilt column was dropped unjudged, for a read that
            // failed or for the store being at its bound on state rebuilds
            // or advances: the job ends transient, and another attempt may
            // get it through.
            metrics::inc_data_column_reconstructions("check_failed");
        } else {
            // Every rebuilt column was refused or had arrived meanwhile.
            metrics::inc_data_column_reconstructions("refused");
            report.settle();
        }
        return;
    }
    let columns = sidecars.len();
    metrics::inc_data_column_reconstructions("reconstructed");
    metrics::inc_data_columns_reconstructed(columns as u64);

    let gossip_eligible = gossip_eligible(&store, slot);
    let delivered = deliver(sidecars, gossip_eligible, p2p.as_ref(), chain.as_ref());
    info!(
        %slot,
        block_root = %ShortRoot(&root.0),
        columns,
        delivered,
        retry,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "Reconstructed missing data columns"
    );
    if delivered == "lost" {
        metrics::inc_data_column_reconstructions("lost");
    } else if !retry {
        report.settle();
    }
    // Otherwise the columns that passed are handed over, and the job ends
    // transient for the ones a failed read or the store's bound kept from
    // being judged: the next
    // attempt rebuilds those (the ones handed over are stored by then, or
    // dropped as `AlreadyStored` if not).
}

/// Whether a block at `slot` is still one whose columns gossip carries: above
/// the finalized checkpoint's epoch start slot, the bound below which fulu's
/// `data_column_sidecar_{subnet_id}` rule ignores a sidecar (and below which
/// the chain checks drop a gloas one that is not the finalized block's).
/// Gossip has no other age bound, so a block well behind the clock but not
/// yet finalized is still published: the rebuilt columns are exposed "as if
/// received over the network" (fulu `das-core.md`), whatever the execution
/// client ask's shorter horizon ([`beacon_blobs::MAX_ASK_AGE_SLOTS`]) is.
fn gossip_eligible(store: &Store, slot: u64) -> bool {
    store
        .latest_finalized()
        .is_ok_and(|finalized| slot > finalized.slot)
}

/// Why a reconstruction rebuilt nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotRebuilt {
    /// Every column was stored by the time the rows were read.
    Complete,
    /// The stored columns could not be read.
    ReadFailed,
    /// The stored columns do not recover the matrix (malformed, too few that
    /// decode, a block with no blobs).
    Unrecoverable,
}

impl NotRebuilt {
    fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::ReadFailed => "read_failed",
            Self::Unrecoverable => "failed",
        }
    }

    /// A read may succeed next time; the stored columns will not change.
    fn outcome(self) -> Outcome {
        match self {
            Self::ReadFailed => Outcome::Transient,
            Self::Complete | Self::Unrecoverable => Outcome::Settled,
        }
    }
}

/// Read `(slot, root)`'s stored columns, rebuild the missing ones and check
/// them. `Err` says why nothing is rebuilt.
fn rebuild(store: &Store, slot: u64, root: H256) -> Result<CheckedBuilt, NotRebuilt> {
    let rows = store
        .data_column_rows_for_strict(slot, &root)
        .inspect_err(|err| {
            error!(%slot, block_root = %ShortRoot(&root.0), %err, "Failed to read a block's stored data columns");
        })
        .map_err(|_| NotRebuilt::ReadFailed)?;
    let held: Vec<DataColumnSidecar> = rows
        .iter()
        .filter_map(|(index, ssz)| {
            store
                .decode_data_column_sidecar(slot, ssz)
                .inspect_err(
                    |err| warn!(%slot, index, %err, "A stored data column does not decode"),
                )
                .ok()
        })
        .collect();
    if held.len() >= NUMBER_OF_COLUMNS {
        return Err(NotRebuilt::Complete);
    }
    let present = mask_of(held.iter().map(DataColumnSidecar::index));
    let missing: Vec<u64> = (0..NUMBER_OF_COLUMNS as u64)
        .filter(|&index| column_bit(index).is_some_and(|bit| present & bit == 0))
        .collect();
    let rebuilt = reconstruct_missing_columns(&held, &missing)
        .inspect_err(|err| {
            warn!(%slot, block_root = %ShortRoot(&root.0), %err, "Data column reconstruction failed");
        })
        .map_err(|_| NotRebuilt::Unrecoverable)?;
    Ok(beacon_blobs::check_built(
        store,
        slot,
        root,
        rebuilt,
        BuiltColumns::Reconstruction,
    ))
}

/// Hand rebuilt `sidecars` over: to p2p for a block gossip still carries
/// ([`gossip_eligible`]), which records, publishes and forwards them, or
/// straight to the chain actor otherwise, or when there is no p2p layer.
/// Returns where they went, `"lost"` when the hand-over failed.
fn deliver(
    sidecars: Vec<DataColumnSidecar>,
    gossip_eligible: bool,
    p2p: Option<&BlockChainToP2PRef>,
    chain: Option<&P2PToBlockChainRef>,
) -> &'static str {
    match (gossip_eligible, p2p, chain) {
        (true, Some(p2p), _) | (false, Some(p2p), None) => {
            match p2p.check_data_column_sidecars(sidecars, SidecarOrigin::Reconstruction) {
                Ok(()) => "p2p",
                Err(err) => {
                    error!(%err, "Failed to hand reconstructed columns to P2P");
                    "lost"
                }
            }
        }
        (_, _, Some(chain)) => match chain.new_data_column_sidecars(sidecars) {
            Ok(()) => "chain",
            Err(err) => {
                error!(%err, "Failed to hand reconstructed columns to the chain");
                "lost"
            }
        },
        (_, None, None) => "lost",
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    use ethlambda_network_api::{
        AggregateArrival, BlockAnnouncement, BlockArrival, BlockSource, P2PToBlockChain,
    };
    use ethlambda_state_transition::beacon::gloas_block_production::gloas_data_column_sidecars;
    use ethlambda_state_transition::beacon::helpers::test_state;
    use ethlambda_state_transition::beacon::kzg;
    use ethlambda_types::attestation::{SignedAggregatedAttestation, SignedAttestation};
    use ethlambda_types::beacon::containers::{
        SignedAggregateAndProof, SignedBeaconBlock, SignedExecutionPayloadEnvelope, gloas,
    };
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::preset::BYTES_PER_BLOB;
    use ethlambda_types::beacon::primitives::{KzgCommitment, KzgProof, ValidatorIndex};
    use spawned_concurrency::error::ActorError;

    use crate::tests::{RecordingP2P, beacon_server_recording, beacon_store_with_config};
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_storage::{StorageBackend, StorageReadView, StorageWriteBatch, Table};
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::preset;
    use ethlambda_types::checkpoint::Checkpoint;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A chain actor stand-in that keeps every batch of sidecars it is
    /// handed.
    #[derive(Default)]
    pub(crate) struct RecordingChain(pub(crate) Mutex<Vec<Vec<DataColumnSidecar>>>);

    impl P2PToBlockChain for RecordingChain {
        fn new_block(
            &self,
            _: SignedBeaconBlock,
            _: BlockSource,
            _: BlockArrival,
            _: BlockAnnouncement,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_attestation(&self, _: SignedAttestation) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_aggregated_attestation(
            &self,
            _: SignedAggregatedAttestation,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_data_column_sidecars(
            &self,
            sidecars: Vec<DataColumnSidecar>,
        ) -> Result<(), ActorError> {
            self.0.lock().unwrap().push(sidecars);
            Ok(())
        }
        fn data_column_sidecars_awaiting_parent(
            &self,
            _: Vec<DataColumnSidecar>,
            _: ethlambda_network_api::HeaderSignature,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_beacon_aggregate(
            &self,
            _: Box<SignedAggregateAndProof>,
            _: Vec<ValidatorIndex>,
            _: AggregateArrival,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_execution_payload_envelope(
            &self,
            _: Box<SignedExecutionPayloadEnvelope>,
            _: BlockArrival,
            _: ethlambda_network_api::EnvelopeColumns,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_payload_attestation_message(
            &self,
            _: gloas::PayloadAttestationMessage,
            _: BlockArrival,
        ) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_proposer_preferences(&self, _: u64) -> Result<(), ActorError> {
            Ok(())
        }
        fn new_attester_slashing(
            &self,
            _: Box<ethlambda_types::beacon::containers::electra::AttesterSlashing>,
        ) -> Result<(), ActorError> {
            Ok(())
        }
    }

    /// A blob whose every field element is below the BLS modulus.
    pub(crate) fn blob(seed: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; BYTES_PER_BLOB];
        for (i, element) in bytes.chunks_mut(32).enumerate() {
            element[1] = seed;
            element[2] = i as u8;
            element[3] = (i >> 8) as u8;
        }
        bytes
    }

    const SLOT: u64 = 1;
    const ROOT: H256 = H256::repeat_byte(0x9a);

    /// A store holding an imported gloas block at [`SLOT`] whose bid commits
    /// to `blobs`, with its post-state, and every column of those blobs.
    fn gloas_block_and_columns(blobs: &[Vec<u8>]) -> (Store, Vec<DataColumnSidecar>) {
        // Gloas from genesis, so a stored row at slot 1 reads back as the
        // gloas sidecar it is.
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        gloas_block_and_columns_in(beacon_store_with_config(0, 0, config), blobs)
    }

    /// [`gloas_block_and_columns`], with the block at [`SLOT`] the finalized
    /// one: the store's finalized checkpoint names [`ROOT`] at the start of
    /// epoch 1, the boundary slots after [`SLOT`] having been skipped (a
    /// checkpoint anchor's shape).
    fn finalized_gloas_block_and_columns(blobs: &[Vec<u8>]) -> (Store, Vec<DataColumnSidecar>) {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let checkpoint_slot = preset::slots_per_epoch();
        let store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            0,
            config,
            ROOT,
            Checkpoint {
                root: ROOT,
                slot: checkpoint_slot,
            },
            checkpoint_slot,
        );
        gloas_block_and_columns_in(store, blobs)
    }

    fn gloas_block_and_columns_in(
        mut store: Store,
        blobs: &[Vec<u8>],
    ) -> (Store, Vec<DataColumnSidecar>) {
        let commitments: Vec<KzgCommitment> = blobs
            .iter()
            .map(|blob| kzg::blob_to_kzg_commitment(blob).unwrap())
            .collect();
        let mut block = gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot: SLOT,
                proposer_index: 0,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: Default::default(),
            },
            signature: Default::default(),
        };
        block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments = commitments.try_into().unwrap();
        store
            .insert_pending_block(ROOT, SignedBeaconBlock::Gloas(block))
            .expect("insert");
        store
            .insert_state(ROOT, test_state::with_validators_at(ForkName::Gloas, 1))
            .expect("insert");
        let proofs: Vec<KzgProof> = blobs
            .iter()
            .flat_map(|blob| kzg::compute_cells_and_kzg_proofs(blob).unwrap().1.to_vec())
            .collect();
        let columns = gloas_data_column_sidecars(ROOT, SLOT, blobs, &proofs)
            .expect("columns")
            .into_iter()
            .map(DataColumnSidecar::Gloas)
            .collect();
        (store, columns)
    }

    fn odd(columns: &[DataColumnSidecar]) -> Vec<DataColumnSidecar> {
        columns.iter().skip(1).step_by(2).cloned().collect()
    }

    fn even(columns: &[DataColumnSidecar]) -> Vec<DataColumnSidecar> {
        columns.iter().step_by(2).cloned().collect()
    }

    /// Polls until `done` holds, or a few seconds pass.
    async fn wait_until(done: impl Fn() -> bool) {
        for _ in 0..200 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn supernode() -> Vec<u64> {
        (0..NUMBER_OF_COLUMNS as u64).collect()
    }

    /// Half of a recent gloas block's columns: the rest are rebuilt, checked
    /// and handed to p2p, which records, publishes and forwards them as if
    /// gossiped. The block is tried once, whatever arrives after.
    #[tokio::test]
    async fn half_a_recent_blocks_columns_rebuild_the_rest_through_p2p() {
        let (store, columns) = gloas_block_and_columns(&[blob(1), blob(2)]);
        let (mut server, p2p) = beacon_server_recording(store);
        server.custody_columns = supernode();

        server.store_checked_columns(odd(&columns)).await;
        assert!(server.reconstructions.was_tried(&ROOT));
        wait_until(|| !p2p.checks.lock().unwrap().is_empty()).await;

        let checks = p2p.checks.lock().unwrap().clone();
        assert_eq!(
            checks,
            vec![even(&columns)],
            "exactly the missing half, rebuilt"
        );
        assert_eq!(
            *p2p.check_origins.lock().unwrap(),
            vec![SidecarOrigin::Reconstruction]
        );

        // The rebuilt half coming back (as p2p forwards it) completes the
        // block, and no second reconstruction is scheduled.
        server.store_checked_columns(even(&columns)).await;
        assert_eq!(server.column_masks.get(SLOT, &ROOT), Some(ALL_COLUMNS));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(p2p.checks.lock().unwrap().len(), 1);
    }

    /// A block far behind the clock but not finalized is still one gossip
    /// carries: its rebuilt columns are rebuilt at once (no wait, nothing is
    /// left in flight for it) and handed to p2p to publish, as fulu's
    /// "expose as if received over the network" asks, however far past the
    /// execution client ask's horizon it is.
    #[tokio::test]
    async fn an_old_unfinalized_blocks_rebuilt_columns_are_still_gossiped() {
        let (mut store, columns) = gloas_block_and_columns(&[blob(3)]);
        let config = store.config();
        store
            .set_time_ms(100 * config.slot_duration_ms)
            .expect("clock");
        let (mut server, p2p) = beacon_server_recording(store);
        server.custody_columns = supernode();
        let chain = Arc::new(RecordingChain::default());
        server.own = Some(chain.clone());

        server.store_checked_columns(odd(&columns)).await;
        wait_until(|| !p2p.checks.lock().unwrap().is_empty()).await;

        assert_eq!(*p2p.checks.lock().unwrap(), vec![even(&columns)]);
        assert_eq!(
            *p2p.check_origins.lock().unwrap(),
            vec![SidecarOrigin::Reconstruction]
        );
        assert!(chain.0.lock().unwrap().is_empty(), "nothing skips p2p");
    }

    /// The finalized block itself (a checkpoint anchor whose gloas envelope
    /// waits on its columns) is still rebuilt, but gossip no longer carries
    /// it: its rebuilt columns go straight to the chain actor, and nothing is
    /// published.
    #[tokio::test]
    async fn the_finalized_blocks_rebuilt_columns_go_to_the_chain_without_gossip() {
        let (mut store, columns) = finalized_gloas_block_and_columns(&[blob(3)]);
        let config = store.config();
        store
            .set_time_ms(100 * config.slot_duration_ms)
            .expect("clock");
        let (mut server, p2p) = beacon_server_recording(store);
        server.custody_columns = supernode();
        let chain = Arc::new(RecordingChain::default());
        server.own = Some(chain.clone());

        server.store_checked_columns(odd(&columns)).await;
        wait_until(|| !chain.0.lock().unwrap().is_empty()).await;

        assert_eq!(*chain.0.lock().unwrap(), vec![even(&columns)]);
        assert!(p2p.checks.lock().unwrap().is_empty(), "nothing gossiped");

        // Finality pruning keeps the finalized block's record, so its
        // envelope's redrive does not schedule it a second time.
        server
            .reconstructions
            .prune_at_or_below(preset::slots_per_epoch(), ROOT);
        assert!(server.reconstructions.was_tried(&ROOT));
        server.maybe_schedule_reconstruction(SLOT, ROOT, mask_of((0..64).map(|n| 2 * n + 1)));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(chain.0.lock().unwrap().len(), 1, "no second reconstruction");
    }

    /// Only a supernode reconstructs, and only from half of the columns.
    #[tokio::test]
    async fn fewer_than_half_or_a_partial_custody_schedules_nothing() {
        let (store, columns) = gloas_block_and_columns(&[blob(4)]);
        let (mut server, _p2p) = beacon_server_recording(store);
        server.custody_columns = supernode();
        server.store_checked_columns(columns[..63].to_vec()).await;
        assert!(!server.reconstructions.was_tried(&ROOT));

        let (store, columns) = gloas_block_and_columns(&[blob(4)]);
        let (mut server, _p2p) = beacon_server_recording(store);
        server.custody_columns = (0..8).collect();
        server.store_checked_columns(odd(&columns)).await;
        assert!(!server.reconstructions.was_tried(&ROOT));
    }

    /// A job for `root`, claimed from `reconstructions`, as
    /// [`BlockChainServer::maybe_schedule_reconstruction`] builds it.
    fn job_for(
        reconstructions: &Reconstructions,
        store: Store,
        masks: ColumnMasks,
        p2p: Option<BlockChainToP2PRef>,
    ) -> Job {
        let job = reconstructions.claim(SLOT, ROOT).expect("an attempt");
        Job {
            store,
            masks,
            report: JobReport {
                reconstructions: reconstructions.clone(),
                root: ROOT,
                job,
                outcome: Outcome::Transient,
            },
            permits: Arc::new(Semaphore::new(1)),
            p2p,
            chain: None,
            slot: SLOT,
            root: ROOT,
            wait: Duration::from_millis(20),
        }
    }

    /// A reconstruction that runs once every column is in rebuilds nothing:
    /// the masks say so before a single row is read. That ends the block's
    /// tries for good.
    #[tokio::test]
    async fn a_block_complete_by_the_time_it_runs_is_skipped() {
        let (store, _columns) = gloas_block_and_columns(&[blob(5)]);
        let masks = ColumnMasks::default();
        masks.add(&store, SLOT, &ROOT, ALL_COLUMNS);
        let p2p = Arc::new(RecordingP2P::default());
        let reconstructions = Reconstructions::default();
        run(job_for(&reconstructions, store, masks, Some(p2p.clone()))).await;
        assert!(p2p.checks.lock().unwrap().is_empty());
        assert_eq!(reconstructions.claim(SLOT, ROOT), None, "settled");
    }

    /// A job whose block finality passed while it waited for its permit
    /// rebuilds nothing once it holds one, even when nothing cancelled it.
    #[tokio::test]
    async fn a_job_finality_passed_while_it_waited_rebuilds_nothing() {
        let (store, columns) = gloas_block_and_columns(&[blob(5)]);
        let all: Vec<&DataColumnSidecar> = columns.iter().collect();
        store.put_data_columns(&all[..64]).unwrap();
        let p2p = Arc::new(RecordingP2P::default());
        let reconstructions = Reconstructions::default();
        let job = job_for(
            &reconstructions,
            store,
            ColumnMasks::default(),
            Some(p2p.clone()),
        );
        reconstructions.prune_at_or_below(SLOT, H256::repeat_byte(0x01));
        run(job).await;
        assert!(p2p.checks.lock().unwrap().is_empty());
    }

    /// Rebuilt columns the chain checks could not judge (a read failed in
    /// them: here the block's row does not decode) end the job transient
    /// rather than settled: nothing is handed over, and the block is claimed
    /// again. Once the read succeeds, the next attempt rebuilds the missing
    /// half and hands it over, which settles the block.
    #[tokio::test]
    async fn columns_a_failed_read_kept_from_being_judged_are_rebuilt_again() {
        let backend = Arc::new(InMemoryBackend::default());
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let store = Store::init_beacon(
            backend.clone(),
            0,
            config,
            H256::ZERO,
            Checkpoint::default(),
            0,
        );
        let (store, columns) = gloas_block_and_columns_in(store, &[blob(11)]);
        let held = odd(&columns);
        let held: Vec<&DataColumnSidecar> = held.iter().collect();
        store.put_data_columns(&held).unwrap();

        // A `BlockHeaders` key is the root's SSZ encoding, its 32 bytes.
        let key = ROOT.0.to_vec();
        let mut block_row = None;
        backend
            .begin_read()
            .unwrap()
            .read(Table::BlockHeaders, &key, &mut |bytes| {
                block_row = Some(bytes.to_vec());
                Ok(())
            })
            .unwrap();
        let block_row = block_row.expect("the block is stored");
        let put_block_row = |value: Vec<u8>| {
            let mut batch = backend.begin_write().unwrap();
            batch
                .put_batch(Table::BlockHeaders, vec![(key.clone(), value)])
                .unwrap();
            batch.commit().unwrap();
        };

        // A row that decodes as no block: the block lookup fails, which the
        // checks answer `Ignore(Internal)` for every rebuilt column.
        put_block_row(vec![0xff]);
        let checked = rebuild(&store, SLOT, ROOT).unwrap();
        assert!(checked.kept.is_empty());
        assert!(checked.retry, "a failed read is not a verdict");

        let p2p = Arc::new(RecordingP2P::default());
        let reconstructions = Reconstructions::default();
        let job = job_for(
            &reconstructions,
            store.clone(),
            ColumnMasks::default(),
            Some(p2p.clone()),
        );
        run(job).await;
        assert!(p2p.checks.lock().unwrap().is_empty(), "nothing handed over");

        // The read succeeds again: the block gets another attempt
        // (`job_for` claims it), which rebuilds and hands over the rest.
        put_block_row(block_row);
        let job = job_for(
            &reconstructions,
            store,
            ColumnMasks::default(),
            Some(p2p.clone()),
        );
        run(job).await;
        assert_eq!(*p2p.checks.lock().unwrap(), vec![even(&columns)]);
        assert_eq!(reconstructions.claim(SLOT, ROOT), None, "settled");
    }

    /// The rebuild itself: complete when every column is stored, the missing
    /// half when half is, and nothing from fewer than half.
    #[tokio::test]
    async fn the_rebuild_reads_what_is_stored_and_builds_only_what_is_missing() {
        let (store, columns) = gloas_block_and_columns(&[blob(6), blob(7)]);
        let all: Vec<&DataColumnSidecar> = columns.iter().collect();
        store.put_data_columns(&all[..40]).unwrap();
        assert_eq!(rebuild(&store, SLOT, ROOT), Err(NotRebuilt::Unrecoverable));
        store.put_data_columns(&all[40..64]).unwrap();
        let checked = rebuild(&store, SLOT, ROOT).unwrap();
        assert_eq!(checked.kept, columns[64..].to_vec());
        assert!(!checked.retry);
        store.put_data_columns(&all[64..]).unwrap();
        assert_eq!(rebuild(&store, SLOT, ROOT), Err(NotRebuilt::Complete));
    }

    /// One delivery repeating a column, and a column already stored, write
    /// each column once, in one batch, and the mask follows the table.
    #[tokio::test]
    async fn checked_columns_are_stored_once_and_the_mask_follows() {
        let (store, columns) = gloas_block_and_columns(&[blob(8)]);
        let (mut server, _p2p) = beacon_server_recording(store);
        server.custody_columns = vec![1, 2, 3];

        let first = vec![columns[1].clone(), columns[2].clone(), columns[1].clone()];
        server.store_checked_columns(first).await;
        assert_eq!(server.column_masks.get(SLOT, &ROOT), Some(mask_of([1, 2])));
        assert!(!server.custody_columns_present(SLOT, &ROOT));

        server
            .store_checked_columns(vec![columns[2].clone(), columns[3].clone()])
            .await;
        assert_eq!(
            server.column_masks.get(SLOT, &ROOT),
            Some(mask_of([1, 2, 3]))
        );
        assert_eq!(
            server.store.data_column_indices_for(SLOT, &ROOT).unwrap(),
            vec![1, 2, 3]
        );
        assert!(server.custody_columns_present(SLOT, &ROOT));
        // The mask the actor keeps is the table's.
        assert_eq!(
            stored_mask(&server.store, SLOT, &ROOT).unwrap(),
            mask_of([1, 2, 3])
        );
    }

    /// Adding to a block whose entry was evicted (or never loaded) reloads
    /// it from the table first: the columns stored before the new ones stay
    /// in the mask, rather than a fresh entry of the new bits alone calling
    /// them missing. The map stays at its cap.
    #[tokio::test]
    async fn adding_to_an_evicted_block_keeps_the_columns_stored_before() {
        let (store, columns) = gloas_block_and_columns(&[blob(9)]);
        let all: Vec<&DataColumnSidecar> = columns.iter().collect();
        let masks = ColumnMasks::default();
        store.put_data_columns(&all[..3]).unwrap();
        assert_eq!(masks.get_or_load(&store, SLOT, &ROOT), mask_of(0..3));

        // Evicted by a batch spanning more blocks than the map holds.
        {
            let mut map = masks.lock();
            map.clear();
            for n in 0..MAX_COLUMN_MASKS {
                map.insert((SLOT + 1 + n as u64, root_of(n as u64)), 1);
            }
        }
        store.put_data_columns(&all[5..6]).unwrap();
        let bit = column_bit(5).unwrap();
        assert_eq!(masks.add(&store, SLOT, &ROOT, bit), mask_of([0, 1, 2, 5]));
        assert!(masks.len() <= MAX_COLUMN_MASKS);
        assert_eq!(masks.get(SLOT, &ROOT), Some(mask_of([0, 1, 2, 5])));
    }

    /// A backend whose scans of `table` fail while `failing` is set, as a
    /// RocksDB iterator whose blob file cannot be read does.
    pub(crate) struct FailingScans {
        pub(crate) inner: InMemoryBackend,
        pub(crate) table: Table,
        pub(crate) failing: Arc<AtomicBool>,
    }

    struct FailingScanView<'a> {
        inner: Box<dyn StorageReadView + 'a>,
        table: Table,
        failing: Arc<AtomicBool>,
    }

    type BackendError = Box<dyn std::error::Error + Send + Sync>;

    impl StorageBackend for FailingScans {
        fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
            Ok(Box::new(FailingScanView {
                inner: self.inner.begin_read()?,
                table: self.table,
                failing: Arc::clone(&self.failing),
            }))
        }

        fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    impl FailingScanView<'_> {
        fn fails(&self, table: Table) -> bool {
            table == self.table && self.failing.load(Ordering::SeqCst)
        }
    }

    impl StorageReadView for FailingScanView<'_> {
        fn read(
            &self,
            table: Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
        ) -> Result<bool, BackendError> {
            self.inner.read(table, key, read_fn)
        }

        fn prefix_iterator(
            &self,
            table: Table,
            prefix: &[u8],
        ) -> Result<
            Box<dyn Iterator<Item = Result<ethlambda_storage::StorageEntry, BackendError>> + '_>,
            BackendError,
        > {
            if self.fails(table) {
                return Err("blob file unreadable".into());
            }
            self.inner.prefix_iterator(table, prefix)
        }

        fn prefix_keys(
            &self,
            table: Table,
            prefix: &[u8],
        ) -> Result<Box<dyn Iterator<Item = ethlambda_storage::StorageKeyResult> + '_>, BackendError>
        {
            if self.fails(table) {
                // The scan starts, then fails partway, after one key.
                let first = self.inner.prefix_keys(table, prefix)?.next();
                let failed: ethlambda_storage::StorageKeyResult =
                    Err("blob file unreadable".into());
                return Ok(Box::new(first.into_iter().chain(std::iter::once(failed))));
            }
            self.inner.prefix_keys(table, prefix)
        }

        fn first_at_or_after(
            &self,
            table: Table,
            key: &[u8],
        ) -> Result<Option<ethlambda_storage::StorageEntry>, BackendError> {
            self.inner.first_at_or_after(table, key)
        }
    }

    /// A scan of a block's column keys that fails partway is not kept as the
    /// block's mask: the look answers no column and keeps no entry, and the
    /// next look, once reads succeed, loads the whole mask. An add over a
    /// failed read counts only the columns just written, and keeps nothing.
    #[test]
    fn a_failed_column_scan_is_never_kept_as_the_blocks_mask() {
        let failing = Arc::new(AtomicBool::new(false));
        let backend = Arc::new(FailingScans {
            inner: InMemoryBackend::default(),
            table: Table::DataColumns,
            failing: Arc::clone(&failing),
        });
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let store = Store::init_beacon(backend, 0, config, H256::ZERO, Checkpoint::default(), 0);
        let (_, columns) = gloas_block_and_columns(&[blob(10)]);
        let all: Vec<&DataColumnSidecar> = columns.iter().collect();
        store.put_data_columns(&all[..4]).unwrap();
        let masks = ColumnMasks::default();

        failing.store(true, Ordering::SeqCst);
        assert!(stored_mask(&store, SLOT, &ROOT).is_err());
        assert_eq!(masks.get_or_load(&store, SLOT, &ROOT), 0);
        assert_eq!(masks.get(SLOT, &ROOT), None, "nothing kept");
        let bit = column_bit(9).unwrap();
        assert_eq!(masks.add(&store, SLOT, &ROOT, bit), bit);
        assert_eq!(masks.get(SLOT, &ROOT), None, "nothing kept");

        failing.store(false, Ordering::SeqCst);
        assert_eq!(masks.get_or_load(&store, SLOT, &ROOT), mask_of(0..4));
        assert_eq!(masks.get(SLOT, &ROOT), Some(mask_of(0..4)));
    }

    /// A distinct root per `n`.
    fn root_of(n: u64) -> H256 {
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&n.to_be_bytes());
        H256::from(bytes)
    }

    #[test]
    fn masks_and_bits_agree_on_every_column_and_nothing_past_them() {
        assert_eq!(column_bit(0), Some(1));
        assert_eq!(column_bit(127), Some(1 << 127));
        assert_eq!(column_bit(128), None);
        assert_eq!(column_bit(u64::MAX), None);
        assert_eq!(mask_of(0..128), ALL_COLUMNS);
        assert_eq!(mask_of([3, 3, 200]), 1 << 3);

        let present = mask_of([1, 5, 9]);
        assert!(has_every_column(present, &[5, 1]));
        assert!(!has_every_column(present, &[5, 2]));
        assert!(has_every_column(present, &[]));
        assert!(!has_every_column(ALL_COLUMNS, &[128]));
        assert_eq!(missing_from(present, &[9, 2, 1, 130]), vec![2, 130]);
    }

    #[test]
    fn the_wait_runs_to_a_sixth_of_the_slot_and_a_grace_past_the_threshold() {
        // Mainnet: 12 s slots, so a sixth is 2 s in and the grace is 1 s.
        let wait = |now, recent| reconstruction_wait(now, 10_000, 12_000, recent);
        // Half the columns in at the slot's start: the slot point decides.
        assert_eq!(wait(10_000, true), Duration::from_millis(2_000));
        assert_eq!(wait(10_500, true), Duration::from_millis(1_500));
        // Half in close to the slot point, or past it (a gloas block's
        // columns, due with the payload half a slot in): the grace decides.
        assert_eq!(wait(11_500, true), Duration::from_millis(1_000));
        assert_eq!(wait(16_000, true), Duration::from_millis(1_000));
        // A block ahead of the clock waits for its own slot's point.
        assert_eq!(wait(9_000, true), Duration::from_millis(3_000));
        // A block whose columns are no longer on gossip (range sync): at once.
        assert_eq!(wait(10_000, false), Duration::ZERO);
        assert_eq!(wait(1_000_000, false), Duration::ZERO);
    }

    /// A block is tried once while a try is queued or running, and never
    /// again once one settles it; finality forgets it.
    #[test]
    fn a_block_is_tried_once_until_finality_forgets_it() {
        let tried = Reconstructions::default();
        let root = H256::repeat_byte(1);
        let job = tried.claim(10, root).expect("first try");
        assert_eq!(tried.claim(10, root), None, "queued or running");
        tried.finish(&root, job, Outcome::Settled);
        assert_eq!(tried.claim(10, root), None, "settled");
        assert!(tried.claim(11, H256::repeat_byte(2)).is_some());

        tried.prune_at_or_below(10, H256::repeat_byte(9));
        assert!(!tried.was_tried(&root));
        assert!(tried.was_tried(&H256::repeat_byte(2)));
    }

    /// A try that fails for a reason that may pass (a store read, the
    /// blocking task, the hand-over) gives the block another, up to
    /// `MAX_RECONSTRUCTION_ATTEMPTS` in all; a report from a job that is no
    /// longer the block's active one changes nothing.
    #[test]
    fn a_transient_failure_is_retried_up_to_the_attempt_cap() {
        let tried = Reconstructions::default();
        let root = H256::repeat_byte(3);
        let mut last = None;
        for attempt in 0..MAX_RECONSTRUCTION_ATTEMPTS {
            let job = tried
                .claim(10, root)
                .unwrap_or_else(|| panic!("attempt {attempt} is granted"));
            // A stale report (the previous job's) does not end this one.
            if let Some(previous) = last {
                tried.finish(&root, previous, Outcome::Settled);
                assert_eq!(tried.claim(10, root), None, "still running");
            }
            tried.finish(&root, job, Outcome::Transient);
            last = Some(job);
        }
        assert_eq!(tried.claim(10, root), None, "every attempt spent");

        // A report through the drop guard of a job that returned early, or
        // was cancelled, counts as transient.
        let other = H256::repeat_byte(4);
        let job = tried.claim(10, other).unwrap();
        drop(JobReport {
            reconstructions: tried.clone(),
            root: other,
            job,
            outcome: Outcome::Transient,
        });
        assert!(tried.claim(10, other).is_some(), "tried again");
    }

    /// At most `MAX_QUEUED_RECONSTRUCTIONS` jobs are queued or running; a
    /// block turned away for a full queue keeps every attempt it had, and is
    /// granted one as soon as a place frees.
    #[test]
    fn the_queue_is_bounded_and_a_full_queue_costs_no_attempt() {
        let tried = Reconstructions::default();
        let jobs: Vec<(H256, u64)> = (0..MAX_QUEUED_RECONSTRUCTIONS as u64)
            .map(|n| (root_of(n), tried.claim(10, root_of(n)).unwrap()))
            .collect();
        let waiting = H256::repeat_byte(0xee);
        assert_eq!(tried.claim(10, waiting), None, "queue full");
        assert!(!tried.was_tried(&waiting));

        let (root, job) = jobs[0];
        tried.finish(&root, job, Outcome::Settled);
        assert!(tried.claim(10, waiting).is_some());
    }

    /// Finality standing still fills the record, and a new block is still
    /// tried: the oldest block that ended for good gives it its place, then the
    /// oldest one waiting for another try, and never one with a job. The record
    /// stays at its cap.
    #[test]
    fn a_full_record_gives_a_new_block_the_oldest_ones_place() {
        let tried = Reconstructions::default();
        let (running, waiting) = (root_of(0), root_of(1));
        let job = tried.claim(1, running).expect("a try");
        let failed = tried.claim(2, waiting).expect("a try");
        tried.finish(&waiting, failed, Outcome::Transient);
        for n in 2..MAX_TRACKED_RECONSTRUCTIONS as u64 {
            let job = tried.claim(10 + n, root_of(n)).expect("a try");
            tried.finish(&root_of(n), job, Outcome::Settled);
        }
        let tracked = || tried.lock().blocks.len();
        assert_eq!(tracked(), MAX_TRACKED_RECONSTRUCTIONS);

        // Every new block is tried, the oldest settled one forgotten for it.
        for n in 0..3 {
            let new = root_of(1_000_000 + n);
            let claimed = tried.claim(20_000 + n, new).expect("a new block is tried");
            assert!(tried.still_wanted(20_000 + n, &new, claimed));
            tried.finish(&new, claimed, Outcome::Settled);
            assert_eq!(tracked(), MAX_TRACKED_RECONSTRUCTIONS);
            assert!(!tried.was_tried(&root_of(2 + n)), "the oldest");
            assert!(tried.was_tried(&root_of(3 + n)), "and no other");
        }
        assert!(tried.still_wanted(1, &running, job), "its job goes on");
        assert!(tried.was_tried(&waiting));

        // With none settled left, one waiting for another try goes.
        tried
            .lock()
            .blocks
            .retain(|_, tracked| !matches!(tracked.attempt, Attempt::Settled));
        for n in 0..(MAX_TRACKED_RECONSTRUCTIONS - 2) as u64 {
            let root = root_of(2_000_000 + n);
            let job = tried.claim(30_000, root).expect("a try");
            tried.finish(&root, job, Outcome::Transient);
        }
        assert_eq!(tracked(), MAX_TRACKED_RECONSTRUCTIONS);
        assert!(tried.claim(40_000, H256::repeat_byte(0xee)).is_some());
        assert_eq!(tracked(), MAX_TRACKED_RECONSTRUCTIONS);
        assert!(!tried.was_tried(&waiting));
        assert!(tried.still_wanted(1, &running, job));
    }

    /// Finality cancels the queued and running jobs of every block it passed
    /// and forgets them, but keeps the finalized block's own record and lets
    /// its job run.
    #[tokio::test]
    async fn finality_cancels_obsolete_jobs_and_keeps_the_finalized_blocks() {
        let tried = Reconstructions::default();
        let spawn_for = |slot: u64, root: H256| {
            let job = tried.claim(slot, root).expect("a try");
            let handle = tokio::spawn(tokio::time::sleep(Duration::from_secs(3600)));
            tried.attach(&root, job, handle.abort_handle());
            handle
        };
        let obsolete = H256::repeat_byte(5);
        let finalized = H256::repeat_byte(6);
        let unfinalized = H256::repeat_byte(7);
        let obsolete_job = spawn_for(8, obsolete);
        let finalized_job = spawn_for(9, finalized);
        let unfinalized_job = spawn_for(11, unfinalized);

        tried.prune_at_or_below(10, finalized);

        assert!(obsolete_job.await.unwrap_err().is_cancelled());
        assert!(!tried.was_tried(&obsolete));
        assert!(tried.was_tried(&finalized));
        assert!(tried.was_tried(&unfinalized));
        assert!(!finalized_job.is_finished());
        assert!(!unfinalized_job.is_finished());
        assert_eq!(tried.claim(9, finalized), None, "no second job for it");
        finalized_job.abort();
        unfinalized_job.abort();
    }

    #[test]
    fn the_mask_map_evicts_its_oldest_slot_at_the_cap() {
        let masks = ColumnMasks::default();
        {
            let mut map = masks.lock();
            for n in 0..MAX_COLUMN_MASKS {
                map.insert((10 + (n % 2) as u64, root_of(n as u64)), 1);
            }
        }
        let mut map = masks.lock();
        ColumnMasks::make_room(&mut map);
        assert!(map.len() < MAX_COLUMN_MASKS);
        assert!(map.keys().all(|&(slot, _)| slot == 11));
        drop(map);

        masks.prune_at_or_below(11);
        assert_eq!(masks.len(), 0);
    }
}
