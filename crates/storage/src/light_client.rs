//! What a full node keeps for light clients: additive rows in
//! `Table::Metadata`, every key under `beacon_api/v1/lc/`, and the latest
//! updates, already encoded, in memory.
//!
//! The chain actor's collector (`ethlambda_blockchain::light_client`) derives
//! all of it from imported blocks and their states; this module only holds it.
//! Nothing here is consensus state: losing every row costs the data of periods
//! whose states are already pruned, never a wrong block.
//!
//! # Compatibility
//!
//! As for the Beacon API's other indexes (see [`crate::beacon_api_index`]):
//! additive keys in an existing table, so [`crate::DB_VERSION`] stays where it
//! is, an older build opens the directory and never looks at them, and a
//! directory written before they existed is filled in from the states it still
//! holds. [`LIGHT_CLIENT_INDEX_REVISION`] versions these rows alone, so
//! changing their encoding rebuilds them without touching the other indexes.
//!
//! # Keys
//!
//! | Key | Value |
//! |---|---|
//! | `beacon_api/v1/lc/bootstrap/<root>` | fork, slot, `LightClientBootstrap` SSZ |
//! | `beacon_api/v1/lc/best/<period be>` | [`UpdateProvenance`], `LightClientUpdate` SSZ |
//! | `beacon_api/v1/lc/candidate/<period be>/<signature root>` | the same |
//! | `beacon_api/v1/lc/latest_finality` | [`UpdateProvenance`], `LightClientFinalityUpdate` SSZ |
//! | `beacon_api/v1/lc/latest_optimistic` | [`UpdateProvenance`], `LightClientOptimisticUpdate` SSZ |
//! | `beacon_api/v1/lc/unfinalized/<slot be>/<root>` | empty: a bootstrap finality has not judged yet |
//! | `beacon_api/v1/lc/collected` | the root of the last head collected, 32 bytes |
//! | `beacon_api/v1/lc/collected_from` | the slot every canonical block since which was collected as it was imported, 8 bytes |
//! | `beacon_api/v1/lc/index_state` | [`IndexState`] |
//!
//! Periods and slots are big-endian, so a scan returns them in order.
//!
//! # Writing
//!
//! The collector and the backfill both read rows, decide, and write them back,
//! on different threads, so each does so holding the [`LightClientWriter`].
//! Everything one decision changes goes into one [`LightClientBatch`], which
//! commits whole: a reader never finds a period's best update replaced while
//! the latest one still names the branch it was replaced for.

use std::{
    collections::BTreeMap,
    sync::{Arc, MutexGuard, PoisonError},
};

use arc_swap::{ArcSwap, Guard};
use bytes::Bytes;
use ethlambda_types::{beacon::fork::ForkName, primitives::H256};

use crate::{
    StorageReadView, Store, Table, api::StorageReadViewExt as _, beacon_api_index::IndexState,
    error::Error,
};

/// Every key this module writes starts with this.
const PREFIX: &[u8] = b"beacon_api/v1/lc/";
const BOOTSTRAP: &[u8] = b"beacon_api/v1/lc/bootstrap/";
const BEST: &[u8] = b"beacon_api/v1/lc/best/";
const CANDIDATE: &[u8] = b"beacon_api/v1/lc/candidate/";
const LATEST_FINALITY: &[u8] = b"beacon_api/v1/lc/latest_finality";
const LATEST_OPTIMISTIC: &[u8] = b"beacon_api/v1/lc/latest_optimistic";
const UNFINALIZED: &[u8] = b"beacon_api/v1/lc/unfinalized/";
const COLLECTED: &[u8] = b"beacon_api/v1/lc/collected";
const COLLECTED_FROM: &[u8] = b"beacon_api/v1/lc/collected_from";
const INDEX_STATE: &[u8] = b"beacon_api/v1/lc/index_state";

/// The encoding revision of every row above, kept in their own
/// [`IndexState`]. A directory whose rows are of another revision has them
/// deleted and collected again; that is the only time they are deleted
/// together; a row of this revision that does not read is repaired alone
/// ([`LightClientWriter::repair`]).
pub const LIGHT_CLIENT_INDEX_REVISION: u64 = 1;

/// Which blocks an update was derived from, and everything its ranking
/// compares, so a kept update is checked against the canonical chain and
/// against a candidate without decoding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateProvenance {
    /// The attested block's fork, whose schema the update is in.
    pub fork: ForkName,
    /// The block whose sync aggregate the update carries. The update is on the
    /// canonical chain exactly when this block is.
    pub signature_root: H256,
    /// The block that aggregate signs, the signature block's parent.
    pub attested_root: H256,
    /// The finalized root the attested state commits to, when the update
    /// proves one: zero while that is still genesis's empty checkpoint.
    pub finalized_root: Option<H256>,
    pub signature_slot: u64,
    pub attested_slot: u64,
    /// The finalized header's slot; zero when the update has none.
    pub finalized_slot: u64,
    /// How many of the sync committee's seats signed, and how many it has.
    pub participants: u32,
    pub committee_size: u32,
    /// Whether the update proves the next sync committee.
    pub has_next_sync_committee: bool,
}

const PROVENANCE_LEN: usize = 1 + 3 * 32 + 3 * 8 + 2 * 4 + 1;
const FLAG_FINALITY: u8 = 1 << 0;
const FLAG_NEXT_SYNC_COMMITTEE: u8 = 1 << 1;

impl UpdateProvenance {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.fork.selector());
        out.extend_from_slice(&self.signature_root.0);
        out.extend_from_slice(&self.attested_root.0);
        out.extend_from_slice(&self.finalized_root.unwrap_or_default().0);
        out.extend_from_slice(&self.signature_slot.to_be_bytes());
        out.extend_from_slice(&self.attested_slot.to_be_bytes());
        out.extend_from_slice(&self.finalized_slot.to_be_bytes());
        out.extend_from_slice(&self.participants.to_be_bytes());
        out.extend_from_slice(&self.committee_size.to_be_bytes());
        let mut flags = 0;
        if self.finalized_root.is_some() {
            flags |= FLAG_FINALITY;
        }
        if self.has_next_sync_committee {
            flags |= FLAG_NEXT_SYNC_COMMITTEE;
        }
        out.push(flags);
    }

    /// The provenance a row starts with, and the SSZ that follows it. `None`
    /// for a row [`Self::encode_into`] would not have written: cut short, of a
    /// fork with no light client data, or with an unknown flag.
    fn split(row: &[u8]) -> Option<(Self, &[u8])> {
        let (header, ssz) = row.split_at_checked(PROVENANCE_LEN)?;
        let root_at = |at: usize| Some(H256(header.get(at..at + 32)?.try_into().ok()?));
        let u64_at = |at: usize| Some(u64::from_be_bytes(header.get(at..at + 8)?.try_into().ok()?));
        let u32_at = |at: usize| Some(u32::from_be_bytes(header.get(at..at + 4)?.try_into().ok()?));
        let flags = header[PROVENANCE_LEN - 1];
        if flags & !(FLAG_FINALITY | FLAG_NEXT_SYNC_COMMITTEE) != 0 || ssz.is_empty() {
            return None;
        }
        let finalized_root = root_at(65)?;
        let provenance = Self {
            fork: light_client_fork(header[0])?,
            signature_root: root_at(1)?,
            attested_root: root_at(33)?,
            finalized_root: (flags & FLAG_FINALITY != 0).then_some(finalized_root),
            signature_slot: u64_at(97)?,
            attested_slot: u64_at(105)?,
            finalized_slot: u64_at(113)?,
            participants: u32_at(121)?,
            committee_size: u32_at(125)?,
            has_next_sync_committee: flags & FLAG_NEXT_SYNC_COMMITTEE != 0,
        };
        Some((provenance, ssz))
    }
}

/// The fork a row's tag names, unless it has no light client data.
fn light_client_fork(selector: u8) -> Option<ForkName> {
    ForkName::from_selector(selector)
        .filter(|fork| !matches!(fork, ForkName::Phase0 | ForkName::Lean))
}

/// An update as a row holds it: its SSZ, with no fork selector or length, and
/// where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredUpdate {
    pub provenance: UpdateProvenance,
    pub ssz: Vec<u8>,
}

impl StoredUpdate {
    fn encode(&self) -> Vec<u8> {
        let mut row = Vec::with_capacity(PROVENANCE_LEN + self.ssz.len());
        self.provenance.encode_into(&mut row);
        row.extend_from_slice(&self.ssz);
        row
    }

    fn decode(row: &[u8]) -> Option<Self> {
        let (provenance, ssz) = UpdateProvenance::split(row)?;
        Some(Self {
            provenance,
            ssz: ssz.to_vec(),
        })
    }
}

/// A bootstrap as its row holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBootstrap {
    pub fork: ForkName,
    /// The trusted block's slot.
    pub slot: u64,
    pub ssz: Vec<u8>,
}

const BOOTSTRAP_HEADER_LEN: usize = 1 + 8;

impl StoredBootstrap {
    fn encode(&self) -> Vec<u8> {
        let mut row = Vec::with_capacity(BOOTSTRAP_HEADER_LEN + self.ssz.len());
        row.push(self.fork.selector());
        row.extend_from_slice(&self.slot.to_be_bytes());
        row.extend_from_slice(&self.ssz);
        row
    }

    fn decode(row: &[u8]) -> Option<Self> {
        let (header, ssz) = row.split_at_checked(BOOTSTRAP_HEADER_LEN)?;
        if ssz.is_empty() {
            return None;
        }
        Some(Self {
            fork: light_client_fork(header[0])?,
            slot: u64::from_be_bytes(header[1..].try_into().ok()?),
            ssz: ssz.to_vec(),
        })
    }
}

/// A light client update in both of the Beacon API's encodings, made once when
/// it is collected. A response takes a clone of the [`Bytes`], which shares
/// the allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedUpdate {
    /// The attested block's fork, which a response is tagged with.
    pub fork: ForkName,
    /// The whole JSON body, `{"version":"…","data":{…}}`.
    pub json: Bytes,
    /// The container's SSZ alone.
    pub ssz: Bytes,
    pub attested_root: H256,
    /// The finalized root the update proves; always `None` on an optimistic
    /// update.
    pub finalized_root: Option<H256>,
    pub signature_slot: u64,
    /// Whether at least two thirds of the sync committee signed.
    pub has_supermajority: bool,
}

/// The latest finality and optimistic updates of the canonical chain, replaced
/// together, so no reader pairs one branch's finality update with another's
/// optimistic one.
#[derive(Debug, Clone, Default)]
pub struct LatestLightClient {
    pub finality: Option<Arc<EncodedUpdate>>,
    pub optimistic: Option<Arc<EncodedUpdate>>,
    /// How many times the pair has been replaced since the node started.
    pub generation: u64,
}

/// A handle on the latest updates alone, for a reader that needs nothing else
/// of the [`Store`]. Cloning it and loading through it never reads storage or
/// waits for a writer.
#[derive(Debug, Clone, Default)]
pub struct LatestLightClientHandle(Arc<ArcSwap<LatestLightClient>>);

impl LatestLightClientHandle {
    /// The updates as last published.
    pub fn load(&self) -> Guard<Arc<LatestLightClient>> {
        self.0.load()
    }

    /// [`Self::load`] for a caller that keeps them: the guard `load` answers
    /// with is meant to be dropped soon.
    pub fn load_full(&self) -> Arc<LatestLightClient> {
        self.0.load_full()
    }

    fn publish(&self, latest: LatestLightClient) {
        self.0.store(Arc::new(latest));
    }
}

fn bootstrap_key(root: &H256) -> Vec<u8> {
    [BOOTSTRAP, &root.0].concat()
}

fn best_key(period: u64) -> Vec<u8> {
    [BEST, &period.to_be_bytes()].concat()
}

fn candidate_key(period: u64, signature_root: &H256) -> Vec<u8> {
    [CANDIDATE, &period.to_be_bytes(), &signature_root.0].concat()
}

fn unfinalized_key(slot: u64, root: &H256) -> Vec<u8> {
    [UNFINALIZED, &slot.to_be_bytes(), &root.0].concat()
}

/// The number and the root a key holds after `prefix`.
fn split_key(key: &[u8], prefix: &[u8]) -> Option<(u64, H256)> {
    let (number, root) = key.strip_prefix(prefix)?.split_first_chunk::<8>()?;
    Some((u64::from_be_bytes(*number), H256(root.try_into().ok()?)))
}

/// Rows to write and delete as one. A key named twice keeps what was asked of
/// it last.
#[derive(Debug, Default)]
pub struct LightClientBatch {
    /// `None` deletes the row.
    changes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl LightClientBatch {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Keeps `bootstrap` for the block at `root`, to be judged by
    /// [`Store::unfinalized_light_client_bootstraps`] once finality reaches
    /// its slot.
    pub fn put_bootstrap(&mut self, root: &H256, bootstrap: &StoredBootstrap) {
        self.changes
            .insert(bootstrap_key(root), Some(bootstrap.encode()));
        self.changes
            .insert(unfinalized_key(bootstrap.slot, root), Some(Vec::new()));
    }

    /// Finality has judged the bootstrap of the block at `root` and `slot`:
    /// it is kept for good, or deleted.
    pub fn settle_bootstrap(&mut self, slot: u64, root: &H256, keep: bool) {
        self.changes.insert(unfinalized_key(slot, root), None);
        if !keep {
            self.changes.insert(bootstrap_key(root), None);
        }
    }

    /// Replaces `period`'s best update, or leaves it without one.
    pub fn set_best(&mut self, period: u64, update: Option<&StoredUpdate>) {
        self.changes
            .insert(best_key(period), update.map(StoredUpdate::encode));
    }

    pub fn put_candidate(&mut self, period: u64, update: &StoredUpdate) {
        let key = candidate_key(period, &update.provenance.signature_root);
        self.changes.insert(key, Some(update.encode()));
    }

    pub fn delete_candidate(&mut self, period: u64, signature_root: &H256) {
        self.changes
            .insert(candidate_key(period, signature_root), None);
    }

    pub fn set_latest_finality(&mut self, update: Option<&StoredUpdate>) {
        self.changes
            .insert(LATEST_FINALITY.to_vec(), update.map(StoredUpdate::encode));
    }

    pub fn set_latest_optimistic(&mut self, update: Option<&StoredUpdate>) {
        self.changes
            .insert(LATEST_OPTIMISTIC.to_vec(), update.map(StoredUpdate::encode));
    }

    /// Records `root` as the last head collected.
    pub fn set_collected(&mut self, root: &H256) {
        self.changes
            .insert(COLLECTED.to_vec(), Some(root.0.to_vec()));
    }

    /// Records that every canonical block from `slot` on is collected as it is
    /// imported, which leaves the backfill the ones before it.
    pub fn set_collected_from(&mut self, slot: u64) {
        self.changes
            .insert(COLLECTED_FROM.to_vec(), Some(slot.to_be_bytes().to_vec()));
    }

    /// Forgets where collecting as blocks are imported began, so the backfill
    /// waits until the collector takes a head again and says where.
    pub fn clear_collected_from(&mut self) {
        self.changes.insert(COLLECTED_FROM.to_vec(), None);
    }

    /// Records how far the backfill has come. An error for a state whose
    /// cursor is not a block root, which would not read back.
    pub fn set_index_state(&mut self, state: &IndexState) -> Result<(), Error> {
        let bytes = state.encode().ok_or_else(|| {
            Error::CorruptIndex("light client index state with a malformed cursor".to_owned())
        })?;
        self.changes.insert(INDEX_STATE.to_vec(), Some(bytes));
        Ok(())
    }
}

/// The right to change the light client rows, held by one thread at a time
/// ([`Store::light_client_writer`]).
pub struct LightClientWriter<'a> {
    store: &'a Store,
    _turn: MutexGuard<'a, ()>,
}

impl LightClientWriter<'_> {
    /// Commits every change of `batch` at once, or none of them.
    pub fn commit(&self, batch: LightClientBatch) -> Result<(), Error> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut puts = Vec::new();
        let mut deletes = Vec::new();
        for (key, change) in batch.changes {
            match change {
                Some(value) => puts.push((key, value)),
                None => deletes.push(key),
            }
        }
        let mut write = self
            .store
            .backend_ref()
            .begin_write()
            .map_err(Error::Storage)?;
        write
            .delete_batch(Table::Metadata, deletes)
            .map_err(Error::Storage)?;
        write
            .put_batch(Table::Metadata, puts)
            .map_err(Error::Storage)?;
        write.commit().map_err(Error::Storage)
    }

    /// Deletes every light client row, for a directory whose rows are of
    /// another revision. Never for a row that does not read: that one is
    /// [`Self::repair`]ed alone, since the rest can hold the data of periods
    /// whose states are gone.
    pub fn delete_all(&self) -> Result<(), Error> {
        let mut end = PREFIX.to_vec();
        // `0` is the byte after `/`, so the range covers exactly the prefix.
        end.pop();
        end.push(b'0');
        let mut write = self
            .store
            .backend_ref()
            .begin_write()
            .map_err(Error::Storage)?;
        write
            .delete_range(Table::Metadata, PREFIX, &end)
            .map_err(Error::Storage)?;
        write.commit().map_err(Error::Storage)
    }

    /// Puts right the row under `key`, which did not read
    /// ([`Error::CorruptLightClientRow`]), and touches no other: the index
    /// state starts over at this revision, so the backfill runs again, and
    /// any other row is deleted, to be collected again while its states are
    /// held. A key outside these rows is left alone.
    pub fn repair(&self, key: &[u8]) -> Result<(), Error> {
        let mut batch = LightClientBatch::default();
        if key == INDEX_STATE {
            batch.set_index_state(&IndexState {
                revision: LIGHT_CLIENT_INDEX_REVISION,
                ..IndexState::default()
            })?;
        } else if key.starts_with(PREFIX) {
            batch.changes.insert(key.to_vec(), None);
        }
        self.commit(batch)
    }

    /// Hands `finality` and `optimistic` to every reader, as one.
    ///
    /// Called once the rows they were encoded from are committed, so what a
    /// client has been served survives a restart.
    pub fn publish(
        &self,
        finality: Option<Arc<EncodedUpdate>>,
        optimistic: Option<Arc<EncodedUpdate>>,
    ) {
        let latest = self.store.latest_light_client();
        let generation = latest.load().generation.wrapping_add(1);
        latest.publish(LatestLightClient {
            finality,
            optimistic,
            generation,
        });
    }
}

/// How much a range of best updates holds, or has so far as
/// [`Store::light_client_updates_fitting`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UpdatesRange {
    /// How many updates.
    pub updates: usize,
    /// The sum of their SSZ lengths.
    pub ssz_bytes: usize,
}

/// What [`Store::light_client_updates_fitting`] read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FittingUpdates {
    /// The whole range, which fitted.
    Fit(Vec<StoredUpdate>),
    /// How much the range holds, which did not.
    TooLong(UpdatesRange),
}

impl Store {
    /// The latest finality and optimistic updates, for a reader on any thread.
    pub fn latest_light_client(&self) -> &LatestLightClientHandle {
        &self.latest_light_client
    }

    /// Waits for the turn to change the light client rows.
    pub fn light_client_writer(&self) -> LightClientWriter<'_> {
        LightClientWriter {
            store: self,
            // Rows change only in a batch that commits whole, so a writer that
            // panicked left them as they were.
            _turn: self
                .light_client_turn
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// Where the light client index stands: [`IndexState::default`], revision
    /// zero, before anything was collected and for rows of another revision.
    pub fn light_client_index_state(&self) -> Result<IndexState, Error> {
        let state = self.read_light_client_row(INDEX_STATE, IndexState::decode)?;
        Ok(state
            .filter(|state| state.revision == LIGHT_CLIENT_INDEX_REVISION)
            .unwrap_or_default())
    }

    /// The index state row as stored, whatever its revision: `None` when there
    /// is no row, which is not the same as rows of another revision. A
    /// directory that lost the row alone still holds rows of this revision,
    /// and some of them the data of periods whose states are gone.
    pub fn stored_light_client_index_state(&self) -> Result<Option<IndexState>, Error> {
        self.read_light_client_row(INDEX_STATE, IndexState::decode)
    }

    /// The root of the last head collected.
    pub fn light_client_collected(&self) -> Result<Option<H256>, Error> {
        self.read_light_client_row(COLLECTED, |bytes| Some(H256(bytes.try_into().ok()?)))
    }

    /// The slot from which every canonical block has been collected as it was
    /// imported.
    pub fn light_client_collected_from(&self) -> Result<Option<u64>, Error> {
        self.read_light_client_row(COLLECTED_FROM, |bytes| {
            Some(u64::from_be_bytes(bytes.try_into().ok()?))
        })
    }

    /// The bootstrap kept for the block at `root`.
    pub fn light_client_bootstrap(&self, root: &H256) -> Result<Option<StoredBootstrap>, Error> {
        self.read_light_client_row(&bootstrap_key(root), StoredBootstrap::decode)
    }

    /// The blocks at or below `slot` whose kept bootstrap finality has not
    /// judged, as `(slot, root)` in slot order.
    pub fn unfinalized_light_client_bootstraps(
        &self,
        slot: u64,
    ) -> Result<Vec<(u64, H256)>, Error> {
        let view = self.backend_ref().begin_read().map_err(Error::Storage)?;
        let mut blocks = Vec::new();
        for key in view
            .prefix_keys(Table::Metadata, UNFINALIZED)
            .map_err(Error::Storage)?
        {
            let key = key.map_err(Error::Storage)?;
            let block = split_key(&key, UNFINALIZED).ok_or_else(|| corrupt(&key))?;
            if block.0 > slot {
                break;
            }
            blocks.push(block);
        }
        Ok(blocks)
    }

    /// `period`'s best update.
    pub fn light_client_best_update(&self, period: u64) -> Result<Option<StoredUpdate>, Error> {
        self.read_light_client_row(&best_key(period), StoredUpdate::decode)
    }

    /// The candidate for `period` that the block at `signature_root` signed.
    pub fn light_client_candidate(
        &self,
        period: u64,
        signature_root: &H256,
    ) -> Result<Option<StoredUpdate>, Error> {
        self.read_light_client_row(&candidate_key(period, signature_root), StoredUpdate::decode)
    }

    /// Every candidate, as its period and where it came from, in period order.
    pub fn light_client_candidates(&self) -> Result<Vec<(u64, UpdateProvenance)>, Error> {
        let view = self.backend_ref().begin_read().map_err(Error::Storage)?;
        let mut candidates = Vec::new();
        for entry in view
            .prefix_iterator(Table::Metadata, CANDIDATE)
            .map_err(Error::Storage)?
        {
            let (key, row) = entry.map_err(Error::Storage)?;
            let candidate = split_key(&key, CANDIDATE)
                .zip(UpdateProvenance::split(&row))
                .map(|((period, _), (provenance, _))| (period, provenance))
                .ok_or_else(|| corrupt(&key))?;
            candidates.push(candidate);
        }
        Ok(candidates)
    }

    /// The latest finality update, as last committed.
    pub fn stored_latest_finality_update(&self) -> Result<Option<StoredUpdate>, Error> {
        self.read_light_client_row(LATEST_FINALITY, StoredUpdate::decode)
    }

    /// The latest optimistic update, as last committed.
    pub fn stored_latest_optimistic_update(&self) -> Result<Option<StoredUpdate>, Error> {
        self.read_light_client_row(LATEST_OPTIMISTIC, StoredUpdate::decode)
    }

    /// The best updates of the `count` periods from `start_period`, the
    /// earliest one held and those of the periods right after it, up to the
    /// first period without one, the end of the range or `limit` of them: all
    /// of them if the whole range `fits`, else how much it holds, with nothing
    /// past what fitted copied and that dropped.
    ///
    /// The whole range is searched for the first, whatever `limit` is. One
    /// seek finds it, so a range that starts long before anything held costs
    /// no more than one that does not.
    ///
    /// What a response is admitted by and what it then carries come out of
    /// this one read, so a period filled in between the two cannot make it
    /// carry more than it was admitted for.
    pub fn light_client_updates_fitting(
        &self,
        start_period: u64,
        count: u64,
        limit: usize,
        fits: impl Fn(UpdatesRange) -> bool,
    ) -> Result<FittingUpdates, Error> {
        let mut updates = Some(Vec::new());
        let mut range = UpdatesRange::default();
        self.for_each_best_update(start_period, count, limit, |key, row| {
            range.updates += 1;
            range.ssz_bytes = range
                .ssz_bytes
                .saturating_add(row.len().saturating_sub(PROVENANCE_LEN));
            if !fits(range) {
                updates = None;
            }
            if let Some(updates) = &mut updates {
                updates.push(StoredUpdate::decode(row).ok_or_else(|| corrupt(key))?);
            }
            Ok(())
        })?;
        Ok(match updates {
            Some(updates) => FittingUpdates::Fit(updates),
            None => FittingUpdates::TooLong(range),
        })
    }

    /// Hands `each` the rows of [`Self::light_client_updates_fitting`]'s range,
    /// all seen as of one moment.
    fn for_each_best_update(
        &self,
        start_period: u64,
        count: u64,
        limit: usize,
        mut each: impl FnMut(&[u8], &[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if count == 0 || limit == 0 {
            return Ok(());
        }
        // `start_period + count` can be past `u64::MAX`; the distance from the
        // start cannot.
        let in_range = |period: u64| period >= start_period && period - start_period < count;
        let view = self
            .backend_ref()
            .begin_snapshot_read()
            .map_err(Error::Storage)?;
        let Some(first) = first_best_period(view.as_ref(), start_period)? else {
            return Ok(());
        };
        let periods = (0..limit as u64).map_while(|offset| first.checked_add(offset));
        for period in periods.take_while(|period| in_range(*period)) {
            let key = best_key(period);
            let read = view
                .read_with(Table::Metadata, &key, |row| each(&key, row))
                .map_err(Error::Storage)?;
            match read {
                Some(outcome) => outcome?,
                None => break,
            }
        }
        Ok(())
    }

    /// The row under `key`, decoded: a failed read and a row that does not
    /// decode are errors, never an absence.
    fn read_light_client_row<T>(
        &self,
        key: &[u8],
        decode: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        let view = self.backend_ref().begin_read().map_err(Error::Storage)?;
        match view
            .read_with(Table::Metadata, key, decode)
            .map_err(Error::Storage)?
        {
            Some(Some(row)) => Ok(Some(row)),
            Some(None) => Err(corrupt(key)),
            None => Ok(None),
        }
    }
}

/// The first period at or after `start_period` with a best update.
fn first_best_period(view: &dyn StorageReadView, start_period: u64) -> Result<Option<u64>, Error> {
    let Some((key, _)) = view
        .first_at_or_after(Table::Metadata, &best_key(start_period))
        .map_err(Error::Storage)?
    else {
        return Ok(None);
    };
    // Past the last best update the seek lands on whatever key comes next.
    let Some(period) = key.strip_prefix(BEST) else {
        return Ok(None);
    };
    let period = period.try_into().map_err(|_| corrupt(&key))?;
    Ok(Some(u64::from_be_bytes(period)))
}

fn corrupt(key: &[u8]) -> Error {
    Error::CorruptLightClientRow(key.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StorageBackend, backend::InMemoryBackend};
    use ethlambda_types::{beacon::config::Config, checkpoint::Checkpoint};

    fn store() -> (Store, Arc<InMemoryBackend>) {
        let backend = Arc::new(InMemoryBackend::new());
        let root = H256::repeat_byte(1);
        let anchor = Checkpoint { root, slot: 0 };
        let store = Store::init_beacon(backend.clone(), 0, Config::mainnet(), root, anchor, 0);
        (store, backend)
    }

    fn update(signature: u8, slot: u64) -> StoredUpdate {
        StoredUpdate {
            provenance: UpdateProvenance {
                fork: ForkName::Electra,
                signature_root: H256::repeat_byte(signature),
                attested_root: H256::repeat_byte(signature + 1),
                finalized_root: Some(H256::ZERO),
                signature_slot: slot,
                attested_slot: slot - 1,
                finalized_slot: slot - 2,
                participants: 341,
                committee_size: 512,
                has_next_sync_committee: true,
            },
            ssz: vec![signature; usize::from(signature) + 1],
        }
    }

    fn commit(store: &Store, change: impl FnOnce(&mut LightClientBatch)) {
        let mut batch = LightClientBatch::default();
        change(&mut batch);
        store.light_client_writer().commit(batch).unwrap();
    }

    /// A whole range, whatever it holds.
    fn all_updates(
        store: &Store,
        start: u64,
        count: u64,
        limit: usize,
    ) -> Result<Vec<StoredUpdate>, Error> {
        match store.light_client_updates_fitting(start, count, limit, |_| true)? {
            FittingUpdates::Fit(updates) => Ok(updates),
            FittingUpdates::TooLong(range) => unreachable!("{range:?} fits"),
        }
    }

    fn write_raw(backend: &InMemoryBackend, key: &[u8], value: Vec<u8>) {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(Table::Metadata, vec![(key.to_vec(), value)])
            .unwrap();
        batch.commit().unwrap();
    }

    #[test]
    fn every_row_comes_back_as_it_was_written() {
        let (store, _) = store();
        let root = H256::repeat_byte(9);
        let bootstrap = StoredBootstrap {
            fork: ForkName::Gloas,
            slot: 64,
            ssz: vec![1, 2, 3],
        };
        let mut without_finality = update(5, 70);
        without_finality.provenance.finalized_root = None;
        without_finality.provenance.has_next_sync_committee = false;
        let index = IndexState {
            revision: LIGHT_CLIENT_INDEX_REVISION,
            complete: true,
            cursor: Some(root.0.to_vec()),
            indexed: 7,
        };
        commit(&store, |batch| {
            batch.put_bootstrap(&root, &bootstrap);
            batch.set_best(3, Some(&update(2, 60)));
            batch.put_candidate(3, &update(2, 60));
            batch.put_candidate(4, &without_finality);
            batch.set_latest_finality(Some(&update(6, 80)));
            batch.set_latest_optimistic(Some(&without_finality));
            batch.set_collected(&root);
            batch.set_collected_from(1 << 40);
            batch.set_index_state(&index).unwrap();
        });

        assert_eq!(
            store.light_client_bootstrap(&root).unwrap(),
            Some(bootstrap)
        );
        assert_eq!(
            store.light_client_best_update(3).unwrap(),
            Some(update(2, 60))
        );
        assert_eq!(store.light_client_best_update(4).unwrap(), None);
        assert_eq!(
            store.light_client_candidates().unwrap(),
            [
                (3, update(2, 60).provenance),
                (4, without_finality.provenance)
            ]
        );
        assert_eq!(
            store
                .light_client_candidate(4, &H256::repeat_byte(5))
                .unwrap(),
            Some(without_finality.clone())
        );
        assert_eq!(
            store.stored_latest_finality_update().unwrap(),
            Some(update(6, 80))
        );
        assert_eq!(
            store.stored_latest_optimistic_update().unwrap(),
            Some(without_finality)
        );
        assert_eq!(store.light_client_collected().unwrap(), Some(root));
        assert_eq!(store.light_client_collected_from().unwrap(), Some(1 << 40));
        assert_eq!(store.light_client_index_state().unwrap(), index);
    }

    #[test]
    fn a_batch_keeps_what_was_asked_of_a_key_last() {
        let (store, _) = store();
        commit(&store, |batch| {
            batch.set_best(1, Some(&update(2, 60)));
            batch.set_best(1, None);
            batch.put_candidate(1, &update(2, 60));
            batch.delete_candidate(1, &H256::repeat_byte(2));
            batch.put_candidate(1, &update(2, 60));
        });
        assert_eq!(store.light_client_best_update(1).unwrap(), None);
        assert_eq!(store.light_client_candidates().unwrap().len(), 1);
    }

    /// The range starts at its earliest update wherever that is, and ends at
    /// the first gap, the limit or the end of the range.
    #[test]
    fn a_range_is_the_first_run_of_periods_in_it() {
        let (store, _) = store();
        commit(&store, |batch| {
            for period in [500, 501, 503, u64::MAX] {
                batch.set_best(period, Some(&update(2, period.max(2))));
            }
            // Sorts right after the best updates: never read as one.
            batch.put_bootstrap(
                &H256::ZERO,
                &StoredBootstrap {
                    fork: ForkName::Altair,
                    slot: 0,
                    ssz: vec![1],
                },
            );
            batch.put_candidate(0, &update(2, 60));
        });
        let slots = |start, count, limit| -> Vec<u64> {
            let updates = all_updates(&store, start, count, limit).unwrap();
            let whole = UpdatesRange {
                updates: updates.len(),
                ssz_bytes: updates.iter().map(|update| update.ssz.len()).sum(),
            };
            // A budget the whole range fits is answered with all of it, and
            // one a byte or an update short with nothing.
            let within = |budget: UpdatesRange| {
                move |range: UpdatesRange| {
                    range.updates <= budget.updates && range.ssz_bytes <= budget.ssz_bytes
                }
            };
            let fitting = |budget| {
                store
                    .light_client_updates_fitting(start, count, limit, within(budget))
                    .unwrap()
            };
            assert_eq!(fitting(whole), FittingUpdates::Fit(updates.clone()));
            if whole.updates > 0 {
                let fewer = UpdatesRange {
                    updates: whole.updates - 1,
                    ..whole
                };
                let shorter = UpdatesRange {
                    ssz_bytes: whole.ssz_bytes - 1,
                    ..whole
                };
                assert_eq!(fitting(fewer), FittingUpdates::TooLong(whole));
                assert_eq!(fitting(shorter), FittingUpdates::TooLong(whole));
            }
            updates
                .iter()
                .map(|update| update.provenance.signature_slot)
                .collect()
        };

        assert_eq!(slots(0, 1000, 128), [500, 501], "stops at the gap");
        assert_eq!(slots(500, 1, 128), [500], "the end of the range");
        assert_eq!(slots(500, 1000, 1), [500], "the limit");
        assert_eq!(slots(502, 1000, 128), [503]);
        assert_eq!(slots(0, 500, 128), [0; 0], "ends before the first");
        assert_eq!(slots(500, 0, 128), [0; 0]);
        assert_eq!(slots(504, u64::MAX, 128), [u64::MAX]);
        assert_eq!(slots(u64::MAX, u64::MAX, 128), [u64::MAX]);
        assert_eq!(slots(u64::MAX, 1, 128), [u64::MAX]);
    }

    /// A range past every best update is empty even when nothing but other
    /// keys follow.
    #[test]
    fn a_range_after_the_last_update_is_empty() {
        let (store, _) = store();
        commit(&store, |batch| batch.put_candidate(0, &update(2, 60)));
        assert!(all_updates(&store, 0, 10, 128).unwrap().is_empty());
    }

    #[test]
    fn a_settled_bootstrap_is_kept_or_deleted_and_never_judged_again() {
        let (store, _) = store();
        let bootstrap = |slot| StoredBootstrap {
            fork: ForkName::Altair,
            slot,
            ssz: vec![1],
        };
        let [kept, dropped, later] = [1, 2, 3].map(H256::repeat_byte);
        commit(&store, |batch| {
            batch.put_bootstrap(&kept, &bootstrap(32));
            batch.put_bootstrap(&dropped, &bootstrap(33));
            batch.put_bootstrap(&later, &bootstrap(64));
        });
        assert_eq!(
            store.unfinalized_light_client_bootstraps(33).unwrap(),
            [(32, kept), (33, dropped)]
        );
        commit(&store, |batch| {
            batch.settle_bootstrap(32, &kept, true);
            batch.settle_bootstrap(33, &dropped, false);
        });
        assert_eq!(
            store.unfinalized_light_client_bootstraps(u64::MAX).unwrap(),
            [(64, later)]
        );
        assert!(store.light_client_bootstrap(&kept).unwrap().is_some());
        assert!(store.light_client_bootstrap(&dropped).unwrap().is_none());
    }

    /// A row that is not one this module writes is an error, so it is never
    /// served and never taken for an absent one.
    #[test]
    fn a_corrupt_row_is_an_error() {
        let (store, backend) = store();
        let good = update(2, 60).encode();
        let with = |at: usize, byte: u8| {
            let mut row = good.clone();
            row[at] = byte;
            row
        };
        for row in [
            Vec::new(),
            good[..PROVENANCE_LEN].to_vec(),
            good[..PROVENANCE_LEN - 1].to_vec(),
            with(0, ForkName::Phase0.selector()),
            with(0, ForkName::Lean.selector()),
            with(0, 0xee),
            with(PROVENANCE_LEN - 1, 0b100),
        ] {
            write_raw(&backend, &best_key(1), row);
            assert!(store.light_client_best_update(1).is_err());
            assert!(all_updates(&store, 0, 5, 128).is_err());
        }
        write_raw(&backend, COLLECTED, vec![1; 31]);
        assert!(store.light_client_collected().is_err());
        write_raw(&backend, &bootstrap_key(&H256::ZERO), vec![5; 9]);
        assert!(store.light_client_bootstrap(&H256::ZERO).is_err());
    }

    /// The index state is exactly one encoding: no bytes after it, and a
    /// cursor of no bytes or a root's.
    #[test]
    fn the_index_state_decodes_strictly() {
        let (store, backend) = store();
        let state = IndexState {
            revision: LIGHT_CLIENT_INDEX_REVISION,
            complete: false,
            cursor: Some(vec![7; 32]),
            indexed: 3,
        };
        let encoded = state.encode().unwrap();
        for row in [
            [encoded.as_slice(), &[0]].concat(),
            encoded[..encoded.len() - 1].to_vec(),
            {
                // A 31-byte cursor whose length says so.
                let mut row = encoded[..encoded.len() - 1].to_vec();
                row[18] = 31;
                row
            },
            {
                let mut row = encoded.clone();
                row[8] = 2;
                row
            },
        ] {
            write_raw(&backend, INDEX_STATE, row);
            assert!(store.light_client_index_state().is_err());
        }
        let mut batch = LightClientBatch::default();
        for cursor in [vec![7; 31], vec![7; 33], vec![7; 40]] {
            let malformed = IndexState {
                cursor: Some(cursor),
                ..state.clone()
            };
            assert!(batch.set_index_state(&malformed).is_err());
        }
        assert!(batch.is_empty());

        // Another revision's rows read as nothing collected yet.
        let older = IndexState {
            revision: LIGHT_CLIENT_INDEX_REVISION + 1,
            ..state
        };
        write_raw(&backend, INDEX_STATE, older.encode().unwrap());
        assert_eq!(
            store.light_client_index_state().unwrap(),
            IndexState::default()
        );
    }

    #[test]
    fn deleting_every_row_leaves_the_other_indexes() {
        let (store, backend) = store();
        write_raw(&backend, b"beacon_api/v1/lb", vec![1]);
        write_raw(&backend, b"beacon_api/v1/ld", vec![2]);
        commit(&store, |batch| {
            batch.set_best(u64::MAX, Some(&update(2, 60)));
            batch.put_candidate(1, &update(2, 60));
            batch.set_collected(&H256::ZERO);
        });
        store.light_client_writer().delete_all().unwrap();
        let view = backend.begin_read().unwrap();
        let keys: Vec<_> = view
            .prefix_keys(Table::Metadata, b"beacon_api/v1/l")
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(keys.len(), 2);
    }

    /// A row that does not read is put right alone: its key names it, and
    /// every other row stays as it was.
    #[test]
    fn a_corrupt_row_is_repaired_alone() {
        let (store, backend) = store();
        let root = H256::repeat_byte(9);
        let bootstrap = StoredBootstrap {
            fork: ForkName::Altair,
            slot: 32,
            ssz: vec![1, 2, 3],
        };
        let index = IndexState {
            revision: LIGHT_CLIENT_INDEX_REVISION,
            complete: true,
            cursor: Some(root.0.to_vec()),
            indexed: 7,
        };
        commit(&store, |batch| {
            batch.put_bootstrap(&root, &bootstrap);
            batch.set_best(3, Some(&update(2, 60)));
            batch.set_latest_optimistic(Some(&update(4, 70)));
            batch.set_index_state(&index).unwrap();
        });
        write_raw(&backend, LATEST_FINALITY, vec![1, 2, 3]);
        let Err(Error::CorruptLightClientRow(key)) = store.stored_latest_finality_update() else {
            panic!("the row does not read");
        };
        assert_eq!(key, LATEST_FINALITY);
        store.light_client_writer().repair(&key).unwrap();
        assert_eq!(store.stored_latest_finality_update().unwrap(), None);
        assert_eq!(
            store.light_client_bootstrap(&root).unwrap(),
            Some(bootstrap)
        );
        assert_eq!(
            store.light_client_best_update(3).unwrap(),
            Some(update(2, 60))
        );
        assert_eq!(
            store.stored_latest_optimistic_update().unwrap(),
            Some(update(4, 70))
        );
        assert_eq!(store.light_client_index_state().unwrap(), index);

        // The index state is started over at this revision, never deleted,
        // which would read as another revision's and take every row with it.
        write_raw(&backend, INDEX_STATE, vec![9]);
        let Err(Error::CorruptLightClientRow(key)) = store.light_client_index_state() else {
            panic!("the row does not read");
        };
        store.light_client_writer().repair(&key).unwrap();
        let restarted = store.light_client_index_state().unwrap();
        assert_eq!(restarted.revision, LIGHT_CLIENT_INDEX_REVISION);
        assert!(!restarted.complete);
        assert_eq!(
            store.light_client_best_update(3).unwrap(),
            Some(update(2, 60))
        );

        // A key outside these rows is never touched.
        store
            .light_client_writer()
            .repair(b"beacon_api/v1/block/x")
            .unwrap();
    }

    #[test]
    fn a_published_pair_reaches_every_handle() {
        let (store, _) = store();
        let handle = store.latest_light_client().clone();
        assert!(handle.load().optimistic.is_none());
        let update = Arc::new(EncodedUpdate {
            fork: ForkName::Fulu,
            json: Bytes::from_static(b"{}"),
            ssz: Bytes::from_static(b"ssz"),
            attested_root: H256::ZERO,
            finalized_root: None,
            signature_slot: 5,
            has_supermajority: true,
        });
        store
            .clone()
            .light_client_writer()
            .publish(None, Some(update.clone()));
        let latest = handle.load();
        assert!(Arc::ptr_eq(latest.optimistic.as_ref().unwrap(), &update));
        assert_eq!(latest.generation, 1);
    }
}
