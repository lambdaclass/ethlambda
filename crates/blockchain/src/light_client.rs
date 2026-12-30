//! Derives light client data from the blocks this node imports.
//!
//! A light client follows the chain from what a full node hands it: a bootstrap
//! for a block it trusts, the best update of each sync committee period, and
//! the latest finality and optimistic updates. All of it is derivable from
//! blocks and their parents' states, but only while those states are here:
//! finality prunes them within a couple of epochs. So it is derived as blocks
//! become canonical and kept (`ethlambda_storage::light_client`), whether or
//! not anybody is asking yet.
//!
//! # The collector
//!
//! [`LightClientCollector::collect`] runs on the chain actor after every head
//! computation and brings what is kept in line with the canonical chain. Each
//! call commits one batch, then replaces the latest updates every reader
//! shares, then reports what an event stream has to hear: a client told of an
//! update can always fetch it, and one it fetched survives a restart.
//!
//! An update is canonical when the block that carries its signature is. When
//! the head moves to another branch, everything the old one signed goes,
//! however well it ranks, and the new branch's blocks are collected in its
//! place.
//!
//! # Candidates
//!
//! Only a period's best update is served, but a reorg can take it away, and
//! then the next best has to be known. Keeping every update would be one sync
//! committee (about 25 KiB) per slot for as long as finality stalls. What is
//! kept instead is each update that beat every one before it in its period:
//! whatever a reorg cuts off the end, the best of the rest is the last one
//! left. Participation rarely sets a new record, so these are few. Finality
//! settles all but the last of those it covers.
//!
//! # Backfill
//!
//! A directory written before any of this existed still holds the states of its
//! unfinalized window. [`backfill`] collects those blocks in bounded batches
//! off the actor's thread, resuming where it stopped, while the collector
//! already follows the head.
//!
//! # What is never lost
//!
//! Some rows (finalized bootstraps, the best update of a finalized period) are
//! of blocks whose states are gone, and cannot be derived again. So nothing
//! here deletes rows wholesale except a change of their encoding
//! ([`LIGHT_CLIENT_INDEX_REVISION`]). A row that does not read is repaired
//! alone, and a read that fails leaves every row as it is, to be tried again.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::Arc,
};

use bytes::Bytes;
use ethlambda_state_transition::beacon::light_client::{
    LightClientBootstrap, LightClientFinalityUpdate, LightClientOptimisticUpdate,
    LightClientUpdate, RankedFacts, UpdateRank, compute_sync_committee_period_at_slot,
    create_light_client_bootstrap, create_light_client_finality_update,
    create_light_client_optimistic_update, derive_light_client_update,
    has_sync_committee_supermajority,
};
use ethlambda_storage::{
    Error, Store,
    beacon_api_index::IndexState,
    light_client::{
        EncodedUpdate, LIGHT_CLIENT_INDEX_REVISION, LightClientBatch, StoredBootstrap,
        StoredUpdate, UpdateProvenance,
    },
};
use ethlambda_types::{
    ShortRoot,
    beacon::{
        containers::{BeaconState, SignedBeaconBlock},
        fork::ForkName,
        light_client::has_light_client_data,
        preset::{self, slots_per_epoch},
        signing::compute_epoch_at_slot,
    },
    primitives::H256,
};
use serde::Serialize;
use tracing::{debug, info, warn};

use crate::events::{ChainEvent, Versioned};

/// How far behind the head the last collected block may be for a restarted
/// node to go on from it. Past this, a build without a collector moved the
/// head, and the states in between are the backfill's to look for.
fn max_resume_slots() -> u64 {
    2 * slots_per_epoch()
}

/// How many blocks [`backfill`] visits per call when a background task drives
/// it.
pub const BACKFILL_BATCH: usize = 32;

/// Brings the light client data in line with the canonical chain. See the
/// module documentation.
pub struct LightClientCollector {
    /// Whether what is kept has been read. `false` after a read failed at
    /// startup: the next [`Self::collect`] tries again before anything else.
    resumed: bool,
    /// The last head collected. `None` before the first one, and when what was
    /// kept does not connect to the current head.
    collected: Option<H256>,
    /// The finalized root the kept rows were last settled against.
    settled: Option<H256>,
    latest: Latest,
    /// Whether the next collection derives the latest updates again from the
    /// last signed block, new or not: a resume found one of them missing, so
    /// it may be a row that did not read rather than none ever kept.
    rederive_latest: bool,
    announced: Announced,
}

/// The latest updates, as published.
#[derive(Clone, Default)]
struct Latest {
    finality: Option<Published>,
    optimistic: Option<Published>,
}

/// A published update and the block that carries its signature.
#[derive(Clone)]
struct Published {
    signature_root: H256,
    update: Arc<EncodedUpdate>,
}

impl Published {
    fn is_canonical(&self, store: &Store) -> Result<bool, Error> {
        let canonical = store.canonical_root_at_slot(self.update.signature_slot)?;
        Ok(canonical == Some(self.signature_root))
    }
}

fn same_update(left: &Option<Published>, right: &Option<Published>) -> bool {
    let signature_root = |published: &Option<Published>| {
        published.as_ref().map(|published| published.signature_root)
    };
    signature_root(left) == signature_root(right)
}

/// What the event stream was last told, so it is told only of changes. Kept
/// whether or not anybody listens, so a subscriber hears of what changes after
/// it subscribed and not of what had already.
#[derive(Default)]
struct Announced {
    attested_root: Option<H256>,
    /// The finalized root, and whether two thirds of the committee had signed
    /// the update announcing it.
    finality: Option<(H256, bool)>,
}

impl Announced {
    /// The events `latest` calls for. A new attested header is an optimistic
    /// update. A new finalized header is a finality update, and so is the first
    /// supermajority for one announced without: that is when a light client can
    /// take it as final.
    fn changes(&mut self, latest: &Latest) -> Vec<ChainEvent> {
        let mut events = Vec::new();
        if let Some(Published { update, .. }) = &latest.finality {
            let finalized_root = update.finalized_root.unwrap_or_default();
            let is_news = self.finality.is_none_or(|(announced, supermajority)| {
                announced != finalized_root || (update.has_supermajority && !supermajority)
            });
            if is_news {
                self.finality = Some((finalized_root, update.has_supermajority));
                events.push(ChainEvent::LightClientFinalityUpdate(update.json.clone()));
            }
        }
        if let Some(Published { update, .. }) = &latest.optimistic
            && self.attested_root != Some(update.attested_root)
        {
            self.attested_root = Some(update.attested_root);
            events.push(ChainEvent::LightClientOptimisticUpdate(update.json.clone()));
        }
        events
    }
}

impl LightClientCollector {
    /// A collector that goes on from what `store` keeps, with the latest
    /// updates readable at once.
    ///
    /// Every row is kept, unless the rows are of another revision: some hold
    /// the data of periods whose states are gone. A row that does not read is
    /// repaired alone ([`ethlambda_storage::light_client::LightClientWriter::repair`])
    /// and the rest read again. A read that fails leaves everything as it is,
    /// and the next [`Self::collect`] tries again.
    pub fn resume(store: &Store) -> Self {
        Self::resume_repairing(store).unwrap_or_else(|err| {
            warn!(%err, "Reading the stored light client data failed; trying again at the next head");
            Self {
                resumed: false,
                ..Self::empty()
            }
        })
    }

    /// [`Self::try_resume`], repairing each row it finds that does not read and
    /// going on: each row once, so a row that does not read after its repair
    /// ends it.
    fn resume_repairing(store: &Store) -> Result<Self, Error> {
        let mut repaired: Vec<Vec<u8>> = Vec::new();
        loop {
            match Self::try_resume(store) {
                Err(Error::CorruptLightClientRow(key)) if !repaired.contains(&key) => {
                    warn!(
                        row = %key.escape_ascii(),
                        "A stored light client row does not read; repairing it alone"
                    );
                    store.light_client_writer().repair(&key)?;
                    repaired.push(key);
                }
                outcome => return outcome,
            }
        }
    }

    fn try_resume(store: &Store) -> Result<Self, Error> {
        let stored_index = store.stored_light_client_index_state()?;
        if let Some(index) = &stored_index
            && index.revision != LIGHT_CLIENT_INDEX_REVISION
        {
            // Rows this build does not read.
            store.light_client_writer().delete_all()?;
            return Ok(Self::empty());
        }
        // Without the row, nothing was collected yet, or the row alone was
        // lost: what is there is of this revision (the first to write any),
        // and is kept. The row is written again below.
        let index_missing = stored_index.is_none();
        let finality = match canonical(store, store.stored_latest_finality_update()?)? {
            Some(stored) => {
                match LightClientFinalityUpdate::from_ssz(stored.provenance.fork, &stored.ssz) {
                    Ok(data) => Some(publish_finality(stored, &data)?),
                    Err(err) => {
                        forget_latest(
                            store,
                            "finality",
                            LightClientBatch::set_latest_finality,
                            err,
                        )?;
                        None
                    }
                }
            }
            None => None,
        };
        let optimistic = match canonical(store, store.stored_latest_optimistic_update()?)? {
            Some(stored) => {
                match LightClientOptimisticUpdate::from_ssz(stored.provenance.fork, &stored.ssz) {
                    Ok(data) => Some(publish_optimistic(stored, &data)?),
                    Err(err) => {
                        forget_latest(
                            store,
                            "optimistic",
                            LightClientBatch::set_latest_optimistic,
                            err,
                        )?;
                        None
                    }
                }
            }
            None => None,
        };
        let latest = Latest {
            finality,
            optimistic,
        };

        let collected = Self::resumable_head(store)?;
        if collected.is_none() || index_missing {
            let mut batch = LightClientBatch::default();
            if collected.is_none() {
                // The blocks between the last head collected and this one are
                // the backfill's, up to the head the next collection takes:
                // until then it has nowhere to stop, and must not take the gap
                // for done.
                batch.clear_collected_from();
            }
            // A lost row starts the backfill over, which visits again what is
            // still held and keeps the rest.
            batch.set_index_state(&IndexState {
                revision: LIGHT_CLIENT_INDEX_REVISION,
                ..IndexState::default()
            })?;
            store.light_client_writer().commit(batch)?;
        }

        store.light_client_writer().publish(
            latest.finality.as_ref().map(|kept| kept.update.clone()),
            latest.optimistic.as_ref().map(|kept| kept.update.clone()),
        );
        let mut announced = Announced::default();
        announced.changes(&latest);
        Ok(Self {
            resumed: true,
            collected,
            settled: None,
            rederive_latest: latest.finality.is_none() || latest.optimistic.is_none(),
            latest,
            announced,
        })
    }

    /// The last head collected, if the current one is close enough to it that
    /// nothing in between can have lost its states.
    fn resumable_head(store: &Store) -> Result<Option<H256>, Error> {
        let Some(collected) = store.light_client_collected()? else {
            return Ok(None);
        };
        let collected_slot = store.try_block_entry(&collected)?.map(|(slot, _)| slot);
        let head_slot = store.try_beacon_head()?.map(|(slot, _)| slot);
        let is_close = collected_slot
            .zip(head_slot)
            .is_some_and(|(collected, head)| head.saturating_sub(collected) <= max_resume_slots());
        Ok(is_close.then_some(collected))
    }

    fn empty() -> Self {
        Self {
            resumed: true,
            collected: None,
            settled: None,
            latest: Latest::default(),
            rederive_latest: false,
            announced: Announced::default(),
        }
    }

    /// Collects every block that became canonical since the last call, drops
    /// what no longer is, and publishes the latest updates. Returns the events
    /// that calls for, to be sent once this returns.
    ///
    /// Never fails its caller, whose consensus work does not depend on any of
    /// it: an error is logged, and the next call collects the same blocks. A
    /// light client row that does not read is repaired alone, and the next
    /// call collects from the head again, the backfill taking what is still
    /// held before it.
    pub fn collect(&mut self, store: &Store) -> Vec<ChainEvent> {
        if !self.resumed {
            match Self::resume_repairing(store) {
                Ok(resumed) => *self = resumed,
                Err(err) => {
                    warn!(%err, "Reading the stored light client data failed; trying again at the next head");
                    return Vec::new();
                }
            }
        }
        match self.try_collect(store) {
            Ok(true) => self.announced.changes(&self.latest),
            Ok(false) => Vec::new(),
            Err(Error::CorruptLightClientRow(key)) => {
                warn!(
                    row = %key.escape_ascii(),
                    "A stored light client row does not read; repairing it alone"
                );
                if let Err(err) = store.light_client_writer().repair(&key) {
                    warn!(%err, "Repairing the light client row failed; retrying at the next head");
                }
                self.collected = None;
                self.settled = None;
                Vec::new()
            }
            Err(err) => {
                warn!(%err, "Collecting light client data failed; retrying at the next head");
                Vec::new()
            }
        }
    }

    /// Whether the latest updates were replaced.
    fn try_collect(&mut self, store: &Store) -> Result<bool, Error> {
        let Some((head_slot, head_root)) = store.try_beacon_head()? else {
            return Ok(false);
        };
        // A PQ chain has no sync committee, so nothing to collect: what an
        // earlier fork left stays as it is.
        let head_fork = store
            .config()
            .fork_at_epoch(compute_epoch_at_slot(head_slot));
        if head_fork == ForkName::Pq {
            return Ok(false);
        }
        let finalized_root = store.latest_finalized()?.root;
        if self.collected == Some(head_root) && self.settled == Some(finalized_root) {
            return Ok(false);
        }

        let writer = store.light_client_writer();
        let mut batch = LightClientBatch::default();
        let mut candidates = Candidates::load(store)?;
        let path = CanonicalPath::since(store, self.collected, head_slot, head_root)?;
        if path.reorged {
            candidates.drop_displaced(store)?;
        }

        let mut source = Source::new(store, StateReads::Cached);
        let mut last_signed = None;
        for root in &path.blocks {
            let Some(block) = source.collect_block(root, &mut candidates, &mut batch)? else {
                continue;
            };
            if participants_of(&block) >= preset::MIN_SYNC_COMMITTEE_PARTICIPANTS {
                last_signed = Some(block);
            }
        }

        let latest = self.latest_after(&mut source, &path, last_signed)?;
        candidates.write_best(store, &mut batch)?;
        if self.settled != Some(finalized_root) {
            settle(store, finalized_root, &mut candidates, &mut batch)?;
        }
        candidates.write_rows(&mut batch);
        if self.collected.is_none() {
            // The backfill takes the blocks before this one.
            batch.set_collected_from(head_slot);
            batch.set_index_state(&IndexState {
                revision: LIGHT_CLIENT_INDEX_REVISION,
                ..IndexState::default()
            })?;
        }
        batch.set_collected(&head_root);
        let LatestChange {
            latest,
            finality,
            optimistic,
        } = latest;
        let finality_changed = !same_update(&self.latest.finality, &latest.finality);
        let optimistic_changed = !same_update(&self.latest.optimistic, &latest.optimistic);
        if finality_changed {
            batch.set_latest_finality(finality.as_ref());
        }
        if optimistic_changed {
            batch.set_latest_optimistic(optimistic.as_ref());
        }
        writer.commit(batch)?;

        self.collected = Some(head_root);
        self.settled = Some(finalized_root);
        self.latest = latest;
        self.rederive_latest = false;
        let changed = finality_changed || optimistic_changed;
        if changed {
            writer.publish(
                self.latest
                    .finality
                    .as_ref()
                    .map(|kept| kept.update.clone()),
                self.latest
                    .optimistic
                    .as_ref()
                    .map(|kept| kept.update.clone()),
            );
        }
        Ok(changed)
    }

    /// The latest updates of the canonical chain, `last_signed` being the last
    /// of the newly canonical blocks with a signature on it.
    ///
    /// That block's update has the highest attested header, and the highest
    /// finalized one, since a state finalizes no less than its ancestors'. It
    /// can lack a finalized header when that block is not stored, right after a
    /// checkpoint sync. Whatever it does not replace stays, while canonical.
    fn latest_after(
        &self,
        source: &mut Source<'_>,
        path: &CanonicalPath,
        last_signed: Option<SignedBeaconBlock>,
    ) -> Result<LatestChange, Error> {
        let store = source.store;
        let keep = |published: &Option<Published>| -> Result<Option<Published>, Error> {
            match published {
                Some(published) if published.is_canonical(store)? => Ok(Some(published.clone())),
                _ => Ok(None),
            }
        };
        let mut change = LatestChange {
            latest: Latest {
                finality: keep(&self.latest.finality)?,
                optimistic: keep(&self.latest.optimistic)?,
            },
            finality: None,
            optimistic: None,
        };
        // On another branch than the last one collected, what was signed last
        // can be older than anything on the way here, and so can it after a
        // resume that found a latest update missing.
        let missing = change.latest.optimistic.is_none() || change.latest.finality.is_none();
        let signed = match last_signed {
            None if (path.reorged && change.latest.optimistic.is_none())
                || (self.rederive_latest && missing) =>
            {
                last_signed_ancestor(store, path.ancestor)?
            }
            last_signed => last_signed,
        };
        let Some(block) = signed else {
            return Ok(change);
        };
        let Some((provenance, update)) = source.update_of(&block)? else {
            return Ok(change);
        };

        let optimistic_update = create_light_client_optimistic_update(&update);
        let optimistic = StoredUpdate {
            provenance,
            ssz: optimistic_update.to_ssz(),
        };
        change.latest.optimistic =
            Some(publish_optimistic(optimistic.clone(), &optimistic_update)?);
        change.optimistic = Some(optimistic);
        if provenance.finalized_root.is_some() {
            let finality_update = create_light_client_finality_update(&update);
            let finality = StoredUpdate {
                provenance,
                ssz: finality_update.to_ssz(),
            };
            change.latest.finality = Some(publish_finality(finality.clone(), &finality_update)?);
            change.finality = Some(finality);
        }
        Ok(change)
    }
}

/// The latest updates after a head move, with the rows of those that are new.
struct LatestChange {
    latest: Latest,
    finality: Option<StoredUpdate>,
    optimistic: Option<StoredUpdate>,
}

/// `stored`, unless its signature block left the canonical chain.
fn canonical(store: &Store, stored: Option<StoredUpdate>) -> Result<Option<StoredUpdate>, Error> {
    match stored {
        Some(stored) if is_canonical(store, &stored.provenance)? => Ok(Some(stored)),
        _ => Ok(None),
    }
}

fn is_canonical(store: &Store, provenance: &UpdateProvenance) -> Result<bool, Error> {
    let canonical = store.canonical_root_at_slot(provenance.signature_slot)?;
    Ok(canonical == Some(provenance.signature_root))
}

/// Deletes the latest update row `clear` names, whose update does not decode,
/// and no other.
fn forget_latest(
    store: &Store,
    what: &str,
    clear: fn(&mut LightClientBatch, Option<&StoredUpdate>),
    err: impl std::fmt::Debug,
) -> Result<(), Error> {
    warn!(
        what,
        ?err,
        "The stored latest light client update does not decode; deleting it alone"
    );
    let mut batch = LightClientBatch::default();
    clear(&mut batch, None);
    store.light_client_writer().commit(batch)
}

fn undecodable(what: &str, err: impl std::fmt::Debug) -> Error {
    Error::CorruptIndex(format!("{what}: {err:?}"))
}

fn participants_of(block: &SignedBeaconBlock) -> u64 {
    block.sync_aggregate().map_or(0, |aggregate| {
        aggregate.sync_committee_bits.count_ones() as u64
    })
}

/// The last block signed by anybody among `root` and the ancestors before it,
/// as far back as an update can still be derived from one: a block at or
/// below the slot states are pruned from has no parent state left to prove
/// against, and nor has any before it.
fn last_signed_ancestor(store: &Store, mut root: H256) -> Result<Option<SignedBeaconBlock>, Error> {
    let floor = store.states_pruned_below()?;
    loop {
        let Some(block) = store.get_signed_block(&root)? else {
            return Ok(None);
        };
        if block.slot() <= floor {
            return Ok(None);
        }
        if participants_of(&block) >= preset::MIN_SYNC_COMMITTEE_PARTICIPANTS {
            return Ok(Some(block));
        }
        root = block.parent_root();
    }
}

/// The blocks that became canonical since some earlier head.
struct CanonicalPath {
    /// Where the earlier head's branch meets the current one, or the current
    /// head when they do not.
    ancestor: H256,
    /// The canonical blocks after it, oldest first, or that head alone.
    blocks: Vec<H256>,
    /// Whether the earlier head is no longer canonical, or there was none.
    reorged: bool,
}

impl CanonicalPath {
    /// From `collected` to the head. Without one, or when the two branches
    /// never meet in what is stored, the head alone, as after a reorg: what was
    /// kept so far may belong to any branch.
    fn since(
        store: &Store,
        collected: Option<H256>,
        head_slot: u64,
        head_root: H256,
    ) -> Result<Self, Error> {
        let mut next = collected;
        while let Some(root) = next {
            let Some((slot, parent_root)) = store.try_block_entry(&root)? else {
                break;
            };
            if store.canonical_root_at_slot(slot)? != Some(root) {
                next = Some(parent_root);
                continue;
            }
            let blocks = store
                .canonical_blocks_in(
                    slot.saturating_add(1),
                    head_slot.saturating_add(1),
                    usize::MAX,
                )?
                .into_iter()
                .map(|(_, root)| root)
                .collect();
            return Ok(Self {
                ancestor: root,
                blocks,
                reorged: collected != Some(root),
            });
        }
        Ok(Self {
            ancestor: head_root,
            blocks: vec![head_root],
            reorged: true,
        })
    }
}

/// How [`Source`] reads states.
#[derive(Clone, Copy)]
enum StateReads {
    /// Through the store's cache, where a newly imported block's parent is.
    Cached,
    /// Past it, so reading old states evicts none the node is about to need.
    Uncached,
}

/// Derives light client data from the blocks and states `store` holds.
struct Source<'a> {
    store: &'a Store,
    states: StateReads,
    /// The update derived last. The head's is wanted twice: as a candidate and
    /// as the latest.
    derived: Option<(UpdateProvenance, LightClientUpdate)>,
}

impl<'a> Source<'a> {
    fn new(store: &'a Store, states: StateReads) -> Self {
        Self {
            store,
            states,
            derived: None,
        }
    }

    fn state(&self, root: &H256) -> Result<Option<Arc<BeaconState>>, Error> {
        match self.states {
            StateReads::Cached => self.store.get_state(root),
            StateReads::Uncached => self.store.get_state_without_caching(root),
        }
    }

    /// Takes what the canonical block at `root` gives: its update, if it beats
    /// those before it in its period, and its parent's bootstrap, if the parent
    /// is the last block before an epoch starts, which a light client may be
    /// told to trust once it is finalized. Returns the block.
    fn collect_block(
        &mut self,
        root: &H256,
        candidates: &mut Candidates,
        batch: &mut LightClientBatch,
    ) -> Result<Option<SignedBeaconBlock>, Error> {
        let Some(block) = self.store.get_signed_block(root)? else {
            return Ok(None);
        };
        let parent_root = block.parent_root();
        let Some((parent_slot, _)) = self.store.try_block_entry(&parent_root)? else {
            // The first block this directory holds.
            return Ok(Some(block));
        };
        if is_last_before_an_epoch(parent_slot, block.slot()) {
            self.collect_bootstrap(&parent_root, batch)?;
        }

        let period = compute_sync_committee_period_at_slot(parent_slot);
        let participants = participants_of(&block);
        if participants < preset::MIN_SYNC_COMMITTEE_PARTICIPANTS
            || period != compute_sync_committee_period_at_slot(block.slot())
        {
            return Ok(Some(block));
        }
        // Everything but the finalized header is known without the parent's
        // state, so an update that could not win with the best one there is
        // costs no state read.
        let at_best = UpdateRank::from(RankedFacts {
            participants,
            committee_size: preset::sync_committee_size() as u64,
            has_next_sync_committee: true,
            has_finality: true,
            attested_slot: parent_slot,
            finalized_slot: parent_slot,
            signature_slot: block.slot(),
        });
        if candidates.improves(self.store, period, block.slot(), at_best)?
            && let Some((provenance, update)) = self.update_of(&block)?
        {
            let candidate = Candidate {
                rank: UpdateRank::of(&update),
                provenance,
                ssz: Some(update.to_ssz()),
            };
            candidates.offer(self.store, period, candidate)?;
        }
        Ok(Some(block))
    }

    /// `block`'s update, unless its parent's state does not allow one.
    fn update_of(
        &mut self,
        block: &SignedBeaconBlock,
    ) -> Result<Option<(UpdateProvenance, LightClientUpdate)>, Error> {
        let signature_root = block.message_hash_tree_root();
        if let Some(derived) = &self.derived
            && derived.0.signature_root == signature_root
        {
            return Ok(Some(derived.clone()));
        }
        let attested_root = block.parent_root();
        let Some(attested_block) = self.store.get_signed_block(&attested_root)? else {
            return Ok(None);
        };
        if !has_light_client_data(attested_block.fork_name()) {
            return Ok(None);
        }
        let Some(attested_state) = self.state(&attested_root)? else {
            return Ok(None);
        };
        let finalized_root = attested_state.finalized_checkpoint().root;
        let finalized_block = self.finalized_block(finalized_root)?;
        let derived = derive_light_client_update(
            block,
            &attested_state,
            &attested_block,
            finalized_block.as_ref(),
            &self.store.config(),
        );
        let update = match derived {
            Ok(update) => update,
            // A checkpoint-synced node's anchor state may have been advanced
            // past its block, which leaves nothing to prove its child's update
            // against.
            Err(err) => {
                debug!(
                    slot = block.slot(),
                    block_root = %ShortRoot(&signature_root.0),
                    ?err,
                    "No light client update from this block"
                );
                return Ok(None);
            }
        };
        let facts = RankedFacts::of(&update);
        let narrow = |count: u64| count.try_into().unwrap_or(u32::MAX);
        let provenance = UpdateProvenance {
            fork: update.fork_name(),
            signature_root,
            attested_root,
            finalized_root: facts.has_finality.then_some(finalized_root),
            signature_slot: facts.signature_slot,
            attested_slot: facts.attested_slot,
            finalized_slot: facts.finalized_slot,
            participants: narrow(facts.participants),
            committee_size: narrow(facts.committee_size),
            has_next_sync_committee: facts.has_next_sync_committee,
        };
        self.derived = Some((provenance, update.clone()));
        Ok(Some((provenance, update)))
    }

    /// The block a finalized checkpoint with `root` names, if it is stored:
    /// genesis while the checkpoint is still empty, and genesis by its own
    /// root on a chain with an empty first epoch, which can finalize it.
    fn finalized_block(&self, root: H256) -> Result<Option<SignedBeaconBlock>, Error> {
        if root.is_zero() {
            let Some(genesis) = self.store.canonical_root_at_slot(0)? else {
                return Ok(None);
            };
            return self.store.get_signed_block(&genesis);
        }
        // Genesis by its own root, which a chain whose first blocks skip a
        // whole epoch finalizes, is carried as its own header (v1.7.0-beta.6).
        self.store.get_signed_block(&root)
    }

    fn collect_bootstrap(&self, root: &H256, batch: &mut LightClientBatch) -> Result<(), Error> {
        let Some(block) = self.store.get_signed_block(root)? else {
            return Ok(());
        };
        if !has_light_client_data(block.fork_name()) {
            return Ok(());
        }
        let Some(state) = self.state(root)? else {
            return Ok(());
        };
        match create_light_client_bootstrap(&state, &block) {
            Ok(bootstrap) => batch.put_bootstrap(root, &stored_bootstrap(&bootstrap)),
            Err(err) => debug!(
                slot = block.slot(),
                block_root = %ShortRoot(&root.0),
                ?err,
                "No light client bootstrap for this block"
            ),
        }
        Ok(())
    }
}

fn stored_bootstrap(bootstrap: &LightClientBootstrap) -> StoredBootstrap {
    StoredBootstrap {
        fork: bootstrap.fork_name(),
        slot: bootstrap.header().beacon().slot,
        ssz: bootstrap.to_ssz(),
    }
}

/// Whether an epoch starts at or after `slot` and before `next_slot`, the next
/// block's: the block at `slot` is then that epoch's checkpoint block.
fn is_last_before_an_epoch(slot: u64, next_slot: u64) -> bool {
    next_epoch_start(slot) < next_slot
}

/// The first slot of the first epoch starting at or after `slot`.
fn next_epoch_start(slot: u64) -> u64 {
    slot.div_ceil(slots_per_epoch())
        .saturating_mul(slots_per_epoch())
}

/// An update that beat every one before it in its period.
struct Candidate {
    provenance: UpdateProvenance,
    rank: UpdateRank,
    /// The update itself, when no candidate row holds it yet.
    ssz: Option<Vec<u8>>,
}

impl Candidate {
    /// The candidate a row holds, its rank taken from what is kept beside the
    /// update.
    fn stored(provenance: UpdateProvenance) -> Self {
        let rank = UpdateRank::from(RankedFacts {
            participants: provenance.participants.into(),
            committee_size: provenance.committee_size.into(),
            has_next_sync_committee: provenance.has_next_sync_committee,
            has_finality: provenance.finalized_root.is_some(),
            attested_slot: provenance.attested_slot,
            finalized_slot: provenance.finalized_slot,
            signature_slot: provenance.signature_slot,
        });
        Self {
            provenance,
            rank,
            ssz: None,
        }
    }
}

/// One period's candidates.
#[derive(Default)]
struct PeriodCandidates {
    /// In ascending slot order, and so in ascending rank.
    kept: Vec<Candidate>,
    /// The signature roots of rows to delete.
    dropped: Vec<H256>,
    best_changed: bool,
}

/// Every period's candidates, as they will be once written back.
#[derive(Default)]
struct Candidates {
    periods: BTreeMap<u64, PeriodCandidates>,
}

impl Candidates {
    fn load(store: &Store) -> Result<Self, Error> {
        let mut periods: BTreeMap<u64, PeriodCandidates> = BTreeMap::new();
        for (period, provenance) in store.light_client_candidates()? {
            let candidates = periods.entry(period).or_default();
            candidates.kept.push(Candidate::stored(provenance));
        }
        for candidates in periods.values_mut() {
            // Rows are keyed by root within a period.
            candidates
                .kept
                .sort_by_key(|candidate| candidate.provenance.signature_slot);
        }
        Ok(Self { periods })
    }

    /// `period`'s candidates. A period with a best update and no candidates is
    /// one finality settled, so its best is what a newcomer has to beat.
    fn period(&mut self, store: &Store, period: u64) -> Result<&mut PeriodCandidates, Error> {
        match self.periods.entry(period) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => {
                let mut candidates = PeriodCandidates::default();
                if let Some(best) = canonical(store, store.light_client_best_update(period)?)? {
                    candidates.kept.push(Candidate {
                        ssz: Some(best.ssz),
                        ..Candidate::stored(best.provenance)
                    });
                }
                Ok(entry.insert(candidates))
            }
        }
    }

    /// Whether an update of `rank` signed at `slot` beats every one of `period`
    /// signed before it.
    fn improves(
        &mut self,
        store: &Store,
        period: u64,
        slot: u64,
        rank: UpdateRank,
    ) -> Result<bool, Error> {
        let kept = &self.period(store, period)?.kept;
        let before = kept.partition_point(|candidate| candidate.provenance.signature_slot < slot);
        let is_held = kept
            .get(before)
            .is_some_and(|candidate| candidate.provenance.signature_slot == slot);
        Ok(!is_held
            && before
                .checked_sub(1)
                .is_none_or(|last| rank > kept[last].rank))
    }

    /// Keeps `candidate` if it beats every one of `period` before it, and drops
    /// the later ones that no longer beat it.
    fn offer(&mut self, store: &Store, period: u64, candidate: Candidate) -> Result<(), Error> {
        let slot = candidate.provenance.signature_slot;
        if !self.improves(store, period, slot, candidate.rank)? {
            return Ok(());
        }
        let candidates = self.period(store, period)?;
        let at = candidates
            .kept
            .partition_point(|kept| kept.provenance.signature_slot < slot);
        let beaten = candidates.kept[at..].partition_point(|later| later.rank <= candidate.rank);
        let dropped = candidates.kept.drain(at..at + beaten);
        candidates
            .dropped
            .extend(dropped.map(|beaten| beaten.provenance.signature_root));
        candidates.kept.insert(at, candidate);
        candidates.best_changed |= at + 1 == candidates.kept.len();
        Ok(())
    }

    /// Drops every candidate whose signature block is not canonical, however it
    /// ranks.
    fn drop_displaced(&mut self, store: &Store) -> Result<(), Error> {
        for candidates in self.periods.values_mut() {
            let best = |kept: &[Candidate]| kept.last().map(|best| best.provenance.signature_root);
            let best_before = best(&candidates.kept);
            for candidate in std::mem::take(&mut candidates.kept) {
                if is_canonical(store, &candidate.provenance)? {
                    candidates.kept.push(candidate);
                } else {
                    candidates.dropped.push(candidate.provenance.signature_root);
                }
            }
            candidates.best_changed |= best(&candidates.kept) != best_before;
        }
        Ok(())
    }

    /// Drops the candidates a reorg can no longer leave as the best: every one
    /// in a period finality has left behind, and in its own all it covers but
    /// the last.
    fn settle(&mut self, finalized_slot: u64) {
        let finalized_period = compute_sync_committee_period_at_slot(finalized_slot);
        for (period, candidates) in &mut self.periods {
            let covered = candidates
                .kept
                .partition_point(|kept| kept.provenance.signature_slot <= finalized_slot);
            let settled = if *period < finalized_period {
                candidates.kept.len()
            } else {
                covered.saturating_sub(1)
            };
            let dropped = candidates.kept.drain(..settled);
            candidates
                .dropped
                .extend(dropped.map(|settled| settled.provenance.signature_root));
        }
    }

    /// Writes the best update of every period whose best changed.
    fn write_best(&self, store: &Store, batch: &mut LightClientBatch) -> Result<(), Error> {
        for (&period, candidates) in &self.periods {
            if !candidates.best_changed {
                continue;
            }
            let Some(best) = candidates.kept.last() else {
                batch.set_best(period, None);
                continue;
            };
            let root = &best.provenance.signature_root;
            let update = match &best.ssz {
                Some(ssz) => StoredUpdate {
                    provenance: best.provenance,
                    ssz: ssz.clone(),
                },
                None => store
                    .light_client_candidate(period, root)?
                    .ok_or_else(|| Error::CorruptIndex(format!("light client candidate {root}")))?,
            };
            batch.set_best(period, Some(&update));
        }
        Ok(())
    }

    /// Writes the rows of new candidates and deletes those of dropped ones.
    fn write_rows(self, batch: &mut LightClientBatch) {
        for (period, candidates) in self.periods {
            for root in candidates.dropped {
                batch.delete_candidate(period, &root);
            }
            for candidate in candidates.kept {
                if let Some(ssz) = candidate.ssz {
                    let provenance = candidate.provenance;
                    batch.put_candidate(period, &StoredUpdate { provenance, ssz });
                }
            }
        }
    }
}

/// Settles what finality at `finalized_root` decides: which candidates can
/// still matter, and which bootstraps are of checkpoint blocks and kept for
/// good.
fn settle(
    store: &Store,
    finalized_root: H256,
    candidates: &mut Candidates,
    batch: &mut LightClientBatch,
) -> Result<(), Error> {
    let Some((finalized_slot, _)) = store.try_block_entry(&finalized_root)? else {
        return Ok(());
    };
    candidates.settle(finalized_slot);
    for (slot, root) in store.unfinalized_light_client_bootstraps(finalized_slot)? {
        let mut keep = store.canonical_root_at_slot(slot)? == Some(root);
        // Canonical, but with a canonical block between it and the next epoch,
        // it was the checkpoint block of a branch that lost.
        for later in slot + 1..=next_epoch_start(slot) {
            keep = keep && store.canonical_root_at_slot(later)?.is_none();
        }
        batch.settle_bootstrap(slot, &root, keep);
    }
    Ok(())
}

fn encode_update(
    stored: StoredUpdate,
    finalized_root: Option<H256>,
    data: &impl Serialize,
) -> Result<Published, Error> {
    let provenance = stored.provenance;
    let json = serde_json::to_vec(&Versioned::new(provenance.fork, data))
        .map_err(|err| undecodable("light client update JSON", err))?;
    Ok(Published {
        signature_root: provenance.signature_root,
        update: Arc::new(EncodedUpdate {
            fork: provenance.fork,
            json: json.into(),
            ssz: Bytes::from(stored.ssz),
            attested_root: provenance.attested_root,
            finalized_root,
            signature_slot: provenance.signature_slot,
            has_supermajority: has_sync_committee_supermajority(
                provenance.participants.into(),
                provenance.committee_size.into(),
            ),
        }),
    })
}

fn publish_finality(
    stored: StoredUpdate,
    data: &LightClientFinalityUpdate,
) -> Result<Published, Error> {
    let finalized_root = stored.provenance.finalized_root;
    encode_update(stored, finalized_root, data)
}

fn publish_optimistic(
    stored: StoredUpdate,
    data: &LightClientOptimisticUpdate,
) -> Result<Published, Error> {
    encode_update(stored, None, data)
}

/// What one [`backfill`] call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LightClientBackfill {
    /// The collector has not seen a head yet, so there is nothing to backfill
    /// up to.
    Waiting,
    /// Visited this many blocks; more remain.
    Partial(usize),
    /// Every block whose state was still held has been visited.
    Complete,
}

/// Collects up to `max_blocks` of the canonical blocks from before the
/// collector first ran, oldest first, resuming after the last one visited.
///
/// Starts at the oldest block whose parent's state can still be held, so it is
/// bounded by the unfinalized window. Deriving happens outside the writer's
/// turn and the results are merged in it, so the chain actor never waits for a
/// state to be rebuilt here.
///
/// Reads the disk and may rebuild states: for the blocking pool, never an async
/// task.
pub fn backfill(store: &Store, max_blocks: usize) -> Result<LightClientBackfill, Error> {
    let mut index = store.light_client_index_state()?;
    let Some(end) = store.light_client_collected_from()? else {
        return Ok(LightClientBackfill::Waiting);
    };
    if index.revision != LIGHT_CLIENT_INDEX_REVISION {
        return Ok(LightClientBackfill::Waiting);
    }
    if index.complete {
        return Ok(LightClientBackfill::Complete);
    }
    let started_at = index.cursor.clone();
    let slot = match &started_at {
        Some(cursor) => {
            let root = H256::from_slice(cursor);
            let entry = store.try_block_entry(&root)?;
            entry.map_or(end, |(slot, _)| slot.saturating_add(1))
        }
        None => {
            let first_block = store.earliest_canonical_block_slot()?.unwrap_or(end);
            first_block.max(store.states_pruned_below()?)
        }
    };

    let mut batch = LightClientBatch::default();
    let mut candidates = Candidates::load(store)?;
    let mut source = Source::new(store, StateReads::Uncached);
    // One more than visited, to tell whether any are left.
    let blocks = store.canonical_blocks_in(slot, end, max_blocks.saturating_add(1))?;
    let mut visited = 0;
    for &(_, root) in blocks.iter().take(max_blocks) {
        source.collect_block(&root, &mut candidates, &mut batch)?;
        index.cursor = Some(root.0.to_vec());
        index.indexed += 1;
        visited += 1;
    }
    index.complete = blocks.len() <= max_blocks;
    let found = candidates.into_new();

    let writer = store.light_client_writer();
    // The collector may have started over, and what was found is merged into
    // the rows as they are now.
    let current = store.light_client_index_state()?;
    if current.revision != LIGHT_CLIENT_INDEX_REVISION
        || current.cursor != started_at
        || store.light_client_collected_from()? != Some(end)
    {
        return Ok(LightClientBackfill::Waiting);
    }
    let mut candidates = Candidates::load(store)?;
    for (period, candidate) in found {
        if is_canonical(store, &candidate.provenance)? {
            candidates.offer(store, period, candidate)?;
        }
    }
    candidates.write_best(store, &mut batch)?;
    candidates.write_rows(&mut batch);
    batch.set_index_state(&index)?;
    writer.commit(batch)?;
    drop(writer);

    if index.complete {
        info!(blocks = index.indexed, "Light client data collected");
        return Ok(LightClientBackfill::Complete);
    }
    Ok(LightClientBackfill::Partial(visited))
}

impl Candidates {
    /// The candidates no row holds yet, in slot order within a period.
    fn into_new(self) -> impl Iterator<Item = (u64, Candidate)> {
        self.periods.into_iter().flat_map(|(period, candidates)| {
            let new = candidates
                .kept
                .into_iter()
                .filter(|candidate| candidate.ssz.is_some());
            new.map(move |candidate| (period, candidate))
        })
    }
}

#[cfg(test)]
mod tests;
