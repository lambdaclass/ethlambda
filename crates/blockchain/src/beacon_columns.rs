//! The chain actor's parking lot for data column sidecars the p2p layer's
//! checks could not judge yet.
//!
//! A sidecar is judged against a block's post-state: its parent's for a fulu
//! sidecar, its own block's for a gloas one. Until that state exists the
//! sidecar's bytes wait in `Table::PendingDataColumns`, and only their keys are
//! held in `BlockChainServer::sidecars_awaiting_parent`.
//!
//! # What bounds this
//!
//! A fulu sidecar carries a signed header, which the p2p checks verify against
//! a recent state (the head's, else the finalized checkpoint's) before it is
//! ever sent here, when such a state is cached and names the header's
//! proposer. A gossiped one is sent here only once verified; one this node
//! fetched is sent here too when no cached state can check it. A gloas sidecar
//! carries no signature at all,
//! so a peer can invent `(slot, root, index)` triples as fast as it can send
//! them. Gloas sidecars are therefore parked only when their shape passes
//! [`is_parkable_gloas`](ethlambda_state_transition::beacon::gossip::column::is_parkable_gloas),
//! and sidecars of either fork for at most [`MAX_PARKED_ROOTS_PER_SLOT`]
//! distinct block roots per slot.
//!
//! # One copy per key
//!
//! A key holds one copy. Fulu copies under one key differ only in their
//! header signature (the p2p checks verify a fulu sidecar's inclusion and KZG
//! proofs before parking it), so that signature tells them apart. A gloas
//! sidecar carries no signature and is parked before its proofs are checked,
//! so any of its cells or proofs can differ, and its whole content (its hash
//! tree root) tells copies apart instead. A copy whose signature a recent
//! state verified replaces one nothing checked. A second unchecked copy that
//! differs does not replace the one held, but marks the key contested: the one
//! held may be the forged one, so when it is replayed its column is asked for
//! again by root, and a forged copy cannot keep the authentic one out for
//! longer than that replay.
//!
//! # One slot per root
//!
//! Nothing vouches for the slot a gloas sidecar names either, and a root is
//! parked at one slot. Once this node holds the block, its own slot is the only
//! one taken, and what was parked under another is dropped for it. Before that
//! the first slot to arrive keeps the root, and the columns that came under
//! another are remembered: the ones not parked at the block's own slot by the
//! time it imports are asked for by root then. So a sidecar naming a wrong slot
//! costs the honest ones that lost to it one request, not their place.

use std::collections::{BTreeSet, HashMap, HashSet};

use ethlambda_network_api::{HeaderSignature, SidecarOrigin};
use ethlambda_state_transition::beacon::gossip::Outcome;
use ethlambda_state_transition::beacon::gossip::column::{
    is_parkable_gloas, judgeable_block_gloas,
};
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::containers::DataColumnSidecar;
use ethlambda_types::beacon::primitives::BlsSignature;
use ethlambda_types::primitives::{H256, HashTreeRoot as _};
use tracing::{debug, error, info, trace, warn};

use crate::{BlockChainServer, metrics};

/// Where a parked data column sidecar was put.
///
/// The three fields are exactly `Table::PendingDataColumns`'s key, so reading
/// the sidecar back needs nothing else. `slot` is also what the finality sweep
/// compares against.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct ParkedColumn {
    pub(crate) slot: u64,
    pub(crate) block_root: H256,
    pub(crate) index: u64,
}

/// How many distinct block roots may have sidecars parked at one slot.
///
/// A slot has one canonical block, and a short fork or an equivocating
/// proposer adds a few more, so a handful covers every honest case. A gloas
/// sidecar names its block by an unsigned root, and a fetched fulu sidecar's
/// header goes unchecked when no cached state names its proposer, so past this
/// cap the extra roots at a slot are ones nobody can vouch for, and the node
/// stops keeping rows for them.
pub(crate) const MAX_PARKED_ROOTS_PER_SLOT: usize = 4;

/// The bookkeeping that bounds the parking lot, beside the map it bounds.
#[derive(Default)]
pub(crate) struct ColumnParking {
    /// How many sidecars are parked. Kept as a running count, updated where
    /// one is parked, drained or evicted, so publishing it is not a walk over
    /// every parked root.
    pub(crate) count: usize,
    /// The block roots with sidecars parked, by the slot they were parked at:
    /// a sidecar's own block root, which is the awaited root for a gloas
    /// sidecar and a child of it for a fulu one.
    pub(crate) roots_by_slot: HashMap<u64, HashSet<H256>>,
    /// The slot each root in [`Self::roots_by_slot`] was parked at, kept as its
    /// own map rather than read back off any parked sidecar: the parked set
    /// for a root is keyed by the awaited root alone, so a fulu sidecar whose
    /// parent is a gloas root shares it, and its slot says nothing about the
    /// gloas root's.
    pub(crate) root_slots: HashMap<H256, u64>,
    /// The columns that arrived for a root of [`Self::root_slots`] under
    /// another slot than it is parked at: see the module doc's "One slot per
    /// root". Only gloas roots, whose sidecars name a slot of their own, and
    /// only columns this node samples, so a root has at most those.
    pub(crate) turned_away: HashMap<H256, BTreeSet<u64>>,
    /// What is known of the copy parked under each key, for the keys parked
    /// through [`BlockChainServer::queue_sidecar_awaiting_parent`].
    pub(crate) copies: HashMap<ParkedColumn, ParkedCopy>,
}

/// The copy parked under one key: see the module doc's "One copy per key".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ParkedCopy {
    /// What tells it apart from another copy of its key.
    pub(crate) identity: CopyIdentity,
    /// Whether a recent state verified its header signature before it was
    /// parked.
    pub(crate) verified: bool,
    /// Whether another unverified copy that differs from it was turned away
    /// while this one held the key, so the key's column is asked for again by
    /// root when this copy is replayed.
    pub(crate) contested: bool,
}

/// What tells two parked copies of one key apart: see the module doc's "One
/// copy per key".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CopyIdentity {
    /// A fulu copy's header signature. Its inclusion and KZG proofs were
    /// verified before it was parked, so nothing else in it can differ.
    Signature(BlsSignature),
    /// A gloas copy's hash tree root. It carries no signature and its proofs
    /// are checked only on replay, so two copies that differ in any cell or
    /// proof must not read as one: a root commits to all of them.
    Content(H256),
}

/// What tells `sidecar` apart from another copy of its key.
fn copy_identity(sidecar: &DataColumnSidecar) -> CopyIdentity {
    match sidecar {
        DataColumnSidecar::Fulu(sidecar) => {
            CopyIdentity::Signature(sidecar.signed_block_header.signature)
        }
        DataColumnSidecar::Gloas(sidecar) => CopyIdentity::Content(sidecar.hash_tree_root()),
    }
}

/// The root whose post-state `sidecar` cannot be checked without.
///
/// A fulu sidecar is verified against its parent's state (its proposer and
/// signature live there). A gloas sidecar carries neither, but reads its
/// commitments from its own block's bid, so it waits for that block instead.
pub(crate) fn awaited_root(sidecar: &DataColumnSidecar) -> H256 {
    match sidecar {
        DataColumnSidecar::Fulu(sidecar) => sidecar.signed_block_header.message.parent_root,
        DataColumnSidecar::Gloas(sidecar) => sidecar.beacon_block_root,
    }
}

impl BlockChainServer {
    /// Park sidecars the chain checks found no post-state for, or send them
    /// straight back to be checked if the block they wait on has one by now.
    ///
    /// The second case is a race this actor has to close, because the checks
    /// run elsewhere: the p2p layer looked for the post-state, found none and
    /// sent these, and if the block imported in between, its
    /// [`Self::drain_sidecars_awaiting_parent`] has already run and will not
    /// run again, so a sidecar parked now would wait for nothing until
    /// finality evicts it. Asked with the same predicate the checks use
    /// ([`Self::is_ready_to_judge`]), so a sidecar sent back is one they will
    /// find everything for.
    pub(crate) fn park_data_columns(
        &mut self,
        sidecars: Vec<DataColumnSidecar>,
        signature: HeaderSignature,
    ) {
        let config = self.store.config();
        let mut ready = Vec::new();
        for sidecar in sidecars {
            if let DataColumnSidecar::Gloas(gloas) = &sidecar
                && !is_parkable_gloas(&config, &self.custody_columns, gloas)
            {
                trace!(
                    slot = gloas.slot,
                    column = gloas.index,
                    "Dropping a gloas data column sidecar not shaped to be parked"
                );
                continue;
            }
            let awaited = awaited_root(&sidecar);
            if self.is_ready_to_judge(&sidecar) {
                ready.push(sidecar);
                continue;
            }
            self.queue_sidecar_awaiting_parent(awaited, sidecar, signature);
        }
        self.send_data_columns_for_checks(ready);
    }

    /// Whether the p2p checks can judge `sidecar` now: a fulu sidecar needs its
    /// parent's post-state, a gloas one its block and that block's post-state.
    ///
    /// The gloas half is [`judgeable_block_gloas`], the same call the p2p
    /// check makes first, so this actor and that one can never disagree about
    /// a root that has a state but no block, which would bounce its sidecars
    /// between them for ever. Only its `Queue` parks: any other refusal is one
    /// no later import changes (a block an `INVALID` verdict took out of fork
    /// choice), so the checks get the sidecar and drop it.
    ///
    /// The fulu half asks whether the parent's post-state exists
    /// ([`Store::has_state`](ethlambda_storage::Store::has_state)), never
    /// reads it: a state no longer cached would be rebuilt from storage on
    /// this actor's thread, which the checks' own bounded rebuild exists to
    /// keep off it. A failed existence read sends the sidecar to the checks
    /// rather than parking it: parked, it would wait for an import that may
    /// already have happened, while the checks read the state themselves and
    /// drop the sidecar if that read fails too.
    fn is_ready_to_judge(&self, sidecar: &DataColumnSidecar) -> bool {
        match sidecar {
            DataColumnSidecar::Fulu(_) => {
                let parent_root = awaited_root(sidecar);
                self.store.has_state(&parent_root).unwrap_or_else(|err| {
                    warn!(
                        parent_root = %ShortRoot(&parent_root.0),
                        %err,
                        "Could not tell whether a data column's parent has a post-state; \
                         sending it to the checks"
                    );
                    true
                })
            }
            DataColumnSidecar::Gloas(gloas) => {
                let judged = judgeable_block_gloas(&self.store, &gloas.beacon_block_root);
                !matches!(judged, Err(Outcome::Queue(_)))
            }
        }
    }

    /// Hand sidecars to the p2p layer's chain checks, which send back the
    /// ones that pass through `new_data_column_sidecars`.
    pub(crate) fn send_data_columns_for_checks(&self, sidecars: Vec<DataColumnSidecar>) {
        if sidecars.is_empty() {
            return;
        }
        let Some(ref p2p) = self.p2p else {
            return;
        };
        let _ = p2p.check_data_column_sidecars(sidecars, SidecarOrigin::Parked).inspect_err(
            |err| error!(%err, "Failed to send data column sidecars to the p2p layer for checks"),
        );
    }

    /// Park `sidecar` against the parent root it could not be checked against.
    ///
    /// Counted as `queued_for_parent` rather than as a rejection: nothing about
    /// the sidecar has been judged yet, and conflating the two is what made the
    /// deadlock invisible in the metrics (every column read as
    /// `rejected{reason="unknown_parent"}` while the real fault was upstream).
    ///
    /// There is no count cap. The queue used to hold whole sidecars and so
    /// carried one, which a follower behind the tip hit constantly:
    /// it receives gossip for the tip continuously, so the queue filled with
    /// sidecars for blocks it would not reach for minutes and then refused
    /// the ones for the block it was about to import. Measured on the eth-4
    /// follower a hundred slots behind, the queue sat pinned at its cap and
    /// dropped 2,561 sidecars in ten minutes while the chain ground through
    /// by-root lookups for slots whose columns gossip had already delivered
    /// and this function had thrown away. Evicting the furthest-ahead entry
    /// instead of the newest fixed which sidecar was lost, not that one was.
    ///
    /// The count cap is gone now that the sidecars live in
    /// `Table::PendingDataColumns` and only their keys are held here, so what
    /// grows is disk rather than this actor's memory.
    /// [`Self::evict_sidecars_awaiting_parent_at_or_below_finality`] is what
    /// bounds it, which bounds how *long* an entry lives but not how fast
    /// they arrive: the chain checks do not require `parent_root` to name a
    /// block this node knows. Every fulu sidecar reaching here has had its
    /// header's signature checked against a recent state by those checks
    /// (`recent_signature`, in
    /// `ethlambda_state_transition::beacon::gossip::column`), when one is
    /// cached *and* the header's `proposer_index` names a validator in it. A
    /// gossiped one whose header that check cannot judge is dropped there,
    /// since anyone can send one. A fetched one is not: with no cached state,
    /// or a proposer index that names none (`u64::MAX`, say), the check is
    /// skipped and a made-up header from a peer this node asked still reaches
    /// here. A gloas sidecar has no header to check at all.
    ///
    /// So both are bounded by their own block root instead: every sidecar
    /// parked for a root must share that root's slot, and a slot keeps at most
    /// [`MAX_PARKED_ROOTS_PER_SLOT`] roots, roots of blocks this actor holds
    /// exempt. A fulu sidecar's root is its header's, so inventing parents
    /// does not get past the bound. Made-up roots, from a peer this node
    /// fetched from or signed by a validator's own key, can still fill a slot
    /// ahead of an honest block this actor does not hold yet: that block's
    /// sidecars are then dropped, not parked, and its columns fetched by root
    /// once the block is held. That includes sidecars range sync fetched, which can
    /// arrive before their block does; the by-root fetch for a held block is
    /// exempt. No header is judged here, which would cost a signature
    /// check on this actor for every sidecar naming a forged one. Unlike the old count cap, this does not
    /// starve a follower behind the tip: an honest slot has one root, or a
    /// few on a fork, however many slots ahead of the head it is.
    pub(crate) fn queue_sidecar_awaiting_parent(
        &mut self,
        awaited: H256,
        sidecar: DataColumnSidecar,
        signature: HeaderSignature,
    ) {
        let parked = ParkedColumn {
            slot: sidecar.slot(),
            block_root: sidecar.block_root(),
            index: sidecar.index(),
        };
        let copy = ParkedCopy {
            identity: copy_identity(&sidecar),
            verified: signature == HeaderSignature::Verified,
            contested: false,
        };

        // Another copy of something already parked. The by-root and by-range
        // fetch paths skip gossip's seen cache entirely, so they never touch
        // the p2p actor's `SeenColumns` (which in any case only records an
        // Accept, never a park); a re-delivery reaching here is ordinary, and
        // without this check the same column would take a second slot in the
        // queue and leave a stale key behind after the first replay took its
        // row. Asked before the write rather than left to the set below,
        // because the write is what costs.
        if self
            .sidecars_awaiting_parent
            .get(&awaited)
            .is_some_and(|parked_columns| parked_columns.contains(&parked))
        {
            self.take_another_copy(parked, &sidecar, copy);
            return;
        }

        if !self.slot_fits(&parked) {
            trace!(
                slot = parked.slot,
                column = parked.index,
                block_root = %ShortRoot(&parked.block_root.0),
                "Not parking a data column sidecar: its block is parked, or held, at another slot"
            );
            return;
        }
        if !self.root_fits(parked.block_root, parked.slot) {
            trace!(
                slot = parked.slot,
                block_root = %ShortRoot(&parked.block_root.0),
                "Dropping a data column sidecar: its root does not fit the slot's bound"
            );
            return;
        }

        // The bytes go to disk before the key goes in the map, so a failed
        // write leaves no key pointing at a row that is not there.
        if let Err(err) = self.store.put_pending_data_column(&sidecar) {
            error!(%err, "Failed to park a data column sidecar");
            return;
        }

        trace!(
            slot = parked.slot,
            column = parked.index,
            awaited = %ShortRoot(&awaited.0),
            "Queueing a data column sidecar until the block it is judged against has a post-state"
        );
        self.column_parking
            .roots_by_slot
            .entry(parked.slot)
            .or_default()
            .insert(parked.block_root);
        self.column_parking
            .root_slots
            .insert(parked.block_root, parked.slot);
        let inserted = self
            .sidecars_awaiting_parent
            .entry(awaited)
            .or_default()
            .insert(parked);
        if inserted {
            self.column_parking.count += 1;
        }
        self.column_parking.copies.insert(parked, copy);
        self.publish_sidecars_awaiting_parent();
    }

    /// A copy of a key already parked: see the module doc's "One copy per
    /// key". A key parked without a record of its copy keeps its first one.
    fn take_another_copy(
        &mut self,
        parked: ParkedColumn,
        sidecar: &DataColumnSidecar,
        incoming: ParkedCopy,
    ) {
        let Some(held) = self.column_parking.copies.get_mut(&parked) else {
            return;
        };
        if held.identity == incoming.identity {
            // The same copy again; a check it passed this time counts.
            held.verified |= incoming.verified;
            return;
        }
        if held.verified {
            // The held copy carries its proposer's own signature, so this
            // one's is not.
            return;
        }
        if !incoming.verified {
            // Neither can be told forged here. The held one stays; if it is
            // the forged one, its replay fails, and the column is asked for
            // again then rather than when the block's import finds it missing.
            held.contested = true;
            trace!(
                slot = parked.slot,
                column = parked.index,
                block_root = %ShortRoot(&parked.block_root.0),
                "A second, different unverified copy of a parked data column sidecar; asking again on replay"
            );
            return;
        }
        // The incoming copy's signature was verified and the held one's was
        // not, so the held one is the one to give up: its row is overwritten
        // under the same key.
        if let Err(err) = self.store.put_pending_data_column(sidecar) {
            error!(%err, "Failed to replace a parked data column sidecar");
            return;
        }
        debug!(
            slot = parked.slot,
            column = parked.index,
            block_root = %ShortRoot(&parked.block_root.0),
            "Replacing a parked data column sidecar nothing checked with one whose signature was verified"
        );
        *held = incoming;
    }

    /// Whether the slot `parked` names is the one its root is parked at, or
    /// can be: see the module doc's "One slot per root".
    ///
    /// The block's stored row answers when there is one, imported or not: its
    /// root commits to its slot. What was parked for the root under another
    /// slot is dropped then. Without one the slot parked first stays, and a
    /// column that came under another is remembered.
    fn slot_fits(&mut self, parked: &ParkedColumn) -> bool {
        let root = parked.block_root;
        // A row that does not read decides nothing, as if there were none.
        let own_slot = self.store.stored_block_slot(&root).ok().flatten();
        if own_slot.is_some_and(|slot| slot != parked.slot) {
            return false;
        }
        match self.column_parking.root_slots.get(&root) {
            Some(&kept) if kept != parked.slot => {
                if own_slot.is_none() {
                    let columns = self.column_parking.turned_away.entry(root).or_default();
                    columns.insert(parked.index);
                    return false;
                }
                self.drop_columns_parked_at_a_wrong_slot(root, kept);
                true
            }
            _ => true,
        }
    }

    /// Drop every gloas sidecar parked for `root` at `slot`, which `root`'s
    /// block is not of: the keys, their rows and what is kept beside them. The
    /// columns turned away for them stay on record.
    fn drop_columns_parked_at_a_wrong_slot(&mut self, root: H256, slot: u64) {
        let mut dropped = Vec::new();
        if let Some(parked_columns) = self.sidecars_awaiting_parent.get_mut(&root) {
            // A fulu child of `root` waits under the same key, and stays.
            parked_columns.retain(|parked| {
                let keep = parked.block_root != root || parked.slot != slot;
                if !keep {
                    dropped.push(*parked);
                }
                keep
            });
            if parked_columns.is_empty() {
                self.sidecars_awaiting_parent.remove(&root);
            }
        }
        debug!(
            slot,
            block_root = %ShortRoot(&root.0),
            count = dropped.len(),
            "Dropping data column sidecars parked at a slot their block is not of"
        );
        self.column_parking.count = self.column_parking.count.saturating_sub(dropped.len());
        for parked in &dropped {
            self.column_parking.copies.remove(parked);
        }
        self.free_parked_root(&root);
        let keys = dropped
            .iter()
            .map(|parked| (parked.slot, parked.block_root, parked.index));
        let _ = self
            .store
            .delete_pending_data_column_sidecars(keys)
            .inspect_err(|err| error!(%err, "Failed to drop parked data column sidecars"));
        self.publish_sidecars_awaiting_parent();
    }

    /// Give back the place `root` holds at the slot it is parked at.
    fn free_parked_root(&mut self, root: &H256) {
        if let Some(slot) = self.column_parking.root_slots.remove(root)
            && let Some(roots) = self.column_parking.roots_by_slot.get_mut(&slot)
        {
            roots.remove(root);
            if roots.is_empty() {
                self.column_parking.roots_by_slot.remove(&slot);
            }
        }
    }

    /// Whether `slot` has room for sidecars of the block `root`.
    ///
    /// A root this actor already holds as a pending or held block is exempt
    /// from the per-slot cap: an honest block is known, so
    /// [`MAX_PARKED_ROOTS_PER_SLOT`] forged roots at its slot cannot shut
    /// its columns out.
    fn root_fits(&self, root: H256, slot: u64) -> bool {
        self.column_parking
            .roots_by_slot
            .get(&slot)
            .is_none_or(|roots| {
                roots.contains(&root)
                    || roots.len() < MAX_PARKED_ROOTS_PER_SLOT
                    || self.holds_block(&root)
            })
    }

    /// Whether this actor holds the block `root` names as pending (missing a
    /// parent) or held (for columns, or for its parent's payload).
    fn holds_block(&self, root: &H256) -> bool {
        self.pending_block_parents.contains_key(root)
            || self.blocks_awaiting_columns.contains_key(root)
            || self.envelopes.is_block_held(root)
    }

    /// Republish how many sidecars are parked, from the running count.
    pub(crate) fn publish_sidecars_awaiting_parent(&self) {
        metrics::set_sidecars_awaiting_parent(self.column_parking.count as u64);
    }

    /// Send every sidecar parked against `block_root` back to the p2p layer's
    /// chain checks, now that it has a post-state to be checked against (for a
    /// gloas sidecar, now that it is imported itself).
    ///
    /// Called from the one arm that means "this root now has a post-state".
    /// The ones that pass come back through `new_data_column_sidecars` as a
    /// new message, so nothing here re-enters the import path.
    pub(crate) fn drain_sidecars_awaiting_parent(&mut self, block_root: H256) {
        let Some(parked_columns) = self.sidecars_awaiting_parent.remove(&block_root) else {
            return;
        };
        debug!(
            awaited = %ShortRoot(&block_root.0),
            count = parked_columns.len(),
            "Replaying data column sidecars whose awaited block just imported"
        );
        self.column_parking.count = self
            .column_parking
            .count
            .saturating_sub(parked_columns.len());
        // The slot bound counts each parked sidecar's own block root: the
        // awaited root itself for a gloas sidecar, a child of it for a fulu
        // one. Every sidecar of one block names the same parent, so a root
        // drained here has nothing left parked elsewhere.
        let drained_roots: HashSet<H256> = parked_columns
            .iter()
            .map(|parked| parked.block_root)
            .collect();
        let mut contested: HashMap<H256, Vec<u64>> = HashMap::new();
        for root in drained_roots {
            self.free_parked_root(&root);
            let Some(mut columns) = self.column_parking.turned_away.remove(&root) else {
                continue;
            };
            let own_slot = self.store.stored_block_slot(&root).ok().flatten();
            for parked in &parked_columns {
                if parked.block_root == root && Some(parked.slot) == own_slot {
                    columns.remove(&parked.index);
                }
            }
            if !columns.is_empty() {
                contested.entry(root).or_default().extend(columns);
            }
        }
        self.publish_sidecars_awaiting_parent();

        // The contested keys are asked for again now, with the columns turned
        // away above: the copy each holds may be the forged one, and asking
        // costs a by-root request only for the rare key a second copy
        // disputed, one per custodian for every block of this replay together.
        for parked in &parked_columns {
            if self
                .column_parking
                .copies
                .remove(parked)
                .is_some_and(|copy| copy.contested)
            {
                contested
                    .entry(parked.block_root)
                    .or_default()
                    .push(parked.index);
            }
        }
        let contested = contested
            .into_iter()
            .map(|(block_root, mut columns)| {
                columns.sort_unstable();
                columns.dedup();
                (block_root, columns)
            })
            .collect();
        self.request_missing_columns_together(contested);

        let mut sidecars = Vec::with_capacity(parked_columns.len());
        for parked in parked_columns {
            // Taken, not read: the row has served its purpose either way. A
            // replay that passes is written to `DataColumns`, and one that
            // fails a check has been judged, so neither leaves anything worth
            // keeping here.
            let sidecar = match self.store.take_pending_data_column(
                parked.slot,
                &parked.block_root,
                parked.index,
            ) {
                Ok(Some(sidecar)) => sidecar,
                Ok(None) => {
                    error!(
                        slot = parked.slot,
                        column = parked.index,
                        block_root = %ShortRoot(&parked.block_root.0),
                        "A parked data column sidecar has no row to replay from"
                    );
                    continue;
                }
                Err(err) => {
                    error!(%err, "Failed to read back a parked data column sidecar");
                    continue;
                }
            };
            sidecars.push(sidecar);
        }
        self.send_data_columns_for_checks(sidecars);
    }

    /// Drop parked sidecars whose block finality has superseded.
    ///
    /// The counterpart of [`Self::evict_held_blocks_at_or_below_finality`] and
    /// run beside it, for the same reason: a parent root that never arrives
    /// would otherwise pin its children's sidecars for this node's whole
    /// uptime. A sidecar at or below the finalized slot can never be needed
    /// again, since the chain checks would drop it outright now.
    pub(crate) fn evict_sidecars_awaiting_parent_at_or_below_finality(&mut self) {
        let finalized_slot = self
            .store
            .latest_finalized()
            .expect("finalized checkpoint exists")
            .slot;

        // Swept on every call, not only when a row is dropped: a root whose
        // sidecars were all replayed or refused leaves its bookkeeping behind,
        // and nothing else would clear it.
        self.column_parking
            .roots_by_slot
            .retain(|slot, _| *slot > finalized_slot);
        self.column_parking
            .root_slots
            .retain(|_, slot| *slot > finalized_slot);
        let root_slots = &self.column_parking.root_slots;
        self.column_parking
            .turned_away
            .retain(|root, _| root_slots.contains_key(root));
        self.column_parking
            .copies
            .retain(|parked, _| parked.slot > finalized_slot);

        if self.sidecars_awaiting_parent.is_empty() {
            return;
        }

        let mut dropped: Vec<ParkedColumn> = Vec::new();
        self.sidecars_awaiting_parent.retain(|_, parked_columns| {
            parked_columns.retain(|parked| {
                let keep = parked.slot > finalized_slot;
                if !keep {
                    dropped.push(*parked);
                }
                keep
            });
            !parked_columns.is_empty()
        });

        if !dropped.is_empty() {
            self.column_parking.count = self.column_parking.count.saturating_sub(dropped.len());
            info!(
                finalized_slot,
                count = dropped.len(),
                "Evicting parked data column sidecars that finality has superseded"
            );
            // The rows go with the keys, so a key dropped from the map never
            // leaves its bytes on disk with nothing left to read them.
            let keys = dropped
                .iter()
                .map(|parked| (parked.slot, parked.block_root, parked.index));
            let _ = self
                .store
                .delete_pending_data_column_sidecars(keys)
                .inspect_err(|err| error!(%err, "Failed to drop parked data column sidecars"));
            self.publish_sidecars_awaiting_parent();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{
        GENESIS_TIME, bare_block, bare_state, beacon_server, beacon_server_recording, beacon_store,
        beacon_store_at_slot_10, gloas_sidecar_at, gloas_store_at_slot_10, sidecar_at,
    };

    /// Park `sidecars` as copies whose header signature nothing checked.
    fn park(server: &mut BlockChainServer, sidecars: Vec<DataColumnSidecar>) {
        server.park_data_columns(sidecars, HeaderSignature::Unverified);
    }

    /// [`sidecar_at`] under a header signature of its own: another copy of
    /// the same key.
    fn copy_signed(slot: u64, parent_root: H256, byte: u8) -> DataColumnSidecar {
        let mut sidecar = sidecar_at(slot, parent_root);
        sidecar.signed_block_header.signature = BlsSignature([byte; 96]);
        DataColumnSidecar::Fulu(sidecar)
    }

    /// The signature of the copy parked under `key`, read back from its row.
    fn parked_signature(server: &BlockChainServer, key: ParkedColumn) -> BlsSignature {
        let Some(DataColumnSidecar::Fulu(parked)) = server
            .store
            .take_pending_data_column(key.slot, &key.block_root, key.index)
            .expect("read")
        else {
            panic!("a fulu sidecar is parked under the key");
        };
        server
            .store
            .put_pending_data_column(&DataColumnSidecar::Fulu(parked.clone()))
            .expect("put back");
        parked.signed_block_header.signature
    }

    /// A sidecar whose parent's post-state is stored but no longer cached is
    /// sent to the checks without the actor reading that state: asking
    /// whether it exists is enough, and reading it would rebuild it from
    /// storage on this actor's thread.
    #[test]
    fn a_cold_parent_state_is_not_rebuilt_on_the_actor_to_park_a_sidecar() {
        let backend = std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::default());
        // Written through one store, dropped so its writer commits the
        // anchor's state, then reopened with nothing cached.
        drop(crate::tests::store_with_bare_head_on(backend.clone(), 10));
        let store = ethlambda_storage::Store::from_db_state(backend)
            .expect("read")
            .expect("a store is on record");
        let anchor = ethlambda_storage::CacheKey::BlockState(H256::ZERO);
        let (mut server, p2p) = beacon_server_recording(store);
        server.store.uncache_state(anchor);

        park(
            &mut server,
            vec![DataColumnSidecar::Fulu(sidecar_at(10, H256::ZERO))],
        );

        assert_eq!(p2p.checks.lock().unwrap().len(), 1, "sent to the checks");
        assert!(server.sidecars_awaiting_parent.is_empty(), "not parked");
        assert!(
            server.store.cached_state(anchor).is_none(),
            "the parent's state was rebuilt on the actor"
        );
    }

    /// A copy nothing checked holds a key only until a copy whose signature a
    /// recent state verified arrives: that one replaces it under the same
    /// key, so a forged signature parked first cannot keep the authentic
    /// copy out. A verified copy, once held, is not replaced by an unchecked
    /// one, and either way the key takes one place in the queue.
    #[test]
    fn an_unverified_parked_copy_gives_way_to_a_verified_one() {
        let mut server = beacon_server(beacon_store_at_slot_10());
        let parent_root = H256::repeat_byte(9);
        let forged = copy_signed(10, parent_root, 0xf0);
        let authentic = copy_signed(10, parent_root, 0xa0);
        let key = ParkedColumn {
            slot: 10,
            block_root: forged.block_root(),
            index: forged.index(),
        };
        assert_eq!(key.block_root, authentic.block_root(), "one key");

        server.park_data_columns(vec![forged.clone()], HeaderSignature::Unverified);
        assert_eq!(parked_signature(&server, key), BlsSignature([0xf0; 96]));
        server.park_data_columns(vec![authentic], HeaderSignature::Verified);
        assert_eq!(
            parked_signature(&server, key),
            BlsSignature([0xa0; 96]),
            "the verified copy replaced the unverified one"
        );
        server.park_data_columns(vec![forged], HeaderSignature::Unverified);
        assert_eq!(
            parked_signature(&server, key),
            BlsSignature([0xa0; 96]),
            "an unverified copy does not replace a verified one"
        );
        assert_eq!(server.column_parking.count, 1);
        assert_eq!(server.sidecars_awaiting_parent[&parent_root].len(), 1);
        assert!(!server.column_parking.copies[&key].contested);
    }

    /// Two copies of one key that nothing could check: the first keeps the
    /// key, and the second marks it contested, so when the first is replayed
    /// its column is asked for again by root at once. A forged copy parked
    /// first then keeps an authentic one out no longer than its own replay,
    /// rather than until the block's import finds the column missing.
    #[test]
    fn a_contested_unverified_copy_has_its_column_asked_for_again_on_replay() {
        let (mut server, p2p) = beacon_server_recording(beacon_store_at_slot_10());
        let parent_root = H256::repeat_byte(9);
        let first = copy_signed(10, parent_root, 0xf0);
        let second = copy_signed(10, parent_root, 0xa0);
        let block_root = first.block_root();
        let index = first.index();

        server.park_data_columns(vec![first.clone()], HeaderSignature::Unverified);
        server.park_data_columns(vec![first.clone()], HeaderSignature::Unverified);
        let key = ParkedColumn {
            slot: 10,
            block_root,
            index,
        };
        assert!(
            !server.column_parking.copies[&key].contested,
            "the same copy again disputes nothing"
        );
        server.park_data_columns(vec![second], HeaderSignature::Unverified);
        assert!(server.column_parking.copies[&key].contested);

        server.drain_sidecars_awaiting_parent(parent_root);
        assert_eq!(
            *p2p.checks.lock().unwrap(),
            vec![vec![first]],
            "the held copy is replayed"
        );
        let fetches = p2p.fetches.lock().unwrap();
        assert_eq!(fetches.len(), 1, "the contested column is asked for again");
        assert_eq!(fetches[0].block_root, block_root);
        assert_eq!(fetches[0].columns, vec![index]);
        assert!(!fetches[0].needs_block);
        assert!(server.column_parking.copies.is_empty());
    }

    /// One replay's contested keys are asked for in one message, whichever
    /// blocks they are of, each block's columns in order.
    #[test]
    fn one_replay_asks_for_every_contested_key_in_one_message() {
        let (mut server, p2p) = beacon_server_recording(beacon_store_at_slot_10());
        let parent_root = H256::repeat_byte(9);
        let copy = |proposer: u64, index: u64, signature: u8| {
            let mut sidecar = sidecar_at(10, parent_root);
            sidecar.index = index;
            sidecar.signed_block_header.message.proposer_index = proposer;
            sidecar.signed_block_header.signature = BlsSignature([signature; 96]);
            DataColumnSidecar::Fulu(sidecar)
        };
        let blocks = [0, 1].map(|proposer| copy(proposer, 0, 0).block_root());
        for proposer in [0, 1] {
            for index in [7, 3] {
                park(&mut server, vec![copy(proposer, index, 0xf0)]);
                park(&mut server, vec![copy(proposer, index, 0xa0)]);
            }
            // Nothing disputes this one.
            park(&mut server, vec![copy(proposer, 5, 0xf0)]);
        }

        server.drain_sidecars_awaiting_parent(parent_root);

        assert_eq!(*p2p.fetch_batches.lock().unwrap(), vec![2], "one message");
        let fetches = p2p.fetches.lock().unwrap();
        let asked: HashMap<H256, Vec<u64>> = fetches
            .iter()
            .map(|request| (request.block_root, request.columns.clone()))
            .collect();
        assert_eq!(asked, HashMap::from(blocks.map(|root| (root, vec![3, 7]))));
        assert_eq!(p2p.checks.lock().unwrap()[0].len(), 6, "all are replayed");
    }

    #[test]
    fn a_data_column_sidecar_naming_a_parent_with_no_state_is_parked_not_stored() {
        // `beacon_store` writes no anchor state (see its own doc comment), so
        // any parent root at all is unknown here, including the anchor's own.
        let (mut server, p2p) = beacon_server_recording(beacon_store_at_slot_10());
        let parent_root = H256::repeat_byte(9);
        let sidecar = sidecar_at(10, parent_root);
        let block_root = sidecar.signed_block_header.message.hash_tree_root();

        park(&mut server, vec![DataColumnSidecar::Fulu(sidecar)]);

        // Not stored: it has not been checked, so it has not been accepted.
        assert_eq!(
            server
                .store
                .data_column_indices_for(10, &block_root)
                .unwrap(),
            Vec::<u64>::new()
        );
        // But kept, under the parent it is waiting on. Dropping it here is
        // what deadlocks a follower running the availability gate: a held
        // block writes no post-state, so every sidecar of every child of it
        // lands in exactly this branch.
        assert_eq!(
            server
                .sidecars_awaiting_parent
                .get(&parent_root)
                .map(HashSet::len),
            Some(1)
        );
        assert!(p2p.checks.lock().unwrap().is_empty());
    }

    #[test]
    fn a_sidecar_whose_parent_imported_meanwhile_goes_back_for_checks_not_into_the_queue() {
        // The race the p2p layer's checks open: they found no parent state,
        // then the parent imported and drained its (still empty) queue before
        // this message arrived. Parking it now would strand it until
        // finality, since that parent never drains again.
        let (mut server, p2p) = beacon_server_recording(beacon_store_at_slot_10());
        let parent_root = H256::repeat_byte(9);
        server
            .store
            .insert_state(parent_root, bare_state())
            .expect("insert");
        let sidecar = sidecar_at(10, parent_root);

        park(&mut server, vec![DataColumnSidecar::Fulu(sidecar.clone())]);

        assert!(server.sidecars_awaiting_parent.is_empty());
        assert_eq!(
            *p2p.checks.lock().unwrap(),
            vec![vec![DataColumnSidecar::Fulu(sidecar)]]
        );
    }

    #[test]
    fn a_parked_sidecar_goes_back_for_checks_once_its_parent_gains_a_post_state() {
        // The deadlock this closes, in miniature: while the parent has no
        // post-state every sidecar under it parks, and if parking were the end
        // of the story the queue would only ever grow. What breaks the cycle
        // is that gaining a post-state releases them, to the p2p layer's
        // checks, since this actor no longer judges a sidecar itself.
        let (mut server, p2p) = beacon_server_recording(beacon_store_at_slot_10());
        let parent_root = H256::repeat_byte(9);
        let sidecar = sidecar_at(10, parent_root);
        let block_root = sidecar.signed_block_header.message.hash_tree_root();

        park(&mut server, vec![DataColumnSidecar::Fulu(sidecar.clone())]);
        assert!(server.sidecars_awaiting_parent.contains_key(&parent_root));

        server.drain_sidecars_awaiting_parent(parent_root);

        // Gone from the queue and from `PendingDataColumns`, and handed to
        // the checks exactly as it was parked.
        assert!(!server.sidecars_awaiting_parent.contains_key(&parent_root));
        assert!(
            server
                .store
                .take_pending_data_column_sidecar(10, &block_root, 0)
                .expect("DB read should succeed")
                .is_none()
        );
        assert_eq!(
            *p2p.checks.lock().unwrap(),
            vec![vec![DataColumnSidecar::Fulu(sidecar)]]
        );
    }

    /// A gloas-active server with a recording p2p ref, sampling columns 0..8.
    fn gloas_server() -> (BlockChainServer, std::sync::Arc<crate::tests::RecordingP2P>) {
        let (mut server, p2p) = beacon_server_recording(gloas_store_at_slot_10());
        server.custody_columns = (0..8).collect();
        (server, p2p)
    }

    /// The count the parking lot publishes is the sum of what it holds.
    fn assert_count_matches(server: &BlockChainServer) {
        let held: usize = server
            .sidecars_awaiting_parent
            .values()
            .map(HashSet::len)
            .sum();
        assert_eq!(server.column_parking.count, held);
    }

    #[test]
    fn a_gloas_sidecar_for_an_unimported_block_parks_on_its_own_block_and_replays_when_it_imports()
    {
        // A gloas sidecar is judged against its own block (the commitments are
        // in its bid), so it waits on that block's post-state where a fulu one
        // waits on its parent's.
        let (mut server, p2p) = gloas_server();
        let block_root = H256::repeat_byte(5);
        let sidecar = gloas_sidecar_at(10, block_root, 3);

        park(&mut server, vec![sidecar.clone()]);

        assert_eq!(
            server.sidecars_awaiting_parent.get(&block_root),
            Some(&HashSet::from([ParkedColumn {
                slot: 10,
                block_root,
                index: 3,
            }]))
        );
        assert_eq!(server.column_parking.count, 1);
        // Parked and not custodied.
        assert!(!server.store.has_data_column(10, &block_root, 3));
        assert!(p2p.checks.lock().unwrap().is_empty());

        // The block imports: what was waiting on it goes back for checks, as
        // it was parked.
        server.drain_sidecars_awaiting_parent(block_root);

        assert!(server.sidecars_awaiting_parent.is_empty());
        assert_eq!(server.column_parking.count, 0);
        assert!(server.column_parking.roots_by_slot.is_empty());
        assert!(
            server
                .store
                .take_pending_data_column(10, &block_root, 3)
                .expect("DB read should succeed")
                .is_none()
        );
        assert_eq!(*p2p.checks.lock().unwrap(), vec![vec![sidecar]]);
    }

    #[test]
    fn a_gloas_sidecar_whose_block_has_a_state_goes_straight_back_for_checks() {
        let (mut server, p2p) = gloas_server();
        let block_root = H256::repeat_byte(5);
        server
            .store
            .insert_signed_block(block_root, bare_block(10, H256::ZERO))
            .expect("insert block");
        server
            .store
            .insert_state(block_root, bare_state())
            .expect("insert");
        let sidecar = gloas_sidecar_at(10, block_root, 3);

        park(&mut server, vec![sidecar.clone()]);

        assert!(server.sidecars_awaiting_parent.is_empty());
        assert_eq!(*p2p.checks.lock().unwrap(), vec![vec![sidecar]]);
    }

    /// The p2p check will not judge a sidecar whose block is missing, so this
    /// actor must not call it ready either: a state with no block would send it
    /// back and forth between the two for ever.
    #[test]
    fn a_gloas_sidecar_whose_root_has_a_state_but_no_block_is_parked_not_bounced() {
        let (mut server, p2p) = gloas_server();
        let block_root = H256::repeat_byte(5);
        server
            .store
            .insert_state(block_root, bare_state())
            .expect("insert");

        park(&mut server, vec![gloas_sidecar_at(10, block_root, 3)]);

        assert!(server.sidecars_awaiting_parent.contains_key(&block_root));
        assert!(p2p.checks.lock().unwrap().is_empty());
    }

    /// Two gloas copies of one key carry no signature to tell them apart, and
    /// are parked before their proofs are checked, so their content does: a
    /// second copy with another cell marks the key contested, and when the
    /// held copy is replayed its column is asked for again by root. The same
    /// copy again disputes nothing.
    #[test]
    fn a_second_different_gloas_copy_has_its_column_asked_for_again_on_replay() {
        let (mut server, p2p) = gloas_server();
        let block_root = H256::repeat_byte(5);
        let first = gloas_sidecar_at(10, block_root, 3);
        let DataColumnSidecar::Gloas(mut altered) = first.clone() else {
            unreachable!("a gloas sidecar");
        };
        let cell: ethlambda_types::beacon::containers::fulu::Cell =
            libssz_types::SszVector::try_from(vec![
                1u8;
                ethlambda_types::beacon::preset::BYTES_PER_CELL
            ])
            .expect("exact cell size");
        altered.column = vec![cell].try_into().expect("one cell");
        let second = DataColumnSidecar::Gloas(altered);
        assert_ne!(first, second);
        let key = ParkedColumn {
            slot: 10,
            block_root,
            index: 3,
        };

        park(&mut server, vec![first.clone()]);
        park(&mut server, vec![first.clone()]);
        assert!(
            !server.column_parking.copies[&key].contested,
            "the same copy again disputes nothing"
        );
        park(&mut server, vec![second]);
        assert!(
            server.column_parking.copies[&key].contested,
            "a different copy of the key was taken for the one held"
        );
        assert_eq!(server.column_parking.count, 1);

        server.drain_sidecars_awaiting_parent(block_root);
        assert_eq!(
            *p2p.checks.lock().unwrap(),
            vec![vec![first]],
            "the held copy is replayed"
        );
        let fetches = p2p.fetches.lock().unwrap();
        assert_eq!(fetches.len(), 1, "the contested column is asked for again");
        assert_eq!(fetches[0].block_root, block_root);
        assert_eq!(fetches[0].columns, vec![3]);
    }

    #[test]
    fn a_gloas_sidecar_is_parked_and_counted_awaiting_its_parent() {
        // Gloas blocks import, so a parked row has a block to drain it.
        let (mut server, p2p) = gloas_server();
        let block_root = H256::repeat_byte(5);

        park(&mut server, vec![gloas_sidecar_at(10, block_root, 3)]);

        assert!(server.sidecars_awaiting_parent.contains_key(&block_root));
        assert_eq!(server.column_parking.count, 1);
        assert!(p2p.checks.lock().unwrap().is_empty());
    }

    #[test]
    fn a_fulu_sidecar_naming_a_gloas_root_as_parent_does_not_decide_that_roots_slot() {
        // The parked set is keyed by the awaited root alone, so a forged fulu
        // sidecar whose parent is the gloas root R shares R's set. R's slot
        // must come from its own record, not from whichever element the set
        // yields first.
        let (mut server, _p2p) = gloas_server();
        let root = H256::repeat_byte(5);
        park(
            &mut server,
            vec![DataColumnSidecar::Fulu(sidecar_at(7, root))],
        );

        park(
            &mut server,
            vec![gloas_sidecar_at(10, root, 0), gloas_sidecar_at(10, root, 1)],
        );

        assert_eq!(server.column_parking.root_slots.get(&root), Some(&10));
        assert_eq!(server.sidecars_awaiting_parent[&root].len(), 3);

        // Draining the root frees its bookkeeping even though the first parked
        // element was the fulu one.
        server.drain_sidecars_awaiting_parent(root);
        assert!(server.column_parking.roots_by_slot.is_empty());
        assert!(server.column_parking.root_slots.is_empty());
    }

    #[test]
    fn a_gloas_root_parked_at_one_slot_refuses_a_sidecar_naming_another() {
        let (mut server, _p2p) = gloas_server();
        let root = H256::repeat_byte(5);
        park(
            &mut server,
            vec![DataColumnSidecar::Fulu(sidecar_at(7, root))],
        );
        park(&mut server, vec![gloas_sidecar_at(10, root, 0)]);

        park(&mut server, vec![gloas_sidecar_at(9, root, 1)]);

        assert!(
            !server.sidecars_awaiting_parent[&root]
                .iter()
                .any(|parked| parked.slot == 9)
        );
        assert_count_matches(&server);
    }

    /// A gloas sidecar names its slot itself, so before the block is known a
    /// forged one that arrives first keeps the root at a wrong slot. The
    /// honest columns that lost to it are asked for by root the moment the
    /// block imports, however many wrong slots were tried.
    #[test]
    fn columns_that_lost_to_a_forged_slot_are_asked_for_when_the_block_imports() {
        let (mut server, p2p) = gloas_server();
        let root = H256::repeat_byte(5);
        for forged_slot in [9, 8, 7] {
            park(&mut server, vec![gloas_sidecar_at(forged_slot, root, 0)]);
        }
        let honest: Vec<_> = (0..3).map(|i| gloas_sidecar_at(10, root, i)).collect();
        park(&mut server, honest);
        assert_eq!(server.column_parking.root_slots.get(&root), Some(&9));
        assert_eq!(server.sidecars_awaiting_parent[&root].len(), 1);

        server
            .store
            .insert_signed_block(root, bare_block(10, H256::ZERO))
            .expect("insert block");
        server.drain_sidecars_awaiting_parent(root);

        let fetches = p2p.fetches.lock().unwrap();
        assert_eq!(fetches.len(), 1, "one request");
        assert_eq!(fetches[0].block_root, root);
        assert_eq!(fetches[0].columns, vec![0, 1, 2]);
        assert!(server.column_parking.turned_away.is_empty());
        assert!(server.column_parking.root_slots.is_empty());
        assert_count_matches(&server);
    }

    /// Once this node holds the block its own slot is known: the honest
    /// columns take the root over from a forged slot, whose sidecars go with
    /// their rows, and no other slot is taken after. A fulu child waiting on
    /// the same root is not part of that. A column that lost before the block
    /// was held is still asked for.
    #[test]
    fn a_held_blocks_own_slot_takes_its_root_back_from_a_forged_one() {
        let (mut server, p2p) = gloas_server();
        let root = H256::repeat_byte(5);
        let child = sidecar_at(11, root);
        park(&mut server, vec![DataColumnSidecar::Fulu(child)]);
        let forged = |i| gloas_sidecar_at(9, root, i);
        park(&mut server, vec![forged(0), forged(1)]);
        park(&mut server, vec![gloas_sidecar_at(10, root, 5)]);
        server
            .store
            .insert_pending_block(root, bare_block(10, H256::repeat_byte(0xee)))
            .expect("hold the block");

        let honest = [0, 1].map(|i| gloas_sidecar_at(10, root, i));
        park(&mut server, honest.to_vec());
        park(&mut server, vec![forged(2)]);

        let parked_slots = |server: &BlockChainServer| {
            let mut slots: Vec<(u64, u64)> = server.sidecars_awaiting_parent[&root]
                .iter()
                .filter(|parked| parked.block_root == root)
                .map(|parked| (parked.slot, parked.index))
                .collect();
            slots.sort_unstable();
            slots
        };
        assert_eq!(parked_slots(&server), [(10, 0), (10, 1)]);
        assert_eq!(server.sidecars_awaiting_parent[&root].len(), 3);
        assert_eq!(server.column_parking.root_slots.get(&root), Some(&10));
        assert!(!server.column_parking.roots_by_slot.contains_key(&9));
        assert!(server.column_parking.copies.keys().all(|key| key.slot != 9));
        assert_count_matches(&server);
        for index in 0..3 {
            let row = server.store.take_pending_data_column(9, &root, index);
            assert_eq!(row.expect("read"), None, "no row left at the wrong slot");
        }

        server.drain_sidecars_awaiting_parent(root);
        let replayed = p2p.checks.lock().unwrap().concat();
        for sidecar in &honest {
            assert!(replayed.contains(sidecar));
        }
        assert!(replayed.iter().all(|sidecar| sidecar.slot() != 9));
        let fetches = p2p.fetches.lock().unwrap();
        assert_eq!(fetches.len(), 1);
        assert_eq!(fetches[0].columns, vec![5]);
    }

    /// What was turned away for a root goes with the root, at finality too.
    #[test]
    fn eviction_forgets_the_columns_turned_away() {
        let (mut server, _p2p) = gloas_server();
        let root = H256::repeat_byte(5);
        park(
            &mut server,
            vec![gloas_sidecar_at(9, root, 0), gloas_sidecar_at(10, root, 1)],
        );
        assert!(server.column_parking.turned_away.contains_key(&root));
        server.column_parking.root_slots.insert(root, 0);

        server.evict_sidecars_awaiting_parent_at_or_below_finality();

        assert!(server.column_parking.turned_away.is_empty());
    }

    #[test]
    fn eviction_clears_gloas_bookkeeping_even_when_no_sidecar_is_left_to_drop() {
        // A root whose sidecars were all replayed leaves its entries behind;
        // the sweep must not return early on an empty parking map.
        let mut server = beacon_server(beacon_store(GENESIS_TIME, 10));
        let root = H256::repeat_byte(5);
        server
            .column_parking
            .roots_by_slot
            .insert(10, HashSet::from([root]));
        server.column_parking.root_slots.insert(root, 10);
        assert!(server.sidecars_awaiting_parent.is_empty());

        server.evict_sidecars_awaiting_parent_at_or_below_finality();

        assert!(server.column_parking.roots_by_slot.is_empty());
        assert!(server.column_parking.root_slots.is_empty());
    }

    #[test]
    fn a_root_the_actor_already_holds_as_a_block_is_exempt_from_the_slot_cap() {
        let (mut server, _p2p) = gloas_server();
        for byte in 1..=MAX_PARKED_ROOTS_PER_SLOT as u8 {
            park(
                &mut server,
                vec![gloas_sidecar_at(10, H256::repeat_byte(byte), 0)],
            );
        }
        let honest = H256::repeat_byte(0xaa);
        let forged = H256::repeat_byte(0xbb);
        // The honest block is pending on a parent this node does not have.
        server.pending_block_parents.insert(honest, H256::ZERO);

        park(
            &mut server,
            vec![
                gloas_sidecar_at(10, forged, 0),
                gloas_sidecar_at(10, honest, 0),
            ],
        );

        assert!(!server.sidecars_awaiting_parent.contains_key(&forged));
        assert!(server.sidecars_awaiting_parent.contains_key(&honest));
        assert_count_matches(&server);
    }

    /// Fulu sidecars count against the same per-slot bound, by their own
    /// block's root: a header whose signature check was skipped (no cached
    /// head state, or a proposer index outside it) cannot park rows without
    /// limit by naming a new parent each time. A block this actor holds for
    /// its columns is exempt, so forged roots cannot crowd out its sidecars.
    #[test]
    fn fulu_sidecars_at_one_slot_park_no_more_block_roots_than_the_cap() {
        let (mut server, _p2p) = gloas_server();
        let sidecars: Vec<ethlambda_types::beacon::containers::fulu::DataColumnSidecar> = (1
            ..=MAX_PARKED_ROOTS_PER_SLOT as u8 + 1)
            .map(|byte| sidecar_at(10, H256::repeat_byte(byte)))
            .collect();
        for sidecar in &sidecars {
            park(&mut server, vec![DataColumnSidecar::Fulu(sidecar.clone())]);
        }

        let (admitted, refused) = sidecars.split_at(MAX_PARKED_ROOTS_PER_SLOT);
        for sidecar in admitted {
            let parent = sidecar.signed_block_header.message.parent_root;
            assert!(server.sidecars_awaiting_parent.contains_key(&parent));
        }
        let refused = &refused[0];
        let refused_root = DataColumnSidecar::Fulu(refused.clone()).block_root();
        assert!(
            !server
                .sidecars_awaiting_parent
                .contains_key(&refused.signed_block_header.message.parent_root)
        );
        assert!(
            server
                .store
                .take_pending_data_column(10, &refused_root, 0)
                .expect("DB read should succeed")
                .is_none(),
            "a refused root leaves no row on disk"
        );
        assert_count_matches(&server);

        // The same sidecar once its block is held for columns.
        server.blocks_awaiting_columns.insert(refused_root, 10);
        park(&mut server, vec![DataColumnSidecar::Fulu(refused.clone())]);
        assert!(
            server
                .sidecars_awaiting_parent
                .contains_key(&refused.signed_block_header.message.parent_root)
        );
        assert_count_matches(&server);

        // Draining a parent releases its child's root from the slot's bound.
        let first_parent = admitted[0].signed_block_header.message.parent_root;
        let first_root = DataColumnSidecar::Fulu(admitted[0].clone()).block_root();
        server.drain_sidecars_awaiting_parent(first_parent);
        assert!(!server.column_parking.root_slots.contains_key(&first_root));
        assert!(!server.column_parking.roots_by_slot[&10].contains(&first_root));
    }

    #[test]
    fn a_misshapen_or_uncustodied_gloas_sidecar_is_dropped_before_anything_is_written() {
        let (mut server, _p2p) = gloas_server();
        let block_root = H256::repeat_byte(5);
        // Not a column this node samples.
        let uncustodied = gloas_sidecar_at(10, block_root, 9);
        // No cells at all.
        let mut empty = gloas_sidecar_at(10, block_root, 3);
        if let DataColumnSidecar::Gloas(sidecar) = &mut empty {
            sidecar.column = Default::default();
            sidecar.kzg_proofs = Default::default();
        }

        park(&mut server, vec![uncustodied, empty]);

        assert!(server.sidecars_awaiting_parent.is_empty());
        assert_eq!(server.column_parking.count, 0);
        for index in [3, 9] {
            assert!(
                server
                    .store
                    .take_pending_data_column(10, &block_root, index)
                    .expect("DB read should succeed")
                    .is_none()
            );
        }
    }

    #[test]
    fn a_slot_parks_no_more_roots_than_the_cap() {
        let (mut server, _p2p) = gloas_server();
        let roots: Vec<H256> = (1..=MAX_PARKED_ROOTS_PER_SLOT as u8 + 1)
            .map(H256::repeat_byte)
            .collect();
        for &root in &roots {
            park(&mut server, vec![gloas_sidecar_at(10, root, 0)]);
        }

        let (admitted, refused) = roots.split_at(MAX_PARKED_ROOTS_PER_SLOT);
        for root in admitted {
            assert!(server.sidecars_awaiting_parent.contains_key(root));
        }
        for root in refused {
            assert!(!server.sidecars_awaiting_parent.contains_key(root));
            assert!(
                server
                    .store
                    .take_pending_data_column(10, root, 0)
                    .expect("DB read should succeed")
                    .is_none(),
                "a refused root leaves no row on disk"
            );
        }
        assert_eq!(server.column_parking.count, MAX_PARKED_ROOTS_PER_SLOT);

        // A root already parked keeps taking its other columns, and another
        // slot has a cap of its own.
        park(
            &mut server,
            vec![
                gloas_sidecar_at(10, admitted[0], 1),
                gloas_sidecar_at(9, refused[0], 0),
            ],
        );
        assert_eq!(server.sidecars_awaiting_parent[&admitted[0]].len(), 2);
        assert!(server.sidecars_awaiting_parent.contains_key(&refused[0]));
        assert_count_matches(&server);
    }

    #[test]
    fn every_sidecar_parked_for_a_gloas_root_shares_its_slot() {
        let (mut server, _p2p) = gloas_server();
        let root = H256::repeat_byte(5);
        park(
            &mut server,
            vec![gloas_sidecar_at(10, root, 0), gloas_sidecar_at(9, root, 1)],
        );

        assert_eq!(
            server.sidecars_awaiting_parent.get(&root),
            Some(&HashSet::from([ParkedColumn {
                slot: 10,
                block_root: root,
                index: 0,
            }]))
        );
        assert!(
            server
                .store
                .take_pending_data_column(9, &root, 1)
                .expect("DB read should succeed")
                .is_none()
        );
        assert_count_matches(&server);
    }

    #[test]
    fn eviction_frees_the_roots_and_the_count_of_a_finalized_slot() {
        // Populated directly, as `parked_sidecars_are_dropped_once_finality_
        // passes_their_slot` is: the finalized slot is fixed at init.
        let mut server = beacon_server(beacon_store(GENESIS_TIME, 10));
        let root = H256::repeat_byte(5);
        server.sidecars_awaiting_parent.insert(
            root,
            HashSet::from([ParkedColumn {
                slot: 10,
                block_root: root,
                index: 0,
            }]),
        );
        server.column_parking.count = 1;
        server
            .column_parking
            .roots_by_slot
            .insert(10, HashSet::from([root]));

        server.evict_sidecars_awaiting_parent_at_or_below_finality();

        assert!(server.sidecars_awaiting_parent.is_empty());
        assert_eq!(server.column_parking.count, 0);
        assert!(server.column_parking.roots_by_slot.is_empty());
    }

    #[test]
    fn a_parked_sidecar_holds_its_bytes_on_disk_and_not_in_the_queue() {
        // The queue's size is chosen by whoever is gossiping, so what it holds
        // per entry is the thing that has to stay small: a key, not a cell per
        // blob.
        let mut server = beacon_server(beacon_store_at_slot_10());
        let parent_root = H256::repeat_byte(9);
        let sidecar = sidecar_at(10, parent_root);
        let block_root = sidecar.signed_block_header.message.hash_tree_root();

        park(&mut server, vec![DataColumnSidecar::Fulu(sidecar)]);

        assert_eq!(
            server.sidecars_awaiting_parent.get(&parent_root),
            Some(&HashSet::from([ParkedColumn {
                slot: 10,
                block_root,
                index: 0,
            }]))
        );
        assert!(
            server
                .store
                .take_pending_data_column_sidecar(10, &block_root, 0)
                .expect("DB read should succeed")
                .is_some(),
            "the sidecar's bytes belong in PendingDataColumns"
        );
    }

    #[test]
    fn a_parked_sidecar_does_not_satisfy_the_availability_gate() {
        // Why the parked rows get a table of their own. Nothing has judged a
        // parked sidecar's inclusion proof, its KZG batch or its proposer
        // signature, so a peer that could get one counted as custodied would
        // be able to release a held block with a column it invented.
        let mut server = beacon_server(beacon_store_at_slot_10());
        let sidecar = sidecar_at(10, H256::repeat_byte(9));
        let block_root = sidecar.signed_block_header.message.hash_tree_root();

        park(&mut server, vec![DataColumnSidecar::Fulu(sidecar)]);

        assert_eq!(
            server
                .store
                .data_column_indices_for(10, &block_root)
                .expect("DB read should succeed"),
            Vec::<u64>::new(),
            "an unverified sidecar must be invisible to data_column_indices_for"
        );
    }

    #[test]
    fn a_sidecar_parked_twice_takes_one_slot_in_the_queue() {
        // The by-root and by-range fetch paths skip gossip's seen cache
        // entirely, so nothing between them and this actor dedups a
        // re-delivery while the parent is still stateless; it is ordinary. A
        // second entry would leave a key with no row behind it once the
        // first replay took it.
        let mut server = beacon_server(beacon_store_at_slot_10());
        let parent_root = H256::repeat_byte(9);

        park(
            &mut server,
            vec![DataColumnSidecar::Fulu(sidecar_at(10, parent_root))],
        );
        park(
            &mut server,
            vec![DataColumnSidecar::Fulu(sidecar_at(10, parent_root))],
        );

        assert_eq!(
            server
                .sidecars_awaiting_parent
                .get(&parent_root)
                .map(HashSet::len),
            Some(1)
        );
    }

    #[test]
    fn parked_sidecars_are_dropped_once_finality_passes_their_slot() {
        // Populated directly rather than through `park_data_columns`: the
        // chain checks refuse a sidecar at or below the finalized slot before
        // it could ever be parked, so the only way to observe the sweep is to
        // park one behind their back. The finalized slot is fixed at init, so
        // the store carries it rather than the test moving it.
        let mut server = beacon_server(beacon_store(GENESIS_TIME, 10));
        let superseded = H256::repeat_byte(1);
        let still_wanted = H256::repeat_byte(2);
        let parked_at = |slot: u64| ParkedColumn {
            slot,
            block_root: H256::repeat_byte(9),
            index: 0,
        };
        server
            .sidecars_awaiting_parent
            .insert(superseded, HashSet::from([parked_at(10)]));
        server
            .sidecars_awaiting_parent
            .insert(still_wanted, HashSet::from([parked_at(20)]));

        server.evict_sidecars_awaiting_parent_at_or_below_finality();

        // A parent root that never arrives would otherwise pin its children's
        // sidecars for this node's whole uptime; one still above finality is
        // a parent that may yet show up.
        assert!(!server.sidecars_awaiting_parent.contains_key(&superseded));
        assert!(server.sidecars_awaiting_parent.contains_key(&still_wanted));
    }
}
