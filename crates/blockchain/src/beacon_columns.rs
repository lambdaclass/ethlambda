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
//! the head state before it is ever sent here, when that state is cached and
//! names the header's proposer. A gloas sidecar carries no signature at all,
//! so a peer can invent `(slot, root, index)` triples as fast as it can send
//! them. Gloas sidecars are therefore parked only when their shape passes
//! [`is_parkable_gloas`](ethlambda_state_transition::beacon::gossip::column::is_parkable_gloas),
//! and sidecars of either fork for at most [`MAX_PARKED_ROOTS_PER_SLOT`]
//! distinct block roots per slot.

use std::collections::{HashMap, HashSet};

use ethlambda_network_api::SidecarOrigin;
use ethlambda_state_transition::beacon::gossip::column::{
    cached_state_vouches_for, is_parkable_gloas, judgeable_block_gloas,
};
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::containers::DataColumnSidecar;
use ethlambda_types::primitives::H256;
use tracing::{debug, error, info, trace};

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
/// sidecar names its block by an unsigned root, and a fulu sidecar's header
/// goes unchecked when no cached state names its proposer, so past this cap
/// the extra roots at a slot are ones nobody can vouch for, and the node stops
/// keeping rows for them.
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
    /// The roots parked past their slot's bound on a header a cached state
    /// vouched for ([`BlockChainServer::header_vouched_for`]), by slot and
    /// the proposer index the header names: one per validator and slot, so a
    /// validator's key adds at most one root past a slot's bound (a root it
    /// parked while the slot had room is not recorded here).
    pub(crate) vouched: HashMap<(u64, u64), H256>,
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
    pub(crate) fn park_data_columns(&mut self, sidecars: Vec<DataColumnSidecar>) {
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
            self.queue_sidecar_awaiting_parent(awaited, sidecar);
        }
        self.send_data_columns_for_checks(ready);
    }

    /// Whether the p2p checks can judge `sidecar` now: a fulu sidecar needs its
    /// parent's post-state, a gloas one its block and that block's post-state.
    ///
    /// The gloas half is [`judgeable_block_gloas`], the same call the p2p
    /// check makes first, so this actor and that one can never disagree about
    /// a root that has a state but no block, which would bounce its sidecars
    /// between them for ever.
    fn is_ready_to_judge(&self, sidecar: &DataColumnSidecar) -> bool {
        match sidecar {
            DataColumnSidecar::Fulu(_) => {
                matches!(self.store.get_state(&awaited_root(sidecar)), Ok(Some(_)))
            }
            DataColumnSidecar::Gloas(gloas) => {
                judgeable_block_gloas(&self.store, &gloas.beacon_block_root).is_ok()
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
    /// block this node knows. Every sidecar reaching here, gossiped or
    /// fetched, has had its header's signature checked against the head state
    /// by those checks (`queue_unless_forged`, in
    /// `ethlambda_state_transition::beacon::gossip::column`), but only when a
    /// head state is already cached *and* the header's `proposer_index` names
    /// a validator in it: with no cached head state, or a proposer index that
    /// names none (`u64::MAX`, say), that check is skipped and a made-up
    /// header still reaches here. A gloas sidecar has no header to check at
    /// all.
    ///
    /// So both are bounded by their own block root instead: every sidecar
    /// parked for a root must share that root's slot, and a slot keeps at most
    /// [`MAX_PARKED_ROOTS_PER_SLOT`] roots. Exempt are roots of blocks this
    /// actor holds, and fulu headers a cached state (the head's, else a
    /// checkpoint's) vouches for, one root past the bound per validator and
    /// slot ([`Self::header_vouched_for`]), so made-up headers filling a slot
    /// cannot shut an honest block's columns out while any such state is
    /// cached. With none (right after a start, say), nothing can vouch, and
    /// an honest root over the bound is dropped like any other, its columns
    /// fetched by root once its block is held. A fulu sidecar's root
    /// is its header's, so inventing parents does not get past the bound.
    /// Unlike the old count cap, this does not starve a follower behind the
    /// tip: an honest slot has one root, or a few on a fork, however many
    /// slots ahead of the head it is.
    pub(crate) fn queue_sidecar_awaiting_parent(
        &mut self,
        awaited: H256,
        sidecar: DataColumnSidecar,
    ) {
        let parked = ParkedColumn {
            slot: sidecar.slot(),
            block_root: sidecar.block_root(),
            index: sidecar.index(),
        };

        // A re-delivery of something already parked. The by-root and by-range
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
            return;
        }

        let mut vouched_by = None;
        if !self.root_fits(parked.block_root, parked.slot) {
            let Some(proposer) = self.header_vouched_for(&sidecar, parked.block_root) else {
                trace!(
                    slot = parked.slot,
                    block_root = %ShortRoot(&parked.block_root.0),
                    "Dropping a data column sidecar: its root does not fit the slot's bound"
                );
                return;
            };
            vouched_by = Some(proposer);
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
        if let Some(proposer) = vouched_by {
            self.column_parking
                .vouched
                .insert((parked.slot, proposer), parked.block_root);
        }
        let inserted = self
            .sidecars_awaiting_parent
            .entry(awaited)
            .or_default()
            .insert(parked);
        if inserted {
            self.column_parking.count += 1;
        }
        self.publish_sidecars_awaiting_parent();
    }

    /// Whether a sidecar of the block `root` at `slot` may be parked: the root
    /// is not already parked at another slot, and this slot has room for it.
    ///
    /// A root this actor already holds as a pending or held block is exempt
    /// from the per-slot cap: an honest block is known, so
    /// [`MAX_PARKED_ROOTS_PER_SLOT`] forged roots at its slot cannot shut
    /// its columns out. It still has to match the slot
    /// it was first parked at.
    fn root_fits(&self, root: H256, slot: u64) -> bool {
        if self
            .column_parking
            .root_slots
            .get(&root)
            .is_some_and(|&parked_slot| parked_slot != slot)
        {
            return false;
        }
        self.column_parking
            .roots_by_slot
            .get(&slot)
            .is_none_or(|roots| {
                roots.contains(&root)
                    || roots.len() < MAX_PARKED_ROOTS_PER_SLOT
                    || self.holds_block(&root)
            })
    }

    /// The proposer index of `sidecar`'s header, if it is a fulu sidecar whose
    /// header a cached state vouches for
    /// ([`cached_state_vouches_for`](ethlambda_state_transition::beacon::gossip::column::cached_state_vouches_for))
    /// and that validator has no other root, at the slot, parked on such an
    /// exemption ([`ColumnParking::vouched`]).
    ///
    /// Asked only when [`Self::root_fits`] has said no, so the per-slot bound
    /// cannot be filled with made-up headers to shut an honest block's
    /// columns out while a state is cached to judge by. Inside that state's
    /// lookahead only the slot's proposer earns the exemption; past its end,
    /// any validator's signature does, once per slot, so a key adds at most
    /// one root past the bound and cannot take the proposer's; before the
    /// state's epoch, none does. The one-per-validator check comes first, and a header
    /// naming another validator inside the lookahead is answered without a
    /// BLS check; one that passes costs one on this actor, once per root,
    /// since the root is then parked and its other columns fit without one.
    fn header_vouched_for(&self, sidecar: &DataColumnSidecar, root: H256) -> Option<u64> {
        let DataColumnSidecar::Fulu(fulu) = sidecar else {
            return None;
        };
        let header = &fulu.signed_block_header.message;
        let key = (header.slot, header.proposer_index);
        if self
            .column_parking
            .vouched
            .get(&key)
            .is_some_and(|&vouched| vouched != root)
        {
            return None;
        }
        cached_state_vouches_for(&self.store, &fulu.signed_block_header)
            .then_some(header.proposer_index)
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
        for &root in &drained_roots {
            if let Some(slot) = self.column_parking.root_slots.remove(&root)
                && let Some(roots) = self.column_parking.roots_by_slot.get_mut(&slot)
            {
                roots.remove(&root);
                if roots.is_empty() {
                    self.column_parking.roots_by_slot.remove(&slot);
                }
            }
        }
        self.column_parking
            .vouched
            .retain(|_, root| !drained_roots.contains(root));
        self.publish_sidecars_awaiting_parent();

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
        self.column_parking
            .vouched
            .retain(|(slot, _), _| *slot > finalized_slot);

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
    use ethlambda_types::primitives::HashTreeRoot as _;

    #[test]
    fn a_data_column_sidecar_naming_a_parent_with_no_state_is_parked_not_stored() {
        // `beacon_store` writes no anchor state (see its own doc comment), so
        // any parent root at all is unknown here, including the anchor's own.
        let (mut server, p2p) = beacon_server_recording(beacon_store_at_slot_10());
        let parent_root = H256::repeat_byte(9);
        let sidecar = sidecar_at(10, parent_root);
        let block_root = sidecar.signed_block_header.message.hash_tree_root();

        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar)]);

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

        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar.clone())]);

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

        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar.clone())]);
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

        server.park_data_columns(vec![sidecar.clone()]);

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

        server.park_data_columns(vec![sidecar.clone()]);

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

        server.park_data_columns(vec![gloas_sidecar_at(10, block_root, 3)]);

        assert!(server.sidecars_awaiting_parent.contains_key(&block_root));
        assert!(p2p.checks.lock().unwrap().is_empty());
    }

    #[test]
    fn a_gloas_sidecar_is_parked_and_counted_awaiting_its_parent() {
        // Gloas blocks import, so a parked row has a block to drain it.
        let (mut server, p2p) = gloas_server();
        let block_root = H256::repeat_byte(5);

        server.park_data_columns(vec![gloas_sidecar_at(10, block_root, 3)]);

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
        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar_at(7, root))]);

        server.park_data_columns(vec![
            gloas_sidecar_at(10, root, 0),
            gloas_sidecar_at(10, root, 1),
        ]);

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
        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar_at(7, root))]);
        server.park_data_columns(vec![gloas_sidecar_at(10, root, 0)]);

        server.park_data_columns(vec![gloas_sidecar_at(9, root, 1)]);

        assert!(
            !server.sidecars_awaiting_parent[&root]
                .iter()
                .any(|parked| parked.slot == 9)
        );
        assert_count_matches(&server);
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
            server.park_data_columns(vec![gloas_sidecar_at(10, H256::repeat_byte(byte), 0)]);
        }
        let honest = H256::repeat_byte(0xaa);
        let forged = H256::repeat_byte(0xbb);
        // The honest block is pending on a parent this node does not have.
        server.pending_block_parents.insert(honest, H256::ZERO);

        server.park_data_columns(vec![
            gloas_sidecar_at(10, forged, 0),
            gloas_sidecar_at(10, honest, 0),
        ]);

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
            server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar.clone())]);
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
        server.park_data_columns(vec![DataColumnSidecar::Fulu(refused.clone())]);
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

    /// A fulu head state cached as the store's head, its validators keyed for
    /// `test_state::sign_for`, at `slot`.
    fn cache_fulu_head_state(
        server: &BlockChainServer,
        slot: u64,
    ) -> ethlambda_types::beacon::containers::BeaconState {
        use ethlambda_state_transition::beacon::helpers::test_state;
        use ethlambda_types::beacon::fork::ForkName;

        let mut head_state = test_state::with_signing_validators_at(ForkName::Fulu, 4);
        if let ethlambda_types::beacon::containers::BeaconState::Fulu(fulu) = &mut head_state {
            fulu.slot = slot;
        }
        head_state.apply_pending_mutations();
        let head = server.store.head().expect("head");
        server.store.cache_state(
            ethlambda_storage::CacheKey::BlockState(head),
            std::sync::Arc::new(head_state.clone()),
        );
        head_state
    }

    /// `sidecar_at(slot, parent)`, its header naming `proposer` and signed
    /// with that validator's test key.
    fn signed_sidecar(
        server: &BlockChainServer,
        head_state: &ethlambda_types::beacon::containers::BeaconState,
        slot: u64,
        parent: H256,
        proposer: u64,
    ) -> DataColumnSidecar {
        use ethlambda_state_transition::beacon::helpers::misc::{
            compute_domain, compute_epoch_at_slot, compute_signing_root,
        };
        use ethlambda_state_transition::beacon::helpers::test_state;
        use ethlambda_types::beacon::constants::DOMAIN_BEACON_PROPOSER;

        let mut sidecar = sidecar_at(slot, parent);
        sidecar.signed_block_header.message.proposer_index = proposer;
        let header = &sidecar.signed_block_header.message;
        let config = server.store.config();
        let fork_version =
            config.fork_version(config.fork_at_epoch(compute_epoch_at_slot(header.slot)));
        let domain = compute_domain(
            DOMAIN_BEACON_PROPOSER,
            fork_version,
            head_state.genesis_validators_root(),
        );
        let signing_root = compute_signing_root(header.hash_tree_root(), domain);
        sidecar.signed_block_header.signature =
            test_state::sign_for(proposer as usize, signing_root);
        DataColumnSidecar::Fulu(sidecar)
    }

    /// Fill `slot`'s bound with made-up fulu headers (a proposer index the
    /// head state does not name, so no signature check stopped them).
    fn fill_slot_with_forged_roots(server: &mut BlockChainServer, slot: u64) {
        for byte in 1..=MAX_PARKED_ROOTS_PER_SLOT as u8 {
            let mut forged = sidecar_at(slot, H256::repeat_byte(byte));
            forged.signed_block_header.message.proposer_index = u64::MAX;
            server.park_data_columns(vec![DataColumnSidecar::Fulu(forged)]);
        }
        assert_eq!(
            server.column_parking.roots_by_slot[&slot].len(),
            MAX_PARKED_ROOTS_PER_SLOT
        );
    }

    fn parked_for(server: &BlockChainServer, parent: u8) -> bool {
        server
            .sidecars_awaiting_parent
            .contains_key(&H256::repeat_byte(parent))
    }

    /// Made-up fulu headers fill a slot's bound; inside the head state's
    /// lookahead, a header signed by the slot's proposer is still parked,
    /// one signed by another validator is not, and the proposer earns one
    /// root only.
    #[test]
    fn forged_fulu_roots_cannot_shut_out_a_header_the_head_state_verifies() {
        let (mut server, _p2p) = gloas_server();
        // At slot 0, so its lookahead covers slot 10, where validator 0 (the
        // builder's lookahead entry) proposes.
        let head_state = cache_fulu_head_state(&server, 0);
        fill_slot_with_forged_roots(&mut server, 10);

        // Unsigned, the proposer's header is held to the bound.
        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar_at(
            10,
            H256::repeat_byte(0xaa),
        ))]);
        assert!(!parked_for(&server, 0xaa));
        // Signed by a validator the lookahead does not name for the slot.
        let by_other = signed_sidecar(&server, &head_state, 10, H256::repeat_byte(0xbb), 1);
        server.park_data_columns(vec![by_other]);
        assert!(!parked_for(&server, 0xbb));

        let honest = signed_sidecar(&server, &head_state, 10, H256::repeat_byte(0xaa), 0);
        server.park_data_columns(vec![honest]);
        assert!(parked_for(&server, 0xaa));
        // A second root signed by the proposer for the same slot.
        let second = signed_sidecar(&server, &head_state, 10, H256::repeat_byte(0xcc), 0);
        server.park_data_columns(vec![second]);
        assert!(!parked_for(&server, 0xcc));
        assert_count_matches(&server);
    }

    /// On a follower behind the tip, whose head state's lookahead ends before
    /// the slot, any validator's signature earns its root the exemption, one
    /// root past the bound per validator and slot, so made-up headers still
    /// cannot shut the honest proposer out.
    #[test]
    fn past_the_lookahead_each_signing_validator_earns_one_root_per_slot() {
        let (mut server, _p2p) = gloas_server();
        // At slot 0, its lookahead ends before slot 100.
        let slot = 100;
        assert!(slot >= ethlambda_types::beacon::preset::proposer_lookahead_length() as u64);
        let head_state = cache_fulu_head_state(&server, 0);
        fill_slot_with_forged_roots(&mut server, slot);

        let first = signed_sidecar(&server, &head_state, slot, H256::repeat_byte(0xaa), 1);
        server.park_data_columns(vec![first]);
        assert!(parked_for(&server, 0xaa));
        let again = signed_sidecar(&server, &head_state, slot, H256::repeat_byte(0xbb), 1);
        server.park_data_columns(vec![again]);
        assert!(!parked_for(&server, 0xbb));
        let another = signed_sidecar(&server, &head_state, slot, H256::repeat_byte(0xcc), 2);
        server.park_data_columns(vec![another]);
        assert!(parked_for(&server, 0xcc));

        // Once the first root's columns are replayed, its validator may vouch
        // for another.
        server.drain_sidecars_awaiting_parent(H256::repeat_byte(0xaa));
        assert!(!server.column_parking.vouched.contains_key(&(slot, 1)));
        assert!(server.column_parking.vouched.contains_key(&(slot, 2)));
        assert_count_matches(&server);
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

        server.park_data_columns(vec![uncustodied, empty]);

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
            server.park_data_columns(vec![gloas_sidecar_at(10, root, 0)]);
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
        server.park_data_columns(vec![
            gloas_sidecar_at(10, admitted[0], 1),
            gloas_sidecar_at(9, refused[0], 0),
        ]);
        assert_eq!(server.sidecars_awaiting_parent[&admitted[0]].len(), 2);
        assert!(server.sidecars_awaiting_parent.contains_key(&refused[0]));
        assert_count_matches(&server);
    }

    #[test]
    fn every_sidecar_parked_for_a_gloas_root_shares_its_slot() {
        let (mut server, _p2p) = gloas_server();
        let root = H256::repeat_byte(5);
        server.park_data_columns(vec![
            gloas_sidecar_at(10, root, 0),
            gloas_sidecar_at(9, root, 1),
        ]);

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

        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar)]);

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

        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar)]);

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

        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar_at(10, parent_root))]);
        server.park_data_columns(vec![DataColumnSidecar::Fulu(sidecar_at(10, parent_root))]);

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
