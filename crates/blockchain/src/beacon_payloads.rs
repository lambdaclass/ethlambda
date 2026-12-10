//! Execution-layer bookkeeping for gloas payloads.
//!
//! Before gloas a block carries its payload, so the execution client's verdict
//! on it is the block's and the optimistic-sync machinery in
//! `ethlambda_state_transition::beacon::fork_choice` works on blocks. In gloas
//! the payload arrives later, in an envelope, and fork choice weighs a FULL and
//! an EMPTY node per block. A payload the execution client rejects must take
//! only its FULL node (and whatever builds on it) with it; the block and its
//! EMPTY branch stay viable. This module is that second granularity:
//!
//! ```text
//! envelope ──► newPayloadV5 ──► VALID    apply, status Valid
//!                           ├─► SYNCING  apply, status Syncing (NOT_VALIDATED)
//!                           └─► INVALID  do not apply, status Invalid,
//!                                        drop children built on the FULL node
//!
//! forkchoiceUpdated(V4) ──► VALID    Syncing payloads on the head's ancestry -> Valid
//!                       └─► INVALID  first invalid payload after latestValidHash:
//!                                    unverify it, drop its FULL children
//! ```
//!
//! # Which hash names what
//!
//! A gloas block's EL hash depends on the node: its FULL node is the payload
//! the envelope revealed (the bid's `block_hash`); its EMPTY node is the last
//! payload before it (the bid's `parent_block_hash`). `SignedBeaconBlock::
//! execution_block_hash` is `None` for gloas on purpose, so the helpers here
//! read the bid.

use std::collections::HashMap;

use ethlambda_engine::ForkchoiceStateV1;
use ethlambda_state_transition::beacon::fork_choice::{
    self, PayloadStatus, PayloadStatusEnum, PayloadValidity,
};
use ethlambda_storage::{Store, beacon_api_index::ExecutionVerdict};
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::containers::{SignedBeaconBlock, gloas};
use ethlambda_types::beacon::primitives::ExecutionBlockHash;
use ethlambda_types::beacon::signing::compute_start_slot_at_epoch;
use ethlambda_types::primitives::H256;
use tracing::{debug, error, warn};

use crate::BlockChainServer;

/// The bid a gloas block carries, or `None` for any other fork.
pub(crate) fn bid_of(block: &SignedBeaconBlock) -> Option<&gloas::ExecutionPayloadBid> {
    match block {
        SignedBeaconBlock::Gloas(inner) => {
            Some(&inner.message.body.signed_execution_payload_bid.message)
        }
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_)
        | SignedBeaconBlock::Deneb(_)
        | SignedBeaconBlock::Electra(_)
        | SignedBeaconBlock::Fulu(_)
        | SignedBeaconBlock::Lean(_) => None,
    }
}

/// The execution hash of the payload `root` carries on the chain, or `None` if
/// it carries none: a pre-gloas block's own payload (cached at import), or a
/// gloas block's verified payload (cached when the envelope is applied, and
/// read back off the bid for a payload verified before a restart emptied the
/// cache).
pub(crate) fn payload_hash_of(store: &Store, root: H256) -> Option<ExecutionBlockHash> {
    if let Some(hash) = store.beacon_el_block_hash(root) {
        return Some(hash);
    }
    if !store.has_verified_payload(&root) {
        return None;
    }
    let block = store.get_signed_block(&root).ok().flatten()?;
    bid_of(&block).map(|bid| bid.block_hash)
}

/// The execution hash a checkpoint root stands for in `forkchoiceUpdated`.
///
/// A gloas block is `bid.parent_block_hash` (gloas `fork-choice.md`, "Modified
/// `notify_forkchoice_updated`": the payload a checkpoint block builds on is
/// the one a node can know to be final, since the block's own payload may
/// never be revealed). A pre-gloas block keeps its own payload's hash.
pub fn checkpoint_hash(store: &Store, root: H256) -> ExecutionBlockHash {
    if let Some(block) = store.get_signed_block(&root).ok().flatten()
        && let Some(bid) = bid_of(&block)
    {
        return bid.parent_block_hash;
    }
    store.beacon_el_block_hash(root).unwrap_or(H256::ZERO)
}

/// `get_safe_execution_block_hash` (bellatrix `fast-confirmation.md`, modified
/// by gloas): the execution block hash of the most recent block the Fast
/// Confirmation Rule confirmed, which `forkchoiceUpdated` carries as the safe
/// block.
///
/// Bellatrix through fulu name the confirmed block's own payload hash; gloas
/// names its `bid.parent_block_hash`, since only the parent payload of a
/// confirmed beacon block is safe. [`checkpoint_hash`] is exactly that pair,
/// including for a pre-gloas block under a gloas head, and it answers zero for
/// a block with no known payload (a pre-bellatrix block), the way the
/// finalized hash does.
///
/// The rule has not run yet (or was reset while the node is syncing) when the
/// store holds no confirmed root, and then its own initialization applies: the
/// finalized block. So does a confirmed block that is no longer on the head's
/// chain: see [`safe_root`].
pub(crate) fn get_safe_execution_block_hash(store: &Store) -> ExecutionBlockHash {
    checkpoint_hash(store, safe_root(store))
}

/// The block `forkchoiceUpdated` names as safe: the most recent confirmed one
/// while it is on the stored head's chain at or above finality, and the
/// finalized block otherwise.
///
/// The rule runs once a slot, at the tick, while imports move the head many
/// times a slot, and the execution client refuses a safe block that is not an
/// ancestor of the head (`-38002 Invalid forkchoice state`). A confirmed block
/// leaves the head's chain only when the rule's synchrony assumption broke,
/// and the rule's own next run then falls back to the finalized block too
/// (`get_latest_confirmed`'s canonical check). Checked against the canonical
/// `BlockRoots` index, which `update_checkpoints` keeps on the stored head's
/// chain: one point read, where walking the head's ancestry would decode a
/// block per hop. The confirmed block's slot is the one the run recorded with
/// it, so this decodes nothing either. A slot the index cannot answer counts
/// as off the chain. This clamp is not in the specification; see
/// `docs/spec_deviations.md`.
fn safe_root(store: &Store) -> H256 {
    let finalized = store.beacon_finalized_checkpoint();
    let Some((slot, confirmed)) = store.fast_confirmed_block() else {
        return finalized.root;
    };
    if confirmed == finalized.root {
        return confirmed;
    }
    // Every canonical block at or after the finalized epoch's start slot other
    // than the finalized block itself descends from it, so this also keeps a
    // confirmed block that finality has overtaken out.
    let on_head_chain = slot >= compute_start_slot_at_epoch(finalized.epoch)
        && store.canonical_root_at_slot(slot).ok().flatten() == Some(confirmed);
    if on_head_chain {
        confirmed
    } else {
        finalized.root
    }
}

/// What `forkchoiceUpdated` should carry for the current head, or `None` when
/// there is nothing to say yet.
pub(crate) struct ForkchoicePlan {
    pub(crate) state: ForkchoiceStateV1,
    /// Whether the head block is gloas or later, which selects
    /// `engine_forkchoiceUpdatedV4` (with custody columns) over V3.
    pub(crate) gloas: bool,
}

/// Builds the `forkchoiceUpdated` payload for `head_root`.
///
/// Head: a gloas head's FULL node is the payload its envelope revealed
/// (`bid.block_hash`), its EMPTY node the payload before it
/// (`bid.parent_block_hash`). `None` while the head's payload status has not
/// been computed (a gloas head is ambiguous without it), and while the head
/// hash is zero, as before.
///
/// Finalized: the finalized block's `bid.parent_block_hash` (spec). Safe: the
/// spec's `get_safe_execution_block_hash`, the payload hash of the most recent
/// block the Fast Confirmation Rule confirmed ([`get_safe_execution_block_hash`]).
/// Before the rule's first run its confirmed root is the finalized block, as
/// its initialization sets it.
pub(crate) fn forkchoice_plan(store: &Store, head_root: H256) -> Option<ForkchoicePlan> {
    let head_block = store.get_signed_block(&head_root).ok().flatten();
    let head_bid = head_block.as_ref().and_then(bid_of);
    let head_block_hash = match head_bid {
        Some(bid) => match store.head_payload_status()? {
            PayloadStatus::Full => bid.block_hash,
            PayloadStatus::Empty | PayloadStatus::Pending => bid.parent_block_hash,
        },
        None => store.beacon_el_block_hash(head_root).unwrap_or(H256::ZERO),
    };
    if head_block_hash.is_zero() {
        return None;
    }
    let state = ForkchoiceStateV1 {
        head_block_hash,
        safe_block_hash: get_safe_execution_block_hash(store),
        finalized_block_hash: checkpoint_hash(store, store.beacon_finalized_checkpoint().root),
    };
    Some(ForkchoicePlan {
        state,
        gloas: head_bid.is_some(),
    })
}

/// The slot at or below which a block is final: the EL chain walks stop there.
fn finality_floor(store: &Store) -> (u64, H256) {
    let finalized = store.beacon_finalized_checkpoint();
    (compute_start_slot_at_epoch(finalized.epoch), finalized.root)
}

/// The block whose payload `root`'s payload builds on in the execution layer,
/// or `None` when it is below what this store knows (an anchor's parent) or
/// null.
///
/// A gloas block names it in its bid: the ancestor whose payload hash is
/// `bid.parent_block_hash`, skipping every block between that built on an
/// EMPTY node (their payloads are not in this chain). A pre-gloas block
/// builds on its parent's payload. The one rule both
/// [`resolve_invalid_payload`] and [`mark_payloads_validated`] walk by, since
/// treating every verified ancestor as an EL ancestor would condemn or
/// validate payloads the block never built on.
fn el_parent(store: &Store, root: H256) -> Option<H256> {
    let block = store.get_signed_block(&root).ok().flatten()?;
    let (_slot, parent) = store.block_entry(&root)?;
    let Some(bid) = bid_of(&block) else {
        return payload_hash_of(store, parent).map(|_| parent);
    };
    if bid.parent_block_hash.is_zero() {
        return None;
    }
    let (floor_slot, floor_root) = finality_floor(store);
    let mut cursor = parent;
    loop {
        if payload_hash_of(store, cursor) == Some(bid.parent_block_hash) {
            return Some(cursor);
        }
        // Nothing below finality is searched: the walk would only scan the
        // whole window for an answer no verdict can act on.
        let (slot, next) = store.block_entry(&cursor)?;
        if cursor == floor_root || slot <= floor_slot {
            return None;
        }
        cursor = next;
    }
}

/// `start` and then each EL parent in turn, ending at the first block at or
/// below finality (included) or the first with no EL parent.
fn el_chain(store: &Store, start: H256) -> Vec<H256> {
    let (floor_slot, floor_root) = finality_floor(store);
    let mut chain = vec![start];
    let mut cursor = start;
    while let Some(parent) = el_parent(store, cursor) {
        chain.push(parent);
        let at_floor = store
            .block_entry(&parent)
            .is_some_and(|(slot, _)| slot <= floor_slot);
        if parent == floor_root || at_floor {
            break;
        }
        cursor = parent;
    }
    chain
}

/// The nearest ancestor-or-self of `from` whose payload hash is `hash`: the
/// block a `forkchoiceUpdated` verdict about `hash` is about.
pub(crate) fn payload_holder(store: &Store, from: H256, hash: ExecutionBlockHash) -> Option<H256> {
    let (floor_slot, floor_root) = finality_floor(store);
    let mut cursor = from;
    loop {
        if payload_hash_of(store, cursor) == Some(hash) {
            return Some(cursor);
        }
        let (slot, next) = store.block_entry(&cursor)?;
        if cursor == floor_root || slot <= floor_slot {
            return None;
        }
        cursor = next;
    }
}

/// The block whose payload is the first invalid one on `holder`'s EL chain,
/// per `optimistic-sync.md`'s `latestValidHash` table, reading payloads rather
/// than blocks.
///
/// [`fork_choice::resolve_invalid_block`] walks parents while each carries a
/// cached payload hash, which stops at the first gloas block whose payload was
/// never revealed. Here the walk follows [`el_parent`], so a payload applied
/// to an ancestor that `holder` did not build on (it built on that ancestor's
/// EMPTY node) is never reached, and an `INVALID` verdict about `holder`
/// cannot delete it.
///
/// | `latest_valid_hash` | result |
/// |---|---|
/// | a payload hash found on this chain | the next block after it on the chain |
/// | all zeroes | the earliest block on the chain |
/// | `None`, or a hash not on this chain | `holder` itself |
pub(crate) fn resolve_invalid_payload(
    store: &Store,
    holder: H256,
    latest_valid_hash: Option<ExecutionBlockHash>,
) -> H256 {
    let Some(latest_valid_hash) = latest_valid_hash else {
        return holder;
    };
    let chain = el_chain(store, holder);
    for pair in chain.windows(2) {
        if payload_hash_of(store, pair[1]) == Some(latest_valid_hash) {
            return pair[0];
        }
    }
    if latest_valid_hash.is_zero() {
        *chain.last().expect("the chain holds its start")
    } else {
        // Not on this chain: `optimistic-sync.md` says to treat it as `null`.
        holder
    }
}

/// Moves `root` and every optimistic block on its EL chain to validated:
/// pre-gloas blocks leave `optimistic_roots`, gloas payloads recorded
/// `NOT_VALIDATED` become `VALID`. `optimistic-sync.md`: a block's ancestors
/// transition with it. Only EL ancestors do: a payload applied to a block the
/// chain skipped past was not part of what the execution client validated.
///
/// Skipped entirely when nothing is optimistic, and bounded at finality
/// otherwise, plus the one payload below it that
/// [`validate_finalized_payload_base`] names.
pub(crate) fn mark_payloads_validated(store: &mut Store, root: H256) {
    if !store.has_unvalidated_block_payloads() && !store.has_beacon_optimistic_roots() {
        // Nothing left to validate in the scratch, but payloads finality
        // pruned from it before their answer came may still carry a
        // `NotValidated` record for the Beacon API; the cheap gate keeps the
        // healthy case to one read.
        if store.durable_verdicts_may_lag() {
            store.promote_durable_ancestors(root);
        }
        return;
    }
    let chain = el_chain(store, root);
    for &block in &chain {
        if store.is_beacon_optimistic(block) {
            store.remove_beacon_optimistic_root(block);
            // The Beacon API's durable record; consensus never reads it.
            store.record_execution_verdict(block, ExecutionVerdict::Valid);
        }
        if store.has_verified_payload(&block)
            && store.beacon_block_payload_status(block).is_not_validated()
            && let Some((slot, _parent)) = store.block_entry(&block)
        {
            store.insert_beacon_block_payload_status(block, slot, PayloadStatusEnum::Valid);
        }
    }
    let lowest = *chain.last().expect("the chain holds its start");
    // The chain above ends at finality, where the scratch does; the payloads
    // it builds on below that keep only the Beacon API's records, carried on
    // from the last one.
    store.promote_durable_ancestors(lowest);
    validate_finalized_payload_base(store, lowest);
}

/// The gloas payload the finalized block builds on: its block's root and
/// slot, and its execution hash. `None` when the finalized block's flag is not
/// read from a gloas verdict (see [`Store::beacon_finalized_payload_base`]).
fn finalized_payload_base(store: &Store) -> Option<(H256, u64, ExecutionBlockHash)> {
    let base = store.beacon_finalized_payload_base()?;
    let block = store.get_signed_block(&base).ok().flatten()?;
    let hash = bid_of(&block)?.block_hash;
    Some((base, block.slot(), hash))
}

/// Moves the payload the finalized block builds on to `VALID`, when `lowest`,
/// the last block of a validated EL chain, builds on it.
///
/// The `execution_optimistic` flag of the finalized block, and of every block
/// below it, is read from that payload's verdict, which is why finality's
/// prune keeps it. It is one step below where [`el_chain`] stops, so the walk
/// in [`mark_payloads_validated`] never promotes it: left alone, a verdict
/// kept while `NOT_VALIDATED` (the execution client was syncing when finality
/// moved, or a restart seeded it) would stay so until finality moves again.
///
/// `lowest` is either the finalized block, whose payload is then on the
/// chain, or the first block above it whose payload is, when the finalized
/// block's is not. Both name the same parent payload in their bid, and a
/// `VALID` payload's parent is valid. The hashes are compared rather than
/// assumed, so a chain that stopped anywhere else promotes nothing.
fn validate_finalized_payload_base(store: &mut Store, lowest: H256) {
    let Some((base, slot, hash)) = unvalidated_finalized_payload_base(store) else {
        return;
    };
    let builds_on = store
        .get_signed_block(&lowest)
        .ok()
        .flatten()
        .and_then(|block| bid_of(&block).map(|bid| bid.parent_block_hash));
    if builds_on == Some(hash) {
        store.insert_beacon_block_payload_status(base, slot, PayloadStatusEnum::Valid);
    }
}

/// Moves the payload the finalized block builds on to `VALID`, when
/// `validated`, a hash the execution client just answered `VALID` for, is
/// that payload's own.
///
/// [`validate_finalized_payload_base`] gets there from a validated chain above
/// finality. This is for the answer that names the payload directly: a head
/// with no FULL payload from the finalized block up sends this payload as its
/// head hash, and no block [`payload_holder`] can reach carries it.
fn validate_finalized_payload_base_named(store: &mut Store, validated: ExecutionBlockHash) {
    let Some((base, slot, hash)) = unvalidated_finalized_payload_base(store) else {
        return;
    };
    if validated == hash {
        store.insert_beacon_block_payload_status(base, slot, PayloadStatusEnum::Valid);
    }
}

/// [`finalized_payload_base`] while its verdict is still `NOT_VALIDATED`, the
/// only state a `VALID` answer moves it from.
fn unvalidated_finalized_payload_base(store: &Store) -> Option<(H256, u64, ExecutionBlockHash)> {
    finalized_payload_base(store)
        .filter(|(base, ..)| store.beacon_block_payload_status(*base).is_not_validated())
}

/// Gives a payload restored from disk a verdict: the status map is scratch, so
/// without this a verified payload from before a restart has no entry, reads
/// as `NOT_VALIDATED`, and is never promoted. With an engine configured they
/// start `SYNCING`, so the first `forkchoiceUpdated` `VALID` for the head
/// validates them; without one the follower trusts them, as it trusts every
/// envelope it applies.
pub(crate) fn seed_resumed_payload_statuses(store: &mut Store, engine_configured: bool) {
    let status = if engine_configured {
        PayloadStatusEnum::Syncing
    } else {
        PayloadStatusEnum::Valid
    };
    for root in store.verified_payload_roots() {
        if let Some((slot, _parent)) = store.block_entry(&root) {
            store.insert_beacon_block_payload_status(root, slot, status);
        }
    }
    // The payload the finalized block builds on is below the window the
    // verified set is rebuilt for, and the finalized block could not have been
    // imported without it. Its verdict is what the finalized block's
    // `execution_optimistic` flag is read from.
    if let Some((base, slot, _hash)) = finalized_payload_base(store) {
        store.insert_beacon_block_payload_status(base, slot, status);
    }
}

impl BlockChainServer {
    /// [`Self::apply_forkchoice_verdict`] for a gloas head, whose `head_hash`
    /// names a payload.
    ///
    /// `VALID` promotes every optimistic payload on the holder's ancestry;
    /// `INVALID` condemns from the first payload after `latestValidHash`.
    /// `SYNCING` and `ACCEPTED` change nothing.
    ///
    /// A head with no FULL payload from the finalized block up names a payload
    /// below finality, which has no holder to find. `VALID` for it promotes
    /// the payload the finalized block builds on when that is the one named;
    /// `INVALID` for it is ignored, since nothing at or below finality leaves
    /// fork choice.
    pub(crate) fn apply_gloas_forkchoice_verdict(
        &mut self,
        head_root: H256,
        head_hash: ExecutionBlockHash,
        status: &ethlambda_engine::PayloadStatusV1,
    ) {
        let verdict = crate::beacon_engine::verdict(status);
        let (PayloadValidity::Validated | PayloadValidity::Invalidated { .. }) = verdict else {
            return;
        };
        let Some(holder) = payload_holder(&self.store, head_root, head_hash) else {
            // The walk stops at the finalized block, one payload above the
            // one that block builds on. That payload's verdict is what the
            // finalized block's `execution_optimistic` flag is read from, and
            // this answer may be the only one that ever names it.
            if matches!(verdict, PayloadValidity::Validated) {
                validate_finalized_payload_base_named(&mut self.store, head_hash);
            }
            // Also expected for a head whose parent payload is below the index
            // (an anchor): the specification treats it as known-null.
            debug!(
                head_root = %ShortRoot(&head_root.0),
                "No block on the head's chain carries the payload forkchoiceUpdated named"
            );
            return;
        };
        match verdict {
            PayloadValidity::Validated => mark_payloads_validated(&mut self.store, holder),
            PayloadValidity::Invalidated { latest_valid_hash } => {
                if self.condemn_payload_chain(holder, latest_valid_hash) {
                    // Not `recompute_beacon_head`: this runs inside
                    // `forkchoiceUpdated`'s own response handling.
                    self.update_head_from_fork_choice();
                }
            }
            PayloadValidity::Optimistic | PayloadValidity::NotRequired => {}
        }
    }

    /// Applies an `INVALID` verdict about the payload of `holder` (an imported
    /// block, or a gloas block whose envelope was just refused).
    ///
    /// Resolves how far the verdict reaches ([`resolve_invalid_payload`]) and
    /// condemns that block's payload: a pre-gloas block is removed with its
    /// subtree, as `forkchoiceUpdated` always did; a gloas payload loses its
    /// FULL node and every child built on it, and the block itself stays with
    /// its EMPTY branch. Returns whether anything left fork choice.
    pub(crate) fn condemn_payload_chain(
        &mut self,
        holder: H256,
        latest_valid_hash: Option<ExecutionBlockHash>,
    ) -> bool {
        let condemned = resolve_invalid_payload(&self.store, holder, latest_valid_hash);
        let index = self.store.block_index();
        let mut removed = self.condemn_gloas_payload(condemned, &index);
        // The holder's own payload is invalid whichever ancestor the verdict
        // reached; when it is a gloas payload it must not stay FULL.
        if condemned != holder {
            let index = self.store.block_index();
            removed |= self.condemn_gloas_payload(holder, &index);
        }
        removed
    }

    /// Records `root`'s payload as `INVALID`, removes its FULL node, and drops
    /// every child built on it, held or imported.
    ///
    /// A pre-gloas `root` takes the block-level path instead: its payload is
    /// the block's, so the whole subtree goes. Refuses a block at or below
    /// finality, like [`fork_choice::invalidate_subtree`].
    fn condemn_gloas_payload(&mut self, root: H256, index: &HashMap<H256, (u64, H256)>) -> bool {
        let Some(block) = self.store.get_signed_block(&root).ok().flatten() else {
            return false;
        };
        let Some(bid) = bid_of(&block) else {
            return fork_choice::invalidate_subtree(&mut self.store, root) > 0;
        };
        let hash = bid.block_hash;
        let slot = block.slot();
        let finalized = self.store.beacon_finalized_checkpoint();
        if root == finalized.root || slot <= compute_start_slot_at_epoch(finalized.epoch) {
            error!(
                condemned = %ShortRoot(&root.0),
                "The execution client condemned a finalized payload; refusing to invalidate. \
                 The execution and consensus layers disagree about finalized history and \
                 this node needs operator attention"
            );
            return false;
        }

        warn!(
            %slot,
            block_root = %ShortRoot(&root.0),
            payload_hash = %ShortRoot(&hash.0),
            "Execution client found a payload invalid; dropping its FULL node"
        );
        self.store
            .insert_beacon_block_payload_status(root, slot, PayloadStatusEnum::Invalid);
        let mut removed = self.store.remove_verified_payload(&root);

        // Children held for this payload build on it by construction.
        if let Some(held) = self.envelopes.blocks_awaiting_parent_payload.remove(&root) {
            for child_root in held.into_keys() {
                self.discard_pending_subtree(child_root);
            }
            self.publish_envelope_queues();
        }

        // Imported children whose bid names this payload as their parent's.
        let full_children: Vec<H256> = index
            .iter()
            .filter(|(_, (_, parent))| *parent == root)
            .map(|(child, _)| *child)
            .filter(|child| {
                self.store
                    .get_signed_block(child)
                    .ok()
                    .flatten()
                    .and_then(|block| bid_of(&block).map(|bid| bid.parent_block_hash == hash))
                    .unwrap_or(false)
            })
            .collect();
        for child in full_children {
            removed |= fork_choice::invalidate_subtree(&mut self.store, child) > 0;
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_engine::PayloadStatusValue;
    use ethlambda_types::beacon::containers::{SignedBeaconBlock, gloas};
    use ethlambda_types::beacon::fork_choice::FastConfirmationVariables;

    use super::*;
    use crate::tests::{beacon_server, beacon_store, fulu_block};

    /// Makes `head_root` the store's head, which `head_payload_status` needs
    /// to agree with before it answers. The zero anchor gets a block of its
    /// own so the canonical-index diff can walk down to it.
    fn make_head(store: &mut Store, head_root: H256, status: PayloadStatus) {
        store
            .insert_pending_block(H256::ZERO, fulu_block(H256::ZERO, 0, 0))
            .expect("insert anchor");
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(head_root))
            .expect("move head");
        store.set_head_payload_status(head_root, status);
    }

    fn confirm(store: &Store, root: H256) {
        let checkpoint = ethlambda_types::beacon::containers::Checkpoint { epoch: 0, root };
        let variables = FastConfirmationVariables::at_finalized(checkpoint);
        let slot = store.block_entry(&root).map_or(0, |(slot, _)| slot);
        store.set_fast_confirmation(0, variables, slot, root);
    }

    fn gloas_block(
        slot: u64,
        parent_root: H256,
        parent_hash: H256,
        hash: H256,
    ) -> SignedBeaconBlock {
        SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                parent_root,
                body: gloas::BeaconBlockBody {
                    signed_execution_payload_bid: gloas::SignedExecutionPayloadBid {
                        message: gloas::ExecutionPayloadBid {
                            parent_block_hash: parent_hash,
                            block_hash: hash,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            signature: Default::default(),
        })
    }

    /// With nothing left to validate in the scratch (finality pruned it), a
    /// `VALID` payload still carries to the payloads it builds on through
    /// their persisted records, by bid hash: the one it skipped keeps its
    /// record. Once the finalized block's record is `Valid`, the cheap gate
    /// keeps the walk from running at all.
    #[test]
    fn a_valid_payload_reaches_ancestors_the_scratch_no_longer_holds() {
        let mut store = beacon_store(0, 0);
        let hash = H256::repeat_byte;
        let g1 = gloas_block(1, H256::ZERO, hash(0x10), hash(0x11));
        let g1_root = g1.message_hash_tree_root();
        let g2 = gloas_block(2, g1_root, hash(0x11), hash(0x12));
        let g2_root = g2.message_hash_tree_root();
        // g3 builds on g1's payload: g2's was skipped.
        let g3 = gloas_block(3, g2_root, hash(0x11), hash(0x13));
        let g3_root = g3.message_hash_tree_root();
        for (root, block) in [(g1_root, g1), (g2_root, g2), (g3_root, g3)] {
            store.insert_signed_block(root, block).expect("insert");
        }
        for root in [g1_root, g2_root] {
            store.record_execution_verdict(root, ExecutionVerdict::NotValidated);
        }
        assert!(!store.has_unvalidated_block_payloads());
        assert!(!store.has_beacon_optimistic_roots());
        assert!(store.durable_verdicts_may_lag());

        mark_payloads_validated(&mut store, g3_root);
        assert_eq!(
            store.api_execution_verdict(&g1_root).unwrap(),
            Some(ExecutionVerdict::Valid)
        );
        assert_eq!(
            store.api_execution_verdict(&g2_root).unwrap(),
            Some(ExecutionVerdict::NotValidated),
            "a skipped payload is not vouched for"
        );

        // The finalized block's payload `Valid`: the gate stays shut.
        let mut gated = beacon_store(0, 0);
        let finalized = gated.latest_finalized().unwrap().root;
        gated.record_execution_verdict(finalized, ExecutionVerdict::Valid);
        assert!(!gated.durable_verdicts_may_lag());
        let g1 = gloas_block(1, H256::ZERO, hash(0x10), hash(0x11));
        let g2 = gloas_block(2, g1_root, hash(0x11), hash(0x12));
        gated.insert_signed_block(g1_root, g1).expect("insert");
        gated.insert_signed_block(g2_root, g2).expect("insert");
        gated.record_execution_verdict(g1_root, ExecutionVerdict::NotValidated);
        mark_payloads_validated(&mut gated, g2_root);
        assert_eq!(
            gated.api_execution_verdict(&g1_root).unwrap(),
            Some(ExecutionVerdict::NotValidated)
        );
    }

    /// `get_safe_execution_block_hash` before gloas: the confirmed block's own
    /// payload hash, whatever the justified checkpoint says.
    #[test]
    fn safe_follows_the_confirmed_root_for_a_pre_gloas_head() {
        let mut store = beacon_store(0, 0);
        let (hash_1, hash_2) = (H256::repeat_byte(1), H256::repeat_byte(2));
        let block_1 = fulu_block(H256::ZERO, 1, 0);
        let root_1 = block_1.message_hash_tree_root();
        let block_2 = fulu_block(root_1, 2, 0);
        let root_2 = block_2.message_hash_tree_root();
        for (root, block, slot, hash) in
            [(root_1, block_1, 1, hash_1), (root_2, block_2, 2, hash_2)]
        {
            store.insert_pending_block(root, block).expect("insert");
            store.insert_beacon_el_block_hash(root, slot, hash);
        }
        make_head(&mut store, root_2, PayloadStatus::Full);

        // The rule has not run: its own initialization, the finalized block
        // (here the unknown zero anchor, which has no payload).
        let plan = forkchoice_plan(&store, root_2).expect("a plan");
        assert_eq!(plan.state.head_block_hash, hash_2);
        assert_eq!(plan.state.safe_block_hash, plan.state.finalized_block_hash);

        // Once it has, safe follows the confirmed root.
        confirm(&store, root_1);
        let plan = forkchoice_plan(&store, root_2).expect("a plan");
        assert_eq!(plan.state.safe_block_hash, hash_1);
        confirm(&store, root_2);
        let plan = forkchoice_plan(&store, root_2).expect("a plan");
        assert_eq!(plan.state.safe_block_hash, hash_2);
        // Finalized is the checkpoint's, untouched.
        assert_eq!(plan.state.finalized_block_hash, H256::ZERO);
        assert!(!plan.gloas);
    }

    /// Gloas modifies it: only the parent payload of a confirmed beacon block
    /// is safe, so the bid's `parent_block_hash`.
    #[test]
    fn safe_is_the_confirmed_blocks_parent_payload_for_a_gloas_head() {
        let mut store = beacon_store(0, 0);
        let (parent_hash, hash_1, hash_2) = (
            H256::repeat_byte(0x10),
            H256::repeat_byte(0x11),
            H256::repeat_byte(0x12),
        );
        let block_1 = gloas_block(1, H256::ZERO, parent_hash, hash_1);
        let root_1 = block_1.message_hash_tree_root();
        let block_2 = gloas_block(2, root_1, hash_1, hash_2);
        let root_2 = block_2.message_hash_tree_root();
        store.insert_pending_block(root_1, block_1).expect("insert");
        store.insert_pending_block(root_2, block_2).expect("insert");
        make_head(&mut store, root_2, PayloadStatus::Full);

        confirm(&store, root_2);
        let plan = forkchoice_plan(&store, root_2).expect("a plan");
        assert!(plan.gloas);
        assert_eq!(plan.state.head_block_hash, hash_2, "a FULL head");
        assert_eq!(
            plan.state.safe_block_hash, hash_1,
            "the confirmed bid's parent"
        );

        confirm(&store, root_1);
        let plan = forkchoice_plan(&store, root_2).expect("a plan");
        assert_eq!(plan.state.safe_block_hash, parent_hash);
    }

    /// A pre-gloas confirmed block under a gloas head keeps its own payload
    /// hash, as the finalized hash does for a pre-gloas finalized block.
    #[test]
    fn a_pre_gloas_confirmed_block_under_a_gloas_head_uses_its_own_hash() {
        let mut store = beacon_store(0, 0);
        let fulu_hash = H256::repeat_byte(0x20);
        let fulu = fulu_block(H256::ZERO, 1, 0);
        let fulu_root = fulu.message_hash_tree_root();
        store.insert_pending_block(fulu_root, fulu).expect("insert");
        store.insert_beacon_el_block_hash(fulu_root, 1, fulu_hash);
        let gloas = gloas_block(2, fulu_root, fulu_hash, H256::repeat_byte(0x21));
        let gloas_root = gloas.message_hash_tree_root();
        store
            .insert_pending_block(gloas_root, gloas)
            .expect("insert");
        make_head(&mut store, gloas_root, PayloadStatus::Full);

        confirm(&store, fulu_root);
        let plan = forkchoice_plan(&store, gloas_root).expect("a plan");
        assert_eq!(plan.state.safe_block_hash, fulu_hash);
        // A confirmed block the store does not hold is no block of the
        // head's chain: the finalized one stands in (here the zero anchor,
        // with no payload).
        confirm(&store, H256::repeat_byte(0x99));
        assert_eq!(get_safe_execution_block_hash(&store), H256::ZERO);
    }

    /// The rule runs once a slot, imports move the head in between, and the
    /// execution client refuses a safe block off the head's chain: a confirmed
    /// block the head has left gives way to the finalized one until the head
    /// is back on its chain.
    #[test]
    fn a_confirmed_block_off_the_heads_chain_is_not_sent_as_safe() {
        let mut store = beacon_store(0, 0);
        let (hash_a, hash_b) = (H256::repeat_byte(0x0a), H256::repeat_byte(0x0b));
        let block_a = fulu_block(H256::ZERO, 1, 0);
        let root_a = block_a.message_hash_tree_root();
        let block_b = fulu_block(H256::ZERO, 2, 0);
        let root_b = block_b.message_hash_tree_root();
        for (root, block, slot, hash) in
            [(root_a, block_a, 1, hash_a), (root_b, block_b, 2, hash_b)]
        {
            store.insert_pending_block(root, block).expect("insert");
            store.insert_beacon_el_block_hash(root, slot, hash);
        }
        make_head(&mut store, root_a, PayloadStatus::Full);
        confirm(&store, root_a);
        assert_eq!(get_safe_execution_block_hash(&store), hash_a);

        // An import moves the head to a sibling branch before the next run.
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(root_b))
            .expect("move head");
        let plan = forkchoice_plan(&store, root_b).expect("a plan");
        assert_eq!(plan.state.head_block_hash, hash_b);
        assert_eq!(plan.state.safe_block_hash, plan.state.finalized_block_hash);
        assert_ne!(plan.state.safe_block_hash, hash_a);

        // Back on the confirmed block's chain, it is safe again.
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(root_a))
            .expect("move head");
        assert_eq!(get_safe_execution_block_hash(&store), hash_a);
    }
    /// Three gloas blocks above the zero anchor, the second finalized under a
    /// checkpoint at its own slot, the third the head. The first two are FULL
    /// on their parent; `head_parent_hash` says which payload the head builds
    /// on. Returns the store, the roots and the three payload hashes.
    ///
    /// ```text
    /// anchor(fulu) - b1 - b2 (finalized) - b3 (head)
    /// ```
    ///
    /// `b1`'s payload is the one `b2`'s `execution_optimistic` flag is read
    /// from. No verdict is recorded for any of them.
    fn finalized_gloas_chain(head_builds_on: usize) -> (Store, [H256; 3], [H256; 3]) {
        let mut store = beacon_store(0, 0);
        let hashes = [
            H256::repeat_byte(0x31),
            H256::repeat_byte(0x32),
            H256::repeat_byte(0x33),
        ];
        let parent_hashes = [H256::repeat_byte(0x30), hashes[0], hashes[head_builds_on]];
        let mut roots = [H256::ZERO; 3];
        let mut parent = H256::ZERO;
        for i in 0..3 {
            let slot = i as u64 + 1;
            let block = gloas_block(slot, parent, parent_hashes[i], hashes[i]);
            let root = block.message_hash_tree_root();
            store.insert_pending_block(root, block).expect("insert");
            store.insert_live_chain_entry(slot, root, parent);
            store.insert_beacon_el_block_hash(root, slot, hashes[i]);
            roots[i] = root;
            parent = root;
        }
        make_head(&mut store, roots[2], PayloadStatus::Full);
        let finalized = ethlambda_types::checkpoint::Checkpoint {
            root: roots[1],
            slot: 2,
        };
        let checkpoints = ethlambda_storage::ForkCheckpoints::new(roots[2], None, Some(finalized));
        store.update_checkpoints(checkpoints).expect("finalize");
        (store, roots, hashes)
    }

    /// A restart reloads payloads at or above the finalized block only, and
    /// the one the finalized block builds on is below it. Without a verdict
    /// of its own the finalized block would read as optimistic for the life
    /// of the process (#981).
    #[test]
    fn a_restart_seeds_the_payload_the_finalized_block_builds_on() {
        let (mut store, [b1, b2, _], _) = finalized_gloas_chain(1);
        assert_eq!(store.beacon_finalized_payload_base(), Some(b1));

        // With an execution client it waits for a `VALID` answer.
        seed_resumed_payload_statuses(&mut store, true);
        assert_eq!(
            store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Syncing
        );
        assert!(store.is_beacon_block_optimistic(b2));

        // Without one the follower trusts it, as it does every envelope.
        seed_resumed_payload_statuses(&mut store, false);
        assert_eq!(
            store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Valid
        );
        assert!(!store.is_beacon_block_optimistic(b2));
    }

    /// The walk a `VALID` answer starts stops at the finalized block, one
    /// payload above the one that block's flag is read from.
    #[test]
    fn a_valid_head_validates_the_payload_the_finalized_block_builds_on() {
        let (mut store, [b1, b2, b3], _) = finalized_gloas_chain(1);
        seed_resumed_payload_statuses(&mut store, true);
        assert!(store.is_beacon_block_optimistic(b2));

        mark_payloads_validated(&mut store, b3);

        assert_eq!(
            store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Valid
        );
        assert!(!store.is_beacon_block_optimistic(b2));
        assert!(!store.has_unvalidated_block_payloads());
    }

    /// When the head's chain skipped the finalized block's own payload, the
    /// walk ends above that block, on a block that names the same parent
    /// payload in its bid.
    #[test]
    fn a_valid_head_that_skipped_the_finalized_payload_validates_the_one_below_it() {
        let (mut store, [b1, b2, b3], _) = finalized_gloas_chain(0);
        seed_resumed_payload_statuses(&mut store, true);

        mark_payloads_validated(&mut store, b3);

        assert_eq!(
            store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Valid
        );
        assert!(!store.is_beacon_block_optimistic(b2));
    }

    /// A validated chain that does not build on that payload says nothing
    /// about it.
    #[test]
    fn a_valid_block_off_the_finalized_payload_validates_nothing_below_finality() {
        let (mut store, [b1, b2, _], _) = finalized_gloas_chain(1);
        seed_resumed_payload_statuses(&mut store, true);
        let stray = gloas_block(4, b2, H256::repeat_byte(0x77), H256::repeat_byte(0x78));
        let stray_root = stray.message_hash_tree_root();
        store
            .insert_pending_block(stray_root, stray)
            .expect("insert");
        store.insert_live_chain_entry(4, stray_root, b2);

        mark_payloads_validated(&mut store, stray_root);

        assert_eq!(
            store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Syncing
        );
        assert!(store.is_beacon_block_optimistic(b2));
    }

    fn engine_answer(status: PayloadStatusValue) -> ethlambda_engine::PayloadStatusV1 {
        ethlambda_engine::PayloadStatusV1 {
            status,
            latest_valid_hash: None,
            validation_error: None,
        }
    }

    /// The head hash `forkchoiceUpdated` carries for an EMPTY head.
    fn empty_head_hash(store: &Store, head: H256) -> ExecutionBlockHash {
        store.set_head_payload_status(head, PayloadStatus::Empty);
        let plan = forkchoice_plan(store, head).expect("a plan");
        plan.state.head_block_hash
    }

    /// A head with no FULL payload from the finalized block up sends the
    /// payload that block builds on as its head hash. No block the verdict's
    /// walk reaches carries it, so the `VALID` answer was dropped and the
    /// finalized block went on reading as optimistic (#991).
    #[test]
    fn a_valid_answer_naming_the_payload_below_finality_validates_it() {
        let (store, [b1, b2, b3], [hash_1, _, _]) = finalized_gloas_chain(0);
        let mut server = beacon_server(store);
        seed_resumed_payload_statuses(&mut server.store, true);
        let head_hash = empty_head_hash(&server.store, b3);
        assert_eq!(head_hash, hash_1, "the finalized block's parent payload");
        assert_eq!(payload_holder(&server.store, b3, head_hash), None);
        assert!(server.store.is_beacon_block_optimistic(b2));
        // The head reads the same verdict, and an optimistic head is refused
        // attestation data.
        assert!(server.store.is_beacon_block_optimistic(b3));

        let valid = engine_answer(PayloadStatusValue::Valid);
        server.apply_gloas_forkchoice_verdict(b3, head_hash, &valid);

        assert_eq!(
            server.store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Valid
        );
        assert!(!server.store.is_beacon_block_optimistic(b2));
        assert!(!server.store.is_beacon_block_optimistic(b3));
        assert!(!server.store.has_unvalidated_block_payloads());
    }

    /// The same with the finalized block itself built on an EMPTY parent, so
    /// the payload is two blocks below it.
    ///
    /// ```text
    /// anchor(fulu) - b1 - b2 - b3 (finalized) - b4 (head)
    /// ```
    ///
    /// `b2`, `b3` and `b4` all name `b1`'s payload in their bid.
    #[test]
    fn a_valid_answer_validates_the_payload_below_a_finalized_block_built_on_empty() {
        let (mut store, [b1, _, b3], [hash_1, _, _]) = finalized_gloas_chain(0);
        let block_4 = gloas_block(4, b3, hash_1, H256::repeat_byte(0x34));
        let b4 = block_4.message_hash_tree_root();
        store.insert_pending_block(b4, block_4).expect("insert");
        store.insert_live_chain_entry(4, b4, b3);
        let finalized = ethlambda_types::checkpoint::Checkpoint { root: b3, slot: 3 };
        let checkpoints = ethlambda_storage::ForkCheckpoints::new(b4, None, Some(finalized));
        store.update_checkpoints(checkpoints).expect("finalize");
        assert_eq!(store.beacon_finalized_payload_base(), Some(b1));

        let mut server = beacon_server(store);
        seed_resumed_payload_statuses(&mut server.store, true);
        let head_hash = empty_head_hash(&server.store, b4);
        assert_eq!(head_hash, hash_1);
        assert_eq!(payload_holder(&server.store, b4, head_hash), None);
        assert!(server.store.is_beacon_block_optimistic(b3));

        let valid = engine_answer(PayloadStatusValue::Valid);
        server.apply_gloas_forkchoice_verdict(b4, head_hash, &valid);

        assert_eq!(
            server.store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Valid
        );
        assert!(!server.store.is_beacon_block_optimistic(b3));
    }

    /// Only a `VALID` answer that names that payload promotes it: `INVALID`
    /// for it has nothing to act on below finality, and a hash no stored
    /// block carries says nothing about it.
    #[test]
    fn no_other_answer_validates_the_payload_below_finality() {
        let (store, [b1, b2, b3], [hash_1, _, _]) = finalized_gloas_chain(0);
        let mut server = beacon_server(store);
        seed_resumed_payload_statuses(&mut server.store, true);

        for (hash, status) in [
            (hash_1, PayloadStatusValue::Invalid),
            (hash_1, PayloadStatusValue::Syncing),
            (H256::repeat_byte(0x99), PayloadStatusValue::Valid),
        ] {
            server.apply_gloas_forkchoice_verdict(b3, hash, &engine_answer(status));
            assert_eq!(
                server.store.beacon_block_payload_status(b1),
                PayloadStatusEnum::Syncing,
                "{status:?} for {hash:?}"
            );
            assert!(server.store.is_beacon_block_optimistic(b2));
        }
    }
}
