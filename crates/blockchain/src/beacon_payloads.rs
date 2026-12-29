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
use crate::events::head_node_is_optimistic;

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
    /// The head's payload status as `state`'s head hash was chosen by it.
    /// `None` only for a pre-gloas head, whose hash does not depend on it.
    pub(crate) payload_status: Option<PayloadStatus>,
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
    let payload_status = store.head_payload_status();
    let head_block_hash = match head_bid {
        Some(bid) => match payload_status? {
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
        payload_status,
    })
}

/// Whether `forkchoiceUpdated` has no verdict left to give: the execution
/// client already answered `VALID` for the payload `plan` names as
/// `head_root`'s, and nothing below it is waiting for a verdict either.
///
/// The second half matters from gloas on, where `newPayload`'s `VALID` settles
/// one payload and leaves its ancestors to the `forkchoiceUpdated` answer
/// ([`mark_payloads_validated`]). The finalized block can be among them, and
/// its `finalized_checkpoint` event is sent once: announced before the answer
/// it would keep an `execution_optimistic` the answer is about to clear. These
/// are the checks `mark_payloads_validated` itself asks before it does
/// nothing. An undecided payload on another branch also makes this `false`,
/// which costs only the wait.
///
/// Asks for the recorded verdict and not only for the absence of an optimistic
/// marker, which a head resumed from an older directory lacks without having
/// been validated (`remark_unvalidated_head`). The optimistic reading is still
/// asked, since it is what the head's events carry.
pub(crate) fn head_is_validated(store: &Store, head_root: H256, plan: &ForkchoicePlan) -> bool {
    if store.has_unvalidated_block_payloads()
        || store.has_beacon_optimistic_roots()
        || store.durable_verdicts_may_lag()
    {
        return false;
    }
    let holder = if plan.gloas {
        payload_holder(store, head_root, plan.state.head_block_hash)
    } else {
        Some(head_root)
    };
    holder.is_some_and(|holder| {
        matches!(
            store.api_execution_verdict(&holder),
            Ok(Some(ExecutionVerdict::Valid))
        )
    }) && !head_node_is_optimistic(store, head_root, plan.gloas, plan.payload_status)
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
/// | all zeroes | the earliest block on the chain above finality |
/// | `None`, or a hash not on this chain | `holder` itself |
///
/// The chain ends at the first block at or below finality, whose payload no
/// verdict removes ([`BlockChainServer::condemn_payload_chain`] refuses it).
/// An all-zero hash condemns it too, so the answer is the payload just above
/// it, and the disagreement about finalized history is logged: answering the
/// finalized block would leave every refused payload above it FULL. A `holder`
/// that is itself finalized is answered, and refused, as it is.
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
    if !latest_valid_hash.is_zero() {
        // Not on this chain: `optimistic-sync.md` says to treat it as `null`.
        return holder;
    }
    let is_final = |root: H256| {
        store
            .block_entry(&root)
            .is_some_and(|(slot, _)| fork_choice::is_at_or_below_finality(store, root, slot))
    };
    match chain.iter().position(|&root| is_final(root)) {
        None => *chain.last().expect("the chain holds its start"),
        Some(0) => holder,
        Some(first_final) => {
            fork_choice::error_finalized_history_condemned(chain[first_final]);
            chain[first_final - 1]
        }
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

/// The payload the finalized block builds on, which is below it.
struct FinalizedPayloadBase {
    /// The block that carries it: a gloas block, or at the fork boundary the
    /// last pre-gloas block.
    root: H256,
    slot: u64,
    /// The payload's execution block hash.
    hash: ExecutionBlockHash,
    /// Whether `root` is a gloas block, whose verdict is in the gloas status
    /// map rather than the optimistic set.
    gloas: bool,
}

/// The payload the finalized block builds on. `None` when there is none below
/// the finalized block to validate by name (see
/// [`Store::beacon_finalized_execution_base`]), or it carries no payload.
fn finalized_payload_base(store: &Store) -> Option<FinalizedPayloadBase> {
    let root = store.beacon_finalized_execution_base()?;
    let block = store.get_signed_block(&root).ok().flatten()?;
    let (hash, gloas) = match bid_of(&block) {
        Some(bid) => (bid.block_hash, true),
        None => (block.execution_block_hash_if_execution_block()?, false),
    };
    Some(FinalizedPayloadBase {
        root,
        slot: block.slot(),
        hash,
        gloas,
    })
}

impl FinalizedPayloadBase {
    /// Whether a `VALID` answer still has to move this payload's verdict:
    /// `Some(true)` while it is not validated, `Some(false)` once it is, and
    /// `None` when it was found `INVALID` (or, for a gloas payload, its
    /// record cannot be read), which a `VALID` answer here does not
    /// overwrite.
    ///
    /// A gloas payload reads its scratch verdict, which finality's prune
    /// keeps for it, unless its persisted record says `INVALID` or cannot be
    /// read: either is `None`, so a `VALID` answer that reaches this payload
    /// never writes over its record when that record may hold a refusal. A
    /// pre-gloas one reads the optimistic
    /// set and its persisted record: finality's sweep drops it from the set,
    /// after which the record is what its flag is read from.
    fn awaits_validation(&self, store: &Store) -> Option<bool> {
        if self.gloas {
            if matches!(
                store.api_execution_verdict(&self.root),
                Ok(Some(ExecutionVerdict::Invalid)) | Err(_)
            ) {
                return None;
            }
            let status = store.beacon_block_payload_status(self.root);
            return (!status.is_invalidated()).then_some(status.is_not_validated());
        }
        match store.api_execution_verdict(&self.root) {
            Ok(Some(ExecutionVerdict::Invalid)) => None,
            Ok(Some(ExecutionVerdict::NotValidated)) | Err(_) => Some(true),
            Ok(Some(ExecutionVerdict::Valid) | None) => Some(store.is_beacon_optimistic(self.root)),
        }
    }

    /// Records a `VALID` answer that reaches this payload, then carries it to
    /// the payloads this one builds on, as any `VALID` answer is carried.
    ///
    /// Those are below finality, where only their persisted records are left,
    /// and one carry is bounded ([`Store::promote_durable_ancestors`]). So it
    /// runs even when this payload was already `VALID`: a carry the bound cut
    /// short is resumed by the next answer that reaches it.
    fn validate(&self, store: &mut Store) {
        match self.awaits_validation(store) {
            None => {}
            Some(false) => store.promote_durable_ancestors(self.root),
            Some(true) if self.gloas => {
                store.insert_beacon_block_payload_status(
                    self.root,
                    self.slot,
                    PayloadStatusEnum::Valid,
                );
                store.promote_durable_ancestors(self.root);
            }
            // Out of the optimistic set, recorded `VALID`, and carried on.
            Some(true) => fork_choice::mark_validated(store, self.root),
        }
    }
}

/// Moves the payload the finalized block builds on to `VALID`, when `lowest`,
/// the last block of a validated EL chain, builds on it.
///
/// The `execution_optimistic` flag of the finalized block, and of every block
/// below it, is read from that payload's verdict. It is one step below where
/// [`el_chain`] stops, so the walk in [`mark_payloads_validated`] never
/// reaches it. The persisted promotion from `lowest` before this does reach a
/// `NOT_VALIDATED` record of it, but not its scratch verdict: a gloas one
/// kept while `NOT_VALIDATED` (the execution client was syncing when
/// finality moved, or a restart seeded it), or a pre-gloas one the
/// optimistic set still holds, would stay so until finality moves again.
///
/// `lowest` is either the finalized block, whose payload is then on the
/// chain, or the first block above it whose payload is, when the finalized
/// block's is not. Both name the same parent payload in their bid, and a
/// `VALID` payload's parent is valid. The hashes are compared rather than
/// assumed, so a chain that stopped anywhere else promotes nothing.
///
/// A payload already `VALID` is left alone: the promotion from `lowest`
/// already resumed any carry left unfinished, and stopped at this payload's
/// `VALID` record, whose own carry ran when it was written.
fn validate_finalized_payload_base(store: &mut Store, lowest: H256) {
    let Some(base) = finalized_payload_base(store) else {
        return;
    };
    if base.awaits_validation(store) != Some(true) {
        return;
    }
    let builds_on = store
        .get_signed_block(&lowest)
        .ok()
        .flatten()
        .and_then(|block| bid_of(&block).map(|bid| bid.parent_block_hash));
    if builds_on == Some(base.hash) {
        base.validate(store);
    }
}

/// Moves the payload the finalized block builds on to `VALID`, when
/// `validated`, a hash the execution client just answered `VALID` for, is
/// that payload's own.
///
/// [`validate_finalized_payload_base`] gets there from a validated chain above
/// finality. This is for the answer that names the payload directly: a head
/// with no FULL payload from the finalized block up sends this payload as its
/// head hash, and no block [`payload_holder`] can reach carries it. A repeated
/// answer carries the verdict on too, once the payload is `VALID`: it may be
/// the only kind of answer this payload gets, so it is also what resumes a
/// carry the bound cut short.
fn validate_finalized_payload_base_named(store: &mut Store, validated: ExecutionBlockHash) {
    if let Some(base) = finalized_payload_base(store)
        && validated == base.hash
    {
        base.validate(store);
    }
}

/// Gives a payload restored from disk a verdict: the status map is scratch, so
/// without this a verified payload from before a restart has no entry, reads
/// as `NOT_VALIDATED`, and is never promoted. With an engine configured they
/// start `SYNCING`, so the first `forkchoiceUpdated` `VALID` for the head
/// validates them; without one the follower trusts them, as it trusts every
/// envelope it applies.
///
/// A payload whose persisted record says `INVALID` restarts `INVALID`
/// instead, with or without an engine: a `SYNCING` or `VALID` seed would let
/// a later `VALID` answer, or a restart without an engine, promote a payload
/// the execution client refused. One whose record cannot be read restarts
/// `SYNCING`, with or without an engine, since nothing says it was ever
/// validated, and that seed is scratch only: the record is left as it is
/// rather than replaced by a `NOT_VALIDATED` a later restart would trust.
///
/// A verified payload above finality whose record says `INVALID` is one
/// whose condemnation a crash cut short: the record is written first, then
/// the envelope deleted and the children built on it removed. Fork choice
/// offers a FULL node for every verified payload, so the condemnation is
/// finished here ([`drop_full_node`]), before the chain actor computes a
/// head. The stored head and the canonical index, which p2p already serves
/// from, may still name a dropped block until then; the actor's first tick,
/// armed at once, recomputes the head, as the live condemnation does right
/// away. Lowest slot first, so a payload built on a condemned one has had its
/// block removed, and its own record set `INVALID`, before it is reached.
/// One at or below finality is left verified, as condemnation itself leaves
/// it.
///
/// A payload whose condemnation finished before this start, live or on an
/// earlier restart, is not verified: its envelope was deleted, so the
/// verified set does not name it. Its persisted `INVALID` record survives, so
/// every gloas block still in `LiveChain` with that record is seeded
/// `INVALID` too, in the scratch alone. Envelope admission reads the scratch,
/// not the record: without this seed a copy of the refused envelope that
/// arrives after the restart would be verified again, and its verdict
/// written over the record.
///
/// A block or an index that does not read is an error, as it is for the rest of
/// the resume ([`Store::from_db_state`]): seeded from part of the index, a
/// refused payload would be asked about again as a new one.
pub fn seed_resumed_payload_statuses(
    store: &mut Store,
    engine_configured: bool,
) -> Result<(), ethlambda_storage::Error> {
    let trusted = if engine_configured {
        PayloadStatusEnum::Syncing
    } else {
        PayloadStatusEnum::Valid
    };
    let seed = |store: &mut Store, root: H256, slot: u64| match store.api_execution_verdict(&root) {
        Ok(Some(ExecutionVerdict::Invalid)) => {
            store.insert_beacon_block_payload_status(root, slot, PayloadStatusEnum::Invalid)
        }
        Err(_) => store.seed_beacon_block_payload_status_scratch_only(
            root,
            slot,
            PayloadStatusEnum::Syncing,
        ),
        Ok(Some(ExecutionVerdict::Valid | ExecutionVerdict::NotValidated) | None) => {
            store.insert_beacon_block_payload_status(root, slot, trusted)
        }
    };
    let mut verified: Vec<(u64, H256)> = store
        .verified_payload_roots()
        .into_iter()
        .filter_map(|root| store.block_entry(&root).map(|(slot, _parent)| (slot, root)))
        .collect();
    verified.sort_unstable();
    for (slot, root) in verified {
        seed(store, root, slot);
        if !store.beacon_block_payload_status(root).is_invalidated()
            || fork_choice::is_at_or_below_finality(store, root, slot)
        {
            continue;
        }
        warn!(
            %slot,
            block_root = %ShortRoot(&root.0),
            "A payload recorded invalid was still verified at startup; dropping its FULL node"
        );
        let hash = store
            .get_signed_block(&root)?
            .and_then(|block| bid_of(&block).map(|bid| bid.block_hash));
        match hash {
            Some(hash) => {
                drop_full_node(store, root, hash);
            }
            // No payload hash to find its children by, but its own FULL node
            // still goes.
            None => {
                store.remove_verified_payload(&root);
            }
        }
    }
    // A condemnation that finished before this start deleted the envelope, so
    // the verified set does not name the payload, and only its persisted
    // record still refuses it. Read after the loop above, which removes blocks
    // and records more refusals.
    for (root, (slot, _parent)) in store.block_index()? {
        if !matches!(
            store.api_execution_verdict(&root),
            Ok(Some(ExecutionVerdict::Invalid))
        ) {
            continue;
        }
        // A pre-gloas block's verdict is its block's own, which this map does
        // not hold.
        let is_gloas = store
            .get_signed_block(&root)?
            .is_some_and(|block| bid_of(&block).is_some());
        if is_gloas {
            store.seed_beacon_block_payload_status_scratch_only(
                root,
                slot,
                PayloadStatusEnum::Invalid,
            );
        }
    }
    // The gloas payload the finalized block builds on is below the window the
    // verified set is rebuilt for, and the finalized block could not have been
    // imported without it. Its verdict is what the finalized block's
    // `execution_optimistic` flag is read from. A pre-gloas one, at the fork
    // boundary, has no entry in this map: its persisted record answers for it.
    if let Some(base) = finalized_payload_base(store).filter(|base| base.gloas) {
        seed(store, base.root, base.slot);
    }
    Ok(())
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
        let mut removed = self.condemn_gloas_payload(condemned);
        // The holder's own payload is invalid whichever ancestor the verdict
        // reached; when it is a gloas payload it must not stay FULL.
        if condemned != holder {
            removed |= self.condemn_gloas_payload(holder);
        }
        if removed {
            self.discard_blocks_held_on_evicted_parents();
        }
        removed
    }

    /// Records `root`'s payload as `INVALID`, removes its FULL node, and drops
    /// every child built on it, held or imported.
    ///
    /// A pre-gloas `root` takes the block-level path instead: its payload is
    /// the block's, so the whole subtree goes. Refuses a block at or below
    /// finality, like [`fork_choice::invalidate_subtree`].
    fn condemn_gloas_payload(&mut self, root: H256) -> bool {
        let Some(block) = self.store.get_signed_block(&root).ok().flatten() else {
            return false;
        };
        let Some(bid) = bid_of(&block) else {
            return remove_subtree(&mut self.store, root);
        };
        let hash = bid.block_hash;
        let slot = block.slot();
        if fork_choice::is_at_or_below_finality(&self.store, root, slot) {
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

        // Children held for this payload build on it by construction.
        if let Some(held) = self.envelopes.blocks_awaiting_parent_payload.remove(&root) {
            for child_root in held.into_keys() {
                self.discard_pending_subtree(child_root);
            }
            self.publish_envelope_queues();
        }

        drop_full_node(&mut self.store, root, hash)
    }
}

/// Takes the FULL node of `root`, a gloas block whose payload hashes to
/// `hash`, out of fork choice: forgets that the payload is verified (deleting
/// its envelope), and removes every imported child whose bid builds on that
/// payload, with its subtree. The block itself stays, with its EMPTY branch.
/// Returns whether anything left fork choice.
///
/// The store's half of condemning a payload, which a restart redoes for a
/// payload recorded `INVALID` whose envelope is still stored
/// ([`seed_resumed_payload_statuses`]); the caller checks finality first.
///
/// The FULL node goes whether or not the block index reads. Without the index
/// no child is looked for, which is logged.
fn drop_full_node(store: &mut Store, root: H256, hash: ExecutionBlockHash) -> bool {
    let mut removed = store.remove_verified_payload(&root);
    let index = match store.block_index() {
        Ok(index) => index,
        Err(err) => {
            error!(
                %err,
                block_root = %ShortRoot(&root.0),
                "Reading the block index failed; the blocks built on a refused payload stay"
            );
            return removed;
        }
    };
    // Imported children whose bid names this payload as their parent's.
    let full_children: Vec<H256> = index
        .iter()
        .filter(|(_, (_, parent))| *parent == root)
        .map(|(child, _)| *child)
        .filter(|child| {
            store
                .get_signed_block(child)
                .ok()
                .flatten()
                .and_then(|block| bid_of(&block).map(|bid| bid.parent_block_hash == hash))
                .unwrap_or(false)
        })
        .collect();
    for child in full_children {
        removed |= remove_subtree(store, child);
    }
    removed
}

/// [`fork_choice::invalidate_subtree`], as whether anything left fork choice.
/// One that failed removed nothing, and is logged.
fn remove_subtree(store: &mut Store, root: H256) -> bool {
    match fork_choice::invalidate_subtree(store, root) {
        Ok(removed) => removed > 0,
        Err(err) => {
            error!(%err, block_root = %ShortRoot(&root.0), "Invalidating a branch failed");
            false
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use ethlambda_engine::PayloadStatusValue;
    use ethlambda_types::beacon::containers::{SignedBeaconBlock, gloas};
    use ethlambda_types::beacon::fork_choice::FastConfirmationVariables;
    use ethlambda_types::primitives::HashTreeRoot as _;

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
                            // What a [`zero_envelope`] carrying `hash` matches.
                            execution_requests_root: gloas::ExecutionRequests::default()
                                .hash_tree_root(),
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
    /// on their parent; `head_builds_on` indexes the payload the head builds
    /// on. Returns the store, the roots and the three payload hashes.
    ///
    /// ```text
    /// anchor(fulu) - b1 - b2 (finalized) - b3 (head)
    /// ```
    ///
    /// `b1`'s payload is the one `b2`'s `execution_optimistic` flag is read
    /// from. No verdict is recorded for any of them.
    fn finalized_gloas_chain(head_builds_on: usize) -> (Store, [H256; 3], [H256; 3]) {
        let below = (H256::ZERO, 0, H256::repeat_byte(0x30));
        finalized_gloas_chain_on(beacon_store(0, 0), below, head_builds_on)
    }

    /// [`finalized_gloas_chain`] on top of `below`, a stored block's root,
    /// slot and payload hash: `b1` builds on that payload.
    fn finalized_gloas_chain_on(
        mut store: Store,
        (below_root, below_slot, below_hash): (H256, u64, H256),
        head_builds_on: usize,
    ) -> (Store, [H256; 3], [H256; 3]) {
        let hashes = [
            H256::repeat_byte(0x31),
            H256::repeat_byte(0x32),
            H256::repeat_byte(0x33),
        ];
        let parent_hashes = [below_hash, hashes[0], hashes[head_builds_on]];
        let mut roots = [H256::ZERO; 3];
        let mut parent = below_root;
        for i in 0..3 {
            let slot = below_slot + i as u64 + 1;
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
            slot: below_slot + 2,
        };
        let checkpoints = ethlambda_storage::ForkCheckpoints::new(roots[2], None, Some(finalized));
        store.update_checkpoints(checkpoints).expect("finalize");
        (store, roots, hashes)
    }

    /// A fulu block whose payload hash is `hash`; [`fulu_block`] leaves it
    /// zero, which reads as no payload at all.
    fn fulu_block_with_hash(parent_root: H256, slot: u64, hash: H256) -> SignedBeaconBlock {
        let mut block = fulu_block(parent_root, slot, 0);
        let SignedBeaconBlock::Fulu(inner) = &mut block else {
            unreachable!("fulu_block builds a fulu block")
        };
        inner.message.body.execution_payload.block_hash = hash;
        block
    }

    /// What the chain actor's finality sweep does to the scratch records
    /// these tests read: drops everything below the finalized slot but the
    /// entries the prunes keep by name.
    fn sweep_finality(store: &mut Store) {
        let finalized = store.latest_finalized().expect("finalized");
        store.prune_beacon_el_block_hashes(finalized.slot, finalized.root);
        store.prune_beacon_optimistic_roots(finalized.slot, finalized.root);
        store.prune_beacon_block_payload_statuses(finalized.slot, finalized.root);
    }

    /// A restart reloads payloads at or above the finalized block only, and
    /// the one the finalized block builds on is below it. Without a verdict
    /// of its own the finalized block would read as optimistic for the life
    /// of the process (#981).
    #[test]
    fn a_restart_seeds_the_payload_the_finalized_block_builds_on() {
        let (mut store, [b1, b2, _], _) = finalized_gloas_chain(1);
        assert_eq!(store.beacon_finalized_payload_base(), Some(b1));
        assert_eq!(store.beacon_finalized_execution_base(), Some(b1));

        // With an execution client it waits for a `VALID` answer.
        seed_resumed_payload_statuses(&mut store, true).unwrap();
        assert_eq!(
            store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Syncing
        );
        assert!(store.is_beacon_block_optimistic(b2));

        // Without one the follower trusts it, as it does every envelope.
        seed_resumed_payload_statuses(&mut store, false).unwrap();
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
        seed_resumed_payload_statuses(&mut store, true).unwrap();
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
        seed_resumed_payload_statuses(&mut store, true).unwrap();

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
        seed_resumed_payload_statuses(&mut store, true).unwrap();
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
        seed_resumed_payload_statuses(&mut server.store, true).unwrap();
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
        seed_resumed_payload_statuses(&mut server.store, true).unwrap();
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
        seed_resumed_payload_statuses(&mut server.store, true).unwrap();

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

    /// A root, or a payload hash, told apart by `tag` and numbered `i`.
    fn numbered(tag: u8, i: usize) -> H256 {
        let mut bytes = [0u8; 32];
        bytes[0] = tag;
        bytes[24..].copy_from_slice(&(i as u64).to_be_bytes());
        H256(bytes)
    }

    /// A `VALID` answer vouches for every payload the named one builds on.
    /// Below finality only their persisted records are left, so the answer
    /// that names the payload the finalized block builds on carries the
    /// verdict to them there, and a restart reads it back.
    #[test]
    fn a_valid_answer_naming_the_payload_below_finality_promotes_its_persisted_ancestors() {
        use ethlambda_storage::{StorageBackend, backend::InMemoryBackend};
        use std::sync::Arc;

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::default());
        let anchor = ethlambda_types::checkpoint::Checkpoint {
            root: H256::ZERO,
            slot: 0,
        };
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let mut store = Store::init_beacon(Arc::clone(&backend), 0, config, H256::ZERO, anchor, 0);
        // `q`'s payload, which `b1`'s builds on, was imported while the
        // execution client was syncing and has left the scratch since: its
        // persisted record is all that is left of its verdict.
        let q_hash = H256::repeat_byte(0x30);
        let q = gloas_block(1, H256::ZERO, H256::repeat_byte(0x2f), q_hash);
        let q_root = q.message_hash_tree_root();
        store.insert_pending_block(q_root, q).expect("insert");
        store.record_execution_verdict(q_root, ExecutionVerdict::NotValidated);
        let (store, [b1, b2, b3], [hash_1, _, _]) =
            finalized_gloas_chain_on(store, (q_root, 1, q_hash), 0);
        let mut server = beacon_server(store);
        seed_resumed_payload_statuses(&mut server.store, true).unwrap();
        let head_hash = empty_head_hash(&server.store, b3);
        assert_eq!(head_hash, hash_1);

        let valid = engine_answer(PayloadStatusValue::Valid);
        server.apply_gloas_forkchoice_verdict(b3, head_hash, &valid);

        for root in [b1, q_root] {
            assert_eq!(
                server.store.api_execution_verdict(&root).unwrap(),
                Some(ExecutionVerdict::Valid),
                "{root}"
            );
        }

        // A restart has no scratch verdict for either and reads the records.
        drop(server);
        let reopened = Store::from_db_state(backend)
            .expect("reopen")
            .expect("a populated directory");
        assert!(!reopened.has_beacon_block_payload_status(q_root));
        assert!(!reopened.is_beacon_payload_optimistic(q_root));
        assert!(!reopened.is_beacon_payload_optimistic(b1));
        assert!(!reopened.is_beacon_block_optimistic(b2));
    }

    /// One walk carries a `VALID` verdict at most
    /// [`MAX_DURABLE_PROMOTION_HOPS`] payloads down and records where it
    /// stopped. The payload below finality is `VALID` from the first answer
    /// that names it on, so a later answer that names it again must still
    /// resume that walk, or the payloads past the bound read optimistic for
    /// good.
    ///
    /// [`MAX_DURABLE_PROMOTION_HOPS`]: ethlambda_storage::MAX_DURABLE_PROMOTION_HOPS
    #[test]
    fn a_repeated_valid_answer_finishes_a_promotion_the_bound_cut_short() {
        let mut store = beacon_store(0, 0);
        // More persisted `NotValidated` payloads below `b1` than one walk
        // promotes.
        let count = ethlambda_storage::MAX_DURABLE_PROMOTION_HOPS + 2;
        let mut below = Vec::with_capacity(count);
        let mut parent = H256::ZERO;
        for i in 0..count {
            let (root, slot, hash) = (numbered(0xf0, i), i as u64 + 1, numbered(0xe0, i));
            let block = fulu_block_with_hash(parent, slot, hash);
            store.insert_signed_block(root, block).expect("insert");
            store.record_execution_verdict(root, ExecutionVerdict::NotValidated);
            below.push((root, slot, hash));
            parent = root;
        }
        let last = *below.last().expect("not empty");
        let (store, [b1, b2, b3], _) = finalized_gloas_chain_on(store, last, 0);
        // The finalized block's own record is `VALID`, so only an unfinished
        // promotion keeps the cheap gate open.
        store.record_execution_verdict(b2, ExecutionVerdict::Valid);
        let mut server = beacon_server(store);
        seed_resumed_payload_statuses(&mut server.store, true).unwrap();
        let head_hash = empty_head_hash(&server.store, b3);
        let valid = engine_answer(PayloadStatusValue::Valid);
        let verdict = |store: &Store, root: H256| store.api_execution_verdict(&root).unwrap();

        server.apply_gloas_forkchoice_verdict(b3, head_hash, &valid);
        assert_eq!(
            server.store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Valid
        );
        assert_eq!(
            verdict(&server.store, below[2].0),
            Some(ExecutionVerdict::Valid)
        );
        for &(root, ..) in &below[..2] {
            assert_eq!(
                verdict(&server.store, root),
                Some(ExecutionVerdict::NotValidated),
                "past the bound"
            );
        }
        assert!(server.store.durable_verdicts_may_lag(), "a cursor is left");

        server.apply_gloas_forkchoice_verdict(b3, head_hash, &valid);
        for &(root, ..) in &below {
            assert_eq!(
                verdict(&server.store, root),
                Some(ExecutionVerdict::Valid),
                "{root}"
            );
        }
        assert!(!server.store.durable_verdicts_may_lag());
    }

    /// Two fulu blocks imported while the execution client was syncing, then
    /// two gloas blocks: the first FULL on the second fulu block's payload and
    /// finalized, the second the head, FULL on the first when `head_full` and
    /// otherwise built on that same fulu payload. Finality's sweep has not run.
    ///
    /// ```text
    /// anchor(fulu) - f1 - f2 - g1 (finalized) - g2 (head)
    /// ```
    ///
    /// Returns the store, the roots and the four payload hashes.
    fn gloas_finalized_on_fulu(head_full: bool) -> (Store, [H256; 4], [H256; 4]) {
        let mut store = beacon_store(0, 0);
        let hashes = [0x41u8, 0x42, 0x43, 0x44].map(H256::repeat_byte);
        let f1 = fulu_block_with_hash(H256::ZERO, 1, hashes[0]);
        let f1_root = f1.message_hash_tree_root();
        let f2 = fulu_block_with_hash(f1_root, 2, hashes[1]);
        let f2_root = f2.message_hash_tree_root();
        let g1 = gloas_block(3, f2_root, hashes[1], hashes[2]);
        let g1_root = g1.message_hash_tree_root();
        let head_parent_hash = if head_full { hashes[2] } else { hashes[1] };
        let g2 = gloas_block(4, g1_root, head_parent_hash, hashes[3]);
        let g2_root = g2.message_hash_tree_root();
        let roots = [f1_root, f2_root, g1_root, g2_root];
        let mut parent = H256::ZERO;
        for (i, block) in [f1, f2, g1, g2].into_iter().enumerate() {
            let slot = i as u64 + 1;
            store.insert_pending_block(roots[i], block).expect("insert");
            store.insert_live_chain_entry(slot, roots[i], parent);
            store.insert_beacon_el_block_hash(roots[i], slot, hashes[i]);
            parent = roots[i];
        }
        store.insert_beacon_optimistic_root(f1_root, 1);
        store.insert_beacon_optimistic_root(f2_root, 2);
        make_head(&mut store, g2_root, PayloadStatus::Full);
        let finalized = ethlambda_types::checkpoint::Checkpoint {
            root: g1_root,
            slot: 3,
        };
        let checkpoints = ethlambda_storage::ForkCheckpoints::new(g2_root, None, Some(finalized));
        store.update_checkpoints(checkpoints).expect("finalize");
        (store, roots, hashes)
    }

    /// At the fork boundary the finalized gloas block can build on the last
    /// pre-gloas payload, and so can a head with no FULL payload above it,
    /// whose head hash is then that payload's. Its flag is read from the
    /// optimistic set and, once finality's sweep has pruned it there, from its
    /// persisted record: the `VALID` answer that names it must clear both,
    /// and carry on to the payloads below it.
    #[test]
    fn a_valid_answer_naming_a_pre_gloas_payload_below_finality_validates_it() {
        for swept in [true, false] {
            let (mut store, [f1, f2, g1, g2], hashes) = gloas_finalized_on_fulu(false);
            if swept {
                sweep_finality(&mut store);
            }
            assert_eq!(store.is_beacon_optimistic(f2), !swept);
            let mut server = beacon_server(store);
            let head_hash = empty_head_hash(&server.store, g2);
            assert_eq!(head_hash, hashes[1], "the fulu payload");
            assert_eq!(payload_holder(&server.store, g2, head_hash), None);
            assert!(server.store.is_beacon_block_optimistic(g1));
            assert!(server.store.is_beacon_block_optimistic(g2));

            let valid = engine_answer(PayloadStatusValue::Valid);
            server.apply_gloas_forkchoice_verdict(g2, head_hash, &valid);

            assert!(!server.store.is_beacon_optimistic(f2), "swept: {swept}");
            for root in [f2, f1] {
                assert_eq!(
                    server.store.api_execution_verdict(&root).unwrap(),
                    Some(ExecutionVerdict::Valid),
                    "swept: {swept}, {root}"
                );
            }
            assert!(
                !server.store.is_beacon_block_optimistic(g1),
                "swept: {swept}"
            );
            assert!(
                !server.store.is_beacon_block_optimistic(g2),
                "swept: {swept}"
            );
        }
    }

    /// The same payload reached from a validated chain above finality. The
    /// walk stops at the block that builds on it, past the finalized one
    /// whose payload the chain skipped, and the persisted records below are
    /// promoted from there; the optimistic set, which holds the fulu payload
    /// until finality's sweep runs, has to be cleared by name.
    #[test]
    fn a_valid_chain_on_a_pre_gloas_payload_below_finality_validates_it() {
        let (mut store, [f1, f2, g1, g2], hashes) = gloas_finalized_on_fulu(false);
        let g3_hash = H256::repeat_byte(0x45);
        let g3 = gloas_block(5, g2, hashes[3], g3_hash);
        let g3_root = g3.message_hash_tree_root();
        store.insert_pending_block(g3_root, g3).expect("insert");
        store.insert_live_chain_entry(5, g3_root, g2);
        store.insert_beacon_el_block_hash(g3_root, 5, g3_hash);
        make_head(&mut store, g3_root, PayloadStatus::Full);
        assert!(store.is_beacon_optimistic(f2));
        assert!(store.is_beacon_block_optimistic(g1));

        mark_payloads_validated(&mut store, g3_root);

        assert!(!store.is_beacon_optimistic(f2));
        for root in [f2, f1] {
            assert_eq!(
                store.api_execution_verdict(&root).unwrap(),
                Some(ExecutionVerdict::Valid),
                "{root}"
            );
        }
        assert!(!store.is_beacon_block_optimistic(g1));
        assert!(!store.is_beacon_block_optimistic(g2));
        sweep_finality(&mut store);
        assert!(!store.is_beacon_block_optimistic(g1));
    }

    /// When the finalized block's own payload is on the validated chain, the
    /// walk ends at the finalized block, and the persisted promotion from it
    /// reaches the fulu payload below it, which finality's sweep left only in
    /// its persisted record.
    #[test]
    fn a_valid_chain_through_the_finalized_payload_validates_the_pre_gloas_one_below() {
        let (mut store, [f1, f2, g1, g2], _) = gloas_finalized_on_fulu(true);
        // Not answered for yet, so the walk runs.
        store.insert_beacon_block_payload_status(g1, 3, PayloadStatusEnum::Syncing);
        store.insert_beacon_block_payload_status(g2, 4, PayloadStatusEnum::Syncing);
        sweep_finality(&mut store);
        assert!(store.is_beacon_block_optimistic(g1));

        mark_payloads_validated(&mut store, g2);

        for root in [f2, f1] {
            assert_eq!(
                store.api_execution_verdict(&root).unwrap(),
                Some(ExecutionVerdict::Valid),
                "{root}"
            );
        }
        assert!(!store.is_beacon_block_optimistic(g1));
    }

    /// A restart seeds the gloas status map alone. A pre-gloas payload below a
    /// gloas finalized block has no entry there: its persisted record answers
    /// for it, and the restart leaves that record as it was, with or without
    /// an execution client.
    #[test]
    fn a_restart_leaves_a_pre_gloas_payload_below_finality_to_its_record() {
        for engine_configured in [true, false] {
            let (mut store, [_, f2, g1, _], _) = gloas_finalized_on_fulu(false);
            sweep_finality(&mut store);
            assert_eq!(store.beacon_finalized_execution_base(), Some(f2));
            assert_eq!(store.beacon_finalized_payload_base(), None);

            seed_resumed_payload_statuses(&mut store, engine_configured).unwrap();

            assert!(!store.has_beacon_block_payload_status(f2));
            assert_eq!(
                store.api_execution_verdict(&f2).unwrap(),
                Some(ExecutionVerdict::NotValidated),
                "engine configured: {engine_configured}"
            );
            assert!(store.is_beacon_block_optimistic(g1));
        }
    }

    /// A payload found `INVALID` before a restart is still `INVALID` after
    /// it, with or without an execution client: the seed does not write
    /// `SYNCING` or `VALID` over its persisted record, so a later `VALID`
    /// answer naming it finds it settled and leaves it, and the finalized
    /// block it is read for stays optimistic.
    #[test]
    fn a_restart_keeps_an_invalid_payload_below_finality_invalid() {
        let valid = engine_answer(PayloadStatusValue::Valid);
        for engine_configured in [true, false] {
            let (mut store, [b1, b2, b3], [hash_1, _, _]) = finalized_gloas_chain(0);
            store.record_execution_verdict(b1, ExecutionVerdict::Invalid);

            seed_resumed_payload_statuses(&mut store, engine_configured).unwrap();

            let case = format!("engine configured: {engine_configured}");
            assert_eq!(
                store.beacon_block_payload_status(b1),
                PayloadStatusEnum::Invalid,
                "{case}"
            );
            assert_eq!(
                store.api_execution_verdict(&b1).unwrap(),
                Some(ExecutionVerdict::Invalid),
                "{case}"
            );
            assert!(store.is_beacon_block_optimistic(b2), "{case}");

            let mut server = beacon_server(store);
            let head_hash = empty_head_hash(&server.store, b3);
            assert_eq!(head_hash, hash_1, "the finalized block's parent payload");
            server.apply_gloas_forkchoice_verdict(b3, head_hash, &valid);

            assert_eq!(
                server.store.beacon_block_payload_status(b1),
                PayloadStatusEnum::Invalid,
                "{case}"
            );
            assert_eq!(
                server.store.api_execution_verdict(&b1).unwrap(),
                Some(ExecutionVerdict::Invalid),
                "{case}"
            );
            assert!(server.store.is_beacon_block_optimistic(b2), "{case}");
        }
    }

    /// Records `root`'s payload as verified, with an envelope whose fields
    /// are zero but for the block it fulfills.
    fn insert_verified_payload(store: &mut Store, root: H256, slot: u64) {
        store.insert_verified_payload(slot, &zero_envelope(root, slot));
    }

    /// An envelope whose fields are zero but for the block it fulfills.
    pub(crate) fn zero_envelope(root: H256, slot: u64) -> gloas::SignedExecutionPayloadEnvelope {
        use ethlambda_types::beacon::preset;
        let payload = gloas::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Default::default(),
            block_number: 0,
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
            slot_number: slot,
        };
        gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 0,
                beacon_block_root: root,
                parent_beacon_block_root: H256::ZERO,
            },
            signature: Default::default(),
        }
    }

    /// [`finalized_gloas_chain`]`(1)` with `b3`'s payload verified and two
    /// children of `b3`: `full`, whose bid names `b3`'s payload as its
    /// parent's, with a verified payload of its own, and `empty`, whose bid
    /// names the payload `b3` builds on, so it builds on `b3`'s EMPTY node.
    /// Returns the store, `b3`, `full` and `empty`.
    pub(crate) fn chain_with_full_and_empty_children() -> (Store, H256, H256, H256) {
        chain_with_full_and_empty_children_on(beacon_store(0, 0))
    }

    /// [`chain_with_full_and_empty_children`] on `store`, a fresh beacon
    /// store, so a test can keep its backend to reopen.
    fn chain_with_full_and_empty_children_on(store: Store) -> (Store, H256, H256, H256) {
        let below = (H256::ZERO, 0, H256::repeat_byte(0x30));
        let (mut store, [_, _, b3], [_, hash_2, hash_3]) =
            finalized_gloas_chain_on(store, below, 1);
        insert_verified_payload(&mut store, b3, 3);
        let mut children = [H256::ZERO; 2];
        for (i, (slot, parent_hash)) in [(4, hash_3), (5, hash_2)].into_iter().enumerate() {
            let block = gloas_block(slot, b3, parent_hash, H256::repeat_byte(0x30 + slot as u8));
            let root = block.message_hash_tree_root();
            store.insert_pending_block(root, block).expect("insert");
            store.insert_live_chain_entry(slot, root, b3);
            children[i] = root;
        }
        let [full, empty] = children;
        insert_verified_payload(&mut store, full, 4);
        (store, b3, full, empty)
    }

    /// What condemning `b3`'s payload leaves, from
    /// [`chain_with_full_and_empty_children`]: `b3` refused in both records
    /// and no longer verified, so fork choice offers no FULL node for it; the
    /// FULL child gone with its payload refused; `b3` and the EMPTY child
    /// still in fork choice.
    fn assert_condemned(store: &Store, b3: H256, full: H256, empty: H256, case: &str) {
        assert_eq!(
            store.beacon_block_payload_status(b3),
            PayloadStatusEnum::Invalid,
            "{case}"
        );
        assert_eq!(
            store.api_execution_verdict(&b3).unwrap(),
            Some(ExecutionVerdict::Invalid),
            "{case}"
        );
        assert!(!store.has_verified_payload(&b3), "{case}");
        assert!(!fork_choice::is_payload_verified(store, b3), "{case}");
        let index = store.block_index().unwrap();
        assert!(index.contains_key(&b3), "{case}: the block stays");
        assert!(!index.contains_key(&full), "{case}: the FULL child goes");
        assert!(index.contains_key(&empty), "{case}: the EMPTY child stays");
        assert_eq!(
            store.api_execution_verdict(&full).unwrap(),
            Some(ExecutionVerdict::Invalid),
            "{case}"
        );
    }

    /// The live condemnation: an `INVALID` verdict about a verified payload
    /// above finality takes its FULL node and the child built on it, and
    /// leaves the block and its EMPTY branch.
    #[test]
    fn condemning_a_payload_drops_its_full_node_and_keeps_its_empty_branch() {
        let (store, b3, full, empty) = chain_with_full_and_empty_children();
        let mut server = beacon_server(store);

        assert!(server.condemn_payload_chain(b3, None));

        assert_condemned(&server.store, b3, full, empty, "live");
    }

    /// An all-zero `latestValidHash` condemns every payload on the chain, and
    /// the finalized block's is one of them. That one is refused, but every
    /// payload above it still goes: answering the finalized block would keep
    /// each of them FULL in fork choice.
    #[test]
    fn a_zero_latest_valid_hash_condemns_every_payload_above_the_finalized_block() {
        let (store, b3, full, empty) = chain_with_full_and_empty_children();
        let finalized = store.latest_finalized().expect("finalized").root;
        assert_eq!(el_chain(&store, full), [full, b3, finalized], "the premise");
        for holder in [full, b3] {
            assert_eq!(
                resolve_invalid_payload(&store, holder, Some(H256::ZERO)),
                b3
            );
        }
        // About the finalized payload itself there is nothing above to take.
        assert_eq!(
            resolve_invalid_payload(&store, finalized, Some(H256::ZERO)),
            finalized
        );
        let head_hash = payload_hash_of(&store, full).expect("a FULL head");
        let mut server = beacon_server(store);

        let mut invalid = engine_answer(PayloadStatusValue::Invalid);
        invalid.latest_valid_hash = Some(H256::ZERO);
        server.apply_gloas_forkchoice_verdict(full, head_hash, &invalid);

        assert_condemned(&server.store, b3, full, empty, "all zeroes");
        assert!(server.store.block_index().unwrap().contains_key(&finalized));
        assert_ne!(
            server.store.beacon_block_payload_status(finalized),
            PayloadStatusEnum::Invalid,
            "finalized history is not rewritten"
        );
        assert!(!server.condemn_payload_chain(finalized, Some(H256::ZERO)));
    }

    /// The same for a payload the verified set is rebuilt with: one whose
    /// `INVALID` record was written but whose envelope was not deleted yet
    /// (condemnation does the two apart, so a crash between them leaves
    /// both) restarts `INVALID`, not `SYNCING` or `VALID`, and the restart
    /// finishes the condemnation, leaving what the live one would have. The
    /// FULL child's own payload, recorded `INVALID` with its block, is no
    /// longer verified either.
    #[test]
    fn a_restart_finishes_condemning_an_invalid_verified_payload() {
        for engine_configured in [true, false] {
            let (mut store, b3, full, empty) = chain_with_full_and_empty_children();
            store.record_execution_verdict(b3, ExecutionVerdict::Invalid);

            seed_resumed_payload_statuses(&mut store, engine_configured).unwrap();

            let case = format!("engine configured: {engine_configured}");
            assert_condemned(&store, b3, full, empty, &case);
            assert!(!store.has_verified_payload(&full), "{case}");
        }
    }

    /// A payload refused before a restart stays refused on every later one.
    /// The first restart finishes the condemnation and deletes the envelope,
    /// so the second rebuilds a verified set without it, and only the
    /// persisted `INVALID` record is left to restore the refusal to the
    /// scratch map envelope admission reads. A copy of the envelope delivered
    /// after the second restart is then dropped, neither verified nor held,
    /// with or without an execution client.
    #[tokio::test]
    async fn a_second_restart_still_refuses_a_condemned_payload() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_types::beacon::config::Config;

        for engine_configured in [true, false] {
            let case = format!("engine configured: {engine_configured}");
            let backend = std::sync::Arc::new(InMemoryBackend::default());
            let reopen = || {
                Store::from_db_state(backend.clone())
                    .expect("reopen")
                    .expect("a populated directory")
            };
            let store = Store::init_beacon(
                backend.clone(),
                0,
                Config::mainnet(),
                H256::ZERO,
                ethlambda_types::checkpoint::Checkpoint::default(),
                0,
            );
            let (store, b3, full, empty) = chain_with_full_and_empty_children_on(store);
            store.record_execution_verdict(b3, ExecutionVerdict::Invalid);
            // A copy that matches b3's bid, so only the refusal can stop it.
            let mut envelope = zero_envelope(b3, 3);
            envelope.message.payload.block_hash = H256::repeat_byte(0x33);
            drop(store);

            // The first restart finishes the condemnation.
            let mut first = reopen();
            assert!(first.has_verified_payload(&b3), "{case}");
            seed_resumed_payload_statuses(&mut first, engine_configured).unwrap();
            assert_condemned(&first, b3, full, empty, &case);
            drop(first);

            // The second finds no envelope for it.
            let mut second = reopen();
            assert!(!second.has_verified_payload(&b3), "{case}");
            assert!(!second.has_beacon_block_payload_status(b3), "{case}");
            seed_resumed_payload_statuses(&mut second, engine_configured).unwrap();

            assert_eq!(
                second.beacon_block_payload_status(b3),
                PayloadStatusEnum::Invalid,
                "{case}"
            );
            assert_eq!(
                second.api_execution_verdict(&b3).unwrap(),
                Some(ExecutionVerdict::Invalid),
                "{case}"
            );
            assert!(!second.has_verified_payload(&b3), "{case}");

            let mut server = beacon_server(second);
            server.receive_envelope(envelope, 0).await;

            let queues = &server.envelopes;
            assert!(!queues.awaiting_block.contains_key(&b3), "{case}");
            assert!(!queues.awaiting_import.contains_key(&b3), "{case}");
            assert!(!queues.awaiting_columns.contains_key(&b3), "{case}");
            assert!(!queues.awaiting_engine.contains_key(&b3), "{case}");
            assert!(!server.store.has_verified_payload(&b3), "{case}");
            assert_eq!(
                server.store.beacon_block_payload_status(b3),
                PayloadStatusEnum::Invalid,
                "{case}"
            );
            assert_eq!(
                server.store.api_execution_verdict(&b3).unwrap(),
                Some(ExecutionVerdict::Invalid),
                "{case}"
            );
        }
    }

    /// A pre-gloas block left in `LiveChain` with an `INVALID` record (a
    /// subtree removal a crash cut short) gets no entry in the gloas verdict
    /// map: its verdict is its block's own, which its record answers.
    #[test]
    fn a_restart_seeds_no_gloas_verdict_for_an_invalid_pre_gloas_block() {
        let mut store = beacon_store(0, 0);
        let block = fulu_block_with_hash(H256::ZERO, 1, H256::repeat_byte(0x41));
        let root = block.message_hash_tree_root();
        store.insert_pending_block(root, block).expect("insert");
        store.insert_live_chain_entry(1, root, H256::ZERO);
        store.record_execution_verdict(root, ExecutionVerdict::Invalid);

        seed_resumed_payload_statuses(&mut store, false).unwrap();

        assert!(!store.has_beacon_block_payload_status(root));
        assert_eq!(
            store.api_execution_verdict(&root).unwrap(),
            Some(ExecutionVerdict::Invalid)
        );
    }

    /// A verified payload at or below finality recorded `INVALID` is left
    /// verified, as condemning it is refused: the finalized block's FULL node
    /// is what its children build on.
    #[test]
    fn a_restart_leaves_an_invalid_finalized_verified_payload_verified() {
        let (mut store, [_, b2, b3], _) = finalized_gloas_chain(1);
        insert_verified_payload(&mut store, b2, 2);
        store.record_execution_verdict(b2, ExecutionVerdict::Invalid);

        seed_resumed_payload_statuses(&mut store, true).unwrap();

        assert_eq!(
            store.beacon_block_payload_status(b2),
            PayloadStatusEnum::Invalid
        );
        assert!(store.has_verified_payload(&b2));
        assert!(store.block_index().unwrap().contains_key(&b3));
    }

    /// A restart whose block index does not read fails, rather than go on with
    /// the payloads refused before it forgotten: their envelopes would be judged
    /// anew. With the index back, the refusal is seeded.
    #[test]
    fn a_restart_whose_block_index_does_not_read_fails() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        use crate::beacon_reconstruction::tests::FailingScans;
        use ethlambda_storage::{Table, backend::InMemoryBackend};
        use ethlambda_types::beacon::config::Config;

        let failing = Arc::new(AtomicBool::new(false));
        let backend = Arc::new(FailingScans {
            inner: InMemoryBackend::default(),
            table: Table::LiveChain,
            failing: Arc::clone(&failing),
        });
        let store = Store::init_beacon(
            backend,
            0,
            Config::mainnet(),
            H256::ZERO,
            ethlambda_types::checkpoint::Checkpoint::default(),
            0,
        );
        let below = (H256::ZERO, 0, H256::repeat_byte(0x30));
        let (mut store, [_, _, b3], _) = finalized_gloas_chain_on(store, below, 0);
        store.record_execution_verdict(b3, ExecutionVerdict::Invalid);
        assert!(!store.has_verified_payload(&b3));
        assert!(!store.has_beacon_block_payload_status(b3));

        failing.store(true, Ordering::SeqCst);
        for engine_configured in [true, false] {
            assert!(seed_resumed_payload_statuses(&mut store, engine_configured).is_err());
        }

        failing.store(false, Ordering::SeqCst);
        seed_resumed_payload_statuses(&mut store, true).unwrap();
        assert!(store.beacon_block_payload_status(b3).is_invalidated());
    }

    /// A persisted record that does not read is not taken for a verdict:
    /// even without an execution client, whose seed is otherwise `VALID`, the
    /// payload restarts `SYNCING`, and the finalized block it is read for
    /// stays optimistic. The seed leaves the record as it is, so a second
    /// restart, again without an execution client, reads it the same way
    /// rather than reading a `NOT_VALIDATED` the first one wrote and seeding
    /// `VALID`. Nor does a `VALID` answer naming the payload write over it.
    #[test]
    fn a_restart_seeds_an_unreadable_record_as_syncing() {
        use ethlambda_storage::{StorageBackend, Table, backend::InMemoryBackend};
        use ethlambda_types::beacon::config::Config;

        for engine_configured in [false, true] {
            let case = format!("engine configured: {engine_configured}");
            let backend = std::sync::Arc::new(InMemoryBackend::default());
            let store = Store::init_beacon(
                backend.clone(),
                0,
                Config::mainnet(),
                H256::ZERO,
                ethlambda_types::checkpoint::Checkpoint::default(),
                0,
            );
            let below = (H256::ZERO, 0, H256::repeat_byte(0x30));
            let (mut store, [b1, b2, b3], [hash_1, _, _]) =
                finalized_gloas_chain_on(store, below, 0);
            // `beacon_api/v1/execution/<root>` holding a byte no verdict
            // encodes.
            let key = [b"beacon_api/v1/execution/".as_slice(), b1.0.as_slice()].concat();
            let mut batch = backend.begin_write().expect("write batch");
            batch
                .put_batch(Table::Metadata, vec![(key.clone(), vec![0xff])])
                .expect("put");
            batch.commit().expect("commit");
            let raw_row = || {
                let view = backend.begin_read().expect("read view");
                view.get(Table::Metadata, &key).expect("read")
            };
            assert!(store.api_execution_verdict(&b1).is_err());

            seed_resumed_payload_statuses(&mut store, engine_configured).unwrap();

            assert_eq!(
                store.beacon_block_payload_status(b1),
                PayloadStatusEnum::Syncing,
                "{case}"
            );
            assert_eq!(raw_row(), Some(vec![0xff]), "{case}");
            assert!(store.is_beacon_block_optimistic(b2), "{case}");

            // A second start, from the same directory, without an execution
            // client.
            drop(store);
            let mut reopened = Store::from_db_state(backend.clone())
                .expect("reopen")
                .expect("a populated directory");
            seed_resumed_payload_statuses(&mut reopened, false).unwrap();

            assert_eq!(
                reopened.beacon_block_payload_status(b1),
                PayloadStatusEnum::Syncing,
                "{case}"
            );
            assert_eq!(raw_row(), Some(vec![0xff]), "{case}");
            assert!(reopened.is_beacon_block_optimistic(b2), "{case}");

            let mut server = beacon_server(reopened);
            let head_hash = empty_head_hash(&server.store, b3);
            assert_eq!(head_hash, hash_1, "the finalized block's parent payload");
            let valid = engine_answer(PayloadStatusValue::Valid);
            server.apply_gloas_forkchoice_verdict(b3, head_hash, &valid);

            assert_eq!(
                server.store.beacon_block_payload_status(b1),
                PayloadStatusEnum::Syncing,
                "{case}"
            );
            assert_eq!(raw_row(), Some(vec![0xff]), "{case}");
            assert!(server.store.is_beacon_block_optimistic(b2), "{case}");
        }
    }

    /// A gloas payload below finality whose persisted record says `INVALID`
    /// is not validated by a `VALID` answer naming it, even when its scratch
    /// verdict does not say so: the record is what the finalized block's
    /// flag falls back to, and the seed's `NOT_VALIDATED` does not replace
    /// it.
    #[test]
    fn a_valid_answer_does_not_promote_a_base_whose_record_is_invalid() {
        let (mut store, [b1, b2, b3], [hash_1, _, _]) = finalized_gloas_chain(0);
        store.record_execution_verdict(b1, ExecutionVerdict::Invalid);
        store.insert_beacon_block_payload_status(b1, 1, PayloadStatusEnum::Syncing);
        assert_eq!(
            store.api_execution_verdict(&b1).unwrap(),
            Some(ExecutionVerdict::Invalid)
        );

        let mut server = beacon_server(store);
        let head_hash = empty_head_hash(&server.store, b3);
        assert_eq!(head_hash, hash_1, "the finalized block's parent payload");
        let valid = engine_answer(PayloadStatusValue::Valid);
        server.apply_gloas_forkchoice_verdict(b3, head_hash, &valid);

        assert_eq!(
            server.store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Syncing
        );
        assert_eq!(
            server.store.api_execution_verdict(&b1).unwrap(),
            Some(ExecutionVerdict::Invalid)
        );
        assert!(server.store.is_beacon_block_optimistic(b2));
    }

    /// A `VALID` answer naming the payload below finality moves only a verdict
    /// that is not settled: one found `INVALID` stays so, and the payloads
    /// below it are not vouched for through it.
    #[test]
    fn a_valid_answer_does_not_overturn_an_invalid_payload_below_finality() {
        let valid = engine_answer(PayloadStatusValue::Valid);

        // A pre-gloas payload, recorded `INVALID`.
        let (mut store, [f1, f2, _, g2], _) = gloas_finalized_on_fulu(false);
        sweep_finality(&mut store);
        store.record_execution_verdict(f2, ExecutionVerdict::Invalid);
        let mut server = beacon_server(store);
        let head_hash = empty_head_hash(&server.store, g2);
        server.apply_gloas_forkchoice_verdict(g2, head_hash, &valid);
        assert_eq!(
            server.store.api_execution_verdict(&f2).unwrap(),
            Some(ExecutionVerdict::Invalid)
        );
        assert_eq!(
            server.store.api_execution_verdict(&f1).unwrap(),
            Some(ExecutionVerdict::NotValidated)
        );

        // A gloas payload whose scratch verdict is `INVALID`, on a payload
        // persisted `NOT_VALIDATED`.
        let mut store = beacon_store(0, 0);
        let q_hash = H256::repeat_byte(0x30);
        let q = gloas_block(1, H256::ZERO, H256::repeat_byte(0x2f), q_hash);
        let q_root = q.message_hash_tree_root();
        store.insert_pending_block(q_root, q).expect("insert");
        store.record_execution_verdict(q_root, ExecutionVerdict::NotValidated);
        let (store, [b1, _, b3], [hash_1, _, _]) =
            finalized_gloas_chain_on(store, (q_root, 1, q_hash), 0);
        let mut server = beacon_server(store);
        server
            .store
            .insert_beacon_block_payload_status(b1, 2, PayloadStatusEnum::Invalid);
        let head_hash = empty_head_hash(&server.store, b3);
        assert_eq!(head_hash, hash_1);
        server.apply_gloas_forkchoice_verdict(b3, head_hash, &valid);
        assert_eq!(
            server.store.beacon_block_payload_status(b1),
            PayloadStatusEnum::Invalid
        );
        assert_eq!(
            server.store.api_execution_verdict(&q_root).unwrap(),
            Some(ExecutionVerdict::NotValidated)
        );
    }
}
