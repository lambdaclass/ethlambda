//! `beacon_block` gossip validation: fulu's `validate_beacon_block_gossip`
//! (`specs/fulu/p2p-interface.md`) and gloas's modified one
//! (`specs/gloas/p2p-interface.md`), with the deviations the design spec lists.
//!
//! A heze block goes through gloas's rules: heze modifies none of them. What
//! differs is the body they read, which has no `deposits` to be empty
//! (EIP-8015) and two more request lists to bound (EIP-8483). So the gloas
//! rules read the block through [`SignedBeaconBlock::execution_payload_bid`]
//! and [`gloas_family_limits`], not through one fork's block type.

use std::sync::Arc;

use ethlambda_storage::CacheKey;
use tracing::warn;

use super::execution_payload_bid::cached_checkpoint_state;
use super::pq::MAX_VOTE_STATE_ADVANCE_EPOCHS;
use super::{
    IgnoreReason, Outcome, QueueReason, RejectReason, SeenBlocks, execution_requests_within_limits,
    finalized_ancestry, finalized_start_slot, is_future_slot,
    pq_registration_requests_within_limits,
};
use crate::beacon::config::Config;
use crate::beacon::containers::{BeaconState, SignedBeaconBlock, gloas};
use crate::beacon::fork_choice::{self, Store};
use crate::beacon::helpers::misc::compute_epoch_at_slot;
use crate::beacon::lean_boundary::{lean_block_unreachable, lean_state_unreachable};
use crate::beacon::precheck::{self, PrecheckError, Reference, precheck_block};
use crate::beacon::preset;
use crate::beacon::primitives::{Epoch, ExecutionBlockHash, Root};
use crate::beacon::stf::bellatrix::compute_timestamp_at_slot;
use crate::beacon::stf::gloas::Operations;

/// The rules that read only the block, the clock and the store's metadata.
///
/// `Err` carries the verdict; `Ok` sends the block on to [`stateful_checks`].
/// A gloas or heze block runs [`cheap_checks_gloas`] instead.
pub fn cheap_checks(
    seen: &SeenBlocks,
    store: &Store,
    block: &SignedBeaconBlock,
    now_ms: u64,
) -> Result<(), Outcome> {
    if !block.fork_name().is_followed() {
        return Err(Outcome::Ignore(IgnoreReason::UnsupportedFork));
    }
    // PQ's rules: gloas's with its own operation and request limits.
    if let SignedBeaconBlock::Pq(pq_block) = block {
        return super::pq::block_cheap_checks(seen, store, pq_block, now_ms);
    }
    if let Some(within_limits) = gloas_family_limits(block, "block::cheap_checks")
        && let Some(bid) = block.execution_payload_bid()
    {
        return cheap_checks_gloas(seen, store, block, bid, within_limits, now_ms);
    }
    let config = store.config();
    let slot = block.slot();
    // [IGNORE] The block is not from a future slot.
    if is_future_slot(&config, slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::FutureSlot));
    }
    // [REJECT] The number of blob commitments is within the epoch's limit.
    let max_blobs = config.max_blobs_per_block(compute_epoch_at_slot(slot));
    if block.blob_kzg_commitment_count() as u64 > max_blobs {
        return Err(Outcome::Reject(RejectReason::TooManyBlobs));
    }
    // [IGNORE] The block is from a slot greater than the latest finalized slot.
    if slot <= finalized_start_slot(store) {
        return Err(Outcome::Ignore(IgnoreReason::Finalized));
    }
    // [IGNORE] The block is the first with a valid signature for its slot and
    // proposer.
    if seen.contains(slot, block.proposer_index()) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    Ok(())
}

/// Whether a gloas-family block's operation and request counts are within
/// their limits (`verify_block_body_operation_limits` and
/// `verify_execution_requests_limits`), or `None` for an earlier fork, whose
/// lists are bounded by their own types and which takes fulu's rules.
///
/// The one place the block gossip rules read a fork's own body. Spelled out
/// arm by arm so that a new fork breaks this match rather than silently
/// taking fulu's rules or gloas's limits.
fn gloas_family_limits(block: &SignedBeaconBlock, function: &str) -> Option<bool> {
    match block {
        SignedBeaconBlock::Gloas(block) => {
            let body = &block.message.body;
            Some(
                body_operations_within_limits(&body.into())
                    && execution_requests_within_limits(&(&body.parent_execution_requests).into()),
            )
        }
        // [Modified in Heze] No `deposits` to be empty (EIP-8015), and the two
        // registration request lists to bound (EIP-8483).
        SignedBeaconBlock::Heze(block) => {
            let body = &block.message.body;
            let requests = &body.parent_execution_requests;
            Some(
                body_operations_within_limits(&body.into())
                    && execution_requests_within_limits(&requests.into())
                    && pq_registration_requests_within_limits(requests),
            )
        }
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_)
        | SignedBeaconBlock::Deneb(_)
        | SignedBeaconBlock::Electra(_)
        | SignedBeaconBlock::Fulu(_) => None,
        // Not followed (`ForkName::is_followed`): `cheap_checks` ignores
        // their blocks before any rule reads them. PQ's rules are
        // `super::pq::block_cheap_checks`.
        SignedBeaconBlock::Eip8483(_) | SignedBeaconBlock::Pq(_) => None,
        SignedBeaconBlock::Lean(_) => lean_block_unreachable(function),
    }
}

/// The gloas rules that read only the block, the clock and the store's
/// metadata: the first half of gloas's modified `validate_beacon_block_gossip`
/// (`specs/gloas/p2p-interface.md`), in the specification's order.
///
/// The blob-count rule sits later in the specification, after the parent
/// lookups, but reads only the bid; it runs here for the reason fulu's does,
/// so a block with too many commitments is refused before any state is read.
///
/// `bid` is the block's own, and `within_limits` what [`gloas_family_limits`]
/// said of its body: the two things read out of the fork's own body type.
fn cheap_checks_gloas(
    seen: &SeenBlocks,
    store: &Store,
    block: &SignedBeaconBlock,
    bid: &gloas::ExecutionPayloadBid,
    within_limits: bool,
    now_ms: u64,
) -> Result<(), Outcome> {
    let config = store.config();
    let slot = block.slot();
    // [IGNORE] The block is the first with a valid signature for its slot and
    // proposer.
    if seen.contains(slot, block.proposer_index()) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [IGNORE] The block is not from a future slot.
    if is_future_slot(&config, slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::FutureSlot));
    }
    // [IGNORE] The block is from a slot greater than the latest finalized slot.
    if slot <= finalized_start_slot(store) {
        return Err(Outcome::Ignore(IgnoreReason::Finalized));
    }
    // [REJECT] The body's operation counts, and the parent execution
    // requests' counts, are within their limits.
    if !within_limits {
        return Err(Outcome::Reject(RejectReason::OperationLimit));
    }
    // [REJECT] The bid's blob KZG commitment count is within the per-epoch
    // limit.
    let max_blobs = config.max_blobs_per_block(compute_epoch_at_slot(slot));
    if bid.blob_kzg_commitments.len() as u64 > max_blobs {
        return Err(Outcome::Reject(RejectReason::TooManyBlobs));
    }
    Ok(())
}

/// `verify_block_body_operation_limits` (`specs/gloas/p2p-interface.md`
/// before v1.7.0-beta.6, and heze's, which only drops the `deposits` rule
/// with the field).
///
/// consensus-specs #5642 (v1.7.0-beta.6) dropped this rule: the limits are
/// now the list types' own, which decoding enforces, so a message off the
/// wire always passes it. Kept for a value built in memory, which the types
/// do not bound.
fn body_operations_within_limits(body: &Operations<'_>) -> bool {
    body.proposer_slashings.len() <= preset::MAX_PROPOSER_SLASHINGS
        && body.attester_slashings.len() <= preset::MAX_ATTESTER_SLASHINGS_ELECTRA
        && body.attestations.len() <= preset::MAX_ATTESTATIONS_ELECTRA
        && body.deposits.is_none_or(|deposits| deposits.is_empty())
        && body.voluntary_exits.len() <= preset::MAX_VOLUNTARY_EXITS
        && body.bls_to_execution_changes.len() <= preset::MAX_BLS_TO_EXECUTION_CHANGES
        && body.payload_attestations.len() as u64 <= preset::MAX_PAYLOAD_ATTESTATIONS
}

/// The rules that need the parent's post-state. Runs on a blocking thread.
///
/// Reads states only through [`Store::cached_state`]: a miss would otherwise
/// rebuild the state from diffs, which is far too slow for a verdict that
/// gossipsub waits on. A miss queues the block instead.
pub fn stateful_checks(store: &Store, block: &SignedBeaconBlock, block_root: Root) -> Outcome {
    // `Some` for a block of gloas or a later fork (heze, EIP-8483, PQ), which
    // share the payload-envelope rules below: they read only the bid and the
    // parent.
    let bid = block.execution_payload_bid();
    let config = store.config();
    let parent_root = block.parent_root();
    let parent_known = store.has_block(&parent_root);
    let parent_state = if parent_known {
        store.cached_state(CacheKey::BlockState(parent_root))
    } else {
        None
    };
    // [IGNORE] The parent has been seen and passed validation (MAY queue).
    // A parent without a post-state may have failed, which the specification
    // rejects; without a bad-block cache this cannot tell failed from not yet
    // imported, so it queues. See the design spec's deviations. Queues only
    // a block whose signature verified, though: see `queue_if_signed`.
    let Some(parent_state) = parent_state else {
        let reason = if parent_known {
            QueueReason::ParentNotReady
        } else {
            QueueReason::ParentUnknown
        };
        return queue_if_signed(store, block, block_root, reason);
    };
    // [REJECT] After its parent, expected proposer (when the parent's
    // lookahead can answer), known proposer, valid signature.
    if let Err(err) = precheck_block(block, block_root, Reference::Parent(&parent_state), &config) {
        return Outcome::Reject(err.into());
    }
    // [REJECT] The proposer index is in range and the proposer signature is
    // valid. A PQ block on a pre-fork parent is checked here, against a PQ
    // state; the parent advanced to the block's epoch comes back for the
    // expected-proposer rule below.
    let advanced_parent =
        match check_pq_signature_across_fork(store, block, block_root, &parent_state, &config) {
            Ok(advanced_parent) => advanced_parent,
            Err(outcome) => return outcome,
        };
    // The parent's fullness is read once: it decodes the parent block, which
    // the bounded validation pool should not do twice.
    let parent_full = if bid.is_some() {
        match fork_choice::is_parent_node_full(store, block) {
            Ok(full) => full,
            Err(err) => {
                warn!(%err, "Could not read a gloas block's parent payload status");
                return Outcome::Ignore(IgnoreReason::Internal);
            }
        }
    } else {
        true
    };
    // [REJECT] The finalized checkpoint is an ancestor of the block. Only a
    // conflict is answered here; a walk that could not finish queues after
    // the gloas rules below. The verdict is never an IGNORE.
    //
    // The specification checks the gloas parent-payload rule first. Here it
    // comes after this rule and the bid's two, as it already did after the
    // slot-order and expected-proposer rules inside `precheck_block`: none of
    // them reads the parent's payload, and a block that rule queues takes one
    // of the few places the chain actor holds per parent
    // (`MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD`), only to fail on import once the
    // envelope verifies.
    let ancestry = finalized_ancestry(store, parent_root).verdict();
    if let Err(outcome @ Outcome::Reject(_)) = ancestry {
        return outcome;
    }
    if let Some(bid) = bid {
        // [REJECT] The bid's parent equals the block's parent.
        if bid.parent_block_root != parent_root {
            return Outcome::Reject(RejectReason::BidParentMismatch);
        }
        if parent_full {
            // [IGNORE] If the parent block is full, the parent payload is
            // valid (MAY queue).
            //
            // Queued, not ignored: the envelope is usually moments away
            // (held for its columns, say), and the chain actor holds such a
            // block until it verifies. Ignored, the block was dropped and
            // came back only when a child named it, a slot or more later; a
            // proposal in between built on the grandparent and was orphaned.
            //
            // Unless the execution client found that payload invalid: then
            // nothing will verify it, and the actor would drop the block
            // after a trip through its mailbox. Still an IGNORE, not the
            // REJECT a vote for an invalid payload gets: the specification
            // ignores a block whose parent payload is unverified, and through
            // fulu one whose parent "passed validation but its execution
            // payload is invalid", and a peer that relayed the block on an
            // optimistically verified envelope did nothing wrong.
            if !fork_choice::is_payload_verified(store, parent_root) {
                if fork_choice::block_payload_status(store, parent_root).is_invalidated() {
                    return Outcome::Ignore(IgnoreReason::ParentPayloadInvalid);
                }
                return Outcome::Queue(QueueReason::ParentPayloadUnverified);
            }
        } else if latest_block_hash(&parent_state) != Some(bid.parent_block_hash) {
            // [REJECT] If the parent is not full, the bid builds on the
            // parent's execution head. `process_slots` leaves
            // `latest_block_hash` alone, so the parent's post-state answers
            // for the advanced one.
            return Outcome::Reject(RejectReason::BidNotOnParentHead);
        }
    }
    if let Err(outcome) = ancestry {
        return outcome;
    }
    // [REJECT] (before gloas) The execution payload's timestamp is the
    // slot's. A gloas block has no payload to time, so has no timestamp here.
    if let Some(timestamp) = block.execution_payload_timestamp()
        && timestamp != compute_timestamp_at_slot(&parent_state, block.slot(), &config)
    {
        return Outcome::Reject(RejectReason::PayloadTimestamp);
    }
    // [REJECT] Proposed by the expected proposer, as the parent's lookahead
    // places the slot, or for a PQ block on a pre-fork parent the parent
    // advanced to the block's epoch. Where the parent's own lookahead places
    // it, `precheck_block` above already compared it. When neither can, the
    // signature has still been checked, so this only queues rather than
    // rejecting.
    let expected = precheck::fixed_proposer(&parent_state, block.slot()).or_else(|| {
        advanced_parent
            .as_deref()
            .and_then(|state| precheck::fixed_proposer(state, block.slot()))
    });
    match expected {
        None => Outcome::Queue(QueueReason::ShufflingUnavailable),
        Some(expected) if expected != block.proposer_index() => {
            Outcome::Reject(RejectReason::WrongProposer)
        }
        Some(_) => Outcome::Accept,
    }
}

/// Checks a PQ block whose parent state predates the PQ fork: the proposer
/// index bound and the XMSS signature, which `precheck_block` cannot judge
/// against the parent's BLS keys. Without this, a forged block for the fork's
/// first slot is forwarded and recorded as seen, and the honest block for that
/// slot is then ignored.
///
/// Returns the parent advanced to the block's epoch, when that state can be
/// had, for the expected-proposer rule: it holds the proposers of the block's
/// epoch, which the parent's own lookahead may end short of.
///
/// # Which key
///
/// The PQ `beacon_block` rule (`specs/_features/pq/p2p-interface.md`) reads
/// the proposer's key from the head state, not from the parent's. Branches
/// that registered different EIP-8483 keys for one validator give the two
/// different verdicts, so the head's is used:
///
/// - A PQ head state is used as it is.
/// - A head state from before the fork holds BLS keys, so it is advanced to
///   the block's epoch, which runs the PQ upgrade. When the head is the
///   parent, that is the advanced parent itself.
///
/// # Fallback
///
/// When no PQ state can be had without a long advance (the head state is not
/// cached, or reaching the block's epoch from it would pass
/// [`MAX_VOTE_STATE_ADVANCE_EPOCHS`]), the block is queued: neither forwarded
/// nor recorded as seen, and its import checks the signature.
fn check_pq_signature_across_fork(
    store: &Store,
    block: &SignedBeaconBlock,
    block_root: Root,
    parent_state: &BeaconState,
    config: &Config,
) -> Result<Option<Arc<BeaconState>>, Outcome> {
    // Only a PQ block on a pre-PQ parent is left unchecked by the parent-state rules.
    if !matches!(block, SignedBeaconBlock::Pq(_)) || matches!(parent_state, BeaconState::Pq(_)) {
        return Ok(None);
    }
    let unavailable = Outcome::Queue(QueueReason::ForkStateUnavailable);
    let block_epoch = compute_epoch_at_slot(block.slot());
    let parent_root = block.parent_root();

    //     parent state (BLS keys) --advance--> block's epoch start (XMSS keys)
    let advanced_parent = bounded_checkpoint_state(store, block_epoch, parent_root);

    let head_root = store.head().ok();
    let head_state = head_root.and_then(|root| store.cached_state(CacheKey::BlockState(root)));
    let signing_state = match head_state {
        Some(state) if matches!(*state, BeaconState::Pq(_)) => Some(state),
        // A pre-fork head state, or none cached: the head advanced to the
        // block's epoch.
        _ => match head_root {
            Some(root) if root == parent_root => advanced_parent.clone(),
            Some(root) => bounded_checkpoint_state(store, block_epoch, root),
            None => None,
        },
    };
    let Some(signing_state) = signing_state.filter(|state| matches!(**state, BeaconState::Pq(_)))
    else {
        return Err(unavailable);
    };

    // [REJECT] The proposer index is a valid validator index.
    if signing_state.validator(block.proposer_index()).is_err() {
        return Err(Outcome::Reject(RejectReason::UnknownProposer));
    }
    // [REJECT] The proposer signature is valid.
    precheck_block(block, block_root, Reference::Recent(&signing_state), config)
        .map_err(|err| Outcome::Reject(err.into()))?;
    Ok(advanced_parent)
}

/// [`cached_checkpoint_state`], refusing to build a state more than
/// [`MAX_VOTE_STATE_ADVANCE_EPOCHS`] past the cached `BlockState(root)`: a
/// peer chooses that gap, and every slot in it would be processed. A state
/// already cached for the checkpoint is used whatever the gap, since nothing
/// is processed to answer with it.
fn bounded_checkpoint_state(store: &Store, epoch: Epoch, root: Root) -> Option<Arc<BeaconState>> {
    if let Some(state) = store.cached_state(CacheKey::CheckpointState { epoch, root }) {
        return Some(state);
    }
    let state = store.cached_state(CacheKey::BlockState(root))?;
    let state_epoch = compute_epoch_at_slot(state.slot());
    if epoch.saturating_sub(state_epoch) > MAX_VOTE_STATE_ADVANCE_EPOCHS {
        return None;
    }
    cached_checkpoint_state(store, epoch, root)
}

/// `state.latest_block_hash`, for a gloas state. `None` for an earlier fork,
/// which has none: its parent counts as full, so no caller asks.
fn latest_block_hash(state: &BeaconState) -> Option<ExecutionBlockHash> {
    match state {
        BeaconState::Gloas(_)
        | BeaconState::Heze(_)
        | BeaconState::Eip8483(_)
        | BeaconState::Pq(_) => state.gloas_family().map(|inner| *inner.latest_block_hash),
        BeaconState::Phase0(_)
        | BeaconState::Altair(_)
        | BeaconState::Bellatrix(_)
        | BeaconState::Capella(_)
        | BeaconState::Deneb(_)
        | BeaconState::Electra(_)
        | BeaconState::Fulu(_) => None,
        BeaconState::Lean(_) => lean_state_unreachable("block::latest_block_hash"),
    }
}

/// `cheap_checks` then `stateful_checks`, the order the p2p actor runs them in.
/// For callers that have no reason to split them, such as the spec vectors.
pub fn validate(
    seen: &SeenBlocks,
    store: &Store,
    block: &SignedBeaconBlock,
    now_ms: u64,
) -> Outcome {
    if let Err(outcome) = cheap_checks(seen, store, block, now_ms) {
        return outcome;
    }
    stateful_checks(store, block, block.message_hash_tree_root())
}

/// `Queue(reason)` for a block whose signature the head state verifies;
/// `Reject` for one it shows is forged; `Ignore(SignatureUnverified)` for one
/// it cannot judge.
///
/// A block that cannot be judged against its parent yet can still be judged
/// on its signature: validator indices never move, so the head state's key for
/// the proposer is the one the block was signed with. Prysm does the same
/// before queueing.
///
/// A block that cannot be judged even that far is dropped, not queued. A
/// queued block goes on to the chain actor, which parks it until its parent
/// imports and then holds it until its custody columns arrive. Mainnet gossip
/// carries altered copies of real blocks (a blob transaction re-encoded after
/// signing, the original signature kept): no peer has columns for such a
/// root, so a queued one sat held until finality evicted it, its columns
/// asked for again every slot. Dropping costs a real block only its gossip
/// delivery; a child's by-root fetch or range sync still brings it in.
///
/// The head state is read only through [`Store::cached_state`], for the
/// reason [`stateful_checks`] gives. A resumed node caches it at startup, so
/// the window before its first import is covered too.
fn queue_if_signed(
    store: &Store,
    block: &SignedBeaconBlock,
    block_root: Root,
    reason: QueueReason,
) -> Outcome {
    let head_state = store
        .head()
        .ok()
        .and_then(|head| store.cached_state(CacheKey::BlockState(head)));
    let Some(head_state) = head_state else {
        return Outcome::Ignore(IgnoreReason::SignatureUnverified);
    };
    match precheck_block(
        block,
        block_root,
        Reference::Recent(&head_state),
        &store.config(),
    ) {
        Ok(()) => Outcome::Queue(reason),
        Err(PrecheckError::BadSignature) => Outcome::Reject(RejectReason::BadSignature),
        // `UnknownProposer`, the only other error a recent state reports: a
        // validator newer than the head state, whose key it does not hold.
        Err(_) => Outcome::Ignore(IgnoreReason::SignatureUnverified),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ethlambda_crypto::lean_xmss;

    use super::*;
    use crate::beacon::bls;
    use crate::beacon::config::Config;
    use crate::beacon::constants::{
        DEPOSIT_CONTRACT_TREE_DEPTH, DOMAIN_BEACON_PROPOSER, LEAF_OFFSET_BEACON_PROPOSER,
        MAXIMUM_GOSSIP_CLOCK_DISPARITY as DISPARITY,
    };
    use crate::beacon::containers::{BeaconState, eip8483, electra, pq};
    use crate::beacon::fork::ForkName;
    use crate::beacon::fork_choice;
    use crate::beacon::gossip::test_support::{
        PastAFork, fulu_parent, seen_blocks, slot_start_ms, store, store_finalized_past_a_fork,
        store_with_config,
    };
    use crate::beacon::gossip::{IgnoreReason, Outcome, RejectReason};
    use crate::beacon::helpers::misc::{
        compute_domain, compute_epoch_at_slot, compute_signing_root, compute_start_slot_at_epoch,
    };
    use crate::beacon::helpers::pq::compute_xmss_leaf_index;
    use crate::beacon::helpers::test_state::{secret_key_for, sign_for, with_validators_at};
    use crate::beacon::preset;
    use crate::beacon::primitives::{BlsSignature, KzgCommitment, Root, Slot, ValidatorIndex};

    fn fulu_block(slot: Slot, proposer: ValidatorIndex, commitments: usize) -> SignedBeaconBlock {
        let mut body = electra::BeaconBlockBody::empty();
        body.blob_kzg_commitments = vec![KzgCommitment::default(); commitments]
            .try_into()
            .expect("within MAX_BLOB_COMMITMENTS_PER_BLOCK");
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: proposer,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body,
            },
            signature: Default::default(),
        })
    }

    /// [`fulu_parent`], repositioned to `slot` rather than the one
    /// `with_validators_at` places it at.
    fn fulu_parent_at(proposer: ValidatorIndex, slot: Slot) -> BeaconState {
        let mut state = fulu_parent(proposer);
        if let BeaconState::Fulu(fulu_state) = &mut state {
            fulu_state.slot = slot;
        }
        state
    }

    /// Signs `block` under `config`'s domain for its own slot's epoch, with
    /// `signer`'s test key, over `state`'s genesis validators root. Mirrors
    /// `column.rs`'s own `signed` helper.
    fn sign_block(
        mut block: SignedBeaconBlock,
        state: &BeaconState,
        config: &Config,
        signer: ValidatorIndex,
    ) -> SignedBeaconBlock {
        let root = block.message_hash_tree_root();
        let fork_version =
            config.fork_version(config.fork_at_epoch(compute_epoch_at_slot(block.slot())));
        let domain = compute_domain(
            DOMAIN_BEACON_PROPOSER,
            fork_version,
            state.genesis_validators_root(),
        );
        let signing_root = compute_signing_root(root, domain);
        let signature =
            secret_key_for(signer as usize).sign(signing_root.as_slice(), bls::DST, &[]);
        let SignedBeaconBlock::Fulu(inner) = &mut block else {
            unreachable!("fulu_block builds a fulu block");
        };
        inner.signature = BlsSignature(signature.to_bytes());
        block
    }

    /// A block one slot after `parent`, under `parent_root`, signed by
    /// `proposer` and carrying the payload timestamp `parent` expects: every
    /// rule [`stateful_checks`] runs passes, save finalized ancestry.
    fn signed_child(
        parent: &BeaconState,
        parent_root: Root,
        proposer: ValidatorIndex,
        config: &Config,
    ) -> SignedBeaconBlock {
        let slot = parent.slot() + 1;
        let SignedBeaconBlock::Fulu(mut inner) = fulu_block(slot, proposer, 0) else {
            unreachable!("fulu_block builds a fulu block");
        };
        inner.message.parent_root = parent_root;
        inner.message.body.execution_payload.timestamp =
            compute_timestamp_at_slot(parent, slot, config);
        sign_block(SignedBeaconBlock::Fulu(inner), parent, config, proposer)
    }

    #[test]
    fn a_gloas_body_is_limited_per_operation_and_carries_no_deposits() {
        let body = gloas::BeaconBlockBody::default();
        assert!(body_operations_within_limits(&(&body).into()));

        let mut with_deposit = body.clone();
        let deposit = crate::beacon::containers::Deposit {
            proof: vec![Root::ZERO; DEPOSIT_CONTRACT_TREE_DEPTH + 1]
                .try_into()
                .expect("a deposit proof has the contract tree's depth plus one roots"),
            data: Default::default(),
        };
        // Past `Deposits`' limit of zero, so built unchecked: decoding
        // refuses it.
        with_deposit.deposits = libssz_types::ProgressiveList::from(vec![deposit]).into();
        assert!(!body_operations_within_limits(&(&with_deposit).into()));

        let mut too_many_exits = body.clone();
        too_many_exits.voluntary_exits =
            libssz_types::ProgressiveList::from(vec![
                Default::default();
                preset::MAX_VOLUNTARY_EXITS + 1
            ])
            .into();
        assert!(!body_operations_within_limits(&(&too_many_exits).into()));
    }

    #[test]
    fn deposit_requests_are_not_limited_by_gossip() {
        let request = crate::beacon::containers::electra::DepositRequest {
            pubkey: Default::default(),
            withdrawal_credentials: Default::default(),
            amount: 0,
            signature: Default::default(),
            index: 0,
        };
        let requests = gloas::ExecutionRequests {
            deposits: vec![request; preset::MAX_DEPOSIT_REQUESTS_PER_PAYLOAD + 1]
                .try_into()
                .expect("progressive lists are unbounded"),
            ..Default::default()
        };
        assert!(execution_requests_within_limits(&(&requests).into()));
    }

    #[test]
    fn gloas_execution_requests_are_limited_per_list() {
        let requests = gloas::ExecutionRequests::default();
        assert!(execution_requests_within_limits(&(&requests).into()));

        let mut too_many = requests;
        too_many.builder_exits = libssz_types::ProgressiveList::from(vec![
            Default::default();
            preset::MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD
                as usize
                + 1
        ])
        .into();
        assert!(!execution_requests_within_limits(&(&too_many).into()));
    }

    #[test]
    fn a_block_within_the_clock_disparity_passes() {
        let store = store(0);
        let now = slot_start_ms(&store, 5) - (DISPARITY - 100);
        assert_eq!(
            cheap_checks(&seen_blocks(), &store, &fulu_block(5, 1, 0), now),
            Ok(())
        );
    }

    #[test]
    fn a_block_beyond_the_clock_disparity_is_ignored() {
        let store = store(0);
        let now = slot_start_ms(&store, 5) - (DISPARITY + 100);
        assert_eq!(
            cheap_checks(&seen_blocks(), &store, &fulu_block(5, 1, 0), now),
            Err(Outcome::Ignore(IgnoreReason::FutureSlot))
        );
    }

    #[test]
    fn too_many_blob_commitments_are_rejected() {
        let store = store(0);
        let max = store.config().max_blobs_per_block(compute_epoch_at_slot(5)) as usize;
        let now = slot_start_ms(&store, 5);
        assert_eq!(
            cheap_checks(&seen_blocks(), &store, &fulu_block(5, 1, max), now),
            Ok(())
        );
        assert_eq!(
            cheap_checks(&seen_blocks(), &store, &fulu_block(5, 1, max + 1), now),
            Err(Outcome::Reject(RejectReason::TooManyBlobs))
        );
    }

    #[test]
    fn a_block_at_or_below_the_finalized_epoch_start_is_ignored() {
        // Finalized at the start of epoch 1: slot 32 itself is no longer new.
        let store = store(32);
        let now = slot_start_ms(&store, 40);
        assert_eq!(
            cheap_checks(&seen_blocks(), &store, &fulu_block(32, 1, 0), now),
            Err(Outcome::Ignore(IgnoreReason::Finalized))
        );
        assert_eq!(
            cheap_checks(&seen_blocks(), &store, &fulu_block(33, 1, 0), now),
            Ok(())
        );
    }

    #[test]
    fn a_second_block_for_a_seen_slot_and_proposer_is_ignored() {
        let store = store(0);
        let now = slot_start_ms(&store, 5);
        let mut seen = seen_blocks();
        seen.record(5, 1, Root::repeat_byte(9));
        assert_eq!(
            cheap_checks(&seen, &store, &fulu_block(5, 1, 0), now),
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
        assert_eq!(
            cheap_checks(&seen, &store, &fulu_block(5, 2, 0), now),
            Ok(())
        );
    }

    #[test]
    fn a_block_whose_parent_was_never_seen_is_dropped_with_no_state_to_check_it() {
        let store = store(0);
        let SignedBeaconBlock::Fulu(mut orphan) = fulu_block(5, 1, 0) else {
            unreachable!("fulu_block builds a fulu block");
        };
        orphan.message.parent_root = Root::repeat_byte(0x11);
        let orphan = SignedBeaconBlock::Fulu(orphan);
        // No head state is cached either, so the signature cannot be judged,
        // and a block that cannot be judged is not queued.
        assert_eq!(
            stateful_checks(&store, &orphan, Root::repeat_byte(5)),
            Outcome::Ignore(IgnoreReason::SignatureUnverified)
        );
    }

    #[test]
    fn an_unknown_parent_by_a_proposer_the_head_state_lacks_is_dropped() {
        let store = store(0);
        let head_state = fulu_parent(3);
        store.cache_state(CacheKey::BlockState(Root::ZERO), Arc::new(head_state));

        let proposer = 1_000;
        let SignedBeaconBlock::Fulu(mut orphan) = fulu_block(5, proposer, 0) else {
            unreachable!("fulu_block builds a fulu block");
        };
        orphan.message.parent_root = Root::repeat_byte(0x11);
        let orphan = SignedBeaconBlock::Fulu(orphan);

        // Neither forged nor verified: the head state holds no key for the
        // proposer to check the signature with.
        assert_eq!(
            stateful_checks(&store, &orphan, orphan.message_hash_tree_root()),
            Outcome::Ignore(IgnoreReason::SignatureUnverified)
        );
    }

    #[test]
    fn an_unknown_parent_with_a_cached_head_state_is_judged_on_its_signature() {
        let store = store(0);
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        // `store()` sets the head to `Root::ZERO`, the same root
        // `queue_if_signed` reads through `Store::head`.
        let head_state = fulu_parent(proposer);
        store.cache_state(
            CacheKey::BlockState(Root::ZERO),
            Arc::new(head_state.clone()),
        );

        let SignedBeaconBlock::Fulu(mut orphan) = fulu_block(5, proposer, 0) else {
            unreachable!("fulu_block builds a fulu block");
        };
        orphan.message.parent_root = Root::repeat_byte(0x11);
        let orphan = SignedBeaconBlock::Fulu(orphan);

        // The default signature verifies against nobody.
        assert_eq!(
            stateful_checks(&store, &orphan, orphan.message_hash_tree_root()),
            Outcome::Reject(RejectReason::BadSignature)
        );

        // The same block, properly signed by the head state's proposer.
        let signed = sign_block(orphan, &head_state, &config, proposer);
        assert_eq!(
            stateful_checks(&store, &signed, signed.message_hash_tree_root()),
            Outcome::Queue(QueueReason::ParentUnknown)
        );
    }

    #[test]
    fn a_slot_past_the_lookahead_is_queued_only_once_verified() {
        let mut store = store(0);
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        let parent = fulu_parent(proposer);
        let parent_root = Root::repeat_byte(0x22);

        // A `BlockHeaders` row and a cached state, plus a `LiveChain` chain
        // back to the finalized root, so the finalized-ancestry walk
        // succeeds and this test reaches the lookahead gate rather than
        // `Queue(ParentNotReady)`.
        store
            .insert_pending_block(parent_root, fulu_block(parent.slot(), proposer, 0))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
        store.insert_live_chain_entry(parent.slot(), parent_root, Root::ZERO);
        store.insert_live_chain_entry(0, Root::ZERO, Root::ZERO);

        let window_start = compute_start_slot_at_epoch(compute_epoch_at_slot(parent.slot()));
        let beyond = window_start + preset::proposer_lookahead_length() as Slot;
        assert_eq!(precheck::fixed_proposer(&parent, beyond), None);

        let SignedBeaconBlock::Fulu(mut inner) = fulu_block(beyond, proposer, 0) else {
            unreachable!("fulu_block builds a fulu block");
        };
        inner.message.parent_root = parent_root;
        // Outside the lookahead window the proposer rule is skipped, but the
        // payload-timestamp rule still runs before it, so it must match.
        inner.message.body.execution_payload.timestamp =
            compute_timestamp_at_slot(&parent, beyond, &config);
        let unsigned = SignedBeaconBlock::Fulu(inner);

        let good = sign_block(unsigned.clone(), &parent, &config, proposer);
        assert_eq!(
            stateful_checks(&store, &good, good.message_hash_tree_root()),
            Outcome::Queue(QueueReason::ShufflingUnavailable)
        );

        // The default (forged) signature is rejected before the lookahead is
        // ever consulted.
        assert_eq!(
            stateful_checks(&store, &unsigned, unsigned.message_hash_tree_root()),
            Outcome::Reject(RejectReason::BadSignature)
        );
    }

    #[test]
    fn a_slot_the_lookahead_cannot_place_still_fails_on_slot_order() {
        // Pins that `precheck_block`'s not-after-parent check runs before the
        // lookahead gate: a slot the lookahead cannot place at all must still
        // surface the spec's REJECT for a slot not after the parent's, rather
        // than `Queue(ShufflingUnavailable)` masking it.
        let mut store = store(0);
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        let parent_slot: Slot = 40;
        let parent = fulu_parent_at(proposer, parent_slot);
        let parent_root = Root::repeat_byte(0x33);

        // Only a `BlockHeaders` row is needed: `precheck_block`'s
        // not-after-parent check returns before the finalized-ancestry walk
        // is ever reached, so no `LiveChain` row is set up for it.
        store
            .insert_pending_block(parent_root, fulu_block(parent_slot, proposer, 0))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));

        let slot: Slot = 31;
        assert!(slot < parent_slot);
        assert_eq!(precheck::fixed_proposer(&parent, slot), None);

        let SignedBeaconBlock::Fulu(mut inner) = fulu_block(slot, proposer, 0) else {
            unreachable!("fulu_block builds a fulu block");
        };
        inner.message.parent_root = parent_root;
        let unsigned = SignedBeaconBlock::Fulu(inner);
        let block = sign_block(unsigned, &parent, &config, proposer);

        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Reject(RejectReason::NotAfterParent)
        );
    }

    #[test]
    fn a_forged_first_pq_block_on_a_pre_fork_parent_is_rejected() {
        // Invariant: gossip judges a PQ block's XMSS signature even when its parent is pre-fork.
        //
        // Fixture state:
        //
        //     parent: gloas state in epoch 1, 64 validators, BLS keys
        //     fork  : EIP-8483 and PQ both at epoch 2
        //     block : PQ block at the first slot of epoch 2, all-zero signature
        //
        // Expected: the parent state advanced through the upgrade rejects the signature.
        let parent = with_validators_at(ForkName::Gloas, 64);
        let fork_epoch = compute_epoch_at_slot(parent.slot()) + 1;
        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Eip8483, fork_epoch)
            .with_fork_epoch(ForkName::Pq, fork_epoch);
        let mut store = store_with_config(0, config);

        // Store the parent block and cache its post-state, as an imported parent would be.
        let parent_root = Root::repeat_byte(0x55);
        store
            .insert_pending_block(parent_root, fulu_block(parent.slot(), 0, 0))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
        // The parent is the head, as a chain's tip is when its child arrives.
        move_head(&mut store, parent_root);

        // The expected proposer of the fork's first slot, so only the signature is wrong.
        let slot = compute_start_slot_at_epoch(fork_epoch);
        let proposer =
            precheck::fixed_proposer(&parent, slot).expect("inside the parent's lookahead");
        // The bid names the real parent, so the block passes every rule but the signature.
        let mut body = pq::BeaconBlockBody::empty();
        body.signed_execution_payload_bid.message.parent_block_root = parent_root;
        let block = SignedBeaconBlock::Pq(Box::new(pq::SignedBeaconBlock {
            message: pq::BeaconBlock {
                slot,
                proposer_index: proposer,
                parent_root,
                state_root: Root::ZERO,
                body,
            },
            signature: Default::default(),
        }));

        // A forged block is rejected rather than accepted and recorded as seen.
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Reject(RejectReason::BadSignature)
        );
    }

    /// Moves `store`'s head to the stored block `head_root`. The anchor is
    /// stored first, since moving the head walks back to it.
    fn move_head(store: &mut Store, head_root: Root) {
        use crate::beacon::gossip::test_support::empty_block;
        use ethlambda_storage::ForkCheckpoints;

        if !store.has_block(&Root::ZERO) {
            store
                .insert_pending_block(Root::ZERO, empty_block(0, Root::ZERO))
                .expect("insert the anchor");
        }
        store
            .update_checkpoints(ForkCheckpoints::head_only(head_root))
            .expect("move the head");
    }

    /// The first-PQ-block tests' fork schedule: gloas from genesis, EIP-8483
    /// at epoch 1 (the parent's), PQ at epoch 2.
    fn pq_fork_config() -> Config {
        Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Eip8483, 1)
            .with_fork_epoch(ForkName::Pq, 2)
    }

    /// An XMSS key from `seed` that covers `slot`'s proposer leaf.
    fn proposer_key(seed: u8, slot: Slot) -> lean_xmss::SecretKey {
        let leaf = compute_xmss_leaf_index(slot, LEAF_OFFSET_BEACON_PROPOSER)
            .expect("a test slot has a proposer leaf");
        let leaf = u32::try_from(leaf).expect("a test slot's leaf fits leanXMSS");
        lean_xmss::range_key(&[seed; 32], leaf, leaf + 1)
    }

    /// An EIP-8483 state in epoch 1 with 64 validators, every one of which
    /// registered an XMSS key with EIP-8483: each of `registrations` the given
    /// key, every other one a key no test signs with. The PQ upgrade gives each
    /// its registered key; one that registered none would exit at the fork.
    fn registered_parent(registrations: &[(ValidatorIndex, &lean_xmss::SecretKey)]) -> BeaconState {
        let mut state = with_validators_at(ForkName::Eip8483, 64);
        let BeaconState::Eip8483(inner) = &mut state else {
            unreachable!("with_validators_at(Eip8483) builds an EIP-8483 state");
        };
        for validator_index in 0..64 {
            let given = registrations
                .iter()
                .find(|(index, _)| *index == validator_index);
            let mut pq_data = [0x5a; 64];
            match given {
                Some((_, secret)) => {
                    pq_data[..32].copy_from_slice(&secret.public_key().to_bytes());
                }
                None => pq_data[..32].fill(validator_index as u8 + 1),
            }
            inner
                .validator_pq_registrations
                .push(eip8483::ValidatorPqRegistration {
                    validator_index,
                    pq_data,
                });
        }
        state.apply_pending_mutations();
        state
    }

    /// `state` advanced to `slot` under `config`, as the gossip rules advance
    /// a parent state.
    fn advanced(state: &BeaconState, slot: Slot, config: &Config) -> BeaconState {
        let mut state = state.clone();
        crate::beacon::stf::process_slots(&mut state, slot, config).expect("advance");
        state
    }

    /// A store under `config` holding `parent` as the post-state of the stored
    /// block `parent_root`, with `LiveChain` rows down to the anchor so the
    /// finalized-ancestry walk finishes, and the head on the parent.
    ///
    /// The parent block is gloas-shaped and its bid revealed a payload no test
    /// block builds on, so every child's parent is EMPTY and needs no envelope.
    fn store_on_parent(config: Config, parent_root: Root, parent: &BeaconState) -> Store {
        let mut store = store_with_config(0, config);
        let revealed = ExecutionBlockHash::repeat_byte(0x77);
        store
            .insert_pending_block(parent_root, gloas_parent(parent.slot(), revealed))
            .expect("insert the parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
        store.insert_live_chain_entry(parent.slot(), parent_root, Root::ZERO);
        store.insert_live_chain_entry(0, Root::ZERO, Root::ZERO);
        move_head(&mut store, parent_root);
        store
    }

    /// A PQ block at `slot` by `proposer` on `parent_root`, its bid on the
    /// parent's EMPTY payload, signed with `secret` at the slot's proposer
    /// leaf under `config`'s fork version for the slot and `state`'s genesis
    /// validators root.
    fn first_pq_block(
        state: &BeaconState,
        config: &Config,
        slot: Slot,
        proposer: ValidatorIndex,
        parent_root: Root,
        secret: &lean_xmss::SecretKey,
    ) -> SignedBeaconBlock {
        use crate::beacon::primitives::{HashTreeRoot as _, XmssSignature};

        let mut body = pq::BeaconBlockBody::empty();
        body.signed_execution_payload_bid.message.parent_block_root = parent_root;
        let message = pq::BeaconBlock {
            slot,
            proposer_index: proposer,
            parent_root,
            state_root: Root::ZERO,
            body,
        };
        let fork_version = config.fork_version(config.fork_at_epoch(compute_epoch_at_slot(slot)));
        let domain = compute_domain(
            DOMAIN_BEACON_PROPOSER,
            fork_version,
            state.genesis_validators_root(),
        );
        let signing_root = compute_signing_root(message.hash_tree_root(), domain);
        let leaf = compute_xmss_leaf_index(slot, LEAF_OFFSET_BEACON_PROPOSER)
            .expect("a test slot has a proposer leaf");
        let signature = secret
            .sign(&signing_root.0, leaf as u32)
            .expect("the key covers the slot's proposer leaf")
            .to_bytes();
        SignedBeaconBlock::Pq(Box::new(pq::SignedBeaconBlock {
            message,
            signature: XmssSignature(signature.try_into().expect("XMSS_SIGNATURE_SIZE bytes")),
        }))
    }

    /// `block` with its state root changed, so its signature covers another
    /// message.
    fn tampered(block: &SignedBeaconBlock) -> SignedBeaconBlock {
        let SignedBeaconBlock::Pq(inner) = block else {
            unreachable!("first_pq_block builds a PQ block");
        };
        let mut inner = inner.clone();
        inner.message.state_root = Root::repeat_byte(0x22);
        SignedBeaconBlock::Pq(inner)
    }

    /// The honest first PQ block of a chain whose parent registered its
    /// proposer's XMSS key with EIP-8483 passes gossip; the same block with a
    /// signature over another message does not.
    #[test]
    fn a_valid_first_pq_block_on_a_registered_pre_fork_parent_is_accepted() {
        let config = pq_fork_config();
        let slot = compute_start_slot_at_epoch(2);
        let proposer = precheck::fixed_proposer(&registered_parent(&[]), slot)
            .expect("inside the parent's lookahead");
        let secret = proposer_key(7, slot);
        let parent = registered_parent(&[(proposer, &secret)]);
        let parent_root = Root::repeat_byte(0x61);
        let store = store_on_parent(config.clone(), parent_root, &parent);

        let block = first_pq_block(&parent, &config, slot, proposer, parent_root, &secret);
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Accept
        );
        let forged = tampered(&block);
        assert_eq!(
            stateful_checks(&store, &forged, forged.message_hash_tree_root()),
            Outcome::Reject(RejectReason::BadSignature)
        );
    }

    /// The PQ `beacon_block` rule reads the proposer's key from the head
    /// state, not from the parent's. Two branches registered different XMSS
    /// keys for the same validator before the fork: the head's branch already
    /// crossed it, and the block builds on the other branch's pre-fork parent.
    /// The head's key is the one that counts.
    #[test]
    fn the_signature_of_a_first_pq_block_is_judged_by_the_head_states_key() {
        let config = pq_fork_config();
        let fork_slot = compute_start_slot_at_epoch(2);
        let slot = fork_slot + 1;
        let proposer = precheck::fixed_proposer(&registered_parent(&[]), slot)
            .expect("inside the parent's lookahead");
        let head_secret = proposer_key(7, slot);
        let parent_secret = proposer_key(8, slot);

        let parent = registered_parent(&[(proposer, &parent_secret)]);
        let parent_root = Root::repeat_byte(0x62);
        let mut store = store_on_parent(config.clone(), parent_root, &parent);

        // The other branch, past the fork: its head state holds the head key.
        let head = advanced(
            &registered_parent(&[(proposer, &head_secret)]),
            fork_slot,
            &config,
        );
        assert!(matches!(head, BeaconState::Pq(_)));
        let head_root = Root::repeat_byte(0x63);
        let revealed = ExecutionBlockHash::repeat_byte(0x78);
        store
            .insert_pending_block(head_root, gloas_parent(fork_slot, revealed))
            .expect("insert the head");
        store.cache_state(CacheKey::BlockState(head_root), Arc::new(head));
        move_head(&mut store, head_root);

        let by_head_key =
            first_pq_block(&parent, &config, slot, proposer, parent_root, &head_secret);
        assert_eq!(
            stateful_checks(&store, &by_head_key, by_head_key.message_hash_tree_root()),
            Outcome::Accept
        );
        let by_parent_key = first_pq_block(
            &parent,
            &config,
            slot,
            proposer,
            parent_root,
            &parent_secret,
        );
        assert_eq!(
            stateful_checks(
                &store,
                &by_parent_key,
                by_parent_key.message_hash_tree_root()
            ),
            Outcome::Reject(RejectReason::BadSignature)
        );
    }

    /// A proposer index past the PQ head state's registry is rejected, as the
    /// rule's bound on the head state asks, even though the parent's branch
    /// holds that validator.
    #[test]
    fn a_first_pq_block_by_a_validator_the_pq_head_lacks_is_rejected() {
        let config = pq_fork_config();
        let fork_slot = compute_start_slot_at_epoch(2);
        let slot = fork_slot + 1;
        let proposer: ValidatorIndex = 63;
        let secret = proposer_key(7, slot);

        // The parent's lookahead names the last of its 64 validators.
        let mut parent = registered_parent(&[(proposer, &secret)]);
        let BeaconState::Eip8483(inner) = &mut parent else {
            unreachable!("registered_parent builds an EIP-8483 state");
        };
        let window_start = compute_start_slot_at_epoch(compute_epoch_at_slot(inner.slot));
        let offset = usize::try_from(slot - window_start).expect("a test offset fits");
        *inner
            .proposer_lookahead
            .get_mut(offset)
            .expect("the slot is inside the parent's lookahead") = proposer;
        let parent_root = Root::repeat_byte(0x64);
        let mut store = store_on_parent(config.clone(), parent_root, &parent);

        // The head's branch, past the fork, holds eight validators.
        let head = with_validators_at(ForkName::Pq, 8);
        let head_root = Root::repeat_byte(0x65);
        let revealed = ExecutionBlockHash::repeat_byte(0x78);
        store
            .insert_pending_block(head_root, gloas_parent(fork_slot, revealed))
            .expect("insert the head");
        store.cache_state(CacheKey::BlockState(head_root), Arc::new(head));
        move_head(&mut store, head_root);

        let block = first_pq_block(&parent, &config, slot, proposer, parent_root, &secret);
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Reject(RejectReason::UnknownProposer)
        );
    }

    /// A first PQ block two epochs past its parent: the parent's lookahead
    /// ends an epoch short of the block's slot, but the parent advanced to the
    /// block's epoch, which the signature check builds anyway, holds the
    /// proposer of that slot. The block is judged against it rather than
    /// queued, and a block by another validator is rejected.
    #[test]
    fn a_first_pq_block_two_epochs_past_its_parent_is_checked_against_the_advanced_parent() {
        let config = pq_fork_config();
        let slot = compute_start_slot_at_epoch(3);
        assert_eq!(
            precheck::fixed_proposer(&registered_parent(&[]), slot),
            None,
            "the parent's own lookahead cannot place the slot"
        );
        let proposer =
            precheck::fixed_proposer(&advanced(&registered_parent(&[]), slot, &config), slot)
                .expect("the advanced parent's lookahead places the slot");
        let other = (proposer + 1) % 64;
        let secret = proposer_key(7, slot);
        // Both register the same key, so only the proposer rule tells them apart.
        let parent = registered_parent(&[(proposer, &secret), (other, &secret)]);
        assert_eq!(
            precheck::fixed_proposer(&advanced(&parent, slot, &config), slot),
            Some(proposer),
            "registered keys do not move the lookahead"
        );
        let parent_root = Root::repeat_byte(0x66);
        let store = store_on_parent(config.clone(), parent_root, &parent);

        let block = first_pq_block(&parent, &config, slot, proposer, parent_root, &secret);
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Accept
        );
        let by_other = first_pq_block(&parent, &config, slot, other, parent_root, &secret);
        assert_eq!(
            stateful_checks(&store, &by_other, by_other.message_hash_tree_root()),
            Outcome::Reject(RejectReason::WrongProposer)
        );
    }

    /// A first PQ block further past its parent than the advance bound, with
    /// no advanced state cached, is queued: not forwarded, and not recorded as
    /// seen (only an `Accept` is), so the honest block for its slot and
    /// proposer still gets through. Nothing is advanced to find that out.
    /// Once that state is cached, the bound no longer applies, since no slot
    /// has to be processed.
    #[test]
    fn a_first_pq_block_past_the_advance_bound_is_queued_until_its_state_is_cached() {
        let config = pq_fork_config();
        let block_epoch = 1 + MAX_VOTE_STATE_ADVANCE_EPOCHS + 1;
        let slot = compute_start_slot_at_epoch(block_epoch);
        let proposer =
            precheck::fixed_proposer(&advanced(&registered_parent(&[]), slot, &config), slot)
                .expect("the advanced parent's lookahead places the slot");
        let secret = proposer_key(7, slot);
        let parent = registered_parent(&[(proposer, &secret)]);
        let advanced_parent = advanced(&parent, slot, &config);
        assert_eq!(
            precheck::fixed_proposer(&advanced_parent, slot),
            Some(proposer),
            "registered keys do not move the lookahead"
        );
        let parent_root = Root::repeat_byte(0x67);
        let store = store_on_parent(config.clone(), parent_root, &parent);
        let block = first_pq_block(&parent, &config, slot, proposer, parent_root, &secret);

        let checkpoint = CacheKey::CheckpointState {
            epoch: block_epoch,
            root: parent_root,
        };
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Queue(QueueReason::ForkStateUnavailable)
        );
        assert!(
            store.cached_state(checkpoint).is_none(),
            "no state past the bound is built"
        );

        store.cache_state(checkpoint, Arc::new(advanced_parent));
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Accept
        );
    }

    #[test]
    fn a_failed_finalized_ancestry_walk_queues_rather_than_rejects() {
        let mut store = store(0);
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        let parent = fulu_parent(proposer);
        let parent_root = Root::repeat_byte(0x44);

        // A `BlockHeaders` row and a cached state for the parent, but no
        // `LiveChain` row for it: the finalized-ancestry walk cannot finish.
        store
            .insert_pending_block(parent_root, fulu_block(parent.slot(), proposer, 0))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));

        // Inside the lookahead window, so `precheck_block` fully verifies the
        // proposer and signature before the ancestry walk is ever reached.
        let slot = parent.slot() + 1;
        let SignedBeaconBlock::Fulu(mut inner) = fulu_block(slot, proposer, 0) else {
            unreachable!("fulu_block builds a fulu block");
        };
        inner.message.parent_root = parent_root;
        let unsigned = SignedBeaconBlock::Fulu(inner);
        let block = sign_block(unsigned, &parent, &config, proposer);

        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Queue(QueueReason::ParentNotReady)
        );
    }

    /// A parent on a fork that split off below the finalized block, once
    /// finality has pruned `LiveChain` below that block's own slot: the walk
    /// from the parent falls off the pruned tree, and that must still be the
    /// specification's REJECT rather than the IGNORE a missing row gets
    /// above the finalized block.
    #[test]
    fn a_block_on_a_fork_from_below_the_finalized_block_is_rejected() {
        let PastAFork {
            store, fork_tip, ..
        } = store_finalized_past_a_fork();
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        let (parent_slot, _) = store.block_entry(&fork_tip).expect("stored parent");
        let parent = fulu_parent_at(proposer, parent_slot);
        store.cache_state(CacheKey::BlockState(fork_tip), Arc::new(parent.clone()));

        let block = signed_child(&parent, fork_tip, proposer, &config);
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Reject(RejectReason::FinalizedNotAncestor)
        );
    }

    /// The late-invalidation case the IGNORE exists for, on a store where
    /// pruning has run too: the parent descends from the finalized block but
    /// `invalidate_subtree` has since deleted its `LiveChain` row, above the
    /// slot pruning reaches.
    #[test]
    fn a_child_of_a_parent_invalidated_above_the_finalized_block_is_queued() {
        let PastAFork {
            mut store,
            descendant,
            ..
        } = store_finalized_past_a_fork();
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        let (parent_slot, _) = store.block_entry(&descendant).expect("stored parent");
        let parent = fulu_parent_at(proposer, parent_slot);
        store.cache_state(CacheKey::BlockState(descendant), Arc::new(parent.clone()));

        let block = signed_child(&parent, descendant, proposer, &config);
        let block_root = block.message_hash_tree_root();
        // With the parent's row in place, the same block passes outright.
        assert_eq!(stateful_checks(&store, &block, block_root), Outcome::Accept);

        assert_eq!(fork_choice::invalidate_subtree(&mut store, descendant), 1);
        assert_eq!(
            stateful_checks(&store, &block, block_root),
            Outcome::Queue(QueueReason::ParentNotReady)
        );
    }

    /// A stored gloas parent at `slot` whose bid revealed `block_hash`: all
    /// that `is_parent_node_full` reads of it.
    fn gloas_parent(slot: Slot, block_hash: ExecutionBlockHash) -> SignedBeaconBlock {
        SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: gloas::BeaconBlockBody {
                    signed_execution_payload_bid: gloas::SignedExecutionPayloadBid {
                        message: gloas::ExecutionPayloadBid {
                            block_hash,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                },
            },
            signature: Default::default(),
        })
    }

    /// A signed gloas block for slot 33, built on the FULL or the EMPTY
    /// payload of a stored slot-32 parent whose post-state is cached but whose
    /// envelope this store has never verified. The parent has no `LiveChain`
    /// row, so the finalized-ancestry walk from it cannot finish.
    fn gloas_child_of_unverified_parent(build_on_full: bool) -> (Store, SignedBeaconBlock) {
        gloas_child_of_unverified_parent_with(build_on_full, |_| {})
    }

    /// [`gloas_child_of_unverified_parent`], with `mutate` applied to the
    /// block before it is signed.
    fn gloas_child_of_unverified_parent_with(
        build_on_full: bool,
        mutate: impl FnOnce(&mut gloas::BeaconBlock),
    ) -> (Store, SignedBeaconBlock) {
        use crate::beacon::gloas_block_production::test_support as production;
        use crate::beacon::primitives::HashTreeRoot;

        let mut store = store_with_config(0, production::config());
        let mut parent_state = production::parent_state();
        parent_state.apply_pending_mutations();
        let state = production::state_to_build_on();
        let produced = production::produce(&state, build_on_full, Vec::new()).expect("produce");
        let parent_root = produced.block.parent_root;
        let revealed = ExecutionBlockHash::repeat_byte(production::PARENT_BLOCK_HASH);
        store
            .insert_pending_block(parent_root, gloas_parent(parent_state.slot(), revealed))
            .expect("insert the parent");
        // Signed under the domain `precheck_block` checks: the configured fork
        // version for the block's epoch over the parent's genesis validators
        // root, which the fixture state's own `fork` field need not match.
        let mut message = produced.block;
        mutate(&mut message);
        let config = store.config();
        let fork_version =
            config.fork_version(config.fork_at_epoch(compute_epoch_at_slot(message.slot)));
        let domain = compute_domain(
            DOMAIN_BEACON_PROPOSER,
            fork_version,
            parent_state.genesis_validators_root(),
        );
        let signing_root = compute_signing_root(message.hash_tree_root(), domain);
        let signature = sign_for(message.proposer_index as usize, signing_root);
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent_state));
        let block = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock { message, signature });
        (store, block)
    }

    /// The specification's IGNORE that MAY queue: the parent's envelope is
    /// usually moments away, and the chain actor holds the block until it
    /// verifies. An `Ignore` dropped it, and a proposal before a child named
    /// it again built on the grandparent.
    ///
    /// The parent's unfinished finalized-ancestry walk does not preempt the
    /// rule: it queues too, but only after the gloas rules have run.
    #[test]
    fn a_gloas_block_on_an_unverified_full_parent_is_queued() {
        let (store, block) = gloas_child_of_unverified_parent(true);
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Queue(QueueReason::ParentPayloadUnverified)
        );
    }

    /// Once the FULL parent's envelope is verified, the rule lets the block
    /// through to the checks after it: here the finalized-ancestry walk,
    /// which queues since the parent was stored without a `LiveChain` row.
    #[test]
    fn a_gloas_block_on_a_verified_full_parent_goes_on_to_the_next_check() {
        use crate::beacon::gloas_block_production::test_support as production;

        let (mut store, block) = gloas_child_of_unverified_parent(true);
        let parent_root = block.parent_root();
        let (parent_slot, _) = store.block_entry(&parent_root).expect("stored parent");
        // Any envelope naming the parent: `is_payload_verified` reads only
        // that its root was recorded.
        let state = production::state_to_build_on();
        let mut envelope = production::produce(&state, true, Vec::new())
            .expect("produce")
            .envelope;
        envelope.beacon_block_root = parent_root;
        let envelope = gloas::SignedExecutionPayloadEnvelope {
            message: envelope,
            signature: Default::default(),
        };
        store.insert_verified_payload(parent_slot, &envelope.into());
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Queue(QueueReason::ParentNotReady)
        );
    }

    /// The rule reads only a FULL parent: one built on the EMPTY branch needs
    /// no envelope, and goes on to the checks after it. Its bid builds on the
    /// parent's execution head, and the finalized-ancestry walk then queues,
    /// since the parent was stored without a `LiveChain` row.
    #[test]
    fn a_gloas_block_on_an_empty_parent_does_not_wait_for_its_envelope() {
        let (store, block) = gloas_child_of_unverified_parent(false);
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Queue(QueueReason::ParentNotReady)
        );
    }

    /// The bid's parent rule does not read the parent's payload, so it runs
    /// before the rule that queues on it: queued, the block would take one of
    /// the places the chain actor holds per parent, and fail only on import
    /// once the envelope verified.
    #[test]
    fn a_gloas_block_whose_bid_names_another_parent_is_rejected_before_it_could_queue() {
        let (store, block) = gloas_child_of_unverified_parent_with(true, |block| {
            block
                .body
                .signed_execution_payload_bid
                .message
                .parent_block_root = Root::repeat_byte(0xab);
        });
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Reject(RejectReason::BidParentMismatch)
        );
    }

    /// The finalized-ancestry rule, for the same reason: a parent whose chain
    /// passes the finalized slot at another block is rejected even while its
    /// payload is unverified.
    #[test]
    fn a_gloas_block_off_the_finalized_chain_is_rejected_before_it_could_queue() {
        let (mut store, block) = gloas_child_of_unverified_parent(true);
        let parent_root = block.parent_root();
        let (parent_slot, _) = store.block_entry(&parent_root).expect("stored parent");
        // The parent descends from a block at the finalized slot that is not
        // the finalized one (`Root::ZERO`, `store_with_config`'s anchor).
        let fork_base = Root::repeat_byte(0xa0);
        store.insert_live_chain_entry(parent_slot, parent_root, fork_base);
        store.insert_live_chain_entry(0, fork_base, Root::ZERO);
        assert_eq!(
            stateful_checks(&store, &block, block.message_hash_tree_root()),
            Outcome::Reject(RejectReason::FinalizedNotAncestor)
        );
    }

    /// A parent payload the execution client found invalid will never be
    /// verified, so the block is not queued for it: the chain actor would
    /// only drop it. Ignored, not rejected, as the specification has it for
    /// a block whose parent's payload is invalid.
    #[test]
    fn a_gloas_block_on_an_invalid_parent_payload_is_ignored_not_queued() {
        use crate::beacon::fork_choice::PayloadStatusEnum;

        for status in [
            PayloadStatusEnum::Invalid,
            PayloadStatusEnum::InvalidBlockHash,
        ] {
            let (mut store, block) = gloas_child_of_unverified_parent(true);
            let parent_root = block.parent_root();
            let (parent_slot, _) = store.block_entry(&parent_root).expect("stored parent");
            store.insert_beacon_block_payload_status(parent_root, parent_slot, status);
            assert_eq!(
                stateful_checks(&store, &block, block.message_hash_tree_root()),
                Outcome::Ignore(IgnoreReason::ParentPayloadInvalid),
                "{status:?}"
            );
        }
    }
}
