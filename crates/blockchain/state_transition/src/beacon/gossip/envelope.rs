//! Gossip validation for the gloas `execution_payload` topic: a builder's
//! `SignedExecutionPayloadEnvelope`, revealing the payload its bid committed to.
//!
//! A heze envelope goes through the same rules: heze modifies none. The limits
//! of the two request lists its wider `ExecutionRequests` adds (EIP-8483) are
//! checked with gloas's request limits; every rule reads the envelope through
//! the fork-tagged
//! [`SignedExecutionPayloadEnvelope`](crate::beacon::containers::SignedExecutionPayloadEnvelope)
//! and its block through accessors both forks' blocks answer.
//!
//! The rules are the specification's `validate_execution_payload_envelope_gossip`
//! (`specs/gloas/p2p-interface.md`, as of consensus-specs v1.7.0-beta.6; #5821,
//! #5770 and #5802 hold the payload to its bid, its block's post-state and its
//! own block hash), split the way [`super::column`]'s are:
//! [`cheap_checks`] reads only the message, the seen cache and the store's
//! finalized checkpoint, so the p2p actor runs it inline; [`stateful_checks`]
//! reads the envelope's block and its post-state and verifies the signature, so
//! it runs on a blocking thread.
//!
//! Deliberate departures from the specification:
//!
//! - A block seen without a post-state is [`Outcome::Queue`] where the
//!   specification rejects it, the same deviation every other topic makes until
//!   a bad-block cache exists. A block never seen is `Queue` too (the
//!   specification's "MAY be queued"), and so is a block whose post-state
//!   exists but is not cached, since the chain actor verifies the signature
//!   itself.
//! - The block-independent limits (withdrawal and request counts, and no
//!   empty transaction) run in [`cheap_checks`], so a message that no block
//!   could make valid is never queued. v1.7.0-beta.6 dropped the two count
//!   rules, whose limits decoding now enforces (consensus-specs #5642); they
//!   stay for an envelope built in memory.
//! - The finalized-slot `IGNORE` runs in [`cheap_checks`], ahead of the block
//!   lookups the specification places before it. Both outcomes are `IGNORE`, so
//!   only the metric label can differ, and an envelope too old to matter is
//!   not parked waiting for its block.

use std::num::NonZeroUsize;

use ethlambda_storage::CacheKey;
use lru::LruCache;

use super::column::judgeable_block_gloas;
use super::{
    IgnoreReason, Outcome, QueueReason, RejectReason, execution_requests_within_limits,
    finalized_start_slot, pq_registration_requests_within_limits,
};
use crate::beacon::config::Config;
use crate::beacon::containers::gloas::BuilderIndex;
use crate::beacon::containers::{
    BeaconState, SignedBeaconBlock, SignedExecutionPayloadEnvelope, gloas,
};
use crate::beacon::execution_block_hash::compute_execution_block_hash;
use crate::beacon::fork_choice::{self, PayloadStatus, Store};
use crate::beacon::lean_boundary::lean_block_unreachable;
use crate::beacon::preset;
use crate::beacon::primitives::Root;
use crate::beacon::stf::bellatrix::compute_timestamp_at_slot;
use crate::beacon::stf::gloas::{
    envelope_execution_requests_list, verify_execution_payload_envelope_signature,
};

/// Gloas p2p config: a lower bound on the gas one transaction uses, which
/// bounds how many transactions a payload of a given gas limit can carry
/// (consensus-specs #5802). Well below the cheapest Glamsterdam transaction
/// (12,000 gas). A network's `config.yaml` names it as `MIN_TRANSACTION_GAS`,
/// and startup refuses one that disagrees with this (`check_constants`).
pub const MIN_TRANSACTION_GAS: u64 = 4096;

/// The first valid envelope per `(block root, builder index)`: the
/// specification's `seen.execution_payload_envelopes`.
///
/// Bounded by capacity rather than pruned on finality, like [`super::SeenBlocks`].
pub struct SeenEnvelopes(LruCache<(Root, BuilderIndex), ()>);

impl SeenEnvelopes {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self(LruCache::new(capacity))
    }

    pub fn contains(&self, block_root: Root, builder_index: BuilderIndex) -> bool {
        self.0.contains(&(block_root, builder_index))
    }

    /// Record the first valid envelope for its key. Returns `false`, changing
    /// nothing, when one is already recorded.
    pub fn record(&mut self, block_root: Root, builder_index: BuilderIndex) -> bool {
        if self.0.contains(&(block_root, builder_index)) {
            return false;
        }
        self.0.put((block_root, builder_index), ());
        true
    }
}

/// The rules that read only the message, the seen cache and the store's
/// finalized checkpoint. The caller records the envelope in `seen` once the
/// whole rule answers [`Outcome::Accept`].
pub fn cheap_checks(
    seen: &SeenEnvelopes,
    store: &Store,
    envelope: &SignedExecutionPayloadEnvelope,
) -> Result<(), Outcome> {
    let payload = envelope.payload();
    // [IGNORE] The node has not seen another valid envelope for this block root
    // from this builder.
    if seen.contains(envelope.beacon_block_root(), envelope.builder_index()) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [IGNORE] The envelope is from a slot greater than or equal to the latest
    // finalized slot. See the module documentation for its position.
    if payload.slot_number < finalized_start_slot(store) {
        return Err(Outcome::Ignore(IgnoreReason::Finalized));
    }
    payload_within_limits(envelope).map_err(Outcome::Reject)
}

/// The rules that read only the envelope.
///
/// [REJECT] The number of withdrawals is within the limit, and [REJECT] the
/// execution request counts are within theirs. Neither depends on the block,
/// so both run before anything can be queued: the lists are progressive, and
/// without this only the gossip size cap would bound what a parked envelope
/// holds. The specification checks them after the block lookups; an envelope
/// invalid under every block is rejected either way.
///
/// [REJECT] The payload contains no empty transactions (consensus-specs
/// #5821). Block-independent too, so it runs here with the limits.
fn payload_within_limits(envelope: &SignedExecutionPayloadEnvelope) -> Result<(), RejectReason> {
    let payload = envelope.payload();
    if payload.withdrawals.len() > preset::max_withdrawals_per_payload() {
        return Err(RejectReason::TooManyWithdrawals);
    }
    if !requests_within_limits(envelope) {
        return Err(RejectReason::OperationLimit);
    }
    if payload.transactions.iter().any(|tx| tx.is_empty()) {
        return Err(RejectReason::EmptyTransaction);
    }
    Ok(())
}

/// `verify_execution_requests_limits` over the envelope's own requests:
/// gloas's four bounds at either fork, and at heze the two registration
/// lists' as well. Redundant with decoding since consensus-specs #5642.
fn requests_within_limits(envelope: &SignedExecutionPayloadEnvelope) -> bool {
    match envelope {
        SignedExecutionPayloadEnvelope::Gloas(envelope) => {
            execution_requests_within_limits(&(&envelope.message.execution_requests).into())
        }
        SignedExecutionPayloadEnvelope::Heze(envelope) => {
            let requests = &envelope.message.execution_requests;
            execution_requests_within_limits(&requests.into())
                && pq_registration_requests_within_limits(requests)
        }
    }
}

/// The gas limit of `block`'s parent payload, as `get_max_payload_gas_limit`
/// reads it: the payload of the closest full ancestor, or `None` when no
/// ancestor in the store is full. A pre-gloas ancestor counts as full (the
/// fulu-to-gloas boundary rule), its payload the one in its own body.
///
/// Reads each block's recorded payload link where `on_block` left one, so
/// which parent is full is known without a decode. A full parent costs one
/// decode (the parent, for a pre-gloas payload) and one envelope read; each
/// empty step before it costs one more, since `Store::block_entry` decodes
/// the whole beacon block to name its parent.
fn parent_payload_gas_limit(
    store: &Store,
    block_root: Root,
    block: &SignedBeaconBlock,
) -> Result<Option<u64>, Outcome> {
    fn internal<E>(_: E) -> Outcome {
        Outcome::Ignore(IgnoreReason::Internal)
    }
    let mut root = block_root;
    let mut parent_root = block.parent_root();
    while store.has_block(&parent_root) {
        let parent_full = match store.payload_link(&root) {
            Some(link) => link.parent_status() == Some(PayloadStatus::Full),
            None => {
                let block = store
                    .get_signed_block(&root)
                    .map_err(internal)?
                    .ok_or(Outcome::Ignore(IgnoreReason::Internal))?;
                fork_choice::is_parent_node_full(store, &block).map_err(internal)?
            }
        };
        if parent_full {
            let parent = store
                .get_signed_block(&parent_root)
                .map_err(internal)?
                .ok_or(Outcome::Ignore(IgnoreReason::Internal))?;
            if let Some(gas_limit) = pre_gloas_payload_gas_limit(&parent) {
                return Ok(Some(gas_limit));
            }
            // A child of a full parent is imported only once the parent's
            // envelope is verified, which stores it.
            let envelope = store
                .get_execution_payload_envelope(&parent_root)
                .map_err(internal)?
                .ok_or(Outcome::Ignore(IgnoreReason::Internal))?;
            return Ok(Some(envelope.payload().gas_limit));
        }
        root = parent_root;
        parent_root = match store.block_entry(&parent_root) {
            Some((_slot, grandparent)) => grandparent,
            None => break,
        };
    }
    Ok(None)
}

/// A pre-gloas block's own payload gas limit; `None` for a gloas block (and
/// for one before bellatrix, which no gloas block descends from unbroken).
fn pre_gloas_payload_gas_limit(block: &SignedBeaconBlock) -> Option<u64> {
    match block {
        SignedBeaconBlock::Bellatrix(b) => Some(b.message.body.execution_payload.gas_limit),
        SignedBeaconBlock::Capella(b) => Some(b.message.body.execution_payload.gas_limit),
        SignedBeaconBlock::Deneb(b) => Some(b.message.body.execution_payload.gas_limit),
        SignedBeaconBlock::Electra(b) | SignedBeaconBlock::Fulu(b) => {
            Some(b.message.body.execution_payload.gas_limit)
        }
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Gloas(_)
        | SignedBeaconBlock::Heze(_) => None,
        SignedBeaconBlock::Lean(_) => {
            lean_block_unreachable("envelope::pre_gloas_payload_gas_limit")
        }
    }
}

/// The spec's `get_max_payload_gas_limit` (consensus-specs #5802): the highest
/// gas limit the EIP-1559 transition rule allows `block`'s payload, from the
/// parent payload's, or the bid's own gas limit when no ancestor is full.
fn get_max_payload_gas_limit(
    store: &Store,
    block_root: Root,
    block: &SignedBeaconBlock,
    bid_gas_limit: u64,
) -> Result<u64, Outcome> {
    Ok(match parent_payload_gas_limit(store, block_root, block)? {
        Some(parent) => parent.saturating_add((parent / 1024).saturating_sub(1)),
        None => bid_gas_limit,
    })
}

/// The rules that need the envelope's block and its post-state, then the
/// signature. Runs on a blocking thread.
///
/// A block that is known and has a post-state, but whose state is not in the
/// cache this reads, is [`Outcome::Queue`] ([`QueueReason::StateNotCached`]),
/// not an ignore. The state is never rebuilt here, since a miss would stall
/// the verdict gossipsub waits on, and a block imported moments ago is
/// exactly when it is missing. The chain actor fully verifies every envelope
/// it receives (bid consistency, the builder's signature against the block's
/// post-state before parking it, then `verify_execution_payload_envelope`),
/// so forwarding it without propagating is safe, whereas dropping it stalls
/// sync: a fetched envelope for a block the actor is holding would be lost
/// until the next per-slot re-ask.
pub fn stateful_checks(store: &Store, envelope: &SignedExecutionPayloadEnvelope) -> Outcome {
    let payload = envelope.payload();
    let block_root = envelope.beacon_block_root();
    // [IGNORE] The envelope's block has been seen (MAY queue), and [REJECT] it
    // passes validation: see the module documentation for the latter.
    let block = match judgeable_block_gloas(store, &block_root) {
        Ok(block) => block,
        Err(outcome) => return outcome,
    };
    // A block of a fork before gloas carries no bid, so no envelope is valid
    // for it.
    let Some(bid) = block.execution_payload_bid() else {
        return Outcome::Reject(RejectReason::BlockNotGloas);
    };
    if let Err(outcome) = block_rules(store, &block, bid, envelope) {
        return outcome;
    }
    // The rest reads the block's cached post-state, never rebuilt: a miss
    // would stall the verdict gossipsub waits on.
    let Some(state) = store.cached_state(CacheKey::BlockState(block_root)) else {
        return Outcome::Queue(QueueReason::StateNotCached);
    };
    if let Err(outcome) = post_state_rules(&store.config(), &block, &state, payload) {
        return outcome;
    }
    // [REJECT] The block hash is the hash of the header the payload describes
    // (#5770).
    let computed = compute_execution_block_hash(
        payload,
        envelope.parent_beacon_block_root(),
        &envelope_execution_requests_list(envelope),
    );
    if payload.block_hash != computed {
        return Outcome::Reject(RejectReason::BlockHashIncorrect);
    }
    // [REJECT] The envelope signature is valid.
    // An error (a builder the state has no entry for) is a signature that
    // cannot be valid.
    if !matches!(
        verify_execution_payload_envelope_signature(&state, envelope),
        Ok(true)
    ) {
        return Outcome::Reject(RejectReason::BadSignature);
    }
    Outcome::Accept
}

/// The rules that hold an envelope to its block, `block` (the block at the
/// envelope's `beacon_block_root`), whose bid is `bid`, in the
/// specification's order: from the slot to the transaction count. A gloas or
/// heze block, with its own fork's envelope.
fn block_rules(
    store: &Store,
    block: &SignedBeaconBlock,
    bid: &gloas::ExecutionPayloadBid,
    envelope: &SignedExecutionPayloadEnvelope,
) -> Result<(), Outcome> {
    let payload = envelope.payload();
    let reject = |reason| Err(Outcome::Reject(reason));
    // The envelope is its block's fork's container: the topic it came on
    // names the fork it was decoded as, and the block's slot names the
    // block's. They differ only for an envelope sent on the other fork's
    // digest, whose requests could not hash to the bid's commitment anyway
    // (the two containers have different roots even when empty).
    if envelope.fork() != block.fork_name() {
        return reject(RejectReason::ExecutionRequestsRootMismatch);
    }
    // [REJECT] The block's slot matches the payload's slot number.
    if block.slot() != payload.slot_number {
        return reject(RejectReason::SlotMismatch);
    }
    // [REJECT] The envelope's parent beacon block root is the block's parent
    // root (#5821).
    if envelope.parent_beacon_block_root() != block.parent_root() {
        return reject(RejectReason::ParentBeaconBlockRootMismatch);
    }
    // [REJECT] The envelope is from the builder committed to by the bid.
    if envelope.builder_index() != bid.builder_index {
        return reject(RejectReason::BuilderIndexMismatch);
    }
    // [REJECT] The payload's previous randao is the bid's (#5821).
    if payload.prev_randao != bid.prev_randao {
        return reject(RejectReason::PrevRandao);
    }
    // [REJECT] The payload's gas limit is the bid's (#5821).
    if payload.gas_limit != bid.gas_limit {
        return reject(RejectReason::GasLimitMismatch);
    }
    // [REJECT] The payload's block hash matches the bid's block hash.
    if payload.block_hash != bid.block_hash {
        return reject(RejectReason::BlockHashMismatch);
    }
    // [REJECT] The execution requests root matches the bid's.
    if envelope.execution_requests_root() != bid.execution_requests_root {
        return reject(RejectReason::ExecutionRequestsRootMismatch);
    }
    // The request-count and withdrawal-count limits ran in `cheap_checks`.
    // [REJECT] The transaction count is within what the parent payload's gas
    // limit allows (#5802).
    let block_root = envelope.beacon_block_root();
    let max_gas_limit = get_max_payload_gas_limit(store, block_root, block, bid.gas_limit)?;
    if payload.transactions.len() as u64 > max_gas_limit / MIN_TRANSACTION_GAS {
        return reject(RejectReason::TooManyTransactions);
    }
    Ok(())
}

/// The rules that hold an envelope's payload to its block's post-state,
/// `state`.
fn post_state_rules(
    config: &Config,
    block: &SignedBeaconBlock,
    state: &BeaconState,
    payload: &gloas::ExecutionPayload,
) -> Result<(), Outcome> {
    let Some(inner) = state.gloas_family() else {
        // A gloas or heze block's post-state is in the gloas family.
        return Err(Outcome::Ignore(IgnoreReason::Internal));
    };
    // [REJECT] The payload builds on the execution head of the block's
    // post-state (#5821).
    if payload.parent_hash != *inner.latest_block_hash {
        return Err(Outcome::Reject(RejectReason::ParentHashMismatch));
    }
    // [REJECT] The payload's timestamp is the block slot's (#5821).
    if payload.timestamp != compute_timestamp_at_slot(state, block.slot(), config) {
        return Err(Outcome::Reject(RejectReason::PayloadTimestamp));
    }
    // The empty-transaction rule ran in `cheap_checks`.
    // [REJECT] The withdrawals are the ones the post-state expects (#5821).
    // Equal lists are exactly the ones with equal roots.
    if payload.withdrawals != *inner.payload_expected_withdrawals {
        return Err(Outcome::Reject(RejectReason::WithdrawalsMismatch));
    }
    Ok(())
}

/// The rules of [`validate`] a node checks before it publishes an envelope it
/// was handed rather than one gossip brought, for the envelope's block,
/// `block`, whose post-state the caller holds, `post_state`. A node that
/// broadcasts an envelope its peers reject is penalized by them, whoever
/// built it.
///
/// Every rule but three, in [`validate`]'s order: not the seen cache (a
/// publisher sending its own envelope again is no peer's duplicate), and not
/// the block hash's computation or the signature, which the publisher runs
/// itself, the signature ahead of the hash. No state cache is read: the
/// caller has loaded the post-state, waiting for a block it does not hold
/// yet rather than queueing the envelope. A block of a fork before gloas
/// carries no bid, so no envelope is valid for it.
pub fn publication_checks(
    store: &Store,
    block: &SignedBeaconBlock,
    post_state: &BeaconState,
    envelope: &SignedExecutionPayloadEnvelope,
) -> Result<(), Outcome> {
    // [IGNORE] The envelope is from a slot greater than or equal to the latest
    // finalized slot.
    if envelope.payload().slot_number < finalized_start_slot(store) {
        return Err(Outcome::Ignore(IgnoreReason::Finalized));
    }
    payload_within_limits(envelope).map_err(Outcome::Reject)?;
    let Some(bid) = block.execution_payload_bid() else {
        return Err(Outcome::Reject(RejectReason::BlockNotGloas));
    };
    block_rules(store, block, bid, envelope)?;
    post_state_rules(&store.config(), block, post_state, envelope.payload())
}

/// [`cheap_checks`] then [`stateful_checks`], for callers with no reason to
/// split them, such as the spec vectors: the specification's
/// `validate_execution_payload_envelope_gossip`. The caller records the
/// envelope in `seen` on [`Outcome::Accept`].
pub fn validate(
    seen: &SeenEnvelopes,
    store: &Store,
    envelope: &SignedExecutionPayloadEnvelope,
) -> Outcome {
    if let Err(outcome) = cheap_checks(seen, store, envelope) {
        return outcome;
    }
    stateful_checks(store, envelope)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::beacon::containers::{electra, gloas};
    use crate::beacon::gossip::test_support::{fulu_parent, seen_envelopes, store};
    use crate::beacon::primitives::Slot;

    /// A fulu block at `slot`: a block of the wrong fork for either topic.
    fn fulu_block(slot: Slot) -> SignedBeaconBlock {
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        })
    }

    const BLOCK_ROOT: Root = Root::repeat_byte(7);

    fn withdrawal() -> crate::beacon::containers::capella::Withdrawal {
        crate::beacon::containers::capella::Withdrawal {
            index: 0,
            validator_index: 0,
            address: Default::default(),
            amount: 0,
        }
    }

    /// [`gloas_envelope`], as the fork-tagged type the rules take.
    fn envelope(slot: Slot, withdrawals: usize) -> SignedExecutionPayloadEnvelope {
        gloas_envelope(slot, withdrawals).into()
    }

    /// An envelope naming `BLOCK_ROOT`, with `withdrawals` withdrawals in its
    /// payload. Nothing else in it is meant to be valid.
    fn gloas_envelope(slot: Slot, withdrawals: usize) -> gloas::SignedExecutionPayloadEnvelope {
        let payload = gloas::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .expect("an exact-length bloom"),
            prev_randao: Default::default(),
            block_number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Default::default(),
            block_hash: Default::default(),
            transactions: Default::default(),
            // Unchecked, so a test can build one past the limit.
            withdrawals: libssz_types::ProgressiveList::from(vec![withdrawal(); withdrawals])
                .into(),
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
                beacon_block_root: BLOCK_ROOT,
                parent_beacon_block_root: Root::ZERO,
            },
            signature: Default::default(),
        }
    }

    #[test]
    fn too_many_withdrawals_are_rejected_before_any_block_lookup() {
        let store = store(0);
        let envelope = envelope(5, preset::max_withdrawals_per_payload() + 1);
        assert_eq!(
            cheap_checks(&seen_envelopes(), &store, &envelope),
            Err(Outcome::Reject(RejectReason::TooManyWithdrawals))
        );
        // The block is unknown, which would queue a well-formed envelope.
        assert_eq!(
            validate(&seen_envelopes(), &store, &envelope),
            Outcome::Reject(RejectReason::TooManyWithdrawals)
        );
    }

    #[test]
    fn too_many_requests_are_rejected_before_any_block_lookup() {
        let store = store(0);
        let mut envelope = gloas_envelope(5, 0);
        envelope.message.execution_requests.builder_exits =
            libssz_types::ProgressiveList::from(vec![
                Default::default();
                preset::MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD
                    as usize
                    + 1
            ])
            .into();
        assert_eq!(
            validate(&seen_envelopes(), &store, &envelope.into()),
            Outcome::Reject(RejectReason::OperationLimit)
        );
    }

    #[test]
    fn an_envelope_within_the_limits_for_an_unseen_block_is_queued() {
        let store = store(0);
        let envelope = envelope(5, preset::max_withdrawals_per_payload());
        assert_eq!(
            validate(&seen_envelopes(), &store, &envelope),
            Outcome::Queue(QueueReason::BlockUnknown)
        );
    }

    #[test]
    fn an_envelope_whose_block_has_no_post_state_is_queued_not_rejected() {
        let mut store = store(0);
        store
            .insert_pending_block(BLOCK_ROOT, fulu_block(5))
            .expect("insert pending block");
        assert_eq!(
            validate(&seen_envelopes(), &store, &envelope(5, 0)),
            Outcome::Queue(QueueReason::BlockNotReady)
        );
    }

    /// A known gloas block with a post-state on disk, but with that state
    /// evicted from the cache the checks read, must be forwarded (queued), not
    /// dropped: the observed stall was a fetched envelope lost this way.
    #[test]
    fn an_envelope_whose_block_state_is_not_cached_is_queued_not_ignored() {
        let envelope = envelope(5, 0);
        let mut block = gloas::SignedBeaconBlock::default();
        block.message.slot = 5;
        block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .execution_requests_root = envelope.execution_requests_root();
        let mut store = store(0);
        store
            .insert_pending_block(BLOCK_ROOT, SignedBeaconBlock::Gloas(block))
            .expect("insert the block");
        // The block's post-state names the block in its header, and the store
        // keys a state's row by that header's slot: a state for the slot-5
        // block must say slot 5 there, or a read after the writer flushes it
        // looks under another key.
        let mut state = fulu_parent(3);
        if let crate::beacon::containers::BeaconState::Fulu(inner) = &mut state {
            inner.latest_block_header.slot = 5;
        }
        store
            .insert_state(BLOCK_ROOT, state.clone())
            .expect("insert the state");
        // Churn the cache past its capacity with other keys until the block's
        // state is evicted; the pending-state buffer still answers `has_state`.
        let filler = Arc::new(state);
        for epoch in 0..1024 {
            store.cache_state(
                CacheKey::CheckpointState {
                    epoch,
                    root: Root::ZERO,
                },
                filler.clone(),
            );
        }
        assert!(
            store
                .cached_state(CacheKey::BlockState(BLOCK_ROOT))
                .is_none()
        );
        assert_eq!(
            validate(&seen_envelopes(), &store, &envelope),
            Outcome::Queue(QueueReason::StateNotCached)
        );
    }

    #[test]
    fn an_envelope_naming_a_non_gloas_block_is_rejected() {
        let mut store = store(0);
        store
            .insert_pending_block(BLOCK_ROOT, fulu_block(5))
            .expect("insert the block");
        store
            .insert_state(BLOCK_ROOT, fulu_parent(3))
            .expect("insert the state");
        assert_eq!(
            validate(&seen_envelopes(), &store, &envelope(5, 0)),
            Outcome::Reject(RejectReason::BlockNotGloas)
        );
    }

    #[test]
    fn an_envelope_key_records_once_per_root_and_builder() {
        let mut seen = SeenEnvelopes::new(NonZeroUsize::new(4).expect("non-zero"));
        let root = Root::repeat_byte(1);
        assert!(!seen.contains(root, 7));
        assert!(seen.record(root, 7));
        assert!(seen.contains(root, 7));
        assert!(!seen.record(root, 7));
        assert!(seen.record(root, 8));
        assert!(seen.record(Root::repeat_byte(2), 7));
    }

    #[test]
    fn the_seen_envelopes_forget_their_oldest_entry_past_capacity() {
        let mut seen = SeenEnvelopes::new(NonZeroUsize::new(1).expect("non-zero"));
        seen.record(Root::repeat_byte(1), 0);
        seen.record(Root::repeat_byte(2), 0);
        assert!(!seen.contains(Root::repeat_byte(1), 0));
    }
}
