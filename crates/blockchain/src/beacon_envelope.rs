//! The chain actor's import path for gloas execution payload envelopes.
//!
//! A gloas block carries only the builder's bid; the payload arrives apart from
//! it, in a `SignedExecutionPayloadEnvelope`, and fork choice weighs a FULL and
//! an EMPTY node per block. Three things can make the order of arrival wrong,
//! and each has a bounded queue here:
//!
//! ```text
//! envelope ─► block imported (has post-state)? ─no─► block stored? ─yes (bid-checked)─► awaiting_import[root]
//!               │yes                                      │no
//!               │                                         └─► awaiting_block[root]
//!               ▼
//!           bid has commitments and a sampled column missing? ─yes─► awaiting_columns[root] (seen)
//!               │no
//!               ▼
//!           advance clock; consensus checks (seen) ─► execution client ─► record payload status
//!               ─► redrive blocks_awaiting_parent_payload[root] ─► recompute head
//!
//! gloas block ─► parent FULL and its payload not verified ─yes─► blocks_awaiting_parent_payload[parent]
//! ```
//!
//! Data availability moves here from the block: a gloas block's commitments are
//! in its bid, and the columns they commit to gate the envelope that reveals the
//! payload, not the block's own import.
//!
//! # Driving the queues
//!
//! Nothing here awaits inside the import path. A block import, a stored column
//! or a tick only pushes the root whose envelope may now be ready onto
//! [`EnvelopeQueues::work`]; the handler that ran it then calls
//! [`BlockChainServer::settle_envelopes`], which drains that list. That keeps
//! the cycle envelope, block import, envelope from being a recursion between
//! async functions.
//!
//! # What bounds this
//!
//! An envelope for a block this node has never seen cannot be judged, so
//! nobody has vouched for it: at most [`MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT`]
//! are kept for the slot they arrived in, and a few per root. An envelope for a
//! block that is stored but not imported (pending on its parent, or held for
//! columns or a parent's payload) is checked against that block's bid instead,
//! and held in `awaiting_import` outside that cap, bounded by the stored blocks
//! it names. Range catch-up depends on it: a batch's envelopes arrive when all
//! but its first block are in that state. Blocks held for a parent's payload
//! are capped per parent by [`MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD`]. Every queue
//! is swept at finality by
//! [`BlockChainServer::evict_envelope_queues_at_or_below_finality`], and
//! `awaiting_import` also when its block is discarded.

use std::collections::{HashMap, VecDeque};

use ethlambda_engine::EngineError;
use ethlambda_engine::types::PayloadStatusValue;
use ethlambda_network_api::{EnvelopeColumns, FetchRequest};
use ethlambda_state_transition::beacon::execution_block_hash::compute_execution_block_hash;
use ethlambda_state_transition::beacon::fork_choice::{
    self, PayloadStatus, PayloadStatusEnum, PayloadValidity,
};
use ethlambda_state_transition::beacon::gossip::envelope as gossip_envelope;
use ethlambda_state_transition::beacon::gossip::{Outcome, RejectReason};
use ethlambda_state_transition::beacon::stf::ExecutionEngine;
use ethlambda_state_transition::beacon::stf::gloas as stf_gloas;
use ethlambda_telemetry::pq_events::cl;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::containers::{
    SignedBeaconBlock, SignedExecutionPayloadEnvelope, gloas,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::primitives::KzgCommitment;
use ethlambda_types::primitives::H256;
use tracing::{debug, error, info, trace, warn};

use crate::beacon_reconstruction::missing_from;
use crate::import_timing::ImportTimings;
use crate::{BlockChainServer, metrics};
use crate::{beacon_blobs, beacon_engine};

/// How many envelopes for blocks this node has not imported may be held for one
/// slot.
///
/// A slot has one canonical block, and a short fork or an equivocating
/// proposer adds a few more. The envelope names its block by an unverified
/// root, so past this cap the extra roots at a slot are ones nobody can vouch
/// for.
pub(crate) const MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT: usize = 4;

/// How many distinct envelopes may be held for one block root this node has not
/// imported.
///
/// Nobody has checked these against a bid yet, so a forged envelope for a real
/// root must not be able to evict the honest one: the root keeps a few, and
/// when the block imports each is tried until one verifies.
pub(crate) const MAX_ENVELOPES_PER_UNMATCHED_ROOT: usize = 3;

/// How many envelopes one by-range envelope answer can carry, mirroring p2p's
/// `MAX_REQUEST_PAYLOADS` (this crate does not depend on p2p).
const SYNC_BATCH_ENVELOPES: usize = 128;

/// How many sync batches of envelopes `awaiting_import` may hold.
const SYNC_BATCHES_AWAITING_IMPORT: usize = 4;

/// The most envelopes held for stored, unimported blocks, across all roots.
///
/// The per-root cap bounds one block, and finality bounds the stored blocks,
/// but p2p's fetch lead over import is unbounded across sessions: with the
/// actor stalled (a missing envelope, the engine down) range sync keeps
/// delivering while nothing finalizes to sweep the queue. A few batches is the
/// working set catch-up needs, since the envelopes of one batch arrive before
/// the next is released. Past it the envelopes nearest the import frontier
/// (lowest slots) are kept and the highest dropped: those are the furthest
/// from import, and are asked for again by root once their child is held.
pub(crate) const MAX_ENVELOPES_AWAITING_IMPORT: usize =
    SYNC_BATCH_ENVELOPES * SYNC_BATCHES_AWAITING_IMPORT;

/// How many slots an envelope for a block this node has not imported is kept.
///
/// A builder reveals its payload after the block it bid in, so the block
/// should reach this node within the slot or the next; an envelope still
/// unmatched after that is for a block that is not coming, or one the fetch
/// path (`FetchRequest::needs_envelope`) recovers later. Bounds the queue by
/// time where the per-slot and per-root caps bound it by count, so the total
/// stays finite while the chain does not finalize.
pub(crate) const ENVELOPE_AWAITING_BLOCK_TTL_SLOTS: u64 = 2;

/// How many blocks may wait on one parent's payload.
///
/// The children of a block that all name it as a FULL parent: one per slot the
/// chain skipped past it. Equivocations do not count against it: one block
/// per slot and proposer is held, so a proposer signing several cannot crowd
/// out another proposer's child (see [`HeldChild`]).
pub(crate) const MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD: usize = 4;

/// A block held for its parent's payload, as
/// [`EnvelopeQueues::blocks_awaiting_parent_payload`] records it.
///
/// The proposer is kept beside the slot so a second block for the same
/// parent, slot and proposer is refused rather than held. Gossip only records
/// a `(slot, proposer)` as seen on `Accept`, and such a block is `Queue`d, so
/// without this a proposer signing four blocks on an unverified FULL parent
/// would fill [`MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD`], and every other child of
/// that parent would be dropped until its envelope verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldChild {
    pub(crate) slot: u64,
    pub(crate) proposer_index: u64,
}

/// How many envelope roots the execution client refused for their own
/// contents are remembered.
///
/// Enough to cover the copies one slot can bring; an older one asked about
/// again costs one engine call and is refused again.
pub(crate) const MAX_REJECTED_ENVELOPES: usize = 64;

/// An envelope the actor is holding until it can be verified.
pub(crate) struct HeldEnvelope {
    envelope: SignedExecutionPayloadEnvelope,
    /// The envelope's own root, which tells a re-delivery from a different
    /// envelope for the same block.
    envelope_root: H256,
    /// The slot the hold is evicted by: the slot the envelope arrived in while
    /// its block is unknown (the envelope names no slot), the block's own once
    /// it is.
    slot: u64,
    /// Unix milliseconds the envelope reached this node, which the store clock
    /// is advanced to before verifying so the timeliness deadlines are judged
    /// at arrival rather than at redrive, and which it is recorded as seen at
    /// ([`BlockChainServer::record_envelope_seen`]).
    event_ms: u64,
    /// The `cl` measurement profile's token naming the gossip processing
    /// attempt (or this node's own publication) that delivered it.
    cl: Option<cl::Correlation>,
    /// Its data was found available and reported so: asking the execution
    /// client again is no second decision over the same stored columns.
    availability_reported: bool,
    /// Whether this node published the envelope's columns itself and is
    /// handing them over too, so a hold need not ask anyone for them.
    columns: EnvelopeColumns,
}

/// What checking an envelope's builder signature came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvelopeSignature {
    Valid,
    /// It does not verify, or its builder is one the state does not know.
    Invalid,
    /// The state it is checked against is not stored.
    StateMissing,
    /// Reading that state failed.
    StateUnreadable,
}

impl HeldEnvelope {
    /// `envelope` is either fork's container, or the fork-tagged type.
    pub(crate) fn new(
        envelope: impl Into<SignedExecutionPayloadEnvelope>,
        slot: u64,
        event_ms: u64,
    ) -> Self {
        let envelope = envelope.into();
        Self {
            envelope_root: envelope.signed_root(),
            envelope,
            slot,
            event_ms,
            cl: None,
            availability_reported: false,
            columns: EnvelopeColumns::NotHeld,
        }
    }

    /// Report that every sampled column is stored, the first time it is found.
    fn report_available(&mut self) {
        if !std::mem::replace(&mut self.availability_reported, true) {
            self.report_stage(cl::Stage::DataAvailability, cl::StageOutcome::Success);
        }
    }

    /// Report one native stage of this envelope (`--telemetry-events=cl`).
    fn report_stage(&self, stage: cl::Stage, outcome: cl::StageOutcome) {
        if !cl::is_enabled() {
            return;
        }
        let payload = self.envelope.payload();
        let object = cl::Object::Envelope {
            slot: payload.slot_number,
            beacon_block_root: self.envelope.beacon_block_root().0,
            builder_index: self.envelope.builder_index(),
            execution_block_hash: payload.block_hash.0,
            signed_envelope_root: Some(self.envelope_root.0),
        };
        cl::stage(&object, self.cl, stage, outcome);
    }
}

/// The raw `newPayload` answer as the `execution` stage reports it, before
/// [`beacon_engine::verdict`] collapses it. `None` for an envelope the
/// request was never built for (it does not match its block).
fn execution_stage(
    asked: &Result<ethlambda_engine::types::PayloadStatusV1, EngineError>,
) -> Option<cl::StageOutcome> {
    Some(match asked {
        Ok(raw) => match raw.status {
            PayloadStatusValue::Valid => cl::StageOutcome::Valid,
            PayloadStatusValue::InvalidBlockHash => cl::StageOutcome::InvalidBlockHash,
            PayloadStatusValue::Invalid => cl::StageOutcome::Invalid,
            PayloadStatusValue::Syncing => cl::StageOutcome::Syncing,
            PayloadStatusValue::Accepted => cl::StageOutcome::Accepted,
        },
        Err(EngineError::EnvelopeMismatch(_)) => return None,
        Err(EngineError::Timeout(_)) => cl::StageOutcome::Timeout,
        Err(_) => cl::StageOutcome::RpcError,
    })
}

/// The three queues, and the list of roots whose envelope may have become
/// ready.
#[derive(Default)]
pub(crate) struct EnvelopeQueues {
    /// Envelopes whose block has no post-state yet, by the block's root, up to
    /// [`MAX_ENVELOPES_PER_UNMATCHED_ROOT`] distinct ones each.
    pub(crate) awaiting_block: HashMap<H256, Vec<HeldEnvelope>>,
    /// Envelopes for blocks that are stored but not imported (pending on a
    /// missing parent, held for columns or for their parent's payload), by the
    /// block's root. Each was checked against the stored block's bid, which
    /// commits to the whole payload, so they sit outside the per-arrival-slot
    /// cap and are bounded by the stored blocks instead. Up to
    /// [`MAX_ENVELOPES_PER_UNMATCHED_ROOT`] each, since the signature is not
    /// checked until the block imports and a forged copy must not shut the
    /// honest one out.
    pub(crate) awaiting_import: HashMap<H256, Vec<HeldEnvelope>>,
    /// Envelopes whose bid has commitments and whose sampled columns are not
    /// all stored, by the block's root.
    pub(crate) awaiting_columns: HashMap<H256, HeldEnvelope>,
    /// Consensus-valid envelopes the execution client gave no answer for, by
    /// the block's root, asked again once a slot.
    pub(crate) awaiting_engine: HashMap<H256, HeldEnvelope>,
    /// Roots of envelopes the execution client refused for their own contents
    /// (`INVALID_BLOCK_HASH`), newest last and bounded by
    /// [`MAX_REJECTED_ENVELOPES`], so a copy that arrives again is not asked
    /// about again.
    rejected: VecDeque<H256>,
    /// Set when an engine verdict changed what fork choice sees without a
    /// payload being verified, so the head is recomputed.
    pub(crate) head_dirty: bool,
    /// Blocks whose parent is FULL with a payload not yet verified, by the
    /// parent's root, each with its own slot and proposer. The block's bytes
    /// are in `Table::BlockHeaders`/`BlockBodies` as for any other held block.
    pub(crate) blocks_awaiting_parent_payload: HashMap<H256, HashMap<H256, HeldChild>>,
    /// Roots to look at in [`BlockChainServer::settle_envelopes`].
    pub(crate) work: VecDeque<H256>,
    /// Roots whose envelope was verified since the last settle, whose waiting
    /// children [`BlockChainServer::settle_envelopes`] then releases.
    pub(crate) verified: VecDeque<H256>,
}

impl EnvelopeQueues {
    /// Whether `block_root` is a block held for its parent's payload.
    pub(crate) fn is_block_held(&self, block_root: &H256) -> bool {
        self.blocks_awaiting_parent_payload
            .values()
            .any(|children| children.contains_key(block_root))
    }

    /// Whether the execution client already refused the envelope with this
    /// root.
    fn is_rejected(&self, envelope_root: &H256) -> bool {
        self.rejected.contains(envelope_root)
    }

    fn reject(&mut self, envelope_root: H256) {
        if self.rejected.len() >= MAX_REJECTED_ENVELOPES {
            self.rejected.pop_front();
        }
        self.rejected.push_back(envelope_root);
    }

    /// Drop envelopes from `awaiting_import`, highest slot first, until it
    /// holds at most [`MAX_ENVELOPES_AWAITING_IMPORT`].
    fn trim_awaiting_import(&mut self) {
        let mut total: usize = self.awaiting_import.values().map(Vec::len).sum();
        while total > MAX_ENVELOPES_AWAITING_IMPORT {
            let Some(furthest) = self
                .awaiting_import
                .iter()
                .filter_map(|(root, held)| held.iter().map(|h| h.slot).max().map(|s| (s, *root)))
                .max()
                .map(|(_, root)| root)
            else {
                return;
            };
            if let Some(held) = self.awaiting_import.get_mut(&furthest) {
                held.pop();
                total -= 1;
                if held.is_empty() {
                    self.awaiting_import.remove(&furthest);
                }
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.awaiting_block.is_empty()
            && self.awaiting_import.is_empty()
            && self.awaiting_columns.is_empty()
            && self.awaiting_engine.is_empty()
            && self.blocks_awaiting_parent_payload.is_empty()
    }

    fn held_blocks(&self) -> usize {
        self.blocks_awaiting_parent_payload
            .values()
            .map(HashMap::len)
            .sum()
    }
}

/// The sampled columns an envelope still needs, or `None` if nothing is
/// outstanding.
///
/// A bid without commitments has no columns to wait for. With commitments,
/// every column this node samples must be stored: the spec's
/// `is_data_available` is vacuous over an empty list, so a partial set must
/// never reach fork choice as evidence.
///
/// `present` is the block's stored columns, one bit per column.
pub(crate) fn missing_columns_for_envelope(
    commitment_count: usize,
    custody_columns: &[u64],
    present: u128,
) -> Option<Vec<u64>> {
    if commitment_count == 0 {
        return None;
    }
    let missing = missing_from(present, custody_columns);
    (!missing.is_empty()).then_some(missing)
}

/// The checks of `verify_execution_payload_envelope` that need only the block's
/// bid, not its post-state: the envelope is the one the bid promised.
///
/// `block_fork` is the block's own fork, whose envelope container the
/// envelope has to be: a heze block's envelope carries heze's wider requests,
/// and the bid commits to their root as that container.
fn envelope_matches_bid(
    envelope: &SignedExecutionPayloadEnvelope,
    bid: &gloas::ExecutionPayloadBid,
    block_fork: ForkName,
    block_slot: u64,
) -> bool {
    let payload = envelope.payload();
    envelope.fork() == block_fork
        && envelope.builder_index() == bid.builder_index
        && payload.block_hash == bid.block_hash
        && payload.prev_randao == bid.prev_randao
        && payload.gas_limit == bid.gas_limit
        && envelope.execution_requests_root() == bid.execution_requests_root
        && payload.slot_number == block_slot
}

impl BlockChainServer {
    /// Take an envelope: verify it now, or hold it until what it waits on
    /// arrives. Callers may hand over envelopes nothing has checked (a
    /// checkpoint source's, for one); the actor verifies them itself. `columns`
    /// is where its data columns will come from, `correlation` the `cl` token of
    /// the delivery that brought it. The caller then settles the queues.
    pub(crate) async fn receive_envelope_with(
        &mut self,
        envelope: impl Into<SignedExecutionPayloadEnvelope>,
        event_ms: u64,
        columns: EnvelopeColumns,
        correlation: Option<cl::Correlation>,
    ) {
        let config = self.store.config();
        let arrival_slot = fork_choice::get_current_slot(&self.store, &config);
        let held = HeldEnvelope {
            cl: correlation,
            columns,
            ..HeldEnvelope::new(envelope, arrival_slot, event_ms)
        };
        self.apply_or_hold_envelope(held).await;
    }

    /// [`Self::receive_envelope_with`] for an envelope from someone else.
    #[cfg(test)]
    pub(crate) async fn receive_envelope(
        &mut self,
        envelope: impl Into<SignedExecutionPayloadEnvelope>,
        event_ms: u64,
    ) {
        self.receive_envelope_with(envelope, event_ms, EnvelopeColumns::NotHeld, None)
            .await;
    }

    /// Verify `held` against its block, or put it back in the queue for what it
    /// is waiting on. `true` when the envelope was verified and recorded.
    async fn apply_or_hold_envelope(&mut self, mut held: HeldEnvelope) -> bool {
        let root = held.envelope.beacon_block_root();
        if self
            .store
            .beacon_block_payload_status(root)
            .is_invalidated()
        {
            trace!(
                block_root = %ShortRoot(&root.0),
                "Dropping an envelope whose payload the execution client found invalid"
            );
            return false;
        }
        if self.store.has_verified_payload(&root) {
            trace!(
                block_root = %ShortRoot(&root.0),
                "Dropping an envelope whose payload is already verified"
            );
            return false;
        }
        // Before any work: a copy the execution client already refused costs
        // nothing.
        if self.envelopes.is_rejected(&held.envelope_root) {
            trace!(
                block_root = %ShortRoot(&root.0),
                "Dropping an envelope the execution client already rejected"
            );
            return false;
        }
        if self
            .envelopes
            .awaiting_engine
            .get(&root)
            .is_some_and(|other| other.envelope_root == held.envelope_root)
        {
            return false;
        }

        let has_state = self.store.has_state(&root).expect("DB read should succeed");
        let block = if has_state {
            self.store.get_signed_block(&root).ok().flatten()
        } else {
            None
        };
        let Some(block) = block else {
            if let Some(held) = self.hold_envelope_for_stored_block(root, held) {
                self.hold_envelope_awaiting_block(root, held);
            }
            return false;
        };

        let slot = block.slot();
        let finalized = self
            .store
            .latest_finalized()
            .expect("finalized checkpoint exists");
        // Strictly below, and the finalized block exempted by name: its
        // children may still name it as their FULL parent, and the checkpoint
        // slot is an epoch boundary the finalized block can sit before.
        if slot < finalized.slot && root != finalized.root {
            trace!(%slot, "Dropping an envelope for a block below the finalized slot");
            return false;
        }

        let Some(bid) = crate::beacon_payloads::bid_of(&block) else {
            warn!(
                %slot,
                block_root = %ShortRoot(&root.0),
                "Dropping an envelope: its block is not a gloas block"
            );
            return false;
        };
        let commitment_count = bid.blob_kzg_commitments.len();

        // The cheap half of verification, before anything is held: only an
        // envelope that matches the bid its block committed to may occupy a
        // hold or cost a fetch. The signature is checked later, where an
        // envelope is parked (see `Self::hold_envelope_awaiting_columns`), or
        // by `on_execution_payload_envelope` when it is applied: gossip
        // validation does not reach it for an envelope it queued.
        if !envelope_matches_bid(&held.envelope, bid, block.fork_name(), slot) {
            warn!(
                %slot,
                block_root = %ShortRoot(&root.0),
                "Dropping an envelope that does not match its block's bid"
            );
            held.report_stage(cl::Stage::Import, cl::StageOutcome::InvalidObject);
            self.refetch_envelope_if_children_wait(root);
            return false;
        }

        let present = self.column_masks.get_or_load(&self.store, slot, &root);
        if let Some(missing) =
            missing_columns_for_envelope(commitment_count, &self.custody_columns, present)
        {
            let commitments = bid.blob_kzg_commitments.to_vec();
            self.hold_envelope_awaiting_columns(root, &block, held, missing, commitments);
            return false;
        }
        // The availability decision: every sampled column is stored (or the
        // bid commits to no blob).
        held.report_available();

        // Every sampled column is stored, and a stored column has passed the
        // slot match, the structural check and the KZG batch against this
        // block's bid's commitments in the p2p layer (gossip validation, or
        // `chain_checks_gloas` for any other, this node's own included), so
        // none is read back and verified a second time here. With no commitments there
        // is nothing to sample and nothing to verify.
        // The consensus checks come first, as `verify_execution_payload_envelope`
        // orders them, so the execution client is only ever asked about an
        // envelope this node would accept: signed by the builder, matching
        // the bid and the state, and with its data available.
        self.advance_beacon_clock_to(held.event_ms);
        let config = self.store.config();
        if let Err(err) = fork_choice::check_execution_payload_envelope_columns_verified(
            &self.store,
            &held.envelope,
            &config,
            &ExecutionEngine::valid(),
        ) {
            // p2p judged the envelope before it got here, so no peer is
            // penalized from this side.
            warn!(
                %slot,
                block_root = %ShortRoot(&root.0),
                ?err,
                "Dropping an execution payload envelope that failed verification"
            );
            held.report_stage(cl::Stage::Import, cl::StageOutcome::InvalidObject);
            self.refetch_envelope_if_children_wait(root);
            return false;
        }
        // Seen now, before the execution client is asked: its answer can take
        // the whole retry ladder, or not come at all (`awaiting_engine`), and
        // the committee's vote must not wait for it. The client's pre-flight
        // (`gloas_new_payload_request`) repeats checks passed above, so it
        // cannot refuse an envelope this records.
        self.record_envelope_seen(&block, &held);

        // Then the execution client, whose answer has three outcomes where the
        // specification's engine has two (see `docs/spec_deviations.md`).
        // Without a client the follower trusts the payload, as it already does
        // for every pre-gloas block it imports (`NotRequired`).
        let status = match self.engine.clone() {
            None => PayloadStatusEnum::Valid,
            Some(client) => {
                let asked =
                    beacon_engine::ask_envelope_status(&client, &block, &held.envelope).await;
                // The raw answer, before it is collapsed below.
                if let Some(outcome) = execution_stage(&asked) {
                    held.report_stage(cl::Stage::Execution, outcome);
                }
                // The client answered, so the envelopes waiting on it can be
                // asked about in this same pass.
                if asked.is_ok() {
                    self.release_envelopes_awaiting_engine();
                }
                match asked {
                    // The payload does not hash to the block hash it claims:
                    // this envelope is bad, the payload the bid names may not
                    // be. Only this envelope is refused, so the builder's real
                    // one can still arrive.
                    // Some execution clients have no `INVALID_BLOCK_HASH` and
                    // answer a hash mismatch with `INVALID` and a null
                    // `latestValidHash` (ethrex does), whereas a payload that
                    // executed and failed names its last valid ancestor. So a
                    // null one is read the same way.
                    Ok(raw)
                        if raw.status == PayloadStatusValue::InvalidBlockHash
                            || (raw.status == PayloadStatusValue::Invalid
                                && raw.latest_valid_hash.is_none()) =>
                    {
                        warn!(
                            %slot,
                            block_root = %ShortRoot(&root.0),
                            "Execution client found an envelope's contents do not match its \
                             block hash; rejecting this envelope"
                        );
                        self.envelopes.reject(held.envelope_root);
                        self.refetch_envelope_if_children_wait(root);
                        return false;
                    }
                    Ok(raw) => match beacon_engine::verdict(&raw) {
                        PayloadValidity::Validated | PayloadValidity::NotRequired => {
                            PayloadStatusEnum::Valid
                        }
                        PayloadValidity::Optimistic => PayloadStatusEnum::Syncing,
                        PayloadValidity::Invalidated { latest_valid_hash } => {
                            warn!(
                                %slot,
                                block_root = %ShortRoot(&root.0),
                                "Execution client found an envelope's payload invalid; \
                                 not applying it"
                            );
                            self.condemn_payload_chain(root, latest_valid_hash);
                            // Children held for this payload are gone, and the
                            // head may have named a branch the verdict removed.
                            self.envelopes.head_dirty = true;
                            return false;
                        }
                    },
                    Err(EngineError::EnvelopeMismatch(reason)) => {
                        warn!(
                            %slot,
                            block_root = %ShortRoot(&root.0),
                            reason,
                            "Dropping an envelope that does not match its block"
                        );
                        held.report_stage(cl::Stage::Import, cl::StageOutcome::InvalidObject);
                        self.refetch_envelope_if_children_wait(root);
                        return false;
                    }
                    // No answer after the whole retry ladder. The envelope is
                    // consensus-valid, so it is kept, and the per-slot redrive
                    // asks again; fetching it would only repeat the ladder
                    // for every copy that arrives.
                    Err(err) => {
                        warn!(
                            %slot,
                            block_root = %ShortRoot(&root.0),
                            %err,
                            "No verdict from the execution client; holding the envelope"
                        );
                        metrics::inc_engine_no_verdict();
                        self.hold_envelope_awaiting_engine(root, slot, held);
                        return false;
                    }
                }
            }
        };

        // `VALID` and `SYNCING` both let the payload in: the consensus layer
        // has verified it, the execution layer may not have finished.
        fork_choice::accept_execution_payload_envelope(&mut self.store, &held.envelope);
        info!(
            %slot,
            block_root = %ShortRoot(&root.0),
            ?status,
            "Execution payload envelope verified"
        );
        self.store
            .insert_beacon_block_payload_status(root, slot, status);
        // Lets `latestValidHash` find this FULL node.
        let block_hash = held.envelope.payload().block_hash;
        self.store
            .insert_beacon_el_block_hash(root, slot, block_hash);
        self.envelopes.verified.push_back(root);
        // Imported: the fork choice and store changes are in.
        held.report_stage(cl::Stage::Import, cl::StageOutcome::Success);
        self.events.publish_envelope_imported(
            slot,
            held.envelope.builder_index(),
            block_hash,
            root,
            status,
        );
        true
    }

    /// Record `held`'s arrival as the time its block's envelope was seen, which
    /// `payload_present` in `GET payload_attestation_data` is judged by.
    ///
    /// Called as soon as the envelope is known to be good, whatever it still
    /// waits for: where it is parked for columns, and before the execution
    /// client is asked about it. The validator guide counts an envelope seen
    /// once the networking specification's checks pass, and says the payload's
    /// full validity need not be checked, so neither the columns (reported
    /// apart, as `blob_data_available`) nor the client's verdict hold the record
    /// back, and a later `INVALID` leaves it standing.
    ///
    /// The caller has checked the envelope against its block's bid and the
    /// builder's signature. The rest of the gossip rule is checked here,
    /// against the block and its post-state: gossip validation queues an
    /// envelope whose block it cannot judge yet before reaching those rules,
    /// and the actor's own checks leave out the transaction count and the
    /// block hash (consensus-specs #5802, #5770). So a builder-signed envelope
    /// that matches its bid but fails one of them is not seen. Since the block
    /// hash is recomputed here, an `INVALID_BLOCK_HASH` after a record is the
    /// execution client disagreeing with that rule, and leaves it standing too.
    ///
    /// Only an arrival before the slot's payload deadline is recorded: one at or
    /// after it answers `payload_present = false`, as no record does, so range
    /// sync's envelopes skip these checks. An arrival no earlier than the one
    /// recorded changes nothing either.
    fn record_envelope_seen(&mut self, block: &SignedBeaconBlock, held: &HeldEnvelope) {
        let root = held.envelope.beacon_block_root();
        let slot = block.slot();
        let config = self.store.config();
        let seen_ms = held.event_ms.saturating_sub(config.genesis_time_ms());
        if seen_ms >= fork_choice::payload_due_ms_since_genesis(slot, &config) {
            return;
        }
        if self
            .store
            .beacon_envelope_seen_ms(&root)
            .is_some_and(|recorded| recorded <= seen_ms)
        {
            return;
        }
        let Some(state) = self.store.get_state(&root).ok().flatten() else {
            return;
        };
        let payload = held.envelope.payload();
        let refusal =
            gossip_envelope::publication_checks(&self.store, block, &state, &held.envelope)
                .err()
                .or_else(|| {
                    let computed = compute_execution_block_hash(
                        payload,
                        held.envelope.parent_beacon_block_root(),
                        &stf_gloas::envelope_execution_requests_list(&held.envelope),
                    );
                    (computed != payload.block_hash)
                        .then_some(Outcome::Reject(RejectReason::BlockHashIncorrect))
                });
        if let Some(outcome) = refusal {
            let (_, reason) = outcome.labels();
            warn!(
                %slot,
                block_root = %ShortRoot(&root.0),
                reason,
                "Not counting an envelope as seen: it fails the gossip rules"
            );
            return;
        }
        self.store.insert_beacon_envelope_seen(root, slot, seen_ms);
    }

    /// Keep a consensus-valid envelope until the execution client answers.
    fn hold_envelope_awaiting_engine(&mut self, root: H256, slot: u64, mut held: HeldEnvelope) {
        held.slot = slot;
        self.envelopes.awaiting_engine.entry(root).or_insert(held);
        self.publish_envelope_queues();
    }

    /// Once a slot: ask the execution client again about the oldest envelope
    /// it has not answered for.
    ///
    /// One, not all: with the client down each ask spends the whole retry
    /// ladder, and the held envelopes grow with the finality lag. The rest are
    /// released by [`Self::release_envelopes_awaiting_engine`] once an ask gets
    /// any answer.
    pub(crate) fn redrive_envelopes_awaiting_engine(&mut self) {
        let oldest = self
            .envelopes
            .awaiting_engine
            .iter()
            .min_by_key(|(root, held)| (held.slot, held.event_ms, **root))
            .map(|(root, _)| *root);
        self.envelopes.work.extend(oldest);
    }

    /// Queue every envelope held for the execution client.
    fn release_envelopes_awaiting_engine(&mut self) {
        let roots: Vec<H256> = self.envelopes.awaiting_engine.keys().copied().collect();
        self.envelopes.work.extend(roots);
    }

    /// Hold `held` for a block that is in the store but has no post-state yet,
    /// after checking it against that block's bid.
    ///
    /// Range catch-up delivers a batch's envelopes right behind its blocks,
    /// when all but the first block are still pending or held for a parent's
    /// payload. Those envelopes are not strangers: the stored block names what
    /// payload it committed to, so one that matches is held outside the
    /// per-arrival-slot cap, which exists for roots nobody has vouched for.
    /// `Err(held)` hands the envelope back when the block is not stored at all,
    /// for the unverified path.
    fn hold_envelope_for_stored_block(
        &mut self,
        root: H256,
        mut held: HeldEnvelope,
    ) -> Option<HeldEnvelope> {
        // Repeat copies cost nothing: the per-root bound and the duplicate
        // check come before the block is decoded.
        if let Some(held_for_root) = self.envelopes.awaiting_import.get(&root)
            && (held_for_root.len() >= MAX_ENVELOPES_PER_UNMATCHED_ROOT
                || held_for_root
                    .iter()
                    .any(|other| other.envelope_root == held.envelope_root))
        {
            return None;
        }
        if !self.store.has_block(&root) {
            return Some(held);
        }
        let Ok(Some(block)) = self.store.get_signed_block(&root) else {
            return Some(held);
        };
        let slot = block.slot();
        let Some(bid) = crate::beacon_payloads::bid_of(&block) else {
            warn!(
                %slot,
                block_root = %ShortRoot(&root.0),
                "Dropping an envelope: its block is not a gloas block"
            );
            return None;
        };
        if !envelope_matches_bid(&held.envelope, bid, block.fork_name(), slot) {
            warn!(
                %slot,
                block_root = %ShortRoot(&root.0),
                "Dropping an envelope that does not match its stored block's bid"
            );
            held.report_stage(cl::Stage::Import, cl::StageOutcome::InvalidObject);
            return None;
        }
        let finalized = self
            .store
            .latest_finalized()
            .expect("finalized checkpoint exists");
        if slot < finalized.slot && root != finalized.root {
            return None;
        }
        held.slot = slot;
        debug!(
            %slot,
            block_root = %ShortRoot(&root.0),
            "Holding an envelope until its stored block is imported"
        );
        self.envelopes
            .awaiting_import
            .entry(root)
            .or_default()
            .push(held);
        self.envelopes.trim_awaiting_import();
        self.publish_envelope_queues();
        None
    }

    fn hold_envelope_awaiting_block(&mut self, root: H256, held: HeldEnvelope) {
        let queues = &mut self.envelopes;
        if let Some(held_for_root) = queues.awaiting_block.get_mut(&root) {
            if held_for_root.len() >= MAX_ENVELOPES_PER_UNMATCHED_ROOT
                || held_for_root
                    .iter()
                    .any(|other| other.envelope_root == held.envelope_root)
            {
                return;
            }
            held_for_root.push(held);
            self.publish_envelope_queues();
            return;
        }
        let roots_at_slot = queues
            .awaiting_block
            .values()
            .filter(|others| others.iter().any(|other| other.slot == held.slot))
            .count();
        if roots_at_slot >= MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT {
            trace!(
                slot = held.slot,
                block_root = %ShortRoot(&root.0),
                "Dropping an envelope: its slot already holds the most unmatched roots allowed"
            );
            return;
        }
        debug!(
            block_root = %ShortRoot(&root.0),
            "Holding an envelope until its block is imported"
        );
        queues.awaiting_block.insert(root, vec![held]);
        self.publish_envelope_queues();
    }

    /// `envelope`'s builder signature, checked against the post-state of the
    /// block `root`, which must be imported. Only
    /// [`EnvelopeSignature::Valid`] lets the envelope go on.
    fn envelope_signature(
        &self,
        root: H256,
        envelope: &SignedExecutionPayloadEnvelope,
    ) -> EnvelopeSignature {
        let state = match self.store.get_state(&root) {
            Ok(Some(state)) => state,
            Ok(None) => return EnvelopeSignature::StateMissing,
            Err(_) => return EnvelopeSignature::StateUnreadable,
        };
        match stf_gloas::verify_execution_payload_envelope_signature(&state, envelope) {
            Ok(true) => EnvelopeSignature::Valid,
            Ok(false) | Err(_) => EnvelopeSignature::Invalid,
        }
    }

    /// Park `held`, an envelope for the imported `block` (at `root`) that
    /// matches its bid, until every sampled column is stored. Its signature
    /// is checked first, and a parked envelope counts as seen
    /// ([`Self::record_envelope_seen`]) from then on: the columns are the
    /// committee's `blob_data_available`, not its `payload_present`.
    ///
    /// The `missing` columns are looked for from peers, and from the execution
    /// client by the bid's `commitments`. An envelope this node published with
    /// its columns is only held, see [`EnvelopeColumns::HandedOver`].
    fn hold_envelope_awaiting_columns(
        &mut self,
        root: H256,
        block: &SignedBeaconBlock,
        mut held: HeldEnvelope,
        missing: Vec<u64>,
        commitments: Vec<KzgCommitment>,
    ) {
        let slot = block.slot();
        held.slot = slot;
        // One envelope per root; a re-delivery replaces nothing.
        if self.envelopes.awaiting_columns.contains_key(&root) {
            return;
        }
        // Gossip validation answered `Queue` for an envelope whose block it
        // had not seen, before it reached the signature, so nothing has
        // checked this one yet. A forged copy carrying the honest payload and
        // a bad signature would otherwise take the root's one slot here and
        // shut the honest envelope out. One BLS verification per root, against
        // the state of the block it names.
        let outcome = match self.envelope_signature(root, &held.envelope) {
            EnvelopeSignature::Valid => None,
            EnvelopeSignature::Invalid => Some(cl::StageOutcome::InvalidObject),
            EnvelopeSignature::StateMissing => Some(cl::StageOutcome::Other),
            EnvelopeSignature::StateUnreadable => Some(cl::StageOutcome::StorageError),
        };
        if let Some(outcome) = outcome {
            warn!(
                %slot,
                block_root = %ShortRoot(&root.0),
                ?outcome,
                "Dropping an envelope whose signature does not verify or could not be checked"
            );
            held.report_stage(cl::Stage::Import, outcome);
            self.refetch_envelope_if_children_wait(root);
            return;
        }
        info!(
            %slot,
            block_root = %ShortRoot(&root.0),
            ?missing,
            "Holding an envelope: its sampled columns have not all arrived yet"
        );
        self.record_envelope_seen(block, &held);
        // This node's own columns are on their way through the chain checks:
        // the execution client's copies would be the same 128 columns built,
        // proven and published a second time. Should they not arrive after
        // all, `redrive_envelopes_awaiting_columns` asks peers for them at the
        // next slot like any other's.
        let look_for_columns = held.columns == EnvelopeColumns::NotHeld;
        self.envelopes.awaiting_columns.insert(root, held);
        if look_for_columns {
            if !missing.is_empty() {
                self.request_missing_columns(root, missing);
            }
            self.ask_execution_client_for_columns(root, slot, commitments);
        }
        self.publish_envelope_queues();
    }

    /// Ask the execution client for the blobs of `root`'s bid
    /// (`commitments`), once, when its envelope is first held for columns:
    /// fulu's "query `engine_getBlobsV2` as soon as [a node receives] a valid
    /// `beacon_block`", which gloas keeps. Only for a block at most
    /// [`beacon_blobs::MAX_ASK_AGE_SLOTS`] behind the clock and within the ask
    /// budget, as a held fulu block is asked about (see [`beacon_blobs`]). A
    /// hit hands the sampled columns to p2p, which records, publishes and
    /// forwards them like gossip's, and their storing settles the envelope.
    fn ask_execution_client_for_columns(
        &mut self,
        root: H256,
        slot: u64,
        commitments: Vec<KzgCommitment>,
    ) {
        let (Some(engine), Some(p2p)) = (&self.engine, &self.p2p) else {
            return;
        };
        let current_slot = fork_choice::get_current_slot(&self.store, &self.store.config());
        if !beacon_blobs::recent_enough_to_ask(slot, current_slot) {
            return;
        }
        let Some(permit) = self.blob_asks.admit(slot, current_slot) else {
            return;
        };
        beacon_blobs::spawn_gloas_fetch(
            engine.clone(),
            p2p.clone(),
            self.store.clone(),
            commitments,
            slot,
            root,
            self.custody_columns.clone(),
            permit,
        );
    }

    /// Queue `root`'s envelope for a look in [`Self::settle_envelopes`], if one
    /// is waiting for the block to import.
    pub(crate) fn note_block_imported_for_envelope(&mut self, root: H256) {
        if self.envelopes.awaiting_block.contains_key(&root)
            || self.envelopes.awaiting_import.contains_key(&root)
        {
            self.envelopes.work.push_back(root);
        }
    }

    /// Queue `root`'s envelope for a look, if one is waiting for columns.
    pub(crate) fn note_column_stored_for_envelope(&mut self, root: H256) {
        if self.envelopes.awaiting_columns.contains_key(&root) {
            self.envelopes.work.push_back(root);
        }
    }

    /// Once a slot: ask for the envelope of every parent that has blocks held
    /// for its payload and no envelope held or verified, so one failed fetch
    /// does not stall the child for good.
    pub(crate) fn redrive_missing_envelopes(&self) {
        for &parent_root in self.envelopes.blocks_awaiting_parent_payload.keys() {
            if self.parent_envelope_is_unaccounted_for(&parent_root) {
                self.request_missing_envelope(parent_root);
            }
        }
    }

    /// Whether `parent_root`'s envelope is neither held in any queue nor
    /// verified (nor its payload found invalid), so asking for it can help.
    fn parent_envelope_is_unaccounted_for(&self, parent_root: &H256) -> bool {
        !self.envelopes.awaiting_block.contains_key(parent_root)
            && !self.envelopes.awaiting_import.contains_key(parent_root)
            && !self.envelopes.awaiting_columns.contains_key(parent_root)
            && !self.envelopes.awaiting_engine.contains_key(parent_root)
            && !self.store.has_verified_payload(parent_root)
            && !self
                .store
                .beacon_block_payload_status(*parent_root)
                .is_invalidated()
    }

    /// Once a slot: look at every envelope waiting for columns, and say what
    /// is still missing for each, for `redrive_held_columns` to ask peers for
    /// together with the held blocks' columns.
    pub(crate) fn redrive_envelopes_awaiting_columns(&mut self) -> Vec<(H256, Vec<u64>)> {
        let mut asks = Vec::new();
        let held: Vec<(H256, u64)> = self
            .envelopes
            .awaiting_columns
            .iter()
            .map(|(&root, held)| (root, held.slot))
            .collect();
        for (root, slot) in held {
            let present = self.column_masks.get_or_load(&self.store, slot, &root);
            let missing = missing_from(present, &self.custody_columns);
            // As for a held block: a supernode rebuilds what half the columns
            // determine rather than waiting on peers.
            self.maybe_schedule_reconstruction(slot, root, present);
            if missing.is_empty() {
                self.envelopes.work.push_back(root);
            } else {
                asks.push((root, missing));
            }
        }
        asks
    }

    /// The held envelopes for `root` if what they waited on is now there.
    fn take_ready_envelopes(&mut self, root: H256) -> Vec<HeldEnvelope> {
        if (self.envelopes.awaiting_block.contains_key(&root)
            || self.envelopes.awaiting_import.contains_key(&root))
            && self.store.has_state(&root).expect("DB read should succeed")
        {
            let mut ready = self
                .envelopes
                .awaiting_import
                .remove(&root)
                .unwrap_or_default();
            ready.extend(
                self.envelopes
                    .awaiting_block
                    .remove(&root)
                    .unwrap_or_default(),
            );
            // Earliest arrival first: the first copy that parks or verifies
            // is the one recorded as seen, and the same envelope can wait in
            // both queues, its later copy in `awaiting_import`.
            ready.sort_by_key(|held| held.event_ms);
            return ready;
        }
        if let Some(held) = self.envelopes.awaiting_engine.remove(&root) {
            return vec![held];
        }
        let Some(slot) = self
            .envelopes
            .awaiting_columns
            .get(&root)
            .map(|held| held.slot)
        else {
            return Vec::new();
        };
        if self.custody_columns_present(slot, &root) {
            return self
                .envelopes
                .awaiting_columns
                .remove(&root)
                .into_iter()
                .collect();
        }
        Vec::new()
    }

    /// Drain the roots pushed since the last call: verify each ready envelope,
    /// import the blocks that were waiting on each verified payload, and
    /// recompute the head once if anything changed.
    pub(crate) async fn settle_envelopes(&mut self) {
        // Nothing to do on most ticks, and none at all on lean: leave the
        // gauges alone rather than rewriting them every interval.
        if self.envelopes.work.is_empty()
            && self.envelopes.verified.is_empty()
            && !self.envelopes.head_dirty
        {
            return;
        }
        let mut changed = std::mem::take(&mut self.envelopes.head_dirty);
        loop {
            if let Some(root) = self.envelopes.work.pop_front() {
                // The first that verifies wins; the rest are forgeries or
                // duplicates of it. One parked for columns is enough too: it
                // matched the bid, whose block hash commits to the whole
                // payload, so a second bid-consistent candidate differs only
                // in a signature, which a parked one has had checked.
                for held in self.take_ready_envelopes(root) {
                    if self.apply_or_hold_envelope(held).await {
                        break;
                    }
                }
            } else if let Some(root) = self.envelopes.verified.pop_front() {
                changed = true;
                self.release_blocks_awaiting_parent_payload(root).await;
            } else {
                break;
            }
            changed |= std::mem::take(&mut self.envelopes.head_dirty);
        }
        self.publish_envelope_queues();
        if changed {
            self.recompute_beacon_head().await;
        }
    }

    /// Whether `block` is a gloas block whose parent is FULL while that
    /// parent's payload is not yet verified: `on_block` would reject it with
    /// `is_payload_verified(store, block.parent_root)`.
    pub(crate) fn parent_payload_unverified(&self, block: &SignedBeaconBlock) -> bool {
        if !block.fork_name().has_payload_envelopes() {
            return false;
        }
        matches!(
            fork_choice::get_parent_payload_status(&self.store, block),
            Ok(PayloadStatus::Full)
        ) && !fork_choice::is_payload_verified(&self.store, block.parent_root())
    }

    /// Keep `block` until its parent's envelope is verified.
    ///
    /// Written the way a block held for a missing parent is: no `LiveChain`
    /// entry, so it stays invisible to fork choice, and readable back by root.
    pub(crate) fn hold_block_for_parent_payload(
        &mut self,
        block: SignedBeaconBlock,
        timings: ImportTimings,
    ) {
        let slot = block.slot();
        let block_root = block.message_hash_tree_root();
        let parent_root = block.parent_root();

        // The parent's payload was found invalid, so this block builds on a
        // FULL node that will never exist, and neither will its descendants.
        if self
            .store
            .beacon_block_payload_status(parent_root)
            .is_invalidated()
        {
            warn!(
                %slot,
                block_root = %ShortRoot(&block_root.0),
                parent_root = %ShortRoot(&parent_root.0),
                "Dropping a block: it builds on a payload the execution client found invalid"
            );
            self.discard_pending_subtree(block_root);
            return;
        }

        let held_for_parent = self
            .envelopes
            .blocks_awaiting_parent_payload
            .get(&parent_root);
        if held_for_parent.is_some_and(|held| held.contains_key(&block_root)) {
            return;
        }
        let child = HeldChild {
            slot,
            proposer_index: block.proposer_index(),
        };
        if held_for_parent.is_some_and(|held| held.values().any(|other| *other == child)) {
            warn!(
                %slot,
                proposer = child.proposer_index,
                block_root = %ShortRoot(&block_root.0),
                parent_root = %ShortRoot(&parent_root.0),
                "Dropping a block: its proposer already has a block held for this parent and slot"
            );
            self.discard_pending_subtree(block_root);
            return;
        }
        if held_for_parent.is_some_and(|held| held.len() >= MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD) {
            warn!(
                %slot,
                block_root = %ShortRoot(&block_root.0),
                parent_root = %ShortRoot(&parent_root.0),
                "Dropping a block: its parent already has the most children held for its payload"
            );
            // Its own pending children would otherwise wait on a root that
            // never imports, and their descendants re-queue it.
            self.discard_pending_subtree(block_root);
            return;
        }

        info!(
            %slot,
            block_root = %ShortRoot(&block_root.0),
            parent_root = %ShortRoot(&parent_root.0),
            "Holding block: its parent's execution payload is not verified yet"
        );
        crate::measurement::block_deferred(&block, block_root, timings.cl);
        self.store
            .insert_pending_block(block_root, block)
            .expect("DB insert should succeed");
        self.envelopes
            .blocks_awaiting_parent_payload
            .entry(parent_root)
            .or_default()
            .insert(block_root, child);
        self.held_timings.insert(block_root, timings);
        self.publish_envelope_queues();
        // Asked at once whatever the block's source. A synced block is not
        // covered by a range batch's envelopes: it may be a by-root answer
        // (`BlockSource::ByRoot`) or a pending child a cascade released, and a range
        // answer that fails or comes back empty falls back to this same ask.
        // Waiting for the once-a-slot redrive instead is what held a catching-up
        // follower to one block per slot. p2p dedups in-flight roots, so a
        // range batch whose envelopes are on their way costs at most one extra
        // request per block.
        // Unless a queue already holds it: a cascade of held children whose
        // parents' envelopes arrived with their range batch would otherwise
        // cost one by-root request and signature check per block.
        if self.parent_envelope_is_unaccounted_for(&parent_root) {
            self.request_missing_envelope(parent_root);
        }
    }

    /// Ask p2p for `root`'s envelope by root. The request carries nothing but
    /// the flag, since an envelope names its block and nothing else.
    pub(crate) fn request_missing_envelope(&self, root: H256) {
        if let Some(ref p2p) = self.p2p {
            let _ = p2p
                .fetch_block(FetchRequest {
                    block_root: root,
                    needs_block: false,
                    needs_envelope: true,
                    columns: Vec::new(),
                })
                .inspect_err(|err| {
                    error!(block_root = %ShortRoot(&root.0), %err, "Failed to request a missing envelope")
                });
        }
    }

    /// After an envelope was dropped: ask again if blocks wait on exactly it.
    fn refetch_envelope_if_children_wait(&self, root: H256) {
        if self
            .envelopes
            .blocks_awaiting_parent_payload
            .contains_key(&root)
        {
            self.request_missing_envelope(root);
        }
    }

    /// Re-import every block that waited on `parent_root`'s payload, now that
    /// it is verified.
    async fn release_blocks_awaiting_parent_payload(&mut self, parent_root: H256) {
        let Some(children) = self
            .envelopes
            .blocks_awaiting_parent_payload
            .remove(&parent_root)
        else {
            return;
        };
        self.publish_envelope_queues();
        for (block_root, HeldChild { slot, .. }) in children {
            let timings = self
                .held_timings
                .remove(&block_root)
                .unwrap_or_else(ImportTimings::starting_now);
            let Ok(Some(block)) = self.store.get_signed_block(&block_root) else {
                error!(
                    %slot,
                    block_root = %ShortRoot(&block_root.0),
                    "A block held for its parent's payload vanished from the store"
                );
                continue;
            };
            debug!(
                %slot,
                block_root = %ShortRoot(&block_root.0),
                "Parent payload verified; re-importing a held block"
            );
            self.on_block(block, timings).await;
        }
    }

    /// Forget `block_root` as a block held for a parent's payload. Called from
    /// the funnel every eviction goes through, so `held_timings` and the queue
    /// cannot outlive the block they describe.
    pub(crate) fn forget_block_held_for_parent_payload(&mut self, block_root: H256) {
        if !self.envelopes.is_block_held(&block_root) {
            return;
        }
        self.envelopes
            .blocks_awaiting_parent_payload
            .retain(|_, children| {
                children.remove(&block_root);
                !children.is_empty()
            });
        self.publish_envelope_queues();
    }

    /// Drop the envelopes held for `block_root`'s import, which is not coming.
    /// Called from the funnel every block eviction goes through.
    pub(crate) fn forget_envelopes_awaiting_import(&mut self, block_root: H256) {
        if self.envelopes.awaiting_import.remove(&block_root).is_some() {
            self.publish_envelope_queues();
        }
    }

    /// Drop every queued envelope and held block that finality has superseded.
    ///
    /// The counterpart of [`Self::evict_held_blocks_at_or_below_finality`], run
    /// beside it: an envelope whose block never arrives, or a parent whose
    /// payload never does, would otherwise hold its entry for the node's whole
    /// uptime. Envelopes are kept at the finalized slot itself, since its
    /// children may still name it as their FULL parent.
    pub(crate) fn evict_envelope_queues_at_or_below_finality(&mut self) {
        if self.envelopes.is_empty() {
            return;
        }
        let finalized = self
            .store
            .latest_finalized()
            .expect("finalized checkpoint exists");
        let finalized_slot = finalized.slot;

        // The finalized block's own envelope is exempt by name, as its
        // execution hash is from `prune_beacon_el_block_hashes`: the
        // checkpoint slot is an epoch boundary, and the block can sit before
        // a skipped one.
        let config = self.store.config();
        let current_slot = fork_choice::get_current_slot(&self.store, &config);
        self.envelopes.awaiting_block.retain(|root, held| {
            held.retain(|other| {
                let fresh =
                    other.slot.saturating_add(ENVELOPE_AWAITING_BLOCK_TTL_SLOTS) >= current_slot;
                fresh && (other.slot >= finalized_slot || *root == finalized.root)
            });
            !held.is_empty()
        });
        self.envelopes.awaiting_import.retain(|root, held| {
            held.retain(|other| other.slot >= finalized_slot || *root == finalized.root);
            !held.is_empty()
        });
        self.envelopes
            .awaiting_columns
            .retain(|root, held| held.slot >= finalized_slot || *root == finalized.root);
        self.envelopes
            .awaiting_engine
            .retain(|root, held| held.slot >= finalized_slot || *root == finalized.root);

        let stale: Vec<H256> = self
            .envelopes
            .blocks_awaiting_parent_payload
            .values()
            .flat_map(|children| children.iter())
            .filter(|&(_, child)| child.slot <= finalized_slot)
            .map(|(&root, _)| root)
            .collect();
        for root in stale {
            self.discard_pending_subtree(root);
        }
        self.publish_envelope_queues();
    }

    pub(crate) fn publish_envelope_queues(&self) {
        let unmatched: usize = self
            .envelopes
            .awaiting_block
            .values()
            .chain(self.envelopes.awaiting_import.values())
            .map(Vec::len)
            .sum();
        metrics::set_envelopes_awaiting_block(unmatched as u64);
        metrics::set_envelopes_awaiting_columns(self.envelopes.awaiting_columns.len() as u64);
        metrics::set_blocks_awaiting_parent_payload(self.envelopes.held_blocks() as u64);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use ethlambda_state_transition::beacon::config::Config;
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_types::beacon::containers::BeaconState;
    use libssz::SszDecode as _;

    use super::*;
    use crate::tests::{GENESIS_TIME, beacon_server, beacon_store};
    use ethlambda_network_api::BlockSource;
    use ethlambda_state_transition::beacon::fork::ForkName;
    use ethlambda_types::primitives::HashTreeRoot as _;

    /// A held child at `slot`, proposed by validator 0.
    fn held_child(slot: u64) -> HeldChild {
        HeldChild {
            slot,
            proposer_index: 0,
        }
    }

    /// The mainnet preset with every fork through gloas active from genesis,
    /// as the gloas fork choice fixtures that carry no `config.yaml` of their
    /// own are run. Never a later fork: with heze pulled back to genesis too,
    /// every slot of these gloas cases would be a heze slot, which the
    /// fixtures do not claim to be.
    fn fixture_config() -> Config {
        ForkName::ALL
            .into_iter()
            .take_while(|fork| *fork <= ForkName::Gloas)
            .fold(Config::mainnet(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            })
    }

    /// One fork choice fixture case, read the way the state transition crate's
    /// spec runner reads it.
    struct Case(PathBuf);

    impl Case {
        fn new(handler: &str, case: &str) -> Self {
            Self(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../consensus-spec-tests/tests/mainnet/gloas/fork_choice")
                    .join(handler)
                    .join("pyspec_tests")
                    .join(case),
            )
        }

        fn bytes(&self, name: &str) -> Vec<u8> {
            let path = self.0.join(format!("{name}.ssz_snappy"));
            let compressed = std::fs::read(&path)
                .unwrap_or_else(|err| panic!("reading {}: {err}", path.display()));
            snap::raw::Decoder::new()
                .decompress_vec(&compressed)
                .unwrap_or_else(|err| panic!("decompressing {}: {err}", path.display()))
        }

        fn block(&self, root_hex: &str) -> SignedBeaconBlock {
            let bytes = self.bytes(&format!("block_0x{root_hex}"));
            SignedBeaconBlock::from_ssz(ForkName::Gloas, &bytes).expect("block decodes")
        }

        fn envelope(&self, root_hex: &str) -> gloas::SignedExecutionPayloadEnvelope {
            let bytes = self.bytes(&format!("execution_payload_envelope_0x{root_hex}"));
            gloas::SignedExecutionPayloadEnvelope::from_ssz_bytes(&bytes).expect("envelope decodes")
        }

        /// A server over the case's anchor, its clock at `time` seconds.
        fn server(&self, time: u64) -> BlockChainServer {
            let state = BeaconState::from_ssz(ForkName::Gloas, &self.bytes("anchor_state"))
                .expect("anchor state decodes");
            let anchor = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
                message: libssz::SszDecode::from_ssz_bytes(&self.bytes("anchor_block"))
                    .expect("anchor block decodes"),
                signature: Default::default(),
            });
            let config = fixture_config();
            let backend = Arc::new(InMemoryBackend::new());
            let store = fork_choice::get_forkchoice_store(backend, state, anchor, &config)
                .expect("anchor store");
            let mut server = beacon_server(store);
            fork_choice::on_tick(&mut server.store, time, &config);
            server
        }
    }

    const TIEBREAK: &str = "get_head_full_payload_tiebreak";
    const PARENT: &str = "fc524e6bbad6db5cfe8d89678ee41152a638b20d83807421581cd227ac3d7628";
    const CHILD: &str = "e2bb2918635847159837c8437aa181fe6c0e9e73ee3706b61a6d60f24ed2765c";
    const PARENT_ENVELOPE: &str =
        "9e529d8b342171455ed61ba823185f46d3f3f6fc0f64e2a0b25682ca55e124a3";

    fn root(hex_root: &str) -> H256 {
        let bytes: [u8; 32] = hex::decode(hex_root).unwrap().try_into().unwrap();
        H256(bytes)
    }

    fn head(server: &BlockChainServer) -> (H256, PayloadStatus) {
        let node = fork_choice::get_head_node(&server.store, &fixture_config()).expect("head");
        (node.root, node.payload_status)
    }

    /// A heze chain through the actor, on blocks built by hand (the heze fixture
    /// vectors run in the state transition crate, not through the actor): a
    /// block, a child on its
    /// payload that is held until the envelope arrives, and the envelope,
    /// which is heze's container and carries a registration request. The
    /// child's state is where the request takes effect.
    #[tokio::test]
    async fn a_heze_chain_imports_through_the_actor() {
        use ethlambda_state_transition::beacon::heze_test_chain::{self as chain, Parent};
        use ethlambda_types::beacon::containers::heze;

        let anchor = chain::anchor();
        let config = chain::config();
        let now = anchor.state.genesis_time() + (anchor.state.slot() + 2) * config.seconds_per_slot;
        let mut requests = heze::ExecutionRequests::default();
        requests
            .validator_pq_registrations
            .push(chain::registration_request(&anchor.state, 0xa4))
            .unwrap();
        let first = chain::build_on(&anchor.state, Parent::Empty, requests);
        let child = chain::build_on(
            &first.post,
            Parent::Full(first.requests()),
            Default::default(),
        );

        let backend = Arc::new(InMemoryBackend::new());
        let store = fork_choice::get_forkchoice_store(backend, anchor.state, anchor.block, &config)
            .expect("an anchor store");
        let mut server = beacon_server(store);
        fork_choice::on_tick(&mut server.store, now, &config);

        server
            .on_block(first.block.clone(), ImportTimings::default())
            .await;
        assert!(server.store.has_state(&first.root).unwrap());

        // The child builds on a payload this node has not verified: held.
        server
            .on_block(child.block.clone(), ImportTimings::default())
            .await;
        assert!(!server.store.has_state(&child.root).unwrap());
        assert!(server.envelopes.is_block_held(&child.root));

        server.receive_envelope(first.envelope.clone(), 0).await;
        server.settle_envelopes().await;

        assert!(server.store.has_verified_payload(&first.root));
        assert_eq!(
            server
                .store
                .get_execution_payload_envelope(&first.root)
                .unwrap(),
            Some(first.envelope.clone())
        );
        // Counted as seen on time, which `payload_present` is judged by.
        assert_eq!(server.store.beacon_envelope_seen_ms(&first.root), Some(0));
        assert!(server.store.has_state(&child.root).unwrap());
        assert!(server.envelopes.blocks_awaiting_parent_payload.is_empty());
        let post = server
            .store
            .get_state(&child.root)
            .unwrap()
            .expect("the child's post-state");
        let BeaconState::Heze(post) = &*post else {
            panic!("a heze block's post-state is heze");
        };
        let registered: Vec<u64> = post
            .validator_pq_registrations
            .iter()
            .map(|registration| registration.validator_index)
            .collect();
        assert_eq!(registered, vec![chain::REGISTRANT]);
        let head = fork_choice::get_head_node(&server.store, &config).expect("head");
        assert_eq!(head.root, child.root);
    }

    /// A PQ chain through the actor: a block signed with leanXMSS, a child on
    /// its payload that is held until the envelope arrives, and the envelope,
    /// PQ's container, whose deposit request takes effect in the child's state. The stored envelope and states are PQ's, and the head is the
    /// child.
    #[tokio::test]
    async fn a_pq_chain_imports_through_the_actor() {
        use ethlambda_state_transition::beacon::pq_test_chain::{
            self as chain, Contents, Parent, Signers,
        };
        use ethlambda_types::beacon::containers::pq;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let config = chain::config(2 * spe, spe);
        let signers = Signers::new(4 * spe as usize, 64, 2 * spe);
        let anchor = chain::genesis(&signers, &config, &[]);
        let mut requests = pq::ExecutionRequests::default();
        requests.deposits.push(
            ethlambda_types::beacon::containers::electra::DepositRequest {
                pubkey: Default::default(),
                withdrawal_credentials: Default::default(),
                amount: 64_000_000_000,
                signature: Default::default(),
                index: 0,
            },
        );
        let (first, envelope) = chain::build_revealed(
            &anchor.post,
            1,
            &signers,
            &Contents::default(),
            Parent::Empty,
            &requests,
            &config,
        );
        let (child, _) = chain::build_revealed(
            &first.post,
            2,
            &signers,
            &Contents::default(),
            Parent::Full(&requests),
            &pq::ExecutionRequests::default(),
            &config,
        );

        let now = anchor.post.genesis_time() + 3 * config.seconds_per_slot;
        let backend = Arc::new(InMemoryBackend::new());
        let store = fork_choice::get_forkchoice_store(backend, anchor.post, anchor.block, &config)
            .expect("an anchor store");
        let mut server = beacon_server(store);
        fork_choice::on_tick(&mut server.store, now, &config);

        server
            .on_block(first.block.clone(), ImportTimings::default())
            .await;
        assert!(server.store.has_state(&first.root).unwrap());
        // The child builds on a payload this node has not verified: held.
        server
            .on_block(child.block.clone(), ImportTimings::default())
            .await;
        assert!(!server.store.has_state(&child.root).unwrap());
        assert!(server.envelopes.is_block_held(&child.root));

        server.receive_envelope(envelope.clone(), 0).await;
        server.settle_envelopes().await;

        assert!(server.store.has_verified_payload(&first.root));
        assert_eq!(
            server
                .store
                .get_execution_payload_envelope(&first.root)
                .unwrap(),
            Some(envelope)
        );
        let post = server
            .store
            .get_state(&child.root)
            .unwrap()
            .expect("the child's post-state");
        assert_eq!(post.fork_name(), ForkName::Pq);
        let BeaconState::Pq(inner) = &*post else {
            panic!("a PQ state")
        };
        assert_eq!(inner.pending_deposits.len(), 1);
        assert_eq!(
            inner.pending_deposits.iter().next().unwrap().amount,
            64_000_000_000
        );
        let head = fork_choice::get_head_node(&server.store, &config).expect("head");
        assert_eq!(head.root, child.root);
    }

    /// PQ has no aggregates, so the votes of the attestation subnet are what
    /// fork choice counts outside blocks. Each waits for the slot it was cast
    /// in to pass, then weighs: on two children of one block, the head is the
    /// one the core voted for.
    #[tokio::test]
    async fn pq_single_votes_choose_the_head_once_their_slot_has_passed() {
        use ethlambda_state_transition::beacon::pq_test_chain::{self as chain, Contents, Signers};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let config = chain::config(2 * spe, spe);
        let signers = Signers::new(4 * spe as usize, 16, 2 * spe);
        let anchor = chain::genesis(&signers, &config, &[]);
        let child = |graffiti: u8| {
            let contents = Contents {
                graffiti: ethlambda_types::beacon::primitives::Bytes32::repeat_byte(graffiti),
                ..Default::default()
            };
            chain::build_block(&anchor.post, 1, &signers, &contents, &config)
        };
        let mut server = beacon_server(chain::store(&anchor, &config));
        chain::tick_to(&mut server.store, 2, &config);
        let (left, right) = (child(1), child(2));
        for link in [&left, &right] {
            server
                .on_block(link.block.clone(), ImportTimings::default())
                .await;
        }
        // The one fork choice does not pick on its own.
        let head = |server: &BlockChainServer| {
            fork_choice::get_head_node(&server.store, &config)
                .expect("a head")
                .root
        };
        let voted = if head(&server) == left.root {
            &right
        } else {
            &left
        };

        let data = chain::attestation_data(&voted.post, 1, voted.root);
        let late = chain::single_attestations(&voted.post, data, &signers, |_| true);
        assert!(
            late.iter()
                .any(|vote| chain::in_core(&voted.post, 0, vote.attester_index))
        );
        for vote in &late {
            server.on_pq_attestation(vote);
            assert!(server.store.latest_message(vote.attester_index).is_some());
        }
        assert_eq!(head(&server), voted.root);

        // A vote of the slot still running is held, and applied by the tick
        // that ends it.
        let mut early = data;
        early.slot = 2;
        let state = server
            .store
            .get_state(&voted.root)
            .unwrap()
            .expect("imported");
        let votes = chain::single_attestations(&state, early, &signers, |_| true);
        let vote = &votes[0];
        server.on_pq_attestation(vote);
        assert_eq!(server.store.latest_message(vote.attester_index), None);
        chain::tick_to(&mut server.store, 3, &config);
        server.apply_ready_pq_votes();
        assert!(server.store.latest_message(vote.attester_index).is_some());
    }

    /// The actor follows a chain across the upgrade: the first PQ block, on a
    /// parent whose post-state is heze's and holds no XMSS key, imports, and a
    /// forged copy is refused before it can wait for anything.
    #[tokio::test]
    async fn the_actor_imports_the_first_pq_block_on_a_heze_parent() {
        use ethlambda_state_transition::beacon::heze_test_chain;
        use ethlambda_state_transition::beacon::pq_test_chain::{self as chain, Contents, Signers};
        use ethlambda_types::beacon::containers::SignedBeaconBlock;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let signers = Signers::new(heze_test_chain::VALIDATORS, 16, 6 * spe);
        let (anchor, config) = chain::heze_anchor(&signers, spe, spe / 2);
        let slot = config.fork_epoch(ForkName::Pq) * spe;
        let first = chain::build_block(&anchor.post, slot, &signers, &Contents::default(), &config);
        let mut server = beacon_server(chain::store(&anchor, &config));
        chain::tick_to(&mut server.store, slot, &config);

        let SignedBeaconBlock::Pq(mut forged) = first.block.clone() else {
            panic!("a PQ block")
        };
        forged.signature.0[300] ^= 1;
        assert!(matches!(
            server.precheck_before_waiting(
                &SignedBeaconBlock::Pq(forged),
                first.root,
                crate::Wait::Columns,
            ),
            Err(ethlambda_state_transition::beacon::precheck::PrecheckError::BadSignature)
        ));
        for wait in [crate::Wait::Columns, crate::Wait::Parent] {
            assert_eq!(
                server.precheck_before_waiting(&first.block, first.root, wait),
                Ok(())
            );
        }

        server
            .on_block(first.block.clone(), ImportTimings::default())
            .await;
        let post = server.store.get_state(&first.root).unwrap();
        assert_eq!(post.expect("imported").fork_name(), ForkName::Pq);
        let head = fork_choice::get_head_node(&server.store, &config).expect("head");
        assert_eq!(head.root, first.root);
    }

    /// The gloas container is not a heze block's envelope: the actor drops
    /// it against the block's bid, before it can occupy a hold.
    #[tokio::test]
    async fn a_gloas_envelope_for_a_heze_block_is_dropped() {
        use ethlambda_state_transition::beacon::heze_test_chain::{self as chain, Parent};

        let anchor = chain::anchor();
        let config = chain::config();
        let now = anchor.state.genesis_time() + (anchor.state.slot() + 1) * config.seconds_per_slot;
        let first = chain::build_on(&anchor.state, Parent::Empty, Default::default());
        let backend = Arc::new(InMemoryBackend::new());
        let store = fork_choice::get_forkchoice_store(backend, anchor.state, anchor.block, &config)
            .expect("an anchor store");
        let mut server = beacon_server(store);
        fork_choice::on_tick(&mut server.store, now, &config);
        server
            .on_block(first.block.clone(), ImportTimings::default())
            .await;

        let heze = first.envelope.as_heze().expect("built as heze");
        let as_gloas = gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload: heze.message.payload.clone(),
                execution_requests: heze
                    .message
                    .execution_requests
                    .to_gloas()
                    .expect("no registration requests"),
                builder_index: heze.message.builder_index,
                beacon_block_root: heze.message.beacon_block_root,
                parent_beacon_block_root: heze.message.parent_beacon_block_root,
            },
            signature: heze.signature,
        };
        server.receive_envelope(as_gloas, 0).await;
        server.settle_envelopes().await;
        assert!(!server.store.has_verified_payload(&first.root));
        assert!(server.envelopes.awaiting_columns.is_empty());
        assert!(server.envelopes.awaiting_engine.is_empty());

        server.receive_envelope(first.envelope.clone(), 0).await;
        server.settle_envelopes().await;
        assert!(server.store.has_verified_payload(&first.root));
    }

    /// A held block's columns and a held envelope's are asked for in one
    /// message, so each custodian hears of both in one request. One root held
    /// for both is in it twice, for the p2p layer to ask about once.
    #[tokio::test]
    async fn the_tick_asks_for_held_blocks_and_held_envelopes_in_one_message() {
        use crate::beacon_payloads::tests::zero_envelope;

        let store = beacon_store(GENESIS_TIME, 0);
        let (mut server, p2p) = crate::tests::beacon_server_recording(store);
        server.custody_columns = vec![0, 1];
        let block = crate::tests::fulu_block(H256::ZERO, 1, 1);
        let held = block.message_hash_tree_root();
        server.hold_block_for_columns(block, 1, ImportTimings::default());
        let envelope_only = H256::repeat_byte(5);
        for root in [held, envelope_only] {
            let envelope = HeldEnvelope::new(zero_envelope(root, 1), 1, 0);
            server.envelopes.awaiting_columns.insert(root, envelope);
        }
        assert!(p2p.fetches.lock().unwrap().is_empty(), "nothing asked yet");

        server.redrive_held_columns().await;

        assert_eq!(*p2p.fetch_batches.lock().unwrap(), vec![3], "one message");
        let fetches = p2p.fetches.lock().unwrap();
        let asks_about = |root| {
            let asked = fetches.iter().filter(|request| request.block_root == root);
            asked.count()
        };
        assert_eq!((asks_about(held), asks_about(envelope_only)), (2, 1));
        assert!(
            fetches
                .iter()
                .all(|request| !request.needs_block && request.columns == [0, 1])
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_gloas_block_imports_without_columns_and_is_not_held() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        server.custody_columns = (0..8).collect();

        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;

        assert!(server.store.has_state(&root(PARENT)).unwrap());
        assert!(server.blocks_awaiting_columns.is_empty());
        assert!(server.envelopes.blocks_awaiting_parent_payload.is_empty());
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_imported_block_tells_the_p2p_layer_its_state_is_ready() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        let p2p = Arc::new(crate::tests::RecordingP2P::default());
        server.p2p = Some(p2p.clone());

        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;

        assert!(server.store.has_state(&root(PARENT)).unwrap());
        assert_eq!(*p2p.states_ready.lock().unwrap(), vec![root(PARENT)]);
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_envelope_ahead_of_its_block_is_held_then_applied_when_the_block_imports() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);

        server
            .receive_envelope(case.envelope(PARENT_ENVELOPE), 0)
            .await;
        server.settle_envelopes().await;
        assert!(server.envelopes.awaiting_block.contains_key(&root(PARENT)));
        assert!(!server.store.has_verified_payload(&root(PARENT)));

        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;
        // The import only queues the look; settling is the handler's step.
        assert!(!server.store.has_verified_payload(&root(PARENT)));
        server.settle_envelopes().await;

        assert!(server.envelopes.awaiting_block.is_empty());
        assert!(server.store.has_verified_payload(&root(PARENT)));
        assert_eq!(
            server.store.beacon_block_payload_status(root(PARENT)),
            PayloadStatusEnum::Valid
        );
        assert_eq!(head(&server), (root(PARENT), PayloadStatus::Full));
    }

    /// The `on_execution_payload_envelope` cases share one anchor and one
    /// first block, so the valid case's envelope fits the invalid-full-child
    /// case's chain: the one place a block built on a FULL parent exists.
    const FULL_CHILD_CASE: &str = "on_execution_payload_envelope_invalid_full_child";
    const FULL_PARENT: &str = "218fa44746e1b5dcf132f4c9ea021b55748daea5a4c44ef23ee4e9ab29049d13";
    const FULL_CHILD: &str = "d2cd55255172490a5ce7ec8252aa4529cbafb6c6d011bbc366ab1cbb959ac670";

    fn valid_envelope_for_full_parent() -> gloas::SignedExecutionPayloadEnvelope {
        Case::new(
            "on_execution_payload_envelope",
            "on_execution_payload_envelope_valid",
        )
        .envelope("f55a87cc11448f3bae0946875a60003013a61cbcf52c903ed44dfca7ed21f322")
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_block_on_a_full_parent_waits_for_the_parents_envelope_then_imports() {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut server = case.server(12);
        server
            .on_block(case.block(FULL_PARENT), ImportTimings::default())
            .await;
        fork_choice::on_tick(&mut server.store, 24, &fixture_config());

        server
            .on_block(case.block(FULL_CHILD), ImportTimings::default())
            .await;

        // Held, not failed, and invisible to fork choice.
        assert!(!server.store.has_state(&root(FULL_CHILD)).unwrap());
        assert!(server.envelopes.is_block_held(&root(FULL_CHILD)));
        assert!(server.held_timings.contains_key(&root(FULL_CHILD)));
        assert_eq!(head(&server).0, root(FULL_PARENT));

        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        server.settle_envelopes().await;

        assert!(server.store.has_state(&root(FULL_CHILD)).unwrap());
        assert!(server.envelopes.blocks_awaiting_parent_payload.is_empty());
        assert!(!server.held_timings.contains_key(&root(FULL_CHILD)));
        assert_eq!(head(&server).0, root(FULL_CHILD));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_envelope_that_fails_verification_is_dropped_and_its_child_stays_held() {
        let case = Case::new(
            "on_execution_payload_envelope",
            "on_execution_payload_envelope_invalid_full_child",
        );
        let parent = "218fa44746e1b5dcf132f4c9ea021b55748daea5a4c44ef23ee4e9ab29049d13";
        let child = "d2cd55255172490a5ce7ec8252aa4529cbafb6c6d011bbc366ab1cbb959ac670";
        let bad_envelope = "0def44b37e6ecc5369e85346ade702d0afe9a1d63427870d488e34ee6c69d869";
        let mut server = case.server(12);
        server
            .on_block(case.block(parent), ImportTimings::default())
            .await;
        fork_choice::on_tick(&mut server.store, 24, &fixture_config());
        server
            .on_block(case.block(child), ImportTimings::default())
            .await;
        assert!(server.envelopes.is_block_held(&root(child)));

        server
            .receive_envelope(case.envelope(bad_envelope), 0)
            .await;
        server.settle_envelopes().await;

        assert!(!server.store.has_verified_payload(&root(parent)));
        assert!(server.envelopes.awaiting_block.is_empty());
        assert!(server.envelopes.awaiting_columns.is_empty());
        assert!(server.envelopes.is_block_held(&root(child)));
        assert!(!server.store.has_state(&root(child)).unwrap());
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_envelope_for_an_already_verified_payload_is_ignored() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;
        server
            .receive_envelope(case.envelope(PARENT_ENVELOPE), 0)
            .await;
        assert!(server.store.has_verified_payload(&root(PARENT)));

        server
            .receive_envelope(case.envelope(PARENT_ENVELOPE), 0)
            .await;

        assert!(server.envelopes.awaiting_block.is_empty());
        assert!(server.envelopes.awaiting_columns.is_empty());
    }

    #[test]
    fn an_envelope_waits_for_every_sampled_column_when_the_bid_has_commitments() {
        use crate::beacon_reconstruction::mask_of;
        let custody = [2, 5, 9];
        // Nothing outstanding without commitments, whatever is stored.
        assert_eq!(missing_columns_for_envelope(0, &custody, 0), None);
        // Some stored, some not: the rest are named, in custody order.
        assert_eq!(
            missing_columns_for_envelope(3, &custody, mask_of([5])),
            Some(vec![2, 9])
        );
        // A column outside the sample does not count.
        assert_eq!(
            missing_columns_for_envelope(1, &custody, mask_of([1, 2, 5])),
            Some(vec![9])
        );
        assert_eq!(
            missing_columns_for_envelope(1, &custody, mask_of([9, 5, 2])),
            None
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_stored_column_queues_only_an_envelope_that_waits_for_columns() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        let envelope = case.envelope(PARENT_ENVELOPE);

        server.note_column_stored_for_envelope(root(PARENT));
        assert!(server.envelopes.work.is_empty());

        server
            .envelopes
            .awaiting_columns
            .insert(root(PARENT), HeldEnvelope::new(envelope, 1, 0));
        server.note_column_stored_for_envelope(root(PARENT));
        assert_eq!(server.envelopes.work, VecDeque::from([root(PARENT)]));

        // Columns still missing: the look finds nothing ready, and the
        // envelope stays where it is.
        server.custody_columns = vec![3];
        server.settle_envelopes().await;
        assert!(
            server
                .envelopes
                .awaiting_columns
                .contains_key(&root(PARENT))
        );
    }

    /// Gossip validation queues an envelope for an unseen block before it
    /// reaches the signature, so the actor checks it where it parks one: a
    /// copy with the honest payload and a bad signature, arriving first, must
    /// not take the root's one slot from the honest envelope.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_bad_signature_copy_does_not_take_the_parking_slot() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;
        let block = stored_block(&server, PARENT);
        let honest = case.envelope(PARENT_ENVELOPE);
        let mut forged = honest.clone();
        forged.signature = Default::default();
        assert_ne!(forged.signature, honest.signature);

        server.hold_envelope_awaiting_columns(
            root(PARENT),
            &block,
            HeldEnvelope::new(forged, 1, 0),
            vec![],
            vec![],
        );
        assert!(server.envelopes.awaiting_columns.is_empty());

        server.hold_envelope_awaiting_columns(
            root(PARENT),
            &block,
            HeldEnvelope::new(honest.clone(), 1, 0),
            vec![],
            vec![],
        );
        assert_eq!(
            server.envelopes.awaiting_columns[&root(PARENT)].envelope,
            honest
        );
    }

    // ---------------------------------------------------------------------
    // When an envelope counts as seen, for the committee's `payload_present`.
    // ---------------------------------------------------------------------

    /// The imported block at `root_hex`, as the store holds it.
    fn stored_block(server: &BlockChainServer, root_hex: &str) -> SignedBeaconBlock {
        server
            .store
            .get_signed_block(&root(root_hex))
            .expect("store read")
            .expect("the block is imported")
    }

    /// Unix milliseconds `offset_ms` into `slot`, as an arrival time.
    fn ms_into_slot(server: &BlockChainServer, slot: u64, offset_ms: u64) -> u64 {
        let config = server.store.config();
        config.genesis_time_ms() + slot * config.slot_duration_ms + offset_ms
    }

    /// How far into a slot an envelope is due.
    fn payload_due(server: &BlockChainServer) -> u64 {
        fork_choice::get_payload_due_ms(&server.store.config())
    }

    /// The arrival, past genesis, `ms_into_slot` names.
    fn since_genesis(server: &BlockChainServer, unix_ms: u64) -> u64 {
        unix_ms - server.store.config().genesis_time_ms()
    }

    /// What `GET payload_attestation_data` answers as `payload_present` for
    /// the block at `root_hex` and `slot`: the record, against the deadline
    /// the endpoint reads.
    fn payload_present(server: &BlockChainServer, root_hex: &str, slot: u64) -> bool {
        let due = fork_choice::payload_due_ms_since_genesis(slot, &server.store.config());
        server
            .store
            .beacon_envelope_seen_ms(&root(root_hex))
            .is_some_and(|seen| seen < due)
    }

    /// The bug this guards: an envelope that came on time but was parked for
    /// its columns used to be recorded only once it verified, so a committee
    /// member asked in between voted `payload_present = false`.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_envelope_parked_for_columns_is_seen_from_its_arrival() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        server.custody_columns = vec![3];
        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;
        let block = stored_block(&server, PARENT);
        let arrival = ms_into_slot(&server, 1, payload_due(&server) - 1);

        server.hold_envelope_awaiting_columns(
            root(PARENT),
            &block,
            HeldEnvelope::new(case.envelope(PARENT_ENVELOPE), 1, arrival),
            vec![3],
            vec![],
        );

        assert!(
            server
                .envelopes
                .awaiting_columns
                .contains_key(&root(PARENT))
        );
        assert!(!server.custody_columns_present(1, &root(PARENT)));
        assert!(!server.store.has_verified_payload(&root(PARENT)));
        assert_eq!(
            server.store.beacon_envelope_seen_ms(&root(PARENT)),
            Some(since_genesis(&server, arrival))
        );
        assert!(payload_present(&server, PARENT, 1));

        // The columns come in after the deadline: the envelope verifies
        // then, and is still seen from when it arrived.
        server.custody_columns.clear();
        server.note_column_stored_for_envelope(root(PARENT));
        server.settle_envelopes().await;
        assert!(server.store.has_verified_payload(&root(PARENT)));
        assert_eq!(
            server.store.beacon_envelope_seen_ms(&root(PARENT)),
            Some(since_genesis(&server, arrival))
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_late_envelope_parked_for_columns_is_not_present() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;
        let block = stored_block(&server, PARENT);
        // The deadline itself is already late.
        let arrival = ms_into_slot(&server, 1, payload_due(&server));

        server.hold_envelope_awaiting_columns(
            root(PARENT),
            &block,
            HeldEnvelope::new(case.envelope(PARENT_ENVELOPE), 1, arrival),
            vec![],
            vec![],
        );

        assert!(
            server
                .envelopes
                .awaiting_columns
                .contains_key(&root(PARENT))
        );
        assert!(!payload_present(&server, PARENT, 1));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_bad_signature_or_a_bid_mismatch_is_never_seen() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;
        let block = stored_block(&server, PARENT);
        let on_time = ms_into_slot(&server, 1, 0);
        let honest = case.envelope(PARENT_ENVELOPE);

        // Dropped where it would park: the signature does not hold.
        let mut bad_signature = honest.clone();
        bad_signature.signature = Default::default();
        server.hold_envelope_awaiting_columns(
            root(PARENT),
            &block,
            HeldEnvelope::new(bad_signature, 1, on_time),
            vec![],
            vec![],
        );
        assert!(server.envelopes.awaiting_columns.is_empty());
        assert_eq!(server.store.beacon_envelope_seen_ms(&root(PARENT)), None);

        // Dropped before either place that records: not the bid's payload.
        let mut mismatched = honest;
        mismatched.message.payload.gas_limit += 1;
        server.receive_envelope(mismatched, on_time).await;
        server.settle_envelopes().await;
        assert!(!server.store.has_verified_payload(&root(PARENT)));
        assert_eq!(server.store.beacon_envelope_seen_ms(&root(PARENT)), None);
    }

    /// Envelopes the builder signed, matching the bid, whose payload breaks a
    /// gossip rule the parking check does not read (the post-state's parent
    /// hash, timestamp or withdrawals, the block's parent root, and with any
    /// of them the block hash): parked, since only the signature gates that,
    /// but not seen.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_signed_envelope_that_fails_the_gossip_rules_is_parked_but_not_seen() {
        for (case_name, envelope_hex) in [
            (
                "on_execution_payload_envelope_wrong_withdrawals",
                "53ad2dcb755933b9b1979c166a5acf23119403a95610afc2ee160ba37655bed6",
            ),
            (
                "on_execution_payload_envelope_wrong_timestamp",
                "6f01c7a3650a6eade38f4f9dfd1ec434ad8cdc7078398b6c07bae68260d12a3d",
            ),
            (
                "on_execution_payload_envelope_wrong_parent_hash",
                "e64321f131e4876d70d2792a74085c04808f3ee0237e115d80f3032280b4d3b0",
            ),
            (
                "on_execution_payload_envelope_wrong_parent_beacon_block_root",
                "889305e768318274148c34a149832874fe8f1a5edf0c72b27181df0f9da00860",
            ),
        ] {
            let case = Case::new("on_execution_payload_envelope", case_name);
            let mut server = case.server(12);
            server
                .on_block(case.block(FULL_PARENT), ImportTimings::default())
                .await;
            let block = stored_block(&server, FULL_PARENT);
            let on_time = ms_into_slot(&server, 1, 0);

            server.hold_envelope_awaiting_columns(
                root(FULL_PARENT),
                &block,
                HeldEnvelope::new(case.envelope(envelope_hex), 1, on_time),
                vec![],
                vec![],
            );

            assert!(
                server
                    .envelopes
                    .awaiting_columns
                    .contains_key(&root(FULL_PARENT)),
                "{case_name}: the builder signed it, so it parks"
            );
            assert_eq!(
                server.store.beacon_envelope_seen_ms(&root(FULL_PARENT)),
                None,
                "{case_name}"
            );
        }
    }

    /// The same envelope waiting in both pre-import queues: the earlier
    /// arrival, in `awaiting_block`, is the one recorded, though
    /// `awaiting_import` is drained first.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn the_earliest_held_copy_is_the_one_seen() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        let envelope = case.envelope(PARENT_ENVELOPE);
        let earlier = ms_into_slot(&server, 1, 100);
        let later = ms_into_slot(&server, 1, 900);
        assert!(900 < payload_due(&server));
        server.envelopes.awaiting_block.insert(
            root(PARENT),
            vec![HeldEnvelope::new(envelope.clone(), 1, earlier)],
        );
        server
            .envelopes
            .awaiting_import
            .insert(root(PARENT), vec![HeldEnvelope::new(envelope, 1, later)]);

        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;
        server.settle_envelopes().await;

        assert!(server.store.has_verified_payload(&root(PARENT)));
        assert_eq!(
            server.store.beacon_envelope_seen_ms(&root(PARENT)),
            Some(since_genesis(&server, earlier))
        );
    }

    /// The gossip rule the actor's other checks leave out: the payload must
    /// hash to its block hash (consensus-specs #5770). A field no bid, block
    /// or post-state rule reads (the execution state root) changes only that.
    /// The record's caller vouches for the signature, so this calls the
    /// record directly.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_payload_that_does_not_hash_to_its_block_hash_is_not_seen() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;
        let block = stored_block(&server, PARENT);
        let on_time = ms_into_slot(&server, 1, 0);
        let honest = case.envelope(PARENT_ENVELOPE);
        let mut rehashed = honest.clone();
        rehashed.message.payload.state_root = H256::repeat_byte(0x42);
        let bid = crate::beacon_payloads::bid_of(&block).expect("a gloas block");
        assert!(envelope_matches_bid(
            &rehashed.clone().into(),
            bid,
            ForkName::Gloas,
            1
        ));

        server.record_envelope_seen(&block, &HeldEnvelope::new(rehashed, 1, on_time));
        assert_eq!(server.store.beacon_envelope_seen_ms(&root(PARENT)), None);

        server.record_envelope_seen(&block, &HeldEnvelope::new(honest, 1, on_time));
        assert_eq!(
            server.store.beacon_envelope_seen_ms(&root(PARENT)),
            Some(since_genesis(&server, on_time))
        );
    }

    /// Holding a gossiped envelope for its columns asks peers and the execution
    /// client for them. Holding this node's own, whose columns it published and
    /// is handing over too, asks neither; if they have not landed by the next
    /// slot's redrive, peers are asked after all.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_own_envelope_is_held_without_asking_for_its_columns() {
        for (columns, asks) in [
            (EnvelopeColumns::HandedOver, 0),
            (EnvelopeColumns::NotHeld, 1),
        ] {
            let case = Case::new("get_head", TIEBREAK);
            let mut server = case.server(12);
            let (client, mock) =
                mock_engine(status_json("VALID", None), status_json("SYNCING", None)).await;
            server.engine = Some(client);
            let p2p = Arc::new(crate::tests::RecordingP2P::default());
            server.p2p = Some(p2p.clone());
            server.custody_columns = vec![3];
            server
                .on_block(case.block(PARENT), ImportTimings::default())
                .await;
            let fetches_before = p2p.fetches.lock().unwrap().len();
            let block = stored_block(&server, PARENT);
            let slot = block.slot();
            let held = HeldEnvelope {
                columns,
                ..HeldEnvelope::new(case.envelope(PARENT_ENVELOPE), slot, 0)
            };

            let commitments = vec![KzgCommitment::default()];
            server.hold_envelope_awaiting_columns(root(PARENT), &block, held, vec![3], commitments);

            assert!(
                server
                    .envelopes
                    .awaiting_columns
                    .contains_key(&root(PARENT))
            );
            let fetches = || p2p.fetches.lock().unwrap().len() - fetches_before;
            assert_eq!(fetches(), asks, "{columns:?}: peers");
            // The ask runs on a task of its own: wait for the one expected, or
            // long enough that one sent by mistake would have shown up.
            for _ in 0..50 {
                if asks > 0 && count(&mock, "engine_getBlobsV2") == asks {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(
                count(&mock, "engine_getBlobsV2"),
                asks,
                "{columns:?}: the execution client"
            );

            // What `redrive_held_columns` then asks peers for.
            assert_eq!(
                server.redrive_envelopes_awaiting_columns(),
                vec![(root(PARENT), vec![3])],
                "{columns:?}: the redrive"
            );
        }
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn unmatched_envelopes_are_capped_per_slot_and_per_root() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        let envelope = case.envelope(PARENT_ENVELOPE);
        let with_root = |byte: u8| {
            let mut envelope = envelope.clone();
            envelope.message.beacon_block_root = H256::repeat_byte(byte);
            envelope
        };

        for byte in 1..=MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT as u8 + 2 {
            server.receive_envelope(with_root(byte), 0).await;
        }
        // A second delivery of a held root changes nothing.
        server.receive_envelope(with_root(1), 0).await;

        assert_eq!(
            server.envelopes.awaiting_block.len(),
            MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT
        );
        assert!(
            server
                .envelopes
                .awaiting_block
                .contains_key(&H256::repeat_byte(1))
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn blocks_held_for_one_parents_payload_are_capped() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        let child = case.block(CHILD);
        for extra in 0..MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD as u64 + 2 {
            let mut block = child.clone();
            if let SignedBeaconBlock::Gloas(inner) = &mut block {
                inner.message.slot += extra;
            }
            server.hold_block_for_parent_payload(block, ImportTimings::default());
        }

        let held = &server.envelopes.blocks_awaiting_parent_payload;
        assert_eq!(held.len(), 1);
        assert_eq!(
            held[&child.parent_root()].len(),
            MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD
        );
        assert_eq!(
            server.held_timings.len(),
            MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD
        );
    }

    /// A proposer signing several blocks for one slot on an unverified FULL
    /// parent gets one of them held, not one per copy: gossip queues each of
    /// them, so without this they would fill the cap, and a block another
    /// proposer built on the same parent would be dropped.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn one_block_per_slot_and_proposer_is_held_for_a_parents_payload() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        let child = case.block(CHILD);
        let SignedBeaconBlock::Gloas(inner) = &child else {
            panic!("the fixture's child is a gloas block");
        };
        let (slot, proposer) = (inner.message.slot, inner.message.proposer_index);
        for byte in 0..MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD as u8 + 2 {
            let mut equivocation = child.clone();
            if let SignedBeaconBlock::Gloas(inner) = &mut equivocation {
                inner.message.state_root = H256::repeat_byte(byte);
            }
            server.hold_block_for_parent_payload(equivocation, ImportTimings::default());
        }
        let mut other_proposer = child.clone();
        if let SignedBeaconBlock::Gloas(inner) = &mut other_proposer {
            inner.message.slot += 1;
            inner.message.proposer_index += 1;
        }
        server.hold_block_for_parent_payload(other_proposer, ImportTimings::default());

        let held = &server.envelopes.blocks_awaiting_parent_payload[&child.parent_root()];
        let mut children: Vec<HeldChild> = held.values().copied().collect();
        children.sort_by_key(|child| child.slot);
        assert_eq!(
            children,
            vec![
                HeldChild {
                    slot,
                    proposer_index: proposer,
                },
                HeldChild {
                    slot: slot + 1,
                    proposer_index: proposer + 1,
                },
            ]
        );
        assert_eq!(server.held_timings.len(), 2);
    }

    #[test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    fn finality_evicts_all_three_queues() {
        // The finalized slot is fixed at init, so the queues are filled
        // directly around it.
        let mut server = beacon_server(beacon_store(GENESIS_TIME, 10));
        let envelope = Case::new("get_head", TIEBREAK).envelope(PARENT_ENVELOPE);
        let held = |slot: u64| HeldEnvelope::new(envelope.clone(), slot, 0);
        let queues = &mut server.envelopes;
        queues
            .awaiting_block
            .insert(H256::repeat_byte(1), vec![held(9)]);
        queues
            .awaiting_block
            .insert(H256::repeat_byte(2), vec![held(11)]);
        queues
            .awaiting_columns
            .insert(H256::repeat_byte(3), held(9));
        queues
            .awaiting_columns
            .insert(H256::repeat_byte(4), held(10));
        let parent = H256::repeat_byte(5);
        queues.blocks_awaiting_parent_payload.insert(
            parent,
            HashMap::from([
                (H256::repeat_byte(6), held_child(10)),
                (H256::repeat_byte(7), held_child(11)),
            ]),
        );
        server
            .held_timings
            .insert(H256::repeat_byte(6), ImportTimings::default());

        server.evict_envelope_queues_at_or_below_finality();

        let queues = &server.envelopes;
        assert_eq!(
            queues.awaiting_block.keys().collect::<Vec<_>>(),
            vec![&H256::repeat_byte(2)]
        );
        // The finalized slot itself stays: its children may name it as FULL.
        assert_eq!(
            queues.awaiting_columns.keys().collect::<Vec<_>>(),
            vec![&H256::repeat_byte(4)]
        );
        assert_eq!(
            queues.blocks_awaiting_parent_payload[&parent],
            HashMap::from([(H256::repeat_byte(7), held_child(11))])
        );
        assert!(!server.held_timings.contains_key(&H256::repeat_byte(6)));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_forged_envelope_for_a_root_does_not_evict_the_honest_one() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        let honest = case.envelope(PARENT_ENVELOPE);
        let forged = |gas_limit: u64| {
            let mut envelope = honest.clone();
            envelope.message.payload.gas_limit = gas_limit;
            envelope
        };

        // The forgeries arrive first and fill what the root may hold, bar one.
        for gas_limit in 1..MAX_ENVELOPES_PER_UNMATCHED_ROOT as u64 {
            server.receive_envelope(forged(gas_limit), 0).await;
        }
        server.receive_envelope(honest.clone(), 0).await;
        // A re-delivery of the honest one and a surplus forgery add nothing.
        server.receive_envelope(honest.clone(), 0).await;
        server.receive_envelope(forged(99), 0).await;
        assert_eq!(
            server.envelopes.awaiting_block[&root(PARENT)].len(),
            MAX_ENVELOPES_PER_UNMATCHED_ROOT
        );

        server
            .on_block(case.block(PARENT), ImportTimings::default())
            .await;
        server.settle_envelopes().await;

        assert!(server.store.has_verified_payload(&root(PARENT)));
        assert!(server.envelopes.awaiting_block.is_empty());
    }

    #[test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    fn the_finalized_blocks_own_envelope_survives_eviction() {
        // Finalized at slot 10, so the finalized root is the zero anchor of
        // `beacon_store`.
        let mut server = beacon_server(beacon_store(GENESIS_TIME, 10));
        let envelope = Case::new("get_head", TIEBREAK).envelope(PARENT_ENVELOPE);
        let finalized_root = server.store.latest_finalized().unwrap().root;
        server.envelopes.awaiting_block.insert(
            finalized_root,
            vec![HeldEnvelope::new(envelope.clone(), 3, 0)],
        );
        server
            .envelopes
            .awaiting_columns
            .insert(finalized_root, HeldEnvelope::new(envelope, 3, 0));

        server.evict_envelope_queues_at_or_below_finality();

        assert!(
            server
                .envelopes
                .awaiting_block
                .contains_key(&finalized_root)
        );
        assert!(
            server
                .envelopes
                .awaiting_columns
                .contains_key(&finalized_root)
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_block_held_for_its_parents_payload_asks_p2p_for_the_envelope() {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let state_server = case.server(12);
        let (mut server, p2p) = crate::tests::beacon_server_recording(state_server.store.clone());
        server
            .on_block(case.block(FULL_PARENT), ImportTimings::default())
            .await;
        fork_choice::on_tick(&mut server.store, 24, &fixture_config());

        server
            .on_block(case.block(FULL_CHILD), ImportTimings::default())
            .await;

        let fetches = p2p.fetches.lock().unwrap();
        assert!(fetches.iter().any(|request| request.needs_envelope
            && !request.needs_block
            && request.block_root == root(FULL_PARENT)));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_dropped_block_takes_its_pending_children_with_it() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        let child = case.block(CHILD);
        let held_roots: Vec<H256> = (0..MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD as u64)
            .map(|extra| {
                let mut block = child.clone();
                if let SignedBeaconBlock::Gloas(inner) = &mut block {
                    inner.message.slot += extra;
                }
                let block_root = block.message_hash_tree_root();
                server.hold_block_for_parent_payload(block, ImportTimings::default());
                block_root
            })
            .collect();
        assert_eq!(held_roots.len(), MAX_BLOCKS_HELD_PER_PARENT_PAYLOAD);

        // One more, with a child pending on it: the cap drops the block and
        // the child goes too.
        let mut surplus = child.clone();
        if let SignedBeaconBlock::Gloas(inner) = &mut surplus {
            inner.message.slot += 50;
        }
        let surplus_root = surplus.message_hash_tree_root();
        let pending_child = H256::repeat_byte(0xcc);
        server.pending_blocks.insert(
            surplus_root,
            std::collections::HashSet::from([pending_child]),
        );
        server
            .pending_block_parents
            .insert(pending_child, surplus_root);

        server.hold_block_for_parent_payload(surplus, ImportTimings::default());

        assert!(server.pending_blocks.is_empty());
        assert!(server.pending_block_parents.is_empty());
    }

    /// A held child asks for its parent's envelope at once whatever its
    /// source: a synced block may be a by-root answer or a cascade
    /// release, which no range batch is bringing an envelope for.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_held_child_asks_for_the_envelope_at_once_whatever_its_source() {
        for (source, asks) in [
            (Some(BlockSource::Sync), 1),
            (Some(BlockSource::ByRoot), 1),
            (Some(BlockSource::Gossip), 1),
            (None, 1),
        ] {
            let case = Case::new("get_head", TIEBREAK);
            let mut server = case.server(12);
            let p2p = std::sync::Arc::new(crate::tests::RecordingP2P::default());
            server.p2p = Some(p2p.clone());
            let child = case.block(CHILD);
            let parent = child.parent_root();

            let timings = ImportTimings {
                source,
                ..ImportTimings::default()
            };
            server.hold_block_for_parent_payload(child, timings);

            let fetches = p2p.fetches.lock().unwrap();
            assert_eq!(fetches.len(), asks, "source {source:?}");
            assert!(fetches.iter().all(|request| request.needs_envelope
                && !request.needs_block
                && request.block_root == parent));
        }
    }

    /// A stored, unimported gloas block at `slot_offset` past the fixture
    /// child's slot, whose bid names the valid envelope's payload, and that
    /// envelope rewritten to belong to it. The stand-in for one block of a
    /// range batch.
    fn stored_block_with_matching_envelope(
        server: &mut BlockChainServer,
        slot_offset: u64,
    ) -> (H256, gloas::SignedExecutionPayloadEnvelope) {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut envelope = valid_envelope_for_full_parent();
        let mut block = case.block(FULL_CHILD);
        let SignedBeaconBlock::Gloas(inner) = &mut block else {
            unreachable!("the fixture block is a gloas block");
        };
        inner.message.slot += slot_offset;
        let slot = inner.message.slot;
        let bid = &mut inner.message.body.signed_execution_payload_bid.message;
        bid.builder_index = envelope.message.builder_index;
        bid.block_hash = envelope.message.payload.block_hash;
        bid.prev_randao = envelope.message.payload.prev_randao;
        bid.gas_limit = envelope.message.payload.gas_limit;
        bid.execution_requests_root = envelope.message.execution_requests.hash_tree_root();
        bid.blob_kzg_commitments = Default::default();
        envelope.message.payload.slot_number = slot;
        let block_root = block.message_hash_tree_root();
        envelope.message.beacon_block_root = block_root;
        server
            .store
            .insert_pending_block(block_root, block)
            .expect("pending block stores");
        (block_root, envelope)
    }

    /// Range catch-up: a batch's later blocks are stored but unimported when
    /// their envelopes arrive, all in one arrival slot. The per-arrival-slot
    /// cap is for roots nobody has vouched for, so none of these may count
    /// against it.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn envelopes_for_stored_blocks_are_kept_outside_the_per_slot_cap() {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut server = case.server(12);
        let count = MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT as u64 * 3;
        let mut roots = Vec::new();
        let mut envelopes = Vec::new();
        for offset in 0..count {
            let (block_root, envelope) = stored_block_with_matching_envelope(&mut server, offset);
            roots.push(block_root);
            envelopes.push(envelope);
        }

        for envelope in envelopes {
            server.receive_envelope(envelope, 0).await;
            server.settle_envelopes().await;
        }

        for block_root in &roots {
            assert!(
                server.envelopes.awaiting_import.contains_key(block_root),
                "every stored block keeps its envelope"
            );
        }
        assert!(server.envelopes.awaiting_block.is_empty());

        // The cap still binds roots nothing is stored for.
        let stranger = valid_envelope_for_full_parent();
        for byte in 1..=MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT as u8 + 2 {
            let mut envelope = stranger.clone();
            envelope.message.beacon_block_root = H256::repeat_byte(byte);
            server.receive_envelope(envelope, 0).await;
        }
        assert_eq!(
            server.envelopes.awaiting_block.len(),
            MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_envelope_that_contradicts_the_stored_bid_is_dropped() {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut server = case.server(12);
        let (block_root, mut envelope) = stored_block_with_matching_envelope(&mut server, 0);
        envelope.message.payload.gas_limit += 1;

        server.receive_envelope(envelope, 0).await;

        assert!(server.envelopes.awaiting_import.is_empty());
        assert!(!server.envelopes.awaiting_block.contains_key(&block_root));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_envelope_held_for_a_stored_block_goes_with_the_block() {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut server = case.server(12);
        let (block_root, envelope) = stored_block_with_matching_envelope(&mut server, 0);
        server.receive_envelope(envelope, 0).await;
        assert!(server.envelopes.awaiting_import.contains_key(&block_root));

        server.discard_pending_subtree(block_root);

        assert!(server.envelopes.awaiting_import.is_empty());
    }

    /// The whole catch-up chain imports on deliveries alone: the child arrives
    /// ahead of its parent, then the parent, then the parent's envelope, and
    /// the clock is not ticked in between.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn catch_up_imports_the_chain_without_a_tick() {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut server = case.server(24);
        let p2p = std::sync::Arc::new(crate::tests::RecordingP2P::default());
        server.p2p = Some(p2p.clone());
        let time_before = server.store.ms_since_genesis();

        let timings = || ImportTimings {
            source: Some(BlockSource::Sync),
            ..ImportTimings::default()
        };
        server.on_block(case.block(FULL_CHILD), timings()).await;
        server.on_block(case.block(FULL_PARENT), timings()).await;
        assert!(server.envelopes.is_block_held(&root(FULL_CHILD)));
        // Asked for at once, though the child came from sync.
        assert!(
            p2p.fetches
                .lock()
                .unwrap()
                .iter()
                .any(|request| request.needs_envelope && request.block_root == root(FULL_PARENT))
        );

        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        server.settle_envelopes().await;

        assert!(server.store.has_state(&root(FULL_CHILD)).unwrap());
        assert!(server.envelopes.blocks_awaiting_parent_payload.is_empty());
        assert_eq!(server.store.ms_since_genesis(), time_before);
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_held_envelope_for_the_parent_suppresses_the_immediate_ask() {
        let case = Case::new("get_head", TIEBREAK);
        let mut server = case.server(12);
        let p2p = std::sync::Arc::new(crate::tests::RecordingP2P::default());
        server.p2p = Some(p2p.clone());
        let child = case.block(CHILD);
        let envelope = case.envelope(PARENT_ENVELOPE);
        server
            .envelopes
            .awaiting_import
            .insert(child.parent_root(), vec![HeldEnvelope::new(envelope, 0, 0)]);

        server.hold_block_for_parent_payload(child, ImportTimings::default());

        assert!(p2p.fetches.lock().unwrap().is_empty());
    }

    #[test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    fn awaiting_import_keeps_the_lowest_slots_when_over_its_cap() {
        let mut queues = EnvelopeQueues::default();
        let envelope = Case::new("get_head", TIEBREAK).envelope(PARENT_ENVELOPE);
        let total = MAX_ENVELOPES_AWAITING_IMPORT as u64 + 5;
        for slot in 0..total {
            let mut root_bytes = [0u8; 32];
            root_bytes[..8].copy_from_slice(&slot.to_be_bytes());
            queues.awaiting_import.insert(
                H256(root_bytes),
                vec![HeldEnvelope::new(envelope.clone(), slot, 0)],
            );
        }

        queues.trim_awaiting_import();

        let mut kept: Vec<u64> = queues
            .awaiting_import
            .values()
            .flatten()
            .map(|held| held.slot)
            .collect();
        kept.sort();
        assert_eq!(
            kept,
            (0..MAX_ENVELOPES_AWAITING_IMPORT as u64).collect::<Vec<_>>()
        );
    }

    #[test]
    fn each_slot_re_asks_for_the_envelope_of_a_parent_with_held_children() {
        let (mut server, p2p) =
            crate::tests::beacon_server_recording(beacon_store(GENESIS_TIME, 0));
        let parent = H256::repeat_byte(5);
        server.envelopes.blocks_awaiting_parent_payload.insert(
            parent,
            HashMap::from([(H256::repeat_byte(6), held_child(3))]),
        );

        server.redrive_missing_envelopes();
        server.redrive_missing_envelopes();

        let fetches = p2p.fetches.lock().unwrap();
        assert_eq!(fetches.len(), 2, "one ask per call, so one per slot");
        assert!(fetches.iter().all(|request| request.needs_envelope
            && !request.needs_block
            && request.block_root == parent));
    }

    #[test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    fn a_parent_whose_envelope_is_already_held_is_not_asked_for() {
        let (mut server, p2p) =
            crate::tests::beacon_server_recording(beacon_store(GENESIS_TIME, 0));
        let envelope = Case::new("get_head", TIEBREAK).envelope(PARENT_ENVELOPE);
        let parent = H256::repeat_byte(5);
        server.envelopes.blocks_awaiting_parent_payload.insert(
            parent,
            HashMap::from([(H256::repeat_byte(6), held_child(3))]),
        );
        server
            .envelopes
            .awaiting_block
            .insert(parent, vec![HeldEnvelope::new(envelope, 0, 0)]);

        server.redrive_missing_envelopes();

        assert!(p2p.fetches.lock().unwrap().is_empty());
    }

    #[test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    fn an_unmatched_envelope_ages_out_after_the_ttl() {
        // The store clock reads slot 10.
        let mut server = beacon_server(crate::tests::beacon_store_at_slot_10());
        let envelope = Case::new("get_head", TIEBREAK).envelope(PARENT_ENVELOPE);
        let fresh = H256::repeat_byte(1);
        let stale = H256::repeat_byte(2);
        let fresh_slot = 10 - ENVELOPE_AWAITING_BLOCK_TTL_SLOTS;
        server.envelopes.awaiting_block.insert(
            fresh,
            vec![HeldEnvelope::new(envelope.clone(), fresh_slot, 0)],
        );
        server
            .envelopes
            .awaiting_block
            .insert(stale, vec![HeldEnvelope::new(envelope, fresh_slot - 1, 0)]);

        server.evict_envelope_queues_at_or_below_finality();

        assert!(server.envelopes.awaiting_block.contains_key(&fresh));
        assert!(!server.envelopes.awaiting_block.contains_key(&stale));
    }

    #[test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    fn the_unmatched_queue_is_bounded_across_slots_by_the_ttl() {
        // Fill every slot the TTL keeps to the per-slot cap and per-root cap,
        // then read off the most the queue can hold.
        let mut server = beacon_server(crate::tests::beacon_store_at_slot_10());
        let envelope = Case::new("get_head", TIEBREAK).envelope(PARENT_ENVELOPE);
        for slot in 0..=10u64 {
            for byte in 0..MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT as u8 {
                let mut root_bytes = [0u8; 32];
                root_bytes[0] = slot as u8;
                root_bytes[1] = byte;
                server.envelopes.awaiting_block.insert(
                    H256(root_bytes),
                    vec![HeldEnvelope::new(envelope.clone(), slot, 0)],
                );
            }
        }

        server.evict_envelope_queues_at_or_below_finality();

        let kept: usize = server.envelopes.awaiting_block.values().map(Vec::len).sum();
        assert_eq!(
            kept,
            (ENVELOPE_AWAITING_BLOCK_TTL_SLOTS as usize + 1)
                * MAX_ENVELOPES_AWAITING_BLOCK_PER_SLOT
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_payload_attestation_message_is_applied_without_a_second_signature_check() {
        let case = Case::new(
            "on_payload_attestation_message",
            "on_payload_attestation_message_valid",
        );
        let block = "218fa44746e1b5dcf132f4c9ea021b55748daea5a4c44ef23ee4e9ab29049d13";
        let message_name = "payload_attestation_message_0x4cdecd4b03746453611fd550fdb14c4fcd7e3e39be87a812d78506f548e451d6";
        let mut server = case.server(12);
        server
            .on_block(case.block(block), ImportTimings::default())
            .await;
        let mut message =
            gloas::PayloadAttestationMessage::from_ssz_bytes(&case.bytes(message_name))
                .expect("message decodes");
        // Whoever sends the actor a vote verified it already. A signature that
        // cannot verify shows the actor does not pay for a second check.
        message.signature = Default::default();
        let before = server.store.time_ms().unwrap();
        assert!(
            server
                .store
                .payload_timeliness_vote(&root(block))
                .expect("votes exist")
                .iter()
                .all(Option::is_none)
        );

        server.apply_payload_attestation_message(
            &message.into(),
            &ethlambda_network_api::BlockArrival::now(),
        );

        assert!(server.store.time_ms().unwrap() >= before);
        assert!(
            server
                .store
                .payload_timeliness_vote(&root(block))
                .expect("votes exist")
                .contains(&Some(true))
        );
    }

    // ---------------------------------------------------------------------
    // The execution client's part: newPayloadV5 on envelope import and
    // forkchoiceUpdated for a gloas head.
    // ---------------------------------------------------------------------

    use ethlambda_engine::{EngineClient, JwtSecret};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    /// What the mock execution client answers and has been asked.
    #[derive(Default)]
    pub(crate) struct MockState {
        /// The `payloadStatus` object every `engine_newPayload*` answers with:
        /// a gloas envelope's V5 and a pre-gloas block's V4 alike.
        new_payload: String,
        /// The `payloadStatus` object `engine_forkchoiceUpdated*` answers with.
        forkchoice: String,
        /// Request bodies, in arrival order.
        requests: Vec<String>,
    }

    pub(crate) fn status_json(status: &str, latest_valid_hash: Option<H256>) -> String {
        let hash = latest_valid_hash.map_or("null".to_string(), |hash| format!("\"{hash:?}\""));
        format!(r#"{{"status":"{status}","latestValidHash":{hash},"validationError":null}}"#)
    }

    /// A hand-rolled JSON-RPC server answering by method name, like
    /// `ethlambda-engine`'s wire smoke tests but for many requests.
    ///
    /// Shared with the block import tests in `lib.rs`, which ask V4 about a
    /// fulu block's payload, so every `engine_newPayload*` gets `new_payload`.
    pub(crate) async fn mock_engine(
        new_payload: String,
        forkchoice: String,
    ) -> (EngineClient, Arc<std::sync::Mutex<MockState>>) {
        let state = Arc::new(std::sync::Mutex::new(MockState {
            new_payload,
            forkchoice,
            requests: Vec::new(),
        }));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let addr = listener.local_addr().expect("bound address");
        let shared = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    let mut pending: Vec<u8> = Vec::new();
                    loop {
                        // One request: headers up to the blank line, then
                        // `Content-Length` bytes of body.
                        let (head_end, body_len) = loop {
                            if let Some(end) =
                                pending.windows(4).position(|window| window == b"\r\n\r\n")
                            {
                                let head = String::from_utf8_lossy(&pending[..end]).to_lowercase();
                                let len = head
                                    .lines()
                                    .find_map(|line| line.strip_prefix("content-length:"))
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                break (end + 4, len);
                            }
                            let mut chunk = [0u8; 16 * 1024];
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => pending.extend_from_slice(&chunk[..read]),
                            }
                        };
                        while pending.len() < head_end + body_len {
                            let mut chunk = [0u8; 16 * 1024];
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => pending.extend_from_slice(&chunk[..read]),
                            }
                        }
                        let body = String::from_utf8_lossy(&pending[head_end..head_end + body_len])
                            .to_string();
                        pending.drain(..head_end + body_len);

                        let result = {
                            let mut state = shared.lock().unwrap();
                            state.requests.push(body.clone());
                            if body.contains("engine_newPayload") {
                                state.new_payload.clone()
                            } else {
                                state.forkchoice.clone()
                            }
                        };
                        let result = if body.contains("engine_newPayload") {
                            result
                        } else {
                            format!(r#"{{"payloadStatus":{result},"payloadId":null}}"#)
                        };
                        let payload = if result == "ERROR" {
                            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"mock failure"}}"#.to_string()
                        } else {
                            format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#)
                        };
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        );
                        if socket.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let client = EngineClient::new(format!("http://{addr}"), JwtSecret::new([0x0f; 32]))
            .expect("a client");
        (client, state)
    }

    pub(crate) fn methods(state: &Arc<std::sync::Mutex<MockState>>) -> Vec<String> {
        state
            .lock()
            .unwrap()
            .requests
            .iter()
            .map(|body| {
                let rest = body.split("\"method\":\"").nth(1).expect("a method");
                rest.split('"').next().expect("closing quote").to_string()
            })
            .collect()
    }

    /// The `on_execution_payload_envelope` chain: a parent (FULL once its
    /// envelope is applied) and a child that builds on the FULL parent, held
    /// until the envelope verifies.
    async fn server_with_held_child(client: EngineClient) -> BlockChainServer {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut server = case.server(12);
        server.engine = Some(client);
        server
            .on_block(case.block(FULL_PARENT), ImportTimings::default())
            .await;
        fork_choice::on_tick(&mut server.store, 24, &fixture_config());
        server
            .on_block(case.block(FULL_CHILD), ImportTimings::default())
            .await;
        assert!(server.envelopes.is_block_held(&root(FULL_CHILD)));
        server
    }

    fn payload_hash(envelope: &gloas::SignedExecutionPayloadEnvelope) -> H256 {
        envelope.message.payload.block_hash
    }

    /// The actor's import of an envelope is what publishes `execution_payload`,
    /// and `execution_payload_available` right after it.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_imported_envelope_emits_execution_payload_then_available() {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut server = case.server(12);
        server
            .on_block(case.block(FULL_PARENT), ImportTimings::default())
            .await;
        let mut rx = server.events.subscribe();
        let envelope = valid_envelope_for_full_parent();
        let builder_index = envelope.message.builder_index;
        let block_hash = payload_hash(&envelope);

        server.receive_envelope(envelope, 0).await;

        let payload_events: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter(|event| {
                matches!(
                    event,
                    crate::ChainEvent::ExecutionPayload(_)
                        | crate::ChainEvent::ExecutionPayloadAvailable(_)
                )
            })
            .collect();
        let slot = server
            .store
            .block_slot_and_state_root(&root(FULL_PARENT))
            .expect("the parent is imported")
            .0;
        match payload_events.as_slice() {
            [
                crate::ChainEvent::ExecutionPayload(payload),
                crate::ChainEvent::ExecutionPayloadAvailable(available),
            ] => {
                assert_eq!(
                    (payload.slot, payload.builder_index, payload.block_hash),
                    (slot, builder_index, block_hash)
                );
                assert_eq!(payload.block_root, root(FULL_PARENT));
                assert!(!payload.execution_optimistic);
                assert_eq!(
                    (available.slot, available.block_root),
                    (slot, root(FULL_PARENT))
                );
            }
            other => panic!("expected execution_payload then available, got {other:?}"),
        }
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_valid_verdict_applies_the_envelope_and_records_valid() {
        let (client, mock) =
            mock_engine(status_json("VALID", None), status_json("SYNCING", None)).await;
        let mut server = server_with_held_child(client).await;
        let envelope = valid_envelope_for_full_parent();

        server.receive_envelope(envelope.clone(), 0).await;
        server.settle_envelopes().await;

        assert!(server.store.has_verified_payload(&root(FULL_PARENT)));
        assert_eq!(
            server.store.beacon_block_payload_status(root(FULL_PARENT)),
            PayloadStatusEnum::Valid
        );
        assert_eq!(
            server.store.beacon_el_block_hash(root(FULL_PARENT)),
            Some(payload_hash(&envelope))
        );
        assert!(server.store.has_state(&root(FULL_CHILD)).unwrap());
        let methods = methods(&mock);
        assert_eq!(
            methods
                .iter()
                .filter(|m| *m == "engine_newPayloadV5")
                .count(),
            1
        );
        // The head is gloas, so forkchoiceUpdated is V4.
        assert!(methods.iter().any(|m| m == "engine_forkchoiceUpdatedV4"));
        assert!(!methods.iter().any(|m| m == "engine_forkchoiceUpdatedV3"));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_syncing_verdict_applies_the_envelope_as_not_validated() {
        let (client, _mock) =
            mock_engine(status_json("SYNCING", None), status_json("SYNCING", None)).await;
        let mut server = server_with_held_child(client).await;
        let mut rx = server.events.subscribe();

        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        server.settle_envelopes().await;

        assert!(server.store.has_verified_payload(&root(FULL_PARENT)));
        let status = server.store.beacon_block_payload_status(root(FULL_PARENT));
        assert_eq!(status, PayloadStatusEnum::Syncing);
        assert!(status.is_not_validated());
        assert!(server.store.has_state(&root(FULL_CHILD)).unwrap());
        // The `execution_payload` event says the payload is not vouched for.
        let imported: Vec<bool> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|event| match event {
                crate::ChainEvent::ExecutionPayload(payload) => Some(payload.execution_optimistic),
                _ => None,
            })
            .collect();
        assert_eq!(imported, [true]);
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_invalid_verdict_leaves_no_full_node_and_drops_the_full_child() {
        // A non-null `latestValidHash`: the payload executed and failed.
        let (client, mock) = mock_engine(
            status_json("INVALID", Some(H256::repeat_byte(0x11))),
            status_json("SYNCING", None),
        )
        .await;
        let mut server = server_with_held_child(client).await;

        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        server.settle_envelopes().await;

        assert!(!server.store.has_verified_payload(&root(FULL_PARENT)));
        assert_eq!(
            server.store.beacon_block_payload_status(root(FULL_PARENT)),
            PayloadStatusEnum::Invalid
        );
        // The child built on the FULL node, so it is gone; the parent block and
        // its EMPTY branch stay.
        assert!(!server.envelopes.is_block_held(&root(FULL_CHILD)));
        assert!(!server.store.has_state(&root(FULL_CHILD)).unwrap());
        assert!(server.store.block_index().contains_key(&root(FULL_PARENT)));
        assert_eq!(head(&server), (root(FULL_PARENT), PayloadStatus::Empty));

        // A second delivery is not asked about again, and a later block that
        // builds on the FULL node is dropped instead of held.
        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        server
            .on_block(case.block(FULL_CHILD), ImportTimings::default())
            .await;
        assert!(!server.envelopes.is_block_held(&root(FULL_CHILD)));
        let asked = methods(&mock)
            .iter()
            .filter(|m| *m == "engine_newPayloadV5")
            .count();
        assert_eq!(asked, 1);
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn no_verdict_does_not_apply_the_envelope() {
        // Port 1 has nothing listening, so every attempt is refused at once.
        let client = EngineClient::new("http://127.0.0.1:1".to_string(), JwtSecret::new([0u8; 32]))
            .expect("client builds");
        let mut server = server_with_held_child(client).await;

        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;

        assert!(!server.store.has_verified_payload(&root(FULL_PARENT)));
        assert!(server.envelopes.is_block_held(&root(FULL_CHILD)));
    }

    /// Give `root`'s bid and cached payload `hash`, a value the test knows, so
    /// the `forkchoiceUpdated` that names it can be recognized.
    fn give_payload_a_hash(server: &mut BlockChainServer, root: H256, hash: H256) {
        let mut block = server
            .store
            .get_signed_block(&root)
            .unwrap()
            .expect("block stored");
        let slot = block.slot();
        match &mut block {
            SignedBeaconBlock::Gloas(inner) => {
                inner
                    .message
                    .body
                    .signed_execution_payload_bid
                    .message
                    .block_hash = hash;
            }
            _ => panic!("a gloas block"),
        }
        server
            .store
            .insert_pending_block(root, block)
            .expect("overwrite");
        server.store.insert_beacon_el_block_hash(root, slot, hash);
    }

    /// A server whose only block is `FULL_PARENT`, its envelope applied with
    /// `new_payload`'s verdict, then given a nonzero payload hash and made the
    /// FULL head. The mock answers `forkchoice` only from then on.
    async fn full_head_server(
        new_payload: &str,
        forkchoice: &str,
    ) -> (BlockChainServer, Arc<std::sync::Mutex<MockState>>, H256) {
        // `SYNCING` while the envelope is applied: its payload has a real
        // block hash, so applying it already sends a `forkchoiceUpdated`, and
        // an `INVALID` answer there would unverify the payload before the
        // test asks.
        let (client, mock) =
            mock_engine(status_json(new_payload, None), status_json("SYNCING", None)).await;
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut server = case.server(12);
        server.engine = Some(client);
        server
            .on_block(case.block(FULL_PARENT), ImportTimings::default())
            .await;
        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        server.settle_envelopes().await;
        assert!(server.store.has_verified_payload(&root(FULL_PARENT)));

        let hash = H256::repeat_byte(0x42);
        give_payload_a_hash(&mut server, root(FULL_PARENT), hash);
        fork_choice::get_head(&mut server.store, &fixture_config()).expect("head");
        server
            .store
            .set_head_payload_status(root(FULL_PARENT), PayloadStatus::Full);
        mock.lock().unwrap().forkchoice = status_json(forkchoice, None);
        (server, mock, hash)
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn the_forkchoice_hashes_follow_the_head_node_and_the_checkpoints_bids() {
        let (server, _mock, hash) = full_head_server("VALID", "SYNCING").await;
        let parent = server
            .store
            .get_signed_block(&root(FULL_PARENT))
            .unwrap()
            .unwrap();
        let bid = crate::beacon_payloads::bid_of(&parent).expect("gloas block");
        let anchor_root = server.store.beacon_finalized_checkpoint().root;
        let anchor = server
            .store
            .get_signed_block(&anchor_root)
            .unwrap()
            .unwrap();
        let anchor_parent_hash = crate::beacon_payloads::bid_of(&anchor)
            .expect("gloas anchor")
            .parent_block_hash;

        // A FULL head names the revealed payload; finalized and safe are the
        // checkpoint blocks' bids' parent hashes.
        let plan = crate::beacon_payloads::forkchoice_plan(&server.store, root(FULL_PARENT))
            .expect("a plan");
        assert!(plan.gloas);
        assert_eq!(plan.state.head_block_hash, hash);
        assert_eq!(plan.state.finalized_block_hash, anchor_parent_hash);
        assert_eq!(plan.state.safe_block_hash, anchor_parent_hash);

        // An EMPTY head names the payload before it.
        server
            .store
            .set_head_payload_status(root(FULL_PARENT), PayloadStatus::Empty);
        let plan = crate::beacon_payloads::forkchoice_plan(&server.store, root(FULL_PARENT))
            .expect("a plan");
        assert_eq!(plan.state.head_block_hash, bid.parent_block_hash);

        // No status for the head yet: nothing to say.
        server
            .store
            .set_head_payload_status(H256::repeat_byte(1), PayloadStatus::Full);
        assert!(
            crate::beacon_payloads::forkchoice_plan(&server.store, root(FULL_PARENT)).is_none()
        );
    }

    #[test]
    fn a_pre_gloas_head_keeps_its_own_hash_and_uses_forkchoice_v3() {
        let mut store = beacon_store(GENESIS_TIME, 0);
        let block = crate::tests::fulu_block(H256::ZERO, 1, 0);
        let block_root = block.message_hash_tree_root();
        store
            .insert_pending_block(block_root, block)
            .expect("insert");
        store.insert_beacon_el_block_hash(block_root, 1, H256::repeat_byte(7));

        let plan = crate::beacon_payloads::forkchoice_plan(&store, block_root).expect("a plan");

        assert!(!plan.gloas);
        assert_eq!(plan.state.head_block_hash, H256::repeat_byte(7));
    }

    /// A resumed pre-gloas store has lost its optimistic marker. The first
    /// honest `SYNCING` response after restart must restore that marker before
    /// validator-facing readers can treat the head as validated.
    #[tokio::test]
    async fn a_syncing_forkchoice_response_must_restore_a_missing_optimistic_marker() {
        let (client, mock) =
            mock_engine(status_json("SYNCING", None), status_json("SYNCING", None)).await;
        let mut store = beacon_store(GENESIS_TIME, 0);
        store
            .insert_signed_block(
                H256::ZERO,
                crate::tests::bare_block(0, H256::repeat_byte(0xcc)),
            )
            .expect("insert anchor block");
        let block = crate::tests::fulu_block(H256::ZERO, 1, 0);
        let block_root = block.message_hash_tree_root();
        store
            .insert_signed_block(block_root, block)
            .expect("insert head block");
        store.insert_beacon_el_block_hash(block_root, 1, H256::repeat_byte(7));
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(block_root))
            .expect("make the execution block the head");

        let mut server = beacon_server(store);
        server.engine = Some(client);
        assert!(!server.store.is_beacon_optimistic(block_root));

        server.notify_forkchoice_updated().await;

        assert!(
            methods(&mock)
                .iter()
                .any(|method| method == "engine_forkchoiceUpdatedV3"),
            "the honest execution client was asked about the resumed head"
        );
        assert!(
            server.store.is_beacon_optimistic(block_root),
            "SYNCING must restore the head's missing NOT_VALIDATED marker"
        );
    }

    /// A head the execution client once answered `VALID` for stays validated
    /// when it later answers `SYNCING` (resyncing after a restart, say): an
    /// execution client never takes a `VALID` back.
    #[tokio::test]
    async fn a_syncing_forkchoice_response_leaves_a_validated_head_validated() {
        let (client, mock) =
            mock_engine(status_json("SYNCING", None), status_json("SYNCING", None)).await;
        let mut store = beacon_store(GENESIS_TIME, 0);
        store
            .insert_signed_block(
                H256::ZERO,
                crate::tests::bare_block(0, H256::repeat_byte(0xcc)),
            )
            .expect("insert anchor block");
        let block = crate::tests::fulu_block(H256::ZERO, 1, 0);
        let block_root = block.message_hash_tree_root();
        store
            .insert_signed_block(block_root, block)
            .expect("insert head block");
        store.insert_beacon_el_block_hash(block_root, 1, H256::repeat_byte(7));
        store.record_execution_verdict(
            block_root,
            ethlambda_storage::beacon_api_index::ExecutionVerdict::Valid,
        );
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(block_root))
            .expect("make the execution block the head");

        let mut server = beacon_server(store);
        server.engine = Some(client);
        assert!(!server.store.is_beacon_optimistic(block_root));

        server.notify_forkchoice_updated().await;

        assert!(
            methods(&mock)
                .iter()
                .any(|method| method == "engine_forkchoiceUpdatedV3"),
            "the honest execution client was asked about the resumed head"
        );
        assert!(!server.store.is_beacon_optimistic(block_root));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_gloas_head_sends_forkchoice_v4_with_the_custody_columns() {
        let (mut server, mock, hash) = full_head_server("VALID", "SYNCING").await;
        server.custody_columns = vec![0, 9];

        server.notify_forkchoice_updated().await;

        let last = mock
            .lock()
            .unwrap()
            .requests
            .last()
            .cloned()
            .expect("a request");
        assert!(last.contains("engine_forkchoiceUpdatedV4"));
        assert!(last.contains(&format!("{hash:?}")));
        // Columns 0 and 9 as a little-endian bitvector.
        assert!(last.contains("0x01020000000000000000000000000000"));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_valid_forkchoice_response_promotes_optimistic_payloads() {
        let (mut server, mock, _hash) = full_head_server("SYNCING", "SYNCING").await;
        assert_eq!(
            server.store.beacon_block_payload_status(root(FULL_PARENT)),
            PayloadStatusEnum::Syncing
        );

        // Still syncing: nothing changes.
        server.notify_forkchoice_updated().await;
        assert_eq!(
            server.store.beacon_block_payload_status(root(FULL_PARENT)),
            PayloadStatusEnum::Syncing
        );

        mock.lock().unwrap().forkchoice = status_json("VALID", None);
        server.notify_forkchoice_updated().await;

        assert_eq!(
            server.store.beacon_block_payload_status(root(FULL_PARENT)),
            PayloadStatusEnum::Valid
        );
        assert!(!server.store.has_unvalidated_block_payloads());
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_invalid_forkchoice_response_unverifies_the_payload_and_keeps_the_block() {
        let (mut server, _mock, _hash) = full_head_server("SYNCING", "INVALID").await;

        server.notify_forkchoice_updated().await;

        assert!(!server.store.has_verified_payload(&root(FULL_PARENT)));
        assert_eq!(
            server.store.beacon_block_payload_status(root(FULL_PARENT)),
            PayloadStatusEnum::Invalid
        );
        assert!(server.store.block_index().contains_key(&root(FULL_PARENT)));
        assert_eq!(head(&server), (root(FULL_PARENT), PayloadStatus::Empty));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_invalid_forkchoice_response_removes_a_child_built_on_the_full_payload() {
        let (mut server, _mock, hash) = full_head_server("SYNCING", "INVALID").await;
        // A child whose bid names the parent's payload as its own parent: the
        // fixture child, retargeted at the hash this test gave the payload.
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut child = case.block(FULL_CHILD);
        let child_root = child.message_hash_tree_root();
        match &mut child {
            SignedBeaconBlock::Gloas(inner) => {
                inner
                    .message
                    .body
                    .signed_execution_payload_bid
                    .message
                    .parent_block_hash = hash;
            }
            _ => panic!("a gloas block"),
        }
        server
            .store
            .insert_pending_block(child_root, child)
            .expect("insert");
        let child_slot = server
            .store
            .get_signed_block(&child_root)
            .unwrap()
            .unwrap()
            .slot();
        server
            .store
            .insert_live_chain_entry(child_slot, child_root, root(FULL_PARENT));
        assert!(server.store.block_index().contains_key(&child_root));

        server.notify_forkchoice_updated().await;

        assert!(!server.store.block_index().contains_key(&child_root));
    }

    fn count(mock: &Arc<std::sync::Mutex<MockState>>, method: &str) -> usize {
        methods(mock).iter().filter(|m| *m == method).count()
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn the_engine_is_not_asked_about_an_envelope_that_fails_consensus_checks() {
        let (client, mock) =
            mock_engine(status_json("VALID", None), status_json("SYNCING", None)).await;
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let bad_envelope = "0def44b37e6ecc5369e85346ade702d0afe9a1d63427870d488e34ee6c69d869";
        let mut server = case.server(12);
        server.engine = Some(client);
        server
            .on_block(case.block(FULL_PARENT), ImportTimings::default())
            .await;

        server
            .receive_envelope(case.envelope(bad_envelope), 0)
            .await;

        assert_eq!(count(&mock, "engine_newPayloadV5"), 0);
        assert!(!server.store.has_verified_payload(&root(FULL_PARENT)));
        // An arrival at genesis is on time, so only the failed checks keep
        // it from being seen.
        assert_eq!(
            server.store.beacon_envelope_seen_ms(&root(FULL_PARENT)),
            None
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_invalid_block_hash_rejects_only_that_envelope() {
        let (client, mock) = mock_engine(
            status_json("INVALID_BLOCK_HASH", None),
            status_json("SYNCING", None),
        )
        .await;
        let mut server = server_with_held_child(client).await;

        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        server.settle_envelopes().await;

        // The root's payload is not condemned: another envelope may still
        // reveal it, and the child keeps waiting for one.
        assert!(!server.store.has_verified_payload(&root(FULL_PARENT)));
        assert!(
            !server
                .store
                .beacon_block_payload_status(root(FULL_PARENT))
                .is_invalidated()
        );
        assert!(server.envelopes.is_block_held(&root(FULL_CHILD)));

        // The same envelope is not asked about again.
        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        assert_eq!(count(&mock, "engine_newPayloadV5"), 1);
    }

    #[test]
    fn what_a_pq_import_measures() {
        ethlambda_telemetry::pq_events::test_collector::run_alone(
            "beacon_envelope::tests::a_pq_import_exports_its_holds_stages_and_signatures",
        );
    }

    /// What the actor exports of a PQ chain it imports, with the `cl` and
    /// `orbit` events on. A forged copy refused before it can wait for its
    /// parent is an early-gate verification, and so is a block whose slot
    /// starts further ahead than clock disparity allows; one early by less
    /// is a deferred one. A block held for its parent,
    /// then for its parent's payload, is one deferred verification each time
    /// and a verified one once imported, every one naming the gossip attempt
    /// that delivered it. An
    /// envelope the execution client gives no answer about is asked about
    /// again without a second availability decision. One whose signature
    /// fails, or cannot be checked, as it is held for its columns ends in a
    /// failed import.
    #[tokio::test]
    #[ignore = "installs the process's measurement recorder; `what_a_pq_import_measures` runs it"]
    async fn a_pq_import_exports_its_holds_stages_and_signatures() {
        use ethlambda_state_transition::beacon::pq_test_chain::{
            self as chain, Contents, Parent, Signers,
        };
        use ethlambda_telemetry::pq_events::{
            self, Role, Selectors,
            cl::{Disposition, Object, ObjectKind},
            test_collector::{self, Collector},
        };
        use ethlambda_types::beacon::containers::pq;
        use std::time::Duration;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let config = chain::config(2 * spe, spe);
        let signers = Signers::new(4 * spe as usize, 64, 2 * spe);
        let anchor = chain::genesis(&signers, &config, &[]);
        let no_requests = pq::ExecutionRequests::default();
        let first_votes = {
            let data = chain::attestation_data(&anchor.post, 0, anchor.root);
            chain::attestations(&anchor.post, data, &signers, |_| true)
        };
        let signatures: u64 = first_votes
            .iter()
            .map(|attestation| attestation.signature.len() as u64)
            .sum();
        assert!(signatures > 0);
        let (first, envelope) = chain::build_revealed(
            &anchor.post,
            1,
            &signers,
            &Contents {
                attestations: first_votes,
                ..Contents::default()
            },
            Parent::Empty,
            &no_requests,
            &config,
        );
        let (child, _) = chain::build_revealed(
            &first.post,
            2,
            &signers,
            &Contents::default(),
            Parent::Full(&no_requests),
            &no_requests,
            &config,
        );

        let collector = Collector::start().await;
        let selectors = Selectors {
            cl: true,
            cl_attestation: false,
            cl_ptc: false,
            orbit: true,
        };
        let params = test_collector::params(Role::BeaconNode, selectors, [1, 2, 3, 4]);
        let recorder_config = collector.config(&params);
        pq_events::start(recorder_config).expect("the recorder starts");
        // The gossip path's half: a delivery accepted and handed on.
        let delivered = |kind, id: u8, object| {
            let token = cl::received(kind, "/eth2/01020304/topic/ssz_snappy", &[id; 20]).unwrap();
            cl::decoded(token, None, Some(object));
            cl::validation_started(token);
            cl::concluded(token, Disposition::Accepted, true)
        };
        let block_object = |link: &chain::Link| Object::Block {
            slot: link.block.slot(),
            root: Some(link.root.0),
            proposer_index: link.block.proposer_index(),
        };
        let first_token = delivered(ObjectKind::BeaconBlock, 1, block_object(&first));
        let child_token = delivered(ObjectKind::BeaconBlock, 2, block_object(&child));
        let forged_token = delivered(ObjectKind::BeaconBlock, 4, block_object(&child));
        let timings = |cl| ImportTimings {
            cl,
            ..ImportTimings::default()
        };

        let (client, mock) = mock_engine("ERROR".to_string(), status_json("SYNCING", None)).await;
        let mut server = beacon_server(chain::store(&anchor, &config));
        server.engine = Some(client);
        chain::tick_to(&mut server.store, 3, &config);

        // A forged copy of the child, refused before it waits for its parent.
        let ethlambda_types::beacon::containers::SignedBeaconBlock::Pq(mut forged) =
            child.block.clone()
        else {
            panic!("a PQ block")
        };
        forged.signature.0[300] ^= 1;
        let forged = ethlambda_types::beacon::containers::SignedBeaconBlock::Pq(forged);
        server.on_block(forged, timings(forged_token)).await;
        assert!(!server.store.has_state(&child.root).unwrap());

        // The child: its parent is missing, twice over for one wait.
        for _ in 0..2 {
            server
                .on_block(child.block.clone(), timings(child_token))
                .await;
        }
        // Its parent imports, and the child is then held for its payload.
        server
            .on_block(first.block.clone(), timings(first_token))
            .await;
        assert!(server.store.has_state(&first.root).unwrap());
        assert!(server.envelopes.is_block_held(&child.root));

        // A copy with a bad signature as it would wait for columns, then one
        // for a block whose state is not stored.
        let SignedExecutionPayloadEnvelope::Pq(honest) = envelope.clone() else {
            panic!("a PQ envelope")
        };
        let mut forged = honest.clone();
        forged.signature.0[300] ^= 1;
        let forged = HeldEnvelope::new(SignedExecutionPayloadEnvelope::Pq(forged), 3, 0);
        server.hold_envelope_awaiting_columns(first.root, &first.block, forged, vec![], vec![]);
        let mut unknown = honest;
        unknown.message.beacon_block_root = H256::repeat_byte(0x77);
        let unknown = HeldEnvelope::new(SignedExecutionPayloadEnvelope::Pq(unknown), 3, 0);
        server.hold_envelope_awaiting_columns(
            H256::repeat_byte(0x77),
            &first.block,
            unknown,
            vec![],
            vec![],
        );
        assert!(server.envelopes.awaiting_columns.is_empty());

        // The honest one: no answer, no answer again, then valid.
        let envelope_token = delivered(
            ObjectKind::ExecutionPayloadEnvelope,
            3,
            Object::Envelope {
                slot: 1,
                beacon_block_root: first.root.0,
                builder_index: envelope.builder_index(),
                execution_block_hash: envelope.payload().block_hash.0,
                signed_envelope_root: None,
            },
        );
        server
            .receive_envelope_with(envelope, 0, EnvelopeColumns::NotHeld, envelope_token)
            .await;
        server.redrive_envelopes_awaiting_engine();
        server.settle_envelopes().await;
        assert!(!server.store.has_verified_payload(&first.root));
        mock.lock().unwrap().new_payload = status_json("VALID", None);
        server.redrive_envelopes_awaiting_engine();
        server.settle_envelopes().await;
        assert!(server.store.has_verified_payload(&first.root));
        assert!(server.store.has_state(&child.root).unwrap());

        // At arrival, on a chain whose slot 4 starts two whole seconds from
        // now: a block of slot 14 is further ahead than clock disparity
        // allows and is rejected; one of slot 4, a quarter of a second before
        // its start, is held. Neither reaches a check.
        let now_ms = ethlambda_types::time::unix_now_ms();
        let start_s = now_ms / 1000 + 2;
        let slot_s = config.slot_duration_ms / 1000;
        let early_anchor =
            chain::genesis(&signers, &config, &[]).at_genesis_time(start_s - 4 * slot_s);
        let mut early = beacon_server(chain::store(&early_anchor, &config));
        let at_slot = |slot| {
            let ethlambda_types::beacon::containers::SignedBeaconBlock::Pq(mut block) =
                child.block.clone()
            else {
                panic!("a PQ block")
            };
            block.message.slot = slot;
            ethlambda_types::beacon::containers::SignedBeaconBlock::Pq(block)
        };
        let (too_early, held) = (at_slot(14), at_slot(4));
        assert_eq!(
            early.judge_arrival(&too_early, None),
            crate::Arrival::Rejected
        );
        let wait_ms = (start_s * 1000)
            .saturating_sub(ethlambda_types::time::unix_now_ms())
            .saturating_sub(250);
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        assert_eq!(early.judge_arrival(&held, None), crate::Arrival::Deferred);

        pq_events::shutdown(Duration::from_secs(5)).await;
        collector.dump("actor-import");
        let records = collector.records();
        let of = |event: &str| -> Vec<&serde_json::Value> {
            records
                .iter()
                .filter(|record| record.event_name == event)
                .map(|record| &record.data)
                .collect()
        };
        let hex = |root: H256| format!("0x{}", hex::encode(root.0));
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
        let attempts: Vec<&serde_json::Value> = of("eth.cl.object_processed")
            .iter()
            .map(|data| &data["attempt"])
            .collect();

        let verifications = of("eth.orbit.block_verification");
        let seen: Vec<(String, String, String)> = verifications
            .iter()
            .map(|data| {
                (
                    text(&data["block_root"]),
                    text(&data["outcome"]),
                    text(&data["reason"]),
                )
            })
            .collect();
        let row = |link: &chain::Link, outcome: &str, reason: &str| {
            (hex(link.root), outcome.to_owned(), reason.to_owned())
        };
        assert_eq!(
            seen,
            [
                row(&child, "not_reached", "early_gate"),
                row(&child, "not_reached", "deferred"),
                row(&first, "valid", "none"),
                row(&child, "not_reached", "deferred"),
                row(&child, "valid", "none"),
                (
                    hex(too_early.message_hash_tree_root()),
                    "not_reached".to_owned(),
                    "early_gate".to_owned(),
                ),
                (
                    hex(held.message_hash_tree_root()),
                    "not_reached".to_owned(),
                    "deferred".to_owned(),
                ),
            ]
        );
        for arrival in &verifications[5..] {
            assert_eq!(arrival["cl_processing"]["missing"], "not_exposed");
        }
        for (index, attempt) in [(0, 2), (1, 1), (2, 0), (3, 1), (4, 1)] {
            assert_eq!(verifications[index]["cl_processing"], *attempts[attempt]);
        }
        assert_eq!(verifications[0]["counts_coverage"], "not_reached");
        // The parent's signatures, each verified once though the transition is
        // run by more than one path; the child carries none.
        assert_eq!(verifications[2]["input_signatures"], signatures);
        assert_eq!(verifications[2]["fresh_verifications"], signatures);
        assert_eq!(verifications[2]["counts_coverage"], "complete");
        assert_eq!(verifications[4]["input_signatures"], 0);
        // The parent's checks are timed from the first to the one that
        // settled them; the child had none to time.
        let at = |point: &serde_json::Value| -> u64 {
            point["mono_ns"].as_str().unwrap().parse().unwrap()
        };
        let parent = &verifications[2];
        assert!(at(&parent["started"]) <= at(&parent["finished"]));
        for bound in ["started", "finished"] {
            assert_eq!(verifications[4][bound]["missing"], "not_applicable");
        }

        let stages: Vec<(String, String, String, String)> = of("eth.cl.object_stage")
            .iter()
            .map(|data| {
                (
                    text(&data["object"]["beacon_block_root"]),
                    text(&data["stage"]),
                    text(&data["outcome"]),
                    text(&data["reason"]),
                )
            })
            .collect();
        let stage = |root: H256, stage: &str, outcome: &str, reason: &str| {
            (
                hex(root),
                stage.to_owned(),
                outcome.to_owned(),
                reason.to_owned(),
            )
        };
        assert_eq!(
            stages,
            [
                stage(first.root, "import", "success", "none"),
                stage(first.root, "import", "error", "invalid_object"),
                stage(H256::repeat_byte(0x77), "import", "error", "other"),
                stage(first.root, "data_availability", "success", "none"),
                stage(first.root, "execution", "error", "rpc_error"),
                stage(first.root, "execution", "error", "rpc_error"),
                stage(first.root, "execution", "valid", "none"),
                stage(first.root, "import", "success", "none"),
                stage(child.root, "import", "success", "none"),
            ]
        );
        // Every stage of the honest envelope names its one delivery.
        for data in &of("eth.cl.object_stage")[3..8] {
            assert_eq!(data["related_attempt"], *attempts[3]);
        }
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_engine_error_holds_the_envelope_and_asks_again_once_a_slot() {
        let (client, mock) = mock_engine("ERROR".to_string(), status_json("SYNCING", None)).await;
        let mut server = server_with_held_child(client).await;
        let p2p = Arc::new(crate::tests::RecordingP2P::default());
        server.p2p = Some(p2p.clone());
        let fetches_before = p2p.fetches.lock().unwrap().len();

        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        assert!(
            server
                .envelopes
                .awaiting_engine
                .contains_key(&root(FULL_PARENT))
        );
        assert_eq!(count(&mock, "engine_newPayloadV5"), 1);

        // The same copy again, and the slot's other redrives, add no asks.
        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        server.redrive_missing_envelopes();
        assert_eq!(count(&mock, "engine_newPayloadV5"), 1);

        // One ask per slot while it keeps failing, and no fetch at all.
        for asks in 2..=3 {
            server.redrive_envelopes_awaiting_engine();
            server.settle_envelopes().await;
            assert_eq!(count(&mock, "engine_newPayloadV5"), asks);
        }
        assert_eq!(p2p.fetches.lock().unwrap().len(), fetches_before);
        assert!(!server.store.has_verified_payload(&root(FULL_PARENT)));

        // The client recovers: the next redrive applies it.
        mock.lock().unwrap().new_payload = status_json("VALID", None);
        server.redrive_envelopes_awaiting_engine();
        server.settle_envelopes().await;
        assert!(server.store.has_verified_payload(&root(FULL_PARENT)));
        assert!(server.envelopes.awaiting_engine.is_empty());
        assert!(server.store.has_state(&root(FULL_CHILD)).unwrap());
    }

    /// An envelope that passed the consensus checks is seen before the
    /// execution client is asked, so one the client has not answered for
    /// (`awaiting_engine`) counts from its arrival, and the verdict that
    /// finally applies it moves nothing.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_envelope_awaiting_the_engine_is_seen_from_its_arrival() {
        let (client, mock) = mock_engine("ERROR".to_string(), status_json("SYNCING", None)).await;
        let mut server = server_with_held_child(client).await;
        let arrival = ms_into_slot(&server, 1, payload_due(&server) - 1);
        let seen = Some(since_genesis(&server, arrival));

        server
            .receive_envelope(valid_envelope_for_full_parent(), arrival)
            .await;

        assert!(
            server
                .envelopes
                .awaiting_engine
                .contains_key(&root(FULL_PARENT))
        );
        assert!(!server.store.has_verified_payload(&root(FULL_PARENT)));
        assert_eq!(
            server.store.beacon_envelope_seen_ms(&root(FULL_PARENT)),
            seen
        );
        assert!(payload_present(&server, FULL_PARENT, 1));

        mock.lock().unwrap().new_payload = status_json("VALID", None);
        server.redrive_envelopes_awaiting_engine();
        server.settle_envelopes().await;
        assert!(server.store.has_verified_payload(&root(FULL_PARENT)));
        assert_eq!(
            server.store.beacon_envelope_seen_ms(&root(FULL_PARENT)),
            seen
        );
    }

    /// The validator guide's note: the committee does not judge the payload's
    /// own validity. An `INVALID` verdict, or an `INVALID_BLOCK_HASH` for a
    /// payload whose block hash this node recomputed itself before recording
    /// it, leaves the envelope seen.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_execution_verdict_against_the_payload_leaves_it_seen() {
        for verdict in [
            status_json("INVALID", Some(H256::repeat_byte(0x11))),
            status_json("INVALID_BLOCK_HASH", None),
        ] {
            let (client, mock) = mock_engine(verdict.clone(), status_json("SYNCING", None)).await;
            let mut server = server_with_held_child(client).await;
            let arrival = ms_into_slot(&server, 1, 0);

            server
                .receive_envelope(valid_envelope_for_full_parent(), arrival)
                .await;
            server.settle_envelopes().await;

            assert_eq!(count(&mock, "engine_newPayloadV5"), 1, "{verdict}");
            assert!(
                !server.store.has_verified_payload(&root(FULL_PARENT)),
                "{verdict}"
            );
            assert!(payload_present(&server, FULL_PARENT, 1), "{verdict}");
        }
    }

    /// A chain `q <- p <- r` of gloas blocks above the anchor, each with a
    /// verified payload and the cached hash, where `r` built on `p`'s EMPTY
    /// node: its bid's parent hash is `q`'s payload, not `p`'s.
    ///
    /// Returns `(server, [q, p, r], [hq, hp, hr])`. Blocks are the fixture
    /// parent with its slot, parent and bid hashes rewritten, stored under
    /// made-up roots, which is all the walks read.
    fn skipped_payload_chain() -> (BlockChainServer, [H256; 3], [H256; 3]) {
        let case = Case::new("on_execution_payload_envelope", FULL_CHILD_CASE);
        let mut server = case.server(12);
        let anchor = server.store.latest_finalized().unwrap();
        let roots = [
            H256::repeat_byte(0xa1),
            H256::repeat_byte(0xa2),
            H256::repeat_byte(0xa3),
        ];
        let hashes = [
            H256::repeat_byte(0xb1),
            H256::repeat_byte(0xb2),
            H256::repeat_byte(0xb3),
        ];
        // (parent root, bid.parent_block_hash) per block.
        let links = [
            (anchor.root, H256::repeat_byte(0xb0)),
            (roots[0], hashes[0]),
            (roots[1], hashes[0]),
        ];
        for i in 0..3 {
            let slot = anchor.slot + 1 + i as u64;
            let mut block = case.block(FULL_PARENT);
            match &mut block {
                SignedBeaconBlock::Gloas(inner) => {
                    inner.message.slot = slot;
                    inner.message.parent_root = links[i].0;
                    let bid = &mut inner.message.body.signed_execution_payload_bid.message;
                    bid.block_hash = hashes[i];
                    bid.parent_block_hash = links[i].1;
                }
                _ => panic!("a gloas block"),
            }
            server
                .store
                .insert_pending_block(roots[i], block)
                .expect("insert");
            server
                .store
                .insert_live_chain_entry(slot, roots[i], links[i].0);
            let mut envelope = valid_envelope_for_full_parent();
            envelope.message.beacon_block_root = roots[i];
            server.store.insert_verified_payload(slot, &envelope.into());
            server
                .store
                .insert_beacon_el_block_hash(roots[i], slot, hashes[i]);
            server.store.insert_beacon_block_payload_status(
                roots[i],
                slot,
                PayloadStatusEnum::Syncing,
            );
        }
        (server, roots, hashes)
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_latest_valid_hash_does_not_reach_a_payload_the_block_skipped() {
        let (mut server, [q, p, r], [hq, _hp, _hr]) = skipped_payload_chain();

        // r's EL parent is q: p was skipped (r built on p's EMPTY node).
        assert_eq!(
            crate::beacon_payloads::resolve_invalid_payload(&server.store, r, Some(hq)),
            r
        );
        assert_eq!(
            crate::beacon_payloads::resolve_invalid_payload(&server.store, r, None),
            r
        );
        // A hash that is not on the chain reads as null.
        assert_eq!(
            crate::beacon_payloads::resolve_invalid_payload(
                &server.store,
                r,
                Some(H256::repeat_byte(0xee))
            ),
            r
        );
        // All zeroes: the earliest block on the chain, which is q, not p.
        assert_eq!(
            crate::beacon_payloads::resolve_invalid_payload(&server.store, r, Some(H256::ZERO)),
            q
        );

        server.condemn_payload_chain(r, Some(hq));

        assert!(!server.store.has_verified_payload(&r));
        assert!(
            server.store.has_verified_payload(&p),
            "p's payload survives"
        );
        assert!(server.store.has_verified_payload(&q));
        assert_eq!(
            server.store.beacon_block_payload_status(r),
            PayloadStatusEnum::Invalid
        );
        assert_eq!(
            server.store.beacon_block_payload_status(p),
            PayloadStatusEnum::Syncing
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn validation_does_not_promote_a_payload_the_block_skipped() {
        let (mut server, [q, p, r], _hashes) = skipped_payload_chain();

        crate::beacon_payloads::mark_payloads_validated(&mut server.store, r);

        assert_eq!(
            server.store.beacon_block_payload_status(r),
            PayloadStatusEnum::Valid
        );
        assert_eq!(
            server.store.beacon_block_payload_status(q),
            PayloadStatusEnum::Valid
        );
        assert_eq!(
            server.store.beacon_block_payload_status(p),
            PayloadStatusEnum::Syncing,
            "r never built on p's payload"
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_invalid_payload_takes_its_full_child_and_spares_the_empty_one() {
        let (mut server, [q, p, r], [_hq, hp, _hr]) = skipped_payload_chain();
        // Two children of p: `full` names p's payload as its parent's, `empty`
        // names the payload before it. Condemning p's payload takes only `full`.
        let slot = server.store.get_signed_block(&p).unwrap().unwrap().slot() + 1;
        let full = H256::repeat_byte(0xc1);
        let empty = H256::repeat_byte(0xc2);
        for (root, parent_hash) in [(full, hp), (empty, H256::repeat_byte(0xb1))] {
            let mut block = server.store.get_signed_block(&r).unwrap().unwrap();
            match &mut block {
                SignedBeaconBlock::Gloas(inner) => {
                    inner.message.slot = slot;
                    inner.message.parent_root = p;
                    inner
                        .message
                        .body
                        .signed_execution_payload_bid
                        .message
                        .parent_block_hash = parent_hash;
                }
                _ => panic!("a gloas block"),
            }
            server
                .store
                .insert_pending_block(root, block)
                .expect("insert");
            server.store.insert_live_chain_entry(slot, root, p);
        }

        server.condemn_payload_chain(p, None);

        let index = server.store.block_index();
        assert!(!server.store.has_verified_payload(&p));
        assert!(index.contains_key(&p), "the block stays");
        assert!(!index.contains_key(&full), "the FULL child goes");
        assert!(index.contains_key(&empty), "the EMPTY child stays");
        assert!(server.store.has_verified_payload(&q));
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_restored_payload_is_seeded_with_a_verdict_a_valid_answer_can_promote() {
        let (mut server, [q, p, r], _hashes) = skipped_payload_chain();
        // A restart empties the status map; the verified set is on disk.
        for root in [q, p, r] {
            server
                .store
                .insert_beacon_block_payload_status(root, 0, PayloadStatusEnum::Valid);
        }
        let mut restarted = server;

        crate::beacon_payloads::seed_resumed_payload_statuses(&mut restarted.store, true);
        assert_eq!(
            restarted.store.beacon_block_payload_status(r),
            PayloadStatusEnum::Syncing
        );
        assert!(restarted.store.has_unvalidated_block_payloads());
        crate::beacon_payloads::mark_payloads_validated(&mut restarted.store, r);
        assert_eq!(
            restarted.store.beacon_block_payload_status(r),
            PayloadStatusEnum::Valid
        );

        crate::beacon_payloads::seed_resumed_payload_statuses(&mut restarted.store, false);
        assert_eq!(
            restarted.store.beacon_block_payload_status(p),
            PayloadStatusEnum::Valid
        );
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn an_invalid_verdict_with_a_null_latest_valid_hash_rejects_only_that_envelope() {
        // How ethrex reports a payload whose contents do not hash to its block
        // hash: INVALID, `latestValidHash` null.
        let (client, mock) =
            mock_engine(status_json("INVALID", None), status_json("SYNCING", None)).await;
        let mut server = server_with_held_child(client).await;

        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        server.settle_envelopes().await;

        assert!(!server.store.has_verified_payload(&root(FULL_PARENT)));
        assert!(
            !server
                .store
                .beacon_block_payload_status(root(FULL_PARENT))
                .is_invalidated()
        );
        assert!(server.envelopes.is_block_held(&root(FULL_CHILD)));
        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        assert_eq!(count(&mock, "engine_newPayloadV5"), 1);
    }

    #[tokio::test]
    #[cfg_attr(
        not(feature = "beacon-spec-tests"),
        ignore = "needs the fork choice fixtures; run `make consensus-spec-tests`"
    )]
    async fn a_down_engine_is_probed_once_per_redrive_however_many_envelopes_wait() {
        let (client, mock) = mock_engine("ERROR".to_string(), status_json("SYNCING", None)).await;
        let mut server = server_with_held_child(client).await;
        server
            .receive_envelope(valid_envelope_for_full_parent(), 0)
            .await;
        // More envelopes waiting, for blocks later than the real one.
        for byte in 1..=4u8 {
            let mut envelope = valid_envelope_for_full_parent();
            envelope.message.beacon_block_root = H256::repeat_byte(byte);
            server.envelopes.awaiting_engine.insert(
                H256::repeat_byte(byte),
                HeldEnvelope::new(envelope, 1_000 + u64::from(byte), 0),
            );
        }
        assert_eq!(server.envelopes.awaiting_engine.len(), 5);
        assert_eq!(count(&mock, "engine_newPayloadV5"), 1);

        for asks in 2..=3 {
            server.redrive_envelopes_awaiting_engine();
            server.settle_envelopes().await;
            assert_eq!(count(&mock, "engine_newPayloadV5"), asks);
            assert_eq!(server.envelopes.awaiting_engine.len(), 5);
        }

        // The engine answers: the oldest is applied and the rest are released
        // in the same redrive.
        mock.lock().unwrap().new_payload = status_json("VALID", None);
        server.redrive_envelopes_awaiting_engine();
        server.settle_envelopes().await;
        assert!(server.store.has_verified_payload(&root(FULL_PARENT)));
        assert!(server.envelopes.awaiting_engine.is_empty());
    }
}
