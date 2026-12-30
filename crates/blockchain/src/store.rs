use std::collections::{HashMap, HashSet};

use ethlambda_crypto::SignerSet;
use ethlambda_crypto::signature::{ValidatorPublicKey, ValidatorSignature};
use ethlambda_state_transition::{is_proposer, slot_is_justifiable_after};
use ethlambda_storage::{ForkCheckpoints, Store};
use ethlambda_types::{
    ShortRoot,
    attestation::{
        Attestation, AttestationData, HashedAttestationData, SignedAggregatedAttestation,
        SignedAttestation, validator_indices,
    },
    beacon::containers::{BeaconState, SignedBeaconBlock},
    block::{Block, BlockHeader, SignedBlock, SingleMessageAggregate},
    checkpoint::Checkpoint,
    primitives::{H256, HashTreeRoot as _},
    state::{HISTORICAL_ROOTS_LIMIT, State},
};
use tracing::{debug, error, info, trace, warn};

use crate::{
    GOSSIP_DISPARITY_INTERVALS, INTERVALS_PER_SLOT, MAX_ATTESTATIONS_DATA, SlotInterval,
    block_builder::{
        HEAD_VOTE_WINDOW_BLOCKS, PostBlockCheckpoints, ProposalInputs, ProposerConfig, build_block,
    },
    import_timing::{StoreTimings, VerifyTimings},
    metrics,
};

const JUSTIFICATION_LOOKBACK_SLOTS: u64 = 3;

/// Intermediate fork-choice data produced by [`update_head`], carried so the
/// fork choice tree can be rendered without recomputing LMD GHOST.
pub struct HeadUpdate {
    blocks: HashMap<H256, (u64, H256)>,
    weights: HashMap<H256, u64>,
    head: H256,
}

/// Log an ASCII fork choice tree to the terminal, reusing the weights and
/// block set already computed by [`update_head`].
fn log_fork_choice_tree(store: &Store, update: &HeadUpdate) {
    let tree = crate::fork_choice_tree::format_fork_choice_tree(
        &update.blocks,
        &update.weights,
        update.head,
        store
            .latest_justified()
            .expect("latest justified checkpoint exists"),
        store
            .latest_finalized()
            .expect("latest finalized checkpoint exists"),
    );
    info!("\n{tree}");
}

/// Accept new aggregated payloads, promoting them to known for fork choice.
fn accept_new_attestations(store: &mut Store) -> Option<HeadUpdate> {
    store.promote_new_aggregated_payloads();
    metrics::update_latest_new_aggregated_payloads(store.new_aggregated_payloads_count());
    metrics::update_latest_known_aggregated_payloads(store.known_aggregated_payloads_count());
    update_head(store)
}

/// Update the head based on the fork choice rule.
///
/// Returns the block set, block weights, and new head computed during the
/// update so callers can render the fork choice tree without recomputing it.
/// `None`, the head left where it is, when the live chain does not read.
pub fn update_head(store: &mut Store) -> Option<HeadUpdate> {
    let blocks = store
        .get_live_chain()
        .inspect_err(|err| error!(%err, "Reading the live chain failed; keeping the head"))
        .ok()?;
    let attestations = store.extract_latest_known_attestations();
    let old_head = store.head().expect("head block exists");
    let latest_justified_root = store
        .latest_justified()
        .expect("latest justified checkpoint exists")
        .root;
    let (new_head, weights) = ethlambda_fork_choice::compute_lmd_ghost_head(
        latest_justified_root,
        &blocks,
        &attestations,
        0,
    );
    if let Some(depth) = reorg_depth(old_head, new_head, store) {
        metrics::inc_fork_choice_reorgs();
        metrics::observe_fork_choice_reorg_depth(depth);
        info!(%old_head, %new_head, depth, "Fork choice reorg detected");
    }

    // Override the store's latest finalized with the head state's
    let finalized = store
        .get_state(&new_head)
        .expect("head state exists")
        .map(|state| state.expect_lean().latest_finalized)
        .filter(|finalized| {
            store
                .get_block_header(&finalized.root)
                .expect("block header exists")
                .is_some()
        });
    store
        .update_checkpoints(ForkCheckpoints::new(new_head, None, finalized))
        .expect("update_checkpoints should succeed");

    if old_head != new_head {
        let old_slot = store
            .get_block_header(&old_head)
            .expect("block header exists")
            .map(|h| h.slot)
            .unwrap_or(0);
        let new_slot = store
            .get_block_header(&new_head)
            .expect("block header exists")
            .map(|h| h.slot)
            .unwrap_or(0);
        let justified_slot = store
            .latest_justified()
            .expect("latest justified checkpoint exists")
            .slot;
        let finalized_slot = store
            .latest_finalized()
            .expect("latest finalized checkpoint exists")
            .slot;
        info!(
            head_slot = new_slot,
            head_root = %ShortRoot(&new_head.0),
            previous_head_slot = old_slot,
            previous_head_root = %ShortRoot(&old_head.0),
            justified_slot,
            finalized_slot,
            "Fork choice head updated"
        );
    }

    Some(HeadUpdate {
        blocks,
        weights,
        head: new_head,
    })
}

/// Update the safe target for attestation.
///
/// Safe target is an *availability* signal, not a durable-knowledge signal:
/// only the "new" pool is considered. Migration from "new" to "known" runs at
/// interval 4, strictly after this computation at interval 3. 3sf-mini chose
/// that ordering deliberately so safe target sees only freshly received votes
/// from the current slot and ignores what was carried over from earlier slots
/// (block-included attestations, previously migrated gossip, self-attestations).
/// Counting "known" would let a node keep advancing its safe target on stale
/// evidence even when live participation has collapsed: exactly the failure
/// mode safe target is supposed to prevent. See leanSpec PR #680.
fn update_safe_target(store: &mut Store) {
    let num_validators = store.head_state().validators.len() as u64;

    let min_target_score = (num_validators * 2).div_ceil(3);

    let Ok(blocks) = store
        .get_live_chain()
        .inspect_err(|err| error!(%err, "Reading the live chain failed; keeping the safe target"))
    else {
        return;
    };
    let attestations = store.extract_latest_new_attestations();
    let (safe_target, _weights) = ethlambda_fork_choice::compute_lmd_ghost_head(
        store
            .latest_justified()
            .expect("latest justified checkpoint exists")
            .root,
        &blocks,
        &attestations,
        min_target_score,
    );
    store
        .set_safe_target(safe_target)
        .expect("set_safe_target should succeed");
}

/// Return whether `ancestor` lies on `descendant`'s parent chain.
///
/// `descendant_header` is the descendant's already-fetched header, so the walk
/// never re-reads it. Empty (skipped) slots on the path are traversed
/// transparently since they carry no block. A block missing from the store
/// yields `false`.
///
/// The walk stops as soon as it reaches a block on the canonical chain: below
/// that point the chain is a single path, so the canonical slot index answers
/// the rest with one lookup. That bounds the cost by how deep the descendant's
/// branch has forked rather than by the distance between the two checkpoints,
/// which is what keeps validation cheap when finality is far behind the head.
fn checkpoint_is_ancestor(
    store: &Store,
    ancestor: &Checkpoint,
    descendant: &Checkpoint,
    descendant_header: &BlockHeader,
) -> bool {
    if ancestor.slot >= descendant.slot {
        // Equal slot: a checkpoint is its own ancestor only if the roots match.
        // Greater: the ancestor cannot sit below the descendant in the chain.
        return ancestor.slot == descendant.slot && ancestor.root == descendant.root;
    }

    // Resolve the ancestor against the canonical index once. `None` means the
    // index has nothing to say about that slot, so the parent walk stays the only
    // sound answer: a miss must never be read as "not an ancestor".
    let ancestor_is_canonical = store
        .canonical_root_at_slot(ancestor.slot)
        .expect("canonical block root")
        .map(|canonical| canonical == ancestor.root);

    let mut current_root = descendant.root;
    let mut current_slot = descendant.slot;
    let mut current_parent = descendant_header.parent_root;
    loop {
        if current_slot == ancestor.slot {
            return current_root == ancestor.root;
        }
        if current_slot < ancestor.slot {
            // Walked past the ancestor's slot without meeting it: this branch
            // skips that slot, so the ancestor is not on it.
            return false;
        }

        // Reaching a canonical block strictly above the ancestor's slot settles
        // the rest: the chain below it is a single path, so the ancestor lies on
        // it exactly when the index names the ancestor at its own slot. This must
        // stay below the slot guards, since a canonical block at or below the
        // ancestor's slot says nothing about whether this branch passes through
        // the ancestor.
        if let Some(is_canonical) = ancestor_is_canonical
            && store
                .canonical_root_at_slot(current_slot)
                .expect("canonical block root")
                == Some(current_root)
        {
            return is_canonical;
        }

        current_root = current_parent;
        let Some(current_header) = store
            .get_block_header(&current_root)
            .expect("parent block exists")
        else {
            return false;
        };
        current_slot = current_header.slot;
        current_parent = current_header.parent_root;
    }
}

/// Validate incoming attestation before processing.
///
/// Ensures the vote respects the basic laws of time and topology:
///     1. The blocks voted for must exist in our store.
///     2. A vote cannot span backwards in time (source > target).
///     3. The head must be at least as recent as source and target.
///     4. Checkpoint slots must match the actual block slots.
///     5. Source, target, and head must lie on one parent chain.
///     6. The vote's slot cannot precede the slot of the head it claims to have seen.
///     7. The vote's slot must have started locally (a small disparity margin is allowed).
fn validate_attestation_data(store: &Store, data: &AttestationData) -> Result<(), StoreError> {
    let _timing = metrics::time_attestation_validation();

    // Availability Check - We cannot count a vote if we haven't seen the blocks involved.
    let source_header = store
        .get_block_header(&data.source.root)
        .expect("source block exists")
        .ok_or(StoreError::UnknownSourceBlock(data.source.root))?;
    let target_header = store
        .get_block_header(&data.target.root)
        .expect("target block exists")
        .ok_or(StoreError::UnknownTargetBlock(data.target.root))?;

    let head_header = store
        .get_block_header(&data.head.root)
        .expect("head block exists")
        .ok_or(StoreError::UnknownHeadBlock(data.head.root))?;

    // Topology Check - Source must be older than Target, and Head must be at least as recent.
    if data.source.slot > data.target.slot {
        return Err(StoreError::SourceExceedsTarget);
    }
    if data.head.slot < data.target.slot {
        return Err(StoreError::HeadOlderThanTarget {
            head_slot: data.head.slot,
            target_slot: data.target.slot,
        });
    }

    // Consistency Check - Validate checkpoint slots match block slots.
    if source_header.slot != data.source.slot {
        return Err(StoreError::SourceSlotMismatch {
            checkpoint_slot: data.source.slot,
            block_slot: source_header.slot,
        });
    }
    if target_header.slot != data.target.slot {
        return Err(StoreError::TargetSlotMismatch {
            checkpoint_slot: data.target.slot,
            block_slot: target_header.slot,
        });
    }
    if head_header.slot != data.head.slot {
        return Err(StoreError::HeadSlotMismatch {
            checkpoint_slot: data.head.slot,
            block_slot: head_header.slot,
        });
    }

    // Ancestry Check - Source, target, and head must lie on one parent chain.
    //
    // Fork-choice weight accrues to every ancestor of the attested head. A sibling
    // head would steer that weight onto a non-canonical branch, so reject a vote
    // whose checkpoints are slot-ordered but not actually on the same chain.
    if !checkpoint_is_ancestor(store, &data.source, &data.target, &target_header) {
        return Err(StoreError::SourceNotAncestorOfTarget);
    }
    if !checkpoint_is_ancestor(store, &data.target, &data.head, &head_header) {
        return Err(StoreError::TargetNotAncestorOfHead);
    }

    // Finalized-Ancestor Check - Fork choice only ever descends from the latest
    // finalized block, so a vote whose head sits on a branch orphaned by
    // finalization carries no weight. Rejecting it here stops a stale vote from
    // re-entering the pools after finalization pruning has dropped it. This is
    // sound because the store's finalized checkpoint is re-derived from the head
    // on each update, so it is always an ancestor of the head. See leanSpec #1179.
    let finalized = store
        .latest_finalized()
        .expect("latest finalized checkpoint exists");
    if !checkpoint_is_ancestor(store, &finalized, &data.head, &head_header) {
        return Err(StoreError::HeadNotDescendantOfFinalized {
            head_root: data.head.root,
            head_slot: data.head.slot,
            finalized_root: finalized.root,
            finalized_slot: finalized.slot,
        });
    }

    // Head Consistency Check - A vote cannot have observed its head before that
    // head existed, so the vote's slot must not precede the head block's slot.
    if data.slot < data.head.slot {
        return Err(StoreError::AttestationSlotBeforeHead {
            attestation_slot: data.slot,
            head_slot: data.head.slot,
        });
    }

    // Time Check - Honest validators emit votes only after their slot has begun.
    // Allow a small disparity margin for clock skew between peers.
    //
    // The bound is in intervals, not slots: a whole-slot margin would let an
    // adversary pre-publish next-slot aggregates ahead of any honest validator.
    let attestation_start_interval = data.slot.saturating_mul(INTERVALS_PER_SLOT);
    let store_intervals = store.intervals_since_genesis();
    if attestation_start_interval > store_intervals + GOSSIP_DISPARITY_INTERVALS {
        return Err(StoreError::AttestationTooFarInFuture {
            attestation_slot: data.slot,
            store_time: store_intervals,
        });
    }

    Ok(())
}

/// Process a tick event.
///
/// Walks the store clock forward one interval at a time, running that
/// interval's duty at each step, and stops at the last interval boundary at or
/// before `timestamp_ms`. The clock itself is `Store::time_ms`, the single row
/// both chains share; this function reads and writes it on the interval grid,
/// which `Store::intervals_since_genesis` derives. Slot and
/// interval-within-slot are:
///   slot     = store.intervals_since_genesis() / INTERVALS_PER_SLOT
///   interval = store.intervals_since_genesis() % INTERVALS_PER_SLOT
///
/// The clock lands on a boundary rather than on `timestamp_ms` itself because
/// the boundary is what was actually processed: the leftover milliseconds
/// carry no duty that has run. Nothing needs finer than that from the store,
/// since the actor schedules against its own wall-clock reading.
pub fn on_tick(store: &mut Store, timestamp_ms: u64, has_proposal: bool) {
    // Convert UNIX timestamp (ms) to interval count since genesis
    let genesis_time_ms = store.config().genesis_time_ms();
    let milliseconds_per_interval = store.config().milliseconds_per_interval();
    let time_delta_ms = timestamp_ms.saturating_sub(genesis_time_ms);
    let time = time_delta_ms / milliseconds_per_interval;

    // The clock, set to the start of interval `intervals`. Every write below
    // goes through this, so the row can only ever hold a boundary.
    let set_interval = |store: &mut Store, intervals: u64| {
        store
            .set_time_ms(genesis_time_ms + intervals * milliseconds_per_interval)
            .expect("set_time_ms should succeed");
    };

    // If we're more than a slot behind, fast-forward to a slot before.
    // Operations are idempotent, so this should be fine.
    //
    // The one place the clock moves backwards, and deliberately: it is what
    // makes the loop below replay the last slot. A `timestamp_ms` that simply
    // precedes the store's own clock (the fork-choice fixtures' `tick_to_slot`
    // ticks to a block's slot start, which can) leaves it alone instead, since
    // neither this branch nor the loop fires.
    if time.saturating_sub(store.intervals_since_genesis()) > INTERVALS_PER_SLOT {
        set_interval(store, time - INTERVALS_PER_SLOT);
    }

    while store.intervals_since_genesis() < time {
        let intervals = store.intervals_since_genesis() + 1;
        set_interval(store, intervals);

        let slot = intervals / INTERVALS_PER_SLOT;
        let interval = SlotInterval::from_intervals_since_genesis(intervals);

        trace!(%slot, ?interval, "processing tick");

        // has_proposal is only signaled for the final tick (matching Python spec behavior)
        let is_final_tick = intervals == time;
        let should_signal_proposal = has_proposal && is_final_tick;

        // NOTE: here we assume on_tick never skips intervals.
        // Interval 2 (committee-signature aggregation) is no longer handled here:
        // the blockchain actor orchestrates the aggregation worker directly so
        // the actor's message loop stays unblocked during the expensive XMSS
        // proofs. See `BlockChainServer::start_aggregation_session` in `lib.rs`.
        match interval {
            SlotInterval::BlockPublication => {
                // Start of slot - process attestations if proposal exists
                if should_signal_proposal {
                    accept_new_attestations(store);
                }
            }
            SlotInterval::AttestationProduction => {
                // Vote propagation — no action
            }
            SlotInterval::Aggregation => {
                // Aggregation is driven by the actor (off-thread); nothing to do here.
            }
            SlotInterval::SafeTargetUpdate => {
                // Update safe target for validators
                update_safe_target(store);
            }
            SlotInterval::EndOfSlot => {
                // End of slot - accept accumulated attestations and log tree
                if let Some(update) = accept_new_attestations(store) {
                    log_fork_choice_tree(store, &update);
                }
            }
        }
    }
}

/// Process a gossiped attestation with signature verification.
///
/// Every subscriber validates the attestation data and verifies the XMSS
/// signature so invalid messages get caught at the edge. Only aggregators
/// store the signature for later aggregation at interval 2; non-aggregators
/// drop it after verification.
pub fn on_gossip_attestation(
    store: &mut Store,
    signed_attestation: &SignedAttestation,
    is_aggregator: bool,
) -> Result<(), StoreError> {
    let validator_id = signed_attestation.validator_id;
    let attestation = Attestation {
        validator_id,
        data: signed_attestation.data.clone(),
    };
    validate_attestation_data(store, &attestation.data)
        .inspect_err(|_| metrics::inc_attestations_invalid())?;

    let hashed = HashedAttestationData::new(attestation.data.clone());
    let data_root = hashed.root();

    let target = attestation.data.target;
    let target_state = store
        .get_state(&target.root)
        .expect("target state exists")
        .ok_or(StoreError::MissingTargetState(target.root))?;
    let target_state = target_state.expect_lean();
    if validator_id >= target_state.validators.len() as u64 {
        return Err(StoreError::ValidatorNotInState {
            validator_index: validator_id,
        });
    }
    let validator_pubkey = ValidatorPublicKey::from_bytes(
        &target_state.validators[validator_id as usize].attestation_pubkey,
    )
    .map_err(|_| StoreError::PubkeyDecodingFailed(validator_id))?;

    // Verify the validator's XMSS signature
    let slot = u32::try_from(attestation.data.slot)
        .map_err(|_| StoreError::SlotOutOfRange(attestation.data.slot))?;
    let signature = ValidatorSignature::from_bytes(&signed_attestation.signature)
        .map_err(|_| StoreError::SignatureDecodingFailed)?;
    let is_valid = {
        let _timing = metrics::time_pq_sig_attestation_verification();
        signature.is_valid(&validator_pubkey, slot, &data_root)
    };
    if !is_valid {
        metrics::inc_pq_sig_attestation_signatures_invalid();
        return Err(StoreError::SignatureVerificationFailed);
    }
    metrics::inc_pq_sig_attestation_signatures_valid();

    // Only aggregators persist the signature for later aggregation at
    // interval 2. Non-aggregators drop the validated attestation — they
    // still participate in the mesh so peers see the message propagate.
    if is_aggregator {
        store.insert_gossip_signature(hashed, validator_id, signature);
        metrics::update_gossip_signatures(store.gossip_signatures_count());
    }

    metrics::inc_attestations_valid();

    let slot = attestation.data.slot;
    let target_slot = attestation.data.target.slot;
    let source_slot = attestation.data.source.slot;
    info!(
        slot,
        validator = validator_id,
        target_slot,
        target_root = %ShortRoot(&attestation.data.target.root.0),
        source_slot,
        source_root = %ShortRoot(&attestation.data.source.root.0),
        "Attestation processed"
    );

    Ok(())
}

/// Process a gossiped aggregated attestation from the aggregation subnet.
///
/// Aggregated attestations arrive from committee aggregators and contain a proof
/// covering multiple validators. After signature verification, one entry is
/// stored per unique attestation data (not per participating validator) in the
/// pending pool; participant bits are carried in the proof itself.
pub fn on_gossip_aggregated_attestation(
    store: &mut Store,
    aggregated: SignedAggregatedAttestation,
) -> Result<(), StoreError> {
    on_gossip_aggregated_attestation_core(store, aggregated, true)
}

/// Process a gossiped aggregated attestation WITHOUT verifying its proof.
///
/// Only for spec tests whose fixtures carry mocked (placeholder) proofs
/// (`proofSetting == 0`); production paths must use
/// [`on_gossip_aggregated_attestation`].
pub fn on_gossip_aggregated_attestation_without_verification(
    store: &mut Store,
    aggregated: SignedAggregatedAttestation,
) -> Result<(), StoreError> {
    on_gossip_aggregated_attestation_core(store, aggregated, false)
}

fn on_gossip_aggregated_attestation_core(
    store: &mut Store,
    aggregated: SignedAggregatedAttestation,
    verify: bool,
) -> Result<(), StoreError> {
    validate_attestation_data(store, &aggregated.data)
        .inspect_err(|_| metrics::inc_attestations_invalid())?;

    let target_state = store
        .get_state(&aggregated.data.target.root)
        .expect("target state exists")
        .ok_or(StoreError::MissingTargetState(aggregated.data.target.root))?;
    let validators = &target_state.expect_lean().validators;
    let num_validators = validators.len() as u64;

    let participant_indices: Vec<u64> = aggregated.proof.participant_indices().collect();
    if participant_indices.is_empty() {
        return Err(StoreError::EmptyAggregationBits);
    }
    if let Some(&validator_index) = participant_indices
        .iter()
        .find(|&&vid| vid >= num_validators)
    {
        return Err(StoreError::ValidatorNotInState { validator_index });
    }

    let pubkeys: Vec<_> = participant_indices
        .iter()
        .map(|&vid| {
            ValidatorPublicKey::from_bytes(&validators[vid as usize].attestation_pubkey)
                .map_err(|_| StoreError::PubkeyDecodingFailed(vid))
        })
        .collect::<Result<_, _>>()?;

    let hashed = HashedAttestationData::new(aggregated.data.clone());
    let data_root = hashed.root();
    let slot = u32::try_from(aggregated.data.slot)
        .map_err(|_| StoreError::SlotOutOfRange(aggregated.data.slot))?;

    if verify {
        let _timing = metrics::time_pq_sig_aggregated_signatures_verification();
        ethlambda_crypto::verify_aggregated_signature(
            &aggregated.proof.proof,
            pubkeys,
            &data_root,
            slot,
        )
        .inspect(|_| metrics::inc_pq_sig_aggregated_signatures_valid())
        .inspect_err(|_| metrics::inc_pq_sig_aggregated_signatures_invalid())
        .map_err(StoreError::AggregateVerificationFailed)?;
    }

    // Read stats before moving the proof into the store.
    let num_participants = aggregated.proof.participants.count_ones();
    let target_slot = aggregated.data.target.slot;
    let target_root = aggregated.data.target.root;
    let source_slot = aggregated.data.source.slot;
    let slot = aggregated.data.slot;

    store.insert_new_aggregated_payload(hashed, aggregated.proof);
    metrics::update_latest_new_aggregated_payloads(store.new_aggregated_payloads_count());

    info!(
        slot,
        num_participants,
        target_slot,
        target_root = %ShortRoot(&target_root.0),
        source_slot,
        "Aggregated attestation processed"
    );

    metrics::inc_attestations_valid();

    Ok(())
}

/// Process a new block and update the forkchoice state (with signature verification).
///
/// This is the safe default: it always verifies cryptographic signatures
/// and stores them for future block building. Use this for all production paths.
pub fn on_block(store: &mut Store, signed_block: SignedBlock) -> Result<StoreTimings, StoreError> {
    on_block_core(store, signed_block, true)
}

/// Process a new block without signature verification.
///
/// This skips all cryptographic checks and signature storage. Use only in tests
/// where signatures are absent or irrelevant (e.g., fork choice spec tests).
pub fn on_block_without_verification(
    store: &mut Store,
    signed_block: SignedBlock,
) -> Result<StoreTimings, StoreError> {
    on_block_core(store, signed_block, false)
}

/// Core block processing logic.
///
/// When `verify` is true, cryptographic signatures are verified.
/// When false, all signature checks are skipped.
fn on_block_core(
    store: &mut Store,
    signed_block: SignedBlock,
    verify: bool,
) -> Result<StoreTimings, StoreError> {
    let timing = metrics::time_fork_choice_block_processing();
    let block_start = std::time::Instant::now();
    let mut timings = StoreTimings {
        guards_start: Some(block_start),
        ..StoreTimings::default()
    };

    let block = &signed_block.message;
    let block_root = block.hash_tree_root();
    let slot = block.slot;

    // Skip duplicate blocks (idempotent operation)
    if store
        .has_state_at(slot, &block_root)
        .expect("DB read should succeed")
    {
        timing.discard();
        // Nothing ran, so nothing but the guard boundary is marked: the report
        // this feeds prints only the rows whose timings are present.
        timings.guards_end = Some(std::time::Instant::now());
        return Ok(timings);
    }

    // Verify parent state is available
    // Note: Parent block existence is checked by the caller before calling this function.
    // This check ensures the state has been computed for the parent block.
    let parent_state = store
        .get_state(&block.parent_root)
        .expect("DB read should succeed")
        .ok_or(StoreError::MissingParentState {
            parent_root: block.parent_root,
            slot,
        })?;
    let parent_state = parent_state.expect_lean();

    // Bound the block's slot before the state transition runs (leanSpec #1182).
    //
    // The transition advances the state one slot at a time from the parent up to
    // `block.slot`, so a block far beyond its parent, or far in the future, would
    // drive that walk unboundedly. Both guards live here at the untrusted-input
    // boundary and run before the expensive signature verification, so a crafted
    // block is rejected cheaply.
    let slot_gap = slot.saturating_sub(parent_state.slot);
    if slot_gap > HISTORICAL_ROOTS_LIMIT as u64 {
        return Err(StoreError::BlockSlotGapTooLarge {
            gap: slot_gap,
            max: HISTORICAL_ROOTS_LIMIT as u64,
        });
    }
    // Horizon is the current slot plus one whole slot of margin, so an intended
    // early block still imports (mirrors the attestation future-slot guard, but
    // with a whole-slot rather than one-interval margin).
    //
    // From the interval clock, so that it mirrors that guard rather than merely
    // resembling it: `on_tick` rewinds the interval clock by a slot to replay
    // one after a gap, and reading the shared UNIX-second clock here instead
    // would quietly widen the horizon by that slot.
    let current_slot = store.intervals_since_genesis() / INTERVALS_PER_SLOT;
    if slot > current_slot + 1 {
        return Err(StoreError::BlockTooFarInFuture {
            block_slot: slot,
            current_slot,
        });
    }

    // Each unique AttestationData must appear at most once per block.
    let attestations = &signed_block.message.body.attestations;
    let mut seen = HashSet::with_capacity(attestations.len());
    for att in attestations {
        if !seen.insert(&att.data) {
            return Err(StoreError::DuplicateAttestationData {
                count: attestations.len(),
                unique: seen.len(),
            });
        }
    }
    // Reject blocks exceeding the per-block distinct-attestation-data cap (leanSpec #536).
    if seen.len() > MAX_ATTESTATIONS_DATA {
        return Err(StoreError::TooManyAttestationData {
            count: seen.len(),
            max: MAX_ATTESTATIONS_DATA,
        });
    }

    let sig_verification_start = std::time::Instant::now();
    timings.guards_end = Some(sig_verification_start);
    if verify {
        // Validate cryptographic signatures
        let verified = verify_block_signatures(parent_state, &signed_block)?;
        timings.verify_structural_start = verified.structural_start;
        timings.verify_structural_end = verified.structural_end;
        timings.verify_crypto_start = verified.crypto_start;
        timings.verify_crypto_end = verified.crypto_end;
    }
    let sig_verification = sig_verification_start.elapsed();

    let block = signed_block.message.clone();

    // Execute state transition function to compute post-block state. Clones
    // through the cache's `Arc` since the transition mutates in place and the
    // store's own cached parent state must be left untouched.
    let state_transition_start = std::time::Instant::now();
    timings.stf_start = Some(state_transition_start);
    let mut post_state = parent_state.clone();
    ethlambda_state_transition::state_transition(&mut post_state, &block)?;
    let state_transition = state_transition_start.elapsed();
    timings.stf_end = Some(std::time::Instant::now());

    // Cache the state root in the latest block header
    let state_root = block.state_root;
    post_state.latest_block_header.state_root = state_root;

    // Advance the justified checkpoint when the post-state names a higher one
    // (leanSpec `advance_to`: monotonic by slot). Finalized is intentionally not
    // latched here; it is recomputed from the head's chain in `update_head`.
    let justified = (post_state.latest_justified.slot > store.latest_justified().unwrap().slot)
        .then_some(post_state.latest_justified);

    if let Some(justified) = justified {
        store
            .update_checkpoints(ForkCheckpoints::new(
                store.head().unwrap(),
                Some(justified),
                None,
            ))
            .expect("update_checkpoints should succeed");
    }

    // Store signed block, and hand the post-state to the storage crate's
    // background writer. `insert_state` only enqueues; the state's own
    // encode/diff/commit cost is measured on that thread instead, as
    // `lean_state_write_seconds`, not here.
    timings.db_write_start = Some(std::time::Instant::now());
    store
        .insert_signed_block(block_root, SignedBeaconBlock::Lean(signed_block.clone()))
        .expect("DB insert should succeed");
    store
        .insert_state(block_root, BeaconState::Lean(post_state))
        .expect("DB insert should succeed");
    timings.db_write_end = Some(std::time::Instant::now());

    // Block-included attestations are intentionally not counted here.
    // `lean_attestations_valid_total` tracks the gossip validation pipeline
    // (symmetric with `inc_attestations_invalid`), matching leanSpec. Votes
    // arriving inside a block are counted by
    // `lean_state_transition_attestations_processed_total` instead.

    // Update forkchoice head based on new block and attestations
    timings.fc_head_start = Some(std::time::Instant::now());
    update_head(store);
    timings.fc_head_end = Some(std::time::Instant::now());

    let block_total = block_start.elapsed();
    // Every number here is a row of the import tree `BlockImportReport` prints,
    // which additionally separates the writes and the head update this log
    // folded into `block_total`. Kept at debug so the two do not say the same
    // thing twice at info on every imported block, and so the paths with no
    // report to print (the spec-test runner, the corpus builder) still have
    // something to turn on.
    debug!(
        %slot,
        %block_root,
        %state_root,
        ?sig_verification,
        ?state_transition,
        ?block_total,
        "Processed new block"
    );
    Ok(timings)
}

/// Calculate target checkpoint for validator attestations.
///
/// NOTE: this assumes that we have all the blocks from the head back to the latest finalized.
pub fn get_attestation_target(store: &Store) -> Checkpoint {
    get_attestation_target_with_checkpoints(
        store,
        store.latest_justified().unwrap(),
        store.latest_finalized().unwrap(),
    )
}

/// Calculate target checkpoint using the provided justified and finalized checkpoints
/// instead of reading them from the store.
///
/// This is needed by the proposer, whose block hasn't been imported yet but whose
/// state transition may have advanced justification/finalization.
///
/// Note: the walk-back still starts from `store.head()` (the pre-import head), not
/// the new block. This is correct because the new block is only 1 slot ahead with less than 2/3 of votes — the
/// walk-back immediately reaches the same chain. The important fix is using the
/// post-state justified/finalized for the justifiability check and clamping guard.
pub fn get_attestation_target_with_checkpoints(
    store: &Store,
    justified: Checkpoint,
    finalized: Checkpoint,
) -> Checkpoint {
    // Start from current head
    let mut target_block_root = store.head().unwrap();
    let mut target_header = store
        .get_block_header(&target_block_root)
        .expect("head block exists")
        .unwrap();

    let safe_target_block_slot = store
        .get_block_header(&store.safe_target().unwrap())
        .expect("safe target exists")
        .unwrap()
        .slot;

    // Walk back toward safe target (up to `JUSTIFICATION_LOOKBACK_SLOTS` steps)
    //
    // This ensures the target doesn't advance too far ahead of safe target,
    // providing a balance between liveness and safety.
    for _ in 0..JUSTIFICATION_LOOKBACK_SLOTS {
        if target_header.slot > safe_target_block_slot {
            target_block_root = target_header.parent_root;
            target_header = store
                .get_block_header(&target_block_root)
                .expect("parent block exists")
                .unwrap();
        } else {
            break;
        }
    }

    let finalized_slot = finalized.slot;

    // Ensure target is in justifiable slot range
    //
    // Walk back until we find a slot that satisfies justifiability rules
    // relative to the latest finalized checkpoint.
    while target_header.slot > finalized_slot
        && !slot_is_justifiable_after(target_header.slot, finalized_slot)
    {
        target_block_root = target_header.parent_root;
        target_header = store
            .get_block_header(&target_block_root)
            .expect("parent block exists")
            .unwrap();
    }
    // Guard: clamp target to justified (not in the spec).
    //
    // The spec's walk-back has no lower bound, so it can produce attestations
    // where target.slot < source.slot (source = latest_justified). These would
    // fail is_valid_vote Rule 5 (target.slot > source.slot) and be discarded,
    // but producing them wastes work and pollutes the network.
    //
    // This happens when a block advances latest_justified between safe_target
    // updates (interval 2), causing the walk-back to land behind the new
    // justified checkpoint.
    //
    // See https://github.com/blockblaz/zeam/blob/697c293879e922942965cdb1da3c6044187ae00e/pkgs/node/src/forkchoice.zig#L654-L659
    if target_header.slot < justified.slot {
        warn!(
            target_slot = target_header.slot,
            justified_slot = justified.slot,
            "Attestation target walked behind justified source, clamping to justified"
        );
        return justified;
    }

    Checkpoint {
        root: target_block_root,
        slot: target_header.slot,
    }
}

/// Produce attestation data for the given slot.
///
/// The source is the **head state's** latest justified checkpoint, which always
/// lies on the head's own chain. This deliberately diverges from leanSpec, which
/// sources from the store's global `latest_justified` (see
/// <https://github.com/leanEthereum/leanSpec/pull/595>).
///
/// The store's justified is a highest-slot-wins maximum that can latch onto an
/// off-head sibling justified by a minority fork. Voting with such an off-chain
/// source makes every head-chain target fail `is_valid_vote` (the target no
/// longer descends from the source), so the head can never re-justify and block
/// production stalls. Sourcing from the head state keeps the source and target
/// on the same chain, letting justification advance again.
///
/// The target walk-back is fed the same head-state justified so its clamp guard
/// stays consistent with the source we emit.
///
/// Matches leanSpec PR #1166, including its genesis handling: the raw genesis
/// state carries a zero-root justified placeholder that the state transition
/// rebases to the real genesis root on the first block. A vote cast directly on
/// the genesis head normalizes the placeholder the same way, so the source
/// always names a real block (otherwise `validate_attestation_data` rejects it
/// with `UnknownSourceBlock`).
pub fn produce_attestation_data(store: &Store, slot: u64) -> AttestationData {
    let head_root = store.head().unwrap();
    let head_state = store
        .get_state(&head_root)
        .expect("head state exists")
        .unwrap();
    let head_state = head_state.expect_lean();
    let mut source = head_state.latest_justified;

    // Replace the placeholder genesis root with the real (head) one. This only
    // fires on the genesis head, whose state still holds the zero-root
    // placeholder; after the first block the root is already rebased.
    if source.root == H256::ZERO {
        source.root = head_root;
    }

    let head_checkpoint = Checkpoint {
        root: head_root,
        slot: store
            .get_block_header(&head_root)
            .expect("head block exists")
            .unwrap()
            .slot,
    };

    let target_checkpoint = get_attestation_target(store);

    AttestationData {
        slot,
        head: head_checkpoint,
        target: target_checkpoint,
        source,
    }
}

/// Get the head for block proposal at the given slot.
///
/// Ensures store is up-to-date and processes any pending attestations
/// before returning the canonical head.
fn get_proposal_head(store: &mut Store, slot: u64) -> H256 {
    // Calculate time corresponding to this slot
    let config = store.config().time_grid();
    let slot_time_ms = config.genesis_time_ms()
        + SlotInterval::BlockPublication.to_ms_since_genesis(slot, &config);

    // Advance time to current slot (ticking intervals)
    on_tick(store, slot_time_ms, true);

    // Process any pending attestations before proposal
    accept_new_attestations(store);

    store.head().expect("store head exists")
}

/// Produce a block and per-aggregated-attestation signature payloads for the target slot.
///
/// Returns the finalized block and attestation signature payloads aligned
/// with `block.body.attestations`.
pub fn produce_block_with_signatures(
    store: &mut Store,
    slot: u64,
    validator_index: u64,
    config: ProposerConfig,
) -> Result<(Block, Vec<SingleMessageAggregate>, PostBlockCheckpoints), StoreError> {
    // Get parent block and state to build upon
    let head_root = get_proposal_head(store, slot);
    let head_state = store
        .get_state(&head_root)
        .expect("head state exists")
        .ok_or(StoreError::MissingParentState {
            parent_root: head_root,
            slot,
        })?;
    let head_state = head_state.expect_lean();

    // Validate proposer authorization for this slot
    let num_validators = head_state.validators.len() as u64;
    if !is_proposer(validator_index, slot, num_validators) {
        return Err(StoreError::NotProposer {
            validator_index,
            slot,
        });
    }

    // Get known aggregated payloads: data_root -> (AttestationData, Vec<proof>)
    let aggregated_payloads = store.known_aggregated_payloads();

    let known_block_roots = store.get_block_roots()?;

    // The recent blocks of the branch we are extending and the votes they
    // carry, so selection can value an entry for the head weight it would ADD
    // and not only for the justification voters it brings.
    //
    // Deliberately not `extract_latest_known_attestations`: that map is written
    // in lockstep with the aggregated-payload pool this block is built from, so
    // every entry would score zero new head voters and the axis would be dead.
    // And read from `head_root` rather than kept as a running map, because a
    // map fed by every block import cannot tell a vote this branch carries from
    // one a sibling we abandoned carried.
    let head_window = store.extract_head_vote_window(head_root, HEAD_VOTE_WINDOW_BLOCKS);

    let inputs = ProposalInputs {
        known_block_roots: &known_block_roots,
        aggregated_payloads: &aggregated_payloads,
        head_window,
    };

    let (block, signatures, post_checkpoints) = {
        let _timing = metrics::time_block_building_payload_aggregation();
        build_block(head_state, slot, validator_index, head_root, inputs, config)?
    };

    // leanSpec #595: ideally the produced block should not lag the store's
    // justified checkpoint, since peers processing it would not see
    // justification advance, degrading liveness. The fixed-point loop in
    // `build_block` is expected to incorporate pool attestations that close any
    // divergence inherited from a minority fork, but it may not always
    // converge. We still publish the block in that case (halting block
    // production freezes the chain, which is worse) and only log the divergence.
    let store_justified_slot = store
        .latest_justified()
        .expect("latest finalized checkpoint exists")
        .slot;
    if post_checkpoints.justified.slot < store_justified_slot {
        warn!(
            %slot,
            proposer = validator_index,
            block_justified_slot = post_checkpoints.justified.slot,
            store_justified_slot,
            "Produced block justified slot is behind store justified slot; \
             fixed-point attestation loop did not converge"
        );
    }

    metrics::observe_block_aggregated_payloads(signatures.len());

    Ok((block, signatures, post_checkpoints))
}

/// Errors that can occur during Store operations.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Storage(#[from] ethlambda_storage::Error),

    #[error("Parent state not found for slot {slot}. Missing block: {parent_root}")]
    MissingParentState { parent_root: H256, slot: u64 },

    /// A gossiped vote names a validator the target state's registry does not
    /// hold (spec `VALIDATOR_NOT_IN_STATE`).
    #[error("Validator {validator_index} is not in the state registry")]
    ValidatorNotInState { validator_index: u64 },

    /// A block attestation's participant bits reach past the registry
    /// (spec `VALIDATOR_INDEX_OUT_OF_RANGE`).
    #[error(
        "Attester index {validator_index} is beyond the {num_validators} registered validators"
    )]
    AttesterIndexOutOfRange {
        validator_index: u64,
        num_validators: u64,
    },

    /// A block's `proposer_index` reaches past the registry
    /// (spec `PROPOSER_INDEX_OUT_OF_RANGE`).
    #[error("Proposer index {proposer_index} is beyond the {num_validators} registered validators")]
    ProposerIndexOutOfRange {
        proposer_index: u64,
        num_validators: u64,
    },

    #[error("Failed to decode validator {0}'s public key")]
    PubkeyDecodingFailed(u64),

    #[error("Validator signature could not be decoded")]
    SignatureDecodingFailed,

    #[error("Validator signature verification failed")]
    SignatureVerificationFailed,

    #[error("Block slot {0} exceeds u32 range")]
    SlotOutOfRange(u64),

    #[error("State transition failed: {0}")]
    StateTransitionFailed(#[from] ethlambda_state_transition::Error),

    #[error("Unknown source block: {0}")]
    UnknownSourceBlock(H256),

    #[error("Unknown target block: {0}")]
    UnknownTargetBlock(H256),

    #[error("Unknown head block: {0}")]
    UnknownHeadBlock(H256),

    #[error("Source checkpoint slot exceeds target")]
    SourceExceedsTarget,

    #[error("Head checkpoint slot {head_slot} is older than target slot {target_slot}")]
    HeadOlderThanTarget { head_slot: u64, target_slot: u64 },

    #[error("Source checkpoint slot {checkpoint_slot} does not match block slot {block_slot}")]
    SourceSlotMismatch {
        checkpoint_slot: u64,
        block_slot: u64,
    },

    #[error("Target checkpoint slot {checkpoint_slot} does not match block slot {block_slot}")]
    TargetSlotMismatch {
        checkpoint_slot: u64,
        block_slot: u64,
    },

    #[error("Head checkpoint slot {checkpoint_slot} does not match block slot {block_slot}")]
    HeadSlotMismatch {
        checkpoint_slot: u64,
        block_slot: u64,
    },

    #[error("Source checkpoint must be ancestor of target")]
    SourceNotAncestorOfTarget,

    #[error("Target checkpoint must be ancestor of head")]
    TargetNotAncestorOfHead,

    #[error(
        "Head checkpoint {head_root} at slot {head_slot} does not descend from finalized block {finalized_root} at slot {finalized_slot}"
    )]
    HeadNotDescendantOfFinalized {
        head_root: H256,
        head_slot: u64,
        finalized_root: H256,
        finalized_slot: u64,
    },

    #[error("Attestation slot {attestation_slot} precedes head block slot {head_slot}")]
    AttestationSlotBeforeHead {
        attestation_slot: u64,
        head_slot: u64,
    },

    #[error(
        "Attestation slot {attestation_slot} is too far in future (store time: {store_time} intervals)"
    )]
    AttestationTooFarInFuture {
        attestation_slot: u64,
        store_time: u64,
    },

    #[error("Aggregated signature verification failed: {0}")]
    AggregateVerificationFailed(ethlambda_crypto::VerificationError),

    #[error("Block proof verification failed: {0}")]
    BlockProofVerificationFailed(ethlambda_crypto::VerificationError),

    #[error("Signature aggregation failed: {0}")]
    SignatureAggregationFailed(ethlambda_crypto::AggregationError),

    #[error("Missing target state for block: {0}")]
    MissingTargetState(H256),

    #[error("Aggregated attestation references no participants")]
    EmptyAggregationBits,

    #[error("Validator {validator_index} is not the proposer for slot {slot}")]
    NotProposer { validator_index: u64, slot: u64 },

    #[error(
        "Block contains duplicate AttestationData entries: {count} entries but only {unique} unique"
    )]
    DuplicateAttestationData { count: usize, unique: usize },

    #[error("Block contains {count} distinct AttestationData entries; maximum is {max}")]
    TooManyAttestationData { count: usize, max: usize },

    #[error("Block slot gap {gap} beyond parent exceeds historical roots limit {max}")]
    BlockSlotGapTooLarge { gap: u64, max: u64 },

    #[error("Block slot {block_slot} is beyond the future horizon (current slot: {current_slot})")]
    BlockTooFarInFuture { block_slot: u64, current_slot: u64 },
}

/// Full verification of a signed block's merged multi-message aggregate proof.
///
/// Structural pre-checks (fast fail) bound the body itself: attestation count,
/// no duplicate `AttestationData`, and every participant and the proposer in
/// range of the validator registry. The claims the proof must carry are then
/// rederived from the body, one `(message, slot, pubkeys)` per attestation plus
/// a trailing proposer entry, and handed to leanVM's verifier. None of them is
/// on the wire, so a proof over other messages, slots or keys fails inside the
/// SNARK rather than at a compare ahead of it.
///
/// Exposed publicly so RPC handlers (notably the Hive test-driver
/// `verify_signatures/run` endpoint) can run the exact same verification path
/// the import pipeline uses; the production import path also calls this from
/// [`on_block_core`].
pub fn verify_block_signatures(
    state: &State,
    signed_block: &SignedBlock,
) -> Result<VerifyTimings, StoreError> {
    let total_start = std::time::Instant::now();
    let mut timings = VerifyTimings {
        structural_start: Some(total_start),
        ..VerifyTimings::default()
    };

    let block = &signed_block.message;
    let attestations = &block.body.attestations;

    let validators = &state.validators;
    let num_validators = validators.len() as u64;

    // Bounds-check participants before paying for the SNARK verifier.
    // Per-component pubkeys are resolved from the block body itself; the
    // wire proof carries no separate participant declaration to cross-check
    // against (leanSpec PR #717).
    for attestation in attestations.iter() {
        for vid in validator_indices(&attestation.aggregation_bits) {
            if vid >= num_validators {
                return Err(StoreError::AttesterIndexOutOfRange {
                    validator_index: vid,
                    num_validators,
                });
            }
        }
    }
    if block.proposer_index >= num_validators {
        return Err(StoreError::ProposerIndexOutOfRange {
            proposer_index: block.proposer_index,
            num_validators,
        });
    }

    let block_root = block.hash_tree_root();
    let structural_elapsed = total_start.elapsed();
    timings.structural_end = Some(std::time::Instant::now());

    // Rederive the claims the merged proof must carry from the block body: one
    // `(message, slot, pubkeys)` per attestation, then the proposer's. Nothing
    // of this is on the wire, so it is the caller's view that binds the proof;
    // attestation claims use each participant's attestation_pubkey, the
    // trailing proposer claim the proposal_pubkey of `block.proposer_index`.
    let expected_components = attestations.len() + 1;
    let mut components: Vec<SignerSet> = Vec::with_capacity(expected_components);

    for attestation in attestations.iter() {
        let mut pubkeys = Vec::new();
        for vid in validator_indices(&attestation.aggregation_bits) {
            let out_of_range = StoreError::AttesterIndexOutOfRange {
                validator_index: vid,
                num_validators,
            };
            let validator = validators.get(vid as usize).ok_or(out_of_range)?;
            let pk = ValidatorPublicKey::from_bytes(&validator.attestation_pubkey)
                .map_err(|_| StoreError::PubkeyDecodingFailed(vid))?;
            pubkeys.push(pk);
        }
        let slot_u32 = u32::try_from(attestation.data.slot)
            .map_err(|_| StoreError::SlotOutOfRange(attestation.data.slot))?;
        components.push(SignerSet::new(
            attestation.data.hash_tree_root(),
            slot_u32,
            pubkeys,
        ));
    }

    let proposer_out_of_range = StoreError::ProposerIndexOutOfRange {
        proposer_index: block.proposer_index,
        num_validators,
    };
    let proposer_validator = validators
        .get(block.proposer_index as usize)
        .ok_or(proposer_out_of_range)?;
    let proposer_pubkey = ValidatorPublicKey::from_bytes(&proposer_validator.proposal_pubkey)
        .map_err(|_| StoreError::PubkeyDecodingFailed(block.proposer_index))?;
    let block_slot_u32 =
        u32::try_from(block.slot).map_err(|_| StoreError::SlotOutOfRange(block.slot))?;
    components.push(SignerSet::new(
        block_root,
        block_slot_u32,
        vec![proposer_pubkey],
    ));

    let merged_bytes = signed_block.proof.proof_bytes();

    let crypto_start = std::time::Instant::now();
    timings.crypto_start = Some(crypto_start);
    ethlambda_crypto::verify_type_2_signature(merged_bytes, &components)
        .map_err(StoreError::BlockProofVerificationFailed)?;
    let crypto_elapsed = crypto_start.elapsed();
    timings.crypto_end = Some(std::time::Instant::now());

    let total_elapsed = total_start.elapsed();
    // At debug for the same reason as `on_block_core`'s own timing log: on the
    // import path the tree already carries both of these spans as rows. The one
    // caller that is not the import path, the Hive driver's `verify_signatures`
    // endpoint, prints no tree and reads the returned timings instead.
    debug!(
        slot = block.slot,
        attestation_count = attestations.len(),
        ?structural_elapsed,
        ?crypto_elapsed,
        ?total_elapsed,
        "Block multi-message aggregate proof verified"
    );

    Ok(timings)
}

/// Check if a head change represents a reorg, returning the depth if so.
///
/// A reorg occurs when the chains diverge - i.e., when walking back from the higher
/// slot head to the lower slot head's slot, we don't arrive at the lower slot head.
/// Returns `Some(depth)` where depth is the number of blocks walked back, or `None`
/// if no reorg occurred.
fn reorg_depth(old_head: H256, new_head: H256, store: &Store) -> Option<u64> {
    if new_head == old_head {
        return None;
    }

    let old_head_header = store
        .get_block_header(&old_head)
        .expect("old head header exists")?;
    let new_head_header = store
        .get_block_header(&new_head)
        .expect("new head header exists")?;

    let old_slot = old_head_header.slot;
    let new_slot = new_head_header.slot;

    // Determine which head has the higher slot and walk back from it
    let (mut current_root, target_slot, target_root) = if new_slot >= old_slot {
        (new_head, old_slot, old_head)
    } else {
        (old_head, new_slot, new_head)
    };

    // Walk back through the chain until we reach the target slot, counting steps.
    // Bounded to avoid unbounded walks in pathological cases.
    const MAX_REORG_DEPTH: u64 = 128;
    let mut depth: u64 = 0;
    while let Ok(Some(current_header)) = store.get_block_header(&current_root) {
        if current_header.slot <= target_slot {
            // We've reached the target slot - check if we're at the target block
            return (current_root != target_root).then_some(depth);
        }
        current_root = current_header.parent_root;
        depth += 1;
        if depth >= MAX_REORG_DEPTH {
            warn!(depth, "Reorg depth exceeded maximum, stopping walk");
            return Some(depth);
        }
    }

    // Couldn't walk back far enough (missing blocks in chain)
    // Assume the ancestor is behind the latest finalized block
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::constants::DEFAULT_MILLISECONDS_PER_SLOT;
    use ethlambda_types::{
        attestation::{AggregatedAttestation, AggregationBits, AttestationData},
        block::{
            AggregatedAttestations, BlockBody, MultiMessageAggregate, SignedBlock,
            SingleMessageAggregate,
        },
        checkpoint::Checkpoint,
        state::State,
    };

    /// Test helper: placeholder block proof bytes.
    ///
    /// In production the merged proof is the raw `to_bytes_without_pubkeys()`
    /// output of a recursive aggregation over every Type-1, which can only be
    /// built by the leanVM prover. Tests that don't go through
    /// `verify_block_signatures` use an empty blob.
    fn make_signed_block_proof(
        _proposer_index: u64,
        _attestation_proofs: Vec<SingleMessageAggregate>,
    ) -> MultiMessageAggregate {
        MultiMessageAggregate::default()
    }

    fn make_bits(indices: &[usize]) -> AggregationBits {
        let max = indices.iter().copied().max().unwrap_or(0);
        let mut bits = AggregationBits::with_length(max + 1).unwrap();
        for &i in indices {
            bits.set(i, true).unwrap();
        }
        bits
    }

    /// The interval clock counts intervals, so it has to advance once per
    /// configured interval rather than once per hardcoded fraction of a second.
    #[test]
    fn on_tick_advances_one_interval_per_configured_interval() {
        use ethlambda_storage::backend::InMemoryBackend;
        use std::sync::Arc;

        const GENESIS_TIME: u64 = 1_000;
        const MILLISECONDS_PER_SLOT: u64 = 8_000;

        let backend = Arc::new(InMemoryBackend::new());
        let genesis_state = State::from_genesis(GENESIS_TIME, vec![]);
        let mut store = Store::from_anchor_state(backend, genesis_state, MILLISECONDS_PER_SLOT);
        let genesis_ms = GENESIS_TIME * 1_000;

        // One interval in: still short of the interval boundary.
        on_tick(&mut store, genesis_ms + 1_599, false);
        assert_eq!(store.intervals_since_genesis(), 0);

        on_tick(&mut store, genesis_ms + 1_600, false);
        assert_eq!(store.intervals_since_genesis(), 1);
        assert_eq!(store.current_slot(), 0);

        // A whole slot in: five intervals, so the slot rolls over.
        on_tick(&mut store, genesis_ms + MILLISECONDS_PER_SLOT, false);
        assert_eq!(store.intervals_since_genesis(), INTERVALS_PER_SLOT);
        assert_eq!(store.current_slot(), 1);
    }

    /// One tick walks the clock interval by interval, and every reading derived
    /// from it must agree about where it landed.
    #[test]
    fn on_tick_leaves_every_derived_clock_on_the_interval_it_processed() {
        use ethlambda_storage::backend::InMemoryBackend;
        use std::sync::Arc;

        const GENESIS_TIME: u64 = 1_770_407_233;
        const MILLISECONDS_PER_SLOT: u64 = 8_000;

        let backend = Arc::new(InMemoryBackend::new());
        let genesis_state = State::from_genesis(GENESIS_TIME, vec![]);
        let mut store = Store::from_anchor_state(backend, genesis_state, MILLISECONDS_PER_SLOT);
        let genesis_ms = GENESIS_TIME * 1_000;

        for slot in 0..4u64 {
            for interval in 0..INTERVALS_PER_SLOT {
                let ms = genesis_ms
                    + slot * MILLISECONDS_PER_SLOT
                    + interval * (MILLISECONDS_PER_SLOT / INTERVALS_PER_SLOT);
                on_tick(&mut store, ms, false);

                let intervals = store.intervals_since_genesis();
                assert_eq!(intervals, slot * INTERVALS_PER_SLOT + interval);
                assert_eq!(
                    store.current_slot(),
                    intervals / INTERVALS_PER_SLOT,
                    "slot {slot} interval {interval}"
                );
                // The row itself holds the boundary that was processed, which
                // here is the tick's own timestamp because every one of these
                // lands on one.
                assert_eq!(store.time_ms().expect("time"), ms);
            }
        }
    }

    /// `tick_to_slot` in the fork-choice fixtures ticks to a block's slot
    /// start, which can precede a tick already applied. The clock may not walk
    /// backwards when it does. (The deliberate replay rewind is a different
    /// case: it needs the target to be more than a slot *ahead*.)
    #[test]
    fn on_tick_never_rewinds_the_clock_for_an_earlier_timestamp() {
        use ethlambda_storage::backend::InMemoryBackend;
        use std::sync::Arc;

        const GENESIS_TIME: u64 = 1_000;
        const MILLISECONDS_PER_SLOT: u64 = 8_000;

        let backend = Arc::new(InMemoryBackend::new());
        let genesis_state = State::from_genesis(GENESIS_TIME, vec![]);
        let mut store = Store::from_anchor_state(backend, genesis_state, MILLISECONDS_PER_SLOT);
        let genesis_ms = GENESIS_TIME * 1_000;

        on_tick(&mut store, genesis_ms + 3 * MILLISECONDS_PER_SLOT, false);
        let advanced_time = store.time_ms().expect("time");
        let advanced_intervals = store.intervals_since_genesis();

        on_tick(&mut store, genesis_ms + MILLISECONDS_PER_SLOT, false);
        assert_eq!(store.time_ms().expect("time"), advanced_time);
        assert_eq!(store.intervals_since_genesis(), advanced_intervals);
    }

    #[test]
    fn on_block_rejects_duplicate_attestation_data() {
        use ethlambda_storage::backend::InMemoryBackend;
        use std::sync::Arc;

        let genesis_state = State::from_genesis(1000, vec![]);
        let backend = Arc::new(InMemoryBackend::new());
        // Use `from_anchor_state` here rather than `get_forkchoice_store`:
        // the latter now enforces `block.state_root == hash_tree_root(state)`,
        // which a synthetic genesis block with zero state_root cannot satisfy.
        let mut store =
            Store::from_anchor_state(backend, genesis_state, DEFAULT_MILLISECONDS_PER_SLOT);

        let head_root = store.head().expect("store head exists");
        let att_data = AttestationData {
            slot: 0,
            head: Checkpoint {
                root: head_root,
                slot: 0,
            },
            target: Checkpoint {
                root: head_root,
                slot: 0,
            },
            source: Checkpoint {
                root: head_root,
                slot: 0,
            },
        };

        let bits_a = make_bits(&[0]);
        let bits_b = make_bits(&[1]);

        // Two attestations with the SAME data - should be rejected
        let attestations = AggregatedAttestations::try_from(vec![
            AggregatedAttestation {
                aggregation_bits: bits_a.clone(),
                data: att_data.clone(),
            },
            AggregatedAttestation {
                aggregation_bits: bits_b.clone(),
                data: att_data.clone(),
            },
        ])
        .unwrap();

        let block = Block {
            slot: 1,
            proposer_index: 0,
            parent_root: head_root,
            state_root: H256::ZERO,
            body: BlockBody { attestations },
        };
        let block_root = block.hash_tree_root();
        let att_root = att_data.hash_tree_root();
        let _ = (block_root, att_root); // unused under the slim wire format
        let proof = make_signed_block_proof(
            0,
            vec![
                SingleMessageAggregate::empty(bits_a),
                SingleMessageAggregate::empty(bits_b),
            ],
        );
        let signed_block = SignedBlock {
            message: block,
            proof,
        };

        let result = on_block_without_verification(&mut store, signed_block);
        assert!(
            matches!(
                result,
                Err(StoreError::DuplicateAttestationData {
                    count: 2,
                    unique: 1,
                })
            ),
            "Expected DuplicateAttestationData, got: {result:?}"
        );
    }

    /// A lean reorg to a sibling that finalized less moves `latest_finalized`
    /// back. If the prune already dropped that checkpoint's state, the node
    /// cannot resume from its own data directory. The prune still catches up
    /// once the justified block's own state finalized more.
    #[test]
    fn a_reorg_that_lowers_finality_keeps_the_finalized_state_on_disk() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_types::beacon::fork::ForkName;
        use std::sync::Arc;

        /// A valid block on `parent`, each vote carrying 3 of 4 validators.
        fn build(store: &Store, parent: H256, slot: u64, votes: &[AttestationData]) -> SignedBlock {
            let parent_state = store.get_state(&parent).unwrap().unwrap();
            let mut state = parent_state.expect_lean().clone();
            let attestations: Vec<_> = votes
                .iter()
                .map(|data| AggregatedAttestation {
                    aggregation_bits: make_bits(&[0, 1, 2]),
                    data: data.clone(),
                })
                .collect();
            let mut block = Block {
                slot,
                proposer_index: slot % 4,
                parent_root: parent,
                state_root: H256::ZERO,
                body: BlockBody {
                    attestations: attestations.try_into().unwrap(),
                },
            };
            ethlambda_state_transition::process_slots(&mut state, slot).unwrap();
            ethlambda_state_transition::process_block(&mut state, &block).unwrap();
            block.state_root = state.hash_tree_root();
            SignedBlock {
                message: block,
                proof: make_signed_block_proof(0, vec![]),
            }
        }

        // What the actor does with a block: import it, then prune.
        fn import(store: &mut Store, block: &SignedBlock) -> Checkpoint {
            let slot = block.message.slot;
            set_interval_clock(store, slot * INTERVALS_PER_SLOT);
            on_block_without_verification(store, block.clone()).unwrap();
            store.prune_old_data().unwrap();
            Checkpoint {
                root: block.message.hash_tree_root(),
                slot,
            }
        }

        fn vote(source: Checkpoint, target: Checkpoint) -> AttestationData {
            AttestationData {
                slot: target.slot,
                head: target,
                target,
                source,
            }
        }

        let interval = ForkName::Lean.snapshot_interval();
        // The slots below are picked around this interval.
        assert_eq!(interval, 1024);
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1000, make_validators(4)),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let genesis = Checkpoint {
            root: store.head().unwrap(),
            slot: 0,
        };

        // The slots are justifiable in turn, so each vote below finalizes its
        // source: 992 = 31 * 32 and 1024 = 32^2 from genesis, then 1028 is
        // 36 = 6^2 past 992.
        let block = build(&store, genesis.root, 992, &[]);
        let low = import(&mut store, &block);
        let block = build(&store, low.root, interval, &[vote(genesis, low)]);
        let boundary = import(&mut store, &block);
        let block = build(&store, boundary.root, 1028, &[vote(low, boundary)]);
        let parent = import(&mut store, &block);
        assert_eq!(store.latest_finalized().unwrap(), low);

        // Built before the node sees the block that finalizes the boundary,
        // and voted for by every validator that did not see it either.
        let sibling = build(&store, parent.root, 1030, &[]);
        let block = build(&store, parent.root, 1029, &[vote(boundary, parent)]);
        let tip = import(&mut store, &block);
        assert_eq!(store.latest_finalized().unwrap(), boundary);

        let sibling = import(&mut store, &sibling);
        store.insert_new_aggregated_payload(
            HashedAttestationData::new(AttestationData {
                slot: 1030,
                head: sibling,
                target: parent,
                source: boundary,
            }),
            SingleMessageAggregate::empty(make_bits(&[0, 1, 2])),
        );
        accept_new_attestations(&mut store);
        assert_eq!(store.head().unwrap(), sibling.root);
        assert_eq!(store.latest_finalized().unwrap(), low);

        // Reopen from the same backend, as a restart does.
        drop(store);
        let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
        let state = store.verify_anchor_states().expect("anchor states");
        assert_eq!(state.expect_lean().slot, low.slot);
        assert_eq!(store.states_pruned_below().unwrap(), 0);

        // Justify 1029, whose own state finalized the boundary: it is 5 past
        // the boundary, so justifiable, and the vote finalizes 1028. Now the
        // prune cuts behind the boundary.
        let block = build(&store, tip.root, 1031, &[vote(parent, tip)]);
        import(&mut store, &block);
        assert_eq!(store.latest_justified().unwrap(), tip);
        assert_eq!(store.latest_finalized().unwrap(), parent);
        assert_eq!(store.states_pruned_below().unwrap(), interval);

        // A reopened store has an empty state cache, so these read the tables.
        drop(store);
        let resumed = Store::from_db_state(backend).unwrap().unwrap();
        assert!(resumed.get_state(&low.root).unwrap().is_none());
        let state = resumed.verify_anchor_states().expect("anchor states");
        assert_eq!(state.expect_lean().slot, parent.slot);
    }

    /// Insert a header-only block at `root` with the given slot and parent.
    ///
    /// Empty body means `get_block_header` resolves it without a body row, which
    /// is all `validate_attestation_data` needs for the ancestry walk.
    fn insert_test_block(store: &mut Store, root: H256, slot: u64, parent_root: H256) {
        let signed_block = SignedBlock {
            message: Block {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body: BlockBody::default(),
            },
            proof: make_signed_block_proof(0, vec![]),
        };
        store
            .insert_signed_block(root, SignedBeaconBlock::Lean(signed_block))
            .expect("insert test block should succeed");
    }

    /// Put `store`'s clock at the start of interval `intervals` since genesis.
    ///
    /// These tests are about the interval grid, but the store keeps one
    /// millisecond row, so this is the conversion, written once and read off
    /// the store's own configuration rather than a repeated literal.
    fn set_interval_clock(store: &mut Store, intervals: u64) {
        let config = store.config();
        let ms = config.genesis_time_ms() + intervals * config.milliseconds_per_interval();
        store.set_time_ms(ms).expect("set_time_ms should succeed");
    }

    fn new_test_store() -> Store {
        use ethlambda_storage::backend::InMemoryBackend;
        use std::sync::Arc;
        let genesis_state = State::from_genesis(1000, vec![]);
        let backend = Arc::new(InMemoryBackend::new());
        Store::from_anchor_state(backend, genesis_state, DEFAULT_MILLISECONDS_PER_SLOT)
    }

    /// The produced attestation source must track the head state's justified
    /// checkpoint, not the store's global `latest_justified`. When the store's
    /// justified has latched onto a higher, off-head sibling (a minority fork),
    /// sourcing from it would put the vote's source off the head chain and stall
    /// re-justification; sourcing from the head state keeps it on-chain.
    #[test]
    fn produce_attestation_data_sources_from_head_state_not_store() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        // Head chain: genesis(0) <- a(1) <- b(2), with `b` as head.
        let a = H256([1u8; 32]);
        let b = H256([2u8; 32]);
        insert_test_block(&mut store, a, 1, genesis);
        insert_test_block(&mut store, b, 2, a);

        // Head state justified `a` (slot 1), which lies on the head's chain.
        let head_justified = Checkpoint { root: a, slot: 1 };
        // Persist `b`'s post-state via the diff API, diffed against the genesis
        // anchor. Build it as a valid direct child of genesis (the STF appends the
        // parent block root to historical_block_hashes), with the head's justified
        // checkpoint set; `insert_state` reads the base from
        // `latest_block_header.parent_root`, and `get_state(b)` then returns it
        // from the cache.
        let genesis_state = store.get_state(&genesis).expect("genesis state").unwrap();
        let genesis_state = genesis_state.expect_lean();
        let mut head_state = genesis_state.clone();
        head_state.slot = genesis_state.slot + 1;
        head_state.latest_justified = head_justified;
        head_state.latest_block_header.parent_root = genesis;
        let mut hbh = genesis_state.historical_block_hashes.to_vec();
        hbh.push(genesis);
        head_state.historical_block_hashes = hbh.try_into().expect("within limit");
        store
            .insert_state(b, BeaconState::Lean(head_state))
            .expect("insert head state should succeed");

        // Store's global justified latched onto a higher, off-head checkpoint,
        // as it would after a minority fork justified a slot the head never saw.
        let off_head_justified = Checkpoint {
            root: H256([9u8; 32]),
            slot: 5,
        };
        store
            .update_checkpoints(ForkCheckpoints::new(b, Some(off_head_justified), None))
            .expect("update_checkpoints should succeed");
        set_interval_clock(&mut store, 2 * INTERVALS_PER_SLOT);

        let data = produce_attestation_data(&store, 2);

        assert_eq!(
            data.source, head_justified,
            "source should follow the head state's justified checkpoint"
        );
        assert_ne!(
            data.source,
            store.latest_justified().expect("store has justified"),
            "source must not be the store's off-head global justified"
        );
    }

    /// Fetch a block's header for the ancestry helper, which takes the
    /// descendant's header already in hand.
    fn header_of(store: &Store, root: H256) -> BlockHeader {
        store
            .get_block_header(&root)
            .expect("get_block_header should succeed")
            .expect("test block header exists")
    }

    /// A vote sitting entirely on the canonical chain validates through the
    /// canonical index rather than the parent walk.
    #[test]
    fn validate_attestation_accepts_canonical_vote_via_index() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        let b1 = H256([1u8; 32]);
        let b2 = H256([2u8; 32]);
        let b3 = H256([3u8; 32]);
        insert_test_block(&mut store, b1, 1, genesis);
        insert_test_block(&mut store, b2, 2, b1);
        insert_test_block(&mut store, b3, 3, b2);
        // Moving the head is what populates the canonical slot index.
        store
            .update_checkpoints(ForkCheckpoints::head_only(b3))
            .expect("update_checkpoints should succeed");
        set_interval_clock(&mut store, 3 * INTERVALS_PER_SLOT);

        let data = AttestationData {
            slot: 3,
            source: Checkpoint {
                root: genesis,
                slot: 0,
            },
            target: Checkpoint { root: b1, slot: 1 },
            head: Checkpoint { root: b3, slot: 3 },
        };

        assert!(
            validate_attestation_data(&store, &data).is_ok(),
            "canonical vote must validate"
        );
    }

    /// With the descendant on the canonical chain, an ancestor the index places
    /// on a different branch is rejected without walking down to its slot.
    #[test]
    fn checkpoint_is_ancestor_rejects_off_chain_ancestor_via_index() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        let b1 = H256([1u8; 32]);
        let b2 = H256([2u8; 32]);
        let sibling_1 = H256([3u8; 32]);
        insert_test_block(&mut store, b1, 1, genesis);
        insert_test_block(&mut store, b2, 2, b1);
        insert_test_block(&mut store, sibling_1, 1, genesis);
        store
            .update_checkpoints(ForkCheckpoints::head_only(b2))
            .expect("update_checkpoints should succeed");

        // The index names b1 at slot 1, so sibling_1 cannot be on b2's chain.
        assert!(!checkpoint_is_ancestor(
            &store,
            &Checkpoint {
                root: sibling_1,
                slot: 1
            },
            &Checkpoint { root: b2, slot: 2 },
            &header_of(&store, b2),
        ));
    }

    /// A branch that skips over the ancestor's slot entirely does not contain
    /// the ancestor, even when the branch rejoins the canonical chain below it.
    /// Answering from the index at that rejoin point would wrongly accept the
    /// vote, so the slot guards have to settle the walk first.
    #[test]
    fn checkpoint_is_ancestor_rejects_ancestor_skipped_by_fork_branch() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        // Canonical: genesis(0) <- a(1) <- c(2). Fork: genesis(0) <- d(3),
        // which jumps straight from slot 0 to slot 3 and never passes through a.
        let a = H256([1u8; 32]);
        let c = H256([2u8; 32]);
        let d = H256([3u8; 32]);
        insert_test_block(&mut store, a, 1, genesis);
        insert_test_block(&mut store, c, 2, a);
        insert_test_block(&mut store, d, 3, genesis);
        store
            .update_checkpoints(ForkCheckpoints::head_only(c))
            .expect("update_checkpoints should succeed");

        assert!(!checkpoint_is_ancestor(
            &store,
            &Checkpoint { root: a, slot: 1 },
            &Checkpoint { root: d, slot: 3 },
            &header_of(&store, d),
        ));
    }

    /// A slot the index cannot speak for falls back to the parent walk. Reading
    /// that miss as "not an ancestor" would reject a perfectly good vote.
    #[test]
    fn checkpoint_is_ancestor_walks_when_slot_has_no_index_entry() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        let b1 = H256([1u8; 32]);
        let b2 = H256([2u8; 32]);
        let b3 = H256([3u8; 32]);
        insert_test_block(&mut store, b1, 1, genesis);
        insert_test_block(&mut store, b2, 2, b1);
        insert_test_block(&mut store, b3, 3, b2);
        // Without a checkpoint update the index holds nothing but the anchor.
        assert_eq!(
            store
                .canonical_root_at_slot(1)
                .expect("canonical block root"),
            None
        );

        assert!(checkpoint_is_ancestor(
            &store,
            &Checkpoint { root: b1, slot: 1 },
            &Checkpoint { root: b3, slot: 3 },
            &header_of(&store, b3),
        ));
    }

    /// A block imported but not yet selected by fork choice has no index entry
    /// of its own, so the walk takes one step to its canonical parent and stops.
    #[test]
    fn checkpoint_is_ancestor_resolves_block_not_yet_selected_as_head() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        let b1 = H256([1u8; 32]);
        let b2 = H256([2u8; 32]);
        insert_test_block(&mut store, b1, 1, genesis);
        store
            .update_checkpoints(ForkCheckpoints::head_only(b1))
            .expect("update_checkpoints should succeed");
        insert_test_block(&mut store, b2, 2, b1);

        assert!(checkpoint_is_ancestor(
            &store,
            &Checkpoint {
                root: genesis,
                slot: 0
            },
            &Checkpoint { root: b2, slot: 2 },
            &header_of(&store, b2),
        ));
    }

    /// leanSpec #833: a vote whose head sits on a sibling fork of the target
    /// must be rejected by gossip validation, even though every slot and
    /// availability check passes.
    #[test]
    fn validate_attestation_rejects_head_on_sibling_fork() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        let base = H256([1u8; 32]);
        let fork_left = H256([2u8; 32]);
        let fork_right = H256([3u8; 32]);
        insert_test_block(&mut store, base, 1, genesis);
        insert_test_block(&mut store, fork_left, 2, base);
        insert_test_block(&mut store, fork_right, 3, base);
        set_interval_clock(&mut store, 3 * INTERVALS_PER_SLOT);

        // source=base, target=fork_left, head=fork_right: target and head share a
        // parent (base) but neither is an ancestor of the other.
        let data = AttestationData {
            slot: 3,
            source: Checkpoint {
                root: base,
                slot: 1,
            },
            target: Checkpoint {
                root: fork_left,
                slot: 2,
            },
            head: Checkpoint {
                root: fork_right,
                slot: 3,
            },
        };

        let result = validate_attestation_data(&store, &data);
        assert!(
            matches!(result, Err(StoreError::TargetNotAncestorOfHead)),
            "Expected TargetNotAncestorOfHead, got: {result:?}"
        );
    }

    /// leanSpec #833: a vote whose source sits on a sibling fork of the target
    /// must be rejected, even though `source.slot < target.slot`.
    #[test]
    fn validate_attestation_rejects_source_on_sibling_fork() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        let base = H256([1u8; 32]);
        let fork_left = H256([2u8; 32]);
        let fork_right = H256([3u8; 32]);
        let fork_right_head = H256([4u8; 32]);
        insert_test_block(&mut store, base, 1, genesis);
        insert_test_block(&mut store, fork_left, 2, base);
        insert_test_block(&mut store, fork_right, 3, base);
        insert_test_block(&mut store, fork_right_head, 4, fork_right);
        set_interval_clock(&mut store, 4 * INTERVALS_PER_SLOT);

        // source=fork_left (abandoned branch), target=head=fork_right_head:
        // source precedes target in slot but lies off the target's chain.
        let data = AttestationData {
            slot: 4,
            source: Checkpoint {
                root: fork_left,
                slot: 2,
            },
            target: Checkpoint {
                root: fork_right_head,
                slot: 4,
            },
            head: Checkpoint {
                root: fork_right_head,
                slot: 4,
            },
        };

        let result = validate_attestation_data(&store, &data);
        assert!(
            matches!(result, Err(StoreError::SourceNotAncestorOfTarget)),
            "Expected SourceNotAncestorOfTarget, got: {result:?}"
        );
    }

    /// leanSpec #1020: a vote whose slot precedes the slot of the head block it
    /// claims to have seen must be rejected. The vote cannot have observed its
    /// head before that head existed.
    #[test]
    fn validate_attestation_rejects_slot_before_head() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        let b1 = H256([1u8; 32]);
        let b2 = H256([2u8; 32]);
        let b3 = H256([3u8; 32]);
        insert_test_block(&mut store, b1, 1, genesis);
        insert_test_block(&mut store, b2, 2, b1);
        insert_test_block(&mut store, b3, 3, b2);
        set_interval_clock(&mut store, 3 * INTERVALS_PER_SLOT);

        // head=b3 at slot 3, but the vote's own slot is 2: it claims to have seen
        // a head that did not yet exist when the vote was cast.
        let data = AttestationData {
            slot: 2,
            source: Checkpoint {
                root: genesis,
                slot: 0,
            },
            target: Checkpoint { root: b2, slot: 2 },
            head: Checkpoint { root: b3, slot: 3 },
        };

        let result = validate_attestation_data(&store, &data);
        assert!(
            matches!(
                result,
                Err(StoreError::AttestationSlotBeforeHead {
                    attestation_slot: 2,
                    head_slot: 3,
                })
            ),
            "Expected AttestationSlotBeforeHead, got: {result:?}"
        );
    }

    /// leanSpec #1020: a vote whose slot sits at the unsigned 64-bit ceiling must
    /// be rejected cleanly as too-far-in-future, without overflowing the
    /// slot-to-interval multiplication. `saturating_mul` clamps the product at
    /// `u64::MAX` rather than panicking on overflow.
    #[test]
    fn validate_attestation_rejects_ceiling_slot_without_overflow() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        let b1 = H256([1u8; 32]);
        let b2 = H256([2u8; 32]);
        insert_test_block(&mut store, b1, 1, genesis);
        insert_test_block(&mut store, b2, 2, b1);
        set_interval_clock(&mut store, 2 * INTERVALS_PER_SLOT);

        // A crafted gossip vote with a near-`u64::MAX` slot. The head-consistency
        // check passes (slot >= head.slot), so this exercises the time check.
        let data = AttestationData {
            slot: u64::MAX,
            source: Checkpoint {
                root: genesis,
                slot: 0,
            },
            target: Checkpoint { root: b1, slot: 1 },
            head: Checkpoint { root: b2, slot: 2 },
        };

        let result = validate_attestation_data(&store, &data);
        assert!(
            matches!(result, Err(StoreError::AttestationTooFarInFuture { .. })),
            "Expected AttestationTooFarInFuture, got: {result:?}"
        );
    }

    /// A vote whose source, target, and head form one parent chain validates.
    #[test]
    fn validate_attestation_accepts_proper_ancestor_chain() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        let b1 = H256([1u8; 32]);
        let b2 = H256([2u8; 32]);
        insert_test_block(&mut store, b1, 1, genesis);
        insert_test_block(&mut store, b2, 2, b1);
        set_interval_clock(&mut store, 2 * INTERVALS_PER_SLOT);

        let data = AttestationData {
            slot: 2,
            source: Checkpoint {
                root: genesis,
                slot: 0,
            },
            target: Checkpoint { root: b1, slot: 1 },
            head: Checkpoint { root: b2, slot: 2 },
        };

        assert!(
            validate_attestation_data(&store, &data).is_ok(),
            "fully canonical vote must validate"
        );
    }

    /// leanSpec #1179: a vote whose head sits on a branch orphaned by
    /// finalization must be rejected. The vote is admissible while finalization
    /// still sits below the fork point, but once a sibling block finalizes a slot
    /// the orphaned head does not descend from, fork choice can no longer count
    /// it: re-gossiping the same vote must be rejected, not re-admitted.
    #[test]
    fn validate_attestation_rejects_head_off_finalized_branch() {
        let mut store = new_test_store();
        let genesis = store.head().expect("store head exists");

        // Canonical chain: genesis(0) <- block_1(1) <- block_2(2).
        // Orphan branch off block_1: block_1(1) <- orph_2(2) <- orph_3(3).
        let block_1 = H256([1u8; 32]);
        let block_2 = H256([2u8; 32]);
        let orph_2 = H256([3u8; 32]);
        let orph_3 = H256([4u8; 32]);
        insert_test_block(&mut store, block_1, 1, genesis);
        insert_test_block(&mut store, block_2, 2, block_1);
        insert_test_block(&mut store, orph_2, 2, block_1);
        insert_test_block(&mut store, orph_3, 3, orph_2);
        set_interval_clock(&mut store, 3 * INTERVALS_PER_SLOT);

        // Vote entirely on the orphan branch: source=block_1, target=orph_2,
        // head=orph_3. Source/target/head form one parent chain, so every
        // topology and ancestry check below the finalized check passes.
        let data = AttestationData {
            slot: 3,
            source: Checkpoint {
                root: block_1,
                slot: 1,
            },
            target: Checkpoint {
                root: orph_2,
                slot: 2,
            },
            head: Checkpoint {
                root: orph_3,
                slot: 3,
            },
        };

        // While finalization still sits at genesis (below the block_1 fork point),
        // the orphan head descends from finalized, so the vote is admissible.
        assert!(
            validate_attestation_data(&store, &data).is_ok(),
            "vote must validate while finalized sits below the fork point"
        );

        // block_2 finalizes slot 2 on the canonical branch. orph_3 does not
        // descend from block_2, so the vote must now be rejected.
        let finalized = Checkpoint {
            root: block_2,
            slot: 2,
        };
        store
            .update_checkpoints(ForkCheckpoints::new(block_2, None, Some(finalized)))
            .expect("update_checkpoints should succeed");

        let result = validate_attestation_data(&store, &data);
        assert!(
            matches!(
                result,
                Err(StoreError::HeadNotDescendantOfFinalized {
                    head_root,
                    head_slot: 3,
                    finalized_root,
                    finalized_slot: 2,
                }) if head_root == orph_3 && finalized_root == block_2
            ),
            "Expected HeadNotDescendantOfFinalized, got: {result:?}"
        );
    }

    /// leanSpec #1182: a block whose slot is more than one slot past the store
    /// clock is rejected before the state transition (and before signature
    /// verification), keeping far-future blocks out of the store.
    #[test]
    fn on_block_rejects_block_too_far_in_future() {
        use ethlambda_storage::backend::InMemoryBackend;
        use std::sync::Arc;

        let genesis_state = State::from_genesis(1000, vec![]);
        let backend = Arc::new(InMemoryBackend::new());
        let mut store =
            Store::from_anchor_state(backend, genesis_state, DEFAULT_MILLISECONDS_PER_SLOT);
        set_interval_clock(&mut store, 0);

        // current_slot = 0, so the horizon is slot 1; a slot-2 block overshoots it.
        let block = Block {
            slot: 2,
            proposer_index: 0,
            parent_root: store.head().expect("store head exists"),
            state_root: H256::ZERO,
            body: BlockBody::default(),
        };
        let signed_block = SignedBlock {
            message: block,
            proof: MultiMessageAggregate::default(),
        };

        let result = on_block_without_verification(&mut store, signed_block);
        assert!(
            matches!(
                result,
                Err(StoreError::BlockTooFarInFuture {
                    block_slot: 2,
                    current_slot: 0,
                })
            ),
            "Expected BlockTooFarInFuture, got: {result:?}"
        );
    }

    /// leanSpec #1182: a block whose slot runs more than HISTORICAL_ROOTS_LIMIT
    /// beyond its parent is rejected up front, so the transition never walks the
    /// empty-slot loop over an unbounded range. The gap guard runs before the
    /// future-horizon guard, so it fires even with the clock at genesis.
    #[test]
    fn on_block_rejects_block_slot_gap_too_large() {
        use ethlambda_storage::backend::InMemoryBackend;
        use std::sync::Arc;

        let genesis_state = State::from_genesis(1000, vec![]);
        let backend = Arc::new(InMemoryBackend::new());
        let mut store =
            Store::from_anchor_state(backend, genesis_state, DEFAULT_MILLISECONDS_PER_SLOT);
        set_interval_clock(&mut store, 0);

        // Parent (genesis) sits at slot 0, so a slot one past the limit overshoots.
        let gap_slot = HISTORICAL_ROOTS_LIMIT as u64 + 1;
        let block = Block {
            slot: gap_slot,
            proposer_index: 0,
            parent_root: store.head().expect("store head exists"),
            state_root: H256::ZERO,
            body: BlockBody::default(),
        };
        let signed_block = SignedBlock {
            message: block,
            proof: MultiMessageAggregate::default(),
        };

        let result = on_block_without_verification(&mut store, signed_block);
        assert!(
            matches!(
                result,
                Err(StoreError::BlockSlotGapTooLarge { gap, max })
                    if gap == gap_slot && max == HISTORICAL_ROOTS_LIMIT as u64
            ),
            "Expected BlockSlotGapTooLarge, got: {result:?}"
        );
    }

    /// A registry of `count` validators with placeholder keys.
    ///
    /// The bounds checks under test run before any key is decoded, so zeroed
    /// pubkeys are enough.
    fn make_validators(count: u64) -> Vec<ethlambda_types::state::Validator> {
        (0..count)
            .map(|index| ethlambda_types::state::Validator {
                attestation_pubkey: ethlambda_types::state::ValidatorPubkeyBytes::default(),
                proposal_pubkey: ethlambda_types::state::ValidatorPubkeyBytes::default(),
                index,
            })
            .collect()
    }

    /// An out-of-range attester and an out-of-range proposer are distinct
    /// rejections, because the spec names them distinctly
    /// (`VALIDATOR_INDEX_OUT_OF_RANGE` vs `PROPOSER_INDEX_OUT_OF_RANGE`,
    /// `signatures.py`). Reporting one variant for both would classify whichever
    /// fixture arrives second for the wrong reason.
    #[test]
    fn verify_block_signatures_separates_attester_and_proposer_bounds() {
        let state = State::from_genesis(1000, make_validators(2));

        let att_data = AttestationData {
            slot: 0,
            head: Checkpoint::default(),
            target: Checkpoint::default(),
            source: Checkpoint::default(),
        };
        // Bit 2 is one past the last registered validator.
        let attestations = AggregatedAttestations::try_from(vec![AggregatedAttestation {
            aggregation_bits: make_bits(&[2]),
            data: att_data,
        }])
        .unwrap();

        let out_of_range_attester = SignedBlock {
            message: Block {
                slot: 1,
                proposer_index: 1,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: BlockBody { attestations },
            },
            proof: MultiMessageAggregate::default(),
        };
        let result = verify_block_signatures(&state, &out_of_range_attester);
        assert!(
            matches!(
                result,
                Err(StoreError::AttesterIndexOutOfRange {
                    validator_index: 2,
                    num_validators: 2,
                })
            ),
            "Expected AttesterIndexOutOfRange, got: {result:?}"
        );

        let out_of_range_proposer = SignedBlock {
            message: Block {
                slot: 1,
                proposer_index: 2,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: BlockBody::default(),
            },
            proof: MultiMessageAggregate::default(),
        };
        let result = verify_block_signatures(&state, &out_of_range_proposer);
        assert!(
            matches!(
                result,
                Err(StoreError::ProposerIndexOutOfRange {
                    proposer_index: 2,
                    num_validators: 2,
                })
            ),
            "Expected ProposerIndexOutOfRange, got: {result:?}"
        );
    }

    #[test]
    fn gossip_attestation_rejects_slot_exceeding_u32_without_panicking() {
        let state = State::from_genesis(1000, make_validators(1));
        let mut store = Store::from_anchor_state(
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new()),
            state,
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let head = store.head().expect("head exists");
        let over_u32_slot = u64::from(u32::MAX) + 1;

        // Advance store time past `over_u32_slot` so `validate_attestation_data`'s
        // future-slot check passes and the u32 conversion is reached.
        let ms_per_interval = store.config().milliseconds_per_interval();
        let genesis_ms = store.config().genesis_time_ms();
        store
            .set_time_ms(
                genesis_ms
                    + over_u32_slot
                        .saturating_mul(INTERVALS_PER_SLOT)
                        .saturating_mul(ms_per_interval),
            )
            .expect("set_time_ms");

        let att_data = AttestationData {
            slot: over_u32_slot,
            head: Checkpoint {
                root: head,
                slot: 0,
            },
            target: Checkpoint {
                root: head,
                slot: 0,
            },
            source: Checkpoint {
                root: head,
                slot: 0,
            },
        };

        let signed = SignedAttestation {
            validator_id: 0,
            data: att_data.clone(),
            signature: ethlambda_types::attestation::blank_xmss_signature(),
        };
        let err = on_gossip_attestation(&mut store, &signed, false)
            .expect_err("slot > u32::MAX must return error, not panic");
        assert!(
            matches!(err, StoreError::SlotOutOfRange(s) if s == over_u32_slot),
            "Expected SlotOutOfRange, got: {err:?}"
        );

        let agg = SignedAggregatedAttestation {
            data: att_data,
            proof: ethlambda_types::block::SingleMessageAggregate::empty(make_bits(&[0])),
        };
        let err = on_gossip_aggregated_attestation(&mut store, agg)
            .expect_err("slot > u32::MAX must return error, not panic");
        assert!(
            matches!(err, StoreError::SlotOutOfRange(s) if s == over_u32_slot),
            "Expected SlotOutOfRange, got: {err:?}"
        );
    }
}
