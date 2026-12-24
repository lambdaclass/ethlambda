//! `POST /eth/v2/beacon/blinded_blocks` (fulu), and the guard both publish
//! endpoints share against signing two blocks for one slot.
//!
//! A blinded block goes to the builder, which publishes the full block and
//! its data columns itself (`submitBlindedBlockV2`). The block then comes
//! back over gossip and imports like any other. Nothing is gossiped or
//! imported here; the answer waits briefly for that import, as the block
//! publish endpoints' does.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Query, State, rejection::QueryRejection};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use ethlambda_state_transition::beacon::block_production::{advance_to_slot, check_blinded_block};
use ethlambda_state_transition::beacon::fork_choice;
use ethlambda_state_transition::beacon::gossip::{IgnoreReason, Outcome, RejectReason};
use ethlambda_state_transition::beacon::helpers::accessors::get_beacon_proposer_index;
use ethlambda_state_transition::beacon::stf::bellatrix::compute_timestamp_at_slot;
use ethlambda_state_transition::beacon::stf::block::BlockProcessingOptions;
use ethlambda_state_transition::beacon::stf::verify_proposer_signature;
use ethlambda_storage::Store;
use ethlambda_storage::beacon_api_index::ExecutionVerdict;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::builder::{BlindedBeaconBlock, SignedBlindedBeaconBlock};
use ethlambda_types::beacon::containers::{BeaconState, Checkpoint};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::primitives::{HashTreeRoot as _, Root, Slot};
use ethlambda_types::beacon::signing::{compute_epoch_at_slot, compute_start_slot_at_epoch};
use tracing::{error, info, warn};

use super::admission::RpcAdmission;
use super::builder_client::BuilderError;
use super::builder_flow::Builder;
use super::proposal::{
    refuse_finalized_slot, refuse_future_slot, refuse_parent_behind_finality, require_fulu_slot,
};
use super::publication::{
    BroadcastQuery, BroadcastValidation, block_imported, import_status, proposer_equivocates,
};
use super::{ApiError, BodyEncoding};

/// The 500's message when the builder answers a 2xx other than 202: not a
/// refusal, since the builder may still publish the block.
pub(crate) const NOT_202: &str =
    "the builder answered with a success other than 202 Accepted; it may still publish the block";

/// The block root this node published or handed to the builder for each
/// slot, or is about to, so a second, different block for a slot is refused
/// instead of broadcast. Pruned below the finalized slot.
#[derive(Debug, Clone, Default)]
pub(crate) struct PublishedProposals(Arc<Mutex<ProposalLedger>>);

/// What [`PublishedProposals`] holds, under its one lock.
#[derive(Debug, Default)]
struct ProposalLedger {
    /// The highest finalized slot any claim has reported. Slots below it are
    /// refused and forgotten; a caller reporting an older finalized slot
    /// cannot lower it, so a slot already pruned is never claimed afresh.
    finalized_watermark: Slot,
    /// The generation the next new slot entry gets.
    next_generation: u64,
    claims: BTreeMap<Slot, SlotClaim>,
}

/// What [`PublishedProposals`] holds for one slot.
#[derive(Debug, Clone, Copy)]
struct SlotClaim {
    root: Root,
    /// Whether a request published the block (or handed it to the builder).
    /// A committed claim is never given back.
    committed: bool,
    /// The requests holding a [`ProposalClaim`] on it right now. The last one
    /// to give its claim back frees an uncommitted slot.
    in_flight: usize,
    /// Unique per entry: a [`ProposalClaim`] commits or gives back only the
    /// entry it claimed, never a later one for the same slot.
    generation: u64,
}

/// Why a slot could not be claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimError {
    /// The slot is below the finalized one, where claims are forgotten, so a
    /// second block could not be told from the first.
    Finalized,
    /// This node already published another block for the slot.
    Taken(Root),
}

impl ClaimError {
    /// Logs the refusal, naming the root that holds the slot.
    pub(crate) fn log(&self, slot: Slot) {
        match self {
            Self::Finalized => warn!(slot, "Refusing a block for a finalized slot"),
            Self::Taken(root) => warn!(
                slot,
                existing = %ShortRoot(&root.0),
                "Refusing a second, different block for the slot"
            ),
        }
    }

    /// The 400 a publish endpoint answers with.
    pub(crate) fn into_api_error(self) -> ApiError {
        match self {
            Self::Finalized => ApiError::BadRequest("the slot is already finalized"),
            Self::Taken(_) => {
                ApiError::BadRequest("this node already published a different block for the slot")
            }
        }
    }
}

/// A claim on a slot for one block, held from before the last checks to the
/// publish (or the builder hand-off). Committed, the slot stays the block's;
/// dropped uncommitted (an equivocation refusal, a failed read, a publish the
/// network actor did not take, a request cancelled before the publish), it
/// is given back, so a later valid publish of another block for the slot is
/// not refused for a block that never went out. A slot another request
/// committed, or still holds a claim on, is left as it is.
///
/// While any request holds one, a different block for the slot is refused.
#[derive(Debug)]
#[must_use = "a claim dropped uncommitted gives the slot back"]
pub(crate) struct ProposalClaim {
    published: PublishedProposals,
    slot: Slot,
    /// The generation of the entry claimed.
    generation: u64,
    committed: bool,
}

impl ProposalClaim {
    /// Records the block as published: the slot is its own from now on.
    /// Called with no `.await` since the publish or hand-off, so a request
    /// cancelled after the block went out still leaves the slot claimed.
    pub(crate) fn commit(mut self) {
        let mut ledger = self.published.lock();
        if let Some(claim) = ledger.own_entry(self.slot, self.generation) {
            claim.committed = true;
            claim.in_flight = claim.in_flight.saturating_sub(1);
        }
        self.committed = true;
    }
}

impl Drop for ProposalClaim {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut ledger = self.published.lock();
        let Some(claim) = ledger.own_entry(self.slot, self.generation) else {
            // Pruned below finality meanwhile: nothing left to give back.
            return;
        };
        claim.in_flight = claim.in_flight.saturating_sub(1);
        if claim.in_flight == 0 && !claim.committed {
            ledger.claims.remove(&self.slot);
        }
    }
}

impl ProposalLedger {
    /// The entry for `slot`, if it is still the one of `generation`.
    fn own_entry(&mut self, slot: Slot, generation: u64) -> Option<&mut SlotClaim> {
        self.claims
            .get_mut(&slot)
            .filter(|claim| claim.generation == generation)
    }
}

impl PublishedProposals {
    fn lock(&self) -> std::sync::MutexGuard<'_, ProposalLedger> {
        self.0.lock().expect("published proposals lock poisoned")
    }

    /// Claims `slot` for `root`, or refuses: below the finalized watermark,
    /// the highest of every `finalized_slot` reported (a slot equal to it is
    /// still held, as `split_off` keeps it), or with another root claimed,
    /// committed or in flight. The same root again is a retry, not an
    /// equivocation, and shares the slot: the slot is freed only when no
    /// claim on it committed and the last one is given back.
    pub(crate) fn claim(
        &self,
        slot: Slot,
        root: Root,
        finalized_slot: Slot,
    ) -> Result<ProposalClaim, ClaimError> {
        let mut guard = self.lock();
        let ledger = &mut *guard;
        ledger.finalized_watermark = ledger.finalized_watermark.max(finalized_slot);
        if slot < ledger.finalized_watermark {
            return Err(ClaimError::Finalized);
        }
        ledger.claims = ledger.claims.split_off(&ledger.finalized_watermark);
        let generation = match ledger.claims.get_mut(&slot) {
            Some(claimed) if claimed.root != root => return Err(ClaimError::Taken(claimed.root)),
            Some(claimed) => {
                claimed.in_flight += 1;
                claimed.generation
            }
            None => {
                let generation = ledger.next_generation;
                ledger.next_generation = generation.wrapping_add(1);
                ledger.claims.insert(
                    slot,
                    SlotClaim {
                        root,
                        committed: false,
                        in_flight: 1,
                        generation,
                    },
                );
                generation
            }
        };
        Ok(ProposalClaim {
            published: self.clone(),
            slot,
            generation,
            committed: false,
        })
    }
}

/// The store's finalized checkpoint. One that does not read back is this
/// node's fault, a `500`, not a panic and not a verdict on the block.
pub(super) fn finalized_checkpoint(store: &Store) -> Result<Checkpoint, ApiError> {
    store
        .try_beacon_finalized_checkpoint()
        .map_err(unreadable_finalized_chain)
}

/// The `500` for a finalized checkpoint, a block index or a block row that does
/// not read back.
fn unreadable_finalized_chain(err: ethlambda_storage::Error) -> ApiError {
    warn!(%err, "Reading the finalized chain under a published block failed");
    ApiError::Internal("store read failed")
}

/// The finalized checkpoint's start slot, below which no claim matters.
pub(crate) fn finalized_slot(store: &Store) -> Result<Slot, ApiError> {
    Ok(compute_start_slot_at_epoch(
        finalized_checkpoint(store)?.epoch,
    ))
}

/// Checked like `post_block`'s fulu path, before anything leaves this node:
/// the block is after the finalized slot, the parent is held and can descend
/// from the finalized checkpoint, the block is after it, its proposer is the
/// one the parent's state names for the slot, the proposer's signature
/// verifies, and gossip's blob limit, finalized ancestry, parent payload and
/// payload timestamp rules hold.
/// Then the slot is claimed, and what may have changed while the checks ran
/// is checked again ([`recheck_before_hand_off`]): the finalized slot, the
/// parent's ancestry and payload, and another block of the proposer's for
/// the slot. Then the block goes to the builder. The claim is given back if
/// the block is refused before the hand-off, and kept from the hand-off on.
///
/// Admitted through the API's publish gate (`publish_jobs`, as `post_block`
/// is) before anything expensive: the decode, the parent's state, its
/// advance, the blinded root and every check run on the blocking pool under
/// one permit, which the work keeps until it returns even if the caller
/// hangs up.
///
/// The submission runs on its own task. Once the proposer has signed it is
/// committed, so a validator client that hangs up must not cancel the
/// reveal. A builder's 400 is passed through. Anything else it answers
/// short of a 202 is a 500, with no local fallback, since a second block
/// would be an equivocation; another 2xx gets a 500 and a log line of its
/// own, since that builder may have taken the block. Once the builder took
/// it, the answer is `200` when this node has imported the block within
/// `publication::import_status`'s wait (the builder publishes it, and gossip
/// brings it back), and `202` when it has not yet: the block was handed on
/// but is not integrated here, as the publish endpoints' own answers say.
///
/// `broadcast_validation` (`beacon::publication`) adds to these checks, which
/// always run, before the block goes to the builder: at `consensus` the block
/// goes through the state transition with every body field as it was signed
/// (`check_blinded_block`: `eth1_data`, deposits, every operation and its
/// signature, the sync aggregate, the commitments and requests), only the
/// payload being a stand-in built from the builder's header, and the
/// post-state root must be the block's; at `consensus_and_equivocation` the
/// check for another block of the proposer's for the slot fails closed, a
/// `503`, when the parked blocks cannot vouch for the slot. A failure is a
/// `400`, and the block does not reach the builder.
pub(crate) async fn post_blinded_block(
    State(store): State<Store>,
    builder: Option<Extension<Arc<Builder>>>,
    Extension(published): Extension<PublishedProposals>,
    admission: Option<Extension<RpcAdmission>>,
    query: Result<Query<BroadcastQuery>, QueryRejection>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(Extension(builder)) = builder else {
        return ApiError::Internal("no builder is configured (--builder)").into_response();
    };
    let Ok(Query(query)) = query else {
        return ApiError::BadRequest("invalid query").into_response();
    };
    let validation = match BroadcastValidation::parse(query.broadcast_validation.as_deref()) {
        Ok(validation) => validation,
        Err(err) => return err.into_response(),
    };
    let fork = headers
        .get("eth-consensus-version")
        .and_then(|value| value.to_str().ok())
        .and_then(ForkName::parse);
    if fork != Some(ForkName::Fulu) {
        return ApiError::BadRequest("Eth-Consensus-Version must be fulu").into_response();
    }
    let encoding = match BodyEncoding::from_headers(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let checking = store.clone();
    let checked = RpcAdmission::of(admission)
        .publish_jobs
        .run_blocking(move || check_blinded(&checking, encoding, &body, validation))
        .await;
    let (signed, root) = match checked {
        Ok(Ok(checked)) => checked,
        Ok(Err(err)) | Err(err) => return err.into_response(),
    };
    let slot = signed.message.slot;
    let finalized_slot = match finalized_slot(&store) {
        Ok(finalized_slot) => finalized_slot,
        Err(err) => return err.into_response(),
    };
    let claim = match published.claim(slot, root, finalized_slot) {
        Ok(claim) => claim,
        Err(err) => {
            err.log(slot);
            return err.into_api_error().into_response();
        }
    };
    // A refusal here drops the claim, giving the slot back: the block never
    // reaches the builder.
    if let Err(err) = recheck_before_hand_off(&store, &signed.message, root, validation) {
        return err.into_response();
    }

    // Committed at the hand-off: once the builder may have the block, the
    // slot stays its own whatever the builder answers (a 500 is ambiguous;
    // it may still publish it), so a different block is never signed off.
    claim.commit();
    // The outcome is logged inside the task: once the proposer has signed, a
    // validator client that hangs up drops this handler, and the reveal's
    // result would otherwise go unrecorded. A block the builder does not take
    // is a missed slot, so those are errors.
    let client = builder.client.clone();
    let submitted = tokio::spawn(async move {
        let result = client.submit_blinded_block(&signed, ForkName::Fulu).await;
        match &result {
            Ok(()) => info!(slot, "The builder took the blinded block"),
            Err(BuilderError::BadRequest(message)) => {
                error!(slot, %message, "The builder refused the signed blinded block")
            }
            Err(BuilderError::UnexpectedSuccess { status }) => error!(
                slot,
                status,
                "The builder answered the signed blinded block with a success other than 202 Accepted, which submitBlindedBlockV2 requires; it may still publish the block, so check the chain before acting"
            ),
            Err(err) => error!(slot, %err, "The builder did not take the signed blinded block"),
        }
        result
    })
    .await;
    match submitted {
        Ok(Ok(())) => import_status(|| block_imported(&store, root))
            .await
            .into_response(),
        Ok(Err(BuilderError::BadRequest(message))) => {
            ApiError::BadRequestDetail(message).into_response()
        }
        Ok(Err(BuilderError::UnexpectedSuccess { .. })) => {
            ApiError::Internal(NOT_202).into_response()
        }
        Ok(Err(_)) => ApiError::Internal("the builder did not take the block").into_response(),
        Err(err) => {
            error!(slot, %err, "Submitting the blinded block failed");
            ApiError::Internal("submitting the block failed").into_response()
        }
    }
}

/// A blinded block's checks, on the blocking pool: it decodes, its slot is a
/// fulu one after the finalized slot and not in the future, its parent is
/// held and can descend from the finalized checkpoint, it is after it, its
/// proposer is the slot's and signed it, it keeps gossip's remaining block
/// rules ([`gossip_rules`]), and `validation` passes. With the block's root,
/// which the claim and the import wait are keyed by. A refusal here comes
/// before the slot is claimed, so it leaves the slot free.
fn check_blinded(
    store: &Store,
    encoding: BodyEncoding,
    body: &[u8],
    validation: BroadcastValidation,
) -> Result<(SignedBlindedBeaconBlock, Root), ApiError> {
    let signed = encoding
        .decode::<SignedBlindedBeaconBlock>(body)
        .ok_or(ApiError::BadRequest(
            "the body is not a fulu SignedBlindedBeaconBlock",
        ))?;
    let config = store.config();
    let slot = signed.message.slot;
    require_fulu_slot(
        &config,
        slot,
        "blinded blocks are accepted for fulu slots only",
    )?;
    refuse_future_slot(&config, slot)?;
    refuse_finalized_slot(store, slot)?;
    let parent_root = signed.message.parent_root;
    let parent_state = match store.get_state(&parent_root) {
        Ok(Some(state)) => state,
        Ok(None) => {
            return Err(ApiError::BadRequest(
                "the block's parent is not known to this node",
            ));
        }
        Err(err) => {
            warn!(%err, "Reading a published blinded block's parent state failed");
            return Err(ApiError::Internal("store read failed"));
        }
    };
    refuse_parent_behind_finality(store, parent_root, parent_state.slot())?;
    if slot <= parent_state.slot() {
        return Err(ApiError::BadRequest("the block is not after its parent"));
    }
    let state = advance_to_slot(&parent_state, slot, &config).map_err(|err| {
        warn!(slot, %err, "Advancing a published blinded block's parent state failed");
        ApiError::BadRequest("advancing the parent state failed")
    })?;
    let proposer = get_beacon_proposer_index(&state)
        .map_err(|_| ApiError::BadRequest("no proposer for the slot"))?;
    if signed.message.proposer_index != proposer {
        return Err(ApiError::BadRequest("wrong proposer for the slot"));
    }
    let root = signed.message.hash_tree_root();
    if !verify_proposer_signature(&state, proposer, root, &signed.signature) {
        return Err(ApiError::BadRequest("invalid block signature"));
    }
    gossip_rules(store, &signed.message, &parent_state)?;
    if validation >= BroadcastValidation::Consensus {
        check_blinded_block(
            &state,
            &signed.message,
            &config,
            &store.pubkey_index_cache(),
            BlockProcessingOptions::default(),
        )
        .map_err(|err| {
            warn!(slot, %err, "A published blinded block failed the consensus checks");
            ApiError::BadRequest("the blinded block fails the consensus checks")
        })?;
    }
    Ok((signed, root))
}

/// Fulu's `beacon_block` gossip rules that the checks before them leave out,
/// at every `broadcast_validation` level: the builder publishes the block, and
/// peers would penalize it, or drop it unrelayed, for breaking one.
///
/// In gossip's order: the blob commitments are within the epoch's limit, the
/// parent's rules hold ([`parent_rules`]), and the payload's timestamp is the
/// slot's. A broken rule is a `400` naming it, worded as the full-block route
/// words it.
fn gossip_rules(
    store: &Store,
    block: &BlindedBeaconBlock,
    parent_state: &BeaconState,
) -> Result<(), ApiError> {
    let config = store.config();
    // [REJECT] The number of blob commitments is within the epoch's limit.
    let max_blobs = config.max_blobs_per_block(compute_epoch_at_slot(block.slot));
    if block.body.blob_kzg_commitments.len() as u64 > max_blobs {
        return Err(gossip_refusal(Outcome::Reject(RejectReason::TooManyBlobs)));
    }
    parent_rules(store, block.parent_root)?;
    // [REJECT] The execution payload's timestamp is the slot's.
    let timestamp = block.body.execution_payload_header.timestamp;
    if timestamp != compute_timestamp_at_slot(parent_state, block.slot, &config) {
        return Err(gossip_refusal(Outcome::Reject(
            RejectReason::PayloadTimestamp,
        )));
    }
    Ok(())
}

/// The `400` for a block breaking one of gossip's rules, naming it.
fn gossip_refusal(outcome: Outcome) -> ApiError {
    ApiError::BadRequestDetail(format!(
        "the block fails gossip validation: {}",
        super::bids::describe(&outcome)
    ))
}

/// The `400` for a parent whose chain is not shown to reach the finalized
/// checkpoint.
const DESCENT_UNPROVEN: &str =
    "the block's parent is not known to descend from the finalized checkpoint";

/// The gossip rules on the block's parent, which fork choice can change while
/// the block is checked, so [`recheck_before_hand_off`] runs them again: the
/// finalized checkpoint is an ancestor ([`finalized_descent`], from a parent
/// above the finalized slot too, which [`refuse_parent_behind_finality`]
/// leaves alone), and the parent's payload was not found invalid.
///
/// A chain that passes the checkpoint at another block is gossip's REJECT. A
/// chain whose descent is not shown is refused too, since the builder's
/// hand-off binds the proposer to the block: only a block shown to extend the
/// finalized chain goes out. The payload rule comes first, so a parent that
/// was invalidated (which loses its `LiveChain` row, so its descent is not
/// shown either) is refused for its payload, as gossip's IGNORE.
fn parent_rules(store: &Store, parent_root: Root) -> Result<(), ApiError> {
    let descent = finalized_descent(store, parent_root)?;
    // [REJECT] The finalized checkpoint is an ancestor of the block.
    if descent == FinalizedDescent::Conflicts {
        return Err(gossip_refusal(Outcome::Reject(
            RejectReason::FinalizedNotAncestor,
        )));
    }
    // [IGNORE] The parent passed validation, its execution payload included.
    if parent_payload_invalidated(store, parent_root)? {
        return Err(gossip_refusal(Outcome::Ignore(
            IgnoreReason::ParentPayloadInvalid,
        )));
    }
    if descent == FinalizedDescent::Unproven {
        return Err(ApiError::BadRequest(DESCENT_UNPROVEN));
    }
    Ok(())
}

/// Where a parent's chain stands relative to the finalized checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinalizedDescent {
    /// The parent is the finalized block, or its chain's `LiveChain` rows
    /// lead back to it.
    Descends,
    /// The chain passes the finalized checkpoint's start slot at another
    /// block: a fork.
    Conflicts,
    /// The walk stopped short: a block on the way has no `LiveChain` row and
    /// sits above the finalized block's own slot (or has no stored slot).
    Unproven,
}

/// Where `parent_root`'s chain stands relative to the finalized checkpoint,
/// walked back by `LiveChain` rows as gossip validation and import walk it,
/// to the block at or below the checkpoint's start slot, which must be the
/// finalized block.
///
/// A parent that is the finalized block reads nothing. Any other reads
/// `LiveChain`'s small rows once ([`Store::try_block_index`]), as gossip
/// validation's walk does, never a block. That read refuses a row that does not
/// step to a lower slot (a loop), so the walk ends within the parent's
/// distance from the checkpoint. Such a row, one that does not decode and a
/// read that fails are this node's fault, not the block's: a `500`.
///
/// A walk that falls off `LiveChain` is told apart by the slot of the block
/// it could not look up, against the finalized block's own, both read from
/// `BlockHeaders`, which is never pruned. Finality pruning drops the rows
/// below the finalized block's own slot, so a block at or below it other than
/// the finalized block is on a fork: a conflict. Above it the row went some
/// other way (`invalidate_subtree` deletes a refused parent's rows while its
/// state stays), so the descent is not shown, and neither is it when either
/// block has no stored slot.
fn finalized_descent(store: &Store, parent_root: Root) -> Result<FinalizedDescent, ApiError> {
    let finalized = finalized_checkpoint(store)?;
    if parent_root == finalized.root {
        return Ok(FinalizedDescent::Descends);
    }
    let checkpoint_slot = compute_start_slot_at_epoch(finalized.epoch);
    let index = store
        .try_block_index()
        .map_err(unreadable_finalized_chain)?;
    let mut root = parent_root;
    loop {
        if root == finalized.root {
            return Ok(FinalizedDescent::Descends);
        }
        let Some(&(slot, parent)) = index.get(&root) else {
            return off_live_chain(store, finalized.root, root);
        };
        if slot <= checkpoint_slot {
            return Ok(FinalizedDescent::Conflicts);
        }
        root = parent;
    }
}

/// [`finalized_descent`]'s answer for a walk that fell off `LiveChain` at
/// `missing`, a block other than the finalized one.
fn off_live_chain(
    store: &Store,
    finalized_root: Root,
    missing: Root,
) -> Result<FinalizedDescent, ApiError> {
    let slot_of = |root: &Root| {
        store
            .stored_block_slot(root)
            .map_err(unreadable_finalized_chain)
    };
    match (slot_of(&missing)?, slot_of(&finalized_root)?) {
        (Some(missing_slot), Some(finalized_block_slot))
            if missing_slot <= finalized_block_slot =>
        {
            Ok(FinalizedDescent::Conflicts)
        }
        _ => Ok(FinalizedDescent::Unproven),
    }
}

/// What may have changed while [`check_blinded`] ran (its consensus check is
/// a state transition), checked again under the claim, with no `.await`
/// before the hand-off: finality may have passed the slot, the parent may
/// have been invalidated or left the finalized chain ([`parent_rules`]), and
/// another block of the proposer's for the slot may have arrived.
///
/// Gossip keeps the first block with a valid signature per proposer and
/// slot, so a different one this node holds (parked or imported) refuses the
/// block at every level: the builder's peers would ignore it, and the
/// hand-off would still bind the proposer to it. The same root again is a
/// retry, and passes. Below `consensus_and_equivocation` only a block found
/// refuses; that level also refuses, with a `503`, when the parked blocks
/// cannot vouch for the slot ([`proposer_equivocates`]).
fn recheck_before_hand_off(
    store: &Store,
    block: &BlindedBeaconBlock,
    root: Root,
    validation: BroadcastValidation,
) -> Result<(), ApiError> {
    refuse_finalized_slot(store, block.slot)?;
    parent_rules(store, block.parent_root)?;
    match proposer_equivocates(store, block.slot, block.proposer_index, root) {
        Ok(false) => Ok(()),
        Ok(true) => Err(ApiError::BadRequest("the block is an equivocation")),
        Err(ApiError::ServiceUnavailable(_))
            if validation < BroadcastValidation::ConsensusAndEquivocation =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Whether the execution client found `parent_root`'s payload invalid.
///
/// Fork choice's verdict answers for a gloas parent. A pre-gloas parent's own
/// verdict reads `VALID` whenever fork choice still knows the block, even once
/// `invalidate_subtree` has refused it, so its execution record answers too.
fn parent_payload_invalidated(store: &Store, parent_root: Root) -> Result<bool, ApiError> {
    let failed = |err: &dyn std::fmt::Display| {
        warn!(%err, "Reading a published blinded block's parent verdict failed");
        ApiError::Internal("store read failed")
    };
    let status =
        fork_choice::block_payload_status(store, parent_root).map_err(|err| failed(&err))?;
    if status.is_invalidated() {
        return Ok(true);
    }
    let verdict = store
        .api_execution_verdict(&parent_root)
        .map_err(|err| failed(&err))?;
    Ok(verdict == Some(ExecutionVerdict::Invalid))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Claims `slot` and commits the claim at once, as a publish that went
    /// out does.
    fn publish(
        published: &PublishedProposals,
        slot: Slot,
        root: Root,
        finalized_slot: Slot,
    ) -> Result<(), ClaimError> {
        published
            .claim(slot, root, finalized_slot)
            .map(ProposalClaim::commit)
    }

    /// Whether a parent's payload was found invalid starts with the parent's
    /// fork, read off its block row. One that does not decode is this node's
    /// fault, and a `500`, not a panic and not a verdict on the block.
    #[test]
    fn a_parent_that_does_not_read_back_is_an_internal_error() {
        use ethlambda_storage::{StorageBackend as _, Table, backend::InMemoryBackend};

        let backend = std::sync::Arc::new(InMemoryBackend::new());
        let parent = Root::repeat_byte(0x42);
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let store = Store::init_beacon(backend.clone(), 0, config, parent, Default::default(), 0);
        assert!(!parent_payload_invalidated(&store, parent).unwrap());

        let mut batch = backend.begin_write().unwrap();
        let row = (parent.0.to_vec(), vec![0xab, 0xcd]);
        batch.put_batch(Table::BlockHeaders, vec![row]).unwrap();
        batch.commit().unwrap();
        let verdict = parent_payload_invalidated(&store, parent);
        assert!(matches!(verdict, Err(ApiError::Internal(_))), "{verdict:?}");
    }

    /// Whether a parent descends from the finalized checkpoint is read from
    /// the checkpoint's row, `LiveChain`, and, for a chain that falls off it,
    /// two block rows. One that does not decode, or a `LiveChain` row that is
    /// its own parent, is this node's fault, and a `500`, not a panic and not a
    /// verdict on the block. So is the finalized row to the checks and the slot
    /// claim around it.
    #[test]
    fn a_finalized_chain_that_does_not_read_back_is_an_internal_error() {
        use ethlambda_storage::{StorageBackend as _, Table, backend::InMemoryBackend};

        let parent = Root::repeat_byte(0x42);
        let finalized = Root::repeat_byte(0x41);
        let live_chain_key = [40u64.to_be_bytes().as_slice(), &parent.0].concat();
        for (case, table, key, value) in [
            (
                "finalized checkpoint",
                Table::Metadata,
                b"latest_finalized".to_vec(),
                vec![0xab, 0xcd],
            ),
            (
                "live chain",
                Table::LiveChain,
                live_chain_key.clone(),
                vec![0xab, 0xcd],
            ),
            (
                "live chain loop",
                Table::LiveChain,
                live_chain_key,
                parent.0.to_vec(),
            ),
            (
                "missing block",
                Table::BlockHeaders,
                parent.0.to_vec(),
                vec![0xab, 0xcd],
            ),
        ] {
            let backend = std::sync::Arc::new(InMemoryBackend::new());
            let config = ethlambda_types::beacon::config::Config::mainnet();
            let store =
                Store::init_beacon(backend.clone(), 0, config, finalized, Default::default(), 0);
            assert_eq!(
                finalized_descent(&store, parent).unwrap(),
                FinalizedDescent::Unproven,
                "{case}: whole"
            );

            let mut batch = backend.begin_write().unwrap();
            batch.put_batch(table, vec![(key, value)]).unwrap();
            batch.commit().unwrap();
            // Asked first, before the walk, which would never leave a loop.
            assert_eq!(
                store.try_block_index().is_err(),
                table == Table::LiveChain,
                "{case}"
            );
            let descent = finalized_descent(&store, parent);
            assert!(
                matches!(descent, Err(ApiError::Internal(_))),
                "{case}: {descent:?}"
            );
            let refusals = [
                refuse_finalized_slot(&store, 1),
                refuse_parent_behind_finality(&store, parent, 1),
                finalized_slot(&store).map(|_| ()),
            ];
            for refusal in refusals {
                assert_eq!(
                    matches!(refusal, Err(ApiError::Internal(_))),
                    case == "finalized checkpoint",
                    "{case}: {refusal:?}"
                );
            }
        }
    }

    #[test]
    fn a_slot_is_claimed_once_and_a_retry_of_the_same_root_passes() {
        let published = PublishedProposals::default();
        let first = Root::repeat_byte(1);
        assert_eq!(publish(&published, 10, first, 0), Ok(()));
        assert_eq!(publish(&published, 10, first, 0), Ok(()));
        assert_eq!(
            publish(&published, 10, Root::repeat_byte(2), 0),
            Err(ClaimError::Taken(first))
        );
    }

    #[test]
    fn a_claim_below_the_finalized_slot_is_refused() {
        let published = PublishedProposals::default();
        publish(&published, 10, Root::repeat_byte(1), 0).unwrap();
        assert_eq!(
            publish(&published, 10, Root::repeat_byte(2), 11),
            Err(ClaimError::Finalized)
        );
        assert_eq!(
            publish(&published, 10, Root::repeat_byte(1), 11),
            Err(ClaimError::Finalized)
        );
    }

    #[test]
    fn the_finalized_slot_itself_can_still_be_claimed() {
        let published = PublishedProposals::default();
        assert_eq!(publish(&published, 11, Root::repeat_byte(1), 11), Ok(()));
        assert_eq!(
            publish(&published, 11, Root::repeat_byte(2), 11),
            Err(ClaimError::Taken(Root::repeat_byte(1)))
        );
    }

    /// A claim held for a publish still under way refuses a different block,
    /// and given back uncommitted (the block never went out) frees the slot.
    #[test]
    fn a_claim_given_back_frees_the_slot_and_a_held_one_refuses_others() {
        let published = PublishedProposals::default();
        let (first, second) = (Root::repeat_byte(1), Root::repeat_byte(2));
        let held = published.claim(10, first, 0).unwrap();
        assert_eq!(
            published.claim(10, second, 0).unwrap_err(),
            ClaimError::Taken(first)
        );
        drop(held);
        assert_eq!(publish(&published, 10, second, 0), Ok(()));
        assert_eq!(
            publish(&published, 10, first, 0),
            Err(ClaimError::Taken(second))
        );
    }

    /// Two requests for the same block share the slot: the one that gives
    /// its claim back leaves it to the other, and a retry given back leaves
    /// a committed slot committed.
    #[test]
    fn a_retry_given_back_never_frees_a_slot_another_request_holds() {
        let published = PublishedProposals::default();
        let (first, second) = (Root::repeat_byte(1), Root::repeat_byte(2));
        let failing = published.claim(10, first, 0).unwrap();
        let succeeding = published.claim(10, first, 0).unwrap();
        drop(failing);
        assert_eq!(
            published.claim(10, second, 0).unwrap_err(),
            ClaimError::Taken(first),
            "still held by the other request"
        );
        succeeding.commit();
        drop(published.claim(10, first, 0).unwrap());
        assert_eq!(
            published.claim(10, second, 0).unwrap_err(),
            ClaimError::Taken(first),
            "a committed slot stays claimed"
        );

        let both_fail = PublishedProposals::default();
        let one = both_fail.claim(10, first, 0).unwrap();
        let two = both_fail.claim(10, first, 0).unwrap();
        drop(one);
        drop(two);
        assert_eq!(publish(&both_fail, 10, second, 0), Ok(()));
    }

    /// Finality only moves forward: a request that read an older finalized
    /// slot cannot claim a slot another request's newer one pruned, so a
    /// second block for it is never let through.
    #[test]
    fn an_older_finalized_slot_cannot_bring_a_pruned_slot_back() {
        let published = PublishedProposals::default();
        let (first, second) = (Root::repeat_byte(1), Root::repeat_byte(2));
        publish(&published, 10, first, 0).unwrap();
        // Another request saw finality at 11, which prunes slot 10.
        publish(&published, 12, first, 11).unwrap();
        assert_eq!(
            published.claim(10, second, 0).unwrap_err(),
            ClaimError::Finalized,
            "the watermark, not the caller's stale finalized slot, decides"
        );
        assert_eq!(
            publish(&published, 11, second, 5),
            Ok(()),
            "the watermark slot itself is still claimable"
        );
    }

    /// A claim commits or gives back only the entry it claimed: once that
    /// entry is gone and another request claimed the slot afresh, the old
    /// claim's drop or commit leaves the new entry as it is.
    #[test]
    fn a_stale_claim_leaves_a_newer_entry_for_its_slot_alone() {
        let published = PublishedProposals::default();
        let (first, second) = (Root::repeat_byte(1), Root::repeat_byte(2));
        let stale_drop = published.claim(10, first, 0).unwrap();
        let stale_commit = published.claim(10, first, 0).unwrap();
        // The entry goes away while both claims are held (which only a prune
        // does), and a new request claims the slot for another block.
        published.lock().claims.remove(&10);
        let current = published.claim(10, second, 0).unwrap();

        drop(stale_drop);
        assert_eq!(
            published.claim(10, first, 0).unwrap_err(),
            ClaimError::Taken(second),
            "the stale drop did not give the newer claim back"
        );
        stale_commit.commit();
        drop(current);
        assert_eq!(
            publish(&published, 10, first, 0),
            Ok(()),
            "the stale commit did not commit the newer entry, so its give-back freed the slot"
        );
    }
}

/// The gossip rules [`check_blinded`] applies before the slot is claimed,
/// each driven through the route on blocks imported for real (so they have
/// `LiveChain` rows): a block breaking one is refused at every level, never
/// reaches the builder, and leaves the slot free for an honest block.
#[cfg(test)]
mod gossip_rule_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::{Extension, Router};
    use ethlambda_blockchain::SyncStatusController;
    use ethlambda_blockchain::metrics::SyncStatus;
    use ethlambda_network_api::RpcToP2PRef;
    use ethlambda_state_transition::beacon::block_production::advance_to_slot;
    use ethlambda_state_transition::beacon::fork_choice::{
        DataAvailability, PayloadValidity, get_forkchoice_store, invalidate_subtree, on_block,
    };
    use ethlambda_state_transition::beacon::helpers::accessors::get_domain;
    use ethlambda_state_transition::beacon::helpers::test_state::sign_for;
    use ethlambda_storage::Store;
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_storage::beacon_api_index::ExecutionVerdict;
    use ethlambda_storage::{StorageBackend as _, Table};
    use ethlambda_types::beacon::builder::{BlindedBeaconBlock, SignedBlindedBeaconBlock};
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::constants::DOMAIN_BEACON_PROPOSER;
    use ethlambda_types::beacon::containers::{SignedBeaconBlock, electra};
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::{
        Bytes32, HashTreeRoot as _, KzgCommitment, Root, Slot,
    };
    use ethlambda_types::beacon::signing::{compute_epoch_at_slot, compute_signing_root};
    use http_body_util::BodyExt as _;
    use libssz::SszEncode as _;
    use tower::ServiceExt as _;

    use crate::beacon::ApiError;
    use crate::beacon::builder_client::BuilderClient;
    use crate::beacon::builder_client::mock_relay::MockRelay;
    use crate::beacon::builder_flow::Builder;
    use crate::beacon::proposal::test_support::NEVER_TRIP;
    use crate::beacon::publication::BroadcastValidation;
    use crate::test_utils::{RecordingNetwork, finalize_at, fulu_anchor, fulu_signed_block_on};

    const LEVELS: [&str; 3] = ["gossip", "consensus", "consensus_and_equivocation"];

    /// A fork-choice store on a fulu anchor, which it finalizes.
    struct Chain {
        store: Store,
        config: Config,
        anchor_root: Root,
        anchor_slot: Slot,
    }

    impl Chain {
        fn new() -> Self {
            Self::on(Arc::new(InMemoryBackend::new()))
        }

        /// [`Self::new`] on a backend the caller keeps, to edit its rows.
        fn on(backend: Arc<InMemoryBackend>) -> Self {
            let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
            let (anchor_state, anchor_block) = fulu_anchor();
            let anchor_root = anchor_block.message_hash_tree_root();
            let anchor_slot = anchor_state.slot();
            let store = get_forkchoice_store(backend, anchor_state, anchor_block, &config).unwrap();
            Self {
                store,
                config,
                anchor_root,
                anchor_slot,
            }
        }

        /// A block at `slot` on `parent_root`, imported through fork choice.
        fn import(&mut self, parent_root: Root, slot: Slot) -> Root {
            let parent_state = self.store.get_state(&parent_root).unwrap().unwrap();
            let block = fulu_signed_block_on(&parent_state, slot, &self.config);
            let root = block.message_hash_tree_root();
            let clock = self.store.config();
            self.store
                .set_time_ms(clock.genesis_time_ms() + slot * clock.slot_duration_ms)
                .unwrap();
            let committees = self.store.committee_cache();
            on_block(
                &mut self.store,
                block,
                &self.config,
                &DataAvailability::NotRequired,
                &PayloadValidity::NotRequired,
                &committees,
            )
            .unwrap();
            root
        }

        /// A valid block at `slot` on `parent_root`, blinded, with `edit`
        /// applied, and signed by the slot's proposer.
        fn blinded_on(
            &self,
            parent_root: Root,
            slot: Slot,
            edit: impl FnOnce(&mut electra::BeaconBlock),
        ) -> SignedBlindedBeaconBlock {
            let parent_state = self.store.get_state(&parent_root).unwrap().unwrap();
            let SignedBeaconBlock::Fulu(full) =
                fulu_signed_block_on(&parent_state, slot, &self.config)
            else {
                unreachable!("built as fulu")
            };
            let mut block = full.message;
            edit(&mut block);
            let advanced = advance_to_slot(&parent_state, slot, &self.config).unwrap();
            let message = BlindedBeaconBlock::from(block);
            let domain = get_domain(&advanced, DOMAIN_BEACON_PROPOSER, None);
            let signature = sign_for(
                message.proposer_index as usize,
                compute_signing_root(message.hash_tree_root(), domain),
            );
            SignedBlindedBeaconBlock { message, signature }
        }
    }

    /// The publish routes on `store`, with a builder pointing at a mock relay.
    async fn builder_app(store: &Store) -> (MockRelay, Router) {
        let relay = MockRelay::start(store.config().genesis_fork_version).await;
        let client =
            BuilderClient::new(relay.url.clone(), Duration::from_secs(1), "ethlambda/test")
                .unwrap();
        let builder = Arc::new(Builder::new(
            client,
            NEVER_TRIP,
            SyncStatusController::new(SyncStatus::Synced),
        ));
        let network: RpcToP2PRef = Arc::new(RecordingNetwork::default());
        let app = crate::beacon::proposal::routes()
            .with_state(store.clone())
            .layer(Extension(network))
            .layer(Extension(builder));
        (relay, app)
    }

    async fn post(
        app: &Router,
        block: &SignedBlindedBeaconBlock,
        level: &str,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::post(format!(
            "/eth/v2/beacon/blinded_blocks?broadcast_validation={level}"
        ))
        .header("content-type", "application/octet-stream")
        .header("eth-consensus-version", "fulu")
        .body(Body::from(block.to_ssz()))
        .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// The refusal message of a block breaking gossip's `rule`.
    fn gossip(rule: &str) -> String {
        format!("the block fails gossip validation: {rule}")
    }

    /// `refused` is a 400 with `message` at every level, with nothing handed
    /// to the builder; then `honest`, another block for the same slot, goes
    /// to the builder, so no refusal claimed the slot.
    async fn refused_at_every_level_leaving_the_slot_free(
        store: &Store,
        refused: &SignedBlindedBeaconBlock,
        honest: &SignedBlindedBeaconBlock,
        message: &str,
    ) {
        assert_eq!(refused.message.slot, honest.message.slot);
        assert_ne!(
            refused.message.hash_tree_root(),
            honest.message.hash_tree_root()
        );
        let (relay, app) = builder_app(store).await;
        for level in LEVELS {
            let (status, json) = post(&app, refused, level).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{level}: {json}");
            assert_eq!(json["message"], message, "{level}");
        }
        assert!(relay.blinded_blocks().is_empty());
        let (status, json) = post(&app, honest, "gossip").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(relay.blinded_blocks(), std::slice::from_ref(honest));
    }

    #[tokio::test]
    async fn a_payload_off_its_slots_timestamp_is_refused_leaving_the_slot_free() {
        let chain = Chain::new();
        let slot = chain.anchor_slot + 1;
        let refused = chain.blinded_on(chain.anchor_root, slot, |block| {
            block.body.execution_payload.timestamp += 1;
        });
        let honest = chain.blinded_on(chain.anchor_root, slot, |_| {});
        refused_at_every_level_leaving_the_slot_free(
            &chain.store,
            &refused,
            &honest,
            &gossip("reject: payload_timestamp"),
        )
        .await;
    }

    /// One commitment over the epoch's limit is refused; a block at the
    /// limit goes through.
    #[tokio::test]
    async fn blob_commitments_over_the_epochs_limit_are_refused_leaving_the_slot_free() {
        let chain = Chain::new();
        let slot = chain.anchor_slot + 1;
        let max = chain
            .config
            .max_blobs_per_block(compute_epoch_at_slot(slot)) as usize;
        let commitments = |count: usize| {
            move |block: &mut electra::BeaconBlock| {
                block.body.blob_kzg_commitments =
                    vec![KzgCommitment::default(); count].try_into().unwrap();
            }
        };
        let refused = chain.blinded_on(chain.anchor_root, slot, commitments(max + 1));
        let honest = chain.blinded_on(chain.anchor_root, slot, commitments(max));
        refused_at_every_level_leaving_the_slot_free(
            &chain.store,
            &refused,
            &honest,
            &gossip("reject: too_many_blobs"),
        )
        .await;
    }

    /// The finalized block sits one slot past the anchor, below its epoch's
    /// start; a sibling of it past that start is a parent above the
    /// finalized slot whose chain passes it at the anchor instead.
    #[tokio::test]
    async fn a_parent_on_a_fork_off_the_finalized_chain_is_refused_leaving_the_slot_free() {
        let mut chain = Chain::new();
        let checkpoint_slot = chain.anchor_slot + preset::slots_per_epoch();
        let finalized = chain.import(chain.anchor_root, chain.anchor_slot + 1);
        let sibling = chain.import(chain.anchor_root, checkpoint_slot + 1);
        finalize_at(&mut chain.store, sibling, finalized, checkpoint_slot);
        assert_eq!(
            super::finalized_slot(&chain.store).unwrap(),
            checkpoint_slot
        );

        let slot = checkpoint_slot + 2;
        let refused = chain.blinded_on(sibling, slot, |_| {});
        let honest = chain.blinded_on(finalized, slot, |_| {});
        refused_at_every_level_leaving_the_slot_free(
            &chain.store,
            &refused,
            &honest,
            &gossip("reject: finalized_not_ancestor"),
        )
        .await;
    }

    /// `invalidate_subtree` drops the parent's `LiveChain` row and records
    /// its payload invalid, keeping its state.
    #[tokio::test]
    async fn a_parent_whose_payload_was_found_invalid_is_refused_leaving_the_slot_free() {
        let mut chain = Chain::new();
        let parent = chain.import(chain.anchor_root, chain.anchor_slot + 1);
        assert_eq!(invalidate_subtree(&mut chain.store, parent), 1);

        let slot = chain.anchor_slot + 2;
        let refused = chain.blinded_on(parent, slot, |_| {});
        let honest = chain.blinded_on(chain.anchor_root, slot, |_| {});
        refused_at_every_level_leaving_the_slot_free(
            &chain.store,
            &refused,
            &honest,
            &gossip("ignore: parent_payload_invalid"),
        )
        .await;
    }

    /// A parent above the finalized slot whose `LiveChain` row is gone with
    /// no invalid verdict on record (`invalidate_subtree` deletes the rows
    /// even when its verdict write fails): its descent from the finalized
    /// checkpoint is not shown, so the block is refused.
    #[tokio::test]
    async fn a_parent_with_no_live_chain_row_is_refused_leaving_the_slot_free() {
        let mut chain = Chain::new();
        let parent_slot = chain.anchor_slot + 1;
        let parent = chain.import(chain.anchor_root, parent_slot);
        chain
            .store
            .delete_live_chain_entries(&[(parent_slot, parent)]);
        assert!(chain.store.live_chain_entry(&parent).is_none());
        assert_ne!(
            chain.store.api_execution_verdict(&parent).unwrap(),
            Some(ExecutionVerdict::Invalid)
        );

        let slot = parent_slot + 1;
        let refused = chain.blinded_on(parent, slot, |_| {});
        let honest = chain.blinded_on(chain.anchor_root, slot, |_| {});
        refused_at_every_level_leaving_the_slot_free(
            &chain.store,
            &refused,
            &honest,
            super::DESCENT_UNPROVEN,
        )
        .await;
    }

    /// A `LiveChain` row stepping up a slot instead of down (two blocks
    /// naming each other as parent) is a damaged one: a `500` for a block whose
    /// parent it is on the way from, rather than a walk that never ends or a
    /// verdict on the block. Nothing reaches the builder, and the slot stays
    /// free for a block on the finalized one, which reads no such row.
    #[tokio::test]
    async fn a_cycle_in_the_live_chain_rows_is_a_failed_read_leaving_the_slot_free() {
        let mut chain = Chain::new();
        let first_slot = chain.anchor_slot + 1;
        let first = chain.import(chain.anchor_root, first_slot);
        let second = chain.import(first, first_slot + 1);
        chain
            .store
            .insert_live_chain_entry(first_slot, first, second);
        assert_eq!(
            chain.store.live_chain_entry(&first),
            Some((first_slot, second))
        );

        assert!(chain.store.try_block_index().is_err(), "or it never ends");

        let slot = first_slot + 2;
        let unjudged = chain.blinded_on(second, slot, |_| {});
        let honest = chain.blinded_on(chain.anchor_root, slot, |_| {});
        let (relay, app) = builder_app(&chain.store).await;
        for level in LEVELS {
            let (status, json) = post(&app, &unjudged, level).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{level}: {json}");
            assert_eq!(json["message"], "store read failed", "{level}");
        }
        assert!(relay.blinded_blocks().is_empty());
        let (status, json) = post(&app, &honest, "gossip").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(relay.blinded_blocks(), std::slice::from_ref(&honest));
    }

    /// Gossip keeps the first block per proposer and slot: one this node
    /// holds refuses a different block of the same proposer for the slot at
    /// every level, before the builder sees it, while a retry of the held
    /// block itself goes to the builder.
    #[tokio::test]
    async fn a_different_block_of_the_proposers_for_a_held_slot_is_refused_and_a_retry_passes() {
        let mut chain = Chain::new();
        let slot = chain.anchor_slot + 1;
        // Held as gossip leaves a block it took first: stored and indexed at
        // its slot. Only its proposer and slot matter here, so it is stored
        // rather than imported; its graffiti tells it from `honest`.
        let graffiti = |block: &mut electra::BeaconBlock| {
            block.body.graffiti = Bytes32::repeat_byte(7);
        };
        let anchor_state = chain.store.get_state(&chain.anchor_root).unwrap().unwrap();
        let SignedBeaconBlock::Fulu(mut held) =
            fulu_signed_block_on(&anchor_state, slot, &chain.config)
        else {
            unreachable!("built as fulu")
        };
        graffiti(&mut held.message);
        let held_root = held.message.hash_tree_root();
        chain
            .store
            .insert_signed_block(held_root, SignedBeaconBlock::Fulu(held))
            .unwrap();
        let retry = chain.blinded_on(chain.anchor_root, slot, graffiti);
        assert_eq!(retry.message.hash_tree_root(), held_root);
        let honest = chain.blinded_on(chain.anchor_root, slot, |_| {});
        assert_eq!(honest.message.proposer_index, retry.message.proposer_index);

        let (relay, app) = builder_app(&chain.store).await;
        for level in LEVELS {
            let (status, json) = post(&app, &honest, level).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{level}: {json}");
            assert_eq!(json["message"], "the block is an equivocation", "{level}");
        }
        assert!(relay.blinded_blocks().is_empty());
        let (status, json) = post(&app, &retry, "gossip").await;
        assert!(status.is_success(), "{status}: {json}");
        assert_eq!(relay.blinded_blocks(), std::slice::from_ref(&retry));
    }

    /// The checks rerun under the claim, just before the hand-off, see what
    /// fork choice did while the first ones ran: a parent invalidated since
    /// refuses a block that passed them.
    #[test]
    fn the_recheck_before_the_hand_off_sees_an_invalidation_since() {
        let mut chain = Chain::new();
        let parent = chain.import(chain.anchor_root, chain.anchor_slot + 1);
        let block = chain.blinded_on(parent, chain.anchor_slot + 2, |_| {});
        let root = block.message.hash_tree_root();
        let recheck = |store: &Store| {
            super::recheck_before_hand_off(store, &block.message, root, BroadcastValidation::Gossip)
        };
        assert!(recheck(&chain.store).is_ok());

        assert_eq!(invalidate_subtree(&mut chain.store, parent), 1);
        match recheck(&chain.store) {
            Err(ApiError::BadRequestDetail(message)) => {
                assert_eq!(message, gossip("ignore: parent_payload_invalid"))
            }
            other => panic!("not the invalid parent's refusal: {other:?}"),
        }
    }

    /// Likewise finality moved past the block's slot since the first checks.
    #[test]
    fn the_recheck_before_the_hand_off_sees_finality_since() {
        let mut chain = Chain::new();
        let checkpoint_slot = chain.anchor_slot + preset::slots_per_epoch();
        let finalized = chain.import(chain.anchor_root, chain.anchor_slot + 1);
        let block = chain.blinded_on(finalized, chain.anchor_slot + 2, |_| {});
        let root = block.message.hash_tree_root();
        let recheck = |store: &Store| {
            super::recheck_before_hand_off(store, &block.message, root, BroadcastValidation::Gossip)
        };
        assert!(recheck(&chain.store).is_ok());

        let head = chain.import(finalized, checkpoint_slot + 1);
        finalize_at(&mut chain.store, head, finalized, checkpoint_slot);
        match recheck(&chain.store) {
            Err(ApiError::BadRequest(message)) => {
                assert_eq!(message, "the block is not after the finalized slot")
            }
            other => panic!("not the finalized slot's refusal: {other:?}"),
        }
    }

    /// A parent that is the finalized block is shown to descend without
    /// reading `LiveChain`: here a row no scan can read sits at a slot nothing
    /// else asks about, and a block on the finalized block still goes to the
    /// builder at every level, while one on any other parent, whose walk
    /// scans the table, fails.
    #[tokio::test]
    async fn a_parent_that_is_the_finalized_block_reads_no_live_chain_row() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut chain = Chain::on(Arc::clone(&backend));
        let slot = chain.anchor_slot + 2;
        let other_parent = chain.import(chain.anchor_root, chain.anchor_slot + 1);
        // A parent root that does not decode, under a well-formed key.
        let key = [
            (chain.anchor_slot + 50).to_be_bytes().as_slice(),
            Root::repeat_byte(0x5a).0.as_slice(),
        ]
        .concat();
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(Table::LiveChain, vec![(key, vec![0xff; 3])])
            .unwrap();
        batch.commit().unwrap();

        let (relay, app) = builder_app(&chain.store).await;
        let on_finalized = chain.blinded_on(chain.anchor_root, slot, |_| {});
        for level in LEVELS {
            let (status, json) = post(&app, &on_finalized, level).await;
            assert!(status.is_success(), "{level}: {status} {json}");
        }
        assert_eq!(relay.blinded_blocks().len(), LEVELS.len());

        let on_other = chain.blinded_on(other_parent, slot + 1, |_| {});
        let (status, _) = post(&app, &on_other, "gossip").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "its walk scans");
        assert_eq!(relay.blinded_blocks().len(), LEVELS.len());
    }
}
