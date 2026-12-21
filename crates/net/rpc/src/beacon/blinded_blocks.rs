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
use ethlambda_state_transition::beacon::block_production::check_blinded_block;
use ethlambda_state_transition::beacon::helpers::accessors::get_beacon_proposer_index;
use ethlambda_state_transition::beacon::stf::block::BlockProcessingOptions;
use ethlambda_state_transition::beacon::stf::verify_proposer_signature;
use ethlambda_storage::Store;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::builder::SignedBlindedBeaconBlock;
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::primitives::{HashTreeRoot as _, Root, Slot};
use ethlambda_types::beacon::signing::compute_start_slot_at_epoch;
use tracing::{error, info, warn};

use super::admission::RpcAdmission;
use super::builder_client::BuilderError;
use super::builder_flow::Builder;
use super::proposal::{
    advance_published_parent, refuse_finalized_slot, refuse_future_slot,
    refuse_parent_behind_finality, require_fulu_slot,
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

/// The finalized checkpoint's start slot, below which no claim matters.
pub(crate) fn finalized_slot(store: &Store) -> Slot {
    compute_start_slot_at_epoch(store.beacon_finalized_checkpoint().epoch)
}

/// Checked like `post_block`'s fulu path, before anything leaves this node:
/// the block is after the finalized slot, the parent is held and can descend
/// from the finalized checkpoint, the block is after it, its proposer is the
/// one the parent's state names for the slot, and the proposer's signature
/// verifies.
/// Then the slot is claimed, and the block goes to the builder. The claim is
/// given back if the block is refused before the hand-off (an equivocation),
/// and kept from the hand-off on.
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
/// post-state root must be the block's; at `consensus_and_equivocation` a
/// block whose proposer has another block for the slot that this node holds
/// is refused just before the hand-off. A failure is a `400`, and the block
/// does not reach the builder.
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
    let claim = match published.claim(slot, root, finalized_slot(&store)) {
        Ok(claim) => claim,
        Err(err) => {
            err.log(slot);
            return err.into_api_error().into_response();
        }
    };
    // A refusal here drops the claim, giving the slot back: the block never
    // reaches the builder.
    if validation >= BroadcastValidation::ConsensusAndEquivocation {
        match proposer_equivocates(&store, slot, signed.message.proposer_index, root) {
            Ok(false) => {}
            Ok(true) => {
                return ApiError::BadRequest("the block is an equivocation").into_response();
            }
            Err(err) => return err.into_response(),
        }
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
/// proposer is the slot's and signed it, and `validation` passes. With the
/// block's root, which the claim and the import wait are keyed by.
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
    let state = advance_published_parent(store, parent_root, &parent_state, slot, &config)
        .map_err(|err| {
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
