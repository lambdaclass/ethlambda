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
/// slot, so a second, different block for a slot is refused instead of
/// broadcast. Pruned below the finalized slot.
#[derive(Debug, Clone, Default)]
pub(crate) struct PublishedProposals(Arc<Mutex<BTreeMap<Slot, Root>>>);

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

impl PublishedProposals {
    /// Claims `slot` for `root`, or refuses: below `finalized_slot` (a slot
    /// equal to it is still held, as `split_off` keeps it), or with the root
    /// already claimed. The same root again is a retry, not an equivocation.
    pub(crate) fn claim(
        &self,
        slot: Slot,
        root: Root,
        finalized_slot: Slot,
    ) -> Result<(), ClaimError> {
        if slot < finalized_slot {
            return Err(ClaimError::Finalized);
        }
        let mut published = self.0.lock().expect("published proposals lock poisoned");
        *published = published.split_off(&finalized_slot);
        match published.get(&slot) {
            Some(&claimed) if claimed != root => Err(ClaimError::Taken(claimed)),
            Some(_) => Ok(()),
            None => {
                published.insert(slot, root);
                Ok(())
            }
        }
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
/// Then the slot is claimed, and the block goes to the builder.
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
    if let Err(err) = published.claim(slot, root, finalized_slot(&store)) {
        err.log(slot);
        return err.into_api_error().into_response();
    }
    if validation >= BroadcastValidation::ConsensusAndEquivocation {
        match proposer_equivocates(&store, slot, signed.message.proposer_index, root) {
            Ok(false) => {}
            Ok(true) => {
                return ApiError::BadRequest("the block is an equivocation").into_response();
            }
            Err(err) => return err.into_response(),
        }
    }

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

    #[test]
    fn a_slot_is_claimed_once_and_a_retry_of_the_same_root_passes() {
        let published = PublishedProposals::default();
        let first = Root::repeat_byte(1);
        assert_eq!(published.claim(10, first, 0), Ok(()));
        assert_eq!(published.claim(10, first, 0), Ok(()));
        assert_eq!(
            published.claim(10, Root::repeat_byte(2), 0),
            Err(ClaimError::Taken(first))
        );
    }

    #[test]
    fn a_claim_below_the_finalized_slot_is_refused() {
        let published = PublishedProposals::default();
        published.claim(10, Root::repeat_byte(1), 0).unwrap();
        assert_eq!(
            published.claim(10, Root::repeat_byte(2), 11),
            Err(ClaimError::Finalized)
        );
        assert_eq!(
            published.claim(10, Root::repeat_byte(1), 11),
            Err(ClaimError::Finalized)
        );
    }

    #[test]
    fn the_finalized_slot_itself_can_still_be_claimed() {
        let published = PublishedProposals::default();
        assert_eq!(published.claim(11, Root::repeat_byte(1), 11), Ok(()));
        assert_eq!(
            published.claim(11, Root::repeat_byte(2), 11),
            Err(ClaimError::Taken(Root::repeat_byte(1)))
        );
    }
}
