//! `GET /eth/v3/validator/blocks/{slot}` (`produceBlockV3`), a block for a
//! validator client to sign with its payload built by this node's own
//! execution client, and `POST /eth/v2/beacon/blocks` (`publishBlockV2`), the
//! signed block back to gossip and import.
//!
//! Locally built blocks, or, with `--builder` set and a builder's bid that
//! validates and beats the local payload under `builder_boost_factor`, the
//! blinded block around that bid. Every answer says which in
//! `Eth-Execution-Payload-Blinded`.
//!
//! A payload's blobs travel with the block: production answers fulu's
//! `BlockContents` (cell proofs and blobs beside the block), and publication
//! turns the signed `SignedBlockContents` back into data column sidecars,
//! checking every cell proof first, and gossips them with the block. A
//! malformed bundle from the execution client is a 503 the validator client
//! fails over on; a block whose blobs do not verify is a 400.
//!
//! The validator client's graffiti gets this node's and its execution client's
//! versions appended, always; see [`super::graffiti`].

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    routing::post,
};
use ethlambda_blockchain::{
    BuildAttributes, PreparedPayloads, SyncStatusController,
    metrics::SyncStatus,
    payload_attributes::{
        FeeRecipientSource, advance_for_proposal, building_forkchoice_state, payload_attributes_v3,
    },
};
use ethlambda_engine::{
    EngineClient,
    building::{BuiltPayload, PayloadId},
    types::{ClientVersionV1, uint256},
};
use ethlambda_network_api::RpcToP2PRef;
use ethlambda_state_transition::beacon::{
    block_production::{
        BlindedBlockInputs, BlockInputs, Operations, advance_to_slot, assemble_blinded_block,
        assemble_block, empty_sync_aggregate, pack_attestations, pack_operations,
        parse_execution_requests, payload_inputs, verified_sync_aggregate,
    },
    bls,
    data_columns::{self, SidecarError},
    gossip::{self, IgnoreReason, Outcome, QueueReason, is_future_slot},
    helpers::accessors::get_beacon_proposer_index,
    stf::{
        BlockCaches, ExecutionEngine, apply_block,
        block::{BlockProcessingOptions, RandaoVerification},
        verify_block_signature,
    },
    sync_committee_pool::SharedSyncCommitteePool,
};
use ethlambda_storage::{CacheKey, PubkeyIndexCache, Store};
use ethlambda_telemetry::pq_events::{
    link::{self, DutyRevision},
    publication::{Handoff, Role},
};
use ethlambda_types::{
    beacon::{
        builder::{BlindedBeaconBlock, BuilderBid, ValidatorRegistrationV1},
        config::Config,
        containers::{
            self, BeaconState,
            altair::SyncAggregate,
            deneb::Blob,
            electra::{Attestation, BeaconBlock, ExecutionRequests, SignedBeaconBlock},
        },
        fork::ForkName,
        preset,
        primitives::{
            BlsPubkey, BlsSignature, Bytes32, ExecutionBlockHash, HashTreeRoot as _, KzgProof,
            Slot, Uint256, ValidatorIndex,
        },
        signing::{compute_epoch_at_slot, compute_start_slot_at_epoch},
    },
    primitives::H256,
};
use libssz::SszEncode as _;
use libssz_derive::{SszDecode, SszEncode};
use libssz_types::SszList;
use serde::Deserialize;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

use crate::beacon::admission::RpcAdmission;
use crate::beacon::bid_selection::wei_u128;
use crate::beacon::blinded_blocks::{self, ProposalClaim, PublishedProposals, finalized_slot};
use crate::beacon::builder_client::VersionedBid;
use crate::beacon::builder_flow::{
    Builder,
    bid::{self, BidContext},
    breaker,
    choice::{self, DEFAULT_BOOST_FACTOR, LocalOffer, Source},
};
use crate::beacon::gloas_proposal::{BuiltBlocks, PayloadCache};
use crate::beacon::graffiti::{self, OwnVersion};
use crate::beacon::publication::{
    BroadcastQuery, BroadcastValidation, block_imported, import_status, proposer_equivocates,
};
use crate::beacon::{
    ApiError, BodyEncoding, to_json_bytes, validator::FeeRecipients, validator::head,
};
use crate::metrics::{inc_bid_rejection, inc_builder_fallback, inc_payload_source};
use crate::shared::content::{Encoding, with_consensus_version};
use crate::shared::optimistic::block_is_optimistic;

/// One KZG proof per cell of every blob, fulu's `kzg_proofs` bound:
/// `CellKZGProofs`, `CELLS_PER_EXT_BLOB * MAX_BLOB_COMMITMENTS_PER_BLOCK`
/// (consensus-specs #5911).
pub(crate) type CellKzgProofs =
    SszList<KzgProof, { preset::CELLS_PER_EXT_BLOB * preset::MAX_BLOB_COMMITMENTS_PER_BLOCK }>;
pub(crate) type Blobs = SszList<Blob, { preset::MAX_BLOB_COMMITMENTS_PER_BLOCK }>;

/// Fulu's `BlockContents`, the Beacon API's envelope for an unblinded block
/// and the blobs its proposer publishes with it. A beacon-APIs container, not
/// a consensus one, so it lives with the API.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct FuluBlockContents {
    pub(crate) block: BeaconBlock,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

/// Fulu's `SignedBlockContents`, what `publishBlockV2` receives.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct FuluSignedBlockContents {
    pub(crate) signed_block: SignedBeaconBlock,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

#[cfg(test)]
pub(crate) fn routes() -> Router<Store> {
    routes_sharing(PayloadCache::default())
}

/// The routes, on the payload cache `cache` the production routes fill
/// ([`super::gloas_proposal::routes_sharing`]): a block publication reads
/// there whether this node built the block.
pub(crate) fn routes_sharing(cache: PayloadCache) -> Router<Store> {
    Router::new()
        .route(
            "/eth/v2/beacon/blocks",
            post(post_block).layer(DefaultBodyLimit::max(super::MAX_PUBLISH_BODY_BYTES)),
        )
        .route(
            "/eth/v2/beacon/blinded_blocks",
            post(blinded_blocks::post_blinded_block)
                .layer(DefaultBodyLimit::max(super::MAX_PUBLISH_BODY_BYTES)),
        )
        .layer(Extension(PublishedProposals::default()))
        .layer(Extension(cache))
}

/// `POST /eth/v2/beacon/blocks`, `SignedBlockContents` (fulu) or a bare
/// `SignedBeaconBlock` (gloas), as SSZ or JSON by `Content-Type`.
///
/// `broadcast_validation` (`beacon::publication`): at `consensus` the block
/// also goes through the whole state transition on its parent's state, the
/// post-state root included, before anything is broadcast, and at
/// `consensus_and_equivocation` a block whose proposer has another block for
/// the slot that this node holds is refused just before the broadcast. A
/// failure at the requested level is a `400`, and nothing goes out.
///
/// The answer is `200` once this node has imported the block too, and `202`
/// when the block was broadcast but not imported within
/// `publication::import_status`'s wait.
///
/// Checked before it goes anywhere: the fork is fulu (both the header and the
/// slot's place in the schedule), the slot is after the finalized one, its
/// parent is a block this node holds (not necessarily the head) that
/// descends from the finalized checkpoint, it is after that parent, its
/// proposer is the one the parent's state advanced to its slot names, the
/// proposer's signature verifies against that state, and its blobs and cell
/// proofs match the block's commitments and verify. Then handed to P2P with
/// the data column sidecars built from them, which gossips both and gives
/// the block to the chain actor to import. The
/// full import runs there.
///
/// Admitted through the API's publish gate (`publish_jobs`, apart from the
/// job gate reads and pool submissions share, so they cannot hold a proposal
/// back) before anything expensive: the body is decoded, the parent's state
/// loaded and advanced, and every check run on the blocking pool under one
/// permit, which the work keeps until it returns even if the caller hangs up.
#[allow(clippy::too_many_arguments)]
async fn post_block(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(published): Extension<PublishedProposals>,
    Extension(cache): Extension<PayloadCache>,
    admission: Option<Extension<RpcAdmission>>,
    query: Result<Query<BroadcastQuery>, QueryRejection>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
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
    let Some(fork @ (ForkName::Fulu | ForkName::Gloas | ForkName::Heze | ForkName::Pq)) = fork
    else {
        return ApiError::BadRequest("Eth-Consensus-Version must be fulu, gloas, heze or izar")
            .into_response();
    };
    let encoding = match BodyEncoding::from_headers(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let admission = RpcAdmission::of(admission);
    if fork != ForkName::Fulu {
        // A measuring validator client names the duty its PQ block serves (an
        // ethlambda-private header), and is answered with the block's
        // publication once the network has answered it.
        let measured = fork == ForkName::Pq
            && headers
                .get(link::DUTY_HEADER)
                .and_then(|value| value.to_str().ok())
                .and_then(DutyRevision::parse)
                .is_some();
        let built = cache.built();
        return post_gloas_block(
            &store, &p2p, &published, built, &admission, encoding, fork, body, validation, measured,
        )
        .await;
    }
    let checking = store.clone();
    let checked = admission
        .publish_jobs
        .run_blocking(move || check_fulu_block(&checking, encoding, &body, validation))
        .await;
    let (signed_block, sidecars) = match checked {
        Ok(Ok((signed_block, sidecars, elapsed))) => {
            if let Some(elapsed) = elapsed {
                crate::metrics::observe_publish_data_columns(elapsed);
            }
            (signed_block, sidecars)
        }
        Ok(Err(err)) | Err(err) => return err.into_response(),
    };
    let root = signed_block.message.hash_tree_root();
    let slot = signed_block.message.slot;
    let claim = match published.claim(slot, root, finalized_slot(&store)) {
        Ok(claim) => claim,
        Err(err) => {
            err.log(slot);
            return err.into_api_error().into_response();
        }
    };
    let block = containers::SignedBeaconBlock::Fulu(signed_block);
    let sidecars = sidecars
        .into_iter()
        .map(containers::DataColumnSidecar::Fulu)
        .collect();
    // Fulu has no split payload: not one of the `cl` profile's objects.
    let role = Role::ApiSubmission;
    broadcast(
        &store, &p2p, claim, block, sidecars, validation, false, role,
    )
    .await
}

/// A fulu block's checks, on the blocking pool: the body decodes as
/// `SignedBlockContents`, the slot is a fulu one after the finalized slot and
/// not in the future, the parent is held (and is the finalized block if it is
/// at or below the finalized slot), the block is after the parent, its
/// proposer is the one the parent's state advanced to its slot names and
/// signed it, gossip's blob count, finalized ancestry and payload timestamp
/// rules hold (`gossip::block::publication_checks`), `validation` passes,
/// and its blobs and cell proofs build data column sidecars that verify. With
/// the time the sidecars took, when there were any.
#[allow(clippy::type_complexity)]
fn check_fulu_block(
    store: &Store,
    encoding: BodyEncoding,
    body: &[u8],
    validation: BroadcastValidation,
) -> Result<
    (
        containers::electra::SignedBeaconBlock,
        Vec<containers::fulu::DataColumnSidecar>,
        Option<std::time::Duration>,
    ),
    ApiError,
> {
    let contents = encoding
        .decode::<FuluSignedBlockContents>(body)
        .ok_or(ApiError::BadRequest(
            "the body is not fulu SignedBlockContents",
        ))?;
    // Before the parent's state is advanced: a fulu body at a gloas slot would
    // run `upgrade_to_gloas` only to be refused afterwards.
    let config = store.config();
    let slot = contents.signed_block.message.slot;
    require_fulu_slot(&config, slot, "blocks are accepted for fulu slots only")?;
    refuse_future_slot(&config, slot)?;
    refuse_finalized_slot(store, slot)?;

    let FuluSignedBlockContents {
        signed_block,
        kzg_proofs,
        blobs,
    } = contents;
    let parent_root = signed_block.message.parent_root;
    let parent_state = match store.get_state(&parent_root) {
        Ok(Some(state)) => state,
        Ok(None) => {
            return Err(ApiError::BadRequest(
                "the block's parent is not known to this node",
            ));
        }
        Err(err) => {
            warn!(%err, "Reading a published block's parent state failed");
            return Err(ApiError::Internal("store read failed"));
        }
    };
    refuse_parent_behind_finality(store, parent_root, parent_state.slot())?;
    if slot <= parent_state.slot() {
        return Err(ApiError::BadRequest("the block is not after its parent"));
    }
    let state = advance_published_parent(store, parent_root, &parent_state, slot, &config)
        .map_err(|err| {
            warn!(slot, %err, "Advancing a published block's parent state failed");
            ApiError::BadRequest("advancing the parent state failed")
        })?;
    let proposer = get_beacon_proposer_index(&state)
        .map_err(|_| ApiError::BadRequest("no proposer for the slot"))?;
    if signed_block.message.proposer_index != proposer {
        return Err(ApiError::BadRequest("wrong proposer for the slot"));
    }
    let block = containers::SignedBeaconBlock::Fulu(signed_block);
    if !verify_block_signature(&state, &block) {
        return Err(ApiError::BadRequest("invalid block signature"));
    }
    // Gossip's rules the checks above leave out, at every level: the blob
    // count, ahead of the sidecars built from the blobs, the finalized
    // checkpoint being an ancestor (walked back from a parent above the
    // finalized slot too), and the payload's timestamp.
    gossip::block::publication_checks(store, &block, &parent_state)
        .map_err(|outcome| publication_refusal("block", &outcome))?;
    if validation >= BroadcastValidation::Consensus
        && !passes_consensus(store, &state, &block, &config)
    {
        return Err(ApiError::BadRequest("the block fails the consensus checks"));
    }
    let containers::SignedBeaconBlock::Fulu(signed_block) = block else {
        unreachable!("the block was wrapped as fulu above");
    };
    // Without blobs there is no KZG work, and the metric would only be
    // diluted by free samples.
    if signed_block.message.body.blob_kzg_commitments.is_empty() && blobs.is_empty() {
        return Ok((signed_block, Vec::new(), None));
    }
    let started = std::time::Instant::now();
    let sidecars =
        data_columns::verified_sidecars(&signed_block, &blobs, &kzg_proofs).map_err(|err| {
            warn!(slot, %err, "Refusing a published block's blobs");
            ApiError::BadRequest(match err {
                SidecarError::Shape(_) => {
                    "the block's blobs and cell proofs do not match its commitments"
                }
                SidecarError::InvalidBlob => "a blob is not a valid polynomial evaluation",
                SidecarError::InvalidProofs => "the cell proofs do not verify",
            })
        })?;
    Ok((signed_block, sidecars, Some(started.elapsed())))
}

/// Broadcast a block that passed every check its `validation` level asks
/// for, the equivocation check last, immediately before it goes out, then
/// answer by whether this node imported it.
///
/// `claim` holds the slot for the block from before those last checks; it is
/// committed once the network actor took the block, with no `.await` in
/// between, and given back (dropped) on a refusal or a failed publish, so a
/// block that never went out leaves the slot free for another.
///
/// A `measured` PQ block's answer also names its publication
/// ([`link::PUBLICATION_HEADER`]) once the network has answered it, which is
/// recorded in `role` ([`super::gloas_proposal::BuiltBlocks::block_role`]).
#[allow(clippy::too_many_arguments)]
async fn broadcast(
    store: &Store,
    p2p: &RpcToP2PRef,
    claim: ProposalClaim,
    block: containers::SignedBeaconBlock,
    sidecars: Vec<containers::DataColumnSidecar>,
    validation: BroadcastValidation,
    measured: bool,
    role: Role,
) -> Response {
    let root = block.message_hash_tree_root();
    if validation >= BroadcastValidation::ConsensusAndEquivocation {
        match proposer_equivocates(store, block.slot(), block.proposer_index(), root) {
            Ok(false) => {}
            Ok(true) => {
                return ApiError::BadRequest("the block is an equivocation").into_response();
            }
            Err(err) => return err.into_response(),
        }
    }
    // The `cl` profile's handoff of this block: after the API's own checks,
    // before the p2p actor's mailbox and everything after it. Fulu has no
    // split payload: not one of the profile's objects.
    let publication = if block.fork_name() == ForkName::Fulu {
        None
    } else {
        ethlambda_telemetry::pq_events::cl::publication(
            ethlambda_telemetry::pq_events::cl::Object::Block {
                slot: block.slot(),
                root: Some(root.0),
                proposer_index: block.proposer_index(),
            },
            role,
        )
    };
    // Asked before the handoff, which may close the publication at once.
    let evidence = publication
        .as_ref()
        .filter(|_| measured)
        .and_then(Handoff::evidence);
    if p2p
        .publish_beacon_block(block, sidecars, publication.clone())
        .is_err()
    {
        if let Some(publication) = publication {
            publication.refused();
        }
        return ApiError::Internal("the network actor is not running").into_response();
    }
    claim.commit();
    let mut response = import_status(|| block_imported(store, root))
        .await
        .into_response();
    // Whatever the network answered, the status stays import's: a failed
    // publication is reported in the header, not as a refusal, so the client
    // goes on to reveal the payload as it would have. Bounded, so a network
    // actor that is slow to answer delays the client by no more.
    if let Some(evidence) = evidence
        && let Ok(Ok(evidence)) = tokio::time::timeout(PUBLICATION_EVIDENCE_WAIT, evidence).await
        && let Ok(value) = HeaderValue::from_str(&evidence.to_header())
    {
        response
            .headers_mut()
            .insert(link::PUBLICATION_HEADER, value);
    }
    response
}

/// Whether `block` passes the whole state transition on `state`, its parent's
/// state advanced to its slot: every signature and field, and the post-state
/// root, but not the execution payload's transactions, which are the
/// execution client's to judge (the payload is taken as valid here).
fn passes_consensus(
    store: &Store,
    state: &BeaconState,
    block: &containers::SignedBeaconBlock,
    config: &Config,
) -> bool {
    let mut post = state.clone();
    let caches = BlockCaches {
        committees: &store.committee_cache(),
        active_balances: &store.active_balance_cache(),
        pubkey_indices: &store.pubkey_index_cache(),
    };
    apply_block(
        &mut post,
        block,
        true,
        config,
        &ExecutionEngine::valid(),
        caches,
    )
    .inspect_err(
        |err| warn!(slot = block.slot(), %err, "A published block failed the consensus checks"),
    )
    .is_ok()
}

/// The gloas half of `publishBlockV2`: a bare `SignedBeaconBlock`, since a
/// gloas block carries no payload and no blobs of its own (the envelope and
/// the data columns follow through `publishExecutionPayloadEnvelope`). A heze
/// block is published the same way, as heze's own container: `fork` is the
/// request's `Eth-Consensus-Version`, which says which of the two the body
/// is, and must be the fork of the block's slot.
///
/// Checked as the fulu one is, before it goes anywhere: the parent is held
/// and descends from the finalized checkpoint, the slot is after the
/// finalized one and the parent's and scheduled at gloas, the proposer is the
/// slot's, and the proposer's signature verifies against the parent's state
/// advanced to the slot. Everything from the decode on runs on the blocking
/// pool under the publish gate ([`check_gloas_block`]).
#[allow(clippy::too_many_arguments)]
async fn post_gloas_block(
    store: &Store,
    p2p: &RpcToP2PRef,
    published: &PublishedProposals,
    built: &BuiltBlocks,
    admission: &RpcAdmission,
    encoding: BodyEncoding,
    fork: ForkName,
    body: Bytes,
    validation: BroadcastValidation,
    measured: bool,
) -> Response {
    let checking = store.clone();
    let checked = admission
        .publish_jobs
        .run_blocking(move || check_gloas_block(&checking, encoding, fork, &body, validation))
        .await;
    let block = match checked {
        Ok(Ok(block)) => block,
        Ok(Err(err)) | Err(err) => return err.into_response(),
    };
    let slot = block.slot();
    let root = block.message_hash_tree_root();
    let claim = match published.claim(slot, root, finalized_slot(store)) {
        Ok(claim) => claim,
        Err(err) => {
            err.log(slot);
            return err.into_api_error().into_response();
        }
    };
    let role = built.block_role(slot, root, block.proposer_index());
    // A gloas block carries no blobs of its own: its data columns travel with
    // the execution payload envelope, published separately, so there are no
    // sidecars to gossip with the block.
    broadcast(
        store,
        p2p,
        claim,
        block,
        Vec::new(),
        validation,
        measured,
        role,
    )
    .await
}

/// A gloas or heze block's checks, on the blocking pool: the body decodes as
/// `fork`'s container (the request's `Eth-Consensus-Version`, which must be
/// the fork of the block's slot), the slot is a gloas or heze one after the
/// finalized slot and not in the future, the parent is held (and is the
/// finalized block if it is at or below the finalized slot), the block is
/// after the parent, its proposer is the slot's and signed it, gossip's rules
/// on the body's counts, the bid's blob count, the finalized ancestry, the
/// bid's parent and the parent payload it builds on hold
/// (`gossip::block::publication_checks`), and `validation` passes.
fn check_gloas_block(
    store: &Store,
    encoding: BodyEncoding,
    fork: ForkName,
    body: &[u8],
    validation: BroadcastValidation,
) -> Result<containers::SignedBeaconBlock, ApiError> {
    let block = match fork {
        ForkName::Heze => encoding
            .decode::<containers::heze::SignedBeaconBlock>(body)
            .map(containers::SignedBeaconBlock::Heze),
        ForkName::Pq => encoding
            .decode::<containers::pq::SignedBeaconBlock>(body)
            .map(|block| containers::SignedBeaconBlock::Pq(Box::new(block))),
        _ => encoding
            .decode::<containers::gloas::SignedBeaconBlock>(body)
            .map(containers::SignedBeaconBlock::Gloas),
    }
    .ok_or(ApiError::BadRequest(
        "the body is not the fork's SignedBeaconBlock",
    ))?;
    let config = store.config();
    if config.fork_at_epoch(compute_epoch_at_slot(block.slot())) != fork {
        return Err(ApiError::BadRequest(
            "the block's slot is not in Eth-Consensus-Version's fork",
        ));
    }
    require_gloas_slot(
        &config,
        block.slot(),
        "blocks are accepted for gloas, heze and pq slots only",
    )?;
    refuse_future_slot(&config, block.slot())?;
    refuse_finalized_slot(store, block.slot())?;
    let parent_state = match store.get_state(&block.parent_root()) {
        Ok(Some(state)) => state,
        Ok(None) => return Err(ApiError::BadRequest("the block's parent is not held")),
        Err(err) => {
            warn!(%err, "Reading a published block's parent state failed");
            return Err(ApiError::Internal("store read failed"));
        }
    };
    refuse_parent_behind_finality(store, block.parent_root(), parent_state.slot())?;
    if block.slot() <= parent_state.slot() {
        return Err(ApiError::BadRequest("the block is not after its parent"));
    }
    let parent_root = block.parent_root();
    let state = advance_published_parent(store, parent_root, &parent_state, block.slot(), &config)
        .map_err(|err| {
            let slot = block.slot();
            warn!(slot, %err, "Advancing a published block's parent state failed");
            ApiError::Internal("advancing the parent state failed")
        })?;
    let expected = get_beacon_proposer_index(&state)
        .map_err(|_| ApiError::Internal("no proposer for the slot"))?;
    if block.proposer_index() != expected {
        return Err(ApiError::BadRequest(
            "the block's proposer is not the slot's",
        ));
    }
    if !verify_block_signature(&state, &block) {
        return Err(ApiError::BadRequest("invalid block signature"));
    }
    // Gossip's rules the checks above leave out, at every level: the body's
    // operation and parent request counts, the bid's blob count, the
    // finalized checkpoint being an ancestor (walked back from a parent above
    // the finalized slot too), the bid's parent and the parent payload it
    // builds on.
    gossip::block::publication_checks(store, &block, &parent_state)
        .map_err(|outcome| publication_refusal("block", &outcome))?;
    if validation >= BroadcastValidation::Consensus
        && !passes_consensus(store, &state, &block, &config)
    {
        return Err(ApiError::BadRequest("the block fails the consensus checks"));
    }
    Ok(block)
}

/// How long a measured PQ block's answer waits for the network's answer to
/// its publication before it goes without naming it. The publication is
/// normally answered within milliseconds of the handoff: the p2p actor's
/// mailbox, the block's encoding and `gossipsub::Behaviour::publish`.
const PUBLICATION_EVIDENCE_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// The answer to a published block or envelope (`what`) that fails one of
/// gossip's rules: it is never broadcast. Peers would penalize this node for
/// one breaking a `[REJECT]` rule, and drop one breaking an `[IGNORE]` rule
/// without relaying it. Either is the caller's `400`, naming the rule. A rule
/// that cannot be judged yet (gossip's `Queue`: a parent payload this node has
/// not verified, or a finalized-ancestry walk that could not finish) is a
/// `503`: the same message may pass later. A store read that failed is this
/// node's `500`.
pub(crate) fn publication_refusal(what: &str, outcome: &Outcome) -> ApiError {
    match outcome {
        Outcome::Ignore(IgnoreReason::Internal) => {
            ApiError::Internal("checking the gossip rules failed")
        }
        Outcome::Queue(QueueReason::ParentPayloadUnverified) => {
            ApiError::ServiceUnavailable("the parent's execution payload has not been verified yet")
        }
        Outcome::Queue(_) => ApiError::ServiceUnavailable("the gossip rules cannot be judged yet"),
        Outcome::Accept | Outcome::Reject(_) | Outcome::Ignore(_) => {
            ApiError::BadRequestDetail(format!(
                "the {what} fails gossip validation: {}",
                crate::beacon::bids::describe(outcome)
            ))
        }
    }
}

/// Refuses a slot the schedule does not place at gloas, heze or PQ, the forks
/// whose blocks commit to a bid and whose payload travels in an envelope.
/// The endpoints behind this serve all three: each handles the slot's own
/// fork's containers.
pub(crate) fn require_gloas_slot(
    config: &Config,
    slot: Slot,
    message: &'static str,
) -> Result<(), ApiError> {
    match config.fork_at_epoch(compute_epoch_at_slot(slot)) {
        ForkName::Gloas | ForkName::Heze | ForkName::Pq => Ok(()),
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra
        | ForkName::Fulu
        | ForkName::Lean => Err(ApiError::BadRequest(message)),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct ProduceQuery {
    randao_reveal: BlsSignature,
    #[serde(default)]
    graffiti: Option<Bytes32>,
    /// A flag with no value, validated by [`randao_verification`].
    #[serde(default)]
    skip_randao_verification: Option<String>,
    /// beacon-APIs' weight on the builder's bid, in percent; absent is 100.
    #[serde(default)]
    builder_boost_factor: Option<u64>,
}

/// Whether the block's RANDAO reveal is verified, from the request's
/// `skip_randao_verification` flag. beacon-APIs defines it as a flag ("If
/// this flag is set"): a query parameter whose value must be empty
/// (`maxLength: 0`, `allowEmptyValue: true`).
///
/// The flag takes no value, so `?skip_randao_verification` and
/// `?skip_randao_verification=` set it and any other value is refused rather
/// than guessed at. Skipping is only for a reveal that cannot verify against
/// any key (`bls::G2_POINT_AT_INFINITY`), so a caller that sets the flag with a
/// real reveal has misunderstood it, and the block would otherwise be produced
/// against a reveal that was never checked.
pub(super) fn randao_verification(
    skip: Option<&str>,
    randao_reveal: &BlsSignature,
) -> Result<RandaoVerification, ApiError> {
    match skip {
        None => Ok(RandaoVerification::Verify),
        Some("") => {
            if randao_reveal.0 == bls::G2_POINT_AT_INFINITY {
                Ok(RandaoVerification::Skip)
            } else {
                Err(ApiError::BadRequest(
                    "randao_reveal must be the point at infinity when skip_randao_verification is set",
                ))
            }
        }
        Some(_) => Err(ApiError::BadRequest(
            "skip_randao_verification does not take a value",
        )),
    }
}

/// Refuses a slot the schedule does not place at fulu, before anything
/// advances a state to it: advancing a fulu head into a gloas slot would run
/// `upgrade_to_gloas` only to refuse the result. Every other fork is refused
/// too, since the containers here are fulu's.
pub(super) fn require_fulu_slot(
    config: &Config,
    slot: Slot,
    message: &'static str,
) -> Result<(), ApiError> {
    match config.fork_at_epoch(compute_epoch_at_slot(slot)) {
        ForkName::Fulu => Ok(()),
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra
        | ForkName::Gloas
        | ForkName::Heze
        | ForkName::Pq
        | ForkName::Lean => Err(ApiError::BadRequest(message)),
    }
}

/// Refuses a slot that has not started yet by this node's clock, before any
/// state is advanced to it. Advancing runs every slot and epoch transition up
/// to the slot, so with no bound a caller naming a far-future slot would hold
/// a thread for as long as those take.
///
/// The bound is gossip's `is_future_slot`: the slot may start at most
/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (500 ms) after now. A validator client asks
/// for its block and publishes it once the slot has started, so one on a
/// correct clock never meets the bound, and a block for a slot further ahead
/// would be ignored by every peer's gossip validation anyway.
pub(super) fn refuse_future_slot(config: &Config, slot: Slot) -> Result<(), ApiError> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64);
    if is_future_slot(config, slot, now_ms) {
        return Err(ApiError::BadRequest("the slot has not started yet"));
    }
    Ok(())
}

/// Refuses a published block at or below the finalized checkpoint's slot,
/// before its parent's state is loaded: gossip's `[IGNORE] block.slot >
/// compute_start_slot_at_epoch(finalized_checkpoint.epoch)`, which every peer
/// would apply to it anyway.
///
/// With [`refuse_parent_behind_finality`] this bounds how far a publish
/// endpoint advances a parent's state, which it does before the proposer's
/// signature is checked, so for any caller. [`refuse_future_slot`] caps the
/// block's slot; these cap how far back its parent may be.
pub(super) fn refuse_finalized_slot(store: &Store, slot: Slot) -> Result<(), ApiError> {
    if slot <= finalized_slot(store) {
        return Err(ApiError::BadRequest(
            "the block is not after the finalized slot",
        ));
    }
    Ok(())
}

/// Refuses a parent the finalized checkpoint cannot be an ancestor of, before
/// its state is advanced: gossip's `[REJECT]` for a block whose chain does not
/// pass through the finalized checkpoint, for the parents it can be decided
/// for from the parent alone.
///
/// A parent at or below the finalized checkpoint's slot is its own
/// checkpoint block (`get_checkpoint_block` stops at it), so it descends from
/// the finalized checkpoint only by being its block. The finalized block may
/// itself sit below that slot, when the epoch's first slots were empty, which
/// is why the root is compared rather than the slot alone. A parent above the
/// slot is not walked back here, before the advance. The full-block route
/// walks it in `gossip::block::publication_checks`, once the signature has
/// verified and before anything is broadcast; the blinded route does not.
/// The advance from such a parent is bounded by the finalized slot below and
/// the wall clock above.
pub(super) fn refuse_parent_behind_finality(
    store: &Store,
    parent_root: H256,
    parent_slot: Slot,
) -> Result<(), ApiError> {
    let finalized_root = store.beacon_finalized_checkpoint().root;
    if parent_slot <= finalized_slot(store) && parent_root != finalized_root {
        return Err(ApiError::BadRequest(
            "the block's parent does not descend from the finalized checkpoint",
        ));
    }
    Ok(())
}

/// `parent_state`, the post-state of `parent_root`, advanced to a published
/// block's `slot`, for the checks the block is broadcast after.
///
/// A block at an epoch's first slots crosses the boundary, and that epoch
/// transition is the advance's whole cost. Fork choice's checkpoint-state
/// cache usually holds the result already, under the parent and the block's
/// epoch: the chain actor's epoch precompute fills it before the boundary,
/// and so do the block's own production and the duty endpoints. Resuming from
/// it keeps a second epoch transition from running between the proposer's
/// signature and the broadcast, the way import resumes from it. A miss
/// advances from `parent_state` and caches nothing: a published block does
/// not decide what that bounded cache keeps.
pub(super) fn advance_published_parent(
    store: &Store,
    parent_root: H256,
    parent_state: &BeaconState,
    slot: Slot,
    config: &Config,
) -> ethlambda_state_transition::beacon::error::Result<BeaconState> {
    let epoch = compute_epoch_at_slot(slot);
    if parent_state.slot() < compute_start_slot_at_epoch(epoch) {
        let key = CacheKey::CheckpointState {
            epoch,
            root: parent_root,
        };
        if let Some(epoch_start) = store.cached_state(key) {
            return advance_to_slot(&epoch_start, slot, config);
        }
    }
    advance_to_slot(parent_state, slot, config)
}

/// `GET /eth/v3/validator/blocks/{slot}` at a slot before PQ; the route
/// itself is `gloas_proposal`'s, which builds a PQ slot's block there.
#[allow(clippy::too_many_arguments)]
pub(super) async fn get_block(
    Path(slot): Path<String>,
    Query(query): Query<ProduceQuery>,
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
    Extension(sync_pool): Extension<SharedSyncCommitteePool>,
    Extension(fee_recipients): Extension<FeeRecipients>,
    Extension(OwnVersion(own_version)): Extension<OwnVersion>,
    Extension(sync_status): Extension<SyncStatusController>,
    builder: Option<Extension<Arc<Builder>>>,
    prepared: Option<Extension<PreparedPayloads>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    // Before anything is produced: an `Accept` refusing both encodings can be
    // answered no other way, and producing first would waste a build.
    let encoding = match crate::beacon::accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let Ok(slot) = slot.parse::<Slot>() else {
        return ApiError::BadRequest("invalid slot").into_response();
    };
    // Ahead of the engine check, like the slot check below: a bad flag is the
    // caller's mistake, a 400 on any node.
    let randao = match randao_verification(
        query.skip_randao_verification.as_deref(),
        &query.randao_reveal,
    ) {
        Ok(randao) => randao,
        Err(err) => return err.into_response(),
    };
    // Ahead of the engine check: a slot this node cannot build is a 400 on
    // any node, not a 503 on one with no execution client.
    if let Err(err) = require_fulu_slot(
        &store.config(),
        slot,
        "block production is served for fulu only",
    )
    .and_then(|()| refuse_future_slot(&store.config(), slot))
    {
        return err.into_response();
    }
    // Before the head is read: a syncing node's head is not the chain's. This
    // does not bound the advance in `produce`: the tracker reads a node more
    // than 8 slots behind as a stalled network, not as syncing (#559).
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    let Some(engine) = engine else {
        return ApiError::ServiceUnavailable(
            "no execution client configured to build a payload with",
        )
        .into_response();
    };
    let graffiti = query.graffiti.unwrap_or(Bytes32::ZERO);
    let produced = produce(
        &store,
        &RpcAdmission::of(admission),
        &engine,
        &sync_pool,
        &fee_recipients,
        prepared.as_ref().map(|Extension(prepared)| prepared),
        &own_version,
        builder.as_ref().map(|Extension(builder)| builder.as_ref()),
        query.builder_boost_factor.unwrap_or(DEFAULT_BOOST_FACTOR),
        slot,
        query.randao_reveal,
        BlockProcessingOptions {
            randao,
            ..Default::default()
        },
        graffiti,
        encoding,
    )
    .await;
    let ProducedAnswer {
        body,
        payload_value,
        fork,
        blinded,
    } = match produced {
        Ok(produced) => produced,
        Err(err) => return err.into_response(),
    };
    let content_type = match encoding {
        Encoding::Ssz => crate::SSZ_CONTENT_TYPE,
        Encoding::Json => crate::JSON_CONTENT_TYPE,
    };
    let mut response = crate::beacon::body_response(body.into(), content_type);
    let headers = response.headers_mut();
    headers.insert(
        "eth-execution-payload-blinded",
        HeaderValue::from_static(if blinded { "true" } else { "false" }),
    );
    if let Ok(value) = HeaderValue::from_str(&payload_value) {
        headers.insert("eth-execution-payload-value", value);
    }
    // Not computed: the builder comparison here weighs the execution
    // payloads' values alone, and nothing else on this node reads it.
    headers.insert("eth-consensus-block-value", HeaderValue::from_static("0"));
    with_consensus_version(response, fork)
}

/// `produceBlockV3`'s body and what its headers say.
struct ProducedAnswer {
    body: Vec<u8>,
    payload_value: String,
    fork: ForkName,
    blinded: bool,
}

/// `produceBlockV3`'s JSON body, its fields in the order the `json!` value
/// it replaced wrote them (sorted by name).
#[derive(serde::Serialize)]
struct ProducedBlockJson<'a, T> {
    consensus_block_value: &'static str,
    data: &'a T,
    execution_payload_blinded: bool,
    execution_payload_value: &'a str,
    version: &'static str,
}

/// `produced`, encoded as `encoding` says, written straight from the typed
/// block without an intermediate `serde_json::Value` of the whole block and
/// its blobs. Blocking: the body runs to megabytes of blobs.
fn encode_produced(
    produced: &Produced,
    payload_value: &str,
    fork: ForkName,
    encoding: Encoding,
) -> Result<Vec<u8>, ApiError> {
    match (encoding, produced) {
        (Encoding::Ssz, Produced::Full(contents)) => Ok(contents.to_ssz()),
        (Encoding::Ssz, Produced::Blinded(block)) => Ok(block.to_ssz()),
        (Encoding::Json, Produced::Full(contents)) => to_json_bytes(&ProducedBlockJson {
            consensus_block_value: "0",
            data: contents,
            execution_payload_blinded: false,
            execution_payload_value: payload_value,
            version: fork.as_str(),
        }),
        (Encoding::Json, Produced::Blinded(block)) => to_json_bytes(&ProducedBlockJson {
            consensus_block_value: "0",
            data: block,
            execution_payload_blinded: true,
            execution_payload_value: payload_value,
            version: fork.as_str(),
        }),
    }
}

/// What `produceBlockV3` answers with.
enum Produced {
    /// The local block, with its blobs and cell proofs.
    Full(FuluBlockContents),
    /// The blinded block around a builder's bid.
    Blinded(BlindedBeaconBlock),
}

/// The block's consensus contents, packed once against the proposal state
/// and offered to both payloads.
struct Packed {
    attestations: Vec<Attestation>,
    operations: Operations,
    sync_aggregate: SyncAggregate,
}

impl Packed {
    /// Whether dropping the packed contents might save a block that failed to
    /// build.
    fn droppable(&self) -> bool {
        !self.attestations.is_empty()
            || !self.operations.is_empty()
            || self.sync_aggregate != empty_sync_aggregate()
    }
}

/// The local payload, checked and converted for a block but not yet built
/// into one, so choosing between it and a bid costs no state transition.
struct LocalParts {
    built: BuiltPayload,
    blobs: Blobs,
    kzg_proofs: CellKzgProofs,
    execution_requests: ExecutionRequests,
}

/// The blinded block around a validated bid, and what the bid pays.
struct BlindedCandidate {
    block: BlindedBeaconBlock,
    value: Uint256,
}

/// What to ask the builder for this slot.
struct BuilderRequest<'a> {
    builder: &'a Builder,
    pubkey: BlsPubkey,
    registration: ValidatorRegistrationV1,
    parent_hash: ExecutionBlockHash,
}

/// The block for `slot`, its payload's value in wei as a decimal string, and
/// the block's fork.
///
/// With a builder layered, the proposer registered through this node and the
/// circuit breaker quiet, the builder's bid is fetched alongside the local
/// payload. Both are checked without a state transition, [`choice::choose`]
/// picks one, and only that one is built into a block; the other is built only
/// if the first fails. A valid bid waits for the local payload only until
/// [`LOCAL_BUILD_DEADLINE`] (see [`local_and_bid`]). Without a builder the
/// block is built exactly as it is without one.
///
/// The head state is advanced to `slot` on a blocking thread, as
/// `produceBlockV4` does: behind a stalled network, the head can be epochs
/// short of the slot, and that advance is the work the proposal needs.
///
/// The CPU-heavy halves run on the blocking pool under the proposal gate
/// (`RpcAdmission::proposal_jobs`), so block production never queues behind
/// the registry reads and large bodies the other gates admit, nor behind a
/// flood of duty or `liveness` requests filling the duty gate: the head state's
/// advance, and, once the payload and the bid are in, everything else in one
/// task: the payload's blobs converted, the block's contents packed (every
/// operation's signature and the sync aggregate checked), the chosen block
/// built (a state transition), and the answer encoded. No permit is held
/// across the execution client's build or the builder's bid.
#[allow(clippy::too_many_arguments)]
async fn produce(
    store: &Store,
    admission: &RpcAdmission,
    engine: &EngineClient,
    sync_pool: &SharedSyncCommitteePool,
    fee_recipients: &FeeRecipients,
    prepared: Option<&PreparedPayloads>,
    own_version: &ClientVersionV1,
    builder: Option<&Builder>,
    boost_factor: u64,
    slot: Slot,
    randao_reveal: BlsSignature,
    options: BlockProcessingOptions<'static>,
    graffiti: Bytes32,
    encoding: Encoding,
) -> Result<ProducedAnswer, ApiError> {
    let config = store.config();
    let advance_store = store.clone();
    let advance_config = Arc::clone(&config);
    let (head_root, state) = admission
        .proposal_jobs
        .run_blocking(move || {
            let (head_root, head_state) = head(&advance_store)?;
            if slot <= head_state.slot() {
                return Err(ApiError::BadRequest("slot is not after the head block"));
            }
            let state = advance_for_proposal(
                &advance_store,
                head_root,
                &head_state,
                slot,
                &advance_config,
            )
            .map_err(|err| {
                warn!(%slot, %err, "Advancing the head state to the proposal slot failed");
                ApiError::Internal("advancing the head state failed")
            })?;
            Ok((head_root, state))
        })
        .await??;
    let fork = state.fork_name();
    let proposer =
        ethlambda_state_transition::beacon::helpers::accessors::get_beacon_proposer_index(&state)
            .map_err(|_| ApiError::Internal("no proposer for the slot"))?;
    let request =
        builder.and_then(|builder| builder_request(store, builder, &state, head_root, proposer));

    // Asked alongside the build rather than before it, so a healthy execution
    // client costs the block nothing for its version and a silent one costs it
    // at most the version's own timeout. The builder's bid is asked alongside
    // as well, bounded by its own header timeout, and checked as soon as it
    // arrives, so a valid one can bound the wait for the local payload.
    let local = build_payload(
        store,
        engine,
        fee_recipients,
        prepared,
        &state,
        head_root,
        proposer,
    );
    let bid = async {
        let request = request.as_ref()?;
        let bid = fetch_bid(request, slot).await?;
        accepted_bid(&state, &config, request, bid)
    };
    let ((built, bid), el_version) = tokio::join!(
        local_and_bid(local, bid, slot),
        graffiti::execution_client_version(engine, own_version),
    );
    let graffiti = graffiti::with_client_versions(graffiti, el_version.as_ref(), own_version);
    let has_builder = builder.is_some();
    let store = store.clone();
    let sync_pool = sync_pool.clone();
    admission
        .proposal_jobs
        .run_blocking(move || {
            let local = built.and_then(|built| local_parts(built, slot));
            // Nothing to build a block from: skip the packing, whose sync
            // aggregate costs a BLS verification.
            let (local, bid) = match (local, bid) {
                (Err(err), None) => return Err(err),
                pair => pair,
            };
            let packed = pack(&store, &sync_pool, &state, head_root, slot, &config);
            let (produced, payload_value) = build_chosen(
                &store,
                &state,
                &config,
                local,
                bid,
                &packed,
                has_builder,
                boost_factor,
                proposer,
                slot,
                randao_reveal,
                options,
                graffiti,
            )?;
            let body = encode_produced(&produced, &payload_value, fork, encoding)?;
            Ok(ProducedAnswer {
                body,
                payload_value,
                fork,
                blinded: matches!(produced, Produced::Blinded(_)),
            })
        })
        .await?
}

/// The block the payloads' values choose ([`choice::choose`]) built, falling
/// back to the other payload when it fails to build, and its payload's value
/// in wei as a decimal string. Blocking: a state transition per block built.
#[allow(clippy::too_many_arguments)]
fn build_chosen(
    store: &Store,
    state: &BeaconState,
    config: &Config,
    local: Result<LocalParts, ApiError>,
    mut bid: Option<BuilderBid>,
    packed: &Packed,
    has_builder: bool,
    boost_factor: u64,
    proposer: u64,
    slot: Slot,
    randao_reveal: BlsSignature,
    options: BlockProcessingOptions<'static>,
    graffiti: Bytes32,
) -> Result<(Produced, String), ApiError> {
    let local_offer = local.as_ref().ok().map(|parts| LocalOffer {
        value: wei_u128(&parts.built.block_value),
        should_override_builder: parts.built.should_override_builder,
    });
    let bid_value = bid.as_ref().map(|bid| wei_u128(&bid.value));
    let overriding = local_offer.is_some_and(|offer| offer.should_override_builder);
    let order = if choice::choose(local_offer, bid_value, boost_factor) == Some(Source::Builder) {
        [Source::Builder, Source::Local]
    } else {
        [Source::Local, Source::Builder]
    };

    let (mut local, mut local_error) = match local {
        Ok(parts) => (Some(parts), None),
        Err(err) => (None, Some(err)),
    };
    // The store's shared pubkey table: a fresh one would ingest the whole
    // registry on the block's first lookup, every proposal.
    let pubkey_indices = store.pubkey_index_cache();
    for source in order {
        match source {
            Source::Builder => {
                let Some(message) = bid.take() else {
                    continue;
                };
                let blinded = blinded_block(
                    state,
                    config,
                    &pubkey_indices,
                    message,
                    packed,
                    randao_reveal,
                    graffiti,
                    options,
                );
                if let Some(blinded) = blinded {
                    // The override always puts the local block first, so the
                    // builder is reached under it only once that block failed.
                    // A block still beats a missed slot, but the execution
                    // client asked for none of the builder's.
                    if overriding {
                        warn!(
                            %slot,
                            proposer,
                            "The execution client set shouldOverrideBuilder, but the local block failed to build; serving the builder's block instead"
                        );
                    }
                    inc_payload_source(Source::Builder.label());
                    let value = decimal(&blinded.value);
                    info!(%slot, proposer, %value, "Produced a blinded block around the builder's bid");
                    return Ok((Produced::Blinded(blinded.block), value));
                }
            }
            Source::Local => {
                let Some(parts) = local.take() else {
                    continue;
                };
                let assembled = local_block(
                    state,
                    parts,
                    packed,
                    randao_reveal,
                    graffiti,
                    config,
                    &pubkey_indices,
                    options,
                    slot,
                );
                match assembled {
                    Ok((contents, value)) => {
                        if has_builder {
                            inc_payload_source(Source::Local.label());
                        }
                        let block = &contents.block;
                        info!(
                            %slot,
                            proposer,
                            attestations = block.body.attestations.len(),
                            slashings = block.body.proposer_slashings.len()
                                + block.body.attester_slashings.len(),
                            exits = block.body.voluntary_exits.len(),
                            bls_changes = block.body.bls_to_execution_changes.len(),
                            transactions = block.body.execution_payload.transactions.len(),
                            blobs = block.body.blob_kzg_commitments.len(),
                            graffiti = %graffiti::display(&block.body.graffiti),
                            "Produced block"
                        );
                        return Ok((Produced::Full(contents), decimal(&value)));
                    }
                    Err(err) => local_error = Some(err),
                }
            }
        }
    }
    // The local error surfaces only when the builder did not step in.
    Err(local_error.unwrap_or(ApiError::Internal("the block failed to build")))
}

/// The operation pool's candidates for a block at `slot`, copied out under
/// the pool's lock.
///
/// No attester slashing when EIP-8560 applies to the block, whose slot's
/// epoch is at or after `ATTESTER_SLASHINGS_DISABLED_EPOCH` and before Izar on a node enforcing it ([`Store::eip_8560_applies`]): a
/// block subject to it that carried one would be invalid. The pool keeps them;
/// a block before the epoch, or one built with `--disable-eip-8560`, still packs
/// them. A PQ block takes its leanXMSS slashings from the pool itself
/// (`gloas_proposal::body_candidates`), Izar having enabled them again.
pub(crate) fn operation_candidates(store: &Store, slot: Slot) -> Operations {
    let without_attester_slashings = store.eip_8560_applies(compute_epoch_at_slot(slot));
    let pool = store.operation_pool();
    Operations {
        proposer_slashings: pool.proposer_slashings(),
        attester_slashings: if without_attester_slashings {
            Vec::new()
        } else {
            pool.attester_slashings()
        },
        voluntary_exits: pool.voluntary_exits(),
        bls_to_execution_changes: pool.bls_to_execution_changes(),
    }
}

/// The block's consensus contents for `state`: attestations, operations and
/// the sync aggregate, each checked against `state`.
fn pack(
    store: &Store,
    sync_pool: &SharedSyncCommitteePool,
    state: &BeaconState,
    head_root: H256,
    slot: Slot,
    config: &Config,
) -> Packed {
    // The pool's lock is held only for the copy: every bucket's BLS
    // aggregation runs after the guard is dropped, so gossip inserts and API
    // reads never wait on it.
    let snapshot = store.attestation_pool().snapshot_block_candidates();
    let candidates = snapshot.aggregate();
    let attestations = pack_attestations(state, candidates);
    let operation_candidates = operation_candidates(store, slot);
    let operations = pack_operations(state, operation_candidates, config);
    // What the committee signed at the previous slot over this block's parent,
    // verified exactly as `process_sync_aggregate` will check it against the
    // state the block is built on; a candidate that fails becomes the empty
    // aggregate rather than a block the chain would refuse.
    let candidate = sync_pool
        .lock()
        .expect("sync committee pool lock poisoned")
        .sync_aggregate(slot - 1, head_root);
    let sync_aggregate = candidate.map_or_else(empty_sync_aggregate, |candidate| {
        verified_sync_aggregate(state, candidate)
    });
    Packed {
        attestations,
        operations,
        sync_aggregate,
    }
}

/// The execution client's payload checked and converted for a block: its
/// blobs bundle against the commitments, the blobs and cell proofs into their
/// containers, and its execution requests parsed. No state transition runs.
fn local_parts(mut built: BuiltPayload, slot: Slot) -> Result<LocalParts, ApiError> {
    let bundle = &built.blobs_bundle;
    let malformed = bundle.commitments.len() != bundle.blobs.len()
        || bundle.proofs.len() != bundle.blobs.len() * preset::CELLS_PER_EXT_BLOB;
    if malformed {
        warn!(
            %slot,
            commitments = bundle.commitments.len(),
            proofs = bundle.proofs.len(),
            blobs = bundle.blobs.len(),
            "The execution client's blobs bundle is malformed"
        );
        return Err(ApiError::ServiceUnavailable(
            "the execution client's blobs bundle is malformed",
        ));
    }
    // The proofs are not verified here: the payload's blob transactions fix
    // its commitments, so a bad proof has no other block to fall back to. The
    // check at publication is the gate.
    let blobs = std::mem::take(&mut built.blobs_bundle.blobs)
        .into_iter()
        .map(|blob| Blob::try_from(blob).ok())
        .collect::<Option<Vec<_>>>()
        .and_then(|blobs| Blobs::try_from(blobs).ok());
    let kzg_proofs = CellKzgProofs::try_from(std::mem::take(&mut built.blobs_bundle.proofs)).ok();
    let (Some(blobs), Some(kzg_proofs)) = (blobs, kzg_proofs) else {
        warn!(%slot, "The execution client's blobs do not fit their containers");
        return Err(ApiError::ServiceUnavailable(
            "the execution client's blobs bundle is malformed",
        ));
    };
    let execution_requests = parse_execution_requests(&built.execution_requests)
        .map_err(|_| ApiError::Internal("the execution client's request list is malformed"))?;
    Ok(LocalParts {
        built,
        blobs,
        kzg_proofs,
        execution_requests,
    })
}

/// The local block: the execution client's payload around `packed`, with
/// its blobs and cell proofs, and the payload's value.
#[allow(clippy::too_many_arguments)]
fn local_block(
    state: &BeaconState,
    parts: LocalParts,
    packed: &Packed,
    randao_reveal: BlsSignature,
    graffiti: Bytes32,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
    options: BlockProcessingOptions,
    slot: Slot,
) -> Result<(FuluBlockContents, Uint256), ApiError> {
    let LocalParts {
        built,
        blobs,
        kzg_proofs,
        execution_requests,
    } = parts;
    let inputs = |attestations, operations, sync_aggregate| BlockInputs {
        sync_aggregate,
        randao_reveal,
        graffiti,
        attestations,
        operations,
        execution_payload: built.execution_payload.clone(),
        blob_kzg_commitments: built.blobs_bundle.commitments.clone(),
        execution_requests: execution_requests.clone(),
    };
    let block = match assemble_block(
        state,
        inputs(
            packed.attestations.clone(),
            packed.operations.clone(),
            packed.sync_aggregate.clone(),
        ),
        config,
        pubkey_indices,
        options,
    ) {
        Ok(block) => block,
        // `pack` checked every attestation and operation against this state
        // and verified the sync aggregate against it, so this should not
        // happen; but a block without them still earns the proposal, and one
        // that fails to build earns nothing.
        Err(err) if packed.droppable() => {
            warn!(%slot, %err, "Block with attestations, operations or a sync aggregate failed to build; retrying without");
            assemble_block(
                state,
                inputs(Vec::new(), Operations::default(), empty_sync_aggregate()),
                config,
                pubkey_indices,
                options,
            )
            .map_err(|err| {
                warn!(%slot, %err, "The local block failed to build");
                ApiError::Internal("the block failed to build")
            })?
        }
        Err(err) => {
            warn!(%slot, %err, "The local block failed to build");
            return Err(ApiError::Internal("the block failed to build"));
        }
    };
    let contents = FuluBlockContents {
        block,
        kzg_proofs,
        blobs,
    };
    Ok((contents, built.block_value))
}

/// What to ask the builder for, if anything.
///
/// The builder is asked only when the proposer registered through this node
/// and the circuit breaker is quiet. A validator client that does not use
/// builders sends no registrations, so its validators never get here.
/// `get_block` has already refused every fork but fulu.
fn builder_request<'a>(
    store: &Store,
    builder: &'a Builder,
    state: &BeaconState,
    head_root: H256,
    proposer: ValidatorIndex,
) -> Option<BuilderRequest<'a>> {
    let BeaconState::Fulu(fulu) = state else {
        return None;
    };
    let pubkey = state.validator(proposer).ok()?.pubkey;
    let registration = builder
        .registrations
        .get(&pubkey, compute_epoch_at_slot(state.slot()))?;
    let optimistic = block_is_optimistic(store, head_root);
    let syncing = builder.sync_status.get() == SyncStatus::Syncing;
    if let Err(trip) = breaker::check(state, &builder.fallback, optimistic, syncing) {
        inc_builder_fallback(trip.label());
        info!(
            slot = state.slot(),
            reason = trip.label(),
            "The circuit breaker keeps the builder out; building locally"
        );
        return None;
    }
    Some(BuilderRequest {
        builder,
        pubkey,
        registration,
        parent_hash: fulu.latest_execution_payload_header.block_hash,
    })
}

/// How long, from when the payload and the bid are asked for, the local
/// payload may keep a validated builder bid waiting.
///
/// Without a bound the wait is the execution client's own: `getPayload` is one
/// attempt at 1 s, but `forkchoiceUpdated` is up to three attempts at
/// `ENGINE_TIMEOUT` (8 s) with backoff, so a stalled execution client would
/// hold a valid bid past the 12 s slot and the proposal would be missed.
///
/// Two seconds is a sixth of a 12 s slot, measured from the request, which is
/// the slot's start for a validator client that asks at the slot boundary:
/// late enough that a healthy execution client, which answers in well under a
/// second, is never cut off, and early enough that the block still goes out
/// with most of the slot ahead of it for attesters to see it.
const LOCAL_BUILD_DEADLINE: Duration = Duration::from_secs(2);

/// The local payload and the accepted builder bid, both asked for at once.
///
/// Once a bid has passed its checks, the local build has until
/// [`LOCAL_BUILD_DEADLINE`] after this was called; past it the build is
/// dropped and answered as failed, so the bid is served through the same
/// fallback as for any failed local build. Without a bid there is nothing to
/// fall back on, so the local build is waited for exactly as it is without a
/// builder: giving up on it then could only turn a late block into none.
async fn local_and_bid(
    local: impl Future<Output = Result<BuiltPayload, ApiError>>,
    bid: impl Future<Output = Option<BuilderBid>>,
    slot: Slot,
) -> (Result<BuiltPayload, ApiError>, Option<BuilderBid>) {
    let deadline = tokio::time::Instant::now() + LOCAL_BUILD_DEADLINE;
    tokio::pin!(local, bid);
    let bid = tokio::select! {
        built = &mut local => return (built, bid.await),
        bid = &mut bid => bid,
    };
    if bid.is_none() {
        return (local.await, None);
    }
    match tokio::time::timeout_at(deadline, local).await {
        Ok(built) => (built, bid),
        Err(_) => {
            let deadline_ms = LOCAL_BUILD_DEADLINE.as_millis() as u64;
            warn!(
                %slot,
                deadline_ms,
                "The execution client did not return a payload in time; the builder's bid stands in"
            );
            let err = ApiError::ServiceUnavailable(
                "the execution client did not return a payload in time",
            );
            (Err(err), bid)
        }
    }
}

/// The builder's bid, or `None` when it had none or failed.
async fn fetch_bid(request: &BuilderRequest<'_>, slot: Slot) -> Option<VersionedBid> {
    request
        .builder
        .client
        .get_header(slot, request.parent_hash, &request.pubkey)
        .await
        .inspect_err(|err| warn!(%slot, %err, "The builder gave no bid; building locally"))
        .ok()
        .flatten()
}

/// `bid`'s message, if the bid is acceptable. No state transition runs.
fn accepted_bid(
    state: &BeaconState,
    config: &Config,
    request: &BuilderRequest,
    bid: VersionedBid,
) -> Option<BuilderBid> {
    let slot = state.slot();
    let BeaconState::Fulu(fulu) = state else {
        return None;
    };
    let inputs = payload_inputs(state, config).ok()?;
    let context = BidContext {
        genesis_fork_version: config.genesis_fork_version,
        inputs: &inputs,
        parent_block_number: fulu.latest_execution_payload_header.block_number,
        parent_gas_limit: fulu.latest_execution_payload_header.gas_limit,
        target_gas_limit: request.registration.gas_limit,
        max_blobs: config.max_blobs_per_block(compute_epoch_at_slot(slot)),
    };
    if let Err(rejection) = bid::validate(&bid.bid, &context) {
        inc_bid_rejection(rejection.label());
        warn!(%slot, reason = rejection.label(), "Refusing the builder's bid");
        return None;
    }
    let message = bid.bid.message;
    if message.header.fee_recipient != request.registration.fee_recipient {
        // Expected, so not a refusal: the builder names itself and pays the
        // registered address with a transaction. Why `bid::validate` does not
        // check either is written where the check would go.
        debug!(%slot, "The bid's fee recipient is not the registered one");
    }
    Some(message)
}

/// The blinded block around an accepted bid, if it passes the state
/// transition.
#[allow(clippy::too_many_arguments)]
fn blinded_block(
    state: &BeaconState,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
    message: BuilderBid,
    packed: &Packed,
    randao_reveal: BlsSignature,
    graffiti: Bytes32,
    options: BlockProcessingOptions,
) -> Option<BlindedCandidate> {
    let slot = state.slot();
    let assemble = |attestations, operations, sync_aggregate| {
        assemble_blinded_block(
            state,
            BlindedBlockInputs {
                randao_reveal,
                graffiti,
                attestations,
                operations,
                execution_payload_header: message.header.clone(),
                blob_kzg_commitments: message.blob_kzg_commitments.to_vec(),
                execution_requests: message.execution_requests.clone(),
                sync_aggregate,
            },
            config,
            pubkey_indices,
            options,
        )
    };
    let assembled = match assemble(
        packed.attestations.clone(),
        packed.operations.clone(),
        packed.sync_aggregate.clone(),
    ) {
        Err(err) if packed.droppable() => {
            warn!(%slot, %err, "Blinded block with attestations, operations or a sync aggregate failed to build; retrying without");
            assemble(Vec::new(), Operations::default(), empty_sync_aggregate())
        }
        other => other,
    };
    match assembled {
        Ok(block) => Some(BlindedCandidate {
            block,
            value: message.value,
        }),
        Err(err) => {
            inc_bid_rejection("state_transition");
            warn!(%slot, %err, "The builder's bid fails the state transition");
            None
        }
    }
}

/// How long block production lets the execution client build between
/// `forkchoiceUpdated` (which starts the build) and `getPayload` (which ends
/// it), for a proposal the chain actor did not start a build for ahead of the
/// slot.
///
/// An execution client answers a `getPayload` that follows the update at once
/// with whatever it built in that instant: geth and ethrex start from an
/// empty payload and add transactions as they execute them, so without a
/// window a block carries few or none of the transactions pending
/// (lambdaclass/ethlambda#894: 0 to 3 of 16 back to back, 48 of 48 after
/// 500 ms). A proposal the
/// actor prepared waits only for what is left of it since that build
/// started, which is nothing for a build started seconds ahead.
pub(crate) const PAYLOAD_BUILD_WINDOW: Duration = Duration::from_millis(500);

/// The payload id of the build the chain actor started ahead of `slot` with
/// exactly these inputs, if it did ([`PreparedPayloads`]), once that build
/// has had [`PAYLOAD_BUILD_WINDOW`] to fill. A build started seconds ahead
/// has, and is returned at once; one restarted moments before the slot (the
/// head or an attribute changed late) is waited on for the rest of the
/// window, as a build started here would be.
pub(crate) async fn prepared_build(
    prepared: Option<&PreparedPayloads>,
    slot: Slot,
    parent_hash: H256,
    attributes: &BuildAttributes,
) -> Option<PayloadId> {
    let prepared = prepared?;
    let Some(build) = prepared.take(slot, parent_hash, attributes) else {
        info!(%slot, "No payload build was started ahead for these attributes; building now");
        return None;
    };
    tokio::time::sleep(PAYLOAD_BUILD_WINDOW.saturating_sub(build.started.elapsed())).await;
    Some(build.payload_id)
}

/// The execution client's payload for `state`'s slot, on the head.
///
/// The chain actor starts the build a third of a slot ahead, and again when
/// its inputs change ([`PreparedPayloads`]). When one of those builds has
/// exactly these attributes it is collected ([`prepared_build`]: at once, the
/// execution client having filled it since, unless it started less than
/// [`PAYLOAD_BUILD_WINDOW`] ago). Otherwise the build starts here and is
/// collected after [`PAYLOAD_BUILD_WINDOW`].
async fn build_payload(
    store: &Store,
    engine: &EngineClient,
    fee_recipients: &FeeRecipients,
    prepared: Option<&PreparedPayloads>,
    state: &BeaconState,
    head_root: H256,
    proposer: u64,
) -> Result<BuiltPayload, ApiError> {
    let config = store.config();
    let inputs = payload_inputs(state, &config)
        .map_err(|_| ApiError::Internal("computing the payload attributes failed"))?;
    let (fee_recipient, source) = fee_recipients.for_proposer(proposer);
    match source {
        FeeRecipientSource::Prepared | FeeRecipientSource::Preferences => {}
        FeeRecipientSource::Fallback => debug!(
            proposer,
            "No fee recipient prepared for the proposer; using --fallback-fee-recipient"
        ),
        FeeRecipientSource::Unknown => warn!(
            proposer,
            "No fee recipient prepared for the proposer and no --fallback-fee-recipient; using the zero address"
        ),
    }
    let forkchoice = building_forkchoice_state(store, head_root, inputs.parent_hash);
    let attributes = payload_attributes_v3(&inputs, fee_recipient, head_root);
    let slot = state.slot();
    let ahead = BuildAttributes::V3(attributes.clone());
    if let Some(payload_id) = prepared_build(prepared, slot, inputs.parent_hash, &ahead).await {
        match engine.get_payload(payload_id).await {
            Ok(built) => {
                info!(%slot, "Collected the payload build started ahead of the slot");
                return Ok(built);
            }
            Err(err) => {
                warn!(%slot, %err, "Collecting the payload build started ahead failed; building now");
            }
        }
    }
    let (status, payload_id) = engine
        .forkchoice_updated_with_attributes(&forkchoice, &attributes)
        .await
        .map_err(|err| {
            warn!(%err, "forkchoiceUpdated with payload attributes failed");
            ApiError::ServiceUnavailable("the execution client did not start building")
        })?;
    let Some(payload_id) = payload_id else {
        warn!(status = ?status.status, "The execution client declined to build a payload");
        return Err(ApiError::ServiceUnavailable(
            "the execution client declined to build a payload",
        ));
    };
    tokio::time::sleep(PAYLOAD_BUILD_WINDOW).await;
    engine.get_payload(payload_id).await.map_err(|err| {
        warn!(%err, "getPayload failed");
        ApiError::ServiceUnavailable("the execution client did not return a payload")
    })
}

/// A wei amount as the decimal string the Beacon API's value fields carry.
pub(crate) fn decimal(value: &ethlambda_types::beacon::primitives::Uint256) -> String {
    let hex = uint256(value);
    u128::from_str_radix(hex.trim_start_matches("0x"), 16)
        .map(|value| value.to_string())
        .unwrap_or_else(|_| "0".to_string())
}

#[cfg(test)]
mod tests {
    /// `CellKZGProofs` holds one proof per cell of at most
    /// `MAX_BLOB_COMMITMENTS_PER_BLOCK` blobs (consensus-specs #5911), and a
    /// list one longer does not decode.
    #[test]
    fn cell_kzg_proofs_are_bounded_by_cells_not_field_elements() {
        use libssz::SszDecode as _;

        let limit = preset::CELLS_PER_EXT_BLOB * preset::MAX_BLOB_COMMITMENTS_PER_BLOCK;
        assert_eq!(CellKzgProofs::new().max_capacity(), limit);
        let proof = [0xc0u8; 48];
        let over = proof.repeat(limit + 1);
        assert!(CellKzgProofs::from_ssz_bytes(&over).is_err());
        assert_eq!(
            CellKzgProofs::from_ssz_bytes(&over[48..]).unwrap().len(),
            limit
        );
    }

    use super::test_support::*;
    use super::*;
    use crate::test_utils::{RecordingNetwork, beacon_store_with_config};
    use axum::http::{StatusCode, header};
    use axum::{body::Body, http::Request};
    use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::primitives::ExecutionAddress;
    use http_body_util::BodyExt as _;
    use std::sync::Arc;
    use tower::ServiceExt as _;

    /// A store holding a fulu head, under a schedule that puts every slot at
    /// gloas: the head is behind the fork, as on a node running across it.
    fn gloas_scheduled_store() -> (Store, Slot) {
        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let head_slot = state.slot();
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let (store, _root) = beacon_store_with_config(state, config);
        (store, head_slot)
    }

    async fn respond(app: Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    fn produce_app(store: Store, engine: Option<EngineClient>) -> Router {
        produce_app_with_sync(store, engine, SyncStatusController::new(SyncStatus::Synced))
    }

    /// The v3 route is `gloas_proposal`'s, which builds a PQ slot's block
    /// itself and hands every other slot to [`get_block`], so the app carries
    /// that router and the handles it reads.
    fn produce_app_with_sync(
        store: Store,
        engine: Option<EngineClient>,
        sync_status: SyncStatusController,
    ) -> Router {
        routes()
            .merge(crate::beacon::gloas_proposal::routes())
            .with_state(store)
            .layer(Extension(engine))
            .layer(Extension(sync_status))
            .layer(Extension(SharedSyncCommitteePool::default()))
            .layer(Extension(
                ethlambda_state_transition::beacon::payload_attestation_pool::SharedPayloadAttestationPool::default(),
            ))
            .layer(Extension(
                ethlambda_state_transition::beacon::builder_market::SharedBuilderMarket::default(),
            ))
            .layer(Extension(crate::CustodyColumns::default()))
            .layer(Extension(FeeRecipients::default()))
            .layer(Extension(OwnVersion(Arc::new(
                ethlambda_engine::types::ClientVersionV1 {
                    code: "LA".to_string(),
                    name: "ethlambda".to_string(),
                    version: "ethlambda/test".to_string(),
                    commit: "0x3c4d7e8f".to_string(),
                },
            ))))
    }

    fn infinity_reveal() -> String {
        hex::encode(bls::G2_POINT_AT_INFINITY)
    }

    fn produce_uri(slot: Slot, reveal: &str, flag: &str) -> String {
        format!("/eth/v3/validator/blocks/{slot}?randao_reveal=0x{reveal}{flag}")
    }

    #[tokio::test]
    async fn the_infinity_reveal_is_produced_only_when_the_flag_skips_its_verification() {
        let (store, head_slot) = fulu_store();
        let slot = head_slot + 1;
        let engine = super::super::validator_client_tests::fake_execution_client(0).await;

        for flag in ["&skip_randao_verification=", "&skip_randao_verification"] {
            let app = produce_app(store.clone(), Some(engine.clone()));
            let uri = produce_uri(slot, &infinity_reveal(), flag);
            let (status, json) = respond(app, Request::get(uri).body(Body::empty()).unwrap()).await;
            assert_eq!(status, StatusCode::OK, "{flag}: {json}");
            assert_eq!(
                json["data"]["block"]["body"]["randao_reveal"],
                format!("0x{}", infinity_reveal()),
                "{flag}"
            );
        }

        // Without the flag the reveal is verified, and the infinity one fails.
        let app = produce_app(store, Some(engine));
        let uri = produce_uri(slot, &infinity_reveal(), "");
        let (status, _) = respond(app, Request::get(uri).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// `produceBlockV3`'s CPU work runs under the proposal gate and no
    /// other: with it full a production is a `503`, while with the duty gate
    /// full (a flood of duty or `liveness` requests) or `jobs` full it
    /// answers, and a malformed request is a `400` before the gate. The body
    /// is the value the `json!` body it replaced wrote: its five fields and
    /// the block contents.
    #[tokio::test]
    async fn production_is_admitted_through_the_proposal_gate() {
        use crate::beacon::admission::Gate;
        let (store, head_slot) = fulu_store();
        let slot = head_slot + 1;
        let engine = super::super::validator_client_tests::fake_execution_client(0).await;
        let full = || Gate::new("full", 1, 0, std::time::Duration::ZERO);
        let proposals_full = RpcAdmission {
            proposal_jobs: full(),
            ..RpcAdmission::default()
        };
        let duties_full = RpcAdmission {
            duty_jobs: full(),
            ..RpcAdmission::default()
        };
        let jobs_full = RpcAdmission {
            jobs: full(),
            ..RpcAdmission::default()
        };
        let _proposal = proposals_full.proposal_jobs.try_enter().unwrap();
        let _duty = duties_full.duty_jobs.try_enter().unwrap();
        let _job = jobs_full.jobs.try_enter().unwrap();
        let with = |admission: &RpcAdmission| {
            produce_app(store.clone(), Some(engine.clone())).layer(Extension(admission.clone()))
        };
        let get = |uri: String| Request::get(uri).body(Body::empty()).unwrap();
        let uri = produce_uri(slot, &infinity_reveal(), "&skip_randao_verification");

        let (status, _) = respond(with(&proposals_full), get(uri.clone())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, json) = respond(with(&duties_full), get(uri.clone())).await;
        assert_eq!(status, StatusCode::OK, "a full duty gate: {json}");
        let (status, _) = respond(
            with(&proposals_full),
            get(produce_uri(
                slot,
                &"00".repeat(96),
                "&skip_randao_verification",
            )),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, json) = respond(with(&jobs_full), get(uri)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let contents: FuluBlockContents =
            serde_json::from_value(json["data"].clone()).expect("the block contents");
        assert_eq!(
            json,
            serde_json::json!({
                "version": "fulu",
                "execution_payload_blinded": false,
                "execution_payload_value": json["execution_payload_value"],
                "consensus_block_value": "0",
                "data": contents,
            })
        );
    }

    #[tokio::test]
    async fn the_randao_skip_flag_is_refused_with_a_value_or_a_real_reveal() {
        let (store, head_slot) = fulu_store();
        let slot = head_slot + 1;
        let get = |uri: String| Request::get(uri).body(Body::empty()).unwrap();

        let (status, json) = respond(
            produce_app(store.clone(), None),
            get(produce_uri(
                slot,
                &"00".repeat(96),
                "&skip_randao_verification",
            )),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["message"],
            "randao_reveal must be the point at infinity when skip_randao_verification is set"
        );

        let (status, json) = respond(
            produce_app(store, None),
            get(produce_uri(
                slot,
                &infinity_reveal(),
                "&skip_randao_verification=true",
            )),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["message"],
            "skip_randao_verification does not take a value"
        );
    }

    #[tokio::test]
    async fn producing_a_gloas_slot_is_a_400_even_with_no_execution_client() {
        let (store, head_slot) = gloas_scheduled_store();
        let app = produce_app(store, None);
        let uri = format!(
            "/eth/v3/validator/blocks/{}?randao_reveal=0x{}",
            head_slot + 1,
            "00".repeat(96)
        );
        let (status, json) = respond(app, Request::get(uri).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["message"], "block production is served for fulu only");
    }

    #[tokio::test]
    async fn publishing_a_fulu_body_at_a_gloas_slot_is_refused_before_advancing() {
        let (store, head_slot) = gloas_scheduled_store();
        let contents = FuluSignedBlockContents {
            signed_block: SignedBeaconBlock {
                message: BeaconBlock {
                    slot: head_slot + 1,
                    proposer_index: 0,
                    parent_root: H256::ZERO,
                    state_root: H256::ZERO,
                    body: containers::electra::BeaconBlockBody::empty(),
                },
                signature: Default::default(),
            },
            kzg_proofs: Default::default(),
            blobs: Default::default(),
        };
        let network: RpcToP2PRef = Arc::new(RecordingNetwork::default());
        let app = routes().with_state(store).layer(Extension(network));
        let request = Request::post("/eth/v2/beacon/blocks")
            .header("eth-consensus-version", "fulu")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(contents.to_ssz()))
            .unwrap();
        let (status, json) = respond(app, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["message"], "blocks are accepted for fulu slots only");
    }

    /// Two slots past the wall clock: production and both publish paths
    /// refuse it before any state is advanced, and before the missing
    /// execution client or the unknown parent is noticed.
    #[tokio::test]
    async fn a_slot_that_has_not_started_is_refused_before_advancing() {
        let (store, _) = fulu_store();
        let future = crate::beacon::node::wall_slot(&store) + 2;

        let uri = produce_uri(future, &infinity_reveal(), "&skip_randao_verification");
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let (status, json) = respond(produce_app(store.clone(), None), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], "the slot has not started yet");

        let contents = FuluSignedBlockContents {
            signed_block: SignedBeaconBlock {
                message: BeaconBlock {
                    slot: future,
                    proposer_index: 0,
                    parent_root: H256::ZERO,
                    state_root: H256::ZERO,
                    body: containers::electra::BeaconBlockBody::empty(),
                },
                signature: Default::default(),
            },
            kzg_proofs: Default::default(),
            blobs: Default::default(),
        };
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let app = routes().with_state(store).layer(Extension(p2p));
        let request = Request::post("/eth/v2/beacon/blocks")
            .header("eth-consensus-version", "fulu")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(contents.to_ssz()))
            .unwrap();
        let (status, json) = respond(app, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], "the slot has not started yet");

        let (store, _) = gloas_scheduled_store();
        let future = crate::beacon::node::wall_slot(&store) + 2;
        let containers::SignedBeaconBlock::Gloas(block) =
            crate::test_utils::gloas_beacon_block(future, H256::ZERO, H256::ZERO, H256::ZERO)
        else {
            unreachable!("built as gloas")
        };
        let p2p: RpcToP2PRef = network.clone();
        let app = routes().with_state(store).layer(Extension(p2p));
        let request = Request::post("/eth/v2/beacon/blocks")
            .header("eth-consensus-version", "gloas")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(block.to_ssz()))
            .unwrap();
        let (status, json) = respond(app, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], "the slot has not started yet");
        assert!(network.blocks.lock().unwrap().is_empty());
    }

    /// A fulu body in either encoding reaches the same check and gets the same
    /// answer, here the refusal of a slot the schedule does not place at fulu.
    #[tokio::test]
    async fn fulu_block_contents_are_accepted_as_json_exactly_as_ssz() {
        let (store, _) = gloas_scheduled_store();
        let contents = FuluSignedBlockContents {
            signed_block: containers::electra::SignedBeaconBlock {
                message: containers::electra::BeaconBlock {
                    slot: 64,
                    proposer_index: 0,
                    parent_root: H256::ZERO,
                    state_root: H256::ZERO,
                    body: containers::electra::BeaconBlockBody::empty(),
                },
                signature: Default::default(),
            },
            kzg_proofs: Default::default(),
            blobs: Default::default(),
        };
        let back: FuluSignedBlockContents =
            serde_json::from_slice(&serde_json::to_vec(&contents).unwrap()).unwrap();
        assert_eq!(back, contents);

        let mut answers = Vec::new();
        for (content_type, body) in [
            (crate::SSZ_CONTENT_TYPE, contents.to_ssz()),
            ("application/json", serde_json::to_vec(&contents).unwrap()),
        ] {
            let network: RpcToP2PRef = Arc::new(RecordingNetwork::default());
            let app = routes().with_state(store.clone()).layer(Extension(network));
            let request = Request::post("/eth/v2/beacon/blocks")
                .header("eth-consensus-version", "fulu")
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(body))
                .unwrap();
            answers.push(respond(app, request).await);
        }
        assert_eq!(answers[0].0, StatusCode::BAD_REQUEST);
        assert_eq!(answers[0], answers[1]);
    }

    #[tokio::test]
    async fn a_block_content_type_other_than_json_or_ssz_is_a_415() {
        let (store, _) = gloas_scheduled_store();
        let network: RpcToP2PRef = Arc::new(RecordingNetwork::default());
        let app = routes().with_state(store).layer(Extension(network));
        let request = Request::post("/eth/v2/beacon/blocks")
            .header("eth-consensus-version", "fulu")
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from("{}"))
            .unwrap();
        let (status, _) = respond(app, request).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn a_block_over_the_default_body_limit_is_not_a_413() {
        let (store, _) = gloas_scheduled_store();
        let network: RpcToP2PRef = Arc::new(RecordingNetwork::default());
        let app = routes().with_state(store).layer(Extension(network));
        let request = Request::post("/eth/v2/beacon/blocks")
            .header("eth-consensus-version", "fulu")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(vec![0u8; 3 * 1024 * 1024]))
            .unwrap();
        let (status, _) = respond(app, request).await;
        assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn a_signed_gloas_block_is_gossiped_and_a_forged_one_is_refused() {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            config, parent_state, produce, sign_block, state_to_build_on,
        };
        let parent = parent_state();
        let state = state_to_build_on();
        let produced = produce(&state, true, Vec::new()).unwrap();
        let parent_slot = parent.slot();
        let (mut store, anchor) = beacon_store_with_config(parent.clone(), config());
        store
            .insert_state(produced.block.parent_root, parent)
            .unwrap();
        let parent_root = produced.block.parent_root;
        crate::test_utils::finalize_at(&mut store, anchor, parent_root, parent_slot);
        hold_gloas_parent(&mut store, parent_root, parent_slot);

        let signed = containers::gloas::SignedBeaconBlock {
            signature: sign_block(&state, &produced.block),
            message: produced.block.clone(),
        };
        let post = |store: Store,
                    network: Arc<RecordingNetwork>,
                    signed: &containers::gloas::SignedBeaconBlock| {
            let network: RpcToP2PRef = network;
            let app = routes().with_state(store).layer(Extension(network));
            let request = Request::post("/eth/v2/beacon/blocks")
                .header("eth-consensus-version", "gloas")
                .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
                .body(Body::from(signed.to_ssz()))
                .unwrap();
            respond(app, request)
        };

        let network = Arc::new(RecordingNetwork::default());
        let (status, _) = post(store.clone(), network.clone(), &signed).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(network.blocks.lock().unwrap().len(), 1);

        // The same block as JSON is accepted and published identically, and a
        // forged one refused.
        let post_json = |network: Arc<RecordingNetwork>,
                         signed: &containers::gloas::SignedBeaconBlock| {
            let network: RpcToP2PRef = network;
            let app = routes().with_state(store.clone()).layer(Extension(network));
            let request = Request::post("/eth/v2/beacon/blocks")
                .header("eth-consensus-version", "gloas")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(signed).unwrap()))
                .unwrap();
            respond(app, request)
        };
        let via_json = Arc::new(RecordingNetwork::default());
        let (status, _) = post_json(via_json.clone(), &signed).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            *via_json.blocks.lock().unwrap(),
            *network.blocks.lock().unwrap()
        );

        // A signature from another validator, and a block whose parent is not held.
        let rejected = Arc::new(RecordingNetwork::default());
        let mut forged = signed.clone();
        forged.signature = sign_block(&state, &{
            let mut other = produced.block.clone();
            other.proposer_index += 1;
            other
        });
        let (status, _) = post(store.clone(), rejected.clone(), &forged).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let mut orphan = signed;
        orphan.message.parent_root = H256::repeat_byte(5);
        let (status, _) = post(store, rejected.clone(), &orphan).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(rejected.blocks.lock().unwrap().is_empty());
    }

    /// `broadcast_validation` on the fulu routes, on a store anchored at a real
    /// block pair (so a valid block passes the whole state transition): a full
    /// block with a wrong post-state root goes out at `gossip` but not at
    /// `consensus`, a valid one goes out at `consensus`; a blinded block with
    /// an unknown level, or failing `consensus`, never reaches the builder,
    /// and one passing `consensus` does.
    #[tokio::test]
    async fn the_fulu_routes_run_the_consensus_checks_they_are_asked_for() {
        use crate::beacon::builder_client::mock_relay::MockRelay;
        use ethlambda_state_transition::beacon::fork_choice::get_forkchoice_store;
        use ethlambda_storage::backend::InMemoryBackend;

        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let (anchor_state, anchor_block) = crate::test_utils::fulu_anchor();
        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            anchor_state.clone(),
            anchor_block,
            &config,
        )
        .unwrap();
        let slot = anchor_state.slot() + 1;
        let containers::SignedBeaconBlock::Fulu(valid) =
            crate::test_utils::fulu_signed_block_on(&anchor_state, slot, &config)
        else {
            unreachable!("built as fulu")
        };
        let advanced = advance_to_slot(&anchor_state, slot, &config).unwrap();
        let resign = |message: BeaconBlock| {
            let domain = ethlambda_state_transition::beacon::helpers::accessors::get_domain(
                &advanced,
                ethlambda_types::beacon::constants::DOMAIN_BEACON_PROPOSER,
                None,
            );
            let root = ethlambda_types::beacon::signing::compute_signing_root(
                message.hash_tree_root(),
                domain,
            );
            SignedBeaconBlock {
                signature: ethlambda_state_transition::beacon::helpers::test_state::sign_for(
                    message.proposer_index as usize,
                    root,
                ),
                message,
            }
        };
        let mut wrong_root = valid.message.clone();
        wrong_root.state_root = H256::repeat_byte(7);
        let wrong_root = resign(wrong_root);

        let post_full = |signed: SignedBeaconBlock, level: &str| {
            let network = Arc::new(RecordingNetwork::default());
            let p2p: RpcToP2PRef = network.clone();
            let app = routes().with_state(store.clone()).layer(Extension(p2p));
            let contents = FuluSignedBlockContents {
                signed_block: signed,
                kzg_proofs: Default::default(),
                blobs: Default::default(),
            };
            let request = Request::post(format!(
                "/eth/v2/beacon/blocks?broadcast_validation={level}"
            ))
            .header("eth-consensus-version", "fulu")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(contents.to_ssz()))
            .unwrap();
            async move {
                let (status, json) = respond(app, request).await;
                (status, network.blocks.lock().unwrap().len(), json)
            }
        };
        let (status, published, json) = post_full(wrong_root.clone(), "gossip").await;
        assert_eq!((status, published), (StatusCode::ACCEPTED, 1), "{json}");
        let (status, published, json) = post_full(wrong_root.clone(), "consensus").await;
        assert_eq!((status, published), (StatusCode::BAD_REQUEST, 0), "{json}");
        let (status, published, json) = post_full(valid.clone(), "consensus").await;
        assert_eq!((status, published), (StatusCode::ACCEPTED, 1), "{json}");

        // The blinded route, over a relay that records what reaches it.
        let relay = MockRelay::start(config.genesis_fork_version).await;
        let client =
            BuilderClient::new(relay.url.clone(), Duration::from_secs(1), "ethlambda/test")
                .unwrap();
        let builder = Arc::new(Builder::new(
            client,
            NEVER_TRIP,
            SyncStatusController::new(SyncStatus::Synced),
        ));
        let blinded = |signed: &SignedBeaconBlock| SignedBlindedBeaconBlock {
            message: BlindedBeaconBlock::from(signed.message.clone()),
            signature: signed.signature,
        };
        let post_blinded = |signed: SignedBlindedBeaconBlock, level: &str| {
            let p2p: RpcToP2PRef = Arc::new(RecordingNetwork::default());
            let app = routes()
                .with_state(store.clone())
                .layer(Extension(p2p))
                .layer(Extension(builder.clone()));
            let request = Request::post(format!(
                "/eth/v2/beacon/blinded_blocks?broadcast_validation={level}"
            ))
            .header("eth-consensus-version", "fulu")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(signed.to_ssz()))
            .unwrap();
            respond(app, request)
        };
        let (status, json) = post_blinded(blinded(&valid), "full").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let (status, json) = post_blinded(blinded(&wrong_root), "consensus").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert!(
            relay.blinded_blocks().is_empty(),
            "the builder never saw them"
        );
        // Taken by the builder but not imported here (nothing feeds gossip
        // back in this test): handed on, so a 202.
        let (status, json) = post_blinded(blinded(&valid), "consensus").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(relay.blinded_blocks(), [blinded(&valid)]);

        // An `eth1_data` vote other than the state's own, which this node's
        // production never casts but `process_eth1_data` accepts, passes
        // `consensus` too: the block is judged with the body it was signed
        // with, not rebuilt as this node would have built it.
        let mut voting = valid.message.clone();
        voting.body.eth1_data = ethlambda_types::beacon::containers::Eth1Data {
            deposit_root: H256::repeat_byte(0x99),
            deposit_count: advanced.eth1_data().unwrap().deposit_count,
            block_hash: H256::repeat_byte(0x98),
        };
        assert_ne!(&voting.body.eth1_data, advanced.eth1_data().unwrap());
        let post_state_of = |message: &BeaconBlock| {
            let mut post = advanced.clone();
            let scratch = ethlambda_state_transition::beacon::stf::OwnedBlockCaches::default();
            ethlambda_state_transition::beacon::stf::block::process_block(
                &mut post,
                &containers::SignedBeaconBlock::Fulu(SignedBeaconBlock {
                    message: message.clone(),
                    signature: Default::default(),
                }),
                &config,
                &ExecutionEngine::valid(),
                scratch.caches(),
                ethlambda_state_transition::beacon::stf::block::BlockProcessingOptions::default(),
            )
            .unwrap();
            post.apply_pending_mutations();
            post
        };
        voting.state_root = post_state_of(&voting).hash_tree_root();
        let voting = resign(voting);
        let (status, json) = post_blinded(blinded(&voting), "consensus").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(relay.blinded_blocks().len(), 2);

        // Imported here within the wait (its post-state stored, as the
        // chain actor's import does once gossip brings the block back): a
        // 200.
        let mut importing = store.clone();
        importing
            .insert_state(
                valid.message.hash_tree_root(),
                post_state_of(&valid.message),
            )
            .unwrap();
        let (status, json) = post_blinded(blinded(&valid), "gossip").await;
        assert_eq!(status, StatusCode::OK, "{json}");
    }

    /// `broadcast_validation` decides what goes out, and import what the
    /// answer is: an unknown level is a 400; a block whose proposer signed a
    /// wrong post-state root passes `gossip` (and is broadcast) but not
    /// `consensus` (and is not); a block this node imports is a 200; and
    /// `consensus_and_equivocation` refuses a block whose proposer has another
    /// one for the slot.
    #[tokio::test]
    async fn broadcast_validation_decides_what_goes_out_and_import_decides_the_answer() {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            config, parent_state, post_state, produce, sign_block, state_to_build_on,
        };
        let parent = parent_state();
        let state = state_to_build_on();
        let produced = produce(&state, true, Vec::new()).unwrap();
        let parent_slot = parent.slot();
        let (mut store, anchor) = beacon_store_with_config(parent.clone(), config());
        store
            .insert_state(produced.block.parent_root, parent)
            .unwrap();
        let parent_root = produced.block.parent_root;
        crate::test_utils::finalize_at(&mut store, anchor, parent_root, parent_slot);
        hold_gloas_parent(&mut store, parent_root, parent_slot);
        let sign = |block: &containers::gloas::BeaconBlock| containers::gloas::SignedBeaconBlock {
            signature: sign_block(&state, block),
            message: block.clone(),
        };
        let post = |store: Store, signed: containers::gloas::SignedBeaconBlock, level: &str| {
            let network = Arc::new(RecordingNetwork::default());
            let p2p: RpcToP2PRef = network.clone();
            let app = routes().with_state(store).layer(Extension(p2p));
            let request = Request::post(format!(
                "/eth/v2/beacon/blocks?broadcast_validation={level}"
            ))
            .header("eth-consensus-version", "gloas")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(signed.to_ssz()))
            .unwrap();
            async move {
                let (status, json) = respond(app, request).await;
                let published = network.blocks.lock().unwrap().len();
                (status, published, json)
            }
        };
        let valid = sign(&produced.block);

        let (status, published, _) = post(store.clone(), valid.clone(), "full").await;
        assert_eq!((status, published), (StatusCode::BAD_REQUEST, 0));

        let mut wrong_root = produced.block.clone();
        wrong_root.state_root = H256::repeat_byte(7);
        let wrong_root = sign(&wrong_root);
        let (status, published, _) = post(store.clone(), wrong_root.clone(), "gossip").await;
        assert_eq!(
            (status, published),
            (StatusCode::ACCEPTED, 1),
            "gossip's checks pass it; nothing imports it"
        );
        let (status, published, json) = post(store.clone(), wrong_root, "consensus").await;
        assert_eq!((status, published), (StatusCode::BAD_REQUEST, 0), "{json}");

        let (status, published, json) = post(store.clone(), valid.clone(), "consensus").await;
        assert_eq!((status, published), (StatusCode::ACCEPTED, 1), "{json}");

        // Imported: its post-state is stored, which is what a 200 waits for.
        let root = produced.block.hash_tree_root();
        let imported = store.clone();
        let mut imported_store = imported.clone();
        imported_store
            .insert_state(root, post_state(&state, &produced.block))
            .unwrap();
        let (status, published, json) = post(imported, valid.clone(), "gossip").await;
        assert_eq!((status, published), (StatusCode::OK, 1), "{json}");

        // The proposer's other block for the slot, held by this node.
        let mut other = produced.block.clone();
        other.body.graffiti = Bytes32::repeat_byte(0x42);
        let other = containers::SignedBeaconBlock::Gloas(sign(&other));
        store
            .insert_signed_block(other.message_hash_tree_root(), other)
            .unwrap();
        let (status, published, json) =
            post(store.clone(), valid.clone(), "consensus_and_equivocation").await;
        assert_eq!((status, published), (StatusCode::BAD_REQUEST, 0), "{json}");
        let (status, published, _) = post(store, valid, "consensus").await;
        assert_eq!(
            (status, published),
            (StatusCode::OK, 1),
            "without the equivocation check it goes out"
        );
    }

    /// The gloas path claims the slot as the fulu ones do: the same block
    /// again is a retry, and a different one the proposer signed is refused.
    #[tokio::test]
    async fn a_gloas_block_claims_its_slot() {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            config, parent_state, produce, sign_block, state_to_build_on,
        };
        let parent = parent_state();
        let state = state_to_build_on();
        let produced = produce(&state, true, Vec::new()).unwrap();
        let parent_slot = parent.slot();
        let (mut store, anchor) = beacon_store_with_config(parent.clone(), config());
        store
            .insert_state(produced.block.parent_root, parent)
            .unwrap();
        let parent_root = produced.block.parent_root;
        crate::test_utils::finalize_at(&mut store, anchor, parent_root, parent_slot);
        hold_gloas_parent(&mut store, parent_root, parent_slot);
        let sign = |block: &containers::gloas::BeaconBlock| containers::gloas::SignedBeaconBlock {
            signature: sign_block(&state, block),
            message: block.clone(),
        };
        let first = sign(&produced.block);
        let mut other = produced.block.clone();
        other.body.graffiti = Bytes32::repeat_byte(0x42);
        let second = sign(&other);

        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let app = routes().with_state(store).layer(Extension(p2p));
        let post = |signed: &containers::gloas::SignedBeaconBlock| {
            let request = Request::post("/eth/v2/beacon/blocks")
                .header("eth-consensus-version", "gloas")
                .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
                .body(Body::from(signed.to_ssz()))
                .unwrap();
            respond(app.clone(), request)
        };

        assert_eq!(post(&first).await.0, StatusCode::ACCEPTED);
        assert_eq!(post(&first).await.0, StatusCode::ACCEPTED);
        let (status, json) = post(&second).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(
            json["message"],
            "this node already published a different block for the slot"
        );
        assert_eq!(network.blocks.lock().unwrap().len(), 2);
    }

    /// Stores, under `parent_root`, a gloas block at `parent_slot` standing in
    /// for the parent `parent_state()` is the post-state of: its bid commits
    /// to the payload that state's bid names (`PARENT_BLOCK_HASH`), and that
    /// payload's envelope is verified, as a node holding a parent's post-state
    /// holds the parent. Gossip judges the bid of a block built on it against
    /// it (`is_parent_node_full`).
    fn hold_gloas_parent(store: &mut Store, parent_root: H256, parent_slot: Slot) {
        hold_gloas_parent_on(store, parent_root, parent_slot, H256::ZERO);
    }

    /// [`hold_gloas_parent`], with the parent's own parent `grandparent_root`.
    fn hold_gloas_parent_on(
        store: &mut Store,
        parent_root: H256,
        parent_slot: Slot,
        grandparent_root: H256,
    ) {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            GRANDPARENT_BLOCK_HASH, PARENT_BLOCK_HASH,
        };
        let parent = crate::test_utils::gloas_beacon_block(
            parent_slot,
            grandparent_root,
            H256::repeat_byte(GRANDPARENT_BLOCK_HASH),
            H256::repeat_byte(PARENT_BLOCK_HASH),
        );
        store.insert_signed_block(parent_root, parent).unwrap();
        let mut envelope = crate::test_utils::gloas_envelope(parent_root, parent_slot);
        envelope.message.payload.block_hash = H256::repeat_byte(PARENT_BLOCK_HASH);
        store.insert_verified_payload(parent_slot, &envelope.into());
    }

    /// A gloas store with the produced block's parent finalized, the block's
    /// proposer-signed copy, and a second block the same proposer signed for
    /// the slot (another graffiti).
    fn gloas_publish_world() -> (
        Store,
        containers::gloas::SignedBeaconBlock,
        containers::gloas::SignedBeaconBlock,
    ) {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            config, parent_state, produce, sign_block, state_to_build_on,
        };
        let parent = parent_state();
        let state = state_to_build_on();
        let produced = produce(&state, true, Vec::new()).unwrap();
        let parent_slot = parent.slot();
        let (mut store, anchor) = beacon_store_with_config(parent.clone(), config());
        store
            .insert_state(produced.block.parent_root, parent)
            .unwrap();
        let parent_root = produced.block.parent_root;
        crate::test_utils::finalize_at(&mut store, anchor, parent_root, parent_slot);
        hold_gloas_parent(&mut store, parent_root, parent_slot);
        let sign = |block: &containers::gloas::BeaconBlock| containers::gloas::SignedBeaconBlock {
            signature: sign_block(&state, block),
            message: block.clone(),
        };
        let mut other = produced.block.clone();
        other.body.graffiti = Bytes32::repeat_byte(0x42);
        (store, sign(&produced.block), sign(&other))
    }

    /// What a poster of blocks answers with.
    type Posted =
        std::pin::Pin<Box<dyn std::future::Future<Output = (StatusCode, serde_json::Value)>>>;

    /// One router (so one slot guard) over `store`, gossiping into `network`,
    /// and a poster of gloas blocks at a `broadcast_validation` level.
    fn gloas_poster(
        store: Store,
        network: &Arc<RecordingNetwork>,
    ) -> impl Fn(&containers::gloas::SignedBeaconBlock, &str) -> Posted {
        let p2p: RpcToP2PRef = network.clone();
        let app = routes().with_state(store).layer(Extension(p2p));
        move |signed: &containers::gloas::SignedBeaconBlock, level: &str| {
            let request = Request::post(format!(
                "/eth/v2/beacon/blocks?broadcast_validation={level}"
            ))
            .header("eth-consensus-version", "gloas")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(signed.to_ssz()))
            .unwrap();
            Box::pin(respond(app.clone(), request))
        }
    }

    /// Gossip's rules on a published gloas block that the route has no check
    /// of its own for hold at every level: peers reject a block that breaks
    /// one and penalize the node that sent it. Each block here breaks one,
    /// though its proposer signed it, and is refused, unpublished, naming the
    /// rule. The same block on its parent's empty branch, on that parent's
    /// execution head, goes out.
    #[tokio::test]
    async fn a_gloas_block_breaking_a_gossip_rule_is_refused_unpublished_at_every_level() {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            GRANDPARENT_BLOCK_HASH, sign_block, state_to_build_on,
        };
        type Edit = Box<dyn Fn(&mut containers::gloas::BeaconBlock)>;
        let (store, valid, _) = gloas_publish_world();
        let state = state_to_build_on();
        let max_blobs = store
            .config()
            .max_blobs_per_block(compute_epoch_at_slot(valid.message.slot));
        fn bid(
            block: &mut containers::gloas::BeaconBlock,
        ) -> &mut containers::gloas::ExecutionPayloadBid {
            &mut block.body.signed_execution_payload_bid.message
        }
        let cases: [(&str, Edit); 3] = [
            (
                "too_many_blobs",
                Box::new(move |block| {
                    let commitments = max_blobs as usize + 1;
                    let commitment = ethlambda_types::beacon::primitives::KzgCommitment([5; 48]);
                    bid(block).blob_kzg_commitments = vec![commitment; commitments]
                        .try_into()
                        .expect("within the commitment list's limit");
                }),
            ),
            (
                "bid_parent_mismatch",
                Box::new(move |block| bid(block).parent_block_root = H256::repeat_byte(5)),
            ),
            (
                "bid_not_on_parent_head",
                // Neither the parent's payload, so on its empty branch, nor
                // the execution head that branch builds on.
                Box::new(move |block| bid(block).parent_block_hash = H256::repeat_byte(0x22)),
            ),
        ];
        let sign = |block: containers::gloas::BeaconBlock| containers::gloas::SignedBeaconBlock {
            signature: sign_block(&state, &block),
            message: block,
        };
        for (rule, edit) in cases {
            let mut block = valid.message.clone();
            edit(&mut block);
            let signed = sign(block);
            for level in ["gossip", "consensus", "consensus_and_equivocation"] {
                let network = Arc::new(RecordingNetwork::default());
                let (status, json) = gloas_poster(store.clone(), &network)(&signed, level).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{rule} at {level}: {json}");
                assert_eq!(
                    json["message"],
                    format!("the block fails gossip validation: reject: {rule}"),
                    "{level}"
                );
                assert!(
                    network.blocks.lock().unwrap().is_empty(),
                    "{rule} at {level}"
                );
            }
        }

        let mut on_empty_parent = valid.message.clone();
        bid(&mut on_empty_parent).parent_block_hash = H256::repeat_byte(GRANDPARENT_BLOCK_HASH);
        let network = Arc::new(RecordingNetwork::default());
        let (status, json) = gloas_poster(store, &network)(&sign(on_empty_parent), "gossip").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(network.blocks.lock().unwrap().len(), 1);
    }

    /// While EIP-8560 applies to a published block (disabled from epoch 0
    /// here), one carrying an attester slashing breaks gossip's `[REJECT]`
    /// rule: refused, unpublished, at every level. With enforcement off it
    /// goes out as gossip would let it.
    #[tokio::test]
    async fn a_gloas_block_carrying_an_attester_slashing_is_refused_unpublished_under_eip_8560() {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            sign_block, state_to_build_on,
        };
        let (mut store, valid, _) = gloas_publish_world();
        let state = state_to_build_on();
        let indexed = || containers::gloas::IndexedAttestation {
            attesting_indices: Default::default(),
            data: Default::default(),
            signature: Default::default(),
        };
        let mut block = valid.message.clone();
        block.body.attester_slashings = vec![containers::gloas::AttesterSlashing {
            attestation_1: indexed(),
            attestation_2: indexed(),
        }]
        .try_into()
        .unwrap();
        let signed = containers::gloas::SignedBeaconBlock {
            signature: sign_block(&state, &block),
            message: block,
        };
        for level in ["gossip", "consensus", "consensus_and_equivocation"] {
            let network = Arc::new(RecordingNetwork::default());
            let (status, json) = gloas_poster(store.clone(), &network)(&signed, level).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{level}: {json}");
            assert_eq!(
                json["message"],
                "the block fails gossip validation: reject: attester_slashings_disabled",
                "{level}"
            );
            assert!(network.blocks.lock().unwrap().is_empty(), "{level}");
        }

        store.set_enforce_eip_8560(false);
        let network = Arc::new(RecordingNetwork::default());
        let (status, json) = gloas_poster(store, &network)(&signed, "gossip").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(network.blocks.lock().unwrap().len(), 1);
    }

    /// A gloas block whose bid builds on its parent's payload is held back
    /// while this node has not verified that payload, which gossip would
    /// queue rather than relay: a `503`, the block unpublished, since it may
    /// pass once the payload is verified.
    #[tokio::test]
    async fn a_gloas_block_on_an_unverified_parent_payload_is_a_503_unpublished() {
        let (mut store, valid, _) = gloas_publish_world();
        assert!(store.remove_verified_payload(&valid.message.parent_root));
        let network = Arc::new(RecordingNetwork::default());
        let (status, json) = gloas_poster(store, &network)(&valid, "gossip").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
        assert_eq!(
            json["message"],
            "the parent's execution payload has not been verified yet"
        );
        assert!(network.blocks.lock().unwrap().is_empty());
    }

    /// [`gloas_publish_world`]'s block, on a store finalized at epoch 0, below
    /// its parent's slot (32): the parent descends from a block at slot 0, and
    /// the finalized checkpoint names that block when
    /// `finalized_on_the_parents_chain`, or another block at slot 0 otherwise.
    /// The parent is above the finalized slot, so the route's own finality
    /// check passes it either way; only the walk back from it tells the two
    /// stores apart.
    fn gloas_world_finalized_below_the_parent(
        finalized_on_the_parents_chain: bool,
    ) -> (Store, containers::gloas::SignedBeaconBlock) {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            config, parent_state, produce, sign_block, state_to_build_on,
        };
        let parent = parent_state();
        let state = state_to_build_on();
        let produced = produce(&state, true, Vec::new()).unwrap();
        let parent_slot = parent.slot();
        let (mut store, anchor) = beacon_store_with_config(parent.clone(), config());
        let parent_root = produced.block.parent_root;
        store.insert_state(parent_root, parent).unwrap();
        let ancestor = crate::test_utils::phase0_beacon_block(0, H256::ZERO);
        let ancestor_root = ancestor.message_hash_tree_root();
        let other = crate::test_utils::phase0_beacon_block(0, H256::repeat_byte(1));
        let other_root = other.message_hash_tree_root();
        store.insert_signed_block(ancestor_root, ancestor).unwrap();
        store.insert_signed_block(other_root, other).unwrap();
        hold_gloas_parent_on(&mut store, parent_root, parent_slot, ancestor_root);
        let finalized_root = if finalized_on_the_parents_chain {
            ancestor_root
        } else {
            other_root
        };
        crate::test_utils::finalize_at(&mut store, anchor, finalized_root, 0);
        assert_eq!(finalized_slot(&store), 0);
        let signed = containers::gloas::SignedBeaconBlock {
            signature: sign_block(&state, &produced.block),
            message: produced.block,
        };
        (store, signed)
    }

    /// Gossip's rule that the finalized checkpoint is an ancestor of the block
    /// holds at every level for a gloas block on a parent above the finalized
    /// slot, which the route's own check passes without walking back from it.
    /// On a chain that reaches the finalized slot at another block than the
    /// finalized one, a block that its proposer signed and that passes the
    /// state transition is refused, unpublished, naming the rule. The same
    /// block goes out at every level once the finalized block is on its
    /// parent's chain.
    #[tokio::test]
    async fn a_gloas_block_off_the_finalized_chain_is_refused_unpublished_at_every_level() {
        for on_the_finalized_chain in [false, true] {
            let (store, block) = gloas_world_finalized_below_the_parent(on_the_finalized_chain);
            for level in ["gossip", "consensus", "consensus_and_equivocation"] {
                let network = Arc::new(RecordingNetwork::default());
                let (status, json) = gloas_poster(store.clone(), &network)(&block, level).await;
                let published = network.blocks.lock().unwrap().len();
                if on_the_finalized_chain {
                    assert_eq!(
                        (status, published),
                        (StatusCode::ACCEPTED, 1),
                        "{level}: {json}"
                    );
                } else {
                    assert_eq!(
                        (status, published),
                        (StatusCode::BAD_REQUEST, 0),
                        "{level}: {json}"
                    );
                    assert_eq!(json["message"], NOT_A_FINALIZED_DESCENDANT, "{level}");
                }
            }
        }
    }

    /// A competing block parked before import (held for its parent or its
    /// columns, so `LiveChain` does not list it) is an equivocation at
    /// `consensus_and_equivocation` as an admitted one is; and the refusal
    /// gives the slot back, so the parked block itself can then go out.
    #[tokio::test]
    async fn a_parked_competitor_is_an_equivocation_and_the_refusal_frees_the_slot() {
        let (mut store, valid, other) = gloas_publish_world();
        let other_root = other.message.hash_tree_root();
        store
            .insert_pending_block(
                other_root,
                containers::SignedBeaconBlock::Gloas(other.clone()),
            )
            .unwrap();
        assert!(store.block_index_at_slot(other.message.slot).is_empty());
        let network = Arc::new(RecordingNetwork::default());
        let post = gloas_poster(store, &network);

        let (status, json) = post(&valid, "consensus_and_equivocation").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], "the block is an equivocation");
        assert!(network.blocks.lock().unwrap().is_empty());

        let (status, json) = post(&other, "gossip").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(
            *network.blocks.lock().unwrap(),
            vec![containers::SignedBeaconBlock::Gloas(other)]
        );
    }

    /// A gloas or heze block, subject to EIP-8560, is built without the pool's
    /// attester slashings, which stay pooled; a block before `ATTESTER_SLASHINGS_DISABLED_EPOCH`, or
    /// one built with enforcement off, packs them. The other operations are
    /// offered either way. Both proposal paths that build from the BLS pools
    /// (fulu's and the gloas and heze one) take their candidates from here; a
    /// PQ block's are in
    /// `pq_api_tests::a_submitted_pq_attester_slashing_is_published_and_packed`.
    #[test]
    fn eip_8560_keeps_pooled_attester_slashings_out_of_a_gloas_block() {
        use ethlambda_types::beacon::containers::{electra, shared};
        use ethlambda_types::beacon::operation::BeaconOperation;

        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Fulu, 0)
            .with_fork_epoch(ForkName::Gloas, 2)
            .with_fork_epoch(ForkName::Heze, 3)
            .with_attester_slashings_disabled_epoch(2);
        let state = with_signing_validators_at(ForkName::Fulu, 8);
        let (mut store, _root) = beacon_store_with_config(state, config);
        let indexed = || electra::IndexedAttestation {
            attesting_indices: vec![3u64].try_into().unwrap(),
            data: Default::default(),
            signature: Default::default(),
        };
        let slashing = electra::AttesterSlashing {
            attestation_1: indexed(),
            attestation_2: indexed(),
        };
        let exit = shared::SignedVoluntaryExit::default();
        assert!(
            store
                .operation_pool()
                .insert(BeaconOperation::AttesterSlashing(slashing.clone()))
        );
        assert!(
            store
                .operation_pool()
                .insert(BeaconOperation::VoluntaryExit(exit.clone()))
        );
        let gloas_slot = 2 * preset::slots_per_epoch();
        let heze_slot = 3 * preset::slots_per_epoch();

        for slot in [gloas_slot, heze_slot] {
            let packed = operation_candidates(&store, slot);
            assert!(packed.attester_slashings.is_empty(), "slot {slot}");
            assert_eq!(packed.voluntary_exits, vec![exit.clone()], "slot {slot}");
        }
        assert_eq!(
            store.operation_pool().attester_slashings(),
            vec![slashing.clone()],
            "still pooled"
        );

        let before_gloas = operation_candidates(&store, gloas_slot - 1);
        assert_eq!(before_gloas.attester_slashings, vec![slashing.clone()]);

        store.set_enforce_eip_8560(false);
        let off = operation_candidates(&store, gloas_slot);
        assert_eq!(off.attester_slashings, vec![slashing]);
        assert_eq!(off.voluntary_exits, vec![exit]);
    }

    /// A block the network actor did not take never went out, so it leaves
    /// the slot free: another block for it is published, and then holds it.
    #[tokio::test]
    async fn a_failed_publish_gives_the_slot_back() {
        let (store, first, second) = gloas_publish_world();
        let network = Arc::new(RecordingNetwork::default());
        let post = gloas_poster(store, &network);

        network
            .fail_blocks
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let (status, json) = post(&first, "gossip").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{json}");
        network
            .fail_blocks
            .store(false, std::sync::atomic::Ordering::Relaxed);

        let (status, json) = post(&second, "gossip").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        let (status, json) = post(&first, "gossip").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(
            json["message"],
            "this node already published a different block for the slot"
        );
        assert_eq!(
            *network.blocks.lock().unwrap(),
            vec![containers::SignedBeaconBlock::Gloas(second)]
        );
    }

    /// The blinded route the same way: a competing block parked before
    /// import refuses the blinded block at `consensus_and_equivocation`
    /// before it reaches the builder, and the refusal gives the slot back,
    /// so the parked block can then be handed to the builder.
    #[tokio::test]
    async fn a_blinded_equivocation_refusal_gives_the_slot_back() {
        use crate::beacon::builder_client::mock_relay::MockRelay;
        use ethlambda_state_transition::beacon::fork_choice::get_forkchoice_store;
        use ethlambda_storage::backend::InMemoryBackend;

        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let (anchor_state, anchor_block) = crate::test_utils::fulu_anchor();
        let mut store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            anchor_state.clone(),
            anchor_block,
            &config,
        )
        .unwrap();
        let slot = anchor_state.slot() + 1;
        let containers::SignedBeaconBlock::Fulu(valid) =
            crate::test_utils::fulu_signed_block_on(&anchor_state, slot, &config)
        else {
            unreachable!("built as fulu")
        };
        let advanced = advance_to_slot(&anchor_state, slot, &config).unwrap();
        let mut other = valid.message.clone();
        other.body.graffiti = Bytes32::repeat_byte(0x42);
        let domain = get_domain(&advanced, DOMAIN_BEACON_PROPOSER, None);
        let signing_root = compute_signing_root(other.hash_tree_root(), domain);
        let other = SignedBeaconBlock {
            signature: sign_for(other.proposer_index as usize, signing_root),
            message: other,
        };
        store
            .insert_pending_block(
                other.message.hash_tree_root(),
                containers::SignedBeaconBlock::Fulu(other.clone()),
            )
            .unwrap();

        let relay = MockRelay::start(config.genesis_fork_version).await;
        let client =
            BuilderClient::new(relay.url.clone(), Duration::from_secs(1), "ethlambda/test")
                .unwrap();
        let builder = Arc::new(Builder::new(
            client,
            NEVER_TRIP,
            SyncStatusController::new(SyncStatus::Synced),
        ));
        let p2p: RpcToP2PRef = Arc::new(RecordingNetwork::default());
        let app = routes()
            .with_state(store)
            .layer(Extension(p2p))
            .layer(Extension(builder));
        let blinded = |signed: &SignedBeaconBlock| SignedBlindedBeaconBlock {
            message: BlindedBeaconBlock::from(signed.message.clone()),
            signature: signed.signature,
        };
        let post = |signed: SignedBlindedBeaconBlock, level: &str| {
            let request = Request::post(format!(
                "/eth/v2/beacon/blinded_blocks?broadcast_validation={level}"
            ))
            .header("eth-consensus-version", "fulu")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(signed.to_ssz()))
            .unwrap();
            respond(app.clone(), request)
        };

        let (status, json) = post(blinded(&valid), "consensus_and_equivocation").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], "the block is an equivocation");
        assert!(relay.blinded_blocks().is_empty());

        let (status, json) = post(blinded(&other), "gossip").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(relay.blinded_blocks(), [blinded(&other)]);
    }

    use crate::beacon::builder_client::BuilderClient;
    use ethlambda_blockchain::SyncStatusController;
    use ethlambda_types::beacon::builder::ValidatorRegistrationV1;
    use ethlambda_types::beacon::containers::electra;
    use libssz::SszDecode as _;
    use std::time::Duration;

    impl BuilderWorld {
        /// The production wiring: the router and the builder read one sync
        /// status.
        fn app(&self, engine: Option<EngineClient>) -> Router {
            let sync_status = self.builder.sync_status.clone();
            produce_app_with_sync(self.store.clone(), engine, sync_status)
                .layer(Extension(self.builder.clone()))
        }

        fn uri(&self, query: &str) -> String {
            format!(
                "{}{query}",
                produce_uri(self.slot, &infinity_reveal(), "&skip_randao_verification")
            )
        }
    }

    /// What a `produceBlockV3` answer says about the payload it carries.
    struct Answer {
        status: StatusCode,
        blinded: Option<String>,
        value: Option<String>,
        json: serde_json::Value,
    }

    impl Answer {
        /// The answer was a 200 whose headers and body say `blinded` and
        /// `value` (wei, decimal), and the relay was asked `header_requests`
        /// times.
        fn assert(&self, world: &BuilderWorld, blinded: bool, value: &str, header_requests: usize) {
            assert_eq!(self.status, StatusCode::OK, "{}", self.json);
            assert_eq!(
                self.blinded.as_deref(),
                Some(if blinded { "true" } else { "false" }),
                "{}",
                self.json
            );
            assert_eq!(self.value.as_deref(), Some(value), "{}", self.json);
            assert_eq!(served_blinded(&self.json), blinded, "{}", self.json);
            assert_eq!(
                world.relay.header_requests().len(),
                header_requests,
                "{}",
                self.json
            );
        }
    }

    async fn produce_answer(
        world: &BuilderWorld,
        engine: Option<EngineClient>,
        accept: Option<&str>,
        query: &str,
    ) -> Answer {
        let mut request = Request::get(world.uri(query));
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        let response = world
            .app(engine)
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .map(|value| value.to_str().unwrap().to_owned())
        };
        let (status, blinded, value) = (
            response.status(),
            header("eth-execution-payload-blinded"),
            header("eth-execution-payload-value"),
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            blinded,
            value,
            json: serde_json::from_slice(&body).unwrap_or_default(),
        }
    }

    async fn produce(
        world: &BuilderWorld,
        engine_value: &'static str,
        override_builder: bool,
        query: &str,
    ) -> Answer {
        let engine = super::super::validator_client_tests::fake_execution_client_paying(
            engine_value,
            override_builder,
        )
        .await;
        produce_answer(world, Some(engine), None, query).await
    }

    fn served_blinded(json: &serde_json::Value) -> bool {
        json["execution_payload_blinded"] == serde_json::json!(true)
    }

    /// An execution client that is not there.
    fn dead_engine() -> EngineClient {
        EngineClient::new(
            "http://127.0.0.1:1".to_owned(),
            ethlambda_engine::JwtSecret::new([0x0f; 32]),
        )
        .unwrap()
    }

    /// An execution client that takes every request and never answers.
    async fn silent_engine() -> EngineClient {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/",
            post(|| async { std::future::pending::<StatusCode>().await }),
        );
        tokio::spawn(async move { axum::serve(listener, router).await });
        EngineClient::new(
            format!("http://{address}"),
            ethlambda_engine::JwtSecret::new([0x0f; 32]),
        )
        .unwrap()
    }

    /// A stalled execution client holds a valid bid back only until the
    /// local build's deadline, not for its own retry ladder (one
    /// `forkchoiceUpdated` attempt alone is `ENGINE_TIMEOUT`).
    #[tokio::test]
    async fn a_silent_execution_client_gives_way_to_a_valid_bid_at_the_deadline() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |_| {});
        let started = std::time::Instant::now();
        let answer = produce_answer(&world, Some(silent_engine().await), None, "").await;
        let elapsed = started.elapsed();
        answer.assert(&world, true, &ETH.to_string(), 1);
        assert!(elapsed >= LOCAL_BUILD_DEADLINE, "{elapsed:?}");
        assert!(
            elapsed < ethlambda_engine::client::ENGINE_TIMEOUT,
            "{elapsed:?}"
        );
    }

    /// Without a bid to fall back on, a slow local build is waited for past
    /// the deadline, as it is without a builder.
    #[tokio::test]
    async fn without_a_bid_a_slow_local_build_is_waited_for() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let delay = LOCAL_BUILD_DEADLINE + Duration::from_millis(500);
        let engine =
            super::super::validator_client_tests::fake_execution_client_slow_to_build(delay).await;
        let started = std::time::Instant::now();
        let answer = produce_answer(&world, Some(engine), None, "").await;
        answer.assert(&world, false, "42", 1);
        assert!(started.elapsed() >= delay, "{:?}", started.elapsed());
    }

    /// A local build that beats the deadline is weighed against the bid as
    /// always, however late in the window it answers.
    #[tokio::test]
    async fn a_local_build_inside_the_deadline_still_competes() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |_| {});
        let delay = LOCAL_BUILD_DEADLINE / 2;
        let engine =
            super::super::validator_client_tests::fake_execution_client_slow_to_build(delay).await;
        let answer = produce_answer(&world, Some(engine), None, "&builder_boost_factor=0").await;
        answer.assert(&world, false, "42", 1);
    }

    #[tokio::test]
    async fn a_bid_worth_more_than_the_local_payload_is_served_blinded() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |_| {});
        let answer = produce(&world, "0x2a", false, "").await;
        answer.assert(&world, true, &ETH.to_string(), 1);
        assert_eq!(
            answer.json["data"]["slot"],
            serde_json::json!(world.slot.to_string())
        );
        assert_eq!(
            answer.json["data"]["body"]["execution_payload_header"]["block_hash"],
            serde_json::json!(format!("0x{}", "bb".repeat(32)))
        );
    }

    #[tokio::test]
    async fn a_tie_keeps_the_local_payload() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |_| {});
        // 1 ETH in hex wei.
        let answer = produce(&world, "0xde0b6b3a7640000", false, "").await;
        answer.assert(&world, false, &ETH.to_string(), 1);
    }

    #[tokio::test]
    async fn a_boost_factor_of_zero_keeps_the_local_payload() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |_| {});
        let answer = produce(&world, "0x2a", false, "&builder_boost_factor=0").await;
        answer.assert(&world, false, "42", 1);
    }

    #[tokio::test]
    async fn the_maximum_boost_factor_takes_the_bid() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(1_000_000_000, |_| {});
        let query = format!("&builder_boost_factor={}", u64::MAX);
        let answer = produce(&world, "0xde0b6b3a7640000", false, &query).await;
        answer.assert(&world, true, "1000000000", 1);
    }

    #[tokio::test]
    async fn the_execution_clients_override_keeps_the_local_payload() {
        let world = builder_world(true, SyncStatus::Synced).await;
        // 10 ETH: the largest round value a u64 of wei holds.
        world.offer(10 * ETH, |_| {});
        let answer = produce(&world, "0x2a", true, "").await;
        answer.assert(&world, false, "42", 1);
    }

    #[tokio::test]
    async fn an_unregistered_proposer_never_reaches_the_builder() {
        let world = builder_world(false, SyncStatus::Synced).await;
        world.offer(ETH, |_| {});
        let answer = produce(&world, "0x2a", false, "").await;
        answer.assert(&world, false, "42", 0);
    }

    /// Refused before the head is read, so neither the execution client nor
    /// the builder is asked. The breaker's own syncing trip is covered in
    /// `breaker`.
    #[tokio::test]
    async fn a_syncing_node_answers_503_and_asks_no_builder() {
        let world = builder_world(true, SyncStatus::Syncing).await;
        world.offer(ETH, |_| {});
        let answer = produce(&world, "0x2a", false, "").await;
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            answer.json
        );
        assert_eq!(answer.json["message"], "the node is syncing");
        assert!(world.relay.header_requests().is_empty());
    }

    #[tokio::test]
    async fn a_bid_on_the_wrong_parent_is_dropped() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |bid| {
            bid.header.parent_hash = ExecutionBlockHash::repeat_byte(9)
        });
        let answer = produce(&world, "0x2a", false, "").await;
        answer.assert(&world, false, "42", 1);
    }

    #[tokio::test]
    async fn a_bid_on_the_wrong_block_number_is_dropped() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |bid| bid.header.block_number += 5);
        let answer = produce(&world, "0x2a", false, "").await;
        answer.assert(&world, false, "42", 1);
    }

    #[tokio::test]
    async fn without_a_local_payload_the_bid_is_served() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |_| {});
        let answer = produce_answer(&world, Some(dead_engine()), None, "").await;
        answer.assert(&world, true, &ETH.to_string(), 1);
    }

    #[tokio::test]
    async fn a_bid_paying_nothing_stands_in_for_a_failed_local_payload() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(0, |_| {});
        let answer = produce_answer(&world, Some(dead_engine()), None, "").await;
        answer.assert(&world, true, "0", 1);
    }

    #[tokio::test]
    async fn a_bid_paying_nothing_never_beats_a_local_payload() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(0, |_| {});
        let query = format!("&builder_boost_factor={}", u64::MAX);
        let answer = produce(&world, "0x0", false, &query).await;
        answer.assert(&world, false, "0", 1);
    }

    #[tokio::test]
    async fn without_a_bid_or_a_local_payload_there_is_no_block() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let answer = produce_answer(&world, Some(dead_engine()), None, "").await;
        // The local error: the execution client did not start building.
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            answer.json
        );
        assert_eq!(world.relay.header_requests().len(), 1);
    }

    #[tokio::test]
    async fn a_bid_whose_block_fails_to_build_falls_back_to_a_local_block_that_fails_too() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |_| {});
        let engine =
            super::super::validator_client_tests::fake_execution_client_paying("0x2a", false).await;
        // The infinity reveal without the skip flag fails the randao check in
        // both blocks' state transitions.
        let uri = produce_uri(world.slot, &infinity_reveal(), "");
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let (status, json) = respond(world.app(Some(engine)), request).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{json}");
        assert_eq!(json["message"], "the block failed to build");
        assert_eq!(world.relay.header_requests().len(), 1);
    }

    #[tokio::test]
    async fn an_unreachable_builder_leaves_the_local_payload() {
        let mut world = builder_world(true, SyncStatus::Synced).await;
        // The same registered proposer, with a builder nothing listens at.
        let client = BuilderClient::new(
            "http://127.0.0.1:1".to_owned(),
            Duration::from_secs(1),
            "ethlambda/test",
        )
        .unwrap();
        let dead = Arc::new(Builder::new(
            client,
            NEVER_TRIP,
            SyncStatusController::new(SyncStatus::Synced),
        ));
        let proposer = get_beacon_proposer_index(&world.state).unwrap();
        let registration = ValidatorRegistrationV1 {
            fee_recipient: ExecutionAddress::repeat_byte(0x11),
            gas_limit: TARGET_GAS_LIMIT,
            timestamp: 1,
            pubkey: world.state.validator(proposer).unwrap().pubkey,
        };
        dead.registrations
            .record([&registration], compute_epoch_at_slot(world.slot));
        world.builder = dead;
        let answer = produce(&world, "0x2a", false, "").await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.json);
        assert_eq!(answer.blinded.as_deref(), Some("false"), "{}", answer.json);
        assert_eq!(answer.value.as_deref(), Some("42"), "{}", answer.json);
    }

    #[tokio::test]
    async fn a_blinded_block_is_served_in_ssz_with_its_headers() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.offer(ETH, |_| {});
        let engine =
            super::super::validator_client_tests::fake_execution_client_paying("0x2a", false).await;
        let request = Request::get(world.uri(""))
            .header("accept", "application/octet-stream")
            .body(Body::empty())
            .unwrap();
        let response = world.app(Some(engine)).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["eth-execution-payload-blinded"], "true");
        assert_eq!(
            response.headers()["eth-execution-payload-value"],
            ETH.to_string().as_str()
        );
        assert_eq!(world.relay.header_requests().len(), 1);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let block = BlindedBeaconBlock::from_ssz_bytes(&body).unwrap();
        assert_eq!(block.slot, world.slot);
    }

    use ethlambda_state_transition::beacon::helpers::accessors::get_domain;
    use ethlambda_state_transition::beacon::helpers::misc::compute_signing_root;
    use ethlambda_state_transition::beacon::helpers::test_state::sign_for;
    use ethlambda_types::beacon::builder::SignedBlindedBeaconBlock;
    use ethlambda_types::beacon::constants::DOMAIN_BEACON_PROPOSER;
    use ethlambda_types::beacon::primitives::Root;

    /// A blinded block for `world`'s slot on its head, signed by the slot's
    /// proposer (or by `signer`, to forge it), with `graffiti` to make
    /// distinct blocks. Its payload carries the slot's timestamp, which
    /// gossip's rules check.
    fn signed_blinded(
        world: &BuilderWorld,
        graffiti: u8,
        signer: Option<usize>,
    ) -> SignedBlindedBeaconBlock {
        let (head_root, _) = super::super::validator::head(&world.store).unwrap();
        let proposer = get_beacon_proposer_index(&world.state).unwrap();
        let mut body = electra::BeaconBlockBody::empty();
        body.graffiti = Bytes32::repeat_byte(graffiti);
        body.execution_payload.timestamp =
            ethlambda_state_transition::beacon::stf::bellatrix::compute_timestamp_at_slot(
                &world.state,
                world.slot,
                &world.store.config(),
            );
        let block = electra::BeaconBlock {
            slot: world.slot,
            proposer_index: proposer,
            parent_root: head_root,
            state_root: Root::ZERO,
            body,
        };
        let message = BlindedBeaconBlock::from(block);
        let domain = get_domain(&world.state, DOMAIN_BEACON_PROPOSER, None);
        let root = compute_signing_root(message.hash_tree_root(), domain);
        let signature = sign_for(signer.unwrap_or(proposer as usize), root);
        SignedBlindedBeaconBlock { message, signature }
    }

    async fn post_blinded(
        app: Router,
        block: &SignedBlindedBeaconBlock,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::post("/eth/v2/beacon/blinded_blocks")
            .header("content-type", "application/octet-stream")
            .header("eth-consensus-version", "fulu")
            .body(Body::from(block.to_ssz()))
            .unwrap();
        respond(app, request).await
    }

    fn publish_app(world: &BuilderWorld) -> Router {
        let network: RpcToP2PRef = Arc::new(RecordingNetwork::default());
        routes()
            .with_state(world.store.clone())
            .layer(Extension(network))
            .layer(Extension(world.builder.clone()))
    }

    #[tokio::test]
    async fn a_signed_blinded_block_goes_to_the_builder() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let block = signed_blinded(&world, 1, None);
        // Taken by the builder; nothing brings it back over gossip here, so
        // it is handed on but not imported: a 202.
        let (status, json) = post_blinded(publish_app(&world), &block).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(world.relay.blinded_blocks(), [block]);
    }

    #[tokio::test]
    async fn a_forged_blinded_block_never_reaches_the_builder() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let proposer = get_beacon_proposer_index(&world.state).unwrap() as usize;
        let forged = signed_blinded(&world, 1, Some(proposer + 1));
        let (status, _) = post_blinded(publish_app(&world), &forged).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(world.relay.blinded_blocks().is_empty());
    }

    #[tokio::test]
    async fn a_second_different_block_for_the_slot_is_refused() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let app = publish_app(&world);
        let first = signed_blinded(&world, 1, None);
        let second = signed_blinded(&world, 2, None);
        assert_eq!(
            post_blinded(app.clone(), &first).await.0,
            StatusCode::ACCEPTED
        );
        assert_eq!(
            post_blinded(app.clone(), &first).await.0,
            StatusCode::ACCEPTED
        );
        let (status, json) = post_blinded(app, &second).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(world.relay.blinded_blocks(), [first.clone(), first]);
    }

    #[tokio::test]
    async fn the_builders_answer_decides_the_status() {
        for (answer, expected) in [
            (StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            let world = builder_world(true, SyncStatus::Synced).await;
            world.relay.answer_submissions_with(answer);
            let block = signed_blinded(&world, 1, None);
            let (status, json) = post_blinded(publish_app(&world), &block).await;
            assert_eq!(status, expected, "{answer}: {json}");
        }
    }

    #[tokio::test]
    async fn without_a_builder_a_blinded_block_is_a_server_error() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let network: RpcToP2PRef = Arc::new(RecordingNetwork::default());
        let app = routes()
            .with_state(world.store.clone())
            .layer(Extension(network));
        let block = signed_blinded(&world, 1, None);
        let (status, _) = post_blinded(app, &block).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn a_claim_survives_a_failed_submission() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world
            .relay
            .answer_submissions_with(StatusCode::INTERNAL_SERVER_ERROR);
        let app = publish_app(&world);
        let first = signed_blinded(&world, 1, None);
        let second = signed_blinded(&world, 2, None);
        assert_eq!(
            post_blinded(app.clone(), &first).await.0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        // The slot stays claimed, so a different block is refused outright.
        assert_eq!(
            post_blinded(app.clone(), &second).await.0,
            StatusCode::BAD_REQUEST
        );
        // The same block is a retry, and goes to the builder again.
        assert_eq!(
            post_blinded(app, &first).await.0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(world.relay.blinded_blocks(), [first.clone(), first]);
    }

    /// A full block for `world`'s slot from the local path, signed by its
    /// proposer.
    async fn signed_full_block(world: &BuilderWorld) -> FuluSignedBlockContents {
        let answer = produce(world, "0x2a", false, "").await;
        answer.assert(world, false, "42", 1);
        let mut contents: FuluBlockContents =
            serde_json::from_value(answer.json["data"].clone()).unwrap();
        // The test store keys its head by a root that is not its header's, so
        // the block names the stored key as its parent, as `signed_blinded` does.
        let (head_root, _) = super::super::validator::head(&world.store).unwrap();
        contents.block.parent_root = head_root;
        let proposer = get_beacon_proposer_index(&world.state).unwrap();
        let domain = get_domain(&world.state, DOMAIN_BEACON_PROPOSER, None);
        let signing_root = compute_signing_root(contents.block.hash_tree_root(), domain);
        FuluSignedBlockContents {
            signed_block: electra::SignedBeaconBlock {
                message: contents.block,
                signature: sign_for(proposer as usize, signing_root),
            },
            kzg_proofs: contents.kzg_proofs,
            blobs: contents.blobs,
        }
    }

    /// Both publish routes over one guard, gossiping into `network`.
    fn publish_app_into(world: &BuilderWorld, network: &Arc<RecordingNetwork>) -> Router {
        let p2p: RpcToP2PRef = network.clone();
        routes()
            .with_state(world.store.clone())
            .layer(Extension(p2p))
            .layer(Extension(world.builder.clone()))
    }

    async fn post_full(
        app: Router,
        signed: &FuluSignedBlockContents,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::post("/eth/v2/beacon/blocks")
            .header("content-type", "application/octet-stream")
            .header("eth-consensus-version", "fulu")
            .body(Body::from(signed.to_ssz()))
            .unwrap();
        respond(app, request).await
    }

    const TAKEN: &str = "this node already published a different block for the slot";

    const NOT_AFTER_FINALIZED: &str = "the block is not after the finalized slot";
    const NOT_FROM_FINALIZED: &str =
        "the block's parent does not descend from the finalized checkpoint";
    /// Gossip's `[REJECT]` for a block whose chain does not pass through the
    /// finalized checkpoint, as the publish routes name it.
    const NOT_A_FINALIZED_DESCENDANT: &str =
        "the block fails gossip validation: reject: finalized_not_ancestor";

    /// A copy of the head state held under a made-up root. The test stores
    /// finalize their head at its own slot, so this is a parent at the
    /// finalized slot that is not the finalized block: one the finalized
    /// checkpoint cannot be an ancestor of.
    fn hold_parent_beside_finality(store: &mut Store) -> H256 {
        let (head_root, head_state) = super::super::validator::head(store).unwrap();
        assert_eq!(store.beacon_finalized_checkpoint().root, head_root);
        assert_eq!(head_state.slot(), finalized_slot(store));
        let root = H256::repeat_byte(7);
        store.insert_state(root, (*head_state).clone()).unwrap();
        root
    }

    /// An unsigned fulu block with no blobs.
    fn fulu_contents(
        slot: Slot,
        parent_root: H256,
        proposer_index: ValidatorIndex,
    ) -> FuluSignedBlockContents {
        FuluSignedBlockContents {
            signed_block: SignedBeaconBlock {
                message: BeaconBlock {
                    slot,
                    proposer_index,
                    parent_root,
                    state_root: H256::ZERO,
                    body: containers::electra::BeaconBlockBody::empty(),
                },
                signature: Default::default(),
            },
            kzg_proofs: Default::default(),
            blobs: Default::default(),
        }
    }

    /// A block at the finalized slot, and one after it on a parent the
    /// finalized checkpoint is not an ancestor of, are refused before the
    /// parent's state is advanced, so before the signature is looked at.
    #[tokio::test]
    async fn a_fulu_block_behind_finality_is_refused_before_advancing() {
        let (mut store, head_slot) = fulu_store();
        let (head_root, _) = super::super::validator::head(&store).unwrap();
        let stale = hold_parent_beside_finality(&mut store);
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let app = routes().with_state(store).layer(Extension(p2p));
        for (slot, parent_root, message) in [
            (head_slot, head_root, NOT_AFTER_FINALIZED),
            (head_slot + 1, stale, NOT_FROM_FINALIZED),
        ] {
            let contents = fulu_contents(slot, parent_root, 0);
            let (status, json) = post_full(app.clone(), &contents).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
            assert_eq!(json["message"], message);
        }
        assert!(network.blocks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_gloas_block_behind_finality_is_refused_before_advancing() {
        let (mut store, head_slot) = gloas_scheduled_store();
        let (head_root, _) = super::super::validator::head(&store).unwrap();
        let stale = hold_parent_beside_finality(&mut store);
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let app = routes().with_state(store).layer(Extension(p2p));
        for (slot, parent_root, message) in [
            (head_slot, head_root, NOT_AFTER_FINALIZED),
            (head_slot + 1, stale, NOT_FROM_FINALIZED),
        ] {
            let containers::SignedBeaconBlock::Gloas(block) =
                crate::test_utils::gloas_beacon_block(slot, parent_root, H256::ZERO, H256::ZERO)
            else {
                unreachable!("built as gloas")
            };
            let request = Request::post("/eth/v2/beacon/blocks")
                .header("eth-consensus-version", "gloas")
                .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
                .body(Body::from(block.to_ssz()))
                .unwrap();
            let (status, json) = respond(app.clone(), request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
            assert_eq!(json["message"], message);
        }
        assert!(network.blocks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_blinded_block_behind_finality_never_reaches_the_builder() {
        let mut world = builder_world(true, SyncStatus::Synced).await;
        let stale = hold_parent_beside_finality(&mut world.store);
        let mut at_finalized = signed_blinded(&world, 1, None);
        at_finalized.message.slot = world.slot - 1;
        let mut on_stale = signed_blinded(&world, 1, None);
        on_stale.message.parent_root = stale;
        for (block, message) in [
            (at_finalized, NOT_AFTER_FINALIZED),
            (on_stale, NOT_FROM_FINALIZED),
        ] {
            let (status, json) = post_blinded(publish_app(&world), &block).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
            assert_eq!(json["message"], message);
        }
        assert!(world.relay.blinded_blocks().is_empty());
    }

    /// The finalized block sits below its epoch's first slot when that slot
    /// was empty. A block on it descends from the finalized checkpoint, so it
    /// passes both finality checks and is judged on its signature.
    #[tokio::test]
    async fn a_block_on_a_finalized_block_below_its_epoch_start_passes_the_finality_checks() {
        use ethlambda_storage::ForkCheckpoints;
        use ethlambda_types::checkpoint::Checkpoint;

        let (mut store, head_slot) = fulu_store();
        let (head_root, head_state) = super::super::validator::head(&store).unwrap();
        let next_epoch_start = head_slot + preset::slots_per_epoch();
        let finalized = Checkpoint {
            root: head_root,
            slot: next_epoch_start,
        };
        let checkpoints = ForkCheckpoints::new(head_root, None, Some(finalized));
        store.update_checkpoints(checkpoints).unwrap();
        assert_eq!(finalized_slot(&store), next_epoch_start);

        let slot = next_epoch_start + 1;
        let state = advance_to_slot(&head_state, slot, &store.config()).unwrap();
        let proposer = get_beacon_proposer_index(&state).unwrap();
        let network: RpcToP2PRef = Arc::new(RecordingNetwork::default());
        let app = routes().with_state(store).layer(Extension(network));
        let contents = fulu_contents(slot, head_root, proposer);
        let (status, json) = post_full(app, &contents).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], "invalid block signature");
    }

    /// A block published at an epoch's first slot is checked on the
    /// epoch-start state the checkpoint-state cache holds for its parent,
    /// rather than on a second epoch transition; with none held, on its parent
    /// advanced there, which is then not cached.
    #[test]
    fn a_published_block_resumes_from_its_parents_cached_epoch_start_state() {
        let (store, head_slot) = fulu_store();
        let (parent_root, parent_state) = super::super::validator::head(&store).unwrap();
        let config = store.config();
        let epoch = compute_epoch_at_slot(head_slot) + 1;
        let slot = compute_start_slot_at_epoch(epoch);
        let key = CacheKey::CheckpointState {
            epoch,
            root: parent_root,
        };

        let advanced =
            advance_published_parent(&store, parent_root, &parent_state, slot, &config).unwrap();
        let expected = advance_to_slot(&parent_state, slot, &config).unwrap();
        assert_eq!(advanced.hash_tree_root(), expected.hash_tree_root());
        assert!(store.cached_state(key).is_none(), "a miss caches nothing");

        // An entry this test can tell apart from a fresh advance.
        let mut epoch_start = advanced.clone();
        *epoch_start.balance_mut(0).unwrap() += 1;
        epoch_start.apply_pending_mutations();
        store.cache_state(key, Arc::new(epoch_start));
        let resumed =
            advance_published_parent(&store, parent_root, &parent_state, slot, &config).unwrap();
        assert_eq!(
            resumed.balance(0).unwrap(),
            advanced.balance(0).unwrap() + 1
        );
    }

    /// A fulu store anchored at a real block pair (slot 32), holding a real
    /// block imported on the anchor at slot 65, and finalized at epoch 2
    /// (checkpoint slot 64, empty): on the anchor when
    /// `finalized_on_the_parents_chain`, so the finalized block sits below the
    /// checkpoint's slot; otherwise on a block at slot 40 on another branch off
    /// the anchor. With a block at slot 66 on the imported one, signed by its
    /// proposer, that passes the whole state transition. The parent is above
    /// the finalized slot, so the route's own finality check passes it either
    /// way; only the walk back from it tells the two stores apart.
    fn fulu_chain_finalized_below_the_parent(
        finalized_on_the_parents_chain: bool,
    ) -> (Store, SignedBeaconBlock) {
        use ethlambda_state_transition::beacon::fork_choice::{
            DataAvailability, PayloadValidity, get_forkchoice_store, on_block,
        };
        use ethlambda_storage::backend::InMemoryBackend;

        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let (anchor_state, anchor_block) = crate::test_utils::fulu_anchor();
        let anchor_root = anchor_block.message_hash_tree_root();
        let mut store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            anchor_state.clone(),
            anchor_block,
            &config,
        )
        .unwrap();
        let checkpoint_slot = anchor_state.slot() + preset::slots_per_epoch();
        let parent_slot = checkpoint_slot + 1;
        let parent = crate::test_utils::fulu_signed_block_on(&anchor_state, parent_slot, &config);
        let parent_root = parent.message_hash_tree_root();
        let clock = store.config();
        store
            .set_time_ms(clock.genesis_time_ms() + parent_slot * clock.slot_duration_ms)
            .unwrap();
        let committees = store.committee_cache();
        on_block(
            &mut store,
            parent,
            &config,
            &DataAvailability::NotRequired,
            &PayloadValidity::NotRequired,
            &committees,
        )
        .unwrap();
        let finalized_root = if finalized_on_the_parents_chain {
            anchor_root
        } else {
            let other_slot = anchor_state.slot() + 8;
            let other = crate::test_utils::fulu_signed_block_on(&anchor_state, other_slot, &config);
            let other_root = other.message_hash_tree_root();
            store.insert_signed_block(other_root, other).unwrap();
            other_root
        };
        crate::test_utils::finalize_at(&mut store, parent_root, finalized_root, checkpoint_slot);
        assert_eq!(finalized_slot(&store), checkpoint_slot);
        let parent_state = store.get_state(&parent_root).unwrap().unwrap();
        let containers::SignedBeaconBlock::Fulu(block) =
            crate::test_utils::fulu_signed_block_on(&parent_state, parent_slot + 1, &config)
        else {
            unreachable!("built as fulu")
        };
        (store, block)
    }

    /// Gossip's rule that the finalized checkpoint is an ancestor of the block
    /// holds at every level for a fulu block on a parent above the finalized
    /// slot, which the route's own check passes without walking back from it.
    /// On a branch that left the finalized chain below the finalized block, a
    /// block that its proposer signed and that passes the whole state
    /// transition is refused, unpublished, naming the rule. The same block goes
    /// out at every level once the finalized block is on its parent's chain,
    /// here below the checkpoint's empty slot.
    #[tokio::test]
    async fn a_fulu_block_off_the_finalized_chain_is_refused_unpublished_at_every_level() {
        for on_the_finalized_chain in [false, true] {
            let (store, block) = fulu_chain_finalized_below_the_parent(on_the_finalized_chain);
            let contents = FuluSignedBlockContents {
                signed_block: block,
                kzg_proofs: Default::default(),
                blobs: Default::default(),
            };
            for level in ["gossip", "consensus", "consensus_and_equivocation"] {
                let network = Arc::new(RecordingNetwork::default());
                let p2p: RpcToP2PRef = network.clone();
                let app = routes().with_state(store.clone()).layer(Extension(p2p));
                let request = Request::post(format!(
                    "/eth/v2/beacon/blocks?broadcast_validation={level}"
                ))
                .header("eth-consensus-version", "fulu")
                .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
                .body(Body::from(contents.to_ssz()))
                .unwrap();
                let (status, json) = respond(app, request).await;
                let published = network.blocks.lock().unwrap().len();
                if on_the_finalized_chain {
                    assert_eq!(
                        (status, published),
                        (StatusCode::ACCEPTED, 1),
                        "{level}: {json}"
                    );
                } else {
                    assert_eq!(
                        (status, published),
                        (StatusCode::BAD_REQUEST, 0),
                        "{level}: {json}"
                    );
                    assert_eq!(json["message"], NOT_A_FINALIZED_DESCENDANT, "{level}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_block_published_in_full_blocks_a_different_blinded_one() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let signed = signed_full_block(&world).await;
        let network = Arc::new(RecordingNetwork::default());
        let app = publish_app_into(&world, &network);

        let (status, json) = post_full(app.clone(), &signed).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(network.blocks.lock().unwrap().len(), 1);

        let blinded = signed_blinded(&world, 1, None);
        let (status, json) = post_blinded(app, &blinded).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], TAKEN);
        assert!(world.relay.blinded_blocks().is_empty());
    }

    /// `signed` with `edit` applied to its block, signed again by the slot's
    /// proposer as [`signed_full_block`] signs it.
    fn resigned_full_block(
        world: &BuilderWorld,
        mut signed: FuluSignedBlockContents,
        edit: impl FnOnce(&mut BeaconBlock),
    ) -> FuluSignedBlockContents {
        edit(&mut signed.signed_block.message);
        let proposer = get_beacon_proposer_index(&world.state).unwrap();
        let domain = get_domain(&world.state, DOMAIN_BEACON_PROPOSER, None);
        let signing_root =
            compute_signing_root(signed.signed_block.message.hash_tree_root(), domain);
        signed.signed_block.signature = sign_for(proposer as usize, signing_root);
        signed
    }

    /// Gossip's rule that a fulu block's payload carries its slot's
    /// timestamp holds at the default level: a block breaking it, though its
    /// proposer signed it, is refused, unpublished, naming the rule. Only the
    /// state transition at `consensus` caught it before, and peers reject it
    /// at gossip.
    #[tokio::test]
    async fn a_fulu_block_off_its_slots_timestamp_is_refused_unpublished() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let signed = resigned_full_block(&world, signed_full_block(&world).await, |block| {
            block.body.execution_payload.timestamp += 1
        });
        let network = Arc::new(RecordingNetwork::default());
        let (status, json) = post_full(publish_app_into(&world, &network), &signed).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(
            json["message"],
            "the block fails gossip validation: reject: payload_timestamp"
        );
        assert!(network.blocks.lock().unwrap().is_empty());
    }

    /// A fulu block with more blob commitments than its epoch allows is
    /// refused by gossip's rule, named, before its blobs are looked at: with
    /// blobs and cell proofs to match, it would otherwise have gone out.
    #[tokio::test]
    async fn a_fulu_block_over_its_epochs_blob_limit_is_refused_by_the_gossip_rule() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let max_blobs = world
            .store
            .config()
            .max_blobs_per_block(compute_epoch_at_slot(world.slot));
        let signed = resigned_full_block(&world, signed_full_block(&world).await, |block| {
            let commitment = ethlambda_types::beacon::primitives::KzgCommitment([5; 48]);
            block.body.blob_kzg_commitments =
                vec![commitment; max_blobs as usize + 1].try_into().unwrap();
        });
        let network = Arc::new(RecordingNetwork::default());
        let (status, json) = post_full(publish_app_into(&world, &network), &signed).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(
            json["message"],
            "the block fails gossip validation: reject: too_many_blobs"
        );
        assert!(network.blocks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_blinded_block_handed_to_the_builder_blocks_a_different_full_one() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let signed = signed_full_block(&world).await;
        let network = Arc::new(RecordingNetwork::default());
        let app = publish_app_into(&world, &network);

        let blinded = signed_blinded(&world, 1, None);
        let (status, json) = post_blinded(app.clone(), &blinded).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(world.relay.blinded_blocks(), [blinded]);

        let (status, json) = post_full(app, &signed).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], TAKEN);
        assert!(network.blocks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refused_blinded_block_leaves_the_slot_unclaimed() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let app = publish_app(&world);
        let proposer = get_beacon_proposer_index(&world.state).unwrap() as usize;
        let forged = signed_blinded(&world, 1, Some(proposer + 1));
        assert_eq!(
            post_blinded(app.clone(), &forged).await.0,
            StatusCode::BAD_REQUEST
        );

        let genuine = signed_blinded(&world, 2, None);
        let (status, json) = post_blinded(app, &genuine).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(world.relay.blinded_blocks(), [genuine]);
    }

    /// Two different blocks for the slot in flight at once: the claim is
    /// checked and taken under one lock, so exactly one reaches the builder.
    #[tokio::test]
    async fn of_two_different_blocks_posted_at_once_one_is_taken() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let app = publish_app(&world);
        let first = signed_blinded(&world, 1, None);
        let second = signed_blinded(&world, 2, None);

        let ((first_status, _), (second_status, _)) = tokio::join!(
            post_blinded(app.clone(), &first),
            post_blinded(app, &second)
        );

        let mut statuses = [first_status, second_status];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::ACCEPTED, StatusCode::BAD_REQUEST]);
        let taken = if first_status == StatusCode::ACCEPTED {
            first
        } else {
            second
        };
        assert_eq!(world.relay.blinded_blocks(), [taken]);
    }

    #[tokio::test]
    async fn a_blinded_block_for_a_slot_that_has_not_started_is_refused() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let mut block = signed_blinded(&world, 1, None);
        block.message.slot = crate::beacon::node::wall_slot(&world.store) + 2;
        let (status, json) = post_blinded(publish_app(&world), &block).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], "the slot has not started yet");
        assert!(world.relay.blinded_blocks().is_empty());
    }

    /// A 200 is success for V1 but not for `submitBlindedBlockV2`: a 500, with
    /// a message saying the builder may have taken the block anyway.
    #[tokio::test]
    async fn a_builder_answering_200_instead_of_202_is_a_server_error_of_its_own() {
        let world = builder_world(true, SyncStatus::Synced).await;
        world.relay.answer_submissions_with(StatusCode::OK);
        let block = signed_blinded(&world, 1, None);
        let (status, json) = post_blinded(publish_app(&world), &block).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{json}");
        assert_eq!(json["message"], blinded_blocks::NOT_202);
        assert_eq!(world.relay.blinded_blocks(), [block]);
    }

    /// The blinded route takes the publish limit, not axum's 2 MiB default.
    #[tokio::test]
    async fn a_blinded_block_over_the_default_body_limit_is_not_a_413() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let request = Request::post("/eth/v2/beacon/blinded_blocks")
            .header("content-type", "application/octet-stream")
            .header("eth-consensus-version", "fulu")
            .body(Body::from(vec![0u8; 3 * 1024 * 1024]))
            .unwrap();
        let (status, _) = respond(publish_app(&world), request).await;
        assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn an_oversized_blinded_block_is_a_413() {
        let world = builder_world(true, SyncStatus::Synced).await;
        let request = Request::post("/eth/v2/beacon/blinded_blocks")
            .header("content-type", "application/octet-stream")
            .header("eth-consensus-version", "fulu")
            .body(Body::from(vec![
                0u8;
                super::super::MAX_PUBLISH_BODY_BYTES + 1
            ]))
            .unwrap();
        let (status, _) = respond(publish_app(&world), request).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }
}

/// The builder world the proposal tests build on: a fulu head, a mock relay and
/// a `Builder` pointing at it. Shared with the validator client's end-to-end
/// tests, which drive the same routes through a real socket.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::beacon::builder_client::BuilderClient;
    use crate::beacon::builder_client::mock_relay::MockRelay;
    use crate::beacon::builder_flow::breaker::FallbackThresholds;
    use crate::test_utils::beacon_store_with_config;
    use ethlambda_blockchain::SyncStatusController;
    use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
    use ethlambda_types::beacon::builder::ValidatorRegistrationV1;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::capella;
    use ethlambda_types::beacon::containers::deneb::{ExecutionPayloadHeader, KzgCommitments};
    use ethlambda_types::beacon::containers::electra;
    use ethlambda_types::beacon::primitives::ExecutionAddress;
    use std::time::Duration;

    /// A fulu head with its proposer lookahead and sync committee filled in,
    /// which a block built on it needs, under a schedule that puts every slot
    /// at fulu.
    pub(crate) fn fulu_store() -> (Store, Slot) {
        use ethlambda_state_transition::beacon::helpers::{
            altair::get_next_sync_committee, fulu::initialize_proposer_lookahead,
        };
        let mut state = with_signing_validators_at(ForkName::Fulu, 64);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let sync_committee = get_next_sync_committee(&state).unwrap();
        let BeaconState::Fulu(inner) = &mut state else {
            unreachable!("built as fulu")
        };
        inner.proposer_lookahead = lookahead.try_into().unwrap();
        inner.current_sync_committee = sync_committee.clone();
        inner.next_sync_committee = sync_committee;
        let head_slot = state.slot();
        let (store, _root) =
            beacon_store_with_config(state, Config::mainnet().with_fork_epoch(ForkName::Fulu, 0));
        (store, head_slot)
    }

    pub(crate) const ETH: u64 = 1_000_000_000_000_000_000;
    /// The registered gas limit the test proposer asks for.
    pub(crate) const TARGET_GAS_LIMIT: u64 = 60_000_000;

    /// Thresholds that never trip, so a test state's history does not decide
    /// whether the builder is asked.
    pub(crate) const NEVER_TRIP: FallbackThresholds = FallbackThresholds {
        skips: u64::MAX,
        skips_per_epoch: u64::MAX,
        epochs_since_finalization: u64::MAX,
    };

    /// A builder world for the next slot on `fulu_store()`: a mock relay, a
    /// `Builder` pointing at it with the proposer registered, and the
    /// advanced proposal state.
    pub(crate) struct BuilderWorld {
        pub(crate) store: Store,
        pub(crate) slot: Slot,
        pub(crate) state: BeaconState,
        pub(crate) relay: MockRelay,
        pub(crate) builder: Arc<Builder>,
    }

    pub(crate) async fn builder_world(registered: bool, sync: SyncStatus) -> BuilderWorld {
        let (store, head_slot) = fulu_store();
        let slot = head_slot + 1;
        let config = store.config();
        let (_, head_state) = super::super::validator::head(&store).unwrap();
        let state = advance_to_slot(&head_state, slot, &config).unwrap();
        let proposer = get_beacon_proposer_index(&state).unwrap();
        let pubkey = state.validator(proposer).unwrap().pubkey;
        let relay = MockRelay::start(config.genesis_fork_version).await;
        let client =
            BuilderClient::new(relay.url.clone(), Duration::from_secs(1), "ethlambda/test")
                .unwrap();
        let builder = Arc::new(Builder::new(
            client,
            NEVER_TRIP,
            SyncStatusController::new(sync),
        ));
        if registered {
            let registration = ValidatorRegistrationV1 {
                fee_recipient: ExecutionAddress::repeat_byte(0x11),
                gas_limit: TARGET_GAS_LIMIT,
                timestamp: 1,
                pubkey,
            };
            builder
                .registrations
                .record([&registration], compute_epoch_at_slot(slot));
        }
        BuilderWorld {
            store,
            slot,
            state,
            relay,
            builder,
        }
    }

    impl BuilderWorld {
        /// A bid of `value` wei that passes every check for this slot, with
        /// `edit` applied before the relay signs it.
        pub(crate) fn offer(&self, value: u64, edit: impl FnOnce(&mut BuilderBid)) {
            let config = self.store.config();
            let inputs = payload_inputs(&self.state, &config).unwrap();
            let BeaconState::Fulu(fulu) = &self.state else {
                unreachable!("built as fulu")
            };
            let parent_gas_limit = fulu.latest_execution_payload_header.gas_limit;
            let step = (parent_gas_limit / 1024).saturating_sub(1);
            let withdrawals: capella::Withdrawals = inputs.withdrawals.clone().try_into().unwrap();
            let mut header =
                ExecutionPayloadHeader::from(&electra::BeaconBlockBody::empty().execution_payload);
            header.parent_hash = inputs.parent_hash;
            header.prev_randao = inputs.prev_randao;
            header.timestamp = inputs.timestamp;
            header.block_number = fulu.latest_execution_payload_header.block_number + 1;
            header.withdrawals_root = withdrawals.hash_tree_root();
            header.gas_limit = TARGET_GAS_LIMIT.clamp(
                parent_gas_limit - step,
                parent_gas_limit.saturating_add(step),
            );
            header.block_hash = ExecutionBlockHash::repeat_byte(0xbb);
            let mut message = BuilderBid {
                header,
                blob_kzg_commitments: KzgCommitments::default(),
                execution_requests: ExecutionRequests::default(),
                value: Uint256::from(value),
                pubkey: self.relay.pubkey(),
            };
            edit(&mut message);
            let bid = self.relay.sign_bid(message);
            self.relay.offer(VersionedBid {
                fork: ForkName::Fulu,
                bid,
            });
        }
    }
}
