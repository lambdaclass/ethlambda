//! PQ block production for ethlambda's own validator client.
//!
//! `POST /eth/v1/validator/pq_blocks/{slot}` takes the proposer's VRF proof
//! for the slot (its RANDAO reveal) and answers the unsigned block and the
//! unsigned envelope revealing its self-built payload, as SSZ
//! `pq::BlockContents`. The Beacon API has no PQ production endpoint yet;
//! Lighthouse's PQ branch has an equivalent of its own. The proposer signs
//! both at their own leaves and publishes them through the usual block and
//! envelope endpoints.
//!
//! The build is gloas's self-build (`gloas_proposal`) with PQ's shapes: the
//! parent's requests are PQ's, the bid carries the empty `XMSSSignature()`,
//! and the block carries no sync aggregate or payload attestations. No
//! builder bids are considered. The graffiti gets both clients' version codes
//! appended, as every other block this node builds does.
//!
//! The attestations come from the pool of validated network aggregates, and
//! their proofs are merged into the block's one `proof`. The chain actor does
//! that ahead of the slot, alongside the payload build, for the slots this
//! node's proposers hold, and production collects it when it was for the head
//! it builds on (`ethlambda_blockchain::pq_attestation_packing`); otherwise
//! it merges here while the execution client builds the payload. A merge is a
//! leanVM proof, in process, and costs from under a second to seconds when
//! there is more than one child, so it is bounded by a deadline three quarters
//! of the way to the slot's attestation deadline (Lighthouse's PQ branch uses
//! the same one). A merge that misses it or fails is dropped for the most
//! valuable single-committee attestation alone, whose proof needs no merging;
//! a block `process_stark` refuses is built again without attestations, so the
//! block goes out rather than not at all.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::post,
};
use ethlambda_blockchain::{
    PreparedPayloads, PreparedPqAttestations, SyncStatusController,
    metrics::SyncStatus,
    payload_attributes::{PqProposal, ProposalError, prepare_pq_proposal},
    pq_attestation_packing::{PermitWait, merge_budget, pack_attestations},
};
use ethlambda_engine::{EngineClient, types::ClientVersionV1};
use ethlambda_state_transition::beacon::{
    builder_market::SharedPqBuilderMarket,
    helpers::pq::is_valid_vrf_proof,
    pq_block_production::{
        PqBlockInputs, PqProduced, PqSlashings, assemble_pq_block, pack_pq_slashings,
        parse_pq_execution_requests,
    },
};
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    config::Config,
    containers::{BeaconState, pq},
    fork::ForkName,
    primitives::{Bytes32, Bytes40, HashTreeRoot as _, KzgProof, Root, Slot},
    signing::compute_epoch_at_slot,
};
use libssz::SszEncode as _;
use serde::Deserialize;
use tracing::{info, warn};

use crate::CustodyColumns as NodeCustodyColumns;
use crate::beacon::{
    ApiError,
    gloas_proposal::build_payload,
    graffiti::{self, OwnVersion},
    proposal::refuse_future_slot,
    validator::{FeeRecipients, head},
};
use crate::shared::content::{ssz_response, with_consensus_version};

pub(crate) fn routes() -> Router<Store> {
    Router::new().route(
        "/eth/v1/validator/pq_blocks/{slot}",
        post(post_produce_pq_block),
    )
}

/// The blobs and cell proofs of the PQ payloads this node built, by
/// `(slot, block root)`, for the current and previous slot.
///
/// This endpoint hands the validator client the block and the unsigned
/// envelope only, and the client publishes the signed envelope through
/// `publishExecutionPayloadEnvelope` without blobs, so that endpoint builds
/// the envelope's data columns from what is kept here (gloas's
/// `Eth-Blob-Data-Included: false` path, which reads `produceBlockV4`'s own
/// cache). Shared through an extension both routers carry.
#[derive(Debug, Clone, Default)]
pub(crate) struct PqBlobs(Arc<Mutex<BTreeMap<(Slot, Root), PqPayloadBlobs>>>);

/// One PQ payload's blobs and their cell proofs, as the execution client
/// returned them.
#[derive(Debug, Clone, Default)]
pub(crate) struct PqPayloadBlobs {
    pub(crate) blobs: Vec<Vec<u8>>,
    pub(crate) cell_proofs: Vec<KzgProof>,
}

impl PqBlobs {
    fn insert(&self, slot: Slot, block_root: Root, blobs: PqPayloadBlobs) {
        let mut entries = self.0.lock().expect("PQ blob cache lock poisoned");
        entries.insert((slot, block_root), blobs);
        let keep_from = slot.saturating_sub(1);
        entries.retain(|(held, _), _| *held >= keep_from);
    }

    pub(crate) fn get(&self, slot: Slot, block_root: Root) -> Option<PqPayloadBlobs> {
        self.0
            .lock()
            .expect("PQ blob cache lock poisoned")
            .get(&(slot, block_root))
            .cloned()
    }
}

#[derive(Debug, Deserialize)]
struct ProducePqBlock {
    /// The proposer's VRF proof for the slot: the secret, then its leaf's
    /// branch, each `Bytes40`.
    randao_reveal: Vec<Bytes40>,
    #[serde(default)]
    graffiti: Option<Bytes32>,
}

#[expect(clippy::too_many_arguments)]
async fn post_produce_pq_block(
    Path(slot): Path<String>,
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
    Extension(fee_recipients): Extension<FeeRecipients>,
    Extension(custody): Extension<NodeCustodyColumns>,
    Extension(OwnVersion(own_version)): Extension<OwnVersion>,
    Extension(sync_status): Extension<SyncStatusController>,
    Extension(pq_market): Extension<SharedPqBuilderMarket>,
    blob_cache: Option<Extension<PqBlobs>>,
    ahead: Option<Extension<PreparedPayloads>>,
    ahead_attestations: Option<Extension<PreparedPqAttestations>>,
    Json(request): Json<ProducePqBlock>,
) -> Response {
    let Ok(slot) = slot.parse::<Slot>() else {
        return ApiError::BadRequest("invalid slot").into_response();
    };
    let config = store.config();
    if config.fork_at_epoch(compute_epoch_at_slot(slot)) != ForkName::Pq {
        return ApiError::BadRequest("this endpoint serves PQ slots only").into_response();
    }
    if let Err(err) = refuse_future_slot(&config, slot) {
        return err.into_response();
    }
    let Ok(randao_reveal) = pq::VrfProof::try_from(request.randao_reveal) else {
        return ApiError::BadRequest("randao_reveal is VRF_TREE_DEPTH + 1 roots").into_response();
    };
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    let Some(engine) = engine else {
        return ApiError::ServiceUnavailable(
            "no execution client configured to build a payload with",
        )
        .into_response();
    };
    // Set once the request is known to be the slot's proposer's (its
    // randao_reveal verified): only then does its failure end the duty.
    let mut proposer_request = false;
    match produce(
        &store,
        &engine,
        &fee_recipients,
        &pq_market,
        &custody,
        ahead.as_ref().map(|Extension(ahead)| ahead),
        ahead_attestations.as_ref().map(|Extension(ahead)| ahead),
        &own_version,
        slot,
        randao_reveal,
        request.graffiti.unwrap_or(Bytes32::ZERO),
        &mut proposer_request,
    )
    .await
    {
        Ok((contents, blobs)) => {
            if !blobs.blobs.is_empty() {
                // Without the cache the envelope cannot carry its columns, so
                // a block committing to blobs must not go out.
                let Some(Extension(cache)) = blob_cache else {
                    if proposer_request {
                        production_failed(slot);
                    }
                    return ApiError::Internal("no blob cache to publish the payload's blobs from")
                        .into_response();
                };
                cache.insert(slot, contents.block.hash_tree_root(), blobs);
            }
            with_consensus_version(ssz_response(contents.to_ssz()), ForkName::Pq)
        }
        Err(err) => {
            if proposer_request {
                production_failed(slot);
            }
            err.into_response()
        }
    }
}

/// A production request for `slot`, verified as its proposer's, failed: this
/// node's part in the slot's proposal duty ends here, since ethlambda's
/// validator client asks a node for the slot's block once.
fn production_failed(slot: Slot) {
    if !ethlambda_telemetry::pq_events::is_enabled() {
        return;
    }
    ethlambda_telemetry::pq_events::duty::complete(
        &ethlambda_telemetry::pq_events::duty::proposal_key(slot),
        "failed",
        "other",
    );
}

#[expect(clippy::too_many_arguments)]
async fn produce(
    store: &Store,
    engine: &EngineClient,
    fee_recipients: &FeeRecipients,
    pq_market: &SharedPqBuilderMarket,
    custody: &NodeCustodyColumns,
    ahead: Option<&PreparedPayloads>,
    ahead_attestations: Option<&PreparedPqAttestations>,
    own_version: &ClientVersionV1,
    slot: Slot,
    randao_reveal: pq::VrfProof,
    graffiti: Bytes32,
    proposer_request: &mut bool,
) -> Result<(pq::BlockContents, PqPayloadBlobs), ApiError> {
    let config = store.config();
    let (head_root, head_state) = head(store)?;
    // The same preparation the chain actor starts the payload build ahead of
    // the slot with, so the two ask for the same attributes.
    let PqProposal {
        state,
        inputs,
        proposer,
        build_on_full,
        parent_requests,
    } = prepare_pq_proposal(store, pq_market, head_root, &head_state, slot).map_err(
        |err| match err {
            ProposalError::NotAfterHead => ApiError::BadRequest("slot is not after the head block"),
            ProposalError::ParentEnvelopeMissing => ApiError::ServiceUnavailable(
                "the parent's payload envelope is not held to build on",
            ),
            ProposalError::Internal(message) => ApiError::Internal(message),
        },
    )?;
    if !is_valid_vrf_proof(&state, proposer, slot, &randao_reveal).unwrap_or(false) {
        return Err(ApiError::BadRequest("invalid randao_reveal"));
    }
    *proposer_request = true;
    if ethlambda_telemetry::pq_events::is_enabled() {
        let proposal_ns = u128::from(config.genesis_time)
            .saturating_mul(1_000_000_000)
            .saturating_add(
                u128::from(slot).saturating_mul(u128::from(config.slot_duration_ms) * 1_000_000),
            );
        let _ = ethlambda_telemetry::pq_events::duty::schedule(
            ethlambda_telemetry::pq_events::duty::proposal_key(slot),
            serde_json::json!({
                "kind": "proposal",
                "slot": slot,
                "scheduled_publish_unix_ns": proposal_ns.to_string(),
            }),
            Some(proposer),
        );
    }
    // The recipient the chain actor's ahead-of-slot build for this proposer
    // asked for, so the build started then is the one collected.
    let fee_recipient = fee_recipients.for_proposer(proposer).0;
    // The execution client's version, for the graffiti, is asked alongside
    // the build, as gloas's production does.
    let (built, (attestations, proof, selection), el_version) = tokio::join!(
        build_payload(
            store,
            engine,
            fee_recipient,
            custody,
            head_root,
            &inputs,
            ahead
        ),
        attestations_for_block(store, &state, &config, head_root, ahead_attestations),
        graffiti::execution_client_version(engine, own_version),
    );
    let graffiti = graffiti::with_client_versions(graffiti, el_version.as_ref(), own_version);
    let built = built?;
    let bundle = &built.blobs_bundle;
    if bundle.commitments.len() != bundle.blobs.len()
        || bundle.proofs.len()
            != bundle.blobs.len() * ethlambda_types::beacon::preset::CELLS_PER_EXT_BLOB
    {
        warn!(%slot, "The execution client's blobs bundle is inconsistent");
        return Err(ApiError::ServiceUnavailable(
            "the execution client returned an inconsistent blobs bundle",
        ));
    }
    // Kept for the envelope endpoint, which builds the data columns from
    // them (see [`PqBlobs`]).
    let blobs = PqPayloadBlobs {
        blobs: built.blobs_bundle.blobs.clone(),
        cell_proofs: built.blobs_bundle.proofs.clone(),
    };
    let execution_requests = parse_pq_execution_requests(&built.execution_requests)
        .map_err(|_| ApiError::Internal("the execution client's request list is malformed"))?;
    // Packing the slashings and assembling the block verify proofs (each
    // packed attester slashing's two, once to choose it and once in
    // `process_block`, and the merged attestation proof), so both run off
    // the async threads.
    let assembly = {
        let store = store.clone();
        let execution_payload = built.execution_payload;
        let blob_kzg_commitments = built.blobs_bundle.commitments;
        tokio::task::spawn_blocking(move || {
            let slashings = slashings_for_block(&store, &state, &config);
            let inputs = PqBlockInputs {
                randao_reveal,
                graffiti,
                slashings,
                attestations,
                proof,
                parent_execution_requests: parent_requests,
                execution_payload,
                blob_kzg_commitments,
                execution_requests,
            };
            assemble_with_fallbacks(&state, inputs, &config)
        })
        .await
    };
    let (produced, as_selected) = match assembly {
        Ok(Ok(assembled)) => assembled,
        Ok(Err(err)) => {
            warn!(%slot, %err, "The PQ block failed to build");
            return Err(ApiError::Internal("the block failed to build"));
        }
        Err(err) => {
            warn!(%slot, %err, "The PQ block's assembly did not complete");
            return Err(ApiError::Internal("the block failed to build"));
        }
    };
    if as_selected {
        // The block carries what was selected.
        record_proposal_selection(slot, selection);
    } else {
        // The block carries none of the selection.
        record_proposal_selection(slot, proposal_selection(head_root, &[], &[]));
    }
    let attestations = produced.block.body.attestations.len();
    let proposer_slashings = produced.block.body.proposer_slashings.len();
    let attester_slashings = produced.block.body.attester_slashings.len();
    let graffiti = graffiti::display(&produced.block.body.graffiti);
    info!(
        %slot,
        proposer,
        build_on_full,
        attestations,
        proposer_slashings,
        attester_slashings,
        %graffiti,
        "Produced a PQ block"
    );
    let contents = pq::BlockContents {
        block: produced.block,
        execution_payload_envelope: produced.envelope,
    };
    Ok((contents, blobs))
}

/// The pooled slashings a PQ block at `state`'s slot carries
/// ([`pack_pq_slashings`]), or none once the slot's merge budget has run out
/// (`merge_budget`: three quarters of the attestation deadline). A packed
/// attester slashing has both its proofs verified twice on the way into the
/// block, and a block already that late must not be later for it: the
/// slashings stay pooled for the next proposal.
fn slashings_for_block(store: &Store, state: &BeaconState, config: &Config) -> PqSlashings {
    let slot = state.slot();
    let candidates = {
        let pool = store.operation_pool();
        PqSlashings {
            proposer_slashings: pool.pq_proposer_slashings(),
            attester_slashings: pool.pq_attester_slashings(),
        }
    };
    if candidates == PqSlashings::default() {
        return candidates;
    }
    if merge_budget(config, slot).is_none() {
        warn!(%slot, "The PQ block is late; leaving the pooled slashings for a later one");
        return PqSlashings::default();
    }
    pack_pq_slashings(state, candidates, config)
}

/// [`assemble_pq_block`], and whether the block carries the attestations
/// that were selected for it.
///
/// `process_block` runs `process_stark` on the merged proof: one that does
/// not prove the packed attestations fails there, and the block is built
/// again without them. Should that fail too, it is built without its
/// slashings as well: they were checked on the state before the block's own
/// processing, so the block is the first place one can still fail.
fn assemble_with_fallbacks(
    state: &BeaconState,
    inputs: PqBlockInputs,
    config: &Config,
) -> Result<(PqProduced, bool), ethlambda_state_transition::beacon::Error> {
    let slot = state.slot();
    let without_attestations = (!inputs.attestations.is_empty()).then(|| PqBlockInputs {
        attestations: Vec::new(),
        proof: Vec::new(),
        ..inputs.clone()
    });
    let without_slashings = (inputs.slashings != PqSlashings::default()).then(|| PqBlockInputs {
        attestations: Vec::new(),
        proof: Vec::new(),
        slashings: PqSlashings::default(),
        ..inputs.clone()
    });
    let mut last = match assemble_pq_block(state, inputs, config, Default::default()) {
        Ok(produced) => return Ok((produced, true)),
        Err(err) => err,
    };
    for (fallback, without) in [
        (without_attestations, "its attestations"),
        (without_slashings, "its attestations and slashings"),
    ] {
        let Some(fallback) = fallback else {
            continue;
        };
        warn!(%slot, err = %last, "The PQ block failed to build; building it without {without}");
        match assemble_pq_block(state, fallback, config, Default::default()) {
            Ok(produced) => return Ok((produced, false)),
            Err(err) => last = err,
        }
    }
    Err(last)
}

/// The attestations a PQ block at `state`'s slot packs and the merged proof
/// of their aggregates: the ones the chain actor packed ahead of the slot for
/// this head when it did, and otherwise packed now
/// (`ethlambda_blockchain::pq_attestation_packing`).
async fn attestations_for_block(
    store: &Store,
    state: &BeaconState,
    config: &Config,
    head_root: Root,
    prepared: Option<&PreparedPqAttestations>,
) -> (Vec<pq::Attestation>, Vec<u8>, Option<serde_json::Value>) {
    let slot = state.slot();
    if let Some(prepared) = prepared {
        // The whole merge budget: a packing under way for this slot and head
        // computes what production would, and holds the one merge permit
        // production would need, so production could not do better by
        // giving up on it early. One that ends partial or stale still leaves
        // production whatever time is left, with the permit free.
        let budget = merge_budget(config, slot).unwrap_or_default();
        if let Some(packed) = prepared.take(store, slot, head_root, budget).await {
            info!(
                %slot,
                attestations = packed.attestations.len(),
                proof_bytes = packed.proof.len(),
                "Collected the PQ attestations packed ahead of the slot"
            );
            let selection = proposal_selection(head_root, &packed.attestations, &packed.proof);
            return (packed.attestations, packed.proof, selection);
        }
    }
    let packed = pack_attestations(store, state, config, PermitWait::TryOnce).await;
    // Installed for this proposal: its merge's record closes now.
    packed.installed();
    let selection = proposal_selection(head_root, &packed.attestations, &packed.proof);
    (packed.attestations, packed.proof, selection)
}

/// Record on the proposal duty what its block actually carries: called once
/// assembly settled whether the selection went in.
fn record_proposal_selection(slot: Slot, selection: Option<serde_json::Value>) {
    if let Some(selection) = selection {
        ethlambda_telemetry::pq_events::duty::details(
            &ethlambda_telemetry::pq_events::duty::proposal_key(slot),
            selection,
        );
    }
}

/// The proposal duty's selection details for `attestations` and their
/// `proof`, read at the selection. `None` with measurement events off.
fn proposal_selection(
    parent_root: Root,
    attestations: &[pq::Attestation],
    proof: &[u8],
) -> Option<serde_json::Value> {
    let selection_time = ethlambda_telemetry::pq_events::point()?;
    let mut selected_ops = Vec::new();
    let mut reused_msgs = Vec::new();
    if !proof.is_empty() {
        if let Some(op) = ethlambda_telemetry::pq_events::duty::result(proof) {
            selected_ops.push(op);
        } else if let Some(msg) = ethlambda_telemetry::pq_events::duty::message(proof) {
            reused_msgs.push(msg);
        }
    }
    let mut by_slot = std::collections::BTreeMap::<u64, usize>::new();
    for att in attestations {
        let len = att.aggregation_bits.len();
        let signers = (0..len)
            .filter(|&i| att.aggregation_bits.get(i).unwrap_or(false))
            .count();
        *by_slot.entry(att.data.slot).or_default() += signers;
    }
    let claims_by_slot: Vec<_> = by_slot
        .into_iter()
        .map(|(s, claims)| serde_json::json!({ "slot": s, "claims": claims }))
        .collect();
    Some(serde_json::json!({
        "selection_time": selection_time,
        "parent_root": format!("0x{}", hex::encode(parent_root.0)),
        "selected_operations": selected_ops,
        "reused_messages": reused_msgs,
        "attestation_records": attestations.len(),
        "claims_by_slot": claims_by_slot,
    }))
}
