//! Gloas block production and payload envelope publication.
//!
//! `POST /eth/v4/validator/blocks/{slot}` (`produceBlockV4`) builds a
//! self-built block with this node's own execution client and hands the
//! validator client the block, and, with `include_payload`, the unsigned
//! envelope that reveals its payload plus the blobs and cell proofs. The three
//! pieces come back separately because a gloas proposer signs the block and
//! the envelope on their own: the block goes out first through
//! `POST /eth/v2/beacon/blocks` (see `proposal.rs`), the envelope after it
//! through `POST /eth/v1/beacon/execution_payload_envelopes`, which also
//! publishes the data columns of the blobs (a builder's duty in gloas, which a
//! self-building proposer therefore takes on).
//!
//! `GET /eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}`
//! serves the envelope back for a validator client that asked for the block
//! with `include_payload=false`.
//!
//! The node always builds a local payload when it has an execution client, and
//! may instead build on a bid it saw over p2p (`bid_selection` decides, from the
//! request's `BuilderConfig`). A bid-won block comes back bare: the builder
//! reveals the payload, so nothing is cached here and this node never signs or
//! publishes an envelope for it. The `builders` entries of the config (bid
//! requests to a builder's URL) are decoded and not consulted.
//!
//! A self-built payload's fee recipient and gas target come from the signed
//! proposer preferences for the slot when this node holds them.
//!
//! What `produceBlockV4` builds is kept in a small cache, keyed by slot and
//! block root and holding the current and the previous slot only, so the
//! envelope and the blobs can be served and published without the caller
//! sending them back (`Eth-Blob-Data-Included: false`). The cache is bounded
//! by entries and by bytes as well ([`MAX_CACHED_PAYLOADS`],
//! [`MAX_CACHED_PAYLOAD_BYTES`]), since a caller can ask for any number of
//! productions within one slot. Within the two live slots nothing is evicted
//! to make room: a production that would exceed a bound is answered `503`
//! instead, so a flood of requests cannot drop a real proposer's payload
//! before its envelope is fetched or published. Entries are shared rather
//! than copied when read.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::{
    BuildAttributes, EventBus, FeeRecipients, PreparedPayloads, SyncStatusController,
    metrics::SyncStatus,
    payload_attributes::{
        FeeRecipientSource, GloasProposal, ProposalError, building_forkchoice_state,
        gloas_fee_recipient, payload_attributes_v4, prepare_gloas_proposal,
    },
};
use ethlambda_engine::{
    CustodyColumns, EngineClient, building::BuiltGloasPayload, types::ClientVersionV1,
};
use ethlambda_network_api::{GossipEvent, RpcToP2PRef};
use ethlambda_state_transition::beacon::{
    block_production::{
        Operations, empty_sync_aggregate, pack_operations, verified_sync_aggregate,
    },
    bls,
    builder_market::SharedBuilderMarket,
    fork_choice::{
        gloas_verify_data_column_sidecar, gloas_verify_data_column_sidecar_kzg_proofs,
        is_proposer_equivocation,
    },
    gloas_block_production::{
        GloasBidBlockInputs, GloasBlockInputs, GloasPayloadInputs, GloasProduced,
        assemble_gloas_block, assemble_gloas_block_on_bid, bid_is_includable,
        gloas_data_column_sidecars, pack_gloas_attestations, pack_payload_attestations,
        parse_gloas_execution_requests,
    },
    helpers::{accessors::get_domain, misc::compute_signing_root},
    payload_attestation_pool::SharedPayloadAttestationPool,
    stf::{
        ExecutionEngine,
        block::{BlockProcessingOptions, RandaoVerification},
        gloas::{
            apply_parent_execution_payload, verify_execution_payload_envelope,
            verify_execution_payload_envelope_signature,
        },
    },
    sync_committee_pool::SharedSyncCommitteePool,
};
use ethlambda_storage::{ActiveBalanceCache, PubkeyIndexCache, Store};
use ethlambda_types::{
    beacon::{
        config::Config,
        constants,
        containers::{
            self, BeaconState, DataColumnSidecar,
            altair::SyncAggregate,
            deneb::Blob,
            gloas::{
                BeaconBlock, ExecutionPayloadEnvelope, ExecutionRequests,
                SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
                SignedProposerPreferences,
            },
        },
        fork::ForkName,
        primitives::{BlsSignature, Bytes32, ExecutionAddress, HashTreeRoot as _, KzgProof, Slot},
        signing::compute_epoch_at_slot,
    },
    primitives::H256,
};
use libssz::SszEncode as _;
use libssz_derive::{SszDecode, SszEncode};
use serde::Deserialize;
use tracing::{debug, info, warn};

use crate::beacon::{
    ApiError, BodyEncoding,
    bid_selection::{LocalCandidate, PayloadChoice, bid_total_gwei, choose_payload, wei_u128},
    builder_config::{BuilderConfig, decode_builder_config, usable_entries},
    emit_accepted,
    graffiti::{self, OwnVersion},
    proposal::{
        Blobs, CellKzgProofs, PAYLOAD_BUILD_WINDOW, decimal, prepared_build, randao_verification,
        refuse_future_slot, require_gloas_slot,
    },
    ptc::require_gloas_or_absent,
    validator::head,
};
use crate::shared::content::{Encoding, ssz_response, with_consensus_version};
// The node's custody set as the Beacon API's handles carry it, renamed so it
// cannot be confused with the engine's bitfield of the same name.
use crate::CustodyColumns as NodeCustodyColumns;

/// How long `publishExecutionPayloadEnvelope` waits for a block this node has
/// not imported yet.
///
/// A validator client publishes the envelope right after `publishBlockV2`
/// returns, and that returns once the block is handed to the network actor, not
/// once the chain actor has imported it, so the envelope routinely arrives
/// first.
const BLOCK_WAIT: Duration = Duration::from_secs(4);
const BLOCK_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The most productions [`PayloadCache`] holds at once. A validator client
/// asks once per proposal, so the current and previous slot need two; the
/// rest is room for retries and for several validator clients on one node.
const MAX_CACHED_PAYLOADS: usize = 16;

/// The most bytes [`PayloadCache`] holds at once, counting each entry's
/// envelope (its SSZ size), blobs and cell proofs. One production is at most
/// tens of MiB (see `MAX_PUBLISH_BODY_BYTES`), so this keeps several.
const MAX_CACHED_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;

/// What `produceBlockV4` built for one block, kept for the envelope endpoints.
#[derive(Debug, Clone)]
struct CachedPayload {
    envelope: ExecutionPayloadEnvelope,
    blobs: Vec<Vec<u8>>,
    cell_proofs: Vec<KzgProof>,
}

impl CachedPayload {
    /// The bytes this entry holds, as the cache counts them against
    /// [`MAX_CACHED_PAYLOAD_BYTES`].
    fn size(&self) -> usize {
        let blobs: usize = self.blobs.iter().map(Vec::len).sum();
        let proofs = self.cell_proofs.len() * std::mem::size_of::<KzgProof>();
        self.envelope.encoded_len() + blobs + proofs
    }
}

/// One held production, with the bytes it is counted for.
#[derive(Debug)]
struct CacheEntry {
    size: usize,
    payload: Arc<CachedPayload>,
}

#[derive(Debug, Default)]
struct CacheEntries {
    by_key: BTreeMap<(Slot, H256), CacheEntry>,
    bytes: usize,
}

impl CacheEntries {
    fn remove(&mut self, key: &(Slot, H256)) {
        if let Some(entry) = self.by_key.remove(key) {
            self.bytes -= entry.size;
        }
    }
}

/// Why [`PayloadCache::insert`] did not hold a production: the live slots'
/// productions already take the cache's room, and none of them is dropped
/// for a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CacheFull;

/// The current and previous slots' productions, by `(slot, block root)`,
/// bounded by [`MAX_CACHED_PAYLOADS`] entries and [`MAX_CACHED_PAYLOAD_BYTES`]
/// bytes. Entries are shared: reading one copies no blob.
#[derive(Debug, Clone, Default)]
pub(crate) struct PayloadCache(Arc<Mutex<CacheEntries>>);

impl PayloadCache {
    /// Hold `payload` for `(slot, block_root)`, replacing what was held for
    /// that pair, after dropping every slot before the previous one.
    ///
    /// What is left is live: the current and previous slot's productions,
    /// whose envelopes their proposers may still fetch or publish. None of
    /// them is dropped to make room. When holding `payload` too would exceed
    /// [`MAX_CACHED_PAYLOADS`] or [`MAX_CACHED_PAYLOAD_BYTES`], nothing
    /// changes and the answer is [`CacheFull`]: a caller asking for more
    /// productions than the cache holds is refused, rather than dropping a
    /// real proposer's payload before its envelope goes out.
    fn insert(
        &self,
        slot: Slot,
        block_root: H256,
        payload: Arc<CachedPayload>,
    ) -> Result<(), CacheFull> {
        let mut cache = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let keep_from = slot.saturating_sub(1);
        let stale: Vec<(Slot, H256)> = cache
            .by_key
            .keys()
            .filter(|(held, _)| *held < keep_from)
            .copied()
            .collect();
        for stale in &stale {
            cache.remove(stale);
        }

        let key = (slot, block_root);
        let size = payload.size();
        // A replacement takes the room of the entry it replaces.
        let (replaced_entries, replaced_bytes) = cache
            .by_key
            .get(&key)
            .map_or((0, 0), |entry| (1, entry.size));
        let entries = cache.by_key.len() - replaced_entries + 1;
        let bytes = cache.bytes - replaced_bytes + size;
        if entries > MAX_CACHED_PAYLOADS || bytes > MAX_CACHED_PAYLOAD_BYTES {
            return Err(CacheFull);
        }
        cache.remove(&key);
        cache.bytes += size;
        cache.by_key.insert(key, CacheEntry { size, payload });
        Ok(())
    }

    fn get(&self, slot: Slot, block_root: H256) -> Option<Arc<CachedPayload>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_key
            .get(&(slot, block_root))
            .map(|entry| entry.payload.clone())
    }
}

/// Gloas's `BlockContents`, the Beacon API's envelope for a self-built block
/// with its payload: not a consensus container, so it lives with the API.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct GloasBlockContents {
    pub(crate) block: BeaconBlock,
    pub(crate) execution_payload_envelope: ExecutionPayloadEnvelope,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

/// Gloas's `SignedExecutionPayloadEnvelopeContents`, what the stateless form of
/// `publishExecutionPayloadEnvelope` receives.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct GloasSignedEnvelopeContents {
    pub(crate) signed_execution_payload_envelope: SignedExecutionPayloadEnvelope,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route("/eth/v4/validator/blocks/{slot}", post(post_produce_block))
        .route(
            "/eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}",
            get(get_envelope),
        )
        .route(
            "/eth/v1/beacon/execution_payload_envelopes",
            post(post_envelope).layer(DefaultBodyLimit::max(super::MAX_PUBLISH_BODY_BYTES)),
        )
        .layer(Extension(PayloadCache::default()))
}

fn consensus_version(headers: &HeaderMap) -> Option<ForkName> {
    headers
        .get("eth-consensus-version")
        .and_then(|value| value.to_str().ok())
        .and_then(ForkName::parse)
}

#[derive(Debug, Deserialize)]
struct ProduceQuery {
    randao_reveal: BlsSignature,
    #[serde(default)]
    graffiti: Option<H256>,
    include_payload: bool,
    /// A flag with no value, validated by [`randao_verification`] rather than
    /// parsed here, so a bad value gets its own message and not the generic
    /// query rejection.
    #[serde(default)]
    skip_randao_verification: Option<String>,
}

/// `POST /eth/v4/validator/blocks/{slot}`.
#[allow(clippy::too_many_arguments)]
async fn post_produce_block(
    Path(slot): Path<String>,
    query: Result<Query<ProduceQuery>, QueryRejection>,
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
    Extension(ptc_pool): Extension<SharedPayloadAttestationPool>,
    Extension(market): Extension<SharedBuilderMarket>,
    Extension(sync_pool): Extension<SharedSyncCommitteePool>,
    Extension(fee_recipients): Extension<FeeRecipients>,
    Extension(custody): Extension<NodeCustodyColumns>,
    Extension(cache): Extension<PayloadCache>,
    Extension(OwnVersion(own_version)): Extension<OwnVersion>,
    Extension(sync_status): Extension<SyncStatusController>,
    ahead: Option<Extension<PreparedPayloads>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(slot) = slot.parse::<Slot>() else {
        return ApiError::BadRequest("invalid slot").into_response();
    };
    let Ok(Query(query)) = query else {
        return ApiError::BadRequest(
            "randao_reveal and include_payload are required, graffiti is a 32-byte hex string",
        )
        .into_response();
    };
    // Optional, since a caller may leave it out; given, it must name gloas, and
    // a value that names no fork at all is refused too.
    if let Err(err) = require_gloas_or_absent(&headers) {
        return err.into_response();
    }
    // Ahead of the engine check, like the slot check below: a bad flag is the
    // caller's mistake, a 400 on any node.
    let randao = match randao_verification(
        query.skip_randao_verification.as_deref(),
        &query.randao_reveal,
    ) {
        Ok(randao) => randao,
        Err(err) => return err.into_response(),
    };
    // Ahead of the engine check: a slot this node cannot build is a 400 on any
    // node, not a 503 on one with no execution client.
    if let Err(err) = require_gloas_slot(
        &store.config(),
        slot,
        "this endpoint serves gloas slots only",
    )
    .and_then(|()| refuse_future_slot(&store.config(), slot))
    {
        return err.into_response();
    }
    let builder_config = match decode_builder_config(&headers, &body) {
        Ok(config) => config,
        Err(err) => return err.into_response(),
    };
    let builders = usable_entries(&builder_config, slot);
    if builders > 0 {
        debug!(%slot, builders, "Not consulting the builder entries of the block production request");
    }
    // Before the head is read, as `produceBlockV3` does.
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    // Without an execution client a block can only be built on a bid, so a node
    // holding none for the slot has nothing to offer.
    if engine.is_none() && !market.has_bids_for_slot(slot) {
        return ApiError::ServiceUnavailable(
            "no execution client configured to build a payload with",
        )
        .into_response();
    }

    let graffiti = query.graffiti.unwrap_or(Bytes32::ZERO);
    let produced = produce(
        &store,
        engine.as_ref(),
        &market,
        &builder_config,
        &ptc_pool,
        &sync_pool,
        &fee_recipients,
        &custody,
        ahead.as_ref().map(|Extension(ahead)| ahead),
        &own_version,
        slot,
        query.randao_reveal,
        randao,
        graffiti,
    )
    .await;
    let produced = match produced {
        Ok(produced) => produced,
        Err(err) => return err.into_response(),
    };
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    let encoding = Encoding::from_accept(accept);
    let (mut response, included, payload_value) = match produced {
        Production::Bid { block, bid } => {
            let payload_value = bid_payload_value(&bid);
            let response = match encoding {
                Encoding::Ssz => ssz_response(block.to_ssz()),
                Encoding::Json => block_json(&payload_value, false, &block),
            };
            (response, false, payload_value)
        }
        Production::Local(Produced {
            built,
            block,
            envelope,
            payload_value,
        }) => {
            let block_root = block.hash_tree_root();
            let cached = Arc::new(CachedPayload {
                envelope,
                blobs: built.blobs_bundle.blobs,
                cell_proofs: built.blobs_bundle.proofs,
            });
            // Refused rather than made room for: every held production is
            // still live (see `PayloadCache::insert`).
            if cache.insert(slot, block_root, cached.clone()).is_err() {
                warn!(
                    %slot,
                    "Payload cache full for the live slots; refusing another production"
                );
                return ApiError::ServiceUnavailable(
                    "the payload cache is full for the current slot; retry shortly",
                )
                .into_response();
            }
            let included = query.include_payload;
            let response = if included {
                let (Ok(kzg_proofs), Ok(blobs)) = (
                    CellKzgProofs::try_from(cached.cell_proofs.clone()),
                    blobs_list(cached.blobs.clone()),
                ) else {
                    return ApiError::Internal("the blobs bundle exceeds the block's bounds")
                        .into_response();
                };
                let contents = GloasBlockContents {
                    block,
                    execution_payload_envelope: cached.envelope.clone(),
                    kzg_proofs,
                    blobs,
                };
                match encoding {
                    Encoding::Ssz => ssz_response(contents.to_ssz()),
                    Encoding::Json => block_json(&payload_value, true, &contents),
                }
            } else {
                match encoding {
                    Encoding::Ssz => ssz_response(block.to_ssz()),
                    Encoding::Json => block_json(&payload_value, false, &block),
                }
            };
            (response, included, payload_value)
        }
    };
    let response_headers = response.headers_mut();
    response_headers.insert(
        "eth-execution-payload-included",
        HeaderValue::from_static(if included { "true" } else { "false" }),
    );
    if let Ok(value) = HeaderValue::from_str(&payload_value) {
        response_headers.insert("eth-execution-payload-value", value);
    }
    // Not computed: nothing here reads it, and the bid comparison compares
    // execution payload values only.
    response_headers.insert("eth-consensus-block-value", HeaderValue::from_static("0"));
    with_consensus_version(response, ForkName::Gloas)
}

/// A bid's total payment in Wei, the unit `Eth-Execution-Payload-Value` is in.
fn bid_payload_value(bid: &SignedExecutionPayloadBid) -> String {
    (u128::from(bid_total_gwei(&bid.message)) * 1_000_000_000).to_string()
}

fn block_json<T: serde::Serialize>(payload_value: &str, included: bool, data: &T) -> Response {
    crate::json_response(serde_json::json!({
        "version": ForkName::Gloas.as_str(),
        "consensus_block_value": "0",
        "execution_payload_value": payload_value,
        "execution_payload_included": included,
        "data": data,
    }))
}

fn blobs_list(blobs: Vec<Vec<u8>>) -> Result<Blobs, ()> {
    let blobs = blobs
        .into_iter()
        .map(|blob| Blob::try_from(blob).map_err(|_| ()))
        .collect::<Result<Vec<_>, ()>>()?;
    Blobs::try_from(blobs).map_err(|_| ())
}

/// What `produceBlockV4` built for one block.
// Short-lived (one per request), so boxing the larger variant buys nothing.
#[allow(clippy::large_enum_variant)]
enum Production {
    /// A block on this node's own payload, with the envelope that reveals it.
    Local(Produced),
    /// A block committing to a builder's bid. The builder reveals the payload,
    /// so there is no envelope and nothing to cache.
    Bid {
        block: BeaconBlock,
        bid: SignedExecutionPayloadBid,
    },
}

/// A self-built block.
struct Produced {
    built: BuiltGloasPayload,
    block: BeaconBlock,
    envelope: ExecutionPayloadEnvelope,
    payload_value: String,
}

/// This node's own payload for the slot, checked and ready to assemble.
struct LocalBuild {
    built: BuiltGloasPayload,
    execution_requests: ExecutionRequests,
}

/// What the build needs from the chain, read and advanced off the runtime.
struct Prepared {
    state: BeaconState,
    inputs: GloasPayloadInputs,
    proposer: u64,
    head_root: H256,
    head_slot: Slot,
    /// The parent envelope's requests when building on its full payload and
    /// the parent is gloas; empty otherwise.
    parent_requests: ExecutionRequests,
    /// The proposer's signed preferences for the slot, when this node holds
    /// them under the slot's dependent root.
    preferences: Option<SignedProposerPreferences>,
    /// What the block's state transition may leave unchecked: the reveal, when
    /// the caller set `skip_randao_verification`.
    options: BlockProcessingOptions<'static>,
    /// The store's shared pubkey table, which every state transition of the
    /// proposal resolves execution requests and the sync committee through
    /// (a fresh one would ingest the whole registry each time).
    pubkey_indices: Arc<PubkeyIndexCache>,
}

#[allow(clippy::too_many_arguments)]
async fn produce(
    store: &Store,
    engine: Option<&EngineClient>,
    market: &SharedBuilderMarket,
    builder_config: &BuilderConfig,
    ptc_pool: &SharedPayloadAttestationPool,
    sync_pool: &SharedSyncCommitteePool,
    fee_recipients: &FeeRecipients,
    custody: &NodeCustodyColumns,
    ahead: Option<&PreparedPayloads>,
    own_version: &ClientVersionV1,
    slot: Slot,
    randao_reveal: BlsSignature,
    randao: RandaoVerification,
    graffiti: Bytes32,
) -> Result<Production, ApiError> {
    let prepare_store = store.clone();
    let prepare_market = market.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        prepare(&prepare_store, &prepare_market, slot, randao_reveal, randao)
    })
    .await
    .map_err(|_| ApiError::Internal("preparing the block failed"))??;

    // The local build first: bids keep arriving while the engine works, and
    // are read once it is done. The execution client's version is asked
    // alongside the build rather than before it, so a healthy execution client
    // costs the block nothing for its version and a silent one costs it at most
    // the version's own timeout.
    let (local, el_version) = tokio::join!(
        async {
            match engine {
                Some(engine) => Some(
                    build_local(
                        store,
                        engine,
                        fee_recipients,
                        custody,
                        &prepared,
                        ahead,
                        slot,
                    )
                    .await,
                ),
                None => None,
            }
        },
        async {
            match engine {
                Some(engine) => graffiti::execution_client_version(engine, own_version).await,
                None => None,
            }
        },
    );
    let graffiti = graffiti::with_client_versions(graffiti, el_version.as_ref(), own_version);
    let (local, local_error) = match local {
        Some(Ok(local)) => (Some(local), None),
        Some(Err(err)) => (None, Some(err)),
        None => (None, None),
    };
    let bids = candidate_bids(market, &prepared);
    let candidate = local.as_ref().map(|local| LocalCandidate {
        value_wei: wei_u128(&local.built.block_value),
        should_override_builder: local.built.should_override_builder,
    });
    let choice = choose_payload(
        candidate.as_ref(),
        &bids,
        builder_config.min_bid,
        builder_config.builder_boost_factor,
    );

    let candidates = store.attestation_pool().block_candidates();
    let operation_candidates = {
        let pool = store.operation_pool();
        Operations {
            proposer_slashings: pool.proposer_slashings(),
            attester_slashings: pool.attester_slashings(),
            voluntary_exits: pool.voluntary_exits(),
            bls_to_execution_changes: pool.bls_to_execution_changes(),
        }
    };
    let messages = ptc_pool
        .lock()
        .expect("payload attestation pool lock poisoned")
        .messages_for(slot.saturating_sub(1), prepared.head_root);
    // What the committee signed at the previous slot over this block's parent;
    // `assemble` verifies it against the block's own pre-state.
    let sync_candidate = sync_pool
        .lock()
        .expect("sync committee pool lock poisoned")
        .sync_aggregate(slot.saturating_sub(1), prepared.head_root);
    let config = store.config();
    let prepared = Arc::new(prepared);

    if let Some(PayloadChoice::Bid(bid)) = choice {
        let builder_index = bid.message.builder_index;
        let value_gwei = bid_total_gwei(&bid.message);
        let assembled = {
            let (config, prepared, bid) = (config.clone(), prepared.clone(), bid.clone());
            let (candidates, messages) = (candidates.clone(), messages.clone());
            let (operation_candidates, sync_candidate) =
                (operation_candidates.clone(), sync_candidate.clone());
            tokio::task::spawn_blocking(move || {
                assemble_on_bid(
                    &config,
                    &prepared,
                    bid,
                    Candidates {
                        attestations: candidates,
                        operations: operation_candidates,
                        payload_attestations: messages,
                        sync_aggregate: sync_candidate,
                    },
                    randao_reveal,
                    graffiti,
                )
            })
            .await
        };
        match assembled {
            Ok(Ok(block)) => {
                info!(
                    %slot,
                    builder_index,
                    value_gwei,
                    "Produced gloas block on a builder bid"
                );
                return Ok(Production::Bid { block, bid });
            }
            Ok(Err(_)) | Err(_) if local.is_some() => {
                warn!(%slot, builder_index, "The winning bid failed to build; using the local payload");
            }
            Ok(Err(_)) | Err(_) => {
                return Err(ApiError::ServiceUnavailable(
                    "the winning bid failed to build",
                ));
            }
        }
    }

    let Some(local) = local else {
        return Err(local_error.unwrap_or(ApiError::ServiceUnavailable(
            "no execution client and no viable builder bid for the slot",
        )));
    };
    let LocalBuild {
        built,
        execution_requests,
    } = local;
    let payload_value = decimal(&built.block_value);
    let assembled = {
        let built = built.clone();
        tokio::task::spawn_blocking(move || {
            assemble(
                &config,
                &prepared,
                built,
                execution_requests,
                Candidates {
                    attestations: candidates,
                    operations: operation_candidates,
                    payload_attestations: messages,
                    sync_aggregate: sync_candidate,
                },
                randao_reveal,
                graffiti,
            )
        })
        .await
        .map_err(|_| ApiError::Internal("assembling the block failed"))??
    };
    let GloasProduced { block, envelope } = assembled;
    info!(
        %slot,
        proposer = block.proposer_index,
        attestations = block.body.attestations.len(),
        payload_attestations = block.body.payload_attestations.len(),
        graffiti = %graffiti::display(&block.body.graffiti),
        blobs = built.blobs_bundle.blobs.len(),
        "Produced gloas block"
    );
    Ok(Production::Local(Produced {
        built,
        block,
        envelope,
        payload_value,
    }))
}

/// The pooled bids this node could build on at the prepared slot: on the same
/// parent payload the local build extends, with its `prev_randao`, packable
/// into a block on the advanced state, and, when the proposer's preferences are
/// held, paying the fee recipient they name. Value descending.
///
/// Bids on the head's parent (a proposer reorg) are not considered.
fn candidate_bids(
    market: &SharedBuilderMarket,
    prepared: &Prepared,
) -> Vec<SignedExecutionPayloadBid> {
    market
        .bids_for(
            prepared.state.slot(),
            prepared.head_root,
            prepared.inputs.head_block_hash,
        )
        .into_iter()
        .filter(|signed| {
            let bid = &signed.message;
            bid.prev_randao == prepared.inputs.prev_randao
                && prepared
                    .preferences
                    .as_ref()
                    .is_none_or(|prefs| prefs.message.fee_recipient == bid.fee_recipient)
                && bid_is_includable(&prepared.state, signed, &prepared.parent_requests)
        })
        .collect()
}

/// The chain-side half of production, shared with the `payload_attributes`
/// event ([`prepare_gloas_proposal`]), then the reveal's check.
fn prepare(
    store: &Store,
    market: &SharedBuilderMarket,
    slot: Slot,
    randao_reveal: BlsSignature,
    randao: RandaoVerification,
) -> Result<Prepared, ApiError> {
    let (head_root, head_state) = head(store)?;
    let proposal = prepare_gloas_proposal(store, market, head_root, &head_state, slot).map_err(
        |err| match err {
            ProposalError::NotAfterHead => ApiError::BadRequest("slot is not after the head block"),
            ProposalError::ParentEnvelopeMissing => ApiError::ServiceUnavailable(
                "the parent's payload envelope is not held to build on",
            ),
            ProposalError::Internal(message) => ApiError::Internal(message),
        },
    )?;
    if randao == RandaoVerification::Verify {
        verify_randao_reveal(&proposal.state, proposal.proposer, randao_reveal)?;
    }
    let GloasProposal {
        state,
        inputs,
        proposer,
        head_root,
        head_slot,
        parent_requests,
        preferences,
        pubkey_indices,
    } = proposal;
    Ok(Prepared {
        state,
        inputs,
        proposer,
        head_root,
        head_slot,
        parent_requests,
        preferences,
        options: BlockProcessingOptions {
            randao,
            ..Default::default()
        },
        pubkey_indices,
    })
}

/// A reveal that does not verify would fail the block's own state transition
/// later with an opaque error; here it is the caller's mistake and says so.
fn verify_randao_reveal(
    state: &BeaconState,
    proposer: u64,
    randao_reveal: BlsSignature,
) -> Result<(), ApiError> {
    let epoch = compute_epoch_at_slot(state.slot());
    let domain = get_domain(state, constants::DOMAIN_RANDAO, Some(epoch));
    let signing_root = compute_signing_root(epoch.hash_tree_root(), domain);
    let pubkey = bls::IndexedPubkey {
        index: proposer,
        pubkey: state
            .validator(proposer)
            .map_err(|_| ApiError::Internal("the proposer is not in the registry"))?
            .pubkey,
    };
    if bls::verify(&pubkey, signing_root, &randao_reveal) {
        Ok(())
    } else {
        Err(ApiError::BadRequest("invalid randao_reveal"))
    }
}

/// Ask the execution client to build on the chosen parent payload for the
/// prepared slot, collect what it built and check it is consistent.
async fn build_local(
    store: &Store,
    engine: &EngineClient,
    fee_recipients: &FeeRecipients,
    custody: &NodeCustodyColumns,
    prepared: &Prepared,
    ahead: Option<&PreparedPayloads>,
    slot: Slot,
) -> Result<LocalBuild, ApiError> {
    let built = build_payload(store, engine, fee_recipients, custody, prepared, ahead).await?;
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
    let execution_requests = parse_gloas_execution_requests(&built.execution_requests)
        .map_err(|_| ApiError::Internal("the execution client's request list is malformed"))?;
    Ok(LocalBuild {
        built,
        execution_requests,
    })
}

/// Where a self-built payload's fee recipient comes from: the proposer's signed
/// preferences, else `prepare_beacon_proposer`'s, else
/// `--fallback-fee-recipient`, else the zero address.
fn fee_recipient_for(fee_recipients: &FeeRecipients, prepared: &Prepared) -> ExecutionAddress {
    let proposer = prepared.proposer;
    let (recipient, source) =
        gloas_fee_recipient(fee_recipients, proposer, prepared.preferences.as_ref());
    match source {
        FeeRecipientSource::Preferences => {
            debug!(
                proposer,
                "Using the signed proposer preferences' fee recipient"
            );
        }
        FeeRecipientSource::Prepared => {
            debug!(
                proposer,
                "Using the fee recipient from prepare_beacon_proposer"
            );
        }
        FeeRecipientSource::Fallback => {
            debug!(
                proposer,
                "No fee recipient for the proposer; using --fallback-fee-recipient"
            );
        }
        FeeRecipientSource::Unknown => {
            warn!(
                proposer,
                "No fee recipient for the proposer and no --fallback-fee-recipient; using the zero address"
            );
        }
    }
    recipient
}

/// The execution client's payload for the prepared slot, on the chosen parent
/// payload.
///
/// The chain actor starts the build a third of a slot ahead, and again when
/// its inputs change ([`PreparedPayloads`]). When one of those builds has
/// exactly these attributes it is collected ([`prepared_build`]: at once, the
/// execution client having filled it since, unless it started less than
/// [`PAYLOAD_BUILD_WINDOW`] ago). Otherwise the build starts here and is
/// collected after [`PAYLOAD_BUILD_WINDOW`], as on fulu.
async fn build_payload(
    store: &Store,
    engine: &EngineClient,
    fee_recipients: &FeeRecipients,
    custody: &NodeCustodyColumns,
    prepared: &Prepared,
    ahead: Option<&PreparedPayloads>,
) -> Result<BuiltGloasPayload, ApiError> {
    let fee_recipient = fee_recipient_for(fee_recipients, prepared);
    let forkchoice =
        building_forkchoice_state(store, prepared.head_root, prepared.inputs.head_block_hash);
    let attributes = payload_attributes_v4(&prepared.inputs, fee_recipient);
    let slot = prepared.inputs.slot_number;
    let key = BuildAttributes::V4(attributes.clone());
    if let Some(payload_id) = prepared_build(ahead, slot, forkchoice.head_block_hash, &key).await {
        match engine.get_payload_v6(payload_id).await {
            Ok(built) => {
                info!(%slot, "Collected the payload build started ahead of the slot");
                return Ok(built);
            }
            Err(err) => {
                warn!(%slot, %err, "Collecting the payload build started ahead failed; building now");
            }
        }
    }
    let custody_columns = CustodyColumns::from_indices(custody.0.iter().copied());
    let (status, payload_id) = engine
        .forkchoice_updated_v4_with_attributes(&forkchoice, &attributes, custody_columns)
        .await
        .map_err(|err| {
            warn!(%err, "forkchoiceUpdatedV4 with payload attributes failed");
            ApiError::ServiceUnavailable("the execution client did not start building")
        })?;
    let Some(payload_id) = payload_id else {
        warn!(status = ?status.status, "The execution client declined to build a payload");
        return Err(ApiError::ServiceUnavailable(
            "the execution client declined to build a payload",
        ));
    };
    tokio::time::sleep(PAYLOAD_BUILD_WINDOW).await;
    engine.get_payload_v6(payload_id).await.map_err(|err| {
        warn!(%err, "getPayloadV6 failed");
        ApiError::ServiceUnavailable("the execution client did not return a payload")
    })
}

/// What the pools offer a block, before it is checked against the block's
/// pre-state.
struct Candidates {
    attestations: Vec<containers::electra::Attestation>,
    /// Slashings, exits and credential changes, in the pool's electra shapes.
    operations: Operations,
    payload_attestations: Vec<containers::gloas::PayloadAttestationMessage>,
    /// What the committee signed at the previous slot over this block's parent.
    sync_aggregate: Option<SyncAggregate>,
}

/// The body contents [`Candidates`] pack to against a block's pre-state.
struct Packed {
    attestations: Vec<containers::gloas::Attestation>,
    operations: Operations,
    payload_attestations: Vec<containers::gloas::PayloadAttestation>,
    sync_aggregate: SyncAggregate,
}

impl Packed {
    /// A body with nothing in it beyond what the chain requires, the fallback
    /// when a packed one fails to build.
    fn bare() -> Self {
        Self {
            attestations: Vec::new(),
            operations: Operations::default(),
            payload_attestations: Vec::new(),
            sync_aggregate: empty_sync_aggregate(),
        }
    }

    fn is_bare(&self) -> bool {
        self.attestations.is_empty()
            && self.operations.is_empty()
            && self.payload_attestations.is_empty()
            && self.sync_aggregate == empty_sync_aggregate()
    }
}

/// Each candidate list packed against `prepared.state`, the block's pre-state:
/// what `process_block` would accept, in the order it applies them. The sync
/// aggregate is verified exactly as `process_sync_aggregate` will check it; a
/// candidate that fails becomes the empty aggregate rather than a block the
/// chain would refuse. The slashings, exits and credential changes are packed
/// against that state with the parent payload applied (see
/// [`parent_payload_applied`]).
fn pack(config: &Config, prepared: &Prepared, candidates: Candidates) -> Packed {
    let Prepared {
        state,
        head_root,
        head_slot,
        ..
    } = prepared;
    let applied = parent_payload_applied(config, prepared);
    Packed {
        attestations: pack_gloas_attestations(state, candidates.attestations),
        operations: pack_operations(
            applied.as_ref().unwrap_or(state),
            candidates.operations,
            config,
        ),
        payload_attestations: pack_payload_attestations(
            state,
            *head_root,
            *head_slot,
            candidates.payload_attestations,
            config,
        ),
        sync_aggregate: candidates
            .sync_aggregate
            .map_or_else(empty_sync_aggregate, |candidate| {
                verified_sync_aggregate(state, candidate)
            }),
    }
}

/// `prepared.state` with the parent payload's execution requests applied, the
/// state a gloas block's operations actually meet: `process_block` runs
/// `process_parent_execution_payload` before `process_operations`. A parent
/// withdrawal request may already have started a validator's exit or queued a
/// partial withdrawal for it, and a consolidation request exits its source,
/// so a pooled exit for that validator passes on `prepared.state` alone and
/// then fails the block, whose retry drops everything else with it.
///
/// `None` when there is nothing to apply (`parent_requests` is empty unless
/// the block builds on a full gloas parent) or the requests do not apply,
/// which fails the block whatever is packed.
fn parent_payload_applied(config: &Config, prepared: &Prepared) -> Option<BeaconState> {
    if prepared.parent_requests == ExecutionRequests::default() {
        return None;
    }
    let mut applied = prepared.state.clone();
    apply_parent_execution_payload(
        &mut applied,
        &prepared.parent_requests,
        config,
        &ActiveBalanceCache::default(),
        &prepared.pubkey_indices,
    )
    .inspect_err(|err| warn!(%err, "Applying the parent payload's requests failed"))
    .ok()?;
    Some(applied)
}

/// The pure half: the pooled operations and the built payload into a block and
/// its envelope.
fn assemble(
    config: &Config,
    prepared: &Prepared,
    built: BuiltGloasPayload,
    execution_requests: ExecutionRequests,
    candidates: Candidates,
    randao_reveal: BlsSignature,
    graffiti: Bytes32,
) -> Result<GloasProduced, ApiError> {
    let Prepared {
        state,
        parent_requests,
        options,
        pubkey_indices,
        ..
    } = prepared;
    let commitments = built.blobs_bundle.commitments;
    let inputs = |packed: Packed| GloasBlockInputs {
        sync_aggregate: packed.sync_aggregate,
        randao_reveal,
        graffiti,
        attestations: packed.attestations,
        operations: packed.operations,
        payload_attestations: packed.payload_attestations,
        parent_execution_requests: parent_requests.clone(),
        execution_payload: built.execution_payload.clone(),
        blob_kzg_commitments: commitments.clone(),
        execution_requests: execution_requests.clone(),
    };
    let packed = pack(config, prepared, candidates);
    let bare = packed.is_bare();
    match assemble_gloas_block(state, inputs(packed), config, pubkey_indices, *options) {
        Ok(produced) => Ok(produced),
        // The packers check every operation's signature against this state, and
        // the sync aggregate was verified, so this should not happen; but a
        // block without them still earns the proposal, and one that fails to
        // build earns nothing.
        Err(err) if !bare => {
            warn!(slot = state.slot(), %err, "Block with operations failed to build; retrying without");
            assemble_gloas_block(
                state,
                inputs(Packed::bare()),
                config,
                pubkey_indices,
                *options,
            )
            .map_err(|_| ApiError::Internal("the block failed to build"))
        }
        Err(_) => Err(ApiError::Internal("the block failed to build")),
    }
}

/// [`assemble`] for a block that commits to a builder's bid: no payload, no
/// envelope. `process_block` on the block enforces the bid's own rules. The
/// body carries the same packed contents a self-built block would, sync
/// aggregate and operations included.
fn assemble_on_bid(
    config: &Config,
    prepared: &Prepared,
    signed_bid: SignedExecutionPayloadBid,
    candidates: Candidates,
    randao_reveal: BlsSignature,
    graffiti: Bytes32,
) -> Result<BeaconBlock, ApiError> {
    let Prepared {
        state,
        parent_requests,
        options,
        pubkey_indices,
        ..
    } = prepared;
    let inputs = |packed: Packed| GloasBidBlockInputs {
        randao_reveal,
        graffiti,
        attestations: packed.attestations,
        operations: packed.operations,
        payload_attestations: packed.payload_attestations,
        parent_execution_requests: parent_requests.clone(),
        signed_bid: signed_bid.clone(),
        sync_aggregate: packed.sync_aggregate,
    };
    let packed = pack(config, prepared, candidates);
    let bare = packed.is_bare();
    match assemble_gloas_block_on_bid(state, inputs(packed), config, pubkey_indices, *options) {
        Ok(block) => Ok(block),
        Err(err) if !bare => {
            warn!(slot = state.slot(), %err, "Bid block with operations failed to build; retrying without");
            assemble_gloas_block_on_bid(
                state,
                inputs(Packed::bare()),
                config,
                pubkey_indices,
                *options,
            )
            .map_err(|_| ApiError::Internal("the block failed to build"))
        }
        Err(_) => Err(ApiError::Internal("the block failed to build")),
    }
}

/// `GET /eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}`.
async fn get_envelope(
    Path((slot, block_root)): Path<(String, String)>,
    Extension(cache): Extension<PayloadCache>,
    headers: HeaderMap,
) -> Response {
    let Ok(slot) = slot.parse::<Slot>() else {
        return ApiError::BadRequest("invalid slot").into_response();
    };
    let Some(block_root) = parse_root(&block_root) else {
        return ApiError::BadRequest("invalid beacon_block_root").into_response();
    };
    let Some(cached) = cache.get(slot, block_root) else {
        return ApiError::NotFound("execution payload envelope not available for the slot")
            .into_response();
    };
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    let response = match Encoding::from_accept(accept) {
        Encoding::Ssz => ssz_response(cached.envelope.to_ssz()),
        Encoding::Json => crate::json_response(serde_json::json!({
            "version": ForkName::Gloas.as_str(),
            "data": cached.envelope,
        })),
    };
    with_consensus_version(response, ForkName::Gloas)
}

/// The blobs and cell proofs an envelope's data columns are built from: the
/// ones the request carried, or the cached production's, shared rather than
/// copied.
enum BlobSource {
    Supplied(Vec<Vec<u8>>, Vec<KzgProof>),
    Cached(Arc<CachedPayload>),
}

impl BlobSource {
    fn blobs(&self) -> &[Vec<u8>] {
        match self {
            Self::Supplied(blobs, _) => blobs,
            Self::Cached(cached) => &cached.blobs,
        }
    }

    fn cell_proofs(&self) -> &[KzgProof] {
        match self {
            Self::Supplied(_, proofs) => proofs,
            Self::Cached(cached) => &cached.cell_proofs,
        }
    }
}

pub(crate) fn parse_root(text: &str) -> Option<H256> {
    let bytes: [u8; 32] = hex::decode(text.strip_prefix("0x")?)
        .ok()?
        .try_into()
        .ok()?;
    Some(H256(bytes))
}

/// The block and its post-state for `root`, waiting up to `timeout` for the
/// chain actor to import them.
async fn wait_for_block(
    store: &Store,
    root: H256,
    timeout: Duration,
) -> Option<(containers::SignedBeaconBlock, Arc<BeaconState>)> {
    let deadline = Instant::now() + timeout;
    loop {
        if let (Ok(Some(block)), Ok(Some(state))) =
            (store.get_signed_block(&root), store.get_state(&root))
        {
            return Some((block, state));
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(BLOCK_POLL_INTERVAL).await;
    }
}

/// `broadcast_validation` on the envelope POST: how much is checked before
/// anything is broadcast. A failure at the requested level is a `400`, and
/// nothing goes out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EnvelopeValidation {
    /// The default: the checks below, which are the topic's gossip rules for
    /// an envelope this node's own block names, plus its data columns.
    Gossip,
    /// Also `verify_execution_payload_envelope` against the block's
    /// post-state, every field and the execution requests included. The
    /// execution client's verdict is left to the import, which runs anyway.
    Consensus,
    /// Also refuse an envelope whose block's proposer published another block
    /// for the slot that this node holds, the builders' guard against a
    /// proposer that equivocates to unbundle a revealed payload.
    ConsensusAndEquivocation,
}

impl EnvelopeValidation {
    fn parse(value: Option<&str>) -> Result<Self, ApiError> {
        match value {
            None | Some("gossip") => Ok(Self::Gossip),
            Some("consensus") => Ok(Self::Consensus),
            Some("consensus_and_equivocation") => Ok(Self::ConsensusAndEquivocation),
            Some(_) => Err(ApiError::BadRequest("invalid broadcast_validation")),
        }
    }
}

#[derive(Debug, Deserialize)]
struct EnvelopeQuery {
    broadcast_validation: Option<String>,
}

/// `POST /eth/v1/beacon/execution_payload_envelopes`, JSON or SSZ by
/// `Content-Type`.
///
/// The envelope must fulfill the bid of a gloas block this node holds (waiting
/// briefly for the block, see [`BLOCK_WAIT`]), carry the proposer's signature
/// under `DOMAIN_BEACON_BUILDER`, and come with the blobs the bid commits to,
/// from the body (`Eth-Blob-Data-Included: true`) or from what
/// `produceBlockV4` cached (`false`). The data columns are built from the
/// blobs, checked against the bid's commitments, and gossiped with the
/// envelope. Their cell proofs are verified only when the blobs came in the
/// body: cached ones are this node's own execution client's (see the check).
/// `broadcast_validation` adds the consensus checks, and the equivocation
/// check after them (see [`EnvelopeValidation`]).
async fn post_envelope(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(cache): Extension<PayloadCache>,
    events: Option<Extension<EventBus>>,
    Query(query): Query<EnvelopeQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let validation = match EnvelopeValidation::parse(query.broadcast_validation.as_deref()) {
        Ok(validation) => validation,
        Err(err) => return err.into_response(),
    };
    post_envelope_emitting(
        &store,
        &p2p,
        &cache,
        events.as_deref(),
        &headers,
        &body,
        BLOCK_WAIT,
        validation,
    )
    .await
}

/// [`post_envelope_emitting`] without an event bus, for the handler's tests.
#[cfg(test)]
async fn post_envelope_waiting(
    store: &Store,
    p2p: &RpcToP2PRef,
    cache: &PayloadCache,
    headers: &HeaderMap,
    body: &[u8],
    block_wait: Duration,
) -> Response {
    post_envelope_emitting(
        store,
        p2p,
        cache,
        None,
        headers,
        body,
        block_wait,
        EnvelopeValidation::Gossip,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn post_envelope_emitting(
    store: &Store,
    p2p: &RpcToP2PRef,
    cache: &PayloadCache,
    events: Option<&EventBus>,
    headers: &HeaderMap,
    body: &[u8],
    block_wait: Duration,
    validation: EnvelopeValidation,
) -> Response {
    if consensus_version(headers) != Some(ForkName::Gloas) {
        return ApiError::BadRequest("Eth-Consensus-Version must be gloas").into_response();
    }
    let encoding = match BodyEncoding::from_headers(headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let blob_data_included = match headers
        .get("eth-blob-data-included")
        .and_then(|value| value.to_str().ok())
    {
        Some("true") => true,
        Some("false") => false,
        _ => {
            return ApiError::BadRequest("Eth-Blob-Data-Included must be true or false")
                .into_response();
        }
    };
    let (signed, supplied) = if blob_data_included {
        match encoding.decode::<GloasSignedEnvelopeContents>(body) {
            Some(contents) => (
                contents.signed_execution_payload_envelope,
                Some((
                    contents
                        .blobs
                        .iter()
                        .map(|blob| blob.to_vec())
                        .collect::<Vec<_>>(),
                    contents.kzg_proofs.to_vec(),
                )),
            ),
            None => {
                return ApiError::BadRequest(
                    "the body is not a gloas SignedExecutionPayloadEnvelopeContents",
                )
                .into_response();
            }
        }
    } else {
        match encoding.decode::<SignedExecutionPayloadEnvelope>(body) {
            Some(signed) => (signed, None),
            None => {
                return ApiError::BadRequest(
                    "the body is not a gloas SignedExecutionPayloadEnvelope",
                )
                .into_response();
            }
        }
    };

    let block_root = signed.message.beacon_block_root;
    let Some((block, post_state)) = wait_for_block(store, block_root, block_wait).await else {
        return ApiError::BadRequest("unknown block: the envelope's block is not held")
            .into_response();
    };
    let containers::SignedBeaconBlock::Gloas(block) = block else {
        return ApiError::BadRequest("the envelope's block is not a gloas block").into_response();
    };
    let block_slot = block.message.slot;
    let bid = block.message.body.signed_execution_payload_bid.message;
    if signed.message.builder_index != bid.builder_index
        || signed.message.payload.block_hash != bid.block_hash
    {
        return ApiError::BadRequest("the envelope does not fulfill the block's bid")
            .into_response();
    }

    let supplied_in_body = supplied.is_some();
    let blob_source = match supplied {
        Some((blobs, cell_proofs)) => BlobSource::Supplied(blobs, cell_proofs),
        None => match cache.get(block_slot, block_root) {
            Some(cached) => BlobSource::Cached(cached),
            None if bid.blob_kzg_commitments.is_empty() => {
                BlobSource::Supplied(Vec::new(), Vec::new())
            }
            None => {
                return ApiError::BadRequest(
                    "no cached blobs for the block: send them with Eth-Blob-Data-Included: true",
                )
                .into_response();
            }
        },
    };
    if blob_source.blobs().len() != bid.blob_kzg_commitments.len() {
        return ApiError::BadRequest("the blobs do not match the bid's commitments")
            .into_response();
    }

    // Signature and the columns' proofs are CPU-bound; off the runtime.
    let commitments: Vec<_> = bid.blob_kzg_commitments.iter().copied().collect();
    let envelope_for_check = signed.clone();
    let (store_for_check, config) = (store.clone(), store.config());
    let checked = tokio::task::spawn_blocking(move || {
        if !verify_execution_payload_envelope_signature(&post_state, &envelope_for_check)
            .map_err(|_| ApiError::BadRequest("the envelope's signer is unknown"))?
        {
            return Err(ApiError::BadRequest("invalid envelope signature"));
        }
        if validation >= EnvelopeValidation::Consensus {
            verify_execution_payload_envelope(
                &post_state,
                &envelope_for_check,
                &config,
                &ExecutionEngine::valid(),
            )
            .map_err(|_| ApiError::BadRequest("the envelope fails the consensus checks"))?;
        }
        if validation >= EnvelopeValidation::ConsensusAndEquivocation {
            let index = store_for_check.block_index();
            let equivocation = is_proposer_equivocation(&store_for_check, &index, block_root)
                .map_err(|_| ApiError::Internal("the equivocation check failed"))?;
            if equivocation {
                return Err(ApiError::BadRequest(
                    "the envelope's block is an equivocation",
                ));
            }
        }
        let (blobs, cell_proofs) = (blob_source.blobs(), blob_source.cell_proofs());
        let sidecars = if blobs.is_empty() {
            Vec::new()
        } else {
            let sidecars = gloas_data_column_sidecars(block_root, block_slot, blobs, cell_proofs)
                .map_err(|_| {
                ApiError::BadRequest("the blobs and proofs do not form valid columns")
            })?;
            // The cell proofs of cached blobs are not verified here: they came
            // from this node's own execution client (`engine_getPayload`'s
            // blobs bundle), which checked them when it admitted their blob
            // transactions (EIP-7594 has the sender compute them and the node
            // verify them), and Lighthouse and Prysm trust their own when
            // they publish. Verifying them, one batch per column, is nearly
            // all of what publishing costs: 0.5 s for one blob and 1.3 s for
            // eight on a laptop, against milliseconds to build the columns,
            // and it held pq-devnet-0's envelopes back 1.3 to 3.4 s. They are
            // still verified once, after they are gossiped: p2p puts this
            // node's own copy of each column through the chain checks, KZG
            // proofs included, before it is stored. Blobs sent in the body
            // come from the caller, and their proofs are verified here.
            let verified = sidecars.iter().all(|sidecar| {
                gloas_verify_data_column_sidecar(sidecar, &commitments)
                    && (!supplied_in_body
                        || gloas_verify_data_column_sidecar_kzg_proofs(sidecar, &commitments)
                            .unwrap_or(false))
            });
            if !verified {
                return Err(ApiError::BadRequest(
                    "the data columns do not verify against the bid's commitments",
                ));
            }
            sidecars
        };
        Ok(sidecars)
    })
    .await;
    let sidecars = match checked {
        Ok(Ok(sidecars)) => sidecars,
        Ok(Err(err)) => return err.into_response(),
        Err(_) => return ApiError::Internal("verifying the envelope failed").into_response(),
    };

    let sidecars: Vec<DataColumnSidecar> =
        sidecars.into_iter().map(DataColumnSidecar::Gloas).collect();
    let accepted = GossipEvent::ExecutionPayloadGossip {
        slot: block_slot,
        builder_index: signed.message.builder_index,
        block_hash: signed.message.payload.block_hash,
        block_root,
    };
    if p2p
        .publish_execution_payload_envelope(Box::new(signed), sidecars)
        .is_err()
    {
        return ApiError::Internal("the network actor is not running").into_response();
    }
    emit_accepted(events, || accepted);
    StatusCode::OK.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{RecordingNetwork, beacon_store_with_config};
    use axum::{body::Body, http::Request};
    use ethlambda_state_transition::beacon::gloas_block_production::gloas_payload_inputs;
    use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
        config, post_state, produce as produce_block, sign_block, sign_envelope, state_to_build_on,
    };
    use ethlambda_state_transition::beacon::helpers::accessors::get_beacon_proposer_index;
    use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    async fn respond(app: Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// A store holding a fulu head, under a schedule that puts every slot at
    /// gloas: the head is behind the fork, as on a node running across it.
    fn gloas_scheduled_store() -> (Store, Slot) {
        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let head_slot = state.slot();
        let (store, _root) = beacon_store_with_config(state, config());
        (store, head_slot)
    }

    fn produce_app(store: Store, engine: Option<EngineClient>) -> Router {
        produce_app_with_sync(store, engine, SyncStatus::Synced)
    }

    fn produce_app_with_sync(
        store: Store,
        engine: Option<EngineClient>,
        sync: SyncStatus,
    ) -> Router {
        routes()
            .with_state(store)
            .layer(Extension(engine))
            .layer(Extension(SyncStatusController::new(sync)))
            .layer(Extension(SharedSyncCommitteePool::default()))
            .layer(Extension(SharedPayloadAttestationPool::default()))
            .layer(Extension(SharedBuilderMarket::default()))
            .layer(Extension(FeeRecipients::default()))
            .layer(Extension(NodeCustodyColumns::default()))
            .layer(Extension(OwnVersion(Arc::new(ClientVersionV1 {
                code: "LA".to_string(),
                name: "ethlambda".to_string(),
                version: "ethlambda/test".to_string(),
                commit: "0x3c4d7e8f".to_string(),
            }))))
    }

    fn produce_request(slot: Slot, query: &str, body: &str) -> Request<Body> {
        Request::post(format!(
            "/eth/v4/validator/blocks/{slot}?randao_reveal=0x{}{query}",
            "00".repeat(96)
        ))
        .header("eth-consensus-version", "gloas")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
    }

    #[tokio::test]
    async fn an_envelope_over_the_default_body_limit_is_not_a_413() {
        let (store, _) = gloas_scheduled_store();
        let network: RpcToP2PRef = std::sync::Arc::new(RecordingNetwork::default());
        let app = routes().with_state(store).layer(Extension(network));
        let request = Request::post("/eth/v1/beacon/execution_payload_envelopes")
            .header("eth-consensus-version", "gloas")
            .header("eth-blob-data-included", "true")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(vec![0u8; 3 * 1024 * 1024]))
            .unwrap();
        let (status, _) = respond(app, request).await;
        assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    const EMPTY_CONFIG: &str = r#"{"min_bid":"0","builder_boost_factor":"0","builders":[]}"#;

    #[tokio::test]
    async fn producing_a_pre_gloas_slot_is_a_400_even_with_no_execution_client() {
        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let head_slot = state.slot();
        // The default schedule never reaches gloas.
        let (store, _root) = beacon_store_with_config(state, Config::mainnet());
        let app = produce_app(store, None);
        let (status, json) = respond(
            app,
            produce_request(head_slot + 1, "&include_payload=true", EMPTY_CONFIG),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["message"], "this endpoint serves gloas slots only");
    }

    #[tokio::test]
    async fn producing_without_an_execution_client_is_a_503() {
        let (store, head_slot) = gloas_scheduled_store();
        let app = produce_app(store, None);
        let (status, _) = respond(
            app,
            produce_request(head_slot + 1, "&include_payload=true", EMPTY_CONFIG),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The syncing refusal precedes the execution-client one, so the message
    /// tells the two apart.
    #[tokio::test]
    async fn producing_on_a_syncing_node_is_a_503() {
        let (store, head_slot) = gloas_scheduled_store();
        let app = produce_app_with_sync(store, None, SyncStatus::Syncing);
        let (status, json) = respond(
            app,
            produce_request(head_slot + 1, "&include_payload=true", EMPTY_CONFIG),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["message"], "the node is syncing");
    }

    #[tokio::test]
    async fn the_randao_skip_flag_is_refused_with_a_value_or_a_real_reveal() {
        let (store, head_slot) = gloas_scheduled_store();
        let slot = head_slot + 1;
        let infinity = hex::encode(bls::G2_POINT_AT_INFINITY);
        let with_reveal = |reveal: &str, flag: &str| {
            Request::post(format!(
                "/eth/v4/validator/blocks/{slot}?randao_reveal=0x{reveal}&include_payload=true{flag}"
            ))
            .header("eth-consensus-version", "gloas")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(EMPTY_CONFIG))
            .unwrap()
        };

        // A reveal that is not the point at infinity cannot ask to skip.
        let (status, json) = respond(
            produce_app(store.clone(), None),
            with_reveal(&"00".repeat(96), "&skip_randao_verification"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["message"],
            "randao_reveal must be the point at infinity when skip_randao_verification is set"
        );

        // The flag takes no value, `true` included.
        let (status, json) = respond(
            produce_app(store.clone(), None),
            with_reveal(&infinity, "&skip_randao_verification=true"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["message"],
            "skip_randao_verification does not take a value"
        );

        // Without the flag the infinity reveal is checked like any other, and
        // the request gets as far as the engine check.
        let (status, _) = respond(produce_app(store, None), with_reveal(&infinity, "")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_missing_include_payload_or_an_undecodable_body_is_a_400() {
        let (store, head_slot) = gloas_scheduled_store();
        let (status, _) = respond(
            produce_app(store.clone(), None),
            produce_request(head_slot + 1, "", EMPTY_CONFIG),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, json) = respond(
            produce_app(store.clone(), None),
            produce_request(head_slot + 1, "&include_payload=true", "not a config"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["message"], "the body is not a BuilderConfig");

        // A wrong fork header is refused too.
        let request = Request::post(format!(
            "/eth/v4/validator/blocks/{}?randao_reveal=0x{}&include_payload=true",
            head_slot + 1,
            "00".repeat(96)
        ))
        .header("eth-consensus-version", "fulu")
        .body(Body::from(EMPTY_CONFIG))
        .unwrap();
        let (status, _) = respond(produce_app(store, None), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// `Eth-Consensus-Version` may be left out, but a value that names no
    /// fork, or one other than gloas, is a 400; a `Content-Type` other than
    /// the two the endpoint takes is a 415, a near miss included. Past those
    /// checks a node without an execution client answers 503, which is how
    /// the accepted cases show they got through.
    #[tokio::test]
    async fn the_headers_are_checked_strictly() {
        let (store, head_slot) = gloas_scheduled_store();
        let path = format!(
            "/eth/v4/validator/blocks/{}?randao_reveal=0x{}&include_payload=true",
            head_slot + 1,
            "00".repeat(96)
        );
        let cases: [(Option<&str>, Option<&str>, StatusCode); 8] = [
            (
                None,
                Some("application/json"),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (Some("gloas"), None, StatusCode::SERVICE_UNAVAILABLE),
            (
                Some("garbage"),
                Some("application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (Some(""), Some("application/json"), StatusCode::BAD_REQUEST),
            (
                Some("GLOAS"),
                Some("application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some("fulu"),
                Some("application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some("gloas"),
                Some("text/plain"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                Some("gloas"),
                Some("application/octet-streamjunk"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
        ];
        for (version, content_type, expected) in cases {
            let mut request = Request::post(&path);
            if let Some(version) = version {
                request = request.header("eth-consensus-version", version);
            }
            if let Some(content_type) = content_type {
                request = request.header(header::CONTENT_TYPE, content_type);
            }
            let request = request.body(Body::from(EMPTY_CONFIG)).unwrap();
            let (status, json) = respond(produce_app(store.clone(), None), request).await;
            assert_eq!(status, expected, "{version:?} {content_type:?}: {json}");
            assert_eq!(json["code"], expected.as_u16());
        }
    }

    #[test]
    fn a_builder_config_decodes_as_json_or_ssz() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            decode_builder_config(&headers, EMPTY_CONFIG.as_bytes())
                .unwrap()
                .builders
                .len(),
            0
        );
        assert!(decode_builder_config(&headers, b"{}").is_err());

        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(crate::SSZ_CONTENT_TYPE),
        );
        // min_bid, boost factor, then the offset of an empty builders list.
        let mut ssz = vec![0u8; 16];
        ssz.extend_from_slice(&20u32.to_le_bytes());
        assert_eq!(
            decode_builder_config(&headers, &ssz)
                .unwrap()
                .builders
                .len(),
            0
        );
        assert!(decode_builder_config(&headers, &ssz[..19]).is_err());
    }

    #[test]
    fn the_cache_keeps_the_current_and_previous_slot_only() {
        let cache = PayloadCache::default();
        let state = state_to_build_on();
        let produced = produce_block(&state, true, Vec::new()).unwrap();
        let entry = Arc::new(CachedPayload {
            envelope: produced.envelope,
            blobs: Vec::new(),
            cell_proofs: Vec::new(),
        });
        for slot in [10, 11, 12] {
            cache
                .insert(slot, H256::repeat_byte(slot as u8), entry.clone())
                .expect("room in the cache");
        }
        assert!(cache.get(10, H256::repeat_byte(10)).is_none());
        assert!(cache.get(11, H256::repeat_byte(11)).is_some());
        assert!(cache.get(12, H256::repeat_byte(12)).is_some());
        // The root is part of the key: a re-orged block gets no envelope.
        assert!(cache.get(12, H256::repeat_byte(99)).is_none());
    }

    /// A production holding `blob_bytes` of blobs, for the cache's bounds.
    /// The blob is zeroed memory, which the allocator maps lazily, so even a
    /// cap-sized one costs the test next to nothing.
    fn cached_payload(blob_bytes: usize) -> Arc<CachedPayload> {
        let state = state_to_build_on();
        let produced = produce_block(&state, true, Vec::new()).unwrap();
        Arc::new(CachedPayload {
            envelope: produced.envelope,
            blobs: vec![vec![0u8; blob_bytes]],
            cell_proofs: Vec::new(),
        })
    }

    fn held(cache: &PayloadCache) -> (usize, usize) {
        let entries = cache.0.lock().unwrap();
        (entries.by_key.len(), entries.bytes)
    }

    /// The live slots' productions are never dropped for a new one: past
    /// [`MAX_CACHED_PAYLOADS`] a production is refused and every held one is
    /// still there, replacing a held pair still works, and so does a slot
    /// whose arrival puts the held ones two slots back, which frees their
    /// room. What is read back is the entry held, shared rather than copied.
    #[test]
    fn live_productions_are_never_dropped_for_a_new_one() {
        let cache = PayloadCache::default();
        let entry = cached_payload(0);
        let root = |i: usize| H256::repeat_byte(i as u8);
        for i in 0..MAX_CACHED_PAYLOADS {
            assert_eq!(cache.insert(10, root(i), entry.clone()), Ok(()), "{i}");
        }
        let extra = root(MAX_CACHED_PAYLOADS);
        assert_eq!(cache.insert(10, extra, entry.clone()), Err(CacheFull));
        assert_eq!(cache.insert(11, extra, entry.clone()), Err(CacheFull));
        assert_eq!(held(&cache).0, MAX_CACHED_PAYLOADS);
        for i in 0..MAX_CACHED_PAYLOADS {
            assert!(cache.get(10, root(i)).is_some(), "live production {i} kept");
        }
        assert!(cache.get(10, extra).is_none());

        // The same pair again replaces, and takes no new room.
        let replacement = cached_payload(0);
        assert_eq!(cache.insert(10, root(3), replacement.clone()), Ok(()));
        let read = cache.get(10, root(3)).expect("held");
        assert!(
            Arc::ptr_eq(&read, &replacement),
            "read back shared, not copied"
        );
        assert_eq!(held(&cache).0, MAX_CACHED_PAYLOADS);

        // Slot 12 makes slot 10 stale, which frees its room.
        assert_eq!(cache.insert(12, extra, entry.clone()), Ok(()));
        assert_eq!(held(&cache).0, 1);
        assert!(cache.get(10, root(0)).is_none());
        assert!(cache.get(12, extra).is_some());
    }

    /// The byte bound works the same way: a production that would take the
    /// live ones past [`MAX_CACHED_PAYLOAD_BYTES`] is refused and they are
    /// kept, a replacement counts its bytes once, and one larger than the
    /// bound on its own is refused even into an empty cache.
    #[test]
    fn the_byte_bound_refuses_rather_than_drops() {
        let cache = PayloadCache::default();
        let third = MAX_CACHED_PAYLOAD_BYTES / 3 + 1;
        let root = H256::repeat_byte;
        assert_eq!(cache.insert(10, root(0), cached_payload(third)), Ok(()));
        assert_eq!(cache.insert(10, root(1), cached_payload(third)), Ok(()));
        assert_eq!(
            cache.insert(10, root(2), cached_payload(third)),
            Err(CacheFull)
        );
        assert!(cache.get(10, root(0)).is_some());
        assert!(cache.get(10, root(1)).is_some());
        let (count, bytes) = held(&cache);
        assert_eq!(count, 2);
        assert!(bytes <= MAX_CACHED_PAYLOAD_BYTES);

        assert_eq!(cache.insert(10, root(1), cached_payload(third)), Ok(()));
        assert_eq!(held(&cache), (2, bytes), "counted once");

        let empty = PayloadCache::default();
        let oversized = cached_payload(MAX_CACHED_PAYLOAD_BYTES + 1);
        assert_eq!(empty.insert(10, root(9), oversized), Err(CacheFull));
        assert_eq!(held(&empty), (0, 0));
    }

    /// A store holding the built block and its post-state (the way the chain
    /// actor stores an import), with the gloas schedule.
    fn store_with_block(
        state: &BeaconState,
        produced: &GloasProduced,
        signature: BlsSignature,
    ) -> (Store, H256, BeaconState) {
        let (mut store, _anchor) = beacon_store_with_config(state.clone(), config());
        let root = produced.block.hash_tree_root();
        let post = post_state(state, &produced.block);
        store
            .insert_signed_block(
                root,
                containers::SignedBeaconBlock::Gloas(containers::gloas::SignedBeaconBlock {
                    message: produced.block.clone(),
                    signature,
                }),
            )
            .unwrap();
        store.insert_state(root, post.clone()).unwrap();
        (store, root, post)
    }

    fn envelope_request(included: Option<&str>, body: Vec<u8>) -> (HeaderMap, Vec<u8>) {
        let mut headers = HeaderMap::new();
        headers.insert("eth-consensus-version", HeaderValue::from_static("gloas"));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(crate::SSZ_CONTENT_TYPE),
        );
        if let Some(included) = included {
            headers.insert(
                "eth-blob-data-included",
                HeaderValue::from_str(included).unwrap(),
            );
        }
        (headers, body)
    }

    /// The same as [`envelope_request`] with a JSON body, which is what teku's
    /// validator client posts.
    fn json_envelope_request(included: Option<&str>, body: Vec<u8>) -> (HeaderMap, Vec<u8>) {
        let (mut headers, body) = envelope_request(included, body);
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        (headers, body)
    }

    #[tokio::test]
    async fn an_envelope_is_accepted_as_json_exactly_as_it_is_as_ssz() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        let wait = Duration::from_millis(100);

        let mut published = Vec::new();
        for json in [false, true] {
            let network = Arc::new(RecordingNetwork::default());
            let p2p: RpcToP2PRef = network.clone();
            let (headers, body) = if json {
                json_envelope_request(Some("false"), serde_json::to_vec(&signed).unwrap())
            } else {
                envelope_request(Some("false"), signed.to_ssz())
            };
            let response = post_envelope_waiting(
                &store,
                &p2p,
                &PayloadCache::default(),
                &headers,
                &body,
                wait,
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK, "json: {json}");
            published.push(network.envelopes.lock().unwrap().clone());
        }
        assert_eq!(published[0].len(), 1);
        assert_eq!(published[0], published[1]);

        // The same refusals: a forged signature, and a body that is not an envelope.
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let mut forged = signed.clone();
        forged.signature =
            sign_envelope(&post, produced.block.proposer_index + 1, &produced.envelope);
        let (headers, body) =
            json_envelope_request(Some("false"), serde_json::to_vec(&forged).unwrap());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let (headers, body) = json_envelope_request(Some("false"), b"{\"message\": 1}".to_vec());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(network.envelopes.lock().unwrap().is_empty());
    }

    /// A produced block with no blobs, so the envelope needs no columns.
    fn produced_without_blobs(state: &BeaconState) -> GloasProduced {
        use ethlambda_state_transition::beacon::gloas_block_production::{
            GloasBlockInputs, assemble_gloas_block, gloas_payload_inputs,
            test_support::{payload_for, randao_reveal},
        };
        let requests = ExecutionRequests::default();
        let inputs = gloas_payload_inputs(
            state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        assemble_gloas_block(
            state,
            GloasBlockInputs {
                operations: Default::default(),
                sync_aggregate:
                    ethlambda_state_transition::beacon::block_production::empty_sync_aggregate(),
                randao_reveal: randao_reveal(state),
                graffiti: Bytes32::ZERO,
                attestations: Vec::new(),
                payload_attestations: Vec::new(),
                parent_execution_requests: requests,
                execution_payload: payload_for(&inputs),
                blob_kzg_commitments: Vec::new(),
                execution_requests: ExecutionRequests::default(),
            },
            &config(),
            &PubkeyIndexCache::default(),
            ethlambda_state_transition::beacon::stf::block::BlockProcessingOptions::default(),
        )
        .unwrap()
    }

    /// A sync aggregate of committee `positions` signing `root` under the
    /// state's own domain for slot `state.slot - 1`, the check
    /// `process_sync_aggregate` holds a block's aggregate to.
    fn sync_aggregate_over(state: &BeaconState, root: H256, positions: &[usize]) -> SyncAggregate {
        use ethlambda_state_transition::beacon::helpers::test_state::sign_for;
        let previous_slot = state.slot() - 1;
        let domain = get_domain(
            state,
            constants::DOMAIN_SYNC_COMMITTEE,
            Some(compute_epoch_at_slot(previous_slot)),
        );
        let signing_root = compute_signing_root(root, domain);
        let (committee, _) = state.sync_committees().unwrap();
        let mut aggregate = empty_sync_aggregate();
        let mut signatures = Vec::new();
        for &position in positions {
            let pubkey = committee.pubkeys[position];
            let index = (0..64)
                .find(|&index| state.validator(index).unwrap().pubkey == pubkey)
                .expect("the committee is drawn from the registry");
            signatures.push(sign_for(index as usize, signing_root));
            aggregate.sync_committee_bits.set(position, true).unwrap();
        }
        aggregate.sync_committee_signature = bls::aggregate(&signatures).unwrap();
        aggregate
    }

    /// `assemble` over the fixture's build state with `candidate` pooled.
    fn assembled_with(state: &BeaconState, candidate: Option<SyncAggregate>) -> GloasProduced {
        assembled_from(
            state,
            Candidates {
                attestations: Vec::new(),
                operations: Operations::default(),
                payload_attestations: Vec::new(),
                sync_aggregate: candidate,
            },
        )
    }

    /// `assemble` over the fixture's build state with `candidates` pooled.
    fn assembled_from(state: &BeaconState, candidates: Candidates) -> GloasProduced {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            payload_for, randao_reveal,
        };
        let requests = ExecutionRequests::default();
        let inputs = gloas_payload_inputs(
            state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let built = BuiltGloasPayload {
            execution_payload: payload_for(&inputs),
            block_value: Default::default(),
            blobs_bundle: Default::default(),
            execution_requests: Vec::new(),
            should_override_builder: false,
        };
        let prepared = Prepared {
            state: state.clone(),
            inputs,
            proposer: get_beacon_proposer_index(state).unwrap(),
            head_root: H256::repeat_byte(5),
            head_slot: state.slot() - 1,
            parent_requests: requests.clone(),
            preferences: None,
            options: BlockProcessingOptions::default(),
            pubkey_indices: Default::default(),
        };
        assemble(
            &config(),
            &prepared,
            built,
            requests,
            candidates,
            randao_reveal(state),
            Bytes32::ZERO,
        )
        .unwrap()
    }

    #[test]
    fn a_pooled_proposer_slashing_is_packed_into_the_gloas_body() {
        use ethlambda_state_transition::beacon::{
            gloas_block_production::test_support::state_to_build_on, helpers::test_state::sign_for,
        };
        use ethlambda_types::beacon::containers::shared::{
            BeaconBlockHeader, ProposerSlashing, SignedBeaconBlockHeader,
        };
        let state = state_to_build_on();
        // Not the block's own proposer, which the slashing would leave slashed.
        let proposer = get_beacon_proposer_index(&state).unwrap();
        let offender = (proposer + 1) % state.validator_count() as u64;
        let slot = state.slot() - 1;
        let domain = get_domain(
            &state,
            constants::DOMAIN_BEACON_PROPOSER,
            Some(compute_epoch_at_slot(slot)),
        );
        let signed = |body_byte: u8| {
            let message = BeaconBlockHeader {
                slot,
                proposer_index: offender,
                body_root: H256::repeat_byte(body_byte),
                ..Default::default()
            };
            let signing_root = compute_signing_root(message.hash_tree_root(), domain);
            SignedBeaconBlockHeader {
                message,
                signature: sign_for(offender as usize, signing_root),
            }
        };
        let slashing = ProposerSlashing {
            signed_header_1: signed(1),
            signed_header_2: signed(2),
        };
        // A second, forged copy for another validator: packing drops it.
        let mut forged = slashing.clone();
        forged.signed_header_1.message.proposer_index = (offender + 1) % 64;
        forged.signed_header_2.message.proposer_index = (offender + 1) % 64;
        let produced = assembled_from(
            &state,
            Candidates {
                attestations: Vec::new(),
                operations: Operations {
                    proposer_slashings: vec![slashing.clone(), forged],
                    ..Operations::default()
                },
                payload_attestations: Vec::new(),
                sync_aggregate: None,
            },
        );
        assert_eq!(
            produced.block.body.proposer_slashings.to_vec(),
            vec![slashing]
        );
    }

    /// Gloas applies the parent payload's execution requests before the
    /// block's operations, so a pooled exit for a validator the parent's
    /// full-exit request has already exited would fail the block. Packing
    /// leaves it out, and packs it when the parent carries no such request.
    #[test]
    fn an_exit_the_parent_payload_already_started_is_not_packed() {
        use ethlambda_state_transition::beacon::helpers::test_state::sign_for;
        use ethlambda_types::beacon::containers::{
            electra::WithdrawalRequest,
            shared::{SignedVoluntaryExit, VoluntaryExit},
        };
        use ethlambda_types::beacon::signing::compute_domain;

        // Every validator of the fixture is active since epoch 0; with no
        // `SHARD_COMMITTEE_PERIOD` any of them may exit at the state's epoch.
        let mut config = config();
        config.shard_committee_period = 0;
        let mut state = state_to_build_on();
        let exiting = 3u64;
        let address = ExecutionAddress::repeat_byte(0x42);
        {
            let validator = state.validator_mut(exiting).unwrap();
            let mut credentials = [0u8; 32];
            credentials[0] = constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX;
            credentials[12..].copy_from_slice(&address.0);
            validator.withdrawal_credentials = H256(credentials);
        }
        state.apply_pending_mutations();

        let message = VoluntaryExit {
            epoch: 0,
            validator_index: exiting,
        };
        let domain = compute_domain(
            constants::DOMAIN_VOLUNTARY_EXIT,
            config.capella_fork_version,
            state.genesis_validators_root(),
        );
        let exit = SignedVoluntaryExit {
            message,
            signature: sign_for(
                exiting as usize,
                compute_signing_root(message.hash_tree_root(), domain),
            ),
        };
        let full_exit = WithdrawalRequest {
            source_address: address,
            validator_pubkey: state.validator(exiting).unwrap().pubkey,
            amount: constants::FULL_EXIT_REQUEST_AMOUNT,
        };
        let requests = ExecutionRequests {
            withdrawals: vec![full_exit].into(),
            ..Default::default()
        };

        // The request does exit the validator once applied.
        let mut applied = state.clone();
        apply_parent_execution_payload(
            &mut applied,
            &requests,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        assert_ne!(
            applied.validator(exiting).unwrap().exit_epoch,
            constants::FAR_FUTURE_EPOCH
        );

        let packed_exits = |parent_requests: ExecutionRequests| {
            // Packing reads no payload input.
            let inputs = gloas_payload_inputs(
                &state,
                true,
                &ExecutionRequests::default(),
                &config,
                &PubkeyIndexCache::default(),
            )
            .unwrap();
            let prepared = Prepared {
                state: state.clone(),
                inputs,
                proposer: get_beacon_proposer_index(&state).unwrap(),
                head_root: H256::repeat_byte(5),
                head_slot: state.slot() - 1,
                parent_requests,
                preferences: None,
                options: BlockProcessingOptions::default(),
                pubkey_indices: Default::default(),
            };
            let candidates = Candidates {
                attestations: Vec::new(),
                operations: Operations {
                    voluntary_exits: vec![exit.clone()],
                    ..Operations::default()
                },
                payload_attestations: Vec::new(),
                sync_aggregate: None,
            };
            pack(&config, &prepared, candidates)
                .operations
                .voluntary_exits
        };
        assert_eq!(
            packed_exits(ExecutionRequests::default()),
            vec![exit.clone()]
        );
        assert!(packed_exits(requests).is_empty());
    }

    #[test]
    fn a_pooled_sync_aggregate_is_included_and_a_wrong_one_becomes_the_empty_aggregate() {
        use ethlambda_state_transition::beacon::{
            gloas_block_production::test_support::state_to_build_on,
            helpers::accessors::get_block_root_at_slot,
        };
        let state = state_to_build_on();
        let parent_root = get_block_root_at_slot(&state, state.slot() - 1).unwrap();

        let good = sync_aggregate_over(&state, parent_root, &[0, 1, 2]);
        let produced = assembled_with(&state, Some(good.clone()));
        assert_eq!(produced.block.body.sync_aggregate, good);

        let wrong = sync_aggregate_over(&state, H256::repeat_byte(1), &[0, 1, 2]);
        let produced = assembled_with(&state, Some(wrong));
        assert_eq!(produced.block.body.sync_aggregate, empty_sync_aggregate());

        let produced = assembled_with(&state, None);
        assert_eq!(produced.block.body.sync_aggregate, empty_sync_aggregate());
    }

    fn signed_envelope(
        post: &BeaconState,
        produced: &GloasProduced,
    ) -> SignedExecutionPayloadEnvelope {
        SignedExecutionPayloadEnvelope {
            message: produced.envelope.clone(),
            signature: sign_envelope(post, produced.block.proposer_index, &produced.envelope),
        }
    }

    #[tokio::test]
    async fn a_signed_envelope_for_a_held_block_is_gossiped() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);

        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            Duration::from_millis(100),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let published = network.envelopes.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, signed);
        assert!(published[0].1.is_empty());
    }

    #[test]
    fn broadcast_validation_names_three_levels_and_defaults_to_gossip() {
        assert_eq!(
            EnvelopeValidation::parse(None).unwrap(),
            EnvelopeValidation::Gossip
        );
        for (name, level) in [
            ("gossip", EnvelopeValidation::Gossip),
            ("consensus", EnvelopeValidation::Consensus),
            (
                "consensus_and_equivocation",
                EnvelopeValidation::ConsensusAndEquivocation,
            ),
        ] {
            assert_eq!(EnvelopeValidation::parse(Some(name)).unwrap(), level);
        }
        assert!(EnvelopeValidation::parse(Some("full")).is_err());
    }

    /// An envelope whose `prev_randao` is not its bid's passes the gossip
    /// level, which checks the signature and the bid's builder and block
    /// hash, and is refused, unpublished, at `consensus` and above. A valid
    /// one passes every level.
    #[tokio::test]
    async fn the_consensus_levels_refuse_what_gossip_lets_through() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let valid = signed_envelope(&post, &produced);
        let mut tampered_message = produced.envelope.clone();
        tampered_message.payload.prev_randao = Bytes32::repeat_byte(9);
        let tampered = SignedExecutionPayloadEnvelope {
            signature: sign_envelope(&post, produced.block.proposer_index, &tampered_message),
            message: tampered_message,
        };

        let post_at = |signed: &SignedExecutionPayloadEnvelope, level| {
            let (store, signed) = (store.clone(), signed.clone());
            async move {
                let network = Arc::new(RecordingNetwork::default());
                let p2p: RpcToP2PRef = network.clone();
                let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
                let response = post_envelope_emitting(
                    &store,
                    &p2p,
                    &PayloadCache::default(),
                    None,
                    &headers,
                    &body,
                    Duration::from_millis(100),
                    level,
                )
                .await;
                let published = network.envelopes.lock().unwrap().len();
                (response.status(), published)
            }
        };

        for level in [
            EnvelopeValidation::Gossip,
            EnvelopeValidation::Consensus,
            EnvelopeValidation::ConsensusAndEquivocation,
        ] {
            assert_eq!(
                post_at(&valid, level).await,
                (StatusCode::OK, 1),
                "{level:?}"
            );
        }
        assert_eq!(
            post_at(&tampered, EnvelopeValidation::Gossip).await,
            (StatusCode::OK, 1)
        );
        for level in [
            EnvelopeValidation::Consensus,
            EnvelopeValidation::ConsensusAndEquivocation,
        ] {
            assert_eq!(
                post_at(&tampered, level).await,
                (StatusCode::BAD_REQUEST, 0),
                "{level:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_envelope_for_a_block_that_arrives_late_waits_for_it() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        // The block is imported only after the request is already waiting:
        // an empty store to start with, filled in by a second task.
        let (empty_store, _anchor) = beacon_store_with_config(state.clone(), config());
        let mut late_store = empty_store.clone();
        let block = store.get_signed_block(&root).unwrap().unwrap();
        let importer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            late_store.insert_signed_block(root, block).unwrap();
            late_store.insert_state(root, post).unwrap();
        });

        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
        let response = post_envelope_waiting(
            &empty_store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            Duration::from_secs(5),
        )
        .await;
        importer.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(network.envelopes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_envelope_for_an_unknown_block_is_a_400_after_the_wait() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let post = post_state(&state, &produced.block);
        let signed = signed_envelope(&post, &produced);
        let (store, _anchor) = beacon_store_with_config(state, config());

        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
        let started = Instant::now();
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            Duration::from_millis(150),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert!(network.envelopes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_bad_signature_a_wrong_bid_and_a_wrong_media_type_are_refused() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let cache = PayloadCache::default();
        let wait = Duration::from_millis(100);

        // Signed by someone else.
        let mut forged = signed_envelope(&post, &produced);
        forged.signature =
            sign_envelope(&post, produced.block.proposer_index + 1, &produced.envelope);
        let (headers, body) = envelope_request(Some("false"), forged.to_ssz());
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // A payload other than the one the bid commits to.
        let mut other = signed_envelope(&post, &produced);
        other.message.payload.block_hash = H256::repeat_byte(0x77);
        let (headers, body) = envelope_request(Some("false"), other.to_ssz());
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // Any other content type is a 415 (JSON is accepted, see
        // `an_envelope_is_accepted_as_json_exactly_as_it_is_as_ssz`), and SSZ
        // bytes labelled JSON are not a JSON envelope.
        let signed = signed_envelope(&post, &produced);
        let (mut headers, body) = envelope_request(Some("false"), signed.to_ssz());
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let (mut headers, body) = envelope_request(Some("false"), signed.to_ssz());
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // The blob-data header is required.
        let (headers, body) = envelope_request(None, signed.to_ssz());
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(network.envelopes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_cached_envelope_is_served_for_its_slot_and_root_only() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let root = produced.block.hash_tree_root();
        let slot = produced.block.slot;
        let (store, _anchor) = beacon_store_with_config(state, config());
        let app = routes().with_state(store);
        // The route layer's own cache cannot be reached from here, so the
        // handler is exercised directly through a router with a seeded one.
        let cache = PayloadCache::default();
        cache
            .insert(
                slot,
                root,
                Arc::new(CachedPayload {
                    envelope: produced.envelope.clone(),
                    blobs: Vec::new(),
                    cell_proofs: Vec::new(),
                }),
            )
            .expect("room in the cache");
        let seeded = Router::new()
            .route(
                "/eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}",
                get(get_envelope),
            )
            .layer(Extension(cache));
        let uri = format!(
            "/eth/v1/validator/execution_payload_envelopes/{slot}/0x{}",
            hex::encode(root.0)
        );
        let (status, json) = respond(
            seeded.clone(),
            Request::get(&uri).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["version"], "gloas");
        assert_eq!(
            json["data"]["builder_index"],
            constants::BUILDER_INDEX_SELF_BUILD.to_string()
        );

        let ssz_request = Request::get(&uri)
            .header(header::ACCEPT, "application/octet-stream")
            .body(Body::empty())
            .unwrap();
        let response = seeded.clone().oneshot(ssz_request).await.unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), produced.envelope.to_ssz().as_slice());

        let other = format!(
            "/eth/v1/validator/execution_payload_envelopes/{slot}/0x{}",
            "11".repeat(32)
        );
        let (status, _) = respond(seeded, Request::get(other).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // The unseeded production router answers 404 too.
        let (status, _) = respond(app, Request::get(&uri).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// A block carrying one real blob, its signed envelope, and the body the
    /// stateless form of the publish endpoint takes.
    struct WithBlob {
        state: BeaconState,
        produced: GloasProduced,
        blob: Vec<u8>,
        proofs: Vec<KzgProof>,
    }

    fn with_blob() -> WithBlob {
        use ethlambda_state_transition::beacon::{
            gloas_block_production::test_support::{payload_for, randao_reveal},
            kzg::{blob_to_kzg_commitment, compute_cells_and_kzg_proofs},
        };
        let state = state_to_build_on();
        let mut blob = vec![0u8; ethlambda_types::beacon::preset::BYTES_PER_BLOB];
        for (i, element) in blob.chunks_mut(32).enumerate() {
            element[31] = (i % 100) as u8;
        }
        let commitment = blob_to_kzg_commitment(&blob).unwrap();
        let (_, proofs) = compute_cells_and_kzg_proofs(&blob).unwrap();
        let requests = ExecutionRequests::default();
        let inputs = gloas_payload_inputs(
            &state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let produced = assemble_gloas_block(
            &state,
            GloasBlockInputs {
                operations: Default::default(),
                sync_aggregate:
                    ethlambda_state_transition::beacon::block_production::empty_sync_aggregate(),
                randao_reveal: randao_reveal(&state),
                graffiti: Bytes32::ZERO,
                attestations: Vec::new(),
                payload_attestations: Vec::new(),
                parent_execution_requests: requests,
                execution_payload: payload_for(&inputs),
                blob_kzg_commitments: vec![commitment],
                execution_requests: ExecutionRequests::default(),
            },
            &config(),
            &PubkeyIndexCache::default(),
            ethlambda_state_transition::beacon::stf::block::BlockProcessingOptions::default(),
        )
        .unwrap();
        WithBlob {
            state,
            produced,
            blob,
            proofs: proofs.to_vec(),
        }
    }

    #[tokio::test]
    async fn json_envelope_contents_carry_the_blobs_and_are_checked_like_ssz() {
        let WithBlob {
            state,
            produced,
            blob,
            proofs,
        } = with_blob();
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        let wait = Duration::from_millis(100);
        let contents = |blob: &[u8]| GloasSignedEnvelopeContents {
            signed_execution_payload_envelope: signed.clone(),
            kzg_proofs: CellKzgProofs::try_from(proofs.clone()).unwrap(),
            blobs: blobs_list(vec![blob.to_vec()]).unwrap(),
        };
        let send = |network: Arc<RecordingNetwork>, contents: GloasSignedEnvelopeContents| {
            let store = store.clone();
            async move {
                let p2p: RpcToP2PRef = network;
                let (headers, body) =
                    json_envelope_request(Some("true"), serde_json::to_vec(&contents).unwrap());
                post_envelope_waiting(
                    &store,
                    &p2p,
                    &PayloadCache::default(),
                    &headers,
                    &body,
                    wait,
                )
                .await
            }
        };

        let network = Arc::new(RecordingNetwork::default());
        let response = send(network.clone(), contents(&blob)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            network.envelopes.lock().unwrap()[0].1.len(),
            ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS
        );

        let mut tampered = blob.clone();
        tampered[63] ^= 1;
        let rejected = Arc::new(RecordingNetwork::default());
        let response = send(rejected.clone(), contents(&tampered)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(rejected.envelopes.lock().unwrap().is_empty());
    }

    #[test]
    fn the_block_and_envelope_contents_round_trip_through_json() {
        let WithBlob {
            state,
            produced,
            blob,
            proofs,
        } = with_blob();
        let signature = sign_block(&state, &produced.block);
        let (_store, _root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        let contents = GloasSignedEnvelopeContents {
            signed_execution_payload_envelope: signed,
            kzg_proofs: CellKzgProofs::try_from(proofs.clone()).unwrap(),
            blobs: blobs_list(vec![blob.clone()]).unwrap(),
        };
        let back: GloasSignedEnvelopeContents =
            serde_json::from_slice(&serde_json::to_vec(&contents).unwrap()).unwrap();
        assert_eq!(back, contents);

        let block_contents = GloasBlockContents {
            block: produced.block.clone(),
            execution_payload_envelope: produced.envelope.clone(),
            kzg_proofs: CellKzgProofs::try_from(proofs).unwrap(),
            blobs: blobs_list(vec![blob]).unwrap(),
        };
        let back: GloasBlockContents =
            serde_json::from_slice(&serde_json::to_vec(&block_contents).unwrap()).unwrap();
        assert_eq!(back, block_contents);
    }

    #[tokio::test]
    async fn an_envelope_with_blobs_gossips_every_column_and_verifies_only_blobs_in_the_body() {
        let WithBlob {
            state,
            produced,
            blob,
            proofs,
        } = with_blob();
        let signature = sign_block(&state, &produced.block);
        let (store, root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        let wait = Duration::from_millis(100);
        let contents = |blob: &[u8]| GloasSignedEnvelopeContents {
            signed_execution_payload_envelope: signed.clone(),
            kzg_proofs: CellKzgProofs::try_from(proofs.clone()).unwrap(),
            blobs: blobs_list(vec![blob.to_vec()]).unwrap(),
        };

        // Stateless: the blobs travel with the envelope.
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let (headers, body) = envelope_request(Some("true"), contents(&blob).to_ssz());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        {
            let published = network.envelopes.lock().unwrap();
            assert_eq!(published.len(), 1);
            assert_eq!(
                published[0].1.len(),
                ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS
            );
        }

        // A different blob under the same proofs does not verify.
        let mut tampered = blob.clone();
        tampered[63] ^= 1;
        let rejected = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = rejected.clone();
        let (headers, body) = envelope_request(Some("true"), contents(&tampered).to_ssz());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // Stateful: nothing cached means a 400, and the cached blobs are used when present.
        let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let cache = PayloadCache::default();
        cache
            .insert(
                produced.block.slot,
                root,
                Arc::new(CachedPayload {
                    envelope: produced.envelope.clone(),
                    blobs: vec![blob],
                    cell_proofs: proofs.clone(),
                }),
            )
            .expect("room in the cache");
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(rejected.envelopes.lock().unwrap().len(), 1);

        // A cached blob is this node's execution client's: its proofs are not
        // verified again, so even the tampered one is gossiped as built.
        let trusted = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = trusted.clone();
        let cache = PayloadCache::default();
        cache
            .insert(
                produced.block.slot,
                root,
                Arc::new(CachedPayload {
                    envelope: produced.envelope.clone(),
                    blobs: vec![tampered],
                    cell_proofs: proofs,
                }),
            )
            .expect("room in the cache");
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::OK);
        let published = trusted.envelopes.lock().unwrap();
        assert_eq!(
            published[0].1.len(),
            ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS
        );
    }
}

#[cfg(test)]
#[path = "builder_market_tests.rs"]
mod builder_market_tests;
