//! `/eth/v2/beacon/blocks/{block_id}`, its `/root` and `/attestations`
//! siblings, and the blinded form `/eth/v1/beacon/blinded_blocks/{block_id}`.
//!
//! Only blocks admitted to fork choice are served
//! (`Store::get_admitted_block`). A block waiting for its parent or its columns
//! is stored under its root like any other, but nothing has run it yet, so
//! asking for that root is a `404` until it is imported.

use axum::{
    Extension, Router,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_storage::Store;
use ethlambda_types::{
    beacon::{
        blinded::BlindedBlock, containers::SignedBeaconBlock, fork::ForkName, serde_helpers::seq,
    },
    primitives::H256,
};
use serde::{Serialize, ser::Error as _};

use crate::{
    beacon::{
        ApiError, Envelope, Flagged, accepted_encoding, admission::RpcAdmission,
        encoded_body_response, encoded_response, to_json_bytes,
    },
    shared::{
        block_id::BlockId,
        content::{Encoding, with_consensus_version},
    },
};

pub(crate) fn routes() -> Router<Store> {
    // The root and the attestations answer JSON only.
    Router::new()
        .route("/eth/v1/beacon/blocks/{block_id}/root", get(get_block_root))
        .route(
            "/eth/v2/beacon/blocks/{block_id}/attestations",
            get(get_block_attestations),
        )
        .route_layer(axum::middleware::from_fn(super::json_only))
        .route("/eth/v2/beacon/blocks/{block_id}", get(get_block))
        .route(
            "/eth/v1/beacon/blinded_blocks/{block_id}",
            get(get_blinded_block),
        )
}

/// A block's attestations in its own fork's shape: phase0's through deneb,
/// electra's (committee bits) in electra and fulu, gloas's progressive list
/// of the same container in gloas and heze, and PQ's own aggregates (each
/// with its leanXMSS proof) in PQ. Serialized straight from the block.
struct BlockAttestations<'a>(&'a SignedBeaconBlock);

impl Serialize for BlockAttestations<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            SignedBeaconBlock::Phase0(block) => {
                seq::serialize(&block.message.body.attestations, serializer)
            }
            SignedBeaconBlock::Altair(block) => {
                seq::serialize(&block.message.body.attestations, serializer)
            }
            SignedBeaconBlock::Bellatrix(block) => {
                seq::serialize(&block.message.body.attestations, serializer)
            }
            SignedBeaconBlock::Capella(block) => {
                seq::serialize(&block.message.body.attestations, serializer)
            }
            SignedBeaconBlock::Deneb(block) => {
                seq::serialize(&block.message.body.attestations, serializer)
            }
            SignedBeaconBlock::Electra(block) | SignedBeaconBlock::Fulu(block) => {
                seq::serialize(&block.message.body.attestations, serializer)
            }
            SignedBeaconBlock::Gloas(block) => {
                seq::serialize(&block.message.body.attestations, serializer)
            }
            SignedBeaconBlock::Heze(block) => {
                seq::serialize(&block.message.body.attestations, serializer)
            }
            SignedBeaconBlock::Pq(block) => {
                seq::serialize(&block.message.body.attestations, serializer)
            }
            SignedBeaconBlock::Lean(_) => Err(S::Error::custom("a lean block in a beacon store")),
        }
    }
}

/// Run `answer`, which reads a block, on the blocking pool under the API's
/// job gate: every route here but `/root` reads the whole block, which can
/// run to megabytes, and decodes it (all but the SSZ block, served as
/// stored), and `/root` decodes one too for a block the summary index does
/// not cover yet, so none of it runs on the async runtime.
async fn on_blocking_pool<F>(admission: Option<Extension<RpcAdmission>>, answer: F) -> Response
where
    F: FnOnce() -> Response + Send + 'static,
{
    match RpcAdmission::of(admission).jobs.run_blocking(answer).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

/// `GET /eth/v2/beacon/blocks/{block_id}/attestations`: the attestations the
/// block carries, versioned by its fork. JSON only, as specified.
async fn get_block_attestations(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    on_blocking_pool(admission, move || block_attestations(&store, &block_id)).await
}

fn block_attestations(store: &Store, block_id: &str) -> Response {
    let (root, block) = match load(store, block_id) {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    let finalized = match is_finalized(store, root, block.slot()) {
        Ok(finalized) => finalized,
        Err(err) => return err.into_response(),
    };
    let fork = block.fork_name();
    let response = crate::json_response(Envelope {
        version: fork.as_str(),
        execution_optimistic: crate::shared::optimistic::block_is_optimistic(store, root),
        finalized,
        data: BlockAttestations(&block),
    });
    with_consensus_version(response, fork)
}

/// `GET /eth/v1/beacon/blinded_blocks/{block_id}`: the stored block with its
/// execution payload replaced by the payload's header, JSON or SSZ, tagged
/// with its fork. Phase0 and altair blocks have no payload and are served
/// whole. A gloas block has no blinded form, so is a `400`, as the
/// deprecated endpoint's own description has it (through fulu only).
///
/// The block is read, its payload hashed into a header and the answer encoded
/// on the blocking pool under the API's job gate: blinding hashes every
/// transaction of the payload.
async fn get_blinded_block(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    let encoding = match accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let encoded = RpcAdmission::of(admission)
        .jobs
        .run_blocking(move || blinded_block_body(&store, &block_id, encoding))
        .await;
    match encoded {
        Ok(Ok((bytes, fork))) => with_consensus_version(encoded_response(bytes, encoding), fork),
        Ok(Err(err)) | Err(err) => err.into_response(),
    }
}

/// [`get_blinded_block`]'s body and the fork it was encoded under.
fn blinded_block_body(
    store: &Store,
    block_id: &str,
    encoding: Encoding,
) -> Result<(Vec<u8>, ForkName), ApiError> {
    let (root, block) = load(store, block_id)?;
    let blinded = BlindedBlock::of(&block).ok_or(ApiError::BadRequest(
        "blocks from Gloas on have no blinded form",
    ))?;
    let fork = blinded.fork_name();
    let bytes = match encoding {
        Encoding::Ssz => blinded.to_ssz(),
        Encoding::Json => to_json_bytes(&Envelope {
            version: fork.as_str(),
            execution_optimistic: crate::shared::optimistic::block_is_optimistic(store, root),
            finalized: is_finalized(store, root, block.slot())?,
            data: &blinded,
        })?,
    };
    Ok((bytes, fork))
}

/// Resolve `block_id` and load the admitted block it names.
///
/// Shared by every handler here that needs the whole block, so the id
/// semantics are written once.
pub(crate) fn load(store: &Store, block_id: &str) -> Result<(H256, SignedBeaconBlock), ApiError> {
    let id = BlockId::parse(block_id)?;
    let root = id.resolve_beacon(store)?;
    let block = store
        .get_admitted_block(&root)
        .map_err(|err| read_failed(root, err))?
        .ok_or(ApiError::NotFound("block not found"))?;
    Ok((root, block))
}

/// Resolve `block_id` and read the slot and fork of the block it names, off
/// its summary row (`Store::api_indexed_block_summary`, ~200 bytes), the
/// block decoded only when the index does not cover it yet. For a handler
/// that needs nothing else of the block: decoding one runs to megabytes.
/// A root that names no admitted block is a `404` either way.
pub(crate) fn locate(store: &Store, block_id: &str) -> Result<(H256, u64, ForkName), ApiError> {
    let root = BlockId::parse(block_id)?.resolve_beacon(store)?;
    match store
        .api_indexed_block_summary(&root)
        .map_err(|err| read_failed(root, err))?
    {
        Some(summary) => Ok((root, summary.slot, summary.fork)),
        None => {
            let block = store
                .get_admitted_block(&root)
                .map_err(|err| read_failed(root, err))?
                .ok_or(ApiError::NotFound("block not found"))?;
            Ok((root, block.slot(), block.fork_name()))
        }
    }
}

fn read_failed(root: H256, err: ethlambda_storage::Error) -> ApiError {
    tracing::warn!(%err, %root, "Reading a block for the Beacon API failed");
    ApiError::Internal("store read failed")
}

async fn get_block(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    let encoding = match accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    block_response(store, &RpcAdmission::of(admission), block_id, encoding)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

/// The most bytes a block's body may take and still be held under a `jobs`
/// permit alone, as short validator lists are. A payload's transactions and a
/// block's execution requests can take one to megabytes, which would then stay
/// in memory, unadmitted, for as long as the client takes to read it.
const MAX_BLOCK_BYTES_WITHOUT_MEMORY_GATE: usize = 512 * 1024;

/// What the first read of a block decides: the finished body, or that it is too
/// long to encode without a medium-response permit, in which case nothing of it
/// is held while the request waits for one.
enum BlockBody {
    Encoded(Vec<u8>, ForkName),
    Large(H256),
}

async fn block_response(
    store: Store,
    admission: &RpcAdmission,
    block_id: String,
    encoding: Encoding,
) -> Result<Response, ApiError> {
    let reader = store.clone();
    let body = admission
        .jobs
        .run_blocking(move || {
            let root = BlockId::parse(&block_id)?.resolve_beacon(&reader)?;
            // A parked block is as unknown as any other root before its length
            // can pick a gate: otherwise a long one, refused by a full gate,
            // would tell it apart.
            let ssz_bytes = reader
                .admitted_block_ssz_len(&root)
                .map_err(|err| read_failed(root, err))?
                .ok_or(ApiError::NotFound("block not found"))?;
            // JSON writes each byte as two hex digits.
            let bytes = match encoding {
                Encoding::Ssz => ssz_bytes,
                Encoding::Json => ssz_bytes.saturating_mul(2),
            };
            if bytes > MAX_BLOCK_BYTES_WITHOUT_MEMORY_GATE {
                return Ok(BlockBody::Large(root));
            }
            let (bytes, fork) = block_body(&reader, root, encoding)?;
            Ok::<_, ApiError>(BlockBody::Encoded(bytes, fork))
        })
        .await??;
    let (body, fork) = match body {
        BlockBody::Encoded(bytes, fork) => (bytes.into(), fork),
        BlockBody::Large(root) => {
            admission
                .run_medium_body_with(move || block_body(&store, root, encoding))
                .await?
        }
    };
    Ok(with_consensus_version(
        encoded_body_response(body, encoding),
        fork,
    ))
}

/// The encoded body of the admitted block at `root`, and its fork.
fn block_body(
    store: &Store,
    root: H256,
    encoding: Encoding,
) -> Result<(Vec<u8>, ForkName), ApiError> {
    if encoding == Encoding::Ssz {
        return load_ssz(store, root);
    }
    let block = store
        .get_admitted_block(&root)
        .map_err(|err| read_failed(root, err))?
        .ok_or(ApiError::NotFound("block not found"))?;
    let fork = block.fork_name();
    let bytes = to_json_bytes(&Envelope {
        version: fork.as_str(),
        execution_optimistic: crate::shared::optimistic::block_is_optimistic(store, root),
        finalized: is_finalized(store, root, block.slot())?,
        data: block,
    })?;
    Ok((bytes, fork))
}

/// The SSZ of the admitted block at `root` as it is stored, with the fork its
/// row is tagged with (`Store::get_signed_block_raw_ssz`).
///
/// The SSZ answer is the stored encoding itself, so it is served without
/// encoding the block again: the same bytes `load` and `to_ssz()` would give.
/// The store serves a row only once it decodes (a repeat read of a row it
/// already decoded is a byte comparison), so a row whose tag does not name a
/// beacon fork, or whose bytes do not decode, is a `500` here as on `load`.
fn load_ssz(store: &Store, root: H256) -> Result<(Vec<u8>, ForkName), ApiError> {
    let (fork, bytes) = store
        .get_admitted_block_raw_ssz(&root)
        .map_err(|err| read_failed(root, err))?
        .ok_or(ApiError::NotFound("block not found"))?;
    Ok((bytes, fork))
}

async fn get_block_root(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    on_blocking_pool(admission, move || block_root_response(&store, &block_id)).await
}

/// The `data` of `GET /eth/v1/beacon/blocks/{block_id}/root`.
#[derive(Serialize)]
struct RootData {
    root: H256,
}

fn block_root_response(store: &Store, block_id: &str) -> Response {
    match block_root_body(store, block_id) {
        Ok(body) => crate::beacon::body_response(body.into(), crate::JSON_CONTENT_TYPE),
        Err(err) => err.into_response(),
    }
}

/// The root's answer needs nothing of the block but its slot (for
/// `finalized`), which [`locate`] reads off the block's summary row.
fn block_root_body(store: &Store, block_id: &str) -> Result<Vec<u8>, ApiError> {
    let (root, slot, _fork) = locate(store, block_id)?;
    to_json_bytes(&Flagged {
        execution_optimistic: crate::shared::optimistic::block_is_optimistic(store, root),
        finalized: is_finalized(store, root, slot)?,
        data: RootData { root },
    })
}

/// Whether the block `root` at `slot` is finalized: at or below the finalized
/// checkpoint **and** on the finalized chain (`Store::is_beacon_block_finalized`).
/// A block on a branch that lost stays in storage below finality, and is not
/// finalized however old it gets. A failed read is a `500`.
pub(crate) fn is_finalized(store: &Store, root: H256, slot: u64) -> Result<bool, ApiError> {
    store.is_beacon_block_finalized(&root, slot).map_err(|err| {
        tracing::warn!(%err, %root, "Reading finality for the Beacon API failed");
        ApiError::Internal("store read failed")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::beacon_fixture;
    use axum::{body::Body, http::Request, http::StatusCode};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    const ANCHOR_SLOT: u64 = 64;

    async fn get(uri: &str, accept: Option<&str>) -> axum::response::Response {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let app = routes().with_state(fixture.store);
        let mut request = Request::builder().uri(uri);
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        app.oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_block_by_slot_comes_back_as_json_by_default() {
        let response = get("/eth/v2/beacon/blocks/65", None).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["data"]["message"]["slot"], "65", "integers are quoted");
        assert_eq!(json["execution_optimistic"], false);
        assert_eq!(json["version"], "phase0");
    }

    #[tokio::test]
    async fn the_same_block_comes_back_as_ssz_on_request() {
        let response = get("/eth/v2/beacon/blocks/65", Some("application/octet-stream")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap(),
            crate::SSZ_CONTENT_TYPE
        );
        assert_eq!(
            response.headers().get("eth-consensus-version").unwrap(),
            "phase0"
        );
    }

    #[tokio::test]
    async fn named_ids_resolve() {
        // `head` is the child; `finalized` and `justified` are the anchor,
        // which is what `init_beacon` seeds both checkpoints with.
        let head = get("/eth/v2/beacon/blocks/head", None).await;
        assert_eq!(head.status(), StatusCode::OK);
        let body = head.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["data"]["message"]["slot"], "65");

        let finalized = get("/eth/v2/beacon/blocks/finalized", None).await;
        assert_eq!(finalized.status(), StatusCode::OK);
        let body = finalized.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["data"]["message"]["slot"], "64");
        assert_eq!(json["finalized"], true, "the anchor is the finalized block");
    }

    #[tokio::test]
    async fn a_malformed_id_is_a_400_and_an_absent_one_a_404() {
        assert_eq!(
            get("/eth/v2/beacon/blocks/nope", None).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            get("/eth/v2/beacon/blocks/999999", None).await.status(),
            StatusCode::NOT_FOUND
        );
    }

    /// The anchor's own slot resolves, even though `BlockRoots` never holds it.
    ///
    /// This is the slot `bin/ethlambda/src/checkpoint_sync.rs` asks a peer for
    /// right after reading its finalized state, so a 404 here makes this node
    /// unusable as a checkpoint-sync source. Found against a real mainnet
    /// pair: before the fallback in `resolve_beacon`, a second node syncing
    /// from a first died with "peer served no block at the anchor slot".
    #[tokio::test]
    async fn the_anchors_own_slot_resolves_through_the_named_roots() {
        let response = get("/eth/v2/beacon/blocks/64", None).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["data"]["message"]["slot"], "64");
    }

    /// A slot the store genuinely has nothing at is still a 404. The fallback
    /// accepts a named root only when that root's block really sits at the
    /// slot asked for, so it cannot answer with the anchor for another slot.
    #[tokio::test]
    async fn a_slot_below_the_anchor_is_still_absent() {
        assert_eq!(
            get("/eth/v2/beacon/blocks/63", None).await.status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn a_block_by_root_resolves() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let uri = format!("/eth/v2/beacon/blocks/0x{:x}", fixture.anchor_root);
        let app = routes().with_state(fixture.store);
        let response = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["data"]["message"]["slot"], "64");
    }

    #[tokio::test]
    async fn the_root_endpoint_returns_the_resolved_root() {
        let response = get("/eth/v1/beacon/blocks/65/root", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["data"]["root"].as_str().unwrap().starts_with("0x"));
    }

    async fn send(
        store: &Store,
        uri: &str,
        accept: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, axum::body::Bytes) {
        let mut request = Request::builder().uri(uri);
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        let response = routes()
            .with_state(store.clone())
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        (
            status,
            headers,
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    }

    fn json(body: &[u8]) -> serde_json::Value {
        serde_json::from_slice(body).unwrap()
    }

    fn electra_block(fulu: bool, attestations: usize) -> SignedBeaconBlock {
        use ethlambda_types::beacon::containers::electra;
        let mut body = electra::BeaconBlockBody::empty();
        body.execution_payload.block_hash = H256::repeat_byte(0x10);
        let attestation = electra::Attestation {
            aggregation_bits: electra::AggregationBits::with_length(3).unwrap(),
            data: Default::default(),
            signature: Default::default(),
            committee_bits: {
                let mut bits = electra::CommitteeBits::default();
                bits.set(2, true).unwrap();
                bits
            },
        };
        body.attestations = vec![attestation; attestations].try_into().unwrap();
        let signed = electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: 70,
                proposer_index: 3,
                parent_root: H256::repeat_byte(1),
                state_root: H256::repeat_byte(2),
                body,
            },
            signature: Default::default(),
        };
        if fulu {
            SignedBeaconBlock::Fulu(signed)
        } else {
            SignedBeaconBlock::Electra(signed)
        }
    }

    /// One block of each fork from bellatrix to fulu, payload set apart.
    fn payload_blocks() -> Vec<SignedBeaconBlock> {
        use ethlambda_types::beacon::containers::{bellatrix, capella, deneb};
        let mut bellatrix_body = bellatrix::BeaconBlockBody::empty();
        bellatrix_body.execution_payload.block_hash = H256::repeat_byte(0xb1);
        let mut capella_body = capella::BeaconBlockBody::empty();
        capella_body.execution_payload.block_hash = H256::repeat_byte(0xc1);
        let mut deneb_body = deneb::BeaconBlockBody::empty();
        deneb_body.execution_payload.block_hash = H256::repeat_byte(0xd1);
        deneb_body.blob_kzg_commitments = vec![Default::default()].try_into().unwrap();
        vec![
            SignedBeaconBlock::Bellatrix(bellatrix::SignedBeaconBlock {
                message: bellatrix::BeaconBlock {
                    slot: 66,
                    proposer_index: 0,
                    parent_root: H256::repeat_byte(1),
                    state_root: H256::ZERO,
                    body: bellatrix_body,
                },
                signature: Default::default(),
            }),
            SignedBeaconBlock::Capella(capella::SignedBeaconBlock {
                message: capella::BeaconBlock {
                    slot: 67,
                    proposer_index: 0,
                    parent_root: H256::repeat_byte(1),
                    state_root: H256::ZERO,
                    body: capella_body,
                },
                signature: Default::default(),
            }),
            SignedBeaconBlock::Deneb(deneb::SignedBeaconBlock {
                message: deneb::BeaconBlock {
                    slot: 68,
                    proposer_index: 0,
                    parent_root: H256::repeat_byte(1),
                    state_root: H256::ZERO,
                    body: deneb_body,
                },
                signature: Default::default(),
            }),
            electra_block(false, 0),
            electra_block(true, 0),
        ]
    }

    /// The SSZ answer is the stored encoding served as it is: for a block of
    /// every fork, byte for byte `to_ssz()` of the block, under its fork's
    /// `Eth-Consensus-Version`, and the same bytes by root and by slot. A row
    /// whose tag names no beacon fork (unknown, lean's, or no row bytes at
    /// all) is a `500`, never bytes served under a guessed fork; the JSON
    /// answer, which decodes, refuses the same rows.
    #[tokio::test]
    async fn an_ssz_block_is_its_stored_encoding_and_a_bad_tag_a_500() {
        use ethlambda_storage::{StorageBackend, Table, backend::InMemoryBackend};
        use ethlambda_types::beacon::containers::altair;
        use libssz::SszEncode as _;
        use std::sync::Arc;

        const SSZ: &str = "application/octet-stream";
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::default());
        let fixture = crate::test_utils::beacon_fixture_on(Arc::clone(&backend), ANCHOR_SLOT);
        let mut store = fixture.store.clone();
        let head = store.get_signed_block(&fixture.head_root).unwrap().unwrap();
        let altair = SignedBeaconBlock::Altair(altair::SignedBeaconBlock {
            message: altair::BeaconBlock {
                slot: 70,
                proposer_index: 3,
                parent_root: H256::repeat_byte(1),
                state_root: H256::repeat_byte(2),
                body: altair::BeaconBlockBody::default(),
            },
            signature: Default::default(),
        });
        let gloas = crate::test_utils::gloas_beacon_block(
            71,
            H256::repeat_byte(1),
            H256::repeat_byte(3),
            H256::repeat_byte(4),
        );
        let mut blocks = vec![head, altair, gloas];
        blocks.extend(payload_blocks());
        let mut forks = std::collections::BTreeSet::new();
        for block in &blocks {
            let root = block.message_hash_tree_root();
            if root != fixture.head_root {
                store.insert_signed_block(root, block.clone()).unwrap();
            }
            let fork = block.fork_name();
            forks.insert(fork);
            let (status, headers, ssz) = send(
                &store,
                &format!("/eth/v2/beacon/blocks/0x{root:x}"),
                Some(SSZ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{fork}");
            assert_eq!(headers.get("eth-consensus-version").unwrap(), fork.as_str());
            assert_eq!(
                headers.get(axum::http::header::CONTENT_TYPE).unwrap(),
                crate::SSZ_CONTENT_TYPE
            );
            assert_eq!(ssz.as_ref(), block.to_ssz().as_slice(), "{fork}");
        }
        assert_eq!(forks.len(), 8, "every beacon fork: {forks:?}");
        let (status, headers, by_slot) = send(&store, "/eth/v2/beacon/blocks/65", Some(SSZ)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get("eth-consensus-version").unwrap(), "phase0");
        assert_eq!(by_slot.as_ref(), blocks[0].to_ssz().as_slice());

        let absent = format!("/eth/v2/beacon/blocks/0x{:x}", H256::repeat_byte(0x99));
        assert_eq!(
            send(&store, &absent, Some(SSZ)).await.0,
            StatusCode::NOT_FOUND
        );

        let head = format!("/eth/v2/beacon/blocks/0x{:x}", fixture.head_root);
        let payload = blocks[0].to_ssz();
        let unknown_tag = [&[0xee_u8][..], &payload].concat();
        let lean_tag = [&[ForkName::Lean.selector()][..], &payload].concat();
        for row in [unknown_tag, lean_tag, Vec::new()] {
            let mut batch = backend.begin_write().unwrap();
            batch
                .put_batch(
                    Table::BlockHeaders,
                    vec![(fixture.head_root.to_ssz(), row.clone())],
                )
                .unwrap();
            batch.commit().unwrap();
            let (status, _, body) = send(&store, &head, Some(SSZ)).await;
            assert_eq!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{:?}: {}",
                row.first(),
                String::from_utf8_lossy(&body)
            );
            assert_eq!(
                send(&store, &head, None).await.0,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{:?}",
                row.first()
            );
        }
    }

    #[tokio::test]
    async fn block_attestations_come_in_their_forks_shape() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        let (status, headers, body) =
            send(&store, "/eth/v2/beacon/blocks/head/attestations", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get("eth-consensus-version").unwrap(), "phase0");
        let phase0 = json(&body);
        assert_eq!(phase0["version"], "phase0");
        assert_eq!(phase0["data"], serde_json::json!([]));
        assert_eq!(phase0["finalized"], false);

        let electra = electra_block(false, 2);
        let root = electra.message_hash_tree_root();
        store.insert_signed_block(root, electra).unwrap();
        let (_, headers, body) = send(
            &store,
            &format!("/eth/v2/beacon/blocks/0x{root:x}/attestations"),
            None,
        )
        .await;
        assert_eq!(headers.get("eth-consensus-version").unwrap(), "electra");
        let electra = json(&body);
        assert_eq!(electra["data"].as_array().unwrap().len(), 2);
        assert!(
            electra["data"][0]["committee_bits"].is_string(),
            "electra's container: {}",
            electra["data"][0]
        );

        let gloas = crate::test_utils::gloas_fixture();
        let (g1, _) = gloas.g1;
        let (_, headers, body) = send(
            &gloas.store,
            &format!("/eth/v2/beacon/blocks/0x{g1:x}/attestations"),
            None,
        )
        .await;
        assert_eq!(headers.get("eth-consensus-version").unwrap(), "gloas");
        assert_eq!(json(&body)["version"], "gloas");
    }

    /// Bellatrix through fulu come back with their payload's header in its
    /// place, JSON or SSZ, keeping the block's root; phase0 whole; gloas is a
    /// `400`.
    #[tokio::test]
    async fn blinded_blocks_carry_the_payload_header_through_fulu() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        for block in payload_blocks() {
            let root = block.message_hash_tree_root();
            let fork = block.fork_name();
            let expected_hash = block.execution_block_hash().unwrap();
            let blinded = ethlambda_types::beacon::blinded::BlindedBlock::of(&block).unwrap();
            store.insert_signed_block(root, block).unwrap();
            let uri = format!("/eth/v1/beacon/blinded_blocks/0x{root:x}");

            let (status, headers, body) = send(&store, &uri, None).await;
            assert_eq!(status, StatusCode::OK, "{fork}");
            assert_eq!(headers.get("eth-consensus-version").unwrap(), fork.as_str());
            let body = json(&body);
            assert_eq!(body["version"], fork.as_str());
            let message = &body["data"]["message"];
            assert_eq!(
                message["body"]["execution_payload_header"]["block_hash"],
                format!("0x{expected_hash:x}"),
                "{fork}"
            );
            assert!(message["body"].get("execution_payload").is_none(), "{fork}");

            let (status, headers, ssz) = send(&store, &uri, Some("application/octet-stream")).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers.get("eth-consensus-version").unwrap(), fork.as_str());
            assert_eq!(ssz.as_ref(), blinded.to_ssz().as_slice(), "{fork}");
            assert_eq!(blinded.message_hash_tree_root(), root, "{fork}");
        }

        let (status, _, body) = send(&store, "/eth/v1/beacon/blinded_blocks/head", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json(&body)["version"], "phase0", "served whole");
        let (status, _, _) = send(
            &store,
            "/eth/v1/beacon/blinded_blocks/head",
            Some("text/html"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE);

        let gloas = crate::test_utils::gloas_fixture();
        let (g1, _) = gloas.g1;
        let (status, _, _) = send(
            &gloas.store,
            &format!("/eth/v1/beacon/blinded_blocks/0x{g1:x}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// A block waiting for its parent or its columns is stored under its root,
    /// and no route says so until it is imported.
    #[tokio::test]
    async fn a_parked_block_is_a_404_until_it_is_imported() {
        let mut store = beacon_fixture(ANCHOR_SLOT).store;
        let parked = crate::test_utils::phase0_beacon_block(70, H256::repeat_byte(0xee));
        let root = parked.message_hash_tree_root();
        store.insert_pending_block(root, parked.clone()).unwrap();
        assert!(store.has_block(&root), "stored all the same");
        let uris = [
            format!("/eth/v2/beacon/blocks/0x{root:x}"),
            format!("/eth/v1/beacon/blinded_blocks/0x{root:x}"),
            format!("/eth/v1/beacon/blocks/0x{root:x}/root"),
            format!("/eth/v2/beacon/blocks/0x{root:x}/attestations"),
        ];
        for uri in &uris {
            let (status, _, _) = send(&store, uri, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        }
        let ssz = Some("application/octet-stream");
        let (status, _, _) = send(&store, &uris[0], ssz).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        store.insert_signed_block(root, parked).unwrap();
        for uri in &uris {
            let (status, _, _) = send(&store, uri, None).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
        }
        let (status, _, _) = send(&store, &uris[0], ssz).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// A block whose body would be long is held under a medium-response permit
    /// until it is dropped, in whichever encoding it is long; any other is
    /// served with that gate full.
    #[tokio::test]
    async fn a_long_block_holds_memory_admission_until_it_is_dropped() {
        use crate::beacon::admission::Gate;
        use ethlambda_types::beacon::containers::electra;
        let mut store = beacon_fixture(ANCHOR_SLOT).store;
        let mut block_with = |transaction_bytes: usize| {
            let mut body = electra::BeaconBlockBody::empty();
            body.execution_payload.transactions =
                vec![vec![7u8; transaction_bytes].try_into().unwrap()]
                    .try_into()
                    .unwrap();
            let block = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
                message: electra::BeaconBlock {
                    slot: 70,
                    proposer_index: 1,
                    parent_root: H256::repeat_byte(1),
                    state_root: H256::ZERO,
                    body,
                },
                signature: Default::default(),
            });
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block.clone()).unwrap();
            (root, block)
        };
        let (short, _) = block_with(1000);
        // Past the bound as JSON, within it as SSZ.
        let (middling, _) = block_with(300 * 1024);
        let (long, long_block) = block_with(600 * 1024);
        let admission = RpcAdmission {
            medium_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::default()
        };
        let app = routes()
            .with_state(store)
            .layer(Extension(admission.clone()));
        let get = |root: H256, accept: &'static str| {
            let request = Request::builder()
                .uri(format!("/eth/v2/beacon/blocks/0x{root:x}"))
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap() }
        };
        const JSON: &str = "application/json";
        const SSZ: &str = "application/octet-stream";
        for (root, accept, is_long) in [
            (short, JSON, false),
            (short, SSZ, false),
            (middling, JSON, true),
            (middling, SSZ, false),
            (long, JSON, true),
            (long, SSZ, true),
        ] {
            let held = admission.medium_responses.try_enter().unwrap();
            let status = get(root, accept).await.status();
            let expected = if is_long {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::OK
            };
            assert_eq!(status, expected, "{root} {accept}");
            drop(held);

            let response = get(root, accept).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers()["eth-consensus-version"],
                "fulu",
                "{root} {accept}"
            );
            assert_eq!(
                admission.medium_responses.available(),
                usize::from(!is_long)
            );
            drop(response);
            assert_eq!(admission.medium_responses.available(), 1);
        }
        let body = get(long, SSZ).await.into_body().collect().await.unwrap();
        assert_eq!(body.to_bytes(), long_block.to_ssz());
    }

    /// A long block waiting to be imported is a `404` like an unknown root,
    /// with the gate its length would pick full: whether it is stored is
    /// asked before its length picks a gate, so no answer tells it apart.
    #[tokio::test]
    async fn a_long_parked_block_is_as_unknown_as_any_root() {
        use crate::beacon::admission::Gate;
        use ethlambda_types::beacon::containers::electra;
        let mut store = beacon_fixture(ANCHOR_SLOT).store;
        let mut body = electra::BeaconBlockBody::empty();
        body.execution_payload.transactions = vec![vec![7u8; 600 * 1024].try_into().unwrap()]
            .try_into()
            .unwrap();
        let parked = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: 70,
                proposer_index: 1,
                parent_root: H256::repeat_byte(0xee),
                state_root: H256::ZERO,
                body,
            },
            signature: Default::default(),
        });
        let root = parked.message_hash_tree_root();
        store.insert_pending_block(root, parked).unwrap();
        let full = || Gate::new("test", 1, 0, std::time::Duration::ZERO);
        let admission = RpcAdmission {
            medium_responses: full(),
            large_responses: full(),
            ..RpcAdmission::default()
        };
        let _medium = admission.medium_responses.try_enter().unwrap();
        let _large = admission.large_responses.try_enter().unwrap();
        let app = routes()
            .with_state(store)
            .layer(Extension(admission.clone()));
        for asked in [root, H256::repeat_byte(0x99)] {
            for accept in ["application/json", "application/octet-stream"] {
                let request = Request::builder()
                    .uri(format!("/eth/v2/beacon/blocks/0x{asked:x}"))
                    .header("accept", accept)
                    .body(Body::empty())
                    .unwrap();
                let status = app.clone().oneshot(request).await.unwrap().status();
                assert_eq!(status, StatusCode::NOT_FOUND, "{asked} {accept}");
            }
        }
    }
}
