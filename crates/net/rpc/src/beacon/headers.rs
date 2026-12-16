//! `/eth/v1/beacon/headers/{block_id}` and `/eth/v1/beacon/headers`.
//!
//! Both answer from the Beacon API's block summary rows
//! (`ethlambda_storage::beacon_api_index`), which carry every field of a
//! signed header, so neither decodes a block or hashes its body for a block
//! the index covers.

use axum::{
    Extension, Router,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_storage::{
    Store,
    beacon_api_index::{BlockStatus, BlockSummary},
};
use ethlambda_types::{
    beacon::{
        containers::SignedBeaconBlock,
        fork::ForkName,
        primitives::{BlsSignature, XmssSignature},
    },
    primitives::H256,
};
use serde::Serialize;

use crate::{
    beacon::{
        ApiError, Flagged, admission::RpcAdmission, body_response, query_u64, query_values,
        to_json_bytes,
    },
    shared::block_id::BlockId,
};

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route("/eth/v1/beacon/headers", get(get_headers))
        .route("/eth/v1/beacon/headers/{block_id}", get(get_header))
        .route_layer(axum::middleware::from_fn(super::json_only))
}

/// The five fields of a `BeaconBlockHeader`, in the Beacon API's encoding.
///
/// Spelled out here rather than built from the stored
/// `containers::BeaconBlockHeader`, because a beacon store keeps the whole
/// signed block rather than a separate header row, and lean's header carries
/// a different set of fields.
#[derive(Serialize)]
struct HeaderMessage {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    proposer_index: u64,
    parent_root: H256,
    state_root: H256,
    body_root: H256,
}

/// A signed header, as both header routes answer it.
#[derive(Serialize)]
struct SignedHeader<'a> {
    message: HeaderMessage,
    signature: &'a HeaderSignature,
}

/// A header's signature: BLS, from the summary row, or a PQ proposer's
/// leanXMSS one (EIP-8530), which the row does not hold and is read off the
/// block.
#[derive(Serialize)]
#[serde(untagged)]
enum HeaderSignature {
    Bls(BlsSignature),
    Xmss(Box<XmssSignature>),
}

/// One entry of `GET /eth/v1/beacon/headers`.
#[derive(Serialize)]
struct HeaderEntry<'a> {
    root: H256,
    canonical: bool,
    header: SignedHeader<'a>,
}

fn storage_failed<E: std::fmt::Display>(err: E) -> ApiError {
    tracing::warn!(%err, "Reading the Beacon API block index failed");
    ApiError::Internal("store read failed")
}

/// `GET /eth/v1/beacon/headers?slot=&parent_root=`: the headers of every
/// stored block at `slot` and with parent `parent_root`, on any branch, each
/// with whether it is canonical. With neither filter, the blocks at the
/// head's slot; with both, the blocks matching both.
///
/// Read from the Beacon API's all-branch slot and parent index
/// (`beacon_api_index`), never `LiveChain` alone, which forgets the branches
/// finality pruned. While the index is still being backfilled over a
/// directory written before it existed, the answer could leave blocks out,
/// so it is a `503` instead.
///
/// The response carries one `execution_optimistic` and one `finalized` for
/// every entry: optimistic when any entry is, finalized when every entry is
/// (and so not when there are none).
///
/// The index is read first, on the blocking pool under the API's job gate,
/// and that read stops one root past [`MAX_HEADERS_WITHOUT_MEMORY_GATE`]. The
/// usual answer is a block or two at one slot, a few kilobytes, so with at
/// most that many blocks found the summaries are read and the body encoded
/// in that same task, whose permit is released once the body exists. Every
/// filter, and no filter (the head's slot), can still find any number of
/// branches' blocks, so a listing past that many keeps nothing it read and
/// gives its permit back: the listing is then read and encoded under
/// the medium-response gate (`RpcAdmission::run_medium_body`) instead, a
/// `503` when that gate is full, and held under it until the body has been
/// sent. It is read no further than [`MAX_HEADERS`] blocks, past which it is
/// refused with a `400` that says how to ask for less, never cut short. The
/// query is parsed before, so a malformed one is a `400` either way.
async fn get_headers(
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    match headers(store, admission, &pairs).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

/// The most blocks a `GET /eth/v1/beacon/headers` listing may hold and still
/// be encoded without the medium-response gate: each entry is about 500 bytes
/// of JSON, so this bounds such a body to a few kilobytes. One slot almost
/// always holds one block, or none, or a couple on competing branches.
const MAX_HEADERS_WITHOUT_MEMORY_GATE: usize = 16;

/// The most blocks one listing may hold, which bounds what reading and encoding
/// it takes: about 5 MiB of JSON. Every entry is of one size, so a budget of
/// entries is one of bytes.
const MAX_HEADERS: usize = 8192;

/// What the index lookup under the job gate hands back: the finished body,
/// or word that the listing is too long to encode without the
/// medium-response gate. That carries no roots, so nothing the lookup read
/// is held while the request waits for its medium-response permit.
enum Listing {
    Encoded(Vec<u8>),
    Large,
}

async fn headers(
    store: Store,
    admission: Option<Extension<RpcAdmission>>,
    pairs: &[(String, String)],
) -> Result<Response, ApiError> {
    let slot = query_u64(pairs, "slot")?;
    let parent_root = parse_root(pairs, "parent_root")?;
    let admission = RpcAdmission::of(admission);
    let lookup_store = store.clone();
    // The lookup's job permit is released when this task returns, before a
    // long listing waits for its medium-response permit: holding one while
    // waiting on the other could leave a one-permit job gate stalled behind
    // a full medium-response gate.
    let listing = admission
        .jobs
        .run_blocking(move || {
            let limit = MAX_HEADERS_WITHOUT_MEMORY_GATE + 1;
            let roots = header_roots(&lookup_store, slot, parent_root, limit)?;
            if roots.len() > MAX_HEADERS_WITHOUT_MEMORY_GATE {
                return Ok(Listing::Large);
            }
            headers_body(&lookup_store, roots).map(Listing::Encoded)
        })
        .await??;
    let body = match listing {
        Listing::Encoded(bytes) => axum::body::Body::from(bytes),
        Listing::Large => {
            admission
                .run_medium_body(move || {
                    let roots = header_roots(&store, slot, parent_root, MAX_HEADERS + 1)?;
                    if roots.len() > MAX_HEADERS {
                        return Err(ApiError::BadRequest(
                            "more headers match than one response holds; name both slot and \
                             parent_root",
                        ));
                    }
                    headers_body(&store, roots)
                })
                .await?
        }
    };
    Ok(body_response(body, crate::JSON_CONTENT_TYPE))
}

/// The roots of the first `limit` blocks [`get_headers`] lists for its
/// filters, from the all-branch index, read no further than that; a `503`
/// while that index is still being built.
fn header_roots(
    store: &Store,
    slot: Option<u64>,
    parent_root: Option<H256>,
    limit: usize,
) -> Result<Vec<H256>, ApiError> {
    if !store.api_index_state().map_err(storage_failed)?.complete {
        return Err(ApiError::ServiceUnavailable(
            "the block index is still being built; retry later",
        ));
    }
    Ok(match (slot, parent_root) {
        (slot, Some(parent)) => store
            .api_block_children_capped(&parent, slot, limit)
            .map_err(storage_failed)?
            .into_iter()
            .map(|(_, root)| root)
            .collect(),
        (Some(slot), None) => store
            .api_block_roots_at_slot_capped(slot, limit)
            .map_err(storage_failed)?,
        (None, None) => match store.try_beacon_head().map_err(storage_failed)? {
            Some((head_slot, _)) => store
                .api_block_roots_at_slot_capped(head_slot, limit)
                .map_err(storage_failed)?,
            None => Vec::new(),
        },
    })
}

/// The encoded list [`get_headers`] answers with, for the blocks at `roots`.
///
/// Which of them are canonical, and whether all are finalized, is read for the
/// whole list at once (`Store::beacon_block_statuses`), after everything else:
/// read block by block, a list answered across a reorg could call blocks of
/// both branches canonical.
fn headers_body(store: &Store, roots: Vec<H256>) -> Result<Vec<u8>, ApiError> {
    let mut summaries = Vec::with_capacity(roots.len());
    for root in roots {
        if let Some(summary) = store.api_block_summary(&root).map_err(storage_failed)? {
            summaries.push((root, summary));
        }
    }
    let execution_optimistic = summaries
        .iter()
        .any(|(root, _)| crate::shared::optimistic::block_is_optimistic(store, *root));
    let blocks: Vec<(H256, u64)> = summaries
        .iter()
        .map(|(root, summary)| (*root, summary.slot))
        .collect();
    let statuses = store
        .beacon_block_statuses(&blocks)
        .map_err(storage_failed)?;
    let signatures = summaries
        .iter()
        .map(|(root, summary)| header_signature(store, *root, summary))
        .collect::<Result<Vec<_>, _>>()?;
    to_json_bytes(&Flagged {
        execution_optimistic,
        finalized: !statuses.is_empty() && statuses.iter().all(|status| status.finalized),
        data: HeaderList {
            summaries: &summaries,
            statuses: &statuses,
            signatures,
        },
    })
}

/// The entries of a listing, each built as it is written.
struct HeaderList<'a> {
    summaries: &'a [(H256, BlockSummary)],
    statuses: &'a [BlockStatus],
    signatures: Vec<HeaderSignature>,
}

impl Serialize for HeaderList<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let blocks = self
            .summaries
            .iter()
            .zip(self.statuses)
            .zip(&self.signatures);
        serializer.collect_seq(
            blocks.map(|(((root, summary), status), signature)| HeaderEntry {
                root: *root,
                canonical: status.canonical,
                header: signed_header(summary, signature),
            }),
        )
    }
}

fn signed_header<'a>(summary: &BlockSummary, signature: &'a HeaderSignature) -> SignedHeader<'a> {
    SignedHeader {
        message: HeaderMessage {
            slot: summary.slot,
            proposer_index: summary.proposer_index,
            parent_root: summary.parent_root,
            state_root: summary.state_root,
            body_root: summary.body_root,
        },
        signature,
    }
}

/// The signature of the header of the block at `root`: the summary's, or,
/// for a PQ block, whose leanXMSS signature the summary row does not hold,
/// the block's own, read once more.
fn header_signature(
    store: &Store,
    root: H256,
    summary: &BlockSummary,
) -> Result<HeaderSignature, ApiError> {
    if summary.fork != ForkName::Pq {
        return Ok(HeaderSignature::Bls(summary.signature));
    }
    match store.get_admitted_block(&root).map_err(storage_failed)? {
        Some(SignedBeaconBlock::Pq(signed)) => {
            Ok(HeaderSignature::Xmss(Box::new(signed.signature.clone())))
        }
        _ => Err(ApiError::Internal("store read failed")),
    }
}

/// The one root a query names for `name`, `None` when it names none; a `400`
/// when it is not a `0x`-prefixed 32-byte hex string or is given twice.
fn parse_root(pairs: &[(String, String)], name: &str) -> Result<Option<H256>, ApiError> {
    let mut values = query_values(pairs, name);
    let Some(raw) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ApiError::BadRequestDetail(format!(
            "{name} may be given once"
        )));
    }
    let mut bytes = [0u8; 32];
    raw.strip_prefix("0x")
        .and_then(|digits| hex::decode_to_slice(digits, &mut bytes).ok())
        .map(|()| Some(H256(bytes)))
        .ok_or_else(|| ApiError::BadRequestDetail(format!("invalid {name}: {raw}")))
}

/// Answered from the block's summary row (`beacon_api_index`), so the usual
/// read is ~200 bytes with no block decode and no body hashing. Only a block
/// the index does not cover yet is decoded and its body hashed. Either way it
/// runs on the blocking pool under the API's job gate.
async fn get_header(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    let answered = RpcAdmission::of(admission)
        .jobs
        .run_blocking(move || header(&store, &block_id))
        .await;
    match answered {
        Ok(Ok(body)) => body_response(body.into(), crate::JSON_CONTENT_TYPE),
        Ok(Err(err)) | Err(err) => err.into_response(),
    }
}

fn header(store: &Store, block_id: &str) -> Result<Vec<u8>, ApiError> {
    let root = BlockId::parse(block_id)?.resolve_beacon(store)?;
    // `api_block_summary` reads the summary row and, for a block the index
    // does not cover yet, derives the same summary from the block row (a
    // decode and the body's hash, what this route always cost before).
    // `None` there means no block was imported under `root`.
    let summary = store
        .api_block_summary(&root)
        .map_err(storage_failed)?
        .ok_or(ApiError::NotFound("block not found"))?;

    // Asked of the index rather than assumed, even for a block reached by
    // root: `BlockRoots` holds one root per slot on the branch ending at the
    // head, so a sibling, or a block at a slot the index does not cover,
    // answers `false` rather than being taken on trust. A failed read is a
    // 500, not a `false`. Both answers are of one moment, so a block is never
    // finalized and off the canonical chain.
    let [status] = store
        .beacon_block_statuses(&[(root, summary.slot)])
        .map_err(storage_failed)?[..]
    else {
        return Err(ApiError::Internal("store read failed"));
    };
    let signature = header_signature(store, root, &summary)?;

    to_json_bytes(&Flagged {
        execution_optimistic: crate::shared::optimistic::block_is_optimistic(store, root),
        finalized: status.finalized,
        data: HeaderEntry {
            root,
            canonical: status.canonical,
            header: signed_header(&summary, &signature),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{beacon_fixture, phase0_beacon_block};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ethlambda_types::beacon::containers::SignedBeaconBlock;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    const ANCHOR_SLOT: u64 = 64;

    async fn get(uri: String) -> axum::response::Response {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let app = routes().with_state(fixture.store);
        app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn body_json(response: axum::response::Response) -> serde_json::Value {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn a_header_carries_the_five_fields_and_the_signature() {
        let response = get("/eth/v1/beacon/headers/head".to_string()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;

        let header = &json["data"]["header"]["message"];
        assert_eq!(header["slot"], "65", "integers are quoted");
        assert_eq!(header["proposer_index"], "0");
        assert!(header["parent_root"].as_str().unwrap().starts_with("0x"));
        assert!(header["state_root"].as_str().unwrap().starts_with("0x"));
        assert!(header["body_root"].as_str().unwrap().starts_with("0x"));
        assert!(
            json["data"]["header"]["signature"]
                .as_str()
                .unwrap()
                .starts_with("0x")
        );
        assert!(json["data"]["root"].as_str().unwrap().starts_with("0x"));
    }

    /// `body_root` is the field no other accessor can produce, so it has to be
    /// the body's own merkle root rather than, say, the block's.
    #[tokio::test]
    async fn the_body_root_is_the_bodys_own_merkle_root() {
        let json = body_json(get("/eth/v1/beacon/headers/head".to_string()).await).await;

        let expected = ethlambda_types::primitives::HashTreeRoot::hash_tree_root(
            &ethlambda_types::beacon::containers::phase0::BeaconBlockBody::default(),
        );
        assert_eq!(
            json["data"]["header"]["message"]["body_root"],
            format!("0x{expected:x}")
        );
    }

    /// `canonical` is read off the index rather than assumed. The anchor's
    /// slot is indexed at bootstrap (`Store::index_beacon_anchor`), so it
    /// answers `true` like the head does, and a root the index does not name
    /// at its slot answers `false`.
    #[tokio::test]
    async fn canonical_is_checked_against_the_index() {
        let head = body_json(get("/eth/v1/beacon/headers/head".to_string()).await).await;
        assert_eq!(head["data"]["canonical"], true);

        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        // A sibling of the head: stored, but not on the branch the head ends.
        let SignedBeaconBlock::Phase0(mut sibling) =
            phase0_beacon_block(fixture.head_slot, fixture.anchor_root)
        else {
            unreachable!("the helper builds a phase0 block");
        };
        sibling.message.proposer_index = 1;
        let sibling = SignedBeaconBlock::Phase0(sibling);
        let sibling_root = sibling.message_hash_tree_root();
        store
            .insert_signed_block(sibling_root, sibling)
            .expect("insert sibling");

        let app = routes().with_state(store);
        let canonical = |root: H256| {
            let app = app.clone();
            async move {
                let uri = format!("/eth/v1/beacon/headers/0x{root:x}");
                let response = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                body_json(response).await["data"]["canonical"].clone()
            }
        };
        assert_eq!(
            canonical(fixture.anchor_root).await,
            true,
            "the anchor heads the canonical chain"
        );
        assert_eq!(canonical(sibling_root).await, false);
    }

    /// A block on a branch that lost is never finalized, however far below
    /// the finalized slot it sits: finality is the finalized chain, not age.
    #[tokio::test]
    async fn a_losing_branch_below_finality_is_not_finalized() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        let SignedBeaconBlock::Phase0(mut sibling) =
            phase0_beacon_block(fixture.head_slot, fixture.anchor_root)
        else {
            unreachable!("the helper builds a phase0 block");
        };
        sibling.message.proposer_index = 1;
        let sibling = SignedBeaconBlock::Phase0(sibling);
        let sibling_root = sibling.message_hash_tree_root();
        store
            .insert_signed_block(sibling_root, sibling)
            .expect("insert sibling");
        // Finalize the head, one slot past the sibling's own slot.
        crate::test_utils::finalize_at(
            &mut store,
            fixture.head_root,
            fixture.head_root,
            fixture.head_slot + 1,
        );

        let app = routes().with_state(store);
        let finalized = |root: H256| {
            let app = app.clone();
            async move {
                let uri = format!("/eth/v1/beacon/headers/0x{root:x}");
                let response = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                body_json(response).await["finalized"].clone()
            }
        };
        assert_eq!(finalized(fixture.head_root).await, true);
        assert_eq!(finalized(fixture.anchor_root).await, true);
        assert_eq!(finalized(sibling_root).await, false);
    }

    /// What `headers/{id}` and `blocks/{id}/root` answer for each of `ids`:
    /// the status and parsed body of each, in order.
    async fn header_and_root_answers(
        app: &Router,
        ids: &[String],
    ) -> Vec<(StatusCode, serde_json::Value, StatusCode, serde_json::Value)> {
        let mut answers = Vec::new();
        for id in ids {
            let mut pair = Vec::new();
            for uri in [
                format!("/eth/v1/beacon/headers/{id}"),
                format!("/eth/v1/beacon/blocks/{id}/root"),
            ] {
                let response = app
                    .clone()
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = response.status();
                assert_eq!(
                    response.headers().get("content-type").unwrap(),
                    crate::JSON_CONTENT_TYPE
                );
                pair.push((status, body_json(response).await));
            }
            let (root, header) = (pair.pop().unwrap(), pair.pop().unwrap());
            answers.push((header.0, header.1, root.0, root.1));
        }
        answers
    }

    /// The signed header the route answered before it read summaries: the
    /// block's own accessors, its body hashed, through `serde_json::json!`.
    fn header_of(block: &SignedBeaconBlock) -> serde_json::Value {
        serde_json::json!({
            "message": HeaderMessage {
                slot: block.slot(),
                proposer_index: block.proposer_index(),
                parent_root: block.parent_root(),
                state_root: block.state_root(),
                body_root: block.body_root(),
            },
            "signature": block.signature(),
        })
    }

    /// `headers/{id}` and `blocks/{id}/root` answer the same JSON whether the
    /// block's summary row is there or not (the block row is then decoded,
    /// and its body hashed), every header field is the block's own, an
    /// unknown root is a `404` both ways, and `head` follows the head when it
    /// moves rather than answering from what was read for the old one.
    #[tokio::test]
    async fn the_summary_row_and_the_block_row_answer_alike() {
        use crate::test_utils::{beacon_fixture_on, forget_block_summaries};
        use ethlambda_storage::{ForkCheckpoints, StorageBackend, backend::InMemoryBackend};
        use std::sync::Arc;

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::default());
        let fixture = beacon_fixture_on(Arc::clone(&backend), ANCHOR_SLOT);
        let mut store = fixture.store.clone();
        let app = routes()
            .merge(super::super::blocks::routes())
            .with_state(store.clone());
        let unknown = format!("0x{}", "ee".repeat(32));
        let ids: Vec<String> = [
            "head".to_owned(),
            "finalized".to_owned(),
            ANCHOR_SLOT.to_string(),
            fixture.head_slot.to_string(),
            format!("0x{:x}", fixture.anchor_root),
            format!("0x{:x}", fixture.head_root),
            unknown,
        ]
        .into();
        let expected_roots = [
            fixture.head_root,
            fixture.anchor_root,
            fixture.anchor_root,
            fixture.head_root,
            fixture.anchor_root,
            fixture.head_root,
        ];

        let indexed = header_and_root_answers(&app, &ids).await;
        for ((header_status, header, root_status, root), expected) in
            indexed.iter().zip(expected_roots)
        {
            assert_eq!(*header_status, StatusCode::OK);
            assert_eq!(*root_status, StatusCode::OK);
            let block = store.get_signed_block(&expected).unwrap().unwrap();
            assert_eq!(header["data"]["header"], header_of(&block));
            assert_eq!(header["data"]["root"], format!("0x{expected:x}"));
            assert_eq!(root["data"], serde_json::json!({ "root": expected }));
            for flag in ["execution_optimistic", "finalized"] {
                assert!(header[flag].is_boolean(), "{flag}");
                assert_eq!(header[flag], root[flag], "{flag}");
            }
        }
        let (header_status, _, root_status, _) = indexed.last().unwrap();
        assert_eq!(*header_status, StatusCode::NOT_FOUND, "an unknown root");
        assert_eq!(*root_status, StatusCode::NOT_FOUND, "an unknown root");

        forget_block_summaries(backend.as_ref());
        for root in [fixture.anchor_root, fixture.head_root] {
            assert_eq!(store.api_indexed_block_summary(&root).unwrap(), None);
        }
        assert_eq!(header_and_root_answers(&app, &ids).await, indexed);

        let child = phase0_beacon_block(fixture.head_slot + 1, fixture.head_root);
        let child_root = child.message_hash_tree_root();
        store
            .insert_signed_block(child_root, child.clone())
            .unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(child_root))
            .unwrap();
        let moved = header_and_root_answers(&app, &["head".to_owned()]).await;
        let (status, header, _, root) = &moved[0];
        assert_eq!(*status, StatusCode::OK);
        assert_eq!(header["data"]["header"], header_of(&child));
        assert_eq!(root["data"]["root"], format!("0x{child_root:x}"));
    }

    /// With what a node's own imports leave behind (each block's summary row
    /// and its payload link), neither route reads a block row at all: both
    /// rows replaced with bytes no block decodes from, every id still answers
    /// `200` with the same JSON. A block read anywhere on the path would fail
    /// there: a `500`, or a flag answered differently.
    #[tokio::test]
    async fn an_indexed_imported_block_is_answered_without_its_block_row() {
        use crate::test_utils::beacon_fixture_on;
        use ethlambda_storage::{StorageBackend, Table, backend::InMemoryBackend};
        use ethlambda_types::beacon::fork_choice::BlockPayloadLink;
        use libssz::SszEncode as _;
        use std::sync::Arc;

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::default());
        let fixture = beacon_fixture_on(Arc::clone(&backend), ANCHOR_SLOT);
        let store = fixture.store.clone();
        // `on_block` records each imported block's link; a pre-gloas block's
        // is `PreGloas`, which is what `execution_optimistic` reads first.
        store.set_payload_link(fixture.anchor_root, ANCHOR_SLOT, BlockPayloadLink::PreGloas);
        store.set_payload_link(
            fixture.head_root,
            fixture.head_slot,
            BlockPayloadLink::PreGloas,
        );
        let app = routes()
            .merge(super::super::blocks::routes())
            .with_state(store.clone());
        let ids: Vec<String> = [
            "head".to_owned(),
            "finalized".to_owned(),
            ANCHOR_SLOT.to_string(),
            fixture.head_slot.to_string(),
            format!("0x{:x}", fixture.anchor_root),
            format!("0x{:x}", fixture.head_root),
        ]
        .into();
        let before = header_and_root_answers(&app, &ids).await;

        let spoiled = [fixture.anchor_root, fixture.head_root]
            .iter()
            .map(|root| (root.to_ssz(), vec![0xff; 4]))
            .collect();
        let mut batch = backend.begin_write().unwrap();
        batch.put_batch(Table::BlockHeaders, spoiled).unwrap();
        batch.commit().unwrap();
        assert!(
            store.get_signed_block(&fixture.head_root).is_err(),
            "the block row no longer decodes"
        );

        let after = header_and_root_answers(&app, &ids).await;
        for (id, answer) in ids.iter().zip(&after) {
            assert_eq!(answer.0, StatusCode::OK, "headers/{id}: {}", answer.1);
            assert_eq!(answer.2, StatusCode::OK, "blocks/{id}/root: {}", answer.3);
        }
        assert_eq!(after, before);
    }

    #[tokio::test]
    async fn a_malformed_id_is_a_400_and_an_absent_one_a_404() {
        assert_eq!(
            get("/eth/v1/beacon/headers/nope".to_string())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            get("/eth/v1/beacon/headers/999999".to_string())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    async fn list(
        store: &ethlambda_storage::Store,
        query: &str,
    ) -> (StatusCode, serde_json::Value) {
        let uri = format!("/eth/v1/beacon/headers{query}");
        // Its own admission, so tests running in parallel never share (and
        // fill) the fallback's gates.
        let response = routes()
            .with_state(store.clone())
            .layer(Extension(RpcAdmission::default()))
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        (status, body_json(response).await)
    }

    /// A sibling of the fixture's head, at its slot and on the anchor.
    fn store_with_sibling() -> (
        ethlambda_storage::Store,
        crate::test_utils::BeaconFixture,
        H256,
    ) {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store.clone();
        let SignedBeaconBlock::Phase0(mut sibling) =
            phase0_beacon_block(fixture.head_slot, fixture.anchor_root)
        else {
            unreachable!("the helper builds a phase0 block");
        };
        sibling.message.proposer_index = 1;
        let sibling = SignedBeaconBlock::Phase0(sibling);
        let sibling_root = sibling.message_hash_tree_root();
        store.insert_signed_block(sibling_root, sibling).unwrap();
        (store, fixture, sibling_root)
    }

    /// While the index over a directory older than it is being built, the
    /// list could leave blocks out, so it is refused instead.
    #[tokio::test]
    async fn the_list_is_a_503_until_the_index_is_complete() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let (status, _) = list(&fixture.store, "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        fixture.store.backfill_beacon_api_index(usize::MAX).unwrap();
        let (status, _) = list(&fixture.store, "").await;
        assert_eq!(status, StatusCode::OK);
    }

    /// The fixture's store with `count` siblings of its head beside it, at
    /// the head's slot and on the anchor, each its own block.
    fn store_with_siblings(
        count: u64,
    ) -> (ethlambda_storage::Store, crate::test_utils::BeaconFixture) {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store.clone();
        for proposer in 1..=count {
            let SignedBeaconBlock::Phase0(mut sibling) =
                phase0_beacon_block(fixture.head_slot, fixture.anchor_root)
            else {
                unreachable!("the helper builds a phase0 block");
            };
            sibling.message.proposer_index = proposer;
            let sibling = SignedBeaconBlock::Phase0(sibling);
            store
                .insert_signed_block(sibling.message_hash_tree_root(), sibling)
                .unwrap();
        }
        store.backfill_beacon_api_index(usize::MAX).unwrap();
        (store, fixture)
    }

    /// A listing of at most `MAX_HEADERS_WITHOUT_MEMORY_GATE` blocks is
    /// encoded under the job gate alone, so every query, filtered or not, is
    /// a `200` while the medium-response gate is full. One block more can
    /// only come from many branches at one slot, and needs that gate (never
    /// the large-response one, held full throughout): a `503` while it is
    /// full, the same query a `200` once it is free. A malformed query is a
    /// `400` either way. On a one-permit job gate, the lookup's permit is
    /// free again before the long body asks for one.
    #[tokio::test]
    async fn only_a_long_listing_needs_memory_admission() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let admission = RpcAdmission {
            medium_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            large_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits {
                jobs: 1,
                ..AdmissionLimits::default()
            })
        };
        let _large_held = admission.large_responses.try_enter().unwrap();
        let get = |store: &ethlambda_storage::Store, query: String| {
            let app = routes()
                .with_state(store.clone())
                .layer(Extension(admission.clone()));
            async move {
                let uri = format!("/eth/v1/beacon/headers{query}");
                let response = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = response.status();
                (status, body_json(response).await)
            }
        };
        let queries = |fixture: &crate::test_utils::BeaconFixture| {
            let anchor = format!("0x{:x}", fixture.anchor_root);
            [
                String::new(),
                format!("?slot={}", fixture.head_slot),
                format!("?parent_root={anchor}"),
                format!("?slot={}&parent_root={anchor}", fixture.head_slot),
            ]
        };
        let bound = MAX_HEADERS_WITHOUT_MEMORY_GATE as u64;

        // The head and its siblings: exactly the bound, then one past it.
        let (at_bound, at_bound_fixture) = store_with_siblings(bound - 1);
        let (past_bound, past_bound_fixture) = store_with_siblings(bound);
        // The same crowd plus one more child of the anchor, alone at the next
        // slot: the index read is capped after the slot filter, so the
        // anchor's many children at the head's slot never crowd it out or
        // push its listing past the bound.
        let (mut crowded, crowded_fixture) = store_with_siblings(bound);
        let later = phase0_beacon_block(crowded_fixture.head_slot + 1, crowded_fixture.anchor_root);
        let later_root = later.message_hash_tree_root();
        crowded.insert_signed_block(later_root, later).unwrap();

        let held = admission.medium_responses.try_enter().unwrap();
        for query in queries(&at_bound_fixture) {
            let (status, json) = get(&at_bound, query.clone()).await;
            assert_eq!(status, StatusCode::OK, "{query}");
            assert_eq!(
                json["data"].as_array().unwrap().len(),
                MAX_HEADERS_WITHOUT_MEMORY_GATE,
                "{query}"
            );
        }
        for query in queries(&past_bound_fixture) {
            let (status, _) = get(&past_bound, query.clone()).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{query}");
        }
        let later_query = format!(
            "?slot={}&parent_root=0x{:x}",
            crowded_fixture.head_slot + 1,
            crowded_fixture.anchor_root
        );
        let (status, json) = get(&crowded, later_query).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"][0]["root"], format!("0x{later_root:x}"));
        assert_eq!(json["data"].as_array().unwrap().len(), 1);
        assert_eq!(
            get(&past_bound, "?slot=x".to_owned()).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(admission.jobs.available(), 1, "no job permit is kept");

        drop(held);
        for query in queries(&past_bound_fixture) {
            let (status, json) = get(&past_bound, query.clone()).await;
            assert_eq!(status, StatusCode::OK, "{query}");
            assert_eq!(
                json["data"].as_array().unwrap().len(),
                MAX_HEADERS_WITHOUT_MEMORY_GATE + 1,
                "{query}"
            );
        }
        assert_eq!(admission.medium_responses.available(), 1);
        assert_eq!(admission.jobs.available(), 1);
    }

    /// An empty slot is a `200` with an empty list under full memory gates
    /// too, and the index still being built is still a `503`.
    #[tokio::test]
    async fn an_empty_listing_and_an_unbuilt_index_need_no_memory_admission() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let admission = RpcAdmission {
            medium_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            large_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let _medium_held = admission.medium_responses.try_enter().unwrap();
        let _large_held = admission.large_responses.try_enter().unwrap();
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let get = |query: &str| {
            let app = routes()
                .with_state(fixture.store.clone())
                .layer(Extension(admission.clone()));
            let uri = format!("/eth/v1/beacon/headers{query}");
            async move {
                let response = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = response.status();
                (status, body_json(response).await)
            }
        };
        let empty_slot = format!("?slot={}", fixture.head_slot + 10);
        assert_eq!(get(&empty_slot).await.0, StatusCode::SERVICE_UNAVAILABLE);
        fixture.store.backfill_beacon_api_index(usize::MAX).unwrap();
        let (status, json) = get(&empty_slot).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"], serde_json::json!([]));
        assert_eq!(json["finalized"], false);
    }

    /// Every branch is listed, each entry with its own `canonical`, filtered
    /// by slot, by parent, or by both; with neither, the head's slot.
    #[tokio::test]
    async fn the_list_finds_every_branch_with_its_canonical_flag() {
        let (store, fixture, sibling_root) = store_with_sibling();
        store.backfill_beacon_api_index(usize::MAX).unwrap();
        let roots_and_flags = |json: &serde_json::Value| {
            let mut entries: Vec<(String, bool)> = json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    (
                        entry["root"].as_str().unwrap().to_owned(),
                        entry["canonical"].as_bool().unwrap(),
                    )
                })
                .collect();
            entries.sort();
            entries
        };
        let mut both = vec![
            (format!("0x{:x}", fixture.head_root), true),
            (format!("0x{sibling_root:x}"), false),
        ];
        both.sort();

        let (status, json) = list(&store, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(roots_and_flags(&json), both, "the head's slot by default");
        let head_entry = json["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["canonical"] == true)
            .unwrap();
        assert_eq!(head_entry["header"]["message"]["slot"], "65");
        assert_eq!(
            head_entry["header"]["message"]["parent_root"],
            format!("0x{:x}", fixture.anchor_root)
        );
        assert!(
            head_entry["header"]["signature"]
                .as_str()
                .unwrap()
                .starts_with("0x")
        );

        let anchor = format!("0x{:x}", fixture.anchor_root);
        let (_, by_parent) = list(&store, &format!("?parent_root={anchor}")).await;
        assert_eq!(roots_and_flags(&by_parent), both);
        let (_, by_both) = list(&store, &format!("?slot=65&parent_root={anchor}")).await;
        assert_eq!(roots_and_flags(&by_both), both);
        let (_, disjoint) = list(&store, &format!("?slot=64&parent_root={anchor}")).await;
        assert_eq!(disjoint["data"], serde_json::json!([]));
        assert_eq!(disjoint["finalized"], false);

        let (_, at_anchor) = list(&store, "?slot=64").await;
        assert_eq!(roots_and_flags(&at_anchor), vec![(anchor.clone(), true)]);
        assert_eq!(at_anchor["finalized"], true, "the anchor is finalized");

        let unknown = format!("0x{}", "ee".repeat(32));
        let (status, none) = list(&store, &format!("?parent_root={unknown}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(none["data"], serde_json::json!([]));

        for query in [
            "?slot=x",
            "?parent_root=0x12",
            "?parent_root=ab",
            "?slot=1&slot=2",
        ] {
            let (status, _) = list(&store, query).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        }
    }

    /// A listing past what one response holds is refused, whole, and says how
    /// to ask for less; the same blocks by slot and parent are still too many,
    /// and one of them by root is not.
    #[tokio::test]
    async fn a_listing_past_its_budget_is_refused() {
        let (store, fixture) = store_with_siblings(MAX_HEADERS as u64 - 1);
        let (status, json) = list(&store, "").await;
        assert_eq!(status, StatusCode::OK);
        let entries = json["data"].as_array().unwrap();
        assert_eq!(entries.len(), MAX_HEADERS);
        let canonical = entries.iter().filter(|entry| entry["canonical"] == true);
        assert_eq!(canonical.count(), 1);

        let (store, _) = store_with_siblings(MAX_HEADERS as u64);
        for query in [
            String::new(),
            format!("?parent_root=0x{:x}", fixture.anchor_root),
        ] {
            let (status, json) = list(&store, &query).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            assert!(json["message"].as_str().unwrap().contains("parent_root"));
        }
    }

    /// A block waiting to be imported has a row of its own, and no header to
    /// anyone asking.
    #[tokio::test]
    async fn a_parked_block_has_no_header() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store.clone();
        let parked = phase0_beacon_block(70, H256::repeat_byte(0xee));
        let root = parked.message_hash_tree_root();
        store.insert_pending_block(root, parked.clone()).unwrap();
        let (status, _) = list(&store, &format!("/0x{root:x}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        store.insert_signed_block(root, parked).unwrap();
        let (status, json) = list(&store, &format!("/0x{root:x}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["canonical"], false);
    }
}
