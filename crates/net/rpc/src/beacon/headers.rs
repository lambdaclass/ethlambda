//! `/eth/v1/beacon/headers/{block_id}` and `/eth/v1/beacon/headers`.
//!
//! The one endpoint here that is genuinely shared with lean: every field of
//! the message comes from `SignedBeaconBlock`'s accessors, which dispatch
//! including lean, plus `body_root()`. Only the envelope and the signature
//! are beacon-specific.

use axum::{
    Extension, Router,
    extract::{Path, Query, State},
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_storage::{Store, beacon_api_index::BlockSummary};
use ethlambda_types::{beacon::primitives::BlsSignature, primitives::H256};
use serde::Serialize;

use crate::beacon::{
    ApiError, Flagged,
    admission::RpcAdmission,
    blocks::{is_finalized, load},
    body_response, query_u64, query_values, to_json_bytes,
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
struct SignedHeader {
    message: HeaderMessage,
    signature: BlsSignature,
}

/// One entry of `GET /eth/v1/beacon/headers`.
#[derive(Serialize)]
struct HeaderEntry {
    root: H256,
    canonical: bool,
    header: SignedHeader,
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
/// Every filter, and no filter (the head's slot), can list any number of
/// branches' blocks, so the body goes through the large-response gate
/// (`RpcAdmission::run_large_body`): a `503` when that gate is full, and held
/// under it until it has been sent. The query is parsed before, so a
/// malformed one is a `400` either way. The index scans, the summary reads
/// and the encoding run on the blocking pool under the API's job gate,
/// released once the body exists.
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

async fn headers(
    store: Store,
    admission: Option<Extension<RpcAdmission>>,
    pairs: &[(String, String)],
) -> Result<Response, ApiError> {
    let slot = query_u64(pairs, "slot")?;
    let parent_root = parse_root(pairs, "parent_root")?;
    let body = RpcAdmission::of(admission)
        .run_large_body(move || headers_body(&store, slot, parent_root))
        .await?;
    Ok(body_response(body, crate::JSON_CONTENT_TYPE))
}

/// The encoded list [`get_headers`] answers with.
fn headers_body(
    store: &Store,
    slot: Option<u64>,
    parent_root: Option<H256>,
) -> Result<Vec<u8>, ApiError> {
    if !store.api_index_state().map_err(storage_failed)?.complete {
        return Err(ApiError::ServiceUnavailable(
            "the block index is still being built; retry later",
        ));
    }
    let roots: Vec<H256> = match (slot, parent_root) {
        (slot, Some(parent)) => store
            .api_block_children(&parent)
            .map_err(storage_failed)?
            .into_iter()
            .filter(|(child_slot, _)| slot.is_none_or(|slot| slot == *child_slot))
            .map(|(_, root)| root)
            .collect(),
        (Some(slot), None) => store
            .api_block_roots_at_slot(slot)
            .map_err(storage_failed)?,
        (None, None) => match store.beacon_head() {
            Some((head_slot, _)) => store
                .api_block_roots_at_slot(head_slot)
                .map_err(storage_failed)?,
            None => Vec::new(),
        },
    };

    let mut entries = Vec::with_capacity(roots.len());
    let mut execution_optimistic = false;
    let mut finalized = !roots.is_empty();
    for root in roots {
        let Some(summary) = store.api_block_summary(&root).map_err(storage_failed)? else {
            continue;
        };
        let canonical = store
            .canonical_root_at_slot(summary.slot)
            .map_err(storage_failed)?
            == Some(root);
        execution_optimistic |= crate::shared::optimistic::block_is_optimistic(store, root);
        finalized &= is_finalized(store, root, summary.slot)?;
        entries.push(HeaderEntry {
            root,
            canonical,
            header: signed_header(&summary),
        });
    }
    to_json_bytes(&Flagged {
        execution_optimistic,
        finalized: finalized && !entries.is_empty(),
        data: entries,
    })
}

fn signed_header(summary: &BlockSummary) -> SignedHeader {
    SignedHeader {
        message: HeaderMessage {
            slot: summary.slot,
            proposer_index: summary.proposer_index,
            parent_root: summary.parent_root,
            state_root: summary.state_root,
            body_root: summary.body_root,
        },
        signature: summary.signature,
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

/// The block is read (a decode) and its body hashed on the blocking pool
/// under the API's job gate.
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
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

fn header(store: &Store, block_id: &str) -> Response {
    let (root, block) = match load(store, block_id) {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };

    let message = HeaderMessage {
        slot: block.slot(),
        proposer_index: block.proposer_index(),
        parent_root: block.parent_root(),
        state_root: block.state_root(),
        body_root: block.body_root(),
    };

    // Asked of the index rather than assumed, even for a block reached by
    // root: `BlockRoots` holds one root per slot on the branch ending at the
    // head, so a sibling, or a block at a slot the index does not cover,
    // answers `false` rather than being taken on trust. A failed read is a
    // 500, not a `false`.
    let canonical = match store.canonical_root_at_slot(block.slot()) {
        Ok(canonical) => canonical == Some(root),
        Err(err) => {
            tracing::warn!(%err, "Reading the canonical index failed");
            return crate::beacon::ApiError::Internal("store read failed").into_response();
        }
    };
    let finalized = match is_finalized(store, root, block.slot()) {
        Ok(finalized) => finalized,
        Err(err) => return err.into_response(),
    };

    // `signature()` panics on a lean block by design (`dispatch_block!`),
    // which is unreachable here: this router is only ever mounted on a beacon
    // store.
    crate::json_response(serde_json::json!({
        "execution_optimistic": crate::shared::optimistic::block_is_optimistic(store, root),
        "finalized": finalized,
        "data": {
            "root": root,
            "canonical": canonical,
            "header": {
                "message": message,
                "signature": block.signature(),
            }
        }
    }))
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

    /// Every list query, filtered or not, can name any number of branches'
    /// blocks, so each needs memory admission: a `503` while that gate is
    /// full, the same query a `200` once it is free, and a malformed query a
    /// `400` either way.
    #[tokio::test]
    async fn the_list_needs_memory_admission() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let (store, fixture, _) = store_with_sibling();
        store.backfill_beacon_api_index(usize::MAX).unwrap();
        let admission = RpcAdmission {
            large_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let get = |query: String| {
            let app = routes()
                .with_state(store.clone())
                .layer(Extension(admission.clone()));
            async move {
                let uri = format!("/eth/v1/beacon/headers{query}");
                app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };
        let anchor = format!("0x{:x}", fixture.anchor_root);
        let queries = [
            String::new(),
            format!("?slot={}", fixture.head_slot),
            format!("?parent_root={anchor}"),
            format!("?slot={}&parent_root={anchor}", fixture.head_slot),
        ];

        let held = admission.large_responses.try_enter().unwrap();
        for query in &queries {
            assert_eq!(
                get(query.clone()).await,
                StatusCode::SERVICE_UNAVAILABLE,
                "{query}"
            );
        }
        assert_eq!(get("?slot=x".to_owned()).await, StatusCode::BAD_REQUEST);

        drop(held);
        for query in &queries {
            assert_eq!(get(query.clone()).await, StatusCode::OK, "{query}");
        }
        assert_eq!(admission.large_responses.available(), 1);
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
}
