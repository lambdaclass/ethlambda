//! `/eth/v1/beacon/execution_payload_envelopes/{block_id}`.
//!
//! Gloas moves a block's execution payload out of the block into a separate
//! signed envelope. This serves the one the node verified, which is also what
//! makes the node usable as a checkpoint-sync source for the payload of its
//! finalized block.

use axum::{
    Extension, Router,
    body::Body,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_engine::EngineClient;
use ethlambda_storage::{HeldEnvelope, Store};
use ethlambda_types::beacon::{
    blinded_envelope::BlindedEnvelope, containers::gloas::SignedExecutionPayloadEnvelope,
    fork::ForkName,
};
use ethlambda_types::primitives::H256;
use libssz::SszEncode;

use crate::{
    beacon::{
        ApiError, Envelope as ResponseEnvelope, accepted_encoding, admission::RpcAdmission,
        blocks::is_finalized, encoded_body_response, to_json_bytes,
    },
    shared::{
        block_id::{BlockId, IdError},
        content::{Encoding, with_consensus_version},
        optimistic::envelope_is_optimistic,
    },
};

pub(crate) fn routes() -> Router<Store> {
    Router::new().route(
        "/eth/v1/beacon/execution_payload_envelopes/{block_id}",
        get(get_envelope),
    )
}

/// The envelope for `block_id`.
///
/// 404 covers an unknown block and a block with no stored envelope alike: the
/// store holds verified envelopes only, so a pre-gloas block, a withheld
/// payload and a payload not yet received are indistinguishable here, and the
/// specification names no other status for them.
///
/// Read and encoded on the blocking pool, and held under the medium-response
/// gate until it has been sent (`RpcAdmission::run_held_body_with`), so a `503`
/// when that gate is full: an envelope is a whole execution payload, megabytes
/// of it, and its JSON twice that.
///
/// An envelope stored without its payload body is completed by the execution
/// client, between the read and the encoding, so that the wait holds no `jobs`
/// permit. When that fails the answer is a 503: the payload exists, and this
/// node cannot give it now.
async fn get_envelope(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    engine: Option<Extension<Option<EngineClient>>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    let encoding = match accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let engine = engine.and_then(|Extension(engine)| engine);
    match envelope_body(
        RpcAdmission::of(admission),
        store,
        engine,
        block_id,
        encoding,
    )
    .await
    {
        Ok(body) => with_consensus_version(encoded_body_response(body, encoding), ForkName::Gloas),
        Err(err) => err.into_response(),
    }
}

/// The body of [`get_envelope`]'s answer.
async fn envelope_body(
    admission: RpcAdmission,
    store: Store,
    engine: Option<EngineClient>,
    block_id: String,
    encoding: Encoding,
) -> Result<Body, ApiError> {
    // Taken before anything is read, so it bounds the envelopes in memory too.
    let held_memory = admission.medium_responses.enter().await?;
    let reader = store.clone();
    let (root, held) = admission
        .jobs
        .run_blocking(move || held_envelope(&reader, &block_id))
        .await??;
    let envelope = match held {
        HeldEnvelope::Full(envelope) => envelope,
        HeldEnvelope::Blinded(blinded) => rebuild(engine, blinded).await?,
    };
    let (body, ()) = admission
        .run_held_body_with(held_memory, move || {
            encode_envelope(&store, root, envelope, encoding).map(|bytes| (bytes, ()))
        })
        .await?;
    Ok(body)
}

/// The envelope for `block_id` as the store holds it, and its block's root.
/// Blocking: store reads.
fn held_envelope(store: &Store, block_id: &str) -> Result<(H256, HeldEnvelope), ApiError> {
    let not_found = ApiError::NotFound("Execution payload envelope not found");
    let read_failed = ApiError::Internal("store read failed");
    let root = match BlockId::parse(block_id).and_then(|id| id.resolve_beacon(store)) {
        Ok(root) => root,
        Err(IdError::Malformed) => return Err(ApiError::BadRequest("invalid block id")),
        Err(IdError::NotFound) => return Err(not_found),
        Err(IdError::Storage) => return Err(read_failed),
    };
    match store.get_execution_payload_envelope(&root) {
        Ok(Some(held)) => Ok((root, held)),
        Ok(None) => Err(not_found),
        Err(_) => Err(read_failed),
    }
}

/// Blocking: an encoding, and a store read for JSON's flags.
fn encode_envelope(
    store: &Store,
    root: H256,
    envelope: SignedExecutionPayloadEnvelope,
    encoding: Encoding,
) -> Result<Vec<u8>, ApiError> {
    match encoding {
        Encoding::Ssz => Ok(envelope.to_ssz()),
        Encoding::Json => {
            // Verified against its block's bid, so the payload's slot is the
            // block's.
            let slot = envelope.message.payload.slot_number;
            to_json_bytes(&ResponseEnvelope {
                version: ForkName::Gloas.as_str(),
                execution_optimistic: envelope_is_optimistic(store, root),
                finalized: is_finalized(store, root, slot)?,
                data: envelope,
            })
        }
    }
}

/// The original of an envelope stored without its payload body.
async fn rebuild(
    engine: Option<EngineClient>,
    blinded: BlindedEnvelope,
) -> Result<SignedExecutionPayloadEnvelope, ApiError> {
    let Some(engine) = engine else {
        return Err(ApiError::ServiceUnavailable(
            "this payload's body is kept by the execution client, and none is configured",
        ));
    };
    let mut rebuilt = engine
        .rebuild_envelopes_to_serve(vec![blinded])
        .await
        .map_err(|_| {
            ApiError::ServiceUnavailable("the execution client did not return this payload's body")
        })?;
    rebuilt.pop().flatten().ok_or(ApiError::ServiceUnavailable(
        "the execution client no longer has this payload's body",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{beacon_fixture, gloas_envelope, gloas_fixture};
    use axum::{body::Body, http::Request, http::StatusCode};
    use ethlambda_types::{beacon::fork_choice::PayloadStatusEnum, primitives::H256};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    async fn get(store: Store, uri: &str, accept: Option<&str>) -> axum::response::Response {
        let mut request = Request::builder().uri(uri);
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        routes()
            .with_state(store)
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    fn url(root: H256) -> String {
        format!("/eth/v1/beacon/execution_payload_envelopes/0x{root:x}")
    }

    async fn json_of(response: axum::response::Response) -> serde_json::Value {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn a_stored_envelope_is_served_as_json_with_the_flags() {
        let mut fixture = gloas_fixture();
        let (root, slot) = fixture.g1;
        fixture
            .store
            .insert_verified_payload(slot, &gloas_envelope(root, slot));

        // No verdict recorded: NOT_VALIDATED, so optimistic.
        let response = get(fixture.store.clone(), &url(root), None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("eth-consensus-version").unwrap(),
            "gloas"
        );
        let json = json_of(response).await;
        assert_eq!(json["version"], "gloas");
        assert_eq!(json["execution_optimistic"], true);
        assert_eq!(json["finalized"], false);
        assert_eq!(json["data"]["message"]["builder_index"], "3");

        fixture
            .store
            .insert_beacon_block_payload_status(root, slot, PayloadStatusEnum::Valid);
        let json = json_of(get(fixture.store, &url(root), None).await).await;
        assert_eq!(json["execution_optimistic"], false);
    }

    /// A stored envelope row that does not decode is a `500`, never a panic
    /// on the request path.
    #[tokio::test]
    async fn a_corrupt_envelope_row_is_a_500() {
        use ethlambda_storage::{StorageBackend, Table, backend::InMemoryBackend};
        let backend: std::sync::Arc<dyn StorageBackend> =
            std::sync::Arc::new(InMemoryBackend::default());
        let mut store = Store::init_beacon(
            std::sync::Arc::clone(&backend),
            1_606_824_023,
            ethlambda_types::beacon::config::Config::mainnet(),
            H256::ZERO,
            ethlambda_types::checkpoint::Checkpoint::default(),
            0,
        );
        let slot = 70;
        let block = crate::test_utils::gloas_beacon_block(
            slot,
            H256::repeat_byte(1),
            H256::repeat_byte(2),
            H256::repeat_byte(3),
        );
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).unwrap();
        let key = [slot.to_be_bytes().as_slice(), root.0.as_slice()].concat();
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::ExecutionPayloadEnvelopes,
                vec![(key, vec![0xde, 0xad])],
            )
            .unwrap();
        batch.commit().unwrap();

        let response = get(store, &url(root), None).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn a_stored_envelope_is_served_as_ssz_on_request() {
        let mut fixture = gloas_fixture();
        let (root, slot) = fixture.g1;
        let envelope = gloas_envelope(root, slot);
        fixture.store.insert_verified_payload(slot, &envelope);

        let response = get(fixture.store, &url(root), Some("application/octet-stream")).await;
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
            "gloas"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), envelope.to_ssz().as_slice());
    }

    /// An envelope stored without its payload body is served as the original
    /// once the execution client gives the body back, and is a 503 when it
    /// does not: a 404 would say the payload does not exist.
    #[tokio::test]
    async fn a_blinded_envelope_is_completed_or_a_503() {
        use ethlambda_engine::mock::MockBodies;
        let mut fixture = gloas_fixture();
        let (root, slot) = fixture.g1;
        let mut envelope = gloas_envelope(root, slot);
        envelope.message.payload.transactions = vec![vec![2u8; 40].into()].try_into().unwrap();
        fixture.store.insert_verified_payload(slot, &envelope);
        let blinded = BlindedEnvelope::from(envelope.clone());
        let blinded = fixture.store.blind_envelopes(vec![(slot, root, blinded)]);
        assert_eq!(blinded.unwrap(), 1);
        let (engine, mock) = MockBodies::start().await;

        let get = |engine: Option<EngineClient>| {
            let request = Request::builder()
                .uri(url(root))
                .header("accept", "application/octet-stream")
                .body(Body::empty())
                .unwrap();
            routes()
                .layer(Extension(engine))
                .with_state(fixture.store.clone())
                .oneshot(request)
        };
        for engine in [None, Some(engine.clone())] {
            let response = get(engine).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }

        mock.hold(&envelope);
        let response = get(Some(engine)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), envelope.to_ssz().as_slice());
    }

    #[tokio::test]
    async fn a_gloas_block_without_a_stored_envelope_is_a_404() {
        let fixture = gloas_fixture();
        let response = get(fixture.store, &url(fixture.g1.0), None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let json = json_of(response).await;
        assert_eq!(json["message"], "Execution payload envelope not found");
    }

    #[tokio::test]
    async fn an_unknown_block_is_a_404_and_a_malformed_id_a_400() {
        let fixture = beacon_fixture(64);
        let unknown = url(H256::from([0xee; 32]));
        assert_eq!(
            get(fixture.store.clone(), &unknown, None).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get(
                fixture.store,
                "/eth/v1/beacon/execution_payload_envelopes/nope",
                None
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }

    /// The specification's error list has no status for a pre-gloas block, and
    /// such a block has no envelope, so it reads as not found.
    #[tokio::test]
    async fn a_pre_gloas_block_has_no_envelope() {
        let fixture = gloas_fixture();
        let response = get(fixture.store, &url(fixture.head_root), None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
