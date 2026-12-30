//! The state endpoints gloas adds: a slot's payload timeliness committee and
//! the two builder payment queues.
//!
//! | Route | Answer |
//! |---|---|
//! | `GET /eth/v1/beacon/states/{state_id}/ptc` | `get_ptc` for `?slot` (default: the state's slot) |
//! | `GET /eth/v1/beacon/states/{state_id}/builder_pending_payments` | the state's `builder_pending_payments` |
//! | `GET /eth/v1/beacon/states/{state_id}/builder_pending_withdrawals` | the state's `builder_pending_withdrawals` |
//!
//! Each answers JSON by default and SSZ on `Accept: application/octet-stream`,
//! and a state before gloas is a `400`, as the Beacon API requires.

use axum::{
    Extension, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_state_transition::beacon::helpers::gloas::get_ptc;
use ethlambda_storage::Store;
use ethlambda_types::beacon::containers::GloasFamily;
use libssz::SszEncode as _;
use serde::Serialize;

use crate::beacon::{
    ApiError, Envelope, accepted_encoding, admission::RpcAdmission, encoded_body_response,
    query_u64, to_json_bytes,
};
use crate::shared::content::{Encoding, ssz_response, with_consensus_version};
use crate::shared::state_id::{ResolvedState, resolve};

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route("/eth/v1/beacon/states/{state_id}/ptc", get(get_state_ptc))
        .route(
            "/eth/v1/beacon/states/{state_id}/builder_pending_payments",
            get(get_builder_pending_payments),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/builder_pending_withdrawals",
            get(get_builder_pending_withdrawals),
        )
}

const PRE_GLOAS: ApiError = ApiError::BadRequest("the requested state is prior to Gloas");

/// The gloas or heze state `state_id` names, or the error the Beacon API
/// gives for one that does not resolve or is older than gloas. Heze keeps
/// every field these endpoints serve.
async fn load_gloas(
    store: &Store,
    admission: &RpcAdmission,
    state_id: &str,
) -> Result<ResolvedState, ApiError> {
    let resolved = resolve(store, admission, state_id).await?;
    if resolved.state.gloas_family().is_none() {
        return Err(PRE_GLOAS);
    }
    Ok(resolved)
}

/// `GET /eth/v1/beacon/states/{state_id}/ptc`.
///
/// The committee comes from the state's cached `ptc_window` through
/// `get_ptc`, so the slot's epoch must be the state's previous, current or
/// lookahead epoch, and at or past the gloas fork; any other slot is a `400`,
/// and so is a `slot` that is not one unsigned decimal named once
/// ([`query_u64`]).
/// The SSZ form is `Container{slot, validators: Vector[ValidatorIndex,
/// PTC_SIZE]}`, both fixed-size, so its bytes are the two encodings in order.
async fn get_state_ptc(
    Path(state_id): Path<String>,
    Query(pairs): Query<Vec<(String, String)>>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    let encoding = match accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let slot = match query_u64(&pairs, "slot") {
        Ok(slot) => slot,
        Err(err) => return err.into_response(),
    };
    let resolved = match load_gloas(&store, &RpcAdmission::of(admission), &state_id).await {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    let state = &resolved.state;
    let slot = slot.unwrap_or_else(|| state.slot());
    let config = store.config();
    let Ok(committee) = get_ptc(state, slot, &config) else {
        return ApiError::BadRequest(
            "the slot is prior to Gloas or outside the state's PTC window",
        )
        .into_response();
    };
    match encoding {
        Encoding::Ssz => {
            let mut bytes = slot.to_ssz();
            bytes.extend(committee.to_ssz());
            ssz_response(bytes)
        }
        Encoding::Json => {
            let validators: Vec<String> = committee.iter().map(u64::to_string).collect();
            crate::json_response(serde_json::json!({
                "execution_optimistic": resolved.execution_optimistic,
                "finalized": resolved.finalized,
                "data": { "slot": slot.to_string(), "validators": validators },
            }))
        }
    }
}

/// One of the gloas state's payment queues, versioned as the Beacon API asks:
/// `ssz` and `items` read it off the state for the encoding the caller chose.
///
/// Encoded on the blocking pool, and held under the medium-response gate until
/// it has been sent (`RpcAdmission::run_medium_body`), as the other pending
/// queues are, so a `503` when that gate is full.
async fn versioned_queue<T: Serialize + 'static>(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    headers: &HeaderMap,
    ssz: fn(&GloasFamily<'_>) -> Vec<u8>,
    items: for<'a> fn(&GloasFamily<'a>) -> Vec<&'a T>,
) -> Response {
    let encoding = match accepted_encoding(headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let admission = RpcAdmission::of(admission);
    let resolved = match load_gloas(store, &admission, state_id).await {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    // The state's own fork: gloas, or heze, which keeps the field.
    let fork = resolved.state.fork_name();
    let encode = move || {
        let Some(inner) = resolved.state.gloas_family() else {
            return Err(PRE_GLOAS);
        };
        match encoding {
            Encoding::Ssz => Ok(ssz(&inner)),
            Encoding::Json => to_json_bytes(&Envelope {
                version: fork.as_str(),
                execution_optimistic: resolved.execution_optimistic,
                finalized: resolved.finalized,
                data: items(&inner),
            }),
        }
    };
    match admission.run_medium_body(encode).await {
        Ok(body) => with_consensus_version(encoded_body_response(body, encoding), fork),
        Err(err) => err.into_response(),
    }
}

/// `GET /eth/v1/beacon/states/{state_id}/builder_pending_payments`: the
/// `2 * SLOTS_PER_EPOCH` payment slots, empty ones included.
async fn get_builder_pending_payments(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    versioned_queue(
        &store,
        admission,
        &state_id,
        &headers,
        |state| state.builder_pending_payments.to_ssz(),
        |state| state.builder_pending_payments.iter().collect(),
    )
    .await
}

/// `GET /eth/v1/beacon/states/{state_id}/builder_pending_withdrawals`.
async fn get_builder_pending_withdrawals(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    versioned_queue(
        &store,
        admission,
        &state_id,
        &headers,
        |state| state.builder_pending_withdrawals.to_ssz(),
        |state| state.builder_pending_withdrawals.iter().collect(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::beacon_store_with_config;
    use axum::http::header;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::{
        config::Config,
        containers::gloas::{self, BuilderPendingPayment, BuilderPendingWithdrawal},
        containers::{BeaconState, SignedBeaconBlock},
        primitives::ExecutionAddress,
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    /// A gloas head state, on a schedule that puts gloas at genesis, with one
    /// pending payment in slot 3 and one pending withdrawal.
    fn gloas_store() -> (Store, BeaconState) {
        let mut state = with_signing_validators_at(ForkName::Gloas, 64);
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        let withdrawal = BuilderPendingWithdrawal {
            fee_recipient: ExecutionAddress::ZERO,
            amount: 7,
            builder_index: 2,
        };
        inner.builder_pending_payments[3] = BuilderPendingPayment {
            weight: 5,
            withdrawal: withdrawal.clone(),
            proposer_index: 9,
        };
        inner.builder_pending_withdrawals.push(withdrawal);
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let store = beacon_store_with_config(state.clone(), config).0;
        (store, state)
    }

    /// The payment queues, the builder registry, the operation pool's lists
    /// and a block's envelope can each run to megabytes, so each is encoded
    /// and held under the medium-response gate: with it full they are a `503`,
    /// in either encoding, and each keeps its permit until its body has been
    /// read, not only until it was encoded.
    #[tokio::test]
    async fn the_long_lists_and_the_envelope_go_through_the_medium_gate() {
        use crate::beacon::admission::Gate;

        let (mut store, _) = gloas_store();
        let (slot, head_root) = store.beacon_head().expect("a head");
        // An envelope is stored as its block's fork's container.
        let mut block = gloas::SignedBeaconBlock::default();
        block.message.slot = slot;
        store
            .insert_signed_block(head_root, SignedBeaconBlock::Gloas(block))
            .expect("a gloas head");
        let envelope = crate::test_utils::gloas_envelope(head_root, slot).into();
        store.insert_verified_payload(slot, &envelope);
        let admission = RpcAdmission {
            medium_responses: Gate::new("medium", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::default()
        };
        let app = routes()
            .merge(crate::beacon::envelopes::routes())
            .merge(crate::beacon::operations::routes())
            .merge(crate::beacon::builders::routes())
            .with_state(store)
            .layer(Extension(admission.clone()));
        let request = |method: &str, uri: &str, accept: &str| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::ACCEPT, accept)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::empty())
                .unwrap()
        };
        let json = "application/json";
        let ssz = "application/octet-stream";
        for (method, uri, accept) in [
            (
                "GET",
                "/eth/v1/beacon/states/head/builder_pending_payments",
                json,
            ),
            (
                "GET",
                "/eth/v1/beacon/states/head/builder_pending_payments",
                ssz,
            ),
            (
                "GET",
                "/eth/v1/beacon/states/head/builder_pending_withdrawals",
                json,
            ),
            (
                "GET",
                "/eth/v1/beacon/states/head/builder_pending_withdrawals",
                ssz,
            ),
            (
                "GET",
                "/eth/v1/beacon/execution_payload_envelopes/head",
                json,
            ),
            (
                "GET",
                "/eth/v1/beacon/execution_payload_envelopes/head",
                ssz,
            ),
            ("GET", "/eth/v1/beacon/pool/proposer_slashings", json),
            ("GET", "/eth/v2/beacon/pool/attester_slashings", json),
            ("GET", "/eth/v1/beacon/pool/voluntary_exits", json),
            ("GET", "/eth/v1/beacon/pool/bls_to_execution_changes", json),
            ("POST", "/eth/v1/beacon/states/head/builders", json),
        ] {
            let send = || app.clone().oneshot(request(method, uri, accept));
            let held = admission.medium_responses.try_enter().unwrap();
            let refused = send().await.unwrap();
            assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
            drop(held);

            let response = send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            assert_eq!(admission.medium_responses.available(), 0, "{uri}");
            response.into_body().collect().await.unwrap();
            assert_eq!(admission.medium_responses.available(), 1, "{uri}");
        }
    }

    async fn get(
        store: Store,
        uri: &str,
        accept: Option<&str>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::get(uri);
        if let Some(accept) = accept {
            request = request.header(header::ACCEPT, accept);
        }
        let response = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body.to_vec())
    }

    fn json(body: &[u8]) -> serde_json::Value {
        serde_json::from_slice(body).unwrap()
    }

    #[tokio::test]
    async fn the_ptc_defaults_to_the_states_slot_and_quotes_its_numbers() {
        let (store, state) = gloas_store();
        let expected = get_ptc(&state, state.slot(), &store.config()).unwrap();
        let (status, _, body) = get(store, "/eth/v1/beacon/states/head/ptc", None).await;
        assert_eq!(status, StatusCode::OK);
        let json = json(&body);
        assert_eq!(json["data"]["slot"], state.slot().to_string());
        let validators: Vec<String> = expected.iter().map(u64::to_string).collect();
        assert_eq!(json["data"]["validators"], serde_json::json!(validators));
        assert_eq!(json["execution_optimistic"], false);
    }

    #[tokio::test]
    async fn the_ptc_in_ssz_is_the_slot_then_the_committee() {
        let (store, state) = gloas_store();
        let expected = get_ptc(&state, state.slot(), &store.config()).unwrap();
        let (status, _, body) = get(
            store,
            "/eth/v1/beacon/states/head/ptc",
            Some("application/octet-stream"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut want = state.slot().to_ssz();
        want.extend(expected.to_ssz());
        assert_eq!(body, want);
    }

    #[tokio::test]
    async fn a_ptc_slot_outside_the_window_or_unparseable_is_a_400() {
        let (store, _) = gloas_store();
        for uri in [
            "/eth/v1/beacon/states/head/ptc?slot=999999",
            "/eth/v1/beacon/states/head/ptc?slot=soon",
        ] {
            let (status, _, _) = get(store.clone(), uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        }
    }

    /// `slot` is one unsigned decimal when given: a sign, a repeat or an
    /// empty value is a `400` in the Beacon API's error shape, where the
    /// same slot named plainly is answered.
    #[tokio::test]
    async fn a_ptc_slot_is_one_unsigned_decimal() {
        let (store, state) = gloas_store();
        let slot = state.slot();
        for query in [
            format!("?slot=+{slot}"),
            format!("?slot=%2B{slot}"),
            format!("?slot={slot}&slot={slot}"),
            "?slot=".to_string(),
        ] {
            let uri = format!("/eth/v1/beacon/states/head/ptc{query}");
            let (status, _, body) = get(store.clone(), &uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(json(&body)["code"], 400, "{uri}");
        }
        let uri = format!("/eth/v1/beacon/states/head/ptc?slot={slot}");
        let (status, _, _) = get(store, &uri, None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_builder_queues_are_versioned_and_quoted() {
        let (store, state) = gloas_store();
        let (status, headers, body) = get(
            store.clone(),
            "/eth/v1/beacon/states/head/builder_pending_payments",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["eth-consensus-version"], "gloas");
        let payments = json(&body);
        assert_eq!(payments["version"], "gloas");
        let BeaconState::Gloas(inner) = &state else {
            unreachable!("built as gloas")
        };
        assert_eq!(
            payments["data"].as_array().unwrap().len(),
            inner.builder_pending_payments.len()
        );
        assert_eq!(payments["data"][3]["weight"], "5");
        assert_eq!(payments["data"][3]["withdrawal"]["builder_index"], "2");

        let (status, _, body) = get(
            store,
            "/eth/v1/beacon/states/head/builder_pending_withdrawals",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let withdrawals = json(&body);
        assert_eq!(withdrawals["data"][0]["amount"], "7");
    }

    #[tokio::test]
    async fn the_builder_queues_in_ssz_are_the_states_own_encodings() {
        let (store, state) = gloas_store();
        let BeaconState::Gloas(inner) = &state else {
            unreachable!("built as gloas")
        };
        let ssz = Some("application/octet-stream");
        let (_, _, payments) = get(
            store.clone(),
            "/eth/v1/beacon/states/head/builder_pending_payments",
            ssz,
        )
        .await;
        assert_eq!(payments, inner.builder_pending_payments.to_ssz());
        let (_, headers, withdrawals) = get(
            store,
            "/eth/v1/beacon/states/head/builder_pending_withdrawals",
            ssz,
        )
        .await;
        assert_eq!(withdrawals, inner.builder_pending_withdrawals.to_ssz());
        assert_eq!(headers["eth-consensus-version"], "gloas");
    }

    #[tokio::test]
    async fn a_pre_gloas_state_is_a_400() {
        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let (store, _) = beacon_store_with_config(state, Config::mainnet());
        for uri in [
            "/eth/v1/beacon/states/head/ptc",
            "/eth/v1/beacon/states/head/builder_pending_payments",
            "/eth/v1/beacon/states/head/builder_pending_withdrawals",
        ] {
            let (status, _, _) = get(store.clone(), uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        }
    }
}
