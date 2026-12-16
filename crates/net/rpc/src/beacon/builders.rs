//! `POST /eth/v1/beacon/states/{state_id}/builders`: the builder registry of a
//! gloas state, filtered by id and status.
//!
//! The Beacon API defines only the POST form, so a builder list is a request
//! with a body rather than a query string.
//!
//! At PQ a builder is named by its 40-byte leanXMSS key, and its record is
//! rendered as the specification's PQ `Builder` with that key, not the 48-byte
//! form the registry holds it in.

use std::collections::HashSet;

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Path, State},
    response::{IntoResponse, Response},
    routing::post,
};
use ethlambda_state_transition::beacon::helpers::gloas::is_active_builder;
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    constants::{FAR_FUTURE_EPOCH, XMSS_PUBLIC_KEY_SIZE},
    containers::{gloas::Builder, pq::BuilderRecord},
    fork::ForkName,
    primitives::{BlsPubkey, ValidatorIndex, XmssPubkey},
};
use serde::{Deserialize, Serialize};

use crate::beacon::{
    ApiError, admission::RpcAdmission, body_response, states::null_as_empty, to_json_bytes,
};
use crate::shared::state_id::resolve;

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route(
            "/eth/v1/beacon/states/{state_id}/builders",
            post(post_builders),
        )
        .route_layer(axum::middleware::from_fn(super::json_only))
}

/// `api.yaml#BuilderStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BuilderStatus {
    Pending,
    Active,
    Exited,
}

impl BuilderStatus {
    fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Exited => "exited",
        }
    }

    fn bit(self) -> u8 {
        1 << self as u8
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "pending" => Some(Self::Pending),
            "active" => Some(Self::Active),
            "exited" => Some(Self::Exited),
            _ => None,
        }
    }
}

/// A builder id: a registry index or a public key, 48 bytes, or at PQ the
/// 40-byte leanXMSS key, held in the registry's 48-byte form.
enum BuilderId {
    Index(u64),
    Pubkey(BlsPubkey),
}

impl BuilderId {
    fn parse(text: &str) -> Result<Self, ApiError> {
        let invalid = || ApiError::BadRequest("invalid builder id");
        if let Some(digits) = text.strip_prefix("0x") {
            let bytes = hex::decode(digits).map_err(|_| invalid())?;
            if bytes.len() == XMSS_PUBLIC_KEY_SIZE {
                let key = XmssPubkey(bytes.try_into().map_err(|_| invalid())?);
                return Ok(Self::Pubkey(key.to_request_key()));
            }
            let bytes: [u8; 48] = bytes.try_into().map_err(|_| invalid())?;
            return Ok(Self::Pubkey(BlsPubkey(bytes)));
        }
        text.parse().map(Self::Index).map_err(|_| invalid())
    }
}

/// The ids a request names, as two sets, so the registry is filtered in one
/// pass with a constant-time test per builder, whatever the number of ids.
#[derive(Default)]
struct Selection {
    indices: HashSet<u64>,
    pubkeys: HashSet<BlsPubkey>,
}

impl Selection {
    fn of(ids: Vec<BuilderId>) -> Self {
        let mut selection = Self::default();
        for id in ids {
            match id {
                BuilderId::Index(index) => selection.indices.insert(index),
                BuilderId::Pubkey(pubkey) => selection.pubkeys.insert(pubkey),
            };
        }
        selection
    }

    fn is_empty(&self) -> bool {
        self.indices.is_empty() && self.pubkeys.is_empty()
    }

    fn selects(&self, index: u64, builder: &Builder) -> bool {
        self.indices.contains(&index) || self.pubkeys.contains(&builder.pubkey)
    }
}

/// The optional request body. Empty, absent or `null` filters select
/// everything, as the validators endpoint's do.
#[derive(Debug, Default, Deserialize)]
struct BuildersRequest {
    #[serde(default, deserialize_with = "null_as_empty")]
    ids: Vec<String>,
    #[serde(default, deserialize_with = "null_as_empty")]
    statuses: Vec<String>,
}

#[derive(Debug, Serialize)]
struct BuilderEntry<'a> {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    index: ValidatorIndex,
    status: &'static str,
    builder: BuilderView<'a>,
}

/// A builder as the Beacon API renders it: gloas's record, or at PQ the
/// specification's PQ `Builder`, whose `pubkey` is the 40-byte leanXMSS key.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum BuilderView<'a> {
    Shared(&'a Builder),
    Pq(BuilderRecord),
}

/// `POST /eth/v1/beacon/states/{state_id}/builders`.
///
/// An id naming no builder is omitted rather than failing the request. The
/// answer is in registry order, which the specification leaves unspecified.
async fn post_builders(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = super::require_json_content_type(&headers) {
        return err.into_response();
    }
    match builders_response(&store, admission, &state_id, &body).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

/// The filters are parsed, and an unknown status refused, before any state is
/// loaded; the scan and the encoding run on the blocking pool under the API's
/// job gate.
async fn builders_response(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    body: &[u8],
) -> Result<Response, ApiError> {
    let request = if body.is_empty() {
        BuildersRequest::default()
    } else {
        serde_json::from_slice(body).map_err(|_| ApiError::BadRequest("invalid request body"))?
    };
    let ids = request
        .ids
        .iter()
        .map(|id| BuilderId::parse(id))
        .collect::<Result<Vec<_>, _>>()?;
    let selection = Selection::of(ids);
    // One bit per status, folded before the registry is read, so the scan
    // tests a mask per builder however many entries the filter repeats.
    let statuses = request.statuses.iter().try_fold(0u8, |bits, status| {
        BuilderStatus::parse(status)
            .map(|status| bits | status.bit())
            .ok_or(ApiError::BadRequest("invalid status"))
    })?;
    let admission = RpcAdmission::of(admission);
    let resolved = resolve(store, &admission, state_id).await?;
    // The builder registry is a gloas-family field: heze keeps it unchanged.
    if resolved.state.gloas_family().is_none() {
        return Err(ApiError::BadRequest(
            "the requested state is prior to Gloas",
        ));
    }

    let body = admission
        .jobs
        .run_blocking(move || {
            let Some(inner) = resolved.state.gloas_family() else {
                return Err(ApiError::BadRequest(
                    "the requested state is prior to Gloas",
                ));
            };
            let mut entries = Vec::new();
            for (index, builder) in inner.builders.iter().enumerate() {
                let index = index as u64;
                if !(selection.is_empty() || selection.selects(index, builder)) {
                    continue;
                }
                let status = if builder.withdrawable_epoch != FAR_FUTURE_EPOCH {
                    BuilderStatus::Exited
                } else if is_active_builder(&inner, index).unwrap_or(false) {
                    BuilderStatus::Active
                } else {
                    BuilderStatus::Pending
                };
                if statuses != 0 && statuses & status.bit() == 0 {
                    continue;
                }
                // A PQ builder carries leanXMSS material in place of a BLS
                // key, and is reported in its own shape.
                let builder = if resolved.state.fork_name() == ForkName::Pq {
                    BuilderView::Pq(BuilderRecord::from(builder))
                } else {
                    BuilderView::Shared(builder)
                };
                entries.push(BuilderEntry {
                    index,
                    status: status.name(),
                    builder,
                });
            }
            to_json_bytes(&serde_json::json!({
                "execution_optimistic": resolved.execution_optimistic,
                "finalized": resolved.finalized,
                "data": entries,
            }))
        })
        .await??;
    // The job permit is released here, once the body is encoded: a client
    // that reads it slowly must not hold one of the gate's few permits, which
    // the submission endpoints need too.
    Ok(body_response(
        axum::body::Body::from(body),
        crate::JSON_CONTENT_TYPE,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::beacon_store_with_config;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
    use ethlambda_types::beacon::containers::BeaconState;
    use ethlambda_types::beacon::{config::Config, fork::ForkName};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    fn builder(seed: u8, deposit_epoch: u64, withdrawable_epoch: u64) -> Builder {
        Builder {
            pubkey: BlsPubkey([seed; 48]),
            version: 3,
            execution_address: Default::default(),
            balance: 32_000_000_000 + u64::from(seed),
            deposit_epoch,
            withdrawable_epoch,
        }
    }

    /// A gloas head state whose registry holds an active builder (0), a
    /// pending one (1, deposited at the finalized epoch) and an exited one (2).
    fn gloas_state_with_builders() -> BeaconState {
        let mut state = with_signing_validators_at(ForkName::Gloas, 64);
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        inner.finalized_checkpoint.epoch = 10;
        for builder in [
            builder(1, 3, FAR_FUTURE_EPOCH),
            builder(2, 10, FAR_FUTURE_EPOCH),
            builder(3, 3, 20),
        ] {
            inner.builders.push(builder);
        }
        state
    }

    async fn post_to(store: Store, state_id: &str, body: &str) -> (StatusCode, serde_json::Value) {
        let request = Request::post(format!("/eth/v1/beacon/states/{state_id}/builders"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = routes().with_state(store).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    fn gloas_store() -> Store {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        beacon_store_with_config(gloas_state_with_builders(), config).0
    }

    fn indices(json: &serde_json::Value) -> Vec<String> {
        json["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["index"].as_str().unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    async fn every_builder_is_listed_in_registry_order_with_its_status() {
        // `null` is the Beacon API's "no filtering on that attribute", as on
        // the validators endpoint, not a malformed body.
        for body in [
            "",
            "{}",
            r#"{"ids":[],"statuses":[]}"#,
            r#"{"ids":null,"statuses":null}"#,
        ] {
            let (status, json) = post_to(gloas_store(), "head", body).await;
            assert_eq!(status, StatusCode::OK, "{body:?}");
            assert_eq!(indices(&json), ["0", "1", "2"]);
            let statuses: Vec<_> = json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["status"].as_str().unwrap().to_string())
                .collect();
            assert_eq!(statuses, ["active", "pending", "exited"]);
            assert_eq!(json["execution_optimistic"], false);
            assert!(json["finalized"].is_boolean());
        }
    }

    #[tokio::test]
    async fn numbers_are_quoted() {
        let (_, json) = post_to(gloas_store(), "head", "").await;
        let first = &json["data"][0];
        assert_eq!(first["index"], "0");
        assert_eq!(first["builder"]["version"], "3");
        assert_eq!(first["builder"]["balance"], "32000000001");
        assert_eq!(first["builder"]["deposit_epoch"], "3");
        assert_eq!(
            first["builder"]["withdrawable_epoch"],
            FAR_FUTURE_EPOCH.to_string()
        );
        assert!(
            first["builder"]["pubkey"]
                .as_str()
                .unwrap()
                .starts_with("0x")
        );
    }

    #[tokio::test]
    async fn builders_are_selected_by_index_or_public_key_and_unknown_ids_are_omitted() {
        let pubkey = format!("0x{}", "03".repeat(48));
        let body = format!(r#"{{"ids":["1","{pubkey}","99","0x{}"]}}"#, "ff".repeat(48));
        let (status, json) = post_to(gloas_store(), "head", &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(indices(&json), ["1", "2"]);
    }

    #[tokio::test]
    async fn the_status_filter_narrows_the_list() {
        let (_, json) = post_to(gloas_store(), "head", r#"{"statuses":["active"]}"#).await;
        assert_eq!(indices(&json), ["0"]);
        let (_, json) = post_to(
            gloas_store(),
            "head",
            r#"{"statuses":["pending","exited"]}"#,
        )
        .await;
        assert_eq!(indices(&json), ["1", "2"]);
        let (_, json) = post_to(
            gloas_store(),
            "head",
            r#"{"ids":["0","1"],"statuses":["exited"]}"#,
        )
        .await;
        assert!(indices(&json).is_empty());
    }

    #[tokio::test]
    async fn a_bad_body_id_or_status_is_a_400() {
        for body in [
            "not json",
            r#"{"ids":["zero"]}"#,
            r#"{"ids":["0x1234"]}"#,
            r#"{"statuses":["retired"]}"#,
            r#"{"ids":"0"}"#,
        ] {
            let (status, _) = post_to(gloas_store(), "head", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
    }

    /// At PQ a builder is asked for and rendered by its 40-byte leanXMSS key,
    /// never by the 48-byte form the registry holds.
    #[tokio::test]
    async fn a_pq_builder_is_named_by_its_40_byte_key() {
        let key = XmssPubkey([7; XMSS_PUBLIC_KEY_SIZE]);
        let mut state = with_signing_validators_at(ForkName::Pq, 64);
        let BeaconState::Pq(inner) = &mut state else {
            unreachable!("built as PQ")
        };
        inner.builders.push(BuilderRecord {
            pubkey: key,
            version: 3,
            balance: 32_000_000_000,
            deposit_epoch: 0,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
            ..Default::default()
        });
        let config = ForkName::ALL
            .into_iter()
            .filter(|&fork| fork <= ForkName::Pq)
            .fold(Config::mainnet(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            });
        let (store, _) = beacon_store_with_config(state, config);

        let short = format!("0x{}", hex::encode(key.0));
        let body = format!(r#"{{"ids":["{short}"]}}"#);
        let (status, json) = post_to(store.clone(), "head", &body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(indices(&json), ["0"]);
        assert_eq!(json["data"][0]["builder"]["pubkey"], short);

        // The 48-byte form still names it, and is still not what is shown.
        let long = format!("0x{}", hex::encode(key.to_request_key().0));
        let body = format!(r#"{{"ids":["{long}"]}}"#);
        let (status, json) = post_to(store, "head", &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"][0]["builder"]["pubkey"], short);
    }

    #[tokio::test]
    async fn a_pre_gloas_state_is_a_400_and_an_unknown_one_a_404() {
        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let (store, _) = beacon_store_with_config(state, Config::mainnet());
        let (status, json) = post_to(store, "head", "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["message"], "the requested state is prior to Gloas");

        let (status, _) = post_to(gloas_store(), "999999", "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = post_to(gloas_store(), "nonsense", "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
