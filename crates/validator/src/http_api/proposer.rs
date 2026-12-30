//! `GET`, `POST` and `DELETE /eth/v1/validator/{pubkey}/feerecipient`,
//! `/graffiti` and `/gas_limit`.
//!
//! Each overrides one validator's setting in [`ProposerSettings`], and first
//! writes it onto that validator's entry in `validator_definitions.yml`, so a
//! restart runs with it. See [`crate::proposer_settings`] for when a change
//! takes effect.
//!
//! `GET` answers the validator's own value, or the process-wide default when it
//! has none, as the specification asks. `DELETE` drops the validator's own
//! value, so it is back on the default; it answers 204 whether or not there was
//! one to drop.
//!
//! Graffiti also has `--graffiti-file`, read ahead of the validator's own
//! value, and `GET graffiti` answers what the next proposal would carry, the
//! file included (see `ProposerSettings::reported_graffiti`). A `POST` or
//! `DELETE` is written and applied as usual while the file is set, and shows
//! in proposals and in `GET` whenever the file names neither the key nor a
//! `default`.
//!
//! Every route answers 404 for a key this client does not hold. The check and
//! the change happen under one hold of `definitions_lock`, which a keystore
//! delete also holds from before it removes the key until after it has
//! forgotten the key's settings, so a delete cannot land between them and
//! leave an override behind for a key that is gone. The validator store's own
//! lock is read for the check alone and released before the file is touched,
//! since the duty loop signs under it. The file is written before memory
//! changes: a failed write is a 500 that changes nothing, so what the operator
//! sees is what the next restart loads.
//!
//! One failure is not a failed write. When the file was replaced and only the
//! flush of its directory failed, the change is what every reader of the
//! file sees, so it is applied in memory too, and the answer is still a 500,
//! saying the change is in effect and may not survive a power loss. Repeating
//! the request saves the file again, which is what flushes it.
//!
//! `definitions_lock` is the keystore routes' lock, so a change made while an
//! import is decrypting its batch waits for the import. The file work itself
//! runs on the blocking pool, not on the runtime's workers beside the duties.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use ethlambda_types::beacon::primitives::BlsPubkey;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::Error;
use crate::beacon_node::dto::{encode_hex, parse_pubkey};
use crate::http_api::KeymanagerContext;
use crate::http_api::keystores::{Utf8Json, Utf8JsonRejection, save_definitions};
use crate::keys::{ValidatorDefinitions, ValidatorStore};
use crate::proposer_settings::{
    GRAFFITI_BYTES, SettingChange, fee_recipient_from_text, graffiti_from_text, graffiti_to_text,
};

/// The keymanager API's error body, `{"message": ...}`.
#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    NotFound(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message),
            ApiError::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, message),
        };
        (status, Json(serde_json::json!({ "message": message }))).into_response()
    }
}

impl From<JsonRejection> for ApiError {
    /// A body that is not the request's JSON is a 400, as every route here
    /// declares, rather than axum's own 415 or 422.
    fn from(rejection: JsonRejection) -> Self {
        ApiError::BadRequest(rejection.body_text())
    }
}

#[derive(Debug, Serialize)]
pub struct Data<T> {
    pub data: T,
}

#[derive(Debug, Serialize)]
pub struct FeeRecipientEntry {
    pub pubkey: String,
    pub ethaddress: String,
}

#[derive(Debug, Serialize)]
pub struct GraffitiEntry {
    pub pubkey: String,
    pub graffiti: String,
}

#[derive(Debug, Serialize)]
pub struct GasLimitEntry {
    pub pubkey: String,
    /// A decimal string, the specification's `Uint64`.
    pub gas_limit: String,
}

/// A request body that must be a JSON object, read as `T`.
///
/// serde reads a struct from a JSON array as readily as from an object (its
/// fields in order), so `["0x11..."]` would otherwise pass as a fee
/// recipient. The specification's bodies are objects; anything else (an
/// array, a string, a number, a boolean, `null`) fails to deserialize, which
/// is the routes' usual 400. An object goes through `T`'s own deserializer
/// unchanged, so its validation and error messages are those of `Json<T>`.
#[derive(Debug)]
pub struct ObjectBody<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectBody<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectOnly<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectOnly<T> {
            type Value = T;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }

        deserializer
            .deserialize_map(ObjectOnly(std::marker::PhantomData))
            .map(ObjectBody)
    }
}

#[derive(Debug, Deserialize)]
pub struct SetFeeRecipientRequest {
    pub ethaddress: String,
}

#[derive(Debug, Deserialize)]
pub struct SetGraffitiRequest {
    pub graffiti: String,
}

#[derive(Debug, Deserialize)]
pub struct SetGasLimitRequest {
    pub gas_limit: String,
}

/// The key in the path, or a 400 when it is not one.
pub(crate) fn parse_path_key(text: &str) -> Result<BlsPubkey, ApiError> {
    parse_pubkey(text).map_err(|err| ApiError::BadRequest(err.to_string()))
}

/// A 404 unless the store holds `pubkey`.
pub(crate) fn require_held(store: &ValidatorStore, pubkey: &BlsPubkey) -> Result<(), ApiError> {
    if store.contains(pubkey) {
        Ok(())
    } else {
        Err(ApiError::NotFound(format!(
            "no validator with pubkey {} is held by this client",
            encode_hex(&pubkey.0)
        )))
    }
}

/// Persist `change` on `pubkey`'s definitions entry, then apply it in memory.
///
/// Locks in the order the keystore routes take them: `definitions_lock`
/// first, which serialises this open-mutate-save cycle against a concurrent
/// import or delete, then `store`'s read lock for the held check.
///
/// The read lock is released as soon as the check has answered, not kept
/// across the file work below. It does not need to be: only a delete removes
/// a key, and a delete holds `definitions_lock` for its whole duration, so
/// none can land before the change is applied. And the duty loop signs under
/// that lock, so it is not one to hold across a file's read, write and flush
/// without a need: `tokio::sync::RwLock` is write-preferring, and a writer
/// queued behind a read held here would stall every signature due for as
/// long as the file took. Every writer today takes `definitions_lock` first
/// and so cannot queue here; not holding the read is what keeps that from
/// being something the duties depend on.
///
/// The file work runs on the blocking pool: it is a read, a write, a rename
/// and two flushes, with no await in any of them, and on a slow disk that is
/// a runtime worker held from the duties sharing it. The guard on
/// `definitions_lock` goes into the task with it, so the lock is released
/// when the file and the settings both hold the change and not when this
/// request stops being polled: a caller that hung up halfway would otherwise
/// let an import or a delete in beside a save still being written.
pub(crate) async fn persist_and_apply(
    context: &KeymanagerContext,
    pubkey: &BlsPubkey,
    change: SettingChange,
) -> Result<(), ApiError> {
    let definitions_guard = context.definitions_lock.clone().lock_owned().await;
    // The guard is a temporary of this statement, so it is gone before the
    // file is opened.
    require_held(&*context.store.read().await, pubkey)?;

    let (context, pubkey) = (context.clone(), *pubkey);
    let written = tokio::task::spawn_blocking(move || {
        let _definitions_guard = definitions_guard;
        write_and_apply(&context, &pubkey, change)
    });
    written.await.unwrap_or_else(|err| {
        Err(ApiError::Internal(format!(
            "the definitions file write did not run to its end: {err}"
        )))
    })
}

/// The file half of [`persist_and_apply`] and the change in memory that
/// follows it, with `definitions_lock` held by the caller. Synchronous, for
/// the blocking pool.
///
/// A held key with no entry in the file can only mean the file was edited
/// under a running client. That is a 500 naming the file rather than a
/// memory-only change the operator would believe persisted.
fn write_and_apply(
    context: &KeymanagerContext,
    pubkey: &BlsPubkey,
    change: SettingChange,
) -> Result<(), ApiError> {
    let path = context
        .validators_dir
        .join(crate::keys::definitions::DEFINITIONS_FILE);
    let mut definitions = ValidatorDefinitions::open(&context.validators_dir)
        .map_err(|err| ApiError::Internal(format!("could not read {}: {err}", path.display())))?;
    // The entry the next start reads this key's settings from, which is not
    // always the first one naming it; see `ValidatorDefinitions::position_of`.
    let Some(position) = definitions.position_of(pubkey) else {
        return Err(ApiError::Internal(format!(
            "validator {} is loaded but has no entry in {}; the file was changed under a \
             running client, so the change was not made",
            encode_hex(&pubkey.0),
            path.display()
        )));
    };
    definitions.0[position].apply(change.clone());

    // Through `save_definitions`, as every other writer of the file goes, so
    // `definitions_unflushed` stays true to what the last save left behind.
    let saved = save_definitions(context, &definitions);
    settle(context, pubkey, change, saved)
}

/// Apply `change` in memory when `saved` says the file holds it, and answer
/// for the save.
fn settle(
    context: &KeymanagerContext,
    pubkey: &BlsPubkey,
    change: SettingChange,
    saved: crate::Result<()>,
) -> Result<(), ApiError> {
    match saved {
        Ok(()) => {
            context.settings.apply(pubkey, change);
            Ok(())
        }
        // The rename landed: the file holds the change, and so does every
        // reader of it from here on, the next start included. Leaving memory
        // on the old value would have the two disagree, with the restart
        // switching to a value no request was ever answered for. So the
        // change is applied, and the caller is still told what is in doubt.
        Err(Error::Unflushed { path, source }) => {
            context.settings.apply(pubkey, change);
            warn!(
                pubkey = %encode_hex(&pubkey.0),
                %path,
                %source,
                "Proposer setting written and in effect, but the directory could not be flushed"
            );
            Err(ApiError::Internal(format!(
                "the change is written to {path} and in effect, but the directory could not be \
                 flushed ({source}), so it may not survive a power loss; repeat the request to \
                 flush it"
            )))
        }
        // Nothing at the file's path changed, so nothing changes here.
        Err(err) => Err(ApiError::Internal(format!(
            "could not write the definitions file, so the change was not made: {err}"
        ))),
    }
}

/// A decimal `u64` with no sign and no leading zero, the specification's
/// `Uint64` pattern. Stricter than `str::parse`, which takes a leading `+`.
/// `field` names the value in the 400.
pub(crate) fn parse_uint64(field: &str, text: &str) -> Result<u64, ApiError> {
    crate::builder_config::parse_uint64_text(field, text).map_err(ApiError::BadRequest)
}

pub async fn get_fee_recipient(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
) -> Result<Json<Data<FeeRecipientEntry>>, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    require_held(&*context.store.read().await, &pubkey)?;
    // No address at all, neither the validator's own nor a default, is a
    // configuration the specification does not describe. Answered as
    // Lighthouse answers it, since the zero address would read as a real
    // answer and this client never sends one to the beacon node.
    let Some(address) = context.settings.fee_recipient(&pubkey) else {
        return Err(ApiError::Internal(
            "no fee recipient is set for this validator and there is no \
             --suggested-fee-recipient default"
                .to_string(),
        ));
    };
    Ok(Json(Data {
        data: FeeRecipientEntry {
            pubkey: encode_hex(&pubkey.0),
            ethaddress: encode_hex(&address.0),
        },
    }))
}

pub async fn set_fee_recipient(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
    body: Result<Utf8Json<ObjectBody<SetFeeRecipientRequest>>, Utf8JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    let Utf8Json(ObjectBody(request)) = body?;
    let address = fee_recipient_from_text(&request.ethaddress)
        .map_err(|why| ApiError::BadRequest(format!("ethaddress {why}")))?;

    persist_and_apply(
        &context,
        &pubkey,
        SettingChange::FeeRecipient(Some(address)),
    )
    .await?;

    info!(
        pubkey = %encode_hex(&pubkey.0),
        fee_recipient = %encode_hex(&address.0),
        "Fee recipient set; sent to the beacon node with the next proposer preparation that \
         includes this validator"
    );
    Ok(StatusCode::ACCEPTED)
}

pub async fn delete_fee_recipient(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    persist_and_apply(&context, &pubkey, SettingChange::FeeRecipient(None)).await?;

    info!(pubkey = %encode_hex(&pubkey.0), "Fee recipient reset to the default");
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_graffiti(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
) -> Result<Json<Data<GraffitiEntry>>, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    require_held(&*context.store.read().await, &pubkey)?;
    // What the next proposal would carry, the graffiti file included. With
    // no graffiti anywhere a proposal sends none and the beacon node applies
    // its own; the specification has no way to say so, and an empty string
    // is the nearest answer. `reported_graffiti` is `next_graffiti` warning
    // only once about a run of failed reads, since clients poll this route.
    let graffiti = context.settings.reported_graffiti(&pubkey).await;
    Ok(Json(Data {
        data: GraffitiEntry {
            pubkey: encode_hex(&pubkey.0),
            graffiti: graffiti.as_ref().map(graffiti_to_text).unwrap_or_default(),
        },
    }))
}

pub async fn set_graffiti(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
    body: Result<Utf8Json<ObjectBody<SetGraffitiRequest>>, Utf8JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    let Utf8Json(ObjectBody(request)) = body?;
    let Some(graffiti) = graffiti_from_text(&request.graffiti) else {
        return Err(ApiError::BadRequest(format!(
            "graffiti is {} bytes encoded as UTF-8; the field holds {GRAFFITI_BYTES}",
            request.graffiti.len()
        )));
    };

    persist_and_apply(&context, &pubkey, SettingChange::Graffiti(Some(graffiti))).await?;

    info!(pubkey = %encode_hex(&pubkey.0), graffiti = ?request.graffiti, "Graffiti set");
    Ok(StatusCode::ACCEPTED)
}

pub async fn delete_graffiti(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    persist_and_apply(&context, &pubkey, SettingChange::Graffiti(None)).await?;

    info!(pubkey = %encode_hex(&pubkey.0), "Graffiti reset to the default");
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_gas_limit(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
) -> Result<Json<Data<GasLimitEntry>>, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    require_held(&*context.store.read().await, &pubkey)?;
    // The one in force now, which without an override or `--gas-limit` is
    // the schedule's for the current epoch (Lighthouse's answer too). Epoch 0
    // before genesis.
    let epoch = context.clock.current_epoch().unwrap_or(0);
    let gas_limit = context.settings.gas_limit(&pubkey, epoch);
    Ok(Json(Data {
        data: GasLimitEntry {
            pubkey: encode_hex(&pubkey.0),
            gas_limit: gas_limit.to_string(),
        },
    }))
}

pub async fn set_gas_limit(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
    body: Result<Utf8Json<ObjectBody<SetGasLimitRequest>>, Utf8JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    let Utf8Json(ObjectBody(request)) = body?;
    let gas_limit = parse_uint64("gas_limit", &request.gas_limit)?;
    // Refused as `--gas-limit` refuses it. From gloas this value is signed
    // into the proposer preferences, which cannot be replaced for their
    // dependent root, and the node builds this client's payload toward it.
    if gas_limit == 0 {
        return Err(ApiError::BadRequest(
            "a gas limit of zero cannot be set".to_string(),
        ));
    }

    persist_and_apply(&context, &pubkey, SettingChange::GasLimit(Some(gas_limit))).await?;

    info!(pubkey = %encode_hex(&pubkey.0), gas_limit, "Gas limit set");
    Ok(StatusCode::ACCEPTED)
}

pub async fn delete_gas_limit(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    persist_and_apply(&context, &pubkey, SettingChange::GasLimit(None)).await?;

    info!(pubkey = %encode_hex(&pubkey.0), "Gas limit reset to the default");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::Request;
    use ethlambda_types::beacon::primitives::{Bytes32, ExecutionAddress, H160};
    use http_body_util::BodyExt as _;
    use tokio::sync::RwLock;
    use tower::ServiceExt as _;

    use super::*;
    use crate::http_api::router;
    use crate::http_api::tests::exit_route_context;
    use crate::keys::ValidatorDefinition;
    use crate::proposer_settings::{ADDRESS_BYTES, DEFAULT_GAS_LIMIT, ProposerSettings};

    const TOKEN: &str = "test-token";

    struct Harness {
        app: axum::Router,
        /// What the routes run on, for a test that reaches under them.
        context: KeymanagerContext,
        settings: Arc<ProposerSettings>,
        pubkey: BlsPubkey,
        /// The validators directory, holding the definitions file the routes
        /// write through.
        dir: tempfile::TempDir,
    }

    impl Harness {
        /// The key's entry as the file holds it now.
        fn entry(&self) -> ValidatorDefinition {
            ValidatorDefinitions::open(self.dir.path())
                .expect("opens")
                .0
                .into_iter()
                .find(|entry| entry.voting_public_key == encode_hex(&self.pubkey.0))
                .expect("the key's entry")
        }
    }

    fn secret() -> [u8; 32] {
        hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
            .expect("valid hex")
            .try_into()
            .expect("32 bytes")
    }

    fn default_graffiti() -> Option<Bytes32> {
        Some(graffiti_from_text("default").expect("fits"))
    }

    /// A router over a store holding one key, with a default graffiti of
    /// `default` and, when `fee_recipient` is `Some`, a default address. The
    /// definitions file names the key, as it would for any loaded key.
    fn harness(fee_recipient: Option<ExecutionAddress>) -> Harness {
        let harness = harness_without_definitions(fee_recipient);
        ValidatorDefinitions(vec![ValidatorDefinition {
            enabled: true,
            voting_public_key: encode_hex(&harness.pubkey.0),
            signing: crate::keys::SigningDefinition::LocalKeystore {
                voting_keystore_path: harness.dir.path().join("voting-keystore.json"),
                voting_keystore_password_path: harness.dir.path().join("password"),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        }])
        .save(harness.dir.path())
        .expect("writes the definitions file");
        harness
    }

    /// [`harness`] with no definitions file at all: a key in memory the file
    /// does not describe.
    fn harness_without_definitions(fee_recipient: Option<ExecutionAddress>) -> Harness {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let settings = Arc::new(ProposerSettings::new(default_graffiti(), fee_recipient));
        let dir = tempfile::tempdir().expect("temp dir");
        let (beacon_node, signing, clock) = exit_route_context();
        let context = KeymanagerContext {
            store: Arc::new(RwLock::new(store)),
            settings: settings.clone(),
            validators_dir: dir.path().to_path_buf(),
            secrets_dir: dir.path().to_path_buf(),
            definitions_lock: Arc::new(tokio::sync::Mutex::new(())),
            default_remote_signer: None,
            beacon_node,
            signing,
            clock,
            definitions_unflushed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            protection: crate::slashing_protection::SlashingProtection::in_memory(),
        };
        Harness {
            app: router(context.clone(), TOKEN.to_string()),
            context,
            settings,
            pubkey,
            dir,
        }
    }

    fn default_address() -> ExecutionAddress {
        H160([0xaa; ADDRESS_BYTES])
    }

    fn uri(pubkey: &BlsPubkey, setting: &str) -> String {
        format!("/eth/v1/validator/{}/{setting}", encode_hex(&pubkey.0))
    }

    fn request(method: &str, uri: &str, body: Option<serde_json::Value>) -> Request<Body> {
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"));
        match body {
            Some(body) => builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => builder.body(Body::empty()),
        }
        .expect("request")
    }

    /// [`request`] with a JSON body of raw bytes, which need not be UTF-8.
    fn request_with_bytes(method: &str, uri: &str, body: Vec<u8>) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .expect("request")
    }

    /// Stands for bytes that are not UTF-8 in a body built with
    /// [`with_bytes_not_utf8`].
    const NOT_UTF8: &str = "<not UTF-8>";

    /// `body`'s JSON text with each [`NOT_UTF8`] string's contents replaced by
    /// `quoted-back`, which a refusal must not quote, and two bytes that are
    /// not UTF-8.
    fn with_bytes_not_utf8(body: &serde_json::Value) -> Vec<u8> {
        let text = body.to_string();
        let parts: Vec<&[u8]> = text.split(NOT_UTF8).map(str::as_bytes).collect();
        assert!(parts.len() > 1, "{text} holds no {NOT_UTF8}");
        parts.join(&b"quoted-back\xff\xfe"[..])
    }

    async fn send(app: &axum::Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = app.clone().oneshot(request).await.expect("responds");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// The blanket bearer layer covers these routes too.
    #[tokio::test]
    async fn a_settings_route_without_the_token_is_rejected() {
        let harness = harness(None);
        let request = Request::builder()
            .uri(uri(&harness.pubkey, "graffiti"))
            .body(Body::empty())
            .expect("request");
        let (status, _) = send(&harness.app, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_fee_recipient_is_set_read_back_and_reset_to_the_default() {
        let harness = harness(Some(default_address()));
        let path = uri(&harness.pubkey, "feerecipient");
        let default = encode_hex(&default_address().0);
        let own = format!("0x{}", "bb".repeat(ADDRESS_BYTES));

        let (status, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["ethaddress"], default);
        assert_eq!(body["data"]["pubkey"], encode_hex(&harness.pubkey.0));

        let set = serde_json::json!({ "ethaddress": own });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let (_, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["ethaddress"], own);
        assert_eq!(
            harness.settings.fee_recipient(&harness.pubkey),
            Some(H160([0xbb; ADDRESS_BYTES]))
        );

        let (status, _) = send(&harness.app, request("DELETE", &path, None)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (_, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["ethaddress"], default);
    }

    #[tokio::test]
    async fn the_zero_address_is_refused() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "feerecipient");
        let zero = format!("0x{}", "00".repeat(ADDRESS_BYTES));
        let set = serde_json::json!({ "ethaddress": zero });
        let (status, body) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["message"].is_string(), "got {body}");
        assert_eq!(harness.settings.fee_recipient(&harness.pubkey), None);
    }

    #[tokio::test]
    async fn a_malformed_address_is_refused() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "feerecipient");
        for address in [
            "bb".repeat(ADDRESS_BYTES),
            format!("0x{}", "bb".repeat(ADDRESS_BYTES - 1)),
            format!("0x{}", "zz".repeat(ADDRESS_BYTES)),
        ] {
            let set = serde_json::json!({ "ethaddress": address });
            let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{address}");
        }
    }

    /// No address anywhere is answered as Lighthouse answers it, rather than
    /// with the zero address, which would read as a real one.
    #[tokio::test]
    async fn no_fee_recipient_at_all_is_an_error_not_the_zero_address() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "feerecipient");
        let (status, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body["message"].is_string(), "got {body}");
    }

    #[tokio::test]
    async fn graffiti_is_set_read_back_and_reset_to_the_default() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "graffiti");

        let (status, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["graffiti"], "default");

        let set = serde_json::json!({ "graffiti": "hello" });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let (_, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["graffiti"], "hello");

        let (status, _) = send(&harness.app, request("DELETE", &path, None)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (_, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["graffiti"], "default");
    }

    /// Refused rather than truncated, as the command-line flag is.
    #[tokio::test]
    async fn graffiti_longer_than_the_field_is_refused() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "graffiti");
        let set = serde_json::json!({ "graffiti": "a".repeat(GRAFFITI_BYTES + 1) });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            harness.settings.graffiti(&harness.pubkey),
            default_graffiti()
        );
    }

    /// `GET graffiti` answers what the next proposal would carry, the graffiti
    /// file included: the file's line while it names the key, the validator's
    /// own value once it does not, and `--graffiti` after a `DELETE`. A `POST`
    /// made while the file names the key is kept, and shows once the line goes.
    #[tokio::test]
    async fn get_graffiti_answers_what_the_next_proposal_carries_the_file_included() {
        let harness = harness(None);
        let dir = tempfile::tempdir().expect("temp dir");
        let file_path = dir.path().join("graffiti.txt");
        let line = format!("{}: from the file\n", encode_hex(&harness.pubkey.0));
        std::fs::write(&file_path, &line).expect("writes");
        // A timeout a loaded runner cannot reach, so a slow read is not
        // skipped for the next source.
        let file = crate::graffiti_file::GraffitiFile::open(&file_path)
            .expect("opens")
            .with_read_timeout(crate::graffiti_file::PATIENT_READ_TIMEOUT);
        let settings =
            ProposerSettings::new(default_graffiti(), None).with_graffiti_file(Some(file));
        let context = KeymanagerContext {
            settings: Arc::new(settings),
            ..harness.context.clone()
        };
        let app = router(context, TOKEN.to_string());
        let path = uri(&harness.pubkey, "graffiti");

        let (status, body) = send(&app, request("GET", &path, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["graffiti"], "from the file");

        let set = serde_json::json!({ "graffiti": "hello" });
        let (status, _) = send(&app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(harness.entry().graffiti.as_deref(), Some("hello"));
        let (_, body) = send(&app, request("GET", &path, None)).await;
        assert_eq!(
            body["data"]["graffiti"], "from the file",
            "the file still names the key"
        );

        std::fs::write(&file_path, "").expect("empties");
        let (_, body) = send(&app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["graffiti"], "hello");

        let (status, _) = send(&app, request("DELETE", &path, None)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (_, body) = send(&app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["graffiti"], "default");

        // A file that no longer parses is skipped, here as in a proposal.
        std::fs::write(&file_path, format!("{line}not a line\n")).expect("breaks");
        let (_, body) = send(&app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["graffiti"], "default");
    }

    /// With no graffiti anywhere a proposal sends none, and `GET` answers an
    /// empty string, the nearest the specification's shape allows.
    #[tokio::test]
    async fn with_no_graffiti_anywhere_get_answers_an_empty_string() {
        let harness = harness(None);
        let context = KeymanagerContext {
            settings: Arc::new(ProposerSettings::new(None, None)),
            ..harness.context.clone()
        };
        let app = router(context, TOKEN.to_string());
        let path = uri(&harness.pubkey, "graffiti");
        let (status, body) = send(&app, request("GET", &path, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["graffiti"], "");
    }

    #[tokio::test]
    async fn a_gas_limit_is_set_read_back_and_reset_to_the_default() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "gas_limit");

        let (status, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["gas_limit"], DEFAULT_GAS_LIMIT.to_string());

        let set = serde_json::json!({ "gas_limit": "30000000" });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let (_, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["gas_limit"], "30000000");

        let (status, _) = send(&harness.app, request("DELETE", &path, None)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (_, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["gas_limit"], DEFAULT_GAS_LIMIT.to_string());
    }

    /// Without an override, `GET` reports the gas limit in force now, which
    /// the network's schedule names for the current epoch (the harness clock
    /// started at the Unix epoch, so it is past epoch 1 and short of the last
    /// one); an override still wins over it.
    #[tokio::test]
    async fn the_default_served_is_the_one_scheduled_for_the_current_epoch() {
        use ethlambda_types::beacon::config::GasLimitScheduleEntry;

        let harness = harness(None);
        harness.settings.set_gas_limit_schedule(
            vec![
                GasLimitScheduleEntry {
                    epoch: 1,
                    gas_limit: 200_000_000,
                },
                GasLimitScheduleEntry {
                    epoch: u64::MAX,
                    gas_limit: 300_000_000,
                },
            ]
            .into(),
        );
        let path = uri(&harness.pubkey, "gas_limit");

        let (status, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["gas_limit"], "200000000");

        let set = serde_json::json!({ "gas_limit": "30000000" });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let (_, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(body["data"]["gas_limit"], "30000000");
    }

    /// The specification's `Uint64` is a decimal string with no sign and no
    /// leading zero; a JSON number is not one.
    #[tokio::test]
    async fn a_gas_limit_that_is_not_a_uint64_string_is_refused() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "gas_limit");
        for gas_limit in [
            serde_json::json!("+30000000"),
            serde_json::json!("030000000"),
            serde_json::json!("-1"),
            serde_json::json!(""),
            serde_json::json!("18446744073709551616"),
            serde_json::json!(30000000),
        ] {
            let set = serde_json::json!({ "gas_limit": gas_limit });
            let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{gas_limit}");
        }
        assert_eq!(
            harness.settings.gas_limit(&harness.pubkey, 0),
            DEFAULT_GAS_LIMIT
        );
    }

    /// `"0"` is a well-formed `Uint64`, but refused as `--gas-limit` refuses
    /// it, and an override already set is left as it was.
    #[tokio::test]
    async fn a_zero_gas_limit_is_refused() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "gas_limit");
        let set = serde_json::json!({ "gas_limit": "30000000" });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);

        let zero = serde_json::json!({ "gas_limit": "0" });
        let (status, _) = send(&harness.app, request("POST", &path, Some(zero))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(harness.settings.gas_limit(&harness.pubkey, 0), 30_000_000);
    }

    #[tokio::test]
    async fn a_key_this_client_does_not_hold_is_not_found() {
        let harness = harness(Some(default_address()));
        let stranger = BlsPubkey([9; 48]);
        for setting in ["feerecipient", "graffiti", "gas_limit"] {
            let path = uri(&stranger, setting);
            let (status, _) = send(&harness.app, request("GET", &path, None)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "GET {setting}");
            let (status, _) = send(&harness.app, request("DELETE", &path, None)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "DELETE {setting}");
        }
        let set = serde_json::json!({ "graffiti": "hello" });
        let path = uri(&stranger, "graffiti");
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            harness.settings.graffiti(&stranger),
            default_graffiti(),
            "a refused key must not get an override"
        );
    }

    #[tokio::test]
    async fn a_malformed_pubkey_is_a_bad_request() {
        let harness = harness(None);
        let path = "/eth/v1/validator/0x1234/graffiti";
        let (status, _) = send(&harness.app, request("GET", path, None)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// A body of the wrong shape is a 400, as every route here declares,
    /// rather than axum's own 422.
    #[tokio::test]
    async fn a_body_of_the_wrong_shape_is_a_bad_request() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "graffiti");
        let set = serde_json::json!({ "not_graffiti": "hello" });
        let (status, body) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["message"].is_string(), "got {body}");
    }

    /// Every change lands on the key's entry in the definitions file before
    /// it is answered, and a delete takes the field out again.
    #[tokio::test]
    async fn a_change_is_written_to_the_definitions_file_and_a_delete_removes_it() {
        let harness = harness(Some(default_address()));
        let own = format!("0x{}", "bb".repeat(ADDRESS_BYTES));

        let set = serde_json::json!({ "ethaddress": own });
        let path = uri(&harness.pubkey, "feerecipient");
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            harness.entry().suggested_fee_recipient.as_deref(),
            Some(own.as_str())
        );

        let set = serde_json::json!({ "graffiti": "hello" });
        let path = uri(&harness.pubkey, "graffiti");
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED, "POST graffiti");
        assert_eq!(harness.entry().graffiti.as_deref(), Some("hello"));

        let set = serde_json::json!({ "gas_limit": "30000000" });
        let path = uri(&harness.pubkey, "gas_limit");
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED, "POST gas_limit");
        assert_eq!(harness.entry().gas_limit, Some(30_000_000));

        for setting in ["feerecipient", "graffiti", "gas_limit"] {
            let request = request("DELETE", &uri(&harness.pubkey, setting), None);
            let (status, _) = send(&harness.app, request).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "DELETE {setting}");
        }
        let entry = harness.entry();
        assert_eq!(entry.suggested_fee_recipient, None);
        assert_eq!(entry.graffiti, None);
        assert_eq!(entry.gas_limit, None);
    }

    /// What a restart does with the file: the overrides a previous run
    /// persisted are the ones the next run proposes with.
    #[tokio::test]
    async fn persisted_overrides_survive_a_restart() {
        let harness = harness(Some(default_address()));
        let own = format!("0x{}", "bb".repeat(ADDRESS_BYTES));
        let set = serde_json::json!({ "ethaddress": own });
        let path = uri(&harness.pubkey, "feerecipient");
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED, "POST feerecipient");
        let set = serde_json::json!({ "graffiti": "persisted" });
        let path = uri(&harness.pubkey, "graffiti");
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED, "POST graffiti");

        // A fresh `ProposerSettings`, as a restart builds, seeded as startup
        // seeds it.
        let restarted = ProposerSettings::new(default_graffiti(), Some(default_address()));
        let seeded = ValidatorDefinitions::open(harness.dir.path())
            .expect("opens")
            .seed_overrides(&restarted)
            .expect("seeds");
        assert_eq!(seeded, 1);
        assert_eq!(
            restarted.fee_recipient(&harness.pubkey),
            Some(H160([0xbb; ADDRESS_BYTES]))
        );
        assert_eq!(
            restarted.graffiti(&harness.pubkey),
            graffiti_from_text("persisted")
        );
        assert_eq!(restarted.gas_limit(&harness.pubkey, 0), DEFAULT_GAS_LIMIT);
    }

    /// The file was replaced and only its directory's flush failed: the
    /// change is what the file says, so memory takes it too, and the caller
    /// is still told it may not survive a power loss. Answering a plain
    /// failure with memory untouched would leave the two disagreeing, and the
    /// next restart would switch to a value no request was answered for.
    #[test]
    fn a_change_whose_directory_flush_failed_is_applied_and_still_an_error() {
        let harness = harness(None);
        let change = SettingChange::Graffiti(Some(graffiti_from_text("hello").expect("fits")));
        let unflushed = Err(Error::Unflushed {
            path: "validator_definitions.yml".to_string(),
            source: std::io::Error::other("the directory would not flush"),
        });

        let answer = settle(&harness.context, &harness.pubkey, change, unflushed);

        let Err(ApiError::Internal(message)) = answer else {
            panic!("an unflushed save is still an error, got {answer:?}");
        };
        assert!(message.contains("in effect"), "{message}");
        assert!(message.contains("power loss"), "{message}");
        assert_eq!(
            harness.settings.graffiti(&harness.pubkey),
            graffiti_from_text("hello"),
            "the file holds the change, so memory must"
        );
    }

    /// A save that failed before the rename changed nothing on disk, and
    /// changes nothing in memory.
    #[test]
    fn a_change_whose_save_failed_outright_is_not_applied() {
        let harness = harness(None);
        let change = SettingChange::Graffiti(Some(graffiti_from_text("hello").expect("fits")));
        let failed = Err(Error::Io {
            path: "validator_definitions.yml".to_string(),
            source: std::io::Error::other("the disk is full"),
        });

        let answer = settle(&harness.context, &harness.pubkey, change, failed);

        assert!(matches!(answer, Err(ApiError::Internal(_))), "{answer:?}");
        assert_eq!(
            harness.settings.graffiti(&harness.pubkey),
            default_graffiti()
        );
    }

    /// A file may name one key twice: here a disabled entry left from an
    /// earlier setup, ahead of the enabled one the key was loaded from. The
    /// next start reads the enabled one, so that is where a change has to
    /// land. Written to the first entry naming the key, it would be answered
    /// 202 and gone at the restart.
    #[tokio::test]
    async fn a_change_lands_on_the_entry_the_next_start_reads() {
        let harness = harness(None);
        let mut definitions = ValidatorDefinitions::open(harness.dir.path()).expect("opens");
        let mut stale = definitions.0[0].clone();
        stale.enabled = false;
        stale.graffiti = Some("stale".to_string());
        definitions.0.insert(0, stale.clone());
        definitions.save(harness.dir.path()).expect("saves");

        let set = serde_json::json!({ "graffiti": "hello" });
        let path = uri(&harness.pubkey, "graffiti");
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);

        let written = ValidatorDefinitions::open(harness.dir.path()).expect("opens");
        assert_eq!(written.0[0], stale, "the disabled entry is left as it was");
        assert!(written.0[1].enabled);
        assert_eq!(written.0[1].graffiti.as_deref(), Some("hello"));

        let restarted = ProposerSettings::new(default_graffiti(), None);
        written.seed_overrides(&restarted).expect("seeds");
        assert_eq!(
            restarted.graffiti(&harness.pubkey),
            graffiti_from_text("hello"),
            "the restart runs with what the request set"
        );
    }

    /// The three settings are the validator's, whichever way its key signs:
    /// a key a remote signer holds takes them, on its `web3signer` entry,
    /// and the file still loads with them there.
    #[tokio::test]
    async fn a_remote_keys_settings_persist_on_its_web3signer_entry() {
        const SIGNER: &str = "https://signer.example:9000";
        let harness = harness_without_definitions(None);
        let remote = BlsPubkey([7; 48]);
        harness
            .context
            .store
            .write()
            .await
            .insert_remote(remote, SIGNER)
            .expect("inserts");
        ValidatorDefinitions(vec![ValidatorDefinition {
            enabled: true,
            voting_public_key: encode_hex(&remote.0),
            signing: crate::keys::SigningDefinition::Web3Signer {
                url: SIGNER.to_string(),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        }])
        .save(harness.dir.path())
        .expect("writes the definitions file");

        let own = format!("0x{}", "bb".repeat(ADDRESS_BYTES));
        let set = serde_json::json!({ "ethaddress": own });
        let path = uri(&remote, "feerecipient");
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            harness.settings.fee_recipient(&remote),
            Some(H160([0xbb; ADDRESS_BYTES]))
        );

        let written = ValidatorDefinitions::open(harness.dir.path())
            .expect("a web3signer entry carrying a setting loads");
        assert!(written.0[0].signing.is_remote());
        assert_eq!(
            written.0[0].suggested_fee_recipient.as_deref(),
            Some(own.as_str())
        );
        let reloaded = ValidatorStore::load(harness.dir.path()).expect("loads");
        assert_eq!(reloaded.remote_url(&remote).as_deref(), Some(SIGNER));
    }

    /// A loaded key the file does not describe means the file was changed
    /// under the client. The change is refused rather than kept in memory
    /// alone, where the operator would believe it persisted.
    #[tokio::test]
    async fn a_key_missing_from_the_definitions_file_is_a_500_and_memory_is_unchanged() {
        let harness = harness_without_definitions(None);
        let set = serde_json::json!({ "graffiti": "hello" });
        let path = uri(&harness.pubkey, "graffiti");
        let (status, body) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|message| message.contains("validator_definitions.yml")),
            "got {body}"
        );
        assert_eq!(
            harness.settings.graffiti(&harness.pubkey),
            default_graffiti(),
            "a change that was not persisted must not take effect"
        );
        let (status, _) = send(&harness.app, request("DELETE", &path, None)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// A file that cannot be written is a 500 that changes nothing.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_that_cannot_be_written_is_a_500_and_memory_is_unchanged() {
        use std::os::unix::fs::PermissionsExt as _;

        let harness = harness(None);
        // Saving writes a sibling temporary file, which a read-only directory
        // refuses. Root is exempt from permission bits, so the test is moot
        // there rather than wrong.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        std::fs::set_permissions(harness.dir.path(), std::fs::Permissions::from_mode(0o500))
            .expect("chmod");

        let set = serde_json::json!({ "graffiti": "hello" });
        let path = uri(&harness.pubkey, "graffiti");
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        std::fs::set_permissions(harness.dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod back, so the directory can be removed");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            harness.settings.graffiti(&harness.pubkey),
            default_graffiti()
        );
        assert_eq!(harness.entry().graffiti, None, "the file is unchanged too");
    }

    /// A deleted key's overrides go with it, so the same key imported again
    /// starts on the defaults.
    #[tokio::test]
    async fn deleting_a_keystore_forgets_its_overrides() {
        let harness = harness(Some(default_address()));
        let own_address = H160([0xbb; ADDRESS_BYTES]);
        harness
            .settings
            .set_graffiti(&harness.pubkey, Bytes32::repeat_byte(b'x'));
        harness
            .settings
            .set_fee_recipient(&harness.pubkey, own_address);

        let delete = serde_json::json!({ "pubkeys": [encode_hex(&harness.pubkey.0)] });
        let request = request("DELETE", "/eth/v1/keystores", Some(delete));
        let (status, body) = send(&harness.app, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");

        assert_eq!(
            harness.settings.graffiti(&harness.pubkey),
            default_graffiti()
        );
        assert_eq!(
            harness.settings.fee_recipient(&harness.pubkey),
            Some(default_address())
        );
    }

    // --- builder_config ------------------------------------------------

    /// A builder entry with only a url, as a request carries one.
    fn builder(url: &str) -> serde_json::Value {
        serde_json::json!({ "url": url })
    }

    /// The client's own answer for a key with no configuration: its defaults
    /// and no builders.
    #[tokio::test]
    async fn a_key_without_a_builder_config_answers_the_clients() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "builder_config");
        let (status, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["data"],
            serde_json::json!({ "min_bid": "0", "builder_boost_factor": "100", "builders": [] })
        );
    }

    /// The whole cycle: a `POST` is stored and answered fully resolved, the
    /// next `POST` replaces it rather than merging, `{}` clears it, an empty
    /// list is a configuration of its own, and `DELETE` removes it, twice.
    #[tokio::test]
    async fn a_builder_config_is_set_resolved_replaced_and_removed() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "builder_config");
        let key = crate::builder_config::tests::builder_key(7);

        let set = serde_json::json!({
            "min_bid": "10000000",
            "builders": [
                { "url": "https://User:pw@Builder-A.example.com:8443/x",
                  "builder_pubkeys": [key], "max_execution_payment": "250000000" },
                { "url": "https://builder-b.example.com", "auth_data": "0x1234567890ABCDEF",
                  "min_bid": "1", "builder_boost_factor": "0" },
            ],
        });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let stored = harness.entry().builder_config.expect("written to the file");
        assert_eq!(stored.min_bid.as_deref(), Some("10000000"));
        assert_eq!(stored.builder_boost_factor, None, "left out stays left out");

        let (status, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(status, StatusCode::OK);
        let data = &body["data"];
        assert_eq!(data["min_bid"], "10000000");
        assert_eq!(data["builder_boost_factor"], "100");
        let first = &data["builders"][0];
        assert_eq!(first["url"], "https://User:pw@Builder-A.example.com:8443/x");
        assert_eq!(first["auth_data"], encode_hex(b"builder-a.example.com"));
        assert_eq!(first["builder_pubkeys"], serde_json::json!([key]));
        assert_eq!(first["max_execution_payment"], "250000000");
        assert_eq!(first["min_bid"], "10000000");
        assert_eq!(first["builder_boost_factor"], "100");
        let second = &data["builders"][1];
        assert_eq!(second["auth_data"], "0x1234567890abcdef");
        assert_eq!(second["builder_pubkeys"], serde_json::json!([]));
        assert_eq!(second["max_execution_payment"], "0");
        assert_eq!(second["min_bid"], "1");
        assert_eq!(second["builder_boost_factor"], "0");

        // Replaced in full: the builders are gone, not kept from before.
        let set = serde_json::json!({ "builder_boost_factor": "250" });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let (_, body) = send(&harness.app, request("GET", &path, None)).await;
        assert_eq!(
            body["data"],
            serde_json::json!({ "min_bid": "0", "builder_boost_factor": "250", "builders": [] })
        );

        // `{}` sets nothing: the key is back on the client's.
        let (status, _) = send(
            &harness.app,
            request("POST", &path, Some(serde_json::json!({}))),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(harness.entry().builder_config, None);
        assert_eq!(
            harness.settings.overrides(&harness.pubkey).builder_config,
            None
        );

        // An empty list is stored, as a configuration naming no builders.
        let set = serde_json::json!({ "builders": [] });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let stored = harness.entry().builder_config.expect("stored");
        assert_eq!(stored.builders, Some(Vec::new()));
        let raw = std::fs::read_to_string(
            harness
                .dir
                .path()
                .join(crate::keys::definitions::DEFINITIONS_FILE),
        )
        .expect("reads");
        assert!(raw.contains("builders: []"), "{raw}");

        for _ in 0..2 {
            let (status, _) = send(&harness.app, request("DELETE", &path, None)).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
        }
        assert_eq!(harness.entry().builder_config, None);
        assert_eq!(
            harness.settings.overrides(&harness.pubkey),
            Default::default()
        );
    }

    /// A body with one bad entry stores nothing, in the file or in memory,
    /// and the answer names what is wrong without echoing the URL.
    #[tokio::test]
    async fn an_invalid_builder_config_is_a_400_and_changes_nothing() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "builder_config");
        let set = serde_json::json!({ "min_bid": "5", "builders": [builder("https://b.example")] });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let before = harness.entry();

        let many: Vec<_> = (0..65)
            .map(|i| builder(&format!("https://b{i}.example")))
            .collect();
        let bodies = [
            serde_json::json!({ "builders": [builder("https://b.example"), builder("https://b.example")] }),
            serde_json::json!({ "builders": [{ "url": "https://b.example", "auth_data": "0x" }] }),
            serde_json::json!({ "builders": [{ "auth_data": "0x01" }] }),
            serde_json::json!({ "builders": [builder("ftp://user:secret@b.example")] }),
            serde_json::json!({ "builders": many }),
            serde_json::json!({ "min_bid": "-1" }),
            serde_json::json!({ "min_bid": 5 }),
            serde_json::json!({ "minimum_bid": "5" }),
            serde_json::json!([]),
            serde_json::json!(["5", "100", []]),
            serde_json::json!({ "builders": [["https://b.example"]] }),
            serde_json::json!({ "builders": "https://b.example" }),
            serde_json::json!("{}"),
        ];
        for body in bodies {
            let (status, answer) =
                send(&harness.app, request("POST", &path, Some(body.clone()))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            let message = answer["message"].as_str().expect("message");
            assert!(!message.contains("secret"), "{message}");
            assert_eq!(harness.entry(), before, "{body}");
        }
        let resolved = harness.settings.resolved_builder_config(&harness.pubkey);
        assert_eq!(resolved.min_bid, 5);
        assert_eq!(resolved.builders.len(), 1);
    }

    /// No property is nullable, at the top or in a builder entry: `null` is a
    /// 400 that changes nothing, in the file, in memory or in what `GET`
    /// answers. serde alone reads it as omitted, so `{"builders": null}`
    /// would have passed as `{}` and removed the stored configuration, which
    /// `{}` itself still does.
    #[tokio::test]
    async fn a_null_builder_config_property_is_a_400_and_changes_nothing() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "builder_config");
        let set = serde_json::json!({
            "min_bid": "5",
            "builder_boost_factor": "90",
            "builders": [builder("https://b.example")],
        });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let before = harness.entry();
        assert!(before.builder_config.is_some());
        let overrides = harness.settings.overrides(&harness.pubkey);
        let (_, answered) = send(&harness.app, request("GET", &path, None)).await;

        let entry_with_null = |field: &str| {
            let mut entry = builder("https://b.example");
            entry[field] = serde_json::Value::Null;
            serde_json::json!({ "builders": [entry] })
        };
        let mut bodies = vec![
            serde_json::json!({ "builders": null }),
            serde_json::json!({ "min_bid": null }),
            serde_json::json!({ "builder_boost_factor": null }),
            serde_json::json!({ "min_bid": "5", "builders": null }),
        ];
        bodies.extend(
            [
                "url",
                "auth_data",
                "builder_pubkeys",
                "max_execution_payment",
                "min_bid",
                "builder_boost_factor",
            ]
            .map(entry_with_null),
        );
        for body in bodies {
            let (status, answer) =
                send(&harness.app, request("POST", &path, Some(body.clone()))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            let message = answer["message"].as_str().expect("message");
            assert!(message.contains("must not be null"), "{body}: {message}");
            assert_eq!(harness.entry(), before, "{body}");
            assert_eq!(harness.settings.overrides(&harness.pubkey), overrides);
            let (_, now) = send(&harness.app, request("GET", &path, None)).await;
            assert_eq!(now, answered, "{body}");
        }

        let (status, _) = send(
            &harness.app,
            request("POST", &path, Some(serde_json::json!({}))),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(harness.entry().builder_config, None);
    }

    /// A body that is not a JSON object is a 400 that changes nothing, on each
    /// of the three settings. serde reads a struct from a one-element array,
    /// so `["0x11..."]` would otherwise have set a fee recipient.
    #[tokio::test]
    async fn a_setting_body_that_is_not_an_object_is_a_400_and_changes_nothing() {
        let harness = harness(None);
        let before = (harness.entry(), harness.settings.overrides(&harness.pubkey));
        let address = format!("0x{}", "11".repeat(ADDRESS_BYTES));
        for (setting, array) in [
            ("feerecipient", serde_json::json!([address])),
            ("graffiti", serde_json::json!(["hello"])),
            ("gas_limit", serde_json::json!(["30000000"])),
        ] {
            let path = uri(&harness.pubkey, setting);
            for body in [
                array,
                serde_json::json!("hello"),
                serde_json::json!(30_000_000),
                serde_json::json!(true),
                serde_json::Value::Null,
            ] {
                let (status, answer) =
                    send(&harness.app, request("POST", &path, Some(body.clone()))).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{setting}: {body}");
                assert!(answer["message"].is_string(), "{setting}: {body}: {answer}");
                let after = (harness.entry(), harness.settings.overrides(&harness.pubkey));
                assert_eq!(after, before, "{setting}: {body}");
            }
        }
    }

    /// A body that is not UTF-8 is a JSON `400` on each setting route that
    /// does not quote it back and changes nothing, in the definitions file or
    /// in memory, wherever its bytes sit: in a member the request does not
    /// define too, which the parser skips unread. With text in their place,
    /// each request is carried out, and its setting is then deleted for the
    /// next one.
    #[tokio::test]
    async fn a_body_that_is_not_utf8_is_refused_without_changing_settings() {
        let harness = harness(None);
        let address = format!("0x{}", "11".repeat(ADDRESS_BYTES));
        let builder_url = format!("https://builder.example.com/{NOT_UTF8}");
        let bodies = [
            (
                "feerecipient",
                serde_json::json!({ "ethaddress": address, "note": NOT_UTF8 }),
            ),
            (
                "feerecipient",
                serde_json::json!({ "ethaddress": address, "note": { "nested": [NOT_UTF8] } }),
            ),
            (
                "graffiti",
                serde_json::json!({ "graffiti": "hello", "note": NOT_UTF8 }),
            ),
            (
                "gas_limit",
                serde_json::json!({ "gas_limit": "30000000", "note": NOT_UTF8 }),
            ),
            (
                "builder_config",
                serde_json::json!({ "builders": [builder(&builder_url)] }),
            ),
        ];
        for (setting, body) in &bodies {
            let path = uri(&harness.pubkey, setting);
            let before = (harness.entry(), harness.settings.overrides(&harness.pubkey));
            let refused = request_with_bytes("POST", &path, with_bytes_not_utf8(body));
            let (status, answer) = send(&harness.app, refused).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{setting}: {body}: got {answer}"
            );
            let message = answer["message"].as_str().expect("a JSON error message");
            assert!(message.contains("UTF-8"), "{setting}: {body}: {message}");
            assert!(
                !message.contains("quoted-back"),
                "{setting}: {body}: {message}"
            );
            let after = (harness.entry(), harness.settings.overrides(&harness.pubkey));
            assert_eq!(after, before, "{setting}: {body}");

            let text = body.to_string().replace(NOT_UTF8, "quoted-back");
            let carried_out = request_with_bytes("POST", &path, text.as_bytes().to_vec());
            let (status, answer) = send(&harness.app, carried_out).await;
            assert_eq!(
                status,
                StatusCode::ACCEPTED,
                "{setting}: {text}: got {answer}"
            );
            let (status, _) = send(&harness.app, request("DELETE", &path, None)).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "DELETE {setting}");
        }
    }

    #[tokio::test]
    async fn the_builder_config_of_a_key_not_held_is_a_404_and_a_bad_key_a_400() {
        let harness = harness(None);
        let stranger = uri(&BlsPubkey([9; 48]), "builder_config");
        let set = serde_json::json!({ "min_bid": "1" });
        for (method, body) in [("GET", None), ("POST", Some(set)), ("DELETE", None)] {
            let (status, _) = send(&harness.app, request(method, &stranger, body)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
            let (status, _) = send(
                &harness.app,
                request(method, "/eth/v1/validator/0x1234/builder_config", None),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{method}");
        }
    }

    /// `POST builder_config` reads at most
    /// [`BUILDER_CONFIG_BODY_LIMIT`](crate::http_api::BUILDER_CONFIG_BODY_LIMIT)
    /// of body, under the router-wide limit the keystore routes need: a body
    /// one byte over is refused before it is parsed, one just under is read.
    #[tokio::test]
    async fn a_builder_config_body_over_its_route_limit_is_refused() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "builder_config");
        let limit = crate::http_api::BUILDER_CONFIG_BODY_LIMIT;
        // `{}` padded with whitespace, which JSON allows, to a given size.
        let padded = |size: usize| format!("{{}}{}", " ".repeat(size - 2));
        let post = |body: String| {
            Request::post(&path)
                .header("authorization", format!("Bearer {TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("request")
        };

        let (status, body) = send(&harness.app, post(padded(limit + 1))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let message = body["message"].as_str().expect("message");
        assert!(message.contains("length limit"), "{message}");

        let (status, _) = send(&harness.app, post(padded(limit - 1))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    /// `--self-build-only` overrides every key: `GET` answers what proposals
    /// use, and a `POST` is still kept for when the flag goes.
    #[tokio::test]
    async fn self_build_only_answers_no_builders_and_still_stores_a_post() {
        let harness = harness(None);
        let settings = ProposerSettings::new(default_graffiti(), None).with_builder_defaults(
            crate::builder_config::BuilderDefaults {
                self_build_only: true,
                ..Default::default()
            },
        );
        let context = KeymanagerContext {
            settings: Arc::new(settings),
            ..harness.context.clone()
        };
        let app = router(context.clone(), TOKEN.to_string());
        let path = uri(&harness.pubkey, "builder_config");

        let set = serde_json::json!({ "min_bid": "1", "builders": [builder("https://b.example")] });
        let (status, _) = send(&app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(harness.entry().builder_config.is_some());
        assert!(
            context
                .settings
                .overrides(&harness.pubkey)
                .builder_config
                .is_some()
        );

        let (_, body) = send(&app, request("GET", &path, None)).await;
        assert_eq!(
            body["data"],
            serde_json::json!({
                "min_bid": u64::MAX.to_string(), "builder_boost_factor": "0", "builders": []
            })
        );
    }

    /// What a restart does with the file: the configuration a previous run
    /// stored is the one the next run resolves.
    #[tokio::test]
    async fn a_persisted_builder_config_survives_a_restart() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "builder_config");
        let set =
            serde_json::json!({ "min_bid": "42", "builders": [builder("https://b.example")] });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);

        let restarted = ProposerSettings::new(default_graffiti(), None);
        let seeded = ValidatorDefinitions::open(harness.dir.path())
            .expect("opens")
            .seed_overrides(&restarted)
            .expect("seeds");
        assert_eq!(seeded, 1);
        assert_eq!(
            restarted.resolved_builder_config(&harness.pubkey),
            harness.settings.resolved_builder_config(&harness.pubkey)
        );
        assert_eq!(
            restarted.resolved_builder_config(&harness.pubkey).min_bid,
            42
        );
    }

    /// A deleted keystore's builder configuration goes with its other
    /// overrides, so the same key imported again starts on the client's.
    #[tokio::test]
    async fn deleting_a_keystore_forgets_its_builder_config() {
        let harness = harness(None);
        let path = uri(&harness.pubkey, "builder_config");
        let set = serde_json::json!({ "builders": [builder("https://b.example")] });
        let (status, _) = send(&harness.app, request("POST", &path, Some(set))).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(
            harness
                .settings
                .overrides(&harness.pubkey)
                .builder_config
                .is_some()
        );

        let delete = serde_json::json!({ "pubkeys": [encode_hex(&harness.pubkey.0)] });
        let request = request("DELETE", "/eth/v1/keystores", Some(delete));
        let (status, body) = send(&harness.app, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        assert_eq!(
            harness.settings.overrides(&harness.pubkey),
            Default::default()
        );
        assert!(
            harness
                .settings
                .resolved_builder_config(&harness.pubkey)
                .builders
                .is_empty()
        );
    }

    /// A `POST builder_config` racing a keystore `DELETE` of the same key,
    /// many times over, in whichever order the two land: the key ends up
    /// deleted with no override left in memory and no entry left in the file.
    /// The `POST` either ran first (`202`, then forgotten with the key) or
    /// after (`404`), never in between, since both hold `definitions_lock`
    /// across their whole change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_builder_config_racing_a_keystore_delete_leaves_nothing_behind() {
        for round in 0..20 {
            let harness = harness(None);
            let path = uri(&harness.pubkey, "builder_config");
            let set = serde_json::json!({ "builders": [builder("https://b.example")] });
            let delete = serde_json::json!({ "pubkeys": [encode_hex(&harness.pubkey.0)] });
            let post = send(&harness.app, request("POST", &path, Some(set)));
            let remove = send(
                &harness.app,
                request("DELETE", "/eth/v1/keystores", Some(delete)),
            );
            let ((posted, _), (deleted, body)) = tokio::join!(post, remove);

            assert!(
                posted == StatusCode::ACCEPTED || posted == StatusCode::NOT_FOUND,
                "round {round}: {posted}"
            );
            assert_eq!(deleted, StatusCode::OK, "round {round}");
            assert_eq!(
                body["data"][0]["status"], "deleted",
                "round {round}: {body}"
            );
            assert_eq!(
                harness.settings.overrides(&harness.pubkey),
                Default::default(),
                "round {round}: an override outlived its key"
            );
            let definitions = ValidatorDefinitions::open(harness.dir.path()).expect("opens");
            assert!(
                definitions.position_of(&harness.pubkey).is_none(),
                "round {round}: the entry outlived its key"
            );
        }
    }

    /// Two `POST builder_config`s racing: whichever lands last is the one the
    /// file and memory both hold, never one in each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_builder_config_posts_leave_the_file_and_memory_agreeing() {
        for round in 0..20 {
            let harness = harness(None);
            let path = uri(&harness.pubkey, "builder_config");
            let first =
                serde_json::json!({ "min_bid": "1", "builders": [builder("https://a.example")] });
            let second = serde_json::json!({ "min_bid": "2" });
            let (a, b) = tokio::join!(
                send(&harness.app, request("POST", &path, Some(first))),
                send(&harness.app, request("POST", &path, Some(second))),
            );
            assert_eq!((a.0, b.0), (StatusCode::ACCEPTED, StatusCode::ACCEPTED));

            let on_disk = harness
                .entry()
                .builder_config
                .expect("one of them is stored");
            let on_disk =
                crate::builder_config::StoredBuilderConfig::from_body(&on_disk).expect("valid");
            let in_memory = harness
                .settings
                .overrides(&harness.pubkey)
                .builder_config
                .expect("one of them is in effect");
            assert_eq!(on_disk, in_memory, "round {round}");
        }
    }
}
