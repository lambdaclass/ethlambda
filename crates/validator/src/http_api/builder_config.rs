//! `GET`, `POST` and `DELETE /eth/v1/validator/{pubkey}/builder_config`
//! (keymanager-APIs `apis/builder_config.yaml`).
//!
//! A key's gloas builder configuration: the builders its block requests ask
//! for a bid, and how a bid is weighed against the local payload. See
//! [`crate::builder_config`] for the three shapes and how one resolves.
//!
//! - `GET` answers the configuration the key runs with, every field filled
//!   in: its own, over the client's (`--builder-min-bid`,
//!   `--builder-boost-factor`, no builders). Under `--self-build-only`, which
//!   overrides every key, that is a `min_bid` no bid clears, a factor of `0`
//!   and no builders.
//! - `POST` replaces the key's configuration in full, never merging it with
//!   the one before, once every field and entry has passed validation. `{}`
//!   sets nothing and so removes the key's configuration, as `DELETE` does;
//!   `{"builders": []}` is a configuration naming no builders. A property
//!   set to `null`, at the top or in a builder entry, is a 400 that changes
//!   nothing: none is nullable, so one is given a value or left out. Under
//!   `--self-build-only` it is still stored, for when the client runs
//!   without the flag, and a warning says it has no effect until then.
//! - `DELETE` removes the key's configuration, so it follows the client's.
//!   204 whether or not it had one.
//!
//! Each route is a 400 for a malformed key and a 404 for one this client does
//! not hold. A change is written to `validator_definitions.yml` before memory,
//! under the same lock and with the same answers as the other proposer
//! settings (see [`super::proposer`]).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use tracing::{info, warn};

use crate::beacon_node::dto::encode_hex;
use crate::builder_config::{BuilderConfigBody, StoredBuilderConfig};
use crate::http_api::KeymanagerContext;
use crate::http_api::keystores::{Utf8Json, Utf8JsonRejection};
use crate::http_api::proposer::{ApiError, Data, parse_path_key, persist_and_apply, require_held};
use crate::proposer_settings::SettingChange;

pub async fn get_builder_config(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
) -> Result<Json<Data<BuilderConfigBody>>, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    require_held(&*context.store.read().await, &pubkey)?;
    let resolved = context.settings.resolved_builder_config(&pubkey);
    Ok(Json(Data {
        data: resolved.to_body(),
    }))
}

/// `value` as a `BuilderConfig` body, refusing any other JSON shape.
///
/// Checked before it is deserialized because serde reads a struct from a JSON
/// array as readily as from an object (its fields in order), so `[]` would
/// otherwise pass as `{}` and clear the key's configuration. The schema names
/// an object, and a `builders` list of objects.
///
/// No property of either object is nullable: one is given a value or left
/// out. serde reads `null` into an optional field as it reads an omitted one,
/// so `{"builders": null}` would otherwise pass as `{}` and remove the key's
/// configuration. A `null` anywhere in the body's objects is a 400.
fn parse_body(value: serde_json::Value) -> Result<BuilderConfigBody, ApiError> {
    let Some(object) = value.as_object() else {
        return Err(ApiError::BadRequest(
            "the body must be a BuilderConfig object".to_string(),
        ));
    };
    refuse_null_properties(object, "")?;
    if let Some(builders) = object.get("builders") {
        let Some(entries) = builders
            .as_array()
            .filter(|entries| entries.iter().all(serde_json::Value::is_object))
        else {
            return Err(ApiError::BadRequest(
                "builders must be a list of BuilderEntry objects".to_string(),
            ));
        };
        for (index, entry) in entries.iter().enumerate() {
            if let Some(entry) = entry.as_object() {
                refuse_null_properties(entry, &format!("builders[{index}]."))?;
            }
        }
    }
    serde_json::from_value(value).map_err(|err| ApiError::BadRequest(err.to_string()))
}

/// A 400 naming the first property of `object` that is `null`, after
/// `prefix` (where the object sits in the body). The value itself is not
/// echoed, there being none.
fn refuse_null_properties(
    object: &serde_json::Map<String, serde_json::Value>,
    prefix: &str,
) -> Result<(), ApiError> {
    match object.iter().find(|(_, value)| value.is_null()) {
        Some((name, _)) => Err(ApiError::BadRequest(format!(
            "{prefix}{name} must not be null; leave it out instead"
        ))),
        None => Ok(()),
    }
}

pub async fn set_builder_config(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
    body: Result<Utf8Json<serde_json::Value>, Utf8JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    let Utf8Json(value) = body?;
    let body = parse_body(value)?;
    // Every field and entry is checked here, before the file or memory is
    // touched, so a list with one bad entry stores nothing.
    let config = StoredBuilderConfig::from_body(&body).map_err(ApiError::BadRequest)?;
    let builders = config.builders.as_ref().map(Vec::len);
    let change = SettingChange::BuilderConfig((!config.is_empty()).then_some(config));

    persist_and_apply(&context, &pubkey, change).await?;

    let pubkey = encode_hex(&pubkey.0);
    if context.settings.builder_defaults().self_build_only {
        warn!(
            %pubkey,
            "Builder config stored, but --self-build-only asks for no bid for any key; it applies \
             once the client runs without the flag"
        );
    } else {
        info!(%pubkey, ?builders, "Builder config set; used from the next gloas proposal");
    }
    Ok(StatusCode::ACCEPTED)
}

pub async fn delete_builder_config(
    State(context): State<KeymanagerContext>,
    Path(pubkey): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_path_key(&pubkey)?;
    persist_and_apply(&context, &pubkey, SettingChange::BuilderConfig(None)).await?;

    info!(pubkey = %encode_hex(&pubkey.0), "Builder config reset to the client's");
    Ok(StatusCode::NO_CONTENT)
}
