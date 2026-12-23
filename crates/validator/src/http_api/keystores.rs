//! `GET`, `POST` and `DELETE /eth/v1/keystores`.
//!
//! # Slashing protection
//!
//! The specification lets these routes carry a validator's EIP-3076 history in
//! and out, and both do:
//!
//! - `POST` judges and writes the request's `slashing_protection` before
//!   touching any key: one that does not parse, or is for another chain,
//!   fails every key in the request and imports none of them. Written first,
//!   rather than with the keys' registration, because a key that was deleted
//!   here earlier keeps its record: were the keys saved first, a crash before
//!   the history landed would load such a key at its next start on the
//!   watermarks it had before it left, with whatever it signed elsewhere
//!   unknown. The history only ever raises watermarks, so writing it for keys
//!   that then fail to save leaves nothing dangerous behind, and it is
//!   written whole, entries for keys of the request that failed included: a
//!   later import of such a key merges with it. The keys are registered after
//!   they are saved, in one write, before any is loaded, and a registration
//!   that fails takes the keys off disk again. A key with no history at all is
//!   registered as never having signed, with a warning. The history may also
//!   name validators that are not in the request: they get records too, and
//!   a later `DELETE` of one answers `not_active`. One of them may be a key
//!   this client is running now; its watermarks are raised like any other,
//!   since a history saying it signed elsewhere is exactly what the record
//!   must know, and the raise is logged so the operator finds out that the
//!   key ran in two places.
//! - `DELETE` returns the deleted keys' records as a minimal interchange,
//!   taken after the keys are out of the store, so it covers every signature
//!   this process made with them. A key that is gone but still has a record is
//!   reported `not_active`, and its record is kept, so importing it back later
//!   starts from what this client signed with it (not from what the key may
//!   have signed elsewhere in between: see `docs/spec_deviations.md` on
//!   doppelganger protection).
//!
//! The history is this client's EIP-3076 minimal watermarks (see
//! [`crate::slashing_protection`]), so an export lists, per validator, its
//! highest slot and its highest source and target rather than every message.
//!
//! These routes handle BLS keystores only, and their history is version 5
//! only. A history naming a leanXMSS key (EIP-8559, or a version 5 file this
//! client exported before it) is a `400`: like the key's keystore, which
//! these routes never load, it is imported with the client stopped, by
//! `ethlambda slashing-protection import`. A `DELETE` never exports one, and a leanXMSS key
//! is never `not_active` here.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::rejection::{JsonRejection, MissingJsonContentType};
use axum::extract::{FromRequest, Request};
use axum::response::{IntoResponse, Response};
use axum::{Json, extract::State};
use ethlambda_types::beacon::primitives::{BlsPubkey, Root, XmssPubkey};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::Error;
use crate::beacon_node::dto::{encode_hex, parse_pubkey};
use crate::http_api::KeymanagerContext;
use crate::http_api::proposer::ApiError;
use crate::keys::keystore::Keystore;
use crate::keys::{SigningDefinition, ValidatorDefinition, ValidatorDefinitions, ValidatorStore};
use crate::proposer_settings::Overrides;
use crate::secure_fs;
use crate::slashing_protection::interchange::is_pubkey_text;

/// The most keystores accepted in a single import request.
///
/// Each one costs a deliberately slow EIP-2335 key derivation (scrypt at the
/// parameters staking tools commonly emit runs on the order of 100-300ms),
/// run synchronously inside this handler while `definitions_lock` is held.
/// With no cap, one request could tie up that lock, and the worker thread
/// running it, for as long as the caller likes. 100 keys is far beyond a
/// normal runtime import (adding or rotating a handful of validators) while
/// keeping a single request's worst case in the tens of seconds rather than
/// unbounded.
const MAX_KEYSTORES_PER_IMPORT: usize = 100;

pub type SharedStore = Arc<RwLock<ValidatorStore>>;

#[derive(Debug, Serialize)]
pub struct ListResponse {
    pub data: Vec<ListedKeystore>,
}

#[derive(Debug, Serialize)]
pub struct ListedKeystore {
    pub validating_pubkey: String,
    /// Left out when unknown, which it always is here: the specification
    /// types it a string, present only when the imported keystore had one,
    /// so `null` is not a value it allows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation_path: Option<String>,
    pub readonly: bool,
}

/// `POST /eth/v1/keystores`'s body.
///
/// Read only from a JSON object, the request the Keymanager API defines: a
/// derived `Deserialize` would also take the members positionally from an
/// array, so an array, like any other value, is refused (see the hand-written
/// `Deserialize` below). Members the request does not define are ignored.
pub struct ImportRequest {
    pub keystores: Vec<String>,
    /// Zeroized on drop, the same guarantee `Keystore::decrypt`'s output
    /// already gets: this holds every plaintext password in the request in
    /// memory until decryption runs, and a plain `Vec<String>` would leave
    /// those bytes sitting in the allocator's freed memory afterwards.
    pub passwords: Zeroizing<Vec<String>>,
    /// An EIP-3076 interchange, written before any key is saved; see the
    /// module documentation.
    pub slashing_protection: ImportedHistory,
}

/// The request's `slashing_protection` member, which the Keymanager API makes
/// optional and types a string. A member that is present but not a string
/// (`null` included) is kept apart from one left out, since only the second
/// is a request without history.
pub enum ImportedHistory {
    /// Left out: the keys come with no history.
    Absent,
    /// An interchange, not yet parsed.
    Interchange(String),
    /// Present, but `null`, a number, a boolean, an array or an object.
    NotAString,
}

impl ImportedHistory {
    fn describe(&self) -> &'static str {
        match self {
            ImportedHistory::Absent => "absent",
            ImportedHistory::Interchange(_) => "present",
            ImportedHistory::NotAString => "not a string",
        }
    }
}

/// Hand-written rather than derived: `passwords` holds every plaintext
/// password in this request, and a derived `Debug` would print them verbatim
/// into any log line that ever dumps this struct. The standing rule in this
/// crate is that nothing carrying secrets is printable; see `keys::store`.
impl std::fmt::Debug for ImportRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportRequest")
            .field("keystores", &self.keystores.len())
            .field("passwords", &"<redacted>")
            .field("slashing_protection", &self.slashing_protection.describe())
            .finish()
    }
}

/// The members of an import request this route reads; any other is ignored.
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum ImportMember {
    Keystores,
    Passwords,
    SlashingProtection,
    #[serde(other)]
    Unknown,
}

impl<'de> Deserialize<'de> for ImportRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ImportRequestVisitor)
    }
}

struct ImportRequestVisitor;

impl<'de> serde::de::Visitor<'de> for ImportRequestVisitor {
    type Value = ImportRequest;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an object with `keystores` and `passwords`")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> Result<ImportRequest, A::Error> {
        use serde::de::Error as _;

        let mut keystores: Option<Vec<String>> = None;
        let mut passwords: Option<Zeroizing<Vec<String>>> = None;
        let mut slashing_protection: Option<ImportedHistory> = None;
        while let Some(member) = map.next_key::<ImportMember>()? {
            match member {
                ImportMember::Keystores => {
                    if keystores.is_some() {
                        return Err(A::Error::duplicate_field("keystores"));
                    }
                    keystores = Some(map.next_value()?);
                }
                ImportMember::Passwords => {
                    if passwords.is_some() {
                        return Err(A::Error::duplicate_field("passwords"));
                    }
                    passwords = Some(map.next_value::<Passwords>()?.0);
                }
                ImportMember::SlashingProtection => {
                    if slashing_protection.is_some() {
                        return Err(A::Error::duplicate_field("slashing_protection"));
                    }
                    slashing_protection = Some(map.next_value()?);
                }
                ImportMember::Unknown => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(ImportRequest {
            keystores: keystores.ok_or_else(|| A::Error::missing_field("keystores"))?,
            passwords: passwords.ok_or_else(|| A::Error::missing_field("passwords"))?,
            slashing_protection: slashing_protection.unwrap_or(ImportedHistory::Absent),
        })
    }
}

/// `passwords`, collected straight into zeroized storage: a request that
/// fails to decode part way through, at a later password or a later member,
/// leaves none of the passwords already read behind in freed memory.
struct Passwords(Zeroizing<Vec<String>>);

impl<'de> Deserialize<'de> for Passwords {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(PasswordsVisitor)
    }
}

struct PasswordsVisitor;

impl<'de> serde::de::Visitor<'de> for PasswordsVisitor {
    type Value = Passwords;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an array of strings")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Passwords, A::Error> {
        let mut passwords = Zeroizing::new(Vec::new());
        while let Some(password) = seq.next_element::<String>()? {
            passwords.push(password);
        }
        Ok(Passwords(passwords))
    }
}

/// Takes a string as the interchange and any other JSON value as
/// [`ImportedHistory::NotAString`]: whether such a request is refused depends
/// on its keystores (see `import`), which may come after this member.
///
/// Told apart by the value's own JSON text, which is checked for syntax and
/// not converted, so a number no float holds (`1e400`) is one more value that
/// is not a string rather than an error for the whole request. So is a string
/// whose escapes are not text (a lone surrogate).
impl<'de> Deserialize<'de> for ImportedHistory {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let json = <&serde_json::value::RawValue>::deserialize(deserializer)?.get();
        if !json.starts_with('"') {
            return Ok(ImportedHistory::NotAString);
        }
        Ok(serde_json::from_str(json)
            .map_or(ImportedHistory::NotAString, ImportedHistory::Interchange))
    }
}

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub data: Vec<KeyStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyStatus {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl KeyStatus {
    pub(super) fn error(message: impl std::fmt::Display) -> Self {
        Self {
            status: "error".to_string(),
            message: Some(message.to_string()),
        }
    }

    /// The key is already known to this client, through either route.
    pub(super) fn duplicate() -> Self {
        Self {
            status: "duplicate".to_string(),
            message: None,
        }
    }

    /// The route asked has no such key.
    fn not_found() -> Self {
        Self {
            status: "not_found".to_string(),
            message: None,
        }
    }
}

/// The body of `DELETE /eth/v1/keystores` and of `DELETE /eth/v1/remotekeys`:
/// an object whose `pubkeys` is an array of strings, as the Keymanager API
/// defines both requests. Read only from an object, for the reason
/// [`ImportRequest`] is; members the request does not define are ignored.
#[derive(Debug)]
pub struct DeletePubkeysRequest {
    pub pubkeys: Vec<String>,
}

/// [`DeletePubkeysRequest`] under the name `DELETE /eth/v1/keystores` read its
/// body by, kept so code naming it still compiles: the same object-only
/// parser.
pub type DeleteKeystoresRequest = DeletePubkeysRequest;

/// [`DeletePubkeysRequest`] under its older name, by which callers outside
/// these routes (the parser fuzz targets) read a delete body: the same
/// object-only parser, not one that also takes an array.
pub type DeleteRequest = DeletePubkeysRequest;

/// The members of a delete request this route reads; any other is ignored.
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum DeleteMember {
    Pubkeys,
    #[serde(other)]
    Unknown,
}

impl<'de> Deserialize<'de> for DeletePubkeysRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(DeletePubkeysRequestVisitor)
    }
}

struct DeletePubkeysRequestVisitor;

impl<'de> serde::de::Visitor<'de> for DeletePubkeysRequestVisitor {
    type Value = DeletePubkeysRequest;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an object with `pubkeys`")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> Result<DeletePubkeysRequest, A::Error> {
        use serde::de::Error as _;

        let mut pubkeys: Option<Vec<String>> = None;
        while let Some(member) = map.next_key::<DeleteMember>()? {
            match member {
                DeleteMember::Pubkeys => {
                    if pubkeys.is_some() {
                        return Err(A::Error::duplicate_field("pubkeys"));
                    }
                    pubkeys = Some(map.next_value()?);
                }
                DeleteMember::Unknown => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(DeletePubkeysRequest {
            pubkeys: pubkeys.ok_or_else(|| A::Error::missing_field("pubkeys"))?,
        })
    }
}

/// A body one of these routes cannot read, as the `400` every keymanager route
/// answers it with (see `ApiError`'s `From<Utf8JsonRejection>`), but naming
/// only the shape `expected` when the body is JSON of the wrong shape: the
/// decoder's own message quotes the value it refused, and an import's may be a
/// password.
fn unreadable_body(rejection: Utf8JsonRejection, expected: &str) -> ApiError {
    match rejection {
        Utf8JsonRejection::Json(JsonRejection::JsonDataError(_)) => {
            ApiError::BadRequest(format!("request body is not {expected}"))
        }
        other => ApiError::from(other),
    }
}

/// The JSON body of a keymanager request that changes keys or a validator's
/// proposer settings, read as [`Json`] reads it, except that the body must be
/// UTF-8 throughout, as RFC 8259 (section 8.1) requires of JSON exchanged
/// between systems.
///
/// [`Json`] parses the body's bytes, and `serde_json` checks UTF-8 only in the
/// strings it reads. The members a request does not define are skipped
/// unread, so [`Json`] takes a request whose ignored member holds bytes that
/// are not UTF-8, and the request then goes on to change keys or settings.
///
/// The rest is [`Json`]'s own, in [`Json`]'s order: the `Content-Type` is
/// checked first (see `json_content_type`), the body is read under the
/// route's `DefaultBodyLimit`, and the checked text is parsed by
/// [`Json::from_bytes`]. So any other body is refused with the same
/// [`JsonRejection`], and the same message, as before.
pub struct Utf8Json<T>(pub T);

/// Why [`Utf8Json`] refused a body.
#[derive(Debug)]
pub enum Utf8JsonRejection {
    /// What [`Json`] refuses, refused as it refuses it.
    Json(JsonRejection),
    /// A body that is not UTF-8.
    NotUtf8(std::str::Utf8Error),
}

impl<T, S> FromRequest<S> for Utf8Json<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Utf8JsonRejection;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !json_content_type(request.headers()) {
            return Err(Utf8JsonRejection::Json(
                MissingJsonContentType::default().into(),
            ));
        }
        let bytes = axum::body::Bytes::from_request(request, state)
            .await
            .map_err(|rejection| Utf8JsonRejection::Json(rejection.into()))?;
        let text = std::str::from_utf8(&bytes).map_err(Utf8JsonRejection::NotUtf8)?;
        let Json(value) =
            Json::<T>::from_bytes(text.as_bytes()).map_err(Utf8JsonRejection::Json)?;
        Ok(Utf8Json(value))
    }
}

impl From<Utf8JsonRejection> for ApiError {
    /// A `400`, as `ApiError`'s `From<JsonRejection>` answers every body
    /// these routes cannot read. A body that is not UTF-8 is answered by
    /// where its bytes stop being UTF-8, never with the bytes themselves.
    fn from(rejection: Utf8JsonRejection) -> Self {
        match rejection {
            Utf8JsonRejection::Json(rejection) => ApiError::from(rejection),
            Utf8JsonRejection::NotUtf8(error) => {
                ApiError::BadRequest(format!("request body is not UTF-8: {error}"))
            }
        }
    }
}

impl IntoResponse for Utf8JsonRejection {
    fn into_response(self) -> Response {
        ApiError::from(self).into_response()
    }
}

/// Whether `headers` declare a JSON body, decided as axum 0.8's [`Json`]
/// decides it (its private `json_content_type`): `application/json` or any
/// `application/*+json`, parameters allowed.
fn json_content_type(headers: &axum::http::HeaderMap) -> bool {
    let Some(content_type) = headers.get(axum::http::header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(content_type) = content_type.to_str() else {
        return false;
    };
    let Ok(mime) = content_type.parse::<mime::Mime>() else {
        return false;
    };
    mime.type_() == "application"
        && (mime.subtype() == "json" || mime.suffix().is_some_and(|name| name == "json"))
}

#[derive(Debug, Serialize)]
pub struct DeleteResponse {
    pub data: Vec<KeyStatus>,
    /// The deleted keys' records, as a minimal EIP-3076 interchange. See the
    /// module documentation.
    pub slashing_protection: String,
}

/// The keys this process holds itself. Remote ones are `/eth/v1/remotekeys`'s
/// to list; the two routes partition the store.
pub async fn list(State(context): State<KeymanagerContext>) -> Json<ListResponse> {
    let store = context.store.read().await;
    Json(ListResponse {
        data: store
            .local_pubkeys()
            .into_iter()
            .map(|pubkey| ListedKeystore {
                validating_pubkey: encode_hex(&pubkey.0),
                derivation_path: None,
                readonly: false,
            })
            .collect(),
    })
}

/// `POST /eth/v1/keystores`.
///
/// A request the specification's import flow refuses outright is a `400`
/// that touches nothing, judged in this order: a body that is not UTF-8 or
/// not the request's JSON object, keystores and passwords that do not pair
/// up, a `slashing_protection` that is present but not a string (`null`
/// included), or one that does not parse. A request with no keystores and no
/// passwords imports nothing and writes nothing, its history included: it is
/// answered with no statuses before its `slashing_protection` is looked at.
/// Past those, every keystore gets its own status.
pub async fn import(
    State(context): State<KeymanagerContext>,
    body: Result<Utf8Json<ImportRequest>, Utf8JsonRejection>,
) -> Result<Json<StatusResponse>, ApiError> {
    let Utf8Json(request) = body.map_err(|rejection| {
        unreadable_body(
            rejection,
            "an object with `keystores` and `passwords` arrays of strings",
        )
    })?;
    if request.keystores.len() != request.passwords.len() {
        return Err(ApiError::BadRequest(format!(
            "request carries {} keystores and {} passwords; each keystore needs exactly one",
            request.keystores.len(),
            request.passwords.len()
        )));
    }
    // Nothing to import, so nothing to write: the history is written only
    // with the keys it came with, and a request with none changes nothing,
    // whatever its `slashing_protection` holds.
    if request.keystores.is_empty() {
        return Ok(Json(StatusResponse { data: Vec::new() }));
    }
    let interchange = match request.slashing_protection {
        ImportedHistory::Absent => None,
        ImportedHistory::Interchange(interchange) => Some(interchange),
        // The Keymanager API types the member a string. `null` is not taken
        // for "no history": a request with none leaves the member out, and a
        // key imported without the history its caller meant to send would
        // start from watermarks that do not cover what it signed elsewhere.
        ImportedHistory::NotAString => {
            return Err(ApiError::BadRequest(
                "slashing_protection must be a string holding an EIP-3076 interchange".to_string(),
            ));
        }
    };

    // The history is parsed once, off every lock, and written before any key
    // is touched, so a request whose history is refused imports no key at
    // all, and no key can be saved ahead of the history it came with (see the
    // module documentation for the crash that ordering closes). Parsed on the
    // blocking pool: a complete-format interchange runs to tens of megabytes
    // (see `KEYMANAGER_BODY_LIMIT`), and the executor thread this handler
    // runs on also drives the duty services.
    //
    // One that does not parse, or is of an interchange version this client
    // does not read, is the request's fault: a `400`, as the specification's
    // import flow answers a history it fails to read, with nothing written.
    // Members EIP-3076 does not define are no fault: they are left out of
    // what is parsed (see `SlashingProtection::stage`).
    // Judged before the number of keystores below, so a request refused
    // whole is refused whole at any size. One that parses but cannot be
    // written (for another chain, or a record that cannot be saved) fails
    // every key instead, further down.
    let staged = match interchange {
        None => None,
        Some(interchange) => {
            let staged = tokio::task::spawn_blocking(move || {
                // By value, so the request's text is freed once it is read.
                crate::slashing_protection::SlashingProtection::stage(interchange)
            })
            .await
            .map_err(|err| {
                ApiError::Internal(format!("slashing_protection could not be parsed: {err}"))
            })?
            .map_err(|err| {
                warn!(%err, "Refusing an import whose slashing_protection does not parse");
                ApiError::BadRequest(format!("slashing_protection could not be read: {err}"))
            })?;
            // A leanXMSS key's history is imported offline, as its keystore
            // is: this API loads no leanXMSS keystore.
            if staged.names_leanxmss_keys() {
                warn!("Refusing an import whose slashing_protection names leanXMSS keys");
                return Err(ApiError::BadRequest(
                    "slashing_protection names leanXMSS keys, whose history (EIP-8559) is \
                     imported with the client stopped: ethlambda slashing-protection import"
                        .to_string(),
                ));
            }
            Some(Arc::new(staged))
        }
    };

    if request.keystores.len() > MAX_KEYSTORES_PER_IMPORT {
        let message = format!(
            "request carries {} keystores, more than the limit of {MAX_KEYSTORES_PER_IMPORT}",
            request.keystores.len()
        );
        warn!(
            count = request.keystores.len(),
            "Rejecting oversized import request"
        );
        let data = request
            .keystores
            .iter()
            .map(|_| KeyStatus::error(&message))
            .collect();
        return Ok(Json(StatusResponse { data }));
    }

    // Written whole, before any key is touched: see above.
    let history = match staged {
        None => None,
        Some(staged) => {
            let absorbed = staged.clone();
            let written =
                crate::slashing_protection::blocking(&context.protection, move |protection| {
                    protection.absorb(Some(&absorbed), &[])
                })
                .await
                .map(|absorbed| (staged, absorbed));
            match written {
                Ok((staged, absorbed)) => {
                    info!(
                        validators = absorbed.named,
                        "Imported slashing-protection history"
                    );
                    // A key running here whose watermarks this history raised
                    // signed elsewhere while it ran here: worth knowing.
                    let store = context.store.read().await;
                    for pubkey in absorbed.raised.iter().filter(|key| store.contains(key)) {
                        warn!(
                            pubkey = %encode_hex(&pubkey.0),
                            "Imported history raised the slashing-protection watermarks of a \
                             validator this client is running; it has signed elsewhere too"
                        );
                    }
                    drop(store);
                    Some(staged)
                }
                // `Error::Unflushed` is refused here too, unlike at the keys'
                // registration below: the history is on disk and in memory,
                // but were it lost to a power loss, a key saved on the
                // strength of it would load at the next start on the record
                // it had before, which is the case writing it first closes.
                Err(err) => {
                    let message = format!("slashing_protection was not imported: {err}");
                    warn!(%err, "Refusing an import whose slashing-protection history was refused");
                    let data = request
                        .keystores
                        .iter()
                        .map(|_| KeyStatus::error(&message))
                        .collect();
                    return Ok(Json(StatusResponse { data }));
                }
            }
        }
    };

    // Held across this whole function: the entire open-mutate-save cycle
    // over the definitions file, including the slow decrypt-and-persist loop
    // below. This is what actually serializes concurrent import/delete
    // requests; see `KeymanagerContext::definitions_lock`. Taken before
    // `store`'s write lock, never the other way around, so the two locks
    // never deadlock against each other.
    let _definitions_guard = context.definitions_lock.lock().await;

    // Read only now, after taking the guard above: a snapshot taken before
    // it could already be stale by the time this request's own writes land,
    // which is exactly the race the guard exists to close. Every key that
    // persists successfully appends to this and re-saves it, so later keys
    // in the same request see earlier ones. A failure here (a definitions
    // file that exists but is corrupt) is not something any individual key's
    // error can fix, so it fails the whole batch rather than pretending a
    // per-key retry would help.
    let mut definitions = match ValidatorDefinitions::open(&context.validators_dir) {
        Ok(definitions) => definitions,
        Err(err) => {
            let message = err.to_string();
            let data = request
                .keystores
                .iter()
                .map(|_| KeyStatus::error(&message))
                .collect();
            return Ok(Json(StatusResponse { data }));
        }
    };

    // The entries the file held before this request touches it, by key. A
    // failed registration below removes what the request added and puts back
    // what it replaced: a disabled entry, which was never loaded and so may
    // have no record, must not be left enabled on disk, or the next start
    // refuses the whole client for it.
    let before: HashMap<BlsPubkey, ValidatorDefinition> = definitions
        .keyed()
        .map(|(pubkey, definition)| (pubkey, definition.clone()))
        .collect();

    // Decrypt (deliberately slow: EIP-2335 key derivation) and persist every
    // key to disk before ever touching the store's write lock. A duty takes
    // the store's read lock once per signature, for the key's lookup alone
    // (see `SigningContext::sign_under`), but `tokio::sync::RwLock` is
    // write-preferring: a write lock queued here while this loop ran would
    // jump that queue and stall every signature due for as long as the whole
    // batch takes, rather than just for the instant the inserts below
    // actually need. `definitions_lock` above has no such reader to starve:
    // no duty ever takes it, only the keymanager's own requests do (the
    // imports, the deletes, and the `feerecipient`, `graffiti` and
    // `gas_limit` routes, which write the same file). Those do wait for this
    // loop: a settings call made while a full batch is being decrypted is
    // answered once the import is done, tens of seconds later.
    //
    // The keys a remote signer holds, by the store or by the file, gathered
    // once for the whole request rather than looked up again for each of its
    // keys. The store's are read under a guard released at once.
    // `definitions_lock` is held until the inserts below, and every
    // keymanager writer takes it first, so neither the store nor the file
    // can change between this read and those inserts; nothing this request
    // does adds a remote entry either, so the set stays true to its end.
    //
    // Beside them, the keys this process signed with from a local keystore
    // before this request. The keys the request saves are kept apart, in
    // `saved_here`, so the second copy of a key named twice finds the first
    // without being taken for a key already held (see `Prepared::Repeat`).
    let (mut held_remotely, held_locally): (HashSet<BlsPubkey>, HashSet<BlsPubkey>) = {
        let store = context.store.read().await;
        (
            store
                .remote_entries()
                .into_iter()
                .map(|(pubkey, _)| pubkey)
                .collect(),
            store.local_pubkeys().into_iter().collect(),
        )
    };
    held_remotely.extend(
        definitions
            .keyed()
            .filter(|(_, definition)| definition.signing.is_remote())
            .map(|(pubkey, _)| pubkey),
    );
    let mut saved_here = HashSet::new();
    let mut prepared = Vec::with_capacity(request.keystores.len());
    for (position, json) in request.keystores.iter().enumerate() {
        let password = request.passwords.get(position).map(String::as_str);
        let result = prepare_import(
            &context,
            &held_remotely,
            &held_locally,
            &saved_here,
            &mut definitions,
            json,
            password,
        );
        if let Ok(Prepared::Saved((pubkey, _, _, _))) = &result {
            saved_here.insert(*pubkey);
        }
        prepared.push(result);
    }

    // Every persisted key is registered in one durable write, before any of
    // them is loaded: the duty path must never meet a key with no record.
    // After persisting rather than before, so a key whose persist failed
    // leaves no record behind to let a hand-copied keystore past the startup
    // check later. The history goes along again so that a key it covers is
    // left on it rather than warned about as having brought none; it was
    // written above, so this costs nothing unless a key is new. Still under
    // the definitions guard, so a concurrent delete cannot interleave.
    let persisted: Vec<BlsPubkey> = prepared
        .iter()
        .filter_map(|result| match result {
            Ok(Prepared::Saved((pubkey, _, _, _))) => Some(*pubkey),
            _ => None,
        })
        .collect();
    // Nothing to register for a request that saved no key.
    let registration = if persisted.is_empty() {
        Ok(crate::slashing_protection::Absorbed::default())
    } else {
        let registering = persisted.clone();
        let history = history.clone();
        crate::slashing_protection::blocking(&context.protection, move |protection| {
            protection.absorb(history.as_deref(), &registering)
        })
        .await
    };
    // The records are on disk and in memory (see `SlashingProtection::commit`),
    // only their survival of a power loss is in doubt, and a registration lost
    // that way is refused at the next start: closed. So the keys are loaded,
    // rather than rolled back to leave records behind for keys never imported.
    let registration = match registration {
        Err(Error::Unflushed { path, source }) => {
            warn!(
                %path,
                %source,
                "Slashing-protection records written, but the directory could not be flushed; \
                 the imported keys are registered"
            );
            Ok(crate::slashing_protection::Absorbed::default())
        }
        other => other,
    };
    if let Ok(absorbed) = &registration
        && absorbed.registered > 0
    {
        warn!(
            registered = absorbed.registered,
            "Imported validator keys with no slashing-protection history; each starts as \
             never having signed"
        );
    }

    // A key on disk with no record is refused at the next start, and
    // `SlashingProtection::open` then refuses the whole client, not the one
    // key. A crash between persisting and registering leaves exactly that,
    // which is the closed side to fail on. Here the write is known to have
    // failed, so the keys this request added are taken off disk again, the
    // entries it replaced are put back as they were, and the failure costs
    // this request only. The keystore and password files go back to what was
    // at their paths before, as a pair, or are removed where there was
    // nothing.
    let rolled_back = match &registration {
        Ok(_) => Ok(()),
        Err(_) => {
            let mut added = Vec::new();
            let mut replaced = Vec::new();
            for pubkey in &persisted {
                match before.get(pubkey) {
                    Some(previous) => replaced.push((*pubkey, previous.clone())),
                    None => added.push(*pubkey),
                }
            }
            let files: Vec<(BlsPubkey, &Overwritten)> = prepared
                .iter()
                .filter_map(|result| match result {
                    Ok(Prepared::Saved((pubkey, _, overwritten, _))) => {
                        Some((*pubkey, overwritten))
                    }
                    _ => None,
                })
                .collect();
            undo_import(&context, &mut definitions, &added, &replaced, &files)
        }
    };
    match &rolled_back {
        Ok(()) => {}
        Err(UndoFailure::Definitions(err)) => tracing::error!(
            %err,
            "Could not undo a failed import; the next start refuses the keys it added until \
             they have a slashing-protection record"
        ),
        Err(UndoFailure::Files(left)) => tracing::error!(
            keys = left.len(),
            "A failed import's definitions entries are undone, so the next start loads nothing \
             it added, but not all of its keystore and password files could be put back"
        ),
    }

    // The definitions guard stays held across the store lock, in the order
    // `delete` takes the two. Released before it, a delete of the same key
    // could run in between: it would find the key on disk but not in memory,
    // remove it and answer `deleted`, and the insert below would then load a
    // key the operator was told is gone.
    //
    // A repeated keystore follows the copy before it, which `prepared` always
    // holds earlier: `answered` keeps each saved key's status for it.
    let mut store = context.store.write().await;
    let mut answered: HashMap<BlsPubkey, KeyStatus> = HashMap::new();
    let data = prepared
        .into_iter()
        .map(|result| match (result, &registration) {
            (Ok(Prepared::Saved((pubkey, secret, _, overrides))), Ok(_)) => {
                let status = finish_import(&mut store, &secret);
                // The file holds this key's entry, enabled, with these
                // overrides, so the settings must hold them too. For an entry
                // this import enables (one that was disabled, or one a failed
                // delete left behind after forgetting the key's settings)
                // nothing else would load them before the next restart: the
                // file would name one fee recipient while the process paid
                // the default, and the restart would switch it with no
                // request having asked. A fresh import has none, which
                // clears anything left over for the key.
                //
                // Here, once the key is in the store, and not where its
                // entry was saved: an import whose registration fails is
                // undone, entry and all, and must leave the settings as it
                // found them.
                if status.status == "imported" {
                    context.settings.seed(&pubkey, overrides);
                    // Under the store's write guard with the insert, so the
                    // duty loop never sees the key before it is checked.
                    // Always a key this process did not hold: `prepare_import`
                    // answers `duplicate` for one it does.
                    if let Some(doppelganger) = context.signing.doppelganger() {
                        doppelganger.register_now(pubkey, &context.clock);
                    }
                }
                answered.insert(pubkey, status.clone());
                status
            }
            (Ok(Prepared::Saved((pubkey, _, _, _))), Err(err)) => {
                let status = unregistered_status(
                    before.contains_key(&pubkey),
                    Undone::of(&rolled_back, &pubkey),
                    err,
                );
                answered.insert(pubkey, status.clone());
                status
            }
            (Ok(Prepared::Repeat(pubkey)), _) => match answered.get(&pubkey) {
                Some(first) if first.status == "imported" => KeyStatus::duplicate(),
                Some(first) => first.clone(),
                None => KeyStatus::error(
                    "not imported: the earlier copy of this keystore in the request has no answer",
                ),
            },
            (Err(status), _) => status,
        })
        .collect();
    drop(store);
    drop(_definitions_guard);

    Ok(Json(StatusResponse { data }))
}

/// What [`undo_import`] could not undo, by the step that failed, since the
/// two leave different things on disk.
#[derive(Debug)]
enum UndoFailure {
    /// The definitions file could not be saved, so nothing was undone: the
    /// entries the request wrote are the ones on disk, and so are its
    /// keystore and password files. A key it added is listed with no record,
    /// which the next start refuses.
    Definitions(Error),
    /// The definitions file is back as it was, so the next start loads
    /// nothing the request added, but the keystore or password file of these
    /// keys could not be put back.
    Files(Vec<(BlsPubkey, Error)>),
}

/// What became of one saved key when its registration failed and the import
/// was undone.
#[derive(Debug, Clone, Copy)]
enum Undone<'a> {
    /// Its entry and its files are what they were before the request.
    Fully,
    /// Nothing was put back: its entry and its files are the request's.
    NotAtAll,
    /// Its entry is what it was before the request; its files are not, for
    /// this reason.
    EntryOnly(&'a Error),
}

impl<'a> Undone<'a> {
    fn of(rolled_back: &'a std::result::Result<(), UndoFailure>, pubkey: &BlsPubkey) -> Self {
        match rolled_back {
            Ok(()) => Self::Fully,
            Err(UndoFailure::Definitions(_)) => Self::NotAtAll,
            Err(UndoFailure::Files(left)) => left
                .iter()
                .find(|(key, _)| key == pubkey)
                .map_or(Self::Fully, |(_, err)| Self::EntryOnly(err)),
        }
    }
}

/// The status of a key that was saved but could not be registered: what is on
/// disk for it now, which depends on how far the undo got. `listed_before` is
/// whether the definitions file already listed the key, in which case the
/// request rewrote its keystore rather than added one, and nothing about the
/// key changed in memory: it stays whatever it was, loaded since startup in
/// the ordinary case.
fn unregistered_status(listed_before: bool, undone: Undone<'_>, err: &Error) -> KeyStatus {
    let cause = format!("its slashing-protection record could not be written: {err}");
    KeyStatus::error(match (listed_before, undone) {
        (true, Undone::Fully) => format!(
            "not imported: {cause}; its keystore and definitions entry are back as they were"
        ),
        (false, Undone::Fully) => format!("not imported: {cause}"),
        (true, Undone::NotAtAll) => format!(
            "keystore rewritten, but {cause}; the rewrite could not be undone, so its \
             definitions entry, keystore and password are the ones this request wrote"
        ),
        // Still listed and enabled on disk, with no record: not loaded now,
        // and `SlashingProtection::open` refuses the whole client for it.
        (false, Undone::NotAtAll) => format!(
            "saved, but not loaded: {cause}; it could not be taken off disk again, so the \
             client will not start again until the key has a record or is removed"
        ),
        (true, Undone::EntryOnly(undo)) => format!(
            "not imported: {cause}; its definitions entry is back as it was, but its keystore \
             and password files could not be put back ({undo}) and may be the ones this \
             request wrote"
        ),
        // Orphans: nothing lists them, so nothing loads them.
        (false, Undone::EntryOnly(undo)) => format!(
            "not imported: {cause}; its definitions entry is removed, but its keystore and \
             password files could not be ({undo}) and are left behind, unused"
        ),
    })
}

/// Undo what a failed import did: the definitions entries it added are
/// removed and the ones it replaced put back, in one save, then every
/// keystore and password file it wrote goes back to what was at its path
/// before, as a pair, or is removed where there was nothing. The file goes
/// first, since it is what the next start loads from, so a crash in between
/// leaves orphan files and never a key that would be loaded without a
/// record. A file that is already gone is not an error.
///
/// Reports which step failed. A key whose files cannot be put back does not
/// stop the others': each is tried, and the ones left are named.
fn undo_import(
    context: &KeymanagerContext,
    definitions: &mut ValidatorDefinitions,
    added: &[BlsPubkey],
    replaced: &[(BlsPubkey, ValidatorDefinition)],
    files: &[(BlsPubkey, &Overwritten)],
) -> std::result::Result<(), UndoFailure> {
    if added.is_empty() && replaced.is_empty() {
        return Ok(());
    }
    definitions.remove_where(|pubkey, _| added.contains(pubkey));
    for definition in &mut definitions.0 {
        let Ok(named) = parse_pubkey(&definition.voting_public_key) else {
            continue;
        };
        if let Some((_, previous)) = replaced.iter().find(|(pubkey, _)| *pubkey == named) {
            *definition = previous.clone();
        }
    }
    match save_definitions(context, definitions) {
        Ok(()) => {}
        // The file is replaced and every reader sees it, so the entries are
        // undone and the files follow. Only its survival of a power loss is
        // in doubt, and the file that would come back lists keys with no
        // record, which the next start refuses.
        Err(Error::Unflushed { path, source }) => warn!(
            %path,
            %source,
            "Validator definitions put back, but the directory could not be flushed"
        ),
        Err(err) => return Err(UndoFailure::Definitions(err)),
    }
    // Newest first: a key listed twice in one request snapshotted, the second
    // time, what the first time wrote, so the earliest snapshot must be the
    // one that lands last.
    let mut left = Vec::new();
    for (pubkey, overwritten) in files.iter().rev() {
        // The password only after the keystore: one that stays the request's
        // keeps the password it was encrypted under.
        let put = written_paths(context, pubkey).and_then(|[keystore, password]| {
            put_back(&keystore, overwritten.keystore.as_deref())?;
            put_back(
                &password,
                overwritten.password.as_deref().map(|bytes| &bytes[..]),
            )
        });
        if let Err(err) = put {
            left.push((*pubkey, err));
        }
    }
    if left.is_empty() {
        Ok(())
    } else {
        Err(UndoFailure::Files(left))
    }
}

/// Put `path` back to `previous`: its former bytes, or nothing.
fn put_back(path: &Path, previous: Option<&[u8]>) -> crate::Result<()> {
    match previous {
        Some(bytes) => {
            secure_fs::write_private_no_symlink(path, bytes).map_err(|source| Error::Io {
                path: path.display().to_string(),
                source,
            })
        }
        None => remove_if_present(path),
    }
}

/// Save the definitions file, keeping `definitions_unflushed` true from an
/// after-rename flush failure until a later save flushes the directory, which
/// makes every earlier rename in it durable too.
pub(super) fn save_definitions(
    context: &KeymanagerContext,
    definitions: &ValidatorDefinitions,
) -> crate::Result<()> {
    let saved = definitions.save(&context.validators_dir);
    match &saved {
        Ok(()) => context
            .definitions_unflushed
            .store(false, std::sync::atomic::Ordering::Release),
        Err(Error::Unflushed { .. }) => context
            .definitions_unflushed
            .store(true, std::sync::atomic::Ordering::Release),
        Err(_) => {}
    }
    saved
}

/// The keystore and password paths `persist_import` writes `pubkey` to.
fn written_paths(context: &KeymanagerContext, pubkey: &BlsPubkey) -> crate::Result<[PathBuf; 2]> {
    let base = encode_hex(&pubkey.0);
    Ok([
        absolute(context.validators_dir.join(format!("{base}.json")))?,
        absolute(context.secrets_dir.join(&base))?,
    ])
}

/// Remove `path`; one that is already gone is not an error.
fn remove_if_present(path: &Path) -> crate::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::Io {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// One key of an import that reached the disk: the key, its secret, what its
/// keystore and password files replaced, and the overrides its definitions
/// entry carries, which are seeded once the key is in the store.
type Persisted = (BlsPubkey, Zeroizing<[u8; 32]>, Overwritten, Overrides);

/// A keystore of an import that `prepare_import` did not refuse.
// `Saved` is the usual answer and lives only as long as its request; boxing
// it would allocate per key to shrink a value that never stays around.
#[allow(clippy::large_enum_variant)]
enum Prepared {
    /// Its key reached the disk and waits on its registration.
    Saved(Persisted),
    /// The key of an earlier keystore of the same request, which reached the
    /// disk: nothing is written for this one. It answers once that copy has,
    /// `duplicate` if the copy was imported and the copy's own `error`
    /// otherwise. Not judged `duplicate` up front, since a failed
    /// registration undoes the copy, and the key is then held nowhere.
    Repeat(BlsPubkey),
}

/// Decrypt one keystore and persist it to disk: everything an import can do
/// before it needs the store's write lock and its slashing-protection record.
fn prepare_import(
    context: &KeymanagerContext,
    held_remotely: &HashSet<BlsPubkey>,
    held_locally: &HashSet<BlsPubkey>,
    saved_here: &HashSet<BlsPubkey>,
    definitions: &mut ValidatorDefinitions,
    json: &str,
    password: Option<&str>,
) -> std::result::Result<Prepared, KeyStatus> {
    let Some(password) = password else {
        return Err(KeyStatus::error("no password supplied for this keystore"));
    };

    let keystore = Keystore::from_json(json).map_err(KeyStatus::error)?;
    // Read before the deliberately slow key derivation, so a keystore that
    // names no public key, or one that is not 48 bytes of hex, costs nothing
    // to refuse.
    let named = named_pubkey(&keystore)?;
    let secret = keystore.decrypt(password).map_err(KeyStatus::error)?;
    let pubkey = ValidatorStore::derive_pubkey(&secret).map_err(KeyStatus::error)?;
    // The key the keystore names is the validator the operator is importing,
    // and the one its slashing-protection history is filed under. A keystore
    // naming one validator while holding another's secret would otherwise be
    // imported as the secret's, which no history sent for the named key
    // covers. Judged before anything is written, so it leaves nothing behind.
    if pubkey != named {
        return Err(KeyStatus::error(format!(
            "the keystore's pubkey {} is not the public key of its secret, {}",
            encode_hex(&named.0),
            encode_hex(&pubkey.0)
        )));
    }

    // A key a remote signer holds, by the file or by the store, is
    // `duplicate` here, the mirror of what `/eth/v1/remotekeys` answers for a
    // local one: neither route silently replaces the other's entry. So is a
    // key this process signed with from a local keystore before this
    // request, the specification's "already known": it is left as it is,
    // files, entry and settings. Judged before anything is written, so a
    // `duplicate` never leaves files behind. A key the definitions file lists
    // but this process does not run (a disabled entry, or one a failed delete
    // left) is not held, and imports.
    if held_remotely.contains(&pubkey) || held_locally.contains(&pubkey) {
        return Err(KeyStatus::duplicate());
    }
    // A key an earlier keystore of this request saved is not held yet: its
    // registration is still to come. Nothing is written for it again.
    if saved_here.contains(&pubkey) {
        return Ok(Prepared::Repeat(pubkey));
    }

    // Persisted before the key is reachable through the store: a validator
    // this process is willing to sign with must already be durable, or a
    // crash right after "imported" is reported silently loses it, with
    // nothing about a live, signing validator hinting that it is about to
    // vanish on the next restart.
    let (overwritten, overrides) =
        persist_import(context, definitions, &pubkey, json, password).map_err(KeyStatus::error)?;

    Ok(Prepared::Saved((pubkey, secret, overwritten, overrides)))
}

/// The public key a keystore names in its `pubkey` field, which ERC-2335
/// requires of a keystore holding a private key. Hex with or without the
/// `0x` prefix, as the format's own examples omit it.
fn named_pubkey(keystore: &Keystore) -> std::result::Result<BlsPubkey, KeyStatus> {
    let Some(text) = keystore.pubkey.as_deref() else {
        return Err(KeyStatus::error(
            "the keystore names no pubkey, which ERC-2335 requires",
        ));
    };
    parse_pubkey(text).map_err(|err| {
        KeyStatus::error(format!("the keystore's pubkey is not a public key: {err}"))
    })
}

/// What `persist_import` found at the two paths it writes, so an undone
/// import can put it back: the bytes of a regular file that was there, or
/// `None` for nothing. Restored as a pair, so a keystore never ends up next
/// to a password it was not encrypted under.
struct Overwritten {
    keystore: Option<Vec<u8>>,
    password: Option<Zeroizing<Vec<u8>>>,
}

/// The bytes of the regular file at `path`, or `None` when there is none. A
/// symlink or a directory reads as `None` too: the write that follows refuses
/// those, so nothing of theirs is overwritten.
fn regular_file_bytes(path: &Path) -> crate::Result<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            std::fs::read(path).map(Some).map_err(|source| Error::Io {
                path: path.display().to_string(),
                source,
            })
        }
        Ok(_) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::Io {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// Add an already-decrypted, already-persisted key to the live store. The
/// only step of an import that needs the write lock: a cheap, synchronous
/// scalar validation and hashmap insert, never an await. Nothing is judged
/// again here: `prepare_import` judged the file and the store under
/// `definitions_lock`, which is still held.
fn finish_import(store: &mut ValidatorStore, secret: &[u8; 32]) -> KeyStatus {
    match store.insert_secret("keymanager import", secret) {
        Ok(pubkey) => {
            info!(pubkey = %encode_hex(&pubkey.0), "Imported validator key");
            KeyStatus {
                status: "imported".to_string(),
                message: None,
            }
        }
        Err(err) => KeyStatus::error(err),
    }
}

/// Write an imported keystore and password to disk and record them in the
/// definitions file, so the key survives a restart.
///
/// Beside what the two files replaced, this answers the overrides the key's
/// entry now carries: the ones an entry already in the file held, kept on the
/// rebuilt entry, or none. The caller seeds the settings with them once the
/// key is in the store.
fn persist_import(
    context: &KeymanagerContext,
    definitions: &mut ValidatorDefinitions,
    pubkey: &BlsPubkey,
    keystore_json: &str,
    password: &str,
) -> crate::Result<(Overwritten, Overrides)> {
    // Named after the pubkey, the convention staking tools use, so an
    // operator can tell which file backs which validator without opening it.
    // That predictability is exactly why the writes below refuse to follow a
    // symlink already sitting at either path: an attacker who can guess a
    // validator's pubkey (public by definition) can guess these paths too.
    let base = encode_hex(&pubkey.0);

    // `ValidatorStore::load` resolves a relative definition path against the
    // validators directory only (see `keys::store::resolve`), which would
    // silently mis-locate a password file that actually lives under a
    // separate secrets directory. Absolutizing both here sidesteps that:
    // `resolve` passes an absolute path through unchanged regardless of
    // which directory it names.
    let keystore_path = absolute(context.validators_dir.join(format!("{base}.json")))?;
    let password_path = absolute(context.secrets_dir.join(&base))?;

    // Re-importing an already-known key updates its entry in place instead
    // of appending a duplicate: `voting_public_key` is this file's natural
    // key, and a duplicate would make `ValidatorStore::load` process the
    // same keystore twice on the next restart.
    //
    // Compared as keys, the way the delete and the settings routes find an
    // entry, not as text: a hand-written entry may spell its key in upper
    // case or without the `0x`, and one this lookup missed would be appended
    // beside rather than replaced, leaving its overrides on an entry the
    // settings below no longer describe.
    //
    // And the enabled entry ahead of a disabled one, where the file names
    // the key twice: it is the one the next start reads the key's settings
    // from, so it is the one whose overrides this import must carry over
    // and seed (see `ValidatorDefinitions::position_of`).
    let position = definitions.position_of(pubkey);

    // The overrides the rebuilt entry will carry (see `with_overrides_of`
    // below), parsed before anything is written. Startup parses enabled
    // entries only, so the entry being replaced may hold a value nothing has
    // checked yet, and this import is what enables it: carried over unparsed,
    // a malformed one would be reported `imported` and then refuse the next
    // start, for every validator rather than this one.
    let overrides = match position {
        Some(index) => definitions.0[index].overrides()?,
        None => Overrides::default(),
    };

    // `write_private_no_symlink` still overwrites an existing *regular*
    // file, so importing a key whose files are already there (a delete leaves
    // them on disk, and a disabled entry keeps them) behaves exactly as a
    // plain `std::fs::write` would; it only refuses to follow a symlink
    // planted at the path ahead of time.
    // Taken before the writes, to be put back if this import is undone.
    let overwritten = Overwritten {
        keystore: regular_file_bytes(&keystore_path)?,
        password: regular_file_bytes(&password_path)?.map(Zeroizing::new),
    };
    // Both files, or neither: a failure after the first write puts both back
    // as they were, so a re-import that fails on its second file does not
    // leave the previous keystore destroyed under the previous entry.
    let restore = |overwritten: &Overwritten| -> crate::Result<()> {
        put_back(&keystore_path, overwritten.keystore.as_deref())?;
        put_back(
            &password_path,
            overwritten.password.as_deref().map(|bytes| &bytes[..]),
        )
    };
    let written = secure_fs::write_private_no_symlink(&keystore_path, keystore_json)
        .map_err(|source| Error::Io {
            path: keystore_path.display().to_string(),
            source,
        })
        .and_then(|()| {
            secure_fs::write_private_no_symlink(&password_path, password).map_err(|source| {
                Error::Io {
                    path: password_path.display().to_string(),
                    source,
                }
            })
        })
        // Both files' contents have reached the device (`write_private_no_symlink`
        // flushes them), but a file created just now is only a name in its
        // directory until the directory is flushed too. The keystore's is the
        // validators directory, which the definitions save below flushes in
        // the same step that makes its entry durable. The password's may be
        // another directory, `--secrets-dir`, and nothing else flushes that
        // one: left out, a power cut could keep the definitions entry and
        // lose the password it names, and `ValidatorStore::load` refuses the
        // whole client for a password it cannot read. So it is flushed here,
        // ahead of the entry, and an import that cannot flush it fails.
        .and_then(|()| {
            let directory = password_path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            secure_fs::sync_directory(directory).map_err(|source| Error::Io {
                path: directory.display().to_string(),
                source,
            })
        });
    if let Err(err) = written {
        restore(&overwritten).inspect_err(
            |undo| tracing::error!(%undo, "Could not put a half-written keystore back"),
        )?;
        return Err(err);
    }

    let definition = ValidatorDefinition {
        enabled: true,
        voting_public_key: base.clone(),
        signing: SigningDefinition::LocalKeystore {
            voting_keystore_path: keystore_path.clone(),
            voting_keystore_password_path: password_path.clone(),
        },
        suggested_fee_recipient: None,
        graffiti: None,
        gas_limit: None,
        builder_config: None,
    };
    // How to put `definitions` back if the save below fails.
    //
    // One vector is shared by every key in the batch, and each key mutates it
    // and re-saves it. Leaving a failed key's mutation in place would let the
    // *next* key's successful save write it to disk, so a key this request
    // reports as `error` would be enabled on the next restart and start
    // signing. A validator the operator believes was never imported is exactly
    // the kind that ends up running in two places, which no local record can
    // see.
    // Boxed: an entry carries its builder configuration, which makes it
    // much larger than the empty `Appended`.
    enum Undo {
        Appended,
        Replaced {
            index: usize,
            previous: Box<ValidatorDefinition>,
        },
    }

    let undo = match position {
        Some(index) => {
            // A re-imported key keeps the fee recipient, graffiti, gas limit
            // and builder configuration its entry held: only the keystore and
            // password move.
            let definition = definition.with_overrides_of(&definitions.0[index]);
            let previous = std::mem::replace(&mut definitions.0[index], definition);
            Undo::Replaced {
                index,
                previous: Box::new(previous),
            }
        }
        None => {
            definitions.0.push(definition);
            Undo::Appended
        }
    };

    match save_definitions(context, definitions) {
        Ok(()) => Ok((overwritten, overrides)),
        // The entry is on disk and every reader sees it; only its survival
        // of a power loss is in doubt, and an entry lost that way only
        // removes a key. Counted as persisted, and kept in memory, so what
        // this request holds matches the file.
        Err(Error::Unflushed { path, source }) => {
            warn!(
                %path,
                %source,
                "Validator definitions written, but the directory could not be flushed"
            );
            Ok((overwritten, overrides))
        }
        Err(err) => {
            // `Appended` pops rather than removing by index because this
            // function pushes and saves with nothing in between, so the
            // entry it added is still the last one. The files go back too.
            match undo {
                Undo::Appended => {
                    definitions.0.pop();
                }
                Undo::Replaced { index, previous } => definitions.0[index] = *previous,
            }
            restore(&overwritten).inspect_err(|undo| {
                tracing::error!(%undo, "Could not put a keystore whose entry failed to save back")
            })?;
            Err(err)
        }
    }
}

fn absolute(path: PathBuf) -> crate::Result<PathBuf> {
    std::path::absolute(&path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })
}

/// `DELETE /eth/v1/keystores`. A body that is not UTF-8 or not the request's
/// JSON object, or that names any key not written as the Keymanager API's
/// `Pubkey`, is a `400` that deletes nothing; past it, every key gets its own
/// status.
pub async fn delete(
    State(context): State<KeymanagerContext>,
    body: Result<Utf8Json<DeletePubkeysRequest>, Utf8JsonRejection>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let Utf8Json(request) = body.map_err(|rejection| {
        unreadable_body(rejection, "an object with a `pubkeys` array of strings")
    })?;
    // Every key is checked before any lock is taken or any key is touched: a
    // request naming one the specification's pattern does not allow is
    // refused whole, rather than having its well-formed keys deleted and
    // only the others answered with an error.
    if let Some(position) = request
        .pubkeys
        .iter()
        .position(|text| !is_pubkey_text(text))
    {
        return Err(ApiError::BadRequest(format!(
            "pubkeys[{position}] is not a pubkey (`0x` and 96 hex digits); no key was deleted"
        )));
    }
    // Taken before `store`'s write lock, the same order `import` uses, so the
    // two handlers never deadlock against each other. See
    // `KeymanagerContext::definitions_lock`: this is what makes the read and
    // save of the definitions file in `delete_keys` and a concurrent import's
    // own open-mutate-save cycle mutually exclusive, rather than racing to
    // overwrite the file.
    let _definitions_guard = context.definitions_lock.lock().await;

    // A key of the other route comes back without its pubkey, so nothing
    // below exports its record or reports it `not_active` while a remote
    // signer still signs with it.
    let results = delete_keys(&context, &request.pubkeys, Origin::Local, judge_delete).await;

    // Exported only now, with the keys out of the store: a signature with one
    // of them was either asked for before the write lock above was granted,
    // and is in the record, or can no longer happen. That holds because the
    // duty services record before they look a key up to sign with it (see
    // `attestation.rs` and `proposal.rs`), so no signature exists without its
    // record already on disk. Only for the keys that are `deleted` or may
    // become `not_active`, as the specification requires: a key whose delete
    // failed is still on disk and comes back on restart, so its history is
    // not handed over, and neither is one whose removal reached the disk but
    // not a flush (`Error::Unflushed`, an `error` too), since it may come
    // back. Teku and Prysm filter the same way. A key listed twice is
    // `deleted` once and `not_found` once; `export` lists it once.
    let requested: Vec<Option<BlsPubkey>> = results
        .iter()
        .map(|(pubkey, status)| match status.status.as_str() {
            "deleted" | "not_found" => *pubkey,
            _ => None,
        })
        .collect();
    let exported = crate::slashing_protection::blocking(&context.protection, move |protection| {
        let pubkeys: Vec<BlsPubkey> = requested.iter().flatten().copied().collect();
        let interchange = protection.export(&pubkeys)?;
        // A leanXMSS key's request form is never in a version 5 export, so its
        // record cannot make it `not_active`, "history attached".
        let recorded: Vec<bool> = requested
            .iter()
            .map(|pubkey| {
                pubkey.is_some_and(|pubkey| {
                    protection.contains(&pubkey) && XmssPubkey::is_legacy_request_key(&pubkey)
                })
            })
            .collect();
        Ok((interchange, recorded))
    })
    .await;
    let (slashing_protection, recorded) = match exported {
        Ok(exported) => exported,
        Err(err) => {
            // With the record unreadable, nothing here can tell a key with no
            // history from one whose history could not be read, so every key
            // that parsed becomes an error: a `not_found` here would tell a
            // migrator there is nothing to carry. A malformed pubkey keeps its
            // own error. The deletions themselves already happened and are not
            // undone: the keys' records are kept, so a retry answers
            // `not_active` with their history. The interchange is the one the
            // specification's delete flow names for this case, valid metadata
            // and no data, which no caller can take for a history since every
            // key it could have covered is an error. Its chain is the signing
            // context's, the one the record was opened for, which reading the
            // record has no part in.
            warn!(%err, "Deleted keys whose slashing-protection history could not be exported");
            let message = format!("slashing_protection could not be exported: {err}");
            let data = results
                .into_iter()
                .map(|(pubkey, status)| match pubkey {
                    Some(_) => KeyStatus::error(&message),
                    None => status,
                })
                .collect();
            return Ok(Json(DeleteResponse {
                data,
                slashing_protection: empty_interchange(context.signing.genesis_validators_root),
            }));
        }
    };

    // `not_active`: not held here, but with a record, which the response
    // carries. The specification's word for "gone, history attached".
    let data = results
        .into_iter()
        .zip(recorded)
        .map(|((_, status), recorded)| {
            if status.status == "not_found" && recorded {
                KeyStatus {
                    status: "not_active".to_string(),
                    message: None,
                }
            } else {
                status
            }
        })
        .collect();

    Ok(Json(DeleteResponse {
        data,
        slashing_protection,
    }))
}

/// A minimal EIP-3076 interchange for `genesis_validators_root` that names no
/// validator: its metadata, and `data` empty.
fn empty_interchange(genesis_validators_root: Root) -> String {
    crate::slashing_protection::file::render_interchange(
        genesis_validators_root,
        std::iter::empty::<(&BlsPubkey, &crate::slashing_protection::Record)>(),
    )
    .unwrap_or_else(|err| {
        warn!(%err, "Could not encode an empty slashing-protection interchange");
        String::new()
    })
}

/// How this route judges one key of a delete; see [`Judge`].
fn judge_delete(
    context: &KeymanagerContext,
    store: &mut ValidatorStore,
    pubkey: &BlsPubkey,
    entry: Option<Origin>,
) -> Judged {
    // A remote key is the other route's whatever its state: one the store
    // holds, or one only the file lists, which the next start would load. It
    // is `/eth/v1/remotekeys`'s to delete, and this route must not reach into
    // the other's half of the store.
    if store.remote_url(pubkey).is_some()
        || (entry == Some(Origin::Remote) && !store.contains(pubkey))
    {
        return Judged::OtherRoutes;
    }
    let in_memory = store.remove(pubkey);
    // Whatever becomes of the definitions file, this process no longer signs
    // with the key, so its overrides have nothing left to apply to. A key
    // imported again starts on the defaults.
    context.settings.forget(pubkey);
    // Nor is it checked any more: the copy the operator may now run elsewhere
    // is not a doppelganger of this client's. One imported again is checked
    // from the start.
    if in_memory && let Some(doppelganger) = context.signing.doppelganger() {
        doppelganger.forget(pubkey);
    }

    if entry != Some(Origin::Local) && !in_memory {
        return Judged::Absent;
    }
    // Left on the file when the store held the key as a local one while the
    // file lists it under a remote signer, which only a hand edit of the
    // file under a running client produces. This route leaves that entry
    // alone, so answering `deleted`, with the key's history attached, would
    // tell an operator the key is free to run elsewhere while the next start
    // loads it again and signs through a signer that never heard of what it
    // did since.
    Judged::Removed {
        left: (entry == Some(Origin::Remote)).then_some(Left::OnFile),
    }
}

/// What a route decided about one key of a delete, with the store's write
/// lock held and before the definitions file is saved.
pub(super) enum Judged {
    /// The other route's key: answered as [`Origin::other_routes`] says,
    /// with nothing exported about it.
    OtherRoutes,
    /// This route holds nothing for the key, in the file or in the store.
    Absent,
    /// What this route holds of the key is gone: the key is out of the store
    /// if it was there as this route's kind, and its entry of this route's
    /// kind comes off the file in the request's one save.
    Removed {
        /// What the other route still holds of the key, which this one
        /// leaves where it is. The key is then not gone, and the delete is
        /// answered with an error rather than `deleted`.
        left: Option<Left>,
    },
}

/// What a delete through one route leaves of a key because it is the other
/// route's to remove. Either way an operator must not take the key for gone,
/// and free to run on another host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Left {
    /// An entry in the definitions file, which the next start would load.
    OnFile,
    /// The key in the store, which this process goes on signing with.
    InStore,
}

/// How a route judges one key of a delete: against the store, which it may
/// take the key out of, and the kind of entry the definitions file holds for
/// it (`None` for no entry). Called with the store's write lock held, so it
/// must not touch the disk.
pub(super) type Judge =
    fn(&KeymanagerContext, &mut ValidatorStore, &BlsPubkey, Option<Origin>) -> Judged;

/// Delete `pubkeys` through `origin`'s route: each one's status, beside the
/// key it named when that was a readable key of this route's.
///
/// The caller holds `definitions_lock`. The definitions file is read once and
/// saved once for the whole request, and the store's write lock is held only
/// while keys are taken out of memory, never across either.
/// `tokio::sync::RwLock` is write-preferring, so a write lock held across a
/// read and a durable save of the file per key would stall every signature's
/// lookup, local keys' included, for as long as the request has keys.
///
/// The file is read before the in-memory removal makes the store an
/// unreliable witness, and it is the file that decides `not_found`: that has
/// to mean "this client has no definitions entry for it", not "it is not in
/// memory right now". A key removed from memory by an earlier failed attempt
/// is still very much present on disk, and reporting `not_found` for it tells
/// an operator the key is gone when a restart will bring it back signing. A
/// disabled entry counts as present for the same reason: a delete is still
/// what removes it. An entry whose `voting_public_key` does not parse names
/// no key (see `ValidatorDefinitions::keyed`), so it is neither found nor
/// removed.
///
/// The keystore and password files are deliberately left on disk: `deleted`
/// means this client has stopped using the key, not that it destroys operator
/// key material on an HTTP call. A definitions file with no entry for them is
/// enough to keep them from being loaded again.
pub(super) async fn delete_keys(
    context: &KeymanagerContext,
    pubkeys: &[String],
    origin: Origin,
    judge: Judge,
) -> Vec<(Option<BlsPubkey>, KeyStatus)> {
    let parsed: Vec<std::result::Result<BlsPubkey, KeyStatus>> = pubkeys
        .iter()
        .map(|text| parse_pubkey(text).map_err(KeyStatus::error))
        .collect();

    let mut definitions = match ValidatorDefinitions::open(&context.validators_dir) {
        Ok(definitions) => definitions,
        // Cannot tell what is on disk. Reported rather than guessed either
        // way, with nothing removed: a wrong `not_found` here is the
        // dangerous direction.
        Err(err) => {
            return parsed
                .into_iter()
                .map(|key| match key {
                    Ok(pubkey) => (Some(pubkey), KeyStatus::error(&err)),
                    Err(status) => (None, status),
                })
                .collect();
        }
    };
    // The kind of entry the file holds for each key, every entry decoded
    // once for the request. The first entry naming a key speaks for it.
    let mut on_file: HashMap<BlsPubkey, Origin> = HashMap::new();
    for (pubkey, definition) in definitions.keyed() {
        on_file
            .entry(pubkey)
            .or_insert(Origin::of(&definition.signing));
    }

    // The in-memory removals, and nothing else, under the write lock. They
    // come first, the opposite order from import: that this process stops
    // signing with a key is the safety-relevant effect, and it holds whatever
    // becomes of the file below.
    let judged: Vec<std::result::Result<(BlsPubkey, Judged), KeyStatus>> = {
        let mut store = context.store.write().await;
        parsed
            .into_iter()
            .map(|key| {
                let pubkey = key?;
                let entry = on_file.get(&pubkey).copied();
                Ok((pubkey, judge(context, &mut store, &pubkey, entry)))
            })
            .collect()
    };

    // One save for the request. Only entries of this route's kind come off:
    // the routes partition the store, and a delete through one must not erase
    // the other's entry for the same key when memory and the file disagree
    // about which kind it is. Saved even when no entry does (a key that was
    // in memory only), since a save is also what flushes an earlier removal
    // whose directory flush failed (see `save_definitions`).
    //
    // If it fails, this process will not sign with the keys again this run,
    // but the file still lists them, so a restart would reactivate them. That
    // is why the failure is every removed key's answer rather than swallowed:
    // an operator who retries after it must get an error again, not a
    // `not_found` that reads as "already gone". Acting on that, by importing
    // the key elsewhere, is what turns a failed delete into two hosts signing
    // for one validator.
    let removing: HashSet<BlsPubkey> = judged
        .iter()
        .filter_map(|key| match key {
            Ok((pubkey, Judged::Removed { .. })) => Some(*pubkey),
            _ => None,
        })
        .collect();
    let saved: std::result::Result<(), String> = if removing.is_empty() {
        Ok(())
    } else {
        definitions
            .remove_where(|pubkey, signing| removing.contains(pubkey) && origin.owns(signing));
        match save_definitions(context, &definitions) {
            Ok(()) => Ok(()),
            // The removal is on disk but may not survive a power loss, and
            // the keystore stays, so the key could come back enabled, with
            // its record, while the operator runs it elsewhere. An error, so
            // no caller takes the key for gone; this process does not sign
            // with it.
            Err(Error::Unflushed { path, source }) => Err(format!(
                "removed from {path}, but the directory could not be flushed: {source}; the key \
                 may come back after a power loss"
            )),
            Err(err) => Err(err.to_string()),
        }
    };

    // `not_found`, once an earlier removal is known to be durable; asked at
    // most once for the request, and only if some key needs the answer.
    let mut earlier: Option<std::result::Result<(), String>> = None;
    let mut absent = || match earlier.get_or_insert_with(|| flush_earlier_removal(context)) {
        Ok(()) => KeyStatus::not_found(),
        Err(message) => KeyStatus::error(message),
    };
    let mut answered: HashSet<BlsPubkey> = HashSet::new();
    judged
        .into_iter()
        .map(|key| {
            let (pubkey, judged) = match key {
                Ok(judged) => judged,
                Err(status) => return (None, status),
            };
            let status = match judged {
                Judged::OtherRoutes => return (None, origin.other_routes()),
                Judged::Absent => absent(),
                Judged::Removed { left } => {
                    if let Err(message) = &saved {
                        KeyStatus::error(message)
                    } else if let Some(left) = left {
                        // Ahead of the check below: a key the store still
                        // holds is judged the same every time the request
                        // names it, and must be an error every time.
                        KeyStatus::error(origin.leaves(left))
                    } else if !answered.insert(pubkey) {
                        // Named earlier in this request, and removed there.
                        absent()
                    } else {
                        let pubkey = encode_hex(&pubkey.0);
                        match origin {
                            Origin::Local => info!(%pubkey, "Deleted validator key"),
                            Origin::Remote => info!(%pubkey, "Deleted remote validator key"),
                        }
                        KeyStatus {
                            status: "deleted".to_string(),
                            message: None,
                        }
                    }
                }
            };
            (Some(pubkey), status)
        })
        .collect()
}

/// Make an earlier removal durable before a key is reported `not_found`.
///
/// A removal whose directory flush failed is on disk but may not survive a
/// power loss, and a retry of that delete finds nothing left to remove.
/// Answering `not_found` then would tell the operator the key is gone for
/// good; this flushes first, by saving the file again, and `Err` is the
/// message to answer with until that works.
fn flush_earlier_removal(context: &KeymanagerContext) -> std::result::Result<(), String> {
    if !context
        .definitions_unflushed
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Ok(());
    }
    let definitions =
        ValidatorDefinitions::open(&context.validators_dir).map_err(|err| err.to_string())?;
    save_definitions(context, &definitions).map_err(|err| {
        format!(
            "an earlier removal is on disk but the directory could not be flushed: {err}; the \
             key may come back after a power loss"
        )
    })
}

/// Which route a definitions entry belongs to: the keystores route's local
/// keys, or the remotekeys route's remote ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Origin {
    Local,
    Remote,
}

impl Origin {
    fn of(signing: &SigningDefinition) -> Self {
        if signing.is_remote() {
            Self::Remote
        } else {
            Self::Local
        }
    }

    fn owns(self, signing: &SigningDefinition) -> bool {
        Self::of(signing) == self
    }

    /// What a delete through this route answers for a key that is the other
    /// route's ([`Judged::OtherRoutes`]), always with nothing exported.
    ///
    /// `DELETE /eth/v1/keystores` answers `error` for a key a remote signer
    /// holds: the key was found, and this client goes on signing with it (or
    /// does again at its next start, for an entry only the file lists), which
    /// is the specification's `error`, where its `not_found` would read as a
    /// key this client does not have. `DELETE /eth/v1/remotekeys` answers
    /// `not_found` for a local key, its route's word for a key it has no
    /// signer entry for.
    fn other_routes(self) -> KeyStatus {
        match self {
            Self::Local => KeyStatus::error(
                "a remote signer holds this key, which this route does not remove, so this \
                 client still signs with it, or will after a restart; delete it through \
                 /eth/v1/remotekeys",
            ),
            Self::Remote => KeyStatus::not_found(),
        }
    }

    /// What a delete through this route answers when it removed what was its
    /// own and the other route still holds `left` of the key; see
    /// [`Judged::Removed`].
    fn leaves(self, left: Left) -> &'static str {
        match (self, left) {
            (Self::Local, Left::OnFile) => {
                "no longer signing with this key, but the definitions file lists it under a \
                 remote signer, an entry this route does not remove, so it would sign again \
                 after a restart; delete it through /eth/v1/remotekeys"
            }
            (Self::Remote, Left::OnFile) => {
                "no longer signing with this key, but the definitions file lists it as a local \
                 keystore, an entry this route does not remove, so it would sign again after a \
                 restart; delete it through /eth/v1/keystores"
            }
            (Self::Remote, Left::InStore) => {
                "its remote entry is off the definitions file, but this client holds the key \
                 as a local keystore, which this route does not remove, and is still signing \
                 with it; delete it through /eth/v1/keystores"
            }
            // Not an answer the keystores route gives today: a key the store
            // holds through a signer is the other route's outright
            // (`Judged::OtherRoutes`). Worded all the same, so the pair has
            // no case that answers nothing.
            (Self::Local, Left::InStore) => {
                "its local entry is off the definitions file, but this client holds the key \
                 through a remote signer, which this route does not remove, and is still \
                 signing with it; delete it through /eth/v1/remotekeys"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::http_api::router;

    use axum::body::Body;

    use axum::http::{Request, StatusCode};

    use http_body_util::BodyExt as _;

    use tower::ServiceExt as _;

    const TOKEN: &str = "test-token";

    /// Every public name of the delete body reads the same object-only shape:
    /// `DeleteKeystoresRequest` and `DeleteRequest` stay exported for code
    /// that names them, and neither takes the members by position.
    #[test]
    fn every_name_of_the_delete_body_reads_only_an_object() {
        let pubkeys = |request: Result<Vec<String>, serde_json::Error>| request.ok();
        let object = r#"{"pubkeys": ["0xab"], "slashing_protection": null}"#;
        let array = r#"[["0xab"]]"#;
        let expected = Some(vec!["0xab".to_string()]);

        let read = |body: &str| {
            [
                pubkeys(serde_json::from_str::<DeleteKeystoresRequest>(body).map(|r| r.pubkeys)),
                pubkeys(serde_json::from_str::<DeleteRequest>(body).map(|r| r.pubkeys)),
                pubkeys(serde_json::from_str::<DeletePubkeysRequest>(body).map(|r| r.pubkeys)),
            ]
        };
        assert_eq!(read(object), [expected.clone(), expected.clone(), expected]);
        assert_eq!(read(array), [None, None, None]);
    }

    /// The scrypt keystore from the EIP-2335 vectors, as a single-line string.
    fn keystore_json() -> String {
        serde_json::json!({
            "crypto": {
                "kdf": {
                    "function": "scrypt",
                    "params": { "dklen": 32, "n": 262144, "p": 1, "r": 8,
                        "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3" },
                    "message": ""
                },
                "checksum": { "function": "sha256", "params": {},
                    "message": "d2217fe5f3e9a1e34581ef8a78f7c9928e436d36dacc5e846690a5581e8ea484" },
                "cipher": { "function": "aes-128-ctr",
                    "params": { "iv": "264daa3f303d7259501c93d997d84fe6" },
                    "message": "06ae90d55fe0a6e9c5c3bc5b170827b2e5cce3929ed3f116c2811e6366dfe20f" }
            },
            "pubkey": "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
            "path": "m/12381/60/3141592653/589793238",
            "uuid": "1d85ae20-35c5-4611-98e8-aa14a633906f",
            "version": 4
        })
        .to_string()
    }

    const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";

    fn context_with_dirs(store: SharedStore, dir: &std::path::Path) -> KeymanagerContext {
        let (beacon_node, signing, clock) = crate::http_api::tests::exit_route_context();
        KeymanagerContext {
            store,
            settings: Arc::new(crate::proposer_settings::ProposerSettings::new(
                ethlambda_types::beacon::primitives::Bytes32::ZERO,
                None,
            )),
            validators_dir: dir.to_path_buf(),
            secrets_dir: dir.to_path_buf(),
            definitions_lock: Arc::new(tokio::sync::Mutex::new(())),
            beacon_node,
            signing,
            clock,
            definitions_unflushed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            protection: crate::slashing_protection::SlashingProtection::in_memory(),
            default_remote_signer: None,
        }
    }

    /// A context whose directories are never created. Fine for tests that
    /// never reach a successful import or delete, since `ValidatorDefinitions`
    /// treats a missing directory the same as a missing file: an empty set.
    fn app() -> axum::Router {
        let placeholder = std::env::temp_dir().join("ethlambda-validator-keymanager-tests-absent");
        router(
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), &placeholder),
            TOKEN.to_string(),
        )
    }

    async fn send(app: axum::Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = app.oneshot(request).await.expect("responds");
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

    fn authed(method: &str, uri: &str, body: serde_json::Value) -> Request<Body> {
        authed_text(method, uri, body.to_string())
    }

    /// [`authed`] with the body's own JSON text, for JSON that
    /// `serde_json::Value` cannot hold.
    fn authed_text(method: &str, uri: &str, body: String) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .expect("request")
    }

    /// [`authed`] with a body of raw bytes, which need not be UTF-8.
    fn authed_bytes(method: &str, uri: &str, body: Vec<u8>) -> Request<Body> {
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

    /// A body sent without a JSON `Content-Type`, or one past the router's
    /// body limit, is a JSON `400` on each of the four key routes, as
    /// `ApiError`'s `From<JsonRejection>` answers it on every keymanager
    /// route, and not axum's own `415` or `413`.
    #[tokio::test]
    async fn a_key_route_answers_a_body_it_cannot_take_with_a_json_400() {
        // `{}` padded with whitespace, which JSON allows, to one byte past
        // the limit.
        let limit = crate::http_api::KEYMANAGER_BODY_LIMIT;
        let over_limit = axum::body::Bytes::from(format!("{{}}{}", " ".repeat(limit - 1)));
        let routes = [
            ("POST", "/eth/v1/keystores"),
            ("DELETE", "/eth/v1/keystores"),
            ("POST", "/eth/v1/remotekeys"),
            ("DELETE", "/eth/v1/remotekeys"),
        ];
        let refusals = [
            (None, axum::body::Bytes::from_static(b"{}"), "Content-Type"),
            (
                Some("text/plain"),
                axum::body::Bytes::from_static(b"{}"),
                "Content-Type",
            ),
            (Some("application/json"), over_limit, "length limit"),
        ];
        for (method, uri) in routes {
            for (content_type, body, expected) in refusals.clone() {
                let mut request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", format!("Bearer {TOKEN}"));
                if let Some(content_type) = content_type {
                    request = request.header("content-type", content_type);
                }
                let request = request.body(Body::from(body)).expect("request");
                let (status, body) = send(app(), request).await;
                let case = format!("{method} {uri} with {content_type:?}");
                assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: got {body}");
                let message = body["message"].as_str().expect("a JSON error message");
                assert!(message.contains(expected), "{case}: {message}");
            }
        }
    }

    /// [`Utf8Json`] answers every body as [`Json`] does, but for one that is
    /// not UTF-8: the same `Content-Type`s taken and refused (axum's own
    /// list, others, a header that is not text, none), the same body limit,
    /// and the same refusal of JSON that does not parse or has the wrong
    /// shape, message for message. A body whose ignored member is not UTF-8,
    /// which [`Json`] takes, it refuses; sent without a JSON `Content-Type`,
    /// both refuse it for that, which is checked first.
    #[tokio::test]
    async fn utf8_json_answers_as_json_does_but_for_a_body_not_utf8() {
        use axum::extract::DefaultBodyLimit;
        use axum::http::HeaderValue;
        use axum::routing::{MethodRouter, post};

        async fn read_by_json(
            body: Result<Json<DeletePubkeysRequest>, JsonRejection>,
        ) -> Result<Json<Vec<String>>, ApiError> {
            Ok(Json(body?.0.pubkeys))
        }
        async fn read_by_utf8_json(
            body: Result<Utf8Json<DeletePubkeysRequest>, Utf8JsonRejection>,
        ) -> Result<Json<Vec<String>>, ApiError> {
            Ok(Json(body?.0.pubkeys))
        }
        const LIMIT: usize = 64;
        let app = |route: MethodRouter| {
            axum::Router::new()
                .route("/", route)
                .layer(DefaultBodyLimit::max(LIMIT))
        };
        let by_json = app(post(read_by_json));
        let by_utf8_json = app(post(read_by_utf8_json));

        let content_types = [
            None,
            Some(HeaderValue::from_static("application/json")),
            Some(HeaderValue::from_static("application/json; charset=utf-8")),
            Some(HeaderValue::from_static("application/json;charset=utf-8")),
            Some(HeaderValue::from_static("application/cloudevents+json")),
            Some(HeaderValue::from_static("Application/JSON")),
            Some(HeaderValue::from_static("text/json")),
            Some(HeaderValue::from_static("text/plain")),
            Some(HeaderValue::from_static("application/jsonx")),
            Some(HeaderValue::from_static("json")),
            Some(HeaderValue::from_bytes(b"application/json\xff").expect("a header value")),
        ];
        let not_utf8 =
            with_bytes_not_utf8(&serde_json::json!({ "pubkeys": ["0xab"], "note": NOT_UTF8 }));
        let bodies = [
            br#"{"pubkeys": ["0xab"], "note": "text"}"#.to_vec(),
            br#"{"pubkeys": ["0xab"]"#.to_vec(),
            br#"{"pubkeys": ["0xab"]} x"#.to_vec(),
            br#"[["0xab"]]"#.to_vec(),
            br#"{"pubkeys": "0xab"}"#.to_vec(),
            format!(r#"{{"pubkeys": []}}{}"#, " ".repeat(LIMIT)).into_bytes(),
            not_utf8.clone(),
        ];
        let request = |content_type: &Option<HeaderValue>, body: &[u8]| {
            let mut request = Request::post("/");
            if let Some(content_type) = content_type {
                request = request.header("content-type", content_type.clone());
            }
            request.body(Body::from(body.to_vec())).expect("request")
        };

        let mut taken = 0;
        let mut refused_not_utf8 = 0;
        for content_type in &content_types {
            for body in &bodies {
                let answer_by_json = send(by_json.clone(), request(content_type, body)).await;
                let answer = send(by_utf8_json.clone(), request(content_type, body)).await;
                if *body == not_utf8 && answer_by_json.0 == StatusCode::OK {
                    assert_eq!(answer_by_json.1, serde_json::json!(["0xab"]));
                    assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{content_type:?}");
                    let message = answer.1["message"].as_str().expect("a JSON error message");
                    assert!(
                        message.starts_with("request body is not UTF-8"),
                        "{message}"
                    );
                    assert!(!message.contains("quoted-back"), "{message}");
                    refused_not_utf8 += 1;
                    continue;
                }
                let case = format!("{content_type:?} {}", String::from_utf8_lossy(body));
                assert_eq!(answer, answer_by_json, "{case}");
                if answer.0 == StatusCode::OK {
                    taken += 1;
                }
            }
        }
        // Axum's own four JSON `Content-Type`s and the one in other case,
        // each with the one well-formed body and the one not UTF-8.
        assert_eq!((taken, refused_not_utf8), (5, 5));
    }

    /// No token found is a `401`, with the specification's JSON error body.
    #[tokio::test]
    async fn a_request_without_a_token_is_rejected() {
        let request = Request::builder()
            .uri("/eth/v1/keystores")
            .body(Body::empty())
            .expect("request");
        let (status, body) = send(app(), request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body["message"].is_string(), "got {body}");
    }

    /// A token found but not this keymanager's is a `403`, not a `401`, with
    /// the specification's JSON error body; so is a credential of another
    /// scheme, which is a token found all the same.
    #[tokio::test]
    async fn a_request_with_the_wrong_token_is_forbidden() {
        for header in ["Bearer wrong", "Basic dGVzdC10b2tlbg=="] {
            let request = Request::builder()
                .uri("/eth/v1/keystores")
                .header("authorization", header)
                .body(Body::empty())
                .expect("request");
            let (status, body) = send(app(), request).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{header}");
            assert!(body["message"].is_string(), "{header}: got {body}");
        }
    }

    /// Defence in depth for the empty-token bypass.
    ///
    /// `load_or_create_token` now refuses to return an empty token, so this
    /// router should be unreachable in practice. But `router` takes the token
    /// from its caller, so the comparison must refuse an empty one on its own:
    /// `subtle`'s `ct_eq` reports two empty slices as equal, and
    /// `Authorization: Bearer ` with a trailing space presents exactly that.
    #[tokio::test]
    async fn an_empty_configured_token_authenticates_nobody() {
        let placeholder = std::env::temp_dir().join("ethlambda-validator-keymanager-tests-absent");
        let app = router(
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), &placeholder),
            String::new(),
        );

        // The exact header that made empty match empty: "Bearer " strips to "".
        let request = Request::builder()
            .uri("/eth/v1/keystores")
            .header("authorization", "Bearer ")
            .body(Body::empty())
            .expect("request");

        let (status, _) = send(app, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// A key whose persist fails must not be left in the shared definitions
    /// vector for the next key in the batch to write out.
    ///
    /// One `ValidatorDefinitions` is threaded through every key in an import,
    /// and each mutates it and re-saves it. Without a rollback, key 7's failed
    /// save leaves its entry in the vector and key 8's successful save commits
    /// it: key 7 is reported `error` to the caller and is enabled on disk. A
    /// validator the operator believes was never imported is exactly the kind
    /// that ends up running in two places.
    ///
    /// The save is made to fail by putting a *directory* where the definitions
    /// file goes: the keystore and password writes still succeed, so the
    /// mutation is reached, and only the final rename fails.
    #[test]
    fn a_failed_persist_leaves_the_definitions_untouched() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join(crate::keys::definitions::DEFINITIONS_FILE))
            .expect("occupies the definitions path with a directory");

        let context = context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        let mut definitions = ValidatorDefinitions::default();

        let secret = Keystore::from_json(&keystore_json())
            .expect("valid keystore")
            .decrypt(PASSWORD)
            .expect("decrypts");
        let pubkey = ValidatorStore::derive_pubkey(&secret).expect("derives");

        let result = persist_import(
            &context,
            &mut definitions,
            &pubkey,
            &keystore_json(),
            PASSWORD,
        );

        assert!(
            result.is_err(),
            "the save must fail for this test to mean anything"
        );
        assert!(
            definitions.0.is_empty(),
            "a failed save must not leave the entry behind for the next key to commit"
        );
    }

    /// The same rollback for the replace path: re-importing a known key whose
    /// save then fails must leave the *previous* entry intact, not a
    /// half-applied update.
    #[test]
    fn a_failed_persist_restores_a_replaced_entry() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join(crate::keys::definitions::DEFINITIONS_FILE))
            .expect("occupies the definitions path with a directory");

        let context = context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());

        let secret = Keystore::from_json(&keystore_json())
            .expect("valid keystore")
            .decrypt(PASSWORD)
            .expect("decrypts");
        let pubkey = ValidatorStore::derive_pubkey(&secret).expect("derives");

        // An existing entry for the same key, marked disabled so the restored
        // value is distinguishable from what the import would have written.
        let existing = ValidatorDefinition {
            enabled: false,
            voting_public_key: encode_hex(&pubkey.0),
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::from("old.json"),
                voting_keystore_password_path: PathBuf::from("old.txt"),
            },
            suggested_fee_recipient: None,
            graffiti: Some("kept".to_string()),
            gas_limit: None,
            builder_config: None,
        };
        let mut definitions = ValidatorDefinitions(vec![existing.clone()]);

        let result = persist_import(
            &context,
            &mut definitions,
            &pubkey,
            &keystore_json(),
            PASSWORD,
        );

        assert!(result.is_err());
        assert_eq!(
            definitions.0,
            vec![existing],
            "a failed save must restore the entry it replaced"
        );
    }

    /// A key whose definitions entry is still on disk must not be reported
    /// `not_found` just because it is absent from memory.
    ///
    /// This is the state a failed delete leaves behind: the in-memory removal
    /// already happened, the persist failed, and the entry survives. An
    /// operator who retries and reads `not_found` concludes the key is gone
    /// and imports it on another host; this one brings it back on its next
    /// restart, and two hosts sign for one validator.
    #[tokio::test]
    async fn a_key_still_on_disk_is_not_reported_not_found() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );

        // Import so the definitions entry exists on disk.
        let (status, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let (_, listed) = send(
            app.clone(),
            Request::builder()
                .uri("/eth/v1/keystores")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        let pubkey = listed["data"][0]["validating_pubkey"]
            .as_str()
            .expect("string")
            .to_string();

        // Now reproduce the post-failed-delete state: drop it from memory
        // only, leaving the definitions entry in place.
        {
            let parsed = parse_pubkey(&pubkey).expect("valid pubkey");
            assert!(store.write().await.remove(&parsed), "was in memory");
        }

        let (_, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [pubkey] }),
            ),
        )
        .await;

        assert_ne!(
            body["data"][0]["status"], "not_found",
            "a key whose definitions entry is still on disk is not gone: {body}"
        );
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
    }

    #[tokio::test]
    async fn import_list_delete_round_trip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );

        let (status, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let (_, body) = send(
            app.clone(),
            Request::builder()
                .uri("/eth/v1/keystores")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        let listed = body["data"].as_array().expect("array");
        assert_eq!(listed.len(), 1);
        let pubkey = listed[0]["validating_pubkey"]
            .as_str()
            .expect("string")
            .to_string();

        let (_, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [pubkey] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        assert!(
            body["slashing_protection"].is_string(),
            "the field is required even when empty"
        );
        assert!(store.read().await.is_empty());
    }

    /// With doppelganger protection on, an imported key is checked before it
    /// signs, like every key loaded at startup; importing one this process
    /// already holds is a `duplicate` that keeps the standing it has.
    #[tokio::test]
    async fn an_imported_key_is_withheld_by_doppelganger_protection() {
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::primitives::Root;

        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let doppelganger = Arc::new(crate::doppelganger::Doppelganger::new());
        let mut context = context_with_dirs(store.clone(), dir.path());
        context.signing = Arc::new(
            crate::signing::SigningContext::new(Config::mainnet(), Root::ZERO)
                .with_doppelganger(doppelganger.clone()),
        );
        let app = router(context, TOKEN.to_string());
        let import = || {
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            )
        };

        let (status, body) = send(app.clone(), import()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        assert!(store.read().await.contains(&keystore_pubkey()));
        assert!(!doppelganger.allows_signing(&keystore_pubkey()));
        assert_eq!(doppelganger.detecting(), 1);

        // Cleared since, as at genesis; the same key imported again stays so.
        doppelganger.register(keystore_pubkey(), 0);
        let (_, body) = send(app, import()).await;
        assert_eq!(body["data"][0]["status"], "duplicate", "got {body}");
        assert!(doppelganger.allows_signing(&keystore_pubkey()));
    }

    /// Importing a key this process already holds is the specification's
    /// `duplicate`, and leaves the key as it was: one entry, with the fee
    /// recipient, graffiti and gas limit it held.
    #[tokio::test]
    async fn importing_a_held_key_again_is_a_duplicate_that_changes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let context = context_with_dirs(store.clone(), dir.path());
        let app = router(context.clone(), TOKEN.to_string());
        let import = serde_json::json!({
            "keystores": [keystore_json()],
            "passwords": [PASSWORD],
        });

        let (status, body) = send(
            app.clone(),
            authed("POST", "/eth/v1/keystores", import.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        let pubkey = store.read().await.pubkeys()[0];
        let set = serde_json::json!({ "graffiti": "kept" });
        let path = format!("/eth/v1/validator/{}/graffiti", encode_hex(&pubkey.0));
        let (status, _) = send(app.clone(), authed("POST", &path, set)).await;
        assert_eq!(status, StatusCode::ACCEPTED);

        let (status, body) = send(app, authed("POST", "/eth/v1/keystores", import)).await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "duplicate", "got {body}");

        let definitions = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(definitions.0.len(), 1, "one entry, not a second one");
        assert_eq!(definitions.0[0].graffiti.as_deref(), Some("kept"));
        assert_eq!(store.read().await.len(), 1);
    }

    /// The public key of [`keystore_json`]'s keystore.
    fn keystore_pubkey() -> BlsPubkey {
        parse_pubkey(
            "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
        )
        .expect("valid pubkey")
    }

    /// A disabled entry for [`keystore_json`]'s key carrying overrides of its
    /// own, as an operator would have left one in the file.
    fn disabled_entry(suggested_fee_recipient: &str) -> ValidatorDefinition {
        ValidatorDefinition {
            enabled: false,
            voting_public_key: encode_hex(&keystore_pubkey().0),
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::from("old.json"),
                voting_keystore_password_path: PathBuf::from("old.txt"),
            },
            suggested_fee_recipient: Some(suggested_fee_recipient.to_string()),
            graffiti: Some("kept".to_string()),
            gas_limit: Some(30_000_000),
            builder_config: None,
        }
    }

    fn import_request() -> Request<Body> {
        let import = serde_json::json!({
            "keystores": [keystore_json()],
            "passwords": [PASSWORD],
        });
        authed("POST", "/eth/v1/keystores", import)
    }

    /// An import is what enables a disabled entry, so it is also what has to
    /// load the overrides the entry carries: startup seeds enabled entries
    /// only. Without that the file names one fee recipient while the process
    /// pays the default and `GET feerecipient` reports the default, until a
    /// restart switches the payout with no request having asked for it.
    #[tokio::test]
    async fn an_import_that_enables_an_entry_loads_the_overrides_it_carries() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let context = context_with_dirs(store.clone(), dir.path());
        let app = router(context.clone(), TOKEN.to_string());
        let pubkey = keystore_pubkey();
        let own = format!("0x{}", "bb".repeat(20));
        ValidatorDefinitions(vec![disabled_entry(&own)])
            .save(dir.path())
            .expect("writes the definitions file");

        let (status, body) = send(app.clone(), import_request()).await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let definitions = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(definitions.0.len(), 1, "one entry, not a duplicate");
        assert!(definitions.0[0].enabled);
        let persisted = definitions.0[0].overrides().expect("valid");
        assert_eq!(
            persisted.fee_recipient,
            Some(ethlambda_types::beacon::primitives::H160([0xbb; 20])),
            "the entry keeps what it carried"
        );
        assert_eq!(persisted.gas_limit, Some(30_000_000));
        assert_eq!(
            context.settings.overrides(&pubkey),
            persisted,
            "the process must run with what the file says, not the defaults"
        );

        // And it is what the API reports. This context has no default fee
        // recipient, so an import that left the settings alone answers 500.
        let path = format!("/eth/v1/validator/{}/feerecipient", encode_hex(&pubkey.0));
        let request = Request::builder()
            .uri(&path)
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .expect("request");
        let (status, body) = send(app, request).await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"]["ethaddress"], own, "got {body}");
    }

    /// Startup parses enabled entries only, so a disabled entry can hold a
    /// value nothing has checked. An import that enabled it unparsed would
    /// report `imported` and then refuse the next start, for every validator.
    /// It is refused here instead, before anything is written.
    #[tokio::test]
    async fn a_malformed_override_on_the_entry_fails_the_import_and_changes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let context = context_with_dirs(store.clone(), dir.path());
        let app = router(context.clone(), TOKEN.to_string());
        let pubkey = keystore_pubkey();
        let existing = disabled_entry("0x1234");
        ValidatorDefinitions(vec![existing.clone()])
            .save(dir.path())
            .expect("writes the definitions file");

        let (status, body) = send(app, import_request()).await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert!(
            body["data"][0]["message"]
                .as_str()
                .is_some_and(|message| message.contains("suggested_fee_recipient")),
            "the error should name the field: {body}"
        );

        assert_eq!(
            ValidatorDefinitions::open(dir.path()).expect("opens").0,
            vec![existing],
            "the entry stays as it was, disabled"
        );
        assert!(store.read().await.is_empty(), "the key is not signing");
        assert_eq!(context.settings.overrides(&pubkey), Overrides::default());
        let keystore = dir.path().join(format!("{}.json", encode_hex(&pubkey.0)));
        assert!(!keystore.exists(), "refused before the keystore is written");
    }

    /// The entry is found by its key, not by how the file spells it: a
    /// hand-written `voting_public_key` in upper case with no `0x` loads like
    /// any other, so a re-import must replace it, overrides carried, rather
    /// than append a second entry beside it.
    #[tokio::test]
    async fn a_reimport_replaces_an_entry_that_spells_its_key_differently() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let context = context_with_dirs(store.clone(), dir.path());
        let app = router(context.clone(), TOKEN.to_string());
        let pubkey = keystore_pubkey();
        let mut existing = disabled_entry(&format!("0x{}", "bb".repeat(20)));
        existing.voting_public_key = hex::encode_upper(pubkey.0);
        ValidatorDefinitions(vec![existing])
            .save(dir.path())
            .expect("writes the definitions file");

        let (status, body) = send(app, import_request()).await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let definitions = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(definitions.0.len(), 1, "replaced, not appended beside");
        assert_eq!(definitions.0[0].voting_public_key, encode_hex(&pubkey.0));
        assert_eq!(definitions.0[0].graffiti.as_deref(), Some("kept"));
        assert_eq!(
            context.settings.overrides(&pubkey),
            definitions.0[0].overrides().expect("valid")
        );
    }

    /// The regression test for the gap that let the keymanager mutate only
    /// the in-memory store: a fresh `ValidatorStore::load` from the same
    /// directory, independent of the one the API mutated, is the only way to
    /// prove an import reached disk rather than just the running process.
    #[tokio::test]
    async fn an_imported_key_survives_a_fresh_load_from_disk() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = router(
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path()),
            TOKEN.to_string(),
        );

        let (status, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let reloaded = ValidatorStore::load(dir.path()).expect("loads");
        assert_eq!(reloaded.len(), 1);
        assert_eq!(
            hex::encode(reloaded.pubkeys()[0].0),
            "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07"
        );
    }

    /// The two routes must not replace each other's entries. A keystore for
    /// a key a remote signer already holds is `duplicate`, and the remote
    /// entry survives in memory and on disk; and a remote import of a key
    /// the file already lists (here, a disabled local entry) is `duplicate`
    /// too, rather than turning the disabled key into a signing one.
    #[tokio::test]
    async fn neither_route_replaces_the_others_entry() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );
        let pubkey = "0x9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";
        let signer = "https://signer.example:9000";

        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [{ "pubkey": pubkey, "url": signer }] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "imported");

        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({ "keystores": [keystore_json()], "passwords": [PASSWORD] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "duplicate");
        let parsed = parse_pubkey(pubkey).expect("pubkey");
        assert_eq!(
            store.read().await.remote_url(&parsed).as_deref(),
            Some(signer),
            "the remote entry must survive in memory"
        );
        let reloaded = ValidatorStore::load(dir.path()).expect("loads");
        assert_eq!(reloaded.remote_url(&parsed).as_deref(), Some(signer));

        // The other direction: a disabled local entry on disk, nothing in
        // memory, and a remote import for the same key.
        let other = tempfile::tempdir().expect("temp dir");
        let mut definitions = ValidatorDefinitions::default();
        definitions.0.push(ValidatorDefinition {
            enabled: false,
            voting_public_key: pubkey.to_string(),
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::from("keystore.json"),
                voting_keystore_password_path: PathBuf::from("password.txt"),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        });
        definitions.save(other.path()).expect("saves");
        let app = router(
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), other.path()),
            TOKEN.to_string(),
        );
        let (_, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [{ "pubkey": pubkey, "url": signer }] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "duplicate");
        let on_disk = ValidatorDefinitions::open(other.path()).expect("opens");
        assert!(
            !on_disk.0[0].enabled && !on_disk.0[0].signing.is_remote(),
            "the disabled local entry must be untouched"
        );
    }

    /// Memory holding a local key while the file holds a remote entry for
    /// it, which only a hand edit under a running client produces. A delete
    /// through `/keystores` stops the local key signing and leaves the other
    /// route's file entry alone, and because that entry would bring the key
    /// back at the next start, the answer is an error with no history
    /// attached, never `deleted`.
    #[tokio::test]
    async fn a_delete_never_erases_the_other_routes_file_entry() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let secret: [u8; 32] =
            hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
                .expect("valid hex")
                .try_into()
                .expect("32 bytes");
        let pubkey = context
            .store
            .write()
            .await
            .insert_secret("test", &secret)
            .expect("inserts");
        // A record the key signed under, so there is history a `deleted`
        // would hand over.
        {
            let mut protection = protection.lock().expect("not poisoned");
            protection.absorb(None, &[pubkey]).expect("registers");
            protection
                .check_and_record_block(&pubkey, 1 << 40)
                .expect("written")
                .expect("allowed");
        }
        let hex = encode_hex(&pubkey.0);
        ValidatorDefinitions(vec![ValidatorDefinition {
            enabled: true,
            voting_public_key: hex.clone(),
            signing: SigningDefinition::Web3Signer {
                url: "https://signer.example:9000".to_string(),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        }])
        .save(dir.path())
        .expect("saves");
        let store = context.store.clone();
        let app = router(context, TOKEN.to_string());
        let delete = || {
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [hex] }),
            )
        };
        let exported = |body: &serde_json::Value| -> serde_json::Value {
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("json")
        };

        let (_, body) = send(app.clone(), delete()).await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.contains("/eth/v1/remotekeys"), "{message}");
        assert!(store.read().await.is_empty(), "the local key stops signing");
        let on_disk = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(on_disk.0.len(), 1, "the remote entry is not this route's");
        assert!(on_disk.0[0].signing.is_remote());
        assert_eq!(
            exported(&body)["data"],
            serde_json::json!([]),
            "no history for a key the next start would load again"
        );

        // Asked again, the key is the other route's and nothing else: an
        // `error` naming that route, never `not_active`, which would hand its
        // history over after all.
        let (_, body) = send(app, delete()).await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.contains("/eth/v1/remotekeys"), "{message}");
        assert_eq!(exported(&body)["data"], serde_json::json!([]));
    }

    /// Three local keys, held in a store and listed in the definitions file
    /// saved in `dir`, and their pubkeys as `encode_hex` writes them.
    fn three_held_keys(dir: &std::path::Path) -> (SharedStore, Vec<String>) {
        let mut store = ValidatorStore::new();
        let mut definitions = ValidatorDefinitions::default();
        let mut held = Vec::new();
        for last in 1..=3u8 {
            let mut secret = [0u8; 32];
            secret[31] = last;
            let pubkey = store.insert_secret("test", &secret).expect("inserts");
            let hex = encode_hex(&pubkey.0);
            definitions.0.push(ValidatorDefinition {
                enabled: true,
                voting_public_key: hex.clone(),
                signing: SigningDefinition::LocalKeystore {
                    voting_keystore_path: PathBuf::from(format!("{hex}.json")),
                    voting_keystore_password_path: PathBuf::from(&hex),
                },
                suggested_fee_recipient: None,
                graffiti: None,
                gas_limit: None,
                builder_config: None,
            });
            held.push(hex);
        }
        definitions.save(dir).expect("saves");
        (Arc::new(RwLock::new(store)), held)
    }

    /// One request, many well-formed keys: every key is judged against a
    /// single read of the file and comes off it in a single save, with a key
    /// named twice `deleted` the first time and gone the second, and a key
    /// this client never had `not_found`.
    #[tokio::test]
    async fn a_delete_of_several_keys_judges_each_and_saves_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (store, held) = three_held_keys(dir.path());
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );
        let stranger = encode_hex(&[0xaa; 48]);

        let (status, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({
                    "pubkeys": [held[0], stranger, held[1], held[0]]
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        let statuses: Vec<&str> = body["data"]
            .as_array()
            .expect("an array")
            .iter()
            .map(|entry| entry["status"].as_str().expect("a status"))
            .collect();
        assert_eq!(
            statuses,
            ["deleted", "not_found", "deleted", "not_found"],
            "got {body}"
        );

        assert_eq!(store.read().await.len(), 1, "the third key still signs");
        let on_disk = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(on_disk.0.len(), 1);
        assert_eq!(on_disk.0[0].voting_public_key, held[2]);
    }

    /// The same request with one key that is not a pubkey among them is
    /// refused whole: a `400`, with every key it names still held, in memory
    /// and on file.
    #[tokio::test]
    async fn a_delete_naming_a_malformed_key_among_several_deletes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (store, held) = three_held_keys(dir.path());
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );
        let stranger = encode_hex(&[0xaa; 48]);

        let (status, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({
                    "pubkeys": [held[0], stranger, held[1], "0xnothex", held[0]]
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
        assert!(body["message"].is_string(), "got {body}");

        assert_eq!(store.read().await.len(), 3, "no key was taken out");
        let on_disk = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(on_disk.0.len(), 3, "no entry came off the file");
    }

    /// A key is read only as the Keymanager API writes a `Pubkey`,
    /// `^0x[a-fA-F0-9]{96}$`: one with an upper-case `0X`, no prefix, too few
    /// or too many digits, or a digit that is not hex refuses the request,
    /// before or after a well-formed key, and deletes neither.
    #[tokio::test]
    async fn a_delete_naming_a_key_not_written_as_a_pubkey_deletes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (store, held) = three_held_keys(dir.path());
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );
        let digits = &held[0][2..];
        let malformed = [
            format!("0X{digits}"),
            digits.to_string(),
            format!("0x{}", &digits[..94]),
            format!("0x{digits}00"),
            format!("0x{}g", &digits[..95]),
            format!("0x{}", "zz".repeat(48)),
            String::new(),
        ];

        for text in &malformed {
            for pubkeys in [[&held[0], text], [text, &held[1]]] {
                let (status, body) = send(
                    app.clone(),
                    authed(
                        "DELETE",
                        "/eth/v1/keystores",
                        serde_json::json!({ "pubkeys": pubkeys }),
                    ),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{text:?}: got {body}");
                assert!(body["message"].is_string(), "{text:?}: got {body}");
            }
        }

        assert_eq!(store.read().await.len(), 3, "no key was taken out");
        let on_disk = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(on_disk.0.len(), 3, "no entry came off the file");
    }

    /// Either route's body must be the request's JSON object: an array
    /// holding its members by position, or any other value that is not an
    /// object, is a `400` that imports or deletes nothing.
    #[tokio::test]
    async fn a_body_that_is_not_an_object_is_a_bad_request_that_changes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let importing = router(context.clone(), TOKEN.to_string());
        let held_dir = tempfile::tempdir().expect("temp dir");
        let (store, held) = three_held_keys(held_dir.path());
        let deleting = router(
            context_with_dirs(store.clone(), held_dir.path()),
            TOKEN.to_string(),
        );

        let not_objects = [
            serde_json::json!("text"),
            serde_json::json!(5),
            serde_json::json!(true),
            serde_json::Value::Null,
        ];
        let imports = [
            serde_json::json!([[keystore_json()], [PASSWORD]]),
            serde_json::json!([
                [keystore_json()],
                [PASSWORD],
                history(ZERO_ROOT, 100, 5, 10)
            ]),
        ]
        .into_iter()
        .chain(not_objects.clone());
        for request in imports {
            let (status, body) = send(
                importing.clone(),
                authed("POST", "/eth/v1/keystores", request.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{request}: got {body}");
            assert!(body["message"].is_string(), "{request}: got {body}");
        }
        let deletes = [serde_json::json!([[held[0]]])]
            .into_iter()
            .chain(not_objects);
        for request in deletes {
            let (status, body) = send(
                deleting.clone(),
                authed("DELETE", "/eth/v1/keystores", request.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{request}: got {body}");
            assert!(body["message"].is_string(), "{request}: got {body}");
        }

        assert!(context.store.read().await.is_empty());
        assert!(
            ValidatorDefinitions::open(dir.path())
                .expect("opens")
                .0
                .is_empty()
        );
        assert!(protection.lock().expect("not poisoned").is_empty());
        assert_eq!(store.read().await.len(), 3, "no key was taken out");
        assert_eq!(
            ValidatorDefinitions::open(held_dir.path())
                .expect("opens")
                .0
                .len(),
            3
        );
    }

    /// A body that is not UTF-8 is a `400` that imports or deletes nothing,
    /// and does not quote the body back, wherever its bytes sit: in a member
    /// the request does not define too, which the parser skips unread. Each
    /// request is one the route carries out but for those bytes.
    #[tokio::test]
    async fn a_body_that_is_not_utf8_is_a_bad_request_that_changes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let importing = router(context.clone(), TOKEN.to_string());
        let held_dir = tempfile::tempdir().expect("temp dir");
        let (store, held) = three_held_keys(held_dir.path());
        let deleting = router(
            context_with_dirs(store.clone(), held_dir.path()),
            TOKEN.to_string(),
        );

        let imports = [
            serde_json::json!({
                "keystores": [keystore_json()],
                "passwords": [PASSWORD],
                "note": NOT_UTF8,
            }),
            serde_json::json!({
                "keystores": [keystore_json()],
                "passwords": [PASSWORD],
                "note": { "nested": [NOT_UTF8] },
            }),
        ];
        let deletes = [
            serde_json::json!({ "pubkeys": [held[0]], "note": NOT_UTF8 }),
            serde_json::json!({ "pubkeys": [held[0]], "note": [{ "nested": NOT_UTF8 }] }),
        ];
        let requests = imports
            .iter()
            .map(|body| (&importing, "POST", body))
            .chain(deletes.iter().map(|body| (&deleting, "DELETE", body)));
        for (app, method, body) in requests {
            let request = authed_bytes(method, "/eth/v1/keystores", with_bytes_not_utf8(body));
            let (status, answer) = send(app.clone(), request).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{method} {body}: got {answer}"
            );
            let message = answer["message"].as_str().expect("a JSON error message");
            assert!(message.contains("UTF-8"), "{method} {body}: {message}");
            assert!(
                !message.contains("quoted-back"),
                "{method} {body}: {message}"
            );
        }

        assert!(context.store.read().await.is_empty(), "no key was imported");
        assert!(
            ValidatorDefinitions::open(dir.path())
                .expect("opens")
                .0
                .is_empty(),
            "no entry was written"
        );
        assert!(protection.lock().expect("not poisoned").is_empty());
        assert_eq!(store.read().await.len(), 3, "no key was taken out");
        assert_eq!(
            ValidatorDefinitions::open(held_dir.path())
                .expect("opens")
                .0
                .len(),
            3,
            "no entry came off the file"
        );
    }

    /// The Keymanager API types `slashing_protection` a string. A request
    /// with keystores whose member is present but not one, `null` included,
    /// is a `400` that imports nothing and writes no history, rather than an
    /// import without history.
    #[tokio::test]
    async fn an_import_whose_history_is_not_a_string_is_refused_whole() {
        for history in [
            serde_json::Value::Null,
            serde_json::json!(123),
            serde_json::json!(true),
            serde_json::json!({}),
            serde_json::json!([]),
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            let (context, protection) = context_with_record(dir.path());
            let request = serde_json::json!({
                "keystores": [keystore_json()],
                "passwords": [PASSWORD],
                "slashing_protection": history,
            });

            let (status, body) = send(
                router(context.clone(), TOKEN.to_string()),
                authed("POST", "/eth/v1/keystores", request),
            )
            .await;

            assert_eq!(status, StatusCode::BAD_REQUEST, "{history}: got {body}");
            let message = body["message"].as_str().unwrap_or_default();
            assert!(
                message.contains("slashing_protection"),
                "{history}: got {body}"
            );
            assert!(context.store.read().await.is_empty(), "{history}");
            assert!(
                ValidatorDefinitions::open(dir.path())
                    .expect("opens")
                    .0
                    .is_empty(),
                "{history}"
            );
            assert!(
                protection.lock().expect("not poisoned").is_empty(),
                "{history}"
            );
        }
    }

    /// No keystores and no passwords import nothing: a `200` with no
    /// statuses that writes nothing, whatever `slashing_protection` holds,
    /// whether left out, not a string, not an interchange, or a history that
    /// would otherwise be written.
    #[tokio::test]
    async fn an_import_of_no_keystores_changes_nothing_whatever_its_history() {
        let histories = [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!(123)),
            Some(serde_json::json!("not an interchange")),
            Some(serde_json::json!("{}")),
            Some(serde_json::json!(history(ZERO_ROOT, 100, 5, 10))),
        ];
        for history in histories {
            let dir = tempfile::tempdir().expect("temp dir");
            let (context, protection) = context_with_record(dir.path());
            let mut request = serde_json::json!({ "keystores": [], "passwords": [] });
            if let Some(history) = &history {
                request["slashing_protection"] = history.clone();
            }

            let (status, body) = send(
                router(context.clone(), TOKEN.to_string()),
                authed("POST", "/eth/v1/keystores", request),
            )
            .await;

            assert_eq!(status, StatusCode::OK, "{history:?}: got {body}");
            assert_eq!(body, serde_json::json!({ "data": [] }), "{history:?}");
            assert!(context.store.read().await.is_empty(), "{history:?}");
            assert!(
                ValidatorDefinitions::open(dir.path())
                    .expect("opens")
                    .0
                    .is_empty(),
                "{history:?}"
            );
            assert!(
                protection.lock().expect("not poisoned").is_empty(),
                "{history:?}"
            );
        }
    }

    /// `slashing_protection` is told apart from a string by its JSON text
    /// alone: a number too large for a float and a string whose escape is no
    /// character are valid JSON that is not a string of text, so they decide
    /// nothing for a request of no keystores and refuse one that has any, as
    /// `null` does.
    #[tokio::test]
    async fn a_history_that_json_allows_and_no_value_holds_is_not_a_string() {
        for history in ["1e400", "-1E+9999", r#""\ud800""#] {
            let dir = tempfile::tempdir().expect("temp dir");
            let (context, protection) = context_with_record(dir.path());
            let app = router(context.clone(), TOKEN.to_string());
            let with = |keystores: serde_json::Value, passwords: serde_json::Value| {
                format!(
                    r#"{{"keystores": {keystores}, "passwords": {passwords}, "slashing_protection": {history}}}"#
                )
            };

            let empty = with(serde_json::json!([]), serde_json::json!([]));
            let (status, body) =
                send(app.clone(), authed_text("POST", "/eth/v1/keystores", empty)).await;
            assert_eq!(status, StatusCode::OK, "{history}: got {body}");
            assert_eq!(body, serde_json::json!({ "data": [] }), "{history}");

            let one = with(
                serde_json::json!([keystore_json()]),
                serde_json::json!([PASSWORD]),
            );
            let (status, body) = send(app, authed_text("POST", "/eth/v1/keystores", one)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{history}: got {body}");
            assert_eq!(
                body["message"],
                "slashing_protection must be a string holding an EIP-3076 interchange",
                "{history}"
            );
            assert!(context.store.read().await.is_empty(), "{history}");
            assert!(
                ValidatorDefinitions::open(dir.path())
                    .expect("opens")
                    .0
                    .is_empty(),
                "{history}"
            );
            assert!(
                protection.lock().expect("not poisoned").is_empty(),
                "{history}"
            );
        }
    }

    /// An import whose history does not have the JSON shape EIP-3076 gives an
    /// interchange is a `400` that leaves the keys held, the definitions file
    /// and the slashing-protection record byte for byte as they were: an array
    /// where an object belongs, at each level and past the first element, an
    /// integer that is not a string of decimal digits, a chain root or an
    /// entry's pubkey that is not exactly its `0x` and hex digits, and a
    /// `signing_root` that is there and not a root. The same request with a
    /// well-formed history is imported, so nothing else in it is at fault.
    #[tokio::test]
    async fn an_import_whose_history_has_the_wrong_shape_is_refused_whole() {
        use serde_json::json;

        let dir = tempfile::tempdir().expect("temp dir");
        let (mut context, protection) = context_with_record(dir.path());
        let (store, held) = three_held_keys(dir.path());
        context.store = store.clone();
        let record = {
            let mut protection = protection.lock().expect("not poisoned");
            protection
                .import(&history_for(&held[0], ZERO_ROOT, 100, 5, 10))
                .expect("imports");
            protection.path().expect("persisted").to_path_buf()
        };
        let definitions = dir.path().join(crate::keys::definitions::DEFINITIONS_FILE);
        let read = |path: &std::path::Path| std::fs::read(path).expect("reads");
        // The record is in WAL mode: a write lands in the `-wal` beside it.
        let wal = dir.path().join(format!(
            "{}-wal",
            record.file_name().expect("a file").to_string_lossy()
        ));
        let on_disk = || (read(&record), read(&wal));
        let before = (read(&definitions), on_disk());
        let app = router(context, TOKEN.to_string());
        let import = |history: serde_json::Value| {
            authed(
                "POST",
                "/eth/v1/keystores",
                json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                    "slashing_protection": history.to_string(),
                }),
            )
        };

        let root = format!("0x{}", "aB".repeat(32));
        let metadata =
            json!({ "interchange_format_version": "5", "genesis_validators_root": ZERO_ROOT });
        let block = json!({ "slot": "200", "signing_root": root });
        let vote = json!({ "source_epoch": "15", "target_epoch": "20", "signing_root": root });
        let entry = |blocks: serde_json::Value, votes: serde_json::Value| json!({ "pubkey": held[0], "signed_blocks": blocks, "signed_attestations": votes });
        let file = |data: serde_json::Value| json!({ "metadata": metadata, "data": data });
        let of_blocks = |blocks| file(json!([entry(blocks, json!([]))]));
        let of_votes = |votes| file(json!([entry(json!([]), votes)]));
        let whole = entry(json!([block]), json!([vote]));

        let mut malformed = vec![
            json!([metadata, [whole]]),
            json!({ "metadata": ["5", ZERO_ROOT], "data": [whole] }),
            file(json!([[held[0], [block], [vote]]])),
            file(json!([whole, [held[1], [], []]])),
            of_blocks(json!([["200"]])),
            of_blocks(json!([["200", root]])),
            of_blocks(json!([block, ["200"]])),
            of_votes(json!([["15", "20"]])),
            of_votes(json!([vote, ["15", "20", root]])),
        ];
        for integer in [
            json!(200),
            json!(""),
            json!("+200"),
            json!(" 200"),
            json!("0200"),
            json!("0xc8"),
            json!("2e2"),
            json!(null),
        ] {
            malformed.extend([
                of_blocks(json!([{ "slot": integer }])),
                of_votes(json!([{ "source_epoch": integer, "target_epoch": "300" }])),
                of_votes(json!([{ "source_epoch": "15", "target_epoch": integer }])),
            ]);
        }
        let digits = &root[2..];
        for signing_root in [
            json!(null),
            json!(5),
            json!([root]),
            json!(""),
            json!("0x"),
            json!(digits),
            json!(format!("0X{digits}")),
            json!(&root[..65]),
            json!(format!("{root}00")),
            json!(format!("0x{}zz", &digits[2..])),
        ] {
            malformed.extend([
                of_blocks(json!([{ "slot": "200", "signing_root": signing_root }])),
                of_votes(json!([{
                    "source_epoch": "15", "target_epoch": "20", "signing_root": signing_root
                }])),
            ]);
        }

        // Exactly `0x` and the value's digits: the record's own reader would
        // trim the blanks and do without the prefix.
        let loose = |value: &str| {
            let digits = &value[2..];
            [
                json!(null),
                json!([value]),
                json!(""),
                json!("0x"),
                json!(digits),
                json!(format!("0X{digits}")),
                json!(format!(" {value}")),
                json!(format!("{value} ")),
                json!(format!("\t{value}\n")),
                json!(format!(" {digits}")),
                json!(&value[..value.len() - 1]),
                json!(format!("{value}00")),
                json!(format!("{}zz", &value[..value.len() - 2])),
            ]
        };
        for chain in loose(ZERO_ROOT) {
            malformed.push(json!({
                "metadata": { "interchange_format_version": "5", "genesis_validators_root": chain },
                "data": [whole],
            }));
        }
        for pubkey in loose(&held[0]) {
            let mut entry = whole.clone();
            entry["pubkey"] = pubkey;
            malformed.extend([file(json!([entry])), file(json!([whole, entry]))]);
        }

        for history in malformed {
            let (status, body) = send(app.clone(), import(history.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{history}: got {body}");
            let message = body["message"].as_str().unwrap_or_default();
            assert!(
                message.starts_with("slashing_protection could not be read"),
                "{history}: got {body}"
            );
            assert_eq!(store.read().await.len(), 3, "{history}");
            assert_eq!((read(&definitions), on_disk()), before, "{history}");
        }

        let (status, body) = send(app, import(file(json!([whole])))).await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        assert_ne!(on_disk(), before.1, "the history was written");
    }

    /// EIP-3076 says which members an interchange has, not that it has no
    /// other: one its writer extended at every level is imported for the
    /// members the EIP defines, whatever the rest hold. A chain root and a
    /// pubkey may spell their hex in upper case, and any string be written
    /// with escapes. The record on disk holds none of the extensions, and is
    /// still read by a reader that refuses a member it does not know.
    #[tokio::test]
    async fn a_history_with_members_the_eip_does_not_define_is_imported_without_them() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let root = format!("0x{}", "aB".repeat(32));
        let pubkey = format!("0x{}", KEYSTORE_PUBKEY[2..].to_ascii_uppercase());
        let history = format!(
            r#"{{
                "extension_a": {{ "nested": [1e400, null, {{ "deep": [] }}] }},
                "metadata": {{
                    "interchange_format_version": "\u0035",
                    "genesis_validators_root": "\u0030x{zeros}",
                    "extension_b": "0.1.0"
                }},
                "data": [{{
                    "pubkey": "{pubkey}",
                    "extension_c": null,
                    "signed_blocks": [
                        {{ "slot": "99" }},
                        {{ "slot": "10\u0030", "signing_root": "{root}", "extension_d": [] }}
                    ],
                    "signed_attestations": [{{
                        "extension_e": {{}},
                        "source_epoch": "5",
                        "target_epoch": "10",
                        "signing_root": "{root}"
                    }}]
                }}],
                "extension_a": "again"
            }}"#,
            zeros = &ZERO_ROOT[2..],
        );

        let (status, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                    "slashing_protection": history,
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let pubkey = parse_pubkey(KEYSTORE_PUBKEY).expect("pubkey");
        let protection = protection.lock().expect("not poisoned");
        assert_eq!(protection.len(), 1);
        assert!(protection.check_block(&pubkey, 100).is_err());
        assert!(protection.check_block(&pubkey, 101).is_ok());
        let written: serde_json::Value =
            serde_json::from_str(&protection.export(&[pubkey]).expect("exports"))
                .expect("valid JSON");
        let expected: serde_json::Value =
            serde_json::from_str(&self::history(ZERO_ROOT, 100, 5, 10)).expect("valid JSON");
        assert_eq!(written, expected);

        let read_record = crate::slashing_protection::file::read_top_level;
        let extended = dir.path().join("extended.json");
        std::fs::write(&extended, &history).expect("writes");
        let refusal = read_record(&extended).expect_err("a record with members it never writes");
        assert!(refusal.to_string().contains("unknown field"), "{refusal}");
    }

    /// An object carrying members the request does not define is read for
    /// the ones it does, on both routes. A `Pubkey` may spell its hex digits
    /// in upper case.
    #[tokio::test]
    async fn members_the_request_does_not_define_are_ignored() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );

        let (status, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                    "comment": { "nested": [1, null, "x"] },
                    "extra": null,
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let upper_case = format!("0x{}", KEYSTORE_PUBKEY[2..].to_ascii_uppercase());
        let (status, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [upper_case], "reason": "rotation" }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        assert!(store.read().await.is_empty());
    }

    /// An import body of the wrong shape is refused without quoting it back:
    /// the decoder's own message would carry the value it refused, which
    /// here is a password.
    #[tokio::test]
    async fn an_import_of_the_wrong_shape_is_refused_without_quoting_its_passwords() {
        const SECRET: &str = "correct-horse-battery-staple";
        for request in [
            serde_json::json!({ "keystores": [keystore_json()], "passwords": SECRET }),
            serde_json::json!({ "keystores": SECRET, "passwords": [SECRET] }),
            serde_json::json!({ "keystores": [keystore_json()], "passwords": [SECRET, 7] }),
        ] {
            let (status, body) =
                send(app(), authed("POST", "/eth/v1/keystores", request.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{request}: got {body}");
            let message = body["message"].as_str().expect("a message");
            assert!(!message.contains(SECRET), "password quoted back: {message}");
        }
    }

    /// An imported key is registered in the slashing-protection record before
    /// it is loaded, so the next start finds a record for it instead of
    /// refusing it.
    #[tokio::test]
    async fn an_imported_key_is_registered_for_slashing_protection() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = ethlambda_types::beacon::primitives::Root::ZERO;
        let protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        let mut context =
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        context.protection = crate::slashing_protection::SharedProtection::new(protection);
        let protection = context.protection.clone();

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        assert_eq!(protection.lock().expect("not poisoned").len(), 1);

        // The next start: same directory, the imported key loaded, no
        // --init-slashing-protection. It must open, because the key is
        // registered.
        drop(protection);
        let keys = ValidatorStore::load(dir.path()).expect("loads").pubkeys();
        crate::slashing_protection::SlashingProtection::open(dir.path(), root, &keys, false)
            .expect("the imported key has a record");
    }

    /// A key whose registration fails is taken off disk again, so the failed
    /// write costs this request only and the next start loads nothing it
    /// would refuse.
    #[tokio::test]
    async fn a_failed_registration_rolls_the_import_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = ethlambda_types::beacon::primitives::Root::ZERO;
        let mut protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        // A record SQLite refuses to write makes the registration fail.
        protection.refuse_writes();
        let mut context =
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        context.protection = crate::slashing_protection::SharedProtection::new(protection);
        let store = context.store.clone();

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert!(
            body["data"][0]["message"]
                .as_str()
                .unwrap_or_default()
                .starts_with("not imported"),
            "got {body}"
        );
        assert!(store.read().await.pubkeys().is_empty(), "not loaded");
        assert!(
            ValidatorStore::load(dir.path())
                .expect("loads")
                .pubkeys()
                .is_empty(),
            "the next start finds no key to refuse"
        );
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .expect("lists")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| {
                !name.starts_with("slashing_protection")
                    && name != crate::keys::definitions::DEFINITIONS_FILE
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "keystore and password removed: {leftovers:?}"
        );
    }

    /// A failed registration puts back the definitions entry the request
    /// replaced: a disabled entry, which was never loaded and has no record,
    /// stays disabled rather than enabled on disk, which would refuse the
    /// whole client at the next start.
    #[tokio::test]
    async fn a_failed_registration_restores_a_replaced_definitions_entry() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = ethlambda_types::beacon::primitives::Root::ZERO;
        let mut protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        // A record SQLite refuses to write makes the registration fail.
        protection.refuse_writes();
        let keystore: serde_json::Value =
            serde_json::from_str(&keystore_json()).expect("the vector is json");
        let previous = ValidatorDefinition {
            enabled: false,
            voting_public_key: format!("0x{}", keystore["pubkey"].as_str().expect("pubkey")),
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: dir.path().join("old.json"),
                voting_keystore_password_path: dir.path().join("old"),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        };
        ValidatorDefinitions(vec![previous.clone()])
            .save(dir.path())
            .expect("saves");
        let mut context =
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        context.protection = crate::slashing_protection::SharedProtection::new(protection);

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        // Not "keystore rewritten": the undo put the files back too, so the
        // message must not send the operator looking for a new keystore.
        let message = body["data"][0]["message"].as_str().unwrap_or_default();
        assert!(message.starts_with("not imported"), "got {body}");
        assert!(
            message.ends_with("its keystore and definitions entry are back as they were"),
            "got {body}"
        );
        let definitions = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(definitions.0, vec![previous], "the disabled entry is back");
        let json_files: Vec<String> = std::fs::read_dir(dir.path())
            .expect("lists")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().is_file())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".json"))
            // The slashing-protection marker, written at open.
            .filter(|name| name != crate::slashing_protection::file::MARKER_NAME)
            .collect();
        assert!(
            json_files.is_empty(),
            "the keystore this request wrote goes back to what was there, nothing: {json_files:?}"
        );
    }

    /// A failed registration puts the keystore and password files a re-import
    /// overwrote back as they were, as a pair, so the restored entry never
    /// points at a keystore encrypted under a password that is gone.
    #[tokio::test]
    async fn a_failed_registration_restores_the_overwritten_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = ethlambda_types::beacon::primitives::Root::ZERO;
        let mut protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        // A record SQLite refuses to write makes the registration fail.
        protection.refuse_writes();
        let keystore: serde_json::Value =
            serde_json::from_str(&keystore_json()).expect("the vector is json");
        let pubkey = parse_pubkey(keystore["pubkey"].as_str().expect("pubkey")).expect("parses");
        let base = encode_hex(&pubkey.0);
        let keystore_path = dir.path().join(format!("{base}.json"));
        let password_path = dir.path().join(&base);
        std::fs::write(&keystore_path, b"old keystore").expect("writes");
        std::fs::write(&password_path, b"old password").expect("writes");
        let previous = ValidatorDefinition {
            enabled: true,
            voting_public_key: base.clone(),
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: keystore_path.clone(),
                voting_keystore_password_path: password_path.clone(),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        };
        ValidatorDefinitions(vec![previous.clone()])
            .save(dir.path())
            .expect("saves");
        let mut context =
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        context.protection = crate::slashing_protection::SharedProtection::new(protection);

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert_eq!(
            std::fs::read(&keystore_path).expect("still there"),
            b"old keystore"
        );
        assert_eq!(
            std::fs::read(&password_path).expect("still there"),
            b"old password"
        );
        let definitions = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(definitions.0, vec![previous]);
    }

    /// A re-import whose password write fails puts the keystore it had already
    /// replaced back, so the previous entry never points at a keystore
    /// encrypted under a password that was never written.
    #[tokio::test]
    async fn a_failed_password_write_puts_the_replaced_keystore_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let keystore: serde_json::Value =
            serde_json::from_str(&keystore_json()).expect("the vector is json");
        let pubkey = parse_pubkey(keystore["pubkey"].as_str().expect("pubkey")).expect("parses");
        let base = encode_hex(&pubkey.0);
        let keystore_path = dir.path().join(format!("{base}.json"));
        let password_path = dir.path().join(&base);
        std::fs::write(&keystore_path, b"old keystore").expect("writes");
        // A directory at the password's path makes its write fail, after the
        // keystore's succeeded.
        std::fs::create_dir(&password_path).expect("a directory in its place");
        let previous = ValidatorDefinition {
            enabled: true,
            voting_public_key: base.clone(),
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: keystore_path.clone(),
                voting_keystore_password_path: dir.path().join("old"),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        };
        ValidatorDefinitions(vec![previous.clone()])
            .save(dir.path())
            .expect("saves");
        let context = context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert_eq!(
            std::fs::read(&keystore_path).expect("still there"),
            b"old keystore"
        );
        let definitions = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(definitions.0, vec![previous]);
    }

    /// The entry an import writes for `pubkey` in `dir`.
    fn imported_entry(dir: &std::path::Path, pubkey: &BlsPubkey) -> ValidatorDefinition {
        let base = encode_hex(&pubkey.0);
        ValidatorDefinition {
            enabled: true,
            voting_public_key: base.clone(),
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: dir.join(format!("{base}.json")),
                voting_keystore_password_path: dir.join(base),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        }
    }

    /// The keystore and password paths of a local entry, such as one
    /// [`imported_entry`] builds.
    fn local_paths(entry: &ValidatorDefinition) -> (&std::path::Path, &std::path::Path) {
        match &entry.signing {
            SigningDefinition::LocalKeystore {
                voting_keystore_path,
                voting_keystore_password_path,
            } => (voting_keystore_path, voting_keystore_password_path),
            SigningDefinition::Web3Signer { .. } => panic!("not a local entry: {entry:?}"),
        }
    }

    /// A non-empty directory at `path`: neither a file to remove nor a place
    /// a rename can land, whoever runs the test.
    fn obstruct(path: &std::path::Path) {
        std::fs::create_dir(path).expect("a directory in its place");
        std::fs::write(path.join("inside"), b"x").expect("writes");
    }

    /// The undo's two steps leave different things on disk, and it says which
    /// one failed. Here the definitions are saved and one key's keystore
    /// cannot be removed: both entries are undone, that key is named, and the
    /// other key's files still go, since one failure does not stop the rest.
    #[test]
    fn an_undo_names_the_keys_whose_files_it_could_not_put_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let context = context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        let (stuck, fine) = (BlsPubkey([1; 48]), BlsPubkey([2; 48]));
        let stuck_entry = imported_entry(dir.path(), &stuck);
        let fine_entry = imported_entry(dir.path(), &fine);
        let (stuck_keystore, stuck_password) = local_paths(&stuck_entry);
        let (fine_keystore, fine_password) = local_paths(&fine_entry);
        obstruct(stuck_keystore);
        std::fs::write(stuck_password, b"password").expect("writes");
        std::fs::write(fine_keystore, b"keystore").expect("writes");
        std::fs::write(fine_password, b"password").expect("writes");
        let mut definitions = ValidatorDefinitions(vec![stuck_entry.clone(), fine_entry.clone()]);
        definitions.save(dir.path()).expect("saves");

        // Neither key had files before. Undone newest first, so `stuck`
        // fails before `fine` is reached.
        let nothing = Overwritten {
            keystore: None,
            password: None,
        };
        let files = [(fine, &nothing), (stuck, &nothing)];
        let failure = undo_import(&context, &mut definitions, &[stuck, fine], &[], &files)
            .expect_err("one keystore cannot be removed");

        let UndoFailure::Files(left) = &failure else {
            panic!("the definitions were saved, got {failure:?}");
        };
        assert_eq!(
            left.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
            vec![stuck]
        );
        assert!(
            ValidatorDefinitions::open(dir.path())
                .expect("opens")
                .0
                .is_empty(),
            "both entries are undone, so the next start loads neither key"
        );
        assert!(
            !fine_keystore.exists() && !fine_password.exists(),
            "the other key's files still go"
        );
        assert!(
            stuck_password.exists(),
            "a keystore that stays keeps the password it was encrypted under"
        );

        let rolled_back = Err(failure);
        assert!(matches!(
            Undone::of(&rolled_back, &stuck),
            Undone::EntryOnly(_)
        ));
        assert!(matches!(Undone::of(&rolled_back, &fine), Undone::Fully));
    }

    /// The other step: the definitions file cannot be saved, so nothing is
    /// undone, the files the entry names are left where they are, and every
    /// key of the request is reported that way.
    #[test]
    fn an_undo_that_cannot_save_the_definitions_undoes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let context = context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        let key = BlsPubkey([1; 48]);
        let entry = imported_entry(dir.path(), &key);
        let (keystore, password) = local_paths(&entry);
        std::fs::write(keystore, b"keystore").expect("writes");
        std::fs::write(password, b"password").expect("writes");
        let mut definitions = ValidatorDefinitions(vec![entry.clone()]);
        obstruct(&dir.path().join(crate::keys::definitions::DEFINITIONS_FILE));

        let nothing = Overwritten {
            keystore: None,
            password: None,
        };
        let failure = undo_import(&context, &mut definitions, &[key], &[], &[(key, &nothing)])
            .expect_err("the definitions cannot be saved");

        assert!(
            matches!(failure, UndoFailure::Definitions(_)),
            "got {failure:?}"
        );
        assert!(
            keystore.exists() && password.exists(),
            "the files a still-listed entry names are not removed from under it"
        );
        assert!(matches!(Undone::of(&Err(failure), &key), Undone::NotAtAll));
    }

    /// Each way the undo can end gets a status that says what is on disk for
    /// the key, and why the files stayed when they did.
    #[test]
    fn the_status_of_an_unregistered_key_says_what_is_on_disk() {
        let err = Error::SlashingProtectionUnusable {
            reason: "the record's reason".to_string(),
        };
        let undo = Error::Keystore {
            path: "a path".to_string(),
            reason: "the undo's reason".to_string(),
        };
        let message = |listed_before, undone| {
            let status = unregistered_status(listed_before, undone, &err);
            assert_eq!(status.status, "error");
            let message = status.message.expect("an error says why");
            assert!(message.contains("the record's reason"), "{message}");
            message
        };

        let added = message(false, Undone::Fully);
        assert!(added.starts_with("not imported"), "{added}");
        let replaced = message(true, Undone::Fully);
        assert!(
            replaced.ends_with("its keystore and definitions entry are back as they were"),
            "{replaced}"
        );

        let added = message(false, Undone::NotAtAll);
        assert!(added.starts_with("saved, but not loaded"), "{added}");
        assert!(added.contains("will not start again"), "{added}");
        let replaced = message(true, Undone::NotAtAll);
        assert!(replaced.starts_with("keystore rewritten"), "{replaced}");
        assert!(replaced.contains("could not be undone"), "{replaced}");

        let added = message(false, Undone::EntryOnly(&undo));
        assert!(added.starts_with("not imported"), "{added}");
        assert!(
            added.contains("its definitions entry is removed"),
            "{added}"
        );
        assert!(added.contains("left behind"), "{added}");
        assert!(added.contains("the undo's reason"), "{added}");
        let replaced = message(true, Undone::EntryOnly(&undo));
        assert!(replaced.starts_with("not imported"), "{replaced}");
        assert!(
            replaced.contains("its definitions entry is back as it was"),
            "{replaced}"
        );
        assert!(replaced.contains("could not be put back"), "{replaced}");
        assert!(replaced.contains("the undo's reason"), "{replaced}");
    }

    /// A request whose history does not parse as an interchange is a `400`,
    /// importing nothing: `{}` has neither metadata nor data. History
    /// that does parse is imported with its keys (see
    /// `an_import_brings_its_slashing_protection_history`).
    #[tokio::test]
    async fn an_import_whose_history_does_not_parse_is_refused_whole() {
        let dir = tempfile::tempdir().expect("temp dir");
        let context = context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        let store = context.store.clone();

        let (status, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                    "slashing_protection": "{}",
                }),
            ),
        )
        .await;
        // A `400` for the whole request, as the specification answers a
        // history it fails to read, refused for the history's shape: not for
        // the keystore, and not for some later step.
        assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
        let message = body["message"].as_str().unwrap_or_default();
        assert!(
            message.starts_with("slashing_protection could not be read")
                && message.contains("malformed"),
            "got {body}"
        );
        assert!(store.read().await.pubkeys().is_empty());
        assert!(
            ValidatorDefinitions::open(dir.path())
                .expect("opens")
                .0
                .is_empty()
        );
    }

    /// The same keystore twice in one request, with the registration failing:
    /// the second copy writes nothing and answers the first copy's `error`,
    /// not `duplicate`, since the undo of the first leaves the key held
    /// nowhere, and that undo still ends with what was there before the
    /// request.
    #[tokio::test]
    async fn a_failed_registration_restores_the_state_before_a_duplicated_import() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = ethlambda_types::beacon::primitives::Root::ZERO;
        let mut protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        // A record SQLite refuses to write makes the registration fail.
        protection.refuse_writes();
        let mut context =
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        context.protection = crate::slashing_protection::SharedProtection::new(protection);
        let store = context.store.clone();

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json(), keystore_json()],
                    "passwords": [PASSWORD, PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert_eq!(body["data"][1]["status"], "error", "got {body}");
        let first = body["data"][0]["message"].as_str().expect("a message");
        assert!(first.starts_with("not imported"), "got {body}");
        assert_eq!(
            body["data"][1]["message"].as_str(),
            Some(first),
            "the repeat carries the first copy's reason: {body}"
        );
        assert!(store.read().await.pubkeys().is_empty(), "not loaded");
        assert!(
            ValidatorDefinitions::open(dir.path())
                .expect("opens")
                .0
                .is_empty()
        );
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .expect("lists")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().is_file())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| {
                !name.starts_with("slashing_protection")
                    && name != crate::keys::definitions::DEFINITIONS_FILE
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "nothing was there before: {leftovers:?}"
        );
    }

    /// A key this process held before the request is `duplicate` even when
    /// the registration of another key in the same request fails: the undo
    /// takes back what the request saved, and the held key was never part of
    /// it, so it stays loaded and is still already known.
    #[tokio::test]
    async fn a_held_key_stays_a_duplicate_when_another_keys_registration_fails() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = ethlambda_types::beacon::primitives::Root::ZERO;
        let mut protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        // A record SQLite refuses to write makes the registration fail.
        protection.refuse_writes();
        let secret = |seed: u8| {
            let mut bytes = [0u8; 32];
            bytes[31] = seed;
            bytes
        };
        let (held, new) = (secret(31), secret(32));
        let mut loaded = ValidatorStore::new();
        let held_pubkey = loaded.insert_secret("test", &held).expect("loads");
        let mut context = context_with_dirs(Arc::new(RwLock::new(loaded)), dir.path());
        context.protection = crate::slashing_protection::SharedProtection::new(protection);
        let store = context.store.clone();

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [
                        build_test_keystore_json(&held, "pw"),
                        build_test_keystore_json(&new, "pw"),
                    ],
                    "passwords": ["pw", "pw"],
                }),
            ),
        )
        .await;

        assert_eq!(body["data"][0]["status"], "duplicate", "got {body}");
        assert_eq!(body["data"][1]["status"], "error", "got {body}");
        assert!(
            body["data"][1]["message"]
                .as_str()
                .unwrap_or_default()
                .starts_with("not imported"),
            "got {body}"
        );
        assert_eq!(store.read().await.pubkeys(), vec![held_pubkey]);
        assert!(
            ValidatorDefinitions::open(dir.path())
                .expect("opens")
                .0
                .is_empty(),
            "the new key's entry is undone"
        );
    }

    /// The reason the client stops gracefully. An import has saved its key
    /// and is waiting to register it when a bug poisons the record: the
    /// client stops, which used to drop the runtime with the request parked
    /// there, leaving a key saved and enabled with no record, refused at
    /// every start after. Told to stop instead, the server lets the import
    /// meet the poisoned record, take its key off disk again and answer.
    #[tokio::test]
    async fn an_import_in_flight_when_the_record_is_poisoned_is_undone_before_the_client_stops() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("binds");
        let address = listener.local_addr().expect("bound");
        let shutdown = tokio_util::sync::CancellationToken::new();
        let server = tokio::spawn({
            let router = router(context, TOKEN.to_string());
            let shutdown = shutdown.clone();
            async move {
                crate::http_api::serve(listener, router, shutdown)
                    .await
                    .expect("serves");
            }
        });

        // Another access holds the record, so the import's registration
        // waits for it, and will panic with it held: the bug.
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (locked, is_locked) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn({
            let protection = protection.clone();
            move || {
                let _guard = protection.lock().expect("not poisoned yet");
                locked.send(()).expect("the test is waiting");
                held.recv().expect("released");
                panic!("a bug while holding the record");
            }
        });
        is_locked.recv().expect("the record is held");

        let request = tokio::spawn(async move {
            reqwest::Client::new()
                .post(format!("http://{address}/eth/v1/keystores"))
                .bearer_auth(TOKEN)
                .json(&serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }))
                .send()
                .await
                .expect("the request in flight is answered")
                .json::<serde_json::Value>()
                .await
                .expect("with a body")
        });

        // The import has saved its key once the definitions file lists it.
        let saved = async {
            loop {
                let listed = ValidatorDefinitions::open(dir.path())
                    .map(|definitions| !definitions.0.is_empty())
                    .unwrap_or(false);
                if listed {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(60), saved)
            .await
            .expect("the import saves its key");
        release.send(()).expect("the holder is waiting");
        holder.join().expect_err("the holder panics");

        // What `run` does from here: stop on the record, the keymanager last.
        let tasks = tokio_util::task::TaskTracker::new();
        let stopping = crate::run_until_stopped(
            std::future::pending(),
            &protection,
            std::future::pending(),
            shutdown,
            Some(server),
            &tasks,
        );
        let stopped = tokio::time::timeout(std::time::Duration::from_secs(60), stopping)
            .await
            .expect("the client stops");
        assert!(
            matches!(stopped, Err(Error::SlashingProtectionUnusable { .. })),
            "got {stopped:?}"
        );

        // Checked before the answer is read: by the time the client is
        // reported stopped, which is when the runtime goes, the import has
        // already been undone.
        assert!(
            ValidatorStore::load(dir.path())
                .expect("loads")
                .pubkeys()
                .is_empty(),
            "the next start finds no key to refuse"
        );
        assert!(
            !dir.path().join(format!("{KEYSTORE_PUBKEY}.json")).exists(),
            "the keystore is off disk again"
        );

        let body = request.await.expect("the request task ends");
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert!(
            body["data"][0]["message"]
                .as_str()
                .unwrap_or_default()
                .starts_with("not imported"),
            "got {body}"
        );
    }

    /// A key that fails to persist must leave no slashing-protection record
    /// behind: a record would later let the same keystore, copied in by hand,
    /// past the startup check as if it had been registered on purpose.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_import_leaves_no_slashing_protection_record() {
        let dir = tempfile::tempdir().expect("temp dir");
        // A symlink at the keystore's path makes `persist_import` refuse.
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "untouched").expect("writes target");
        let pubkey = "0x9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";
        std::os::unix::fs::symlink(&target, dir.path().join(format!("{pubkey}.json")))
            .expect("symlinks");

        let root = ethlambda_types::beacon::primitives::Root::ZERO;
        let protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        let mut context =
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        context.protection = crate::slashing_protection::SharedProtection::new(protection);
        let protection = context.protection.clone();

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({ "keystores": [keystore_json()], "passwords": [PASSWORD] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert!(
            protection.lock().expect("not poisoned").is_empty(),
            "the failed key must not have been registered"
        );
    }

    const KEYSTORE_PUBKEY: &str = "0x9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";

    /// A context over `dir` whose slashing protection is a real record there,
    /// for the chain `0x00..00`, and the handle to inspect it with.
    fn context_with_record(
        dir: &std::path::Path,
    ) -> (
        KeymanagerContext,
        crate::slashing_protection::SharedProtection,
    ) {
        let protection = crate::slashing_protection::SlashingProtection::open(
            dir,
            ethlambda_types::beacon::primitives::Root::ZERO,
            &[],
            false,
        )
        .expect("opens with no keys");
        let mut context = context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir);
        context.protection = crate::slashing_protection::SharedProtection::new(protection);
        let protection = context.protection.clone();
        (context, protection)
    }

    /// A minimal interchange for `KEYSTORE_PUBKEY` on the chain `root`.
    fn history(root: &str, slot: u64, source: u64, target: u64) -> String {
        history_for(KEYSTORE_PUBKEY, root, slot, source, target)
    }

    fn history_for(pubkey: &str, root: &str, slot: u64, source: u64, target: u64) -> String {
        serde_json::json!({
            "metadata": { "interchange_format_version": "5", "genesis_validators_root": root },
            "data": [{
                "pubkey": pubkey,
                "signed_blocks": [{ "slot": slot.to_string() }],
                "signed_attestations": [{
                    "source_epoch": source.to_string(),
                    "target_epoch": target.to_string()
                }]
            }]
        })
        .to_string()
    }

    const ZERO_ROOT: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

    /// History that arrives with a key is in force before the key can sign.
    #[tokio::test]
    async fn an_import_brings_its_slashing_protection_history() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                    "slashing_protection": history(ZERO_ROOT, 100, 5, 10),
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let pubkey = parse_pubkey(KEYSTORE_PUBKEY).expect("pubkey");
        let protection = protection.lock().expect("not poisoned");
        assert!(
            protection.check_block(&pubkey, 100).is_err(),
            "slot 100 was signed elsewhere"
        );
        assert!(protection.check_block(&pubkey, 101).is_ok());
    }

    /// History for another chain is refused, and with it every key in the
    /// request: none may start signing without the history it came with.
    #[tokio::test]
    async fn an_import_whose_history_is_for_another_chain_imports_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, _) = context_with_record(dir.path());
        let store = context.store.clone();
        let other_chain = "0x0000000000000000000000000000000000000000000000000000000000000001";

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                    "slashing_protection": history(other_chain, 100, 5, 10),
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert!(store.read().await.is_empty(), "the key must not be loaded");
    }

    /// A history naming a leanXMSS key, as EIP-8559 or in its request form,
    /// is a `400` that imports nothing: its leaves move with the client
    /// stopped.
    #[tokio::test]
    async fn an_import_whose_history_names_a_leanxmss_key_is_refused() {
        let leanxmss = XmssPubkey([0x5c; 40]);
        let version_6 = serde_json::json!({
            "metadata": { "interchange_format_version": "6", "genesis_validators_root": ZERO_ROOT },
            "data": [{
                "pubkey": format!("0x{}", hex::encode(leanxmss.0)),
                "used_leaf_ranges": [{ "first": "0", "last": "9" }],
                "signed_blocks": [],
                "signed_attestations": [],
            }],
        })
        .to_string();
        let request_form = format!("0x{}", hex::encode(leanxmss.to_request_key().0));
        let version_5 = history_for(&request_form, ZERO_ROOT, 100, 5, 10);
        for history in [version_6, version_5] {
            let dir = tempfile::tempdir().expect("temp dir");
            let (context, protection) = context_with_record(dir.path());
            let store = context.store.clone();
            let (status, body) = send(
                router(context, TOKEN.to_string()),
                authed(
                    "POST",
                    "/eth/v1/keystores",
                    serde_json::json!({
                        "keystores": [keystore_json()],
                        "passwords": [PASSWORD],
                        "slashing_protection": history,
                    }),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
            let message = body["message"].as_str().unwrap_or_default();
            assert!(message.contains("leanXMSS"), "got {body}");
            assert!(store.read().await.pubkeys().is_empty());
            let record = protection.lock().expect("record");
            assert!(!record.contains(&leanxmss.to_request_key()));
            assert!(!record.contains(&parse_pubkey(KEYSTORE_PUBKEY).expect("pubkey")));
        }
    }

    /// A delete hands over the record the key was protected by, so it can be
    /// imported elsewhere, and keeps it here.
    #[tokio::test]
    async fn a_delete_returns_the_keys_history() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let app = router(context, TOKEN.to_string());

        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({ "keystores": [keystore_json()], "passwords": [PASSWORD] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        // Imported with no history, so the key starts at the current slot;
        // a proposal must come after it.
        const SLOT: u64 = 1 << 40;
        let pubkey = parse_pubkey(KEYSTORE_PUBKEY).expect("pubkey");
        protection
            .lock()
            .expect("not poisoned")
            .check_and_record_block(&pubkey, SLOT)
            .expect("written")
            .expect("allowed");

        let (_, body) = send(
            app.clone(),
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [KEYSTORE_PUBKEY] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        let interchange: serde_json::Value =
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("json");
        assert_eq!(
            interchange["metadata"]["genesis_validators_root"],
            ZERO_ROOT
        );
        assert_eq!(interchange["data"][0]["pubkey"], KEYSTORE_PUBKEY);
        assert_eq!(
            interchange["data"][0]["signed_blocks"][0]["slot"],
            SLOT.to_string()
        );

        // Gone from this client, but its record is still here and still
        // returned: the specification's `not_active`.
        let (_, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [KEYSTORE_PUBKEY] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "not_active", "got {body}");
        assert!(
            protection
                .lock()
                .expect("not poisoned")
                .check_block(&pubkey, SLOT)
                .is_err()
        );
    }

    /// The history may name a validator that is not in the request: it gets a
    /// record too, so a later delete of it answers `not_active` with that
    /// history rather than `not_found`.
    #[tokio::test]
    async fn history_for_a_key_outside_the_request_gets_a_record() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let app = router(context, TOKEN.to_string());
        let other = format!("0x{}", "ab".repeat(48));

        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                    "slashing_protection": history_for(&other, ZERO_ROOT, 100, 5, 10),
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let other_pubkey = parse_pubkey(&other).expect("pubkey");
        {
            let protection = protection.lock().expect("not poisoned");
            assert!(protection.contains(&other_pubkey));
            assert!(protection.check_block(&other_pubkey, 100).is_err());
            assert!(protection.contains(&parse_pubkey(KEYSTORE_PUBKEY).expect("pubkey")));
        }

        let (_, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [other] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "not_active", "got {body}");
        let interchange: serde_json::Value =
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("json");
        assert_eq!(interchange["data"][0]["pubkey"], other);
        assert_eq!(interchange["data"][0]["signed_blocks"][0]["slot"], "100");
    }

    /// A key listed twice in one delete is `deleted` once and `not_active`
    /// once, and the returned interchange names it once: one that named a
    /// validator twice would be refused on import.
    #[tokio::test]
    async fn a_delete_listing_a_key_twice_exports_it_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, _) = context_with_record(dir.path());
        let app = router(context, TOKEN.to_string());

        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({ "keystores": [keystore_json()], "passwords": [PASSWORD] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let (_, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [KEYSTORE_PUBKEY, KEYSTORE_PUBKEY] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        assert_eq!(body["data"][1]["status"], "not_active", "got {body}");
        let interchange: serde_json::Value =
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("json");
        assert_eq!(interchange["data"].as_array().expect("array").len(), 1);
        assert_eq!(interchange["data"][0]["pubkey"], KEYSTORE_PUBKEY);
    }

    /// The history is written before its key is saved, so it is held even
    /// when the key then fails to save. The key here was deleted earlier and
    /// kept an older record: had the key been saved first, a crash before the
    /// history landed would have loaded it on that older record at the next
    /// start, which is the case the ordering exists for.
    #[cfg(unix)]
    #[tokio::test]
    async fn history_is_written_before_its_key_is_saved() {
        let dir = tempfile::tempdir().expect("temp dir");
        // A symlink at the keystore's path makes `persist_import` refuse.
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "untouched").expect("writes target");
        std::os::unix::fs::symlink(&target, dir.path().join(format!("{KEYSTORE_PUBKEY}.json")))
            .expect("symlinks");
        let (context, protection) = context_with_record(dir.path());
        let pubkey = parse_pubkey(KEYSTORE_PUBKEY).expect("pubkey");
        {
            let mut protection = protection.lock().expect("not poisoned");
            protection.register(&[pubkey]).expect("registers");
            protection
                .check_and_record_block(&pubkey, 10)
                .expect("written")
                .expect("allowed");
        }
        let store = context.store.clone();

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                    "slashing_protection": history(ZERO_ROOT, 100, 5, 10),
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert!(store.read().await.is_empty(), "the key did not load");
        assert!(
            !dir.path().join("validator_definitions.yml").exists(),
            "nothing was saved"
        );
        let protection = protection.lock().expect("not poisoned");
        assert!(
            protection.check_block(&pubkey, 100).is_err(),
            "the history raised the key's record"
        );
        assert!(protection.check_block(&pubkey, 101).is_ok());
    }

    /// The history is written before any key is touched: when that write
    /// fails, no key is saved or loaded, so nothing of the request is on disk
    /// to load and sign after a restart as if the import had half succeeded.
    #[tokio::test]
    async fn a_failed_history_write_saves_no_key() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        // A record SQLite refuses to write makes the write fail.
        protection.lock().expect("not poisoned").refuse_writes();

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                    "slashing_protection": history(ZERO_ROOT, 100, 5, 10),
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert!(
            body["data"][0]["message"]
                .as_str()
                .unwrap_or_default()
                .starts_with("slashing_protection was not imported"),
            "got {body}"
        );
        assert!(protection.lock().expect("not poisoned").is_empty());
        assert!(
            !dir.path().join(format!("{KEYSTORE_PUBKEY}.json")).exists(),
            "no keystore was saved"
        );
    }

    #[tokio::test]
    async fn deleting_an_unknown_key_reports_not_found() {
        let (_, body) = send(
            app(),
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [encode_hex(&[0x11; 48])] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "not_found", "got {body}");
    }

    #[tokio::test]
    async fn a_wrong_password_is_reported_per_key_not_as_a_failure() {
        let (status, body) = send(
            app(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": ["wrong"],
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
    }

    #[test]
    fn import_request_debug_redacts_passwords() {
        let request = ImportRequest {
            keystores: vec!["a".to_string(), "b".to_string(), "c".to_string()],
            passwords: Zeroizing::new(vec!["super-secret".to_string()]),
            slashing_protection: ImportedHistory::Absent,
        };
        let rendered = format!("{request:?}");
        assert!(rendered.contains("keystores: 3"), "got {rendered}");
        assert!(rendered.contains("<redacted>"), "got {rendered}");
        assert!(
            !rendered.contains("super-secret"),
            "password leaked into Debug output: {rendered}"
        );
    }

    /// Finding 1: every file this handler writes must land at `0600`, not
    /// whatever the platform default (typically `0644`) gives it. Checked
    /// through the real HTTP path rather than by calling `secure_fs`
    /// directly, so a future refactor that swapped back to a bare
    /// `std::fs::write` at a call site would be caught here too.
    #[cfg(unix)]
    #[tokio::test]
    async fn imported_keystore_and_password_files_are_mode_0600() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("temp dir");
        let app = router(
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path()),
            TOKEN.to_string(),
        );

        let (status, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        // The definitions file names on-disk files after `encode_hex`'s
        // output, which is `0x`-prefixed (see `persist_import`'s `base`).
        let pubkey = "0x9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";
        for path in [
            dir.path().join(format!("{pubkey}.json")),
            dir.path().join(pubkey),
        ] {
            let mode = std::fs::metadata(&path)
                .unwrap_or_else(|err| panic!("metadata for {}: {err}", path.display()))
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{} got {mode:o}", path.display());
        }
    }

    /// Finding 4: a batch larger than the limit is rejected outright, per
    /// key, rather than run through the slow KDF at all.
    #[tokio::test]
    async fn an_oversized_import_batch_is_rejected() {
        let oversized = MAX_KEYSTORES_PER_IMPORT + 1;
        let (status, body) = send(
            app(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": vec![keystore_json(); oversized],
                    "passwords": vec![PASSWORD; oversized],
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let data = body["data"].as_array().expect("array");
        assert_eq!(data.len(), oversized);
        assert!(
            data.iter().all(|status| status["status"] == "error"),
            "got {body}"
        );
    }

    /// Finding 5: a symlink planted at the predictable, pubkey-derived
    /// keystore path ahead of an import must not be followed. The write is
    /// reported as a per-key error, not a crash, and the symlink's target is
    /// left untouched.
    #[cfg(unix)]
    #[tokio::test]
    async fn import_refuses_to_follow_a_symlink_at_the_keystore_path() {
        let dir = tempfile::tempdir().expect("temp dir");
        let target = dir.path().join("attacker-target");
        std::fs::write(&target, "untouched").expect("writes target");

        // `0x`-prefixed to match `encode_hex`'s output, which is what
        // `persist_import` actually names files after.
        let pubkey = "0x9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";
        let keystore_link = dir.path().join(format!("{pubkey}.json"));
        std::os::unix::fs::symlink(&target, &keystore_link).expect("symlinks");

        let app = router(
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path()),
            TOKEN.to_string(),
        );
        let (status, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        assert_eq!(
            std::fs::read_to_string(&target).expect("reads"),
            "untouched",
            "the symlink target must not be overwritten"
        );
    }

    /// Finding 2's fallback test: two sequential requests, so this does not
    /// by itself exercise the race (the bug needed a concurrent import whose
    /// definitions snapshot was taken *before* a delete's save landed; two
    /// requests run one after the other each open the file fresh regardless
    /// of any locking). What it does check, deterministically: the dedup fix
    /// in `persist_import` and a plain delete-then-import sequence do not
    /// themselves reintroduce a deleted key by any other means, e.g. an
    /// import that matched on the wrong key or clobbered the whole file
    /// instead of one entry. `import_waits_for_an_in_flight_holder_of_the_definitions_lock`
    /// below is the actual proof that concurrent requests cannot interleave;
    /// a genuine two-request race is not reachable through the public API
    /// once that guard is real, which makes it untestable without adding a
    /// test-only delay inside production code, which did not seem worth it
    /// for this one assertion.
    #[tokio::test]
    async fn a_delete_survives_a_subsequent_import_of_a_different_key() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = router(
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path()),
            TOKEN.to_string(),
        );

        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [keystore_json()],
                    "passwords": [PASSWORD],
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        // `0x`-prefixed to match how `voting_public_key` is actually stored
        // (see `persist_import`'s `base`), since the assertion below compares
        // against it directly rather than going through `parse_pubkey`.
        let pubkey = "0x9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";

        let (_, body) = send(
            app.clone(),
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [pubkey] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");

        // A second, unrelated key. Its import must not resurrect the one
        // just deleted by re-saving a stale definitions snapshot.
        let other_secret = {
            let mut bytes = [0u8; 32];
            bytes[31] = 7;
            bytes
        };
        let other_password = "other-password";
        let other_keystore = build_test_keystore_json(&other_secret, other_password);

        let (_, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({
                    "keystores": [other_keystore],
                    "passwords": [other_password],
                }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let definitions =
            ValidatorDefinitions::open(dir.path()).expect("opens the definitions file");
        assert!(
            definitions
                .0
                .iter()
                .all(|definition| definition.voting_public_key != pubkey),
            "the deleted key must not reappear: {definitions:?}"
        );
        let reloaded = ValidatorStore::load(dir.path()).expect("loads");
        assert_eq!(
            reloaded.len(),
            1,
            "only the second import's key should be active"
        );
    }

    /// Proves `definitions_lock` is real, not decorative: a second request
    /// that needs it must actually wait for an in-flight one to release it,
    /// rather than run its own open-mutate-save cycle concurrently. This is
    /// the mechanism the test above relies on to be deterministic.
    #[tokio::test]
    async fn import_waits_for_an_in_flight_holder_of_the_definitions_lock() {
        let dir = tempfile::tempdir().expect("temp dir");
        let context = context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());

        let guard = context.definitions_lock.clone().lock_owned().await;

        let request = ImportRequest {
            keystores: vec![keystore_json()],
            passwords: Zeroizing::new(vec![PASSWORD.to_string()]),
            slashing_protection: ImportedHistory::Absent,
        };
        let handle = tokio::spawn(import(State(context.clone()), Ok(Utf8Json(request))));

        // Give the spawned task every chance to run up to the point where it
        // blocks on the lock. It has no other await point before that: if it
        // were not actually waiting on `definitions_lock`, it would complete
        // well within this many yields.
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(
            !handle.is_finished(),
            "import must block while definitions_lock is held elsewhere"
        );

        drop(guard);
        let Json(response) = handle
            .await
            .expect("import task did not panic")
            .expect("a well-formed request");
        assert_eq!(response.data[0].status, "imported", "got {response:?}");
    }

    /// Build a keystore JSON string (not written to disk; `import` is what
    /// writes it) that decrypts `secret` under `password`, so a test can
    /// hand `import` a second, distinct key without hardcoding another
    /// EIP-2335 vector.
    ///
    /// Kept simple rather than general: this crate has no keystore *encoder*
    /// (only `Keystore::decrypt`), so this reaches into the cipher directly
    /// with fixed, already-tested-elsewhere parameters.
    fn build_test_keystore_json(secret: &[u8; 32], password: &str) -> String {
        use aes::cipher::{KeyIvInit as _, StreamCipher as _};
        use sha2::Digest as _;

        let salt = [0x11u8; 32];
        let iv = [0x22u8; 16];
        let mut derived = [0u8; 32];
        scrypt::scrypt(
            password.as_bytes(),
            &salt,
            &scrypt::Params::new(14, 8, 1, 32).expect("valid params"),
            &mut derived,
        )
        .expect("scrypt");

        let mut cipher_message = *secret;
        type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
        let mut cipher = Aes128Ctr::new_from_slices(&derived[..16], &iv).expect("valid key/iv");
        cipher.apply_keystream(&mut cipher_message);

        let mut hasher = sha2::Sha256::new();
        hasher.update(&derived[16..32]);
        hasher.update(cipher_message);
        let checksum = hasher.finalize();

        serde_json::json!({
            "crypto": {
                "kdf": {
                    "function": "scrypt",
                    "params": { "dklen": 32, "n": 16384, "p": 1, "r": 8, "salt": hex::encode(salt) },
                    "message": ""
                },
                "checksum": { "function": "sha256", "params": {}, "message": hex::encode(checksum) },
                "cipher": { "function": "aes-128-ctr",
                    "params": { "iv": hex::encode(iv) },
                    "message": hex::encode(cipher_message) }
            },
            "pubkey": encode_hex(&ValidatorStore::derive_pubkey(secret).expect("derives").0),
            "path": "m/12381/60/0/0",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "version": 4
        })
        .to_string()
    }

    /// A secret whose last byte is `seed`, and the public key it derives.
    fn secret_with_pubkey(seed: u8) -> ([u8; 32], BlsPubkey) {
        let mut secret = [0u8; 32];
        secret[31] = seed;
        let pubkey = ValidatorStore::derive_pubkey(&secret).expect("derives");
        (secret, pubkey)
    }

    /// [`build_test_keystore_json`] with its `pubkey` field set to `pubkey`,
    /// or taken out for `None`.
    fn keystore_naming(secret: &[u8; 32], password: &str, pubkey: Option<String>) -> String {
        let mut keystore: serde_json::Value =
            serde_json::from_str(&build_test_keystore_json(secret, password)).expect("json");
        let fields = keystore.as_object_mut().expect("an object");
        match pubkey {
            Some(pubkey) => fields.insert("pubkey".to_string(), pubkey.into()),
            None => fields.remove("pubkey"),
        };
        keystore.to_string()
    }

    /// Nothing of `pubkey` is left anywhere an import writes: not in the
    /// store, the definitions file, the keystore and password files, or the
    /// slashing-protection record.
    async fn assert_nothing_written_for(
        context: &KeymanagerContext,
        protection: &crate::slashing_protection::SharedProtection,
        pubkey: &BlsPubkey,
    ) {
        assert!(!context.store.read().await.contains(pubkey));
        let definitions = ValidatorDefinitions::open(&context.validators_dir).expect("opens");
        assert!(
            definitions.keyed().all(|(key, _)| key != *pubkey),
            "{definitions:?}"
        );
        let base = encode_hex(&pubkey.0);
        assert!(!context.validators_dir.join(format!("{base}.json")).exists());
        assert!(!context.secrets_dir.join(&base).exists());
        assert!(!protection.lock().expect("not poisoned").contains(pubkey));
    }

    /// ERC-2335 requires `pubkey` of a keystore holding a private key: one
    /// without it is an `error`, and nothing of its key is written.
    #[tokio::test]
    async fn a_keystore_without_a_pubkey_is_refused_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let app = router(context.clone(), TOKEN.to_string());
        let (secret, pubkey) = secret_with_pubkey(11);
        let request = serde_json::json!({
            "keystores": [keystore_naming(&secret, "pw", None)],
            "passwords": ["pw"],
        });

        let (status, body) = send(app, authed("POST", "/eth/v1/keystores", request)).await;

        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.contains("pubkey"), "{message}");
        assert_nothing_written_for(&context, &protection, &pubkey).await;
    }

    /// A keystore naming validator A while holding B's secret is an `error`,
    /// and neither A nor B is written, while a keystore in the same request
    /// whose pubkey is its own secret's imports.
    #[tokio::test]
    async fn a_keystore_naming_another_key_is_refused_beside_one_that_matches() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let app = router(context.clone(), TOKEN.to_string());
        let (_, named) = secret_with_pubkey(12);
        let (held, held_pubkey) = secret_with_pubkey(13);
        let (valid, valid_pubkey) = secret_with_pubkey(14);
        let request = serde_json::json!({
            "keystores": [
                keystore_naming(&held, "pw-b", Some(encode_hex(&named.0))),
                build_test_keystore_json(&valid, "pw-c"),
            ],
            "passwords": ["pw-b", "pw-c"],
        });

        let (status, body) = send(app, authed("POST", "/eth/v1/keystores", request)).await;

        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.contains(&encode_hex(&named.0)), "{message}");
        assert_eq!(body["data"][1]["status"], "imported", "got {body}");
        assert_nothing_written_for(&context, &protection, &named).await;
        assert_nothing_written_for(&context, &protection, &held_pubkey).await;
        assert_eq!(context.store.read().await.pubkeys(), vec![valid_pubkey]);
        assert!(
            protection
                .lock()
                .expect("not poisoned")
                .contains(&valid_pubkey)
        );
    }

    /// The pubkey is read as ERC-2335 writes it, bare hex, and with the `0x`
    /// prefix too; one that is not 48 bytes of hex is an `error`.
    #[tokio::test]
    async fn a_keystore_pubkey_is_read_with_or_without_its_prefix() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );
        let (bare, bare_pubkey) = secret_with_pubkey(15);
        let (prefixed, prefixed_pubkey) = secret_with_pubkey(16);
        let (short, _) = secret_with_pubkey(17);
        let request = serde_json::json!({
            "keystores": [
                keystore_naming(&bare, "pw", Some(hex::encode(bare_pubkey.0))),
                keystore_naming(&prefixed, "pw", Some(encode_hex(&prefixed_pubkey.0))),
                keystore_naming(&short, "pw", Some("0x1234".to_string())),
            ],
            "passwords": ["pw", "pw", "pw"],
        });

        let (status, body) = send(app, authed("POST", "/eth/v1/keystores", request)).await;

        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        assert_eq!(body["data"][1]["status"], "imported", "got {body}");
        assert_eq!(body["data"][2]["status"], "error", "got {body}");
        let held = store.read().await;
        assert!(held.contains(&bare_pubkey) && held.contains(&prefixed_pubkey));
        assert_eq!(held.len(), 2);
    }

    /// Finding 3: `require_bearer` must reject a wrong token of a different
    /// length too, not just one that fails a byte comparison partway
    /// through. Not a timing assertion (this crate has no timing harness),
    /// but it does cover the length-mismatch branch of `ConstantTimeEq`'s
    /// slice impl, which returns early on differing lengths before ever
    /// comparing bytes.
    #[tokio::test]
    async fn a_token_of_a_different_length_is_rejected() {
        let request = Request::builder()
            .uri("/eth/v1/keystores")
            .header("authorization", "Bearer short")
            .body(Body::empty())
            .expect("request");
        let (status, _) = send(app(), request).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// Keystores and passwords that do not pair up are the specification's
    /// first refusal: a `400` for the whole request, with nothing judged or
    /// written, its history included.
    #[tokio::test]
    async fn keystores_and_passwords_that_do_not_pair_up_are_a_bad_request() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let app = router(context.clone(), TOKEN.to_string());

        for (keystores, passwords) in [
            (vec![keystore_json(), keystore_json()], vec![PASSWORD]),
            (vec![keystore_json()], vec![PASSWORD, PASSWORD]),
        ] {
            let request = serde_json::json!({
                "keystores": keystores,
                "passwords": passwords,
                "slashing_protection": history(ZERO_ROOT, 100, 5, 10),
            });
            let (status, body) =
                send(app.clone(), authed("POST", "/eth/v1/keystores", request)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
            assert!(body["message"].is_string(), "got {body}");
        }
        assert!(context.store.read().await.is_empty());
        assert!(
            ValidatorDefinitions::open(dir.path())
                .expect("opens")
                .0
                .is_empty()
        );
        assert!(protection.lock().expect("not poisoned").is_empty());
    }

    /// The same keystore twice in one request is imported once: the second
    /// copy finds the first and is a `duplicate`, writing nothing more.
    #[tokio::test]
    async fn a_keystore_named_twice_in_one_request_is_imported_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );
        let secret = {
            let mut bytes = [0u8; 32];
            bytes[31] = 21;
            bytes
        };
        let keystore = build_test_keystore_json(&secret, "pw");
        let request = serde_json::json!({
            "keystores": [keystore.clone(), keystore],
            "passwords": ["pw", "pw"],
        });

        let (status, body) = send(app, authed("POST", "/eth/v1/keystores", request)).await;

        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        assert_eq!(body["data"][1]["status"], "duplicate", "got {body}");
        assert_eq!(store.read().await.len(), 1);
        assert_eq!(
            ValidatorDefinitions::open(dir.path())
                .expect("opens")
                .0
                .len(),
            1
        );
    }

    /// A body that is not the route's request is a `400` with the
    /// specification's JSON error body on every keystore and remote key
    /// route, not axum's own `415` or `422` in plain text.
    #[tokio::test]
    async fn a_body_that_is_not_the_request_is_a_bad_request() {
        for (method, uri) in [
            ("POST", "/eth/v1/keystores"),
            ("DELETE", "/eth/v1/keystores"),
            ("POST", "/eth/v1/remotekeys"),
            ("DELETE", "/eth/v1/remotekeys"),
        ] {
            let (status, body) = send(app(), authed(method, uri, serde_json::json!({}))).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{method} {uri}: got {body}"
            );
            assert!(body["message"].is_string(), "{method} {uri}: got {body}");

            let not_json = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from("not json"))
                .expect("request");
            let (status, body) = send(app(), not_json).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{method} {uri}: got {body}"
            );
            assert!(body["message"].is_string(), "{method} {uri}: got {body}");
        }
    }

    /// A delete whose export cannot read the record answers `error` for every
    /// key it could have covered, and carries the interchange the
    /// specification names for that case: valid metadata, for this client's
    /// chain, and no data, rather than an empty string.
    #[tokio::test]
    async fn a_delete_whose_export_fails_carries_an_empty_interchange() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        let app = router(context, TOKEN.to_string());
        let (_, body) = send(app.clone(), import_request()).await;
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        // A bug while the record is held poisons it, and every later access
        // fails.
        let held = protection.clone();
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().expect("not poisoned yet");
            panic!("a bug while holding the record");
        })
        .join();

        let (status, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [KEYSTORE_PUBKEY] }),
            ),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "got {body}");
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        let exported: serde_json::Value =
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("an interchange");
        assert_eq!(
            exported["metadata"]["interchange_format_version"], "5",
            "got {exported}"
        );
        assert_eq!(
            exported["metadata"]["genesis_validators_root"], ZERO_ROOT,
            "got {exported}"
        );
        assert_eq!(exported["data"], serde_json::json!([]), "got {exported}");
    }

    /// `derivation_path` is a string when known and absent otherwise, never
    /// `null`, which the specification's schema does not allow.
    #[tokio::test]
    async fn a_listed_keystore_leaves_out_an_unknown_derivation_path() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(context_with_dirs(store, dir.path()), TOKEN.to_string());
        let (_, body) = send(app.clone(), import_request()).await;
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let (status, body) = send(
            app,
            authed("GET", "/eth/v1/keystores", serde_json::json!({})),
        )
        .await;

        assert_eq!(status, StatusCode::OK, "got {body}");
        let listed = &body["data"][0];
        assert_eq!(listed["validating_pubkey"], KEYSTORE_PUBKEY, "got {body}");
        assert!(listed.get("derivation_path").is_none(), "got {body}");
    }
}
