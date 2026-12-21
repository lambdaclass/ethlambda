//! `GET`, `POST` and `DELETE /eth/v1/remotekeys`: the validators a Web3Signer
//! signs for.
//!
//! The counterpart of `/eth/v1/keystores`, and shaped like it, with the key
//! material replaced by a URL. The two routes partition the store: this one
//! lists and deletes remote keys only, that one local keys only, and a key
//! asked of the wrong route is `not_found` here (`/eth/v1/keystores`
//! answers `error` for a remote key, which it does not remove while this
//! client still signs with it). An import here of a key the
//! other route holds is `duplicate`, since the specification's word for "the
//! pubkey is already known to the validator client" covers both.
//!
//! Nothing is asked of the signer at import. The signer may start after this
//! client, or hold the key only later, and a key it turns out not to have
//! fails at its first signature, where it is logged and counted, the same way
//! an unreachable signer is.
//!
//! `readonly` is always `false`: this client has no keys it cannot delete.
//!
//! # Slashing protection
//!
//! A remote key is registered in this client's slashing-protection record
//! before it is loaded, as a local one is, and is checked against it before
//! every block and attestation: the signer keeps a record of its own, and
//! this one is kept as well, so the key is covered whichever of the two a
//! message meets first. Unlike `/eth/v1/keystores`, these routes carry no
//! history in or out, since the specification gives them no
//! `slashing_protection` field. A key imported with no record here starts as
//! never having signed, with a warning, and `DELETE` leaves the record where
//! it is, so a key imported again continues from it.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::{Json, extract::State};
use ethlambda_types::beacon::primitives::BlsPubkey;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::Error;
use crate::beacon_node::dto::{encode_hex, parse_pubkey};
use crate::http_api::KeymanagerContext;
use crate::http_api::keystores::{
    DeletePubkeysRequest, Judged, KeyStatus, Left, Origin, StatusResponse, Utf8Json,
    Utf8JsonRejection, delete_keys, save_definitions,
};
use crate::http_api::proposer::ApiError;
use crate::keys::{
    SigningDefinition, ValidatorDefinition, ValidatorDefinitions, ValidatorStore, Web3Signer,
};
use crate::slashing_protection::interchange::is_pubkey_text;

#[derive(Debug, Serialize)]
pub struct ListResponse {
    pub data: Vec<RemoteKey>,
}

#[derive(Debug, Serialize)]
pub struct RemoteKey {
    pub pubkey: String,
    pub url: String,
    pub readonly: bool,
}

/// `POST /eth/v1/remotekeys`'s body: an object whose `remote_keys` is an
/// array of [`ImportRemoteKey`]s. Read only from an object: a derived
/// `Deserialize` would also take `remote_keys` by position from an array.
/// Members the request does not define are ignored.
#[derive(Debug)]
pub struct ImportRequest {
    pub remote_keys: Vec<ImportRemoteKey>,
}

/// One entry of `remote_keys`, read only from an object, like the request.
#[derive(Debug)]
pub struct ImportRemoteKey {
    pub pubkey: String,
    /// The signer's base URL. Absent means `--web3signer-url`, and an import
    /// with neither is an error for that key. Present, it must be a string:
    /// an explicit `null` is refused rather than read as absent, so a request
    /// that meant to name a signer and named none is not sent to the default
    /// one instead.
    pub url: Option<String>,
}

/// The members of an import request this route reads; any other is ignored.
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum ImportMember {
    RemoteKeys,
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
        formatter.write_str("an object with `remote_keys`")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> Result<ImportRequest, A::Error> {
        use serde::de::Error as _;

        let mut remote_keys: Option<Vec<ImportRemoteKey>> = None;
        while let Some(member) = map.next_key::<ImportMember>()? {
            match member {
                ImportMember::RemoteKeys => {
                    if remote_keys.is_some() {
                        return Err(A::Error::duplicate_field("remote_keys"));
                    }
                    remote_keys = Some(map.next_value()?);
                }
                ImportMember::Unknown => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(ImportRequest {
            remote_keys: remote_keys.ok_or_else(|| A::Error::missing_field("remote_keys"))?,
        })
    }
}

/// The members of a `remote_keys` entry this route reads; any other is
/// ignored.
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum RemoteKeyMember {
    Pubkey,
    Url,
    #[serde(other)]
    Unknown,
}

impl<'de> Deserialize<'de> for ImportRemoteKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ImportRemoteKeyVisitor)
    }
}

struct ImportRemoteKeyVisitor;

impl<'de> serde::de::Visitor<'de> for ImportRemoteKeyVisitor {
    type Value = ImportRemoteKey;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an object with `pubkey` and an optional `url`")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> Result<ImportRemoteKey, A::Error> {
        use serde::de::Error as _;

        let mut pubkey: Option<String> = None;
        let mut url: Option<String> = None;
        while let Some(member) = map.next_key::<RemoteKeyMember>()? {
            match member {
                RemoteKeyMember::Pubkey => {
                    if pubkey.is_some() {
                        return Err(A::Error::duplicate_field("pubkey"));
                    }
                    pubkey = Some(map.next_value()?);
                }
                // A `String`, not an `Option<String>`: `null` is a type error
                // here, where `Option` would read it as no URL at all.
                RemoteKeyMember::Url => {
                    if url.is_some() {
                        return Err(A::Error::duplicate_field("url"));
                    }
                    url = Some(map.next_value::<String>()?);
                }
                RemoteKeyMember::Unknown => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(ImportRemoteKey {
            pubkey: pubkey.ok_or_else(|| A::Error::missing_field("pubkey"))?,
            url,
        })
    }
}

pub async fn list(State(context): State<KeymanagerContext>) -> Json<ListResponse> {
    let store = context.store.read().await;
    let mut data: Vec<RemoteKey> = store
        .remote_entries()
        .into_iter()
        .map(|(pubkey, url)| RemoteKey {
            pubkey: encode_hex(&pubkey.0),
            url,
            readonly: false,
        })
        .collect();
    // The store is a hash map; a stable order makes the answer diffable.
    data.sort_by(|a, b| a.pubkey.cmp(&b.pubkey));
    Json(ListResponse { data })
}

/// The most keys one `POST /eth/v1/remotekeys` may carry. Larger than the
/// keystores route's cap, since a remote import does no key derivation, but
/// still bounded: the whole batch is judged and persisted while
/// `definitions_lock` is held, and a migration of thousands of keys is a few
/// requests rather than one unbounded one.
pub const MAX_REMOTE_KEYS_PER_IMPORT: usize = 1000;

/// A key of an import that `prepare_import` did not refuse.
enum Prepared {
    /// Its definition is staged for the batch's one save: the key and its
    /// signer's client, inserted once the save and the registration hold.
    Staged(BlsPubkey, Arc<Web3Signer>),
    /// The key of an earlier entry of the same request, which was staged:
    /// nothing is staged for this one. It answers once that entry has,
    /// `duplicate` if the entry was imported and the batch's `error`
    /// otherwise. Not judged `duplicate` up front, since a failed save or
    /// registration leaves the key held nowhere. Every staged key shares the
    /// batch's fate, so a repeat needs no record of the entry it repeats.
    Repeat,
}

/// `POST /eth/v1/remotekeys`. A body that is not UTF-8 or not the request's
/// JSON object, or that names any key not written as the Keymanager API's
/// `Pubkey`, is a `400` that imports nothing; past it, every key gets its own
/// status.
pub async fn import(
    State(context): State<KeymanagerContext>,
    body: Result<Utf8Json<ImportRequest>, Utf8JsonRejection>,
) -> Result<Json<StatusResponse>, ApiError> {
    let Utf8Json(request) = body?;
    // Every key is checked before anything is judged or any lock is taken: a
    // request naming one the specification's pattern does not allow is
    // refused whole, rather than having its well-formed keys imported and
    // only the others answered with an error.
    if let Some(position) = request
        .remote_keys
        .iter()
        .position(|key| !is_pubkey_text(&key.pubkey))
    {
        return Err(ApiError::BadRequest(format!(
            "remote_keys[{position}].pubkey is not a pubkey (`0x` and 96 hex digits); \
             no key was imported"
        )));
    }
    let fail_all = |message: &str| {
        let data = request
            .remote_keys
            .iter()
            .map(|_| KeyStatus::error(message))
            .collect();
        Ok(Json(StatusResponse { data }))
    };

    if request.remote_keys.len() > MAX_REMOTE_KEYS_PER_IMPORT {
        warn!(
            count = request.remote_keys.len(),
            "Rejecting oversized remote key import request"
        );
        return fail_all(&format!(
            "request carries {} remote keys, more than the limit of \
             {MAX_REMOTE_KEYS_PER_IMPORT}",
            request.remote_keys.len()
        ));
    }

    // Held until the keys are in the store, not just until they are on disk.
    // Every keymanager writer takes this first, so while it is held nothing
    // else can change the file or the store: what is judged below against
    // the two is still true at the insert, and no re-check is needed there.
    // See `KeymanagerContext::definitions_lock` for the lock order.
    let _definitions_guard = context.definitions_lock.lock().await;

    let mut definitions = match ValidatorDefinitions::open(&context.validators_dir) {
        Ok(definitions) => definitions,
        Err(err) => return fail_all(&err.to_string()),
    };

    // What the store holds, read under a guard released at once: nothing
    // below holds the store across file I/O or client construction, so a
    // duty's per-signature read never waits on this request.
    let (mut known, mut signers) = {
        let store = context.store.read().await;
        let known: HashSet<BlsPubkey> = store.pubkeys().into_iter().collect();
        (known, store.remote_signers())
    };
    // And what the file names, each entry decoded once for the request
    // rather than once for every key in it. A disabled local entry, or one
    // left behind by a failed delete, is still "already known": overwriting
    // it would turn a key the operator disabled into a signing one.
    known.extend(definitions.keyed().map(|(pubkey, _)| pubkey));

    // The keys this request stages are kept apart from `known`, so the second
    // entry of a key named twice finds the first without being taken for a
    // key already held (see `Prepared::Repeat`).
    let mut staged_here = HashSet::new();
    let mut prepared: Vec<std::result::Result<Prepared, KeyStatus>> = request
        .remote_keys
        .iter()
        .map(|key| {
            prepare_import(
                &context,
                &known,
                &mut staged_here,
                &mut signers,
                &mut definitions,
                key,
            )
        })
        .collect();

    // One save for the whole batch rather than one per key. A failure fails
    // every key that would have been added, and every repeat of one, and
    // none is put in the store: a key this process signs with must already
    // be durable.
    let staged: Vec<BlsPubkey> = prepared
        .iter()
        .filter_map(|result| match result {
            Ok(Prepared::Staged(pubkey, _)) => Some(*pubkey),
            _ => None,
        })
        .collect();
    let mut failure = None;
    if !staged.is_empty() {
        match save_definitions(&context, &definitions) {
            Ok(()) => {}
            // The entries are on disk and every reader sees them; only their
            // survival of a power loss is in doubt, and an entry lost that way
            // only removes a key. Counted as persisted, as a local import is.
            Err(Error::Unflushed { path, source }) => warn!(
                %path,
                %source,
                "Validator definitions written, but the directory could not be flushed"
            ),
            Err(err) => failure = Some(err.to_string()),
        }
    }

    // Every key is registered in the slashing-protection record, in one
    // durable write, before any of them is loaded: the duty path must never
    // meet a key with no record. After the save rather than before, for the
    // reason `keystores::import` gives: a key whose save failed leaves no
    // record behind to let a hand-written entry past the startup check later.
    if failure.is_none() && !staged.is_empty() {
        let registering = staged.clone();
        let registration =
            crate::slashing_protection::blocking(&context.protection, move |protection| {
                protection.absorb(None, &registering)
            })
            .await;
        match registration {
            Ok(absorbed) => {
                if absorbed.registered > 0 {
                    warn!(
                        registered = absorbed.registered,
                        "Imported remote validator keys with no slashing-protection record \
                         here; each starts as never having signed"
                    );
                }
            }
            // On disk and in memory, with only a power loss in doubt, and a
            // registration lost that way is refused at the next start. So the
            // keys are loaded, as `keystores::import` loads its own.
            Err(Error::Unflushed { path, source }) => warn!(
                %path,
                %source,
                "Slashing-protection records written, but the directory could not be flushed; \
                 the imported keys are registered"
            ),
            // The write is known to have failed, so the entries this request
            // added come off the file again: left there, the next start would
            // refuse the whole client for a key with no record.
            Err(err) => {
                let added: HashSet<BlsPubkey> = staged.iter().copied().collect();
                definitions.remove_where(|pubkey, _| added.contains(pubkey));
                failure = Some(match save_definitions(&context, &definitions) {
                    Ok(()) | Err(Error::Unflushed { .. }) => format!(
                        "not imported: its slashing-protection record could not be written: {err}"
                    ),
                    Err(undo) => {
                        tracing::error!(
                            %undo,
                            "Could not undo a failed remote import; the next start refuses its \
                             keys until they have a slashing-protection record"
                        );
                        format!(
                            "saved, but not loaded: its slashing-protection record could not be \
                             written: {err}"
                        )
                    }
                });
            }
        }
    }
    // A repeat goes down with the entry it repeats: its key was never put in
    // place, and `duplicate` would tell the caller it is held. A key held
    // before the request is already `duplicate` and stays so.
    if let Some(message) = &failure {
        for result in &mut prepared {
            if matches!(result, Ok(Prepared::Staged(..) | Prepared::Repeat)) {
                *result = Err(KeyStatus::error(message));
            }
        }
    }

    // The write lock covers map inserts and nothing else: every client was
    // built above.
    let mut store = context.store.write().await;
    let data = prepared
        .into_iter()
        .map(|result| match result {
            Ok(Prepared::Staged(pubkey, signer)) => {
                info!(pubkey = %encode_hex(&pubkey.0), url = signer.url(), "Imported remote validator key");
                // Under the store's write guard with the insert, so the duty
                // loop never sees the key before it is checked. Always a key
                // this process did not hold: `prepare_import` answers
                // `duplicate` for one the store holds, so unlike the
                // keystores route there is no re-import to spare.
                if let Some(doppelganger) = context.signing.doppelganger() {
                    doppelganger.register_now(pubkey, &context.clock);
                }
                store.insert_remote_signer(pubkey, signer);
                KeyStatus {
                    status: "imported".to_string(),
                    message: None,
                }
            }
            // Past a failure every repeat is an `error`, so its entry was
            // imported here.
            Ok(Prepared::Repeat) => KeyStatus::duplicate(),
            Err(status) => status,
        })
        .collect();
    drop(store);

    Ok(Json(StatusResponse { data }))
}

/// Judge one key of an import and stage its definition: resolve the URL,
/// refuse a key already known, build (or reuse) the signer's client, and
/// append the entry to `definitions`, which the caller saves once for the
/// whole batch.
///
/// `known` is every key the store holds or the file names before the
/// request, each a `duplicate`. `staged_here` gains each key staged here, so
/// a key named twice in one request is a [`Prepared::Repeat`] the second
/// time.
fn prepare_import(
    context: &KeymanagerContext,
    known: &HashSet<BlsPubkey>,
    staged_here: &mut HashSet<BlsPubkey>,
    signers: &mut HashMap<String, Arc<Web3Signer>>,
    definitions: &mut ValidatorDefinitions,
    key: &ImportRemoteKey,
) -> std::result::Result<Prepared, KeyStatus> {
    let pubkey = parse_pubkey(&key.pubkey).map_err(KeyStatus::error)?;

    // Known to the store, or to the file. Judged before anything is built or
    // staged, and before the URL is so much as looked for: a key already
    // held is `duplicate` whatever the request says about where to find it.
    // Tooling that repeats an import takes `duplicate` for success, and a
    // repeat that names no URL, with no `--web3signer-url` to fall back on,
    // must not answer an error about the URL for a key that is in place.
    if known.contains(&pubkey) {
        return Err(KeyStatus::duplicate());
    }
    // A key an earlier entry of this request staged is not held yet: its
    // save and its registration are still to come. Nothing is staged for it
    // again, and, as for a held key, its URL is not looked at.
    if staged_here.contains(&pubkey) {
        return Ok(Prepared::Repeat);
    }

    // Normalized before it is compared with the clients already built or
    // written to the file: two spellings of one signer are one client, and
    // the file holds the URL the requests are sent to. An unusable URL is
    // refused here, before it is persisted and refuses the next startup.
    let url = match key
        .url
        .as_deref()
        .or(context.default_remote_signer.as_deref())
    {
        Some(url) => Web3Signer::normalize_url(url).map_err(KeyStatus::error)?,
        None => {
            return Err(KeyStatus::error(
                "no url supplied for this key and no --web3signer-url to default to",
            ));
        }
    };

    // Built here, outside the store's lock, and once per URL: the client is
    // the one the store will keep.
    let signer = match signers.get(&url) {
        Some(signer) => signer.clone(),
        None => {
            let signer = Arc::new(Web3Signer::new(&url).map_err(KeyStatus::error)?);
            signers.insert(url.clone(), signer.clone());
            signer
        }
    };

    definitions.0.push(ValidatorDefinition {
        enabled: true,
        voting_public_key: encode_hex(&pubkey.0),
        signing: SigningDefinition::Web3Signer { url },
        suggested_fee_recipient: None,
        graffiti: None,
        gas_limit: None,
        builder_config: None,
    });
    staged_here.insert(pubkey);
    Ok(Prepared::Staged(pubkey, signer))
}

/// `DELETE /eth/v1/remotekeys`. A body that is not UTF-8 or not the request's
/// JSON object, or that names any key not written as the Keymanager API's
/// `Pubkey`, is a `400` that deletes nothing; past it, every key gets its own
/// status.
pub async fn delete(
    State(context): State<KeymanagerContext>,
    body: Result<Utf8Json<DeletePubkeysRequest>, Utf8JsonRejection>,
) -> Result<Json<StatusResponse>, ApiError> {
    let Utf8Json(request) = body?;
    // Checked before the lock is taken or any key is touched, as
    // `DELETE /eth/v1/keystores` checks its own: a malformed key refuses the
    // whole request rather than leaving the well-formed ones deleted.
    if let Some(position) = request
        .pubkeys
        .iter()
        .position(|text| !is_pubkey_text(text))
    {
        return Err(ApiError::BadRequest(format!(
            "pubkeys[{position}] is not a pubkey (`0x` and 96 hex digits); no key was deleted"
        )));
    }
    let _definitions_guard = context.definitions_lock.lock().await;

    // Uncapped, and a migration off a signer deletes hundreds of keys in one
    // request. `delete_keys` reads the file once, holds the store's write
    // lock only to take the keys out of memory, and saves once, so a request
    // that size does not stand between the duties and their signatures.
    let data = delete_keys(&context, &request.pubkeys, Origin::Remote, judge_delete)
        .await
        .into_iter()
        .map(|(_, status)| status)
        .collect();

    Ok(Json(StatusResponse { data }))
}

/// The keystores route's judgement, gated the other way: only a remote key is
/// this route's to remove, and a local one is `not_found` here whatever its
/// state. The file decides `not_found`, for the reason spelled out on
/// `keystores::delete_keys`.
fn judge_delete(
    context: &KeymanagerContext,
    store: &mut ValidatorStore,
    pubkey: &BlsPubkey,
    entry: Option<Origin>,
) -> Judged {
    let on_disk = entry == Some(Origin::Remote);
    let in_memory = store.remote_url(pubkey).is_some();
    if !on_disk && !in_memory {
        return Judged::Absent;
    }

    if in_memory {
        store.remove(pubkey);
        // No longer checked, for the reason the keystores route gives.
        if let Some(doppelganger) = context.signing.doppelganger() {
            doppelganger.forget(pubkey);
        }
    }
    // The store still holding the key means it holds it as a local one,
    // while the file lists a remote entry for it, which only a hand edit
    // under a running client produces. The entry comes off the file, but the
    // local key is the keystores route's: it goes on signing, and keeps the
    // fee recipient, graffiti and gas limit it proposes with, or its next
    // blocks would pay the default address. So the answer is an error and
    // not `deleted`, which an operator reads as "free to run elsewhere"
    // while this process is still signing with the key.
    if store.contains(pubkey) {
        return Judged::Removed {
            left: Some(Left::InStore),
        };
    }
    // Out of the store, so its overrides have nothing left to apply to.
    context.settings.forget(pubkey);
    // The mirror of the keystores route's case: the store held the key
    // remotely while the file lists it as a local keystore, an entry this
    // route leaves alone and the next start would load.
    Judged::Removed {
        left: (in_memory && entry == Some(Origin::Local)).then_some(Left::OnFile),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_api::{SharedStore, router};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use std::sync::Arc;
    use tokio::sync::RwLock;
    use tower::ServiceExt as _;

    const TOKEN: &str = "test-token";
    const SIGNER: &str = "https://signer.example:9000";

    fn pubkey_hex(byte: u8) -> String {
        format!("0x{}", hex::encode([byte; 48]))
    }

    fn context_with_dirs(
        store: SharedStore,
        dir: &std::path::Path,
        default_remote_signer: Option<&str>,
    ) -> KeymanagerContext {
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
            definitions_unflushed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            protection: crate::slashing_protection::SlashingProtection::in_memory(),
            default_remote_signer: default_remote_signer.map(str::to_string),
            beacon_node,
            signing,
            clock,
        }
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
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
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

    fn statuses(body: &serde_json::Value) -> Vec<String> {
        body["data"]
            .as_array()
            .expect("data array")
            .iter()
            .map(|entry| entry["status"].as_str().expect("status").to_string())
            .collect()
    }

    #[tokio::test]
    async fn the_route_is_behind_the_bearer_token() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = router(
            context_with_dirs(
                Arc::new(RwLock::new(ValidatorStore::new())),
                dir.path(),
                None,
            ),
            TOKEN.to_string(),
        );
        let request = Request::builder()
            .uri("/eth/v1/remotekeys")
            .body(Body::empty())
            .expect("request");
        let (status, _) = send(app, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// With doppelganger protection on, an imported remote key is checked
    /// before it signs, like every key loaded at startup; importing it again
    /// is a duplicate that leaves its standing alone, and deleting it stops
    /// the check.
    #[tokio::test]
    async fn an_imported_remote_key_is_withheld_by_doppelganger_protection() {
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::primitives::{BlsPubkey, Root};

        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let doppelganger = Arc::new(crate::doppelganger::Doppelganger::new());
        let mut context = context_with_dirs(store.clone(), dir.path(), None);
        context.signing = Arc::new(
            crate::signing::SigningContext::new(Config::mainnet(), Root::ZERO)
                .with_doppelganger(doppelganger.clone()),
        );
        let app = router(context, TOKEN.to_string());
        let import = || {
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [{ "pubkey": pubkey_hex(1), "url": SIGNER }] }),
            )
        };

        let (status, body) = send(app.clone(), import()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(statuses(&body), ["imported"]);
        let pubkey = BlsPubkey([1; 48]);
        assert!(store.read().await.contains(&pubkey));
        assert!(!doppelganger.allows_signing(&pubkey));
        assert_eq!(doppelganger.detecting(), 1);

        // Cleared since, as at genesis; a repeat import changes nothing.
        doppelganger.register(pubkey, 0);
        let (_, body) = send(app.clone(), import()).await;
        assert_eq!(statuses(&body), ["duplicate"]);
        assert!(doppelganger.allows_signing(&pubkey));

        let delete = serde_json::json!({ "pubkeys": [pubkey_hex(1)] });
        let (_, body) = send(app, authed("DELETE", "/eth/v1/remotekeys", delete)).await;
        assert_eq!(statuses(&body), ["deleted"]);
        assert!(
            !doppelganger.allows_signing(&pubkey),
            "forgotten, so an unknown key"
        );
        assert_eq!(doppelganger.detecting(), 0, "and not counted as checked");
    }

    #[tokio::test]
    async fn import_list_delete_round_trip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), None),
            TOKEN.to_string(),
        );

        let (status, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [
                    { "pubkey": pubkey_hex(1), "url": SIGNER },
                    { "pubkey": pubkey_hex(2), "url": format!("{SIGNER}/") },
                ] }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(statuses(&body), ["imported", "imported"]);

        let (status, body) = send(
            app.clone(),
            authed("GET", "/eth/v1/remotekeys", serde_json::json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let listed = body["data"].as_array().expect("data");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0]["pubkey"], pubkey_hex(1));
        assert_eq!(listed[0]["url"], SIGNER, "the trailing slash is normalized");
        assert_eq!(listed[1]["url"], SIGNER);
        assert_eq!(listed[0]["readonly"], false);

        // Persisted: a fresh load from the directory holds both as remote.
        let reloaded = ValidatorStore::load(dir.path()).expect("loads");
        assert_eq!(reloaded.remote_entries().len(), 2);
        assert!(reloaded.local_pubkeys().is_empty());

        // The keystores route does not list them.
        let (_, body) = send(
            app.clone(),
            authed("GET", "/eth/v1/keystores", serde_json::json!({})),
        )
        .await;
        assert!(body["data"].as_array().expect("data").is_empty());

        let (status, body) = send(
            app.clone(),
            authed(
                "DELETE",
                "/eth/v1/remotekeys",
                serde_json::json!({ "pubkeys": [pubkey_hex(1), pubkey_hex(3)] }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(statuses(&body), ["deleted", "not_found"]);
        assert!(
            body.get("slashing_protection").is_none(),
            "the remote route has no interchange to report"
        );

        assert_eq!(store.read().await.len(), 1);
        let reloaded = ValidatorStore::load(dir.path()).expect("loads");
        assert_eq!(reloaded.len(), 1, "the delete is persisted");
    }

    /// A deleted remote key's overrides go with it, its builder configuration
    /// among them, so the key imported again starts on the client's.
    #[tokio::test]
    async fn deleting_a_remote_key_forgets_its_builder_config() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let context = context_with_dirs(store.clone(), dir.path(), None);
        let settings = context.settings.clone();
        let app = router(context, TOKEN.to_string());
        let import =
            serde_json::json!({ "remote_keys": [{ "pubkey": pubkey_hex(1), "url": SIGNER }] });
        let (status, _) = send(app.clone(), authed("POST", "/eth/v1/remotekeys", import)).await;
        assert_eq!(status, StatusCode::OK);

        let uri = format!("/eth/v1/validator/{}/builder_config", pubkey_hex(1));
        let set = serde_json::json!({ "builders": [{ "url": "https://b.example" }] });
        let (status, _) = send(app.clone(), authed("POST", &uri, set)).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let pubkey = crate::beacon_node::dto::parse_pubkey(&pubkey_hex(1)).expect("key");
        assert!(settings.overrides(&pubkey).builder_config.is_some());
        // Persisted on the web3signer entry, which then still loads.
        let reloaded = ValidatorStore::load(dir.path()).expect("loads");
        assert_eq!(reloaded.remote_entries().len(), 1);

        let delete = serde_json::json!({ "pubkeys": [pubkey_hex(1)] });
        let (status, body) = send(app, authed("DELETE", "/eth/v1/remotekeys", delete)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(statuses(&body), ["deleted"]);
        assert_eq!(settings.overrides(&pubkey), Default::default());
    }

    #[tokio::test]
    async fn a_missing_url_falls_back_to_the_configured_signer_or_errors() {
        let dir = tempfile::tempdir().expect("temp dir");
        let with_default = router(
            context_with_dirs(
                Arc::new(RwLock::new(ValidatorStore::new())),
                dir.path(),
                Some(SIGNER),
            ),
            TOKEN.to_string(),
        );
        let (_, body) = send(
            with_default.clone(),
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [{ "pubkey": pubkey_hex(1) }] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["imported"]);
        let (_, body) = send(
            with_default,
            authed("GET", "/eth/v1/remotekeys", serde_json::json!({})),
        )
        .await;
        assert_eq!(body["data"][0]["url"], SIGNER);

        let other = tempfile::tempdir().expect("temp dir");
        let without_default = router(
            context_with_dirs(
                Arc::new(RwLock::new(ValidatorStore::new())),
                other.path(),
                None,
            ),
            TOKEN.to_string(),
        );
        let (_, body) = send(
            without_default,
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [{ "pubkey": pubkey_hex(1) }] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["error"]);
        assert!(
            body["data"][0]["message"]
                .as_str()
                .expect("message")
                .contains("--web3signer-url")
        );
        assert!(
            ValidatorStore::load(other.path())
                .expect("loads")
                .is_empty(),
            "an errored import persists nothing"
        );
    }

    #[tokio::test]
    async fn an_already_held_key_is_a_duplicate_whichever_route_holds_it() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut store = ValidatorStore::new();
        let local = store
            .insert_secret(
                "test",
                &hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
                    .expect("hex")
                    .try_into()
                    .expect("32 bytes"),
            )
            .expect("inserts");
        let store = Arc::new(RwLock::new(store));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), None),
            TOKEN.to_string(),
        );

        let import = |pubkey: String| {
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [{ "pubkey": pubkey, "url": SIGNER }] }),
            )
        };
        let (_, body) = send(app.clone(), import(pubkey_hex(1))).await;
        assert_eq!(statuses(&body), ["imported"]);
        let (_, body) = send(app.clone(), import(pubkey_hex(1))).await;
        assert_eq!(statuses(&body), ["duplicate"]);
        let (_, body) = send(app.clone(), import(encode_hex(&local.0))).await;
        assert_eq!(statuses(&body), ["duplicate"]);

        assert!(
            store.read().await.remote_url(&local).is_none(),
            "a duplicate must not replace the local key with a remote one"
        );

        // A repeat that names no URL, on a client with no default to fall
        // back on, or one that names a URL no signer could be at: the key is
        // held, and that is the whole answer.
        for repeat in [
            serde_json::json!({ "pubkey": pubkey_hex(1) }),
            serde_json::json!({ "pubkey": pubkey_hex(1), "url": "ftp://signer" }),
        ] {
            let request = authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [repeat] }),
            );
            let (_, body) = send(app.clone(), request).await;
            assert_eq!(statuses(&body), ["duplicate"], "got {body}");
        }
    }

    /// One signer under two spellings is one client, with one cap on its
    /// requests in flight, and the file holds the URL the requests go to.
    #[tokio::test]
    async fn two_spellings_of_one_signer_share_a_client() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), None),
            TOKEN.to_string(),
        );

        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [
                    { "pubkey": pubkey_hex(1), "url": SIGNER },
                    { "pubkey": pubkey_hex(2), "url": "https://Signer.Example:9000/ " },
                ] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["imported", "imported"], "got {body}");
        // And a third in a later request, against the client the store holds.
        let (_, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [
                    { "pubkey": pubkey_hex(3), "url": "HTTPS://SIGNER.EXAMPLE:9000" },
                ] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["imported"], "got {body}");

        let store = store.read().await;
        assert_eq!(store.remote_signers().len(), 1, "one signer, one client");
        let signers: Vec<_> = [1, 2, 3]
            .into_iter()
            .map(|byte| {
                let pubkey = parse_pubkey(&pubkey_hex(byte)).expect("pubkey");
                match store.signer(&pubkey).expect("held") {
                    crate::keys::SigningMethod::Web3Signer { signer } => signer,
                    crate::keys::SigningMethod::LocalKeystore { .. } => panic!("a remote key"),
                }
            })
            .collect();
        assert!(Arc::ptr_eq(&signers[0], &signers[1]));
        assert!(Arc::ptr_eq(&signers[0], &signers[2]));

        let on_disk = ValidatorDefinitions::open(dir.path()).expect("opens");
        for definition in &on_disk.0 {
            assert_eq!(
                definition.signing,
                SigningDefinition::Web3Signer {
                    url: SIGNER.to_string()
                }
            );
        }
    }

    #[tokio::test]
    async fn a_bad_url_is_an_error_for_that_key_alone() {
        let dir = tempfile::tempdir().expect("temp dir");
        let app = router(
            context_with_dirs(
                Arc::new(RwLock::new(ValidatorStore::new())),
                dir.path(),
                None,
            ),
            TOKEN.to_string(),
        );
        let (_, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [
                    { "pubkey": pubkey_hex(1), "url": "ftp://signer" },
                    { "pubkey": pubkey_hex(2), "url": SIGNER },
                ] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["error", "imported"]);
    }

    /// How long [`assert_refused_untouched`] gives a request to answer. A
    /// request refused before the definitions lock waits on nothing, and
    /// `tokio::time::timeout` looks at its deadline only while the request
    /// waits, so a refused request never runs into it, however loaded the
    /// machine. One that waits on the lock a test holds fails the test here
    /// instead of hanging it.
    const ANSWERED_WITHIN: std::time::Duration = std::time::Duration::from_millis(500);

    /// A `400` with the keymanager's JSON error body, answered within
    /// [`ANSWERED_WITHIN`], and nothing held: the store, and the definitions
    /// file, as they were before the request.
    async fn assert_refused_untouched(
        app: axum::Router,
        store: &SharedStore,
        dir: &std::path::Path,
        request: Request<Body>,
        held: &[u8],
    ) -> String {
        let (status, body) = tokio::time::timeout(ANSWERED_WITHIN, send(app, request))
            .await
            .expect("answered without waiting on the definitions lock");
        assert_eq!(status, StatusCode::BAD_REQUEST, "got {body}");
        let message = body["message"].as_str().expect("a JSON error message");
        let expected: Vec<BlsPubkey> = held
            .iter()
            .map(|&byte| parse_pubkey(&pubkey_hex(byte)).expect("pubkey"))
            .collect();
        let mut in_store = store.read().await.pubkeys();
        in_store.sort_by_key(|pubkey| pubkey.0);
        assert_eq!(in_store, expected, "the store is untouched");
        let mut on_disk = keys_on_disk(dir);
        on_disk.sort_by_key(|pubkey| pubkey.0);
        assert_eq!(on_disk, expected, "the definitions file is untouched");
        message.to_string()
    }

    /// One malformed pubkey refuses the whole import, its well-formed
    /// neighbours included: a pubkey is `0x` and 96 hex digits, so the 96
    /// digits without their prefix are refused too, though they decode, and
    /// so is `0x` and 96 characters one of which is not a hex digit. Each
    /// request is sent twice: with the definitions lock free, where an import
    /// of the well-formed key would show, and again while the test holds the
    /// lock, which a request refused before the lock is taken never waits on.
    #[tokio::test]
    async fn an_import_naming_a_malformed_pubkey_is_refused_whole() {
        let unprefixed = pubkey_hex(2).trim_start_matches("0x").to_string();
        assert!(
            parse_pubkey(&unprefixed).is_ok(),
            "decodes without the prefix"
        );
        for malformed in [
            "not-a-pubkey".to_string(),
            "0xnope".to_string(),
            unprefixed,
            format!("0X{}", hex::encode([2u8; 48])),
            format!("{}00", pubkey_hex(2)),
            format!("0x{}g", "a".repeat(95)),
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            let store = Arc::new(RwLock::new(ValidatorStore::new()));
            let context = context_with_dirs(store.clone(), dir.path(), None);
            let definitions_lock = context.definitions_lock.clone();
            let app = router(context, TOKEN.to_string());
            let request = || {
                authed(
                    "POST",
                    "/eth/v1/remotekeys",
                    serde_json::json!({ "remote_keys": [
                        { "pubkey": pubkey_hex(1), "url": SIGNER },
                        { "pubkey": malformed, "url": SIGNER },
                    ] }),
                )
            };
            let message =
                assert_refused_untouched(app.clone(), &store, dir.path(), request(), &[]).await;
            assert!(message.contains("remote_keys[1].pubkey"), "{message}");

            let _held = definitions_lock.lock().await;
            let message = assert_refused_untouched(app, &store, dir.path(), request(), &[]).await;
            assert!(message.contains("remote_keys[1].pubkey"), "{message}");
        }
    }

    /// One malformed pubkey refuses the whole delete: the well-formed key
    /// beside it stays held, in memory and on disk. `0x` and 96 characters
    /// one of which is not a hex digit is malformed too. Each request is sent
    /// twice: with the definitions lock free, where a delete of the
    /// well-formed key would show, and again while the test holds the lock,
    /// which a request refused before the lock is taken never waits on.
    #[tokio::test]
    async fn a_delete_naming_a_malformed_pubkey_is_refused_whole() {
        let unprefixed = pubkey_hex(2).trim_start_matches("0x").to_string();
        for malformed in [
            "not-a-pubkey".to_string(),
            "0xnothex".to_string(),
            unprefixed,
            format!("0x{}g", "a".repeat(95)),
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            let store = Arc::new(RwLock::new(ValidatorStore::new()));
            let context = context_with_dirs(store.clone(), dir.path(), None);
            let definitions_lock = context.definitions_lock.clone();
            let app = router(context, TOKEN.to_string());
            let (_, body) = import_keys(app.clone(), &[1, 2]).await;
            assert_eq!(statuses(&body), ["imported", "imported"]);

            let request = || {
                authed(
                    "DELETE",
                    "/eth/v1/remotekeys",
                    serde_json::json!({ "pubkeys": [pubkey_hex(1), malformed] }),
                )
            };
            let message =
                assert_refused_untouched(app.clone(), &store, dir.path(), request(), &[1, 2]).await;
            assert!(message.contains("pubkeys[1]"), "{message}");

            let _held = definitions_lock.lock().await;
            let message =
                assert_refused_untouched(app, &store, dir.path(), request(), &[1, 2]).await;
            assert!(message.contains("pubkeys[1]"), "{message}");
        }
    }

    /// A body that is not UTF-8 refuses the whole request with a JSON `400`
    /// that does not quote it, wherever its bytes sit: in a member the
    /// request does not define too, at the top or in a `remote_keys` entry,
    /// which the parser skips unread. Each request is one the route carries
    /// out but for those bytes.
    #[tokio::test]
    async fn a_body_that_is_not_utf8_is_refused_whole() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), None),
            TOKEN.to_string(),
        );
        let imports = [
            serde_json::json!({
                "remote_keys": [{ "pubkey": pubkey_hex(1), "url": SIGNER }],
                "note": NOT_UTF8,
            }),
            serde_json::json!({
                "remote_keys": [{ "pubkey": pubkey_hex(1), "url": SIGNER, "note": NOT_UTF8 }],
            }),
            serde_json::json!({
                "remote_keys": [{ "pubkey": pubkey_hex(1), "url": SIGNER }],
                "note": { "nested": [NOT_UTF8] },
            }),
        ];
        for body in &imports {
            let request = authed_bytes("POST", "/eth/v1/remotekeys", with_bytes_not_utf8(body));
            let message =
                assert_refused_untouched(app.clone(), &store, dir.path(), request, &[]).await;
            assert!(message.contains("UTF-8"), "{body}: {message}");
            assert!(!message.contains("quoted-back"), "{body}: {message}");
        }

        let (_, answer) = import_keys(app.clone(), &[1]).await;
        assert_eq!(statuses(&answer), ["imported"]);
        let deletes = [
            serde_json::json!({ "pubkeys": [pubkey_hex(1)], "note": NOT_UTF8 }),
            serde_json::json!({ "pubkeys": [pubkey_hex(1)], "note": [{ "nested": NOT_UTF8 }] }),
        ];
        for body in &deletes {
            let request = authed_bytes("DELETE", "/eth/v1/remotekeys", with_bytes_not_utf8(body));
            let message =
                assert_refused_untouched(app.clone(), &store, dir.path(), request, &[1]).await;
            assert!(message.contains("UTF-8"), "{body}: {message}");
            assert!(!message.contains("quoted-back"), "{body}: {message}");
        }
    }

    /// Both bodies are objects: an array carrying the same members by
    /// position is refused, at the top and inside `remote_keys` alike, and
    /// so is any other JSON value.
    #[tokio::test]
    async fn a_body_that_is_not_an_object_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), Some(SIGNER)),
            TOKEN.to_string(),
        );
        for body in [
            serde_json::json!([[{ "pubkey": pubkey_hex(1), "url": SIGNER }]]),
            serde_json::json!([[[pubkey_hex(1), SIGNER]]]),
            serde_json::json!({ "remote_keys": [[pubkey_hex(1), SIGNER]] }),
            serde_json::json!({ "remote_keys": [pubkey_hex(1)] }),
            serde_json::json!({ "remote_keys": [null] }),
            serde_json::json!(null),
            serde_json::json!("remote_keys"),
        ] {
            let request = authed("POST", "/eth/v1/remotekeys", body);
            assert_refused_untouched(app.clone(), &store, dir.path(), request, &[]).await;
        }

        let (_, body) = import_keys(app.clone(), &[1]).await;
        assert_eq!(statuses(&body), ["imported"]);
        for body in [
            serde_json::json!([[pubkey_hex(1)]]),
            serde_json::json!([pubkey_hex(1)]),
            serde_json::json!(null),
        ] {
            let request = authed("DELETE", "/eth/v1/remotekeys", body);
            assert_refused_untouched(app.clone(), &store, dir.path(), request, &[1]).await;
        }
    }

    /// An explicit `null`, or any other value that is not a string, is not an
    /// absent `url`: it is refused, never sent to `--web3signer-url`.
    #[tokio::test]
    async fn a_url_that_is_present_must_be_a_string() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), Some(SIGNER)),
            TOKEN.to_string(),
        );
        for url in [
            serde_json::Value::Null,
            serde_json::json!(9000),
            serde_json::json!([SIGNER]),
            serde_json::json!({ "url": SIGNER }),
        ] {
            let request = authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [
                    { "pubkey": pubkey_hex(1) },
                    { "pubkey": pubkey_hex(2), "url": url },
                ] }),
            );
            assert_refused_untouched(app.clone(), &store, dir.path(), request, &[]).await;
        }

        // The same request with the `url` left out imports both keys from
        // the configured signer.
        let (status, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [
                    { "pubkey": pubkey_hex(1) },
                    { "pubkey": pubkey_hex(2) },
                ] }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(statuses(&body), ["imported", "imported"]);
        assert_eq!(store.read().await.remote_entries().len(), 2);
    }

    /// The two routes partition the store: only a key's own route removes
    /// it. `DELETE /eth/v1/keystores` answers `error` for a remote key, which
    /// is still signing, with nothing exported for it.
    #[tokio::test]
    async fn each_route_deletes_only_its_own_keys() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), None),
            TOKEN.to_string(),
        );
        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [{ "pubkey": pubkey_hex(1), "url": SIGNER }] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["imported"]);

        let (_, body) = send(
            app.clone(),
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [pubkey_hex(1)] }),
            ),
        )
        .await;
        // `error`, not `not_found` or `not_active`: the key has a
        // slashing-protection record, but it is held, by the other route, and
        // still signing. Its record is not handed over as though the key were
        // gone.
        assert_eq!(statuses(&body), ["error"]);
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.contains("/eth/v1/remotekeys"), "{message}");
        let exported: serde_json::Value =
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("an interchange");
        assert_eq!(exported["data"], serde_json::json!([]), "got {exported}");
        assert_eq!(
            store.read().await.len(),
            1,
            "the keystores route left it alone"
        );
        assert_eq!(ValidatorStore::load(dir.path()).expect("loads").len(), 1);

        let (_, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/remotekeys",
                serde_json::json!({ "pubkeys": [pubkey_hex(1)] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["deleted"]);
        assert!(store.read().await.is_empty());
    }

    /// One request, many keys: each is judged against a single read of the
    /// file and comes off it in a single save. A key named twice is `deleted`
    /// the first time and gone the second, and a key this client never had
    /// is `not_found`.
    #[tokio::test]
    async fn a_delete_of_several_keys_judges_each_and_saves_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), Some(SIGNER)),
            TOKEN.to_string(),
        );
        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [
                    { "pubkey": pubkey_hex(1) },
                    { "pubkey": pubkey_hex(2) },
                    { "pubkey": pubkey_hex(3) },
                ] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["imported", "imported", "imported"]);

        let (_, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/remotekeys",
                serde_json::json!({ "pubkeys": [
                    pubkey_hex(1), pubkey_hex(9), pubkey_hex(2), pubkey_hex(1),
                ] }),
            ),
        )
        .await;
        assert_eq!(
            statuses(&body),
            ["deleted", "not_found", "deleted", "not_found"],
            "got {body}"
        );

        let kept = parse_pubkey(&pubkey_hex(3)).expect("pubkey");
        assert_eq!(store.read().await.pubkeys(), vec![kept]);
        let on_disk = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(on_disk.0.len(), 1);
        assert_eq!(on_disk.0[0].voting_public_key, pubkey_hex(3));
    }

    /// The file listing a remote entry for a key this process runs as a local
    /// one, which only a hand edit under a running client produces. The
    /// entry is this route's to remove, but the local key is not: it keeps
    /// signing, and it keeps the settings it proposes with. Since it keeps
    /// signing, the answer is an error and never `deleted`, however often
    /// the request names the key.
    #[tokio::test]
    async fn a_delete_leaves_a_local_key_under_the_same_pubkey_signing_and_says_so() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut store = ValidatorStore::new();
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let pubkey = store.insert_secret("test", &secret).expect("inserts");
        let hex = encode_hex(&pubkey.0);
        ValidatorDefinitions(vec![ValidatorDefinition {
            enabled: true,
            voting_public_key: hex.clone(),
            signing: SigningDefinition::Web3Signer {
                url: SIGNER.to_string(),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        }])
        .save(dir.path())
        .expect("saves");
        let store = Arc::new(RwLock::new(store));
        let context = context_with_dirs(store.clone(), dir.path(), None);
        let settings = context.settings.clone();
        let fee_recipient = ethlambda_types::beacon::primitives::H160([0xcd; 20]);
        settings.set_fee_recipient(&pubkey, fee_recipient);

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "DELETE",
                "/eth/v1/remotekeys",
                serde_json::json!({ "pubkeys": [hex, hex] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["error", "error"], "got {body}");
        for entry in body["data"].as_array().expect("data") {
            let message = entry["message"].as_str().expect("a message");
            assert!(message.contains("still signing"), "{message}");
            assert!(message.contains("/eth/v1/keystores"), "{message}");
        }

        let on_disk = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert!(on_disk.0.is_empty(), "the remote entry is off the file");
        assert!(
            store.read().await.contains(&pubkey),
            "the local key is the other route's and still signs"
        );
        assert_eq!(
            settings.fee_recipient(&pubkey),
            Some(fee_recipient),
            "a key that keeps proposing keeps its fee recipient"
        );
    }

    /// The mirror of the keystores route's case: the store holds the key
    /// through a signer while the file lists it as a local keystore. The
    /// delete stops the key signing and leaves the other route's entry
    /// alone, and since that entry would bring the key back at the next
    /// start, the answer is an error rather than `deleted`.
    #[tokio::test]
    async fn a_delete_does_not_report_gone_a_key_the_file_lists_as_local() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pubkey = parse_pubkey(&pubkey_hex(1)).expect("pubkey");
        let mut store = ValidatorStore::new();
        store.insert_remote(pubkey, SIGNER).expect("inserts");
        ValidatorDefinitions(vec![ValidatorDefinition {
            enabled: true,
            voting_public_key: pubkey_hex(1),
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: "keystore.json".into(),
                voting_keystore_password_path: "password.txt".into(),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        }])
        .save(dir.path())
        .expect("saves");
        let store = Arc::new(RwLock::new(store));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), None),
            TOKEN.to_string(),
        );

        let (_, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/remotekeys",
                serde_json::json!({ "pubkeys": [pubkey_hex(1)] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["error"], "got {body}");
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.contains("/eth/v1/keystores"), "{message}");
        assert!(
            store.read().await.is_empty(),
            "the remote key stops signing"
        );
        let on_disk = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(on_disk.0.len(), 1, "the local entry is not this route's");
        assert!(!on_disk.0[0].signing.is_remote());
    }

    /// A context over `dir` whose slashing protection is a real record there,
    /// for the chain `0x00..00`, and the handle to inspect it with.
    fn context_with_record(
        store: SharedStore,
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
        let mut context = context_with_dirs(store, dir, None);
        context.protection = crate::slashing_protection::SharedProtection::new(protection);
        let protection = context.protection.clone();
        (context, protection)
    }

    /// A remote key is registered in this client's slashing-protection record
    /// before it is loaded, as a local one is: the duty path checks every key
    /// against the record, and the next start refuses one that has none.
    #[tokio::test]
    async fn an_imported_remote_key_is_registered_for_slashing_protection() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let (context, protection) = context_with_record(store.clone(), dir.path());

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [{ "pubkey": pubkey_hex(1), "url": SIGNER }] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["imported"]);

        let pubkey = parse_pubkey(&pubkey_hex(1)).expect("valid");
        assert!(store.read().await.contains(&pubkey), "loaded");
        assert!(
            protection.lock().expect("lock").contains(&pubkey),
            "and registered"
        );
    }

    /// A registration that fails costs the request only: the entries it added
    /// come off the file again and no key is loaded. Left on the file, a key
    /// with no record would have the next start refuse the whole client.
    #[tokio::test]
    async fn a_failed_registration_rolls_the_remote_import_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let (context, protection) = context_with_record(store.clone(), dir.path());
        // A directory in the record's place makes the registration's rename
        // fail, whoever runs the test.
        let record = protection
            .lock()
            .expect("lock")
            .path()
            .expect("persisted")
            .to_path_buf();
        std::fs::remove_file(&record).expect("removes the record");
        std::fs::create_dir(&record).expect("a directory in its place");

        let (_, body) = send(
            router(context, TOKEN.to_string()),
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [
                    { "pubkey": pubkey_hex(1), "url": SIGNER },
                    { "pubkey": pubkey_hex(2), "url": SIGNER },
                ] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["error", "error"], "got {body}");
        assert!(
            body["data"][0]["message"]
                .as_str()
                .unwrap_or_default()
                .starts_with("not imported"),
            "got {body}"
        );
        assert!(store.read().await.is_empty(), "not loaded");
        assert!(
            ValidatorDefinitions::open(dir.path())
                .expect("opens")
                .0
                .is_empty(),
            "the next start finds no key to refuse"
        );
    }

    /// The import of `remote_keys` (pubkey bytes) through `app`, all on
    /// [`SIGNER`]: the status and the body.
    async fn import_keys(app: axum::Router, keys: &[u8]) -> (StatusCode, serde_json::Value) {
        let remote_keys: Vec<_> = keys
            .iter()
            .map(|&byte| serde_json::json!({ "pubkey": pubkey_hex(byte), "url": SIGNER }))
            .collect();
        send(
            app,
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": remote_keys }),
            ),
        )
        .await
    }

    /// The keys the definitions file in `dir` names.
    fn keys_on_disk(dir: &std::path::Path) -> Vec<BlsPubkey> {
        ValidatorDefinitions::open(dir)
            .expect("opens")
            .keyed()
            .map(|(pubkey, _)| pubkey)
            .collect()
    }

    /// A key named twice in one request is imported once: the second entry is
    /// a `duplicate` of the first, and the file holds one entry for it.
    #[tokio::test]
    async fn a_key_named_twice_is_imported_then_a_duplicate() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), None),
            TOKEN.to_string(),
        );

        let (status, body) = import_keys(app, &[1, 1]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(statuses(&body), ["imported", "duplicate"], "got {body}");

        let key = parse_pubkey(&pubkey_hex(1)).expect("valid");
        assert!(store.read().await.contains(&key));
        assert_eq!(keys_on_disk(dir.path()), [key], "one entry for the key");
    }

    /// A request naming a new key twice, whose save fails, leaves that key
    /// held nowhere, so both entries are the save's `error`: a `duplicate` for
    /// the second would tell the caller the key is in place. A key held
    /// before the request is still a `duplicate`.
    #[tokio::test]
    async fn a_failed_save_fails_a_repeated_key_and_leaves_a_held_one_duplicate() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), None),
            TOKEN.to_string(),
        );
        let (_, body) = import_keys(app.clone(), &[2]).await;
        assert_eq!(statuses(&body), ["imported"]);
        // The save writes a sibling `.tmp` first and renames it over the
        // file: a directory at that path fails the save before the file is
        // replaced, so the file still opens and still names the held key.
        std::fs::create_dir(dir.path().join(format!(
            "{}.tmp",
            crate::keys::definitions::DEFINITIONS_FILE
        )))
        .expect("a directory at the temporary path");

        let (status, body) = import_keys(app, &[1, 1, 2]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            statuses(&body),
            ["error", "error", "duplicate"],
            "got {body}"
        );
        assert_eq!(
            body["data"][1]["message"], body["data"][0]["message"],
            "the repeat answers with its entry's error"
        );

        let (new, held) = (
            parse_pubkey(&pubkey_hex(1)).expect("valid"),
            parse_pubkey(&pubkey_hex(2)).expect("valid"),
        );
        assert!(!store.read().await.contains(&new), "not loaded");
        assert!(store.read().await.contains(&held));
        assert_eq!(keys_on_disk(dir.path()), [held], "not saved");
    }

    /// The same for a registration that fails and is rolled back: the
    /// repeated key's entries both answer the rollback's `error`, and the
    /// held key `duplicate`.
    #[tokio::test]
    async fn a_failed_registration_fails_a_repeated_key_and_leaves_a_held_one_duplicate() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let (context, protection) = context_with_record(store.clone(), dir.path());
        let app = router(context, TOKEN.to_string());
        let (_, body) = import_keys(app.clone(), &[2]).await;
        assert_eq!(statuses(&body), ["imported"]);
        // As in `a_failed_registration_rolls_the_remote_import_back`.
        let record = protection
            .lock()
            .expect("lock")
            .path()
            .expect("persisted")
            .to_path_buf();
        std::fs::remove_file(&record).expect("removes the record");
        std::fs::create_dir(&record).expect("a directory in its place");

        let (status, body) = import_keys(app, &[1, 1, 2]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            statuses(&body),
            ["error", "error", "duplicate"],
            "got {body}"
        );
        for entry in 0..2 {
            assert!(
                body["data"][entry]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with("not imported"),
                "got {body}"
            );
        }

        let (new, held) = (
            parse_pubkey(&pubkey_hex(1)).expect("valid"),
            parse_pubkey(&pubkey_hex(2)).expect("valid"),
        );
        assert!(!store.read().await.contains(&new), "not loaded");
        assert!(store.read().await.contains(&held));
        assert_eq!(keys_on_disk(dir.path()), [held], "the entry is rolled back");
    }

    /// A remote entry still on disk after a failed delete must not be
    /// `not_found`, for the reason the keystores route's is not: an operator
    /// who reads `not_found` moves the key elsewhere, and the next restart
    /// brings it back here too.
    #[tokio::test]
    async fn a_remote_key_still_on_disk_is_not_reported_not_found() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path(), None),
            TOKEN.to_string(),
        );
        let (_, body) = send(
            app.clone(),
            authed(
                "POST",
                "/eth/v1/remotekeys",
                serde_json::json!({ "remote_keys": [{ "pubkey": pubkey_hex(1), "url": SIGNER }] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["imported"]);

        // Gone from memory, still on disk.
        let pubkey = parse_pubkey(&pubkey_hex(1)).expect("pubkey");
        assert!(store.write().await.remove(&pubkey));

        let (_, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/remotekeys",
                serde_json::json!({ "pubkeys": [pubkey_hex(1)] }),
            ),
        )
        .await;
        assert_eq!(statuses(&body), ["deleted"]);
        assert!(ValidatorStore::load(dir.path()).expect("loads").is_empty());
    }
}
