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
//! A leanXMSS key's history is an EIP-8559 interchange (version 6), which
//! also names the leaves the key used: `POST` takes one and moves the PQ leaf
//! record past those leaves along with the record, before any key is touched,
//! and refuses a version 5 history naming a leanXMSS key. `DELETE` hands a
//! leanXMSS key's history over as version 6, with one range from leaf `0` to
//! the leaf below the key's next one, read after its signatures ended. One
//! answer carries one interchange, so a `DELETE` naming both BLS and leanXMSS
//! keys deletes nothing. A leanXMSS key whose leaves this client never
//! recorded is left out of the interchange, with a message, rather than
//! named with no range, which would say it used none; it is still `deleted`,
//! and the other keys of the request are answered as usual.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::{Json, extract::State};
use ethlambda_types::beacon::primitives::BlsPubkey;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::Error;
use crate::beacon_node::dto::{encode_hex, parse_pubkey};
use crate::http_api::KeymanagerContext;
use crate::keys::keystore::Keystore;
use crate::keys::{SigningDefinition, ValidatorDefinition, ValidatorDefinitions, ValidatorStore};
use crate::proposer_settings::Overrides;
use crate::secure_fs;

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
    pub derivation_path: Option<String>,
    pub readonly: bool,
}

#[derive(Deserialize)]
pub struct ImportRequest {
    pub keystores: Vec<String>,
    /// Zeroized on drop, the same guarantee `Keystore::decrypt`'s output
    /// already gets: this holds every plaintext password in the request in
    /// memory until decryption runs, and a plain `Vec<String>` would leave
    /// those bytes sitting in the allocator's freed memory afterwards.
    pub passwords: Zeroizing<Vec<String>>,
    /// An EIP-3076 interchange, or an EIP-8559 one for leanXMSS keys,
    /// written before any key is saved; see the
    /// module documentation.
    #[serde(default)]
    pub slashing_protection: Option<String>,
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
            .field("slashing_protection", &self.slashing_protection.is_some())
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub data: Vec<KeyStatus>,
}

#[derive(Debug, Serialize)]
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

#[derive(Debug, Deserialize)]
pub struct DeleteRequest {
    pub pubkeys: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct DeleteResponse {
    pub data: Vec<KeyStatus>,
    /// The deleted keys' records, as a minimal EIP-3076 interchange, or an
    /// EIP-8559 one for leanXMSS keys. See the module documentation.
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

pub async fn import(
    State(context): State<KeymanagerContext>,
    Json(mut request): Json<ImportRequest>,
) -> Json<StatusResponse> {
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
        return Json(StatusResponse { data });
    }

    // The history is parsed once, off every lock, and written before any key
    // is touched, so a request whose history is refused imports no key at
    // all, and no key can be saved ahead of the history it came with (see the
    // module documentation for the crash that ordering closes). Parsed on the
    // blocking pool: a complete-format interchange runs to tens of megabytes
    // (see `KEYMANAGER_BODY_LIMIT`), and the executor thread this handler
    // runs on also drives the duty services.
    let history = match request.slashing_protection.take() {
        None => None,
        Some(interchange) => {
            let staged = tokio::task::spawn_blocking(move || {
                crate::slashing_protection::SlashingProtection::stage(&interchange)
            })
            .await
            .unwrap_or_else(|err| {
                Err(Error::SlashingProtection {
                    path: "interchange".to_string(),
                    reason: format!("could not be parsed: {err}"),
                })
            });
            let written = match staged {
                Ok(staged) => {
                    let staged = Arc::new(staged);
                    let absorbed = staged.clone();
                    let validators_dir = context.validators_dir.clone();
                    crate::slashing_protection::blocking(&context.protection, move |protection| {
                        raise_imported_leaves(protection, &validators_dir, &absorbed)?;
                        protection.absorb(Some(&absorbed), &[])
                    })
                    .await
                    .map(|absorbed| (staged, absorbed))
                }
                Err(err) => Err(err),
            };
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
                    return Json(StatusResponse { data });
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
            return Json(StatusResponse { data });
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
    let mut held_remotely: HashSet<BlsPubkey> = context
        .store
        .read()
        .await
        .remote_entries()
        .into_iter()
        .map(|(pubkey, _)| pubkey)
        .collect();
    held_remotely.extend(
        definitions
            .keyed()
            .filter(|(_, definition)| definition.signing.is_remote())
            .map(|(pubkey, _)| pubkey),
    );
    let mut prepared = Vec::with_capacity(request.keystores.len());
    for (position, json) in request.keystores.iter().enumerate() {
        let password = request.passwords.get(position).map(String::as_str);
        prepared.push(prepare_import(
            &context,
            &held_remotely,
            &mut definitions,
            json,
            password,
        ));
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
        .filter_map(|result| result.as_ref().ok().map(|(pubkey, _, _, _, _)| *pubkey))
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
                .filter_map(|result| {
                    result
                        .as_ref()
                        .ok()
                        .map(|(pubkey, _, overwritten, _, _)| (*pubkey, overwritten))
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
    let mut store = context.store.write().await;
    let mut registered_pq = Vec::new();
    let data = prepared
        .into_iter()
        .map(|result| match (result, &registration) {
            (Ok((pubkey, decrypted, _, overrides, prepared_pq)), Ok(_)) => {
                let held = store.contains(&pubkey);
                let status = finish_import(&mut store, pubkey, decrypted);
                // The file holds this key's entry, enabled, with these
                // overrides, so the settings must hold them too. For a key
                // already loaded this changes nothing. For an entry this
                // import enables (one that was disabled, or one a failed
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
                    // duty loop never sees the key before it is checked. Not
                    // for a key this process already held (a password
                    // rotation re-imports one): it never left, and checking
                    // it again would only cost it two to three epochs.
                    if !held && let Some(doppelganger) = context.signing.doppelganger() {
                        doppelganger.register_now(pubkey, &context.clock);
                    }
                    // A registered PQ key signs, so it is registered only
                    // now, under the store's write guard with the insert and
                    // the check above. An import that failed before this, or
                    // whose request went away at an await, drops its key
                    // unregistered: no signer ever saw it. A key this process
                    // already held keeps the PQ key it has, VRF tree and all
                    // (see `crate::pq::register_prepared`).
                    if let Some(prepared) = prepared_pq {
                        let (handle, _) = crate::pq::register_prepared(prepared);
                        registered_pq.push(handle);
                    }
                }
                status
            }
            (Ok((pubkey, _, _, _, _)), Err(err)) => unregistered_status(
                before.contains_key(&pubkey),
                Undone::of(&rolled_back, &pubkey),
                err,
            ),
            (Err(status), _) => status,
        })
        .collect();
    drop(store);
    drop(_definitions_guard);

    // A PQ validator key proposes only once it has its VRF tree, which a key
    // loaded at startup is given then, and an imported one is given now, in
    // the background, behind the keys asked for before it: without it, the
    // key's every proposal would be missed until a restart. Asked for after
    // the guards are released, since the preparation takes neither. One that
    // holds its tree already, or is deleted before its turn, costs nothing
    // (see `crate::VrfTrees`).
    if !registered_pq.is_empty()
        && let Some(vrf_trees) = &context.vrf_trees
    {
        vrf_trees.prepare(registered_pq);
    }

    Json(StatusResponse { data })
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

/// One key of an import that reached the disk: the key, its decrypted
/// material, what its keystore and password files replaced, the overrides its
/// definitions entry carries, which are seeded once the key is in the store,
/// and a PQ keystore's derived key, which is registered to sign only then.
type Persisted = (
    BlsPubkey,
    crate::keys::keystore::DecryptedKeystore,
    Overwritten,
    Overrides,
    Option<crate::pq::PreparedPqKey>,
);

/// Move the leaf record past every leaf an EIP-8559 history says its
/// leanXMSS keys used: the leaf half of the history, which the
/// slashing-protection record does not hold. Nothing for an EIP-3076
/// history. Called with the record held, before the history is written into
/// it and before any key of the request is touched, once the history's chain
/// is checked: a failure between the two costs leaves, or leaves a key with
/// no record, rather than registering a key whose used leaves it would sign
/// at. The leaf record is opened here when no PQ key has opened it yet, as a
/// PQ keystore's import would.
fn raise_imported_leaves(
    protection: &crate::slashing_protection::SlashingProtection,
    validators_dir: &Path,
    staged: &crate::slashing_protection::StagedHistory,
) -> crate::Result<()> {
    if staged.leaf_watermarks().is_empty() {
        return Ok(());
    }
    protection.check_staged(staged)?;
    let moved = crate::pq::raise_leaf_watermarks(validators_dir, staged.leaf_watermarks())
        .map_err(|source| Error::Io {
            path: validators_dir
                .join(crate::pq::LEAF_RECORD_FILE)
                .display()
                .to_string(),
            source,
        })?;
    info!(
        keys = moved,
        "Moved the PQ leaf record past the leaves the imported history used"
    );
    Ok(())
}

/// Decrypt one keystore and persist it to disk: everything an import can do
/// before it needs the store's write lock and its slashing-protection record.
fn prepare_import(
    context: &KeymanagerContext,
    held_remotely: &HashSet<BlsPubkey>,
    definitions: &mut ValidatorDefinitions,
    json: &str,
    password: Option<&str>,
) -> std::result::Result<Persisted, KeyStatus> {
    let Some(password) = password else {
        return Err(KeyStatus::error("no password supplied for this keystore"));
    };

    let keystore = Keystore::from_json(json).map_err(KeyStatus::error)?;
    let decrypted = keystore.decrypt_any(password).map_err(KeyStatus::error)?;
    let pubkey = match &decrypted {
        crate::keys::keystore::DecryptedKeystore::Bls(secret) => {
            ValidatorStore::derive_pubkey(secret).map_err(KeyStatus::error)?
        }
        crate::keys::keystore::DecryptedKeystore::PqAccount { pubkey, path, .. } => {
            if let Some(parsed) = path
                && parsed.chain_id != context.signing.config().deposit_chain_id
            {
                return Err(KeyStatus::error(format!(
                    "keystore path is for chain_id {}, but this network's DEPOSIT_CHAIN_ID is {}",
                    parsed.chain_id,
                    context.signing.config().deposit_chain_id
                )));
            }
            BlsPubkey(
                ethlambda_types::beacon::primitives::XmssPubkey(*pubkey)
                    .to_request_key()
                    .0,
            )
        }
    };

    // Checked before the PQ leaf record is opened or the PQ key derived
    // below, so a refused import does neither. A key a remote signer holds
    // must never be registered here too (see `import`): two signers would
    // each spend its one-time leaves.
    if held_remotely.contains(&pubkey) {
        return Err(KeyStatus::duplicate());
    }

    // A PQ key is derived and checked against the keystore here, off the
    // store's lock, but not registered: a registered key signs, so it is
    // registered only once the key is in the store (see `import`).
    let prepared_pq = match &decrypted {
        crate::keys::keystore::DecryptedKeystore::Bls(_) => None,
        crate::keys::keystore::DecryptedKeystore::PqAccount {
            account_seed,
            pubkey: xmss_pubkey,
            path,
        } => {
            // Opened before the key can sign, so the key never meets a closed
            // record: a client started with no PQ key has none open yet, and
            // with none open every leaf claim is refused.
            crate::pq::open_leaf_record(&context.validators_dir).map_err(|err| {
                KeyStatus::error(format!("could not open the PQ leaf record: {err}"))
            })?;
            let prepared = crate::pq::derive_account(
                account_seed,
                Keystore::pq_role(*path),
                Some(*xmss_pubkey),
                Some(pubkey),
                None,
                None,
            )
            .map_err(KeyStatus::error)?;
            Some(prepared)
        }
    };

    let (overwritten, overrides) =
        persist_import(context, definitions, &pubkey, json, password).map_err(KeyStatus::error)?;

    Ok((pubkey, decrypted, overwritten, overrides, prepared_pq))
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
fn finish_import(
    store: &mut ValidatorStore,
    pubkey: BlsPubkey,
    decrypted: crate::keys::keystore::DecryptedKeystore,
) -> KeyStatus {
    let inserted = match decrypted {
        crate::keys::keystore::DecryptedKeystore::Bls(secret) => {
            store.insert_secret("keymanager import", &secret)
        }
        crate::keys::keystore::DecryptedKeystore::PqAccount {
            account_seed,
            pubkey: xmss_pubkey,
            path,
        } => Ok(store.insert_pq_account(pubkey, account_seed, Some(xmss_pubkey), path)),
    };
    match inserted {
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
    // `--secrets-dir` defaults to `<validators-dir>/secrets`, which nothing
    // has created in a validators directory that started empty: the first
    // import there used to fail on the password file.
    secure_fs::create_private_dir_all(&context.secrets_dir).map_err(|source| Error::Io {
        path: context.secrets_dir.display().to_string(),
        source,
    })?;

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
    // file, so re-importing the same key (rotating its password, or simply
    // retrying) behaves exactly as a plain `std::fs::write` would; it only
    // refuses to follow a symlink planted at the path ahead of time.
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
    enum Undo {
        Appended,
        Replaced {
            index: usize,
            previous: ValidatorDefinition,
        },
    }

    let undo = match position {
        Some(index) => {
            // A re-imported key keeps the fee recipient, graffiti and gas
            // limit its entry held: only the keystore and password move.
            let definition = definition.with_overrides_of(&definitions.0[index]);
            Undo::Replaced {
                index,
                previous: std::mem::replace(&mut definitions.0[index], definition),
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
                Undo::Replaced { index, previous } => definitions.0[index] = previous,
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

pub async fn delete(
    State(context): State<KeymanagerContext>,
    Json(request): Json<DeleteRequest>,
) -> Json<DeleteResponse> {
    // Taken before `store`'s write lock, the same order `import` uses, so the
    // two handlers never deadlock against each other. See
    // `KeymanagerContext::definitions_lock`: this is what makes the read and
    // save of the definitions file in `delete_keys` and a concurrent import's
    // own open-mutate-save cycle mutually exclusive, rather than racing to
    // overwrite the file.
    let _definitions_guard = context.definitions_lock.lock().await;

    // One answer carries one interchange, and a BLS key's history (EIP-3076)
    // and a leanXMSS key's (EIP-8559) are two formats: a request naming both
    // kinds deletes nothing, rather than deleting keys whose history the
    // answer could not carry.
    let kinds: Vec<bool> = request
        .pubkeys
        .iter()
        .filter_map(|text| parse_pubkey(text).ok())
        .map(|pubkey| crate::slashing_protection::is_leanxmss_key(&pubkey))
        .collect();
    let leanxmss = kinds.first().copied().unwrap_or(false);
    if kinds.iter().any(|kind| *kind != leanxmss) {
        let message = "the request names both BLS and leanXMSS keys, whose slashing-protection \
                       histories are two interchange formats (EIP-3076 and EIP-8559) one answer \
                       cannot carry together: delete each kind in a request of its own";
        warn!("Refusing a delete that names both BLS and leanXMSS keys");
        return Json(DeleteResponse {
            data: request
                .pubkeys
                .iter()
                .map(|_| KeyStatus::error(message))
                .collect(),
            slashing_protection: String::new(),
        });
    }

    // A key of the other route comes back without its pubkey, so nothing
    // below exports its record or reports it `not_active` while a remote
    // signer still signs with it.
    let results = delete_keys(&context, &request.pubkeys, Origin::Local, judge_delete).await;

    // A PQ signature counted before its key left the store is made before this answers.
    // Otherwise the operator is told the key is gone while this process still signs with it.
    // Its leaf is in the leaf record already, claimed before the signature began.
    // None begins once the wait starts: `judge_delete` took each key's PQ key
    // out of the registry, under its write lock, and a signature is counted
    // at its key's lookup there, under the read lock.
    let gone: Vec<BlsPubkey> = {
        let store = context.store.read().await;
        results
            .iter()
            .filter_map(|(pubkey, _)| *pubkey)
            .filter(|pubkey| !store.contains(pubkey))
            .collect()
    };
    let results = match crate::pq::finish_signatures(gone.clone()).await {
        Ok(()) => results,
        // With the wait not confirmed, a signature of these keys may still be
        // under way. So none is answered `deleted`, and none has its history
        // handed over below, which goes only with `deleted` and `not_found`: a
        // key run elsewhere on that history could sign at the same leaf again.
        Err(err) => {
            warn!(%err, keys = gone.len(), "Could not confirm that deleted keys' PQ signatures ended");
            let message = format!(
                "the key was removed, but its PQ signatures under way could not be confirmed \
                 to have ended: {err}"
            );
            results
                .into_iter()
                .map(|(pubkey, status)| match pubkey {
                    Some(key) if gone.contains(&key) => (pubkey, KeyStatus::error(&message)),
                    _ => (pubkey, status),
                })
                .collect()
        }
    };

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
    let validators_dir = context.validators_dir.clone();
    let exported = crate::slashing_protection::blocking(&context.protection, move |protection| {
        let pubkeys: Vec<BlsPubkey> = requested.iter().flatten().copied().collect();
        // leanXMSS keys come out as EIP-8559, with the leaves they used: read
        // after their signatures ended (`finish_signatures` above), so every
        // leaf this process took for them is below the watermark.
        let (interchange, without_leaves) = if leanxmss {
            let watermarks =
                crate::pq::leaf_watermarks_in(&validators_dir, &pubkeys).map_err(|source| {
                    Error::Io {
                        path: validators_dir
                            .join(crate::pq::LEAF_RECORD_FILE)
                            .display()
                            .to_string(),
                        source,
                    }
                })?;
            let export =
                protection.export_leanxmss(&pubkeys, |pubkey| watermarks.get(pubkey).copied())?;
            (export.interchange, export.without_leaves)
        } else {
            (protection.export(&pubkeys)?, Vec::new())
        };
        // A key the interchange leaves out has no history attached, so it is
        // not `not_active`, whatever the record holds.
        let recorded: Vec<bool> = requested
            .iter()
            .map(|pubkey| {
                pubkey.is_some_and(|pubkey| {
                    protection.contains(&pubkey) && !without_leaves.contains(&pubkey)
                })
            })
            .collect();
        Ok((interchange, recorded, without_leaves))
    })
    .await;
    let (slashing_protection, recorded, without_leaves) = match exported {
        Ok(exported) => exported,
        Err(err) => {
            // With the record unreadable, nothing here can tell a key with no
            // history from one whose history could not be read, so every key
            // that parsed becomes an error, as Prysm answers: a `not_found`
            // here would tell a migrator there is nothing to carry. A
            // malformed pubkey keeps its own error. The deletions themselves
            // already happened and are not undone: the keys' records are
            // kept, so a retry answers `not_active` with their history. The
            // field is required, so it carries an empty string rather than
            // an interchange that would read as "nothing signed".
            warn!(%err, "Deleted keys whose slashing-protection history could not be exported");
            let message = format!("slashing_protection could not be exported: {err}");
            let data = results
                .into_iter()
                .map(|(pubkey, status)| match pubkey {
                    Some(_) => KeyStatus::error(&message),
                    None => status,
                })
                .collect();
            return Json(DeleteResponse {
                data,
                slashing_protection: String::new(),
            });
        }
    };

    // `not_active`: not held here, but with a record, which the response
    // carries. The specification's word for "gone, history attached". A
    // leanXMSS key whose leaves this client never recorded keeps its status
    // (`deleted`, or `not_found`: no history can be returned), and is left
    // out of the interchange rather than named in it with no leaf range,
    // which would say it used none: absent, it is a key the importer knows
    // nothing of. The message says so.
    let data = results
        .into_iter()
        .zip(recorded)
        .map(|((pubkey, status), recorded)| {
            if status.status == "not_found" && recorded {
                KeyStatus {
                    status: "not_active".to_string(),
                    message: None,
                }
            } else if pubkey.is_some_and(|pubkey| without_leaves.contains(&pubkey)) {
                KeyStatus {
                    message: Some(
                        "this client holds no record of the leaves the leanXMSS key used, so \
                         slashing_protection leaves the key out rather than say it used none"
                            .to_string(),
                    ),
                    ..status
                }
            } else {
                status
            }
        })
        .collect();

    Json(DeleteResponse {
        data,
        slashing_protection,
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
    // Its PQ key is unregistered too: a registered key signs every duty of its handle.
    // A remote signer given the key later would otherwise sign beside it.
    // The leaves it spent stay in the leaf record.
    crate::pq::unregister(pubkey);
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
    /// The other route's key: `not_found` here, with nothing more said or
    /// exported about it.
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
                Judged::OtherRoutes => return (None, KeyStatus::not_found()),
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
            vrf_trees: None,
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
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request")
    }

    #[tokio::test]
    async fn a_request_without_a_token_is_rejected() {
        let request = Request::builder()
            .uri("/eth/v1/keystores")
            .body(Body::empty())
            .expect("request");
        let (status, _) = send(app(), request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_request_with_the_wrong_token_is_rejected() {
        let request = Request::builder()
            .uri("/eth/v1/keystores")
            .header("authorization", "Bearer wrong")
            .body(Body::empty())
            .expect("request");
        let (status, _) = send(app(), request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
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
        assert_eq!(status, StatusCode::UNAUTHORIZED);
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

    /// Held by each test that imports [`pq_test_keystore`]: they share its
    /// key, and the validators directory they import into.
    static PQ_KEYSTORE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// The account seed of [`pq_test_keystore`].
    const PQ_TEST_SEED: [u8; 32] = [0x5e; 32];

    /// A PQ keystore under [`PASSWORD`], and its key's handle. Its own account
    /// seed rather than the ERC-8519 test vector's: other tests assert that the
    /// vector's key is never registered, and these tests register this one.
    fn pq_test_keystore() -> &'static (String, BlsPubkey) {
        static KEYSTORE: std::sync::OnceLock<(String, BlsPubkey)> = std::sync::OnceLock::new();
        KEYSTORE.get_or_init(|| pq_keystore_of(&PQ_TEST_SEED))
    }

    /// The account seed of [`other_pq_test_keystore`].
    const OTHER_PQ_TEST_SEED: [u8; 32] = [0x5f; 32];

    /// [`pq_test_keystore`] for a second key, under the same [`PQ_KEYSTORE`]
    /// guard.
    fn other_pq_test_keystore() -> &'static (String, BlsPubkey) {
        static KEYSTORE: std::sync::OnceLock<(String, BlsPubkey)> = std::sync::OnceLock::new();
        KEYSTORE.get_or_init(|| pq_keystore_of(&OTHER_PQ_TEST_SEED))
    }

    /// The account seed of [`unsigned_pq_test_keystore`]: one no other test
    /// in this crate derives a key from, since the leaf record is the
    /// process's and a key is the same whoever registers it.
    const UNSIGNED_PQ_TEST_SEED: [u8; 32] = [0xc3; 32];

    /// [`pq_test_keystore`] for a third key, under the same [`PQ_KEYSTORE`]
    /// guard, that no test signs with or spends a leaf of: its leaves stay
    /// unrecorded in this process's leaf record.
    fn unsigned_pq_test_keystore() -> &'static (String, BlsPubkey) {
        static KEYSTORE: std::sync::OnceLock<(String, BlsPubkey)> = std::sync::OnceLock::new();
        KEYSTORE.get_or_init(|| pq_keystore_of(&UNSIGNED_PQ_TEST_SEED))
    }

    /// A PQ keystore under [`PASSWORD`] of the account `seed`, and its key's
    /// handle.
    fn pq_keystore_of(seed: &[u8; 32]) -> (String, BlsPubkey) {
        let json = crate::keys::keystore::tests::pq_keystore_json(seed, PASSWORD);
        let keystore: serde_json::Value = serde_json::from_str(&json).expect("parses");
        let pubkey = hex::decode(keystore["pubkey"].as_str().expect("a string")).expect("hex");
        let pubkey =
            ethlambda_types::beacon::primitives::XmssPubkey(pubkey.try_into().expect("40 bytes"));
        (json, pubkey.to_request_key())
    }

    /// [`pq_test_keystore`]'s key, unregistered, and with the files an import
    /// of it leaves in the shared validators directory removed, when created
    /// and when dropped. So a test starts from a clean directory and an
    /// unregistered key, and leaves them so even when it fails.
    struct PqTestKey(BlsPubkey);

    impl PqTestKey {
        fn new() -> Self {
            Self::of(pq_test_keystore().1)
        }

        /// The same for the key `handle`.
        fn of(handle: BlsPubkey) -> Self {
            let key = Self(handle);
            key.clean();
            key
        }

        fn clean(&self) {
            crate::pq::unregister(&self.0);
            let dir = crate::pq::test_leaf_record_dir();
            let _ = std::fs::remove_file(pq_vrf_tree_file(self.0));
            let keystore = dir.join(format!("{}.json", encode_hex(&self.0.0)));
            // A keystore file, or the directory a test put in its place.
            let _ = std::fs::remove_file(&keystore);
            let _ = std::fs::remove_dir(&keystore);
            let _ = std::fs::remove_file(dir.join(crate::keys::definitions::DEFINITIONS_FILE));
        }
    }

    impl Drop for PqTestKey {
        fn drop(&mut self) {
            self.clean();
        }
    }

    /// A context for importing [`pq_test_keystore`]. Its validators directory
    /// is the one this process's leaf record is open in: a PQ import opens the
    /// record in its validators directory, and a process keeps one record. Its
    /// password files go to `secrets`.
    fn pq_context(store: SharedStore, secrets: &std::path::Path) -> KeymanagerContext {
        crate::pq::open_test_leaf_record();
        let mut context = context_with_dirs(store, crate::pq::test_leaf_record_dir());
        context.secrets_dir = secrets.to_path_buf();
        context
    }

    /// Where `pubkey`'s VRF tree is stored in the validators directory
    /// [`pq_context`] imports into.
    fn pq_vrf_tree_file(pubkey: BlsPubkey) -> std::path::PathBuf {
        crate::pq::test_leaf_record_dir()
            .join(crate::pq::VRF_TREE_DIRECTORY)
            .join(format!("{}.bin", encode_hex(&pubkey.0)))
    }

    /// The VRF state record [`pq_test_keystore`]'s key gets its tree from.
    /// Made once, as it takes seconds to hash.
    fn pq_test_vrf_state() -> &'static [u8] {
        static RECORD: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        RECORD.get_or_init(|| {
            let vrf_seed = ethlambda_crypto::pq_keys::vrf_seed(&PQ_TEST_SEED);
            crate::pq::tests::stand_in_state_record(vrf_seed)
        })
    }

    /// [`pq_test_vrf_state`] for [`other_pq_test_keystore`]'s key.
    fn other_pq_test_vrf_state() -> &'static [u8] {
        static RECORD: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        RECORD.get_or_init(|| {
            let vrf_seed = ethlambda_crypto::pq_keys::vrf_seed(&OTHER_PQ_TEST_SEED);
            crate::pq::tests::stand_in_state_record(vrf_seed)
        })
    }

    /// Whether `pubkey`'s VRF tree proves slot 9's secret to the root its
    /// state `record` holds.
    fn proves_by_record(pubkey: &BlsPubkey, record: &[u8]) -> bool {
        let slot = 9;
        let Ok(proof) = crate::pq::vrf_proof(pubkey, slot) else {
            return false;
        };
        let Ok(values) = <[ethlambda_types::beacon::primitives::Bytes40;
            ethlambda_types::beacon::constants::VRF_TREE_DEPTH + 1]>::try_from(
            proof
        ) else {
            return false;
        };
        let Some(root) =
            record.first_chunk::<{ ethlambda_types::beacon::constants::VRF_ROOT_SIZE }>()
        else {
            return false;
        };
        let root = ethlambda_types::beacon::primitives::VrfRoot(*root);
        ethlambda_crypto::lean_vrf::verify_proof(
            &root,
            slot,
            &ethlambda_crypto::lean_vrf::proof_from_values(&values),
        )
    }

    /// A [`pq_context`] that prepares an imported key's VRF tree, as a
    /// running client does: from a state file holding [`pq_test_vrf_state`]
    /// at index 0 and [`other_pq_test_vrf_state`] at index 1, the indices
    /// [`pq_vrf_node`] gives the two keys. Returns the preparation's handle
    /// and the directory holding the state file.
    fn pq_vrf_context(
        store: SharedStore,
        secrets: &std::path::Path,
        node: Arc<crate::beacon_node::mock::MockBeaconNode>,
    ) -> (KeymanagerContext, crate::VrfTrees, tempfile::TempDir) {
        let states = tempfile::tempdir().expect("temp dir");
        let state_file = states.path().join("states.vrf");
        let records = [pq_test_vrf_state(), other_pq_test_vrf_state()].concat();
        std::fs::write(&state_file, records).expect("writes the state file");
        let vrf_trees = crate::VrfTrees::start(
            crate::pq::test_leaf_record_dir().to_path_buf(),
            Some(state_file.display().to_string()),
            node,
        );
        let mut context = pq_context(store, secrets);
        context.vrf_trees = Some(vrf_trees.clone());
        (context, vrf_trees, states)
    }

    /// A beacon node that knows [`pq_test_keystore`]'s key as validator 0 and
    /// [`other_pq_test_keystore`]'s as validator 1, answering their indices
    /// only as `gate` hands out permits.
    fn pq_vrf_node(gate: Arc<tokio::sync::Semaphore>) -> crate::beacon_node::mock::MockBeaconNode {
        let mut node =
            crate::beacon_node::mock::MockBeaconNode::new().with_validator_indices_gate(gate);
        node.validators = [pq_test_keystore().1, other_pq_test_keystore().1]
            .into_iter()
            .zip(0..)
            .map(|(pubkey, index)| crate::beacon_node::ValidatorEntry {
                index,
                pubkey,
                status: "active_ongoing".to_string(),
                slashed: false,
            })
            .collect();
        node
    }

    /// Waits for `node` to be asked for a key's index: a VRF tree is being
    /// prepared. Bounded, so a key whose tree is never asked for fails here.
    async fn vrf_tree_preparation_started(node: &crate::beacon_node::mock::MockBeaconNode) {
        tokio::time::timeout(
            std::time::Duration::from_secs(60),
            node.validator_indices_entered.notified(),
        )
        .await
        .expect("the import asks for the key's VRF tree");
    }

    /// The status of an import of [`pq_test_keystore`] through `app`.
    async fn import_pq_keystore(app: axum::Router) -> serde_json::Value {
        import_pq_keystores(app, &[pq_test_keystore()]).await[0].clone()
    }

    /// The statuses of one import of `keystores` through `app`.
    async fn import_pq_keystores(
        app: axum::Router,
        keystores: &[&(String, BlsPubkey)],
    ) -> serde_json::Value {
        let passwords = vec![PASSWORD; keystores.len()];
        let keystores: Vec<&str> = keystores.iter().map(|(json, _)| json.as_str()).collect();
        let body = serde_json::json!({ "keystores": keystores, "passwords": passwords });
        let (status, body) = send(app, authed("POST", "/eth/v1/keystores", body)).await;
        assert_eq!(status, StatusCode::OK);
        body["data"].clone()
    }

    /// Deletes the key `handle` through `app`.
    async fn delete_pq_key(app: axum::Router, handle: BlsPubkey) {
        let body = serde_json::json!({ "pubkeys": [encode_hex(&handle.0)] });
        let (_, body) = send(app, authed("DELETE", "/eth/v1/keystores", body)).await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
    }

    /// One PQ signature of `pubkey` over a root of `byte`s, and the leaf it
    /// took.
    fn pq_sign(pubkey: BlsPubkey, byte: u8) -> std::result::Result<u32, crate::pq::PqSignError> {
        let root = ethlambda_types::beacon::primitives::Root::from([byte; 32]);
        crate::pq::tests::sign_now(&pubkey, root).map(|signature| {
            ethlambda_crypto::lean_xmss::signature_leaf_index(&signature.0).expect("a leaf")
        })
    }

    /// A slashing-protection record in `dir` whose writes fail: a directory is in its place.
    fn unwritable_protection(
        dir: &std::path::Path,
    ) -> crate::slashing_protection::SharedProtection {
        let root = ethlambda_types::beacon::primitives::Root::ZERO;
        let protection =
            crate::slashing_protection::SlashingProtection::open(dir, root, &[], false)
                .expect("opens with no keys");
        let record = protection.path().expect("persisted").to_path_buf();
        std::fs::remove_file(&record).expect("removes the record");
        std::fs::create_dir(&record).expect("a directory in its place");
        crate::slashing_protection::SharedProtection::new(protection)
    }

    /// A PQ import that fails never puts its key in the registry, not even for
    /// a moment: a signer that looked it up then could sign with a key that
    /// was never loaded. This holds when the keystore write fails, when the
    /// slashing-protection record cannot be written, and when a remote signer
    /// holds the key.
    #[tokio::test]
    async fn a_failed_pq_import_never_registers_its_key() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let registered_before = crate::pq::times_registered(&handle);
        let never_registered = || {
            assert_eq!(crate::pq::request_key(&handle), None);
            assert_eq!(
                crate::pq::times_registered(&handle),
                registered_before,
                "the key was put in the registry"
            );
            assert!(matches!(
                pq_sign(handle, 1),
                Err(crate::pq::PqSignError::UnknownValidator)
            ));
        };

        // The keystore write fails: a directory is where it goes.
        let secrets = tempfile::tempdir().expect("temp dir");
        let context = pq_context(Arc::new(RwLock::new(ValidatorStore::new())), secrets.path());
        let [keystore_path, _] = written_paths(&context, &handle).expect("paths");
        std::fs::create_dir(&keystore_path).expect("a directory in its place");
        let status = import_pq_keystore(router(context, TOKEN.to_string())).await;
        assert_eq!(status["status"], "error", "got {status}");
        let message = status["message"].as_str().expect("a message");
        assert!(
            message.contains(&keystore_path.display().to_string()),
            "{message}"
        );
        never_registered();
        std::fs::remove_dir(&keystore_path).expect("removes the directory");

        // The slashing-protection record fails.
        let secrets = tempfile::tempdir().expect("temp dir");
        let record = tempfile::tempdir().expect("temp dir");
        let mut context = pq_context(Arc::new(RwLock::new(ValidatorStore::new())), secrets.path());
        context.protection = unwritable_protection(record.path());
        let status = import_pq_keystore(router(context, TOKEN.to_string())).await;
        assert_eq!(status["status"], "error", "got {status}");
        let message = status["message"].as_str().expect("a message");
        assert!(
            message.contains("slashing-protection record could not be written"),
            "{message}"
        );
        never_registered();

        // A remote signer holds the key.
        let secrets = tempfile::tempdir().expect("temp dir");
        let mut store = ValidatorStore::new();
        store
            .insert_remote(handle, "https://signer.example:9000")
            .expect("a valid url");
        let context = pq_context(Arc::new(RwLock::new(store)), secrets.path());
        let status = import_pq_keystore(router(context, TOKEN.to_string())).await;
        assert_eq!(status["status"], "duplicate", "got {status}");
        never_registered();
    }

    /// A re-import of a PQ key the store holds (a password rotation, or a
    /// retry) keeps the registered key, whether it fails or succeeds, and the
    /// key keeps its VRF tree. A fresh key in its place would have none, and
    /// the validator's proposals would fail until one was built.
    #[tokio::test]
    async fn a_pq_reimport_of_a_held_key_keeps_its_vrf_tree() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let context = pq_context(store.clone(), secrets.path());
        let app = router(context.clone(), TOKEN.to_string());
        let status = import_pq_keystore(app.clone()).await;
        assert_eq!(status["status"], "imported", "got {status}");

        // The key's VRF tree, as a precomputed state gives it.
        let vrf_seed = ethlambda_crypto::pq_keys::vrf_seed(&PQ_TEST_SEED);
        let state = crate::pq::tests::stand_in_state_record(vrf_seed);
        let trees = tempfile::tempdir().expect("temp dir");
        let awaited = crate::pq::AwaitingVrfTree::of(&handle).expect("awaits its tree");
        crate::pq::adopt_vrf_state(&awaited, &state, trees.path()).expect("adopts the state");
        let proves = || crate::pq::vrf_proof(&handle, 9).is_ok();
        assert!(proves());

        // The keystore write fails.
        let [keystore_path, _] = written_paths(&context, &handle).expect("paths");
        std::fs::remove_file(&keystore_path).expect("removes the keystore");
        std::fs::create_dir(&keystore_path).expect("a directory in its place");
        let status = import_pq_keystore(app.clone()).await;
        assert_eq!(status["status"], "error", "got {status}");
        assert!(store.read().await.contains(&handle));
        assert!(proves(), "a failed re-import replaced the registered key");
        std::fs::remove_dir(&keystore_path).expect("removes the directory");

        // The slashing-protection record fails: one that lacks the key, so the
        // re-import writes to it.
        let record = tempfile::tempdir().expect("temp dir");
        let mut failing = context.clone();
        failing.protection = unwritable_protection(record.path());
        let status = import_pq_keystore(router(failing, TOKEN.to_string())).await;
        assert_eq!(status["status"], "error", "got {status}");
        let message = status["message"].as_str().expect("a message");
        assert!(
            message.contains("slashing-protection record could not be written"),
            "{message}"
        );
        assert!(store.read().await.contains(&handle));
        assert!(proves(), "a failed re-import replaced the registered key");

        // A password rotation succeeds.
        let status = import_pq_keystore(app).await;
        assert_eq!(status["status"], "imported", "got {status}");
        assert!(proves(), "a re-import replaced the registered key");
    }

    /// A deleted PQ key stops signing.
    /// Imported again, it cannot sign at the leaves it spent.
    #[tokio::test]
    async fn a_deleted_pq_key_stops_signing_and_keeps_its_leaves() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(pq_context(store.clone(), secrets.path()), TOKEN.to_string());
        let status = import_pq_keystore(app.clone()).await;
        assert_eq!(status["status"], "imported", "got {status}");
        let leaf = pq_sign(handle, 1).expect("signs");

        let (_, body) = send(
            app.clone(),
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [encode_hex(&handle.0)] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        assert_eq!(crate::pq::request_key(&handle), None);
        assert!(matches!(
            pq_sign(handle, 1),
            Err(crate::pq::PqSignError::UnknownValidator)
        ));

        let status = import_pq_keystore(app).await;
        assert_eq!(status["status"], "imported", "got {status}");
        assert!(pq_sign(handle, 2).expect("signs") > leaf);
    }

    /// An EIP-8559 interchange for `handle`'s key on `root` whose one leaf
    /// range ends at `last`.
    fn leanxmss_interchange(
        root: ethlambda_types::beacon::primitives::Root,
        handle: BlsPubkey,
        last: u64,
    ) -> String {
        let key = ethlambda_types::beacon::primitives::XmssPubkey::from_request_key(&handle);
        serde_json::json!({
            "metadata": {
                "interchange_format_version": "6",
                "genesis_validators_root": encode_hex(&root.0),
            },
            "data": [{
                "pubkey": encode_hex(&key.0),
                "used_leaf_ranges": [{ "first": "0", "last": last.to_string() }],
                "signed_blocks": [],
                "signed_attestations": [],
            }],
        })
        .to_string()
    }

    /// A PQ keystore imported with an EIP-8559 history signs past every leaf
    /// the history names, from its first signature, and its record is the
    /// history's.
    #[tokio::test]
    async fn a_pq_import_with_its_history_signs_past_the_leaves_it_names() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let context = pq_context(store, secrets.path());
        let protection = context.protection.clone();
        let app = router(context, TOKEN.to_string());
        let used = crate::pq::leaf_watermark(&handle).unwrap_or(0) + 2;
        let history = leanxmss_interchange(
            ethlambda_types::beacon::primitives::Root::ZERO,
            handle,
            used,
        );
        let body = serde_json::json!({
            "keystores": [pq_test_keystore().0],
            "passwords": [PASSWORD],
            "slashing_protection": history,
        });
        let (status, body) = send(app, authed("POST", "/eth/v1/keystores", body)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        assert!(protection.lock().expect("record").contains(&handle));
        assert_eq!(crate::pq::leaf_watermark(&handle), Some(used + 1));
        assert_eq!(u64::from(pq_sign(handle, 1).expect("signs")), used + 1);
    }

    /// A version 5 history naming a leanXMSS key is refused, and with it the
    /// whole import: it cannot say which leaves the key used.
    #[tokio::test]
    async fn a_pq_import_with_a_version_5_history_of_its_key_imports_nothing() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(pq_context(store.clone(), secrets.path()), TOKEN.to_string());
        let history = serde_json::json!({
            "metadata": {
                "interchange_format_version": "5",
                "genesis_validators_root": encode_hex(&[0; 32]),
            },
            "data": [{
                "pubkey": encode_hex(&handle.0),
                "signed_blocks": [],
                "signed_attestations": [],
            }],
        })
        .to_string();
        let body = serde_json::json!({
            "keystores": [pq_test_keystore().0],
            "passwords": [PASSWORD],
            "slashing_protection": history,
        });
        let (_, body) = send(app, authed("POST", "/eth/v1/keystores", body)).await;
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.contains("EIP-8559"), "{message}");
        assert!(!store.read().await.contains(&handle));
        assert_eq!(crate::pq::request_key(&handle), None);
    }

    /// A deleted PQ key's history comes back as an EIP-8559 interchange
    /// whose one range covers every leaf the key signed at.
    #[tokio::test]
    async fn a_deleted_pq_key_hands_over_its_leaves() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(pq_context(store, secrets.path()), TOKEN.to_string());
        let status = import_pq_keystore(app.clone()).await;
        assert_eq!(status["status"], "imported", "got {status}");
        let leaf = pq_sign(handle, 1).expect("signs");

        let body = serde_json::json!({ "pubkeys": [encode_hex(&handle.0)] });
        let (_, body) = send(app, authed("DELETE", "/eth/v1/keystores", body)).await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        let interchange: serde_json::Value =
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("an interchange");
        assert_eq!(interchange["metadata"]["interchange_format_version"], "6");
        let item = &interchange["data"][0];
        let key = ethlambda_types::beacon::primitives::XmssPubkey::from_request_key(&handle);
        assert_eq!(item["pubkey"], encode_hex(&key.0));
        assert_eq!(
            item["used_leaf_ranges"],
            serde_json::json!([{ "first": "0", "last": leaf.to_string() }])
        );
    }

    /// A PQ key whose leaves this client never recorded is deleted, and left
    /// out of the history handed over rather than named with no leaf range,
    /// which would say it used none. Its record is kept.
    #[tokio::test]
    async fn a_deleted_pq_key_with_no_leaf_is_deleted_and_left_out_of_the_history() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::of(unsigned_pq_test_keystore().1);
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let context = pq_context(store.clone(), secrets.path());
        let protection = context.protection.clone();
        let app = router(context, TOKEN.to_string());
        assert_eq!(crate::pq::leaf_watermark(&handle), None);
        let statuses = import_pq_keystores(app.clone(), &[unsigned_pq_test_keystore()]).await;
        assert_eq!(statuses[0]["status"], "imported", "got {statuses}");

        let body = serde_json::json!({ "pubkeys": [encode_hex(&handle.0)] });
        let (_, body) = send(app, authed("DELETE", "/eth/v1/keystores", body)).await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.contains("leaves the key out"), "{message}");
        let interchange: serde_json::Value =
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("an interchange");
        assert_eq!(interchange["metadata"]["interchange_format_version"], "6");
        assert_eq!(interchange["data"], serde_json::json!([]));
        assert!(!store.read().await.contains(&handle));
        assert!(protection.lock().expect("record").contains(&handle));
    }

    /// A delete of a PQ key that signed here and one whose leaves this
    /// client never recorded deletes both, hands over the first's history
    /// with its leaves, and leaves the second out without touching the
    /// first's answer.
    #[tokio::test]
    async fn a_key_with_no_leaf_does_not_cost_the_others_their_history() {
        let _registry = PQ_KEYSTORE.lock().await;
        let signed = PqTestKey::new();
        let unsigned = PqTestKey::of(unsigned_pq_test_keystore().1);
        let secrets = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(pq_context(store.clone(), secrets.path()), TOKEN.to_string());
        let statuses = import_pq_keystores(
            app.clone(),
            &[pq_test_keystore(), unsigned_pq_test_keystore()],
        )
        .await;
        assert_eq!(statuses[0]["status"], "imported", "got {statuses}");
        assert_eq!(statuses[1]["status"], "imported", "got {statuses}");
        let leaf = pq_sign(signed.0, 1).expect("signs");
        assert_eq!(crate::pq::leaf_watermark(&unsigned.0), None);

        let body = serde_json::json!({
            "pubkeys": [encode_hex(&signed.0.0), encode_hex(&unsigned.0.0)],
        });
        let (_, body) = send(app, authed("DELETE", "/eth/v1/keystores", body)).await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        assert!(body["data"][0].get("message").is_none(), "got {body}");
        assert_eq!(body["data"][1]["status"], "deleted", "got {body}");
        assert!(body["data"][1]["message"].is_string(), "got {body}");
        let interchange: serde_json::Value =
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("an interchange");
        let items = interchange["data"].as_array().expect("items");
        assert_eq!(items.len(), 1, "got {interchange}");
        let key = ethlambda_types::beacon::primitives::XmssPubkey::from_request_key(&signed.0);
        assert_eq!(items[0]["pubkey"], encode_hex(&key.0));
        assert_eq!(
            items[0]["used_leaf_ranges"],
            serde_json::json!([{ "first": "0", "last": leaf.to_string() }])
        );
        assert!(!store.read().await.contains(&signed.0));
        assert!(!store.read().await.contains(&unsigned.0));
    }

    /// One answer carries one interchange: a delete naming a BLS key and a
    /// leanXMSS key deletes neither.
    #[tokio::test]
    async fn a_delete_naming_both_kinds_deletes_nothing() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(pq_context(store.clone(), secrets.path()), TOKEN.to_string());
        let status = import_pq_keystore(app.clone()).await;
        assert_eq!(status["status"], "imported", "got {status}");

        let body = serde_json::json!({ "pubkeys": [KEYSTORE_PUBKEY, encode_hex(&handle.0)] });
        let (_, body) = send(app, authed("DELETE", "/eth/v1/keystores", body)).await;
        for status in body["data"].as_array().expect("statuses") {
            assert_eq!(status["status"], "error", "got {body}");
        }
        assert!(store.read().await.contains(&handle));
        assert!(crate::pq::request_key(&handle).is_some());
    }

    /// A PQ key imported into a client that started with none gets its VRF
    /// tree without a restart, so it can make the RANDAO reveal of a
    /// proposal. The tree is stored for the next start, and a restart still
    /// refuses a second root at the leaf the key signed its block at.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_imported_pq_key_gets_its_vrf_tree_without_a_restart() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let gate = Arc::new(tokio::sync::Semaphore::new(
            tokio::sync::Semaphore::MAX_PERMITS,
        ));
        let node = Arc::new(pq_vrf_node(gate));
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let (context, vrf_trees, _states) = pq_vrf_context(store, secrets.path(), node.clone());
        let app = router(context, TOKEN.to_string());
        assert!(matches!(
            crate::pq::vrf_proof(&handle, 9),
            Err(crate::pq::PqSignError::UnknownValidator)
        ));

        let status = import_pq_keystore(app.clone()).await;
        assert_eq!(status["status"], "imported", "got {status}");
        vrf_tree_preparation_started(&node).await;
        vrf_trees.settled().await;

        // The RANDAO reveal of a proposal at slot 9: the slot's secret and a
        // branch to the root the key's state record holds.
        let slot = 9;
        crate::pq::vrf_proof(&handle, slot).expect("the VRF tree is ready");
        assert!(proves_by_record(&handle, pq_test_vrf_state()));
        assert!(
            pq_vrf_tree_file(handle).exists(),
            "the tree is stored for the next start"
        );

        // The block signed at the slot's proposer leaf, then a restart: the
        // leaf record is read back from disk and the leaf stays spent.
        let leaf = pq_sign(handle, 1).expect("signs the block");
        crate::pq::reopen_leaf_record();
        let after_restart = pq_sign(handle, 2).expect("signs");
        assert!(after_restart > leaf);

        // The key loaded again, as a restart loads it: its tree is read back
        // from the directory, with no state looked up again.
        crate::pq::unregister(&handle);
        let status = import_pq_keystore(app).await;
        assert_eq!(status["status"], "imported", "got {status}");
        vrf_trees.settled().await;
        assert!(crate::pq::vrf_proof(&handle, slot).is_ok());
        assert_eq!(node.validator_indices_call_count(), 1);
        assert!(pq_sign(handle, 3).expect("signs") > after_restart);
    }

    /// A PQ key deleted while its VRF tree is being prepared stays deleted:
    /// the preparation neither registers it again nor stores a tree for it.
    /// Imported again, it gets its tree.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pq_key_deleted_while_its_vrf_tree_is_prepared_stays_deleted() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let node = Arc::new(pq_vrf_node(gate.clone()));
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let (context, vrf_trees, _states) =
            pq_vrf_context(store.clone(), secrets.path(), node.clone());
        let app = router(context, TOKEN.to_string());

        let status = import_pq_keystore(app.clone()).await;
        assert_eq!(status["status"], "imported", "got {status}");
        vrf_tree_preparation_started(&node).await;
        let (_, body) = send(
            app.clone(),
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [encode_hex(&handle.0)] }),
            ),
        )
        .await;
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
        gate.add_permits(1);
        vrf_trees.settled().await;

        assert_eq!(crate::pq::request_key(&handle), None);
        assert!(!store.read().await.contains(&handle));
        assert!(matches!(
            crate::pq::vrf_proof(&handle, 9),
            Err(crate::pq::PqSignError::UnknownValidator)
        ));
        assert!(
            !pq_vrf_tree_file(handle).exists(),
            "a tree was stored for a deleted key"
        );
        let definitions =
            ValidatorDefinitions::open(crate::pq::test_leaf_record_dir()).expect("opens");
        assert!(definitions.keyed().all(|(pubkey, _)| pubkey != handle));

        gate.add_permits(1);
        let status = import_pq_keystore(app).await;
        assert_eq!(status["status"], "imported", "got {status}");
        vrf_trees.settled().await;
        assert!(crate::pq::vrf_proof(&handle, 9).is_ok());
    }

    /// Deleting the key whose VRF state is being looked up ends the lookup,
    /// so the key imported behind it, whose tree is already on disk, has its
    /// tree at once. Both where the node knows neither key yet and is asked
    /// again and again, and where it never answers. The deleted key is not
    /// registered again, and the leaf it signed at stays spent.
    #[tokio::test(flavor = "multi_thread")]
    async fn deleting_a_pq_key_ends_its_vrf_state_lookup() {
        let _registry = PQ_KEYSTORE.lock().await;
        for answers in [true, false] {
            let key = PqTestKey::new();
            let other = PqTestKey::of(other_pq_test_keystore().1);
            let (handle, other_handle) = (key.0, other.0);
            let secrets = tempfile::tempdir().expect("temp dir");
            let permits = if answers {
                tokio::sync::Semaphore::MAX_PERMITS
            } else {
                0
            };
            let mut node = pq_vrf_node(Arc::new(tokio::sync::Semaphore::new(permits)));
            node.validators.clear();
            node.syncing = true;
            let node = Arc::new(node);
            let store = Arc::new(RwLock::new(ValidatorStore::new()));
            let (context, vrf_trees, _states) =
                pq_vrf_context(store.clone(), secrets.path(), node.clone());
            let app = router(context, TOKEN.to_string());

            let status = import_pq_keystore(app.clone()).await;
            assert_eq!(status["status"], "imported", "got {status}");
            let leaf = pq_sign(handle, 1).expect("signs");
            vrf_tree_preparation_started(&node).await;

            // The tree an earlier start stored, in a state record's layout.
            let tree_file = pq_vrf_tree_file(other_handle);
            std::fs::create_dir_all(tree_file.parent().expect("a directory")).expect("creates");
            std::fs::write(&tree_file, other_pq_test_vrf_state()).expect("writes the tree");
            let status = import_pq_keystores(app.clone(), &[other_pq_test_keystore()]).await;
            assert_eq!(status[0]["status"], "imported", "got {status}");
            assert!(
                crate::pq::awaits_vrf_tree(&other_handle),
                "behind the key being looked up"
            );

            let registered = crate::pq::times_registered(&handle);
            delete_pq_key(app.clone(), handle).await;
            tokio::time::timeout(std::time::Duration::from_secs(10), vrf_trees.settled())
                .await
                .unwrap_or_else(|_| panic!("node answers: {answers}: the lookup never ended"));
            assert!(proves_by_record(&other_handle, other_pq_test_vrf_state()));

            assert_eq!(crate::pq::times_registered(&handle), registered);
            assert_eq!(crate::pq::request_key(&handle), None);
            assert!(!store.read().await.contains(&handle));
            assert!(!pq_vrf_tree_file(handle).exists());
            // As much whichever way the lookup ended, so checked once.
            if answers {
                crate::pq::reopen_leaf_record();
                let status = import_pq_keystore(app).await;
                assert_eq!(status["status"], "imported", "got {status}");
                assert!(pq_sign(handle, 2).expect("signs") > leaf);
            }
        }
    }

    /// Deleting one of the keys whose VRF states are looked up together does
    /// not end the lookup for the rest: the other gets its tree once the
    /// node answers.
    #[tokio::test(flavor = "multi_thread")]
    async fn deleting_one_pq_key_keeps_the_vrf_state_lookup_of_the_rest() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let other = PqTestKey::of(other_pq_test_keystore().1);
        let (handle, other_handle) = (key.0, other.0);
        let secrets = tempfile::tempdir().expect("temp dir");
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let node = Arc::new(pq_vrf_node(gate.clone()));
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let (context, vrf_trees, _states) = pq_vrf_context(store, secrets.path(), node.clone());
        let app = router(context, TOKEN.to_string());

        let keystores = [pq_test_keystore(), other_pq_test_keystore()];
        let status = import_pq_keystores(app.clone(), &keystores).await;
        assert_eq!(status[0]["status"], "imported", "got {status}");
        assert_eq!(status[1]["status"], "imported", "got {status}");
        vrf_tree_preparation_started(&node).await;
        delete_pq_key(app, handle).await;
        gate.add_permits(1);
        tokio::time::timeout(std::time::Duration::from_secs(60), vrf_trees.settled())
            .await
            .expect("the other key's tree comes from its state record");
        assert!(proves_by_record(&other_handle, other_pq_test_vrf_state()));
        assert_eq!(node.validator_indices_call_count(), 1);
        assert_eq!(crate::pq::request_key(&handle), None);
        assert!(!pq_vrf_tree_file(handle).exists());
    }

    /// A PQ key imported again, while its VRF tree is prepared or once it is
    /// ready, keeps the key it registered and has its tree prepared once.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pq_key_imported_again_has_its_vrf_tree_prepared_once() {
        let _registry = PQ_KEYSTORE.lock().await;
        let key = PqTestKey::new();
        let handle = key.0;
        let secrets = tempfile::tempdir().expect("temp dir");
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let node = Arc::new(pq_vrf_node(gate.clone()));
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let (context, vrf_trees, _states) = pq_vrf_context(store, secrets.path(), node.clone());
        let app = router(context, TOKEN.to_string());

        let status = import_pq_keystore(app.clone()).await;
        assert_eq!(status["status"], "imported", "got {status}");
        let registered = crate::pq::times_registered(&handle);
        vrf_tree_preparation_started(&node).await;
        let status = import_pq_keystore(app.clone()).await;
        assert_eq!(status["status"], "imported", "got {status}");
        gate.add_permits(16);
        vrf_trees.settled().await;
        assert!(crate::pq::vrf_proof(&handle, 9).is_ok());
        assert_eq!(node.validator_indices_call_count(), 1);

        let status = import_pq_keystore(app).await;
        assert_eq!(status["status"], "imported", "got {status}");
        vrf_trees.settled().await;
        assert!(crate::pq::vrf_proof(&handle, 9).is_ok());
        assert_eq!(node.validator_indices_call_count(), 1);
        assert_eq!(crate::pq::times_registered(&handle), registered);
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

    /// A delete answers only once the PQ signature under way with its key exists.
    #[tokio::test]
    async fn a_delete_waits_for_the_pq_signature_under_way() {
        // Not the keystore's key, which other tests import and delete.
        let mut secret = [0x11; 32];
        secret[31] = 0x43;
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("held", &secret).expect("inserts");
        crate::pq::tests::register_test_key(pubkey, &secret);
        let dir = tempfile::tempdir().expect("temp dir");
        let app = router(
            context_with_dirs(Arc::new(RwLock::new(store)), dir.path()),
            TOKEN.to_string(),
        );

        let signing = crate::pq::hold_signature(&pubkey).expect("a registered key");
        let mut delete = tokio::spawn(send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [encode_hex(&pubkey.0)] }),
            ),
        ));
        let early = tokio::time::timeout(std::time::Duration::from_millis(300), &mut delete).await;
        assert!(
            early.is_err(),
            "the delete answered with a signature under way"
        );

        drop(signing);
        let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(30), delete)
            .await
            .expect("the delete answers once the signature exists")
            .expect("the delete task ends");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
    }

    /// A delete takes the key's PQ key out of the registry before it waits for
    /// the signatures under way, so none begins while it waits: the wait
    /// ends once the ones already counted exist, and the delete answers.
    #[tokio::test]
    async fn a_delete_refuses_new_pq_signatures_while_it_waits() {
        // Not a key another test imports, deletes or signs with.
        let mut secret = [0x11; 32];
        secret[31] = 0x44;
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("held", &secret).expect("inserts");
        crate::pq::tests::register_test_key(pubkey, &secret);
        let dir = tempfile::tempdir().expect("temp dir");
        let app = router(
            context_with_dirs(Arc::new(RwLock::new(store)), dir.path()),
            TOKEN.to_string(),
        );

        let signing = crate::pq::hold_signature(&pubkey).expect("a registered key");
        let delete = tokio::spawn(send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [encode_hex(&pubkey.0)] }),
            ),
        ));
        let started = std::time::Instant::now();
        while crate::pq::request_key(&pubkey).is_some() {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "the delete left the key registered"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            crate::pq::hold_signature(&pubkey).is_none(),
            "a signature began while the delete waited"
        );
        assert!(
            !delete.is_finished(),
            "the delete answered with a signature under way"
        );

        drop(signing);
        let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(30), delete)
            .await
            .expect("the delete answers once the signature exists")
            .expect("the delete task ends");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "deleted", "got {body}");
    }

    /// A delete whose wait for a key's PQ signatures could not be confirmed
    /// answers `error` for the key, not `deleted`, and hands over none of its
    /// history: a signature may still be under way, and a migrated key could
    /// sign at its leaf again.
    #[tokio::test]
    async fn a_delete_whose_pq_wait_fails_withholds_the_keys_history() {
        let dir = tempfile::tempdir().expect("temp dir");
        let (context, protection) = context_with_record(dir.path());
        // Not a key another test imports, deletes or signs with.
        let mut secret = [0x11; 32];
        secret[31] = 0x45;
        let pubkey = context
            .store
            .write()
            .await
            .insert_secret("held", &secret)
            .expect("inserts");
        crate::pq::tests::register_test_key(pubkey, &secret);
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
        crate::pq::fail_wait_for(pubkey);
        let app = router(context, TOKEN.to_string());

        let (status, body) = send(
            app,
            authed(
                "DELETE",
                "/eth/v1/keystores",
                serde_json::json!({ "pubkeys": [encode_hex(&pubkey.0)] }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.contains("PQ signatures"), "{message}");
        let exported: serde_json::Value =
            serde_json::from_str(body["slashing_protection"].as_str().expect("a string"))
                .expect("json");
        assert_eq!(
            exported["data"],
            serde_json::json!([]),
            "history handed over for a key whose signatures may still be under way"
        );
    }

    /// With doppelganger protection on, an imported key is checked before it
    /// signs, like every key loaded at startup; one this process already
    /// holds (a password rotation) keeps the standing it has.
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
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");
        assert!(doppelganger.allows_signing(&keystore_pubkey()));
    }

    /// A PQ key is imported only once the leaf record is open.
    /// When the record cannot open, the import fails and the key is neither
    /// loaded nor registered to sign.
    #[tokio::test]
    async fn a_pq_import_whose_leaf_record_cannot_open_imports_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        // A directory where the record goes: opening it fails, unless another
        // test opened this process's record elsewhere, which fails as well.
        std::fs::create_dir(dir.path().join(crate::pq::LEAF_RECORD_FILE)).expect("creates");
        let store = Arc::new(RwLock::new(ValidatorStore::new()));
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );
        // A key of its own over the test range, which no other test registers.
        let keystore = crate::keys::keystore::tests::pq_keystore_json(&[0x61; 32], PASSWORD);
        let keystore = keystore.as_str();

        let (status, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({ "keystores": [keystore], "passwords": [PASSWORD] }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        let message = body["data"][0]["message"].as_str().expect("a message");
        assert!(message.starts_with("could not open the PQ leaf record: "));
        assert!(store.read().await.is_empty());
        let pubkey: serde_json::Value = serde_json::from_str(keystore).expect("parses");
        let pubkey = hex::decode(pubkey["pubkey"].as_str().expect("string")).expect("hex");
        let pubkey =
            ethlambda_types::beacon::primitives::XmssPubkey(pubkey.try_into().expect("40 bytes"));
        assert_eq!(
            crate::pq::bls_for_request_key(&pubkey.to_request_key().0),
            None
        );
    }

    /// Re-importing a key (a password rotation, or a retry) rebuilds its
    /// entry from the new keystore; the fee recipient, graffiti and gas limit
    /// the entry held stay on it.
    #[tokio::test]
    async fn a_reimported_key_keeps_its_persisted_overrides() {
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
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        let definitions = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(definitions.0.len(), 1, "one entry, not a duplicate");
        assert_eq!(definitions.0[0].graffiti.as_deref(), Some("kept"));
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

    /// A client started on an empty validators directory has no secrets
    /// directory yet: the first import creates it, privately, rather than
    /// failing on the password file.
    #[tokio::test]
    async fn an_import_creates_a_missing_secrets_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        let secrets = dir.path().join("secrets");
        let mut context =
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        context.secrets_dir = secrets.clone();
        let app = router(context, TOKEN.to_string());

        let body = serde_json::json!({
            "keystores": [keystore_json()],
            "passwords": [PASSWORD],
        });
        let (status, body) = send(app, authed("POST", "/eth/v1/keystores", body)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "imported", "got {body}");

        assert_eq!(std::fs::read_dir(&secrets).expect("created").count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&secrets)
                .expect("stat")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        let reloaded = ValidatorStore::load(dir.path()).expect("loads");
        assert_eq!(reloaded.len(), 1);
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

    /// A PQ keystore for a key a remote signer already holds is `duplicate`,
    /// and its key is never registered to sign here: two signers of one key
    /// would each spend its one-time leaves.
    #[tokio::test]
    async fn a_pq_import_of_a_remote_key_registers_nothing() {
        // A key of its own over the test range, which no test registers
        // (see `pq_test_keystore`), so this needs no `PQ_KEYSTORE` guard.
        let keystore = crate::keys::keystore::tests::pq_keystore_json(&[0x62; 32], PASSWORD);
        let keystore = keystore.as_str();
        let declared: serde_json::Value = serde_json::from_str(keystore).expect("parses");
        let declared = hex::decode(declared["pubkey"].as_str().expect("a string")).expect("hex");
        let handle = BlsPubkey(
            ethlambda_types::beacon::primitives::XmssPubkey(declared.try_into().expect("40 bytes"))
                .to_request_key()
                .0,
        );
        let signer = "https://signer.example:9000";
        let mut store = ValidatorStore::new();
        store.insert_remote(handle, signer).expect("a valid url");
        let store = Arc::new(RwLock::new(store));
        let dir = tempfile::tempdir().expect("temp dir");
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );

        let (status, body) = send(
            app,
            authed(
                "POST",
                "/eth/v1/keystores",
                serde_json::json!({ "keystores": [keystore], "passwords": [PASSWORD] }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"][0]["status"], "duplicate", "got {body}");
        assert_eq!(crate::pq::bls_for_request_key(&handle.0), None);
        assert_eq!(crate::pq::request_key(&handle), None);
        assert_eq!(
            store.read().await.remote_url(&handle).as_deref(),
            Some(signer),
            "the remote entry must survive"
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

        // Asked again, the key is the other route's and nothing else: not
        // `not_active`, which would hand its history over after all.
        let (_, body) = send(app, delete()).await;
        assert_eq!(body["data"][0]["status"], "not_found", "got {body}");
        assert_eq!(exported(&body)["data"], serde_json::json!([]));
    }

    /// One request, many keys: every key is judged against a single read of
    /// the file and comes off it in a single save, with a key named twice
    /// `deleted` the first time and gone the second, and a key this client
    /// never had `not_found`.
    #[tokio::test]
    async fn a_delete_of_several_keys_judges_each_and_saves_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut store = ValidatorStore::new();
        let mut definitions = ValidatorDefinitions::default();
        let mut held = Vec::new();
        // Not the keys of `test_support::store_with_keys`, under which other tests register PQ keys.
        // A delete unregisters a key's PQ key from the process-wide registry.
        for last in 0x41..=0x43u8 {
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
            });
            held.push(hex);
        }
        definitions.save(dir.path()).expect("saves");
        let store = Arc::new(RwLock::new(store));
        let app = router(
            context_with_dirs(store.clone(), dir.path()),
            TOKEN.to_string(),
        );
        let stranger = encode_hex(&[0xaa; 48]);

        let (_, body) = send(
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
        let statuses: Vec<&str> = body["data"]
            .as_array()
            .expect("an array")
            .iter()
            .map(|entry| entry["status"].as_str().expect("a status"))
            .collect();
        assert_eq!(
            statuses,
            ["deleted", "not_found", "deleted", "error", "not_found"],
            "got {body}"
        );

        assert_eq!(store.read().await.len(), 1, "the third key still signs");
        let on_disk = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(on_disk.0.len(), 1);
        assert_eq!(on_disk.0[0].voting_public_key, held[2]);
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
        let protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        // A directory in the record's place makes the registration's rename
        // fail, whoever runs the test.
        let record = protection.path().expect("persisted").to_path_buf();
        std::fs::remove_file(&record).expect("removes the record");
        std::fs::create_dir(&record).expect("a directory in its place");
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
        let protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        let record = protection.path().expect("persisted").to_path_buf();
        std::fs::remove_file(&record).expect("removes the record");
        std::fs::create_dir(&record).expect("a directory in its place");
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
        let protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        let record = protection.path().expect("persisted").to_path_buf();
        std::fs::remove_file(&record).expect("removes the record");
        std::fs::create_dir(&record).expect("a directory in its place");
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

    /// A request whose history does not parse as an interchange is refused
    /// whole, importing nothing: `{}` has neither metadata nor data. History
    /// that does parse is imported with its keys (see
    /// `an_import_brings_its_slashing_protection_history`).
    #[tokio::test]
    async fn an_import_whose_history_does_not_parse_is_refused_whole() {
        let dir = tempfile::tempdir().expect("temp dir");
        let context = context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        let store = context.store.clone();

        let (_, body) = send(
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
        assert_eq!(body["data"][0]["status"], "error", "got {body}");
        // Refused for the history, and for its shape: not for the keystore,
        // and not for some later step.
        let message = body["data"][0]["message"].as_str().unwrap_or_default();
        assert!(
            message.starts_with("slashing_protection was not imported")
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
    /// the second copy snapshotted what the first one wrote, and the undo must
    /// still end with what was there before the request.
    #[tokio::test]
    async fn a_failed_registration_restores_the_state_before_a_duplicated_import() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = ethlambda_types::beacon::primitives::Root::ZERO;
        let protection =
            crate::slashing_protection::SlashingProtection::open(dir.path(), root, &[], false)
                .expect("opens with no keys");
        let record = protection.path().expect("persisted").to_path_buf();
        std::fs::remove_file(&record).expect("removes the record");
        std::fs::create_dir(&record).expect("a directory in its place");
        let mut context =
            context_with_dirs(Arc::new(RwLock::new(ValidatorStore::new())), dir.path());
        context.protection = crate::slashing_protection::SharedProtection::new(protection);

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
        // A directory in the record's place makes the write's rename fail.
        let record = protection
            .lock()
            .expect("not poisoned")
            .path()
            .expect("persisted")
            .to_path_buf();
        std::fs::remove_file(&record).expect("removes the record");
        std::fs::create_dir(&record).expect("a directory in its place");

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
            slashing_protection: None,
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
            slashing_protection: None,
        };
        let handle = tokio::spawn(import(State(context.clone()), Json(request)));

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
        let Json(response) = handle.await.expect("import task did not panic");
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
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
