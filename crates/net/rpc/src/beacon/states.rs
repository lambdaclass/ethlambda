//! `/eth/v2/debug/beacon/states/{state_id}`,
//! `/eth/v1/beacon/states/{state_id}/finality_checkpoints` and
//! `/eth/v1/beacon/states/{state_id}/validators`.
//!
//! States are named by `state_id` (see [`crate::shared::state_id`]), which
//! resolves apart from `block_id`: a state root, a skipped slot and a
//! checkpoint's epoch boundary all name states no block root does.
//!
//! Serving the first makes this client checkpoint-syncable from itself:
//! `bin/ethlambda/src/checkpoint_sync.rs` fetches exactly that path, as SSZ,
//! from whichever Beacon API server `--checkpoint-sync-url` names.

use std::collections::{BTreeSet, HashSet};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_state_transition::beacon::helpers::accessors::PubkeyIndexCacheExt as _;
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    constants::{FAR_FUTURE_EPOCH, XMSS_PUBLIC_KEY_SIZE},
    containers::{BeaconState, pq, shared::Validator},
    primitives::{BlsPubkey, Epoch, Gwei, ValidatorIndex, XmssPubkey},
    signing::compute_epoch_at_slot,
};
use serde::{Deserialize, Serialize};

use crate::{
    beacon::{
        ApiError, Envelope, accepted_encoding,
        admission::RpcAdmission,
        body_response,
        json_bytes::{
            push_bool, push_flagged_head, push_hex_quoted, push_name_quoted, push_u64_quoted,
        },
        parse_strict_u64, to_json_bytes,
        validator_ids::IdList,
    },
    shared::{
        content::{Encoding, with_consensus_version},
        state_id::{ResolvedState, resolve},
    },
};

pub(crate) fn routes() -> Router<Store> {
    // Every route here but the state export answers JSON only.
    Router::new()
        .route("/eth/v1/beacon/states/{state_id}/fork", get(get_fork))
        .route(
            "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
            get(get_finality_checkpoints),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/validators",
            get(get_validators).post(post_validators),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
            get(get_validator),
        )
        .route_layer(axum::middleware::from_fn(super::json_only))
        .route("/eth/v2/debug/beacon/states/{state_id}", get(get_state))
}

/// The most validator ids a `GET .../validators` query may name, as the Beacon
/// API caps it; the POST form takes any number.
pub(crate) const MAX_GET_VALIDATOR_IDS: usize = 64;

/// Resolve `state_id` under the router's admission (see
/// [`crate::shared::state_id`]).
pub(crate) async fn load(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
) -> Result<ResolvedState, ApiError> {
    resolve(store, &RpcAdmission::of(admission), state_id).await
}

/// `GET /eth/v2/debug/beacon/states/{state_id}`: the whole state, JSON or SSZ.
///
/// What checkpoint sync downloads (`bin/ethlambda/src/checkpoint_sync.rs`
/// asks for `finalized` as SSZ). The state goes out as the specification has
/// it (`BeaconState::to_canonical`), never as stored: the stored one may
/// carry its own root in `latest_block_header`, which makes the bytes a
/// different object whose merkle root is not the state's.
///
/// One export at a time (the API's export gate), and the permit is held until
/// the body has been sent, since an encoded mainnet state is hundreds of
/// megabytes. Encoded on the blocking pool.
async fn get_state(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    match export_state(&store, admission, &state_id, &headers).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn export_state(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let encoding = accepted_encoding(headers)?;
    let admission = RpcAdmission::of(admission);
    let resolved = resolve(store, &admission, state_id).await?;
    let fork = resolved.state.fork_name();
    tracing::debug!(
        slot = resolved.slot(),
        block_root = %resolved.block_root,
        %fork,
        "Exporting a beacon state"
    );
    let body = admission
        .state_exports
        .run_blocking_into_body(move || {
            let canonical = resolved.state.to_canonical();
            let state = canonical.as_ref().unwrap_or(resolved.state.as_ref());
            match encoding {
                Encoding::Ssz => Ok(state.to_ssz()),
                Encoding::Json => to_json_bytes(&Envelope {
                    version: fork.as_str(),
                    execution_optimistic: resolved.execution_optimistic,
                    finalized: resolved.finalized,
                    data: state,
                }),
            }
        })
        .await?;
    let content_type = match encoding {
        Encoding::Ssz => crate::SSZ_CONTENT_TYPE,
        Encoding::Json => crate::JSON_CONTENT_TYPE,
    };
    Ok(with_consensus_version(
        body_response(body, content_type),
        fork,
    ))
}

/// `GET /eth/v1/beacon/states/{state_id}/fork`: the `Fork` the state carries,
/// which is what a validator client builds its signing domains from.
async fn get_fork(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    let resolved = match load(&store, admission, &state_id).await {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    crate::json_response(serde_json::json!({
        "execution_optimistic": resolved.execution_optimistic,
        "finalized": resolved.finalized,
        "data": resolved.state.fork(),
    }))
}

async fn get_finality_checkpoints(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    let resolved = match load(&store, admission, &state_id).await {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    let state = &resolved.state;

    // The state's own three checkpoints, not the store's fork-choice view.
    // This endpoint is defined as a read of the state `state_id` names, and
    // the state is the only place a *previous* justified checkpoint is kept
    // at all: the store keeps one justified row and one finalized row.
    crate::json_response(serde_json::json!({
        "execution_optimistic": resolved.execution_optimistic,
        "finalized": resolved.finalized,
        "data": {
            "previous_justified": state.previous_justified_checkpoint(),
            "current_justified": state.current_justified_checkpoint(),
            "finalized": state.finalized_checkpoint(),
        }
    }))
}

/// A validator's lifecycle status, as the Beacon API's `ValidatorStatus` names
/// it: the nine fine-grained statuses, each belonging to one of the four
/// coarse ones (`pending`, `active`, `exited`, `withdrawal`) a filter may also
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValidatorStatus {
    PendingInitialized,
    PendingQueued,
    ActiveOngoing,
    ActiveExiting,
    ActiveSlashed,
    ExitedUnslashed,
    ExitedSlashed,
    WithdrawalPossible,
    WithdrawalDone,
}

/// The statuses a `statuses` filter selects, one bit per fine-grained status.
///
/// Built once from the request before the registry is read, so the scan pays
/// one mask test per validator however many entries the filter has, and a
/// filter repeating a name (or naming a coarse status and its parts) costs
/// nothing extra.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatusFilter(u16);

impl StatusFilter {
    /// No filter: every status.
    const ALL: Self = Self((1 << ValidatorStatus::ALL.len()) - 1);

    /// The statuses `names` select, each one of the nine statuses or the four
    /// coarse ones they group into; an empty list selects every status. A
    /// name that is neither is a `400`, naming it.
    fn parse(names: &[String]) -> Result<Self, ApiError> {
        if names.is_empty() {
            return Ok(Self::ALL);
        }
        let mut bits = 0;
        for name in names {
            let selected: u16 = ValidatorStatus::ALL
                .iter()
                .filter(|status| {
                    let fine = status.name();
                    fine == name || fine.split('_').next() == Some(name.as_str())
                })
                .fold(0, |bits, status| bits | status.bit());
            if selected == 0 {
                return Err(ApiError::BadRequestDetail(format!(
                    "invalid validator status: {name}"
                )));
            }
            bits |= selected;
        }
        Ok(Self(bits))
    }

    fn selects(self, status: ValidatorStatus) -> bool {
        self.0 & status.bit() != 0
    }
}

impl ValidatorStatus {
    /// Every status, in declaration order; [`Self::bit`] is the position.
    const ALL: [Self; 9] = [
        Self::PendingInitialized,
        Self::PendingQueued,
        Self::ActiveOngoing,
        Self::ActiveExiting,
        Self::ActiveSlashed,
        Self::ExitedUnslashed,
        Self::ExitedSlashed,
        Self::WithdrawalPossible,
        Self::WithdrawalDone,
    ];

    fn bit(self) -> u16 {
        1 << self as u16
    }

    /// The status of `validator` as of `epoch`, per the beacon-APIs
    /// validator-status definitions. The cases are tested in epoch order, so
    /// each arm can rely on every earlier one having failed.
    fn of(validator: &Validator, balance: Gwei, epoch: Epoch) -> Self {
        if validator.activation_epoch > epoch {
            return if validator.activation_eligibility_epoch == FAR_FUTURE_EPOCH {
                Self::PendingInitialized
            } else {
                Self::PendingQueued
            };
        }
        if epoch < validator.exit_epoch {
            return if validator.exit_epoch == FAR_FUTURE_EPOCH {
                Self::ActiveOngoing
            } else if validator.slashed {
                Self::ActiveSlashed
            } else {
                Self::ActiveExiting
            };
        }
        if epoch < validator.withdrawable_epoch {
            return if validator.slashed {
                Self::ExitedSlashed
            } else {
                Self::ExitedUnslashed
            };
        }
        if balance == 0 {
            Self::WithdrawalDone
        } else {
            Self::WithdrawalPossible
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::PendingInitialized => "pending_initialized",
            Self::PendingQueued => "pending_queued",
            Self::ActiveOngoing => "active_ongoing",
            Self::ActiveExiting => "active_exiting",
            Self::ActiveSlashed => "active_slashed",
            Self::ExitedUnslashed => "exited_unslashed",
            Self::ExitedSlashed => "exited_slashed",
            Self::WithdrawalPossible => "withdrawal_possible",
            Self::WithdrawalDone => "withdrawal_done",
        }
    }
}

/// A `validator_id`: an index into the registry, or a public key: a 48-byte
/// key, or at PQ the 40-byte leanXMSS key, which the registry holds in its
/// 48-byte request form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ValidatorId {
    Index(ValidatorIndex),
    Pubkey(BlsPubkey),
}

impl ValidatorId {
    /// A `0x`-prefixed 48-byte hex public key, or an index written as a
    /// strict unsigned decimal ([`parse_strict_u64`]): no sign, no
    /// whitespace, nothing past `u64::MAX`.
    pub(crate) fn parse(text: &str) -> Result<Self, ApiError> {
        if let Some(hex_digits) = text.strip_prefix("0x") {
            let invalid = || ApiError::BadRequest("invalid validator id");
            if hex_digits.len() == 2 * XMSS_PUBLIC_KEY_SIZE {
                let mut bytes = [0u8; XMSS_PUBLIC_KEY_SIZE];
                return hex::decode_to_slice(hex_digits, &mut bytes)
                    .map(|()| Self::Pubkey(XmssPubkey(bytes).to_request_key()))
                    .map_err(|_| invalid());
            }
            let mut bytes = [0u8; 48];
            return hex::decode_to_slice(hex_digits, &mut bytes)
                .map(|()| Self::Pubkey(BlsPubkey(bytes)))
                .map_err(|_| invalid());
        }
        parse_strict_u64(text)
            .map(Self::Index)
            .ok_or(ApiError::BadRequest("invalid validator id"))
    }
}

/// The body of `POST .../validators`. Both fields are optional, and an absent,
/// `null` or empty one does not filter.
///
/// `null` is spelled out in the Beacon API ("Either or both may be `null` to
/// signal that no filtering on that attribute is desired"), and `default`
/// alone covers only an absent field: serde reads an explicit `null` as the
/// wrong type for a list and fails the whole body.
#[derive(Debug, Default, Deserialize)]
struct ValidatorsBody {
    #[serde(default)]
    ids: Option<IdList>,
    #[serde(default, deserialize_with = "null_as_empty")]
    statuses: Vec<String>,
}

/// Which validators a `.../validators` request asks for.
struct ValidatorsFilter {
    /// None of them: every validator.
    ids: Vec<ValidatorId>,
    statuses: StatusFilter,
}

impl ValidatorsFilter {
    /// A `POST` body's. Its ids are parsed as the body is read, so a list of
    /// the whole registry is never held as strings.
    fn parse(body: &[u8]) -> Result<Self, ApiError> {
        let body = if body.is_empty() {
            ValidatorsBody::default()
        } else {
            serde_json::from_slice(body)
                .map_err(|_| ApiError::BadRequest("invalid request body"))?
        };
        Ok(Self {
            statuses: StatusFilter::parse(&body.statuses)?,
            ids: body.ids.unwrap_or_default().into_ids()?,
        })
    }
}

pub(crate) fn null_as_empty<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

/// A registry entry as the Beacon API renders it: the shared record up to
/// heze, and at PQ the specification's PQ `Validator`, whose `pubkey` is the
/// 40-byte leanXMSS key and which carries the VRF root.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum ValidatorView<'a> {
    Shared(&'a Validator),
    Pq(Box<pq::ValidatorRecord>),
}

impl<'a> ValidatorView<'a> {
    fn of(state: &BeaconState, index: ValidatorIndex, validator: &'a Validator) -> Self {
        match state {
            BeaconState::Pq(pq_state) => pq_state
                .validators
                .get(index as usize)
                .map(|record| Self::Pq(Box::new(pq::ValidatorRecord::from(record))))
                .unwrap_or(Self::Shared(validator)),
            _ => Self::Shared(validator),
        }
    }
}

#[derive(Debug, Serialize)]
struct ValidatorEntry<'a> {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    index: ValidatorIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    balance: Gwei,
    status: &'static str,
    validator: ValidatorView<'a>,
}

/// About the JSON size of one mainnet [`ValidatorEntry`] (~490 bytes: two
/// hex keys, four epochs, two gwei amounts), what a validators body is
/// pre-sized by.
const VALIDATOR_ENTRY_JSON_BYTES: usize = 512;

/// The most entries a validators body is pre-sized for (16 MiB). The real
/// count is not known before the status filter runs, so a larger body grows
/// past this as it is written rather than reserving the whole registry's
/// size for a filter that may keep a handful.
const PRESIZED_VALIDATOR_ENTRIES: usize = 32_768;

/// The `data` list of a validators response: the entries at `indices`
/// (ascending, or every validator when `None`) whose status `statuses`
/// selects, each written straight from the state as it is found.
///
/// Nothing is collected first: the whole registry on mainnet is millions of
/// entries, and building them as a list (or, worse, a `serde_json::Value`
/// tree) before encoding cost far more than the encoding itself. Nor does it
/// go through serde_json: every value in an entry is a quoted integer, hex,
/// a boolean or a status name, none of which JSON escapes, so
/// [`push_validator_entry`] appends the bytes serde_json would have written
/// for a [`ValidatorEntry`] without its per-character escape check.
struct ValidatorsView<'a> {
    state: &'a BeaconState,
    indices: Option<&'a BTreeSet<u64>>,
    statuses: StatusFilter,
    epoch: Epoch,
}

impl ValidatorsView<'_> {
    /// Appends the entry for the validator at `index`, with a leading comma
    /// unless it is the list's first, if the filter keeps it.
    fn push_if_selected(
        &self,
        out: &mut Vec<u8>,
        first: &mut bool,
        index: ValidatorIndex,
        validator: &Validator,
        balance: Gwei,
    ) {
        let status = ValidatorStatus::of(validator, balance, self.epoch);
        if !self.statuses.selects(status) {
            return;
        }
        if !std::mem::take(first) {
            out.push(b',');
        }
        match ValidatorView::of(self.state, index, validator) {
            ValidatorView::Shared(validator) => {
                push_validator_entry(out, index, balance, status, validator)
            }
            // PQ's record is not the shared one `push_validator_entry`
            // writes: serde writes it, as the single-validator route does.
            view @ ValidatorView::Pq(_) => {
                let entry = ValidatorEntry {
                    index,
                    balance,
                    status: status.name(),
                    validator: view,
                };
                serde_json::to_writer(&mut *out, &entry)
                    .expect("a validator entry serializes to JSON");
            }
        }
    }

    /// Appends the list, `[` to `]`.
    fn push_json(&self, out: &mut Vec<u8>) -> Result<(), ApiError> {
        out.push(b'[');
        let mut first = true;
        match self.indices {
            None => {
                let every = self
                    .state
                    .iter_validators()
                    .zip(self.state.iter_balances())
                    .enumerate();
                for (index, (validator, balance)) in every {
                    self.push_if_selected(
                        out,
                        &mut first,
                        index as ValidatorIndex,
                        validator,
                        balance,
                    );
                }
            }
            Some(indices) => {
                for &index in indices {
                    // `validators_body` checks the two lengths agree before
                    // encoding, and every index here is below the registry's
                    // length, so this only fires on a state that breaks both.
                    let (Ok(validator), Ok(balance)) =
                        (self.state.validator(index), self.state.balance(index))
                    else {
                        return Err(ApiError::Internal(
                            "the registry and balances disagree in length",
                        ));
                    };
                    self.push_if_selected(out, &mut first, index, validator, balance);
                }
            }
        }
        out.push(b']');
        Ok(())
    }
}

/// Appends one entry, byte for byte what serde_json writes for the
/// [`ValidatorEntry`] of the same values: the keys in declaration order,
/// integers quoted, the public key and credentials as `0x` hex.
///
/// `Validator` is destructured whole, so a field added to it is a compile
/// error here rather than a field silently missing from the list.
fn push_validator_entry(
    out: &mut Vec<u8>,
    index: ValidatorIndex,
    balance: Gwei,
    status: ValidatorStatus,
    validator: &Validator,
) {
    let Validator {
        pubkey,
        withdrawal_credentials,
        effective_balance,
        slashed,
        activation_eligibility_epoch,
        activation_epoch,
        exit_epoch,
        withdrawable_epoch,
    } = validator;
    out.extend_from_slice(b"{\"index\":");
    push_u64_quoted(out, index);
    out.extend_from_slice(b",\"balance\":");
    push_u64_quoted(out, balance);
    out.extend_from_slice(b",\"status\":");
    push_name_quoted(out, status.name());
    out.extend_from_slice(b",\"validator\":{\"pubkey\":");
    push_hex_quoted(out, &pubkey.0);
    out.extend_from_slice(b",\"withdrawal_credentials\":");
    push_hex_quoted(out, &withdrawal_credentials.0);
    out.extend_from_slice(b",\"effective_balance\":");
    push_u64_quoted(out, *effective_balance);
    out.extend_from_slice(b",\"slashed\":");
    push_bool(out, *slashed);
    out.extend_from_slice(b",\"activation_eligibility_epoch\":");
    push_u64_quoted(out, *activation_eligibility_epoch);
    out.extend_from_slice(b",\"activation_epoch\":");
    push_u64_quoted(out, *activation_epoch);
    out.extend_from_slice(b",\"exit_epoch\":");
    push_u64_quoted(out, *exit_epoch);
    out.extend_from_slice(b",\"withdrawable_epoch\":");
    push_u64_quoted(out, *withdrawable_epoch);
    out.extend_from_slice(b"}}");
}

/// `GET .../validators?id=…&status=…`. Each parameter may repeat, and each
/// value may itself be a comma-separated list. More than
/// [`MAX_GET_VALIDATOR_IDS`] ids is a `414`, as the Beacon API specifies; the
/// POST form is how a caller asks for more.
async fn get_validators(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let values = |name: &'static str| {
        let named = pairs.iter().filter(move |(key, _)| key == name);
        named.flat_map(|(_, value)| value.split(','))
    };
    if values("id").count() > MAX_GET_VALIDATOR_IDS {
        return ApiError::UriTooLong("at most 64 validator ids per GET; use POST for more")
            .into_response();
    }
    let statuses: Vec<String> = values("status").map(str::to_owned).collect();
    let filter = StatusFilter::parse(&statuses).and_then(|statuses| {
        let ids = values("id")
            .map(ValidatorId::parse)
            .collect::<Result<_, _>>()?;
        Ok(ValidatorsFilter { ids, statuses })
    });
    match filter {
        Ok(filter) => validators_response(&store, admission, &state_id, filter).await,
        Err(err) => err.into_response(),
    }
}

/// `POST .../validators`, the form a validator client uses: a long list of
/// public keys does not fit in a query string.
async fn post_validators(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = super::require_json_content_type(&headers) {
        return err.into_response();
    }
    // A body can name every validator: read and checked on the blocking pool
    // under the job gate, not on the runtime.
    let parsed = RpcAdmission::of(admission.clone())
        .jobs
        .run_blocking(move || ValidatorsFilter::parse(&body))
        .await;
    match parsed.and_then(|parsed| parsed) {
        Ok(filter) => validators_response(&store, admission, &state_id, filter).await,
        Err(err) => err.into_response(),
    }
}

/// The registry indices `ids` name in `state`, ascending and without repeats;
/// an id naming no validator is left out.
///
/// An index is taken as given and checked against the registry length. The
/// public keys go through the shared pubkey cache as one batch, under one
/// read of it per chunk of keys and with no allocation per key, and its
/// candidates are verified against `state` itself. The keys it cannot place
/// (not registered, or registered differently on another branch than the
/// one the cache was filled from) are found together, in one pass over the
/// registry, never one pass per id, and every one found is recorded in the
/// cache, so the next request naming it is answered without the pass.
pub(crate) fn selected_indices(
    store: &Store,
    state: &BeaconState,
    ids: &[ValidatorId],
) -> BTreeSet<u64> {
    let count = state.validator_count() as u64;
    let cache = store.pubkey_index_cache();
    let mut indices = BTreeSet::new();
    let mut pubkeys: Vec<&BlsPubkey> = Vec::new();
    for id in ids {
        match id {
            ValidatorId::Index(index) if *index < count => {
                indices.insert(*index);
            }
            ValidatorId::Index(_) => {}
            ValidatorId::Pubkey(pubkey) => pubkeys.push(pubkey),
        }
    }
    let placed = cache.verified_indices(state, &pubkeys);
    let mut unplaced: HashSet<BlsPubkey> = HashSet::new();
    for (pubkey, index) in pubkeys.iter().zip(placed) {
        match index {
            Some(index) => {
                indices.insert(index);
            }
            None => {
                unplaced.insert(**pubkey);
            }
        }
    }
    if !unplaced.is_empty() {
        for (index, validator) in state.iter_validators().enumerate() {
            if unplaced.remove(&validator.pubkey) {
                indices.insert(index as u64);
                // Verified by the pass itself: kept as a candidate, so the
                // next lookup of this key on this chain is a cache hit.
                cache.insert(&validator.pubkey, index as u64);
                if unplaced.is_empty() {
                    break;
                }
            }
        }
    }
    indices
}

/// The registry entries of the state `state_id` names that match `filter`,
/// in registry order. An id naming no validator is omitted rather than failing
/// the request, as the Beacon API specifies.
///
/// The selection and the encoding run on the blocking pool under the API's
/// job gate, whose permit is released once the body is encoded. A request
/// naming no ids, or more than `MAX_IDS_FOR_MEDIUM_GATE`, can answer with
/// the whole registry, so its body is also held under the API's
/// large-response gate until it has been sent (`RpcAdmission::run_large_body`);
/// one naming more than `MAX_IDS_WITHOUT_MEMORY_GATE` but no more than that is
/// held under the medium-response gate instead (`RpcAdmission::run_medium_body`).
async fn validators_response(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    filter: ValidatorsFilter,
) -> Response {
    match validators_body(store, admission, state_id, filter).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn validators_body(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    filter: ValidatorsFilter,
) -> Result<Response, ApiError> {
    let ValidatorsFilter { ids, statuses } = filter;
    let admission = RpcAdmission::of(admission);
    let resolved = resolve(store, &admission, state_id).await?;
    let across_pq_upgrade = names_keys_across_the_pq_upgrade(store, state_id, &resolved, &ids);
    let store = store.clone();
    let whole_registry = super::admission::may_cover_registry(ids.len());
    let medium = super::admission::needs_medium_gate(ids.len());
    let encode = move || {
        // Advanced on the blocking thread: the upgrade is a registry pass.
        let upgraded = across_pq_upgrade
            .map(|epoch| super::validator::state_for_epoch(&store, resolved.block_root, epoch))
            .transpose()?;
        let state = upgraded.as_deref().unwrap_or(resolved.state.as_ref());
        // Checked before anything is encoded, so a mismatch is this `500`
        // and never a body cut short or a registry silently truncated.
        if state.validator_count() != state.iter_balances().len() {
            return Err(ApiError::Internal(
                "the registry and balances disagree in length",
            ));
        }
        let selected = (!ids.is_empty()).then(|| selected_indices(&store, state, &ids));
        let expected = selected
            .as_ref()
            .map_or(state.validator_count(), BTreeSet::len);
        let capacity = expected.min(PRESIZED_VALIDATOR_ENTRIES) * VALIDATOR_ENTRY_JSON_BYTES;
        let mut body = Vec::with_capacity(capacity);
        push_flagged_head(&mut body, resolved.execution_optimistic, resolved.finalized);
        ValidatorsView {
            state,
            indices: selected.as_ref(),
            statuses,
            epoch: compute_epoch_at_slot(state.slot()),
        }
        .push_json(&mut body)?;
        body.push(b'}');
        Ok(body)
    };
    // The job permit is released once the body is encoded: a client that
    // reads it slowly must not hold one of the gate's few permits, which the
    // submission endpoints need too. A whole-registry body is held under the
    // large-response gate instead, and a long id list's under the medium one,
    // until it has been sent.
    let body = if whole_registry {
        admission.run_large_body(encode).await?
    } else if medium {
        admission.run_medium_body(encode).await?
    } else {
        axum::body::Body::from(admission.jobs.run_blocking(encode).await??)
    };
    Ok(body_response(body, crate::JSON_CONTENT_TYPE))
}

/// The PQ fork epoch, when a `head` lookup naming only leanXMSS keys is to be
/// answered from the head advanced across the PQ upgrade rather than from
/// the head itself: the head is pre-PQ and the clock is in the epoch before
/// the upgrade or later.
///
/// A pre-PQ registry holds BLS keys only: the leanXMSS keys validators
/// registered in heze become theirs at the upgrade. A PQ validator client
/// resolves its keys through this lookup before it asks for its duties
/// (which the duty endpoints already compute across the upgrade), at the
/// upgrade epoch's first slot, while the head is still the last heze block:
/// without this it would find none until another client's PQ block made the
/// head a PQ state. The advanced state is the one those duty endpoints read,
/// from fork choice's checkpoint-state cache.
fn names_keys_across_the_pq_upgrade(
    store: &Store,
    state_id: &str,
    resolved: &ResolvedState,
    ids: &[ValidatorId],
) -> Option<Epoch> {
    use ethlambda_types::beacon::fork::ForkName;
    if state_id != "head" || resolved.state.fork_name() >= ForkName::Pq {
        return None;
    }
    let xmss_keys_only = !ids.is_empty()
        && ids.iter().all(|id| {
            matches!(id, ValidatorId::Pubkey(pubkey) if !XmssPubkey::is_legacy_request_key(pubkey))
        });
    if !xmss_keys_only {
        return None;
    }
    let config = store.config();
    let pq_epoch = config.fork_epoch(ForkName::Pq);
    let clock_epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(store));
    (pq_epoch != FAR_FUTURE_EPOCH && clock_epoch.saturating_add(1) >= pq_epoch).then_some(pq_epoch)
}

/// `GET .../validators/{validator_id}`: one registry entry, by index or by
/// public key, as the `data` object itself rather than a one-element list.
///
/// What a validator client may resolve its keys' indices with, one call per
/// key: a key answered with a 404 has no index for it, which leaves that
/// validator unable to take any duty.
async fn get_validator(
    Path((state_id, validator_id)): Path<(String, String)>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    match validator_response(&store, admission, &state_id, &validator_id).await {
        Ok(body) => crate::json_response(body),
        Err(err) => err.into_response(),
    }
}

async fn validator_response(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    validator_id: &str,
) -> Result<serde_json::Value, ApiError> {
    let id = ValidatorId::parse(validator_id)?;
    let admission = RpcAdmission::of(admission);
    let resolved = resolve(store, &admission, state_id).await?;
    let store = store.clone();
    admission
        .jobs
        .run_blocking(move || {
            let state = resolved.state.as_ref();
            let index = selected_indices(&store, state, &[id])
                .into_iter()
                .next()
                .ok_or(ApiError::NotFound("validator not found"))?;
            let validator = state
                .validator(index)
                .map_err(|_| ApiError::NotFound("validator not found"))?;
            let balance = state
                .balance(index)
                .map_err(|_| ApiError::Internal("the registry and balances disagree in length"))?;
            let status =
                ValidatorStatus::of(validator, balance, compute_epoch_at_slot(state.slot()));
            Ok(serde_json::json!({
                "execution_optimistic": resolved.execution_optimistic,
                "finalized": resolved.finalized,
                "data": ValidatorEntry {
                    index,
                    balance,
                    status: status.name(),
                    validator: ValidatorView::of(state, index, validator),
                },
            }))
        })
        .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::beacon_fixture;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    const ANCHOR_SLOT: u64 = 64;

    async fn get(uri: &str, accept: Option<&str>) -> axum::response::Response {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let app = routes().with_state(fixture.store);
        let mut request = Request::builder().uri(uri);
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        app.oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn body_json(response: axum::response::Response) -> serde_json::Value {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    /// Exactly what `bin/ethlambda/src/checkpoint_sync.rs` asks other clients
    /// for, so serving it makes this client checkpoint-syncable from itself.
    #[tokio::test]
    async fn the_finalized_state_comes_back_as_ssz_for_checkpoint_sync() {
        let response = get(
            "/eth/v2/debug/beacon/states/finalized",
            Some("application/octet-stream"),
        )
        .await;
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
            "phase0"
        );

        // The bytes have to decode back into the state they came from, since
        // checkpoint sync's whole job is to do exactly that.
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let slot = ethlambda_types::beacon::containers::BeaconState::slot_from_ssz(&body)
            .expect("the body is a beacon state");
        assert_eq!(slot, ANCHOR_SLOT);
    }

    #[tokio::test]
    async fn a_state_comes_back_as_json_by_default() {
        let json = body_json(get("/eth/v2/debug/beacon/states/head", None).await).await;
        assert_eq!(json["version"], "phase0");
        assert_eq!(json["data"]["slot"], "65", "integers are quoted");
        assert!(
            json["data"]["genesis_validators_root"]
                .as_str()
                .unwrap()
                .starts_with("0x")
        );
    }

    /// A `0x` id is a state root: the head state's own root finds it, and a
    /// root no state has is a 404.
    #[tokio::test]
    async fn a_state_is_found_by_its_root_and_an_unknown_root_is_a_404() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let state = fixture
            .store
            .get_state(&fixture.head_root)
            .unwrap()
            .unwrap();
        let root = state.compute_state_root();
        let app = routes().with_state(fixture.store);
        let request = |uri: String| Request::builder().uri(uri).body(Body::empty()).unwrap();

        let response = app
            .clone()
            .oneshot(request(format!(
                "/eth/v1/beacon/states/0x{root:x}/finality_checkpoints"
            )))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let unknown = format!("0x{}", "cd".repeat(32));
        let response = app
            .oneshot(request(format!("/eth/v2/debug/beacon/states/{unknown}")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// An `Accept` that takes neither JSON nor SSZ is a 406 before any state
    /// is read.
    #[tokio::test]
    async fn a_state_export_refuses_an_unacceptable_accept() {
        let response = get("/eth/v2/debug/beacon/states/head", Some("text/html")).await;
        assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
        let response = get(
            "/eth/v2/debug/beacon/states/head",
            Some("application/json;q=0, application/octet-stream;q=0"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
    }

    /// The exported state is the canonical one, whatever import cached in it.
    mod canonical_export {
        use super::*;
        use ethlambda_state_transition::beacon::fork_choice::{
            DataAvailability, PayloadValidity, get_forkchoice_store, on_block,
        };
        use ethlambda_storage::{ForkCheckpoints, backend::InMemoryBackend};
        use ethlambda_types::{beacon::config::Config, beacon::fork::ForkName};
        use std::sync::Arc;

        /// The regression: import a real block, as the chain actor does,
        /// which caches the post-state's root in its `latest_block_header`;
        /// then export it and merkleize what comes back, independently.
        #[tokio::test]
        async fn an_imported_blocks_exported_state_hashes_to_the_blocks_state_root() {
            let config = Config::mainnet();
            let (anchor_state, anchor_block) = crate::test_utils::fulu_anchor();
            let mut store = get_forkchoice_store(
                Arc::new(InMemoryBackend::new()),
                anchor_state.clone(),
                anchor_block,
                &config,
            )
            .unwrap();
            let slot = anchor_state.slot() + 1;
            let block = crate::test_utils::fulu_signed_block_on(&anchor_state, slot, &config);
            let root = block.message_hash_tree_root();
            let declared = block.state_root();
            let config_ms = store.config();
            store
                .set_time_ms(config_ms.genesis_time_ms() + slot * config_ms.slot_duration_ms)
                .unwrap();
            let committees = store.committee_cache();
            on_block(
                &mut store,
                block,
                &config,
                &DataAvailability::NotRequired,
                &PayloadValidity::NotRequired,
                &committees,
            )
            .unwrap();
            store
                .update_checkpoints(ForkCheckpoints::head_only(root))
                .unwrap();

            // The stored state is not the canonical object: import cached
            // its own root in it, so its plain merkle root is something else.
            let stored = store.get_state(&root).unwrap().unwrap();
            assert_eq!(stored.latest_block_header().state_root, declared);
            assert_ne!(stored.hash_tree_root(), declared);

            let app = routes().with_state(store.clone());
            for id in [
                "head".to_owned(),
                format!("0x{declared:x}"),
                slot.to_string(),
            ] {
                let uri = format!("/eth/v2/debug/beacon/states/{id}");
                let ssz = app
                    .clone()
                    .oneshot(
                        Request::get(&uri)
                            .header("accept", "application/octet-stream")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(ssz.status(), StatusCode::OK, "{id}");
                let bytes = ssz.into_body().collect().await.unwrap().to_bytes();
                let exported = BeaconState::from_ssz(ForkName::Fulu, &bytes).unwrap();
                assert_eq!(exported.hash_tree_root(), declared, "{id}: SSZ export");
                assert!(exported.latest_block_header().state_root.is_zero());

                let json = app
                    .clone()
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(json.status(), StatusCode::OK, "{id}");
                let json = body_json(json).await;
                assert_eq!(
                    json["data"],
                    serde_json::to_value(&exported).unwrap(),
                    "{id}: the JSON export is the same canonical object"
                );
                assert_eq!(
                    json["data"]["latest_block_header"]["state_root"],
                    format!("0x{}", "00".repeat(32))
                );
            }
            // The store's shared copy was never touched by the exports.
            let stored = store.get_state(&root).unwrap().unwrap();
            assert_eq!(stored.latest_block_header().state_root, declared);
        }

        /// A finalized checkpoint whose block precedes its epoch's first slot,
        /// as after an empty boundary slot: the finalized state is that
        /// block's state advanced to the boundary, exported canonically, and
        /// checkpoint sync anchors a new store on it and the block at its
        /// header's slot.
        #[tokio::test]
        async fn an_advanced_finalized_state_anchors_a_new_store() {
            use ethlambda_types::{
                beacon::signing::{compute_epoch_at_slot, compute_start_slot_at_epoch},
                checkpoint::Checkpoint,
            };
            let config = Config::mainnet();
            let (anchor_state, anchor_block) = crate::test_utils::fulu_anchor();
            let mut store = get_forkchoice_store(
                Arc::new(InMemoryBackend::new()),
                anchor_state.clone(),
                anchor_block,
                &config,
            )
            .unwrap();
            let slot = anchor_state.slot() + 1;
            let block = crate::test_utils::fulu_signed_block_on(&anchor_state, slot, &config);
            let root = block.message_hash_tree_root();
            let clock = store.config();
            store
                .set_time_ms(clock.genesis_time_ms() + slot * clock.slot_duration_ms)
                .unwrap();
            let committees = store.committee_cache();
            on_block(
                &mut store,
                block.clone(),
                &config,
                &DataAvailability::NotRequired,
                &PayloadValidity::NotRequired,
                &committees,
            )
            .unwrap();
            let boundary = compute_start_slot_at_epoch(compute_epoch_at_slot(slot) + 1);
            let finalized = Checkpoint {
                root,
                slot: boundary,
            };
            store
                .update_checkpoints(ForkCheckpoints::new(root, None, Some(finalized)))
                .unwrap();

            let app = routes().with_state(store);
            let response = app
                .clone()
                .oneshot(
                    Request::get("/eth/v2/debug/beacon/states/finalized")
                        .header("accept", "application/octet-stream")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let exported = BeaconState::from_ssz(ForkName::Fulu, &bytes).unwrap();
            assert_eq!(exported.slot(), boundary);
            assert_eq!(exported.latest_block_header().slot, slot);

            let checkpoints = body_json(
                app.oneshot(
                    Request::get("/eth/v1/beacon/states/finalized/finality_checkpoints")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
            )
            .await;
            assert_eq!(checkpoints["finalized"], true);

            get_forkchoice_store(Arc::new(InMemoryBackend::new()), exported, block, &config)
                .expect("the advanced export anchors a store");
        }

        /// What checkpoint sync does with an export: the `finalized` state
        /// and the block at its header's slot anchor a new store.
        #[tokio::test]
        async fn the_finalized_export_anchors_a_new_store() {
            let config = Config::mainnet();
            let (anchor_state, anchor_block) = crate::test_utils::fulu_anchor();
            let store = get_forkchoice_store(
                Arc::new(InMemoryBackend::new()),
                anchor_state,
                anchor_block.clone(),
                &config,
            )
            .unwrap();
            let response = routes()
                .with_state(store)
                .oneshot(
                    Request::get("/eth/v2/debug/beacon/states/finalized")
                        .header("accept", "application/octet-stream")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let exported = BeaconState::from_ssz(ForkName::Fulu, &bytes).unwrap();
            assert_eq!(exported.hash_tree_root(), anchor_block.state_root());
            get_forkchoice_store(
                Arc::new(InMemoryBackend::new()),
                exported,
                anchor_block,
                &config,
            )
            .expect("the export anchors a store");
        }
    }

    #[tokio::test]
    async fn finality_checkpoints_report_all_three() {
        let response = get("/eth/v1/beacon/states/head/finality_checkpoints", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;

        for field in ["previous_justified", "current_justified", "finalized"] {
            assert!(
                json["data"][field]["epoch"].is_string(),
                "{field} epoch must be quoted, got {}",
                json["data"][field]["epoch"]
            );
            assert!(
                json["data"][field]["root"]
                    .as_str()
                    .unwrap()
                    .starts_with("0x")
            );
        }
    }

    #[tokio::test]
    async fn the_fork_is_the_one_the_state_carries() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let head_state = fixture
            .store
            .get_state(&fixture.head_root)
            .unwrap()
            .unwrap();
        let expected = serde_json::to_value(head_state.fork()).unwrap();

        let response = get("/eth/v1/beacon/states/head/fork", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["data"], expected);
        assert!(
            json["data"]["epoch"].is_string(),
            "the epoch must be quoted"
        );
        assert!(json["execution_optimistic"].is_boolean());
        assert!(json["finalized"].is_boolean());
    }

    #[tokio::test]
    async fn the_finalized_states_fork_is_marked_finalized() {
        let response = get("/eth/v1/beacon/states/finalized/fork", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["finalized"], true);
    }

    /// The same refusal every other state endpoint gives: state roots are not
    /// indexed, so a `0x` id is a 404 rather than a guess.
    #[tokio::test]
    async fn a_fork_by_state_root_is_a_404() {
        let root = format!("0x{}", "ab".repeat(32));
        let response = get(&format!("/eth/v1/beacon/states/{root}/fork"), None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    mod validators {
        use super::*;
        use crate::test_utils::beacon_store_at;
        use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
        use ethlambda_types::beacon::fork::ForkName;

        const COUNT: usize = 8;

        fn app() -> (Router, BeaconState) {
            let state = with_signing_validators_at(ForkName::Fulu, COUNT);
            let (store, _root) = beacon_store_at(state.clone());
            (routes().with_state(store), state)
        }

        async fn post(body: serde_json::Value) -> axum::response::Response {
            let (app, _) = app();
            let request = Request::post("/eth/v1/beacon/states/head/validators")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            app.oneshot(request).await.unwrap()
        }

        fn pubkey_hex(state: &BeaconState, index: usize) -> String {
            format!(
                "0x{}",
                hex::encode(state.validator(index as u64).unwrap().pubkey.0)
            )
        }

        /// What `ethlambda validator` sends: its keys, to learn their indices.
        async fn get_one(validator_id: &str) -> axum::response::Response {
            let (app, _) = app();
            let uri = format!("/eth/v1/beacon/states/head/validators/{validator_id}");
            app.oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap()
        }

        /// No ids, or more than `MAX_IDS_FOR_MEDIUM_GATE`, needs the
        /// large-response gate only; more than `MAX_IDS_WITHOUT_MEMORY_GATE`
        /// but no more than that, the medium one only; fewer, neither.
        #[tokio::test]
        async fn an_id_list_needs_the_memory_admission_its_length_names() {
            use crate::beacon::admission::{
                AdmissionLimits, Gate, MAX_IDS_FOR_MEDIUM_GATE, MAX_IDS_WITHOUT_MEMORY_GATE,
            };
            let state = with_signing_validators_at(ForkName::Fulu, COUNT);
            let (store, _root) = beacon_store_at(state);
            // Each gate is full, and its queue waits out at once in this test.
            let full = || Gate::new("test", 1, 0, std::time::Duration::ZERO);
            let large_full = RpcAdmission {
                large_responses: full(),
                ..RpcAdmission::new(AdmissionLimits::default())
            };
            let _large_held = large_full.large_responses.try_enter().unwrap();
            let medium_full = RpcAdmission {
                medium_responses: full(),
                ..RpcAdmission::new(AdmissionLimits::default())
            };
            let _medium_held = medium_full.medium_responses.try_enter().unwrap();
            let post = |admission: &RpcAdmission, count: usize| {
                let app = routes()
                    .with_state(store.clone())
                    .layer(axum::Extension(admission.clone()));
                let ids: Vec<String> = (0..count).map(|id| id.to_string()).collect();
                let body = serde_json::json!({ "ids": ids }).to_string();
                async move {
                    let request = Request::post("/eth/v1/beacon/states/head/validators")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap();
                    app.oneshot(request).await.unwrap().status()
                }
            };
            let unavailable = StatusCode::SERVICE_UNAVAILABLE;
            for count in [0, MAX_IDS_FOR_MEDIUM_GATE + 1] {
                assert_eq!(post(&large_full, count).await, unavailable, "{count}");
                assert_eq!(post(&medium_full, count).await, StatusCode::OK, "{count}");
            }
            for count in [MAX_IDS_WITHOUT_MEMORY_GATE + 1, MAX_IDS_FOR_MEDIUM_GATE] {
                assert_eq!(post(&medium_full, count).await, unavailable, "{count}");
                assert_eq!(post(&large_full, count).await, StatusCode::OK, "{count}");
            }
            for count in [3, MAX_IDS_WITHOUT_MEMORY_GATE] {
                assert_eq!(post(&large_full, count).await, StatusCode::OK, "{count}");
                assert_eq!(post(&medium_full, count).await, StatusCode::OK, "{count}");
            }
        }

        /// What a validator client may resolve each key's index with.
        /// The answer is the same entry the list endpoint gives, as an object.
        #[tokio::test]
        async fn one_validator_by_pubkey_or_index_is_the_list_entry() {
            let (_, state) = app();
            let listed = body_json(post(serde_json::json!({ "ids": ["5"] })).await).await;
            let expected = &listed["data"][0];

            for id in [pubkey_hex(&state, 5), "5".to_owned()] {
                let response = get_one(&id).await;
                assert_eq!(response.status(), StatusCode::OK, "{id}");
                let json = body_json(response).await;
                assert_eq!(&json["data"], expected, "{id}");
                assert!(json["execution_optimistic"].is_boolean());
                assert!(json["finalized"].is_boolean());
            }
        }

        /// Unlike the list endpoint, which omits an id naming no validator,
        /// this one has nothing to answer with.
        #[tokio::test]
        async fn one_unknown_validator_is_a_404() {
            let unknown_key = format!("0x{}", "ab".repeat(48));
            for id in [unknown_key, COUNT.to_string()] {
                assert_eq!(get_one(&id).await.status(), StatusCode::NOT_FOUND, "{id}");
            }
        }

        #[tokio::test]
        async fn one_malformed_validator_id_is_a_400() {
            for id in [
                "0x1234",
                "not-an-index",
                "+5",
                "%2B5",
                "-0",
                "%205",
                "5%20",
                "18446744073709551616",
            ] {
                assert_eq!(get_one(id).await.status(), StatusCode::BAD_REQUEST, "{id}");
            }
        }

        /// An index is ASCII decimal digits only, up to `u64::MAX`: no sign,
        /// no whitespace, nothing a looser parser would read as a number.
        #[test]
        fn a_validator_index_is_strict_unsigned_decimal() {
            for (text, index) in [
                ("0", 0),
                ("5", 5),
                ("007", 7),
                ("18446744073709551615", u64::MAX),
            ] {
                assert_eq!(
                    ValidatorId::parse(text).unwrap(),
                    ValidatorId::Index(index),
                    "{text}"
                );
            }
            for text in [
                "",
                "+5",
                "-5",
                " 5",
                "5 ",
                "5\n",
                "1_0",
                "1e3",
                "18446744073709551616",
                "\u{0661}",
            ] {
                assert!(
                    matches!(ValidatorId::parse(text), Err(ApiError::BadRequest(_))),
                    "{text:?}"
                );
            }
        }

        #[tokio::test]
        async fn a_pubkey_resolves_to_its_index() {
            let (_, state) = app();
            let json =
                body_json(post(serde_json::json!({ "ids": [pubkey_hex(&state, 5)] })).await).await;
            let data = json["data"].as_array().unwrap();
            assert_eq!(data.len(), 1);
            assert_eq!(data[0]["index"], "5");
            assert_eq!(data[0]["status"], "active_ongoing");
            assert_eq!(data[0]["validator"]["pubkey"], pubkey_hex(&state, 5));
            assert!(data[0]["balance"].is_string(), "integers are quoted");
        }

        /// A `null` filter is the Beacon API's "no filtering on that
        /// attribute", not a malformed body.
        #[tokio::test]
        async fn a_null_filter_does_not_filter() {
            let (_, state) = app();
            let body = serde_json::json!({ "ids": [pubkey_hex(&state, 5)], "statuses": null });
            let response = post(body).await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = body_json(response).await;
            assert_eq!(json["data"].as_array().unwrap().len(), 1);

            let response = post(serde_json::json!({ "ids": null, "statuses": null })).await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = body_json(response).await;
            assert_eq!(json["data"].as_array().unwrap().len(), COUNT);
        }

        #[tokio::test]
        async fn an_unknown_id_is_omitted_not_an_error() {
            let unknown = format!("0x{}", "ab".repeat(48));
            let json =
                body_json(post(serde_json::json!({ "ids": ["2", unknown, "999"] })).await).await;
            let data = json["data"].as_array().unwrap();
            assert_eq!(data.len(), 1);
            assert_eq!(data[0]["index"], "2");
        }

        #[tokio::test]
        async fn no_ids_means_every_validator() {
            let json = body_json(post(serde_json::json!({})).await).await;
            assert_eq!(json["data"].as_array().unwrap().len(), COUNT);
        }

        #[tokio::test]
        async fn a_malformed_id_is_a_400() {
            let response = post(serde_json::json!({ "ids": ["0x1234"] })).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn a_coarse_status_filter_selects_its_fine_statuses() {
            let active = body_json(post(serde_json::json!({ "statuses": ["active"] })).await).await;
            assert_eq!(active["data"].as_array().unwrap().len(), COUNT);
            let exited = body_json(post(serde_json::json!({ "statuses": ["exited"] })).await).await;
            assert!(exited["data"].as_array().unwrap().is_empty());
        }

        /// A state whose validators span the lifecycle: one each pending
        /// (twice), exiting, slashed while active, exited (twice) and
        /// withdrawn, around ones still active.
        fn state_with_every_status() -> BeaconState {
            let mut state = with_signing_validators_at(ForkName::Fulu, COUNT);
            let later = compute_epoch_at_slot(state.slot()) + 10;
            let now = compute_epoch_at_slot(state.slot());
            let mut set = |index: u64, edit: &dyn Fn(&mut Validator)| {
                edit(state.validator_mut(index).unwrap());
            };
            set(1, &|v| {
                v.activation_epoch = later;
                v.activation_eligibility_epoch = FAR_FUTURE_EPOCH;
            });
            set(2, &|v| {
                v.activation_epoch = later;
                v.activation_eligibility_epoch = now;
            });
            set(3, &|v| v.exit_epoch = later);
            set(4, &|v| {
                v.exit_epoch = later;
                v.slashed = true;
            });
            set(5, &|v| {
                v.exit_epoch = now;
                v.withdrawable_epoch = later;
            });
            set(6, &|v| {
                v.exit_epoch = now;
                v.withdrawable_epoch = later;
                v.slashed = true;
            });
            set(7, &|v| {
                v.exit_epoch = now;
                v.withdrawable_epoch = now;
            });
            *state.balance_mut(7).unwrap() = 0;
            state
        }

        /// The entries the list endpoint must answer with: the matching ones,
        /// collected, in registry order.
        fn expected_entries<'a>(
            state: &'a BeaconState,
            ids: Option<&[u64]>,
            statuses: &[&str],
        ) -> Vec<ValidatorEntry<'a>> {
            let statuses = statuses
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>();
            let filter = StatusFilter::parse(&statuses).unwrap();
            let epoch = compute_epoch_at_slot(state.slot());
            // An id past the registry names no validator and is left out.
            let count = state.validator_count() as u64;
            let indices: Vec<u64> = match ids {
                Some(ids) => ids
                    .iter()
                    .copied()
                    .filter(|index| *index < count)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                None => (0..count).collect(),
            };
            indices
                .into_iter()
                .filter_map(|index| {
                    let validator = state.validator(index).unwrap();
                    let balance = state.balance(index).unwrap();
                    let status = ValidatorStatus::of(validator, balance, epoch);
                    filter.selects(status).then_some(ValidatorEntry {
                        index,
                        balance,
                        status: status.name(),
                        validator: ValidatorView::of(state, index, validator),
                    })
                })
                .collect()
        }

        /// What the list endpoint answered before it streamed: the matching
        /// entries collected, then encoded through a `serde_json::json!`
        /// tree. Kept as the reference the streamed body must parse equal to.
        fn collected(
            state: &BeaconState,
            ids: Option<&[u64]>,
            statuses: &[&str],
            flags: &serde_json::Value,
        ) -> serde_json::Value {
            serde_json::json!({
                "execution_optimistic": flags["execution_optimistic"],
                "finalized": flags["finalized"],
                "data": expected_entries(state, ids, statuses),
            })
        }

        /// What serde_json writes for the typed body, the bytes the direct
        /// writer must reproduce exactly.
        fn typed_bytes(
            state: &BeaconState,
            ids: Option<&[u64]>,
            statuses: &[&str],
            flags: &serde_json::Value,
        ) -> Vec<u8> {
            serde_json::to_vec(&crate::beacon::Flagged {
                execution_optimistic: flags["execution_optimistic"].as_bool().unwrap(),
                finalized: flags["finalized"].as_bool().unwrap(),
                data: expected_entries(state, ids, statuses),
            })
            .unwrap()
        }

        /// The streamed list parses to exactly what the collected encoding
        /// gave, for the whole registry and for named ids, filtered and not.
        /// Only the order of an object's keys differs: the typed encoding
        /// writes them as declared, the `json!` tree sorted them. Its bytes
        /// are, byte for byte, serde_json's encoding of the typed entries.
        #[tokio::test]
        async fn the_streamed_list_is_the_json_the_collected_one_was() {
            let state = state_with_every_status();
            let (store, _root) = beacon_store_at(state.clone());
            let app = routes().with_state(store);
            let cases: [(Option<&[u64]>, &[&str]); 8] = [
                (None, &[]),
                (None, &["pending"]),
                (None, &["active_exiting", "withdrawal"]),
                (None, &["exited_slashed"]),
                (Some(&[7, 1, 3, 1, 99]), &[]),
                (Some(&[0, 2, 4, 6]), &["active"]),
                // Nothing selected: an empty list either way.
                (Some(&[0]), &["exited"]),
                (None, &["withdrawal_possible"]),
            ];
            let mut statuses_seen = HashSet::new();
            for (ids, statuses) in cases {
                let mut body = serde_json::Map::new();
                if let Some(ids) = ids {
                    let ids: Vec<String> = ids.iter().map(u64::to_string).collect();
                    body.insert("ids".into(), serde_json::json!(ids));
                }
                body.insert("statuses".into(), serde_json::json!(statuses));
                let request = Request::post("/eth/v1/beacon/states/head/validators")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::Value::Object(body).to_string()))
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK, "{ids:?} {statuses:?}");
                assert_eq!(
                    response.headers().get("content-type").unwrap(),
                    crate::JSON_CONTENT_TYPE
                );
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(
                    json,
                    collected(&state, ids, statuses, &json),
                    "{ids:?} {statuses:?}"
                );
                assert_eq!(
                    String::from_utf8(body.to_vec()).unwrap(),
                    String::from_utf8(typed_bytes(&state, ids, statuses, &json)).unwrap(),
                    "{ids:?} {statuses:?}"
                );
                for entry in json["data"].as_array().unwrap() {
                    statuses_seen.insert(entry["status"].as_str().unwrap().to_owned());
                }
            }
            assert_eq!(statuses_seen.len(), 8, "the cases cover {statuses_seen:?}");
        }

        /// A registry and a balance list of different lengths is a `500`
        /// naming the disagreement, for the whole registry and for named ids
        /// alike, never a list cut at the shorter of the two.
        #[tokio::test]
        async fn a_registry_and_balances_of_different_lengths_is_a_500() {
            let mut state = with_signing_validators_at(ForkName::Fulu, COUNT);
            let BeaconState::Fulu(fulu) = &mut state else {
                unreachable!("built as fulu")
            };
            fulu.balances.push(1).unwrap();
            let (store, _root) = beacon_store_at(state);
            let app = routes().with_state(store);
            for body in [serde_json::json!({}), serde_json::json!({ "ids": ["1"] })] {
                let request = Request::post("/eth/v1/beacon/states/head/validators")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "{body}"
                );
                let json = body_json(response).await;
                assert!(
                    json["message"]
                        .as_str()
                        .unwrap()
                        .contains("the registry and balances disagree in length"),
                    "{json}"
                );
            }
        }

        #[tokio::test]
        async fn get_takes_repeated_and_comma_separated_ids() {
            let (app, _) = app();
            let request = Request::get("/eth/v1/beacon/states/head/validators?id=1,3&id=4")
                .body(Body::empty())
                .unwrap();
            let json = body_json(app.oneshot(request).await.unwrap()).await;
            let indices: Vec<&str> = json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["index"].as_str().unwrap())
                .collect();
            assert_eq!(indices, ["1", "3", "4"]);
        }

        /// A list nobody reads does not keep its job permit: the permit is
        /// released once the body is encoded, so a slow reader cannot starve
        /// the submission endpoints sharing the gate.
        #[tokio::test]
        async fn an_unread_list_holds_no_job_permit() {
            use crate::beacon::admission::{AdmissionLimits, RpcAdmission};
            let state = with_signing_validators_at(ForkName::Fulu, COUNT);
            let (store, _root) = beacon_store_at(state);
            let admission = RpcAdmission::new(AdmissionLimits {
                jobs: 1,
                ..AdmissionLimits::default()
            });
            let app = routes()
                .with_state(store)
                .layer(axum::Extension(admission.clone()));
            let request = || {
                Request::get("/eth/v1/beacon/states/head/validators")
                    .body(Body::empty())
                    .unwrap()
            };
            let unread = app.clone().oneshot(request()).await.unwrap();
            assert_eq!(unread.status(), StatusCode::OK);
            assert_eq!(
                admission.jobs.available(),
                1,
                "released with the body unread"
            );
            let second = app.oneshot(request()).await.unwrap();
            assert_eq!(second.status(), StatusCode::OK);
            drop(unread);
        }

        /// The Beacon API's GET limit: 64 ids is fine, 65 is a 414, and the
        /// POST form takes any number.
        #[tokio::test]
        async fn more_than_64_ids_in_a_get_is_a_414() {
            let ids = |n: usize| {
                (0..n)
                    .map(|i| (i % COUNT).to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            for (n, expected) in [(64, StatusCode::OK), (65, StatusCode::URI_TOO_LONG)] {
                let (app, _) = app();
                let uri = format!("/eth/v1/beacon/states/head/validators?id={}", ids(n));
                let response = app
                    .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected, "{n} ids");
            }
            let many: Vec<String> = (0..200).map(|i| (i % COUNT).to_string()).collect();
            let response = post(serde_json::json!({ "ids": many })).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                body_json(response).await["data"].as_array().unwrap().len(),
                COUNT,
                "repeated ids are listed once"
            );
        }

        /// An unknown status is a 400, decided before the state is looked up:
        /// a state id that resolves to nothing still answers 400, not 404.
        #[tokio::test]
        async fn an_unknown_status_is_a_400_before_the_state_is_read() {
            let unknown_state = format!("0x{}", "cd".repeat(32));
            let (app, _) = app();
            let uri = format!("/eth/v1/beacon/states/{unknown_state}/validators?status=sleeping");
            let response = app
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let response = post(serde_json::json!({ "statuses": ["active", "bogus"] })).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        /// A pubkey and an index naming the same validator, and a repeat, list
        /// it once, in registry order.
        #[tokio::test]
        async fn ids_naming_one_validator_twice_list_it_once() {
            let (_, state) = app();
            let body = serde_json::json!({
                "ids": [pubkey_hex(&state, 6), "6", "2", pubkey_hex(&state, 2)]
            });
            let json = body_json(post(body).await).await;
            let indices: Vec<&str> = json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["index"].as_str().unwrap())
                .collect();
            assert_eq!(indices, ["2", "6"]);
        }

        /// A store whose shared pubkey cache was fed from another fork's
        /// registry, where index 4 holds a different key, so this state's own
        /// key at 4 is nowhere in it: the case the fallback pass exists for.
        fn store_fed_from_another_fork() -> (Store, BeaconState) {
            let state = with_signing_validators_at(ForkName::Fulu, COUNT);
            let (store, _root) = beacon_store_at(state.clone());
            let cache = store.pubkey_index_cache();
            assert_eq!(
                cache.covered_len(ethlambda_storage::KeyForm::Bls),
                0,
                "the cache starts empty"
            );
            let mut other_fork = state.clone();
            let foreign = BlsPubkey([0xCD; 48]);
            other_fork.validator_mut(4).unwrap().pubkey = foreign;
            assert_eq!(cache.verified_index(&other_fork, &foreign), Some(4));
            (store, state)
        }

        /// The batched selection answers what a registry scan answers for a
        /// mix of ids: indices, pubkeys, repeats, an index past the registry,
        /// a key not registered, another fork's key, and this state's key
        /// that the cache holds at another fork's layout.
        #[test]
        fn selected_indices_agree_with_a_registry_scan() {
            let (store, state) = store_fed_from_another_fork();
            let key = |index: u64| state.validator(index).unwrap().pubkey;
            let ids = [
                ValidatorId::Pubkey(key(2)),
                ValidatorId::Pubkey(key(4)),
                ValidatorId::Pubkey(BlsPubkey([0xCD; 48])),
                ValidatorId::Pubkey(BlsPubkey([0xEE; 48])),
                ValidatorId::Index(1),
                ValidatorId::Index(COUNT as u64),
                ValidatorId::Pubkey(key(2)),
                ValidatorId::Pubkey(key(7)),
            ];
            let scanned: BTreeSet<u64> = ids
                .iter()
                .filter_map(|id| match id {
                    ValidatorId::Index(index) => {
                        (*index < state.validator_count() as u64).then_some(*index)
                    }
                    ValidatorId::Pubkey(pubkey) => state
                        .iter_validators()
                        .position(|validator| validator.pubkey == *pubkey)
                        .map(|index| index as u64),
                })
                .collect();
            assert_eq!(scanned, BTreeSet::from([1, 2, 4, 7]));
            assert_eq!(selected_indices(&store, &state, &ids), scanned);
        }

        /// A key the cache could not place is found by the registry pass and
        /// recorded there, so the next request naming it is answered from
        /// the cache without covering another position; a key the registry
        /// does not hold is not recorded.
        #[test]
        fn a_key_found_by_the_fallback_pass_is_kept_in_the_cache() {
            let (store, state) = store_fed_from_another_fork();
            let cache = store.pubkey_index_cache();
            let own = state.validator(4).unwrap().pubkey;
            assert_eq!(cache.verified_index(&state, &own), None, "not placed");
            let covered = cache.covered_len(ethlambda_storage::KeyForm::Bls);

            let found = selected_indices(&store, &state, &[ValidatorId::Pubkey(own)]);
            assert_eq!(found, BTreeSet::from([4]));
            assert_eq!(cache.verified_index(&state, &own), Some(4), "kept");
            assert_eq!(cache.covered_len(ethlambda_storage::KeyForm::Bls), covered);

            let unknown = BlsPubkey([0xEE; 48]);
            assert!(selected_indices(&store, &state, &[ValidatorId::Pubkey(unknown)]).is_empty());
            assert!(cache.candidates(&unknown).is_empty(), "nothing kept");
        }

        #[test]
        fn status_follows_the_lifecycle() {
            let epoch = 10;
            let validator = |eligibility, activation, exit, withdrawable, slashed| Validator {
                activation_eligibility_epoch: eligibility,
                activation_epoch: activation,
                exit_epoch: exit,
                withdrawable_epoch: withdrawable,
                slashed,
                ..Default::default()
            };
            let far = FAR_FUTURE_EPOCH;
            let cases = [
                (
                    validator(far, far, far, far, false),
                    0,
                    "pending_initialized",
                ),
                (validator(5, far, far, far, false), 0, "pending_queued"),
                (validator(0, 1, far, far, false), 1, "active_ongoing"),
                (validator(0, 1, 20, 30, false), 1, "active_exiting"),
                (validator(0, 1, 20, 30, true), 1, "active_slashed"),
                (validator(0, 1, 5, 30, false), 1, "exited_unslashed"),
                (validator(0, 1, 5, 30, true), 1, "exited_slashed"),
                (validator(0, 1, 5, 8, false), 1, "withdrawal_possible"),
                (validator(0, 1, 5, 8, false), 0, "withdrawal_done"),
            ];
            for (validator, balance, expected) in cases {
                assert_eq!(
                    ValidatorStatus::of(&validator, balance, epoch).name(),
                    expected
                );
            }
        }
    }

    /// `fork_choice::on_block` and `get_forkchoice_store` cache a block's
    /// state root in its post-state's `latest_block_header`, a field the
    /// specification leaves zero until the slot moves past the block. Other
    /// clients' checkpoint sync checks `hash_tree_root(state)` against the
    /// block's `state_root`, so a served state must have the field cleared
    /// while it is inside its block's slot, and kept once it is past it.
    mod header_state_root {
        use super::*;
        use crate::test_utils::{
            beacon_store_at, beacon_store_with_head_block, phase0_beacon_block,
        };
        use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
        use ethlambda_types::beacon::{
            config::Config,
            containers::{BeaconBlockHeader, SignedBeaconBlock, phase0},
            fork::ForkName,
            primitives::HashTreeRoot as _,
        };
        use ethlambda_types::primitives::H256;

        /// A store whose head and finalized block is a block at `fork`'s
        /// state's own slot, with the state carrying that block's state root
        /// in `latest_block_header`, the way import leaves it. Returns the
        /// store, the block's state root and the stored state.
        fn store_with_cached_root(fork: ForkName) -> (Store, H256, BeaconState) {
            let mut state = with_validators_at(fork, 4);
            let slot = state.slot();
            let parent_root = H256::repeat_byte(0x11);
            *state.latest_block_header_mut() = BeaconBlockHeader {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body_root: phase0::BeaconBlockBody::default().hash_tree_root(),
            };
            let state_root = state.hash_tree_root();
            state.latest_block_header_mut().state_root = state_root;

            let mut block = phase0_beacon_block(slot, parent_root);
            let SignedBeaconBlock::Phase0(inner) = &mut block else {
                unreachable!("phase0_beacon_block builds a phase0 block");
            };
            inner.message.state_root = state_root;
            let root = block.message_hash_tree_root();
            assert_eq!(state.latest_block_header().hash_tree_root(), root);

            let store =
                beacon_store_with_head_block(state.clone(), Config::mainnet(), block, root, slot);
            (store, state_root, state)
        }

        async fn send(store: &Store, uri: &str, accept: &str) -> Response {
            let request = Request::get(uri)
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let response = routes()
                .with_state(store.clone())
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            response
        }

        async fn body_bytes(response: Response) -> Bytes {
            response.into_body().collect().await.unwrap().to_bytes()
        }

        fn state_ids(slot: u64) -> [String; 3] {
            ["head".to_owned(), "finalized".to_owned(), slot.to_string()]
        }

        #[tokio::test]
        async fn ssz_inside_the_blocks_slot_is_served_with_the_header_root_cleared() {
            for fork in [ForkName::Phase0, ForkName::Heze] {
                let (store, state_root, stored) = store_with_cached_root(fork);
                for id in state_ids(stored.slot()) {
                    let uri = format!("/eth/v2/debug/beacon/states/{id}");
                    let body =
                        body_bytes(send(&store, &uri, "application/octet-stream").await).await;
                    let served = BeaconState::from_ssz(fork, &body).expect("a state of the fork");

                    assert_eq!(
                        served.latest_block_header().state_root,
                        H256::ZERO,
                        "{fork} {id}"
                    );
                    assert_eq!(served.hash_tree_root(), state_root, "{fork} {id}");
                }
            }
        }

        #[tokio::test]
        async fn json_inside_the_blocks_slot_is_served_with_the_header_root_cleared() {
            let zero = format!("0x{}", "00".repeat(32));
            for fork in [ForkName::Phase0, ForkName::Heze] {
                let (store, _, stored) = store_with_cached_root(fork);
                for id in state_ids(stored.slot()) {
                    let uri = format!("/eth/v2/debug/beacon/states/{id}");
                    let json = body_json(send(&store, &uri, "application/json").await).await;

                    let header = &json["data"]["latest_block_header"];
                    assert_eq!(header["state_root"], zero.as_str(), "{fork} {id}");
                    assert_eq!(header["slot"], stored.slot().to_string(), "{fork} {id}");
                }
            }
        }

        /// The response is built from the stored state without clearing the
        /// root there: `compute_state_root` reads it back, and the next block
        /// writes it into `state_roots`.
        #[tokio::test]
        async fn serving_a_state_leaves_the_stored_one_untouched() {
            let (store, state_root, stored) = store_with_cached_root(ForkName::Heze);
            let uri = "/eth/v2/debug/beacon/states/head";
            send(&store, uri, "application/octet-stream").await;
            send(&store, uri, "application/json").await;

            let head = store.head().expect("a head");
            let after = store.get_state(&head).unwrap().expect("the head state");
            assert_eq!(after.latest_block_header().state_root, state_root);
            assert_eq!(*after, stored);
        }

        /// A checkpoint-synced anchor whose boundary slot was empty: the state
        /// is past its block, and `process_slot` already wrote the block's
        /// real state root into the header. That root is part of the state
        /// and is served as it is.
        #[tokio::test]
        async fn a_state_past_its_blocks_slot_keeps_its_header_root() {
            let filled = H256::repeat_byte(0x33);
            let mut state = with_validators_at(ForkName::Phase0, 4);
            let slot = state.slot();
            let header = state.latest_block_header_mut();
            header.slot = slot - 1;
            header.state_root = filled;
            let (store, _) = beacon_store_at(state);
            let uri = "/eth/v2/debug/beacon/states/finalized";

            let body = body_bytes(send(&store, uri, "application/octet-stream").await).await;
            let served = BeaconState::from_ssz(ForkName::Phase0, &body).expect("a phase0 state");
            assert_eq!(served.latest_block_header().state_root, filled);

            let json = body_json(send(&store, uri, "application/json").await).await;
            let served_root = &json["data"]["latest_block_header"]["state_root"];
            assert_eq!(served_root, format!("0x{}", hex::encode(filled.0)).as_str());
        }
    }

    #[tokio::test]
    async fn a_malformed_id_is_a_400_and_an_absent_one_a_404() {
        assert_eq!(
            get("/eth/v2/debug/beacon/states/nope", None).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            get("/eth/v2/debug/beacon/states/999999", None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
}
