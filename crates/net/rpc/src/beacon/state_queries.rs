//! Reads of one state that `state_id` names, beyond the registry routes in
//! [`super::states`]:
//!
//! | Route (under `/eth/v1/beacon/states/{state_id}`) | Answer |
//! |---|---|
//! | `GET /root` | the state's canonical root |
//! | `GET /committees` | an epoch's beacon committees, by `epoch`, `index`, `slot` |
//! | `GET /sync_committees` | the current or next sync committee, as indices |
//! | `GET /randao` | an epoch's RANDAO mix |
//! | `GET`, `POST /validator_balances` | balances, all or by id (JSON or SSZ) |
//! | `POST /validator_identities` | index, pubkey and activation epoch (JSON or SSZ) |
//! | `GET /pending_deposits` | the electra deposit queue (JSON or SSZ, versioned), a `400` from Izar on |
//! | `GET /pending_consolidations` | the electra consolidation queue (versioned) |
//! | `GET /pending_partial_withdrawals` | the electra partial withdrawal queue (versioned) |
//! | `GET /proposer_lookahead` | the fulu proposer lookahead (versioned) |
//!
//! Every state is resolved by [`crate::shared::state_id`], so a state root, a
//! skipped slot and a checkpoint's epoch boundary all mean what they mean
//! everywhere else, and the response flags are the resolver's. Anything that
//! walks the registry or encodes a large list runs on the blocking pool under
//! the API's job gate, and the bodies are typed: a whole-registry answer is
//! encoded element by element, never built as a JSON value tree first.

use std::collections::HashMap;

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_state_transition::beacon::helpers::accessors::{
    CommitteeCacheExt as _, PubkeyIndexCacheExt as _,
};
use ethlambda_storage::Store;
use ethlambda_types::{
    beacon::{
        constants::SYNC_COMMITTEE_SUBNET_COUNT,
        containers::BeaconState,
        fork::ForkName,
        preset,
        primitives::{BlsPubkey, ValidatorIndex},
        serde_helpers::{quoted_u64_seq, seq},
        signing::{compute_epoch_at_slot, compute_start_slot_at_epoch},
    },
    primitives::H256,
};
use libssz::SszEncode as _;
use serde::{Serialize, ser::Error as _};

use crate::{
    beacon::{
        ApiError, Envelope, Flagged, accepted_encoding,
        admission::RpcAdmission,
        body_response, encoded_response,
        json_bytes::{push_flagged_head, push_u64_quoted, push_u64_quoted_array},
        query_u64, query_values, require_json_content_type,
        states::{MAX_GET_VALIDATOR_IDS, ValidatorId, selected_indices},
        to_json_bytes,
        validator_ids::parse_ids,
    },
    shared::{
        content::{Encoding, with_consensus_version},
        state_id::{ResolvedState, resolve},
    },
};

pub(crate) fn routes() -> Router<Store> {
    // The routes answering JSON only refuse an `Accept` that refuses JSON.
    let json_only = Router::new()
        .route("/eth/v1/beacon/states/{state_id}/root", get(get_root))
        .route(
            "/eth/v1/beacon/states/{state_id}/committees",
            get(get_committees),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/sync_committees",
            get(get_sync_committees),
        )
        .route("/eth/v1/beacon/states/{state_id}/randao", get(get_randao))
        .route_layer(axum::middleware::from_fn(super::json_only));
    Router::new()
        .merge(json_only)
        .route(
            "/eth/v1/beacon/states/{state_id}/validator_balances",
            get(get_balances).post(post_balances),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/validator_identities",
            post(post_identities),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/pending_deposits",
            get(get_pending_deposits),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/pending_consolidations",
            get(get_pending_consolidations),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/pending_partial_withdrawals",
            get(get_pending_partial_withdrawals),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/proposer_lookahead",
            get(get_proposer_lookahead),
        )
}

fn respond(result: Result<Response, ApiError>) -> Response {
    result.unwrap_or_else(IntoResponse::into_response)
}

/// A JSON body for `value`, encoded on the blocking pool under the job gate,
/// whose permit is released once the body is encoded.
async fn json_job<T, F>(admission: &RpcAdmission, build: F) -> Result<Response, ApiError>
where
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
    T: Serialize,
{
    let bytes = admission
        .jobs
        .run_blocking(move || to_json_bytes(&build()?))
        .await??;
    Ok(encoded_response(bytes, Encoding::Json))
}

// ---------------------------------------------------------------------------
// Root
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct RootData {
    root: H256,
}

/// `GET .../root`: the state's canonical root, which is the root the state
/// merkleizes to once the root cached in its latest block header is cleared
/// (`BeaconState::compute_state_root`), computed on the blocking pool when it
/// is not already known (`ResolvedState::canonical_state_root`).
async fn get_root(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    let admission = RpcAdmission::of(admission);
    let resolved = match resolve(&store, &admission, &state_id).await {
        Ok(resolved) => resolved,
        Err(err) => return err.into_response(),
    };
    match resolved.canonical_state_root(&admission).await {
        Ok(root) => crate::json_response(Flagged {
            execution_optimistic: resolved.execution_optimistic,
            finalized: resolved.finalized,
            data: RootData { root },
        }),
        Err(err) => err.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Committees
// ---------------------------------------------------------------------------

/// Validator indices, as the Beacon API quotes them.
struct QuotedIndices<'a>(&'a [ValidatorIndex]);

impl Serialize for QuotedIndices<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        quoted_u64_seq::serialize(self.0, serializer)
    }
}

/// One committee of a `committees` answer: its index within the slot, the
/// slot, and its members, a slice of the cached shuffling.
#[derive(Clone, Copy)]
struct CommitteeEntry<'a> {
    index: u64,
    slot: u64,
    validators: &'a [ValidatorIndex],
}

/// Bytes a `committees` body is pre-sized by per member (a quoted index of up
/// to seven digits and its comma) and per committee (its index, slot and
/// keys).
const COMMITTEE_MEMBER_JSON_BYTES: usize = 10;
const COMMITTEE_JSON_BYTES: usize = 64;

/// The `committees` body for `entries`: byte for byte what serde_json writes
/// for a [`Flagged`] list of `{index, slot, validators}` objects, every
/// integer quoted, written directly.
///
/// A whole epoch on mainnet is every active validator's index (~735,000 of
/// them at ~2,048 committees), and every one of them is a quoted decimal that
/// JSON never escapes, so this skips serde_json's escape check and `Display`
/// adapter per index, and writes each index with its comma and quotes as one
/// copy. `entries` is walked twice and collected never: once to size the
/// body from the members it lists (and meet any error before writing), so a
/// whole epoch is written into one allocation, then once to write it.
fn committees_json<'a, I>(
    execution_optimistic: bool,
    finalized: bool,
    entries: I,
) -> Result<Vec<u8>, ApiError>
where
    I: Iterator<Item = Result<CommitteeEntry<'a>, ApiError>> + Clone,
{
    let (mut members, mut count) = (0usize, 0usize);
    for entry in entries.clone() {
        members += entry?.validators.len();
        count += 1;
    }
    let capacity = members * COMMITTEE_MEMBER_JSON_BYTES + count * COMMITTEE_JSON_BYTES + 64;
    let mut out = Vec::with_capacity(capacity);
    push_flagged_head(&mut out, execution_optimistic, finalized);
    out.push(b'[');
    for (position, entry) in entries.enumerate() {
        let entry = entry?;
        if position > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"index\":");
        push_u64_quoted(&mut out, entry.index);
        out.extend_from_slice(b",\"slot\":");
        push_u64_quoted(&mut out, entry.slot);
        out.extend_from_slice(b",\"validators\":");
        push_u64_quoted_array(&mut out, entry.validators);
        out.push(b'}');
    }
    out.extend_from_slice(b"]}");
    Ok(out)
}

/// `GET .../committees?epoch=&index=&slot=`.
///
/// The epoch defaults to the state's own, and must be the state's previous,
/// current or next epoch: the epochs whose shuffling the state determines
/// (a later epoch's seed is not in its RANDAO mixes yet, an earlier one's
/// active set may have changed since). A `slot` outside that epoch, or an
/// `index` at or past the epoch's committees per slot, is a `400`. The epoch's
/// shuffling is computed once, through the shared committee cache, and every
/// committee is a slice of it.
async fn get_committees(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    respond(committees(&store, admission, &state_id, &pairs).await)
}

async fn committees(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    pairs: &[(String, String)],
) -> Result<Response, ApiError> {
    let epoch = query_u64(pairs, "epoch")?;
    let index = query_u64(pairs, "index")?;
    let slot = query_u64(pairs, "slot")?;
    let admission = RpcAdmission::of(admission);
    let resolved = resolve(store, &admission, state_id).await?;
    let state_epoch = compute_epoch_at_slot(resolved.slot());
    let epoch = epoch.unwrap_or(state_epoch);
    if epoch < state_epoch.saturating_sub(1) || epoch > state_epoch.saturating_add(1) {
        return Err(ApiError::BadRequest(
            "epoch must be the state's previous, current or next epoch",
        ));
    }
    if slot.is_some_and(|slot| compute_epoch_at_slot(slot) != epoch) {
        return Err(ApiError::BadRequest("slot does not belong in epoch"));
    }
    let cache = store.committee_cache();
    // Unless both filters pin one committee, the body lists every committee
    // of a slot (a 32nd of the active set), one index's committee in every
    // slot of the epoch (a `committees_per_slot`th of it) or every committee
    // of the epoch (all of it, ~7.5 MiB of JSON on mainnet): each is bounded
    // by the active set, so only a single committee is answered without the
    // medium-response gate.
    let size = if slot.is_none() || index.is_none() {
        BodySize::Medium
    } else {
        BodySize::Small
    };
    let encode = move || {
        let committees = cache.committees(&resolved.state, epoch);
        let per_slot = committees.committees_per_slot();
        if index.is_some_and(|index| index >= per_slot) {
            return Err(ApiError::BadRequest(
                "index is not below the epoch's committees per slot",
            ));
        }
        // The slots and indices listed, each as its first value and a count,
        // walked in place rather than collected.
        let (first_slot, slot_count) = match slot {
            Some(slot) => (slot, 1),
            None => (
                compute_start_slot_at_epoch(epoch),
                preset::slots_per_epoch(),
            ),
        };
        let (first_index, index_count) = match index {
            Some(index) => (index, 1),
            None => (0, per_slot),
        };
        // Every committee is a slice of the one cached shuffling, borrowed
        // rather than copied.
        let committees = &committees;
        let entries = (0..slot_count).flat_map(move |slot_offset| {
            let slot = first_slot + slot_offset;
            (0..index_count).map(move |index_offset| {
                let index = first_index + index_offset;
                committees
                    .committee(slot, index)
                    .map(|validators| CommitteeEntry {
                        index,
                        slot,
                        validators,
                    })
                    .map_err(|_| ApiError::Internal("a committee was out of range"))
            })
        });
        committees_json(resolved.execution_optimistic, resolved.finalized, entries)
    };
    registry_response(&admission, size, Encoding::Json, encode).await
}

// ---------------------------------------------------------------------------
// Sync committees
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SyncCommitteeData<'a> {
    validators: QuotedIndices<'a>,
    validator_aggregates: Vec<QuotedIndices<'a>>,
}

/// `GET .../sync_committees?epoch=`: the state's current or next sync
/// committee as validator indices, one per seat (a validator holding two
/// seats is listed twice), and the same list split into the
/// `SYNC_COMMITTEE_SUBNET_COUNT` subcommittees.
///
/// A state before altair has no sync committee, and an epoch outside the
/// state's current and next sync committee periods is not one it holds: both
/// are a `400`. The public keys are placed through the shared pubkey cache,
/// verified against this state, and whatever it cannot place is found in one
/// pass over the registry.
async fn get_sync_committees(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    respond(sync_committees(&store, admission, &state_id, &pairs).await)
}

async fn sync_committees(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    pairs: &[(String, String)],
) -> Result<Response, ApiError> {
    let epoch = query_u64(pairs, "epoch")?;
    let admission = RpcAdmission::of(admission);
    let resolved = resolve(store, &admission, state_id).await?;
    if resolved.state.fork_name() < ForkName::Altair {
        return Err(ApiError::BadRequest(
            "the requested state is prior to Altair",
        ));
    }
    let state_epoch = compute_epoch_at_slot(resolved.slot());
    let epoch = epoch.unwrap_or(state_epoch);
    let period_length = preset::epochs_per_sync_committee_period();
    let state_period = state_epoch / period_length;
    let next = match epoch / period_length {
        period if period == state_period => false,
        period if period == state_period + 1 => true,
        _ => {
            return Err(ApiError::BadRequest(
                "epoch is outside the sync committee periods the state holds",
            ));
        }
    };
    let store = store.clone();
    json_job(&admission, move || {
        let state = resolved.state.as_ref();
        let (current, upcoming) = state
            .sync_committees()
            .map_err(|_| ApiError::BadRequest("the requested state is prior to Altair"))?;
        let committee = if next { upcoming } else { current };
        let validators = indices_of(&store, state, committee.pubkeys.iter())?;
        let size = (validators.len() / SYNC_COMMITTEE_SUBNET_COUNT).max(1);
        Ok(Flagged {
            execution_optimistic: resolved.execution_optimistic,
            finalized: resolved.finalized,
            data: SyncCommitteeOwned { validators, size },
        })
    })
    .await
}

/// [`SyncCommitteeData`] owning its indices, so it can leave the job.
struct SyncCommitteeOwned {
    validators: Vec<ValidatorIndex>,
    size: usize,
}

impl Serialize for SyncCommitteeOwned {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SyncCommitteeData {
            validators: QuotedIndices(&self.validators),
            validator_aggregates: self
                .validators
                .chunks(self.size)
                .map(QuotedIndices)
                .collect(),
        }
        .serialize(serializer)
    }
}

/// The registry index of every key in `pubkeys`, in order and repeats kept.
/// The cache places what it can, verified against `state`; the rest are
/// found together in one registry pass. A key the registry does not hold is
/// a `500`: a sync committee is drawn from the registry.
fn indices_of<'a>(
    store: &Store,
    state: &BeaconState,
    pubkeys: impl Iterator<Item = &'a BlsPubkey>,
) -> Result<Vec<ValidatorIndex>, ApiError> {
    let cache = store.pubkey_index_cache();
    let keys: Vec<&BlsPubkey> = pubkeys.collect();
    // Placed as a batch, under one read of the cache per chunk of keys.
    let placed = cache.verified_indices(state, &keys);
    let mut unplaced: HashMap<BlsPubkey, Option<ValidatorIndex>> = keys
        .iter()
        .zip(&placed)
        .filter(|(_, index)| index.is_none())
        .map(|(pubkey, _)| (**pubkey, None))
        .collect();
    if !unplaced.is_empty() {
        let mut remaining = unplaced.len();
        for (index, validator) in state.iter_validators().enumerate() {
            if let Some(slot @ None) = unplaced.get_mut(&validator.pubkey) {
                *slot = Some(index as ValidatorIndex);
                // Recorded, so the next lookup of this key is a cache hit.
                cache.insert(&validator.pubkey, index as ValidatorIndex);
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
    }
    keys.iter()
        .zip(placed)
        .map(|(pubkey, index)| {
            index
                .or_else(|| unplaced.get(*pubkey).copied().flatten())
                .ok_or(ApiError::Internal(
                    "a sync committee member is not in the registry",
                ))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// RANDAO
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct RandaoData {
    randao: H256,
}

/// `GET .../randao?epoch=`: the mix the state holds for `epoch` (default:
/// the state's own epoch).
///
/// The mixes are a ring of `EPOCHS_PER_HISTORICAL_VECTOR` entries, so both
/// ends are checked before the ring is indexed: an epoch past the state's
/// has no mix yet, and one a whole ring or more behind it has been
/// overwritten. Either is a `400`, never another epoch's mix.
async fn get_randao(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    respond(randao(&store, admission, &state_id, &pairs).await)
}

async fn randao(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    pairs: &[(String, String)],
) -> Result<Response, ApiError> {
    let epoch = query_u64(pairs, "epoch")?;
    let resolved = resolve(store, &RpcAdmission::of(admission), state_id).await?;
    let state_epoch = compute_epoch_at_slot(resolved.slot());
    let epoch = epoch.unwrap_or(state_epoch);
    if !randao_epoch_in_ring(epoch, state_epoch) {
        return Err(ApiError::BadRequest(
            "epoch is out of range for the state's randao_mixes",
        ));
    }
    Ok(crate::json_response(Flagged {
        execution_optimistic: resolved.execution_optimistic,
        finalized: resolved.finalized,
        data: RandaoData {
            randao: resolved.state.randao_mix(epoch),
        },
    }))
}

/// Whether a state at `state_epoch` still holds `epoch`'s mix: not ahead of
/// it, and less than a whole ring behind it.
fn randao_epoch_in_ring(epoch: u64, state_epoch: u64) -> bool {
    epoch <= state_epoch && state_epoch - epoch < preset::epochs_per_historical_vector() as u64
}

// ---------------------------------------------------------------------------
// Balances and identities
// ---------------------------------------------------------------------------

/// The ids a `GET` query names (`?id=`, repeated or comma-separated), at most
/// [`MAX_GET_VALIDATOR_IDS`] of them (`414` past that).
fn get_ids(pairs: &[(String, String)]) -> Result<Vec<ValidatorId>, ApiError> {
    let raw: Vec<&str> = query_values(pairs, "id").collect();
    if raw.len() > MAX_GET_VALIDATOR_IDS {
        return Err(ApiError::UriTooLong(
            "at most 64 validator ids per GET; use POST for more",
        ));
    }
    raw.into_iter().map(ValidatorId::parse).collect()
}

/// Which registry entries a request covers: every one, or the ones its ids
/// name, ascending.
enum Selection {
    All,
    Some(Vec<ValidatorIndex>),
}

impl Selection {
    fn of(store: &Store, state: &BeaconState, ids: &[ValidatorId]) -> Self {
        if ids.is_empty() {
            Self::All
        } else {
            Self::Some(selected_indices(store, state, ids).into_iter().collect())
        }
    }
}

/// The balances a selection covers, serialized as the API's
/// `[{index, balance}]` without collecting them first.
struct BalancesView<'a> {
    state: &'a BeaconState,
    selection: &'a Selection,
}

#[derive(Serialize)]
struct BalanceEntry {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    index: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    balance: u64,
}

impl BalancesView<'_> {
    fn entries(&self) -> Result<Vec<BalanceEntry>, ApiError> {
        match self.selection {
            Selection::All => Ok(self
                .state
                .iter_balances()
                .enumerate()
                .map(|(index, balance)| BalanceEntry {
                    index: index as u64,
                    balance,
                })
                .collect()),
            Selection::Some(indices) => indices
                .iter()
                .map(|&index| {
                    self.state
                        .balance(index)
                        .map(|balance| BalanceEntry { index, balance })
                        .map_err(|_| ApiError::Internal("the registry and balances disagree"))
                })
                .collect(),
        }
    }

    /// `List[Container{index: uint64, balance: uint64}, ...]`: fixed-size
    /// elements, so the encoding is the elements' encodings in order.
    fn ssz(&self) -> Result<Vec<u8>, ApiError> {
        let mut bytes = Vec::new();
        let mut push = |index: u64, balance: u64| {
            bytes.extend_from_slice(&index.to_le_bytes());
            bytes.extend_from_slice(&balance.to_le_bytes());
        };
        match self.selection {
            Selection::All => {
                for (index, balance) in self.state.iter_balances().enumerate() {
                    push(index as u64, balance);
                }
            }
            Selection::Some(indices) => {
                for &index in indices {
                    let balance = self
                        .state
                        .balance(index)
                        .map_err(|_| ApiError::Internal("the registry and balances disagree"))?;
                    push(index, balance);
                }
            }
        }
        Ok(bytes)
    }
}

impl Serialize for BalancesView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.selection {
            Selection::All => seq::serialize(
                self.state
                    .iter_balances()
                    .enumerate()
                    .map(|(index, balance)| BalanceEntry {
                        index: index as u64,
                        balance,
                    }),
                serializer,
            ),
            Selection::Some(_) => {
                let entries = self.entries().map_err(|_| {
                    S::Error::custom("the registry and balances disagree in length")
                })?;
                seq::serialize(&entries, serializer)
            }
        }
    }
}

/// `GET .../validator_balances?id=`.
async fn get_balances(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let encoding = match accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let ids = match get_ids(&pairs) {
        Ok(ids) => ids,
        Err(err) => return err.into_response(),
    };
    respond(balances(&store, admission, &state_id, encoding, ids).await)
}

/// `POST .../validator_balances`, whose body is a JSON array of ids.
async fn post_balances(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (encoding, ids) = match parse_post_ids(&admission, &headers, body).await {
        Ok(parsed) => parsed,
        Err(err) => return err.into_response(),
    };
    respond(balances(&store, admission, &state_id, encoding, ids).await)
}

/// A `POST` body's ids, and the encoding to answer them in. `Accept` is
/// negotiated (a `406` when it allows neither encoding) and `Content-Type`
/// checked (absent or JSON, a `415` otherwise) before any of the body is
/// read, so a request that can only be refused is refused without the parse.
/// The body, which can name every validator, is then parsed on the blocking
/// pool under the job gate rather than on the runtime.
async fn parse_post_ids(
    admission: &Option<Extension<RpcAdmission>>,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<(Encoding, Vec<ValidatorId>), ApiError> {
    let encoding = accepted_encoding(headers)?;
    require_json_content_type(headers)?;
    let ids = RpcAdmission::of(admission.clone())
        .jobs
        .run_blocking(move || parse_ids(&body))
        .await??;
    Ok((encoding, ids))
}

/// The balances `ids` name (every one when empty), in index order, in
/// `encoding`. An id naming no validator is left out, as the Beacon API
/// specifies.
async fn balances(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    encoding: Encoding,
    ids: Vec<ValidatorId>,
) -> Result<Response, ApiError> {
    let admission = RpcAdmission::of(admission);
    let resolved = resolve(store, &admission, state_id).await?;
    let store = store.clone();
    let size = BodySize::of_registry_list(ids.len());
    let encode = move || {
        let state = resolved.state.as_ref();
        let selection = Selection::of(&store, state, &ids);
        let view = BalancesView {
            state,
            selection: &selection,
        };
        match encoding {
            Encoding::Ssz => view.ssz(),
            Encoding::Json => to_json_bytes(&Flagged {
                execution_optimistic: resolved.execution_optimistic,
                finalized: resolved.finalized,
                data: view,
            }),
        }
    };
    registry_response(&admission, size, encoding, encode).await
}

/// How much memory a body can hold until it has been sent, which picks the
/// gate besides `jobs` it is admitted through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodySize {
    /// Bounded by what the request names (one committee, a list of up to
    /// `MAX_IDS_WITHOUT_MEMORY_GATE` validators, the proposer lookahead):
    /// encoded under the job gate alone.
    Small,
    /// Many records, usually a few megabytes (an epoch's committees, about
    /// 7.5 MiB of JSON on mainnet; a pending queue, whose deposit queue can
    /// hold hundreds of thousands of entries at its worst; a list of up to
    /// `MAX_IDS_FOR_MEDIUM_GATE` validators): held under the
    /// medium-response gate until sent (`RpcAdmission::run_medium_body`).
    Medium,
    /// As long as the registry (every validator's balance or identity: no
    /// ids, or more than `MAX_IDS_FOR_MEDIUM_GATE`): held under the
    /// large-response gate until sent (`RpcAdmission::run_large_body`).
    Large,
}

impl BodySize {
    /// The size of a registry list naming `ids` validators (none: every one).
    fn of_registry_list(ids: usize) -> Self {
        if crate::beacon::admission::may_cover_registry(ids) {
            Self::Large
        } else if crate::beacon::admission::needs_medium_gate(ids) {
            Self::Medium
        } else {
            Self::Small
        }
    }
}

/// A response whose body `encode` builds on the blocking pool under the job
/// gate, whose permit is released once the bytes exist, and held until it
/// has been sent under the memory gate its `size` names, if any.
async fn registry_response<F>(
    admission: &RpcAdmission,
    size: BodySize,
    encoding: Encoding,
    encode: F,
) -> Result<Response, ApiError>
where
    F: FnOnce() -> Result<Vec<u8>, ApiError> + Send + 'static,
{
    let body = match size {
        BodySize::Small => {
            let bytes = admission.jobs.run_blocking(encode).await??;
            return Ok(encoded_response(bytes, encoding));
        }
        BodySize::Medium => admission.run_medium_body(encode).await?,
        BodySize::Large => admission.run_large_body(encode).await?,
    };
    let content_type = match encoding {
        Encoding::Json => crate::JSON_CONTENT_TYPE,
        Encoding::Ssz => crate::SSZ_CONTENT_TYPE,
    };
    Ok(body_response(body, content_type))
}

#[derive(Serialize)]
struct IdentityEntry<'a> {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    index: u64,
    pubkey: &'a BlsPubkey,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    activation_epoch: u64,
}

/// The identities a selection covers, serialized as `[{index, pubkey,
/// activation_epoch}]` without collecting them first.
struct IdentitiesView<'a> {
    state: &'a BeaconState,
    selection: &'a Selection,
}

impl IdentitiesView<'_> {
    fn entries(&self) -> impl Iterator<Item = Result<IdentityEntry<'_>, ApiError>> + '_ {
        let all = matches!(self.selection, Selection::All);
        let selected: &[ValidatorIndex] = match self.selection {
            Selection::All => &[],
            Selection::Some(indices) => indices,
        };
        let everyone = all
            .then(|| self.state.iter_validators().enumerate())
            .into_iter()
            .flatten()
            .map(|(index, validator)| {
                Ok(IdentityEntry {
                    index: index as u64,
                    pubkey: &validator.pubkey,
                    activation_epoch: validator.activation_epoch,
                })
            });
        let some = selected.iter().map(|&index| {
            self.state
                .validator(index)
                .map(|validator| IdentityEntry {
                    index,
                    pubkey: &validator.pubkey,
                    activation_epoch: validator.activation_epoch,
                })
                .map_err(|_| ApiError::Internal("a selected index is past the registry"))
        });
        everyone.chain(some)
    }

    /// `List[Container{index: uint64, pubkey: BLSPubkey, activation_epoch:
    /// uint64}, ...]`: fixed-size elements, encoded in order.
    fn ssz(&self) -> Result<Vec<u8>, ApiError> {
        let mut bytes = Vec::new();
        for entry in self.entries() {
            let entry = entry?;
            bytes.extend_from_slice(&entry.index.to_le_bytes());
            bytes.extend_from_slice(&entry.pubkey.0);
            bytes.extend_from_slice(&entry.activation_epoch.to_le_bytes());
        }
        Ok(bytes)
    }
}

impl Serialize for IdentitiesView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq as _;
        let mut sequence = serializer.serialize_seq(None)?;
        for entry in self.entries() {
            let entry =
                entry.map_err(|_| S::Error::custom("a selected index is past the registry"))?;
            sequence.serialize_element(&entry)?;
        }
        sequence.end()
    }
}

/// `POST .../validator_identities`, whose body is a JSON array of ids (none:
/// every validator), JSON or SSZ, in index order.
async fn post_identities(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (encoding, ids) = match parse_post_ids(&admission, &headers, body).await {
        Ok(parsed) => parsed,
        Err(err) => return err.into_response(),
    };
    respond(identities(&store, admission, &state_id, encoding, ids).await)
}

async fn identities(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    encoding: Encoding,
    ids: Vec<ValidatorId>,
) -> Result<Response, ApiError> {
    let admission = RpcAdmission::of(admission);
    let resolved = resolve(store, &admission, state_id).await?;
    let store = store.clone();
    let size = BodySize::of_registry_list(ids.len());
    let encode = move || {
        let state = resolved.state.as_ref();
        let selection = Selection::of(&store, state, &ids);
        let view = IdentitiesView {
            state,
            selection: &selection,
        };
        match encoding {
            Encoding::Ssz => view.ssz(),
            Encoding::Json => to_json_bytes(&Flagged {
                execution_optimistic: resolved.execution_optimistic,
                finalized: resolved.finalized,
                data: view,
            }),
        }
    };
    registry_response(&admission, size, encoding, encode).await
}

// ---------------------------------------------------------------------------
// Electra queues and the fulu proposer lookahead
// ---------------------------------------------------------------------------

/// A list field of the state, served whole as the Beacon API versions it.
#[derive(Debug, Clone, Copy)]
enum QueueField {
    PendingDeposits,
    PendingConsolidations,
    PendingPartialWithdrawals,
    ProposerLookahead,
}

impl QueueField {
    /// The first fork whose state has the field.
    fn since(self) -> ForkName {
        match self {
            Self::ProposerLookahead => ForkName::Fulu,
            Self::PendingDeposits
            | Self::PendingConsolidations
            | Self::PendingPartialWithdrawals => ForkName::Electra,
        }
    }

    /// How much memory the field's body can hold: a pending queue runs to
    /// many records, bounded only by its list limit (the deposit queue's is
    /// 2^27, and it can hold hundreds of thousands of entries), so it is
    /// held under the medium-response gate; the lookahead is a few epochs of
    /// indices.
    fn body_size(self) -> BodySize {
        match self {
            Self::PendingDeposits
            | Self::PendingConsolidations
            | Self::PendingPartialWithdrawals => BodySize::Medium,
            Self::ProposerLookahead => BodySize::Small,
        }
    }

    fn too_early(self) -> ApiError {
        match self.since() {
            ForkName::Fulu => ApiError::BadRequest("the requested state is prior to Fulu"),
            _ => ApiError::BadRequest("the requested state is prior to Electra"),
        }
    }

    /// The field's SSZ encoding in `state`'s fork (a progressive list from
    /// gloas, heze and PQ included, for the three queues), `None` when the
    /// fork lacks it.
    fn ssz(self, state: &BeaconState) -> Option<Vec<u8>> {
        Some(match (self, state) {
            (Self::PendingDeposits, BeaconState::Electra(s)) => s.pending_deposits.to_ssz(),
            (Self::PendingDeposits, BeaconState::Fulu(s)) => s.pending_deposits.to_ssz(),
            (Self::PendingDeposits, BeaconState::Gloas(s)) => s.pending_deposits.to_ssz(),
            (Self::PendingDeposits, BeaconState::Heze(s)) => s.pending_deposits.to_ssz(),
            (Self::PendingConsolidations, BeaconState::Electra(s)) => {
                s.pending_consolidations.to_ssz()
            }
            (Self::PendingConsolidations, BeaconState::Fulu(s)) => {
                s.pending_consolidations.to_ssz()
            }
            (Self::PendingConsolidations, BeaconState::Gloas(s)) => {
                s.pending_consolidations.to_ssz()
            }
            (Self::PendingConsolidations, BeaconState::Heze(s)) => {
                s.pending_consolidations.to_ssz()
            }
            (Self::PendingConsolidations, BeaconState::Pq(s)) => s.pending_consolidations.to_ssz(),
            (Self::PendingPartialWithdrawals, BeaconState::Electra(s)) => {
                s.pending_partial_withdrawals.to_ssz()
            }
            (Self::PendingPartialWithdrawals, BeaconState::Fulu(s)) => {
                s.pending_partial_withdrawals.to_ssz()
            }
            (Self::PendingPartialWithdrawals, BeaconState::Gloas(s)) => {
                s.pending_partial_withdrawals.to_ssz()
            }
            (Self::PendingPartialWithdrawals, BeaconState::Heze(s)) => {
                s.pending_partial_withdrawals.to_ssz()
            }
            (Self::PendingPartialWithdrawals, BeaconState::Pq(s)) => {
                s.pending_partial_withdrawals.to_ssz()
            }
            (Self::ProposerLookahead, BeaconState::Fulu(s)) => s.proposer_lookahead.to_ssz(),
            (Self::ProposerLookahead, BeaconState::Gloas(s)) => s.proposer_lookahead.to_ssz(),
            (Self::ProposerLookahead, BeaconState::Heze(s)) => s.proposer_lookahead.to_ssz(),
            (Self::ProposerLookahead, BeaconState::Pq(s)) => s.proposer_lookahead.to_ssz(),
            _ => return None,
        })
    }
}

/// One queue field of one state, serialized in queue order without a copy.
struct QueueView<'a> {
    field: QueueField,
    state: &'a BeaconState,
}

impl Serialize for QueueView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match (self.field, self.state) {
            (QueueField::PendingDeposits, BeaconState::Electra(s)) => {
                seq::serialize(&s.pending_deposits, serializer)
            }
            (QueueField::PendingDeposits, BeaconState::Fulu(s)) => {
                seq::serialize(&s.pending_deposits, serializer)
            }
            (QueueField::PendingDeposits, BeaconState::Gloas(s)) => {
                seq::serialize(&s.pending_deposits, serializer)
            }
            (QueueField::PendingDeposits, BeaconState::Heze(s)) => {
                seq::serialize(&s.pending_deposits, serializer)
            }
            (QueueField::PendingConsolidations, BeaconState::Electra(s)) => {
                seq::serialize(&s.pending_consolidations, serializer)
            }
            (QueueField::PendingConsolidations, BeaconState::Fulu(s)) => {
                seq::serialize(&s.pending_consolidations, serializer)
            }
            (QueueField::PendingConsolidations, BeaconState::Gloas(s)) => {
                seq::serialize(&s.pending_consolidations, serializer)
            }
            (QueueField::PendingConsolidations, BeaconState::Heze(s)) => {
                seq::serialize(&s.pending_consolidations, serializer)
            }
            (QueueField::PendingConsolidations, BeaconState::Pq(s)) => {
                seq::serialize(&s.pending_consolidations, serializer)
            }
            (QueueField::PendingPartialWithdrawals, BeaconState::Electra(s)) => {
                seq::serialize(&s.pending_partial_withdrawals, serializer)
            }
            (QueueField::PendingPartialWithdrawals, BeaconState::Fulu(s)) => {
                seq::serialize(&s.pending_partial_withdrawals, serializer)
            }
            (QueueField::PendingPartialWithdrawals, BeaconState::Gloas(s)) => {
                seq::serialize(&s.pending_partial_withdrawals, serializer)
            }
            (QueueField::PendingPartialWithdrawals, BeaconState::Heze(s)) => {
                seq::serialize(&s.pending_partial_withdrawals, serializer)
            }
            (QueueField::PendingPartialWithdrawals, BeaconState::Pq(s)) => {
                seq::serialize(&s.pending_partial_withdrawals, serializer)
            }
            (QueueField::ProposerLookahead, BeaconState::Fulu(s)) => {
                quoted_u64_seq::serialize(&s.proposer_lookahead, serializer)
            }
            (QueueField::ProposerLookahead, BeaconState::Gloas(s)) => {
                quoted_u64_seq::serialize(&s.proposer_lookahead, serializer)
            }
            (QueueField::ProposerLookahead, BeaconState::Heze(s)) => {
                quoted_u64_seq::serialize(&s.proposer_lookahead, serializer)
            }
            (QueueField::ProposerLookahead, BeaconState::Pq(s)) => {
                quoted_u64_seq::serialize(&s.proposer_lookahead, serializer)
            }
            _ => Err(S::Error::custom("the state's fork has no such field")),
        }
    }
}

/// `field` of the state `state_id` names, JSON (versioned) or SSZ, tagged
/// with the state's fork in both. A state from before the field's fork is a
/// `400`, as the Beacon API requires. Encoded on the blocking pool, and a
/// pending queue's body held under the medium-response gate until it has
/// been sent: the deposit queue can hold hundreds of thousands of entries,
/// and the others are bounded only by their lists' limits.
async fn queue(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    state_id: &str,
    headers: &HeaderMap,
    field: QueueField,
) -> Result<Response, ApiError> {
    let encoding = accepted_encoding(headers)?;
    let admission = RpcAdmission::of(admission);
    let resolved: ResolvedState = resolve(store, &admission, state_id).await?;
    let fork = resolved.state.fork_name();
    if fork < field.since() || fork == ForkName::Lean {
        return Err(field.too_early());
    }
    // Izar's own queue holds other records, which the Beacon API has no
    // endpoint for yet.
    if matches!(field, QueueField::PendingDeposits) && fork == ForkName::Pq {
        return Err(ApiError::BadRequest(
            "Izar has no pending_deposits (EIP-8394)",
        ));
    }
    let encode = move || {
        let state = resolved.state.as_ref();
        match encoding {
            Encoding::Ssz => field.ssz(state).ok_or(field.too_early()),
            Encoding::Json => to_json_bytes(&Envelope {
                version: fork.as_str(),
                execution_optimistic: resolved.execution_optimistic,
                finalized: resolved.finalized,
                data: QueueView { field, state },
            }),
        }
    };
    let response = registry_response(&admission, field.body_size(), encoding, encode).await?;
    Ok(with_consensus_version(response, fork))
}

async fn get_pending_deposits(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    respond(
        queue(
            &store,
            admission,
            &state_id,
            &headers,
            QueueField::PendingDeposits,
        )
        .await,
    )
}

async fn get_pending_consolidations(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    respond(
        queue(
            &store,
            admission,
            &state_id,
            &headers,
            QueueField::PendingConsolidations,
        )
        .await,
    )
}

async fn get_pending_partial_withdrawals(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    respond(
        queue(
            &store,
            admission,
            &state_id,
            &headers,
            QueueField::PendingPartialWithdrawals,
        )
        .await,
    )
}

/// `GET .../proposer_lookahead`: `(MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH`
/// proposer indices, as many as the active preset's vector holds.
async fn get_proposer_lookahead(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    respond(
        queue(
            &store,
            admission,
            &state_id,
            &headers,
            QueueField::ProposerLookahead,
        )
        .await,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::test_utils::{beacon_fixture, beacon_store_at, beacon_store_with_config};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ethlambda_state_transition::beacon::helpers::{
        accessors::get_beacon_committee, test_state::with_signing_validators_at,
    };
    use ethlambda_types::beacon::{
        config::Config,
        containers::electra::{PendingConsolidation, PendingDeposit, PendingPartialWithdrawal},
        primitives::BlsSignature,
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    const COUNT: usize = 64;

    /// `Accept` and `Content-Type` are decided before a balances or
    /// identities request's ids are read: a refused or unreadable `Accept` is
    /// a `406` whatever the body holds, even with no job permit free to parse
    /// it under, and then a non-JSON `Content-Type` a `415`. Only a request
    /// that passes both has its body parsed, which here needs the full job
    /// gate and so is a `503`.
    #[tokio::test]
    async fn post_ids_are_read_only_after_accept_and_content_type() {
        use crate::beacon::admission::{AdmissionLimits, Gate, RpcAdmission};
        use axum::http::{
            HeaderValue,
            header::{ACCEPT, CONTENT_TYPE},
        };

        let fixture = beacon_fixture(64);
        let jobs_full = RpcAdmission {
            jobs: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let _job = jobs_full.jobs.try_enter().unwrap();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(axum::Extension(jobs_full.clone()));
        let send = |request: Request<Body>| {
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };
        let post = |route: &str, accept: &[u8], content_type: &str, body: &'static str| {
            Request::post(format!("/eth/v1/beacon/states/head/{route}"))
                .header(ACCEPT, HeaderValue::from_bytes(accept).unwrap())
                .header(CONTENT_TYPE, content_type)
                .body(Body::from(body))
                .unwrap()
        };
        for route in ["validator_balances", "validator_identities"] {
            for (accept, content_type, body, expected) in [
                (
                    &b"text/html"[..],
                    "application/json",
                    "not json",
                    StatusCode::NOT_ACCEPTABLE,
                ),
                (
                    b"application/json\xff",
                    "application/json",
                    "[\"0\"]",
                    StatusCode::NOT_ACCEPTABLE,
                ),
                (
                    b"application/json;q=0, application/octet-stream;q=0",
                    "text/plain",
                    "not json",
                    StatusCode::NOT_ACCEPTABLE,
                ),
                (
                    b"application/json",
                    "text/plain",
                    "not json",
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                ),
                (
                    b"application/octet-stream",
                    "application/json",
                    "not json",
                    StatusCode::SERVICE_UNAVAILABLE,
                ),
            ] {
                assert_eq!(
                    send(post(route, accept, content_type, body)).await,
                    expected,
                    "{route} {accept:?} {content_type} {body}"
                );
            }
        }

        // A GET's ids are read after its `Accept` too.
        let get = Request::get("/eth/v1/beacon/states/head/validator_balances?id=%2B1")
            .header(ACCEPT, "text/html")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(get).await, StatusCode::NOT_ACCEPTABLE);
        let get = Request::get("/eth/v1/beacon/states/head/validator_balances?id=%2B1")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(get).await, StatusCode::BAD_REQUEST, "a signed index");
    }

    /// A whole-registry body goes through the large-response gate whether
    /// the request names no ids or more than `MAX_IDS_FOR_MEDIUM_GATE`, so a
    /// long id list cannot route a registry-sized body around it; a list of
    /// more than `MAX_IDS_WITHOUT_MEMORY_GATE` ids but no more than that goes
    /// through the medium-response gate and never the large one; a short list
    /// needs neither. For balances and identities alike.
    #[tokio::test]
    async fn every_id_list_needs_the_memory_admission_its_length_names() {
        use crate::beacon::admission::{
            AdmissionLimits, Gate, MAX_IDS_FOR_MEDIUM_GATE, MAX_IDS_WITHOUT_MEMORY_GATE,
            RpcAdmission,
        };
        let fixture = beacon_fixture(64);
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
        let post = |admission: &RpcAdmission, route: &'static str, count: usize| {
            let app = routes()
                .with_state(fixture.store.clone())
                .layer(axum::Extension(admission.clone()));
            let ids =
                serde_json::to_string(&(0..count).map(|id| id.to_string()).collect::<Vec<_>>())
                    .unwrap();
            async move {
                app.oneshot(
                    Request::post(format!("/eth/v1/beacon/states/head/{route}"))
                        .header("content-type", "application/json")
                        .body(Body::from(ids))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        };
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        for route in ["validator_balances", "validator_identities"] {
            for count in [0, MAX_IDS_FOR_MEDIUM_GATE + 1] {
                assert_eq!(
                    post(&large_full, route, count).await,
                    unavailable,
                    "{route} {count}"
                );
                assert_eq!(
                    post(&medium_full, route, count).await,
                    StatusCode::OK,
                    "{route} {count}"
                );
            }
            for count in [MAX_IDS_WITHOUT_MEMORY_GATE + 1, MAX_IDS_FOR_MEDIUM_GATE] {
                assert_eq!(
                    post(&medium_full, route, count).await,
                    unavailable,
                    "{route} {count}"
                );
                assert_eq!(
                    post(&large_full, route, count).await,
                    StatusCode::OK,
                    "{route} {count}"
                );
            }
            for count in [3, MAX_IDS_WITHOUT_MEMORY_GATE] {
                assert_eq!(
                    post(&large_full, route, count).await,
                    StatusCode::OK,
                    "{route} {count}"
                );
                assert_eq!(
                    post(&medium_full, route, count).await,
                    StatusCode::OK,
                    "{route} {count}"
                );
            }
        }
    }

    /// Committees not pinned to one by both `slot` and `index` (unfiltered,
    /// slot-only, index-only) and every pending queue are bodies of many
    /// records, so they need medium-response admission, and only that: with
    /// the large-response gate full they are served, with the medium one
    /// full they are refused. One committee, and the proposer lookahead,
    /// need neither.
    #[tokio::test]
    async fn committees_and_pending_queues_need_medium_memory_admission() {
        use crate::beacon::admission::{AdmissionLimits, Gate, RpcAdmission};
        let state = with_signing_validators_at(ForkName::Fulu, COUNT);
        let (store, _) = beacon_store_at(state.clone());
        let slot = state.slot();
        let full = || Gate::new("test", 1, 0, std::time::Duration::ZERO);
        let medium_full = RpcAdmission {
            medium_responses: full(),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let _medium_held = medium_full.medium_responses.try_enter().unwrap();
        let large_full = RpcAdmission {
            large_responses: full(),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let _large_held = large_full.large_responses.try_enter().unwrap();
        let get = |admission: &RpcAdmission, uri: String| {
            let app = routes()
                .with_state(store.clone())
                .layer(axum::Extension(admission.clone()));
            async move {
                app.oneshot(Request::get(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };
        let state_route = "/eth/v1/beacon/states/head";
        for path in [
            "committees".to_owned(),
            "committees?index=0".to_owned(),
            format!("committees?slot={slot}"),
            "pending_deposits".to_owned(),
            "pending_partial_withdrawals".to_owned(),
            "pending_consolidations".to_owned(),
        ] {
            let uri = format!("{state_route}/{path}");
            assert_eq!(
                get(&medium_full, uri.clone()).await,
                StatusCode::SERVICE_UNAVAILABLE,
                "{uri}"
            );
            assert_eq!(
                get(&large_full, uri.clone()).await,
                StatusCode::OK,
                "{uri} takes nothing from the large-response gate"
            );
        }
        for path in [
            format!("committees?slot={slot}&index=0"),
            "proposer_lookahead".to_owned(),
        ] {
            let uri = format!("{state_route}/{path}");
            assert_eq!(
                get(&medium_full, uri.clone()).await,
                StatusCode::OK,
                "{uri}"
            );
            assert_eq!(get(&large_full, uri.clone()).await, StatusCode::OK, "{uri}");
        }
    }

    /// A list of validator balances naming up to
    /// `MAX_IDS_WITHOUT_MEMORY_GATE` ids is served with both memory gates
    /// full; the whole registry needs the large one, never the medium one.
    #[tokio::test]
    async fn a_whole_registry_list_needs_the_large_gate_not_the_medium_one() {
        use crate::beacon::admission::{AdmissionLimits, Gate, RpcAdmission};
        let fixture = beacon_fixture(64);
        let medium_full = RpcAdmission {
            medium_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let _held = medium_full.medium_responses.try_enter().unwrap();
        let app = routes()
            .with_state(fixture.store.clone())
            .layer(axum::Extension(medium_full.clone()));
        let status = app
            .oneshot(
                Request::get("/eth/v1/beacon/states/head/validator_balances")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status();
        assert_eq!(status, StatusCode::OK);
    }

    struct Reply {
        status: StatusCode,
        headers: axum::http::HeaderMap,
        body: Bytes,
    }

    impl Reply {
        fn json(&self) -> serde_json::Value {
            serde_json::from_slice(&self.body)
                .unwrap_or_else(|_| panic!("not JSON: {}", String::from_utf8_lossy(&self.body)))
        }

        fn version(&self) -> &str {
            self.headers
                .get("eth-consensus-version")
                .map(|value| value.to_str().unwrap())
                .unwrap_or("")
        }
    }

    async fn send(
        store: &Store,
        method: &str,
        uri: &str,
        accept: Option<&str>,
        body: &str,
    ) -> Reply {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        // Its own admission, so tests running in parallel never share (and
        // fill) the fallback's gates.
        let response = routes()
            .with_state(store.clone())
            .layer(axum::Extension(
                crate::beacon::admission::RpcAdmission::default(),
            ))
            .oneshot(request.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn get(store: &Store, uri: &str) -> Reply {
        send(store, "GET", uri, None, "").await
    }

    fn fulu_store() -> Store {
        beacon_store_at(with_signing_validators_at(ForkName::Fulu, COUNT)).0
    }

    /// `/root` after a real block import is the root the block declares for
    /// its post-state, the root the exported state merkleizes to, not the
    /// stored state's (which caches that root in its latest header).
    #[tokio::test]
    async fn the_root_after_a_real_import_is_the_blocks_declared_state_root() {
        use ethlambda_state_transition::beacon::fork_choice::{
            DataAvailability, PayloadValidity, get_forkchoice_store, get_head, on_block,
        };
        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let (anchor_state, anchor_block) = crate::test_utils::fulu_anchor();
        let anchor_root = anchor_block.message_hash_tree_root();
        let mut store = get_forkchoice_store(
            Arc::new(ethlambda_storage::backend::InMemoryBackend::new()),
            anchor_state.clone(),
            anchor_block,
            &config,
        )
        .unwrap();
        let slot = anchor_state.slot() + 1;
        let block = crate::test_utils::fulu_signed_block_on(&anchor_state, slot, &config);
        let declared = block.state_root();
        let root = block.message_hash_tree_root();
        // The import's clock must have reached the block's slot.
        let slot_ms = config.slot_duration_ms;
        let genesis_ms = anchor_state.genesis_time() * 1000;
        store.set_time_ms(genesis_ms + slot * slot_ms).unwrap();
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
        assert_eq!(get_head(&mut store, &config).unwrap(), root);
        let stored = store.get_state(&root).unwrap().unwrap();
        assert_ne!(
            stored.hash_tree_root(),
            declared,
            "the stored state caches its own root in its header"
        );

        for id in ["head".to_owned(), slot.to_string()] {
            let reply = get(&store, &format!("/eth/v1/beacon/states/{id}/root")).await;
            assert_eq!(reply.status, StatusCode::OK, "{id}");
            assert_eq!(
                reply.json()["data"]["root"],
                format!("0x{declared:x}"),
                "{id}"
            );
        }
        // A block root names no state.
        let by_block_root = get(&store, &format!("/eth/v1/beacon/states/0x{root:x}/root")).await;
        assert_eq!(by_block_root.status, StatusCode::NOT_FOUND);
        let by_state_root = get(
            &store,
            &format!("/eth/v1/beacon/states/0x{declared:x}/root"),
        )
        .await;
        assert_eq!(by_state_root.status, StatusCode::OK);
        assert_eq!(
            by_state_root.json()["data"]["root"],
            format!("0x{declared:x}")
        );

        // The same import feeds the fork-choice debug routes end to end: the
        // anchor and the block are recorded with their checkpoints, and the
        // snapshot the chain actor would publish serves both.
        for recorded in [anchor_root, root] {
            let record = store
                .fork_choice_record(&recorded)
                .expect("recorded at import");
            assert!(record.checkpoints.is_some());
            assert_eq!(record.hashes.bid_parent, None);
        }
        assert!(store.publish_fork_choice_snapshot(&store.block_index()));
        let response = crate::beacon::debug::routes()
            .with_state(store.clone())
            .oneshot(
                Request::builder()
                    .uri("/eth/v2/debug/fork_choice")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let nodes = json["data"]["fork_choice_nodes"].as_array().unwrap();
        let roots: Vec<&str> = nodes
            .iter()
            .map(|node| node["block_root"].as_str().unwrap())
            .collect();
        assert_eq!(
            roots,
            [format!("0x{anchor_root:x}"), format!("0x{root:x}")],
            "parents first"
        );
        assert_eq!(nodes[1]["parent_payload_status"], "full");
        assert_eq!(nodes[1]["validity"], "valid");
    }

    /// The typed `committees` entry the body used to be serialized from,
    /// kept as the reference the direct writer must reproduce.
    #[derive(Serialize)]
    struct TypedCommitteeEntry<'a> {
        #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
        index: u64,
        #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
        slot: u64,
        validators: QuotedIndices<'a>,
    }

    /// The direct writer is, byte for byte, serde_json's encoding of the
    /// typed list: a whole epoch with several committees per slot, one
    /// committee, an empty committee, no committees, large indices, and the
    /// flags set and not.
    #[test]
    fn the_committees_body_is_the_typed_encoding_byte_for_byte() {
        use ethlambda_types::beacon::committees::EpochCommittees;

        // A synthetic shuffling of 10,000 validators, four committees a slot.
        let epoch = 7;
        let shuffled: Vec<ValidatorIndex> = (0..10_000).map(|i| (i * 7_919) % 10_000).collect();
        let committees = EpochCommittees::new(epoch, shuffled, 4);
        let first_slot = compute_start_slot_at_epoch(epoch);
        let whole_epoch: Vec<CommitteeEntry<'_>> = (first_slot
            ..first_slot + preset::slots_per_epoch())
            .flat_map(|slot| (0..committees.committees_per_slot()).map(move |index| (slot, index)))
            .map(|(slot, index)| CommitteeEntry {
                index,
                slot,
                validators: committees.committee(slot, index).unwrap(),
            })
            .collect();
        let large = [0, 9, 10, u64::MAX, 1_234_567, 99_999_999];
        let cases: Vec<Vec<CommitteeEntry<'_>>> = vec![
            whole_epoch.clone(),
            whole_epoch[..1].to_vec(),
            vec![CommitteeEntry {
                index: 63,
                slot: u64::MAX,
                validators: &[],
            }],
            Vec::new(),
            vec![CommitteeEntry {
                index: 5,
                slot: 12_345,
                validators: &large,
            }],
        ];
        for entries in &cases {
            for (optimistic, finalized) in [(false, false), (true, false), (false, true)] {
                let typed: Vec<TypedCommitteeEntry<'_>> = entries
                    .iter()
                    .map(|entry| TypedCommitteeEntry {
                        index: entry.index,
                        slot: entry.slot,
                        validators: QuotedIndices(entry.validators),
                    })
                    .collect();
                let expected = serde_json::to_vec(&Flagged {
                    execution_optimistic: optimistic,
                    finalized,
                    data: typed,
                })
                .unwrap();
                let written =
                    committees_json(optimistic, finalized, entries.iter().copied().map(Ok))
                        .unwrap();
                assert_eq!(
                    String::from_utf8(written).unwrap(),
                    String::from_utf8(expected).unwrap(),
                    "{} committees",
                    entries.len()
                );
            }
        }
    }

    #[tokio::test]
    async fn committees_are_the_epochs_shuffling_sliced_and_filtered() {
        let state = with_signing_validators_at(ForkName::Fulu, COUNT);
        let (store, _) = beacon_store_at(state.clone());
        let epoch = compute_epoch_at_slot(state.slot());
        let reply = get(&store, "/eth/v1/beacon/states/head/committees").await;
        assert_eq!(reply.status, StatusCode::OK);
        let json = reply.json();
        let committees = json["data"].as_array().unwrap();
        // 64 validators: one committee per slot.
        assert_eq!(committees.len() as u64, preset::slots_per_epoch());
        let first_slot = compute_start_slot_at_epoch(epoch);
        for (offset, committee) in committees.iter().enumerate() {
            let slot = first_slot + offset as u64;
            assert_eq!(committee["slot"], slot.to_string(), "integers are quoted");
            assert_eq!(committee["index"], "0");
            let expected: Vec<String> = get_beacon_committee(&state, slot, 0)
                .unwrap()
                .iter()
                .map(u64::to_string)
                .collect();
            assert_eq!(committee["validators"], serde_json::json!(expected));
        }

        // A slot and an index narrow it to one committee.
        let slot = first_slot + 3;
        let one = get(
            &store,
            &format!("/eth/v1/beacon/states/head/committees?slot={slot}&index=0"),
        )
        .await
        .json();
        assert_eq!(one["data"].as_array().unwrap().len(), 1);
        assert_eq!(one["data"][0]["slot"], slot.to_string());

        // The next epoch is the state's to name; two ahead is not.
        let next = get(
            &store,
            &format!("/eth/v1/beacon/states/head/committees?epoch={}", epoch + 1),
        )
        .await;
        assert_eq!(next.status, StatusCode::OK);
        for uri in [
            format!("/eth/v1/beacon/states/head/committees?epoch={}", epoch + 2),
            format!(
                "/eth/v1/beacon/states/head/committees?slot={}",
                first_slot + 64
            ),
            "/eth/v1/beacon/states/head/committees?index=1".to_owned(),
            "/eth/v1/beacon/states/head/committees?epoch=x".to_owned(),
            "/eth/v1/beacon/states/head/committees?slot=-1".to_owned(),
        ] {
            assert_eq!(
                get(&store, &uri).await.status,
                StatusCode::BAD_REQUEST,
                "{uri}"
            );
        }
    }

    /// Every filter's committees match the specification's per-member
    /// derivation, in slot-major order, with two committees per slot so both
    /// the slots and the indices are walked.
    #[tokio::test]
    async fn every_committees_filter_lists_the_specifications_committees() {
        use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
        // 2 * SLOTS_PER_EPOCH * TARGET_COMMITTEE_SIZE: two committees a slot.
        let state = with_validators_at(ForkName::Fulu, 8192);
        let (store, _) = beacon_store_at(state.clone());
        let first = compute_start_slot_at_epoch(compute_epoch_at_slot(state.slot()));
        let slots = first..first + preset::slots_per_epoch();
        let slot = first + 5;
        let entry = |(slot, index): (u64, u64)| {
            let validators: Vec<String> = get_beacon_committee(&state, slot, index)
                .unwrap()
                .iter()
                .map(u64::to_string)
                .collect();
            serde_json::json!({
                "index": index.to_string(),
                "slot": slot.to_string(),
                "validators": validators,
            })
        };
        let cases: Vec<(String, Vec<(u64, u64)>)> = vec![
            (
                String::new(),
                slots
                    .clone()
                    .flat_map(|slot| [(slot, 0), (slot, 1)])
                    .collect(),
            ),
            (format!("?slot={slot}"), vec![(slot, 0), (slot, 1)]),
            ("?index=1".to_owned(), slots.map(|slot| (slot, 1)).collect()),
            (format!("?slot={slot}&index=1"), vec![(slot, 1)]),
        ];
        for (query, pairs) in cases {
            let uri = format!("/eth/v1/beacon/states/head/committees{query}");
            let reply = get(&store, &uri).await;
            assert_eq!(reply.status, StatusCode::OK, "{uri}");
            let expected: Vec<serde_json::Value> = pairs.into_iter().map(entry).collect();
            assert_eq!(reply.json()["data"], serde_json::json!(expected), "{uri}");
        }
        let past = get(&store, "/eth/v1/beacon/states/head/committees?index=2").await;
        assert_eq!(past.status, StatusCode::BAD_REQUEST);
    }

    /// An entry that fails is the body's error, never a body cut short.
    #[test]
    fn a_failed_committee_fails_the_whole_body() {
        let members = [1u64, 2];
        let entries = [
            Ok(CommitteeEntry {
                index: 0,
                slot: 1,
                validators: &members,
            }),
            Err(ApiError::Internal("a committee was out of range")),
        ];
        let written = committees_json(false, false, entries.iter().cloned());
        assert!(matches!(written, Err(ApiError::Internal(_))));
    }

    #[tokio::test]
    async fn an_epoch_before_the_previous_one_is_refused() {
        let mut state = with_signing_validators_at(ForkName::Fulu, COUNT);
        let slot = 5 * preset::slots_per_epoch();
        *state.slot_mut() = slot;
        state.latest_block_header_mut().slot = slot;
        state.apply_pending_mutations();
        let (store, _) = beacon_store_at(state);
        assert_eq!(
            get(&store, "/eth/v1/beacon/states/head/committees?epoch=3")
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            get(&store, "/eth/v1/beacon/states/head/committees?epoch=4")
                .await
                .status,
            StatusCode::OK
        );
    }

    /// 512 seats from 64 validators: every seat is listed, repeats included,
    /// and the four subcommittees are the list cut in order.
    #[tokio::test]
    async fn a_sync_committee_keeps_every_seat_and_splits_into_subcommittees() {
        let (state, _block) = crate::test_utils::fulu_anchor();
        let (current, _) = state.sync_committees().unwrap();
        let expected: Vec<String> = current
            .pubkeys
            .iter()
            .map(|pubkey| {
                state
                    .iter_validators()
                    .position(|validator| validator.pubkey == *pubkey)
                    .unwrap()
                    .to_string()
            })
            .collect();
        let (store, _) = beacon_store_at(state);
        let reply = get(&store, "/eth/v1/beacon/states/head/sync_committees").await;
        assert_eq!(reply.status, StatusCode::OK);
        let json = reply.json();
        let validators = json["data"]["validators"].as_array().unwrap();
        assert_eq!(validators.len(), preset::sync_committee_size());
        assert_eq!(json["data"]["validators"], serde_json::json!(expected));
        let distinct: std::collections::HashSet<_> = validators.iter().collect();
        assert!(distinct.len() < validators.len(), "seats repeat");
        let aggregates = json["data"]["validator_aggregates"].as_array().unwrap();
        assert_eq!(aggregates.len(), SYNC_COMMITTEE_SUBNET_COUNT);
        let size = preset::sync_committee_size() / SYNC_COMMITTEE_SUBNET_COUNT;
        for (subnet, aggregate) in aggregates.iter().enumerate() {
            assert_eq!(
                aggregate.as_array().unwrap(),
                &validators[subnet * size..(subnet + 1) * size]
            );
        }
    }

    #[tokio::test]
    async fn sync_committees_refuse_phase0_and_a_period_the_state_does_not_hold() {
        let fixture = beacon_fixture(64);
        assert_eq!(
            get(&fixture.store, "/eth/v1/beacon/states/head/sync_committees")
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
        let (state, _block) = crate::test_utils::fulu_anchor();
        let (store, _) = beacon_store_at(state);
        let period = preset::epochs_per_sync_committee_period();
        let next = get(
            &store,
            &format!("/eth/v1/beacon/states/head/sync_committees?epoch={period}"),
        )
        .await;
        assert_eq!(next.status, StatusCode::OK, "the next period is held");
        let beyond = get(
            &store,
            &format!(
                "/eth/v1/beacon/states/head/sync_committees?epoch={}",
                2 * period
            ),
        )
        .await;
        assert_eq!(beyond.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn randao_reads_the_ring_only_inside_both_of_its_bounds() {
        let mut state = with_signing_validators_at(ForkName::Fulu, COUNT);
        let epoch = compute_epoch_at_slot(state.slot());
        let mix = H256::repeat_byte(0x5a);
        state.randao_mixes_mut()[epoch as usize % preset::epochs_per_historical_vector()] = mix;
        state.apply_pending_mutations();
        let (store, _) = beacon_store_at(state);
        let reply = get(&store, "/eth/v1/beacon/states/head/randao").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.json()["data"]["randao"], format!("0x{mix:x}"));
        let explicit = get(
            &store,
            &format!("/eth/v1/beacon/states/head/randao?epoch={epoch}"),
        )
        .await;
        assert_eq!(explicit.json()["data"]["randao"], format!("0x{mix:x}"));
        // An epoch the state has not reached aliases a ring slot it does not
        // hold yet.
        let ahead = get(
            &store,
            &format!("/eth/v1/beacon/states/head/randao?epoch={}", epoch + 1),
        )
        .await;
        assert_eq!(ahead.status, StatusCode::BAD_REQUEST);
        let ring = preset::epochs_per_historical_vector() as u64;
        // Wrapping around to the same slot from either side is refused too.
        let wrapped = get(
            &store,
            &format!("/eth/v1/beacon/states/head/randao?epoch={}", epoch + ring),
        )
        .await;
        assert_eq!(wrapped.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn the_randao_ring_bounds_hold_at_both_ends() {
        let ring = preset::epochs_per_historical_vector() as u64;
        let state_epoch = ring + 10;
        assert!(randao_epoch_in_ring(state_epoch, state_epoch));
        assert!(randao_epoch_in_ring(state_epoch - ring + 1, state_epoch));
        assert!(!randao_epoch_in_ring(state_epoch - ring, state_epoch));
        assert!(!randao_epoch_in_ring(state_epoch + 1, state_epoch));
        assert!(randao_epoch_in_ring(0, 0));
    }

    #[tokio::test]
    async fn balances_answer_get_and_post_in_json_and_ssz() {
        let store = fulu_store();
        let state = store.get_state(&store.head().unwrap()).unwrap().unwrap();
        let pubkey = state.validator(3).unwrap().pubkey;

        let all = get(&store, "/eth/v1/beacon/states/head/validator_balances").await;
        assert_eq!(all.status, StatusCode::OK);
        let json = all.json();
        assert_eq!(json["data"].as_array().unwrap().len(), COUNT);
        assert_eq!(json["data"][0]["index"], "0");
        assert_eq!(
            json["data"][0]["balance"],
            state.balance(0).unwrap().to_string()
        );
        assert_eq!(json["execution_optimistic"], false);

        let some = get(
            &store,
            &format!(
                "/eth/v1/beacon/states/head/validator_balances?id=5&id=0x{},1,999",
                hex::encode(pubkey.0)
            ),
        )
        .await
        .json();
        let indices: Vec<&str> = some["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["index"].as_str().unwrap())
            .collect();
        assert_eq!(
            indices,
            ["1", "3", "5"],
            "ascending, the unknown id left out"
        );

        let too_many: Vec<String> = (0..65).map(|index| index.to_string()).collect();
        let reply = get(
            &store,
            &format!(
                "/eth/v1/beacon/states/head/validator_balances?id={}",
                too_many.join(",")
            ),
        )
        .await;
        assert_eq!(reply.status, StatusCode::URI_TOO_LONG);
        assert_eq!(
            get(
                &store,
                "/eth/v1/beacon/states/head/validator_balances?id=0xzz"
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        let posted = send(
            &store,
            "POST",
            "/eth/v1/beacon/states/head/validator_balances",
            None,
            r#"["2", "7"]"#,
        )
        .await;
        assert_eq!(posted.status, StatusCode::OK);
        assert_eq!(posted.json()["data"].as_array().unwrap().len(), 2);
        for body in ["", "[]"] {
            let everyone = send(
                &store,
                "POST",
                "/eth/v1/beacon/states/head/validator_balances",
                None,
                body,
            )
            .await;
            assert_eq!(
                everyone.json()["data"].as_array().unwrap().len(),
                COUNT,
                "{body:?}"
            );
        }
        let object = send(
            &store,
            "POST",
            "/eth/v1/beacon/states/head/validator_balances",
            None,
            r#"{"ids": ["1"]}"#,
        )
        .await;
        assert_eq!(
            object.status,
            StatusCode::BAD_REQUEST,
            "the body is an array"
        );

        let ssz = send(
            &store,
            "POST",
            "/eth/v1/beacon/states/head/validator_balances",
            Some("application/octet-stream"),
            r#"["4","2"]"#,
        )
        .await;
        assert_eq!(ssz.status, StatusCode::OK);
        let mut expected = Vec::new();
        for index in [2u64, 4] {
            expected.extend_from_slice(&index.to_le_bytes());
            expected.extend_from_slice(&state.balance(index).unwrap().to_le_bytes());
        }
        assert_eq!(ssz.body.as_ref(), expected.as_slice());

        let refused = send(
            &store,
            "GET",
            "/eth/v1/beacon/states/head/validator_balances",
            Some("text/html"),
            "",
        )
        .await;
        assert_eq!(refused.status, StatusCode::NOT_ACCEPTABLE);
    }

    #[tokio::test]
    async fn identities_answer_a_posted_array_in_json_and_ssz() {
        let store = fulu_store();
        let state = store.get_state(&store.head().unwrap()).unwrap().unwrap();
        let validator = state.validator(6).unwrap().clone();
        let pubkey = format!("0x{}", hex::encode(validator.pubkey.0));

        let reply = send(
            &store,
            "POST",
            "/eth/v1/beacon/states/head/validator_identities",
            None,
            &format!(r#"["{pubkey}"]"#),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        let json = reply.json();
        assert_eq!(json["data"].as_array().unwrap().len(), 1);
        assert_eq!(json["data"][0]["index"], "6");
        assert_eq!(json["data"][0]["pubkey"], pubkey);
        assert_eq!(
            json["data"][0]["activation_epoch"],
            validator.activation_epoch.to_string()
        );

        for body in ["", "[]"] {
            let everyone = send(
                &store,
                "POST",
                "/eth/v1/beacon/states/head/validator_identities",
                None,
                body,
            )
            .await;
            assert_eq!(everyone.json()["data"].as_array().unwrap().len(), COUNT);
        }

        let ssz = send(
            &store,
            "POST",
            "/eth/v1/beacon/states/head/validator_identities",
            Some("application/octet-stream"),
            r#"["6"]"#,
        )
        .await;
        let mut expected = 6u64.to_le_bytes().to_vec();
        expected.extend_from_slice(&validator.pubkey.0);
        expected.extend_from_slice(&validator.activation_epoch.to_le_bytes());
        assert_eq!(ssz.body.as_ref(), expected.as_slice());

        let refused = send(
            &store,
            "POST",
            "/eth/v1/beacon/states/head/validator_identities",
            Some("application/json;q=0"),
            "[]",
        )
        .await;
        assert_eq!(refused.status, StatusCode::NOT_ACCEPTABLE);
        let malformed = send(
            &store,
            "POST",
            "/eth/v1/beacon/states/head/validator_identities",
            None,
            r#"["nope"]"#,
        )
        .await;
        assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    }

    fn deposit(amount: u64) -> PendingDeposit {
        PendingDeposit {
            pubkey: BlsPubkey([amount as u8; 48]),
            withdrawal_credentials: H256::repeat_byte(1),
            amount,
            signature: BlsSignature::default(),
            slot: amount,
        }
    }

    /// An electra and a gloas state with the three queues filled, in a known
    /// order.
    fn with_queues(fork: ForkName) -> BeaconState {
        let mut state = with_signing_validators_at(fork, COUNT);
        let consolidation = PendingConsolidation {
            source_index: 1,
            target_index: 2,
        };
        let withdrawals = [
            PendingPartialWithdrawal {
                validator_index: 9,
                amount: 5,
                withdrawable_epoch: 3,
            },
            PendingPartialWithdrawal {
                validator_index: 4,
                amount: 6,
                withdrawable_epoch: 2,
            },
        ];
        match &mut state {
            BeaconState::Electra(inner) => {
                inner.pending_deposits.push(deposit(7)).unwrap();
                inner.pending_deposits.push(deposit(3)).unwrap();
                inner.pending_consolidations = vec![consolidation].try_into().unwrap();
                inner.pending_partial_withdrawals = withdrawals.to_vec().try_into().unwrap();
            }
            BeaconState::Gloas(inner) => {
                inner.pending_deposits.push(deposit(7)).unwrap();
                inner.pending_deposits.push(deposit(3)).unwrap();
                inner.pending_consolidations = vec![consolidation].into();
                inner.pending_partial_withdrawals = withdrawals.to_vec().into();
            }
            _ => unreachable!("built as electra or gloas"),
        }
        state.apply_pending_mutations();
        state
    }

    #[tokio::test]
    async fn the_queues_come_back_versioned_in_order_in_json_and_ssz() {
        for fork in [ForkName::Electra, ForkName::Gloas] {
            let state = with_queues(fork);
            let config = Config::mainnet().with_fork_epoch(fork, 0);
            let (store, _) = beacon_store_with_config(state.clone(), config);
            for (path, field) in [
                ("pending_deposits", QueueField::PendingDeposits),
                ("pending_consolidations", QueueField::PendingConsolidations),
                (
                    "pending_partial_withdrawals",
                    QueueField::PendingPartialWithdrawals,
                ),
            ] {
                let uri = format!("/eth/v1/beacon/states/head/{path}");
                let json = get(&store, &uri).await;
                assert_eq!(json.status, StatusCode::OK, "{fork} {path}");
                assert_eq!(json.version(), fork.as_str());
                assert_eq!(json.json()["version"], fork.as_str());
                let ssz = send(&store, "GET", &uri, Some("application/octet-stream"), "").await;
                assert_eq!(ssz.version(), fork.as_str());
                assert_eq!(
                    ssz.body.as_ref(),
                    field.ssz(&state).unwrap().as_slice(),
                    "{fork} {path}: the state's own encoding (progressive from gloas)"
                );
            }
            let deposits = get(&store, "/eth/v1/beacon/states/head/pending_deposits")
                .await
                .json();
            let amounts: Vec<&str> = deposits["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|deposit| deposit["amount"].as_str().unwrap())
                .collect();
            assert_eq!(amounts, ["7", "3"], "queue order");
            let withdrawals = get(
                &store,
                "/eth/v1/beacon/states/head/pending_partial_withdrawals",
            )
            .await
            .json();
            assert_eq!(withdrawals["data"][0]["validator_index"], "9");
            assert_eq!(withdrawals["data"][1]["validator_index"], "4");
        }
    }

    /// Izar removes `pending_deposits` and keeps the other queues.
    #[tokio::test]
    async fn izar_has_no_pending_deposits() {
        use ethlambda_state_transition::beacon::pq_test_chain::{self as chain, Signers};

        let spe = preset::slots_per_epoch();
        let config = chain::config(2 * spe, spe);
        let signers = Signers::new(4 * spe as usize, 1, 1);
        let anchor = chain::genesis(&signers, &config, &[]);
        let store = chain::store(&anchor, &config);
        for (path, status) in [
            ("pending_deposits", StatusCode::BAD_REQUEST),
            ("pending_consolidations", StatusCode::OK),
            ("pending_partial_withdrawals", StatusCode::OK),
        ] {
            let uri = format!("/eth/v1/beacon/states/head/{path}");
            assert_eq!(get(&store, &uri).await.status, status, "{path}");
        }
    }

    #[tokio::test]
    async fn the_queues_refuse_a_state_before_electra() {
        let fixture = beacon_fixture(64);
        for path in [
            "pending_deposits",
            "pending_consolidations",
            "pending_partial_withdrawals",
        ] {
            let reply = get(
                &fixture.store,
                &format!("/eth/v1/beacon/states/head/{path}"),
            )
            .await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        }
    }

    #[tokio::test]
    async fn the_lookahead_is_preset_sized_and_refused_before_fulu() {
        let (state, _block) = crate::test_utils::fulu_anchor();
        let BeaconState::Fulu(inner) = &state else {
            unreachable!("built as fulu")
        };
        let expected_ssz = inner.proposer_lookahead.to_ssz();
        let expected: Vec<String> = inner
            .proposer_lookahead
            .iter()
            .map(u64::to_string)
            .collect();
        let (store, _) = beacon_store_at(state);
        let json = get(&store, "/eth/v1/beacon/states/head/proposer_lookahead").await;
        assert_eq!(json.status, StatusCode::OK);
        assert_eq!(json.version(), "fulu");
        let body = json.json();
        assert_eq!(body["version"], "fulu");
        assert_eq!(
            body["data"].as_array().unwrap().len(),
            preset::proposer_lookahead_length()
        );
        assert_eq!(body["data"], serde_json::json!(expected));
        let ssz = send(
            &store,
            "GET",
            "/eth/v1/beacon/states/head/proposer_lookahead",
            Some("application/octet-stream"),
            "",
        )
        .await;
        assert_eq!(ssz.body.as_ref(), expected_ssz.as_slice());

        let electra = beacon_store_at(with_signing_validators_at(ForkName::Electra, COUNT)).0;
        assert_eq!(
            get(&electra, "/eth/v1/beacon/states/head/proposer_lookahead")
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
    }
}
