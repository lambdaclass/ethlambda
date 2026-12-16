//! A block's data, from fulu on carried as data column sidecars:
//!
//! | Route | Answer |
//! |---|---|
//! | `GET /eth/v1/debug/beacon/data_column_sidecars/{block_id}` | the verified sidecars this node holds, by `indices` |
//! | `GET /eth/v1/beacon/blobs/{block_id}` | the block's blobs, by `versioned_hashes`, rebuilt from those sidecars |
//!
//! Both read only `Table::DataColumns`, the sidecars that passed every check
//! (`Store::data_column_rows_for_strict`, or `data_column_rows_selected_strict`
//! for the columns a request names); a parked, unverified sidecar is never
//! served, and never counted towards a blob.
//!
//! No blob is stored as such. A fulu or gloas block's blobs are rebuilt from
//! at least `NUMBER_OF_COLUMNS / 2` distinct stored columns
//! (`ethlambda_state_transition::beacon::blob_recovery`), and each is checked
//! against its commitment before it is served. A node holding fewer columns
//! than that cannot produce a committed blob, which is a `404`, never an empty
//! list; a block committing to no blobs, or to none of the hashes asked for,
//! is an empty list. Deneb and electra blobs are not retained at all, so a
//! block from those forks with blobs is a `404` too. Nothing is fetched from
//! peers to answer.
//!
//! A recovered blob is kept, up to [`BLOB_CACHE_MAX_BYTES`] of them, and
//! concurrent requests for the same blobs of one block share one recovery
//! ([`BlobCache`]): a repeated request is encoded from memory, with no
//! recovery permit and no column read. A failed recovery is never kept,
//! since a block's columns keep arriving over gossip after it.

use std::{
    collections::{BTreeSet, HashSet},
    sync::{Arc, Mutex, PoisonError},
};

use axum::{
    Extension, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_state_transition::beacon::{
    blob_recovery::{BlobRecoveryError, recover_blobs},
    stf::deneb::kzg_commitment_to_versioned_hash,
};
use ethlambda_storage::Store;
use ethlambda_types::{
    beacon::{
        containers::{DataColumnSidecar, SignedBeaconBlock},
        fork::ForkName,
        preset,
        primitives::KzgCommitment,
        serde_helpers::HexPrefixed,
    },
    primitives::H256,
};
use serde::Serialize;

use crate::{
    beacon::{
        ApiError, Envelope, Flagged, accepted_encoding,
        admission::{Gate, RpcAdmission, permit_body},
        blocks::{is_finalized, load, locate},
        coalesce::{Flight, SingleFlight, WeightedLru},
        encoded_body_response, encoded_response, query_values, to_json_bytes,
    },
    shared::content::{Encoding, with_consensus_version},
};

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route(
            "/eth/v1/debug/beacon/data_column_sidecars/{block_id}",
            get(get_data_column_sidecars),
        )
        .route("/eth/v1/beacon/blobs/{block_id}", get(get_blobs))
}

fn storage_failed<E: std::fmt::Display>(err: E) -> ApiError {
    tracing::warn!(%err, "Reading data columns for the Beacon API failed");
    ApiError::Internal("store read failed")
}

/// The `execution_optimistic` a block's data reports: from gloas the data
/// belongs to the payload, whose own verdict decides; before it, the block's.
fn data_is_optimistic(store: &Store, root: H256, fork: ForkName) -> bool {
    if fork >= ForkName::Gloas {
        crate::shared::optimistic::envelope_is_optimistic(store, root)
    } else {
        crate::shared::optimistic::block_is_optimistic(store, root)
    }
}

/// The encoded rows of every verified sidecar held for the block at `root`,
/// `slot`, in ascending column order, narrowed to `indices` when given.
///
/// Narrowed ones are read with one point lookup per index asked for
/// (`Store::data_column_rows_selected_strict`), never by reading every
/// column held and dropping the rest.
fn held_rows(
    store: &Store,
    slot: u64,
    root: &H256,
    indices: Option<&BTreeSet<u64>>,
) -> Result<Vec<Vec<u8>>, ApiError> {
    let rows = match indices {
        Some(wanted) => store.data_column_rows_selected_strict(slot, root, wanted),
        None => store.data_column_rows_for_strict(slot, root),
    }
    .map_err(storage_failed)?;
    Ok(rows.into_iter().map(|(_, encoded)| encoded).collect())
}

/// [`held_rows`], decoded. A row that does not decode is a `500`, not a gap.
fn held_sidecars(
    store: &Store,
    slot: u64,
    root: &H256,
    indices: Option<&BTreeSet<u64>>,
) -> Result<Vec<DataColumnSidecar>, ApiError> {
    held_rows(store, slot, root, indices)?
        .iter()
        .map(|encoded| {
            store
                .decode_data_column_sidecar(slot, encoded)
                .map_err(storage_failed)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Data column sidecars
// ---------------------------------------------------------------------------

/// One sidecar in its own fork's JSON shape.
struct SidecarJson<'a>(&'a DataColumnSidecar);

impl Serialize for SidecarJson<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            DataColumnSidecar::Fulu(sidecar) => sidecar.serialize(serializer),
            DataColumnSidecar::Gloas(sidecar) => sidecar.serialize(serializer),
        }
    }
}

/// The column indices a query names (`?indices=`, repeated or
/// comma-separated), each below `NUMBER_OF_COLUMNS`; `None` when it names
/// none, which asks for every column held.
fn parse_indices(pairs: &[(String, String)]) -> Result<Option<BTreeSet<u64>>, ApiError> {
    let mut indices = BTreeSet::new();
    for raw in query_values(pairs, "indices") {
        let index: u64 = raw
            .parse()
            .map_err(|_| ApiError::BadRequestDetail(format!("invalid column index: {raw}")))?;
        if index >= preset::NUMBER_OF_COLUMNS as u64 {
            return Err(ApiError::BadRequestDetail(format!(
                "column index {index} is not below NUMBER_OF_COLUMNS"
            )));
        }
        indices.insert(index);
    }
    Ok((!indices.is_empty()).then_some(indices))
}

/// `GET /eth/v1/debug/beacon/data_column_sidecars/{block_id}?indices=`: the
/// verified sidecars this node holds for the block, ascending by column,
/// narrowed to `indices` (a column asked for but not held is left out). JSON
/// (versioned) or SSZ `List[DataColumnSidecar, NUMBER_OF_COLUMNS]`, tagged
/// with the block's fork. A block before fulu has no columns: a `400`. Every
/// request, filtered or not, needs a medium-response permit, held until the
/// body has been sent (or dropped unsent): a `503` when that gate is full.
/// It never takes a large-response permit.
async fn get_data_column_sidecars(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    match data_column_sidecars(&store, admission, &block_id, &headers, &pairs).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn data_column_sidecars(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    block_id: &str,
    headers: &HeaderMap,
    pairs: &[(String, String)],
) -> Result<Response, ApiError> {
    let encoding = accepted_encoding(headers)?;
    let indices = parse_indices(pairs)?;
    let admission = RpcAdmission::of(admission);
    let store = store.clone();
    let block_id = block_id.to_owned();
    // The block's slot and fork are read (off its summary row, the block
    // decoded only when the index does not cover it), the rows read and the
    // answer encoded on the blocking pool under the API's job gate, released
    // once the bytes exist. Every column of a block with many blobs runs to
    // tens of megabytes (a cell and a proof per blob in each of 128
    // columns), and even a few columns run to hundreds of kilobytes or more,
    // so every request goes through the medium-response gate, whose permit
    // the body holds until it has been sent: a client that stops reading
    // cannot pile up unsent bodies past that gate's bound.
    let encode = move || {
        let (root, slot, fork) = locate(&store, &block_id)?;
        if fork < ForkName::Fulu || fork == ForkName::Lean {
            return Err(ApiError::BadRequest(
                "blocks before Fulu have no data columns",
            ));
        }
        let bytes = match encoding {
            // The rows are the sidecars' own SSZ encodings, verified when
            // they were stored: served as they are, never decoded.
            Encoding::Ssz => {
                let rows = held_rows(&store, slot, &root, indices.as_ref())?;
                ssz_variable_list(rows.iter().map(Vec::as_slice))?
            }
            Encoding::Json => {
                let sidecars = held_sidecars(&store, slot, &root, indices.as_ref())?;
                to_json_bytes(&Envelope {
                    version: fork.as_str(),
                    execution_optimistic: data_is_optimistic(&store, root, fork),
                    finalized: is_finalized(&store, root, slot)?,
                    data: sidecars.iter().map(SidecarJson).collect::<Vec<_>>(),
                })?
            }
        };
        Ok((bytes, fork))
    };
    let (body, fork) = admission.run_medium_body_with(encode).await?;
    Ok(with_consensus_version(
        encoded_body_response(body, encoding),
        fork,
    ))
}

/// The SSZ encoding of a list of variable-size elements given their own
/// encodings: one four-byte little-endian offset per element, then the
/// elements in order.
///
/// An offset past what four bytes hold is an error: cut short, it would point
/// at another element.
fn ssz_variable_list<'a>(
    elements: impl Iterator<Item = &'a [u8]> + Clone,
) -> Result<Vec<u8>, ApiError> {
    const TOO_LONG: ApiError = ApiError::Internal("the list is too long to encode");
    let offsets = elements.clone().count().checked_mul(4).ok_or(TOO_LONG)?;
    let total = elements
        .clone()
        .try_fold(offsets, |total, element| total.checked_add(element.len()))
        .ok_or(TOO_LONG)?;
    let mut bytes = Vec::with_capacity(total);
    let mut offset = offsets;
    for element in elements.clone() {
        let encoded = u32::try_from(offset).map_err(|_| TOO_LONG)?;
        bytes.extend_from_slice(&encoded.to_le_bytes());
        offset += element.len();
    }
    for element in elements {
        bytes.extend_from_slice(element);
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Blobs
// ---------------------------------------------------------------------------

/// The versioned hashes a query names (`?versioned_hashes=`, repeated or
/// comma-separated), each a `0x`-prefixed 32-byte hex string; repeats
/// collapse. `None` when it names none, which asks for every blob.
fn parse_versioned_hashes(pairs: &[(String, String)]) -> Result<Option<HashSet<H256>>, ApiError> {
    let mut hashes = HashSet::new();
    for raw in query_values(pairs, "versioned_hashes") {
        let mut bytes = [0u8; 32];
        raw.strip_prefix("0x")
            .and_then(|digits| hex::decode_to_slice(digits, &mut bytes).ok())
            .ok_or_else(|| ApiError::BadRequestDetail(format!("invalid versioned hash: {raw}")))?;
        hashes.insert(H256(bytes));
    }
    Ok((!hashes.is_empty()).then_some(hashes))
}

/// The blob KZG commitments a block carries, in order: on the body through
/// fulu, on the builder's bid from gloas (heze's and PQ's too). `None`
/// before deneb.
fn commitments_of(block: &SignedBeaconBlock) -> Option<Vec<KzgCommitment>> {
    Some(match block {
        SignedBeaconBlock::Deneb(block) => block.message.body.blob_kzg_commitments.to_vec(),
        SignedBeaconBlock::Electra(block) | SignedBeaconBlock::Fulu(block) => {
            block.message.body.blob_kzg_commitments.to_vec()
        }
        SignedBeaconBlock::Gloas(_) | SignedBeaconBlock::Heze(_) | SignedBeaconBlock::Pq(_) => {
            block
                .execution_payload_bid()
                .expect("a gloas, heze or PQ block carries a bid")
                .blob_kzg_commitments
                .to_vec()
        }
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_)
        | SignedBeaconBlock::Lean(_) => return None,
    })
}

/// Which commitment positions to serve: every one when no hash is asked for
/// (a commitment the block repeats is served at each position), otherwise the
/// first position of each commitment whose versioned hash was asked for, in
/// the order the block carries them.
fn rows_to_serve(commitments: &[KzgCommitment], wanted: Option<&HashSet<H256>>) -> Vec<usize> {
    let Some(wanted) = wanted else {
        return (0..commitments.len()).collect();
    };
    let mut served = HashSet::new();
    commitments
        .iter()
        .enumerate()
        .filter(|(_, commitment)| {
            let hash = kzg_commitment_to_versioned_hash(commitment);
            wanted.contains(&hash) && served.insert(hash)
        })
        .map(|(row, _)| row)
        .collect()
}

/// A blob as the Beacon API's JSON carries it: one `0x` hex string, written
/// through [`HexPrefixed`] straight into the encoder's buffer, with no
/// intermediate string.
struct BlobHex<'a>(&'a [u8]);

impl Serialize for BlobHex<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&HexPrefixed(self.0))
    }
}

/// How many bytes of recovered blobs [`BlobCache`] keeps: 128 blobs of
/// 128 KiB, several blocks' worth at the blob counts mainnet carries.
pub(crate) const BLOB_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// How many recovered blobs [`BlobCache`] keeps: as many as its byte budget
/// holds, every blob being `BYTES_PER_BLOB` long.
const BLOB_CACHE_MAX_ENTRIES: usize = BLOB_CACHE_MAX_BYTES / preset::BYTES_PER_BLOB;

/// Some of a block's blobs, in the order they were asked for.
type Blobs = Vec<Arc<[u8]>>;

/// What [`BlobCache`] keys a blob by: its block's root and its position among
/// the block's commitments.
type BlobKey = (H256, usize);

/// What a recovery is shared by: a block's root and the positions asked for.
type RecoveryKey = (H256, Vec<usize>);

/// The blobs `GET /eth/v1/beacon/blobs` recovered, kept up to
/// [`BLOB_CACHE_MAX_BYTES`], and the recoveries under way, one per block and
/// set of positions.
///
/// A blob is kept only once it has been checked against its commitment, and
/// a block root names one block and so one commitment per position, so an
/// entry never goes stale. A failed recovery is never kept: a block's data
/// columns arrive over gossip one at a time, so a block with too few of them
/// now may have enough a moment later.
pub(crate) struct BlobCache {
    blobs: Mutex<WeightedLru<BlobKey, Arc<[u8]>>>,
    recoveries: SingleFlight<RecoveryKey, Blobs>,
}

impl Default for BlobCache {
    fn default() -> Self {
        Self {
            blobs: Mutex::new(WeightedLru::new(
                BLOB_CACHE_MAX_BYTES,
                BLOB_CACHE_MAX_ENTRIES,
            )),
            recoveries: SingleFlight::default(),
        }
    }
}

impl BlobCache {
    fn lock(&self) -> std::sync::MutexGuard<'_, WeightedLru<BlobKey, Arc<[u8]>>> {
        self.blobs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The blobs at `rows` of the block at `root`, if every one is kept.
    fn cached(&self, root: H256, rows: &[usize]) -> Option<Blobs> {
        let mut blobs = self.lock();
        rows.iter().map(|row| blobs.get(&(root, *row))).collect()
    }

    fn keep(&self, root: H256, row: usize, blob: Arc<[u8]>) {
        let bytes = blob.len();
        self.lock().insert((root, row), blob, bytes);
    }

    /// How many bytes of blobs are kept, for tests.
    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.lock().weight()
    }

    /// The blobs at `rows` of the block at `root`, `slot`, committed to by
    /// `commitments`: the kept ones when every one is kept, otherwise the
    /// answer of the recovery under way for the same block and rows, or one
    /// led here.
    ///
    /// Only the request leading a recovery takes a `gate` permit (queueing as
    /// any request does; a `503` when that fails, which its followers get
    /// too). The others wait for its answer, at most the gate's deadline,
    /// without a permit or a queue place. The recovery runs on the blocking
    /// pool with the permit and the flight moved into it, so it answers its
    /// followers even if the leading request goes away.
    async fn get_or_recover(
        self: &Arc<Self>,
        gate: &Gate,
        store: &Store,
        root: H256,
        slot: u64,
        commitments: Vec<KzgCommitment>,
        rows: Vec<usize>,
    ) -> Result<Blobs, ApiError> {
        let key = (root, rows.clone());
        let lead_rows = rows.clone();
        let cached = || self.cached(root, &rows);
        let lead = |flight: Flight<RecoveryKey, Blobs>| async move {
            let permit = match gate.enter().await {
                Ok(permit) => permit,
                Err(err) => {
                    flight.publish(Err(err.clone()));
                    return Err(err);
                }
            };
            let cache = Arc::clone(self);
            let store = store.clone();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let recovered = cache.recover(&store, root, slot, &commitments, &lead_rows);
                flight.publish(recovered.clone());
                recovered
            })
            .await
            .map_err(|err| {
                tracing::error!(%err, "A Beacon API blob recovery task failed");
                ApiError::Internal("the request's work did not complete")
            })?
        };
        self.recoveries
            .run(key, gate.max_wait(), cached, lead)
            .await
    }

    /// The recovery a leader runs, on the blocking pool: the rows kept by now
    /// (a recovery of overlapping rows may have kept some since the request
    /// missed) are taken as they are, and only the rest are rebuilt from the
    /// held columns, each kept once it has been checked. The answer carries
    /// every blob itself, so keeping one row evicting another changes
    /// nothing about it.
    fn recover(
        &self,
        store: &Store,
        root: H256,
        slot: u64,
        commitments: &[KzgCommitment],
        rows: &[usize],
    ) -> Result<Blobs, ApiError> {
        let mut blobs: Vec<Option<Arc<[u8]>>> = {
            let mut kept = self.lock();
            rows.iter().map(|row| kept.get(&(root, *row))).collect()
        };
        let missing: Vec<usize> = rows
            .iter()
            .zip(&blobs)
            .filter(|(_, blob)| blob.is_none())
            .map(|(row, _)| *row)
            .collect();
        if !missing.is_empty() {
            let sidecars = sidecars_for_recovery(store, slot, &root)?;
            let mut recovered = recover_blobs(&sidecars, commitments, &missing)
                .map_err(|err| recovery_failed(root, err))?
                .into_iter();
            for (row, blob) in rows.iter().zip(blobs.iter_mut()) {
                if blob.is_some() {
                    continue;
                }
                let found: Arc<[u8]> = recovered
                    .next()
                    .ok_or(ApiError::Internal(
                        "the blob recovery returned too few blobs",
                    ))?
                    .into();
                self.keep(root, *row, Arc::clone(&found));
                *blob = Some(found);
            }
        }
        blobs
            .into_iter()
            .collect::<Option<Blobs>>()
            .ok_or(ApiError::Internal(
                "the blob recovery returned too few blobs",
            ))
    }
}

/// The verified columns a blob recovery reads, in two steps: the first
/// `NUMBER_OF_COLUMNS / 2`, then the rest only when one of those is missing.
///
/// The cells of columns `0..NUMBER_OF_COLUMNS / 2` are the blobs themselves
/// (see `blob_recovery`), so a node holding all of them (a supernode, or one
/// whose custody covers that half) rebuilds every blob from them alone,
/// without reading or decoding the other half or running any Reed-Solomon
/// recovery. A node missing any of them reads the rest too and recovers from
/// every column it holds, as before. Each step is one point lookup per index
/// (`Store::data_column_rows_selected_strict`).
fn sidecars_for_recovery(
    store: &Store,
    slot: u64,
    root: &H256,
) -> Result<Vec<DataColumnSidecar>, ApiError> {
    let half = preset::NUMBER_OF_COLUMNS as u64 / 2;
    let first_half: BTreeSet<u64> = (0..half).collect();
    let mut sidecars = recovery_columns(store, slot, root, &first_half)?;
    // The first half is complete only with every one of its indices held,
    // each by a row whose sidecar names the index it is stored under: a
    // count of rows alone would take a mislabeled row for a column it is
    // not, skip the other half, and leave the recovery short of columns.
    const { assert!(preset::NUMBER_OF_COLUMNS / 2 < 128) };
    let held: u128 = sidecars
        .iter()
        .fold(0, |held, sidecar| held | (1u128 << sidecar.index()));
    if held != (1u128 << half) - 1 {
        let second_half: BTreeSet<u64> = (half..preset::NUMBER_OF_COLUMNS as u64).collect();
        sidecars.extend(recovery_columns(store, slot, root, &second_half)?);
    }
    Ok(sidecars)
}

/// The verified sidecars held for the block at `root`, `slot`, among
/// `indices`, decoded, for a blob recovery: each row is kept only when its
/// sidecar names the index it is stored under, so every sidecar returned is
/// a distinct index of `indices`. A row naming another index is corrupt and
/// left out (logged), like a column never received, rather than counted as
/// one it is not; a row that does not decode is a `500`, not a gap.
fn recovery_columns(
    store: &Store,
    slot: u64,
    root: &H256,
    indices: &BTreeSet<u64>,
) -> Result<Vec<DataColumnSidecar>, ApiError> {
    let rows = store
        .data_column_rows_selected_strict(slot, root, indices)
        .map_err(storage_failed)?;
    let mut sidecars = Vec::with_capacity(rows.len());
    for (stored_index, encoded) in rows {
        let sidecar = store
            .decode_data_column_sidecar(slot, &encoded)
            .map_err(storage_failed)?;
        if sidecar.index() != stored_index || !indices.contains(&stored_index) {
            tracing::warn!(
                %root,
                stored_index,
                sidecar_index = sidecar.index(),
                "A stored data column names another index; left out of the blob recovery"
            );
            continue;
        }
        sidecars.push(sidecar);
    }
    Ok(sidecars)
}

/// The answer for a recovery that failed: a `404` for too few columns, which
/// later ones may fix, and a `500` for columns that do not rebuild their
/// blobs.
fn recovery_failed(root: H256, err: BlobRecoveryError) -> ApiError {
    match err {
        BlobRecoveryError::InsufficientColumns { .. } => {
            ApiError::NotFound("this node holds fewer than half the block's data columns")
        }
        BlobRecoveryError::MalformedColumn { .. }
        | BlobRecoveryError::UnknownRow { .. }
        | BlobRecoveryError::Corrupt { .. } => {
            tracing::error!(%root, ?err, "A stored data column did not rebuild its blob");
            ApiError::Internal("the stored data columns do not rebuild the blobs")
        }
    }
}

/// `GET /eth/v1/beacon/blobs/{block_id}?versioned_hashes=`: the block's blobs,
/// JSON (unversioned, as specified) or SSZ `List[Blob,
/// MAX_BLOB_COMMITMENTS_PER_BLOCK]`.
///
/// A block before deneb is a `400`. A block committing to no blobs, or to
/// none of the hashes asked for, is an empty list. Otherwise a
/// large-response permit is taken (a `503` when that gate is full), which
/// the body holds until it has been sent, and the blobs come from the
/// [`BlobCache`] when it keeps every one asked for, or are rebuilt from the
/// verified columns held for the block, once for every request wanting them
/// at the same time, under the API's one-at-a-time blob gate (a `503` when
/// it is full): fewer than `NUMBER_OF_COLUMNS / 2` distinct columns (or a
/// deneb or electra block, whose blobs are not retained) is a `404`; a
/// column that recovers to a blob other than its commitment is a `500`.
/// Either way the body is encoded under the job gate.
async fn get_blobs(
    Path(block_id): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    match blobs(&store, admission, &block_id, &headers, &pairs).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn blobs(
    store: &Store,
    admission: Option<Extension<RpcAdmission>>,
    block_id: &str,
    headers: &HeaderMap,
    pairs: &[(String, String)],
) -> Result<Response, ApiError> {
    let encoding = accepted_encoding(headers)?;
    let wanted = parse_versioned_hashes(pairs)?;
    let admission = RpcAdmission::of(admission);
    // The block (a decode of up to megabytes) is read on the blocking pool
    // under the job gate; the recovery below has a gate of its own.
    let reader = store.clone();
    let block_id = block_id.to_owned();
    let (root, fork, slot, commitments) = admission
        .jobs
        .run_blocking(move || {
            let (root, block) = load(&reader, &block_id)?;
            let fork = block.fork_name();
            let commitments = commitments_of(&block)
                .ok_or(ApiError::BadRequest("blocks before Deneb have no blobs"))?;
            Ok::<_, ApiError>((root, fork, block.slot(), commitments))
        })
        .await??;
    // The flags are read here, as the body is encoded, and not with the block:
    // the wait for the large-response gate and the recovery can take long
    // enough for the block to be finalized or its payload judged meanwhile.
    let reader = store.clone();
    let encode = move |blobs: &[Arc<[u8]>]| match encoding {
        Encoding::Ssz => {
            let total = blobs.iter().map(|blob| blob.len()).sum();
            let mut bytes = Vec::with_capacity(total);
            for blob in blobs {
                bytes.extend_from_slice(blob);
            }
            Ok(bytes)
        }
        Encoding::Json => to_json_bytes(&Flagged {
            execution_optimistic: data_is_optimistic(&reader, root, fork),
            finalized: is_finalized(&reader, root, slot)?,
            data: blobs.iter().map(|blob| BlobHex(blob)).collect::<Vec<_>>(),
        }),
    };

    let rows = rows_to_serve(&commitments, wanted.as_ref());
    if rows.is_empty() {
        let bytes = admission.jobs.run_blocking(move || encode(&[])).await??;
        return Ok(encoded_response(bytes, encoding));
    }
    if fork < ForkName::Fulu {
        return Err(ApiError::NotFound(
            "blobs of blocks before Fulu are not retained",
        ));
    }
    // The blobs are 128 KiB each, twice that as JSON hex, and stay in memory
    // until the client has read them: a large-response permit is taken
    // before they are recovered or read from the cache and moves into the
    // body. The recovery permit is released once the blobs exist and the
    // job permit once they are encoded, so a slow reader never holds back
    // another caller's recovery. The large permit travels with the encoding
    // task, so a caller that hangs up mid-encoding releases it only once
    // the encoding is done.
    let held = admission.large_responses.enter().await?;
    let blobs = admission
        .blobs
        .get_or_recover(
            &admission.blob_reconstructions,
            store,
            root,
            slot,
            commitments,
            rows,
        )
        .await?;
    let (bytes, held) = admission
        .jobs
        .run_blocking_carrying(held, move || encode(&blobs))
        .await?;
    Ok(encoded_body_response(permit_body(bytes?, held), encoding))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::beacon_store_with_config;
    use axum::{
        body::{Body, Bytes},
        http::{Request, StatusCode},
    };
    use ethlambda_state_transition::beacon::{
        helpers::test_state::with_signing_validators_at, kzg,
    };
    use ethlambda_types::beacon::{
        config::Config,
        containers::{deneb, electra, fulu, shared::SignedBeaconBlockHeader},
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    const SLOT: u64 = 40;

    fn config() -> Config {
        Config::mainnet()
            .with_fork_epoch(ForkName::Deneb, 0)
            .with_fork_epoch(ForkName::Electra, 0)
            .with_fork_epoch(ForkName::Fulu, 0)
    }

    fn store() -> Store {
        beacon_store_with_config(with_signing_validators_at(ForkName::Fulu, 8), config()).0
    }

    /// A valid blob whose field elements differ by `seed`.
    fn blob(seed: u8) -> Vec<u8> {
        let mut blob = vec![0u8; preset::BYTES_PER_BLOB];
        for (element, chunk) in blob.chunks_mut(32).enumerate() {
            chunk[31] = seed.wrapping_add(element as u8);
            chunk[30] = seed;
        }
        blob
    }

    /// A fulu block at [`SLOT`] committing to `blobs`, stored, and every
    /// column of its extended matrix (not stored).
    fn fulu_block_with(
        store: &mut Store,
        blobs: &[Vec<u8>],
        proposer: u64,
    ) -> (H256, Vec<KzgCommitment>, Vec<DataColumnSidecar>) {
        let commitments: Vec<KzgCommitment> = blobs
            .iter()
            .map(|blob| kzg::blob_to_kzg_commitment(blob).unwrap())
            .collect();
        let mut body = electra::BeaconBlockBody::empty();
        body.blob_kzg_commitments = commitments.clone().try_into().unwrap();
        let block = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: SLOT,
                proposer_index: proposer,
                parent_root: H256::repeat_byte(1),
                state_root: H256::ZERO,
                body,
            },
            signature: Default::default(),
        });
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).unwrap();
        let cells: Vec<_> = blobs
            .iter()
            .map(|blob| kzg::compute_cells(blob).unwrap())
            .collect();
        let sidecars = (0..preset::NUMBER_OF_COLUMNS)
            .map(|index| {
                let column: Vec<fulu::Cell> = cells
                    .iter()
                    .map(|row| fulu::Cell::try_from(row[index].to_bytes().to_vec()).unwrap())
                    .collect();
                DataColumnSidecar::Fulu(fulu::DataColumnSidecar {
                    index: index as u64,
                    column: column.try_into().unwrap(),
                    kzg_commitments: commitments.clone().try_into().unwrap(),
                    kzg_proofs: vec![Default::default(); blobs.len()].try_into().unwrap(),
                    signed_block_header: SignedBeaconBlockHeader::default(),
                    kzg_commitments_inclusion_proof: vec![
                        Default::default();
                        preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
                    ]
                    .try_into()
                    .unwrap(),
                })
            })
            .collect();
        (root, commitments, sidecars)
    }

    fn keep(
        store: &Store,
        root: H256,
        sidecars: &[DataColumnSidecar],
        indices: impl Iterator<Item = usize>,
    ) {
        for index in indices {
            let sidecar = &sidecars[index];
            store
                .put_data_column_sidecar(SLOT, &root, sidecar.index(), sidecar.to_ssz())
                .unwrap();
        }
    }

    fn park(store: &Store, root: H256, sidecars: &[DataColumnSidecar]) {
        for sidecar in sidecars {
            store
                .put_pending_data_column_sidecar(SLOT, &root, sidecar.index(), sidecar.to_ssz())
                .unwrap();
        }
    }

    async fn get(
        store: &Store,
        uri: &str,
        accept: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, Bytes) {
        let mut request = Request::builder().uri(uri);
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        // Its own admission, so tests running in parallel never share (and
        // fill) the fallback's gates.
        let response = routes()
            .with_state(store.clone())
            .layer(Extension(RpcAdmission::default()))
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        (
            status,
            headers,
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    }

    fn hex_blobs(blobs: &[&Vec<u8>]) -> serde_json::Value {
        serde_json::json!(
            blobs
                .iter()
                .map(|blob| format!("0x{}", hex::encode(blob)))
                .collect::<Vec<_>>()
        )
    }

    fn data(body: &[u8]) -> serde_json::Value {
        let json: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert!(
            json.get("version").is_none(),
            "the blobs body is unversioned"
        );
        json["data"].clone()
    }

    #[tokio::test]
    async fn blobs_come_from_the_first_half_or_from_any_half_of_the_columns() {
        let blobs = [blob(1), blob(2)];
        let mut first = store();
        let (root, _, sidecars) = fulu_block_with(&mut first, &blobs, 0);
        keep(&first, root, &sidecars, 0..64);
        let uri = format!("/eth/v1/beacon/blobs/0x{root:x}");
        let (status, _, body) = get(&first, &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(data(&body), hex_blobs(&[&blobs[0], &blobs[1]]));
        let (status, _, ssz) = get(&first, &uri, Some("application/octet-stream")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ssz.as_ref(), blobs.concat().as_slice());

        let mut second = store();
        let (root, _, sidecars) = fulu_block_with(&mut second, &blobs, 0);
        keep(&second, root, &sidecars, 64..128);
        let (status, _, body) =
            get(&second, &format!("/eth/v1/beacon/blobs/0x{root:x}"), None).await;
        assert_eq!(status, StatusCode::OK, "recovered");
        assert_eq!(data(&body), hex_blobs(&[&blobs[0], &blobs[1]]));
    }

    /// Every column's row of the block at `root` in `indices` replaced by
    /// bytes no sidecar decodes from: a read of any of them is a `500`.
    fn spoil(store: &Store, root: H256, indices: std::ops::Range<u64>) {
        for index in indices {
            store
                .put_data_column_sidecar(SLOT, &root, index, vec![0xff; 4])
                .unwrap();
        }
    }

    /// A node holding the whole first half of the columns (a supernode
    /// holds every column) rebuilds the blobs from it alone: with the second
    /// half's rows spoiled, the blobs are still served, so none of them was
    /// read. One first-half column missing makes the recovery read the rest:
    /// the same spoiled rows then fail it, and real ones recover the blobs
    /// the first half spells out.
    #[tokio::test]
    async fn a_full_first_half_is_never_read_past_and_a_gap_reads_the_rest() {
        let blobs = [blob(7), blob(8), blob(9)];
        let expected = hex_blobs(&[&blobs[0], &blobs[1], &blobs[2]]);
        let uri = |root: H256| format!("/eth/v1/beacon/blobs/0x{root:x}");

        let mut supernode = store();
        let (root, _, sidecars) = fulu_block_with(&mut supernode, &blobs, 0);
        keep(&supernode, root, &sidecars, 0..64);
        spoil(&supernode, root, 64..128);
        let (status, _, body) = get(&supernode, &uri(root), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(data(&body), expected);

        let mut gap = store();
        let (root, _, sidecars) = fulu_block_with(&mut gap, &blobs, 0);
        keep(&gap, root, &sidecars, (0..64).filter(|&index| index != 5));
        spoil(&gap, root, 64..128);
        let (status, _, _) = get(&gap, &uri(root), None).await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "the rest was read"
        );

        let mut recovered = store();
        let (root, _, sidecars) = fulu_block_with(&mut recovered, &blobs, 0);
        keep(
            &recovered,
            root,
            &sidecars,
            (0..128).filter(|&index| index != 5),
        );
        let (status, _, body) = get(&recovered, &uri(root), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(data(&body), expected);
    }

    /// A first-half row holding another column's sidecar (column 6's, stored
    /// under index 5) is not counted as column 5: the first half then holds
    /// 63 distinct columns, not 64, so the recovery reads the other half and
    /// rebuilds the blobs from every distinct column. Counted by rows, the
    /// first half looked complete, the other half was never read, and the
    /// recovery fell one column short: a `404` for blobs the node can serve.
    #[tokio::test]
    async fn a_mislabeled_first_half_row_is_left_out_and_the_other_half_read() {
        let blobs = [blob(4), blob(5)];
        let mut store = store();
        let (root, _, sidecars) = fulu_block_with(&mut store, &blobs, 0);
        keep(
            &store,
            root,
            &sidecars,
            (0..128).filter(|&index| index != 5),
        );
        store
            .put_data_column_sidecar(SLOT, &root, 5, sidecars[6].to_ssz())
            .unwrap();

        let (status, _, body) =
            get(&store, &format!("/eth/v1/beacon/blobs/0x{root:x}"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(data(&body), hex_blobs(&[&blobs[0], &blobs[1]]));
    }

    /// The sidecars route reads the block's slot and fork off its summary
    /// row: with the block's own row replaced by bytes no block decodes
    /// from, it answers exactly as before, in JSON and SSZ alike. The blobs
    /// route, which needs the block's commitments, still reads the block.
    #[tokio::test]
    async fn the_sidecars_route_reads_no_block_row() {
        use ethlambda_storage::{StorageBackend, Table, backend::InMemoryBackend};
        use ethlambda_types::beacon::fork_choice::BlockPayloadLink;
        use libssz::SszEncode as _;

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::default());
        let (mut store, _) = crate::test_utils::beacon_store_with_config_on(
            Arc::clone(&backend),
            with_signing_validators_at(ForkName::Fulu, 8),
            config(),
        );
        let (root, _, sidecars) = fulu_block_with(&mut store, &[blob(1)], 0);
        keep(&store, root, &sidecars, 0..64);
        // What the block's import records, and what `execution_optimistic`
        // reads before it would read the block.
        store.set_payload_link(root, SLOT, BlockPayloadLink::PreGloas);
        let uri = format!("/eth/v1/debug/beacon/data_column_sidecars/0x{root:x}?indices=1,3");
        let accepts = [None, Some("application/octet-stream")];
        let mut before = Vec::new();
        for accept in accepts {
            before.push(get(&store, &uri, accept).await);
        }

        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(Table::BlockHeaders, vec![(root.to_ssz(), vec![0xff; 4])])
            .unwrap();
        batch.commit().unwrap();
        assert!(
            store.get_signed_block(&root).is_err(),
            "the block row no longer decodes"
        );

        for (accept, (status, headers, body)) in accepts.into_iter().zip(before) {
            assert_eq!(status, StatusCode::OK, "{accept:?}");
            let (after_status, after_headers, after_body) = get(&store, &uri, accept).await;
            assert_eq!(after_status, StatusCode::OK, "{accept:?}");
            assert_eq!(
                after_headers["eth-consensus-version"],
                headers["eth-consensus-version"]
            );
            assert_eq!(after_body, body, "{accept:?}");
        }
        let (status, _, _) = get(&store, &format!("/eth/v1/beacon/blobs/0x{root:x}"), None).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// 63 verified columns cannot rebuild a committed blob: a `404`, however
    /// many parked columns sit beside them, and never an empty list.
    #[tokio::test]
    async fn fewer_than_half_the_verified_columns_is_a_404() {
        let blobs = [blob(3)];
        let mut store = store();
        let (root, _, sidecars) = fulu_block_with(&mut store, &blobs, 0);
        keep(&store, root, &sidecars, 0..63);
        park(&store, root, &sidecars);
        let uri = format!("/eth/v1/beacon/blobs/0x{root:x}");
        let (status, _, _) = get(&store, &uri, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        keep(&store, root, &sidecars, 100..101);
        let (status, _, body) = get(&store, &uri, None).await;
        assert_eq!(status, StatusCode::OK, "the 64th distinct column");
        assert_eq!(data(&body), hex_blobs(&[&blobs[0]]));
    }

    #[tokio::test]
    async fn a_column_that_does_not_rebuild_its_blob_is_a_500() {
        let blobs = [blob(4)];
        let mut store = store();
        let (root, _, mut sidecars) = fulu_block_with(&mut store, &blobs, 0);
        let DataColumnSidecar::Fulu(column) = &mut sidecars[5] else {
            unreachable!()
        };
        let mut cells = column.column.to_vec();
        let mut cell = cells[0].to_vec();
        cell[31] ^= 1;
        cells[0] = fulu::Cell::try_from(cell).unwrap();
        column.column = cells.try_into().unwrap();
        keep(&store, root, &sidecars, 0..64);
        let (status, _, _) = get(&store, &format!("/eth/v1/beacon/blobs/0x{root:x}"), None).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn no_blobs_or_no_matching_hash_is_an_empty_list() {
        let mut store = store();
        let (empty_root, _, _) = fulu_block_with(&mut store, &[], 1);
        let (status, _, body) = get(
            &store,
            &format!("/eth/v1/beacon/blobs/0x{empty_root:x}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(data(&body), serde_json::json!([]));
        let (_, _, ssz) = get(
            &store,
            &format!("/eth/v1/beacon/blobs/0x{empty_root:x}"),
            Some("application/octet-stream"),
        )
        .await;
        assert!(ssz.is_empty());

        // Committed blobs, none of which the filter names: empty without
        // touching a single column (none are stored).
        let (root, _, _) = fulu_block_with(&mut store, &[blob(5)], 2);
        let unrelated = format!("0x01{}", "ab".repeat(31));
        let (status, _, body) = get(
            &store,
            &format!("/eth/v1/beacon/blobs/0x{root:x}?versioned_hashes={unrelated}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(data(&body), serde_json::json!([]));
        for bad in ["0x1234", "nothex", &"ab".repeat(32)] {
            let (status, _, _) = get(
                &store,
                &format!("/eth/v1/beacon/blobs/0x{root:x}?versioned_hashes={bad}"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
    }

    /// A commitment the block repeats is served at each of its positions; a
    /// filter serves each hash once, at its commitment's first position, in
    /// the block's order whatever order the query names them in.
    #[tokio::test]
    async fn repeated_commitments_and_hashes_follow_the_blocks_first_occurrence() {
        let (b0, b1) = (blob(6), blob(7));
        let blobs = [b1.clone(), b0.clone(), b1.clone()];
        let mut store = store();
        let (root, commitments, sidecars) = fulu_block_with(&mut store, &blobs, 0);
        keep(&store, root, &sidecars, 0..64);
        let (_, _, body) = get(&store, &format!("/eth/v1/beacon/blobs/0x{root:x}"), None).await;
        assert_eq!(data(&body), hex_blobs(&[&b1, &b0, &b1]));

        let hash = |commitment: &KzgCommitment| {
            format!("0x{:x}", kzg_commitment_to_versioned_hash(commitment))
        };
        let query = format!(
            "versioned_hashes={},{}&versioned_hashes={}",
            hash(&commitments[1]),
            hash(&commitments[0]),
            hash(&commitments[1])
        );
        let (status, _, body) = get(
            &store,
            &format!("/eth/v1/beacon/blobs/0x{root:x}?{query}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(data(&body), hex_blobs(&[&b1, &b0]));
    }

    #[tokio::test]
    async fn blobs_refuse_a_block_before_deneb_and_lack_deneb_blobs() {
        let mut store = store();
        let (status, _, _) = get(&store, "/eth/v1/beacon/blobs/head", None).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "the anchor is a phase0 block"
        );
        let mut body = deneb::BeaconBlockBody::empty();
        body.blob_kzg_commitments = vec![Default::default()].try_into().unwrap();
        let block = SignedBeaconBlock::Deneb(deneb::SignedBeaconBlock {
            message: deneb::BeaconBlock {
                slot: SLOT,
                proposer_index: 0,
                parent_root: H256::repeat_byte(1),
                state_root: H256::ZERO,
                body,
            },
            signature: Default::default(),
        });
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).unwrap();
        let (status, _, _) = get(&store, &format!("/eth/v1/beacon/blobs/0x{root:x}"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, _) = get(
            &store,
            &format!("/eth/v1/beacon/blobs/0x{root:x}"),
            Some("text/html"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
    }

    /// Reads the SSZ `List[DataColumnSidecar, ...]` back into its elements.
    fn split_variable_list(bytes: &[u8]) -> Vec<&[u8]> {
        if bytes.is_empty() {
            return Vec::new();
        }
        let first = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let offsets: Vec<usize> = (0..first / 4)
            .map(|i| u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()) as usize)
            .chain(std::iter::once(bytes.len()))
            .collect();
        offsets
            .windows(2)
            .map(|pair| &bytes[pair[0]..pair[1]])
            .collect()
    }

    #[tokio::test]
    async fn data_column_sidecars_are_the_verified_ones_ascending_and_filtered() {
        let mut store = store();
        let (root, _, sidecars) = fulu_block_with(&mut store, &[blob(8)], 0);
        keep(&store, root, &sidecars, [9usize, 1, 3].into_iter());
        park(&store, root, &sidecars);
        let base = format!("/eth/v1/debug/beacon/data_column_sidecars/0x{root:x}");

        let (status, headers, body) = get(&store, &base, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get("eth-consensus-version").unwrap(), "fulu");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["version"], "fulu");
        let indices: Vec<&str> = json["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|sidecar| sidecar["index"].as_str().unwrap())
            .collect();
        assert_eq!(
            indices,
            ["1", "3", "9"],
            "only the verified ones, ascending"
        );

        let (_, headers, ssz) = get(
            &store,
            &format!("{base}?indices=9,3,100"),
            Some("application/octet-stream"),
        )
        .await;
        assert_eq!(headers.get("eth-consensus-version").unwrap(), "fulu");
        let elements = split_variable_list(&ssz);
        assert_eq!(
            elements,
            vec![
                sidecars[3].to_ssz().as_slice(),
                sidecars[9].to_ssz().as_slice()
            ]
        );

        for query in ["?indices=128", "?indices=x", "?indices=-1"] {
            let (status, _, _) = get(&store, &format!("{base}{query}"), None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        }
        let (status, _, _) = get(
            &store,
            "/eth/v1/debug/beacon/data_column_sidecars/head",
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a phase0 block has no columns"
        );
    }

    /// From gloas the commitments are the bid's and the sidecars name their
    /// block by root: both routes serve them, versioned `gloas`, and the data
    /// is optimistic until the payload's own verdict says otherwise.
    #[tokio::test]
    async fn gloas_blobs_come_from_the_bids_commitments_and_gloas_sidecars() {
        use ethlambda_types::beacon::{containers::gloas, fork_choice::PayloadStatusEnum};
        let config = config().with_fork_epoch(ForkName::Gloas, 0);
        let mut store =
            beacon_store_with_config(with_signing_validators_at(ForkName::Gloas, 8), config).0;
        let blobs = [blob(9), blob(10)];
        let commitments: Vec<KzgCommitment> = blobs
            .iter()
            .map(|blob| kzg::blob_to_kzg_commitment(blob).unwrap())
            .collect();
        let mut body = gloas::BeaconBlockBody::default();
        body.signed_execution_payload_bid
            .message
            .blob_kzg_commitments = commitments.clone().try_into().unwrap();
        let block = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot: SLOT,
                proposer_index: 0,
                parent_root: H256::repeat_byte(1),
                state_root: H256::ZERO,
                body,
            },
            signature: Default::default(),
        });
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).unwrap();
        let cells: Vec<_> = blobs
            .iter()
            .map(|blob| kzg::compute_cells(blob).unwrap())
            .collect();
        for index in 64..preset::NUMBER_OF_COLUMNS {
            let column: Vec<fulu::Cell> = cells
                .iter()
                .map(|row| fulu::Cell::try_from(row[index].to_bytes().to_vec()).unwrap())
                .collect();
            let sidecar = DataColumnSidecar::Gloas(gloas::DataColumnSidecar {
                index: index as u64,
                column: column.try_into().unwrap(),
                kzg_proofs: vec![Default::default(); blobs.len()].try_into().unwrap(),
                slot: SLOT,
                beacon_block_root: root,
            });
            store
                .put_data_column_sidecar(SLOT, &root, index as u64, sidecar.to_ssz())
                .unwrap();
        }

        let (status, _, body) =
            get(&store, &format!("/eth/v1/beacon/blobs/0x{root:x}"), None).await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["data"], hex_blobs(&[&blobs[0], &blobs[1]]));
        assert_eq!(
            json["execution_optimistic"], true,
            "no verdict on the payload yet"
        );

        let columns =
            format!("/eth/v1/debug/beacon/data_column_sidecars/0x{root:x}?indices=64,127");
        let (status, headers, body) = get(&store, &columns, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get("eth-consensus-version").unwrap(), "gloas");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["version"], "gloas");
        assert_eq!(json["data"].as_array().unwrap().len(), 2);
        assert_eq!(json["data"][0]["beacon_block_root"], format!("0x{root:x}"));

        store.insert_beacon_block_payload_status(root, SLOT, PayloadStatusEnum::Valid);
        let (_, _, body) = get(&store, &columns, None).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["execution_optimistic"], false);
    }

    const SSZ: &str = "application/octet-stream";

    /// The requests a fulu block with one blob and the first half of its
    /// columns kept is served for.
    struct ServedRequests {
        /// The sidecar requests naming no columns or many: unfiltered,
        /// filtered to nine columns and to every column, each in both
        /// encodings.
        wide: Vec<(String, Option<&'static str>)>,
        /// The blobs route, in both encodings.
        blobs: Vec<(String, Option<&'static str>)>,
        /// The sidecar requests filtered to a few columns (two of them;
        /// eight, counted once although `0` is named twice; and two the node
        /// does not hold), in both encodings.
        few_columns: Vec<(String, Option<&'static str>)>,
    }

    impl ServedRequests {
        /// Every sidecar request, filtered or not.
        fn sidecars(&self) -> Vec<(String, Option<&'static str>)> {
            self.wide.iter().chain(&self.few_columns).cloned().collect()
        }
    }

    fn served_requests(store: &mut Store) -> ServedRequests {
        let (root, _, sidecars) = fulu_block_with(store, &[blob(11)], 0);
        keep(store, root, &sidecars, 0..64);
        let columns = format!("/eth/v1/debug/beacon/data_column_sidecars/0x{root:x}");
        let list = |indices: std::ops::Range<usize>| {
            indices
                .map(|index| index.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let every_column = list(0..preset::NUMBER_OF_COLUMNS);
        let nine = list(0..9);
        let eight = list(0..8);
        let blobs = format!("/eth/v1/beacon/blobs/0x{root:x}");
        let both = |uri: String| [(uri.clone(), None), (uri, Some(SSZ))];
        ServedRequests {
            wide: [
                both(columns.clone()),
                both(format!("{columns}?indices={nine}")),
                both(format!("{columns}?indices={every_column}")),
            ]
            .into_iter()
            .flatten()
            .collect(),
            blobs: both(blobs).into_iter().collect(),
            few_columns: [
                both(format!("{columns}?indices=0,1")),
                both(format!("{columns}?indices={eight}&indices=0")),
                both(format!("{columns}?indices=100,101")),
            ]
            .into_iter()
            .flatten()
            .collect(),
        }
    }

    async fn send_with(
        store: &Store,
        admission: &RpcAdmission,
        uri: &str,
        accept: Option<&str>,
    ) -> Response {
        let mut request = Request::builder().uri(uri);
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        routes()
            .with_state(store.clone())
            .layer(Extension(admission.clone()))
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    /// Every sidecar request, filtered to a few columns or not, needs a
    /// medium-response permit and a blob request a large-response one, in
    /// either encoding: each a `503` while its own gate is full and a `200`
    /// while only the other's is, the same request a `200` once both are
    /// free.
    #[tokio::test]
    async fn every_sidecar_and_blob_request_needs_its_own_memory_admission() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let mut store = store();
        let requests = served_requests(&mut store);
        let sidecars = requests.sidecars();
        let full = || Gate::new("test", 1, 0, std::time::Duration::ZERO);
        let admission = RpcAdmission {
            medium_responses: full(),
            large_responses: full(),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let status = |uri: &str, accept: Option<&'static str>| {
            let (store, admission, uri) = (store.clone(), admission.clone(), uri.to_owned());
            async move { send_with(&store, &admission, &uri, accept).await.status() }
        };

        let medium_held = admission.medium_responses.try_enter().unwrap();
        let large_held = admission.large_responses.try_enter().unwrap();
        for (uri, accept) in sidecars.iter().chain(&requests.blobs) {
            let refused = status(uri, *accept).await;
            assert_eq!(refused, StatusCode::SERVICE_UNAVAILABLE, "{uri} {accept:?}");
        }
        assert_eq!(
            admission.blob_reconstructions.available(),
            1,
            "a blob request refused memory admission never took the recovery gate"
        );

        // Only the large gate full: the sidecars are served, the blobs not.
        drop(medium_held);
        for (uri, accept) in &sidecars {
            assert_eq!(
                status(uri, *accept).await,
                StatusCode::OK,
                "{uri} {accept:?}"
            );
        }
        for (uri, accept) in &requests.blobs {
            let refused = status(uri, *accept).await;
            assert_eq!(refused, StatusCode::SERVICE_UNAVAILABLE, "{uri} {accept:?}");
        }

        // Only the medium gate full: the blobs are served, no sidecar request,
        // however few columns it names.
        let medium_held = admission.medium_responses.try_enter().unwrap();
        drop(large_held);
        for (uri, accept) in &requests.blobs {
            assert_eq!(
                status(uri, *accept).await,
                StatusCode::OK,
                "{uri} {accept:?}"
            );
        }
        for (uri, accept) in &sidecars {
            let refused = status(uri, *accept).await;
            assert_eq!(refused, StatusCode::SERVICE_UNAVAILABLE, "{uri} {accept:?}");
        }

        drop(medium_held);
        for (uri, accept) in sidecars.iter().chain(&requests.blobs) {
            assert_eq!(
                status(uri, *accept).await,
                StatusCode::OK,
                "{uri} {accept:?}"
            );
        }
    }

    /// A few-column request reads exactly the columns it names that the node
    /// holds, by point lookups: the two held of `0,1`, all eight of the
    /// bound, none of two it does not hold.
    #[tokio::test]
    async fn a_few_column_request_lists_the_held_columns_it_names() {
        let mut store = store();
        let requests = served_requests(&mut store);
        let expected: [&[&str]; 3] = [&["0", "1"], &["0", "1", "2", "3", "4", "5", "6", "7"], &[]];
        let json_requests = requests
            .few_columns
            .iter()
            .filter(|(_, accept)| accept.is_none());
        for ((uri, _), expected) in json_requests.zip(expected) {
            let response = send_with(&store, &RpcAdmission::default(), uri, None).await;
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let indices: Vec<&str> = json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|sidecar| sidecar["index"].as_str().unwrap())
                .collect();
            assert_eq!(indices, expected, "{uri}");
        }
    }

    /// A served body keeps its memory permit (medium for every sidecar
    /// request, a few-column one included; large for blobs) until it has
    /// been read to the end, or dropped unread, and never takes the other
    /// one, while the job and recovery permits that built it are free as
    /// soon as the response exists.
    #[tokio::test]
    async fn a_served_body_holds_memory_admission_until_read_or_dropped() {
        use crate::beacon::admission::AdmissionLimits;
        let mut store = store();
        let requests = served_requests(&mut store);
        let admission = RpcAdmission::new(AdmissionLimits {
            jobs: 1,
            blob_reconstructions: 1,
            large_responses: 1,
            medium_responses: 1,
            ..AdmissionLimits::default()
        });

        let sidecars = requests.sidecars();
        let held_by = [
            (
                &sidecars,
                &admission.medium_responses,
                &admission.large_responses,
            ),
            (
                &requests.blobs,
                &admission.large_responses,
                &admission.medium_responses,
            ),
        ];
        for (served, gate, other) in held_by {
            for (uri, accept) in served {
                let read = send_with(&store, &admission, uri, *accept).await;
                assert_eq!(read.status(), StatusCode::OK, "{uri} {accept:?}");
                assert_eq!(gate.available(), 0, "{uri}");
                assert_eq!(other.available(), 1, "{uri}");
                assert_eq!(admission.jobs.available(), 1, "{uri}");
                assert_eq!(admission.blob_reconstructions.available(), 1, "{uri}");
                read.into_body().collect().await.unwrap();
                assert_eq!(gate.available(), 1, "released once read: {uri}");

                let unread = send_with(&store, &admission, uri, *accept).await;
                assert_eq!(unread.status(), StatusCode::OK, "{uri} {accept:?}");
                assert_eq!(gate.available(), 0, "{uri}");
                drop(unread);
                assert_eq!(gate.available(), 1, "released once dropped: {uri}");
            }
        }
    }

    /// A blob is written as `0x` and its lowercase hex, exactly as the hex
    /// crate spells it, at every length the chunked writer splits
    /// differently, a whole blob included.
    #[test]
    fn a_blob_is_written_as_prefixed_lowercase_hex() {
        for len in [0usize, 1, 127, 128, 129, 256, 1000, preset::BYTES_PER_BLOB] {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            assert_eq!(
                serde_json::to_string(&BlobHex(&bytes)).unwrap(),
                format!("\"0x{}\"", hex::encode(&bytes)),
                "{len} bytes"
            );
        }
    }

    /// The JSON and SSZ requests for a block's blobs, by hash and whole.
    fn blob_uris(root: H256, commitments: &[KzgCommitment]) -> Vec<String> {
        let base = format!("/eth/v1/beacon/blobs/0x{root:x}");
        let first = format!(
            "{base}?versioned_hashes=0x{:x}",
            kzg_commitment_to_versioned_hash(&commitments[0])
        );
        vec![base, first]
    }

    /// Recovered blobs are kept: asked again, with the recovery gate full,
    /// whole or by a hash, in either encoding, they are served from memory,
    /// the same bytes as the first time, while a block not kept is refused
    /// by that full gate.
    #[tokio::test]
    async fn repeated_blob_requests_are_served_from_the_cache() {
        use crate::beacon::admission::Gate;
        let blobs = [blob(12), blob(13)];
        let mut store = store();
        let (root, commitments, sidecars) = fulu_block_with(&mut store, &blobs, 0);
        keep(&store, root, &sidecars, 0..64);
        let (other, _, other_sidecars) = fulu_block_with(&mut store, &[blob(14)], 1);
        keep(&store, other, &other_sidecars, 0..64);
        let admission = RpcAdmission {
            blob_reconstructions: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::default()
        };
        let uris = blob_uris(root, &commitments);
        let mut first = Vec::new();
        for accept in [None, Some(SSZ)] {
            let response = send_with(&store, &admission, &uris[0], accept).await;
            assert_eq!(response.status(), StatusCode::OK);
            // Copied out: a body's bytes hold its memory permit for as long as
            // they live, and keeping both would fill the large-response gate.
            let body = response.into_body().collect().await.unwrap().to_bytes();
            first.push(body.to_vec());
        }
        assert_eq!(admission.blobs.bytes(), 2 * preset::BYTES_PER_BLOB);

        let _held = admission.blob_reconstructions.try_enter().unwrap();
        for (accept, expected) in [None, Some(SSZ)].into_iter().zip(&first) {
            let response = send_with(&store, &admission, &uris[0], accept).await;
            assert_eq!(response.status(), StatusCode::OK, "{accept:?}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, *expected, "{accept:?}");
        }
        let subset = send_with(&store, &admission, &uris[1], None).await;
        assert_eq!(subset.status(), StatusCode::OK, "a subset of the kept rows");
        let body = subset.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(data(&body), hex_blobs(&[&blobs[0]]));

        let refused = send_with(
            &store,
            &admission,
            &format!("/eth/v1/beacon/blobs/0x{other:x}"),
            None,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Concurrent requests for the same blobs share one recovery: with the
    /// recovery gate's one permit held and room for one request in its
    /// queue, the first queues and leads and every other follows it, taking
    /// no place in the queue, which would refuse them; once the permit is
    /// free, all are served the same body.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_blob_requests_share_one_recovery() {
        use crate::beacon::admission::Gate;
        let blobs = [blob(15)];
        let mut store = store();
        let (root, _, sidecars) = fulu_block_with(&mut store, &blobs, 0);
        keep(&store, root, &sidecars, 64..128);
        let wait = std::time::Duration::from_secs(30);
        let admission = RpcAdmission {
            blob_reconstructions: Gate::new("test", 1, 1, wait),
            large_responses: Gate::new("test", 16, 16, wait),
            ..RpcAdmission::default()
        };
        let held = admission.blob_reconstructions.try_enter().unwrap();
        let uri = format!("/eth/v1/beacon/blobs/0x{root:x}");
        let requests: Vec<_> = (0..8)
            .map(|_| {
                let (store, admission, uri) = (store.clone(), admission.clone(), uri.clone());
                tokio::spawn(async move {
                    let response = send_with(&store, &admission, &uri, None).await;
                    let status = response.status();
                    let body = response.into_body().collect().await.unwrap().to_bytes();
                    (status, body)
                })
            })
            .collect();
        for _ in 0..2000 {
            if admission.blob_reconstructions.waiting() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert_eq!(
            admission.blob_reconstructions.waiting(),
            1,
            "the leader queues"
        );
        // Room for the rest to arrive and follow while the leader waits.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(admission.blob_reconstructions.waiting(), 1, "and only it");
        drop(held);
        let mut bodies = Vec::new();
        for request in requests {
            let (status, body) = request.await.unwrap();
            assert_eq!(status, StatusCode::OK, "no request was refused");
            bodies.push(body);
        }
        assert!(bodies.iter().all(|body| body == &bodies[0]));
        assert_eq!(data(&bodies[0]), hex_blobs(&[&blobs[0]]));
        assert_eq!(admission.blob_reconstructions.available(), 1);
        assert_eq!(admission.blob_reconstructions.waiting(), 0);
    }

    /// Too few columns is a `404` that is never kept: once the missing
    /// column arrives, the next request through the same admission recovers
    /// the blob.
    #[tokio::test]
    async fn too_few_columns_is_never_kept() {
        let blobs = [blob(16)];
        let mut store = store();
        let (root, _, sidecars) = fulu_block_with(&mut store, &blobs, 0);
        keep(&store, root, &sidecars, 0..63);
        let admission = RpcAdmission::default();
        let uri = format!("/eth/v1/beacon/blobs/0x{root:x}");
        let refused = send_with(&store, &admission, &uri, None).await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND);
        assert_eq!(admission.blobs.bytes(), 0);
        let refused = send_with(&store, &admission, &uri, None).await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND, "still too few");

        keep(&store, root, &sidecars, 63..64);
        let served = send_with(&store, &admission, &uri, None).await;
        assert_eq!(served.status(), StatusCode::OK, "the 64th column arrived");
        let body = served.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(data(&body), hex_blobs(&[&blobs[0]]));
        assert_eq!(admission.blobs.bytes(), preset::BYTES_PER_BLOB);
    }

    /// A recovery takes the rows kept by the time it runs as they are, and
    /// rebuilds only the others: a kept row (a stand-in, so it shows) comes
    /// back unchanged beside the one recovered from the columns.
    #[test]
    fn a_recovery_rebuilds_only_the_rows_not_kept() {
        let blobs = [blob(17), blob(18)];
        let mut store = store();
        let (root, commitments, sidecars) = fulu_block_with(&mut store, &blobs, 0);
        keep(&store, root, &sidecars, 0..64);
        let cache = BlobCache::default();
        let stand_in: Arc<[u8]> = Arc::from(vec![0xAB; 8]);
        cache.keep(root, 0, Arc::clone(&stand_in));
        let recovered = cache
            .recover(&store, root, SLOT, &commitments, &[0, 1])
            .unwrap();
        assert!(Arc::ptr_eq(&recovered[0], &stand_in));
        assert_eq!(&recovered[1][..], &blobs[1][..]);
        let kept = cache.cached(root, &[1]).expect("the recovered row is kept");
        assert_eq!(&kept[0][..], &blobs[1][..]);
    }

    /// The cache never holds more than its byte budget: the oldest blobs go
    /// first, the newest stay.
    #[test]
    fn the_blob_cache_is_bounded_by_bytes() {
        let cache = BlobCache::default();
        let blob: Arc<[u8]> = Arc::from(vec![0u8; preset::BYTES_PER_BLOB]);
        let fits = BLOB_CACHE_MAX_BYTES / preset::BYTES_PER_BLOB;
        let root = H256::repeat_byte(9);
        for row in 0..fits + 12 {
            cache.keep(root, row, Arc::clone(&blob));
            assert!(cache.bytes() <= BLOB_CACHE_MAX_BYTES);
        }
        assert_eq!(cache.bytes(), fits * preset::BYTES_PER_BLOB);
        assert!(cache.cached(root, &[0]).is_none(), "the oldest went");
        assert!(cache.cached(root, &[11]).is_none());
        assert!(
            cache.cached(root, &[12, fits + 11]).is_some(),
            "the newest stay"
        );
    }

    /// The flags say what holds as the body is written: a payload judged while
    /// the request waited for its memory permit is reported as it is now.
    #[tokio::test]
    async fn the_flags_are_read_after_the_wait_for_memory() {
        use crate::beacon::admission::Gate;
        let mut store = store();
        let (root, _, sidecars) = fulu_block_with(&mut store, &[blob(21)], 0);
        keep(&store, root, &sidecars, 0..64);
        let admission = RpcAdmission {
            large_responses: Gate::new("test", 1, 1, std::time::Duration::from_secs(30)),
            ..RpcAdmission::default()
        };
        let held = admission.large_responses.try_enter().unwrap();
        let waiting = {
            let (store, admission) = (store.clone(), admission.clone());
            tokio::spawn(async move {
                let uri = format!("/eth/v1/beacon/blobs/0x{root:x}");
                send_with(&store, &admission, &uri, None).await
            })
        };
        while admission.large_responses.waiting() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        store.insert_beacon_optimistic_root(root, SLOT);
        drop(held);
        let response = waiting.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["execution_optimistic"], true);
    }

    #[test]
    fn a_variable_list_is_its_offsets_then_its_elements() {
        let elements: [&[u8]; 3] = [&[1, 2], &[], &[3]];
        let encoded = ssz_variable_list(elements.into_iter()).unwrap();
        assert_eq!(encoded, [12, 0, 0, 0, 14, 0, 0, 0, 14, 0, 0, 0, 1, 2, 3]);
        assert!(ssz_variable_list([].into_iter()).unwrap().is_empty());
    }
}
