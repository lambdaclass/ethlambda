//! A block's data, from fulu on carried as data column sidecars:
//!
//! | Route | Answer |
//! |---|---|
//! | `GET /eth/v1/debug/beacon/data_column_sidecars/{block_id}` | the verified sidecars this node holds, by `indices` |
//! | `GET /eth/v1/beacon/blobs/{block_id}` | the block's blobs, by `versioned_hashes`, rebuilt from those sidecars |
//!
//! Both read only `Table::DataColumns`, the sidecars that passed every check
//! (`Store::data_column_rows_for_strict`); a parked, unverified sidecar is
//! never served, and never counted towards a blob.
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

use std::collections::{BTreeSet, HashSet};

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
    },
    primitives::H256,
};
use serde::Serialize;

use crate::{
    beacon::{
        ApiError, Envelope, Flagged, accepted_encoding,
        admission::{RpcAdmission, permit_body, run_blocking_carrying},
        blocks::{is_finalized, load},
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
fn held_rows(
    store: &Store,
    slot: u64,
    root: &H256,
    indices: Option<&BTreeSet<u64>>,
) -> Result<Vec<Vec<u8>>, ApiError> {
    Ok(store
        .data_column_rows_for_strict(slot, root)
        .map_err(storage_failed)?
        .into_iter()
        .filter(|(index, _)| indices.is_none_or(|wanted| wanted.contains(index)))
        .map(|(_, encoded)| encoded)
        .collect())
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
/// request, filtered or not, needs a large-response permit, held until the
/// body has been sent: a `503` when that gate is full.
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
    let store = store.clone();
    let block_id = block_id.to_owned();
    // The block is read (a decode of up to megabytes), the rows read and the
    // answer encoded on the blocking pool under the API's job gate, released
    // once the bytes exist. Every column of a block with many blobs runs to
    // tens of megabytes, and a filter can name every column, so every request
    // goes through the large-response gate, whose permit the body holds until
    // it has been sent.
    let (body, fork) = RpcAdmission::of(admission)
        .run_large_body_with(move || {
            let (root, block) = load(&store, &block_id)?;
            let fork = block.fork_name();
            if fork < ForkName::Fulu || fork == ForkName::Lean {
                return Err(ApiError::BadRequest(
                    "blocks before Fulu have no data columns",
                ));
            }
            let slot = block.slot();
            drop(block);
            let bytes = match encoding {
                // The rows are the sidecars' own SSZ encodings, verified when
                // they were stored: served as they are, never decoded.
                Encoding::Ssz => {
                    let rows = held_rows(&store, slot, &root, indices.as_ref())?;
                    ssz_variable_list(rows.iter().map(Vec::as_slice))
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
        })
        .await?;
    Ok(with_consensus_version(
        encoded_body_response(body, encoding),
        fork,
    ))
}

/// The SSZ encoding of a list of variable-size elements given their own
/// encodings: one four-byte little-endian offset per element, then the
/// elements in order.
fn ssz_variable_list<'a>(elements: impl Iterator<Item = &'a [u8]> + Clone) -> Vec<u8> {
    let count = elements.clone().count();
    let total: usize = elements.clone().map(<[u8]>::len).sum();
    let mut bytes = Vec::with_capacity(4 * count + total);
    let mut offset = 4 * count;
    for element in elements.clone() {
        bytes.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += element.len();
    }
    for element in elements {
        bytes.extend_from_slice(element);
    }
    bytes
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
/// fulu, on the builder's bid from gloas. `None` before deneb.
fn commitments_of(block: &SignedBeaconBlock) -> Option<Vec<KzgCommitment>> {
    Some(match block {
        SignedBeaconBlock::Deneb(block) => block.message.body.blob_kzg_commitments.to_vec(),
        SignedBeaconBlock::Electra(block) | SignedBeaconBlock::Fulu(block) => {
            block.message.body.blob_kzg_commitments.to_vec()
        }
        SignedBeaconBlock::Gloas(block) => block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments
            .to_vec(),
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

/// A blob as the Beacon API's JSON carries it: one `0x` hex string.
struct BlobHex<'a>(&'a [u8]);

impl Serialize for BlobHex<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = String::with_capacity(2 + 2 * self.0.len());
        text.push_str("0x");
        text.push_str(&hex::encode(self.0));
        serializer.serialize_str(&text)
    }
}

/// `GET /eth/v1/beacon/blobs/{block_id}?versioned_hashes=`: the block's blobs,
/// JSON (unversioned, as specified) or SSZ `List[Blob,
/// MAX_BLOB_COMMITMENTS_PER_BLOCK]`.
///
/// A block before deneb is a `400`. A block committing to no blobs, or to
/// none of the hashes asked for, is an empty list. Otherwise the blobs are
/// rebuilt from the verified columns held for the block, under the API's
/// one-at-a-time blob gate and a large-response permit taken before it (a
/// `503` when either is full), which the body holds until it has been sent:
/// fewer than `NUMBER_OF_COLUMNS / 2` distinct columns (or a deneb or electra
/// block, whose blobs are not retained) is a `404`; a column that recovers to
/// a blob other than its commitment is a `500`.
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
    // The block (a decode of up to megabytes) and its flags are read on the
    // blocking pool under the job gate; the recovery below has a gate of its
    // own.
    let reader = store.clone();
    let block_id = block_id.to_owned();
    let (root, fork, slot, commitments, execution_optimistic, finalized) = admission
        .jobs
        .run_blocking(move || {
            let (root, block) = load(&reader, &block_id)?;
            let fork = block.fork_name();
            let commitments = commitments_of(&block)
                .ok_or(ApiError::BadRequest("blocks before Deneb have no blobs"))?;
            let slot = block.slot();
            let execution_optimistic = data_is_optimistic(&reader, root, fork);
            let finalized = is_finalized(&reader, root, slot)?;
            Ok::<_, ApiError>((
                root,
                fork,
                slot,
                commitments,
                execution_optimistic,
                finalized,
            ))
        })
        .await??;
    let encode = move |blobs: &[Vec<u8>]| match encoding {
        Encoding::Ssz => Ok(blobs.concat()),
        Encoding::Json => to_json_bytes(&Flagged {
            execution_optimistic,
            finalized,
            data: blobs.iter().map(|blob| BlobHex(blob)).collect::<Vec<_>>(),
        }),
    };

    let rows = rows_to_serve(&commitments, wanted.as_ref());
    if rows.is_empty() {
        return Ok(encoded_response(encode(&[])?, encoding));
    }
    if fork < ForkName::Fulu {
        return Err(ApiError::NotFound(
            "blobs of blocks before Fulu are not retained",
        ));
    }
    // The blobs are 128 KiB each, twice that as JSON hex, and stay in memory
    // until the client has read them: a large-response permit is taken
    // before the recovery and moves into the body. The recovery permit is
    // released once the blobs are encoded, so a slow reader never holds back
    // another caller's recovery. Both travel with the blocking task, so a
    // caller that hangs up mid-recovery releases neither while it runs.
    let held = admission.large_responses.enter().await?;
    let recovery = admission.blob_reconstructions.enter().await?;
    let store = store.clone();
    let (bytes, held) = run_blocking_carrying("blob_reconstructions", recovery, held, move || {
        let sidecars = held_sidecars(&store, slot, &root, None)?;
        let blobs = recover_blobs(&sidecars, &commitments, &rows).map_err(|err| match err {
            BlobRecoveryError::InsufficientColumns { .. } => {
                ApiError::NotFound("this node holds fewer than half the block's data columns")
            }
            BlobRecoveryError::MalformedColumn { .. }
            | BlobRecoveryError::UnknownRow { .. }
            | BlobRecoveryError::Corrupt { .. } => {
                tracing::error!(%root, ?err, "A stored data column did not rebuild its blob");
                ApiError::Internal("the stored data columns do not rebuild the blobs")
            }
        })?;
        encode(&blobs)
    })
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
            .blob_kzg_commitments = commitments.clone().into();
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
                column: column.into(),
                kzg_proofs: vec![Default::default(); blobs.len()].into(),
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

    /// A fulu block with one blob and the first half of its columns kept, the
    /// sidecars route and the blobs route for it, each in both encodings, and
    /// the sidecars route filtered to two columns and to every column.
    fn served_requests(store: &mut Store) -> Vec<(String, Option<&'static str>)> {
        let (root, _, sidecars) = fulu_block_with(store, &[blob(11)], 0);
        keep(store, root, &sidecars, 0..64);
        let columns = format!("/eth/v1/debug/beacon/data_column_sidecars/0x{root:x}");
        let every_column = (0..preset::NUMBER_OF_COLUMNS)
            .map(|index| index.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let blobs = format!("/eth/v1/beacon/blobs/0x{root:x}");
        vec![
            (columns.clone(), None),
            (columns.clone(), Some(SSZ)),
            (format!("{columns}?indices=0,1"), None),
            (format!("{columns}?indices={every_column}"), Some(SSZ)),
            (blobs.clone(), None),
            (blobs, Some(SSZ)),
        ]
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

    /// Both routes, in either encoding and whatever columns a filter names,
    /// need a large-response permit: a `503` while that gate is full, the
    /// same request a `200` once it is free.
    #[tokio::test]
    async fn every_sidecar_and_blob_request_needs_memory_admission() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let mut store = store();
        let requests = served_requests(&mut store);
        let admission = RpcAdmission {
            large_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits::default())
        };

        let held = admission.large_responses.try_enter().unwrap();
        for (uri, accept) in &requests {
            let response = send_with(&store, &admission, uri, *accept).await;
            assert_eq!(
                response.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{uri} {accept:?}"
            );
        }
        assert_eq!(
            admission.blob_reconstructions.available(),
            1,
            "a blob request refused memory admission never took the recovery gate"
        );

        drop(held);
        for (uri, accept) in &requests {
            let response = send_with(&store, &admission, uri, *accept).await;
            assert_eq!(response.status(), StatusCode::OK, "{uri} {accept:?}");
        }
    }

    /// A served body keeps its large-response permit until it has been read
    /// to the end, or dropped unread, while the job and recovery permits that
    /// built it are free as soon as the response exists.
    #[tokio::test]
    async fn a_served_body_holds_memory_admission_until_read_or_dropped() {
        use crate::beacon::admission::AdmissionLimits;
        let mut store = store();
        let requests = served_requests(&mut store);
        let admission = RpcAdmission::new(AdmissionLimits {
            jobs: 1,
            blob_reconstructions: 1,
            large_responses: 1,
            ..AdmissionLimits::default()
        });

        for (uri, accept) in &requests {
            let read = send_with(&store, &admission, uri, *accept).await;
            assert_eq!(read.status(), StatusCode::OK, "{uri} {accept:?}");
            assert_eq!(admission.large_responses.available(), 0, "{uri}");
            assert_eq!(admission.jobs.available(), 1, "{uri}");
            assert_eq!(admission.blob_reconstructions.available(), 1, "{uri}");
            read.into_body().collect().await.unwrap();
            assert_eq!(
                admission.large_responses.available(),
                1,
                "released once read: {uri}"
            );

            let unread = send_with(&store, &admission, uri, *accept).await;
            assert_eq!(unread.status(), StatusCode::OK, "{uri} {accept:?}");
            assert_eq!(admission.large_responses.available(), 0, "{uri}");
            drop(unread);
            assert_eq!(
                admission.large_responses.available(),
                1,
                "released once dropped: {uri}"
            );
        }
    }
}
