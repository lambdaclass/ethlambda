//! `/eth/v1/beacon/light_client/*`: what a light client follows the chain from.
//!
//! The chain actor derives and keeps all of it as blocks are imported
//! (`ethlambda_blockchain::light_client`); these routes hand it out. The two
//! latest updates come from memory, already encoded: serving one is picking an
//! encoding and sharing its bytes. A period's best update and a checkpoint's
//! bootstrap are rows. Only the bootstrap of another block is derived here, for
//! as long as its state is held.
//!
//! None of these responses has `execution_optimistic` or `finalized`: a light
//! client takes neither on trust.

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Router,
    body::{Body, Bytes},
    extract::{FromRef, Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_state_transition::beacon::light_client::{
    LightClientBootstrap, LightClientUpdate, create_light_client_bootstrap,
};
use ethlambda_storage::{
    Store,
    light_client::{
        EncodedUpdate, FittingUpdates, LatestLightClientHandle, StoredBootstrap, StoredUpdate,
        UpdatesRange,
    },
};
use ethlambda_types::{
    beacon::{
        config::Config,
        containers::{BeaconState, SignedBeaconBlock},
        fork::ForkName,
        fork_digest::compute_fork_digest,
        light_client::push_update_chunk,
        signing::compute_epoch_at_slot,
    },
    primitives::H256,
};
use serde::Serialize;

use super::{
    ApiError, accepted_encoding, admission::RpcAdmission, coalesce::SharedCache,
    encoded_body_response, query_u64, to_json_bytes,
};
use crate::shared::{
    content::{Encoding, with_consensus_version},
    state_id::base_state,
};

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route(
            "/eth/v1/beacon/light_client/bootstrap/{block_root}",
            get(get_bootstrap),
        )
        .route("/eth/v1/beacon/light_client/updates", get(get_updates))
        .route(
            "/eth/v1/beacon/light_client/finality_update",
            get(get_finality_update),
        )
        .route(
            "/eth/v1/beacon/light_client/optimistic_update",
            get(get_optimistic_update),
        )
}

fn storage_failed<E: std::fmt::Display>(err: E) -> ApiError {
    tracing::warn!(%err, "Reading light client data for the Beacon API failed");
    ApiError::Internal("store read failed")
}

/// Light client data in the wrapper the Beacon API gives it.
#[derive(Serialize)]
struct Versioned<'a, T> {
    version: &'static str,
    data: &'a T,
}

// ---------------------------------------------------------------------------
// The latest updates
// ---------------------------------------------------------------------------

/// The latest updates, which is all the two routes below take of the store:
/// neither storage nor a state is within their reach.
struct Latest(LatestLightClientHandle);

impl FromRef<Store> for Latest {
    fn from_ref(store: &Store) -> Self {
        Self(store.latest_light_client().clone())
    }
}

/// `GET /eth/v1/beacon/light_client/finality_update`.
async fn get_finality_update(State(latest): State<Latest>, headers: HeaderMap) -> Response {
    respond_with(
        latest.0.load().finality.as_deref(),
        &headers,
        "no light client finality update is available",
    )
}

/// `GET /eth/v1/beacon/light_client/optimistic_update`.
async fn get_optimistic_update(State(latest): State<Latest>, headers: HeaderMap) -> Response {
    respond_with(
        latest.0.load().optimistic.as_deref(),
        &headers,
        "no light client optimistic update is available",
    )
}

/// `update`, in the encoding asked for: its bytes as they were published, shared
/// and not copied.
fn respond_with(
    update: Option<&EncodedUpdate>,
    headers: &HeaderMap,
    unavailable: &'static str,
) -> Response {
    let encoding = match accepted_encoding(headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let Some(update) = update else {
        return ApiError::NotFound(unavailable).into_response();
    };
    let bytes = match encoding {
        Encoding::Json => &update.json,
        Encoding::Ssz => &update.ssz,
    };
    shared_response(bytes, encoding, update.fork)
}

fn shared_response(bytes: &Bytes, encoding: Encoding, fork: ForkName) -> Response {
    let body = Body::from(bytes.clone());
    with_consensus_version(encoded_body_response(body, encoding), fork)
}

// ---------------------------------------------------------------------------
// Bootstraps
// ---------------------------------------------------------------------------

/// A bootstrap in both encodings.
pub(crate) struct EncodedBootstrap {
    fork: ForkName,
    json: Bytes,
    ssz: Bytes,
}

impl EncodedBootstrap {
    fn new(bootstrap: &LightClientBootstrap, ssz: Vec<u8>) -> Result<Self, ApiError> {
        let fork = bootstrap.fork_name();
        let json = to_json_bytes(&Versioned {
            version: fork.as_str(),
            data: bootstrap,
        })?;
        Ok(Self {
            fork,
            json: json.into(),
            ssz: ssz.into(),
        })
    }

    fn bytes(&self) -> usize {
        size_of::<Self>() + self.json.len() + self.ssz.len()
    }
}

/// The bootstraps encoded for requests, by block root. A block and its
/// immediate post-state never change, so an entry never goes stale.
pub(crate) type BootstrapCache = SharedCache<H256, Arc<EncodedBootstrap>>;

/// About a hundred bootstraps of mainnet's committee (80 KiB in both
/// encodings): light clients start from the few most recent checkpoints.
pub(crate) fn bootstrap_cache() -> BootstrapCache {
    SharedCache::new(8 * 1024 * 1024, 128)
}

const NO_BOOTSTRAP: ApiError =
    ApiError::NotFound("no light client bootstrap can be produced for this block root");

/// What a bootstrap is made from: the row finality or the collector keeps, or
/// the block, whose state is then wanted too.
enum BootstrapSource {
    Stored(StoredBootstrap),
    Block(Box<SignedBeaconBlock>),
}

fn bootstrap_source(store: &Store, root: &H256) -> Result<BootstrapSource, ApiError> {
    if let Some(stored) = store.light_client_bootstrap(root).map_err(storage_failed)? {
        return Ok(BootstrapSource::Stored(stored));
    }
    let block = store
        .get_admitted_block(root)
        .map_err(storage_failed)?
        .ok_or(NO_BOOTSTRAP)?;
    // Phase0 has no sync committee to bootstrap with.
    if block.fork_name() < ForkName::Altair {
        return Err(NO_BOOTSTRAP);
    }
    Ok(BootstrapSource::Block(Box::new(block)))
}

/// `GET /eth/v1/beacon/light_client/bootstrap/{block_root}`, JSON or SSZ,
/// tagged with the block's fork.
///
/// A `404` for a root no imported block has, a phase0 block, and a block that
/// has no bootstrap kept and no immediate post-state held any more. A block
/// that is stored but waits to be imported is as unknown as any other.
async fn get_bootstrap(
    Path(block_root): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    let admission = RpcAdmission::of(admission);
    let served = async {
        let encoding = accepted_encoding(&headers)?;
        let root = parse_block_root(&block_root)?;
        let bootstrap = bootstrap(&store, &admission, root).await?;
        let bytes = match encoding {
            Encoding::Json => &bootstrap.json,
            Encoding::Ssz => &bootstrap.ssz,
        };
        Ok::<_, ApiError>(shared_response(bytes, encoding, bootstrap.fork))
    };
    served.await.unwrap_or_else(IntoResponse::into_response)
}

fn parse_block_root(raw: &str) -> Result<H256, ApiError> {
    let mut root = [0u8; 32];
    raw.strip_prefix("0x")
        .and_then(|digits| hex::decode_to_slice(digits, &mut root).ok())
        .map(|()| H256(root))
        .ok_or(ApiError::BadRequest("invalid block root"))
}

/// The bootstrap of the block at `root`, made once for every request wanting it
/// at the same time and kept a while.
async fn bootstrap(
    store: &Store,
    admission: &RpcAdmission,
    root: H256,
) -> Result<Arc<EncodedBootstrap>, ApiError> {
    let reader = store.clone();
    let prepare = async {
        let source = admission
            .jobs
            .run_blocking(move || bootstrap_source(&reader, &root))
            .await??;
        let state = match &source {
            BootstrapSource::Stored(_) => None,
            BootstrapSource::Block(_) => Some(base_state(store, admission, root).await?),
        };
        Ok((source, state))
    };
    let compute = move |(source, state): (BootstrapSource, Option<Arc<BeaconState>>)| {
        let encoded = match (source, state) {
            (BootstrapSource::Stored(stored), _) => {
                let bootstrap = LightClientBootstrap::from_ssz(stored.fork, &stored.ssz)
                    .map_err(|err| corrupt("bootstrap", err))?;
                EncodedBootstrap::new(&bootstrap, stored.ssz)?
            }
            (BootstrapSource::Block(block), Some(state)) => {
                let bootstrap = derive_bootstrap(root, &state, &block)?;
                let ssz = bootstrap.to_ssz();
                EncodedBootstrap::new(&bootstrap, ssz)?
            }
            (BootstrapSource::Block(_), None) => return Err(NO_BOOTSTRAP),
        };
        let bytes = encoded.bytes();
        Ok((Arc::new(encoded), bytes))
    };
    admission
        .bootstraps
        .get_or_compute(
            &admission.jobs,
            derivation_wait(admission),
            root,
            prepare,
            compute,
        )
        .await
}

/// The bootstrap of `block`, whose root is `root`, from its post-state: the
/// sync committee's branch is hashed out of the state.
fn derive_bootstrap(
    root: H256,
    state: &BeaconState,
    block: &SignedBeaconBlock,
) -> Result<LightClientBootstrap, ApiError> {
    #[cfg(test)]
    super::work::hashed();
    // A checkpoint anchor's state can have been advanced past its block, which
    // is then not the state the block commits to.
    create_light_client_bootstrap(state, block).map_err(|err| {
        tracing::debug!(%root, ?err, "No light client bootstrap for this block");
        NO_BOOTSTRAP
    })
}

/// How long a request waits for another's derivation: as long as that one can
/// queue for the state it needs and then for its own job.
pub(crate) fn derivation_wait(admission: &RpcAdmission) -> Duration {
    admission.state_reconstructions.max_wait() + admission.jobs.max_wait()
}

fn corrupt(what: &str, err: impl std::fmt::Debug) -> ApiError {
    tracing::error!(what, ?err, "Stored light client data does not decode");
    ApiError::Internal("the stored light client data is corrupt")
}

// ---------------------------------------------------------------------------
// Best updates
// ---------------------------------------------------------------------------

/// The most updates one response carries (`MAX_REQUEST_LIGHT_CLIENT_UPDATES`,
/// `altair/light-client/p2p-interface.md`).
const MAX_UPDATES: u64 = 128;

/// The most bytes an encoded range takes and is still built under a `jobs`
/// permit alone.
const SMALL_RANGE_BYTES: usize = 512 * 1024;

/// The most bytes it takes and is held under the medium-response gate rather
/// than the large one. A full range of mainnet updates is about 3.5 MiB of SSZ
/// and 7.5 MiB of JSON, so the first is a medium body and the second a large
/// one.
const MEDIUM_RANGE_BYTES: usize = 4 * 1024 * 1024;

/// `GET /eth/v1/beacon/light_client/updates?start_period=&count=`: the best
/// update of each period in `[start_period, start_period + count)`, from the
/// earliest period held to the first one missing, at most [`MAX_UPDATES`].
///
/// JSON is an array of versioned updates, and SSZ a sequence of chunks, each
/// `length (u64, little-endian) | fork digest | update` with `length` counting
/// what follows it. Neither is tagged with a fork, since one range can span
/// several. Nothing in range is an empty answer, not a `404`.
async fn get_updates(
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Query(pairs): Query<Vec<(String, String)>>,
    headers: HeaderMap,
) -> Response {
    updates(store, RpcAdmission::of(admission), &pairs, &headers)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

/// A range's encoding under the gate it was read under, or how much more it
/// holds than that gate admits.
enum Encoded {
    Body(Vec<u8>),
    TooLong(UpdatesRange),
}

async fn updates(
    store: Store,
    admission: RpcAdmission,
    pairs: &[(String, String)],
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let encoding = accepted_encoding(headers)?;
    let required = |name: &str| {
        query_u64(pairs, name)?.ok_or_else(|| {
            ApiError::BadRequestDetail(format!("missing required query parameter: {name}"))
        })
    };
    let start_period = required("start_period")?;
    let count = required("count")?;
    // Bounds what is answered, never where the first one is looked for.
    let limit = count.min(MAX_UPDATES) as usize;

    // Each read sizes the range and loads it off one snapshot, and encodes it
    // only when it fits the gate it is read under: a period filled in between
    // two reads moves the range up a gate, never past the one it holds.
    let read = move |store: &Store, max_bytes: usize| -> Result<Encoded, ApiError> {
        let fits = |range| encoded_bytes(range, encoding) <= max_bytes;
        match store
            .light_client_updates_fitting(start_period, count, limit, fits)
            .map_err(storage_failed)?
        {
            FittingUpdates::Fit(updates) => {
                encode_updates(store, updates, encoding).map(Encoded::Body)
            }
            FittingUpdates::TooLong(range) => Ok(Encoded::TooLong(range)),
        }
    };
    let reader = store.clone();
    let range = match admission
        .jobs
        .run_blocking(move || read(&reader, SMALL_RANGE_BYTES))
        .await??
    {
        Encoded::Body(bytes) => return Ok(encoded_body_response(Body::from(bytes), encoding)),
        Encoded::TooLong(range) => range,
    };
    if encoded_bytes(range, encoding) <= MEDIUM_RANGE_BYTES {
        let reader = store.clone();
        let (body, fitted) = admission
            .run_medium_body_with(move || match read(&reader, MEDIUM_RANGE_BYTES)? {
                Encoded::Body(bytes) => Ok((bytes, true)),
                Encoded::TooLong(_) => Ok((Vec::new(), false)),
            })
            .await?;
        if fitted {
            return Ok(encoded_body_response(body, encoding));
        }
        // It grew past the medium gate since it was sized; the empty body
        // and its permit go before the large gate is asked.
    }
    let body = admission
        .run_large_body(move || match read(&store, usize::MAX)? {
            Encoded::Body(bytes) => Ok(bytes),
            Encoded::TooLong(_) => Err(ApiError::Internal("a light client range fits no gate")),
        })
        .await?;
    Ok(encoded_body_response(body, encoding))
}

/// About how many bytes `range` encodes to. JSON writes each byte as two hex
/// digits, and each committee key with its quotes, prefix and comma.
fn encoded_bytes(range: UpdatesRange, encoding: Encoding) -> usize {
    match encoding {
        Encoding::Ssz => range
            .ssz_bytes
            .saturating_add(range.updates.saturating_mul(CHUNK_HEADER_LEN)),
        Encoding::Json => (range.ssz_bytes.saturating_mul(9) / 4)
            .saturating_add(range.updates.saturating_mul(1024)),
    }
}

const CHUNK_HEADER_LEN: usize = 8 + 4;

fn encode_updates(
    store: &Store,
    updates: Vec<StoredUpdate>,
    encoding: Encoding,
) -> Result<Vec<u8>, ApiError> {
    match encoding {
        Encoding::Json => encode_json(updates),
        Encoding::Ssz => {
            let genesis_validators_root = store
                .beacon_genesis_validators_root()
                .map_err(storage_failed)?;
            encode_chunks(&store.config(), genesis_validators_root, &updates)
        }
    }
}

fn encode_json(updates: Vec<StoredUpdate>) -> Result<Vec<u8>, ApiError> {
    #[cfg(test)]
    super::work::serialized();
    let range = UpdatesRange {
        updates: updates.len(),
        ssz_bytes: updates.iter().map(|update| update.ssz.len()).sum(),
    };
    let mut out = Vec::with_capacity(encoded_bytes(range, Encoding::Json));
    out.push(b'[');
    for (position, stored) in updates.into_iter().enumerate() {
        if position > 0 {
            out.push(b',');
        }
        let fork = stored.provenance.fork;
        let update =
            LightClientUpdate::from_ssz(fork, &stored.ssz).map_err(|err| corrupt("update", err))?;
        let versioned = Versioned {
            version: fork.as_str(),
            data: &update,
        };
        serde_json::to_writer(&mut out, &versioned).map_err(super::encoding_failed)?;
    }
    out.push(b']');
    Ok(out)
}

/// The chunks of an SSZ response. A chunk's digest is the one of its attested
/// header's epoch: from fulu on that depends on the blob schedule at that epoch
/// and not on the fork alone, so two chunks of one fork can differ.
///
/// Each update is framed only once its bytes are known to decode as its fork's,
/// which the JSON encoding finds out by decoding them: a row that does not is a
/// `500` in either encoding, never bytes passed on as an update.
fn encode_chunks(
    config: &Config,
    genesis_validators_root: H256,
    updates: &[StoredUpdate],
) -> Result<Vec<u8>, ApiError> {
    const TOO_LONG: ApiError = ApiError::Internal("a light client update is too long to encode");
    #[cfg(test)]
    super::work::serialized();
    let total = updates
        .iter()
        .map(|update| update.ssz.len() + CHUNK_HEADER_LEN)
        .sum();
    let mut out = Vec::with_capacity(total);
    for update in updates {
        LightClientUpdate::check_ssz(update.provenance.fork, &update.ssz)
            .map_err(|err| corrupt("update", err))?;
        let epoch = compute_epoch_at_slot(update.provenance.attested_slot);
        let digest = compute_fork_digest(config, genesis_validators_root, epoch);
        push_update_chunk(&mut out, digest, &update.ssz).map_err(|_| TOO_LONG)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
