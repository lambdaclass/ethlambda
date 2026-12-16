//! `/eth/v1/node/{syncing,identity,version,health,peers,peers/{peer_id},peer_count}`.

use axum::{
    Extension, Router,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_blockchain::{SyncStatusController, metrics::SyncStatus};
use ethlambda_engine::EngineClient;
use ethlambda_network_api::{ConnectedPeer, PeerDirection, PeerTableController};
use ethlambda_storage::Store;
use ethlambda_types::beacon::{fork::ForkName, signing::compute_epoch_at_slot};
use serde::Deserialize;

use super::ApiError;

pub(crate) fn routes(version: &'static str, peer_id: String) -> Router<Store> {
    Router::new()
        .route("/eth/v1/node/syncing", get(get_syncing))
        .route("/eth/v1/node/version", get(move || get_version(version)))
        .route(
            "/eth/v2/node/version",
            get(
                move |own: Option<Extension<super::graffiti::OwnVersion>>,
                      engine: Option<Extension<Option<EngineClient>>>,
                      cache: Option<Extension<ExecutionVersionCache>>| {
                    get_version_v2(version, own, engine, cache)
                },
            ),
        )
        .route(
            "/eth/v1/node/identity",
            get(
                move |State(store): State<Store>,
                      identity: Option<Extension<crate::BeaconIdentity>>| {
                    get_identity(
                        store,
                        peer_id.clone(),
                        identity.map(|Extension(identity)| identity),
                    )
                },
            ),
        )
        .route("/eth/v1/node/peers", get(get_peers))
        .route("/eth/v1/node/peers/{peer_id}", get(get_peer))
        .route("/eth/v1/node/peer_count", get(get_peer_count))
        // Every route above answers JSON only; health, added after, has no
        // body to negotiate.
        .route_layer(axum::middleware::from_fn(super::json_only))
        .route("/eth/v1/node/health", get(get_health))
}

/// The wall-clock slot, from genesis and the configured slot duration.
///
/// Millisecond-denominated, the way `/lean/v0/node/syncing` computes the same
/// number: `slot_duration_ms` is the value a loaded network can actually
/// change, and `seconds_per_slot` would truncate a sub-second cadence to zero.
pub(crate) fn wall_slot(store: &Store) -> u64 {
    let config = store.config();
    let genesis_ms = config.genesis_time_ms();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(genesis_ms);
    now_ms.saturating_sub(genesis_ms) / config.slot_duration_ms.max(1)
}

/// Whether the fork-choice head rests on a payload the execution client has
/// not validated: the Beacon API's "optimistically tracking head".
///
/// The head, not any root in the optimistic set. An unvalidated block on a
/// branch fork choice did not pick says nothing about what this node would
/// have a validator sign, and reporting it would have a validator client stand
/// down while every answer it could get is sound.
///
/// From gloas on the head is the node fork choice picked, the block with a
/// payload status ([`Store::payload_status_of_head`]), and a FULL head reads
/// the block's own payload alone
/// ([`crate::shared::optimistic::head_node_is_optimistic`]).
///
/// A head that cannot be read vouches for nothing, so it counts as one.
fn head_is_optimistic(store: &Store) -> bool {
    let Ok(head) = store.try_beacon_head() else {
        return true;
    };
    head.is_some_and(|(slot, root)| {
        let fork = store.config().fork_at_epoch(compute_epoch_at_slot(slot));
        let payload_status = store.payload_status_of_head(root);
        crate::shared::optimistic::head_node_is_optimistic(store, root, fork, payload_status)
    })
}

/// Whether the node's execution client failed to answer its most recent call
/// (`EngineClient::is_offline`). `false` without an execution client: there
/// is none to be offline, and the follower's other answers say so already.
fn el_offline(engine: Option<&Extension<Option<EngineClient>>>) -> bool {
    engine
        .and_then(|Extension(engine)| engine.as_ref())
        .is_some_and(EngineClient::is_offline)
}

async fn get_syncing(
    State(store): State<Store>,
    Extension(sync_status): Extension<SyncStatusController>,
    engine: Option<Extension<Option<EngineClient>>>,
) -> Response {
    // `beacon_head`, not `head_slot`: the latter is lean-only and panics here.
    let head_slot = match store.try_beacon_head() {
        Ok(head) => head.map_or(0, |(slot, _root)| slot),
        Err(err) => {
            tracing::warn!(%err, "Reading the head for the Beacon API failed");
            return ApiError::Internal("store read failed").into_response();
        }
    };
    let sync_distance = wall_slot(&store).saturating_sub(head_slot);

    crate::json_response(serde_json::json!({
        "data": {
            "head_slot": head_slot.to_string(),
            "sync_distance": sync_distance.to_string(),
            "is_syncing": sync_status.get() == SyncStatus::Syncing,
            "is_optimistic": head_is_optimistic(&store),
            "el_offline": el_offline(engine.as_ref()),
        }
    }))
}

/// `GET /eth/v1/node/health`'s query.
#[derive(Debug, Deserialize)]
struct HealthQuery {
    syncing_status: Option<String>,
}

/// The status a degraded node answers with: `syncing_status` when the caller
/// names one (any status code, 100 to 599), else 206. Anything else is a
/// `400`, as the Beacon API specifies.
fn degraded_status(query: Option<&str>) -> Result<StatusCode, ApiError> {
    let Some(raw) = query else {
        return Ok(StatusCode::PARTIAL_CONTENT);
    };
    raw.parse::<u16>()
        .ok()
        .filter(|code| (100..=599).contains(code))
        .and_then(|code| StatusCode::from_u16(code).ok())
        .ok_or(ApiError::BadRequest(
            "syncing_status must be a status code from 100 to 599",
        ))
}

/// 200 when ready; 206 (or `syncing_status`) while syncing, tracking an
/// optimistic head, or with the execution client offline: the Beacon API's
/// "data served may be incorrect". 503 would mean uninitialized, and a store
/// that answers at all is initialized.
async fn get_health(
    State(store): State<Store>,
    Extension(sync_status): Extension<SyncStatusController>,
    engine: Option<Extension<Option<EngineClient>>>,
    query: Result<Query<HealthQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return ApiError::BadRequest("invalid query").into_response();
    };
    let degraded_as = match degraded_status(query.syncing_status.as_deref()) {
        Ok(status) => status,
        Err(err) => return err.into_response(),
    };
    let degraded = sync_status.get() == SyncStatus::Syncing
        || head_is_optimistic(&store)
        || el_offline(engine.as_ref());
    let status = if degraded {
        degraded_as
    } else {
        StatusCode::OK
    };
    status.into_response()
}

async fn get_version(version: &'static str) -> Response {
    crate::json_response(serde_json::json!({ "data": { "version": version } }))
}

/// How long a cached execution client version is served before it is asked
/// for again, in the background.
const EL_VERSION_REFRESH: std::time::Duration = std::time::Duration::from_secs(300);
/// How soon a fetch that got no version is retried: an execution client that
/// was not up yet at startup is named shortly after it is.
const EL_VERSION_RETRY: std::time::Duration = std::time::Duration::from_secs(10);
/// How long one background ask may take.
const EL_VERSION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The execution client's version as `/eth/v2/node/version` reports it,
/// fetched with `engine_getClientVersionV1` off the request path.
///
/// A request reads whatever was fetched last and, once the next fetch is due
/// ([`EL_VERSION_REFRESH`] after one that got a version, [`EL_VERSION_RETRY`]
/// after one that did not), starts one refresh in the background (never more
/// than one at a time); it never waits for the execution client.
/// So the first request after startup, or after the execution client stopped
/// answering, reports no execution client, and a later one does.
#[derive(Clone, Default)]
pub(crate) struct ExecutionVersionCache {
    inner: std::sync::Arc<std::sync::Mutex<VersionCacheState>>,
}

#[derive(Default)]
struct VersionCacheState {
    version: Option<ethlambda_engine::types::ClientVersionV1>,
    /// When the next background fetch is due; `None` before the first.
    next_fetch: Option<std::time::Instant>,
    refreshing: bool,
}

impl ExecutionVersionCache {
    /// The version fetched last, if the last fetch got one.
    pub(crate) fn current(&self) -> Option<ethlambda_engine::types::ClientVersionV1> {
        self.inner
            .lock()
            .expect("version cache lock poisoned")
            .version
            .clone()
    }

    /// Ask `engine` once and keep the **first** version it reports, as the
    /// Beacon API specifies for an execution client that answers with
    /// several (a multiplexer in front of more than one). An error, a timeout
    /// or an empty answer clears the version: an execution client that
    /// stopped answering is not reported as the one that last did.
    pub(crate) async fn refresh(
        &self,
        engine: &EngineClient,
        ours: &ethlambda_engine::types::ClientVersionV1,
    ) {
        let fetched = tokio::time::timeout(EL_VERSION_TIMEOUT, engine.client_version(ours)).await;
        let version = match fetched {
            Ok(Ok(versions)) => versions.into_iter().next(),
            Ok(Err(err)) => {
                tracing::debug!(%err, "The execution client did not report its version");
                None
            }
            Err(_) => {
                tracing::debug!("The execution client's version did not arrive in time");
                None
            }
        };
        let mut state = self.inner.lock().expect("version cache lock poisoned");
        let wait = if version.is_some() {
            EL_VERSION_REFRESH
        } else {
            EL_VERSION_RETRY
        };
        state.version = version;
        state.next_fetch = Some(std::time::Instant::now() + wait);
        state.refreshing = false;
    }

    /// Start a [`Self::refresh`] on its own task when the cached version is
    /// missing or stale and no refresh is under way. Returns at once.
    pub(crate) fn refresh_in_background(
        &self,
        engine: EngineClient,
        ours: std::sync::Arc<ethlambda_engine::types::ClientVersionV1>,
    ) {
        {
            let mut state = self.inner.lock().expect("version cache lock poisoned");
            let fresh = state
                .next_fetch
                .is_some_and(|due| std::time::Instant::now() < due);
            if fresh || state.refreshing {
                return;
            }
            state.refreshing = true;
        }
        // Clears `refreshing` however the task ends: a refresh that panicked
        // or was cancelled (its runtime shutting down, even before the task
        // first ran) must not leave the flag set, or no refresh would ever
        // start again. Made here and moved in, so dropping the task unrun
        // drops it too.
        let refreshing = RefreshGuard(self.clone());
        let cache = self.clone();
        tokio::spawn(async move {
            let _refreshing = refreshing;
            cache.refresh(&engine, &ours).await;
        });
    }
}

/// Clears [`VersionCacheState::refreshing`] when dropped.
struct RefreshGuard(ExecutionVersionCache);

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        let mut state = self
            .0
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.refreshing = false;
    }
}

#[derive(serde::Serialize)]
struct VersionV2 {
    beacon_node: ethlambda_engine::types::ClientVersionV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_client: Option<ethlambda_engine::types::ClientVersionV1>,
}

/// `GET /eth/v2/node/version`: this node's `ClientVersionV1` and, when it has
/// an execution client that reported one, that client's (see
/// [`ExecutionVersionCache`]). Without an execution client, or before its
/// version has been fetched, `execution_client` is omitted, as the Beacon
/// API allows.
///
/// A router built without the node's own version (the handlers' tests) names
/// this client by its code and the version string alone.
async fn get_version_v2(
    version: &'static str,
    own: Option<Extension<super::graffiti::OwnVersion>>,
    engine: Option<Extension<Option<EngineClient>>>,
    cache: Option<Extension<ExecutionVersionCache>>,
) -> Response {
    let own = own.map(|Extension(own)| own.0).unwrap_or_else(|| {
        std::sync::Arc::new(ethlambda_engine::types::ClientVersionV1 {
            code: "LA".to_owned(),
            name: "ethlambda".to_owned(),
            version: version.to_owned(),
            commit: "0x00000000".to_owned(),
        })
    });
    let engine = engine.and_then(|Extension(engine)| engine);
    let execution_client = match (engine, cache) {
        (Some(engine), Some(Extension(cache))) => {
            cache.refresh_in_background(engine, std::sync::Arc::clone(&own));
            cache.current()
        }
        _ => None,
    };
    crate::json_response(serde_json::json!({
        "data": VersionV2 {
            beacon_node: (*own).clone(),
            execution_client,
        }
    }))
}

/// `GET /eth/v1/node/identity`: the peer id, the node's ENR, and the
/// multiaddrs it listens on, which is how a peer that reads this endpoint (a
/// devnet orchestrator wiring bootnodes, say) dials it.
///
/// The ENR and the addresses are read live, from one read of the record discv5
/// serves, so they always agree. The addresses are the ones that record
/// advertises: with `--discovery.advertise-ip` that IP from the start. Without
/// it a restart's record starts from the address its last one carried, and a
/// first start's has no usable IP (the `0.0.0.0` discovery binds), so the
/// lists are empty, until discv5's IP voting re-signs the record with the
/// external address once peers agree on one; the lists then carry that.
///
/// `metadata` is the `MetaData` peers get over req/resp, read at request time.
/// Its `seq_number` versions that `MetaData` alone, so it is not the ENR's
/// `seq`: the p2p specification counts the two separately. Its
/// `custody_group_count` is `MetaData` v3's, which validator custody may have
/// raised past the ENR's `cgc` since startup. At PQ it is `MetaData` v4's,
/// which has no `syncnets`: PQ has no sync committee to be on a subnet of.
async fn get_identity(
    store: Store,
    peer_id: String,
    identity: Option<crate::BeaconIdentity>,
) -> Response {
    let identity = identity.unwrap_or_default();
    let mut metadata = match identity.metadata {
        Some(metadata) => {
            let metadata = metadata.get();
            serde_json::json!({
                "seq_number": metadata.seq_number.to_string(),
                "attnets": format!("0x{}", hex::encode(&metadata.attnets)),
                "syncnets": format!("0x{}", hex::encode(&metadata.syncnets)),
                "custody_group_count": metadata.custody_group_count.to_string(),
            })
        }
        // No p2p layer: nothing is advertised, so nothing is custodied.
        None => serde_json::json!({
            "seq_number": "0",
            "attnets": "0x0000000000000000",
            "syncnets": "0x00",
            "custody_group_count": "0",
        }),
    };
    let fork = store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(wall_slot(&store)));
    if fork >= ForkName::Pq
        && let Some(fields) = metadata.as_object_mut()
    {
        fields.remove("syncnets");
    }
    let record = identity.record.current();
    crate::json_response(serde_json::json!({
        "data": {
            "peer_id": peer_id,
            "enr": record.enr,
            "p2p_addresses": record.p2p_addresses,
            "discovery_addresses": record.discovery_addresses,
            "metadata": metadata,
        }
    }))
}

/// The `PeerConnectionState` values the Beacon API names. A node tracks only
/// connected peers, so `connected` is the one state that can match anything.
const PEER_STATES: [&str; 4] = ["disconnected", "connecting", "connected", "disconnecting"];
/// The `direction` values, spelled by the enum the table stores so the two
/// cannot drift apart.
const PEER_DIRECTIONS: [&str; 2] = [
    PeerDirection::Inbound.as_str(),
    PeerDirection::Outbound.as_str(),
];

/// The p2p layer's peer table, `None` without a p2p layer to ask.
fn peer_table(identity: Option<Extension<crate::BeaconIdentity>>) -> Option<PeerTableController> {
    identity.and_then(|Extension(identity)| identity.peers)
}

/// The connected peers, empty without a p2p layer to ask.
fn connected_peers(identity: Option<Extension<crate::BeaconIdentity>>) -> Vec<ConnectedPeer> {
    peer_table(identity)
        .map(|peers| peers.snapshot())
        .unwrap_or_default()
}

fn peer_json(peer: &ConnectedPeer) -> serde_json::Value {
    serde_json::json!({
        "peer_id": peer.peer_id,
        "enr": peer.enr,
        "last_seen_p2p_address": peer.last_seen_p2p_address,
        "state": "connected",
        "direction": peer.direction.as_str(),
    })
}

/// Every value a repeatable query parameter names, each checked against
/// `allowed`. Values may also be comma-separated, which some clients send in
/// place of repeating the parameter. Empty values (`?state=`, a trailing
/// comma) are skipped rather than refused, so `?state=` filters nothing.
fn filter_values(
    query: &[(String, String)],
    name: &str,
    allowed: &[&str],
) -> Result<Vec<String>, ApiError> {
    let mut values = Vec::new();
    for (key, raw) in query {
        if key != name {
            continue;
        }
        for value in raw.split(',').filter(|value| !value.is_empty()) {
            if !allowed.contains(&value) {
                return Err(ApiError::BadRequestDetail(format!(
                    "Invalid {name}: {value}"
                )));
            }
            values.push(value.to_string());
        }
    }
    Ok(values)
}

/// `GET /eth/v1/node/peers`: the connected peers, filtered by the optional
/// `state` and `direction` parameters (AND-combined; values within one
/// parameter are alternatives).
///
/// Only connected peers are tracked, so every peer reported is `connected` and
/// a `state` filter naming any other state matches nothing.
async fn get_peers(
    Query(query): Query<Vec<(String, String)>>,
    identity: Option<Extension<crate::BeaconIdentity>>,
) -> Response {
    let (states, directions) = match (
        filter_values(&query, "state", &PEER_STATES),
        filter_values(&query, "direction", &PEER_DIRECTIONS),
    ) {
        (Ok(states), Ok(directions)) => (states, directions),
        (Err(err), _) | (_, Err(err)) => return err.into_response(),
    };
    let state_matches = states.is_empty() || states.iter().any(|state| state == "connected");
    let data: Vec<_> = connected_peers(identity)
        .iter()
        .filter(|peer| {
            state_matches
                && (directions.is_empty()
                    || directions.iter().any(|d| d == peer.direction.as_str()))
        })
        .map(peer_json)
        .collect();
    crate::json_response(serde_json::json!({
        "data": data,
        "meta": { "count": data.len() },
    }))
}

/// Whether `peer_id` is one libp2p's `PeerId::from_str` would accept: base58
/// text of a multihash that is either sha2-256 (code `0x12`, a digest of at
/// most 64 bytes) or an inlined key (identity, code `0x00`, at most 42 bytes),
/// with exactly the digest length its header declares and nothing after it.
/// Checked by hand, since this crate has no libp2p. A well-formed id that is
/// not connected is a 404.
fn is_well_formed_peer_id(peer_id: &str) -> bool {
    /// libp2p's `MAX_INLINE_KEY_LENGTH`: the longest key an id inlines.
    const MAX_INLINE_KEY_LENGTH: usize = 42;
    /// The largest digest libp2p's multihash holds.
    const MAX_DIGEST_LENGTH: usize = 64;
    const IDENTITY: u8 = 0x00;
    const SHA2_256: u8 = 0x12;
    let Ok(bytes) = bs58::decode(peer_id).into_vec() else {
        return false;
    };
    // Both codes and every length allowed are below 0x80, so each varint is
    // a single byte; a longer one names another code or too long a digest.
    let [code, length, digest @ ..] = bytes.as_slice() else {
        return false;
    };
    let length = usize::from(*length);
    let longest = match *code {
        SHA2_256 => MAX_DIGEST_LENGTH,
        IDENTITY => MAX_INLINE_KEY_LENGTH,
        _ => return false,
    };
    length <= longest && digest.len() == length
}

/// `GET /eth/v1/node/peers/{peer_id}`: one connected peer. `400` for a
/// malformed id, `404` for one that is not connected.
async fn get_peer(
    Path(peer_id): Path<String>,
    identity: Option<Extension<crate::BeaconIdentity>>,
) -> Response {
    if !is_well_formed_peer_id(&peer_id) {
        return ApiError::BadRequestDetail(format!("Invalid peer id: {peer_id}")).into_response();
    }
    match peer_table(identity).and_then(|peers| peers.get(&peer_id)) {
        Some(peer) => crate::json_response(serde_json::json!({ "data": peer_json(&peer) })),
        None => ApiError::NotFound("peer not found").into_response(),
    }
}

/// `GET /eth/v1/node/peer_count`: peers per state, as quoted integers. Only
/// `connected` is ever non-zero.
async fn get_peer_count(identity: Option<Extension<crate::BeaconIdentity>>) -> Response {
    let connected = peer_table(identity).map_or(0, |peers| peers.len());
    crate::json_response(serde_json::json!({
        "data": {
            "disconnected": "0",
            "connecting": "0",
            "connected": connected.to_string(),
            "disconnecting": "0",
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{beacon_fixture, gloas_beacon_block};
    use axum::{body::Body, http::Request};
    use ethlambda_storage::{ForkCheckpoints, backend::InMemoryBackend};
    use ethlambda_types::{
        beacon::{
            config::Config,
            fork::ForkName,
            fork_choice::{PayloadStatus, PayloadStatusEnum},
        },
        checkpoint::Checkpoint,
        primitives::H256,
    };
    use http_body_util::BodyExt as _;
    use std::sync::Arc;
    use tower::ServiceExt as _;

    const ANCHOR_SLOT: u64 = 64;

    async fn get_from(
        store: Store,
        uri: &str,
        sync: SyncStatusController,
    ) -> axum::response::Response {
        let app = routes("ethlambda/test", "test-peer".to_string())
            .with_state(store)
            .layer(Extension(sync));
        app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn get_with(uri: &str, sync: SyncStatusController) -> axum::response::Response {
        get_from(beacon_fixture(ANCHOR_SLOT).store, uri, sync).await
    }

    async fn get(uri: &str) -> axum::response::Response {
        get_with(uri, SyncStatusController::default()).await
    }

    async fn body_json(response: axum::response::Response) -> serde_json::Value {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn syncing_quotes_its_numbers_and_reads_the_beacon_head() {
        let response = get("/eth/v1/node/syncing").await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;

        // The fixture's head is the child block, one slot above the anchor.
        assert_eq!(json["data"]["head_slot"], "65");
        assert!(json["data"]["sync_distance"].is_string());
        assert_eq!(json["data"]["is_syncing"], false);
        assert_eq!(json["data"]["is_optimistic"], false);
        assert_eq!(json["data"]["el_offline"], false);
    }

    /// `syncing_status` replaces the degraded code, and anything outside
    /// 100..=599 (or not a number) is a 400 whether or not the node is
    /// degraded.
    #[tokio::test]
    async fn health_honors_syncing_status_and_refuses_a_bad_one() {
        let syncing = || SyncStatusController::new(SyncStatus::Syncing);
        let synced = SyncStatusController::default;
        for (uri, sync, expected) in [
            (
                "/eth/v1/node/health",
                syncing(),
                StatusCode::PARTIAL_CONTENT,
            ),
            (
                "/eth/v1/node/health?syncing_status=200",
                syncing(),
                StatusCode::OK,
            ),
            (
                "/eth/v1/node/health?syncing_status=503",
                syncing(),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                "/eth/v1/node/health?syncing_status=503",
                synced(),
                StatusCode::OK,
            ),
            (
                "/eth/v1/node/health?syncing_status=99",
                synced(),
                StatusCode::BAD_REQUEST,
            ),
            (
                "/eth/v1/node/health?syncing_status=600",
                syncing(),
                StatusCode::BAD_REQUEST,
            ),
            (
                "/eth/v1/node/health?syncing_status=abc",
                synced(),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            assert_eq!(get_with(uri, sync).await.status(), expected, "{uri}");
        }
    }

    /// An execution client that did not answer its last call makes the node
    /// degraded and is reported as `el_offline`.
    #[tokio::test]
    async fn an_offline_execution_client_is_reported_and_degrades_health() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let engine =
            EngineClient::new(endpoint, ethlambda_engine::JwtSecret::new([1; 32])).unwrap();
        assert!(engine.exchange_capabilities(&[]).await.is_err());
        assert!(engine.is_offline());

        let app = routes("ethlambda/test", "test-peer".to_string())
            .with_state(beacon_fixture(ANCHOR_SLOT).store)
            .layer(Extension(SyncStatusController::default()))
            .layer(Extension(Some(engine)));
        let request = |uri: &str| Request::builder().uri(uri).body(Body::empty()).unwrap();
        let json = body_json(
            app.clone()
                .oneshot(request("/eth/v1/node/syncing"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(json["data"]["el_offline"], true);
        let health = app.oneshot(request("/eth/v1/node/health")).await.unwrap();
        assert_eq!(health.status(), StatusCode::PARTIAL_CONTENT);
    }

    #[tokio::test]
    async fn syncing_follows_the_controller() {
        let syncing = SyncStatusController::new(SyncStatus::Syncing);
        let json = body_json(get_with("/eth/v1/node/syncing", syncing).await).await;
        assert_eq!(json["data"]["is_syncing"], true);
    }

    /// `is_optimistic` and the health code follow the head alone: an
    /// unvalidated block on a branch fork choice did not pick is not
    /// "optimistically tracking head".
    #[tokio::test]
    async fn only_an_optimistic_head_makes_the_node_optimistic() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        let report = |store: &Store| {
            let store = store.clone();
            async move {
                let syncing = get_from(
                    store.clone(),
                    "/eth/v1/node/syncing",
                    SyncStatusController::default(),
                );
                let json = body_json(syncing.await).await;
                let health = get_from(store, "/eth/v1/node/health", Default::default()).await;
                (json["data"]["is_optimistic"].clone(), health.status())
            }
        };

        let side_branch = ethlambda_types::primitives::H256::repeat_byte(0x42);
        store.insert_beacon_optimistic_root(side_branch, fixture.head_slot);
        assert_eq!(report(&store).await, (false.into(), StatusCode::OK));

        store.insert_beacon_optimistic_root(fixture.head_root, fixture.head_slot);
        assert_eq!(
            report(&store).await,
            (true.into(), StatusCode::PARTIAL_CONTENT)
        );
    }

    /// `/eth/v1/node/syncing`'s `is_optimistic` and `/eth/v1/node/health`'s
    /// status for `store`, on a synced node.
    async fn optimism_report(store: &Store) -> (serde_json::Value, StatusCode) {
        let syncing = get_from(
            store.clone(),
            "/eth/v1/node/syncing",
            SyncStatusController::default(),
        );
        let json = body_json(syncing.await).await;
        let health = get_from(store.clone(), "/eth/v1/node/health", Default::default()).await;
        (json["data"]["is_optimistic"].clone(), health.status())
    }

    /// A store under a schedule where gloas is live, whose head `h` builds on
    /// its parent `p`'s FULL payload, `p`'s payload verdict `parent_verdict`
    /// and `h`'s own `SYNCING`. Returns the store, `h` and its slot.
    ///
    /// ```text
    /// anchor - p - h
    /// ```
    fn gloas_head_on(parent_verdict: PayloadStatusEnum) -> (Store, H256, u64) {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let hash = |n: u8| H256::repeat_byte(n);
        let anchor = gloas_beacon_block(0, H256::ZERO, hash(0), hash(1));
        let anchor_root = anchor.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            1_606_824_023,
            config,
            anchor_root,
            Checkpoint {
                root: anchor_root,
                slot: 0,
            },
            0,
        );
        store
            .insert_signed_block(anchor_root, anchor)
            .expect("insert anchor");
        let parent = gloas_beacon_block(1, anchor_root, hash(1), hash(2));
        let parent_root = parent.message_hash_tree_root();
        store
            .insert_signed_block(parent_root, parent)
            .expect("insert parent");
        let head = gloas_beacon_block(2, parent_root, hash(2), hash(3));
        let head_root = head.message_hash_tree_root();
        store
            .insert_signed_block(head_root, head)
            .expect("insert head");
        store.insert_beacon_block_payload_status(parent_root, 1, parent_verdict);
        store.insert_beacon_block_payload_status(head_root, 2, PayloadStatusEnum::Syncing);
        store
            .update_checkpoints(ForkCheckpoints::head_only(head_root))
            .expect("set head");
        (store, head_root, 2)
    }

    /// A gloas head is the node fork choice picked: an EMPTY one rests on the
    /// payload its block builds on, a FULL one on the block's own payload
    /// alone.
    #[tokio::test]
    async fn a_full_gloas_head_is_optimistic_while_its_own_payload_is() {
        let (mut store, head, slot) = gloas_head_on(PayloadStatusEnum::Valid);
        let synced = (false.into(), StatusCode::OK);
        let optimistic = (true.into(), StatusCode::PARTIAL_CONTENT);

        // No status recorded for the head reads as not FULL.
        assert_eq!(optimism_report(&store).await, synced);
        store.set_head_payload_status(head, PayloadStatus::Empty);
        assert_eq!(optimism_report(&store).await, synced);

        store.set_head_payload_status(head, PayloadStatus::Full);
        assert_eq!(optimism_report(&store).await, optimistic);

        store.insert_beacon_block_payload_status(head, slot, PayloadStatusEnum::Valid);
        assert_eq!(optimism_report(&store).await, synced);
    }

    /// A head whose own payload is `VALID` on a parent payload whose verdict
    /// lags behind: synced as a FULL node, whose `VALID` payload vouches for
    /// the chain through it, and optimistic as an EMPTY one, which reads the
    /// parent's.
    #[tokio::test]
    async fn a_full_gloas_head_on_a_lagging_parent_reads_its_own_valid_payload() {
        let (mut store, head, slot) = gloas_head_on(PayloadStatusEnum::Syncing);
        store.insert_beacon_block_payload_status(head, slot, PayloadStatusEnum::Valid);

        store.set_head_payload_status(head, PayloadStatus::Full);
        assert_eq!(
            optimism_report(&store).await,
            (false.into(), StatusCode::OK)
        );
        store.set_head_payload_status(head, PayloadStatus::Empty);
        assert_eq!(
            optimism_report(&store).await,
            (true.into(), StatusCode::PARTIAL_CONTENT)
        );
    }

    /// A status recorded for another root does not describe the head.
    #[tokio::test]
    async fn a_full_status_recorded_for_another_root_does_not_count() {
        let (store, _head, _slot) = gloas_head_on(PayloadStatusEnum::Valid);
        store.set_head_payload_status(H256::repeat_byte(0x42), PayloadStatus::Full);
        assert_eq!(
            optimism_report(&store).await,
            (false.into(), StatusCode::OK)
        );
    }

    #[tokio::test]
    async fn version_reports_the_client_string() {
        let json = body_json(get("/eth/v1/node/version").await).await;
        assert_eq!(json["data"]["version"], "ethlambda/test");
    }

    #[tokio::test]
    async fn health_is_200_when_caught_up_and_206_while_syncing() {
        assert_eq!(get("/eth/v1/node/health").await.status(), StatusCode::OK);

        let syncing = SyncStatusController::new(SyncStatus::Syncing);
        assert_eq!(
            get_with("/eth/v1/node/health", syncing).await.status(),
            StatusCode::PARTIAL_CONTENT
        );
    }

    #[tokio::test]
    async fn identity_without_an_identity_carries_the_peer_id_and_empty_network_fields() {
        let json = body_json(get("/eth/v1/node/identity").await).await;
        assert_eq!(json["data"]["peer_id"], "test-peer");
        assert_eq!(json["data"]["enr"], "");
        assert_eq!(json["data"]["p2p_addresses"], serde_json::json!([]));
        assert_eq!(json["data"]["metadata"]["seq_number"], "0");
        // Before PQ the node has sync subnets to name.
        assert_eq!(json["data"]["metadata"]["syncnets"], "0x00");
    }

    #[tokio::test]
    async fn identity_reports_the_enr_and_listen_addresses() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let record = ethlambda_network_api::AdvertisedRecord {
            enr: "enr:-abc".to_string(),
            p2p_addresses: vec!["/ip4/10.0.0.1/tcp/9001/p2p/test-peer".to_string()],
            discovery_addresses: vec!["/ip4/10.0.0.1/udp/9000/p2p/test-peer".to_string()],
        };
        let identity = crate::BeaconIdentity {
            record: record.into(),
            metadata: None,
            peers: None,
        };
        let app = routes("ethlambda/test", "test-peer".into())
            .with_state(fixture.store)
            .layer(Extension(identity));
        let request = Request::builder()
            .uri("/eth/v1/node/identity")
            .body(Body::empty())
            .unwrap();
        let json = body_json(app.oneshot(request).await.unwrap()).await;
        assert_eq!(json["data"]["enr"], "enr:-abc");
        assert_eq!(
            json["data"]["p2p_addresses"][0],
            "/ip4/10.0.0.1/tcp/9001/p2p/test-peer"
        );
        assert_eq!(
            json["data"]["discovery_addresses"][0],
            "/ip4/10.0.0.1/udp/9000/p2p/test-peer"
        );
    }

    /// The record is read on each request, so once IP voting moves the address
    /// the next answer carries it, in the ENR and the addresses alike.
    #[tokio::test]
    async fn identity_reads_the_record_on_each_request() {
        use ethlambda_network_api::AdvertisedRecord;
        let served = std::sync::Arc::new(std::sync::Mutex::new(AdvertisedRecord {
            enr: "enr:-unresolved".to_string(),
            ..Default::default()
        }));
        let reader = std::sync::Arc::clone(&served);
        let identity = crate::BeaconIdentity {
            record: crate::RecordSource::new(move || reader.lock().unwrap().clone()),
            ..Default::default()
        };
        let app = routes("ethlambda/test", "test-peer".into())
            .with_state(beacon_fixture(ANCHOR_SLOT).store)
            .layer(Extension(identity));
        let ask = || {
            let request = Request::builder()
                .uri("/eth/v1/node/identity")
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request)
        };

        let json = body_json(ask().await.unwrap()).await;
        assert_eq!(json["data"]["enr"], "enr:-unresolved");
        assert_eq!(json["data"]["p2p_addresses"], serde_json::json!([]));

        *served.lock().unwrap() = AdvertisedRecord {
            enr: "enr:-resolved".to_string(),
            p2p_addresses: vec!["/ip4/198.51.100.4/tcp/9001/p2p/test-peer".to_string()],
            discovery_addresses: vec!["/ip4/198.51.100.4/udp/9000/p2p/test-peer".to_string()],
        };
        let json = body_json(ask().await.unwrap()).await;
        assert_eq!(json["data"]["enr"], "enr:-resolved");
        assert_eq!(
            json["data"]["p2p_addresses"][0],
            "/ip4/198.51.100.4/tcp/9001/p2p/test-peer"
        );
        assert_eq!(
            json["data"]["discovery_addresses"][0],
            "/ip4/198.51.100.4/udp/9000/p2p/test-peer"
        );
    }

    /// A fork boundary re-signs the served record with a new `eth2` entry and
    /// leaves the address alone. The router is built once, before the
    /// boundary, so the next answer must carry the re-signed ENR, at the same
    /// addresses, read from discovery at request time rather than the one
    /// signed at startup.
    #[tokio::test]
    async fn identity_reports_the_enr_discovery_serves_now() {
        use ethlambda_network_api::AdvertisedRecord;
        let p2p_addresses = vec!["/ip4/198.51.100.4/tcp/9001/p2p/test-peer".to_string()];
        let discovery_addresses = vec!["/ip4/198.51.100.4/udp/9000/p2p/test-peer".to_string()];
        let served = std::sync::Arc::new(std::sync::Mutex::new(AdvertisedRecord {
            enr: "enr:-startup".to_string(),
            p2p_addresses: p2p_addresses.clone(),
            discovery_addresses: discovery_addresses.clone(),
        }));
        let reader = std::sync::Arc::clone(&served);
        let identity = crate::BeaconIdentity {
            record: crate::RecordSource::new(move || reader.lock().unwrap().clone()),
            ..Default::default()
        };
        let app = routes("ethlambda/test", "test-peer".into())
            .with_state(beacon_fixture(ANCHOR_SLOT).store)
            .layer(Extension(identity));
        let ask = || async {
            let request = Request::builder()
                .uri("/eth/v1/node/identity")
                .body(Body::empty())
                .unwrap();
            body_json(app.clone().oneshot(request).await.unwrap()).await
        };

        let before = ask().await;
        assert_eq!(before["data"]["enr"], "enr:-startup");

        served.lock().unwrap().enr = "enr:-after-the-boundary".to_string();
        let after = ask().await;
        assert_eq!(after["data"]["enr"], "enr:-after-the-boundary");
        assert_eq!(
            after["data"]["p2p_addresses"],
            serde_json::json!(p2p_addresses)
        );
        assert_eq!(
            after["data"]["discovery_addresses"],
            serde_json::json!(discovery_addresses)
        );
        assert_eq!(
            after["data"]["metadata"], before["data"]["metadata"],
            "the record moves alone: MetaData has its own sequence number"
        );
    }

    /// `metadata` is read from the p2p layer's handle on each request, so a
    /// change published after the router was built is what the next answer
    /// reports.
    #[tokio::test]
    async fn identity_reports_the_metadata_peers_are_told() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let metadata = ethlambda_network_api::MetaDataController::default();
        let identity = crate::BeaconIdentity {
            metadata: Some(metadata.clone()),
            ..Default::default()
        };
        let app = routes("ethlambda/test", "test-peer".into())
            .with_state(fixture.store)
            .layer(Extension(identity));

        metadata.set(ethlambda_network_api::AdvertisedMetaData {
            seq_number: 3,
            attnets: vec![0x00, 0x10, 0, 0, 0, 0, 0, 0x01],
            syncnets: vec![0x04],
            custody_group_count: 8,
        });
        let request = Request::builder()
            .uri("/eth/v1/node/identity")
            .body(Body::empty())
            .unwrap();
        let json = body_json(app.oneshot(request).await.unwrap()).await;
        assert_eq!(json["data"]["metadata"]["seq_number"], "3");
        assert_eq!(json["data"]["metadata"]["attnets"], "0x0010000000000001");
        assert_eq!(json["data"]["metadata"]["syncnets"], "0x04");
        assert_eq!(json["data"]["metadata"]["custody_group_count"], "8");
    }

    fn peer(
        id: &str,
        direction: ethlambda_network_api::PeerDirection,
        enr: Option<&str>,
    ) -> ConnectedPeer {
        ConnectedPeer {
            peer_id: id.to_string(),
            direction,
            last_seen_p2p_address: format!("/ip4/10.0.0.1/tcp/9000/p2p/{id}"),
            enr: enr.map(str::to_string),
        }
    }

    /// Two inbound peers and one outbound, the outbound one with an ENR. The
    /// ids only need to sort; the endpoints that list peers never parse them.
    async fn get_from_table(uri: &str) -> axum::response::Response {
        use ethlambda_network_api::PeerDirection::{Inbound, Outbound};
        let table = ethlambda_network_api::PeerTableController::default();
        table.insert(peer("16Uiua", Inbound, None));
        table.insert(peer("16Uiub", Outbound, Some("enr:-abc")));
        table.insert(peer("16Uiuc", Inbound, None));
        get_with_peers(table, uri).await
    }

    async fn get_with_peers(
        table: ethlambda_network_api::PeerTableController,
        uri: &str,
    ) -> axum::response::Response {
        let identity = crate::BeaconIdentity {
            peers: Some(table),
            ..Default::default()
        };
        let app = routes("ethlambda/test", "test-peer".into())
            .with_state(beacon_fixture(ANCHOR_SLOT).store)
            .layer(Extension(identity));
        app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    /// A peer id libp2p would produce: base58 of a multihash with code `code`
    /// and `digest`, its length declared in the header.
    fn multihash_id(code: u8, digest: &[u8]) -> String {
        let length = u8::try_from(digest.len()).unwrap();
        bs58::encode([&[code, length][..], digest].concat()).into_string()
    }

    /// A secp256k1 key inlined the way libp2p does it (identity multihash of
    /// the protobuf-encoded key), which is what a beacon node's id looks like.
    fn inlined_key_id(byte: u8) -> String {
        let mut key = vec![0x08, 0x02, 0x12, 0x21, 0x02];
        key.extend([byte; 32]);
        multihash_id(0x00, &key)
    }

    fn ids(json: &serde_json::Value) -> Vec<&str> {
        json["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|peer| peer["peer_id"].as_str().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn peers_lists_everyone_with_a_count_and_a_null_enr_when_unknown() {
        let json = body_json(get_from_table("/eth/v1/node/peers").await).await;
        assert_eq!(ids(&json), ["16Uiua", "16Uiub", "16Uiuc"]);
        assert_eq!(json["meta"]["count"], 3);
        assert!(json["data"][0]["enr"].is_null());
        assert_eq!(json["data"][1]["enr"], "enr:-abc");
        assert_eq!(json["data"][0]["state"], "connected");
        assert_eq!(json["data"][0]["direction"], "inbound");
        assert_eq!(
            json["data"][0]["last_seen_p2p_address"],
            "/ip4/10.0.0.1/tcp/9000/p2p/16Uiua"
        );
    }

    #[tokio::test]
    async fn peers_filter_by_direction_and_state_together() {
        let json = body_json(get_from_table("/eth/v1/node/peers?direction=outbound").await).await;
        assert_eq!(ids(&json), ["16Uiub"]);
        assert_eq!(json["meta"]["count"], 1);

        let json =
            body_json(get_from_table("/eth/v1/node/peers?state=connected&direction=inbound").await)
                .await;
        assert_eq!(ids(&json), ["16Uiua", "16Uiuc"]);

        // Repeated and comma-separated values are alternatives.
        let json = body_json(
            get_from_table("/eth/v1/node/peers?direction=inbound&direction=outbound").await,
        )
        .await;
        assert_eq!(json["meta"]["count"], 3);
        let json =
            body_json(get_from_table("/eth/v1/node/peers?direction=inbound,outbound").await).await;
        assert_eq!(json["meta"]["count"], 3);
    }

    #[tokio::test]
    async fn empty_filter_values_are_skipped_rather_than_refused() {
        // `?state=` names no state, so it filters nothing.
        let response = get_from_table("/eth/v1/node/peers?state=").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["meta"]["count"], 3);

        // A trailing comma leaves the one real value.
        let json = body_json(get_from_table("/eth/v1/node/peers?direction=inbound,").await).await;
        assert_eq!(ids(&json), ["16Uiua", "16Uiuc"]);
    }

    #[tokio::test]
    async fn a_state_other_than_connected_matches_nothing() {
        let json = body_json(get_from_table("/eth/v1/node/peers?state=disconnected").await).await;
        assert_eq!(json["data"], serde_json::json!([]));
        assert_eq!(json["meta"]["count"], 0);

        // `connected` among alternatives still matches.
        let json =
            body_json(get_from_table("/eth/v1/node/peers?state=connecting&state=connected").await)
                .await;
        assert_eq!(json["meta"]["count"], 3);
    }

    #[tokio::test]
    async fn an_unknown_filter_value_is_a_400() {
        for uri in [
            "/eth/v1/node/peers?state=sleeping",
            "/eth/v1/node/peers?direction=sideways",
            "/eth/v1/node/peers?state=connected&direction=sideways",
        ] {
            let response = get_from_table(uri).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let json = body_json(response).await;
            assert_eq!(json["code"], 400);
            assert!(json["message"].as_str().unwrap().starts_with("Invalid "));
        }
    }

    #[tokio::test]
    async fn peers_without_a_peer_table_is_empty() {
        let json = body_json(get("/eth/v1/node/peers").await).await;
        assert_eq!(json["data"], serde_json::json!([]));
        assert_eq!(json["meta"]["count"], 0);
        let json = body_json(get("/eth/v1/node/peer_count").await).await;
        assert_eq!(json["data"]["connected"], "0");
    }

    #[test]
    fn a_peer_id_is_well_formed_only_as_a_whole_libp2p_multihash() {
        // What libp2p produces: an inlined secp256k1 key, and a sha2-256 hash.
        assert!(is_well_formed_peer_id(&inlined_key_id(1)));
        assert!(is_well_formed_peer_id(&multihash_id(0x12, &[7; 32])));

        // Base58 throughout, yet not a peer id.
        let malformed = [
            // Too short for a multihash header.
            "1".to_string(),
            // Header promises 32 bytes, 31 follow.
            bs58::encode([&[0x12, 32][..], &[7; 31]].concat()).into_string(),
            // 32 bytes declared, 33 present.
            bs58::encode([&[0x12, 32][..], &[7; 33]].concat()).into_string(),
            // A code that is neither sha2-256 nor identity.
            multihash_id(0x13, &[7; 32]),
            // An inlined key longer than libp2p inlines.
            multihash_id(0x00, &[7; 43]),
        ];
        for id in &malformed {
            assert!(!is_well_formed_peer_id(id), "{id}");
        }

        // Outside the base58 alphabet (`-`, `0`).
        assert!(!is_well_formed_peer_id("not-a-peer"));
        assert!(!is_well_formed_peer_id("16Uiu0"));
        assert!(!is_well_formed_peer_id(""));
    }

    #[tokio::test]
    async fn one_peer_is_found_missed_or_rejected_as_malformed() {
        use ethlambda_network_api::PeerDirection::Outbound;
        let connected = inlined_key_id(1);
        let table = ethlambda_network_api::PeerTableController::default();
        table.insert(peer(&connected, Outbound, Some("enr:-abc")));

        let uri = format!("/eth/v1/node/peers/{connected}");
        let response = get_with_peers(table.clone(), &uri).await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["data"]["peer_id"], connected.as_str());
        assert_eq!(json["data"]["direction"], "outbound");
        assert_eq!(json["data"]["enr"], "enr:-abc");

        // Well-formed but not connected.
        let uri = format!("/eth/v1/node/peers/{}", inlined_key_id(2));
        let response = get_with_peers(table.clone(), &uri).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        // Base58, but not a peer id (an unknown multihash code): a 400, not a
        // 404.
        let uri = format!("/eth/v1/node/peers/{}", multihash_id(0x13, &[7; 32]));
        let response = get_with_peers(table.clone(), &uri).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let response = get_with_peers(table, "/eth/v1/node/peers/not-a-peer").await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn peer_count_quotes_every_state_and_counts_only_connected() {
        let json = body_json(get_from_table("/eth/v1/node/peer_count").await).await;
        assert_eq!(
            json["data"],
            serde_json::json!({
                "disconnected": "0",
                "connecting": "0",
                "connected": "3",
                "disconnecting": "0",
            })
        );
    }

    mod version_v2 {
        use super::*;
        use ethlambda_engine::types::ClientVersionV1;
        use std::sync::Arc;

        fn version(code: &str, name: &str) -> ClientVersionV1 {
            ClientVersionV1 {
                code: code.to_owned(),
                name: name.to_owned(),
                version: "v1.0.0".to_owned(),
                commit: "0x01020304".to_owned(),
            }
        }

        /// A refresh task that panics, or is cancelled, still clears the
        /// in-progress flag, so the next request can start another.
        #[tokio::test]
        async fn a_refresh_that_dies_still_clears_the_in_progress_flag() {
            let cache = ExecutionVersionCache::default();
            cache.inner.lock().unwrap().refreshing = true;
            let dying = cache.clone();
            let panicked = tokio::spawn(async move {
                let _refreshing = RefreshGuard(dying);
                panic!("the refresh died");
            })
            .await;
            assert!(panicked.is_err());
            assert!(!cache.inner.lock().unwrap().refreshing);

            // Cancelled before it ever ran, as a runtime shutting down does.
            cache.inner.lock().unwrap().refreshing = true;
            let refreshing = RefreshGuard(cache.clone());
            let task = tokio::spawn(async move {
                let _refreshing = refreshing;
                std::future::pending::<()>().await;
            });
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert!(!cache.inner.lock().unwrap().refreshing);
        }

        /// An execution client that reports two versions, as a multiplexer
        /// in front of two clients does.
        async fn two_client_engine() -> EngineClient {
            use axum::{Json, routing::post};
            let handler = |Json(request): Json<serde_json::Value>| async move {
                let result = match request["method"].as_str() {
                    Some("engine_getClientVersionV1") => serde_json::json!([
                        { "code": "RH", "name": "reth", "version": "v1.0.0", "commit": "0x1a2b5c6d" },
                        { "code": "GE", "name": "geth", "version": "v1.14.0", "commit": "0x0a0b0c0d" },
                    ]),
                    _ => serde_json::Value::Null,
                };
                Json(serde_json::json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }))
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let router = axum::Router::new().route("/", post(handler));
            tokio::spawn(async move { axum::serve(listener, router).await });
            EngineClient::new(
                format!("http://{address}"),
                ethlambda_engine::JwtSecret::new([0x0f; 32]),
            )
            .unwrap()
        }

        async fn get(
            engine: Option<EngineClient>,
            cache: Option<ExecutionVersionCache>,
        ) -> serde_json::Value {
            let own = crate::beacon::graffiti::OwnVersion(Arc::new(version("LA", "ethlambda")));
            let mut app = routes("ethlambda/test", "test-peer".to_string())
                .with_state(beacon_fixture(ANCHOR_SLOT).store)
                .layer(Extension(engine))
                .layer(Extension(own));
            if let Some(cache) = cache {
                app = app.layer(Extension(cache));
            }
            let response = app
                .oneshot(
                    Request::builder()
                        .uri("/eth/v2/node/version")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&body).unwrap()
        }

        #[tokio::test]
        async fn without_an_execution_client_only_this_node_is_named() {
            let json = get(None, Some(ExecutionVersionCache::default())).await;
            assert_eq!(json["data"]["beacon_node"]["code"], "LA");
            assert_eq!(json["data"]["beacon_node"]["name"], "ethlambda");
            assert!(json["data"].get("execution_client").is_none());
        }

        /// The first entry an execution client reports is the one named, and
        /// a request never waits for it: the first read starts a background
        /// fetch and answers without it, a later read has it.
        #[tokio::test]
        async fn the_first_execution_client_is_named_once_fetched() {
            let engine = two_client_engine().await;
            let cache = ExecutionVersionCache::default();
            let first = get(Some(engine.clone()), Some(cache.clone())).await;
            assert!(first["data"]["beacon_node"].is_object());
            let mut named = None;
            for _ in 0..200 {
                if let Some(version) = cache.current() {
                    named = Some(version);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(named.expect("the background fetch landed").code, "RH");
            let later = get(Some(engine.clone()), Some(cache.clone())).await;
            assert_eq!(later["data"]["execution_client"]["code"], "RH");
            assert_eq!(later["data"]["execution_client"]["name"], "reth");

            // Asked directly, the same first entry.
            let direct = ExecutionVersionCache::default();
            direct.refresh(&engine, &version("LA", "ethlambda")).await;
            assert_eq!(direct.current().unwrap().code, "RH");
        }

        /// An execution client that does not answer is not named, and the
        /// request does not wait on it.
        #[tokio::test]
        async fn an_unreachable_execution_client_is_omitted() {
            let engine = crate::test_utils::idle_engine();
            let cache = ExecutionVersionCache::default();
            let started = std::time::Instant::now();
            let json = get(engine.clone(), Some(cache.clone())).await;
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            assert!(json["data"].get("execution_client").is_none());
            cache
                .refresh(engine.as_ref().unwrap(), &version("LA", "ethlambda"))
                .await;
            assert!(cache.current().is_none());
        }
    }
}
