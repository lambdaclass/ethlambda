use std::future::IntoFuture as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::{Extension, Router};
use ethlambda_blockchain::{EventBus, SyncStatusController};
use ethlambda_network_api::{AdvertisedRecord, RpcToP2PRef};
use ethlambda_state_transition::beacon::{
    builder_market::SharedBuilderMarket, payload_attestation_pool::SharedPayloadAttestationPool,
    sync_committee_pool::SharedSyncCommitteePool,
};
use ethlambda_storage::Store;
use ethlambda_types::aggregator::AggregatorController;
use tokio_util::sync::CancellationToken;

pub(crate) const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
pub(crate) const SSZ_CONTENT_TYPE: &str = "application/octet-stream";

mod admin;
mod base;
mod beacon;
mod blocks;
mod events;
mod fork_choice;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod genesis;
mod heap_profiling;
pub mod metrics;
mod node;
mod shared;
mod spec;
pub mod test_driver;

pub use beacon::builder_client::{BuilderClient, BuilderError, VersionedBid};
pub use beacon::builder_flow::breaker::FallbackThresholds;
pub use beacon::gloas_builder::DEFAULT_BID_TIMEOUT;

pub(crate) use base::json_response;

#[derive(Debug, Clone)]
pub struct RpcConfig {
    /// The API server's bind address.
    pub http_address: IpAddr,
    pub api_port: u16,
    /// The metrics server's bind address, its own so that a scraper on another
    /// host does not need the API, which trusts its callers, off loopback too.
    pub metrics_address: IpAddr,
    pub metrics_port: u16,
    /// Full client version string, as printed by `ethlambda --version`.
    ///
    /// Served verbatim by `GET /lean/v0/node/identity`. It carries git and
    /// rustc build metadata that only the binary crate can produce (via its
    /// `build.rs`), so the binary supplies it here rather than the `net/rpc`
    /// crate building it itself.
    pub version: &'static str,
    /// Serve heap dumps at `/debug/jemalloc/heap` on the metrics port. The port
    /// takes no authentication, and a dump is the process's memory map and its
    /// sampled allocations, so the operator has to ask for it.
    pub heap_profiling: bool,
}

/// Start the RPC server in Hive test-driver mode.
///
/// Exposes only the `/lean/v0/test_driver/...` endpoints plus a `/lean/v0/health`
/// stub. The driver swaps its own `Store` on every `fork_choice/init`, so we
/// don't share state with the regular consensus path (which isn't running in
/// driver mode anyway — see `bin/ethlambda/src/main.rs`).
///
/// Served through `serve` like the node's own servers, so a simulator
/// connection that stops reading holds shutdown for at most
/// `HTTP_DRAIN_TIMEOUT`.
pub async fn start_test_driver_rpc_server(
    config: RpcConfig,
    driver: test_driver::DriverState,
    shutdown: CancellationToken,
) -> Result<(), std::io::Error> {
    let app = test_driver::build_router(driver);
    let address = SocketAddr::new(config.http_address, config.api_port);
    serve(address, app, shutdown).await
}

pub async fn start_rpc_server(
    config: RpcConfig,
    store: Store,
    aggregator: AggregatorController,
    sync_status: SyncStatusController,
    peer_id: String,
    events: EventBus,
    shutdown: CancellationToken,
) -> Result<(), std::io::Error> {
    let api_router = build_api_router(store, config.version, peer_id)
        .layer(Extension(aggregator))
        .layer(Extension(sync_status))
        .layer(Extension(events));
    start_http_servers(config, Some(api_router), shutdown).await
}

/// Bind and serve this process's HTTP surface, and return when it stops.
///
/// The metrics and debug routers are always served: they need no state, and a
/// process that records Prometheus series without serving them leaves the
/// question of whether it is healthy unanswerable. `api_router` is what the
/// caller has to supply, and is what differs between the two chains:
/// [`start_rpc_server`] passes the lean API and [`start_beacon_rpc_server`]
/// the Beacon API, each built from its own chain's store.
///
/// `Some(router)` serves it alongside them: merged onto one listener when
/// both have one address and port, otherwise on two independent servers, so
/// pointing both port flags at one port is supported rather than a
/// misconfiguration. `None` serves only metrics and debug, on `metrics_port`;
/// `api_port` is then unused. No caller in the binary passes `None`, since
/// both chains now have an API of their own; `tests/http_servers.rs` pins that
/// shape, for a process with no chain store to answer from.
///
/// Returns at most `HTTP_DRAIN_TIMEOUT` after `shutdown` is cancelled, even
/// with responses still in flight. Those are not ended: they keep running on
/// the caller's runtime, holding the routers and whatever state the routers
/// captured (a `Store`), until they finish or that runtime shuts down; see
/// `serve`. `ethlambda` drops its runtime once shutdown completes, so there
/// they end with the process.
pub async fn start_http_servers(
    config: RpcConfig,
    api_router: Option<Router>,
    shutdown: CancellationToken,
) -> Result<(), std::io::Error> {
    let mut metrics_app = metrics::start_prometheus_metrics_api();
    if config.heap_profiling {
        metrics_app = metrics_app.merge(build_debug_router());
    }

    let servers = listeners(&config, api_router, metrics_app)
        .into_iter()
        .map(|(address, app)| serve(address, app, shutdown.clone()));
    futures_util::future::try_join_all(servers).await?;
    Ok(())
}

/// What [`start_http_servers`] serves, and where: each listener's address and
/// its router.
fn listeners(
    config: &RpcConfig,
    api_router: Option<Router>,
    metrics_app: Router,
) -> Vec<(SocketAddr, Router)> {
    let api = SocketAddr::new(config.http_address, config.api_port);
    let metrics = SocketAddr::new(config.metrics_address, config.metrics_port);
    match api_router {
        None => vec![(metrics, metrics_app)],
        Some(api_router) if api == metrics => vec![(api, api_router.merge(metrics_app))],
        Some(api_router) => vec![(api, api_router), (metrics, metrics_app)],
    }
}

/// How long [`serve`] waits, once shutdown starts, for responses still in
/// flight before it stops waiting on them.
///
/// axum's graceful shutdown waits with no limit, and a response can stall for
/// as long as its client stops reading: a validator client paused mid-stream,
/// or a slow download of a whole state.
///
/// The deadline runs from cancellation whatever a response is doing, so it
/// cuts healthy ones too: a peer still reading a whole state from
/// `/eth/v2/debug/beacon/states/{state_id}` is reset once it passes. Five
/// seconds is sized against `docker stop`, which sends SIGKILL 10 s after its
/// first signal unless told otherwise. The node cancels this token as it stops
/// the actors, so the drain overlaps their stop rather than adding to it, but
/// those 10 s still have to cover the actors and the final state flush, which
/// a SIGKILL cuts short. Raising this eats into that room.
const HTTP_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Bind one listener and serve `app` on it until `shutdown` is cancelled.
///
/// Graceful shutdown waits for every in-flight response, so `app` gets the
/// token as a [`events::ShutdownSignal`] too: the event streams, which never
/// finish on their own, end on it. The signal holds a child of the token, not
/// a clone: a child is cancelled with its parent but cannot cancel it, so a
/// handler can wait for shutdown and never trigger the node's.
///
/// The wait is bounded by [`HTTP_DRAIN_TIMEOUT`]. Past it, this returns
/// without the stalled responses. The listener is closed by then, but their
/// connections are not: axum spawns each connection as a task of its own, and
/// dropping the serve future does not end those. A stalled one keeps its clone
/// of `app`, and any state `app` captured, until it finishes or the runtime it
/// was spawned on shuts down.
async fn serve(
    address: SocketAddr,
    app: Router,
    shutdown: CancellationToken,
) -> Result<(), std::io::Error> {
    let listener = tokio::net::TcpListener::bind(address).await?;
    serve_listener(listener, app, shutdown).await
}

/// [`serve`] on a listener already bound, which is what lets a test serve on
/// a port the system picked.
///
/// Every accepted connection gets `TCP_NODELAY`: an API answer is usually one
/// small write, and Nagle's algorithm would hold it back waiting for the
/// client's delayed ACK, adding up to tens of milliseconds to a read that
/// took a fraction of one. Through axum's [`ListenerExt::tap_io`], so accept
/// errors keep axum's own handling (retried, with a pause on resource
/// exhaustion such as running out of file descriptors).
///
/// Each connection speaks HTTP/1.1, or HTTP/2 over cleartext when the client
/// opens with HTTP/2's preface (prior knowledge, `h2c`): a validator client
/// can then multiplex its duty requests over one connection.
///
/// [`ListenerExt::tap_io`]: axum::serve::ListenerExt::tap_io
async fn serve_listener(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: CancellationToken,
) -> Result<(), std::io::Error> {
    use axum::serve::ListenerExt as _;

    let addr = listener.local_addr()?;
    tracing::info!(%addr, "HTTP server listening");
    let listener = listener.tap_io(|stream| {
        let _ = stream
            .set_nodelay(true)
            .inspect_err(|err| tracing::debug!(%err, "Setting TCP_NODELAY failed"));
    });
    let app = app.layer(Extension(events::ShutdownSignal::of(&shutdown)));
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown.clone().cancelled_owned())
        .into_future();
    let drain_deadline = async move {
        shutdown.cancelled().await;
        tokio::time::sleep(HTTP_DRAIN_TIMEOUT).await;
    };
    tokio::select! {
        // The server first: when it finishes in the same wake the deadline
        // fires, its own result stands, an error included, rather than an
        // `Ok(())` and a warning about responses no longer in flight.
        biased;
        served = server => served,
        () = drain_deadline => {
            tracing::warn!(
                %addr,
                "HTTP responses still in flight after the shutdown drain timeout; no longer waiting on them"
            );
            Ok(())
        }
    }
}

/// Build the API router with the given store, client version, and peer ID.
///
/// `version` (`RpcConfig::version`) and `peer_id` (the node's libp2p peer ID)
/// are captured by the `/lean/v0/node/identity` route so it can report them.
/// The aggregator controller is threaded in separately via `Extension` by the
/// caller (see `start_rpc_server`) so existing store-backed handlers don't need
/// to know about it and admin handlers extract it independently.
fn build_api_router(store: Store, version: &'static str, peer_id: String) -> Router {
    Router::new()
        .merge(base::routes())
        .merge(blocks::routes())
        .merge(events::routes())
        .merge(fork_choice::routes())
        .merge(admin::routes())
        .merge(node::routes(version, peer_id))
        .merge(genesis::routes())
        .merge(spec::routes())
        .with_state(store)
}

/// Build the Beacon API router.
///
/// The mirror of [`build_api_router`], and deliberately not a superset of it:
/// the `/lean/v0` handlers read lean state variants and metadata keys a beacon
/// directory does not carry, so serving both off one store would answer lean
/// questions with beacon data, or panic trying.
///
/// The metrics and debug routers are **not** merged here, for the same reason
/// [`build_api_router`] does not merge them: [`start_http_servers`] serves
/// them itself, and merging a path twice makes axum panic at startup.
///
/// The router carries its own [`beacon::admission::RpcAdmission`], so every
/// request it serves shares one set of bounds on the API's heavy work, its
/// own [`beacon::submissions::SubmissionLedger`], so gossip's dedup rules hold
/// across the submissions it takes, and its own
/// [`beacon::proposer_preferences::PreferencesInFlight`], so requests
/// submitting proposer preferences under one key take turns.
pub fn build_beacon_api_router(store: Store, version: &'static str, peer_id: String) -> Router {
    Router::new()
        .merge(beacon::routes(version, peer_id))
        .with_state(store)
        .layer(Extension(beacon::admission::RpcAdmission::default()))
        .layer(Extension(beacon::submissions::SubmissionLedger::default()))
        .layer(Extension(
            beacon::proposer_preferences::PreferencesInFlight::default(),
        ))
}

/// Index the blocks a directory held before the Beacon API's indexes existed
/// (`ethlambda_storage::beacon_api_index`), a bounded batch at a time on the
/// blocking pool, until every row has been visited or `shutdown` fires.
///
/// A directory already indexed costs one metadata read. A failing batch is
/// logged and retried later rather than ending the task: the indexes are the
/// API's, and a storage hiccup must not leave them half-built for the
/// process's whole life.
fn spawn_index_backfill(store: Store, shutdown: CancellationToken) {
    use ethlambda_storage::beacon_api_index::{BACKFILL_BATCH, BackfillProgress};
    tokio::spawn(async move {
        loop {
            let batch = store.clone();
            let progress = tokio::task::spawn_blocking(move || {
                batch.backfill_beacon_api_index(BACKFILL_BATCH)
            })
            .await;
            let pause = match progress {
                Ok(Ok(BackfillProgress::Complete)) => {
                    tracing::debug!("Beacon API index is complete");
                    return;
                }
                Ok(Ok(BackfillProgress::Partial(_))) => std::time::Duration::from_millis(50),
                Ok(Err(err)) => {
                    tracing::warn!(%err, "Beacon API index backfill failed; retrying");
                    std::time::Duration::from_secs(5)
                }
                Err(err) => {
                    tracing::error!(%err, "Beacon API index backfill task failed");
                    return;
                }
            };
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(pause) => {}
            }
        }
    });
}

/// How long the light client backfill waits, once it has nothing left to do,
/// before looking again.
const LIGHT_CLIENT_BACKFILL_IDLE: std::time::Duration = std::time::Duration::from_secs(12);

/// Fill in the light client data of the blocks imported before this node
/// collected any, in the background and in bounded batches
/// (`ethlambda_blockchain::light_client::backfill`), until the node shuts
/// down.
///
/// It waits for the chain actor's collector to take the head first, which it
/// does within a slot of starting. A failed batch is logged and tried again
/// later, for the reason [`spawn_index_backfill`] gives.
///
/// Finishing does not end it: the collector can hand it more to do at any
/// time (a restart after a long gap, a repaired row), and this server starts
/// before the chain actor does, so what it first reads can be the last run's
/// "complete". Once done it looks again every `idle`
/// ([`LIGHT_CLIENT_BACKFILL_IDLE`]), which costs two metadata reads.
fn spawn_light_client_backfill(
    store: Store,
    idle: std::time::Duration,
    shutdown: CancellationToken,
) {
    use ethlambda_blockchain::light_client::{BACKFILL_BATCH, LightClientBackfill, backfill};
    tokio::spawn(async move {
        loop {
            let reader = store.clone();
            let progress =
                tokio::task::spawn_blocking(move || backfill(&reader, BACKFILL_BATCH)).await;
            let pause = match progress {
                Ok(Ok(LightClientBackfill::Complete)) => idle,
                Ok(Ok(LightClientBackfill::Partial(_))) => std::time::Duration::from_millis(50),
                Ok(Ok(LightClientBackfill::Waiting)) => std::time::Duration::from_secs(5),
                Ok(Err(err)) => {
                    tracing::warn!(%err, "Light client backfill failed; retrying");
                    std::time::Duration::from_secs(5)
                }
                Err(err) => {
                    tracing::error!(%err, "Light client backfill task failed");
                    return;
                }
            };
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(pause) => {}
            }
        }
    });
}

/// The data columns this node custodies, as the chain actor's availability
/// gate reads them. Empty on a node with nothing to custody.
#[derive(Clone, Debug, Default)]
pub struct CustodyColumns(pub Vec<u64>);

/// How peers reach this node, as `/eth/v1/node/identity` reports it.
#[derive(Debug, Clone, Default)]
pub struct BeaconIdentity {
    /// The node's ENR and the multiaddrs it advertises, read when the
    /// endpoint is asked.
    pub record: RecordSource,
    /// The `MetaData` the p2p layer answers peers with, read per request
    /// since its sequence number and `syncnets` change at runtime. `None`
    /// without a beacon p2p layer, which leaves `metadata` all-zero.
    pub metadata: Option<ethlambda_network_api::MetaDataController>,
    /// The peers the p2p layer is connected to, read per request by
    /// `/eth/v1/node/peers`. `None` without a p2p layer, which leaves the list
    /// empty.
    pub peers: Option<ethlambda_network_api::PeerTableController>,
}

/// Where `/eth/v1/node/identity` reads the node's ENR, and the addresses it
/// advertises, from.
///
/// A reader rather than a value because the record changes after startup:
/// discv5's IP voting re-signs it with a new address and a higher `seq`, and a
/// copy taken at startup would go on reporting a record, and addresses, peers
/// no longer get. The default reads nothing, which the endpoint reports as an
/// empty ENR and no addresses, the answer for a node that publishes no record.
#[derive(Clone, Default)]
pub struct RecordSource(Option<Arc<dyn Fn() -> AdvertisedRecord + Send + Sync>>);

impl RecordSource {
    pub fn new(read: impl Fn() -> AdvertisedRecord + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(read)))
    }

    /// The record right now, or an empty one when there is none to read.
    pub fn current(&self) -> AdvertisedRecord {
        self.0.as_ref().map(|read| read()).unwrap_or_default()
    }
}

/// A fixed record, for one that never changes.
impl From<AdvertisedRecord> for RecordSource {
    fn from(record: AdvertisedRecord) -> Self {
        Self::new(move || record.clone())
    }
}

/// Says whether there is a reader, not what it reads: running it from a
/// formatter would take discovery's lock and encode the record for a log line.
impl std::fmt::Debug for RecordSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            Some(_) => "RecordSource(..)",
            None => "RecordSource(None)",
        })
    }
}

/// What the Beacon API's endpoints reach beyond the store.
pub struct BeaconApiHandles {
    /// Through which the pool, aggregate and block endpoints gossip what a
    /// validator client hands them.
    pub p2p: RpcToP2PRef,
    /// Filled by gossip and the payload attestation pool endpoint, read by
    /// block production and the pool's GET.
    pub payload_attestation_pool: SharedPayloadAttestationPool,
    /// Bids, proposer preferences and known payloads: filled by the bid and
    /// preferences endpoints and by gossip, read by block production.
    pub builder_market: SharedBuilderMarket,
    /// Filled by gossip and the sync committee endpoints, read by block
    /// production and the contribution endpoint.
    pub sync_committee_pool: SharedSyncCommitteePool,
    /// Filled by `prepare_beacon_proposer` and builder registrations, read by
    /// block production and by the chain actor, which publishes
    /// `payload_attributes` for the proposers named here.
    pub fee_recipients: ethlambda_blockchain::FeeRecipients,
    /// Filled with every validator index `beacon_committee_subscriptions` and
    /// `prepare_beacon_proposer` name, read once an epoch by the p2p layer's
    /// validator custody.
    pub attached_validators: ethlambda_network_api::AttachedValidators,
    /// The payload builds the chain actor started ahead of their slots, which
    /// block production collects instead of starting its own.
    pub prepared_payloads: ethlambda_blockchain::PreparedPayloads,
    /// The columns this node custodies: what `payload_attestation_data` checks
    /// a block's blob availability against, and what block production tells
    /// the execution client it samples for when asking it to build a gloas
    /// payload.
    pub custody_columns: CustodyColumns,
    /// The execution client block production builds payloads with. `None`
    /// makes block production, attestation data and aggregation answer 503:
    /// with nothing validating payloads, none has a block it may vouch for.
    pub engine: Option<ethlambda_engine::EngineClient>,
    /// The chain-event bus `/eth/v1/events` streams from. Besides the chain
    /// actor and p2p, the submission endpoints publish to it: what they accept
    /// is an event of its own (see `beacon::emit_accepted`).
    pub events: EventBus,
    /// This build as the Engine API identifies it. Block production appends
    /// its code and commit, with the execution client's, to every block's
    /// graffiti, unless `graffiti_client_versions` is off.
    pub client_version: ethlambda_engine::types::ClientVersionV1,
    /// Whether block production appends the two clients' versions to graffiti.
    /// `--disable-graffiti-client-versions` turns it off.
    pub graffiti_client_versions: bool,
    /// What `/eth/v1/node/identity` reports beyond the peer id.
    pub identity: BeaconIdentity,
    /// The builder `--builder` names, for the builder flow's endpoints.
    /// `None` when the node runs without one.
    pub builder: Option<BuilderClient>,
    /// When block production asks no builder for a bid
    /// (`--builder-fallback-*`): neither `--builder`'s nor, on gloas, the
    /// request's.
    pub builder_fallback: FallbackThresholds,
    /// `--builder-bid-timeout`: how long `produceBlockV4` waits for a bid from
    /// the builders its request names.
    pub builder_bid_timeout: Duration,
    /// `--allow-private-builder-urls`: whether a builder URL that came in a
    /// request (`builder_preferences`, `produceBlockV4`, `Eth-Builder-Url`)
    /// may lead to an address that is not publicly routable (loopback,
    /// private, link-local and the like). Off by default; a devnet whose
    /// builders sit on private addresses turns it on.
    pub allow_private_builder_urls: bool,
}

/// Start the HTTP servers for a beacon node.
///
/// The beacon counterpart to [`start_rpc_server`]. It takes no
/// `AggregatorController`, since a follower has no aggregator duty to toggle,
/// and it does take the [`BeaconApiHandles`] the validator and event
/// endpoints need.
pub async fn start_beacon_rpc_server(
    config: RpcConfig,
    store: Store,
    sync_status: SyncStatusController,
    handles: BeaconApiHandles,
    peer_id: String,
    shutdown: CancellationToken,
) -> Result<(), std::io::Error> {
    let builder = handles.builder.map(|client| {
        Arc::new(beacon::builder_flow::Builder::new(
            client,
            handles.builder_fallback,
            sync_status.clone(),
        ))
    });
    let egress =
        beacon::builder_preferences::BuilderEgress::new(handles.allow_private_builder_urls);
    // Before anything is served: a complete index that an older build's run
    // left blocks out of is sent back to the backfill, so `/headers` answers
    // `503` rather than a list missing them.
    let reconciling = store.clone();
    match tokio::task::spawn_blocking(move || reconciling.reconcile_beacon_api_index()).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => tracing::warn!(%err, "Checking the Beacon API index failed"),
        Err(err) => tracing::error!(%err, "Checking the Beacon API index failed"),
    }
    spawn_index_backfill(store.clone(), shutdown.clone());
    spawn_light_client_backfill(store.clone(), LIGHT_CLIENT_BACKFILL_IDLE, shutdown.clone());
    let gloas_builders = beacon::gloas_builder::GloasBuilders {
        egress: egress.clone(),
        bid_timeout: handles.builder_bid_timeout,
        fallback: handles.builder_fallback,
        ..Default::default()
    };
    beacon::builder_warmup::spawn(store.clone(), gloas_builders.clone(), shutdown.clone());
    let own_version = Arc::new(handles.client_version);
    // Warmed now, so `/eth/v2/node/version` can name the execution client
    // from its first request on without ever waiting for it.
    let execution_version = beacon::node::ExecutionVersionCache::default();
    if let Some(engine) = handles.engine.clone() {
        execution_version.refresh_in_background(engine, Arc::clone(&own_version));
    }
    let api_router = build_beacon_api_router(store, config.version, peer_id)
        .layer(Extension(sync_status))
        .layer(Extension(handles.p2p))
        .layer(Extension(handles.payload_attestation_pool))
        .layer(Extension(handles.builder_market))
        .layer(Extension(handles.sync_committee_pool))
        .layer(Extension(handles.custody_columns))
        .layer(Extension(handles.fee_recipients))
        .layer(Extension(handles.attached_validators))
        .layer(Extension(handles.prepared_payloads))
        .layer(Extension(handles.engine))
        .layer(Extension(handles.events))
        .layer(Extension(handles.identity))
        .layer(Extension(gloas_builders.warm_ups.clone()))
        .layer(Extension(gloas_builders))
        .layer(Extension(egress))
        .layer(Extension(execution_version))
        .layer(Extension(beacon::graffiti::OwnVersion {
            version: own_version,
            in_graffiti: handles.graffiti_client_versions,
        }));
    // Layered only when `--builder` is set, so every handler reads it as an
    // `Option<Extension<_>>` and a node without one keeps the local path.
    let api_router = match builder {
        Some(builder) => api_router.layer(Extension(builder)),
        None => api_router,
    };
    start_http_servers(config, Some(api_router), shutdown).await
}

/// Build the debug router for profiling endpoints.
fn build_debug_router() -> Router {
    use axum::routing::get;
    Router::new().route("/debug/jemalloc/heap", get(heap_profiling::handle_get_heap))
}

#[cfg(test)]
pub(crate) mod test_utils {
    use std::sync::Arc;

    use axum::Router;
    use ethlambda_storage::{
        ForkCheckpoints, StorageBackend, Store, Table, backend::InMemoryBackend,
    };
    use ethlambda_types::{
        beacon::{
            config::Config,
            containers::{
                BeaconState, SignedBeaconBlock, gloas, phase0, shared::BeaconBlockHeader,
            },
            preset,
        },
        block::{Block, BlockBody, BlockHeader},
        checkpoint::Checkpoint,
        primitives::{H256, HashTreeRoot as _},
        state::{JustificationValidators, JustifiedSlots, State, StateConfig},
    };

    /// A request body that is never to be asked for: polling it panics.
    pub(crate) fn unreadable_body() -> axum::body::Body {
        axum::body::Body::from_stream(futures_util::stream::poll_fn(
            |_| -> std::task::Poll<Option<Result<axum::body::Bytes, std::io::Error>>> {
                panic!("a body refused unread was read")
            },
        ))
    }
    use libssz::SszEncode;

    /// Build the API router the way tests do, with placeholder client version
    /// and peer ID. Tests that assert on those identity values (e.g. the
    /// `/lean/v0/node/identity` test) call `crate::build_api_router` directly.
    pub(crate) fn test_api_router(store: Store) -> Router {
        crate::build_api_router(store, "ethlambda/test", "test-peer".to_string())
    }

    /// Create a minimal test state for testing.
    pub(crate) fn create_test_state() -> State {
        let genesis_header = BlockHeader {
            slot: 0,
            proposer_index: 0,
            parent_root: H256::ZERO,
            state_root: H256::ZERO,
            body_root: BlockBody::default().hash_tree_root(),
        };

        let genesis_checkpoint = Checkpoint {
            root: H256::ZERO,
            slot: 0,
        };

        State {
            config: StateConfig { genesis_time: 1000 },
            slot: 0,
            latest_block_header: genesis_header,
            latest_justified: genesis_checkpoint,
            latest_finalized: genesis_checkpoint,
            historical_block_hashes: Default::default(),
            justified_slots: JustifiedSlots::new(),
            validators: Default::default(),
            justifications_roots: Default::default(),
            justifications_validators: JustificationValidators::new(),
        }
    }

    /// Build a block at the given slot with a trivial body.
    pub(crate) fn make_block(slot: u64, parent_root: H256) -> Block {
        Block {
            slot,
            proposer_index: 0,
            parent_root,
            state_root: H256::ZERO,
            body: BlockBody::default(),
        }
    }

    /// Insert a block's header (and body, if non-empty) into the backend.
    ///
    /// This bypasses `Store::insert_signed_block`, which requires XMSS
    /// signatures that are expensive to produce in tests.
    pub(crate) fn insert_block_raw(backend: &dyn StorageBackend, block: &Block) -> H256 {
        let header = block.header();
        let root = header.hash_tree_root();

        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::BlockHeaders, vec![(root.to_ssz(), header.to_ssz())])
            .expect("put header");
        if header.body_root != BlockBody::default().hash_tree_root() {
            batch
                .put_batch(
                    Table::BlockBodies,
                    vec![(root.to_ssz(), block.body.to_ssz())],
                )
                .expect("put body");
        }
        batch.commit().expect("commit");

        root
    }

    /// A two-block beacon store, built for reuse by every beacon HTTP test.
    pub(crate) struct BeaconFixture {
        pub(crate) store: Store,
        pub(crate) anchor_root: H256,
        // `anchor_slot`, `head_root` and `head_slot` are unread by this
        // task's own tests (which hardcode the fixture's slots since the
        // fixture itself is built from a fixed `ANCHOR_SLOT`), but are part
        // of what every later beacon-endpoint task reuses this fixture for.
        #[allow(dead_code)]
        pub(crate) anchor_slot: u64,
        #[allow(dead_code)]
        pub(crate) head_root: H256,
        #[allow(dead_code)]
        pub(crate) head_slot: u64,
    }

    /// A minimal phase0 state at `slot`, linked to `parent_root`.
    ///
    /// Mirrors `beacon_test_state`/`beacon_test_state_with_parent` in
    /// `ethlambda_storage::store`'s own tests: nothing here reads validators
    /// or history, so every fixed-length vector is zero-filled rather than
    /// populated with real content.
    pub(crate) fn phase0_beacon_state(slot: u64, parent_root: H256) -> phase0::BeaconState {
        phase0::BeaconState {
            genesis_time: 1_606_824_023,
            genesis_validators_root: H256::ZERO,
            slot,
            fork: Default::default(),
            latest_block_header: BeaconBlockHeader {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body_root: H256::ZERO,
            },
            block_roots: vec![H256::ZERO; preset::slots_per_historical_root()]
                .try_into()
                .expect("exactly N elements by construction"),
            state_roots: vec![H256::ZERO; preset::slots_per_historical_root()]
                .try_into()
                .expect("exactly N elements by construction"),
            historical_roots: Default::default(),
            eth1_data: Default::default(),
            eth1_data_votes: Default::default(),
            eth1_deposit_index: 0,
            validators: Default::default(),
            balances: Default::default(),
            randao_mixes: vec![H256::ZERO; preset::epochs_per_historical_vector()]
                .try_into()
                .expect("exactly N elements by construction"),
            slashings: vec![0u64; preset::epochs_per_slashings_vector()]
                .try_into()
                .expect("exactly N elements by construction"),
            previous_epoch_attestations: Default::default(),
            current_epoch_attestations: Default::default(),
            justification_bits: Default::default(),
            previous_justified_checkpoint: Default::default(),
            current_justified_checkpoint: Default::default(),
            finalized_checkpoint: Default::default(),
        }
    }

    /// A phase0 block at `slot`, with a trivial (default) body.
    pub(crate) fn phase0_beacon_block(slot: u64, parent_root: H256) -> SignedBeaconBlock {
        SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body: phase0::BeaconBlockBody::default(),
            },
            signature: Default::default(),
        })
    }

    /// Stands in for the P2P actor: records what the Beacon API would have
    /// gossiped instead of gossiping it.
    #[derive(Default)]
    pub(crate) struct RecordingNetwork {
        pub(crate) published: std::sync::Mutex<
            Vec<(
                u64,
                ethlambda_types::beacon::containers::electra::SingleAttestation,
            )>,
        >,
        /// Each published aggregate, with the attesting indices handed on
        /// beside it.
        pub(crate) aggregates: std::sync::Mutex<
            Vec<(
                ethlambda_types::beacon::containers::SignedAggregateAndProof,
                Vec<ethlambda_types::beacon::primitives::ValidatorIndex>,
            )>,
        >,
        pub(crate) operations:
            std::sync::Mutex<Vec<ethlambda_types::beacon::operation::BeaconOperation>>,
        pub(crate) subscriptions: std::sync::Mutex<Vec<(u64, u64)>>,
        pub(crate) blocks:
            std::sync::Mutex<Vec<ethlambda_types::beacon::containers::SignedBeaconBlock>>,
        pub(crate) sidecars:
            std::sync::Mutex<Vec<ethlambda_types::beacon::containers::DataColumnSidecar>>,
        /// When set, `publish_beacon_operation` fails as a stopped actor would.
        pub(crate) fail_operations: std::sync::atomic::AtomicBool,
        /// When set, the attestation, aggregate, bid, proposer preferences,
        /// payload attestation and sync contribution publishes fail as a
        /// stopped actor would.
        pub(crate) fail_publishes: std::sync::atomic::AtomicBool,
        /// How many of the next attestation, aggregate, bid, proposer
        /// preferences, payload attestation and sync contribution publishes
        /// fail as a stopped actor's would, whatever [`Self::fail_publishes`]
        /// says; each failure takes one off.
        pub(crate) fail_next_publishes: std::sync::atomic::AtomicUsize,
        /// When set, `publish_beacon_block` fails as a stopped actor would.
        pub(crate) fail_blocks: std::sync::atomic::AtomicBool,
        pub(crate) envelopes: std::sync::Mutex<
            Vec<(
                ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadEnvelope,
                Vec<ethlambda_types::beacon::containers::DataColumnSidecar>,
            )>,
        >,
        pub(crate) payload_attestations: std::sync::Mutex<
            Vec<ethlambda_types::beacon::containers::gloas::PayloadAttestationMessage>,
        >,
        pub(crate) bids: std::sync::Mutex<
            Vec<ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadBid>,
        >,
        pub(crate) proposer_preferences: std::sync::Mutex<
            Vec<ethlambda_types::beacon::containers::gloas::SignedProposerPreferences>,
        >,
        /// Whether `publish_proposer_preferences` is held before answering
        /// ([`Self::close_preferences_gate`]), and the signal that it no
        /// longer is.
        preferences_gate: (std::sync::Mutex<bool>, std::sync::Condvar),
        /// `(subnet ids, message)` per sync committee message published.
        pub(crate) sync_messages: std::sync::Mutex<
            Vec<(
                Vec<u64>,
                ethlambda_types::beacon::containers::altair::SyncCommitteeMessage,
            )>,
        >,
        pub(crate) sync_contributions: std::sync::Mutex<
            Vec<ethlambda_types::beacon::containers::altair::SignedContributionAndProof>,
        >,
        /// `(subnet id, until epoch)` pairs asked for.
        pub(crate) sync_subscriptions: std::sync::Mutex<Vec<(u64, u64)>>,
    }

    /// A closed [`RecordingNetwork::close_preferences_gate`]; dropping it
    /// opens the gate, also when the test holding it panics.
    pub(crate) struct PreferencesGate<'a>(&'a RecordingNetwork);

    impl Drop for PreferencesGate<'_> {
        fn drop(&mut self) {
            let (closed, opened) = &self.0.preferences_gate;
            *closed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
            opened.notify_all();
        }
    }

    impl RecordingNetwork {
        /// Hold every `publish_proposer_preferences` before it answers until
        /// the returned gate is dropped, so a test can act while a publish
        /// is being handed over.
        pub(crate) fn close_preferences_gate(&self) -> PreferencesGate<'_> {
            *self
                .preferences_gate
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            PreferencesGate(self)
        }

        /// Wait while the gate is closed, a minute at most, so a test that
        /// never opens it cannot hang the blocking thread publishing.
        fn wait_at_preferences_gate(&self) {
            let (closed, opened) = &self.preferences_gate;
            let closed = closed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            drop(
                opened
                    .wait_timeout_while(closed, std::time::Duration::from_secs(60), |closed| {
                        *closed
                    })
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
        }

        /// A stopped actor's answer while [`Self::fail_publishes`] is set, or
        /// while [`Self::fail_next_publishes`] counts any left.
        fn refuse_if_failing(&self) -> Result<(), spawned_concurrency::error::ActorError> {
            use std::sync::atomic::Ordering;
            let counted = self
                .fail_next_publishes
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                    left.checked_sub(1)
                })
                .is_ok();
            if counted || self.fail_publishes.load(Ordering::Relaxed) {
                return Err(spawned_concurrency::error::ActorError::ActorStopped);
            }
            Ok(())
        }
    }

    impl ethlambda_network_api::RpcToP2P for RecordingNetwork {
        fn publish_beacon_attestation(
            &self,
            subnet_id: u64,
            attestation: ethlambda_types::beacon::containers::electra::SingleAttestation,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.refuse_if_failing()?;
            self.published
                .lock()
                .unwrap()
                .push((subnet_id, attestation));
            Ok(())
        }

        fn publish_beacon_aggregate(
            &self,
            aggregate: ethlambda_types::beacon::containers::SignedAggregateAndProof,
            attesting_indices: Vec<ethlambda_types::beacon::primitives::ValidatorIndex>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.refuse_if_failing()?;
            self.aggregates
                .lock()
                .unwrap()
                .push((aggregate, attesting_indices));
            Ok(())
        }

        fn publish_beacon_operation(
            &self,
            operation: ethlambda_types::beacon::operation::BeaconOperation,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            if self
                .fail_operations
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return Err(spawned_concurrency::error::ActorError::ActorStopped);
            }
            self.operations.lock().unwrap().push(operation);
            Ok(())
        }

        fn subscribe_attestation_subnets(
            &self,
            subnets: Vec<(u64, u64)>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.subscriptions.lock().unwrap().extend(subnets);
            Ok(())
        }

        fn publish_beacon_block(
            &self,
            block: ethlambda_types::beacon::containers::SignedBeaconBlock,
            sidecars: Vec<ethlambda_types::beacon::containers::DataColumnSidecar>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            if self.fail_blocks.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(spawned_concurrency::error::ActorError::ActorStopped);
            }
            self.blocks.lock().unwrap().push(block);
            self.sidecars.lock().unwrap().extend(sidecars);
            Ok(())
        }

        fn publish_execution_payload_envelope(
            &self,
            envelope: Box<
                ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadEnvelope,
            >,
            sidecars: Vec<ethlambda_types::beacon::containers::DataColumnSidecar>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.envelopes.lock().unwrap().push((*envelope, sidecars));
            Ok(())
        }

        fn publish_execution_payload_bid(
            &self,
            bid: ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadBid,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.refuse_if_failing()?;
            self.bids.lock().unwrap().push(bid);
            Ok(())
        }

        fn publish_proposer_preferences(
            &self,
            preferences: ethlambda_types::beacon::containers::gloas::SignedProposerPreferences,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.wait_at_preferences_gate();
            self.refuse_if_failing()?;
            self.proposer_preferences.lock().unwrap().push(preferences);
            Ok(())
        }

        fn publish_payload_attestation_message(
            &self,
            message: ethlambda_types::beacon::containers::gloas::PayloadAttestationMessage,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.refuse_if_failing()?;
            self.payload_attestations.lock().unwrap().push(message);
            Ok(())
        }

        fn publish_sync_committee_message(
            &self,
            subnet_ids: Vec<u64>,
            message: ethlambda_types::beacon::containers::altair::SyncCommitteeMessage,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.sync_messages
                .lock()
                .unwrap()
                .push((subnet_ids, message));
            Ok(())
        }

        fn publish_sync_committee_contribution(
            &self,
            contribution: ethlambda_types::beacon::containers::altair::SignedContributionAndProof,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.refuse_if_failing()?;
            self.sync_contributions.lock().unwrap().push(contribution);
            Ok(())
        }

        fn subscribe_sync_committee_subnets(
            &self,
            subnets: Vec<(u64, u64)>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.sync_subscriptions.lock().unwrap().extend(subnets);
            Ok(())
        }
    }

    /// [`beacon_fixture`]'s chain with three gloas blocks on top of its head.
    ///
    /// ```text
    /// anchor(phase0) - head(phase0) - g1 - g2 - g3
    /// ```
    ///
    /// `g1` builds on a pre-gloas parent, so on its FULL branch. `g2`'s bid
    /// names `g1`'s payload as its parent block hash (FULL). `g3`'s names
    /// something else (EMPTY), so it builds on `g1`'s payload through `g2`'s
    /// skipped one. No verdict or envelope is recorded for any of them.
    pub(crate) struct GloasFixture {
        pub(crate) store: Store,
        pub(crate) head_root: H256,
        pub(crate) g1: (H256, u64),
        pub(crate) g2: (H256, u64),
        pub(crate) g3: (H256, u64),
    }

    /// A gloas block whose bid names `parent_block_hash` and `block_hash`.
    pub(crate) fn gloas_beacon_block(
        slot: u64,
        parent_root: H256,
        parent_block_hash: H256,
        block_hash: H256,
    ) -> SignedBeaconBlock {
        let mut body = gloas::BeaconBlockBody::default();
        let bid = &mut body.signed_execution_payload_bid.message;
        bid.parent_block_hash = parent_block_hash;
        bid.block_hash = block_hash;
        SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body,
            },
            signature: Default::default(),
        })
    }

    pub(crate) fn gloas_fixture() -> GloasFixture {
        let BeaconFixture {
            mut store,
            head_root,
            head_slot,
            ..
        } = beacon_fixture(64);

        let hash = |n: u8| H256::from([n; 32]);
        let mut chain = Vec::new();
        let mut parent = (head_root, head_slot);
        for (parent_hash, block_hash) in
            [(hash(0), hash(1)), (hash(1), hash(2)), (hash(9), hash(3))]
        {
            let slot = parent.1 + 1;
            let block = gloas_beacon_block(slot, parent.0, parent_hash, block_hash);
            let root = block.message_hash_tree_root();
            store
                .insert_signed_block(root, block)
                .expect("insert gloas block");
            chain.push((root, slot));
            parent = (root, slot);
        }

        GloasFixture {
            store,
            head_root,
            g1: chain[0],
            g2: chain[1],
            g3: chain[2],
        }
    }

    /// [`gloas_fixture`] with `g2` as the head and `state` as its post-state.
    ///
    /// `g2` builds on `g1`'s payload, which has no verdict, so the head is
    /// optimistic by the Beacon API's rule for a gloas block
    /// ([`crate::shared::optimistic::block_is_optimistic`]) although it never
    /// joined the optimistic set (`Store::is_beacon_optimistic`): the case
    /// where reading the set alone answers wrongly. Returns the store and
    /// `g2`'s root.
    pub(crate) fn optimistic_gloas_head(state: BeaconState) -> (Store, H256) {
        let GloasFixture { mut store, g2, .. } = gloas_fixture();
        let (root, _slot) = g2;
        store.insert_state(root, state).expect("insert state");
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .expect("set head");
        assert!(!store.is_beacon_optimistic(root), "not in the set");
        assert!(
            crate::shared::optimistic::block_is_optimistic(&store, root),
            "optimistic by the gloas rule"
        );
        (store, root)
    }

    /// A signed envelope for `root` with every other field at its zero value.
    pub(crate) fn gloas_envelope(root: H256, slot: u64) -> gloas::SignedExecutionPayloadEnvelope {
        let payload = gloas::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Default::default(),
            block_number: 7,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Default::default(),
            block_hash: Default::default(),
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: slot,
        };
        gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 3,
                beacon_block_root: root,
                parent_beacon_block_root: H256::ZERO,
            },
            signature: Default::default(),
        }
    }

    /// A configured execution client, for endpoints that only ask whether a
    /// node has one. Nothing listens at its endpoint, so a test that reaches
    /// the network through it fails instead of passing by accident.
    pub(crate) fn idle_engine() -> Option<ethlambda_engine::EngineClient> {
        let secret = ethlambda_engine::JwtSecret::new([0; 32]);
        let client = ethlambda_engine::EngineClient::new("http://127.0.0.1:9".into(), secret);
        Some(client.expect("building a client opens no connection"))
    }

    /// A block root of its own for every `slot`, never the zero hash: `slot + 1`
    /// in the last eight bytes, big-endian.
    ///
    /// For filling a state's `block_roots` so a root read from the wrong slot
    /// shows up. `H256::repeat_byte(slot as u8 + 1)` cannot do that: the window
    /// is `SLOTS_PER_HISTORICAL_ROOT` long, more slots than a byte counts, so it
    /// overflows at slot 255 (a panic in debug, repeating roots in release).
    pub(crate) fn slot_root(slot: u64) -> H256 {
        let mut root = [0; 32];
        root[24..].copy_from_slice(&(slot + 1).to_be_bytes());
        H256(root)
    }

    /// A beacon store whose anchor, and so head, is `state`, under a block at
    /// the state's slot. Returns the store and that block's root.
    ///
    /// For endpoints that read the validator registry or committees, which the
    /// empty phase0 state in [`beacon_fixture`] cannot exercise. The block is a
    /// phase0 one whatever `state`'s fork: these endpoints read the state and
    /// the block's root and slot, never the block's body.
    pub(crate) fn beacon_store_at(state: BeaconState) -> (Store, H256) {
        beacon_store_with_config(state, Config::mainnet())
    }

    /// [`beacon_store_at`], under `config` instead of mainnet's schedule.
    pub(crate) fn beacon_store_with_config(state: BeaconState, config: Config) -> (Store, H256) {
        beacon_store_with_genesis(state, config, 1_606_824_023)
    }

    /// Moves `store`'s `ATTESTER_SLASHINGS_DISABLED_EPOCH` (EIP-8560) to
    /// `epoch`. Before `store` is cloned: see [`Store::replace_config`].
    pub(crate) fn disable_attester_slashings_from(store: &mut Store, epoch: u64) {
        let config = (*store.config()).clone();
        store.replace_config(config.with_attester_slashings_disabled_epoch(epoch));
    }

    /// `validators` (ascending) voting together for each of the two blocks
    /// `blocks` names, in `state`'s epoch: a valid double-vote slashing of
    /// every one.
    pub(crate) fn double_vote(
        state: &BeaconState,
        validators: &[u64],
        blocks: (u8, u8),
    ) -> ethlambda_types::beacon::containers::electra::AttesterSlashing {
        use ethlambda_state_transition::beacon::helpers::accessors::get_domain;
        use ethlambda_state_transition::beacon::helpers::test_state::sign_for;
        use ethlambda_types::beacon::constants::DOMAIN_BEACON_ATTESTER;
        use ethlambda_types::beacon::containers::{electra, shared};
        use ethlambda_types::beacon::primitives::{HashTreeRoot as _, Root};
        use ethlambda_types::beacon::signing::{compute_epoch_at_slot, compute_signing_root};

        let slot = state.slot();
        let epoch = compute_epoch_at_slot(slot);
        let domain = get_domain(state, DOMAIN_BEACON_ATTESTER, Some(epoch));
        let vote = |block: u8| {
            let data = shared::AttestationData {
                slot,
                beacon_block_root: Root::repeat_byte(block),
                target: shared::Checkpoint {
                    epoch,
                    root: Root::ZERO,
                },
                ..Default::default()
            };
            let signing_root = compute_signing_root(data.hash_tree_root(), domain);
            let signatures: Vec<_> = validators
                .iter()
                .map(|&validator| sign_for(validator as usize, signing_root))
                .collect();
            electra::IndexedAttestation {
                attesting_indices: validators.to_vec().try_into().unwrap(),
                data,
                signature: ethlambda_state_transition::beacon::bls::aggregate(&signatures).unwrap(),
            }
        };
        electra::AttesterSlashing {
            attestation_1: vote(blocks.0),
            attestation_2: vote(blocks.1),
        }
    }

    /// [`beacon_store_at`] on a wall clock whose slot `clock_slot` began a
    /// second ago, for endpoints that bound a request by the current epoch.
    pub(crate) fn beacon_store_at_clock(state: BeaconState, clock_slot: u64) -> (Store, H256) {
        let config = Config::mainnet();
        let slot_secs = config.slot_duration_ms / 1000;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_secs();
        let genesis = now_secs - clock_slot * slot_secs - 1;
        beacon_store_with_genesis(state, config, genesis)
    }

    pub(crate) fn beacon_store_with_genesis(
        state: BeaconState,
        config: Config,
        genesis_time: u64,
    ) -> (Store, H256) {
        beacon_store_on(
            Arc::new(InMemoryBackend::default()),
            state,
            config,
            genesis_time,
        )
    }

    /// [`beacon_store_with_config`] on `backend`, which the caller keeps, so a
    /// test can write rows the store's own API would never write (a block
    /// row that no longer decodes, say).
    pub(crate) fn beacon_store_with_config_on(
        backend: Arc<dyn ethlambda_storage::StorageBackend>,
        state: BeaconState,
        config: Config,
    ) -> (Store, H256) {
        beacon_store_on(backend, state, config, 1_606_824_023)
    }

    fn beacon_store_on(
        backend: Arc<dyn ethlambda_storage::StorageBackend>,
        state: BeaconState,
        config: Config,
        genesis_time: u64,
    ) -> (Store, H256) {
        let slot = state.slot();
        let block = phase0_beacon_block(slot, H256::ZERO);
        let root = block.message_hash_tree_root();
        let mut store = Store::init_beacon(
            backend,
            genesis_time,
            config,
            root,
            Checkpoint { root, slot },
            slot,
        );
        store
            .insert_signed_block(root, block)
            .expect("insert anchor block");
        store
            .insert_state(root, state)
            .expect("insert anchor state");
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .expect("make the anchor the head");
        (store, root)
    }

    /// Finalizes `root` at `slot`'s epoch, leaving the head at `head`.
    ///
    /// For a store that keeps its anchor state under a second root, the one a
    /// block built on it names as its parent: a real anchor's finalized
    /// checkpoint names that root, and the publish endpoints refuse a parent
    /// at the finalized slot that is not the finalized block.
    pub(crate) fn finalize_at(store: &mut Store, head: H256, root: H256, slot: u64) {
        let finalized = Checkpoint { root, slot };
        let checkpoints = ForkCheckpoints::new(head, None, Some(finalized));
        store
            .update_checkpoints(checkpoints)
            .expect("finalize the anchor's second root");
    }

    /// A beacon store whose head is `block` (a block at `state`'s slot) with
    /// `state` as its post-state, on a clock whose slot `clock_slot` began a
    /// second ago.
    ///
    /// For endpoints that read the head block itself (the payload attestation
    /// data names it) or that only accept the current slot (gossip-checked
    /// votes), which [`beacon_store_at`]'s phase0 anchor on mainnet's real
    /// clock cannot serve.
    ///
    /// The block is stored under `root`, which the caller names because a test
    /// state's `latest_block_header` need not commit to the block built to
    /// stand in for it, and a block built on the state names that header's root
    /// as its parent.
    pub(crate) fn beacon_store_with_head_block(
        state: BeaconState,
        config: Config,
        block: SignedBeaconBlock,
        root: H256,
        clock_slot: u64,
    ) -> Store {
        let backend = Arc::new(InMemoryBackend::default());
        beacon_store_with_head_block_on(backend, state, config, block, root, clock_slot)
    }

    /// [`beacon_store_with_head_block`] on `backend`, which the caller keeps,
    /// so a test can make its reads fail.
    pub(crate) fn beacon_store_with_head_block_on(
        backend: Arc<dyn ethlambda_storage::StorageBackend>,
        state: BeaconState,
        config: Config,
        block: SignedBeaconBlock,
        root: H256,
        clock_slot: u64,
    ) -> Store {
        let slot = state.slot();
        let slot_secs = config.slot_duration_ms / 1000;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_secs();
        let genesis = now_secs - clock_slot * slot_secs - 1;
        let mut store = Store::init_beacon(
            backend,
            genesis,
            config,
            root,
            Checkpoint { root, slot },
            slot,
        );
        store
            .insert_signed_block(root, block)
            .expect("insert head block");
        store.insert_state(root, state).expect("insert head state");
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .expect("make the block the head");
        store
    }

    /// Build a beacon store anchored at `anchor_slot`, with a real child block
    /// at `anchor_slot + 1` whose import moves the head for real.
    ///
    /// `Table::BlockRoots` is written only by `Store::index_beacon_anchor`
    /// and `Store::update_checkpoints`, so a fixture that wants that table
    /// populated has to index the anchor and move the head through the real
    /// API, the way `get_forkchoice_store` and an import do, rather than poke
    /// the backend directly. That is what distinguishes this from
    /// `beacon_test_state`/`beacon_test_block` in `ethlambda_storage::store`'s
    /// own tests, which this otherwise mirrors.
    /// A fulu anchor state with signing validators, a proposer lookahead and
    /// a sync committee, and the block it is the post-state of: a pair
    /// `get_forkchoice_store` accepts, on which real blocks can be built.
    pub(crate) fn fulu_anchor() -> (BeaconState, SignedBeaconBlock) {
        use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
        use ethlambda_types::beacon::{
            containers::electra::{self, BeaconBlockBody},
            fork::ForkName,
            primitives::BlsSignature,
        };
        let mut state = with_signing_validators_at(ForkName::Fulu, 64);
        let lookahead =
            ethlambda_state_transition::beacon::helpers::fulu::initialize_proposer_lookahead(
                &state,
            )
            .unwrap();
        let sync_committee =
            ethlambda_state_transition::beacon::helpers::altair::get_next_sync_committee(&state)
                .unwrap();
        let BeaconState::Fulu(inner) = &mut state else {
            unreachable!("built as fulu")
        };
        inner.proposer_lookahead = lookahead.try_into().unwrap();
        inner.current_sync_committee = sync_committee.clone();
        inner.next_sync_committee = sync_committee;
        let body = BeaconBlockBody::empty();
        let slot = state.slot();
        let header = state.latest_block_header_mut();
        header.slot = slot;
        header.body_root = body.hash_tree_root();
        header.state_root = H256::ZERO;
        state.apply_pending_mutations();
        let header = state.latest_block_header().clone();
        let block = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: header.slot,
                proposer_index: header.proposer_index,
                parent_root: header.parent_root,
                state_root: state.hash_tree_root(),
                body,
            },
            signature: BlsSignature::default(),
        });
        (state, block)
    }

    /// A block at `slot` on `parent`, signed by its proposer.
    pub(crate) fn fulu_signed_block_on(
        parent: &BeaconState,
        slot: u64,
        config: &Config,
    ) -> SignedBeaconBlock {
        use ethlambda_state_transition::beacon::{
            block_production::{
                BlockInputs, advance_to_slot, assemble_block, empty_sync_aggregate, payload_inputs,
            },
            helpers::{
                accessors::{
                    PubkeyIndexCache, get_beacon_proposer_index, get_current_epoch, get_domain,
                },
                test_state::sign_for,
            },
            stf::block::BlockProcessingOptions,
        };
        use ethlambda_types::beacon::{
            constants::{DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO},
            containers::{
                deneb::ExecutionPayload,
                electra::{self, BeaconBlockBody, ExecutionRequests},
            },
            primitives::Bytes32,
            signing::compute_signing_root,
        };
        let advanced = advance_to_slot(parent, slot, config).unwrap();
        let proposer = get_beacon_proposer_index(&advanced).unwrap();
        let epoch = get_current_epoch(&advanced);
        let randao_domain = get_domain(&advanced, DOMAIN_RANDAO, Some(epoch));
        let randao_reveal = sign_for(
            proposer as usize,
            compute_signing_root(epoch.hash_tree_root(), randao_domain),
        );
        let payload = payload_inputs(&advanced, config).unwrap();
        let inputs = BlockInputs {
            randao_reveal,
            graffiti: Bytes32::ZERO,
            attestations: Vec::new(),
            operations: Default::default(),
            execution_payload: ExecutionPayload {
                parent_hash: payload.parent_hash,
                prev_randao: payload.prev_randao,
                timestamp: payload.timestamp,
                withdrawals: payload.withdrawals.try_into().unwrap(),
                ..BeaconBlockBody::empty().execution_payload
            },
            blob_kzg_commitments: Vec::new(),
            execution_requests: ExecutionRequests::default(),
            sync_aggregate: empty_sync_aggregate(),
        };
        let message = assemble_block(
            &advanced,
            inputs,
            config,
            &PubkeyIndexCache::default(),
            BlockProcessingOptions::default(),
        )
        .unwrap();
        let domain = get_domain(&advanced, DOMAIN_BEACON_PROPOSER, None);
        let signature = sign_for(
            proposer as usize,
            compute_signing_root(message.hash_tree_root(), domain),
        );
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock { message, signature })
    }

    pub(crate) fn beacon_fixture(anchor_slot: u64) -> BeaconFixture {
        beacon_fixture_on(Arc::new(InMemoryBackend::default()), anchor_slot)
    }

    /// [`beacon_fixture`] on a backend the caller keeps, to edit its rows.
    pub(crate) fn beacon_fixture_on(
        backend: Arc<dyn StorageBackend>,
        anchor_slot: u64,
    ) -> BeaconFixture {
        let anchor_block = phase0_beacon_block(anchor_slot, H256::ZERO);
        let anchor_root = anchor_block.message_hash_tree_root();
        let anchor_state = phase0_beacon_state(anchor_slot, H256::ZERO);

        let mut store = Store::init_beacon(
            backend,
            1_606_824_023,
            Config::mainnet(),
            anchor_root,
            Checkpoint {
                root: anchor_root,
                slot: anchor_slot,
            },
            anchor_slot,
        );
        store
            .insert_signed_block(anchor_root, anchor_block)
            .expect("insert anchor block");
        store
            .index_beacon_anchor(anchor_root)
            .expect("index anchor block");
        store
            .insert_state(anchor_root, BeaconState::Phase0(anchor_state))
            .expect("insert anchor state");

        let head_slot = anchor_slot + 1;
        let head_block = phase0_beacon_block(head_slot, anchor_root);
        let head_root = head_block.message_hash_tree_root();
        // `parent_root = anchor_root` so `insert_state`'s beacon arm diffs
        // against the anchor's own state rather than snapshotting again.
        let head_state = phase0_beacon_state(head_slot, anchor_root);

        store
            .insert_signed_block(head_root, head_block)
            .expect("insert head block");
        store
            .insert_state(head_root, BeaconState::Phase0(head_state))
            .expect("insert head state");

        store
            .update_checkpoints(ForkCheckpoints::head_only(head_root))
            .expect("move head to the child block");

        BeaconFixture {
            store,
            anchor_root,
            anchor_slot,
            head_root,
            head_slot,
        }
    }

    /// Deletes every block summary row (`beacon_api/v1/block/<root>`), leaving
    /// the blocks as a directory written before the index has them: stored,
    /// but answered from the block row alone.
    pub(crate) fn forget_block_summaries(backend: &dyn StorageBackend) {
        // `ethlambda_storage::beacon_api_index`'s key prefix for summaries;
        // `0` is the byte after `/`, so the range covers exactly those rows.
        let mut batch = backend.begin_write().unwrap();
        batch
            .delete_range(
                Table::Metadata,
                b"beacon_api/v1/block/",
                b"beacon_api/v1/block0",
            )
            .unwrap();
        batch.commit().unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, http::StatusCode, http::header};
    use ethlambda_storage::{ForkCheckpoints, Store, backend::InMemoryBackend};
    use ethlambda_types::constants::DEFAULT_MILLISECONDS_PER_SLOT;
    use http_body_util::BodyExt;
    use serde_json::json;
    use std::sync::Arc;
    use tower::ServiceExt;

    use super::test_utils::create_test_state;

    /// The light client backfill goes on when it is handed more after it was
    /// done: this server starts before the chain actor, so the first thing it
    /// reads can be the last run's "complete", which the collector takes back
    /// once it finds a gap behind the head.
    /// The metrics server binds its own address, the API keeps the other, and
    /// the two share a listener only when address and port both match: a
    /// scraper let in through `--metrics-address` reaches metrics alone.
    #[tokio::test]
    async fn only_metrics_are_served_on_an_address_given_to_metrics_alone() {
        use tower::ServiceExt as _;

        let routes =
            |path: &'static str| Router::new().route(path, axum::routing::get(|| async {}));
        let bound = |metrics_address: &str, metrics_port| {
            let config = RpcConfig {
                http_address: "127.0.0.1".parse().expect("an address"),
                api_port: 5052,
                metrics_address: metrics_address.parse().expect("an address"),
                metrics_port,
                version: "ethlambda/test",
                heap_profiling: false,
            };
            listeners(&config, Some(routes("/api")), routes("/metrics"))
        };
        for (address, port, expected) in [
            ("127.0.0.1", 5052, vec![("127.0.0.1:5052", true, true)]),
            (
                "127.0.0.1",
                5054,
                vec![
                    ("127.0.0.1:5052", true, false),
                    ("127.0.0.1:5054", false, true),
                ],
            ),
            (
                "0.0.0.0",
                5054,
                vec![
                    ("127.0.0.1:5052", true, false),
                    ("0.0.0.0:5054", false, true),
                ],
            ),
            (
                "10.0.0.1",
                5052,
                vec![
                    ("127.0.0.1:5052", true, false),
                    ("10.0.0.1:5052", false, true),
                ],
            ),
        ] {
            let mut served = Vec::new();
            for (socket, app) in bound(address, port) {
                let mut answers = Vec::new();
                for path in ["/api", "/metrics"] {
                    let request = axum::http::Request::get(path)
                        .body(axum::body::Body::empty())
                        .expect("a request");
                    let response = app.clone().oneshot(request).await.expect("answered");
                    answers.push(response.status().is_success());
                }
                served.push((socket.to_string(), answers[0], answers[1]));
            }
            let expected: Vec<_> = expected
                .into_iter()
                .map(|(socket, api, metrics)| (socket.to_owned(), api, metrics))
                .collect();
            assert_eq!(served, expected, "metrics on {address}:{port}");
        }
    }

    #[tokio::test]
    async fn the_light_client_backfill_outlives_the_last_runs_complete() {
        use ethlambda_storage::{
            beacon_api_index::IndexState,
            light_client::{LIGHT_CLIENT_INDEX_REVISION, LightClientBatch},
        };
        let store = test_utils::beacon_fixture(64).store;
        let record = |complete: bool| {
            let mut batch = LightClientBatch::default();
            batch.set_collected_from(65);
            batch
                .set_index_state(&IndexState {
                    revision: LIGHT_CLIENT_INDEX_REVISION,
                    complete,
                    ..IndexState::default()
                })
                .unwrap();
            store.light_client_writer().commit(batch).unwrap();
        };
        record(true);
        let shutdown = CancellationToken::new();
        let idle = std::time::Duration::from_millis(5);
        spawn_light_client_backfill(store.clone(), idle, shutdown.clone());
        // Long enough for the worker to have found nothing to do.
        tokio::time::sleep(40 * idle).await;
        assert_eq!(store.light_client_index_state().unwrap().indexed, 0);

        record(false);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let index = loop {
            let index = store.light_client_index_state().unwrap();
            if index.complete {
                break index;
            }
            assert!(tokio::time::Instant::now() < deadline, "never taken up");
            tokio::time::sleep(idle).await;
        };
        assert!(index.indexed > 0, "the blocks are visited");
        shutdown.cancel();
    }

    /// The listener `serve` runs answers HTTP/1.1 and HTTP/2 over cleartext
    /// (prior knowledge) alike, and a cancelled token stops it through the
    /// graceful path, with both clients' connections still open, rather than
    /// at the drain deadline.
    #[tokio::test]
    async fn serve_answers_http1_and_h2c_and_stops_on_cancel() {
        let listener = tokio::net::TcpListener::bind((IpAddr::from([127, 0, 0, 1]), 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
        let shutdown = CancellationToken::new();
        let server = tokio::spawn(serve_listener(listener, app, shutdown.clone()));
        let url = format!("http://{addr}/ping");

        let http1 = reqwest::Client::builder().http1_only().build().unwrap();
        let h2c = reqwest::Client::builder()
            .http2_prior_knowledge()
            .build()
            .unwrap();
        for (client, version) in [
            (&http1, reqwest::Version::HTTP_11),
            (&h2c, reqwest::Version::HTTP_2),
        ] {
            // Twice each, so the second request rides the kept-alive
            // connection the first one opened.
            for _ in 0..2 {
                let response = client.get(&url).send().await.unwrap();
                assert_eq!(response.version(), version);
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.text().await.unwrap(), "pong");
            }
        }

        let started = std::time::Instant::now();
        shutdown.cancel();
        let served = tokio::time::timeout(HTTP_DRAIN_TIMEOUT / 2, server)
            .await
            .expect("graceful shutdown finishes well inside the drain deadline")
            .unwrap();
        assert!(served.is_ok(), "{served:?}");
        assert!(started.elapsed() < HTTP_DRAIN_TIMEOUT / 2);

        let refused = reqwest::Client::new().get(&url).send().await;
        assert!(refused.is_err(), "the listener is closed: {refused:?}");
        drop((http1, h2c));
    }

    #[tokio::test]
    async fn test_get_latest_justified_checkpoint() {
        let state = create_test_state();
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);

        let app = test_utils::test_api_router(store.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/lean/v0/checkpoints/justified")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let checkpoint: serde_json::Value = serde_json::from_slice(&body).unwrap();

        // The justified checkpoint should match the store's latest justified
        let expected = store
            .latest_justified()
            .expect("latest justified checkpoint exists");
        assert_eq!(
            checkpoint,
            json!({
                "slot": expected.slot,
                "root": format!("{}", expected.root)
            })
        );
    }

    #[tokio::test]
    async fn test_get_latest_finalized_state() {
        use ethlambda_types::primitives::H256;
        use libssz::SszEncode;
        let state = create_test_state();
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);

        // Build expected SSZ with zeroed state_root (canonical post-state form)
        let finalized = store
            .latest_finalized()
            .expect("latest finalized checkpoint exists");
        let expected_state = store
            .get_state(&finalized.root)
            .expect("expected state")
            .unwrap();
        let mut expected_state = expected_state.expect_lean().clone();
        expected_state.latest_block_header.state_root = H256::ZERO;
        let expected_ssz = expected_state.to_ssz();

        let app = test_utils::test_api_router(store);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/lean/v0/states/finalized")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            SSZ_CONTENT_TYPE
        );

        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), expected_ssz.as_slice());
    }

    /// Where the state of the block `checkpoint` names is stored: under the
    /// block's slot, big-endian, then its root.
    fn state_key(checkpoint: &ethlambda_types::checkpoint::Checkpoint) -> Vec<u8> {
        [&checkpoint.slot.to_be_bytes()[..], &checkpoint.root.0].concat()
    }

    /// A store with nothing cached whose finalized block is the one of `header`,
    /// and whose row for that block's state holds `state` as it is, which no
    /// write path of the store's would leave alone.
    fn store_with_finalized_row(
        header: &ethlambda_types::block::BlockHeader,
        state: &ethlambda_types::state::State,
    ) -> Store {
        use ethlambda_storage::{CacheKey, StorageBackend, Table};
        use ethlambda_types::beacon::fork::ForkName;
        use ethlambda_types::checkpoint::Checkpoint;
        use ethlambda_types::primitives::HashTreeRoot as _;
        use libssz::SszEncode as _;
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(
            backend.clone(),
            create_test_state(),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let finalized = Checkpoint {
            root: header.hash_tree_root(),
            slot: header.slot,
        };
        let row = [&[ForkName::Lean.selector()][..], &state.to_ssz()].concat();
        let mut batch = backend.begin_write().unwrap();
        for (table, key, value) in [
            (
                Table::BlockHeaders,
                finalized.root.to_ssz(),
                header.to_ssz(),
            ),
            (Table::States, state_key(&finalized), row),
            (
                Table::Metadata,
                b"latest_finalized".to_vec(),
                finalized.to_ssz(),
            ),
        ] {
            batch.put_batch(table, vec![(key, value)]).unwrap();
        }
        batch.commit().unwrap();
        store.uncache_state(CacheKey::BlockState(finalized.root));
        store
    }

    /// [`store_with_finalized_row`] with the finalized block the one of `state`'s
    /// own header, so the store does hold `state` as that block's.
    fn store_with_finalized_state(state: &ethlambda_types::state::State) -> Store {
        use ethlambda_storage::CacheKey;
        let store = store_with_finalized_row(&state.latest_block_header, state);
        let finalized = store.latest_finalized().expect("the anchor is finalized");
        let stored = store.get_state(&finalized.root).unwrap().unwrap();
        assert_eq!(stored.expect_lean(), state);
        store.uncache_state(CacheKey::BlockState(finalized.root));
        store
    }

    /// What `/lean/v0/states/finalized` answers over `store`.
    async fn finalized_state_response(store: Store) -> axum::response::Response {
        test_utils::test_api_router(store)
            .oneshot(
                Request::builder()
                    .uri("/lean/v0/states/finalized")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// [`finalized_state_response`]'s status, for the stores it has no state to
    /// serve from.
    async fn finalized_state_status(store: Store) -> StatusCode {
        finalized_state_response(store).await.status()
    }

    /// Once a state has advanced past its block's slot, the header's
    /// `state_root` holds the block's real post-state root, part of the
    /// canonical state, so it is served as stored: neither cleared nor
    /// replaced by the advanced state's own root, which is another value.
    #[tokio::test]
    async fn test_get_latest_finalized_state_past_its_block_keeps_the_header_root() {
        use ethlambda_types::primitives::{H256, HashTreeRoot as _};
        use ethlambda_types::state::State;
        use libssz::{SszDecode as _, SszEncode as _};
        let mut advanced = create_test_state();
        assert_eq!(advanced.latest_block_header.state_root, H256::ZERO);
        let historical_root = advanced.hash_tree_root();
        ethlambda_state_transition::process_slots(&mut advanced, 3).expect("the state advances");
        let advanced_state_root = advanced.hash_tree_root();
        assert_eq!(advanced.latest_block_header.state_root, historical_root);
        assert!(historical_root != H256::ZERO && historical_root != advanced_state_root);

        let response = finalized_state_response(store_with_finalized_state(&advanced)).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            SSZ_CONTENT_TYPE
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let served = State::from_ssz_bytes(&body).expect("the body is a state");
        assert_eq!(served.latest_block_header.state_root, historical_root);
        assert_eq!(served.hash_tree_root(), advanced_state_root);
        assert_eq!(body.as_ref(), advanced.to_ssz());
    }

    /// A state the state transition never produces is answered `500`: one whose
    /// header is ahead of it, whatever root that header holds, and one past its
    /// block whose header never got the block's root. That goes for one read
    /// from its row, which the store refuses, and for one it was handed and
    /// still has in memory, which it answers with as it is.
    #[tokio::test]
    async fn test_get_latest_finalized_state_with_an_inconsistent_header_is_a_500() {
        use ethlambda_types::beacon::containers::BeaconState;
        use ethlambda_types::checkpoint::Checkpoint;
        use ethlambda_types::primitives::{H256, HashTreeRoot as _};
        for (slot, header_slot, state_root) in [
            (3, 4, H256::ZERO),
            (4, 5, H256::repeat_byte(0xAB)),
            (2, 1, H256::ZERO),
        ] {
            let what = format!("a state at slot {slot} over a header at {header_slot}");
            let mut store = Store::from_anchor_state(
                Arc::new(InMemoryBackend::new()),
                create_test_state(),
                DEFAULT_MILLISECONDS_PER_SLOT,
            );
            let anchor = store.head().expect("the anchor is the head");
            // The anchor's child in all but its header, so its diff is written.
            let mut history = vec![H256::ZERO; slot as usize];
            history[0] = anchor;
            let mut state = create_test_state();
            state.slot = slot;
            state.historical_block_hashes = history.try_into().unwrap();
            state.latest_block_header = test_utils::make_block(header_slot, anchor).header();
            state.latest_block_header.state_root = state_root;

            let finalized = Checkpoint {
                root: state.latest_block_header.hash_tree_root(),
                slot: header_slot,
            };
            store
                .insert_state(finalized.root, BeaconState::Lean(state.clone()))
                .expect("the state is handed over");
            store
                .update_checkpoints(ForkCheckpoints::new(anchor, None, Some(finalized)))
                .expect("the checkpoint is written");
            let held = store.get_state(&finalized.root).unwrap().unwrap();
            assert_eq!(held.expect_lean(), &state);
            assert_eq!(
                finalized_state_status(store).await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{what}, in memory"
            );

            let mut committed = state.latest_block_header.clone();
            committed.state_root = H256::repeat_byte(0xAB);
            for header in [&state.latest_block_header, &committed] {
                assert_eq!(
                    finalized_state_status(store_with_finalized_row(header, &state)).await,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "{what}, in its row"
                );
            }
        }
    }

    /// Asserts that the state of the block at `slot` on `parent_root`, stored as
    /// that of the finalized block at slot 4, is answered `500`. Nothing in the
    /// state itself is wrong, so it is served from under its own block.
    async fn assert_refused_as_the_finalized_state(
        slot: u64,
        parent_root: ethlambda_types::primitives::H256,
    ) {
        use ethlambda_types::primitives::{H256, HashTreeRoot as _};
        let mut state = create_test_state();
        state.slot = slot;
        state.latest_block_header = test_utils::make_block(slot, parent_root).header();
        let older = (0..slot - 1).map(|slot| H256::repeat_byte(slot as u8));
        let history = older.chain([parent_root]).collect::<Vec<_>>();
        state.historical_block_hashes = history.try_into().unwrap();
        state.latest_block_header.state_root = state.hash_tree_root();
        assert_eq!(
            finalized_state_status(store_with_finalized_state(&state)).await,
            StatusCode::OK
        );

        let mut finalized = test_utils::make_block(4, H256::repeat_byte(3)).header();
        finalized.state_root = state.latest_block_header.state_root;
        let store = store_with_finalized_row(&finalized, &state);

        // Twice: the refused state must not be cached for the next request.
        for _ in 0..2 {
            assert_eq!(
                finalized_state_status(store.clone()).await,
                StatusCode::INTERNAL_SERVER_ERROR
            );
        }
    }

    /// The state of the block one slot later is not the finalized block's.
    #[tokio::test]
    async fn test_get_latest_finalized_state_over_the_snapshot_of_another_block_is_a_500() {
        use ethlambda_types::primitives::H256;
        assert_refused_as_the_finalized_state(5, H256::repeat_byte(4)).await;
    }

    /// Nor is that of a block at the same slot on another parent, though the two
    /// blocks' headers differ in nothing else.
    #[tokio::test]
    async fn test_get_latest_finalized_state_over_the_snapshot_of_a_sibling_block_is_a_500() {
        use ethlambda_types::primitives::H256;
        assert_refused_as_the_finalized_state(4, H256::repeat_byte(0xB3)).await;
    }

    type BackendError = Box<dyn std::error::Error + Send + Sync>;

    /// A backend that panics once it has read `left` values, so a walk over
    /// stored links that never ends fails its test instead of collecting rows
    /// until memory runs out.
    struct BoundedReads {
        inner: InMemoryBackend,
        left: std::sync::atomic::AtomicUsize,
    }

    struct BoundedView<'a> {
        inner: Box<dyn ethlambda_storage::StorageReadView + 'a>,
        left: &'a std::sync::atomic::AtomicUsize,
    }

    impl ethlambda_storage::StorageBackend for BoundedReads {
        fn begin_read(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageReadView + '_>, BackendError> {
            Ok(Box::new(BoundedView {
                inner: self.inner.begin_read()?,
                left: &self.left,
            }))
        }

        fn begin_write(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    impl ethlambda_storage::StorageReadView for BoundedView<'_> {
        fn read(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
        ) -> Result<bool, BackendError> {
            use std::sync::atomic::Ordering;
            let left = self
                .left
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                    left.checked_sub(1)
                });
            assert!(left.is_ok(), "the reads do not end");
            self.inner.read(table, key, read_fn)
        }

        fn prefix_iterator(
            &self,
            table: ethlambda_storage::Table,
            prefix: &[u8],
        ) -> Result<
            Box<dyn Iterator<Item = Result<ethlambda_storage::StorageEntry, BackendError>> + '_>,
            BackendError,
        > {
            self.inner.prefix_iterator(table, prefix)
        }

        fn first_at_or_after(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
        ) -> Result<Option<ethlambda_storage::StorageEntry>, BackendError> {
            self.inner.first_at_or_after(table, key)
        }
    }

    /// The bytes of a stored state diff that hold its `base_root` and its
    /// `slot`: its first two fields, both of fixed size.
    const DIFF_BASE_ROOT: std::ops::Range<usize> = 0..32;
    const DIFF_SLOT: std::ops::Range<usize> = 32..40;

    /// The root a block is kept under once its header is damaged.
    enum Kept {
        /// The one its header now hashes to, which the next block is then built
        /// on: a block that was made this way.
        UnderItsNewRoot,
        /// The one it had: a row that changed where it is.
        InPlace,
    }

    /// A lean store with nothing cached whose finalized state is the one of a
    /// block at slot 2, held as a diff over the diff of the block at slot 1,
    /// itself over the anchor at slot 0, all as the store writes them.
    ///
    /// `damage` rewrites the rows of the blocks at slots 1 and 2 first: it gets
    /// each one's slot, its header, the bytes of its diff, and the roots of the
    /// three blocks by slot. The rows are then kept under the root `kept` says
    /// and the slot the header is left with, where a read looks for them. Also
    /// returns the undamaged finalized state.
    fn store_with_finalized_diff(
        kept: Kept,
        damage: impl Fn(
            u64,
            &mut ethlambda_types::block::BlockHeader,
            &mut [u8],
            &[ethlambda_types::primitives::H256; 3],
        ),
    ) -> (Store, ethlambda_types::state::State) {
        use ethlambda_storage::{StorageBackend, Table};
        use ethlambda_types::beacon::containers::BeaconState;
        use ethlambda_types::checkpoint::Checkpoint;
        use ethlambda_types::primitives::{H256, HashTreeRoot as _};
        use libssz::SszEncode as _;

        let backend = InMemoryBackend::new();
        let mut store = Store::from_anchor_state(
            Arc::new(backend.clone()),
            create_test_state(),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let anchor = store.latest_finalized().expect("the anchor is finalized");
        let mut roots = [anchor.root; 3];
        let mut headers = Vec::new();
        let mut state = create_test_state();
        for slot in 1..=2 {
            let parent_root = roots[slot as usize - 1];
            let mut block = test_utils::make_block(slot, parent_root);
            // A block commits to a root. With a zero one, a state rebuilt past
            // its block would be refused for that alone.
            block.state_root = H256::repeat_byte(0x5A);
            let root = test_utils::insert_block_raw(&backend, &block);
            headers.push(block.header());
            state.slot = slot;
            state.latest_block_header = block.header();
            let mut history = state.historical_block_hashes.to_vec();
            history.push(parent_root);
            state.historical_block_hashes = history.try_into().unwrap();
            store
                .insert_state(root, BeaconState::Lean(state.clone()))
                .expect("the state is written");
            roots[slot as usize] = root;
        }
        // Joins the state writer, so both diffs are down.
        drop(store);

        let mut batch = backend.begin_write().unwrap();
        for (slot, mut header) in (1..=2).zip(headers) {
            let at = slot as usize;
            let key = state_key(&Checkpoint {
                root: roots[at],
                slot,
            });
            let view = backend.begin_read().unwrap();
            assert!(!view.contains(Table::States, &key).unwrap());
            let mut row = view.get(Table::StateDiffs, &key).unwrap().expect("a diff");
            assert_eq!(row[DIFF_BASE_ROOT], header.parent_root.0);
            assert_eq!(row[DIFF_SLOT], slot.to_le_bytes());
            // Another root than before when the block below has a new one.
            header.parent_root = roots[at - 1];
            row[DIFF_BASE_ROOT].copy_from_slice(&header.parent_root.0);
            damage(slot, &mut header, &mut row, &roots);
            if let Kept::UnderItsNewRoot = kept {
                roots[at] = header.hash_tree_root();
            }
            batch.delete_batch(Table::StateDiffs, vec![key]).unwrap();
            let moved = Checkpoint {
                root: roots[at],
                slot: header.slot,
            };
            batch
                .put_batch(Table::StateDiffs, vec![(state_key(&moved), row)])
                .unwrap();
            batch
                .put_batch(
                    Table::BlockHeaders,
                    vec![(moved.root.to_ssz(), header.to_ssz())],
                )
                .unwrap();
        }
        let finalized = Checkpoint {
            root: roots[2],
            slot: 2,
        };
        let finalized = vec![(b"latest_finalized".to_vec(), finalized.to_ssz())];
        batch.put_batch(Table::Metadata, finalized).unwrap();
        batch.commit().unwrap();

        let bounded = BoundedReads {
            inner: backend,
            left: 1_000.into(),
        };
        let store = Store::from_db_state(Arc::new(bounded))
            .expect("reopen")
            .expect("populated directory");
        (store, state)
    }

    /// The control for the five tests below: undamaged, the same two diffs
    /// rebuild the finalized state from cold and it is served.
    #[tokio::test]
    async fn test_get_latest_finalized_state_is_rebuilt_from_its_diffs() {
        use ethlambda_types::primitives::H256;
        use libssz::SszEncode as _;
        let (store, mut state) = store_with_finalized_diff(Kept::InPlace, |_, _, _, _| {});
        state.latest_block_header.state_root = H256::ZERO;

        let response = finalized_state_response(store).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), state.to_ssz());
    }

    /// A diff based on another block than its own block's parent is answered
    /// `500`, though that block is older and has a snapshot to rebuild from: the
    /// state it would give has a history the chain never had.
    #[tokio::test]
    async fn test_get_latest_finalized_state_over_a_diff_that_skips_its_parent_is_a_500() {
        let (store, _) = store_with_finalized_diff(Kept::InPlace, |at, _, diff, roots| {
            if at == 2 {
                diff[DIFF_BASE_ROOT].copy_from_slice(&roots[0].0);
            }
        });

        assert_eq!(
            finalized_state_status(store).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    /// A diff at another slot than its block's is answered `500`, though the
    /// slot is past the one it is based on and the history would fit.
    #[tokio::test]
    async fn test_get_latest_finalized_state_over_a_diff_at_another_slot_is_a_500() {
        let (store, _) = store_with_finalized_diff(Kept::InPlace, |at, _, diff, _| {
            if at == 2 {
                diff[DIFF_SLOT].copy_from_slice(&u64::to_le_bytes(3));
            }
        });

        assert_eq!(
            finalized_state_status(store).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    /// A block whose header and diff agree on a slot not past its parent's, or
    /// so far past it that the history would outgrow its limit, is answered
    /// `500`: no slot arithmetic that underflows, and no allocation of a length
    /// read off a damaged row.
    #[tokio::test]
    async fn test_get_latest_finalized_state_over_a_diff_at_an_impossible_slot_is_a_500() {
        use ethlambda_types::state::HISTORICAL_ROOTS_LIMIT;
        let limit = HISTORICAL_ROOTS_LIMIT as u64;
        for (damaged, slot) in [
            // At and before its base's slot.
            (2, 1),
            (2, 0),
            (1, 0),
            // Past its limit, by one and by far.
            (2, limit + 1),
            (2, u64::MAX),
            // Within the limit, but no longer before the next diff.
            (1, 2),
        ] {
            let (store, _) =
                store_with_finalized_diff(Kept::UnderItsNewRoot, |at, header, diff, _| {
                    if at == damaged {
                        header.slot = slot;
                        diff[DIFF_SLOT].copy_from_slice(&u64::to_le_bytes(slot));
                    }
                });

            assert_eq!(
                finalized_state_status(store).await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "the block at slot {damaged} moved to slot {slot}"
            );
        }
    }

    /// A header that no longer hashes to the root it is kept under is answered
    /// `500`, the finalized block's own or its parent's. Its slot and
    /// `parent_root` are still the ones its diff has, so the state would
    /// otherwise be rebuilt around a header the chain never had.
    #[tokio::test]
    async fn test_get_latest_finalized_state_over_a_header_that_is_not_its_blocks_is_a_500() {
        use ethlambda_types::primitives::H256;
        for damaged in [1, 2] {
            let (store, _) = store_with_finalized_diff(Kept::InPlace, |at, header, _, _| {
                if at == damaged {
                    header.body_root = H256::repeat_byte(0xDA);
                }
            });

            assert_eq!(
                finalized_state_status(store).await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "the header of the block at slot {damaged}"
            );
        }
    }

    /// Links that form a cycle, through one block or two, never reach a
    /// snapshot. They are answered `500`, not walked for ever, though each diff
    /// names the parent its block's header does: no headers that hash to the
    /// roots they are kept under can be linked like that.
    #[tokio::test]
    async fn test_get_latest_finalized_state_over_cyclic_diffs_is_a_500() {
        for damaged in [1, 2] {
            let (store, _) = store_with_finalized_diff(Kept::InPlace, |at, header, diff, roots| {
                if at == damaged {
                    header.parent_root = roots[2];
                    diff[DIFF_BASE_ROOT].copy_from_slice(&roots[2].0);
                }
            });

            assert_eq!(
                finalized_state_status(store).await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "the block at slot {damaged} built on the block at slot 2"
            );
        }
    }

    /// A finalized checkpoint naming a block the store holds no state for is
    /// answered `404`, not a panic.
    #[tokio::test]
    async fn test_get_latest_finalized_state_missing_from_the_store_is_a_404() {
        use ethlambda_types::{checkpoint::Checkpoint, primitives::H256};
        let mut store = Store::from_anchor_state(
            Arc::new(InMemoryBackend::new()),
            create_test_state(),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let head = store.head().expect("the anchor is the head");
        let finalized = Checkpoint {
            root: H256::repeat_byte(0xAB),
            slot: 1,
        };
        store
            .update_checkpoints(ForkCheckpoints::new(head, None, Some(finalized)))
            .expect("the checkpoint is written");
        assert!(store.get_state(&finalized.root).unwrap().is_none());

        assert_eq!(finalized_state_status(store).await, StatusCode::NOT_FOUND);
    }

    /// A finalized checkpoint row, block header row or state row that does not
    /// decode is answered `500`, not a panic.
    #[tokio::test]
    async fn test_get_latest_finalized_state_that_fails_to_read_is_a_500() {
        use ethlambda_storage::{CacheKey, StorageBackend, Table};
        for table in [Table::Metadata, Table::BlockHeaders, Table::States] {
            let backend = Arc::new(InMemoryBackend::new());
            let store = Store::from_anchor_state(
                backend.clone(),
                create_test_state(),
                DEFAULT_MILLISECONDS_PER_SLOT,
            );
            let finalized = store.latest_finalized().expect("the anchor is finalized");
            let key = match table {
                Table::Metadata => b"latest_finalized".to_vec(),
                Table::BlockHeaders => finalized.root.0.to_vec(),
                _ => state_key(&finalized),
            };
            assert!(
                backend
                    .begin_read()
                    .unwrap()
                    .get(table, &key)
                    .unwrap()
                    .is_some(),
                "{table:?}: the row to damage is there"
            );
            let mut batch = backend.begin_write().unwrap();
            batch.put_batch(table, vec![(key, vec![0xFF])]).unwrap();
            batch.commit().unwrap();
            store.uncache_state(CacheKey::BlockState(finalized.root));

            assert_eq!(
                finalized_state_status(store).await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{table:?}"
            );
        }
    }

    /// A state that is not a lean one is answered `500`, not a panic.
    #[tokio::test]
    async fn test_get_latest_finalized_state_that_is_not_lean_is_a_500() {
        let store = test_utils::beacon_fixture(64).store;

        assert_eq!(
            finalized_state_status(store).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    mod blocks {
        use super::*;
        use ethlambda_storage::{StorageBackend as _, Table};
        use ethlambda_types::{
            primitives::{H256, HashTreeRoot as _},
            state::JustifiedSlots,
        };

        use crate::test_utils::{insert_block_raw, make_block};

        /// Build a store whose head state points back at `slot=1` via
        /// `historical_block_hashes`, with a real block stored at that slot
        /// as a finalized one is once its state is pruned: named by the
        /// canonical index, with no live-chain or state row.
        fn store_with_historical_block() -> (Store, H256) {
            let backend = Arc::new(InMemoryBackend::new());

            let target_block = make_block(1, H256::ZERO);
            let target_root = insert_block_raw(backend.as_ref(), &target_block);
            let mut batch = backend.begin_write().expect("write batch");
            let canonical = vec![(1u64.to_be_bytes().to_vec(), target_root.0.to_vec())];
            batch
                .put_batch(Table::BlockRoots, canonical)
                .expect("put canonical root");
            batch.commit().expect("commit");

            let mut anchor_state = create_test_state();
            anchor_state.slot = 2;
            anchor_state.latest_block_header.slot = 2;
            anchor_state.latest_block_header.parent_root = target_root;
            anchor_state.historical_block_hashes =
                vec![H256::ZERO, target_root].try_into().unwrap();
            anchor_state.justified_slots = JustifiedSlots::with_length(2).unwrap();

            let store =
                Store::from_anchor_state(backend, anchor_state, DEFAULT_MILLISECONDS_PER_SLOT);
            (store, target_root)
        }

        async fn send(app: axum::Router, uri: &str) -> axum::response::Response {
            app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap()
        }

        fn anchor_root_of(state: &ethlambda_types::state::State) -> H256 {
            let mut state = state.clone();
            state.latest_block_header.state_root = H256::ZERO;
            let state_root = state.hash_tree_root();
            state.latest_block_header.state_root = state_root;
            state.latest_block_header.hash_tree_root()
        }

        #[tokio::test]
        async fn get_block_by_root_returns_json() {
            let state = create_test_state();
            let anchor_root = anchor_root_of(&state);
            let backend = Arc::new(InMemoryBackend::new());
            let store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);
            let app = test_utils::test_api_router(store);

            let response = send(app, &format!("/lean/v0/blocks/0x{anchor_root:x}")).await;

            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

            assert_eq!(json["slot"], 0);
            assert_eq!(json["proposer_index"], 0);
            assert!(json["parent_root"].is_string());
            assert!(json["state_root"].is_string());
            assert!(json["body"]["attestations"].is_array());
        }

        #[tokio::test]
        async fn get_block_header_by_root_returns_json() {
            let state = create_test_state();
            let anchor_root = anchor_root_of(&state);
            let backend = Arc::new(InMemoryBackend::new());
            let store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);
            let app = test_utils::test_api_router(store);

            let response = send(app, &format!("/lean/v0/blocks/0x{anchor_root:x}/header")).await;

            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

            assert_eq!(json["slot"], 0);
            assert_eq!(json["proposer_index"], 0);
            assert!(json["body_root"].is_string());
        }

        /// A block parked for its parent has the rows an imported one has,
        /// and nothing has checked it: neither route serves it, by a root its
        /// sender chose.
        #[tokio::test]
        async fn a_block_never_imported_is_not_served() {
            let backend = Arc::new(InMemoryBackend::new());
            let store = Store::from_anchor_state(
                backend.clone(),
                create_test_state(),
                DEFAULT_MILLISECONDS_PER_SLOT,
            );
            let parked = insert_block_raw(backend.as_ref(), &make_block(7, H256([0xab; 32])));
            assert!(store.get_block(&parked).unwrap().is_some(), "the premise");

            for route in ["", "/header"] {
                let app = test_utils::test_api_router(store.clone());
                let uri = format!("/lean/v0/blocks/0x{parked:x}{route}");
                let response = send(app, &uri).await;
                assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
            }
        }

        #[tokio::test]
        async fn get_block_by_slot_returns_json() {
            let (store, _target_root) = store_with_historical_block();
            let app = test_utils::test_api_router(store);

            let response = send(app, "/lean/v0/blocks/1").await;

            assert_eq!(response.status(), StatusCode::OK);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

            assert_eq!(json["slot"], 1);
            assert!(json["body"]["attestations"].is_array());
        }

        #[tokio::test]
        async fn get_block_invalid_id_returns_400() {
            let state = create_test_state();
            let backend = Arc::new(InMemoryBackend::new());
            let store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);
            let app = test_utils::test_api_router(store);

            let response = send(app, "/lean/v0/blocks/not-a-valid-id").await;

            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn get_block_missing_root_returns_404() {
            let state = create_test_state();
            let backend = Arc::new(InMemoryBackend::new());
            let store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);
            let app = test_utils::test_api_router(store);

            let missing = format!("0x{}", "aa".repeat(32));
            let response = send(app, &format!("/lean/v0/blocks/{missing}")).await;

            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn get_block_missing_slot_returns_404() {
            let (store, _) = store_with_historical_block();
            let app = test_utils::test_api_router(store);

            let response = send(app, "/lean/v0/blocks/999").await;

            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn get_block_empty_slot_returns_404() {
            let (store, _) = store_with_historical_block();
            let app = test_utils::test_api_router(store);

            // Slot 0 in the test setup is H256::ZERO (empty).
            let response = send(app, "/lean/v0/blocks/0").await;

            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn test_get_latest_finalized_block() {
        use ethlambda_types::{
            beacon::containers::SignedBeaconBlock,
            block::{Block, BlockBody, MultiMessageAggregate, SignedBlock},
            checkpoint::Checkpoint,
            primitives::{H256, HashTreeRoot as _},
        };
        use libssz::SszEncode;

        let state = create_test_state();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);

        // Build a non-genesis signed block with empty body and empty proof blob.
        let block = Block {
            slot: 1,
            proposer_index: 0,
            parent_root: store
                .latest_finalized()
                .expect("latest finalized checkpoint exists")
                .root,
            state_root: H256::ZERO,
            body: BlockBody::default(),
        };
        let block_root = block.header().hash_tree_root();
        let signed_block = SignedBlock {
            message: block,
            proof: MultiMessageAggregate::default(),
        };

        // Persist the signed block and mark it as the latest finalized checkpoint.
        store
            .insert_signed_block(block_root, SignedBeaconBlock::Lean(signed_block.clone()))
            .expect("insert_signed_block should succeed");
        store
            .update_checkpoints(ForkCheckpoints::new(
                block_root,
                None,
                Some(Checkpoint {
                    root: block_root,
                    slot: 1,
                }),
            ))
            .expect("update_checkpoints should succeed");

        let expected_ssz = signed_block.to_ssz();

        let app = test_utils::test_api_router(store);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/lean/v0/blocks/finalized")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            SSZ_CONTENT_TYPE
        );

        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), expected_ssz.as_slice());
    }

    /// The same block, as JSON, when the caller asks for it by name.
    ///
    /// The default above stays SSZ and that is load-bearing:
    /// `bin/ethlambda/src/checkpoint_sync.rs` reads these bytes, and other
    /// clients' lean checkpoint sync may send no `Accept` at all. JSON here is
    /// opt-in, which is the opposite of the beacon surface's default.
    #[tokio::test]
    async fn the_lean_finalized_block_is_json_when_asked_for() {
        use ethlambda_types::{
            beacon::containers::SignedBeaconBlock,
            block::{Block, BlockBody, MultiMessageAggregate, SignedBlock},
            checkpoint::Checkpoint,
            primitives::{H256, HashTreeRoot as _},
        };

        let state = create_test_state();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);

        let block = Block {
            slot: 1,
            proposer_index: 0,
            parent_root: store
                .latest_finalized()
                .expect("latest finalized checkpoint exists")
                .root,
            state_root: H256::ZERO,
            body: BlockBody::default(),
        };
        let block_root = block.header().hash_tree_root();
        let signed_block = SignedBlock {
            message: block,
            proof: MultiMessageAggregate::default(),
        };
        store
            .insert_signed_block(block_root, SignedBeaconBlock::Lean(signed_block))
            .expect("insert_signed_block should succeed");
        store
            .update_checkpoints(ForkCheckpoints::new(
                block_root,
                None,
                Some(Checkpoint {
                    root: block_root,
                    slot: 1,
                }),
            ))
            .expect("update_checkpoints should succeed");

        let app = test_utils::test_api_router(store);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/lean/v0/blocks/finalized")
                    .header(header::ACCEPT, "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            JSON_CONTENT_TYPE
        );

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // Lean encodes integers bare. This is not the beacon surface, whose
        // every integer is a quoted decimal string.
        assert_eq!(json["message"]["slot"], 1);
        assert_eq!(json["message"]["proposer_index"], 0);
    }

    #[tokio::test]
    async fn test_get_latest_finalized_block_serves_genesis_with_placeholder_proof() {
        use ethlambda_types::block::{MultiMessageAggregate, SignedBlock};
        use libssz::SszEncode;

        // Genesis-anchored store: `init_store` writes the header + state but no
        // `BlockProof` (proof) row. `get_signed_block` synthesizes an empty
        // proof so peers can still receive the genesis block on BlocksByRoot;
        // the HTTP endpoint stays consistent and returns 200 rather than 404.
        let state = create_test_state();
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);

        // The body the endpoint serves must round-trip to a `SignedBlock`
        // matching the genesis header paired with the synthetic blank proof —
        // same shape `get_signed_block` builds in storage.
        let genesis_block = store
            .get_signed_block(
                &store
                    .latest_finalized()
                    .expect("latest finalized checkpoint exists")
                    .root,
            )
            .expect("genesis served via get_signed_block")
            .unwrap();
        let genesis_block = genesis_block.expect_lean();
        let expected = SignedBlock {
            message: genesis_block.message.clone(),
            proof: MultiMessageAggregate::default(),
        };
        let expected_ssz = expected.to_ssz();

        let app = test_utils::test_api_router(store);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/lean/v0/blocks/finalized")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            SSZ_CONTENT_TYPE
        );

        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), expected_ssz.as_slice());
    }
}
