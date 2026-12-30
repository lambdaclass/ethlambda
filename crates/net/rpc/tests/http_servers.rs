//! What [`ethlambda_rpc::start_http_servers`] serves, and how it stops.
//!
//! With no API router, the difference from the `Some(api_router)` case has to
//! be exactly "the API is absent", with the metrics and debug routers still
//! up. No caller in the binary passes `None` any more: `ethlambda node` serves
//! the lean API through `start_rpc_server`, and `ethlambda beacon` its own
//! Beacon API through `start_beacon_rpc_server`. The tests below also pin that
//! the Beacon API router answers `/eth/v1` and is a `404` on `/lean/v0`, and
//! that shutdown is not held up by a connected event stream or a stalled
//! response. The server tests bind a real socket, because binding is the part
//! that differs and a router-level `oneshot` would not exercise it; the router
//! check is a `oneshot`, since it asks only what the router routes.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use ethlambda_rpc::{RpcConfig, start_http_servers};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// `N` ports nothing is listening on, from ephemeral binds that are then
/// released. Racy in principle; the window is one test's worth of microseconds
/// and the alternative is threading the bound address back out of
/// `start_http_servers` for the tests' sake alone.
///
/// Every probe stays bound until all the ports are read, so the `N` are
/// distinct: probing one at a time, the OS could hand out again the port the
/// previous probe had just released.
async fn free_ports<const N: usize>() -> [u16; N] {
    let mut probes = Vec::with_capacity(N);
    for _ in 0..N {
        let probe = TcpListener::bind(SocketAddr::new(LOCALHOST, 0))
            .await
            .expect("an ephemeral port is available");
        probes.push(probe);
    }
    std::array::from_fn(|i| {
        probes[i]
            .local_addr()
            .expect("the probe socket has an addr")
            .port()
    })
}

/// One port nothing is listening on; see [`free_ports`].
async fn free_port() -> u16 {
    let [port] = free_ports().await;
    port
}

/// GET `path`, retrying the connect until the server is accepting.
///
/// `start_http_servers` binds inside the spawned task, so there is no moment
/// the caller can await before the socket exists.
async fn get(port: u16, path: &str) -> String {
    for _ in 0..100 {
        let Ok(mut stream) = TcpStream::connect(SocketAddr::new(LOCALHOST, port)).await else {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("the request writes");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("the response reads");
        return String::from_utf8_lossy(&response).to_string();
    }
    panic!("the server never accepted a connection on port {port}");
}

/// The status line of an HTTP response, e.g. `HTTP/1.1 200 OK`.
fn status_line(response: &str) -> &str {
    response.lines().next().unwrap_or("").trim_end()
}

#[tokio::test]
async fn with_no_api_router_metrics_alone_are_served_on_the_metrics_port() {
    let [port, api_port] = free_ports().await;
    let shutdown = CancellationToken::new();
    let config = RpcConfig {
        http_address: LOCALHOST,
        metrics_address: LOCALHOST,
        // Deliberately different from `metrics_port`: with no API router this
        // must not be bound at all, which the assertion below pins.
        api_port,
        metrics_port: port,
        version: "ethlambda/test",
        heap_profiling: false,
    };

    let served = tokio::spawn(start_http_servers(config.clone(), None, shutdown.clone()));

    // Metrics: the whole reason `beacon` serves anything at all.
    assert!(
        status_line(&get(port, "/metrics").await).contains("200"),
        "/metrics must be served"
    );
    // Heap dumps only where the operator asked for them.
    assert!(
        status_line(&get(port, "/debug/jemalloc/heap").await).contains("404"),
        "no heap dump may be served by default"
    );
    // The lean API must not be reachable: there is no `Store` behind it here.
    assert!(
        status_line(&get(port, "/lean/v0/health").await).contains("404"),
        "no lean route may be served without an API router"
    );

    // `api_port` is not merely unused, it is never bound: a fresh listener on
    // it must succeed.
    TcpListener::bind(SocketAddr::new(LOCALHOST, config.api_port))
        .await
        .expect("api_port must be free when no API router is supplied");

    shutdown.cancel();
    served
        .await
        .expect("the server task joins")
        .expect("the server exits cleanly on shutdown");
}

/// The heap dump route is mounted on the metrics port once asked for. What it
/// answers depends on the platform and on how the process was started, but it
/// is there.
#[tokio::test]
async fn heap_dumps_are_served_once_asked_for() {
    let port = free_port().await;
    let shutdown = CancellationToken::new();
    let config = RpcConfig {
        http_address: LOCALHOST,
        metrics_address: LOCALHOST,
        api_port: port,
        metrics_port: port,
        version: "ethlambda/test",
        heap_profiling: true,
    };
    let served = tokio::spawn(start_http_servers(config, None, shutdown.clone()));

    assert!(!status_line(&get(port, "/debug/jemalloc/heap").await).contains("404"));

    shutdown.cancel();
    served
        .await
        .expect("the server task joins")
        .expect("the server exits cleanly on shutdown");
}

#[tokio::test]
async fn a_cancelled_token_stops_the_server() {
    let port = free_port().await;
    let shutdown = CancellationToken::new();
    let config = RpcConfig {
        http_address: LOCALHOST,
        metrics_address: LOCALHOST,
        api_port: port,
        metrics_port: port,
        version: "ethlambda/test",
        heap_profiling: false,
    };

    let served = tokio::spawn(start_http_servers(config, None, shutdown.clone()));
    assert!(status_line(&get(port, "/metrics").await).contains("200"));

    shutdown.cancel();
    // Without graceful shutdown wired up this hangs rather than failing, so
    // bound it: `run_beacon` parking on `pending()` is what this guards.
    tokio::time::timeout(Duration::from_secs(5), served)
        .await
        .expect("the server stops within five seconds of cancellation")
        .expect("the server task joins")
        .expect("the server exits cleanly");
}

/// The beacon router answers where the lean one used to, and does **not**
/// serve `/lean/v0`.
///
/// That absence is the point of the whole surface: the lean handlers read
/// metadata keys and state variants a beacon directory never carries, so
/// before this existed a beacon node's `--api-port` answered lean questions
/// by panicking the request. A 404 is the honest answer for a chain that is
/// not running.
#[tokio::test]
async fn the_beacon_router_replaces_the_lean_one() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt as _;

    let router =
        ethlambda_rpc::build_beacon_api_router(beacon_store(), "ethlambda/test", "peer".into())
            .layer(axum::Extension(
                ethlambda_blockchain::SyncStatusController::default(),
            ));

    let beacon = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/eth/v1/node/version")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(beacon.status(), axum::http::StatusCode::OK);

    let lean = router
        .oneshot(
            Request::builder()
                .uri("/lean/v0/node/syncing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        lean.status(),
        axum::http::StatusCode::NOT_FOUND,
        "a beacon node must not serve the lean surface off a beacon store"
    );
}

/// A subscriber left connected to `/eth/v1/events` does not hold up shutdown,
/// with the API and metrics routers merged onto one listener.
///
/// Graceful shutdown waits for every in-flight response, and an event stream
/// never finishes on its own: before the streams ended on the shutdown token, a
/// node with any SSE client attached (a validator client, contributoor) hung on
/// SIGINT until the client disconnected.
#[tokio::test]
async fn a_connected_event_stream_does_not_hold_up_shutdown() {
    let port = free_port().await;
    assert_an_event_stream_ends_on_shutdown(port, port).await;
}

/// The same with the API and metrics routers on two listeners, the default
/// ports' shape, which starts two servers rather than one.
#[tokio::test]
async fn a_connected_event_stream_does_not_hold_up_shutdown_on_separate_ports() {
    let [api_port, metrics_port] = free_ports().await;
    assert_an_event_stream_ends_on_shutdown(api_port, metrics_port).await;
}

/// Opens `/eth/v1/events` on `api_port`, cancels the shutdown token, and
/// checks the servers stop.
///
/// The bound is well under the servers' drain timeout, so it is the stream
/// ending on the signal that lets them stop, not the servers giving up on it.
async fn assert_an_event_stream_ends_on_shutdown(api_port: u16, metrics_port: u16) {
    let shutdown = CancellationToken::new();
    let config = RpcConfig {
        http_address: LOCALHOST,
        metrics_address: LOCALHOST,
        api_port,
        metrics_port,
        version: "ethlambda/test",
        heap_profiling: false,
    };
    // Kept alive for the whole test, so the channel never closes and only the
    // shutdown token can end the stream.
    let events = ethlambda_blockchain::EventBus::new(16);
    let router =
        ethlambda_rpc::build_beacon_api_router(beacon_store(), "ethlambda/test", "peer".into())
            .layer(axum::Extension(events.clone()));
    let served = tokio::spawn(start_http_servers(config, Some(router), shutdown.clone()));

    // Wait for both listeners to accept, then subscribe.
    assert!(status_line(&get(metrics_port, "/metrics").await).contains("200"));
    assert!(status_line(&get(api_port, "/eth/v1/node/version").await).contains("200"));
    let mut stream = TcpStream::connect(SocketAddr::new(LOCALHOST, api_port))
        .await
        .expect("the server accepts");
    stream
        .write_all(b"GET /eth/v1/events?topics=head HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("the request writes");
    let mut head = vec![0; 1024];
    let read = stream.read(&mut head).await.expect("the headers read");
    assert!(
        String::from_utf8_lossy(&head[..read]).starts_with("HTTP/1.1 200"),
        "the event stream opens"
    );

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), served)
        .await
        .expect("the servers stop promptly despite the open stream")
        .expect("the server task joins")
        .expect("the server exits cleanly");
}

/// A response that never finishes does not hold up shutdown either.
///
/// The event streams end on the shutdown signal, but any response can stall
/// for as long as its client stops reading, and axum's graceful shutdown waits
/// for it with no limit. The server stops waiting after its drain timeout.
#[tokio::test]
async fn a_response_that_never_finishes_does_not_hold_up_shutdown() {
    use axum::body::{Body, Bytes};
    use std::convert::Infallible;

    let port = free_port().await;
    let shutdown = CancellationToken::new();
    let config = RpcConfig {
        http_address: LOCALHOST,
        metrics_address: LOCALHOST,
        api_port: port,
        metrics_port: port,
        version: "ethlambda/test",
        heap_profiling: false,
    };
    // A body that never yields and never ends, standing in for a client that
    // stopped reading: nothing here knows about the shutdown signal.
    let stalled = axum::routing::get(|| async {
        Body::from_stream(futures_util::stream::pending::<Result<Bytes, Infallible>>())
    });
    let router = axum::Router::new().route("/stalled", stalled);
    let served = tokio::spawn(start_http_servers(config, Some(router), shutdown.clone()));

    assert!(status_line(&get(port, "/metrics").await).contains("200"));
    let mut stream = TcpStream::connect(SocketAddr::new(LOCALHOST, port))
        .await
        .expect("the server accepts");
    stream
        .write_all(b"GET /stalled HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("the request writes");
    let mut head = vec![0; 1024];
    let read = stream.read(&mut head).await.expect("the headers read");
    assert!(
        String::from_utf8_lossy(&head[..read]).starts_with("HTTP/1.1 200"),
        "the stalled response has started"
    );

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(30), served)
        .await
        .expect("the server stops waiting on the stalled response")
        .expect("the server task joins")
        .expect("the server exits cleanly");
}

/// A beacon `Store` anchored at a phase0 block, enough for the beacon router
/// to build.
fn beacon_store() -> ethlambda_storage::Store {
    use ethlambda_types::beacon::{
        config::Config,
        containers::{SignedBeaconBlock, phase0},
        primitives::Root,
    };

    const GENESIS_TIME: u64 = 1_606_824_023;
    let slot = 64;

    let block = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
        message: phase0::BeaconBlock {
            slot,
            proposer_index: 0,
            parent_root: Root::ZERO,
            state_root: Root::ZERO,
            body: phase0::BeaconBlockBody::default(),
        },
        signature: Default::default(),
    });
    let root = block.message_hash_tree_root();

    let mut store = ethlambda_storage::Store::init_beacon(
        std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::default()),
        GENESIS_TIME,
        Config::mainnet(),
        root,
        ethlambda_types::checkpoint::Checkpoint { root, slot },
        slot,
    );
    store
        .insert_signed_block(root, block)
        .expect("insert anchor block");

    store
}
