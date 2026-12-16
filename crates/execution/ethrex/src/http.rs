//! The execution JSON-RPC server: `eth_*`, `net_*` and `web3_*` for wallets and
//! tooling, answered by the embedded node.
//!
//! ethrex's own server (`bind_api`) builds a second RPC context of its own,
//! with its own sync manager and block executor, so it cannot share the one the
//! beacon node drives. This is the thin part of that server rebuilt over the
//! shared context: parse the JSON-RPC body, refuse a batch through ethrex's own
//! `validate_batch`, hand each request to its public `map_http_requests`, and
//! wrap the answer with its `rpc_response`. Namespace gating lives in
//! `map_http_requests` itself, which also refuses every `engine_*` method on
//! this port.
//!
//! Left out, compared with ethrex's server: WebSocket subscriptions, the
//! heap-profiling routes, and its permissive CORS layer, so a page in a
//! browser (a dapp, a web wallet) cannot call this server. Allowing every
//! origin on a node's RPC port is a choice for the operator to make, not one to
//! inherit silently.
//!
//! Kept as well: a request has [`BODY_READ_TIMEOUT`] to deliver its whole body
//! once its headers are in, and is answered `408` past it, as on ethrex's own
//! server. Without it, a body that trickles in would hold its connection and
//! its buffered bytes indefinitely. ethrex's server serves a batch's requests
//! up to 16 at a time; this one serves them one after another.
//!
//! Added: once shutdown begins, no request reaches the node. One arriving after
//! it (a body that finishes uploading late, say) is refused without dispatch,
//! and one still running is dropped, as it is when its client disconnects.
//! Graceful shutdown waits for open connections, but the store is flushed
//! without waiting for this server, so without this a stalled connection could
//! dispatch a request against a store that has already shut down.
//!
//! Kept: a server that fails stops the node, as ethrex's own does.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{FromRequest, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use ethrex_rpc::utils::{RpcRequest, RpcRequestId};
use ethrex_rpc::{
    RpcApiContext, RpcErr, RpcErrorMetadata, RpcRequestWrapper, map_http_requests, rpc_response,
    validate_batch,
};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

/// How long a request has to deliver its whole body once its headers are in:
/// ethrex's own `PUBLIC_BODY_READ_TIMEOUT`, which `ethrex-rpc` keeps private.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Binds `addr` and serves the execution JSON-RPC API on it until `cancel`
/// fires, or cancels it on failing (see the module docs).
///
/// The bind happens here, before the serve task is spawned, so a port that is
/// taken fails node startup with a clear error instead of dying in the
/// background.
pub(crate) async fn spawn(
    addr: SocketAddr,
    context: RpcApiContext,
    tracker: &tokio_util::task::TaskTracker,
    cancel: CancellationToken,
) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let router = router(context, cancel.clone(), BODY_READ_TIMEOUT);
    info!(%bound, "Execution JSON-RPC server listening");
    tracker.spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(cancel.clone().cancelled_owned())
            .await
            .inspect_err(|err| {
                error!(%err, "Execution JSON-RPC server failed; stopping the node");
                cancel.cancel();
            })
    });
    Ok(bound)
}

/// What every request handler gets: the node's context, the token whose
/// cancellation starts its shutdown, and how long a body may take to arrive.
#[derive(Clone)]
struct ServerState {
    context: RpcApiContext,
    shutdown: CancellationToken,
    body_read_timeout: Duration,
}

fn router(
    context: RpcApiContext,
    shutdown: CancellationToken,
    body_read_timeout: Duration,
) -> Router {
    let state = ServerState {
        context,
        shutdown,
        body_read_timeout,
    };
    Router::new().route("/", post(handle)).with_state(state)
}

async fn handle(State(state): State<ServerState>, request: Request) -> Response {
    let read = String::from_request(request, &());
    let body = match tokio::time::timeout(state.body_read_timeout, read).await {
        Ok(Ok(body)) => body,
        // Not UTF-8, or over axum's body limit: the same rejection the body
        // extractor gave before the timeout wrapped it.
        Ok(Err(rejection)) => return rejection.into_response(),
        Err(_) => {
            let error = RpcErr::InvalidRequest(format!(
                "request body not received within {} seconds",
                state.body_read_timeout.as_secs_f64()
            ));
            let refusal = serde_json::json!({
                "id": null,
                "jsonrpc": "2.0",
                "error": RpcErrorMetadata::from(error),
            });
            return (StatusCode::REQUEST_TIMEOUT, Json(refusal)).into_response();
        }
    };
    serve(&state, &body).await.into_response()
}

/// Answers a JSON-RPC body: one request or a batch.
async fn serve(state: &ServerState, body: &str) -> Json<Value> {
    let wrapper: RpcRequestWrapper = match serde_json::from_str(body) {
        Ok(wrapper) => wrapper,
        Err(_) => {
            return Json(envelope(
                RpcRequestId::String(String::new()),
                Err(RpcErr::ServerError("Invalid request body".to_string())),
            ));
        }
    };

    // An empty batch, one past ethrex's size cap (which the wrapper stops
    // parsing at), or one asking for too many `eth_getProof` keys in total: the
    // same refusals, with the same errors, as ethrex's own server.
    if let Some(refusal) = validate_batch(&wrapper) {
        return Json(refusal);
    }

    match wrapper {
        RpcRequestWrapper::Single(request) => {
            let answer = dispatch(&request, state).await;
            Json(envelope(request.id, answer))
        }
        RpcRequestWrapper::Multiple(requests) => {
            let mut answers = Vec::with_capacity(requests.len());
            for request in requests {
                let answer = dispatch(&request, state).await;
                answers.push(envelope(request.id, answer));
            }
            Json(Value::Array(answers))
        }
    }
}

/// Answers one request, unless shutdown has begun: then the request is refused
/// without reaching the node, and a handler still running when it begins is
/// dropped (see the module docs).
async fn dispatch(request: &RpcRequest, state: &ServerState) -> Result<Value, RpcErr> {
    let refusal = || Err(RpcErr::ServerError("the node is shutting down".to_string()));
    if state.shutdown.is_cancelled() {
        return refusal();
    }
    let call = map_http_requests(request, state.context.clone());
    state
        .shutdown
        .run_until_cancelled(call)
        .await
        .unwrap_or_else(refusal)
}

/// A JSON-RPC response object for one request.
fn envelope(id: RpcRequestId, answer: Result<Value, RpcErr>) -> Value {
    // `rpc_response` only fails to serialize its own envelope types, which hold
    // nothing that cannot be serialized.
    rpc_response(id, answer).expect("a JSON-RPC envelope always serializes")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use clap::Parser;

    use super::*;
    use crate::EthrexArgs;

    #[derive(Parser)]
    struct Harness {
        #[command(flatten)]
        ethrex: EthrexArgs,
    }

    /// An embedded node on an in-memory store, with devp2p off.
    async fn memory_node() -> crate::EmbeddedEthrex {
        let genesis =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/genesis-osaka.json");
        let genesis = genesis.to_str().expect("a UTF-8 fixture path");
        let argv = [
            "ethlambda",
            "--ethrex.datadir",
            "memory",
            "--ethrex.network",
            genesis,
            "--ethrex.syncmode",
            "full",
        ];
        let args = Harness::try_parse_from(argv).expect("valid flags").ethrex;
        let mut config = args
            .resolve(Path::new("unused"), "unused")
            .expect("the flags name every derived value");
        config.options.p2p_disabled = true;
        crate::start(config)
            .await
            .expect("the embedded node starts")
    }

    /// The refusal itself, with no socket and no timing: a request is
    /// dispatched until the token is cancelled, and refused from then on.
    #[tokio::test(flavor = "multi_thread")]
    async fn dispatch_refuses_once_shutdown_has_begun() {
        let node = memory_node().await;
        let state = ServerState {
            context: node.rpc_context(),
            shutdown: CancellationToken::new(),
            body_read_timeout: BODY_READ_TIMEOUT,
        };
        let request: RpcRequest = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": [],
        }))
        .expect("a request");

        let answer = dispatch(&request, &state).await;
        assert!(answer.is_ok(), "dispatched before shutdown begins");

        state.shutdown.cancel();
        let refused = dispatch(&request, &state).await;
        assert!(
            matches!(
                &refused,
                Err(RpcErr::ServerError(message)) if message == "the node is shutting down"
            ),
            "refused once shutdown has begun"
        );

        node.shutdown().await.expect("the store flushes");
    }

    /// A body that stops arriving is answered `408` once the read window
    /// closes, without being dispatched, while one that arrives in time is
    /// served. Over a real socket, with a short window so the test does not
    /// wait out the production one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_that_stops_arriving_is_refused_once_the_window_closes() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let node = memory_node().await;
        let shutdown = CancellationToken::new();
        let window = Duration::from_millis(300);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("a bound address");
        let app = router(node.rpc_context(), shutdown.clone(), window);
        let stopped = shutdown.clone().cancelled_owned();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(stopped)
                .await
        });
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#;
        let ask = |sent: &'static str| async move {
            let mut stream = tokio::net::TcpStream::connect(addr)
                .await
                .expect("connects");
            let head = format!(
                "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{sent}",
                body.len()
            );
            stream
                .write_all(head.as_bytes())
                .await
                .expect("sends the request");
            let mut response = String::new();
            tokio::time::timeout(
                Duration::from_secs(10),
                stream.read_to_string(&mut response),
            )
            .await
            .expect("the server answers and closes the connection")
            .expect("reads the answer");
            response
        };

        let stalled = ask(&body[..10]).await;
        assert!(stalled.starts_with("HTTP/1.1 408"), "{stalled}");
        assert!(stalled.contains("request body not received"), "{stalled}");
        assert!(!stalled.contains("\"result\""), "{stalled}");

        let served = ask(body).await;
        assert!(served.starts_with("HTTP/1.1 200"), "{served}");
        assert!(served.contains("\"result\""), "{served}");

        shutdown.cancel();
        server
            .await
            .expect("the server task joins")
            .expect("the server stops cleanly");
        node.shutdown().await.expect("the store flushes");
    }
}
