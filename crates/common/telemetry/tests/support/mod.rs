//! Stand-in OTLP collectors for the measurement tests, and the optional dump
//! of what they received.
//!
//! Set `ETHLAMBDA_TELEMETRY_CAPTURE_DIR=<dir>` to have a test write every
//! `ExportLogsServiceRequest` body its collector received, as the exact wire
//! bytes, to `<dir>/<name>-<n>.pb`, for checks by external OTLP tooling.

#![allow(dead_code)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header::CONTENT_TYPE},
    response::IntoResponse,
    routing::post,
};
use ethlambda_telemetry::pq_events::{ContextChain, ExportSettings, Protocol, Record, otlp};
use prost::Message as _;

/// How the collector answers the next request carrying an event.
#[derive(Clone, Copy, Debug)]
pub enum Reply {
    /// A valid `partial_success` rejecting `n` records of the request.
    Reject(i64),
    /// A valid `partial_success` rejecting every record of the request.
    RejectAll,
    /// A zero-rejection warning.
    Warn,
    /// A rejected count larger than the request: an invalid acknowledgement.
    Malformed,
    /// HTTP 503: retryable.
    Unavailable,
    /// HTTP 500: a definite failure.
    Failed,
    /// No answer for longer than any test waits.
    Hang,
    /// A success with no body: gRPC status 0 and no message, or HTTP 200 and
    /// zero bytes, which acknowledges everything as protobuf.
    Empty,
    /// A success carrying another content type (none at all when `None`).
    ContentType(Option<&'static str>),
}

/// An OTLP/HTTP protobuf collector at `/v1/logs`.
#[derive(Default)]
pub struct Collector {
    /// The event names of every request, in arrival order.
    pub requests: Mutex<Vec<Vec<String>>>,
    /// Every request's body, as received.
    pub wire: Mutex<Vec<Vec<u8>>>,
    /// The records of every request, decoded.
    pub records: Mutex<Vec<Record>>,
    /// The answers still owed, by the first event name of a request.
    script: Mutex<HashMap<String, Vec<Reply>>>,
}

impl Collector {
    pub fn plan(&self, event: &str, replies: &[Reply]) {
        self.script
            .lock()
            .unwrap()
            .insert(event.to_owned(), replies.to_vec());
    }

    pub fn requests_with(&self, event: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|names| names.iter().any(|name| name == event))
            .count()
    }

    /// Every record received, deduplicated by `(process_id, event_seq)` and
    /// in sequence order.
    pub fn records(&self) -> Vec<Record> {
        let mut records = self.records.lock().unwrap().clone();
        records.sort_by(|a, b| (&a.process_id, a.event_seq).cmp(&(&b.process_id, b.event_seq)));
        records.dedup_by(|a, b| a.process_id == b.process_id && a.event_seq == b.event_seq);
        records
    }

    /// Write every request body to the capture directory, when one is set.
    pub fn dump(&self, name: &str) {
        dump(name, &self.wire.lock().unwrap());
    }
}

pub fn dump(name: &str, bodies: &[Vec<u8>]) {
    let Ok(dir) = std::env::var("ETHLAMBDA_TELEMETRY_CAPTURE_DIR") else {
        return;
    };
    std::fs::create_dir_all(&dir).unwrap();
    for (index, body) in bodies.iter().enumerate() {
        std::fs::write(format!("{dir}/{name}-{index:04}.pb"), body).unwrap();
    }
}

fn reply(state: &Collector, names: &[String]) -> Option<Reply> {
    let first = names.first().cloned().unwrap_or_default();
    state
        .script
        .lock()
        .unwrap()
        .get_mut(&first)
        .and_then(|replies| (!replies.is_empty()).then(|| replies.remove(0)))
}

fn names(request: &otlp::ExportLogsServiceRequest) -> Vec<String> {
    request
        .resource_logs
        .iter()
        .flat_map(|rl| &rl.scope_logs)
        .flat_map(|sl| &sl.log_records)
        .map(|record| record.event_name.clone())
        .collect()
}

fn response(reply: Option<Reply>, count: usize) -> Result<otlp::ExportLogsServiceResponse, u16> {
    let partial = |rejected: i64, message: &str| otlp::ExportLogsServiceResponse {
        partial_success: Some(otlp::ExportLogsPartialSuccess {
            rejected_log_records: rejected,
            error_message: message.into(),
        }),
    };
    match reply {
        None | Some(Reply::Hang | Reply::Empty | Reply::ContentType(_)) => {
            Ok(otlp::ExportLogsServiceResponse::default())
        }
        Some(Reply::Reject(n)) => Ok(partial(n, "rejected")),
        Some(Reply::RejectAll) => Ok(partial(count as i64, "rejected")),
        Some(Reply::Warn) => Ok(partial(0, "warning")),
        Some(Reply::Malformed) => Ok(partial(count as i64 + 1, "too many")),
        Some(Reply::Unavailable) => Err(503),
        Some(Reply::Failed) => Err(500),
    }
}

fn record(state: &Collector, body: &[u8]) -> (Vec<String>, Option<Reply>) {
    let request = otlp::ExportLogsServiceRequest::decode(body).unwrap();
    let names = names(&request);
    state.wire.lock().unwrap().push(body.to_vec());
    state
        .records
        .lock()
        .unwrap()
        .extend(otlp::decode_records_request(&request).unwrap());
    state.requests.lock().unwrap().push(names.clone());
    let reply = reply(state, &names);
    (names, reply)
}

/// Start an OTLP/HTTP protobuf collector; returns its endpoint.
pub async fn http_collector() -> (Arc<Collector>, String) {
    let state = Arc::new(Collector::default());
    let app = Router::new()
        .route(
            "/v1/logs",
            post(
                |State(state): State<Arc<Collector>>, body: Bytes| async move {
                    let (names, reply) = record(&state, body.as_ref());
                    if matches!(reply, Some(Reply::Hang)) {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    let mut headers = HeaderMap::new();
                    let content_type = match reply {
                        Some(Reply::ContentType(content_type)) => content_type,
                        _ => Some("application/x-protobuf"),
                    };
                    if let Some(content_type) = content_type {
                        headers.insert(CONTENT_TYPE, content_type.parse().unwrap());
                    }
                    if content_type.is_none() {
                        return StatusCode::OK.into_response();
                    }
                    match response(reply, names.len()) {
                        Ok(response) => {
                            (StatusCode::OK, headers, response.encode_to_vec()).into_response()
                        }
                        Err(status) => (StatusCode::from_u16(status).unwrap(), headers, Vec::new())
                            .into_response(),
                    }
                },
            ),
        )
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (state, format!("http://{addr}/v1/logs"))
}

/// Start an OTLP/gRPC collector over cleartext HTTP/2; returns its endpoint.
/// It accepts gzip-encoded messages, and records whether each was.
pub async fn grpc_collector() -> (Arc<Collector>, Arc<Mutex<Vec<bool>>>, String) {
    let state = Arc::new(Collector::default());
    let gzipped = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (server_state, server_gzipped) = (state.clone(), gzipped.clone());
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let (state, gzipped) = (server_state.clone(), server_gzipped.clone());
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let service = hyper::service::service_fn(
                    move |request: http::Request<hyper::body::Incoming>| {
                        let (state, gzipped) = (state.clone(), gzipped.clone());
                        async move {
                            assert_eq!(
                                request.uri().path(),
                                "/opentelemetry.proto.collector.logs.v1.LogsService/Export"
                            );
                            let is_gzip = request
                                .headers()
                                .get("grpc-encoding")
                                .and_then(|value| value.to_str().ok())
                                == Some("gzip");
                            let body = http_body_util::BodyExt::collect(request.into_body())
                                .await
                                .unwrap()
                                .to_bytes();
                            assert_eq!(body[0], u8::from(is_gzip));
                            let len =
                                u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
                            let payload = &body[5..5 + len];
                            let raw = if is_gzip {
                                use std::io::Read as _;
                                let mut decoder = flate2::read::GzDecoder::new(payload);
                                let mut out = Vec::new();
                                decoder.read_to_end(&mut out).unwrap();
                                out
                            } else {
                                payload.to_vec()
                            };
                            gzipped.lock().unwrap().push(is_gzip);
                            let (names, reply) = record(&state, &raw);
                            let (status, message) = match response(reply, names.len()) {
                                Ok(response) => ("0", response.encode_to_vec()),
                                Err(503) => ("14", Vec::new()),
                                Err(_) => ("13", Vec::new()),
                            };
                            let content_type = match reply {
                                Some(Reply::ContentType(content_type)) => content_type,
                                _ => Some("application/grpc+proto"),
                            };
                            let mut frame = Vec::new();
                            if status == "0" && !matches!(reply, Some(Reply::Empty)) {
                                frame.push(0);
                                frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
                                frame.extend_from_slice(&message);
                            }
                            let mut answer = http::Response::builder()
                                .status(200)
                                .header("grpc-status", status);
                            if let Some(content_type) = content_type {
                                answer = answer.header("content-type", content_type);
                            }
                            Ok::<_, std::convert::Infallible>(
                                answer
                                    .body(http_body_util::Full::new(Bytes::from(frame)))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
            });
        }
    });
    (state, gzipped, format!("http://{addr}"))
}

pub fn settings(endpoint: String, protocol: Protocol, service: &str) -> ExportSettings {
    ExportSettings::new(endpoint, protocol, "ethlambda-0", service)
}

/// A chain whose genesis was `ago` before now, with `slot`-long slots.
pub fn chain(ago: Duration, slot: Duration) -> (ContextChain, u64) {
    let genesis_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .saturating_sub(ago)
        .as_secs();
    (
        ContextChain {
            genesis_validators_root: [0x11; 32],
            genesis_time,
            slot_duration: slot,
            client_revision: "0123456789abcdef0123456789abcdef01234567".into(),
            deployment_ref: "ethlambda-0".into(),
        },
        genesis_time,
    )
}

pub async fn settle() {
    tokio::time::sleep(Duration::from_millis(150)).await;
}
