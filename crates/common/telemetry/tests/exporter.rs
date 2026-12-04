//! The exporter against a scripted OTLP/HTTP collector: one context per
//! family, the partial-success rules for contexts, re-announcement after a
//! failure (one family's on a definite one, every family's on a transport
//! failure), bounded retries and the shutdown deadline, which cuts off the
//! drain and any export in flight (`spec/exporter-health.md`).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header::CONTENT_TYPE},
    response::IntoResponse,
    routing::post,
};
use ethlambda_telemetry::pq_events::{Config, FamilyCounters, Mode, Protocol, Recorder, otlp};
use prost::Message as _;
use serde_json::json;

/// How the collector answers the next request carrying an event.
#[derive(Clone, Copy)]
enum Reply {
    /// A valid `partial_success` rejecting every record of the request.
    RejectAll,
    /// HTTP 503: retryable.
    Unavailable,
    /// HTTP 500: a definite failure.
    Failed,
    /// No answer for longer than any test waits.
    Hang,
}

#[derive(Default)]
struct Collector {
    /// The event names of every request, in arrival order.
    requests: Mutex<Vec<Vec<String>>>,
    /// The answers still owed, by the first event name of a request.
    script: Mutex<HashMap<String, Vec<Reply>>>,
}

impl Collector {
    fn plan(&self, event: &str, replies: &[Reply]) {
        self.script
            .lock()
            .unwrap()
            .insert(event.to_owned(), replies.to_vec());
    }

    fn requests_with(&self, event: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|names| names.iter().any(|name| name == event))
            .count()
    }
}

async fn collector() -> (Arc<Collector>, String) {
    let state = Arc::new(Collector::default());
    let app = Router::new()
        .route(
            "/v1/logs",
            post(
                |State(state): State<Arc<Collector>>, body: Bytes| async move {
                    let request = otlp::ExportLogsServiceRequest::decode(body.as_ref()).unwrap();
                    let names: Vec<String> = request
                        .resource_logs
                        .iter()
                        .flat_map(|rl| &rl.scope_logs)
                        .flat_map(|sl| &sl.log_records)
                        .map(|record| record.event_name.clone())
                        .collect();
                    let first = names.first().cloned().unwrap_or_default();
                    let count = names.len();
                    state.requests.lock().unwrap().push(names);
                    let reply = state
                        .script
                        .lock()
                        .unwrap()
                        .get_mut(&first)
                        .and_then(|replies| (!replies.is_empty()).then(|| replies.remove(0)));
                    let mut headers = HeaderMap::new();
                    headers.insert(CONTENT_TYPE, "application/x-protobuf".parse().unwrap());
                    let response = match reply {
                        Some(Reply::Unavailable) => {
                            return (StatusCode::SERVICE_UNAVAILABLE, headers, Vec::new())
                                .into_response();
                        }
                        Some(Reply::Failed) => {
                            return (StatusCode::INTERNAL_SERVER_ERROR, headers, Vec::new())
                                .into_response();
                        }
                        Some(Reply::Hang) => {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            otlp::ExportLogsServiceResponse::default()
                        }
                        Some(Reply::RejectAll) => otlp::ExportLogsServiceResponse {
                            partial_success: Some(otlp::ExportLogsPartialSuccess {
                                rejected_log_records: count as i64,
                                error_message: "rejected".into(),
                            }),
                        },
                        None => otlp::ExportLogsServiceResponse::default(),
                    };
                    (StatusCode::OK, headers, response.encode_to_vec()).into_response()
                },
            ),
        )
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (state, format!("http://{addr}/v1/logs"))
}

fn config(endpoint: String, cl: bool) -> Config {
    let mut config = Config::new_for_test(
        endpoint,
        Protocol::HttpProtobuf,
        "node-a",
        "ethlambda-bn",
        json!({ "network": "test" }),
    )
    .unwrap();
    if cl {
        config = config
            .with_cl_context("ethlambda-bn-cl", json!({ "chain": "test" }))
            .unwrap();
    }
    config.flush_interval = Duration::from_millis(20);
    config
}

fn emit(recorder: &Recorder, event: &'static str) -> bool {
    let at = recorder.point();
    recorder.emit(event, &at, Mode::Production, json!({ "n": 1 }))
}

fn counters(recorder: &Recorder, event: &str) -> FamilyCounters {
    recorder
        .snapshot()
        .families
        .into_iter()
        .find(|(name, _)| *name == event)
        .unwrap()
        .1
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(150)).await;
}

#[tokio::test]
async fn a_context_rejected_by_a_partial_response_is_not_sent_again() {
    let (collector, endpoint) = collector().await;
    collector.plan("pq.context", &[Reply::RejectAll]);
    let recorder = Recorder::start(config(endpoint, false)).unwrap();
    settle().await;
    assert!(emit(&recorder, "pq.aggregate_received"));
    settle().await;
    assert!(emit(&recorder, "pq.aggregate_received"));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    // Sent once, its rejection counted once, and its family's records still
    // went out: a partial response schedules no retry.
    assert_eq!(collector.requests_with("pq.context"), 1);
    let context = counters(&recorder, "pq.context");
    assert_eq!((context.export_rejected, context.dropped), (1, 1));
    assert_eq!(
        counters(&recorder, "pq.aggregate_received").export_unconfirmed,
        2
    );
    assert_eq!(recorder.snapshot().export_errors, 0);
}

#[tokio::test]
async fn a_cl_only_recorder_announces_no_pq_context_and_takes_no_pq_record() {
    let (collector, endpoint) = collector().await;
    let recorder = Recorder::start(config(endpoint, true).without_pq_context().unwrap()).unwrap();
    assert!(emit(&recorder, "eth.cl.object_received"));
    assert!(!emit(&recorder, "pq.aggregate_received"));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    assert_eq!(collector.requests_with("pq.context"), 0);
    assert_eq!(collector.requests_with("eth.cl.context"), 1);
    assert_eq!(
        counters(&recorder, "eth.cl.object_received").export_unconfirmed,
        1
    );
    assert_eq!(counters(&recorder, "pq.aggregate_received").generated, 0);
}

#[tokio::test]
async fn a_failure_re_announces_only_the_failed_familys_context() {
    let (collector, endpoint) = collector().await;
    let recorder = Recorder::start(config(endpoint, true)).unwrap();
    settle().await;
    collector.plan("pq.aggregate_received", &[Reply::Failed]);
    assert!(emit(&recorder, "pq.aggregate_received"));
    settle().await;
    assert!(emit(&recorder, "pq.aggregate_received"));
    assert!(emit(&recorder, "eth.cl.object_received"));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    assert_eq!(collector.requests_with("pq.context"), 2);
    assert_eq!(collector.requests_with("eth.cl.context"), 1);
    let received = counters(&recorder, "pq.aggregate_received");
    assert_eq!((received.dropped, received.export_unconfirmed), (1, 1));
    assert_eq!(
        counters(&recorder, "eth.cl.object_received").export_unconfirmed,
        1
    );
}

#[tokio::test]
async fn a_retryable_failure_is_retried_and_delivered() {
    let (collector, endpoint) = collector().await;
    let recorder = Recorder::start(config(endpoint, false)).unwrap();
    settle().await;
    collector.plan("pq.aggregate_received", &[Reply::Unavailable]);
    assert!(emit(&recorder, "pq.aggregate_received"));
    assert!(recorder.shutdown(Duration::from_secs(5)).await);

    // Two calls carried the record: the failed one is counted, nothing lost.
    assert_eq!(collector.requests_with("pq.aggregate_received"), 2);
    assert_eq!(recorder.snapshot().export_errors, 1);
    let received = counters(&recorder, "pq.aggregate_received");
    assert_eq!((received.dropped, received.export_unconfirmed), (0, 1));
}

#[tokio::test]
async fn shutdown_counts_what_its_deadline_cuts_off() {
    let (collector, endpoint) = collector().await;
    // No tick before shutdown but the first, which announces the context:
    // the records go out in the drain, against its deadline.
    let mut config = config(endpoint, false);
    config.flush_interval = Duration::from_secs(60);
    let recorder = Recorder::start(config).unwrap();
    settle().await;
    collector.plan("pq.aggregate_received", &[Reply::Hang]);
    for _ in 0..3 {
        assert!(emit(&recorder, "pq.aggregate_received"));
    }
    // The drain gives up at its deadline and accounts for every record
    // before shutdown returns.
    assert!(recorder.shutdown(Duration::from_millis(300)).await);
    let received = counters(&recorder, "pq.aggregate_received");
    assert_eq!(received.generated, 3);
    assert_eq!((received.dropped, received.export_unconfirmed), (3, 0));
    assert_eq!(recorder.snapshot().export_errors, 1);
}

#[tokio::test]
async fn a_transport_failure_re_announces_every_familys_context() {
    let (collector, endpoint) = collector().await;
    let recorder = Recorder::start(config(endpoint, true)).unwrap();
    settle().await;
    // The first call and both retries fail retryably: the transport is down
    // for every family, not just the one whose records were in flight.
    collector.plan(
        "pq.aggregate_received",
        &[Reply::Unavailable, Reply::Unavailable, Reply::Unavailable],
    );
    assert!(emit(&recorder, "pq.aggregate_received"));
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert!(emit(&recorder, "pq.aggregate_received"));
    assert!(emit(&recorder, "eth.cl.object_received"));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    assert_eq!(collector.requests_with("pq.context"), 2);
    assert_eq!(collector.requests_with("eth.cl.context"), 2);
    let received = counters(&recorder, "pq.aggregate_received");
    assert_eq!((received.dropped, received.export_unconfirmed), (1, 1));
    assert_eq!(recorder.snapshot().export_errors, 3);
}

#[tokio::test]
async fn shutdown_cuts_off_an_export_already_in_flight() {
    let (collector, endpoint) = collector().await;
    let recorder = Recorder::start(config(endpoint, false)).unwrap();
    settle().await;
    collector.plan("pq.aggregate_received", &[Reply::Hang]);
    for _ in 0..3 {
        assert!(emit(&recorder, "pq.aggregate_received"));
    }
    // A tick's flush takes the records and hangs on the collector before
    // shutdown is asked for.
    settle().await;
    assert_eq!(collector.requests_with("pq.aggregate_received"), 1);
    // The flush in flight is cut off at the deadline, so shutdown completes
    // with every record accounted for.
    assert!(recorder.shutdown(Duration::from_millis(300)).await);
    let received = counters(&recorder, "pq.aggregate_received");
    assert_eq!(received.generated, 3);
    assert_eq!((received.dropped, received.export_unconfirmed), (3, 0));
    // The call the deadline cut off is a failed call.
    assert_eq!(recorder.snapshot().export_errors, 1);
}
