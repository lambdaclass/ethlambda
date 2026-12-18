//! The exporter against scripted OTLP collectors over both transports: one
//! context per profile, the structured acknowledgement rules (full, warning,
//! partial and total rejection, malformed counts), re-announcement after a
//! failure (one profile's on a definite one, every profile's on a transport
//! failure), bounded retries, queue overflow, an unreachable collector, and
//! the shutdown deadline, which cuts off the drain and any export in flight
//! (`spec/exporter-health.md`).

mod support;

use std::time::{Duration, Instant};

use ethlambda_telemetry::pq_events::{
    ChainClock, Config, Context, Event, FamilyCounters, Profile, Protocol, Recorder, cl, orbit,
};
use serde_json::json;
use support::{Reply, chain, grpc_collector, http_collector, settings, settle};

const SLOT: Duration = Duration::from_secs(4);

fn config(endpoint: String, protocol: Protocol, profiles: &[Profile]) -> Config {
    let (chain, genesis_time) = chain(Duration::from_secs(60), SLOT);
    let contexts = profiles
        .iter()
        .map(|profile| {
            let data = match profile {
                Profile::Cl => cl::context_data(&chain, true),
                Profile::Orbit => orbit::context_data(
                    &chain,
                    [1, 2, 3, 4],
                    &orbit::SignatureLimits {
                        total: 1024,
                        orbit: 128,
                        attester_slashing: 128,
                        xmss_signature_bytes: 2264,
                    },
                    ethlambda_telemetry::pq_events::Role::BeaconNode,
                ),
                Profile::Attestation | Profile::Ptc => unreachable!("not used here"),
            };
            Context::new(*profile, format!("ctx-{}", profile.selector()), data)
        })
        .collect();
    let mut config = Config::new(
        settings(endpoint, protocol, "ethlambda-bn"),
        contexts,
        ChainClock::new(genesis_time, SLOT),
        None,
    )
    .unwrap();
    config.flush_interval = Duration::from_millis(20);
    config
}

fn emit(recorder: &Recorder, event: Event, profile: Profile) -> bool {
    let at = recorder.point();
    recorder.emit(event, profile, &at, json!({ "n": 1 }))
}

fn counters(recorder: &Recorder, event: Event) -> FamilyCounters {
    recorder.snapshot().event(event).clone()
}

#[tokio::test]
async fn a_context_rejected_by_a_partial_response_is_not_sent_again() {
    let (collector, endpoint) = http_collector().await;
    collector.plan("eth.cl.context", &[Reply::RejectAll]);
    let recorder =
        Recorder::start(config(endpoint, Protocol::HttpProtobuf, &[Profile::Cl])).unwrap();
    settle().await;
    assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
    settle().await;
    assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    // Sent once, its rejection counted once, and its profile's records still
    // went out: a partial response schedules no retry.
    assert_eq!(collector.requests_with("eth.cl.context"), 1);
    let context = counters(&recorder, Event::ClContext);
    assert_eq!((context.export_rejected, context.dropped), (1, 1));
    assert_eq!(
        counters(&recorder, Event::ClObjectReceived).export_unconfirmed,
        2
    );
    assert_eq!(recorder.snapshot().export_errors, 0);
}

#[tokio::test]
async fn a_recorder_takes_records_only_for_the_profiles_it_announced() {
    let (collector, endpoint) = http_collector().await;
    let recorder =
        Recorder::start(config(endpoint, Protocol::HttpProtobuf, &[Profile::Orbit])).unwrap();
    assert!(emit(
        &recorder,
        Event::OrbitBlockVerification,
        Profile::Orbit
    ));
    assert!(!emit(&recorder, Event::ClObjectReceived, Profile::Cl));
    assert!(!emit(
        &recorder,
        Event::ClObjectReceived,
        Profile::Attestation
    ));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    assert_eq!(collector.requests_with("eth.cl.context"), 0);
    assert_eq!(collector.requests_with("eth.orbit.context"), 1);
    assert_eq!(counters(&recorder, Event::ClObjectReceived).generated, 0);
    let records = collector.records();
    assert_eq!(records[0].event_name, "eth.orbit.context");
    assert_eq!(records[0].context_id, "ctx-orbit");
    assert_eq!(records[1].context_id, "ctx-orbit");
}

#[tokio::test]
async fn a_failure_re_announces_only_the_failed_profiles_context() {
    let (collector, endpoint) = http_collector().await;
    let recorder = Recorder::start(config(
        endpoint,
        Protocol::HttpProtobuf,
        &[Profile::Cl, Profile::Orbit],
    ))
    .unwrap();
    settle().await;
    collector.plan("eth.orbit.block_verification", &[Reply::Failed]);
    assert!(emit(
        &recorder,
        Event::OrbitBlockVerification,
        Profile::Orbit
    ));
    settle().await;
    assert!(emit(
        &recorder,
        Event::OrbitBlockVerification,
        Profile::Orbit
    ));
    assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    assert_eq!(collector.requests_with("eth.orbit.context"), 2);
    assert_eq!(collector.requests_with("eth.cl.context"), 1);
    let verification = counters(&recorder, Event::OrbitBlockVerification);
    assert_eq!(
        (verification.dropped, verification.export_unconfirmed),
        (1, 1)
    );
    assert_eq!(
        counters(&recorder, Event::ClObjectReceived).export_unconfirmed,
        1
    );
}

#[tokio::test]
async fn a_retryable_failure_is_retried_and_delivered() {
    let (collector, endpoint) = http_collector().await;
    let recorder =
        Recorder::start(config(endpoint, Protocol::HttpProtobuf, &[Profile::Cl])).unwrap();
    settle().await;
    collector.plan("eth.cl.object_received", &[Reply::Unavailable]);
    assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
    assert!(recorder.shutdown(Duration::from_secs(5)).await);

    // Two calls carried the record: the failed one is counted, nothing lost,
    // and the retry carries the same record (same sequence number).
    assert_eq!(collector.requests_with("eth.cl.object_received"), 2);
    assert_eq!(recorder.snapshot().export_errors, 1);
    let received = counters(&recorder, Event::ClObjectReceived);
    assert_eq!((received.dropped, received.export_unconfirmed), (0, 1));
    let raw = collector.records.lock().unwrap().clone();
    let copies: Vec<_> = raw
        .iter()
        .filter(|record| record.event_name == "eth.cl.object_received")
        .collect();
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[0], copies[1]);
}

#[tokio::test]
async fn structured_acknowledgements_are_accounted_without_retries() {
    let (collector, endpoint) = http_collector().await;
    let recorder =
        Recorder::start(config(endpoint, Protocol::HttpProtobuf, &[Profile::Cl])).unwrap();
    settle().await;

    // One of two records rejected: one drop, one acknowledged, no failed call.
    collector.plan("eth.cl.object_stage", &[Reply::Reject(1)]);
    assert!(emit(&recorder, Event::ClObjectStage, Profile::Cl));
    assert!(emit(&recorder, Event::ClObjectStage, Profile::Cl));
    settle().await;
    let stage = counters(&recorder, Event::ClObjectStage);
    assert_eq!(
        (
            stage.export_rejected,
            stage.dropped,
            stage.export_unconfirmed
        ),
        (1, 1, 1)
    );
    assert_eq!(collector.requests_with("eth.cl.object_stage"), 1);

    // A warning acknowledges everything.
    collector.plan("eth.cl.object_processed", &[Reply::Warn]);
    assert!(emit(&recorder, Event::ClObjectProcessed, Profile::Cl));
    settle().await;
    let processed = counters(&recorder, Event::ClObjectProcessed);
    assert_eq!((processed.dropped, processed.export_unconfirmed), (0, 1));
    assert_eq!(recorder.snapshot().export_warnings, 1);

    // A count beyond the request is no acknowledgement: one failed call, the
    // record dropped, nothing acknowledged.
    collector.plan("eth.cl.object_publication", &[Reply::Malformed]);
    assert!(emit(&recorder, Event::ClObjectPublication, Profile::Cl));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let publication = counters(&recorder, Event::ClObjectPublication);
    assert_eq!(
        (
            publication.dropped,
            publication.export_unconfirmed,
            publication.export_rejected
        ),
        (1, 0, 0)
    );
    assert_eq!(recorder.snapshot().export_errors, 1);
    assert_eq!(collector.requests_with("eth.cl.object_publication"), 1);
}

#[tokio::test]
async fn a_full_queue_drops_and_counts_instead_of_waiting() {
    let (collector, endpoint) = http_collector().await;
    let mut config = config(endpoint, Protocol::HttpProtobuf, &[Profile::Cl]);
    config.queue_capacity = 2;
    config.flush_interval = Duration::from_secs(60);
    let recorder = Recorder::start(config).unwrap();
    let accepted = (0..5)
        .filter(|_| emit(&recorder, Event::ClObjectReceived, Profile::Cl))
        .count();
    assert_eq!(accepted, 2);
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let received = counters(&recorder, Event::ClObjectReceived);
    assert_eq!(received.generated, 5);
    assert_eq!(received.dropped, 3);
    assert_eq!(received.export_unconfirmed, 2);
    assert_eq!(collector.requests_with("eth.cl.object_received"), 1);
}

#[tokio::test]
async fn shutdown_counts_what_its_deadline_cuts_off() {
    let (collector, endpoint) = http_collector().await;
    // No tick before shutdown but the first, which announces the context:
    // the records go out in the drain, against its deadline.
    let mut config = config(endpoint, Protocol::HttpProtobuf, &[Profile::Cl]);
    config.flush_interval = Duration::from_secs(60);
    let recorder = Recorder::start(config).unwrap();
    settle().await;
    collector.plan("eth.cl.object_received", &[Reply::Hang]);
    for _ in 0..3 {
        assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
    }
    // The drain gives up at its deadline and accounts for every record
    // before shutdown returns.
    assert!(recorder.shutdown(Duration::from_millis(300)).await);
    let received = counters(&recorder, Event::ClObjectReceived);
    assert_eq!(received.generated, 3);
    assert_eq!((received.dropped, received.export_unconfirmed), (3, 0));
    assert_eq!(recorder.snapshot().export_errors, 1);
}

#[tokio::test]
async fn a_transport_failure_re_announces_every_profiles_context() {
    let (collector, endpoint) = http_collector().await;
    let recorder = Recorder::start(config(
        endpoint,
        Protocol::HttpProtobuf,
        &[Profile::Cl, Profile::Orbit],
    ))
    .unwrap();
    settle().await;
    // The first call and both retries fail retryably: the transport is down
    // for every profile, not just the one whose records were in flight.
    collector.plan(
        "eth.orbit.block_verification",
        &[Reply::Unavailable, Reply::Unavailable, Reply::Unavailable],
    );
    assert!(emit(
        &recorder,
        Event::OrbitBlockVerification,
        Profile::Orbit
    ));
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert!(emit(
        &recorder,
        Event::OrbitBlockVerification,
        Profile::Orbit
    ));
    assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    assert_eq!(collector.requests_with("eth.orbit.context"), 2);
    assert_eq!(collector.requests_with("eth.cl.context"), 2);
    let verification = counters(&recorder, Event::OrbitBlockVerification);
    assert_eq!(
        (verification.dropped, verification.export_unconfirmed),
        (1, 1)
    );
    assert_eq!(recorder.snapshot().export_errors, 3);
}

#[tokio::test]
async fn shutdown_cuts_off_an_export_already_in_flight() {
    let (collector, endpoint) = http_collector().await;
    let recorder =
        Recorder::start(config(endpoint, Protocol::HttpProtobuf, &[Profile::Cl])).unwrap();
    settle().await;
    collector.plan("eth.cl.object_received", &[Reply::Hang]);
    for _ in 0..3 {
        assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
    }
    // A tick's flush takes the records and hangs on the collector before
    // shutdown is asked for.
    settle().await;
    assert_eq!(collector.requests_with("eth.cl.object_received"), 1);
    // The flush in flight is cut off at the deadline, so shutdown completes
    // with every record accounted for.
    assert!(recorder.shutdown(Duration::from_millis(300)).await);
    let received = counters(&recorder, Event::ClObjectReceived);
    assert_eq!(received.generated, 3);
    assert_eq!((received.dropped, received.export_unconfirmed), (3, 0));
    // The call the deadline cut off is a failed call.
    assert_eq!(recorder.snapshot().export_errors, 1);
}

#[tokio::test]
async fn an_unreachable_collector_never_blocks_a_hook() {
    // A port nothing listens on: every call fails to connect.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let recorder = Recorder::start(config(endpoint, Protocol::Grpc, &[Profile::Cl])).unwrap();
    let started = Instant::now();
    for _ in 0..1_000 {
        emit(&recorder, Event::ClObjectReceived, Profile::Cl);
    }
    // A thousand hooks take no export time: each one only enqueues.
    assert!(started.elapsed() < Duration::from_millis(500));
    let shutdown = Instant::now();
    assert!(recorder.shutdown(Duration::from_millis(500)).await);
    assert!(shutdown.elapsed() < Duration::from_secs(2));
    let received = counters(&recorder, Event::ClObjectReceived);
    assert_eq!(received.generated, 1_000);
    assert_eq!(received.export_unconfirmed, 0);
    assert_eq!(received.dropped, 1_000);
    assert!(recorder.snapshot().export_errors >= 1);
}

#[tokio::test]
async fn grpc_delivers_gzipped_contexts_and_records_with_structured_acks() {
    let (collector, gzipped, endpoint) = grpc_collector().await;
    let mut config = config(endpoint, Protocol::Grpc, &[Profile::Cl, Profile::Orbit]);
    config.settings.gzip = true;
    let recorder = Recorder::start(config).unwrap();
    settle().await;
    collector.plan("eth.cl.object_stage", &[Reply::Reject(1)]);
    assert!(emit(&recorder, Event::ClObjectStage, Profile::Cl));
    assert!(emit(&recorder, Event::ClObjectStage, Profile::Cl));
    settle().await;
    // gRPC UNAVAILABLE is retried.
    collector.plan("eth.orbit.block_verification", &[Reply::Unavailable]);
    assert!(emit(
        &recorder,
        Event::OrbitBlockVerification,
        Profile::Orbit
    ));
    assert!(recorder.shutdown(Duration::from_secs(5)).await);

    assert!(gzipped.lock().unwrap().iter().all(|gzip| *gzip));
    let names: Vec<String> = collector
        .records()
        .into_iter()
        .map(|record| record.event_name)
        .collect();
    assert_eq!(
        names,
        [
            "eth.cl.context",
            "eth.orbit.context",
            "eth.cl.object_stage",
            "eth.cl.object_stage",
            "eth.orbit.block_verification",
        ]
    );
    let stage = counters(&recorder, Event::ClObjectStage);
    assert_eq!(
        (
            stage.export_rejected,
            stage.dropped,
            stage.export_unconfirmed
        ),
        (1, 1, 1)
    );
    let verification = counters(&recorder, Event::OrbitBlockVerification);
    assert_eq!(
        (verification.dropped, verification.export_unconfirmed),
        (0, 1)
    );
    assert_eq!(recorder.snapshot().export_errors, 1);
}

#[tokio::test]
async fn http_protobuf_delivers_contexts_and_records() {
    let (collector, endpoint) = http_collector().await;
    let recorder = Recorder::start(config(
        endpoint,
        Protocol::HttpProtobuf,
        &[Profile::Cl, Profile::Orbit],
    ))
    .unwrap();
    assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
    assert!(emit(&recorder, Event::OrbitDutyScheduled, Profile::Orbit));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let records = collector.records();
    assert_eq!(records.len(), 4);
    // One process-wide sequence across profiles.
    let seqs: Vec<u64> = records.iter().map(|record| record.event_seq).collect();
    assert_eq!(seqs, [0, 1, 2, 3]);
    assert!(
        records
            .iter()
            .all(|record| record.process_id == recorder.process_id())
    );
    assert_eq!(
        records[0].data["clock"]["source_process_id"],
        recorder.process_id()
    );
}

/// A success that is not an OTLP acknowledgement is a failed call: nothing is
/// acknowledged, the records are dropped and counted, and the context is
/// announced again before the next ones.
#[tokio::test]
async fn a_success_that_acknowledges_nothing_fails_the_export() {
    let (http, http_endpoint) = http_collector().await;
    let (grpc, _, grpc_endpoint) = grpc_collector().await;
    for (collector, endpoint, protocol, malformed) in [
        (
            http,
            http_endpoint,
            Protocol::HttpProtobuf,
            vec![
                Reply::ContentType(None),
                Reply::ContentType(Some("application/json")),
                Reply::ContentType(Some("text/html")),
            ],
        ),
        (
            grpc,
            grpc_endpoint,
            Protocol::Grpc,
            vec![
                Reply::Empty,
                Reply::ContentType(None),
                Reply::ContentType(Some("application/x-protobuf")),
            ],
        ),
    ] {
        let failures = malformed.len() as u64;
        // The context's own announcement is what is answered so first.
        collector.plan("eth.cl.context", &malformed[..1]);
        collector.plan("eth.cl.object_received", &malformed[1..]);
        let recorder = Recorder::start(config(endpoint, protocol, &[Profile::Cl])).unwrap();
        settle().await;
        let context = counters(&recorder, Event::ClContext);
        assert_eq!(
            (context.export_unconfirmed, context.dropped),
            (0, 0),
            "{protocol:?}: not acknowledged, and still owed"
        );
        assert_eq!(recorder.snapshot().export_errors, 1, "{protocol:?}");
        for _ in 1..malformed.len() {
            assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
            settle().await;
        }
        // Announced again before each batch: the last failure said nothing
        // about what the collector kept.
        assert_eq!(
            collector.requests_with("eth.cl.context") as u64,
            failures,
            "{protocol:?}"
        );
        let received = counters(&recorder, Event::ClObjectReceived);
        assert_eq!(
            (received.dropped, received.export_unconfirmed),
            (failures - 1, 0),
            "{protocol:?}"
        );
        assert_eq!(recorder.snapshot().export_errors, failures, "{protocol:?}");
        // A whole answer acknowledges the next one, and the context with it.
        assert!(emit(&recorder, Event::ClObjectReceived, Profile::Cl));
        assert!(recorder.shutdown(Duration::from_secs(2)).await);
        assert_eq!(
            counters(&recorder, Event::ClContext).export_unconfirmed,
            1,
            "{protocol:?}"
        );
        assert_eq!(
            counters(&recorder, Event::ClObjectReceived).export_unconfirmed,
            1,
            "{protocol:?}"
        );
        assert_eq!(recorder.snapshot().export_errors, failures, "{protocol:?}");
    }
}

/// An empty body acknowledges everything when it is protobuf.
#[tokio::test]
async fn an_empty_protobuf_body_is_a_full_acknowledgement() {
    let (collector, endpoint) = http_collector().await;
    collector.plan("eth.cl.context", &[Reply::Empty]);
    let recorder =
        Recorder::start(config(endpoint, Protocol::HttpProtobuf, &[Profile::Cl])).unwrap();
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    assert_eq!(counters(&recorder, Event::ClContext).export_unconfirmed, 1);
    assert_eq!(recorder.snapshot().export_errors, 0);
}
