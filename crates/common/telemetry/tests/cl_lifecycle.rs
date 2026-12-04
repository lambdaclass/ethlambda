//! The `cl` family end to end: gossip receipts and processing summaries,
//! native stages with each kind of owner, publications (resolved, dropped
//! unresolved, expired at an opportunity), the two-slot expiry (at a hook and
//! at shutdown) and the shutdown interruption, exported over OTLP/HTTP to a
//! stand-in collector and read back. Set `CL_EVENTS_DUMP=<file>` to write the records
//! as normalized JSON, the form the measurement spec's `tools/cl.py` and
//! `tools/readiness.py` check.

use std::{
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
use ethlambda_telemetry::pq_events::{
    self, Config, Protocol, Record, Recorder,
    cl::{self, Disposition, Object, ObjectKind, Owner, PublishResult, Role, Stage, StageOutcome},
    otlp,
};
use prost::Message as _;
use serde_json::Value;

const SLOT: Duration = Duration::from_millis(200);
const BLOCK_TOPIC: &str = "/eth2/61e1fb56/beacon_block/ssz_snappy";
const ENVELOPE_TOPIC: &str = "/eth2/61e1fb56/execution_payload/ssz_snappy";

fn block(slot: u64) -> Object {
    Object::Block {
        slot,
        root: Some([slot as u8; 32]),
        proposer_index: 7,
    }
}

fn envelope(slot: u64, signed_root: Option<[u8; 32]>) -> Object {
    Object::Envelope {
        slot,
        beacon_block_root: [slot as u8; 32],
        builder_index: u64::MAX,
        execution_block_hash: [0xee; 32],
        signed_envelope_root: signed_root,
    }
}

/// A gossip delivery through decode and the checks, concluded as `outcome`,
/// the object going on to the chain actor when accepted or deferred, as the
/// gossip path forwards it.
fn deliver(
    kind: ObjectKind,
    id: u8,
    object: Option<Object>,
    outcome: Disposition,
) -> Option<cl::Correlation> {
    let topic = match kind {
        ObjectKind::BeaconBlock => BLOCK_TOPIC,
        ObjectKind::ExecutionPayloadEnvelope => ENVELOPE_TOPIC,
    };
    let gossip_id = [id; 20];
    cl::received(kind, topic, &gossip_id);
    cl::decode_started(&gossip_id);
    let decoded = object.is_some();
    cl::decoded(&gossip_id, None, object);
    if decoded {
        cl::validation_started(&gossip_id);
    }
    let forwarded = matches!(outcome, Disposition::Accepted | Disposition::Deferred);
    cl::concluded(&gossip_id, outcome, forwarded)
}

fn data<'a>(records: &'a [Record], event: &str) -> Vec<&'a Value> {
    records
        .iter()
        .filter(|record| record.event_name == event)
        .map(|record| &record.data)
        .collect()
}

#[tokio::test]
async fn cl_lifecycle_exports_receipts_summaries_stages_and_publications() {
    type Sink = Arc<Mutex<(Vec<Record>, Vec<Vec<u8>>)>>;
    let collected: Sink = Arc::default();
    let sink = collected.clone();
    let app = Router::new()
        .route(
            "/v1/logs",
            post(|State(sink): State<Sink>, body: Bytes| async move {
                let request = otlp::ExportLogsServiceRequest::decode(body.as_ref()).unwrap();
                let mut sink = sink.lock().unwrap();
                sink.1.push(body.to_vec());
                sink.0
                    .extend(otlp::decode_records_request(&request).unwrap());
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, "application/x-protobuf".parse().unwrap());
                let response = otlp::ExportLogsServiceResponse::default().encode_to_vec();
                (StatusCode::OK, headers, response).into_response()
            }),
        )
        .with_state(sink);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let genesis_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 60;
    let params = pq_events::StartParams {
        role: "bn",
        families: pq_events::Families { pq: true, cl: true },
        execution_engine: true,
        network: "pq-devnet-2",
        genesis_root: format!("0x{}", "11".repeat(32)),
        genesis_time,
        slot_duration: SLOT,
        client_commit: "deadbeef",
        prover_revision: Some("351f7ae4"),
        prover_backend: Some("leanvm"),
        log_inverse_rate: Some(2),
        effective_prover_threads: Some(8),
        waggle: Some(pq_events::WagglePolicy {
            push_phase_ms: 250,
            request_delay_ms: 100,
            description: "push_phase_ms=250, request_delay_ms=100",
        }),
    };
    let mut config = Config::new_for_test(
        format!("http://{addr}/v1/logs"),
        Protocol::HttpProtobuf,
        "ethlambda-0",
        "ethlambda-bn",
        pq_events::context_data(&params, "ethlambda-0"),
    )
    .unwrap()
    .with_cl_context("ethlambda-bn-cl", cl::context_data(&params, "ethlambda-0"))
    .unwrap();
    config.flush_interval = Duration::from_millis(25);
    let recorder = Recorder::start(config).unwrap();
    assert!(pq_events::install_global(recorder.clone()).is_ok());
    cl::configure(genesis_time, SLOT);
    assert!(cl::is_enabled());

    // Gossip: accepted, deferred, a decode error, a capacity drop and a
    // duplicate, each a receipt and a closed summary. Only the objects that
    // go on to the chain actor get a stage correlation.
    let accepted = deliver(
        ObjectKind::BeaconBlock,
        1,
        Some(block(10)),
        Disposition::Accepted,
    );
    let deferred = deliver(
        ObjectKind::BeaconBlock,
        2,
        Some(block(11)),
        Disposition::Deferred,
    );
    assert!(deliver(ObjectKind::BeaconBlock, 3, None, Disposition::DecodeError).is_none());
    assert!(
        deliver(
            ObjectKind::BeaconBlock,
            4,
            Some(block(12)),
            Disposition::Dropped
        )
        .is_none()
    );
    assert!(
        deliver(
            ObjectKind::BeaconBlock,
            5,
            Some(block(13)),
            Disposition::Duplicate
        )
        .is_none()
    );
    let gossip_envelope = deliver(
        ObjectKind::ExecutionPayloadEnvelope,
        6,
        Some(envelope(10, None)),
        Disposition::Accepted,
    );
    // An envelope that fails its SSZ decode under a fork this build does not
    // follow: gossip ignores it, the attempt is still a decode error.
    assert!(
        deliver(
            ObjectKind::ExecutionPayloadEnvelope,
            9,
            None,
            Disposition::Ignored
        )
        .is_none()
    );

    // Native stages: the gossip block's import names its attempt, the
    // envelope runs through availability, two engine answers and import.
    cl::stage(
        &block(10),
        &cl::owner(accepted),
        Stage::Import,
        StageOutcome::Success,
    );
    cl::stage(
        &block(11),
        &cl::owner(deferred),
        Stage::Import,
        StageOutcome::InvalidObject,
    );
    let env = envelope(10, Some([0xab; 32]));
    let owner = cl::owner(gossip_envelope);
    assert!(matches!(owner, Owner::Gossip(_)));
    cl::stage(&env, &owner, Stage::DataAvailability, StageOutcome::Success);
    cl::stage(&env, &owner, Stage::Execution, StageOutcome::Syncing);
    cl::stage(&env, &owner, Stage::Execution, StageOutcome::Valid);
    cl::stage(&env, &owner, Stage::Import, StageOutcome::Success);
    cl::stage(
        &envelope(14, Some([0xcd; 32])),
        &Owner::Unknown,
        Stage::Execution,
        StageOutcome::Timeout,
    );
    // A block has no availability or execution stage of its own.
    cl::stage(&block(10), &owner, Stage::Execution, StageOutcome::Valid);

    // This node's own block: published, then imported with no receipt.
    let published = Box::new(cl::Publication::new(block(15), Role::ApiSubmission).unwrap())
        .on_topic(BLOCK_TOPIC);
    let invoked = cl::Publication::invoking();
    let returned = cl::Publication::invoking();
    published.finish(
        invoked,
        returned,
        PublishResult::Accepted,
        Some(&[0x15; 20]),
    );
    cl::stage(
        &block(15),
        &cl::owner(Some(cl::Correlation::Local)),
        Stage::Import,
        StageOutcome::Success,
    );
    Box::new(cl::Publication::new(envelope(15, None), Role::ApiSubmission).unwrap())
        .on_topic(ENVELOPE_TOPIC)
        .finish(
            cl::Publication::invoking(),
            None,
            PublishResult::Failed("no_peers"),
            None,
        );
    Box::new(cl::Publication::new(block(16), Role::ApiSubmission).unwrap())
        .finish_without_topic(PublishResult::FailedLocally("other"));
    // Dropped with no result, as a message the stopped p2p actor discards.
    drop(cl::Publication::new(block(19), Role::ApiSubmission).unwrap());
    // A req/resp block carries no correlation.
    cl::stage(
        &block(17),
        &cl::owner(None),
        Stage::Import,
        StageOutcome::Success,
    );

    // A summary still open past two slots closes as expired at the next
    // opportunity, and its late verdict adds nothing.
    let stuck = [7u8; 20];
    cl::received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &stuck);
    cl::decode_started(&stuck);
    cl::decoded(&stuck, None, Some(block(18)));
    cl::validation_started(&stuck);
    let late_decode = [11u8; 20];
    cl::received(
        ObjectKind::ExecutionPayloadEnvelope,
        ENVELOPE_TOPIC,
        &late_decode,
    );
    cl::decode_started(&late_decode);
    tokio::time::sleep(SLOT * 3).await;
    // A decode that fails past the horizon: the failure, known at this
    // opportunity, closes the attempt, not the expiry.
    cl::decoded(&late_decode, None, None);
    cl::received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &[8u8; 20]);
    assert_eq!(cl::concluded(&stuck, Disposition::Accepted, true), None);
    assert_eq!(
        cl::concluded(&late_decode, Disposition::Ignored, false),
        None
    );

    // A publication whose horizon passes before `publish` closes as expired
    // at its next opportunity. Shutdown closes delivery 8, open past its
    // horizon with no hook since, as expired, and delivery 10, open for one
    // slot, as interrupted.
    let late = Box::new(cl::Publication::new(block(20), Role::ApiSubmission).unwrap());
    tokio::time::sleep(SLOT * 3 / 2).await;
    cl::received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &[10u8; 20]);
    tokio::time::sleep(SLOT).await;
    assert!(late.at_opportunity().is_none());
    pq_events::shutdown(Duration::from_secs(2)).await;

    let (mut records, wire) = collected.lock().unwrap().clone();
    records.sort_by_key(|record| record.event_seq);
    if let Ok(path) = std::env::var("CL_EVENTS_DUMP") {
        std::fs::write(path, serde_json::to_string_pretty(&records).unwrap()).unwrap();
    }
    if let Ok(path) = std::env::var("CL_EVENTS_WIRE_DUMP") {
        let batches: Vec<String> = wire.iter().map(hex::encode).collect();
        std::fs::write(path, serde_json::to_string_pretty(&batches).unwrap()).unwrap();
    }

    // Both contexts, under their own IDs, from one sequence.
    let contexts: Vec<_> = records
        .iter()
        .filter(|record| record.event_name.ends_with("context"))
        .collect();
    assert_eq!(contexts.len(), 2);
    assert_eq!(records[0].event_name, "pq.context");
    assert_eq!(records[0].context_id, "ethlambda-bn");
    let cl_context = &records[1];
    assert_eq!(cl_context.event_name, "eth.cl.context");
    assert_eq!(cl_context.context_id, "ethlambda-bn-cl");
    assert_eq!(
        cl_context.data["clock"]["source_process_id"],
        Value::String(recorder.process_id().to_owned())
    );
    for (index, record) in records.iter().enumerate() {
        assert_eq!(
            record.event_seq, index as u64,
            "contiguous, nothing dropped"
        );
        if record.event_name.starts_with("eth.cl.") {
            assert_eq!(record.context_id, "ethlambda-bn-cl");
        }
    }

    let received = data(&records, "eth.cl.object_received");
    assert_eq!(received.len(), 11);
    assert!(received.iter().all(|d| d["source"] == "gossip"));

    let processed = data(&records, "eth.cl.object_processed");
    let outcomes: Vec<(&str, &str, &str)> = processed
        .iter()
        .map(|d| {
            (
                d["outcome"].as_str().unwrap(),
                d["reason"].as_str().unwrap(),
                d["closed"]["cause"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            ("accepted", "none", "resolved"),
            ("deferred", "unknown_parent", "resolved"),
            ("decode_error", "decode_error", "resolved"),
            ("dropped", "queue_full", "resolved"),
            ("ignored", "duplicate", "resolved"),
            ("accepted", "none", "resolved"),
            ("decode_error", "decode_error", "resolved"),
            ("pending", "none", "expired"),
            ("decode_error", "decode_error", "resolved"),
            ("unknown", "none", "expired"),
            ("unknown", "none", "interrupted"),
        ]
    );
    for decode_error in [processed[2], processed[6], processed[8]] {
        assert_eq!(decode_error["object"]["missing"], "not_decoded");
        assert_eq!(decode_error["validation_started"]["missing"], "not_reached");
    }
    for d in &processed {
        assert_eq!(d["submitted"]["missing"], "not_applicable");
        assert_eq!(d["admission"]["outcome"], "not_applicable");
    }

    let stages = data(&records, "eth.cl.object_stage");
    assert_eq!(stages.len(), 9, "the block execution stage is not emitted");
    assert_eq!(stages[0]["related_attempt"], processed[0]["attempt"]);
    assert_eq!(stages[0]["related_receipt"], received[0]["receipt"]);
    assert_eq!(stages[1]["outcome"], "error");
    assert_eq!(stages[1]["reason"], "invalid_object");
    assert_eq!(stages[3]["outcome"], "syncing");
    assert_eq!(stages[6]["related_attempt"]["missing"], "not_exposed");
    assert_eq!(stages[7]["related_attempt"]["missing"], "not_applicable");
    assert_eq!(stages[8]["related_receipt"]["missing"], "not_exposed");

    let publications = data(&records, "eth.cl.object_publication");
    assert_eq!(publications.len(), 5);
    assert_eq!(publications[0]["result"]["outcome"], "accepted");
    assert_eq!(publications[0]["message"]["topic"], BLOCK_TOPIC);
    assert_eq!(publications[1]["result"]["reason"], "no_peers");
    assert_eq!(publications[2]["result"]["stage"], "local");
    assert_eq!(publications[2]["invoked"]["missing"], "not_reached");
    for (publication, cause) in [
        (publications[3], "interrupted"),
        (publications[4], "expired"),
    ] {
        assert_eq!(publication["result"]["outcome"], "unknown");
        assert_eq!(publication["invoked"]["missing"], "not_reached");
        assert_eq!(publication["closed"]["cause"], cause);
    }

    let counters = recorder.snapshot();
    for (name, family) in &counters.families {
        assert_eq!(family.dropped, 0, "{name} dropped");
    }
}
