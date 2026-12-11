//! End-to-end lifecycle test for the `eth.telemetry/0.6` records of PQ
//! aggregates that travel over Waggle: a receive tracker's readiness, chunk
//! progress and complete receipt, the trackers that end without one, and an
//! origin's publications.
//!
//! The context is the one a beacon node on a Waggle network announces, and
//! every call is one the dissemination service or the network actor makes.
//! Set `PQ_EVENTS_DUMP=<file>` to write the records as normalized JSON, the
//! form the measurement spec's `schema.json` and `tools/` validate.

use std::{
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
use ethlambda_telemetry::pq_events::{
    self, Config, Protocol, Record, Recorder, duty,
    gossip::{self, AggregateMetadata},
    otlp,
    waggle::{self, Admission, Publication, Tracker},
};
use prost::Message as _;
use serde_json::{Value, json};

const TOPIC: &str = "/eth2/deadbeef/beacon_aggregate_and_proof/ssz_snappy";
const NOT_RETAINED: u64 = 4_294_967_295;

/// The reference of the aggregate of `aggregator_index` at slot 10, and the
/// name its receipt is tracked under.
fn aggregate(aggregator_index: u64) -> (Value, String) {
    let root = [aggregator_index as u8; 32];
    let message = waggle::message(TOPIC, 10, aggregator_index, &root);
    (message, format!("0x{aggregator_index:096x}"))
}

/// What telemetry records of an aggregate that travelled as chunks: no whole
/// object, so no SSZ or compressed size.
fn metadata(proof_bytes: usize) -> AggregateMetadata {
    AggregateMetadata::decoded(
        10,
        Some(0),
        format!("0x{}", "22".repeat(32)),
        8,
        8,
        Some(&[0xff, 0x01]),
        0,
        None,
        proof_bytes,
    )
    .without_gossipsub_sizes()
}

fn publication(aggregator_index: u64, proof: &[u8]) -> Box<Publication> {
    let (message, _) = aggregate(aggregator_index);
    let handoff = pq_events::point().expect("the family is on");
    Publication::open(
        message,
        handoff,
        metadata(proof.len()),
        duty::publication_metadata(10, Some(aggregator_index), proof),
        10,
        aggregator_index,
        duty::proof_key(proof),
    )
    .expect("the family is on")
}

#[tokio::test]
async fn waggle_aggregates_are_recorded_from_tracking_to_receipt_and_publication() {
    let collected: Arc<Mutex<Vec<Record>>> = Arc::default();
    let app = Router::new()
        .route(
            "/v1/logs",
            post(
                |State(sink): State<Arc<Mutex<Vec<Record>>>>, body: Bytes| async move {
                    let req = otlp::ExportLogsServiceRequest::decode(body.as_ref()).unwrap();
                    let recs = otlp::decode_records_request(&req).unwrap();
                    sink.lock().unwrap().extend(recs);
                    let resp = otlp::ExportLogsServiceResponse::default().encode_to_vec();
                    let mut headers = HeaderMap::new();
                    headers.insert(CONTENT_TYPE, "application/x-protobuf".parse().unwrap());
                    (StatusCode::OK, headers, resp).into_response()
                },
            ),
        )
        .with_state(collected.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let context_data = pq_events::context_data(
        &pq_events::StartParams {
            role: "bn",
            families: pq_events::Families {
                pq: true,
                cl: false,
            },
            execution_engine: false,
            network: "pq-devnet-2-waggle",
            genesis_root: format!("0x{}", "11".repeat(32)),
            genesis_time: 1_799_988_000,
            slot_duration: Duration::from_secs(12),
            client_commit: "deadbeef",
            prover_revision: Some("17cb5cc6"),
            prover_backend: Some("leanvm"),
            log_inverse_rate: Some(2),
            effective_prover_threads: Some(8),
            waggle: Some(pq_events::WagglePolicy {
                push_phase_ms: 250,
                request_delay_ms: 100,
                description: "push_peers=2, push_phase_ms=250, request_delay_ms=100, \
                              announce_interval_ms=50, announce_peers=6",
            }),
        },
        "ethlambda-0",
    );
    let mut cfg = Config::new_for_test(
        format!("http://{addr}/v1/logs"),
        Protocol::HttpProtobuf,
        "ethlambda-0",
        "ethlambda-bn",
        context_data,
    )
    .unwrap();
    cfg.flush_interval = Duration::from_millis(25);
    let recorder = Recorder::start(cfg).unwrap();
    assert!(pq_events::install_global(recorder.clone()).is_ok());

    let proof = b"leanvm-committee-proof-bytes";

    // 1. A peer's aggregate, tracked from its first message: the header is
    //    checked, every chunk retained, and the application records the
    //    receipt once it holds the reassembled proof, then verifies and
    //    pools it.
    let (received_message, received_key) = aggregate(1);
    let mut tracker = Tracker::open(received_message.clone(), received_key.clone()).unwrap();
    tracker.header_held();
    for index in 0..64 {
        if index % 16 == 1 {
            std::thread::sleep(Duration::from_millis(1));
        }
        tracker.piece_retained(index, index == 63);
    }
    let delivery = tracker.deliver().expect("the first delivery");
    assert!(
        tracker.deliver().is_none(),
        "an aggregate is delivered once"
    );
    let key = delivery.received();
    assert_eq!(key, received_key);
    gossip::annotate(&key, metadata(proof.len()));
    gossip::submitted(&key);
    gossip::admitted(&key);
    {
        let _scope = gossip::started(&key);
        gossip::committee_members(8, None);
        gossip::record_current_proof_verify_ns(5_800_000);
        gossip::finished(&key);
    }
    assert_eq!(gossip::message_of(&key), Some(received_message.clone()));
    gossip::pool_result(&key, "inserted");
    // The window closing on a delivered aggregate ends nothing.
    tracker.end("expired", "timeout");
    drop(tracker);

    // 2. Trackers that end without a receipt: the window closes on one that
    //    holds some chunks and on one whose header never passed, another
    //    aggregate of the aggregator supersedes one, the chunks of one do not
    //    reassemble, this node publishes one itself, the application cannot
    //    take one, and the service stops with one open.
    let (partial_message, partial_key) = aggregate(2);
    let mut partial = Tracker::open(partial_message, partial_key).unwrap();
    partial.header_held();
    for index in [5, 9, 40] {
        partial.piece_retained(index, false);
    }
    partial.end("expired", "timeout");
    partial.end("expired", "evicted");

    let (headerless_message, headerless_key) = aggregate(3);
    let mut headerless = Tracker::open(headerless_message, headerless_key).unwrap();
    headerless.end("expired", "timeout");

    let (superseded_message, superseded_key) = aggregate(4);
    let mut superseded = Tracker::open(superseded_message, superseded_key).unwrap();
    superseded.end("expired", "evicted");

    let (broken_message, broken_key) = aggregate(5);
    let mut broken = Tracker::open(broken_message, broken_key).unwrap();
    broken.header_held();
    for index in 0..64 {
        broken.piece_retained(index, index == 63);
    }
    broken.deliver().unwrap().assembly_failed();

    let (own_message, own_key) = aggregate(6);
    let mut own = Tracker::open(own_message, own_key).unwrap();
    own.header_held();
    own.piece_retained(0, false);
    own.end("cancelled", "cancelled");

    let (undelivered_message, undelivered_key) = aggregate(7);
    let mut undelivered = Tracker::open(undelivered_message, undelivered_key).unwrap();
    undelivered.header_held();
    for index in 0..64 {
        undelivered.piece_retained(index, index == 63);
    }
    // The delivery never reaches the application: its mailbox refused it, or
    // it stopped with the delivery queued. Dropped unanswered, it ends the
    // lifetime itself.
    drop(undelivered.deliver());

    let (stopped_message, stopped_key) = aggregate(8);
    drop(Tracker::open(stopped_message, stopped_key));

    // 3. This node's own aggregate: the service takes it up as its origin,
    //    and its record closes once a peer's send queue takes a chunk. That
    //    settles the committee duty it was proved for.
    let duty_key = duty::committee_key(10, 0, 0);
    duty::schedule(
        duty_key,
        json!({
            "kind": "committee",
            "slot": 10,
            "collection_unix_ns": "1799988124800000000",
            "scheduled_publish_unix_ns": "1799988127200000000",
            "aggregator_position": 0,
            "committee_index": 0,
            "committee_members": 8,
            "committees_per_slot": 16,
        }),
        Some(42),
    )
    .expect("committee duty scheduled");
    let mut accepted = publication(42, proof);
    accepted.entering_mailbox();
    accepted.invoked();
    accepted.resolved(Admission::Accepted);
    assert!(accepted.is_resolved() && accepted.awaits_dispatch());
    accepted.dispatched();
    assert!(!accepted.awaits_dispatch());
    accepted.close("resolved");

    // 3b. The other ends of a publication: no peer's queue ever took
    //     anything of an accepted one; the service held all of it, found its
    //     slot stale, held another aggregate of the aggregator, or was handed
    //     a bad chunk set; the seen cache or the mailbox refused it before
    //     the service; the service stopped with it in the mailbox.
    let mut undispatched = publication(43, proof);
    undispatched.entering_mailbox();
    undispatched.invoked();
    undispatched.resolved(Admission::Accepted);
    undispatched.close("expired");

    for (aggregator_index, admission) in [
        (44, Admission::Duplicate),
        (45, Admission::Stale),
        (46, Admission::Failed("other")),
        (47, Admission::Failed("invalid")),
    ] {
        let mut refused = publication(aggregator_index, proof);
        refused.entering_mailbox();
        refused.invoked();
        refused.resolved(admission);
        refused.close("resolved");
    }

    publication(48, proof).refused("duplicate_suppressed", "duplicate", None);
    for reason in ["queue_full", "shutdown"] {
        let mut refused = publication(49, proof);
        refused.entering_mailbox();
        refused.refused("failed", reason, Some(reason));
    }

    let mut interrupted = publication(50, proof);
    interrupted.entering_mailbox();
    drop(interrupted);

    // 3c. A copy of an aggregate handed over again while its publication is
    //     still with the service: the seen cache refuses the copy, having
    //     seen the original, and that must not settle the sealed duty the
    //     original's acceptance is about to close as published.
    let resubmitted_proof: &[u8] = &[0x51; 96];
    let resubmitted_duty = duty::committee_key(10, 1, 0);
    duty::schedule(
        resubmitted_duty.clone(),
        json!({
            "kind": "committee",
            "slot": 10,
            "collection_unix_ns": "1799988124800000000",
            "scheduled_publish_unix_ns": "1799988127200000000",
            "aggregator_position": 0,
            "committee_index": 1,
            "committee_members": 8,
            "committees_per_slot": 16,
        }),
        Some(51),
    )
    .expect("committee duty scheduled");
    duty::await_broadcast(&resubmitted_duty, resubmitted_proof, 8, 7);
    duty::seal(
        &resubmitted_duty,
        duty::SeatResult {
            groups: 1,
            proved: 1,
            single: Some((8, Some(7))),
            ..Default::default()
        },
    );
    let mut original = publication(51, resubmitted_proof);
    original.entering_mailbox();
    publication(51, resubmitted_proof).refused("duplicate_suppressed", "duplicate", None);
    original.invoked();
    original.resolved(Admission::Accepted);
    original.dispatched();
    original.close("resolved");

    // 4. A peer that names another aggregate of a slot and aggregator in
    //    every message opens a tracker and ends one each time, with nothing
    //    of any validated. Their records are bounded, the rest counted as
    //    lost, and a tracker that validated something still ends with its
    //    own.
    const NAMED: usize = 600;
    let losses = || {
        let counters = pq_events::global().expect("recorder").snapshot();
        let family = counters
            .families
            .iter()
            .find(|(name, _)| *name == "pq.aggregate_receive_incomplete")
            .expect("the incomplete-receive family");
        family.1.summary_evictions
    };
    assert_eq!(losses(), 0);
    let churn_started = std::time::Instant::now();
    for _ in 0..NAMED {
        let (named_message, named_key) = aggregate(9);
        let mut named = Tracker::open(named_message, named_key).unwrap();
        named.end("expired", "evicted");
    }
    let churn_seconds = churn_started.elapsed().as_secs() + 1;
    let lost = losses();
    assert!(lost > 0, "every tracker a peer named ended with a record");
    let (validated_message, validated_key) = aggregate(11);
    let mut validated = Tracker::open(validated_message, validated_key).unwrap();
    validated.header_held();
    validated.end("expired", "timeout");
    assert_eq!(losses(), lost);

    pq_events::shutdown(Duration::from_secs(2)).await;

    let mut recs = collected.lock().unwrap().clone();
    recs.sort_by_key(|record| record.event_seq);
    assert_eq!(recs[0].event_name, "pq.context");
    for (index, record) in recs.iter().enumerate() {
        assert_eq!(record.schema_version, "eth.telemetry/0.6");
        assert_eq!(record.event_seq, index as u64);
    }
    if let Ok(path) = std::env::var("PQ_EVENTS_DUMP") {
        std::fs::write(path, serde_json::to_string_pretty(&recs).unwrap()).unwrap();
    }
    let named = |event_name: &str| -> Vec<&Value> {
        recs.iter()
            .filter(|record| record.event_name == event_name)
            .map(|record| &record.data)
            .collect()
    };
    let mono = |point: &Value| -> u64 { point["mono_ns"].as_str().unwrap().parse().unwrap() };

    // The context declares Waggle, with the policy's two settings as numbers.
    let over_waggle = &recs[0].data["aggregate_transports"]["waggle"];
    assert_eq!(over_waggle["identity_rule"], waggle::IDENTITY_RULE);
    assert_eq!(
        over_waggle["dissemination_policy"],
        json!({ "push_phase_ms": 250, "request_delay_ms": 100 })
    );

    // The receipt: the tracker's own reference, readiness at the last chunk's
    // retention, and every chunk's offset from the first.
    let receipts = named("pq.aggregate_received");
    assert_eq!(
        receipts.len(),
        1,
        "only a delivered aggregate has a receipt"
    );
    let receipt = receipts[0];
    assert_eq!(receipt["message"], received_message);
    assert_eq!(receipt["message"]["transport"], "waggle");
    assert!(receipt["tracking"].is_object());
    let progress = &receipt["waggle_progress"];
    assert_eq!(progress["format"], waggle::PROGRESS_FORMAT);
    let offsets: Vec<u64> = progress["piece_offsets_us"]
        .as_array()
        .unwrap()
        .iter()
        .map(|offset| offset.as_u64().unwrap())
        .collect();
    assert_eq!(offsets.len(), 64);
    assert_eq!(offsets[0], 0);
    assert!(offsets.windows(2).all(|pair| pair[0] <= pair[1]));
    let ready = mono(&receipt["reconstruction_ready"]);
    let first = mono(&progress["first_valid_piece"]);
    assert_eq!((ready - first) / 1_000, *offsets.iter().max().unwrap());
    assert!(mono(&progress["header_ready"]) <= first);
    assert!(ready <= mono(&receipt["received"]));

    // Its processing names the same aggregate, sized by its proof alone.
    let processed = named("pq.aggregate_processed");
    assert_eq!(processed.len(), 1);
    assert_eq!(processed[0]["message"], received_message);
    assert_eq!(processed[0]["pool_outcome"], "inserted");
    assert_eq!(
        processed[0]["sizes"]["ssz_bytes"],
        json!({ "missing": "not_exposed" })
    );
    assert_eq!(
        processed[0]["sizes"]["compressed_payload_bytes"],
        json!({ "missing": "not_exposed" })
    );
    assert_eq!(processed[0]["sizes"]["proof_bytes"], proof.len());

    // The trackers that ended without a receipt, each once.
    let incomplete = named("pq.aggregate_receive_incomplete");
    let ending = |aggregator_index: u64| -> &Value {
        let ended: Vec<&&Value> = incomplete
            .iter()
            .filter(|data| data["message"]["aggregator_index"] == aggregator_index)
            .collect();
        assert_eq!(ended.len(), 1, "aggregator {aggregator_index}");
        ended[0]
    };
    // The seven of step 2 and the validated one of step 4, apart from the
    // trackers a peer only named.
    let named_only = incomplete
        .iter()
        .filter(|data| data["message"]["aggregator_index"] == 9)
        .count();
    assert_eq!(incomplete.len() - named_only, 8);
    // The budget's burst, and what it regained while they ended.
    assert_eq!(named_only as u64 + lost, NAMED as u64);
    assert!(named_only >= 200, "{named_only}");
    assert!(
        named_only as u64 <= 256 + 32 * churn_seconds,
        "{named_only} in {churn_seconds} s"
    );
    let outcome = |data: &Value| {
        (
            data["outcome"].as_str().unwrap().to_owned(),
            data["reason"].as_str().unwrap().to_owned(),
        )
    };
    let named_outcome = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    assert_eq!(outcome(ending(2)), named_outcome("expired", "timeout"));
    assert_eq!(outcome(ending(3)), named_outcome("expired", "timeout"));
    assert_eq!(outcome(ending(4)), named_outcome("expired", "evicted"));
    assert_eq!(
        outcome(ending(5)),
        named_outcome("failed", "assembly_error")
    );
    assert_eq!(outcome(ending(6)), named_outcome("cancelled", "cancelled"));
    assert_eq!(outcome(ending(7)), named_outcome("failed", "other"));
    assert_eq!(outcome(ending(8)), named_outcome("cancelled", "cancelled"));

    // Three chunks of one: readiness never reached, and the others' offsets
    // are the sentinel.
    let partial = ending(2);
    assert_eq!(
        partial["reconstruction_ready"],
        json!({ "missing": "not_reached" })
    );
    let partial_offsets = partial["waggle_progress"]["piece_offsets_us"]
        .as_array()
        .unwrap();
    let retained = partial_offsets
        .iter()
        .filter(|offset| offset.as_u64() != Some(NOT_RETAINED))
        .count();
    assert_eq!(retained, 3);
    assert_eq!(partial_offsets[5], 0);
    // No header and no chunk: both points are missing, every offset the
    // sentinel.
    let headerless = &ending(3)["waggle_progress"];
    assert_eq!(
        headerless["header_ready"],
        json!({ "missing": "not_reached" })
    );
    assert_eq!(
        headerless["first_valid_piece"],
        json!({ "missing": "not_reached" })
    );
    // A failed assembly, and a delivery the application could not take, are
    // past their readiness.
    assert!(ending(5)["reconstruction_ready"]["mono_ns"].is_string());
    assert!(ending(7)["reconstruction_ready"]["mono_ns"].is_string());

    // The publications.
    let publications = named("pq.aggregate_publication");
    assert_eq!(publications.len(), 12);
    let by_aggregator = |aggregator_index: u64| -> Vec<&&Value> {
        publications
            .iter()
            .filter(|data| data["message"]["aggregator_index"] == aggregator_index)
            .collect()
    };
    let result = |data: &Value| {
        (
            data["result"]["stage"].as_str().unwrap_or("").to_owned(),
            data["result"]["outcome"].as_str().unwrap().to_owned(),
            data["result"]["reason"].as_str().unwrap_or("").to_owned(),
            data["closed"]["cause"].as_str().unwrap().to_owned(),
        )
    };
    let expect = |stage: &str, outcome: &str, reason: &str, cause: &str| {
        (
            stage.to_owned(),
            outcome.to_owned(),
            reason.to_owned(),
            cause.to_owned(),
        )
    };
    let not_reached = json!({ "missing": "not_reached" });

    let accepted = by_aggregator(42)[0];
    assert_eq!(
        result(accepted),
        expect("network", "accepted", "none", "resolved")
    );
    assert_eq!(accepted["handoff_admission"]["outcome"], "accepted");
    let chain = [
        mono(&accepted["handoff"]),
        mono(&accepted["handoff_admission"]["at"]),
        mono(&accepted["invoked"]),
        mono(&accepted["result"]["at"]),
        mono(&accepted["origin_dispatch"]),
        mono(&accepted["closed"]["at"]),
    ];
    assert!(chain.windows(2).all(|pair| pair[0] <= pair[1]), "{chain:?}");
    assert_eq!(accepted["sizes"]["proof_bytes"], proof.len());
    assert_eq!(
        accepted["sizes"]["ssz_bytes"],
        json!({ "missing": "not_exposed" })
    );

    let undispatched = by_aggregator(43)[0];
    assert_eq!(
        result(undispatched),
        expect("network", "accepted", "none", "expired")
    );
    assert_eq!(undispatched["origin_dispatch"], not_reached);

    for (aggregator_index, outcome, reason) in [
        (44, "duplicate_suppressed", "duplicate"),
        (45, "suppressed", "stale"),
        (46, "failed", "other"),
        (47, "failed", "invalid"),
    ] {
        let refused = by_aggregator(aggregator_index)[0];
        assert_eq!(
            result(refused),
            expect("network", outcome, reason, "resolved")
        );
        assert!(refused["invoked"]["mono_ns"].is_string());
        assert_eq!(refused["origin_dispatch"], not_reached);
    }

    let seen = by_aggregator(48)[0];
    assert_eq!(
        result(seen),
        expect("local", "duplicate_suppressed", "duplicate", "resolved")
    );
    assert_eq!(seen["invoked"], not_reached);
    assert!(seen.get("handoff_admission").is_none());

    let mailbox = by_aggregator(49);
    assert_eq!(mailbox.len(), 2);
    for (refused, reason) in mailbox.iter().zip(["queue_full", "shutdown"]) {
        assert_eq!(
            result(refused),
            expect("local", "failed", reason, "resolved")
        );
        assert_eq!(refused["handoff_admission"]["outcome"], "rejected");
        assert_eq!(refused["handoff_admission"]["reason"], reason);
        assert_eq!(refused["invoked"], not_reached);
        assert_eq!(refused["origin_dispatch"], not_reached);
    }

    let interrupted = by_aggregator(50)[0];
    assert_eq!(
        result(interrupted),
        expect("", "unknown", "", "interrupted")
    );

    // The accepted publication settled the duty it was proved for.
    let duties = named("pq.duty_completed");
    assert_eq!(duties.len(), 2);
    assert_eq!(duties[0]["outcome"], "published");
    assert_eq!(duties[0]["publication"], accepted["publication"]);

    // The copy the seen cache refused has its own record, and left the duty
    // to the original, whose acceptance closed it with its group's counts.
    let resubmitted = by_aggregator(51);
    assert_eq!(resubmitted.len(), 2);
    let (copy, original) = (resubmitted[0], resubmitted[1]);
    assert_eq!(
        result(copy),
        expect("local", "duplicate_suppressed", "duplicate", "resolved")
    );
    assert_eq!(
        result(original),
        expect("network", "accepted", "none", "resolved")
    );
    assert_eq!(duties[1]["outcome"], "published");
    assert_eq!(duties[1]["publication"], original["publication"]);
    assert_eq!(duties[1]["available_signers"], 8);
    assert_eq!(duties[1]["selected_signers"], 7);
}
