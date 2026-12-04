//! End-to-end lifecycle test for `eth.telemetry/0.6` PQ events and Prometheus
//! exporter-health metrics (`EXPORTER_HEALTH.md`).
//!
//! The context is the one a beacon node announces (`pq_events::context_data`)
//! and every schedule and workload has the shape its production call site
//! builds, so the records collected here are what a node exports. Set
//! `PQ_EVENTS_DUMP=<file>` to write them as normalized JSON, the form the
//! measurement spec's `schema.json` and `tools/` validate.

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
    self, Config, Mode, Protocol, Record, Recorder, duty,
    gossip::{self, AggregateMetadata},
    otlp, proof, traffic,
};
use prost::Message as _;
use serde_json::json;

#[derive(Clone, Default)]
struct CollectorState {
    collected: Arc<Mutex<Vec<Record>>>,
    wire_batches: Arc<Mutex<Vec<Vec<u8>>>>,
}

#[tokio::test]
async fn full_pq_telemetry_lifecycle_delivers_all_active_event_families_and_health_metrics() {
    let state = CollectorState::default();

    let app = Router::new()
        .route(
            "/v1/logs",
            post(
                |State(sink): State<CollectorState>, body: Bytes| async move {
                    sink.wire_batches.lock().unwrap().push(body.to_vec());
                    let req = otlp::ExportLogsServiceRequest::decode(body.as_ref()).unwrap();
                    let recs = otlp::decode_records_request(&req).unwrap();
                    sink.collected.lock().unwrap().extend(recs);
                    let resp = otlp::ExportLogsServiceResponse::default().encode_to_vec();
                    let mut headers = HeaderMap::new();
                    headers.insert(CONTENT_TYPE, "application/x-protobuf".parse().unwrap());
                    (StatusCode::OK, headers, resp).into_response()
                },
            ),
        )
        .with_state(state.clone());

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
            network: "pq-devnet-2",
            genesis_root: format!("0x{}", "11".repeat(32)),
            genesis_time: 1_799_988_000,
            slot_duration: Duration::from_secs(12),
            client_commit: "deadbeef",
            prover_revision: Some("17cb5cc6"),
            prover_backend: Some("leanvm"),
            log_inverse_rate: Some(2),
            effective_prover_threads: Some(8),
            // This test drives the gossipsub hooks, so its context declares
            // gossipsub; `waggle_lifecycle.rs` is the Waggle one.
            waggle: None,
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

    let topic = "/eth2/deadbeef/beacon_aggregate_and_proof/ssz_snappy";
    let traffic_collector = traffic::Collector::new(
        recorder.clone(),
        vec![traffic::Topic {
            name: topic.to_owned(),
            rx_scope: traffic::Scope::unavailable("rust-libp2p gossipsub internal"),
            tx_scope: traffic::Scope::unavailable("rust-libp2p gossipsub internal"),
        }],
        traffic::Limits::default(),
    )
    .unwrap();

    // 1. Schedule a committee aggregation duty and prove its seat.
    let c_key = duty::committee_key(10, 0, 0);
    let c_duty = duty::schedule(
        c_key.clone(),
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

    let proof_bytes = b"leanvm-committee-proof-bytes";
    {
        let plan = proof::Plan::new(
            Mode::Production,
            json!({
                "kind": "committee",
                "purpose": "committee_duty",
                "vote_slot": 10,
                "committee_index": 0,
                "committees_per_slot": 16,
                "committee_members": 8,
                "signatures": 8,
            }),
            Some(c_duty),
        )
        .unwrap();
        let mut call = proof::Call::start(0, 8, &[]).unwrap();
        call.starting();
        call.backend_finished();
        call.returned(proof_bytes.len());
        plan.set_claims(json!({ "output_unique": 8 }));
        duty::details(
            &c_key,
            json!({
                "collection_closed": recorder.point(),
                "available_signers": 8,
                "selected_signers": 8,
            }),
        );
        let op_ref = plan.ready("committee").unwrap();
        duty::remember_result(proof_bytes, op_ref);
    }

    // 2. Receive, validate, and insert a gossip aggregate into the proposal pool.
    let gossip_id = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    gossip::received(topic, gossip_id, Some(180_512), Some(179_900));
    let meta = AggregateMetadata::decoded(
        10,
        Some(0),
        "0x2222222222222222222222222222222222222222222222222222222222222222".into(),
        8,
        8,
        Some(&[0xff, 0x01]),
        180_512,
        Some(179_900),
        proof_bytes.len(),
    );
    gossip::annotate(gossip_id, meta.clone());
    gossip::submitted(gossip_id);
    gossip::admitted(gossip_id);
    {
        let _scope = gossip::started(gossip_id);
        gossip::committee_members(8, None);
        gossip::record_current_proof_verify_ns(5_800_000);
        gossip::finished(gossip_id);
    }
    gossip::pool_result(gossip_id, "inserted");
    duty::remember_message(proof_bytes, gossip::message(topic, gossip_id));

    // 2b. Exercise decode, precheck, queue-drop, validation-reject, and
    //     already-covered pool outcomes on distinct gossip messages.
    let bad_decode_id = "0x1111111111111111111111111111111111111111";
    gossip::received(topic, bad_decode_id, Some(42), Some(40));
    gossip::decode_failed(bad_decode_id);

    let precheck_id = "0x2222222222222222222222222222222222222222";
    gossip::received(topic, precheck_id, Some(180_512), Some(179_900));
    gossip::annotate(precheck_id, meta.clone());
    gossip::precheck_finished(precheck_id, "ignored", "duplicate");

    let dropped_id = "0x3333333333333333333333333333333333333333";
    gossip::received(topic, dropped_id, Some(180_512), Some(179_900));
    gossip::annotate(dropped_id, meta.clone());
    gossip::submitted(dropped_id);
    gossip::queue_dropped(dropped_id);

    let unobserved_drop_id = "0x3434343434343434343434343434343434343434";
    gossip::received(topic, unobserved_drop_id, Some(180_512), Some(179_900));
    gossip::annotate(unobserved_drop_id, meta.clone());
    gossip::queue_dropped(unobserved_drop_id);

    let rejected_id = "0x4444444444444444444444444444444444444444";
    gossip::received(topic, rejected_id, Some(180_512), Some(179_900));
    gossip::annotate(rejected_id, meta.clone());
    gossip::queued(rejected_id);
    {
        let _scope = gossip::started(rejected_id);
        gossip::committee_members(8, None);
        gossip::finished(rejected_id);
    }
    gossip::validation_failed(rejected_id, "rejected", "invalid");

    let covered_id = "0x5555555555555555555555555555555555555555";
    gossip::received(topic, covered_id, Some(180_512), Some(179_900));
    gossip::annotate(covered_id, meta.clone());
    gossip::queued(covered_id);
    {
        let _scope = gossip::started(covered_id);
        gossip::committee_members(8, None);
        gossip::finished(covered_id);
    }
    gossip::pool_result(covered_id, "covered");

    // 3. Publish our local committee aggregate and complete the committee duty,
    //    plus exercise duplicate-suppressed and failed publication shapes.
    let handoff_pt = recorder.point();
    let req_pt = recorder.point();
    let ret_pt = recorder.point();
    let pub_extra = duty::publication_metadata(10, Some(42), proof_bytes);
    let pub_ref = gossip::published(
        topic,
        Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        Some(&handoff_pt),
        &req_pt,
        &ret_pt,
        "accepted",
        "none",
        meta.clone(),
        pub_extra,
    )
    .expect("publication reference");
    duty::published(
        10,
        42,
        duty::proof_key(proof_bytes),
        &pub_ref,
        &req_pt,
        &ret_pt,
        duty::Published::Accepted,
    );

    let _ = gossip::published(
        topic,
        Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        Some(&handoff_pt),
        &req_pt,
        &ret_pt,
        "duplicate_suppressed",
        "duplicate",
        meta.clone(),
        json!({}),
    );
    let _ = gossip::published(
        topic,
        Some("0xcccccccccccccccccccccccccccccccccccccccc"),
        None,
        &req_pt,
        &ret_pt,
        "failed",
        "queue_full",
        meta.clone(),
        json!({}),
    );
    let _ = gossip::published(
        topic,
        None,
        None,
        &req_pt,
        &ret_pt,
        "failed",
        "no_peers",
        meta,
        json!({}),
    );

    // 4. Schedule a proposal duty, run a block-merge proving plan, and publish.
    let p_key = duty::proposal_key(12);
    let p_duty = duty::schedule(
        p_key.clone(),
        json!({
            "kind": "proposal",
            "slot": 12,
            "scheduled_publish_unix_ns": "1799988144000000000",
        }),
        Some(7),
    )
    .expect("proposal duty scheduled");
    let seq = duty::sequence(&p_key).expect("proposal sequence");
    let merge_op = {
        let msg_root = [0x22_u8; 32];
        let plan = proof::Plan::new(
            Mode::Production,
            json!({
                "kind": "merge",
                "purpose": "proposal_preparation",
                "proposal_slot": 12,
                "vote_slots": [10],
                "sequence": seq,
            }),
            Some(p_duty),
        )
        .unwrap();
        plan.messages([(msg_root, 10)]);
        let mut call = proof::Call::start(2, 0, &[msg_root]).unwrap();
        call.starting();
        call.backend_finished();
        call.returned(190_000);
        plan.set_claims(json!({
            "input_sum": 16,
            "input_unique": 16,
            "baseline_unique": 0,
            "output_unique": 16,
            "added_unique": 16,
        }));
        plan.take_completion().unwrap().ready("proposal").unwrap()
    };
    duty::details(
        &p_key,
        json!({
            "selection_time": recorder.point(),
            "parent_root": format!("0x{}", "33".repeat(32)),
            "selected_operations": [merge_op],
            "reused_messages": [duty::message(proof_bytes).unwrap()],
            "attestation_records": 1,
            "claims_by_slot": [{ "slot": 10, "claims": 16 }],
        }),
    );
    let prop_req = recorder.point();
    let prop_ret = recorder.point();
    duty::proposal_published(12, &prop_req, &prop_ret, duty::Published::Accepted);

    // 5. A committee duty abandoned at its cutoff, and one closed without a
    //    publication for another reason.
    let late_key = duty::committee_key(11, 3, 1);
    let no_inputs_key = duty::committee_key(11, 4, 1);
    for (key, committee_index) in [(&late_key, 3), (&no_inputs_key, 4)] {
        duty::schedule(
            key.clone(),
            json!({
                "kind": "committee",
                "slot": 11,
                "collection_unix_ns": "1799988137400000000",
                "scheduled_publish_unix_ns": "1799988139800000000",
                "aggregator_position": 1,
                "committee_index": committee_index,
                "committee_members": 8,
                "committees_per_slot": 16,
            }),
            Some(43 + committee_index),
        )
        .expect("committee duty scheduled");
    }
    duty::missed_deadline(&late_key, 1_799_988_139_800_000_000);
    duty::complete(&no_inputs_key, "no_inputs", "no_inputs");
    // A closed duty is not closed again, as an abandonment or otherwise.
    duty::missed_deadline(&no_inputs_key, 1_799_988_139_800_000_000);
    duty::missed_deadline(&c_key, 1_799_988_127_200_000_000);

    // A committee whose attesters split over two votes proves an aggregate
    // for each. Its one duty stays open until the seat is sealed and every
    // registered aggregate settled, each once; a publication closes it at
    // once, and a failure outranks a missed deadline, which outranks a
    // suppression.
    let split = |committee_index: u64, validator: u64| {
        let key = duty::committee_key(13, committee_index, 0);
        duty::schedule(
            key.clone(),
            json!({
                "kind": "committee",
                "slot": 13,
                "collection_unix_ns": "1799988149400000000",
                "scheduled_publish_unix_ns": "1799988151800000000",
                "aggregator_position": 0,
                "committee_index": committee_index,
                "committee_members": 8,
                "committees_per_slot": 16,
            }),
            Some(validator),
        )
        .expect("committee duty scheduled");
        key
    };
    let key_of = |proof: &[u8]| duty::proof_key(proof).unwrap();
    let publish = |validator: u64, proof: &[u8], result: duty::Published| {
        let reference = gossip::published(
            topic,
            Some("0xdddddddddddddddddddddddddddddddddddddddd"),
            None,
            &req_pt,
            &ret_pt,
            if result == duty::Published::Accepted {
                "accepted"
            } else {
                "failed"
            },
            if result == duty::Published::Accepted {
                "none"
            } else {
                "no_peers"
            },
            gossip::AggregateMetadata::unavailable(Some(1), Some(1)),
            json!({}),
        )
        .expect("publication reference");
        duty::published(
            13,
            validator,
            Some(key_of(proof)),
            &reference,
            &req_pt,
            &ret_pt,
            result,
        );
    };
    let two_groups = |proved| duty::SeatResult {
        groups: 2,
        proved,
        ..Default::default()
    };
    // A: the first aggregate is withheld as covered while the seat still
    // proves the second, which is then published.
    let (a1, a2) = (vec![0xa1u8; 300], vec![0xa2u8; 300]);
    let a_key = split(0, 50);
    duty::await_broadcast(&a_key, &a1, 10, 10);
    duty::broadcast_suppressed(&a1);
    duty::await_broadcast(&a_key, &a2, 3, 3);
    duty::seal(&a_key, two_groups(2));
    publish(50, &a2, duty::Published::Accepted);
    duty::broadcast_suppressed(&a2);
    // B: the first aggregate's publication fails before the second is
    // registered, then its covered answer comes too late to count twice; the
    // second is refused when handed back.
    let (b1, b2) = (vec![0xb1u8; 300], vec![0xb2u8; 300]);
    let b_key = split(1, 51);
    duty::await_broadcast(&b_key, &b1, 10, 10);
    publish(51, &b1, duty::Published::Failed);
    duty::await_broadcast(&b_key, &b2, 4, 4);
    duty::broadcast_suppressed(&b1);
    duty::seal(&b_key, two_groups(2));
    duty::broadcast_refused(key_of(&b2), 51, "invalid");
    // C: one group, proved and withheld as covered: its counts are the
    // duty's.
    let c1 = vec![0xc1u8; 300];
    let c_key = split(2, 52);
    duty::await_broadcast(&c_key, &c1, 7, 5);
    duty::seal(
        &c_key,
        duty::SeatResult {
            groups: 1,
            proved: 1,
            single: Some((7, Some(5))),
            ..Default::default()
        },
    );
    duty::broadcast_suppressed(&c1);
    // D: one group's proof failed in the seat, the other's was withheld.
    let d1 = vec![0xd1u8; 300];
    let d_key = split(3, 53);
    duty::await_broadcast(&d_key, &d1, 6, 6);
    duty::seal(
        &d_key,
        duty::SeatResult {
            failed: true,
            ..two_groups(1)
        },
    );
    duty::broadcast_suppressed(&d1);
    // E: once handed out, its covered answer (which may be another seat's
    // request) and another aggregator's refusal settle nothing; its own
    // aggregator publishes it.
    let e1 = vec![0xe1u8; 300];
    let e_key = split(4, 54);
    duty::await_broadcast(&e_key, &e1, 9, 9);
    duty::handed_out(&e1);
    duty::broadcast_suppressed(&e1);
    duty::broadcast_refused(key_of(&e1), 99, "invalid");
    duty::seal(
        &e_key,
        duty::SeatResult {
            groups: 1,
            proved: 1,
            single: Some((9, Some(9))),
            ..Default::default()
        },
    );
    publish(54, &e1, duty::Published::Accepted);

    // 6. Wait slightly past 1s so at least one 1s `pq.aggregate_traffic` window closes.
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    traffic_collector.shutdown();
    pq_events::shutdown(Duration::from_secs(2)).await;

    let mut recs = state.collected.lock().unwrap().clone();
    assert!(!recs.is_empty());
    assert_eq!(recs[0].event_name, "pq.context");
    recs.sort_by_key(|r| r.event_seq);

    // Verify monotonic contiguous event_seq starting at 0 with zero drops.
    for (idx, rec) in recs.iter().enumerate() {
        assert_eq!(rec.schema_version, "eth.telemetry/0.6");
        assert_eq!(rec.event_seq, idx as u64);
    }
    if let Ok(path) = std::env::var("PQ_EVENTS_DUMP") {
        std::fs::write(path, serde_json::to_string_pretty(&recs).unwrap()).unwrap();
    }
    if let Ok(path) = std::env::var("PQ_EVENTS_WIRE_DUMP") {
        let hex_batches: Vec<String> = state
            .wire_batches
            .lock()
            .unwrap()
            .iter()
            .map(hex::encode)
            .collect();
        std::fs::write(path, serde_json::to_string_pretty(&hex_batches).unwrap()).unwrap();
    }

    // The duty fields: every schedule names its nominal publication
    // target, and a cutoff is on abandoned duties and no others.
    let scheduled: Vec<_> = named(&recs, "pq.duty_scheduled");
    assert_eq!(scheduled.len(), 9);
    for data in &scheduled {
        assert!(data["scheduled_publish_unix_ns"].is_string());
        for removed in ["broadcast_unix_ns", "proposal_unix_ns"] {
            assert!(data.get(removed).is_none(), "0.3's {removed} on a schedule");
        }
    }
    let completed: Vec<_> = named(&recs, "pq.duty_completed");
    let outcomes: Vec<_> = completed
        .iter()
        .map(|data| data["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(
        outcomes,
        [
            "published",
            "published",
            "missed_deadline",
            "no_inputs",
            "published",
            "failed",
            "suppressed",
            "failed",
            "published"
        ]
    );
    // A: the published group's counts.
    assert_eq!(
        (
            &completed[4]["available_signers"],
            &completed[4]["selected_signers"]
        ),
        (&json!(3), &json!(3))
    );
    // B: two groups, nothing published: no single group's counts.
    assert_eq!(completed[5]["reason"], "other");
    assert!(completed[5].get("available_signers").is_none());
    // C: its one group's counts; D: the seat's failure outranks.
    assert_eq!(completed[6]["reason"], "already_covered");
    assert_eq!(
        (
            &completed[6]["available_signers"],
            &completed[6]["selected_signers"]
        ),
        (&json!(7), &json!(5))
    );
    assert_eq!(completed[7]["reason"], "backend_error");
    for data in &completed {
        assert!(
            data.get("late").is_none(),
            "0.3's late flag on a completion"
        );
        if data["outcome"] == "missed_deadline" {
            assert_eq!(data["deadline_unix_ns"], "1799988139800000000");
            assert_eq!(data["reason"], "deadline");
            assert!(data.get("published_at").is_none() && data.get("publication").is_none());
        } else {
            assert!(data.get("deadline_unix_ns").is_none());
        }
    }

    let snap = recorder.snapshot();
    assert_eq!(snap.export_errors, 0);
    for (family, counts) in &snap.families {
        assert_eq!(counts.dropped, 0, "unexpected drops for {family}");
    }

    for expected_family in [
        "pq.context",
        "pq.duty_scheduled",
        "pq.operation_admitted",
        "pq.operation_completed",
        "pq.aggregate_received",
        "pq.aggregate_processed",
        "pq.aggregate_publication",
        "pq.duty_completed",
        "pq.aggregate_traffic",
    ] {
        assert!(
            recs.iter().any(|r| r.event_name == expected_family),
            "missing event family {expected_family}"
        );
    }

    // Verify `submitted` and `admission` semantics on rejected queue admission:
    // - when `gossip::submitted` ran before permit exhaustion, `submitted` carries
    //   that pre-admission point (`<= admission.at`);
    // - when `queue_dropped` is reached without a captured `submitted` point,
    //   `submitted` is `{"missing": "not_exposed"}` rather than fabricated.
    let processed: Vec<_> = named(&recs, "pq.aggregate_processed");
    let by_gossip_id = |gid: &str| {
        processed
            .iter()
            .copied()
            .find(|data| data["message"]["gossip_message_id"] == gid)
            .unwrap_or_else(|| panic!("missing pq.aggregate_processed for {gid}"))
    };
    let dropped = by_gossip_id(dropped_id);
    assert_eq!(dropped["admission"]["outcome"], "rejected");
    assert_eq!(dropped["admission"]["reason"], "queue_full");
    let sub_mono: u64 = dropped["submitted"]["mono_ns"]
        .as_str()
        .expect("captured submitted point")
        .parse()
        .unwrap();
    let adm_mono: u64 = dropped["admission"]["at"]["mono_ns"]
        .as_str()
        .expect("captured admission refusal point")
        .parse()
        .unwrap();
    assert!(sub_mono <= adm_mono);

    let unobserved = by_gossip_id(unobserved_drop_id);
    assert_eq!(unobserved["admission"]["outcome"], "rejected");
    assert_eq!(unobserved["admission"]["reason"], "queue_full");
    assert_eq!(unobserved["submitted"], json!({ "missing": "not_exposed" }));

    // Wire 0.6: every aggregate reference names its transport, and a
    // publication says what is known of the first peer queue to take it.
    for event in [
        "pq.aggregate_received",
        "pq.aggregate_processed",
        "pq.aggregate_publication",
    ] {
        for data in named(&recs, event) {
            assert_eq!(data["message"]["transport"], "gossipsub", "{event}");
            assert_eq!(data["message"]["topic"], topic, "{event}");
            assert!(data["message"].get("gossip_id").is_none(), "{event}");
        }
    }
    let publications = named(&recs, "pq.aggregate_publication");
    for data in &publications {
        let dispatch = if data["result"]["outcome"] == "accepted" {
            "not_exposed"
        } else {
            "not_reached"
        };
        assert_eq!(data["origin_dispatch"], json!({ "missing": dispatch }));
    }
    // The accepted publication and its duplicate carried a handoff, read
    // before the call; the one that failed before its ID existed names the
    // transport all the same.
    assert_eq!(publications[0]["handoff"], json!(handoff_pt));
    assert_eq!(publications[1]["handoff"], json!(handoff_pt));
    assert!(publications[2].get("handoff").is_none());
    assert_eq!(
        publications[3]["message"],
        json!({ "topic": topic, "transport": "gossipsub", "missing": "not_created" })
    );
    let reused: Vec<_> = named(&recs, "pq.duty_completed")
        .into_iter()
        .filter_map(|data| data.get("reused_messages"))
        .flat_map(|messages| messages.as_array().cloned().unwrap_or_default())
        .collect();
    assert!(
        reused
            .iter()
            .all(|message| message["transport"] == "gossipsub"),
        "{reused:?}"
    );

    // Verify Prometheus exporter-health series are registered and populated.
    let families = ethlambda_metrics::gather();
    for metric_name in [
        "pq_measurement_generated_total",
        "pq_measurement_dropped_total",
        "pq_measurement_export_unconfirmed_total",
        "pq_measurement_summary_evictions_total",
        "pq_measurement_export_errors_total",
    ] {
        assert!(
            families.iter().any(|f| f.name() == metric_name),
            "Prometheus scrape missing {metric_name}"
        );
    }
}

/// The payloads of the records named `event_name`, in emission order.
fn named<'a>(records: &'a [Record], event_name: &str) -> Vec<&'a serde_json::Value> {
    records
        .iter()
        .filter(|record| record.event_name == event_name)
        .map(|record| &record.data)
        .collect()
}
