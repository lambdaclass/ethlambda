//! End-to-end lifecycle test for `eth.telemetry/0.3` PQ events and Prometheus
//! exporter-health metrics (`EXPORTER_HEALTH.md`).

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

#[tokio::test]
async fn full_pq_telemetry_lifecycle_delivers_all_active_event_families_and_health_metrics() {
    let collected: Arc<Mutex<Vec<Record>>> = Arc::new(Mutex::new(Vec::new()));
    let collected_clone = collected.clone();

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
        .with_state(collected_clone);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let context_data = json!({
        "network": "pq-devnet-2",
        "genesis_root": "0x1111111111111111111111111111111111111111111111111111111111111111",
        "genesis_unix_ns": "1799988000000000000",
        "slot_ns": "12000000000",
        "client_commit": "deadbeef",
        "hardware_ref": "test-host",
        "metrics_node_ref": "deployment:ethlambda-0",
        "schedule_ref": "per-duty collection/broadcast/proposal timestamps",
        "gossip_id_algorithm": "ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20]",
        "instrumentation_revision": "ethlambda-eth.telemetry/0.3",
        "hooks": {
            "receipt": { "code_location": "test", "decompression": "after", "deduplication": "after" },
            "validation_start": "test",
            "validation_batching": "individual",
            "validation_batch": "Not applicable",
            "validation_finish": "test",
            "usable": "test",
            "publish": "test",
            "backend_start": "test",
            "backend_finish": "test",
            "backend_scope": "test",
            "caller_scope": "test",
            "proof_verify_scope": "test"
        },
        "unavailable": ["prover_revision", "proof_parameters", "effective_prover_threads"]
    });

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
            "committee_index": 0,
            "aggregator_position": 0,
            "collection_cutoff_unix_ns": "1800000004800000000",
            "broadcast_unix_ns": "9999999999999999999",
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
                "slot": 10,
                "committee_index": 0,
                "attestation_data_root": "0x2222222222222222222222222222222222222222222222222222222222222222",
                "signers": 8,
                "committee_members": 8,
            }),
            Some(c_duty),
        )
        .unwrap();
        let mut call = proof::Call::start(0, 8, &[]).unwrap();
        call.starting();
        call.backend_finished();
        call.returned(proof_bytes.len());
        let op_ref = plan
            .take_completion()
            .unwrap()
            .ready("pool_installed")
            .unwrap();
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
    {
        let _scope = gossip::started(gossip_id);
        gossip::committee_members(8, None);
        gossip::record_current_proof_verify_ns(5_800_000);
        gossip::finished(gossip_id);
    }
    gossip::pool_result(gossip_id, "inserted");
    duty::remember_message(
        proof_bytes,
        json!({ "topic": topic, "gossip_id": gossip_id }),
    );

    // 3. Publish our local committee aggregate and complete the committee duty.
    let req_pt = recorder.point();
    let ret_pt = recorder.point();
    let pub_extra = duty::publication_metadata(10, Some(42), proof_bytes);
    let pub_ref = gossip::published(
        topic,
        Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        &req_pt,
        &ret_pt,
        true,
        "none",
        meta,
        pub_extra,
    )
    .expect("publication reference");
    duty::published(10, Some(42), &pub_ref, &req_pt, &ret_pt, true);

    // 4. Schedule a proposal duty, run a block-merge proving plan, and publish.
    let p_key = duty::proposal_key(12);
    let p_duty = duty::schedule(
        p_key.clone(),
        json!({
            "kind": "proposal",
            "slot": 12,
            "proposal_unix_ns": "9999999999999999999",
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
                "proposal_slot": 12,
                "trigger": "ahead_of_slot",
                "sequence": seq,
                "plan_total_calls": 1,
                "parent_root": "0x3333333333333333333333333333333333333333333333333333333333333333",
            }),
            Some(p_duty),
        )
        .unwrap();
        plan.messages([(msg_root, 10)]);
        let mut call = proof::Call::start(2, 0, &[msg_root]).unwrap();
        call.starting();
        call.backend_finished();
        call.returned(190_000);
        plan.set_claims(json!({ "unique_pairs": 16, "signers": 16 }));
        plan.take_completion()
            .unwrap()
            .ready("proposal_selected")
            .unwrap()
    };
    duty::details(
        &p_key,
        json!({
            "selection_time": recorder.point(),
            "selected_operations": [merge_op],
            "reused_messages": [duty::message(proof_bytes).unwrap()],
        }),
    );
    let prop_req = recorder.point();
    let prop_ret = recorder.point();
    duty::proposal_published(12, &prop_req, &prop_ret, true);

    // 5. Wait slightly past 1s so at least one 1s `pq.aggregate_traffic` window closes.
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    traffic_collector.shutdown();
    pq_events::shutdown(Duration::from_secs(2)).await;

    let mut recs = collected.lock().unwrap().clone();
    assert!(!recs.is_empty());
    assert_eq!(recs[0].event_name, "pq.context");
    recs.sort_by_key(|r| r.event_seq);

    // Verify monotonic contiguous event_seq starting at 0 with zero drops.
    for (idx, rec) in recs.iter().enumerate() {
        assert_eq!(rec.schema_version, "eth.telemetry/0.3");
        assert_eq!(rec.event_seq, idx as u64);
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
        "pq.aggregate_published",
        "pq.duty_completed",
        "pq.aggregate_traffic",
    ] {
        assert!(
            recs.iter().any(|r| r.event_name == expected_family),
            "missing event family {expected_family}"
        );
    }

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
