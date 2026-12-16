//! The `cl` profile end to end: gossip receipts and processing summaries,
//! native stages with each kind of owner, publications (resolved, failed
//! locally, dropped unresolved, expired at an opportunity), the two-slot
//! expiry (at a hook and at shutdown) and the shutdown interruption, exported
//! over OTLP/HTTP to a stand-in collector and read back. The bounded receipt
//! window and pending-summary budget are checked at their limits.

mod support;

use std::{sync::Arc, time::Duration};

use ethlambda_telemetry::pq_events::{
    ChainClock, Config, Context, Event, Profile, Protocol, Record, Recorder, Stamp,
    attestation::{self, Sampling, Vote},
    cl::{self, CausalAttempt, Correlation, Disposition, Object, ObjectKind, Stage, StageOutcome},
    publication::{Handoff, PublishResult, Role},
};
use serde_json::Value;
use support::{chain, http_collector, settings};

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
    recorder: &Recorder,
    kind: ObjectKind,
    id: u8,
    object: Option<Object>,
    outcome: Disposition,
) -> Option<Correlation> {
    let topic = match kind {
        ObjectKind::BeaconBlock => BLOCK_TOPIC,
        ObjectKind::ExecutionPayloadEnvelope => ENVELOPE_TOPIC,
    };
    let token = recorder.cl_received(kind, topic, &[id; 20]);
    recorder.cl_decode_started(token);
    let decoded = object.is_some();
    recorder.cl_decoded(token, None, object);
    if decoded {
        recorder.cl_validation_started(token);
    }
    let forwarded = matches!(outcome, Disposition::Accepted | Disposition::Deferred);
    recorder.cl_concluded(token, outcome, forwarded)
}

fn data<'a>(records: &'a [Record], event: &str) -> Vec<&'a Value> {
    records
        .iter()
        .filter(|record| record.event_name == event)
        .map(|record| &record.data)
        .collect()
}

async fn start(endpoint: String) -> Arc<Recorder> {
    let (chain, genesis_time) = chain(Duration::from_secs(60), SLOT);
    let mut config = Config::new(
        settings(endpoint, Protocol::HttpProtobuf, "ethlambda-bn"),
        vec![Context::new(
            Profile::Cl,
            "ethlambda-bn-cl",
            cl::context_data(&chain, true),
        )],
        ChainClock::new(genesis_time, SLOT),
        None,
    )
    .unwrap();
    config.flush_interval = Duration::from_millis(25);
    Recorder::start(config).unwrap()
}

#[tokio::test]
async fn cl_lifecycle_exports_receipts_summaries_stages_and_publications() {
    let (collector, endpoint) = http_collector().await;
    let recorder = start(endpoint).await;

    // Gossip: accepted, deferred, a decode error, a capacity drop and a
    // duplicate, each a receipt and a closed summary. Only the objects that
    // go on to the chain actor get a stage correlation.
    let accepted = deliver(
        &recorder,
        ObjectKind::BeaconBlock,
        1,
        Some(block(10)),
        Disposition::Accepted,
    );
    let deferred = deliver(
        &recorder,
        ObjectKind::BeaconBlock,
        2,
        Some(block(11)),
        Disposition::Deferred,
    );
    assert!(
        deliver(
            &recorder,
            ObjectKind::BeaconBlock,
            3,
            None,
            Disposition::DecodeError
        )
        .is_none()
    );
    assert!(
        deliver(
            &recorder,
            ObjectKind::BeaconBlock,
            4,
            Some(block(12)),
            Disposition::Dropped
        )
        .is_none()
    );
    assert!(
        deliver(
            &recorder,
            ObjectKind::BeaconBlock,
            5,
            Some(block(13)),
            Disposition::Duplicate
        )
        .is_none()
    );
    let gossip_envelope = deliver(
        &recorder,
        ObjectKind::ExecutionPayloadEnvelope,
        6,
        Some(envelope(10, None)),
        Disposition::Accepted,
    );
    // An envelope that fails its SSZ decode: gossip ignores it, the attempt
    // is still a decode error.
    assert!(
        deliver(
            &recorder,
            ObjectKind::ExecutionPayloadEnvelope,
            9,
            None,
            Disposition::Ignored
        )
        .is_none()
    );

    // The gossip block's attempt is what a later record links to.
    let CausalAttempt::Known(attempt) = recorder.cl_processing_attempt(accepted) else {
        panic!("the accepted block's attempt is carried");
    };
    assert_eq!(
        recorder.cl_processing_attempt(Some(Correlation::Local)),
        CausalAttempt::Local
    );
    assert_eq!(
        recorder.cl_processing_attempt(None),
        CausalAttempt::Unavailable
    );

    // Native stages: the gossip block's import names its attempt, the
    // envelope runs through availability, two engine answers and import.
    recorder.cl_stage(&block(10), accepted, Stage::Import, StageOutcome::Success);
    recorder.cl_stage(
        &block(11),
        deferred,
        Stage::Import,
        StageOutcome::InvalidObject,
    );
    let env = envelope(10, Some([0xab; 32]));
    recorder.cl_stage(
        &env,
        gossip_envelope,
        Stage::DataAvailability,
        StageOutcome::Success,
    );
    recorder.cl_stage(
        &env,
        gossip_envelope,
        Stage::Execution,
        StageOutcome::Syncing,
    );
    recorder.cl_stage(&env, gossip_envelope, Stage::Execution, StageOutcome::Valid);
    recorder.cl_stage(&env, gossip_envelope, Stage::Import, StageOutcome::Success);
    recorder.cl_stage(
        &envelope(14, Some([0xcd; 32])),
        None,
        Stage::Execution,
        StageOutcome::Timeout,
    );
    recorder.cl_stage(
        &envelope(14, Some([0xcd; 32])),
        None,
        Stage::Execution,
        StageOutcome::InvalidBlockHash,
    );
    // A block has no availability or execution stage of its own.
    recorder.cl_stage(&block(10), accepted, Stage::Execution, StageOutcome::Valid);

    // This node's own block, built here: published, then imported with no
    // receipt; its envelope, of the payload built here, then fails.
    let built = Role::built_for(15, 7);
    let published = Box::new(
        recorder
            .cl_publication_as(block(15), built.clone())
            .unwrap(),
    )
    .on_topic(BLOCK_TOPIC, [0x61, 0xe1, 0xfb, 0x56]);
    let invoked = Stamp::now();
    let returned = Stamp::now();
    published.finish(
        invoked,
        returned,
        PublishResult::Accepted,
        Some(&[0x15; 20]),
    );
    recorder.cl_stage(
        &block(15),
        Some(Correlation::Local),
        Stage::Import,
        StageOutcome::Success,
    );
    Box::new(
        recorder
            .cl_publication_as(envelope(15, None), built)
            .unwrap(),
    )
    .on_topic(ENVELOPE_TOPIC, [0x61, 0xe1, 0xfb, 0x56])
    .finish(
        Stamp::now(),
        Stamp::now(),
        PublishResult::Failed("no_peers"),
        None,
    );
    // Refused by the stopped p2p actor's mailbox, which drops its own end of
    // the handoff: the caller's end still closes it as a local failure.
    let handoff = Handoff::new(recorder.cl_publication(block(16)).unwrap());
    drop(handoff.clone());
    handoff.refused();
    Box::new(recorder.cl_publication(block(21)).unwrap())
        .on_topic(BLOCK_TOPIC, [0x61, 0xe1, 0xfb, 0x56])
        .finish(Stamp::now(), Stamp::now(), PublishResult::Duplicate, None);
    // Dropped with no result, as a message the stopped p2p actor discards.
    let handoff = Handoff::new(recorder.cl_publication(block(19)).unwrap());
    let in_mailbox = handoff.clone();
    drop(handoff);
    drop(in_mailbox);
    // A req/resp block carries no correlation.
    recorder.cl_stage(&block(17), None, Stage::Import, StageOutcome::Success);

    // A summary still open past two slots closes as expired at the next
    // opportunity, and its late verdict adds nothing.
    let stuck = recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &[7u8; 20]);
    recorder.cl_decode_started(stuck);
    recorder.cl_decoded(stuck, None, Some(block(18)));
    recorder.cl_validation_started(stuck);
    let late_decode = recorder.cl_received(
        ObjectKind::ExecutionPayloadEnvelope,
        ENVELOPE_TOPIC,
        &[11u8; 20],
    );
    recorder.cl_decode_started(late_decode);
    tokio::time::sleep(SLOT * 3).await;
    // A decode that fails past the horizon: the failure, known at this
    // opportunity, closes the attempt, not the expiry.
    recorder.cl_decoded(late_decode, None, None);
    recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &[8u8; 20]);
    assert_eq!(
        recorder.cl_concluded(stuck, Disposition::Accepted, true),
        None
    );
    assert_eq!(
        recorder.cl_concluded(late_decode, Disposition::Ignored, false),
        None
    );

    // A publication whose horizon ends before `publish` closes as expired
    // at its next opportunity. Shutdown closes delivery 8, open past its
    // horizon with no hook since, as expired, and delivery 10, open for one
    // slot, as interrupted.
    let late = Box::new(recorder.cl_publication(block(20)).unwrap());
    tokio::time::sleep(SLOT * 3 / 2).await;
    recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &[10u8; 20]);
    tokio::time::sleep(SLOT).await;
    assert!(late.at_opportunity().is_none());
    recorder.close_open_work();
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("cl");
    let records = collector.records();

    let context = &records[0];
    assert_eq!(context.event_name, "eth.cl.context");
    assert_eq!(context.context_id, "ethlambda-bn-cl");
    assert_eq!(
        context.data["clock"]["source_process_id"],
        Value::String(recorder.process_id().to_owned())
    );
    for (index, record) in records.iter().enumerate() {
        assert_eq!(
            record.event_seq, index as u64,
            "contiguous, nothing dropped"
        );
        assert_eq!(record.context_id, "ethlambda-bn-cl");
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
    assert_eq!(processed[0]["attempt"], serde_json::json!(attempt));
    for decode_error in [processed[2], processed[6], processed[8]] {
        assert_eq!(decode_error["object"]["missing"], "not_decoded");
        assert_eq!(decode_error["validation_started"]["missing"], "not_reached");
    }
    for d in &processed {
        assert_eq!(d["submitted"]["missing"], "not_applicable");
        assert_eq!(d["admission"]["outcome"], "not_applicable");
    }

    let stages = data(&records, "eth.cl.object_stage");
    assert_eq!(stages.len(), 10, "the block execution stage is not emitted");
    assert_eq!(stages[0]["related_attempt"], processed[0]["attempt"]);
    assert_eq!(stages[0]["related_receipt"], received[0]["receipt"]);
    assert_eq!(stages[1]["outcome"], "error");
    assert_eq!(stages[1]["reason"], "invalid_object");
    assert_eq!(stages[3]["outcome"], "syncing");
    assert_eq!(stages[6]["related_attempt"]["missing"], "not_exposed");
    assert_eq!(
        (stages[7]["outcome"].as_str(), stages[7]["reason"].as_str()),
        (Some("invalid"), Some("invalid_block_hash"))
    );
    assert_eq!(stages[8]["related_attempt"]["missing"], "not_applicable");
    assert_eq!(stages[9]["related_receipt"]["missing"], "not_exposed");

    let publications = data(&records, "eth.cl.object_publication");
    assert_eq!(publications.len(), 6);
    assert_eq!(publications[0]["result"]["outcome"], "accepted");
    assert_eq!(publications[0]["message"]["topic"], BLOCK_TOPIC);
    assert_eq!(publications[1]["result"]["reason"], "no_peers");
    assert_eq!(publications[2]["result"]["stage"], "local");
    assert_eq!(publications[2]["invoked"]["missing"], "not_reached");
    assert_eq!(publications[3]["result"]["outcome"], "duplicate_suppressed");
    // The block and envelope built here name their duty; the rest came from
    // API callers of unknown provenance.
    for built in &publications[..2] {
        assert_eq!(built["role"], "originator");
        assert_eq!(
            built["origin"],
            serde_json::json!({ "basis": "local_duty", "reference": "proposer_duty/15/7" })
        );
    }
    for submitted in &publications[2..] {
        assert_eq!(submitted["role"], "api_submission");
        assert_eq!(
            submitted["origin"],
            serde_json::json!({ "basis": "unknown" })
        );
    }
    for (publication, cause) in [
        (publications[4], "interrupted"),
        (publications[5], "expired"),
    ] {
        assert_eq!(publication["result"]["outcome"], "unknown");
        assert_eq!(publication["invoked"]["missing"], "not_reached");
        assert_eq!(publication["closed"]["cause"], cause);
    }

    let counters = recorder.snapshot();
    for (name, family) in &counters.families {
        assert_eq!(family.dropped, 0, "{name} dropped");
    }
    // Every publication released its budget entry.
    assert!(recorder.cl_publication(block(22)).is_some());
}

#[tokio::test]
async fn the_receipt_pool_and_the_pending_budget_are_bounded() {
    let (_collector, endpoint) = http_collector().await;
    let recorder = start(endpoint).await;
    // Fill the shared budget with open attempts: every new delivery is still
    // a receipt until the key pool is full, but its attempt is lost.
    for id in 0..cl::MAX_TRACKED as u32 {
        recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &id.to_le_bytes());
    }
    let lost_attempts = recorder
        .snapshot()
        .event(Event::ClObjectProcessed)
        .observation_losses;
    assert_eq!(lost_attempts, 0);
    // A publication needs an entry of the same budget.
    assert!(recorder.cl_publication(block(1)).is_none());
    recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &[0xff; 20]);
    let snapshot = recorder.snapshot();
    // The key pool is full too: the new key loses tracking, and its attempt
    // has no budget.
    assert_eq!(
        snapshot.event(Event::ClObjectReceived).observation_losses,
        1
    );
    assert_eq!(
        snapshot.event(Event::ClObjectProcessed).observation_losses,
        1
    );
    assert_eq!(
        snapshot
            .event(Event::ClObjectPublication)
            .observation_losses,
        1
    );
    assert_eq!(
        snapshot.event(Event::ClObjectReceived).generated,
        cl::MAX_TRACKED as u64
    );
    // Shutdown closes every open attempt as interrupted, freeing the budget.
    recorder.close_open_work();
    assert!(recorder.cl_publication(block(2)).is_some());
    assert!(recorder.shutdown(Duration::from_secs(5)).await);
}

/// Threads opening attempts, concluding them into correlations and opening
/// publications side by side hold one budget between them: a correlation
/// takes its attempt's entry, and the total never passes the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_pending_summary_comes_out_of_one_budget() {
    let (_collector, endpoint) = http_collector().await;
    let recorder = start(endpoint).await;
    // All but a few entries are publications, so the threads contend for what
    // is left.
    const LEFT: usize = 6;
    let publications: Vec<_> = (0..cl::MAX_TRACKED - LEFT)
        .map(|_| recorder.cl_publication(block(1)).unwrap())
        .collect();
    let held = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..500 {
                    let taken: Vec<_> = (0..LEFT)
                        .filter_map(|_| recorder.cl_publication(block(2)))
                        .collect();
                    let now = held.fetch_add(taken.len(), std::sync::atomic::Ordering::SeqCst)
                        + taken.len();
                    assert!(now <= LEFT, "{now} over the bound");
                    held.fetch_sub(taken.len(), std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });

    // The last entries go to attempts whose objects are forwarded: each
    // correlation keeps its attempt's entry, so none is free after it.
    for id in 0..LEFT as u8 {
        let correlation = deliver(
            &recorder,
            ObjectKind::BeaconBlock,
            id,
            Some(block(3)),
            Disposition::Accepted,
        );
        assert!(correlation.is_some(), "{id}");
    }
    assert!(recorder.cl_publication(block(4)).is_none());
    // An attempt that forwards nothing gives its entry back.
    drop(publications);
    assert!(recorder.cl_publication(block(5)).is_some());
    assert!(recorder.shutdown(Duration::from_secs(5)).await);
}

/// Stage correlations hold their entries of the shared budget until their
/// window ends and something retires them. A publication the full budget
/// would refuse retires them first, a vote's as well as a block's, so
/// correlations past their window never starve this node's own
/// publications.
#[tokio::test]
async fn expired_correlations_give_their_entries_back_to_publications() {
    // Long enough that filling the budget ends well inside one window, short
    // enough to wait a window out.
    const WINDOW_SLOT: Duration = Duration::from_millis(40);
    let (_collector, endpoint) = http_collector().await;
    let (chain, genesis_time) = chain(Duration::from_secs(60), WINDOW_SLOT);
    let sampling = Sampling::new(8, None).unwrap();
    let mut config = Config::new(
        settings(endpoint, Protocol::HttpProtobuf, "ethlambda-bn"),
        vec![
            Context::new(
                Profile::Cl,
                "ethlambda-bn-cl",
                cl::context_data(&chain, true),
            ),
            Context::new(
                Profile::Attestation,
                "ethlambda-bn-cl-attestation",
                attestation::context_data(&chain, &sampling),
            ),
        ],
        ChainClock::new(genesis_time, WINDOW_SLOT),
        Some(sampling),
    )
    .unwrap();
    config.flush_interval = Duration::from_millis(25);
    let recorder = Recorder::start(config).unwrap();
    let vote = Vote {
        slot: 3,
        beacon_block_root: [3; 32],
        committee_index: 0,
        attester_index: 9,
    };
    let lost_publications = || {
        recorder
            .snapshot()
            .event(Event::ClObjectPublication)
            .observation_losses
    };

    // Every entry goes to a correlation: each attempt's object is forwarded.
    for id in 0..cl::MAX_TRACKED as u32 {
        let token = recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &id.to_le_bytes());
        recorder.cl_decoded(token, None, Some(block(3)));
        let correlation = recorder.cl_concluded(token, Disposition::Accepted, true);
        assert!(correlation.is_some(), "{id}");
    }
    // Inside their window, they refuse both kinds of publication.
    assert!(
        recorder
            .attestation_publication(vote, 0, || [7; 32])
            .is_none()
    );
    assert!(recorder.cl_publication(block(4)).is_none());
    assert_eq!(lost_publications(), 2);

    tokio::time::sleep(WINDOW_SLOT * (cl::DEDUP_SLOTS as u32 + 2)).await;
    // Past it, with no receipt or stage in between to retire them: the vote's
    // publication, which reclaims nothing ahead of asking, is taken first.
    let publication = recorder.attestation_publication(vote, 0, || [7; 32]);
    assert!(publication.is_some());
    assert!(recorder.cl_publication(block(5)).is_some());
    assert_eq!(lost_publications(), 2);
    drop(publication);
    assert!(recorder.shutdown(Duration::from_secs(5)).await);
}

/// Two copies of one gossip message, processed side by side, are two
/// attempts: what happens to one, even after its horizon, never reaches the
/// other, and both name the one receipt.
#[tokio::test]
async fn copies_of_one_message_keep_their_own_attempts() {
    let (collector, endpoint) = http_collector().await;
    let recorder = start(endpoint).await;
    let id = [9u8; 20];
    let first = recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &id);
    let second = recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &id);
    assert_ne!(first, second);
    recorder.cl_decode_started(first);
    recorder.cl_decoded(first, None, None);
    recorder.cl_decode_started(second);
    recorder.cl_decoded(second, None, Some(block(30)));
    recorder.cl_validation_started(second);
    assert!(
        recorder
            .cl_concluded(second, Disposition::Accepted, true)
            .is_some()
    );
    assert!(
        recorder
            .cl_concluded(first, Disposition::Ignored, false)
            .is_none()
    );

    // A worker whose attempt expired finishes while a later copy is open.
    let expired = recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &id);
    tokio::time::sleep(SLOT * 3).await;
    let open = recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &id);
    recorder.cl_decoded(expired, None, None);
    assert!(
        recorder
            .cl_concluded(expired, Disposition::Rejected, true)
            .is_none()
    );
    recorder.cl_decoded(open, None, Some(block(30)));
    recorder.cl_validation_started(open);
    recorder.cl_concluded(open, Disposition::Duplicate, false);
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("cl-copies");
    let records = collector.records();
    let received = data(&records, "eth.cl.object_received");
    assert_eq!(received.len(), 1, "one first observation");
    let processed = data(&records, "eth.cl.object_processed");
    let outcomes: Vec<(&str, &str)> = processed
        .iter()
        .map(|d| {
            (
                d["outcome"].as_str().unwrap(),
                d["closed"]["cause"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            ("accepted", "resolved"),
            ("decode_error", "resolved"),
            ("unknown", "expired"),
            ("ignored", "resolved"),
        ]
    );
    let attempts: std::collections::BTreeSet<String> =
        processed.iter().map(|d| d["attempt"].to_string()).collect();
    assert_eq!(attempts.len(), 4);
    assert!(
        processed
            .iter()
            .all(|d| d["receipt"] == received[0]["receipt"])
    );
}

/// A hook meeting a backlog of expired summaries closes a few of them, not
/// the backlog, and still opens its own attempt with the whole budget spent.
#[tokio::test]
async fn a_hook_closes_a_bounded_part_of_an_expired_backlog() {
    let (_collector, endpoint) = http_collector().await;
    let recorder = start(endpoint).await;
    for id in 0..cl::MAX_TRACKED as u32 {
        recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &id.to_le_bytes());
    }
    tokio::time::sleep(SLOT * 3).await;
    let closed = || {
        recorder
            .snapshot()
            .event(Event::ClObjectProcessed)
            .generated
    };
    let lost = || {
        recorder
            .snapshot()
            .event(Event::ClObjectProcessed)
            .observation_losses
    };
    let before = (closed(), lost());
    let token = recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &[0xfe; 20]);
    assert_eq!(closed() - before.0, cl::MAX_EXPIRED_PER_HOOK as u64);
    assert_eq!(lost(), before.1, "its own attempt found room");
    recorder.cl_decode_started(token);
    assert_eq!(closed() - before.0, 2 * cl::MAX_EXPIRED_PER_HOOK as u64);
    // Shutdown closes the rest.
    recorder.close_open_work();
    assert_eq!(closed() - before.0, cl::MAX_TRACKED as u64 + 1);
    assert!(recorder.shutdown(Duration::from_secs(5)).await);
}
