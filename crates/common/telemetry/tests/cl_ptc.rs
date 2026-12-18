//! The `cl-ptc` profile end to end: its own context with the sampling
//! policy, sampled publications (accepted, failed at the network, failed
//! before the topic was chosen) and receipts (a copy of one message within
//! the receipt window, another message carrying the same vote, a late vote
//! of a sampled slot), exported over OTLP/HTTP and read back.

mod support;

use std::{sync::Arc, time::Duration};

use ethlambda_telemetry::pq_events::{
    ChainClock, Config, Context, Event, Profile, Protocol, Record, Recorder, Stamp,
    ptc::{self, Delivery, Sampling, Vote},
    publication::PublishResult,
};
use serde_json::{Value, json};
use support::{chain, http_collector, settings};

const SLOT: Duration = Duration::from_millis(100);
const SLOTS_PER_EPOCH: u64 = 8;
const DIGEST: [u8; 4] = [0x01, 0x02, 0x03, 0x04];
const CONTEXT_ID: &str = "ethlambda-bn-cl-ptc";

fn topic() -> String {
    format!(
        "/eth2/{}/payload_attestation_message/ssz_snappy",
        hex::encode(DIGEST)
    )
}

fn vote(slot: u64, validator_index: u64) -> Vote {
    Vote {
        slot,
        validator_index,
        beacon_block_root: [slot as u8; 32],
        payload_present: slot % 2 == 1,
        blob_data_available: true,
    }
}

/// The root a vote's records carry: one signed vote, one root.
fn root(vote: Vote) -> [u8; 32] {
    [(vote.slot as u8) ^ (vote.validator_index as u8) ^ 0x80; 32]
}

async fn start(endpoint: String, positions: &[u64]) -> Arc<Recorder> {
    // Genesis two seconds ago: the receiver is at slot 20 or so.
    let (chain, genesis_time) = chain(Duration::from_secs(2), SLOT);
    let sampling = Sampling::new(SLOTS_PER_EPOCH, Some(positions)).unwrap();
    let mut config = Config::with_sampling(
        settings(endpoint, Protocol::HttpProtobuf, "ethlambda-bn"),
        vec![Context::new(
            Profile::Ptc,
            CONTEXT_ID,
            ptc::context_data(&chain, &sampling),
        )],
        ChainClock::new(genesis_time, SLOT),
        None,
        Some(sampling),
    )
    .unwrap();
    config.flush_interval = Duration::from_millis(25);
    Recorder::start(config).unwrap()
}

fn data<'a>(records: &'a [Record], event: &str) -> Vec<&'a Value> {
    records
        .iter()
        .filter(|record| record.event_name == event)
        .map(|record| &record.data)
        .collect()
}

fn receive(recorder: &Recorder, id: u8, vote: Vote) {
    let topic = topic();
    recorder.ptc_received(
        Delivery {
            received: Stamp::now(),
            topic: &topic,
            gossip_id: &[id; 20],
            fork_digest: DIGEST,
        },
        vote,
        || root(vote),
    );
}

#[tokio::test]
async fn sampled_ptc_votes_are_published_and_received() {
    let (collector, endpoint) = http_collector().await;
    let recorder = start(endpoint, &[1, 5]).await;

    // Publications: only sampled vote slots open one, decided before the
    // vote is hashed.
    let mut hashed = false;
    let unsampled = recorder.ptc_publication(vote(2, 7), || {
        hashed = true;
        [0; 32]
    });
    assert!(unsampled.is_none());
    assert!(!hashed, "an unsampled vote is never hashed");
    let accepted = vote(9, 7);
    Box::new(
        recorder
            .ptc_publication(accepted, || root(accepted))
            .unwrap(),
    )
    .on_topic(&topic(), DIGEST)
    .finish(
        Stamp::now(),
        Stamp::now(),
        PublishResult::Accepted,
        Some(&[0x91; 20]),
    );
    let no_peers = vote(13, 8);
    Box::new(
        recorder
            .ptc_publication(no_peers, || root(no_peers))
            .unwrap(),
    )
    .on_topic(&topic(), DIGEST)
    .finish(
        Stamp::now(),
        Stamp::now(),
        PublishResult::Failed("no_peers"),
        None,
    );
    // Refused before the topic was chosen: no fork digest, no invocation.
    let refused = vote(17, 9);
    Box::new(recorder.ptc_publication(refused, || root(refused)).unwrap())
        .finish_locally("shutdown");

    // Receipts: an unsampled vote, a sampled one, one message twice within
    // the window, another message carrying that same vote, and a late vote
    // of a sampled slot arriving epochs after it.
    let mut hashed = false;
    let topic = topic();
    recorder.ptc_received(
        Delivery {
            received: Stamp::now(),
            topic: &topic,
            gossip_id: &[0x20; 20],
            fork_digest: DIGEST,
        },
        vote(4, 1),
        || {
            hashed = true;
            [0; 32]
        },
    );
    assert!(!hashed, "an unsampled vote reserves and hashes nothing");
    receive(&recorder, 0x21, vote(5, 1));
    receive(&recorder, 0x22, vote(9, 2));
    receive(&recorder, 0x22, vote(9, 2));
    receive(&recorder, 0x23, vote(9, 2));
    receive(&recorder, 0x24, vote(1, 3));

    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    collector.dump("cl-ptc-votes");
    let records = collector.records();
    assert!(records.iter().all(|record| record.context_id == CONTEXT_ID));

    let context = &records[0].data;
    assert_eq!(records[0].event_name, "eth.cl.context");
    assert_eq!(
        context["ptc_sampling"],
        json!({ "slots_per_epoch": 8, "slot_positions": [1, 5] })
    );
    assert_eq!(
        context["limits"],
        json!({ "dedup_slots": 4, "max_tracked_receipts": 4096, "summary_timeout_slots": 2 })
    );
    assert_eq!(context["coverage"].as_array().unwrap().len(), 1);
    assert_eq!(
        context["coverage"][0]["object_kind"],
        "payload_attestation_message"
    );
    assert!(context.get("attestation_sampling").is_none());

    let publications = data(&records, "eth.cl.object_publication");
    assert_eq!(publications.len(), 3);
    let first = publications[0];
    assert_eq!(first["object_kind"], "payload_attestation_message");
    assert_eq!(first["role"], "api_submission");
    assert_eq!(first["origin"], json!({ "basis": "unknown" }));
    assert_eq!(first["message"]["topic"], topic);
    assert_eq!(
        first["message"]["gossip_id"],
        format!("0x{}", "91".repeat(20))
    );
    assert_eq!(first["result"]["outcome"], "accepted");
    assert!(first.get("attestation_subnet").is_none());
    assert_eq!(
        first["object"],
        json!({
            "kind": "payload_attestation_message",
            "fork_digest": "0x01020304",
            "slot": 9,
            "validator_index": "7",
            "beacon_block_root": format!("0x{}", "09".repeat(32)),
            "payload_present": true,
            "blob_data_available": true,
            "signed_vote_root": format!("0x{}", hex::encode(root(accepted))),
        })
    );
    assert_eq!(publications[1]["object"]["fork_digest"], "0x01020304");
    assert_eq!(publications[1]["result"]["stage"], "network");
    assert_eq!(publications[1]["result"]["reason"], "no_peers");
    assert_eq!(
        publications[2]["object"]["fork_digest"],
        json!({ "missing": "not_exposed" })
    );
    assert_eq!(publications[2]["result"]["stage"], "local");
    assert_eq!(publications[2]["result"]["reason"], "shutdown");
    assert_eq!(
        publications[2]["invoked"],
        json!({ "missing": "not_reached" })
    );

    let received = data(&records, "eth.cl.object_received");
    let seen: Vec<(u64, String)> = received
        .iter()
        .map(|d| {
            (
                d["object"]["slot"].as_u64().unwrap(),
                d["message"]["gossip_id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let id = |byte: &str| format!("0x{}", byte.repeat(20));
    assert_eq!(
        seen,
        [(5, id("21")), (9, id("22")), (9, id("23")), (1, id("24")),]
    );
    for receipt in &received {
        assert_eq!(receipt["object_kind"], "payload_attestation_message");
        assert_eq!(receipt["source"], "gossip");
        assert_eq!(receipt["message"]["topic"], topic);
        assert_eq!(receipt["object"]["fork_digest"], "0x01020304");
        assert!(receipt.get("attestation_subnet").is_none());
    }
    assert_eq!(
        received[1]["object"]["signed_vote_root"], received[2]["object"]["signed_vote_root"],
        "one signed vote, one root, whichever message carried it"
    );
    assert_eq!(
        recorder.snapshot().event(Event::ClObjectReceived).generated,
        4
    );
}
