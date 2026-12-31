//! The `cl-attestation` profile end to end: its own context with the
//! sampling policy, sampled publications and receipts (late votes across an
//! epoch boundary, a vote on a wrong route next to the same vote on its
//! expected route, a copy within the receipt window), and the effective
//! subnet subscription history (start snapshot, accepted changes, epoch
//! snapshot, a lost record and its recovery snapshot, two overlapping fork
//! digests), exported over OTLP/HTTP and read back.

mod support;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use ethlambda_telemetry::pq_events::{
    ChainClock, Config, Context, Event, Profile, Protocol, Record, Recorder, Stamp,
    attestation::{self, Delivery, Sampling, SnapshotCause, Vote},
    publication::PublishResult,
};
use serde_json::Value;
use support::{chain, http_collector, settings, settle};

const SLOT: Duration = Duration::from_millis(100);
const SLOTS_PER_EPOCH: u64 = 8;
const DIGEST: [u8; 4] = [0x01, 0x02, 0x03, 0x04];
const NEXT_DIGEST: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

fn topic(digest: [u8; 4], subnet: u64) -> String {
    format!(
        "/eth2/{}/beacon_attestation_{subnet}/ssz_snappy",
        hex::encode(digest)
    )
}

fn vote(slot: u64, attester_index: u64) -> Vote {
    Vote {
        slot,
        beacon_block_root: [slot as u8; 32],
        committee_index: 0,
        attester_index,
    }
}

async fn start(endpoint: String, positions: &[u64], queue: usize) -> (Arc<Recorder>, u64) {
    start_for(endpoint, positions, queue, None)
}

/// [`start`] for a node whose operator names the producer of what its API is
/// handed, or does not.
fn start_for(
    endpoint: String,
    positions: &[u64],
    queue: usize,
    producer: Option<&str>,
) -> (Arc<Recorder>, u64) {
    // Genesis two epochs ago, so the receiver's own slots are well past it.
    let (chain, genesis_time) = chain(Duration::from_secs(2), SLOT);
    let sampling = Sampling::new(SLOTS_PER_EPOCH, Some(positions)).unwrap();
    let mut settings = settings(endpoint, Protocol::HttpProtobuf, "ethlambda-bn");
    if let Some(producer) = producer {
        settings
            .resources
            .insert("eth.cl.producer.ref".into(), producer.into());
    }
    let mut config = Config::new(
        settings,
        vec![Context::new(
            Profile::Attestation,
            "ethlambda-bn-cl-attestation",
            attestation::context_data(&chain, &sampling),
        )],
        ChainClock::new(genesis_time, SLOT),
        Some(sampling),
    )
    .unwrap();
    config.flush_interval = Duration::from_millis(25);
    config.queue_capacity = queue;
    if queue < config.batch_size {
        config.batch_size = 1;
    }
    (Recorder::start(config).unwrap(), genesis_time)
}

fn data<'a>(records: &'a [Record], event: &str) -> Vec<&'a Value> {
    records
        .iter()
        .filter(|record| record.event_name == event)
        .map(|record| &record.data)
        .collect()
}

fn receive(recorder: &Recorder, subnet: u64, id: u8, vote: Vote) {
    let topic = topic(DIGEST, subnet);
    recorder.attestation_received(
        Delivery {
            received: Stamp::now(),
            topic: &topic,
            gossip_id: &[id; 20],
            fork_digest: DIGEST,
            subnet,
        },
        vote,
        // One signed vote, one root, whichever route it comes by.
        || [(vote.slot as u8) ^ (vote.attester_index as u8); 32],
    );
}

#[tokio::test]
async fn sampled_votes_are_published_and_received_with_their_routes() {
    let (collector, endpoint) = http_collector().await;
    let (recorder, _) = start(endpoint, &[1, 5], 8_192).await;

    // Publications: only sampled vote slots open one, before any other work.
    let mut hashed = false;
    assert!(
        recorder
            .attestation_publication(vote(2, 7), 0, || {
                hashed = true;
                [0; 32]
            })
            .is_none()
    );
    assert!(!hashed, "an unsampled vote is never hashed");
    let accepted = Box::new(
        recorder
            .attestation_publication(vote(9, 7), 0, || [0x09; 32])
            .unwrap(),
    )
    .on_topic(&topic(DIGEST, 0), DIGEST);
    let (invoked, returned) = (Stamp::now(), Stamp::now());
    accepted.finish(
        invoked,
        returned,
        PublishResult::Accepted,
        Some(&[0x91; 20]),
    );
    Box::new(
        recorder
            .attestation_publication(vote(13, 8), 0, || [0x0d; 32])
            .unwrap(),
    )
    .on_topic(&topic(DIGEST, 0), DIGEST)
    .finish(
        Stamp::now(),
        Stamp::now(),
        PublishResult::Failed("no_peers"),
        None,
    );
    // Refused before the topic was chosen: no fork digest, no invocation.
    Box::new(
        recorder
            .attestation_publication(vote(17, 9), 0, || [0x11; 32])
            .unwrap(),
    )
    .finish_locally("shutdown");

    // Receipts: an unsampled vote, a sampled one, the same signed vote on a
    // wrong route next to its expected one, a copy within the window, and a
    // late vote of a sampled slot arriving epochs later.
    let mut hashed = false;
    let topic0 = topic(DIGEST, 0);
    recorder.attestation_received(
        Delivery {
            received: Stamp::now(),
            topic: &topic0,
            gossip_id: &[0x20; 20],
            fork_digest: DIGEST,
            subnet: 0,
        },
        vote(4, 1),
        || {
            hashed = true;
            [0; 32]
        },
    );
    assert!(!hashed, "an unsampled vote reserves and hashes nothing");
    receive(&recorder, 0, 0x21, vote(5, 1));
    receive(&recorder, 1, 0x22, vote(9, 2));
    receive(&recorder, 0, 0x23, vote(9, 2));
    receive(&recorder, 0, 0x23, vote(9, 2));
    receive(&recorder, 0, 0x24, vote(1, 3));

    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    collector.dump("cl-attestation-votes");
    let records = collector.records();
    assert!(
        records
            .iter()
            .all(|record| record.context_id == "ethlambda-bn-cl-attestation")
    );

    let context = &records[0].data;
    assert_eq!(
        context["attestation_sampling"]["slot_positions"],
        serde_json::json!([1, 5])
    );
    assert_eq!(context["attestation_sampling"]["slots_per_epoch"], 8);
    assert_eq!(context["limits"]["dedup_slots"], 4);
    assert_eq!(context["limits"]["max_tracked_receipts"], 16_384);
    assert_eq!(context["coverage"].as_array().unwrap().len(), 1);
    assert_eq!(context["coverage"][0]["object_kind"], "single_attestation");

    let publications = data(&records, "eth.cl.object_publication");
    assert_eq!(publications.len(), 3);
    assert_eq!(publications[0]["object"]["fork_digest"], "0x01020304");
    assert_eq!(publications[0]["attestation_subnet"], 0);
    assert_eq!(publications[0]["object"]["attester_index"], "7");
    assert_eq!(publications[0]["message"]["topic"], topic(DIGEST, 0));
    assert_eq!(publications[0]["role"], "api_submission");
    assert_eq!(publications[0]["origin"]["basis"], "unknown");
    assert_eq!(publications[1]["result"]["reason"], "no_peers");
    assert_eq!(
        publications[2]["object"]["fork_digest"]["missing"],
        "not_exposed"
    );
    assert_eq!(publications[2]["invoked"]["missing"], "not_reached");

    let received = data(&records, "eth.cl.object_received");
    let routes: Vec<(u64, u64)> = received
        .iter()
        .map(|d| {
            (
                d["object"]["slot"].as_u64().unwrap(),
                d["attestation_subnet"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(routes, [(5, 0), (9, 1), (9, 0), (1, 0)]);
    assert!(
        received
            .iter()
            .all(|d| d["object"]["signed_vote_root"].is_string())
    );
    assert_eq!(
        recorder.snapshot().event(Event::ClObjectReceived).generated,
        4
    );
}

#[tokio::test]
async fn subscription_history_is_sequenced_per_digest_and_recovers_after_a_loss() {
    let (collector, endpoint) = http_collector().await;
    // A two-record queue, drained between steps: a third record in one step
    // is lost, which the stream must recover from.
    let (recorder, _) = start(endpoint, &[0], 2).await;
    let set = |subnets: &[u64]| subnets.iter().copied().collect::<BTreeSet<u64>>();

    let mut sets = BTreeMap::new();
    sets.insert(DIGEST, set(&[0, 1]));
    recorder.attestation_subscription_snapshot(&sets, Stamp::now(), SnapshotCause::Start);
    recorder.attestation_subscription_changed(DIGEST, 2, true, &set(&[0, 1, 2]), Stamp::now());
    // Lost: the queue holds two records.
    recorder.attestation_subscription_changed(DIGEST, 2, false, &set(&[0, 1]), Stamp::now());
    settle().await;
    // The next capture is a recovery snapshot of the set after the change.
    recorder.attestation_subscription_changed(DIGEST, 3, true, &set(&[0, 1, 3]), Stamp::now());
    recorder.attestation_subscription_changed(DIGEST, 3, false, &set(&[0, 1]), Stamp::now());
    settle().await;
    // The next fork's digest, joined while the current one is held: its
    // stream starts with a snapshot of the set before its first change.
    recorder.attestation_subscription_changed(NEXT_DIGEST, 0, true, &set(&[0]), Stamp::now());
    settle().await;
    // An epoch snapshot covers both digests.
    sets.insert(NEXT_DIGEST, set(&[0]));
    let snapshot_at = Stamp::now();
    recorder.attestation_subscription_snapshot(&sets, snapshot_at, SnapshotCause::Epoch);
    settle().await;
    // Judged at the snapshot's own reading and one epoch after it, not at
    // the wall clock's, which can cross an epoch boundary between steps.
    assert!(!recorder.attestation_snapshot_due(snapshot_at));
    let epoch = SLOT * SLOTS_PER_EPOCH as u32;
    let next_epoch = Stamp {
        wall: snapshot_at.wall + epoch,
        mono: snapshot_at.mono + epoch,
    };
    assert!(recorder.attestation_snapshot_due(next_epoch));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("cl-attestation-subscriptions");
    let records = collector.records();
    let history: Vec<(String, u64, String, Vec<u64>)> =
        data(&records, "eth.cl.attestation_subscription")
            .iter()
            .map(|d| {
                (
                    d["fork_digest"].as_str().unwrap().to_owned(),
                    d["subscription_seq"].as_u64().unwrap(),
                    d["operation"].as_str().unwrap().to_owned(),
                    d["subnets"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|subnet| subnet.as_u64().unwrap())
                        .collect(),
                )
            })
            .collect();
    let row = |digest: &str, seq, operation: &str, subnets: &[u64]| {
        (
            digest.to_owned(),
            seq,
            operation.to_owned(),
            subnets.to_vec(),
        )
    };
    assert_eq!(
        history,
        [
            row("0x01020304", 0, "snapshot", &[0, 1]),
            row("0x01020304", 1, "subscribe", &[2]),
            // Sequence 2 was assigned and lost: a gap, then a recovery.
            row("0x01020304", 3, "snapshot", &[0, 1, 3]),
            row("0x01020304", 4, "unsubscribe", &[3]),
            row("0x11223344", 0, "snapshot", &[]),
            row("0x11223344", 1, "subscribe", &[0]),
            row("0x01020304", 5, "snapshot", &[0, 1]),
            row("0x11223344", 2, "snapshot", &[0]),
        ]
    );
    let losses = recorder.snapshot();
    assert_eq!(losses.event(Event::ClAttestationSubscription).dropped, 1);
}

/// One subscription record as a test reads it: digest, sequence, operation
/// and subnets.
type Row = (String, u64, String, Vec<u64>);

fn history(records: &[Record]) -> Vec<Row> {
    data(records, "eth.cl.attestation_subscription")
        .iter()
        .map(|d| {
            let subnets = d["subnets"].as_array().unwrap();
            (
                d["fork_digest"].as_str().unwrap().to_owned(),
                d["subscription_seq"].as_u64().unwrap(),
                d["operation"].as_str().unwrap().to_owned(),
                subnets.iter().map(|id| id.as_u64().unwrap()).collect(),
            )
        })
        .collect()
}

/// A digest the transport stops holding while another stays held ends its
/// coverage with a gap, and starts again from a snapshot when it returns, by
/// a join or by an epoch's snapshot. The digest held throughout is continuous.
/// A membership the records do not add up to is a counted loss, a gap and a
/// snapshot.
#[tokio::test]
async fn a_digest_that_leaves_and_returns_starts_its_coverage_again() {
    let (collector, endpoint) = http_collector().await;
    let (recorder, _) = start(endpoint, &[0], 8_192).await;
    let set = |subnets: &[u64]| subnets.iter().copied().collect::<BTreeSet<u64>>();
    let held = |digests: &[([u8; 4], &[u64])]| -> BTreeMap<[u8; 4], BTreeSet<u64>> {
        digests
            .iter()
            .map(|(digest, subnets)| (*digest, set(subnets)))
            .collect()
    };
    let snapshot = |digests: &[([u8; 4], &[u64])], cause| {
        recorder.attestation_subscription_snapshot(&held(digests), Stamp::now(), cause);
    };

    snapshot(
        &[(DIGEST, &[0, 1]), (NEXT_DIGEST, &[0])],
        SnapshotCause::Start,
    );
    // The first digest's topics are left, as after a fork.
    recorder.attestation_subscription_changed(DIGEST, 1, false, &set(&[0]), Stamp::now());
    recorder.attestation_subscription_changed(DIGEST, 0, false, &set(&[]), Stamp::now());
    snapshot(&[(NEXT_DIGEST, &[0])], SnapshotCause::Epoch);
    snapshot(&[(NEXT_DIGEST, &[0])], SnapshotCause::Epoch);
    // It returns through a join.
    recorder.attestation_subscription_changed(DIGEST, 5, true, &set(&[5]), Stamp::now());
    recorder.attestation_subscription_changed(DIGEST, 6, true, &set(&[5, 6]), Stamp::now());
    // It leaves again, and an epoch's snapshot finds it back.
    snapshot(&[(NEXT_DIGEST, &[0])], SnapshotCause::Epoch);
    snapshot(&[(DIGEST, &[7]), (NEXT_DIGEST, &[0])], SnapshotCause::Epoch);
    assert_eq!(
        recorder
            .snapshot()
            .event(Event::ClAttestationSubscription)
            .observation_losses,
        0,
        "leaving a digest loses nothing"
    );
    // A change nobody reported: first met by a change, then by a snapshot.
    recorder.attestation_subscription_changed(NEXT_DIGEST, 0, true, &set(&[0, 3]), Stamp::now());
    snapshot(&[(DIGEST, &[7]), (NEXT_DIGEST, &[0])], SnapshotCause::Epoch);
    assert_eq!(
        recorder
            .snapshot()
            .event(Event::ClAttestationSubscription)
            .observation_losses,
        2
    );
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("cl-attestation-returning");
    let rows = history(&collector.records());
    let of = |digest: &str| -> Vec<(u64, &str, &[u64])> {
        rows.iter()
            .filter(|row| row.0 == digest)
            .map(|row| (row.1, row.2.as_str(), row.3.as_slice()))
            .collect()
    };
    assert_eq!(
        of("0x01020304"),
        [
            (0, "snapshot", &[0, 1][..]),
            (1, "unsubscribe", &[1]),
            (2, "unsubscribe", &[0]),
            // Sequence 3 is the gap its coverage ended at.
            (4, "snapshot", &[5]),
            (5, "subscribe", &[6]),
            (7, "snapshot", &[7]),
            (8, "snapshot", &[7]),
        ]
    );
    assert_eq!(
        of("0x11223344"),
        [
            (0, "snapshot", &[0][..]),
            (1, "snapshot", &[0]),
            (2, "snapshot", &[0]),
            (3, "snapshot", &[0]),
            (4, "snapshot", &[0]),
            (6, "snapshot", &[0, 3]),
            (8, "snapshot", &[0]),
        ]
    );
}

/// A change whose resulting set is not the recorded set with that one change
/// applied hides another change nobody reported: it is no contiguous delta.
/// The stream skips a number, counts a loss and snapshots the set the
/// transport holds, then goes on with deltas from there.
#[tokio::test]
async fn a_change_that_does_not_replay_to_the_transport_s_set_is_a_gap_and_a_snapshot() {
    let (collector, endpoint) = http_collector().await;
    let (recorder, _) = start(endpoint, &[0], 8_192).await;
    let set = |subnets: &[u64]| subnets.iter().copied().collect::<BTreeSet<u64>>();
    let losses = || {
        recorder
            .snapshot()
            .event(Event::ClAttestationSubscription)
            .observation_losses
    };

    let mut sets = BTreeMap::new();
    sets.insert(DIGEST, set(&[0]));
    recorder.attestation_subscription_snapshot(&sets, Stamp::now(), SnapshotCause::Start);
    // Subnet 0 was left and subnet 1 joined unobserved: subscribing to 2 now
    // leaves {1, 2}, where the records add up to {0, 2}.
    recorder.attestation_subscription_changed(DIGEST, 2, true, &set(&[1, 2]), Stamp::now());
    assert_eq!(losses(), 1);
    // From the snapshot on, a change that adds up is a delta again.
    recorder.attestation_subscription_changed(DIGEST, 1, false, &set(&[2]), Stamp::now());
    assert_eq!(losses(), 1);
    // The same for a leave: the records say {} after it, the transport {5}.
    recorder.attestation_subscription_changed(DIGEST, 2, false, &set(&[5]), Stamp::now());
    assert_eq!(losses(), 2);
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("cl-attestation-divergence");
    let rows: Vec<(u64, String, Vec<u64>)> = history(&collector.records())
        .into_iter()
        .map(|(_, seq, operation, subnets)| (seq, operation, subnets))
        .collect();
    let row = |seq, operation: &str, subnets: &[u64]| (seq, operation.to_owned(), subnets.to_vec());
    assert_eq!(
        rows,
        [
            row(0, "snapshot", &[0]),
            // Sequence 1 is the gap: no `subscribe` of 2 replays to {0, 2}.
            row(2, "snapshot", &[1, 2]),
            row(3, "unsubscribe", &[1]),
            // Sequence 4 is the second gap.
            row(5, "snapshot", &[5]),
        ]
    );
}

/// An operator who says who produces what the API is handed gets votes with a
/// known origin, which the publisher side of a latency is measured over.
#[tokio::test]
async fn a_named_producer_is_the_origin_of_every_submitted_vote() {
    let (collector, endpoint) = http_collector().await;
    let (recorder, _) = start_for(endpoint, &[1], 8_192, Some("ethlambda-1-vc"));
    Box::new(
        recorder
            .attestation_publication(vote(9, 7), 0, || [0x09; 32])
            .unwrap(),
    )
    .finish_locally("shutdown");
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    let records = collector.records();
    let publications = data(&records, "eth.cl.object_publication");
    assert_eq!(publications.len(), 1);
    assert_eq!(publications[0]["role"], "originator");
    assert_eq!(
        publications[0]["origin"],
        serde_json::json!({ "basis": "configured_producer", "reference": "ethlambda-1-vc" })
    );
}

#[test]
fn the_sampling_option_is_validated_against_the_epoch() {
    let positions = attestation::parse_slot_positions("24,04,16,8").unwrap();
    assert_eq!(
        Sampling::new(32, Some(&positions)).unwrap().positions(),
        &[4, 8, 16, 24]
    );
    assert!(Sampling::new(8, Some(&positions)).is_err());
    assert_eq!(Sampling::new(8, None).unwrap().positions().len(), 8);
}
