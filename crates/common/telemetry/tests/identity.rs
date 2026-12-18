//! What the contexts say about the process, built the way a node builds them
//! (`build_config_with`): a deployment reference within its field at every
//! node name length the settings accept, the clock's real origin and
//! resolution, and one `orbit` context per fork digest, each record under the
//! one in force at its own slot.

mod support;

use std::time::Duration;

use ethlambda_telemetry::pq_events::{
    Event, ExportSettings, Profile, Protocol, Record, Recorder, Role, Selectors, StartParams,
    build_config_with,
    cl::CausalAttempt,
    orbit::{ChainParams, Phase, SignatureLimits, Verification},
};
use serde_json::Value;
use support::{chain, http_collector};

const SLOT: Duration = Duration::from_secs(4);
const SLOTS_PER_EPOCH: u64 = 32;

async fn run(
    endpoint: String,
    node_id: &str,
    digests: Vec<(u64, [u8; 4])>,
    queue_capacity: usize,
) -> std::sync::Arc<Recorder> {
    // Sixty seconds in: slot 15.
    let (_, genesis_time) = chain(Duration::from_secs(60), SLOT);
    let params = StartParams {
        role: Role::BeaconNode,
        selectors: Selectors {
            cl: true,
            cl_attestation: true,
            cl_ptc: false,
            orbit: true,
        },
        execution_engine: true,
        genesis_validators_root: [0x11; 32],
        genesis_time,
        slot_duration: SLOT,
        slots_per_epoch: SLOTS_PER_EPOCH,
        client_revision: "0123456789abcdef0123456789abcdef01234567",
        attestation_slots: None,
        ptc_slots: None,
        orbit: Some(ChainParams {
            digests,
            limits: SignatureLimits {
                total: 1_024,
                orbit: 128,
                attester_slashing: 128,
                xmss_signature_bytes: 2_264,
            },
        }),
    };
    let settings = ExportSettings::new(endpoint, Protocol::HttpProtobuf, node_id, "ethlambda-bn");
    let mut config = build_config_with(&params, settings).expect("a valid configuration");
    config.flush_interval = Duration::from_millis(25);
    config.queue_capacity = queue_capacity;
    Recorder::start(config).expect("the recorder starts")
}

fn contexts(records: &[Record]) -> Vec<&Record> {
    records
        .iter()
        .filter(|record| record.event_name.ends_with(".context"))
        .collect()
}

fn verify(recorder: &Recorder, slot: u64) {
    recorder.orbit_block_verification(&Verification {
        slot,
        block_root: [slot as u8; 32],
        cl_processing: CausalAttempt::Unavailable,
        phase: Phase::default(),
        deferred: false,
    });
}

/// `eth.node.id` may be 256 bytes, which is also all `deployment_ref` takes:
/// the reference is the name itself, at every length. The dumped contexts are
/// what the schemas are checked against.
#[tokio::test]
async fn a_deployment_reference_fits_at_every_node_name_length() {
    for length in [1, 245, 246, 256] {
        let (collector, endpoint) = http_collector().await;
        let node_id = "n".repeat(length);
        let recorder = run(endpoint, &node_id, vec![(0, [1, 2, 3, 4])], 8_192).await;
        assert!(recorder.shutdown(Duration::from_secs(2)).await);
        collector.dump(&format!("identity-{length}"));
        let records = collector.records();
        let contexts = contexts(&records);
        assert_eq!(contexts.len(), 3, "cl, cl-attestation and orbit");
        for context in contexts {
            assert_eq!(context.node_id, node_id);
            assert_eq!(
                context.data["deployment_ref"],
                Value::String(node_id.clone())
            );
        }
    }
}

/// The clock is declared as it is: readings count from the recorder's start,
/// and the resolutions are the operating system's own.
#[tokio::test]
async fn the_declared_clock_is_the_one_points_are_read_from() {
    let (collector, endpoint) = http_collector().await;
    let before = std::time::Instant::now();
    let recorder = run(endpoint, "node", vec![(0, [1, 2, 3, 4])], 8_192).await;
    let first: u64 = recorder.point().mono_ns.parse().unwrap();
    assert!(u128::from(first) <= before.elapsed().as_nanos());
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    for context in contexts(&collector.records()) {
        let clock = &context.data["clock"];
        assert_eq!(clock["monotonic_origin"], "recorder_start");
        for resolution in ["wall_resolution_ns", "monotonic_resolution_ns"] {
            let resolution: u64 = clock[resolution].as_str().unwrap().parse().unwrap();
            assert!((1..=1_000_000_000).contains(&resolution));
        }
        if cfg!(target_vendor = "apple") {
            assert_eq!(
                clock["wall_resolution_ns"], "1000",
                "macOS reads its wall clock in microseconds"
            );
        }
    }
}

/// A fork digest that changes within the fork, at a blob schedule entry,
/// takes a context of its own, announced before the first record under it.
/// Every record names the context of its own slot, late or early.
#[tokio::test]
async fn each_record_is_under_the_context_of_its_slots_fork_digest() {
    let (collector, endpoint) = http_collector().await;
    let digests = vec![(0, [1; 4]), (64, [2; 4]), (128, [3; 4])];
    let recorder = run(endpoint, "node", digests, 8_192).await;
    for slot in [10, 63, 64, 200, 20] {
        verify(&recorder, slot);
    }
    recorder.orbit_duties_committed(96..128, &[(100, 7)], [9; 32], 64);
    recorder.close_open_work();
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("orbit-rotation");
    let records = collector.records();
    let announced: Vec<(&str, &str)> = contexts(&records)
        .iter()
        .filter(|record| record.event_name == "eth.orbit.context")
        .map(|record| {
            (
                record.context_id.as_str(),
                record.data["fork_digest"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        announced,
        [
            ("ethlambda-bn-orbit-0x01010101", "0x01010101"),
            ("ethlambda-bn-orbit-0x02020202", "0x02020202"),
            ("ethlambda-bn-orbit-0x03030303", "0x03030303"),
        ],
        "each once, in the order the records needed them"
    );
    for record in records
        .iter()
        .filter(|record| record.event_name.starts_with("eth.orbit."))
        .filter(|record| !record.event_name.ends_with(".context"))
    {
        let expected = match record.data["slot"].as_u64().unwrap() {
            0..64 => "ethlambda-bn-orbit-0x01010101",
            64..128 => "ethlambda-bn-orbit-0x02020202",
            _ => "ethlambda-bn-orbit-0x03030303",
        };
        assert_eq!(record.context_id, expected, "{:?}", record.data["slot"]);
        let context = records
            .iter()
            .find(|other| {
                other.event_name == "eth.orbit.context" && other.context_id == record.context_id
            })
            .unwrap();
        assert!(context.event_seq < record.event_seq);
    }
    assert_eq!(
        recorder.context_id(Profile::Orbit, 127).unwrap(),
        announced[1].0
    );
    assert_eq!(recorder.snapshot().event(Event::OrbitContext).generated, 3);
}

/// A process that adopts another fork schedule while it runs hands over its
/// digests: a digest with no context takes one of its own, announced at once
/// when it is in force now and otherwise ahead of the first record under it,
/// and a digest already held keeps its context and ID. A record built before
/// the change keeps the context it was built under, and so does every record
/// of a duty scheduled before it.
#[tokio::test]
async fn an_adopted_fork_schedule_brings_the_contexts_of_its_digests() {
    let (collector, endpoint) = http_collector().await;
    // Slot 15 now, with PQ unscheduled: one context, the digest in force.
    let recorder = run(endpoint, "node", vec![(0, [1; 4])], 8_192).await;
    let generated = || recorder.snapshot().event(Event::OrbitContext).generated;
    verify(&recorder, 70);
    assert_eq!(generated(), 1);
    // PQ scheduled at slot 64, a blob schedule entry at 128: slot 15 is
    // before them all, so the first is in force now and announced at once.
    recorder.orbit_schedule_changed(&[(64, [2; 4]), (128, [3; 4])]);
    assert_eq!(generated(), 2);
    verify(&recorder, 70);
    verify(&recorder, 130);
    assert_eq!(generated(), 3);
    // A duty of slot 130, scheduled under that slot's digest now.
    recorder.orbit_duties_committed(128..160, &[(130, 7)], [9; 32], 15);
    // The same schedule again holds nothing new.
    recorder.orbit_schedule_changed(&[(64, [2; 4]), (128, [3; 4])]);
    assert_eq!(generated(), 3);
    // A digest in force now is announced at once; one held keeps its context.
    recorder.orbit_schedule_changed(&[(0, [4; 4]), (64, [2; 4])]);
    assert_eq!(generated(), 4);
    verify(&recorder, 140);
    // A reorg supersedes the duty, and the duty closes, under the context
    // it was scheduled under, though its slot's digest is another now: one
    // duty's records, every revision's, share their digest.
    recorder.orbit_duties_committed(128..160, &[(130, 7)], [10; 32], 15);
    recorder.orbit_duties_expired_before(131);
    // Neither an empty schedule nor one out of slot order is adopted: the
    // records stay under the schedule held.
    recorder.orbit_schedule_changed(&[]);
    recorder.orbit_schedule_changed(&[(64, [5; 4]), (0, [6; 4])]);
    assert_eq!(
        recorder.context_id(Profile::Orbit, 10).as_deref(),
        Some("ethlambda-bn-orbit-0x04040404")
    );
    assert_eq!(
        recorder.context_id(Profile::Orbit, 140).as_deref(),
        Some("ethlambda-bn-orbit-0x02020202")
    );
    assert_eq!(generated(), 4);
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("orbit-schedule-change");
    let records = collector.records();
    let announced: Vec<&str> = contexts(&records)
        .iter()
        .filter(|record| record.event_name == "eth.orbit.context")
        .map(|record| record.context_id.as_str())
        .collect();
    assert_eq!(
        announced,
        [
            "ethlambda-bn-orbit-0x01010101",
            "ethlambda-bn-orbit-0x02020202",
            "ethlambda-bn-orbit-0x03030303",
            "ethlambda-bn-orbit-0x04040404",
        ],
        "each once"
    );
    let verifications: Vec<(u64, &str)> = records
        .iter()
        .filter(|record| record.event_name == "eth.orbit.block_verification")
        .map(|record| {
            let context = records
                .iter()
                .find(|other| {
                    other.event_name == "eth.orbit.context" && other.context_id == record.context_id
                })
                .expect("its context is announced");
            assert!(context.event_seq < record.event_seq);
            (
                record.data["slot"].as_u64().unwrap(),
                record.context_id.as_str(),
            )
        })
        .collect();
    assert_eq!(
        verifications,
        [
            (70, "ethlambda-bn-orbit-0x01010101"),
            (70, "ethlambda-bn-orbit-0x02020202"),
            (130, "ethlambda-bn-orbit-0x03030303"),
            (140, "ethlambda-bn-orbit-0x02020202"),
        ]
    );
    let duty: Vec<(&str, &str)> = records
        .iter()
        .filter(|record| record.event_name.starts_with("eth.orbit.duty_"))
        .map(|record| (record.event_name.as_str(), record.context_id.as_str()))
        .collect();
    assert_eq!(
        duty,
        [
            ("eth.orbit.duty_scheduled", "ethlambda-bn-orbit-0x03030303"),
            ("eth.orbit.duty_completed", "ethlambda-bn-orbit-0x03030303"),
            ("eth.orbit.duty_scheduled", "ethlambda-bn-orbit-0x03030303"),
            ("eth.orbit.duty_completed", "ethlambda-bn-orbit-0x03030303"),
        ]
    );
}

/// `(slot, digest)` for `count` digests one epoch pair apart from slot 0,
/// the first `[first; 4]`, each next one byte higher.
fn schedule(first: u8, count: u8) -> Vec<(u64, [u8; 4])> {
    (0..count)
        .map(|i| (u64::from(i) * 64, [first + i; 4]))
        .collect()
}

/// A replacement schedule takes the place of the contexts it leaves behind:
/// 33 digests replaced by 32 new ones (65 over the process's life, past
/// what a recorder holds at once) are adopted, and the duties scheduled
/// after it carry the new digests.
#[tokio::test]
async fn a_replacement_schedule_reclaims_the_contexts_it_leaves_behind() {
    let (collector, endpoint) = http_collector().await;
    // cl, cl-attestation and 33 orbit contexts.
    let recorder = run(endpoint, "node", schedule(0x01, 33), 8_192).await;
    recorder.orbit_schedule_changed(&schedule(0x80, 32));
    assert_eq!(
        recorder.context_id(Profile::Orbit, 15).as_deref(),
        Some("ethlambda-bn-orbit-0x80808080")
    );
    assert_eq!(
        recorder.context_id(Profile::Orbit, 31 * 64).as_deref(),
        Some("ethlambda-bn-orbit-0x9f9f9f9f")
    );
    recorder.orbit_duties_committed(0..32, &[(20, 7)], [9; 32], 15);
    recorder.orbit_duties_expired_before(21);
    verify(&recorder, 20);
    let snapshot = recorder.snapshot();
    assert_eq!(snapshot.event(Event::OrbitContext).generated, 2);
    assert_eq!(
        snapshot.event(Event::OrbitDutyScheduled).observation_losses,
        0
    );
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    // The reclaimed context the exporter forgot was confirmed, not dropped.
    let context = recorder.snapshot().event(Event::OrbitContext).clone();
    assert_eq!((context.dropped, context.export_unconfirmed), (0, 2));

    collector.dump("orbit-schedule-replaced");
    let records = collector.records();
    let announced: Vec<&str> = contexts(&records)
        .iter()
        .filter(|record| record.event_name == "eth.orbit.context")
        .map(|record| record.context_id.as_str())
        .collect();
    assert_eq!(
        announced,
        [
            "ethlambda-bn-orbit-0x01010101",
            "ethlambda-bn-orbit-0x80808080"
        ]
    );
    let orbit: Vec<(&str, &str)> = records
        .iter()
        .filter(|record| record.event_name.starts_with("eth.orbit."))
        .filter(|record| !record.event_name.ends_with(".context"))
        .map(|record| (record.event_name.as_str(), record.context_id.as_str()))
        .collect();
    assert_eq!(
        orbit,
        [
            ("eth.orbit.duty_scheduled", "ethlambda-bn-orbit-0x80808080"),
            ("eth.orbit.duty_completed", "ethlambda-bn-orbit-0x80808080"),
            (
                "eth.orbit.block_verification",
                "ethlambda-bn-orbit-0x80808080"
            ),
        ]
    );
}

/// A schedule with more digests than a recorder holds is still adopted: the
/// slots it cannot give a context of their own take no record, counted as an
/// observation loss, rather than one under another digest's context.
#[tokio::test]
async fn a_schedule_past_the_context_limit_counts_its_unrepresented_slots_as_lost() {
    let (collector, endpoint) = http_collector().await;
    let recorder = run(endpoint, "node", schedule(0x01, 1), 8_192).await;
    // Two CL contexts and 63 orbit ones: the last digest finds no room.
    recorder.orbit_schedule_changed(&schedule(0x40, 63));
    assert_eq!(
        recorder.context_id(Profile::Orbit, 61 * 64).as_deref(),
        Some("ethlambda-bn-orbit-0x7d7d7d7d")
    );
    assert_eq!(recorder.context_id(Profile::Orbit, 62 * 64 + 1), None);
    verify(&recorder, 62 * 64 + 1);
    verify(&recorder, 20);
    let losses = recorder
        .snapshot()
        .event(Event::OrbitBlockVerification)
        .observation_losses;
    assert_eq!(losses, 1);
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("orbit-schedule-overflow");
    let records = collector.records();
    let verifications: Vec<(u64, &str)> = records
        .iter()
        .filter(|record| record.event_name == "eth.orbit.block_verification")
        .map(|record| {
            (
                record.data["slot"].as_u64().unwrap(),
                record.context_id.as_str(),
            )
        })
        .collect();
    assert_eq!(verifications, [(20, "ethlambda-bn-orbit-0x40404040")]);
}

/// A duty scheduled at a slot no context represents stays unrepresented:
/// its completion is lost too, even after a later schedule gives its slot
/// a digest, rather than emitted under a context it was never scheduled
/// under.
#[tokio::test]
async fn a_duty_opened_at_an_unrepresented_slot_stays_unrepresented() {
    let (collector, endpoint) = http_collector().await;
    let recorder = run(endpoint, "node", schedule(0x01, 1), 8_192).await;
    recorder.orbit_schedule_changed(&schedule(0x40, 63));
    let slot = 62 * 64 + 1;
    assert_eq!(recorder.context_id(Profile::Orbit, slot), None);
    let epoch_start = slot - slot % SLOTS_PER_EPOCH;
    let epoch = epoch_start..epoch_start + SLOTS_PER_EPOCH;
    recorder.orbit_duties_committed(epoch, &[(slot, 7)], [9; 32], 15);
    // The replacement schedule represents the duty's slot.
    recorder.orbit_schedule_changed(&schedule(0x01, 1));
    assert!(recorder.context_id(Profile::Orbit, slot).is_some());
    recorder.orbit_duties_expired_before(slot + 1);
    let snapshot = recorder.snapshot();
    for event in [Event::OrbitDutyScheduled, Event::OrbitDutyCompleted] {
        let counters = snapshot.event(event);
        assert_eq!(
            (counters.generated, counters.observation_losses),
            (0, 1),
            "{event:?}"
        );
    }
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let records = collector.records();
    assert!(
        !records
            .iter()
            .any(|record| record.event_name.starts_with("eth.orbit.duty_"))
    );
}

/// A context the full queue refuses is counted, and announced by the next
/// record that needs it.
#[tokio::test]
async fn a_context_the_queue_refused_is_announced_again() {
    let (collector, endpoint) = http_collector().await;
    let recorder = run(endpoint, "node", vec![(0, [1; 4]), (64, [2; 4])], 1).await;
    verify(&recorder, 1);
    // The one place in the queue is taken: the second context finds none.
    verify(&recorder, 64);
    let context = recorder.snapshot().event(Event::OrbitContext).clone();
    assert_eq!((context.generated, context.dropped), (2, 1));
    tokio::time::sleep(Duration::from_millis(200)).await;
    verify(&recorder, 65);
    tokio::time::sleep(Duration::from_millis(200)).await;
    verify(&recorder, 66);
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let records = collector.records();
    let announced = contexts(&records)
        .iter()
        .filter(|record| record.context_id == "ethlambda-bn-orbit-0x02020202")
        .count();
    assert_eq!(announced, 1);
}
