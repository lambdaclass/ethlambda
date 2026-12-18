//! The `orbit` profile end to end, on a beacon node (with `cl`, so a
//! verification links to its gossip processing attempt) and on a validator
//! client: construction attempts with their packing counts (snapshot and
//! examined scopes, a failure after packing, in the packer before it counted
//! anything and in its ranking after the slashings were chosen, before it,
//! requests abandoned before, during and after packing, one with no
//! proposer), block signature verification (valid, invalid, failed, empty,
//! early gate, deferred), and duty schedules and closures (sent without an
//! outcome, each failure, superseded by a reorg, cancelled by it and given
//! back, missed at the deadline, expired, interrupted at shutdown), with the
//! bounds both are tracked within.

mod support;

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use ethlambda_telemetry::pq_events::{
    ChainClock, Config, Context, ContextChain, Event, Profile, Protocol, Record, Recorder, Role,
    Stamp,
    cl::{self, CausalAttempt, Correlation, Disposition, Object, ObjectKind},
    link,
    orbit::{
        self, AttemptEnd, DutyEnd, Eligible, MAX_TRACKED_DUTIES, MAX_TRACKED_PROPOSAL_ATTEMPTS,
        Packing, Phase, PhaseEnd, ProposalAttempt, SignatureLimits, Verification,
    },
    publication::{self, Handoff, PublishResult},
};
use serde_json::Value;
use support::{chain, http_collector, settings};

const SLOT: Duration = Duration::from_millis(200);
const BLOCK_TOPIC: &str = "/eth2/01020304/beacon_block/ssz_snappy";

const FORK_DIGEST: [u8; 4] = [0x01, 0x02, 0x03, 0x04];
const LIMITS: SignatureLimits = SignatureLimits {
    total: 1_024,
    orbit: 128,
    attester_slashing: 128,
    xmss_signature_bytes: 2_264,
};

async fn start(endpoint: String, role: Role, profiles: &[Profile]) -> Arc<Recorder> {
    start_on(
        endpoint,
        role,
        profiles,
        chain(Duration::from_secs(60), SLOT),
    )
    .await
}

/// [`start`] on a given chain, which two processes of one deployment share.
async fn start_on(
    endpoint: String,
    role: Role,
    profiles: &[Profile],
    (chain, genesis_time): (ContextChain, u64),
) -> Arc<Recorder> {
    let service = role.default_service_name();
    let contexts = profiles
        .iter()
        .map(|profile| {
            let data = match profile {
                Profile::Cl => cl::context_data(&chain, false),
                Profile::Orbit => orbit::context_data(&chain, FORK_DIGEST, &LIMITS, role),
                Profile::Attestation | Profile::Ptc => unreachable!("not used here"),
            };
            Context::new(*profile, format!("{service}-{}", profile.selector()), data)
        })
        .collect();
    let mut config = Config::new(
        settings(endpoint, Protocol::HttpProtobuf, service),
        contexts,
        ChainClock::new(genesis_time, SLOT),
        None,
    )
    .unwrap();
    config.flush_interval = Duration::from_millis(25);
    Recorder::start(config).unwrap()
}

fn stamp() -> Stamp {
    Stamp::now()
}

fn packing(core: u64, orbit: u64, complete: bool) -> Packing {
    let started = Some(stamp());
    Packing {
        started,
        finished: Some(stamp()),
        completed: true,
        eligible: Some(Eligible {
            core: core + 2,
            orbit,
            complete,
        }),
        selected_core: core,
        selected_orbit: orbit,
        attester_slashing_selected: Some(4),
        ordinary_limit: Some(1_020),
    }
}

/// A construction for `slot` whose proposer, and parent when given, are known.
fn construction(
    recorder: &Arc<Recorder>,
    slot: u64,
    proposer: u64,
    parent: Option<[u8; 32]>,
) -> ProposalAttempt {
    let attempt = recorder.orbit_proposal_attempt(slot).unwrap();
    if let Some(parent) = parent {
        attempt.construction().parent_chosen(parent);
    }
    attempt.construction().proposer_known(proposer);
    attempt
}

fn data<'a>(records: &'a [Record], event: &str) -> Vec<&'a Value> {
    records
        .iter()
        .filter(|record| record.event_name == event)
        .map(|record| &record.data)
        .collect()
}

#[tokio::test]
async fn a_beacon_node_records_construction_and_verification() {
    let (collector, endpoint) = http_collector().await;
    let recorder = start(endpoint, Role::BeaconNode, &[Profile::Cl, Profile::Orbit]).await;

    // Construction: built with a complete eligibility count, and with a cap
    // leaving candidates unassessed.
    let mut built = construction(&recorder, 40, 4, Some([0xa1; 32]));
    let cut = stamp();
    built.construction().input_fixed(cut);
    // A second reading never moves the cut: the pools are read once.
    built.construction().input_fixed(stamp());
    built.construction().packed(packing(224, 32, true));
    built.set_candidate_root([0x40; 32]);
    built.finish(AttemptEnd::Built);
    let capped = construction(&recorder, 41, 5, Some([0xa2; 32]));
    capped.construction().packed(packing(1_020, 0, false));
    capped.finish(AttemptEnd::Built);
    // A failure after packing, one of the packer before it counted anything,
    // and one before packing, whose parent and proposer were known all the
    // same.
    let failed_after = construction(&recorder, 42, 6, Some([0xa3; 32]));
    failed_after.construction().input_fixed(stamp());
    failed_after.construction().packed(packing(10, 1, true));
    failed_after.finish(AttemptEnd::FailedConstruction);
    let failed_packer = construction(&recorder, 43, 6, Some([0xa4; 32]));
    failed_packer.construction().packed(Packing {
        started: Some(stamp()),
        finished: Some(stamp()),
        ..Packing::default()
    });
    failed_packer.finish(AttemptEnd::FailedConstruction);
    // Its pools read, its packer never called: no cut is claimed.
    let unpacked = construction(&recorder, 44, 7, Some([0xa5; 32]));
    unpacked.construction().input_fixed(stamp());
    unpacked.finish(AttemptEnd::FailedConstruction);
    // Abandoned before packing, while the packer runs, and after it returned:
    // what was established is kept.
    drop(construction(&recorder, 45, 8, None));
    let running = construction(&recorder, 46, 8, Some([0xa6; 32]));
    let packer = running.construction();
    packer.input_fixed(stamp());
    packer.packing_started(stamp());
    drop(running);
    // The packer, on a task of its own, outlives the request it ran for.
    packer.packed(packing(3, 0, true));
    let packed = construction(&recorder, 47, 8, Some([0xa7; 32]));
    packed.construction().packed(packing(12, 3, true));
    // A second call that has not returned hides nothing of the first.
    packed.construction().packing_started(stamp());
    drop(packed);
    // A ranking that failed after the slashings were chosen: no vote count,
    // the slashings' signatures and the limit they left all the same.
    let ranking_failed = construction(&recorder, 49, 9, Some([0xa8; 32]));
    ranking_failed.construction().packed(Packing {
        started: Some(stamp()),
        finished: Some(stamp()),
        attester_slashing_selected: Some(6),
        ordinary_limit: Some(1_018),
        ..Packing::default()
    });
    ranking_failed.finish(AttemptEnd::FailedConstruction);
    // One that never learned its proposer.
    recorder
        .orbit_proposal_attempt(48)
        .unwrap()
        .finish(AttemptEnd::FailedConstruction);

    // Verification: a gossip block carries its processing attempt.
    let block = Object::Block {
        slot: 50,
        root: Some([50; 32]),
        proposer_index: 9,
    };
    let token = recorder.cl_received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &[50; 20]);
    recorder.cl_decode_started(token);
    recorder.cl_decoded(token, None, Some(block));
    recorder.cl_validation_started(token);
    let correlation = recorder.cl_concluded(token, Disposition::Accepted, true);
    let linked = recorder.cl_processing_attempt(correlation);
    assert!(matches!(linked, CausalAttempt::Known(_)));

    // An interval for a phase that checked something; a bound no check
    // settled (cut short, could not run) is left out.
    let phase = |input: Option<u64>, fresh: u64, end: PhaseEnd| Phase {
        input_signatures: input,
        fresh_verifications: fresh,
        end,
        started: (fresh > 0).then(stamp),
        finished: (fresh > 0 && matches!(end, PhaseEnd::Valid | PhaseEnd::Invalid)).then(stamp),
    };
    let verify = |slot: u64, cl_processing: CausalAttempt, phase: Phase, deferred: bool| {
        recorder.orbit_block_verification(&Verification {
            slot,
            block_root: [slot as u8; 32],
            cl_processing,
            phase,
            deferred,
        });
    };
    let unlinked = || CausalAttempt::Unavailable;
    // Held for its parent first, then verified: two attempts of one delivery.
    verify(50, linked.clone(), Phase::default(), true);
    verify(50, linked, phase(Some(256), 256, PhaseEnd::Valid), false);
    verify(51, unlinked(), phase(None, 7, PhaseEnd::Invalid), false);
    verify(52, unlinked(), phase(None, 9, PhaseEnd::Failed), false);
    verify(
        53,
        CausalAttempt::Local,
        phase(Some(0), 0, PhaseEnd::Valid),
        false,
    );
    verify(54, unlinked(), Phase::default(), false);
    verify(
        55,
        unlinked(),
        phase(None, 0, PhaseEnd::BackendError),
        false,
    );
    // Verified by a speculation, then held for its payload's data.
    verify(56, unlinked(), phase(Some(8), 8, PhaseEnd::Valid), true);

    recorder.close_open_work();
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    collector.dump("orbit-bn");
    let records = collector.records();
    for record in &records {
        let expected = if record.event_name.starts_with("eth.orbit.") {
            "ethlambda-bn-orbit"
        } else {
            "ethlambda-bn-cl"
        };
        assert_eq!(record.context_id, expected, "{}", record.event_name);
    }
    let context = data(&records, "eth.orbit.context")[0];
    assert_eq!(context["fork_digest"], "0x01020304");
    assert_eq!(context["hooks"]["duty"]["status"], "not_applicable");
    assert_eq!(context["hooks"]["packing"]["status"], "available");
    assert_eq!(context["signature_limits"]["attester_slashing"], 128);

    let attempts = data(&records, "eth.orbit.proposal_attempt");
    let summary: Vec<(u64, &str, &str, &str)> = attempts
        .iter()
        .map(|d| {
            (
                d["slot"].as_u64().unwrap(),
                d["outcome"].as_str().unwrap(),
                d["reason"].as_str().unwrap(),
                d["packing"]["outcome"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (40, "built", "none", "completed"),
            (41, "built", "none", "completed"),
            (42, "failed", "construction", "completed"),
            (43, "failed", "construction", "failed"),
            (44, "failed", "construction", "not_reached"),
            (45, "cancelled", "other", "not_reached"),
            (46, "cancelled", "other", "unknown"),
            (47, "cancelled", "other", "completed"),
            (49, "failed", "construction", "failed"),
        ]
    );
    assert_eq!(attempts[0]["packing"]["eligible"]["scope"], "snapshot");
    assert_eq!(attempts[1]["packing"]["eligible"]["scope"], "examined");
    assert_eq!(attempts[0]["packing"]["selected"]["orbit"], 32);
    assert_eq!(attempts[0]["packing"]["attester_slashing"]["selected"], 4);
    assert_eq!(
        attempts[0]["packing"]["attester_slashing"]["reserved"]["missing"],
        "not_applicable"
    );
    assert_eq!(
        attempts[0]["candidate_root"],
        format!("0x{}", "40".repeat(32))
    );
    assert_eq!(attempts[1]["candidate_root"]["missing"], "not_exposed");
    // A packer that failed before counting says so, rather than zero.
    let failed = &attempts[3]["packing"];
    assert_eq!(failed["eligible"]["scope"], "not_reached");
    for count in [
        &failed["eligible"]["core"],
        &failed["selected"]["core"],
        &failed["attester_slashing"]["selected"],
        &failed["ordinary_limit"],
    ] {
        assert_eq!(count["missing"], "not_reached");
    }
    assert_eq!(attempts[4]["parent_root"], format!("0x{}", "a5".repeat(32)));
    assert_eq!(attempts[4]["proposer_index"], 7);
    assert_eq!(attempts[5]["parent_root"]["missing"], "not_reached");
    assert!(attempts[6]["packing"]["started"]["mono_ns"].is_string());
    assert_eq!(attempts[6]["packing"]["finished"]["missing"], "not_reached");
    assert_eq!(attempts[7]["packing"]["selected"]["core"], 12);
    let ranking = &attempts[8]["packing"];
    assert_eq!(ranking["eligible"]["scope"], "not_reached");
    assert_eq!(ranking["selected"]["core"]["missing"], "not_reached");
    assert_eq!(ranking["attester_slashing"]["selected"], 6);
    assert_eq!(ranking["ordinary_limit"], 1_018);
    // The cut is the instant the pools were read, before the packer ran.
    let cut_at = &attempts[0]["packing"]["selection_cut"];
    assert_eq!(cut_at["unix_ns"], recorder.point_at(cut).unix_ns);
    assert_eq!(cut_at["mono_ns"], recorder.point_at(cut).mono_ns);
    let mono = |point: &Value| point["mono_ns"].as_str().unwrap().parse::<u64>().unwrap();
    assert!(mono(cut_at) <= mono(&attempts[0]["packing"]["finished"]));
    assert!(attempts[2]["packing"]["selection_cut"]["mono_ns"].is_string());
    assert!(attempts[6]["packing"]["selection_cut"]["mono_ns"].is_string());
    // A construction whose cut was not read, and one that never packed.
    assert_eq!(
        attempts[1]["packing"]["selection_cut"]["missing"],
        "not_exposed"
    );
    assert_eq!(
        attempts[4]["packing"]["selection_cut"]["missing"],
        "not_reached"
    );
    assert!(
        attempts
            .iter()
            .all(|d| d["duty"]["missing"] == "not_exposed")
    );
    // Slot 48 never learned its proposer: counted lost, not recorded.
    assert_eq!(
        recorder
            .snapshot()
            .event(Event::OrbitProposalAttempt)
            .observation_losses,
        1
    );

    let verifications = data(&records, "eth.orbit.block_verification");
    let summary: Vec<(&str, &str, &str)> = verifications
        .iter()
        .map(|d| {
            (
                d["outcome"].as_str().unwrap(),
                d["reason"].as_str().unwrap(),
                d["counts_coverage"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("not_reached", "deferred", "not_reached"),
            ("valid", "none", "complete"),
            ("invalid", "invalid_signature", "complete"),
            ("failed", "other", "complete"),
            ("valid", "none", "complete"),
            ("not_reached", "early_gate", "not_reached"),
            ("failed", "backend_error", "complete"),
            ("valid", "none", "complete"),
        ]
    );
    let processed = data(&records, "eth.cl.object_processed");
    for held_then_verified in &verifications[..2] {
        assert_eq!(held_then_verified["cl_processing"], processed[0]["attempt"]);
        assert_eq!(
            held_then_verified["block_root"],
            format!("0x{}", "32".repeat(32))
        );
    }
    assert_ne!(verifications[0]["attempt"], verifications[1]["attempt"]);
    // Timed where a check ran; an empty block has no verification call.
    let timing = |index: usize, field: &str| {
        let point = &verifications[index][field];
        point["missing"]
            .as_str()
            .map_or("point", |marker| marker)
            .to_owned()
    };
    let expected = [
        ("not_reached", "not_reached"),
        ("point", "point"),
        ("point", "point"),
        ("point", "not_exposed"),
        ("not_applicable", "not_applicable"),
        ("not_reached", "not_reached"),
        ("not_exposed", "not_exposed"),
        ("point", "point"),
    ];
    for (index, (started, finished)) in expected.into_iter().enumerate() {
        assert_eq!(timing(index, "started"), started, "{index}");
        assert_eq!(timing(index, "finished"), finished, "{index}");
    }
    let mono = |point: &Value| point["mono_ns"].as_str().unwrap().parse::<u64>().unwrap();
    assert!(mono(&verifications[1]["started"]) <= mono(&verifications[1]["finished"]));
    assert_eq!(verifications[1]["input_signatures"], 256);
    assert_eq!(verifications[1]["cache_hits"], 0);
    assert_eq!(
        verifications[2]["input_signatures"]["missing"],
        "not_exposed"
    );
    assert_eq!(verifications[2]["fresh_verifications"], 7);
    assert_eq!(verifications[4]["input_signatures"], 0);
    assert_eq!(
        verifications[4]["cl_processing"]["missing"],
        "not_applicable"
    );
}

/// The duties a test closes one way or another, as `(slot, proposer)`.
const VALIDATOR: u64 = 7;

/// Serve `slot`'s duty under `root` up to `end`, as a proposal does.
fn serve(recorder: &Recorder, slot: u64, root: [u8; 32], end: DutyEnd) {
    let token = recorder
        .orbit_duty_begun((slot, VALIDATOR), root)
        .expect("an open duty");
    if let DutyEnd::Unconfirmed { block_root } | DutyEnd::PublicationFailed { block_root } = end {
        recorder.orbit_block_signed(&token, block_root);
        recorder.orbit_block_submitted(&token);
    }
    recorder.orbit_duty_completed(&token, end);
}

type Completion = (u64, u64, String, String, String);

fn completions(records: &[Record]) -> Vec<Completion> {
    data(records, "eth.orbit.duty_completed")
        .iter()
        .map(|d| {
            let text = |value: &Value| value.as_str().unwrap().to_owned();
            (
                d["slot"].as_u64().unwrap(),
                d["revision"].as_u64().unwrap(),
                text(&d["outcome"]),
                text(&d["reason"]),
                text(&d["closed"]["cause"]),
            )
        })
        .collect()
}

fn completion(slot: u64, revision: u64, outcome: &str, reason: &str, cause: &str) -> Completion {
    (
        slot,
        revision,
        outcome.to_owned(),
        reason.to_owned(),
        cause.to_owned(),
    )
}

#[tokio::test]
async fn a_validator_client_schedules_and_closes_every_duty_revision() {
    let (collector, endpoint) = http_collector().await;
    let recorder = start(endpoint, Role::ValidatorClient, &[Profile::Orbit]).await;
    let own = |slots: &[u64]| {
        slots
            .iter()
            .map(|slot| (*slot, VALIDATOR))
            .collect::<Vec<_>>()
    };

    // Epoch 0: two duties of this client. An entry outside the epoch is no
    // duty of it, however far ahead.
    recorder.orbit_duties_committed(0..8, &own(&[3, 5, 8, u64::MAX]), [0xa0; 32], 0);
    serve(
        &recorder,
        3,
        [0xa0; 32],
        DutyEnd::Unconfirmed {
            block_root: [0x03; 32],
        },
    );
    // A reorg moves the epoch's dependent root: slot 5 is still ours and is
    // superseded by its next revision; slot 6 is a new duty; slot 3, already
    // served, is left alone.
    recorder.orbit_duties_committed(0..8, &own(&[3, 5, 6]), [0xa1; 32], 4);
    serve(&recorder, 5, [0xa1; 32], DutyEnd::SigningFailed);
    let deadline = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    recorder.orbit_duties_missed(6, deadline);

    // Epoch 1: every other way a duty ends.
    let held = own(&[9, 10, 11, 12, 13, 14, 15]);
    recorder.orbit_duties_committed(8..16, &held, [0xb0; 32], 8);
    serve(&recorder, 9, [0xb0; 32], DutyEnd::ConstructionFailed);
    serve(
        &recorder,
        10,
        [0xb0; 32],
        DutyEnd::PublicationFailed {
            block_root: [0x0a; 32],
        },
    );
    serve(&recorder, 11, [0xb0; 32], DutyEnd::Cancelled);
    serve(&recorder, 12, [0xb0; 32], DutyEnd::Failed);
    // A reorg drops slot 15 from this client's duties, and supersedes the
    // two still ours by their next revisions.
    recorder.orbit_duties_committed(8..16, &held[..6], [0xb1; 32], 12);
    // Serving slot 14 finds slot 13 still open: it expired unresolved.
    recorder.orbit_duties_expired_before(14);
    // A slot with no duty has none to begin, nor has one asked for under
    // another schedule's root.
    assert!(
        recorder
            .orbit_duty_begun((16, VALIDATOR), [0xb1; 32])
            .is_none()
    );
    assert!(
        recorder
            .orbit_duty_begun((14, VALIDATOR), [0xb0; 32])
            .is_none()
    );
    let start = Instant::now();
    recorder.close_open_work();
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("orbit-vc");
    let records = collector.records();
    let context = data(&records, "eth.orbit.context")[0];
    assert_eq!(context["hooks"]["duty"]["status"], "available");
    assert_eq!(context["hooks"]["verification"]["status"], "not_applicable");

    let scheduled: Vec<(u64, u64)> = data(&records, "eth.orbit.duty_scheduled")
        .iter()
        .map(|d| (d["slot"].as_u64().unwrap(), d["revision"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        scheduled,
        [
            (3, 0),
            (5, 0),
            (5, 1),
            (6, 0),
            (9, 0),
            (10, 0),
            (11, 0),
            (12, 0),
            (13, 0),
            (14, 0),
            (15, 0),
            (13, 1),
            (14, 1),
        ]
    );
    let completed = completions(&records);
    assert_eq!(
        completed,
        [
            completion(3, 0, "unknown", "none", "expired"),
            completion(5, 0, "superseded", "reorg", "resolved"),
            completion(5, 1, "failed", "signing", "resolved"),
            completion(6, 0, "missed_deadline", "deadline", "resolved"),
            completion(9, 0, "failed", "construction", "resolved"),
            completion(10, 0, "failed", "publication", "resolved"),
            completion(11, 0, "cancelled", "other", "resolved"),
            completion(12, 0, "failed", "other", "resolved"),
            completion(15, 0, "cancelled", "reorg", "resolved"),
            completion(13, 0, "superseded", "reorg", "resolved"),
            completion(14, 0, "superseded", "reorg", "resolved"),
            completion(13, 1, "unknown", "none", "expired"),
            completion(14, 1, "unknown", "none", "interrupted"),
        ]
    );
    let closures = data(&records, "eth.orbit.duty_completed");
    // Sent, its publication unknown to this process.
    assert_eq!(closures[0]["block_root"], format!("0x{}", "03".repeat(32)));
    for unexposed in ["published_at", "proposal_attempt", "cl_publication"] {
        assert_eq!(closures[0][unexposed]["missing"], "not_exposed");
    }
    // Refused, so not published, with the root it signed.
    assert_eq!(closures[5]["block_root"], format!("0x{}", "0a".repeat(32)));
    assert_eq!(closures[5]["published_at"]["missing"], "not_reached");
    assert_eq!(closures[3]["deadline_unix_ns"], deadline.to_string());
    // A duty's two revisions share one reference.
    let schedules = data(&records, "eth.orbit.duty_scheduled");
    assert_eq!(schedules[1]["duty"], schedules[2]["duty"]);
    // Every duty revision is closed exactly once.
    assert_eq!(schedules.len(), completed.len());
}

/// The client drops an epoch's duties on an answer naming another dependent
/// root: each open duty whose proposal has not begun is cancelled by the
/// reorg at once and not remembered as over, so a commit naming it again
/// schedules a new duty; one whose proposal runs is left to it, and to that
/// commit. A proposal that fails before it asks for its block reached no
/// construction, one that fails after did.
#[tokio::test]
async fn dropped_duties_are_cancelled_at_once_and_can_be_scheduled_again() {
    let (collector, endpoint) = http_collector().await;
    let recorder = start(endpoint, Role::ValidatorClient, &[Profile::Orbit]).await;
    let held = |slots: &[u64]| -> Vec<(u64, u64)> {
        slots.iter().map(|slot| (*slot, VALIDATOR)).collect()
    };
    let completed = || {
        recorder
            .snapshot()
            .event(Event::OrbitDutyCompleted)
            .generated
    };
    recorder.orbit_duties_committed(0..32, &held(&[4, 5, 6, 7]), [1; 32], 4);
    let running = recorder.orbit_duty_begun((4, VALIDATOR), [1; 32]).unwrap();
    // Dropped, with no fetch to replace them yet.
    recorder.orbit_duties_invalidated(0..32);
    assert_eq!(completed(), 3);
    // Another epoch's duties are not this one's.
    recorder.orbit_duties_invalidated(32..64);
    assert_eq!(completed(), 3);
    // The fetch gets through: slot 4's running revision is superseded, slot 5
    // comes back as a new duty.
    recorder.orbit_duties_committed(0..32, &held(&[4, 5, 8]), [2; 32], 4);
    recorder.orbit_duty_completed(&running, DutyEnd::ConstructionFailed);
    // Slot 5's signing fails before it asks for a block, slot 8's after.
    serve(&recorder, 5, [2; 32], DutyEnd::SigningFailed);
    let constructing = recorder.orbit_duty_begun((8, VALIDATOR), [2; 32]).unwrap();
    recorder.orbit_construction_started(&constructing);
    recorder.orbit_duty_completed(&constructing, DutyEnd::SigningFailed);
    recorder.close_open_work();
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("orbit-vc-invalidated");
    let records = collector.records();
    assert_eq!(
        completions(&records),
        [
            completion(5, 0, "cancelled", "reorg", "resolved"),
            completion(6, 0, "cancelled", "reorg", "resolved"),
            completion(7, 0, "cancelled", "reorg", "resolved"),
            completion(4, 0, "superseded", "reorg", "resolved"),
            completion(5, 0, "failed", "signing", "resolved"),
            completion(8, 0, "failed", "signing", "resolved"),
            completion(4, 1, "unknown", "none", "interrupted"),
        ]
    );
    let closures = data(&records, "eth.orbit.duty_completed");
    let attempt = |index: usize| closures[index]["proposal_attempt"]["missing"].clone();
    assert_eq!(attempt(4), "not_reached", "failed before produceBlockV3");
    assert_eq!(attempt(5), "not_exposed", "failed after it");
    assert_ne!(
        closures[0]["duty"], closures[4]["duty"],
        "slot 5's new duty"
    );
    let scheduled = data(&records, "eth.orbit.duty_scheduled");
    assert_eq!(scheduled.len(), closures.len());
}

/// A reorg while a proposal runs: the proposal closes the revision it began,
/// never the one that replaced it. A duty a reorg took away before its slot
/// is scheduled afresh when another gives it back; one already served is not.
/// A signed block's root is on whatever closes its duty, and a duty cut off
/// while its block was being sent is unknown, not missed.
#[tokio::test]
async fn a_reorg_mid_proposal_never_closes_the_next_revision() {
    let (collector, endpoint) = http_collector().await;
    let recorder = start(endpoint, Role::ValidatorClient, &[Profile::Orbit]).await;
    let duty = |slot| [(slot, VALIDATOR)];
    let commit = |held: &[(u64, u64)], root: u8, now: u64| {
        recorder.orbit_duties_committed(0..32, held, [root; 32], now);
    };

    // Slot 4's proposal runs under revision 0 when a reorg schedules revision
    // 1, then finishes.
    commit(&duty(4), 1, 4);
    let first = recorder.orbit_duty_begun((4, VALIDATOR), [1; 32]).unwrap();
    recorder.orbit_block_signed(&first, [0x44; 32]);
    commit(&duty(4), 2, 4);
    recorder.orbit_block_submitted(&first);
    let sent = DutyEnd::Unconfirmed {
        block_root: [0x44; 32],
    };
    recorder.orbit_duty_completed(&first, sent);
    let second = recorder.orbit_duty_begun((4, VALIDATOR), [2; 32]).unwrap();
    assert_ne!(first, second);
    recorder.orbit_duty_completed(&second, DutyEnd::ConstructionFailed);
    // Closed once: the token names nothing open any more.
    recorder.orbit_duty_completed(&second, DutyEnd::Failed);

    // Slot 20 is taken away ahead of time and given back, twice.
    commit(&duty(20), 3, 5);
    commit(&[], 4, 5);
    commit(&duty(20), 5, 6);
    commit(&[], 6, 6);
    commit(&duty(20), 7, 7);
    serve(
        &recorder,
        20,
        [7; 32],
        DutyEnd::Unconfirmed {
            block_root: [0x20; 32],
        },
    );
    // Served: naming it again schedules nothing.
    commit(&duty(20), 8, 7);

    // Cut off at the deadline once signed, and once sent.
    commit(&[(21, VALIDATOR), (22, VALIDATOR)], 9, 21);
    let signed = recorder.orbit_duty_begun((21, VALIDATOR), [9; 32]).unwrap();
    recorder.orbit_block_signed(&signed, [0x21; 32]);
    recorder.orbit_duties_missed(21, 1_000);
    let sending = recorder.orbit_duty_begun((22, VALIDATOR), [9; 32]).unwrap();
    recorder.orbit_block_signed(&sending, [0x22; 32]);
    recorder.orbit_block_submitted(&sending);
    recorder.orbit_duties_missed(22, 1_000);
    // Interrupted once signed.
    commit(&duty(23), 9, 22);
    let interrupted = recorder.orbit_duty_begun((23, VALIDATOR), [9; 32]).unwrap();
    recorder.orbit_block_signed(&interrupted, [0x23; 32]);
    recorder.close_open_work();
    assert!(recorder.shutdown(Duration::from_secs(2)).await);

    collector.dump("orbit-vc-reorg");
    let records = collector.records();
    assert_eq!(
        completions(&records),
        [
            completion(4, 0, "superseded", "reorg", "resolved"),
            completion(4, 1, "failed", "construction", "resolved"),
            completion(20, 0, "cancelled", "reorg", "resolved"),
            completion(20, 0, "cancelled", "reorg", "resolved"),
            completion(20, 0, "unknown", "none", "expired"),
            completion(21, 0, "missed_deadline", "deadline", "resolved"),
            completion(22, 0, "unknown", "none", "expired"),
            completion(23, 0, "unknown", "none", "interrupted"),
        ]
    );
    let closures = data(&records, "eth.orbit.duty_completed");
    let root = |byte: &str| Value::String(format!("0x{}", byte.repeat(32)));
    // Superseded after it signed: the root stays on the revision that signed.
    assert_eq!(closures[0]["block_root"], root("44"));
    assert_eq!(closures[1]["block_root"]["missing"], "not_reached");
    assert_eq!(closures[4]["block_root"], root("20"));
    assert_eq!(closures[5]["block_root"], root("21"));
    assert_eq!(closures[5]["published_at"]["missing"], "not_reached");
    assert_eq!(closures[6]["block_root"], root("22"));
    assert_eq!(closures[6]["published_at"]["missing"], "not_exposed");
    assert_eq!(closures[7]["block_root"], root("23"));
    // Each time slot 20 came back, it was a duty of its own.
    let schedules = data(&records, "eth.orbit.duty_scheduled");
    let returned: std::collections::BTreeSet<String> = schedules
        .iter()
        .filter(|d| d["slot"] == 20)
        .map(|d| d["duty"].to_string())
        .collect();
    assert_eq!(returned.len(), 3);
    assert_eq!(schedules.len(), closures.len());
}

/// Neither duties nor constructions are tracked without bound: what is past
/// it is counted lost, and tracking resumes as entries free.
#[tokio::test]
async fn duties_and_constructions_are_tracked_within_bounds() {
    let (_collector, endpoint) = http_collector().await;
    let recorder = start(endpoint, Role::ValidatorClient, &[Profile::Orbit]).await;
    let lost = |event| recorder.snapshot().event(event).observation_losses;

    let slots = MAX_TRACKED_DUTIES as u64 + 5;
    let held: Vec<(u64, u64)> = (0..slots).map(|slot| (slot, VALIDATOR)).collect();
    recorder.orbit_duties_committed(0..slots, &held, [1; 32], 0);
    assert_eq!(
        recorder
            .snapshot()
            .event(Event::OrbitDutyScheduled)
            .generated,
        MAX_TRACKED_DUTIES as u64
    );
    assert_eq!(lost(Event::OrbitDutyScheduled), 5);
    // Closing them all remembers as many, and no more.
    recorder.orbit_duties_expired_before(slots);
    recorder.orbit_duties_committed(0..slots, &held, [1; 32], slots - 5);
    recorder.orbit_duties_expired_before(slots);
    assert_eq!(lost(Event::OrbitDutyScheduled), 10);

    let attempts: Vec<_> = (0..MAX_TRACKED_PROPOSAL_ATTEMPTS)
        .map(|_| recorder.orbit_proposal_attempt(1).unwrap())
        .collect();
    assert!(recorder.orbit_proposal_attempt(1).is_none());
    assert_eq!(lost(Event::OrbitProposalAttempt), 1);
    // An abandoned request frees its entry once nothing can write to it.
    let writer = attempts[0].construction();
    drop(attempts);
    let held: Vec<_> = (1..MAX_TRACKED_PROPOSAL_ATTEMPTS)
        .map(|_| recorder.orbit_proposal_attempt(1).unwrap())
        .collect();
    assert!(recorder.orbit_proposal_attempt(1).is_none());
    drop(writer);
    assert!(recorder.orbit_proposal_attempt(1).is_some());
    drop(held);
    assert!(recorder.shutdown(Duration::from_secs(5)).await);
}

#[tokio::test]
async fn hooks_with_no_installed_recorder_do_nothing() {
    assert!(!orbit::is_enabled());
    assert!(orbit::installed().is_none());
    assert!(orbit::ProposalAttempt::start(1).is_none());
    assert!(cl::received(ObjectKind::BeaconBlock, BLOCK_TOPIC, &[1; 20]).is_none());
    assert!(
        cl::publication(
            Object::Block {
                slot: 1,
                root: None,
                proposer_index: 1
            },
            publication::Role::ApiSubmission
        )
        .is_none()
    );
    assert_eq!(
        cl::processing_attempt(Some(Correlation::Local)),
        CausalAttempt::Unavailable
    );
}

/// A validator client and its beacon node join their records as the spec's
/// fixtures do: the node's attempt names the duty revision the request named,
/// the duty names the attempt and the node's publication, and a published
/// duty's `published_at` is that publication's invocation, on the node's
/// clock. The values travel as the private headers carry them.
#[tokio::test]
async fn a_duty_names_the_beacon_nodes_attempt_and_publication() {
    let (collector, endpoint) = http_collector().await;
    let chain = chain(Duration::from_secs(60), SLOT);
    let node = start_on(
        endpoint.clone(),
        Role::BeaconNode,
        &[Profile::Cl, Profile::Orbit],
        chain.clone(),
    )
    .await;
    let client = start_on(endpoint, Role::ValidatorClient, &[Profile::Orbit], chain).await;
    client.orbit_duties_committed(16..24, &[(17, 3), (18, 3), (19, 3)], [0xc0; 32], 16);

    // One proposal, through the node's construction and publication.
    let propose = |slot: u64, result: PublishResult| {
        let (node, client) = (node.clone(), client.clone());
        async move {
            let token = client
                .orbit_duty_begun((slot, 3), [0xc0; 32])
                .expect("an open duty");
            client.orbit_construction_started(&token);
            let duty = link::DutyRevision::parse(&token.revision().to_header()).unwrap();
            let root = [slot as u8; 32];

            let mut attempt = construction(&node, slot, 3, Some([0xc1; 32]));
            attempt.serves(duty);
            attempt.construction().packed(packing(8, 1, true));
            attempt.set_candidate_root(root);
            let built = attempt.reference().clone();
            assert!(attempt.finish(AttemptEnd::Built));
            let named = link::parse_attempt(&link::attempt_header(&built)).unwrap();
            client.orbit_attempt_named(&token, named);
            client.orbit_block_signed(&token, root);
            client.orbit_block_submitted(&token);

            let object = Object::Block {
                slot,
                root: Some(root),
                proposer_index: 3,
            };
            let handoff = Handoff::new(node.cl_publication(object).unwrap());
            let evidence = handoff.evidence().expect("not handed on yet");
            handoff
                .take()
                .unwrap()
                .on_topic(BLOCK_TOPIC, FORK_DIGEST)
                .finish(stamp(), stamp(), result, Some(&[slot as u8; 20]));
            let evidence = evidence.await.expect("the record was queued");
            let evidence = link::PublicationEvidence::parse(&evidence.to_header()).unwrap();
            client.orbit_duty_completed(
                &token,
                DutyEnd::Answered {
                    block_root: root,
                    publication: evidence,
                },
            );
            built
        }
    };
    let accepted = propose(17, PublishResult::Accepted).await;
    propose(18, PublishResult::Failed("no_peers")).await;
    propose(19, PublishResult::Duplicate).await;

    for recorder in [&node, &client] {
        recorder.close_open_work();
        assert!(recorder.shutdown(Duration::from_secs(2)).await);
    }
    collector.dump("orbit-pair");
    let records = collector.records();
    let attempts = data(&records, "eth.orbit.proposal_attempt");
    let publications = data(&records, "eth.cl.object_publication");
    let duties = data(&records, "eth.orbit.duty_completed");
    let schedules = data(&records, "eth.orbit.duty_scheduled");
    assert_eq!(
        (attempts.len(), publications.len(), duties.len()),
        (3, 3, 3)
    );

    let outcomes: Vec<(&str, &str, &str)> = duties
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
            ("published", "none", "resolved"),
            ("failed", "publication", "resolved"),
            ("unknown", "none", "expired"),
        ]
    );
    for ((duty, attempt), publication) in duties.iter().zip(&attempts).zip(&publications) {
        // The attempt names the revision the duty closes.
        let schedule = schedules
            .iter()
            .find(|schedule| schedule["slot"] == duty["slot"])
            .unwrap();
        assert_eq!(attempt["duty"]["duty"], schedule["duty"]);
        assert_eq!(attempt["duty"]["revision"], schedule["revision"]);
        // The duty names the attempt and the publication, the node's own.
        assert_eq!(duty["proposal_attempt"], attempt["attempt"]);
        assert_eq!(duty["cl_publication"], publication["publication"]);
        assert_eq!(duty["block_root"], attempt["candidate_root"]);
        assert_eq!(
            duty["cl_publication"]["process_id"],
            node.process_id().to_string()
        );
    }
    assert_eq!(duties[0]["proposal_attempt"], serde_json::json!(accepted));
    // Published at the node's invocation of the network API, exactly.
    assert_eq!(duties[0]["published_at"], publications[0]["invoked"]);
    assert_eq!(duties[1]["published_at"]["missing"], "not_reached");
    assert_eq!(duties[2]["published_at"]["missing"], "not_exposed");
    assert_eq!(
        publications
            .iter()
            .map(|p| p["result"]["outcome"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["accepted", "failed", "duplicate_suppressed"]
    );
}
