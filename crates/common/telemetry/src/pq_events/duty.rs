//! Bounded duty and produced-proof correlation (`pq.duty_scheduled` and
//! `pq.duty_completed`, `eth.telemetry/0.6`).

use std::{
    collections::BTreeMap,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{Mode, Point, Reference, global};

const LIMIT: usize = 4_096;

#[derive(Clone)]
struct Duty {
    reference: Reference,
    revision: u64,
    schedule: Value,
    terminal: bool,
    terminal_outcome: Option<String>,
    submitted: bool,
    details: Value,
    validator: Option<u64>,
    sequence: Reference,
    /// A committee duty's proved aggregates registered and not yet
    /// broadcast, suppressed or failed.
    awaiting: u32,
    /// Proved aggregates registered with [`await_broadcast`].
    registered: u32,
    /// The seat finished: every vote group's fate is known ([`seal`]).
    /// Until then no outcome but a publication closes the duty.
    sealed: bool,
    /// A step of the duty's bookkeeping was lost (a registration refused or
    /// evicted): only a publication can close it, never a guess.
    incomplete: bool,
    /// The recorder's monotonic time the duty was scheduled at: a registry
    /// step lost since may be one of its own (see [`STEP_LOST_AT`]).
    opened_mono: u64,
    /// The worst way the duty's vote groups ended without a publication so
    /// far: its outcome once nothing is left to settle.
    unpublished: Option<Unpublished>,
}

/// How a committee duty's vote groups ended without a publication: ranked
/// failed, then missed deadline, then suppressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Unpublished {
    outcome: &'static str,
    reason: &'static str,
    /// The cutoff, for `missed_deadline`.
    deadline_unix_ns: Option<u64>,
}

impl Unpublished {
    fn rank(self) -> u8 {
        match self.outcome {
            "failed" => 3,
            "missed_deadline" => 2,
            _ => 1,
        }
    }
}

/// A proved aggregate awaiting broadcast: its duty (and the revision that
/// registered it), and the signer counts of its own vote group.
#[derive(Clone)]
struct Broadcast {
    key: String,
    revision: u64,
    available: usize,
    selected: usize,
    /// The Beacon API has handed it out for broadcast: from then on only
    /// its own aggregator's answer settles it.
    handed_out: bool,
    /// Its publication is with the network, whose answer is still to come
    /// and will settle it ([`publishing`]): until then a copy refused as
    /// already seen settles nothing.
    publishing: bool,
}

#[derive(Default)]
struct Registry {
    duties: BTreeMap<String, Duty>,
    results: BTreeMap<[u8; 32], Reference>,
    messages: BTreeMap<[u8; 32], Value>,
    sequence_attempts: BTreeMap<(String, String), u64>,
    /// Each proved aggregate awaiting broadcast, by its proof's fingerprint.
    broadcasts: BTreeMap<[u8; 32], Broadcast>,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

/// The recorder's monotonic time of the latest registry step the lock
/// refused. A duty open then may be missing that step (a publication, a
/// settlement), so it closes on no outcome but a publication. Zero: none.
static STEP_LOST_AT: AtomicU64 = AtomicU64::new(0);

/// How many times a step tries the registry before it counts the step lost:
/// a short, bounded retry that never waits on the holder.
const LOCK_ATTEMPTS: usize = 4;

fn lock() -> Option<std::sync::MutexGuard<'static, Registry>> {
    let registry = REGISTRY.get_or_init(Mutex::default);
    for attempt in 0..LOCK_ATTEMPTS {
        match registry.try_lock() {
            Ok(guard) => return Some(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if attempt + 1 < LOCK_ATTEMPTS => {
                std::thread::yield_now();
            }
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
    }
    if let Some(recorder) = global() {
        recorder.record_summary_eviction("pq.duty_completed");
        let at = mono(&recorder.point()).max(1);
        STEP_LOST_AT.fetch_max(at, Ordering::Relaxed);
    }
    None
}

fn mono(point: &Point) -> u64 {
    point.mono_ns.parse().unwrap_or_default()
}

pub fn committee_key(slot: u64, committee_index: u64, position: u64) -> String {
    format!("committee:{slot}:{committee_index}:{position}")
}

pub fn proposal_key(slot: u64) -> String {
    format!("proposal:{slot}")
}

/// Schedule or revise a local PQ duty (`pq.duty_scheduled`). Idempotent when
/// called again with identical schedule and validator while still active.
pub fn schedule(key: String, schedule: Value, validator: Option<u64>) -> Option<(Reference, u64)> {
    let recorder = global()?;
    let point = recorder.point();
    let mut registry = lock()?;
    if let Some(old) = registry.duties.get(&key)
        && old.schedule == schedule
        && old.validator == validator
        && !matches!(
            old.terminal_outcome.as_deref(),
            Some("superseded" | "cancelled")
        )
    {
        return Some((old.reference.clone(), old.revision));
    }

    let (reference, revision) = if let Some(old) = registry.duties.get_mut(&key) {
        if !old.terminal && !old.submitted {
            close(old, &point, "superseded", "reorg", None);
        }
        (old.reference.clone(), old.revision.saturating_add(1))
    } else {
        (recorder.reference(), 0)
    };

    if registry.duties.len() >= LIMIT && !registry.duties.contains_key(&key) {
        registry.duties.pop_first();
        recorder.record_summary_eviction("pq.duty_completed");
    }

    let mut data = schedule.clone();
    data["duty"] = json!(reference);
    data["revision"] = json!(revision);
    data["known"] = json!(point);
    recorder.emit("pq.duty_scheduled", &point, Mode::Production, data);

    registry.duties.insert(
        key,
        Duty {
            reference: reference.clone(),
            revision,
            schedule,
            terminal: false,
            terminal_outcome: None,
            submitted: false,
            details: json!({}),
            validator,
            sequence: recorder.reference(),
            awaiting: 0,
            registered: 0,
            sealed: false,
            incomplete: false,
            opened_mono: mono(&point),
            unpublished: None,
        },
    );
    Some((reference, revision))
}

pub fn get(key: &str) -> Option<(Reference, u64)> {
    global()?;
    let registry = lock()?;
    let duty = registry.duties.get(key)?;
    (!duty.terminal).then(|| (duty.reference.clone(), duty.revision))
}

pub fn sequence(key: &str) -> Option<Reference> {
    global()?;
    lock()?.duties.get(key).map(|d| d.sequence.clone())
}

pub fn next_attempt(sequence: &Reference) -> Option<u64> {
    let mut registry = lock()?;
    let key = (sequence.process_id.clone(), sequence.id.clone());
    if registry.sequence_attempts.len() >= LIMIT && !registry.sequence_attempts.contains_key(&key) {
        registry.sequence_attempts.pop_first();
        if let Some(recorder) = global() {
            recorder.record_summary_eviction("pq.operation_admitted");
        }
    }
    let attempts = registry.sequence_attempts.entry(key).or_default();
    *attempts = attempts.saturating_add(1);
    Some(*attempts)
}

pub fn details(key: &str, extra: Value) {
    if global().is_none() {
        return;
    }
    if let Some(mut registry) = lock()
        && let Some(duty) = registry.duties.get_mut(key)
        && let (Some(target), Some(obj)) = (duty.details.as_object_mut(), extra.as_object())
    {
        target.extend(obj.clone());
    }
}

/// Close a duty that ended without a publication, for any reason but its
/// cutoff: an abandoned duty goes through [`missed_deadline`], which records
/// the cutoff.
pub fn complete(key: &str, outcome: &'static str, reason: &'static str) {
    debug_assert_ne!(outcome, "missed_deadline", "use missed_deadline()");
    finish(key, outcome, reason, None);
}

/// Close a duty the client gave up on because its cutoff was reached
/// (`outcome=missed_deadline`, `reason=deadline`).
///
/// `deadline_unix_ns` is the cutoff the abandoning code path ran against, in
/// UTC nanoseconds, taken from the same reading that path scheduled itself
/// from. It is not the duty's nominal publication target, though the two may
/// be equal.
///
/// Nothing is recorded for a duty already handed to the publisher: its
/// publication may have happened, and an abandonment must not be made up.
pub fn missed_deadline(key: &str, deadline_unix_ns: u64) {
    finish(key, "missed_deadline", "deadline", Some(deadline_unix_ns));
}

fn finish(key: &str, outcome: &str, reason: &str, deadline_unix_ns: Option<u64>) {
    let Some(recorder) = global() else { return };
    if let Some(mut registry) = lock()
        && let Some(duty) = registry.duties.get_mut(key)
        && !duty.terminal
        && !duty.submitted
    {
        close(duty, &recorder.point(), outcome, reason, deadline_unix_ns);
    }
}

/// A committee duty's seat proved `proof` on time, for a vote group of
/// `available` signers of which it selected `selected`. Called before the
/// proof is handed to anyone who could broadcast it: the duty then stays
/// open until this aggregate is broadcast, suppressed or fails, and until
/// the seat is [`seal`]ed.
pub fn await_broadcast(key: &str, proof: &[u8], available: usize, selected: usize) {
    let Some(recorder) = global() else { return };
    let digest = fingerprint(proof);
    let Some(mut registry) = lock() else { return };
    let Some(duty) = registry.duties.get_mut(key) else {
        return;
    };
    if duty.terminal {
        return;
    }
    duty.awaiting = duty.awaiting.saturating_add(1);
    duty.registered = duty.registered.saturating_add(1);
    let revision = duty.revision;
    if registry.broadcasts.len() >= LIMIT
        && !registry.broadcasts.contains_key(&digest)
        && let Some((_, evicted)) = registry.broadcasts.pop_first()
    {
        // That aggregate can no longer settle its duty.
        if let Some(duty) = registry.duties.get_mut(&evicted.key) {
            duty.incomplete = true;
        }
        recorder.record_summary_eviction("pq.duty_completed");
    }
    registry.broadcasts.insert(
        digest,
        Broadcast {
            key: key.to_owned(),
            revision,
            available,
            selected,
            handed_out: false,
            publishing: false,
        },
    );
}

/// The Beacon API handed the proved aggregate `proof` out for broadcast. A
/// later covered answer for the same aggregate, which can be another seat's
/// request (the API is not told which seat asks), no longer settles it.
pub fn handed_out(proof: &[u8]) {
    if global().is_none() {
        return;
    }
    let digest = fingerprint(proof);
    if let Some(mut registry) = lock()
        && let Some(broadcast) = registry.broadcasts.get_mut(&digest)
    {
        broadcast.handed_out = true;
    }
}

/// What a committee's vote groups came to at its seat, once the seat is done.
#[derive(Clone, Copy, Debug, Default)]
pub struct SeatResult {
    /// Vote groups the committee collected at this seat.
    pub groups: usize,
    /// Of them, proved on time (each registered with [`await_broadcast`]).
    pub proved: usize,
    /// The one group's available and selected signer counts, when the
    /// committee had one group: then they are the duty's.
    pub single: Option<(usize, Option<usize>)>,
    /// A group's proving failed.
    pub failed: bool,
    /// A group was abandoned at this cutoff, unproved or proved too late.
    pub missed_deadline_unix_ns: Option<u64>,
    /// A group was already proved by an earlier seat, in full or in as large
    /// a part as this seat's time holds.
    pub suppressed: bool,
}

/// The seat proving committee duty `key` is done. The duty closes when
/// nothing it awaits is left: at once if it proved nothing on time, as
/// failed, missed_deadline or suppressed, in that order of precedence.
pub fn seal(key: &str, result: SeatResult) {
    let Some(recorder) = global() else { return };
    let Some(mut registry) = lock() else { return };
    let Some(duty) = registry.duties.get_mut(key) else {
        return;
    };
    if duty.terminal {
        return;
    }
    duty.sealed = true;
    if duty.registered < u32::try_from(result.proved).unwrap_or(u32::MAX) {
        duty.incomplete = true;
    }
    // A committee's counts are its one vote group's; with several, only a
    // publication names the group they describe.
    if let Some(details) = duty.details.as_object_mut() {
        details.remove("available_signers");
        details.remove("selected_signers");
    }
    if let Some((available, selected)) = result.single.filter(|_| result.groups == 1) {
        duty.details["available_signers"] = json!(available);
        if let Some(selected) = selected {
            duty.details["selected_signers"] = json!(selected);
        }
    }
    for fate in [
        result.failed.then_some(Unpublished {
            outcome: "failed",
            reason: "backend_error",
            deadline_unix_ns: None,
        }),
        result.missed_deadline_unix_ns.map(|deadline| Unpublished {
            outcome: "missed_deadline",
            reason: "deadline",
            deadline_unix_ns: Some(deadline),
        }),
        result.suppressed.then_some(Unpublished {
            outcome: "suppressed",
            reason: "already_covered",
            deadline_unix_ns: None,
        }),
    ]
    .into_iter()
    .flatten()
    {
        worsen(duty, fate);
    }
    maybe_close(duty, &recorder.point());
}

/// The proved aggregate `proof` is not handed out for broadcast: one already
/// broadcast for its committee covers every attester of it (PQ
/// `validator.md`'s `should_broadcast_aggregate`), which stays true for it.
/// It settles the aggregate only while no request was handed it: one
/// handed out is its aggregator's to publish or not. Asked again, it records
/// nothing more.
pub fn broadcast_suppressed(proof: &[u8]) {
    if global().is_some() {
        settle_digest(fingerprint(proof), None, "suppressed", "already_covered");
    }
}

/// A proof's correlation key, taken while the proof is at hand so that the
/// proof itself need not be kept (or copied) for a later hook. `None` while
/// telemetry is off.
#[derive(Clone, Copy, Debug)]
pub struct ProofKey([u8; 32]);

pub fn proof_key(proof: &[u8]) -> Option<ProofKey> {
    global().map(|_| ProofKey(fingerprint(proof)))
}

/// The proved aggregate keyed `key` was handed back for broadcast by
/// `aggregator_index` and failed before `publish` was invoked (it failed
/// validation, the network actor is gone, no fork digest covers its slot, or
/// the swarm's command channel is closed). It settles the aggregate only for
/// the aggregator whose duty proved it.
pub fn broadcast_refused(key: ProofKey, aggregator_index: u64, reason: &'static str) {
    settle_digest(key.0, Some(aggregator_index), "failed", reason);
}

/// Settle the aggregate `digest` names, once. `aggregator` is the
/// aggregator the answer came from: it must be the duty's own. Without one
/// (a covered answer, whose asker is unknown), only an aggregate no request
/// was handed settles.
fn settle_digest(
    digest: [u8; 32],
    aggregator: Option<u64>,
    outcome: &'static str,
    reason: &'static str,
) {
    let Some(recorder) = global() else { return };
    let Some(mut registry) = lock() else { return };
    let owned = registry.broadcasts.get(&digest).is_some_and(|broadcast| {
        let duty = registry
            .duties
            .get(&broadcast.key)
            .filter(|duty| duty.revision == broadcast.revision);
        match aggregator {
            Some(index) => duty.is_some_and(|duty| duty.validator == Some(index)),
            None => duty.is_some() && !broadcast.handed_out,
        }
    });
    if !owned {
        return;
    }
    if let Some(broadcast) = registry.broadcasts.remove(&digest)
        && let Some(duty) = registry.duties.get_mut(&broadcast.key)
    {
        settle(
            duty,
            &recorder.point(),
            Unpublished {
                outcome,
                reason,
                deadline_unix_ns: None,
            },
        );
    }
}

/// One of a committee duty's registered aggregates ends without a
/// publication, once: its registry entry is consumed by whoever settles it.
fn settle(duty: &mut Duty, point: &Point, fate: Unpublished) {
    if duty.terminal {
        return;
    }
    worsen(duty, fate);
    duty.awaiting = duty.awaiting.saturating_sub(1);
    maybe_close(duty, point);
}

fn worsen(duty: &mut Duty, fate: Unpublished) {
    if duty
        .unpublished
        .is_none_or(|worst| fate.rank() > worst.rank())
    {
        duty.unpublished = Some(fate);
    }
}

/// Close a committee duty that published nothing once nothing is left to
/// settle: its seat is done, every registered aggregate settled, and no step
/// of its bookkeeping was lost.
fn maybe_close(duty: &mut Duty, point: &Point) {
    if duty.terminal || !duty.sealed || duty.incomplete || duty.awaiting > 0 {
        return;
    }
    // A step lost while the duty was open may have been its publication.
    if STEP_LOST_AT.load(Ordering::Relaxed) >= duty.opened_mono {
        duty.incomplete = true;
        return;
    }
    if let Some(fate) = duty.unpublished {
        close(
            duty,
            point,
            fate.outcome,
            fate.reason,
            fate.deadline_unix_ns,
        );
    }
}

/// A proposal's publication failed before `publish` was invoked (the swarm
/// command channel was closed, or no fork digest covers the slot).
pub fn proposal_failed_locally(slot: u64, reason: &'static str) {
    let Some(recorder) = global() else { return };
    let point = recorder.point();
    if let Some(mut registry) = lock()
        && let Some(duty) = find_open(&mut registry, slot, None)
    {
        close(duty, &point, "failed", reason, None);
    }
}

/// The open duty a publication at `slot` belongs to: the committee duty of
/// its aggregator, or the slot's proposal.
fn find_open(
    registry: &mut Registry,
    slot: u64,
    aggregator_index: Option<u64>,
) -> Option<&mut Duty> {
    registry.duties.values_mut().find(|d| {
        !d.terminal
            && d.schedule["slot"] == slot
            && if let Some(index) = aggregator_index {
                d.schedule["kind"] == "committee" && d.validator == Some(index)
            } else {
                d.schedule["kind"] == "proposal"
            }
    })
}

fn close(
    duty: &mut Duty,
    point: &Point,
    outcome: &str,
    reason: &str,
    deadline_unix_ns: Option<u64>,
) {
    let Some(recorder) = global() else { return };
    let kind = duty.schedule["kind"].as_str().unwrap_or("proposal");
    let mut data = json!({
        "duty": duty.reference,
        "revision": duty.revision,
        "kind": kind,
        "slot": duty.schedule["slot"],
        "terminal": point,
        "outcome": outcome,
        "reason": reason,
    });
    if kind == "committee" {
        data["collection_closed"] = json!({ "missing": "not_reached" });
    } else {
        data["selection_time"] = json!({ "missing": "not_reached" });
        data["selected_operations"] = json!([]);
        data["reused_messages"] = json!([]);
    }
    if let (Some(target), Some(extra)) = (data.as_object_mut(), duty.details.as_object()) {
        target.extend(extra.clone());
    }
    // The cutoff is on abandoned duties and no others.
    if let Some(deadline) = deadline_unix_ns {
        data["deadline_unix_ns"] = json!(deadline.to_string());
    }
    recorder.emit("pq.duty_completed", point, Mode::Production, data);
    duty.terminal = true;
    duty.terminal_outcome = Some(outcome.to_owned());
}

/// A proof's correlation key: its length and its first and last 64 bytes,
/// hashed. Telemetry links a proof to the operation that made it or the
/// message that carried it by this key, and never hashes a whole proof (each
/// is about 180 KiB). Distinct proofs with an equal length, head and tail are
/// not a practical concern: a STARK proof's bytes differ throughout.
fn fingerprint(proof: &[u8]) -> [u8; 32] {
    const EDGE: usize = 64;
    let mut hasher = Sha256::new();
    hasher.update((proof.len() as u64).to_le_bytes());
    hasher.update(&proof[..proof.len().min(EDGE)]);
    hasher.update(&proof[proof.len().saturating_sub(EDGE)..]);
    hasher.finalize().into()
}

pub fn remember_result(proof: &[u8], operation: Reference) {
    let Some(recorder) = global() else { return };
    let digest = fingerprint(proof);
    if let Some(mut registry) = lock() {
        if registry.results.len() >= LIMIT && !registry.results.contains_key(&digest) {
            registry.results.pop_first();
            recorder.record_summary_eviction("pq.operation_completed");
        }
        registry.results.insert(digest, operation);
    }
}

/// [`remember_result`] for a proof keyed while it was at hand.
pub fn remember_result_key(key: ProofKey, operation: Reference) {
    let Some(recorder) = global() else { return };
    if let Some(mut registry) = lock() {
        if registry.results.len() >= LIMIT && !registry.results.contains_key(&key.0) {
            registry.results.pop_first();
            recorder.record_summary_eviction("pq.operation_completed");
        }
        registry.results.insert(key.0, operation);
    }
}

pub fn result(proof: &[u8]) -> Option<Reference> {
    global()?;
    let digest = fingerprint(proof);
    lock()?.results.get(&digest).cloned()
}

pub fn remember_message(proof: &[u8], message: Value) {
    let Some(recorder) = global() else { return };
    let digest = fingerprint(proof);
    if let Some(mut registry) = lock() {
        if registry.messages.len() >= LIMIT && !registry.messages.contains_key(&digest) {
            registry.messages.pop_first();
            recorder.record_summary_eviction("pq.aggregate_received");
        }
        registry.messages.insert(digest, message);
    }
}

pub fn message(proof: &[u8]) -> Option<Value> {
    global()?;
    let digest = fingerprint(proof);
    lock()?.messages.get(&digest).cloned()
}

pub fn publication_metadata(slot: u64, aggregator_index: Option<u64>, proof: &[u8]) -> Value {
    if global().is_none() {
        return json!({});
    }
    let mut data = json!({});
    if let Some(op) = result(proof) {
        data["operation"] = json!(op);
    }
    if let Some(registry) = lock()
        && let Some(duty) = registry.duties.values().find(|d| {
            !d.terminal
                && d.schedule["slot"] == slot
                && if let Some(index) = aggregator_index {
                    d.schedule["kind"] == "committee" && d.validator == Some(index)
                } else {
                    d.schedule["kind"] == "proposal"
                }
        })
    {
        data["duty"] = json!(duty.reference);
        data["duty_revision"] = json!(duty.revision);
    }
    data
}

/// What the networking API answered a duty's publication with: each is
/// definitive, so each closes the duty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Published {
    Accepted,
    /// Refused as a duplicate of a message already published.
    Duplicate,
    Failed,
}

/// Close a proposal duty on its publication's result.
fn close_published(duty: &mut Duty, requested: &Point, returned: &Point, result: Published) {
    match result {
        Published::Accepted => {
            duty.details["published_at"] = json!(requested);
            close(duty, returned, "published", "none", None);
        }
        Published::Duplicate => close(duty, returned, "failed", "duplicate_suppressed", None),
        Published::Failed => close(duty, returned, "failed", "other", None),
    }
}

/// A committee aggregate's publication answered. The first accepted
/// broadcast closes the duty as published, with the counts of the vote group
/// it carried; one that is not accepted settles its own aggregate, once (see
/// [`settle`]). `proof` keys the aggregate when telemetry keyed it.
pub fn published(
    slot: u64,
    aggregator_index: u64,
    proof: Option<ProofKey>,
    publication: &Reference,
    requested: &Point,
    returned: &Point,
    result: Published,
) {
    if global().is_none() {
        return;
    }
    let Some(mut registry) = lock() else { return };
    let answer = Answer {
        slot,
        aggregator_index,
        proof,
        publication,
        requested,
        returned,
        result,
    };
    settle_publication(&mut registry, answer);
}

/// The proved aggregate keyed `key` is offered to the network by
/// `aggregator_index`, and the answer comes later, from another task
/// ([`published`]). Until it does, a copy of the aggregate refused as
/// already seen settles nothing ([`refused_as_seen`]): what it was seen
/// from is this publication.
pub fn publishing(key: ProofKey, aggregator_index: u64) {
    if global().is_none() {
        return;
    }
    let Some(mut registry) = lock() else { return };
    if owns(&registry, key, aggregator_index)
        && let Some(broadcast) = registry.broadcasts.get_mut(&key.0)
    {
        broadcast.publishing = true;
    }
}

/// A copy of a committee aggregate was refused as already seen, before it
/// was offered to the network. It settles its aggregate as a duplicate does,
/// unless the aggregate's own publication still awaits its answer
/// ([`publishing`]): the copy was seen from that publication, whose answer
/// settles the duty. Settling it here would close a sealed duty as
/// suppressed, and the acceptance that follows could not reopen it.
pub fn refused_as_seen(
    slot: u64,
    aggregator_index: u64,
    proof: Option<ProofKey>,
    publication: &Reference,
    at: &Point,
) {
    if global().is_none() {
        return;
    }
    let Some(mut registry) = lock() else { return };
    let publishing = proof.is_some_and(|proof| {
        owns(&registry, proof, aggregator_index)
            && registry
                .broadcasts
                .get(&proof.0)
                .is_some_and(|broadcast| broadcast.publishing)
    });
    if publishing {
        return;
    }
    let answer = Answer {
        slot,
        aggregator_index,
        proof,
        publication,
        requested: at,
        returned: at,
        result: Published::Duplicate,
    };
    settle_publication(&mut registry, answer);
}

/// Whether the aggregate `proof` keys is registered by the duty of
/// `aggregator_index`: another seat's aggregator handing back the same proof
/// settles nothing of it.
fn owns(registry: &Registry, proof: ProofKey, aggregator_index: u64) -> bool {
    registry.broadcasts.get(&proof.0).is_some_and(|broadcast| {
        registry.duties.get(&broadcast.key).is_some_and(|duty| {
            duty.validator == Some(aggregator_index) && duty.revision == broadcast.revision
        })
    })
}

/// A committee aggregate's publication and what it was answered with.
struct Answer<'a> {
    slot: u64,
    aggregator_index: u64,
    proof: Option<ProofKey>,
    publication: &'a Reference,
    requested: &'a Point,
    returned: &'a Point,
    result: Published,
}

fn settle_publication(registry: &mut Registry, answer: Answer<'_>) {
    let Answer {
        slot,
        aggregator_index,
        proof,
        publication,
        requested,
        returned,
        result,
    } = answer;
    // The aggregate's own entry, when its aggregator is its duty's.
    let owned = proof.filter(|proof| owns(registry, *proof, aggregator_index));
    let broadcast = owned.and_then(|proof| registry.broadcasts.remove(&proof.0));
    let duty = match &broadcast {
        Some(broadcast) => registry
            .duties
            .get_mut(&broadcast.key)
            .filter(|duty| !duty.terminal),
        None => find_open(registry, slot, Some(aggregator_index)),
    };
    let Some(duty) = duty else { return };
    match result {
        Published::Accepted => {
            // The published group's counts; an aggregate this duty did not
            // register (another seat's proof) has none known here.
            if let Some(details) = duty.details.as_object_mut() {
                details.remove("available_signers");
                details.remove("selected_signers");
            }
            if let Some(broadcast) = &broadcast {
                duty.details["available_signers"] = json!(broadcast.available);
                duty.details["selected_signers"] = json!(broadcast.selected);
            }
            duty.details["publication"] = json!(publication);
            duty.details["published_at"] = json!(requested);
            close(duty, returned, "published", "none", None);
        }
        // Settled once, by the aggregate's own entry: without one, it was
        // settled already, or never registered and nothing is guessed.
        Published::Duplicate if broadcast.is_some() => settle(
            duty,
            returned,
            Unpublished {
                outcome: "suppressed",
                reason: "duplicate_suppressed",
                deadline_unix_ns: None,
            },
        ),
        Published::Failed if broadcast.is_some() => settle(
            duty,
            returned,
            Unpublished {
                outcome: "failed",
                reason: "other",
                deadline_unix_ns: None,
            },
        ),
        Published::Duplicate | Published::Failed => {}
    }
}

pub fn proposal_published(slot: u64, requested: &Point, returned: &Point, result: Published) {
    if global().is_none() {
        return;
    }
    if let Some(mut registry) = lock()
        && let Some(duty) = registry.duties.get_mut(&proposal_key(slot))
        && !duty.terminal
    {
        close_published(duty, requested, returned, result);
    }
}

pub fn submitted(key: &str) {
    if global().is_none() {
        return;
    }
    if let Some(mut registry) = lock()
        && let Some(duty) = registry.duties.get_mut(key)
    {
        duty.submitted = true;
    }
}
