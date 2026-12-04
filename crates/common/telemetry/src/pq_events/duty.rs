//! Bounded duty and produced-proof correlation (`pq.duty_scheduled` and
//! `pq.duty_completed`, `eth.telemetry/0.5`).

use std::{
    collections::BTreeMap,
    sync::{Mutex, OnceLock},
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
    /// A committee duty's proved aggregates not yet broadcast, suppressed or
    /// failed: one per vote its committee collected and this seat proved.
    awaiting: u32,
    /// How the aggregates settled so far ended without a publication,
    /// `failed` outranking `suppressed`: the duty's outcome once the last
    /// one settles.
    unpublished: Option<(&'static str, &'static str)>,
}

#[derive(Default)]
struct Registry {
    duties: BTreeMap<String, Duty>,
    results: BTreeMap<[u8; 32], Reference>,
    messages: BTreeMap<[u8; 32], Value>,
    sequence_attempts: BTreeMap<(String, String), u64>,
    /// The committee duty each proved aggregate awaiting broadcast belongs
    /// to, by its proof's fingerprint.
    broadcasts: BTreeMap<[u8; 32], String>,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn lock() -> Option<std::sync::MutexGuard<'static, Registry>> {
    match REGISTRY.get_or_init(Mutex::default).try_lock() {
        Ok(guard) => Some(guard),
        Err(_) => {
            if let Some(recorder) = global() {
                recorder.record_summary_eviction("pq.duty_completed");
            }
            None
        }
    }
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

/// A committee duty's seat proved `proof` on time: the duty stays open until
/// that aggregate is broadcast, suppressed or fails, with any others it
/// proved for the committee's other votes.
pub fn await_broadcast(key: &str, proof: &[u8]) {
    let Some(recorder) = global() else { return };
    let digest = fingerprint(proof);
    if let Some(mut registry) = lock()
        && let Some(duty) = registry.duties.get_mut(key)
        && !duty.terminal
    {
        duty.awaiting = duty.awaiting.saturating_add(1);
        if registry.broadcasts.len() >= LIMIT && !registry.broadcasts.contains_key(&digest) {
            registry.broadcasts.pop_first();
            recorder.record_summary_eviction("pq.duty_completed");
        }
        registry.broadcasts.insert(digest, key.to_owned());
    }
}

/// The proved aggregate `proof` is not handed out for broadcast: one already
/// broadcast for its committee covers every attester of it (PQ
/// `validator.md`'s `should_broadcast_aggregate`). Asked again, it records
/// nothing more.
pub fn broadcast_suppressed(proof: &[u8]) {
    settle_proof(proof, "suppressed", "already_covered");
}

/// A proof's correlation key, taken while the proof is at hand so that the
/// proof itself need not be kept (or copied) for a later hook. `None` while
/// telemetry is off.
#[derive(Clone, Copy, Debug)]
pub struct ProofKey([u8; 32]);

pub fn proof_key(proof: &[u8]) -> Option<ProofKey> {
    global().map(|_| ProofKey(fingerprint(proof)))
}

/// The proved aggregate keyed `key` was handed back for broadcast and refused
/// before `publish` (failed validation, or the network actor is gone).
pub fn broadcast_refused(key: ProofKey, reason: &'static str) {
    settle_digest(key.0, "failed", reason);
}

fn settle_proof(proof: &[u8], outcome: &'static str, reason: &'static str) {
    if global().is_some() {
        settle_digest(fingerprint(proof), outcome, reason);
    }
}

fn settle_digest(digest: [u8; 32], outcome: &'static str, reason: &'static str) {
    let Some(recorder) = global() else { return };
    if let Some(mut registry) = lock()
        && let Some(key) = registry.broadcasts.remove(&digest)
        && let Some(duty) = registry.duties.get_mut(&key)
    {
        settle(duty, &recorder.point(), outcome, reason);
    }
}

/// One of a committee duty's aggregates ends without a publication. The duty
/// closes when the last one does, as failed if any failed; with none
/// awaited, this one closes it.
fn settle(duty: &mut Duty, point: &Point, outcome: &'static str, reason: &'static str) {
    if duty.terminal {
        return;
    }
    if duty
        .unpublished
        .is_none_or(|(worst, _)| worst != "failed" && outcome == "failed")
    {
        duty.unpublished = Some((outcome, reason));
    }
    duty.awaiting = duty.awaiting.saturating_sub(1);
    if duty.awaiting == 0 {
        let (outcome, reason) = duty.unpublished.unwrap_or((outcome, reason));
        close(duty, point, outcome, reason, None);
    }
}

/// A duty's publication failed before `publish` was invoked (the swarm
/// command channel was closed, or no fork digest covers the slot).
pub fn publication_failed_locally(slot: u64, aggregator_index: Option<u64>, reason: &'static str) {
    let Some(recorder) = global() else { return };
    let point = recorder.point();
    if let Some(mut registry) = lock()
        && let Some(duty) = find_open(&mut registry, slot, aggregator_index)
    {
        if aggregator_index.is_some() {
            settle(duty, &point, "failed", reason);
        } else {
            close(duty, &point, "failed", reason, None);
        }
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
    // Wire 0.5: the cutoff is on abandoned duties and no others.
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

/// Close `duty` on its publication's result. A committee duty's first
/// accepted broadcast closes it; one that is not accepted settles its
/// aggregate, and the duty closes with the last one (see [`settle`]).
fn close_published(
    duty: &mut Duty,
    publication: Option<&Reference>,
    requested: &Point,
    returned: &Point,
    result: Published,
) {
    let committee = duty.schedule["kind"] == "committee";
    match result {
        Published::Accepted => {
            if let Some(publication) = publication {
                duty.details["publication"] = json!(publication);
            }
            duty.details["published_at"] = json!(requested);
            close(duty, returned, "published", "none", None);
        }
        // A committee broadcast someone already made is suppressed; a
        // proposal cannot be.
        Published::Duplicate if committee => {
            settle(duty, returned, "suppressed", "duplicate_suppressed")
        }
        Published::Duplicate => close(duty, returned, "failed", "duplicate_suppressed", None),
        Published::Failed if committee => settle(duty, returned, "failed", "other"),
        Published::Failed => close(duty, returned, "failed", "other", None),
    }
}

pub fn published(
    slot: u64,
    aggregator_index: Option<u64>,
    publication: &Reference,
    requested: &Point,
    returned: &Point,
    result: Published,
) {
    if global().is_none() {
        return;
    }
    if let Some(mut registry) = lock()
        && let Some(duty) = find_open(&mut registry, slot, aggregator_index)
    {
        close_published(duty, Some(publication), requested, returned, result);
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
        close_published(duty, None, requested, returned, result);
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
