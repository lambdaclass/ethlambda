//! Bounded duty and produced-proof correlation (`pq.duty_scheduled` and
//! `pq.duty_completed`, `eth.telemetry/0.3`).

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
}

#[derive(Default)]
struct Registry {
    duties: BTreeMap<String, Duty>,
    results: BTreeMap<[u8; 32], Reference>,
    messages: BTreeMap<[u8; 32], Value>,
    sequence_attempts: BTreeMap<(String, String), u64>,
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
            close(old, &point, "superseded", "reorg", false);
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

pub fn complete(key: &str, outcome: &'static str, reason: &'static str, late: bool) {
    let Some(recorder) = global() else { return };
    if let Some(mut registry) = lock()
        && let Some(duty) = registry.duties.get_mut(key)
        && !duty.terminal
        && !duty.submitted
    {
        close(duty, &recorder.point(), outcome, reason, late);
    }
}

pub fn committee_suppressed(slot: u64, committee_index: u64, validator: u64) {
    let Some(recorder) = global() else { return };
    let point = recorder.point();
    if let Some(mut registry) = lock()
        && let Some(duty) = registry.duties.values_mut().find(|d| {
            !d.terminal
                && d.schedule["kind"] == "committee"
                && d.schedule["slot"] == slot
                && d.schedule["committee_index"] == committee_index
                && d.validator == Some(validator)
        })
    {
        close(duty, &point, "suppressed", "already_covered", false);
    }
}

fn close(duty: &mut Duty, point: &Point, outcome: &str, reason: &str, late: bool) {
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
        "late": late,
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
    recorder.emit("pq.duty_completed", point, Mode::Production, data);
    duty.terminal = true;
    duty.terminal_outcome = Some(outcome.to_owned());
}

pub fn remember_result(proof: &[u8], operation: Reference) {
    let Some(recorder) = global() else { return };
    let digest: [u8; 32] = Sha256::digest(proof).into();
    if let Some(mut registry) = lock() {
        if registry.results.len() >= LIMIT && !registry.results.contains_key(&digest) {
            registry.results.pop_first();
            recorder.record_summary_eviction("pq.operation_completed");
        }
        registry.results.insert(digest, operation);
    }
}

pub fn result(proof: &[u8]) -> Option<Reference> {
    global()?;
    let digest: [u8; 32] = Sha256::digest(proof).into();
    lock()?.results.get(&digest).cloned()
}

pub fn remember_message(proof: &[u8], message: Value) {
    let Some(recorder) = global() else { return };
    let digest: [u8; 32] = Sha256::digest(proof).into();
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
    let digest: [u8; 32] = Sha256::digest(proof).into();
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

pub fn published(
    slot: u64,
    aggregator_index: Option<u64>,
    publication: &Reference,
    requested: &Point,
    returned: &Point,
    accepted: bool,
) {
    if global().is_none() || !accepted {
        return;
    }
    if let Some(mut registry) = lock()
        && let Some(duty) = registry.duties.values_mut().find(|d| {
            !d.terminal
                && d.schedule["slot"] == slot
                && if let Some(index) = aggregator_index {
                    d.schedule["kind"] == "committee" && d.validator == Some(index)
                } else {
                    d.schedule["kind"] == "proposal"
                }
        })
    {
        duty.details["publication"] = json!(publication);
        duty.details["published_at"] = json!(requested);
        let deadline = if aggregator_index.is_some() {
            "broadcast_unix_ns"
        } else {
            "proposal_unix_ns"
        };
        let late = duty.schedule[deadline]
            .as_str()
            .and_then(|v| v.parse::<u128>().ok())
            .is_some_and(|cutoff| {
                requested
                    .unix_ns
                    .parse::<u128>()
                    .is_ok_and(|now| now > cutoff)
            });
        close(duty, returned, "published", "none", late);
    }
}

pub fn proposal_published(slot: u64, requested: &Point, returned: &Point, accepted: bool) {
    if global().is_none() || !accepted {
        return;
    }
    if let Some(mut registry) = lock()
        && let Some(duty) = registry.duties.get_mut(&proposal_key(slot))
        && !duty.terminal
    {
        duty.details["published_at"] = json!(requested);
        let late = duty.schedule["proposal_unix_ns"]
            .as_str()
            .and_then(|v| v.parse::<u128>().ok())
            .is_some_and(|cutoff| {
                requested
                    .unix_ns
                    .parse::<u128>()
                    .is_ok_and(|now| now > cutoff)
            });
        close(duty, returned, "published", "none", late);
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
