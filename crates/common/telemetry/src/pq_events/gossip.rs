//! Bounded non-blocking correlation for PQ aggregate gossip receipt, validation,
//! proposal-pool insertion, and publication (`eth.telemetry/0.3`).

use std::{
    collections::{HashMap, VecDeque},
    fmt::Write as _,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use serde_json::{Value, json};

use super::{Mode, Point, Reference, global};

const CAPACITY: usize = 16_384;
pub const MAX_RECORDED_AGGREGATION_BITS: usize = 2_048;

/// Decoded aggregate claims (`vote` and `sizes`) for `pq.aggregate_processed`
/// and `pq.aggregate_published`. Never retains proof bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct AggregateMetadata {
    vote: Value,
    sizes: Value,
}

impl AggregateMetadata {
    #[allow(clippy::too_many_arguments)]
    pub fn decoded(
        slot: u64,
        committee_index: Option<u64>,
        data_root: String,
        signers: usize,
        bit_length: usize,
        bitlist_ssz: Option<&[u8]>,
        ssz_bytes: usize,
        compressed_bytes: Option<usize>,
        proof_bytes: usize,
    ) -> Self {
        let bits = if bit_length > MAX_RECORDED_AGGREGATION_BITS {
            json!({ "bit_length": bit_length, "missing": "limit_exceeded" })
        } else if let Some(bytes) = bitlist_ssz {
            let mut encoded = String::with_capacity(2 + bytes.len() * 2);
            encoded.push_str("0x");
            for byte in bytes {
                let _ = write!(&mut encoded, "{byte:02x}");
            }
            json!({ "bit_length": bit_length, "ssz": encoded })
        } else {
            json!({ "missing": "not_exposed" })
        };
        let compressed =
            compressed_bytes.map_or_else(|| json!({ "missing": "not_exposed" }), |n| json!(n));
        Self {
            vote: json!({
                "slot": slot,
                "committee_index": committee_index.map_or_else(
                    || json!({ "missing": "invalid_committee_bits" }),
                    |idx| json!(idx),
                ),
                "attestation_data_root": data_root,
                "signers": signers,
                "aggregation_bits": bits,
                "committee": { "missing": "not_checked" },
            }),
            sizes: json!({
                "ssz_bytes": ssz_bytes,
                "compressed_payload_bytes": compressed,
                "proof_bytes": proof_bytes,
            }),
        }
    }

    pub fn unavailable(ssz_bytes: Option<usize>, compressed_bytes: Option<usize>) -> Self {
        let missing = json!({ "missing": "not_exposed" });
        Self {
            vote: json!({
                "slot": missing,
                "committee_index": missing,
                "attestation_data_root": missing,
                "signers": missing,
                "aggregation_bits": missing,
                "committee": missing,
            }),
            sizes: json!({
                "ssz_bytes": ssz_bytes.map_or_else(|| missing.clone(), |n| json!(n)),
                "proof_bytes": missing.clone(),
                "compressed_payload_bytes": compressed_bytes.map_or(missing, |n| json!(n)),
            }),
        }
    }

    pub fn set_compressed_bytes(&mut self, bytes: Option<usize>) {
        if let Some(bytes) = bytes {
            self.sizes["compressed_payload_bytes"] = json!(bytes);
        }
    }

    pub fn set_committee(&mut self, members: usize, state_root: Option<&str>) {
        self.vote["committee"] = json!({
            "members": members,
            "state_root": state_root.map_or_else(|| json!({ "missing": "not_exposed" }), |r| json!(r)),
        });
    }

    fn add_to(&self, data: &mut Value, committee: Option<&Value>) {
        data["metadata_status"] = json!("decoded");
        data["vote"] = self.vote.clone();
        data["sizes"] = self.sizes.clone();
        if let Some(committee) = committee {
            data["vote"]["committee"] = committee.clone();
        }
    }
}

#[derive(Clone)]
struct Attempt {
    reference: Reference,
    queued: Option<Point>,
    started: Option<Point>,
    finished: Option<Point>,
    proof_verify_ns: Option<u64>,
    closed: bool,
    loss_epoch: u64,
    committee: Value,
}

#[derive(Clone)]
struct Receipt {
    topic: String,
    first: Reference,
    current: Attempt,
    metadata: Option<Arc<AggregateMetadata>>,
    ssz_bytes: Option<usize>,
    compressed_bytes: Option<usize>,
}

#[derive(Default)]
struct State {
    messages: HashMap<String, Receipt>,
    order: VecDeque<String>,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static LOSS_EPOCH: AtomicU64 = AtomicU64::new(0);

fn with_state_result<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    let recorder = global()?;
    match STATE
        .get_or_init(|| Mutex::new(State::default()))
        .try_lock()
    {
        Ok(mut state) => Some(f(&mut state)),
        Err(_) => {
            LOSS_EPOCH.fetch_add(1, Ordering::Relaxed);
            recorder.record_summary_eviction("pq.aggregate_processed");
            None
        }
    }
}

fn with_state(f: impl FnOnce(&mut State)) {
    let _ = with_state_result(f);
}

fn point_or_missing(value: &Option<Point>, missing: &str) -> Value {
    value
        .as_ref()
        .map_or_else(|| json!({ "missing": missing }), |p| json!(p))
}

fn fresh_attempt(reference: Reference) -> Attempt {
    Attempt {
        reference,
        queued: None,
        started: None,
        finished: None,
        proof_verify_ns: None,
        closed: false,
        loss_epoch: LOSS_EPOCH.load(Ordering::Relaxed),
        committee: json!({ "missing": "not_checked" }),
    }
}

/// Record first application receipt of an aggregate message (`pq.aggregate_received`).
pub fn received(
    topic: &str,
    gossip_id: &str,
    ssz_bytes: Option<usize>,
    compressed_bytes: Option<usize>,
) {
    let Some(recorder) = global() else { return };
    let received_pt = recorder.point();
    received_at(topic, gossip_id, ssz_bytes, compressed_bytes, received_pt);
}

pub fn received_at(
    topic: &str,
    gossip_id: &str,
    ssz_bytes: Option<usize>,
    compressed_bytes: Option<usize>,
    received_pt: Point,
) {
    let Some(recorder) = global() else { return };
    let captured = with_state_result(|state| {
        if let Some(existing) = state.messages.get_mut(gossip_id) {
            if existing.ssz_bytes.is_none() {
                existing.ssz_bytes = ssz_bytes;
            }
            if existing.compressed_bytes.is_none() {
                existing.compressed_bytes = compressed_bytes;
            }
            return None;
        }
        let evicted = if state.messages.len() >= CAPACITY {
            state
                .order
                .pop_front()
                .and_then(|old| state.messages.remove(&old))
        } else {
            None
        };
        let attempt = recorder.reference();
        state.order.push_back(gossip_id.to_owned());
        state.messages.insert(
            gossip_id.to_owned(),
            Receipt {
                topic: topic.to_owned(),
                first: attempt.clone(),
                current: fresh_attempt(attempt.clone()),
                metadata: None,
                ssz_bytes,
                compressed_bytes,
            },
        );
        Some((attempt, evicted.is_some()))
    })
    .flatten();

    if let Some((attempt, evicted)) = captured {
        if evicted {
            recorder.record_summary_eviction("pq.aggregate_received");
        }
        recorder.emit(
            "pq.aggregate_received",
            &received_pt,
            Mode::Production,
            json!({
                "message": { "topic": topic, "gossip_id": gossip_id },
                "attempt": attempt,
                "received": received_pt,
            }),
        );
    }
}

/// Attach decoded vote/bitlist/size metadata after receipt without delaying the
/// receipt timestamp.
pub fn annotate(gossip_id: &str, mut metadata: AggregateMetadata) {
    let mut replacement = None;
    let previous = with_state_result(|state| {
        let receipt = state.messages.get_mut(gossip_id)?;
        if let Some(compressed) = receipt.compressed_bytes {
            metadata.set_compressed_bytes(Some(compressed));
        }
        replacement = Some(Arc::new(metadata));
        std::mem::replace(&mut receipt.metadata, replacement.take())
    });
    drop(previous);
}

pub fn queued(gossip_id: &str) {
    let Some(recorder) = global() else { return };
    let at = recorder.point();
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(gossip_id) {
            if receipt.current.closed {
                receipt.current = fresh_attempt(recorder.reference());
            }
            receipt.current.queued = Some(at);
        }
    });
}

thread_local! {
    static VALIDATION: std::cell::RefCell<Option<(String, Reference)>> =
        const { std::cell::RefCell::new(None) };
}

pub struct ValidationScope {
    previous: Option<(String, Reference)>,
    _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl ValidationScope {
    fn enter(id: &str, reference: Reference) -> Self {
        let previous = VALIDATION.with(|v| v.replace(Some((id.to_owned(), reference))));
        Self {
            previous,
            _thread_bound: std::marker::PhantomData,
        }
    }
}

impl Drop for ValidationScope {
    fn drop(&mut self) {
        VALIDATION.with(|v| *v.borrow_mut() = self.previous.take());
    }
}

pub fn started(gossip_id: &str) -> Option<ValidationScope> {
    let recorder = global()?;
    let at = recorder.point();
    let reference = with_state_result(|state| {
        let receipt = state.messages.get_mut(gossip_id)?;
        if receipt.current.closed {
            receipt.current = fresh_attempt(recorder.reference());
        }
        receipt.current.started = Some(at);
        if receipt.metadata.is_none() {
            receipt.metadata = Some(Arc::new(AggregateMetadata::unavailable(
                receipt.ssz_bytes,
                receipt.compressed_bytes,
            )));
        }
        Some(receipt.current.reference.clone())
    })??;
    Some(ValidationScope::enter(gossip_id, reference))
}

pub fn committee_members(members: usize, state_root: Option<&str>) {
    if global().is_none() {
        return;
    }
    VALIDATION.with(|v| {
        if let Some((id, reference)) = v.borrow().as_ref() {
            with_state(|state| {
                if let Some(receipt) = state.messages.get_mut(id)
                    && &receipt.current.reference == reference
                    && !receipt.current.closed
                {
                    receipt.current.committee = json!({
                        "members": members,
                        "state_root": state_root.map_or_else(|| json!({ "missing": "not_exposed" }), |r| json!(r)),
                    });
                }
            });
        }
    });
}

pub fn record_committee_for_id(gossip_id: &str, members: usize, state_root: Option<&str>) {
    if global().is_none() {
        return;
    }
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(gossip_id)
            && !receipt.current.closed
        {
            receipt.current.committee = json!({
                "members": members,
                "state_root": state_root.map_or_else(|| json!({ "missing": "not_exposed" }), |r| json!(r)),
            });
        }
    });
}

pub fn record_proof_verify_ns(gossip_id: &str, elapsed_ns: u64) {
    if global().is_none() {
        return;
    }
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(gossip_id)
            && !receipt.current.closed
        {
            receipt.current.proof_verify_ns = Some(elapsed_ns);
        }
    });
}

pub fn record_current_proof_verify_ns(elapsed_ns: u64) {
    if global().is_none() {
        return;
    }
    VALIDATION.with(|v| {
        if let Some((id, reference)) = v.borrow().as_ref() {
            with_state(|state| {
                if let Some(receipt) = state.messages.get_mut(id)
                    && &receipt.current.reference == reference
                    && !receipt.current.closed
                {
                    receipt.current.proof_verify_ns = Some(elapsed_ns);
                }
            });
        }
    });
}

pub fn finished(gossip_id: &str) {
    let Some(recorder) = global() else { return };
    let at = recorder.point();
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(gossip_id) {
            receipt.current.finished = Some(at);
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn complete_if(
    gossip_id: &str,
    validation: &str,
    pool: &str,
    stage: &'static str,
    reason: &str,
    usable: Option<Point>,
    rejected_admission: bool,
    expected: Option<&Reference>,
) {
    let Some(recorder) = global() else { return };
    let terminal = recorder.point();
    let captured = with_state_result(|state| {
        let receipt = state.messages.get_mut(gossip_id)?;
        let attempt = &mut receipt.current;
        if attempt.closed || expected.is_some_and(|r| r != &attempt.reference) {
            return None;
        }
        if rejected_admission {
            attempt.queued = None;
        }
        let missing = if attempt.loss_epoch != LOSS_EPOCH.load(Ordering::Relaxed) {
            "not_exposed"
        } else {
            "not_reached"
        };
        attempt.closed = true;
        if expected.is_some() && missing == "not_exposed" {
            return Some(None);
        }
        Some(Some((receipt.clone(), missing)))
    })
    .flatten();

    let Some(maybe_snapshot) = captured else {
        return;
    };
    let Some((receipt, missing)) = maybe_snapshot else {
        recorder.record_summary_eviction("pq.aggregate_processed");
        return;
    };

    let attempt = &receipt.current;
    let queued_missing = if attempt.started.is_some() && attempt.queued.is_none() {
        "not_exposed"
    } else {
        missing
    };
    let mut data = json!({
        "message": { "topic": receipt.topic, "gossip_id": gossip_id },
        "attempt": attempt.reference,
        "receipt_attempt": receipt.first,
        "queued": point_or_missing(&attempt.queued, queued_missing),
        "started": point_or_missing(&attempt.started, missing),
        "finished": point_or_missing(&attempt.finished, missing),
        "usable": point_or_missing(&usable, if pool == "already_available" { "not_applicable" } else { missing }),
        "validation_outcome": validation,
        "pool_outcome": pool,
        "terminal_stage": stage,
        "reason": reason,
    });
    if let Some(ns) = attempt.proof_verify_ns {
        data["proof_verify_ns"] = json!(ns.to_string());
        data["proof_verify_scope"] = json!("backend");
    }

    if stage == "decode" {
        data["metadata_status"] = json!("malformed");
        for boundary in ["queued", "started", "finished", "usable"] {
            data[boundary] = json!({ "missing": "not_reached" });
        }
    } else if let Some(metadata) = &receipt.metadata {
        let committee = if missing == "not_exposed"
            && attempt.committee == json!({ "missing": "not_checked" })
        {
            json!({ "missing": "not_exposed" })
        } else {
            attempt.committee.clone()
        };
        metadata.add_to(&mut data, Some(&committee));
    } else if validation == "accepted" || usable.is_some() || attempt.finished.is_some() {
        AggregateMetadata::unavailable(receipt.ssz_bytes, receipt.compressed_bytes)
            .add_to(&mut data, None);
    } else {
        data["metadata_status"] = json!(if missing == "not_exposed" {
            "not_exposed"
        } else {
            "not_decoded"
        });
    }

    recorder.emit("pq.aggregate_processed", &terminal, Mode::Production, data);
}

pub fn decode_failed(gossip_id: &str) {
    complete_if(
        gossip_id,
        "rejected",
        "not_applicable",
        "decode",
        "decode_error",
        None,
        false,
        None,
    );
}

pub fn precheck_finished(gossip_id: &str, validation_outcome: &str, reason: &str) {
    complete_if(
        gossip_id,
        validation_outcome,
        "not_applicable",
        "precheck",
        reason,
        None,
        false,
        None,
    );
}

pub fn queue_dropped(gossip_id: &str) {
    complete_if(
        gossip_id,
        "dropped",
        "not_applicable",
        "queue",
        "queue_full",
        None,
        true,
        None,
    );
}

pub fn validation_failed(gossip_id: &str, outcome: &str, reason: &str) {
    complete_if(
        gossip_id,
        outcome,
        "not_applicable",
        "validation",
        reason,
        None,
        false,
        None,
    );
}

/// Complete `pq.aggregate_processed` after proposal-pool insertion returns.
pub fn pool_result(gossip_id: &str, outcome: &str) {
    let Some(recorder) = global() else { return };
    let inserted = outcome == "inserted";
    let usable = inserted.then(|| recorder.point());
    let pool = if inserted {
        "inserted"
    } else if outcome == "covered" {
        "already_available"
    } else {
        "not_inserted"
    };
    let reason = if inserted {
        "none"
    } else {
        match outcome {
            "covered" => "already_covered",
            "expired" => "deadline",
            "capacity" => "queue_full",
            "invalid" => "invalid",
            _ => "other",
        }
    };
    complete_if(
        gossip_id, "accepted", pool, "pool", reason, usable, false, None,
    );
}

/// Deferred retry guard for parked PQ aggregates: opens a fresh attempt when
/// queued into a dependency wait, and closes it as `"cancelled"` if dropped
/// without executing.
pub struct RetryGuard {
    id: String,
    reference: Option<Reference>,
    armed: bool,
}

impl RetryGuard {
    pub fn new(id: String) -> Self {
        let reference = global().and_then(|recorder| {
            with_state_result(|state| {
                let receipt = state.messages.get_mut(&id)?;
                receipt.current = fresh_attempt(recorder.reference());
                Some(receipt.current.reference.clone())
            })
            .flatten()
        });
        Self {
            id,
            reference,
            armed: true,
        }
    }

    pub fn executing(mut self) {
        self.armed = false;
    }
}

impl Drop for RetryGuard {
    fn drop(&mut self) {
        if self.armed
            && let Some(reference) = &self.reference
        {
            complete_if(
                &self.id,
                "cancelled",
                "not_applicable",
                "queue",
                "other",
                None,
                false,
                Some(reference),
            );
        }
    }
}

/// Emit `pq.aggregate_published` after gossipsub publish returns.
#[allow(clippy::too_many_arguments)]
pub fn published(
    topic: &str,
    gossip_id: Option<&str>,
    requested: &Point,
    returned: &Point,
    accepted: bool,
    reason: &str,
    aggregate: AggregateMetadata,
    extra: Value,
) -> Option<Reference> {
    let recorder = global()?;
    let publication = recorder.reference();
    let message = gossip_id.map_or_else(
        || json!({ "topic": topic, "missing": "not_created" }),
        |id| json!({ "topic": topic, "gossip_id": id }),
    );
    let mut data = json!({
        "message": message,
        "publication": publication,
        "requested": requested,
        "returned": returned,
        "outcome": if accepted { "accepted" } else { "failed" },
        "reason": reason,
    });
    if let (Some(target), Some(extra_obj)) = (data.as_object_mut(), extra.as_object()) {
        target.extend(extra_obj.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    aggregate.add_to(&mut data, None);
    recorder.emit("pq.aggregate_published", returned, Mode::Production, data);
    Some(publication)
}
