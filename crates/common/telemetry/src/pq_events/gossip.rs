//! Bounded non-blocking correlation for PQ aggregate gossip receipt, validation,
//! proposal-pool insertion, and publication (`eth.telemetry/0.6`).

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
/// and `pq.aggregate_publication`. Never retains proof bytes.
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

    /// The sizes of an aggregate that travelled as a header and proof
    /// chunks: no whole gossipsub object exists on that path, so its SSZ and
    /// compressed payload sizes are not exposed and the proof's stays.
    pub fn without_gossipsub_sizes(mut self) -> Self {
        let missing = json!({ "missing": "not_exposed" });
        self.sizes["ssz_bytes"] = missing.clone();
        self.sizes["compressed_payload_bytes"] = missing;
        self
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

    pub(super) fn add_to(&self, data: &mut Value, committee: Option<&Value>) {
        data["metadata_status"] = json!("decoded");
        data["vote"] = self.vote.clone();
        data["sizes"] = self.sizes.clone();
        if let Some(committee) = committee {
            data["vote"]["committee"] = committee.clone();
        }
    }
}

/// The typed reference of an aggregate gossipsub carried
/// (`{topic, transport: "gossipsub", gossip_message_id}`): its full
/// fork-qualified topic and the stack's own message ID, as `0x` hex.
pub fn message(topic: &str, gossip_message_id: &str) -> Value {
    json!({
        "topic": topic,
        "transport": "gossipsub",
        "gossip_message_id": gossip_message_id,
    })
}

#[derive(Clone)]
struct Attempt {
    reference: Reference,
    submitted: Option<Point>,
    admitted: Option<Point>,
    started: Option<Point>,
    finished: Option<Point>,
    proof_verify_ns: Option<u64>,
    closed: bool,
    loss_epoch: u64,
    committee: Value,
}

#[derive(Clone)]
struct Receipt {
    /// The typed reference of the aggregate, as every record of it names it.
    message: Value,
    /// The first observation's attempt, `None` for a message delivered while
    /// first-receipt evidence was lost: its receipt is not regenerated.
    first: Option<Reference>,
    current: Attempt,
    metadata: Option<Arc<AggregateMetadata>>,
    ssz_bytes: Option<usize>,
    compressed_bytes: Option<usize>,
}

#[derive(Default)]
struct State {
    messages: HashMap<String, Receipt>,
    /// Message IDs with their receipt's monotonic time, oldest first.
    order: VecDeque<(u64, String)>,
}

impl State {
    /// Retire the messages received a whole window before `now_mono`: their
    /// first receipt's evidence has served its window, which is no loss.
    /// Returns how many retired with an attempt still open.
    fn retire(&mut self, now_mono: u64, window: u64) -> u64 {
        let mut open = 0;
        while let Some((at, _)) = self.order.front() {
            if now_mono.saturating_sub(*at) < window {
                break;
            }
            let (_, id) = self.order.pop_front().expect("front was Some");
            if self
                .messages
                .remove(&id)
                .is_some_and(|receipt| !receipt.current.closed)
            {
                open += 1;
            }
        }
        open
    }

    /// Make room for one more message by evicting the oldest, whose window
    /// has not ended: a later delivery of it would look new, so every unknown
    /// message is denied a first receipt until that window ends. Returns
    /// whether the evicted message's attempt was still open.
    fn evict_oldest(&mut self, window: u64) -> Option<bool> {
        let (at, id) = self.order.pop_front()?;
        LOSS_UNTIL.fetch_max(at.saturating_add(window), Ordering::Relaxed);
        self.messages
            .remove(&id)
            .map(|receipt| !receipt.current.closed)
    }
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static LOSS_EPOCH: AtomicU64 = AtomicU64::new(0);
/// The receipt-loss horizon, in the recorder's monotonic time: until then, a
/// message this state does not know may be one whose first receipt was lost
/// (evicted early, or not recorded under contention), so none is emitted for
/// it. Outside the lock, so a receipt the lock refused can still raise it.
static LOSS_UNTIL: AtomicU64 = AtomicU64::new(0);

/// How long a message's first-receipt evidence is kept: the `cl` family's
/// first-observation window, [`super::cl::DEDUP_SLOTS`] slots. Unbounded
/// before the chain clock is set.
fn window_ns() -> u64 {
    super::cl::window_ns(super::cl::DEDUP_SLOTS).unwrap_or(u64::MAX)
}

pub(super) fn mono(point: &Point) -> u64 {
    point.mono_ns.parse().unwrap_or_default()
}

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
        submitted: None,
        admitted: None,
        started: None,
        finished: None,
        proof_verify_ns: None,
        closed: false,
        loss_epoch: LOSS_EPOCH.load(Ordering::Relaxed),
        committee: json!({ "missing": "not_checked" }),
    }
}

/// Record first application receipt of an aggregate message
/// (`pq.aggregate_received`). The only hook that opens a message's
/// tracking: [`sizes`] fills in what is learned after it.
pub fn received(
    topic: &str,
    gossip_id: &str,
    ssz_bytes: Option<usize>,
    compressed_bytes: Option<usize>,
) {
    open_receipt(
        gossip_id,
        message(topic, gossip_id),
        Value::Null,
        ssz_bytes,
        compressed_bytes,
    );
}

/// The typed reference of the aggregate tracked under `key`, while its
/// receipt is kept.
pub fn message_of(key: &str) -> Option<Value> {
    with_state_result(|state| {
        state
            .messages
            .get(key)
            .map(|receipt| receipt.message.clone())
    })
    .flatten()
}

/// Open the tracking of the aggregate `message` names under `key`, at its
/// first complete delivery, and emit its `pq.aggregate_received` with the
/// fields of `extra` (an object, or null) beside its identity and timing.
pub(super) fn open_receipt(
    gossip_id: &str,
    message: Value,
    extra: Value,
    ssz_bytes: Option<usize>,
    compressed_bytes: Option<usize>,
) {
    let Some(recorder) = global() else { return };
    let received_pt = recorder.point();
    let now_mono = mono(&received_pt);
    let window = window_ns();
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
        let mut open_lost = state.retire(now_mono, window);
        let mut evicted = 0;
        if state.messages.len() >= CAPACITY
            && let Some(open) = state.evict_oldest(window)
        {
            evicted += 1;
            open_lost += u64::from(open);
        }
        // While first-receipt evidence is missing, this may be a message
        // already received: a new attempt, without a receipt.
        let first_seen = now_mono >= LOSS_UNTIL.load(Ordering::Relaxed);
        let attempt = recorder.reference();
        state.order.push_back((now_mono, gossip_id.to_owned()));
        state.messages.insert(
            gossip_id.to_owned(),
            Receipt {
                message: message.clone(),
                first: first_seen.then(|| attempt.clone()),
                current: fresh_attempt(attempt.clone()),
                metadata: None,
                ssz_bytes,
                compressed_bytes,
            },
        );
        Some((attempt, evicted, open_lost, first_seen))
    });
    let Some(captured) = captured else {
        // Not recorded: no later copy within the window may stand in for it.
        LOSS_UNTIL.fetch_max(now_mono.saturating_add(window), Ordering::Relaxed);
        return;
    };
    if let Some((attempt, evicted, open_lost, first_seen)) = captured {
        recorder.record_summary_evictions("pq.aggregate_received", evicted);
        recorder.record_summary_evictions("pq.aggregate_processed", open_lost);
        if !first_seen {
            return;
        }
        recorder.emit(
            "pq.aggregate_received",
            &received_pt,
            Mode::Production,
            received_data(message, attempt, &received_pt, extra),
        );
    }
}

/// The payload of a `pq.aggregate_received`: identity and timing, and what
/// the transport adds to them.
fn received_data(message: Value, attempt: Reference, received: &Point, extra: Value) -> Value {
    let mut data = json!({
        "message": message,
        "attempt": attempt,
        "received": received,
    });
    if let (Some(target), Value::Object(extra)) = (data.as_object_mut(), extra) {
        target.extend(extra);
    }
    data
}

/// Fill in the sizes of a message [`received`] recorded, once they are known
/// (the SSZ size after decompression). Opens nothing: a message whose
/// receipt was not recorded gets no receipt here, after decompression.
pub fn sizes(gossip_id: &str, ssz_bytes: Option<usize>, compressed_bytes: Option<usize>) {
    if global().is_none() {
        return;
    }
    with_state(|state| {
        if let Some(existing) = state.messages.get_mut(gossip_id) {
            if existing.ssz_bytes.is_none() {
                existing.ssz_bytes = ssz_bytes;
            }
            if existing.compressed_bytes.is_none() {
                existing.compressed_bytes = compressed_bytes;
            }
        }
    });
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

/// Record presentation of `gossip_id` to the validation admission pool
/// (`pq.aggregate_processed.submitted`), before admission is decided.
pub fn submitted(gossip_id: &str) {
    let Some(recorder) = global() else { return };
    let at = recorder.point();
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(gossip_id) {
            if receipt.current.closed {
                receipt.current = fresh_attempt(recorder.reference());
            }
            receipt.current.submitted = Some(at);
        }
    });
}

/// Record acceptance of `gossip_id` into the validation admission pool
/// (`pq.aggregate_processed.admission.at`).
pub fn admitted(gossip_id: &str) {
    let Some(recorder) = global() else { return };
    let at = recorder.point();
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(gossip_id) {
            if receipt.current.closed {
                receipt.current = fresh_attempt(recorder.reference());
            }
            receipt.current.admitted = Some(at);
        }
    });
}

/// Record simultaneous queue submission and acceptance when a caller does not
/// separate pre-acquire presentation from permit acquisition.
pub fn queued(gossip_id: &str) {
    let Some(recorder) = global() else { return };
    let at = recorder.point();
    with_state(|state| {
        if let Some(receipt) = state.messages.get_mut(gossip_id) {
            if receipt.current.closed {
                receipt.current = fresh_attempt(recorder.reference());
            }
            if receipt.current.submitted.is_none() {
                receipt.current.submitted = Some(at.clone());
            }
            receipt.current.admitted = Some(at);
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

/// The attempt needed the vote's state to consult its committee and did not
/// have it (`committee = {missing: "missing_state"}`).
pub fn committee_missing_state() {
    set_committee(json!({ "missing": "missing_state" }));
}

/// Set the committee field of the attempt validating on this thread.
fn set_committee(committee: Value) {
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
                    receipt.current.committee = committee;
                }
            });
        }
    });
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
    outcome: &str,
    pool: &str,
    pool_reason: Option<&str>,
    stage: Option<&'static str>,
    reason: &str,
    usable: Option<Point>,
    rejected_admission: bool,
    expected: Option<&Reference>,
) {
    let Some(recorder) = global() else { return };
    let closed_pt = usable.clone().unwrap_or_else(|| recorder.point());
    let captured = with_state_result(|state| {
        let receipt = state.messages.get_mut(gossip_id)?;
        let attempt = &mut receipt.current;
        if attempt.closed || expected.is_some_and(|r| r != &attempt.reference) {
            return None;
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
    let observed_or_not_exposed = |pt: &Option<Point>| {
        pt.as_ref()
            .map_or_else(|| json!({ "missing": "not_exposed" }), |p| json!(p))
    };
    let (submitted, admission) = if stage == Some("decode") {
        (
            json!({ "missing": "not_reached" }),
            json!({ "outcome": "not_reached" }),
        )
    } else if rejected_admission {
        (
            observed_or_not_exposed(&attempt.submitted),
            json!({
                "outcome": "rejected",
                "at": &closed_pt,
                "reason": "queue_full",
            }),
        )
    } else if attempt.admitted.is_some() || attempt.submitted.is_some() {
        let reached_validation = stage == Some("validation")
            || attempt.started.is_some()
            || attempt.finished.is_some()
            || usable.is_some();
        if attempt.admitted.is_some() || reached_validation {
            (
                observed_or_not_exposed(&attempt.submitted),
                json!({
                    "outcome": "accepted",
                    "at": observed_or_not_exposed(&attempt.admitted),
                }),
            )
        } else {
            (
                observed_or_not_exposed(&attempt.submitted),
                json!({ "outcome": "unknown" }),
            )
        }
    } else if stage == Some("precheck") {
        (
            json!({ "missing": missing }),
            json!({ "outcome": if missing == "not_exposed" { "unknown" } else { "not_reached" } }),
        )
    } else if missing == "not_exposed" {
        (
            json!({ "missing": "not_exposed" }),
            json!({ "outcome": "unknown" }),
        )
    } else {
        (
            json!({ "missing": "not_applicable" }),
            json!({ "outcome": "not_applicable" }),
        )
    };

    let usable_val = if let Some(ref u) = usable {
        json!(u)
    } else if pool == "already_available" {
        json!({ "missing": "not_applicable" })
    } else if pool == "unknown" {
        json!({ "missing": "not_exposed" })
    } else {
        json!({ "missing": "not_reached" })
    };

    let mut data = json!({
        "message": &receipt.message,
        "attempt": attempt.reference,
        "receipt_attempt": receipt
            .first
            .as_ref()
            .map_or_else(|| json!({ "missing": "not_exposed" }), |first| json!(first)),
        "submitted": submitted,
        "admission": admission,
        "started": if rejected_admission { json!({ "missing": "not_reached" }) } else { point_or_missing(&attempt.started, missing) },
        "finished": if rejected_admission { json!({ "missing": "not_reached" }) } else { point_or_missing(&attempt.finished, missing) },
        "usable": usable_val,
        "outcome": outcome,
        "pool_outcome": pool,
        "reason": reason,
        "closed": {
            "at": &closed_pt,
            "cause": "resolved",
        },
    });
    if let Some(decision_stage) = stage {
        data["decision_stage"] = json!(decision_stage);
    }
    if let Some(pool_reason) = pool_reason {
        data["pool_reason"] = json!(pool_reason);
    }
    if let Some(ns) = attempt.proof_verify_ns {
        data["proof_verify_ns"] = json!(ns.to_string());
        data["proof_verify_scope"] = json!("backend");
    }

    if stage == Some("decode") {
        data["metadata_status"] = json!("malformed");
        for boundary in ["started", "finished", "usable"] {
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
    } else if outcome == "accepted" || usable.is_some() || attempt.finished.is_some() {
        AggregateMetadata::unavailable(receipt.ssz_bytes, receipt.compressed_bytes)
            .add_to(&mut data, None);
    } else {
        data["metadata_status"] = json!(if missing == "not_exposed" {
            "not_exposed"
        } else {
            "not_decoded"
        });
    }

    recorder.emit("pq.aggregate_processed", &closed_pt, Mode::Production, data);
}

pub fn decode_failed(gossip_id: &str) {
    complete_if(
        gossip_id,
        "rejected",
        "not_applicable",
        None,
        Some("decode"),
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
        None,
        Some("precheck"),
        reason,
        None,
        false,
        None,
    );
}

pub fn queue_dropped(gossip_id: &str) {
    complete_if(
        gossip_id,
        "not_reached",
        "not_applicable",
        None,
        None,
        "none",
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
        None,
        Some("validation"),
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
    let (pool, pool_reason) = match outcome {
        "inserted" => ("inserted", None),
        "covered" => ("already_available", Some("already_covered")),
        "error" => ("error", Some("pool_error")),
        "expired" => ("not_inserted", Some("deadline")),
        "capacity" => ("not_inserted", Some("queue_full")),
        "invalid" => ("not_inserted", Some("invalid")),
        _ => ("not_inserted", Some("other")),
    };
    complete_if(
        gossip_id,
        "accepted",
        pool,
        pool_reason,
        Some("validation"),
        "none",
        usable,
        false,
        None,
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
                None,
                Some("queue"),
                "other",
                None,
                false,
                Some(reference),
            );
        }
    }
}

/// Emit `pq.aggregate_publication` after gossipsub publish returns.
///
/// `handoff` is where the application gave the complete aggregate to the
/// networking side, when the caller read it. `origin_dispatch`, the first
/// peer send queue to take the message, is never timed: gossipsub fills its
/// peers' queues inside the call. An accepted result says one took it
/// (`not_exposed`); every other result says none did (`not_reached`).
#[allow(clippy::too_many_arguments)]
pub fn published(
    topic: &str,
    gossip_id: Option<&str>,
    handoff: Option<&Point>,
    invoked: &Point,
    returned: &Point,
    outcome: &str,
    reason: &str,
    aggregate: AggregateMetadata,
    extra: Value,
) -> Option<Reference> {
    let recorder = global()?;
    let publication = recorder.reference();
    let (outcome, reason) = match (gossip_id.is_some(), outcome) {
        (true, "accepted") => (
            "accepted",
            if reason == "accepted_zero_recipients" {
                "accepted_zero_recipients"
            } else {
                "none"
            },
        ),
        (true, "duplicate_suppressed") => ("duplicate_suppressed", "duplicate"),
        (_, "cancelled") => ("cancelled", "cancelled"),
        _ => {
            let valid_reason = match reason {
                "queue_full" | "encode_error" | "no_peers" | "invalid" | "timeout" | "shutdown"
                | "other" => reason,
                _ => "other",
            };
            ("failed", valid_reason)
        }
    };
    let message = gossip_id.map_or_else(
        || json!({ "topic": topic, "transport": "gossipsub", "missing": "not_created" }),
        |id| message(topic, id),
    );
    let origin_dispatch = if outcome == "accepted" {
        "not_exposed"
    } else {
        "not_reached"
    };
    let mut data = json!({
        "message": message,
        "publication": publication,
        "invoked": invoked,
        "origin_dispatch": { "missing": origin_dispatch },
        "result": {
            "stage": "network",
            "outcome": outcome,
            "at": returned,
            "reason": reason,
        },
        "closed": {
            "at": returned,
            "cause": "resolved",
        },
    });
    if let Some(handoff) = handoff {
        data["handoff"] = json!(handoff);
    }
    if let (Some(target), Some(extra_obj)) = (data.as_object_mut(), extra.as_object()) {
        target.extend(extra_obj.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    aggregate.add_to(&mut data, None);
    recorder.emit("pq.aggregate_publication", returned, Mode::Production, data);
    Some(publication)
}
