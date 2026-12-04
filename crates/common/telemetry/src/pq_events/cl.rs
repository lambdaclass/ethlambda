//! The `cl` family (`spec/cl.md`, `spec/cl-stages.md`): consensus-object
//! timing for signed beacon blocks and signed execution-payload envelopes.
//!
//! Five events, all on the one recorder the `pq` family uses (same process
//! UUID, `event_seq` allocator, exporter and exporter-health counters, under a
//! context of their own):
//!
//! - `eth.cl.context`: announced by [`super::Recorder::start`].
//! - `eth.cl.object_received`: a gossip delivery's first observation
//!   ([`received`]), before decompression, decode or the validation queue.
//! - `eth.cl.object_processed`: one processing attempt per delivery, closed
//!   when its gossip verdict is reported ([`concluded`]), when its two-slot
//!   observation horizon passes ([`SUMMARY_TIMEOUT_SLOTS`]), or at shutdown.
//! - `eth.cl.object_publication`: this node's own publication of a block or
//!   envelope ([`Publication`]).
//! - `eth.cl.object_stage`: the native `import`, `data_availability` and
//!   `execution` results ([`stage`]).
//!
//! All the state is bounded ([`MAX_TRACKED`] keys and pending summaries) and
//! held under one short `Mutex`; nothing here waits on the exporter.

use std::{
    collections::{HashMap, VecDeque},
    fmt::Write as _,
    sync::{Arc, Mutex, MutexGuard, OnceLock, atomic::Ordering},
    time::Duration,
};

use serde_json::{Value, json};

use super::{CL_ENABLED, GLOBAL, Mode, Point, Recorder, Reference, StartParams};

/// First-observation window, in receiver slots (`limits.dedup_slots`).
pub const DEDUP_SLOTS: u64 = 64;
/// Retained first-observation keys, recovery markers included, and, as a
/// separate budget of the same size, pending summaries
/// (`limits.max_tracked_receipts`).
pub const MAX_TRACKED: usize = 4_096;
/// Slots after which an unresolved summary closes as expired
/// (`limits.summary_timeout_slots`).
pub const SUMMARY_TIMEOUT_SLOTS: u64 = 2;

const RECEIVED: &str = "eth.cl.object_received";
const PROCESSED: &str = "eth.cl.object_processed";
const PUBLICATION: &str = "eth.cl.object_publication";
const STAGE: &str = "eth.cl.object_stage";

/// Whether the `cl` family's hooks emit.
#[inline]
pub fn is_enabled() -> bool {
    CL_ENABLED.load(Ordering::Relaxed)
}

fn recorder() -> Option<&'static Arc<Recorder>> {
    if !is_enabled() {
        return None;
    }
    GLOBAL.get()
}

/// The chain timeline receiver slots are read from, set once at start.
#[derive(Clone, Copy, Debug)]
struct ChainClock {
    genesis_unix_ns: u128,
    slot_ns: u128,
}

static CLOCK: OnceLock<ChainClock> = OnceLock::new();

fn chain_clock() -> Option<ChainClock> {
    CLOCK.get().copied()
}

/// The receiver's current slot, from its own wall clock: nondecreasing, and
/// independent of any object's claims (`spec/cl.md`, "Observation windows").
fn current_slot(clock: ChainClock, unix_ns: u128) -> u64 {
    if clock.slot_ns == 0 {
        return 0;
    }
    u64::try_from(unix_ns.saturating_sub(clock.genesis_unix_ns) / clock.slot_ns).unwrap_or(u64::MAX)
}

/// The two object kinds of this profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    BeaconBlock,
    ExecutionPayloadEnvelope,
}

impl ObjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeaconBlock => "beacon_block",
            Self::ExecutionPayloadEnvelope => "execution_payload_envelope",
        }
    }
}

/// A decoded object's identity (`spec/cl.md`, "Object and message identity").
/// Decoded fields are claims until validated. A root is `None` where only a
/// telemetry-only hash would supply it, and is then reported `not_exposed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    Block {
        slot: u64,
        /// The unsigned beacon block's root.
        root: Option<[u8; 32]>,
        proposer_index: u64,
    },
    Envelope {
        slot: u64,
        beacon_block_root: [u8; 32],
        builder_index: u64,
        execution_block_hash: [u8; 32],
        /// The signed envelope's SSZ root.
        signed_envelope_root: Option<[u8; 32]>,
    },
}

impl Object {
    pub const fn kind(&self) -> ObjectKind {
        match self {
            Self::Block { .. } => ObjectKind::BeaconBlock,
            Self::Envelope { .. } => ObjectKind::ExecutionPayloadEnvelope,
        }
    }

    fn to_json(&self) -> Value {
        match self {
            Self::Block {
                slot,
                root,
                proposer_index,
            } => json!({
                "kind": "beacon_block",
                "slot": slot,
                "beacon_block_root": root_or_missing(root.as_ref()),
                "proposer_index": proposer_index,
            }),
            Self::Envelope {
                slot,
                beacon_block_root,
                builder_index,
                execution_block_hash,
                signed_envelope_root,
            } => json!({
                "kind": "execution_payload_envelope",
                "slot": slot,
                "beacon_block_root": hex(beacon_block_root),
                "builder_index": builder_index.to_string(),
                "execution_block_hash": hex(execution_block_hash),
                "signed_envelope_root": root_or_missing(signed_envelope_root.as_ref()),
            }),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn root_or_missing(root: Option<&[u8; 32]>) -> Value {
    root.map_or_else(|| missing("not_exposed"), |root| json!(hex(root)))
}

fn missing(marker: &str) -> Value {
    json!({ "missing": marker })
}

fn point_or(point: Option<&Point>, marker: &str) -> Value {
    point.map_or_else(|| missing(marker), |point| json!(point))
}

fn mono(point: &Point) -> u64 {
    point.mono_ns.parse().unwrap_or_default()
}

/// A gossip message: its full topic and the stack's own message ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub topic: String,
    pub gossip_id: Vec<u8>,
}

impl Message {
    fn to_json(&self) -> Value {
        json!({ "topic": self.topic, "gossip_id": hex(&self.gossip_id) })
    }
}

/// What a block or envelope handed to the chain actor carries so that its
/// native stages can name their owner: a cheap, `Copy` token, resolved by
/// [`owner`] when a stage is emitted. It travels with the very delivery that
/// produced it, never matched by root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Correlation {
    /// A gossip attempt, registered by [`concluded`].
    Gossip(u64),
    /// This node's own block or envelope, which it published itself.
    Local,
}

/// The first observation and attempt a gossip delivery's downstream work
/// belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    /// `None` when the first observation is unavailable (tracking loss).
    pub receipt: Option<Reference>,
    pub attempt: Reference,
    pub message: Message,
}

// ---------------------------------------------------------------------------
// Receipt, first observation and processing summaries
// ---------------------------------------------------------------------------

type ObservationKey = (ObjectKind, String, Vec<u8>);

/// A retained key (`observe_delivery`'s `Observation` and
/// `SuppressedObservation`).
enum Entry {
    Observed { receipt: Reference, first_slot: u64 },
    Suppressed { expires_at_slot: u64 },
}

impl Entry {
    fn expires_at_slot(&self) -> u64 {
        match self {
            Self::Observed { first_slot, .. } => first_slot.saturating_add(DEDUP_SLOTS),
            Self::Suppressed { expires_at_slot } => *expires_at_slot,
        }
    }
}

/// One open processing attempt, keyed by its gossip message ID.
struct Pending {
    kind: ObjectKind,
    attempt: Reference,
    receipt: Option<Reference>,
    message: Message,
    /// The monotonic start of the two-slot horizon: the delivery, since the
    /// validation operation has no queue in front of it.
    horizon_start: u64,
    object: Option<Object>,
    decode_started: Option<Point>,
    decode_finished: Option<Point>,
    decode_failed: bool,
    /// The first substantive gossip check.
    validation_started: Option<Point>,
}

#[derive(Default)]
struct State {
    observations: HashMap<ObservationKey, Entry>,
    /// Keys in insertion order, which is receiver-slot order, for retirement.
    retirement: VecDeque<(u64, ObservationKey)>,
    /// The loss horizon (`incomplete_until_slot`).
    incomplete_until: Option<u64>,
    pending: HashMap<Vec<u8>, Pending>,
    /// Pending IDs in horizon order, for expiry.
    expiry: VecDeque<(u64, Vec<u8>)>,
    /// Stage correlations: the origin of each attempt whose object went on to
    /// the chain actor, by [`Correlation::Gossip`] token, with the receiver
    /// slot it was registered at.
    correlations: HashMap<u64, (u64, Origin)>,
    /// Tokens in registration order, for retirement and eviction.
    correlation_order: VecDeque<u64>,
    next_token: u64,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();

fn state() -> MutexGuard<'static, State> {
    STATE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl State {
    /// Retire keys whose window ended by `slot`.
    fn retire(&mut self, slot: u64) {
        while let Some((expires, _)) = self.retirement.front() {
            if *expires > slot {
                break;
            }
            let (expires, key) = self.retirement.pop_front().expect("front was Some");
            if self
                .observations
                .get(&key)
                .is_some_and(|entry| entry.expires_at_slot() == expires)
            {
                self.observations.remove(&key);
            }
        }
        if self.incomplete_until.is_some_and(|until| until <= slot) {
            self.incomplete_until = None;
        }
    }

    /// `observe_delivery` (`tools/reference/cl_lifecycle.py`): the first
    /// observation to carry, and whether this delivery starts a new one.
    /// Gossipsub hands the application each message ID at most once while it
    /// holds the ID, so no copy here is a known duplicate.
    fn observe(
        &mut self,
        key: ObservationKey,
        slot: u64,
        new_receipt: impl FnOnce() -> Reference,
    ) -> Observed {
        let prior = self.observations.get(&key);
        if let Some(Entry::Observed {
            receipt,
            first_slot,
        }) = prior
            && slot >= *first_slot
            && slot < first_slot.saturating_add(DEDUP_SLOTS)
        {
            return Observed::Bound(receipt.clone());
        }
        let suppressed =
            matches!(prior, Some(Entry::Suppressed { expires_at_slot }) if slot < *expires_at_slot);
        let expires_at_slot = slot.saturating_add(DEDUP_SLOTS);
        if prior.is_none() && self.observations.len() >= MAX_TRACKED {
            self.incomplete_until = Some(
                self.incomplete_until
                    .map_or(expires_at_slot, |until| until.max(expires_at_slot)),
            );
            return Observed::TrackingLost;
        }
        let incomplete = self.incomplete_until.is_some_and(|until| slot < until);
        if incomplete || suppressed {
            // An uncertain copy could start a later window for this key alone.
            self.observations
                .insert(key.clone(), Entry::Suppressed { expires_at_slot });
            self.retirement.push_back((expires_at_slot, key));
            return Observed::Withheld;
        }
        let receipt = new_receipt();
        self.observations.insert(
            key.clone(),
            Entry::Observed {
                receipt: receipt.clone(),
                first_slot: slot,
            },
        );
        self.retirement.push_back((expires_at_slot, key));
        Observed::New(receipt)
    }

    /// Remove every pending summary whose horizon has passed at `now_mono`.
    fn take_expired(&mut self, now_mono: u64, horizon_ns: u64) -> Vec<Pending> {
        let mut expired = Vec::new();
        while let Some((start, _)) = self.expiry.front() {
            if now_mono.saturating_sub(*start) < horizon_ns {
                break;
            }
            let (start, id) = self.expiry.pop_front().expect("front was Some");
            if self
                .pending
                .get(&id)
                .is_some_and(|pending| pending.horizon_start == start)
                && let Some(pending) = self.pending.remove(&id)
            {
                expired.push(pending);
            }
        }
        expired
    }
}

impl State {
    /// Register `origin`'s stage correlation. Evicts the oldest one past
    /// [`MAX_TRACKED`], returning how many were evicted.
    fn correlate(&mut self, slot: u64, origin: Origin) -> (u64, u64) {
        self.retire_correlations(slot);
        let mut evicted = 0;
        while self.correlations.len() >= MAX_TRACKED {
            let Some(oldest) = self.correlation_order.pop_front() else {
                break;
            };
            if self.correlations.remove(&oldest).is_some() {
                evicted += 1;
            }
        }
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1);
        self.correlations.insert(token, (slot, origin));
        self.correlation_order.push_back(token);
        (token, evicted)
    }

    /// Forget correlations registered more than [`DEDUP_SLOTS`] slots before
    /// `slot`: an import, availability or execution result that late has
    /// lost its link to the gossip attempt, and reports its owner unknown.
    fn retire_correlations(&mut self, slot: u64) {
        while let Some(token) = self.correlation_order.front() {
            match self.correlations.get(token) {
                Some((registered, _)) if registered.saturating_add(DEDUP_SLOTS) > slot => break,
                _ => {
                    let token = self.correlation_order.pop_front().expect("front was Some");
                    self.correlations.remove(&token);
                }
            }
        }
    }
}

enum Observed {
    New(Reference),
    Bound(Reference),
    Withheld,
    TrackingLost,
}

fn horizon_ns(clock: ChainClock) -> u64 {
    u64::try_from(
        clock
            .slot_ns
            .saturating_mul(u128::from(SUMMARY_TIMEOUT_SLOTS)),
    )
    .unwrap_or(u64::MAX)
}

/// Close, as expired, the summaries whose two-slot horizon has passed. Run at
/// every hook call, which is this family's observation opportunity.
fn expire(recorder: &Recorder, clock: ChainClock) {
    let now = recorder.point();
    let expired = state().take_expired(mono(&now), horizon_ns(clock));
    for pending in expired {
        emit_summary(recorder, pending, Close::Expired, &now);
    }
}

/// Record a gossip delivery of a block or envelope, before decompression,
/// decode or the validation queue: emit its first observation's receipt, and
/// open its processing attempt.
pub fn received(kind: ObjectKind, topic: &str, gossip_id: &[u8]) {
    let (Some(recorder), Some(clock)) = (recorder(), chain_clock()) else {
        return;
    };
    let point = recorder.point();
    expire(recorder, clock);
    let slot = current_slot(clock, point.unix_ns.parse().unwrap_or_default());
    let message = Message {
        topic: topic.to_owned(),
        gossip_id: gossip_id.to_vec(),
    };
    let key = (kind, message.topic.clone(), message.gossip_id.clone());
    let (observed, tracked) = {
        let mut state = state();
        state.retire(slot);
        let observed = state.observe(key, slot, || recorder.reference());
        let receipt = match &observed {
            Observed::New(receipt) | Observed::Bound(receipt) => Some(receipt.clone()),
            Observed::Withheld | Observed::TrackingLost => None,
        };
        let tracked = if state.pending.contains_key(gossip_id) {
            true
        } else if state.pending.len() >= MAX_TRACKED {
            false
        } else {
            let horizon_start = mono(&point);
            state.pending.insert(
                gossip_id.to_vec(),
                Pending {
                    kind,
                    attempt: recorder.reference(),
                    receipt,
                    message: message.clone(),
                    horizon_start,
                    object: None,
                    decode_started: None,
                    decode_finished: None,
                    decode_failed: false,
                    validation_started: None,
                },
            );
            state.expiry.push_back((horizon_start, gossip_id.to_vec()));
            true
        };
        (observed, tracked)
    };
    match observed {
        Observed::New(receipt) => {
            recorder.emit(
                RECEIVED,
                &point,
                Mode::Production,
                json!({
                    "receipt": receipt,
                    "object_kind": kind.as_str(),
                    "message": message.to_json(),
                    "source": "gossip",
                    "received": point,
                }),
            );
        }
        Observed::TrackingLost => recorder.record_summary_eviction(RECEIVED),
        Observed::Bound(_) | Observed::Withheld => {}
    }
    if !tracked {
        recorder.record_summary_eviction(PROCESSED);
    }
}

fn with_pending(gossip_id: &[u8], update: impl FnOnce(&mut Pending, Point)) {
    let Some(recorder) = recorder() else {
        return;
    };
    let point = recorder.point();
    if let Some(pending) = state().pending.get_mut(gossip_id) {
        update(pending, point);
    }
}

/// Decode (snappy decompression, then SSZ) starts.
pub fn decode_started(gossip_id: &[u8]) {
    with_pending(gossip_id, |pending, point| {
        pending.decode_started.get_or_insert(point);
    });
}

/// Decode returned: the decoded object's identity, or `None` on a failure.
pub fn decoded(gossip_id: &[u8], object: Option<Object>) {
    with_pending(gossip_id, |pending, point| {
        pending.decode_finished = Some(point);
        pending.decode_failed = object.is_none();
        pending.object = object;
    });
}

/// The first substantive gossip check starts. Gossip validation has no queue
/// in front of it: the actor runs the cheap checks inline, then the stateful
/// ones on a blocking thread behind a permit it takes without waiting, and
/// that dispatch is a wait inside the one validation operation.
pub fn validation_started(gossip_id: &[u8]) {
    with_pending(gossip_id, |pending, point| {
        pending.validation_started.get_or_insert(point);
    });
}

/// The application's gossip disposition of an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Accepted,
    /// Rejected by a validation rule.
    Rejected,
    /// Ignored as a copy of an object already seen.
    Duplicate,
    /// Ignored for any other reason.
    Ignored,
    /// Held until an unknown parent (or, for an envelope, its unknown block)
    /// arrives.
    Deferred,
    /// Snappy decompression or SSZ decode failed.
    DecodeError,
    /// Validation failed operationally (a panic in the checks).
    Error,
    /// Discarded for capacity: no validation permit was free.
    Dropped,
}

impl Disposition {
    /// `(outcome, reason)` in `object_processed`'s vocabulary.
    pub const fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Accepted => ("accepted", "none"),
            Self::Rejected => ("rejected", "invalid"),
            Self::Duplicate => ("ignored", "duplicate"),
            Self::Ignored => ("ignored", "other"),
            Self::Deferred => ("deferred", "unknown_parent"),
            Self::DecodeError => ("decode_error", "decode_error"),
            Self::Error => ("error", "other"),
            Self::Dropped => ("dropped", "queue_full"),
        }
    }
}

/// The attempt's disposition is fixed: emit its summary. Returns the token
/// the object carries to the chain actor when it goes on there, so its
/// native stages name this attempt, or `None` when no summary was open (not
/// tracked, or already closed as expired).
pub fn concluded(gossip_id: &[u8], disposition: Disposition) -> Option<Correlation> {
    let (recorder, clock) = (recorder()?, chain_clock()?);
    let now = recorder.point();
    let slot = current_slot(clock, now.unix_ns.parse().unwrap_or_default());
    let (pending, token) = {
        let mut state = state();
        let Some(pending) = state.pending.remove(gossip_id) else {
            drop(state);
            expire(recorder, clock);
            return None;
        };
        let origin = Origin {
            receipt: pending.receipt.clone(),
            attempt: pending.attempt.clone(),
            message: pending.message.clone(),
        };
        let (token, evicted) = state.correlate(slot, origin);
        if evicted > 0 {
            recorder.record_summary_evictions(STAGE, evicted);
        }
        (pending, token)
    };
    expire(recorder, clock);
    emit_summary(recorder, pending, Close::Resolved(disposition), &now);
    Some(Correlation::Gossip(token))
}

/// Who owns the work an object carrying `correlation` reaches a stage with.
pub fn owner(correlation: Option<Correlation>) -> Owner {
    match correlation {
        Some(Correlation::Local) => Owner::Local,
        Some(Correlation::Gossip(token)) => {
            let origin = state()
                .correlations
                .get(&token)
                .map(|(_, origin)| origin.clone());
            origin.map_or(Owner::Unknown, Owner::Gossip)
        }
        None => Owner::Unknown,
    }
}

/// Close every open summary as interrupted. Called at shutdown, before the
/// recorder stops taking records.
pub fn interrupt_pending() {
    let Some(recorder) = recorder() else {
        return;
    };
    let now = recorder.point();
    let pending: Vec<Pending> = {
        let mut state = state();
        state.expiry.clear();
        state.pending.drain().map(|(_, pending)| pending).collect()
    };
    for pending in pending {
        emit_summary(recorder, pending, Close::Interrupted, &now);
    }
}

enum Close {
    Resolved(Disposition),
    Expired,
    Interrupted,
}

fn emit_summary(recorder: &Recorder, pending: Pending, close: Close, at: &Point) {
    let data = summary(pending, close, at);
    recorder.emit(PROCESSED, at, Mode::Production, data);
}

/// Build an `object_processed` payload (`spec/cl.md`, "Receipt and
/// processing lifecycle"). Validation runs inline from the first substantive
/// check to the reported verdict, so `submitted` and `admission` are
/// `not_applicable`.
fn summary(pending: Pending, close: Close, at: &Point) -> Value {
    let (outcome, reason, cause) = match close {
        Close::Resolved(disposition) => {
            let (outcome, reason) = disposition.labels();
            (outcome, reason, "resolved")
        }
        // A validation known to be running is `pending`; anything else had no
        // observed disposition by the cutoff.
        Close::Expired | Close::Interrupted => {
            let outcome = if pending.validation_started.is_some() {
                "pending"
            } else {
                "unknown"
            };
            let cause = if matches!(close, Close::Expired) {
                "expired"
            } else {
                "interrupted"
            };
            (outcome, "none", cause)
        }
    };
    let decode_error = outcome == "decode_error";
    // A decode failure ends the attempt before validation.
    let validation_started = if decode_error {
        None
    } else {
        pending.validation_started.clone()
    };
    let validation_finished =
        (matches!(close, Close::Resolved(_)) && validation_started.is_some()).then(|| at.clone());
    let object = if decode_error || pending.decode_failed {
        missing("not_decoded")
    } else {
        pending
            .object
            .as_ref()
            .map_or_else(|| missing("not_decoded"), Object::to_json)
    };
    let mut data = json!({
        "attempt": pending.attempt,
        "receipt": pending
            .receipt
            .as_ref()
            .map_or_else(|| missing("not_exposed"), |receipt| json!(receipt)),
        "object_kind": pending.kind.as_str(),
        "object": object,
        "message": pending.message.to_json(),
        "decode_started": point_or(pending.decode_started.as_ref(), "not_reached"),
        "decode_finished": point_or(pending.decode_finished.as_ref(), "not_reached"),
        "validation_started": point_or(validation_started.as_ref(), "not_reached"),
        "validation_finished": point_or(validation_finished.as_ref(), "not_reached"),
        "outcome": outcome,
        "reason": reason,
        "submitted": missing("not_applicable"),
        "admission": { "outcome": "not_applicable" },
        "closed": { "at": at, "cause": cause },
    });
    if pending.kind == ObjectKind::BeaconBlock {
        data["readiness_gaps"] = json!({
            "data_availability": "not_applicable",
            "execution": "not_applicable",
        });
    }
    data
}

// ---------------------------------------------------------------------------
// Publication
// ---------------------------------------------------------------------------

/// A publication's role and origin evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Handed in through the Beacon API by a caller of unknown provenance.
    ApiSubmission,
}

impl Role {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ApiSubmission => "api_submission",
        }
    }
}

/// How the networking API answered a publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishResult {
    /// `publish` returned `Ok`.
    Accepted,
    /// `publish` refused a message it already holds.
    Duplicate,
    /// `publish` failed, with its `reason` in the publication vocabulary
    /// (`no_peers`, `queue_full`, `encode_error`, `other`).
    Failed(&'static str),
    /// The publication failed before `publish` was invoked, with its reason
    /// (`shutdown`, `other`).
    FailedLocally(&'static str),
}

/// One publication of a complete signed object, from its application handoff
/// to the networking API's result. Built at the handoff ([`Publication::new`]),
/// carried with the object to the swarm, and emitted once by
/// [`Publication::finish`].
#[derive(Debug)]
pub struct Publication {
    id: Reference,
    object: Object,
    /// The full topic, once the publication path has chosen it.
    topic: Option<String>,
    role: Role,
    handoff: Point,
}

impl Publication {
    /// The complete signed object is handed to the publication path, before
    /// the topic is chosen, SSZ encoding, compression and the swarm's
    /// command queue.
    pub fn new(object: Object, role: Role) -> Option<Self> {
        let recorder = recorder()?;
        Some(Self {
            id: recorder.reference(),
            object,
            topic: None,
            role,
            handoff: recorder.point(),
        })
    }

    /// The topic the object goes out on.
    pub fn on_topic(mut self, topic: &str) -> Self {
        self.topic = Some(topic.to_owned());
        self
    }

    /// The publication failed before a topic was chosen.
    pub fn finish_without_topic(self, result: PublishResult) {
        self.finish(None, result, None);
    }

    /// The point right before the networking API is invoked.
    pub fn invoking() -> Option<Point> {
        recorder().map(|recorder| recorder.point())
    }

    /// The networking API answered (`invoked` is `None` when it was never
    /// invoked): emit the publication. `gossip_id` is the ID the API
    /// returned, when it returned one.
    pub fn finish(self, invoked: Option<Point>, result: PublishResult, gossip_id: Option<&[u8]>) {
        let Some(recorder) = recorder() else {
            return;
        };
        let at = recorder.point();
        let (stage, outcome, reason) = match result {
            PublishResult::Accepted => ("network", "accepted", "none"),
            PublishResult::Duplicate => ("network", "duplicate_suppressed", "duplicate"),
            PublishResult::Failed(reason) => ("network", "failed", reason),
            PublishResult::FailedLocally(reason) => ("local", "failed", reason),
        };
        let invoked = match (stage, invoked) {
            ("network", Some(point)) => json!(point),
            ("network", None) => missing("not_exposed"),
            _ => missing("not_reached"),
        };
        let message = match (&self.topic, gossip_id) {
            (Some(topic), Some(id)) => Message {
                topic: topic.clone(),
                gossip_id: id.to_vec(),
            }
            .to_json(),
            // No ID was created, or the API did not expose the one it made.
            _ => missing("not_exposed"),
        };
        let data = json!({
            "publication": self.id,
            "object_kind": self.object.kind().as_str(),
            "object": self.object.to_json(),
            "message": message,
            "role": self.role.as_str(),
            "origin": { "basis": "unknown" },
            "handoff": self.handoff,
            "invoked": invoked,
            "result": { "stage": stage, "outcome": outcome, "at": at, "reason": reason },
            "closed": { "at": at, "cause": "resolved" },
        });
        recorder.emit(PUBLICATION, &at, Mode::Production, data);
    }
}

// ---------------------------------------------------------------------------
// Native stages
// ---------------------------------------------------------------------------

/// A native stage (`spec/cl-stages.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Fork choice and store changes committed and visible.
    Import,
    /// The envelope's data availability decision.
    DataAvailability,
    /// The execution client's `newPayload` result for the envelope.
    Execution,
}

impl Stage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::DataAvailability => "data_availability",
            Self::Execution => "execution",
        }
    }
}

/// A stage's result, with its reason where the vocabulary has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageOutcome {
    /// `import` or `data_availability` succeeded.
    Success,
    /// `newPayload` answered `VALID`.
    Valid,
    /// `newPayload` answered `INVALID`.
    Invalid,
    /// `newPayload` answered `INVALID_BLOCK_HASH`, or `INVALID` with no
    /// `latestValidHash`, which the engine API uses for a block hash mismatch.
    InvalidBlockHash,
    /// `newPayload` answered `SYNCING`.
    Syncing,
    /// `newPayload` answered `ACCEPTED`.
    Accepted,
    /// The object was invalid (`import` or `data_availability` only).
    InvalidObject,
    /// Storage failed.
    StorageError,
    /// The execution client could not be reached or answered badly.
    RpcError,
    /// The operation's own timeout passed.
    Timeout,
    /// Any other operational failure.
    Other,
    Cancelled,
}

impl StageOutcome {
    const fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Success => ("success", "none"),
            Self::Valid => ("valid", "none"),
            Self::Invalid => ("invalid", "invalid_object"),
            Self::InvalidBlockHash => ("invalid", "invalid_block_hash"),
            Self::Syncing => ("syncing", "none"),
            Self::Accepted => ("accepted", "none"),
            Self::InvalidObject => ("error", "invalid_object"),
            Self::StorageError => ("error", "storage_error"),
            Self::RpcError => ("error", "rpc_error"),
            Self::Timeout => ("error", "timeout"),
            Self::Other => ("error", "other"),
            Self::Cancelled => ("cancelled", "cancelled"),
        }
    }
}

/// Who owns the work a stage reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// A gossip delivery, whose first observation and attempt are known.
    Gossip(Origin),
    /// This node's own work (a block or envelope it published), with no
    /// receipt or attempt to name.
    Local,
    /// Work whose owner is not carried (a req/resp delivery, or a gossip one
    /// whose correlation was lost).
    Unknown,
}

/// Emit one native stage result for `object`, read at the result.
pub fn stage(object: &Object, owner: &Owner, stage: Stage, outcome: StageOutcome) {
    let Some(recorder) = recorder() else {
        return;
    };
    // Block DA and EL do not exist in this profile.
    if object.kind() == ObjectKind::BeaconBlock && stage != Stage::Import {
        return;
    }
    // `invalid` is `newPayload`'s, and only `import`/`data_availability`
    // report an invalid object as an error.
    let outcome = match (stage, outcome) {
        (Stage::Execution, StageOutcome::Success) => StageOutcome::Valid,
        (Stage::Execution, StageOutcome::InvalidObject) => StageOutcome::Invalid,
        (Stage::Import | Stage::DataAvailability, StageOutcome::Valid) => StageOutcome::Success,
        (
            Stage::Import | Stage::DataAvailability,
            StageOutcome::Invalid | StageOutcome::InvalidBlockHash,
        ) => StageOutcome::InvalidObject,
        (
            Stage::Import | Stage::DataAvailability,
            StageOutcome::Syncing | StageOutcome::Accepted,
        ) => return,
        (_, outcome) => outcome,
    };
    let (outcome_label, reason) = outcome.labels();
    let observed = recorder.point();
    let (related_receipt, related_attempt, message) = match owner {
        Owner::Gossip(origin) => (
            origin
                .receipt
                .as_ref()
                .map_or_else(|| missing("not_exposed"), |receipt| json!(receipt)),
            json!(origin.attempt),
            origin.message.to_json(),
        ),
        Owner::Local => (
            missing("not_applicable"),
            missing("not_applicable"),
            missing("not_exposed"),
        ),
        Owner::Unknown => (
            missing("not_exposed"),
            missing("not_exposed"),
            missing("not_exposed"),
        ),
    };
    let data = json!({
        "stage_id": recorder.reference(),
        "object_kind": object.kind().as_str(),
        "object": object.to_json(),
        "message": message,
        "related_receipt": related_receipt,
        "related_attempt": related_attempt,
        "stage": stage.as_str(),
        "observed": observed,
        "outcome": outcome_label,
        "reason": reason,
    });
    recorder.emit(STAGE, &observed, Mode::Production, data);
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

/// Set the chain timeline receiver slots are read from. Called once by
/// [`super::start`], or by a test that starts its own recorder.
pub fn configure(genesis_time: u64, slot_duration: Duration) {
    let _ = CLOCK.set(ChainClock {
        genesis_unix_ns: u128::from(genesis_time).saturating_mul(1_000_000_000),
        slot_ns: slot_duration.as_nanos(),
    });
}

fn hook(status: &str, description: &str) -> Value {
    json!({ "status": status, "description": description })
}

/// The `eth.cl.context` payload a beacon node announces: chain identity,
/// revisions, protocol, clock, per-kind coverage and limits. The clock's
/// `source_process_id` is filled in by [`super::Recorder::start`].
pub fn context_data(params: &StartParams<'_>, node_id: &str) -> Value {
    let execution = if params.execution_engine {
        hook("available", hooks::EXECUTION)
    } else {
        hook(
            "not_applicable",
            "No execution client is configured (no --execution-endpoint): no envelope is judged by newPayload, so no execution stage exists.",
        )
    };
    let coverage = |kind: ObjectKind| {
        let (import, payload_available, execution) = match kind {
            ObjectKind::BeaconBlock => (
                hook("available", hooks::BLOCK_IMPORT),
                hook(
                    "not_applicable",
                    "A beacon block has no data availability decision of its own in the split-envelope profile: its data is the envelope's.",
                ),
                hook(
                    "not_applicable",
                    "A beacon block carries no execution payload in the split-envelope profile: newPayload judges the envelope.",
                ),
            ),
            ObjectKind::ExecutionPayloadEnvelope => (
                hook("available", hooks::ENVELOPE_IMPORT),
                hook("available", hooks::PAYLOAD_AVAILABLE),
                execution.clone(),
            ),
        };
        json!({
            "object_kind": kind.as_str(),
            "hooks": {
                "handoff": hook("available", hooks::HANDOFF),
                "network_result": hook("available", hooks::NETWORK_RESULT),
                "receipt": hook("available", hooks::RECEIPT),
                "decode": hook("available", hooks::DECODE),
                "validation": hook("available", hooks::VALIDATION),
                "import": import,
                "payload_available": payload_available,
                "execution_validation": execution,
            },
            "receipt_after_decompression": "no",
            "receipt_after_deduplication": "yes",
            "receipt_after_validation_queue": "no",
            "receive_sources": ["gossip"],
            "publication_roles": ["api_submission"],
        })
    };
    json!({
        "chain": {
            "genesis_validators_root": params.genesis_root,
            "genesis_time_unix_seconds": params.genesis_time,
            "slot_duration_ns": params.slot_duration.as_nanos().to_string(),
        },
        "client_revision": if params.client_commit.is_empty() { "unavailable" } else { params.client_commit },
        "instrumentation_revision": "ethlambda-eth.telemetry/0.5; registry 0.10.0; cl family: gossip receipt, processing and native stages for blocks and envelopes, Beacon API publication",
        "protocol": "gossipsub",
        "protocol_variant": "control",
        "gossip_id_rule": "consensus-specs altair message-id: sha256(MESSAGE_DOMAIN_VALID_SNAPPY || uint64_le(len(topic)) || topic || snappy_decompressed_data)[:20], invalid-snappy domain on a failed decompression",
        "deployment_ref": format!("deployment:{node_id}"),
        "clock": {
            "source_process_id": "set-at-start",
            "wall_resolution_ns": "1",
            "monotonic_resolution_ns": "1",
            "monotonic_origin": "process-start",
        },
        "coverage": [
            coverage(ObjectKind::BeaconBlock),
            coverage(ObjectKind::ExecutionPayloadEnvelope),
        ],
        "limits": {
            "dedup_slots": DEDUP_SLOTS,
            "max_tracked_receipts": MAX_TRACKED,
            "summary_timeout_slots": SUMMARY_TIMEOUT_SLOTS,
        },
    })
}

/// The context's hook descriptions: the code each boundary is read at, and
/// what its interval includes.
mod hooks {
    pub(super) const HANDOFF: &str = "ethlambda_p2p::gossipsub::{publish_beacon_block, publish_execution_payload_envelope} entry: the complete signed block or envelope a Beacon API publish (POST /eth/v2/beacon/blocks, POST /eth/v1/beacon/execution_payload_envelopes) handed to the p2p actor, read after that actor's mailbox wait and before the topic is chosen, SSZ encoding, snappy compression and the swarm adapter's command channel.";
    pub(super) const NETWORK_RESULT: &str = "ethlambda_p2p::swarm_adapter::execute_command: invoked is read immediately before rust-libp2p gossipsub::Behaviour::publish, the result at its synchronous return. Ok(id) -> accepted (network, none) with the returned message ID; PublishError::Duplicate -> duplicate_suppressed/duplicate; NoPeersSubscribedToTopic -> failed/no_peers; AllQueuesFull -> failed/queue_full; MessageTooLarge, SigningError, TransformFailed -> failed/encode_error; any other -> failed/other. An error exposes no message ID. Ok is no evidence of transmission or peer receipt. Local failures before the call: no fork digest for the slot (failed/other) and a closed swarm command channel (failed/shutdown).";
    pub(super) const RECEIPT: &str = "ethlambda_p2p::gossipsub::handle_gossip_message, for a beacon_block or execution_payload topic under a gloas or PQ fork digest: the first application delivery of a complete gossip message from the swarm adapter's event stream to the p2p actor, after rust-libp2p gossipsub's message-ID deduplication and before snappy decompression, SSZ decode or any check. Gossip only: req/resp deliveries (blocks and envelopes by range and by root) and Beacon API submissions are not receipts.";
    pub(super) const DECODE: &str = "decode_started immediately before snappy decompression in ethlambda_p2p::gossipsub::handle_gossip_message; decode_finished at the return of the SSZ decode (gossipsub::triage_block, gossipsub::triage_envelope, beacon::pq::triage for a PQ envelope), success or failure. Covers decompression, topic routing and SSZ decode; a failed decompression is a failed decode.";
    pub(super) const VALIDATION: &str = "From the first gossip rule (the cheap checks, run inline on the p2p actor right after decode) through the stateful rules, run on a tokio blocking thread behind a validation permit taken without waiting (none free: dropped/queue_full), to the verdict reported to gossipsub in ethlambda_p2p::beacon::verdict::report, after the result's trip back through the actor's mailbox and the seen-cache settle. The interval includes those waits, the blocking-pool dispatch and store reads. No queue precedes validation, so submitted and admission are not_applicable. deferred (unknown_parent) is the Queue verdict of a block whose parent, or an envelope whose block, is unknown; the object still goes on to the chain actor.";
    pub(super) const BLOCK_IMPORT: &str = "ethlambda_blockchain::BlockChainServer::process_block, right after fork_choice::on_block_speculative returns Ok (fork-choice node, signed block, post-state and payload link stored, checkpoints updated), before the block's attestations are applied and any event goes out. error/invalid_object when it returns an error: every such error is a consensus rule (storage failures panic). Reported only for a block whose post-state was not already stored. Covers gossip, req/resp and this node's own blocks; related refs are carried from the gossip attempt, not_exposed for req/resp, not_applicable for own blocks.";
    pub(super) const ENVELOPE_IMPORT: &str = "ethlambda_blockchain::beacon_envelope apply_or_hold_envelope, right after fork_choice::accept_execution_payload_envelope and the store writes (payload status, envelope-seen time, execution block hash), before envelope_imported goes out. error/invalid_object when the envelope does not match its block's bid, fails its signature, fails the consensus checks, or does not match its block when the newPayload request is built. An envelope the execution client finds invalid has no import result: its execution stage reports it. Gated: runs once the block has a post-state, after data availability and the execution client's answer.";
    pub(super) const PAYLOAD_AVAILABLE: &str = "ethlambda_blockchain::beacon_envelope apply_or_hold_envelope: the point where missing_columns_for_envelope finds every sampled custody column stored (each verified in p2p before it is stored), whether the columns came before the envelope or after it (an envelope held in awaiting_columns), and at once when the bid has no blob commitments. Gated behind the block's post-state and the envelope's bid match. success only: a missing or bad column is nonterminal. Reported once per envelope.";
    pub(super) const EXECUTION: &str = "ethlambda_blockchain::beacon_envelope apply_or_hold_envelope: the raw engine_newPayloadV5 answer of beacon_engine::ask_envelope_status, before beacon_engine::verdict collapses it. VALID, SYNCING, ACCEPTED as such; INVALID with a latestValidHash as invalid/invalid_object; INVALID_BLOCK_HASH, and INVALID with a null latestValidHash, as invalid/invalid_block_hash; no answer after the client's three attempts as error/timeout or error/rpc_error. One result per request: the once-a-slot redrive of an unanswered envelope is a new request. The attempts inside one request are not reported.";
}
