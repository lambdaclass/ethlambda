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
//! All the state is bounded and held under one `Mutex` no hook waits for: a
//! hook that finds it taken counts what it could not record as lost
//! ([`LossReason::Contention`]) and goes on. Nothing here waits on the
//! exporter.

use std::{
    collections::{HashMap, VecDeque},
    fmt::Write as _,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, TryLockError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::{Value, json};

use super::{CL_ENABLED, GLOBAL, LossReason, Mode, Point, Recorder, Reference, StartParams};

/// First-observation window, in receiver slots (`limits.dedup_slots`).
pub const DEDUP_SLOTS: u64 = 64;
/// Retained first-observation keys, recovery markers included; and, as one
/// shared budget of the same size, pending summaries (processing attempts
/// and publications) together with stage correlations
/// (`limits.max_tracked_receipts`).
pub const MAX_TRACKED: usize = 4_096;
/// Slots after which an unresolved summary or publication closes as expired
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

/// `slots` receiver slots in nanoseconds, once the chain clock is set: the
/// families' shared observation window.
pub(crate) fn window_ns(slots: u64) -> Option<u64> {
    let clock = chain_clock()?;
    u64::try_from(clock.slot_ns.saturating_mul(u128::from(slots))).ok()
}

/// The highest receiver slot read so far.
static LAST_SLOT: AtomicU64 = AtomicU64::new(0);

/// The receiver's current slot for observation windows: read from its own
/// wall clock, independent of any object's claims, and held nondecreasing
/// (`spec/cl.md`, "Observation windows"), so a wall clock stepped back cannot
/// reopen a window. The record's own points keep the real readings.
fn receiver_slot(clock: ChainClock, at: &Point) -> u64 {
    let unix_ns: u128 = at.unix_ns.parse().unwrap_or_default();
    let raw = unix_ns
        .saturating_sub(clock.genesis_unix_ns)
        .checked_div(clock.slot_ns)
        .map_or(0, |slot| u64::try_from(slot).unwrap_or(u64::MAX));
    LAST_SLOT.fetch_max(raw, Ordering::Relaxed).max(raw)
}

/// The loss horizon (`observation_loss_until`): until this receiver slot, a
/// key with no retained evidence may already have been observed, so its next
/// copy is withheld rather than reported as a first observation. Raised by a
/// key evicted for capacity and by a receipt the state lock refused, which
/// is why it lives outside the lock.
static LOSS_UNTIL: AtomicU64 = AtomicU64::new(0);

/// The monotonic time of the latest attempt update the state lock refused.
/// Every attempt open at that moment may be missing that update, so each one
/// closing at or after it is counted lost instead of emitted. Zero: none.
static UPDATE_LOST_AT: AtomicU64 = AtomicU64::new(0);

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

/// The recorder's current point, while the family is on: what a caller
/// stamps a boundary with before handing it to a later hook.
pub fn now() -> Option<Point> {
    recorder().map(|recorder| recorder.point())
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
    /// The SSZ decode (or the decompression before it) failed.
    decode_failed: bool,
    /// The first substantive gossip check.
    validation_started: Option<Point>,
}

#[derive(Default)]
struct State {
    observations: HashMap<ObservationKey, Entry>,
    /// Keys in insertion order, which is receiver-slot order, for retirement.
    /// May hold superseded entries; compacted past twice the key budget.
    retirement: VecDeque<(u64, ObservationKey)>,
    pending: HashMap<Vec<u8>, Pending>,
    /// Pending IDs in horizon order, for expiry. May hold entries of
    /// attempts already resolved; compacted past twice the budget.
    expiry: VecDeque<(u64, Vec<u8>)>,
    /// Stage correlations: the origin of each attempt whose object went on to
    /// the chain actor, by [`Correlation::Gossip`] token, with the receiver
    /// slot it was registered at. Shares [`MAX_TRACKED`] with `pending`.
    correlations: HashMap<u64, (u64, Origin)>,
    /// Tokens in registration order, for retirement.
    correlation_order: VecDeque<u64>,
    next_token: u64,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();

/// Publications open now: each holds one entry of the shared budget from
/// [`Publication::new`] until it is dropped, whatever closed it.
static OPEN_PUBLICATIONS: AtomicUsize = AtomicUsize::new(0);

/// The state, unless another hook holds it: no hook waits for it.
fn try_state() -> Option<MutexGuard<'static, State>> {
    match STATE.get_or_init(Default::default).try_lock() {
        Ok(state) => Some(state),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// The state, waiting for it: for shutdown only, off every hot path.
fn state() -> MutexGuard<'static, State> {
    STATE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// An attempt update the state lock refused at `at`.
fn update_lost(at: &Point) {
    UPDATE_LOST_AT.fetch_max(mono(at).max(1), Ordering::Relaxed);
}

impl State {
    /// Retire keys, and stage correlations, whose window ended by `slot`.
    /// Run at every receipt, so the shared budget frees itself as the
    /// receiver's slots pass, whatever else happens.
    fn retire(&mut self, slot: u64) {
        self.retire_correlations(slot);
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
    }

    fn push_retirement(&mut self, expires_at_slot: u64, key: ObservationKey) {
        self.retirement.push_back((expires_at_slot, key));
        if self.retirement.len() > 2 * MAX_TRACKED {
            let observations = &self.observations;
            self.retirement.retain(|(expires, key)| {
                observations
                    .get(key)
                    .is_some_and(|entry| entry.expires_at_slot() == *expires)
            });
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
        // The retirement queue already holds this key at this expiry.
        let queued_expiry = prior.map(Entry::expires_at_slot);
        let expires_at_slot = slot.saturating_add(DEDUP_SLOTS);
        if prior.is_none() && self.observations.len() >= MAX_TRACKED {
            LOSS_UNTIL.fetch_max(expires_at_slot, Ordering::Relaxed);
            return Observed::TrackingLost;
        }
        let incomplete = slot < LOSS_UNTIL.load(Ordering::Relaxed);
        if incomplete || suppressed {
            // An uncertain copy could start a later window for this key alone.
            self.observations
                .insert(key.clone(), Entry::Suppressed { expires_at_slot });
            if queued_expiry != Some(expires_at_slot) {
                self.push_retirement(expires_at_slot, key);
            }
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
        if queued_expiry != Some(expires_at_slot) {
            self.push_retirement(expires_at_slot, key);
        }
        Observed::New(receipt)
    }

    /// Open a processing attempt, unless the shared budget is spent: a new
    /// attempt never evicts a correlation an object already carries.
    fn open(&mut self, gossip_id: &[u8], pending: Pending) -> bool {
        if self.pending.contains_key(gossip_id) {
            return true;
        }
        if self.budget_spent() {
            return false;
        }
        self.expiry
            .push_back((pending.horizon_start, gossip_id.to_vec()));
        self.pending.insert(gossip_id.to_vec(), pending);
        if self.expiry.len() > 2 * MAX_TRACKED {
            let pending = &self.pending;
            self.expiry.retain(|(start, id)| {
                pending
                    .get(id)
                    .is_some_and(|pending| pending.horizon_start == *start)
            });
        }
        true
    }

    /// Whether the shared budget (attempts, correlations and publications)
    /// has no entry left.
    fn budget_spent(&self) -> bool {
        self.pending.len() + self.correlations.len() + OPEN_PUBLICATIONS.load(Ordering::Relaxed)
            >= MAX_TRACKED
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

    /// Register `origin`'s stage correlation. Never over budget: it replaces
    /// the pending attempt its caller just removed.
    fn correlate(&mut self, slot: u64, origin: Origin) -> u64 {
        self.retire_correlations(slot);
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1);
        self.correlations.insert(token, (slot, origin));
        self.correlation_order.push_back(token);
        token
    }

    /// Forget correlations registered [`DEDUP_SLOTS`] slots or more before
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

/// Close, as expired, the summaries whose two-slot horizon has passed at
/// `now`: run at every hook that does not already hold the state, each one
/// an observation opportunity. Skipped, not waited for, when the state is
/// taken: the next opportunity closes them.
fn expire(recorder: &Recorder, clock: ChainClock, now: &Point) {
    let Some(mut state) = try_state() else {
        return;
    };
    let expired = state.take_expired(mono(now), horizon_ns(clock));
    drop(state);
    close_expired(recorder, expired, now);
}

/// Record a gossip delivery of a block or envelope, before decompression,
/// decode or the validation queue: emit its first observation's receipt, and
/// open its processing attempt.
pub fn received(kind: ObjectKind, topic: &str, gossip_id: &[u8]) {
    let (Some(recorder), Some(clock)) = (recorder(), chain_clock()) else {
        return;
    };
    let point = recorder.point();
    let slot = receiver_slot(clock, &point);
    let Some(mut state) = try_state() else {
        // Neither the key nor the attempt could be looked at: this copy may
        // be the key's first observation, so later copies in its window are
        // withheld, and its attempt is lost.
        LOSS_UNTIL.fetch_max(slot.saturating_add(DEDUP_SLOTS), Ordering::Relaxed);
        recorder.record_observation_losses(RECEIVED, LossReason::Contention, 1);
        recorder.record_observation_losses(PROCESSED, LossReason::Contention, 1);
        return;
    };
    state.retire(slot);
    let expired = state.take_expired(mono(&point), horizon_ns(clock));
    let message = Message {
        topic: topic.to_owned(),
        gossip_id: gossip_id.to_vec(),
    };
    let key = (kind, message.topic.clone(), message.gossip_id.clone());
    let observed = state.observe(key, slot, || recorder.reference());
    let receipt = match &observed {
        Observed::New(receipt) | Observed::Bound(receipt) => Some(receipt.clone()),
        Observed::Withheld | Observed::TrackingLost => None,
    };
    let opened = state.open(
        gossip_id,
        Pending {
            kind,
            attempt: recorder.reference(),
            receipt,
            message: message.clone(),
            horizon_start: mono(&point),
            object: None,
            decode_started: None,
            decode_finished: None,
            decode_failed: false,
            validation_started: None,
        },
    );
    drop(state);
    close_expired(recorder, expired, &point);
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
        Observed::TrackingLost => {
            recorder.record_observation_losses(RECEIVED, LossReason::Capacity, 1);
        }
        Observed::Withheld => {
            recorder.record_observation_losses(RECEIVED, LossReason::Withheld, 1);
        }
        Observed::Bound(_) => {}
    }
    if !opened {
        recorder.record_observation_losses(PROCESSED, LossReason::Capacity, 1);
    }
}

/// Update `gossip_id`'s open attempt at the current point, closing whatever
/// expired meanwhile. An update the state lock refuses is counted lost.
fn with_pending(gossip_id: &[u8], at: Option<Point>, update: impl FnOnce(&mut Pending, Point)) {
    let (Some(recorder), Some(clock)) = (recorder(), chain_clock()) else {
        return;
    };
    let now = recorder.point();
    let Some(mut state) = try_state() else {
        update_lost(&now);
        return;
    };
    if let Some(pending) = state.pending.get_mut(gossip_id) {
        update(pending, at.unwrap_or_else(|| now.clone()));
    }
    let expired = state.take_expired(mono(&now), horizon_ns(clock));
    drop(state);
    close_expired(recorder, expired, &now);
}

/// Decode (snappy decompression, then SSZ) starts.
pub fn decode_started(gossip_id: &[u8]) {
    with_pending(gossip_id, None, |pending, point| {
        pending.decode_started.get_or_insert(point);
    });
}

/// Decode returned, at `at` (now when `None`): the decoded object's
/// identity, or `None` on a failure, which closes the attempt as a decode
/// error whatever verdict follows.
pub fn decoded(gossip_id: &[u8], at: Option<Point>, object: Option<Object>) {
    with_pending(gossip_id, at, |pending, point| {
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
    with_pending(gossip_id, None, |pending, point| {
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

/// The attempt's disposition is fixed: emit its summary. `forwarded` says
/// whether the object goes on to the chain actor; only then is a stage
/// correlation registered, and its token returned for the object to carry,
/// so its native stages name this attempt. `None` when nothing is forwarded,
/// or when the attempt's summary was not open (counted as a lost
/// correlation).
pub fn concluded(
    gossip_id: &[u8],
    disposition: Disposition,
    forwarded: bool,
) -> Option<Correlation> {
    let (recorder, clock) = (recorder()?, chain_clock()?);
    let now = recorder.point();
    let slot = receiver_slot(clock, &now);
    let Some(mut state) = try_state() else {
        // The attempt stays open and closes counted lost.
        update_lost(&now);
        if forwarded {
            recorder.record_observation_losses(STAGE, LossReason::Contention, 1);
        }
        return None;
    };
    let pending = state.pending.remove(gossip_id);
    let complete = pending
        .as_ref()
        .is_some_and(|pending| !was_disturbed(pending));
    let token = match &pending {
        Some(pending) if forwarded && complete => Some(state.correlate(
            slot,
            Origin {
                receipt: pending.receipt.clone(),
                attempt: pending.attempt.clone(),
                message: pending.message.clone(),
            },
        )),
        _ => None,
    };
    let expired = state.take_expired(mono(&now), horizon_ns(clock));
    drop(state);
    close_expired(recorder, expired, &now);
    if forwarded && token.is_none() {
        // The stages of this object cannot name its attempt: it expired
        // before its verdict, was never tracked, or lost an update.
        let reason = if pending.is_some() {
            LossReason::Contention
        } else {
            LossReason::Other
        };
        recorder.record_observation_losses(STAGE, reason, 1);
    }
    if let Some(pending) = pending {
        // A failed decode is the attempt's outcome whatever the gossip
        // verdict says, which peer scoring keeps.
        let disposition = if pending.decode_failed {
            Disposition::DecodeError
        } else {
            disposition
        };
        close(recorder, pending, Close::Resolved(disposition), &now);
    }
    token.map(Correlation::Gossip)
}

/// Who owns the work an object carrying `correlation` reaches a stage with.
pub fn owner(correlation: Option<Correlation>) -> Owner {
    match correlation {
        Some(Correlation::Local) => Owner::Local,
        Some(Correlation::Gossip(token)) => {
            let Some(recorder) = recorder() else {
                return Owner::Unknown;
            };
            let Some(state) = try_state() else {
                recorder.record_observation_losses(STAGE, LossReason::Contention, 1);
                return Owner::Unknown;
            };
            let origin = state
                .correlations
                .get(&token)
                .map(|(_, origin)| origin.clone());
            drop(state);
            // Correlations leave only by retirement, past the window.
            origin.map_or_else(
                || {
                    recorder.record_observation_losses(STAGE, LossReason::Expired, 1);
                    Owner::Unknown
                },
                Owner::Gossip,
            )
        }
        None => Owner::Unknown,
    }
}

/// Close every open summary: as expired when its horizon has passed, which
/// takes precedence, and as interrupted otherwise. Called at shutdown, before
/// the recorder stops taking records.
pub fn interrupt_pending() {
    let (Some(recorder), Some(clock)) = (recorder(), chain_clock()) else {
        return;
    };
    let now = recorder.point();
    let (expired, interrupted) = {
        let mut state = state();
        let expired = state.take_expired(mono(&now), horizon_ns(clock));
        state.expiry.clear();
        let interrupted: Vec<Pending> = state.pending.drain().map(|(_, pending)| pending).collect();
        (expired, interrupted)
    };
    close_expired(recorder, expired, &now);
    for pending in interrupted {
        close(recorder, pending, Close::Interrupted, &now);
    }
}

enum Close {
    Resolved(Disposition),
    Expired,
    Interrupted,
}

/// Whether an update to `pending` may have been lost to contention while it
/// was open.
fn was_disturbed(pending: &Pending) -> bool {
    let lost_at = UPDATE_LOST_AT.load(Ordering::Relaxed);
    lost_at != 0 && lost_at >= pending.horizon_start
}

fn close_expired(recorder: &Recorder, expired: Vec<Pending>, at: &Point) {
    for pending in expired {
        close(recorder, pending, Close::Expired, at);
    }
}

/// Emit `pending`'s summary, or count it lost when an update to it may be
/// missing: a summary built from part of its observations would misreport it.
fn close(recorder: &Recorder, pending: Pending, close: Close, at: &Point) {
    if was_disturbed(&pending) {
        recorder.record_observation_losses(PROCESSED, LossReason::Contention, 1);
        return;
    }
    // A failed decode is a definitive result already in hand: an attempt
    // the horizon or shutdown reaches before its verdict closes on it.
    let close = match close {
        Close::Expired | Close::Interrupted if pending.decode_failed => {
            Close::Resolved(Disposition::DecodeError)
        }
        close => close,
    };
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
/// carried with the object through the p2p actor's mailbox and the swarm's
/// command queue, and emitted once: by [`Publication::finish`] with the
/// result, or, for one dropped before any result (a message or command
/// discarded at shutdown), by its `Drop`, as interrupted or expired.
///
/// It exists only while the family is on; once it exists, it is recorded
/// even after the family stops taking new work, so a publication cut off by
/// shutdown is counted rather than lost silently.
#[derive(Debug)]
pub struct Publication {
    id: Reference,
    object: Object,
    /// The full topic, once the publication path has chosen it.
    topic: Option<String>,
    role: Role,
    handoff: Point,
    /// The record is emitted.
    closed: bool,
}

/// The recorder a [`Publication`] reports to: the global one, whether or not
/// the family still takes new work.
fn publication_recorder() -> Option<&'static Arc<Recorder>> {
    GLOBAL.get()
}

impl Publication {
    /// The complete signed object is handed to the publication path: the
    /// Beacon API hands it to the p2p actor, before that actor's mailbox, the
    /// topic choice, SSZ encoding, compression and the swarm's command queue.
    /// `None` when the family is off, or when the publication cannot take an
    /// entry of the shared budget (counted lost: the budget is spent, or the
    /// state was held by another hook).
    pub fn new(object: Object, role: Role) -> Option<Self> {
        let (recorder, clock) = (recorder()?, chain_clock()?);
        let handoff = recorder.point();
        let Some(mut state) = try_state() else {
            recorder.record_observation_losses(PUBLICATION, LossReason::Contention, 1);
            return None;
        };
        state.retire_correlations(receiver_slot(clock, &handoff));
        let expired = state.take_expired(mono(&handoff), horizon_ns(clock));
        let admitted = !state.budget_spent();
        if admitted {
            OPEN_PUBLICATIONS.fetch_add(1, Ordering::Relaxed);
        }
        drop(state);
        close_expired(recorder, expired, &handoff);
        if !admitted {
            recorder.record_observation_losses(PUBLICATION, LossReason::Capacity, 1);
            return None;
        }
        Some(Self {
            id: recorder.reference(),
            object,
            topic: None,
            role,
            handoff,
            closed: false,
        })
    }

    /// The topic the object goes out on.
    pub fn on_topic(mut self: Box<Self>, topic: &str) -> Box<Self> {
        self.topic = Some(topic.to_owned());
        self
    }

    /// An observation opportunity before `publish` is invoked (the p2p actor
    /// taking the object from its mailbox, the swarm adapter taking the
    /// command): a publication whose two-slot horizon has passed is closed
    /// here as expired, and the object goes on without it.
    pub fn at_opportunity(mut self: Box<Self>) -> Option<Box<Self>> {
        let recorder = publication_recorder()?;
        let now = recorder.point();
        if !self.past_horizon(&now) {
            return Some(self);
        }
        self.close_unresolved(recorder, &now, "expired");
        None
    }

    fn past_horizon(&self, now: &Point) -> bool {
        chain_clock()
            .is_some_and(|clock| mono(now).saturating_sub(mono(&self.handoff)) >= horizon_ns(clock))
    }

    /// The publication failed before a topic was chosen.
    pub fn finish_without_topic(self: Box<Self>, result: PublishResult) {
        self.finish(None, None, result, None);
    }

    /// The point right before the networking API is invoked, or right after
    /// it returned.
    pub fn invoking() -> Option<Point> {
        publication_recorder().map(|recorder| recorder.point())
    }

    /// The networking API answered: emit the publication. `invoked` is `None`
    /// when the API was never invoked; `returned` is the point of its answer
    /// (read now when `None`); `gossip_id` is the ID the API returned, when it
    /// returned one.
    pub fn finish(
        mut self: Box<Self>,
        invoked: Option<Point>,
        returned: Option<Point>,
        result: PublishResult,
        gossip_id: Option<&[u8]>,
    ) {
        let Some(recorder) = publication_recorder() else {
            return;
        };
        self.closed = true;
        let at = returned.unwrap_or_else(|| recorder.point());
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
        let data = self.record(
            message,
            invoked,
            json!({ "stage": stage, "outcome": outcome, "at": at, "reason": reason }),
            &at,
            "resolved",
        );
        recorder.emit(PUBLICATION, &at, Mode::Production, data);
    }

    /// Close without a result, `invoke` never reached: `cause` is `expired`
    /// or `interrupted`.
    fn close_unresolved(&mut self, recorder: &Recorder, now: &Point, cause: &str) {
        self.closed = true;
        let data = self.record(
            missing("not_exposed"),
            missing("not_reached"),
            json!({ "outcome": "unknown" }),
            now,
            cause,
        );
        recorder.emit(PUBLICATION, now, Mode::Production, data);
    }

    fn record(
        &self,
        message: Value,
        invoked: Value,
        result: Value,
        at: &Point,
        cause: &str,
    ) -> Value {
        json!({
            "publication": self.id,
            "object_kind": self.object.kind().as_str(),
            "object": self.object.to_json(),
            "message": message,
            "role": self.role.as_str(),
            "origin": { "basis": "unknown" },
            "handoff": self.handoff,
            "invoked": invoked,
            "result": result,
            "closed": { "at": at, "cause": cause },
        })
    }
}

impl Drop for Publication {
    /// Releases the publication's budget entry, and closes one dropped with
    /// no result: the message or command carrying it was discarded before
    /// `publish` (the actor or the swarm loop stopped).
    fn drop(&mut self) {
        OPEN_PUBLICATIONS.fetch_sub(1, Ordering::Relaxed);
        if self.closed {
            return;
        }
        let Some(recorder) = publication_recorder() else {
            return;
        };
        let now = recorder.point();
        let cause = if self.past_horizon(&now) {
            "expired"
        } else {
            "interrupted"
        };
        self.close_unresolved(recorder, &now, cause);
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
    /// `newPayload` answered `INVALID_BLOCK_HASH`.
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
    if let Some(clock) = chain_clock() {
        expire(recorder, clock, &observed);
    }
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
            "receipt_after_decompression": "yes",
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
    pub(super) const HANDOFF: &str = "ethlambda_rpc::beacon::{proposal::block_publication, gloas_proposal::envelope_publication}: the complete signed block or envelope a Beacon API publish (POST /eth/v2/beacon/blocks, POST /eth/v1/beacon/execution_payload_envelopes) hands to the p2p actor, read after the API's own checks and before the p2p actor's mailbox, the topic choice, SSZ encoding, snappy compression and the swarm adapter's command channel. The publication travels with the message; one discarded before publish is invoked (the actor or the swarm loop stopped) closes then as interrupted, or as expired past two slots, with result unknown and invoked not_reached, and one still waiting two slots after its handoff closes as expired when the p2p actor or the swarm adapter next takes it.";
    pub(super) const NETWORK_RESULT: &str = "ethlambda_p2p::swarm_adapter::execute_command: invoked is read immediately before rust-libp2p gossipsub::Behaviour::publish, the result at its synchronous return. Ok(id) -> accepted (network, none) with the returned message ID; PublishError::Duplicate -> duplicate_suppressed/duplicate; NoPeersSubscribedToTopic -> failed/no_peers; AllQueuesFull -> failed/queue_full; MessageTooLarge, SigningError, TransformFailed -> failed/encode_error; any other -> failed/other. An error exposes no message ID. Ok is no evidence of transmission or peer receipt. Local failures before the call: no fork digest for the slot (failed/other) and a closed swarm command channel (failed/shutdown). The pq family's publication of the same call reads the same two points.";
    pub(super) const RECEIPT: &str = "ethlambda_p2p::gossipsub::handle_gossip_message, for a beacon_block or execution_payload topic under a gloas or PQ fork digest: the first application delivery of a complete gossip message from the swarm adapter's event stream to the p2p actor. Before it, rust-libp2p gossipsub computes the message ID with ethlambda_p2p::compute_message_id, which snappy-decompresses the payload, and drops a duplicate ID; the handler then decompresses it again for decode, after the receipt, before SSZ decode or any check. Gossip only: req/resp deliveries (blocks and envelopes by range and by root) and Beacon API submissions are not receipts. The hook never waits for the family's state: a delivery it cannot record is counted in pq_measurement_observation_losses_total and withholds first observations for its window.";
    pub(super) const DECODE: &str = "decode_started immediately before the handler's snappy decompression in ethlambda_p2p::gossipsub::handle_gossip_message (the second one: see the receipt hook); decode_finished at the return of the SSZ decode (gossipsub::triage_block, before the block root the gossip rules use; gossipsub::triage_envelope; beacon::pq::triage for a PQ envelope), success or failure. Covers decompression, topic routing and SSZ decode. A failed decompression or SSZ decode closes the attempt as decode_error, also where gossip ignores rather than rejects it for scoring (a block or PQ envelope at a fork this build does not follow).";
    pub(super) const VALIDATION: &str = "From the first gossip rule (the cheap checks, run inline on the p2p actor right after decode) through the stateful rules, run on a tokio blocking thread behind a validation permit taken without waiting (none free: dropped/queue_full), to the verdict reported to gossipsub in ethlambda_p2p::beacon::verdict::report, after the result's trip back through the actor's mailbox and the seen-cache settle. The interval includes those waits, the blocking-pool dispatch and store reads. No queue precedes validation, so submitted and admission are not_applicable. deferred (unknown_parent) is the Queue verdict of a block whose parent, or an envelope whose block, is unknown; the object still goes on to the chain actor. A block whose checks found no permit (dropped/queue_full) also goes on to the chain actor, whose import judges it; an envelope does not. Only an object that goes on carries a token naming its attempt to its native stages.";
    pub(super) const BLOCK_IMPORT: &str = "ethlambda_blockchain::BlockChainServer::process_block, right after fork_choice::on_block_speculative returns Ok (fork-choice node, signed block, post-state and payload link stored, checkpoints updated), before the block's attestations are applied and any event goes out. When it returns an error: error/invalid_object, a consensus rule the block broke (storage failures panic), unless the block's in-memory timeliness record is set, which on_block_speculative writes right before its last fallible step, the unrealized-checkpoint computation, after the store took the block: then error/other, this node's failure. Reported only for a block whose post-state was not already stored. Covers gossip, req/resp and this node's own blocks; related refs are carried from the gossip attempt, not_exposed for req/resp, not_applicable for own blocks.";
    pub(super) const ENVELOPE_IMPORT: &str = "ethlambda_blockchain::beacon_envelope apply_or_hold_envelope, right after fork_choice::accept_execution_payload_envelope and the store writes (payload status, envelope-seen time, execution block hash), before envelope_imported goes out. error/invalid_object when the envelope does not match its block's bid, fails its signature, fails the consensus checks, or does not match its block when the newPayload request is built; the object keeps the slot its own payload names. An envelope the execution client finds invalid has no import result: its execution stage reports it. Gated: runs once the block has a post-state, after data availability and the execution client's answer.";
    pub(super) const PAYLOAD_AVAILABLE: &str = "ethlambda_blockchain::beacon_envelope apply_or_hold_envelope: the point where missing_columns_for_envelope finds every sampled custody column stored (each verified in p2p before it is stored), whether the columns came before the envelope or after it (an envelope held in awaiting_columns), and at once when the bid has no blob commitments. Gated behind the block's post-state and the envelope's bid match. success only: a missing or bad column is nonterminal. Reported once per envelope.";
    pub(super) const EXECUTION: &str = "ethlambda_blockchain::beacon_envelope apply_or_hold_envelope: the raw engine_newPayloadV5 answer of beacon_engine::ask_envelope_status, before beacon_engine::verdict collapses it. VALID, SYNCING, ACCEPTED as such; INVALID (with or without a latestValidHash) as invalid/invalid_object; INVALID_BLOCK_HASH as invalid/invalid_block_hash; no answer after the client's three attempts as error/timeout or error/rpc_error. One result per request: the once-a-slot redrive of an unanswered envelope is a new request. The attempts inside one request are not reported.";
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(unix_ns: u128, mono_ns: u64) -> Point {
        Point {
            process_id: "p".into(),
            unix_ns: unix_ns.to_string(),
            mono_ns: mono_ns.to_string(),
        }
    }

    fn reference(id: usize) -> Reference {
        Reference {
            process_id: "p".into(),
            id: id.to_string(),
        }
    }

    fn pending(id: usize, horizon_start: u64) -> Pending {
        Pending {
            kind: ObjectKind::BeaconBlock,
            attempt: reference(id),
            receipt: None,
            message: Message {
                topic: "t".into(),
                gossip_id: id.to_le_bytes().to_vec(),
            },
            horizon_start,
            object: None,
            decode_started: None,
            decode_finished: None,
            decode_failed: false,
            validation_started: None,
        }
    }

    #[test]
    fn a_wall_clock_stepped_back_does_not_move_the_receiver_slot_back() {
        let clock = ChainClock {
            genesis_unix_ns: 0,
            slot_ns: 1_000,
        };
        assert_eq!(receiver_slot(clock, &point(100_500, 1)), 100);
        // The wall clock steps back into slot 99: windows keep slot 100.
        assert_eq!(receiver_slot(clock, &point(99_500, 2)), 100);
        assert_eq!(receiver_slot(clock, &point(101_000, 3)), 101);
    }

    #[test]
    fn pending_summaries_and_correlations_share_one_budget() {
        let mut state = State::default();
        for id in 0..MAX_TRACKED / 2 {
            assert!(state.open(&id.to_le_bytes(), pending(id, 0)));
        }
        for id in 0..MAX_TRACKED / 2 {
            let removed = state.pending.remove(&id.to_le_bytes()[..]).unwrap();
            state.correlate(
                0,
                Origin {
                    receipt: None,
                    attempt: removed.attempt,
                    message: removed.message,
                },
            );
        }
        for id in MAX_TRACKED / 2..MAX_TRACKED {
            assert!(state.open(&id.to_le_bytes(), pending(id, 0)));
        }
        // Full: a new attempt is refused, and no correlation is evicted for it.
        assert!(!state.open(&MAX_TRACKED.to_le_bytes(), pending(MAX_TRACKED, 0)));
        assert_eq!(state.correlations.len(), MAX_TRACKED / 2);
        // Resolving an attempt into a correlation keeps the total in budget.
        let id = MAX_TRACKED - 1;
        let removed = state.pending.remove(&id.to_le_bytes()[..]).unwrap();
        state.correlate(
            0,
            Origin {
                receipt: None,
                attempt: removed.attempt,
                message: removed.message,
            },
        );
        assert_eq!(state.pending.len() + state.correlations.len(), MAX_TRACKED);
    }

    #[test]
    fn retired_correlations_free_the_budget_for_new_attempts() {
        let mut state = State::default();
        for id in 0..MAX_TRACKED {
            let attempt = pending(id, 0);
            state.correlate(
                10,
                Origin {
                    receipt: None,
                    attempt: attempt.attempt,
                    message: attempt.message,
                },
            );
        }
        // Every entry is a correlation and no attempt is open, so no
        // conclusion will come to retire them: the receipts must.
        assert!(!state.open(b"new", pending(0, 0)));
        state.retire(10 + DEDUP_SLOTS - 1);
        assert!(!state.open(b"new", pending(0, 0)));
        state.retire(10 + DEDUP_SLOTS);
        assert!(state.correlations.is_empty());
        assert!(state.open(b"new", pending(0, 0)));
    }

    #[test]
    fn resolved_attempts_and_superseded_keys_do_not_grow_the_queues() {
        let mut state = State::default();
        for id in 0..4 * MAX_TRACKED {
            assert!(state.open(&id.to_le_bytes(), pending(id, id as u64)));
            state.pending.remove(&id.to_le_bytes()[..]);
        }
        assert!(state.expiry.len() <= 2 * MAX_TRACKED);
        // One key withheld over and over: one entry, a bounded queue.
        LOSS_UNTIL.fetch_max(u64::MAX, Ordering::Relaxed);
        let key = (ObjectKind::BeaconBlock, "t".to_owned(), vec![1]);
        for slot in 0..4 * MAX_TRACKED as u64 {
            assert!(matches!(
                state.observe(key.clone(), slot, || reference(0)),
                Observed::Withheld
            ));
        }
        assert_eq!(state.observations.len(), 1);
        assert!(state.retirement.len() <= 2 * MAX_TRACKED);
        // Withheld again and again within one slot: one queue entry.
        let other = (ObjectKind::BeaconBlock, "t".to_owned(), vec![2]);
        state.observe(other.clone(), 7, || reference(0));
        let queued = state.retirement.len();
        for _ in 0..4 * MAX_TRACKED {
            state.observe(other.clone(), 7, || reference(0));
        }
        assert_eq!(state.retirement.len(), queued);
    }
}
