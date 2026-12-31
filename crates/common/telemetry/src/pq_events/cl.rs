//! The `cl` profile (`spec/cl.md`, `spec/cl-stages.md`): consensus-object
//! timing for signed beacon blocks and signed execution-payload envelopes.
//!
//! Five events under the `cl` context:
//!
//! - `eth.cl.context`: announced by [`super::Recorder::start`].
//! - `eth.cl.object_received`: a gossip delivery's first observation
//!   ([`received`]), before decompression, decode or validation.
//! - `eth.cl.object_processed`: one processing attempt per delivery, closed
//!   when its gossip verdict is reported ([`concluded`]), when its two-slot
//!   observation horizon ends, or at shutdown. The delivery carries the
//!   attempt's own [`ProcessingToken`], so a hook reaching one late, or for
//!   another copy of the same message, never touches a different attempt.
//! - `eth.cl.object_publication`: this node's publication of a block or
//!   envelope handed in through the Beacon API ([`publication`]).
//! - `eth.cl.object_stage`: the native `import`, `data_availability` and
//!   `execution` results ([`stage`]).
//!
//! All the state is bounded and held under one `Mutex` no hook waits for: a
//! hook that finds it taken counts what it could not record as lost
//! ([`LossReason::Contention`]) and goes on. Nothing here waits on the
//! exporter, and a hook closes at most [`MAX_EXPIRED_PER_HOOK`] summaries
//! other than its own, so a backlog of expired ones is never built into
//! records ahead of the message a hook was called for.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
};

use serde_json::{Value, json};

use super::{
    ContextChain, Event, LossReason, Point, Profile, Recorder, Reference, Stamp,
    budget::Permit,
    global, hex, missing, point_or,
    publication::{Handoff, Publication, Role},
};

/// First-observation window, in receiver slots (`limits.dedup_slots`).
pub const DEDUP_SLOTS: u64 = 64;
/// Retained first-observation keys, recovery markers included; and, as one
/// shared budget of the same size, pending summaries (processing attempts and
/// publications of either CL profile) together with stage correlations
/// (`limits.max_tracked_receipts`).
pub const MAX_TRACKED: usize = 4_096;
/// The most expired summaries one hook closes. The rest close at the next
/// hooks, and at shutdown; a new attempt always finds room, since closing one
/// frees its entry of the budget first.
pub const MAX_EXPIRED_PER_HOOK: usize = 8;

/// Whether the `cl` profile's hooks emit.
#[inline]
pub fn is_enabled() -> bool {
    super::is_enabled(Profile::Cl)
}

fn recorder() -> Option<&'static Arc<Recorder>> {
    global(Profile::Cl)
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

    pub(crate) fn to_json(&self) -> Value {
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

fn root_or_missing(root: Option<&[u8; 32]>) -> Value {
    root.map_or_else(|| missing("not_exposed"), |root| json!(hex(root)))
}

/// The recorder's current reading, while the profile is on: what a caller
/// stamps a boundary with before handing it to a later hook.
pub fn now() -> Option<Stamp> {
    is_enabled().then(Stamp::now)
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

/// Names one processing attempt, for the hooks between its receipt and its
/// verdict. Never reused, unlike a gossip message ID, which a second copy of
/// the message shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessingToken(
    /// `None` for a delivery whose attempt could not be tracked, its loss
    /// already counted.
    Option<u64>,
);

/// What a block or envelope handed to the chain actor carries so that its
/// native stages can name their owner: a cheap, `Copy` token, resolved when a
/// stage is emitted. It travels with the very delivery that produced it,
/// never matched by root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Correlation {
    /// A gossip attempt, by its [`ProcessingToken`]'s number, registered by
    /// [`concluded`].
    Gossip(u64),
    /// This node's own block or envelope, handed in through its Beacon API.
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

/// One open processing attempt.
struct Pending {
    /// Its entry of the shared budget, given back when the attempt expires or
    /// closes, or handed to the stage correlation that replaces it.
    permit: Option<Permit>,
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
    /// Open attempts by token, so in the order their horizons end.
    pending: BTreeMap<u64, Pending>,
    /// Stage correlations: the origin of each attempt whose object went on to
    /// the chain actor, under that attempt's token, in its entry of the
    /// shared budget.
    correlations: BTreeMap<u64, Registered>,
    /// Every correlation as `(expires_at_slot, token)`, so in the order they
    /// retire. Not token order: a token is allocated at receipt and its
    /// correlation registered when the attempt concludes, which attempts do
    /// in any order.
    correlation_expiry: BTreeSet<(u64, u64)>,
    next_token: u64,
}

/// A stage correlation, with the receiver slot it was registered at.
struct Registered {
    slot: u64,
    origin: Origin,
    _permit: Option<Permit>,
}

/// The `cl` profile's bounded tracking state, owned by its recorder.
#[derive(Default)]
pub(crate) struct Tracker {
    state: Mutex<State>,
    /// The loss horizon (`observation_loss_until`): until this receiver slot,
    /// a key with no retained evidence may already have been observed, so its
    /// next copy is withheld rather than reported as a first observation.
    /// Raised by a key refused for capacity and by a receipt the state lock
    /// refused, which is why it lives outside the lock.
    loss_until: AtomicU64,
    /// The monotonic time of the latest attempt update the state lock
    /// refused. Every attempt open at that moment may be missing that update,
    /// so each one closing at or after it is counted lost instead of emitted.
    /// Zero: none.
    update_lost_at: AtomicU64,
}

impl Tracker {
    /// The state, unless another hook holds it: no hook waits for it.
    fn try_state(&self) -> Option<MutexGuard<'_, State>> {
        match self.state.try_lock() {
            Ok(state) => Some(state),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// The state, waiting for it: for shutdown only, off every hot path.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// An attempt update the state lock refused at `at`.
    fn update_lost(&self, at: &Point) {
        self.update_lost_at
            .fetch_max(at.mono().max(1), Ordering::Relaxed);
    }

    /// Whether an update to `pending` may have been lost to contention while
    /// it was open.
    fn was_disturbed(&self, pending: &Pending) -> bool {
        let lost_at = self.update_lost_at.load(Ordering::Relaxed);
        lost_at != 0 && lost_at >= pending.horizon_start
    }
}

impl State {
    /// Retire keys, and stage correlations, whose window ended by `slot`.
    /// Run at every receipt, so the shared budget frees itself as the
    /// receiver's slots go by, whatever else happens.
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
        loss_until: &AtomicU64,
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
            loss_until.fetch_max(expires_at_slot, Ordering::Relaxed);
            return Observed::TrackingLost;
        }
        let incomplete = slot < loss_until.load(Ordering::Relaxed);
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

    /// Open a processing attempt, named by the token returned.
    fn open(&mut self, pending: Pending) -> u64 {
        let token = self.next_token;
        self.next_token = token.wrapping_add(1);
        self.pending.insert(token, pending);
        token
    }

    /// Remove up to `limit` of the pending summaries whose horizon has passed
    /// at `now_mono`, oldest first, giving their entries of the budget back.
    fn take_expired(&mut self, now_mono: u64, horizon_ns: u64, limit: usize) -> Vec<Pending> {
        let mut expired = Vec::new();
        while expired.len() < limit
            && let Some(oldest) = self.pending.first_entry()
            && now_mono.saturating_sub(oldest.get().horizon_start) >= horizon_ns
        {
            let mut pending = oldest.remove();
            pending.permit = None;
            expired.push(pending);
        }
        expired
    }

    /// Register the stage correlation of the attempt `token` named, in the
    /// entry of the budget the attempt held.
    fn correlate(&mut self, token: u64, slot: u64, pending: &mut Pending) {
        self.retire_correlations(slot);
        let registered = Registered {
            slot,
            origin: Origin {
                receipt: pending.receipt.clone(),
                attempt: pending.attempt.clone(),
                message: pending.message.clone(),
            },
            _permit: pending.permit.take(),
        };
        if let Some(previous) = self.correlations.insert(token, registered) {
            let expired_at = previous.slot.saturating_add(DEDUP_SLOTS);
            self.correlation_expiry.remove(&(expired_at, token));
        }
        let expires_at = slot.saturating_add(DEDUP_SLOTS);
        self.correlation_expiry.insert((expires_at, token));
    }

    /// Forget correlations registered [`DEDUP_SLOTS`] slots or more before
    /// `slot`, earliest expiry first, whatever their tokens: an import,
    /// availability or execution result that late has lost its link to the
    /// gossip attempt, and reports its owner unknown. Their entries of the
    /// shared budget go back with them.
    fn retire_correlations(&mut self, slot: u64) {
        while let Some(&(expires_at, token)) = self.correlation_expiry.first()
            && expires_at <= slot
        {
            self.correlation_expiry.pop_first();
            self.correlations.remove(&token);
        }
    }
}

enum Observed {
    New(Reference),
    Bound(Reference),
    Withheld,
    TrackingLost,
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
    /// Held for another dependency (a parent's state or payload not ready
    /// yet).
    Held,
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
            Self::Held => ("deferred", "other"),
            Self::DecodeError => ("decode_error", "decode_error"),
            Self::Error => ("error", "other"),
            Self::Dropped => ("dropped", "queue_full"),
        }
    }
}

enum Close {
    Resolved(Disposition),
    Expired,
    Interrupted,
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

impl Recorder {
    /// Give back the shared budget's entries that expired by `now`: retire
    /// the stage correlations whose window ended, and close, as expired,
    /// summaries whose two-slot horizon has passed, [`MAX_EXPIRED_PER_HOOK`]
    /// at most. Run at every hook that does not already hold the state, each
    /// one an observation opportunity, and by a publication the budget would
    /// refuse ([`Publication::open`]). Skipped, not waited for, when the state
    /// is taken: the next opportunity reclaims them.
    pub(crate) fn cl_expire(&self, now: &Point) {
        let Some(mut state) = self.cl.try_state() else {
            return;
        };
        state.retire_correlations(self.receiver_slot_at(now));
        let expired = state.take_expired(now.mono(), self.horizon_ns(), MAX_EXPIRED_PER_HOOK);
        drop(state);
        self.cl_close_expired(expired, now);
    }

    /// Record a gossip delivery of a block or envelope, before decompression,
    /// decode or validation: emit its first observation's receipt, and open
    /// its processing attempt, which the token returned names from here on.
    pub fn cl_received(&self, kind: ObjectKind, topic: &str, gossip_id: &[u8]) -> ProcessingToken {
        let point = self.point();
        let slot = self.receiver_slot_at(&point);
        let Some(mut state) = self.cl.try_state() else {
            // Neither the key nor the attempt could be looked at: this copy
            // may be the key's first observation, so later copies in its
            // window are withheld, and its attempt is lost.
            self.cl
                .loss_until
                .fetch_max(slot.saturating_add(DEDUP_SLOTS), Ordering::Relaxed);
            self.record_observation_losses(Event::ClObjectReceived, LossReason::Contention, 1);
            self.record_observation_losses(Event::ClObjectProcessed, LossReason::Contention, 1);
            return ProcessingToken(None);
        };
        state.retire(slot);
        let expired = state.take_expired(point.mono(), self.horizon_ns(), MAX_EXPIRED_PER_HOOK);
        let message = Message {
            topic: topic.to_owned(),
            gossip_id: gossip_id.to_vec(),
        };
        let key = (kind, message.topic.clone(), message.gossip_id.clone());
        let observed = state.observe(&self.cl.loss_until, key, slot, || self.reference());
        let receipt = match &observed {
            Observed::New(receipt) | Observed::Bound(receipt) => Some(receipt.clone()),
            Observed::Withheld | Observed::TrackingLost => None,
        };
        // A new attempt never evicts an entry another summary holds.
        let token = self.pending_summaries.reserve().map(|permit| {
            state.open(Pending {
                permit: Some(permit),
                kind,
                attempt: self.reference(),
                receipt,
                message: message.clone(),
                horizon_start: point.mono(),
                object: None,
                decode_started: None,
                decode_finished: None,
                decode_failed: false,
                validation_started: None,
            })
        });
        drop(state);
        self.cl_close_expired(expired, &point);
        match observed {
            Observed::New(receipt) => {
                self.emit(
                    Event::ClObjectReceived,
                    Profile::Cl,
                    &point,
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
                self.record_observation_losses(Event::ClObjectReceived, LossReason::Capacity, 1);
            }
            Observed::Withheld => {
                self.record_observation_losses(Event::ClObjectReceived, LossReason::Withheld, 1);
            }
            Observed::Bound(_) => {}
        }
        if token.is_none() {
            self.record_observation_losses(Event::ClObjectProcessed, LossReason::Capacity, 1);
        }
        ProcessingToken(token)
    }

    /// Update the open attempt `token` names at `at` (now when `None`),
    /// closing some of what expired meanwhile. Nothing is updated once the
    /// attempt has closed. An update the state lock refuses is counted lost.
    fn cl_with_pending(
        &self,
        token: ProcessingToken,
        at: Option<Stamp>,
        update: impl FnOnce(&mut Pending, Point),
    ) {
        let Some(token) = token.0 else {
            return;
        };
        let now = self.point();
        let Some(mut state) = self.cl.try_state() else {
            self.cl.update_lost(&now);
            return;
        };
        if let Some(pending) = state.pending.get_mut(&token) {
            let point = at.map_or_else(|| now.clone(), |stamp| self.point_at(stamp));
            update(pending, point);
        }
        let expired = state.take_expired(now.mono(), self.horizon_ns(), MAX_EXPIRED_PER_HOOK);
        drop(state);
        self.cl_close_expired(expired, &now);
    }

    pub fn cl_decode_started(&self, token: ProcessingToken) {
        self.cl_with_pending(token, None, |pending, point| {
            pending.decode_started.get_or_insert(point);
        });
    }

    pub fn cl_decoded(&self, token: ProcessingToken, at: Option<Stamp>, object: Option<Object>) {
        self.cl_with_pending(token, at, |pending, point| {
            pending.decode_finished = Some(point);
            pending.decode_failed = object.is_none();
            pending.object = object;
        });
    }

    pub fn cl_validation_started(&self, token: ProcessingToken) {
        self.cl_with_pending(token, None, |pending, point| {
            pending.validation_started.get_or_insert(point);
        });
    }

    /// The disposition of the attempt `token` names is fixed: emit its
    /// summary. `forwarded` says whether the object goes on to the chain
    /// actor; only then is a stage correlation registered, and returned for
    /// the object to carry. `None` when nothing is forwarded, or when the
    /// attempt's summary was not open (counted as a lost correlation).
    pub fn cl_concluded(
        &self,
        token: ProcessingToken,
        disposition: Disposition,
        forwarded: bool,
    ) -> Option<Correlation> {
        let correlation_lost = |reason| {
            if forwarded {
                self.record_observation_losses(Event::ClObjectStage, reason, 1);
            }
        };
        let Some(token) = token.0 else {
            correlation_lost(LossReason::Other);
            return None;
        };
        let now = self.point();
        let slot = self.receiver_slot_at(&now);
        let Some(mut state) = self.cl.try_state() else {
            // The attempt stays open and closes counted lost.
            self.cl.update_lost(&now);
            correlation_lost(LossReason::Contention);
            return None;
        };
        let mut pending = state.pending.remove(&token);
        let correlation = match &mut pending {
            // Its verdict came after its horizon had closed it.
            None => Err(LossReason::Expired),
            Some(pending) if self.cl.was_disturbed(pending) => Err(LossReason::Contention),
            Some(pending) => {
                if forwarded {
                    state.correlate(token, slot, pending);
                }
                Ok(forwarded.then_some(Correlation::Gossip(token)))
            }
        };
        let expired = state.take_expired(now.mono(), self.horizon_ns(), MAX_EXPIRED_PER_HOOK);
        drop(state);
        self.cl_close_expired(expired, &now);
        if let Some(pending) = pending {
            // A failed decode is the attempt's outcome whatever the gossip
            // verdict says, which peer scoring keeps.
            let disposition = if pending.decode_failed {
                Disposition::DecodeError
            } else {
                disposition
            };
            self.cl_close(pending, Close::Resolved(disposition), &now);
        }
        correlation.unwrap_or_else(|reason| {
            // The stages of this object cannot name its attempt.
            correlation_lost(reason);
            None
        })
    }

    /// Who owns the work an object carrying `correlation` reaches a stage
    /// with. `count_losses` says whether a lookup that fails is a lost stage
    /// correlation (only a stage's own lookup is).
    fn cl_owner_of(&self, correlation: Option<Correlation>, count_losses: bool) -> Owner {
        match correlation {
            Some(Correlation::Local) => Owner::Local,
            Some(Correlation::Gossip(token)) => {
                let Some(state) = self.cl.try_state() else {
                    if count_losses {
                        self.record_observation_losses(
                            Event::ClObjectStage,
                            LossReason::Contention,
                            1,
                        );
                    }
                    return Owner::Unknown;
                };
                let origin = state
                    .correlations
                    .get(&token)
                    .map(|registered| registered.origin.clone());
                drop(state);
                // Correlations leave only by retirement, past the window.
                origin.map_or_else(
                    || {
                        if count_losses {
                            self.record_observation_losses(
                                Event::ClObjectStage,
                                LossReason::Expired,
                                1,
                            );
                        }
                        Owner::Unknown
                    },
                    Owner::Gossip,
                )
            }
            None => Owner::Unknown,
        }
    }

    /// Emit one native stage result for `object`, read now.
    pub fn cl_stage(
        &self,
        object: &Object,
        correlation: Option<Correlation>,
        stage: Stage,
        outcome: StageOutcome,
    ) {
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
        let observed = self.point();
        let owner = self.cl_owner_of(correlation, true);
        self.cl_expire(&observed);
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
            "stage_id": self.reference(),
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
        self.emit(Event::ClObjectStage, Profile::Cl, &observed, data);
    }

    /// The `object_processed` attempt a block carrying `correlation` was
    /// accepted by, for a record of another profile that links to it.
    pub fn cl_processing_attempt(&self, correlation: Option<Correlation>) -> CausalAttempt {
        if !self.has(Profile::Cl) {
            return CausalAttempt::Unavailable;
        }
        match self.cl_owner_of(correlation, false) {
            Owner::Gossip(origin) => CausalAttempt::Known(origin.attempt),
            Owner::Local => CausalAttempt::Local,
            Owner::Unknown => CausalAttempt::Unavailable,
        }
    }

    /// Close every open summary: as expired when its horizon has passed,
    /// which takes precedence, and as interrupted otherwise.
    pub(crate) fn cl_interrupt_pending(&self) {
        if !self.has(Profile::Cl) {
            return;
        }
        let now = self.point();
        let (expired, interrupted) = {
            let mut state = self.cl.state();
            let expired = state.take_expired(now.mono(), self.horizon_ns(), usize::MAX);
            let interrupted: Vec<Pending> =
                std::mem::take(&mut state.pending).into_values().collect();
            (expired, interrupted)
        };
        self.cl_close_expired(expired, &now);
        for pending in interrupted {
            self.cl_close(pending, Close::Interrupted, &now);
        }
    }

    fn cl_close_expired(&self, expired: Vec<Pending>, at: &Point) {
        for pending in expired {
            self.cl_close(pending, Close::Expired, at);
        }
    }

    /// Emit `pending`'s summary, or count it lost when an update to it may be
    /// missing: a summary built from part of its observations would
    /// misreport it.
    fn cl_close(&self, pending: Pending, close: Close, at: &Point) {
        if self.cl.was_disturbed(&pending) {
            self.record_observation_losses(Event::ClObjectProcessed, LossReason::Contention, 1);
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
        self.emit(Event::ClObjectProcessed, Profile::Cl, at, data);
    }

    /// Open a publication of a block or envelope handed in through the Beacon
    /// API by a caller of unknown provenance, read now.
    pub fn cl_publication(self: &Arc<Self>, object: Object) -> Option<Publication> {
        self.cl_publication_as(object, self.submission_role())
    }

    /// Open a publication of a block or envelope handed in through the Beacon
    /// API in `role`, read now: [`Role::built_for`] when this process built
    /// it.
    pub fn cl_publication_as(self: &Arc<Self>, object: Object, role: Role) -> Option<Publication> {
        let handoff = self.point();
        self.cl_expire(&handoff);
        Publication::open(
            self,
            Profile::Cl,
            object.kind().as_str(),
            object.to_json(),
            None,
            role,
            handoff,
        )
    }
}

/// What a record of another profile can say about the `cl` processing
/// attempt it was caused by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CausalAttempt {
    /// The gossip attempt that accepted the block.
    Known(Reference),
    /// This node's own block: there is no processing attempt.
    Local,
    /// Not carried: the `cl` profile is off, the block came by request, or
    /// the correlation was lost.
    Unavailable,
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
        // A validation known to be running is `pending`; anything else had
        // no observed disposition by the cutoff.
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
// Process-wide hooks (the installed recorder)
// ---------------------------------------------------------------------------

/// [`Recorder::cl_received`] on the installed recorder; `None` while the
/// profile is off.
pub fn received(kind: ObjectKind, topic: &str, gossip_id: &[u8]) -> Option<ProcessingToken> {
    Some(recorder()?.cl_received(kind, topic, gossip_id))
}

/// Decode (snappy decompression, then SSZ) starts.
pub fn decode_started(token: ProcessingToken) {
    if let Some(recorder) = recorder() {
        recorder.cl_decode_started(token);
    }
}

/// Decode returned, at `at` (now when `None`): the decoded object's
/// identity, or `None` on a failure, which closes the attempt as a decode
/// error whatever verdict follows.
pub fn decoded(token: ProcessingToken, at: Option<Stamp>, object: Option<Object>) {
    if let Some(recorder) = recorder() {
        recorder.cl_decoded(token, at, object);
    }
}

/// The first substantive gossip check starts.
pub fn validation_started(token: ProcessingToken) {
    if let Some(recorder) = recorder() {
        recorder.cl_validation_started(token);
    }
}

/// [`Recorder::cl_concluded`] on the installed recorder.
pub fn concluded(
    token: ProcessingToken,
    disposition: Disposition,
    forwarded: bool,
) -> Option<Correlation> {
    recorder()?.cl_concluded(token, disposition, forwarded)
}

/// [`Recorder::cl_stage`] on the installed recorder.
pub fn stage(
    object: &Object,
    correlation: Option<Correlation>,
    stage: Stage,
    outcome: StageOutcome,
) {
    if let Some(recorder) = recorder() {
        recorder.cl_stage(object, correlation, stage, outcome);
    }
}

/// [`Recorder::cl_publication_as`] on the installed recorder, to travel with
/// the object.
pub fn publication(object: Object, role: Role) -> Option<Handoff> {
    recorder()?
        .cl_publication_as(object, role)
        .map(Handoff::new)
}

/// [`Recorder::cl_processing_attempt`] on the installed recorder.
pub fn processing_attempt(correlation: Option<Correlation>) -> CausalAttempt {
    super::installed().map_or(CausalAttempt::Unavailable, |recorder| {
        if is_enabled() {
            recorder.cl_processing_attempt(correlation)
        } else {
            CausalAttempt::Unavailable
        }
    })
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

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

pub(crate) fn hook(status: &str, description: &str) -> Value {
    json!({ "status": status, "description": description })
}

/// The gossip message-ID rule both CL contexts declare: the algorithm
/// (`sha256` over the 4-byte snappy domain, the topic length as a
/// little-endian `uint64`, the topic and the uncompressed SSZ, cut to 20
/// bytes), its version (the altair message-id, which every later fork keeps)
/// and the ID's encoding (lowercase `0x` hex).
///
/// Collectors join gossip IDs across clients only under one rule string
/// (`tools/cl.py` keys published and received objects on it verbatim), so
/// this is Lighthouse's and Teku's string, byte for byte: the same rule
/// written another way would leave ethlambda's messages unmatched with
/// theirs. A failed decompression hashes the raw data under the
/// invalid-snappy domain, which `domain4` covers.
pub(crate) const GOSSIP_ID_RULE: &str = "ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20];lowercase-0x-hex";

/// The `eth.cl.context` payload of the `cl` profile: chain identity,
/// revisions, protocol, clock, per-kind coverage and limits.
pub fn context_data(chain: &ContextChain, execution_engine: bool) -> Value {
    let execution = if execution_engine {
        hook("available", hooks::EXECUTION)
    } else {
        hook(
            "not_applicable",
            "No execution client judges this node's envelopes (no --execution-endpoint and no embedded execution client): no newPayload call, so no execution stage exists.",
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
            "publication_roles": ["api_submission", "originator"],
        })
    };
    json!({
        "chain": chain.chain_json(),
        "client_revision": chain.client_revision,
        "instrumentation_revision": INSTRUMENTATION_REVISION,
        "protocol": "gossipsub",
        "protocol_variant": "control",
        "gossip_id_rule": GOSSIP_ID_RULE,
        "deployment_ref": chain.deployment_ref,
        "clock": ContextChain::clock_json(),
        "coverage": [
            coverage(ObjectKind::BeaconBlock),
            coverage(ObjectKind::ExecutionPayloadEnvelope),
        ],
        "limits": {
            "dedup_slots": DEDUP_SLOTS,
            "max_tracked_receipts": MAX_TRACKED,
            "summary_timeout_slots": super::SUMMARY_TIMEOUT_SLOTS,
        },
    })
}

/// The instrumentation revision every CL context declares.
pub(crate) const INSTRUMENTATION_REVISION: &str = "ethlambda eth.telemetry/0.6 registry 0.19.0; cl, cl-attestation and cl-ptc on orb-devnet-2, Lighthouse's gossip ID rule, own blocks as originator";

/// The context's hook descriptions: the code each boundary is read at, and
/// what its interval includes.
pub(crate) mod hooks {
    pub(crate) const HANDOFF: &str = "ethlambda_rpc::beacon::proposal::post_gloas_block (POST /eth/v2/beacon/blocks) and ethlambda_rpc::beacon::gloas_proposal::post_envelope_emitting (POST /eth/v1/beacon/execution_payload_envelopes): the complete signed block or envelope, read after the API's own checks and before it is handed to the p2p actor, so before that actor's mailbox, the topic choice, SSZ encoding, snappy compression and the swarm adapter's command channel. Role originator, origin local_duty with reference proposer_duty/<slot>/<proposer_index>, for a block whose unsigned root this node built in produceBlockV3 (or V4) this slot or the last, and for the envelope of a payload it built for such a block; every other object is api_submission, origin unknown, the API caller's provenance being unknown; originator, origin configured_producer, for a node whose operator set the resource attribute eth.cl.producer.ref. The publication travels with the object; one the stopped p2p actor's mailbox refuses closes as failed/shutdown at stage local; one discarded after that and before publish is invoked closes as interrupted, or as expired past two slots, with result unknown and invoked not_reached; and one still waiting two slots after its handoff closes as expired when the p2p actor or the swarm adapter next takes it.";
    pub(crate) const NETWORK_RESULT: &str = "ethlambda_p2p::swarm_adapter, SwarmCommand::PublishMeasured: invoked is read immediately before rust-libp2p gossipsub::Behaviour::publish, the result at its synchronous return. Ok(id) -> accepted (network, none) with the returned message ID; PublishError::Duplicate -> duplicate_suppressed/duplicate; NoPeersSubscribedToTopic -> failed/no_peers; AllQueuesFull -> failed/queue_full; MessageTooLarge, SigningError, TransformFailed -> failed/encode_error; any other -> failed/other. An error exposes no message ID (message not_exposed). Ok means at least one peer queue took the message; it is no evidence of transmission or peer receipt. A closed swarm command channel before the call -> failed/shutdown at stage local.";
    pub(crate) const RECEIPT: &str = "ethlambda_p2p::gossipsub::handle_gossip_message, for a beacon_block or execution_payload topic under a fork digest with payload envelopes (gloas, heze, pq): the first application delivery of a complete gossip message from the swarm adapter's event stream to the p2p actor. Before it, rust-libp2p gossipsub computes the message ID with ethlambda_p2p::compute_message_id, which snappy-decompresses the payload, and drops a duplicate ID; the handler then decompresses it again for decode, after the receipt, before SSZ decode or any check. Gossip only: req/resp deliveries and Beacon API submissions are not receipts. The hook never waits for the profile's state: a delivery it cannot record is counted in pq_measurement_observation_losses_total and withholds first observations for its window.";
    pub(crate) const DECODE: &str = "decode_started immediately before the handler's snappy decompression in ethlambda_p2p::gossipsub::handle_gossip_message (the second one: see the receipt hook); decode_finished at the return of the SSZ decode in gossipsub::triage_block_measured (before the block root the gossip rules use) or gossipsub::triage_envelope_measured, success or failure. Covers decompression, topic routing and SSZ decode. A failed decompression or SSZ decode closes the attempt as decode_error, also where gossip ignores rather than rejects it.";
    pub(crate) const VALIDATION: &str = "From the first gossip rule (gossip::block::cheap_checks or gossip::envelope::cheap_checks, inline on the p2p actor right after decode) through the stateful rules, run on a tokio blocking thread behind a validation permit taken without waiting (none free: dropped/queue_full), to the verdict reported to gossipsub in ethlambda_p2p::beacon::verdict::report_measured, after the result's trip back through the actor's mailbox. The interval includes those waits, the blocking-pool dispatch and store reads. No queue precedes validation, so submitted and admission are not_applicable. deferred (unknown_parent) is the Queue verdict of a block whose parent, or an envelope whose block, is unknown, deferred (other) a Queue verdict for another dependency; either way the object still goes on to the chain actor. A block or envelope refused for lack of a validation permit does not. Only an object that goes on carries a token naming its attempt to its native stages. A summary past its two-slot horizon closes as expired at a later hook, eight at most per hook, or at shutdown.";
    pub(crate) const BLOCK_IMPORT: &str = "ethlambda_blockchain::BlockChainServer::process_block, right after fork_choice::on_block_speculative_observed returns Ok (fork-choice node, signed block, post-state and payload link stored, checkpoints updated), before the block's attestations are applied and any event goes out. When it returns an error: error/invalid_object (storage failures panic). Reported only for a block whose post-state was not already stored. Covers gossip, req/resp and this node's own blocks; related refs are carried from the gossip attempt, not_exposed for req/resp, not_applicable for own blocks.";
    pub(crate) const ENVELOPE_IMPORT: &str = "ethlambda_blockchain beacon_envelope apply_or_hold_envelope, right after fork_choice::accept_execution_payload_envelope and the store writes (payload status, envelope-seen time, execution block hash), before envelope_imported goes out. error/invalid_object when the envelope does not match its block's bid, fails its consensus checks, or does not match its block when the newPayload request is built. The same when its signature fails as it is first held for its columns; error/storage_error or error/other when the block's state that signature is checked against cannot be read. An envelope the execution client finds invalid has no import result: its execution stage reports it. Gated: runs once the block has a post-state, after data availability and the execution client's answer. Related refs are the gossip attempt's, carried by the token its delivery handed the chain actor: not_exposed for an envelope fetched by request or whose token was lost, not_applicable for this node's own.";
    pub(crate) const PAYLOAD_AVAILABLE: &str = "ethlambda_blockchain beacon_envelope apply_or_hold_envelope: the point where missing_columns_for_envelope finds every sampled custody column stored (each verified before it is stored), whether the columns came before the envelope or after it (an envelope held awaiting columns), and at once when the bid has no blob commitments. Gated behind the block's post-state and the envelope's bid match. success only: a missing or bad column is nonterminal. Reported once per envelope delivery: an envelope asked about again after the execution client gave no answer reports no second decision over the same stored columns.";
    pub(crate) const EXECUTION: &str = "ethlambda_blockchain beacon_envelope apply_or_hold_envelope: the raw engine_newPayload answer of beacon_engine::ask_envelope_status, before beacon_engine::verdict collapses it. VALID, SYNCING, ACCEPTED as such; INVALID (with or without a latestValidHash) as invalid/invalid_object; INVALID_BLOCK_HASH as invalid/invalid_block_hash; no answer as error/timeout or error/rpc_error. One result per request: a redrive of an unanswered envelope is a new request. The attempts inside one request are not reported.";
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The context's free-text fields fit the schema's bounds.
    #[test]
    fn context_texts_fit_the_schema() {
        for text in [
            hooks::HANDOFF,
            hooks::NETWORK_RESULT,
            hooks::RECEIPT,
            hooks::DECODE,
            hooks::VALIDATION,
            hooks::BLOCK_IMPORT,
            hooks::ENVELOPE_IMPORT,
            hooks::PAYLOAD_AVAILABLE,
            hooks::EXECUTION,
        ] {
            assert!(!text.is_empty() && text.len() <= 2048, "{}", text.len());
        }
        for text in [INSTRUMENTATION_REVISION, GOSSIP_ID_RULE] {
            assert!(!text.is_empty() && text.len() <= 256, "{}", text.len());
        }
    }

    /// Lighthouse's and Teku's rule string, which collectors compare verbatim
    /// before they join a gossip ID across clients.
    #[test]
    fn the_gossip_id_rule_is_the_one_other_clients_declare() {
        assert_eq!(
            GOSSIP_ID_RULE,
            "ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20];lowercase-0x-hex"
        );
    }

    #[test]
    fn every_disposition_is_in_the_processing_vocabulary() {
        for disposition in [
            Disposition::Accepted,
            Disposition::Rejected,
            Disposition::Duplicate,
            Disposition::Ignored,
            Disposition::Deferred,
            Disposition::Held,
            Disposition::DecodeError,
            Disposition::Error,
            Disposition::Dropped,
        ] {
            let (outcome, reason) = disposition.labels();
            assert!(!outcome.is_empty() && !reason.is_empty());
            assert_eq!(outcome == "accepted", reason == "none");
        }
    }

    fn pending(id: u8) -> Pending {
        Pending {
            permit: None,
            kind: ObjectKind::BeaconBlock,
            attempt: Reference {
                process_id: "process".into(),
                id: id.to_string(),
            },
            receipt: None,
            message: Message {
                topic: "topic".into(),
                gossip_id: vec![id],
            },
            horizon_start: 0,
            object: None,
            decode_started: None,
            decode_finished: None,
            decode_failed: false,
            validation_started: None,
        }
    }

    /// Conclude the attempt `token` names into its correlation at `slot`.
    fn conclude(state: &mut State, token: u64, slot: u64) {
        let mut pending = state.pending.remove(&token).expect("an open attempt");
        state.correlate(token, slot, &mut pending);
    }

    /// Attempts conclude in any order, so the correlation of a later token
    /// can expire first: each retires at its own window's end, never held
    /// back by an earlier token registered after it.
    #[test]
    fn correlations_retire_in_expiry_order_not_token_order() {
        let mut state = State::default();
        let first = state.open(pending(1));
        let second = state.open(pending(2));
        let third = state.open(pending(3));
        // The first attempt concludes last.
        conclude(&mut state, second, 10);
        conclude(&mut state, third, 15);
        conclude(&mut state, first, 20);

        state.retire_correlations(10 + DEDUP_SLOTS - 1);
        assert_eq!(state.correlations.len(), 3);
        state.retire_correlations(10 + DEDUP_SLOTS);
        assert!(!state.correlations.contains_key(&second));
        assert!(state.correlations.contains_key(&first));
        assert!(state.correlations.contains_key(&third));
        state.retire_correlations(15 + DEDUP_SLOTS);
        assert_eq!(state.correlations.keys().collect::<Vec<_>>(), [&first]);
        state.retire_correlations(20 + DEDUP_SLOTS);
        assert!(state.correlations.is_empty());
        assert!(state.correlation_expiry.is_empty());
    }
}
