//! The `pq` family's hooks for aggregates that travel over Waggle
//! (`eth.telemetry/0.6`): a WOOF aggregate's typed reference, the lifetime
//! of the dissemination service's receive tracker (readiness, per-chunk
//! progress, and the end of one that never completes), and an origin's
//! publication, which stays open until a peer's send queue first takes
//! something of it.
//!
//! The service owns a [`Tracker`] per aggregate it receives and a
//! [`Publication`] per aggregate it is handed to publish; neither waits on a
//! lock, and both do nothing while the family is off.

use serde_json::{Value, json};

use super::{
    Mode, Point, Reference,
    duty::{self, ProofKey, Published},
    global,
    gossip::{self, AggregateMetadata},
};

/// The identity rule every client declares for the pinned WOOF construction:
/// the 48-byte SSZ `AggregateID`, exported as its decoded fields.
pub const IDENTITY_RULE: &str = "woof-aggregate-id-v1";

/// The progress vector's format: every one of the 64 chunks is required.
pub const PROGRESS_FORMAT: &str = "woof_all_64_v1";

/// How many chunks a proof is split into (EIP-8529's `TOTAL_PROOF_CHUNKS`).
const PIECES: usize = 64;

/// The offset of a chunk the tracker never retained.
const NOT_RETAINED: u32 = u32::MAX;

/// The record of a tracker that ended without a complete delivery.
const INCOMPLETE: &str = "pq.aggregate_receive_incomplete";

/// The typed reference of an aggregate Waggle carried
/// (`{topic, transport: "waggle", slot, aggregator_index, woof_header_root}`):
/// its `AggregateID`, decoded.
pub fn message(topic: &str, slot: u64, aggregator_index: u64, header_root: &[u8; 32]) -> Value {
    let mut root = String::with_capacity(66);
    root.push_str("0x");
    for byte in header_root {
        root.push_str(&format!("{byte:02x}"));
    }
    json!({
        "topic": topic,
        "transport": "waggle",
        "slot": slot,
        "aggregator_index": aggregator_index,
        "woof_header_root": root,
    })
}

fn missing(reason: &str) -> Value {
    json!({ "missing": reason })
}

/// How many trackers that validated nothing may end with a record.
///
/// A tracker opens at the first message a peer sends about an aggregate,
/// before anything of it is checked, so its ID is that peer's word alone. A
/// peer is held to one aggregate per slot and aggregator, but it can name a
/// made-up one for every aggregator of every tracked slot, and again under
/// another identity. A record for each would let such peers fill the
/// exporter's queue, at the cost of real records. So those ends draw on a
/// budget, and one past it is counted as a summary eviction of the event, as
/// this family counts every loss before a record, and not recorded. A
/// tracker that held a header or retained a chunk cost its peers a signed
/// header of an aggregator of the slot, and always ends with its record.
mod unvalidated {
    use std::sync::atomic::{AtomicU64, Ordering};

    /// The ends recorded at once: more than a slot's aggregates, all of which
    /// end together when the tracking window closes on a slot none arrived in.
    pub(super) const BURST: u64 = 256;
    /// The ends recorded a second, over time.
    pub(super) const PER_SECOND: u64 = 32;

    /// The second of the last refill above the budget left then.
    static BUDGET: AtomicU64 = AtomicU64::new(BURST);

    /// Whether one more may be recorded at `mono_ns`, taking it if so.
    pub(super) fn admit(mono_ns: u64) -> bool {
        admit_from(&BUDGET, mono_ns)
    }

    pub(super) fn admit_from(budget: &AtomicU64, mono_ns: u64) -> bool {
        let now = (mono_ns / 1_000_000_000).min(u64::from(u32::MAX));
        budget
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |state| {
                let (at, left) = (state >> 32, state & u64::from(u32::MAX));
                let refilled = now.saturating_sub(at).saturating_mul(PER_SECOND);
                let left = left.saturating_add(refilled).min(BURST);
                Some((now.max(at) << 32) | left.checked_sub(1)?)
            })
            .is_ok()
    }
}

/// One lifetime of the dissemination service's tracking of an aggregate it
/// receives: from the first message about its ID to its complete delivery
/// ([`Self::deliver`]) or its end without one ([`Self::end`]).
pub struct Tracker {
    message: Value,
    /// The name the aggregate's receipt and processing are tracked under.
    key: String,
    tracking: Reference,
    header_ready: Option<Point>,
    first_piece: Option<Point>,
    /// Microseconds from the first retained chunk to each chunk's own first
    /// retention, by index.
    offsets: [u32; PIECES],
    /// Whether a retention went unrecorded, which leaves the progress out.
    partial: bool,
    /// Whether the header or a chunk passed its checks: until then the
    /// aggregate is only what a peer named (see [`unvalidated`]).
    validated: bool,
    ready: Option<Point>,
    ended: bool,
}

impl Tracker {
    /// Start a tracker's lifetime; `None` while the family is off.
    pub fn open(message: Value, key: String) -> Option<Box<Self>> {
        let recorder = global()?;
        Some(Box::new(Self {
            message,
            key,
            tracking: recorder.reference(),
            header_ready: None,
            first_piece: None,
            offsets: [NOT_RETAINED; PIECES],
            partial: false,
            validated: false,
            ready: None,
            ended: false,
        }))
    }

    /// The header passed its checks and is retained.
    pub fn header_held(&mut self) {
        self.validated = true;
        if self.header_ready.is_none() {
            self.header_ready = super::point();
        }
    }

    /// The validated chunk `index` is retained for the first time. `complete`
    /// says it was the last one missing under a held header: the aggregate
    /// can be reconstructed from here on, which is its readiness.
    pub fn piece_retained(&mut self, index: usize, complete: bool) {
        self.validated = true;
        let Some(at) = super::point() else {
            self.partial = true;
            return;
        };
        let now = gossip::mono(&at);
        let first = gossip::mono(self.first_piece.get_or_insert_with(|| at.clone()));
        let offset = u32::try_from(now.saturating_sub(first) / 1_000)
            .ok()
            .filter(|offset| *offset != NOT_RETAINED);
        match (self.offsets.get_mut(index), offset) {
            (Some(slot), Some(offset)) if *slot == NOT_RETAINED => *slot = offset,
            _ => self.partial = true,
        }
        if complete && self.ready.is_none() {
            self.ready = Some(at);
        }
    }

    /// The header's and every chunk's first retention, when all of the
    /// lifetime was observed.
    fn progress(&self) -> Option<Value> {
        if self.partial {
            return None;
        }
        let point = |point: &Option<Point>| {
            point
                .as_ref()
                .map_or_else(|| missing("not_reached"), |point| json!(point))
        };
        Some(json!({
            "format": PROGRESS_FORMAT,
            "header_ready": point(&self.header_ready),
            "first_valid_piece": point(&self.first_piece),
            "piece_offsets_us": self.offsets.as_slice(),
        }))
    }

    /// The aggregate is complete and goes to the application, which records
    /// its receipt once it holds the reassembled proof. Ends the lifetime:
    /// the [`Delivery`] carries it from here, and ends it whatever becomes
    /// of the aggregate.
    pub fn deliver(&mut self) -> Option<Delivery> {
        if std::mem::replace(&mut self.ended, true) {
            return None;
        }
        Some(Delivery {
            message: self.message.clone(),
            key: self.key.clone(),
            tracking: self.tracking.clone(),
            ready: self.ready.clone(),
            progress: self.progress(),
            settled: false,
        })
    }

    /// The lifetime ends without a complete delivery
    /// (`pq.aggregate_receive_incomplete`): `expired` with `timeout` when the
    /// tracking window closed on it, with `evicted` when the service stopped
    /// tracking it for another aggregate of its slot and aggregator, and
    /// `cancelled` when the node's own publication supplied the aggregate,
    /// which is no receipt. A tracker that validated nothing ends with a
    /// record only within [`unvalidated`]'s budget.
    pub fn end(&mut self, outcome: &'static str, reason: &'static str) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        if !self.validated
            && let Some(recorder) = global()
            && !unvalidated::admit(recorder.monotonic_ns())
        {
            recorder.record_summary_eviction(INCOMPLETE);
            return;
        }
        let ready = self
            .ready
            .as_ref()
            .map_or_else(|| missing("not_reached"), |ready| json!(ready));
        incomplete(
            &self.message,
            &self.tracking,
            outcome,
            reason,
            ready,
            self.progress(),
        );
    }
}

impl Drop for Tracker {
    /// A tracker dropped open was cut off: its service stopped.
    fn drop(&mut self) {
        self.end("cancelled", "cancelled");
    }
}

impl std::fmt::Debug for Tracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tracker")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

fn incomplete(
    message: &Value,
    tracking: &Reference,
    outcome: &str,
    reason: &str,
    ready: Value,
    progress: Option<Value>,
) {
    let Some(recorder) = global() else { return };
    let terminal = recorder.point();
    let mut data = json!({
        "message": message,
        "tracking": tracking,
        "terminal": terminal,
        "outcome": outcome,
        "reason": reason,
        "reconstruction_ready": ready,
    });
    if let Some(progress) = progress {
        data["waggle_progress"] = progress;
    }
    recorder.emit(INCOMPLETE, &terminal, Mode::Production, data);
}

/// A complete aggregate on its way from the dissemination service to the
/// application, with what its tracker observed. It is the tracker's lifetime
/// from [`Tracker::deliver`] on, and ends it one way or another: with the
/// receipt ([`Self::received`]), with a failed reassembly
/// ([`Self::assembly_failed`]), or, dropped before either, as an aggregate
/// that never reached the application.
pub struct Delivery {
    message: Value,
    key: String,
    tracking: Reference,
    ready: Option<Point>,
    progress: Option<Value>,
    /// Whether the application answered for the aggregate.
    settled: bool,
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Delivery {
    /// The application holds the reassembled aggregate: its first complete
    /// receipt (`pq.aggregate_received`), stamped here, before the aggregate
    /// is verified. Returns the name its processing is tracked under.
    pub fn received(mut self) -> String {
        self.settled = true;
        let mut extra = json!({
            "tracking": self.tracking,
            "reconstruction_ready": self.ready(),
        });
        if let Some(progress) = self.progress.take() {
            extra["waggle_progress"] = progress;
        }
        let message = std::mem::take(&mut self.message);
        gossip::open_receipt(&self.key, message, extra, None, None);
        std::mem::take(&mut self.key)
    }

    /// The retained chunks did not reassemble into a proof: the tracker ends
    /// as `failed`/`assembly_error`, past its readiness.
    pub fn assembly_failed(mut self) {
        self.end("assembly_error");
    }

    fn ready(&self) -> Value {
        self.ready
            .as_ref()
            .map_or_else(|| missing("not_exposed"), |ready| json!(ready))
    }

    fn end(&mut self, reason: &'static str) {
        self.settled = true;
        let (ready, progress) = (self.ready(), self.progress.take());
        incomplete(
            &self.message,
            &self.tracking,
            "failed",
            reason,
            ready,
            progress,
        );
    }
}

impl Drop for Delivery {
    /// A delivery dropped unanswered never reached the application: its
    /// mailbox refused it, or the application stopped with it queued. The
    /// lifetime [`Tracker::deliver`] ended has no receipt after all, and
    /// ends as `failed`/`other`, past its readiness.
    fn drop(&mut self) {
        if !self.settled {
            self.end("other");
        }
    }
}

/// What the dissemination service answered an aggregate it was handed to
/// publish with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// The service tracks the aggregate as its origin and disseminates it.
    Accepted,
    /// The service already held all of it: nothing new is sent.
    Duplicate,
    /// Its slot is outside the tracking window: a no-op.
    Stale,
    /// The service refused it, for the reason named.
    Failed(&'static str),
}

/// One origin publication of an aggregate (`pq.aggregate_publication`),
/// opened at the application's handoff and closed by the dissemination
/// service: at once on a refusal, and on an acceptance when a peer's send
/// queue first takes a chunk or an announcement of it, or when the service
/// stops tracking the aggregate without that.
pub struct Publication {
    reference: Reference,
    message: Value,
    metadata: AggregateMetadata,
    extra: Value,
    handoff: Point,
    admission: Option<Value>,
    invoked: Option<Point>,
    result: Option<Value>,
    accepted: bool,
    dispatch: Option<Point>,
    slot: u64,
    aggregator_index: u64,
    proof: Option<ProofKey>,
    emitted: bool,
}

impl Publication {
    /// Open a publication at `handoff`; `None` while the family is off.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        message: Value,
        handoff: Point,
        metadata: AggregateMetadata,
        extra: Value,
        slot: u64,
        aggregator_index: u64,
        proof: Option<ProofKey>,
    ) -> Option<Box<Self>> {
        let recorder = global()?;
        Some(Box::new(Self {
            reference: recorder.reference(),
            message,
            metadata,
            extra,
            handoff,
            admission: None,
            invoked: None,
            result: None,
            accepted: false,
            dispatch: None,
            slot,
            aggregator_index,
            proof,
            emitted: false,
        }))
    }

    /// The aggregate is about to be offered to the service's mailbox, whose
    /// answer is immediate: read here, since a mailbox that takes the
    /// aggregate takes this record with it.
    pub fn entering_mailbox(&mut self) {
        self.admission = super::point().map(|at| json!({ "outcome": "accepted", "at": at }));
        // From here the service's answer settles the duty: a copy the seen
        // cache refuses meanwhile, having seen this one, must not.
        if let Some(proof) = self.proof {
            duty::publishing(proof, self.aggregator_index);
        }
    }

    /// Refused before the service saw it: by the seen cache (`mailbox` is
    /// `None`) or by the service's mailbox, for the reason named. A local
    /// result, which closes the publication and settles the duty, unless the
    /// seen cache refused a copy of an aggregate whose own publication the
    /// service has yet to answer ([`duty::refused_as_seen`]).
    pub fn refused(
        mut self: Box<Self>,
        outcome: &'static str,
        reason: &'static str,
        mailbox: Option<&'static str>,
    ) {
        let Some(at) = super::point() else { return };
        self.admission =
            mailbox.map(|reason| json!({ "outcome": "rejected", "at": at, "reason": reason }));
        self.result = Some(json!({
            "stage": "local",
            "outcome": outcome,
            "at": at,
            "reason": reason,
        }));
        let (slot, aggregator_index) = (self.slot, self.aggregator_index);
        if mailbox.is_none() {
            duty::refused_as_seen(slot, aggregator_index, self.proof, &self.reference, &at);
        } else {
            let (proof, publication) = (self.proof, &self.reference);
            let failed = Published::Failed;
            duty::published(slot, aggregator_index, proof, publication, &at, &at, failed);
        }
        self.emit("resolved", Some(at));
    }

    /// The service takes the aggregate up: the whole-aggregate dissemination
    /// operation starts here.
    pub fn invoked(&mut self) {
        self.invoked = super::point();
    }

    /// The service's answer, which settles the duty. An acceptance leaves
    /// the publication open for its first dispatch ([`Self::awaits_dispatch`]).
    pub fn resolved(&mut self, admission: Admission) {
        let Some(at) = super::point() else { return };
        let (outcome, reason, result) = match admission {
            Admission::Accepted => ("accepted", "none", Published::Accepted),
            Admission::Duplicate => ("duplicate_suppressed", "duplicate", Published::Duplicate),
            Admission::Stale => ("suppressed", "stale", Published::Failed),
            Admission::Failed(reason) => ("failed", reason, Published::Failed),
        };
        self.accepted = admission == Admission::Accepted;
        self.result = Some(json!({
            "stage": "network",
            "outcome": outcome,
            "at": at,
            "reason": reason,
        }));
        let invoked = self.invoked.clone().unwrap_or_else(|| at.clone());
        duty::published(
            self.slot,
            self.aggregator_index,
            self.proof,
            &self.reference,
            &invoked,
            &at,
            result,
        );
    }

    /// A peer's send queue took a chunk or an announcement of the aggregate:
    /// the first time is the origin's dispatch.
    pub fn dispatched(&mut self) {
        if self.dispatch.is_none() {
            self.dispatch = super::point();
        }
    }

    /// Whether the service's answer is in.
    pub fn is_resolved(&self) -> bool {
        self.result.is_some()
    }

    /// Whether the publication is accepted and no peer's queue took anything
    /// of it yet, which is what keeps it open.
    pub fn awaits_dispatch(&self) -> bool {
        self.accepted && self.dispatch.is_none()
    }

    /// Close the publication: `resolved` once its result and what is known
    /// of its dispatch are final, `expired` when the service stops tracking
    /// an accepted aggregate no peer's queue ever took anything of.
    pub fn close(mut self: Box<Self>, cause: &'static str) {
        self.emit(cause, None);
    }

    fn emit(&mut self, cause: &'static str, at: Option<Point>) {
        if std::mem::replace(&mut self.emitted, true) {
            return;
        }
        let Some(recorder) = global() else { return };
        let closed = at.unwrap_or_else(|| recorder.point());
        let reached = |point: &Option<Point>| {
            point
                .as_ref()
                .map_or_else(|| missing("not_reached"), |point| json!(point))
        };
        // A result the service never gave (the node is stopping) is unknown.
        let result = self
            .result
            .take()
            .unwrap_or_else(|| json!({ "outcome": "unknown" }));
        let mut data = json!({
            "message": self.message,
            "publication": self.reference,
            "handoff": self.handoff,
            "invoked": reached(&self.invoked),
            "origin_dispatch": reached(&self.dispatch),
            "result": result,
            "closed": { "at": closed, "cause": cause },
        });
        if let Some(admission) = self.admission.take() {
            data["handoff_admission"] = admission;
        }
        if let (Some(target), Some(extra)) = (data.as_object_mut(), self.extra.as_object()) {
            target.extend(extra.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        self.metadata.add_to(&mut data, None);
        recorder.emit("pq.aggregate_publication", &closed, Mode::Production, data);
    }
}

impl std::fmt::Debug for Publication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Publication")
            .field("slot", &self.slot)
            .field("aggregator_index", &self.aggregator_index)
            .finish_non_exhaustive()
    }
}

impl Drop for Publication {
    /// A publication dropped open was cut off: the service stopped, or its
    /// mailbox was dropped with the aggregate in it.
    fn drop(&mut self) {
        self.emit("interrupted", None);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use super::unvalidated::{BURST, PER_SECOND, admit_from};

    /// The budget for records of trackers that validated nothing: a burst at
    /// once, then a steady few a second, however fast they end.
    #[test]
    fn records_of_trackers_that_validated_nothing_are_bounded() {
        const SECOND: u64 = 1_000_000_000;
        let budget = AtomicU64::new(BURST);
        let admitted = |at: u64, asked: u64| (0..asked).filter(|_| admit_from(&budget, at)).count();

        // A slot's worth at once, and then no more that second.
        assert_eq!(admitted(0, 10_000), BURST as usize);
        assert_eq!(admitted(SECOND - 1, 10_000), 0);
        // Each second gives a few back, whether or not they were asked for.
        assert_eq!(admitted(SECOND, 10_000), PER_SECOND as usize);
        assert_eq!(admitted(3 * SECOND, 10_000), 2 * PER_SECOND as usize);
        // A long quiet time gives back the burst and no more.
        assert_eq!(admitted(10_000 * SECOND, 10_000), BURST as usize);
        // A clock that reads earlier than it did gives nothing back.
        assert_eq!(admitted(5 * SECOND, 10_000), 0);
    }
}
