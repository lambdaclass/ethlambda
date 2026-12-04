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
            ready: None,
            ended: false,
        }))
    }

    /// The header passed its checks and is retained.
    pub fn header_held(&mut self) {
        if self.header_ready.is_none() {
            self.header_ready = super::point();
        }
    }

    /// The validated chunk `index` is retained for the first time. `complete`
    /// says it was the last one missing under a held header: the aggregate
    /// can be reconstructed from here on, which is its readiness.
    pub fn piece_retained(&mut self, index: usize, complete: bool) {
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
    /// its receipt once it holds the reassembled proof. Ends the lifetime.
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
        })
    }

    /// The lifetime ends without a complete delivery
    /// (`pq.aggregate_receive_incomplete`): `expired` with `timeout` when the
    /// tracking window closed on it, with `evicted` when the service stopped
    /// tracking it for another aggregate of its slot and aggregator, and
    /// `cancelled` when the node's own publication supplied the aggregate,
    /// which is no receipt.
    pub fn end(&mut self, outcome: &'static str, reason: &'static str) {
        if std::mem::replace(&mut self.ended, true) {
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

    /// The complete aggregate never reached the application, which had no
    /// room for it or is stopping: the lifetime [`Self::deliver`] ended has
    /// no receipt after all, and ends as `failed`/`other`, past its readiness.
    pub fn delivery_lost(&mut self) {
        self.ended = false;
        self.end("failed", "other");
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
    recorder.emit(
        "pq.aggregate_receive_incomplete",
        &terminal,
        Mode::Production,
        data,
    );
}

/// A complete aggregate on its way from the dissemination service to the
/// application, with what its tracker observed.
pub struct Delivery {
    message: Value,
    key: String,
    tracking: Reference,
    ready: Option<Point>,
    progress: Option<Value>,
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
    pub fn received(self) -> String {
        let mut extra = json!({
            "tracking": self.tracking,
            "reconstruction_ready": self
                .ready
                .map_or_else(|| missing("not_exposed"), |ready| json!(ready)),
        });
        if let Some(progress) = self.progress {
            extra["waggle_progress"] = progress;
        }
        gossip::open_receipt(&self.key, self.message, extra, None, None);
        self.key
    }

    /// The retained chunks did not reassemble into a proof: the tracker ends
    /// as `failed`/`assembly_error`, past its readiness.
    pub fn assembly_failed(self) {
        let ready = self
            .ready
            .map_or_else(|| missing("not_exposed"), |ready| json!(ready));
        incomplete(
            &self.message,
            &self.tracking,
            "failed",
            "assembly_error",
            ready,
            self.progress,
        );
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
    }

    /// Refused before the service saw it: by the seen cache (`mailbox` is
    /// `None`) or by the service's mailbox, for the reason named. A local
    /// result, which closes the publication and settles the duty.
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
        let result = if outcome == "duplicate_suppressed" {
            Published::Duplicate
        } else {
            Published::Failed
        };
        duty::published(
            self.slot,
            self.aggregator_index,
            self.proof,
            &self.reference,
            &at,
            &at,
            result,
        );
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
