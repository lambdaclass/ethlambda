//! Typed observations the node's actors report for the vitals: what the chain
//! actor imported and where its head, sync gate and checkpoints stand, what
//! the execution client answered, how many peers and subnets p2p holds, and
//! how the validator client's keys, beacon nodes and duties fare.
//!
//! Each hook is a plain store of a few values under one uncontended lock,
//! taken once per block, head move, peer change or duty batch: none depends on
//! the log level or on anyone listening to the event stream, so the vitals
//! see the same values whatever `RUST_LOG` says and whether or not an SSE
//! client is connected. The vitals read everything back once per tick with
//! [`snapshot`] and take the latency samples the drift detectors judge with
//! [`drain_latency_samples`].
//!
//! Every value is bounded: counters, the latest reading, latency samples
//! capped at [`MAX_PENDING_SAMPLES`] between two drains, and reorgs folded
//! into a [`ReorgTally`], which keeps every one of them in constant memory.

use std::{
    collections::VecDeque,
    fmt,
    sync::{Mutex, MutexGuard, OnceLock},
    time::Instant,
};

use serde::{Deserialize, Serialize};

use crate::{
    anomaly::LatencyScope,
    vitals::{LatencySummary, LatencyWindow},
};

/// What kind of number a reorg depth is ([`ReorgDepth::kind`]): what
/// `W-FORK-001` logs as `depth_kind` and the node state stores beside the
/// deepest depth. Read back, only these three words parse, so a tampered
/// document cannot put text of its own in their place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReorgDepthKind {
    Exact,
    LowerBound,
    Unknown,
}

impl ReorgDepthKind {
    /// `exact`, `lower_bound` or `unknown`: the words serde writes.
    pub fn as_str(self) -> &'static str {
        match self {
            ReorgDepthKind::Exact => "exact",
            ReorgDepthKind::LowerBound => "lower_bound",
            ReorgDepthKind::Unknown => "unknown",
        }
    }
}

impl From<ReorgDepth> for ReorgDepthKind {
    fn from(depth: ReorgDepth) -> Self {
        match depth {
            ReorgDepth::Exact(_) => ReorgDepthKind::Exact,
            ReorgDepth::LowerBound(_) => ReorgDepthKind::LowerBound,
            ReorgDepth::Unknown => ReorgDepthKind::Unknown,
        }
    }
}

/// How deep a reorg went, as far as it was measured: what `W-FORK-001`
/// logs as `depth` and `depth_kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReorgDepth {
    /// Slots the previous head sat above the common ancestor.
    Exact(u64),
    /// At least this many: the walk back stopped (at the finalized
    /// checkpoint, a block not stored or not readable, or its step bound)
    /// before it found the common ancestor.
    LowerBound(u64),
    /// Not measured, not even a bound (or, read back, on a line cut before
    /// its end).
    Unknown,
}

impl ReorgDepth {
    /// The slots measured, exact or as a lower bound.
    pub fn measured(self) -> Option<u64> {
        match self {
            ReorgDepth::Exact(depth) | ReorgDepth::LowerBound(depth) => Some(depth),
            ReorgDepth::Unknown => None,
        }
    }

    /// What kind of number it is, as `depth_kind` writes it: `exact`,
    /// `lower_bound` or `unknown` ([`ReorgDepthKind::as_str`]).
    pub fn kind(self) -> &'static str {
        ReorgDepthKind::from(self).as_str()
    }
}

impl fmt::Display for ReorgDepth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReorgDepth::Exact(depth) => write!(f, "{depth}"),
            ReorgDepth::LowerBound(depth) => write!(f, ">={depth}"),
            ReorgDepth::Unknown => f.write_str("unknown"),
        }
    }
}

/// Any number of reorgs, folded one at a time in constant memory, so none is
/// ever dropped: how many, the deepest exact depth, the deepest lower bound,
/// and how many were of unknown depth. The live vitals, the daily digest and
/// the offline tools all fold with it, so they agree on what the deepest
/// reorg was ([`Self::deepest`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReorgTally {
    pub count: u64,
    pub max_exact: Option<u64>,
    pub max_lower_bound: Option<u64>,
    pub unknown: u64,
}

impl ReorgTally {
    pub fn record(&mut self, depth: ReorgDepth) {
        self.count = self.count.saturating_add(1);
        match depth {
            ReorgDepth::Exact(depth) => self.max_exact = self.max_exact.max(Some(depth)),
            ReorgDepth::LowerBound(depth) => {
                self.max_lower_bound = self.max_lower_bound.max(Some(depth));
            }
            ReorgDepth::Unknown => self.unknown = self.unknown.saturating_add(1),
        }
    }

    /// Adds every reorg `other` folded.
    pub fn merge(&mut self, other: ReorgTally) {
        self.count = self.count.saturating_add(other.count);
        self.max_exact = self.max_exact.max(other.max_exact);
        self.max_lower_bound = self.max_lower_bound.max(other.max_lower_bound);
        self.unknown = self.unknown.saturating_add(other.unknown);
    }

    /// [`Self::deepest`] as a summary reports it: the depth, when one was
    /// measured, and its kind (`exact`, `lower_bound`, `unknown`).
    pub fn deepest_parts(&self) -> (Option<u64>, Option<&'static str>) {
        let deepest = self.deepest();
        (
            deepest.and_then(ReorgDepth::measured),
            deepest.map(ReorgDepth::kind),
        )
    }

    /// The deepest reorg, as far as it is proven: `None` without reorgs;
    /// [`ReorgDepth::Exact`] only when every reorg was measured exactly; a
    /// [`ReorgDepth::LowerBound`] of the deepest depth measured, exact or a
    /// bound, as soon as any reorg was only bounded or not measured, since
    /// that one may have gone deeper (an exact 5 and a reorg of at least 2
    /// make at least 5, never exactly 5); [`ReorgDepth::Unknown`] when none
    /// was measured at all.
    pub fn deepest(&self) -> Option<ReorgDepth> {
        if self.count == 0 {
            return None;
        }
        let measured = self.max_exact.max(self.max_lower_bound);
        Some(
            match (
                measured,
                self.max_lower_bound.is_none() && self.unknown == 0,
            ) {
                (Some(depth), true) => ReorgDepth::Exact(depth),
                (Some(depth), false) => ReorgDepth::LowerBound(depth),
                (None, _) => ReorgDepth::Unknown,
            },
        )
    }
}

/// Latency samples kept between two [`drain_latency_samples`] calls; past it
/// the oldest are dropped (the vitals drain every 10 seconds).
pub const MAX_PENDING_SAMPLES: usize = 4_096;

/// A checkpoint as the vitals report it: beacon checkpoints have an epoch,
/// lean's only a slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckpointObservation {
    pub epoch: Option<u64>,
    pub slot: Option<u64>,
}

/// The chain actor's view after a head or checkpoint move.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadObservation {
    pub slot: u64,
    /// Full `0x`-prefixed root.
    pub root: String,
    pub justified: CheckpointObservation,
    pub finalized: CheckpointObservation,
    /// Gloas: the head's payload status, `EMPTY` or `FULL`.
    pub payload_status: Option<&'static str>,
}

/// The wall clock as the chain actor ticks it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockObservation {
    pub slot: u64,
    /// Beacon only.
    pub epoch: Option<u64>,
    pub slot_ms: u64,
}

/// What the execution client last answered.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EngineObservation {
    /// The last `engine_newPayload` verdict.
    pub verdict: Option<&'static str>,
    pub new_payload_ms: Option<f64>,
    pub fcu_ms: Option<f64>,
    /// Whether the last Engine API call got an answer; `None` before the first.
    pub reachable: Option<bool>,
}

/// Peers and subnets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeersObservation {
    pub peers: Option<usize>,
    pub outbound: Option<usize>,
    pub att_subnets: Option<usize>,
    pub sync_subnets: Option<usize>,
    pub custody_columns: Option<usize>,
    /// Custody columns no connected peer serves.
    pub uncovered_columns: Option<usize>,
}

/// The validator client's keys, beacon nodes and duties.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidatorObservation {
    pub loaded: Option<usize>,
    pub resolved: Option<usize>,
    pub active: Option<usize>,
    pub withheld: Option<usize>,
    pub beacon_nodes_usable: Option<usize>,
    pub beacon_nodes_total: Option<usize>,
    pub schedule_current: Option<bool>,
    pub slashing_write_ok: Option<bool>,
    pub last_duty_slot: Option<u64>,
    pub attestations_published: u64,
    pub proposals_published: u64,
    pub missed: u64,
}

/// One block import, end to end.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ImportObservation {
    pub e2e_ms: Option<f64>,
    /// The consensus state transition.
    pub cl_ms: Option<f64>,
    /// What the execution client's verdict cost beyond the transition.
    pub el_wait_ms: Option<f64>,
    /// The `engine_newPayload` round trip, when one was made.
    pub new_payload_ms: Option<f64>,
    /// Its verdict.
    pub verdict: Option<&'static str>,
}

/// Everything observed so far, as [`snapshot`] copies it.
#[derive(Clone, Debug, Default)]
pub struct Observations {
    pub fork: Option<&'static str>,
    pub clock: Option<ClockObservation>,
    pub head: Option<HeadObservation>,
    /// Beacon with an execution client: whether the head is optimistic, as
    /// last checked.
    pub optimistic: Option<bool>,
    /// When the head slot last moved.
    pub head_moved_at: Option<Instant>,
    /// Every reorg so far.
    pub reorgs: ReorgTally,
    /// The sync gate: `idle`, `syncing` or `synced`.
    pub sync_gate: Option<&'static str>,
    /// What a sync is doing while it runs: `checkpoint` (a checkpoint sync)
    /// or `range` (a range sync session); `None` otherwise.
    pub sync_phase: Option<&'static str>,
    /// The highest slot range sync handed to the chain actor.
    pub fetched_through: Option<u64>,
    /// The head the network reports, which a sync heads for.
    pub network_head: Option<u64>,
    pub engine: EngineObservation,
    pub peers: PeersObservation,
    pub validator: ValidatorObservation,
    /// Gossip messages rejected since the process started.
    pub gossip_rejected: u64,
    /// Blocks imported since the process started.
    pub blocks_imported: u64,
    /// Blocks held from import because they wait for something: a parent,
    /// their data columns or a parent's payload.
    pub pending_blocks: Option<u64>,
    /// The last minute's imports: end to end, the transition, the EL wait.
    pub import_summary: LatencySummary,
    pub cl_p95_ms: Option<f64>,
    pub el_wait_p95_ms: Option<f64>,
    /// The end-to-end import window's cells, for the sparkline.
    pub import_cells: Vec<Option<f64>>,
}

struct Hub {
    observations: Observations,
    origin: Instant,
    imports: LatencyWindow,
    cl: LatencyWindow,
    el_wait: LatencyWindow,
    pending: VecDeque<(LatencyScope, f64)>,
    /// The reorgs since the last [`drain_reorg_depths`]: folded, so none is
    /// ever dropped however long the vitals go without draining.
    pending_reorgs: ReorgTally,
}

impl Hub {
    fn new() -> Self {
        let origin = Instant::now();
        Self {
            observations: Observations::default(),
            origin,
            imports: LatencyWindow::new(origin),
            cl: LatencyWindow::new(origin),
            el_wait: LatencyWindow::new(origin),
            pending: VecDeque::new(),
            pending_reorgs: ReorgTally::default(),
        }
    }

    fn sample(&mut self, scope: LatencyScope, millis: f64) {
        if !millis.is_finite() || millis < 0.0 {
            return;
        }
        if self.pending.len() >= MAX_PENDING_SAMPLES {
            self.pending.pop_front();
        }
        self.pending.push_back((scope, millis));
    }
}

fn hub() -> MutexGuard<'static, Hub> {
    static HUB: OnceLock<Mutex<Hub>> = OnceLock::new();
    HUB.get_or_init(|| Mutex::new(Hub::new()))
        .lock()
        // Every update is a plain store, so the state stays consistent even
        // if a holder panicked.
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The fork the chain is at now.
pub fn fork(name: &'static str) {
    hub().observations.fork = Some(name);
}

/// The wall-clock slot, on each of the chain actor's slot ticks.
pub fn clock(clock: ClockObservation) {
    hub().observations.clock = Some(clock);
}

/// A head or checkpoint move. Reorgs are reported apart ([`reorg`]).
pub fn head(head: HeadObservation) {
    let mut hub = hub();
    let moved = hub
        .observations
        .head
        .as_ref()
        .is_none_or(|previous| previous.slot != head.slot || previous.root != head.root);
    if moved {
        hub.observations.head_moved_at = Some(Instant::now());
    }
    hub.observations.head = Some(head);
}

/// Whether the head is optimistic (beacon with an execution client).
/// Returns whether that changed (the first report counts as one), so the
/// caller logs the change when it happens: the status heartbeat that also
/// carries it is quiet while the node syncs.
pub fn head_optimistic(optimistic: bool) -> bool {
    let previous = hub().observations.optimistic.replace(optimistic);
    previous != Some(optimistic)
}

/// A reorg, with its depth as far as it was measured.
pub fn reorg(depth: ReorgDepth) {
    let mut hub = hub();
    hub.observations.reorgs.record(depth);
    hub.pending_reorgs.record(depth);
}

/// What a running sync is doing (`checkpoint`, `range`), or `None` once it is
/// not doing it any more.
pub fn sync_phase(phase: Option<&'static str>) {
    hub().observations.sync_phase = phase;
}

/// The sync gate's state: `idle`, `syncing` or `synced`.
pub fn sync_gate(state: &'static str) {
    hub().observations.sync_gate = Some(state);
}

/// The head the network reports.
pub fn network_head(slot: u64) {
    hub().observations.network_head = Some(slot);
}

/// The highest slot range sync handed to the chain actor.
pub fn fetched_through(slot: u64) {
    let mut hub = hub();
    let current = hub.observations.fetched_through.unwrap_or(0);
    hub.observations.fetched_through = Some(current.max(slot));
}

/// A block this node imported itself (not a re-delivery): `beacon` says
/// which chain's latency scope it feeds.
pub fn block_imported(beacon: bool, import: ImportObservation) {
    let mut hub = hub();
    let now = Instant::now();
    hub.observations.blocks_imported = hub.observations.blocks_imported.saturating_add(1);
    if let Some(e2e) = import.e2e_ms {
        hub.imports.record(now, e2e);
        let scope = if beacon {
            LatencyScope::BeaconImport
        } else {
            LatencyScope::LeanImport
        };
        hub.sample(scope, e2e);
    }
    if let Some(cl) = import.cl_ms {
        hub.cl.record(now, cl);
    }
    if let Some(el_wait) = import.el_wait_ms {
        hub.el_wait.record(now, el_wait);
    }
    if let Some(new_payload) = import.new_payload_ms {
        hub.sample(LatencyScope::EngineNewPayload, new_payload);
        hub.observations.engine.new_payload_ms = Some(new_payload);
    }
    if let Some(verdict) = import.verdict {
        hub.observations.engine.verdict = Some(verdict);
        hub.observations.engine.reachable = Some(true);
    }
}

/// How many blocks are held from import now, waiting for a parent, their data
/// columns or a parent's payload.
pub fn report_pending_blocks(count: u64) {
    hub().observations.pending_blocks = Some(count);
}

/// An `engine_forkchoiceUpdated` round trip; `answered` is false when the
/// call failed before the execution client answered.
pub fn engine_forkchoice(millis: f64, answered: bool) {
    let mut hub = hub();
    if answered {
        hub.observations.engine.fcu_ms = Some(millis);
    }
    hub.observations.engine.reachable = Some(answered);
}

/// An Engine API call that got no answer.
pub fn engine_unreachable() {
    hub().observations.engine.reachable = Some(false);
}

/// Connected peers.
pub fn peers(total: usize, outbound: usize) {
    let mut hub = hub();
    hub.observations.peers.peers = Some(total);
    hub.observations.peers.outbound = Some(outbound);
}

/// Subscribed subnets and custodied columns.
pub fn subnets(att_subnets: usize, sync_subnets: usize, custody_columns: usize) {
    let mut hub = hub();
    hub.observations.peers.att_subnets = Some(att_subnets);
    hub.observations.peers.sync_subnets = Some(sync_subnets);
    hub.observations.peers.custody_columns = Some(custody_columns);
}

/// Custody columns no connected peer serves.
pub fn uncovered_columns(count: usize) {
    hub().observations.peers.uncovered_columns = Some(count);
}

/// A gossip message rejected by validation.
pub fn gossip_rejected() {
    let mut hub = hub();
    hub.observations.gossip_rejected = hub.observations.gossip_rejected.saturating_add(1);
}

/// The validator client's keys.
pub fn validator_keys(
    loaded: usize,
    resolved: Option<usize>,
    active: Option<usize>,
    withheld: usize,
) {
    let mut hub = hub();
    let validator = &mut hub.observations.validator;
    validator.loaded = Some(loaded);
    if resolved.is_some() {
        validator.resolved = resolved;
    }
    if active.is_some() {
        validator.active = active;
    }
    validator.withheld = Some(withheld);
}

/// The validator client's beacon nodes: how many are usable.
pub fn beacon_nodes(usable: usize, total: usize) {
    let mut hub = hub();
    hub.observations.validator.beacon_nodes_usable = Some(usable);
    hub.observations.validator.beacon_nodes_total = Some(total);
}

/// Whether the duty schedule covers the current epoch.
pub fn schedule_current(current: bool) {
    hub().observations.validator.schedule_current = Some(current);
}

/// Whether the last slashing-protection write succeeded.
pub fn slashing_write(ok: bool) {
    hub().observations.validator.slashing_write_ok = Some(ok);
}

/// Duties that ran at `slot`: attestations and proposals published, and
/// duties missed.
pub fn duties(slot: u64, attestations: u64, proposals: u64, missed: u64) {
    let mut hub = hub();
    let validator = &mut hub.observations.validator;
    validator.last_duty_slot = Some(validator.last_duty_slot.map_or(slot, |last| last.max(slot)));
    validator.attestations_published = validator
        .attestations_published
        .saturating_add(attestations);
    validator.proposals_published = validator.proposals_published.saturating_add(proposals);
    validator.missed = validator.missed.saturating_add(missed);
}

/// A latency sample of a validator-side scope (`attestation_publish`,
/// `remote_signer`).
pub fn latency(scope: LatencyScope, millis: f64) {
    hub().sample(scope, millis);
}

/// Everything observed so far, with the last minute's import percentiles.
pub fn snapshot() -> Observations {
    let mut hub = hub();
    let now = Instant::now();
    let import_summary = hub.imports.summary(now);
    let cl_p95_ms = hub.cl.p95_ms(now);
    let el_wait_p95_ms = hub.el_wait.p95_ms(now);
    let import_cells = hub.imports.samples(now);
    let observations = &mut hub.observations;
    observations.import_summary = import_summary;
    observations.cl_p95_ms = cl_p95_ms;
    observations.el_wait_p95_ms = el_wait_p95_ms;
    observations.import_cells = import_cells;
    observations.clone()
}

/// The latency samples reported since the last call, oldest first.
pub fn drain_latency_samples() -> Vec<(LatencyScope, f64)> {
    std::mem::take(&mut hub().pending).into()
}

/// The reorgs reported since the last call, every one of them, folded.
pub fn drain_reorg_depths() -> ReorgTally {
    std::mem::take(&mut hub().pending_reorgs)
}

/// How long the process has observed, for tests of the hub's clock.
pub fn observed_for() -> std::time::Duration {
    hub().origin.elapsed()
}

#[cfg(test)]
mod tests {
    use super::*;

    // One test, since the hub is process-wide and tests run in parallel.
    #[test]
    fn the_hub_keeps_the_latest_values_and_bounded_samples() {
        fork("fulu");
        clock(ClockObservation {
            slot: 100,
            epoch: Some(3),
            slot_ms: 12_000,
        });
        head(HeadObservation {
            slot: 99,
            root: "0xab".to_string(),
            ..HeadObservation::default()
        });
        let moved_at = snapshot().head_moved_at.expect("the head moved");
        head(HeadObservation {
            slot: 99,
            root: "0xab".to_string(),
            payload_status: Some("FULL"),
            ..HeadObservation::default()
        });
        assert_eq!(snapshot().head_moved_at, Some(moved_at), "same head");
        let _ = head_optimistic(false);
        assert!(head_optimistic(true), "a change");
        assert!(!head_optimistic(true), "the same again is no change");
        let _ = drain_reorg_depths();
        reorg(ReorgDepth::Exact(3));
        reorg(ReorgDepth::Unknown);
        reorg(ReorgDepth::Exact(1));
        sync_gate("synced");
        sync_phase(Some("range"));
        fetched_through(90);
        fetched_through(80);
        peers(40, 12);
        subnets(2, 0, 4);
        gossip_rejected();
        block_imported(
            true,
            ImportObservation {
                e2e_ms: Some(120.0),
                cl_ms: Some(80.0),
                el_wait_ms: Some(20.0),
                new_payload_ms: Some(60.0),
                verdict: Some("VALID"),
            },
        );
        assert_eq!(snapshot().pending_blocks, None, "not reported yet");
        report_pending_blocks(3);
        report_pending_blocks(1);
        engine_forkchoice(5.0, true);
        latency(LatencyScope::RemoteSigner, 15.0);
        latency(LatencyScope::RemoteSigner, f64::NAN);
        duties(100, 3, 1, 0);
        duties(99, 1, 0, 1);

        let seen = snapshot();
        assert_eq!(seen.fork, Some("fulu"));
        assert_eq!(seen.clock.unwrap().slot, 100);
        assert_eq!(seen.head.as_ref().unwrap().payload_status, Some("FULL"));
        assert_eq!(seen.optimistic, Some(true));
        assert_eq!(seen.reorgs.count, 3);
        // One reorg was not measured, so it may have gone deeper than 3.
        assert_eq!(seen.reorgs.deepest(), Some(ReorgDepth::LowerBound(3)));
        let drained = drain_reorg_depths();
        assert_eq!(
            (drained.count, drained.max_exact, drained.unknown),
            (3, Some(3), 1)
        );
        assert_eq!(drain_reorg_depths(), ReorgTally::default(), "drained once");
        assert_eq!(seen.sync_gate, Some("synced"));
        assert_eq!(seen.sync_phase, Some("range"));
        assert_eq!(seen.fetched_through, Some(90), "never goes back");
        assert_eq!(seen.peers.peers, Some(40));
        assert_eq!(seen.peers.custody_columns, Some(4));
        assert_eq!(seen.gossip_rejected, 1);
        assert_eq!(seen.blocks_imported, 1);
        assert_eq!(seen.pending_blocks, Some(1), "the latest count");
        assert_eq!(seen.import_summary.samples, 1);
        assert_eq!(seen.cl_p95_ms, Some(80.0));
        assert_eq!(seen.engine.verdict, Some("VALID"));
        assert_eq!(seen.engine.fcu_ms, Some(5.0));
        assert_eq!(seen.engine.reachable, Some(true));
        assert_eq!(seen.validator.last_duty_slot, Some(100));
        assert_eq!(seen.validator.attestations_published, 4);
        assert_eq!(seen.validator.missed, 1);

        let samples = drain_latency_samples();
        assert_eq!(
            samples,
            [
                (LatencyScope::BeaconImport, 120.0),
                (LatencyScope::EngineNewPayload, 60.0),
                (LatencyScope::RemoteSigner, 15.0),
            ]
        );
        assert!(drain_latency_samples().is_empty(), "drained once");
        for _ in 0..MAX_PENDING_SAMPLES + 10 {
            latency(LatencyScope::AttestationPublish, 1.0);
        }
        assert_eq!(drain_latency_samples().len(), MAX_PENDING_SAMPLES);
        engine_unreachable();
        assert_eq!(snapshot().engine.reachable, Some(false));
        assert!(observed_for() < std::time::Duration::from_secs(3_600));
    }

    #[test]
    fn the_deepest_reorg_is_exact_only_when_every_reorg_was_measured_exactly() {
        use ReorgDepth::{Exact, LowerBound, Unknown};
        let fold = |depths: &[ReorgDepth]| {
            let mut tally = ReorgTally::default();
            depths.iter().for_each(|depth| tally.record(*depth));
            tally.deepest()
        };
        assert_eq!(fold(&[]), None);
        assert_eq!(fold(&[Exact(2), Exact(5)]), Some(Exact(5)));
        // A bound below the deepest exact depth may still have gone deeper.
        assert_eq!(fold(&[Exact(5), LowerBound(2)]), Some(LowerBound(5)));
        assert_eq!(fold(&[Exact(5), LowerBound(7)]), Some(LowerBound(7)));
        assert_eq!(fold(&[Exact(5), Unknown]), Some(LowerBound(5)));
        assert_eq!(fold(&[Unknown, Unknown]), Some(Unknown));
        assert_eq!(fold(&[LowerBound(3)]), Some(LowerBound(3)));
        // Exact zero is a measurement, not a missing one.
        assert_eq!(fold(&[Exact(0)]), Some(Exact(0)));

        // Merging two tallies is folding all their reorgs.
        let mut first = ReorgTally::default();
        first.record(Exact(5));
        let mut second = ReorgTally::default();
        second.record(Unknown);
        first.merge(second);
        assert_eq!((first.count, first.deepest()), (2, Some(LowerBound(5))));
        // A tally keeps every reorg in constant memory: nothing is dropped.
        let mut many = ReorgTally::default();
        for depth in 0..100_000 {
            many.record(Exact(depth % 7));
        }
        many.record(LowerBound(1));
        assert_eq!((many.count, many.deepest()), (100_001, Some(LowerBound(6))));
    }
}
