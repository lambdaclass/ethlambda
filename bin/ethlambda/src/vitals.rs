//! The periodic vitals of `node`, `beacon` and `validator`: one lightweight
//! task that reads what the actors report ([`ethlambda_logging::observe`]) and
//!
//! - rewrites `<log.dir>/node_state.json` every [`STATE_INTERVAL`];
//! - logs a `Node status` heartbeat every [`HEARTBEAT_INTERVAL`] while the
//!   node is synced, a one-line `Sync status` every [`SYNC_STATUS_INTERVAL`]
//!   while it is not, and a status snapshot on `SIGUSR1` (`Ctrl+T`, `SIGINFO`,
//!   on macOS and the BSDs);
//! - answers `SIGUSR2` with a flight recorder dump taken after a fresh node
//!   state, once it owns the signal (before that, during a slow startup, the
//!   recorder's writer thread answers it);
//! - checks the data directory's volume every [`DISK_INTERVAL`]
//!   (`W-DISK-001`);
//! - opens and resolves the incidents that need a reading over time: no
//!   peers (`W-P2P-001`), finality or the head falling behind (`W-FIN-001`,
//!   `W-HEAD-001`), a stream of rejected gossip (`W-GOSSIP-001`), and no
//!   usable beacon node (`W-VAL-002`);
//! - runs the drift detectors (`A-PERF-001`, `A-MEM-001`, `A-SYNC-001`);
//! - keeps the terminal title on the slot and peers while synced, and logs a
//!   digest of each UTC day.
//!
//! None of it reads the store: every chain value comes from the hooks, so the
//! task never calls a lean-only accessor on a beacon store, never clones a
//! head state, and sees the same values whatever the log level and whether or
//! not anyone listens to the event stream.
//!
//! Under Shadow nothing here runs (see [`spawn`]): no task polls on its own
//! and no signal handler is installed. The node state is still written once
//! at startup and once at shutdown.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, Instant, SystemTime},
};

use ethlambda_logging::{
    AnomalyDetector, AnomalyReadings, DailyDigest, DiskAssessment, DiskHealth, DiskMonitor,
    IncidentAction, IncidentTracker, NodeMode, NodeVitals, OscProgress,
    anomaly::{SYNC_MIN_PEERS_BEACON, SYNC_MIN_PEERS_LEAN, SyncReading},
    current_rss_bytes, finalize_node_vitals,
    observe::{self, Observations, ReorgDepth, ReorgDepthKind},
    own_manual_dump_requests, query_disk_space, report_anomaly, request_manual_dump,
    set_terminal_progress, set_terminal_title,
    state::{
        ChainState, ElState, P2pState, PerfState, ResourcesState, SyncState, ValidatorDutiesState,
        ValidatorState,
    },
    take_flight_dump_request, take_status_request, update_node_vitals,
    widgets::render_sparkline,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// How often the task wakes: signals are answered within this.
const TICK: Duration = Duration::from_millis(250);
/// How often `node_state.json` is rewritten and the detectors read.
pub(crate) const STATE_INTERVAL: Duration = Duration::from_secs(10);
/// How often the heartbeat is logged while synced.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);
/// How often a node that is not synced logs where its chain stands.
const SYNC_STATUS_INTERVAL: Duration = Duration::from_secs(30);
/// How often the data directory's volume is checked.
const DISK_INTERVAL: Duration = Duration::from_secs(60);
/// How long the node may have no peer before `W-P2P-001` opens.
const ZERO_PEERS_THRESHOLD: Duration = Duration::from_secs(60);
/// How often the rejected-gossip count is read.
const GOSSIP_INTERVAL: Duration = Duration::from_secs(60);
/// Rejected gossip messages per [`GOSSIP_INTERVAL`] that open `W-GOSSIP-001`...
const GOSSIP_REJECTS_OPEN: u64 = 100;
/// ...and fewer than this resolve it.
const GOSSIP_REJECTS_RESOLVE: u64 = 10;
/// A sync whose head has not moved for this long is stalled.
const STALL_AFTER: Duration = Duration::from_secs(60);
/// Head-slot readings kept for the sync rate: a minute at one per
/// [`STATE_INTERVAL`].
const RATE_READINGS: usize = 7;

const PEERS_CODE: &str = "W-P2P-001";
const PEERS_SCOPE: &str = "peers";
const DISK_CODE: &str = "W-DISK-001";
const DISK_SCOPE: &str = "datadir";
const FINALITY_CODE: &str = "W-FIN-001";
const FINALITY_SCOPE: &str = "finality";
const HEAD_CODE: &str = "W-HEAD-001";
const HEAD_SCOPE: &str = "head";
const GOSSIP_CODE: &str = "W-GOSSIP-001";
const GOSSIP_SCOPE: &str = "gossip";
const BEACON_NODES_CODE: &str = "W-VAL-002";
const BEACON_NODES_SCOPE: &str = "beacon_nodes";

/// How far behind the wall clock a chain may fall before its incident opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LagLimits {
    /// `W-HEAD-001` opens past this many slots of head lag...
    pub(crate) head_slots: u64,
    /// ...and resolves at or below this many.
    pub(crate) head_resolve_slots: u64,
    /// `W-FIN-001`: beacon in epochs, lean in slots.
    pub(crate) finality: u64,
}

impl LagLimits {
    pub(crate) fn of(mode: NodeMode) -> Option<LagLimits> {
        match mode {
            NodeMode::Beacon => Some(LagLimits {
                head_slots: 4,
                head_resolve_slots: 2,
                finality: 4,
            }),
            NodeMode::Lean => Some(LagLimits {
                head_slots: 8,
                head_resolve_slots: 4,
                finality: 64,
            }),
            NodeMode::Validator => None,
        }
    }
}

/// What the task needs to know about the process.
pub(crate) struct VitalsConfig {
    pub(crate) mode: NodeMode,
    /// The data directory whose volume is checked; `None` skips the check.
    pub(crate) data_dir: Option<PathBuf>,
    /// The execution client: `external`, `embedded` or `disabled` (beacon only).
    pub(crate) el_mode: Option<&'static str>,
    /// The network, for the terminal title.
    pub(crate) network: String,
    /// The console uses ASCII glyphs.
    pub(crate) ascii: bool,
    /// When the process started.
    pub(crate) started: Instant,
}

/// The vitals of a running process: the task, or under Shadow only what the
/// final state needs. [`VitalsRun::stop`] writes that final state either way.
pub(crate) enum VitalsRun {
    Task {
        cancel: CancellationToken,
        handle: tokio::task::JoinHandle<Vitals>,
    },
    Off(Box<VitalsConfig>),
}

impl VitalsRun {
    /// Stops the task and writes the final node state, marked `stopped`, so no
    /// late update can overwrite it.
    pub(crate) async fn stop(self) {
        match self {
            VitalsRun::Task { cancel, handle } => {
                cancel.cancel();
                match handle.await {
                    Ok(mut vitals) => finalize_node_vitals(vitals.read(Instant::now())),
                    Err(error) => {
                        warn!(%error, "The vitals task failed; node_state.json is not final")
                    }
                }
            }
            VitalsRun::Off(config) => {
                finalize_node_vitals(Vitals::new(*config).read(Instant::now()));
            }
        }
    }
}

/// Starts the vitals task, unless `run` is false (Shadow, where nothing may
/// poll on its own).
pub(crate) fn spawn(config: VitalsConfig, run: bool) -> VitalsRun {
    if !run {
        return VitalsRun::Off(Box::new(config));
    }
    let cancel = CancellationToken::new();
    let stopped = cancel.clone();
    let handle = tokio::spawn(async move {
        // From now on SIGUSR2 is answered here, with a fresh node state; the
        // flight recorder's writer takes it back when the task ends.
        let _manual_dumps = own_manual_dump_requests();
        let mut vitals = Vitals::new(config);
        let mut interval = tokio::time::interval(TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = stopped.cancelled() => break,
                _ = interval.tick() => vitals.tick(Instant::now()),
            }
        }
        vitals
    });
    VitalsRun::Task { cancel, handle }
}

/// The terminal title of a synced node: the network, the slot, and the open
/// incidents or, without any, the peer count (when peers are counted).
pub(crate) fn synced_title(
    network: &str,
    slot: u64,
    peers: Option<usize>,
    active_incidents: usize,
    ascii: bool,
) -> String {
    let separator = if ascii { " | " } else { " · " };
    let mut title = format!("ethlambda ({network}){separator}slot {slot}");
    if active_incidents > 0 {
        let noun = if active_incidents == 1 {
            "alert"
        } else {
            "alerts"
        };
        title.push_str(&format!("{separator}{active_incidents} {noun}"));
    } else if let Some(peers) = peers {
        let noun = if peers == 1 { "peer" } else { "peers" };
        title.push_str(&format!("{separator}{peers} {noun}"));
    }
    title
}

/// Opens, updates or resolves `W-DISK-001` from `assessment`.
pub(crate) fn report_disk_health(
    incidents: &IncidentTracker,
    assessment: DiskAssessment,
    summary: &str,
    data_dir: &str,
) -> Option<IncidentAction> {
    let (level, message, hint) = match assessment.health {
        DiskHealth::Ok => {
            incidents.resolve(
                DISK_CODE,
                DISK_SCOPE,
                &format!("data directory volume at {summary}"),
            );
            return None;
        }
        DiskHealth::Warning => (
            "warning",
            format!("data directory volume at {summary}"),
            format!(
                "free space or grow the volume holding {data_dir} · run `ethlambda explain {DISK_CODE}`"
            ),
        ),
        DiskHealth::Critical => (
            "critical",
            format!("data directory volume almost full at {summary}"),
            format!(
                "critically low space: free space or grow the volume holding {data_dir} now, before writes fail · run `ethlambda explain {DISK_CODE}`"
            ),
        ),
    };
    Some(incidents.open_or_update(
        DISK_CODE,
        DISK_SCOPE,
        &format!("{level}_{}", assessment.reason),
        &message,
        &hint,
    ))
}

/// The chain section of the node state from the observations.
pub(crate) fn chain_state(observed: &Observations) -> ChainState {
    let clock = observed.clock;
    let head = observed.head.as_ref();
    let head_slot = head.map(|head| head.slot);
    let finalized = head.map(|head| head.finalized).unwrap_or_default();
    let justified = head.map(|head| head.justified).unwrap_or_default();
    let deepest_reorg = observed.reorgs.deepest();
    ChainState {
        slot: clock.map(|clock| clock.slot),
        epoch: clock.and_then(|clock| clock.epoch),
        slot_ms: clock.map(|clock| clock.slot_ms),
        head_slot,
        head_root: head.map(|head| head.root.clone()),
        head_lag_slots: clock
            .zip(head_slot)
            .map(|(clock, head)| clock.slot.saturating_sub(head)),
        justified_epoch: justified.epoch,
        justified_slot: justified.slot,
        finalized_epoch: finalized.epoch,
        finalized_slot: finalized.slot,
        finality_lag_epochs: clock
            .and_then(|clock| clock.epoch)
            .zip(finalized.epoch)
            .map(|(epoch, finalized)| epoch.saturating_sub(finalized)),
        finality_lag_slots: clock
            .zip(finalized.slot)
            .map(|(clock, finalized)| clock.slot.saturating_sub(finalized)),
        optimistic: observed.optimistic,
        payload_status: head
            .and_then(|head| head.payload_status)
            .map(str::to_string),
        reorgs_total: observed.reorgs.count,
        max_reorg_depth: deepest_reorg.and_then(ReorgDepth::measured),
        max_reorg_depth_kind: deepest_reorg.map(ReorgDepthKind::from),
    }
}

/// The heartbeat of a node whose sync gate says syncing: where its head and
/// checkpoints stand, how many blocks wait to be imported, and its peers. One
/// short line under the chain's own badge, so it lines up with the import rows
/// around it.
///
/// Nothing is logged before the gate first reports (startup, when nothing is
/// known to be behind yet), once it says synced (the status heartbeat takes
/// over), or before there is a head: until the anchor is installed the
/// checkpoint sync reports its own progress.
fn log_sync_status(mode: NodeMode, observed: &Observations) {
    if observed.sync_gate != Some("syncing") {
        return;
    }
    let chain = chain_state(observed);
    if chain.head_slot.is_none() {
        return;
    }
    info!(
        component = mode.as_str(),
        head = chain.head_slot,
        justified = chain.justified_slot,
        finalized = chain.finalized_slot,
        pending = observed.pending_blocks,
        peers = observed.peers.peers.map(|peers| peers as u64),
        "Sync status"
    );
}

/// What the node's sync is doing: what a running sync reports (`checkpoint`
/// while the anchor is fetched, `range` while a range session runs), else
/// `head` while the gate says syncing (following the head block by block),
/// `synced` once it says synced, and `idle` before the gate first reports.
pub(crate) fn sync_phase(observed: &Observations) -> &'static str {
    match (observed.sync_phase, observed.sync_gate) {
        (Some(phase), _) => phase,
        (None, Some("syncing")) => "head",
        (None, Some("synced")) => "synced",
        _ => "idle",
    }
}

/// How fast the head moved over the kept readings, in slots per second.
pub(crate) fn slots_per_sec(readings: &[(Instant, u64)]) -> Option<f64> {
    let (first_at, first) = *readings.first()?;
    let (last_at, last) = *readings.last()?;
    let elapsed = last_at.saturating_duration_since(first_at).as_secs_f64();
    (elapsed > 0.0 && last >= first).then(|| (last - first) as f64 / elapsed)
}

pub(crate) struct Vitals {
    config: VitalsConfig,
    incidents: &'static IncidentTracker,
    anomalies: AnomalyDetector,
    disk: DiskMonitor,
    digest: DailyDigest,
    /// Incidents opened per code when the day's digest started.
    opened_at_day_start: BTreeMap<&'static str, u64>,
    /// Blocks already counted into the digest.
    digested_blocks: u64,
    zero_peers_since: Option<Instant>,
    /// The rejected-gossip count at the last gossip check.
    gossip_rejected: Option<u64>,
    head_readings: Vec<(Instant, u64)>,
    next_state: Instant,
    next_heartbeat: Instant,
    next_sync_status: Instant,
    next_disk: Instant,
    next_gossip: Instant,
}

impl Vitals {
    fn new(config: VitalsConfig) -> Self {
        let now = Instant::now();
        let incidents = IncidentTracker::global();
        Self {
            config,
            incidents,
            anomalies: AnomalyDetector::new(),
            disk: DiskMonitor::default(),
            digest: DailyDigest::new(SystemTime::now()),
            opened_at_day_start: incidents.opened_counts(),
            digested_blocks: 0,
            zero_peers_since: None,
            gossip_rejected: None,
            head_readings: Vec::new(),
            next_state: now,
            next_heartbeat: now + HEARTBEAT_INTERVAL,
            next_sync_status: now + SYNC_STATUS_INTERVAL,
            next_disk: now,
            next_gossip: now + GOSSIP_INTERVAL,
        }
    }

    fn is_node(&self) -> bool {
        self.config.mode != NodeMode::Validator
    }

    fn tick(&mut self, now: Instant) {
        // Close a finished day before sampling anything that belongs to the new one.
        if let Some(completed) = self.digest.rollover_if_needed(SystemTime::now()) {
            completed.emit();
            self.opened_at_day_start = self.incidents.opened_counts();
        }
        if now >= self.next_disk {
            self.next_disk = now + DISK_INTERVAL;
            self.check_disk(now);
        }
        // The detectors run only here, once per state interval, so an extra
        // refresh (SIGUSR2) never counts as another reading.
        if now >= self.next_state {
            self.next_state = now + STATE_INTERVAL;
            let vitals = self.read(now);
            self.check_incidents(now, &vitals);
            self.check_anomalies(now, &vitals);
            update_node_vitals(vitals);
            if self.is_node() && self.synced(&observe::snapshot()) {
                self.update_terminal_chrome();
            }
        }
        if take_status_request() {
            self.emit_status(now, true);
        }
        if take_flight_dump_request() {
            // A fresh node state first: the dump carries it, and the periodic
            // one can be up to a state interval old.
            update_node_vitals(self.read(now));
            if !request_manual_dump() {
                warn!(
                    component = "node",
                    "SIGUSR2 received but no flight recorder dump was queued: it needs --log.dir and --log.flight-recorder-mb above 0, and at most 4 dumps can wait"
                );
            }
        }
        if now >= self.next_heartbeat {
            self.next_heartbeat = now + HEARTBEAT_INTERVAL;
            if self.synced(&observe::snapshot()) {
                self.emit_status(now, false);
            }
        }
        if now >= self.next_sync_status {
            self.next_sync_status = now + SYNC_STATUS_INTERVAL;
            if self.is_node() {
                log_sync_status(self.config.mode, &observe::snapshot());
            }
        }
    }

    /// Whether the process is in its steady state: a node whose sync gate
    /// says synced, or a validator client with a usable beacon node.
    fn synced(&self, observed: &Observations) -> bool {
        if self.is_node() {
            observed.sync_gate == Some("synced")
        } else {
            observed
                .validator
                .beacon_nodes_usable
                .is_none_or(|usable| usable > 0)
        }
    }

    /// Everything the node state reports, read now. Also feeds the latency
    /// samples reported since the last read to the detectors and the digest.
    fn read(&mut self, now: Instant) -> NodeVitals {
        let observed = observe::snapshot();
        for (scope, millis) in observe::drain_latency_samples() {
            self.anomalies.record_latency(scope, millis);
            if matches!(
                scope,
                ethlambda_logging::LatencyScope::BeaconImport
                    | ethlambda_logging::LatencyScope::LeanImport
            ) {
                self.digest.record_latency(millis);
            }
        }
        self.digest.record_blocks(
            observed
                .blocks_imported
                .saturating_sub(self.digested_blocks),
        );
        self.digested_blocks = observed.blocks_imported;
        // Every reorg since the last tick, folded with the depth kind the
        // chain actor measured (exact, a lower bound, or unknown): none is
        // dropped, however many.
        self.digest.record_reorgs(observe::drain_reorg_depths());
        if let Some(peers) = observed.peers.peers {
            self.digest.record_peers(peers);
        }

        let chain = chain_state(&observed);
        let sync = self.sync_state(now, &observed, &chain);
        let disk = self.disk.latest();
        let summary = observed.import_summary;
        NodeVitals {
            uptime_secs: now.saturating_duration_since(self.config.started).as_secs(),
            fork: observed.fork.map(str::to_string),
            chain,
            sync,
            el: self.config.el_mode.map(|mode| ElState {
                mode: mode.to_string(),
                connection: Some(
                    match observed.engine.reachable {
                        Some(true) => "ok",
                        Some(false) => "unreachable",
                        None => "unknown",
                    }
                    .to_string(),
                ),
                verdict: observed.engine.verdict.map(str::to_string),
                new_payload_ms: observed.engine.new_payload_ms,
                fcu_ms: observed.engine.fcu_ms,
            }),
            p2p: self.is_node().then_some(P2pState {
                peers: observed.peers.peers,
                outbound: observed.peers.outbound,
                att_subnets: observed.peers.att_subnets,
                sync_subnets: observed.peers.sync_subnets,
                custody_columns: observed.peers.custody_columns,
                uncovered_columns: observed.peers.uncovered_columns,
            }),
            validator: (!self.is_node()).then(|| {
                let validator = observed.validator;
                ValidatorState {
                    loaded: validator.loaded,
                    resolved: validator.resolved,
                    active: validator.active,
                    withheld: validator.withheld,
                    beacon_nodes_usable: validator.beacon_nodes_usable,
                    beacon_nodes_total: validator.beacon_nodes_total,
                    schedule_current: validator.schedule_current,
                    slashing_write_ok: validator.slashing_write_ok,
                    duties: ValidatorDutiesState {
                        last_slot: validator.last_duty_slot,
                        attestations_published: validator.attestations_published,
                        proposals_published: validator.proposals_published,
                        missed: validator.missed,
                    },
                }
            }),
            resources: ResourcesState {
                rss_bytes: current_rss_bytes(),
                disk_used_pct: disk.map(|space| space.used_pct),
                disk_available_bytes: disk.map(|space| space.available_bytes),
                disk_growth_bytes_per_day: self.disk.growth_bytes_per_day(),
                disk_runway_days: self.disk.runway_days(),
            },
            perf: PerfState {
                import_1m_samples: summary.samples,
                import_1m_p50_ms: summary.p50_ms,
                import_1m_p95_ms: summary.p95_ms,
                import_1m_p99_ms: summary.p99_ms,
                cl_1m_p95_ms: observed.cl_p95_ms,
                el_wait_1m_p95_ms: observed.el_wait_p95_ms,
                sparkline: summary
                    .avg_ms
                    .map(|_| render_sparkline(&observed.import_cells, self.config.ascii)),
            },
        }
    }

    /// The sync section: the gate, and while syncing, the head's rate toward
    /// the network's head and what it waits on when it does not move.
    fn sync_state(
        &mut self,
        now: Instant,
        observed: &Observations,
        chain: &ChainState,
    ) -> SyncState {
        let syncing = observed.sync_gate == Some("syncing");
        if let Some(head) = chain.head_slot {
            if self.head_readings.len() >= RATE_READINGS {
                self.head_readings.remove(0);
            }
            self.head_readings.push((now, head));
        }
        let target_slot = observed.network_head.or(chain.slot);
        let stalled = syncing
            && observed
                .head_moved_at
                .is_none_or(|moved| now.saturating_duration_since(moved) >= STALL_AFTER);
        let rate = syncing
            .then(|| slots_per_sec(&self.head_readings))
            .flatten();
        let eta_secs = rate
            .filter(|rate| *rate > 0.0)
            .zip(target_slot.zip(chain.head_slot))
            .map(|(rate, (target, head))| (target.saturating_sub(head) as f64 / rate) as u64);
        let waiting_for = stalled.then(|| {
            if observed.peers.peers == Some(0) {
                "peers"
            } else if observed.engine.reachable == Some(false) {
                "execution client"
            } else {
                "blocks from peers"
            }
            .to_string()
        });
        SyncState {
            gate: observed.sync_gate.map(str::to_string),
            phase: Some(sync_phase(observed).to_string()),
            stalled,
            target_slot: syncing.then_some(target_slot).flatten(),
            fetched_through: observed.fetched_through,
            slots_per_sec: rate,
            eta_secs,
            waiting_for,
        }
    }

    fn check_disk(&mut self, now: Instant) {
        let Some(data_dir) = &self.config.data_dir else {
            return;
        };
        let space = match query_disk_space(data_dir) {
            Ok(space) => space,
            Err(error) => {
                debug!(data_dir = %data_dir.display(), %error, "Could not read free disk space");
                return;
            }
        };
        self.disk.record(now, space);
        self.digest.record_disk(space.available_bytes);
        report_disk_health(
            self.incidents,
            self.disk.assess(),
            &self.disk.summary().unwrap_or_default(),
            &data_dir.display().to_string(),
        );
    }

    /// The incidents that need a reading over time.
    fn check_incidents(&mut self, now: Instant, vitals: &NodeVitals) {
        let observed = observe::snapshot();
        if self.is_node() {
            self.check_peers(now, observed.peers.peers);
            self.check_lags(&observed, &vitals.chain);
            if now >= self.next_gossip {
                self.next_gossip = now + GOSSIP_INTERVAL;
                self.check_gossip(observed.gossip_rejected);
            }
        } else {
            self.check_beacon_nodes(&observed);
        }
    }

    fn check_peers(&mut self, now: Instant, peers: Option<usize>) {
        match peers {
            None => {}
            Some(0) => {
                let since = *self.zero_peers_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= ZERO_PEERS_THRESHOLD {
                    self.incidents.open_or_update(
                        PEERS_CODE,
                        PEERS_SCOPE,
                        "zero",
                        "no connected peers for a minute",
                        "check --bootnodes, the network, and that --gossipsub-port and the discovery port are reachable · run `ethlambda explain W-P2P-001`",
                    );
                }
            }
            Some(peers) => {
                self.zero_peers_since = None;
                let noun = if peers == 1 { "peer" } else { "peers" };
                self.incidents.resolve(
                    PEERS_CODE,
                    PEERS_SCOPE,
                    &format!("{peers} {noun} connected"),
                );
            }
        }
    }

    fn check_lags(&self, observed: &Observations, chain: &ChainState) {
        let Some(limits) = LagLimits::of(self.config.mode) else {
            return;
        };
        // Lags are only news for a node that believes it is synced.
        if observed.sync_gate != Some("synced") {
            return;
        }
        if let Some(lag) = chain.head_lag_slots {
            if lag > limits.head_slots {
                self.incidents.open_or_update(
                    HEAD_CODE,
                    HEAD_SCOPE,
                    "behind",
                    &format!("head {lag} slots behind the wall clock while synced"),
                    "check import times, peers and the execution client · run `ethlambda explain W-HEAD-001`",
                );
            } else if lag <= limits.head_resolve_slots {
                self.incidents.resolve(
                    HEAD_CODE,
                    HEAD_SCOPE,
                    &format!("head {lag} slots behind the wall clock"),
                );
            }
        }
        let finality_lag = match self.config.mode {
            NodeMode::Beacon => chain.finality_lag_epochs,
            _ => chain.finality_lag_slots,
        };
        let unit = if self.config.mode == NodeMode::Beacon {
            "epochs"
        } else {
            "slots"
        };
        if let Some(lag) = finality_lag {
            if lag > limits.finality {
                self.incidents.open_or_update(
                    FINALITY_CODE,
                    FINALITY_SCOPE,
                    "stalled",
                    &format!("finalized checkpoint {lag} {unit} behind the wall clock"),
                    "compare finality with other nodes; on lean, one node must run --is-aggregator · run `ethlambda explain W-FIN-001`",
                );
            } else {
                self.incidents.resolve(
                    FINALITY_CODE,
                    FINALITY_SCOPE,
                    &format!("finalized checkpoint {lag} {unit} behind the wall clock"),
                );
            }
        }
    }

    fn check_gossip(&mut self, rejected: u64) {
        let Some(previous) = self.gossip_rejected.replace(rejected) else {
            return;
        };
        let in_window = rejected.saturating_sub(previous);
        if in_window >= GOSSIP_REJECTS_OPEN {
            self.incidents.open_or_update(
                GOSSIP_CODE,
                GOSSIP_SCOPE,
                "rejecting",
                &format!("{in_window} gossip messages rejected in the last minute"),
                "check the clock, the sync and the fork digest · run `ethlambda explain W-GOSSIP-001`",
            );
        } else if in_window < GOSSIP_REJECTS_RESOLVE {
            self.incidents.resolve(
                GOSSIP_CODE,
                GOSSIP_SCOPE,
                &format!("{in_window} gossip messages rejected in the last minute"),
            );
        }
    }

    fn check_beacon_nodes(&self, observed: &Observations) {
        let validator = observed.validator;
        match (validator.beacon_nodes_usable, validator.beacon_nodes_total) {
            (Some(0), Some(total)) if total > 0 => {
                self.incidents.open_or_update(
                    BEACON_NODES_CODE,
                    BEACON_NODES_SCOPE,
                    "none",
                    &format!("none of the {total} beacon nodes is usable"),
                    "check each beacon node's sync and reachability · run `ethlambda explain W-VAL-002`",
                );
            }
            (Some(usable), Some(total)) if usable > 0 => {
                self.incidents.resolve(
                    BEACON_NODES_CODE,
                    BEACON_NODES_SCOPE,
                    &format!("{usable} of {total} beacon nodes usable"),
                );
            }
            _ => {}
        }
    }

    /// Feeds this read to the drift detectors and opens, refreshes or resolves
    /// their incidents.
    fn check_anomalies(&mut self, now: Instant, vitals: &NodeVitals) {
        let observed = observe::snapshot();
        let min_peers = match self.config.mode {
            NodeMode::Lean => SYNC_MIN_PEERS_LEAN,
            _ => SYNC_MIN_PEERS_BEACON,
        };
        let readings = AnomalyReadings {
            synced: self.synced(&observed),
            rss_bytes: vitals.resources.rss_bytes,
            sync: SyncReading {
                active: self.is_node() && vitals.sync.gate.as_deref() == Some("syncing"),
                phase: vitals.sync.phase.as_deref(),
                head_slot: vitals.chain.head_slot,
                peers: observed.peers.peers,
                min_peers,
            },
        };
        for update in self.anomalies.evaluate(now, &readings) {
            report_anomaly(self.incidents, &update);
        }
    }

    /// Keeps the terminal title on the slot, peers and open incidents, and
    /// clears a progress bar the sync left. Repeating the current title writes
    /// nothing.
    fn update_terminal_chrome(&self) {
        set_terminal_progress(OscProgress::Clear);
        if !ethlambda_logging::active_osc_capabilities().title {
            return;
        }
        let observed = observe::snapshot();
        let Some(slot) = observed.head.as_ref().map(|head| head.slot) else {
            return;
        };
        set_terminal_title(&synced_title(
            &self.config.network,
            slot,
            observed.peers.peers,
            self.incidents.active_count(),
            self.config.ascii,
        ));
    }

    fn emit_status(&mut self, now: Instant, on_demand: bool) {
        let vitals = self.read(now);
        let chain = &vitals.chain;
        let sparkline = vitals.perf.sparkline.as_deref();
        let disk = self.disk.summary();
        macro_rules! status {
            ($message:literal) => {
                info!(
                    component = "node",
                    mode = self.config.mode.as_str(),
                    slot = chain.slot,
                    head_slot = chain.head_slot,
                    head_lag_slots = chain.head_lag_slots,
                    justified_slot = chain.justified_slot,
                    finalized_epoch = chain.finalized_epoch,
                    finalized_slot = chain.finalized_slot,
                    finality_lag_epochs = chain.finality_lag_epochs,
                    optimistic = chain.optimistic,
                    sync = vitals.sync.gate.as_deref(),
                    sync_phase = vitals.sync.phase.as_deref(),
                    peers = vitals
                        .p2p
                        .as_ref()
                        .and_then(|p2p| p2p.peers)
                        .map(|peers| peers as u64),
                    el = vitals.el.as_ref().and_then(|el| el.verdict.as_deref()),
                    import_p95_ms = vitals.perf.import_1m_p95_ms,
                    import_1m = sparkline,
                    validators = vitals
                        .validator
                        .as_ref()
                        .and_then(|validator| validator.loaded)
                        .map(|loaded| loaded as u64),
                    rss_bytes = vitals.resources.rss_bytes,
                    disk = disk.as_deref(),
                    active_incidents = self.incidents.active_count() as u64,
                    $message
                )
            };
        }
        if on_demand {
            status!("Status snapshot (on demand)");
        } else {
            status!("Node status");
        }
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_logging::{
        DiskSpace,
        observe::{CheckpointObservation, ClockObservation, HeadObservation},
    };

    use super::*;

    #[test]
    fn synced_title_shows_alerts_before_peers() {
        assert_eq!(
            synced_title("hoodi", 12, Some(40), 0, false),
            "ethlambda (hoodi) · slot 12 · 40 peers"
        );
        assert_eq!(
            synced_title("hoodi", 12, Some(1), 0, true),
            "ethlambda (hoodi) | slot 12 | 1 peer"
        );
        assert_eq!(
            synced_title("lean", 12, Some(40), 2, true),
            "ethlambda (lean) | slot 12 | 2 alerts"
        );
        assert_eq!(
            synced_title("lean", 12, None, 1, false),
            "ethlambda (lean) · slot 12 · 1 alert"
        );
    }

    #[test]
    fn a_low_disk_is_one_warning_incident_that_escalates_and_resolves() {
        let incidents = IncidentTracker::new(Duration::from_secs(300));
        let gib = 1024 * 1024 * 1024;
        let mut monitor = DiskMonitor::default();
        let now = Instant::now();
        monitor.record(now, DiskSpace::new(1_000 * gib, 20 * gib, 20 * gib));
        let opened = report_disk_health(&incidents, monitor.assess(), "98%", "/data");
        assert!(
            matches!(opened, Some(IncidentAction::Opened(_))),
            "{opened:?}"
        );
        monitor.record(now, DiskSpace::new(1_000 * gib, 2 * gib, 2 * gib));
        let critical = report_disk_health(&incidents, monitor.assess(), "99.8%", "/data");
        assert!(
            matches!(critical, Some(IncidentAction::Updated(_))),
            "{critical:?}"
        );
        monitor.record(now, DiskSpace::new(1_000 * gib, 500 * gib, 500 * gib));
        assert_eq!(
            report_disk_health(&incidents, monitor.assess(), "50%", "/data"),
            None
        );
        assert!(!incidents.is_active(DISK_CODE, DISK_SCOPE));
    }

    #[test]
    fn the_chain_section_follows_the_observations() {
        let observed = Observations {
            clock: Some(ClockObservation {
                slot: 1_000,
                epoch: Some(31),
                slot_ms: 12_000,
            }),
            head: Some(HeadObservation {
                slot: 994,
                root: format!("0x{}", "11".repeat(32)),
                justified: CheckpointObservation {
                    epoch: Some(29),
                    slot: Some(928),
                },
                finalized: CheckpointObservation {
                    epoch: Some(28),
                    slot: Some(896),
                },
                payload_status: Some("FULL"),
            }),
            reorgs: {
                let mut reorgs = ethlambda_logging::observe::ReorgTally::default();
                for _ in 0..3 {
                    reorgs.record(ethlambda_logging::observe::ReorgDepth::Exact(1));
                }
                reorgs.record(ethlambda_logging::observe::ReorgDepth::LowerBound(4));
                reorgs
            },
            ..Observations::default()
        };
        let chain = chain_state(&observed);
        assert_eq!(chain.head_lag_slots, Some(6));
        assert_eq!(chain.finality_lag_epochs, Some(3));
        assert_eq!(chain.finality_lag_slots, Some(104));
        assert_eq!(chain.payload_status.as_deref(), Some("FULL"));
        assert_eq!(chain.reorgs_total, 4);
        // The deepest, typed: a bound, since one reorg was only bounded.
        assert_eq!(chain.max_reorg_depth, Some(4));
        assert_eq!(chain.max_reorg_depth_kind, Some(ReorgDepthKind::LowerBound));
        // Nothing observed yet: nothing claimed.
        let empty = chain_state(&Observations::default());
        assert_eq!(empty.head_lag_slots, None);
        assert_eq!(
            (empty.max_reorg_depth, empty.max_reorg_depth_kind),
            (None, None)
        );
        assert_eq!(empty.finality_lag_epochs, None);
    }

    /// The lines a JSON log file holds after `log` ran under it, on this
    /// thread.
    fn logged_lines(log: impl FnOnce()) -> Vec<serde_json::Value> {
        let dir = tempfile::tempdir().unwrap();
        let config = ethlambda_logging::LogConfig {
            console_stream: ethlambda_logging::ConsoleStream::Stderr,
            dir: Some(std::fs::canonicalize(dir.path()).unwrap()),
            file_format: ethlambda_logging::FileLogFormat::Json,
            flight_recorder_mb: 0,
            ..ethlambda_logging::LogConfig::default()
        };
        let (dispatch, guards) = ethlambda_logging::LoggingBuilder::new(&config)
            .env_lookup(|_| None)
            .build()
            .into_dispatch();
        tracing::dispatcher::with_default(&dispatch, log);
        let file = guards.file_path().expect("a log file").to_path_buf();
        drop(guards);
        std::fs::read_to_string(file)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn a_syncing_node_logs_one_short_line_about_its_chain() {
        let mut observed = Observations {
            sync_gate: Some("syncing"),
            ..Observations::default()
        };
        observed.peers.peers = Some(42);
        // No anchor yet: the checkpoint sync reports for itself.
        assert!(logged_lines(|| log_sync_status(NodeMode::Beacon, &observed)).is_empty());

        observed.head = Some(HeadObservation {
            slot: 15_876_684,
            justified: CheckpointObservation {
                epoch: Some(496_146),
                slot: Some(15_876_672),
            },
            finalized: CheckpointObservation {
                epoch: Some(496_145),
                slot: Some(15_876_640),
            },
            ..HeadObservation::default()
        });
        observed.pending_blocks = Some(1);
        for (mode, component) in [(NodeMode::Beacon, "beacon"), (NodeMode::Lean, "lean")] {
            let lines = logged_lines(|| log_sync_status(mode, &observed));
            assert_eq!(lines.len(), 1, "{lines:#?}");
            assert_eq!(lines[0]["level"], "INFO");
            assert_eq!(lines[0]["component"], component);
            assert_eq!(lines[0]["message"], "Sync status");
            assert_eq!(
                lines[0]["fields"],
                serde_json::json!({
                    "head": 15_876_684u64,
                    "justified": 15_876_672u64,
                    "finalized": 15_876_640u64,
                    "pending": 1,
                    "peers": 42,
                })
            );
        }

        // Only while the gate says syncing: not before it first reports, as
        // at startup, and not once it says synced.
        for gate in [None, Some("synced")] {
            observed.sync_gate = gate;
            assert!(
                logged_lines(|| log_sync_status(NodeMode::Beacon, &observed)).is_empty(),
                "{gate:?}"
            );
        }
    }

    #[test]
    fn the_sync_phase_is_what_the_sync_reports_else_the_gate() {
        let phase = |reported, gate| {
            sync_phase(&Observations {
                sync_phase: reported,
                sync_gate: gate,
                ..Observations::default()
            })
        };
        assert_eq!(phase(Some("checkpoint"), None), "checkpoint");
        assert_eq!(phase(Some("range"), Some("syncing")), "range");
        assert_eq!(phase(None, Some("syncing")), "head");
        assert_eq!(phase(None, Some("synced")), "synced");
        assert_eq!(phase(None, Some("idle")), "idle");
        assert_eq!(phase(None, None), "idle");
    }

    #[test]
    fn lag_limits_are_per_chain() {
        let beacon = LagLimits::of(NodeMode::Beacon).unwrap();
        let lean = LagLimits::of(NodeMode::Lean).unwrap();
        assert_eq!((beacon.head_slots, beacon.finality), (4, 4));
        assert_eq!((lean.head_slots, lean.finality), (8, 64));
        assert!(beacon.head_resolve_slots < beacon.head_slots);
        assert!(LagLimits::of(NodeMode::Validator).is_none());
    }

    #[test]
    fn the_sync_rate_needs_two_readings_that_move_forward() {
        let start = Instant::now();
        assert_eq!(slots_per_sec(&[]), None);
        assert_eq!(slots_per_sec(&[(start, 10)]), None);
        let rate = slots_per_sec(&[(start, 10), (start + Duration::from_secs(10), 60)]);
        assert_eq!(rate, Some(5.0));
        assert_eq!(
            slots_per_sec(&[(start, 60), (start + Duration::from_secs(10), 10)]),
            None,
            "a head that went back"
        );
    }
}
