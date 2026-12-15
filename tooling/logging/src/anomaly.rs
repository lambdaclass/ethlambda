//! Online drift detectors: they learn the node's own normal from what the
//! vitals already read and report a sustained departure from it as an
//! anomaly incident (`A-` codes).
//!
//! - [`LatencyDrift`] (`A-PERF-001`), one per [`LatencyScope`]: beacon and lean
//!   block imports, `engine_newPayload`, attestation publication and remote
//!   signing. Each closes a window of its own samples once a minute, so no two
//!   readings share a sample, and compares the window's 95th percentile with a
//!   moving baseline of itself;
//! - [`RssGrowth`] (`A-MEM-001`): resident memory sampled once a minute, with a
//!   least-squares trend over the last hour;
//! - [`SyncThroughput`] (`A-SYNC-001`): how fast the head moves while the node
//!   syncs, against that sync phase's own baseline, while enough peers are
//!   connected for the chain the node follows.
//!
//! Each detector takes its readings and the instant explicitly, so tests run
//! them without sleeping. Each keeps a fixed amount of state (a latency window
//! at most [`LATENCY_WINDOW_CAPACITY`] samples, the memory ring at most
//! [`RSS_MAX_SAMPLES`]) and does constant work per reading. A baseline only
//! learns from readings that are not anomalous, so a sustained degradation
//! never becomes the new normal.
//!
//! [`AnomalyDetector`] runs them all on one set of readings and returns what
//! changed; [`report_anomaly`] turns each change into an incident (logged at
//! WARN, which also triggers a flight recorder dump on opening) and records
//! openings in `node_state.json`'s `recent_anomalies`.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use crate::{
    incident::{IncidentAction, IncidentTracker},
    state::record_node_anomaly,
};

/// Latency drift of one of the [`LatencyScope`]s.
pub const LATENCY_CODE: &str = "A-PERF-001";
/// Sustained resident memory growth.
pub const RSS_GROWTH_CODE: &str = "A-MEM-001";
pub const RSS_GROWTH_SCOPE: &str = "rss";
/// Sync throughput collapse while peers remain available.
pub const SYNC_THROUGHPUT_CODE: &str = "A-SYNC-001";
pub const SYNC_THROUGHPUT_SCOPE: &str = "sync_throughput";

/// Weight of a new reading in every baseline (exponentially weighted moving
/// average).
pub const BASELINE_ALPHA: f64 = 0.1;

/// A window with fewer samples says too little about latency. A minute holds
/// five of mainnet's 12-second blocks, or four when a slot is empty, so 4 is
/// what every synced beacon node sees.
pub const EXEC_MIN_SAMPLES: usize = 4;
/// Each window spans this long and is read once, when it closes: windows are
/// disjoint, so one slow block is one elevated reading.
pub const EXEC_SAMPLE_INTERVAL: Duration = Duration::from_secs(60);
/// Valid readings that form the latency baseline before any check.
pub const EXEC_WARMUP_READINGS: u32 = 5;
/// A reading at this multiple of the baseline (and at least
/// [`EXEC_TRIGGER_MIN_MS`]) is elevated.
pub const EXEC_TRIGGER_RATIO: f64 = 2.5;
pub const EXEC_TRIGGER_MIN_MS: f64 = 100.0;
/// While active, a reading below this multiple of the baseline (or below
/// [`EXEC_RESOLVE_MS`]) is healthy.
pub const EXEC_RESOLVE_RATIO: f64 = 1.5;
pub const EXEC_RESOLVE_MS: f64 = 80.0;
/// Consecutive elevated readings that open the anomaly, and consecutive
/// healthy ones that resolve it.
pub const EXEC_CONSECUTIVE_READINGS: u32 = 3;
/// Samples one window keeps for its percentile; a busier window keeps its
/// latest ones but counts every sample.
pub const LATENCY_WINDOW_CAPACITY: usize = 512;

/// One memory sample per this interval at most.
pub const RSS_SAMPLE_INTERVAL: Duration = Duration::from_secs(60);
/// Samples the ring keeps: a little over an hour at one a minute.
pub const RSS_MAX_SAMPLES: usize = 64;
/// Samples older than this leave the ring.
pub const RSS_MAX_AGE: Duration = Duration::from_secs(65 * 60);
/// The trend needs this much time and this many samples.
pub const RSS_MIN_SPAN: Duration = Duration::from_secs(30 * 60);
pub const RSS_MIN_SAMPLES: usize = 10;
/// Growth from the first sample to the last above this...
pub const RSS_MIN_GROWTH_BYTES: u64 = 256 * MIB;
/// ...at a least-squares slope above this...
pub const RSS_MIN_SLOPE_MIB_PER_HOUR: f64 = 50.0;
/// ...along a line that fits (coefficient of determination at least this)...
pub const RSS_MIN_R_SQUARED: f64 = 0.70;
/// ...with at least this share of the intervals between samples not going
/// down...
pub const RSS_MIN_RISING_SHARE: f64 = 0.70;
/// ...and no single interval holding more than this share of the growth: a
/// one-time allocation is a step, not a trend.
pub const RSS_MAX_STEP_SHARE: f64 = 0.5;
/// While active, the slope over the last [`RSS_RECENT_SAMPLES`] samples below
/// this means the growth stopped.
pub const RSS_RESOLVE_SLOPE_MIB_PER_HOUR: f64 = 10.0;
pub const RSS_RECENT_SAMPLES: usize = 10;
/// While active, memory this far below its peak means it was given back.
pub const RSS_RESOLVE_DROP_BYTES: u64 = 64 * MIB;
/// Consecutive calm samples that resolve the anomaly.
pub const RSS_RESOLVE_SAMPLES: u32 = 2;

/// The sync rate is measured over at least this long: range sync hands
/// blocks over a batch at a time, so a shorter span sees bursts and gaps.
pub const SYNC_SAMPLE_INTERVAL: Duration = Duration::from_secs(30);
/// Positive rate readings of a phase that form its baseline before any check.
pub const SYNC_WARMUP_READINGS: u32 = 3;
/// A rate below this share of the baseline has collapsed.
pub const SYNC_COLLAPSE_RATIO: f64 = 0.2;
/// While active, a rate at or above this share of the baseline has recovered.
pub const SYNC_RECOVERY_RATIO: f64 = 0.4;
/// Peers below which a slow beacon sync is a peer shortage (`W-P2P-001`,
/// `W-SYNC-001`), not this anomaly.
pub const SYNC_MIN_PEERS_BEACON: usize = 5;
/// The same floor for lean, whose devnets run a handful of nodes: one peer to
/// sync from is all a lean node can expect, so the beacon floor would keep
/// the anomaly from ever opening there.
pub const SYNC_MIN_PEERS_LEAN: usize = 1;
/// Consecutive collapsed readings that open the anomaly.
pub const SYNC_COLLAPSE_READINGS: u32 = 3;
/// Consecutive recovered readings that resolve it.
pub const SYNC_RECOVERY_READINGS: u32 = 2;

const MIB: u64 = 1024 * 1024;

const RSS_GROWTH_HINT: &str =
    "watch resources.rss_bytes in node_state.json · run `ethlambda explain A-MEM-001`";
const SYNC_THROUGHPUT_HINT: &str = "check disk throughput, CPU load and the peers serving range sync · run `ethlambda explain A-SYNC-001`";

/// What a detector asks its caller to do with its incident.
#[derive(Clone, Debug, PartialEq)]
pub enum AnomalyUpdate {
    /// The anomaly holds: open its incident, or refresh its summary.
    Active {
        code: &'static str,
        scope: &'static str,
        /// Stays the same while the anomaly lasts, so the incident logs an
        /// opening and reminders, not a line per reading.
        evidence_key: &'static str,
        summary: String,
        hint: &'static str,
    },
    /// The anomaly ended.
    Resolved {
        code: &'static str,
        scope: &'static str,
        resolution: String,
    },
}

/// Moves `baseline` toward `value` by [`BASELINE_ALPHA`].
fn ewma(baseline: f64, value: f64) -> f64 {
    baseline + BASELINE_ALPHA * (value - baseline)
}

/// `value` as a multiple of `baseline`, for summaries.
fn ratio(value: f64, baseline: f64) -> f64 {
    if baseline > 0.0 {
        value / baseline
    } else {
        f64::INFINITY
    }
}

/// Nearest-rank percentile of sorted samples.
fn nearest_rank(sorted: &[f64], percentile: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (percentile / 100.0 * sorted.len() as f64).ceil() as usize;
    sorted.get(rank.clamp(1, sorted.len()) - 1).copied()
}

/// What `A-PERF-001` watches. Each is its own incident scope, with its own
/// baseline: a slow signer must not hide behind fast imports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LatencyScope {
    /// A beacon block's import, end to end, imported here (not a re-delivery).
    BeaconImport,
    /// A lean block's import, end to end, imported here.
    LeanImport,
    /// The `engine_newPayload` round trip, retries included.
    EngineNewPayload,
    /// From a validator client's attestation duty to the node accepting it.
    AttestationPublish,
    /// One remote (Web3Signer) signature.
    RemoteSigner,
}

impl LatencyScope {
    pub const ALL: [LatencyScope; 5] = [
        LatencyScope::BeaconImport,
        LatencyScope::LeanImport,
        LatencyScope::EngineNewPayload,
        LatencyScope::AttestationPublish,
        LatencyScope::RemoteSigner,
    ];

    /// The incident scope.
    pub fn as_str(self) -> &'static str {
        match self {
            LatencyScope::BeaconImport => "beacon_import",
            LatencyScope::LeanImport => "lean_import",
            LatencyScope::EngineNewPayload => "engine_new_payload",
            LatencyScope::AttestationPublish => "attestation_publish",
            LatencyScope::RemoteSigner => "remote_signer",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            LatencyScope::BeaconImport | LatencyScope::LeanImport => {
                "check CPU, disk and memory load on the host and the cl_ms and el_wait_ms of recent imports · run `ethlambda explain A-PERF-001`"
            }
            LatencyScope::EngineNewPayload => {
                "check the execution client's load and disk, and its own logs · run `ethlambda explain A-PERF-001`"
            }
            LatencyScope::AttestationPublish => {
                "check the beacon node's load and the network path to it · run `ethlambda explain A-PERF-001`"
            }
            LatencyScope::RemoteSigner => {
                "check the remote signer's load, its database and the network path to it · run `ethlambda explain A-PERF-001`"
            }
        }
    }
}

/// `A-PERF-001` for one [`LatencyScope`]: each minute's window of samples,
/// read once as it closes, against a moving baseline of its 95th percentile.
#[derive(Clone, Debug)]
pub struct LatencyDrift {
    scope: LatencyScope,
    /// Samples of the open window, oldest first, at most
    /// [`LATENCY_WINDOW_CAPACITY`].
    window: VecDeque<f64>,
    /// Samples recorded in the open window, kept or not.
    window_samples: usize,
    /// When the window was last read.
    last_checked: Option<Instant>,
    baseline_ms: Option<f64>,
    baseline_readings: u32,
    elevated_readings: u32,
    healthy_readings: u32,
    active: bool,
}

impl LatencyDrift {
    pub fn new(scope: LatencyScope) -> Self {
        Self {
            scope,
            window: VecDeque::new(),
            window_samples: 0,
            last_checked: None,
            baseline_ms: None,
            baseline_readings: 0,
            elevated_readings: 0,
            healthy_readings: 0,
            active: false,
        }
    }

    pub fn scope(&self) -> LatencyScope {
        self.scope
    }

    /// Whether the anomaly is open.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// The learned baseline, once there is one.
    pub fn baseline_ms(&self) -> Option<f64> {
        self.baseline_ms
    }

    /// Adds a sample to the open window. A negative or non-finite one is
    /// ignored.
    pub fn record(&mut self, millis: f64) {
        if !millis.is_finite() || millis < 0.0 {
            return;
        }
        if self.window.len() >= LATENCY_WINDOW_CAPACITY {
            self.window.pop_front();
        }
        self.window.push_back(millis);
        self.window_samples += 1;
    }

    /// Closes the window at `now` if it is due (see [`Self::observe_reading`])
    /// and judges it; a window that is not due keeps filling. Every sample
    /// counts in exactly one reading.
    pub fn observe_window(&mut self, now: Instant, synced: bool) -> Option<AnomalyUpdate> {
        if !self.is_due(now) {
            return None;
        }
        let mut sorted: Vec<f64> = self.window.drain(..).collect();
        let samples = std::mem::take(&mut self.window_samples);
        sorted.sort_by(f64::total_cmp);
        self.observe_reading(now, synced, samples, nearest_rank(&sorted, 95.0))
    }

    fn is_due(&self, now: Instant) -> bool {
        self.last_checked
            .is_none_or(|last| now.saturating_duration_since(last) >= EXEC_SAMPLE_INTERVAL)
    }

    /// Takes one window's reading at `now`: `samples` with a 95th percentile
    /// of `p95_ms`. Only a call at least [`EXEC_SAMPLE_INTERVAL`] after the
    /// last reading is a reading. A reading taken while the node is not
    /// synced, of fewer than [`EXEC_MIN_SAMPLES`] samples, or with a negative
    /// or non-finite percentile teaches nothing and breaks any run of
    /// readings, so readings on either side of a gap never add up to a run.
    pub fn observe_reading(
        &mut self,
        now: Instant,
        synced: bool,
        samples: usize,
        p95_ms: Option<f64>,
    ) -> Option<AnomalyUpdate> {
        if !self.is_due(now) {
            return None;
        }
        self.last_checked = Some(now);
        let Some(p95) = p95_ms
            .filter(|p95| synced && samples >= EXEC_MIN_SAMPLES && p95.is_finite() && *p95 >= 0.0)
        else {
            self.elevated_readings = 0;
            self.healthy_readings = 0;
            return None;
        };
        let Some(baseline) = self.baseline_ms else {
            self.baseline_ms = Some(p95);
            self.baseline_readings = 1;
            return None;
        };
        if self.baseline_readings < EXEC_WARMUP_READINGS {
            self.baseline_ms = Some(ewma(baseline, p95));
            self.baseline_readings += 1;
            return None;
        }

        let elevated = p95 >= EXEC_TRIGGER_RATIO * baseline && p95 >= EXEC_TRIGGER_MIN_MS;
        if self.active {
            let healthy = p95 < EXEC_RESOLVE_RATIO * baseline || p95 < EXEC_RESOLVE_MS;
            if !healthy {
                self.healthy_readings = 0;
                return elevated.then(|| self.active_update(p95, baseline));
            }
            self.healthy_readings += 1;
            if self.healthy_readings < EXEC_CONSECUTIVE_READINGS {
                return None;
            }
            self.active = false;
            self.healthy_readings = 0;
            self.elevated_readings = 0;
            return Some(AnomalyUpdate::Resolved {
                code: LATENCY_CODE,
                scope: self.scope.as_str(),
                resolution: format!(
                    "{} p95 back to {p95:.1}ms (baseline {baseline:.1}ms)",
                    self.scope.as_str()
                ),
            });
        }
        if !elevated {
            self.elevated_readings = 0;
            // Only a reading that is not anomalous teaches the baseline.
            self.baseline_ms = Some(ewma(baseline, p95));
            return None;
        }
        self.elevated_readings += 1;
        if self.elevated_readings < EXEC_CONSECUTIVE_READINGS {
            return None;
        }
        self.active = true;
        self.healthy_readings = 0;
        Some(self.active_update(p95, baseline))
    }

    fn active_update(&self, p95: f64, baseline: f64) -> AnomalyUpdate {
        AnomalyUpdate::Active {
            code: LATENCY_CODE,
            scope: self.scope.as_str(),
            evidence_key: "elevated",
            summary: format!(
                "{} p95 drifted to {p95:.1}ms ({:.1}x baseline {baseline:.1}ms)",
                self.scope.as_str(),
                ratio(p95, baseline)
            ),
            hint: self.scope.hint(),
        }
    }
}

/// The least-squares trend of a run of memory samples.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RssTrend {
    pub samples: usize,
    pub span: Duration,
    pub slope_mib_per_hour: f64,
    /// Coefficient of determination of the fitted line; `0` for a flat run.
    pub r_squared: f64,
    /// Last sample minus first, in bytes; negative when memory went down.
    pub net_growth_bytes: i128,
    /// Share of the intervals between samples where memory did not go down.
    pub rising_share: f64,
    /// The largest single increase as a share of the net growth; `1` when
    /// there is no net growth.
    pub max_step_share: f64,
    pub last_bytes: u64,
}

impl RssTrend {
    /// The trend of `samples`, oldest first; `None` for fewer than two.
    pub fn of<'a>(samples: impl Iterator<Item = &'a (Instant, u64)> + Clone) -> Option<Self> {
        let mut points = samples.clone();
        let &(origin, first_bytes) = points.next()?;
        let mut count = 1usize;
        let (mut sum_x, mut sum_y) = (0.0, first_bytes as f64 / MIB as f64);
        let mut last = (origin, first_bytes);
        let (mut rising, mut max_step) = (0usize, 0u64);
        for &(at, bytes) in points {
            count += 1;
            sum_x += at.saturating_duration_since(origin).as_secs_f64() / 3_600.0;
            sum_y += bytes as f64 / MIB as f64;
            if bytes >= last.1 {
                rising += 1;
                max_step = max_step.max(bytes - last.1);
            }
            last = (at, bytes);
        }
        if count < 2 {
            return None;
        }
        let n = count as f64;
        let (mean_x, mean_y) = (sum_x / n, sum_y / n);
        let (mut sxx, mut syy, mut sxy) = (0.0, 0.0, 0.0);
        for &(at, bytes) in samples {
            let dx = at.saturating_duration_since(origin).as_secs_f64() / 3_600.0 - mean_x;
            let dy = bytes as f64 / MIB as f64 - mean_y;
            sxx += dx * dx;
            syy += dy * dy;
            sxy += dx * dy;
        }
        let slope_mib_per_hour = if sxx > 0.0 { sxy / sxx } else { 0.0 };
        let r_squared = if sxx > 0.0 && syy > 0.0 {
            (sxy * sxy / (sxx * syy)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let net_growth_bytes = i128::from(last.1) - i128::from(first_bytes);
        let max_step_share = if net_growth_bytes > 0 {
            max_step as f64 / net_growth_bytes as f64
        } else {
            1.0
        };
        Some(Self {
            samples: count,
            span: last.0.saturating_duration_since(origin),
            slope_mib_per_hour,
            r_squared,
            net_growth_bytes,
            rising_share: rising as f64 / (count - 1) as f64,
            max_step_share,
            last_bytes: last.1,
        })
    }

    /// Whether the trend is the sustained growth `A-MEM-001` reports.
    pub fn is_sustained_growth(&self) -> bool {
        self.span >= RSS_MIN_SPAN
            && self.samples >= RSS_MIN_SAMPLES
            && self.net_growth_bytes > i128::from(RSS_MIN_GROWTH_BYTES)
            && self.slope_mib_per_hour > RSS_MIN_SLOPE_MIB_PER_HOUR
            && self.r_squared >= RSS_MIN_R_SQUARED
            && self.rising_share >= RSS_MIN_RISING_SHARE
            && self.max_step_share <= RSS_MAX_STEP_SHARE
    }
}

/// `A-MEM-001`: resident memory sampled once a minute, with the trend of the
/// last hour.
#[derive(Clone, Debug, Default)]
pub struct RssGrowth {
    /// Oldest first, at most [`RSS_MAX_SAMPLES`].
    samples: VecDeque<(Instant, u64)>,
    active: bool,
    peak_bytes: u64,
    calm_samples: u32,
}

impl RssGrowth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the anomaly is open.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Samples in the ring.
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }

    /// Takes the resident memory read at `now`. Only one reading per
    /// [`RSS_SAMPLE_INTERVAL`] becomes a sample; the others, and `None` (where
    /// memory cannot be read), change nothing.
    pub fn observe(&mut self, now: Instant, rss_bytes: Option<u64>) -> Option<AnomalyUpdate> {
        let rss = rss_bytes?;
        if let Some(&(last, _)) = self.samples.back()
            && now.saturating_duration_since(last) < RSS_SAMPLE_INTERVAL
        {
            return None;
        }
        while let Some(&(oldest, _)) = self.samples.front()
            && (now.saturating_duration_since(oldest) > RSS_MAX_AGE
                || self.samples.len() >= RSS_MAX_SAMPLES)
        {
            self.samples.pop_front();
        }
        self.samples.push_back((now, rss));
        let trend = RssTrend::of(self.samples.iter())?;

        if !self.active {
            if !trend.is_sustained_growth() {
                return None;
            }
            self.active = true;
            self.peak_bytes = rss;
            self.calm_samples = 0;
            return Some(Self::active_update(&trend));
        }

        self.peak_bytes = self.peak_bytes.max(rss);
        let recent_start = self.samples.len().saturating_sub(RSS_RECENT_SAMPLES);
        let recent_slope = RssTrend::of(self.samples.range(recent_start..))
            .map_or(0.0, |recent| recent.slope_mib_per_hour);
        let given_back = rss.saturating_add(RSS_RESOLVE_DROP_BYTES) < self.peak_bytes;
        if recent_slope >= RSS_RESOLVE_SLOPE_MIB_PER_HOUR && !given_back {
            self.calm_samples = 0;
            return Some(Self::active_update(&trend));
        }
        self.calm_samples += 1;
        if self.calm_samples < RSS_RESOLVE_SAMPLES {
            return None;
        }
        self.active = false;
        self.calm_samples = 0;
        // A new anomaly needs a new trend: the growth just reported must not
        // reopen it as soon as the stop is out of the recent samples.
        self.samples.clear();
        self.samples.push_back((now, rss));
        let resolution = if given_back {
            format!(
                "RSS fell to {} MiB from a peak of {} MiB",
                rss / MIB,
                self.peak_bytes / MIB
            )
        } else {
            format!(
                "RSS growth stopped ({recent_slope:.1} MiB/h over the last {} samples, now {} MiB)",
                RSS_RECENT_SAMPLES.min(trend.samples),
                rss / MIB
            )
        };
        Some(AnomalyUpdate::Resolved {
            code: RSS_GROWTH_CODE,
            scope: RSS_GROWTH_SCOPE,
            resolution,
        })
    }

    fn active_update(trend: &RssTrend) -> AnomalyUpdate {
        AnomalyUpdate::Active {
            code: RSS_GROWTH_CODE,
            scope: RSS_GROWTH_SCOPE,
            evidence_key: "growing",
            summary: format!(
                "RSS grew {} MiB in {} min ({:.0} MiB/h, now {} MiB)",
                trend.net_growth_bytes / i128::from(MIB),
                trend.span.as_secs() / 60,
                trend.slope_mib_per_hour,
                trend.last_bytes / MIB
            ),
            hint: RSS_GROWTH_HINT,
        }
    }
}

/// `A-SYNC-001`: how fast the head moves while the node syncs, against the
/// current sync phase's own baseline, while enough peers are connected.
///
/// The rate is the change of the head slot over at least
/// [`SYNC_SAMPLE_INTERVAL`], so range sync's batches average out. The
/// baseline is learned from a sync that moves: a reading of zero before it
/// is learned (a sync that has not started moving) neither teaches it nor
/// counts toward its warmup. Once it is, a zero is what it says, the sync
/// rate collapsed all the way, and is judged like any collapse: with the
/// chain's peer floor connected it opens the anomaly after
/// [`SYNC_COLLAPSE_READINGS`] such readings. An open anomaly resolves once
/// the rate recovers, or at any reading once fewer than the chain's peer
/// floor remain (or peers are no longer counted): it only holds while peers
/// are available.
#[derive(Clone, Debug, Default)]
pub struct SyncThroughput {
    /// The phase being measured; `None` while not syncing.
    phase: Option<String>,
    /// The head slot and when it was read, at the last reading.
    last: Option<(u64, Instant)>,
    baseline: Option<f64>,
    baseline_readings: u32,
    collapsed_readings: u32,
    recovered_readings: u32,
    active: bool,
}

/// What the sync throughput detector reads.
#[derive(Clone, Copy, Debug, Default)]
pub struct SyncReading<'a> {
    /// The node is syncing (the sync gate says `syncing`).
    pub active: bool,
    /// What the sync is doing (`range`, `head`, ...); a change starts a new
    /// baseline.
    pub phase: Option<&'a str>,
    pub head_slot: Option<u64>,
    /// Connected peers; `None` when they are not counted.
    pub peers: Option<usize>,
    /// The chain's peer floor: [`SYNC_MIN_PEERS_BEACON`] or
    /// [`SYNC_MIN_PEERS_LEAN`].
    pub min_peers: usize,
}

impl SyncThroughput {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the anomaly is open.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// The current phase's baseline, in slots per second, once learned.
    pub fn baseline(&self) -> Option<f64> {
        self.baseline
    }

    /// Takes the sync at `now`.
    pub fn observe(&mut self, now: Instant, sync: &SyncReading<'_>) -> Option<AnomalyUpdate> {
        let phase = sync
            .active
            .then(|| sync.phase.unwrap_or("sync").to_string());
        if phase != self.phase {
            let was_active = self.active;
            *self = Self {
                phase,
                last: sync.head_slot.map(|slot| (slot, now)),
                ..Self::default()
            };
            return was_active.then(|| AnomalyUpdate::Resolved {
                code: SYNC_THROUGHPUT_CODE,
                scope: SYNC_THROUGHPUT_SCOPE,
                resolution: "sync phase changed or completed".to_string(),
            });
        }
        // No sync running: nothing to judge.
        self.phase.as_ref()?;

        if self.active
            && let Some(resolution) = peer_loss(sync.peers, sync.min_peers)
        {
            // The anomaly holds only while peers remain available, whether or
            // not the head moved.
            self.end_anomaly();
            return Some(AnomalyUpdate::Resolved {
                code: SYNC_THROUGHPUT_CODE,
                scope: SYNC_THROUGHPUT_SCOPE,
                resolution,
            });
        }
        let rate = self.rate(now, sync.head_slot)?;
        if !rate.is_finite() || rate < 0.0 {
            return None;
        }
        // Only a sync that moves teaches the baseline.
        let Some(baseline) = self.baseline.filter(|baseline| *baseline > 0.0) else {
            if rate > 0.0 {
                self.baseline = Some(rate);
                self.baseline_readings = 1;
            }
            return None;
        };
        if self.baseline_readings < SYNC_WARMUP_READINGS {
            if rate > 0.0 {
                self.baseline = Some(ewma(baseline, rate));
                self.baseline_readings += 1;
            }
            return None;
        }

        let collapsed = rate < SYNC_COLLAPSE_RATIO * baseline;
        let peers_available = sync.peers.is_some_and(|peers| peers >= sync.min_peers);
        if self.active {
            if rate < SYNC_RECOVERY_RATIO * baseline {
                self.recovered_readings = 0;
                return (collapsed && peers_available)
                    .then(|| self.active_update(rate, baseline, sync.peers));
            }
            self.recovered_readings += 1;
            if self.recovered_readings < SYNC_RECOVERY_READINGS {
                return None;
            }
            self.end_anomaly();
            return Some(AnomalyUpdate::Resolved {
                code: SYNC_THROUGHPUT_CODE,
                scope: SYNC_THROUGHPUT_SCOPE,
                resolution: format!(
                    "sync rate recovered to {rate:.2} slots/s (baseline {baseline:.2} slots/s)"
                ),
            });
        }
        if !collapsed {
            self.collapsed_readings = 0;
            // Only a rate that has not collapsed teaches the baseline.
            self.baseline = Some(ewma(baseline, rate));
            return None;
        }
        if !peers_available {
            // Slow for lack of peers: other codes report it.
            self.collapsed_readings = 0;
            return None;
        }
        self.collapsed_readings += 1;
        if self.collapsed_readings < SYNC_COLLAPSE_READINGS {
            return None;
        }
        self.active = true;
        self.recovered_readings = 0;
        Some(self.active_update(rate, baseline, sync.peers))
    }

    fn end_anomaly(&mut self) {
        self.active = false;
        self.collapsed_readings = 0;
        self.recovered_readings = 0;
    }

    /// Slots per second since the last reading, or `None` when there is no
    /// reading yet: less than [`SYNC_SAMPLE_INTERVAL`] since the last one, no
    /// head slot, or the phase's first. A head that went back (a reorg onto a
    /// shorter branch) becomes the new starting point.
    fn rate(&mut self, now: Instant, head_slot: Option<u64>) -> Option<f64> {
        let slot = head_slot?;
        let Some((last_slot, last_at)) = self.last else {
            self.last = Some((slot, now));
            return None;
        };
        let elapsed = now.saturating_duration_since(last_at);
        if slot < last_slot {
            self.last = Some((slot, now));
            return None;
        }
        if elapsed < SYNC_SAMPLE_INTERVAL {
            return None;
        }
        self.last = Some((slot, now));
        Some((slot - last_slot) as f64 / elapsed.as_secs_f64())
    }

    fn active_update(&self, rate: f64, baseline: f64, peers: Option<usize>) -> AnomalyUpdate {
        let phase = self.phase.as_deref().unwrap_or("sync");
        AnomalyUpdate::Active {
            code: SYNC_THROUGHPUT_CODE,
            scope: SYNC_THROUGHPUT_SCOPE,
            evidence_key: "collapsed",
            summary: format!(
                "sync rate fell to {rate:.2} slots/s ({:.0}% of baseline {baseline:.2} slots/s) in {phase} sync with {} peers",
                ratio(rate, baseline) * 100.0,
                peers.unwrap_or(0)
            ),
            hint: SYNC_THROUGHPUT_HINT,
        }
    }
}

/// Why an open sync throughput anomaly no longer holds for lack of peers:
/// fewer than `min_peers`, or peers not counted.
fn peer_loss(peers: Option<usize>, min_peers: usize) -> Option<String> {
    match peers {
        Some(peers) if peers >= min_peers => None,
        Some(peers) => Some(format!(
            "peers dropped to {peers}: a peer shortage (W-P2P-001, W-SYNC-001)"
        )),
        None => Some("peers are no longer counted".to_string()),
    }
}

/// One set of readings, as the vitals take them every 10 seconds.
#[derive(Clone, Copy, Debug, Default)]
pub struct AnomalyReadings<'a> {
    /// Whether the latency windows describe a synced node: imports while
    /// syncing are batch work, not the steady state the baseline learns.
    pub synced: bool,
    pub rss_bytes: Option<u64>,
    pub sync: SyncReading<'a>,
}

/// Every detector.
#[derive(Clone, Debug)]
pub struct AnomalyDetector {
    /// One per [`LatencyScope::ALL`], in that order.
    pub latency: Vec<LatencyDrift>,
    pub rss_growth: RssGrowth,
    pub sync_throughput: SyncThroughput,
}

impl Default for AnomalyDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl AnomalyDetector {
    pub fn new() -> Self {
        Self {
            latency: LatencyScope::ALL
                .into_iter()
                .map(LatencyDrift::new)
                .collect(),
            rss_growth: RssGrowth::new(),
            sync_throughput: SyncThroughput::new(),
        }
    }

    /// The latency detector of `scope`.
    pub fn latency(&self, scope: LatencyScope) -> &LatencyDrift {
        self.latency
            .iter()
            .find(|drift| drift.scope() == scope)
            .expect("one detector per scope")
    }

    /// Adds a sample to `scope`'s open window.
    pub fn record_latency(&mut self, scope: LatencyScope, millis: f64) {
        if let Some(drift) = self.latency.iter_mut().find(|drift| drift.scope() == scope) {
            drift.record(millis);
        }
    }

    /// Runs every detector on `readings` taken at `now`; returns what changed,
    /// at most one update per detector.
    pub fn evaluate(&mut self, now: Instant, readings: &AnomalyReadings<'_>) -> Vec<AnomalyUpdate> {
        let mut updates: Vec<AnomalyUpdate> = self
            .latency
            .iter_mut()
            .filter_map(|drift| drift.observe_window(now, readings.synced))
            .collect();
        updates.extend(self.rss_growth.observe(now, readings.rss_bytes));
        updates.extend(self.sync_throughput.observe(now, &readings.sync));
        updates
    }
}

/// Applies `update` to `incidents`: opens or refreshes the incident (logged at
/// WARN; an opening triggers a flight recorder dump and is recorded in the
/// node state's `recent_anomalies`), or resolves it. Returns what the tracker
/// did with an [`AnomalyUpdate::Active`].
pub fn report_anomaly(
    incidents: &IncidentTracker,
    update: &AnomalyUpdate,
) -> Option<IncidentAction> {
    match update {
        AnomalyUpdate::Active {
            code,
            scope,
            evidence_key,
            summary,
            hint,
        } => {
            let action = incidents.open_or_update(code, scope, evidence_key, summary, hint);
            if let IncidentAction::Opened(_) = action {
                record_node_anomaly(code, summary);
            }
            Some(action)
        }
        AnomalyUpdate::Resolved {
            code,
            scope,
            resolution,
        } => {
            incidents.resolve(code, scope, resolution);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);
    const MINUTE: Duration = Duration::from_secs(60);

    fn is_active_update(update: &Option<AnomalyUpdate>, code: &str) -> bool {
        matches!(update, Some(AnomalyUpdate::Active { code: found, .. }) if *found == code)
    }

    fn is_resolution(update: &Option<AnomalyUpdate>, code: &str) -> bool {
        matches!(update, Some(AnomalyUpdate::Resolved { code: found, .. }) if *found == code)
    }

    /// Readings a minute apart, as the latency windows close.
    struct Minutes(Instant);

    impl Minutes {
        fn new() -> Self {
            Self(Instant::now())
        }

        fn next(&mut self) -> Instant {
            self.0 += MINUTE;
            self.0
        }
    }

    /// A detector past its warmup with a baseline of `baseline_ms`, and the
    /// clock of its readings.
    fn warmed_exec(baseline_ms: f64) -> (LatencyDrift, Minutes) {
        let mut detector = LatencyDrift::new(LatencyScope::BeaconImport);
        let mut clock = Minutes::new();
        for _ in 0..EXEC_WARMUP_READINGS {
            assert_eq!(
                detector.observe_reading(clock.next(), true, 10, Some(baseline_ms)),
                None
            );
        }
        (detector, clock)
    }

    #[test]
    fn exec_warmup_absorbs_startup_noise_without_alarm() {
        let mut detector = LatencyDrift::new(LatencyScope::BeaconImport);
        let mut clock = Minutes::new();
        // Cold caches right after the sync: the first readings are slow.
        for p95 in [900.0, 700.0, 500.0, 60.0, 60.0] {
            assert_eq!(
                detector.observe_reading(clock.next(), true, 12, Some(p95)),
                None
            );
        }
        // The baseline learned the noise, so the same values do not alarm.
        for _ in 0..10 {
            assert_eq!(
                detector.observe_reading(clock.next(), true, 12, Some(600.0)),
                None
            );
        }
        assert!(!detector.is_active());
    }

    #[test]
    fn exec_unsynced_sparse_and_invalid_readings_teach_nothing_and_break_a_run() {
        let mut detector = LatencyDrift::new(LatencyScope::LeanImport);
        let mut clock = Minutes::new();
        for (synced, samples, p95) in [
            (false, 10, Some(50.0)),
            (true, EXEC_MIN_SAMPLES - 1, Some(50.0)),
            (true, 10, Some(f64::NAN)),
            (true, 10, Some(f64::INFINITY)),
            (true, 10, Some(-1.0)),
            (true, 10, None),
        ] {
            assert_eq!(
                detector.observe_reading(clock.next(), synced, samples, p95),
                None
            );
        }
        assert_eq!(detector.baseline_ms(), None, "nothing was learned");

        // A window that says nothing between elevated ones breaks their run,
        // so a slow block on each side of a gap never adds up to an anomaly.
        for gap in [
            (true, EXEC_MIN_SAMPLES - 1, Some(30.0)),
            (false, 10, Some(30.0)),
            (true, 10, None),
        ] {
            let (mut detector, mut clock) = warmed_exec(100.0);
            for _ in 0..2 {
                assert_eq!(
                    detector.observe_reading(clock.next(), true, 10, Some(300.0)),
                    None
                );
            }
            assert_eq!(
                detector.observe_reading(clock.next(), gap.0, gap.1, gap.2),
                None
            );
            assert_eq!(
                detector.observe_reading(clock.next(), true, 10, Some(300.0)),
                None
            );
            assert!(!detector.is_active(), "{gap:?}");
        }
    }

    #[test]
    fn exec_reads_each_window_once_a_minute() {
        let (mut detector, mut clock) = warmed_exec(50.0);
        let start = clock.next();
        // Readings sooner than a minute after the last are not readings.
        assert_eq!(detector.observe_reading(start, true, 10, Some(500.0)), None);
        for offset in [10, 20, 59] {
            assert_eq!(
                detector.observe_reading(start + offset * SECOND, true, 10, Some(500.0)),
                None
            );
        }
        assert_eq!(
            detector.observe_reading(start + MINUTE, true, 10, Some(500.0)),
            None
        );
        let opened = detector.observe_reading(start + 2 * MINUTE, true, 10, Some(500.0));
        assert!(is_active_update(&opened, LATENCY_CODE), "{opened:?}");
    }

    #[test]
    fn exec_drift_opens_after_three_elevated_readings_and_resolves_after_three_healthy() {
        let (mut detector, mut clock) = warmed_exec(50.0);
        assert_eq!(
            detector.observe_reading(clock.next(), true, 10, Some(200.0)),
            None
        );
        assert_eq!(
            detector.observe_reading(clock.next(), true, 10, Some(200.0)),
            None
        );
        let opened = detector.observe_reading(clock.next(), true, 10, Some(200.0));
        let Some(AnomalyUpdate::Active {
            scope,
            summary,
            evidence_key,
            ..
        }) = &opened
        else {
            panic!("expected an opening: {opened:?}");
        };
        assert_eq!(*scope, "beacon_import");
        assert_eq!(*evidence_key, "elevated");
        assert!(
            summary.starts_with("beacon_import p95 drifted to 200.0ms"),
            "{summary}"
        );
        assert!(detector.is_active());
        // Still elevated: the incident is refreshed.
        assert!(is_active_update(
            &detector.observe_reading(clock.next(), true, 10, Some(200.0)),
            LATENCY_CODE
        ));
        // Between healthy and elevated: nothing, and no healthy run.
        assert_eq!(
            detector.observe_reading(clock.next(), true, 10, Some(100.0)),
            None
        );
        assert!(detector.is_active());
        for _ in 0..EXEC_CONSECUTIVE_READINGS - 1 {
            assert_eq!(
                detector.observe_reading(clock.next(), true, 10, Some(50.0)),
                None
            );
        }
        let resolved = detector.observe_reading(clock.next(), true, 10, Some(50.0));
        assert!(is_resolution(&resolved, LATENCY_CODE), "{resolved:?}");
        assert!(!detector.is_active());
    }

    #[test]
    fn exec_baseline_never_learns_a_sustained_degradation() {
        let (mut detector, mut clock) = warmed_exec(50.0);
        for _ in 0..30 {
            detector.observe_reading(clock.next(), true, 10, Some(400.0));
        }
        assert!(detector.is_active());
        let baseline = detector.baseline_ms().unwrap();
        assert!((baseline - 50.0).abs() < 1e-9, "{baseline}");
    }

    #[test]
    fn exec_needs_both_the_ratio_and_the_absolute_floor() {
        // 3x a 20 ms baseline is only 60 ms: below the absolute floor.
        let (mut detector, mut clock) = warmed_exec(20.0);
        for _ in 0..10 {
            assert_eq!(
                detector.observe_reading(clock.next(), true, 10, Some(60.0)),
                None
            );
        }
        // 2x a 400 ms baseline is over the floor but under the ratio.
        let (mut detector, mut clock) = warmed_exec(400.0);
        for _ in 0..10 {
            assert_eq!(
                detector.observe_reading(clock.next(), true, 10, Some(800.0)),
                None
            );
        }
        assert!(!detector.is_active());
    }

    /// Seconds between mainnet slots.
    const SLOT_SECS: u64 = 12;
    /// Seconds between vitals ticks.
    const TICK_SECS: u64 = 10;

    /// Runs one scope the way the vitals do on mainnet: a block every
    /// [`SLOT_SECS`] from `phase` seconds in, recorded into the detector's
    /// open window, which every [`TICK_SECS`] tick offers to close, for
    /// `minutes`. `import_ms` gives the import time of the block at a second.
    /// Returns each update with the second it came at.
    fn run_mainnet(
        phase: u64,
        minutes: u64,
        import_ms: impl Fn(u64) -> f64,
    ) -> Vec<(u64, AnomalyUpdate)> {
        let start = Instant::now();
        let mut detector = LatencyDrift::new(LatencyScope::BeaconImport);
        let mut next_block = phase;
        let mut updates = Vec::new();
        for tick in (0..=minutes * 60).step_by(TICK_SECS as usize) {
            while next_block <= tick {
                detector.record(import_ms(next_block));
                next_block += SLOT_SECS;
            }
            let now = start + Duration::from_secs(tick);
            if let Some(update) = detector.observe_window(now, true) {
                updates.push((tick, update));
            }
        }
        updates
    }

    /// The windows `run_mainnet` closes, as (close second, holds a slow
    /// block): a window closing at second `c` holds the blocks after the
    /// previous close, up to and including `c`.
    fn mainnet_windows(phase: u64, minutes: u64, slow: impl Fn(u64) -> bool) -> Vec<(u64, bool)> {
        (1..=minutes)
            .map(|minute| {
                let close = minute * 60;
                let holds_slow = (phase..=close)
                    .step_by(SLOT_SECS as usize)
                    .filter(|block| *block > close - 60)
                    .any(&slow);
                (close, holds_slow)
            })
            .collect()
    }

    #[test]
    fn exec_one_slow_mainnet_block_never_opens_the_anomaly() {
        for phase in 0..SLOT_SECS {
            // A healthy 40 ms chain, and one 400 ms block ten minutes in.
            let slow = phase + SLOT_SECS * 50;
            let updates = run_mainnet(
                phase,
                20,
                |second| {
                    if second == slow { 400.0 } else { 40.0 }
                },
            );
            assert!(updates.is_empty(), "phase {phase}: {updates:?}");
        }
    }

    #[test]
    fn exec_windows_are_disjoint_so_a_sample_counts_once() {
        let start = Instant::now();
        let mut detector = LatencyDrift::new(LatencyScope::EngineNewPayload);
        let mut clock = start;
        // Warm up on five 40 ms windows.
        for _ in 0..=EXEC_WARMUP_READINGS {
            for _ in 0..5 {
                detector.record(40.0);
            }
            assert_eq!(detector.observe_window(clock, true), None);
            clock += MINUTE;
        }
        // One 400 ms sample: every later tick of the same minute leaves the
        // window alone, and the next window holds none of it.
        detector.record(400.0);
        for _ in 0..5 {
            detector.record(40.0);
        }
        for offset in [0, 10, 20, 30, 40, 50] {
            assert_eq!(detector.observe_window(clock + offset * SECOND, true), None);
        }
        for window in 1..=5 {
            for _ in 0..5 {
                detector.record(40.0);
            }
            assert_eq!(
                detector.observe_window(clock + window * MINUTE, true),
                None,
                "window {window}"
            );
        }
        assert!(!detector.is_active());
    }

    #[test]
    fn exec_three_slow_mainnet_minutes_open_and_three_healthy_minutes_resolve() {
        for phase in 0..SLOT_SECS {
            let slow = |second: u64| (600..780).contains(&second);
            let updates = run_mainnet(phase, 20, |second| if slow(second) { 300.0 } else { 40.0 });
            let windows = mainnet_windows(phase, 20, slow);
            let opens_at = windows
                .windows(EXEC_CONSECUTIVE_READINGS as usize)
                .find(|run| run.iter().all(|(_, slow)| *slow))
                .map(|run| run[run.len() - 1].0)
                .expect("three slow windows in a row");
            let resolves_at = windows
                .iter()
                .filter(|(close, _)| *close > opens_at)
                .collect::<Vec<_>>()
                .windows(EXEC_CONSECUTIVE_READINGS as usize)
                .find(|run| run.iter().all(|(_, slow)| !*slow))
                .map(|run| run[run.len() - 1].0)
                .expect("three healthy windows in a row");
            let opened = updates
                .iter()
                .find(|(_, update)| matches!(update, AnomalyUpdate::Active { .. }))
                .unwrap_or_else(|| panic!("phase {phase}: never opened: {updates:?}"));
            assert_eq!(opened.0, opens_at, "phase {phase}: {updates:?}");
            let (resolved_at, resolved) = updates.last().expect("updates");
            assert!(
                is_resolution(&Some(resolved.clone()), LATENCY_CODE),
                "phase {phase}: {updates:?}"
            );
            assert_eq!(*resolved_at, resolves_at, "phase {phase}");
        }
    }

    #[test]
    fn every_scope_has_its_own_detector_and_baseline() {
        let mut detector = AnomalyDetector::new();
        assert_eq!(detector.latency.len(), LatencyScope::ALL.len());
        let start = Instant::now();
        let mut opened = Vec::new();
        for minute in 0..=12u32 {
            for _ in 0..6 {
                detector.record_latency(LatencyScope::BeaconImport, 40.0);
                // The remote signer turns slow after the warmup.
                let signer = if minute > 6 { 900.0 } else { 30.0 };
                detector.record_latency(LatencyScope::RemoteSigner, signer);
            }
            let readings = AnomalyReadings {
                synced: true,
                ..AnomalyReadings::default()
            };
            for update in detector.evaluate(start + MINUTE * minute, &readings) {
                if let AnomalyUpdate::Active { scope, .. } = update {
                    opened.push(scope);
                }
            }
        }
        assert!(opened.contains(&"remote_signer"), "{opened:?}");
        assert!(!opened.contains(&"beacon_import"), "{opened:?}");
        assert!(detector.latency(LatencyScope::RemoteSigner).is_active());
        assert!(!detector.latency(LatencyScope::BeaconImport).is_active());
        let names: Vec<&str> = LatencyScope::ALL
            .iter()
            .map(|scope| scope.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "beacon_import",
                "lean_import",
                "engine_new_payload",
                "attestation_publish",
                "remote_signer"
            ]
        );
    }

    #[test]
    fn a_window_keeps_its_latest_samples_but_counts_every_one() {
        let mut detector = LatencyDrift::new(LatencyScope::AttestationPublish);
        for _ in 0..LATENCY_WINDOW_CAPACITY * 2 {
            detector.record(10.0);
        }
        detector.record(f64::NAN);
        detector.record(-1.0);
        assert_eq!(detector.window.len(), LATENCY_WINDOW_CAPACITY);
        assert_eq!(detector.window_samples, LATENCY_WINDOW_CAPACITY * 2);
        assert_eq!(detector.observe_window(Instant::now(), true), None);
        assert!(detector.window.is_empty());
        assert_eq!(detector.window_samples, 0);
        assert_eq!(detector.baseline_ms(), Some(10.0));
    }

    /// Feeds one sample a minute from `start`, one per value.
    fn feed_rss(
        detector: &mut RssGrowth,
        start: Instant,
        values_mib: impl IntoIterator<Item = u64>,
    ) -> Vec<Option<AnomalyUpdate>> {
        values_mib
            .into_iter()
            .enumerate()
            .map(|(minute, mib)| detector.observe(start + MINUTE * minute as u32, Some(mib * MIB)))
            .collect()
    }

    #[test]
    fn rss_steady_growth_opens_the_anomaly() {
        let mut detector = RssGrowth::new();
        let start = Instant::now();
        // 1 GiB growing 10 MiB a minute (600 MiB/h) with a small sawtooth.
        let values = (0..40u64).map(|minute| 1024 + minute * 10 + (minute % 3));
        let updates = feed_rss(&mut detector, start, values);
        let first = updates
            .iter()
            .position(|update| update.is_some())
            .expect("an anomaly");
        // Not before 30 minutes of samples and 256 MiB of growth.
        assert!(first >= 30, "opened after {first} minutes");
        match &updates[first] {
            Some(AnomalyUpdate::Active {
                code,
                evidence_key,
                summary,
                ..
            }) => {
                assert_eq!(*code, RSS_GROWTH_CODE);
                assert_eq!(*evidence_key, "growing");
                assert!(summary.starts_with("RSS grew "), "{summary}");
                assert!(summary.contains("MiB/h"), "{summary}");
            }
            other => panic!("expected an opening, got {other:?}"),
        }
        assert!(detector.is_active());
    }

    #[test]
    fn rss_one_time_step_never_opens_wherever_it_falls() {
        // A flat line with one 500 MiB allocation, at every position of a
        // full window: the line fits it well (a step at the middle has an R²
        // of 0.75) and no interval goes down, so only the step share stops it.
        for step_at in 1..RSS_MAX_SAMPLES as u64 {
            let mut detector = RssGrowth::new();
            let values = (0..RSS_MAX_SAMPLES as u64 + 10)
                .map(|minute| if minute < step_at { 1024 } else { 1524 });
            let updates = feed_rss(&mut detector, Instant::now(), values);
            assert!(
                updates.iter().all(Option::is_none),
                "step at minute {step_at} opened an anomaly"
            );
        }
    }

    #[test]
    fn rss_sawtooth_never_opens() {
        // Grows 60 MiB a minute for 10 minutes, then gives it all back.
        let mut detector = RssGrowth::new();
        let values = (0..200u64).map(|minute| 2048 + (minute % 11) * 60);
        let updates = feed_rss(&mut detector, Instant::now(), values);
        assert!(updates.iter().all(Option::is_none));
    }

    #[test]
    fn rss_samples_at_most_once_a_minute_and_keeps_a_bounded_ring() {
        let mut detector = RssGrowth::new();
        let start = Instant::now();
        for second in 0..600u32 {
            detector.observe(start + SECOND * second, Some(GIB));
        }
        assert_eq!(detector.sample_count(), 10);
        for minute in 10..500u32 {
            detector.observe(start + MINUTE * minute, Some(GIB));
        }
        assert_eq!(detector.sample_count(), RSS_MAX_SAMPLES);
        assert_eq!(detector.observe(start + MINUTE * 600, None), None);
        // After a long gap the old samples age out.
        detector.observe(start + MINUTE * 2_000, Some(GIB));
        assert_eq!(detector.sample_count(), 1);
    }

    const GIB: u64 = 1024 * MIB;

    #[test]
    fn rss_flattening_resolves_and_needs_a_new_trend_to_reopen() {
        let mut detector = RssGrowth::new();
        let start = Instant::now();
        let growth: Vec<u64> = (0..40).map(|minute| 1024 + minute * 10).collect();
        let top = *growth.last().expect("values");
        let flat = std::iter::repeat_n(top, 30);
        let updates = feed_rss(&mut detector, start, growth.into_iter().chain(flat));
        let resolved = updates
            .iter()
            .position(|update| is_resolution(update, RSS_GROWTH_CODE))
            .expect("resolved once flat");
        // The last 10 samples must be flat first, then two calm samples.
        assert!(
            (40..60).contains(&resolved),
            "resolved at minute {resolved}"
        );
        assert!(!detector.is_active());
        assert!(
            updates[resolved + 1..].iter().all(Option::is_none),
            "a resolved trend does not reopen"
        );
    }

    #[test]
    fn rss_giving_memory_back_resolves() {
        let mut detector = RssGrowth::new();
        let start = Instant::now();
        let growth = (0..40).map(|minute| 1024 + minute * 10);
        // Freed 200 MiB, then keeps growing at the old pace from there.
        let after = (0..5).map(|minute| 1224 + minute * 10);
        let updates = feed_rss(&mut detector, start, growth.chain(after));
        assert!(
            updates[40..]
                .iter()
                .any(|update| is_resolution(update, RSS_GROWTH_CODE)),
            "{updates:?}"
        );
    }

    /// A sync reading of `head_slot` in `phase` with `peers`, on beacon.
    fn syncing(phase: &str, head_slot: u64, peers: usize) -> SyncReading<'_> {
        SyncReading {
            active: true,
            phase: Some(phase),
            head_slot: Some(head_slot),
            peers: Some(peers),
            min_peers: SYNC_MIN_PEERS_BEACON,
        }
    }

    /// Readings [`SYNC_SAMPLE_INTERVAL`] apart.
    struct SyncClock(Instant);

    impl SyncClock {
        fn next(&mut self) -> Instant {
            self.0 += SYNC_SAMPLE_INTERVAL;
            self.0
        }
    }

    /// A detector past its warmup at 10 slots/s in `range` sync, its clock
    /// and the head slot it reached.
    fn warmed_sync() -> (SyncThroughput, SyncClock, u64) {
        let mut detector = SyncThroughput::new();
        let mut clock = SyncClock(Instant::now());
        let step = 10 * SYNC_SAMPLE_INTERVAL.as_secs();
        let mut head = 1_000;
        assert_eq!(detector.observe(clock.0, &syncing("range", head, 20)), None);
        for _ in 0..SYNC_WARMUP_READINGS {
            head += step;
            assert_eq!(
                detector.observe(clock.next(), &syncing("range", head, 20)),
                None
            );
        }
        let baseline = detector.baseline().expect("a baseline");
        assert!((baseline - 10.0).abs() < 1e-9, "{baseline}");
        (detector, clock, head)
    }

    #[test]
    fn sync_collapse_with_peers_opens_after_three_readings_and_recovery_resolves() {
        let (mut detector, mut clock, mut head) = warmed_sync();
        // 1 slot/s: a tenth of the baseline.
        let slow = SYNC_SAMPLE_INTERVAL.as_secs();
        for _ in 0..SYNC_COLLAPSE_READINGS - 1 {
            head += slow;
            assert_eq!(
                detector.observe(clock.next(), &syncing("range", head, 20)),
                None
            );
        }
        head += slow;
        let opened = detector.observe(clock.next(), &syncing("range", head, 20));
        let Some(AnomalyUpdate::Active { summary, .. }) = &opened else {
            panic!("expected an opening: {opened:?}");
        };
        assert!(
            summary.starts_with("sync rate fell to 1.00 slots/s (10% of baseline 10.00 slots/s) in range sync with 20 peers"),
            "{summary}"
        );
        // Recovery to 5 slots/s (half the baseline) twice resolves.
        let recovered = 5 * SYNC_SAMPLE_INTERVAL.as_secs();
        head += recovered;
        assert_eq!(
            detector.observe(clock.next(), &syncing("range", head, 20)),
            None
        );
        head += recovered;
        let resolved = detector.observe(clock.next(), &syncing("range", head, 20));
        assert!(
            is_resolution(&resolved, SYNC_THROUGHPUT_CODE),
            "{resolved:?}"
        );
        assert!(!detector.is_active());
    }

    #[test]
    fn a_sync_frozen_at_zero_with_peers_opens_and_resolves_on_peers_or_progress() {
        // Frozen with healthy peers: a full collapse, after as many readings
        // as any other.
        let (mut detector, mut clock, head) = warmed_sync();
        for _ in 0..SYNC_COLLAPSE_READINGS - 1 {
            assert_eq!(
                detector.observe(clock.next(), &syncing("range", head, 20)),
                None
            );
        }
        let opened = detector.observe(clock.next(), &syncing("range", head, 20));
        let Some(AnomalyUpdate::Active { summary, .. }) = &opened else {
            panic!("expected an opening: {opened:?}");
        };
        assert!(
            summary.starts_with("sync rate fell to 0.00 slots/s (0% of baseline 10.00 slots/s)"),
            "{summary}"
        );
        // Still frozen: it stays open; peers dropping resolves it.
        let still = detector.observe(clock.next(), &syncing("range", head, 20));
        assert!(
            matches!(still, Some(AnomalyUpdate::Active { .. })),
            "{still:?}"
        );
        let resolved = detector.observe(clock.next(), &syncing("range", head, 2));
        assert!(
            matches!(&resolved, Some(AnomalyUpdate::Resolved { resolution, .. }) if resolution.starts_with("peers dropped to 2")),
            "{resolved:?}"
        );

        // Frozen again, then moving at the baseline: resolved by progress.
        let (mut detector, mut clock, mut head) = warmed_sync();
        for _ in 0..SYNC_COLLAPSE_READINGS {
            detector.observe(clock.next(), &syncing("range", head, 20));
        }
        assert!(detector.is_active());
        let mut resolved = None;
        for _ in 0..SYNC_RECOVERY_READINGS {
            head += 10 * SYNC_SAMPLE_INTERVAL.as_secs();
            resolved = detector.observe(clock.next(), &syncing("range", head, 20));
        }
        assert!(
            matches!(&resolved, Some(AnomalyUpdate::Resolved { resolution, .. }) if resolution.starts_with("sync rate recovered")),
            "{resolved:?}"
        );
        assert!(!detector.is_active());
    }

    #[test]
    fn a_sync_that_has_not_moved_yet_learns_no_baseline() {
        let mut detector = SyncThroughput::new();
        let mut clock = SyncClock(Instant::now());
        let head = 1_000;
        for _ in 0..2 * SYNC_COLLAPSE_READINGS + SYNC_WARMUP_READINGS {
            assert_eq!(
                detector.observe(clock.next(), &syncing("range", head, 20)),
                None
            );
        }
        assert_eq!(detector.baseline(), None);
        assert!(!detector.is_active());
        // Zeros among the warmup readings neither teach nor count.
        let (mut detector, mut clock, head) = warmed_sync();
        let baseline = detector.baseline();
        detector.observe(clock.next(), &syncing("range", head, 3));
        assert_eq!(detector.baseline(), baseline);
        assert!(!detector.is_active(), "too few peers to blame the sync");
    }

    #[test]
    fn sync_readings_closer_than_the_interval_are_not_readings() {
        let (mut detector, clock, head) = warmed_sync();
        let start = clock.0;
        // A burst: the head jumps a batch in ten seconds, then sits still.
        for (offset, slot) in [(10, head + 64), (20, head + 64), (29, head + 64)] {
            assert_eq!(
                detector.observe(start + offset * SECOND, &syncing("range", slot, 20)),
                None
            );
        }
        // A head that went back starts over instead of reading a negative rate.
        assert_eq!(
            detector.observe(start + MINUTE, &syncing("range", head - 5, 20)),
            None
        );
        assert!(!detector.is_active());
    }

    #[test]
    fn sync_phase_switch_resets_the_baseline_without_alarm() {
        let (mut detector, mut clock, head) = warmed_sync();
        // Head sync after range sync: far slower, and its own baseline.
        assert_eq!(
            detector.observe(clock.next(), &syncing("head", head, 20)),
            None
        );
        assert_eq!(detector.baseline(), None);
        let mut slot = head;
        for _ in 0..10 {
            slot += 3;
            assert_eq!(
                detector.observe(clock.next(), &syncing("head", slot, 20)),
                None
            );
        }
        assert!(!detector.is_active());
    }

    /// A detector with an open anomaly, its clock and head slot.
    fn collapsed_sync() -> (SyncThroughput, SyncClock, u64) {
        let (mut detector, mut clock, mut head) = warmed_sync();
        for _ in 0..SYNC_COLLAPSE_READINGS {
            head += 1;
            detector.observe(clock.next(), &syncing("range", head, 20));
        }
        assert!(detector.is_active());
        (detector, clock, head)
    }

    #[test]
    fn sync_phase_switch_or_completion_resolves_an_open_anomaly() {
        let (mut detector, mut clock, head) = collapsed_sync();
        let resolved = detector.observe(clock.next(), &syncing("head", head, 20));
        assert!(
            is_resolution(&resolved, SYNC_THROUGHPUT_CODE),
            "{resolved:?}"
        );

        let (mut detector, mut clock, head) = collapsed_sync();
        let done = SyncReading {
            active: false,
            ..syncing("range", head, 20)
        };
        let resolved = detector.observe(clock.next(), &done);
        assert!(
            is_resolution(&resolved, SYNC_THROUGHPUT_CODE),
            "{resolved:?}"
        );
        assert_eq!(detector.observe(clock.next(), &done), None);
    }

    #[test]
    fn sync_collapse_with_few_peers_is_not_this_anomaly() {
        let (mut detector, mut clock, mut head) = warmed_sync();
        for _ in 0..10 {
            head += 1;
            assert_eq!(
                detector.observe(
                    clock.next(),
                    &syncing("range", head, SYNC_MIN_PEERS_BEACON - 1)
                ),
                None
            );
        }
        assert!(!detector.is_active());
    }

    #[test]
    fn sync_peers_dropping_resolves_an_open_anomaly() {
        let (mut detector, mut clock, head) = collapsed_sync();
        let resolved = detector.observe(clock.next(), &syncing("range", head + 1, 2));
        let Some(AnomalyUpdate::Resolved { resolution, .. }) = &resolved else {
            panic!("expected a resolution: {resolved:?}");
        };
        assert!(resolution.starts_with("peers dropped to 2"), "{resolution}");
        let uncounted = SyncReading {
            peers: None,
            ..syncing("range", head + 2, 20)
        };
        let (mut detector, mut clock, _) = collapsed_sync();
        assert!(is_resolution(
            &detector.observe(clock.next(), &uncounted),
            SYNC_THROUGHPUT_CODE
        ));
    }

    #[test]
    fn sync_peer_loss_resolves_an_open_anomaly_while_progress_is_frozen() {
        let (mut detector, clock, head) = collapsed_sync();
        // The head has not moved, and not even a sample interval passed: the
        // rate says nothing, yet losing the peers ends the anomaly at once.
        let frozen = clock.0 + SECOND;
        let resolved = detector.observe(frozen, &syncing("range", head, 0));
        assert!(
            is_resolution(&resolved, SYNC_THROUGHPUT_CODE),
            "{resolved:?}"
        );
        assert!(!detector.is_active());
        // And without a head slot at all.
        let (mut detector, clock, _) = collapsed_sync();
        let no_head = SyncReading {
            head_slot: None,
            ..syncing("range", 0, 1)
        };
        assert!(is_resolution(
            &detector.observe(clock.0 + SECOND, &no_head),
            SYNC_THROUGHPUT_CODE
        ));
    }

    #[test]
    fn a_lean_devnet_with_one_peer_can_open_the_anomaly() {
        let lean = |head_slot, peers| SyncReading {
            active: true,
            phase: Some("range"),
            head_slot: Some(head_slot),
            peers: Some(peers),
            min_peers: SYNC_MIN_PEERS_LEAN,
        };
        let mut detector = SyncThroughput::new();
        let mut clock = SyncClock(Instant::now());
        let mut head = 0;
        detector.observe(clock.0, &lean(head, 1));
        for _ in 0..=SYNC_WARMUP_READINGS {
            head += 300;
            detector.observe(clock.next(), &lean(head, 1));
        }
        let mut opened = None;
        for _ in 0..SYNC_COLLAPSE_READINGS {
            head += 3;
            opened = detector.observe(clock.next(), &lean(head, 1));
        }
        assert!(
            is_active_update(&opened, SYNC_THROUGHPUT_CODE),
            "{opened:?}"
        );
        // The beacon floor would have kept a one-peer node out.
        assert!(peer_loss(Some(1), SYNC_MIN_PEERS_BEACON).is_some());
        assert!(peer_loss(Some(1), SYNC_MIN_PEERS_LEAN).is_none());
    }

    #[test]
    fn the_detector_runs_every_detector_on_one_set_of_readings() {
        let mut detector = AnomalyDetector::new();
        let start = Instant::now();
        let readings = AnomalyReadings {
            synced: true,
            rss_bytes: Some(1 << 30),
            sync: SyncReading {
                active: true,
                phase: Some("range"),
                head_slot: Some(10),
                peers: Some(20),
                min_peers: SYNC_MIN_PEERS_BEACON,
            },
        };
        assert!(detector.evaluate(start, &readings).is_empty());
        assert_eq!(detector.rss_growth.sample_count(), 1);
        assert!(!detector.sync_throughput.is_active());
    }

    #[test]
    fn reporting_opens_and_resolves_the_incident() {
        let tracker = IncidentTracker::new(Duration::from_secs(300));
        let update = AnomalyUpdate::Active {
            code: LATENCY_CODE,
            scope: "beacon_import",
            evidence_key: "elevated",
            summary: "beacon_import p95 drifted to 400.0ms".to_string(),
            hint: "hint",
        };
        assert!(matches!(
            report_anomaly(&tracker, &update),
            Some(IncidentAction::Opened(_))
        ));
        assert!(tracker.is_active(LATENCY_CODE, "beacon_import"));
        assert!(matches!(
            report_anomaly(&tracker, &update),
            Some(IncidentAction::Suppressed(_))
        ));
        let resolved = AnomalyUpdate::Resolved {
            code: LATENCY_CODE,
            scope: "beacon_import",
            resolution: "back".to_string(),
        };
        assert_eq!(report_anomaly(&tracker, &resolved), None);
        assert!(!tracker.is_active(LATENCY_CODE, "beacon_import"));
    }
}
