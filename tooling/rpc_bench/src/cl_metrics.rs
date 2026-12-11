//! Consensus and execution client isolation monitor.
//!
//! Scrapes the consensus client's Prometheus endpoint (and optionally the execution
//! client's) at the edges of each step and every few seconds in between, and reports
//! what block import, head computation and Engine API calls looked like while the load
//! ran. Degradation of the node's consensus duties under RPC load shows up here.
//!
//! Two metric layouts are understood ([`ClProfile`]):
//! - `ethlambda`: `lean_block_import_phase_seconds{phase,source}` (the `total` phase is
//!   whole imports; every phase is kept), `lean_beacon_head_compute_time_seconds`,
//!   `lean_engine_new_payload_seconds`, `lean_head_slot` and
//!   `lean_latest_finalized_slot` (a slot);
//! - `beacon`: the widely used `beacon_block_processing_seconds` (with its
//!   `beacon_block_processing_<phase>_seconds` siblings as phases),
//!   `beacon_fork_choice_seconds`, `execution_layer_request_times{method="new_payload"}`,
//!   `beacon_head_slot` and `beacon_head_state_finalized_epoch` (an epoch).
//!
//! `auto` picks whichever layout the scrape carries. The execution client side reads
//! `rpc_request_duration_seconds{namespace="engine"}`, `rpc_requests_total` and
//! `process_resident_memory_bytes`.
//!
//! Histogram buckets are coarse, so means are exact but percentiles are interpolated
//! within a bucket, the way Prometheus' `histogram_quantile` does.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::beacon::BeaconClient;

const RSS_METRIC: &str = "process_resident_memory_bytes";

const LEAN_IMPORT: &str = "lean_block_import_phase_seconds";
const LEAN_HEAD_COMPUTE: &str = "lean_beacon_head_compute_time_seconds";
const LEAN_NEW_PAYLOAD: &str = "lean_engine_new_payload_seconds";
const LEAN_HEAD_SLOT: &str = "lean_head_slot";
const LEAN_FINALIZED_SLOT: &str = "lean_latest_finalized_slot";

const BEACON_IMPORT: &str = "beacon_block_processing_seconds";
const BEACON_PHASE_PREFIX: &str = "beacon_block_processing_";
const BEACON_FORK_CHOICE: &str = "beacon_fork_choice_seconds";
const BEACON_EL_REQUESTS: &str = "execution_layer_request_times";
const BEACON_HEAD_SLOT: &str = "beacon_head_slot";
const BEACON_FINALIZED_EPOCH: &str = "beacon_head_state_finalized_epoch";

const EL_DURATION: &str = "rpc_request_duration_seconds";
const EL_REQUESTS: &str = "rpc_requests_total";
const EL_NEW_PAYLOAD_PREFIX: &str = "engine_newPayload";
const EL_FORKCHOICE_PREFIX: &str = "engine_forkchoiceUpdated";

/// Which metric layout a consensus client exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ClProfile {
    /// Detect from the scrape.
    #[default]
    Auto,
    Ethlambda,
    Beacon,
    /// Neither layout found: only memory is read. A detection result, not an option.
    #[value(skip)]
    Unknown,
}

/// A cumulative histogram: `(upper bound, cumulative count)` sorted by bound.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Cumulative {
    pub buckets: Vec<(f64, f64)>,
    pub sum: f64,
    pub count: f64,
}

impl Cumulative {
    fn add_bucket(&mut self, le: f64, count: f64) {
        match self.buckets.iter_mut().find(|(bound, _)| *bound == le) {
            Some(bucket) => bucket.1 += count,
            None => {
                self.buckets.push((le, count));
                self.buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
            }
        }
    }

    fn add_sample(&mut self, suffix: &str, le: Option<f64>, value: f64) {
        match (suffix, le) {
            ("_bucket", Some(le)) => self.add_bucket(le, value),
            ("_sum", _) => self.sum += value,
            ("_count", _) => self.count += value,
            _ => {}
        }
    }

    /// `self - before`, for counters that only grow. A restart between scrapes resets
    /// them; then the later snapshot alone is the best available delta.
    pub fn minus(&self, before: &Cumulative) -> Cumulative {
        if self.count < before.count {
            return self.clone();
        }
        let buckets = self
            .buckets
            .iter()
            .map(|(le, count)| {
                let earlier = before
                    .buckets
                    .iter()
                    .find(|(bound, _)| bound == le)
                    .map_or(0.0, |b| b.1);
                (*le, (count - earlier).max(0.0))
            })
            .collect();
        Cumulative {
            buckets,
            sum: (self.sum - before.sum).max(0.0),
            count: self.count - before.count,
        }
    }

    /// Interpolated quantile in seconds; `None` without observations. A quantile that
    /// falls in the `+Inf` bucket reports the highest finite bound.
    pub fn quantile(&self, q: f64) -> Option<f64> {
        if self.count <= 0.0 {
            return None;
        }
        let rank = q.clamp(0.0, 1.0) * self.count;
        let mut lower_bound = 0.0;
        let mut lower_count = 0.0;
        for (le, cumulative) in &self.buckets {
            if *cumulative >= rank {
                if le.is_infinite() {
                    return Some(lower_bound);
                }
                let in_bucket = cumulative - lower_count;
                if in_bucket <= 0.0 {
                    return Some(*le);
                }
                return Some(lower_bound + (le - lower_bound) * (rank - lower_count) / in_bucket);
            }
            if le.is_finite() {
                lower_bound = *le;
            }
            lower_count = *cumulative;
        }
        Some(lower_bound)
    }
}

/// One parsed exposition line.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

impl Sample {
    pub fn label(&self, key: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn le(&self) -> Option<f64> {
        self.label("le").and_then(parse_float)
    }
}

fn parse_float(text: &str) -> Option<f64> {
    match text {
        "+Inf" | "Inf" => Some(f64::INFINITY),
        "-Inf" => Some(f64::NEG_INFINITY),
        other => other.parse().ok(),
    }
}

/// Parses `name{k="v",...} value [timestamp]`; `None` for anything else.
pub fn parse_sample(line: &str) -> Option<Sample> {
    let name_end = line.find(|c: char| c == '{' || c.is_whitespace())?;
    let name = line[..name_end].to_string();
    if name.is_empty() {
        return None;
    }
    let mut rest = &line[name_end..];
    let mut labels = Vec::new();
    if rest.starts_with('{') {
        let mut chars = rest.char_indices().skip(1).peekable();
        let mut key = String::new();
        let mut closed_at = None;
        while let Some((i, c)) = chars.next() {
            match c {
                '}' => {
                    closed_at = Some(i);
                    break;
                }
                ',' | ' ' => continue,
                '=' => {
                    let (_, quote) = chars.next()?;
                    if quote != '"' {
                        return None;
                    }
                    let mut value = String::new();
                    loop {
                        let (_, c) = chars.next()?;
                        match c {
                            '\\' => match chars.next()?.1 {
                                'n' => value.push('\n'),
                                other => value.push(other),
                            },
                            '"' => break,
                            other => value.push(other),
                        }
                    }
                    labels.push((std::mem::take(&mut key), value));
                }
                other => key.push(other),
            }
        }
        rest = &rest[closed_at? + 1..];
    }
    let value = parse_float(rest.split_whitespace().next()?)?;
    Some(Sample {
        name,
        labels,
        value,
    })
}

pub fn parse_exposition(text: &str) -> Vec<Sample> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(parse_sample)
        .collect()
}

/// Splits a histogram series name into its family and `_bucket`/`_sum`/`_count`.
fn histogram_part<'a>(name: &'a str, family: &str) -> Option<&'a str> {
    let suffix = name.strip_prefix(family)?;
    matches!(suffix, "_bucket" | "_sum" | "_count").then_some(suffix)
}

/// The parts of one consensus client scrape the monitor uses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClSnapshot {
    pub profile: ClProfile,
    /// Whole block imports.
    pub import: Cumulative,
    /// Every import phase the layout breaks out, by name.
    pub phases: BTreeMap<String, Cumulative>,
    pub head_compute: Cumulative,
    pub new_payload: Cumulative,
    pub head_slot: Option<f64>,
    /// A slot for `ethlambda`, an epoch for `beacon`.
    pub finalized: Option<f64>,
    pub rss_bytes: Option<f64>,
}

pub fn detect(samples: &[Sample]) -> ClProfile {
    let has = |prefix: &str| samples.iter().any(|s| s.name.starts_with(prefix));
    if has(LEAN_IMPORT) || has(LEAN_HEAD_COMPUTE) {
        ClProfile::Ethlambda
    } else if has(BEACON_IMPORT) || has(BEACON_FORK_CHOICE) {
        ClProfile::Beacon
    } else {
        ClProfile::Unknown
    }
}

impl ClSnapshot {
    pub fn parse(text: &str, profile: ClProfile) -> Self {
        let samples = parse_exposition(text);
        let profile = match profile {
            ClProfile::Auto => detect(&samples),
            other => other,
        };
        let mut snapshot = ClSnapshot {
            profile,
            ..Self::default()
        };
        for sample in &samples {
            if sample.name == RSS_METRIC {
                snapshot.rss_bytes = Some(sample.value);
                continue;
            }
            match profile {
                ClProfile::Ethlambda => snapshot.read_ethlambda(sample),
                ClProfile::Beacon => snapshot.read_beacon(sample),
                ClProfile::Auto | ClProfile::Unknown => {}
            }
        }
        snapshot
    }

    fn read_ethlambda(&mut self, sample: &Sample) {
        if let Some(suffix) = histogram_part(&sample.name, LEAN_IMPORT) {
            // Summed across `source`; phases kept apart.
            let phase = sample.label("phase").unwrap_or("unknown");
            if phase == "total" {
                self.import.add_sample(suffix, sample.le(), sample.value);
            }
            self.phases
                .entry(phase.to_string())
                .or_default()
                .add_sample(suffix, sample.le(), sample.value);
        } else if let Some(suffix) = histogram_part(&sample.name, LEAN_HEAD_COMPUTE) {
            self.head_compute
                .add_sample(suffix, sample.le(), sample.value);
        } else if let Some(suffix) = histogram_part(&sample.name, LEAN_NEW_PAYLOAD) {
            self.new_payload
                .add_sample(suffix, sample.le(), sample.value);
        } else if sample.name == LEAN_HEAD_SLOT {
            self.head_slot = Some(sample.value);
        } else if sample.name == LEAN_FINALIZED_SLOT {
            self.finalized = Some(sample.value);
        }
    }

    fn read_beacon(&mut self, sample: &Sample) {
        if let Some(suffix) = histogram_part(&sample.name, BEACON_IMPORT) {
            self.import.add_sample(suffix, sample.le(), sample.value);
        } else if let Some(rest) = sample.name.strip_prefix(BEACON_PHASE_PREFIX)
            && let Some((phase, suffix)) = ["_bucket", "_sum", "_count"]
                .iter()
                .find_map(|s| rest.strip_suffix(s).map(|p| (p, *s)))
            && let Some(phase) = phase.strip_suffix("_seconds")
        {
            self.phases
                .entry(phase.to_string())
                .or_default()
                .add_sample(suffix, sample.le(), sample.value);
        } else if let Some(suffix) = histogram_part(&sample.name, BEACON_FORK_CHOICE) {
            self.head_compute
                .add_sample(suffix, sample.le(), sample.value);
        } else if let Some(suffix) = histogram_part(&sample.name, BEACON_EL_REQUESTS) {
            if sample.label("method") == Some("new_payload") {
                self.new_payload
                    .add_sample(suffix, sample.le(), sample.value);
            }
        } else if sample.name == BEACON_HEAD_SLOT {
            self.head_slot = Some(sample.value);
        } else if sample.name == BEACON_FINALIZED_EPOCH {
            self.finalized = Some(sample.value);
        }
    }

    pub fn finalized_unit(&self) -> &'static str {
        match self.profile {
            ClProfile::Beacon => "epoch",
            _ => "slot",
        }
    }
}

/// The parts of one execution client scrape the monitor uses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ElSnapshot {
    pub new_payload: Cumulative,
    pub forkchoice: Cumulative,
    pub rss_bytes: Option<f64>,
    /// `rpc_requests_total{outcome="error"}` per method.
    pub errors: BTreeMap<String, f64>,
}

impl ElSnapshot {
    pub fn parse(text: &str) -> Self {
        let mut snapshot = Self::default();
        for sample in parse_exposition(text) {
            if let Some(suffix) = histogram_part(&sample.name, EL_DURATION) {
                if sample.label("namespace") != Some("engine") {
                    continue;
                }
                let method = sample.label("method").unwrap_or("");
                let histogram = if method.starts_with(EL_NEW_PAYLOAD_PREFIX) {
                    &mut snapshot.new_payload
                } else if method.starts_with(EL_FORKCHOICE_PREFIX) {
                    &mut snapshot.forkchoice
                } else {
                    continue;
                };
                histogram.add_sample(suffix, sample.le(), sample.value);
            } else if sample.name == EL_REQUESTS {
                if sample.label("outcome") == Some("error") {
                    let method = sample.label("method").unwrap_or("unknown").to_string();
                    *snapshot.errors.entry(method).or_insert(0.0) += sample.value;
                }
            } else if sample.name == RSS_METRIC {
                snapshot.rss_bytes = Some(sample.value);
            }
        }
        snapshot
    }
}

/// One histogram over a window.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Calls {
    pub count: u64,
    pub avg_ms: Option<f64>,
    /// Bucket-interpolated.
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
}

impl Calls {
    pub fn of(histogram: &Cumulative) -> Self {
        let to_ms = |seconds: f64| seconds * 1000.0;
        Self {
            count: histogram.count.max(0.0).round() as u64,
            avg_ms: (histogram.count > 0.0).then(|| to_ms(histogram.sum / histogram.count)),
            p50_ms: histogram.quantile(0.50).map(to_ms),
            p95_ms: histogram.quantile(0.95).map(to_ms),
            p99_ms: histogram.quantile(0.99).map(to_ms),
        }
    }
}

fn advanced(before: Option<f64>, after: Option<f64>) -> Option<u64> {
    match (before, after) {
        (Some(b), Some(a)) if a >= b => Some((a - b).round() as u64),
        _ => None,
    }
}

/// What the consensus client's metrics show for one window.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClDelta {
    pub profile: ClProfile,
    pub window_s: f64,
    pub import: Calls,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub phases: BTreeMap<String, Calls>,
    pub head_compute: Calls,
    pub new_payload: Calls,
    pub head_advanced: Option<u64>,
    pub finalized_advanced: Option<u64>,
    pub finalized_unit: String,
    pub rss_before_bytes: Option<u64>,
    pub rss_after_bytes: Option<u64>,
}

impl ClDelta {
    pub fn between(before: &ClSnapshot, after: &ClSnapshot, window_s: f64) -> Self {
        let phases = after
            .phases
            .iter()
            .map(|(name, histogram)| {
                let earlier = before.phases.get(name).cloned().unwrap_or_default();
                (name.clone(), Calls::of(&histogram.minus(&earlier)))
            })
            .filter(|(_, calls)| calls.count > 0)
            .collect();
        Self {
            profile: after.profile,
            window_s,
            import: Calls::of(&after.import.minus(&before.import)),
            phases,
            head_compute: Calls::of(&after.head_compute.minus(&before.head_compute)),
            new_payload: Calls::of(&after.new_payload.minus(&before.new_payload)),
            head_advanced: advanced(before.head_slot, after.head_slot),
            finalized_advanced: advanced(before.finalized, after.finalized),
            finalized_unit: after.finalized_unit().to_string(),
            rss_before_bytes: before.rss_bytes.map(|v| v as u64),
            rss_after_bytes: after.rss_bytes.map(|v| v as u64),
        }
    }
}

/// What the execution client's metrics show for one window.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ElDelta {
    pub window_s: f64,
    pub new_payload: Calls,
    pub forkchoice_updated: Calls,
    pub rss_before_bytes: Option<u64>,
    pub rss_after_bytes: Option<u64>,
    /// New `rpc_requests_total{outcome="error"}` per method.
    pub rpc_errors: BTreeMap<String, u64>,
}

impl ElDelta {
    pub fn between(before: &ElSnapshot, after: &ElSnapshot, window_s: f64) -> Self {
        let rpc_errors = after
            .errors
            .iter()
            .filter_map(|(method, count)| {
                let earlier = before.errors.get(method).copied().unwrap_or(0.0);
                let delta = if *count >= earlier {
                    count - earlier
                } else {
                    *count
                };
                (delta > 0.0).then(|| (method.clone(), delta.round() as u64))
            })
            .collect();
        Self {
            window_s,
            new_payload: Calls::of(&after.new_payload.minus(&before.new_payload)),
            forkchoice_updated: Calls::of(&after.forkchoice.minus(&before.forkchoice)),
            rss_before_bytes: before.rss_bytes.map(|v| v as u64),
            rss_after_bytes: after.rss_bytes.map(|v| v as u64),
            rpc_errors,
        }
    }
}

/// One periodic scrape, reduced to what a time series needs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricsSample {
    /// Seconds since the window started.
    pub t_s: f64,
    pub head_slot: Option<u64>,
    pub finalized: Option<u64>,
    pub cl_rss_bytes: Option<u64>,
    pub imports: Option<u64>,
    pub import_sum_s: Option<f64>,
    pub el_rss_bytes: Option<u64>,
    pub el_new_payloads: Option<u64>,
}

/// Consensus and execution deltas for one window, plus its periodic samples.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Isolation {
    pub cl: Option<ClDelta>,
    pub el: Option<ElDelta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<MetricsSample>,
}

/// One scrape of both endpoints.
#[derive(Debug, Clone)]
pub struct Scrape {
    pub at: Instant,
    pub cl: Option<ClSnapshot>,
    pub el: Option<ElSnapshot>,
}

impl Scrape {
    fn sample(&self, t_s: f64) -> MetricsSample {
        MetricsSample {
            t_s,
            head_slot: self.cl.as_ref().and_then(|c| c.head_slot).map(|v| v as u64),
            finalized: self.cl.as_ref().and_then(|c| c.finalized).map(|v| v as u64),
            cl_rss_bytes: self.cl.as_ref().and_then(|c| c.rss_bytes).map(|v| v as u64),
            imports: self.cl.as_ref().map(|c| c.import.count as u64),
            import_sum_s: self.cl.as_ref().map(|c| c.import.sum),
            el_rss_bytes: self.el.as_ref().and_then(|e| e.rss_bytes).map(|v| v as u64),
            el_new_payloads: self.el.as_ref().map(|e| e.new_payload.count as u64),
        }
    }
}

/// Where to scrape and how often. Failures only cost the isolation numbers.
#[derive(Clone)]
pub struct Monitor {
    client: BeaconClient,
    cl_url: Option<String>,
    el_url: Option<String>,
    profile: ClProfile,
    interval: Duration,
}

impl Monitor {
    pub fn new(
        client: BeaconClient,
        cl_url: Option<String>,
        el_url: Option<String>,
        profile: ClProfile,
        interval: Duration,
    ) -> Self {
        Self {
            client,
            cl_url,
            el_url,
            profile,
            interval,
        }
    }

    pub fn enabled(&self) -> bool {
        self.cl_url.is_some() || self.el_url.is_some()
    }

    pub async fn scrape(&self) -> Option<Scrape> {
        if !self.enabled() {
            return None;
        }
        let at = Instant::now();
        let cl = match &self.cl_url {
            Some(url) => match self.client.get_text(url).await {
                Ok(text) => Some(ClSnapshot::parse(&text, self.profile)),
                Err(e) => {
                    eprintln!("consensus metrics scrape failed: {e:#}");
                    None
                }
            },
            None => None,
        };
        let el = match &self.el_url {
            Some(url) => match self.client.get_text(url).await {
                Ok(text) => Some(ElSnapshot::parse(&text)),
                Err(e) => {
                    eprintln!("execution metrics scrape failed: {e:#}");
                    None
                }
            },
            None => None,
        };
        Some(Scrape { at, cl, el })
    }

    pub fn delta(before: &Option<Scrape>, after: &Option<Scrape>) -> Option<Isolation> {
        let (b, a) = (before.as_ref()?, after.as_ref()?);
        let window_s = a.at.saturating_duration_since(b.at).as_secs_f64();
        let cl = match (&b.cl, &a.cl) {
            (Some(b), Some(a)) => Some(ClDelta::between(b, a, window_s)),
            _ => None,
        };
        let el = match (&b.el, &a.el) {
            (Some(b), Some(a)) => Some(ElDelta::between(b, a, window_s)),
            _ => None,
        };
        Some(Isolation {
            cl,
            el,
            samples: Vec::new(),
        })
    }

    /// Scrapes every `interval` until `stop` is set (or its sender dropped), returning
    /// the reduced samples. A scrape still in flight when `stop` is set is cancelled,
    /// so sampling ends with the step rather than up to a scrape timeout after it.
    pub fn sample_until(
        &self,
        mut stop: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<Vec<MetricsSample>> {
        let monitor = self.clone();
        tokio::spawn(async move {
            let mut samples = Vec::new();
            if !monitor.enabled() || monitor.interval.is_zero() {
                return samples;
            }
            let start = Instant::now();
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(monitor.interval) => {}
                    _ = stop.wait_for(|stopped| *stopped) => break,
                }
                let scrape = tokio::select! {
                    scrape = monitor.scrape() => scrape,
                    _ = stop.wait_for(|stopped| *stopped) => break,
                };
                if let Some(scrape) = scrape {
                    let t_s = scrape.at.saturating_duration_since(start).as_secs_f64();
                    samples.push(scrape.sample(t_s));
                }
            }
            samples
        })
    }
}

/// Monitor options shared by every command that applies load.
#[derive(Debug, Clone, clap::Args)]
pub struct MonitorArgs {
    /// Consensus client Prometheus endpoint, e.g. http://127.0.0.1:5054/metrics.
    #[arg(long)]
    pub cl_metrics_url: Option<String>,
    /// Metric layout of the consensus client.
    #[arg(long, value_enum, default_value_t = ClProfile::Auto)]
    pub cl_metrics_profile: ClProfile,
    /// Execution client Prometheus endpoint, e.g. http://127.0.0.1:3701/metrics.
    #[arg(long)]
    pub el_metrics_url: Option<String>,
    /// Period of the in-step scrapes; 0 keeps only the step edges.
    #[arg(long, value_parser = crate::cli::parse_duration, default_value = "5s")]
    pub scrape_interval: Duration,
}

impl MonitorArgs {
    pub fn monitor(&self, client: BeaconClient) -> Monitor {
        Monitor::new(
            client,
            self.cl_metrics_url.clone(),
            self.el_metrics_url.clone(),
            self.cl_metrics_profile,
            self.scrape_interval,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAN_BEFORE: &str = r#"
# HELP lean_block_import_phase_seconds Time one section took
# TYPE lean_block_import_phase_seconds histogram
lean_block_import_phase_seconds_bucket{phase="total",source="gossip",le="0.1"} 8
lean_block_import_phase_seconds_bucket{phase="total",source="gossip",le="0.5"} 10
lean_block_import_phase_seconds_bucket{phase="total",source="gossip",le="+Inf"} 10
lean_block_import_phase_seconds_sum{phase="total",source="gossip"} 1.0
lean_block_import_phase_seconds_count{phase="total",source="gossip"} 10
lean_block_import_phase_seconds_bucket{phase="total",source="sync",le="0.1"} 0
lean_block_import_phase_seconds_bucket{phase="total",source="sync",le="0.5"} 2
lean_block_import_phase_seconds_bucket{phase="total",source="sync",le="+Inf"} 2
lean_block_import_phase_seconds_sum{phase="total",source="sync"} 0.6
lean_block_import_phase_seconds_count{phase="total",source="sync"} 2
lean_block_import_phase_seconds_bucket{phase="cl",source="gossip",le="0.1"} 10
lean_block_import_phase_seconds_bucket{phase="cl",source="gossip",le="+Inf"} 10
lean_block_import_phase_seconds_sum{phase="cl",source="gossip"} 0.3
lean_block_import_phase_seconds_count{phase="cl",source="gossip"} 10
lean_beacon_head_compute_time_seconds_bucket{le="0.005"} 5
lean_beacon_head_compute_time_seconds_bucket{le="+Inf"} 5
lean_beacon_head_compute_time_seconds_sum 0.01
lean_beacon_head_compute_time_seconds_count 5
lean_head_slot 100
lean_latest_finalized_slot 64
process_resident_memory_bytes 1000
"#;

    const LEAN_AFTER: &str = r#"
lean_block_import_phase_seconds_bucket{phase="total",source="gossip",le="0.1"} 9
lean_block_import_phase_seconds_bucket{phase="total",source="gossip",le="0.5"} 13
lean_block_import_phase_seconds_bucket{phase="total",source="gossip",le="+Inf"} 13
lean_block_import_phase_seconds_sum{phase="total",source="gossip"} 2.0
lean_block_import_phase_seconds_count{phase="total",source="gossip"} 13
lean_block_import_phase_seconds_bucket{phase="total",source="sync",le="0.1"} 0
lean_block_import_phase_seconds_bucket{phase="total",source="sync",le="0.5"} 2
lean_block_import_phase_seconds_bucket{phase="total",source="sync",le="+Inf"} 2
lean_block_import_phase_seconds_sum{phase="total",source="sync"} 0.6
lean_block_import_phase_seconds_count{phase="total",source="sync"} 2
lean_block_import_phase_seconds_bucket{phase="cl",source="gossip",le="0.1"} 13
lean_block_import_phase_seconds_bucket{phase="cl",source="gossip",le="+Inf"} 13
lean_block_import_phase_seconds_sum{phase="cl",source="gossip"} 0.39
lean_block_import_phase_seconds_count{phase="cl",source="gossip"} 13
lean_beacon_head_compute_time_seconds_bucket{le="0.005"} 8
lean_beacon_head_compute_time_seconds_bucket{le="+Inf"} 9
lean_beacon_head_compute_time_seconds_sum 0.03
lean_beacon_head_compute_time_seconds_count 9
lean_head_slot 104
lean_latest_finalized_slot 96
process_resident_memory_bytes 2000
"#;

    const BEACON_BEFORE: &str = r#"
beacon_block_processing_seconds_bucket{le="0.05"} 40
beacon_block_processing_seconds_bucket{le="0.1"} 90
beacon_block_processing_seconds_bucket{le="+Inf"} 100
beacon_block_processing_seconds_sum 6.0
beacon_block_processing_seconds_count 100
beacon_block_processing_db_write_seconds_bucket{le="0.01"} 100
beacon_block_processing_db_write_seconds_bucket{le="+Inf"} 100
beacon_block_processing_db_write_seconds_sum 0.5
beacon_block_processing_db_write_seconds_count 100
beacon_block_processing_requests_total 120
beacon_fork_choice_seconds_bucket{le="0.01"} 100
beacon_fork_choice_seconds_bucket{le="+Inf"} 100
beacon_fork_choice_seconds_sum 0.2
beacon_fork_choice_seconds_count 100
execution_layer_request_times_bucket{method="new_payload",le="0.1"} 100
execution_layer_request_times_bucket{method="new_payload",le="+Inf"} 100
execution_layer_request_times_sum{method="new_payload"} 3.0
execution_layer_request_times_count{method="new_payload"} 100
execution_layer_request_times_bucket{method="forkchoice_updated",le="+Inf"} 7
execution_layer_request_times_count{method="forkchoice_updated"} 7
beacon_head_slot 5000
beacon_head_state_finalized_epoch 154
process_resident_memory_bytes 5000
"#;

    const BEACON_AFTER: &str = r#"
beacon_block_processing_seconds_bucket{le="0.05"} 41
beacon_block_processing_seconds_bucket{le="0.1"} 94
beacon_block_processing_seconds_bucket{le="+Inf"} 104
beacon_block_processing_seconds_sum 6.4
beacon_block_processing_seconds_count 104
beacon_block_processing_db_write_seconds_bucket{le="0.01"} 104
beacon_block_processing_db_write_seconds_bucket{le="+Inf"} 104
beacon_block_processing_db_write_seconds_sum 0.52
beacon_block_processing_db_write_seconds_count 104
beacon_fork_choice_seconds_bucket{le="0.01"} 104
beacon_fork_choice_seconds_bucket{le="+Inf"} 104
beacon_fork_choice_seconds_sum 0.22
beacon_fork_choice_seconds_count 104
execution_layer_request_times_bucket{method="new_payload",le="0.1"} 104
execution_layer_request_times_bucket{method="new_payload",le="+Inf"} 104
execution_layer_request_times_sum{method="new_payload"} 3.2
execution_layer_request_times_count{method="new_payload"} 104
beacon_head_slot 5004
beacon_head_state_finalized_epoch 155
process_resident_memory_bytes 6000
"#;

    /// A node that accepts the metrics connection and never answers: the scrape in
    /// flight when sampling stops is cancelled, not waited out to the client's timeout.
    #[tokio::test]
    async fn a_scrape_in_flight_is_cancelled_when_sampling_stops() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let silent = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let client = BeaconClient::new(&url, Duration::from_secs(60)).unwrap();
        let monitor = Monitor::new(
            client,
            Some(format!("{url}/metrics")),
            None,
            ClProfile::Auto,
            Duration::from_millis(10),
        );
        for drop_sender in [false, true] {
            let (stop, stopped) = watch::channel(false);
            let sampler = monitor.sample_until(stopped);
            // Long enough for the first scrape to be waiting on the silent node.
            tokio::time::sleep(Duration::from_millis(200)).await;
            if drop_sender {
                drop(stop);
            } else {
                stop.send(true).unwrap();
            }
            let samples = tokio::time::timeout(Duration::from_secs(5), sampler)
                .await
                .expect("sampling stops at once")
                .unwrap();
            assert!(samples.is_empty());
        }
        silent.abort();
    }

    #[test]
    fn auto_detects_each_layout() {
        assert_eq!(
            ClSnapshot::parse(LEAN_BEFORE, ClProfile::Auto).profile,
            ClProfile::Ethlambda
        );
        assert_eq!(
            ClSnapshot::parse(BEACON_BEFORE, ClProfile::Auto).profile,
            ClProfile::Beacon
        );
        let unknown = ClSnapshot::parse("process_resident_memory_bytes 7\n", ClProfile::Auto);
        assert_eq!(unknown.profile, ClProfile::Unknown);
        assert_eq!(unknown.rss_bytes, Some(7.0));
        // An explicit profile reads only its own layout.
        let forced = ClSnapshot::parse(LEAN_BEFORE, ClProfile::Beacon);
        assert_eq!(forced.import.count, 0.0);
    }

    #[test]
    fn ethlambda_import_is_the_total_phase_summed_across_sources() {
        let snapshot = ClSnapshot::parse(LEAN_BEFORE, ClProfile::Ethlambda);
        assert_eq!(snapshot.import.count, 12.0);
        assert!((snapshot.import.sum - 1.6).abs() < 1e-12);
        assert_eq!(
            snapshot.import.buckets,
            vec![(0.1, 8.0), (0.5, 12.0), (f64::INFINITY, 12.0)]
        );
        // The `cl` phase is not mistaken for whole imports.
        assert_eq!(snapshot.phases["cl"].count, 10.0);
        assert_eq!(snapshot.phases["total"].count, 12.0);
        assert_eq!(snapshot.head_compute.count, 5.0);
        assert_eq!(snapshot.head_slot, Some(100.0));
        assert_eq!(snapshot.finalized, Some(64.0));
        assert_eq!(snapshot.finalized_unit(), "slot");

        let delta = ClDelta::between(
            &snapshot,
            &ClSnapshot::parse(LEAN_AFTER, ClProfile::Ethlambda),
            12.0,
        );
        assert_eq!(delta.import.count, 3);
        assert!((delta.import.avg_ms.unwrap() - 1000.0 / 3.0).abs() < 1e-6);
        assert_eq!(delta.phases["cl"].count, 3);
        assert_eq!(delta.head_compute.count, 4);
        // One of four head computations fell in +Inf: p99 reports the last finite bound.
        assert!((delta.head_compute.p99_ms.unwrap() - 5.0).abs() < 1e-9);
        assert_eq!(delta.head_advanced, Some(4));
        assert_eq!(delta.finalized_advanced, Some(32));
        assert_eq!(delta.rss_after_bytes, Some(2000));
    }

    #[test]
    fn beacon_layout_reads_import_phases_fork_choice_and_new_payload() {
        let before = ClSnapshot::parse(BEACON_BEFORE, ClProfile::Auto);
        assert_eq!(before.import.count, 100.0);
        assert_eq!(before.phases["db_write"].count, 100.0);
        // A counter that shares the prefix is not a phase.
        assert!(!before.phases.contains_key("requests_total"));
        assert_eq!(before.new_payload.count, 100.0);
        assert_eq!(before.finalized_unit(), "epoch");
        let delta = ClDelta::between(
            &before,
            &ClSnapshot::parse(BEACON_AFTER, ClProfile::Auto),
            48.0,
        );
        assert_eq!(delta.profile, ClProfile::Beacon);
        assert_eq!(delta.import.count, 4);
        assert!((delta.import.avg_ms.unwrap() - 100.0).abs() < 1e-6);
        assert_eq!(delta.phases["db_write"].count, 4);
        assert_eq!(delta.head_compute.count, 4);
        assert_eq!(delta.new_payload.count, 4);
        assert_eq!(delta.head_advanced, Some(4));
        assert_eq!(delta.finalized_advanced, Some(1));
        assert_eq!(delta.finalized_unit, "epoch");
    }

    #[test]
    fn execution_client_engine_calls_and_errors() {
        let before = "rpc_request_duration_seconds_bucket{method=\"engine_newPayloadV4\",namespace=\"engine\",le=\"0.01\"} 10\n\
rpc_request_duration_seconds_bucket{method=\"engine_newPayloadV4\",namespace=\"engine\",le=\"+Inf\"} 10\n\
rpc_request_duration_seconds_sum{method=\"engine_newPayloadV4\",namespace=\"engine\"} 0.05\n\
rpc_request_duration_seconds_count{method=\"engine_newPayloadV4\",namespace=\"engine\"} 10\n\
rpc_request_duration_seconds_bucket{method=\"eth_call\",namespace=\"rpc\",le=\"0.01\"} 999\n\
rpc_requests_total{method=\"eth_call\",outcome=\"error\"} 2\n\
process_resident_memory_bytes 10\n";
        let after = "rpc_request_duration_seconds_bucket{method=\"engine_newPayloadV4\",namespace=\"engine\",le=\"0.01\"} 12\n\
rpc_request_duration_seconds_bucket{method=\"engine_newPayloadV4\",namespace=\"engine\",le=\"+Inf\"} 12\n\
rpc_request_duration_seconds_sum{method=\"engine_newPayloadV4\",namespace=\"engine\"} 0.06\n\
rpc_request_duration_seconds_count{method=\"engine_newPayloadV4\",namespace=\"engine\"} 12\n\
rpc_request_duration_seconds_bucket{method=\"engine_forkchoiceUpdatedV3\",namespace=\"engine\",le=\"+Inf\"} 3\n\
rpc_request_duration_seconds_count{method=\"engine_forkchoiceUpdatedV3\",namespace=\"engine\"} 3\n\
rpc_requests_total{method=\"eth_call\",outcome=\"error\"} 5\n\
process_resident_memory_bytes 20\n";
        let b = ElSnapshot::parse(before);
        assert_eq!(b.new_payload.count, 10.0);
        let delta = ElDelta::between(&b, &ElSnapshot::parse(after), 10.0);
        assert_eq!(delta.new_payload.count, 2);
        assert!((delta.new_payload.avg_ms.unwrap() - 5.0).abs() < 1e-6);
        assert_eq!(delta.forkchoice_updated.count, 3);
        assert_eq!(delta.rpc_errors.get("eth_call"), Some(&3));
        assert_eq!(delta.rss_after_bytes, Some(20));
    }

    #[test]
    fn quantiles_interpolate_and_resets_do_not_go_negative() {
        let histogram = Cumulative {
            buckets: vec![(0.01, 50.0), (0.02, 100.0), (f64::INFINITY, 100.0)],
            sum: 1.0,
            count: 100.0,
        };
        assert!((histogram.quantile(0.5).unwrap() - 0.01).abs() < 1e-12);
        assert!((histogram.quantile(0.75).unwrap() - 0.015).abs() < 1e-12);
        assert!((histogram.quantile(0.25).unwrap() - 0.005).abs() < 1e-12);
        assert_eq!(Cumulative::default().quantile(0.5), None);
        let reset = ClDelta::between(
            &ClSnapshot::parse(LEAN_AFTER, ClProfile::Ethlambda),
            &ClSnapshot::parse(LEAN_BEFORE, ClProfile::Ethlambda),
            1.0,
        );
        assert_eq!(reset.import.count, 12);
        assert_eq!(reset.head_advanced, None);
    }

    #[test]
    fn label_values_with_escapes_and_garbage_lines() {
        let text = "weird{a=\"x\\\"}y\",method=\"m\"} 3\nnot a metric\n{broken\nrss 1";
        let samples = parse_exposition(text);
        assert_eq!(samples[0].labels[0], ("a".to_string(), "x\"}y".to_string()));
        assert_eq!(samples[0].value, 3.0);
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[1].name, "rss");
        assert_eq!(
            ClSnapshot::parse(text, ClProfile::Auto).profile,
            ClProfile::Unknown
        );
    }
}
