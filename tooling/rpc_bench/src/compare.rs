//! `compare`: side-by-side table of two reports (base vs candidate).
//!
//! Bench rows pair only on an exact key ([`RowKey`]): what was sent (corpus, state ids,
//! endpoint, encoding, a mix's resolved distribution, a cold step's requests), how
//! (transport, connection layout, arrivals, rate, duration, timeout, drain, parity and
//! extension settings), the row's kind and its repetition. Configuration values compare
//! by exact bits. Rows that do not pair are listed with the key fields that differ, and
//! a row whose report never recorded a key field, or whose key its report holds twice,
//! is listed as not comparable rather than paired with a guess. Each side's eligibility
//! is shown next to its numbers, and a target or variant row is eligible only when its
//! step is too. Event-stream runs pair on their own settings (see [`SseKey`]).

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;

use crate::bench::{BenchReport, StepReport};
use crate::report::{self, ms, opt_ms};
use crate::sse::{SseReport, SseRun};
use crate::stats::{LatencySummary, VariantReport};
use crate::transport::TransportKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum LatencyKind {
    /// From the intended send time (coordinated-omission corrected).
    Corrected,
    /// From the moment the request was sent.
    Service,
}

#[derive(Debug, Clone, clap::Args)]
pub struct CompareArgs {
    /// Report of the baseline.
    #[arg(long)]
    pub base: PathBuf,
    /// Report of the candidate.
    #[arg(long)]
    pub candidate: PathBuf,
    #[arg(long, value_enum, default_value_t = LatencyKind::Corrected)]
    pub latency: LatencyKind,
    /// Also compare each variant, not only each step's total.
    #[arg(long)]
    pub variants: bool,
    /// Write the Markdown table here as well as to stdout.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Write the comparison as JSON.
    #[arg(long)]
    pub json: Option<PathBuf>,
}

/// Relative change from `base` to `candidate`, in percent.
pub fn delta_pct(base: f64, candidate: f64) -> Option<f64> {
    (base != 0.0 && base.is_finite() && candidate.is_finite())
        .then(|| (candidate - base) / base * 100.0)
}

fn fmt_delta(delta: Option<f64>) -> String {
    delta.map_or_else(|| "n/a".to_string(), |d| format!("{d:+.1}%"))
}

/// The exact bits of a configuration value, with `-0.0` read as `0.0` and every NaN as
/// one NaN, so two equal settings always give equal keys and nothing is rounded into
/// another.
pub fn exact(value: f64) -> u64 {
    if value == 0.0 {
        0.0f64.to_bits()
    } else if value.is_nan() {
        f64::NAN.to_bits()
    } else {
        value.to_bits()
    }
}

/// Which row of a step a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RowKind {
    /// The step as a whole.
    Total,
    /// One target of a mix step.
    Target,
    /// One variant of a step.
    Variant,
}

impl RowKind {
    fn as_str(self) -> &'static str {
        match self {
            RowKind::Total => "total",
            RowKind::Target => "target",
            RowKind::Variant => "variant",
        }
    }
}

/// What a bench row must share with its counterpart to be compared: what was sent
/// (corpus, state ids, endpoint, encoding, mix distribution or cold slice), how (the
/// transport and connection layout, arrivals, rate, duration, timeout, drain), and
/// which row and repetition it is. Configuration values compare by exact bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RowKey {
    pub kind: RowKind,
    pub corpus_hash: String,
    /// How the workload's state-level requests name their state.
    pub state_id_mode: String,
    pub endpoint: String,
    pub encoding: String,
    pub transport: String,
    /// `<n> connections`, or `<n> connections x <m> streams` over HTTP/2.
    pub layout: String,
    pub concurrency: usize,
    pub arrival: String,
    /// Exact bits of the offered rate, the step duration and the request timeout.
    pub rate_bits: u64,
    pub duration_bits: u64,
    pub timeout_bits: u64,
    /// Exact bits of the drain timeout; `None` when the report predates it.
    pub drain_bits: Option<u64>,
    pub cache_regime: String,
    pub skip_extensions: bool,
    pub verify_parity: bool,
    /// The digest of a mix step's resolved distribution.
    pub mix: Option<String>,
    /// The digest of the cold requests a cold step sent.
    pub cold_slice: Option<String>,
    pub repetition: u32,
}

fn short_digest(digest: &Option<String>) -> String {
    digest.as_ref().map_or_else(
        || "unrecorded".to_string(),
        |d| d.chars().take(12).collect(),
    )
}

fn seconds(bits: u64) -> String {
    format!("{}s", f64::from_bits(bits))
}

impl RowKey {
    /// The offered rate.
    pub fn rate(&self) -> f64 {
        f64::from_bits(self.rate_bits)
    }

    /// Why this row cannot be paired with any other, whatever the other report holds:
    /// a field it should carry was never recorded, so a match could not be shown to be
    /// like for like.
    pub fn unpairable(&self) -> Option<&'static str> {
        if self.drain_bits.is_none() {
            return Some("the report does not record its drain timeout");
        }
        if self.endpoint.starts_with("mix:") && self.mix.is_none() {
            return Some("the report does not record the mix's distribution");
        }
        if self.cache_regime == "cold" && self.cold_slice.is_none() {
            return Some("the report does not record which cold requests the step sent");
        }
        None
    }

    /// The fields that differ, as `name a vs b`.
    pub fn differences(&self, other: &RowKey) -> Vec<String> {
        let mut out = Vec::new();
        let mut field = |name: &str, a: String, b: String| {
            if a != b {
                out.push(format!("{name} {a} vs {b}"));
            }
        };
        field(
            "row",
            self.kind.as_str().to_string(),
            other.kind.as_str().to_string(),
        );
        field(
            "corpus",
            self.corpus_hash.chars().take(12).collect(),
            other.corpus_hash.chars().take(12).collect(),
        );
        field(
            "state_id",
            self.state_id_mode.clone(),
            other.state_id_mode.clone(),
        );
        field("endpoint", self.endpoint.clone(), other.endpoint.clone());
        field("encoding", self.encoding.clone(), other.encoding.clone());
        field("transport", self.transport.clone(), other.transport.clone());
        field("layout", self.layout.clone(), other.layout.clone());
        field(
            "concurrency",
            self.concurrency.to_string(),
            other.concurrency.to_string(),
        );
        field("arrival", self.arrival.clone(), other.arrival.clone());
        field("rate", self.rate().to_string(), other.rate().to_string());
        field(
            "duration",
            seconds(self.duration_bits),
            seconds(other.duration_bits),
        );
        field(
            "timeout",
            seconds(self.timeout_bits),
            seconds(other.timeout_bits),
        );
        field(
            "drain",
            self.drain_bits
                .map_or_else(|| "unrecorded".to_string(), seconds),
            other
                .drain_bits
                .map_or_else(|| "unrecorded".to_string(), seconds),
        );
        field(
            "cache",
            self.cache_regime.clone(),
            other.cache_regime.clone(),
        );
        field(
            "skip_extensions",
            self.skip_extensions.to_string(),
            other.skip_extensions.to_string(),
        );
        field(
            "verify_parity",
            self.verify_parity.to_string(),
            other.verify_parity.to_string(),
        );
        field("mix", short_digest(&self.mix), short_digest(&other.mix));
        field(
            "cold_slice",
            short_digest(&self.cold_slice),
            short_digest(&other.cold_slice),
        );
        field(
            "repetition",
            self.repetition.to_string(),
            other.repetition.to_string(),
        );
        out
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LatencyRow {
    pub key: RowKey,
    pub label: String,
    pub p50_us: (u64, u64),
    pub p99_us: (u64, u64),
    pub p999_us: (u64, u64),
    pub usable_rps: (f64, f64),
    pub error_rate: (f64, f64),
    pub eligible: (bool, bool),
    pub p50_delta_pct: Option<f64>,
    pub p99_delta_pct: Option<f64>,
    pub p999_delta_pct: Option<f64>,
    pub rps_delta_pct: Option<f64>,
}

impl LatencyRow {
    /// Both sides eligible: the only rows a head-to-head claim may rest on.
    pub fn comparable(&self) -> bool {
        self.eligible.0 && self.eligible.1
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct IsolationRow {
    pub window: String,
    pub import_p99_ms: (Option<f64>, Option<f64>),
    pub import_avg_ms: (Option<f64>, Option<f64>),
    pub head_compute_p99_ms: (Option<f64>, Option<f64>),
    pub new_payload_p99_ms: (Option<f64>, Option<f64>),
    pub el_new_payload_p99_ms: (Option<f64>, Option<f64>),
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Comparison {
    pub kind: String,
    pub latency: String,
    pub rows: Vec<LatencyRow>,
    pub isolation: Vec<IsolationRow>,
    pub sse: Vec<Value>,
    /// Rows present on only one side, with the closest key on the other.
    pub unmatched: Vec<String>,
}

fn pick(report: &VariantReport, kind: LatencyKind) -> &LatencySummary {
    match kind {
        LatencyKind::Corrected => &report.corrected_us,
        LatencyKind::Service => &report.service_us,
    }
}

fn latency_row(
    key: RowKey,
    label: String,
    base: &VariantReport,
    cand: &VariantReport,
    eligible: (bool, bool),
    kind: LatencyKind,
) -> LatencyRow {
    let (b, c) = (pick(base, kind), pick(cand, kind));
    LatencyRow {
        key,
        label,
        p50_us: (b.p50, c.p50),
        p99_us: (b.p99, c.p99),
        p999_us: (b.p999, c.p999),
        usable_rps: (base.usable_rps, cand.usable_rps),
        error_rate: (base.error_rate, cand.error_rate),
        eligible,
        p50_delta_pct: delta_pct(b.p50 as f64, c.p50 as f64),
        p99_delta_pct: delta_pct(b.p99 as f64, c.p99 as f64),
        p999_delta_pct: delta_pct(b.p999 as f64, c.p999 as f64),
        rps_delta_pct: delta_pct(base.usable_rps, cand.usable_rps),
    }
}

/// One comparable unit of a bench report: a step total, a mix target or a variant.
struct Unit<'a> {
    key: RowKey,
    label: String,
    report: &'a VariantReport,
    /// The row's own verdict and its step's: a row of a step that is not eligible as a
    /// whole (a frozen mix that lost a target) is not eligible either.
    eligible: bool,
    step: &'a StepReport,
}

/// The connection layout of a report, as compared: HTTP/1.1 carries one request per
/// connection, so its stream setting is left out.
fn layout(report: &BenchReport) -> String {
    match report.transport {
        TransportKind::Http1 => format!("{} connections", report.connections),
        TransportKind::Http2 => format!(
            "{} connections x {} streams",
            report.connections, report.h2_streams
        ),
    }
}

fn units<'a>(report: &'a BenchReport, variants: bool) -> Vec<Unit<'a>> {
    let mut units = Vec::new();
    let layout = layout(report);
    let arrival = serde_json::to_value(report.arrival)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let key = |kind: RowKind, endpoint: &str, encoding: &str, step: &StepReport| RowKey {
        kind,
        corpus_hash: report.corpus_hash.clone(),
        state_id_mode: report.workload.state_id_mode.as_str().to_string(),
        endpoint: endpoint.to_string(),
        encoding: encoding.to_string(),
        transport: report.transport.as_str().to_string(),
        layout: layout.clone(),
        concurrency: report.concurrency,
        arrival: arrival.clone(),
        rate_bits: exact(step.rate),
        duration_bits: exact(report.step_duration_s),
        timeout_bits: exact(report.timeout_s),
        drain_bits: report.drain_timeout_s.map(exact),
        cache_regime: report.cache_regime.clone(),
        skip_extensions: report.skip_extensions,
        verify_parity: report.verify_parity,
        mix: step.mix.as_ref().map(|m| m.digest.clone()),
        cold_slice: step.cold_slice.as_ref().map(|c| c.digest.clone()),
        repetition: step.repetition,
    };
    for step in report.steps.iter().filter(|s| s.skipped.is_none()) {
        let Some(total) = &step.total else { continue };
        let step_eligible = step.eligibility.eligible;
        units.push(Unit {
            key: key(RowKind::Total, &step.target, &step.encoding, step),
            label: step.target.clone(),
            report: total,
            eligible: step_eligible,
            step,
        });
        for target in &step.targets {
            units.push(Unit {
                key: key(
                    RowKind::Target,
                    &format!("{}/{}", step.target, target.name),
                    &target.encoding,
                    step,
                ),
                label: format!("  {}", target.name),
                report: target,
                eligible: step_eligible && target.eligibility.eligible,
                step,
            });
        }
        if variants && step.variants.len() > 1 {
            for variant in &step.variants {
                units.push(Unit {
                    key: key(
                        RowKind::Variant,
                        &format!("{}/{}", step.target, variant.name),
                        &variant.encoding,
                        step,
                    ),
                    label: format!("  {}", variant.name),
                    report: variant,
                    eligible: step_eligible && variant.eligibility.eligible,
                    step,
                });
            }
        }
    }
    units
}

/// Why a unit cannot be paired: a field its report never recorded, or a key either
/// report holds more than once (which of the copies would pair is arbitrary, so none
/// does).
fn unpairable_reason(
    unit: &Unit,
    (own, own_name): (&[Unit], &str),
    (other, other_name): (&[Unit], &str),
) -> Option<String> {
    if let Some(reason) = unit.key.unpairable() {
        return Some(reason.to_string());
    }
    for (side, name) in [(own, own_name), (other, other_name)] {
        let copies = side.iter().filter(|u| u.key == unit.key).count();
        if copies > 1 {
            return Some(format!(
                "its key appears {copies} times in the {name} report"
            ));
        }
    }
    None
}

fn isolation_row(window: String, base: &StepReport, cand: &StepReport) -> Option<IsolationRow> {
    let (b, c) = (base.isolation.as_ref()?, cand.isolation.as_ref()?);
    let cl = |iso: &crate::cl_metrics::Isolation,
              f: fn(&crate::cl_metrics::ClDelta) -> Option<f64>| {
        iso.cl.as_ref().and_then(f)
    };
    Some(IsolationRow {
        window,
        import_p99_ms: (cl(b, |d| d.import.p99_ms), cl(c, |d| d.import.p99_ms)),
        import_avg_ms: (cl(b, |d| d.import.avg_ms), cl(c, |d| d.import.avg_ms)),
        head_compute_p99_ms: (
            cl(b, |d| d.head_compute.p99_ms),
            cl(c, |d| d.head_compute.p99_ms),
        ),
        new_payload_p99_ms: (
            cl(b, |d| d.new_payload.p99_ms),
            cl(c, |d| d.new_payload.p99_ms),
        ),
        el_new_payload_p99_ms: (
            b.el.as_ref().and_then(|e| e.new_payload.p99_ms),
            c.el.as_ref().and_then(|e| e.new_payload.p99_ms),
        ),
    })
}

pub fn compare_bench(
    base: &BenchReport,
    cand: &BenchReport,
    kind: LatencyKind,
    variants: bool,
) -> Comparison {
    let mut comparison = Comparison {
        kind: "bench".to_string(),
        latency: format!("{kind:?}").to_lowercase(),
        ..Comparison::default()
    };
    let base_units = units(base, variants);
    let cand_units = units(cand, variants);
    let closest = |key: &RowKey, others: &[Unit]| -> String {
        others
            .iter()
            .map(|u| key.differences(&u.key))
            .min_by_key(Vec::len)
            .map_or_else(
                || "the other report has no rows".to_string(),
                |d| {
                    if d.is_empty() {
                        "a row with the same key".to_string()
                    } else {
                        d.join(", ")
                    }
                },
            )
    };
    let describe = |unit: &Unit| {
        format!(
            "{} ({}) @ {}",
            unit.key.endpoint,
            unit.key.kind.as_str(),
            report::rate(unit.key.rate())
        )
    };
    for b in &base_units {
        if let Some(reason) =
            unpairable_reason(b, (&base_units, "base"), (&cand_units, "candidate"))
        {
            comparison
                .unmatched
                .push(format!("{} (base; not comparable: {reason})", describe(b)));
            continue;
        }
        // Exactly one candidate row has this key, or the check above refused it.
        match cand_units.iter().find(|c| c.key == b.key) {
            Some(c) => {
                comparison.rows.push(latency_row(
                    b.key.clone(),
                    b.label.clone(),
                    b.report,
                    c.report,
                    (b.eligible, c.eligible),
                    kind,
                ));
                if b.key.kind == RowKind::Total
                    && let Some(row) = isolation_row(
                        format!("{} @ {}", b.key.endpoint, report::rate(b.step.rate)),
                        b.step,
                        c.step,
                    )
                {
                    comparison.isolation.push(row);
                }
            }
            None => comparison.unmatched.push(format!(
                "{} (base only; closest: {})",
                describe(b),
                closest(&b.key, &cand_units)
            )),
        }
    }
    for c in &cand_units {
        if let Some(reason) =
            unpairable_reason(c, (&cand_units, "candidate"), (&base_units, "base"))
        {
            comparison.unmatched.push(format!(
                "{} (candidate; not comparable: {reason})",
                describe(c)
            ));
            continue;
        }
        // A key with one row on each side was paired by the loop above.
        if !base_units.iter().any(|b| b.key == c.key) {
            comparison.unmatched.push(format!(
                "{} (candidate only; closest: {})",
                describe(c),
                closest(&c.key, &base_units)
            ));
        }
    }
    comparison
}

/// What an event-stream run must share with its counterpart to be compared, as named
/// fields in a fixed order: the run's shape (subscribers, slow readers, transport,
/// topics, duration, the correlation window's warm-up and tail), the slow readers'
/// stalls (when there are slow readers), the shared HTTP/2 connections (over HTTP/2),
/// and the background load (its workload, profile, rate, connections and the mix it
/// resolved to). Durations and rates compare by exact value.
pub type SseKey = Vec<(&'static str, String)>;

fn exact_text(value: f64) -> String {
    // `Display` of an `f64` is the shortest text that reads back to the same bits.
    f64::from_bits(exact(value)).to_string()
}

/// The key of `run`; `None` when its report did not record its settings.
pub fn sse_key(report: &SseReport, run: &SseRun) -> Option<SseKey> {
    let settings = report.settings.as_ref()?;
    let mut topics: Vec<&str> = report.topics.iter().map(String::as_str).collect();
    topics.sort_unstable();
    topics.dedup();
    let mut key: SseKey = vec![
        ("subscribers", run.subscribers.to_string()),
        ("slow_readers", run.slow_readers.to_string()),
        ("transport", run.transport.as_str().to_string()),
        ("load", run.interference.clone()),
        ("topics", topics.join(",")),
        ("duration_s", exact_text(run.duration_s)),
        ("warmup_s", exact_text(settings.warmup_s)),
        ("tail_s", exact_text(settings.tail_s)),
    ];
    if run.slow_readers > 0 {
        key.push(("stall_s", exact_text(settings.stall_s)));
        key.push(("stall_every_s", exact_text(settings.stall_every_s)));
    }
    if run.transport == TransportKind::Http2 {
        key.push(("h2_connections", settings.h2_connections.to_string()));
    }
    if run.interference != "none" {
        let background = settings.background.as_ref();
        let field = |f: &dyn Fn(&crate::sse::BackgroundSettings) -> String| {
            background.map_or_else(|| "unrecorded".to_string(), f)
        };
        key.push(("background_corpus", field(&|b| b.corpus_hash.clone())));
        key.push((
            "background_state_id",
            field(&|b| b.state_id_mode.as_str().to_string()),
        ));
        key.push((
            "background_profile",
            field(&|b| b.profile.as_str().to_string()),
        ));
        key.push(("background_rate", field(&|b| exact_text(b.rate))));
        key.push((
            "background_connections",
            field(&|b| b.connections.to_string()),
        ));
        if run.transport == TransportKind::Http2 {
            key.push((
                "background_h2_streams",
                field(&|b| b.h2_streams.to_string()),
            ));
        }
        key.push((
            "background_mix",
            run.background
                .as_ref()
                .and_then(|b| b.mix.as_ref())
                .map_or_else(|| "none".to_string(), |m| m.digest.clone()),
        ));
    }
    Some(key)
}

/// The fields of two keys that differ, as `name a vs b`.
fn sse_differences(a: &SseKey, b: &SseKey) -> Vec<String> {
    fn value<'a>(key: &'a SseKey, name: &str) -> &'a str {
        key.iter()
            .find(|(n, _)| *n == name)
            .map_or("-", |(_, v)| v.as_str())
    }
    let mut names: Vec<&str> = a.iter().map(|(name, _)| *name).collect();
    names.extend(
        b.iter()
            .map(|(name, _)| *name)
            .filter(|name| !a.iter().any(|(n, _)| n == name)),
    );
    names
        .into_iter()
        .filter_map(|name| {
            let (x, y) = (value(a, name), value(b, name));
            (x != y).then(|| format!("{name} {x} vs {y}"))
        })
        .collect()
}

fn sse_summary(run: &SseRun) -> Value {
    let mut topics = serde_json::Map::new();
    for topic in &run.topics {
        topics.insert(
            topic.topic.clone(),
            serde_json::json!({
                "skew_p50_us": topic.skew_us.p50,
                "skew_p99_us": topic.skew_us.p99,
                "slot_start_p50_ms": topic.slot_start_ms.map(|s| s.p50),
                "slot_start_p99_ms": topic.slot_start_ms.map(|s| s.p99),
                "missing_clean": topic.missing_clean,
                "missing_slow": topic.missing_slow,
            }),
        );
    }
    serde_json::json!({
        "connected": run.connected,
        "closed_early": run.closed_early,
        "dropped_reported": run.dropped_reported,
        "background_usable_rps": run.background.as_ref().and_then(|b| b.total.as_ref()).map(|t| t.usable_rps),
        "topics": topics,
    })
}

pub fn compare_sse(base: &SseReport, cand: &SseReport) -> Comparison {
    let mut comparison = Comparison {
        kind: "sse".to_string(),
        latency: "n/a".to_string(),
        ..Comparison::default()
    };
    let base_keys: Vec<Option<SseKey>> = base.runs.iter().map(|r| sse_key(base, r)).collect();
    let cand_keys: Vec<Option<SseKey>> = cand.runs.iter().map(|r| sse_key(cand, r)).collect();
    let describe = |run: &SseRun| {
        format!(
            "{} subscribers, {} slow, {} load",
            run.subscribers, run.slow_readers, run.interference
        )
    };
    // Why a run cannot pair: unrecorded settings, or a key either report holds twice.
    let unpairable = |key: &Option<SseKey>,
                      (own, own_name): (&[Option<SseKey>], &str),
                      (other, other_name): (&[Option<SseKey>], &str)|
     -> Option<String> {
        let Some(key) = key else {
            return Some("the report does not record its run settings".to_string());
        };
        for (side, name) in [(own, own_name), (other, other_name)] {
            let copies = side.iter().filter(|k| k.as_ref() == Some(key)).count();
            if copies > 1 {
                return Some(format!(
                    "its settings appear {copies} times in the {name} report"
                ));
            }
        }
        None
    };
    let closest = |key: &SseKey, others: &[Option<SseKey>]| {
        others
            .iter()
            .flatten()
            .map(|other| sse_differences(key, other))
            .min_by_key(Vec::len)
            .map_or_else(
                || "the other report has no comparable runs".to_string(),
                |d| d.join(", "),
            )
    };
    for (b, bk) in base.runs.iter().zip(&base_keys) {
        if let Some(reason) = unpairable(bk, (&base_keys, "base"), (&cand_keys, "candidate")) {
            comparison
                .unmatched
                .push(format!("{} (base; not comparable: {reason})", describe(b)));
            continue;
        }
        match cand.runs.iter().zip(&cand_keys).find(|(_, ck)| *ck == bk) {
            Some((c, _)) => comparison.sse.push(serde_json::json!({
                "subscribers": b.subscribers,
                "slow_readers": b.slow_readers,
                "interference": b.interference,
                "base": sse_summary(b),
                "candidate": sse_summary(c),
            })),
            None => comparison.unmatched.push(format!(
                "{} (base only; closest: {})",
                describe(b),
                bk.as_ref()
                    .map_or_else(String::new, |k| closest(k, &cand_keys))
            )),
        }
    }
    for (c, ck) in cand.runs.iter().zip(&cand_keys) {
        if let Some(reason) = unpairable(ck, (&cand_keys, "candidate"), (&base_keys, "base")) {
            comparison.unmatched.push(format!(
                "{} (candidate; not comparable: {reason})",
                describe(c)
            ));
            continue;
        }
        if !base_keys.contains(ck) {
            comparison.unmatched.push(format!(
                "{} (candidate only; closest: {})",
                describe(c),
                ck.as_ref()
                    .map_or_else(String::new, |k| closest(k, &base_keys))
            ));
        }
    }
    comparison
}

fn yes_no(eligible: bool) -> &'static str {
    if eligible { "yes" } else { "no" }
}

fn flatten(prefix: &str, value: &Value, out: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let name = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                flatten(&name, child, out);
            }
        }
        other => out.push((prefix.to_string(), other.clone())),
    }
}

pub fn markdown(comparison: &Comparison) -> String {
    let mut out = String::new();
    if comparison.kind == "bench" {
        let _ = writeln!(
            out,
            "## Base vs candidate ({} latency, ms)\n\nOnly rows eligible on both sides (`yes/yes`) support a head-to-head claim.\n\n| Target | Enc | Rate | Eligible | p50 base | p50 cand | Δ | p99 base | p99 cand | Δ | p99.9 base | p99.9 cand | Δ | Usable RPS base | cand | Δ | err% base | cand |\n|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            comparison.latency
        );
        for row in &comparison.rows {
            let rep = if row.key.repetition > 0 {
                format!(" #{}", row.key.repetition + 1)
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "| {}{rep} | {} | {} | {}/{} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {:.2} | {:.2} |",
                row.label,
                row.key.encoding,
                report::rate(row.key.rate()),
                yes_no(row.eligible.0),
                yes_no(row.eligible.1),
                ms(row.p50_us.0),
                ms(row.p50_us.1),
                fmt_delta(row.p50_delta_pct),
                ms(row.p99_us.0),
                ms(row.p99_us.1),
                fmt_delta(row.p99_delta_pct),
                ms(row.p999_us.0),
                ms(row.p999_us.1),
                fmt_delta(row.p999_delta_pct),
                report::rate(row.usable_rps.0),
                report::rate(row.usable_rps.1),
                fmt_delta(row.rps_delta_pct),
                row.error_rate.0 * 100.0,
                row.error_rate.1 * 100.0,
            );
        }
        if !comparison.isolation.is_empty() {
            let _ = writeln!(
                out,
                "\n### Node isolation (ms, bucket-interpolated)\n\n| Window | Import p99 base | cand | Import avg base | cand | Head compute p99 base | cand | CL newPayload p99 base | cand | EL newPayload p99 base | cand |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
            );
            for row in &comparison.isolation {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                    row.window,
                    opt_ms(row.import_p99_ms.0),
                    opt_ms(row.import_p99_ms.1),
                    opt_ms(row.import_avg_ms.0),
                    opt_ms(row.import_avg_ms.1),
                    opt_ms(row.head_compute_p99_ms.0),
                    opt_ms(row.head_compute_p99_ms.1),
                    opt_ms(row.new_payload_p99_ms.0),
                    opt_ms(row.new_payload_p99_ms.1),
                    opt_ms(row.el_new_payload_p99_ms.0),
                    opt_ms(row.el_new_payload_p99_ms.1),
                );
            }
        }
    } else {
        let _ = writeln!(
            out,
            "## Event stream base vs candidate\n\n| Subscribers | Slow | Load | Metric | Base | Candidate |\n|---:|---:|---|---|---:|---:|"
        );
        for run in &comparison.sse {
            let mut base = Vec::new();
            flatten("", &run["base"], &mut base);
            let mut cand = Vec::new();
            flatten("", &run["candidate"], &mut cand);
            for (metric, value) in base {
                let other = cand
                    .iter()
                    .find(|(m, _)| *m == metric)
                    .map_or(Value::Null, |(_, v)| v.clone());
                let show = |v: &Value| match v {
                    Value::Null => "-".to_string(),
                    other => other.to_string(),
                };
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {metric} | {} | {} |",
                    run["subscribers"],
                    run["slow_readers"],
                    run["interference"].as_str().unwrap_or(""),
                    show(&value),
                    show(&other)
                );
            }
        }
    }
    if !comparison.unmatched.is_empty() {
        let _ = writeln!(
            out,
            "\nNot compared:\n- {}",
            comparison.unmatched.join("\n- ")
        );
    }
    out
}

pub fn run(args: CompareArgs) -> Result<Comparison> {
    let read = |path: &PathBuf| -> Result<Value> {
        serde_json::from_slice(
            &fs::read(path).with_context(|| format!("reading {}", path.display()))?,
        )
        .with_context(|| format!("parsing {}", path.display()))
    };
    let (base, cand) = (read(&args.base)?, read(&args.candidate)?);
    let kind = base["kind"].as_str().unwrap_or("").to_string();
    if cand["kind"].as_str().unwrap_or("") != kind {
        bail!("the two reports are of different kinds");
    }
    let comparison = match kind.as_str() {
        "bench" => compare_bench(
            &serde_json::from_value(base)?,
            &serde_json::from_value(cand)?,
            args.latency,
            args.variants,
        ),
        "sse" => compare_sse(
            &serde_json::from_value(base)?,
            &serde_json::from_value(cand)?,
        ),
        other => bail!("cannot compare reports of kind {other:?}"),
    };
    let text = markdown(&comparison);
    println!("{text}");
    if let Some(path) = &args.out {
        fs::write(path, &text).with_context(|| format!("writing {}", path.display()))?;
    }
    if let Some(path) = &args.json {
        report::write_json(path, &comparison)?;
    }
    Ok(comparison)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench::fixtures::{report, row, step};
    use crate::bench::{ColdSlice, StepReport};
    use crate::schedule::Arrival;
    use crate::sse::{BackgroundSettings, SseSettings};
    use crate::workload::{MixIdentity, Profile, StateIdMode};

    /// A named change to a report, for the tests that check each one unpairs it.
    type Change<T> = (&'static str, Box<dyn Fn(&mut T)>);

    fn key() -> RowKey {
        RowKey {
            kind: RowKind::Total,
            corpus_hash: "abc".repeat(10),
            state_id_mode: "finalized".into(),
            endpoint: "block".into(),
            encoding: "ssz".into(),
            transport: "http1".into(),
            layout: "64 connections".into(),
            concurrency: 64,
            arrival: "constant".into(),
            rate_bits: exact(50.0),
            duration_bits: exact(12.0),
            timeout_bits: exact(30.0),
            drain_bits: Some(exact(10.0)),
            cache_regime: "warm".into(),
            skip_extensions: false,
            verify_parity: false,
            mix: None,
            cold_slice: None,
            repetition: 0,
        }
    }

    fn identity(digest: &str) -> MixIdentity {
        MixIdentity {
            digest: digest.to_string(),
            shares: Vec::new(),
        }
    }

    #[test]
    fn deltas() {
        assert_eq!(delta_pct(100.0, 110.0), Some(10.0));
        assert_eq!(delta_pct(100.0, 50.0), Some(-50.0));
        assert_eq!(delta_pct(0.0, 5.0), None);
        assert_eq!(fmt_delta(Some(-3.04)), "-3.0%");
        assert_eq!(fmt_delta(None), "n/a");
    }

    #[test]
    fn keys_name_every_differing_field() {
        let a = key();
        assert!(a.differences(&a).is_empty());
        let mut b = key();
        b.transport = "http2".into();
        b.concurrency = 64;
        b.cache_regime = "cold".into();
        assert_eq!(
            a.differences(&b),
            vec!["transport http1 vs http2", "cache warm vs cold"]
        );
        let mut c = key();
        c.corpus_hash = "def".repeat(10);
        c.rate_bits = exact(500.0);
        assert_eq!(
            a.differences(&c),
            vec!["corpus abcabcabcabc vs defdefdefdef", "rate 50 vs 500"]
        );
        let mut d = key();
        d.state_id_mode = "root".into();
        assert_eq!(a.differences(&d), vec!["state_id finalized vs root"]);
        let mut e = key();
        e.kind = RowKind::Variant;
        e.layout = "8 connections x 16 streams".into();
        e.arrival = "poisson".into();
        e.duration_bits = exact(6.0);
        e.timeout_bits = exact(5.0);
        e.drain_bits = None;
        e.skip_extensions = true;
        e.verify_parity = true;
        e.mix = Some("0123456789abcdef".into());
        e.cold_slice = Some("fedcba9876543210".into());
        e.repetition = 2;
        assert_eq!(
            a.differences(&e),
            vec![
                "row total vs variant",
                "layout 64 connections vs 8 connections x 16 streams",
                "arrival constant vs poisson",
                "duration 12s vs 6s",
                "timeout 30s vs 5s",
                "drain 10s vs unrecorded",
                "skip_extensions false vs true",
                "verify_parity false vs true",
                "mix unrecorded vs 0123456789ab",
                "cold_slice unrecorded vs fedcba987654",
                "repetition 0 vs 2",
            ]
        );
    }

    #[test]
    fn rates_pair_by_exact_value_never_rounded() {
        // Both round to one thousandth of a request per second.
        let base = report(vec![step("genesis", 0.0011, true)]);
        let cand = report(vec![step("genesis", 0.0014, true)]);
        let comparison = compare_bench(&base, &cand, LatencyKind::Corrected, false);
        assert!(comparison.rows.is_empty());
        assert_eq!(comparison.unmatched.len(), 2, "{:?}", comparison.unmatched);
        assert!(comparison.unmatched[0].contains("rate 0.0011 vs 0.0014"));
        // A sum that is not exactly the literal is another rate.
        let sum = report(vec![step("genesis", 0.1 + 0.2, true)]);
        let literal = report(vec![step("genesis", 0.3, true)]);
        assert!(
            compare_bench(&sum, &literal, LatencyKind::Corrected, false)
                .rows
                .is_empty()
        );
        // Zero is zero, whatever its sign.
        assert_eq!(exact(-0.0), exact(0.0));
        assert_eq!(exact(f64::NAN), exact(-f64::NAN));
        let same = compare_bench(&sum, &sum, LatencyKind::Corrected, false);
        assert_eq!(same.rows.len(), 1);
        assert!(same.unmatched.is_empty());
    }

    #[test]
    fn the_run_configuration_is_part_of_the_key() {
        let base = report(vec![step("genesis", 40.0, true)]);
        let changes: Vec<Change<BenchReport>> = vec![
            ("timeout", Box::new(|r| r.timeout_s = 5.0)),
            ("duration", Box::new(|r| r.step_duration_s = 6.0)),
            ("drain", Box::new(|r| r.drain_timeout_s = Some(1.0))),
            ("arrival", Box::new(|r| r.arrival = Arrival::Poisson)),
            ("layout", Box::new(|r| r.connections = 4)),
            ("skip_extensions", Box::new(|r| r.skip_extensions = true)),
            ("verify_parity", Box::new(|r| r.verify_parity = true)),
        ];
        for (field, change) in changes {
            let mut cand = base.clone();
            change(&mut cand);
            let comparison = compare_bench(&base, &cand, LatencyKind::Corrected, false);
            assert!(comparison.rows.is_empty(), "{field}");
            assert!(
                comparison.unmatched[0].contains(field),
                "{field}: {:?}",
                comparison.unmatched
            );
        }
        // HTTP/1.1 carries one request per connection: the stream setting is not part
        // of its layout, but it is of HTTP/2's.
        let mut streams = base.clone();
        streams.h2_streams = 4;
        assert_eq!(
            compare_bench(&base, &streams, LatencyKind::Corrected, false)
                .rows
                .len(),
            1
        );
        let mut h2 = base.clone();
        h2.transport = TransportKind::Http2;
        let mut h2_streams = h2.clone();
        h2_streams.h2_streams = 4;
        let comparison = compare_bench(&h2, &h2_streams, LatencyKind::Corrected, false);
        assert!(comparison.rows.is_empty());
        assert!(comparison.unmatched[0].contains("x 16 streams vs"));
    }

    #[test]
    fn rows_of_an_ineligible_step_are_ineligible_and_kinds_never_collide() {
        // A frozen mix that lost a target: its rows are fine on their own, the step is
        // not.
        let mut mix = step("mix:relay", 100.0, false);
        mix.mix = Some(identity("aa"));
        // A target and a variant with the same name (a target's `default` variant is
        // labelled with the target's name).
        mix.targets = vec![row("proposer_duties", true), row("block", true)];
        mix.variants = vec![row("proposer_duties", true), row("block:ssz", true)];
        let base = report(vec![mix]);
        let comparison = compare_bench(&base, &base, LatencyKind::Corrected, true);
        assert!(
            comparison.unmatched.is_empty(),
            "{:?}",
            comparison.unmatched
        );
        assert_eq!(comparison.rows.len(), 5);
        assert!(comparison.rows.iter().all(|r| r.eligible == (false, false)));
        let kinds: Vec<RowKind> = comparison.rows.iter().map(|r| r.key.kind).collect();
        assert_eq!(
            kinds,
            vec![
                RowKind::Total,
                RowKind::Target,
                RowKind::Target,
                RowKind::Variant,
                RowKind::Variant
            ]
        );
        // An eligible step keeps its rows' own verdicts.
        let mut fine = step("mix:relay", 100.0, true);
        fine.mix = Some(identity("aa"));
        fine.targets = vec![row("proposer_duties", false), row("block", true)];
        let fine = report(vec![fine]);
        let comparison = compare_bench(&fine, &fine, LatencyKind::Corrected, false);
        let eligible: Vec<bool> = comparison.rows.iter().map(|r| r.eligible.0).collect();
        assert_eq!(eligible, vec![true, false, true]);
    }

    #[test]
    fn mixes_pair_only_on_the_same_distribution_and_unrecorded_ones_never() {
        let mix = |digest: Option<&str>| {
            let mut step = step("mix:custom", 100.0, true);
            step.mix = digest.map(identity);
            report(vec![step])
        };
        let same = compare_bench(
            &mix(Some("aa")),
            &mix(Some("aa")),
            LatencyKind::Corrected,
            false,
        );
        assert_eq!(same.rows.len(), 1);
        let other = compare_bench(
            &mix(Some("aa")),
            &mix(Some("bb")),
            LatencyKind::Corrected,
            false,
        );
        assert!(other.rows.is_empty());
        assert!(
            other.unmatched[0].contains("mix aa vs bb"),
            "{:?}",
            other.unmatched
        );
        // Two reports from before the distribution was recorded: same name, and maybe
        // entirely different weights.
        let legacy = compare_bench(&mix(None), &mix(None), LatencyKind::Corrected, false);
        assert!(legacy.rows.is_empty());
        assert_eq!(legacy.unmatched.len(), 2);
        assert!(
            legacy
                .unmatched
                .iter()
                .all(|u| u.contains("not comparable") && u.contains("distribution")),
            "{:?}",
            legacy.unmatched
        );
        // The same for a report without its drain timeout, and a cold step without its
        // slice.
        let mut old = report(vec![step("genesis", 1.0, true)]);
        old.drain_timeout_s = None;
        let comparison = compare_bench(&old, &old, LatencyKind::Corrected, false);
        assert!(comparison.rows.is_empty());
        assert!(comparison.unmatched[0].contains("drain timeout"));
        let cold = |slice: Option<&str>| {
            let mut step = step("block", 20.0, true);
            step.cold_slice = slice.map(|digest| ColdSlice {
                start: 0,
                end: 1,
                digest: digest.to_string(),
            });
            let mut report = report(vec![step]);
            report.cache_regime = "cold".to_string();
            report
        };
        assert!(
            compare_bench(&cold(None), &cold(None), LatencyKind::Corrected, false)
                .rows
                .is_empty()
        );
        assert!(
            compare_bench(
                &cold(Some("a")),
                &cold(Some("b")),
                LatencyKind::Corrected,
                false
            )
            .rows
            .is_empty()
        );
        assert_eq!(
            compare_bench(
                &cold(Some("a")),
                &cold(Some("a")),
                LatencyKind::Corrected,
                false
            )
            .rows
            .len(),
            1
        );
    }

    #[test]
    fn a_key_held_twice_pairs_with_nothing() {
        // `--rates 40,40` runs two steps under one key.
        let twice = report(vec![
            step("genesis", 40.0, true),
            step("genesis", 40.0, true),
        ]);
        let once = report(vec![step("genesis", 40.0, true)]);
        for (base, cand) in [(&twice, &once), (&once, &twice)] {
            let comparison = compare_bench(base, cand, LatencyKind::Corrected, false);
            assert!(comparison.rows.is_empty());
            assert_eq!(comparison.unmatched.len(), 3, "{:?}", comparison.unmatched);
            assert!(
                comparison
                    .unmatched
                    .iter()
                    .all(|u| u.contains("appears 2 times")),
                "{:?}",
                comparison.unmatched
            );
        }
    }

    fn sse_run(subscribers: usize, slow_readers: usize, background: Option<&str>) -> SseRun {
        let mut background_step: Option<StepReport> = None;
        if let Some(digest) = background {
            let mut step = step("background:staking", 100.0, true);
            step.mix = Some(identity(digest));
            background_step = Some(step);
        }
        SseRun {
            subscribers,
            slow_readers,
            transport: TransportKind::Http2,
            interference: if background.is_some() {
                "shared".to_string()
            } else {
                "none".to_string()
            },
            connected: subscribers,
            rejected: Default::default(),
            duration_s: 60.0,
            started_at_unix: 0,
            topics: Vec::new(),
            comments: 0,
            dropped_reported: 0,
            closed_early: 0,
            bytes: 0,
            background: background_step,
            isolation: None,
            errors: Vec::new(),
        }
    }

    fn sse_report(runs: Vec<SseRun>) -> SseReport {
        SseReport {
            kind: "sse".to_string(),
            tool_version: "test".to_string(),
            url: "http://127.0.0.1:5052".to_string(),
            transport: TransportKind::Http2,
            topics: vec!["head".to_string(), "block".to_string()],
            started_at_unix: 0,
            finished_at_unix: 0,
            settings: Some(SseSettings {
                warmup_s: 3.0,
                tail_s: 3.0,
                stall_s: 2.0,
                stall_every_s: 6.0,
                h2_connections: 1,
                background: Some(BackgroundSettings {
                    corpus_hash: "c".repeat(64),
                    state_id_mode: StateIdMode::Finalized,
                    profile: Profile::Staking,
                    rate: 100.0,
                    connections: 64,
                    h2_streams: 16,
                    shared: true,
                }),
            }),
            runs,
        }
    }

    #[test]
    fn event_stream_runs_pair_only_on_the_same_settings() {
        let base = sse_report(vec![sse_run(4, 0, None), sse_run(4, 1, Some("aa"))]);
        let same = compare_sse(&base, &base);
        assert_eq!(same.sse.len(), 2);
        assert!(same.unmatched.is_empty(), "{:?}", same.unmatched);
        // Topic order does not matter; the topics do.
        let mut reordered = base.clone();
        reordered.topics = vec!["block".to_string(), "head".to_string()];
        assert_eq!(compare_sse(&base, &reordered).sse.len(), 2);
        let changes: Vec<Change<SseReport>> = vec![
            ("topics", Box::new(|r| r.topics.push("attestation".into()))),
            ("duration_s", Box::new(|r| r.runs[1].duration_s = 30.0)),
            (
                "warmup_s",
                Box::new(|r| r.settings.as_mut().unwrap().warmup_s = 1.0),
            ),
            (
                "tail_s",
                Box::new(|r| r.settings.as_mut().unwrap().tail_s = 1.0),
            ),
            (
                "stall_s",
                Box::new(|r| r.settings.as_mut().unwrap().stall_s = 1.0),
            ),
            (
                "h2_connections",
                Box::new(|r| r.settings.as_mut().unwrap().h2_connections = 2),
            ),
            (
                "background_rate",
                Box::new(|r| {
                    let settings = r.settings.as_mut().unwrap();
                    settings.background.as_mut().unwrap().rate = 50.0;
                }),
            ),
            (
                "background_profile",
                Box::new(|r| {
                    let settings = r.settings.as_mut().unwrap();
                    settings.background.as_mut().unwrap().profile = Profile::Relay;
                }),
            ),
            (
                "background_mix",
                Box::new(|r| r.runs[1].background.as_mut().unwrap().mix = Some(identity("bb"))),
            ),
        ];
        for (field, change) in changes {
            let mut cand = base.clone();
            change(&mut cand);
            let comparison = compare_sse(&base, &cand);
            assert!(comparison.sse.len() < 2, "{field}");
            assert!(
                comparison.unmatched.iter().any(|u| u.contains(field)),
                "{field}: {:?}",
                comparison.unmatched
            );
        }
        // Stall settings only matter to runs with slow readers.
        let mut stalls = base.clone();
        stalls.settings.as_mut().unwrap().stall_every_s = 1.0;
        let comparison = compare_sse(&base, &stalls);
        assert_eq!(comparison.sse.len(), 1);
        assert_eq!(comparison.sse[0]["slow_readers"], 0);

        // A report without settings, and a key held twice, pair with nothing.
        let mut legacy = base.clone();
        legacy.settings = None;
        let comparison = compare_sse(&legacy, &legacy);
        assert!(comparison.sse.is_empty());
        assert!(
            comparison
                .unmatched
                .iter()
                .all(|u| u.contains("does not record its run settings"))
        );
        let twice = sse_report(vec![sse_run(4, 0, None), sse_run(4, 0, None)]);
        let comparison = compare_sse(&twice, &base);
        assert!(comparison.sse.is_empty());
        assert!(
            comparison
                .unmatched
                .iter()
                .any(|u| u.contains("appear 2 times"))
        );
    }
}
