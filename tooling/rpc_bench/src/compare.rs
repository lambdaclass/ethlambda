//! `compare`: side-by-side table of two reports (base vs candidate).
//!
//! Bench rows pair only on an exact key: `{corpus_hash, state_id_mode, endpoint,
//! encoding, transport, rate, concurrency, cache_regime}` (plus the repetition index).
//! Rows that do not pair are listed with the key fields that differ, so a comparison
//! across workloads, state id modes, transports or cache regimes is never shown as a
//! like-for-like result. Each side's eligibility is shown next to its numbers.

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

/// What a bench row must share with its counterpart to be compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RowKey {
    pub corpus_hash: String,
    /// How the workload's state-level requests name their state.
    pub state_id_mode: String,
    pub endpoint: String,
    pub encoding: String,
    pub transport: String,
    /// Offered rate in thousandths of a request per second.
    pub rate_milli: u64,
    pub concurrency: usize,
    pub cache_regime: String,
    pub repetition: u32,
}

impl RowKey {
    /// The fields that differ, as `name a vs b`.
    pub fn differences(&self, other: &RowKey) -> Vec<String> {
        let mut out = Vec::new();
        let mut field = |name: &str, a: String, b: String| {
            if a != b {
                out.push(format!("{name} {a} vs {b}"));
            }
        };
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
        field(
            "rate",
            (self.rate_milli as f64 / 1000.0).to_string(),
            (other.rate_milli as f64 / 1000.0).to_string(),
        );
        field(
            "concurrency",
            self.concurrency.to_string(),
            other.concurrency.to_string(),
        );
        field(
            "cache",
            self.cache_regime.clone(),
            other.cache_regime.clone(),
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
    eligible: bool,
    step: &'a StepReport,
}

fn units<'a>(report: &'a BenchReport, variants: bool) -> Vec<Unit<'a>> {
    let mut units = Vec::new();
    let key = |endpoint: &str, encoding: &str, rate: f64, repetition: u32| RowKey {
        corpus_hash: report.corpus_hash.clone(),
        state_id_mode: report.workload.state_id_mode.as_str().to_string(),
        endpoint: endpoint.to_string(),
        encoding: encoding.to_string(),
        transport: report.transport.as_str().to_string(),
        rate_milli: (rate * 1000.0).round() as u64,
        concurrency: report.concurrency,
        cache_regime: report.cache_regime.clone(),
        repetition,
    };
    for step in report.steps.iter().filter(|s| s.skipped.is_none()) {
        let Some(total) = &step.total else { continue };
        units.push(Unit {
            key: key(&step.target, &step.encoding, step.rate, step.repetition),
            label: step.target.clone(),
            report: total,
            eligible: step.eligibility.eligible,
            step,
        });
        for target in &step.targets {
            units.push(Unit {
                key: key(
                    &format!("{}/{}", step.target, target.name),
                    &target.encoding,
                    step.rate,
                    step.repetition,
                ),
                label: format!("  {}", target.name),
                report: target,
                eligible: target.eligibility.eligible,
                step,
            });
        }
        if variants && step.variants.len() > 1 {
            for variant in &step.variants {
                units.push(Unit {
                    key: key(
                        &format!("{}/{}", step.target, variant.name),
                        &variant.encoding,
                        step.rate,
                        step.repetition,
                    ),
                    label: format!("  {}", variant.name),
                    report: variant,
                    eligible: variant.eligibility.eligible,
                    step,
                });
            }
        }
    }
    units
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
                |d| d.join(", "),
            )
    };
    for b in &base_units {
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
                if !b.label.starts_with(' ')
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
                "{} @ {} (base only; closest: {})",
                b.key.endpoint,
                report::rate(b.key.rate_milli as f64 / 1000.0),
                closest(&b.key, &cand_units)
            )),
        }
    }
    for c in &cand_units {
        if !base_units.iter().any(|b| b.key == c.key) {
            comparison.unmatched.push(format!(
                "{} @ {} (candidate only; closest: {})",
                c.key.endpoint,
                report::rate(c.key.rate_milli as f64 / 1000.0),
                closest(&c.key, &base_units)
            ));
        }
    }
    comparison
}

fn sse_key(run: &SseRun) -> (usize, usize, String, String) {
    (
        run.subscribers,
        run.slow_readers,
        run.transport.as_str().to_string(),
        run.interference.clone(),
    )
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
    for b in &base.runs {
        match cand.runs.iter().find(|c| sse_key(c) == sse_key(b)) {
            Some(c) => comparison.sse.push(serde_json::json!({
                "subscribers": b.subscribers,
                "slow_readers": b.slow_readers,
                "interference": b.interference,
                "base": sse_summary(b),
                "candidate": sse_summary(c),
            })),
            None => comparison.unmatched.push(format!(
                "{} subscribers, {} slow, {} load (base only)",
                b.subscribers, b.slow_readers, b.interference
            )),
        }
    }
    for c in &cand.runs {
        if !base.runs.iter().any(|b| sse_key(b) == sse_key(c)) {
            comparison.unmatched.push(format!(
                "{} subscribers, {} slow, {} load (candidate only)",
                c.subscribers, c.slow_readers, c.interference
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
                report::rate(row.key.rate_milli as f64 / 1000.0),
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

    fn key() -> RowKey {
        RowKey {
            corpus_hash: "abc".repeat(10),
            state_id_mode: "finalized".into(),
            endpoint: "block".into(),
            encoding: "ssz".into(),
            transport: "http1".into(),
            rate_milli: 50_000,
            concurrency: 64,
            cache_regime: "warm".into(),
            repetition: 0,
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
        c.rate_milli = 500_000;
        assert_eq!(
            a.differences(&c),
            vec!["corpus abcabcabcabc vs defdefdefdef", "rate 50 vs 500"]
        );
        let mut d = key();
        d.state_id_mode = "root".into();
        assert_eq!(a.differences(&d), vec!["state_id finalized vs root"]);
    }
}
