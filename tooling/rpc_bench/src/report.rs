//! JSON report files and their Markdown rendering.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::bench::{BenchReport, StepReport};
use crate::cl_metrics::{Calls, ClDelta, ElDelta, Isolation};
use crate::parity::ParityReport;
use crate::sse::{SseReport, SseRun};
use crate::stats::VariantReport;

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    fs::write(path, serde_json::to_vec_pretty(value)?)
        .with_context(|| format!("writing {}", path.display()))
}

/// Microseconds as milliseconds with two decimals.
pub fn ms(us: u64) -> String {
    format!("{:.2}", us as f64 / 1000.0)
}

pub fn opt_ms(value: Option<f64>) -> String {
    value.map_or_else(|| "-".to_string(), |v| format!("{v:.1}"))
}

pub fn rate(value: f64) -> String {
    if value >= 100.0 {
        format!("{value:.0}")
    } else if value >= 1.0 {
        format!("{value:.1}")
    } else {
        format!("{value:.2}")
    }
}

fn verdict(eligible: bool) -> &'static str {
    if eligible { "yes" } else { "no" }
}

/// One status line printed while a step finishes.
pub fn step_line(step: &StepReport) -> String {
    match (&step.skipped, &step.total) {
        (Some(reason), _) => format!(
            "{} @ {} rps: skipped ({reason})",
            step.target,
            rate(step.rate)
        ),
        (None, Some(total)) => format!(
            "{} @ {} rps: usable {} rps ({}/{}), p50 {} ms, p99 {} ms, p99.9 {} ms, sched lag p99 {} ms, eligible {}",
            step.target,
            rate(step.rate),
            rate(total.usable_rps),
            total.counters.usable,
            total.counters.scheduled,
            ms(total.corrected_us.p50),
            ms(total.corrected_us.p99),
            ms(total.corrected_us.p999),
            ms(step.scheduler_lag_us.p99),
            verdict(step.eligibility.eligible),
        ),
        (None, None) => format!("{} @ {} rps: no data", step.target, rate(step.rate)),
    }
}

const LATENCY_HEADER: &str = "| Target | Enc | Rate | Usable RPS | OK | Err | Timeout | Unsent | Parity | p50 ms | p99 ms | p99.9 ms | max ms | svc p50 | svc p99 | TTFB p50 | MB/s | Eligible |\n|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|";

fn latency_row(label: &str, rate_value: f64, row: &VariantReport, eligible: bool) -> String {
    let c = &row.counters;
    let bound = if row.corrected_is_lower_bound {
        "≥"
    } else {
        ""
    };
    format!(
        "| {label} | {} | {} | {} | {} | {} | {} | {} | {} | {bound}{} | {bound}{} | {bound}{} | {bound}{} | {} | {} | {} | {:.1} | {} |",
        row.encoding,
        rate(rate_value),
        rate(row.usable_rps),
        c.usable,
        c.errors() - c.parity_mismatch,
        c.timeout_err,
        c.unfinished,
        c.parity_mismatch,
        ms(row.corrected_us.p50),
        ms(row.corrected_us.p99),
        ms(row.corrected_us.p999),
        ms(row.corrected_us.max),
        ms(row.service_us.p50),
        ms(row.service_us.p99),
        ms(row.ttfb_us.p50),
        row.bytes_per_sec / 1e6,
        verdict(eligible),
    )
}

fn calls(c: &Calls) -> String {
    format!("{} / {} / {}", c.count, opt_ms(c.avg_ms), opt_ms(c.p99_ms))
}

fn cl_row(label: &str, cl: &ClDelta) -> String {
    format!(
        "| {label} | {:.0} | {:?} | {} | {} | {} | {} | {} | {} |",
        cl.window_s,
        cl.profile,
        calls(&cl.import),
        calls(&cl.head_compute),
        calls(&cl.new_payload),
        cl.head_advanced
            .map_or_else(|| "-".to_string(), |h| h.to_string()),
        cl.finalized_advanced.map_or_else(
            || "-".to_string(),
            |f| format!("{f} {}s", cl.finalized_unit)
        ),
        cl.rss_after_bytes
            .map_or_else(|| "-".to_string(), |b| format!("{:.2}", b as f64 / 1e9)),
    )
}

const CL_HEADER: &str = "| Window | s | Layout | Imports n / avg / p99* ms | Head compute n / avg / p99* ms | newPayload n / avg / p99* ms | Head +slots | Finalized + | RSS GB |\n|---|---:|---|---|---|---|---:|---:|---:|";

fn el_row(label: &str, el: &ElDelta) -> String {
    let errors: u64 = el.rpc_errors.values().sum();
    format!(
        "| {label} | {:.0} | {} | {} | {} | {} |",
        el.window_s,
        calls(&el.new_payload),
        calls(&el.forkchoice_updated),
        el.rss_after_bytes
            .map_or_else(|| "-".to_string(), |b| format!("{:.2}", b as f64 / 1e9)),
        errors,
    )
}

const EL_HEADER: &str = "| Window | s | newPayload n / avg / p99* ms | forkchoiceUpdated n / avg / p99* ms | RSS GB | RPC errors |\n|---|---:|---|---|---:|---:|";

fn isolation_sections(out: &mut String, windows: &[(String, &Isolation)]) {
    let cl: Vec<String> = windows
        .iter()
        .filter_map(|(label, iso)| iso.cl.as_ref().map(|cl| cl_row(label, cl)))
        .collect();
    if !cl.is_empty() {
        let _ = writeln!(out, "\n### Consensus client during the load\n\n{CL_HEADER}");
        for row in cl {
            let _ = writeln!(out, "{row}");
        }
    }
    let el: Vec<String> = windows
        .iter()
        .filter_map(|(label, iso)| iso.el.as_ref().map(|el| el_row(label, el)))
        .collect();
    if !el.is_empty() {
        let _ = writeln!(out, "\n### Execution client during the load\n\n{EL_HEADER}");
        for row in el {
            let _ = writeln!(out, "{row}");
        }
    }
    if windows
        .iter()
        .any(|(_, iso)| iso.cl.is_some() || iso.el.is_some())
    {
        let _ = writeln!(
            out,
            "\n\\* interpolated within the node's histogram buckets."
        );
    }
}

pub fn bench_markdown(report: &BenchReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "## Beacon API benchmark ({:?}, {} cache, {} x{} in flight, {:.0}s steps, {:?} arrivals)\n",
        report.mode,
        report.cache_regime,
        report.transport.as_str(),
        report.concurrency,
        report.step_duration_s,
        report.arrival
    );
    let _ = writeln!(
        out,
        "Corpus `{}`, state ids `{}`. Latency is measured from each request's intended send time (coordinated-omission corrected); `svc` is service time from the send, TTFB to the response head. Only usable responses enter the latency columns and the usable RPS; `≥` marks steps with timeouts or unsent requests, whose upper percentiles are lower bounds. A step is eligible with no errors, timeouts, unsent requests or parity mismatches, and usable RPS of at least 90% of the offered rate.\n",
        report.corpus_hash,
        report.workload.state_id_mode.as_str()
    );
    let _ = writeln!(out, "{LATENCY_HEADER}");
    for step in &report.steps {
        let rep = if step.repetition > 0 {
            format!(" #{}", step.repetition + 1)
        } else {
            String::new()
        };
        if let Some(reason) = &step.skipped {
            let _ = writeln!(
                out,
                "| {}{rep} | | {} | skipped: {reason} ||||||||||||||| no |",
                step.target,
                rate(step.rate)
            );
            continue;
        }
        let Some(total) = &step.total else { continue };
        let _ = writeln!(
            out,
            "{}",
            latency_row(
                &format!("**{}**{rep}", step.target),
                step.rate,
                total,
                step.eligibility.eligible
            )
        );
        // A row of a step that is not eligible as a whole (a frozen mix that lost a
        // target) is not eligible either, however its own numbers look.
        let step_eligible = step.eligibility.eligible;
        for target in &step.targets {
            let _ = writeln!(
                out,
                "{}",
                latency_row(
                    &target.name,
                    target.offered_rps,
                    target,
                    step_eligible && target.eligibility.eligible
                )
            );
        }
        if step.variants.len() > 1 {
            for variant in &step.variants {
                let _ = writeln!(
                    out,
                    "{}",
                    latency_row(
                        &format!("  {}", variant.name),
                        variant.offered_rps,
                        variant,
                        step_eligible && variant.eligibility.eligible
                    )
                );
            }
        }
    }

    let ineligible: Vec<String> = report
        .steps
        .iter()
        .filter(|s| s.skipped.is_none() && !s.eligibility.eligible)
        .map(|s| {
            format!(
                "- {} @ {}: {}",
                s.target,
                rate(s.rate),
                s.eligibility.reasons.join("; ")
            )
        })
        .collect();
    if !ineligible.is_empty() {
        let _ = writeln!(out, "\nNot eligible:\n{}", ineligible.join("\n"));
    }
    let errors: Vec<String> = report
        .steps
        .iter()
        .flat_map(|step| {
            step.variants
                .iter()
                .filter(|v| !v.error_samples.is_empty())
                .map(move |v| {
                    format!(
                        "- {} @ {}: {}",
                        v.name,
                        rate(step.rate),
                        v.error_samples.join("; ")
                    )
                })
        })
        .collect();
    if !errors.is_empty() {
        let _ = writeln!(out, "\nError samples:\n{}", errors.join("\n"));
    }
    let parity: Vec<String> = report
        .steps
        .iter()
        .flat_map(|step| step.variants.iter())
        .filter(|v| v.counters.parity_mismatch > 0)
        .map(|v| {
            format!(
                "- {}: {} mismatches, e.g. {}",
                v.name,
                v.counters.parity_mismatch,
                v.parity_samples.join("; ")
            )
        })
        .collect();
    if !parity.is_empty() {
        let _ = writeln!(out, "\nParity mismatches:\n{}", parity.join("\n"));
    }
    if !report.notes.is_empty() {
        let _ = writeln!(out, "\nNotes:\n- {}", report.notes.join("\n- "));
    }
    if !report.cold_pools.is_empty() {
        let pools: Vec<String> = report
            .cold_pools
            .iter()
            .map(|p| {
                format!(
                    "- {}: {} of {} cold requests sent",
                    p.target, p.used, p.entries
                )
            })
            .collect();
        let _ = writeln!(out, "\nCold pools:\n{}", pools.join("\n"));
    }

    let mut windows: Vec<(String, &Isolation)> = Vec::new();
    if let Some(idle) = &report.idle {
        windows.push(("idle control".to_string(), idle));
    }
    for step in &report.steps {
        if let Some(isolation) = &step.isolation {
            windows.push((format!("{} @ {}", step.target, rate(step.rate)), isolation));
        }
    }
    if let Some(total) = &report.whole_run {
        windows.push(("**whole run**".to_string(), total));
    }
    isolation_sections(&mut out, &windows);
    out
}

pub fn sse_run_line(run: &SseRun) -> String {
    let mut line = format!(
        "sse {} subscribers ({} connected, {} slow, {}):",
        run.subscribers, run.connected, run.slow_readers, run.interference
    );
    for topic in &run.topics {
        let _ = write!(
            line,
            " {} {} events skew p99 {} ms missing {};",
            topic.topic,
            topic.events,
            ms(topic.skew_us.p99),
            topic.missing_clean
        );
    }
    if run.dropped_reported > 0 {
        let _ = write!(line, " node dropped {}", run.dropped_reported);
    }
    if run.closed_early > 0 {
        let _ = write!(line, " {} streams closed early", run.closed_early);
    }
    line
}

pub fn sse_markdown(report: &SseReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "## Event stream fan-out ({}, {}, topics {})\n",
        report.url,
        report.transport.as_str(),
        report.topics.join(",")
    );
    let _ = writeln!(
        out,
        "| Subscribers | Slow | Load | Connected | Rejected | Topic | Events | Skew p50 ms | Skew p99 ms | Skew max ms | Slot start ms (min / p50 / p99 / max) | Missing (prompt) | Missing (slow) | Delivered |\n|---:|---:|---|---:|---:|---|---:|---:|---:|---:|---|---:|---:|---:|"
    );
    for run in &report.runs {
        let rejected: u64 = run.rejected.values().sum();
        for topic in &run.topics {
            let slot_start = topic.slot_start_ms.map_or_else(
                || "-".to_string(),
                |s| format!("{} / {} / {} / {}", s.min, s.p50, s.p99, s.max),
            );
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {slot_start} | {} | {} | {:.3} |",
                run.subscribers,
                run.slow_readers,
                run.interference,
                run.connected,
                rejected,
                topic.topic,
                topic.events,
                ms(topic.skew_us.p50),
                ms(topic.skew_us.p99),
                ms(topic.skew_us.max),
                topic.missing_clean,
                topic.missing_slow,
                topic.delivered_clean,
            );
        }
    }
    let background: Vec<String> = report
        .runs
        .iter()
        .filter_map(|run| {
            let background = run.background.as_ref()?;
            let total = background.total.as_ref()?;
            Some(format!(
                "| {} | {} | {} | {} | {} | {} | {} |",
                run.subscribers,
                run.interference,
                rate(total.offered_rps),
                rate(total.usable_rps),
                ms(total.corrected_us.p50),
                ms(total.corrected_us.p99),
                verdict(background.eligibility.eligible && total.eligibility.eligible),
            ))
        })
        .collect();
    if !background.is_empty() {
        let _ = writeln!(
            out,
            "\n### Concurrent REST load\n\n| Subscribers | Load | Offered | Usable RPS | p50 ms | p99 ms | Eligible |\n|---:|---|---:|---:|---:|---:|---|\n{}",
            background.join("\n")
        );
    }
    let dropped: Vec<String> = report
        .runs
        .iter()
        .filter(|r| r.dropped_reported > 0 || r.comments > 0)
        .map(|r| {
            format!(
                "- {} subscribers: {} comments, node reported {} dropped messages",
                r.subscribers, r.comments, r.dropped_reported
            )
        })
        .collect();
    if !dropped.is_empty() {
        let _ = writeln!(out, "\nStream comments:\n{}", dropped.join("\n"));
    }
    let closed: Vec<String> = report
        .runs
        .iter()
        .filter(|r| r.closed_early > 0)
        .map(|r| {
            format!(
                "- {} subscribers: the node ended {} of the streams before the run did",
                r.subscribers, r.closed_early
            )
        })
        .collect();
    if !closed.is_empty() {
        let _ = writeln!(out, "\nStreams closed early:\n{}", closed.join("\n"));
    }
    let windows: Vec<(String, &Isolation)> = report
        .runs
        .iter()
        .filter_map(|r| {
            r.isolation
                .as_ref()
                .map(|iso| (format!("{} subscribers", r.subscribers), iso))
        })
        .collect();
    isolation_sections(&mut out, &windows);
    let errors: Vec<String> = report
        .runs
        .iter()
        .flat_map(|r| {
            r.errors
                .iter()
                .map(move |e| format!("- {} subscribers: {e}", r.subscribers))
        })
        .collect();
    if !errors.is_empty() {
        let _ = writeln!(out, "\nErrors:\n{}", errors.join("\n"));
    }
    out
}

pub fn parity_markdown(report: &ParityReport) -> String {
    let mut out = String::new();
    let against = report
        .reference_url
        .as_deref()
        .map_or_else(|| "saved fingerprints".to_string(), str::to_string);
    let _ = writeln!(
        out,
        "## Parity: {} vs {against} (corpus `{}`)\n\n| Target | Enc | Checked | Matched | Mismatched | Errors |\n|---|---|---:|---:|---:|---:|",
        report.url, report.corpus_hash
    );
    for row in &report.rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} |",
            row.name,
            row.encoding,
            row.counts.checked,
            row.counts.matched,
            row.counts.mismatched,
            row.counts.errors
        );
    }
    let t = &report.total;
    let _ = writeln!(
        out,
        "| **total** | | {} | {} | {} | {} |",
        t.checked, t.matched, t.mismatched, t.errors
    );
    let samples: Vec<String> = report
        .rows
        .iter()
        .flat_map(|r| r.samples.iter().map(move |s| format!("- {}: {s}", r.name)))
        .collect();
    if !samples.is_empty() {
        let _ = writeln!(out, "\nSamples:\n{}", samples.join("\n"));
    }
    if !report.skipped.is_empty() {
        let skipped: Vec<String> = report
            .skipped
            .iter()
            .map(|(why, n)| format!("{n} {why}"))
            .collect();
        let _ = writeln!(out, "\nSkipped: {}", skipped.join(", "));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_render_compactly() {
        assert_eq!(ms(1_234), "1.23");
        assert_eq!(ms(0), "0.00");
        assert_eq!(opt_ms(None), "-");
        assert_eq!(opt_ms(Some(12.345)), "12.3");
        assert_eq!(rate(5.0), "5.0");
        assert_eq!(rate(0.05), "0.05");
        assert_eq!(rate(10_000.0), "10000");
    }

    /// The last column of the table row whose first cell is `label`.
    fn verdict_of<'a>(markdown: &'a str, label: &str) -> &'a str {
        markdown
            .lines()
            .find(|line| line.starts_with(&format!("| {label} |")))
            .and_then(|line| line.trim_end_matches('|').rsplit('|').next())
            .map(str::trim)
            .unwrap_or_else(|| panic!("no row {label} in\n{markdown}"))
    }

    #[test]
    fn rows_of_an_ineligible_step_render_as_ineligible() {
        use crate::bench::fixtures::{report, row, step};
        let mut mix = step("mix:relay", 100.0, false);
        mix.targets = vec![row("block", true), row("header", true)];
        mix.variants = vec![row("block:ssz", true), row("header:head", true)];
        let markdown = bench_markdown(&report(vec![mix]));
        assert_eq!(verdict_of(&markdown, "**mix:relay**"), "no");
        assert_eq!(verdict_of(&markdown, "block"), "no");
        assert_eq!(verdict_of(&markdown, "  block:ssz"), "no");
        let mut fine = step("mix:relay", 100.0, true);
        fine.targets = vec![row("block", true), row("header", false)];
        let markdown = bench_markdown(&report(vec![fine]));
        assert_eq!(verdict_of(&markdown, "block"), "yes");
        assert_eq!(verdict_of(&markdown, "header"), "no");
    }

    #[test]
    fn a_background_load_renders_its_steps_verdict() {
        use crate::bench::fixtures::step;
        use crate::sse::SseRun;
        let run = |background: StepReport| SseRun {
            subscribers: 4,
            slow_readers: 0,
            transport: crate::transport::TransportKind::Http1,
            interference: "separate".to_string(),
            connected: 4,
            rejected: Default::default(),
            duration_s: 60.0,
            started_at_unix: 0,
            topics: Vec::new(),
            comments: 0,
            dropped_reported: 0,
            closed_early: 2,
            bytes: 0,
            background: Some(background),
            isolation: None,
            errors: Vec::new(),
        };
        // Its numbers are fine, but the frozen mix lost a target.
        let mut lost = step("background:staking", 100.0, true);
        lost.eligibility.eligible = false;
        let report = SseReport {
            kind: "sse".to_string(),
            tool_version: "test".to_string(),
            url: String::new(),
            transport: crate::transport::TransportKind::Http1,
            topics: vec!["head".to_string()],
            started_at_unix: 0,
            finished_at_unix: 0,
            settings: None,
            runs: vec![run(lost), run(step("background:staking", 100.0, true))],
        };
        let markdown = sse_markdown(&report);
        let verdicts: Vec<&str> = markdown
            .lines()
            .filter(|line| line.starts_with("| 4 | separate |"))
            .map(|line| {
                line.trim_end_matches('|')
                    .rsplit('|')
                    .next()
                    .unwrap()
                    .trim()
            })
            .collect();
        assert_eq!(verdicts, vec!["no", "yes"]);
        assert!(markdown.contains("the node ended 2 of the streams before the run did"));
        assert!(sse_run_line(&report.runs[0]).contains("2 streams closed early"));
    }
}
