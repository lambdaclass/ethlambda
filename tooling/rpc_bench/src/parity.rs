//! `parity`: checks that a node answers the workload's immutable requests with the same
//! content as before, or as another node.
//!
//! - **fixture** mode (no `--reference-url`): every fingerprinted request is sent to
//!   `--url` and its fingerprint compared with the one saved at harvest;
//! - **cross** mode: every fingerprinted request is sent to both nodes and the two
//!   answers compared, JSON by its canonical form (`version` and `data`, keys sorted)
//!   and SSZ byte for byte. A JSON mismatch names the first path where the two differ.
//!   Requests marked as an extension or as node-specific are skipped, since another
//!   implementation is not expected to match them.
//!
//! Each answer must also pass the usual checks (status, `Content-Type`,
//! `Eth-Consensus-Version`, shape and count); one that does not is an error, not a
//! mismatch.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::beacon::{self, BeaconClient, Encoding, fingerprint_view, first_difference, judge};
use crate::cli::{parse_count, parse_duration, unix_now};
use crate::report;
use crate::stats::Outcome;
use crate::workload::{self, COLD_DIR, Request, Workload};

const MAX_SAMPLES: usize = 5;

#[derive(Debug, Clone, clap::Args)]
pub struct ParityArgs {
    /// Workload directory written by `harvest`.
    #[arg(long)]
    pub workload: PathBuf,
    /// Beacon API base URL of the node under test.
    #[arg(long, default_value = "http://127.0.0.1:5052")]
    pub url: String,
    /// A second node to compare with, instead of the saved fingerprints.
    #[arg(long)]
    pub reference_url: Option<String>,
    /// Only these targets (comma-separated); `target:variant` for one variant.
    #[arg(long, value_delimiter = ',')]
    pub targets: Vec<String>,
    /// Also check the cold pool (cross mode only: it has no saved fingerprints).
    #[arg(long)]
    pub cold: bool,
    #[arg(long, value_parser = parse_count, default_value = "8")]
    pub concurrency: usize,
    #[arg(long, value_parser = parse_duration, default_value = "120s")]
    pub timeout: Duration,
    /// Fail when anything mismatched or errored.
    #[arg(long)]
    pub strict: bool,
    #[arg(long)]
    pub report: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParityMode {
    Fixture,
    Cross,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityCounts {
    pub checked: u64,
    pub matched: u64,
    pub mismatched: u64,
    /// Answers that failed the usual checks, on either side.
    pub errors: u64,
}

impl ParityCounts {
    fn add(&mut self, other: &ParityCounts) {
        self.checked += other.checked;
        self.matched += other.matched;
        self.mismatched += other.mismatched;
        self.errors += other.errors;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParityRow {
    /// `target` or `target:variant`.
    pub name: String,
    pub encoding: String,
    pub counts: ParityCounts,
    pub samples: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParityReport {
    pub kind: String,
    pub tool_version: String,
    pub mode: ParityMode,
    pub url: String,
    pub reference_url: Option<String>,
    pub corpus_hash: String,
    pub started_at_unix: u64,
    pub finished_at_unix: u64,
    pub rows: Vec<ParityRow>,
    pub total: ParityCounts,
    /// Requests left out, with why.
    pub skipped: BTreeMap<String, u64>,
}

impl ParityReport {
    pub fn clean(&self) -> bool {
        self.total.mismatched == 0 && self.total.errors == 0 && self.total.checked > 0
    }
}

/// What one request's check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Match,
    Mismatch(String),
    Error(String),
}

/// One answer, checked and reduced to what comparing needs.
struct Answer {
    fingerprint: String,
    /// The canonical view of a JSON answer, for naming where two differ.
    view: Option<Value>,
}

async fn fetch(client: &BeaconClient, request: &Request) -> Result<Answer, String> {
    let http = request.to_http().map_err(|e| format!("{e:#}"))?;
    let response = client.send(&http).await.map_err(|e| format!("{e:#}"))?;
    if !response.is_success() {
        return Err(format!(
            "HTTP {}: {}",
            response.status,
            beacon::error_summary(&response.body)
        ));
    }
    let mut expect = request.expect.clone();
    expect.fingerprint = None;
    let judged = judge(&expect, &response.headers, &response.body, false);
    if judged.outcome != Outcome::Usable {
        return Err(format!("{:?}: {}", judged.outcome, judged.detail));
    }
    let fingerprint = beacon::fingerprint(expect.encoding, &response.body)
        .ok_or_else(|| "body is not JSON".to_string())?;
    let view = match expect.encoding {
        Encoding::Json => serde_json::from_slice::<Value>(&response.body)
            .ok()
            .map(|v| fingerprint_view(&v)),
        Encoding::Ssz => None,
    };
    Ok(Answer { fingerprint, view })
}

/// Checks one request: against its saved fingerprint, or against the reference node.
pub async fn check(
    client: &BeaconClient,
    reference: Option<&BeaconClient>,
    request: &Request,
) -> Verdict {
    let ours = match fetch(client, request).await {
        Ok(answer) => answer,
        Err(e) => return Verdict::Error(format!("node: {e}")),
    };
    match reference {
        None => match &request.expect.fingerprint {
            Some(saved) if *saved == ours.fingerprint => Verdict::Match,
            Some(saved) => Verdict::Mismatch(format!(
                "saved {}, got {}",
                beacon::truncate(saved, 21),
                beacon::truncate(&ours.fingerprint, 21)
            )),
            None => Verdict::Error("no saved fingerprint".to_string()),
        },
        Some(reference) => {
            let theirs = match fetch(reference, request).await {
                Ok(answer) => answer,
                Err(e) => return Verdict::Error(format!("reference: {e}")),
            };
            if ours.fingerprint == theirs.fingerprint {
                return Verdict::Match;
            }
            let at = match (&ours.view, &theirs.view) {
                (Some(a), Some(b)) => {
                    first_difference(a, b).unwrap_or_else(|| "unknown".to_string())
                }
                _ => "bytes".to_string(),
            };
            Verdict::Mismatch(format!("differs at {at}"))
        }
    }
}

fn selected(filter: &[String], target: &str, variant: &str) -> bool {
    filter.is_empty()
        || filter
            .iter()
            .any(|wanted| match workload::split_key(wanted) {
                (t, None) => t == target,
                (t, Some(v)) => t == target && v == variant,
            })
}

pub async fn run(args: ParityArgs) -> Result<ParityReport> {
    let mode = match args.reference_url {
        Some(_) => ParityMode::Cross,
        None => ParityMode::Fixture,
    };
    if args.cold && mode == ParityMode::Fixture {
        bail!("the cold pool has no saved fingerprints; --cold needs --reference-url");
    }
    let workload = Workload::load(&args.workload)?;
    let mut bundles = vec![workload.clone()];
    if args.cold {
        bundles.push(Workload::load(&args.workload.join(COLD_DIR))?);
    }
    let client = BeaconClient::new(&args.url, args.timeout)?.retrying_when_busy();
    let reference = match &args.reference_url {
        Some(url) => Some(BeaconClient::new(url, args.timeout)?.retrying_when_busy()),
        None => None,
    };
    let started_at_unix = unix_now();

    let mut skipped: BTreeMap<String, u64> = BTreeMap::new();
    let mut jobs: Vec<(String, String, Request)> = Vec::new();
    for bundle in &bundles {
        for target in &bundle.targets {
            for request in &target.requests {
                if !selected(&args.targets, &target.name, &request.variant) {
                    continue;
                }
                let reason = if request.live {
                    Some("live")
                } else if mode == ParityMode::Cross && request.extension {
                    Some("extension")
                } else if mode == ParityMode::Cross && request.node_specific {
                    Some("node_specific")
                } else if mode == ParityMode::Fixture && request.expect.fingerprint.is_none() {
                    Some("no_fingerprint")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    *skipped.entry(reason.to_string()).or_insert(0) += 1;
                    continue;
                }
                let name = workload::variant_label(&target.name, &request.variant);
                let encoding = request.expect.encoding.as_str().to_string();
                jobs.push((name, encoding, request.clone()));
            }
        }
    }
    eprintln!("checking {} requests ({mode:?} mode)", jobs.len());

    let semaphore = Arc::new(Semaphore::new(args.concurrency.max(1)));
    let mut handles = Vec::with_capacity(jobs.len());
    for (name, encoding, request) in jobs {
        let client = client.clone();
        let reference = reference.clone();
        let semaphore = semaphore.clone();
        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await;
            let verdict = check(&client, reference.as_ref(), &request).await;
            (name, encoding, request.path, verdict)
        }));
    }
    let mut rows: Vec<ParityRow> = Vec::new();
    for handle in handles {
        let (name, encoding, path, verdict) = handle.await?;
        let row = match rows.iter_mut().position(|r| r.name == name) {
            Some(i) => &mut rows[i],
            None => {
                rows.push(ParityRow {
                    name: name.clone(),
                    encoding: encoding.clone(),
                    counts: ParityCounts::default(),
                    samples: Vec::new(),
                });
                rows.last_mut().expect("just pushed")
            }
        };
        if row.encoding != encoding {
            row.encoding = "mixed".to_string();
        }
        row.counts.checked += 1;
        let sample = match verdict {
            Verdict::Match => {
                row.counts.matched += 1;
                None
            }
            Verdict::Mismatch(detail) => {
                row.counts.mismatched += 1;
                Some(format!(
                    "mismatch: {detail} ({})",
                    beacon::truncate(&path, 120)
                ))
            }
            Verdict::Error(detail) => {
                row.counts.errors += 1;
                Some(format!(
                    "error: {detail} ({})",
                    beacon::truncate(&path, 120)
                ))
            }
        };
        if let Some(sample) = sample
            && row.samples.len() < MAX_SAMPLES
        {
            row.samples.push(sample);
        }
    }
    let mut total = ParityCounts::default();
    for row in &rows {
        total.add(&row.counts);
    }
    let report = ParityReport {
        kind: "parity".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        mode,
        url: client.base().to_string(),
        reference_url: reference.as_ref().map(|r| r.base().to_string()),
        corpus_hash: workload.meta.corpus_hash.clone(),
        started_at_unix,
        finished_at_unix: unix_now(),
        rows,
        total,
        skipped,
    };
    report::write_json(&args.report, &report)?;
    println!("{}", report::parity_markdown(&report));
    eprintln!("report written to {}", args.report.display());
    if args.strict && !report.clean() {
        bail!(
            "parity failed: {} mismatched, {} errors of {} checked",
            report.total.mismatched,
            report.total.errors,
            report.total.checked
        );
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_filters() {
        assert!(selected(&[], "block", "ssz"));
        let filter = vec!["block:ssz".to_string(), "genesis".to_string()];
        assert!(selected(&filter, "block", "ssz"));
        assert!(!selected(&filter, "block", "json"));
        assert!(selected(&filter, "genesis", "default"));
        assert!(!selected(&filter, "header", "root"));
    }

    #[test]
    fn a_report_is_clean_only_with_checks_and_no_failures() {
        let mut report = ParityReport {
            kind: "parity".into(),
            tool_version: "t".into(),
            mode: ParityMode::Fixture,
            url: "http://x".into(),
            reference_url: None,
            corpus_hash: String::new(),
            started_at_unix: 0,
            finished_at_unix: 0,
            rows: Vec::new(),
            total: ParityCounts::default(),
            skipped: BTreeMap::new(),
        };
        assert!(!report.clean());
        report.total = ParityCounts {
            checked: 3,
            matched: 3,
            ..ParityCounts::default()
        };
        assert!(report.clean());
        report.total.errors = 1;
        assert!(!report.clean());
    }
}
