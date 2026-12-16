//! End-to-end runs of every command against in-process mock Beacon API nodes.

mod mock;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use ethlambda_rpc_bench::beacon::{BeaconClient, Encoding, Expect, Shape};
use ethlambda_rpc_bench::bench::{self, BenchMode, BenchReport, LoadConfig, Picker};
use ethlambda_rpc_bench::cl_metrics::ClProfile;
use ethlambda_rpc_bench::compare::{self, CompareArgs};
use ethlambda_rpc_bench::harvest::encode_hex;
use ethlambda_rpc_bench::harvest::{self, HarvestArgs};
use ethlambda_rpc_bench::parity::{self, ParityArgs, ParityMode, ParityReport};
use ethlambda_rpc_bench::schedule::{Arrival, Schedule};
use ethlambda_rpc_bench::sse::{self, SseArgs};
use ethlambda_rpc_bench::transport::{Endpoint, TransportKind};
use ethlambda_rpc_bench::workload::{
    COLD_DIR, Pool, Profile, Request, StateIdMode, Target, Workload,
};
use mock::{Fault, Mock, MockConfig};

/// A directory removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "ethlambda-rpc-bench-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn path(&self, name: &str) -> String {
        self.join(name).display().to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Parser)]
struct HarvestCli {
    #[command(flatten)]
    args: HarvestArgs,
}

#[derive(Parser)]
struct BenchCli {
    #[command(subcommand)]
    mode: BenchMode,
}

#[derive(Parser)]
struct SseCli {
    #[command(flatten)]
    args: SseArgs,
}

#[derive(Parser)]
struct ParityCli {
    #[command(flatten)]
    args: ParityArgs,
}

#[derive(Parser)]
struct CompareCli {
    #[command(flatten)]
    args: CompareArgs,
}

/// `fixed` options (flag-value pairs after any leading positional words) with `extra`
/// appended; a flag in `extra` replaces the same flag in `fixed`.
fn argv<'a>(fixed: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
    let overridden: Vec<&str> = extra
        .iter()
        .copied()
        .filter(|a| a.starts_with("--"))
        .collect();
    let mut all = vec!["test"];
    let mut i = 0;
    while i < fixed.len() {
        let word = fixed[i];
        if word.starts_with("--") && overridden.contains(&word) {
            i += 2;
            continue;
        }
        all.push(word);
        i += 1;
    }
    all.extend_from_slice(extra);
    all
}

async fn harvest(url: &str, out: &Path, extra: &[&str]) -> Workload {
    let out = out.display().to_string();
    let fixed = [
        "--url",
        url,
        "--out",
        &out,
        "--slots",
        "64",
        "--validators",
        "100",
        "--requests",
        "4",
        "--blocks",
        "8",
        "--da-blocks",
        "4",
        "--cold-blocks",
        "0",
        "--cold-states",
        "0",
        "--timeout",
        "30s",
    ];
    let cli = HarvestCli::try_parse_from(argv(&fixed, extra)).unwrap();
    harvest::run(cli.args).await.unwrap()
}

/// Runs `bench <mode>` with short, quiet steps.
async fn bench(
    mode: &str,
    url: &str,
    workload: &Path,
    report: &Path,
    extra: &[&str],
) -> BenchReport {
    let workload = workload.display().to_string();
    let report = report.display().to_string();
    let fixed = [
        mode,
        "--url",
        url,
        "--workload",
        &workload,
        "--report",
        &report,
        "--duration",
        "600ms",
        "--cooldown",
        "0s",
        "--drain-timeout",
        "5s",
        "--timeout",
        "10s",
        "--connections",
        "8",
    ];
    let cli = BenchCli::try_parse_from(argv(&fixed, extra)).unwrap();
    bench::run(bench::BenchArgs { mode: cli.mode })
        .await
        .unwrap()
}

async fn parity(workload: &Path, url: &str, report: &Path, extra: &[&str]) -> ParityReport {
    let workload = workload.display().to_string();
    let report = report.display().to_string();
    let fixed = ["--workload", &workload, "--url", url, "--report", &report];
    let cli = ParityCli::try_parse_from(argv(&fixed, extra)).unwrap();
    parity::run(cli.args).await.unwrap()
}

fn compare_reports(base: &Path, candidate: &Path, extra: &[&str]) -> compare::Comparison {
    let base = base.display().to_string();
    let candidate = candidate.display().to_string();
    let fixed = ["--base", &base, "--candidate", &candidate];
    let cli = CompareCli::try_parse_from(argv(&fixed, extra)).unwrap();
    compare::run(cli.args).unwrap()
}

/// Targets whose requests read a state named by `--state-id`.
const STATE_TARGETS: &[&str] = &[
    "state_root",
    "state_fork",
    "finality_checkpoints",
    "randao",
    "debug_state",
    "validator",
    "validators_get",
    "validators_post",
    "balances_get",
    "balances_post",
    "validators_all",
    "balances_all",
    "committees",
    "sync_committees",
];

/// The state id a state-level path names (`/eth/v1/beacon/states/<id>/...` or
/// `/eth/v2/debug/beacon/states/<id>`).
fn state_id_of(path: &str) -> &str {
    let (_, rest) = path.split_once("/states/").expect("a state-level path");
    rest.split(['/', '?']).next().unwrap()
}

/// The HTTP status a node answers a GET with.
async fn status(url: &str, path: &str) -> u16 {
    let client = BeaconClient::new(url, Duration::from_secs(10)).unwrap();
    client.get(path, Encoding::Json).await.unwrap().status
}

/// `(epoch, slot)` of every single-committee request a node saw, in arrival order.
fn committee_lookups(queries: &[String]) -> Vec<(u64, u64)> {
    queries
        .iter()
        .filter_map(|query| {
            let param = |name: &str| {
                query
                    .split('&')
                    .find_map(|p| p.strip_prefix(&format!("{name}=")[..]))?
                    .parse::<u64>()
                    .ok()
            };
            Some((param("epoch")?, param("slot")?))
        })
        .collect()
}

/// Every step ran, is eligible, and every scheduled request came back usable.
fn assert_all_eligible(report: &BenchReport) {
    assert!(!report.steps.is_empty());
    for step in &report.steps {
        assert!(
            step.skipped.is_none(),
            "{} skipped: {:?}",
            step.target,
            step.skipped
        );
        let total = step.total.as_ref().unwrap();
        assert!(
            step.eligibility.eligible,
            "{} @ {} not eligible: {:?} {:?}",
            step.target, step.rate, step.eligibility.reasons, total.error_samples
        );
        assert!(total.counters.scheduled > 0, "{}", step.target);
        assert_eq!(
            total.counters.usable, total.counters.scheduled,
            "{}",
            step.target
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn harvest_is_deterministic_complete_and_leaves_the_cold_pool_unread() {
    let node = Mock::start(MockConfig::default()).await;
    let reference = Mock::start(MockConfig {
        custody: 4..20,
        ..MockConfig::default()
    })
    .await;
    let dir = TempDir::new("harvest");
    let extra = [
        "--reference-url",
        reference.url.as_str(),
        "--cold-blocks",
        "40",
        "--cold-states",
        "4",
    ];
    let first = harvest(&node.url, &dir.join("a"), &extra).await;
    let again = harvest(&node.url, &dir.join("b"), &extra).await;
    assert_eq!(first.meta.corpus_hash, again.meta.corpus_hash);
    let other_seed = harvest(&node.url, &dir.join("c"), &["--seed", "7"]).await;
    assert_ne!(first.meta.corpus_hash, other_seed.meta.corpus_hash);

    // Anchoring and sampling.
    let meta = &first.meta;
    assert_eq!(meta.anchor.head_slot, mock::HEAD);
    assert_eq!(meta.anchor.finalized_slot, mock::FINALIZED);
    assert_eq!(meta.anchor.state_root, mock::state_root(mock::FINALIZED));
    assert!(
        meta.anchor.window_skipped > 0,
        "the mock skips every 7th slot"
    );
    assert_eq!(meta.clock.slot_duration_ms, mock::SECONDS_PER_SLOT * 1000);
    let split = &meta.validators;
    assert_eq!(
        (
            split.sampled_active,
            split.sampled_pending,
            split.sampled_exited
        ),
        (80, 10, 10)
    );
    assert_eq!(split.seen_active, mock::ACTIVE);
    // Only the columns both nodes hold.
    assert_eq!(meta.da.common_columns, (4..16).collect::<Vec<u64>>());
    assert!(meta.da.blob_blocks > 0);
    assert!(meta.states.iter().all(|s| s.available), "{:?}", meta.states);

    // Every target the catalog lists is there (the refreshed ones are rebuilt per step)
    // and the node answered every candidate usefully.
    let names: BTreeSet<&str> = first.targets.iter().map(|t| t.name.as_str()).collect();
    for (name, _) in ethlambda_rpc_bench::workload::TARGETS {
        let refreshed = ethlambda_rpc_bench::workload::is_refreshed(name);
        assert_eq!(names.contains(name), !refreshed, "{name}");
    }
    for target in &first.targets {
        assert_eq!(
            target.rejected, 0,
            "{}: {:?}",
            target.name, target.rejection_samples
        );
    }
    assert!(meta.notes.is_empty(), "{:?}", meta.notes);
    // Immutable requests are fingerprinted, live ones never.
    let block = first.target("block").unwrap();
    assert!(
        block
            .requests
            .iter()
            .all(|r| r.expect.fingerprint.is_some())
    );
    assert!(
        block
            .requests
            .iter()
            .all(|r| r.expect.fork.as_deref() == Some(mock::FORK))
    );
    let live = first.target("attestation_data").unwrap();
    assert!(
        live.requests
            .iter()
            .all(|r| r.live && r.expect.fingerprint.is_none())
    );
    assert!(live.requests[0].path.contains("{slot}"));
    let columns = first.target("data_columns").unwrap();
    let variants: BTreeSet<&str> = columns
        .requests
        .iter()
        .map(|r| r.variant.as_str())
        .collect();
    assert_eq!(
        variants,
        [
            "all_json", "all_ssz", "n1_json", "n1_ssz", "n8_json", "n8_ssz"
        ]
        .into()
    );
    assert!(
        first
            .target("balances_post")
            .unwrap()
            .requests
            .iter()
            .any(|r| r.extension && r.variant == "ids512_ssz")
    );
    assert!(first.target("config_spec").unwrap().requests[0].node_specific);
    assert_rewards_and_light_client_targets(&first);
    let client = BeaconClient::new(&node.url, Duration::from_secs(10)).unwrap();
    let sync = harvest::refresh_target(&client, &first.meta, "sync_committee_rewards")
        .await
        .unwrap();
    assert_sync_committee_rewards(&sync);

    // The cold pool: distinct roots older than the window, none of them read yet.
    let cold = Workload::load(&dir.join("a").join(COLD_DIR)).unwrap();
    let cold_blocks = cold.target("block").unwrap();
    assert_eq!(cold_blocks.requests.len(), 40);
    let window_floor = mock::HEAD - 63;
    let mut seen = BTreeSet::new();
    for request in &cold_blocks.requests {
        assert!(request.slot.unwrap() < window_floor);
        assert!(
            seen.insert(request.path.clone()),
            "duplicate {}",
            request.path
        );
        assert_eq!(node.hits(&request.path), 0, "{} was read", request.path);
    }
    assert_eq!(cold.target("state_fork").unwrap().requests.len(), 4);
    assert_ne!(cold.meta.corpus_hash, first.meta.corpus_hash);
    // The rewards of every cold block but the one asked for to learn whether the node
    // still computes them.
    let cold_rewards = cold.target("block_rewards").unwrap();
    assert_eq!(cold_rewards.requests.len(), 39);
    for request in &cold_rewards.requests {
        assert_eq!(request.variant, "cold");
        assert_eq!(node.hits(&request.path), 0, "{} was read", request.path);
    }
}

/// `(variant, how many)` of a target's requests.
fn variants(target: &Target) -> std::collections::BTreeMap<String, usize> {
    target.info().variants
}

/// The ids a reward filter names, as validator indices.
fn named(request: &Request) -> BTreeSet<u64> {
    request
        .body
        .as_ref()
        .and_then(|body| body.as_array())
        .into_iter()
        .flatten()
        .map(|id| {
            let id = id.as_str().unwrap();
            match id.strip_prefix("0x") {
                Some(digits) => u64::from_str_radix(digits, 16).unwrap(),
                None => id.parse().unwrap(),
            }
        })
        .collect()
}

/// Sync committee rewards rebuilt for the head's committee, as before each step.
fn assert_sync_committee_rewards(target: &Target) {
    assert_eq!(target.rejected, 0, "{:?}", target.rejection_samples);
    // The head's committee: every member, some twice, and one who is no member.
    assert_eq!(
        variants(target),
        [
            ("all", 1),
            ("index", 4),
            ("mixed", 4),
            ("nonmember", 1),
            ("pubkeys", 4),
            ("repeated", 1),
        ]
        .map(|(name, n)| (name.to_string(), n))
        .into()
    );
    for request in &target.requests {
        assert!(request.path.ends_with("/rewards/sync_committee/head") && request.live);
        let expected = match request.variant.as_str() {
            "all" | "pubkeys" | "mixed" => mock::SYNC_MEMBERS as usize,
            "index" | "repeated" => 1,
            _ => 0,
        };
        assert_eq!(request.expect.count, Some(expected), "{}", request.variant);
    }
}

/// The rewards and light client targets of a harvest from the default node.
fn assert_rewards_and_light_client_targets(workload: &Workload) {
    let block = workload.target("block_rewards").unwrap();
    assert_eq!(
        variants(block),
        [("finalized", 1), ("head", 1), ("root", 8), ("slot", 8)]
            .map(|(name, n)| (name.to_string(), n))
            .into()
    );
    for request in &block.requests {
        let pinned = request.variant == "root" || request.variant == "slot";
        assert_eq!(request.live, !pinned, "{}", request.path);
        assert_eq!(
            request.expect.fingerprint.is_some(),
            pinned,
            "{}",
            request.path
        );
        assert!(!pinned || request.slot.unwrap() <= mock::FINALIZED);
    }

    // Filters by every spelling, each naming that many validators, compounding ones
    // among them. The epoch is the latest settled one when sent.
    let attestations = workload.target("attestation_rewards").unwrap();
    let names = variants(attestations);
    for size in [1usize, 16, 64, 512, 1024, 4096] {
        for kind in ["index", "pubkey", "mixed"] {
            let variant = format!("ids{size}_{kind}");
            assert_eq!(names.get(&variant), Some(&4), "{variant}: {names:?}");
        }
    }
    let mut compounding = 0;
    for request in &attestations.requests {
        assert!(
            request
                .path
                .ends_with("/rewards/attestations/{settled_epoch}"),
            "{}",
            request.path
        );
        assert!(request.live && request.expect.fingerprint.is_none());
        let ids = named(request);
        if request.variant == "unknown" {
            assert_eq!(request.expect.count, Some(0));
            assert!(ids.iter().all(|index| *index >= 1 << 40), "{ids:?}");
            continue;
        }
        assert_eq!(request.expect.count, Some(ids.len()), "{}", request.variant);
        assert!(ids.iter().all(|index| *index < mock::ACTIVE), "{ids:?}");
        compounding += ids.iter().filter(|i| mock::is_compounding(**i)).count();
    }
    assert!(compounding > 0);
    let everyone = workload.target("attestation_rewards_all").unwrap();
    let bodies: Vec<Option<&serde_json::Value>> =
        everyone.requests.iter().map(|r| r.body.as_ref()).collect();
    assert_eq!(bodies, [None, Some(&serde_json::json!([]))]);

    // Finalized checkpoints' bootstraps, fixed and laid out as their fork's.
    let bootstraps = workload.target("lc_bootstrap").unwrap();
    assert_eq!(variants(bootstraps)["json"], 3);
    for request in &bootstraps.requests {
        assert!(request.expect.fingerprint.is_some() && !request.live);
        assert_eq!(request.expect.fork.as_deref(), Some(mock::FORK));
        let light_client = request.expect.light_client.as_ref();
        assert_eq!(light_client.is_some(), request.variant == "ssz");
    }
    for name in ["lc_finality_update", "lc_optimistic_update"] {
        let latest = workload.target(name).unwrap();
        assert!(latest.requests.iter().all(|r| r.live), "{name}");
        assert_eq!(variants(latest).len(), 2, "{name}");
    }

    // Ranges from a held period: fixed while every period asked for is behind finality,
    // live once they reach further.
    let updates = workload.target("lc_updates").unwrap();
    let names = variants(updates);
    for count in [1, 8, 32, 128, 129] {
        assert_eq!(names[&format!("n{count}_json")], 4, "{names:?}");
        assert_eq!(names[&format!("n{count}_ssz")], 4, "{names:?}");
    }
    let finalized_period =
        mock::FINALIZED / (mock::EPOCHS_PER_SYNC_COMMITTEE_PERIOD * mock::SLOTS_PER_EPOCH);
    for request in &updates.requests {
        let param = |name: &str| -> u64 {
            let (_, query) = request.path.split_once('?').unwrap();
            let value = query.split('&').find_map(|p| p.strip_prefix(name)).unwrap();
            value.parse().unwrap()
        };
        let (start, count) = (param("start_period="), param("count="));
        assert!(!request.expect.versioned, "{}", request.path);
        if request.variant.starts_with("none") {
            assert_eq!(request.expect.count, Some(0));
            assert!(!request.live);
            continue;
        }
        assert!(start >= mock::FIRST_HELD_PERIOD, "{}", request.path);
        assert_eq!(request.expect.max_count, Some(count.min(128) as usize));
        assert_eq!(
            request.live,
            start + count > finalized_period,
            "{}",
            request.path
        );
        assert_eq!(request.expect.fingerprint.is_none(), request.live);
        if let Some(schedule) = request
            .expect
            .light_client
            .as_ref()
            .and_then(|ssz| ssz.schedule.as_ref())
        {
            // The blob parameters change the digest within one fork.
            let digests: Vec<&str> = schedule.digests.iter().map(|d| d.digest.as_str()).collect();
            assert_eq!(
                digests,
                [
                    encode_hex(&mock::fork_digest(0)),
                    encode_hex(&mock::fork_digest(mock::BLOB_CHANGE_EPOCH))
                ]
            );
        } else {
            assert!(request.variant.ends_with("_json"), "{}", request.variant);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewards_and_light_client_sweeps_are_eligible_and_faults_never_usable() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("rewards");
    let workload = dir.join("w");
    harvest(&node.url, &workload, &[]).await;
    // The committee the harvest saw has rotated out by the time of the run.
    node.rotate_sync_committee(1000);
    let targets = [
        "block_rewards",
        "attestation_rewards",
        "attestation_rewards_all",
        "sync_committee_rewards",
        "lc_bootstrap",
        "lc_updates",
        "lc_finality_update",
        "lc_optimistic_update",
        "lc_updates:none_json",
        "lc_updates:none_ssz",
    ];
    let report = bench(
        "sweep",
        &node.url,
        &workload,
        &dir.join("healthy.json"),
        &[
            "--targets",
            &targets.join(","),
            "--rates",
            "40",
            "--verify-parity",
        ],
    )
    .await;
    assert_all_eligible(&report);
    assert_eq!(report.steps.len(), targets.len());
    // An empty range is a usable answer of no bytes.
    let none = report
        .steps
        .iter()
        .find(|s| s.target == "lc_updates:none_ssz")
        .unwrap();
    assert_eq!(none.total.as_ref().unwrap().bytes, 0);
    let h2 = bench(
        "sweep",
        &node.url,
        &workload,
        &dir.join("h2.json"),
        &[
            "--targets",
            "lc_updates,lc_finality_update,attestation_rewards_all",
            "--rates",
            "40",
            "--transport",
            "http2",
            "--connections",
            "2",
        ],
    )
    .await;
    assert_all_eligible(&h2);

    // Each wrong answer is counted apart, with a sample saying what was wrong.
    for (fault, target, outcome, reason) in [
        (
            Fault::BadFraming,
            "lc_updates:n1_ssz",
            "malformed",
            "bytes left",
        ),
        (
            Fault::UnknownDigest,
            "lc_updates:n1_ssz",
            "malformed",
            "0xdeadbeef",
        ),
        (
            Fault::TooManyChunks,
            "lc_updates:n129_ssz",
            "malformed",
            "more than the 128",
        ),
        (
            Fault::TooManyChunks,
            "lc_updates:n128_json",
            "malformed",
            "more than the 128",
        ),
        (
            Fault::EmptyBootstrap,
            "lc_bootstrap:ssz",
            "empty",
            "empty SSZ body",
        ),
        (
            Fault::TotalNotSum,
            "block_rewards:root",
            "malformed",
            "add up to",
        ),
        (
            Fault::UnknownExpands,
            "attestation_rewards:unknown",
            "malformed",
            "expected 0",
        ),
    ] {
        let faulty = Mock::start(MockConfig {
            fault: Some(fault),
            ..MockConfig::default()
        })
        .await;
        let report = bench(
            "sweep",
            &faulty.url,
            &workload,
            &dir.join("fault.json"),
            &["--targets", target, "--rates", "40", "--duration", "300ms"],
        )
        .await;
        let step = &report.steps[0];
        let total = step.total.as_ref().unwrap();
        let counted = match outcome {
            "malformed" => total.counters.malformed,
            _ => total.counters.empty,
        };
        assert!(total.counters.scheduled > 0, "{fault:?}");
        assert_eq!(
            counted, total.counters.scheduled,
            "{fault:?} {target}: {:?}",
            total.error_samples
        );
        assert!(!step.eligibility.eligible);
        assert!(
            total.error_samples[0].contains(reason),
            "{fault:?} {target}: {:?}",
            total.error_samples
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_rewards_or_light_client_data_is_still_harvested() {
    let bare = Mock::start(MockConfig {
        missing: vec!["/eth/v1/beacon/rewards", "/eth/v1/beacon/light_client"],
        ..MockConfig::default()
    })
    .await;
    let dir = TempDir::new("bare");
    let workload = harvest(&bare.url, &dir.join("w"), &[]).await;
    let notes = &workload.meta.notes;
    for name in [
        "block_rewards",
        "attestation_rewards",
        "sync_committee_rewards",
        "lc_bootstrap",
        "lc_updates",
        "lc_finality_update",
        "lc_optimistic_update",
    ] {
        assert!(workload.target(name).is_none(), "{name}");
        let note = notes.iter().find(|n| n.starts_with(&format!("{name}:")));
        // The refreshed target's note is the one its trial at harvest leaves.
        assert!(
            note.is_some_and(|n| n.contains("skipped") || n.contains("no usable request")),
            "{name}: {notes:?}"
        );
    }
    assert!(workload.target("attestation_rewards_all").is_none());
    // Everything else is there as ever.
    assert!(workload.target("block").is_some() && workload.target("sync_duties").is_some());

    // A node that only lacks a finality update (its finalized block is not stored yet)
    // loses just that target.
    let fresh = Mock::start(MockConfig {
        missing: vec!["/eth/v1/beacon/light_client/finality_update"],
        ..MockConfig::default()
    })
    .await;
    let workload = harvest(&fresh.url, &dir.join("fresh"), &[]).await;
    assert!(workload.target("lc_finality_update").is_none());
    assert!(workload.target("lc_optimistic_update").is_some());
    assert_eq!(workload.meta.notes.len(), 1, "{:?}", workload.meta.notes);
    assert!(workload.meta.notes[0].starts_with("lc_finality_update: skipped"));

    // A spec without a key SSZ is checked with costs the SSZ requests alone: all of them
    // without the committee size, the update ranges' without the fork schedule.
    for (key, ssz_targets, note) in [
        (
            "SYNC_COMMITTEE_SIZE",
            &[][..],
            "light client data: no SSZ requests",
        ),
        (
            "GENESIS_FORK_VERSION",
            &["lc_bootstrap", "lc_finality_update", "lc_optimistic_update"][..],
            "lc_updates: no SSZ requests",
        ),
    ] {
        let node = Mock::start(MockConfig {
            spec_without: vec![key],
            ..MockConfig::default()
        })
        .await;
        let workload = harvest(&node.url, &dir.join(key), &[]).await;
        for name in [
            "lc_bootstrap",
            "lc_updates",
            "lc_finality_update",
            "lc_optimistic_update",
        ] {
            let target = workload.target(name).unwrap();
            assert!(!target.requests.is_empty(), "{key} {name}");
            let ssz = target
                .requests
                .iter()
                .any(|r| r.expect.encoding == Encoding::Ssz);
            assert_eq!(ssz, ssz_targets.contains(&name), "{key} {name}");
        }
        let notes = &workload.meta.notes;
        assert_eq!(notes.len(), 1, "{key}: {notes:?}");
        assert!(notes[0].starts_with(note), "{key}: {notes:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn light_client_events_have_a_latency_from_their_signature_slot() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("lc-sse");
    let report_path = dir.path("lc-sse.json");
    let cli = SseCli::try_parse_from([
        "test",
        "--url",
        node.url.as_str(),
        "--subscribers",
        "2",
        "--duration",
        "900ms",
        "--warmup",
        "100ms",
        "--tail",
        "100ms",
        "--topics",
        "head,light_client_finality_update,light_client_optimistic_update",
        "--report",
        &report_path,
    ])
    .unwrap();
    let report = sse::run(cli.args).await.unwrap();
    let run = &report.runs[0];
    assert_eq!(run.connected, 2);
    for topic in [
        "light_client_finality_update",
        "light_client_optimistic_update",
    ] {
        let t = run.topics.iter().find(|t| t.topic == topic).unwrap();
        assert!(t.events > 0, "{topic}");
        assert!(t.slot_start_ms.is_some(), "{topic}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sweeps_over_http1_and_h2c_are_eligible_and_compare_only_like_for_like() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("sweep");
    harvest(&node.url, &dir.join("w"), &[]).await;
    let metrics = node.metrics_url();
    let targets = "genesis,header:root,block,validators_post:ids512,attestation_data,data_columns:n8_ssz,proposer_duties,aggregate_attestation";
    let common = [
        "--targets",
        targets,
        "--rates",
        "40",
        "--verify-parity",
        "--cl-metrics-url",
        metrics.as_str(),
        "--el-metrics-url",
        metrics.as_str(),
        "--scrape-interval",
        "200ms",
    ];
    let h1 = bench(
        "sweep",
        &node.url,
        &dir.join("w"),
        &dir.join("h1.json"),
        &common,
    )
    .await;
    assert_all_eligible(&h1);
    assert_eq!(h1.steps.len(), 8);
    assert_eq!(h1.transport, TransportKind::Http1);
    assert_eq!(h1.cache_regime, "warm");
    let block = h1.steps.iter().find(|s| s.target == "block").unwrap();
    assert_eq!(block.encoding, "mixed");
    assert_eq!(block.variants.len(), 2);
    assert!(block.variants.iter().all(|v| v.ttfb_us.count > 0));
    let isolation = block.isolation.as_ref().unwrap();
    let cl = isolation.cl.as_ref().unwrap();
    assert_eq!(cl.profile, ClProfile::Ethlambda);
    assert!(cl.import.count > 0 && cl.head_compute.count > 0);
    assert!(cl.phases.contains_key("cl"));
    assert!(isolation.el.as_ref().unwrap().new_payload.count > 0);
    assert!(h1.whole_run.is_some());
    let aggregate = h1
        .steps
        .iter()
        .find(|s| s.target == "aggregate_attestation")
        .unwrap();
    assert_eq!(aggregate.variants.len(), 2);

    let h2 = bench(
        "sweep",
        &node.url,
        &dir.join("w"),
        &dir.join("h2.json"),
        &[
            &common[..],
            &[
                "--transport",
                "http2",
                "--connections",
                "2",
                "--h2-streams",
                "4",
            ],
        ]
        .concat(),
    )
    .await;
    assert_all_eligible(&h2);
    assert_eq!(h2.transport, TransportKind::Http2);
    assert_eq!(h2.concurrency, 8);

    let again = bench(
        "sweep",
        &node.url,
        &dir.join("w"),
        &dir.join("h1b.json"),
        &common,
    )
    .await;
    let same = compare_reports(&dir.join("h1.json"), &dir.join("h1b.json"), &["--variants"]);
    assert!(same.unmatched.is_empty(), "{:?}", same.unmatched);
    assert!(same.rows.len() >= 8);
    assert!(same.rows.iter().all(|r| r.comparable()));
    assert!(!same.isolation.is_empty());
    assert_eq!(again.corpus_hash, h1.corpus_hash);

    // Another transport never pairs up, and says why.
    let across = compare_reports(&dir.join("h1.json"), &dir.join("h2.json"), &[]);
    assert!(across.rows.is_empty());
    assert!(!across.unmatched.is_empty());
    assert!(
        across
            .unmatched
            .iter()
            .all(|u| u.contains("transport http1 vs http2")
                || u.contains("transport http2 vs http1")),
        "{:?}",
        across.unmatched
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn content_and_parity_failures_are_never_usable() {
    let node = Mock::start(MockConfig::default()).await;
    let ignores_accept = Mock::start(MockConfig {
        json_for_ssz: true,
        ..MockConfig::default()
    })
    .await;
    let drifted = Mock::start(MockConfig {
        corrupt_blocks: true,
        ..MockConfig::default()
    })
    .await;
    let dir = TempDir::new("failures");
    let workload = dir.join("w");
    // Pinned state roots, so the state-level requests (every extension among them) are
    // fingerprinted and reach the parity checks.
    harvest(&node.url, &workload, &["--state-id", "root"]).await;

    // An SSZ request answered with JSON is a content error, never a hit.
    let report = bench(
        "sweep",
        &ignores_accept.url,
        &workload,
        &dir.join("json.json"),
        &["--targets", "block:ssz", "--rates", "40"],
    )
    .await;
    let step = &report.steps[0];
    let total = step.total.as_ref().unwrap();
    assert_eq!(total.counters.content_mismatch, total.counters.scheduled);
    assert_eq!(total.counters.usable, 0);
    assert_eq!(total.usable_rps, 0.0);
    assert!(total.achieved_rps > 0.0);
    assert!(!step.eligibility.eligible);
    assert!(total.error_samples[0].contains("application/octet-stream"));

    // A changed block is a parity mismatch only when parity is checked, and then it is
    // not usable.
    let checked = bench(
        "sweep",
        &drifted.url,
        &workload,
        &dir.join("parity.json"),
        &["--targets", "block", "--rates", "40", "--verify-parity"],
    )
    .await;
    let total = checked.steps[0].total.as_ref().unwrap();
    assert_eq!(total.counters.parity_mismatch, total.counters.scheduled);
    assert_eq!(total.counters.usable, 0);
    assert_eq!(total.service_us.count, 0);
    assert!(
        checked.steps[0]
            .eligibility
            .reasons
            .iter()
            .any(|r| r.contains("parity"))
    );
    let unchecked = bench(
        "sweep",
        &drifted.url,
        &workload,
        &dir.join("noparity.json"),
        &["--targets", "block", "--rates", "40"],
    )
    .await;
    assert_all_eligible(&unchecked);

    // Fixture parity: clean against the harvested node, block mismatches elsewhere.
    let clean = parity(&workload, &node.url, &dir.join("p1.json"), &[]).await;
    assert_eq!(clean.mode, ParityMode::Fixture);
    assert!(clean.clean(), "{:?}", clean.rows);
    assert!(clean.total.checked > 50);
    let drift = parity(&workload, &drifted.url, &dir.join("p2.json"), &[]).await;
    let block_json = drift.rows.iter().find(|r| r.name == "block:json").unwrap();
    assert_eq!(block_json.counts.mismatched, block_json.counts.checked);
    let genesis = drift.rows.iter().find(|r| r.name == "genesis").unwrap();
    assert_eq!(genesis.counts.matched, 1);

    // Cross parity names where JSON differs; SSZ differs in its bytes.
    let cross = parity(
        &workload,
        &node.url,
        &dir.join("p3.json"),
        &["--reference-url", drifted.url.as_str()],
    )
    .await;
    assert_eq!(cross.mode, ParityMode::Cross);
    let block_json = cross.rows.iter().find(|r| r.name == "block:json").unwrap();
    assert!(
        block_json.samples[0].contains("differs at data.message.body.graffiti"),
        "{:?}",
        block_json.samples
    );
    let block_ssz = cross.rows.iter().find(|r| r.name == "block:ssz").unwrap();
    assert!(block_ssz.samples[0].contains("differs at bytes"));
    assert!(cross.skipped.contains_key("extension"));
    assert!(cross.skipped.contains_key("node_specific"));
    assert!(cross.skipped.contains_key("live"));
    let itself = parity(
        &workload,
        &node.url,
        &dir.join("p4.json"),
        &["--reference-url", node.url.as_str()],
    )
    .await;
    assert!(itself.clean(), "{:?}", itself.rows);
    // A reference that ignores Accept fails the SSZ checks: an error, not a match.
    let content = parity(
        &workload,
        &node.url,
        &dir.join("p5.json"),
        &[
            "--reference-url",
            ignores_accept.url.as_str(),
            "--targets",
            "block:ssz",
        ],
    )
    .await;
    assert_eq!(content.total.errors, content.total.checked);
    assert!(content.rows[0].samples[0].contains("reference: ContentMismatch"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frozen_mixes_and_cold_runs() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("mix");
    let workload = dir.join("w");
    harvest(
        &node.url,
        &workload,
        &["--cold-blocks", "60", "--cold-states", "4"],
    )
    .await;

    for profile in ["staking", "relay", "indexer"] {
        let report = bench(
            "mix",
            &node.url,
            &workload,
            &dir.join(&format!("{profile}.json")),
            &["--profile", profile, "--rates", "40"],
        )
        .await;
        assert_all_eligible(&report);
        let step = &report.steps[0];
        assert_eq!(step.target, format!("mix:{profile}"));
        let weights = match profile {
            "staking" => Profile::Staking,
            "relay" => Profile::Relay,
            _ => Profile::Indexer,
        }
        .weights()
        .len();
        assert!(
            step.targets.len() <= weights && step.targets.len() >= 3,
            "{}",
            step.targets.len()
        );
        assert!(step.notes.is_empty(), "{:?}", step.notes);
    }

    // A frozen mix that lost a target still runs, but is never eligible.
    let no_da = dir.join("no-da");
    harvest(&node.url, &no_da, &["--da-blocks", "0"]).await;
    let report = bench(
        "mix",
        &node.url,
        &no_da,
        &dir.join("indexer-no-da.json"),
        &["--profile", "indexer", "--rates", "20"],
    )
    .await;
    let step = &report.steps[0];
    assert!(step.total.is_some());
    assert!(!step.eligibility.eligible);
    assert!(
        step.eligibility
            .reasons
            .iter()
            .any(|r| r.contains("frozen") && r.contains("data_columns:n8_ssz")),
        "{:?}",
        step.eligibility.reasons
    );

    // Cold: every request reads a root nothing else read, once.
    let cold = bench(
        "cold",
        &node.url,
        &workload,
        &dir.join("cold.json"),
        &[
            "--targets",
            "header,block,data_columns",
            "--rates",
            "40",
            "--duration",
            "1s",
        ],
    )
    .await;
    assert_all_eligible(&cold);
    assert_eq!(cold.cache_regime, "cold");
    let cold_meta = Workload::load(&workload.join(COLD_DIR)).unwrap();
    assert_eq!(cold.corpus_hash, cold_meta.meta.corpus_hash);
    let usage = cold
        .cold_pools
        .iter()
        .find(|p| p.target == "block")
        .unwrap();
    assert_eq!(usage.entries, 60);
    assert_eq!(usage.used, 40);
    let block_paths = &cold_meta.target("block").unwrap().requests;
    let hits: Vec<u64> = block_paths.iter().map(|r| node.hits(&r.path)).collect();
    assert_eq!(hits.iter().sum::<u64>(), 40);
    assert!(hits.iter().all(|h| *h <= 1), "{hits:?}");
    let states = bench(
        "cold",
        &node.url,
        &workload,
        &dir.join("cold-states.json"),
        &["--targets", "state_fork", "--duration", "1s"],
    )
    .await;
    assert_all_eligible(&states);
    assert_eq!(states.steps.len(), 3);

    // A plan that does not fit the pool is refused before any load.
    let too_much = BenchCli::try_parse_from([
        "test",
        "cold",
        "--url",
        node.url.as_str(),
        "--workload",
        &workload.display().to_string(),
        "--report",
        &dir.path("x.json"),
        "--targets",
        "block",
        "--rates",
        "1000",
    ])
    .unwrap();
    let error = bench::run(bench::BenchArgs {
        mode: too_much.mode,
    })
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("does not fit the pool"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn event_stream_fan_out_with_slow_readers_and_shared_h2c_load() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("sse");
    let workload = dir.join("w");
    harvest(&node.url, &workload, &[]).await;
    let report_path = dir.path("sse.json");
    let workload_arg = workload.display().to_string();
    let metrics = node.metrics_url();
    let cli = SseCli::try_parse_from([
        "test",
        "--url",
        node.url.as_str(),
        "--subscribers",
        "1,4",
        "--slow-readers",
        "1",
        "--duration",
        "1500ms",
        "--warmup",
        "200ms",
        "--tail",
        "300ms",
        "--stall",
        "200ms",
        "--stall-every",
        "300ms",
        "--transport",
        "http2",
        "--share-connections",
        "--background-workload",
        &workload_arg,
        "--background-rate",
        "20",
        "--cl-metrics-url",
        metrics.as_str(),
        "--report",
        &report_path,
    ])
    .unwrap();
    let committees_path = "/eth/v1/beacon/states/finalized/committees";
    let refreshes_before = refreshes(&node, committees_path);
    let report = sse::run(cli.args).await.unwrap();
    assert_eq!(report.runs.len(), 2);
    // The staking mix's single-committee requests are rebuilt before each run.
    assert_eq!(refreshes(&node, committees_path) - refreshes_before, 2);
    let settings = report.settings.as_ref().unwrap();
    assert_eq!((settings.warmup_s, settings.tail_s), (0.2, 0.3));
    let background_settings = settings.background.as_ref().unwrap();
    assert_eq!(background_settings.profile, Profile::Staking);
    assert!(background_settings.shared);
    for run in &report.runs {
        assert_eq!(run.closed_early, 0, "{:?}", run.errors);
        let background = run.background.as_ref().unwrap();
        // Captured when the run started, for the streams and the load alike.
        assert_eq!(background.started_at_unix, run.started_at_unix);
        assert!(
            background.eligibility.eligible,
            "{:?}",
            background.eligibility
        );
        let mix = background.mix.as_ref().unwrap();
        assert!(mix.shares.iter().any(|s| s.target == "committees"));
    }
    // A run lasts 1.5 s, so its start is at least a second before the report's end.
    assert!(report.runs[1].started_at_unix < report.finished_at_unix);
    // One subscriber is always a prompt reader.
    assert_eq!(report.runs[0].slow_readers, 0);
    let run = &report.runs[1];
    assert_eq!(
        (run.subscribers, run.connected, run.slow_readers),
        (4, 4, 1)
    );
    assert_eq!(run.interference, "shared");
    assert!(run.rejected.is_empty());
    for topic in ["head", "block", "attestation"] {
        let t = run.topics.iter().find(|t| t.topic == topic).unwrap();
        assert!(t.events > 0, "{topic}: no events");
        assert!(t.skew_us.count > 0, "{topic}: no skew");
        assert!(t.delivered_clean > 0.9, "{topic}: {}", t.delivered_clean);
        assert_eq!(t.slot_start_ms.is_some(), topic != "attestation");
    }
    // Every subscriber read the node's "dropped 2 messages" comment.
    assert!(run.dropped_reported >= 8, "{}", run.dropped_reported);
    let background = run.background.as_ref().unwrap().total.as_ref().unwrap();
    assert!(background.counters.usable > 0);
    assert!(run.isolation.as_ref().unwrap().cl.is_some());

    // The node refuses subscribers past its limit.
    let limited = Mock::start(MockConfig {
        max_subscribers: 3,
        ..MockConfig::default()
    })
    .await;
    let report_path = dir.path("sse-limited.json");
    let cli = SseCli::try_parse_from([
        "test",
        "--url",
        limited.url.as_str(),
        "--subscribers",
        "4",
        "--duration",
        "600ms",
        "--warmup",
        "100ms",
        "--tail",
        "100ms",
        "--report",
        &report_path,
    ])
    .unwrap();
    let limited_report = sse::run(cli.args).await.unwrap();
    let run = &limited_report.runs[0];
    assert_eq!(run.connected, 3);
    assert_eq!(run.rejected.get(&503), Some(&1));
    let comparison = compare_reports(
        Path::new(&dir.path("sse.json")),
        Path::new(&dir.path("sse.json")),
        &[],
    );
    assert_eq!(comparison.sse.len(), 2);
    assert!(comparison.unmatched.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn beacon_metric_layout_and_the_health_gate() {
    let node = Mock::start(MockConfig {
        beacon_metrics: true,
        ..MockConfig::default()
    })
    .await;
    let dir = TempDir::new("layout");
    let workload = dir.join("w");
    harvest(&node.url, &workload, &[]).await;
    let metrics = node.metrics_url();
    let report = bench(
        "sweep",
        &node.url,
        &workload,
        &dir.join("beacon.json"),
        &[
            "--targets",
            "genesis",
            "--rates",
            "40",
            "--cl-metrics-url",
            metrics.as_str(),
            "--idle-window",
            "200ms",
        ],
    )
    .await;
    assert_all_eligible(&report);
    let cl = report.steps[0]
        .isolation
        .as_ref()
        .and_then(|i| i.cl.as_ref())
        .unwrap();
    assert_eq!(cl.profile, ClProfile::Beacon);
    assert_eq!(cl.finalized_unit, "epoch");
    assert!(cl.import.count > 0 && cl.head_compute.count > 0);
    assert!(report.idle.is_some());

    // A node whose head is fifty slots behind gets no load.
    let stale = Mock::start(MockConfig {
        head_lag_slots: 50,
        ..MockConfig::default()
    })
    .await;
    let report = bench(
        "sweep",
        &stale.url,
        &workload,
        &dir.join("stale.json"),
        &[
            "--targets",
            "genesis",
            "--rates",
            "40,80",
            "--max-head-age",
            "30s",
            "--health-wait",
            "300ms",
        ],
    )
    .await;
    assert_eq!(report.steps.len(), 2);
    assert!(report.steps.iter().all(|s| s.skipped.is_some()));
    assert!(report.steps[0].skipped.as_ref().unwrap().contains("old"));
    assert!(!report.steps[0].eligibility.eligible);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn busy_answers_are_retried_at_harvest_and_slow_answers_sent_on_time_stay_eligible() {
    // A node whose admission queue is full answers 503 once per POST path: the
    // harvest retries rather than dropping candidates (which would make the workload
    // depend on the node's momentary load).
    let busy = Mock::start(MockConfig {
        busy_once_posts: true,
        ..MockConfig::default()
    })
    .await;
    let dir = TempDir::new("busy");
    let workload = harvest(&busy.url, &dir.join("w"), &["--state-id", "root"]).await;
    for target in &workload.targets {
        assert_eq!(
            target.rejected, 0,
            "{}: {:?}",
            target.name, target.rejection_samples
        );
    }
    let state = mock::state_root(mock::FINALIZED);
    assert!(busy.hits(&format!("/eth/v1/beacon/states/{state}/validators")) >= 2);
    assert!(
        !workload
            .target("validators_post")
            .unwrap()
            .requests
            .is_empty()
    );

    // Answers slower than the gap between requests: every request still leaves on time,
    // so the step delivers its rate; the cost shows in the latencies, not the rate.
    let slow = Mock::start(MockConfig {
        slow_genesis: std::time::Duration::from_millis(700),
        ..MockConfig::default()
    })
    .await;
    let report = bench(
        "sweep",
        &slow.url,
        &dir.join("w"),
        &dir.join("slow.json"),
        &["--targets", "genesis", "--rates", "4", "--duration", "1s"],
    )
    .await;
    assert_all_eligible(&report);
    let step = &report.steps[0];
    assert!(step.elapsed_s >= 1.4, "elapsed {}", step.elapsed_s);
    assert!(step.window_s < 1.2, "window {}", step.window_s);
    assert!(step.total.as_ref().unwrap().corrected_us.p50 >= 690_000);

    // Refreshed targets are rebuilt before every step, not once per target.
    let node = Mock::start(MockConfig::default()).await;
    let fresh = dir.join("fresh");
    harvest(&node.url, &fresh, &[]).await;
    let pool_path = "/eth/v2/beacon/pool/attestations";
    let before = node.hits(pool_path);
    let report = bench(
        "sweep",
        &node.url,
        &fresh,
        &dir.join("aggregate.json"),
        &[
            "--targets",
            "aggregate_attestation",
            "--rates",
            "40",
            "--repetitions",
            "3",
        ],
    )
    .await;
    assert_all_eligible(&report);
    assert_eq!(report.steps.len(), 3);
    // One refresh reads four slots of the pool here; three steps, three refreshes.
    let reads = node.hits(pool_path) - before;
    assert!(reads >= 12, "{reads} pool reads");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finalized_harvest_and_its_runs_outlive_finalization_on_a_pruning_node() {
    // A non-archival node: an epoch finalizes right after the registry read, and the
    // state the harvest anchored on is pruned before its candidates are validated.
    let pruning = MockConfig {
        prune_states: true,
        finalize_during_harvest: 1,
        ..MockConfig::default()
    };
    let node = Mock::start(pruning.clone()).await;
    let dir = TempDir::new("finalized");
    let workload = harvest(&node.url, &dir.join("w"), &[]).await;
    let meta = &workload.meta;
    assert_eq!(meta.state_id_mode, StateIdMode::Finalized);
    assert_eq!(
        node.finalized_slot(),
        mock::FINALIZED + mock::SLOTS_PER_EPOCH
    );
    let anchored = mock::state_root(mock::FINALIZED);
    let by_root = format!("/eth/v1/beacon/states/{anchored}/root");
    assert_eq!(status(&node.url, &by_root).await, 404);

    // Every state-level request names `finalized` (or `head`), is live and has no
    // fingerprint, and none was dropped.
    for name in STATE_TARGETS {
        let target = workload
            .target(name)
            .unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(target.rejected, 0, "{name}: {:?}", target.rejection_samples);
        assert!(!target.requests.is_empty(), "{name}");
        for request in &target.requests {
            let id = state_id_of(&request.path);
            assert!(id == "finalized" || id == "head", "{}", request.path);
            assert!(request.live, "{}", request.path);
            assert!(request.expect.fingerprint.is_none(), "{}", request.path);
            assert!(request.state_root.is_none(), "{}", request.path);
        }
    }
    assert!(meta.notes.is_empty(), "{:?}", meta.notes);
    // Whole-epoch reads name no epoch; single committees are rebuilt by each step.
    let committees = workload.target("committees").unwrap();
    assert_eq!(committees.requests.len(), 1);
    assert_eq!(committees.requests[0].variant, "epoch");
    assert_eq!(
        committees.requests[0].path,
        "/eth/v1/beacon/states/finalized/committees"
    );
    assert_eq!(
        workload.target("sync_committees").unwrap().requests[0].path,
        "/eth/v1/beacon/states/finalized/sync_committees"
    );
    assert_eq!(meta.refresh.committees_per_slot, 2);
    assert!(meta.refreshes("committees", Some("slot_index")));

    // Pinned to the root, the same harvest loses what it validates after the pruning.
    let pinned_node = Mock::start(pruning).await;
    let pinned = harvest(
        &pinned_node.url,
        &dir.join("pinned"),
        &["--state-id", "root"],
    )
    .await;
    for name in [
        "validators_post",
        "balances_post",
        "validators_all",
        "balances_all",
        "committees",
        "sync_committees",
    ] {
        let target = pinned.target(name).unwrap();
        assert!(target.requests.is_empty(), "{name}");
        assert!(target.rejected > 0, "{name}");
        assert!(
            target.rejection_samples[0].contains("HTTP 404"),
            "{name}: {:?}",
            target.rejection_samples
        );
    }

    // Runs after it: every state-level request is still answered, parity checks pass.
    let report = bench(
        "sweep",
        &node.url,
        &dir.join("w"),
        &dir.join("state.json"),
        &[
            "--targets",
            "validators_post,balances_post,validators_all,balances_all,sync_committees,debug_state",
            "--rates",
            "40",
            "--verify-parity",
        ],
    )
    .await;
    assert_all_eligible(&report);
    assert_eq!(report.steps.len(), 6);
    assert_eq!(report.workload.state_id_mode, StateIdMode::Finalized);

    // The finalized checkpoint's boundary slot is empty here, so its block (what the
    // `finalized` header names) is an epoch behind the `finalized` state.
    let state_epoch = node.finalized_slot() / mock::SLOTS_PER_EPOCH;
    let client = BeaconClient::new(&node.url, Duration::from_secs(10)).unwrap();
    let header = client
        .get_json("/eth/v1/beacon/headers/finalized")
        .await
        .unwrap();
    let header_slot: u64 = header["data"]["header"]["message"]["slot"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(header_slot / mock::SLOTS_PER_EPOCH + 1, state_epoch);
    // Each step asks for the committees of the epoch the finalized state is in at its
    // refresh, and finality moves on right after every refresh, as in a run longer than
    // an epoch: an epoch taken from the header would be out of reach by then.
    let committees_path = "/eth/v1/beacon/states/finalized/committees";
    node.move_finality_on_read(committees_path, "index=0");
    let seen_before = node.queries(committees_path).len();
    let report = bench(
        "sweep",
        &node.url,
        &dir.join("w"),
        &dir.join("committees.json"),
        &[
            "--targets",
            "committees",
            "--rates",
            "40",
            "--repetitions",
            "3",
            "--verify-parity",
        ],
    )
    .await;
    assert_all_eligible(&report);
    assert_eq!(report.steps.len(), 3);
    for step in &report.steps {
        let names: BTreeSet<&str> = step.variants.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(
            names,
            ["committees:epoch", "committees:slot_index"].into(),
            "{names:?}"
        );
    }
    let queries = &node.queries(committees_path)[seen_before..];
    let refreshes = queries.iter().filter(|q| *q == "index=0").count();
    assert_eq!(refreshes, 3, "one refresh per step");
    let lookups = committee_lookups(queries);
    let epochs: BTreeSet<u64> = lookups.iter().map(|(epoch, _)| *epoch).collect();
    assert_eq!(
        epochs,
        [state_epoch, state_epoch + 1, state_epoch + 2].into(),
        "{lookups:?}"
    );
    assert!(
        lookups
            .iter()
            .all(|(epoch, slot)| slot / mock::SLOTS_PER_EPOCH == *epoch),
        "{lookups:?}"
    );
    // The epoch the harvest saw is out of the finalized state's reach by now.
    let harvest_epoch = mock::FINALIZED / mock::SLOTS_PER_EPOCH;
    assert!(harvest_epoch + 1 < node.finalized_slot() / mock::SLOTS_PER_EPOCH);
    let stale = format!(
        "{committees_path}?epoch={harvest_epoch}&slot={}&index=0",
        mock::FINALIZED
    );
    assert_eq!(status(&node.url, &stale).await, 400);

    // A refresh that rebuilds nothing skips the step rather than measuring the stored
    // whole-epoch variant alone under the same name.
    node.busy_committee_lookups(true);
    let report = bench(
        "sweep",
        &node.url,
        &dir.join("w"),
        &dir.join("busy.json"),
        &["--targets", "committees", "--rates", "40"],
    )
    .await;
    let step = &report.steps[0];
    assert_eq!(
        step.skipped.as_deref(),
        Some("no usable request after refresh")
    );
    assert!(!step.eligibility.eligible);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_harvest_reads_the_head_state_and_refreshes_its_committees() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("head");
    let workload = harvest(&node.url, &dir.join("w"), &["--state-id", "head"]).await;
    assert_eq!(workload.meta.state_id_mode, StateIdMode::Head);
    for name in STATE_TARGETS {
        let target = workload.target(name).unwrap();
        assert_eq!(target.rejected, 0, "{name}: {:?}", target.rejection_samples);
        for request in &target.requests {
            assert_eq!(state_id_of(&request.path), "head", "{}", request.path);
            assert!(request.live && request.expect.fingerprint.is_none());
        }
    }
    // One `head` variant per state metadata target, not two copies of it.
    let fork = workload.target("state_fork").unwrap();
    assert_eq!(fork.requests.len(), 1);
    assert!(
        workload.meta.notes.iter().any(|n| n.contains("head state")),
        "{:?}",
        workload.meta.notes
    );
    let committees_path = "/eth/v1/beacon/states/head/committees";
    let seen_before = node.queries(committees_path).len();
    let report = bench(
        "sweep",
        &node.url,
        &dir.join("w"),
        &dir.join("head.json"),
        &["--targets", "committees", "--rates", "40"],
    )
    .await;
    assert_all_eligible(&report);
    assert_eq!(report.workload.state_id_mode, StateIdMode::Head);
    let lookups = committee_lookups(&node.queries(committees_path)[seen_before..]);
    assert!(!lookups.is_empty());
    let head_epoch = mock::HEAD / mock::SLOTS_PER_EPOCH;
    assert!(lookups.iter().all(|(epoch, _)| *epoch == head_epoch));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_root_harvest_pins_and_fingerprints_the_state_and_pairs_only_with_root_runs() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("root");
    let workload = harvest(&node.url, &dir.join("w"), &["--state-id", "root"]).await;
    let meta = &workload.meta;
    assert_eq!(meta.state_id_mode, StateIdMode::Root);
    let root = mock::state_root(mock::FINALIZED);
    assert_eq!(meta.anchor.state_root, root);
    for name in STATE_TARGETS {
        let target = workload
            .target(name)
            .unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(target.rejected, 0, "{name}: {:?}", target.rejection_samples);
        // The head variants of the state metadata targets are live in every mode.
        let pinned: Vec<_> = target
            .requests
            .iter()
            .filter(|r| state_id_of(&r.path) != "head")
            .collect();
        assert!(!pinned.is_empty(), "{name}");
        for request in pinned {
            assert_eq!(state_id_of(&request.path), root, "{}", request.path);
            assert!(!request.live, "{}", request.path);
            assert!(request.expect.fingerprint.is_some(), "{}", request.path);
            assert_eq!(request.state_root.as_deref(), Some(root.as_str()));
        }
    }
    // Single committees are stored for the harvest's epoch, and never refreshed.
    let epoch = mock::FINALIZED / mock::SLOTS_PER_EPOCH;
    let single: Vec<_> = workload
        .target("committees")
        .unwrap()
        .requests
        .iter()
        .filter(|r| r.variant == "slot_index")
        .collect();
    assert!(!single.is_empty());
    assert!(
        single
            .iter()
            .all(|r| r.path.contains(&format!("?epoch={epoch}&slot=")))
    );
    assert!(!meta.refreshes("committees", None));
    // Attestation rewards are pinned to the newest settled finalized epoch, whose state
    // is the one at the last slot before the finalized checkpoint.
    let settled = epoch - 2;
    for name in ["attestation_rewards", "attestation_rewards_all"] {
        for request in &workload.target(name).unwrap().requests {
            assert_eq!(
                request.path,
                format!("/eth/v1/beacon/rewards/attestations/{settled}")
            );
            assert!(!request.live && request.expect.fingerprint.is_some());
            assert_eq!(request.slot, Some(mock::FINALIZED - 1));
        }
    }

    let targets = ["--targets", "committees,validators_post,sync_committees"];
    let common = [&targets[..], &["--rates", "40", "--verify-parity"]].concat();
    let pinned = bench(
        "sweep",
        &node.url,
        &dir.join("w"),
        &dir.join("root.json"),
        &common,
    )
    .await;
    assert_all_eligible(&pinned);
    assert_eq!(pinned.workload.state_id_mode, StateIdMode::Root);
    assert_eq!(node.hits("/eth/v1/beacon/headers/finalized"), 0);

    // A run of a `finalized` workload never pairs with it, and says why.
    harvest(&node.url, &dir.join("f"), &[]).await;
    bench(
        "sweep",
        &node.url,
        &dir.join("f"),
        &dir.join("finalized.json"),
        &common,
    )
    .await;
    let across = compare_reports(&dir.join("root.json"), &dir.join("finalized.json"), &[]);
    assert!(across.rows.is_empty());
    assert!(
        across
            .unmatched
            .iter()
            .all(|u| u.contains("state_id root vs finalized")
                || u.contains("state_id finalized vs root")),
        "{:?}",
        across.unmatched
    );
}

/// A load config of two HTTP/1.1 connections to `url`.
fn small_load(url: &str, arrival: Arrival) -> LoadConfig {
    LoadConfig {
        endpoint: Arc::new(Endpoint::new(TransportKind::Http1, url).unwrap()),
        connections: 2,
        h2_streams: 1,
        timeout: Duration::from_secs(10),
        drain_timeout: Duration::from_secs(5),
        arrival,
        verify_parity: false,
        clock: None,
        shared_h2: None,
    }
}

fn genesis_pool() -> Arc<Vec<Pool>> {
    let mut target = Target::new("genesis");
    for _ in 0..2 {
        target.requests.push(Request::get(
            "default",
            "/eth/v1/beacon/genesis",
            Expect::json(Shape::Object),
        ));
    }
    Arc::new(vec![Pool::from_target(&target).unwrap()])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_spans_its_whole_window_whatever_its_rate() {
    let node = Mock::start(MockConfig::default()).await;
    let pools = genesis_pool();
    let window = Duration::from_millis(1500);

    // One request at the start of the window (the next would be due at 2 s): the step
    // still lasts the window, so samples taken meanwhile cover what it claims.
    let started = Instant::now();
    let outcome = bench::run_open_loop(
        &small_load(&node.url, Arrival::Constant),
        pools.clone(),
        &Picker::Single(0),
        0.5,
        window,
        1,
    )
    .await
    .unwrap();
    assert!(started.elapsed() >= window, "{:?}", started.elapsed());
    let scheduled: u64 = outcome.recorders[0]
        .as_ref()
        .unwrap()
        .iter()
        .map(|r| r.counters.scheduled)
        .sum();
    assert_eq!(scheduled, 1);
    assert_eq!(outcome.span_s, 1.5);
    assert!(outcome.elapsed_s >= 1.5);

    // A Poisson schedule that draws no arrival at all waits out its window too.
    let quiet = Duration::from_millis(800);
    let seed = (0..)
        .find(|seed| Schedule::new(0.01, quiet, Arrival::Poisson, *seed).count() == 0)
        .unwrap();
    let started = Instant::now();
    let outcome = bench::run_open_loop(
        &small_load(&node.url, Arrival::Poisson),
        pools.clone(),
        &Picker::Single(0),
        0.01,
        quiet,
        seed,
    )
    .await
    .unwrap();
    assert!(started.elapsed() >= quiet, "{:?}", started.elapsed());
    assert_eq!(outcome.span_s, 0.8);

    // A sequence that runs out ends where it did, not at the end of its window.
    let started = Instant::now();
    let outcome = bench::run_open_loop(
        &small_load(&node.url, Arrival::Constant),
        pools,
        &Picker::Sequence {
            pool: 0,
            start: 0,
            end: 1,
        },
        10.0,
        Duration::from_secs(5),
        1,
    )
    .await
    .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!((outcome.span_s - 0.1).abs() < 1e-9, "{}", outcome.span_s);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_steps_send_their_planned_slices_and_pair_only_on_the_same_one() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("cold-plan");
    let workload = dir.join("w");
    harvest(
        &node.url,
        &workload,
        &["--cold-blocks", "60", "--cold-states", "0"],
    )
    .await;
    let cold = |name: &str, rates: &str| {
        let report = dir.join(name);
        let workload = workload.clone();
        let url = node.url.clone();
        let rates = rates.to_string();
        async move {
            bench(
                "cold",
                &url,
                &workload,
                &report,
                &[
                    "--targets",
                    "block",
                    "--rates",
                    &rates,
                    "--duration",
                    "1s",
                    "--arrival",
                    "poisson",
                ],
            )
            .await
        }
    };
    // Poisson counts are not the expected ones; the plan counts the real schedules, so
    // every step sends exactly its slice and none runs out early.
    let a = cold("a.json", "20,10").await;
    assert_all_eligible(&a);
    assert_eq!(a.steps.len(), 2);
    let mut next = 0;
    for step in &a.steps {
        let slice = step.cold_slice.as_ref().unwrap();
        let sent = step.total.as_ref().unwrap().counters.scheduled as usize;
        assert_eq!((slice.start, slice.end), (next, next + sent));
        assert!((step.elapsed_s - 1.0).abs() < 0.5, "{}", step.elapsed_s);
        next = slice.end;
    }
    let usage = &a.cold_pools[0];
    assert_eq!(usage.used, next);
    assert_eq!(a.workload.state_id_mode, StateIdMode::Root);

    // The same plan pairs with itself; the rates swapped read other roots at each rate,
    // and never pair.
    let b = cold("b.json", "10,20").await;
    assert_all_eligible(&b);
    let same = compare_reports(&dir.join("a.json"), &dir.join("a.json"), &[]);
    assert_eq!(same.rows.len(), 2);
    assert!(same.unmatched.is_empty(), "{:?}", same.unmatched);
    let swapped = compare_reports(&dir.join("a.json"), &dir.join("b.json"), &[]);
    assert!(swapped.rows.is_empty(), "{:?}", swapped.rows);
    assert!(
        swapped.unmatched.iter().all(|u| u.contains("cold_slice")),
        "{:?}",
        swapped.unmatched
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_mix_weights_are_checked_and_their_distribution_recorded() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("custom-mix");
    let workload = dir.join("w");
    // No data-availability requests in this workload.
    harvest(&node.url, &workload, &["--da-blocks", "0"]).await;
    let weights = |name: &str, json: &str| {
        let path = dir.join(name);
        std::fs::write(&path, json).unwrap();
        path.display().to_string()
    };
    // A target weighted zero is dropped before anything is looked up, so it is never
    // reported as missing.
    let zero = weights(
        "zero.json",
        r#"{"genesis": 3, "node_syncing": 1, "blobs:all_ssz": 0}"#,
    );
    let run = |file: String, report: &str| {
        let report = dir.join(report);
        let workload = workload.clone();
        let url = node.url.clone();
        async move {
            bench(
                "mix",
                &url,
                &workload,
                &report,
                &["--weights", &file, "--rates", "40"],
            )
            .await
        }
    };
    let report = run(zero, "zero.json-report").await;
    assert_all_eligible(&report);
    let step = &report.steps[0];
    assert!(step.notes.is_empty(), "{:?}", step.notes);
    let mix = step.mix.as_ref().unwrap();
    let targets: Vec<&str> = mix.shares.iter().map(|s| s.target.as_str()).collect();
    assert_eq!(targets, vec!["genesis", "node_syncing"]);
    for (share, expected) in mix.shares.iter().zip([0.75, 0.25]) {
        assert!((share.weight - expected).abs() < 1e-12, "{share:?}");
    }
    assert_eq!(mix.digest.len(), 64);

    // The same weights in another order, and scaled, resolve to the same distribution.
    let scaled = weights("scaled.json", r#"{"node_syncing": 2, "genesis": 6}"#);
    let again = run(scaled, "scaled.json-report").await;
    assert_eq!(again.steps[0].mix.as_ref().unwrap().digest, mix.digest);
    let paired = compare_reports(
        &dir.join("zero.json-report"),
        &dir.join("scaled.json-report"),
        &[],
    );
    assert!(!paired.rows.is_empty());
    assert!(paired.unmatched.is_empty(), "{:?}", paired.unmatched);
    // Other weights are another mix, whatever its label says.
    let other = weights("other.json", r#"{"genesis": 1, "node_syncing": 1}"#);
    run(other, "other.json-report").await;
    let unpaired = compare_reports(
        &dir.join("zero.json-report"),
        &dir.join("other.json-report"),
        &[],
    );
    assert!(unpaired.rows.is_empty());

    // Weights that cannot be a distribution are refused before any load.
    for (name, json) in [
        ("negative.json", r#"{"genesis": -1, "node_syncing": 1}"#),
        ("unknown.json", r#"{"nope": 1}"#),
        ("empty.json", r#"{"genesis": 0}"#),
    ] {
        let file = weights(name, json);
        let cli = BenchCli::try_parse_from([
            "test",
            "mix",
            "--url",
            node.url.as_str(),
            "--workload",
            &workload.display().to_string(),
            "--report",
            &dir.path("refused.json"),
            "--weights",
            &file,
        ])
        .unwrap();
        let error = bench::run(bench::BenchArgs { mode: cli.mode })
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("weight") || error.contains("unknown mix target"),
            "{name}: {error}"
        );
    }
}

/// `index=0` lookups of a node's committees: one per committee refresh.
fn refreshes(node: &Mock, committees_path: &str) -> usize {
    node.queries(committees_path)
        .iter()
        .filter(|query| *query == "index=0")
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_background_load_is_checked_against_the_node_and_its_frozen_mix() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("sse-background");
    let sse_run = |workload: PathBuf, profile: &'static str, report: &str| {
        let url = node.url.clone();
        let report = dir.path(report);
        async move {
            let workload = workload.display().to_string();
            let cli = SseCli::try_parse_from([
                "test",
                "--url",
                url.as_str(),
                "--subscribers",
                "2",
                "--duration",
                "800ms",
                "--warmup",
                "100ms",
                "--tail",
                "100ms",
                "--background-workload",
                &workload,
                "--background-profile",
                profile,
                "--background-rate",
                "20",
                "--report",
                &report,
            ])
            .unwrap();
            sse::run(cli.args).await
        }
    };

    // A frozen profile whose targets the workload lacks: the load still runs on what
    // is left, but it is not the mix it names, so it is never eligible.
    let no_da = dir.join("no-da");
    harvest(&node.url, &no_da, &["--da-blocks", "0"]).await;
    let report = sse_run(no_da.clone(), "indexer", "indexer.json")
        .await
        .unwrap();
    let background = report.runs[0].background.as_ref().unwrap();
    assert!(!background.eligibility.eligible);
    assert!(
        background
            .eligibility
            .reasons
            .iter()
            .any(|r| r.contains("frozen") && r.contains("data_columns:n8_ssz")),
        "{:?}",
        background.eligibility.reasons
    );
    let markdown = ethlambda_rpc_bench::report::sse_markdown(&report);
    let row = markdown
        .lines()
        .find(|line| line.starts_with("| 2 | separate |"))
        .unwrap();
    assert!(row.trim_end().ends_with("| no |"), "{row}");

    // A workload harvested on another chain is refused before any run.
    let meta_path = no_da.join("workload.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    meta["genesis_validators_root"] = serde_json::json!(format!("0x{}", "11".repeat(32)));
    std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();
    let error = sse_run(no_da, "staking", "other-chain.json")
        .await
        .expect_err("a workload of another chain is refused");
    assert!(
        format!("{error:#}").contains("genesis_validators_root"),
        "{error:#}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refreshed_target_is_rebuilt_after_the_warm_up_right_before_each_step() {
    let node = Mock::start(MockConfig::default()).await;
    let dir = TempDir::new("refresh-order");
    let workload = dir.join("w");
    harvest(&node.url, &workload, &[]).await;
    let committees_path = "/eth/v1/beacon/states/finalized/committees";
    let before = refreshes(&node, committees_path);
    let report = bench(
        "sweep",
        &node.url,
        &workload,
        &dir.join("committees.json"),
        &[
            "--targets",
            "committees:slot_index",
            "--rates",
            "40",
            "--repetitions",
            "2",
            "--warmup",
            "200ms",
        ],
    )
    .await;
    assert_all_eligible(&report);
    assert_eq!(report.steps.len(), 2);
    // One refresh for the warm-up, then one per step after its health wait: the warm-up
    // never leaves the first step with requests rebuilt before it.
    assert_eq!(refreshes(&node, committees_path) - before, 3);
}
