//! The workload bundle: validated Beacon API requests grouped into targets, saved as a
//! directory.
//!
//! ```text
//! <dir>/workload.json        metadata, anchor, corpus hash, target list
//! <dir>/<target>.jsonl       one request per line
//! <dir>/cold/...             the cold pool, a bundle of its own
//! ```
//!
//! A *target* is the unit a sweep steps through (one endpoint). Its requests carry a
//! *variant* (encoding, id-list size, pinned vs head) so one run reports each on its own
//! line. Requests come from three pools:
//! - **immutable**: pinned to finalized roots and fingerprinted at harvest;
//! - **live**: head-relative, never fingerprinted; a path may hold `{slot}`,
//!   `{prev_slot}`, `{epoch}`, `{next_epoch}` or `{settled_epoch}`, resolved from the
//!   wall clock at send time so it never goes stale mid-step;
//! - **cold**: distinct roots from older retained history, each sent at most once.
//!
//! State-level requests name their state as [`StateIdMode`] says. By default they use
//! the symbolic `finalized` id and are live: a non-archival node prunes the root of an
//! older finalized state, so a root pinned at harvest stops being served once a later
//! epoch finalizes (about every 6.4 minutes on mainnet). Only `root` mode pins and
//! fingerprints them.
//!
//! Attestation rewards read a state too, the one at the end of the next epoch, so they
//! follow the same rule: `{settled_epoch}`, whose state every node still holds, unless
//! `root` mode pins an epoch. Sync committee rewards read the head block, whose parent
//! state is the one a node always holds, and are rebuilt before each step in every mode.
//!
//! The corpus hash covers the request content only (no URL, no timestamps), so two runs
//! of the same bundle against different nodes share it, and reports from different
//! bundles never pair up.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use hyper::Method;
use hyper::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::beacon::{ChainClock, Expect, is_fingerprint, truncate};
use crate::transport::HttpRequest;

/// A family of targets with the same default sweep rates.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    Polling,
    BlockMeta,
    StateMeta,
    Blocks,
    Validators,
    Registry,
    Duties,
    AttestationData,
    Pool,
    Da,
    StateExport,
    ForkChoice,
    Rewards,
    LightClient,
    LightClientLatest,
}

impl Group {
    /// Default sweep rates, in requests per second.
    pub fn default_rates(self) -> &'static [f64] {
        match self {
            Group::Polling | Group::BlockMeta => &[100.0, 1000.0, 5000.0, 10000.0],
            Group::StateMeta => &[100.0, 1000.0, 5000.0],
            Group::Blocks | Group::Validators => &[50.0, 500.0, 2000.0],
            Group::Registry => &[0.1, 0.5, 1.0, 2.0],
            Group::Duties => &[5.0, 20.0, 100.0, 500.0],
            Group::AttestationData => &[100.0, 500.0, 2000.0],
            Group::Pool => &[5.0, 20.0, 100.0],
            Group::Da => &[1.0, 5.0, 20.0, 100.0],
            Group::StateExport => &[0.05, 0.1, 0.25, 0.5],
            Group::ForkChoice => &[1.0, 5.0, 20.0],
            Group::Rewards => &[10.0, 100.0, 500.0, 2000.0],
            Group::LightClient => &[5.0, 50.0, 200.0, 500.0],
            // Two bodies held encoded in memory.
            Group::LightClientLatest => &[1000.0, 5000.0, 10000.0, 25000.0, 50000.0],
        }
    }
}

/// Every target the harvester can produce, in sweep order.
pub const TARGETS: &[(&str, Group)] = &[
    ("node_syncing", Group::Polling),
    ("genesis", Group::Polling),
    ("config_spec", Group::Polling),
    ("header", Group::BlockMeta),
    ("headers_by_slot", Group::BlockMeta),
    ("block_root", Group::BlockMeta),
    ("state_root", Group::StateMeta),
    ("state_fork", Group::StateMeta),
    ("finality_checkpoints", Group::StateMeta),
    ("randao", Group::StateMeta),
    ("block", Group::Blocks),
    ("blinded_block", Group::Blocks),
    ("block_attestations", Group::Blocks),
    ("validator", Group::Validators),
    ("validators_get", Group::Validators),
    ("validators_post", Group::Validators),
    ("balances_get", Group::Validators),
    ("balances_post", Group::Validators),
    ("validators_all", Group::Registry),
    ("balances_all", Group::Registry),
    ("committees", Group::Duties),
    ("sync_committees", Group::Duties),
    ("proposer_duties", Group::Duties),
    ("attester_duties", Group::Duties),
    ("sync_duties", Group::Duties),
    ("attestation_data", Group::AttestationData),
    ("pool_attestations", Group::Pool),
    ("aggregate_attestation", Group::Pool),
    ("data_columns", Group::Da),
    ("blobs", Group::Da),
    ("debug_state", Group::StateExport),
    ("fork_choice", Group::ForkChoice),
    ("debug_heads", Group::ForkChoice),
    ("block_rewards", Group::Rewards),
    ("attestation_rewards", Group::Rewards),
    ("attestation_rewards_all", Group::Registry),
    ("sync_committee_rewards", Group::Rewards),
    ("lc_bootstrap", Group::LightClient),
    ("lc_updates", Group::LightClient),
    ("lc_finality_update", Group::LightClientLatest),
    ("lc_optimistic_update", Group::LightClientLatest),
];

/// Targets rebuilt against the node right before each step, because their requests
/// name objects that only live for a few slots (aggregates), or members of the head's
/// sync committee, which changes with every sync committee period.
pub const REFRESHED_TARGETS: &[&str] = &["aggregate_attestation", "sync_committee_rewards"];

/// The `committees` variant rebuilt before each step when states are read by a symbolic
/// id: one `(epoch, slot, index)` committee of the epoch that state is in at the time.
pub const REFRESHED_COMMITTEE_VARIANT: &str = "slot_index";

pub const COLD_DIR: &str = "cold";

/// How state-level requests name the state they read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum StateIdMode {
    /// The symbolic `finalized` id: served for as long as the node runs, across epoch
    /// rollovers. Requests are live (never fingerprinted).
    Finalized,
    /// The symbolic `head` id. Requests are live (never fingerprinted).
    Head,
    /// The root of the state read at harvest: immutable and fingerprinted, but only for
    /// an archival node or a run that ends before the next finalization.
    Root,
}

impl StateIdMode {
    pub fn as_str(self) -> &'static str {
        match self {
            StateIdMode::Finalized => "finalized",
            StateIdMode::Head => "head",
            StateIdMode::Root => "root",
        }
    }

    /// The state id requests carry, when it is symbolic.
    pub fn symbolic_id(self) -> Option<&'static str> {
        match self {
            StateIdMode::Finalized => Some("finalized"),
            StateIdMode::Head => Some("head"),
            StateIdMode::Root => None,
        }
    }

    /// The mode of a bundle or report written before the mode was recorded: those
    /// pinned state roots.
    pub fn legacy() -> Self {
        StateIdMode::Root
    }
}

pub fn group_of(target: &str) -> Option<Group> {
    TARGETS
        .iter()
        .find(|(name, _)| *name == target)
        .map(|(_, group)| *group)
}

pub fn is_refreshed(target: &str) -> bool {
    REFRESHED_TARGETS.contains(&target)
}

/// The one variant a refresh of `target` rebuilds, when the rest of the target is stored
/// in the bundle; `None` when a refresh rebuilds the whole target.
fn partially_refreshed_variant(target: &str) -> Option<&'static str> {
    (target == "committees").then_some(REFRESHED_COMMITTEE_VARIANT)
}

/// Splits `target:variant` into its parts; a bare `target` has no variant.
pub fn split_key(key: &str) -> (&str, Option<&str>) {
    match key.split_once(':') {
        Some((target, variant)) => (target, Some(variant)),
        None => (key, None),
    }
}

pub fn variant_label(target: &str, variant: &str) -> String {
    if variant == "default" {
        target.to_string()
    } else {
        format!("{target}:{variant}")
    }
}

/// A frozen production-shaped read mix: weights by share of calls, plus the rates it is
/// stepped through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// Staking operator or multi-node validator client: duties, attestation data and
    /// validator lookups.
    Staking,
    /// Relay, builder or searcher: head metadata, recent blocks and proposer duties.
    Relay,
    /// Explorer, indexer or rollup data availability: blocks, columns, blobs and
    /// registry reads.
    Indexer,
}

impl Profile {
    pub fn weights(self) -> &'static [(&'static str, f64)] {
        match self {
            Profile::Staking => &[
                ("attestation_data", 30.0),
                ("attester_duties:ids64", 20.0),
                ("proposer_duties", 10.0),
                ("sync_duties:ids64", 5.0),
                ("validators_post:ids512", 15.0),
                ("balances_post:ids512", 10.0),
                ("committees:slot_index", 5.0),
                ("node_syncing", 5.0),
            ],
            Profile::Relay => &[
                ("header:head", 25.0),
                ("block:ssz", 20.0),
                ("proposer_duties", 20.0),
                ("state_fork:head", 10.0),
                ("randao:head", 10.0),
                ("finality_checkpoints:head", 10.0),
                ("node_syncing", 5.0),
            ],
            Profile::Indexer => &[
                ("block:ssz", 30.0),
                ("data_columns:n8_ssz", 20.0),
                ("blobs:all_ssz", 15.0),
                ("validators_post:ids2000", 15.0),
                ("balances_all:json", 10.0),
                ("committees:epoch", 5.0),
                ("finality_checkpoints:finalized", 5.0),
            ],
        }
    }

    pub fn default_rates(self) -> &'static [f64] {
        match self {
            Profile::Staking => &[100.0, 300.0, 1000.0],
            Profile::Relay => &[100.0, 500.0, 2000.0],
            Profile::Indexer => &[5.0, 20.0, 50.0],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Staking => "staking",
            Profile::Relay => "relay",
            Profile::Indexer => "indexer",
        }
    }
}

/// One request of the bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub variant: String,
    pub method: String,
    /// Origin-form path and query; may hold clock placeholders (see module docs).
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    /// JSON body of a POST.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    pub expect: Expect,
    /// Head-relative: never fingerprinted.
    #[serde(default, skip_serializing_if = "is_false")]
    pub live: bool,
    /// Excluded from cross-client parity and head-to-head scores (an extension one
    /// implementation offers and another may not).
    #[serde(default, skip_serializing_if = "is_false")]
    pub extension: bool,
    /// The fingerprint only holds against the node it was harvested from (each
    /// implementation's own key set, for example), so cross-client parity skips it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub node_specific: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Request {
    pub fn get(variant: &str, path: impl Into<String>, expect: Expect) -> Self {
        let accept = expect.encoding.media_type().to_string();
        Self {
            variant: variant.to_string(),
            method: "GET".to_string(),
            path: path.into(),
            headers: vec![("accept".to_string(), accept)],
            body: None,
            expect,
            live: false,
            extension: false,
            node_specific: false,
            slot: None,
            block_root: None,
            state_root: None,
            fork: None,
        }
    }

    pub fn post(variant: &str, path: impl Into<String>, body: Value, expect: Expect) -> Self {
        let mut request = Self::get(variant, path, expect);
        request.method = "POST".to_string();
        request.body = Some(body);
        request
    }

    /// A POST with no body at all, which a filtering route reads as "everything".
    pub fn post_without_body(variant: &str, path: impl Into<String>, expect: Expect) -> Self {
        let mut request = Self::get(variant, path, expect);
        request.method = "POST".to_string();
        request
    }

    pub fn live(mut self) -> Self {
        self.live = true;
        self
    }

    pub fn extension(mut self) -> Self {
        self.extension = true;
        self
    }

    pub fn at(mut self, slot: u64) -> Self {
        self.slot = Some(slot);
        self
    }

    pub fn is_templated(&self) -> bool {
        is_templated(&self.path)
    }

    /// The request as the load path sends it (placeholders still in the path).
    pub fn to_http(&self) -> Result<HttpRequest> {
        let method = Method::from_bytes(self.method.as_bytes())
            .with_context(|| format!("invalid method {:?}", self.method))?;
        let mut headers = Vec::with_capacity(self.headers.len());
        for (name, value) in &self.headers {
            headers.push((
                HeaderName::from_bytes(name.as_bytes())
                    .with_context(|| format!("invalid header name {name:?}"))?,
                HeaderValue::from_str(value)
                    .with_context(|| format!("invalid header value {value:?}"))?,
            ));
        }
        let body = match &self.body {
            Some(body) => Bytes::from(serde_json::to_vec(body)?),
            None => Bytes::new(),
        };
        Ok(HttpRequest {
            method,
            path: self.path.clone(),
            headers,
            body,
        })
    }
}

const PLACEHOLDERS: &[&str] = &[
    "{slot}",
    "{prev_slot}",
    "{epoch}",
    "{next_epoch}",
    "{settled_epoch}",
];

/// How many epochs behind the clock `{settled_epoch}` is. An epoch's attestations are
/// settled by the last slot of the next one; three back, that slot is a whole epoch
/// behind the clock, so it is behind the head even while the head trails the clock, and
/// above finality, so its state is held.
pub const SETTLED_EPOCH_LAG: u64 = 3;

pub fn is_templated(path: &str) -> bool {
    PLACEHOLDERS.iter().any(|p| path.contains(p))
}

/// Fills clock placeholders for the slot `slot`.
pub fn resolve_path(template: &str, clock: &ChainClock, slot: u64) -> String {
    let epoch = clock.epoch_of(slot);
    template
        .replace("{prev_slot}", &slot.saturating_sub(1).to_string())
        .replace("{slot}", &slot.to_string())
        .replace("{next_epoch}", &(epoch + 1).to_string())
        .replace(
            "{settled_epoch}",
            &epoch.saturating_sub(SETTLED_EPOCH_LAG).to_string(),
        )
        .replace("{epoch}", &epoch.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInfo {
    pub name: String,
    pub group: Group,
    pub requests: usize,
    pub variants: BTreeMap<String, usize>,
    /// Candidates the harvester built but dropped because the node did not answer them
    /// with a usable result.
    pub rejected: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejection_samples: Vec<String>,
}

/// Where the immutable requests are anchored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Anchor {
    pub head_slot: u64,
    pub head_root: String,
    pub justified_root: String,
    pub justified_epoch: u64,
    pub finalized_root: String,
    pub finalized_epoch: u64,
    pub finalized_slot: u64,
    /// The state the state-level requests read: the pinned one, or (symbolic state ids)
    /// the one the id named at harvest.
    pub state_root: String,
    pub state_slot: u64,
    /// Slots walked back from the head.
    pub window_slots: u64,
    /// Blocks found in the window, and slots without one.
    pub window_blocks: usize,
    pub window_skipped: usize,
    /// True when history ended inside the window.
    pub window_truncated: bool,
}

/// Whether a state the harvest asked for is retained by the node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateAvailability {
    pub label: String,
    pub state_root: String,
    pub slot: u64,
    pub available: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ValidatorSample {
    pub requested: usize,
    pub seen_active: u64,
    pub seen_pending: u64,
    pub seen_exited: u64,
    /// Active validators with compounding (`0x02`) credentials.
    #[serde(default)]
    pub seen_compounding: u64,
    pub sampled_active: usize,
    pub sampled_pending: usize,
    pub sampled_exited: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DataAvailability {
    pub blob_blocks: usize,
    /// Column indices every queried node holds for the sampled blocks.
    pub common_columns: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadMeta {
    pub tool_version: String,
    pub url: String,
    pub created_at_unix: u64,
    pub seed: u64,
    /// SHA-256 over the request content; see the module docs.
    pub corpus_hash: String,
    pub clock: ChainClock,
    pub genesis_validators_root: String,
    pub node_version: String,
    /// How the state-level requests name their state.
    #[serde(default = "StateIdMode::legacy")]
    pub state_id_mode: StateIdMode,
    pub anchor: Anchor,
    #[serde(default)]
    pub states: Vec<StateAvailability>,
    #[serde(default)]
    pub validators: ValidatorSample,
    #[serde(default)]
    pub da: DataAvailability,
    /// Parameters to rebuild the refreshed targets with.
    #[serde(default)]
    pub refresh: RefreshParams,
    /// What the harvest could not do as asked.
    #[serde(default)]
    pub notes: Vec<String>,
    pub targets: Vec<TargetInfo>,
}

impl WorkloadMeta {
    /// Whether sending `target` (or only its `variant`) needs a refresh first.
    pub fn refreshes(&self, target: &str, variant: Option<&str>) -> bool {
        if is_refreshed(target) {
            return true;
        }
        self.state_id_mode.symbolic_id().is_some()
            && partially_refreshed_variant(target)
                .is_some_and(|rebuilt| variant.is_none_or(|v| v == rebuilt))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RefreshParams {
    /// Requests per refreshed variant.
    pub requests: usize,
    /// Committees per slot seen at harvest, for the refreshed `committees` requests.
    #[serde(default)]
    pub committees_per_slot: u64,
}

#[derive(Debug, Clone)]
pub struct Target {
    pub name: String,
    pub group: Group,
    pub requests: Vec<Request>,
    pub rejected: usize,
    pub rejection_samples: Vec<String>,
}

impl Target {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            group: group_of(name).unwrap_or(Group::Polling),
            requests: Vec::new(),
            rejected: 0,
            rejection_samples: Vec::new(),
        }
    }

    /// The same target with only the requests of one variant.
    pub fn only_variant(&self, variant: &str) -> Target {
        Target {
            name: self.name.clone(),
            group: self.group,
            requests: self
                .requests
                .iter()
                .filter(|request| request.variant == variant)
                .cloned()
                .collect(),
            rejected: 0,
            rejection_samples: Vec::new(),
        }
    }

    pub fn info(&self) -> TargetInfo {
        let mut variants = BTreeMap::new();
        for request in &self.requests {
            *variants.entry(request.variant.clone()).or_insert(0) += 1;
        }
        TargetInfo {
            name: self.name.clone(),
            group: self.group,
            requests: self.requests.len(),
            variants,
            rejected: self.rejected,
            rejection_samples: self.rejection_samples.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Workload {
    pub meta: WorkloadMeta,
    pub targets: Vec<Target>,
}

/// SHA-256 over every target's name and requests, in catalog order.
pub fn corpus_hash(targets: &[Target]) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut ordered: Vec<&Target> = targets.iter().collect();
    ordered.sort_by_key(|t| {
        TARGETS
            .iter()
            .position(|(name, _)| *name == t.name)
            .unwrap_or(usize::MAX)
    });
    for target in ordered {
        hasher.update(target.name.as_bytes());
        hasher.update(b"\n");
        for request in &target.requests {
            hasher.update(serde_json::to_vec(request)?);
            hasher.update(b"\n");
        }
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

impl Workload {
    pub fn target(&self, name: &str) -> Option<&Target> {
        self.targets.iter().find(|t| t.name == name)
    }

    pub fn replace_target(&mut self, target: Target) {
        match self.targets.iter_mut().find(|t| t.name == target.name) {
            Some(existing) => *existing = target,
            None => self.targets.push(target),
        }
    }

    /// Puts a refreshed target in place. A refresh that rebuilds one variant replaces
    /// only that variant's requests and keeps the stored ones; an empty `refreshed`
    /// clears what a failed refresh would have rebuilt.
    pub fn apply_refresh(&mut self, refreshed: Target) {
        let Some(rebuilt) = partially_refreshed_variant(&refreshed.name) else {
            return self.replace_target(refreshed);
        };
        match self.targets.iter_mut().find(|t| t.name == refreshed.name) {
            Some(existing) => {
                existing.requests.retain(|r| r.variant != rebuilt);
                existing.requests.extend(refreshed.requests);
                existing.rejected = refreshed.rejected;
                existing.rejection_samples = refreshed.rejection_samples;
            }
            None => self.targets.push(refreshed),
        }
    }

    /// Writes the bundle, recomputing the target list and the corpus hash.
    pub fn save(&mut self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        self.meta.targets = self.targets.iter().map(Target::info).collect();
        self.meta.corpus_hash = corpus_hash(&self.targets)?;
        let meta_path = dir.join("workload.json");
        fs::write(&meta_path, serde_json::to_vec_pretty(&self.meta)?)
            .with_context(|| format!("writing {}", meta_path.display()))?;
        for target in &self.targets {
            let path = dir.join(format!("{}.jsonl", target.name));
            let file =
                fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
            let mut out = BufWriter::new(file);
            for request in &target.requests {
                serde_json::to_writer(&mut out, request)?;
                out.write_all(b"\n")?;
            }
            out.flush()?;
        }
        Ok(())
    }

    /// Reads a bundle and checks it against its recorded corpus hash.
    pub fn load(dir: &Path) -> Result<Self> {
        let meta_path = dir.join("workload.json");
        let meta: WorkloadMeta = serde_json::from_slice(
            &fs::read(&meta_path).with_context(|| format!("reading {}", meta_path.display()))?,
        )
        .with_context(|| format!("parsing {}", meta_path.display()))?;
        meta.clock
            .validate()
            .with_context(|| format!("{}: invalid clock", meta_path.display()))?;
        let mut targets = Vec::with_capacity(meta.targets.len());
        for info in &meta.targets {
            ensure!(
                group_of(&info.name).is_some(),
                "unknown target {:?} in {}",
                info.name,
                meta_path.display()
            );
            let path = dir.join(format!("{}.jsonl", info.name));
            let file =
                fs::File::open(&path).with_context(|| format!("opening {}", path.display()))?;
            let mut requests = Vec::with_capacity(info.requests);
            for (line_no, line) in BufReader::new(file).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let request: Request = serde_json::from_str(&line)
                    .with_context(|| format!("{}:{}", path.display(), line_no + 1))?;
                if let Some(saved) = &request.expect.fingerprint {
                    ensure!(
                        is_fingerprint(saved),
                        "{}:{}: {:?} is not a fingerprint",
                        path.display(),
                        line_no + 1,
                        truncate(saved, 80)
                    );
                }
                requests.push(request);
            }
            targets.push(Target {
                name: info.name.clone(),
                group: info.group,
                requests,
                rejected: info.rejected,
                rejection_samples: info.rejection_samples.clone(),
            });
        }
        let hash = corpus_hash(&targets)?;
        if hash != meta.corpus_hash {
            bail!(
                "{} was edited after harvest: its requests hash to {hash}, not the recorded {}",
                dir.display(),
                meta.corpus_hash
            );
        }
        Ok(Self { meta, targets })
    }
}

/// A target's requests, built once and grouped by variant.
#[derive(Debug, Clone)]
pub struct Pool {
    pub target: String,
    pub group: Group,
    pub variants: Vec<String>,
    /// `json`, `ssz` or `mixed`, parallel to `variants`.
    pub encodings: Vec<String>,
    /// Entry indices of each variant, parallel to `variants`.
    pub by_variant: Vec<Vec<usize>>,
    pub entries: Vec<PoolEntry>,
}

#[derive(Debug, Clone)]
pub struct PoolEntry {
    pub request: HttpRequest,
    /// The path still holds clock placeholders.
    pub templated: bool,
    pub variant: usize,
    pub expect: Expect,
    pub slot: Option<u64>,
}

impl PoolEntry {
    /// The request to send now: placeholders filled from `clock` when templated.
    pub fn request_now(&self, clock: Option<&ChainClock>) -> HttpRequest {
        match (self.templated, clock) {
            (true, Some(clock)) => {
                let mut request = self.request.clone();
                request.path = resolve_path(&request.path, clock, clock.current_slot());
                request
            }
            _ => self.request.clone(),
        }
    }
}

impl Pool {
    pub fn from_target(target: &Target) -> Result<Self> {
        let mut variants: Vec<String> = Vec::new();
        let mut encodings: Vec<String> = Vec::new();
        let mut by_variant: Vec<Vec<usize>> = Vec::new();
        let mut entries = Vec::with_capacity(target.requests.len());
        for request in &target.requests {
            let encoding = request.expect.encoding.as_str();
            let variant = match variants.iter().position(|v| *v == request.variant) {
                Some(index) => {
                    if encodings[index] != encoding {
                        encodings[index] = "mixed".to_string();
                    }
                    index
                }
                None => {
                    variants.push(request.variant.clone());
                    encodings.push(encoding.to_string());
                    by_variant.push(Vec::new());
                    variants.len() - 1
                }
            };
            by_variant[variant].push(entries.len());
            entries.push(PoolEntry {
                request: request.to_http()?,
                templated: request.is_templated(),
                variant,
                expect: request.expect.clone(),
                slot: request.slot,
            });
        }
        Ok(Self {
            target: target.name.clone(),
            group: target.group,
            variants,
            encodings,
            by_variant,
            entries,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn variant_label(&self, variant: usize) -> String {
        variant_label(&self.target, &self.variants[variant])
    }

    /// `json`, `ssz` or `mixed` over all variants.
    pub fn encoding(&self) -> String {
        merge_encodings(self.encodings.iter().map(String::as_str))
    }
}

/// SHA-256 over the method, path and body of each request, in order: which requests a
/// slice of a pool holds, whatever pool it was cut from.
pub fn requests_digest(entries: &[PoolEntry]) -> String {
    let mut hasher = Sha256::new();
    for entry in entries {
        let request = &entry.request;
        for field in [
            request.method.as_str().as_bytes(),
            request.path.as_bytes(),
            &request.body,
        ] {
            // Length-prefixed, so no two different requests hash alike.
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
    }
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn merge_encodings<'a>(encodings: impl IntoIterator<Item = &'a str>) -> String {
    let mut merged: Option<&str> = None;
    for encoding in encodings {
        merged = match merged {
            None => Some(encoding),
            Some(current) if current == encoding => Some(current),
            Some(_) => return "mixed".to_string(),
        };
    }
    merged.unwrap_or("mixed").to_string()
}

/// Weights per `(pool, variant)`, normalized to probabilities.
#[derive(Debug, Clone)]
pub struct MixWeights {
    /// `(pool index, variant index, weight)`, one per `(target, variant)`, in the order
    /// of their target and variant names.
    pub slots: Vec<(usize, usize, f64)>,
}

/// One `(target, variant)` of a resolved mix and its share of the requests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MixShare {
    pub target: String,
    pub variant: String,
    /// `json`, `ssz` or `mixed`.
    pub encoding: String,
    /// Normalized: the shares of a mix sum to one.
    pub weight: f64,
}

/// What a mix step actually sent: its resolved distribution, and a digest of it that
/// two reports compare to tell whether they ran the same mix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MixIdentity {
    /// SHA-256 over every share (names, encoding and the weight's exact bits).
    pub digest: String,
    /// Sorted by target, then variant; no zero weights, no key twice.
    pub shares: Vec<MixShare>,
}

impl MixWeights {
    /// Resolves weights keyed by `target` or `target:variant` against the loaded pools.
    /// A target weight is split equally among its variants. Every key must resolve: a
    /// frozen mix that silently renormalized around a missing target would no longer be
    /// the mix it claims to be.
    ///
    /// The result is canonical: keys naming the same `(target, variant)` are merged,
    /// zero weights dropped, and the slots summed and normalized in name order, so the
    /// same mix gives the same probabilities bit for bit whatever order its keys came
    /// in. Every input weight is scaled by the largest one before keys are merged, and
    /// normalizing goes through the largest slot first, so no sum overflows.
    pub fn resolve(weights: &[(String, f64)], pools: &[Pool]) -> Result<Self> {
        // Keys naming the same slot are summed, so two finite weights near `f64::MAX`
        // would merge into `inf`; scaled into (0, 1], a slot sums to at most the key count.
        let max_weight = weights
            .iter()
            .map(|(_, weight)| *weight)
            .filter(|weight| weight.is_finite() && *weight > 0.0)
            .fold(0.0, f64::max);
        let mut ordered: Vec<&(String, f64)> = weights.iter().collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0));
        // (target, variant) -> (pool, variant index, weight)
        let mut merged: BTreeMap<(&str, &str), (usize, usize, f64)> = BTreeMap::new();
        for (key, weight) in ordered {
            ensure!(
                weight.is_finite() && *weight >= 0.0,
                "weight for {key:?} must be a non-negative number"
            );
            if *weight == 0.0 {
                continue;
            }
            let weight = weight / max_weight;
            let (target, variant) = split_key(key);
            let Some(pool_index) = pools.iter().position(|p| p.target == target) else {
                bail!("weight names target {target:?}, which the workload does not contain");
            };
            let pool = &pools[pool_index];
            ensure!(!pool.is_empty(), "target {target:?} has no requests");
            let mut add = |variant_index: usize, share: f64| {
                let name = pool.variants[variant_index].as_str();
                merged
                    .entry((pool.target.as_str(), name))
                    .or_insert((pool_index, variant_index, 0.0))
                    .2 += share;
            };
            match variant {
                Some(variant) => {
                    let Some(variant_index) = pool.variants.iter().position(|v| v == variant)
                    else {
                        bail!("target {target:?} has no variant {variant:?}");
                    };
                    add(variant_index, weight);
                }
                None => {
                    let share = weight / pool.variants.len() as f64;
                    for variant_index in 0..pool.variants.len() {
                        add(variant_index, share);
                    }
                }
            }
        }
        let mut slots: Vec<(usize, usize, f64)> =
            merged.into_values().filter(|slot| slot.2 > 0.0).collect();
        let largest = slots.iter().map(|s| s.2).fold(0.0, f64::max);
        ensure!(
            largest > 0.0 && largest.is_finite(),
            "the mix has no weight on any target"
        );
        for slot in &mut slots {
            slot.2 /= largest;
        }
        let total: f64 = slots.iter().map(|s| s.2).sum();
        for slot in &mut slots {
            slot.2 /= total;
        }
        slots.retain(|slot| slot.2 > 0.0);
        Ok(Self { slots })
    }

    /// The resolved distribution of these weights over `pools` (the pools they were
    /// resolved against), and its digest.
    pub fn identity(&self, pools: &[Pool]) -> MixIdentity {
        let mut shares: Vec<MixShare> = self
            .slots
            .iter()
            .map(|&(pool, variant, weight)| MixShare {
                target: pools[pool].target.clone(),
                variant: pools[pool].variants[variant].clone(),
                encoding: pools[pool].encodings[variant].clone(),
                weight,
            })
            .collect();
        shares.sort_by(|a, b| (&a.target, &a.variant).cmp(&(&b.target, &b.variant)));
        let mut hasher = Sha256::new();
        for share in &shares {
            hasher.update(share.target.as_bytes());
            hasher.update(b"\t");
            hasher.update(share.variant.as_bytes());
            hasher.update(b"\t");
            hasher.update(share.encoding.as_bytes());
            hasher.update(b"\t");
            hasher.update(share.weight.to_bits().to_be_bytes());
            hasher.update(b"\n");
        }
        let digest = hasher.finalize();
        MixIdentity {
            digest: digest.iter().map(|b| format!("{b:02x}")).collect(),
            shares,
        }
    }

    /// Checks weights before anything is refreshed or resolved: every key names a known
    /// target (and, with `:variant`, a non-empty variant), every weight is a finite,
    /// non-negative number, at least one is positive, and zero weights are dropped, so
    /// a target weighted zero is never reported as missing.
    pub fn validated(weights: Vec<(String, f64)>) -> Result<Vec<(String, f64)>> {
        let mut kept = Vec::with_capacity(weights.len());
        for (key, weight) in weights {
            let (target, variant) = split_key(&key);
            ensure!(
                group_of(target).is_some() && variant.is_none_or(|v| !v.is_empty()),
                "unknown mix target {key:?}"
            );
            ensure!(
                weight.is_finite() && weight >= 0.0,
                "weight for {key:?} must be a finite, non-negative number, got {weight}"
            );
            if weight > 0.0 {
                kept.push((key, weight));
            }
        }
        ensure!(!kept.is_empty(), "the mix has no positive weight");
        Ok(kept)
    }

    /// Parses a weights file: a JSON object of `"target" | "target:variant": weight`.
    pub fn parse_file(path: &Path) -> Result<Vec<(String, f64)>> {
        let text = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let map: BTreeMap<String, f64> = serde_json::from_slice(&text)
            .with_context(|| format!("{} must be a JSON object of weights", path.display()))?;
        Ok(map.into_iter().collect())
    }

    pub fn of_profile(profile: Profile) -> Vec<(String, f64)> {
        profile
            .weights()
            .iter()
            .map(|(name, weight)| (name.to_string(), *weight))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::Shape;

    fn target(name: &str, variants: &[(&str, usize)]) -> Target {
        let mut t = Target::new(name);
        for (variant, count) in variants {
            for i in 0..*count {
                t.requests.push(Request::get(
                    variant,
                    format!("/eth/v1/{name}/{i}"),
                    Expect::json(Shape::Object),
                ));
            }
        }
        t
    }

    fn meta(state_id_mode: StateIdMode) -> WorkloadMeta {
        WorkloadMeta {
            tool_version: "test".to_string(),
            url: "http://x".to_string(),
            created_at_unix: 0,
            seed: 42,
            corpus_hash: String::new(),
            clock: ChainClock {
                genesis_time: 1,
                slot_duration_ms: 12_000,
                slots_per_epoch: 32,
            },
            genesis_validators_root: String::new(),
            node_version: String::new(),
            state_id_mode,
            anchor: Anchor::default(),
            states: Vec::new(),
            validators: ValidatorSample::default(),
            da: DataAvailability::default(),
            refresh: RefreshParams::default(),
            notes: Vec::new(),
            targets: Vec::new(),
        }
    }

    #[test]
    fn profiles_sum_to_one_hundred_and_name_known_targets() {
        for profile in [Profile::Staking, Profile::Relay, Profile::Indexer] {
            let total: f64 = profile.weights().iter().map(|(_, w)| w).sum();
            assert!((total - 100.0).abs() < 1e-9, "{profile:?}");
            for (key, _) in profile.weights() {
                let (name, _) = split_key(key);
                assert!(group_of(name).is_some(), "{key} is not a known target");
            }
        }
        assert_eq!(Profile::Staking.default_rates(), &[100.0, 300.0, 1000.0]);
    }

    #[test]
    fn reward_and_light_client_targets_are_rated_by_their_cost() {
        for (target, group) in [
            ("block_rewards", Group::Rewards),
            ("attestation_rewards", Group::Rewards),
            ("sync_committee_rewards", Group::Rewards),
            // A row per validator of the registry.
            ("attestation_rewards_all", Group::Registry),
            ("lc_bootstrap", Group::LightClient),
            ("lc_updates", Group::LightClient),
            ("lc_finality_update", Group::LightClientLatest),
            ("lc_optimistic_update", Group::LightClientLatest),
        ] {
            assert_eq!(group_of(target), Some(group), "{target}");
            // A committee of the harvest's period goes stale, a settled epoch does not.
            assert_eq!(is_refreshed(target), target == "sync_committee_rewards");
        }
        assert_eq!(
            Group::Rewards.default_rates(),
            &[10.0, 100.0, 500.0, 2000.0]
        );
        assert_eq!(
            Group::LightClient.default_rates(),
            &[5.0, 50.0, 200.0, 500.0]
        );
        assert_eq!(
            Group::LightClientLatest.default_rates(),
            &[1000.0, 5000.0, 10000.0, 25000.0, 50000.0]
        );
        let everyone = Request::post_without_body(
            "empty",
            "/eth/v1/beacon/rewards/attestations/{settled_epoch}",
            Expect::json(Shape::AttestationRewards),
        );
        let http = everyone.to_http().unwrap();
        assert_eq!(http.method, Method::POST);
        assert!(http.body.is_empty());
        assert!(everyone.is_templated());
    }

    #[test]
    fn target_weights_split_across_variants() {
        let pools = vec![
            Pool::from_target(&target("block", &[("json", 3), ("ssz", 1)])).unwrap(),
            Pool::from_target(&target("genesis", &[("default", 1)])).unwrap(),
        ];
        let weights = vec![("block".to_string(), 6.0), ("genesis".to_string(), 2.0)];
        let mix = MixWeights::resolve(&weights, &pools).unwrap();
        let share = |pool: usize, variant: usize| {
            mix.slots
                .iter()
                .find(|s| s.0 == pool && s.1 == variant)
                .map(|s| s.2)
                .unwrap()
        };
        assert!((share(0, 0) - 0.375).abs() < 1e-12);
        assert!((share(0, 1) - 0.375).abs() < 1e-12);
        assert!((share(1, 0) - 0.25).abs() < 1e-12);
    }

    #[test]
    fn variant_weights_and_unknown_names() {
        let pools = vec![Pool::from_target(&target("block", &[("a", 1), ("b", 1)])).unwrap()];
        let mix = MixWeights::resolve(&[("block:b".to_string(), 1.0)], &pools).unwrap();
        assert_eq!(mix.slots, vec![(0, 1, 1.0)]);
        assert!(MixWeights::resolve(&[("block:c".to_string(), 1.0)], &pools).is_err());
        assert!(MixWeights::resolve(&[("nope".to_string(), 1.0)], &pools).is_err());
        assert!(MixWeights::resolve(&[("block".to_string(), -1.0)], &pools).is_err());
        assert!(MixWeights::resolve(&[("block".to_string(), 0.0)], &pools).is_err());
    }

    #[test]
    fn weights_are_checked_before_anything_is_resolved() {
        let w = |pairs: &[(&str, f64)]| -> Vec<(String, f64)> {
            pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
        };
        // Zero weights are dropped, so a missing zero-weighted target never counts.
        assert_eq!(
            MixWeights::validated(w(&[("block", 2.0), ("blobs:all_ssz", 0.0)])).unwrap(),
            w(&[("block", 2.0)])
        );
        for bad in [
            w(&[("block", -1.0)]),
            w(&[("block", f64::NAN)]),
            w(&[("block", f64::INFINITY)]),
            w(&[("nope", 1.0)]),
            w(&[("block:", 1.0)]),
            w(&[("block", 0.0)]),
            Vec::new(),
        ] {
            assert!(MixWeights::validated(bad.clone()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_resolved_mix_is_canonical_and_never_overflows() {
        let pools = vec![
            Pool::from_target(&target("block", &[("json", 1), ("ssz", 1)])).unwrap(),
            Pool::from_target(&target("genesis", &[("default", 1)])).unwrap(),
        ];
        let w = |pairs: &[(&str, f64)]| -> Vec<(String, f64)> {
            pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
        };
        let a = MixWeights::resolve(
            &w(&[("genesis", 0.1), ("block", 0.2), ("block:ssz", 0.7)]),
            &pools,
        )
        .unwrap();
        let b = MixWeights::resolve(
            &w(&[("block:ssz", 0.7), ("block", 0.2), ("genesis", 0.1)]),
            &pools,
        )
        .unwrap();
        // The same mix in any key order: the same slots, bit for bit, one per variant.
        assert_eq!(a.slots.len(), 3);
        assert_eq!(
            a.slots
                .iter()
                .map(|s| (s.0, s.1, s.2.to_bits()))
                .collect::<Vec<_>>(),
            b.slots
                .iter()
                .map(|s| (s.0, s.1, s.2.to_bits()))
                .collect::<Vec<_>>()
        );
        let identity = a.identity(&pools);
        assert_eq!(identity, b.identity(&pools));
        let shares: Vec<(&str, &str)> = identity
            .shares
            .iter()
            .map(|s| (s.target.as_str(), s.variant.as_str()))
            .collect();
        assert_eq!(
            shares,
            vec![("block", "json"), ("block", "ssz"), ("genesis", "default")]
        );
        // `block` 0.2 split in two, plus `block:ssz` 0.7, merged into one share.
        let weights: Vec<f64> = identity.shares.iter().map(|s| s.weight).collect();
        for (got, expected) in weights.iter().zip([0.1, 0.8, 0.1]) {
            assert!((got - expected).abs() < 1e-12, "{weights:?}");
        }
        assert!((weights.iter().sum::<f64>() - 1.0).abs() < 1e-12);
        // Another mix has another digest.
        let other = MixWeights::resolve(&w(&[("genesis", 1.0)]), &pools).unwrap();
        assert_ne!(other.identity(&pools).digest, identity.digest);

        // Weights whose sum overflows an f64 still normalize.
        let huge = MixWeights::resolve(
            &w(&[("genesis", f64::MAX), ("block:json", f64::MAX)]),
            &pools,
        )
        .unwrap();
        assert!(
            huge.slots.iter().all(|s| (s.2 - 0.5).abs() < 1e-12),
            "{:?}",
            huge.slots
        );
    }

    #[test]
    fn overlapping_finite_weights_never_merge_into_infinity() {
        let pools = vec![
            Pool::from_target(&target("block", &[("json", 1), ("ssz", 1)])).unwrap(),
            Pool::from_target(&target("genesis", &[("default", 1)])).unwrap(),
        ];
        let w = |pairs: &[(&str, f64)]| -> Vec<(String, f64)> {
            pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
        };
        // `block` splits into json and ssz halves; `block:ssz` lands on the same slot.
        let mix = MixWeights::resolve(&w(&[("block", f64::MAX), ("block:ssz", f64::MAX)]), &pools)
            .unwrap();
        let weights: Vec<f64> = mix
            .identity(&pools)
            .shares
            .iter()
            .map(|s| s.weight)
            .collect();
        for (got, expected) in weights.iter().zip([0.25, 0.75]) {
            assert!((got - expected).abs() < 1e-12, "{weights:?}");
        }
        assert_eq!(weights.len(), 2);
        // The same key twice merges too.
        let twice = MixWeights::resolve(
            &w(&[
                ("genesis", f64::MAX),
                ("genesis", f64::MAX),
                ("block:json", f64::MAX),
            ]),
            &pools,
        )
        .unwrap();
        let weights: Vec<f64> = twice
            .identity(&pools)
            .shares
            .iter()
            .map(|s| s.weight)
            .collect();
        for (got, expected) in weights.iter().zip([1.0 / 3.0, 2.0 / 3.0]) {
            assert!((got - expected).abs() < 1e-12, "{weights:?}");
        }
    }

    #[test]
    fn placeholders_resolve_from_the_clock() {
        let clock = ChainClock {
            genesis_time: 0,
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
        };
        assert_eq!(
            resolve_path(
                "/eth/v1/validator/attestation_data?slot={slot}&committee_index=0",
                &clock,
                70
            ),
            "/eth/v1/validator/attestation_data?slot=70&committee_index=0"
        );
        assert_eq!(
            resolve_path("/a/{epoch}/{next_epoch}/{prev_slot}", &clock, 64),
            "/a/2/3/63"
        );
        assert_eq!(
            resolve_path("/rewards/{settled_epoch}/{epoch}", &clock, 10 * 32 + 5),
            "/rewards/7/10"
        );
        assert_eq!(
            resolve_path("/rewards/{settled_epoch}", &clock, 33),
            "/rewards/0"
        );
        assert!(is_templated("/rewards/{settled_epoch}"));
        assert!(is_templated("/x/{epoch}"));
        assert!(!is_templated("/eth/v1/beacon/headers/head"));
        let mut t = Target::new("proposer_duties");
        t.requests.push(
            Request::get(
                "default",
                "/eth/v1/validator/duties/proposer/{epoch}",
                Expect::json(Shape::NonEmptyArray),
            )
            .live(),
        );
        let pool = Pool::from_target(&t).unwrap();
        let entry = &pool.entries[0];
        assert!(entry.templated);
        let now = entry.request_now(Some(&clock));
        assert!(!now.path.contains('{'), "{}", now.path);
        assert_eq!(entry.request_now(None).path, entry.request.path);
    }

    #[test]
    fn encodings_merge_per_variant_and_pool() {
        let mut t = target("block", &[("json", 1)]);
        t.requests
            .push(Request::get("ssz", "/b", Expect::ssz()).extension());
        t.requests.push(Request::get("both", "/c", Expect::ssz()));
        t.requests
            .push(Request::get("both", "/d", Expect::json(Shape::Object)));
        let pool = Pool::from_target(&t).unwrap();
        assert_eq!(pool.encodings, vec!["json", "ssz", "mixed"]);
        assert_eq!(pool.encoding(), "mixed");
        assert_eq!(merge_encodings(["ssz", "ssz"]), "ssz");
        let ssz = pool.entries[1].request.headers[0].1.to_str().unwrap();
        assert_eq!(ssz, "application/octet-stream");
    }

    #[test]
    fn bundle_round_trips_and_detects_edits() {
        let dir = std::env::temp_dir().join(format!(
            "ethlambda-rpc-bench-wl-{}-{}",
            std::process::id(),
            crate::cli::unix_now_ms()
        ));
        let mut posts = Target::new("validators_post");
        posts.requests.push(
            Request::post(
                "ids512",
                "/eth/v1/beacon/states/0x01/validators",
                serde_json::json!({"ids": ["1", "2"]}),
                Expect::json(Shape::NonEmptyArray).count(2),
            )
            .at(7),
        );
        let mut workload = Workload {
            meta: meta(StateIdMode::Finalized),
            targets: vec![target("genesis", &[("default", 2)]), posts],
        };
        workload.save(&dir).unwrap();
        let hash = workload.meta.corpus_hash.clone();
        assert_eq!(hash.len(), 64);
        let loaded = Workload::load(&dir).unwrap();
        assert_eq!(loaded.meta.corpus_hash, hash);
        assert_eq!(loaded.targets.len(), 2);
        assert_eq!(loaded.meta.targets[0].requests, 2);
        let post = &loaded.target("validators_post").unwrap().requests[0];
        assert_eq!(post.slot, Some(7));
        let http = post.to_http().unwrap();
        assert_eq!(http.method, Method::POST);
        assert_eq!(&http.body[..], br#"{"ids":["1","2"]}"#);

        // The hash ignores the URL and the time of harvest...
        let mut moved = loaded.clone();
        moved.meta.url = "http://elsewhere".to_string();
        moved.meta.created_at_unix = 99;
        assert_eq!(corpus_hash(&moved.targets).unwrap(), hash);
        // ...but not the requests, and a hand-edited bundle no longer loads.
        let path = dir.join("genesis.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("/eth/v1/genesis/1", "/eth/v1/genesis/9"),
        )
        .unwrap();
        let error = Workload::load(&dir).unwrap_err().to_string();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(error.contains("edited after harvest"), "{error}");
        assert_eq!(loaded.meta.state_id_mode, StateIdMode::Finalized);

        // A bundle written before the mode was recorded pinned state roots.
        let mut legacy = serde_json::to_value(&loaded.meta).unwrap();
        legacy.as_object_mut().unwrap().remove("state_id_mode");
        legacy["refresh"]
            .as_object_mut()
            .unwrap()
            .remove("committees_per_slot");
        let legacy: WorkloadMeta = serde_json::from_value(legacy).unwrap();
        assert_eq!(legacy.state_id_mode, StateIdMode::Root);
        assert_eq!(legacy.refresh.committees_per_slot, 0);
    }

    #[test]
    fn a_bundle_with_an_unusable_clock_or_fingerprint_does_not_load() {
        let dir = std::env::temp_dir().join(format!(
            "ethlambda-rpc-bench-wl-bad-{}-{}",
            std::process::id(),
            crate::cli::unix_now_ms()
        ));
        let save = |clock: ChainClock, fingerprint: Option<&str>| {
            let mut genesis = target("genesis", &[("default", 1)]);
            genesis.requests[0].expect.fingerprint = fingerprint.map(str::to_string);
            let mut workload = Workload {
                meta: meta(StateIdMode::Finalized),
                targets: vec![genesis],
            };
            workload.meta.clock = clock;
            workload.save(&dir).unwrap();
        };
        let good = meta(StateIdMode::Finalized).clock;
        let valid = format!("ssz:{}", "0".repeat(64));
        save(good, Some(&valid));
        Workload::load(&dir).unwrap();
        for clock in [
            ChainClock {
                slot_duration_ms: 0,
                ..good
            },
            ChainClock {
                slots_per_epoch: 0,
                ..good
            },
        ] {
            save(clock, None);
            let error = format!("{:#}", Workload::load(&dir).unwrap_err());
            assert!(error.contains("invalid clock"), "{error}");
        }
        for bad in ["ssz:", "json:xyz", "é".repeat(40).as_str()] {
            save(good, Some(bad));
            let error = Workload::load(&dir).unwrap_err().to_string();
            assert!(error.contains("is not a fingerprint"), "{error}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn committees_refresh_only_its_single_committee_variant_and_only_by_symbolic_id() {
        let mut meta = meta(StateIdMode::Root);
        // Root mode (and bundles that predate the option) never refresh committees.
        assert!(!meta.refreshes("committees", None));
        assert!(!meta.refreshes("committees", Some("slot_index")));
        assert!(meta.refreshes("aggregate_attestation", Some("ssz")));
        for mode in [StateIdMode::Finalized, StateIdMode::Head] {
            meta.state_id_mode = mode;
            assert!(meta.refreshes("committees", None));
            assert!(meta.refreshes("committees", Some("slot_index")));
            assert!(!meta.refreshes("committees", Some("epoch")));
            assert!(!meta.refreshes("sync_committees", None));
        }

        // The stored whole-epoch variant survives a refresh, and a failed one.
        let mut stored = target("committees", &[("epoch", 1), ("slot_index", 2)]);
        stored.requests[1].path = "/stale/0".to_string();
        let mut workload = Workload {
            meta,
            targets: vec![stored],
        };
        let mut fresh = target("committees", &[("slot_index", 3)]);
        fresh.rejected = 1;
        workload.apply_refresh(fresh);
        let committees = workload.target("committees").unwrap();
        let variants: Vec<&str> = committees
            .requests
            .iter()
            .map(|r| r.variant.as_str())
            .collect();
        assert_eq!(
            variants,
            ["epoch", "slot_index", "slot_index", "slot_index"]
        );
        assert!(committees.requests.iter().all(|r| r.path != "/stale/0"));
        assert_eq!(committees.rejected, 1);
        workload.apply_refresh(Target::new("committees"));
        let committees = workload.target("committees").unwrap();
        assert_eq!(committees.requests.len(), 1);
        assert_eq!(committees.requests[0].variant, "epoch");

        // Any other refreshed target is rebuilt whole.
        workload.apply_refresh(target("aggregate_attestation", &[("json", 2)]));
        workload.apply_refresh(target("aggregate_attestation", &[("ssz", 1)]));
        let aggregates = workload.target("aggregate_attestation").unwrap();
        assert_eq!(aggregates.requests.len(), 1);
        assert_eq!(StateIdMode::Finalized.symbolic_id(), Some("finalized"));
        assert_eq!(StateIdMode::Root.symbolic_id(), None);
    }
}
