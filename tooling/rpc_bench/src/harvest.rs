//! `harvest`: builds a validated, deterministic workload from a synced Beacon API node.
//!
//! The harvest anchors on one head header, walks parent roots back over a recent window
//! (so skipped slots and the end of retained history are told apart from reorgs), and
//! pins every immutable request to roots at or below the finalized checkpoint. Each
//! candidate is sent once: requests the node cannot answer usefully are dropped and
//! counted, immutable ones are fingerprinted, and versioned ones record their fork.
//!
//! State-level requests read the state `--state-id` names. With the default, the
//! symbolic `finalized` id, they stay answerable on a non-archival node across epoch
//! rollovers, during the harvest and any later run, but are live (not fingerprinted).
//! `--state-id root` pins them to the root of the state read at harvest and
//! fingerprints them, which only an archival node keeps serving once a later epoch
//! finalizes. Under a symbolic id, the single-committee `committees` requests are
//! rebuilt before each bench step for the epoch that state is in then.
//!
//! Rewards and light client requests are built from what the node answers, since a
//! recently synced one lacks much of it: finalized blocks whose rewards it can still
//! compute, finalized checkpoints whose bootstraps it kept, and the sync committee
//! periods it has updates of. Attestation rewards read the state ending the epoch after
//! theirs, so they follow `--state-id`: the clock-relative `{settled_epoch}` whose state
//! every node still holds, or, under `root`, the newest settled finalized epoch the node
//! answers, pinned. Sync committee rewards read the head block, whose parent state is
//! always held, and name members of its committee: they are rebuilt before each bench
//! step, since the committee changes with every sync committee period (about 27 hours on
//! mainnet). What the node lacks is noted, and its target left out.
//!
//! Sampling is seeded: the same seed against the same chain state gives the same
//! workload. Validators are reservoir-sampled while the registry streams through the
//! parser (the registry is never held as a JSON tree), targeting an 80/10/10 split of
//! active, pending and exited validators and backfilling from active ones when a class
//! is short; the split achieved is recorded.
//!
//! With `--cold-blocks`/`--cold-states`, a separate cold pool of distinct roots older
//! than the window is written to `<out>/cold`. Its requests are only looked up by slot,
//! never sent, so the node has not served them when a cold run starts.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::beacon::{
    self, BeaconClient, ChainClock, Encoding, Expect, HASH_SIZE, Shape, fingerprint, judge,
    parse_u64,
};
use crate::cli::{parse_count, parse_duration, unix_now};
use crate::light_client::{Container, DigestSchedule, LightClientSsz, MAX_UPDATES};
use crate::prng::Prng;
use crate::stats::Outcome;
use crate::workload::{
    Anchor, COLD_DIR, DataAvailability, REFRESHED_COMMITTEE_VARIANT, RefreshParams, Request,
    SETTLED_EPOCH_LAG, StateAvailability, StateIdMode, TARGETS, Target, ValidatorSample, Workload,
    WorkloadMeta, resolve_path,
};

const MAX_REJECTION_SAMPLES: usize = 5;

/// The most committees a slot can have (`MAX_COMMITTEES_PER_SLOT`).
const MAX_COMMITTEES_PER_SLOT: u64 = 64;

/// Active validators sampled for attestation reward filters, at the largest filter's
/// size.
const REWARD_SAMPLE: usize = 4096;
/// Compounding validators (`0x02` credentials) sampled for attestation reward filters.
const COMPOUNDING_SAMPLE: usize = 512;
/// The first index past any registry (`VALIDATOR_REGISTRY_LIMIT`).
const FIRST_UNKNOWN_INDEX: u64 = 1 << 40;
/// Objects probed for in a row without an answer before the search stops.
const MAX_PROBE_MISSES: usize = 3;
/// Finalized checkpoints whose bootstraps are requested.
const MAX_BOOTSTRAPS: usize = 4;
/// Start periods per update range length.
const UPDATE_STARTS: usize = 4;
/// How far past the head's sync committee period an empty update range starts.
const EMPTY_RANGE_LEAD: u64 = 1024;

#[derive(Debug, Clone, clap::Args)]
pub struct HarvestArgs {
    /// Beacon API base URL of a synced node.
    #[arg(long, default_value = "http://127.0.0.1:5052")]
    pub url: String,
    /// A second node: data column requests keep only the columns both nodes hold.
    #[arg(long)]
    pub reference_url: Option<String>,
    /// Output directory.
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long, default_value_t = 42)]
    pub seed: u64,
    /// How state-level requests name their state. `finalized` and `head` keep working on
    /// a non-archival node after the next finalization (requests are not fingerprinted);
    /// `root` pins the state read at harvest and fingerprints it, for an archival node or
    /// a pinned parity run.
    #[arg(long, value_enum, default_value_t = StateIdMode::Finalized)]
    pub state_id: StateIdMode,
    /// Recent slots walked back from the anchored head (64 to 256 is typical).
    #[arg(long, value_parser = parse_count, default_value = "256")]
    pub slots: usize,
    /// Validators to sample (80% active, 10% pending, 10% exited).
    #[arg(long, value_parser = parse_count, default_value = "1000")]
    pub validators: usize,
    /// Requests per variant for id-list and validator targets.
    #[arg(long, value_parser = parse_count, default_value = "64")]
    pub requests: usize,
    /// Finalized blocks of the window sampled for block-level targets.
    #[arg(long, value_parser = parse_count, default_value = "64")]
    pub blocks: usize,
    /// Blob-bearing blocks sampled for column and blob targets.
    #[arg(long, default_value_t = 16)]
    pub da_blocks: usize,
    /// Distinct blocks older than the window for the cold pool (0 for none).
    #[arg(long, default_value_t = 2048)]
    pub cold_blocks: usize,
    /// Distinct states older than the window for the cold pool (0 for none).
    #[arg(long, default_value_t = 96)]
    pub cold_states: usize,
    /// Consecutive empty slots after which older history counts as not retained.
    #[arg(long, default_value_t = 64)]
    pub cold_max_misses: usize,
    /// JSON bodies larger than this are validated but not fingerprinted (SSZ bodies
    /// always are).
    #[arg(long, default_value_t = 64 << 20)]
    pub max_fingerprint_bytes: usize,
    /// Requests in flight while validating. Keep it at or below the node's admission
    /// limits; busy answers are retried, but each retry costs time.
    #[arg(long, value_parser = parse_count, default_value = "4")]
    pub concurrency: usize,
    /// Per-request timeout while harvesting.
    #[arg(long, value_parser = parse_duration, default_value = "300s")]
    pub timeout: Duration,
}

/// One block of the walked window.
#[derive(Debug, Clone)]
struct BlockInfo {
    slot: u64,
    root: String,
    parent_root: String,
    state_root: String,
}

fn header_info(value: &Value) -> Result<BlockInfo> {
    let data = &value["data"];
    let message = &data["header"]["message"];
    Ok(BlockInfo {
        slot: parse_u64(&message["slot"]).context("header has no slot")?,
        root: data["root"]
            .as_str()
            .context("header has no root")?
            .to_string(),
        parent_root: message["parent_root"]
            .as_str()
            .context("header has no parent_root")?
            .to_string(),
        state_root: message["state_root"]
            .as_str()
            .context("header has no state_root")?
            .to_string(),
    })
}

/// Checks one step of the walk back through parent roots: `parent`, the header served
/// for `child.parent_root`, must be that block and sit at an earlier slot, and the walk
/// must not have reached it before. A node that answers otherwise would otherwise keep
/// the walk going forever, or fill the window with blocks of another chain.
fn check_parent_step(child: &BlockInfo, parent: &BlockInfo, seen: &BTreeSet<String>) -> Result<()> {
    ensure!(
        parent.root.eq_ignore_ascii_case(&child.parent_root),
        "asked for the header of {}, the node answered with {}",
        beacon::truncate(&child.parent_root, 80),
        beacon::truncate(&parent.root, 80)
    );
    ensure!(
        parent.slot < child.slot,
        "the parent of the block at slot {} is at slot {}, not before it",
        child.slot,
        parent.slot
    );
    ensure!(
        !seen.contains(&parent.root.to_ascii_lowercase()),
        "the walk back through parent roots reached {} twice",
        beacon::truncate(&parent.root, 80)
    );
    Ok(())
}

/// A request waiting for validation, with the target it belongs to.
struct Candidate {
    target: &'static str,
    request: Request,
}

fn candidate(target: &'static str, request: Request) -> Candidate {
    Candidate { target, request }
}

/// Validation settings.
#[derive(Clone)]
struct Validator {
    client: BeaconClient,
    clock: ChainClock,
    max_fingerprint_bytes: usize,
    concurrency: usize,
}

impl Validator {
    /// Sends one candidate and keeps it if the answer is usable; immutable requests get
    /// their fingerprint and fork recorded.
    async fn check(&self, mut request: Request) -> Result<Request, String> {
        let mut http = request.to_http().map_err(|e| format!("{e:#}"))?;
        if request.is_templated() {
            http.path = resolve_path(&http.path, &self.clock, self.clock.current_slot());
        }
        let response = self
            .client
            .send(&http)
            .await
            .map_err(|e| format!("{e:#}"))?;
        if !response.is_success() {
            return Err(format!(
                "HTTP {}: {} ({})",
                response.status,
                beacon::error_summary(&response.body),
                http.path
            ));
        }
        let judged = judge(&request.expect, &response.headers, &response.body, false);
        if judged.outcome != Outcome::Usable {
            return Err(format!(
                "{:?}: {} ({})",
                judged.outcome, judged.detail, http.path
            ));
        }
        if request.expect.versioned {
            request.fork = response.consensus_version();
            if !request.live {
                request.expect.fork = request.fork.clone();
            }
        }
        if !request.live {
            let large_json = request.expect.encoding == Encoding::Json
                && response.body.len() > self.max_fingerprint_bytes;
            if !large_json {
                request.expect.fingerprint = fingerprint(request.expect.encoding, &response.body);
            }
        }
        Ok(request)
    }

    /// Checks every candidate, `concurrency` at a time, and returns them in order.
    async fn check_all(
        &self,
        candidates: Vec<Candidate>,
    ) -> Vec<(Candidate, Result<Request, String>)> {
        let semaphore = Arc::new(Semaphore::new(self.concurrency.max(1)));
        let mut handles = Vec::with_capacity(candidates.len());
        for c in candidates {
            let validator = self.clone();
            let semaphore = semaphore.clone();
            let request = c.request.clone();
            handles.push((
                c,
                tokio::spawn(async move {
                    let _permit = semaphore.acquire_owned().await;
                    validator.check(request).await
                }),
            ));
        }
        let mut out = Vec::with_capacity(handles.len());
        for (c, handle) in handles {
            let result = match handle.await {
                Ok(result) => result,
                Err(e) => Err(format!("validation task failed: {e}")),
            };
            out.push((c, result));
        }
        out
    }
}

/// Groups validated candidates into targets, in catalog order.
fn into_targets(checked: Vec<(Candidate, Result<Request, String>)>) -> Vec<Target> {
    let mut targets: Vec<Target> = Vec::new();
    for (c, result) in checked {
        let target = match targets.iter_mut().position(|t| t.name == c.target) {
            Some(i) => &mut targets[i],
            None => {
                targets.push(Target::new(c.target));
                targets.last_mut().expect("just pushed")
            }
        };
        match result {
            Ok(request) => target.requests.push(request),
            Err(reason) => {
                target.rejected += 1;
                if target.rejection_samples.len() < MAX_REJECTION_SAMPLES {
                    target
                        .rejection_samples
                        .push(beacon::truncate(&reason, 240));
                }
            }
        }
    }
    targets.sort_by_key(|t| {
        TARGETS
            .iter()
            .position(|(name, _)| *name == t.name)
            .unwrap_or(usize::MAX)
    });
    targets
}

/// Keeps `k` items drawn uniformly from a stream of unknown length (Algorithm R).
#[derive(Debug, Clone)]
pub struct Reservoir<T> {
    k: usize,
    seen: u64,
    items: Vec<T>,
    rng: Prng,
}

impl<T> Reservoir<T> {
    pub fn new(k: usize, rng: Prng) -> Self {
        Self {
            k,
            seen: 0,
            items: Vec::with_capacity(k.min(1 << 16)),
            rng,
        }
    }

    pub fn offer(&mut self, item: T) {
        self.seen += 1;
        if self.items.len() < self.k {
            self.items.push(item);
        } else {
            let j = self.rng.below(self.seen) as usize;
            if j < self.k {
                self.items[j] = item;
            }
        }
    }

    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// The kept items: a uniform set, but not in a uniform order (the first
    /// `k` offered keep their arrival slots until replaced), so a caller that
    /// takes a prefix shuffles them first.
    pub fn into_items(self) -> Vec<T> {
        self.items
    }
}

/// One validator of the registry, as much of it as sampling needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorRef {
    pub index: u64,
    pub pubkey: String,
}

#[derive(Deserialize)]
struct ValidatorEntry {
    index: Value,
    status: String,
    validator: ValidatorKey,
}

#[derive(Deserialize)]
struct ValidatorKey {
    pubkey: String,
    #[serde(default)]
    withdrawal_credentials: String,
}

/// The registry sample: reservoirs per status class, and the active validators
/// attestation reward filters name.
pub struct RegistrySample {
    pub active: Reservoir<ValidatorRef>,
    pub pending: Reservoir<ValidatorRef>,
    pub exited: Reservoir<ValidatorRef>,
    /// Active validators, apart from [`Self::active`], which is smaller and whose draws
    /// must not change with it.
    rewarded: Reservoir<ValidatorRef>,
    /// Active validators with compounding credentials.
    compounding: Reservoir<ValidatorRef>,
}

/// Validators attestation reward filters are drawn from.
#[derive(Debug, Clone, Default)]
pub struct RewardPool {
    pub active: Vec<ValidatorRef>,
    /// Compounding validators (`0x02` credentials), whose effective balance reaches 2048
    /// ETH.
    pub compounding: Vec<ValidatorRef>,
}

impl RegistrySample {
    pub fn new(seed: u64, wanted: usize) -> Self {
        let (active, pending, exited) = quotas(wanted);
        // Active validators also back the large id lists and fill short classes.
        let active_k = (active + pending + exited).max(2000);
        Self {
            active: Reservoir::new(active_k, Prng::derive(seed, "validators-active")),
            pending: Reservoir::new(pending, Prng::derive(seed, "validators-pending")),
            exited: Reservoir::new(exited, Prng::derive(seed, "validators-exited")),
            rewarded: Reservoir::new(REWARD_SAMPLE, Prng::derive(seed, "validators-rewarded")),
            compounding: Reservoir::new(
                COMPOUNDING_SAMPLE,
                Prng::derive(seed, "validators-compounding"),
            ),
        }
    }

    /// The validators attestation reward filters are drawn from; leaves the counts of
    /// what was seen in place.
    pub fn take_reward_pool(&mut self) -> RewardPool {
        RewardPool {
            active: std::mem::take(&mut self.rewarded.items),
            compounding: std::mem::take(&mut self.compounding.items),
        }
    }

    fn offer(&mut self, entry: ValidatorEntry) {
        let Some(index) = parse_u64(&entry.index) else {
            return;
        };
        let item = ValidatorRef {
            index,
            pubkey: entry.validator.pubkey,
        };
        if entry.status.starts_with("active") {
            if entry.validator.withdrawal_credentials.starts_with("0x02") {
                self.compounding.offer(item.clone());
            }
            self.rewarded.offer(item.clone());
            self.active.offer(item);
        } else if entry.status.starts_with("pending") {
            self.pending.offer(item);
        } else if entry.status.starts_with("exited") {
            self.exited.offer(item);
        }
    }

    /// Streams `{"data": [validator, ...]}` through the reservoirs.
    pub fn read(&mut self, body: &[u8]) -> Result<()> {
        let mut deserializer = serde_json::Deserializer::from_slice(body);
        RegistryBody(self)
            .deserialize(&mut deserializer)
            .context("parsing the validator registry")?;
        Ok(())
    }

    /// The final sample (`wanted` validators, short classes backfilled from active
    /// ones), the active pool for large id lists, and the split achieved.
    pub fn finish(
        self,
        wanted: usize,
        seed: u64,
    ) -> (Vec<ValidatorRef>, Vec<ValidatorRef>, ValidatorSample) {
        let (seen_active, seen_pending, seen_exited) =
            (self.active.seen(), self.pending.seen(), self.exited.seen());
        let seen_compounding = self.compounding.seen();
        let pending = self.pending.into_items();
        let exited = self.exited.into_items();
        // Shuffled before the prefix is taken: on a registry no larger than
        // the reservoir, the pool still holds the active validators in index
        // order, and the prefix would be the lowest indices whatever the seed.
        let mut active_pool = self.active.into_items();
        Prng::derive(seed, "validators-active-order").shuffle(&mut active_pool);
        let active_take = wanted
            .saturating_sub(pending.len() + exited.len())
            .min(active_pool.len());
        let mut sample: Vec<ValidatorRef> = active_pool[..active_take].to_vec();
        let split = ValidatorSample {
            requested: wanted,
            seen_active,
            seen_pending,
            seen_exited,
            seen_compounding,
            sampled_active: active_take,
            sampled_pending: pending.len(),
            sampled_exited: exited.len(),
        };
        sample.extend(pending);
        sample.extend(exited);
        Prng::derive(seed, "validators-order").shuffle(&mut sample);
        (sample, active_pool, split)
    }
}

/// `(active, pending, exited)` for a sample of `n`.
pub fn quotas(n: usize) -> (usize, usize, usize) {
    let pending = n / 10;
    let exited = n / 10;
    (n - pending - exited, pending, exited)
}

struct RegistryBody<'a>(&'a mut RegistrySample);

impl<'de> DeserializeSeed<'de> for RegistryBody<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for RegistryBody<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a validators response")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "data" {
                map.next_value_seed(EachValidator(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct EachValidator<'a>(&'a mut RegistrySample);

impl<'de> DeserializeSeed<'de> for EachValidator<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for EachValidator<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of validators")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(entry) = seq.next_element::<ValidatorEntry>()? {
            self.0.offer(entry);
        }
        Ok(())
    }
}

/// Decodes `0x`-prefixed hex: an even number of ASCII hex digits, nothing else (no
/// sign, no whitespace, no other characters). Works on bytes, so text a node sent that
/// is not ASCII is refused rather than sliced inside a character.
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let digits = text.strip_prefix("0x")?.as_bytes();
    if digits.len() % 2 != 0 {
        return None;
    }
    digits
        .chunks_exact(2)
        .map(|pair| Some((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?))
        .collect()
}

fn hex_nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The versioned hash of a KZG commitment: `0x01 || sha256(commitment)[1..]`.
pub fn versioned_hash(commitment: &str) -> Option<String> {
    let bytes = decode_hex(commitment)?;
    let mut hash: [u8; 32] = Sha256::digest(&bytes).into();
    hash[0] = 0x01;
    Some(encode_hex(&hash))
}

fn sha256_pair(left: &[u8; HASH_SIZE], right: &[u8; HASH_SIZE]) -> [u8; HASH_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn uint64_chunk(value: u64) -> [u8; HASH_SIZE] {
    let mut chunk = [0u8; HASH_SIZE];
    chunk[..8].copy_from_slice(&value.to_le_bytes());
    chunk
}

fn root_chunk(text: &str) -> Option<[u8; HASH_SIZE]> {
    decode_hex(text)?.try_into().ok()
}

fn checkpoint_root(checkpoint: &Value) -> Option<[u8; HASH_SIZE]> {
    let epoch = uint64_chunk(parse_u64(&checkpoint["epoch"])?);
    Some(sha256_pair(
        &epoch,
        &root_chunk(checkpoint["root"].as_str()?)?,
    ))
}

/// The SSZ hash tree root of an `AttestationData` JSON object: five fields merkleized
/// over eight leaves.
pub fn attestation_data_root(data: &Value) -> Option<[u8; HASH_SIZE]> {
    let leaves = [
        uint64_chunk(parse_u64(&data["slot"])?),
        uint64_chunk(parse_u64(&data["index"])?),
        root_chunk(data["beacon_block_root"].as_str()?)?,
        checkpoint_root(&data["source"])?,
        checkpoint_root(&data["target"])?,
        [0u8; HASH_SIZE],
        [0u8; HASH_SIZE],
        [0u8; HASH_SIZE],
    ];
    let h01 = sha256_pair(&leaves[0], &leaves[1]);
    let h23 = sha256_pair(&leaves[2], &leaves[3]);
    let h45 = sha256_pair(&leaves[4], &leaves[5]);
    let h67 = sha256_pair(&leaves[6], &leaves[7]);
    Some(sha256_pair(
        &sha256_pair(&h01, &h23),
        &sha256_pair(&h45, &h67),
    ))
}

/// The committee an attestation was made in: the first set bit of `committee_bits`
/// (from electra), else `data.index`.
pub fn committee_index(attestation: &Value) -> Option<u64> {
    if let Some(bits) = attestation["committee_bits"].as_str() {
        let bytes = decode_hex(bits)?;
        for (i, byte) in bytes.iter().enumerate() {
            if *byte != 0 {
                return Some(i as u64 * 8 + u64::from(byte.trailing_zeros()));
            }
        }
        return None;
    }
    parse_u64(&attestation["data"]["index"])
}

/// Every `blob_kzg_commitments` list under `value`, flattened.
fn find_commitments(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "blob_kzg_commitments" {
                    if let Some(list) = child.as_array() {
                        out.extend(list.iter().filter_map(|c| c.as_str().map(str::to_string)));
                    }
                } else {
                    find_commitments(child, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                find_commitments(item, out);
            }
        }
        _ => {}
    }
}

fn column_indices(value: &Value) -> BTreeSet<u64> {
    value["data"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| parse_u64(&item["index"]))
                .collect()
        })
        .unwrap_or_default()
}

fn id_list(validators: &[ValidatorRef]) -> Vec<String> {
    validators.iter().map(|v| v.index.to_string()).collect()
}

/// `count` distinct validators drawn from `pool`; `None` when it holds fewer.
fn draw(pool: &[ValidatorRef], count: usize, rng: &mut Prng) -> Option<Vec<ValidatorRef>> {
    if pool.len() < count {
        return None;
    }
    let mut picked = pool.to_vec();
    rng.shuffle(&mut picked);
    picked.truncate(count);
    Some(picked)
}

#[derive(Deserialize)]
struct Committee {
    index: Value,
    slot: Value,
}

/// The `(slot, index)` of every committee with a numeric slot and an index below
/// `MAX_COMMITTEES_PER_SLOT`, and how many committees were not.
fn committee_pairs(committees: &[Committee]) -> (Vec<(u64, u64)>, usize) {
    let pairs: Vec<(u64, u64)> = committees
        .iter()
        .filter_map(|c| Some((parse_u64(&c.slot)?, parse_u64(&c.index)?)))
        .filter(|(_, index)| *index < MAX_COMMITTEES_PER_SLOT)
        .collect();
    let out_of_bounds = committees.len() - pairs.len();
    (pairs, out_of_bounds)
}

/// Committees per slot as the highest index plus one; every index is already below
/// `MAX_COMMITTEES_PER_SLOT`, so the sum cannot overflow.
fn committees_per_slot_of(pairs: &[(u64, u64)]) -> u64 {
    pairs
        .iter()
        .map(|(_, index)| index.saturating_add(1))
        .max()
        .unwrap_or(0)
        .min(MAX_COMMITTEES_PER_SLOT)
}

/// The spelling of validators in a reward filter.
#[derive(Debug, Clone, Copy)]
enum IdKind {
    Index,
    Pubkey,
    /// Indices and public keys in turn, each validator once.
    Mixed,
}

impl IdKind {
    const ALL: [Self; 3] = [IdKind::Index, IdKind::Pubkey, IdKind::Mixed];

    fn as_str(self) -> &'static str {
        match self {
            IdKind::Index => "index",
            IdKind::Pubkey => "pubkey",
            IdKind::Mixed => "mixed",
        }
    }

    fn spell(self, validators: &[ValidatorRef]) -> Vec<String> {
        validators
            .iter()
            .enumerate()
            .map(|(i, v)| match self {
                IdKind::Index => v.index.to_string(),
                IdKind::Pubkey => v.pubkey.clone(),
                IdKind::Mixed if i % 2 == 0 => v.index.to_string(),
                IdKind::Mixed => v.pubkey.clone(),
            })
            .collect()
    }
}

/// `count` distinct validators for the `list`-th attestation reward filter: one in eight
/// compounding, and every other single-validator list. `None` when too few were sampled.
fn draw_rewarded(
    pool: &RewardPool,
    count: usize,
    list: usize,
    rng: &mut Prng,
) -> Option<Vec<ValidatorRef>> {
    let wanted = if count == 1 { list % 2 } else { count / 8 };
    let mut picked = draw(&pool.compounding, wanted.min(pool.compounding.len()), rng)?;
    let taken: BTreeSet<u64> = picked.iter().map(|v| v.index).collect();
    let rest: Vec<ValidatorRef> = pool
        .active
        .iter()
        .filter(|v| !taken.contains(&v.index))
        .cloned()
        .collect();
    picked.extend(draw(&rest, count - picked.len(), rng)?);
    Some(picked)
}

/// The last slot of the epoch after `epoch`, whose state settles its attestations.
fn accounting_slot(epoch: u64, slots_per_epoch: u64) -> Option<u64> {
    epoch
        .checked_add(2)?
        .checked_mul(slots_per_epoch)?
        .checked_sub(1)
}

/// What the rewards and light client requests are built from, by asking the node what it
/// can answer.
struct Probe<'a> {
    validator: &'a Validator,
    /// `/eth/v1/config/spec` data.
    spec: &'a Value,
    genesis_validators_root: &'a str,
    head: &'a BlockInfo,
    finalized: &'a BlockInfo,
    finalized_epoch: u64,
    /// Newest first.
    window: &'a [BlockInfo],
    args: &'a HarvestArgs,
}

impl Probe<'_> {
    /// Why the node does not usefully answer `request`, if it does not.
    async fn refusal(&self, request: &Request) -> Option<String> {
        self.validator.check(request.clone()).await.err()
    }

    /// Blocks by `head`, `finalized` (both live), and the newest finalized ones of the
    /// window the node still computes the rewards of, by root and by slot.
    async fn block_rewards(&self, notes: &mut Vec<String>) -> Vec<Candidate> {
        let rewards = |variant: &str, id: &str| {
            Request::get(
                variant,
                format!("/eth/v1/beacon/rewards/blocks/{id}"),
                Expect::json(Shape::BlockRewards),
            )
        };
        let head = rewards("head", "head").live();
        if let Some(refusal) = self.refusal(&head).await {
            notes.push(format!(
                "block_rewards: skipped, the head's rewards are not served ({refusal})"
            ));
            return Vec::new();
        }
        let mut out = vec![
            candidate("block_rewards", head),
            candidate("block_rewards", rewards("finalized", "finalized").live()),
        ];
        let mut found = 0;
        let mut misses = 0;
        let mut reason = "the window holds none".to_string();
        let finalized = self.window.iter().filter(|b| b.slot <= self.finalized.slot);
        for block in finalized {
            if found >= self.args.blocks || misses >= MAX_PROBE_MISSES {
                break;
            }
            let at = |request: Request| {
                let mut request = request.at(block.slot);
                request.block_root = Some(block.root.clone());
                request
            };
            let by_root = at(rewards("root", &block.root));
            if let Some(refusal) = self.refusal(&by_root).await {
                misses += 1;
                reason = refusal;
                continue;
            }
            found += 1;
            misses = 0;
            out.push(candidate("block_rewards", by_root));
            let by_slot = at(rewards("slot", &block.slot.to_string()));
            out.push(candidate("block_rewards", by_slot));
        }
        if found == 0 {
            notes.push(format!(
                "block_rewards: no finalized block answers by root ({reason}); only `head` \
                 and `finalized` are requested"
            ));
        }
        out
    }

    /// Attestation rewards of a settled epoch: filtered by every id spelling and size,
    /// by ids of nobody, and unfiltered.
    async fn attestation_rewards(
        &self,
        pool: &RewardPool,
        notes: &mut Vec<String>,
    ) -> Vec<Candidate> {
        let Some(probed) = pool.active.first() else {
            notes.push("attestation_rewards: skipped, no active validator was sampled".into());
            return Vec::new();
        };
        let expect = |rows: usize| Expect::json(Shape::AttestationRewards).count(rows);
        let path = |epoch: &str| format!("/eth/v1/beacon/rewards/attestations/{epoch}");
        // One validator is enough to learn whether the epoch's state is there.
        let one = |epoch: &str| {
            Request::post(
                "probe",
                path(epoch),
                json!([probed.index.to_string()]),
                expect(1),
            )
        };
        let spe = self.validator.clock.slots_per_epoch;
        let (epoch, settled_at) = if self.args.state_id == StateIdMode::Root {
            // Settled and finalized: the state ending the next epoch is finalized too.
            let mut answered = None;
            let mut reason = "no epoch is settled and finalized yet".to_string();
            for back in 2..2 + MAX_PROBE_MISSES as u64 {
                let Some(epoch) = self.finalized_epoch.checked_sub(back) else {
                    break;
                };
                match self.refusal(&one(&epoch.to_string())).await {
                    None => {
                        answered = Some(epoch);
                        break;
                    }
                    Some(refusal) => reason = refusal,
                }
            }
            let Some(epoch) = answered else {
                notes.push(format!(
                    "attestation_rewards: skipped, no settled finalized epoch is answered \
                     ({reason})"
                ));
                return Vec::new();
            };
            (epoch.to_string(), accounting_slot(epoch, spe))
        } else {
            let request = one("{settled_epoch}").live();
            if let Some(refusal) = self.refusal(&request).await {
                notes.push(format!(
                    "attestation_rewards: skipped, the epoch {SETTLED_EPOCH_LAG} behind the \
                     clock's is not answered ({refusal})"
                ));
                return Vec::new();
            }
            ("{settled_epoch}".to_string(), None)
        };
        let path = path(&epoch);
        let pinned = |request: Request| match settled_at {
            Some(slot) => request.at(slot),
            None => request.live(),
        };
        let mut rng = Prng::derive(self.args.seed, "attestation-rewards");
        let mut out = Vec::new();
        for size in [1usize, 16, 64, 512, 1024, 4096] {
            let lists = if size <= 64 {
                self.args.requests
            } else {
                self.args.requests.min(16)
            };
            'kinds: for kind in IdKind::ALL {
                for list in 0..lists {
                    let Some(picked) = draw_rewarded(pool, size, list, &mut rng) else {
                        notes.push(format!(
                            "attestation_rewards: only {} active validators sampled; no \
                             ids{size} lists",
                            pool.active.len()
                        ));
                        break 'kinds;
                    };
                    let request = Request::post(
                        &format!("ids{size}_{}", kind.as_str()),
                        path.clone(),
                        json!(kind.spell(&picked)),
                        expect(size),
                    );
                    out.push(candidate("attestation_rewards", pinned(request)));
                }
            }
        }
        let nobody: Vec<String> = (FIRST_UNKNOWN_INDEX..FIRST_UNKNOWN_INDEX + 4)
            .map(|index| index.to_string())
            .collect();
        let unknown = Request::post("unknown", path.clone(), json!(nobody), expect(0));
        out.push(candidate("attestation_rewards", pinned(unknown)));
        let everyone = Expect::json(Shape::AttestationRewards);
        let empty = Request::post_without_body("empty", path.clone(), everyone.clone());
        out.push(candidate("attestation_rewards_all", pinned(empty)));
        let brackets = Request::post("brackets", path, json!([]), everyone);
        out.push(candidate("attestation_rewards_all", pinned(brackets)));
        out
    }

    /// The requests of one light client object, JSON and, when its layout is known, SSZ.
    fn object_requests(&self, path: &str, container: Container) -> Vec<Request> {
        let json = Request::get(
            "json",
            path,
            Expect::json(Shape::VersionedObject).versioned(),
        );
        let ssz = LightClientSsz::from_spec(container, self.spec)
            .ok()
            .map(|ssz| Request::get("ssz", path, Expect::ssz().versioned().light_client(ssz)));
        std::iter::once(json).chain(ssz).collect()
    }

    async fn light_client(&self, notes: &mut Vec<String>) -> Vec<Candidate> {
        let update_ssz = LightClientSsz::from_spec(Container::Update, self.spec)
            .inspect_err(|e| notes.push(format!("light client data: no SSZ requests ({e:#})")))
            .ok();
        let mut out = Vec::new();
        self.bootstraps(&mut out, notes).await;
        for (target, route, container) in [
            (
                "lc_finality_update",
                "finality_update",
                Container::FinalityUpdate,
            ),
            (
                "lc_optimistic_update",
                "optimistic_update",
                Container::OptimisticUpdate,
            ),
        ] {
            let path = format!("/eth/v1/beacon/light_client/{route}");
            let requests: Vec<Request> = self
                .object_requests(&path, container)
                .into_iter()
                .map(Request::live)
                .collect();
            match self.refusal(&requests[0]).await {
                None => out.extend(requests.into_iter().map(|r| candidate(target, r))),
                Some(refusal) => notes.push(format!("{target}: skipped ({refusal})")),
            }
        }
        self.update_ranges(update_ssz, &mut out, notes).await;
        out
    }

    /// Bootstraps of finalized checkpoint blocks, newest first: those are kept for good,
    /// from the node's checkpoint sync on.
    async fn bootstraps(&self, out: &mut Vec<Candidate>, notes: &mut Vec<String>) {
        let spe = self.validator.clock.slots_per_epoch;
        let mut checkpoints: Vec<(&str, u64)> =
            vec![(self.finalized.root.as_str(), self.finalized.slot)];
        for epoch in (0..self.finalized_epoch).rev() {
            let boundary = epoch.saturating_mul(spe);
            // A checkpoint's block is the latest at or before its epoch's first slot.
            let Some(block) = self.window.iter().find(|b| b.slot <= boundary) else {
                break;
            };
            let root = block.root.as_str();
            if checkpoints.iter().all(|(known, _)| *known != root) {
                checkpoints.push((root, block.slot));
            }
        }
        let mut found = 0;
        let mut misses = 0;
        let mut reason = String::new();
        for (root, slot) in checkpoints {
            if found >= MAX_BOOTSTRAPS || misses >= MAX_PROBE_MISSES {
                break;
            }
            let path = format!("/eth/v1/beacon/light_client/bootstrap/{root}");
            let requests: Vec<Request> = self
                .object_requests(&path, Container::Bootstrap)
                .into_iter()
                .map(|request| {
                    let mut request = request.at(slot);
                    request.block_root = Some(root.to_string());
                    request
                })
                .collect();
            match self.refusal(&requests[0]).await {
                None => {
                    found += 1;
                    misses = 0;
                    out.extend(requests.into_iter().map(|r| candidate("lc_bootstrap", r)));
                }
                Some(refusal) => {
                    misses += 1;
                    reason = refusal;
                }
            }
        }
        if found == 0 {
            notes.push(format!(
                "lc_bootstrap: skipped, no finalized checkpoint block's bootstrap is served \
                 ({reason})"
            ));
        }
    }

    /// Ranges of updates from periods the node holds one of, and a range past them all.
    /// A range of periods behind finality is fixed and fingerprinted; one reaching
    /// the head's period is live, since a better update can still replace its best.
    async fn update_ranges(
        &self,
        ssz: Option<LightClientSsz>,
        out: &mut Vec<Candidate>,
        notes: &mut Vec<String>,
    ) {
        let clock = self.validator.clock;
        let period_slots = parse_u64(&self.spec["EPOCHS_PER_SYNC_COMMITTEE_PERIOD"])
            .and_then(|epochs| epochs.checked_mul(clock.slots_per_epoch))
            .filter(|slots| *slots > 0);
        let Some(period_slots) = period_slots else {
            notes.push(
                "lc_updates: skipped, the spec has no EPOCHS_PER_SYNC_COMMITTEE_PERIOD".into(),
            );
            return;
        };
        let head_period = self.head.slot / period_slots;
        let finalized_period = self.finalized.slot / period_slots;
        let path = |start: u64, count: u64| {
            format!("/eth/v1/beacon/light_client/updates?start_period={start}&count={count}")
        };
        // From period 0 up to the head's: the answer starts at the earliest one held.
        let held: BTreeSet<u64> = match self
            .validator
            .client
            .get_json(&path(0, head_period + 1))
            .await
        {
            Ok(answer) => answer
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|update| {
                    let slot = parse_u64(&update["data"]["attested_header"]["beacon"]["slot"])?;
                    Some(slot / period_slots)
                })
                .collect(),
            Err(e) => {
                notes.push(format!("lc_updates: skipped, no range is served ({e:#})"));
                return;
            }
        };
        let held: Vec<u64> = held.into_iter().collect();
        let Some(&earliest) = held.first() else {
            notes.push("lc_updates: skipped, the node holds no period's update".into());
            return;
        };
        // A chunk is checked with the digests of the node's schedule.
        let schedule = DigestSchedule::from_spec(self.spec, self.genesis_validators_root)
            .inspect_err(|e| notes.push(format!("lc_updates: no SSZ requests ({e:#})")))
            .ok();
        let ssz = ssz
            .zip(schedule)
            .map(|(ssz, schedule)| ssz.with_schedule(schedule));
        let range = |variant: &str, start: u64, count: u64, expect: &dyn Fn(Expect) -> Expect| {
            let json = expect(Expect::json(Shape::VersionedArray));
            let mut requests = vec![Request::get(
                &format!("{variant}_json"),
                path(start, count),
                json,
            )];
            if let Some(ssz) = &ssz {
                let chunks = Expect {
                    shape: Shape::LightClientChunks,
                    ..Expect::ssz()
                }
                .light_client(ssz.clone());
                requests.push(Request::get(
                    &format!("{variant}_ssz"),
                    path(start, count),
                    expect(chunks),
                ));
            }
            requests
        };
        let mut rng = Prng::derive(self.args.seed, "lc-updates");
        for count in [1u64, 8, 32, 128, 129] {
            let mut starts = BTreeSet::from([earliest]);
            while starts.len() < UPDATE_STARTS.min(held.len()) {
                starts.extend(rng.pick(&held).copied());
            }
            let most = usize::try_from(count)
                .unwrap_or(MAX_UPDATES)
                .min(MAX_UPDATES);
            for start in starts {
                let fixed = start.saturating_add(count) <= finalized_period;
                let requests = range(&format!("n{count}"), start, count, &|e| e.max_count(most));
                out.extend(requests.into_iter().map(|request| {
                    let request = request.at(start * period_slots);
                    candidate("lc_updates", if fixed { request } else { request.live() })
                }));
            }
        }
        // No update can be there for years: an empty answer, and zero bytes of SSZ.
        let future = head_period + EMPTY_RANGE_LEAD;
        let none = range("none", future, 8, &|e| e.count(0));
        out.extend(none.into_iter().map(|r| candidate("lc_updates", r)));
    }
}

pub async fn run(args: HarvestArgs) -> Result<Workload> {
    let client = BeaconClient::new(&args.url, args.timeout)?.retrying_when_busy();
    let genesis = client.get_json("/eth/v1/beacon/genesis").await?;
    let genesis_time =
        parse_u64(&genesis["data"]["genesis_time"]).context("genesis has no genesis_time")?;
    let genesis_validators_root = genesis["data"]["genesis_validators_root"]
        .as_str()
        .context("genesis has no genesis_validators_root")?
        .to_string();
    let spec = client.get_json("/eth/v1/config/spec").await?;
    let clock = ChainClock::from_spec(genesis_time, &spec["data"])?;
    let node_version = client
        .get_json("/eth/v1/node/version")
        .await
        .ok()
        .and_then(|v| v["data"]["version"].as_str().map(str::to_string))
        .unwrap_or_default();
    let syncing = client.get_json("/eth/v1/node/syncing").await?;
    if syncing["data"]["is_syncing"].as_bool() != Some(false) {
        eprintln!("warning: the node reports it is syncing; the window may be short");
    }
    let mut notes = Vec::new();
    if client
        .get_json("/eth/v1/config/fork_schedule")
        .await
        .is_err()
    {
        notes.push("the node did not serve /eth/v1/config/fork_schedule".to_string());
    }

    // Anchor on one head header so every immutable root is resolved consistently.
    let head = header_info(&client.get_json("/eth/v1/beacon/headers/head").await?)?;
    let finality = client
        .get_json(&format!(
            "/eth/v1/beacon/states/{}/finality_checkpoints",
            head.state_root
        ))
        .await?;
    let finalized_root = finality["data"]["finalized"]["root"]
        .as_str()
        .context("no finalized root")?
        .to_string();
    let finalized_epoch = parse_u64(&finality["data"]["finalized"]["epoch"]).unwrap_or(0);
    let justified_root = finality["data"]["current_justified"]["root"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let justified_epoch = parse_u64(&finality["data"]["current_justified"]["epoch"]).unwrap_or(0);
    // Before the first finalization the checkpoint root is the zero hash, which names no
    // block; the `finalized` id then resolves to the anchor the node started from.
    let finalized_id = if finalized_root
        .trim_start_matches("0x")
        .bytes()
        .all(|b| b == b'0')
    {
        "finalized".to_string()
    } else {
        finalized_root.clone()
    };
    let finalized = header_info(
        &client
            .get_json(&format!("/eth/v1/beacon/headers/{finalized_id}"))
            .await
            .context("reading the finalized block's header")?,
    )?;
    eprintln!(
        "anchored at head {} ({}), finalized {} (epoch {finalized_epoch})",
        head.slot,
        beacon::truncate(&head.root, 12),
        finalized.slot
    );

    // Walk the window back through parent roots.
    let window_floor = head.slot.saturating_sub(args.slots as u64 - 1);
    let mut window = vec![head.clone()];
    let mut seen = BTreeSet::from([head.root.to_ascii_lowercase()]);
    let mut truncated = false;
    while let Some(last) = window.last() {
        if last.slot <= window_floor || last.slot == 0 {
            break;
        }
        ensure!(
            beacon::is_root(&last.parent_root),
            "the block at slot {} names a parent root that is not a 32-byte hex root: {}",
            last.slot,
            beacon::truncate(&last.parent_root, 80)
        );
        let response = client
            .get(
                &format!("/eth/v1/beacon/headers/{}", last.parent_root),
                Encoding::Json,
            )
            .await?;
        if response.status == 404 {
            truncated = true;
            break;
        }
        let parent = header_info(&response.json("parent header")?)?;
        check_parent_step(last, &parent, &seen).context("walking the window back")?;
        if parent.slot < window_floor {
            break;
        }
        seen.insert(parent.root.to_ascii_lowercase());
        window.push(parent);
    }
    let window_slots = head.slot - window.last().map_or(head.slot, |b| b.slot) + 1;
    let anchor_window_blocks = window.len();

    let mut rng = Prng::derive(args.seed, "blocks");
    let mut immutable: Vec<BlockInfo> = window
        .iter()
        .filter(|b| b.slot <= finalized.slot)
        .cloned()
        .collect();
    if immutable.is_empty() {
        notes.push(format!(
            "no block of the {}-slot window is finalized; block targets fall back to the \
             finalized block alone",
            args.slots
        ));
        immutable.push(finalized.clone());
    }
    rng.shuffle(&mut immutable);
    immutable.truncate(args.blocks);
    immutable.sort_by_key(|b| b.slot);

    let validator = Validator {
        client: client.clone(),
        clock,
        max_fingerprint_bytes: args.max_fingerprint_bytes,
        concurrency: args.concurrency,
    };
    let mut candidates: Vec<Candidate> = Vec::new();

    // Polling and network identity.
    candidates.push(candidate(
        "node_syncing",
        Request::get(
            "default",
            "/eth/v1/node/syncing",
            Expect::json(Shape::Object),
        )
        .live(),
    ));
    candidates.push(candidate(
        "genesis",
        Request::get(
            "default",
            "/eth/v1/beacon/genesis",
            Expect::json(Shape::Object),
        ),
    ));
    let mut spec_request = Request::get(
        "default",
        "/eth/v1/config/spec",
        Expect::json(Shape::Object),
    );
    // Each implementation publishes its own key set: fingerprinted against itself only.
    spec_request.node_specific = true;
    candidates.push(candidate("config_spec", spec_request));

    // Block metadata and blocks, from the finalized part of the window.
    let mut block_bodies: Vec<(BlockInfo, Value)> = Vec::new();
    for block in &immutable {
        let path = format!("/eth/v2/beacon/blocks/{}", block.root);
        match client.get_json(&path).await {
            Ok(body) => block_bodies.push((block.clone(), body)),
            Err(e) => notes.push(format!("block {} not served: {e:#}", block.root)),
        }
    }
    for (block, _) in &block_bodies {
        let (root, slot) = (&block.root, block.slot);
        let at = |r: Request| {
            let mut r = r.at(slot);
            r.block_root = Some(root.clone());
            r.state_root = Some(block.state_root.clone());
            r
        };
        candidates.push(candidate(
            "header",
            at(Request::get(
                "root",
                format!("/eth/v1/beacon/headers/{root}"),
                Expect::json(Shape::Object),
            )),
        ));
        // The set of known blocks at a slot can differ between nodes and over time, so
        // this one is shape-checked only.
        let mut by_slot = at(Request::get(
            "default",
            format!("/eth/v1/beacon/headers?slot={slot}"),
            Expect::json(Shape::NonEmptyArray),
        ));
        by_slot.live = true;
        candidates.push(candidate("headers_by_slot", by_slot));
        candidates.push(candidate(
            "block_root",
            at(Request::get(
                "root",
                format!("/eth/v1/beacon/blocks/{root}/root"),
                Expect::json(Shape::Root),
            )),
        ));
        candidates.push(candidate(
            "block_root",
            at(Request::get(
                "slot",
                format!("/eth/v1/beacon/blocks/{slot}/root"),
                Expect::json(Shape::Root),
            )),
        ));
        for encoding in [Encoding::Json, Encoding::Ssz] {
            candidates.push(candidate(
                "block",
                at(Request::get(
                    encoding.as_str(),
                    format!("/eth/v2/beacon/blocks/{root}"),
                    Expect::of(encoding, Shape::Object).versioned(),
                )),
            ));
            candidates.push(candidate(
                "blinded_block",
                at(Request::get(
                    encoding.as_str(),
                    format!("/eth/v1/beacon/blinded_blocks/{root}"),
                    Expect::of(encoding, Shape::Object).versioned(),
                )),
            ));
        }
        candidates.push(candidate(
            "block_attestations",
            at(Request::get(
                "default",
                format!("/eth/v2/beacon/blocks/{root}/attestations"),
                Expect::json(Shape::Array).versioned(),
            )),
        ));
    }
    candidates.push(candidate(
        "header",
        Request::get(
            "head",
            "/eth/v1/beacon/headers/head",
            Expect::json(Shape::Object),
        )
        .live(),
    ));
    candidates.push(candidate(
        "block_root",
        Request::get(
            "head",
            "/eth/v1/beacon/blocks/head/root",
            Expect::json(Shape::Root),
        )
        .live(),
    ));

    // States: which are retained, and the one state-level requests read.
    let justified = match client
        .get_json(&format!("/eth/v1/beacon/headers/{justified_root}"))
        .await
    {
        Ok(value) => Some(header_info(&value)?),
        Err(_) => None,
    };
    let mut states = Vec::new();
    let mut probes = vec![("finalized", finalized.clone())];
    if let Some(justified) = &justified {
        probes.push(("justified", justified.clone()));
    }
    probes.push(("head", head.clone()));
    for (label, block) in &probes {
        let path = format!("/eth/v1/beacon/states/{}/root", block.state_root);
        let available = client
            .get(&path, Encoding::Json)
            .await
            .map(|r| r.is_success())
            .unwrap_or(false);
        states.push(StateAvailability {
            label: label.to_string(),
            state_root: block.state_root.clone(),
            slot: block.slot,
            available,
        });
    }
    // `s` is the state id every state-level path carries; `state_root` is the state it
    // named at harvest.
    let mode = args.state_id;
    let symbolic = mode.symbolic_id().is_some();
    let (s, state_label, state_slot, state_root) = match mode.symbolic_id() {
        None => {
            let Some(anchor_state) = states.iter().find(|s| s.available).cloned() else {
                bail!("the node serves none of the finalized, justified or head states by root");
            };
            if anchor_state.label != "finalized" {
                notes.push(format!(
                    "the finalized state is not retained; state-level requests read the {} \
                     state",
                    anchor_state.label
                ));
            }
            (
                anchor_state.state_root.clone(),
                anchor_state.label,
                anchor_state.slot,
                anchor_state.state_root,
            )
        }
        Some(id) => {
            let named = client
                .get_json(&format!("/eth/v1/beacon/states/{id}/root"))
                .await
                .with_context(|| format!("the node does not serve the {id} state"))?;
            let root = named["data"]["root"]
                .as_str()
                .with_context(|| format!("the {id} state has no root"))?
                .to_string();
            let slot = if mode == StateIdMode::Head {
                head.slot
            } else {
                finalized.slot
            };
            if mode == StateIdMode::Head {
                notes.push(
                    "state-level requests read the head state: no target has a `finalized` \
                     variant, so a mix naming one (indexer) is not eligible"
                        .to_string(),
                );
            }
            (id.to_string(), id.to_string(), slot, root)
        }
    };
    let state_epoch = clock.epoch_of(state_slot);
    // Pinned to the state's root, or, under a symbolic id, live: the state it names moves
    // with the chain, so its answers are never fingerprinted.
    let pinned = |r: Request| {
        if symbolic {
            return r.live();
        }
        let mut r = r.at(state_slot);
        r.state_root = Some(s.clone());
        r
    };
    for (target, suffix, shape) in [
        ("state_root", "root", Shape::Root),
        ("state_fork", "fork", Shape::Object),
        (
            "finality_checkpoints",
            "finality_checkpoints",
            Shape::Object,
        ),
        ("randao", "randao", Shape::Object),
    ] {
        // Under `--state-id head` this would repeat the head variant below.
        if mode != StateIdMode::Head {
            candidates.push(candidate(
                target,
                pinned(Request::get(
                    state_label.as_str(),
                    format!("/eth/v1/beacon/states/{s}/{suffix}"),
                    Expect::json(shape),
                )),
            ));
        }
        candidates.push(candidate(
            target,
            Request::get(
                "head",
                format!("/eth/v1/beacon/states/head/{suffix}"),
                Expect::json(shape),
            )
            .live(),
        ));
    }
    for encoding in [Encoding::Json, Encoding::Ssz] {
        candidates.push(candidate(
            "debug_state",
            pinned(Request::get(
                encoding.as_str(),
                format!("/eth/v2/debug/beacon/states/{s}"),
                Expect::of(encoding, Shape::Object).versioned(),
            )),
        ));
    }

    // Validators: stream the registry through the reservoirs.
    eprintln!("sampling {} validators", args.validators);
    let registry = client
        .get(
            &format!("/eth/v1/beacon/states/{s}/validators?status=active,pending,exited"),
            Encoding::Json,
        )
        .await?;
    ensure!(
        registry.is_success(),
        "the validator registry was not served: HTTP {}: {}",
        registry.status,
        beacon::error_summary(&registry.body)
    );
    let mut sample = RegistrySample::new(args.seed, args.validators);
    sample.read(&registry.body)?;
    drop(registry);
    let reward_pool = sample.take_reward_pool();
    let (sampled, active_pool, split) = sample.finish(args.validators, args.seed);
    eprintln!(
        "sampled {} active, {} pending, {} exited (of {} / {} / {}; {} compounding)",
        split.sampled_active,
        split.sampled_pending,
        split.sampled_exited,
        split.seen_active,
        split.seen_pending,
        split.seen_exited,
        split.seen_compounding
    );
    let mut id_rng = Prng::derive(args.seed, "id-lists");
    for v in sampled.iter().take(args.requests) {
        candidates.push(candidate(
            "validator",
            pinned(Request::get(
                "index",
                format!("/eth/v1/beacon/states/{s}/validators/{}", v.index),
                Expect::json(Shape::Object),
            )),
        ));
        candidates.push(candidate(
            "validator",
            pinned(Request::get(
                "pubkey",
                format!("/eth/v1/beacon/states/{s}/validators/{}", v.pubkey),
                Expect::json(Shape::Object),
            )),
        ));
    }
    for size in [1usize, 16, 64] {
        for _ in 0..args.requests {
            let Some(ids) = draw(&sampled, size, &mut id_rng) else {
                notes.push(format!(
                    "only {} validators sampled; no ids{size} lists",
                    sampled.len()
                ));
                break;
            };
            let list = id_list(&ids).join(",");
            candidates.push(candidate(
                "validators_get",
                pinned(Request::get(
                    &format!("ids{size}"),
                    format!("/eth/v1/beacon/states/{s}/validators?id={list}"),
                    Expect::json(Shape::NonEmptyArray).count(size),
                )),
            ));
            candidates.push(candidate(
                "balances_get",
                pinned(Request::get(
                    &format!("ids{size}"),
                    format!("/eth/v1/beacon/states/{s}/validator_balances?id={list}"),
                    Expect::json(Shape::NonEmptyArray).count(size),
                )),
            ));
        }
    }
    let large_lists = args.requests.min(16);
    for size in [512usize, 2000] {
        for _ in 0..large_lists {
            let Some(ids) = draw(&active_pool, size, &mut id_rng) else {
                notes.push(format!(
                    "only {} active validators sampled; no ids{size} lists",
                    active_pool.len()
                ));
                break;
            };
            let ids = id_list(&ids);
            candidates.push(candidate(
                "validators_post",
                pinned(Request::post(
                    &format!("ids{size}"),
                    format!("/eth/v1/beacon/states/{s}/validators"),
                    json!({ "ids": ids }),
                    Expect::json(Shape::NonEmptyArray).count(size),
                )),
            ));
            candidates.push(candidate(
                "balances_post",
                pinned(Request::post(
                    &format!("ids{size}"),
                    format!("/eth/v1/beacon/states/{s}/validator_balances"),
                    json!(ids),
                    Expect::json(Shape::NonEmptyArray).count(size),
                )),
            ));
            candidates.push(candidate(
                "balances_post",
                pinned(
                    Request::post(
                        &format!("ids{size}_ssz"),
                        format!("/eth/v1/beacon/states/{s}/validator_balances"),
                        json!(ids),
                        Expect::ssz(),
                    )
                    .extension(),
                ),
            ));
        }
    }
    candidates.push(candidate(
        "validators_all",
        pinned(Request::get(
            "all",
            format!("/eth/v1/beacon/states/{s}/validators"),
            Expect::json(Shape::NonEmptyArray),
        )),
    ));
    // The active set changes every epoch: only a pinned state has a fixed count.
    let active = Expect::json(Shape::NonEmptyArray);
    let active = if symbolic {
        active
    } else {
        active.count(split.seen_active as usize)
    };
    candidates.push(candidate(
        "validators_all",
        pinned(Request::get(
            "active",
            format!("/eth/v1/beacon/states/{s}/validators?status=active"),
            active,
        )),
    ));
    candidates.push(candidate(
        "balances_all",
        pinned(Request::get(
            "json",
            format!("/eth/v1/beacon/states/{s}/validator_balances"),
            Expect::json(Shape::NonEmptyArray),
        )),
    ));
    candidates.push(candidate(
        "balances_all",
        pinned(
            Request::get(
                "ssz",
                format!("/eth/v1/beacon/states/{s}/validator_balances"),
                Expect::ssz(),
            )
            .extension(),
        ),
    ));

    // Committees: the whole epoch once, to learn which (slot, index) pairs exist. Under a
    // symbolic id the request names no epoch (the state's own, whichever it is when
    // sent), and the single-committee requests are rebuilt before each bench step.
    let committees_path = if symbolic {
        format!("/eth/v1/beacon/states/{s}/committees")
    } else {
        format!("/eth/v1/beacon/states/{s}/committees?epoch={state_epoch}")
    };
    let mut committees_per_slot = 0;
    candidates.push(candidate(
        "committees",
        pinned(Request::get(
            "epoch",
            committees_path.clone(),
            Expect::json(Shape::NonEmptyArray),
        )),
    ));
    match client.get(&committees_path, Encoding::Json).await {
        Ok(response) if response.is_success() => {
            #[derive(Deserialize)]
            struct Committees {
                data: Vec<Committee>,
            }
            let committees: Committees =
                serde_json::from_slice(&response.body).context("parsing the epoch's committees")?;
            let (mut pairs, out_of_bounds) = committee_pairs(&committees.data);
            if out_of_bounds > 0 {
                notes.push(format!(
                    "{out_of_bounds} of the epoch's committees named an index past \
                     MAX_COMMITTEES_PER_SLOT ({MAX_COMMITTEES_PER_SLOT}) or no number; they \
                     were left out"
                ));
            }
            committees_per_slot = committees_per_slot_of(&pairs);
            if symbolic {
                pairs.clear();
            }
            Prng::derive(args.seed, "committees").shuffle(&mut pairs);
            for (slot, index) in pairs.into_iter().take(args.requests) {
                candidates.push(candidate(
                    "committees",
                    pinned(Request::get(
                        "slot_index",
                        format!(
                            "/eth/v1/beacon/states/{s}/committees?epoch={state_epoch}&slot={slot}&index={index}"
                        ),
                        Expect::json(Shape::NonEmptyArray).count(1),
                    )),
                ));
            }
        }
        _ => notes.push("the epoch's committees were not served".to_string()),
    }
    let sync_path = if symbolic {
        format!("/eth/v1/beacon/states/{s}/sync_committees")
    } else {
        format!("/eth/v1/beacon/states/{s}/sync_committees?epoch={state_epoch}")
    };
    candidates.push(candidate(
        "sync_committees",
        pinned(Request::get(
            "default",
            sync_path.clone(),
            Expect::json(Shape::Object),
        )),
    ));
    let sync_members: Vec<ValidatorRef> = match client.get_json(&sync_path).await {
        Ok(value) => {
            let mut members: Vec<u64> = value["data"]["validators"]
                .as_array()
                .map(|items| items.iter().filter_map(parse_u64).collect())
                .unwrap_or_default();
            members.sort_unstable();
            members.dedup();
            members
                .into_iter()
                .map(|index| ValidatorRef {
                    index,
                    pubkey: String::new(),
                })
                .collect()
        }
        Err(_) => Vec::new(),
    };

    // Duties: head-relative, the epoch filled in at send time.
    candidates.push(candidate(
        "proposer_duties",
        Request::get(
            "default",
            "/eth/v1/validator/duties/proposer/{epoch}",
            Expect::json(Shape::NonEmptyArray).count(clock.slots_per_epoch as usize),
        )
        .live(),
    ));
    for size in [64usize, 512, 2000] {
        for _ in 0..large_lists {
            if let Some(ids) = draw(&active_pool, size, &mut id_rng) {
                candidates.push(candidate(
                    "attester_duties",
                    Request::post(
                        &format!("ids{size}"),
                        "/eth/v1/validator/duties/attester/{epoch}",
                        json!(id_list(&ids)),
                        Expect::json(Shape::NonEmptyArray),
                    )
                    .live(),
                ));
            }
            // Sync committee members first, so the duties are not all empty.
            let mut ids: Vec<ValidatorRef> = sync_members.iter().take(size).cloned().collect();
            if ids.len() < size {
                let known: BTreeSet<u64> = ids.iter().map(|v| v.index).collect();
                let mut rest: Vec<ValidatorRef> = active_pool
                    .iter()
                    .filter(|v| !known.contains(&v.index))
                    .cloned()
                    .collect();
                id_rng.shuffle(&mut rest);
                ids.extend(rest.into_iter().take(size - ids.len()));
            }
            if ids.len() == size {
                id_rng.shuffle(&mut ids);
                candidates.push(candidate(
                    "sync_duties",
                    Request::post(
                        &format!("ids{size}"),
                        "/eth/v1/validator/duties/sync/{epoch}",
                        json!(id_list(&ids)),
                        Expect::json(Shape::Array),
                    )
                    .live(),
                ));
            }
        }
    }

    // Live validator, pool and fork choice reads.
    candidates.push(candidate(
        "attestation_data",
        Request::get(
            "default",
            "/eth/v1/validator/attestation_data?slot={slot}&committee_index=0",
            Expect::json(Shape::Object),
        )
        .live(),
    ));
    candidates.push(candidate(
        "pool_attestations",
        Request::get(
            "default",
            "/eth/v2/beacon/pool/attestations?slot={prev_slot}",
            Expect::json(Shape::Array).versioned(),
        )
        .live(),
    ));
    candidates.push(candidate(
        "fork_choice",
        Request::get(
            "default",
            "/eth/v1/debug/fork_choice",
            Expect::json(Shape::Bare),
        )
        .live(),
    ));
    candidates.push(candidate(
        "debug_heads",
        Request::get(
            "default",
            "/eth/v2/debug/beacon/heads",
            Expect::json(Shape::NonEmptyArray),
        )
        .live(),
    ));

    // Data availability: blob-bearing blocks, columns both nodes hold.
    let reference = match &args.reference_url {
        Some(url) => Some(BeaconClient::new(url, args.timeout)?.retrying_when_busy()),
        None => None,
    };
    let mut da = DataAvailability::default();
    let mut common_all: Option<BTreeSet<u64>> = None;
    let mut blob_blocks: Vec<(&BlockInfo, Vec<String>)> = block_bodies
        .iter()
        .filter_map(|(block, body)| {
            let mut commitments = Vec::new();
            find_commitments(&body["data"]["message"]["body"], &mut commitments);
            (!commitments.is_empty()).then_some((block, commitments))
        })
        .collect();
    Prng::derive(args.seed, "da").shuffle(&mut blob_blocks);
    blob_blocks.truncate(args.da_blocks);
    blob_blocks.sort_by_key(|(b, _)| b.slot);
    for (block, commitments) in &blob_blocks {
        let path = format!("/eth/v1/debug/beacon/data_column_sidecars/{}", block.root);
        let mut held = match client.get_json(&path).await {
            Ok(value) => column_indices(&value),
            Err(e) => {
                notes.push(format!("columns of {} not served: {e:#}", block.root));
                continue;
            }
        };
        if let Some(reference) = &reference {
            let theirs = reference
                .get_json(&path)
                .await
                .map(|v| column_indices(&v))
                .unwrap_or_default();
            held = held.intersection(&theirs).copied().collect();
        }
        common_all = Some(match common_all {
            None => held.clone(),
            Some(all) => all.intersection(&held).copied().collect(),
        });
        let held: Vec<u64> = held.into_iter().collect();
        let at = |r: Request| {
            let mut r = r.at(block.slot);
            r.block_root = Some(block.root.clone());
            r
        };
        for encoding in [Encoding::Json, Encoding::Ssz] {
            for (label, take) in [("n1", 1usize), ("n8", 8), ("all", held.len())] {
                if held.len() < take || take == 0 {
                    continue;
                }
                let list: Vec<String> = held[..take].iter().map(u64::to_string).collect();
                candidates.push(candidate(
                    "data_columns",
                    at(Request::get(
                        &format!("{label}_{encoding}"),
                        format!("{path}?indices={}", list.join(",")),
                        Expect::of(encoding, Shape::NonEmptyArray)
                            .versioned()
                            .count(take),
                    )),
                ));
            }
            let blobs = format!("/eth/v1/beacon/blobs/{}", block.root);
            if let Some(hash) = commitments.first().and_then(|c| versioned_hash(c)) {
                candidates.push(candidate(
                    "blobs",
                    at(Request::get(
                        &format!("one_{encoding}"),
                        format!("{blobs}?versioned_hashes={hash}"),
                        Expect::of(encoding, Shape::NonEmptyArray).count(1),
                    )),
                ));
            }
            candidates.push(candidate(
                "blobs",
                at(Request::get(
                    &format!("all_{encoding}"),
                    blobs,
                    Expect::of(encoding, Shape::NonEmptyArray).count(commitments.len()),
                )),
            ));
        }
    }
    da.blob_blocks = blob_blocks.len();
    da.common_columns = common_all.unwrap_or_default().into_iter().collect();
    if blob_blocks.is_empty() {
        notes.push("no sampled block carries blobs: no column or blob requests".to_string());
    }

    let probe = Probe {
        validator: &validator,
        spec: &spec["data"],
        genesis_validators_root: &genesis_validators_root,
        head: &head,
        finalized: &finalized,
        finalized_epoch,
        window: &window,
        args: &args,
    };
    eprintln!("probing rewards and light client data");
    candidates.extend(probe.block_rewards(&mut notes).await);
    candidates.extend(probe.attestation_rewards(&reward_pool, &mut notes).await);
    candidates.extend(probe.light_client(&mut notes).await);

    eprintln!("validating {} candidate requests", candidates.len());
    let targets = into_targets(validator.check_all(candidates).await);
    let meta = WorkloadMeta {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        url: args.url.clone(),
        created_at_unix: unix_now(),
        seed: args.seed,
        corpus_hash: String::new(),
        clock,
        genesis_validators_root,
        node_version,
        state_id_mode: mode,
        anchor: Anchor {
            head_slot: head.slot,
            head_root: head.root.clone(),
            justified_root,
            justified_epoch,
            finalized_root,
            finalized_epoch,
            finalized_slot: finalized.slot,
            state_root,
            state_slot,
            window_slots,
            window_blocks: anchor_window_blocks,
            window_skipped: (window_slots as usize).saturating_sub(anchor_window_blocks),
            window_truncated: truncated,
        },
        states,
        validators: split,
        da,
        refresh: RefreshParams {
            requests: args.requests.min(16),
            committees_per_slot,
        },
        notes,
        targets: Vec::new(),
    };
    // The refreshed targets are rebuilt before each step and never stored: their
    // requests depend on the moment of harvest, which would leak into the corpus hash.
    // Building them once here only tells the operator whether the node serves them.
    let mut meta = meta;
    for name in [
        "aggregate_attestation",
        "committees",
        "sync_committee_rewards",
    ] {
        if !meta.refreshes(name, None) {
            continue;
        }
        match refresh_target(&client, &meta, name).await {
            Ok(target) if !target.requests.is_empty() => {}
            Ok(target) => meta.notes.push(format!(
                "{name}: no usable request at harvest ({})",
                target.rejection_samples.join("; ")
            )),
            Err(e) => meta
                .notes
                .push(format!("{name}: cannot be refreshed ({e:#})")),
        }
    }
    let mut workload = Workload { meta, targets };
    workload.save(&args.out)?;
    for info in &workload.meta.targets {
        eprintln!(
            "{:<22} {:>5} requests {:>4} rejected  {:?}",
            info.name, info.requests, info.rejected, info.variants
        );
    }
    eprintln!(
        "workload written to {} (corpus {})",
        args.out.display(),
        workload.meta.corpus_hash
    );

    if args.cold_blocks > 0 || args.cold_states > 0 {
        let oldest = window.last().map_or(head.slot, |b| b.slot);
        let cold = harvest_cold(&client, &args, &workload.meta, oldest).await?;
        let dir = args.out.join(COLD_DIR);
        let mut cold = cold;
        cold.save(&dir)?;
        eprintln!(
            "cold pool written to {} (corpus {})",
            dir.display(),
            cold.meta.corpus_hash
        );
    }
    Ok(workload)
}

/// Distinct roots older than `below_slot`, looked up by slot only.
async fn harvest_cold(
    client: &BeaconClient,
    args: &HarvestArgs,
    meta: &WorkloadMeta,
    below_slot: u64,
) -> Result<Workload> {
    let mut targets: Vec<Target> = [
        "header",
        "block",
        "data_columns",
        "state_fork",
        "finality_checkpoints",
        "block_rewards",
    ]
    .iter()
    .map(|name| Target::new(name))
    .collect();
    let mut notes = Vec::new();
    let lookup = |path: String| {
        let client = client.clone();
        async move {
            let response = client.get(&path, Encoding::Json).await?;
            if response.status == 404 {
                return Ok::<_, anyhow::Error>(None);
            }
            let value = response.json(&path)?;
            Ok(value["data"]["root"].as_str().map(str::to_string))
        }
    };

    // Blocks: walk slots down, a batch at a time.
    let mut found = 0usize;
    let mut misses = 0usize;
    // (root, slot) of every cold block, newest first.
    let mut rewarded: Vec<(String, u64)> = Vec::new();
    let mut slot = below_slot;
    let batch = args.concurrency.max(1) as u64;
    'blocks: while found < args.cold_blocks && slot > 0 {
        let slots: Vec<u64> = (1..=batch.min(slot)).map(|i| slot - i).collect();
        slot = slots.last().copied().unwrap_or(0);
        let mut handles = Vec::new();
        for s in &slots {
            handles.push(tokio::spawn(lookup(format!(
                "/eth/v1/beacon/blocks/{s}/root"
            ))));
        }
        for (s, handle) in slots.iter().zip(handles) {
            match handle.await? {
                Ok(Some(root)) => {
                    misses = 0;
                    found += 1;
                    targets[0].requests.push(
                        Request::get(
                            "cold",
                            format!("/eth/v1/beacon/headers/{root}"),
                            Expect::json(Shape::Object),
                        )
                        .at(*s),
                    );
                    targets[1].requests.push(
                        Request::get(
                            "cold",
                            format!("/eth/v2/beacon/blocks/{root}"),
                            Expect::ssz().versioned(),
                        )
                        .at(*s),
                    );
                    targets[2].requests.push(
                        Request::get(
                            "cold",
                            format!("/eth/v1/debug/beacon/data_column_sidecars/{root}"),
                            Expect::json(Shape::Array).versioned(),
                        )
                        .at(*s),
                    );
                    rewarded.push((root, *s));
                    if found >= args.cold_blocks {
                        break 'blocks;
                    }
                }
                Ok(None) => {
                    misses += 1;
                    if misses >= args.cold_max_misses {
                        notes.push(format!(
                            "block history ends near slot {s}: {misses} empty slots in a row"
                        ));
                        break 'blocks;
                    }
                }
                Err(e) => {
                    notes.push(format!("block lookup at slot {s} failed: {e:#}"));
                    break 'blocks;
                }
            }
        }
    }
    if found < args.cold_blocks {
        notes.push(format!(
            "{found} of {} cold blocks found below slot {below_slot}",
            args.cold_blocks
        ));
    }
    // A block's rewards are computed from its parent's state, which a non-archival node
    // pruned long ago. The oldest block is asked for once, which leaves it out of the
    // pool: the node may keep what it computed.
    if let Some((oldest, slot)) = rewarded.pop() {
        let path = format!("/eth/v1/beacon/rewards/blocks/{oldest}");
        let refusal = match client.get(&path, Encoding::Json).await {
            Ok(response) if response.is_success() => None,
            Ok(response) => Some(format!(
                "HTTP {}: {}",
                response.status,
                beacon::error_summary(&response.body)
            )),
            Err(e) => Some(format!("{e:#}")),
        };
        match refusal {
            None => {
                let requests = rewarded.into_iter().map(|(root, slot)| {
                    Request::get(
                        "cold",
                        format!("/eth/v1/beacon/rewards/blocks/{root}"),
                        Expect::json(Shape::BlockRewards),
                    )
                    .at(slot)
                });
                targets[5].requests.extend(requests);
            }
            Some(reason) => notes.push(format!(
                "block_rewards: no cold requests, the node does not answer for the block at \
                 slot {slot} ({reason})"
            )),
        }
    }

    // States: one per epoch boundary, walking down.
    let spe = meta.clock.slots_per_epoch;
    let mut found = 0usize;
    let mut misses = 0usize;
    let mut epoch = meta.clock.epoch_of(below_slot);
    while found < args.cold_states && epoch > 0 {
        epoch -= 1;
        let slot = epoch * spe;
        match lookup(format!("/eth/v1/beacon/states/{slot}/root")).await {
            Ok(Some(root)) => {
                misses = 0;
                found += 1;
                targets[3].requests.push(
                    Request::get(
                        "cold",
                        format!("/eth/v1/beacon/states/{root}/fork"),
                        Expect::json(Shape::Object),
                    )
                    .at(slot),
                );
                targets[4].requests.push(
                    Request::get(
                        "cold",
                        format!("/eth/v1/beacon/states/{root}/finality_checkpoints"),
                        Expect::json(Shape::Object),
                    )
                    .at(slot),
                );
            }
            Ok(None) => {
                misses += 1;
                if misses >= args.cold_max_misses.min(8) {
                    notes.push(format!("state history ends near epoch {epoch}"));
                    break;
                }
            }
            Err(e) => {
                notes.push(format!("state lookup at slot {slot} failed: {e:#}"));
                break;
            }
        }
    }
    if found < args.cold_states {
        notes.push(format!(
            "{found} of {} cold states are retained below slot {below_slot}",
            args.cold_states
        ));
    }
    targets.retain(|t| !t.requests.is_empty());
    let mut cold_meta = meta.clone();
    // Every cold state request names its state by root, whatever the warm bundle does.
    cold_meta.state_id_mode = StateIdMode::Root;
    cold_meta.notes = notes;
    cold_meta.targets = Vec::new();
    Ok(Workload {
        meta: cold_meta,
        targets,
    })
}

/// Rebuilds a target whose requests name short-lived objects, near the current head.
pub async fn refresh_target(
    client: &BeaconClient,
    meta: &WorkloadMeta,
    name: &str,
) -> Result<Target> {
    match name {
        "aggregate_attestation" => refresh_aggregates(client, meta).await,
        "sync_committee_rewards" => refresh_sync_committee_rewards(client, meta).await,
        "committees" if meta.refreshes(name, None) => refresh_committees(client, meta).await,
        other => bail!("{other} is not a refreshed target"),
    }
}

/// Single-committee requests for the epoch the symbolically named state is in now. The
/// epoch of the harvest falls out of that state's reach (its previous, current or next
/// epoch) within two finalizations.
///
/// The epoch is read from the state itself, the slot of its first committee, not from
/// the header of the same id: the finalized state sits at its checkpoint's epoch
/// boundary, an epoch after the checkpoint block whenever that boundary slot was empty,
/// and an epoch already behind the state at refresh falls out of reach at the next
/// finalization, mid-step.
async fn refresh_committees(client: &BeaconClient, meta: &WorkloadMeta) -> Result<Target> {
    let Some(id) = meta.state_id_mode.symbolic_id() else {
        bail!("committees are refreshed only when states are read by a symbolic id");
    };
    let first = client
        .get_json(&format!("/eth/v1/beacon/states/{id}/committees?index=0"))
        .await?;
    let state_slot = first["data"]
        .as_array()
        .and_then(|committees| committees.first())
        .and_then(|committee| parse_u64(&committee["slot"]))
        .with_context(|| format!("the {id} state named no committee"))?;
    let clock = meta.clock;
    let epoch = clock.epoch_of(state_slot);
    let first_slot = epoch
        .checked_mul(clock.slots_per_epoch)
        .with_context(|| format!("epoch {epoch} has no representable first slot"))?;
    let per_slot = meta
        .refresh
        .committees_per_slot
        .clamp(1, MAX_COMMITTEES_PER_SLOT);
    let mut pairs: Vec<(u64, u64)> = (first_slot..first_slot.saturating_add(clock.slots_per_epoch))
        .flat_map(|slot| (0..per_slot).map(move |index| (slot, index)))
        .collect();
    Prng::derive(meta.seed, &format!("committees-{epoch}")).shuffle(&mut pairs);
    pairs.truncate(meta.refresh.requests.max(1));
    pairs.sort_unstable();
    let candidates = pairs
        .into_iter()
        .map(|(slot, index)| {
            candidate(
                "committees",
                Request::get(
                    REFRESHED_COMMITTEE_VARIANT,
                    format!(
                        "/eth/v1/beacon/states/{id}/committees?epoch={epoch}&slot={slot}&index={index}"
                    ),
                    Expect::json(Shape::NonEmptyArray).count(1),
                )
                .live()
                .at(slot),
            )
        })
        .collect();
    let validator = Validator {
        client: client.clone(),
        clock,
        max_fingerprint_bytes: 0,
        concurrency: 4,
    };
    let mut targets = into_targets(validator.check_all(candidates).await);
    Ok(targets.pop().unwrap_or_else(|| Target::new("committees")))
}

/// Sync committee rewards of the head block, whose parent state every node holds: for
/// every member of its committee, for one by index, for lists of members by each id
/// spelling, for one holding two seats (if any does), and for a validator that is no
/// member. Built from the committee the node has now: it changes with every sync
/// committee period, and each request expects its exact members.
async fn refresh_sync_committee_rewards(
    client: &BeaconClient,
    meta: &WorkloadMeta,
) -> Result<Target> {
    const PATH: &str = "/eth/v1/beacon/rewards/sync_committee/head";
    let answer = client
        .get_json("/eth/v1/beacon/states/head/sync_committees")
        .await
        .context("reading the head's sync committee")?;
    let mut seats: Vec<u64> = answer["data"]["validators"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(parse_u64)
        .collect();
    ensure!(!seats.is_empty(), "the head has no sync committee");
    seats.sort_unstable();
    let repeated: BTreeSet<u64> = seats
        .windows(2)
        .filter(|pair| pair[0] == pair[1])
        .map(|pair| pair[0])
        .collect();
    seats.dedup();
    let members = pubkeys(client, &seats)
        .await
        .context("reading the members' public keys")?;
    let post = |variant: &str, ids: Vec<String>, rows: usize| {
        Request::post(
            variant,
            PATH,
            json!(ids),
            Expect::json(Shape::SyncCommitteeRewards).count(rows),
        )
        .live()
    };
    let everyone = Expect::json(Shape::SyncCommitteeRewards).count(members.len());
    let mut requests = vec![Request::post_without_body("all", PATH, everyone).live()];
    let mut rng = Prng::derive(meta.seed, "sync-committee-rewards");
    let wanted = meta.refresh.requests.max(1);
    for _ in 0..wanted {
        if let Some(member) = rng.pick(&members) {
            requests.push(post("index", vec![member.index.to_string()], 1));
        }
    }
    let size = members.len().min(16);
    for _ in 0..wanted {
        for (variant, kind) in [("pubkeys", IdKind::Pubkey), ("mixed", IdKind::Mixed)] {
            if let Some(picked) = draw(&members, size, &mut rng) {
                requests.push(post(variant, kind.spell(&picked), size));
            }
        }
    }
    let repeated: Vec<u64> = repeated.into_iter().collect();
    if let Some(index) = rng.pick(&repeated) {
        requests.push(post("repeated", vec![index.to_string()], 1));
    }
    // One of the first `members.len() + 1` indices is no member; it is a validator as
    // long as the registry is longer than the committee.
    if let Some(outsider) = (0..).find(|index| seats.binary_search(index).is_err()) {
        let path = format!("/eth/v1/beacon/states/head/validators/{outsider}");
        if client.get(&path, Encoding::Json).await?.is_success() {
            requests.push(post("nonmember", vec![outsider.to_string()], 0));
        }
    }
    let candidates = requests
        .into_iter()
        .map(|request| candidate("sync_committee_rewards", request))
        .collect();
    let validator = Validator {
        client: client.clone(),
        clock: meta.clock,
        max_fingerprint_bytes: 0,
        concurrency: 4,
    };
    let mut targets = into_targets(validator.check_all(candidates).await);
    Ok(targets
        .pop()
        .unwrap_or_else(|| Target::new("sync_committee_rewards")))
}

/// The public key of each of these validators of the head state, in their order.
async fn pubkeys(client: &BeaconClient, indices: &[u64]) -> Result<Vec<ValidatorRef>> {
    let ids: Vec<String> = indices.iter().map(u64::to_string).collect();
    let path = "/eth/v1/beacon/states/head/validators";
    let response = client.post_json(path, &json!({ "ids": ids })).await?;
    let answer = response.json(path)?;
    let mut pubkeys: std::collections::BTreeMap<u64, String> = answer["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            Some((
                parse_u64(&entry["index"])?,
                entry["validator"]["pubkey"].as_str()?.to_string(),
            ))
        })
        .collect();
    indices
        .iter()
        .map(|index| {
            let pubkey = pubkeys
                .remove(index)
                .with_context(|| format!("validator {index} is not in the answer"))?;
            Ok(ValidatorRef {
                index: *index,
                pubkey,
            })
        })
        .collect()
}

/// Aggregate requests for attestations in the node's pool over the last few slots.
async fn refresh_aggregates(client: &BeaconClient, meta: &WorkloadMeta) -> Result<Target> {
    let clock = meta.clock;
    let wanted = meta.refresh.requests.max(1);
    let now = clock.current_slot();
    let mut seen = BTreeSet::new();
    let mut candidates = Vec::new();
    for back in 1..=4u64 {
        let slot = now.saturating_sub(back);
        let pool = client
            .get_json(&format!("/eth/v2/beacon/pool/attestations?slot={slot}"))
            .await?;
        for attestation in pool["data"].as_array().into_iter().flatten() {
            let Some(root) = attestation_data_root(&attestation["data"]) else {
                continue;
            };
            let Some(index) = committee_index(attestation) else {
                continue;
            };
            let data_slot = parse_u64(&attestation["data"]["slot"]).unwrap_or(slot);
            if !seen.insert((root, index)) {
                continue;
            }
            let root = encode_hex(&root);
            for encoding in [Encoding::Json, Encoding::Ssz] {
                candidates.push(candidate(
                    "aggregate_attestation",
                    Request::get(
                        encoding.as_str(),
                        format!(
                            "/eth/v2/validator/aggregate_attestation?attestation_data_root={root}&slot={data_slot}&committee_index={index}"
                        ),
                        Expect::of(encoding, Shape::Object).versioned(),
                    )
                    .live()
                    .at(data_slot),
                ));
            }
            if candidates.len() >= wanted * 2 {
                break;
            }
        }
        if candidates.len() >= wanted * 2 {
            break;
        }
    }
    ensure!(
        !candidates.is_empty(),
        "the attestation pool holds nothing for the last four slots"
    );
    let validator = Validator {
        client: client.clone(),
        clock,
        max_fingerprint_bytes: 0,
        concurrency: 4,
    };
    let mut targets = into_targets(validator.check_all(candidates).await);
    Ok(targets
        .pop()
        .unwrap_or_else(|| Target::new("aggregate_attestation")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservoirs_are_uniform_and_replay_by_seed() {
        let run = |seed| {
            let mut r = Reservoir::new(10, Prng::new(seed));
            for i in 0..1000u32 {
                r.offer(i);
            }
            r.into_items()
        };
        assert_eq!(run(1), run(1));
        assert_ne!(run(1), run(2));
        // Over many seeds, every item is kept about as often.
        let mut hits = vec![0u32; 100];
        for seed in 0..2000 {
            let mut r = Reservoir::new(10, Prng::new(seed));
            for i in 0..100usize {
                r.offer(i);
            }
            for i in r.into_items() {
                hits[i] += 1;
            }
        }
        // Expected 200 hits each.
        assert!(hits.iter().all(|h| (120..=280).contains(h)), "{hits:?}");
        let mut short = Reservoir::new(10, Prng::new(3));
        short.offer(1);
        assert_eq!(short.into_items(), vec![1]);
    }

    fn registry(active: usize, pending: usize, exited: usize) -> Vec<u8> {
        let mut data = Vec::new();
        let mut index = 0;
        for (count, status) in [
            (active, "active_ongoing"),
            (pending, "pending_queued"),
            (exited, "exited_unslashed"),
        ] {
            for _ in 0..count {
                data.push(json!({
                    "index": index.to_string(),
                    "balance": "32000000000",
                    "status": status,
                    "validator": {"pubkey": format!("0x{index:096x}"), "effective_balance": "1"}
                }));
                index += 1;
            }
        }
        serde_json::to_vec(&json!({"execution_optimistic": false, "data": data})).unwrap()
    }

    #[test]
    fn the_registry_sample_hits_its_split_and_backfills_short_classes() {
        let mut sample = RegistrySample::new(42, 100);
        sample.read(&registry(5000, 300, 200)).unwrap();
        let (picked, pool, split) = sample.finish(100, 42);
        assert_eq!(picked.len(), 100);
        assert_eq!(
            (
                split.sampled_active,
                split.sampled_pending,
                split.sampled_exited
            ),
            (80, 10, 10)
        );
        assert_eq!(
            (split.seen_active, split.seen_pending, split.seen_exited),
            (5000, 300, 200)
        );
        assert_eq!(pool.len(), 2000);
        let distinct: BTreeSet<u64> = picked.iter().map(|v| v.index).collect();
        assert_eq!(distinct.len(), 100);

        // Only 3 pending and no exited validators: active ones fill the gap.
        let mut sample = RegistrySample::new(42, 100);
        sample.read(&registry(500, 3, 0)).unwrap();
        let (picked, _, split) = sample.finish(100, 42);
        assert_eq!(picked.len(), 100);
        assert_eq!(
            (
                split.sampled_active,
                split.sampled_pending,
                split.sampled_exited
            ),
            (97, 3, 0)
        );

        // The same seed draws the same sample.
        let draw = |seed| {
            let mut sample = RegistrySample::new(seed, 50);
            sample.read(&registry(3000, 100, 100)).unwrap();
            sample.finish(50, seed).0
        };
        assert_eq!(draw(7), draw(7));
        assert_ne!(draw(7), draw(8));
        assert_eq!(quotas(1000), (800, 100, 100));
        assert!(RegistrySample::new(1, 10).read(b"[1,2]").is_err());
    }

    /// On a registry smaller than the active reservoir, which therefore keeps
    /// every active validator in index order, the active part of the sample
    /// is still a uniform draw: it changes with the seed as a set, reaching
    /// indices past the number taken, rather than being the lowest indices
    /// reordered.
    #[test]
    fn a_small_registry_samples_active_validators_from_the_whole_pool() {
        const ACTIVE: usize = 1500;
        const WANTED: usize = 100;
        let members = |seed| {
            let mut sample = RegistrySample::new(seed, WANTED);
            sample.read(&registry(ACTIVE, 0, 0)).unwrap();
            let (picked, pool, split) = sample.finish(WANTED, seed);
            assert_eq!(pool.len(), ACTIVE, "the reservoir keeps them all");
            assert_eq!(split.sampled_active, WANTED);
            picked.iter().map(|v| v.index).collect::<BTreeSet<u64>>()
        };
        let lowest: BTreeSet<u64> = (0..WANTED as u64).collect();
        let mut reached = BTreeSet::new();
        for seed in 0..20 {
            let set = members(seed);
            assert_eq!(set.len(), WANTED, "seed {seed}");
            assert_eq!(set, members(seed), "seed {seed} replays");
            assert_ne!(set, lowest, "seed {seed} took the lowest indices");
            assert_ne!(set, members(seed + 1), "seeds {seed} and {}", seed + 1);
            // About 1 in 15 indices is taken, so a sample keeps about 7 of the
            // lowest 100, not all of them.
            assert!(
                set.intersection(&lowest).count() < WANTED / 2,
                "seed {seed}"
            );
            reached.extend(set);
        }
        assert!(
            reached
                .iter()
                .any(|&index| index >= (ACTIVE - WANTED) as u64),
            "no seed reached the highest indices"
        );
        assert!(
            reached.len() > ACTIVE / 2,
            "{} indices reached",
            reached.len()
        );
    }

    /// A registry of `active` validators, every eighth compounding, and five pending ones
    /// that are compounding too.
    fn registry_with_credentials(active: usize) -> Vec<u8> {
        let mut registry: Value = serde_json::from_slice(&registry(active, 5, 0)).unwrap();
        for entry in registry["data"].as_array_mut().unwrap() {
            let index = parse_u64(&entry["index"]).unwrap();
            let pending = entry["status"].as_str().unwrap().starts_with("pending");
            let prefix = if pending || index % 8 == 5 {
                "02"
            } else {
                "01"
            };
            entry["validator"]["withdrawal_credentials"] =
                json!(format!("0x{prefix}{}", "00".repeat(31)));
        }
        serde_json::to_vec(&registry).unwrap()
    }

    #[test]
    fn reward_filters_name_attesting_validators_and_the_compounding_among_them() {
        let mut sample = RegistrySample::new(42, 100);
        sample.read(&registry_with_credentials(6000)).unwrap();
        let pool = sample.take_reward_pool();
        assert_eq!(pool.active.len(), REWARD_SAMPLE);
        assert_eq!(pool.compounding.len(), COMPOUNDING_SAMPLE);
        assert!(pool.compounding.iter().all(|v| v.index % 8 == 5));
        // Pending validators do not attest, compounding or not.
        assert!(pool.active.iter().all(|v| v.index < 6000));
        let (_, _, split) = sample.finish(100, 42);
        assert_eq!(split.seen_compounding, 750);

        let mut rng = Prng::new(7);
        let compounding =
            |picked: &[ValidatorRef]| picked.iter().filter(|v| v.index % 8 == 5).count();
        for size in [16usize, 64, 512, 1024, 4096] {
            let picked = draw_rewarded(&pool, size, 0, &mut rng).unwrap();
            let distinct: BTreeSet<u64> = picked.iter().map(|v| v.index).collect();
            assert_eq!(distinct.len(), size, "{size}");
            assert!(
                compounding(&picked) >= (size / 8).min(COMPOUNDING_SAMPLE),
                "{size}: {}",
                compounding(&picked)
            );
        }
        // One validator at a time: compounding on every other list.
        let single = draw_rewarded(&pool, 1, 1, &mut rng).unwrap();
        assert_eq!(compounding(&single), 1);
        assert!(
            draw_rewarded(&pool, REWARD_SAMPLE + COMPOUNDING_SAMPLE + 1, 0, &mut rng).is_none()
        );

        // A chain without compounding validators still has filters.
        let mut sample = RegistrySample::new(42, 10);
        sample.read(&registry(100, 0, 0)).unwrap();
        let pool = sample.take_reward_pool();
        assert!(pool.compounding.is_empty());
        assert_eq!(draw_rewarded(&pool, 64, 0, &mut rng).unwrap().len(), 64);
    }

    #[test]
    fn filters_spell_each_validator_once() {
        let validators: Vec<ValidatorRef> = (0..5)
            .map(|index| ValidatorRef {
                index,
                pubkey: format!("0xkey{index}"),
            })
            .collect();
        assert_eq!(IdKind::Index.spell(&validators), ["0", "1", "2", "3", "4"]);
        assert_eq!(
            IdKind::Mixed.spell(&validators),
            ["0", "0xkey1", "2", "0xkey3", "4"]
        );
        assert_eq!(IdKind::Pubkey.spell(&validators)[4], "0xkey4");
        // Epoch 18's attestations are settled by the last slot of epoch 19.
        assert_eq!(accounting_slot(18, 8), Some(159));
        assert_eq!(accounting_slot(u64::MAX - 1, 8), None);
    }

    #[test]
    fn committees_past_the_spec_bound_are_left_out() {
        let committee = |slot: Value, index: Value| Committee { index, slot };
        let committees = vec![
            committee(json!("64"), json!("0")),
            committee(json!("64"), json!("3")),
            committee(json!("65"), json!("63")),
            committee(json!("65"), json!("64")),
            committee(json!("65"), json!(u64::MAX.to_string())),
            committee(json!("x"), json!("1")),
        ];
        let (pairs, out_of_bounds) = committee_pairs(&committees);
        assert_eq!(pairs, vec![(64, 0), (64, 3), (65, 63)]);
        assert_eq!(out_of_bounds, 3);
        assert_eq!(committees_per_slot_of(&pairs), MAX_COMMITTEES_PER_SLOT);
        assert_eq!(committees_per_slot_of(&pairs[..2]), 4);
        assert_eq!(committees_per_slot_of(&[]), 0);
    }

    #[test]
    fn the_parent_walk_must_make_strict_progress() {
        let block = |slot: u64, root: &str, parent: &str| BlockInfo {
            slot,
            root: root.to_string(),
            parent_root: parent.to_string(),
            state_root: String::new(),
        };
        let child = block(10, "0xcc", "0xAA");
        let mut seen = BTreeSet::from(["0xcc".to_string()]);
        // The asked-for parent, earlier, not seen before (roots compare without case).
        check_parent_step(&child, &block(9, "0xaa", "0x99"), &seen).unwrap();
        check_parent_step(&child, &block(2, "0xAA", "0x99"), &seen).unwrap();
        // Another block than the one asked for.
        let error = check_parent_step(&child, &block(9, "0xbb", "0x99"), &seen).unwrap_err();
        assert!(error.to_string().contains("answered with 0xbb"), "{error}");
        // Not before its child: a buggy node answering the child itself, or a later block.
        assert!(check_parent_step(&child, &block(10, "0xaa", "0x99"), &seen).is_err());
        assert!(check_parent_step(&child, &block(11, "0xaa", "0x99"), &seen).is_err());
        // A root the walk already passed.
        seen.insert("0xaa".to_string());
        let error = check_parent_step(&child, &block(9, "0xAA", "0x99"), &seen).unwrap_err();
        assert!(error.to_string().contains("twice"), "{error}");
    }

    #[test]
    fn hex_and_versioned_hashes() {
        assert_eq!(decode_hex("0x00ff10"), Some(vec![0, 255, 16]));
        assert_eq!(decode_hex("0xABcd"), Some(vec![0xab, 0xcd]));
        assert_eq!(decode_hex("0x"), Some(Vec::new()));
        assert_eq!(decode_hex("00ff"), None);
        assert_eq!(decode_hex("0x0"), None);
        assert_eq!(decode_hex("0xzz"), None);
        // A sign `from_str_radix` would accept, whitespace, and a multi-byte character
        // whose bytes straddle a digit pair (slicing the text there would panic).
        for text in ["0x+f", "0x-f", "0x f", "0xaé1", "0xé0", "0x00\u{1F600}"] {
            assert_eq!(decode_hex(text), None, "{text}");
        }
        assert_eq!(encode_hex(&[0, 255]), "0x00ff");
        let commitment = format!("0x{}", "c0".repeat(48));
        let hash = versioned_hash(&commitment).unwrap();
        assert!(hash.starts_with("0x01"));
        assert_eq!(hash.len(), 66);
        let digest = Sha256::digest(decode_hex(&commitment).unwrap());
        assert_eq!(hash[4..], encode_hex(&digest)[4..]);
    }

    #[test]
    fn attestation_data_root_follows_ssz_merkleization() {
        let zero = format!("0x{}", "00".repeat(HASH_SIZE));
        let data = json!({
            "slot": "0", "index": "0", "beacon_block_root": zero,
            "source": {"epoch": "0", "root": zero},
            "target": {"epoch": "0", "root": zero},
        });
        // All-zero data: leaves are zero chunks except the two checkpoints, which are
        // H(0 || 0).
        let z = [0u8; HASH_SIZE];
        let zh = sha256_pair(&z, &z);
        let expected = sha256_pair(
            &sha256_pair(&sha256_pair(&z, &z), &sha256_pair(&z, &zh)),
            &sha256_pair(&sha256_pair(&zh, &z), &sha256_pair(&z, &z)),
        );
        assert_eq!(attestation_data_root(&data), Some(expected));
        let mut moved = data.clone();
        moved["slot"] = json!("1");
        assert_ne!(attestation_data_root(&moved), Some(expected));
        let mut bad = data.clone();
        bad["beacon_block_root"] = json!("0x12");
        assert_eq!(attestation_data_root(&bad), None);
        assert_eq!(uint64_chunk(1)[0], 1);
        assert_eq!(uint64_chunk(256)[1], 1);
    }

    #[test]
    fn committee_index_reads_bits_then_data() {
        assert_eq!(
            committee_index(&json!({"committee_bits": "0x0004", "data": {"index": "0"}})),
            Some(10)
        );
        assert_eq!(committee_index(&json!({"committee_bits": "0x01"})), Some(0));
        assert_eq!(committee_index(&json!({"committee_bits": "0x0000"})), None);
        assert_eq!(committee_index(&json!({"data": {"index": "7"}})), Some(7));
    }

    #[test]
    fn commitments_are_found_at_any_depth() {
        let body = json!({
            "blob_kzg_commitments": ["0x01", "0x02"],
            "signed_execution_payload_bid": {"message": {"blob_kzg_commitments": ["0x03"]}},
            "other": [{"blob_kzg_commitments": []}],
        });
        let mut found = Vec::new();
        find_commitments(&body, &mut found);
        found.sort();
        assert_eq!(found, vec!["0x01", "0x02", "0x03"]);
    }
}
