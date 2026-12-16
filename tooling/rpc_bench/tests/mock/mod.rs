//! An in-process Beacon API node for the end-to-end tests: HTTP/1.1 and `h2c` on one
//! port (hyper's auto connection builder), the endpoints the harvester and the mixes
//! use, an event stream, and a Prometheus `/metrics` page. Every server has its own
//! state, so tests run in parallel.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ethlambda_rpc_bench::beacon::sha256_hex;
use ethlambda_rpc_bench::harvest::{attestation_data_root, encode_hex, versioned_hash};
use futures_util::stream;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::service::service_fn;
use hyper::{Method, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

pub const HEAD: u64 = 200;
pub const FINALIZED: u64 = 160;
pub const JUSTIFIED: u64 = 176;
pub const SLOTS_PER_EPOCH: u64 = 8;
pub const SECONDS_PER_SLOT: u64 = 12;
/// More than the longest attestation reward filter names.
pub const ACTIVE: u64 = 4400;
pub const PENDING: u64 = 200;
pub const EXITED: u64 = 200;
/// Distinct members of every sync committee, each holding two of its seats.
pub const SYNC_MEMBERS: u64 = 16;
pub const SYNC_COMMITTEE_SIZE: u64 = 32;
pub const EPOCHS_PER_SYNC_COMMITTEE_PERIOD: u64 = 4;
pub const FORK: &str = "fulu";
/// The node kept no light client update of the period before this one.
pub const FIRST_HELD_PERIOD: u64 = 1;
/// The blob parameters change at this epoch, and with them the fork digest.
pub const BLOB_CHANGE_EPOCH: u64 = 12;

type Body = UnsyncBoxBody<Bytes, Infallible>;

/// One way a node answers rewards or light client requests wrongly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Update chunks whose length is one byte long.
    BadFraming,
    /// Update chunks under a digest of no fork.
    UnknownDigest,
    /// More update chunks than one answer may carry, for a request of 128 or more.
    TooManyChunks,
    /// A bootstrap of no bytes.
    EmptyBootstrap,
    /// A block's total one Gwei off its components.
    TotalNotSum,
    /// A filter naming only unknown validators answered with everyone.
    UnknownExpands,
}

#[derive(Debug, Clone)]
pub struct MockConfig {
    /// Answer SSZ requests with JSON (a server that ignores `Accept`).
    pub json_for_ssz: bool,
    /// Serve different bytes and JSON for every block.
    pub corrupt_blocks: bool,
    /// Expose the widely used beacon metric names instead of ethlambda's.
    pub beacon_metrics: bool,
    /// Event-stream subscribers served at once; more get a 503.
    pub max_subscribers: usize,
    /// Columns this node custodies, for blob-bearing blocks.
    pub custody: std::ops::Range<u64>,
    /// The node reports a head this many slots behind the wall clock.
    pub head_lag_slots: u64,
    /// Time between event batches.
    pub event_period: Duration,
    /// The first POST to each path is a `503`, as from a full admission queue.
    pub busy_once_posts: bool,
    /// `/eth/v1/beacon/genesis` answers after this long.
    pub slow_genesis: Duration,
    /// States named by a root below the finalized slot are pruned (`404`), as on a
    /// non-archival node.
    pub prune_states: bool,
    /// The finalized checkpoint moves this many epochs forward right after the
    /// harvest's registry read, as when an epoch finalizes mid-harvest.
    pub finalize_during_harvest: u64,
    /// Paths starting with one of these are a `404`: what a node does not have.
    pub missing: Vec<&'static str>,
    /// `/eth/v1/config/spec` keys the node does not publish.
    pub spec_without: Vec<&'static str>,
    pub fault: Option<Fault>,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            json_for_ssz: false,
            corrupt_blocks: false,
            beacon_metrics: false,
            max_subscribers: 1024,
            custody: 0..16,
            head_lag_slots: 0,
            event_period: Duration::from_millis(50),
            busy_once_posts: false,
            slow_genesis: Duration::ZERO,
            prune_states: false,
            finalize_during_harvest: 0,
            missing: Vec::new(),
            spec_without: Vec::new(),
            fault: None,
        }
    }
}

/// Frees an event-stream slot when its stream is dropped.
struct SubscriberGuard(Arc<AtomicUsize>);

impl Drop for SubscriberGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct Mock {
    pub config: MockConfig,
    pub genesis_time: u64,
    pub url: String,
    hits: Mutex<HashMap<String, u64>>,
    /// Query strings seen per path, in arrival order.
    queries: Mutex<HashMap<String, Vec<String>>>,
    /// The finalized checkpoint's slot; it starts at `FINALIZED`.
    finalized: AtomicU64,
    finalized_during_harvest: AtomicBool,
    /// Every answered request for this `(path, query)` moves finality one epoch.
    finality_moves_on_read: Mutex<Option<(String, String)>>,
    /// Single-committee lookups (a `slot` filter) answer `503`.
    busy_committee_lookups: AtomicBool,
    /// The lowest member of the head's sync committee.
    first_sync_member: AtomicU64,
    scrapes: AtomicU64,
    subscribers: Arc<AtomicUsize>,
    events: broadcast::Sender<(String, String)>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn root(label: &str, slot: u64) -> String {
    format!("0x{}", sha256_hex(format!("{label}-{slot}").as_bytes()))
}

pub fn block_root(slot: u64) -> String {
    root("block", slot)
}

pub fn state_root(slot: u64) -> String {
    root("state", slot)
}

pub fn has_block(slot: u64) -> bool {
    slot == 0 || (slot <= HEAD && !slot.is_multiple_of(7))
}

pub fn blob_count(slot: u64) -> usize {
    if slot.is_multiple_of(3) { 2 } else { 0 }
}

fn parent_slot(slot: u64) -> Option<u64> {
    (0..slot).rev().find(|s| has_block(*s))
}

/// The latest block at or before `slot`: a checkpoint's block when `slot` is its epoch
/// boundary, earlier when the boundary slot is empty.
fn block_at_or_before(slot: u64) -> u64 {
    (0..=slot).rev().find(|s| has_block(*s)).unwrap_or(0)
}

fn status_of(index: u64) -> &'static str {
    if index < ACTIVE {
        "active_ongoing"
    } else if index < ACTIVE + PENDING {
        "pending_queued"
    } else {
        "exited_unslashed"
    }
}

fn pubkey(index: u64) -> String {
    format!("0x{index:096x}")
}

/// One validator in ten compounds.
pub fn is_compounding(index: u64) -> bool {
    index % 10 == 3
}

/// The seats of a sync committee whose members start at `first`: each of them twice.
fn sync_seats(first: u64) -> Vec<u64> {
    (0..SYNC_COMMITTEE_SIZE)
        .map(|i| first + i % SYNC_MEMBERS)
        .collect()
}

/// SSZ of a container: fixed fields in place, variable ones (`true`) after them, behind
/// their offsets.
fn container(fields: &[(bool, Vec<u8>)]) -> Vec<u8> {
    let fixed: usize = fields
        .iter()
        .map(|(variable, bytes)| if *variable { 4 } else { bytes.len() })
        .sum();
    let mut out = Vec::new();
    let mut tail = Vec::new();
    for (variable, bytes) in fields {
        if *variable {
            let offset = u32::try_from(fixed + tail.len()).unwrap();
            out.extend_from_slice(&offset.to_le_bytes());
            tail.extend_from_slice(bytes);
        } else {
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&tail);
    out
}

/// A fulu light client header at `slot`: the beacon header, deneb's execution payload
/// header with a little extra data, and a branch of four.
fn lc_header_ssz(slot: u64) -> Vec<u8> {
    let mut beacon = slot.to_le_bytes().to_vec();
    beacon.extend(bytes_of(&format!("lc-beacon-{slot}"), 8 + 3 * 32));
    let payload = container(&[
        (
            false,
            bytes_of(
                &format!("lc-payload-{slot}"),
                32 + 20 + 2 * 32 + 256 + 32 + 4 * 8,
            ),
        ),
        (true, b"mock".to_vec()),
        (
            false,
            bytes_of(&format!("lc-payload-end-{slot}"), 4 * 32 + 2 * 8),
        ),
    ]);
    container(&[
        (false, beacon),
        (true, payload),
        (false, bytes_of(&format!("lc-branch-{slot}"), 4 * 32)),
    ])
}

fn lc_committee_ssz() -> Vec<u8> {
    bytes_of("lc-committee", 48 * (SYNC_COMMITTEE_SIZE as usize + 1))
}

/// A sync aggregate and the slot it was made in.
fn lc_signature_ssz(signature_slot: u64) -> Vec<u8> {
    let mut out = bytes_of("lc-aggregate", SYNC_COMMITTEE_SIZE as usize / 8 + 96);
    out.extend_from_slice(&signature_slot.to_le_bytes());
    out
}

/// The fork digest at `epoch`, from fulu's version and the blob parameters of the epoch.
pub fn fork_digest(epoch: u64) -> [u8; 4] {
    let genesis_validators_root = root("gvr", 0);
    let mut fork_data = Sha256::new();
    fork_data.update([6, 0, 0, 0]);
    fork_data.update([0u8; 28]);
    fork_data.update(ethlambda_rpc_bench::harvest::decode_hex(&genesis_validators_root).unwrap());
    let fork_data = fork_data.finalize();
    let (from, max_blobs) = if epoch < BLOB_CHANGE_EPOCH {
        (0u64, 9u64)
    } else {
        (BLOB_CHANGE_EPOCH, 12)
    };
    let mut parameters = Sha256::new();
    parameters.update(from.to_le_bytes());
    parameters.update(max_blobs.to_le_bytes());
    let parameters = parameters.finalize();
    std::array::from_fn(|i| fork_data[i] ^ parameters[i])
}

fn lc_header_json(slot: u64) -> Value {
    json!({
        "beacon": {
            "slot": slot.to_string(), "proposer_index": "1",
            "parent_root": root("lc-parent", slot), "state_root": state_root(slot),
            "body_root": root("body", slot),
        },
        "execution": {"block_number": slot.to_string(), "extra_data": "0x6d6f636b"},
        "execution_branch": [root("lc-branch", slot)],
    })
}

/// `(attested slot, signature slot)` of the best update of `period`: the last block of
/// the period whose next slot is in it too, or the last before the head.
fn best_update(period: u64) -> (u64, u64) {
    let period_slots = EPOCHS_PER_SYNC_COMMITTEE_PERIOD * SLOTS_PER_EPOCH;
    let last = ((period + 1) * period_slots - 2).min(HEAD - 1);
    let attested = block_at_or_before(last);
    (attested, attested + 1)
}

fn commitment(slot: u64, i: usize) -> String {
    format!(
        "0x{}{}",
        sha256_hex(format!("c-{slot}-{i}").as_bytes()),
        "00".repeat(16)
    )
}

fn checkpoint(slot: u64) -> Value {
    json!({"epoch": (slot / SLOTS_PER_EPOCH).to_string(), "root": block_root(slot)})
}

/// Rewards of one epoch for `index`: what it earned, or missed.
fn attestation_reward(index: u64) -> Value {
    let (head, target, source) = if index.is_multiple_of(4) {
        (0, -4641, -2499)
    } else {
        (2499, 4641, 2499)
    };
    json!({
        "validator_index": index.to_string(),
        "head": head.to_string(),
        "target": target.to_string(),
        "source": source.to_string(),
        "inactivity": "0",
    })
}

fn attestation_data(slot: u64) -> Value {
    json!({
        "slot": slot.to_string(),
        "index": "0",
        "beacon_block_root": block_root(HEAD),
        "source": checkpoint(JUSTIFIED),
        "target": checkpoint(HEAD - HEAD % SLOTS_PER_EPOCH),
    })
}

fn attestation(slot: u64) -> Value {
    json!({
        "aggregation_bits": "0x0f",
        "data": attestation_data(slot),
        "signature": format!("0x{}", "aa".repeat(96)),
        "committee_bits": "0x01",
    })
}

fn bytes_of(label: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u64;
    while out.len() < len {
        out.extend_from_slice(sha256_hex(format!("{label}-{counter}").as_bytes()).as_bytes());
        counter += 1;
    }
    out.truncate(len);
    out
}

fn query_map(query: &str) -> BTreeMap<String, String> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            p.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect()
}

fn full(
    status: StatusCode,
    content_type: &str,
    version: Option<&str>,
    body: Vec<u8>,
) -> Response<Body> {
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", content_type);
    if let Some(version) = version {
        builder = builder.header("eth-consensus-version", version);
    }
    builder
        .body(Full::new(Bytes::from(body)).boxed_unsync())
        .expect("valid response")
}

fn error(code: u16, message: &str) -> Response<Body> {
    full(
        StatusCode::from_u16(code).expect("valid status"),
        "application/json",
        None,
        serde_json::to_vec(&json!({"code": code, "message": message})).unwrap(),
    )
}

/// The status and message of a request a node refuses.
type Refusal = (u16, &'static str);

/// What one route answers: a JSON value, and the SSZ bytes when the route has them.
struct Answer {
    json: Value,
    ssz: Option<Vec<u8>>,
    version: Option<&'static str>,
}

fn answer(json: Value) -> Option<Answer> {
    Some(Answer {
        json,
        ssz: None,
        version: None,
    })
}

impl Mock {
    pub async fn start(config: MockConfig) -> Arc<Mock> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let genesis_time = unix_now() - HEAD * SECONDS_PER_SLOT;
        let (events, _) = broadcast::channel(256);
        let mock = Arc::new(Mock {
            config,
            genesis_time,
            url: format!("http://{address}"),
            hits: Mutex::new(HashMap::new()),
            queries: Mutex::new(HashMap::new()),
            finalized: AtomicU64::new(FINALIZED),
            finalized_during_harvest: AtomicBool::new(false),
            finality_moves_on_read: Mutex::new(None),
            busy_committee_lookups: AtomicBool::new(false),
            first_sync_member: AtomicU64::new(0),
            scrapes: AtomicU64::new(0),
            subscribers: Arc::new(AtomicUsize::new(0)),
            events,
        });
        // Events: a head, a block, an attestation and both light client updates per
        // period.
        let emitter = mock.clone();
        tokio::spawn(async move {
            let mut slot = HEAD;
            loop {
                tokio::time::sleep(emitter.config.event_period).await;
                slot += 1;
                let root = block_root(slot);
                let head = json!({
                    "slot": slot.to_string(), "block": root, "state": state_root(slot),
                    "epoch_transition": false, "execution_optimistic": false,
                    "previous_duty_dependent_root": block_root(0),
                    "current_duty_dependent_root": block_root(0),
                });
                let block =
                    json!({"slot": slot.to_string(), "block": root, "execution_optimistic": false});
                let light_client = json!({
                    "attested_header": lc_header_json(slot - 1),
                    "finalized_header": lc_header_json(FINALIZED),
                    "finality_branch": [],
                    "sync_aggregate": {},
                    "signature_slot": slot.to_string(),
                });
                for (topic, data) in [
                    ("head", head),
                    ("block", block),
                    ("attestation", attestation(slot)),
                    (
                        "light_client_finality_update",
                        json!({"version": FORK, "data": light_client}),
                    ),
                    (
                        "light_client_optimistic_update",
                        json!({"version": FORK, "data": light_client}),
                    ),
                ] {
                    let _ = emitter.events.send((topic.to_string(), data.to_string()));
                }
            }
        });
        let server = mock.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let mock = server.clone();
                let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    let mock = mock.clone();
                    async move { Ok::<_, Infallible>(mock.handle(request).await) }
                });
                tokio::spawn(async move {
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        mock
    }

    /// Requests seen for a path (without its query).
    pub fn hits(&self, path: &str) -> u64 {
        self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    pub fn hits_with_prefix(&self, prefix: &str) -> u64 {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path.starts_with(prefix))
            .map(|(_, n)| n)
            .sum()
    }

    pub fn metrics_url(&self) -> String {
        format!("{}/metrics", self.url)
    }

    /// Query strings seen for a path, in arrival order.
    pub fn queries(&self, path: &str) -> Vec<String> {
        self.queries
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    pub fn finalized_slot(&self) -> u64 {
        self.finalized.load(Ordering::SeqCst)
    }

    /// Moves the finalized checkpoint `epochs` forward, never past the head.
    pub fn advance_finality(&self, epochs: u64) {
        let _ = self
            .finalized
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |slot| {
                Some((slot + epochs * SLOTS_PER_EPOCH).min(HEAD))
            });
    }

    /// From now on, every answered request for `path` with exactly `query` moves
    /// finality one epoch forward.
    pub fn move_finality_on_read(&self, path: &str, query: &str) {
        *self.finality_moves_on_read.lock().unwrap() = Some((path.to_string(), query.to_string()));
    }

    /// Makes another sync committee current, as at a period's start: its members start
    /// at `first`.
    pub fn rotate_sync_committee(&self, first: u64) {
        self.first_sync_member.store(first, Ordering::SeqCst);
    }

    fn sync_seats(&self) -> Vec<u64> {
        sync_seats(self.first_sync_member.load(Ordering::SeqCst))
    }

    pub fn busy_committee_lookups(&self, busy: bool) {
        self.busy_committee_lookups.store(busy, Ordering::SeqCst);
    }

    /// What finalizes once a request has been answered.
    fn move_finality_after(&self, path: &str, query: &BTreeMap<String, String>, raw: &str) {
        let registry_read = path.ends_with("/validators")
            && query.get("status").map(String::as_str) == Some("active,pending,exited");
        if self.config.finalize_during_harvest > 0
            && registry_read
            && !self.finalized_during_harvest.swap(true, Ordering::SeqCst)
        {
            self.advance_finality(self.config.finalize_during_harvest);
        }
        let trigger = self.finality_moves_on_read.lock().unwrap().clone();
        if trigger.is_some_and(|(p, q)| p == path && q == raw) {
            self.advance_finality(1);
        }
    }

    /// Requests a node refuses rather than answers or misses: committees of an epoch the
    /// state does not determine (not its previous, current or next) are a `400`.
    fn refusal(&self, path: &str, query: &BTreeMap<String, String>) -> Option<Response<Body>> {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let ["eth", "v1", "beacon", "states", id, "committees"] = parts.as_slice() else {
            return None;
        };
        if query.contains_key("slot") && self.busy_committee_lookups.load(Ordering::SeqCst) {
            return Some(error(503, "the admission queue is full"));
        }
        let state_epoch = self.state_slot(id)? / SLOTS_PER_EPOCH;
        let epoch: u64 = query.get("epoch")?.parse().ok()?;
        (epoch + 1 < state_epoch || epoch > state_epoch + 1).then(|| {
            error(
                400,
                "epoch must be the state's previous, current or next epoch",
            )
        })
    }

    async fn handle(
        self: Arc<Self>,
        request: hyper::Request<hyper::body::Incoming>,
    ) -> Response<Body> {
        let method = request.method().clone();
        let path = request.uri().path().to_string();
        let query = query_map(request.uri().query().unwrap_or(""));
        let wants_ssz = request
            .headers()
            .get("accept")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("application/octet-stream"));
        let first_hit = {
            let mut hits = self.hits.lock().unwrap();
            let count = hits.entry(path.clone()).or_insert(0);
            *count += 1;
            *count == 1
        };
        let raw_query = request.uri().query().unwrap_or("").to_string();
        if !raw_query.is_empty() {
            let mut queries = self.queries.lock().unwrap();
            queries
                .entry(path.clone())
                .or_default()
                .push(raw_query.clone());
        }
        if self.config.busy_once_posts && method == Method::POST && first_hit {
            return error(503, "the admission queue is full");
        }
        if path == "/eth/v1/beacon/genesis" && !self.config.slow_genesis.is_zero() {
            tokio::time::sleep(self.config.slow_genesis).await;
        }
        let body = request
            .into_body()
            .collect()
            .await
            .map(|b| b.to_bytes())
            .unwrap_or_default();
        let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);

        if path == "/metrics" {
            return full(
                StatusCode::OK,
                "text/plain; version=0.0.4",
                None,
                self.metrics().into_bytes(),
            );
        }
        if path == "/eth/v1/events" {
            return self.events(&query);
        }
        if let Some(refusal) = self.refusal(&path, &query) {
            return refusal;
        }
        if self
            .config
            .missing
            .iter()
            .any(|prefix| path.starts_with(prefix))
        {
            return error(404, &format!("{path} is not available"));
        }
        if let Some(response) = self.rewards(&method, &path, &body) {
            return response;
        }
        let Some(answer) = self.route(&method, &path, &query, &body) else {
            return error(404, &format!("{path} not found"));
        };
        self.move_finality_after(&path, &query, &raw_query);
        match (wants_ssz, answer.ssz) {
            (true, Some(bytes)) if !self.config.json_for_ssz => full(
                StatusCode::OK,
                "application/octet-stream",
                answer.version,
                bytes,
            ),
            (true, None) => error(406, "SSZ is not served for this resource"),
            _ => full(
                StatusCode::OK,
                "application/json; charset=utf-8",
                answer.version,
                serde_json::to_vec(&answer.json).unwrap(),
            ),
        }
    }

    fn events(&self, query: &BTreeMap<String, String>) -> Response<Body> {
        let Some(topics) = query.get("topics") else {
            return error(400, "missing required query parameter: topics");
        };
        let topics: Vec<String> = topics.split(',').map(str::to_string).collect();
        let current = self.subscribers.fetch_add(1, Ordering::SeqCst);
        if current >= self.config.max_subscribers {
            self.subscribers.fetch_sub(1, Ordering::SeqCst);
            return error(503, "too many event subscribers");
        }
        let receiver = self.events.subscribe();
        let guard = SubscriberGuard(self.subscribers.clone());
        // A node that dropped messages for a lagging reader says so in a comment.
        let first = Bytes::from_static(b":error - dropped 2 messages\n\n");
        let state = (receiver, topics, Some(first), guard);
        let frames = stream::unfold(state, |(mut receiver, topics, first, guard)| async move {
            if let Some(first) = first {
                let frame = Ok::<_, Infallible>(Frame::data(first));
                return Some((frame, (receiver, topics, None, guard)));
            }
            loop {
                match receiver.recv().await {
                    Ok((topic, data)) if topics.contains(&topic) => {
                        let frame = Bytes::from(format!("event:{topic}\ndata:{data}\n\n"));
                        return Some((Ok(Frame::data(frame)), (receiver, topics, None, guard)));
                    }
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        let frame = Bytes::from(format!(":error - dropped {n} messages\n\n"));
                        return Some((Ok(Frame::data(frame)), (receiver, topics, None, guard)));
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        });
        Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .header("cache-control", "no-cache")
            .body(StreamBody::new(frames).boxed_unsync())
            .expect("valid response")
    }

    fn metrics(&self) -> String {
        let n = self.scrapes.fetch_add(1, Ordering::SeqCst) + 1;
        let el = format!(
            "rpc_request_duration_seconds_bucket{{method=\"engine_newPayloadV4\",namespace=\"engine\",le=\"0.025\"}} {n}\n\
             rpc_request_duration_seconds_bucket{{method=\"engine_newPayloadV4\",namespace=\"engine\",le=\"+Inf\"}} {n}\n\
             rpc_request_duration_seconds_sum{{method=\"engine_newPayloadV4\",namespace=\"engine\"}} {}\n\
             rpc_request_duration_seconds_count{{method=\"engine_newPayloadV4\",namespace=\"engine\"}} {n}\n",
            n as f64 * 0.01
        );
        let cl = if self.config.beacon_metrics {
            format!(
                "beacon_block_processing_seconds_bucket{{le=\"0.1\"}} {n}\n\
                 beacon_block_processing_seconds_bucket{{le=\"+Inf\"}} {n}\n\
                 beacon_block_processing_seconds_sum {}\n\
                 beacon_block_processing_seconds_count {n}\n\
                 beacon_fork_choice_seconds_bucket{{le=\"0.01\"}} {n}\n\
                 beacon_fork_choice_seconds_bucket{{le=\"+Inf\"}} {n}\n\
                 beacon_fork_choice_seconds_sum {}\n\
                 beacon_fork_choice_seconds_count {n}\n\
                 beacon_head_slot {}\n\
                 beacon_head_state_finalized_epoch {}\n",
                n as f64 * 0.05,
                n as f64 * 0.005,
                HEAD + n,
                FINALIZED / SLOTS_PER_EPOCH
            )
        } else {
            format!(
                "lean_block_import_phase_seconds_bucket{{phase=\"total\",source=\"gossip\",le=\"0.1\"}} {n}\n\
                 lean_block_import_phase_seconds_bucket{{phase=\"total\",source=\"gossip\",le=\"+Inf\"}} {n}\n\
                 lean_block_import_phase_seconds_sum{{phase=\"total\",source=\"gossip\"}} {}\n\
                 lean_block_import_phase_seconds_count{{phase=\"total\",source=\"gossip\"}} {n}\n\
                 lean_block_import_phase_seconds_bucket{{phase=\"cl\",source=\"gossip\",le=\"0.1\"}} {n}\n\
                 lean_block_import_phase_seconds_bucket{{phase=\"cl\",source=\"gossip\",le=\"+Inf\"}} {n}\n\
                 lean_block_import_phase_seconds_sum{{phase=\"cl\",source=\"gossip\"}} {}\n\
                 lean_block_import_phase_seconds_count{{phase=\"cl\",source=\"gossip\"}} {n}\n\
                 lean_beacon_head_compute_time_seconds_bucket{{le=\"0.01\"}} {n}\n\
                 lean_beacon_head_compute_time_seconds_bucket{{le=\"+Inf\"}} {n}\n\
                 lean_beacon_head_compute_time_seconds_sum {}\n\
                 lean_beacon_head_compute_time_seconds_count {n}\n\
                 lean_head_slot {}\n\
                 lean_latest_finalized_slot {FINALIZED}\n",
                n as f64 * 0.05,
                n as f64 * 0.02,
                n as f64 * 0.004,
                HEAD + n
            )
        };
        format!("{cl}{el}process_resident_memory_bytes {}\n", 1_000_000 + n)
    }

    fn header(&self, slot: u64) -> Value {
        json!({
            "root": block_root(slot),
            "canonical": true,
            "header": {
                "message": {
                    "slot": slot.to_string(),
                    "proposer_index": (slot % 64).to_string(),
                    "parent_root": parent_slot(slot).map_or_else(|| format!("0x{}", "00".repeat(32)), block_root),
                    "state_root": state_root(slot),
                    "body_root": root("body", slot),
                },
                "signature": format!("0x{}", "bb".repeat(96)),
            }
        })
    }

    fn block_json(&self, slot: u64, blinded: bool) -> Value {
        let graffiti = if self.config.corrupt_blocks {
            "corrupt"
        } else {
            "mock"
        };
        let commitments: Vec<String> = (0..blob_count(slot)).map(|i| commitment(slot, i)).collect();
        json!({
            "version": FORK,
            "execution_optimistic": false,
            "finalized": slot <= FINALIZED,
            "data": {
                "message": {
                    "slot": slot.to_string(),
                    "proposer_index": (slot % 64).to_string(),
                    "parent_root": parent_slot(slot).map_or_else(|| format!("0x{}", "00".repeat(32)), block_root),
                    "state_root": state_root(slot),
                    "body": {
                        "graffiti": graffiti,
                        "blinded": blinded,
                        "attestations": [attestation(slot.saturating_sub(1))],
                        "blob_kzg_commitments": commitments,
                    }
                },
                "signature": format!("0x{}", "cc".repeat(96)),
            }
        })
    }

    fn block_ssz(&self, slot: u64, blinded: bool) -> Vec<u8> {
        let mut bytes = bytes_of(&format!("block-{slot}-{blinded}"), 512);
        if self.config.corrupt_blocks {
            bytes[0] ^= 0xff;
        }
        bytes
    }

    /// Resolves a block id: `head`, `finalized`, `justified`, a slot or a root.
    fn block_slot(&self, id: &str) -> Option<u64> {
        match id {
            "head" => Some(HEAD),
            // The checkpoint block; the finalized *state* is at the epoch boundary.
            "finalized" => Some(block_at_or_before(self.finalized_slot())),
            "justified" => Some(JUSTIFIED),
            "genesis" => Some(0),
            _ => {
                if let Ok(slot) = id.parse::<u64>() {
                    return has_block(slot).then_some(slot);
                }
                (0..=HEAD).find(|s| has_block(*s) && block_root(*s) == id)
            }
        }
    }

    /// Resolves a state id: `head`, `finalized`, `justified`, a slot or a state root.
    fn state_slot(&self, id: &str) -> Option<u64> {
        match id {
            "head" => Some(HEAD),
            "finalized" => Some(self.finalized_slot()),
            "justified" => Some(JUSTIFIED),
            _ => {
                if let Ok(slot) = id.parse::<u64>() {
                    return (slot <= HEAD).then_some(slot);
                }
                let slot = (0..=HEAD).find(|s| state_root(*s) == id)?;
                (!self.config.prune_states || slot >= self.finalized_slot()).then_some(slot)
            }
        }
    }

    fn validator(&self, index: u64) -> Value {
        json!({
            "index": index.to_string(),
            "balance": (32_000_000_000u64 + index).to_string(),
            "status": status_of(index),
            "validator": {
                "pubkey": pubkey(index),
                "withdrawal_credentials": format!(
                    "0x{}{}",
                    if is_compounding(index) { "02" } else { "01" },
                    "01".repeat(31)
                ),
                "effective_balance": "32000000000",
                "slashed": false,
                "activation_eligibility_epoch": "0",
                "activation_epoch": "0",
                "exit_epoch": "18446744073709551615",
                "withdrawable_epoch": "18446744073709551615",
            }
        })
    }

    fn resolve_validator(&self, id: &str) -> Option<u64> {
        let total = ACTIVE + PENDING + EXITED;
        let index = match id.strip_prefix("0x") {
            Some(digits) => u64::from_str_radix(digits.trim_start_matches('0'), 16)
                .ok()
                .filter(|index| pubkey(*index) == id)
                .or_else(|| (digits == "0".repeat(96)).then_some(0))?,
            None => id.parse::<u64>().ok()?,
        };
        (index < total).then_some(index)
    }

    /// Whether a state at `slot` is kept: a non-archival node keeps two epochs below
    /// finality for its rewards.
    fn state_held(&self, slot: u64) -> bool {
        !self.config.prune_states || slot + 2 * SLOTS_PER_EPOCH >= self.finalized_slot()
    }

    /// The rewards routes: `None` for any other path.
    fn rewards(&self, method: &Method, path: &str, body: &Value) -> Option<Response<Body>> {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let ["eth", "v1", "beacon", "rewards", route, id] = parts.as_slice() else {
            return None;
        };
        let answer = match *route {
            "blocks" => self.block_rewards(id),
            "attestations" if method == Method::POST => self.attestation_rewards(id, body),
            "sync_committee" if method == Method::POST => self.sync_rewards(id, body),
            _ => Err((405, "use another method")),
        };
        Some(match answer {
            Ok(data) => full(
                StatusCode::OK,
                "application/json",
                None,
                serde_json::to_vec(&json!({
                    "execution_optimistic": false, "finalized": true, "data": data,
                }))
                .unwrap(),
            ),
            Err((code, message)) => error(code, message),
        })
    }

    /// The validators a rewards body names, ascending and once each; `None` for
    /// everyone.
    fn reward_filter(&self, body: &Value) -> Result<Option<Vec<u64>>, Refusal> {
        let ids: Vec<&str> = match body {
            Value::Null => return Ok(None),
            Value::Array(ids) => ids
                .iter()
                .map(Value::as_str)
                .collect::<Option<_>>()
                .ok_or((400, "invalid validator id"))?,
            _ => return Err((400, "the body is not a list of validator ids")),
        };
        if ids.is_empty() {
            return Ok(None);
        }
        let distinct: BTreeSet<&str> = ids.iter().copied().collect();
        if distinct.len() != ids.len() {
            return Err((400, "the same validator id twice"));
        }
        let mut named: Vec<u64> = ids
            .iter()
            .filter_map(|id| self.resolve_validator(id))
            .collect();
        named.sort_unstable();
        named.dedup();
        if named.is_empty() && self.config.fault == Some(Fault::UnknownExpands) {
            return Ok(None);
        }
        Ok(Some(named))
    }

    fn block_rewards(&self, id: &str) -> Result<Value, Refusal> {
        let slot = self
            .block_slot(id)
            .filter(|slot| *slot > 0)
            .ok_or((404, "block not found"))?;
        let parent = parent_slot(slot).unwrap_or(0);
        if !self.state_held(parent) {
            return Err((
                404,
                "the state these rewards are computed from is no longer held",
            ));
        }
        let (attestations, sync_aggregate, slashings) = (1000 + slot, 500 + slot % 16, slot % 5);
        let mut total = attestations + sync_aggregate + slashings;
        if self.config.fault == Some(Fault::TotalNotSum) {
            total += 1;
        }
        Ok(json!({
            "proposer_index": (slot % 64).to_string(),
            "total": total.to_string(),
            "attestations": attestations.to_string(),
            "sync_aggregate": sync_aggregate.to_string(),
            "proposer_slashings": slashings.to_string(),
            "attester_slashings": "0",
        }))
    }

    fn attestation_rewards(&self, epoch: &str, body: &Value) -> Result<Value, Refusal> {
        let epoch: u64 = epoch.parse().map_err(|_| (400, "invalid epoch"))?;
        let filter = self.reward_filter(body)?;
        // The last slot of the next epoch settles the epoch.
        let settled_at = (epoch + 2) * SLOTS_PER_EPOCH - 1;
        if settled_at > HEAD || !self.state_held(settled_at) {
            return Err((404, "the epoch's attestations are not settled"));
        }
        let total: Vec<Value> = match filter {
            Some(named) => named.into_iter().map(attestation_reward).collect(),
            None => (0..ACTIVE).map(attestation_reward).collect(),
        };
        let ideal: Vec<Value> = (1..=32u64)
            .map(|eth| {
                json!({
                    "effective_balance": (eth * 1_000_000_000).to_string(),
                    "head": (eth * 78).to_string(), "target": (eth * 145).to_string(),
                    "source": (eth * 78).to_string(), "inactivity": "0",
                })
            })
            .collect();
        Ok(json!({"ideal_rewards": ideal, "total_rewards": total}))
    }

    fn sync_rewards(&self, id: &str, body: &Value) -> Result<Value, Refusal> {
        self.block_slot(id).ok_or((404, "block not found"))?;
        let filter = self.reward_filter(body)?;
        let mut seats: BTreeMap<u64, i64> = BTreeMap::new();
        for seat in self.sync_seats() {
            *seats.entry(seat).or_default() += if seat % 3 == 0 { -21_789 } else { 21_789 };
        }
        let rows: Vec<Value> = seats
            .into_iter()
            .filter(|(index, _)| filter.as_ref().is_none_or(|named| named.contains(index)))
            .map(|(index, reward)| {
                json!({"validator_index": index.to_string(), "reward": reward.to_string()})
            })
            .collect();
        Ok(Value::Array(rows))
    }

    /// The light client routes: `None` for a resource the node does not have.
    fn light_client(&self, rest: &[&str], query: &BTreeMap<String, String>) -> Option<Answer> {
        let finalized_header = block_at_or_before(self.finalized_slot());
        let versioned = |data: Value, ssz: Vec<u8>| {
            Some(Answer {
                json: json!({"version": FORK, "data": data}),
                ssz: Some(ssz),
                version: Some(FORK),
            })
        };
        match rest {
            ["bootstrap", id] => {
                // Kept for the finalized checkpoints' blocks.
                let epoch = (0..=self.finalized_slot() / SLOTS_PER_EPOCH)
                    .rev()
                    .find(|epoch| block_root(block_at_or_before(epoch * SLOTS_PER_EPOCH)) == *id)?;
                let slot = block_at_or_before(epoch * SLOTS_PER_EPOCH);
                let ssz = if self.config.fault == Some(Fault::EmptyBootstrap) {
                    Vec::new()
                } else {
                    container(&[
                        (true, lc_header_ssz(slot)),
                        (
                            false,
                            [lc_committee_ssz(), bytes_of("lc-committee-branch", 6 * 32)].concat(),
                        ),
                    ])
                };
                versioned(
                    json!({"header": lc_header_json(slot), "current_sync_committee": {}}),
                    ssz,
                )
            }
            ["finality_update"] => {
                let (attested, signature) =
                    best_update(HEAD / (EPOCHS_PER_SYNC_COMMITTEE_PERIOD * SLOTS_PER_EPOCH));
                versioned(
                    json!({
                        "attested_header": lc_header_json(attested),
                        "finalized_header": lc_header_json(finalized_header),
                        "signature_slot": signature.to_string(),
                    }),
                    container(&[
                        (true, lc_header_ssz(attested)),
                        (true, lc_header_ssz(finalized_header)),
                        (
                            false,
                            [
                                bytes_of("lc-finality-branch", 7 * 32),
                                lc_signature_ssz(signature),
                            ]
                            .concat(),
                        ),
                    ]),
                )
            }
            ["optimistic_update"] => {
                let (attested, signature) =
                    best_update(HEAD / (EPOCHS_PER_SYNC_COMMITTEE_PERIOD * SLOTS_PER_EPOCH));
                versioned(
                    json!({
                        "attested_header": lc_header_json(attested),
                        "signature_slot": signature.to_string(),
                    }),
                    container(&[
                        (true, lc_header_ssz(attested)),
                        (false, lc_signature_ssz(signature)),
                    ]),
                )
            }
            ["updates"] => {
                let start: u64 = query.get("start_period")?.parse().ok()?;
                let count: u64 = query.get("count")?.parse().ok()?;
                let head_period = HEAD / (EPOCHS_PER_SYNC_COMMITTEE_PERIOD * SLOTS_PER_EPOCH);
                let first = start.max(FIRST_HELD_PERIOD);
                let limit = count.min(128);
                let periods: Vec<u64> = (first..=head_period)
                    .filter(|period| period - start < count)
                    .take(limit as usize)
                    .collect();
                let mut json = Vec::new();
                let mut ssz = Vec::new();
                for period in &periods {
                    let (attested, signature) = best_update(*period);
                    json.push(json!({"version": FORK, "data": {
                        "attested_header": lc_header_json(attested),
                        "next_sync_committee": {},
                        "finalized_header": lc_header_json(attested.saturating_sub(16)),
                        "signature_slot": signature.to_string(),
                    }}));
                    let update = container(&[
                        (true, lc_header_ssz(attested)),
                        (
                            false,
                            [lc_committee_ssz(), bytes_of("lc-next-branch", 6 * 32)].concat(),
                        ),
                        (true, lc_header_ssz(attested.saturating_sub(16))),
                        (
                            false,
                            [
                                bytes_of("lc-finality-branch", 7 * 32),
                                lc_signature_ssz(signature),
                            ]
                            .concat(),
                        ),
                    ]);
                    let mut length = 4 + update.len() as u64;
                    let mut digest = fork_digest(attested / SLOTS_PER_EPOCH);
                    match self.config.fault {
                        Some(Fault::BadFraming) => length += 1,
                        Some(Fault::UnknownDigest) => digest = [0xde, 0xad, 0xbe, 0xef],
                        _ => {}
                    }
                    ssz.extend_from_slice(&length.to_le_bytes());
                    ssz.extend_from_slice(&digest);
                    ssz.extend_from_slice(&update);
                }
                if self.config.fault == Some(Fault::TooManyChunks)
                    && count >= 128
                    && !periods.is_empty()
                {
                    let chunk = ssz.len() / periods.len();
                    let first = ssz[..chunk].to_vec();
                    ssz = first.repeat(129);
                    json = vec![json[0].clone(); 129];
                }
                Some(Answer {
                    json: Value::Array(json),
                    ssz: Some(ssz),
                    version: None,
                })
            }
            _ => None,
        }
    }

    fn ids_from(query: &BTreeMap<String, String>, body: &Value) -> Option<Vec<String>> {
        if let Some(ids) = query.get("id") {
            return Some(ids.split(',').map(str::to_string).collect());
        }
        let list = body.get("ids").unwrap_or(body).as_array()?;
        Some(
            list.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
        )
    }

    fn route(
        &self,
        method: &Method,
        path: &str,
        query: &BTreeMap<String, String>,
        body: &Value,
    ) -> Option<Answer> {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match parts.as_slice() {
            ["eth", "v1", "beacon", "genesis"] => answer(json!({"data": {
                "genesis_time": self.genesis_time.to_string(),
                "genesis_validators_root": root("gvr", 0),
                "genesis_fork_version": "0x00000000",
            }})),
            ["eth", "v1", "config", "spec"] => {
                let mut data = json!({
                    "CONFIG_NAME": "mock",
                    "SECONDS_PER_SLOT": SECONDS_PER_SLOT.to_string(),
                    "SLOTS_PER_EPOCH": SLOTS_PER_EPOCH.to_string(),
                    "SYNC_COMMITTEE_SIZE": SYNC_COMMITTEE_SIZE.to_string(),
                    "EPOCHS_PER_SYNC_COMMITTEE_PERIOD": EPOCHS_PER_SYNC_COMMITTEE_PERIOD.to_string(),
                    "GENESIS_FORK_VERSION": "0x00000000",
                    "GLOAS_FORK_VERSION": "0x07000000",
                    "GLOAS_FORK_EPOCH": u64::MAX.to_string(),
                    "MAX_BLOBS_PER_BLOCK_ELECTRA": "9",
                    "BLOB_SCHEDULE": [
                        {"EPOCH": BLOB_CHANGE_EPOCH.to_string(), "MAX_BLOBS_PER_BLOCK": "12"},
                    ],
                });
                // Every fork up to fulu from genesis.
                for (version, fork) in
                    (1u8..).zip(["ALTAIR", "BELLATRIX", "CAPELLA", "DENEB", "ELECTRA", "FULU"])
                {
                    data[format!("{fork}_FORK_VERSION")] = json!(format!("0x0{version}000000"));
                    data[format!("{fork}_FORK_EPOCH")] = json!("0");
                }
                for key in &self.config.spec_without {
                    data.as_object_mut().unwrap().remove(*key);
                }
                answer(json!({ "data": data }))
            }
            ["eth", "v1", "config", "fork_schedule"] => answer(json!({"data": [
                {"previous_version": "0x00000000", "current_version": "0x06000000", "epoch": "0"}
            ]})),
            ["eth", "v1", "node", "version"] => answer(json!({"data": {"version": "mock/v0.0.0"}})),
            ["eth", "v1", "node", "syncing"] => answer(json!({"data": {
                "head_slot": (HEAD - self.config.head_lag_slots).to_string(), "sync_distance": "0",
                "is_syncing": false, "is_optimistic": false, "el_offline": false,
            }})),
            ["eth", "v1", "beacon", "headers"] => {
                let slot: u64 = query.get("slot")?.parse().ok()?;
                let headers: Vec<Value> = has_block(slot)
                    .then(|| self.header(slot))
                    .into_iter()
                    .collect();
                answer(json!({"execution_optimistic": false, "finalized": true, "data": headers}))
            }
            ["eth", "v1", "beacon", "headers", id] => {
                let slot = self.block_slot(id)?;
                answer(
                    json!({"execution_optimistic": false, "finalized": slot <= FINALIZED, "data": self.header(slot)}),
                )
            }
            ["eth", "v1", "beacon", "blocks", id, "root"] => {
                let slot = self.block_slot(id)?;
                answer(
                    json!({"execution_optimistic": false, "finalized": slot <= FINALIZED, "data": {"root": block_root(slot)}}),
                )
            }
            ["eth", "v2", "beacon", "blocks", id] => {
                let slot = self.block_slot(id)?;
                Some(Answer {
                    json: self.block_json(slot, false),
                    ssz: Some(self.block_ssz(slot, false)),
                    version: Some(FORK),
                })
            }
            ["eth", "v1", "beacon", "blinded_blocks", id] => {
                let slot = self.block_slot(id)?;
                Some(Answer {
                    json: self.block_json(slot, true),
                    ssz: Some(self.block_ssz(slot, true)),
                    version: Some(FORK),
                })
            }
            ["eth", "v2", "beacon", "blocks", id, "attestations"] => {
                let slot = self.block_slot(id)?;
                Some(Answer {
                    json: json!({"version": FORK, "execution_optimistic": false, "finalized": true,
                        "data": [attestation(slot.saturating_sub(1))]}),
                    ssz: None,
                    version: Some(FORK),
                })
            }
            ["eth", "v1", "beacon", "states", id, rest @ ..] => {
                let slot = self.state_slot(id)?;
                self.state_route(method, slot, rest, query, body)
            }
            ["eth", "v2", "debug", "beacon", "states", id] => {
                let slot = self.state_slot(id)?;
                Some(Answer {
                    json: json!({"version": FORK, "execution_optimistic": false, "finalized": true, "data": {
                        "slot": slot.to_string(),
                        "latest_block_header": self.header(slot)["header"]["message"].clone(),
                        "validators": (0..8).map(|i| self.validator(i)["validator"].clone()).collect::<Vec<_>>(),
                    }}),
                    ssz: Some(bytes_of(&format!("state-{slot}"), 4096)),
                    version: Some(FORK),
                })
            }
            ["eth", "v1", "validator", "duties", "proposer", epoch] => {
                let epoch: u64 = epoch.parse().ok()?;
                let duties: Vec<Value> = (0..SLOTS_PER_EPOCH)
                    .map(|i| {
                        let slot = epoch * SLOTS_PER_EPOCH + i;
                        json!({"pubkey": pubkey(slot % ACTIVE), "validator_index": (slot % ACTIVE).to_string(), "slot": slot.to_string()})
                    })
                    .collect();
                answer(
                    json!({"dependent_root": block_root(0), "execution_optimistic": false, "data": duties}),
                )
            }
            ["eth", "v1", "validator", "duties", "attester", epoch] if method == Method::POST => {
                let epoch: u64 = epoch.parse().ok()?;
                let ids = Self::ids_from(query, body)?;
                let duties: Vec<Value> = ids
                    .iter()
                    .filter_map(|id| id.parse::<u64>().ok())
                    .filter(|i| *i < ACTIVE)
                    .map(|i| {
                        json!({"pubkey": pubkey(i), "validator_index": i.to_string(),
                            "committee_index": (i % 2).to_string(), "committee_length": "128",
                            "committees_at_slot": "2", "validator_committee_index": (i % 128).to_string(),
                            "slot": (epoch * SLOTS_PER_EPOCH + i % SLOTS_PER_EPOCH).to_string()})
                    })
                    .collect();
                answer(
                    json!({"dependent_root": block_root(0), "execution_optimistic": false, "data": duties}),
                )
            }
            ["eth", "v1", "validator", "duties", "sync", _epoch] if method == Method::POST => {
                let ids = Self::ids_from(query, body)?;
                let duties: Vec<Value> = ids
                    .iter()
                    .filter_map(|id| id.parse::<u64>().ok())
                    .filter(|i| *i < SYNC_MEMBERS)
                    .map(|i| json!({"pubkey": pubkey(i), "validator_index": i.to_string(), "validator_sync_committee_indices": [i.to_string()]}))
                    .collect();
                answer(json!({"execution_optimistic": false, "data": duties}))
            }
            ["eth", "v1", "validator", "attestation_data"] => {
                let slot: u64 = query.get("slot")?.parse().ok()?;
                answer(json!({"data": attestation_data(slot)}))
            }
            ["eth", "v2", "beacon", "pool", "attestations"] => {
                let slot: u64 = query.get("slot")?.parse().ok()?;
                Some(Answer {
                    json: json!({"version": FORK, "data": [attestation(slot)]}),
                    ssz: None,
                    version: Some(FORK),
                })
            }
            ["eth", "v2", "validator", "aggregate_attestation"] => {
                let slot: u64 = query.get("slot")?.parse().ok()?;
                let wanted = query.get("attestation_data_root")?;
                let root = attestation_data_root(&attestation_data(slot))?;
                (encode_hex(&root) == *wanted
                    && query.get("committee_index").map(String::as_str) == Some("0"))
                .then(|| Answer {
                    json: json!({"version": FORK, "data": attestation(slot)}),
                    ssz: Some(bytes_of(&format!("aggregate-{slot}"), 256)),
                    version: Some(FORK),
                })
            }
            ["eth", "v1", "debug", "beacon", "data_column_sidecars", id] => {
                let slot = self.block_slot(id)?;
                let held: Vec<u64> = if blob_count(slot) > 0 {
                    self.config.custody.clone().collect()
                } else {
                    Vec::new()
                };
                let wanted: Vec<u64> = match query.get("indices") {
                    Some(list) => list
                        .split(',')
                        .filter_map(|i| i.parse().ok())
                        .filter(|i| held.contains(i))
                        .collect(),
                    None => held,
                };
                let columns: Vec<Value> = wanted
                    .iter()
                    .map(|i| json!({"index": i.to_string(), "column": [format!("0x{}", "dd".repeat(8))],
                        "kzg_commitments": (0..blob_count(slot)).map(|c| commitment(slot, c)).collect::<Vec<_>>()}))
                    .collect();
                let mut ssz = Vec::new();
                for i in &wanted {
                    ssz.extend(bytes_of(&format!("column-{slot}-{i}"), 64));
                }
                Some(Answer {
                    json: json!({"version": FORK, "execution_optimistic": false, "finalized": true, "data": columns}),
                    ssz: Some(ssz),
                    version: Some(FORK),
                })
            }
            ["eth", "v1", "beacon", "blobs", id] => {
                let slot = self.block_slot(id)?;
                let hashes: Option<Vec<String>> = query
                    .get("versioned_hashes")
                    .map(|list| list.split(',').map(str::to_string).collect());
                let blobs: Vec<String> = (0..blob_count(slot))
                    .filter(|c| {
                        hashes.as_ref().is_none_or(|hashes| {
                            versioned_hash(&commitment(slot, *c))
                                .is_some_and(|h| hashes.contains(&h))
                        })
                    })
                    .map(|c| format!("0x{}", sha256_hex(format!("blob-{slot}-{c}").as_bytes())))
                    .collect();
                let ssz = blobs.iter().flat_map(|b| b.as_bytes().to_vec()).collect();
                Some(Answer {
                    json: json!({"execution_optimistic": false, "finalized": true, "data": blobs}),
                    ssz: Some(ssz),
                    version: None,
                })
            }
            ["eth", "v1", "beacon", "light_client", rest @ ..] => self.light_client(rest, query),
            ["eth", "v1", "debug", "fork_choice"] => answer(json!({
                "justified_checkpoint": checkpoint(JUSTIFIED),
                "finalized_checkpoint": checkpoint(FINALIZED),
                "fork_choice_nodes": [{"slot": HEAD.to_string(), "block_root": block_root(HEAD)}],
            })),
            ["eth", "v2", "debug", "beacon", "heads"] => answer(json!({"data": [
                {"root": block_root(HEAD), "slot": HEAD.to_string(), "execution_optimistic": false}
            ]})),
            _ => None,
        }
    }

    fn state_route(
        &self,
        method: &Method,
        slot: u64,
        rest: &[&str],
        query: &BTreeMap<String, String>,
        body: &Value,
    ) -> Option<Answer> {
        let epoch = slot / SLOTS_PER_EPOCH;
        let finalized = slot <= FINALIZED;
        match rest {
            ["root"] => answer(
                json!({"execution_optimistic": false, "finalized": finalized, "data": {"root": state_root(slot)}}),
            ),
            ["fork"] => answer(
                json!({"execution_optimistic": false, "finalized": finalized, "data": {
                "previous_version": "0x05000000", "current_version": "0x06000000", "epoch": "0"}}),
            ),
            ["finality_checkpoints"] => answer(
                json!({"execution_optimistic": false, "finalized": finalized, "data": {
                    "previous_justified": checkpoint(JUSTIFIED - SLOTS_PER_EPOCH),
                    "current_justified": checkpoint(JUSTIFIED),
                    "finalized": {
                        "epoch": (self.finalized_slot() / SLOTS_PER_EPOCH).to_string(),
                        "root": block_root(block_at_or_before(self.finalized_slot())),
                    },
                }}),
            ),
            ["randao"] => answer(
                json!({"execution_optimistic": false, "finalized": finalized, "data": {"randao": root("randao", epoch)}}),
            ),
            ["validators"] => {
                let total = ACTIVE + PENDING + EXITED;
                let statuses: Option<Vec<String>> = query
                    .get("status")
                    .map(|s| s.split(',').map(str::to_string).collect())
                    .or_else(|| {
                        body.get("statuses")?.as_array().map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                    });
                let indices: Vec<u64> = match Self::ids_from(query, body) {
                    Some(ids) if method == Method::POST || query.contains_key("id") => ids
                        .iter()
                        .filter_map(|id| self.resolve_validator(id))
                        .collect(),
                    _ => (0..total).collect(),
                };
                let data: Vec<Value> = indices
                    .into_iter()
                    .filter(|i| {
                        statuses.as_ref().is_none_or(|wanted| {
                            let status = status_of(*i);
                            wanted
                                .iter()
                                .any(|w| status.starts_with(w.as_str()) || status == w)
                        })
                    })
                    .map(|i| self.validator(i))
                    .collect();
                answer(json!({"execution_optimistic": false, "finalized": finalized, "data": data}))
            }
            ["validators", id] => {
                let index = self.resolve_validator(id)?;
                answer(
                    json!({"execution_optimistic": false, "finalized": finalized, "data": self.validator(index)}),
                )
            }
            ["validator_balances"] => {
                let total = ACTIVE + PENDING + EXITED;
                let indices: Vec<u64> = match Self::ids_from(query, body) {
                    Some(ids) if method == Method::POST || query.contains_key("id") => ids
                        .iter()
                        .filter_map(|id| self.resolve_validator(id))
                        .collect(),
                    _ => (0..total).collect(),
                };
                let data: Vec<Value> = indices
                    .iter()
                    .map(|i| json!({"index": i.to_string(), "balance": (32_000_000_000u64 + i).to_string()}))
                    .collect();
                let mut ssz = Vec::new();
                for i in &indices {
                    ssz.extend_from_slice(&i.to_le_bytes());
                    ssz.extend_from_slice(&(32_000_000_000u64 + i).to_le_bytes());
                }
                Some(Answer {
                    json: json!({"execution_optimistic": false, "finalized": finalized, "data": data}),
                    ssz: Some(ssz),
                    version: None,
                })
            }
            ["committees"] => {
                let epoch: u64 = query
                    .get("epoch")
                    .and_then(|e| e.parse().ok())
                    .unwrap_or(epoch);
                let mut data = Vec::new();
                for slot in epoch * SLOTS_PER_EPOCH..(epoch + 1) * SLOTS_PER_EPOCH {
                    for index in 0..2u64 {
                        if query.get("slot").is_some_and(|s| *s != slot.to_string())
                            || query.get("index").is_some_and(|i| *i != index.to_string())
                        {
                            continue;
                        }
                        let members: Vec<String> = (0..4)
                            .map(|k| ((slot * 8 + index * 4 + k) % ACTIVE).to_string())
                            .collect();
                        data.push(json!({"index": index.to_string(), "slot": slot.to_string(), "validators": members}));
                    }
                }
                answer(json!({"execution_optimistic": false, "finalized": finalized, "data": data}))
            }
            ["sync_committees"] => {
                let members: Vec<String> = self.sync_seats().iter().map(u64::to_string).collect();
                answer(
                    json!({"execution_optimistic": false, "finalized": finalized, "data": {
                    "validators": members, "validator_aggregates": [members]}}),
                )
            }
            _ => None,
        }
    }
}
