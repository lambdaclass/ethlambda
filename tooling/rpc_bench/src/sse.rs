//! `sse`: Beacon API event-stream fan-out and head-of-line blocking.
//!
//! For each subscriber count, opens that many `/eth/v1/events` streams (each on its own
//! HTTP/1.1 connection, or multiplexed on shared `h2c` connections), reads them for the
//! run's duration, and correlates what arrived:
//! - **fan-out skew**: for each event, the time from its first to its last arrival
//!   across the subscribers that read promptly;
//! - **slot-start latency**: for `head`, `block` and light client update events, the
//!   first arrival minus the start of the event's slot (a light client update's is its
//!   signature slot, the slot of the block that carried it);
//! - **missing events**: events some subscriber never received;
//! - **slow readers**: subscribers that stop reading for `--stall` every
//!   `--stall-every`, to see whether a stalled reader holds the others back
//!   (head-of-line blocking) and whether the node reports dropping its messages.
//!
//! Optionally an open-loop REST load from a workload runs at the same time, on its own
//! connections or (`--share-connections`, HTTP/2 only) multiplexed with the streams.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::header::{self, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::beacon::{self, BeaconClient, ChainClock, EVENT_STREAM, parse_u64};
use crate::bench::{self, LoadConfig, Picker, PreparedMix, StepReport};
use crate::cl_metrics::{Isolation, Monitor, MonitorArgs};
use crate::cli::{deadline, parse_count, parse_duration, parse_rate, unix_now, unix_now_ms};
use crate::report;
use crate::schedule::Arrival;
use crate::stats::{LatencySummary, new_histogram};
use crate::transport::{Endpoint, SharedH2, TransportKind, media_type_is};
use crate::workload::{MixWeights, Profile, StateIdMode, Workload};

#[derive(Debug, Clone, clap::Args)]
pub struct SseArgs {
    /// Beacon API base URL.
    #[arg(long, default_value = "http://127.0.0.1:5052")]
    pub url: String,
    #[arg(long, value_delimiter = ',', default_value = "head,block,attestation")]
    pub topics: Vec<String>,
    /// Subscriber counts, one run each.
    #[arg(long, value_parser = parse_count, value_delimiter = ',', default_value = "1,16,32,64")]
    pub subscribers: Vec<usize>,
    /// Length of each run (64 mainnet slots by default).
    #[arg(long, value_parser = parse_duration, default_value = "768s")]
    pub duration: Duration,
    #[arg(long, value_enum, default_value_t = TransportKind::Http1)]
    pub transport: TransportKind,
    /// HTTP/2 connections the subscribers share.
    #[arg(long, value_parser = parse_count, default_value = "1")]
    pub h2_connections: usize,
    /// Subscribers (out of each count) that stall periodically.
    #[arg(long, default_value_t = 0)]
    pub slow_readers: usize,
    /// How long a slow reader stops reading each time.
    #[arg(long, value_parser = parse_duration, default_value = "2s")]
    pub stall: Duration,
    /// How often a slow reader stalls.
    #[arg(long, value_parser = parse_duration, default_value = "6s")]
    pub stall_every: Duration,
    /// Events first seen this early in a run are not correlated (subscriptions settle).
    #[arg(long, value_parser = parse_duration, default_value = "3s")]
    pub warmup: Duration,
    /// Events first seen this late in a run are not correlated (they may still be in
    /// flight to other subscribers).
    #[arg(long, value_parser = parse_duration, default_value = "3s")]
    pub tail: Duration,
    /// Workload for a concurrent REST load.
    #[arg(long)]
    pub background_workload: Option<PathBuf>,
    /// Mix the background load runs.
    #[arg(long, value_enum, default_value_t = Profile::Staking)]
    pub background_profile: Profile,
    /// Background load rate, requests per second.
    #[arg(long, value_parser = parse_rate, default_value = "100")]
    pub background_rate: f64,
    #[arg(long, value_parser = parse_count, default_value = "64")]
    pub background_connections: usize,
    #[arg(long, value_parser = parse_count, default_value = "16")]
    pub background_h2_streams: usize,
    /// Multiplex the background load on the subscribers' HTTP/2 connections.
    #[arg(long)]
    pub share_connections: bool,
    #[command(flatten)]
    pub monitor: MonitorArgs,
    #[arg(long, default_value_t = 42)]
    pub seed: u64,
    #[arg(long)]
    pub report: PathBuf,
}

/// One item of an event stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseItem {
    Event { event: String, data: String },
    Comment(String),
}

/// Incremental parser for `text/event-stream`: feed it chunks as they arrive, split
/// anywhere, with `\n`, `\r\n` or `\r` line ends.
#[derive(Debug, Default)]
pub struct SseParser {
    line: Vec<u8>,
    skip_lf: bool,
    event: String,
    data: String,
    has_data: bool,
}

impl SseParser {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseItem> {
        let mut items = Vec::new();
        for &byte in chunk {
            match byte {
                b'\n' if self.skip_lf => self.skip_lf = false,
                b'\n' | b'\r' => {
                    self.skip_lf = byte == b'\r';
                    let line = std::mem::take(&mut self.line);
                    if let Some(item) = self.line_done(&line) {
                        items.push(item);
                    }
                }
                other => {
                    self.skip_lf = false;
                    self.line.push(other);
                }
            }
        }
        items
    }

    fn line_done(&mut self, line: &[u8]) -> Option<SseItem> {
        let line = String::from_utf8_lossy(line);
        if line.is_empty() {
            let event = std::mem::take(&mut self.event);
            let mut data = std::mem::take(&mut self.data);
            if !std::mem::take(&mut self.has_data) {
                return None;
            }
            if data.ends_with('\n') {
                data.pop();
            }
            let event = if event.is_empty() {
                "message".to_string()
            } else {
                event
            };
            return Some(SseItem::Event { event, data });
        }
        if let Some(comment) = line.strip_prefix(':') {
            return Some(SseItem::Comment(comment.trim_start().to_string()));
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line.as_ref(), ""),
        };
        match field {
            "event" => self.event = value.to_string(),
            "data" => {
                self.data.push_str(value);
                self.data.push('\n');
                self.has_data = true;
            }
            _ => {}
        }
        None
    }
}

/// The number in a node's "dropped N messages" comment, if it is one.
pub fn dropped_count(comment: &str) -> Option<u64> {
    let lower = comment.to_ascii_lowercase();
    let at = lower.find("dropped")?;
    lower[at + "dropped".len()..]
        .split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
}

/// Topics whose events say which slot they belong to, so their latency from the start of
/// that slot means something.
const SLOT_START_TOPICS: &[&str] = &[
    "head",
    "block",
    "light_client_finality_update",
    "light_client_optimistic_update",
];

/// The slot of a light client update event (`{"version": ..., "data": <update>}`): the
/// one its sync aggregate was made in, or that of the header it attests to.
fn light_client_slot(payload: &Value) -> Option<u64> {
    let update = &payload["data"];
    parse_u64(&update["signature_slot"])
        .or_else(|| parse_u64(&update["attested_header"]["beacon"]["slot"]))
}

/// The identity of an event across subscribers, and its slot when it has one.
pub fn event_key(topic: &str, data: &str) -> (String, Option<u64>) {
    let Ok(value) = serde_json::from_str::<Value>(data) else {
        return (format!("raw:{}", beacon::sha256_hex(data.as_bytes())), None);
    };
    let slot = match topic {
        "light_client_finality_update" | "light_client_optimistic_update" => {
            light_client_slot(&value)
        }
        _ => parse_u64(&value["slot"]).or_else(|| parse_u64(&value["data"]["slot"])),
    };
    let key = match (topic, value["block"].as_str()) {
        ("head" | "block", Some(root)) => root.to_string(),
        _ => beacon::sha256_hex(beacon::canonical(&value).as_bytes()),
    };
    (key, slot)
}

#[derive(Debug, Clone)]
pub struct EventArrival {
    pub topic: String,
    pub key: String,
    pub slot: Option<u64>,
    pub at: Instant,
    pub unix_ms: u64,
}

/// How a subscriber's stream ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StreamEnd {
    /// The run ended it (or it never opened; see [`SubscriberLog::status`]).
    #[default]
    Stopped,
    /// The node closed it, or it broke, while the run was still going.
    ClosedEarly,
}

#[derive(Debug, Clone, Default)]
pub struct SubscriberLog {
    pub slow: bool,
    pub status: Option<u16>,
    pub arrivals: Vec<EventArrival>,
    pub comments: u64,
    pub dropped_reported: u64,
    pub bytes: u64,
    pub end: StreamEnd,
    pub error: Option<String>,
}

impl SubscriberLog {
    fn connected(&self) -> bool {
        self.status == Some(200)
    }
}

/// `min`, `p50`, `p99` and `max` of signed millisecond values.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Spread {
    pub min: i64,
    pub p50: i64,
    pub p99: i64,
    pub max: i64,
}

impl Spread {
    pub fn of(mut values: Vec<i64>) -> Option<Self> {
        if values.is_empty() {
            return None;
        }
        values.sort_unstable();
        let at = |q: f64| values[((values.len() - 1) as f64 * q).round() as usize];
        Some(Self {
            min: values[0],
            p50: at(0.5),
            p99: at(0.99),
            max: values[values.len() - 1],
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TopicReport {
    pub topic: String,
    /// Distinct events correlated (first seen inside the measured window).
    pub events: usize,
    /// First-to-last arrival across prompt subscribers, per event.
    pub skew_us: LatencySummary,
    /// First arrival minus the start of the event's slot, in milliseconds.
    pub slot_start_ms: Option<Spread>,
    /// Event deliveries prompt subscribers never got.
    pub missing_clean: u64,
    /// Event deliveries slow readers never got.
    pub missing_slow: u64,
    /// Received over expected deliveries, for prompt subscribers.
    pub delivered_clean: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SseRun {
    pub subscribers: usize,
    pub slow_readers: usize,
    pub transport: TransportKind,
    /// `none`, `separate` or `shared` background load.
    pub interference: String,
    pub connected: usize,
    /// Subscriptions answered with something other than 200, by status.
    pub rejected: BTreeMap<u16, u64>,
    pub duration_s: f64,
    pub started_at_unix: u64,
    pub topics: Vec<TopicReport>,
    pub comments: u64,
    /// Messages the node said it dropped for lagging subscribers.
    pub dropped_reported: u64,
    /// Streams the node closed (or that broke) before the run ended them.
    #[serde(default)]
    pub closed_early: usize,
    pub bytes: u64,
    pub background: Option<StepReport>,
    pub isolation: Option<Isolation>,
    pub errors: Vec<String>,
}

/// What an event-stream run's numbers depend on besides its subscriber count, slow
/// readers, transport, topics and duration: recorded so two reports compare only like
/// for like.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SseSettings {
    pub warmup_s: f64,
    pub tail_s: f64,
    pub stall_s: f64,
    pub stall_every_s: f64,
    pub h2_connections: usize,
    pub background: Option<BackgroundSettings>,
}

/// The concurrent REST load of an event-stream run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackgroundSettings {
    /// The background workload's corpus hash.
    pub corpus_hash: String,
    pub state_id_mode: StateIdMode,
    pub profile: Profile,
    pub rate: f64,
    pub connections: usize,
    pub h2_streams: usize,
    /// Multiplexed on the subscribers' HTTP/2 connections.
    pub shared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SseReport {
    pub kind: String,
    pub tool_version: String,
    pub url: String,
    pub transport: TransportKind,
    pub topics: Vec<String>,
    pub started_at_unix: u64,
    pub finished_at_unix: u64,
    /// `None` in reports written before the settings were recorded, which therefore
    /// never pair.
    #[serde(default)]
    pub settings: Option<SseSettings>,
    pub runs: Vec<SseRun>,
}

/// One event across subscribers: its first arrival (monotonic and Unix ms), its slot,
/// and each subscriber's arrival.
type Correlated = (Instant, u64, Option<u64>, Vec<Option<Instant>>);

/// Correlates every subscriber's arrivals for one topic.
pub fn correlate(
    topic: &str,
    logs: &[SubscriberLog],
    window: (Instant, Instant),
    clock: Option<&ChainClock>,
) -> TopicReport {
    // key -> (first arrival over all subscribers, slot, per-subscriber arrival)
    let mut events: HashMap<&str, Correlated> = HashMap::new();
    for (i, log) in logs.iter().enumerate() {
        for arrival in log.arrivals.iter().filter(|a| a.topic == topic) {
            let entry = events.entry(arrival.key.as_str()).or_insert_with(|| {
                (
                    arrival.at,
                    arrival.unix_ms,
                    arrival.slot,
                    vec![None; logs.len()],
                )
            });
            if arrival.at < entry.0 {
                entry.0 = arrival.at;
                entry.1 = arrival.unix_ms;
            }
            if entry.3[i].is_none() {
                entry.3[i] = Some(arrival.at);
            }
        }
    }
    let clean: Vec<usize> = (0..logs.len())
        .filter(|&i| logs[i].connected() && !logs[i].slow)
        .collect();
    let slow: Vec<usize> = (0..logs.len())
        .filter(|&i| logs[i].connected() && logs[i].slow)
        .collect();
    let mut skew = new_histogram();
    let mut slot_start = Vec::new();
    let mut report = TopicReport {
        topic: topic.to_string(),
        ..TopicReport::default()
    };
    let mut delivered = 0u64;
    for (first, first_unix_ms, slot, per) in events.values() {
        if *first < window.0 || *first > window.1 {
            continue;
        }
        report.events += 1;
        let got: Vec<Instant> = clean.iter().filter_map(|&i| per[i]).collect();
        delivered += got.len() as u64;
        report.missing_clean += (clean.len() - got.len()) as u64;
        report.missing_slow += slow.iter().filter(|&&i| per[i].is_none()).count() as u64;
        if let (Some(lo), Some(hi)) = (got.iter().min(), got.iter().max()) {
            skew.saturating_record(
                u64::try_from((*hi - *lo).as_micros())
                    .unwrap_or(u64::MAX)
                    .max(1),
            );
        }
        if let (Some(slot), Some(clock)) = (slot, clock)
            && SLOT_START_TOPICS.contains(&topic)
            // Signed, and wide enough for any two `u64`s: a slot a node made up can sit
            // anywhere, and its latency is left out rather than wrapped.
            && let Ok(latency) = i64::try_from(
                i128::from(*first_unix_ms) - i128::from(clock.slot_start_ms(*slot)),
            )
        {
            slot_start.push(latency);
        }
    }
    report.skew_us = LatencySummary::of(&skew);
    report.slot_start_ms = Spread::of(slot_start);
    let expected = report.events as u64 * clean.len() as u64;
    report.delivered_clean = if expected == 0 {
        0.0
    } else {
        delivered as f64 / expected as f64
    };
    report
}

enum Sender {
    Http1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    Http2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

/// How a subscriber reaches the node.
#[derive(Clone)]
enum Link {
    Http1(Arc<Endpoint>),
    Http2(SharedH2),
}

struct Subscription {
    link: Link,
    authority: String,
    path: String,
    slow: bool,
    stall: Duration,
    stall_every: Duration,
}

/// The longest the HTTP/2 connections an event-stream run shares may take to open.
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs `work` until it finishes or `stop` is set (or its sender dropped), whichever
/// comes first; `None` when the run stopped it.
async fn until_stopped<T>(
    stop: &mut watch::Receiver<bool>,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        done = work => Some(done),
        _ = stop.wait_for(|stopped| *stopped) => None,
    }
}

/// Opens one subscription and reads it until the run ends. Every step gives way to the
/// end of the run: connecting, the HTTP handshake, waiting for the response head,
/// reading an error body, reading the stream and stalling, so a subscriber never
/// outlives its run; what it logged until then is kept.
async fn subscribe(sub: Subscription, mut stop: watch::Receiver<bool>) -> SubscriberLog {
    let mut log = SubscriberLog {
        slow: sub.slow,
        ..SubscriberLog::default()
    };
    let accept = HeaderValue::from_static(EVENT_STREAM);
    let opening = async {
        let (mut sender, request) = match &sub.link {
            Link::Http1(endpoint) => {
                let request = Request::get(sub.path.as_str())
                    .header(header::HOST, sub.authority.as_str())
                    .header(header::ACCEPT, accept)
                    .body(Full::new(Bytes::new()))?;
                (Sender::Http1(endpoint.connect_http1().await?), request)
            }
            Link::Http2(shared) => {
                let request = Request::get(format!("http://{}{}", sub.authority, sub.path))
                    .header(header::ACCEPT, accept)
                    .body(Full::new(Bytes::new()))?;
                (Sender::Http2(shared.sender().await), request)
            }
        };
        let response = match &mut sender {
            Sender::Http1(sender) => {
                sender.ready().await?;
                sender.send_request(request).await?
            }
            Sender::Http2(sender) => {
                sender.ready().await?;
                sender.send_request(request).await?
            }
        };
        // An HTTP/1.1 connection lives as long as its sender.
        Ok::<_, anyhow::Error>((response, sender))
    };
    let (response, _sender) = match until_stopped(&mut stop, opening).await {
        Some(Ok(pair)) => pair,
        Some(Err(e)) => {
            log.error = Some(format!("connect: {e:#}"));
            return log;
        }
        None => {
            log.error = Some("the run ended before the stream opened".to_string());
            return log;
        }
    };
    let status = response.status().as_u16();
    log.status = Some(status);
    if status != 200 {
        let body = until_stopped(&mut stop, response.into_body().collect())
            .await
            .and_then(Result::ok)
            .map(|collected| collected.to_bytes())
            .unwrap_or_default();
        log.error = Some(format!("HTTP {status}: {}", beacon::error_summary(&body)));
        return log;
    }
    if !media_type_is(response.headers().get(header::CONTENT_TYPE), EVENT_STREAM) {
        log.error = Some("the stream is not text/event-stream".to_string());
        log.status = None;
        return log;
    }
    let mut body = response.into_body();
    let mut parser = SseParser::default();
    let mut last_stall = Instant::now();
    loop {
        let Some(frame) = until_stopped(&mut stop, body.frame()).await else {
            break;
        };
        // An end the run did not ask for is reported, not taken for the run's own end.
        let early = !*stop.borrow();
        let frame = match frame {
            Some(Ok(frame)) => frame,
            Some(Err(e)) => {
                if early {
                    log.end = StreamEnd::ClosedEarly;
                    log.error = Some(format!("stream error before the run ended: {e}"));
                }
                break;
            }
            None => {
                if early {
                    log.end = StreamEnd::ClosedEarly;
                    log.error = Some("the node closed the stream before the run ended".to_string());
                }
                break;
            }
        };
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        let at = Instant::now();
        let unix_ms = unix_now_ms();
        log.bytes += chunk.len() as u64;
        for item in parser.push(&chunk) {
            match item {
                SseItem::Event { event, data } => {
                    let (key, slot) = event_key(&event, &data);
                    log.arrivals.push(EventArrival {
                        topic: event,
                        key,
                        slot,
                        at,
                        unix_ms,
                    });
                }
                SseItem::Comment(comment) => {
                    log.comments += 1;
                    log.dropped_reported += dropped_count(&comment).unwrap_or(0);
                }
            }
        }
        if sub.slow && at.saturating_duration_since(last_stall) >= sub.stall_every {
            if until_stopped(&mut stop, tokio::time::sleep(sub.stall))
                .await
                .is_none()
            {
                break;
            }
            last_stall = Instant::now();
        }
    }
    log
}

/// The background workload of an event-stream run, kept across its runs.
struct Background {
    client: BeaconClient,
    workload: Workload,
    weights: Vec<(String, f64)>,
    settings: BackgroundSettings,
}

pub async fn run(args: SseArgs) -> Result<SseReport> {
    ensure!(
        !args.topics.is_empty(),
        "--topics must name at least one topic"
    );
    ensure!(
        !args.share_connections || args.transport == TransportKind::Http2,
        "--share-connections needs --transport http2"
    );
    let client = BeaconClient::new(&args.url, Duration::from_secs(60))?;
    let clock = ChainClock::fetch(&client)
        .await
        .context("reading the chain clock")?;
    let endpoint = Arc::new(Endpoint::new(args.transport, &args.url)?);
    let monitor = args.monitor.monitor(client.clone());
    let mut background = match &args.background_workload {
        Some(dir) => {
            let workload = Workload::load(dir)?;
            // The same gate `bench` applies: a workload of another chain would only
            // measure errors.
            bench::check_genesis(&client, &workload)
                .await
                .context("checking --background-workload against the node")?;
            let weights = MixWeights::validated(MixWeights::of_profile(args.background_profile))?;
            let settings = BackgroundSettings {
                corpus_hash: workload.meta.corpus_hash.clone(),
                state_id_mode: workload.meta.state_id_mode,
                profile: args.background_profile,
                rate: args.background_rate,
                connections: args.background_connections,
                h2_streams: args.background_h2_streams,
                shared: args.share_connections,
            };
            Some(Background {
                client: client.clone(),
                workload,
                weights,
                settings,
            })
        }
        None => None,
    };
    let settings = SseSettings {
        warmup_s: args.warmup.as_secs_f64(),
        tail_s: args.tail.as_secs_f64(),
        stall_s: args.stall.as_secs_f64(),
        stall_every_s: args.stall_every.as_secs_f64(),
        h2_connections: args.h2_connections,
        background: background.as_ref().map(|b| b.settings.clone()),
    };
    let topics = args.topics.join(",");
    let path = format!("/eth/v1/events?topics={topics}");
    let started_at_unix = unix_now();
    let mut runs = Vec::new();
    for &subscribers in &args.subscribers {
        let run = run_one(
            &args,
            &clock,
            &endpoint,
            &monitor,
            background.as_mut(),
            &path,
            subscribers,
        )
        .await?;
        eprintln!("{}", report::sse_run_line(&run));
        runs.push(run);
    }
    let report = SseReport {
        kind: "sse".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        url: endpoint.describe().to_string(),
        transport: args.transport,
        topics: args.topics.clone(),
        started_at_unix,
        finished_at_unix: unix_now(),
        settings: Some(settings),
        runs,
    };
    report::write_json(&args.report, &report)?;
    println!("{}", report::sse_markdown(&report));
    eprintln!("report written to {}", args.report.display());
    Ok(report)
}

/// The background load of one run, ready to start with the streams.
struct BackgroundRun {
    config: LoadConfig,
    callers: Vec<crate::transport::Caller>,
    mix: PreparedMix,
    picker: Picker,
}

/// Prepares one run's background load: the mix rebuilt and resolved (as `bench mix`
/// does), its connections open. A frozen profile that lost a weighted target is still
/// run, and its step is marked not eligible afterwards; with no usable target at all, or
/// connections that do not open, the run has no background load and says why.
async fn prepare_background(
    args: &SseArgs,
    clock: &ChainClock,
    endpoint: &Arc<Endpoint>,
    shared: &[SharedH2],
    background: &mut Background,
) -> Result<Result<BackgroundRun, String>> {
    let mix = bench::prepare_mix(
        &background.client,
        &mut background.workload,
        &background.weights,
        false,
    )
    .await?;
    let Some((picker, _)) = &mix.resolved else {
        return Ok(Err(format!(
            "background load not run: no target of the {} mix has a usable request ({})",
            args.background_profile.as_str(),
            mix.missing.join(", ")
        )));
    };
    let picker = picker.clone();
    let config = LoadConfig {
        endpoint: endpoint.clone(),
        connections: args.background_connections,
        h2_streams: args.background_h2_streams,
        timeout: Duration::from_secs(30),
        drain_timeout: Duration::from_secs(5),
        arrival: Arrival::Constant,
        verify_parity: false,
        clock: Some(*clock),
        shared_h2: args.share_connections.then(|| shared.to_vec()),
    };
    // A load that cannot connect costs this run its background, as a failed load does,
    // not the whole command and the runs already measured.
    let callers = match bench::open_callers(&config).await {
        Ok(callers) => callers,
        Err(e) => return Ok(Err(format!("background load failed: {e:#}"))),
    };
    Ok(Ok(BackgroundRun {
        config,
        callers,
        mix,
        picker,
    }))
}

/// The background step's report, with what the run's preparation found.
fn background_step(
    args: &SseArgs,
    clock: &ChainClock,
    started_at_unix: u64,
    mix: PreparedMix,
    outcome: &bench::RunOutcome,
) -> StepReport {
    let mut step = bench::step_report(
        &format!("background:{}", args.background_profile.as_str()),
        None,
        args.background_rate,
        started_at_unix,
        None,
        &mix.pools,
        outcome,
        None,
    );
    step.mix = mix.resolved.map(|(_, identity)| identity);
    step.notes = mix.notes;
    if !mix.missing.is_empty() {
        // A named profile is frozen: renormalizing around a lost target would measure
        // another mix under its name.
        let reason = format!(
            "frozen mix targets without a usable request: {}",
            mix.missing.join(", ")
        );
        step.eligibility.eligible = false;
        step.eligibility.reasons.push(reason.clone());
        step.notes.push(reason);
    }
    let epoch = Duration::from_millis(clock.slot_duration_ms.saturating_mul(clock.slots_per_epoch));
    if !mix.refreshed.is_empty() && args.duration > epoch {
        step.notes.push(format!(
            "{} rebuilt once, right before the run; over a run longer than an epoch their \
             requests can go stale, which shows as errors",
            mix.refreshed.join(", ")
        ));
    }
    step
}

#[allow(clippy::too_many_arguments)]
async fn run_one(
    args: &SseArgs,
    clock: &ChainClock,
    endpoint: &Arc<Endpoint>,
    monitor: &Monitor,
    background: Option<&mut Background>,
    path: &str,
    subscribers: usize,
) -> Result<SseRun> {
    let mut errors = Vec::new();
    let shared: Vec<SharedH2> = match args.transport {
        TransportKind::Http2 => {
            let mut connecting = JoinSet::new();
            for _ in 0..args.h2_connections {
                connecting.spawn(SharedH2::connect(endpoint.clone()));
            }
            let setup = deadline(Instant::now(), SETUP_TIMEOUT)?;
            bench::join_all_until(connecting, setup, "the event streams' HTTP/2 connections")
                .await?
        }
        TransportKind::Http1 => Vec::new(),
    };
    let interference = match (&background, args.share_connections) {
        (None, _) => "none",
        (Some(_), false) => "separate",
        (Some(_), true) => "shared",
    };
    // Everything the background load needs is ready before the window opens, so it and
    // the streams start together.
    let prepared = match background {
        Some(background) => {
            match prepare_background(args, clock, endpoint, &shared, background).await? {
                Ok(run) => Some(run),
                Err(reason) => {
                    eprintln!("{reason}");
                    errors.push(reason);
                    None
                }
            }
        }
        None => None,
    };
    let before = monitor.scrape().await;
    let (stop, stopped) = watch::channel(false);
    // At least one subscriber always reads promptly, or there is nothing to measure the
    // others against.
    let slow_readers = args.slow_readers.min(subscribers.saturating_sub(1));
    // The window both the streams and the background load cover.
    let start = deadline(Instant::now(), bench::SCHEDULE_LEAD)?;
    let end_at = deadline(start, args.duration)?;
    let started_at_unix = unix_now();
    let mut handles = Vec::with_capacity(subscribers);
    for i in 0..subscribers {
        let link = match args.transport {
            TransportKind::Http1 => Link::Http1(endpoint.clone()),
            TransportKind::Http2 => Link::Http2(shared[i % shared.len()].clone()),
        };
        // The last subscribers are the slow ones.
        let subscription = Subscription {
            link,
            authority: endpoint.authority().to_string(),
            path: path.to_string(),
            slow: i >= subscribers - slow_readers,
            stall: args.stall,
            stall_every: args.stall_every,
        };
        handles.push(tokio::spawn(subscribe(subscription, stopped.clone())));
    }
    let background_task = prepared.map(|run| {
        let duration = args.duration;
        let rate = args.background_rate;
        let seed = args.seed;
        tokio::spawn(async move {
            let BackgroundRun {
                config,
                callers,
                mix,
                picker,
            } = run;
            let outcome = bench::run_open_loop_at(
                &config,
                callers,
                mix.pools.clone(),
                &picker,
                rate,
                duration,
                seed,
                start,
            )
            .await;
            (outcome, mix)
        })
    });

    tokio::time::sleep_until(end_at).await;
    let end = Instant::now();
    let _ = stop.send(true);
    let mut logs = Vec::with_capacity(subscribers);
    for handle in handles {
        match handle.await {
            Ok(log) => logs.push(log),
            Err(e) => errors.push(format!("subscriber task failed: {e}")),
        }
    }
    let background = match background_task {
        Some(task) => match task.await {
            Ok((Ok(outcome), mix)) => {
                Some(background_step(args, clock, started_at_unix, mix, &outcome))
            }
            Ok((Err(e), _)) => {
                errors.push(format!("background load failed: {e:#}"));
                None
            }
            Err(e) => {
                errors.push(format!("background task failed: {e}"));
                None
            }
        },
        None => None,
    };
    let isolation = Monitor::delta(&before, &monitor.scrape().await);
    let window = (
        start.checked_add(args.warmup).unwrap_or(end),
        end.checked_sub(args.tail).unwrap_or(start),
    );
    let topics = args
        .topics
        .iter()
        .map(|topic| correlate(topic, &logs, window, Some(clock)))
        .collect();
    let mut rejected = BTreeMap::new();
    for log in &logs {
        if let Some(status) = log.status.filter(|s| *s != 200) {
            *rejected.entry(status).or_insert(0) += 1;
        }
        if let Some(error) = &log.error
            && errors.len() < 10
            && !errors.contains(error)
        {
            errors.push(error.clone());
        }
    }
    Ok(SseRun {
        subscribers,
        slow_readers,
        transport: args.transport,
        interference: interference.to_string(),
        connected: logs.iter().filter(|l| l.connected()).count(),
        rejected,
        duration_s: args.duration.as_secs_f64(),
        started_at_unix,
        topics,
        comments: logs.iter().map(|l| l.comments).sum(),
        dropped_reported: logs.iter().map(|l| l.dropped_reported).sum(),
        closed_early: logs
            .iter()
            .filter(|l| l.end == StreamEnd::ClosedEarly)
            .count(),
        bytes: logs.iter().map(|l| l.bytes).sum(),
        background,
        isolation,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(chunks: &[&[u8]]) -> Vec<SseItem> {
        let mut parser = SseParser::default();
        chunks.iter().flat_map(|c| parser.push(c)).collect()
    }

    #[test]
    fn frames_split_anywhere_and_any_line_end() {
        let event = |e: &str, d: &str| SseItem::Event {
            event: e.to_string(),
            data: d.to_string(),
        };
        // axum's spelling (no space after the colon) and the spec's.
        let text =
            b"event:head\ndata:{\"slot\":\"1\"}\n\nevent: block\r\ndata: {\"slot\":\"2\"}\r\n\r\n";
        let whole = feed(&[text]);
        assert_eq!(
            whole,
            vec![
                event("head", "{\"slot\":\"1\"}"),
                event("block", "{\"slot\":\"2\"}")
            ]
        );
        // Every split point gives the same items, including between \r and \n.
        for at in 0..text.len() {
            let (a, b) = text.split_at(at);
            assert_eq!(feed(&[a, b]), whole, "split at {at}");
        }
        // Bare \r line ends, multi-line data, comments, id and retry fields.
        let items = feed(&[b": keep-alive\r\rid: 7\rretry: 10\revent: x\rdata: a\rdata:b\r\r"]);
        assert_eq!(
            items,
            vec![SseItem::Comment("keep-alive".into()), event("x", "a\nb")]
        );
        // No data: nothing dispatched; the event name does not leak into the next one.
        assert_eq!(
            feed(&[b"event: x\n\ndata: y\n\n"]),
            vec![event("message", "y")]
        );
        // An unterminated event waits for its blank line.
        let mut parser = SseParser::default();
        assert!(parser.push(b"event: head\ndata: {}\n").is_empty());
        assert_eq!(parser.push(b"\n"), vec![event("head", "{}")]);
    }

    #[test]
    fn dropped_comments_are_counted() {
        assert_eq!(dropped_count("error - dropped 17 messages"), Some(17));
        assert_eq!(dropped_count("Dropped 3"), Some(3));
        assert_eq!(dropped_count("keep-alive"), None);
        assert_eq!(dropped_count("dropped many"), None);
    }

    #[test]
    fn event_keys_use_the_block_root_or_the_payload_hash() {
        let root = format!("0x{}", "ab".repeat(32));
        let head = format!(r#"{{"slot":"10","block":"{root}","state":"0x00"}}"#);
        assert_eq!(event_key("head", &head), (root.clone(), Some(10)));
        let block = format!(r#"{{"block":"{root}","slot":"10","execution_optimistic":false}}"#);
        assert_eq!(event_key("block", &block).0, root);
        // Attestations: same payload, any key order, same key.
        let a = r#"{"aggregation_bits":"0x01","data":{"slot":"9","index":"0"},"signature":"0x02"}"#;
        let b = r#"{"signature":"0x02","data":{"index":"0","slot":"9"},"aggregation_bits":"0x01"}"#;
        assert_eq!(event_key("attestation", a), event_key("attestation", b));
        assert_eq!(event_key("attestation", a).1, Some(9));
        let c = r#"{"aggregation_bits":"0x03","data":{"slot":"9","index":"0"},"signature":"0x02"}"#;
        assert_ne!(event_key("attestation", a).0, event_key("attestation", c).0);
        // Light client updates are versioned, and name their slot inside `data`.
        let update = |signature_slot: &str| {
            format!(
                r#"{{"version":"fulu","data":{{"attested_header":{{"beacon":{{"slot":"70"}}}}{signature_slot}}}}}"#
            )
        };
        for topic in [
            "light_client_finality_update",
            "light_client_optimistic_update",
        ] {
            let signed = update(r#","signature_slot":"72""#);
            assert_eq!(event_key(topic, &signed).1, Some(72), "{topic}");
            // Without a signature slot, the attested header's.
            assert_eq!(event_key(topic, &update("")).1, Some(70), "{topic}");
            assert_ne!(event_key(topic, &signed).0, event_key(topic, &update("")).0);
            assert_eq!(event_key(topic, r#"{"version":"fulu","data":{}}"#).1, None);
        }
        // Another topic is not read that way.
        assert_eq!(
            event_key("head", &update(r#","signature_slot":"72""#)).1,
            None
        );
        assert!(event_key("head", "not json").0.starts_with("raw:"));
    }

    fn arrival(topic: &str, key: &str, slot: u64, at: Instant, unix_ms: u64) -> EventArrival {
        EventArrival {
            topic: topic.to_string(),
            key: key.to_string(),
            slot: Some(slot),
            at,
            unix_ms,
        }
    }

    #[test]
    fn correlation_measures_skew_missing_and_slot_start() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let clock = ChainClock {
            genesis_time: 1000,
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
        };
        let slot_start = |slot: u64| clock.slot_start_ms(slot);
        let mut a = SubscriberLog {
            status: Some(200),
            ..SubscriberLog::default()
        };
        let mut b = a.clone();
        let mut slow = a.clone();
        slow.slow = true;
        let rejected = SubscriberLog {
            status: Some(503),
            ..SubscriberLog::default()
        };
        // Event x: both prompt subscribers, 5 ms apart, 400 ms after its slot started.
        a.arrivals
            .push(arrival("head", "x", 5, t0 + ms(100), slot_start(5) + 400));
        b.arrivals
            .push(arrival("head", "x", 5, t0 + ms(105), slot_start(5) + 405));
        slow.arrivals
            .push(arrival("head", "x", 5, t0 + ms(2000), slot_start(5) + 2300));
        // Event y: only subscriber a; the slow reader missed it too.
        a.arrivals
            .push(arrival("head", "y", 6, t0 + ms(200), slot_start(6) + 900));
        // Event z: outside the window, not counted.
        b.arrivals
            .push(arrival("head", "z", 7, t0 + ms(5000), slot_start(7)));
        // Another topic is not mixed in.
        a.arrivals
            .push(arrival("block", "x", 5, t0 + ms(100), slot_start(5)));
        let logs = vec![a, b, slow, rejected];
        let report = correlate("head", &logs, (t0, t0 + ms(1000)), Some(&clock));
        assert_eq!(report.events, 2);
        assert_eq!(report.missing_clean, 1);
        assert_eq!(report.missing_slow, 1);
        assert!((report.delivered_clean - 0.75).abs() < 1e-12);
        assert_eq!(report.skew_us.count, 2);
        assert!(
            report.skew_us.max >= 4_990 && report.skew_us.max <= 5_010,
            "{}",
            report.skew_us.max
        );
        let spread = report.slot_start_ms.unwrap();
        assert_eq!((spread.min, spread.max), (400, 900));
        // Attestations have no slot-start latency.
        assert!(
            correlate("block", &logs, (t0, t0 + ms(1000)), Some(&clock))
                .slot_start_ms
                .is_some()
        );
        let mut lc = SubscriberLog {
            status: Some(200),
            ..SubscriberLog::default()
        };
        lc.arrivals.push(arrival(
            "light_client_optimistic_update",
            "u",
            8,
            t0 + ms(10),
            slot_start(8) + 650,
        ));
        let updates = correlate(
            "light_client_optimistic_update",
            &[lc],
            (t0, t0 + ms(1000)),
            Some(&clock),
        );
        assert_eq!(updates.slot_start_ms.unwrap().min, 650);
        let none = correlate("attestation", &logs, (t0, t0 + ms(1000)), Some(&clock));
        assert_eq!(none.events, 0);
        assert_eq!(none.delivered_clean, 0.0);
    }

    /// A one-connection HTTP/1.1 server: reads the request head, writes `reply`, then
    /// closes the connection or holds it open.
    async fn serve_once(
        reply: Vec<u8>,
        close: bool,
    ) -> (Arc<Endpoint>, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream.write_all(&reply).await;
            if !close {
                std::future::pending::<()>().await;
            }
        });
        let endpoint = Arc::new(Endpoint::new(TransportKind::Http1, &url).unwrap());
        (endpoint, task)
    }

    fn subscription(endpoint: &Arc<Endpoint>) -> Subscription {
        Subscription {
            link: Link::Http1(endpoint.clone()),
            authority: endpoint.authority().to_string(),
            path: "/eth/v1/events?topics=head".to_string(),
            slow: false,
            stall: Duration::from_secs(1),
            stall_every: Duration::from_secs(1),
        }
    }

    /// Subscribes, stops the run after `stop_after` (if any), and returns the log, which
    /// must come back within two seconds of the stop.
    async fn subscribe_and_stop(
        endpoint: &Arc<Endpoint>,
        stop_after: Option<Duration>,
    ) -> SubscriberLog {
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(subscribe(subscription(endpoint), stopped));
        if let Some(after) = stop_after {
            tokio::time::sleep(after).await;
            stop.send(true).unwrap();
        }
        let log = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the subscriber gives way to the end of the run")
            .unwrap();
        drop(stop);
        log
    }

    const STREAM_HEAD: &str =
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";

    fn chunk(text: &str) -> String {
        format!("{:x}\r\n{text}\r\n", text.len())
    }

    #[tokio::test]
    async fn a_subscriber_gives_way_to_the_end_of_the_run_at_every_step() {
        // The node never sends a response head.
        let (endpoint, server) = serve_once(Vec::new(), false).await;
        let log = subscribe_and_stop(&endpoint, Some(Duration::from_millis(200))).await;
        assert_eq!(log.status, None);
        assert_eq!(log.end, StreamEnd::Stopped);
        assert!(
            log.error
                .as_deref()
                .unwrap()
                .contains("before the stream opened"),
            "{:?}",
            log.error
        );
        server.abort();

        // The node refuses the subscription, but never finishes its error body.
        let refusal = b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\ncontent-length: 1000\r\n\r\n{\"code\":503".to_vec();
        let (endpoint, server) = serve_once(refusal, false).await;
        let log = subscribe_and_stop(&endpoint, Some(Duration::from_millis(200))).await;
        assert_eq!(log.status, Some(503));
        assert!(
            log.error.as_deref().unwrap().starts_with("HTTP 503"),
            "{:?}",
            log.error
        );
        server.abort();

        // An open stream the run ends: what arrived is kept, and nothing is wrong.
        let event = chunk("event: head\ndata: {\"slot\":\"1\",\"block\":\"0xab\"}\n\n");
        let (endpoint, server) =
            serve_once(format!("{STREAM_HEAD}{event}").into_bytes(), false).await;
        let log = subscribe_and_stop(&endpoint, Some(Duration::from_millis(300))).await;
        assert_eq!(log.status, Some(200));
        assert_eq!(log.arrivals.len(), 1);
        assert_eq!(log.end, StreamEnd::Stopped);
        assert_eq!(log.error, None);
        server.abort();
    }

    #[tokio::test]
    async fn a_stream_the_node_ends_early_is_reported_not_taken_for_the_runs_end() {
        let event = chunk("event: head\ndata: {\"slot\":\"1\",\"block\":\"0xab\"}\n\n");
        // A clean end of the body, then the connection closes.
        let (endpoint, server) =
            serve_once(format!("{STREAM_HEAD}{event}0\r\n\r\n").into_bytes(), true).await;
        let log = subscribe_and_stop(&endpoint, None).await;
        assert_eq!(log.status, Some(200));
        assert_eq!(log.arrivals.len(), 1, "what arrived before the end is kept");
        assert_eq!(log.end, StreamEnd::ClosedEarly);
        assert!(
            log.error
                .as_deref()
                .unwrap()
                .contains("before the run ended"),
            "{:?}",
            log.error
        );
        server.abort();
        // A connection dropped mid-body.
        let (endpoint, server) =
            serve_once(format!("{STREAM_HEAD}{event}").into_bytes(), true).await;
        let log = subscribe_and_stop(&endpoint, None).await;
        assert_eq!(log.end, StreamEnd::ClosedEarly);
        assert!(log.error.is_some());
        server.abort();
    }

    #[test]
    fn slot_start_latency_never_wraps() {
        let t0 = Instant::now();
        let clock = ChainClock {
            genesis_time: 1000,
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
        };
        let log = SubscriberLog {
            status: Some(200),
            arrivals: vec![
                // A slot so far ahead that its start saturates at `u64::MAX`.
                arrival("head", "far", u64::MAX, t0, 5),
                arrival("head", "near", 2, t0, clock.slot_start_ms(2) + 250),
            ],
            ..SubscriberLog::default()
        };
        let report = correlate("head", &[log], (t0, t0), Some(&clock));
        assert_eq!(report.events, 2);
        let spread = report.slot_start_ms.unwrap();
        // The unrepresentable latency is left out, not wrapped into a huge positive one.
        assert_eq!((spread.min, spread.max), (250, 250));
    }

    #[test]
    fn spreads() {
        assert_eq!(Spread::of(Vec::new()), None);
        let s = Spread::of(vec![5, -1, 3]).unwrap();
        assert_eq!((s.min, s.p50, s.max), (-1, 3, 5));
    }
}
