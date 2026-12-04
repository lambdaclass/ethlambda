//! Measurement events (`eth.telemetry/0.6`): the `pq` family and the `cl`
//! consensus-object family, plus operational Prometheus exporter-health
//! accounting (`EXPORTER_HEALTH.md`).
//!
//! Enabled solely via `--telemetry-events` (`pq` on `ethlambda beacon` and
//! `ethlambda validator`, `cl` on `ethlambda beacon`). Does not install a
//! `tracing` subscriber or forward application logs; hooks check an atomic
//! fast path and enqueue onto a bounded channel with `try_send` so collector
//! connectivity never blocks validator duties.

pub mod cl;
pub mod duty;
pub mod gossip;
pub mod hardware;
pub mod health;
pub mod otlp;
pub mod proof;
pub mod settings;
pub mod traffic;
pub mod waggle;

pub use health::{Counters, DropReason, FamilyCounters, LossReason};
pub use settings::{ExportSettings, Protocol};

use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};

use health::Health;
use otlp::{Exporter, QueuedEntry, build_resource, now_unix_ns, to_log_record};

pub const SCHEMA_VERSION: &str = "eth.telemetry/0.6";
pub const MAX_COUNT: u64 = (1_u64 << 53) - 1;
/// Every event this process can emit, in the order of the exporter-health
/// series and of the exporter's per-event request groups. The first
/// [`PQ_EVENT_COUNT`] are the `pq` family, the rest the `cl` family; each
/// family's context is its first entry.
pub const EVENT_NAMES: [&str; 16] = [
    "pq.context",
    "pq.aggregate_received",
    "pq.aggregate_processed",
    "pq.aggregate_publication",
    "pq.validation_batch",
    "pq.operation_admitted",
    "pq.operation_completed",
    "pq.duty_scheduled",
    "pq.duty_completed",
    "pq.aggregate_traffic",
    "pq.aggregate_receive_incomplete",
    "eth.cl.context",
    "eth.cl.object_publication",
    "eth.cl.object_received",
    "eth.cl.object_processed",
    "eth.cl.object_stage",
];

/// The budget a context record is checked against: a context is announced
/// once per process and describes every hook in words, so it is allowed more
/// than a per-event record ([`Config::max_record_bytes`]).
const MAX_CONTEXT_BYTES: usize = 262_144;

/// How many of [`EVENT_NAMES`] belong to the `pq` family.
pub const PQ_EVENT_COUNT: usize = 11;

/// The [`EVENT_NAMES`] index of a family's context event.
pub(crate) const PQ_CONTEXT_INDEX: usize = 0;
pub(crate) const CL_CONTEXT_INDEX: usize = PQ_EVENT_COUNT;

/// Whether event `index` of [`EVENT_NAMES`] is a `cl` family event.
pub(crate) const fn is_cl_index(index: usize) -> bool {
    index >= PQ_EVENT_COUNT
}

static GLOBAL: OnceLock<Arc<Recorder>> = OnceLock::new();
/// The `pq` family is enabled (its hooks emit).
static ENABLED: AtomicBool = AtomicBool::new(false);
/// The `cl` family is enabled (its hooks emit). See [`cl`].
static CL_ENABLED: AtomicBool = AtomicBool::new(false);

/// The event families a `--telemetry-events` value selects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Families {
    pub pq: bool,
    pub cl: bool,
}

impl Families {
    /// Parse a `--telemetry-events` value: a case-sensitive, comma-separated
    /// list of selectors with no whitespace, empty items or wildcards. A
    /// selector given twice is idempotent. `allowed` names the selectors this
    /// process implements; any other one, registered (`bandwidth`, or `cl` on
    /// a validator client) or not, is a configuration error, as a client that
    /// does not implement a family must refuse it.
    pub fn parse(value: &str, allowed: &[&str]) -> Result<Self, String> {
        let mut families = Self::default();
        for selector in value.split(',') {
            match selector {
                "pq" if allowed.contains(&"pq") => families.pq = true,
                "cl" if allowed.contains(&"cl") => families.cl = true,
                _ => {
                    return Err(format!(
                        "--telemetry-events accepts {} (comma-separated, case-sensitive, no whitespace or empty selectors)",
                        allowed.join(", ")
                    ));
                }
            }
        }
        Ok(families)
    }

    /// The canonical selector list for these families.
    pub fn as_str(self) -> &'static str {
        match (self.pq, self.cl) {
            (true, true) => "pq,cl",
            (true, false) => "pq",
            (false, true) => "cl",
            (false, false) => "",
        }
    }
}

/// Validate a validator client's `--telemetry-events` (`pq` is the one family
/// it emits: it publishes over HTTP and has no gossip stack, so it has no
/// `cl` hook to measure).
pub fn event_families(value: &str) -> Result<String, String> {
    Families::parse(value, &["pq"]).map(|f| f.as_str().to_owned())
}

/// Validate a beacon node's `--telemetry-events` (`pq`, `cl` or both).
pub fn beacon_event_families(value: &str) -> Result<String, String> {
    Families::parse(value, &["pq", "cl"]).map(|f| f.as_str().to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Production,
    Experiment,
    Replay,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Experiment => "experiment",
            Self::Replay => "replay",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Point {
    pub process_id: String,
    pub unix_ns: String,
    pub mono_ns: String,
}

impl Point {
    pub fn elapsed_ns_since(&self, earlier: &Self) -> Option<u64> {
        if self.process_id != earlier.process_id {
            return None;
        }
        self.mono_ns
            .parse::<u64>()
            .ok()?
            .checked_sub(earlier.mono_ns.parse().ok()?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub process_id: String,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub schema_version: String,
    pub event_name: String,
    pub node_id: String,
    pub service_name: String,
    pub process_id: String,
    pub event_seq: u64,
    pub context_id: String,
    pub timestamp_unix_ns: String,
    pub mode: Mode,
    pub data: Value,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub endpoint: String,
    pub node_id: String,
    pub service_name: String,
    /// The `pq.context` identity and payload.
    pub context_id: String,
    pub context_data: Value,
    /// Whether `pq.context` is announced: only when the `pq` family is on.
    pub pq_context: bool,
    /// The `eth.cl.context` identity and payload, when the `cl` family is on.
    pub cl_context: Option<(String, Value)>,
    pub settings: ExportSettings,
    pub queue_capacity: usize,
    pub batch_size: usize,
    pub max_record_bytes: usize,
    pub export_timeout: Duration,
    pub flush_interval: Duration,
}

impl Config {
    pub fn from_env(
        default_service_name: &str,
        context_id: impl Into<String>,
        context_data: Value,
    ) -> Result<Self, String> {
        Self::from_settings(
            ExportSettings::from_env(default_service_name)?,
            context_id,
            context_data,
        )
    }

    pub fn from_settings(
        settings: ExportSettings,
        context_id: impl Into<String>,
        context_data: Value,
    ) -> Result<Self, String> {
        let config = Self {
            endpoint: settings.endpoint.clone(),
            node_id: settings.node_id.clone(),
            service_name: settings.service_name.clone(),
            context_id: context_id.into(),
            context_data,
            pq_context: true,
            cl_context: None,
            export_timeout: settings.timeout,
            settings,
            queue_capacity: 2_048,
            batch_size: 32,
            max_record_bytes: 65_536,
            flush_interval: Duration::from_secs(1),
        };
        config.validate()?;
        Ok(config)
    }

    pub fn new_for_test(
        endpoint: impl Into<String>,
        protocol: Protocol,
        node_id: impl Into<String>,
        context_id: impl Into<String>,
        context_data: Value,
    ) -> Result<Self, String> {
        let settings = ExportSettings {
            endpoint: endpoint.into(),
            protocol,
            node_id: node_id.into(),
            service_name: "ethlambda-test".into(),
            resources: Default::default(),
            headers: Default::default(),
            gzip: false,
            timeout: Duration::from_secs(2),
            certificate: None,
            client_certificate: None,
            client_key: None,
            ignored_instance_id: false,
        };
        Self::from_settings(settings, context_id, context_data)
    }

    /// Announce `eth.cl.context` (`id`, `data`) too, so `cl` events can be
    /// emitted.
    pub fn with_cl_context(mut self, id: impl Into<String>, data: Value) -> Result<Self, String> {
        self.cl_context = Some((id.into(), data));
        self.validate()?;
        Ok(self)
    }

    /// Announce no `pq.context`: the `pq` family is off.
    pub fn without_pq_context(mut self) -> Result<Self, String> {
        self.pq_context = false;
        self.validate()?;
        Ok(self)
    }

    fn validate(&self) -> Result<(), String> {
        settings::validate_url(&self.endpoint, self.settings.protocol)?;
        let cl_context_invalid = self
            .cl_context
            .as_ref()
            .is_some_and(|(id, data)| id.is_empty() || *id == self.context_id || !data.is_object());
        if self.node_id.is_empty()
            || self.service_name.is_empty()
            || self.context_id.is_empty()
            || !self.context_data.is_object()
            || cl_context_invalid
            || (!self.pq_context && self.cl_context.is_none())
            || self.queue_capacity == 0
            || self.queue_capacity > 65_536
            || self.batch_size == 0
            || self.batch_size > 256
            || self.max_record_bytes == 0
            || self.max_record_bytes > 1_048_576
            || self.export_timeout.is_zero()
            || self.flush_interval.is_zero()
        {
            return Err("invalid measurement identity or bounded exporter configuration".into());
        }
        Ok(())
    }
}

pub struct Recorder {
    process_id: String,
    node_id: String,
    service_name: String,
    context_id: String,
    cl_context_id: Option<String>,
    families: Families,
    origin: Instant,
    next_seq: AtomicU64,
    next_ref: AtomicU64,
    max_record_bytes: usize,
    sender: mpsc::Sender<QueuedEntry>,
    health: Arc<Health>,
    stopped: AtomicBool,
    stop: Arc<Notify>,
    finished: Arc<Notify>,
    done: Arc<AtomicBool>,
    /// When the exporter must stop exporting, set by [`Self::shutdown`]: it
    /// bounds the shutdown drain and any export already in flight.
    drain_deadline: tokio::sync::watch::Sender<Option<tokio::time::Instant>>,
}

/// How long [`Recorder::shutdown`] waits past its deadline for the exporter
/// to count what the deadline cut off.
const SHUTDOWN_ACCOUNTING_MARGIN: Duration = Duration::from_millis(250);

impl Recorder {
    pub fn start(config: Config) -> Result<Arc<Self>, String> {
        config.validate()?;
        tokio::runtime::Handle::try_current()
            .map_err(|_| "PQ measurement exporter requires a Tokio runtime")?;
        let process_id = uuid::Uuid::new_v4().to_string();
        let resource = build_resource(&config, &process_id);
        let exporter = Exporter::new(&config, resource)?;
        let (sender, receiver) = mpsc::channel(config.queue_capacity);
        let health = Arc::new(Health::default());
        let stop = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        let done = Arc::new(AtomicBool::new(false));
        let (drain_deadline, deadline) = tokio::sync::watch::channel(None);

        let recorder = Arc::new(Self {
            process_id,
            node_id: config.node_id.clone(),
            service_name: config.service_name.clone(),
            context_id: config.context_id.clone(),
            cl_context_id: config.cl_context.as_ref().map(|(id, _)| id.clone()),
            families: Families {
                pq: config.pq_context,
                cl: config.cl_context.is_some(),
            },
            origin: Instant::now(),
            next_seq: AtomicU64::new(1),
            next_ref: AtomicU64::new(0),
            max_record_bytes: config.max_record_bytes,
            sender,
            health: health.clone(),
            stopped: AtomicBool::new(false),
            stop: stop.clone(),
            finished: finished.clone(),
            done: done.clone(),
            drain_deadline,
        });

        // Each enabled family announces its own immutable context, under its
        // own context ID, from the one process-wide sequence: `pq.context`
        // keeps sequence 0, and `eth.cl.context` takes the next.
        let mut announced = Vec::new();
        if config.pq_context {
            announced.push((PQ_CONTEXT_INDEX, 0, config.context_data.clone()));
        }
        if let Some((_, data)) = &config.cl_context {
            let seq = recorder.next_seq.fetch_add(1, Ordering::Relaxed);
            let mut data = data.clone();
            // The context names the process whose clock every `cl` point is
            // read from, which is this one, known only now.
            if let Some(clock) = data.get_mut("clock").and_then(Value::as_object_mut) {
                clock.insert(
                    "source_process_id".into(),
                    Value::String(recorder.process_id.clone()),
                );
            }
            announced.push((CL_CONTEXT_INDEX, seq, data));
        }
        let at = recorder.point();
        let mut contexts = Vec::with_capacity(announced.len());
        for (index, seq, data) in announced {
            let record =
                recorder.build_record(EVENT_NAMES[index], seq, &at, Mode::Production, data);
            let budget = config.max_record_bytes.max(MAX_CONTEXT_BYTES);
            if validate_body(&record.data, budget).is_err() {
                return Err(format!(
                    "{} exceeds export limits or contains unsupported JSON values",
                    EVENT_NAMES[index]
                ));
            }
            contexts.push((index, to_log_record(&record, now_unix_ns())));
        }
        Health::initialize_metrics();
        for (index, _) in &contexts {
            health.generated(*index);
        }
        tokio::spawn(otlp::run(
            exporter, config, receiver, contexts, health, stop, finished, done, deadline,
        ));
        Ok(recorder)
    }

    pub fn process_id(&self) -> &str {
        &self.process_id
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// The `eth.cl.context` ID, when the `cl` family is on.
    pub fn cl_context_id(&self) -> Option<&str> {
        self.cl_context_id.as_deref()
    }

    /// The families this recorder announced a context for.
    pub fn families(&self) -> Families {
        self.families
    }

    pub fn point(&self) -> Point {
        let wall = SystemTime::now();
        let mono = self.origin.elapsed();
        Point {
            process_id: self.process_id.clone(),
            unix_ns: unix_ns(wall).to_string(),
            mono_ns: duration_ns(mono).to_string(),
        }
    }

    pub fn monotonic_ns(&self) -> u64 {
        duration_ns(self.origin.elapsed())
    }

    pub fn new_id(&self) -> String {
        match self
            .next_ref
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        {
            Ok(n) => (n + 1).to_string(),
            Err(_) => uuid::Uuid::new_v4().to_string(),
        }
    }

    pub fn reference(&self) -> Reference {
        Reference {
            process_id: self.process_id.clone(),
            id: self.new_id(),
        }
    }

    pub fn emit(&self, event_name: &'static str, at: &Point, mode: Mode, data: Value) -> bool {
        let Some(index) = EVENT_NAMES.iter().position(|n| *n == event_name) else {
            return false;
        };
        // A family without an announced context has no record to build.
        let announced = if is_cl_index(index) {
            self.families.cl
        } else {
            self.families.pq
        };
        if !announced {
            return false;
        }
        self.health.generated(index);
        let sequence = self
            .next_seq
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_COUNT).then_some(n + 1)
            });
        let Ok(prev_seq) = sequence else {
            self.health.dropped(index, DropReason::Other, 1);
            return false;
        };
        let event_seq = prev_seq;
        if self.stopped.load(Ordering::Relaxed) {
            self.health.dropped(index, DropReason::Shutdown, 1);
            return false;
        }
        if at.unix_ns.parse::<u64>().is_err() || at.process_id != self.process_id {
            self.health.dropped(index, DropReason::RecordInvalid, 1);
            return false;
        }
        if let Err(reason) = validate_body(&data, self.max_record_bytes) {
            self.health.dropped(index, reason, 1);
            return false;
        }
        let record = self.build_record(event_name, event_seq, at, mode, data);
        let log = to_log_record(&record, now_unix_ns());
        match self.sender.try_send(QueuedEntry {
            family_index: index,
            log,
        }) {
            Ok(()) => true,
            Err(_) => {
                self.health.dropped(index, DropReason::QueueFull, 1);
                false
            }
        }
    }

    fn build_record(
        &self,
        event_name: &str,
        event_seq: u64,
        at: &Point,
        mode: Mode,
        data: Value,
    ) -> Record {
        let context_id = match &self.cl_context_id {
            Some(cl) if event_name.starts_with("eth.cl.") => cl.clone(),
            _ => self.context_id.clone(),
        };
        Record {
            schema_version: SCHEMA_VERSION.into(),
            event_name: event_name.into(),
            node_id: self.node_id.clone(),
            service_name: self.service_name.clone(),
            process_id: self.process_id.clone(),
            event_seq,
            context_id,
            timestamp_unix_ns: at.unix_ns.clone(),
            mode,
            data,
        }
    }

    pub fn record_summary_eviction(&self, family: &'static str) {
        self.record_summary_evictions(family, 1);
    }

    pub fn record_summary_evictions(&self, family: &'static str, count: u64) {
        if count == 0 {
            return;
        }
        if let Some(index) = EVENT_NAMES.iter().position(|n| *n == family) {
            self.health.evicted(index, count);
        }
    }

    /// Count `count` observations of `event` lost before a record could be
    /// built from them (`pq_measurement_observation_losses_total`).
    pub fn record_observation_losses(
        &self,
        event: &'static str,
        reason: health::LossReason,
        count: u64,
    ) {
        if let Some(index) = EVENT_NAMES.iter().position(|n| *n == event) {
            self.health.observation_lost(index, reason, count);
        }
    }

    pub fn snapshot(&self) -> Counters {
        Counters {
            families: EVENT_NAMES
                .iter()
                .zip(self.health.families.iter())
                .map(|(name, f)| {
                    (
                        *name,
                        FamilyCounters {
                            generated: f.generated.load(Ordering::Relaxed),
                            dropped: f.dropped.load(Ordering::Relaxed),
                            export_unconfirmed: f.unconfirmed.load(Ordering::Relaxed),
                            summary_evictions: f.evicted.load(Ordering::Relaxed),
                            export_rejected: f.rejected.load(Ordering::Relaxed),
                            observation_losses: f.losses.load(Ordering::Relaxed),
                        },
                    )
                })
                .collect(),
            export_errors: self.health.export_errors.load(Ordering::Relaxed),
            export_warnings: self.health.export_warnings.load(Ordering::Relaxed),
            queue_depth: self
                .sender
                .max_capacity()
                .saturating_sub(self.sender.capacity()),
        }
    }

    /// Stop taking records and drain what is queued within `timeout`; what
    /// the drain does not export by then is counted as a shutdown drop. An
    /// export already in flight is cut off at the same deadline, so the
    /// exporter has accounted for every record shortly after it.
    pub async fn shutdown(&self, timeout: Duration) -> bool {
        self.stopped.store(true, Ordering::Relaxed);
        self.drain_deadline
            .send_replace(Some(tokio::time::Instant::now() + timeout));
        self.stop.notify_one();
        let completed = self.finished.notified();
        tokio::pin!(completed);
        completed.as_mut().enable();
        self.done.load(Ordering::Acquire)
            || tokio::time::timeout(timeout + SHUTDOWN_ACCOUNTING_MARGIN, completed)
                .await
                .is_ok()
    }
}

#[inline]
pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn install_global(recorder: Arc<Recorder>) -> Result<(), Arc<Recorder>> {
    let families = recorder.families();
    let res = GLOBAL.set(recorder);
    if res.is_ok() {
        ENABLED.store(families.pq, Ordering::Release);
        CL_ENABLED.store(families.cl, Ordering::Release);
    }
    res
}

#[inline]
pub fn global() -> Option<&'static Arc<Recorder>> {
    if !is_enabled() {
        return None;
    }
    GLOBAL.get()
}

pub fn point() -> Option<Point> {
    global().map(|r| r.point())
}

pub fn emit(event_name: &'static str, at: &Point, mode: Mode, data: Value) -> bool {
    global().is_some_and(|r| r.emit(event_name, at, mode, data))
}

pub async fn shutdown(timeout: Duration) {
    if let Some(recorder) = GLOBAL.get() {
        // Close the `cl` summaries still open as interrupted while the
        // recorder still takes records, so the drain below exports them.
        cl::interrupt_pending();
        ENABLED.store(false, Ordering::Release);
        CL_ENABLED.store(false, Ordering::Release);
        let _ = recorder.shutdown(timeout).await;
    }
}

/// Shared BN / VC startup helper: reads standard `OTEL_*` environment settings,
/// builds `pq.context` with ethlambda's exact hook declarations, and installs
/// the global non-blocking [`Recorder`].
pub struct StartParams<'a> {
    pub role: &'a str,
    /// The families `--telemetry-events` selected. A validator client only
    /// ever selects `pq`.
    pub families: Families,
    /// Whether an execution client judges this node's envelopes
    /// (`engine_newPayload`), which is what the `cl` family's `execution`
    /// stage reports.
    pub execution_engine: bool,
    pub network: &'a str,
    pub genesis_root: String,
    pub genesis_time: u64,
    pub slot_duration: Duration,
    pub client_commit: &'a str,
    pub prover_revision: Option<&'a str>,
    pub prover_backend: Option<&'a str>,
    pub log_inverse_rate: Option<u64>,
    pub effective_prover_threads: Option<usize>,
    /// The Waggle dissemination settings a beacon node's aggregates travel
    /// under, which the context states: they are what tells a push build's
    /// records from an announce-and-pull build's. `None` on a process whose
    /// aggregates do not travel over Waggle (a validator client).
    pub waggle: Option<WagglePolicy<'a>>,
}

/// The effective Waggle dissemination policy
/// (`ethlambda_p2p::beacon::waggle_aggregates`): the two settings wire 0.6
/// states as numbers, and all of them in words.
#[derive(Clone, Copy, Debug)]
pub struct WagglePolicy<'a> {
    /// How long after its first validated chunk a node that did not make an
    /// aggregate pushes its chunks on. Zero: only the aggregator pushes.
    pub push_phase_ms: u32,
    /// How long an aggregate is tracked before its missing chunks are
    /// requested. Zero: at once.
    pub request_delay_ms: u32,
    /// Every dissemination setting, as `dissemination_policy` words them.
    pub description: &'a str,
}

pub fn start(params: StartParams<'_>) -> Result<(), String> {
    let default_service = format!("ethlambda-{}", params.role);
    let settings = ExportSettings::from_env(&default_service)?;
    if settings.ignored_instance_id {
        tracing::warn!(
            "Ignoring configured service.instance.id for telemetry events; a fresh process UUID is required"
        );
    }
    let data = context_data(&params, &settings.node_id);
    // The chain timeline both families' observation windows read.
    cl::configure(params.genesis_time, params.slot_duration);
    let cl_data = params
        .families
        .cl
        .then(|| cl::context_data(&params, &settings.node_id));
    let mut config = Config::from_settings(settings, default_service.clone(), data)?;
    if let Some(cl_data) = cl_data {
        config = config.with_cl_context(format!("{default_service}-cl"), cl_data)?;
    }
    if !params.families.pq {
        config = config.without_pq_context()?;
    }
    let recorder = Recorder::start(config)?;
    install_global(recorder)
        .map_err(|_| "PQ measurement recorder already initialized in this process".into())
}

/// The identity rule of an aggregate gossipsub carries: the stack's message
/// ID, which is consensus-specs' altair `message-id`. The domain is
/// `MESSAGE_DOMAIN_VALID_SNAPPY`, or `MESSAGE_DOMAIN_INVALID_SNAPPY` over the
/// raw data of a payload that fails snappy decompression. Clients computing
/// the same ID declare the same string, since records join on it.
pub const GOSSIPSUB_IDENTITY_RULE: &str =
    "ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20]";

/// `pq.context`'s `aggregate_transports`: each transport this process's
/// aggregate references name, with its identity rule and the hooks that
/// capture its receipt and publication. A beacon node's aggregates travel
/// over Waggle when it states a policy for it, over gossipsub otherwise. A
/// validator client references no aggregate, so its map is empty.
fn aggregate_transports(params: &StartParams<'_>) -> Value {
    if params.role != "bn" {
        return json!({});
    }
    if let Some(policy) = params.waggle {
        return json!({ "waggle": waggle_transport(policy) });
    }
    json!({
        "gossipsub": {
            "identity_rule": GOSSIPSUB_IDENTITY_RULE,
            "receipt": {
                "code_location": "ethlambda_p2p::gossipsub::handle_gossip_message, at the first application delivery of the complete publish payload from the swarm adapter. Before it, rust-libp2p gossipsub computes the message ID (ethlambda_p2p::compute_message_id), which snappy-decompresses the payload, and drops a duplicate ID; after it, the handler decompresses the payload again, then SSZ decode and validation run",
                // rust-libp2p gossipsub's message-ID function decompresses
                // the payload, and drops duplicate IDs, before delivering it.
                "decompression": "before",
                "deduplication": "before",
            },
            "incomplete_receive": {
                "coverage": "not_applicable",
                "code_location": "Not applicable: gossipsub delivers a whole publish payload or nothing, so this path tracks nothing before delivery",
            },
            "publish": {
                "code_location": "handoff: ethlambda_rpc::beacon::pool::post_pq_aggregate_and_proofs, after the aggregate passed PQ's gossip rules and right before it is sent to the network actor (RpcToP2P::publish_pq_gossip), so before that actor's mailbox, the snappy compression and the swarm command channel; invoked and result: ethlambda_p2p::swarm_adapter around gossipsub::Behaviour::publish (Ok -> network accepted/none, Duplicate -> duplicate_suppressed/duplicate, NoPeersSubscribedToTopic -> failed/no_peers, AllQueuesFull -> failed/queue_full, MessageTooLarge|SigningError|TransformFailed -> failed/encode_error, other PublishError -> failed/other); publish returns the message ID only on success, and duplicate_suppressed, no_peers and queue_full need it, so on those results alone the ID is the gossip message-id function applied to the uncompressed SSZ the publish path already holds: a hash of the whole aggregate, proof included, made only for telemetry on those paths; a failure between handoff and invocation (no fork digest for the slot, a closed swarm command channel, a stopped network actor) emits no record",
                // `publish` returns `Ok` only when at least one recipient's
                // send queue took the message: with no recipient it is
                // `NoPeersSubscribedToTopic`, with every queue full
                // `AllQueuesFull`.
                "acceptance": "peer_queue",
                "origin_dispatch": "Not timed: gossipsub::Behaviour::publish hands the message to each recipient's send queue inside the call, between invoked and result, and exposes no instant for the first queue that takes it. An accepted result establishes that at least one queue did (origin_dispatch missing not_exposed, bounded by invoked and result.at); every other result establishes that none did (missing not_reached)",
            },
        },
    })
}

/// What a beacon node whose aggregates travel over Waggle declares of that
/// transport: the pinned WOOF identity rule, its hooks, and the two policy
/// settings the Waggle and announce-and-pull networks differ in.
fn waggle_transport(policy: WagglePolicy<'_>) -> Value {
    json!({
        "identity_rule": waggle::IDENTITY_RULE,
        "receipt": {
            "code_location": "ethlambda_p2p::beacon::waggle, Handler<WaggleAggregateComplete> on the P2P actor: the complete-delivery point, stamped right after the proof is reassembled from the 64 retained chunks and before the seen cache, the vote's rules and the proof's verification. Before it, the topic's dissemination service (ethlambda_p2p::beacon::waggle_aggregates) snappy-decompresses and SSZ-decodes each piece, checks each chunk's inclusion proof, has the header checked (committee, aggregator selection, signature) and tracks an AggregateID once",
            // The dissemination service decompresses every piece, and
            // tracks an AggregateID once, before the aggregate completes.
            "decompression": "before",
            "deduplication": "before",
        },
        "incomplete_receive": {
            "coverage": "observed",
            "code_location": "ethlambda_p2p::beacon::waggle_aggregates::AggregateDisseminationService: clean_up, when the tracking window closes on an aggregate that is not complete (expired/timeout); bound_headerless_aggregates, on_header_held and on_header_verified, where the service stops tracking an aggregate because its last peer moved on to another of its slot and aggregator, or because the header of another one is held (expired/evicted); AggregateDisseminationService::publish, when this node publishes an aggregate peers had sent part of, which is no receipt (cancelled/cancelled); Aggregate::on_chunk_valid, when the complete aggregate cannot be handed to the P2P actor, and the drop of a delivery that actor stopped before taking off its mailbox (failed/other); and ethlambda_p2p::beacon::waggle, Handler<WaggleAggregateComplete>, when the retained chunks do not reassemble into a proof (failed/assembly_error). A service that stops (its topic is left, the node shuts down) ends its open trackers as cancelled/cancelled, which a node that is shutting down may no longer export. A tracker opens at the first message a peer sends about an AggregateID, before anything is validated, so one that ends having validated nothing (no header held, no chunk retained) is recorded within a budget of 256 at once and 32 a second for the process; past it the end is counted in pq_measurement_summary_evictions_total and not recorded, which is what keeps a peer naming a new aggregate in every message from filling the export queue. A tracker that held a header or retained a chunk always ends with its record",
        },
        "publish": {
            "code_location": "handoff: ethlambda_rpc::beacon::pool::post_pq_aggregate_and_proofs, after the header and the proof passed their checks and right before the aggregate is sent to the network actor (RpcToP2P::publish_pq_waggle_aggregate), so before that actor's mailbox and the proof's split into the chunks the service is given; handoff_admission: the topic service's mailbox, a tokio mpsc try_send in ethlambda_p2p::beacon::waggle::publish (accepted is read right before the non-blocking call that reports it; a full mailbox is rejected/queue_full and a closed one rejected/shutdown, each a local failed result); invoked: AggregateDisseminationService::publish, when the service takes the aggregate off its mailbox; result: that function's own disposition (tracked as its origin -> network accepted/none; every chunk already held -> duplicate_suppressed/duplicate; slot outside the tracking window, a no-op -> suppressed/stale; another aggregate of the slot and aggregator held -> failed/other; chunks that are not the 64 in order -> failed/invalid). An aggregate the seen cache already covers is not handed to the service: local duplicate_suppressed/duplicate, which settles its duty as a duplicate unless the aggregate's own publication still awaits the service's answer (a copy handed over twice: the answer settles it). A failure before the mailbox (no held fork digest, no service for it, a proof that does not split, a stopped network actor) emits no record",
            // The service's `publish` tracks the aggregate as its origin,
            // which is what starts its pushes and announcements; a peer's
            // queue may take the first of them later.
            "acceptance": "origin_admission",
            "origin_dispatch": "ethlambda_p2p::beacon::waggle_aggregates::Aggregate::send, the first time a peer's piece queue (its connection handler's bounded channel) takes a chunk or an announcement of the published aggregate: inside the service's publish, right after result.at, when a peer is subscribed then, and later otherwise. An accepted publication stays open until then, and closes as expired with origin_dispatch not_reached when the tracking window closes on the aggregate first",
        },
        "reconstruction": {
            "coverage": "observed",
            "code_location": "ethlambda_p2p::beacon::waggle_aggregates::Aggregate::on_chunk_valid, when the last missing chunk is retained under a held header: before that chunk is pushed on, and before the aggregate is handed to the P2P actor to reassemble",
            "condition": "The validated signed header and all 64 validated proof chunks are retained.",
        },
        "piece_progress": {
            "coverage": "observed",
            "code_location": "ethlambda_p2p::beacon::waggle_aggregates: AggregateDisseminationService::on_header_verified for header_ready, Aggregate::on_chunk_valid for each chunk's first retention",
            "sampling_policy": "Every receive tracker is selected when it is created, whatever its aggregate or the peer that named it. An aggregate this node publishes has no receive tracker, and a tracker its own publication completes ends as cancelled. A tracker a retention of which could not be read carries no progress.",
            "format": waggle::PROGRESS_FORMAT,
        },
        "dissemination_policy": {
            "push_phase_ms": policy.push_phase_ms,
            "request_delay_ms": policy.request_delay_ms,
        },
    })
}

/// The `pq.context` payload a process of `params.role` announces: chain
/// identity, prover parameters and ethlambda's hook declarations.
pub fn context_data(params: &StartParams<'_>, node_id: &str) -> Value {
    let bn = params.role == "bn";
    // A beacon node's aggregates travel over Waggle when it states a policy
    // for it, over gossipsub otherwise: every hook that differs between the
    // two is the one of the transport `aggregate_transports` declares.
    let over_waggle = bn && params.waggle.is_some();
    let dissemination = params
        .waggle
        .map_or("not_exposed", |policy| policy.description);
    let mut data = json!({
        "network": if params.network.is_empty() { "custom" } else { params.network },
        "genesis_root": params.genesis_root,
        "genesis_unix_ns": Duration::from_secs(params.genesis_time).as_nanos().to_string(),
        "slot_ns": params.slot_duration.as_nanos().to_string(),
        "client_commit": if params.client_commit.is_empty() { "unavailable" } else { params.client_commit },
        "hardware_ref": hardware::hardware_ref(),
        "metrics_node_ref": format!("deployment:{node_id}"),
        "schedule_ref": "pq.duty_scheduled: collection_unix_ns and scheduled_publish_unix_ns from the network config's PQ aggregation offsets (staggered by seat); a proposal's target is its slot start",
        "aggregate_transports": aggregate_transports(params),
        "instrumentation_revision": if bn {
            // What the transport of this node's aggregates changes, around
            // what a beacon node states whichever it is.
            let (transport, sizes, publication_needs, receipts) = if over_waggle {
                (
                    format!(
                        "PQ aggregates travel over Waggle (EIP-8529 WOOF, /waggle/1.0) and not on gossipsub, with {dissemination}; an aggregate is named by its decoded AggregateID (slot, aggregator_index and the header's root); reconstruction_ready is the retention of the last of the validated header and all 64 validated chunks, received the reassembled aggregate; its sizes carry the reconstructed proof's bytes alone, Waggle having no whole gossipsub object; a tracker that ends without a complete delivery is a pq.aggregate_receive_incomplete, a publication stays open until a peer's send queue first takes something of its aggregate; a complete aggregate whose vote block is not imported ends its attempt as deferred/missing_state and is checked again, up to five times 500 ms apart, each check a new attempt; this node's own aggregate is published once and never received back"
                    ),
                    "",
                    "the topic service's mailbox",
                    "far past the three slots the dissemination service tracks an aggregate for, with a loss horizon after an early eviction during which no first receipt is emitted",
                )
            } else {
                (
                    "gossipsub identity rule: the stack's own message ID (consensus-specs altair message-id), whose domain4 is MESSAGE_DOMAIN_VALID_SNAPPY, or MESSAGE_DOMAIN_INVALID_SNAPPY over the raw data of a payload that fails snappy decompression, exported as its 20 bytes in lowercase hex"
                        .to_owned(),
                    " compressed payload bytes on receipt and publish;",
                    "the call",
                    "at least the beacon gossipsub seen_ttl (two epochs on the mainnet preset), with a loss horizon after an early eviction during which no first receipt is emitted; a message delivered again after that window, which gossipsub then delivers as new, gets a new first receipt",
                )
            };
            format!(
                "ethlambda-eth.telemetry/0.6; registry 0.12.0; {transport}; decoded original vote/bitlist/proof sizes; actual ordered committee length at validation;{sizes} traffic nominal UTC boundaries anchored to fixed observer-start paired reading; duty cutoff (deadline_unix_ns): a committee seat's broadcast time, at which the node stops proving the seat and discards a proof finished later; a committee that collected more signatures than the time left before that cutoff holds, at the rate this host's earlier committee proofs ran at, is proved in part (selected signers fewer than available ones), and a later seat of the node proves a part of the same vote only if a larger one fits, its duty otherwise suppressed; a vote group left less time before that cutoff than this host's small proofs take is not started, and counts as missed at the cutoff like one the cutoff itself stopped; a committee duty is closed once over all the vote groups its committee collected: each aggregate proved on time is registered before the Beacon API can hand it out, the first accepted broadcast closes the duty as published (with that group's signer counts), and once the seat is done and every registered aggregate settled (withheld as already covered, refused when handed back, failed before or at publish), it closes as failed, missed_deadline or suppressed, in that order of precedence, with signer counts only when the committee had one group; a lost bookkeeping step (a registration refused or evicted, or any registry step the lock refused while the duty was open, which may have been its publication) leaves the duty unfinished but for a later accepted publication, rather than closing it on a guess; a PQ block production request whose randao_reveal verified and that then fails closes the slot's proposal duty as failed/other (ethlambda's validator client asks a node once per slot; a later request for that slot finds the duty closed); a publication that fails before publish is invoked (no fork digest, closed swarm channel) closes the proposal duty or settles the aggregate as failed but emits no pq.aggregate_publication (a publication record needs {publication_needs}: its handoff is read at the Beacon API, and a failure between the two is reported through the duty alone), while a signed block the Beacon API refuses on POST leaves the proposal duty unfinished; the Beacon API is not told which seat asks for an aggregate, so an answer withholding one as already covered settles it only while no request was handed it, a refused one settles only its own aggregator's duty, and a seat publishing another seat's aggregate closes its duty as published without signer counts; first receipts are kept for 64 slots, {receipts}; pq.operation_admitted is emitted when the backend call starts (a block merge's queued is read earlier, when its inputs were fixed, before its permit wait and blocking-pool dispatch), so a request abandoned before its call leaves no admission record; with telemetry on, every proving call serializes its proof for the output byte count, reused as the result's bytes except for the intermediate levels of a merge of more children than one call takes"
            )
        } else {
            "ethlambda-eth.telemetry/0.6; registry 0.12.0; the validator client emits no duty, gossip or proving events: the beacon node it submits to schedules every PQ duty, as the one process that sees the libp2p publication, and closes those whose end it observes; outcomes only the validator client observes are not reported (a proposal it abandons at its cutoff, the slot's attestation-due time, before handing the signed block over, or a signed block or aggregate it never hands back), so those duties stay unfinished at the beacon node"
                .to_owned()
        },
        "hooks": {
            "validation_start": if over_waggle {
                "ethlambda_p2p::beacon::waggle::spawn_completion_check, on the blocking validation thread, before ethlambda_state_transition::beacon::gossip::pq::aggregate_completion_checks (the proof chunks root, the vote state lookup, ancestry and payload status, and proof verification); the header's checks (committee derivation, aggregator selection and signature), which ran when the header arrived with a first chunk, and the reassembly and seen-cache check on the p2p actor are outside the interval"
            } else if bn {
                "ethlambda_p2p::beacon::pq::PqValidated::stateful_checks, on the blocking validation thread, before ethlambda_state_transition::beacon::gossip::pq::aggregate_stateful_checks (the vote state lookup, committee derivation, aggregator signature and proof verification); the cheap checks before it, inline on the p2p actor, are outside the interval"
            } else {
                "not_exposed"
            },
            "validation_batching": if bn { "individual" } else { "not_applicable" },
            "validation_batch": if over_waggle {
                "Not applicable: ethlambda validates each PQ aggregate individually in ethlambda_p2p::beacon::waggle and HTTP submission."
            } else if bn {
                "Not applicable: ethlambda validates each PQ aggregate individually in ethlambda_p2p::beacon::pq and HTTP submission."
            } else {
                "Not applicable: validator client submits duties to the beacon node over HTTP."
            },
            "validation_finish": if over_waggle {
                "ethlambda_p2p::beacon::waggle::spawn_completion_check, when aggregate_completion_checks returns its verdict"
            } else if bn {
                "ethlambda_p2p::beacon::pq::PqValidated::stateful_checks, when aggregate_stateful_checks returns its verdict"
            } else {
                "not_exposed"
            },
            "usable": if over_waggle {
                "ethlambda_p2p::beacon::waggle, Handler<WaggleAggregateChecked>, right after ethlambda_storage::pools::PqAggregatePool::insert_outcome kept the aggregate for block production"
            } else if bn {
                "ethlambda_p2p::beacon::pq::PqValidated::forward, right after ethlambda_storage::pools::PqAggregatePool::insert_outcome kept the aggregate for block production"
            } else {
                "not_exposed"
            },
            "backend_start": if bn {
                "ethlambda_crypto::stark::leanvm::LeanVmBackend::aggregate, immediately before leanvm_prover::aggregate"
            } else {
                "not_exposed: STARK aggregation backend runs in beacon node"
            },
            "backend_finish": if bn {
                "ethlambda_crypto::stark::leanvm::LeanVmBackend::aggregate, immediately after leanvm_prover::aggregate returns"
            } else {
                "not_exposed"
            },
            "backend_scope": if bn {
                "One synchronous leanvm_prover::aggregate call; excludes caller candidate selection and SSZ wrapping."
            } else {
                "not_exposed: the validator client runs no prover"
            },
            "caller_scope": if over_waggle {
                "Tokio spawn_blocking prover submission; aggregate traffic RX/TX is declared unavailable: an aggregate travels as Waggle pieces and metadata, which whole-copy payload counters do not describe."
            } else if bn {
                "Tokio spawn_blocking prover submission; aggregate traffic RX/TX copy hooks are internal to rust-libp2p gossipsub::Behaviour and declared unavailable."
            } else {
                "not_exposed; validator client has no gossip or STARK prover stack"
            },
            "proof_verify_scope": if over_waggle {
                "Wall time of the synchronous verify_aggregates call in ethlambda_state_transition::beacon::gossip::pq::aggregate_completion_checks (leanVM proof decode and verification against the attestation statements); excludes the statement derivation before it"
            } else if bn {
                "Wall time of the synchronous verify_aggregates call in ethlambda_state_transition::beacon::gossip::pq::aggregate_stateful_checks (leanVM proof decode and verification against the attestation statements); excludes the statement derivation before it"
            } else {
                "not_exposed"
            },
        },
        "unavailable": [],
    });

    let mut unavailable = Vec::new();
    if let Some(rev) = params.prover_revision {
        data["prover_revision"] = json!(rev);
    } else {
        unavailable.push("prover_revision");
    }
    if let Some(log_inv_rate) = params.log_inverse_rate {
        let mut proof_params = json!({ "log_inverse_rate": log_inv_rate });
        if let Some(backend) = params.prover_backend {
            proof_params["backend"] = json!(backend);
        }
        data["proof_parameters"] = proof_params;
    } else {
        unavailable.push("proof_parameters");
    }
    if let Some(threads) = params.effective_prover_threads.filter(|n| *n > 0) {
        data["effective_prover_threads"] = json!(threads);
    } else {
        unavailable.push("effective_prover_threads");
    }
    data["unavailable"] = json!(unavailable);
    data
}

fn unix_ns(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(duration_ns)
        .unwrap_or_default()
}

fn duration_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn validate_body(value: &Value, budget: usize) -> Result<(), DropReason> {
    fn visit(value: &Value, remaining: &mut usize, depth: usize) -> Result<(), DropReason> {
        if depth > 32 {
            return Err(DropReason::RecordInvalid);
        }
        if *remaining < 128 {
            return Err(DropReason::RecordTooLarge);
        }
        *remaining -= 128;
        match value {
            Value::Null => Err(DropReason::RecordInvalid),
            Value::Bool(_) => Ok(()),
            Value::Number(n) => {
                if n.as_i64().is_some_and(|v| v.unsigned_abs() <= MAX_COUNT) {
                    Ok(())
                } else {
                    Err(DropReason::RecordInvalid)
                }
            }
            Value::String(s) => {
                let charge = s.len().saturating_mul(6);
                if charge > *remaining {
                    return Err(DropReason::RecordTooLarge);
                }
                *remaining -= charge;
                Ok(())
            }
            Value::Array(items) => {
                for item in items {
                    visit(item, remaining, depth + 1)?;
                }
                Ok(())
            }
            Value::Object(map) => {
                for (k, v) in map {
                    let charge = k.len().saturating_mul(6).saturating_add(128);
                    if charge > *remaining {
                        return Err(DropReason::RecordTooLarge);
                    }
                    *remaining -= charge;
                    visit(v, remaining, depth + 1)?;
                }
                Ok(())
            }
        }
    }
    if !value.is_object() {
        return Err(DropReason::RecordInvalid);
    }
    let mut remaining = budget;
    visit(value, &mut remaining, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Bytes,
        extract::State,
        http::{HeaderMap, StatusCode, header::CONTENT_TYPE},
        response::IntoResponse,
        routing::post,
    };
    use prost::Message as _;
    use std::sync::Mutex;

    fn sample_context_data() -> Value {
        json!({
            "network": "pq-devnet-2",
            "genesis_root": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "genesis_unix_ns": "1799988000000000000",
            "slot_ns": "12000000000",
            "client_commit": "deadbeef",
            "hardware_ref": "test-host",
            "metrics_node_ref": "node-a",
            "schedule_ref": "test",
            "aggregate_transports": {
                "gossipsub": {
                    "identity_rule": "ethereum-altair",
                    "receipt": {
                        "code_location": "test",
                        "decompression": "after",
                        "deduplication": "after"
                    },
                    "incomplete_receive": {
                        "coverage": "not_applicable",
                        "code_location": "test"
                    },
                    "publish": {
                        "code_location": "test",
                        "acceptance": "peer_queue",
                        "origin_dispatch": "test"
                    }
                }
            },
            "instrumentation_revision": "test",
            "hooks": {
                "validation_start": "test",
                "validation_finish": "test",
                "usable": "test",
                "backend_start": "test",
                "backend_finish": "test",
                "backend_scope": "test",
                "caller_scope": "test",
                "proof_verify_scope": "test",
                "validation_batching": "individual",
                "validation_batch": "Not applicable"
            },
            "unavailable": ["prover_revision", "proof_parameters", "effective_prover_threads"]
        })
    }

    fn announced_context(role: &str, waggle: Option<WagglePolicy<'_>>) -> Value {
        context_data(
            &StartParams {
                role,
                families: Families {
                    pq: true,
                    cl: false,
                },
                execution_engine: false,
                network: "pq-devnet-2",
                genesis_root: format!("0x{}", "11".repeat(32)),
                genesis_time: 1_799_988_000,
                slot_duration: Duration::from_secs(12),
                client_commit: "deadbeef",
                prover_revision: None,
                prover_backend: None,
                log_inverse_rate: None,
                effective_prover_threads: None,
                waggle,
            },
            "node-a",
        )
    }

    /// Wire 0.6 moved the identity rule and the receipt and publication hooks
    /// under the transport they describe. A beacon node declares the one its
    /// aggregates travel over: Waggle with its policy's two settings as
    /// numbers, gossipsub when it states no policy. A validator client, which
    /// names no aggregate, declares none.
    #[test]
    fn the_context_declares_its_aggregate_transports() {
        let policy = |push_phase_ms, request_delay_ms| WagglePolicy {
            push_phase_ms,
            request_delay_ms,
            description: "push_peers=2",
        };
        let bn = announced_context("bn", Some(policy(250, 100)));
        let transports = bn["aggregate_transports"].as_object().unwrap();
        assert_eq!(transports.len(), 1);
        let over_waggle = &transports["waggle"];
        assert_eq!(over_waggle["identity_rule"], "woof-aggregate-id-v1");
        assert_eq!(over_waggle["receipt"]["deduplication"], "before");
        assert_eq!(over_waggle["incomplete_receive"]["coverage"], "observed");
        assert_eq!(over_waggle["publish"]["acceptance"], "origin_admission");
        assert_eq!(over_waggle["reconstruction"]["coverage"], "observed");
        assert_eq!(over_waggle["piece_progress"]["format"], "woof_all_64_v1");
        assert_eq!(
            over_waggle["dissemination_policy"],
            json!({ "push_phase_ms": 250, "request_delay_ms": 100 })
        );
        // The announce-and-pull network's context differs in the policy alone.
        let pull = announced_context("bn", Some(policy(0, 0)));
        assert_eq!(
            pull["aggregate_transports"]["waggle"]["dissemination_policy"],
            json!({ "push_phase_ms": 0, "request_delay_ms": 0 })
        );
        assert!(
            bn["instrumentation_revision"]
                .as_str()
                .unwrap()
                .contains("push_peers=2")
        );

        let gossiping = announced_context("bn", None);
        let gossipsub = &gossiping["aggregate_transports"]["gossipsub"];
        assert_eq!(gossipsub["identity_rule"], GOSSIPSUB_IDENTITY_RULE);
        assert_eq!(
            gossipsub["incomplete_receive"]["coverage"],
            "not_applicable"
        );
        assert_eq!(gossipsub["publish"]["acceptance"], "peer_queue");
        assert!(gossiping["aggregate_transports"].get("waggle").is_none());

        // What it says of its hooks is of the transport it declares: a
        // gossiping node names nothing of Waggle's, and the reverse.
        let said = |context: &Value| {
            let revision = context["instrumentation_revision"].as_str().unwrap();
            format!("{revision} {}", context["hooks"]).to_lowercase()
        };
        assert!(!said(&gossiping).contains("waggle"), "{}", said(&gossiping));
        assert!(said(&gossiping).contains("gossipsub identity rule"));
        assert!(said(&gossiping).contains("pqvalidated::stateful_checks"));
        for over_waggle in [&bn, &pull] {
            assert!(said(over_waggle).contains("travel over waggle"));
            assert!(said(over_waggle).contains("waggle::spawn_completion_check"));
            assert!(!said(over_waggle).contains("pqvalidated"));
            assert!(!said(over_waggle).contains("gossipsub identity rule"));
        }

        let vc = announced_context("vc", None);
        assert_eq!(vc["aggregate_transports"], json!({}));

        for context in [&bn, &pull, &gossiping, &vc] {
            assert!(context.get("gossip_id_algorithm").is_none());
            assert!(context["hooks"].get("receipt").is_none());
            assert!(context["hooks"].get("publish").is_none());
            assert!(
                context["instrumentation_revision"]
                    .as_str()
                    .unwrap()
                    .starts_with("ethlambda-eth.telemetry/0.6; registry 0.12.0;")
            );
        }
    }

    #[test]
    fn event_family_selector_accepts_only_pq() {
        assert_eq!(event_families("pq").unwrap(), "pq");
        assert_eq!(event_families("pq,pq").unwrap(), "pq");
        for bad in ["", "pq,", ",pq", "PQ", " pq", "*", "eth.cl"] {
            assert!(event_families(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn otlp_protobuf_round_trips_canonical_records_losslessly() {
        let context = sample_context_data();
        let cfg = Config::new_for_test(
            "http://localhost:4318/v1/logs",
            Protocol::HttpProtobuf,
            "node-a",
            "ctx-a",
            context.clone(),
        )
        .unwrap();
        let pid = "11111111-1111-4111-8111-111111111111";
        let resource = otlp::build_resource(&cfg, pid);

        let rec1 = Record {
            schema_version: SCHEMA_VERSION.into(),
            event_name: "pq.context".into(),
            node_id: "node-a".into(),
            service_name: "ethlambda-test".into(),
            process_id: pid.into(),
            event_seq: 0,
            context_id: "ctx-a".into(),
            timestamp_unix_ns: "1800000000000000000".into(),
            mode: Mode::Production,
            data: context,
        };
        let rec2 = Record {
            schema_version: SCHEMA_VERSION.into(),
            event_name: "pq.aggregate_processed".into(),
            node_id: "node-a".into(),
            service_name: "ethlambda-test".into(),
            process_id: pid.into(),
            event_seq: 1,
            context_id: "ctx-a".into(),
            timestamp_unix_ns: "1800000007640000000".into(),
            mode: Mode::Production,
            data: json!({
                "message": {
                    "topic": "/eth2/12345678/beacon_aggregate_and_proof/ssz_snappy",
                    "transport": "gossipsub",
                    "gossip_message_id": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                },
                "attempt": { "process_id": pid, "id": "1" },
                "receipt_attempt": { "process_id": pid, "id": "1" },
                "submitted": { "process_id": pid, "unix_ns": "1800000007610000000", "mono_ns": "90" },
                "admission": {
                    "outcome": "accepted",
                    "at": { "process_id": pid, "unix_ns": "1800000007610000000", "mono_ns": "90" }
                },
                "started": { "process_id": pid, "unix_ns": "1800000007620000000", "mono_ns": "100" },
                "finished": { "process_id": pid, "unix_ns": "1800000007640000000", "mono_ns": "120" },
                "usable": { "missing": "not_reached" },
                "outcome": "rejected",
                "pool_outcome": "not_applicable",
                "reason": "invalid",
                "decision_stage": "validation",
                "closed": {
                    "at": { "process_id": pid, "unix_ns": "1800000007640000000", "mono_ns": "120" },
                    "cause": "resolved"
                },
                "metadata_status": "decoded",
                "vote": {
                    "slot": 1000,
                    "committee_index": 0,
                    "attestation_data_root": "0x3333333333333333333333333333333333333333333333333333333333333333",
                    "signers": 8,
                    "aggregation_bits": { "bit_length": 8, "ssz": "0xff01" },
                    "committee": { "members": 8, "state_root": { "missing": "not_exposed" } }
                },
                "sizes": {
                    "ssz_bytes": 180800,
                    "compressed_payload_bytes": { "missing": "not_exposed" },
                    "proof_bytes": 180000
                }
            }),
        };

        let logs = [
            otlp::to_log_record(&rec1, 1_800_000_000_000_000_001),
            otlp::to_log_record(&rec2, 1_800_000_007_640_000_001),
        ];
        // Failure outcome sets `error.type = "invalid"`.
        assert!(logs[1].attributes.iter().any(|kv| kv.key == "error.type"));

        let wire = otlp::encode_records_request(&resource, &logs).encode_to_vec();
        let decoded_req = otlp::ExportLogsServiceRequest::decode(wire.as_slice()).unwrap();
        let round_tripped = otlp::decode_records_request(&decoded_req).unwrap();
        assert_eq!(round_tripped, vec![rec1, rec2]);
    }

    #[tokio::test]
    async fn http_protobuf_exporter_handles_success_partial_rejection_and_queue_overflow() {
        #[derive(Default)]
        struct CollectorState {
            received: Mutex<Vec<Record>>,
            reject_next: AtomicU64,
        }

        let state = Arc::new(CollectorState::default());
        let state_clone = state.clone();
        let app = Router::new()
            .route(
                "/v1/logs",
                post(
                    |State(st): State<Arc<CollectorState>>, body: Bytes| async move {
                        let req = otlp::ExportLogsServiceRequest::decode(body.as_ref()).unwrap();
                        let recs = otlp::decode_records_request(&req).unwrap();
                        st.received.lock().unwrap().extend(recs);
                        let rej = st.reject_next.swap(0, Ordering::AcqRel);
                        let resp = otlp::ExportLogsServiceResponse {
                            partial_success: (rej > 0).then(|| otlp::ExportLogsPartialSuccess {
                                rejected_log_records: rej as i64,
                                error_message: "rejected".into(),
                            }),
                        };
                        let mut headers = HeaderMap::new();
                        headers.insert(CONTENT_TYPE, "application/x-protobuf".parse().unwrap());
                        (StatusCode::OK, headers, resp.encode_to_vec()).into_response()
                    },
                ),
            )
            .with_state(state_clone);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut cfg = Config::new_for_test(
            format!("http://{addr}/v1/logs"),
            Protocol::HttpProtobuf,
            "node-http",
            "ctx-http",
            sample_context_data(),
        )
        .unwrap();
        cfg.queue_capacity = 2;
        cfg.flush_interval = Duration::from_millis(50);

        let recorder = Recorder::start(cfg).unwrap();
        let pt = recorder.point();
        let rx_payload = json!({
            "message": { "topic": "/eth2/00000000/beacon_aggregate_and_proof/ssz_snappy", "transport": "gossipsub", "gossip_message_id": "0xaa" },
            "attempt": recorder.reference(),
            "received": pt,
        });
        // Queue capacity is 2: 3 rapid emits before worker drains -> 2 admitted, 1 dropped.
        assert!(recorder.emit(
            "pq.aggregate_received",
            &pt,
            Mode::Production,
            rx_payload.clone()
        ));
        assert!(recorder.emit(
            "pq.aggregate_received",
            &pt,
            Mode::Production,
            rx_payload.clone()
        ));
        let third = recorder.emit(
            "pq.aggregate_received",
            &pt,
            Mode::Production,
            rx_payload.clone(),
        );
        if !third {
            let snap = recorder.snapshot();
            let fam = snap
                .families
                .iter()
                .find(|(n, _)| *n == "pq.aggregate_received")
                .unwrap();
            assert_eq!(fam.1.generated, 3);
            assert_eq!(fam.1.dropped, 1);
        }

        tokio::time::sleep(Duration::from_millis(120)).await;
        // Inject partial rejection of 1 record on the next batch.
        state.reject_next.store(1, Ordering::Release);
        assert!(recorder.emit("pq.aggregate_received", &pt, Mode::Production, rx_payload));
        assert!(recorder.shutdown(Duration::from_secs(2)).await);

        let snap = recorder.snapshot();
        let ctx_fam = &snap.families[0].1;
        assert_eq!(ctx_fam.generated, 1);
        assert_eq!(ctx_fam.export_unconfirmed, 1);
        let rx_fam = snap
            .families
            .iter()
            .find(|(n, _)| *n == "pq.aggregate_received")
            .unwrap();
        assert_eq!(rx_fam.1.export_rejected, 1);
        assert!(state.received.lock().unwrap().len() >= 3);
    }

    #[tokio::test]
    async fn grpc_http2_exporter_delivers_context_and_events_with_gzip() {
        let received = Arc::new(Mutex::new(Vec::<Record>::new()));
        let received_clone = received.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let received_inner = received_clone.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let service = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let received_req = received_inner.clone();
                            async move {
                                assert_eq!(
                                    req.uri().path(),
                                    "/opentelemetry.proto.collector.logs.v1.LogsService/Export"
                                );
                                let is_gzip = req
                                    .headers()
                                    .get("grpc-encoding")
                                    .and_then(|v| v.to_str().ok())
                                    == Some("gzip");
                                let body = http_body_util::BodyExt::collect(req.into_body())
                                    .await
                                    .unwrap()
                                    .to_bytes();
                                assert_eq!(body[0], u8::from(is_gzip));
                                let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]])
                                    as usize;
                                let payload = &body[5..5 + len];
                                let raw = if is_gzip {
                                    use std::io::Read as _;
                                    let mut dec = flate2::read::GzDecoder::new(payload);
                                    let mut out = Vec::new();
                                    dec.read_to_end(&mut out).unwrap();
                                    out
                                } else {
                                    payload.to_vec()
                                };
                                let proto =
                                    otlp::ExportLogsServiceRequest::decode(raw.as_slice()).unwrap();
                                let recs = otlp::decode_records_request(&proto).unwrap();
                                received_req.lock().unwrap().extend(recs);

                                let resp_proto =
                                    otlp::ExportLogsServiceResponse::default().encode_to_vec();
                                let mut frame = Vec::with_capacity(5 + resp_proto.len());
                                frame.push(0);
                                frame.extend_from_slice(&(resp_proto.len() as u32).to_be_bytes());
                                frame.extend_from_slice(&resp_proto);

                                Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/grpc+proto")
                                        .header("grpc-status", "0")
                                        .body(http_body_util::Full::new(Bytes::from(frame)))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, service)
                    .await;
                });
            }
        });

        let mut cfg = Config::new_for_test(
            format!("http://{addr}"),
            Protocol::Grpc,
            "node-grpc",
            "ctx-grpc",
            sample_context_data(),
        )
        .unwrap();
        cfg.settings.gzip = true;
        cfg.flush_interval = Duration::from_millis(50);

        let recorder = Recorder::start(cfg).unwrap();
        let pt = recorder.point();
        assert!(recorder.emit(
            "pq.aggregate_received",
            &pt,
            Mode::Production,
            json!({
                "message": { "topic": "/eth2/00000000/beacon_aggregate_and_proof/ssz_snappy", "transport": "gossipsub", "gossip_message_id": "0xbb" },
                "attempt": recorder.reference(),
                "received": pt,
            }),
        ));
        assert!(recorder.shutdown(Duration::from_secs(2)).await);

        let recs = received.lock().unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].event_name, "pq.context");
        assert_eq!(recs[1].event_name, "pq.aggregate_received");
    }
}
