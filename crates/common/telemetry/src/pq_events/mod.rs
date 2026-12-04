//! Post-quantum measurement events (`eth.telemetry/0.5`) and operational
//! Prometheus exporter-health accounting (`EXPORTER_HEALTH.md`).
//!
//! Enabled solely via `--telemetry-events=pq` on `ethlambda beacon` and
//! `ethlambda validator`. Does not install a `tracing` subscriber or forward
//! application logs; hooks check an atomic fast path and enqueue onto a bounded
//! channel with `try_send` so collector connectivity never blocks validator
//! duties.

pub mod duty;
pub mod gossip;
pub mod hardware;
pub mod health;
pub mod otlp;
pub mod proof;
pub mod settings;
pub mod traffic;

pub use health::{Counters, DropReason, FamilyCounters};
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

pub const SCHEMA_VERSION: &str = "eth.telemetry/0.5";
pub const MAX_COUNT: u64 = (1_u64 << 53) - 1;
pub const EVENT_NAMES: [&str; 10] = [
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
];

static GLOBAL: OnceLock<Arc<Recorder>> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(false);

/// Validate `--telemetry-events` selector list (`pq` is the one family emitted).
pub fn event_families(value: &str) -> Result<String, String> {
    if value.split(',').all(|family| family == "pq") {
        Ok("pq".to_owned())
    } else {
        Err(
            "--telemetry-events accepts pq (comma-separated, case-sensitive, no whitespace or empty selectors)"
                .into(),
        )
    }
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
    pub context_id: String,
    pub context_data: Value,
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

    fn validate(&self) -> Result<(), String> {
        settings::validate_url(&self.endpoint, self.settings.protocol)?;
        if self.node_id.is_empty()
            || self.service_name.is_empty()
            || self.context_id.is_empty()
            || !self.context_data.is_object()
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
}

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

        let recorder = Arc::new(Self {
            process_id,
            node_id: config.node_id.clone(),
            service_name: config.service_name.clone(),
            context_id: config.context_id.clone(),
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
        });

        let context_record = recorder.build_record(
            "pq.context",
            0,
            &recorder.point(),
            Mode::Production,
            config.context_data.clone(),
        );
        if validate_body(&context_record.data, config.max_record_bytes).is_err() {
            return Err(
                "PQ measurement context exceeds export limits or contains unsupported JSON values"
                    .into(),
            );
        }
        Health::initialize_metrics();
        health.generated(0);
        let context_log = to_log_record(&context_record, now_unix_ns());
        tokio::spawn(otlp::run(
            exporter,
            config,
            receiver,
            context_log,
            health,
            stop,
            finished,
            done,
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
        Record {
            schema_version: SCHEMA_VERSION.into(),
            event_name: event_name.into(),
            node_id: self.node_id.clone(),
            service_name: self.service_name.clone(),
            process_id: self.process_id.clone(),
            event_seq,
            context_id: self.context_id.clone(),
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

    pub async fn shutdown(&self, timeout: Duration) -> bool {
        self.stopped.store(true, Ordering::Relaxed);
        self.stop.notify_one();
        let completed = self.finished.notified();
        tokio::pin!(completed);
        completed.as_mut().enable();
        self.done.load(Ordering::Acquire) || tokio::time::timeout(timeout, completed).await.is_ok()
    }
}

#[inline]
pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn install_global(recorder: Arc<Recorder>) -> Result<(), Arc<Recorder>> {
    let res = GLOBAL.set(recorder);
    if res.is_ok() {
        ENABLED.store(true, Ordering::Release);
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
        ENABLED.store(false, Ordering::Release);
        let _ = recorder.shutdown(timeout).await;
    }
}

/// Shared BN / VC startup helper: reads standard `OTEL_*` environment settings,
/// builds `pq.context` with ethlambda's exact hook declarations, and installs
/// the global non-blocking [`Recorder`].
pub struct StartParams<'a> {
    pub role: &'a str,
    pub network: &'a str,
    pub genesis_root: String,
    pub genesis_time: u64,
    pub slot_duration: Duration,
    pub client_commit: &'a str,
    pub prover_revision: Option<&'a str>,
    pub prover_backend: Option<&'a str>,
    pub log_inverse_rate: Option<u64>,
    pub effective_prover_threads: Option<usize>,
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
    let config = Config::from_settings(settings, default_service, data)?;
    let recorder = Recorder::start(config)?;
    install_global(recorder)
        .map_err(|_| "PQ measurement recorder already initialized in this process".into())
}

/// The `pq.context` payload a process of `params.role` announces: chain
/// identity, prover parameters and ethlambda's hook declarations.
pub fn context_data(params: &StartParams<'_>, node_id: &str) -> Value {
    let bn = params.role == "bn";
    let mut data = json!({
        "network": if params.network.is_empty() { "custom" } else { params.network },
        "genesis_root": params.genesis_root,
        "genesis_unix_ns": Duration::from_secs(params.genesis_time).as_nanos().to_string(),
        "slot_ns": params.slot_duration.as_nanos().to_string(),
        "client_commit": if params.client_commit.is_empty() { "unavailable" } else { params.client_commit },
        "hardware_ref": hardware::hardware_ref(),
        "metrics_node_ref": format!("deployment:{node_id}"),
        "schedule_ref": "pq.duty_scheduled: collection_unix_ns and scheduled_publish_unix_ns from the network config's PQ aggregation offsets (staggered by seat); a proposal's target is its slot start",
        "gossip_id_algorithm": "ethereum-altair:sha256(domain4||topic_len_le_u64||topic||uncompressed_ssz)[0..20]",
        "instrumentation_revision": if bn {
            "ethlambda-eth.telemetry/0.5; registry 0.10.0; decoded original vote/bitlist/proof sizes; actual ordered committee length at validation; compressed payload bytes on receipt and publish; traffic nominal UTC boundaries anchored to fixed observer-start paired reading; duty cutoff (deadline_unix_ns): a committee seat's broadcast time, at which the node stops proving the seat and discards a proof finished later"
        } else {
            "ethlambda-eth.telemetry/0.5; registry 0.10.0; duty cutoff (deadline_unix_ns): a proposal's slot attestation-due time, at which a block not yet handed to the beacon node is abandoned"
        },
        "hooks": {
            "receipt": {
                "code_location": if bn {
                    "ethlambda_p2p::gossipsub::handler before application validation"
                } else {
                    "not_exposed: validator client has no gossip stack"
                },
                "decompression": "after",
                "deduplication": "after",
            },
            "validation_start": if bn {
                "ethlambda_p2p::beacon::pq::triage_pq_aggregate"
            } else {
                "not_exposed"
            },
            "validation_batching": if bn { "individual" } else { "not_applicable" },
            "validation_batch": if bn {
                "Not applicable: ethlambda validates each PQ aggregate individually in ethlambda_p2p::beacon::pq and HTTP submission."
            } else {
                "Not applicable: validator client submits duties to the beacon node over HTTP."
            },
            "validation_finish": if bn {
                "ethlambda_p2p::beacon::pq::triage_pq_aggregate after STARK proof verification"
            } else {
                "not_exposed"
            },
            "usable": if bn {
                "ethlambda_storage::Store::insert_pq_aggregate after proposal-pool insertion"
            } else {
                "not_exposed"
            },
            "publish": if bn {
                "ethlambda_p2p::swarm_adapter around gossipsub::Behaviour::publish (Ok -> network accepted/none, Duplicate -> duplicate_suppressed/duplicate, NoPeersSubscribedToTopic -> failed/no_peers, AllQueuesFull -> failed/queue_full, MessageTooLarge|SigningError|TransformFailed -> failed/encode_error, other PublishError -> failed/other; API acceptance does not confirm peer receipt)"
            } else {
                "not_exposed: HTTP submission is not network gossipsub publication"
            },
            "backend_start": if bn {
                "ethlambda_crypto::stark immediately before leanvm_prover::aggregate"
            } else {
                "not_exposed: STARK aggregation backend runs in beacon node"
            },
            "backend_finish": if bn {
                "ethlambda_crypto::stark immediately after leanvm_prover::aggregate returns"
            } else {
                "not_exposed"
            },
            "backend_scope": "One synchronous leanvm_prover::aggregate call; excludes caller candidate selection and SSZ wrapping.",
            "caller_scope": if bn {
                "Tokio spawn_blocking prover submission; aggregate traffic RX/TX copy hooks are internal to rust-libp2p gossipsub::Behaviour and declared unavailable."
            } else {
                "not_exposed; validator client has no gossip or STARK prover stack"
            },
            "proof_verify_scope": if bn {
                "Synchronous ethlambda_crypto::stark::verify_aggregated_signature wall elapsed"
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
            "gossip_id_algorithm": "ethereum-altair",
            "instrumentation_revision": "test",
            "hooks": {
                "receipt": {
                    "code_location": "test",
                    "decompression": "after",
                    "deduplication": "after"
                },
                "validation_start": "test",
                "validation_finish": "test",
                "usable": "test",
                "publish": "test",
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
                    "gossip_id": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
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
            "message": { "topic": "/eth2/00000000/beacon_aggregate_and_proof/ssz_snappy", "gossip_id": "0xaa" },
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
                "message": { "topic": "/eth2/00000000/beacon_aggregate_and_proof/ssz_snappy", "gossip_id": "0xbb" },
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
