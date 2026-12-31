//! Measurement events (`eth.telemetry/0.6`, registry `0.19.0`): the `cl`
//! consensus-object family, its `cl-attestation` individual-vote and `cl-ptc`
//! PTC vote profiles, and the `orbit` proposer and verifier family, with
//! operational Prometheus exporter-health accounting
//! (`spec/exporter-health.md`).
//!
//! Enabled solely via `--telemetry-events` (`cl`, `cl-attestation`, `cl-ptc`
//! and `orbit` on `ethlambda beacon`, `orbit` on `ethlambda validator`). Does not install a
//! `tracing` subscriber or forward application logs; hooks check an atomic
//! fast path and enqueue onto a bounded channel with `try_send`, so collector
//! connectivity never blocks consensus work or validator duties.
//!
//! One [`Recorder`] per process owns the process UUID, the shared
//! `event_seq` allocator, the exporter and the immutable contexts: one per
//! [`Profile`], the `orbit` profile taking another wherever the fork digest of
//! the slots it measures changes ([`Context::from_slot`]), and more when the
//! process adopts another fork schedule
//! ([`Recorder::orbit_schedule_changed`]). Each profile's
//! bounded tracking state lives in the recorder too ([`cl`], [`attestation`],
//! [`ptc`], [`orbit`]), so a test can run independent recorders side by side;
//! production hooks reach the one installed by [`install_global`].

pub mod attestation;
mod budget;
pub mod cl;
pub mod health;
pub mod link;
pub mod orbit;
pub mod otlp;
pub mod ptc;
pub mod publication;
pub mod settings;
#[cfg(feature = "test-utils")]
pub mod test_collector;
pub mod votes;

pub use health::{Counters, DropReason, FamilyCounters, LossReason};
pub use settings::{ExportSettings, Protocol};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Notify, mpsc};

use budget::Budget;
use health::Health;
use otlp::{Exporter, Queued, build_resource, now_unix_ns, to_log_record};

pub const SCHEMA_VERSION: &str = "eth.telemetry/0.6";
/// The measurement registry revision these records follow.
pub const REGISTRY_VERSION: &str = "0.19.0";
/// The OTLP instrumentation scope every record is exported under.
pub const INSTRUMENTATION_SCOPE: &str = "ethlambda.eth.telemetry";
pub const MAX_COUNT: u64 = (1_u64 << 53) - 1;

/// Every event this process can emit, in the order of the exporter-health
/// series and of the exporter's per-event request groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    ClContext,
    ClObjectPublication,
    ClObjectReceived,
    ClObjectProcessed,
    ClObjectStage,
    ClAttestationSubscription,
    OrbitContext,
    OrbitDutyScheduled,
    OrbitDutyCompleted,
    OrbitProposalAttempt,
    OrbitBlockVerification,
}

impl Event {
    pub const ALL: [Self; 11] = [
        Self::ClContext,
        Self::ClObjectPublication,
        Self::ClObjectReceived,
        Self::ClObjectProcessed,
        Self::ClObjectStage,
        Self::ClAttestationSubscription,
        Self::OrbitContext,
        Self::OrbitDutyScheduled,
        Self::OrbitDutyCompleted,
        Self::OrbitProposalAttempt,
        Self::OrbitBlockVerification,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::ClContext => "eth.cl.context",
            Self::ClObjectPublication => "eth.cl.object_publication",
            Self::ClObjectReceived => "eth.cl.object_received",
            Self::ClObjectProcessed => "eth.cl.object_processed",
            Self::ClObjectStage => "eth.cl.object_stage",
            Self::ClAttestationSubscription => "eth.cl.attestation_subscription",
            Self::OrbitContext => "eth.orbit.context",
            Self::OrbitDutyScheduled => "eth.orbit.duty_scheduled",
            Self::OrbitDutyCompleted => "eth.orbit.duty_completed",
            Self::OrbitProposalAttempt => "eth.orbit.proposal_attempt",
            Self::OrbitBlockVerification => "eth.orbit.block_verification",
        }
    }

    /// The position of this event in [`Event::ALL`].
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The log attribute prefix of this event's payload fields
    /// (`spec/common.md`, "Wire representation").
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::ClContext
            | Self::ClObjectPublication
            | Self::ClObjectReceived
            | Self::ClObjectProcessed
            | Self::ClObjectStage
            | Self::ClAttestationSubscription => "eth.cl.",
            Self::OrbitContext
            | Self::OrbitDutyScheduled
            | Self::OrbitDutyCompleted
            | Self::OrbitProposalAttempt
            | Self::OrbitBlockVerification => "eth.orbit.",
        }
    }

    /// Whether observations of this event can be lost before a record is
    /// built from them (`pq_measurement_observation_losses_total`). A context
    /// is built at start, from configuration alone.
    pub const fn can_lose_observations(self) -> bool {
        !matches!(self, Self::ClContext | Self::OrbitContext)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|event| event.name() == name)
    }
}

/// The immutable context a record refers to: one per enabled profile. The
/// `cl`, `cl-attestation` and `cl-ptc` profiles each announce an
/// `eth.cl.context`, under its own context ID, since a vote profile's context
/// covers its one object kind alone (`schemas/cl.schema.json`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Signed beacon blocks and execution payload envelopes.
    Cl,
    /// Individual attestations and effective subnet subscriptions.
    Attestation,
    /// Individual payload timeliness committee votes.
    Ptc,
    /// Orbit proposal duties, packing and block signature verification.
    Orbit,
}

impl Profile {
    pub const ALL: [Self; 4] = [Self::Cl, Self::Attestation, Self::Ptc, Self::Orbit];

    pub const fn index(self) -> usize {
        self as usize
    }

    /// The selector that enables this profile.
    pub const fn selector(self) -> &'static str {
        match self {
            Self::Cl => "cl",
            Self::Attestation => "cl-attestation",
            Self::Ptc => "cl-ptc",
            Self::Orbit => "orbit",
        }
    }

    /// The context event this profile announces.
    pub const fn context_event(self) -> Event {
        match self {
            Self::Cl | Self::Attestation | Self::Ptc => Event::ClContext,
            Self::Orbit => Event::OrbitContext,
        }
    }
}

/// The profiles a `--telemetry-events` value selects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Selectors {
    pub cl: bool,
    pub cl_attestation: bool,
    pub cl_ptc: bool,
    pub orbit: bool,
}

/// The selectors `ethlambda beacon` implements.
pub const BEACON_SELECTORS: &[&str] = &["cl", "cl-attestation", "cl-ptc", "orbit"];
/// The selectors `ethlambda validator` implements: it publishes over HTTP and
/// has no gossip stack, so only its own proposer duties are measured.
pub const VALIDATOR_SELECTORS: &[&str] = &["orbit"];

impl Selectors {
    /// Parse a `--telemetry-events` value: a case-sensitive, comma-separated
    /// list of selectors with no whitespace, empty items or wildcards. A
    /// selector given twice is idempotent. `allowed` names the selectors this
    /// process implements; any other one, registered (`pq`, `wap`,
    /// `bandwidth`, and on the validator client every `cl` profile) or not, is
    /// a configuration error, since a client must refuse a family it does not
    /// implement.
    pub fn parse(value: &str, allowed: &[&str]) -> Result<Self, String> {
        let mut selectors = Self::default();
        for selector in value.split(',') {
            if !allowed.contains(&selector) {
                return Err(format!(
                    "--telemetry-events accepts {} (comma-separated, case-sensitive, no whitespace, empty items or wildcards)",
                    allowed.join(", ")
                ));
            }
            match selector {
                "cl" => selectors.cl = true,
                "cl-attestation" => selectors.cl_attestation = true,
                "cl-ptc" => selectors.cl_ptc = true,
                "orbit" => selectors.orbit = true,
                _ => unreachable!("every allowed selector is matched above"),
            }
        }
        Ok(selectors)
    }

    /// Whether `profile` is selected.
    pub const fn has(self, profile: Profile) -> bool {
        match profile {
            Profile::Cl => self.cl,
            Profile::Attestation => self.cl_attestation,
            Profile::Ptc => self.cl_ptc,
            Profile::Orbit => self.orbit,
        }
    }

    /// The canonical selector list, in [`Profile::ALL`] order.
    pub fn canonical(self) -> String {
        Profile::ALL
            .into_iter()
            .filter(|profile| self.has(*profile))
            .map(Profile::selector)
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Validate a beacon node's `--telemetry-events` (any of [`BEACON_SELECTORS`]).
pub fn beacon_selectors(value: &str) -> Result<String, String> {
    Selectors::parse(value, BEACON_SELECTORS).map(Selectors::canonical)
}

/// Validate a validator client's `--telemetry-events` (`orbit`).
pub fn validator_selectors(value: &str) -> Result<String, String> {
    Selectors::parse(value, VALIDATOR_SELECTORS).map(Selectors::canonical)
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

/// A paired source clock reading (`spec/common.md`, "Source clocks").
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

    pub(crate) fn mono(&self) -> u64 {
        self.mono_ns.parse().unwrap_or_default()
    }
}

/// A wall and monotonic reading taken together, without the allocations of a
/// [`Point`]: what a hook captures at a boundary whose record is built later
/// (or not at all). Converted against the recorder's monotonic origin by
/// [`Recorder::point_at`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub wall: SystemTime,
    pub mono: Instant,
}

impl Stamp {
    pub fn now() -> Self {
        Self {
            wall: SystemTime::now(),
            mono: Instant::now(),
        }
    }
}

impl From<(SystemTime, Instant)> for Stamp {
    fn from((wall, mono): (SystemTime, Instant)) -> Self {
        Self { wall, mono }
    }
}

/// A local reference (`{process_id, id}`), never reused within a process.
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

/// The chain timeline every observation window and the two-slot summary
/// horizon are read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainClock {
    pub genesis_unix_ns: u128,
    pub slot_ns: u128,
}

impl ChainClock {
    pub fn new(genesis_time: u64, slot_duration: Duration) -> Self {
        Self {
            genesis_unix_ns: u128::from(genesis_time).saturating_mul(1_000_000_000),
            slot_ns: slot_duration.as_nanos().max(1),
        }
    }

    /// The slot a UTC reading falls in (0 before genesis).
    pub fn slot_at(self, unix_ns: u128) -> u64 {
        unix_ns
            .saturating_sub(self.genesis_unix_ns)
            .checked_div(self.slot_ns)
            .map_or(0, |slot| u64::try_from(slot).unwrap_or(u64::MAX))
    }

    /// `slots` slots in nanoseconds.
    pub fn slots_ns(self, slots: u64) -> u64 {
        u64::try_from(self.slot_ns.saturating_mul(u128::from(slots))).unwrap_or(u64::MAX)
    }

    /// The UTC start of `slot`, in nanoseconds.
    pub fn slot_start_unix_ns(self, slot: u64) -> u128 {
        self.genesis_unix_ns
            .saturating_add(self.slot_ns.saturating_mul(u128::from(slot)))
    }
}

/// One immutable context a recorder announces.
#[derive(Debug, Clone)]
pub struct Context {
    pub profile: Profile,
    pub id: String,
    /// The payload. Its `clock.source_process_id`, when present, is set by
    /// [`Recorder::start`].
    pub data: Value,
    /// The first slot whose records refer to it. Zero but for the `orbit`
    /// profile, whose context names a fork digest and so is replaced by
    /// another at each slot that digest changes at.
    pub from_slot: u64,
}

impl Context {
    pub fn new(profile: Profile, id: impl Into<String>, data: Value) -> Self {
        Self {
            profile,
            id: id.into(),
            data,
            from_slot: 0,
        }
    }

    pub fn from_slot(mut self, slot: u64) -> Self {
        self.from_slot = slot;
        self
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub settings: ExportSettings,
    pub contexts: Vec<Context>,
    pub clock: ChainClock,
    /// The attestation profile's sampling policy, when it is on.
    pub attestation_sampling: Option<votes::Sampling>,
    /// The PTC profile's sampling policy, when it is on.
    pub ptc_sampling: Option<votes::Sampling>,
    /// What builds the `orbit` profile's context for a fork digest the
    /// process learns of after start, when the profile is on and was built
    /// by [`build_config_with`].
    pub orbit_contexts: Option<orbit::ContextSource>,
    pub queue_capacity: usize,
    pub batch_size: usize,
    pub max_record_bytes: usize,
    pub export_timeout: Duration,
    pub flush_interval: Duration,
}

impl Config {
    /// A configuration with no PTC profile.
    pub fn new(
        settings: ExportSettings,
        contexts: Vec<Context>,
        clock: ChainClock,
        attestation_sampling: Option<votes::Sampling>,
    ) -> Result<Self, String> {
        Self::with_sampling(settings, contexts, clock, attestation_sampling, None)
    }

    /// A configuration whose vote profiles sample as `attestation_sampling`
    /// and `ptc_sampling` say, each `None` exactly when its profile is off.
    pub fn with_sampling(
        settings: ExportSettings,
        contexts: Vec<Context>,
        clock: ChainClock,
        attestation_sampling: Option<votes::Sampling>,
        ptc_sampling: Option<votes::Sampling>,
    ) -> Result<Self, String> {
        let config = Self {
            export_timeout: settings.timeout,
            settings,
            contexts,
            clock,
            attestation_sampling,
            ptc_sampling,
            orbit_contexts: None,
            queue_capacity: 8_192,
            batch_size: 128,
            max_record_bytes: 65_536,
            flush_interval: Duration::from_secs(1),
        };
        config.validate()?;
        Ok(config)
    }

    pub fn endpoint(&self) -> &str {
        &self.settings.endpoint
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        settings::validate_url(&self.settings.endpoint, self.settings.protocol)?;
        self.settings.validate_tls()?;
        let mut ids: Vec<&str> = Vec::new();
        let mut latest: [Option<u64>; Profile::ALL.len()] = [None; Profile::ALL.len()];
        for context in &self.contexts {
            let id = context.id.as_str();
            if id.is_empty() || ids.contains(&id) || !context.data.is_object() {
                return Err("every measurement context needs its own nonempty ID".into());
            }
            let previous = latest[context.profile.index()].replace(context.from_slot);
            let follows = match previous {
                None => true,
                Some(slot) => context.profile == Profile::Orbit && slot < context.from_slot,
            };
            if !follows {
                return Err(
                    "a measurement profile announces one context, and the orbit profile one per fork digest, in slot order"
                        .into(),
                );
            }
            ids.push(id);
        }
        let attestation = latest[Profile::Attestation.index()].is_some();
        if attestation != self.attestation_sampling.is_some() {
            return Err("the attestation profile needs its sampling policy, and only it".into());
        }
        let ptc = latest[Profile::Ptc.index()].is_some();
        if ptc != self.ptc_sampling.is_some() {
            return Err("the PTC profile needs its sampling policy, and only it".into());
        }
        if self.settings.node_id.is_empty()
            || self.settings.service_name.is_empty()
            || self.contexts.is_empty()
            || self.queue_capacity == 0
            || self.queue_capacity > 65_536
            || self.batch_size == 0
            || self.batch_size > 512
            || self.max_record_bytes == 0
            || self.max_record_bytes > 1_048_576
            || self.export_timeout.is_zero()
            || self.flush_interval.is_zero()
            || self.clock.slot_ns == 0
        {
            return Err("invalid measurement identity or bounded exporter configuration".into());
        }
        Ok(())
    }
}

/// The budget a context record is checked against: a context is announced
/// rarely and describes every hook in words, so it is allowed more
/// than a per-event record ([`Config::max_record_bytes`]).
const MAX_CONTEXT_BYTES: usize = 262_144;

/// How long [`Recorder::shutdown`] waits past its deadline for the exporter
/// to count what the deadline cut off.
const SHUTDOWN_ACCOUNTING_MARGIN: Duration = Duration::from_millis(250);

/// The most contexts a recorder holds at once: its profiles' at start and
/// the `orbit` ones a changed fork schedule adds, less those a later schedule
/// left behind. A schedule whose digests cannot all have one is adopted with
/// the slots of those left without a context counted as lost.
pub const MAX_CONTEXTS: usize = 64;

/// A context a recorder holds, and whether it was announced.
pub(crate) struct HeldContext {
    context: Context,
    /// Set once the announcement is in the export queue (or was handed to the
    /// exporter at start), so a record that reads it set follows its context.
    announced: AtomicBool,
}

/// The contexts a recorder holds, and which of them each slot's `orbit`
/// records refer to.
struct Contexts {
    /// Every context this process can announce, by position. A position
    /// names one context for the life of the process and is never reused: it
    /// is what a queued record, and the exporter, know each by. An `orbit`
    /// context is removed once a schedule adopted later leaves it behind and
    /// no open duty is pinned to it.
    held: BTreeMap<usize, Arc<HeldContext>>,
    /// The position the next context takes.
    next: usize,
    /// The `orbit` profile's schedule: the first slot each entry covers, in
    /// slot order, with the position of its context in `held`, or `None`
    /// where [`MAX_CONTEXTS`] left its digest without one. Replaced when the
    /// process adopts another fork schedule; empty when the profile is off.
    orbit: Vec<(u64, Option<usize>)>,
}

impl Contexts {
    /// The position of the context `profile`'s records of `slot` refer to:
    /// for `orbit`, the latest that starts at or before the slot, or the
    /// first for a slot before them all.
    fn index(&self, profile: Profile, slot: u64) -> Option<usize> {
        if profile != Profile::Orbit {
            return self
                .held
                .iter()
                .find(|(_, held)| held.context.profile == profile)
                .map(|(index, _)| *index);
        }
        let mut found = None;
        for &(from_slot, index) in &self.orbit {
            if found.is_none() || from_slot <= slot {
                found = Some(index);
            }
        }
        found.flatten()
    }

    /// Whether `profile` is on: for `orbit`, whether it has a schedule, even
    /// one whose entries have no context.
    fn has(&self, profile: Profile) -> bool {
        match profile {
            Profile::Orbit => !self.orbit.is_empty(),
            _ => self.index(profile, 0).is_some(),
        }
    }
}

/// `data` with the clock naming `process_id` as the process every point is
/// read from, checked against the context budget.
fn finish_context_data(
    mut data: Value,
    process_id: &str,
    max_record_bytes: usize,
) -> Option<Value> {
    if let Some(clock) = data.get_mut("clock").and_then(Value::as_object_mut) {
        clock.insert("source_process_id".into(), process_id.into());
    }
    let budget = max_record_bytes.max(MAX_CONTEXT_BYTES);
    validate_body(&data, budget).ok()?;
    Some(data)
}

pub struct Recorder {
    process_id: String,
    node_id: String,
    service_name: String,
    /// Every context this process can announce, [`Config::contexts`]' first
    /// and in its order, and the `orbit` schedule. Read by every record and
    /// written only when the fork schedule changes.
    contexts: RwLock<Contexts>,
    /// What builds an `orbit` context the process learns of after start.
    orbit_contexts: Option<orbit::ContextSource>,
    /// Held while a context is announced on its first use, so it is announced
    /// once. Never taken for a context already announced.
    announcing: Mutex<()>,
    /// What every [`Point::mono_ns`] counts from: the recorder's start
    /// (`clock.monotonic_origin`).
    origin: Instant,
    clock: ChainClock,
    /// The highest receiver slot read so far: windows never move back with a
    /// wall clock stepped back.
    last_slot: AtomicU64,
    next_seq: AtomicU64,
    next_ref: AtomicU64,
    /// Who hands this node's Beacon API its objects, when the operator says.
    producer: Option<String>,
    max_record_bytes: usize,
    sender: mpsc::Sender<Queued>,
    health: Arc<Health>,
    stopped: AtomicBool,
    stop: Arc<Notify>,
    finished: Arc<Notify>,
    done: Arc<AtomicBool>,
    /// When the exporter must stop exporting, set by [`Self::shutdown`]: it
    /// bounds the shutdown drain and any export already in flight.
    drain_deadline: tokio::sync::watch::Sender<Option<tokio::time::Instant>>,
    /// The pending summaries of this process, one entry each: the `cl`
    /// profile's open processing attempts and stage correlations, and the
    /// open publications of every CL profile ([`cl::MAX_TRACKED`]).
    pub(crate) pending_summaries: Budget,
    pub(crate) cl: cl::Tracker,
    pub(crate) attestation: attestation::Tracker,
    pub(crate) ptc: ptc::Tracker,
    pub(crate) orbit: orbit::Tracker,
}

impl Recorder {
    pub fn start(config: Config) -> Result<Arc<Self>, String> {
        config.validate()?;
        tokio::runtime::Handle::try_current()
            .map_err(|_| "the measurement exporter requires a Tokio runtime")?;
        let process_id = uuid::Uuid::new_v4().to_string();
        let resource = build_resource(&config.settings, &process_id);
        let exporter = Exporter::new(&config, resource)?;
        let (sender, receiver) = mpsc::channel(config.queue_capacity);
        let health = Arc::new(Health::default());
        let stop = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        let done = Arc::new(AtomicBool::new(false));
        let (drain_deadline, deadline) = tokio::sync::watch::channel(None);

        if config.contexts.len() > MAX_CONTEXTS {
            return Err(format!("a recorder holds at most {MAX_CONTEXTS} contexts"));
        }
        let mut held = BTreeMap::new();
        let mut orbit_schedule = Vec::new();
        for context in &config.contexts {
            // The context names the process whose clock every point is read
            // from, which is this one, known only now.
            let Some(data) =
                finish_context_data(context.data.clone(), &process_id, config.max_record_bytes)
            else {
                return Err(format!(
                    "{} ({}) exceeds export limits or contains unsupported JSON values",
                    context.profile.context_event().name(),
                    context.profile.selector()
                ));
            };
            if context.profile == Profile::Orbit {
                orbit_schedule.push((context.from_slot, Some(held.len())));
            }
            let context = HeldContext {
                context: Context {
                    data,
                    ..context.clone()
                },
                announced: AtomicBool::new(false),
            };
            held.insert(held.len(), Arc::new(context));
        }
        let recorder = Arc::new(Self {
            process_id,
            node_id: config.settings.node_id.clone(),
            service_name: config.settings.service_name.clone(),
            contexts: RwLock::new(Contexts {
                next: held.len(),
                held,
                orbit: orbit_schedule,
            }),
            orbit_contexts: config.orbit_contexts.clone(),
            announcing: Mutex::new(()),
            origin: Instant::now(),
            clock: config.clock,
            last_slot: AtomicU64::new(0),
            next_seq: AtomicU64::new(0),
            next_ref: AtomicU64::new(0),
            producer: config
                .settings
                .resources
                .get(settings::PRODUCER_ATTRIBUTE)
                .cloned(),
            max_record_bytes: config.max_record_bytes,
            sender,
            health: health.clone(),
            stopped: AtomicBool::new(false),
            stop: stop.clone(),
            finished: finished.clone(),
            done: done.clone(),
            drain_deadline,
            pending_summaries: Budget::new(cl::MAX_TRACKED),
            cl: cl::Tracker::default(),
            attestation: attestation::Tracker::new(config.attestation_sampling.clone()),
            ptc: ptc::Tracker::new(config.ptc_sampling.clone()),
            orbit: orbit::Tracker::default(),
        });

        // Each enabled profile announces the context in force now, under its
        // own context ID, from the one process-wide sequence. A later one of
        // the orbit profile's is announced when a record first needs it.
        Health::initialize_metrics();
        let at = recorder.point();
        let slot = recorder.receiver_slot_at(&at);
        let mut announced = Vec::new();
        for profile in Profile::ALL {
            let Some((index, held)) = recorder.context_at(profile, slot) else {
                continue;
            };
            let log = recorder
                .context_record(&held, &at)
                .ok_or("the event sequence starts at zero")?;
            held.announced.store(true, Ordering::Release);
            announced.push(otlp::ContextEntry {
                context: index,
                held: Arc::downgrade(&held),
                profile,
                log,
            });
        }
        tokio::spawn(otlp::run(
            exporter, config, receiver, announced, health, stop, finished, done, deadline,
        ));
        Ok(recorder)
    }

    /// The role of an object the Beacon API was handed, not built here.
    pub(crate) fn submission_role(&self) -> publication::Role {
        match &self.producer {
            Some(reference) => publication::Role::ConfiguredProducer {
                reference: reference.clone(),
            },
            None => publication::Role::ApiSubmission,
        }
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

    /// The ID of the context `profile`'s records of `slot` refer to, while the
    /// profile is on.
    pub fn context_id(&self, profile: Profile, slot: u64) -> Option<String> {
        let (_, held) = self.context_at(profile, slot)?;
        Some(held.context.id.clone())
    }

    /// Whether `profile` is on.
    pub fn has(&self, profile: Profile) -> bool {
        self.contexts().has(profile)
    }

    fn contexts(&self) -> RwLockReadGuard<'_, Contexts> {
        self.contexts.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn contexts_mut(&self) -> RwLockWriteGuard<'_, Contexts> {
        self.contexts
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The context of `profile` in force at `slot`, with its position: for
    /// `orbit`, the latest of the schedule that starts at or before it, or
    /// the schedule's first for a slot before them all.
    fn context_at(&self, profile: Profile, slot: u64) -> Option<(usize, Arc<HeldContext>)> {
        let contexts = self.contexts();
        let index = contexts.index(profile, slot)?;
        Some((index, contexts.held.get(&index)?.clone()))
    }

    /// The process adopted another fork schedule, under which a PQ block can
    /// be published under `digests` (each with the first slot it covers, in
    /// slot order): from now on each slot's `orbit` records refer to the
    /// context of its digest there. A digest the process already holds a
    /// context for keeps it, and its ID; a new one takes a context of its own,
    /// announced now if it is in force at the current slot, else ahead of the
    /// first record that needs it. An `orbit` context the schedule leaves
    /// behind is reclaimed unless an open duty is pinned to it; scheduled
    /// again later, its digest takes a new context under the same ID,
    /// announced again. A digest that finds no room within [`MAX_CONTEXTS`]
    /// then (the one in force now first, then the later ones, then the
    /// earlier ones) is left without a context, its slots' records counted
    /// as lost observations rather than emitted under another digest's.
    /// Nothing changes while the profile is off, and a schedule out of order
    /// or empty, or with a context past the export limits, is not adopted,
    /// with a warning: the records go on under the schedule held.
    pub fn orbit_schedule_changed(&self, digests: &[(u64, [u8; 4])]) {
        let Some(source) = &self.orbit_contexts else {
            return;
        };
        let in_order = digests.windows(2).all(|pair| pair[0].0 < pair[1].0);
        if digests.is_empty() || !in_order {
            tracing::warn!(
                ?digests,
                "Not adopting an Orbit fork digest schedule that is empty or out of slot order"
            );
            return;
        }
        let slot = self.receiver_slot_at(&self.point());
        // The duties ahead of the contexts, as a duty is scheduled: no duty
        // pins a context between the reading of the pinned ones and the
        // reclaiming of the rest.
        let duties = self.orbit.duties();
        let pinned = duties.pinned_contexts();
        let mut contexts = self.contexts_mut();
        let ids: Vec<String> = digests
            .iter()
            .map(|&(_, fork_digest)| source.id(fork_digest))
            .collect();
        let mut schedule = Vec::with_capacity(digests.len());
        // The digests with no context yet, each once: its schedule entry and
        // its context.
        let mut new: Vec<(usize, Context)> = Vec::new();
        for (entry, (&(from_slot, fork_digest), id)) in digests.iter().zip(&ids).enumerate() {
            let held_at = contexts
                .held
                .iter()
                .find(|(_, held)| held.context.id == *id)
                .map(|(index, _)| *index);
            if held_at.is_none() && !new.iter().any(|(_, context)| context.id == *id) {
                let data = finish_context_data(
                    source.data(fork_digest),
                    &self.process_id,
                    self.max_record_bytes,
                );
                let Some(data) = data else {
                    tracing::warn!(
                        fork_digest = %hex(&fork_digest),
                        "Not adopting an Orbit fork digest schedule: a context exceeds the \
                         export limits"
                    );
                    return;
                };
                let context = Context::new(Profile::Orbit, id.clone(), data).from_slot(from_slot);
                new.push((entry, context));
            }
            schedule.push((from_slot, held_at));
        }
        let kept: BTreeSet<usize> = schedule.iter().filter_map(|(_, index)| *index).collect();
        contexts.held.retain(|index, held| {
            held.context.profile != Profile::Orbit || kept.contains(index) || pinned.contains(index)
        });
        let in_force = schedule
            .iter()
            .rposition(|(from_slot, _)| *from_slot <= slot)
            .unwrap_or(0);
        new.sort_by_key(|(entry, _)| (*entry < in_force, entry.abs_diff(in_force)));
        let mut unrepresented = 0;
        for (_, context) in new {
            if contexts.held.len() >= MAX_CONTEXTS {
                unrepresented += 1;
                continue;
            }
            let index = contexts.next;
            contexts.next += 1;
            let held = HeldContext {
                context,
                announced: AtomicBool::new(false),
            };
            contexts.held.insert(index, Arc::new(held));
        }
        for ((_, index), id) in schedule.iter_mut().zip(&ids) {
            if index.is_none() {
                *index = contexts
                    .held
                    .iter()
                    .find(|(_, held)| held.context.id == *id)
                    .map(|(index, _)| *index);
            }
        }
        contexts.orbit = schedule;
        drop(contexts);
        drop(duties);
        if unrepresented > 0 {
            tracing::warn!(
                unrepresented,
                max = MAX_CONTEXTS,
                "Adopting an Orbit fork digest schedule with more digests than a recorder holds \
                 contexts for: the records of the slots of those left without one are counted \
                 as lost observations"
            );
        }
        if !self.stopped.load(Ordering::Relaxed)
            && let Some((index, held)) = self.context_at(Profile::Orbit, slot)
        {
            self.announce(index, &held);
        }
    }

    /// Announce the context `held` at `index`, unless it was: queued ahead of
    /// the record that needs it. One the full queue drops is counted, and the
    /// next record that needs it tries again.
    fn announce(&self, index: usize, held: &Arc<HeldContext>) {
        if held.announced.load(Ordering::Acquire) {
            return;
        }
        let _announcing = self
            .announcing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if held.announced.load(Ordering::Acquire) {
            return;
        }
        let profile = held.context.profile;
        let Some(log) = self.context_record(held, &self.point()) else {
            return;
        };
        let entry = otlp::ContextEntry {
            context: index,
            held: Arc::downgrade(held),
            profile,
            log,
        };
        match self.sender.try_send(Queued::Context(entry)) {
            Ok(()) => held.announced.store(true, Ordering::Release),
            Err(_) => self
                .health
                .dropped(profile.context_event(), DropReason::QueueFull, 1),
        }
    }

    /// The record announcing the context `held`, read at `at`, counted
    /// generated. `None` once the sequence has run out.
    fn context_record(&self, held: &HeldContext, at: &Point) -> Option<otlp::LogRecord> {
        let context = &held.context;
        let event = context.profile.context_event();
        self.health.generated(event);
        let Some(seq) = self.next_event_seq() else {
            self.health.dropped(event, DropReason::Other, 1);
            return None;
        };
        let data = context.data.clone();
        let record = self.build_record(event, &context.id, seq, at, Mode::Production, data);
        Some(to_log_record(&record, event, now_unix_ns()))
    }

    fn next_event_seq(&self) -> Option<u64> {
        self.next_seq
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_COUNT).then_some(n + 1)
            })
            .ok()
    }

    pub fn clock(&self) -> ChainClock {
        self.clock
    }

    pub fn point(&self) -> Point {
        self.point_at(Stamp::now())
    }

    /// The [`Point`] of a reading taken earlier with [`Stamp::now`].
    pub fn point_at(&self, stamp: Stamp) -> Point {
        Point {
            process_id: self.process_id.clone(),
            unix_ns: unix_ns(stamp.wall).to_string(),
            mono_ns: self.mono_ns(stamp.mono).to_string(),
        }
    }

    /// Nanoseconds from this process's monotonic origin to `instant` (zero
    /// for an instant before the recorder started).
    pub fn mono_ns(&self, instant: Instant) -> u64 {
        duration_ns(instant.saturating_duration_since(self.origin))
    }

    pub fn monotonic_ns(&self) -> u64 {
        duration_ns(self.origin.elapsed())
    }

    /// The receiver's slot for observation windows at the UTC reading
    /// `unix_ns`: read from its own wall clock, independent of any object's
    /// claims, and held nondecreasing (`spec/cl.md`, "Observation windows").
    pub(crate) fn receiver_slot(&self, unix_ns: u128) -> u64 {
        let raw = self.clock.slot_at(unix_ns);
        self.last_slot.fetch_max(raw, Ordering::Relaxed).max(raw)
    }

    pub(crate) fn receiver_slot_at(&self, at: &Point) -> u64 {
        self.receiver_slot(at.unix_ns.parse().unwrap_or_default())
    }

    /// The two-slot horizon unresolved summaries close at, in nanoseconds.
    pub(crate) fn horizon_ns(&self) -> u64 {
        self.clock.slots_ns(SUMMARY_TIMEOUT_SLOTS)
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

    /// Emit one record of `event` under the context of `profile` in force now.
    /// Never waits for the exporter: a full queue drops the record and counts
    /// it.
    pub fn emit(&self, event: Event, profile: Profile, at: &Point, data: Value) -> bool {
        self.emit_at_slot(event, profile, self.receiver_slot_at(at), at, data)
    }

    /// [`Self::emit`] for a record about `slot`, whose context is the one in
    /// force at that slot rather than at the time it is built.
    pub(crate) fn emit_at_slot(
        &self,
        event: Event,
        profile: Profile,
        slot: u64,
        at: &Point,
        data: Value,
    ) -> bool {
        // A profile without a context has no record to build. An `orbit`
        // slot the schedule could not give a context loses its record.
        let Some((context, held)) = self.context_at(profile, slot) else {
            if self.has(profile) {
                self.record_observation_losses(event, LossReason::Capacity, 1);
            }
            return false;
        };
        self.emit_under(event, context, &held, at, data)
    }

    /// The position of the context `profile`'s records of `slot` refer to
    /// now: what a record pinned to the context in force when something began
    /// keeps ([`Self::emit_in_context`]).
    pub(crate) fn context_index(&self, profile: Profile, slot: u64) -> Option<usize> {
        self.contexts().index(profile, slot)
    }

    /// Emit one record of `event` under the context at position `context`,
    /// whichever the schedule names now: a record related to an earlier one
    /// stays under that one's context.
    pub(crate) fn emit_in_context(
        &self,
        event: Event,
        context: usize,
        at: &Point,
        data: Value,
    ) -> bool {
        let held = self.contexts().held.get(&context).cloned();
        // Reclaimed by a schedule change once the duty it was pinned to was
        // no longer open, with this record still to be built.
        let Some(held) = held else {
            self.record_observation_losses(event, LossReason::Expired, 1);
            return false;
        };
        self.emit_under(event, context, &held, at, data)
    }

    /// Emit one record of `event` under the context `held`, at `context`.
    fn emit_under(
        &self,
        event: Event,
        context: usize,
        held: &Arc<HeldContext>,
        at: &Point,
        data: Value,
    ) -> bool {
        // Ahead of the record's own sequence number, so the context it refers
        // to precedes it in the sequence as in the queue.
        if !self.stopped.load(Ordering::Relaxed) {
            self.announce(context, held);
        }
        self.health.generated(event);
        let Some(event_seq) = self.next_event_seq() else {
            self.health.dropped(event, DropReason::Other, 1);
            return false;
        };
        if self.stopped.load(Ordering::Relaxed) {
            self.health.dropped(event, DropReason::Shutdown, 1);
            return false;
        }
        if at.unix_ns.parse::<u64>().is_err() || at.process_id != self.process_id {
            self.health.dropped(event, DropReason::RecordInvalid, 1);
            return false;
        }
        if let Err(reason) = validate_body(&data, self.max_record_bytes) {
            self.health.dropped(event, reason, 1);
            return false;
        }
        let record = self.build_record(
            event,
            &held.context.id,
            event_seq,
            at,
            Mode::Production,
            data,
        );
        let log = to_log_record(&record, event, now_unix_ns());
        let entry = otlp::RecordEntry {
            event,
            context,
            _held: Arc::clone(held),
            log,
        };
        match self.sender.try_send(Queued::Record(entry)) {
            Ok(()) => true,
            Err(_) => {
                self.health.dropped(event, DropReason::QueueFull, 1);
                false
            }
        }
    }

    fn build_record(
        &self,
        event: Event,
        context_id: &str,
        event_seq: u64,
        at: &Point,
        mode: Mode,
        data: Value,
    ) -> Record {
        Record {
            schema_version: SCHEMA_VERSION.into(),
            event_name: event.name().into(),
            node_id: self.node_id.clone(),
            service_name: self.service_name.clone(),
            process_id: self.process_id.clone(),
            event_seq,
            context_id: context_id.to_owned(),
            timestamp_unix_ns: at.unix_ns.clone(),
            mode,
            data,
        }
    }

    pub fn record_summary_evictions(&self, event: Event, count: u64) {
        self.health.evicted(event, count);
    }

    /// Count `count` observations of `event` lost before a record could be
    /// built from them (`pq_measurement_observation_losses_total`).
    pub fn record_observation_losses(&self, event: Event, reason: LossReason, count: u64) {
        self.health.observation_lost(event, reason, count);
    }

    pub fn snapshot(&self) -> Counters {
        self.health.snapshot(
            self.sender
                .max_capacity()
                .saturating_sub(self.sender.capacity()),
        )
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

    /// Close what this process still holds open, while records are still
    /// taken, so the drain exports it: `cl` processing summaries close as
    /// interrupted (or expired, past their horizon), and open proposal duties
    /// as unknown.
    pub fn close_open_work(&self) {
        self.cl_interrupt_pending();
        self.orbit_interrupt_open_duties();
    }
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder")
            .field("process_id", &self.process_id)
            .field("service_name", &self.service_name)
            .finish_non_exhaustive()
    }
}

/// Slots after which an unresolved summary or publication closes as expired
/// (`limits.summary_timeout_slots`).
pub const SUMMARY_TIMEOUT_SLOTS: u64 = 2;

static GLOBAL: OnceLock<Arc<Recorder>> = OnceLock::new();
/// Whether each profile's hooks emit, by [`Profile::index`].
static ENABLED: [AtomicBool; Profile::ALL.len()] =
    [const { AtomicBool::new(false) }; Profile::ALL.len()];

/// Whether `profile`'s hooks emit: the fast path every hook checks first.
#[inline]
pub fn is_enabled(profile: Profile) -> bool {
    ENABLED[profile.index()].load(Ordering::Relaxed)
}

/// Whether any profile is on.
#[inline]
pub fn any_enabled() -> bool {
    Profile::ALL.into_iter().any(is_enabled)
}

/// Install `recorder` as the process's, turning on the hooks of every profile
/// it announced a context for.
pub fn install_global(recorder: Arc<Recorder>) -> Result<(), Arc<Recorder>> {
    let enabled = Profile::ALL.map(|profile| recorder.has(profile));
    GLOBAL.set(recorder)?;
    for profile in Profile::ALL {
        ENABLED[profile.index()].store(enabled[profile.index()], Ordering::Release);
    }
    Ok(())
}

/// The installed recorder, while `profile` is on.
#[inline]
pub fn global(profile: Profile) -> Option<&'static Arc<Recorder>> {
    if !is_enabled(profile) {
        return None;
    }
    GLOBAL.get()
}

/// The installed recorder, whichever profiles are on: for work already
/// tracked that must be reported even after shutdown began.
pub(crate) fn installed() -> Option<&'static Arc<Recorder>> {
    GLOBAL.get()
}

/// Close open work, stop every hook and drain the exporter within `timeout`.
pub async fn shutdown(timeout: Duration) {
    if let Some(recorder) = GLOBAL.get() {
        recorder.close_open_work();
        for flag in &ENABLED {
            flag.store(false, Ordering::Release);
        }
        let _ = recorder.shutdown(timeout).await;
    }
}

/// What a process says about itself in its contexts.
#[derive(Clone, Debug)]
pub struct StartParams<'a> {
    pub role: Role,
    pub selectors: Selectors,
    /// Whether an execution client judges this node's envelopes
    /// (`engine_newPayload`), which is what the `cl` profile's `execution`
    /// stage reports.
    pub execution_engine: bool,
    pub genesis_validators_root: [u8; 32],
    pub genesis_time: u64,
    pub slot_duration: Duration,
    pub slots_per_epoch: u64,
    /// The commit this binary was built from.
    pub client_revision: &'a str,
    /// `--telemetry-attestation-slots`, validated against `slots_per_epoch`.
    pub attestation_slots: Option<Vec<u64>>,
    /// `--telemetry-ptc-slots`, validated against `slots_per_epoch`.
    pub ptc_slots: Option<Vec<u64>>,
    /// The Orbit profile's chain settings, when it is on.
    pub orbit: Option<orbit::ChainParams>,
}

/// Which process this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// `ethlambda beacon`.
    BeaconNode,
    /// `ethlambda validator`.
    ValidatorClient,
}

impl Role {
    pub const fn default_service_name(self) -> &'static str {
        match self {
            Self::BeaconNode => "ethlambda-bn",
            Self::ValidatorClient => "ethlambda-vc",
        }
    }
}

/// Read the standard `OTEL_*` settings, build every selected profile's
/// context, and start the process's recorder. Errors are configuration
/// errors, reported before the node starts.
pub fn build_config(params: &StartParams<'_>) -> Result<Config, String> {
    let settings = ExportSettings::from_env(params.role.default_service_name())?;
    build_config_with(params, settings)
}

/// [`build_config`] with settings already read.
pub fn build_config_with(
    params: &StartParams<'_>,
    settings: ExportSettings,
) -> Result<Config, String> {
    let allowed = match params.role {
        Role::BeaconNode => BEACON_SELECTORS,
        Role::ValidatorClient => VALIDATOR_SELECTORS,
    };
    for profile in Profile::ALL {
        if params.selectors.has(profile) && !allowed.contains(&profile.selector()) {
            return Err(format!(
                "--telemetry-events: {} is not supported here",
                profile.selector()
            ));
        }
    }
    let sampling = vote_sampling(
        params.selectors.cl_attestation,
        params.slots_per_epoch,
        params.attestation_slots.as_deref(),
        attestation::SLOTS_OPTION,
        "cl-attestation",
    )?;
    let ptc_sampling = vote_sampling(
        params.selectors.cl_ptc,
        params.slots_per_epoch,
        params.ptc_slots.as_deref(),
        ptc::SLOTS_OPTION,
        "cl-ptc",
    )?;
    let chain = ContextChain {
        genesis_validators_root: params.genesis_validators_root,
        genesis_time: params.genesis_time,
        slot_duration: params.slot_duration,
        client_revision: if params.client_revision.is_empty() {
            "unavailable".to_owned()
        } else {
            params.client_revision.to_owned()
        },
        // Without one, the node's own stable name is what a deployment is
        // looked up by.
        deployment_ref: settings
            .resources
            .get(settings::DEPLOYMENT_ATTRIBUTE)
            .unwrap_or(&settings.node_id)
            .clone(),
    };
    let base = params.role.default_service_name();
    let mut contexts = Vec::new();
    let mut orbit_contexts = None;
    if params.selectors.cl {
        contexts.push(Context::new(
            Profile::Cl,
            format!("{base}-cl"),
            cl::context_data(&chain, params.execution_engine),
        ));
    }
    if let Some(sampling) = &sampling {
        contexts.push(Context::new(
            Profile::Attestation,
            format!("{base}-cl-attestation"),
            attestation::context_data(&chain, sampling),
        ));
    }
    if let Some(sampling) = &ptc_sampling {
        contexts.push(Context::new(
            Profile::Ptc,
            format!("{base}-cl-ptc"),
            ptc::context_data(&chain, sampling),
        ));
    }
    if params.selectors.orbit {
        let orbit = params
            .orbit
            .as_ref()
            .ok_or("the Orbit profile needs its chain settings")?;
        if orbit.digests.is_empty() {
            return Err("the Orbit profile needs the fork digest it measures under".into());
        }
        let source = orbit::ContextSource::new(chain.clone(), orbit.limits, params.role, base);
        for &(from_slot, fork_digest) in &orbit.digests {
            let context = Context::new(
                Profile::Orbit,
                source.id(fork_digest),
                source.data(fork_digest),
            );
            contexts.push(context.from_slot(from_slot));
        }
        orbit_contexts = Some(source);
    }
    if contexts.is_empty() {
        return Err("--telemetry-events selects no profile".into());
    }
    if settings.ignored_instance_id {
        tracing::warn!(
            "Ignoring a configured service.instance.id for telemetry events: each process takes a fresh UUID"
        );
    }
    let mut config = Config::with_sampling(
        settings,
        contexts,
        ChainClock::new(params.genesis_time, params.slot_duration),
        sampling,
        ptc_sampling,
    )?;
    config.orbit_contexts = orbit_contexts;
    Ok(config)
}

/// A vote profile's sampling policy: `positions` (every slot when `None`)
/// while the profile is `selected`, nothing otherwise. Positions given for a
/// profile that is off, or outside the epoch, are a configuration error
/// naming `option`.
fn vote_sampling(
    selected: bool,
    slots_per_epoch: u64,
    positions: Option<&[u64]>,
    option: &str,
    selector: &str,
) -> Result<Option<votes::Sampling>, String> {
    if !selected {
        return match positions {
            Some(_) => Err(format!("{option} requires --telemetry-events={selector}")),
            None => Ok(None),
        };
    }
    votes::Sampling::new(slots_per_epoch, positions)
        .map(Some)
        .map_err(|err| format!("{option}: {err}"))
}

/// Account for `events` this process was asked to measure and cannot, since
/// the context they belong to could not be established: their health series are
/// exposed, each with one observation lost, rather than left absent.
pub fn record_unmeasured(events: &[Event]) {
    Health::initialize_metrics();
    for event in events {
        health::count_unmeasured(*event);
    }
}

/// Start the recorder `config` describes and install it as the process's.
pub fn start(config: Config) -> Result<(), String> {
    let recorder = Recorder::start(config)?;
    install_global(recorder)
        .map_err(|_| "the measurement recorder is already installed in this process".into())
}

/// What every context says about the chain and this build.
#[derive(Clone, Debug)]
pub struct ContextChain {
    pub genesis_validators_root: [u8; 32],
    pub genesis_time: u64,
    pub slot_duration: Duration,
    pub client_revision: String,
    pub deployment_ref: String,
}

impl ContextChain {
    pub(crate) fn chain_json(&self) -> Value {
        serde_json::json!({
            "genesis_validators_root": hex(&self.genesis_validators_root),
            "genesis_time_unix_seconds": self.genesis_time,
            "slot_duration_ns": self.slot_duration.as_nanos().to_string(),
        })
    }

    /// The clock declaration: `source_process_id` is filled in by
    /// [`Recorder::start`], which is also what monotonic readings count from.
    pub(crate) fn clock_json() -> Value {
        serde_json::json!({
            "source_process_id": "set-at-start",
            "wall_resolution_ns": clock_resolution_ns(libc::CLOCK_REALTIME).to_string(),
            "monotonic_resolution_ns": clock_resolution_ns(MONOTONIC_CLOCK).to_string(),
            "monotonic_origin": "recorder_start",
        })
    }
}

/// The clock `std::time::Instant` reads.
#[cfg(target_vendor = "apple")]
const MONOTONIC_CLOCK: libc::clockid_t = libc::CLOCK_UPTIME_RAW;
#[cfg(not(target_vendor = "apple"))]
const MONOTONIC_CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

/// What `clock` can tell apart, as the operating system reports it, in
/// nanoseconds. A clock it says nothing about is taken to tick once a
/// microsecond, the coarsest of the platforms this runs on.
fn clock_resolution_ns(clock: libc::clockid_t) -> u64 {
    let mut resolution = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `clock_getres` writes one `timespec` through the pointer, which
    // is valid for it, and keeps nothing.
    let answered = unsafe { libc::clock_getres(clock, &mut resolution) } == 0;
    let nanoseconds = u64::try_from(resolution.tv_sec)
        .unwrap_or_default()
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(resolution.tv_nsec).unwrap_or_default());
    if answered && nanoseconds > 0 {
        nanoseconds
    } else {
        1_000
    }
}

/// Lowercase `0x`-prefixed hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(crate) fn missing(marker: &str) -> Value {
    serde_json::json!({ "missing": marker })
}

pub(crate) fn point_or(point: Option<&Point>, marker: &str) -> Value {
    point.map_or_else(|| missing(marker), |point| serde_json::json!(point))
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

    #[test]
    fn selectors_accept_the_implemented_profiles_only() {
        assert_eq!(beacon_selectors("cl").unwrap(), "cl");
        assert_eq!(
            beacon_selectors("orbit,cl,cl-attestation").unwrap(),
            "cl,cl-attestation,orbit"
        );
        assert_eq!(
            beacon_selectors("orbit,cl-ptc,cl,cl-attestation").unwrap(),
            "cl,cl-attestation,cl-ptc,orbit"
        );
        assert_eq!(beacon_selectors("cl-ptc,cl-ptc").unwrap(), "cl-ptc");
        assert_eq!(beacon_selectors("cl,cl").unwrap(), "cl");
        assert_eq!(validator_selectors("orbit,orbit").unwrap(), "orbit");
        for bad in [
            "",
            "cl,",
            ",cl",
            "CL",
            " cl",
            "cl ",
            "cl, orbit",
            "*",
            "pq",
            "wap",
            "bandwidth",
            "eth.cl",
            "cl;orbit",
        ] {
            assert!(beacon_selectors(bad).is_err(), "{bad:?}");
        }
        for bad in ["cl", "cl-attestation", "cl-ptc", "orbit,cl", "pq", "", "*"] {
            assert!(validator_selectors(bad).is_err(), "{bad:?}");
        }
    }

    /// A beacon node measuring `selectors` on a chain of eight-slot epochs,
    /// with the two vote profiles' slot lists as given.
    fn vote_params(
        selectors: Selectors,
        attestation_slots: Option<Vec<u64>>,
        ptc_slots: Option<Vec<u64>>,
    ) -> Result<Config, String> {
        let params = StartParams {
            role: Role::BeaconNode,
            selectors,
            execution_engine: false,
            genesis_validators_root: [0x11; 32],
            genesis_time: 1_799_999_000,
            slot_duration: Duration::from_secs(12),
            slots_per_epoch: 8,
            client_revision: "test",
            attestation_slots,
            ptc_slots,
            orbit: None,
        };
        let settings = ExportSettings::new(
            "http://127.0.0.1:4318/v1/logs",
            Protocol::HttpProtobuf,
            "node-a",
            "ethlambda-bn",
        );
        build_config_with(&params, settings)
    }

    /// `cl-ptc` announces a context of its own with its own sampling policy,
    /// every slot by default, beside the attestation profile's; its slot list
    /// needs the selector and fits the epoch, and each error names its flag.
    #[test]
    fn the_ptc_profile_takes_its_own_context_and_sampling() {
        let ptc = Selectors {
            cl_ptc: true,
            ..Selectors::default()
        };
        let config = vote_params(ptc, None, None).unwrap();
        let ids: Vec<_> = config.contexts.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["ethlambda-bn-cl-ptc"]);
        assert_eq!(config.contexts[0].profile, Profile::Ptc);
        assert_eq!(
            config.contexts[0].data["ptc_sampling"]["slot_positions"],
            serde_json::json!([0, 1, 2, 3, 4, 5, 6, 7])
        );
        assert!(config.attestation_sampling.is_none());
        assert_eq!(
            config.ptc_sampling.as_ref().map(votes::Sampling::positions),
            Some(&[0, 1, 2, 3, 4, 5, 6, 7][..])
        );

        let both = Selectors {
            cl_attestation: true,
            cl_ptc: true,
            ..Selectors::default()
        };
        let config = vote_params(both, Some(vec![4]), Some(vec![4, 6])).unwrap();
        let ids: Vec<_> = config.contexts.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["ethlambda-bn-cl-attestation", "ethlambda-bn-cl-ptc"]);
        assert_eq!(
            config
                .attestation_sampling
                .as_ref()
                .map(votes::Sampling::positions),
            Some(&[4][..])
        );
        assert_eq!(
            config.ptc_sampling.as_ref().map(votes::Sampling::positions),
            Some(&[4, 6][..])
        );

        let attestation_only = Selectors {
            cl_attestation: true,
            ..Selectors::default()
        };
        let err = vote_params(attestation_only, None, Some(vec![1])).unwrap_err();
        assert_eq!(
            err,
            "--telemetry-ptc-slots requires --telemetry-events=cl-ptc"
        );
        let err = vote_params(ptc, None, Some(vec![8])).unwrap_err();
        assert!(err.starts_with("--telemetry-ptc-slots: "), "{err}");
        let err = vote_params(attestation_only, Some(vec![8]), None).unwrap_err();
        assert!(err.starts_with("--telemetry-attestation-slots: "), "{err}");

        // A PTC context needs its sampling policy, and the policy its context.
        let config = vote_params(ptc, None, None).unwrap();
        let unsampled = Config::with_sampling(
            config.settings.clone(),
            config.contexts.clone(),
            config.clock,
            None,
            None,
        );
        assert!(unsampled.is_err());
        let sampling = votes::Sampling::new(8, None).unwrap();
        let cl_only = vote_params(
            Selectors {
                cl: true,
                ..Selectors::default()
            },
            None,
            None,
        )
        .unwrap();
        let stray = Config::with_sampling(
            cl_only.settings,
            cl_only.contexts,
            cl_only.clock,
            None,
            Some(sampling),
        );
        assert!(stray.is_err());
    }

    #[test]
    fn every_event_has_its_family_prefix() {
        for event in Event::ALL {
            assert!(event.name().starts_with(event.prefix()), "{event:?}");
            assert_eq!(Event::from_name(event.name()), Some(event));
            assert_eq!(Event::ALL[event.index()], event);
        }
    }

    #[test]
    fn a_receiver_slot_never_moves_back() {
        let clock = ChainClock {
            genesis_unix_ns: 0,
            slot_ns: 1_000,
        };
        assert_eq!(clock.slot_at(100_500), 100);
        assert_eq!(clock.slot_at(0), 0);
        assert_eq!(clock.slot_start_unix_ns(3), 3_000);
    }
}
