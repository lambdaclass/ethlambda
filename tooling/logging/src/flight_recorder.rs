//! The flight recorder ("black box"): the node's recent events, kept in
//! memory and written to disk when something goes wrong.
//!
//! [`FlightRecorderLayer`] copies events into a ring bounded by an approximate
//! byte budget (`--log.flight-recorder-mb`, 4 MiB by default): every WARN and
//! ERROR, INFO from the ethlambda crates (`ethlambda` and `ethlambda_*`), and
//! DEBUG from the ethlambda crates, except the targets it leaves out at every
//! level, ERROR included ([`EXCLUDED_TARGETS`]): the crates that log from the
//! state transition's, SSZ's and signature checks' inner loops, the req/resp
//! codec, the networking and HTTP stacks (`libp2p_*`, QUIC, yamux, HTTP,
//! TLS), the embedded execution client's EVM, and the recorder itself.
//! Anything at TRACE never enters it either, so those paths do no extra work
//! for it: their callsites get `Interest::never`. The oldest events make room
//! for new ones.
//! The budget counts the memory each event really holds: every text is cut to
//! [`MAX_TEXT_BYTES`] in an allocation no larger than it needs.
//!
//! A dump is the ring's events, the node state (`node_state.json`'s content)
//! and what triggered it, written as one JSON document
//! ([`FlightRecorderDump`]) to `<log.dir>/incidents/<KIND>_<time>.json`. It is
//! triggered by:
//!
//! - any ERROR event (incident lines aside: the incident trigger covers them),
//! - a reorg at least [`DEEP_REORG_DEPTH`] slots deep (`W-FORK-001`),
//! - a missed local proposal: `W-VAL-001` with `duty = "proposal"`, or an
//!   ERROR naming `duty = "proposal"` (a proposal that failed outright), both
//!   under the `W-VAL-001` cooldown key so no other error's dump can hold
//!   one back,
//! - a signature slashing protection refused (`W-GUARD-001`), and a
//!   doppelganger (`E-GUARD-001`),
//! - a newly opened incident,
//! - a panic ([`install_panic_flight_recorder_hook`]), written before the
//!   previous panic hook runs,
//! - `SIGUSR2` ([`install_flight_recorder_signal_handler`]).
//!
//! A trigger key (kind plus code or target) dumps at most once per cooldown
//! ([`DEFAULT_TRIGGER_COOLDOWN_SECS`]); a panic and `SIGUSR2` always dump. A
//! trigger that the cooldown or a full queue turns away costs nothing and does
//! not start the cooldown. An accepted one takes its dump's content right
//! away, on the logging thread: the ring's events (one pointer each, shared
//! with the ring) and the node state. One background thread writes the queued
//! dumps, at most [`MAX_QUEUED_DUMPS`] waiting or being taken (a trigger takes
//! its slot before its content), so a slow disk can neither
//! lose the events that led to a trigger nor hold more than
//! `MAX_QUEUED_DUMPS + 1` rings' worth of events (the queued dumps and the one
//! being written). The panic dump is written by the panicking thread itself.
//! A dump is written to a temporary file and hard-linked under its name, so a
//! reader never sees part of one and no dump replaces another, and only the
//! newest [`MAX_INCIDENT_DUMPS`] dumps are kept. On a filesystem without hard
//! links no dump is written: the error says why.
//!
//! `SIGUSR2` only sets a flag. Once the node's vitals run they own it
//! ([`own_manual_dump_requests`]) and refresh the node state before queuing
//! the dump; before that (a slow or stuck startup) the writer thread checks
//! the flag every [`MANUAL_DUMP_POLL`] and writes the dump itself.
//!
//! Recorded events are cleaned like JSON log lines (credentials redacted,
//! escapes stripped, secret fields masked) and values from outside the node
//! are replaced by their
//! [`quarantine_untrusted`](crate::taint::quarantine_untrusted) digest. The
//! node state in a dump is cleaned the same way
//! ([`NodeStateSnapshot::sanitized`]).

use std::{
    collections::{HashMap, VecDeque},
    ffi::{OsStr, OsString},
    io::{self, Write as _},
    panic::PanicHookInfo,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, Once, OnceLock, PoisonError, RwLock, TryLockError, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use serde::{Deserialize, Serialize};
use tracing::{
    Event, Level, Metadata, Subscriber, level_filters::LevelFilter, subscriber::Interest,
};
use tracing_subscriber::layer::{Context, Filter, Layer};

use crate::{
    causal,
    formatters::{self, normalize_source_path, with_event_fields},
    fs_at::{self, LogDir},
    state::{NodeStateHub, NodeStateSnapshot},
    subsystem::Subsystem,
    taint::{UNTRUSTED_DATA_POLICY, clean_untrusted},
    widgets::format_utc_rfc3339,
};

/// Folder of `--log.dir` the dumps go to.
pub const INCIDENTS_SUBDIR: &str = "incidents";
/// Dumps kept in [`INCIDENTS_SUBDIR`]; older ones are deleted.
pub const MAX_INCIDENT_DUMPS: usize = 20;
/// Shortest time between two dumps with the same trigger key.
pub const DEFAULT_TRIGGER_COOLDOWN_SECS: u64 = 60;
/// Version of the dump layout; raised on any incompatible change.
pub const DUMP_SCHEMA_VERSION: u32 = 1;
/// Target of the recorder's own lines. They never enter the ring, so writing a
/// dump can never trigger another.
pub const FLIGHT_RECORDER_TARGET: &str = "ethlambda_logging::flight_recorder";
/// Dump requests waiting for the writer thread; more are dropped and counted.
/// Each holds a ring's worth of events at most, so this bounds the memory
/// queued dumps can keep alive.
pub const MAX_QUEUED_DUMPS: usize = 4;
/// How often the writer thread checks for `SIGUSR2` while the node's vitals
/// do not own it.
pub const MANUAL_DUMP_POLL: Duration = Duration::from_millis(250);

/// Smallest ring an enabled recorder gets, whatever the configuration says.
const MIN_CAPACITY_BYTES: usize = 64 * 1024;
/// Longest wait for queued dumps to be written on shutdown.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// Longest the panic hook waits for the ring or the node state while another
/// thread holds it; the panicking thread itself may hold it, so it never
/// waits for good.
const PANIC_LOCK_WAIT: Duration = Duration::from_millis(50);
/// Trigger keys whose cooldown is tracked at once. Past it (that many distinct
/// keys within one cooldown), new keys are refused until old ones expire.
const MAX_COOLDOWN_KEYS: usize = 256;
/// Longest text a recorded value keeps, in bytes; see [`truncate_text`].
pub(crate) const MAX_TEXT_BYTES: usize = 4096;
/// What the allocator may add to one allocation besides its size: a header,
/// alignment padding. Charged with [`heap_bytes`].
const ALLOCATION_OVERHEAD_BYTES: usize = 16;
/// Entries a `BTreeMap` node holds at most (`2 * B - 1`, `B = 6`), and at
/// least outside the root (`B - 1`).
const BTREE_NODE_CAPACITY: usize = 11;
const BTREE_NODE_MIN_ENTRIES: usize = 5;
/// The size of a `serde_json::Map` node, internal (with its child pointers)
/// as the larger kind, rounded up for its header fields.
const BTREE_NODE_BYTES: usize = BTREE_NODE_CAPACITY
    * (size_of::<String>() + size_of::<serde_json::Value>())
    + (BTREE_NODE_CAPACITY + 1) * size_of::<usize>()
    + 4 * size_of::<usize>();
/// What an `Arc` adds to the value it holds: its two counters.
const ARC_HEADER_BYTES: usize = 2 * size_of::<usize>();
/// Targets the recorder leaves out at every level, ERROR included, checked
/// before any level rule (see [`admits`]), so their callsites cost nothing:
/// the recorder's own lines (recording them would feed it its own dumps),
/// the crates and modules that log from inner loops (signature checks, SSZ
/// trees, the state transition, container decoding, the req/resp codec's
/// per-chunk work, the embedded execution client's EVM), and the networking,
/// HTTP and TLS stacks. An entry covers its modules too (`root::...`); one
/// ending in `*` is a family of crates by prefix (`libp2p_*`: every libp2p
/// crate, `libp2p_gossipsub` and `libp2p_swarm` alike).
pub const EXCLUDED_TARGETS: &[&str] = &[
    FLIGHT_RECORDER_TARGET,
    "ethlambda_crypto",
    "ethlambda_ssz_tree",
    "ethlambda_state_transition",
    "ethlambda_types",
    "ethlambda_p2p::req_resp::codec",
    "libp2p_*",
    "quinn*",
    "yamux",
    "hyper*",
    "h2",
    "rustls",
    "ethrex_levm",
    "ethrex_vm",
];

/// Depth, in slots, from which a reorg (`W-FORK-001`) triggers a dump.
pub const DEEP_REORG_DEPTH: u64 = 2;

/// A recorded event's fields: name and value, in the order logged, in one
/// allocation.
pub type RecordedFields = Box<[(Box<str>, serde_json::Value)]>;

/// One recorded event, as the JSON layout would write it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FlightEvent {
    /// The event's global sequence number, the same as its JSON log lines'.
    pub seq: u64,
    /// UTC RFC 3339.
    pub timestamp: String,
    pub level: String,
    pub component: String,
    pub target: String,
    /// Repository-relative source file and line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corr_id: Option<String>,
    pub message: String,
    /// In the order logged, one allocation for all of them (no map nodes),
    /// written as a JSON object.
    #[serde(
        default,
        serialize_with = "serialize_fields",
        deserialize_with = "deserialize_fields"
    )]
    pub fields: RecordedFields,
    /// Fields holding values from outside the node, now quarantined.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tainted_fields: Vec<String>,
}

fn serialize_fields<S: serde::Serializer>(
    fields: &[(Box<str>, serde_json::Value)],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut map = serializer.serialize_map(Some(fields.len()))?;
    for (name, value) in fields {
        map.serialize_entry(name, value)?;
    }
    map.end()
}

fn deserialize_fields<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<RecordedFields, D::Error> {
    let map = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
    Ok(map
        .into_iter()
        .map(|(name, value)| (name.into_boxed_str(), value))
        .collect())
}

/// Bytes the heap may take for one allocation of `len` bytes: the size, the
/// allocator's rounding to its size classes (at most a quarter more for the
/// allocators the node runs on) and [`ALLOCATION_OVERHEAD_BYTES`]. Nothing
/// for no allocation.
pub(crate) fn heap_bytes(len: usize) -> usize {
    if len == 0 {
        0
    } else {
        len.saturating_add(len / 4)
            .saturating_add(ALLOCATION_OVERHEAD_BYTES)
    }
}

impl FlightEvent {
    /// The value of field `name`.
    pub fn field(&self, name: &str) -> Option<&serde_json::Value> {
        self.fields
            .iter()
            .find(|(field, _)| &**field == name)
            .map(|(_, value)| value)
    }

    /// An upper bound of the memory the event takes in the ring: its own
    /// allocation (the `Arc` holding it) and every allocation it owns, each
    /// charged with [`heap_bytes`] on its capacity, not its length, map nodes
    /// counted as if every one were as large and as sparse as a `BTreeMap`
    /// node can be. The ring's slot for it is charged apart.
    pub fn approx_bytes(&self) -> usize {
        let optional =
            |text: &Option<String>| text.as_ref().map_or(0, |t| heap_bytes(t.capacity()));
        let text = heap_bytes(self.timestamp.capacity())
            + heap_bytes(self.level.capacity())
            + heap_bytes(self.component.capacity())
            + heap_bytes(self.target.capacity())
            + optional(&self.src)
            + heap_bytes(self.event_id.capacity())
            + optional(&self.code)
            + optional(&self.corr_id)
            + heap_bytes(self.message.capacity())
            + heap_bytes(self.tainted_fields.capacity() * size_of::<String>())
            + self
                .tainted_fields
                .iter()
                .map(|name| heap_bytes(name.capacity()))
                .sum::<usize>();
        let fields = heap_bytes(size_of_val(&*self.fields))
            + self
                .fields
                .iter()
                .map(|(name, value)| heap_bytes(name.len()) + json_value_bytes(value))
                .sum::<usize>();
        heap_bytes(ARC_HEADER_BYTES + size_of::<FlightEvent>()) + text + fields
    }
}

/// The heap a JSON value owns beyond its own slot: see
/// [`FlightEvent::approx_bytes`].
fn json_value_bytes(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(text) => heap_bytes(text.capacity()),
        serde_json::Value::Array(items) => {
            heap_bytes(items.capacity() * size_of::<serde_json::Value>())
                + items.iter().map(json_value_bytes).sum::<usize>()
        }
        serde_json::Value::Object(entries) => {
            // A map of `n` entries has at most one node besides those its
            // non-root nodes fill to their minimum.
            let nodes = 1 + entries.len().div_ceil(BTREE_NODE_MIN_ENTRIES);
            nodes * heap_bytes(BTREE_NODE_BYTES)
                + entries
                    .iter()
                    .map(|(name, value)| heap_bytes(name.capacity()) + json_value_bytes(value))
                    .sum::<usize>()
        }
        // A number may hold an arbitrary-precision one's text.
        serde_json::Value::Number(number) => {
            if number.is_f64() || number.is_i64() || number.is_u64() {
                0
            } else {
                heap_bytes(number.to_string().len())
            }
        }
        serde_json::Value::Bool(_) | serde_json::Value::Null => 0,
    }
}

/// `text` cut to at most `max_bytes` bytes on a character boundary, a cut
/// text ending with `...`, so one huge value cannot push every other event
/// out of the ring. The result is a new string whose allocation is exactly
/// its length: a cut never keeps the original's memory.
pub(crate) fn truncate_text(text: &str, max_bytes: usize) -> String {
    const MARKER: &str = "...";
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes.saturating_sub(MARKER.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut cut = String::with_capacity(end + MARKER.len());
    cut.push_str(&text[..end]);
    cut.push_str(MARKER);
    cut
}

/// Untrusted text as the flight recorder keeps it: escapes and controls
/// stripped, credentials redacted (as the JSON layout writes it), then cut to
/// [`MAX_TEXT_BYTES`] by [`truncate_text`]. Cleaning comes first, so a cut
/// never leaves half a credential unredacted.
pub(crate) fn clean_bounded(text: &str) -> String {
    truncate_text(&clean_untrusted(text), MAX_TEXT_BYTES)
}

/// The ring's occupancy, as a dump reports it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RingStats {
    pub capacity_bytes: u64,
    pub retained_bytes: u64,
    pub retained_events: u64,
    /// Events pushed out to make room, plus any too large to keep at all.
    pub dropped_events: u64,
    /// Timestamp of the oldest retained event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_ts: Option<String>,
    /// Timestamp of the newest retained event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ts: Option<String>,
}

/// The ring's events and occupancy at one instant.
#[derive(Clone, Debug, Default)]
pub struct FlightRecorderSnapshot {
    pub stats: RingStats,
    /// Oldest first.
    pub events: Vec<Arc<FlightEvent>>,
}

/// What a dump was written for.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DumpTrigger {
    /// `ERROR`, `W-FORK-001`, `W-VAL-001`, `W-GUARD-001`, `E-GUARD-001`,
    /// `INCIDENT`, `PANIC` or `SIGUSR2`; also the start of the file name.
    pub kind: String,
    /// UTC RFC 3339.
    pub timestamp: String,
    pub code: Option<String>,
    pub incident_id: Option<u64>,
    pub message: String,
    /// Where the triggering event or panic came from, repository-relative.
    pub src: Option<String>,
}

/// One dump file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FlightRecorderDump {
    pub schema_version: u32,
    pub untrusted_data_policy: String,
    pub trigger: DumpTrigger,
    pub node_state: Option<NodeStateSnapshot>,
    pub ring_stats: RingStats,
    /// Oldest first.
    pub events: Vec<Arc<FlightEvent>>,
}

/// Why a dump is requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerKind {
    Error,
    DeepReorg,
    MissedProposal,
    SlashingRefusal,
    Doppelganger,
    IncidentOpened,
    Panic,
    Manual,
}

impl TriggerKind {
    /// Every kind, for the dump-name grammar.
    pub const ALL: [TriggerKind; 8] = [
        TriggerKind::Error,
        TriggerKind::DeepReorg,
        TriggerKind::MissedProposal,
        TriggerKind::SlashingRefusal,
        TriggerKind::Doppelganger,
        TriggerKind::IncidentOpened,
        TriggerKind::Panic,
        TriggerKind::Manual,
    ];

    /// The `kind` of the dump, also its file name prefix.
    pub fn as_str(self) -> &'static str {
        match self {
            TriggerKind::Error => "ERROR",
            TriggerKind::DeepReorg => "W-FORK-001",
            TriggerKind::MissedProposal => "W-VAL-001",
            TriggerKind::SlashingRefusal => "W-GUARD-001",
            TriggerKind::Doppelganger => "E-GUARD-001",
            TriggerKind::IncidentOpened => "INCIDENT",
            TriggerKind::Panic => "PANIC",
            TriggerKind::Manual => "SIGUSR2",
        }
    }

    /// A panic and a manual request always dump.
    fn bypasses_cooldown(self) -> bool {
        matches!(self, TriggerKind::Panic | TriggerKind::Manual)
    }
}

struct RingEntry {
    bytes: usize,
    event: Arc<FlightEvent>,
}

#[derive(Default)]
struct Ring {
    entries: VecDeque<RingEntry>,
    /// What the retained events are charged ([`FlightEvent::approx_bytes`]);
    /// the deque's own buffer is charged apart ([`Ring::slot_bytes`]).
    retained_bytes: usize,
    dropped_events: u64,
}

/// Slots the deque grows to at least once it allocates (`VecDeque` starts at
/// four for small elements).
const MIN_RING_SLOTS: usize = 4;

impl Ring {
    /// The heap the deque's buffer of `slots` entries takes.
    fn slot_bytes(slots: usize) -> usize {
        heap_bytes(slots.saturating_mul(size_of::<RingEntry>()))
    }

    /// The slots the deque holds once one more entry is pushed: its capacity,
    /// or what it grows to when full (double, and at least one more and
    /// [`MIN_RING_SLOTS`]).
    fn slots_after_push(&self) -> usize {
        let (len, capacity) = (self.entries.len(), self.entries.capacity());
        if len < capacity {
            capacity
        } else {
            capacity.saturating_mul(2).max(len + 1).max(MIN_RING_SLOTS)
        }
    }

    /// What the ring takes in all: its events and the deque's buffer.
    fn charged_bytes(&self) -> usize {
        self.retained_bytes + Self::slot_bytes(self.entries.capacity())
    }
}

/// A dump waiting for the writer thread, with the content it had when its
/// trigger was accepted: later events cannot push the triggering ones out.
struct QueuedDump {
    trigger: DumpTrigger,
    node_state: Option<NodeStateSnapshot>,
    snapshot: FlightRecorderSnapshot,
}

#[derive(Default)]
struct DumpQueueState {
    requests: VecDeque<QueuedDump>,
    /// Admitted dumps whose content is still being taken: they hold a queue
    /// slot already, so `requests.len() + in_flight` never passes
    /// [`MAX_QUEUED_DUMPS`].
    in_flight: usize,
    /// Set on shutdown: nothing is queued afterwards, and the writer stops
    /// once it has written what was queued before.
    closed: bool,
}

/// A queue slot, and the trigger key's cooldown, taken for one dump while
/// its content is captured. [`Self::queue`] hands the slot to the dump;
/// dropping it before that (also while unwinding from a panic) frees the slot
/// and puts the cooldown back as it was.
struct DumpReservation<'a> {
    recorder: &'a FlightRecorder,
    /// Whether it still counts in the queue's `in_flight`.
    holds_slot: bool,
    /// The cooldown it started: the key, the time it set, and the time it
    /// replaced (`None` for a key that had none). `None` for a trigger that
    /// skips the cooldown, or once the dump is queued.
    cooldown: Option<(&'a str, Instant, Option<Instant>)>,
}

impl DumpReservation<'_> {
    /// Queues `dump` in the reserved slot and keeps the cooldown, unless the
    /// queue closed in the meantime: then the dump is dropped and counted,
    /// and the cooldown goes back as it was. Returns whether it was queued.
    fn queue(mut self, dump: QueuedDump) -> bool {
        let queued = {
            let mut queue = lock(&self.recorder.queue);
            queue.in_flight = queue.in_flight.saturating_sub(1);
            self.holds_slot = false;
            if queue.closed {
                false
            } else {
                queue.requests.push_back(dump);
                true
            }
        };
        if queued {
            self.cooldown = None;
            self.recorder.queued.notify_one();
        } else {
            self.recorder.dropped_dumps.fetch_add(1, Ordering::Relaxed);
        }
        queued
    }
}

impl Drop for DumpReservation<'_> {
    fn drop(&mut self) {
        // One lock at a time: the reservation was taken locking the
        // cooldowns, then the queue, and nothing here nests them.
        if self.holds_slot {
            let mut queue = lock(&self.recorder.queue);
            queue.in_flight = queue.in_flight.saturating_sub(1);
        }
        if let Some((key, set_at, previous)) = self.cooldown.take() {
            let mut last_triggered = lock(&self.recorder.last_triggered);
            // Unless another trigger took the key since (only possible with a
            // zero cooldown): that one's time stays.
            if last_triggered.get(key) == Some(&set_at) {
                match previous {
                    Some(previous) => {
                        last_triggered.insert(key.to_string(), previous);
                    }
                    None => {
                        last_triggered.remove(key);
                    }
                }
            }
        }
    }
}

/// The recent events and the dump machinery. Created by the logging builder
/// when `--log.dir` is set and `--log.flight-recorder-mb` is not 0.
pub struct FlightRecorder {
    ring: Mutex<Ring>,
    capacity_bytes: usize,
    /// `--log.dir`, opened once and shared with the file sink and the node
    /// state: `incidents/` is reached through this handle, never by path.
    log_dir: LogDir,
    /// `incidents/` once a dump or the startup pruning opened it: every later
    /// dump and pruning goes through this one handle.
    incidents: OnceLock<fs_at::Dir>,
    /// `<log_dir>/incidents`, for messages only.
    incidents_dir: PathBuf,
    cooldown: Duration,
    last_triggered: Mutex<HashMap<String, Instant>>,
    queue: Mutex<DumpQueueState>,
    /// Signalled when a request is queued or the queue is closed.
    queued: Condvar,
    /// Dump requests dropped because the queue was full or closed.
    dropped_dumps: AtomicU64,
    /// Receives once the writer thread has stopped.
    writer_done: Mutex<Option<Receiver<()>>>,
}

/// Locks `mutex`, using the data even if a holder panicked: every update of
/// the recorder's state is a single push, pop, insert or flag store.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FlightRecorder {
    /// A recorder keeping about `capacity_mb` MiB of events (at least 64 KiB)
    /// and dumping to `<log_dir>/incidents/`, with its writer thread running;
    /// `log_dir` is opened (and created when missing) as a [`LogDir`].
    pub fn start(capacity_mb: u64, log_dir: &Path) -> io::Result<Arc<FlightRecorder>> {
        Self::start_in(capacity_mb, LogDir::open(log_dir)?)
    }

    /// [`Self::start`] in `log_dir`, already opened.
    pub fn start_in(capacity_mb: u64, log_dir: LogDir) -> io::Result<Arc<FlightRecorder>> {
        Self::start_in_with_cooldown(
            capacity_mb,
            log_dir,
            Duration::from_secs(DEFAULT_TRIGGER_COOLDOWN_SECS),
        )
    }

    /// [`Self::start`] with another cooldown, for tests.
    pub fn start_with_cooldown(
        capacity_mb: u64,
        log_dir: &Path,
        cooldown: Duration,
    ) -> io::Result<Arc<FlightRecorder>> {
        Self::start_in_with_cooldown(capacity_mb, LogDir::open(log_dir)?, cooldown)
    }

    fn start_in_with_cooldown(
        capacity_mb: u64,
        log_dir: LogDir,
        cooldown: Duration,
    ) -> io::Result<Arc<FlightRecorder>> {
        let recorder = Arc::new(Self::new_in(capacity_mb, log_dir, cooldown));
        let (done_sender, done_receiver) = mpsc::channel();
        let writer = Arc::clone(&recorder);
        thread::Builder::new()
            .name("eth-flight-rec".to_string())
            .spawn(move || {
                writer.run_writer();
                let _ = done_sender.send(());
            })?;
        *lock(&recorder.writer_done) = Some(done_receiver);
        Ok(recorder)
    }

    /// [`Self::new_in`] the directory at `log_dir`, for tests.
    #[cfg(test)]
    fn new(capacity_mb: u64, log_dir: &Path, cooldown: Duration) -> Self {
        Self::new_in(
            capacity_mb,
            LogDir::open(log_dir).expect("the test's log directory opens"),
            cooldown,
        )
    }

    /// A recorder without its writer thread: queued dumps wait until one runs.
    fn new_in(capacity_mb: u64, log_dir: LogDir, cooldown: Duration) -> Self {
        let capacity_bytes = usize::try_from(capacity_mb.saturating_mul(1024 * 1024))
            .unwrap_or(usize::MAX)
            .max(MIN_CAPACITY_BYTES);
        let incidents_dir = log_dir.path().join(INCIDENTS_SUBDIR);
        FlightRecorder {
            ring: Mutex::new(Ring::default()),
            capacity_bytes,
            log_dir,
            incidents: OnceLock::new(),
            incidents_dir,
            cooldown,
            last_triggered: Mutex::new(HashMap::new()),
            queue: Mutex::new(DumpQueueState::default()),
            queued: Condvar::new(),
            dropped_dumps: AtomicU64::new(0),
            writer_done: Mutex::new(None),
        }
    }

    pub fn capacity_bytes(&self) -> usize {
        self.capacity_bytes
    }

    /// Where the dumps go.
    pub fn incidents_dir(&self) -> &Path {
        &self.incidents_dir
    }

    /// Dump requests dropped so far because the queue was full or closed.
    pub fn dropped_dumps(&self) -> u64 {
        self.dropped_dumps.load(Ordering::Relaxed)
    }

    /// Adds an event, pushing out the oldest ones until the ring fits its
    /// budget: the events' charges ([`FlightEvent::approx_bytes`]) and the
    /// deque's buffer, as large as it will be once this event is in. An
    /// event larger than the whole budget is not kept, only counted. A
    /// buffer left mostly empty by evictions is shrunk. Never touches the
    /// disk.
    pub fn push(&self, event: FlightEvent) {
        let bytes = event.approx_bytes();
        if bytes.saturating_add(Ring::slot_bytes(MIN_RING_SLOTS)) > self.capacity_bytes {
            lock(&self.ring).dropped_events += 1;
            return;
        }
        let event = Arc::new(event);
        // Pushed-out events are freed after the lock is released. Usually one
        // goes per push, which needs no allocation.
        let mut first_evicted = None;
        let mut more_evicted = Vec::new();
        let mut ring = lock(&self.ring);
        while ring.retained_bytes + bytes + Ring::slot_bytes(ring.slots_after_push())
            > self.capacity_bytes
        {
            let Some(oldest) = ring.entries.pop_front() else {
                break;
            };
            ring.retained_bytes -= oldest.bytes;
            ring.dropped_events += 1;
            if first_evicted.is_none() {
                first_evicted = Some(oldest);
            } else {
                more_evicted.push(oldest);
            }
        }
        ring.retained_bytes += bytes;
        ring.entries.push_back(RingEntry { bytes, event });
        // A buffer grown for many small events stays allocated after large
        // ones evict them: give back what is not needed.
        let (len, capacity) = (ring.entries.len(), ring.entries.capacity());
        if capacity > MIN_RING_SLOTS && len.saturating_mul(4) < capacity {
            ring.entries
                .shrink_to(len.saturating_mul(2).max(MIN_RING_SLOTS));
        }
        drop(ring);
        drop(first_evicted);
        drop(more_evicted);
    }

    /// The retained events and the ring's occupancy. Holds the ring's lock
    /// only to copy one pointer per event.
    pub fn snapshot(&self) -> FlightRecorderSnapshot {
        self.snapshot_of(&lock(&self.ring))
    }

    /// [`Self::snapshot`] waiting at most `wait` for the lock, never blocking
    /// on it: `None` if the ring stays locked (by the panicking thread itself,
    /// possibly).
    fn snapshot_waiting_at_most(&self, wait: Duration) -> Option<FlightRecorderSnapshot> {
        let deadline = Instant::now() + wait;
        loop {
            match self.ring.try_lock() {
                Ok(ring) => return Some(self.snapshot_of(&ring)),
                Err(TryLockError::Poisoned(poisoned)) => {
                    return Some(self.snapshot_of(&poisoned.into_inner()));
                }
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(TryLockError::WouldBlock) => return None,
            }
        }
    }

    fn snapshot_of(&self, ring: &Ring) -> FlightRecorderSnapshot {
        let events: Vec<Arc<FlightEvent>> = ring
            .entries
            .iter()
            .map(|entry| Arc::clone(&entry.event))
            .collect();
        FlightRecorderSnapshot {
            stats: RingStats {
                capacity_bytes: self.capacity_bytes as u64,
                retained_bytes: ring.charged_bytes() as u64,
                retained_events: events.len() as u64,
                dropped_events: ring.dropped_events,
                first_ts: events.first().map(|event| event.timestamp.clone()),
                last_ts: events.last().map(|event| event.timestamp.clone()),
            },
            events,
        }
    }

    /// Requests a dump for `trigger`, unless `key` dumped less than a cooldown
    /// ago (a panic and a manual request skip that check) or the queue is
    /// full, counting the dumps still being taken. An accepted request starts
    /// `key`'s cooldown, takes the ring's events and the node state now and
    /// queues them for the writer thread; a refused one does none of it.
    /// Returns whether the request was queued.
    pub fn trigger(&self, kind: TriggerKind, key: &str, trigger: DumpTrigger) -> bool {
        self.trigger_at(kind, key, trigger, Instant::now())
    }

    fn trigger_at(&self, kind: TriggerKind, key: &str, trigger: DumpTrigger, now: Instant) -> bool {
        // Admitted before any snapshot is taken, so a refused trigger takes
        // none and at most `MAX_QUEUED_DUMPS` snapshots exist at once, queued
        // or being taken.
        let Some(reservation) = self.reserve_dump(kind, key, now) else {
            return false;
        };
        // Without the cooldown or queue locks held: taking the ring's and the
        // node state's locks under them would order locks differently from
        // the logging threads.
        let dump = QueuedDump {
            trigger,
            node_state: NodeStateHub::global().latest(),
            snapshot: self.snapshot(),
        };
        reservation.queue(dump)
    }

    /// Admits a `kind` trigger for `key` at `now`: its cooldown must be over
    /// (a panic and a manual request skip that check) and the queue open,
    /// with a slot free counting the dumps still being taken. An admitted
    /// trigger takes the slot and starts the cooldown at once, so concurrent
    /// triggers see both; a trigger refused for a full or closed queue is
    /// counted as a dropped dump and leaves the cooldown alone. Locks the
    /// cooldowns, then the queue.
    fn reserve_dump<'a>(
        &'a self,
        kind: TriggerKind,
        key: &'a str,
        now: Instant,
    ) -> Option<DumpReservation<'a>> {
        let mut last_triggered = (!kind.bypasses_cooldown()).then(|| lock(&self.last_triggered));
        if let Some(last_triggered) = last_triggered.as_mut()
            && !self.cooldown_allows(last_triggered, key, now)
        {
            return None;
        }
        {
            let mut queue = lock(&self.queue);
            if queue.closed || queue.requests.len() + queue.in_flight >= MAX_QUEUED_DUMPS {
                drop(queue);
                drop(last_triggered);
                self.dropped_dumps.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            queue.in_flight += 1;
        }
        let cooldown = last_triggered
            .map(|mut last_triggered| (key, now, last_triggered.insert(key.to_string(), now)));
        Some(DumpReservation {
            recorder: self,
            holds_slot: true,
            cooldown,
        })
    }

    /// Whether `key`'s cooldown is over at `now` and there is room to track
    /// it. Forgets expired keys when the table is full.
    fn cooldown_allows(
        &self,
        last_triggered: &mut HashMap<String, Instant>,
        key: &str,
        now: Instant,
    ) -> bool {
        if let Some(&last) = last_triggered.get(key)
            && now.saturating_duration_since(last) < self.cooldown
        {
            return false;
        }
        if last_triggered.len() >= MAX_COOLDOWN_KEYS && !last_triggered.contains_key(key) {
            let cooldown = self.cooldown;
            last_triggered.retain(|_, last| now.saturating_duration_since(*last) < cooldown);
            if last_triggered.len() >= MAX_COOLDOWN_KEYS {
                return false;
            }
        }
        true
    }

    /// Writes a dump now, on the calling thread: the ring, the node state and
    /// `trigger`. Returns the file's path.
    pub fn dump_now(&self, trigger: DumpTrigger) -> io::Result<PathBuf> {
        let node_state = NodeStateHub::global().latest();
        let snapshot = self.snapshot();
        self.write_dump(trigger, node_state, snapshot)
    }

    /// [`Self::dump_now`] from the panic hook: never waits on a lock, so a
    /// panic inside the recorder or the node state cannot deadlock it, and
    /// writes the dump file and nothing else: old dumps are pruned by the
    /// next dump that is not a panic's, or when a recorder starts.
    fn dump_for_panic(&self, trigger: DumpTrigger) -> io::Result<PathBuf> {
        let node_state = NodeStateHub::global().latest_waiting_at_most(PANIC_LOCK_WAIT);
        let snapshot = self
            .snapshot_waiting_at_most(PANIC_LOCK_WAIT)
            .unwrap_or_else(|| FlightRecorderSnapshot {
                stats: RingStats {
                    capacity_bytes: self.capacity_bytes as u64,
                    ..RingStats::default()
                },
                events: Vec::new(),
            });
        self.write_dump_file_only(trigger, node_state, snapshot)
    }

    /// Writes a dump, then prunes the oldest beyond [`MAX_INCIDENT_DUMPS`].
    fn write_dump(
        &self,
        trigger: DumpTrigger,
        node_state: Option<NodeStateSnapshot>,
        snapshot: FlightRecorderSnapshot,
    ) -> io::Result<PathBuf> {
        let (incidents, path) = self.publish(trigger, node_state, snapshot)?;
        prune_dumps_in(incidents, MAX_INCIDENT_DUMPS);
        Ok(path)
    }

    /// Writes a dump without pruning: the panic hook's.
    fn write_dump_file_only(
        &self,
        trigger: DumpTrigger,
        node_state: Option<NodeStateSnapshot>,
        snapshot: FlightRecorderSnapshot,
    ) -> io::Result<PathBuf> {
        self.publish(trigger, node_state, snapshot)
            .map(|(_, path)| path)
    }

    /// Publishes a dump in `incidents/` ([`Self::incidents`]) and returns
    /// that directory and the dump's path.
    fn publish(
        &self,
        trigger: DumpTrigger,
        node_state: Option<NodeStateSnapshot>,
        snapshot: FlightRecorderSnapshot,
    ) -> io::Result<(&fs_at::Dir, PathBuf)> {
        let dump = FlightRecorderDump {
            schema_version: DUMP_SCHEMA_VERSION,
            untrusted_data_policy: UNTRUSTED_DATA_POLICY.to_string(),
            trigger,
            node_state: node_state.as_ref().map(NodeStateSnapshot::sanitized),
            ring_stats: snapshot.stats,
            events: snapshot.events,
        };
        let mut json = serde_json::to_vec(&dump).map_err(io::Error::other)?;
        json.push(b'\n');
        let incidents = self.incidents()?;
        let stem = format!(
            "{}_{}",
            file_kind(&dump.trigger.kind),
            compact_timestamp(&dump.trigger.timestamp)
        );
        let name = publish_dump(incidents, &stem, &json)?;
        Ok((incidents, self.incidents_dir.join(name)))
    }

    /// `incidents/`, opened once (and created when missing) through the
    /// pinned log directory's handle, never through a link
    /// ([`open_incidents_dir`]), and kept: every later dump and pruning goes
    /// through the same handle.
    fn incidents(&self) -> io::Result<&fs_at::Dir> {
        if let Some(incidents) = self.incidents.get() {
            return Ok(incidents);
        }
        let opened = open_incidents_dir(self.log_dir.dir())?;
        Ok(self.incidents.get_or_init(|| opened))
    }

    /// Prunes the dumps beyond [`MAX_INCIDENT_DUMPS`] an earlier process left,
    /// its panic dumps included; nothing when there is no `incidents/`.
    fn prune_at_start(&self) {
        if let Ok(incidents) = self.log_dir.dir().open_dir(OsStr::new(INCIDENTS_SUBDIR)) {
            prune_dumps_in(self.incidents.get_or_init(|| incidents), MAX_INCIDENT_DUMPS);
        }
    }

    /// The writer thread: writes queued dumps in order until the queue is
    /// closed and empty. While it is the active recorder and the node's
    /// vitals do not own `SIGUSR2`, it also checks for the signal every
    /// [`MANUAL_DUMP_POLL`] and writes that dump itself.
    fn run_writer(&self) {
        enum Next {
            Queued(Box<QueuedDump>),
            Signal,
        }
        self.prune_at_start();
        loop {
            let next = {
                let mut queue = lock(&self.queue);
                loop {
                    if let Some(dump) = queue.requests.pop_front() {
                        break Some(Next::Queued(Box::new(dump)));
                    }
                    if queue.closed {
                        break None;
                    }
                    if self.answers_manual_dump_signal() && take_flight_dump_request() {
                        break Some(Next::Signal);
                    }
                    queue = self
                        .queued
                        .wait_timeout(queue, MANUAL_DUMP_POLL)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
            };
            let written = match next {
                None => return,
                Some(Next::Queued(dump)) => {
                    let kind = dump.trigger.kind.clone();
                    (
                        kind,
                        self.write_dump(dump.trigger, dump.node_state, dump.snapshot),
                    )
                }
                // Nothing refreshes the node state first: what the last update
                // published (none before the node state starts) goes in.
                Some(Next::Signal) => {
                    let trigger = manual_trigger();
                    (trigger.kind.clone(), self.dump_now(trigger))
                }
            };
            match written {
                (kind, Ok(path)) => tracing::info!(
                    target: FLIGHT_RECORDER_TARGET,
                    kind = %kind,
                    path = %path.display(),
                    "Flight recorder dump saved"
                ),
                (kind, Err(error)) => tracing::warn!(
                    target: FLIGHT_RECORDER_TARGET,
                    kind = %kind,
                    dir = %self.incidents_dir.display(),
                    %error,
                    "Could not save a flight recorder dump"
                ),
            }
        }
    }

    /// Whether this recorder's writer answers `SIGUSR2`: it is the active
    /// recorder and the node's vitals do not own the signal.
    fn answers_manual_dump_signal(&self) -> bool {
        !MANUAL_DUMPS_OWNED.load(Ordering::Acquire)
            && active_flight_recorder()
                .is_some_and(|active| std::ptr::eq(Arc::as_ptr(&active), self))
    }

    /// Stops taking dump requests and waits at most `timeout` for the queued
    /// ones to be written. Idempotent.
    pub fn shutdown(&self, timeout: Duration) {
        lock(&self.queue).closed = true;
        self.queued.notify_all();
        let done = lock(&self.writer_done).take();
        if let Some(done) = done {
            let _ = done.recv_timeout(timeout);
        }
    }

    pub(crate) fn shutdown_default(&self) {
        self.shutdown(SHUTDOWN_TIMEOUT);
    }
}

/// `2026-12-12T15:30:45.123Z` as `20261212T153045.123Z`, for file names.
fn compact_timestamp(timestamp: &str) -> String {
    timestamp
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .collect()
}

/// `kind` with anything but `[A-Za-z0-9-]` replaced, so it stays one path
/// component and never holds the `_` that separates it from the time.
fn file_kind(kind: &str) -> String {
    let kind: String = kind
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if kind.is_empty() {
        "DUMP".to_string()
    } else {
        kind
    }
}

/// `incidents` in the pinned `log_dir`, created when missing: made through
/// its handle (`mkdirat`, an existing entry left as it is) and opened through
/// it with `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`, so a link or anything but
/// a directory there is refused, never followed, and a FIFO never blocks.
fn open_incidents_dir(log_dir: &fs_at::Dir) -> io::Result<fs_at::Dir> {
    let name = OsStr::new(INCIDENTS_SUBDIR);
    match log_dir.mkdir(name, 0o755) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    log_dir.open_dir(name)
}

/// The name of the `taken`-th try for a dump: `<stem>.json`, then
/// `<stem>_<taken>.json`.
fn dump_file_name(stem: &str, taken: u32) -> String {
    if taken == 0 {
        format!("{stem}.json")
    } else {
        format!("{stem}_{taken}.json")
    }
}

/// Publishes `json` in `dir` as `<stem>.json`, or `<stem>_<n>.json` with the
/// smallest free `n`, and never replaces an existing entry, even when several
/// threads dump at once (two panics in the same millisecond). Every step goes
/// through `dir`'s handle, and nothing is ever written or created through a
/// link.
///
/// The content goes to a new temporary file in a staging directory private to
/// this user ([`fs_at::Dir::create_staging`], so no other user can swap the
/// file before it is linked; [`fs_at::Dir::create_temp`]: exclusive,
/// no-follow, `0o600`), is synced, then hard-linked (`linkat`) from there
/// under the first free name in `dir`. Linking fails instead of replacing an
/// entry, and the name appears only once the dump is whole, so a reader never
/// sees an empty or partly written dump. That temporary file, and only it, is
/// always removed, and so is the staging directory.
///
/// There is no other way to publish: where the filesystem has no hard links
/// (FAT, some network filesystems), nothing is published and the error says
/// so, rather than creating the final name first and writing into it, which a
/// reader could see empty or half written. Returns the name published.
fn publish_dump(dir: &fs_at::Dir, stem: &str, json: &[u8]) -> io::Result<String> {
    publish_dump_with(dir, stem, json, |staging, temporary, name| {
        staging.link_to(temporary, dir, name)
    })
}

/// [`publish_dump`] with `link` as the step that gives the staged file
/// (`temporary` in `staging`) its final `name` in `dir`, so a test can make
/// that step fail the way a filesystem without hard links does.
fn publish_dump_with(
    dir: &fs_at::Dir,
    stem: &str,
    json: &[u8],
    mut link: impl FnMut(&fs_at::Dir, &OsStr, &OsStr) -> io::Result<()>,
) -> io::Result<String> {
    let staging = dir.create_staging()?;
    let (mut file, temporary) = staging.dir().create_temp(&format!(".{stem}.json"))?;
    let written = file.write_all(json).and_then(|()| file.sync_all());
    if let Err(error) = written {
        drop(file);
        let _ = staging.dir().unlink(&temporary);
        return Err(error);
    }
    let mut linked = Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no free file name for {stem}"),
    ));
    for taken in 0..MAX_DUMP_NAMES {
        let name = dump_file_name(stem, taken);
        match link(staging.dir(), &temporary, OsStr::new(&name)) {
            Ok(()) => {
                linked = Ok(name);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) if hard_links_unsupported(&error) => {
                linked = Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "the incidents directory's filesystem has no hard links, so a dump \
                         cannot be published whole; none was written ({error})"
                    ),
                ));
                break;
            }
            Err(error) => {
                linked = Err(error);
                break;
            }
        }
    }
    drop(file);
    let _ = staging.dir().unlink(&temporary);
    linked
}

/// [`publish_dump`] in the directory at `dir`, for tests.
#[cfg(test)]
fn publish_dump_file(dir: &Path, stem: &str, json: &[u8]) -> io::Result<PathBuf> {
    let handle = LogDir::open_existing(dir)?;
    publish_dump(handle.dir(), stem, json).map(|name| dir.join(name))
}

/// Most names tried for one dump.
const MAX_DUMP_NAMES: u32 = 10_000;

/// Whether linking failed because the filesystem has no hard links (FAT and
/// some network filesystems), rather than for a reason creating the file
/// would hit too (no space, no permission on the directory).
fn hard_links_unsupported(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = error.raw_os_error() {
        // EPERM is what Linux returns for a filesystem without hard links.
        return [
            libc::EPERM,
            libc::EOPNOTSUPP,
            libc::ENOTSUP,
            libc::ENOSYS,
            libc::EMLINK,
        ]
        .contains(&code);
    }
    false
}

/// The kinds a dump file name can start with: [`TriggerKind::as_str`] of
/// every [`TriggerKind::ALL`] (a test checks the two agree, so a new kind is
/// never left out of pruning).
const DUMP_KINDS: [&str; 8] = [
    "ERROR",
    "W-FORK-001",
    "W-VAL-001",
    "W-GUARD-001",
    "E-GUARD-001",
    "INCIDENT",
    "PANIC",
    "SIGUSR2",
];

/// Whether `time` is a file-name timestamp, `YYYYMMDDTHHMMSS.mmmZ`.
fn is_compact_timestamp(time: &str) -> bool {
    let bytes = time.as_bytes();
    bytes.len() == 20
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b'T'
        && bytes[9..15].iter().all(u8::is_ascii_digit)
        && bytes[15] == b'.'
        && bytes[16..19].iter().all(u8::is_ascii_digit)
        && bytes[19] == b'Z'
}

/// The order of a dump file by the time in its name: `(time, n)` for
/// `<kind>_<time>[_<n>].json`, where `<kind>` is one of [`DUMP_KINDS`],
/// `<time>` is `YYYYMMDDTHHMMSS.mmmZ` and `<n>` a number from 1 without
/// leading zeros; `None` for any other file (temporary files, files that are
/// not ours).
pub(crate) fn dump_order(name: &str) -> Option<(String, u32)> {
    let stem = name.strip_suffix(".json")?;
    let (kind, rest) = stem.split_once('_')?;
    if !DUMP_KINDS.contains(&kind) {
        return None;
    }
    let (time, taken) = match rest.split_once('_') {
        Some((time, suffix)) => {
            let taken: u32 = suffix.parse().ok()?;
            if taken == 0 || taken.to_string() != suffix {
                return None;
            }
            (time, taken)
        }
        None => (rest, 0),
    };
    is_compact_timestamp(time).then(|| (time.to_string(), taken))
}

/// Deletes the oldest dumps in `dir` so that at most `keep` remain. Only
/// entries named like a dump are counted, read from the open directory
/// itself; only one claimed through `dir`'s handle
/// ([`fs_at::Dir::claim_for_deletion`]: a regular file, no link followed, no
/// FIFO waited on, its `flock(LOCK_EX | LOCK_NB)` taken and held until it is
/// gone) is removed, by `unlinkat` on the same handle and only while the
/// entry is still the file claimed ([`fs_at::Dir::unlink_claimed`]). A dump
/// another process holds locked (pruning it too), temporary files, staging
/// directories and anything else are left alone.
///
/// Nothing is deleted, and the skip is logged at DEBUG, unless only this user
/// can add, rename or remove entries in `dir`
/// ([`fs_at::Dir::is_replacement_controlled`]): a deletion checks an entry and
/// then removes it by name, and another user able to write here could put a
/// different entry under that name between the two.
fn prune_dumps_in(dir: &fs_at::Dir, keep: usize) {
    if !dir.is_replacement_controlled() {
        tracing::debug!(
            target: FLIGHT_RECORDER_TARGET,
            "Old flight recorder dumps are kept: another user can replace entries in the \
             incidents directory, or it is not this user's"
        );
        return;
    }
    let mut dumps: Vec<((String, u32), OsString)> = Vec::new();
    let listed = dir.list(usize::MAX, |name| {
        if let Some(order) = name.to_str().and_then(dump_order) {
            dumps.push((order, name));
        }
    });
    if listed.is_err() || dumps.len() <= keep {
        return;
    }
    dumps.sort();
    let excess = dumps.len() - keep;
    for (_, name) in dumps.into_iter().take(excess) {
        if let Some(claim) = dir.claim_for_deletion(&name) {
            let _ = dir.unlink_claimed(&name, &claim);
            // Released only now that the file is gone.
            drop(claim);
        }
    }
}

/// [`prune_dumps_in`] on the directory at `dir`, for tests.
#[cfg(test)]
fn prune_dumps(dir: &Path, keep: usize) {
    if let Ok(dir) = LogDir::open_existing(dir) {
        prune_dumps_in(dir.dir(), keep);
    }
}

/// Copies events into a [`FlightRecorder`] and requests dumps for the events
/// that trigger one. Install it behind a [`FlightRecorderFilter`].
pub struct FlightRecorderLayer {
    recorder: Arc<FlightRecorder>,
    /// The process's chain badge, for the chain-generic modules' events.
    chain: Subsystem,
}

impl FlightRecorderLayer {
    pub fn new(recorder: Arc<FlightRecorder>) -> Self {
        Self {
            recorder,
            chain: Subsystem::Node,
        }
    }

    /// Badges the chain-generic modules' events `chain`, as the console does.
    pub fn with_chain(mut self, chain: Subsystem) -> Self {
        self.chain = chain;
        self
    }
}

/// A numeric field's value, whether it was logged as a number or as text.
fn u64_field(event: &FlightEvent, name: &str) -> Option<u64> {
    match event.field(name)? {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// A text field's value.
fn str_field<'a>(event: &'a FlightEvent, name: &str) -> Option<&'a str> {
    event.field(name)?.as_str()
}

/// Whether a reorg line reports a reorg that is, or may be, at least
/// [`DEEP_REORG_DEPTH`] deep: `depth` that deep, exact or as a lower bound
/// (`depth_kind`), or a depth the node could not measure (`depth_kind =
/// unknown`, or no `depth` at all). An unmeasured reorg dumps: a reorg the
/// node cannot size is the one whose forensics matter.
fn may_be_deep_reorg(event: &FlightEvent) -> bool {
    if str_field(event, "depth_kind") == Some("unknown") {
        return true;
    }
    u64_field(event, "depth").is_none_or(|depth| depth >= DEEP_REORG_DEPTH)
}

/// Whether a recorded event triggers a dump, and under which cooldown key.
fn event_trigger(event: &FlightEvent, level: Level) -> Option<(TriggerKind, String)> {
    // The incident tracker's lines: an opened incident dumps through
    // `trigger_on_incident_opened`, and its later lines are reminders.
    let incident_line =
        event.field("incident").is_some() && event.message.starts_with("incident #");
    if incident_line {
        return None;
    }
    let coded = match event.code.as_deref() {
        Some(code @ "W-FORK-001") if may_be_deep_reorg(event) => {
            Some((TriggerKind::DeepReorg, code))
        }
        Some(code @ "W-VAL-001") if str_field(event, "duty") == Some("proposal") => {
            Some((TriggerKind::MissedProposal, code))
        }
        _ if level == Level::ERROR && str_field(event, "duty") == Some("proposal") => {
            Some((TriggerKind::MissedProposal, "W-VAL-001"))
        }
        Some(code @ "W-GUARD-001") => Some((TriggerKind::SlashingRefusal, code)),
        Some(code @ "E-GUARD-001") => Some((TriggerKind::Doppelganger, code)),
        _ => None,
    };
    if let Some((kind, code)) = coded {
        return Some((kind, code.to_string()));
    }
    (level == Level::ERROR).then(|| {
        let about = event.code.as_deref().unwrap_or(&event.target);
        (TriggerKind::Error, format!("ERROR:{about}"))
    })
}

impl<S: Subscriber> Layer<S> for FlightRecorderLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        // Its filter decides from the callsite alone, so this is exactly what
        // it admits: a copy `tracing-subscriber` hands over after a nested
        // dispatch although the filter refused it stops here (see `causal`).
        if !admits(metadata) {
            return;
        }
        // Without its filter no frame counts the recorder in: the event still
        // goes in, with a number of its own.
        let writing = causal::begin_sink_write(event, causal::SINK_RECORDER)
            .unwrap_or_else(causal::SinkWrite::detached);
        let seq = writing.seq();
        let recorded = with_event_fields(event, |fields| {
            formatters::flight_event(fields, metadata, self.chain, seq, SystemTime::now())
        });
        let trigger = event_trigger(&recorded, *metadata.level()).map(|(kind, key)| {
            let trigger = DumpTrigger {
                kind: kind.as_str().to_string(),
                timestamp: recorded.timestamp.clone(),
                code: recorded.code.clone(),
                incident_id: None,
                message: recorded.message.clone(),
                src: recorded.src.clone(),
            };
            (kind, key, trigger)
        });
        self.recorder.push(recorded);
        if let Some((kind, key, trigger)) = trigger {
            self.recorder.trigger(kind, &key, trigger);
        }
    }
}

/// `target` is `root` or one of its modules.
fn target_within(target: &str, root: &str) -> bool {
    target
        .strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
}

/// Whether `target` is one of [`EXCLUDED_TARGETS`] or within one.
fn is_excluded_target(target: &str) -> bool {
    EXCLUDED_TARGETS
        .iter()
        .any(|root| match root.strip_suffix('*') {
            Some(prefix) => target.starts_with(prefix),
            None => target_within(target, root),
        })
}

/// Whether `crate_name` (a target's first part) is one of the ethlambda
/// crates: `ethlambda` or `ethlambda_*`.
fn is_ethlambda_crate(crate_name: &str) -> bool {
    crate_name == "ethlambda" || crate_name.starts_with("ethlambda_")
}

/// Which events the flight recorder keeps; see the module docs. Decided from
/// the callsite alone (level and target), never from field values, in this
/// order:
///
/// 1. a target in [`EXCLUDED_TARGETS`] is left out at every level, whatever
///    any rule below says;
/// 2. ERROR and WARN are kept from every crate;
/// 3. INFO and DEBUG only from the ethlambda crates;
/// 4. TRACE never.
pub fn admits(metadata: &Metadata<'_>) -> bool {
    if !metadata.is_event() {
        return false;
    }
    admits_at(metadata.target(), *metadata.level())
}

fn admits_at(target: &str, level: Level) -> bool {
    if is_excluded_target(target) {
        return false;
    }
    let crate_name = target.split("::").next().unwrap_or(target);
    match level {
        Level::ERROR | Level::WARN => true,
        Level::INFO | Level::DEBUG => is_ethlambda_crate(crate_name),
        _ => false,
    }
}

/// The flight recorder layer's filter: [`admits`], decided from the callsite
/// alone, and never more verbose than DEBUG, so it never turns TRACE on.
#[derive(Clone, Copy, Debug, Default)]
pub struct FlightRecorderFilter;

impl<S> Filter<S> for FlightRecorderFilter {
    fn enabled(&self, metadata: &Metadata<'_>, _cx: &Context<'_, S>) -> bool {
        admits(metadata)
    }

    fn callsite_enabled(&self, metadata: &'static Metadata<'static>) -> Interest {
        // `sometimes`, never `always`, even though it decides from the
        // callsite alone: see `never_or_sometimes`.
        if admits(metadata) {
            Interest::sometimes()
        } else {
            Interest::never()
        }
    }

    fn event_enabled(&self, event: &Event<'_>, _cx: &Context<'_, S>) -> bool {
        causal::sink_will_write(event, causal::SINK_RECORDER);
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::DEBUG)
    }
}

/// The recorder the process-wide triggers (incidents, panics, `SIGUSR2`) use.
static ACTIVE: RwLock<Weak<FlightRecorder>> = RwLock::new(Weak::new());

/// Makes `recorder` the one the process-wide triggers dump. `init_tracing`
/// calls it for the installed subscriber's recorder.
pub fn activate(recorder: &Arc<FlightRecorder>) {
    *ACTIVE.write().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(recorder);
}

/// The recorder process-wide triggers dump, if one is active.
pub fn active_flight_recorder() -> Option<Arc<FlightRecorder>> {
    ACTIVE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .upgrade()
}

/// Requests a dump for a newly opened incident. The incident tracker calls it
/// after releasing its lock, once the incident's line is logged.
pub fn trigger_on_incident_opened(id: u64, code: &str, summary: &str) -> bool {
    let Some(recorder) = active_flight_recorder() else {
        return false;
    };
    let kind = TriggerKind::IncidentOpened;
    let trigger = DumpTrigger {
        kind: kind.as_str().to_string(),
        timestamp: format_utc_rfc3339(SystemTime::now()),
        code: Some(clean_bounded(code)),
        incident_id: Some(id),
        message: clean_bounded(summary),
        src: None,
    };
    recorder.trigger(kind, &format!("INCIDENT:{code}"), trigger)
}

/// Requests a dump now, whatever the cooldown: what `SIGUSR2` does. Returns
/// false when no recorder is active (no `--log.dir`, or
/// `--log.flight-recorder-mb 0`) or the queue is full.
pub fn request_manual_dump() -> bool {
    let Some(recorder) = active_flight_recorder() else {
        return false;
    };
    let kind = TriggerKind::Manual;
    recorder.trigger(kind, kind.as_str(), manual_trigger())
}

/// The trigger of a dump requested with `SIGUSR2`.
fn manual_trigger() -> DumpTrigger {
    DumpTrigger {
        kind: TriggerKind::Manual.as_str().to_string(),
        timestamp: format_utc_rfc3339(SystemTime::now()),
        code: None,
        incident_id: None,
        message: "dump requested with SIGUSR2".to_string(),
        src: None,
    }
}

/// The dump trigger of a panic: its message and where it happened.
fn panic_trigger(info: &PanicHookInfo<'_>) -> DumpTrigger {
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("panic with a non-text payload");
    DumpTrigger {
        kind: TriggerKind::Panic.as_str().to_string(),
        timestamp: format_utc_rfc3339(SystemTime::now()),
        code: None,
        incident_id: None,
        message: clean_bounded(message),
        src: info.location().map(|location| {
            format!(
                "{}:{}",
                clean_bounded(&normalize_source_path(location.file())),
                location.line()
            )
        }),
    }
}

/// Makes a panic write `PANIC_<time>.json`, synchronously, before the panic
/// hook that was installed before runs. Does nothing at panic time when no
/// recorder is active. Installs once; later calls do nothing.
pub fn install_panic_flight_recorder_hook() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // Never waits on a lock, and logs nothing: the panicking thread
            // may hold the subscriber's or the recorder's locks.
            let recorder = ACTIVE.try_read().ok().and_then(|active| active.upgrade());
            if let Some(recorder) = recorder {
                let _ = recorder.dump_for_panic(panic_trigger(info));
            }
            previous(info);
        }));
    });
}

static DUMP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Set while a [`ManualDumpRequests`] guard lives: the node's vitals answer
/// `SIGUSR2`, not the writer thread.
static MANUAL_DUMPS_OWNED: AtomicBool = AtomicBool::new(false);

/// While alive, the caller answers `SIGUSR2` (polls
/// [`take_flight_dump_request`], refreshes the node state, then calls
/// [`request_manual_dump`]) and the writer thread leaves the signal alone.
/// Dropping it hands the signal back to the writer thread.
#[must_use = "the writer thread takes SIGUSR2 back when the guard is dropped"]
pub struct ManualDumpRequests(());

impl Drop for ManualDumpRequests {
    fn drop(&mut self) {
        MANUAL_DUMPS_OWNED.store(false, Ordering::Release);
    }
}

/// Takes `SIGUSR2` over from the writer thread for as long as the returned
/// guard lives. Before anyone takes it (a slow or stuck startup, before the
/// node's vitals run), the active recorder's writer thread answers the signal
/// itself, with the node state as last published.
pub fn own_manual_dump_requests() -> ManualDumpRequests {
    MANUAL_DUMPS_OWNED.store(true, Ordering::Release);
    ManualDumpRequests(())
}

/// Makes `SIGUSR2` request a flight recorder dump instead of killing the
/// process. The handler only sets a flag, which the active recorder's writer
/// thread polls until [`own_manual_dump_requests`] hands it to the caller;
/// see [`take_flight_dump_request`]. Idempotent.
pub fn install_flight_recorder_signal_handler() -> io::Result<()> {
    static INSTALLED: Once = Once::new();
    let mut result = Ok(());
    INSTALLED.call_once(|| {
        #[cfg(unix)]
        {
            result = crate::vitals::register_flag_signals(&[libc::SIGUSR2], &DUMP_REQUESTED);
        }
        #[cfg(not(unix))]
        {
            result = Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "flight recorder signals need Unix",
            ));
        }
    });
    result
}

/// Whether `SIGUSR2` arrived since the last call. Each signal is taken once.
pub fn take_flight_dump_request() -> bool {
    DUMP_REQUESTED.swap(false, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::state::{AnomalySnapshot, OpenIncidentSnapshot};

    impl FlightRecorder {
        /// Starts `key`'s cooldown at `now`, or returns false if it is running.
        fn claim_cooldown(&self, key: &str, now: Instant) -> bool {
            let mut last_triggered = lock(&self.last_triggered);
            if !self.cooldown_allows(&mut last_triggered, key, now) {
                return false;
            }
            last_triggered.insert(key.to_string(), now);
            true
        }
    }

    /// Sets field `name` of `event` to `value`, replacing any value it had.
    fn set_field(event: &mut FlightEvent, name: &str, value: serde_json::Value) {
        let mut fields = std::mem::take(&mut event.fields).into_vec();
        match fields.iter_mut().find(|(field, _)| &**field == name) {
            Some((_, slot)) => *slot = value,
            None => fields.push((name.into(), value)),
        }
        event.fields = fields.into_boxed_slice();
    }

    fn event(seq: u64, message: &str) -> FlightEvent {
        FlightEvent {
            seq,
            timestamp: format!("2026-12-12T00:00:{:02}.000Z", seq % 60),
            level: "INFO".to_string(),
            component: "node".to_string(),
            target: "ethlambda".to_string(),
            src: Some("bin/ethlambda/src/main.rs:1".to_string()),
            event_id: "node.event".to_string(),
            code: None,
            corr_id: None,
            message: message.to_string(),
            fields: Box::default(),
            tainted_fields: Vec::new(),
        }
    }

    fn recorder(dir: &Path) -> Arc<FlightRecorder> {
        FlightRecorder::start(0, dir).expect("recorder starts")
    }

    #[test]
    fn the_ring_never_holds_more_than_its_budget() {
        let dir = crate::test_tempdir().unwrap();
        // 0 MiB still gets the 64 KiB floor.
        let recorder = recorder(dir.path());
        assert_eq!(recorder.capacity_bytes(), MIN_CAPACITY_BYTES);
        let size = event(0, &"x".repeat(1000)).approx_bytes();
        for seq in 1..=500 {
            recorder.push(event(seq, &"x".repeat(1000)));
            let stats = recorder.snapshot().stats;
            assert!(stats.retained_bytes <= stats.capacity_bytes);
        }
        let snapshot = recorder.snapshot();
        // The events fill what the deque's buffer leaves of the budget: the
        // most that fit beside a buffer of as many slots, as it grows.
        let kept = (1..=MIN_CAPACITY_BYTES / size)
            .rev()
            .find(|&n| {
                n * size + Ring::slot_bytes(n.next_power_of_two().max(MIN_RING_SLOTS))
                    <= MIN_CAPACITY_BYTES
            })
            .unwrap();
        assert_eq!(snapshot.events.len(), kept);
        assert_eq!(
            snapshot.stats.retained_bytes,
            (kept * size + Ring::slot_bytes(kept.next_power_of_two().max(MIN_RING_SLOTS))) as u64
        );
        assert_eq!(snapshot.stats.retained_events, kept as u64);
        assert_eq!(snapshot.stats.dropped_events, 500 - kept as u64);
        // The newest events stay, oldest first.
        assert_eq!(snapshot.events.last().unwrap().seq, 500);
        assert_eq!(snapshot.events[0].seq, 500 - kept as u64 + 1);
        assert_eq!(
            snapshot.stats.first_ts.as_deref(),
            Some(snapshot.events[0].timestamp.as_str())
        );
        recorder.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn an_event_larger_than_the_budget_is_counted_not_kept() {
        let dir = crate::test_tempdir().unwrap();
        let recorder = recorder(dir.path());
        recorder.push(event(1, "small"));
        let mut huge = event(2, "huge");
        for index in 0..100 {
            set_field(
                &mut huge,
                &format!("field_{index}"),
                "y".repeat(MAX_TEXT_BYTES).into(),
            );
        }
        assert!(huge.approx_bytes() > recorder.capacity_bytes());
        recorder.push(huge);
        let snapshot = recorder.snapshot();
        assert_eq!(snapshot.events.len(), 1, "the small event stays");
        assert_eq!(snapshot.stats.dropped_events, 1);
        assert!(snapshot.stats.retained_bytes <= snapshot.stats.capacity_bytes);
        recorder.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn long_text_is_cut_on_a_character_boundary() {
        assert_eq!(truncate_text("short", 10), "short");
        assert_eq!(truncate_text("abcdefghijk", 10), "abcdefg...");
        // `é` is two bytes: the cut never splits it.
        let cut = truncate_text("ééééééé", 10);
        assert_eq!(cut, "ééé...");
        assert!(cut.len() <= 10);
        // The result never keeps more memory than its text.
        let cut = truncate_text(&"z".repeat(1 << 20), MAX_TEXT_BYTES);
        assert_eq!(cut.len(), MAX_TEXT_BYTES);
        assert_eq!(cut.capacity(), cut.len());
    }

    #[test]
    fn remote_engine_metadata_never_becomes_a_code_or_a_dump() {
        use tracing_subscriber::{Layer as _, Registry, layer::SubscriberExt as _};

        let dir = crate::test_tempdir().unwrap();
        let recorder = Arc::new(FlightRecorder::new(1, dir.path(), Duration::ZERO));
        let subscriber = Registry::default().with(
            FlightRecorderLayer::new(Arc::clone(&recorder)).with_filter(FlightRecorderFilter),
        );
        tracing::subscriber::with_default(subscriber, || {
            for remote_code in ["W-GUARD-001", "E-GUARD-001", "E-EL-001", "W-FORK-001"] {
                // What the Engine API's `engine_getClientVersionV1` handshake
                // logs, at every level the recorder keeps.
                tracing::debug!(
                    target: "ethlambda_engine",
                    el_client_code = remote_code,
                    el_client_name = "Remote",
                    "Execution client"
                );
                tracing::warn!(
                    target: "ethlambda_engine",
                    el_client_code = remote_code,
                    "Execution client"
                );
            }
        });
        let snapshot = recorder.snapshot();
        assert_eq!(snapshot.events.len(), 8);
        for event in &snapshot.events {
            assert_eq!(event.code, None, "{event:?}");
            let quarantined = event.field("el_client_code").expect("the field");
            assert_eq!(quarantined["untrusted"], true, "{quarantined}");
            assert_eq!(event_trigger(event, Level::WARN), None);
        }
        assert!(
            lock(&recorder.queue).requests.is_empty(),
            "no dump was asked for"
        );

        // Read back from a JSON line, the remote text is never the code.
        let line = crate::formatters::tests_support::render_json(|| {
            tracing::warn!(
                target: "ethlambda_engine",
                el_client_code = "W-GUARD-001",
                "Execution client"
            );
        });
        let parsed = crate::log_parser::parse_line(line.trim()).expect("a JSON line");
        assert_eq!(parsed.code, None, "{line}");
        assert!(
            parsed
                .tainted_fields
                .iter()
                .any(|name| name == "el_client_code")
        );
    }

    /// A field's name holding a credential is recorded under the key the JSON
    /// layout writes it under, the credential masked: neither the ring's copy
    /// of the event, its `tainted_fields` nor a dump holds the credential,
    /// and two names masked alike keep values of their own.
    #[test]
    fn a_credential_in_a_field_s_name_reaches_no_recorded_event_or_dump() {
        use tracing_subscriber::{Layer as _, Registry, layer::SubscriberExt as _};

        let dir = crate::test_tempdir().unwrap();
        let recorder = Arc::new(FlightRecorder::new(1, dir.path(), Duration::ZERO));
        let subscriber = Registry::default().with(
            FlightRecorderLayer::new(Arc::clone(&recorder)).with_filter(FlightRecorderFilter),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                target: "ethlambda_blockchain",
                {
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl" = "one",
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.c2lnbmF0dXJl" = "two",
                    "untrusted_note eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIzIn0.c2lnbmF0dXJl" = "three",
                },
                "Hi"
            );
        });
        let snapshot = recorder.snapshot();
        let event = snapshot.events.first().expect("recorded");
        let recorded = serde_json::to_string(&**event).unwrap();
        let path = recorder.dump_now(trigger("SIGUSR2")).unwrap();
        let dumped = fs::read_to_string(&path).unwrap();
        for written in [&recorded, &dumped] {
            assert!(!written.contains("eyJ"), "{written}");
        }
        assert_eq!(
            event.field("[REDACTED_JWT]"),
            Some(&serde_json::json!("one")),
            "{recorded}"
        );
        assert_eq!(
            event.field("[REDACTED_JWT]_"),
            Some(&serde_json::json!("two")),
            "{recorded}"
        );
        let quarantined = event
            .field("untrusted_note [REDACTED_JWT]")
            .unwrap_or_else(|| panic!("{recorded}"));
        assert_eq!(quarantined["preview"], "three", "{recorded}");
        assert_eq!(event.tainted_fields, ["untrusted_note [REDACTED_JWT]"]);
    }

    /// The recorder keeps an event's hint among its fields, under `hint`, so
    /// a field that would be recorded under that key (`hi\x07nt`, cleaned,
    /// or a `hint` that is no text) is set apart from it, whichever comes
    /// first: the ring's copy and a dump keep the hint and the field. With
    /// no hint, the field keeps that key. The JSON line, whose hint is no
    /// field, keeps the field's key either way.
    #[test]
    fn a_field_keyed_as_the_hint_keeps_its_value_beside_the_hint() {
        use serde_json::json;
        use tracing_subscriber::{Layer as _, Registry, layer::SubscriberExt as _};

        let log = || {
            tracing::warn!(
                target: "ethlambda_blockchain",
                { "hi\x07nt" = "rewritten", hint = "real" },
                "Field first"
            );
            tracing::warn!(
                target: "ethlambda_blockchain",
                { hint = "real", "hi\x07nt" = "rewritten" },
                "Hint first"
            );
            tracing::warn!(
                target: "ethlambda_blockchain",
                { hint = 7u64, hint = "real" },
                "Number beside"
            );
            tracing::warn!(
                target: "ethlambda_blockchain",
                { "hi\x07nt" = "alone" },
                "No hint"
            );
        };
        // Per event: its recorded fields, and its JSON line's fields and hint.
        let expected = [
            (
                json!({ "hint": "real", "hint_": "rewritten" }),
                json!({ "hint": "rewritten" }),
                json!("real"),
            ),
            (
                json!({ "hint": "real", "hint_": "rewritten" }),
                json!({ "hint": "rewritten" }),
                json!("real"),
            ),
            (
                json!({ "hint": "real", "hint_": 7 }),
                json!({ "hint": 7 }),
                json!("real"),
            ),
            (
                json!({ "hint": "alone" }),
                json!({ "hint": "alone" }),
                serde_json::Value::Null,
            ),
        ];

        let dir = crate::test_tempdir().unwrap();
        let recorder = Arc::new(FlightRecorder::new(1, dir.path(), Duration::ZERO));
        let subscriber = Registry::default().with(
            FlightRecorderLayer::new(Arc::clone(&recorder)).with_filter(FlightRecorderFilter),
        );
        tracing::subscriber::with_default(subscriber, log);
        let snapshot = recorder.snapshot();
        assert_eq!(snapshot.events.len(), expected.len());
        let path = recorder.dump_now(trigger("SIGUSR2")).unwrap();
        let dump: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let dumped = dump["events"].as_array().expect("the dump's events");
        for (event, (fields, _, _)) in snapshot.events.iter().zip(&expected) {
            let recorded = serde_json::to_value(&**event).unwrap();
            let in_dump = dumped
                .iter()
                .find(|dumped| dumped["message"] == event.message.as_str())
                .unwrap_or_else(|| panic!("{} in {dump}", event.message));
            assert_eq!(&recorded["fields"], fields, "{}", event.message);
            assert_eq!(&in_dump["fields"], fields, "{}", event.message);
        }

        let lines = crate::formatters::tests_support::render_json(log);
        assert_eq!(lines.lines().count(), expected.len(), "{lines}");
        for (line, (_, fields, hint)) in lines.lines().zip(&expected) {
            let line: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(&line["fields"], fields, "{line}");
            assert_eq!(&line["hint"], hint, "{line}");
        }
    }

    #[test]
    fn huge_values_never_keep_huge_allocations() {
        use tracing_subscriber::{Layer as _, Registry, layer::SubscriberExt as _};

        let dir = crate::test_tempdir().unwrap();
        let recorder = Arc::new(FlightRecorder::new(1, dir.path(), Duration::from_secs(60)));
        let subscriber = Registry::default().with(
            FlightRecorderLayer::new(Arc::clone(&recorder)).with_filter(FlightRecorderFilter),
        );
        let huge = "x".repeat(1 << 20);
        // Cleaning shortens it to nothing: all of it is one escape sequence
        // after another.
        let escapes = "\u{1b}[31m".repeat((1 << 20) / 5);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                target: "ethlambda_blockchain",
                value = huge.as_str(),
                escapes = escapes.as_str(),
                "{huge}"
            );
        });

        let snapshot = recorder.snapshot();
        assert_eq!(snapshot.events.len(), 1);
        let event = &snapshot.events[0];
        assert!(event.message.len() <= MAX_TEXT_BYTES);
        assert!(event.message.capacity() <= MAX_TEXT_BYTES + 64);
        let serde_json::Value::String(value) = event.field("value").unwrap() else {
            panic!("a text field: {:?}", event.field("value"));
        };
        assert!(value.len() <= MAX_TEXT_BYTES);
        assert!(value.capacity() <= MAX_TEXT_BYTES + 64);
        let serde_json::Value::String(escapes) = event.field("escapes").unwrap() else {
            panic!("a text field: {:?}", event.field("escapes"));
        };
        assert_eq!(escapes, "");
        assert!(escapes.capacity() <= 64);
        // What the ring counts is what the event holds and the deque's
        // buffer, within its budget.
        assert_eq!(
            snapshot.stats.retained_bytes,
            (event.approx_bytes() + Ring::slot_bytes(MIN_RING_SLOTS)) as u64
        );
        assert!(snapshot.stats.retained_bytes <= snapshot.stats.capacity_bytes);
        assert!(event.approx_bytes() < 4 * MAX_TEXT_BYTES);
    }

    #[test]
    fn a_trigger_key_dumps_once_per_cooldown() {
        let dir = crate::test_tempdir().unwrap();
        let recorder =
            FlightRecorder::start_with_cooldown(1, dir.path(), Duration::from_secs(60)).unwrap();
        let now = Instant::now();
        assert!(recorder.claim_cooldown("ERROR:E-STORE-002", now));
        assert!(!recorder.claim_cooldown("ERROR:E-STORE-002", now + Duration::from_secs(59)));
        assert!(
            recorder.claim_cooldown("W-FORK-001", now),
            "keys are independent"
        );
        assert!(recorder.claim_cooldown("ERROR:E-STORE-002", now + Duration::from_secs(60)));
        recorder.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn cooldown_keys_stay_bounded() {
        let dir = crate::test_tempdir().unwrap();
        let recorder =
            FlightRecorder::start_with_cooldown(1, dir.path(), Duration::from_secs(60)).unwrap();
        let now = Instant::now();
        for index in 0..MAX_COOLDOWN_KEYS {
            assert!(recorder.claim_cooldown(&format!("ERROR:target_{index}"), now));
        }
        assert!(!recorder.claim_cooldown("ERROR:one_too_many", now));
        // Once the old keys expire, new ones are taken again.
        assert!(recorder.claim_cooldown("ERROR:one_too_many", now + Duration::from_secs(61)));
        assert!(lock(&recorder.last_triggered).len() <= MAX_COOLDOWN_KEYS);
        recorder.shutdown(Duration::from_secs(1));
    }

    fn trigger(kind: &str) -> DumpTrigger {
        DumpTrigger {
            kind: kind.to_string(),
            timestamp: "2026-12-12T15:30:45.123Z".to_string(),
            code: None,
            incident_id: None,
            message: "test".to_string(),
            src: None,
        }
    }

    #[test]
    fn excluded_targets_are_left_out_before_any_level_rule() {
        use Level as L;
        let levels = [L::ERROR, L::WARN, L::INFO, L::DEBUG, L::TRACE];
        // For each target, whether each level (ERROR to TRACE) is kept.
        let cases: &[(&str, [bool; 5])] = &[
            // The recorder's own lines: never.
            (FLIGHT_RECORDER_TARGET, [false; 5]),
            ("ethlambda_logging::flight_recorder::writer", [false; 5]),
            // Every excluded target: never, at any level, ERROR included.
            ("ethlambda_crypto", [false; 5]),
            ("ethlambda_ssz_tree::list", [false; 5]),
            ("ethlambda_state_transition", [false; 5]),
            ("ethlambda_types::beacon", [false; 5]),
            ("ethlambda_p2p::req_resp::codec", [false; 5]),
            ("libp2p_gossipsub", [false; 5]),
            ("libp2p_gossipsub::behaviour", [false; 5]),
            ("libp2p_swarm", [false; 5]),
            ("quinn_proto", [false; 5]),
            ("yamux::connection", [false; 5]),
            ("hyper_util", [false; 5]),
            ("h2", [false; 5]),
            ("rustls::conn", [false; 5]),
            ("ethrex_levm", [false; 5]),
            ("ethrex_vm::backends", [false; 5]),
            // Other ethlambda crates: everything but TRACE.
            ("ethlambda_blockchain", [true, true, true, true, false]),
            (
                "ethlambda_p2p::req_resp::handlers",
                [true, true, true, true, false],
            ),
            ("ethlambda_logging", [true, true, true, true, false]),
            // Other dependencies: only ERROR and WARN.
            ("tokio", [true, true, false, false, false]),
            ("ethrex_blockchain", [true, true, false, false, false]),
            // A name that only starts like an excluded one is not it.
            ("ethlambda_cryptography", [true, true, true, true, false]),
        ];
        for (target, expected) in cases {
            for (level, kept) in levels.iter().zip(expected) {
                assert_eq!(admits_at(target, *level), *kept, "{target} at {level}");
            }
        }
    }

    #[test]
    fn a_panic_dump_writes_only_its_file_and_prunes_nothing() {
        let dir = crate::test_tempdir().unwrap();
        let incidents = dir.path().join(INCIDENTS_SUBDIR);
        fs::create_dir(&incidents).unwrap();
        let old = MAX_INCIDENT_DUMPS + 5;
        for second in 0..old {
            fs::write(
                incidents.join(format!("ERROR_20261212T0000{second:02}.000Z.json")),
                "{}",
            )
            .unwrap();
        }
        let recorder = Arc::new(FlightRecorder::new(0, dir.path(), Duration::ZERO));
        let count = || fs::read_dir(&incidents).unwrap().count();
        recorder.dump_for_panic(trigger("PANIC")).unwrap();
        assert_eq!(count(), old + 1, "the panic path enumerated nothing");
        // The next dump that is not a panic's prunes, the panic's included.
        recorder.dump_now(trigger("SIGUSR2")).unwrap();
        assert_eq!(count(), MAX_INCIDENT_DUMPS);
        // So does a recorder starting over the directory.
        recorder.dump_for_panic(trigger("PANIC")).unwrap();
        assert_eq!(count(), MAX_INCIDENT_DUMPS + 1);
        recorder.prune_at_start();
        assert_eq!(count(), MAX_INCIDENT_DUMPS);
    }

    #[cfg(unix)]
    #[test]
    fn links_and_fifos_never_redirect_block_or_lose_a_dump() {
        use std::os::unix::fs::symlink;

        let outside = crate::test_tempdir().unwrap();
        fs::write(
            outside.path().join("ERROR_20261212T000000.000Z.json"),
            "keep",
        )
        .unwrap();

        // `incidents` a link out of the log directory: refused, nothing
        // written through it.
        let dir = crate::test_tempdir().unwrap();
        symlink(outside.path(), dir.path().join(INCIDENTS_SUBDIR)).unwrap();
        let recorder = Arc::new(FlightRecorder::new(0, dir.path(), Duration::ZERO));
        assert!(recorder.dump_now(trigger("SIGUSR2")).is_err());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);

        // `incidents` a FIFO: refused at once.
        let dir = crate::test_tempdir().unwrap();
        crate::log_parser::make_fifo(&dir.path().join(INCIDENTS_SUBDIR));
        let recorder = Arc::new(FlightRecorder::new(0, dir.path(), Duration::ZERO));
        let started = Instant::now();
        assert!(recorder.dump_now(trigger("SIGUSR2")).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));

        // Inside `incidents`: the oldest "dumps" are a FIFO, a link out and
        // a link to a real dump. Pruning removes none of them, never blocks,
        // and never touches what the links point to.
        let dir = crate::test_tempdir().unwrap();
        let incidents = dir.path().join(INCIDENTS_SUBDIR);
        fs::create_dir(&incidents).unwrap();
        crate::log_parser::make_fifo(&incidents.join("ERROR_20261212T000001.000Z.json"));
        symlink(
            outside.path().join("ERROR_20261212T000000.000Z.json"),
            incidents.join("ERROR_20261212T000002.000Z.json"),
        )
        .unwrap();
        fs::write(incidents.join("ERROR_20261212T000004.000Z.json"), "{}").unwrap();
        symlink(
            incidents.join("ERROR_20261212T000004.000Z.json"),
            incidents.join("ERROR_20261212T000003.000Z.json"),
        )
        .unwrap();
        let started = Instant::now();
        prune_dumps(&incidents, 1);
        assert!(started.elapsed() < Duration::from_secs(1));
        let mut left: Vec<String> = fs::read_dir(&incidents)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "ERROR_20261212T000001.000Z.json",
                "ERROR_20261212T000002.000Z.json",
                "ERROR_20261212T000003.000Z.json",
                "ERROR_20261212T000004.000Z.json",
            ]
        );
        assert_eq!(
            fs::read_to_string(outside.path().join("ERROR_20261212T000000.000Z.json")).unwrap(),
            "keep"
        );
        // A dump still goes in, as a regular file, mode 0o600, and leaves no
        // temporary file.
        let recorder = Arc::new(FlightRecorder::new(0, dir.path(), Duration::ZERO));
        let path = recorder.dump_now(trigger("SIGUSR2")).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert!(fs::read_dir(&incidents).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
    }

    #[test]
    fn a_dump_is_one_json_document_with_the_ring_and_the_trigger() {
        let dir = crate::test_tempdir().unwrap();
        let recorder = recorder(dir.path());
        recorder.push(event(7, "before the trouble"));
        let path = recorder.dump_now(trigger("SIGUSR2")).unwrap();
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            "SIGUSR2_20261212T153045.123Z.json"
        );
        assert_eq!(path.parent().unwrap(), dir.path().join(INCIDENTS_SUBDIR));
        let dump: FlightRecorderDump =
            serde_json::from_slice(&fs::read(&path).unwrap()).expect("a dump parses");
        assert_eq!(dump.schema_version, DUMP_SCHEMA_VERSION);
        assert_eq!(dump.untrusted_data_policy, UNTRUSTED_DATA_POLICY);
        assert_eq!(dump.trigger.kind, "SIGUSR2");
        assert_eq!(dump.events.len(), 1);
        assert_eq!(dump.events[0].message, "before the trouble");
        assert_eq!(dump.ring_stats.retained_events, 1);

        // The same name again gets a suffix instead of replacing the first.
        let second = recorder.dump_now(trigger("SIGUSR2")).unwrap();
        assert_eq!(
            second.file_name().unwrap().to_str().unwrap(),
            "SIGUSR2_20261212T153045.123Z_1.json"
        );
        assert!(path.exists());
        recorder.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn concurrent_dumps_in_the_same_millisecond_never_replace_each_other() {
        const WRITERS: usize = 8;
        let dir = crate::test_tempdir().unwrap();
        let recorder = recorder(dir.path());
        recorder.push(event(1, "shared context"));
        let barrier = std::sync::Barrier::new(WRITERS);
        let paths: Vec<PathBuf> = thread::scope(|scope| {
            let handles: Vec<_> = (0..WRITERS)
                .map(|writer| {
                    let recorder = &recorder;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let mut panic = trigger("PANIC");
                        panic.message = format!("writer {writer}");
                        barrier.wait();
                        recorder.dump_now(panic).expect("every dump is written")
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let mut messages: Vec<String> = paths
            .iter()
            .map(|path| {
                let dump: FlightRecorderDump =
                    serde_json::from_slice(&fs::read(path).unwrap()).expect("a complete dump");
                dump.trigger.message
            })
            .collect();
        messages.sort();
        let expected: Vec<String> = (0..WRITERS)
            .map(|writer| format!("writer {writer}"))
            .collect();
        assert_eq!(messages, expected, "{paths:?}");
        let names: Vec<String> = fs::read_dir(recorder.incidents_dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), WRITERS, "no temporary file is left: {names:?}");
        recorder.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn a_panic_dump_waits_briefly_for_a_busy_ring() {
        let dir = crate::test_tempdir().unwrap();
        let recorder = recorder(dir.path());
        recorder.push(event(1, "kept"));
        // Held for less than the wait: the dump still gets the events.
        let ring = lock(&recorder.ring);
        let snapshot = thread::scope(|scope| {
            let waiting = scope.spawn(|| recorder.snapshot_waiting_at_most(Duration::from_secs(5)));
            thread::sleep(Duration::from_millis(20));
            drop(ring);
            waiting.join().unwrap()
        });
        assert_eq!(snapshot.expect("the ring was released").events.len(), 1);
        // Held by the caller itself: it gives up instead of deadlocking.
        let ring = lock(&recorder.ring);
        assert!(
            recorder
                .snapshot_waiting_at_most(Duration::from_millis(10))
                .is_none()
        );
        drop(ring);
        recorder.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn pruning_keeps_the_newest_dumps_by_their_time_and_nothing_else() {
        let dir = crate::test_tempdir().unwrap();
        let incidents = dir.path();
        // Kinds sort differently from times: `PANIC` < `SIGUSR2` < `W-...`.
        let names = [
            "W-FORK-001_20261212T000001.000Z.json",
            "SIGUSR2_20261212T000002.000Z.json",
            "PANIC_20261212T000003.000Z.json",
            "ERROR_20261212T000003.000Z_1.json",
            "INCIDENT_20261212T000004.000Z.json",
        ];
        for name in names {
            fs::write(incidents.join(name), "{}").unwrap();
        }
        let untouched = [
            ".ERROR_20261212T000000.000Z.json.tmp.42",
            "notes.txt",
            "operator_notes.json",
        ];
        for name in untouched {
            fs::write(incidents.join(name), "x").unwrap();
        }
        prune_dumps(incidents, 3);
        let mut left: Vec<String> = fs::read_dir(incidents)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let mut expected: Vec<String> = [
            "PANIC_20261212T000003.000Z.json",
            "ERROR_20261212T000003.000Z_1.json",
            "INCIDENT_20261212T000004.000Z.json",
        ]
        .into_iter()
        .chain(untouched)
        .map(str::to_string)
        .collect();
        expected.sort();
        assert_eq!(left, expected);
    }

    #[test]
    fn a_queued_dump_keeps_the_events_that_led_to_it() {
        let dir = crate::test_tempdir().unwrap();
        // No writer thread yet: the dump waits in the queue, as behind a slow
        // disk.
        let recorder = FlightRecorder::new(0, dir.path(), Duration::from_secs(60));
        recorder.push(event(1, "event A"));
        assert!(recorder.trigger(TriggerKind::Error, "ERROR:test", trigger("ERROR")));
        // Ten rings' worth of newer events push A out of the live ring.
        let filler = "y".repeat(1000);
        let per_ring = (MIN_CAPACITY_BYTES / event(2, &filler).approx_bytes()) as u64;
        for seq in 2..2 + 10 * per_ring {
            recorder.push(event(seq, &filler));
        }
        assert!(
            recorder
                .snapshot()
                .events
                .iter()
                .all(|event| event.message != "event A")
        );

        // The writer drains the queue, then stops: it is closed.
        lock(&recorder.queue).closed = true;
        recorder.run_writer();
        let written: Vec<PathBuf> = fs::read_dir(recorder.incidents_dir())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(written.len(), 1, "{written:?}");
        let dump: FlightRecorderDump =
            serde_json::from_slice(&fs::read(&written[0]).unwrap()).unwrap();
        assert_eq!(dump.trigger.kind, "ERROR");
        assert_eq!(dump.events.len(), 1);
        assert_eq!(dump.events[0].message, "event A");
        assert_eq!(dump.ring_stats.retained_events, 1);
    }

    #[test]
    fn a_refused_trigger_leaves_its_cooldown_alone() {
        let dir = crate::test_tempdir().unwrap();
        // No writer thread: nothing leaves the queue unless the test takes it.
        let recorder = FlightRecorder::new(1, dir.path(), Duration::from_secs(60));
        let now = Instant::now();
        for _ in 0..MAX_QUEUED_DUMPS {
            assert!(recorder.trigger_at(TriggerKind::Manual, "SIGUSR2", trigger("SIGUSR2"), now));
        }
        let key = "ERROR:E-STORE-002";
        // The queue is full: refused and counted, and the cooldown not started.
        assert!(!recorder.trigger_at(TriggerKind::Error, key, trigger("ERROR"), now));
        assert_eq!(recorder.dropped_dumps(), 1);
        assert!(!lock(&recorder.last_triggered).contains_key(key));
        // As soon as a slot frees up, the same key dumps.
        lock(&recorder.queue).requests.pop_front();
        assert!(recorder.trigger_at(
            TriggerKind::Error,
            key,
            trigger("ERROR"),
            now + Duration::from_secs(1)
        ));
        // From then on its cooldown runs, with room in the queue or not.
        lock(&recorder.queue).requests.pop_front();
        assert!(!recorder.trigger_at(
            TriggerKind::Error,
            key,
            trigger("ERROR"),
            now + Duration::from_secs(2)
        ));
        assert_eq!(recorder.dropped_dumps(), 1);
    }

    #[test]
    fn concurrent_dumps_never_replace_each_other() {
        const WRITERS: usize = 8;
        let dir = crate::test_tempdir().unwrap();
        let barrier = std::sync::Barrier::new(WRITERS);
        let paths: Vec<PathBuf> = thread::scope(|scope| {
            let handles: Vec<_> = (0..WRITERS)
                .map(|writer| {
                    let dir = dir.path();
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let json = format!("{{\"writer\":{writer}}}\n");
                        barrier.wait();
                        publish_dump_file(dir, "PANIC_20261212T153045.123Z", json.as_bytes())
                            .expect("every dump is written")
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let mut contents: Vec<String> = paths
            .iter()
            .map(|path| fs::read_to_string(path).unwrap())
            .collect();
        contents.sort();
        let mut expected: Vec<String> = (0..WRITERS)
            .map(|writer| format!("{{\"writer\":{writer}}}\n"))
            .collect();
        expected.sort();
        assert_eq!(contents, expected, "{paths:?}");
        let mut names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        let mut expected_names: Vec<String> = (0..WRITERS as u32)
            .map(|taken| dump_file_name("PANIC_20261212T153045.123Z", taken))
            .collect();
        expected_names.sort();
        assert_eq!(
            names, expected_names,
            "no temporary file or staging directory is left"
        );
    }

    #[cfg(unix)]
    #[test]
    fn only_filesystems_without_hard_links_count_as_unsupported() {
        for code in [libc::EPERM, libc::EOPNOTSUPP, libc::ENOSYS, libc::EMLINK] {
            assert!(hard_links_unsupported(&io::Error::from_raw_os_error(code)));
        }
        assert!(hard_links_unsupported(&io::Error::from(
            io::ErrorKind::Unsupported
        )));
        for code in [libc::ENOSPC, libc::EACCES, libc::EIO, libc::ENOENT] {
            assert!(!hard_links_unsupported(&io::Error::from_raw_os_error(code)));
        }
    }

    /// The names in `dir`, sorted.
    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Without hard links nothing is published: no final dump (empty, partly
    /// written or whole), no temporary file, no staging directory. The same
    /// for a link that fails any other way.
    #[test]
    fn a_dump_that_cannot_be_linked_is_never_published_in_any_form() {
        let dir = crate::test_tempdir().unwrap();
        let handle = LogDir::open_existing(dir.path()).unwrap();
        let stem = "PANIC_20261212T153045.123Z";
        let unsupported = || -> io::Error {
            #[cfg(unix)]
            return io::Error::from_raw_os_error(libc::EPERM);
            #[cfg(not(unix))]
            return io::Error::from(io::ErrorKind::Unsupported);
        };
        let error = publish_dump_with(handle.dir(), stem, b"{\"whole\":true}\n", |_, _, _| {
            Err(unsupported())
        })
        .expect_err("fails closed");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
        assert!(error.to_string().contains("no hard links"), "{error}");
        assert!(
            names_in(dir.path()).is_empty(),
            "{:?}",
            names_in(dir.path())
        );

        let error = publish_dump_with(handle.dir(), stem, b"{}\n", |_, _, _| {
            Err(io::Error::other("the disk went away"))
        })
        .expect_err("fails");
        assert_eq!(error.to_string(), "the disk went away");
        assert!(
            names_in(dir.path()).is_empty(),
            "{:?}",
            names_in(dir.path())
        );
    }

    /// The final name appears only by the link, and only once the dump is
    /// whole and synced: when the link runs, the name is still free and the
    /// staged file already holds every byte.
    #[test]
    fn a_dump_gets_its_name_only_once_it_is_whole() {
        let dir = crate::test_tempdir().unwrap();
        let handle = LogDir::open_existing(dir.path()).unwrap();
        let json = b"{\"events\":[1,2,3]}\n";
        let mut links = 0;
        let name = publish_dump_with(
            handle.dir(),
            "ERROR_20261212T153045.123Z",
            json,
            |staging, temporary, name| {
                links += 1;
                assert!(
                    !dir.path().join(name).exists(),
                    "nothing has the final name before the link"
                );
                let Ok(fs_at::Opened::File(mut staged, _)) = staging.open_entry(temporary) else {
                    panic!("the staged dump is a regular file");
                };
                let mut bytes = Vec::new();
                io::Read::read_to_end(&mut staged, &mut bytes).unwrap();
                assert_eq!(bytes, json, "the staged dump is whole before it is linked");
                staging.link_to(temporary, handle.dir(), name)
            },
        )
        .unwrap();
        assert_eq!(links, 1);
        assert_eq!(fs::read(dir.path().join(&name)).unwrap(), json);
        assert_eq!(names_in(dir.path()), [name]);
    }

    #[test]
    fn a_linked_dump_leaves_no_staging_directory_or_temporary_file() {
        let dir = crate::test_tempdir().unwrap();
        let path = publish_dump_file(dir.path(), "PANIC_20261212T153045.123Z", b"{}\n").unwrap();
        let names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, ["PANIC_20261212T153045.123Z.json"]);
        assert_eq!(fs::read(path).unwrap(), b"{}\n");
    }

    /// Old dumps go only from a directory no other user can replace entries
    /// in: world- or group-writable, every dump stays; owner-only writable
    /// (`0o700`, `0o755`), the oldest go.
    #[cfg(unix)]
    #[test]
    fn dumps_are_pruned_only_where_no_other_user_can_replace_entries() {
        use std::os::unix::fs::PermissionsExt;

        for (mode, kept) in [(0o777, 3), (0o770, 3), (0o700, 1), (0o755, 1)] {
            let dir = crate::test_tempdir().unwrap();
            for second in 0..3 {
                fs::write(
                    dir.path()
                        .join(format!("ERROR_20261212T00000{second}.000Z.json")),
                    "{}",
                )
                .unwrap();
            }
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
            prune_dumps(dir.path(), 1);
            assert_eq!(names_in(dir.path()).len(), kept, "{mode:o}");
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn pruning_never_touches_names_that_only_look_like_dumps() {
        let dir = crate::test_tempdir().unwrap();
        let lookalikes = [
            "operator_20261212T153045.123Z.json",
            "ERROR_abcdefghT153045.123Z.json",
            "ERROR_20261212T153045.123Z_0.json",
            "ERROR_20261212T153045.123Z_01.json",
            "ERROR_20261212T153045.123Z_x.json",
            "ERROR_20261212T153045.123Zjunk.json",
            "ERROR_20261212T153045.123X.json",
            "ERROR_20261212-153045.123Z.json",
            "error_20261212T153045.123Z.json",
            "DUMP_20261212T153045.123Z.json",
        ];
        for name in lookalikes {
            fs::write(dir.path().join(name), "x").unwrap();
        }
        for second in 0..3 {
            fs::write(
                dir.path()
                    .join(format!("ERROR_20261212T00000{second}.000Z.json")),
                "{}",
            )
            .unwrap();
        }
        prune_dumps(dir.path(), 1);
        let mut left: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let mut expected: Vec<String> = lookalikes
            .into_iter()
            .chain(["ERROR_20261212T000002.000Z.json"])
            .map(str::to_string)
            .collect();
        expected.sort();
        assert_eq!(left, expected);
    }

    #[test]
    fn a_dump_cleans_the_node_state_it_carries() {
        const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let leaky = format!(
            "https://user:secret@rpc.example/v2/abcdef0123456789abcd?api_key=mykey Bearer supersecret {JWT} \u{1b}[31mred\u{1b}[0m"
        );
        let mut state = NodeStateSnapshot::default();
        state.node.datadir = Some(leaky.clone());
        state.sync.waiting_for = Some(leaky.clone());
        state.incidents.open.push(OpenIncidentSnapshot {
            id: 1,
            code: "W-EL-001".to_string(),
            scope: "engine_api".to_string(),
            summary: leaky.clone(),
            opened_at: "2026-12-12T00:00:00.000Z".to_string(),
            open_secs: 1,
            upstream_incidents: vec![leaky.clone()],
        });
        state.recent_anomalies.push(AnomalySnapshot {
            detected_at: "2026-12-12T00:00:00.000Z".to_string(),
            kind: "test".to_string(),
            summary: leaky,
        });

        let dir = crate::test_tempdir().unwrap();
        let recorder = FlightRecorder::new(1, dir.path(), Duration::from_secs(60));
        let path = recorder
            .write_dump(trigger("SIGUSR2"), Some(state), recorder.snapshot())
            .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        for secret in [
            "user:secret",
            "abcdef0123456789abcd",
            "mykey",
            "supersecret",
            JWT,
            "\u{1b}",
            "\\u001b",
            "[31m",
        ] {
            assert!(!text.contains(secret), "{secret:?} in {text}");
        }
        let dump: FlightRecorderDump = serde_json::from_str(&text).unwrap();
        let summary = &dump.node_state.expect("the node state").incidents.open[0].summary;
        assert_eq!(
            summary,
            "https://***@rpc.example/v2/[REDACTED]?api_key=[REDACTED] Bearer *** [REDACTED_JWT] red"
        );
    }

    #[test]
    fn dumps_being_taken_hold_their_queue_slots() {
        let dir = crate::test_tempdir().unwrap();
        // No writer thread: nothing leaves the queue.
        let recorder = FlightRecorder::new(1, dir.path(), Duration::from_secs(60));
        let now = Instant::now();
        let keys: Vec<String> = (0..MAX_QUEUED_DUMPS)
            .map(|index| format!("ERROR:target_{index}"))
            .collect();
        // Every slot is taken by a dump whose content is still being taken.
        let reservations: Vec<_> = keys
            .iter()
            .map(|key| {
                recorder
                    .reserve_dump(TriggerKind::Error, key, now)
                    .expect("a free slot")
            })
            .collect();
        assert!(lock(&recorder.queue).requests.is_empty());
        // Refused before taking anything, counted, and without its cooldown.
        let key = "ERROR:E-STORE-002";
        assert!(!recorder.trigger_at(TriggerKind::Error, key, trigger("ERROR"), now));
        assert!(!recorder.trigger_at(TriggerKind::Manual, "SIGUSR2", trigger("SIGUSR2"), now));
        assert_eq!(recorder.dropped_dumps(), 2);
        assert!(!lock(&recorder.last_triggered).contains_key(key));

        // A reservation dropped without queueing frees its slot and gives its
        // cooldown back.
        let mut reservations = reservations.into_iter();
        drop(reservations.next());
        assert!(!lock(&recorder.last_triggered).contains_key(&keys[0]));
        assert!(recorder.trigger_at(TriggerKind::Error, key, trigger("ERROR"), now));
        assert!(lock(&recorder.last_triggered).contains_key(key));
        // Queueing the others keeps their cooldowns; still no room.
        for reservation in reservations {
            assert!(reservation.queue(QueuedDump {
                trigger: trigger("ERROR"),
                node_state: None,
                snapshot: recorder.snapshot(),
            }));
        }
        let queue = lock(&recorder.queue);
        assert_eq!(queue.requests.len(), MAX_QUEUED_DUMPS);
        assert_eq!(queue.in_flight, 0);
        drop(queue);
        assert!(
            keys[1..]
                .iter()
                .all(|key| lock(&recorder.last_triggered).contains_key(key))
        );
        assert!(!recorder.trigger_at(TriggerKind::Manual, "SIGUSR2", trigger("SIGUSR2"), now));
        assert_eq!(recorder.dropped_dumps(), 3);
    }

    #[test]
    fn a_reservation_cut_short_by_a_panic_gives_its_slot_and_cooldown_back() {
        let dir = crate::test_tempdir().unwrap();
        let recorder = FlightRecorder::new(1, dir.path(), Duration::from_secs(60));
        let now = Instant::now();
        let key = "ERROR:E-STORE-002";
        assert!(recorder.claim_cooldown(key, now - Duration::from_secs(120)));
        let previous = lock(&recorder.last_triggered).get(key).copied();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _reservation = recorder
                .reserve_dump(TriggerKind::Error, key, now)
                .expect("admitted");
            assert_eq!(lock(&recorder.queue).in_flight, 1);
            panic!("taking the snapshot failed");
        }));
        assert!(panicked.is_err());
        assert_eq!(lock(&recorder.queue).in_flight, 0);
        assert_eq!(lock(&recorder.last_triggered).get(key).copied(), previous);
    }

    #[test]
    fn a_queue_closed_while_a_dump_is_taken_drops_it_and_its_cooldown() {
        let dir = crate::test_tempdir().unwrap();
        let recorder = FlightRecorder::new(1, dir.path(), Duration::from_secs(60));
        let now = Instant::now();
        let key = "ERROR:E-STORE-002";
        let reservation = recorder
            .reserve_dump(TriggerKind::Error, key, now)
            .expect("admitted");
        lock(&recorder.queue).closed = true;
        assert!(!reservation.queue(QueuedDump {
            trigger: trigger("ERROR"),
            node_state: None,
            snapshot: recorder.snapshot(),
        }));
        assert_eq!(recorder.dropped_dumps(), 1);
        let queue = lock(&recorder.queue);
        assert!(queue.requests.is_empty());
        assert_eq!(queue.in_flight, 0);
        drop(queue);
        assert!(!lock(&recorder.last_triggered).contains_key(key));
    }

    #[test]
    fn racing_triggers_never_admit_more_dumps_than_the_queue_holds() {
        const THREADS: usize = 32;
        let dir = crate::test_tempdir().unwrap();
        let recorder = FlightRecorder::new(1, dir.path(), Duration::from_secs(60));
        let now = Instant::now();
        let keys: Vec<String> = (0..THREADS)
            .map(|index| format!("ERROR:target_{index}"))
            .collect();
        let start = std::sync::Barrier::new(THREADS);
        // No admitted reservation ends before every thread has tried.
        let tried = std::sync::Barrier::new(THREADS);
        let admitted: Vec<bool> = thread::scope(|scope| {
            let handles: Vec<_> = keys
                .iter()
                .map(|key| {
                    let (recorder, start, tried) = (&recorder, &start, &tried);
                    scope.spawn(move || {
                        start.wait();
                        let reservation = recorder.reserve_dump(TriggerKind::Error, key, now);
                        let admitted = reservation.is_some();
                        tried.wait();
                        admitted
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        assert_eq!(
            admitted.iter().filter(|&&admitted| admitted).count(),
            MAX_QUEUED_DUMPS
        );
        assert_eq!(
            recorder.dropped_dumps(),
            (THREADS - MAX_QUEUED_DUMPS) as u64
        );
        // Every reservation ended unqueued: all slots and cooldowns are back.
        assert_eq!(lock(&recorder.queue).in_flight, 0);
        assert!(lock(&recorder.last_triggered).is_empty());
    }

    #[test]
    fn queued_dumps_are_written_by_the_writer_and_drained_on_shutdown() {
        let dir = crate::test_tempdir().unwrap();
        let recorder = recorder(dir.path());
        recorder.push(event(1, "queued"));
        assert!(recorder.trigger(TriggerKind::Manual, "SIGUSR2", trigger("SIGUSR2")));
        recorder.shutdown(Duration::from_secs(5));
        let written: Vec<_> = fs::read_dir(recorder.incidents_dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(written.len(), 1, "{written:?}");
        // After shutdown nothing is queued any more.
        assert!(!recorder.trigger(TriggerKind::Manual, "SIGUSR2", trigger("SIGUSR2")));
        assert_eq!(recorder.dropped_dumps(), 1);
    }

    #[test]
    fn the_queue_is_bounded() {
        let dir = crate::test_tempdir().unwrap();
        // No writer thread: nothing leaves the queue.
        let recorder = FlightRecorder::new(1, dir.path(), Duration::from_secs(60));
        for _ in 0..MAX_QUEUED_DUMPS {
            assert!(recorder.trigger(TriggerKind::Manual, "SIGUSR2", trigger("SIGUSR2")));
        }
        assert!(!recorder.trigger(TriggerKind::Manual, "SIGUSR2", trigger("SIGUSR2")));
        assert_eq!(recorder.dropped_dumps(), 1);
        assert_eq!(lock(&recorder.queue).requests.len(), MAX_QUEUED_DUMPS);
        // Nothing was written: the requests only wait for a writer.
        assert!(!recorder.incidents_dir().exists());
    }

    #[test]
    fn events_trigger_by_level_and_code() {
        let mut error = event(1, "Failed to store block");
        error.level = "ERROR".to_string();
        error.code = Some("E-STORE-002".to_string());
        assert_eq!(
            event_trigger(&error, Level::ERROR),
            Some((TriggerKind::Error, "ERROR:E-STORE-002".to_string()))
        );
        let mut uncoded = event(2, "Failed to process block");
        uncoded.target = "ethlambda_blockchain::beacon_engine".to_string();
        assert_eq!(
            event_trigger(&uncoded, Level::ERROR),
            Some((
                TriggerKind::Error,
                "ERROR:ethlambda_blockchain::beacon_engine".to_string()
            ))
        );
        // A reorg dumps from DEEP_REORG_DEPTH slots on, whether the depth
        // was logged as a number or as text.
        let mut reorg = event(3, "Chain reorganized");
        reorg.code = Some("W-FORK-001".to_string());
        set_field(&mut reorg, "depth", 1.into());
        assert_eq!(event_trigger(&reorg, Level::WARN), None);
        set_field(&mut reorg, "depth", DEEP_REORG_DEPTH.into());
        assert_eq!(
            event_trigger(&reorg, Level::WARN),
            Some((TriggerKind::DeepReorg, "W-FORK-001".to_string()))
        );
        set_field(&mut reorg, "depth", "3".into());
        assert_eq!(
            event_trigger(&reorg, Level::WARN),
            Some((TriggerKind::DeepReorg, "W-FORK-001".to_string()))
        );
        // A lower bound dumps from the same depth; a depth the node could
        // not measure always dumps.
        set_field(&mut reorg, "depth", 1.into());
        set_field(&mut reorg, "depth_kind", "lower_bound".into());
        assert_eq!(event_trigger(&reorg, Level::WARN), None);
        set_field(&mut reorg, "depth", DEEP_REORG_DEPTH.into());
        assert!(event_trigger(&reorg, Level::WARN).is_some());
        set_field(&mut reorg, "depth", 0.into());
        set_field(&mut reorg, "depth_kind", "unknown".into());
        assert_eq!(
            event_trigger(&reorg, Level::WARN),
            Some((TriggerKind::DeepReorg, "W-FORK-001".to_string()))
        );
        let mut unmeasured = event(3, "Chain reorganized");
        unmeasured.code = Some("W-FORK-001".to_string());
        assert!(event_trigger(&unmeasured, Level::WARN).is_some());
        // A missed duty dumps only when it was a proposal.
        let mut missed = event(4, "Missed duty");
        missed.code = Some("W-VAL-001".to_string());
        set_field(&mut missed, "duty", "attestation".into());
        assert_eq!(event_trigger(&missed, Level::WARN), None);
        set_field(&mut missed, "duty", "proposal".into());
        assert_eq!(
            event_trigger(&missed, Level::WARN),
            Some((TriggerKind::MissedProposal, "W-VAL-001".to_string()))
        );
        // A proposal that failed outright is an ERROR, and dumps as a missed
        // proposal under its own key rather than the target's error key.
        let mut failed = event(41, "Failed to propose this slot's block");
        failed.target = "ethlambda_validator".to_string();
        set_field(&mut failed, "duty", "proposal".into());
        assert_eq!(
            event_trigger(&failed, Level::ERROR),
            Some((TriggerKind::MissedProposal, "W-VAL-001".to_string()))
        );
        // At WARN without the code it is not a confirmed miss.
        assert_eq!(event_trigger(&failed, Level::WARN), None);
        let mut refused = event(5, "Slashing protection refused to sign");
        refused.code = Some("W-GUARD-001".to_string());
        assert_eq!(
            event_trigger(&refused, Level::WARN),
            Some((TriggerKind::SlashingRefusal, "W-GUARD-001".to_string()))
        );
        // A doppelganger is an ERROR, but dumps under its own kind.
        let mut doppelganger = event(6, "Doppelganger detected");
        doppelganger.code = Some("E-GUARD-001".to_string());
        assert_eq!(
            event_trigger(&doppelganger, Level::ERROR),
            Some((TriggerKind::Doppelganger, "E-GUARD-001".to_string()))
        );
        assert_eq!(
            event_trigger(&event(5, "Imported block"), Level::INFO),
            None
        );
        assert_eq!(event_trigger(&event(6, "warned"), Level::WARN), None);
        // An incident's own lines dump through the incident trigger, whatever
        // their level or code.
        let mut incident = event(7, "incident #3 opened: disk full");
        set_field(&mut incident, "incident", 3.into());
        assert_eq!(event_trigger(&incident, Level::ERROR), None);
        incident.code = Some("W-GUARD-001".to_string());
        assert_eq!(event_trigger(&incident, Level::WARN), None);
    }

    /// A trigger kind missing from the dump-name grammar would never be
    /// pruned: every kind's file name must parse back.
    #[test]
    fn every_trigger_kind_is_a_dump_kind() {
        assert_eq!(DUMP_KINDS.len(), TriggerKind::ALL.len());
        for kind in TriggerKind::ALL {
            assert!(DUMP_KINDS.contains(&kind.as_str()), "{kind:?}");
            let name = format!("{}_20261212T153045.123Z.json", file_kind(kind.as_str()));
            assert!(dump_order(&name).is_some(), "{name}");
        }
    }

    fn callsite_metadata(
        target: &'static str,
        level: Level,
        kind: tracing::metadata::Kind,
    ) -> Metadata<'static> {
        struct NoCallsite;
        static NO_CALLSITE: NoCallsite = NoCallsite;
        impl tracing::callsite::Callsite for NoCallsite {
            fn set_interest(&self, _: Interest) {}
            fn metadata(&self) -> &Metadata<'_> {
                unimplemented!("not used by the filter")
            }
        }
        Metadata::new(
            "test",
            target,
            level,
            None,
            None,
            None,
            tracing::field::FieldSet::new(&[], tracing::callsite::Identifier(&NO_CALLSITE)),
            kind,
        )
    }

    #[test]
    fn the_filter_keeps_the_consensus_hot_paths_out() {
        use tracing::metadata::Kind;
        let admitted = |target, level| admits(&callsite_metadata(target, level, Kind::EVENT));
        // Every excluded target, and modules under it, at every level: never.
        let excluded = [
            FLIGHT_RECORDER_TARGET,
            "ethlambda_crypto",
            "ethlambda_crypto::signature",
            "ethlambda_ssz_tree::list",
            "ethlambda_state_transition",
            "ethlambda_state_transition::beacon::stf",
            "ethlambda_types::beacon::containers",
            "ethlambda_p2p::req_resp::codec",
            "ethlambda_p2p::req_resp::codec::beacon",
            "libp2p_gossipsub::behaviour",
            "libp2p_swarm",
            "libp2p_quic::transport",
            "quinn",
            "quinn_proto::connection",
            "yamux::connection",
            "hyper::proto",
            "hyper_util::client",
            "h2::codec",
            "rustls::conn",
            "ethrex_levm::vm",
            "ethrex_vm::backends::levm",
        ];
        let levels = [
            Level::TRACE,
            Level::DEBUG,
            Level::INFO,
            Level::WARN,
            Level::ERROR,
        ];
        let mut cases: Vec<(&'static str, Level, bool)> = Vec::new();
        for target in excluded {
            for level in levels {
                cases.push((target, level, false));
            }
        }
        cases.extend([
            // Problems from anywhere else...
            ("reqwest::connect", Level::WARN, true),
            ("ethrex_blockchain", Level::ERROR, true),
            ("ethlambda_blockchain", Level::ERROR, true),
            // ...a crate whose name only starts like an excluded one is no
            // module of it...
            ("ethlambda_cryptography", Level::WARN, true),
            ("ethlambda_p2p::req_resp::codecs", Level::DEBUG, true),
            ("h2o", Level::WARN, true),
            // INFO from the ethlambda crates only.
            ("ethlambda", Level::INFO, true),
            ("ethlambda_blockchain", Level::INFO, true),
            ("ethrex_blockchain", Level::INFO, false),
            ("reqwest::connect", Level::INFO, false),
            ("ethlambdafoo", Level::INFO, false),
            // DEBUG from the ethlambda crates off the excluded targets...
            ("ethlambda", Level::DEBUG, true),
            ("ethlambda_blockchain", Level::DEBUG, true),
            ("ethlambda_blockchain::beacon_envelope", Level::DEBUG, true),
            ("ethlambda_p2p::gossipsub::handler", Level::DEBUG, true),
            ("ethlambda_p2p::req_resp::handlers", Level::DEBUG, true),
            ("ethlambda_engine::client", Level::DEBUG, true),
            ("ethlambda_storage::store", Level::DEBUG, true),
            ("ethlambda_validator::proposal", Level::DEBUG, true),
            ("ethlambda_logging::dedup", Level::DEBUG, true),
            // ...never other crates' DEBUG, nor TRACE from anyone.
            ("ethrex_blockchain", Level::DEBUG, false),
            ("ethlambdafoo", Level::DEBUG, false),
            ("ethlambda_blockchain", Level::TRACE, false),
            ("ethlambda_p2p", Level::TRACE, false),
        ]);
        for (target, level, expected) in cases {
            assert_eq!(admitted(target, level), expected, "{target} at {level}");
            // What `tracing` caches for the callsite: refused ones cost
            // nothing, admitted ones are never `always`.
            let metadata: &'static Metadata<'static> =
                Box::leak(Box::new(callsite_metadata(target, level, Kind::EVENT)));
            let interest =
                <FlightRecorderFilter as Filter<tracing_subscriber::Registry>>::callsite_enabled(
                    &FlightRecorderFilter,
                    metadata,
                );
            if expected {
                assert!(interest.is_sometimes(), "{target} at {level}: {interest:?}");
            } else {
                assert!(interest.is_never(), "{target} at {level}: {interest:?}");
            }
        }
        // Spans never enter it.
        assert!(!admits(&callsite_metadata(
            "ethlambda_blockchain",
            Level::ERROR,
            Kind::SPAN
        )));
        assert_eq!(
            <FlightRecorderFilter as Filter<tracing_subscriber::Registry>>::max_level_hint(
                &FlightRecorderFilter
            ),
            Some(LevelFilter::DEBUG)
        );
    }

    #[test]
    fn file_names_parse_back_to_their_time() {
        assert_eq!(
            dump_order("W-FORK-001_20261212T153045.123Z.json"),
            Some(("20261212T153045.123Z".to_string(), 0))
        );
        assert_eq!(
            dump_order("PANIC_20261212T153045.123Z_12.json"),
            Some(("20261212T153045.123Z".to_string(), 12))
        );
        assert_eq!(dump_order(".PANIC_20261212T153045.123Z.json.tmp.1"), None);
        assert_eq!(dump_order("operator_notes.json"), None);
        assert_eq!(dump_order("PANIC_20261212T153045.123Z.txt"), None);
        assert_eq!(dump_order("operator_20261212T153045.123Z.json"), None);
        assert_eq!(dump_order("ERROR_abcdefghT153045.123Z.json"), None);
        assert_eq!(dump_order("ERROR_20261212T153045.123Z_0.json"), None);
        assert_eq!(dump_order("ERROR_20261212T153045.123Z_007.json"), None);
        assert_eq!(file_kind("W-FORK-001"), "W-FORK-001");
        assert_eq!(file_kind("a/b_c"), "a-b-c");
        assert_eq!(
            compact_timestamp("2026-12-12T15:30:45.123Z"),
            "20261212T153045.123Z"
        );
    }
}
