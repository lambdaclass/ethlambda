//! Logging for ethlambda: console and file sinks, four layouts, console-only
//! coalescing of noisy warnings, credential redaction and taint marking.
//!
//! One process-wide subscriber serves every sub-command (`node`, `beacon`,
//! `validator` and the offline tools) and, in an `include-ethrex` build, the
//! embedded execution client too: `Registry` plus a console layer and, with
//! `--log.dir`, a file layer, each behind its own per-layer filter.
//!
//! ```text
//! Registry
//!  ├─ console: EventFormatter ─ filter: level AND DedupFilter; coalescing
//!  │                            summaries skip the level; a pretty console
//!  │                            takes the banners and skips the structured
//!  │                            startup event (it prints the card instead)
//!  ├─ file:    EventFormatter ─ filter: level; no summaries, no banners
//!  └─ flight recorder (with --log.dir): in-memory ring ─ filter:
//!                               FlightRecorderFilter (WARN+, ethlambda INFO,
//!                               and ethlambda DEBUG off the hot paths)
//! ```
//!
//! Every sink's filter counts the sink into the event's frame and every sink
//! holds it while writing, so the console, the file and the flight recorder
//! give one event the same `seq`, even when another event is logged while it
//! is being written ([`causal`]).
//!
//! The other modules hold what the node reports with it: the diagnostic-code
//! catalog behind `ethlambda explain` ([`explain`]), incident lifecycles
//! ([`incident`]), the live `node_state.json` ([`state`]), the vitals'
//! building blocks ([`vitals`]), the drift detectors ([`anomaly`]) and the
//! flight recorder, which keeps recent events in memory and dumps them to
//! `<log.dir>/incidents/` when something goes wrong ([`flight_recorder`]).
//!
//! And the offline tools read it back, confined to the log directory
//! ([`log_parser`]): `ethlambda logs digest` compresses a run into a token
//! budget ([`digest`]), `ethlambda logs diff` compares two runs ([`diff`]),
//! and `ethlambda logs mcp` serves both, the node state, the dumps and the
//! code catalog to AI agents as read-only MCP tools ([`mcp`]).
//!
//! The level filter is the node's when [`FilterDefaults::Node`]: a floor and
//! caps such as [`GOSSIPSUB_LOG_CAP`], amended by `RUST_LOG` exactly as the node
//! always did (see [`node_log_filter`]).
//!
//! Under [`RuntimePolicy::Shadow`] nothing here starts a thread, installs a
//! signal handler or writes a terminal sequence, and the flight recorder does
//! not run; [`LoggingGuards::background_threads`] says how many threads
//! logging started.

pub mod anomaly;
pub mod causal;
pub mod config;
pub mod dedup;
pub mod diff;
pub mod digest;
pub mod disk;
pub mod explain;
pub mod flight_recorder;
pub mod formatters;
mod fs_at;
pub mod incident;
pub mod log_parser;
pub mod mcp;
pub mod observe;
pub mod osc;
pub mod palette;
pub mod sanitize;
pub mod startup;
pub mod state;
pub mod subsystem;
pub mod taint;
pub mod vitals;
pub mod widgets;
pub mod writer;

use std::{
    io::{self, IsTerminal},
    sync::{Arc, OnceLock},
    time::Duration,
};

use tracing::{
    Event, Level, Metadata,
    dispatcher::{Dispatch, SetGlobalDefaultError},
    span,
    subscriber::Interest,
};
use tracing_subscriber::{
    EnvFilter, Layer, Registry,
    filter::{Directive, LevelFilter},
    fmt::{self, writer::BoxMakeWriter},
    layer::{Context, Filter, SubscriberExt},
};

pub use anomaly::{
    AnomalyDetector, AnomalyReadings, AnomalyUpdate, LatencyScope, SyncReading, report_anomaly,
};
pub use causal::{
    CORR_ID_FIELD, UPSTREAM_INCIDENTS_FIELD, block_corr_id, next_event_seq, slot_corr_id,
    sync_corr_id, val_corr_id,
};
pub use config::{
    ConsoleStream, DEFAULT_FILE_MAX_FILES, DEFAULT_FILE_MAX_SIZE_MB, DEFAULT_FLIGHT_RECORDER_MB,
    FileLogFormat, FilterDefaults, LogColor, LogConfig, LogFormat, OscMode, RuntimePolicy,
};
pub use dedup::{DEDUP_SUMMARY_TARGET, DedupConfig, DedupFilter, DedupHandle};
pub use disk::{DiskAssessment, DiskHealth, DiskMonitor, DiskSpace, query_disk_space};
pub use flight_recorder::{
    FlightEvent, FlightRecorder, FlightRecorderDump, FlightRecorderFilter, FlightRecorderLayer,
    ManualDumpRequests, install_flight_recorder_signal_handler, install_panic_flight_recorder_hook,
    own_manual_dump_requests, request_manual_dump, take_flight_dump_request,
};
pub use formatters::{BANNER_TARGET, EventFormatter, FileSpanFields, RedactingSpanFields};
pub use fs_at::LogDir;
pub use incident::{IncidentAction, IncidentKey, IncidentTracker};
pub use osc::{
    OscCapabilities, OscProgress, clear_terminal_chrome, set_terminal_progress, set_terminal_title,
};
pub use sanitize::{redact_endpoint_url, redact_url_credentials};
pub use startup::{STARTUP_TARGET, StartupSummary, emit_banner, emit_startup};
pub use state::{
    NODE_STATE_FILE, NODE_STATE_SCHEMA_VERSION, NodeHealth, NodeIdentityState, NodeMode,
    NodeStateHub, NodeStateSnapshot, NodeVitals, current_rss_bytes, finalize_node_vitals,
    init_node_state, latest_node_state, read_node_state, record_node_anomaly, update_node_sync,
    update_node_vitals, write_node_state_atomic, write_node_state_in,
};
pub use subsystem::Subsystem;
pub use taint::{UNTRUSTED_DATA_POLICY, UntrustedValue, is_tainted_field, quarantine_untrusted};
pub use vitals::{
    CompletedDigest, DailyDigest, LatencySummary, LatencyWindow, install_status_signal_handler,
    take_status_request,
};
pub use writer::{FileSink, FileSinkConfig, FileSinkStats};

/// gossipsub's warnings are dropped; only its errors show.
///
/// gossipsub warns once per heartbeat for every peer whose send queue is full,
/// and each line lists every IHAVE id it dropped: a screenful per slow peer on
/// a beacon node. The drop is already counted in the peer's failed-message
/// tally and charged to its score, and the crate's other warnings are
/// per-peer protocol violations (bad signatures, substream limits) that the
/// scoring handles too, so none of them is an operator's concern.
pub const GOSSIPSUB_LOG_CAP: &str = "libp2p_gossipsub=error";

/// The embedded execution client's internals log at WARN and above
/// (`include-ethrex`): its block, sync and peer chatter is not the beacon
/// node's. A plain prefix, so it covers every `ethrex*` crate.
pub const EMBEDDED_ETHREX_LOG_CAP: &str = "ethrex=warn";

/// ethrex's discv5 server, which is this node's own peer discovery in every
/// build: exempt from [`EMBEDDED_ETHREX_LOG_CAP`], it follows the node's
/// floor (see [`FilterDefaults::Node::follow_floor`]).
pub const CL_DISCOVERY_TARGET: &str = "ethrex_p2p::discovery";

/// The node's level filter: `caps`, then the `RUST_LOG` directives when there
/// are any, else `floor`; plus each `follow_floor` target at the floor in
/// force, so a capped crate's carve-out stays as visible as everything else.
///
/// A `RUST_LOG` directive on a target the defaults name replaces the default
/// (`libp2p_gossipsub=warn` brings the warnings back), one on any other target
/// adds to them, and `RUST_LOG` keeps replacing the `info` floor the way
/// `from_env_lossy` always let it: `RUST_LOG=ethlambda_p2p=debug` alone still
/// shows nothing else. `EnvFilter` only falls back to a default level when it
/// was given no directive at all, which is why the floor is spelled out here
/// rather than passed as the default directive. A bare `RUST_LOG=debug` leaves
/// the caps in place, since the more specific directive wins; name the crate to
/// see its chatter. The floor a `follow_floor` target takes under `RUST_LOG` is
/// its last bare level (`warn` in `RUST_LOG=warn,ethlambda_p2p=debug`); with
/// none, the target follows nothing and only its cap applies.
pub fn node_log_filter(
    rust_log: Option<&str>,
    floor: Level,
    caps: &[String],
    follow_floor: &[String],
) -> EnvFilter {
    let caps = caps.join(",");
    let rust_log = rust_log.map(str::trim).filter(|value| !value.is_empty());
    let floor_in_force = match rust_log {
        Some(rust_log) => bare_level(rust_log),
        None => Some(LevelFilter::from_level(floor)),
    };
    let follow = floor_in_force
        .map(|level| {
            follow_floor
                .iter()
                .map(|target| format!(",{target}={level}"))
                .collect::<String>()
        })
        .unwrap_or_default();
    let directives = match rust_log {
        Some(rust_log) => format!("{caps}{follow},{rust_log}"),
        None => format!("{floor},{caps}{follow}"),
    };
    EnvFilter::builder().parse_lossy(directives.trim_matches(','))
}

/// The last directive of `rust_log` that is a bare level (`info`, `warn`, ...).
fn bare_level(rust_log: &str) -> Option<LevelFilter> {
    // An empty directive parses as `error`, so it is skipped first.
    rust_log
        .split(',')
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .filter_map(|directive| directive.parse::<LevelFilter>().ok())
        .next_back()
}

/// `level` unless `rust_log` names anything: `EnvFilter`'s
/// `with_default_directive(level).from_env_lossy()`, with the environment read
/// by the caller.
pub fn level_filter(level: Level, rust_log: Option<&str>) -> EnvFilter {
    EnvFilter::builder()
        .with_default_directive(Directive::from(level))
        .parse_lossy(rust_log.unwrap_or(""))
}

/// The level filter `config` asks for, given `RUST_LOG`.
fn filter_for(config: &LogConfig, rust_log: Option<&str>) -> EnvFilter {
    match &config.filter {
        FilterDefaults::Node {
            floor,
            caps,
            follow_floor,
        } => node_log_filter(rust_log, *floor, caps, follow_floor),
        FilterDefaults::Level(level) => level_filter(*level, rust_log),
    }
}

/// Where console lines go.
///
/// Which events the console shows is the level filter's to choose (the
/// configuration's, or `RUST_LOG`), not `writer`'s. A pretty console writes
/// each day's date row through the writer made for the line that brings it,
/// so a writer that drops some events' lines
/// (`MakeWriterExt::with_max_level`, `with_filter`) drops the row with the
/// first of them, and the first line it keeps that day goes out without one.
/// A `BoxMakeWriter` says nothing of what its writers keep, so the console
/// cannot tell.
///
/// A writer may log from its own `write` or `flush` only while it holds no
/// lock that is not reentrant: the line it logs comes back through the
/// console, which first makes a writer for it. A `Mutex<W>` locks in
/// `make_writer_for`, before the line's write runs, and holds the guard
/// until that writer is dropped, so a `W` that logs waits for itself forever.
pub struct ConsoleSink {
    pub writer: BoxMakeWriter,
    pub is_terminal: bool,
}

impl ConsoleSink {
    pub fn stdout() -> Self {
        Self {
            writer: BoxMakeWriter::new(io::stdout),
            is_terminal: io::stdout().is_terminal(),
        }
    }

    pub fn stderr() -> Self {
        Self {
            writer: BoxMakeWriter::new(io::stderr),
            is_terminal: io::stderr().is_terminal(),
        }
    }

    fn for_stream(stream: ConsoleStream) -> Self {
        match stream {
            ConsoleStream::Stdout => Self::stdout(),
            ConsoleStream::Stderr => Self::stderr(),
        }
    }
}

fn is_summary(metadata: &Metadata<'_>) -> bool {
    metadata.target() == DEDUP_SUMMARY_TARGET
}

fn is_banner(metadata: &Metadata<'_>) -> bool {
    metadata.target() == BANNER_TARGET
}

/// A sink filter's interest in a callsite: `never` when it refuses the
/// callsite, else `sometimes`, never `always`. When every filter calls a
/// callsite `always`, `tracing` skips `enabled` before each of its events,
/// and `enabled` is what resets tracing-subscriber's per-thread record of
/// which filters took the event being dispatched. An event logged while
/// another is being written (by a layer, or by a value's `Display`) then
/// inherits the outer event's refusals. `sometimes` makes every event pass
/// `enabled` first; `never` callsites still cost nothing.
pub(crate) fn never_or_sometimes(interest: Interest) -> Interest {
    if interest.is_never() {
        interest
    } else {
        Interest::sometimes()
    }
}

/// How the console renders, as resolved from the configuration, the
/// environment and whether the console is a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleStyle {
    /// Never `Auto`.
    pub format: LogFormat,
    pub color: bool,
    pub ascii: bool,
}

impl Default for ConsoleStyle {
    fn default() -> Self {
        Self {
            format: LogFormat::Compact,
            color: false,
            ascii: false,
        }
    }
}

/// The console layer's filter: the level filter AND coalescing. Coalescing
/// summaries skip the level filter: they report warnings the console already
/// passed. A pretty console takes the banners whatever the level (they are
/// what a `println!` used to print) and drops the structured startup event,
/// whose fields the startup card shows; every other console does the reverse.
struct ConsoleSinkFilter {
    level: EnvFilter,
    dedup: DedupFilter,
    pretty: bool,
}

impl ConsoleSinkFilter {
    /// `Some(admitted)` for the targets decided by the layout alone.
    fn decided_by_layout(&self, metadata: &Metadata<'_>) -> Option<bool> {
        if is_banner(metadata) {
            Some(self.pretty)
        } else if metadata.target() == STARTUP_TARGET && self.pretty {
            Some(false)
        } else if is_summary(metadata) {
            Some(true)
        } else {
            None
        }
    }
}

impl Filter<Registry> for ConsoleSinkFilter {
    fn enabled(&self, metadata: &Metadata<'_>, cx: &Context<'_, Registry>) -> bool {
        self.decided_by_layout(metadata)
            .unwrap_or_else(|| Filter::enabled(&self.level, metadata, cx))
    }

    fn callsite_enabled(&self, metadata: &'static Metadata<'static>) -> Interest {
        match self.decided_by_layout(metadata) {
            Some(true) => Interest::sometimes(),
            Some(false) => Interest::never(),
            None => never_or_sometimes(Filter::<Registry>::callsite_enabled(&self.level, metadata)),
        }
    }

    fn event_enabled(&self, event: &Event<'_>, cx: &Context<'_, Registry>) -> bool {
        let writes = match self.decided_by_layout(event.metadata()) {
            Some(admitted) => admitted,
            None => {
                Filter::event_enabled(&self.level, event, cx)
                    && Filter::event_enabled(&self.dedup, event, cx)
            }
        };
        if writes {
            causal::sink_will_write(event, causal::SINK_CONSOLE);
        }
        writes
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        // Summaries (WARN) and, on a pretty console, banners (INFO) skip the
        // level filter, so the hint never drops below them: with `RUST_LOG=error`
        // the global max level would otherwise discard them before this filter
        // sees them. Other callsites at those levels still get `never` from the
        // level filter.
        let floor = if self.pretty {
            LevelFilter::INFO
        } else {
            LevelFilter::WARN
        };
        Filter::<Registry>::max_level_hint(&self.level).map(|level| level.max(floor))
    }

    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, Registry>) {
        Filter::on_new_span(&self.level, attrs, id, ctx)
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, Registry>) {
        Filter::on_record(&self.level, id, values, ctx)
    }

    fn on_enter(&self, id: &span::Id, ctx: Context<'_, Registry>) {
        Filter::on_enter(&self.level, id, ctx)
    }

    fn on_exit(&self, id: &span::Id, ctx: Context<'_, Registry>) {
        Filter::on_exit(&self.level, id, ctx)
    }

    fn on_close(&self, id: span::Id, ctx: Context<'_, Registry>) {
        Filter::on_close(&self.level, id, ctx)
    }
}

/// The file layer's filter: the level filter, minus coalescing summaries (the
/// file already holds every repeat they summarize) and banners (art is for a
/// terminal; the file gets the structured events).
struct FileSinkFilter {
    level: EnvFilter,
}

impl FileSinkFilter {
    fn refuses(metadata: &Metadata<'_>) -> bool {
        is_summary(metadata) || is_banner(metadata)
    }
}

impl Filter<Registry> for FileSinkFilter {
    fn enabled(&self, metadata: &Metadata<'_>, cx: &Context<'_, Registry>) -> bool {
        !Self::refuses(metadata) && Filter::enabled(&self.level, metadata, cx)
    }

    fn callsite_enabled(&self, metadata: &'static Metadata<'static>) -> Interest {
        if Self::refuses(metadata) {
            Interest::never()
        } else {
            never_or_sometimes(Filter::<Registry>::callsite_enabled(&self.level, metadata))
        }
    }

    fn event_enabled(&self, event: &Event<'_>, cx: &Context<'_, Registry>) -> bool {
        let writes =
            !Self::refuses(event.metadata()) && Filter::event_enabled(&self.level, event, cx);
        if writes {
            causal::sink_will_write(event, causal::SINK_FILE);
        }
        writes
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Filter::<Registry>::max_level_hint(&self.level)
    }

    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, Registry>) {
        Filter::on_new_span(&self.level, attrs, id, ctx)
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, Registry>) {
        Filter::on_record(&self.level, id, values, ctx)
    }

    fn on_enter(&self, id: &span::Id, ctx: Context<'_, Registry>) {
        Filter::on_enter(&self.level, id, ctx)
    }

    fn on_exit(&self, id: &span::Id, ctx: Context<'_, Registry>) {
        Filter::on_exit(&self.level, id, ctx)
    }

    fn on_close(&self, id: span::Id, ctx: Context<'_, Registry>) {
        Filter::on_close(&self.level, id, ctx)
    }
}

/// Keeps the background parts of logging alive. Dropping it writes the
/// flight recorder's queued dumps, emits pending coalescing summaries, turns
/// coalescing off, and drains the file writer (waiting at most two seconds
/// for each). The guards [`init_tracing`] returns also clear the terminal
/// title and progress bar the process set. Keep them alive until the process
/// is done logging: every line logged after the drop still reaches the
/// console, but no longer the file.
pub struct LoggingGuards {
    dedup: Option<DedupHandle>,
    dedup_threaded: bool,
    file: Option<FileSink>,
    file_error: Option<io::Error>,
    flight_recorder: Option<Arc<FlightRecorder>>,
    flight_recorder_error: Option<io::Error>,
    /// `--log.dir`, opened once and shared by the file sink, the flight
    /// recorder and, once [`install`] registers it, the node state.
    log_dir: Option<LogDir>,
    console_style: ConsoleStyle,
    osc: OscCapabilities,
    policy: RuntimePolicy,
    /// Set by [`init_tracing`]: these guards belong to the installed console.
    owns_terminal_chrome: bool,
}

impl LoggingGuards {
    /// Guards that hold nothing, for callers that set up logging elsewhere.
    pub fn none() -> Self {
        Self {
            dedup: None,
            dedup_threaded: false,
            file: None,
            file_error: None,
            flight_recorder: None,
            flight_recorder_error: None,
            log_dir: None,
            console_style: ConsoleStyle::default(),
            osc: OscCapabilities::default(),
            policy: RuntimePolicy::Standard,
            owns_terminal_chrome: false,
        }
    }

    /// `--log.dir` as logging opened it, when it could.
    pub fn log_dir(&self) -> Option<&LogDir> {
        self.log_dir.as_ref()
    }

    /// How the console renders; what the startup card must match.
    pub fn console_style(&self) -> ConsoleStyle {
        self.console_style
    }

    /// Which terminal sequences the console may carry.
    pub fn osc_capabilities(&self) -> OscCapabilities {
        self.osc
    }

    /// The runtime policy logging was built under.
    pub fn policy(&self) -> RuntimePolicy {
        self.policy
    }

    /// Threads logging started: the coalescing flusher, the file writer and
    /// the flight recorder's dump writer, when each runs. Always 0 under
    /// [`RuntimePolicy::Shadow`].
    pub fn background_threads(&self) -> usize {
        usize::from(self.dedup_threaded)
            + usize::from(self.file.as_ref().is_some_and(FileSink::is_threaded))
            + usize::from(self.flight_recorder.is_some())
    }

    /// Emits a summary for every warning with pending repeats.
    pub fn flush_now(&self) {
        if let Some(dedup) = &self.dedup {
            dedup.flush_now();
        }
    }

    /// Counters of the file sink, when there is one.
    pub fn file_stats(&self) -> Option<Arc<FileSinkStats>> {
        self.file.as_ref().map(|file| Arc::clone(file.stats()))
    }

    /// The first file of this run, when there is a file sink.
    pub fn file_path(&self) -> Option<&std::path::Path> {
        self.file.as_ref().map(FileSink::first_path)
    }

    /// Why the file sink could not be opened, if it was requested and failed.
    pub fn file_error(&self) -> Option<&io::Error> {
        self.file_error.as_ref()
    }

    /// The flight recorder, when it runs (`--log.dir` set,
    /// `--log.flight-recorder-mb` not 0, and not under
    /// [`RuntimePolicy::Shadow`]).
    pub fn flight_recorder(&self) -> Option<&Arc<FlightRecorder>> {
        self.flight_recorder.as_ref()
    }

    /// Why the flight recorder could not start, if it was requested and failed.
    pub fn flight_recorder_error(&self) -> Option<&io::Error> {
        self.flight_recorder_error.as_ref()
    }
}

impl Drop for LoggingGuards {
    fn drop(&mut self) {
        if self.owns_terminal_chrome && self.policy.allows_terminal_sequences() {
            osc::clear_terminal_chrome();
        }
        // First, while the file sink still takes the lines it logs.
        if let Some(recorder) = self.flight_recorder.take() {
            recorder.shutdown_default();
        }
        if let Some(mut dedup) = self.dedup.take() {
            dedup.shutdown(Duration::from_secs(1));
        }
        if let Some(mut file) = self.file.take() {
            file.shutdown(writer::DEFAULT_SHUTDOWN_TIMEOUT);
        }
    }
}

/// The sinks' layers: the console and, with `--log.dir`, the file.
///
/// A `Vec` rather than `Layer::and_then`: a layer pair built with `and_then` on
/// `Registry` reports only the outer layer's max level, so a missing file layer
/// (whose hint is OFF) would turn every event off globally. A `Vec` reports the
/// most verbose level of its layers.
pub type LoggingLayer = Vec<Box<dyn Layer<Registry> + Send + Sync + 'static>>;

/// The logging layer, before it is installed.
pub struct Logging {
    pub layer: LoggingLayer,
    pub guards: LoggingGuards,
}

impl Logging {
    /// Stacks the logging layer on a `Registry` and returns the resulting
    /// dispatcher, wired so coalescing summaries go through it.
    pub fn into_dispatch(self) -> (Dispatch, LoggingGuards) {
        let subscriber = Registry::default().with(self.layer);
        let dispatch = Dispatch::new(subscriber);
        if let Some(dedup) = &self.guards.dedup {
            dedup.attach(&dispatch);
        }
        (dispatch, self.guards)
    }
}

/// Reads an environment variable by name.
type EnvLookup<'a> = Box<dyn Fn(&str) -> Option<String> + 'a>;

/// Builds the logging layer from a [`LogConfig`]. Tests override the console
/// sink, environment, width and coalescing settings.
pub struct LoggingBuilder<'a> {
    config: &'a LogConfig,
    console: Option<ConsoleSink>,
    env_lookup: EnvLookup<'a>,
    width: Option<usize>,
    dedup: DedupConfig,
}

impl<'a> LoggingBuilder<'a> {
    pub fn new(config: &'a LogConfig) -> Self {
        Self {
            config,
            console: None,
            env_lookup: Box::new(palette::process_env),
            width: None,
            dedup: DedupConfig::default(),
        }
    }

    /// Replaces the console sink [`LogConfig::console_stream`] names.
    pub fn console(mut self, console: ConsoleSink) -> Self {
        self.console = Some(console);
        self
    }

    /// Replaces the process environment (`RUST_LOG`, `NO_COLOR`, `TERM`, ...).
    pub fn env_lookup(mut self, lookup: impl Fn(&str) -> Option<String> + 'a) -> Self {
        self.env_lookup = Box::new(lookup);
        self
    }

    /// Fixes the console width instead of reading the terminal size.
    pub fn width(mut self, width: usize) -> Self {
        self.width = Some(width);
        self
    }

    pub fn dedup(mut self, dedup: DedupConfig) -> Self {
        self.dedup = dedup;
        self
    }

    pub fn build(self) -> Logging {
        let config = self.config;
        let policy = config.policy;
        let env = &self.env_lookup;
        let console = self
            .console
            .unwrap_or_else(|| ConsoleSink::for_stream(config.console_stream));
        let rust_log = env("RUST_LOG").filter(|value| !value.trim().is_empty());
        let ascii = palette::resolve_ascii(config.ascii, env);

        let console_format = config.format.resolve(console.is_terminal);
        let color = console_format == LogFormat::Pretty
            && palette::resolve_color(config.color, console.is_terminal, env);
        let osc = if policy.allows_terminal_sequences() {
            OscCapabilities::detect(
                config.osc,
                config.hyperlinks,
                console_format,
                console.is_terminal,
                env,
            )
        } else {
            OscCapabilities::default()
        };
        let mut console_formatter = EventFormatter::new(console_format, color, ascii)
            .with_chain(config.chain)
            .with_sink(causal::SINK_CONSOLE);
        match self.width {
            Some(width) => console_formatter = console_formatter.with_width(width),
            None if console_format == LogFormat::Pretty
                && console.is_terminal
                && policy.allows_signal_handlers() =>
            {
                widgets::install_sigwinch_handler()
            }
            None => {}
        }

        // The two go together: the writer writes the table headers the
        // formatter leaves it.
        let console_writer = if console_format == LogFormat::Pretty {
            console_formatter = console_formatter.with_headers_from_the_writer();
            BoxMakeWriter::new(writer::DateDividers::new(console.writer, color, ascii))
        } else {
            console.writer
        };

        let dedup_config = DedupConfig {
            ascii,
            ..self.dedup
        };
        let (dedup_filter, dedup_handle) = if policy.allows_threads() {
            DedupFilter::new(dedup_config)
        } else {
            DedupFilter::passthrough(dedup_config)
        };
        let dedup_threaded = !dedup_filter.is_passthrough();
        let console_layer = fmt::layer()
            .fmt_fields(RedactingSpanFields::default())
            .event_format(console_formatter)
            .with_ansi(color)
            .with_writer(console_writer)
            .with_filter(ConsoleSinkFilter {
                level: filter_for(config, rust_log.as_deref()),
                dedup: dedup_filter,
                pretty: console_format == LogFormat::Pretty,
            });

        let mut file = None;
        let mut file_error = None;
        // `--log.dir` is opened here, once, and the handle is what the file
        // sink, the flight recorder and the node state write through.
        let log_dir = match &config.dir {
            None => None,
            Some(dir) => match LogDir::open(dir) {
                Ok(log_dir) => Some(log_dir),
                Err(error) => {
                    file_error = Some(io::Error::new(
                        error.kind(),
                        format!("cannot write log files to {}: {error}", dir.display()),
                    ));
                    None
                }
            },
        };
        let file_layer = match &log_dir {
            None => None,
            Some(log_dir) => match FileSink::open_in(
                log_dir.clone(),
                FileSinkConfig {
                    dir: log_dir.path().to_path_buf(),
                    label: config.file_label.clone(),
                    max_file_size_bytes: config.file_max_size_bytes(),
                    max_files: config.file_max_files(),
                    format: config.file_format.into(),
                    channel_capacity: writer::DEFAULT_CHANNEL_CAPACITY,
                    synchronous: !policy.allows_threads(),
                },
            ) {
                Ok((sink, sink_writer)) => {
                    file = Some(sink);
                    let formatter = EventFormatter::new(config.file_format.into(), false, ascii)
                        .with_chain(config.chain)
                        .with_sink(causal::SINK_FILE);
                    Some(
                        fmt::layer()
                            .fmt_fields(FileSpanFields::default())
                            .event_format(formatter)
                            .with_ansi(false)
                            .with_writer(sink_writer)
                            .with_filter(FileSinkFilter {
                                level: filter_for(config, rust_log.as_deref()),
                            }),
                    )
                }
                Err(error) => {
                    file_error = Some(io::Error::new(
                        error.kind(),
                        format!(
                            "cannot write log files to {}: {error}",
                            log_dir.path().display()
                        ),
                    ));
                    None
                }
            },
        };

        let mut layer: LoggingLayer = vec![Box::new(console_layer)];
        if let Some(file_layer) = file_layer {
            layer.push(Box::new(file_layer));
        }

        // Its dumps go to `<log.dir>/incidents/`: without a directory there is
        // nothing it could ever write, so it does not run at all. Nor under
        // Shadow, where logging starts no thread.
        let mut flight_recorder = None;
        let mut flight_recorder_error = None;
        if let Some(dir) = log_dir
            .as_ref()
            .filter(|_| config.flight_recorder_mb > 0 && policy.allows_threads())
        {
            match FlightRecorder::start_in(config.flight_recorder_mb, dir.clone()) {
                Ok(recorder) => {
                    layer.push(Box::new(
                        FlightRecorderLayer::new(Arc::clone(&recorder))
                            .with_chain(config.chain)
                            .with_filter(FlightRecorderFilter),
                    ));
                    flight_recorder = Some(recorder);
                }
                Err(error) => {
                    flight_recorder_error = Some(io::Error::new(
                        error.kind(),
                        format!("cannot start the flight recorder: {error}"),
                    ));
                }
            }
        }

        Logging {
            layer,
            guards: LoggingGuards {
                dedup: Some(dedup_handle),
                dedup_threaded,
                file,
                file_error,
                flight_recorder,
                flight_recorder_error,
                log_dir,
                console_style: ConsoleStyle {
                    format: console_format,
                    color,
                    ascii,
                },
                osc,
                policy,
                owns_terminal_chrome: false,
            },
        }
    }
}

/// How the console of the installed subscriber renders. Set once by
/// [`init_tracing`]; code far from the guards (a one-time banner) reads it.
static ACTIVE_CONSOLE_STYLE: OnceLock<ConsoleStyle> = OnceLock::new();

/// How the console renders, or `None` when [`init_tracing`] has not installed
/// the subscriber (tests, tools that set up their own logging).
pub fn active_console_style() -> Option<ConsoleStyle> {
    ACTIVE_CONSOLE_STYLE.get().copied()
}

/// Which terminal sequences the installed console may carry. Set once by
/// [`init_tracing`], next to [`ACTIVE_CONSOLE_STYLE`].
static ACTIVE_OSC_CAPABILITIES: OnceLock<OscCapabilities> = OnceLock::new();

/// Which terminal sequences the installed console may carry; none when
/// [`init_tracing`] has not installed the subscriber.
pub fn active_osc_capabilities() -> OscCapabilities {
    ACTIVE_OSC_CAPABILITIES.get().copied().unwrap_or_default()
}

/// `--log.dir` as the installed subscriber opened it. Set once by [`install`].
static ACTIVE_LOG_DIR: OnceLock<LogDir> = OnceLock::new();

/// The `--log.dir` handle the installed subscriber opened at startup, if it
/// opened one: what [`init_node_state`] is given, so the node state writes
/// through the same handle as the log files and the flight recorder. `None`
/// when there was no `--log.dir` or it could not be opened then; the path is
/// never tried again later.
pub fn active_log_dir() -> Option<LogDir> {
    ACTIVE_LOG_DIR.get().cloned()
}

/// Installs the process-wide subscriber built from `config` and returns the
/// guards to keep alive until the process is done logging.
///
/// If the file sink cannot be opened, logging continues on the console only and
/// the failure is logged as a warning: the node keeps running.
pub fn init_tracing(config: &LogConfig) -> Result<LoggingGuards, SetGlobalDefaultError> {
    install(LoggingBuilder::new(config).build())
}

/// [`init_tracing`] for a [`Logging`] built by hand (a test's console sink).
pub fn install(logging: Logging) -> Result<LoggingGuards, SetGlobalDefaultError> {
    let (dispatch, mut guards) = logging.into_dispatch();
    tracing::dispatcher::set_global_default(dispatch)?;
    let _ = ACTIVE_CONSOLE_STYLE.set(guards.console_style());
    let _ = ACTIVE_OSC_CAPABILITIES.set(guards.osc_capabilities());
    if let Some(log_dir) = guards.log_dir() {
        let _ = ACTIVE_LOG_DIR.set(log_dir.clone());
        if !log_dir.dir().is_replacement_controlled() {
            tracing::debug!(
                dir = %log_dir.path().display(),
                "Old log files and flight recorder dumps are never deleted in this directory: \
                 another user can replace entries in it, or it is not this user's"
            );
        }
    }
    guards.owns_terminal_chrome = true;
    if let Some(recorder) = guards.flight_recorder() {
        flight_recorder::activate(recorder);
    }
    if let Some(error) = guards.file_error() {
        tracing::warn!("{error}; file logging is disabled");
    }
    if let Some(error) = guards.flight_recorder_error() {
        tracing::warn!("{error}; the flight recorder is disabled");
    }
    Ok(guards)
}

/// A new temporary directory named by its real path. The offline tools
/// refuse a symbolic link at any component of a path they are given, and on
/// macOS the system's temporary directory sits under one (`/var` is a link to
/// `/private/var`), so tests create theirs under the resolved directory.
#[cfg(test)]
pub(crate) fn test_tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tracing::{
        callsite::{Callsite, Identifier},
        field::FieldSet,
        metadata::Kind,
    };

    use super::*;

    /// An event callsite at `target` and `level`, as a `tracing` macro
    /// declares one.
    fn event_callsite(target: &'static str, level: Level) -> &'static Metadata<'static> {
        struct NoCallsite;
        static NO_CALLSITE: NoCallsite = NoCallsite;
        impl Callsite for NoCallsite {
            fn set_interest(&self, _: Interest) {}
            fn metadata(&self) -> &Metadata<'_> {
                unimplemented!("not used by the filters")
            }
        }
        Box::leak(Box::new(Metadata::new(
            "test",
            target,
            level,
            None,
            None,
            None,
            FieldSet::new(&["message"], Identifier(&NO_CALLSITE)),
            Kind::EVENT,
        )))
    }

    /// `sometimes` when the sink takes the callsite, `never` when it does not:
    /// never `always`.
    fn assert_interest(interest: Interest, takes: bool, what: &str) {
        if takes {
            assert!(interest.is_sometimes(), "{what}: {interest:?}");
        } else {
            assert!(interest.is_never(), "{what}: {interest:?}");
        }
    }

    fn node_caps() -> Vec<String> {
        vec![GOSSIPSUB_LOG_CAP.to_string()]
    }

    /// The stack hands a pretty console's table headers to its writer, and
    /// only to it: a run of imports gets one header, right after the date
    /// row, other events' lines in between do not bring it back, and rows
    /// logged from many threads at once follow the header rules in the
    /// order the console got them, which only the writer can see.
    #[test]
    fn a_pretty_console_writes_its_table_headers_through_its_writer() {
        #[derive(Clone, Default)]
        struct Console(Arc<Mutex<Vec<u8>>>);

        impl io::Write for Console {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        const THREADS: usize = 8;
        const IMPORTS: usize = 200;

        let console = Console::default();
        let writer = console.clone();
        let config = LogConfig {
            format: LogFormat::Pretty,
            chain: Subsystem::Beacon,
            ..LogConfig::default()
        };
        let (dispatch, _guards) = LoggingBuilder::new(&config)
            .console(ConsoleSink {
                writer: BoxMakeWriter::new(move || writer.clone()),
                is_terminal: false,
            })
            .env_lookup(|_| None)
            .width(120)
            .build()
            .into_dispatch();
        let import = |slot: u64, component: &str| {
            tracing::info!(
                target: "ethlambda_blockchain",
                component,
                slot,
                block_root = "0xb64e..6e35",
                "Imported block"
            );
        };
        tracing::dispatcher::with_default(&dispatch, || {
            for slot in 0..3u64 {
                import(slot, "beacon");
                tracing::info!(target: "ethlambda_blockchain", peers = 42u64, "Sync status");
            }
        });
        let text = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 8, "{text}");
        assert!(
            lines[0].starts_with("── ") && lines[0].ends_with(" UTC ──"),
            "{text}"
        );
        assert!(lines[1].trim_start().starts_with("LVL SYS"), "{text}");
        for (index, line) in lines[2..].iter().enumerate() {
            let expected = if index % 2 == 0 {
                "│ Block "
            } else {
                "│ Sync status "
            };
            assert!(line.contains(expected), "{index}: {text}");
        }

        let start = std::sync::Barrier::new(THREADS);
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let (dispatch, start) = (&dispatch, &start);
                scope.spawn(move || {
                    tracing::dispatcher::with_default(dispatch, || {
                        start.wait();
                        for slot in 0..IMPORTS as u64 {
                            match (thread as u64 + slot) % 5 {
                                0 => tracing::warn!(target: "ethlambda_p2p", "Peer slow"),
                                1 => import(slot, "lean"),
                                _ => import(slot, "beacon"),
                            }
                        }
                    })
                });
            }
        });
        let text = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
        let rows = formatters::tests_support::assert_table_headers_follow_their_rules(&text);
        assert_eq!(rows, 3 + THREADS * IMPORTS * 4 / 5);
    }

    #[test]
    fn sink_filters_call_a_callsite_never_or_sometimes_but_never_always() {
        let node_filter = || node_log_filter(None, Level::INFO, &node_caps(), &[]);
        for pretty in [true, false] {
            let (dedup, _dedup_handle) = DedupFilter::passthrough(DedupConfig::default());
            let console = ConsoleSinkFilter {
                level: node_filter(),
                dedup,
                pretty,
            };
            let file = FileSinkFilter {
                level: node_filter(),
            };
            let check =
                |target: &'static str, level: Level, console_takes: bool, file_takes: bool| {
                    let metadata = event_callsite(target, level);
                    assert_interest(
                        Filter::callsite_enabled(&console, metadata),
                        console_takes,
                        &format!("console (pretty {pretty}), {target} at {level}"),
                    );
                    assert_interest(
                        Filter::callsite_enabled(&file, metadata),
                        file_takes,
                        &format!("file, {target} at {level}"),
                    );
                };
            check("ethlambda_blockchain", Level::ERROR, true, true);
            check("ethlambda_p2p::gossipsub", Level::WARN, true, true);
            check("ethlambda_validator", Level::INFO, true, true);
            check("ethlambda_p2p", Level::DEBUG, false, false);
            check("libp2p_gossipsub::behaviour", Level::WARN, false, false);
            check("libp2p_gossipsub::behaviour", Level::ERROR, true, true);
            check(DEDUP_SUMMARY_TARGET, Level::WARN, true, false);
            // Art only on a pretty console; the structured startup event
            // everywhere else.
            check(BANNER_TARGET, Level::INFO, pretty, false);
            check(STARTUP_TARGET, Level::INFO, !pretty, true);
        }
    }

    #[test]
    fn a_pretty_console_keeps_banners_reachable_under_a_strict_level() {
        let (dedup, _dedup_handle) = DedupFilter::passthrough(DedupConfig::default());
        let console = ConsoleSinkFilter {
            level: node_log_filter(Some("error"), Level::INFO, &node_caps(), &[]),
            dedup,
            pretty: true,
        };
        assert_eq!(
            Filter::<Registry>::max_level_hint(&console),
            Some(LevelFilter::INFO)
        );
        assert_interest(
            Filter::callsite_enabled(&console, event_callsite(BANNER_TARGET, Level::INFO)),
            true,
            "banner under RUST_LOG=error",
        );
        assert_interest(
            Filter::callsite_enabled(&console, event_callsite("ethlambda", Level::INFO)),
            false,
            "plain INFO under RUST_LOG=error",
        );
    }

    /// Emits one event per (target, level) of interest under a subscriber
    /// built from the node filter and returns what got written.
    fn logged_with(rust_log: Option<&str>, caps: &[String], follow_floor: &[String]) -> String {
        use std::io::Write;

        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);

        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("sink lock").extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = Registry::default().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .with_filter(node_log_filter(rust_log, Level::INFO, caps, follow_floor)),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "libp2p_gossipsub::behaviour", "gossipsub-warn");
            tracing::error!(target: "libp2p_gossipsub::behaviour", "gossipsub-error");
            tracing::info!(target: "ethlambda_p2p", "p2p-info");
            tracing::debug!(target: "ethlambda_p2p", "p2p-debug");
            tracing::info!(target: "ethrex_blockchain::payload", "ethrex-info");
            tracing::warn!(target: "ethrex_blockchain::payload", "ethrex-warn");
            tracing::info!(target: "ethrex_p2p::discovery::server", "discovery-info");
            tracing::debug!(target: "ethrex_p2p::discovery::server", "discovery-debug");
        });
        let bytes = sink.0.lock().expect("sink lock").clone();
        String::from_utf8(bytes).expect("log output is UTF-8")
    }

    /// With no `RUST_LOG`, the node logs at INFO except for gossipsub's
    /// warnings, which are the send-queue-full flood; its errors still show.
    #[test]
    fn node_logging_drops_gossipsub_warnings_by_default() {
        let out = logged_with(None, &node_caps(), &[]);
        assert!(out.contains("p2p-info"), "INFO floor missing: {out}");
        assert!(
            out.contains("gossipsub-error"),
            "gossipsub errors must survive: {out}"
        );
        assert!(
            !out.contains("gossipsub-warn"),
            "gossipsub warnings leaked: {out}"
        );
        assert!(
            !out.contains("p2p-debug"),
            "DEBUG leaked at the INFO floor: {out}"
        );
    }

    /// A `RUST_LOG` directive on the capped target replaces the cap, while
    /// its other directives are honored as before.
    #[test]
    fn rust_log_lifts_the_gossipsub_cap_and_keeps_its_other_directives() {
        let out = logged_with(
            Some("info,libp2p_gossipsub=warn,ethlambda_p2p=debug"),
            &node_caps(),
            &[],
        );
        assert!(out.contains("gossipsub-warn"), "cap not lifted: {out}");
        assert!(out.contains("p2p-debug"), "other directive dropped: {out}");
    }

    /// `RUST_LOG` without an `info` of its own replaces the floor, as
    /// `from_env_lossy` always did, and the cap stays in place.
    #[test]
    fn rust_log_without_a_floor_still_replaces_it() {
        let out = logged_with(Some("ethlambda_p2p=debug"), &node_caps(), &[]);
        assert!(out.contains("p2p-debug"), "{out}");
        assert!(!out.contains("gossipsub-warn"), "cap lost: {out}");
    }

    fn embedded_ethrex_caps() -> (Vec<String>, Vec<String>) {
        (
            vec![
                GOSSIPSUB_LOG_CAP.to_string(),
                EMBEDDED_ETHREX_LOG_CAP.to_string(),
            ],
            vec![CL_DISCOVERY_TARGET.to_string()],
        )
    }

    /// The embedded execution client logs at WARN by default, and the CL's
    /// own discovery, which lives in an `ethrex_p2p` module, stays at the
    /// node's floor.
    #[test]
    fn embedded_ethrex_is_capped_at_warn_but_cl_discovery_is_not() {
        let (caps, follow) = embedded_ethrex_caps();
        let out = logged_with(None, &caps, &follow);
        assert!(!out.contains("ethrex-info"), "{out}");
        assert!(out.contains("ethrex-warn"), "{out}");
        assert!(out.contains("discovery-info"), "{out}");
        assert!(!out.contains("discovery-debug"), "{out}");
        assert!(out.contains("p2p-info"), "{out}");
    }

    /// Discovery follows the floor `RUST_LOG` sets, and naming a target lifts
    /// its cap.
    #[test]
    fn rust_log_moves_the_discovery_floor_and_lifts_the_ethrex_cap() {
        let (caps, follow) = embedded_ethrex_caps();
        let out = logged_with(Some("warn"), &caps, &follow);
        assert!(!out.contains("discovery-info"), "{out}");
        assert!(!out.contains("p2p-info"), "{out}");
        let out = logged_with(Some("debug"), &caps, &follow);
        assert!(out.contains("discovery-debug"), "{out}");
        assert!(
            !out.contains("ethrex-info"),
            "the cap is more specific: {out}"
        );
        let out = logged_with(Some("info,ethrex_blockchain=info"), &caps, &follow);
        assert!(out.contains("ethrex-info"), "{out}");
        let out = logged_with(
            Some("ethlambda_p2p=debug,ethrex_p2p::discovery=debug"),
            &caps,
            &follow,
        );
        assert!(out.contains("discovery-debug"), "{out}");
        assert!(!out.contains("ethrex-info"), "{out}");
    }

    #[test]
    fn bare_levels_are_found_in_rust_log() {
        assert_eq!(bare_level("info"), Some(LevelFilter::INFO));
        assert_eq!(
            bare_level("warn, ethlambda_p2p=debug ,error"),
            Some(LevelFilter::ERROR)
        );
        assert_eq!(bare_level("ethlambda_p2p=debug"), None);
        assert_eq!(bare_level(""), None);
        assert_eq!(bare_level("ethlambda_p2p=debug,"), None);
    }

    #[test]
    fn the_level_filter_falls_back_to_its_default_only_without_directives() {
        let filter = level_filter(Level::WARN, None);
        assert_eq!(
            Filter::<Registry>::max_level_hint(&filter),
            Some(LevelFilter::WARN)
        );
        let filter = level_filter(Level::WARN, Some("debug"));
        assert_eq!(
            Filter::<Registry>::max_level_hint(&filter),
            Some(LevelFilter::DEBUG)
        );
    }
}
