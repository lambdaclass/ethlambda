//! Logging configuration shared by the CLI and the subscriber builder.

use std::{fmt, path::PathBuf, str::FromStr};

use tracing::Level;

use crate::subsystem::Subsystem;

/// Whether the console output carries ANSI colors (`--log.color`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogColor {
    #[default]
    Auto,
    Always,
    Never,
}

impl fmt::Display for LogColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogColor::Auto => write!(f, "auto"),
            LogColor::Always => write!(f, "always"),
            LogColor::Never => write!(f, "never"),
        }
    }
}

impl FromStr for LogColor {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "auto" => Ok(LogColor::Auto),
            "always" => Ok(LogColor::Always),
            "never" => Ok(LogColor::Never),
            _ => Err(format!(
                "Invalid log color '{}'. Expected: auto, always, or never",
                s
            )),
        }
    }
}

/// Console log layout (`--log.format`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogFormat {
    /// `pretty` on a terminal, `compact` otherwise.
    #[default]
    Auto,
    /// Aligned, colored, human-oriented layout with shortened hashes and units.
    Pretty,
    /// Single-line, uncolored, grep-friendly layout.
    Compact,
    /// `key=value` pairs, one event per line.
    Logfmt,
    /// One JSON object per line (NDJSON).
    Json,
}

impl LogFormat {
    /// Resolves `auto` against whether the destination is a terminal.
    pub fn resolve(self, is_terminal: bool) -> LogFormat {
        match self {
            LogFormat::Auto if is_terminal => LogFormat::Pretty,
            LogFormat::Auto => LogFormat::Compact,
            other => other,
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogFormat::Auto => write!(f, "auto"),
            LogFormat::Pretty => write!(f, "pretty"),
            LogFormat::Compact => write!(f, "compact"),
            LogFormat::Logfmt => write!(f, "logfmt"),
            LogFormat::Json => write!(f, "json"),
        }
    }
}

impl FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "auto" => Ok(LogFormat::Auto),
            "pretty" => Ok(LogFormat::Pretty),
            "compact" => Ok(LogFormat::Compact),
            "logfmt" => Ok(LogFormat::Logfmt),
            "json" => Ok(LogFormat::Json),
            _ => Err(format!(
                "Invalid log format '{}'. Expected: auto, pretty, compact, logfmt, or json",
                s
            )),
        }
    }
}

/// Log file layout (`--log.file-format`). Files never carry colors, so the
/// pretty layout is not offered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FileLogFormat {
    #[default]
    Compact,
    Logfmt,
    Json,
}

impl From<FileLogFormat> for LogFormat {
    fn from(format: FileLogFormat) -> Self {
        match format {
            FileLogFormat::Compact => LogFormat::Compact,
            FileLogFormat::Logfmt => LogFormat::Logfmt,
            FileLogFormat::Json => LogFormat::Json,
        }
    }
}

impl fmt::Display for FileLogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        LogFormat::from(*self).fmt(f)
    }
}

impl FromStr for FileLogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "compact" => Ok(FileLogFormat::Compact),
            "logfmt" => Ok(FileLogFormat::Logfmt),
            "json" => Ok(FileLogFormat::Json),
            _ => Err(format!(
                "Invalid log file format '{}'. Expected: compact, logfmt, or json",
                s
            )),
        }
    }
}

/// Whether terminal OSC sequences may be written (`--log.osc`,
/// `--log.hyperlinks`). Machine formats and files never carry them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OscMode {
    #[default]
    Auto,
    Always,
    Never,
}

impl fmt::Display for OscMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OscMode::Auto => write!(f, "auto"),
            OscMode::Always => write!(f, "always"),
            OscMode::Never => write!(f, "never"),
        }
    }
}

impl FromStr for OscMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "auto" => Ok(OscMode::Auto),
            "always" => Ok(OscMode::Always),
            "never" => Ok(OscMode::Never),
            _ => Err(format!(
                "Invalid mode '{}'. Expected: auto, always, or never",
                s
            )),
        }
    }
}

/// Default size, in MiB, at which the active log file is closed and a new one opened.
pub const DEFAULT_FILE_MAX_SIZE_MB: u64 = 100;
/// Default number of `ethlambda_*.log` files kept in the log directory.
pub const DEFAULT_FILE_MAX_FILES: usize = 7;
/// Default memory, in MiB, the flight recorder keeps recent events in.
pub const DEFAULT_FLIGHT_RECORDER_MB: u64 = 4;

/// How the process runs, as far as logging is concerned.
///
/// A runtime choice rather than a cargo feature: Cargo unifies features across
/// the workspace, so a logging feature that turned threads off could end up in
/// a production build, or out of a Shadow one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RuntimePolicy {
    /// A normal process: background writer and coalescing threads, terminal
    /// sequences and signal handlers as configured.
    #[default]
    Standard,
    /// Under the Shadow simulator, which runs every thread of the process on
    /// one simulated core and intercepts signals and syscalls. Logging starts
    /// no thread of its own (files are written on the logging thread, nothing
    /// is coalesced), writes no terminal sequence and installs no signal
    /// handler; the structured layouts are unchanged.
    Shadow,
}

impl RuntimePolicy {
    /// Whether logging may start background threads.
    pub fn allows_threads(self) -> bool {
        self == RuntimePolicy::Standard
    }

    /// Whether logging may install signal handlers (`SIGWINCH`).
    pub fn allows_signal_handlers(self) -> bool {
        self == RuntimePolicy::Standard
    }

    /// Whether logging may write terminal control sequences (OSC).
    pub fn allows_terminal_sequences(self) -> bool {
        self == RuntimePolicy::Standard
    }
}

/// Which stream the console sink writes to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConsoleStream {
    /// The node, beacon and validator commands: logs are their output.
    #[default]
    Stdout,
    /// Offline commands whose stdout carries a product (a JSON report, a
    /// pre-signed exit, an interchange file), so logs must never reach it.
    Stderr,
}

/// What the level filter starts from before `RUST_LOG` is applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterDefaults {
    /// The node's filter ([`crate::node_log_filter`]): `floor` and `caps` when
    /// `RUST_LOG` is unset or empty. A set `RUST_LOG` replaces the floor and
    /// keeps the caps, and a `RUST_LOG` directive on a capped target replaces
    /// that cap.
    Node {
        floor: Level,
        /// Directives that always apply (`libp2p_gossipsub=error`, ...).
        caps: Vec<String>,
        /// Targets that take the floor in force whatever a cap says about
        /// their crate: the floor itself without `RUST_LOG`, its last bare
        /// level under it.
        follow_floor: Vec<String>,
    },
    /// `level` unless `RUST_LOG` names anything, as `EnvFilter`'s
    /// `with_default_directive(level).from_env_lossy()` does.
    Level(Level),
}

impl Default for FilterDefaults {
    fn default() -> Self {
        FilterDefaults::Level(Level::INFO)
    }
}

/// Everything the subscriber builder needs to know.
#[derive(Clone, Debug)]
pub struct LogConfig {
    /// The level filter's defaults; `RUST_LOG` is applied on top.
    pub filter: FilterDefaults,
    pub color: LogColor,
    pub format: LogFormat,
    /// Where console lines go.
    pub console_stream: ConsoleStream,
    /// Directory for log files; `None` disables the file sink.
    pub dir: Option<PathBuf>,
    pub file_format: FileLogFormat,
    /// Size in MiB at which a new file is started; `0` means the default.
    pub file_max_size_mb: u64,
    /// Number of `ethlambda_*.log` files kept; `0` means the default.
    pub file_max_files: usize,
    /// Label placed in file names, `ethlambda_<label>_<start>.log` (the
    /// sub-command, plus the node id on a lean devnet), with `/` replaced so it
    /// stays a single path component.
    pub file_label: String,
    pub osc: OscMode,
    pub hyperlinks: OscMode,
    /// Forces ASCII glyphs (`--log.ascii`).
    pub ascii: bool,
    /// Memory in MiB for the flight recorder's recent events
    /// (`--log.flight-recorder-mb`); `0` disables it. Accepted and validated
    /// now; the recorder itself is not wired yet, so nothing is kept.
    pub flight_recorder_mb: u64,
    /// The badge of the chain-generic modules: `Beacon` on `ethlambda beacon`,
    /// `Lean` on `ethlambda node`, `Node` elsewhere.
    pub chain: Subsystem,
    pub policy: RuntimePolicy,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            filter: FilterDefaults::default(),
            color: LogColor::Auto,
            format: LogFormat::Auto,
            console_stream: ConsoleStream::Stdout,
            dir: None,
            file_format: FileLogFormat::Compact,
            file_max_size_mb: DEFAULT_FILE_MAX_SIZE_MB,
            file_max_files: DEFAULT_FILE_MAX_FILES,
            file_label: "ethlambda".to_string(),
            osc: OscMode::Auto,
            hyperlinks: OscMode::Auto,
            ascii: false,
            flight_recorder_mb: DEFAULT_FLIGHT_RECORDER_MB,
            chain: Subsystem::Node,
            policy: RuntimePolicy::Standard,
        }
    }
}

impl LogConfig {
    /// File size limit in bytes, with `0` mapped to the default.
    pub fn file_max_size_bytes(&self) -> u64 {
        let megabytes = if self.file_max_size_mb == 0 {
            DEFAULT_FILE_MAX_SIZE_MB
        } else {
            self.file_max_size_mb
        };
        megabytes.saturating_mul(1024 * 1024)
    }

    /// File count limit, with `0` mapped to the default so the directory is never
    /// left unbounded by accident.
    pub fn file_max_files(&self) -> usize {
        if self.file_max_files == 0 {
            DEFAULT_FILE_MAX_FILES
        } else {
            self.file_max_files
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_parse_case_insensitively_and_round_trip() {
        for format in [
            LogFormat::Auto,
            LogFormat::Pretty,
            LogFormat::Compact,
            LogFormat::Logfmt,
            LogFormat::Json,
        ] {
            assert_eq!(format.to_string().parse::<LogFormat>(), Ok(format));
        }
        assert_eq!("JSON".parse::<LogFormat>(), Ok(LogFormat::Json));
        assert!("yaml".parse::<LogFormat>().is_err());
        // Files never carry the pretty layout.
        assert!("pretty".parse::<FileLogFormat>().is_err());
        assert_eq!("logfmt".parse::<FileLogFormat>(), Ok(FileLogFormat::Logfmt));
        assert_eq!("never".parse::<LogColor>(), Ok(LogColor::Never));
        assert_eq!("Always".parse::<OscMode>(), Ok(OscMode::Always));
    }

    #[test]
    fn auto_resolves_against_the_terminal() {
        assert_eq!(LogFormat::Auto.resolve(true), LogFormat::Pretty);
        assert_eq!(LogFormat::Auto.resolve(false), LogFormat::Compact);
        assert_eq!(LogFormat::Json.resolve(true), LogFormat::Json);
    }

    #[test]
    fn zero_limits_mean_the_defaults() {
        let config = LogConfig {
            file_max_size_mb: 0,
            file_max_files: 0,
            ..LogConfig::default()
        };
        assert_eq!(
            config.file_max_size_bytes(),
            DEFAULT_FILE_MAX_SIZE_MB * 1024 * 1024
        );
        assert_eq!(config.file_max_files(), DEFAULT_FILE_MAX_FILES);
    }

    #[test]
    fn shadow_turns_off_threads_signals_and_terminal_sequences() {
        let shadow = RuntimePolicy::Shadow;
        assert!(!shadow.allows_threads());
        assert!(!shadow.allows_signal_handlers());
        assert!(!shadow.allows_terminal_sequences());
        let standard = RuntimePolicy::Standard;
        assert!(standard.allows_threads());
        assert!(standard.allows_signal_handlers());
        assert!(standard.allows_terminal_sequences());
    }
}
