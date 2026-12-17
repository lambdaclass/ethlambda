//! The `--log.*` flags and the logging each sub-command installs.
//!
//! `node`, `beacon` and `validator` log to stdout through [`init_node`], with
//! these flags. The offline commands (`benchmark`, `keygen`, `voluntary-exit`,
//! `slashing-protection`, `replay-era`) log to stderr through [`init_offline`],
//! so their stdout carries only what they produce. `explain` and `logs` install
//! no logging at all: they open no log file and their stdout is their product
//! alone ([`explain`], [`logs`]).

use std::{
    io::{IsTerminal as _, Write as _},
    path::PathBuf,
    time::SystemTime,
};

use clap::builder::{PossibleValuesParser, TypedValueParser as _};
use ethlambda_logging::{
    CL_DISCOVERY_TARGET, ConsoleStream, DEFAULT_FILE_MAX_FILES, DEFAULT_FILE_MAX_SIZE_MB,
    DEFAULT_FLIGHT_RECORDER_MB, EMBEDDED_ETHREX_LOG_CAP, FileLogFormat, FilterDefaults,
    GOSSIPSUB_LOG_CAP, LogColor, LogConfig, LogFormat, LoggingGuards, OscMode, RuntimePolicy,
    Subsystem,
};
use eyre::WrapErr;
use tracing::Level;

/// The level the node logs at when `RUST_LOG` says nothing.
const NODE_LOG_LEVEL: Level = Level::INFO;

/// The console and file logging flags of the long-running commands.
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct LogOptions {
    /// Console layout: `pretty` (aligned, colored, for people), `compact` (one
    /// greppable line), `logfmt` or `json` (one object per line, NDJSON).
    /// `auto` is `pretty` on a terminal and `compact` otherwise.
    #[arg(
        long = "log.format",
        env = "ETHLAMBDA_LOG_FORMAT",
        default_value = "auto",
        value_parser = PossibleValuesParser::new(["auto", "pretty", "compact", "logfmt", "json"])
            .map(|value| value.parse::<LogFormat>().expect("a listed value parses"))
    )]
    pub(crate) format: LogFormat,

    /// Colors on a pretty console. `auto` follows the terminal, `NO_COLOR` and
    /// `FORCE_COLOR`/`CLICOLOR_FORCE`.
    #[arg(
        long = "log.color",
        env = "ETHLAMBDA_LOG_COLOR",
        default_value = "auto",
        value_parser = PossibleValuesParser::new(["auto", "always", "never"])
            .map(|value| value.parse::<LogColor>().expect("a listed value parses"))
    )]
    pub(crate) color: LogColor,

    /// Directory to also write rotating log files to (`ethlambda_<command>_<start>.log`).
    /// Off unless given.
    #[arg(long = "log.dir", env = "ETHLAMBDA_LOG_DIR")]
    pub(crate) dir: Option<PathBuf>,

    /// Layout of the log files: `compact`, `logfmt` or `json`.
    #[arg(
        long = "log.file-format",
        env = "ETHLAMBDA_LOG_FILE_FORMAT",
        default_value = "compact",
        value_parser = PossibleValuesParser::new(["compact", "logfmt", "json"])
            .map(|value| value.parse::<FileLogFormat>().expect("a listed value parses"))
    )]
    pub(crate) file_format: FileLogFormat,

    /// Size, in MiB, at which a log file is closed and the next one opened.
    #[arg(long = "log.file-max-size", env = "ETHLAMBDA_LOG_FILE_MAX_SIZE", default_value_t = DEFAULT_FILE_MAX_SIZE_MB)]
    pub(crate) file_max_size: u64,

    /// Log files kept in `--log.dir`; the oldest are deleted beyond it.
    #[arg(long = "log.file-max-files", env = "ETHLAMBDA_LOG_FILE_MAX_FILES", default_value_t = DEFAULT_FILE_MAX_FILES)]
    pub(crate) file_max_files: usize,

    /// The terminal's window title and progress bar (OSC 2, OSC 9;4), on a
    /// pretty console only.
    #[arg(
        long = "log.osc",
        env = "ETHLAMBDA_LOG_OSC",
        default_value = "auto",
        value_parser = PossibleValuesParser::new(["auto", "always", "never"])
            .map(|value| value.parse::<OscMode>().expect("a listed value parses"))
    )]
    pub(crate) osc: OscMode,

    /// Clickable links (OSC 8) on a pretty console.
    #[arg(
        long = "log.hyperlinks",
        env = "ETHLAMBDA_LOG_HYPERLINKS",
        default_value = "auto",
        value_parser = PossibleValuesParser::new(["auto", "always", "never"])
            .map(|value| value.parse::<OscMode>().expect("a listed value parses"))
    )]
    pub(crate) hyperlinks: OscMode,

    /// ASCII glyphs and the ASCII banner, for terminals that cannot show
    /// Unicode.
    #[arg(long = "log.ascii", env = "ETHLAMBDA_LOG_ASCII")]
    pub(crate) ascii: bool,

    /// Memory, in MiB, for the flight recorder: the recent events kept in
    /// memory and dumped to `<log.dir>/incidents/` on an error, a deep reorg,
    /// a missed proposal, a refused or doppelganger signature, a new incident,
    /// a panic or `SIGUSR2`. Needs --log.dir; 0 turns it off.
    #[arg(long = "log.flight-recorder-mb", env = "ETHLAMBDA_LOG_FLIGHT_RECORDER_MB", default_value_t = DEFAULT_FLIGHT_RECORDER_MB)]
    pub(crate) flight_recorder_mb: u64,
}

impl Default for LogOptions {
    fn default() -> Self {
        Self {
            format: LogFormat::Auto,
            color: LogColor::Auto,
            dir: None,
            file_format: FileLogFormat::Compact,
            file_max_size: DEFAULT_FILE_MAX_SIZE_MB,
            file_max_files: DEFAULT_FILE_MAX_FILES,
            osc: OscMode::Auto,
            hyperlinks: OscMode::Auto,
            ascii: false,
            flight_recorder_mb: DEFAULT_FLIGHT_RECORDER_MB,
        }
    }
}

impl LogOptions {
    /// The configuration of a long-running command's logging: the node's
    /// filter on stdout, files labelled `command`, chain-generic modules badged
    /// `chain`.
    pub(crate) fn config(&self, command: &str, chain: Subsystem) -> LogConfig {
        LogConfig {
            filter: node_filter(),
            color: self.color,
            format: self.format,
            console_stream: ConsoleStream::Stdout,
            dir: self.dir.clone(),
            file_format: self.file_format,
            file_max_size_mb: self.file_max_size,
            file_max_files: self.file_max_files,
            file_label: command.to_string(),
            osc: self.osc,
            hyperlinks: self.hyperlinks,
            ascii: self.ascii,
            flight_recorder_mb: self.flight_recorder_mb,
            chain,
            policy: runtime_policy(),
        }
    }

    /// What the startup card says about logging: `pretty`, then the file
    /// sink. ASCII-only, as the card's own separator is chosen by the console.
    pub(crate) fn summary(&self, console: LogFormat) -> Vec<String> {
        let file = match &self.dir {
            Some(dir) => format!("file {} ({})", dir.display(), self.file_format),
            None => "file off".to_string(),
        };
        vec![console.to_string(), file]
    }
}

/// [`NODE_LOG_LEVEL`] and [`GOSSIPSUB_LOG_CAP`], amended by `RUST_LOG`; with
/// `include-ethrex`, the embedded execution client capped at WARN too, except
/// the CL's own discovery, which lives in an `ethrex_p2p` module and follows
/// the floor. See [`ethlambda_logging::node_log_filter`].
fn node_filter() -> FilterDefaults {
    let mut caps = vec![GOSSIPSUB_LOG_CAP.to_string()];
    let mut follow_floor = Vec::new();
    if cfg!(feature = "include-ethrex") {
        caps.push(EMBEDDED_ETHREX_LOG_CAP.to_string());
        follow_floor.push(CL_DISCOVERY_TARGET.to_string());
    }
    FilterDefaults::Node {
        floor: NODE_LOG_LEVEL,
        caps,
        follow_floor,
    }
}

/// Shadow's runtime policy in the Shadow build: no logging threads, signal
/// handlers or terminal sequences. A runtime value, so feature unification can
/// never carry it into another build.
pub(crate) fn runtime_policy() -> RuntimePolicy {
    if cfg!(feature = "shadow-integration") {
        RuntimePolicy::Shadow
    } else {
        RuntimePolicy::Standard
    }
}

/// Installs a long-running command's logging. Keep the guards until the
/// command returns: dropping them drains the log file.
///
/// Right after the subscriber, and before anything slow (opening the store,
/// checkpoint sync), it installs the panic hook that writes a flight recorder
/// dump and the signal handlers: `SIGUSR1` (and `SIGINFO`) ask the vitals for
/// a status snapshot, `SIGUSR2` for a flight recorder dump, which the
/// recorder's own writer thread answers until the vitals run. Without them
/// either signal would kill the process. Not under Shadow, where logging
/// installs no handler.
pub(crate) fn init_node(
    options: &LogOptions,
    command: &str,
    chain: Subsystem,
) -> eyre::Result<LoggingGuards> {
    let guards = ethlambda_logging::init_tracing(&options.config(command, chain))
        .wrap_err("failed to set global tracing subscriber")?;
    if guards.policy().allows_signal_handlers() {
        ethlambda_logging::install_panic_flight_recorder_hook();
        let _ = ethlambda_logging::install_status_signal_handler().inspect_err(
            |error| tracing::warn!(%error, "Status snapshots on SIGUSR1 are unavailable"),
        );
        let _ = ethlambda_logging::install_flight_recorder_signal_handler().inspect_err(
            |error| tracing::warn!(%error, "Flight recorder dumps on SIGUSR2 are unavailable"),
        );
    }
    Ok(guards)
}

/// Starts `node_state.json` in `--log.dir` for a long-running command:
/// `mode`, this build, and what the options say about the node. The file goes
/// in the directory logging opened at startup
/// ([`ethlambda_logging::active_log_dir`]), and nowhere when it opened none.
pub(crate) fn init_node_state(
    mode: ethlambda_logging::NodeMode,
    network: Option<String>,
    fork: Option<String>,
    data_dir: Option<String>,
) {
    let identity = ethlambda_logging::NodeIdentityState {
        version: crate::version::client_version().to_string(),
        commit: Some(crate::version::git_commit().to_string()),
        network,
        fork,
        uptime_secs: 0,
        datadir: data_dir,
    };
    ethlambda_logging::init_node_state(mode, identity, ethlambda_logging::active_log_dir());
}

/// Whether the vitals task may run: not under Shadow, where nothing may poll
/// on its own.
pub(crate) fn vitals_allowed() -> bool {
    runtime_policy().allows_threads()
}

/// `ethlambda explain`: one code's explanation, or the list, on stdout.
/// Colored like a pretty console on a terminal that accepts color; JSON on
/// request. Logs nothing and opens no file.
pub(crate) fn explain(options: &crate::command::ExplainOptions) -> eyre::Result<()> {
    use ethlambda_logging::explain;

    use ethlambda_logging::palette::{process_env, resolve_ascii, resolve_color};

    let stdout_is_terminal = std::io::stdout().is_terminal();
    let color = !options.json && resolve_color(LogColor::Auto, stdout_is_terminal, process_env);
    let ascii = resolve_ascii(false, process_env);
    let text = match (&options.code, options.list, options.json) {
        (_, true, true) => explain::render_code_list_json(),
        (_, true, false) => explain::render_code_list(color, ascii),
        (Some(code), false, json) => {
            let rendered = if json {
                explain::render_explanation_json(code)
            } else {
                explain::render_explanation(code, color, ascii)
            };
            rendered.ok_or_else(|| {
                eyre::eyre!(
                    "unknown diagnostic code '{}'; run `ethlambda explain --list` to see every code",
                    ethlambda_logging::sanitize::sanitize(code)
                )
            })?
        }
        (None, false, _) => eyre::bail!("name a code, or pass --list"),
    };
    print_stdout(&text)
}

/// `ethlambda logs ...`: reads what a process left in its `--log.dir`.
/// Installs no subscriber, opens no log file and starts no thread: stdout
/// carries only the product (for `mcp`, only JSON-RPC responses), and every
/// failure goes to stderr through the returned error.
pub(crate) fn logs(command: &crate::command::LogsCommand) -> eyre::Result<()> {
    use ethlambda_logging::{
        diff::{DiffOptions, render_diff},
        digest::{DigestOptions, render_digest},
        log_parser::LogSource,
        mcp::run_mcp_stdio,
        sanitize::sanitize,
    };

    use crate::command::LogsCommand;

    let shown = |path: &std::path::Path| sanitize(&path.display().to_string()).into_owned();
    match command {
        LogsCommand::State { log_dir } => {
            // Through the directory's descriptor: a link or a FIFO named
            // node_state.json is refused, never followed or waited on.
            let report = ethlambda_logging::read_node_state(log_dir, SystemTime::now())
                .wrap_err_with(|| {
                    format!(
                        "cannot read {} in {}",
                        ethlambda_logging::NODE_STATE_FILE,
                        shown(log_dir)
                    )
                })?;
            let mut json = serde_json::to_string_pretty(&report)?;
            json.push('\n');
            print_stdout(&json)
        }
        LogsCommand::Digest {
            log_dir,
            file,
            since,
            focus,
            format,
            budget,
        } => {
            let (source, path) = match (log_dir, file) {
                (_, Some(file)) => (LogSource::File(file.clone()), file),
                (Some(dir), None) => (LogSource::Dir(dir.clone()), dir),
                (None, None) => eyre::bail!("name a --log-dir or a --file"),
            };
            let options = DigestOptions {
                source,
                since: *since,
                budget_tokens: *budget,
                focus: *focus,
                format: *format,
            };
            let output = render_digest(&options)
                .map_err(|error| eyre::eyre!("cannot read {}: {error}", shown(path)))?;
            print_stdout(&output)
        }
        LogsCommand::Diff {
            run_a,
            run_b,
            format,
            budget,
        } => {
            // Opened by the confined walk itself, which tells a directory
            // from a file by the handle it opened: no lookup of the path
            // first, so a symbolic link is refused, never followed.
            let source = |path: &std::path::PathBuf| {
                LogSource::from_path(path)
                    .map_err(|error| eyre::eyre!("cannot read {}: {error}", shown(path)))
            };
            let options = DiffOptions {
                run_a: source(run_a)?,
                run_b: source(run_b)?,
                budget_tokens: *budget,
                format: *format,
            };
            let output = render_diff(&options)
                .map_err(|error| eyre::eyre!("cannot read the runs: {error}"))?;
            print_stdout(&output)
        }
        // A client that closes its end of the pipe has ended the session.
        LogsCommand::Mcp { log_dir } => match run_mcp_stdio(log_dir) {
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            // The error's own words: a directory refused says why (a
            // symbolic link, not a directory, ...), not only its kind.
            other => other.map_err(|error| eyre::eyre!("cannot serve {}: {error}", shown(log_dir))),
        },
    }
}

/// Writes `text` to stdout, with a trailing newline, tolerating a closed pipe
/// (`ethlambda explain --list | head`).
fn print_stdout(text: &str) -> eyre::Result<()> {
    let mut stdout = std::io::stdout().lock();
    let written = stdout
        .write_all(text.as_bytes())
        .and_then(|()| {
            if text.ends_with('\n') {
                Ok(())
            } else {
                stdout.write_all(b"\n")
            }
        })
        .and_then(|()| stdout.flush());
    match written {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        other => other.wrap_err("cannot write to stdout"),
    }
}

/// Installs an offline command's logging: `level` unless `RUST_LOG` says
/// otherwise, on stderr, so stdout carries only the command's product.
pub(crate) fn init_offline(level: Level) -> eyre::Result<LoggingGuards> {
    let config = LogConfig {
        filter: FilterDefaults::Level(level),
        console_stream: ConsoleStream::Stderr,
        policy: runtime_policy(),
        ..LogConfig::default()
    };
    ethlambda_logging::init_tracing(&config).wrap_err("failed to set global tracing subscriber")
}

/// The console layout the installed subscriber resolved to.
pub(crate) fn console_format() -> LogFormat {
    ethlambda_logging::active_console_style().map_or(LogFormat::Compact, |style| style.format)
}

/// Whether the installed console renders ASCII only.
pub(crate) fn console_is_ascii() -> bool {
    ethlambda_logging::active_console_style().is_some_and(|style| style.ascii)
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        log: LogOptions,
    }

    fn parse(args: &[&str]) -> Result<LogOptions, clap::Error> {
        let argv = std::iter::once("ethlambda").chain(args.iter().copied());
        Cli::try_parse_from(argv).map(|cli| cli.log)
    }

    #[test]
    fn the_defaults_match_the_logging_crate() {
        let parsed = parse(&[]).expect("no flags parse");
        let defaults = LogOptions::default();
        assert_eq!(parsed.format, defaults.format);
        assert_eq!(parsed.file_format, defaults.file_format);
        assert_eq!(parsed.file_max_size, DEFAULT_FILE_MAX_SIZE_MB);
        assert_eq!(parsed.file_max_files, DEFAULT_FILE_MAX_FILES);
        assert_eq!(parsed.flight_recorder_mb, DEFAULT_FLIGHT_RECORDER_MB);
        assert!(parsed.dir.is_none() && !parsed.ascii);
    }

    #[test]
    fn every_flag_parses() {
        let parsed = parse(&[
            "--log.format",
            "json",
            "--log.color",
            "never",
            "--log.dir",
            "/var/log/ethlambda",
            "--log.file-format",
            "logfmt",
            "--log.file-max-size",
            "10",
            "--log.file-max-files",
            "3",
            "--log.osc",
            "never",
            "--log.hyperlinks",
            "always",
            "--log.ascii",
            "--log.flight-recorder-mb",
            "0",
        ])
        .expect("flags parse");
        assert_eq!(parsed.format, LogFormat::Json);
        assert_eq!(parsed.color, LogColor::Never);
        assert_eq!(parsed.file_format, FileLogFormat::Logfmt);
        assert_eq!(parsed.file_max_size, 10);
        assert_eq!(parsed.file_max_files, 3);
        assert_eq!(parsed.osc, OscMode::Never);
        assert_eq!(parsed.hyperlinks, OscMode::Always);
        assert!(parsed.ascii);
        assert_eq!(parsed.flight_recorder_mb, 0);
        let config = parsed.config("beacon", Subsystem::Beacon);
        assert_eq!(config.file_label, "beacon");
        assert_eq!(config.chain, Subsystem::Beacon);
        assert_eq!(
            config.dir.as_deref(),
            Some(std::path::Path::new("/var/log/ethlambda"))
        );
    }

    #[test]
    fn unknown_values_are_refused_and_files_never_take_pretty() {
        assert!(parse(&["--log.format", "yaml"]).is_err());
        assert!(parse(&["--log.file-format", "pretty"]).is_err());
        assert!(parse(&["--log.color", "sometimes"]).is_err());
    }

    #[test]
    fn the_node_filter_keeps_the_gossipsub_cap() {
        let FilterDefaults::Node {
            floor,
            caps,
            follow_floor,
        } = node_filter()
        else {
            panic!("the node filter is the node's");
        };
        assert_eq!(floor, Level::INFO);
        assert_eq!(caps[0], GOSSIPSUB_LOG_CAP);
        assert_eq!(
            caps.iter().any(|cap| cap == EMBEDDED_ETHREX_LOG_CAP),
            cfg!(feature = "include-ethrex")
        );
        assert_eq!(
            follow_floor
                .iter()
                .any(|target| target == CL_DISCOVERY_TARGET),
            cfg!(feature = "include-ethrex")
        );
    }

    #[test]
    fn the_shadow_build_runs_under_the_shadow_policy() {
        let expected = if cfg!(feature = "shadow-integration") {
            RuntimePolicy::Shadow
        } else {
            RuntimePolicy::Standard
        };
        assert_eq!(runtime_policy(), expected);
        assert_eq!(
            LogOptions::default().config("node", Subsystem::Lean).policy,
            expected
        );
    }
}
