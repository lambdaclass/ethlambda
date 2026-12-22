//! Under the Shadow runtime policy logging starts no thread, installs no
//! signal handler and writes no terminal sequence, and the flight recorder
//! does not run, while the file sink still writes every line. Its own test
//! binary, since it installs the process-wide subscriber.

use std::{
    fs, io,
    sync::{Arc, Mutex},
};

use ethlambda_logging::{
    ConsoleSink, LogColor, LogConfig, LogFormat, LoggingBuilder, OscCapabilities, OscMode,
    RuntimePolicy, widgets::UtcDateTime,
};
use tracing_subscriber::fmt::writer::BoxMakeWriter;

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn config(policy: RuntimePolicy, dir: &std::path::Path) -> LogConfig {
    LogConfig {
        format: LogFormat::Pretty,
        color: LogColor::Always,
        osc: OscMode::Always,
        hyperlinks: OscMode::Always,
        dir: Some(dir.to_path_buf()),
        policy,
        ..LogConfig::default()
    }
}

fn terminal(buffer: &Buffer) -> ConsoleSink {
    let writer = buffer.clone();
    ConsoleSink {
        writer: BoxMakeWriter::new(move || writer.clone()),
        // A terminal, so only the policy keeps OSC and SIGWINCH away.
        is_terminal: true,
    }
}

#[test]
fn shadow_starts_no_thread_and_writes_files_on_the_logging_thread() {
    // The standard policy, for contrast: a writer, a coalescing and a flight
    // recorder thread.
    // `--log.dir` is walked without following links, and macOS puts the
    // temporary directory under one (`/var`), so the test uses its real path.
    let standard_dir =
        tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let standard_config = config(RuntimePolicy::Standard, standard_dir.path());
    let standard = LoggingBuilder::new(&standard_config)
        .console(terminal(&Buffer::default()))
        .env_lookup(|_| None)
        .width(100)
        .build();
    assert_eq!(standard.guards.background_threads(), 3);
    assert!(standard.guards.flight_recorder().is_some());
    assert_ne!(
        standard.guards.osc_capabilities(),
        OscCapabilities::default()
    );
    drop(standard);

    // `--log.dir` is walked without following links, and macOS puts the
    // temporary directory under one (`/var`), so the test uses its real path.
    let dir = tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let shadow_config = config(RuntimePolicy::Shadow, dir.path());
    let console = Buffer::default();
    let logging = LoggingBuilder::new(&shadow_config)
        .console(terminal(&console))
        .env_lookup(|_| None)
        .width(100)
        .build();
    assert_eq!(logging.guards.background_threads(), 0);
    assert!(logging.guards.flight_recorder().is_none());
    assert!(logging.guards.flight_recorder_error().is_none());
    assert_eq!(logging.guards.policy(), RuntimePolicy::Shadow);
    assert_eq!(
        logging.guards.osc_capabilities(),
        OscCapabilities::default()
    );
    let guards = ethlambda_logging::install(logging).expect("first subscriber");

    for slot in 0..5u64 {
        tracing::info!(target: "ethlambda_blockchain", slot, "Block imported");
    }
    // Written already: there is no writer thread to wait for.
    let path = guards.file_path().expect("file sink").to_path_buf();
    let file = fs::read_to_string(&path).unwrap();
    assert_eq!(file.lines().count(), 5, "{file}");
    // Structured formatting is unchanged: colors on the pretty console, none
    // in the file, and no OSC sequence anywhere.
    let console_text = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
    assert!(console_text.contains("\x1b[32m"), "{console_text:?}");
    // The date row goes before the first line, and once a day: twice when
    // midnight passes between two lines.
    let first = console_text.lines().next().unwrap();
    let date = first
        .strip_prefix("\x1b[2m── ")
        .and_then(|rest| rest.strip_suffix(" UTC ──\x1b[0m"))
        .unwrap_or_else(|| panic!("{console_text:?}"));
    assert!(
        UtcDateTime::parse_rfc3339(&format!("{date}T00:00:00Z")).is_some(),
        "{console_text:?}"
    );
    let date_rows = console_text.matches(" UTC ──").count();
    assert!((1..=2).contains(&date_rows), "{console_text:?}");
    assert!(!console_text.contains("\x1b]"), "{console_text:?}");
    assert!(!file.contains('\x1b'), "{file:?}");
    // No flight recorder, so an ERROR dumps nothing.
    tracing::error!(target: "ethlambda_blockchain", "Failed to process block");
    assert!(!dir.path().join("incidents").exists());
    drop(guards);
}
