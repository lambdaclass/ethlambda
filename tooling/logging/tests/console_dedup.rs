//! Console coalescing through the installed subscriber: a burst of one
//! coalescible warning (an allowlisted target, or an allowlisted code) shows
//! once on the console and then as one summary of its repeats, while ERRORs,
//! `dedup_bypass` warnings and other targets' warnings all show; the log file
//! keeps every event and no summary. Its own test binary, since it installs
//! the process-wide subscriber.

use std::{
    fs, io,
    sync::{Arc, Mutex},
    time::Duration,
};

use ethlambda_logging::{
    ConsoleSink, DedupConfig, FileLogFormat, LogConfig, LogFormat, LoggingBuilder, Subsystem,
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

fn parse_lines(text: &str) -> Vec<serde_json::Value> {
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|err| panic!("{err}: {line:?}")))
        .collect()
}

fn count(lines: &[serde_json::Value], message: &str) -> usize {
    lines
        .iter()
        .filter(|line| line["message"] == message)
        .count()
}

#[test]
fn a_warning_burst_shows_once_on_the_console_and_whole_in_the_file() {
    // `--log.dir` is walked without following links, and macOS puts the
    // temporary directory under one (`/var`), so the test uses its real path.
    let dir = tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let console = Buffer::default();
    let config = LogConfig {
        format: LogFormat::Json,
        dir: Some(dir.path().to_path_buf()),
        file_format: FileLogFormat::Json,
        file_label: "beacon".to_string(),
        chain: Subsystem::Beacon,
        ..LogConfig::default()
    };
    let writer = console.clone();
    let logging = LoggingBuilder::new(&config)
        .console(ConsoleSink {
            writer: BoxMakeWriter::new(move || writer.clone()),
            is_terminal: false,
        })
        .env_lookup(|_| None)
        // Long enough that only shutdown emits the summaries.
        .dedup(DedupConfig {
            window: Duration::from_secs(3600),
            ..DedupConfig::default()
        })
        .build();
    let guards = ethlambda_logging::install(logging).expect("first subscriber");

    // Coalescible by target; the root differs, which the fingerprint ignores.
    for root in 0..5u64 {
        tracing::warn!(
            target: "ethlambda_p2p::req_resp::handlers",
            "Block fetch for root {root:#x} failed after max retries, giving up"
        );
    }
    // Coalescible by code, from a target that is not on the allowlist.
    for _ in 0..3 {
        tracing::warn!(target: "ethlambda_validator", code = "W-GOSSIP-001", "Gossip lagging");
    }
    // Never coalesced: ERRORs, bypassed warnings, other targets' warnings.
    for _ in 0..3 {
        tracing::error!(target: "ethlambda_p2p::req_resp::handlers", "Storage read failed");
    }
    for _ in 0..3 {
        tracing::warn!(
            target: "ethlambda_p2p::req_resp::handlers",
            dedup_bypass = true,
            "Bypassed warning"
        );
    }
    for _ in 0..3 {
        tracing::warn!(target: "ethlambda_validator", "Validator warning");
    }
    let file_path = guards.file_path().expect("file sink").to_path_buf();
    // Shutdown emits the pending summaries before the file is drained.
    drop(guards);

    let console_lines = parse_lines(&String::from_utf8(console.0.lock().unwrap().clone()).unwrap());
    let file_lines = parse_lines(&fs::read_to_string(&file_path).unwrap());

    let fetch_failed = "Block fetch for root 0x0 failed after max retries, giving up";
    assert_eq!(count(&console_lines, fetch_failed), 1, "{console_lines:#?}");
    assert_eq!(count(&console_lines, "Gossip lagging"), 1);
    for message in [
        "Storage read failed",
        "Bypassed warning",
        "Validator warning",
    ] {
        assert_eq!(count(&console_lines, message), 3, "{message}");
        assert_eq!(count(&file_lines, message), 3, "{message}");
    }
    assert_eq!(count(&file_lines, "Gossip lagging"), 3);
    let fetch_failures_in_file = file_lines
        .iter()
        .filter(|line| {
            line["message"]
                .as_str()
                .is_some_and(|message| message.starts_with("Block fetch for root"))
        })
        .count();
    assert_eq!(fetch_failures_in_file, 5);

    // One summary per coalesced warning, on the console only.
    let summaries: Vec<&serde_json::Value> = console_lines
        .iter()
        .filter(|line| {
            line["message"]
                .as_str()
                .is_some_and(|message| message.contains("previous warning repeated"))
        })
        .collect();
    assert_eq!(summaries.len(), 2, "{console_lines:#?}");
    let repeats: Vec<(String, bool)> = summaries
        .iter()
        .map(|summary| {
            let message = summary["message"].as_str().unwrap().to_string();
            let warned = summary["level"] == "WARN";
            (message, warned)
        })
        .collect();
    assert!(
        repeats
            .iter()
            .any(|(message, _)| message.contains("repeated 4")),
        "{repeats:?}"
    );
    assert!(
        repeats
            .iter()
            .any(|(message, _)| message.contains("repeated 2")),
        "{repeats:?}"
    );
    assert!(repeats.iter().all(|(_, warned)| *warned), "{repeats:?}");
    assert!(
        file_lines.iter().all(|line| !line["message"]
            .as_str()
            .unwrap_or("")
            .contains("previous warning repeated")),
        "the file holds every repeat, so no summary"
    );
}
