//! The installed subscriber, end to end: a JSON console that is valid NDJSON
//! from its first byte, a file sink that shares every event's `seq`, banners
//! that reach neither, and the startup event. Its own test binary, since it
//! installs the process-wide subscriber.

use std::{
    fs, io,
    sync::{Arc, Mutex},
};

use ethlambda_logging::{
    BANNER_TARGET, ConsoleSink, FileLogFormat, LogConfig, LogFormat, LoggingBuilder,
    StartupSummary, Subsystem, emit_banner, emit_startup,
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

#[test]
fn a_json_console_and_a_json_file_carry_the_same_events_and_nothing_else() {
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
        .build();
    let guards = ethlambda_logging::install(logging).expect("first subscriber");
    let style = ethlambda_logging::active_console_style().expect("installed");
    assert_eq!(style.format, LogFormat::Json);

    let summary = StartupSummary {
        version: "ethlambda/test".to_string(),
        command: "beacon".to_string(),
        allocator: "system".to_string(),
        logs: vec!["json".to_string()],
        ..StartupSummary::default()
    };
    emit_startup(&summary, Some("BANNER ART"));
    emit_banner("MORE ART");
    tracing::info!(target: BANNER_TARGET, "STILL ART");
    tracing::info!(target: "ethlambda_blockchain", slot = 5u64, "Block imported");
    tracing::warn!(target: "ethlambda_validator", code = "W-VAL-001", "Late");
    tracing::debug!(target: "ethlambda_p2p", "hidden at the INFO default");
    let file_path = guards.file_path().expect("file sink").to_path_buf();
    drop(guards);

    let console_text = String::from_utf8(console.0.lock().unwrap().clone()).unwrap();
    assert!(console_text.starts_with('{'), "{console_text:?}");
    let file_text = fs::read_to_string(&file_path).unwrap();
    for (sink, text) in [("console", &console_text), ("file", &file_text)] {
        assert!(!text.contains("ART"), "{sink}: {text}");
        assert!(!text.contains("hidden"), "{sink}: {text}");
    }
    let console_lines = parse_lines(&console_text);
    let file_lines = parse_lines(&file_text);
    assert_eq!(console_lines.len(), 3, "{console_text}");
    assert_eq!(file_lines.len(), 3, "{file_text}");

    let started = &console_lines[0];
    assert_eq!(started["event_id"], "node.started");
    assert_eq!(started["message"], "Starting ethlambda");
    assert_eq!(started["fields"]["command"], "beacon");
    assert_eq!(console_lines[1]["component"], "beacon");
    assert_eq!(console_lines[2]["code"], "W-VAL-001");
    // One event, one `seq`, whichever sink wrote it; and it only goes up.
    for (console, file) in console_lines.iter().zip(&file_lines) {
        assert_eq!(console["seq"], file["seq"]);
        assert_eq!(console["message"], file["message"]);
    }
    let seqs: Vec<u64> = console_lines
        .iter()
        .map(|line| line["seq"].as_u64().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|pair| pair[0] < pair[1]), "{seqs:?}");
    assert!(
        file_path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("ethlambda_beacon_")
    );
}
