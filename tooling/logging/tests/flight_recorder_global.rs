//! The flight recorder's process-wide triggers: a newly opened incident, the
//! consensus events that dump (a deep reorg, a missed proposal, a slashing
//! protection refusal, a doppelganger, an ERROR), `SIGUSR2` (answered by the
//! writer thread before the node's vitals run, by the vitals after) and a
//! panic.
//!
//! This test has its own binary on purpose: it installs the global
//! subscriber, a panic hook and a signal handler, all of which are
//! process-wide. Unix only: it raises `SIGUSR2`.
#![cfg(unix)]

use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use ethlambda_logging::{
    ConsoleSink, FlightRecorderDump, IncidentTracker, LogConfig, LogFormat, LoggingBuilder,
    flight_recorder::{self, INCIDENTS_SUBDIR},
};
use tracing_subscriber::fmt::{MakeWriter, writer::BoxMakeWriter};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Capture;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The dumps whose file name starts with `kind_`.
fn dumps(incidents: &Path, kind: &str) -> Vec<FlightRecorderDump> {
    let Ok(entries) = fs::read_dir(incidents) else {
        return Vec::new();
    };
    entries
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            let name = entry.file_name().into_string().unwrap();
            name.starts_with(&format!("{kind}_")) && name.ends_with(".json")
        })
        .map(|entry| serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap())
        .collect()
}

/// Sends SIGUSR2 to this process, from this thread, in process: no child
/// process is spawned, so none can inherit a descriptor (a log file's lock)
/// another test holds.
fn send_sigusr2() {
    // SAFETY: `raise` only delivers a signal; the handler installed for
    // SIGUSR2 just sets a flag.
    assert_eq!(unsafe { libc::raise(libc::SIGUSR2) }, 0);
}

/// Waits for the writer thread to write a `kind` dump.
fn wait_for_dump(incidents: &Path, kind: &str) -> FlightRecorderDump {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(dump) = dumps(incidents, kind).pop() {
            return dump;
        }
        assert!(Instant::now() < deadline, "no {kind} dump was written");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn incidents_signals_and_panics_dump_the_active_recorder() {
    // `--log.dir` is walked without following links, and macOS puts the
    // temporary directory under one (`/var`), so the test uses its real path.
    let dir = tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let config = LogConfig {
        format: LogFormat::Json,
        dir: Some(dir.path().to_path_buf()),
        file_label: "test".to_string(),
        ..LogConfig::default()
    };
    let logging = LoggingBuilder::new(&config)
        .console(ConsoleSink {
            writer: BoxMakeWriter::new(Capture::default()),
            is_terminal: false,
        })
        .env_lookup(|_| None)
        .build();
    let (dispatch, guards) = logging.into_dispatch();
    tracing::dispatcher::set_global_default(dispatch).expect("first global subscriber");
    let recorder = guards.flight_recorder().expect("recorder").clone();
    // What `init_tracing` does for the installed subscriber.
    flight_recorder::activate(&recorder);
    let incidents = dir.path().join(INCIDENTS_SUBDIR);

    // A newly opened incident dumps, with the other open incident upstream.
    let tracker = IncidentTracker::new(Duration::from_secs(300));
    tracker.open_or_update("W-P2P-001", "peers", "zero", "no peers", "open ports");
    let first = wait_for_dump(&incidents, "INCIDENT");
    assert_eq!(first.trigger.code.as_deref(), Some("W-P2P-001"));
    tracker.open_or_update(
        "W-EL-001",
        "engine_api",
        "unreachable",
        "the execution client does not answer",
        "check the execution client",
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let second = loop {
        if let Some(dump) = dumps(&incidents, "INCIDENT")
            .into_iter()
            .find(|dump| dump.trigger.code.as_deref() == Some("W-EL-001"))
        {
            break dump;
        }
        assert!(Instant::now() < deadline, "no dump for the second incident");
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(second.trigger.incident_id, Some(2));
    assert_eq!(
        second.trigger.message,
        "the execution client does not answer"
    );
    // The dump holds the incident's own `opened` line, with its upstream.
    let opened = second
        .events
        .iter()
        .find(|event| event.message.starts_with("incident #2 opened"))
        .expect("the opened line is in the dump");
    assert_eq!(
        opened.field("upstream_incidents"),
        Some(&serde_json::json!("INC-1:W-P2P-001"))
    );
    // An update of an open incident does not dump again.
    tracker.open_or_update(
        "W-EL-001",
        "engine_api",
        "timeout",
        "still nothing",
        "check the execution client",
    );

    // A one-slot reorg is ordinary; from two slots on it dumps.
    tracing::warn!(code = "W-FORK-001", depth = 1u64, "Chain reorganized");
    tracing::warn!(code = "W-FORK-001", depth = 2u64, "Chain reorganized");
    let reorg = wait_for_dump(&incidents, "W-FORK-001");
    assert!(
        reorg
            .events
            .iter()
            .any(|event| event.field("depth") == Some(&serde_json::json!(2)))
    );
    // A missed attestation does not dump; a missed proposal does.
    tracing::warn!(
        code = "W-VAL-001",
        duty = "attestation",
        "Validator duty missed"
    );
    tracing::warn!(
        code = "W-VAL-001",
        duty = "proposal",
        corr_id = "val:100:7",
        "Validator duty missed"
    );
    let missed = wait_for_dump(&incidents, "W-VAL-001");
    assert_eq!(missed.trigger.code.as_deref(), Some("W-VAL-001"));
    tracing::warn!(code = "W-GUARD-001", "Slashing protection refused to sign");
    wait_for_dump(&incidents, "W-GUARD-001");
    tracing::error!(code = "E-GUARD-001", "Doppelganger detected");
    wait_for_dump(&incidents, "E-GUARD-001");
    tracing::error!(target: "ethlambda_blockchain", "Failed to process block");
    let error = wait_for_dump(&incidents, "ERROR");
    assert_eq!(error.trigger.message, "Failed to process block");

    // SIGUSR2 before the node's vitals run (a slow or stuck startup): the
    // writer thread answers it itself, and the process lives on.
    ethlambda_logging::install_flight_recorder_signal_handler().expect("handler registers");
    ethlambda_logging::install_flight_recorder_signal_handler()
        .expect("installing twice is harmless");
    tracing::debug!(target: "ethlambda_p2p::gossipsub::handler", "debug context for the startup dump");
    send_sigusr2();
    let startup = wait_for_dump(&incidents, "SIGUSR2");
    assert_eq!(startup.trigger.message, "dump requested with SIGUSR2");
    assert!(startup.events.iter().any(
        |event| event.level == "DEBUG" && event.message == "debug context for the startup dump"
    ));
    assert!(
        !ethlambda_logging::take_flight_dump_request(),
        "the writer thread took the request"
    );

    // Once the vitals own SIGUSR2, they poll the flag (and refresh the node
    // state) and queue the dump; the writer thread leaves the flag alone.
    let vitals = ethlambda_logging::own_manual_dump_requests();
    send_sigusr2();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ethlambda_logging::take_flight_dump_request() {
        assert!(
            Instant::now() < deadline,
            "SIGUSR2 never reached the vitals"
        );
        thread::sleep(Duration::from_millis(10));
    }
    tracing::debug!(target: "ethlambda_p2p::gossipsub::handler", "debug context for the manual dump");
    assert!(ethlambda_logging::request_manual_dump());
    let deadline = Instant::now() + Duration::from_secs(10);
    let manual = loop {
        if let Some(dump) = dumps(&incidents, "SIGUSR2").into_iter().find(|dump| {
            dump.events
                .iter()
                .any(|event| event.message == "debug context for the manual dump")
        }) {
            break dump;
        }
        assert!(Instant::now() < deadline, "no dump for the vitals' request");
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(manual.trigger.kind, "SIGUSR2");
    assert_eq!(dumps(&incidents, "SIGUSR2").len(), 2);
    drop(vitals);

    // A panic writes its dump synchronously, before the previous hook runs.
    ethlambda_logging::install_panic_flight_recorder_hook();
    ethlambda_logging::install_panic_flight_recorder_hook();
    let panicked = thread::spawn(|| panic!("flight recorder test panic")).join();
    assert!(panicked.is_err());
    let panics = dumps(&incidents, "PANIC");
    assert_eq!(panics.len(), 1, "exactly one panic dump");
    let panic = &panics[0];
    assert_eq!(panic.trigger.message, "flight recorder test panic");
    assert!(
        panic
            .trigger
            .src
            .as_deref()
            .is_some_and(|src| src.starts_with("tooling/logging/tests/flight_recorder_global.rs:")),
        "{:?}",
        panic.trigger.src
    );
    assert!(!panic.events.is_empty());

    // No temporary file is left behind.
    for entry in fs::read_dir(&incidents).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(!name.starts_with('.'), "left over: {name}");
    }
    assert_eq!(
        dumps(&incidents, "INCIDENT").len(),
        2,
        "the incident update did not dump"
    );
    assert_eq!(dumps(&incidents, "W-FORK-001").len(), 1, "depth 1 dumped");
    assert_eq!(
        dumps(&incidents, "W-VAL-001").len(),
        1,
        "an attestation dumped"
    );
    drop(guards);
}
