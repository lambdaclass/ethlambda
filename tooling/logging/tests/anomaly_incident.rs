//! An anomaly from the detectors, end to end: its incident is logged at WARN,
//! `node_state.json` lists it in `recent_anomalies` after the next vitals
//! update, and the flight recorder dumps it.
//!
//! This test has its own binary on purpose: it installs the global subscriber
//! and uses the process-wide node state and flight recorder.

use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use ethlambda_logging::{
    AnomalyDetector, AnomalyReadings, AnomalyUpdate, ConsoleSink, FlightRecorderDump,
    IncidentAction, IncidentTracker, LatencyScope, LogConfig, LogFormat, LoggingBuilder,
    NODE_STATE_FILE, NodeIdentityState, NodeMode, NodeVitals,
    anomaly::LATENCY_CODE,
    flight_recorder::{self, INCIDENTS_SUBDIR},
    init_node_state, report_anomaly, update_node_vitals,
};
use tracing_subscriber::fmt::{MakeWriter, writer::BoxMakeWriter};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn lines(&self) -> Vec<serde_json::Value> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).expect("a JSON line"))
            .collect()
    }
}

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

/// Waits for the writer thread to write an `INCIDENT` dump for `code`.
fn wait_for_incident_dump(incidents: &Path, code: &str) -> FlightRecorderDump {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let found = fs::read_dir(incidents).ok().and_then(|entries| {
            entries
                .map(|entry| entry.unwrap().path())
                .filter(|path| {
                    let name = path.file_name().unwrap().to_string_lossy().into_owned();
                    name.starts_with("INCIDENT_") && name.ends_with(".json")
                })
                .map(|path| {
                    serde_json::from_slice::<FlightRecorderDump>(&fs::read(path).unwrap()).unwrap()
                })
                .find(|dump| dump.trigger.code.as_deref() == Some(code))
        });
        if let Some(dump) = found {
            return dump;
        }
        assert!(Instant::now() < deadline, "no INCIDENT dump for {code}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn an_opened_anomaly_warns_lands_in_the_node_state_and_dumps() {
    // `--log.dir` is walked without following links, and macOS puts the
    // temporary directory under one (`/var`), so the test uses its real path.
    let dir = tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let console = Capture::default();
    let config = LogConfig {
        format: LogFormat::Json,
        dir: Some(dir.path().to_path_buf()),
        file_label: "test".to_string(),
        ..LogConfig::default()
    };
    let logging = LoggingBuilder::new(&config)
        .console(ConsoleSink {
            writer: BoxMakeWriter::new(console.clone()),
            is_terminal: false,
        })
        .env_lookup(|_| None)
        .build();
    let (dispatch, guards) = logging.into_dispatch();
    tracing::dispatcher::set_global_default(dispatch).expect("first global subscriber");
    let recorder = guards.flight_recorder().expect("recorder").clone();
    flight_recorder::activate(&recorder);
    init_node_state(
        NodeMode::Beacon,
        NodeIdentityState::default(),
        guards.log_dir().cloned(),
    );

    // Five healthy minutes teach the baseline; three slow ones open the
    // anomaly. Each minute's imports are one window, closed once a minute.
    let tracker = IncidentTracker::new(Duration::from_secs(300));
    let mut detector = AnomalyDetector::new();
    let reading = AnomalyReadings {
        synced: true,
        ..AnomalyReadings::default()
    };
    let start = Instant::now();
    let mut actions = Vec::new();
    for (tick, import_ms) in [80.0, 80.0, 80.0, 80.0, 80.0, 400.0, 400.0, 400.0]
        .into_iter()
        .enumerate()
    {
        for _ in 0..5 {
            detector.record_latency(LatencyScope::BeaconImport, import_ms);
        }
        let now = start + Duration::from_secs(60 * tick as u64);
        for update in detector.evaluate(now, &reading) {
            actions.push(report_anomaly(&tracker, &update));
        }
    }
    assert!(
        matches!(actions.as_slice(), [Some(IncidentAction::Opened(_))]),
        "{actions:?}"
    );

    let opened = console
        .lines()
        .into_iter()
        .find(|line| line["code"] == LATENCY_CODE)
        .expect("an incident line");
    assert_eq!(opened["level"], "WARN");
    assert_eq!(opened["component"], "perf");
    assert_eq!(opened["fields"]["state"], "opened");
    assert_eq!(opened["fields"]["incident"], 1);
    assert!(
        opened["message"]
            .as_str()
            .unwrap()
            .contains("beacon_import p95 drifted to 400.0ms (5.0x baseline 80.0ms)"),
        "{opened}"
    );

    // The next vitals update writes the anomaly into node_state.json.
    update_node_vitals(NodeVitals::default());
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(NODE_STATE_FILE)).unwrap()).unwrap();
    let anomalies = state["recent_anomalies"].as_array().expect("an array");
    assert_eq!(anomalies.len(), 1, "{anomalies:?}");
    assert_eq!(anomalies[0]["kind"], LATENCY_CODE);
    assert_eq!(
        anomalies[0]["summary"],
        "beacon_import p95 drifted to 400.0ms (5.0x baseline 80.0ms)"
    );
    assert!(anomalies[0]["detected_at"].as_str().unwrap().ends_with('Z'));

    let dump = wait_for_incident_dump(&dir.path().join(INCIDENTS_SUBDIR), LATENCY_CODE);
    assert_eq!(dump.trigger.kind, "INCIDENT");
    assert!(dump.trigger.message.contains("beacon_import p95 drifted"));

    // Refreshing an open anomaly records nothing new; resolving logs at INFO.
    for _ in 0..5 {
        detector.record_latency(LatencyScope::BeaconImport, 400.0);
    }
    let refresh = detector.evaluate(start + Duration::from_secs(60 * 8), &reading);
    assert!(matches!(refresh.as_slice(), [AnomalyUpdate::Active { .. }]));
    assert!(matches!(
        report_anomaly(&tracker, &refresh[0]),
        Some(IncidentAction::Suppressed(_))
    ));
    let resolve = AnomalyUpdate::Resolved {
        code: LATENCY_CODE,
        scope: "beacon_import",
        resolution: "beacon_import p95 back to 70.0ms (baseline 80.0ms)".to_string(),
    };
    assert_eq!(report_anomaly(&tracker, &resolve), None);
    assert!(!tracker.is_active(LATENCY_CODE, "beacon_import"));
    let resolved = console
        .lines()
        .into_iter()
        .rfind(|line| line["code"] == LATENCY_CODE)
        .expect("a resolution line");
    assert_eq!(resolved["level"], "INFO");
    assert_eq!(resolved["fields"]["state"], "resolved");
    update_node_vitals(NodeVitals::default());
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(NODE_STATE_FILE)).unwrap()).unwrap();
    assert_eq!(state["recent_anomalies"].as_array().unwrap().len(), 1);
}
