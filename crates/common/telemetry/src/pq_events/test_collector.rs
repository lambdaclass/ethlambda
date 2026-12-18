//! A local OTLP/HTTP receiver for the tests of the crates that measure
//! something: it keeps what a recorder really exported, and answers every
//! request with a full acknowledgement.

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};

use super::{
    Config, ExportSettings, Protocol, Record, Role, Selectors, StartParams, build_config_with,
    orbit::{ChainParams, SignatureLimits},
    otlp::decode_records_bytes,
};

/// The receiver: every request body it took, in order.
#[derive(Clone, Debug)]
pub struct Collector {
    endpoint: String,
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Collector {
    /// Listen on a local port until the runtime ends.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let address = listener.local_addr().expect("a bound address");
        let collector = Self {
            endpoint: format!("http://{address}/v1/logs"),
            bodies: Arc::default(),
        };
        let bodies = collector.bodies.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, bodies.clone()));
            }
        });
        collector
    }

    /// The configuration `params` describes, exporting here and without
    /// delay.
    pub fn config(&self, params: &StartParams<'_>) -> Config {
        let settings = ExportSettings::new(
            self.endpoint.clone(),
            Protocol::HttpProtobuf,
            "ethlambda-test",
            params.role.default_service_name(),
        );
        let mut config = build_config_with(params, settings).expect("a valid configuration");
        config.flush_interval = Duration::from_millis(20);
        config
    }

    /// Every record received, in sequence order.
    pub fn records(&self) -> Vec<Record> {
        let mut records: Vec<Record> = self
            .bodies()
            .iter()
            .flat_map(|body| decode_records_bytes(body).expect("records that decode"))
            .collect();
        records.sort_by(|a, b| (&a.process_id, a.event_seq).cmp(&(&b.process_id, b.event_seq)));
        records
    }

    /// Write every request body to `ETHLAMBDA_TELEMETRY_CAPTURE_DIR`, when it
    /// is set, as `<name>-<n>.pb`, for checks by external OTLP tooling.
    pub fn dump(&self, name: &str) {
        let Ok(dir) = std::env::var("ETHLAMBDA_TELEMETRY_CAPTURE_DIR") else {
            return;
        };
        std::fs::create_dir_all(&dir).expect("the capture directory");
        for (index, body) in self.bodies().iter().enumerate() {
            let path = format!("{dir}/{name}-{index:04}.pb");
            std::fs::write(path, body).expect("a capture file");
        }
    }

    fn bodies(&self) -> Vec<Vec<u8>> {
        self.bodies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Keep every request body of one HTTP/1.1 connection, acknowledging each.
async fn serve(mut stream: TcpStream, bodies: Arc<Mutex<Vec<Vec<u8>>>>) {
    let mut buffer = Vec::new();
    loop {
        let head = loop {
            if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break end + 4;
            }
            if !read_more(&mut stream, &mut buffer).await {
                return;
            }
        };
        let length = String::from_utf8_lossy(&buffer[..head])
            .to_ascii_lowercase()
            .lines()
            .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())
            .unwrap_or(0_usize);
        while buffer.len() < head + length {
            if !read_more(&mut stream, &mut buffer).await {
                return;
            }
        }
        bodies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(buffer[head..head + length].to_vec());
        buffer.drain(..head + length);
        let answer =
            b"HTTP/1.1 200 OK\r\ncontent-type: application/x-protobuf\r\ncontent-length: 0\r\n\r\n";
        if stream.write_all(answer).await.is_err() {
            return;
        }
    }
}

async fn read_more(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> bool {
    let mut chunk = [0_u8; 65_536];
    match stream.read(&mut chunk).await {
        Ok(0) | Err(_) => false,
        Ok(read) => {
            buffer.extend_from_slice(&chunk[..read]);
            true
        }
    }
}

/// What a process of `role` says of itself when it measures `selectors`, on a
/// chain of twelve-second slots a minute old; a test overrides what it needs.
pub fn params(role: Role, selectors: Selectors, fork_digest: [u8; 4]) -> StartParams<'static> {
    StartParams {
        role,
        selectors,
        execution_engine: true,
        genesis_validators_root: [0x11; 32],
        genesis_time: genesis_time(Duration::from_secs(60)),
        slot_duration: Duration::from_secs(12),
        slots_per_epoch: 32,
        client_revision: "test",
        attestation_slots: None,
        ptc_slots: None,
        orbit: selectors.orbit.then(|| ChainParams {
            digests: vec![(0, fork_digest)],
            limits: SignatureLimits {
                total: 1_024,
                orbit: 128,
                attester_slashing: 128,
                xmss_signature_bytes: 2_264,
            },
        }),
    }
}

/// Seconds since the Unix epoch, `ago` before now: a genesis time.
pub fn genesis_time(ago: Duration) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_sub(ago)
        .as_secs()
}

/// Run `test`, an ignored one of this test binary named by its full path, in
/// a process of its own, and fail with it. A test that installs the process's
/// recorder turns measuring on for every other test beside it, so it is
/// ignored, and a test next to it runs it through this.
pub fn run_alone(test: &str) {
    let binary = std::env::current_exe().expect("this test binary");
    let output = std::process::Command::new(binary)
        .args([test, "--exact", "--ignored", "--nocapture"])
        .output()
        .expect("the test process starts");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{test} failed:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "no test is named {test}:\n{stdout}"
    );
}
