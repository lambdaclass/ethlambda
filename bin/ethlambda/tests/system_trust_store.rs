//! The node's HTTPS clients trust the operating system's CA store, so an
//! endpoint behind a private CA is reachable, and nothing outside that store
//! and the public roots compiled in.
//!
//! Runs the real binary, because which roots a client ends up with is decided
//! by the features reqwest is compiled with across the whole dependency graph,
//! not by anything a single call site says: `rustls-tls` alone trusts only the
//! roots compiled in, and no call fails for it (#944 was the same kind of
//! silent change, in the TLS backend).
//!
//! The client under test is checkpoint sync's, the first HTTPS request a
//! `beacon` run makes: it comes before any port is bound, so the run needs
//! nothing but a data directory. `SSL_CERT_FILE` names the store, which is how
//! an operator names one too, and keeps the host's own store out of the test.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};
use std::{fs, thread};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// How long the node may take to make its first request. Startup takes about
/// a second, so this is generous; a hung run fails here instead of holding the
/// job until its own timeout.
const DEADLINE: Duration = Duration::from_secs(120);

/// The first request of a beacon checkpoint sync.
const FINALIZED_STATE_PATH: &str = "/eth/v2/debug/beacon/states/finalized";

/// What the endpoint saw of one connection.
#[derive(Debug)]
enum Seen {
    /// The handshake completed and this request line followed.
    Request(String),
    /// The handshake did not complete: the client refused the certificate.
    HandshakeFailed(String),
}

/// A certificate authority made for one test.
struct Authority {
    key: KeyPair,
    certificate: rcgen::Certificate,
}

impl Authority {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate().expect("generates a CA key");
        let mut params = CertificateParams::new(Vec::new()).expect("empty params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name.push(DnType::CommonName, name);
        let certificate = params.self_signed(&key).expect("signs the CA certificate");
        Self { key, certificate }
    }

    /// A TLS server configuration presenting a certificate this authority
    /// issued for `127.0.0.1`.
    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        let key = KeyPair::generate().expect("generates a server key");
        let params =
            CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("an IP address name");
        let certificate = params
            .signed_by(&key, &self.certificate, &self.key)
            .expect("issues the server certificate");
        let chain = vec![CertificateDer::from(certificate.der().to_vec())];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the default protocol versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("a usable certificate");
        Arc::new(config)
    }

    /// Writes this authority's certificate as the only entry of a CA store.
    fn write_store(&self, path: &Path) {
        fs::write(path, self.certificate.pem()).expect("writes the CA store");
    }
}

/// Serves one connection: the handshake, then one request answered `404`.
fn serve(mut stream: TcpStream, config: Arc<rustls::ServerConfig>) -> Seen {
    let mut tls = rustls::ServerConnection::new(config).expect("a server connection");
    while tls.is_handshaking() {
        if let Err(err) = tls.complete_io(&mut stream) {
            return Seen::HandshakeFailed(err.to_string());
        }
    }
    let mut tls = rustls::Stream::new(&mut tls, &mut stream);
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => request.extend_from_slice(&chunk[..read]),
        }
    }
    let not_found = b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    let _ = tls.write_all(not_found);
    let request = String::from_utf8_lossy(&request);
    Seen::Request(request.lines().next().unwrap_or_default().to_string())
}

/// An HTTPS endpoint on a port of its own, reporting each connection.
fn spawn_endpoint(config: Arc<rustls::ServerConfig>, seen: Sender<Seen>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds a port");
    let port = listener.local_addr().expect("a local address").port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            // The test has its answer once the receiver is gone.
            if seen.send(serve(stream, config.clone())).is_err() {
                break;
            }
        }
    });
    port
}

/// Kills the child if the test ends before it exits, so a failure leaves no
/// process behind.
struct Node(Child);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What an endpoint whose certificate `issuer` signed sees of a `beacon` run
/// checkpoint-syncing from it, with `trusted` as the system's only CA.
fn first_connection(issuer: &Authority, trusted: &Authority) -> Seen {
    let dir = tempfile::tempdir().expect("creates a temporary directory");
    let store = dir.path().join("ca.pem");
    trusted.write_store(&store);
    let stderr_path = dir.path().join("stderr");

    let (seen, connections) = mpsc::channel();
    let port = spawn_endpoint(issuer.server_config(), seen);

    let mut node = Node(
        Command::new(env!("CARGO_BIN_EXE_ethlambda"))
            .args(["beacon", "--network", "mainnet", "--checkpoint-sync-url"])
            .arg(format!("https://127.0.0.1:{port}"))
            .arg("--data-dir")
            .arg(dir.path().join("data"))
            .env("SSL_CERT_FILE", &store)
            .env_remove("SSL_CERT_DIR")
            // A proxy configured on the host would take the request elsewhere.
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            // A file, not a pipe: nothing reads it while the node runs.
            .stderr(fs::File::create(&stderr_path).expect("creates the stderr file"))
            .spawn()
            .expect("the ethlambda binary starts"),
    );

    let started = Instant::now();
    loop {
        match connections.recv_timeout(Duration::from_millis(100)) {
            Ok(seen) => return seen,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => panic!("the endpoint thread stopped"),
        }
        let exited = node.0.try_wait().expect("polls the node");
        if exited.is_some() || started.elapsed() > DEADLINE {
            let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
            panic!("the node never connected (exit: {exited:?}); stderr:\n{stderr}");
        }
    }
}

#[test]
fn an_endpoint_behind_a_ca_in_the_system_store_is_reached() {
    let private_ca = Authority::new("ethlambda test private CA");

    let seen = first_connection(&private_ca, &private_ca);

    match seen {
        Seen::Request(line) => assert!(
            line.starts_with(&format!("GET {FINALIZED_STATE_PATH}")),
            "unexpected first request: {line}"
        ),
        Seen::HandshakeFailed(err) => {
            panic!("a certificate from a CA in the system store was refused: {err}")
        }
    }
}

/// The control for the test above: the endpoint is reached because its CA is
/// in the store, not because the client accepts any certificate.
#[test]
fn an_endpoint_behind_a_ca_outside_the_system_store_is_refused() {
    let private_ca = Authority::new("ethlambda test private CA");
    let another_ca = Authority::new("ethlambda test other CA");

    let seen = first_connection(&private_ca, &another_ca);

    assert!(
        matches!(seen, Seen::HandshakeFailed(_)),
        "a certificate from an unknown CA was accepted: {seen:?}"
    );
}
