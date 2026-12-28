//! A mock execution client that keeps payload bodies, for the tests of the
//! three crates that rebuild envelopes from them.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadEnvelope;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use crate::bodies::GET_PAYLOAD_BODIES_BY_HASH_V2;
use crate::types::{ExecutionPayloadV4, data};
use crate::{EngineClient, JwtSecret};

/// How the mock answers `engine_getPayloadBodiesByHashV2`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    /// With the bodies it holds, `null` for the rest.
    #[default]
    Serving,
    /// "Method not found", and does not advertise the method either.
    WithoutMethod,
    /// Never.
    Silent,
}

#[derive(Debug, Default)]
struct State {
    mode: Mode,
    bodies: HashMap<String, Value>,
    /// How many hashes each request for bodies named.
    requests: Vec<usize>,
}

/// The mock's state, which a test changes while the server runs.
#[derive(Debug, Clone, Default)]
pub struct MockBodies(Arc<Mutex<State>>);

impl MockBodies {
    /// Starts the server and returns a client of it. Holds no body yet.
    pub async fn start() -> (EngineClient, Self) {
        let mock = Self::default();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let endpoint = format!("http://{}", listener.local_addr().expect("bound"));
        let shared = mock.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(shared.clone().serve(socket));
            }
        });
        let client = EngineClient::new(endpoint, JwtSecret::new([7; 32])).expect("a client");
        (client, mock)
    }

    /// Holds the body of `envelope`'s payload under that payload's hash. The
    /// block access list is `null`, as from a client that has pruned it.
    pub fn hold(&self, envelope: &SignedExecutionPayloadEnvelope) {
        let payload = &envelope.message.payload;
        let json = serde_json::to_value(ExecutionPayloadV4(payload)).expect("serializes");
        let body = json!({
            "transactions": json["transactions"],
            "withdrawals": json["withdrawals"],
            "blockAccessList": null,
        });
        let hash = data(&payload.block_hash.0);
        self.0.lock().unwrap().bodies.insert(hash, body);
    }

    /// Forgets the body of `envelope`'s payload.
    pub fn forget(&self, envelope: &SignedExecutionPayloadEnvelope) {
        let hash = data(&envelope.message.payload.block_hash.0);
        self.0.lock().unwrap().bodies.remove(&hash);
    }

    pub fn set_mode(&self, mode: Mode) {
        self.0.lock().unwrap().mode = mode;
    }

    /// How many hashes each request for bodies named, in arrival order.
    pub fn requests(&self) -> Vec<usize> {
        self.0.lock().unwrap().requests.clone()
    }

    async fn serve(self, mut socket: TcpStream) {
        while let Some(request) = read_request(&mut socket).await {
            let Some(answer) = self.answer(&request) else {
                std::future::pending::<()>().await;
                return;
            };
            let body = answer.to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            if socket.write_all(response.as_bytes()).await.is_err() {
                return;
            }
        }
    }

    /// The JSON-RPC response to `request`, or `None` to leave it unanswered.
    fn answer(&self, request: &Value) -> Option<Value> {
        let mut state = self.0.lock().unwrap();
        let result = if request["method"] == GET_PAYLOAD_BODIES_BY_HASH_V2 {
            let hashes = request["params"][0].as_array().expect("a list of hashes");
            state.requests.push(hashes.len());
            match state.mode {
                Mode::Silent => return None,
                Mode::WithoutMethod => {
                    let error = json!({"code": -32601, "message": "Method not found"});
                    return Some(json!({"jsonrpc": "2.0", "id": 1, "error": error}));
                }
                Mode::Serving => hashes
                    .iter()
                    .map(|hash| state.bodies.get(hash.as_str().expect("a hash")).cloned())
                    .collect(),
            }
        } else if state.mode == Mode::WithoutMethod {
            json!([])
        } else {
            json!([GET_PAYLOAD_BODIES_BY_HASH_V2])
        };
        Some(json!({"jsonrpc": "2.0", "id": 1, "result": result}))
    }
}

/// One HTTP request's JSON body, or `None` once the client is gone.
async fn read_request(socket: &mut TcpStream) -> Option<Value> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.ok()?);
    }
    let head = String::from_utf8_lossy(&head).to_lowercase();
    let len = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse().ok())?;
    let mut body = vec![0; len];
    socket.read_exact(&mut body).await.ok()?;
    serde_json::from_slice(&body).ok()
}
