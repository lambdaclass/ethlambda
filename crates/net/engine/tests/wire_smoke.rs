//! End-to-end round trips against a hand-rolled mock execution client.
//!
//! A `TcpListener` on an ephemeral port rather than a mocking library: the thing
//! under test is the bytes on the wire, and a library that intercepts before
//! serialization would test the interception instead.
//!
//! These bind a socket. Under a sandbox that forbids it they fail with
//! `PermissionDenied`; they pass in a normal shell.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ethlambda_engine::building::{PayloadAttributesV3, PayloadAttributesV4};
use ethlambda_engine::types::{CustodyColumns, ForkchoiceStateV1, PayloadStatusValue};
use ethlambda_engine::{EngineClient, EngineError, JwtSecret};
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{Bytes32, ExecutionAddress, ExecutionBlockHash};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

/// Serves exactly one request, answering with `body`, and hands the caller the
/// request it saw.
async fn serve_once(body: impl Into<String>) -> (String, Arc<Mutex<Option<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("an ephemeral loopback port");
    let addr = listener.local_addr().expect("the bound address");
    let body: String = body.into();
    let seen = Arc::new(Mutex::new(None));
    let seen_writer = Arc::clone(&seen);

    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("one connection");
        let mut buffer = vec![0u8; 64 * 1024];
        let read = socket.read(&mut buffer).await.expect("the request bytes");
        *seen_writer.lock().await = Some(String::from_utf8_lossy(&buffer[..read]).to_string());

        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        socket
            .write_all(response.as_bytes())
            .await
            .expect("the response bytes");
        socket.flush().await.expect("flush");
    });

    (format!("http://{addr}"), seen)
}

fn client(endpoint: String) -> EngineClient {
    EngineClient::new(endpoint, JwtSecret::new([0x0f; 32])).expect("a client")
}

#[tokio::test]
async fn forkchoice_updated_sends_the_wire_shape_and_parses_syncing() {
    let (endpoint, seen) = serve_once(
        r#"{"jsonrpc":"2.0","id":1,"result":{"payloadStatus":{"status":"SYNCING","latestValidHash":null,"validationError":null},"payloadId":null}}"#,
    )
    .await;

    let state = ForkchoiceStateV1 {
        head_block_hash: ExecutionBlockHash::repeat_byte(1),
        safe_block_hash: ExecutionBlockHash::repeat_byte(2),
        finalized_block_hash: ExecutionBlockHash::repeat_byte(3),
    };
    let status = client(endpoint)
        .forkchoice_updated(&state)
        .await
        .expect("the mock answers");

    assert_eq!(status.status, PayloadStatusValue::Syncing);
    assert_eq!(status.latest_valid_hash, None);

    let request = seen.lock().await.clone().expect("the mock saw a request");
    assert!(request.contains("engine_forkchoiceUpdatedV3"));
    assert!(request.contains("headBlockHash"));
    assert!(request.contains("0x0101010101010101010101010101010101010101010101010101010101010101"));
    // A follower never asks for a build.
    assert!(request.contains("null"));
    // The JWT is present as a bearer token.
    assert!(request.to_lowercase().contains("authorization: bearer "));
}

#[tokio::test]
async fn an_invalid_verdict_carries_its_latest_valid_hash() {
    let (endpoint, _seen) = serve_once(
        r#"{"jsonrpc":"2.0","id":1,"result":{"payloadStatus":{"status":"INVALID","latestValidHash":"0x0404040404040404040404040404040404040404040404040404040404040404","validationError":"bad"},"payloadId":null}}"#,
    )
    .await;

    let state = ForkchoiceStateV1 {
        head_block_hash: ExecutionBlockHash::ZERO,
        safe_block_hash: ExecutionBlockHash::ZERO,
        finalized_block_hash: ExecutionBlockHash::ZERO,
    };
    let status = client(endpoint)
        .forkchoice_updated(&state)
        .await
        .expect("the mock answers");

    assert_eq!(status.status, PayloadStatusValue::Invalid);
    assert_eq!(
        status.latest_valid_hash,
        Some(ExecutionBlockHash::repeat_byte(4))
    );
    assert_eq!(status.validation_error.as_deref(), Some("bad"));
}

#[tokio::test]
async fn an_rpc_error_envelope_surfaces_typed_and_is_not_retried() {
    // The mock answers exactly once. A retried call would hang and time out
    // instead of returning promptly, so a fast typed error is itself the
    // assertion that `Rpc` short-circuits the ladder.
    let (endpoint, _seen) = serve_once(
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-38005,"message":"Unsupported fork"}}"#,
    )
    .await;

    let state = ForkchoiceStateV1 {
        head_block_hash: ExecutionBlockHash::ZERO,
        safe_block_hash: ExecutionBlockHash::ZERO,
        finalized_block_hash: ExecutionBlockHash::ZERO,
    };
    let err = client(endpoint)
        .forkchoice_updated(&state)
        .await
        .expect_err("the mock answered with an error envelope");

    match err {
        EngineError::Rpc { code, message } => {
            assert_eq!(code, -38005);
            assert_eq!(message, "Unsupported fork");
        }
        other => panic!("expected an Rpc error, got {other:?}"),
    }
}

#[tokio::test]
async fn new_payload_v5_sends_four_params_under_its_own_method() {
    use ethlambda_types::beacon::containers::{bellatrix, gloas};
    use ethlambda_types::beacon::primitives::{ExecutionAddress, Root, Uint256};

    let (endpoint, seen) = serve_once(
        r#"{"jsonrpc":"2.0","id":1,"result":{"status":"VALID","latestValidHash":"0x0505050505050505050505050505050505050505050505050505050505050505","validationError":null}}"#,
    )
    .await;

    let payload = gloas::ExecutionPayload {
        parent_hash: ExecutionBlockHash::ZERO,
        fee_recipient: ExecutionAddress::ZERO,
        state_root: Bytes32::ZERO,
        receipts_root: Bytes32::ZERO,
        logs_bloom: bellatrix::LogsBloom::try_from(vec![0u8; preset::BYTES_PER_LOGS_BLOOM])
            .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
        prev_randao: Bytes32::ZERO,
        block_number: 1,
        gas_limit: 1,
        gas_used: 0,
        timestamp: 1,
        extra_data: Default::default(),
        base_fee_per_gas: Uint256::ZERO,
        block_hash: ExecutionBlockHash::repeat_byte(5),
        transactions: Default::default(),
        withdrawals: Default::default(),
        blob_gas_used: 0,
        excess_blob_gas: 0,
        // 0xc0 is the RLP of an empty list, the smallest BAL an execution
        // client accepts as well-formed.
        block_access_list: vec![0xc0u8].try_into().expect("fits"),
        slot_number: 77,
    };
    let status = client(endpoint)
        .new_payload_v5(
            &payload,
            &[Bytes32::repeat_byte(1)],
            Root::repeat_byte(2),
            &[vec![0x00, 0xaa]],
        )
        .await
        .expect("the mock answers");

    assert_eq!(status.status, PayloadStatusValue::Valid);

    let request = seen.lock().await.clone().expect("the mock saw a request");
    let (_, body) = request.split_once("\r\n\r\n").expect("a request body");
    let body: serde_json::Value = serde_json::from_str(body).expect("a JSON body");
    assert_eq!(body["method"], "engine_newPayloadV5");
    let params = body["params"].as_array().expect("an array of params");
    assert_eq!(params.len(), 4);
    assert_eq!(params[0]["slotNumber"], "0x4d");
    assert_eq!(params[0]["blockAccessList"], "0xc0");
    assert_eq!(params[1][0], format!("0x{}", "01".repeat(32)));
    assert_eq!(params[2], format!("0x{}", "02".repeat(32)));
    assert_eq!(params[3][0], "0x00aa");
}

#[tokio::test]
async fn forkchoice_updated_v4_sends_three_params_and_parses_syncing() {
    let (endpoint, seen) = serve_once(
        r#"{"jsonrpc":"2.0","id":1,"result":{"payloadStatus":{"status":"SYNCING","latestValidHash":null,"validationError":null},"payloadId":null}}"#,
    )
    .await;

    let state = ForkchoiceStateV1 {
        head_block_hash: ExecutionBlockHash::repeat_byte(1),
        safe_block_hash: ExecutionBlockHash::repeat_byte(2),
        finalized_block_hash: ExecutionBlockHash::repeat_byte(3),
    };
    let columns = CustodyColumns::from_indices([0, 9]);
    let status = client(endpoint)
        .forkchoice_updated_v4(&state, columns)
        .await
        .expect("the mock answers");

    assert_eq!(status.status, PayloadStatusValue::Syncing);

    let request = seen.lock().await.clone().expect("the mock saw a request");
    assert!(request.contains("engine_forkchoiceUpdatedV4"));
    assert!(request.contains("headBlockHash"));
    // The attributes are null and the bitmap follows them.
    assert!(request.contains(",null,\"0x01020000000000000000000000000000\"]"));
}

/// A `getBlobsV2` result body with `blobs` blobs of `proof_count` proofs each.
/// Proof `i` is 48 bytes of `i + 1`, so a reordering shows up.
fn blobs_v2_body(blobs: usize, proof_count: usize) -> String {
    let blob = format!("0x{}", "00".repeat(preset::BYTES_PER_BLOB));
    let proofs: Vec<String> = (0..proof_count)
        .map(|i| format!("0x{}", format!("{:02x}", i + 1).repeat(48)))
        .collect();
    let entry = serde_json::json!({ "blob": blob, "proofs": proofs });
    serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": vec![entry; blobs] }).to_string()
}

#[tokio::test]
async fn get_blobs_v2_null_is_none_and_the_request_carries_the_hashes() {
    let (endpoint, seen) = serve_once(r#"{"jsonrpc":"2.0","id":1,"result":null}"#).await;

    let hashes = [Bytes32::repeat_byte(1), Bytes32::repeat_byte(2)];
    let answer = client(endpoint)
        .get_blobs_v2(&hashes)
        .await
        .expect("null is an answer, not an error");
    assert!(answer.is_none());

    let request = seen.lock().await.clone().expect("the mock saw a request");
    let (_, body) = request.split_once("\r\n\r\n").expect("a request body");
    let body: serde_json::Value = serde_json::from_str(body).expect("a JSON body");
    assert_eq!(body["method"], "engine_getBlobsV2");
    assert_eq!(
        body["params"],
        serde_json::json!([[
            format!("0x{}", "01".repeat(32)),
            format!("0x{}", "02".repeat(32)),
        ]])
    );
}

#[tokio::test]
async fn get_blobs_v2_decodes_a_full_answer_in_order() {
    let (endpoint, _seen) = serve_once(blobs_v2_body(1, preset::CELLS_PER_EXT_BLOB)).await;

    let blobs = client(endpoint)
        .get_blobs_v2(&[Bytes32::repeat_byte(1)])
        .await
        .expect("a well-formed answer")
        .expect("every blob is available");

    assert_eq!(blobs.len(), 1);
    assert_eq!(blobs[0].blob.len(), preset::BYTES_PER_BLOB);
    assert!(blobs[0].blob.iter().all(|byte| *byte == 0));
    assert_eq!(blobs[0].proofs.len(), preset::CELLS_PER_EXT_BLOB);
    for (i, proof) in blobs[0].proofs.iter().enumerate() {
        assert_eq!(proof.0, [(i + 1) as u8; 48], "proof {i} out of order");
    }
}

#[tokio::test]
async fn get_blobs_v2_with_the_wrong_proof_count_is_a_decode_error() {
    let (endpoint, _seen) = serve_once(blobs_v2_body(1, preset::CELLS_PER_EXT_BLOB - 1)).await;

    let err = client(endpoint)
        .get_blobs_v2(&[Bytes32::repeat_byte(1)])
        .await
        .expect_err("a short proof list is malformed");
    assert!(matches!(err, EngineError::Decode(_)), "got {err:?}");
}

#[tokio::test]
async fn get_blobs_v2_with_a_different_length_than_requested_is_a_decode_error() {
    let (endpoint, _seen) = serve_once(blobs_v2_body(1, preset::CELLS_PER_EXT_BLOB)).await;

    let err = client(endpoint)
        .get_blobs_v2(&[Bytes32::repeat_byte(1), Bytes32::repeat_byte(2)])
        .await
        .expect_err("one blob for two hashes is malformed");
    assert!(matches!(err, EngineError::Decode(_)), "got {err:?}");
}

/// Accepts every connection, reads its request, and never answers. Returns
/// the endpoint and a count of the connections it took.
async fn serve_silently() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("an ephemeral loopback port");
    let addr = listener.local_addr().expect("the bound address");
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);

    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            // Kept open, so the client waits on an answer rather than seeing
            // the connection close.
            held.push(socket);
        }
    });

    (format!("http://{addr}"), connections)
}

/// `getPayload` is one attempt at its own timeout: a ladder of three would
/// take seconds more and open a connection per attempt.
#[tokio::test]
async fn get_payload_gives_up_after_one_attempt_at_its_own_timeout() {
    use ethlambda_engine::building::PayloadId;
    use ethlambda_engine::client::ENGINE_GET_PAYLOAD_TIMEOUT;
    use std::time::{Duration, Instant};

    for v6 in [false, true] {
        let (endpoint, connections) = serve_silently().await;
        let client = client(endpoint);
        let started = Instant::now();
        let err = if v6 {
            client.get_payload_v6(PayloadId([1; 8])).await.map(drop)
        } else {
            client.get_payload(PayloadId([1; 8])).await.map(drop)
        }
        .expect_err("the mock never answers");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, EngineError::Timeout(timeout) if timeout == ENGINE_GET_PAYLOAD_TIMEOUT),
            "v6 {v6}: {err:?}"
        );
        assert!(
            elapsed >= ENGINE_GET_PAYLOAD_TIMEOUT,
            "v6 {v6}: {elapsed:?}"
        );
        // A second attempt would add the backoff and another full timeout.
        let retry_floor = ENGINE_GET_PAYLOAD_TIMEOUT * 2 + Duration::from_millis(500);
        assert!(elapsed < retry_floor, "v6 {v6}: {elapsed:?}");
        assert_eq!(connections.load(Ordering::SeqCst), 1, "v6 {v6}");
    }
}

/// A build id counts only beside `VALID`: an execution client that names one on
/// a head it has not validated, on either version, is taken to have started
/// nothing.
#[tokio::test]
async fn a_build_id_counts_only_on_a_valid_head() {
    let state = ForkchoiceStateV1 {
        head_block_hash: ExecutionBlockHash::repeat_byte(1),
        safe_block_hash: ExecutionBlockHash::repeat_byte(2),
        finalized_block_hash: ExecutionBlockHash::repeat_byte(3),
    };
    let v3 = PayloadAttributesV3 {
        timestamp: 1,
        prev_randao: Bytes32::repeat_byte(4),
        suggested_fee_recipient: ExecutionAddress::repeat_byte(5),
        withdrawals: Vec::new(),
        parent_beacon_block_root: Bytes32::repeat_byte(6),
    };
    let v4 = PayloadAttributesV4 {
        v3: v3.clone(),
        slot_number: 1,
        target_gas_limit: 60_000_000,
    };
    for (status, started) in [
        ("VALID", true),
        ("INVALID", false),
        ("SYNCING", false),
        ("ACCEPTED", false),
        ("INVALID_BLOCK_HASH", false),
    ] {
        let answer = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"payloadStatus":{{"status":"{status}","latestValidHash":null}},"payloadId":"0x0000000000000007"}}}}"#
        );
        let (endpoint, _) = serve_once(answer.clone()).await;
        let (_, id) = client(endpoint)
            .forkchoice_updated_with_attributes(&state, &v3)
            .await
            .expect("the mock answers");
        assert_eq!(id.is_some(), started, "V3 {status}");
        let (endpoint, _) = serve_once(answer).await;
        let (_, id) = client(endpoint)
            .forkchoice_updated_v4_with_attributes(&state, &v4, None)
            .await
            .expect("the mock answers");
        assert_eq!(id.is_some(), started, "V4 {status}");
    }
}

/// Serves each connection the next of `answers`, HTTP responses written byte
/// for byte, then closes it, or holds it open if `hang`. Counts the
/// connections.
async fn serve_raw(answers: Vec<String>, hang: bool) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("an ephemeral loopback port");
    let addr = listener.local_addr().expect("the bound address");
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);

    tokio::spawn(async move {
        for answer in answers {
            let (mut socket, _) = listener.accept().await.expect("a connection");
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buffer = vec![0u8; 64 * 1024];
            let _ = socket.read(&mut buffer).await.expect("the request bytes");
            socket
                .write_all(answer.as_bytes())
                .await
                .expect("the response bytes");
            if hang {
                // Until the client gives up.
                let _ = socket.read(&mut buffer).await;
            }
        }
    });

    (format!("http://{addr}"), connections)
}

/// A 200 that promises `length` bytes and carries `body`.
fn ok_response(length: usize, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
    )
}

/// `getPayload` is asked a second time, and only a second, when the first
/// answer was cut off or does not parse: never after an answer or a timeout.
/// A body cut off is a transport failure, one that arrived whole but is not
/// JSON a decode one, and one that stalls a timeout.
#[tokio::test]
async fn get_payload_asks_again_only_for_a_lost_answer() {
    use ethlambda_engine::building::PayloadId;

    let cut = ok_response(4096, r#"{"jsonrpc":"2.0","id":1,"result":{"#);
    let html = "<html>502 Bad Gateway</html>";
    let not_json = ok_response(html.len(), html);
    let refusal = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-38001,"message":"Unknown payload"}}"#;
    let refusal = ok_response(refusal.len(), refusal);

    // The answers served, whether the connection then hangs, the error the
    // caller sees, and the connections made. A refusal served second shows
    // that the second answer is the one returned.
    let cases = [
        (vec![&cut, &refusal], false, "rpc", 2),
        (vec![&not_json, &refusal], false, "rpc", 2),
        (vec![&cut, &cut, &refusal], false, "transport", 2),
        (vec![&not_json, &not_json, &refusal], false, "decode", 2),
        (vec![&refusal, &cut], false, "rpc", 1),
        (vec![&cut, &refusal], true, "timeout", 1),
    ];
    for (answers, hang, expected, asked) in cases {
        for v6 in [false, true] {
            let answers = answers.iter().map(|answer| answer.to_string()).collect();
            let (endpoint, connections) = serve_raw(answers, hang).await;
            let client = client(endpoint);
            let err = if v6 {
                client.get_payload_v6(PayloadId([1; 8])).await.map(drop)
            } else {
                client.get_payload(PayloadId([1; 8])).await.map(drop)
            }
            .expect_err("no payload is served");

            let kind = match &err {
                EngineError::Rpc { .. } => "rpc",
                EngineError::Transport(message) => {
                    let reqwest_alone = "reading the response body: error decoding response body: ";
                    assert!(message.starts_with(reqwest_alone), "no cause: {message}");
                    "transport"
                }
                EngineError::Decode(message) => {
                    let length = format!("in a body of {} bytes", html.len());
                    assert!(message.contains(&length), "{message}");
                    "decode"
                }
                EngineError::Timeout(_) => "timeout",
                other => panic!("{other:?}"),
            };
            assert_eq!(kind, expected, "v6 {v6}: {err:?}");
            assert_eq!(
                connections.load(Ordering::SeqCst),
                asked,
                "v6 {v6}: {expected}"
            );
        }
    }
}
