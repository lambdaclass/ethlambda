//! The Engine API client: JSON-RPC over HTTP with a JWT, the retry ladder, and
//! the methods.

use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use std::time::{Duration, Instant};

use ethlambda_types::beacon::containers::{deneb, gloas};
use ethlambda_types::beacon::primitives::{Bytes32, Root};
use ethlambda_types::text::one_line;
use serde_json::json;
use tracing::{debug, info, warn};

use crate::auth::JwtSecret;
use crate::error::EngineError;
use crate::types::{
    BlobAndProofV2, BlobAndProofV2Json, ClientVersionV1, CustodyColumns, ExecutionPayloadV3,
    ExecutionPayloadV4, ForkchoiceStateV1, ForkchoiceUpdatedResponse, PayloadStatusV1, data,
    decode_blobs_v2,
};

/// Per-attempt timeout.
///
/// The specification's own value for `engine_newPayload` and
/// `engine_forkchoiceUpdated`. It is a ceiling, not a target: a healthy
/// `newPayload` on mainnet answers in 50-500 ms.
pub const ENGINE_TIMEOUT: Duration = Duration::from_secs(8);

/// Per-attempt timeout for `engine_newPayloadV5`, the value `amsterdam.md`
/// gives that method. Tighter than [`ENGINE_TIMEOUT`], which stays the default
/// for the older methods.
pub const ENGINE_NEW_PAYLOAD_V5_TIMEOUT: Duration = Duration::from_secs(6);

/// Per-attempt timeout for `engine_getBlobsV2`, the value `osaka.md` gives that
/// method.
pub const ENGINE_GET_BLOBS_TIMEOUT: Duration = Duration::from_secs(1);

/// Timeout for `engine_getPayloadV5` and `engine_getPayloadV6`, which get no
/// retry ladder.
///
/// execution-apis #958 (merged 2026-10-26) dropped `getPayload`'s timeout: the
/// method "MUST respond immediately", and the consensus client "MAY abort such
/// a call at its own discretion". One second is the timeout the
/// specification named before that change.
///
/// No ladder, unlike every other method: the payload is due at the start of
/// the slot, so an answer a ladder could still get (seconds later) is one the
/// block cannot use. Only an answer lost on its way is asked for once more, at
/// once (`EngineClient::collect_build`). An execution client may have stopped
/// the build once it served the call; it then answers that it knows no such
/// payload, and the caller is where it would have been.
pub const ENGINE_GET_PAYLOAD_TIMEOUT: Duration = Duration::from_secs(1);

/// How many times one call is attempted before it is given up on, for every
/// method but `getPayload` (see [`ENGINE_GET_PAYLOAD_TIMEOUT`]).
///
/// Three, not the ten `ethlambda-p2p` uses for a peer fetch. Those are different
/// numbers measuring different things: a peer ladder is bounded by a millisecond
/// backoff and a per-request timeout of its own, while every attempt here can
/// cost [`ENGINE_TIMEOUT`], and the import cascade awaits it inline. Three
/// attempts bound one block's worst case at about twenty-five seconds of a
/// stalled actor; ten would bound it at roughly twenty mainnet slots.
///
/// An execution client that has not answered three calls at this timeout is not
/// going to answer a fourth.
pub const ENGINE_MAX_ATTEMPTS: u32 = 3;

/// First backoff between attempts, doubling thereafter.
///
/// Not the peer ladder's few milliseconds. That value is sized for a LAN round
/// trip to another node; an execution client that just failed a call is busy,
/// and asking again a few milliseconds later only makes it busier.
pub const ENGINE_INITIAL_BACKOFF: Duration = Duration::from_millis(500);

const BACKOFF_MULTIPLIER: u32 = 2;

/// The most of an answer that is read. The timeouts above bound how long a body
/// may take, not how much of it arrives in that time.
///
/// Far above the largest one, a `getPayload` answer: a payload that fits
/// gossip's 10 MiB is at most about 20 MiB as hex, and each blob about 270 KB
/// with its cell proofs, so some 400 of them fit beside it, where blob schedules
/// run at a few dozen.
const MAX_ANSWER_BYTES: usize = 128 * 1024 * 1024;

/// The most of an execution client's own error message that is kept.
const MAX_ERROR_MESSAGE: usize = 1024;

/// `err` and every error under it, joined by `": "`. reqwest's own message
/// names only its kind ("error decoding response body"); what happened to the
/// connection is in the sources.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut chain = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        chain.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    chain
}

/// `response`'s whole body, or an error as soon as it would pass `limit`.
///
/// A body cut off, or stalled past `timeout`, is no answer at all, so it is an
/// [`EngineError::Transport`] or [`EngineError::Timeout`] and never the
/// [`EngineError::Decode`] of an answer that arrived malformed.
async fn read_answer(
    mut response: reqwest::Response,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<u8>, EngineError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        if err.is_timeout() {
            EngineError::Timeout(timeout)
        } else {
            EngineError::Transport(format!("reading the response body: {}", error_chain(&err)))
        }
    })? {
        if chunk.len() > limit - body.len() {
            return Err(EngineError::Decode(format!(
                "the execution client answered with more than {limit} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A connection to one execution client's Engine API.
#[derive(Debug, Clone)]
pub struct EngineClient {
    http: reqwest::Client,
    endpoint: String,
    secret: JwtSecret,
    /// What the most recent call learned about the execution client's
    /// reachability, shared by every clone of the client.
    connectivity: Arc<AtomicU8>,
}

/// [`EngineClient::connectivity`]: no call has finished yet.
const CONNECTIVITY_UNKNOWN: u8 = 0;
/// The last call got an answer, a JSON-RPC error included.
const CONNECTIVITY_ONLINE: u8 = 1;
/// The last call got no answer: it could not connect, timed out, or was cut off.
const CONNECTIVITY_OFFLINE: u8 = 2;

impl EngineClient {
    pub fn new(endpoint: String, secret: JwtSecret) -> Result<Self, EngineError> {
        let http = reqwest::Client::builder()
            // rustls, not whatever backend reqwest's unified features pick (#944).
            .use_rustls_tls()
            .timeout(ENGINE_TIMEOUT)
            .build()
            .map_err(|err| EngineError::Transport(err.to_string()))?;
        Ok(Self {
            http,
            endpoint,
            secret,
            connectivity: Arc::new(AtomicU8::new(CONNECTIVITY_UNKNOWN)),
        })
    }

    /// Whether the execution client failed to answer the most recent call
    /// any clone of this client made: it could not be reached, or did not
    /// answer in time. An answer of any kind, a JSON-RPC error included, is
    /// the client being online; so is not having called it yet.
    ///
    /// What the Beacon API reports as `el_offline`. The chain actor calls
    /// the execution client at least once a slot, so the answer is current to
    /// within about a slot.
    pub fn is_offline(&self) -> bool {
        self.connectivity.load(Ordering::Acquire) == CONNECTIVITY_OFFLINE
    }

    /// The endpoint this client posts to, for a startup log line.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// `engine_newPayloadV4`.
    ///
    /// Osaka's `newPayload`: Osaka adds no version of its own, and V5 is
    /// Amsterdam's. The four parameters are the payload, the versioned hashes
    /// the block's blob commitments imply, the parent beacon block root, and the
    /// EIP-7685 execution requests list.
    pub async fn new_payload(
        &self,
        payload: &deneb::ExecutionPayload,
        versioned_hashes: &[Bytes32],
        parent_beacon_block_root: Root,
        execution_requests: &[Vec<u8>],
    ) -> Result<PayloadStatusV1, EngineError> {
        let params = new_payload_v4_params(
            payload,
            versioned_hashes,
            parent_beacon_block_root,
            execution_requests,
        );
        self.call("engine_newPayloadV4", params).await
    }

    /// `engine_newPayloadV5`: Amsterdam's `newPayload`, which gloas asks about
    /// a revealed execution payload envelope.
    ///
    /// The parameters are the same four as V4's, with the payload as
    /// `ExecutionPayloadV4` (adding `blockAccessList` and `slotNumber`). The
    /// response is V4's. An execution client answers `-38005` when the
    /// payload's timestamp is not Amsterdam's, which surfaces as
    /// [`EngineError::Rpc`] and is not retried.
    pub async fn new_payload_v5(
        &self,
        payload: &gloas::ExecutionPayload,
        versioned_hashes: &[Bytes32],
        parent_beacon_block_root: Root,
        execution_requests: &[Vec<u8>],
    ) -> Result<PayloadStatusV1, EngineError> {
        let params = new_payload_v5_params(
            payload,
            versioned_hashes,
            parent_beacon_block_root,
            execution_requests,
        );
        self.call_with_timeout("engine_newPayloadV5", params, ENGINE_NEW_PAYLOAD_V5_TIMEOUT)
            .await
    }

    /// `engine_forkchoiceUpdatedV3`, always with a `null` `payloadAttributes`.
    ///
    /// The head update, which never asks an execution client to start
    /// building: a build goes through
    /// [`Self::forkchoice_updated_with_attributes`]. That also keeps this call
    /// outside the fork-scheduling rules attached to
    /// `payloadAttributes.timestamp`.
    pub async fn forkchoice_updated(
        &self,
        state: &ForkchoiceStateV1,
    ) -> Result<PayloadStatusV1, EngineError> {
        let params = json!([state, serde_json::Value::Null]);
        let response = self
            .call::<ForkchoiceUpdatedResponse>("engine_forkchoiceUpdatedV3", params)
            .await?;
        Ok(response.payload_status)
    }

    /// `engine_forkchoiceUpdatedV4`: Amsterdam's fork choice notification, with
    /// a `null` `payloadAttributes` and the consensus client's custody set.
    ///
    /// The head update, which never asks for a build: a build goes through
    /// [`Self::forkchoice_updated_v4_with_attributes`]. `custody_columns` of
    /// `None` sends `null`, meaning the consensus client provides no custody.
    /// The response is V3's.
    pub async fn forkchoice_updated_v4(
        &self,
        state: &ForkchoiceStateV1,
        custody_columns: Option<CustodyColumns>,
    ) -> Result<PayloadStatusV1, EngineError> {
        let params = forkchoice_updated_v4_params(state, custody_columns);
        let response = self
            .call::<ForkchoiceUpdatedResponse>("engine_forkchoiceUpdatedV4", params)
            .await?;
        Ok(response.payload_status)
    }

    /// `engine_forkchoiceUpdatedV3` with `payloadAttributes`: the same fork
    /// choice notification, plus a request to start building a payload on the
    /// head for the slot the attributes describe.
    ///
    /// Returns the head's status and the build process's id; the id is `None`
    /// when the execution client declined to build, or called the head anything
    /// but `VALID` ([`ForkchoiceUpdatedResponse::started_build`]).
    pub async fn forkchoice_updated_with_attributes(
        &self,
        state: &ForkchoiceStateV1,
        attributes: &crate::building::PayloadAttributesV3,
    ) -> Result<(PayloadStatusV1, Option<crate::building::PayloadId>), EngineError> {
        let params = json!([state, attributes]);
        let response = self
            .call::<ForkchoiceUpdatedResponse>("engine_forkchoiceUpdatedV3", params)
            .await?;
        Ok(response.started_build())
    }

    /// `engine_getPayloadV5`: the payload a build process has assembled so
    /// far, with its blobs bundle and execution requests.
    ///
    /// Asked as [`Self::collect_build`] says.
    pub async fn get_payload(
        &self,
        payload_id: crate::building::PayloadId,
    ) -> Result<crate::building::BuiltPayload, EngineError> {
        let response: crate::building::GetPayloadV5Response = self
            .collect_build("engine_getPayloadV5", payload_id)
            .await?;
        response.try_into()
    }

    /// `engine_forkchoiceUpdatedV4` with `payloadAttributes`: Amsterdam's fork
    /// choice notification plus a request to build a payload for the slot the
    /// attributes name, with the consensus client's custody set.
    ///
    /// Returns the head's status and the build process's id; the id is `None`
    /// when the execution client declined to build, or called the head anything
    /// but `VALID` ([`ForkchoiceUpdatedResponse::started_build`]).
    pub async fn forkchoice_updated_v4_with_attributes(
        &self,
        state: &ForkchoiceStateV1,
        attributes: &crate::building::PayloadAttributesV4,
        custody_columns: Option<CustodyColumns>,
    ) -> Result<(PayloadStatusV1, Option<crate::building::PayloadId>), EngineError> {
        let params = json!([state, attributes, custody_columns]);
        let response = self
            .call::<ForkchoiceUpdatedResponse>("engine_forkchoiceUpdatedV4", params)
            .await?;
        Ok(response.started_build())
    }

    /// `engine_getPayloadV6`: [`Self::get_payload`] for Amsterdam, answering
    /// with `ExecutionPayloadV4` (`blockAccessList` and `slotNumber` included).
    ///
    /// Asked as [`Self::collect_build`] says, like V5: the one-second timeout
    /// is kept until execution clients' gloas build times are known.
    pub async fn get_payload_v6(
        &self,
        payload_id: crate::building::PayloadId,
    ) -> Result<crate::building::BuiltGloasPayload, EngineError> {
        let response: crate::building::GetPayloadV6Response = self
            .collect_build("engine_getPayloadV6", payload_id)
            .await?;
        response.try_into()
    }

    /// `engine_getBlobsV2`: every blob named by `versioned_hashes`, in order,
    /// with its cell proofs, or `None` when the execution client is missing
    /// any of them.
    ///
    /// One attempt, bounded by [`ENGINE_GET_BLOBS_TIMEOUT`], and deliberately
    /// not through the retry ladder: this call races the gossip delivery of the
    /// same data columns, and a retry after the ladder's first backoff would
    /// land after that race is lost. A failure leaves the block to gossip and
    /// peers, which is where it was anyway.
    ///
    /// An answer that is not shaped as the specification requires (wrong
    /// length, blob size or proof count, or a `null` element) is a
    /// [`EngineError::Decode`].
    pub async fn get_blobs_v2(
        &self,
        versioned_hashes: &[Bytes32],
    ) -> Result<Option<Vec<BlobAndProofV2>>, EngineError> {
        let hashes: Vec<String> = versioned_hashes
            .iter()
            .map(|hash| data(hash.as_slice()))
            .collect();
        let result: Option<Vec<Option<BlobAndProofV2Json>>> = self
            .call_once(
                "engine_getBlobsV2",
                &json!([hashes]),
                ENGINE_GET_BLOBS_TIMEOUT,
            )
            .await?;
        decode_blobs_v2(result, versioned_hashes.len())
    }

    /// `engine_exchangeCapabilities`. Returns what the execution client says it
    /// supports.
    pub async fn exchange_capabilities(&self, ours: &[&str]) -> Result<Vec<String>, EngineError> {
        self.call("engine_exchangeCapabilities", json!([ours]))
            .await
    }

    /// `engine_getClientVersionV1`.
    pub async fn client_version(
        &self,
        ours: &ClientVersionV1,
    ) -> Result<Vec<ClientVersionV1>, EngineError> {
        self.call("engine_getClientVersionV1", json!([ours])).await
    }

    /// Runs the startup handshake, logging what the execution client is and
    /// warning about any method this client needs that it does not advertise.
    ///
    /// `gloas_scheduled` says whether the network's fork schedule includes
    /// gloas, which is what makes `engine_newPayloadV5` a needed method.
    ///
    /// Warns rather than refuses: an execution client that under-reports its
    /// capabilities still works, and refusing to start over a handshake would
    /// turn a cosmetic mismatch into an outage.
    pub async fn handshake(
        &self,
        ours: &ClientVersionV1,
        gloas_scheduled: bool,
    ) -> Result<(), EngineError> {
        let theirs = self
            .exchange_capabilities(crate::ETHLAMBDA_ENGINE_CAPABILITIES)
            .await?;
        for required in ["engine_newPayloadV4", "engine_forkchoiceUpdatedV3"] {
            if !theirs.iter().any(|method| method == required) {
                warn!(
                    method = required,
                    "The execution client does not advertise a method this node needs"
                );
            }
        }
        // Kept out of the list above: these are only called from gloas on, so a
        // network that does not schedule gloas never needs it, and an
        // execution client that predates Amsterdam is right not to offer it.
        if gloas_scheduled {
            for required in [
                "engine_newPayloadV5",
                "engine_forkchoiceUpdatedV4",
                "engine_getPayloadV6",
            ] {
                if !theirs.iter().any(|method| method == required) {
                    warn!(
                        method = required,
                        "The execution client does not advertise a method this node needs from gloas on"
                    );
                }
            }
        }
        match self.client_version(ours).await {
            Ok(versions) => {
                for version in versions {
                    debug!(
                        code = %version.code,
                        name = %version.name,
                        version = %version.version,
                        commit = %version.commit,
                        "Execution client"
                    );
                }
            }
            // Optional by the specification's own word ("SHOULD support").
            Err(err) => debug!(%err, "The execution client did not report its version"),
        }
        Ok(())
    }

    /// One JSON-RPC call, retried up to [`ENGINE_MAX_ATTEMPTS`] times.
    ///
    /// Only failures to get an answer are retried. An [`EngineError::Rpc`] is
    /// the execution client answering: with a refusal, but an answer, so asking
    /// again would get the same refusal and burn the ladder for nothing.
    ///
    /// After the last attempt this returns `Err`, and the caller must not import
    /// the block: `optimistic-sync.md` requires exactly that, and the caller may
    /// queue the block for later. It is worth being explicit that nothing here
    /// re-drives a given-up call, so a persistently unreachable execution client
    /// parks the follower's head behind the first block it could not ask about.
    /// That is a known and accepted limitation of this phase; the fix is a
    /// tick-driven re-drive of the pending set.
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<T, EngineError> {
        self.call_with_timeout(method, params, ENGINE_TIMEOUT).await
    }

    /// [`Self::call`] with a per-attempt `timeout` of the method's own.
    async fn call_with_timeout<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<T, EngineError> {
        self.call_with_attempts(method, params, timeout, ENGINE_MAX_ATTEMPTS)
            .await
    }

    /// One `getPayload` attempt, and a second at once if the first one's answer
    /// was lost: a connection that failed, an HTTP error status, or a body that
    /// does not parse. Both fit in one [`ENGINE_GET_PAYLOAD_TIMEOUT`].
    ///
    /// The build is then most likely still there, and asking for it again costs
    /// a round trip where a new build costs a whole build window. Not after an
    /// [`EngineError::Rpc`], which is an answer, nor after a timeout: the method
    /// must answer at once, and the slot cannot spare another second.
    async fn collect_build<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        payload_id: crate::building::PayloadId,
    ) -> Result<T, EngineError> {
        let started = Instant::now();
        let ask = |timeout| self.call_with_attempts(method, json!([payload_id]), timeout, 1);
        let first = ask(ENGINE_GET_PAYLOAD_TIMEOUT).await;
        let left = ENGINE_GET_PAYLOAD_TIMEOUT.saturating_sub(started.elapsed());
        match first {
            Err(EngineError::Transport(_) | EngineError::Decode(_)) if !left.is_zero() => {
                info!(method, "No usable answer; asking for the same build again");
                ask(left).await
            }
            outcome => outcome,
        }
    }

    /// [`Self::call_with_timeout`], attempted at most `attempts` times.
    async fn call_with_attempts<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
        attempts: u32,
    ) -> Result<T, EngineError> {
        let mut backoff = ENGINE_INITIAL_BACKOFF;
        let mut last = EngineError::Transport("no attempt was made".to_string());

        for attempt in 1..=attempts {
            let outcome = self.call_once(method, &params, timeout).await;
            self.record_connectivity(&outcome);
            match outcome {
                Ok(value) => return Ok(value),
                // An answer, not a failure to get one. Do not retry.
                Err(err @ EngineError::Rpc { .. }) => return Err(err),
                Err(err) => {
                    warn!(method, attempt, %err, "Engine call failed");
                    last = err;
                }
            }
            if attempt < attempts {
                tokio::time::sleep(backoff).await;
                backoff *= BACKOFF_MULTIPLIER;
            }
        }

        Err(last)
    }

    /// Record whether `outcome` came from an execution client that answered.
    /// A failure that never reached it (signing the token) says nothing
    /// either way and leaves the record alone.
    fn record_connectivity<T>(&self, outcome: &Result<T, EngineError>) {
        let state = match outcome {
            Err(EngineError::Transport(_) | EngineError::Timeout(_)) => CONNECTIVITY_OFFLINE,
            Ok(_) | Err(EngineError::Rpc { .. } | EngineError::Decode(_)) => CONNECTIVITY_ONLINE,
            Err(EngineError::Jwt(_) | EngineError::EnvelopeMismatch(_)) => return,
        };
        self.connectivity.store(state, Ordering::Release);
    }

    async fn call_once<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: &serde_json::Value,
        timeout: Duration,
    ) -> Result<T, EngineError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });

        let response = self
            .http
            .post(&self.endpoint)
            .bearer_auth(self.secret.token())
            .timeout(timeout)
            .json(&body)
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    EngineError::Timeout(timeout)
                } else {
                    EngineError::Transport(error_chain(&err))
                }
            })?;

        // Check the status before parsing. A rejected JWT answers 401 with a
        // body that is not a JSON-RPC envelope, and a reverse proxy in front of
        // the execution client can answer 5xx with HTML; parsing either first
        // turns a precise, actionable failure into an opaque decode error.
        // Transport rather than a terminal error, so an execution client that
        // is merely still starting up gets the rest of the ladder.
        let status = response.status();
        if !status.is_success() {
            return Err(EngineError::Transport(format!(
                "the execution client answered HTTP {status}"
            )));
        }

        let body = read_answer(response, MAX_ANSWER_BYTES, timeout).await?;
        let envelope: serde_json::Value = serde_json::from_slice(&body).map_err(|err| {
            EngineError::Decode(format!("{err} (in a body of {} bytes)", body.len()))
        })?;
        drop(body);

        if let Some(error) = envelope.get("error") {
            return Err(EngineError::Rpc {
                code: error
                    .get("code")
                    .and_then(|code| code.as_i64())
                    .unwrap_or(0),
                // Logged, so on one line and with no terminal escape in it.
                message: one_line(
                    error
                        .get("message")
                        .and_then(|message| message.as_str())
                        .unwrap_or("(no message)"),
                    MAX_ERROR_MESSAGE,
                ),
            });
        }

        let result = envelope.get("result").ok_or_else(|| {
            EngineError::Decode("response carried neither result nor error".to_string())
        })?;

        serde_json::from_value(result.clone()).map_err(|err| EngineError::Decode(err.to_string()))
    }
}

/// The four positional parameters of `engine_newPayloadV4`.
fn new_payload_v4_params(
    payload: &deneb::ExecutionPayload,
    versioned_hashes: &[Bytes32],
    parent_beacon_block_root: Root,
    execution_requests: &[Vec<u8>],
) -> serde_json::Value {
    let hashes: Vec<String> = versioned_hashes.iter().map(|hash| data(&hash.0)).collect();
    let requests: Vec<String> = execution_requests
        .iter()
        .map(|request| data(request))
        .collect();
    json!([
        ExecutionPayloadV3(payload),
        hashes,
        data(&parent_beacon_block_root.0),
        requests,
    ])
}

/// The four positional parameters of `engine_newPayloadV5`; see
/// [`new_payload_v4_params`].
fn new_payload_v5_params(
    payload: &gloas::ExecutionPayload,
    versioned_hashes: &[Bytes32],
    parent_beacon_block_root: Root,
    execution_requests: &[Vec<u8>],
) -> serde_json::Value {
    let hashes: Vec<String> = versioned_hashes.iter().map(|hash| data(&hash.0)).collect();
    let requests: Vec<String> = execution_requests
        .iter()
        .map(|request| data(request))
        .collect();
    json!([
        ExecutionPayloadV4(payload),
        hashes,
        data(&parent_beacon_block_root.0),
        requests,
    ])
}

/// The three positional parameters of `engine_forkchoiceUpdatedV4`: the state,
/// a `null` `payloadAttributes`, and the custody bitmap or `null`.
fn forkchoice_updated_v4_params(
    state: &ForkchoiceStateV1,
    custody_columns: Option<CustodyColumns>,
) -> serde_json::Value {
    json!([state, serde_json::Value::Null, custody_columns])
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::primitives::ExecutionBlockHash;

    use super::*;

    fn state() -> ForkchoiceStateV1 {
        ForkchoiceStateV1 {
            head_block_hash: ExecutionBlockHash::repeat_byte(1),
            safe_block_hash: ExecutionBlockHash::repeat_byte(2),
            finalized_block_hash: ExecutionBlockHash::repeat_byte(3),
        }
    }

    #[test]
    fn forkchoice_updated_v4_params_are_state_null_and_bitmap() {
        let columns = CustodyColumns::from_indices([0, 9]);
        let params = forkchoice_updated_v4_params(&state(), columns);
        let params = params.as_array().expect("an array of params");
        assert_eq!(params.len(), 3);
        assert!(params[0].get("headBlockHash").is_some());
        assert!(params[1].is_null());
        assert_eq!(params[2], "0x01020000000000000000000000000000");
    }

    /// The endpoint of an execution client that answers each request with
    /// `body`, one connection each.
    async fn answering(body: String) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request).await;
                let length = body.len();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n"
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        endpoint
    }

    /// An answer is read up to its limit and refused past it.
    #[tokio::test]
    async fn an_answer_past_the_limit_is_refused() {
        let endpoint = answering("x".repeat(100_000)).await;
        let get = || async { reqwest::get(&endpoint).await.unwrap() };
        let whole = read_answer(get().await, 100_000, ENGINE_TIMEOUT)
            .await
            .expect("within it");
        assert_eq!(whole.len(), 100_000);
        let refused = read_answer(get().await, 99_999, ENGINE_TIMEOUT).await;
        assert!(
            matches!(refused, Err(EngineError::Decode(_))),
            "{refused:?}"
        );
    }

    /// The execution client's error message is kept to one line of the log, with
    /// no terminal escape in it, and cut short.
    #[tokio::test]
    async fn an_error_message_is_kept_on_one_line() {
        let long = "z".repeat(5_000);
        let message = format!("unknown payload\r\n\x1b[2J{long}");
        let answer = json!({ "error": { "code": -38001, "message": message } });
        let endpoint = answering(answer.to_string()).await;
        let client = EngineClient::new(endpoint, JwtSecret::new([7; 32])).unwrap();
        let refused = client.exchange_capabilities(&[]).await;
        let Err(EngineError::Rpc { code, message }) = refused else {
            panic!("an rpc error: {refused:?}");
        };
        assert_eq!(code, -38001);
        assert!(
            message.starts_with(r"unknown payload\r\n\u{1b}[2Jzzz"),
            "{message}"
        );
        assert_eq!(message.len(), MAX_ERROR_MESSAGE);
    }

    /// A client that has made no call is not offline; one whose last call
    /// could not connect is, and every clone sees it.
    #[tokio::test]
    async fn an_unreachable_execution_client_reads_as_offline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let client = EngineClient::new(endpoint, JwtSecret::new([7; 32])).unwrap();
        let clone = client.clone();
        assert!(!client.is_offline(), "no call made yet");
        assert!(client.exchange_capabilities(&[]).await.is_err());
        assert!(client.is_offline());
        assert!(clone.is_offline());
    }

    #[test]
    fn forkchoice_updated_v4_without_custody_sends_a_third_null() {
        let params = forkchoice_updated_v4_params(&state(), None);
        let params = params.as_array().expect("an array of params");
        assert_eq!(params.len(), 3);
        assert!(params[2].is_null());
    }
}
