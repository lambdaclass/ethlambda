//! The Engine API client: its two transports, the HTTP retry ladder, and the
//! methods.
//!
//! [`EngineClient`] is one type whichever way it reaches the execution client,
//! so the chain actor and the Beacon API handlers that hold one never learn
//! which. Over HTTP it speaks JSON-RPC with a JWT; with the `include-ethrex`
//! feature it can instead call an embedded ethrex's handlers directly (see
//! [`crate::in_process`]).

use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use std::time::Duration;

use ethlambda_types::beacon::containers::{deneb, gloas};
use ethlambda_types::beacon::primitives::{Bytes32, Root};
use serde_json::json;
use tracing::{debug, warn};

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

/// Timeout for `engine_getPayloadV5` and `engine_getPayloadV6`, which get this
/// one attempt and no retry.
///
/// execution-apis #958 (merged 2026-10-26) dropped `getPayload`'s timeout: the
/// method "MUST respond immediately", and the consensus client "MAY abort such
/// a call at its own discretion". One second is the timeout the
/// specification named before that change.
///
/// Not retried, unlike every other method: the payload is due at the start of
/// the slot, so an answer a retry ladder could still get (seconds later) is
/// one the block cannot use, and an execution client may stop the build
/// process once it has served the call, so a retry after a lost answer can
/// find the payload gone.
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

pub(crate) const BACKOFF_MULTIPLIER: u32 = 2;

/// A connection to one execution client's Engine API.
#[derive(Debug, Clone)]
pub struct EngineClient {
    transport: Transport,
}

/// How an [`EngineClient`] reaches its execution client.
#[derive(Debug, Clone)]
enum Transport {
    /// JSON-RPC over HTTP to a separate process, authenticated by JWT.
    Http(HttpTransport),
    /// Direct calls into an ethrex embedded in this process.
    ///
    /// Behind an `Arc` because ethrex's RPC context is several times the size
    /// of the HTTP variant, and every Beacon API request clones the client.
    #[cfg(feature = "include-ethrex")]
    InProcess(std::sync::Arc<crate::in_process::InProcessEngine>),
}

#[derive(Debug, Clone)]
struct HttpTransport {
    http: reqwest::Client,
    endpoint: String,
    secret: JwtSecret,
    /// What the most recent call learned about the execution client's
    /// reachability, shared by every clone of the client.
    connectivity: Arc<AtomicU8>,
}

/// [`HttpTransport::connectivity`]: no call has finished yet.
const CONNECTIVITY_UNKNOWN: u8 = 0;
/// The last call got an answer, a JSON-RPC error included.
const CONNECTIVITY_ONLINE: u8 = 1;
/// The last call got no answer: it could not connect, or timed out.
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
            transport: Transport::Http(HttpTransport {
                http,
                endpoint,
                secret,
                connectivity: Arc::new(AtomicU8::new(CONNECTIVITY_UNKNOWN)),
            }),
        })
    }

    /// Whether the execution client failed to answer the most recent call
    /// any clone of this client made: it could not be reached, or did not
    /// answer in time. An answer of any kind, a JSON-RPC error included, is
    /// the client being online; so is not having called it yet.
    ///
    /// What the Beacon API reports as `el_offline`. The chain actor calls
    /// the execution client at least once a slot, so the answer is current to
    /// within about a slot. An embedded client is never offline.
    pub fn is_offline(&self) -> bool {
        match &self.transport {
            Transport::Http(http) => {
                http.connectivity.load(Ordering::Acquire) == CONNECTIVITY_OFFLINE
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(_) => false,
        }
    }

    /// A client for an ethrex running in this process, driven through the
    /// node's own RPC context instead of its authenticated RPC port.
    ///
    /// `shutdown` is the token the node's shutdown cancels: from then on every
    /// call is refused, and one still running is cancelled.
    #[cfg(feature = "include-ethrex")]
    pub fn in_process(
        context: ethrex_rpc::RpcApiContext,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Self {
        Self {
            transport: Transport::InProcess(std::sync::Arc::new(
                crate::in_process::InProcessEngine::new(context, shutdown),
            )),
        }
    }

    /// The endpoint this client posts to, for a startup log line. `None` for an
    /// embedded execution client, which has no endpoint.
    pub fn endpoint(&self) -> Option<&str> {
        match &self.transport {
            Transport::Http(http) => Some(&http.endpoint),
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(_) => None,
        }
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
        match &self.transport {
            Transport::Http(http) => {
                let params = new_payload_v4_params(
                    payload,
                    versioned_hashes,
                    parent_beacon_block_root,
                    execution_requests,
                );
                http.call("engine_newPayloadV4", params).await
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => {
                engine
                    .new_payload(
                        payload,
                        versioned_hashes,
                        parent_beacon_block_root,
                        execution_requests,
                    )
                    .await
            }
        }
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
        match &self.transport {
            Transport::Http(http) => {
                let params = new_payload_v5_params(
                    payload,
                    versioned_hashes,
                    parent_beacon_block_root,
                    execution_requests,
                );
                http.call_with_timeout("engine_newPayloadV5", params, ENGINE_NEW_PAYLOAD_V5_TIMEOUT)
                    .await
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => {
                engine
                    .new_payload_v5(
                        payload,
                        versioned_hashes,
                        parent_beacon_block_root,
                        execution_requests,
                    )
                    .await
            }
        }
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
        let response = match &self.transport {
            Transport::Http(http) => {
                let params = json!([state, serde_json::Value::Null]);
                http.call::<ForkchoiceUpdatedResponse>("engine_forkchoiceUpdatedV3", params)
                    .await?
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => engine.forkchoice_updated(state, None).await?,
        };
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
        let response = match &self.transport {
            Transport::Http(http) => {
                let params = forkchoice_updated_v4_params(state, custody_columns);
                http.call::<ForkchoiceUpdatedResponse>("engine_forkchoiceUpdatedV4", params)
                    .await?
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => {
                engine
                    .forkchoice_updated_v4(state, None, custody_columns)
                    .await?
            }
        };
        Ok(response.payload_status)
    }

    /// `engine_forkchoiceUpdatedV3` with `payloadAttributes`: the same fork
    /// choice notification, plus a request to start building a payload on the
    /// head for the slot the attributes describe.
    ///
    /// Returns the head's status and the build process's id; the id is `None`
    /// when the execution client declined to build.
    pub async fn forkchoice_updated_with_attributes(
        &self,
        state: &ForkchoiceStateV1,
        attributes: &crate::building::PayloadAttributesV3,
    ) -> Result<(PayloadStatusV1, Option<crate::building::PayloadId>), EngineError> {
        let response = match &self.transport {
            Transport::Http(http) => {
                let params = json!([state, attributes]);
                http.call::<ForkchoiceUpdatedResponse>("engine_forkchoiceUpdatedV3", params)
                    .await?
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => {
                engine.forkchoice_updated(state, Some(attributes)).await?
            }
        };
        Ok((response.payload_status, response.payload_id))
    }

    /// `engine_getPayloadV5`: the payload a build process has assembled so
    /// far, with its blobs bundle and execution requests.
    ///
    /// One attempt at [`ENGINE_GET_PAYLOAD_TIMEOUT`], never retried, over either
    /// transport; see there for why.
    pub async fn get_payload(
        &self,
        payload_id: crate::building::PayloadId,
    ) -> Result<crate::building::BuiltPayload, EngineError> {
        let response: crate::building::GetPayloadV5Response = match &self.transport {
            Transport::Http(http) => {
                let params = json!([payload_id]);
                http.call_with_attempts(
                    "engine_getPayloadV5",
                    params,
                    ENGINE_GET_PAYLOAD_TIMEOUT,
                    1,
                )
                .await?
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => engine.get_payload(payload_id).await?,
        };
        response.try_into()
    }

    /// `engine_forkchoiceUpdatedV4` with `payloadAttributes`: Amsterdam's fork
    /// choice notification plus a request to build a payload for the slot the
    /// attributes name, with the consensus client's custody set.
    ///
    /// Returns the head's status and the build process's id; the id is `None`
    /// when the execution client declined to build.
    pub async fn forkchoice_updated_v4_with_attributes(
        &self,
        state: &ForkchoiceStateV1,
        attributes: &crate::building::PayloadAttributesV4,
        custody_columns: Option<CustodyColumns>,
    ) -> Result<(PayloadStatusV1, Option<crate::building::PayloadId>), EngineError> {
        let response = match &self.transport {
            Transport::Http(http) => {
                let params = json!([state, attributes, custody_columns]);
                http.call::<ForkchoiceUpdatedResponse>("engine_forkchoiceUpdatedV4", params)
                    .await?
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => {
                engine
                    .forkchoice_updated_v4(state, Some(attributes), custody_columns)
                    .await?
            }
        };
        Ok((response.payload_status, response.payload_id))
    }

    /// `engine_getPayloadV6`: [`Self::get_payload`] for Amsterdam, answering
    /// with `ExecutionPayloadV4` (`blockAccessList` and `slotNumber` included).
    ///
    /// One attempt at [`ENGINE_GET_PAYLOAD_TIMEOUT`], like V5: the second is
    /// kept until execution clients' gloas build times are known.
    pub async fn get_payload_v6(
        &self,
        payload_id: crate::building::PayloadId,
    ) -> Result<crate::building::BuiltGloasPayload, EngineError> {
        let response: crate::building::GetPayloadV6Response = match &self.transport {
            Transport::Http(http) => {
                let params = json!([payload_id]);
                http.call_with_attempts(
                    "engine_getPayloadV6",
                    params,
                    ENGINE_GET_PAYLOAD_TIMEOUT,
                    1,
                )
                .await?
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => engine.get_payload_v6(payload_id).await?,
        };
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
    /// [`EngineError::Decode`], over either transport.
    pub async fn get_blobs_v2(
        &self,
        versioned_hashes: &[Bytes32],
    ) -> Result<Option<Vec<BlobAndProofV2>>, EngineError> {
        let result: Option<Vec<Option<BlobAndProofV2Json>>> = match &self.transport {
            Transport::Http(http) => {
                let hashes: Vec<String> = versioned_hashes
                    .iter()
                    .map(|hash| data(hash.as_slice()))
                    .collect();
                http.call_once(
                    "engine_getBlobsV2",
                    &json!([hashes]),
                    ENGINE_GET_BLOBS_TIMEOUT,
                )
                .await?
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => engine.get_blobs_v2(versioned_hashes).await?,
        };
        decode_blobs_v2(result, versioned_hashes.len())
    }

    /// `engine_exchangeCapabilities`. Returns what the execution client says it
    /// supports.
    pub async fn exchange_capabilities(&self, ours: &[&str]) -> Result<Vec<String>, EngineError> {
        match &self.transport {
            Transport::Http(http) => {
                http.call("engine_exchangeCapabilities", json!([ours]))
                    .await
            }
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => engine.exchange_capabilities(ours).await,
        }
    }

    /// `engine_getClientVersionV1`.
    pub async fn client_version(
        &self,
        ours: &ClientVersionV1,
    ) -> Result<Vec<ClientVersionV1>, EngineError> {
        match &self.transport {
            Transport::Http(http) => http.call("engine_getClientVersionV1", json!([ours])).await,
            #[cfg(feature = "include-ethrex")]
            Transport::InProcess(engine) => engine.client_version(ours).await,
        }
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
}

impl HttpTransport {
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

        // The body is read whole first, then parsed, so the two failures stay
        // apart. reqwest's `json` reports both as "error decoding response
        // body": a connection cut or reset under the body (seen through a
        // proxy, on a fresh connection, a millisecond after the execution
        // client logged its answer) read as a malformed answer, when no
        // answer arrived at all.
        let body = response
            .bytes()
            .await
            .map_err(|err| body_read_error(method, timeout, &err))?;
        let envelope: serde_json::Value =
            serde_json::from_slice(&body).map_err(|err| unparsable_body(method, &body, &err))?;

        if let Some(error) = envelope.get("error") {
            return Err(EngineError::Rpc {
                code: error
                    .get("code")
                    .and_then(|code| code.as_i64())
                    .unwrap_or(0),
                message: error
                    .get("message")
                    .and_then(|message| message.as_str())
                    .unwrap_or("(no message)")
                    .to_string(),
            });
        }

        let result = envelope.get("result").ok_or_else(|| {
            EngineError::Decode("response carried neither result nor error".to_string())
        })?;

        serde_json::from_value(result.clone()).map_err(|err| EngineError::Decode(err.to_string()))
    }
}

/// How many bytes of each end of an unparsable body a log line shows.
const BODY_EXCERPT_BYTES: usize = 64;

/// `err` and every error under it ([`std::error::Error::source`]), joined by
/// `": "`. reqwest's own message names only its kind ("error decoding
/// response body"); what happened to the connection is in the sources.
pub(crate) fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut chain = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        chain.push_str(": ");
        chain.push_str(&cause.to_string());
        source = cause.source();
    }
    chain
}

/// The error for a response whose status arrived but whose body could not be
/// read whole: the call's timeout ran out under it ([`EngineError::Timeout`]),
/// or the connection was cut or reset ([`EngineError::Transport`]). Either
/// way no answer arrived, which is not what [`EngineError::Decode`] says.
fn body_read_error(method: &str, timeout: Duration, err: &reqwest::Error) -> EngineError {
    let is_timeout = err.is_timeout();
    let chain = error_chain(err);
    warn!(
        method,
        is_timeout,
        error = %chain,
        "Reading the execution client's response body failed"
    );
    if is_timeout {
        EngineError::Timeout(timeout)
    } else {
        EngineError::Transport(format!("reading the response body: {chain}"))
    }
}

/// The error for a body that arrived whole but is not JSON, logged with its
/// length and both ends, which tell a truncated answer from a proxy's error
/// page or an empty one.
fn unparsable_body(method: &str, body: &[u8], err: &serde_json::Error) -> EngineError {
    let (head, tail) = body_excerpt(body);
    warn!(
        method,
        body_len = body.len(),
        %head,
        %tail,
        %err,
        "The execution client's response body is not JSON"
    );
    EngineError::Decode(format!("{err} (in a body of {} bytes)", body.len()))
}

/// The first and last [`BODY_EXCERPT_BYTES`] of `body`, escaped. The tail is
/// empty when the head already covers the whole body.
fn body_excerpt(body: &[u8]) -> (String, String) {
    let head_end = body.len().min(BODY_EXCERPT_BYTES);
    let tail_start = body.len().saturating_sub(BODY_EXCERPT_BYTES).max(head_end);
    let head = body[..head_end].escape_ascii().to_string();
    let tail = body[tail_start..].escape_ascii().to_string();
    (head, tail)
}

/// The four positional parameters of `engine_newPayloadV4`.
///
/// Shared with the in-process transport, which hands them to ethrex's own
/// `parse` for a payload it cannot build as a typed request.
pub(crate) fn new_payload_v4_params(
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
pub(crate) fn new_payload_v5_params(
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

    /// An error with a message and an optional cause, as reqwest's wraps
    /// hyper's and hyper's an I/O error.
    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<Layer>>);

    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|cause| cause as _)
        }
    }

    /// The chain names every layer, outermost first, so a cut connection is
    /// told apart from a malformed answer in the log line.
    #[test]
    fn the_error_chain_walks_every_source() {
        let io = Layer("connection reset by peer", None);
        let hyper = Layer("connection error", Some(Box::new(io)));
        let reqwest = Layer("error decoding response body", Some(Box::new(hyper)));
        assert_eq!(
            error_chain(&reqwest),
            "error decoding response body: connection error: connection reset by peer"
        );
        assert_eq!(error_chain(&Layer("alone", None)), "alone");
    }

    /// A short body is shown whole as the head; a long one by both ends, and
    /// bytes that are not printable ASCII are escaped.
    #[test]
    fn a_body_excerpt_shows_both_ends_of_a_long_body() {
        assert_eq!(
            body_excerpt(b"<html>\n"),
            ("<html>\\n".to_string(), String::new())
        );

        let mut body = vec![b'a'; BODY_EXCERPT_BYTES];
        body.extend_from_slice(b"middle");
        body.extend(std::iter::repeat_n(b'z', BODY_EXCERPT_BYTES - 1));
        body.push(0xff);
        let (head, tail) = body_excerpt(&body);
        assert_eq!(head, "a".repeat(BODY_EXCERPT_BYTES));
        assert_eq!(tail, format!("{}\\xff", "z".repeat(BODY_EXCERPT_BYTES - 1)));

        // Exactly two excerpts long: the ends meet, and nothing is shown twice.
        let body = [b'h'; 2 * BODY_EXCERPT_BYTES];
        let (head, tail) = body_excerpt(&body);
        assert_eq!(head.len() + tail.len(), 2 * BODY_EXCERPT_BYTES);
        // Shorter than that: the tail holds only what the head does not.
        let (head, tail) = body_excerpt(&body[..BODY_EXCERPT_BYTES + 3]);
        assert_eq!((head.len(), tail.len()), (BODY_EXCERPT_BYTES, 3));
    }
}
