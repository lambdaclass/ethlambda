//! `engine_getPayloadBodiesByHashV2`, and the execution payload envelopes
//! this node stores blinded rebuilt from its answers.
//!
//! Every rebuilt envelope is checked against the root its blinded form
//! recorded before a caller sees it, so nothing here takes the execution
//! client's word for a body.

use std::time::Duration;

use ethlambda_types::beacon::blinded_envelope::{BlindedEnvelope, PayloadBody};
use ethlambda_types::beacon::containers::gloas::{SignedExecutionPayloadEnvelope, Transaction};
use ethlambda_types::beacon::primitives::ExecutionBlockHash;
use serde::Deserialize;
use serde_json::json;
use tracing::warn;

use crate::building::{WithdrawalJson, decode_withdrawals};
use crate::client::EngineClient;
use crate::error::EngineError;
use crate::metrics;
use crate::types::{data, parse_data};

pub const GET_PAYLOAD_BODIES_BY_HASH_V2: &str = "engine_getPayloadBodiesByHashV2";

/// The most hashes one request names: what the specification has every
/// execution client accept. A longer list may be refused with `-38004`.
pub const MAX_PAYLOAD_BODIES_PER_REQUEST: usize = 32;

/// How many bytes of envelopes (SSZ, rebuilt) one request may ask for before
/// it takes no more: a caller stops adding to a batch once it holds this much.
///
/// Thirty-two of the largest payloads would be hundreds of megabytes. The
/// answer is held as JSON text, twice as a parsed value and once decoded
/// while it is read, so what a batch costs in memory is several times this.
pub const PAYLOAD_BODIES_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// The specification's timeout for the method. One attempt: a caller that got
/// no body asks again on its own schedule, or answers without it.
const ENGINE_GET_PAYLOAD_BODIES_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a peer's or an API caller's rebuild may take, the wait for its
/// turn included. Well under the ten seconds a req/resp exchange has, so an
/// execution client that does not answer still leaves time to say so.
const SERVE_TIMEOUT: Duration = Duration::from_secs(5);

/// How many rebuilds for peers and API callers may be asking the execution
/// client at once, over the whole node. The rest wait their turn within
/// [`SERVE_TIMEOUT`], so no number of requests adds up to more load than this
/// on the client that also has to validate the next payload.
pub(crate) const SERVE_PERMITS: usize = 2;

/// Who an envelope is rebuilt for, the metrics' `purpose` label.
#[derive(Debug, Clone, Copy)]
enum Purpose {
    /// To check a body can be had back before it is dropped.
    Blind,
    /// To answer a peer or an API caller.
    Serve,
}

impl Purpose {
    fn label(self) -> &'static str {
        match self {
            Self::Blind => "blind",
            Self::Serve => "serve",
        }
    }
}

/// `ExecutionPayloadBodyV2`, less `blockAccessList`: this node keeps its own,
/// since an execution client may have pruned it.
#[derive(Deserialize)]
struct ExecutionPayloadBodyV2Json {
    transactions: Vec<String>,
    /// `null` only before Shanghai, so never for a gloas payload; read as an
    /// empty list, it fails the root check unless the payload had none.
    withdrawals: Option<Vec<WithdrawalJson>>,
}

impl TryFrom<ExecutionPayloadBodyV2Json> for PayloadBody {
    type Error = EngineError;

    fn try_from(body: ExecutionPayloadBodyV2Json) -> Result<Self, EngineError> {
        let transactions = body
            .transactions
            .iter()
            .map(|transaction| parse_data(transaction).map(Transaction::from))
            .collect::<Result<Vec<_>, _>>()?;
        let withdrawals = decode_withdrawals(&body.withdrawals.unwrap_or_default())?;
        Ok(Self {
            transactions: transactions
                .try_into()
                .map_err(|_| EngineError::Decode("too many transactions".to_string()))?,
            withdrawals: withdrawals
                .try_into()
                .map_err(|_| EngineError::Decode("too many withdrawals".to_string()))?,
        })
    }
}

impl EngineClient {
    /// The originals of `blinded`, in order, for the job that drops bodies:
    /// `None` where the execution client has no body or has another one.
    ///
    /// At most [`MAX_PAYLOAD_BODIES_PER_REQUEST`] of them. An error says
    /// nothing about any one body.
    pub async fn rebuild_envelopes_to_blind(
        &self,
        blinded: Vec<BlindedEnvelope>,
    ) -> Result<Vec<Option<SignedExecutionPayloadEnvelope>>, EngineError> {
        self.rebuild_envelopes(blinded, Purpose::Blind).await
    }

    /// The originals of `blinded`, in order, to answer a peer or an API
    /// caller, as [`Self::rebuild_envelopes_to_blind`] has them.
    ///
    /// Bounded for the whole node: [`SERVE_PERMITS`] at a time, each done or
    /// given up on within [`SERVE_TIMEOUT`].
    pub async fn rebuild_envelopes_to_serve(
        &self,
        blinded: Vec<BlindedEnvelope>,
    ) -> Result<Vec<Option<SignedExecutionPayloadEnvelope>>, EngineError> {
        let count = blinded.len();
        let rebuild = async {
            // Never closed. A closed one would mean no bound, so no call.
            let Ok(_permit) = self.serve_permits.acquire().await else {
                return Err(EngineError::Transport("no rebuild permits".to_string()));
            };
            self.rebuild_envelopes(blinded, Purpose::Serve).await
        };
        match tokio::time::timeout(SERVE_TIMEOUT, rebuild).await {
            Ok(result) => result,
            Err(_) => {
                metrics::add_rebuilds(Purpose::Serve.label(), "error", count);
                Err(EngineError::Timeout(SERVE_TIMEOUT))
            }
        }
    }

    async fn rebuild_envelopes(
        &self,
        blinded: Vec<BlindedEnvelope>,
        purpose: Purpose,
    ) -> Result<Vec<Option<SignedExecutionPayloadEnvelope>>, EngineError> {
        let _timing = metrics::time_rebuild();
        let count = blinded.len();
        let rebuilt = self.fetch_and_rebuild(blinded, purpose).await;
        if rebuilt.is_err() {
            metrics::add_rebuilds(purpose.label(), "error", count);
        }
        rebuilt
    }

    async fn fetch_and_rebuild(
        &self,
        blinded: Vec<BlindedEnvelope>,
        purpose: Purpose,
    ) -> Result<Vec<Option<SignedExecutionPayloadEnvelope>>, EngineError> {
        let hashes: Vec<ExecutionBlockHash> = blinded
            .iter()
            .map(|blinded| blinded.message_without_body().payload.block_hash)
            .collect();
        let bodies = self.payload_bodies_by_hash_v2(&hashes).await?;
        // Hex decoding and merkleizing megabytes is not work for an async
        // worker, which for a peer's request is the connection's own task.
        tokio::task::spawn_blocking(move || {
            blinded
                .into_iter()
                .zip(bodies)
                .map(|(blinded, body)| rebuild_one(blinded, body, purpose))
                .collect()
        })
        .await
        .map_err(|err| EngineError::Decode(format!("the rebuild task failed: {err}")))
    }

    /// `engine_getPayloadBodiesByHashV2`: one entry per hash, `None` for a
    /// block the execution client cannot give.
    ///
    /// Outside the retry ladder and the connectivity record, as
    /// `engine_getBlobsV2` is: nothing waits on this call to follow the chain,
    /// and a slow answer to it does not mean the client is offline.
    async fn payload_bodies_by_hash_v2(
        &self,
        hashes: &[ExecutionBlockHash],
    ) -> Result<Vec<Option<ExecutionPayloadBodyV2Json>>, EngineError> {
        debug_assert!(hashes.len() <= MAX_PAYLOAD_BODIES_PER_REQUEST);
        let params: Vec<String> = hashes.iter().map(|hash| data(&hash.0)).collect();
        let bodies: Vec<Option<ExecutionPayloadBodyV2Json>> = self
            .call_once(
                GET_PAYLOAD_BODIES_BY_HASH_V2,
                &json!([params]),
                ENGINE_GET_PAYLOAD_BODIES_TIMEOUT,
            )
            .await?;
        if bodies.len() != hashes.len() {
            return Err(EngineError::Decode(format!(
                "{} payload bodies for {} hashes",
                bodies.len(),
                hashes.len()
            )));
        }
        Ok(bodies)
    }
}

fn rebuild_one(
    blinded: BlindedEnvelope,
    body: Option<ExecutionPayloadBodyV2Json>,
    purpose: Purpose,
) -> Option<SignedExecutionPayloadEnvelope> {
    let slot = blinded.message_without_body().payload.slot_number;
    let block_hash = blinded.message_without_body().payload.block_hash;
    let Some(body) = body else {
        metrics::add_rebuilds(purpose.label(), "missing", 1);
        return None;
    };
    let rebuilt = PayloadBody::try_from(body)
        .ok()
        .and_then(|body| blinded.rebuild(body));
    if rebuilt.is_none() {
        warn!(
            slot,
            %block_hash,
            "The execution client's payload body is not the one this envelope was signed with"
        );
    }
    let outcome = if rebuilt.is_some() {
        "rebuilt"
    } else {
        "mismatch"
    };
    metrics::add_rebuilds(purpose.label(), outcome, 1);
    rebuilt
}
