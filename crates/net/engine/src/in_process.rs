//! The in-process transport: an embedded ethrex's own Engine API handlers,
//! called as functions.
//!
//! Each request is built as the ethrex handler struct the method names
//! (`NewPayloadV4Request`, `ForkChoiceUpdatedV3`, ...) and run through
//! [`RpcHandler::handle`] against the embedded node's [`RpcApiContext`], so no
//! socket, JWT or JSON request body is involved. The handlers answer with the
//! same `serde_json::Value` they would put on the wire, and that is decoded by
//! the very types the HTTP transport decodes into, so both transports share one
//! reading of every answer.
//!
//! # Building a payload
//!
//! ethrex's `ExecutionPayload` keeps most of its fields crate-private, so it
//! cannot be written as a struct literal here. It is built through its public
//! `from_block` instead: our payload becomes an ethrex [`Block`] whose header
//! carries the payload's fields, and the payload's own `block_hash` replaces the
//! one `from_block` computes, so ethrex still checks the hash the consensus
//! layer claims rather than one recomputed from that claim. The header's roots
//! are left zero: `from_block` reads none of them, and ethrex recomputes them
//! from the transactions and withdrawals when it rebuilds the block.
//!
//! A payload that block cannot represent (a transaction that does not decode,
//! a base fee past `u64`) is handed to the handler's own `parse` instead, from
//! the parameters the HTTP transport would send. Those payloads are the
//! malformed ones, and ethrex's verdict on a malformed payload (`INVALID`, or a
//! `-32602`) is exactly the one it gives over the wire.
//!
//! # Timeouts, and asking again
//!
//! Every `Err` a handler returns is ethrex's answer, as an RPC error is over
//! HTTP, so it is never asked again: asking would only repeat it. A timeout is
//! not an answer. It is asked again on the HTTP transport's ladder
//! ([`ENGINE_MAX_ATTEMPTS`] attempts, backing off from
//! [`ENGINE_INITIAL_BACKOFF`]), with the same exceptions: `getPayload` and
//! `getBlobsV2` get one attempt. The per-method timeouts are the HTTP ones too.
//! The chain actor awaits `newPayload` inline during import, so a payload that
//! keeps timing out holds it for the whole ladder, about 25 s at
//! [`ENGINE_TIMEOUT`], exactly as an external execution client can.
//!
//! That bound holds because each attempt runs on a thread of tokio's blocking
//! pool, not on the caller's task. A handler can block the thread it runs on:
//! ethrex replays a deep reorg's side chain on a thread of its own and joins it
//! synchronously inside `forkchoiceUpdated`. Inline, that would hold the chain
//! actor's thread for as long as the replay took, and no timeout could fire. A
//! timed-out attempt is cancelled, which drops the handler at its next await; a
//! synchronous section runs to its end first, on its own thread.
//!
//! Giving up on an attempt does not stop the work it started. `newPayload`
//! hands its block to ethrex's block executor thread, and ethrex records the
//! verdict on a task of its own whether or not anyone still waits for it.
//! Asking again about the same block joins the execution already running
//! instead of queueing a second one (ethrex's `InFlightPayloads`), or, once it
//! has finished, is answered from what it left: the stored block, or the
//! record of an invalid one. That is what an
//! external client does with a request whose caller hung up, so both transports
//! leave the same thing behind a timeout.
//!
//! # Shutdown
//!
//! Once the embedded node's shutdown begins, a call is refused before it
//! reaches a handler, with a transport error (as a stopped external client
//! refuses the connection), and a call still running is cancelled. The chain
//! actor has joined by then, but a Beacon API request still in its server's
//! drain, or a blob fetch the chain actor spawned, can still be calling, and
//! without this would reach a store that is flushing or already shut.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ethlambda_types::beacon::containers::{capella, deneb, gloas};
use ethlambda_types::beacon::primitives::{Bytes32, Root, Uint256};
use ethrex_common::types::block_access_list::BlockAccessList;
use ethrex_common::types::requests::EncodedRequests;
use ethrex_common::types::{Block, BlockBody, BlockHeader, Transaction, Withdrawal};
use ethrex_common::utils::keccak;
use ethrex_common::{Address, Bloom, H256};
use ethrex_rlp::decode::RLPDecode as _;
use ethrex_rpc::engine::ExchangeCapabilitiesRequest;
use ethrex_rpc::engine::blobs::BlobsV2Request;
use ethrex_rpc::engine::client_version::GetClientVersionV1Request;
use ethrex_rpc::engine::fork_choice::{ForkChoiceUpdatedV3, ForkChoiceUpdatedV4};
use ethrex_rpc::engine::payload::{
    GetPayloadV5Request, GetPayloadV6Request, NewPayloadV4Request, NewPayloadV5Request,
};
use ethrex_rpc::types::fork_choice::{ForkChoiceState, PayloadAttributesV3, PayloadAttributesV4};
use ethrex_rpc::types::payload::ExecutionPayload;
use ethrex_rpc::{RpcApiContext, RpcErr, RpcErrorMetadata, RpcHandler};
use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::building::{self, PayloadId};
use crate::client::{
    BACKOFF_MULTIPLIER, ENGINE_GET_BLOBS_TIMEOUT, ENGINE_GET_PAYLOAD_TIMEOUT,
    ENGINE_INITIAL_BACKOFF, ENGINE_MAX_ATTEMPTS, ENGINE_NEW_PAYLOAD_V5_TIMEOUT, ENGINE_TIMEOUT,
    new_payload_v4_params, new_payload_v5_params,
};
use crate::error::EngineError;
use crate::types::{
    BlobAndProofV2Json, ClientVersionV1, CustodyColumns, ForkchoiceStateV1,
    ForkchoiceUpdatedResponse, PayloadStatusV1,
};

/// A handle on an embedded ethrex's Engine API: its RPC context, which every
/// handler takes by value, and the token the node's shutdown cancels.
#[derive(Clone)]
pub(crate) struct InProcessEngine {
    context: RpcApiContext,
    /// Cancelled once the embedded node starts shutting down. From then on a
    /// call is refused before it reaches a handler, and one still running is
    /// cancelled (see the module docs).
    shutdown: CancellationToken,
}

impl fmt::Debug for InProcessEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The context holds the node's store, chain and peer handles, none of
        // which say anything useful in a log line.
        f.debug_struct("InProcessEngine").finish_non_exhaustive()
    }
}

impl InProcessEngine {
    pub(crate) fn new(context: RpcApiContext, shutdown: CancellationToken) -> Self {
        Self { context, shutdown }
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutdown.is_cancelled()
    }

    /// Runs one handler under `timeout`, at most `attempts` times (see
    /// [`ask`]), and decodes its answer as `T`. `method` names the call in
    /// the log line a timeout writes, as the HTTP transport's does.
    ///
    /// Refused once the node's shutdown has begun, as an external client that
    /// has stopped refuses a connection; the ladder is cancelled if it begins
    /// mid-call.
    async fn run<H, T>(
        &self,
        method: &str,
        request: H,
        timeout: Duration,
        attempts: u32,
        log_failures: bool,
    ) -> Result<T, EngineError>
    where
        H: RpcHandler + Send + Sync + 'static,
        T: DeserializeOwned,
    {
        if self.shutdown.is_cancelled() {
            return Err(shutting_down());
        }
        let request = Arc::new(request);
        let call = || self.attempt(Arc::clone(&request));
        let ladder = self
            .shutdown
            .run_until_cancelled(ask(method, timeout, attempts, log_failures, call))
            .await;
        match ladder {
            Some(Ok(answer)) => {
                serde_json::from_value(answer).map_err(|err| EngineError::Decode(err.to_string()))
            }
            Some(Err(err)) if !self.shutdown.is_cancelled() => Err(err),
            // Shutdown began mid-call. The ladder can still finish first, on the
            // error its cancelled attempt left, so the token says which this is.
            _ => Err(shutting_down()),
        }
    }

    /// One attempt at `request`, run on a thread of tokio's blocking pool.
    ///
    /// Not on the caller's task, because a handler can block its thread:
    /// ethrex replays a deep reorg's side chain on a thread of its own and
    /// joins it synchronously inside `forkchoiceUpdated`. Inline, that would
    /// hold the chain actor's thread for the whole replay, and no timeout
    /// could fire. Dropping the returned future (a timeout, shutdown, a caller
    /// that gave up) cancels the attempt, which drops the handler at its next
    /// await, as when it ran inline.
    fn attempt<H>(&self, request: Arc<H>) -> impl Future<Output = Result<serde_json::Value, RpcErr>>
    where
        H: RpcHandler + Send + Sync + 'static,
    {
        let context = self.context.clone();
        let cancel = self.shutdown.child_token();
        let cancel_on_drop = cancel.clone().drop_guard();
        let runtime = tokio::runtime::Handle::current();
        let task = tokio::task::spawn_blocking(move || {
            // Boxed as ethrex boxes its own dispatch arms: a `newPayload`
            // handler's future carries a block execution, too large for the
            // stack it would otherwise be pinned on.
            let handler = Box::pin(request.handle(context));
            runtime.block_on(cancel.run_until_cancelled(handler))
        });
        async move {
            let _cancel_on_drop = cancel_on_drop;
            match task.await {
                Ok(Some(answer)) => answer,
                // Cancelled while this future still waits: shutdown began,
                // which `run` reports as the refusal it is.
                Ok(None) => Err(RpcErr::Internal(SHUTTING_DOWN.to_string())),
                // A panicking handler panics its caller, as it did inline.
                Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
                Err(err) => Err(RpcErr::Internal(err.to_string())),
            }
        }
    }

    pub(crate) async fn new_payload(
        &self,
        payload: &deneb::ExecutionPayload,
        versioned_hashes: &[Bytes32],
        parent_beacon_block_root: Root,
        execution_requests: &[Vec<u8>],
    ) -> Result<PayloadStatusV1, EngineError> {
        let request = match typed_payload(&PayloadFields::from(payload), None) {
            Some(payload) => NewPayloadV4Request {
                payload,
                expected_blob_versioned_hashes: hashes(versioned_hashes),
                parent_beacon_block_root: h256(&parent_beacon_block_root),
                execution_requests: requests(execution_requests),
            },
            None => parse_wire(new_payload_v4_params(
                payload,
                versioned_hashes,
                parent_beacon_block_root,
                execution_requests,
            ))?,
        };
        self.run(
            "engine_newPayloadV4",
            request,
            ENGINE_TIMEOUT,
            ENGINE_MAX_ATTEMPTS,
            true,
        )
        .await
    }

    pub(crate) async fn new_payload_v5(
        &self,
        payload: &gloas::ExecutionPayload,
        versioned_hashes: &[Bytes32],
        parent_beacon_block_root: Root,
        execution_requests: &[Vec<u8>],
    ) -> Result<PayloadStatusV1, EngineError> {
        // What ethrex's `parse` derives from the raw `blockAccessList` DATA: the
        // header commits to the list exactly as it arrived, so its hash is
        // taken over the raw bytes, and a list that does not decode is answered
        // INVALID under the block's own hash rather than refused as malformed
        // params, which is what the flag asks for.
        let raw_bal = payload.block_access_list.as_ref();
        let decoded_bal = decode_block_access_list(raw_bal);
        let undecodable_bal = decoded_bal.is_none();

        let request = match typed_payload(&PayloadFields::from(payload), decoded_bal) {
            Some(typed) => NewPayloadV5Request {
                payload: typed,
                expected_blob_versioned_hashes: hashes(versioned_hashes),
                parent_beacon_block_root: h256(&parent_beacon_block_root),
                execution_requests: requests(execution_requests),
                raw_bal_hash: Some(keccak(raw_bal)),
                undecodable_bal,
            },
            None => parse_wire(new_payload_v5_params(
                payload,
                versioned_hashes,
                parent_beacon_block_root,
                execution_requests,
            ))?,
        };
        self.run(
            "engine_newPayloadV5",
            request,
            ENGINE_NEW_PAYLOAD_V5_TIMEOUT,
            ENGINE_MAX_ATTEMPTS,
            true,
        )
        .await
    }

    pub(crate) async fn forkchoice_updated(
        &self,
        state: &ForkchoiceStateV1,
        attributes: Option<&building::PayloadAttributesV3>,
    ) -> Result<ForkchoiceUpdatedResponse, EngineError> {
        self.forkchoice_updated_with_attempts(state, attributes, ENGINE_MAX_ATTEMPTS)
            .await
    }

    pub(crate) async fn forkchoice_updated_with_attempts(
        &self,
        state: &ForkchoiceStateV1,
        attributes: Option<&building::PayloadAttributesV3>,
        attempts: u32,
    ) -> Result<ForkchoiceUpdatedResponse, EngineError> {
        let request = ForkChoiceUpdatedV3 {
            fork_choice_state: forkchoice_state(state),
            payload_attributes: attributes.map(payload_attributes_v3),
        };
        self.run(
            "engine_forkchoiceUpdatedV3",
            request,
            ENGINE_TIMEOUT,
            attempts,
            attempts > 1,
        )
        .await
    }

    pub(crate) async fn forkchoice_updated_v4(
        &self,
        state: &ForkchoiceStateV1,
        attributes: Option<&building::PayloadAttributesV4>,
        custody_columns: Option<CustodyColumns>,
    ) -> Result<ForkchoiceUpdatedResponse, EngineError> {
        self.forkchoice_updated_v4_with_attempts(
            state,
            attributes,
            custody_columns,
            ENGINE_MAX_ATTEMPTS,
        )
        .await
    }

    pub(crate) async fn forkchoice_updated_v4_with_attempts(
        &self,
        state: &ForkchoiceStateV1,
        attributes: Option<&building::PayloadAttributesV4>,
        custody_columns: Option<CustodyColumns>,
        attempts: u32,
    ) -> Result<ForkchoiceUpdatedResponse, EngineError> {
        let request = ForkChoiceUpdatedV4 {
            fork_choice_state: forkchoice_state(state),
            payload_attributes: attributes.map(payload_attributes_v4),
            custody_columns: custody_columns.map(u128::from),
        };
        self.run(
            "engine_forkchoiceUpdatedV4",
            request,
            ENGINE_TIMEOUT,
            attempts,
            attempts > 1,
        )
        .await
    }

    /// Under [`ENGINE_GET_PAYLOAD_TIMEOUT`], as over HTTP: the payload is due
    /// at the start of the slot. Abandoning the call loses nothing: ethrex
    /// finishes the build process and puts the payload back in its table on a
    /// task of its own, which dropping this future does not cancel.
    pub(crate) async fn get_payload(
        &self,
        payload_id: PayloadId,
    ) -> Result<building::GetPayloadV5Response, EngineError> {
        let request = GetPayloadV5Request {
            payload_id: payload_id_u64(payload_id),
        };
        self.run(
            "engine_getPayloadV5",
            request,
            ENGINE_GET_PAYLOAD_TIMEOUT,
            1,
            true,
        )
        .await
    }

    /// Under [`ENGINE_GET_PAYLOAD_TIMEOUT`], like [`Self::get_payload`].
    pub(crate) async fn get_payload_v6(
        &self,
        payload_id: PayloadId,
    ) -> Result<building::GetPayloadV6Response, EngineError> {
        let request = GetPayloadV6Request {
            payload_id: payload_id_u64(payload_id),
        };
        self.run(
            "engine_getPayloadV6",
            request,
            ENGINE_GET_PAYLOAD_TIMEOUT,
            1,
            true,
        )
        .await
    }

    /// Under [`ENGINE_GET_BLOBS_TIMEOUT`], as over HTTP. The answer is the wire
    /// shape, decoded and checked by the caller exactly as an HTTP answer is.
    pub(crate) async fn get_blobs_v2(
        &self,
        versioned_hashes: &[Bytes32],
    ) -> Result<Option<Vec<Option<BlobAndProofV2Json>>>, EngineError> {
        // The request's only field is private, so it is built by its own
        // `parse`, from the hashes as the HTTP transport would send them.
        let param = serde_json::value::to_raw_value(&hashes(versioned_hashes))
            .map_err(|err| EngineError::Decode(err.to_string()))?;
        let request = BlobsV2Request::parse(&Some(vec![param])).map_err(rpc_error)?;
        self.run(
            "engine_getBlobsV2",
            request,
            ENGINE_GET_BLOBS_TIMEOUT,
            1,
            true,
        )
        .await
    }

    pub(crate) async fn exchange_capabilities(
        &self,
        ours: &[&str],
    ) -> Result<Vec<String>, EngineError> {
        let request: ExchangeCapabilitiesRequest =
            ours.iter().map(|method| method.to_string()).collect();
        self.run(
            "engine_exchangeCapabilities",
            request,
            ENGINE_TIMEOUT,
            ENGINE_MAX_ATTEMPTS,
            true,
        )
        .await
    }

    pub(crate) async fn client_version(
        &self,
        ours: &ClientVersionV1,
    ) -> Result<Vec<ClientVersionV1>, EngineError> {
        // The request's only field is private, so it is built by its own
        // `parse`. This runs once at startup and for graffiti, never per block.
        let ours = serde_json::value::to_raw_value(ours)
            .map_err(|err| EngineError::Decode(err.to_string()))?;
        let request = GetClientVersionV1Request::parse(&Some(vec![ours])).map_err(rpc_error)?;
        self.run(
            "engine_getClientVersionV1",
            request,
            ENGINE_TIMEOUT,
            ENGINE_MAX_ATTEMPTS,
            true,
        )
        .await
    }
}

/// Runs `call` under `timeout`, calling it again after a timeout until
/// `attempts` calls have been made, with the HTTP transport's backoff between
/// them. A handler's answer, `Err` included, is returned as it comes: only a
/// timeout is asked again (see the module docs).
async fn ask<F, Fut>(
    method: &str,
    timeout: Duration,
    attempts: u32,
    log_failures: bool,
    mut call: F,
) -> Result<serde_json::Value, EngineError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<serde_json::Value, RpcErr>>,
{
    let mut backoff = ENGINE_INITIAL_BACKOFF;
    for attempt in 1..=attempts {
        if let Ok(answer) = tokio::time::timeout(timeout, call()).await {
            return answer.map_err(rpc_error);
        }
        let err = EngineError::Timeout(timeout);
        if log_failures {
            warn!(method, attempt, %err, "Engine call failed");
        }
        if attempt < attempts {
            tokio::time::sleep(backoff).await;
            backoff *= BACKOFF_MULTIPLIER;
        }
    }
    Err(EngineError::Timeout(timeout))
}

const SHUTTING_DOWN: &str = "the embedded execution client is shutting down";

/// A call refused because the node's shutdown has begun. A failure to get an
/// answer, as a refused connection is over HTTP, so no caller reads it as a
/// verdict on a payload.
fn shutting_down() -> EngineError {
    EngineError::Transport(SHUTTING_DOWN.to_string())
}

/// An ethrex handler error as the wire would carry it: the same code and
/// message `RpcErrorMetadata` writes into a JSON-RPC `error` object, so a caller
/// matching on a code (`-38006` for too deep a reorg, say) sees no difference
/// between the transports.
fn rpc_error(err: RpcErr) -> EngineError {
    let metadata = RpcErrorMetadata::from(err);
    EngineError::Rpc {
        code: metadata.code.into(),
        message: metadata.message,
    }
}

/// Builds a handler from the positional parameters the HTTP transport sends,
/// through the handler's own `parse`, which reads each one as the raw JSON
/// text a request body would carry.
fn parse_wire<H: RpcHandler>(params: serde_json::Value) -> Result<H, EngineError> {
    let serde_json::Value::Array(params) = params else {
        unreachable!("the engine parameter builders return a JSON array");
    };
    let params = params
        .iter()
        .map(serde_json::value::to_raw_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| EngineError::Decode(err.to_string()))?;
    H::parse(&Some(params)).map_err(rpc_error)
}

/// The fields deneb's and gloas's payloads share, borrowed.
///
/// Gloas's transactions and withdrawals are progressive lists, a different type
/// from deneb's, so the two payloads meet here rather than in one generic.
struct PayloadFields<'a> {
    parent_hash: &'a Bytes32,
    fee_recipient: &'a [u8; 20],
    state_root: &'a Bytes32,
    receipts_root: &'a Bytes32,
    logs_bloom: &'a [u8],
    prev_randao: &'a Bytes32,
    block_number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: &'a [u8],
    base_fee_per_gas: &'a Uint256,
    block_hash: &'a Bytes32,
    transactions: Vec<&'a [u8]>,
    withdrawals: Vec<&'a capella::Withdrawal>,
    blob_gas_used: u64,
    excess_blob_gas: u64,
    /// Gloas only (EIP-7843).
    slot_number: Option<u64>,
}

impl<'a> From<&'a deneb::ExecutionPayload> for PayloadFields<'a> {
    fn from(payload: &'a deneb::ExecutionPayload) -> Self {
        Self {
            parent_hash: &payload.parent_hash,
            fee_recipient: &payload.fee_recipient.0,
            state_root: &payload.state_root,
            receipts_root: &payload.receipts_root,
            logs_bloom: payload.logs_bloom.as_ref(),
            prev_randao: &payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data.as_ref(),
            base_fee_per_gas: &payload.base_fee_per_gas,
            block_hash: &payload.block_hash,
            transactions: payload.transactions.iter().map(|tx| tx.as_ref()).collect(),
            withdrawals: payload.withdrawals.iter().collect(),
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            slot_number: None,
        }
    }
}

impl<'a> From<&'a gloas::ExecutionPayload> for PayloadFields<'a> {
    fn from(payload: &'a gloas::ExecutionPayload) -> Self {
        Self {
            parent_hash: &payload.parent_hash,
            fee_recipient: &payload.fee_recipient.0,
            state_root: &payload.state_root,
            receipts_root: &payload.receipts_root,
            logs_bloom: payload.logs_bloom.as_ref(),
            prev_randao: &payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data.as_ref(),
            base_fee_per_gas: &payload.base_fee_per_gas,
            block_hash: &payload.block_hash,
            transactions: payload.transactions.iter().map(|tx| tx.as_ref()).collect(),
            withdrawals: payload.withdrawals.iter().collect(),
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            slot_number: Some(payload.slot_number),
        }
    }
}

/// ethrex's `ExecutionPayload` for `fields`, or `None` when an ethrex block
/// cannot carry them: a transaction that does not decode, or a base fee past
/// `u64`. See the module documentation for why `None` is not an error.
fn typed_payload(
    fields: &PayloadFields<'_>,
    block_access_list: Option<BlockAccessList>,
) -> Option<ExecutionPayload> {
    let transactions = fields
        .transactions
        .iter()
        .map(|transaction| Transaction::decode_canonical(transaction))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let withdrawals = fields
        .withdrawals
        .iter()
        .map(|withdrawal| Withdrawal {
            index: withdrawal.index,
            validator_index: withdrawal.validator_index,
            address: Address::from(withdrawal.address.0),
            amount: withdrawal.amount,
        })
        .collect();

    let header = BlockHeader {
        parent_hash: h256(fields.parent_hash),
        coinbase: Address::from(*fields.fee_recipient),
        state_root: h256(fields.state_root),
        receipts_root: h256(fields.receipts_root),
        logs_bloom: Bloom::from_slice(fields.logs_bloom),
        prev_randao: h256(fields.prev_randao),
        number: fields.block_number,
        gas_limit: fields.gas_limit,
        gas_used: fields.gas_used,
        timestamp: fields.timestamp,
        extra_data: Bytes::copy_from_slice(fields.extra_data),
        base_fee_per_gas: Some(uint256_to_u64(fields.base_fee_per_gas)?),
        blob_gas_used: Some(fields.blob_gas_used),
        excess_blob_gas: Some(fields.excess_blob_gas),
        slot_number: fields.slot_number,
        ..Default::default()
    };
    let body = BlockBody {
        transactions,
        ommers: Vec::new(),
        withdrawals: Some(withdrawals),
    };

    let mut payload = ExecutionPayload::from_block(Block::new(header, body), block_access_list);
    // `from_block` hashes the header it was given, whose roots are zero. The
    // hash ethrex must check is the one the consensus layer claims.
    payload.block_hash = h256(fields.block_hash);
    Some(payload)
}

/// The block access list `raw` encodes, or `None` when it does not decode.
///
/// Empty bytes count as undecodable, as in ethrex's own `parse`: its serde
/// reader takes an empty `0x` for an absent list, but the strict decoder that
/// governs the header hash refuses empty input, and the strict verdict is the
/// one that stands.
fn decode_block_access_list(raw: &[u8]) -> Option<BlockAccessList> {
    if raw.is_empty() {
        return None;
    }
    BlockAccessList::decode(raw).ok()
}

/// A 256-bit little-endian quantity as a `u64`, or `None` past `u64::MAX`.
fn uint256_to_u64(value: &Uint256) -> Option<u64> {
    let (low, high) = value.0.split_at(8);
    if high.iter().any(|byte| *byte != 0) {
        return None;
    }
    Some(u64::from_le_bytes(
        low.try_into().expect("split at eight bytes"),
    ))
}

fn h256(value: &Bytes32) -> H256 {
    H256(value.0)
}

fn hashes(versioned_hashes: &[Bytes32]) -> Vec<H256> {
    versioned_hashes.iter().map(h256).collect()
}

fn requests(execution_requests: &[Vec<u8>]) -> Vec<EncodedRequests> {
    execution_requests
        .iter()
        .map(|request| EncodedRequests(Bytes::copy_from_slice(request)))
        .collect()
}

fn forkchoice_state(state: &ForkchoiceStateV1) -> ForkChoiceState {
    ForkChoiceState {
        head_block_hash: h256(&state.head_block_hash),
        safe_block_hash: h256(&state.safe_block_hash),
        finalized_block_hash: h256(&state.finalized_block_hash),
    }
}

fn withdrawals(withdrawals: &[capella::Withdrawal]) -> Vec<Withdrawal> {
    withdrawals
        .iter()
        .map(|withdrawal| Withdrawal {
            index: withdrawal.index,
            validator_index: withdrawal.validator_index,
            address: Address::from(withdrawal.address.0),
            amount: withdrawal.amount,
        })
        .collect()
}

fn payload_attributes_v3(attributes: &building::PayloadAttributesV3) -> PayloadAttributesV3 {
    PayloadAttributesV3 {
        timestamp: attributes.timestamp,
        prev_randao: h256(&attributes.prev_randao),
        suggested_fee_recipient: Address::from(attributes.suggested_fee_recipient.0),
        withdrawals: Some(withdrawals(&attributes.withdrawals)),
        parent_beacon_block_root: Some(h256(&attributes.parent_beacon_block_root)),
    }
}

fn payload_attributes_v4(attributes: &building::PayloadAttributesV4) -> PayloadAttributesV4 {
    let v3 = &attributes.v3;
    PayloadAttributesV4 {
        timestamp: v3.timestamp,
        prev_randao: h256(&v3.prev_randao),
        suggested_fee_recipient: Address::from(v3.suggested_fee_recipient.0),
        withdrawals: Some(withdrawals(&v3.withdrawals)),
        parent_beacon_block_root: Some(h256(&v3.parent_beacon_block_root)),
        slot_number: attributes.slot_number,
        target_gas_limit: attributes.target_gas_limit,
    }
}

/// A payload id as the `u64` ethrex keys its build processes by. The wire's
/// eight-byte `DATA` is that number big-endian, which is how ethrex parses it.
fn payload_id_u64(payload_id: PayloadId) -> u64 {
    u64::from_be_bytes(payload_id.0)
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::containers::bellatrix;
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::{H160, H256 as OurH256, U256};
    use ethrex_common::types::EIP1559Transaction;
    use serde::Deserialize as _;

    use super::*;
    use crate::types::{ExecutionPayloadV3, ExecutionPayloadV4};

    /// A type-2 transaction ethrex decodes, as the bytes a payload carries.
    fn transaction_bytes(nonce: u64) -> Vec<u8> {
        Transaction::EIP1559Transaction(EIP1559Transaction {
            nonce,
            gas_limit: 21_000,
            ..Default::default()
        })
        .encode_canonical_to_vec()
    }

    fn withdrawal(index: u64) -> capella::Withdrawal {
        capella::Withdrawal {
            index,
            validator_index: index + 100,
            address: H160([index as u8; 20]),
            amount: index * 1_000,
        }
    }

    /// A deneb payload whose every field holds a distinct value, so a field
    /// mapped to the wrong place shows up.
    fn deneb_payload() -> deneb::ExecutionPayload {
        let transactions = vec![
            bellatrix::Transaction::try_from(transaction_bytes(1)).unwrap(),
            bellatrix::Transaction::try_from(transaction_bytes(2)).unwrap(),
        ];
        deneb::ExecutionPayload {
            parent_hash: OurH256([1; 32]),
            fee_recipient: H160([2; 20]),
            state_root: OurH256([3; 32]),
            receipts_root: OurH256([4; 32]),
            logs_bloom: bellatrix::LogsBloom::try_from(vec![5u8; preset::BYTES_PER_LOGS_BLOOM])
                .unwrap(),
            prev_randao: OurH256([6; 32]),
            block_number: 7,
            gas_limit: 8,
            gas_used: 9,
            timestamp: 10,
            extra_data: bellatrix::ExtraData::try_from(vec![11, 12]).unwrap(),
            base_fee_per_gas: U256::from(13u64),
            block_hash: OurH256([14; 32]),
            transactions: transactions.try_into().unwrap(),
            withdrawals: vec![withdrawal(15), withdrawal(16)].try_into().unwrap(),
            blob_gas_used: 17,
            excess_blob_gas: 18,
        }
    }

    fn gloas_payload(block_access_list: Vec<u8>) -> gloas::ExecutionPayload {
        let deneb = deneb_payload();
        gloas::ExecutionPayload {
            parent_hash: deneb.parent_hash,
            fee_recipient: deneb.fee_recipient,
            state_root: deneb.state_root,
            receipts_root: deneb.receipts_root,
            logs_bloom: deneb.logs_bloom,
            prev_randao: deneb.prev_randao,
            block_number: deneb.block_number,
            gas_limit: deneb.gas_limit,
            gas_used: deneb.gas_used,
            timestamp: deneb.timestamp,
            extra_data: deneb.extra_data,
            base_fee_per_gas: deneb.base_fee_per_gas,
            block_hash: deneb.block_hash,
            transactions: vec![
                gloas::Transaction::from(transaction_bytes(1)),
                gloas::Transaction::from(transaction_bytes(2)),
            ]
            .into(),
            withdrawals: deneb.withdrawals.iter().cloned().collect::<Vec<_>>().into(),
            blob_gas_used: deneb.blob_gas_used,
            excess_blob_gas: deneb.excess_blob_gas,
            block_access_list: block_access_list.into(),
            slot_number: 19,
        }
    }

    /// The typed payload must be exactly what ethrex parses from the JSON the
    /// HTTP transport sends. ethrex's payload keeps its fields private, so
    /// the two are compared through its own serializer.
    #[test]
    fn a_typed_deneb_payload_matches_what_ethrex_parses_from_the_wire() {
        let payload = deneb_payload();
        let wire = serde_json::to_value(ExecutionPayloadV3(&payload)).unwrap();
        let parsed = ExecutionPayload::deserialize(&wire).expect("ethrex reads the wire shape");

        let typed = typed_payload(&PayloadFields::from(&payload), None).expect("representable");

        assert_eq!(
            serde_json::to_value(&typed).unwrap(),
            serde_json::to_value(&parsed).unwrap()
        );
    }

    #[test]
    fn a_typed_gloas_payload_matches_what_ethrex_parses_from_the_wire() {
        // `0xc0` is the RLP of an empty list: an empty but well-formed BAL.
        let payload = gloas_payload(vec![0xc0]);
        let wire = serde_json::to_value(ExecutionPayloadV4(&payload)).unwrap();
        let parsed = ExecutionPayload::deserialize(&wire).expect("ethrex reads the wire shape");

        let bal = decode_block_access_list(payload.block_access_list.as_ref());
        assert!(bal.is_some());
        let typed = typed_payload(&PayloadFields::from(&payload), bal).expect("representable");

        assert_eq!(
            serde_json::to_value(&typed).unwrap(),
            serde_json::to_value(&parsed).unwrap()
        );
    }

    #[test]
    fn the_claimed_block_hash_survives_the_conversion() {
        let payload = deneb_payload();
        let typed = typed_payload(&PayloadFields::from(&payload), None).unwrap();
        assert_eq!(typed.block_hash, H256([14; 32]));
    }

    #[test]
    fn an_undecodable_transaction_makes_the_payload_unrepresentable() {
        let mut payload = deneb_payload();
        payload.transactions = vec![bellatrix::Transaction::try_from(vec![0xff, 0x00]).unwrap()]
            .try_into()
            .unwrap();
        assert!(typed_payload(&PayloadFields::from(&payload), None).is_none());
    }

    #[test]
    fn a_base_fee_past_u64_makes_the_payload_unrepresentable() {
        let mut payload = deneb_payload();
        payload.base_fee_per_gas = U256::from_u128(u128::from(u64::MAX) + 1);
        assert!(typed_payload(&PayloadFields::from(&payload), None).is_none());
    }

    #[test]
    fn uint256_converts_up_to_u64_max() {
        assert_eq!(uint256_to_u64(&U256::from(0u64)), Some(0));
        assert_eq!(uint256_to_u64(&U256::from(u64::MAX)), Some(u64::MAX));
        assert_eq!(
            uint256_to_u64(&U256::from_u128(u128::from(u64::MAX) + 1)),
            None
        );
    }

    #[test]
    fn empty_or_malformed_block_access_lists_do_not_decode() {
        assert!(decode_block_access_list(&[]).is_none());
        assert!(decode_block_access_list(&[0xff, 0x01]).is_none());
        assert!(decode_block_access_list(&[0xc0]).is_some());
    }

    #[test]
    fn handler_errors_keep_their_wire_codes() {
        let unsupported = rpc_error(RpcErr::UnsupportedFork("Amsterdam".into()));
        assert!(
            matches!(unsupported, EngineError::Rpc { code: -38005, .. }),
            "{unsupported:?}"
        );

        let too_deep = rpc_error(RpcErr::TooDeepReorg("64 blocks".into()));
        assert!(
            matches!(too_deep, EngineError::Rpc { code: -38006, .. }),
            "{too_deep:?}"
        );
    }

    const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn a_timed_out_call_is_asked_again() {
        let calls = std::cell::Cell::new(0);
        let answer = ask("engine_test", ATTEMPT_TIMEOUT, 3, true, || {
            calls.set(calls.get() + 1);
            let answers_now = calls.get() == 3;
            async move {
                if !answers_now {
                    tokio::time::sleep(2 * ATTEMPT_TIMEOUT).await;
                }
                Ok(serde_json::json!("VALID"))
            }
        })
        .await;

        assert_eq!(answer.expect("the third attempt answers"), "VALID");
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_that_keeps_timing_out_spends_the_whole_ladder() {
        let calls = std::cell::Cell::new(0);
        let started = tokio::time::Instant::now();
        let answer = ask("engine_test", ATTEMPT_TIMEOUT, 3, true, || {
            calls.set(calls.get() + 1);
            std::future::pending::<Result<serde_json::Value, RpcErr>>()
        })
        .await;

        assert!(
            matches!(answer, Err(EngineError::Timeout(timeout)) if timeout == ATTEMPT_TIMEOUT),
            "{answer:?}"
        );
        assert_eq!(calls.get(), 3);
        // Three timeouts and the two backoffs between them, as over HTTP.
        let ladder = 3 * ATTEMPT_TIMEOUT + ENGINE_INITIAL_BACKOFF * (1 + BACKOFF_MULTIPLIER);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= ladder && elapsed < ladder + Duration::from_millis(10),
            "{elapsed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_handler_error_is_not_asked_again() {
        let calls = std::cell::Cell::new(0);
        let answer = ask("engine_test", ATTEMPT_TIMEOUT, 3, true, || {
            calls.set(calls.get() + 1);
            async { Err(RpcErr::UnsupportedFork("Amsterdam".into())) }
        })
        .await;

        assert!(
            matches!(answer, Err(EngineError::Rpc { code: -38005, .. })),
            "{answer:?}"
        );
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_one_attempt_method_is_not_asked_again() {
        let calls = std::cell::Cell::new(0);
        let answer = ask("engine_test", ATTEMPT_TIMEOUT, 1, false, || {
            calls.set(calls.get() + 1);
            std::future::pending::<Result<serde_json::Value, RpcErr>>()
        })
        .await;

        assert!(matches!(answer, Err(EngineError::Timeout(_))), "{answer:?}");
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn a_payload_id_is_its_eight_bytes_big_endian() {
        assert_eq!(payload_id_u64(PayloadId([0, 0, 0, 0, 0, 0, 1, 2])), 0x0102);
    }
}
