//! `POST /eth/v1/beacon/execution_payload_bids`: a builder's bid handed to this
//! node, validated with the gossip rules, pooled in the shared
//! `BuilderMarket` and gossiped on `execution_payload_bid`.
//!
//! The rules are the topic's own (`gossip::execution_payload_bid`), so a bid
//! that would draw a peer's penalty is refused here instead of being relayed.
//! A refusal is a 400 whatever the verdict: the specification has no 202 for
//! "valid but not forwarded", and a bid this node would ignore on gossip is one
//! it cannot vouch for to the network either.

use axum::{
    Extension, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use ethlambda_network_api::{GossipEvent, GossipEventKind, RpcToP2PRef};
use ethlambda_state_transition::beacon::{
    builder_market::{BidRefusal, SharedBuilderMarket},
    gossip::{
        Outcome,
        execution_payload_bid::{
            MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE, cheap_checks, stateful_checks_with_limit,
        },
    },
};
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    containers::{SignedExecutionPayloadBid, gloas, pq},
    fork::ForkName,
};
use tracing::{debug, warn};

use crate::beacon::{
    ApiError, BodyEncoding, admission::RpcAdmission, copy_if_listened, decode_either, emit_accepted,
};

pub(crate) fn routes() -> Router<Store> {
    Router::new().route("/eth/v1/beacon/execution_payload_bids", post(post_bid))
}

/// A 400 whose message names the verdict, in the Beacon API's error shape.
pub(crate) fn bad_request(message: String) -> Response {
    let body = serde_json::json!({ "code": 400, "message": message });
    let mut response = crate::json_response(body);
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

/// `"{outcome}: {reason}"`, the label pair of a verdict.
pub(crate) fn describe(outcome: &Outcome) -> String {
    let (outcome, reason) = outcome.labels();
    format!("{outcome}: {reason}")
}

pub(crate) fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// `Eth-Consensus-Version`, required, naming one of `allowed`: what the
/// Beacon API asks of a submission whose container depends on the fork.
pub(crate) fn require_consensus_version(
    headers: &HeaderMap,
    allowed: &[ForkName],
) -> Result<ForkName, ApiError> {
    let value = headers
        .get("eth-consensus-version")
        .ok_or(ApiError::BadRequest("Eth-Consensus-Version is required"))?;
    match value.to_str().ok().and_then(ForkName::parse) {
        Some(fork) if allowed.contains(&fork) => Ok(fork),
        _ => Err(ApiError::BadRequest(
            "Eth-Consensus-Version names a fork this endpoint does not take",
        )),
    }
}

/// `Eth-Consensus-Version` is optional, and must name `allowed` when given.
pub(crate) fn require_version(headers: &HeaderMap, allowed: &[ForkName]) -> Result<(), ApiError> {
    let Some(value) = headers.get("eth-consensus-version") else {
        return Ok(());
    };
    match value.to_str().ok().and_then(ForkName::parse) {
        Some(fork) if allowed.contains(&fork) => Ok(()),
        _ => Err(ApiError::BadRequest(
            "Eth-Consensus-Version names a fork this endpoint does not take",
        )),
    }
}

/// `POST /eth/v1/beacon/execution_payload_bids`.
///
/// 1. `Eth-Consensus-Version` is required, and must name gloas, heze or PQ.
/// 2. An identical bid already pooled is a success without republishing, so a
///    builder that retries does not flood the topic.
/// 3. The cheap rules run inline and the stateful ones (cached states, the
///    signature) on the blocking pool under the API's submission gate.
/// 4. An accepted bid is reserved in the market (`BuilderMarket::reserve_bid`),
///    which re-runs the best-value and bid-limit rules under its lock but
///    changes nothing a reader sees: the bid is not pooled, counted, made the
///    best value or allowed to evict another until it has gone out. It is
///    then gossiped, and recorded only once the publish was handed to the
///    network actor. A failed publish drops the reservation, leaving the
///    market as it was, so a retry is validated and published afresh. The
///    identical bid being published by another request at that moment is a
///    retryable `503`, never a success it cannot vouch for yet. A bid that
///    would add a `(parent, builder)` pair to a slot already holding as many
///    as the market tracks (recorded or reserved) is a `400` and is not
///    published, since it could never be recorded.
async fn post_bid(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(market): Extension<SharedBuilderMarket>,
    events: Option<Extension<ethlambda_blockchain::EventBus>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Heze keeps gloas's bid container; PQ's is signed with leanXMSS.
    let fork =
        match require_consensus_version(&headers, &[ForkName::Gloas, ForkName::Heze, ForkName::Pq])
        {
            Ok(fork) => fork,
            Err(err) => return err.into_response(),
        };
    let encoding = match BodyEncoding::from_headers(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let size_bound = MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE
        + ethlambda_types::beacon::constants::XMSS_SIGNATURE_SIZE;
    if encoding == BodyEncoding::Ssz && body.len() > size_bound {
        return ApiError::BadRequest("the SignedExecutionPayloadBid exceeds its size bound")
            .into_response();
    }
    let Some(bid) = decode_either::<
        gloas::SignedExecutionPayloadBid,
        pq::SignedExecutionPayloadBid,
        SignedExecutionPayloadBid,
    >(encoding, &body, Some(fork == ForkName::Pq)) else {
        return ApiError::BadRequest("the body is not a SignedExecutionPayloadBid").into_response();
    };

    if market.contains_bid(&bid) {
        debug!(
            slot = bid.message().slot,
            builder_index = bid.message().builder_index,
            "Execution payload bid already pooled; not republishing"
        );
        return StatusCode::OK.into_response();
    }
    // On `Accept`, the builder's bid limit the stateful checks read.
    let checked = match cheap_checks(&market, &store, &bid, unix_ms()) {
        Ok(()) => {
            let (store, market, bid) = (store.clone(), market.clone(), bid.clone());
            let task = RpcAdmission::of(admission)
                .submission_jobs
                .run_blocking(move || stateful_checks_with_limit(&store, &market, &bid))
                .await;
            match task {
                Ok(checked) => checked,
                Err(err) => return err.into_response(),
            }
        }
        Err(outcome) => Err(outcome),
    };
    let bid_limit = match checked {
        Ok(bid_limit) => bid_limit,
        Err(verdict) => {
            let (outcome, reason) = verdict.labels();
            warn!(
                slot = bid.message().slot,
                builder_index = bid.message().builder_index,
                outcome,
                reason,
                "Refused a submitted execution payload bid"
            );
            return bad_request(describe(&verdict));
        }
    };
    // The state a stateful check read can have moved on, and a higher bid for
    // the slot and parent, or another of the builder's bids, can have been
    // recorded meanwhile: recording re-runs the best-value rule and the bid
    // limit under the market's lock.
    let slot = bid.message().slot;
    let builder_index = bid.message().builder_index;
    let reservation = match market.reserve_bid(&bid, bid_limit) {
        Ok(reservation) => reservation,
        // Published by a request that raced this one since the check above.
        Err(BidRefusal::Pooled) => return StatusCode::OK.into_response(),
        Err(BidRefusal::InFlight) => {
            return ApiError::ServiceUnavailable("an identical bid is being published; retry")
                .into_response();
        }
        Err(BidRefusal::Ignore(reason)) => {
            return bad_request(describe(&Outcome::Ignore(reason)));
        }
        // Published, it could never be recorded: refused before it goes out.
        Err(BidRefusal::SlotFull) => {
            warn!(
                slot,
                builder_index, "Refused a submitted execution payload bid: its slot is full"
            );
            return bad_request(
                "ignore: the slot already holds as many builder and parent pairs as it tracks"
                    .to_owned(),
            );
        }
    };
    let for_event = copy_if_listened(
        events.as_deref(),
        GossipEventKind::ExecutionPayloadBid,
        &bid,
    );
    if p2p.publish_execution_payload_bid(bid).is_err() {
        // Dropping the reservation leaves the market as it was.
        drop(reservation);
        return ApiError::Internal("the network actor is not running").into_response();
    }
    if !reservation.commit() {
        // A higher bid for the slot and parent was recorded while this one
        // was going out: it is published, but no longer the one to pool.
        debug!(
            slot,
            builder_index, "Published an execution payload bid outbid meanwhile; not pooled"
        );
    }
    if let Some(bid) = for_event {
        emit_accepted(
            events.as_deref(),
            GossipEventKind::ExecutionPayloadBid,
            || GossipEvent::ExecutionPayloadBid(Box::new(bid)),
        );
    }
    debug!(
        slot,
        builder_index, "Accepted execution payload bid for gossip"
    );
    StatusCode::OK.into_response()
}
