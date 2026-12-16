//! The Ethereum Beacon API, served by `ethlambda beacon`.
//!
//! One file per endpoint group. Everything here reads a beacon `Store` through
//! the chain-agnostic accessors only: `Store::head_state`, `head_slot`,
//! `get_block` and `get_block_header` are lean-only and panic on a beacon
//! store, so none of them may appear below this line.

use axum::{
    Router,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use ethlambda_storage::Store;
use serde::Serialize;

use crate::shared::block_id::IdError;

pub(crate) mod admission;
#[cfg(test)]
mod benches;
pub(crate) mod bid_selection;
pub(crate) mod bids;
pub(crate) mod blinded_blocks;
pub(crate) mod blobs;
pub(crate) mod blocks;
pub(crate) mod builder_client;
pub(crate) mod builder_config;
pub(crate) mod builder_flow;
pub(crate) mod builder_preferences;
pub(crate) mod builders;
pub(crate) mod coalesce;
pub(crate) mod config;
pub(crate) mod debug;
pub(crate) mod envelopes;
pub(crate) mod events;
pub(crate) mod genesis;
pub(crate) mod gloas_proposal;
pub(crate) mod gloas_states;
pub(crate) mod graffiti;
pub(crate) mod headers;
pub(crate) mod json_bytes;
pub(crate) mod light_client;
pub(crate) mod node;
pub(crate) mod operations;
pub(crate) mod pool;
#[cfg(test)]
mod pq_api_tests;
#[cfg(test)]
mod pq_validator_client_tests;
pub(crate) mod proposal;
pub(crate) mod proposer_preferences;
pub(crate) mod ptc;
pub(crate) mod publication;
pub(crate) mod registrations;
pub(crate) mod rewards;
pub(crate) mod state_queries;
pub(crate) mod states;
pub(crate) mod submissions;
pub(crate) mod sync_committee;
pub(crate) mod validator;
#[cfg(test)]
mod validator_client_tests;
pub(crate) mod validator_ids;

/// How many times the thread serving a request serialized or hashed a value
/// through this crate's helpers, for the tests that hold a path to doing
/// neither. Per thread, so tests running beside each other do not count each
/// other's work; a handler that finishes without yielding runs on the thread
/// of the test driving it.
#[cfg(test)]
pub(crate) mod work {
    use std::cell::Cell;

    thread_local! {
        static SERIALIZED: Cell<usize> = const { Cell::new(0) };
        static HASHED: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn serialized() {
        SERIALIZED.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn hashed() {
        HASHED.with(|count| count.set(count.get() + 1));
    }

    /// `(serializations, hashes)` so far on this thread.
    pub(crate) fn counts() -> (usize, usize) {
        (SERIALIZED.with(Cell::get), HASHED.with(Cell::get))
    }
}

/// Request-body cap for the routes that accept blocks, envelopes and blobs.
///
/// Axum's default is 2 MiB, which a fulu `SignedBlockContents` outgrows at
/// about 14 blobs (each blob is 131072 bytes, plus 128 cell proofs of 48 bytes,
/// 6144 bytes, per blob). The preset's `MAX_BLOB_COMMITMENTS_PER_BLOCK` (4096,
/// roughly 550 MB) is no practical bound, so this is sized from what the blob
/// schedule allows in practice instead: a generous 128 blobs and their cell
/// proofs come to about 17.5 MiB, a maximal execution payload (the gloas
/// envelope carries it whole) takes up to roughly 16 MiB more, and the rest is
/// margin for the block and its operations. Applied per route, never router-wide.
pub(crate) const MAX_PUBLISH_BODY_BYTES: usize = 64 * 1024 * 1024;

/// The wrapper every fork-versioned Beacon API payload travels in.
///
/// The fork travels here rather than inside `data` because the containers are
/// serialized untagged: an `/eth/v2/beacon/blocks/{id}` body is the block
/// itself, and `version` is how a caller knows which fork's shape it just
/// parsed.
#[derive(Debug, Serialize)]
pub(crate) struct Envelope<T> {
    /// The fork the `data` container belongs to.
    pub(crate) version: &'static str,
    /// Whether the execution payload behind this block is still unverified.
    pub(crate) execution_optimistic: bool,
    /// Whether this block is at or below the finalized checkpoint.
    pub(crate) finalized: bool,
    pub(crate) data: T,
}

/// The wrapper an unversioned Beacon API read travels in: [`Envelope`]
/// without the fork, for the responses whose `data` is the same shape in
/// every fork (a root, committees, balances).
#[derive(Debug, Serialize)]
pub(crate) struct Flagged<T> {
    pub(crate) execution_optimistic: bool,
    pub(crate) finalized: bool,
    pub(crate) data: T,
}

/// The values a list-valued query names for `name`: every occurrence, each
/// split on commas, as the Beacon API takes repeated and comma-separated lists
/// alike. Empty pieces (`?id=` or a trailing comma) are skipped. For a
/// parameter that takes one value, read [`query_scalar`] instead.
pub(crate) fn query_values<'a>(
    pairs: &'a [(String, String)],
    name: &'a str,
) -> impl Iterator<Item = &'a str> + 'a {
    pairs
        .iter()
        .filter(move |(key, _)| key == name)
        .flat_map(|(_, value)| value.split(','))
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// The one value a query names for the scalar parameter `name`, exactly as
/// sent, or `None` when the query does not name it. A `400` naming `name`
/// when it is named more than once, an empty occurrence included (`?slot=1&
/// slot=`), or when its one value is empty: a scalar is never split on commas,
/// trimmed, or read past an occurrence that names nothing.
pub(crate) fn query_scalar<'a>(
    pairs: &'a [(String, String)],
    name: &str,
) -> Result<Option<&'a str>, ApiError> {
    let mut occurrences = pairs
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.as_str());
    let Some(value) = occurrences.next() else {
        return Ok(None);
    };
    if occurrences.next().is_some() {
        return Err(ApiError::BadRequestDetail(format!(
            "{name} may be given once"
        )));
    }
    if value.is_empty() {
        return Err(ApiError::BadRequestDetail(format!("{name} is empty")));
    }
    Ok(Some(value))
}

/// The one unsigned integer a query names for `name` ([`query_scalar`]), or
/// `None` when it names none; a `400` naming `name` when the value is not a
/// strict unsigned decimal ([`parse_strict_u64`]), or when the query names it
/// more than once or empty.
pub(crate) fn query_u64(pairs: &[(String, String)], name: &str) -> Result<Option<u64>, ApiError> {
    let Some(value) = query_scalar(pairs, name)? else {
        return Ok(None);
    };
    parse_strict_u64(value)
        .map(Some)
        .ok_or_else(|| ApiError::BadRequestDetail(format!("invalid {name}: {value}")))
}

/// `text` as an unsigned decimal integer, or `None` unless it is one: ASCII
/// digits only, at least one, and no more than `u64::MAX`. Rust's own `u64`
/// parser also takes a leading `+`, which the Beacon API's `uint64` strings
/// never carry; no sign, whitespace or other character is accepted here.
pub(crate) fn parse_strict_u64(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.bytes().try_fold(0u64, |value, digit| {
        value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    })
}

/// A response whose body is `bytes` in `encoding`, tagged with its content
/// type.
pub(crate) fn encoded_response(
    bytes: Vec<u8>,
    encoding: crate::shared::content::Encoding,
) -> Response {
    encoded_body_response(axum::body::Body::from(bytes), encoding)
}

/// [`encoded_response`] for a body built elsewhere, such as one that holds
/// an admission permit until it has been sent (`admission::permit_body`).
pub(crate) fn encoded_body_response(
    body: axum::body::Body,
    encoding: crate::shared::content::Encoding,
) -> Response {
    let content_type = match encoding {
        crate::shared::content::Encoding::Ssz => crate::SSZ_CONTENT_TYPE,
        crate::shared::content::Encoding::Json => crate::JSON_CONTENT_TYPE,
    };
    body_response(body, content_type)
}

/// A Beacon API error body.
///
/// `{"code": …, "message": …}`, deliberately not the lean surface's
/// `{"error": …}`: they are two different APIs and each external consumer
/// parses the shape its own specification names.
///
/// `Clone` so one shared computation's error can be handed to every request
/// that waited on it (`coalesce::SingleFlight`).
#[derive(Debug, Clone)]
pub(crate) enum ApiError {
    BadRequest(&'static str),
    /// A 400 whose message names the offending input, which a fixed string
    /// cannot (`Invalid topic: weather_forecast`).
    BadRequestDetail(String),
    NotFound(&'static str),
    Internal(&'static str),
    /// A request this node cannot answer right now, typically because its
    /// execution client did not (the Beacon API's 503).
    ServiceUnavailable(&'static str),
    /// A request body in an encoding this endpoint does not take (415). A
    /// client that posted SSZ and gets this one falls back to JSON.
    UnsupportedMediaType(&'static str),
    /// An endpoint the specification lets a node leave unimplemented (501),
    /// such as the distributed-validator selection endpoints.
    NotImplemented(&'static str),
    /// An `Accept` header refusing every encoding the endpoint serves (406).
    NotAcceptable(&'static str),
    /// A query naming more ids than the endpoint takes in a URL (414).
    UriTooLong(&'static str),
}

impl From<IdError> for ApiError {
    fn from(err: IdError) -> Self {
        match err {
            IdError::Malformed => ApiError::BadRequest("invalid block id"),
            IdError::NotFound => ApiError::NotFound("block not found"),
            IdError::Storage => ApiError::Internal("store read failed"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message): (_, std::borrow::Cow<'static, str>) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m.into()),
            ApiError::BadRequestDetail(m) => (StatusCode::BAD_REQUEST, m.into()),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, m.into()),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m.into()),
            ApiError::ServiceUnavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m.into()),
            ApiError::UnsupportedMediaType(m) => (StatusCode::UNSUPPORTED_MEDIA_TYPE, m.into()),
            ApiError::NotImplemented(m) => (StatusCode::NOT_IMPLEMENTED, m.into()),
            ApiError::NotAcceptable(m) => (StatusCode::NOT_ACCEPTABLE, m.into()),
            ApiError::UriTooLong(m) => (StatusCode::URI_TOO_LONG, m.into()),
        };
        let body = serde_json::json!({ "code": status.as_u16(), "message": message });
        let mut response = crate::json_response(body);
        *response.status_mut() = status;
        response
    }
}

/// How a request body is encoded, from its `Content-Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyEncoding {
    Json,
    Ssz,
}

impl BodyEncoding {
    /// An absent `Content-Type` is read as JSON, which is what every client
    /// that predates SSZ submission sends. Anything else is a 415 rather than a
    /// guess, so a client that tries SSZ first learns which one this node
    /// wants. The media type is matched ignoring ASCII case, as RFC 9110
    /// has it (`Application/JSON` is JSON), and its parameters are ignored. A
    /// value that is not visible ASCII names no media type, so it is a 415
    /// too, not read as an absent header.
    pub(crate) fn from_headers(headers: &axum::http::HeaderMap) -> Result<Self, ApiError> {
        let unsupported = || {
            ApiError::UnsupportedMediaType(
                "Content-Type must be application/json or application/octet-stream",
            )
        };
        let Some(raw) = headers.get(axum::http::header::CONTENT_TYPE) else {
            return Ok(Self::Json);
        };
        let content_type = raw.to_str().map_err(|_| unsupported())?;
        let media_type = content_type.split(';').next().unwrap_or("").trim();
        if media_type.eq_ignore_ascii_case("application/json") {
            Ok(Self::Json)
        } else if media_type.eq_ignore_ascii_case(crate::SSZ_CONTENT_TYPE) {
            Ok(Self::Ssz)
        } else {
            Err(unsupported())
        }
    }

    /// Decode one container in this encoding, or `None` when the body is not
    /// one. JSON and SSZ go through the same type, so what follows a decode
    /// cannot depend on which one the client chose.
    pub(crate) fn decode<T>(self, body: &[u8]) -> Option<T>
    where
        T: serde::de::DeserializeOwned + libssz::SszDecode,
    {
        match self {
            Self::Json => serde_json::from_slice(body).ok(),
            Self::Ssz => T::from_ssz_bytes(body).ok(),
        }
    }
}

/// The encoding a beacon response is served in, from the request's `Accept`
/// (every field line of it, [`crate::shared::content::accept_header`]), or a
/// `406` when it accepts neither JSON nor SSZ, or a line of it is not visible
/// ASCII.
pub(crate) fn accepted_encoding(
    headers: &axum::http::HeaderMap,
) -> Result<crate::shared::content::Encoding, ApiError> {
    const REFUSED: ApiError =
        ApiError::NotAcceptable("Accept must allow application/json or application/octet-stream");
    let accept = crate::shared::content::accept_header(headers).map_err(|_| REFUSED)?;
    crate::shared::content::Encoding::negotiate(accept.as_deref()).ok_or(REFUSED)
}

/// `Accept` for a route whose answer is JSON only: the header is absent or
/// weighs JSON above zero ([`crate::shared::content::accepts_json`]), every
/// field line of it read as [`accepted_encoding`] reads them. A header
/// refusing JSON (`application/octet-stream` alone, or
/// `application/json;q=0`) is a `406`, as RFC 9110 has it, never a JSON body
/// the client said it cannot take; so is a line that is not visible ASCII,
/// which names no type JSON could match.
pub(crate) fn require_json_accept(headers: &axum::http::HeaderMap) -> Result<(), ApiError> {
    const REFUSED: ApiError = ApiError::NotAcceptable("Accept must allow application/json");
    let accept = crate::shared::content::accept_header(headers).map_err(|_| REFUSED)?;
    if crate::shared::content::accepts_json(accept.as_deref()) {
        Ok(())
    } else {
        Err(REFUSED)
    }
}

/// [`require_json_accept`] as a route layer, for the routes whose answer is
/// JSON only: a request whose `Accept` refuses JSON is a `406` before the
/// handler runs.
pub(crate) async fn json_only(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    match require_json_accept(request.headers()) {
        Ok(()) => next.run(request).await,
        Err(err) => err.into_response(),
    }
}

/// [`require_json_content_type`] as a layer on a route that reads its body as
/// JSON: it looks at the headers alone, so a body of another type is a `415`
/// before any of it is read, however long it is, rather than whatever reading
/// it would have answered first (a `413` for one past the size limit).
pub(crate) async fn json_body_only(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    match require_json_content_type(request.headers()) {
        Ok(()) => next.run(request).await,
        Err(err) => err.into_response(),
    }
}

/// `Content-Type` for a request body a route reads as JSON only: absent (the
/// body is taken as JSON) or `application/json`, with any parameters and in
/// any letter case. Anything else is a `415`.
pub(crate) fn require_json_content_type(headers: &axum::http::HeaderMap) -> Result<(), ApiError> {
    let Some(raw) = headers.get(axum::http::header::CONTENT_TYPE) else {
        return Ok(());
    };
    let is_json = raw.to_str().is_ok_and(|content_type| {
        content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json")
    });
    if is_json {
        Ok(())
    } else {
        Err(ApiError::UnsupportedMediaType(
            "Content-Type must be application/json",
        ))
    }
}

/// A response whose body was encoded elsewhere (on the blocking pool), tagged
/// with `content_type`.
pub(crate) fn body_response(body: axum::body::Body, content_type: &'static str) -> Response {
    let mut response = Response::new(body);
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(content_type),
    );
    response
}

/// `value` as JSON bytes, or a `500` naming nothing about it.
pub(crate) fn to_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ApiError> {
    #[cfg(test)]
    work::serialized();
    serde_json::to_vec(value).map_err(encoding_failed)
}

pub(crate) fn encoding_failed(err: serde_json::Error) -> ApiError {
    tracing::error!(%err, "Encoding a Beacon API response failed");
    ApiError::Internal("encoding the response failed")
}

/// Report an object the API accepted on the event stream, when the node has an
/// [`EventBus`](ethlambda_blockchain::EventBus) and anyone listens.
///
/// `event` builds the payload only behind that check. A handler whose payload
/// is the object it then moves into the publish copies it beforehand with
/// [`copy_if_listened`], which asks the same question. The bus is an
/// `Option<Extension<_>>` on the handlers that call this, so a router built
/// without one (the handlers' own tests) still serves.
pub(crate) fn emit_accepted(
    events: Option<&ethlambda_blockchain::EventBus>,
    kind: ethlambda_network_api::GossipEventKind,
    event: impl FnOnce() -> ethlambda_network_api::GossipEvent,
) {
    use ethlambda_network_api::GossipEventSink;
    if let Some(events) = events.filter(|events| is_listened(events, kind)) {
        GossipEventSink::emit(events, event());
    }
}

/// Whether anything would receive an event of `kind`: a subscriber to its
/// own topic, or to every event. A subscriber to other topics alone is not
/// one, so it costs no copy.
fn is_listened(
    events: &ethlambda_blockchain::EventBus,
    kind: ethlambda_network_api::GossipEventKind,
) -> bool {
    ethlambda_network_api::GossipEventSink::has_subscribers_for(events, kind)
}

/// A copy of `object` for [`emit_accepted`], made only when the node has an
/// event bus and anyone listens.
///
/// The submission handlers move the object into its publish before they know
/// whether it went out, so the event needs its own copy, and most nodes have
/// no subscriber to pay a bid's KZG commitments for.
pub(crate) fn copy_if_listened<T: Clone>(
    events: Option<&ethlambda_blockchain::EventBus>,
    kind: ethlambda_network_api::GossipEventKind,
    object: &T,
) -> Option<T> {
    events
        .is_some_and(|events| is_listened(events, kind))
        .then(|| object.clone())
}

/// Decode the array a batch-submission endpoint takes, as JSON or as the SSZ
/// `List[T, ...]` of the same elements, by the request's `Content-Type`.
/// The fork a gloas-era container for `slot` is tagged with in a response:
/// the slot's own fork once that is gloas or later, and gloas before, since
/// the containers behind these endpoints (bids, payload attestations,
/// proposer preferences) exist from gloas on and heze keeps them unchanged.
pub(crate) fn envelope_era_fork(
    config: &ethlambda_types::beacon::config::Config,
    slot: u64,
) -> ethlambda_types::beacon::fork::ForkName {
    use ethlambda_types::beacon::fork::ForkName;
    let epoch = ethlambda_types::beacon::signing::compute_epoch_at_slot(slot);
    let fork = config.fork_at_epoch(epoch);
    if fork.has_payload_envelopes() {
        fork
    } else {
        ForkName::Gloas
    }
}

pub(crate) fn decode_list<T>(
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Result<Vec<T>, ApiError>
where
    T: serde::de::DeserializeOwned + libssz::SszDecode,
{
    let invalid = || ApiError::BadRequest("invalid request body");
    match BodyEncoding::from_headers(headers)? {
        BodyEncoding::Json => serde_json::from_slice(body).map_err(|_| invalid()),
        BodyEncoding::Ssz => {
            <Vec<T> as libssz::SszDecode>::from_ssz_bytes(body).map_err(|_| invalid())
        }
    }
}

/// The fork `Eth-Consensus-Version` names: `None` when the header is absent, a
/// 400 when it names no fork.
pub(crate) fn header_fork(
    headers: &axum::http::HeaderMap,
) -> Result<Option<ethlambda_types::beacon::fork::ForkName>, ApiError> {
    let Some(value) = headers.get("eth-consensus-version") else {
        return Ok(None);
    };
    value
        .to_str()
        .ok()
        .and_then(ethlambda_types::beacon::fork::ForkName::parse)
        .map(Some)
        .ok_or(ApiError::BadRequest("Eth-Consensus-Version names no fork"))
}

/// Decode one container that PQ signs with leanXMSS and every earlier fork
/// with BLS: `P`, PQ's, when `pq` says the body is PQ's, `G` when it says it
/// is not, and whichever one the body is when it does not say. The two
/// signatures differ in length, so a body is at most one of them.
pub(crate) fn decode_either<G, P, E>(
    encoding: BodyEncoding,
    body: &[u8],
    pq: Option<bool>,
) -> Option<E>
where
    G: serde::de::DeserializeOwned + libssz::SszDecode,
    P: serde::de::DeserializeOwned + libssz::SszDecode,
    E: From<G> + From<P>,
{
    let as_pq = || encoding.decode::<P>(body).map(E::from);
    let as_earlier = || encoding.decode::<G>(body).map(E::from);
    match pq {
        Some(true) => as_pq(),
        Some(false) => as_earlier(),
        None => as_earlier().or_else(as_pq),
    }
}

/// [`decode_either`] for the array a batch-submission endpoint takes. Every
/// element is one fork's: an array of both is refused.
pub(crate) fn decode_either_list<G, P, E>(
    headers: &axum::http::HeaderMap,
    body: &[u8],
    pq: Option<bool>,
) -> Result<Vec<E>, ApiError>
where
    G: serde::de::DeserializeOwned + libssz::SszDecode,
    P: serde::de::DeserializeOwned + libssz::SszDecode,
    E: From<G> + From<P>,
{
    let as_pq =
        || decode_list::<P>(headers, body).map(|list| list.into_iter().map(E::from).collect());
    let as_earlier =
        || decode_list::<G>(headers, body).map(|list| list.into_iter().map(E::from).collect());
    match pq {
        Some(true) => as_pq(),
        Some(false) => as_earlier(),
        None => as_earlier().or_else(|_| as_pq()),
    }
}

/// Every route this surface serves.
///
/// Deliberately not a superset of [`crate::build_api_router`]: the `/lean/v0`
/// handlers read lean state variants and metadata keys a beacon directory
/// does not carry, so serving both off one store would answer lean questions
/// with beacon data, or panic trying.
pub(crate) fn routes(version: &'static str, peer_id: String) -> Router<Store> {
    // One payload cache for the production, envelope and block publication
    // routes: a publication reads there what this node built.
    let cache = gloas_proposal::PayloadCache::default();
    Router::new()
        .merge(blocks::routes())
        .merge(blobs::routes())
        .merge(events::routes())
        .merge(envelopes::routes())
        .merge(headers::routes())
        .merge(states::routes())
        .merge(state_queries::routes())
        .merge(genesis::routes())
        .merge(config::routes())
        .merge(debug::routes())
        .merge(node::routes(version, peer_id))
        .merge(validator::routes())
        .merge(builder_preferences::routes())
        .merge(registrations::routes())
        .merge(pool::routes())
        .merge(operations::routes())
        .merge(proposal::routes_sharing(cache.clone()))
        .merge(gloas_proposal::routes_sharing(cache))
        .merge(ptc::routes())
        .merge(bids::routes())
        .merge(proposer_preferences::routes())
        .merge(builders::routes())
        .merge(gloas_states::routes())
        .merge(sync_committee::routes())
        .merge(light_client::routes())
        .merge(rewards::routes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;

    fn pairs(query: &[(&str, &str)]) -> Vec<(String, String)> {
        query
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// ASCII decimal digits only, at least one, up to `u64::MAX`.
    #[test]
    fn a_strict_u64_is_ascii_digits_only() {
        for (text, value) in [
            ("0", 0),
            ("9", 9),
            ("0042", 42),
            ("18446744073709551615", u64::MAX),
        ] {
            assert_eq!(parse_strict_u64(text), Some(value), "{text}");
        }
        for text in [
            "",
            "+1",
            "-1",
            "-0",
            " 1",
            "1 ",
            "\t1",
            "1,2",
            "1_000",
            "0x10",
            "1e3",
            "18446744073709551616",
            "99999999999999999999999",
            "\u{0661}",
        ] {
            assert_eq!(parse_strict_u64(text), None, "{text:?}");
        }
    }

    /// A scalar parameter is named at most once, never empty, and read as
    /// sent: an empty occurrence beside a valid one, a comma-separated pair,
    /// or a padded value is a `400`, never one value picked out of several.
    #[test]
    fn a_scalar_query_parameter_is_named_once_and_never_empty() {
        assert_eq!(query_u64(&pairs(&[]), "slot").unwrap(), None);
        assert_eq!(query_u64(&pairs(&[("epoch", "3")]), "slot").unwrap(), None);
        assert_eq!(
            query_u64(&pairs(&[("slot", "12"), ("epoch", "3")]), "slot").unwrap(),
            Some(12)
        );
        for query in [
            &[("slot", "")][..],
            &[("slot", "1"), ("slot", "")],
            &[("slot", ""), ("slot", "1")],
            &[("slot", "1"), ("slot", "1")],
            &[("slot", "1,")],
            &[("slot", "1,2")],
            &[("slot", " 1")],
            &[("slot", "+1")],
            &[("slot", "18446744073709551616")],
        ] {
            assert!(
                matches!(
                    query_u64(&pairs(query), "slot"),
                    Err(ApiError::BadRequestDetail(_))
                ),
                "{query:?}"
            );
        }
        assert_eq!(
            query_scalar(&pairs(&[("root", "0xab")]), "root").unwrap(),
            Some("0xab")
        );
    }

    /// Both negotiations read every `Accept` line, and refuse with a `406`
    /// a header any line of which is not visible ASCII, on the routes that
    /// serve both encodings and on the JSON-only ones alike.
    #[test]
    fn accept_is_read_from_every_line_and_an_unreadable_one_is_a_406() {
        use crate::shared::content::Encoding;
        use axum::http::{HeaderMap, HeaderValue, header::ACCEPT};

        let headers = |lines: &[&[u8]]| {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append(ACCEPT, HeaderValue::from_bytes(line).unwrap());
            }
            headers
        };
        let not_acceptable =
            |result: Result<(), ApiError>| matches!(result, Err(ApiError::NotAcceptable(_)));

        // A later line counts as much as the first.
        let ssz_second = headers(&[b"text/html", b"application/octet-stream"]);
        assert_eq!(accepted_encoding(&ssz_second).unwrap(), Encoding::Ssz);
        let json_second = headers(&[b"application/octet-stream", b"application/json"]);
        assert!(require_json_accept(&json_second).is_ok());
        let both_refused = headers(&[b"application/octet-stream;q=0", b"application/json;q=0"]);
        assert!(not_acceptable(accepted_encoding(&both_refused).map(drop)));
        assert!(not_acceptable(require_json_accept(&both_refused)));

        // An unreadable line is refused wherever it is, never read as absent.
        for lines in [
            &[b"application/json\xff".as_slice()][..],
            &[b"application/json".as_slice(), b"\xe9"][..],
            &[b"\xe9".as_slice(), b"application/octet-stream"][..],
        ] {
            let unreadable = headers(lines);
            assert!(
                not_acceptable(accepted_encoding(&unreadable).map(drop)),
                "{lines:?}"
            );
            assert!(
                not_acceptable(require_json_accept(&unreadable)),
                "{lines:?}"
            );
        }

        // No header at all is still JSON.
        assert_eq!(
            accepted_encoding(&HeaderMap::new()).unwrap(),
            Encoding::Json
        );
        assert!(require_json_accept(&HeaderMap::new()).is_ok());
    }

    #[tokio::test]
    async fn an_error_body_uses_the_beacon_shape() {
        let response = ApiError::NotFound("block not found").into_response();
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // The Beacon API's shape, not the lean surface's `{"error": ...}`.
        assert_eq!(json["code"], 404);
        assert_eq!(json["message"], "block not found");
    }

    #[tokio::test]
    async fn not_implemented_is_a_501_in_the_beacon_shape() {
        let response = ApiError::NotImplemented("not supported").into_response();
        assert_eq!(response.status(), axum::http::StatusCode::NOT_IMPLEMENTED);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], 501);
        assert_eq!(json["message"], "not supported");
    }

    #[test]
    fn a_malformed_id_is_a_400_and_an_absent_one_a_404() {
        assert_eq!(
            ApiError::from(IdError::Malformed).into_response().status(),
            axum::http::StatusCode::BAD_REQUEST
        );
        assert_eq!(
            ApiError::from(IdError::NotFound).into_response().status(),
            axum::http::StatusCode::NOT_FOUND
        );
    }

    fn content_type(value: axum::http::HeaderValue) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::CONTENT_TYPE, value);
        headers
    }

    /// Media types are matched ignoring ASCII case, with parameters and the
    /// space around them ignored; an absent header is JSON.
    #[test]
    fn a_body_encoding_is_read_from_the_content_type_in_any_case() {
        assert_eq!(
            BodyEncoding::from_headers(&axum::http::HeaderMap::new()).unwrap(),
            BodyEncoding::Json
        );
        for (value, expected) in [
            ("application/json", BodyEncoding::Json),
            ("Application/JSON", BodyEncoding::Json),
            ("APPLICATION/JSON", BodyEncoding::Json),
            ("Application/JSON; charset=utf-8", BodyEncoding::Json),
            ("  application/json ;charset=UTF-8", BodyEncoding::Json),
            ("application/octet-stream", BodyEncoding::Ssz),
            ("Application/Octet-Stream", BodyEncoding::Ssz),
            ("APPLICATION/OCTET-STREAM; q=1", BodyEncoding::Ssz),
        ] {
            let headers = content_type(axum::http::HeaderValue::from_static(value));
            assert_eq!(
                BodyEncoding::from_headers(&headers).unwrap(),
                expected,
                "{value}"
            );
        }
    }

    /// Any other media type, one that merely starts like an accepted one
    /// included, and a value that is not visible ASCII are a 415.
    #[test]
    fn an_unsupported_or_unreadable_content_type_is_a_415() {
        for value in [
            "",
            "text/plain",
            "Text/Plain",
            "application/jsonx",
            "Application/JSONX",
            "application/octet-streamjunk",
            "application/json-seq",
            "multipart/form-data",
        ] {
            let headers = content_type(axum::http::HeaderValue::from_static(value));
            let err = BodyEncoding::from_headers(&headers).unwrap_err();
            assert_eq!(
                err.into_response().status(),
                axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{value:?}"
            );
        }
        for bytes in [
            &b"application/json\xff"[..],
            &b"\xe9application/octet-stream"[..],
        ] {
            let value = axum::http::HeaderValue::from_bytes(bytes).unwrap();
            assert!(value.to_str().is_err(), "not visible ASCII");
            let err = BodyEncoding::from_headers(&content_type(value)).unwrap_err();
            assert_eq!(
                err.into_response().status(),
                axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{bytes:?}"
            );
        }
    }

    /// The JSON-only routes answer `406` to an `Accept` refusing JSON, before
    /// their handler runs, and still serve one that weighs JSON above zero;
    /// the POST routes reading a JSON body answer `415` to another
    /// `Content-Type`, matched in any letter case.
    #[tokio::test]
    async fn json_only_routes_refuse_what_the_client_cannot_take() {
        use axum::http::{Request, StatusCode, header};
        use tower::ServiceExt as _;

        let fixture = crate::test_utils::beacon_fixture(64);
        let app = crate::build_beacon_api_router(fixture.store, "ethlambda/test", "peer".into());
        let send = |request: Request<axum::body::Body>| {
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };
        let get = |uri: &str, accept: &str| {
            Request::get(uri)
                .header(header::ACCEPT, accept)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let json_only = [
            "/eth/v1/beacon/states/head/root",
            "/eth/v1/beacon/states/head/committees",
            "/eth/v1/beacon/states/head/sync_committees",
            "/eth/v1/beacon/states/head/randao",
            "/eth/v1/beacon/states/head/fork",
            "/eth/v1/beacon/states/head/finality_checkpoints",
            "/eth/v1/beacon/states/head/validators",
            "/eth/v1/beacon/states/head/validators/0",
            "/eth/v1/beacon/blocks/head/root",
            "/eth/v2/beacon/blocks/head/attestations",
            "/eth/v1/beacon/headers",
            "/eth/v1/beacon/headers/head",
            "/eth/v1/beacon/genesis",
            "/eth/v1/config/spec",
            "/eth/v1/config/fork_schedule",
            "/eth/v1/config/deposit_contract",
            "/eth/v1/node/syncing",
            "/eth/v1/node/version",
            "/eth/v1/node/peer_count",
            "/eth/v2/debug/beacon/heads",
            "/eth/v2/debug/fork_choice",
            "/eth/v2/beacon/pool/attestations",
        ];
        for uri in json_only {
            for refused in [
                "application/octet-stream",
                "application/json;q=0",
                "application/json;q=0, application/octet-stream",
            ] {
                assert_eq!(
                    send(get(uri, refused)).await,
                    StatusCode::NOT_ACCEPTABLE,
                    "{uri} with {refused}"
                );
            }
            assert_ne!(
                send(get(uri, "application/octet-stream, application/json;q=0.5")).await,
                StatusCode::NOT_ACCEPTABLE,
                "{uri} accepting JSON at a lower weight"
            );
        }
        assert_eq!(
            send(get("/eth/v1/beacon/states/head/root", "*/*")).await,
            StatusCode::OK
        );

        let post = |uri: &str, content_type: &str, body: &'static str| {
            Request::post(uri)
                .header(header::CONTENT_TYPE, content_type)
                .body(axum::body::Body::from(body))
                .unwrap()
        };
        for uri in [
            "/eth/v1/beacon/states/head/validator_balances",
            "/eth/v1/beacon/states/head/validator_identities",
            "/eth/v1/beacon/states/head/validators",
            "/eth/v1/beacon/states/head/builders",
        ] {
            for unsupported in [
                "text/plain",
                "application/octet-stream",
                "application/jsonx",
            ] {
                assert_eq!(
                    send(post(uri, unsupported, "[]")).await,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "{uri} with {unsupported}"
                );
            }
        }
        for uri in [
            "/eth/v1/beacon/states/head/validator_balances",
            "/eth/v1/beacon/states/head/validator_identities",
        ] {
            assert_eq!(
                send(post(uri, "Application/JSON; charset=utf-8", "[\"0\"]")).await,
                StatusCode::OK,
                "{uri}"
            );
        }
        assert_eq!(
            send(post(
                "/eth/v1/beacon/states/head/validators",
                "APPLICATION/json",
                "{}"
            ))
            .await,
            StatusCode::OK
        );
    }

    #[test]
    fn the_envelope_names_the_fork_and_the_flags() {
        let envelope = Envelope {
            version: "deneb",
            execution_optimistic: true,
            finalized: false,
            data: serde_json::json!({"slot": "1"}),
        };
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(json["version"], "deneb");
        assert_eq!(json["execution_optimistic"], true);
        assert_eq!(json["finalized"], false);
        assert_eq!(json["data"]["slot"], "1");
    }
}
