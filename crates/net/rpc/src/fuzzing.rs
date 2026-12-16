//! The Beacon API's request parsers, as the fuzz harness reaches them.
//!
//! Compiled only with the `fuzzing` feature, which `fuzz/` turns on and no
//! build of the node does. Every function here hands what a client sends to
//! the parser its route runs and answers in a type of its own, so the parsers
//! stay private to this crate and nothing is decided twice.

use axum::{
    extract::Query,
    http::{HeaderMap, HeaderName, HeaderValue, Uri, header},
    response::IntoResponse as _,
};
use ethlambda_types::beacon::primitives::BlsPubkey;

use crate::{
    beacon::{self, ApiError, rewards::Filter, states},
    shared::content,
};

/// The status a refused request is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused(pub u16);

impl From<ApiError> for Refused {
    fn from(err: ApiError) -> Self {
        Self(err.into_response().status().as_u16())
    }
}

/// A validator a request names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidatorId {
    Index(u64),
    Pubkey(BlsPubkey),
}

/// Which validators a rewards request asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatorFilter {
    All,
    Named(Vec<ValidatorId>),
}

/// The filter the body of `POST /eth/v1/beacon/rewards/attestations/{epoch}`
/// and `.../sync_committee/{block_id}` asks for.
pub fn rewards_filter(body: &[u8]) -> Result<ValidatorFilter, Refused> {
    let ids = match Filter::parse(body)? {
        Filter::All => return Ok(ValidatorFilter::All),
        Filter::Named(ids) => ids,
    };
    let ids = ids
        .into_iter()
        .map(|id| match id {
            states::ValidatorId::Index(index) => ValidatorId::Index(index),
            states::ValidatorId::Pubkey(pubkey) => ValidatorId::Pubkey(pubkey),
        })
        .collect();
    Ok(ValidatorFilter::Named(ids))
}

/// An unsigned decimal of a path or a query.
pub fn strict_u64(text: &str) -> Option<u64> {
    beacon::parse_strict_u64(text)
}

/// The pairs of a query string, through the extractor
/// `GET /eth/v1/beacon/light_client/updates` takes them with. `None` for
/// bytes a request target cannot carry at all.
pub fn query_pairs(query: &[u8]) -> Option<Result<Vec<(String, String)>, Refused>> {
    let target = [b"/?", query].concat();
    let uri = Uri::try_from(target.as_slice()).ok()?;
    let pairs = Query::<Vec<(String, String)>>::try_from_uri(&uri)
        .map(|Query(pairs)| pairs)
        .map_err(|rejection| Refused(rejection.into_response().status().as_u16()));
    Some(pairs)
}

/// The one unsigned integer `pairs` name for `name`, as the updates route
/// reads its `start_period` and `count`.
pub fn query_u64(pairs: &[(String, String)], name: &str) -> Result<Option<u64>, Refused> {
    Ok(beacon::query_u64(pairs, name)?)
}

/// What a response body is encoded as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Json,
    Ssz,
}

/// The encoding a request with these `Accept` lines is answered in. `None`
/// when one of them holds a byte no header line can.
pub fn accepted_encoding(accept: &[&[u8]]) -> Option<Result<Encoding, Refused>> {
    let headers = header_lines(header::ACCEPT, accept)?;
    let encoding = beacon::accepted_encoding(&headers)
        .map(|encoding| match encoding {
            content::Encoding::Json => Encoding::Json,
            content::Encoding::Ssz => Encoding::Ssz,
        })
        .map_err(Refused::from);
    Some(encoding)
}

/// Whether a route that answers JSON only takes a request with these `Accept`
/// lines. `None` as in [`accepted_encoding`].
pub fn accepts_json_answer(accept: &[&[u8]]) -> Option<Result<(), Refused>> {
    let headers = header_lines(header::ACCEPT, accept)?;
    Some(beacon::require_json_accept(&headers).map_err(Refused::from))
}

/// Whether a route that reads JSON only takes a body with this `Content-Type`.
/// `None` as in [`accepted_encoding`].
pub fn is_json_body(content_type: Option<&[u8]>) -> Option<Result<(), Refused>> {
    let headers = header_lines(header::CONTENT_TYPE, content_type.as_slice())?;
    Some(beacon::require_json_content_type(&headers).map_err(Refused::from))
}

fn header_lines(name: HeaderName, lines: &[&[u8]]) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(&name, HeaderValue::from_bytes(line).ok()?);
    }
    Some(headers)
}
