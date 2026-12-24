//! Beacon API wire rules: content negotiation, response judging, fingerprints, error
//! envelopes, and a pooled client for the control path (harvesting, health checks,
//! parity checks, metrics scrapes).
//!
//! A response is judged against the [`Expect`] stored with its request:
//! - the `Content-Type` media type must be the requested encoding: an SSZ request
//!   answered with JSON is a content error, never a hit;
//! - a versioned endpoint must send `Eth-Consensus-Version`, naming the expected fork
//!   when one was recorded, and a light client object must name the same fork in its
//!   body;
//! - a JSON body must have the expected shape and element count; the check walks the
//!   body without building a tree, so whole-registry answers stay cheap to judge;
//! - a rewards answer's amounts must be quoted decimals, and a block's must add up to
//!   its total ([`crate::rewards`]);
//! - an SSZ body is never empty, except a range of light client updates holding none; an
//!   SSZ light client body must be laid out as its fork's container, and a range must be
//!   well framed, with the digests of the node's schedule ([`crate::light_client`]);
//! - with parity checks on, its fingerprint must match the harvest-time one.
//!
//! A fingerprint is the SHA-256 of a canonical form: for JSON, the `version` and `data`
//! members with object keys sorted (the `finalized` and `execution_optimistic` flags are
//! left out, since they can flip between harvest and bench without the resource
//! changing); for SSZ, the exact bytes.

use std::fmt;
use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::light_client::{self, LightClientSsz, MAX_UPDATES};
use crate::rewards;
use crate::stats::Outcome;
use crate::transport::{HttpRequest, media_type_is};

pub const CONSENSUS_VERSION: &str = "eth-consensus-version";
pub const JSON: &str = "application/json";
pub const SSZ: &str = "application/octet-stream";
pub const EVENT_STREAM: &str = "text/event-stream";

/// Byte length of a consensus SSZ hash/root digest.
pub const HASH_SIZE: usize = 32;

/// Hex digit length of a consensus SSZ hash/root digest (without `"0x"` prefix).
pub const HASH_HEX_LEN: usize = HASH_SIZE * 2;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    #[default]
    Json,
    Ssz,
}

impl Encoding {
    pub fn media_type(self) -> &'static str {
        match self {
            Encoding::Json => JSON,
            Encoding::Ssz => SSZ,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Encoding::Json => "json",
            Encoding::Ssz => "ssz",
        }
    }
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the body of a usable response looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    /// `{"data": {...}}`.
    #[default]
    Object,
    /// `{"data": [...]}`, possibly empty.
    Array,
    /// `{"data": [...]}` with at least one element.
    NonEmptyArray,
    /// `{"data": {"root": "0x<32 bytes>"}}`.
    Root,
    /// A JSON object without the `data` envelope.
    Bare,
    /// Non-empty SSZ bytes.
    Bytes,
    /// `{"version": "<fork>", "data": {...}}`, naming the fork `Eth-Consensus-Version`
    /// does.
    VersionedObject,
    /// A top-level JSON array of `{"version": "<fork>", "data": {...}}`.
    VersionedArray,
    /// An SSZ range of light client updates, each framed with its length and fork
    /// digest.
    LightClientChunks,
    /// What a block paid its proposer, adding up to its `total`.
    BlockRewards,
    /// An epoch's attestation rewards: `ideal_rewards` and `total_rewards` rows.
    AttestationRewards,
    /// A block's sync committee rewards: a row per member.
    SyncCommitteeRewards,
}

/// How a usable response to one request looks; stored with the request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expect {
    pub encoding: Encoding,
    pub shape: Shape,
    /// Exact number of `data` elements, updates or reward rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    /// The most updates a range may carry, when its exact number is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_count: Option<usize>,
    /// The container an SSZ light client body is checked against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light_client: Option<LightClientSsz>,
    /// The response must carry `Eth-Consensus-Version`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub versioned: bool,
    /// The fork `Eth-Consensus-Version` must name, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<String>,
    /// Harvest-time fingerprint, for responses that never change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Expect {
    pub fn json(shape: Shape) -> Self {
        Self {
            encoding: Encoding::Json,
            shape,
            ..Self::default()
        }
    }

    pub fn ssz() -> Self {
        Self {
            encoding: Encoding::Ssz,
            shape: Shape::Bytes,
            ..Self::default()
        }
    }

    pub fn of(encoding: Encoding, json_shape: Shape) -> Self {
        match encoding {
            Encoding::Json => Self::json(json_shape),
            Encoding::Ssz => Self::ssz(),
        }
    }

    pub fn versioned(mut self) -> Self {
        self.versioned = true;
        self
    }

    pub fn count(mut self, count: usize) -> Self {
        self.count = Some(count);
        self
    }

    pub fn max_count(mut self, max: usize) -> Self {
        self.max_count = Some(max);
        self
    }

    pub fn light_client(mut self, ssz: LightClientSsz) -> Self {
        self.light_client = Some(ssz);
        self
    }
}

/// The judgement of one 2xx response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    pub outcome: Outcome,
    /// What went wrong, for samples; empty when usable.
    pub detail: String,
}

impl Judgement {
    fn usable() -> Self {
        Self {
            outcome: Outcome::Usable,
            detail: String::new(),
        }
    }

    fn fail(outcome: Outcome, detail: impl Into<String>) -> Self {
        Self {
            outcome,
            detail: detail.into(),
        }
    }
}

/// Judges a 2xx response against its expectation. With `check_parity`, a recorded
/// fingerprint must match too.
pub fn judge(expect: &Expect, headers: &HeaderMap, body: &[u8], check_parity: bool) -> Judgement {
    let content_type = headers.get(header::CONTENT_TYPE);
    if !media_type_is(content_type, expect.encoding.media_type()) {
        let got = content_type
            .and_then(|v| v.to_str().ok())
            .unwrap_or("no Content-Type");
        return Judgement::fail(
            Outcome::ContentMismatch,
            format!("asked for {}, got {got}", expect.encoding.media_type()),
        );
    }
    if expect.versioned || expect.fork.is_some() {
        match (consensus_version(headers), &expect.fork) {
            (None, _) => {
                return Judgement::fail(Outcome::ContentMismatch, "no Eth-Consensus-Version");
            }
            (Some(got), Some(fork)) if !got.eq_ignore_ascii_case(fork) => {
                return Judgement::fail(
                    Outcome::ContentMismatch,
                    format!("Eth-Consensus-Version {got}, expected {fork}"),
                );
            }
            _ => {}
        }
    }
    let shape = match expect.encoding {
        Encoding::Ssz => judge_ssz(expect, headers, body),
        Encoding::Json => match expect.shape {
            Shape::VersionedObject => judge_versioned_object(headers, body),
            Shape::VersionedArray => judge_versioned_array(expect, body),
            Shape::BlockRewards | Shape::AttestationRewards | Shape::SyncCommitteeRewards => {
                judge_rewards(expect, body)
            }
            _ => judge_json(expect, body),
        },
    };
    if shape.outcome != Outcome::Usable || !check_parity {
        return shape;
    }
    match &expect.fingerprint {
        None => shape,
        Some(expected) => match fingerprint(expect.encoding, body) {
            Some(got) if got == *expected => shape,
            got => Judgement::fail(
                Outcome::ParityMismatch,
                format!(
                    "expected {}, got {}",
                    short(expected),
                    got.as_deref().map_or("nothing", short)
                ),
            ),
        },
    }
}

/// The start of a fingerprint for samples: its first 21 characters, cut on a character
/// boundary whatever the text holds.
fn short(fingerprint: &str) -> &str {
    match fingerprint.char_indices().nth(21) {
        Some((end, _)) => &fingerprint[..end],
        None => fingerprint,
    }
}

/// Whether `text` is a fingerprint as [`fingerprint`] writes them: `json:` or `ssz:`
/// and 64 lowercase hex digits.
pub fn is_fingerprint(text: &str) -> bool {
    let Some(digest) = text
        .strip_prefix("json:")
        .or_else(|| text.strip_prefix("ssz:"))
    else {
        return false;
    };
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn consensus_version(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(CONSENSUS_VERSION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
}

/// An SSZ body: never empty, unless it is a range of light client updates holding none,
/// and laid out as its light client container when the request names one.
fn judge_ssz(expect: &Expect, headers: &HeaderMap, body: &[u8]) -> Judgement {
    if expect.shape == Shape::LightClientChunks {
        let Some(ssz) = &expect.light_client else {
            return Judgement::fail(
                Outcome::Malformed,
                "the request names no light client container to check its chunks with",
            );
        };
        return match light_client::check_chunks(ssz, body) {
            Ok(count) => judge_count(expect, count, "updates"),
            Err(e) => Judgement::fail(Outcome::Malformed, e),
        };
    }
    if body.is_empty() {
        return Judgement::fail(Outcome::Empty, "empty SSZ body");
    }
    if let Some(ssz) = &expect.light_client {
        let Some(fork) = consensus_version(headers) else {
            return Judgement::fail(Outcome::ContentMismatch, "no Eth-Consensus-Version");
        };
        if let Err(e) = light_client::check_object(ssz, fork, body) {
            return Judgement::fail(Outcome::Malformed, e);
        }
    }
    Judgement::usable()
}

/// Judges how many `what` an answer carries against its request's exact or highest
/// count. None where some were expected is an empty answer; a request expecting none
/// (a filter naming nobody, a range past the last update) gets a usable one.
fn judge_count(expect: &Expect, count: usize, what: &str) -> Judgement {
    if let Some(max) = expect.max_count
        && count > max
    {
        return Judgement::fail(
            Outcome::Malformed,
            format!("{count} {what}, more than the {max} asked for"),
        );
    }
    match expect.count {
        Some(expected) if count != expected => {
            let outcome = if count == 0 {
                Outcome::Empty
            } else {
                Outcome::Malformed
            };
            Judgement::fail(outcome, format!("{count} {what}, expected {expected}"))
        }
        None if count == 0 => Judgement::fail(Outcome::Empty, format!("no {what}")),
        _ => Judgement::usable(),
    }
}

/// A light client object: its body names the fork its headers do.
fn judge_versioned_object(headers: &HeaderMap, body: &[u8]) -> Judgement {
    let probe = match probe_json(body) {
        Ok(probe) => probe,
        Err(e) => return Judgement::fail(Outcome::Malformed, format!("not JSON: {e}")),
    };
    match probe.data {
        Some(DataKind::Object { .. }) => {}
        Some(DataKind::Null) => return Judgement::fail(Outcome::Empty, "data: null"),
        Some(other) => {
            return Judgement::fail(
                Outcome::Malformed,
                format!("expected object data, got {other:?}"),
            );
        }
        None => return Judgement::fail(Outcome::Malformed, "no data member"),
    }
    let version = match probe.version.filter(|v| !v.is_empty()) {
        Some(version) => version,
        None => return Judgement::fail(Outcome::Malformed, "no version member"),
    };
    match consensus_version(headers) {
        Some(header) if header.eq_ignore_ascii_case(&version) => Judgement::usable(),
        Some(header) => Judgement::fail(
            Outcome::ContentMismatch,
            format!("Eth-Consensus-Version {header}, but the body's version is {version}"),
        ),
        None => Judgement::fail(Outcome::ContentMismatch, "no Eth-Consensus-Version"),
    }
}

/// A range of light client updates: a top-level array of versioned objects.
fn judge_versioned_array(expect: &Expect, body: &[u8]) -> Judgement {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let count = Updates
        .deserialize(&mut deserializer)
        .and_then(|count| deserializer.end().map(|()| count));
    match count {
        Ok(count) => judge_count(expect, count, "updates"),
        Err(e) => Judgement::fail(Outcome::Malformed, e.to_string()),
    }
}

fn judge_rewards(expect: &Expect, body: &[u8]) -> Judgement {
    match rewards::check(expect.shape, body) {
        Ok(Some(rows)) => judge_count(expect, rows, "rows"),
        Ok(None) => Judgement::usable(),
        Err(e) => Judgement::fail(Outcome::Malformed, e),
    }
}

fn judge_json(expect: &Expect, body: &[u8]) -> Judgement {
    let probe = match probe_json(body) {
        Ok(probe) => probe,
        Err(e) => return Judgement::fail(Outcome::Malformed, format!("not JSON: {e}")),
    };
    let data = match (expect.shape, &probe.data) {
        (Shape::Bare, _) => return Judgement::usable(),
        (_, None) => return Judgement::fail(Outcome::Malformed, "no data member"),
        (_, Some(data)) => data,
    };
    match (expect.shape, data) {
        (Shape::Object, DataKind::Object { .. }) => {}
        (Shape::Root, DataKind::Object { root: Some(root) }) if is_root(root) => {}
        (Shape::Root, DataKind::Object { .. }) => {
            return Judgement::fail(
                Outcome::Malformed,
                format!("data.root is not a {HASH_SIZE}-byte hex root"),
            );
        }
        (Shape::Array, DataKind::Array(_)) => {}
        (Shape::NonEmptyArray, DataKind::Array(0)) => {
            return Judgement::fail(Outcome::Empty, "data: []");
        }
        (Shape::NonEmptyArray, DataKind::Array(_)) => {}
        (Shape::Object | Shape::Root, DataKind::Null) => {
            return Judgement::fail(Outcome::Empty, "data: null");
        }
        (expected, got) => {
            return Judgement::fail(
                Outcome::Malformed,
                format!("expected {expected:?} data, got {got:?}"),
            );
        }
    }
    if let (Some(expected), DataKind::Array(len)) = (expect.count, data)
        && *len != expected
    {
        let outcome = if *len == 0 {
            Outcome::Empty
        } else {
            Outcome::Malformed
        };
        return Judgement::fail(outcome, format!("{len} elements, expected {expected}"));
    }
    Judgement::usable()
}

/// `0x` followed by `HASH_HEX_LEN` hex digits.
pub fn is_root(text: &str) -> bool {
    text.len() == 2 + HASH_HEX_LEN
        && text.starts_with("0x")
        && text.as_bytes()[2..].iter().all(u8::is_ascii_hexdigit)
}

/// The top level of a JSON response, read without building a tree.
#[derive(Debug, Default)]
pub struct JsonProbe {
    pub data: Option<DataKind>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataKind {
    /// An object; `root` is its `root` string member, if any.
    Object {
        root: Option<String>,
    },
    Array(usize),
    Null,
    Other,
}

/// Walks a JSON body and reports the kind and length of its `data` member.
pub fn probe_json(body: &[u8]) -> Result<JsonProbe, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let probe = TopLevel.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(probe)
}

struct TopLevel;

impl<'de> DeserializeSeed<'de> for TopLevel {
    type Value = JsonProbe;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<JsonProbe, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for TopLevel {
    type Value = JsonProbe;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<JsonProbe, A::Error> {
        let mut probe = JsonProbe::default();
        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            match key.as_ref() {
                "data" => probe.data = Some(map.next_value_seed(DataProbe)?),
                "version" => probe.version = map.next_value::<Option<String>>()?,
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(probe)
    }
}

/// Walks a top-level array of `{"version": ..., "data": {...}}`; how many it holds.
struct Updates;

impl<'de> DeserializeSeed<'de> for Updates {
    type Value = usize;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Updates {
    type Value = usize;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of versioned updates")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
        let mut count = 0;
        while seq.next_element_seed(VersionedUpdate)?.is_some() {
            count += 1;
            if count > MAX_UPDATES {
                return Err(de::Error::custom(format!(
                    "more than the {MAX_UPDATES} updates one answer may carry"
                )));
            }
        }
        Ok(count)
    }
}

struct VersionedUpdate;

impl<'de> DeserializeSeed<'de> for VersionedUpdate {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for VersionedUpdate {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a versioned update")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut version: Option<String> = None;
        let mut data = None;
        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            match key.as_ref() {
                "version" => version = Some(map.next_value()?),
                "data" => data = Some(map.next_value_seed(DataProbe)?),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if version.is_none_or(|v| v.is_empty()) {
            return Err(de::Error::custom("an update has no version"));
        }
        match data {
            Some(DataKind::Object { .. }) => Ok(()),
            _ => Err(de::Error::custom("an update's data is not an object")),
        }
    }
}

struct DataProbe;

impl<'de> DeserializeSeed<'de> for DataProbe {
    type Value = DataKind;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<DataKind, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DataProbe {
    type Value = DataKind;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<DataKind, A::Error> {
        let mut root = None;
        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            if key == "root" {
                root = map.next_value::<Value>()?.as_str().map(str::to_string);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(DataKind::Object { root })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<DataKind, A::Error> {
        let mut len = 0;
        while seq.next_element::<IgnoredAny>()?.is_some() {
            len += 1;
        }
        Ok(DataKind::Array(len))
    }

    fn visit_unit<E: de::Error>(self) -> Result<DataKind, E> {
        Ok(DataKind::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<DataKind, E> {
        Ok(DataKind::Null)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<DataKind, E> {
        Ok(DataKind::Other)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<DataKind, E> {
        Ok(DataKind::Other)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<DataKind, E> {
        Ok(DataKind::Other)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<DataKind, E> {
        Ok(DataKind::Other)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<DataKind, E> {
        Ok(DataKind::Other)
    }
}

/// Writes `value` with object keys sorted, so two encodings of the same value compare
/// equal byte for byte.
pub fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(&map[key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

pub fn canonical(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The part of a JSON response a fingerprint covers: `version` and `data` for an
/// enveloped answer, the whole object for a bare one.
pub fn fingerprint_view(value: &Value) -> Value {
    match value {
        Value::Object(map) if map.contains_key("data") => {
            let mut view = serde_json::Map::new();
            view.insert("data".to_string(), map["data"].clone());
            if let Some(version) = map.get("version") {
                view.insert("version".to_string(), version.clone());
            }
            Value::Object(view)
        }
        other => other.clone(),
    }
}

/// The fingerprint of a response body: `json:<sha256>` of the canonical view or
/// `ssz:<sha256>` of the bytes. `None` for a body that is not JSON when JSON was asked.
pub fn fingerprint(encoding: Encoding, body: &[u8]) -> Option<String> {
    match encoding {
        Encoding::Ssz => Some(format!("ssz:{}", sha256_hex(body))),
        Encoding::Json => {
            let value: Value = serde_json::from_slice(body).ok()?;
            Some(json_fingerprint(&value))
        }
    }
}

pub fn json_fingerprint(value: &Value) -> String {
    format!(
        "json:{}",
        sha256_hex(canonical(&fingerprint_view(value)).as_bytes())
    )
}

/// The first place two JSON values differ, as a path like `data.message.slot`.
pub fn first_difference(a: &Value, b: &Value) -> Option<String> {
    fn walk(a: &Value, b: &Value, path: &mut String) -> bool {
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                let mut keys: Vec<&String> = x.keys().chain(y.keys()).collect();
                keys.sort();
                keys.dedup();
                for key in keys {
                    let len = path.len();
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(key);
                    match (x.get(key), y.get(key)) {
                        (Some(l), Some(r)) => {
                            if walk(l, r, path) {
                                return true;
                            }
                        }
                        _ => return true,
                    }
                    path.truncate(len);
                }
                false
            }
            (Value::Array(x), Value::Array(y)) => {
                for (i, (l, r)) in x.iter().zip(y).enumerate() {
                    let len = path.len();
                    let _ = write!(path, "[{i}]");
                    if walk(l, r, path) {
                        return true;
                    }
                    path.truncate(len);
                }
                if x.len() != y.len() {
                    let _ = write!(path, "[len {} vs {}]", x.len(), y.len());
                    return true;
                }
                false
            }
            (l, r) => l != r,
        }
    }
    let mut path = String::new();
    walk(a, b, &mut path).then_some(path)
}

/// A Beacon API error body: `{"code": 400, "message": "..."}`.
#[derive(Debug, Clone, Deserialize)]
pub struct ApiError {
    pub code: u16,
    pub message: String,
}

/// A short description of an error response for samples: `code: message` for the
/// Beacon API error envelope, the start of the body otherwise.
pub fn error_summary(body: &[u8]) -> String {
    match serde_json::from_slice::<ApiError>(body) {
        Ok(error) => format!("{}: {}", error.code, truncate(&error.message, 160)),
        Err(_) => truncate(&String::from_utf8_lossy(body), 160),
    }
}

pub fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// A Beacon API quantity: a quoted decimal string, or (leniently) a bare number.
pub fn parse_u64(value: &Value) -> Option<u64> {
    match value {
        Value::String(text) => text.parse().ok(),
        Value::Number(number) => number.as_u64(),
        _ => None,
    }
}

/// The `Accept` header for an encoding.
pub fn accept(encoding: Encoding) -> (HeaderName, HeaderValue) {
    (
        header::ACCEPT,
        HeaderValue::from_static(encoding.media_type()),
    )
}

/// A complete control-path response.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Response {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The parsed body of a 2xx JSON response; an error naming the path otherwise.
    pub fn json(&self, path: &str) -> Result<Value> {
        if !self.is_success() {
            bail!(
                "GET {path}: HTTP {}: {}",
                self.status,
                error_summary(&self.body)
            );
        }
        if !media_type_is(self.headers.get(header::CONTENT_TYPE), JSON) {
            bail!("{path}: answered with a Content-Type other than {JSON}");
        }
        serde_json::from_slice(&self.body).with_context(|| format!("{path}: body is not JSON"))
    }

    pub fn consensus_version(&self) -> Option<String> {
        self.headers
            .get(CONSENSUS_VERSION)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().to_ascii_lowercase())
    }
}

/// A pooled HTTP/1.1 client for the control path. The load path uses
/// [`crate::transport`] instead, which controls connections explicitly.
#[derive(Clone)]
pub struct BeaconClient {
    client: Client<HttpConnector, Full<Bytes>>,
    base: String,
    timeout: Duration,
    /// Attempts per request while the node answers `503`/`429` (1: no retries).
    attempts: u32,
}

/// First wait before retrying a busy answer; it doubles per attempt.
const BUSY_BACKOFF: Duration = Duration::from_millis(250);
/// Attempts a [`BeaconClient::retrying_when_busy`] client makes.
pub const BUSY_ATTEMPTS: u32 = 6;

/// Whether a status means "busy, try later" rather than a verdict on the request: a
/// node's admission gates answer `503` once their queue is full or waited too long.
pub fn is_busy(status: u16) -> bool {
    status == 503 || status == 429
}

impl BeaconClient {
    pub fn new(url: &str, timeout: Duration) -> Result<Self> {
        let uri: Uri = url
            .parse()
            .with_context(|| format!("invalid URL {url:?}"))?;
        if uri.scheme_str() != Some("http") {
            bail!("only http:// URLs are supported, got {url}");
        }
        let authority = uri
            .authority()
            .ok_or_else(|| anyhow!("{url} has no host"))?;
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .build(connector);
        Ok(Self {
            client,
            base: format!("http://{authority}"),
            timeout,
            attempts: 1,
        })
    }

    /// Retries requests the node answered as busy, with doubling waits (about 8 s over
    /// [`BUSY_ATTEMPTS`]). For the harvest and parity checks, where a dropped request
    /// would change the workload or the verdict; never for the load path, where a busy
    /// answer is a result.
    pub fn retrying_when_busy(mut self) -> Self {
        self.attempts = BUSY_ATTEMPTS;
        self
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// Sends one request to this client's node.
    pub async fn send(&self, request: &HttpRequest) -> Result<Response> {
        let uri = format!("{}{}", self.base, request.path);
        let mut wait = BUSY_BACKOFF;
        let mut attempt = 1;
        loop {
            let response = self.send_to(&uri, request).await?;
            if !is_busy(response.status) || attempt >= self.attempts {
                return Ok(response);
            }
            tokio::time::sleep(wait).await;
            wait *= 2;
            attempt += 1;
        }
    }

    async fn send_to(&self, uri: &str, request: &HttpRequest) -> Result<Response> {
        let mut builder = Request::builder()
            .method(request.method.clone())
            .uri(uri)
            .header(header::ACCEPT_ENCODING, "identity");
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        if !request.body.is_empty() {
            builder = builder.header(header::CONTENT_TYPE, JSON);
        }
        let http_request = builder.body(Full::new(request.body.clone()))?;
        let exchange = async {
            let response = self.client.request(http_request).await?;
            let status = response.status().as_u16();
            let (parts, body) = response.into_parts();
            let body = body.collect().await?.to_bytes();
            Ok::<_, anyhow::Error>(Response {
                status,
                headers: parts.headers,
                body,
            })
        };
        tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| {
                anyhow!(
                    "{} {uri} timed out after {:?}",
                    request.method,
                    self.timeout
                )
            })?
            .with_context(|| format!("{} {uri}", request.method))
    }

    pub async fn get(&self, path: &str, encoding: Encoding) -> Result<Response> {
        let (name, value) = accept(encoding);
        self.send(&HttpRequest::get(path).with_header(name, value))
            .await
    }

    /// GETs a JSON resource and returns its parsed body.
    pub async fn get_json(&self, path: &str) -> Result<Value> {
        self.get(path, Encoding::Json).await?.json(path)
    }

    /// POSTs a JSON body and returns the response.
    pub async fn post_json(&self, path: &str, body: &Value) -> Result<Response> {
        let (name, value) = accept(Encoding::Json);
        let request = HttpRequest {
            method: Method::POST,
            path: path.to_string(),
            headers: vec![(name, value)],
            body: Bytes::from(serde_json::to_vec(body)?),
        };
        self.send(&request).await
    }

    /// GETs any absolute `http://` URL as text (Prometheus scrapes).
    pub async fn get_text(&self, url: &str) -> Result<String> {
        let response = self.send_to(url, &HttpRequest::get("")).await?;
        if !response.is_success() {
            bail!("GET {url}: HTTP {}", response.status);
        }
        Ok(String::from_utf8_lossy(&response.body).into_owned())
    }
}

/// The timing constants of a chain, from `/eth/v1/beacon/genesis` and
/// `/eth/v1/config/spec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainClock {
    pub genesis_time: u64,
    pub slot_duration_ms: u64,
    pub slots_per_epoch: u64,
}

impl ChainClock {
    /// Reads `SLOT_DURATION_MS`, or `SECONDS_PER_SLOT` when the node has no millisecond
    /// key.
    pub fn from_spec(genesis_time: u64, spec: &Value) -> Result<Self> {
        let slot_duration_ms = match parse_u64(&spec["SLOT_DURATION_MS"]) {
            Some(ms) => ms,
            None => parse_u64(&spec["SECONDS_PER_SLOT"])
                .context("the spec has neither SLOT_DURATION_MS nor SECONDS_PER_SLOT")?
                .checked_mul(1000)
                .context("SECONDS_PER_SLOT is too large to count in milliseconds")?,
        };
        let slots_per_epoch =
            parse_u64(&spec["SLOTS_PER_EPOCH"]).context("the spec has no SLOTS_PER_EPOCH")?;
        let clock = Self {
            genesis_time,
            slot_duration_ms,
            slots_per_epoch,
        };
        clock.validate()?;
        Ok(clock)
    }

    /// Refuses a clock that slot arithmetic cannot use: a zero slot duration or epoch
    /// length divides by zero. Checked wherever a clock is read, from a node or a file.
    pub fn validate(&self) -> Result<()> {
        if self.slot_duration_ms == 0 || self.slots_per_epoch == 0 {
            bail!("the chain clock has a zero slot duration or epoch length");
        }
        Ok(())
    }

    pub async fn fetch(client: &BeaconClient) -> Result<Self> {
        let genesis = client.get_json("/eth/v1/beacon/genesis").await?;
        let genesis_time =
            parse_u64(&genesis["data"]["genesis_time"]).context("genesis has no genesis_time")?;
        let spec = client.get_json("/eth/v1/config/spec").await?;
        Self::from_spec(genesis_time, &spec["data"])
    }

    /// Unix milliseconds at which `slot` starts.
    pub fn slot_start_ms(&self, slot: u64) -> u64 {
        self.genesis_time
            .saturating_mul(1000)
            .saturating_add(slot.saturating_mul(self.slot_duration_ms))
    }

    /// The slot at a Unix time in milliseconds (0 before genesis).
    pub fn slot_at_ms(&self, unix_ms: u64) -> u64 {
        unix_ms.saturating_sub(self.genesis_time.saturating_mul(1000)) / self.slot_duration_ms
    }

    pub fn current_slot(&self) -> u64 {
        self.slot_at_ms(crate::cli::unix_now_ms())
    }

    pub fn epoch_of(&self, slot: u64) -> u64 {
        slot / self.slots_per_epoch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(content_type: &str, version: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(content_type).unwrap(),
        );
        if let Some(version) = version {
            headers.insert(CONSENSUS_VERSION, HeaderValue::from_str(version).unwrap());
        }
        headers
    }

    #[test]
    fn an_ssz_request_answered_with_json_is_never_a_hit() {
        let expect = Expect::ssz();
        let judged = judge(
            &expect,
            &headers("application/json", None),
            b"{\"data\":{}}",
            false,
        );
        assert_eq!(judged.outcome, Outcome::ContentMismatch);
        assert!(judged.detail.contains("application/octet-stream"));
        let judged = judge(&expect, &headers(SSZ, None), b"\x01\x02", false);
        assert_eq!(judged.outcome, Outcome::Usable);
        let judged = judge(&expect, &headers(SSZ, None), b"", false);
        assert_eq!(judged.outcome, Outcome::Empty);
        // And the other way round.
        let judged = judge(
            &Expect::json(Shape::Object),
            &headers(SSZ, None),
            b"\x01",
            false,
        );
        assert_eq!(judged.outcome, Outcome::ContentMismatch);
    }

    #[test]
    fn consensus_version_is_required_and_checked() {
        let mut expect = Expect::json(Shape::Object).versioned();
        let body = br#"{"version":"fulu","data":{"message":{}}}"#;
        let judged = judge(&expect, &headers(JSON, None), body, false);
        assert_eq!(judged.outcome, Outcome::ContentMismatch);
        let judged = judge(&expect, &headers(JSON, Some("fulu")), body, false);
        assert_eq!(judged.outcome, Outcome::Usable);
        expect.fork = Some("fulu".to_string());
        let judged = judge(&expect, &headers(JSON, Some("Electra")), body, false);
        assert_eq!(judged.outcome, Outcome::ContentMismatch);
        assert!(judged.detail.contains("Electra"));
        let judged = judge(&expect, &headers(JSON, Some("FULU")), body, false);
        assert_eq!(judged.outcome, Outcome::Usable);
    }

    #[test]
    fn json_shapes_and_counts() {
        let h = headers("application/json; charset=utf-8", None);
        let check = |expect: Expect, body: &str| judge(&expect, &h, body.as_bytes(), false);
        assert_eq!(
            check(Expect::json(Shape::Object), r#"{"data":{"a":1}}"#).outcome,
            Outcome::Usable
        );
        assert_eq!(
            check(Expect::json(Shape::Object), r#"{"data":[1]}"#).outcome,
            Outcome::Malformed
        );
        assert_eq!(
            check(Expect::json(Shape::Object), r#"{"other":1}"#).outcome,
            Outcome::Malformed
        );
        assert_eq!(
            check(Expect::json(Shape::Object), r#"{"data":null}"#).outcome,
            Outcome::Empty
        );
        assert_eq!(
            check(Expect::json(Shape::Array), r#"{"data":[]}"#).outcome,
            Outcome::Usable
        );
        assert_eq!(
            check(Expect::json(Shape::NonEmptyArray), r#"{"data":[]}"#).outcome,
            Outcome::Empty
        );
        assert_eq!(
            check(
                Expect::json(Shape::NonEmptyArray).count(3),
                r#"{"data":[{},{},{}],"execution_optimistic":false}"#
            )
            .outcome,
            Outcome::Usable
        );
        let judged = check(
            Expect::json(Shape::NonEmptyArray).count(3),
            r#"{"data":[{},{}]}"#,
        );
        assert_eq!(judged.outcome, Outcome::Malformed);
        assert_eq!(judged.detail, "2 elements, expected 3");
        let root = format!(r#"{{"data":{{"root":"0x{}"}}}}"#, "ab".repeat(32));
        assert_eq!(
            check(Expect::json(Shape::Root), &root).outcome,
            Outcome::Usable
        );
        assert_eq!(
            check(Expect::json(Shape::Root), r#"{"data":{"root":"0x12"}}"#).outcome,
            Outcome::Malformed
        );
        assert_eq!(
            check(Expect::json(Shape::Bare), r#"{"fork_choice_nodes":[]}"#).outcome,
            Outcome::Usable
        );
        assert_eq!(
            check(Expect::json(Shape::Bare), r#"[1,2]"#).outcome,
            Outcome::Malformed
        );
        assert_eq!(
            check(Expect::json(Shape::Object), r#"{"data":{}} trailing"#).outcome,
            Outcome::Malformed
        );
    }

    /// The corpus hash covers expectations, so a bundle written before an expectation
    /// could bound its count or name a light client container must serialize, and hash,
    /// as it did then.
    #[test]
    fn expectations_without_the_newer_checks_serialize_as_before() {
        let text = serde_json::to_string(&Expect::json(Shape::Object).count(2)).unwrap();
        assert_eq!(text, r#"{"encoding":"json","shape":"object","count":2}"#);
        let old: Expect = serde_json::from_str(r#"{"encoding":"ssz","shape":"bytes"}"#).unwrap();
        assert_eq!(old, Expect::ssz());
    }

    #[test]
    fn a_versioned_object_names_its_fork_in_the_body_as_in_the_headers() {
        let expect = Expect::json(Shape::VersionedObject).versioned();
        let check = |version: Option<&str>, body: &str| {
            judge(&expect, &headers(JSON, version), body.as_bytes(), false)
        };
        let body = r#"{"version":"fulu","data":{"signature_slot":"7"}}"#;
        assert_eq!(check(Some("fulu"), body).outcome, Outcome::Usable);
        let mixed = check(Some("electra"), body);
        assert_eq!(mixed.outcome, Outcome::ContentMismatch);
        assert!(mixed.detail.contains("electra") && mixed.detail.contains("fulu"));
        assert_eq!(check(None, body).outcome, Outcome::ContentMismatch);
        let unversioned = Expect::json(Shape::VersionedObject);
        let bare = judge(&unversioned, &headers(JSON, None), body.as_bytes(), false);
        assert_eq!(bare.outcome, Outcome::ContentMismatch);
        for (body, outcome) in [
            (r#"{"data":{"signature_slot":"7"}}"#, Outcome::Malformed),
            (r#"{"version":"","data":{}}"#, Outcome::Malformed),
            (r#"{"version":"fulu"}"#, Outcome::Malformed),
            (r#"{"version":"fulu","data":[]}"#, Outcome::Malformed),
            (r#"{"version":"fulu","data":null}"#, Outcome::Empty),
        ] {
            assert_eq!(check(Some("fulu"), body).outcome, outcome, "{body}");
        }
    }

    #[test]
    fn a_range_of_updates_is_a_top_level_array_within_its_bounds() {
        let h = headers(JSON, None);
        let check = |expect: &Expect, body: &str| judge(expect, &h, body.as_bytes(), false);
        let update = r#"{"version":"fulu","data":{"signature_slot":"7"}}"#;
        let range = |count: usize| format!("[{}]", vec![update; count].join(","));
        let expect = Expect::json(Shape::VersionedArray).max_count(8);
        assert_eq!(check(&expect, &range(1)).outcome, Outcome::Usable);
        assert_eq!(check(&expect, &range(8)).outcome, Outcome::Usable);
        let over = check(&expect, &range(9));
        assert_eq!(over.outcome, Outcome::Malformed);
        assert!(over.detail.contains("more than the 8"), "{}", over.detail);
        // Whatever the request asks for, one answer carries at most 128.
        let cap = check(&Expect::json(Shape::VersionedArray), &range(129));
        assert_eq!(cap.outcome, Outcome::Malformed);
        assert!(cap.detail.contains("128"), "{}", cap.detail);
        // An empty range is an empty answer, unless none was expected.
        assert_eq!(check(&expect, "[]").outcome, Outcome::Empty);
        let none = Expect::json(Shape::VersionedArray).count(0);
        assert_eq!(check(&none, "[]").outcome, Outcome::Usable);
        assert_eq!(check(&none, &range(1)).outcome, Outcome::Malformed);
        // Neither an envelope around the list, nor an element that is not versioned.
        for body in [
            format!(r#"{{"data":{}}}"#, range(1)),
            r#"[{"data":{}}]"#.to_string(),
            r#"[{"version":"fulu","data":[]}]"#.to_string(),
            r#"[{"version":7,"data":{}}]"#.to_string(),
            format!("{} trailing", range(1)),
        ] {
            assert_eq!(check(&expect, &body).outcome, Outcome::Malformed, "{body}");
        }
    }

    /// An altair update of a 32-seat committee attested at `slot`, zero but for that: a
    /// fixed-size container.
    fn altair_update(slot: u64) -> Vec<u8> {
        let mut update = slot.to_le_bytes().to_vec();
        update.resize(112 + 48 * 33 + 5 * 32 + 112 + 6 * 32 + (32 / 8 + 96) + 8, 0);
        update
    }

    fn chunk(digest: &str, update: &[u8]) -> Vec<u8> {
        let mut out = (4 + update.len() as u64).to_le_bytes().to_vec();
        out.extend(crate::harvest::decode_hex(digest).unwrap());
        out.extend_from_slice(update);
        out
    }

    #[test]
    fn an_ssz_range_is_judged_by_its_framing_and_digests() {
        // Altair from genesis on a minimal-preset chain, and nothing after it.
        let spec = serde_json::json!({
            "SLOTS_PER_EPOCH": "8", "SYNC_COMMITTEE_SIZE": "32",
            "GENESIS_FORK_VERSION": "0x00000001",
            "ALTAIR_FORK_VERSION": "0x01000001", "ALTAIR_FORK_EPOCH": "0",
        });
        let gvr = format!("0x{}", "22".repeat(32));
        let schedule = crate::light_client::DigestSchedule::from_spec(&spec, &gvr).unwrap();
        let digest = schedule.digests[0].digest.clone();
        let ssz = LightClientSsz::from_spec(light_client::Container::Update, &spec)
            .unwrap()
            .with_schedule(schedule);
        let expect = Expect {
            encoding: Encoding::Ssz,
            shape: Shape::LightClientChunks,
            max_count: Some(8),
            light_client: Some(ssz),
            ..Expect::default()
        };
        let h = headers(SSZ, None);
        let check = |expect: &Expect, body: &[u8]| judge(expect, &h, body, false);
        let update = chunk(&digest, &altair_update(40));
        assert_eq!(check(&expect, &update).outcome, Outcome::Usable);
        assert_eq!(check(&expect, &update.repeat(8)).outcome, Outcome::Usable);
        assert_eq!(
            check(&expect, &update.repeat(9)).outcome,
            Outcome::Malformed
        );
        let over = Expect {
            max_count: None,
            ..expect.clone()
        };
        let judged = check(&over, &update.repeat(129));
        assert_eq!(judged.outcome, Outcome::Malformed);
        assert!(judged.detail.contains("128"), "{}", judged.detail);

        // Framing: a length one byte long, and a digest of no fork of the schedule.
        let mut bad_length = update.clone();
        bad_length[0] += 1;
        assert_eq!(check(&expect, &bad_length).outcome, Outcome::Malformed);
        let unknown = chunk("0xdeadbeef", &altair_update(40));
        let judged = check(&expect, &unknown);
        assert_eq!(judged.outcome, Outcome::Malformed);
        assert!(judged.detail.contains("0xdeadbeef"), "{}", judged.detail);

        // Zero bytes frame a range with no update: usable when none was expected, an empty
        // answer otherwise. Any other SSZ body of no bytes is an empty answer.
        assert_eq!(check(&expect, b"").outcome, Outcome::Empty);
        let none = Expect {
            count: Some(0),
            ..expect.clone()
        };
        assert_eq!(check(&none, b"").outcome, Outcome::Usable);
        let mut bootstrap = Expect::ssz().versioned().light_client(
            LightClientSsz::from_spec(light_client::Container::Bootstrap, &spec).unwrap(),
        );
        let h = headers(SSZ, Some("altair"));
        assert_eq!(judge(&bootstrap, &h, b"", false).outcome, Outcome::Empty);
        // A single object is checked against its own layout too.
        let size = 112 + 48 * 33 + 5 * 32;
        let body = vec![0u8; size];
        assert_eq!(judge(&bootstrap, &h, &body, false).outcome, Outcome::Usable);
        let judged = judge(&bootstrap, &h, &body[1..], false);
        assert_eq!(judged.outcome, Outcome::Malformed);
        bootstrap.versioned = false;
        let judged = judge(&bootstrap, &headers(SSZ, None), &body, false);
        assert_eq!(judged.outcome, Outcome::ContentMismatch);
        // A range request with nothing to check it against says so.
        let unchecked = Expect {
            light_client: None,
            ..expect
        };
        assert_eq!(check(&unchecked, &update).outcome, Outcome::Malformed);
    }

    #[test]
    fn reward_answers_are_judged_by_their_rows() {
        let h = headers(JSON, None);
        let check = |expect: &Expect, body: &str| judge(expect, &h, body.as_bytes(), false);
        let row = |index: u64| {
            format!(
                r#"{{"validator_index":"{index}","head":"1","target":"-2","source":"0","inactivity":"0"}}"#
            )
        };
        let rewards = |rows: &[String]| {
            format!(
                r#"{{"execution_optimistic":false,"finalized":true,"data":{{"ideal_rewards":[],"total_rewards":[{}]}}}}"#,
                rows.join(",")
            )
        };
        let named = Expect::json(Shape::AttestationRewards).count(2);
        assert_eq!(
            check(&named, &rewards(&[row(1), row(5)])).outcome,
            Outcome::Usable
        );
        assert_eq!(
            check(&named, &rewards(&[row(1)])).outcome,
            Outcome::Malformed
        );
        // A filter naming nobody is answered with nobody, never with everyone.
        let unknown = Expect::json(Shape::AttestationRewards).count(0);
        assert_eq!(check(&unknown, &rewards(&[])).outcome, Outcome::Usable);
        let expanded = check(&unknown, &rewards(&[row(0), row(1), row(2)]));
        assert_eq!(expanded.outcome, Outcome::Malformed);
        assert_eq!(expanded.detail, "3 rows, expected 0");
        // Unfiltered, a registry with nobody in it is empty.
        let all = Expect::json(Shape::AttestationRewards);
        assert_eq!(check(&all, &rewards(&[])).outcome, Outcome::Empty);
        assert_eq!(check(&all, &rewards(&[row(0)])).outcome, Outcome::Usable);

        let sync = Expect::json(Shape::SyncCommitteeRewards).count(1);
        let body = r#"{"execution_optimistic":true,"finalized":false,"data":[{"validator_index":"9","reward":"-21789"}]}"#;
        assert_eq!(check(&sync, body).outcome, Outcome::Usable);
        // Both flags are part of the answer, as booleans.
        let unflagged = r#"{"data":[{"validator_index":"9","reward":"-21789"}]}"#;
        assert_eq!(check(&sync, unflagged).outcome, Outcome::Malformed);
        let block = Expect::json(Shape::BlockRewards);
        let data = |total: &str| {
            format!(
                r#"{{"execution_optimistic":false,"finalized":true,"data":{{"proposer_index":"1","total":"{total}","attestations":"2","sync_aggregate":"3","proposer_slashings":"0","attester_slashings":"0"}}}}"#
            )
        };
        assert_eq!(check(&block, &data("5")).outcome, Outcome::Usable);
        assert_eq!(check(&block, &data("6")).outcome, Outcome::Malformed);
    }

    #[test]
    fn fingerprints_ignore_key_order_and_volatile_flags() {
        let a = br#"{"version":"fulu","execution_optimistic":false,"finalized":false,"data":{"b":"1","a":[{"y":"2","x":"1"}]}}"#;
        let b = br#"{"data":{"a":[{"x":"1","y":"2"}],"b":"1"},"finalized":true,"version":"fulu"}"#;
        assert_eq!(
            fingerprint(Encoding::Json, a),
            fingerprint(Encoding::Json, b)
        );
        let c = br#"{"version":"fulu","data":{"b":"2","a":[{"y":"2","x":"1"}]}}"#;
        assert_ne!(
            fingerprint(Encoding::Json, a),
            fingerprint(Encoding::Json, c)
        );
        // A different fork is a different resource.
        let d = br#"{"version":"gloas","data":{"b":"1","a":[{"y":"2","x":"1"}]}}"#;
        assert_ne!(
            fingerprint(Encoding::Json, a),
            fingerprint(Encoding::Json, d)
        );
        // An unquoted integer differs from a quoted one: the wire must match exactly.
        assert_ne!(
            fingerprint(Encoding::Json, br#"{"data":{"slot":"1"}}"#),
            fingerprint(Encoding::Json, br#"{"data":{"slot":1}}"#)
        );
        assert!(fingerprint(Encoding::Json, b"nope").is_none());
        let ssz = fingerprint(Encoding::Ssz, b"abc").unwrap();
        assert_eq!(
            ssz,
            "ssz:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(Some(ssz), fingerprint(Encoding::Ssz, b"abd"));
    }

    #[test]
    fn parity_is_judged_only_when_asked_and_only_on_usable_bodies() {
        let body = br#"{"data":{"slot":"1"}}"#;
        let mut expect = Expect::json(Shape::Object);
        expect.fingerprint = fingerprint(Encoding::Json, body);
        let h = headers(JSON, None);
        assert_eq!(judge(&expect, &h, body, true).outcome, Outcome::Usable);
        let other = br#"{"data":{"slot":"2"}}"#;
        assert_eq!(judge(&expect, &h, other, false).outcome, Outcome::Usable);
        let judged = judge(&expect, &h, other, true);
        assert_eq!(judged.outcome, Outcome::ParityMismatch);
        assert!(judged.detail.starts_with("expected json:"));
        // A malformed body is malformed, not a parity mismatch.
        assert_eq!(
            judge(&expect, &h, br#"{"x":1}"#, true).outcome,
            Outcome::Malformed
        );
    }

    #[test]
    fn first_difference_names_the_path() {
        let a: Value = serde_json::json!({"data": {"message": {"slot": "1", "body": [1, 2]}}});
        let b: Value = serde_json::json!({"data": {"message": {"slot": "1", "body": [1, 3]}}});
        assert_eq!(
            first_difference(&a, &b).as_deref(),
            Some("data.message.body[1]")
        );
        let c: Value = serde_json::json!({"data": {"message": {"slot": "1", "body": [1]}}});
        assert_eq!(
            first_difference(&a, &c).as_deref(),
            Some("data.message.body[len 2 vs 1]")
        );
        assert_eq!(first_difference(&a, &a), None);
        let d: Value = serde_json::json!({"data": {"message": {"slot": "1"}}});
        assert_eq!(
            first_difference(&a, &d).as_deref(),
            Some("data.message.body")
        );
    }

    #[test]
    fn error_envelopes_and_quantities() {
        assert_eq!(
            error_summary(br#"{"code":404,"message":"Block not found"}"#),
            "404: Block not found"
        );
        assert_eq!(error_summary(b"<html>busy</html>"), "<html>busy</html>");
        assert_eq!(parse_u64(&serde_json::json!("12")), Some(12));
        assert_eq!(parse_u64(&serde_json::json!(12)), Some(12));
        assert_eq!(parse_u64(&serde_json::json!("x")), None);
        assert_eq!(truncate("héllo", 2), "h…");
    }

    #[test]
    fn chain_clock_reads_either_slot_duration_key() {
        let spec = serde_json::json!({"SECONDS_PER_SLOT": "12", "SLOTS_PER_EPOCH": "32"});
        let clock = ChainClock::from_spec(1_606_824_023, &spec).unwrap();
        assert_eq!(clock.slot_duration_ms, 12_000);
        assert_eq!(clock.slot_start_ms(1), 1_606_824_035_000);
        assert_eq!(clock.slot_at_ms(1_606_824_035_000), 1);
        assert_eq!(clock.slot_at_ms(1_606_824_046_999), 1);
        assert_eq!(clock.slot_at_ms(0), 0);
        assert_eq!(clock.epoch_of(65), 2);
        let spec = serde_json::json!({"SLOT_DURATION_MS": "4000", "SECONDS_PER_SLOT": "12", "SLOTS_PER_EPOCH": "8"});
        assert_eq!(
            ChainClock::from_spec(0, &spec).unwrap().slot_duration_ms,
            4000
        );
        assert!(ChainClock::from_spec(0, &serde_json::json!({})).is_err());
        // Overflowing or zero values are an error, not a panic or a later division by zero.
        let huge =
            serde_json::json!({"SECONDS_PER_SLOT": u64::MAX.to_string(), "SLOTS_PER_EPOCH": "32"});
        assert!(ChainClock::from_spec(0, &huge).is_err());
        let zero = serde_json::json!({"SLOT_DURATION_MS": "0", "SLOTS_PER_EPOCH": "32"});
        assert!(ChainClock::from_spec(0, &zero).is_err());
        let zero = serde_json::json!({"SLOT_DURATION_MS": "4000", "SLOTS_PER_EPOCH": "0"});
        assert!(ChainClock::from_spec(0, &zero).is_err());
    }

    #[test]
    fn fingerprints_are_shortened_on_character_boundaries_and_checked_for_syntax() {
        let real = fingerprint(Encoding::Ssz, b"abc").unwrap();
        assert!(is_fingerprint(&real));
        assert_eq!(short(&real), &real[..21]);
        assert!(is_fingerprint(&fingerprint(Encoding::Json, b"{}").unwrap()));
        // Multi-byte characters around the cut, and text shorter than the cut.
        assert_eq!(short(&"é".repeat(30)), "é".repeat(21));
        assert_eq!(short("ssz:é"), "ssz:é");
        for bad in [
            String::new(),
            "ssz:".to_string(),
            format!("ssz:{}", "A".repeat(64)),
            format!("ssz:{}", "a".repeat(63)),
            format!("ssz:{}", "a".repeat(65)),
            format!("sha:{}", "a".repeat(64)),
            format!("json:{}é", "a".repeat(62)),
        ] {
            assert!(!is_fingerprint(&bad), "{bad}");
        }
        // A judgement against a malformed saved fingerprint still reports, never panics.
        let mut expect = Expect::ssz();
        expect.fingerprint = Some("é".repeat(40));
        let judged = judge(&expect, &headers(SSZ, None), b"\x01", true);
        assert_eq!(judged.outcome, Outcome::ParityMismatch);
        assert!(
            judged
                .detail
                .starts_with(&format!("expected {}", "é".repeat(21)))
        );
    }
}
