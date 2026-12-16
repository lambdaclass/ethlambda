//! The request bodies and parameters the Beacon API and the keymanager API
//! parse from untrusted clients.
//!
//! Most Beacon API bodies deserialize straight into `ethlambda-types`
//! containers, which is what is fuzzed here, with the same `serde_json` entry
//! point the handlers call. The keymanager's request types, keystore parser
//! and text parameter parsers are public in `ethlambda-validator` and are
//! fuzzed directly.
//!
//! The parsers the Beacon API's handlers keep to themselves are reached
//! through `ethlambda_rpc::fuzzing`, which its `fuzzing` feature compiles and
//! which calls what the routes call: the validator filter of the rewards
//! routes, the strict unsigned integers of paths and queries, the query of the
//! light client updates route, and the negotiation of `Accept` and
//! `Content-Type`. Each is compared with a reading of the API's rules written
//! here. Block and state IDs and epochs are parsed in `ethlambda-rpc`'s
//! `shared` module and its handlers, and are not reached.
//!
//! The first byte picks the parser (bit 7: a JSON array of the container, the
//! shape of the pool and submission endpoints); the rest is the body. A body
//! that parses must serialize back to JSON that parses to the same value, and
//! a container must also survive SSZ: the JSON decoder must not build a value
//! (an over-long list, say) that the SSZ codec cannot carry.

use std::collections::HashSet;
use std::fmt::Debug;

use ethlambda_rpc::fuzzing::{self as rpc, Encoding, ValidatorFilter, ValidatorId};

use ethlambda_types::beacon::builder;
use ethlambda_types::beacon::containers::{altair, capella, electra, gloas, shared};
use ethlambda_types::beacon::primitives::BlsPubkey;
use ethlambda_validator::beacon_node::dto;
use ethlambda_validator::builder_config::parse_uint64_text;
use ethlambda_validator::clock_check::parse_http_date;
use ethlambda_validator::graffiti_file::GraffitiTable;
use ethlambda_validator::http_api::{keystores, proposer, remotekeys, voluntary_exit};
use ethlambda_validator::keys::definitions::ValidatorDefinitions;
use ethlambda_validator::keys::keystore::Keystore;
use libssz::{SszDecode, SszEncode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::Outcome;

pub fn fuzz_rpc_parsers(data: &[u8]) -> Outcome {
    crate::select_preset();
    let Some((&selector, body)) = data.split_first() else {
        return Outcome::Shallow;
    };
    let list = selector & 0x80 != 0;
    let deep = match selector & 0x7f {
        0 => container::<electra::SingleAttestation>(list, body),
        1 => container::<electra::Attestation>(list, body),
        2 => container::<gloas::Attestation>(list, body),
        3 => container::<electra::SignedAggregateAndProof>(list, body),
        4 => container::<gloas::SignedAggregateAndProof>(list, body),
        5 => container::<shared::SignedVoluntaryExit>(list, body),
        6 => container::<shared::ProposerSlashing>(list, body),
        7 => container::<electra::AttesterSlashing>(list, body),
        8 => container::<gloas::AttesterSlashing>(list, body),
        9 => container::<capella::SignedBLSToExecutionChange>(list, body),
        10 => container::<builder::SignedValidatorRegistrationV1>(list, body),
        11 => container::<gloas::SignedProposerPreferences>(list, body),
        12 => container::<gloas::SignedExecutionPayloadBid>(list, body),
        13 => container::<gloas::SignedExecutionPayloadEnvelope>(list, body),
        14 => container::<gloas::PayloadAttestationMessage>(list, body),
        15 => container::<altair::SyncCommitteeMessage>(list, body),
        16 => container::<altair::SignedContributionAndProof>(list, body),
        17 => container::<electra::SignedBeaconBlock>(list, body),
        18 => container::<gloas::SignedBeaconBlock>(list, body),
        19 => container::<builder::SignedBlindedBeaconBlock>(list, body),
        20 => json_round_trip::<builder::BuilderPreferencesRequest>(body),
        21 => json_round_trip::<builder::BuilderConfig>(body),
        22 => keystore_import(body),
        23 => keystore_delete(body),
        24 => remote_key_import(body),
        25 => fee_recipient(body),
        26 => graffiti(body),
        27 => gas_limit(body),
        28 => voluntary_exit_query(body),
        29 => keystore(body),
        30 => validator_definitions(body),
        31 => text(body).is_some_and(|text| GraffitiTable::parse(text).is_ok()),
        32 => text(body).is_some_and(|text| parse_http_date(text).is_some()),
        33 => text(body).is_some_and(hex_parameters),
        35 => rewards_filter(body),
        36 => strict_u64(body),
        37 => updates_query(body),
        38 => accept(body),
        39 => content_type(body),
        _ => text(body).is_some_and(uint64_parameter),
    };
    Outcome::from_deep(deep)
}

fn text(body: &[u8]) -> Option<&str> {
    std::str::from_utf8(body).ok()
}

/// One container, or a JSON array of them.
fn container<T>(list: bool, body: &[u8]) -> bool
where
    T: Serialize + DeserializeOwned + SszEncode + SszDecode + PartialEq + Debug,
{
    if list {
        let Some(values) = json_value::<Vec<T>>(body) else {
            return false;
        };
        values.iter().for_each(ssz_round_trip);
        !values.is_empty()
    } else {
        json_value::<T>(body).inspect(ssz_round_trip).is_some()
    }
}

fn json_round_trip<T>(body: &[u8]) -> bool
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    json_value::<T>(body).is_some()
}

/// `body` parsed as `T`, checked to come back unchanged from its own JSON.
fn json_value<T>(body: &[u8]) -> Option<T>
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let value: T = serde_json::from_slice(body).ok()?;
    let reserialized = serde_json::to_vec(&value).expect("a parsed value serializes");
    let again: T = serde_json::from_slice(&reserialized).unwrap_or_else(|err| {
        panic!(
            "{}: its own JSON does not parse: {err}",
            std::any::type_name::<T>()
        )
    });
    assert_eq!(
        again,
        value,
        "{}: JSON round trip",
        std::any::type_name::<T>()
    );
    Some(value)
}

fn ssz_round_trip<T>(value: &T)
where
    T: SszEncode + SszDecode + PartialEq + Debug,
{
    let encoded = value.to_ssz();
    let decoded = T::from_ssz_bytes(&encoded).unwrap_or_else(|err| {
        panic!(
            "{}: a JSON-parsed value's SSZ does not decode: {err:?}",
            std::any::type_name::<T>()
        )
    });
    assert_eq!(
        &decoded,
        value,
        "{}: JSON value through SSZ",
        std::any::type_name::<T>()
    );
}

/// `POST /eth/v1/keystores`: the body, then every keystore it carries through
/// the parser the handler hands them to. Never decrypted: the KDF parameters
/// are the client's, and a fuzzed scrypt cost is a hang, not a finding.
fn keystore_import(body: &[u8]) -> bool {
    let Ok(request) = serde_json::from_slice::<keystores::ImportRequest>(body) else {
        return false;
    };
    for keystore in &request.keystores {
        let _ = Keystore::from_json(keystore);
    }
    true
}

fn keystore_delete(body: &[u8]) -> bool {
    let Ok(request) = serde_json::from_slice::<keystores::DeleteRequest>(body) else {
        return false;
    };
    for pubkey in &request.pubkeys {
        let _ = dto::parse_pubkey(pubkey);
    }
    true
}

fn remote_key_import(body: &[u8]) -> bool {
    let Ok(request) = serde_json::from_slice::<remotekeys::ImportRequest>(body) else {
        return false;
    };
    for key in &request.remote_keys {
        let _ = dto::parse_pubkey(&key.pubkey);
    }
    true
}

fn fee_recipient(body: &[u8]) -> bool {
    serde_json::from_slice::<proposer::SetFeeRecipientRequest>(body).is_ok()
}

fn graffiti(body: &[u8]) -> bool {
    serde_json::from_slice::<proposer::SetGraffitiRequest>(body).is_ok()
}

fn gas_limit(body: &[u8]) -> bool {
    let Ok(request) = serde_json::from_slice::<proposer::SetGasLimitRequest>(body) else {
        return false;
    };
    let _ = uint64_parameter(&request.gas_limit);
    true
}

fn voluntary_exit_query(body: &[u8]) -> bool {
    let Ok(query) = serde_json::from_slice::<voluntary_exit::VoluntaryExitQuery>(body) else {
        return false;
    };
    if let Some(epoch) = &query.epoch {
        let _ = uint64_parameter(epoch);
    }
    true
}

fn keystore(body: &[u8]) -> bool {
    text(body).is_some_and(|text| Keystore::from_json(text).is_ok())
}

/// `validator_definitions.yml`, which a keymanager import rewrites.
fn validator_definitions(body: &[u8]) -> bool {
    let Ok(definitions) = serde_yaml_ng::from_slice::<ValidatorDefinitions>(body) else {
        return false;
    };
    let yaml = serde_yaml_ng::to_string(&definitions).expect("parsed definitions serialize");
    let again: ValidatorDefinitions =
        serde_yaml_ng::from_str(&yaml).expect("the definitions' own YAML parses");
    assert_eq!(
        again.0, definitions.0,
        "validator definitions: YAML round trip"
    );
    true
}

/// The hex path and body parameters: roots, signatures and public keys.
fn hex_parameters(text: &str) -> bool {
    let root = dto::parse_root(text).is_ok();
    let signature = dto::parse_signature(text).is_ok();
    let pubkey = dto::parse_pubkey(text).is_ok();
    root || signature || pubkey
}

/// The keymanager's `Uint64`: what parses is the canonical decimal of its
/// value, so no two texts name one number.
fn uint64_parameter(text: &str) -> bool {
    let Ok(value) = parse_uint64_text("value", text) else {
        return false;
    };
    assert_eq!(
        value.to_string(),
        text,
        "Uint64 accepted a non-canonical text"
    );
    true
}

/// The validator filter of a rewards request. One naming any validator never
/// asks for every validator instead, which would answer for the whole
/// registry.
fn rewards_filter(body: &[u8]) -> bool {
    let filter = rpc::rewards_filter(body);
    if let Err(refused) = filter {
        assert_eq!(refused.0, 400, "a filter refused with another status");
    }
    let filter = filter.ok();
    if filter == Some(ValidatorFilter::All) {
        assert!(
            is_blank(body)
                || body
                    .iter()
                    .filter(|byte| !is_json_whitespace(byte))
                    .eq(b"[]"),
            "a filter naming a validator asks for all of them"
        );
    }
    assert_eq!(filter, filter_as_described(body), "rewards filter");
    filter.is_some()
}

/// RFC 8259's whitespace: space, tab, line feed and carriage return. Not
/// `u8::is_ascii_whitespace`, which takes a form feed too.
fn is_json_whitespace(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_blank(body: &[u8]) -> bool {
    body.iter().all(is_json_whitespace)
}

/// The filter the Beacon API gives a body: everyone for a blank one and for
/// `[]`, the validators an array of distinct strings names, each an index or
/// a public key, and nothing for any other.
fn filter_as_described(body: &[u8]) -> Option<ValidatorFilter> {
    if is_blank(body) {
        return Some(ValidatorFilter::All);
    }
    let serde_json::Value::Array(items) = serde_json::from_slice(body).ok()? else {
        return None;
    };
    if items.is_empty() {
        return Some(ValidatorFilter::All);
    }
    let mut spelled = HashSet::new();
    let ids = items
        .iter()
        .map(|item| {
            let id = item.as_str()?;
            if !spelled.insert(id) {
                return None;
            }
            match id.strip_prefix("0x") {
                Some(digits) => {
                    hex_digits::<48>(digits).map(|pubkey| ValidatorId::Pubkey(BlsPubkey(pubkey)))
                }
                None => decimal(id).map(ValidatorId::Index),
            }
        })
        .collect::<Option<Vec<_>>>()?;
    Some(ValidatorFilter::Named(ids))
}

/// An unsigned integer of a path or a query: ASCII digits only, at least one,
/// and no more than `u64::MAX`. Leading zeros are taken, as in `01`, though no
/// canonical decimal has them.
fn decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let significant = text.trim_start_matches('0');
    // `u64::MAX` has twenty digits, and any twenty fit `u128`.
    if significant.len() > 20 {
        return None;
    }
    let value = significant
        .bytes()
        .fold(0u128, |value, digit| value * 10 + u128::from(digit - b'0'));
    u64::try_from(value).ok()
}

/// Exactly `N` bytes of hex, in either case.
fn hex_digits<const N: usize>(digits: &str) -> Option<[u8; N]> {
    let digits = digits.as_bytes();
    if digits.len() != 2 * N {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(digits.chunks_exact(2)) {
        let nibble = |digit: u8| char::from(digit).to_digit(16);
        *byte = (nibble(pair[0])? * 16 + nibble(pair[1])?) as u8;
    }
    Some(bytes)
}

/// The strict integer parser of paths and queries, which must take every
/// canonical decimal, and from any text only what [`decimal`] reads.
fn strict_u64(body: &[u8]) -> bool {
    let mut raw = [0; 8];
    let len = body.len().min(raw.len());
    raw[..len].copy_from_slice(&body[..len]);
    let canonical = u64::from_le_bytes(raw);
    assert_eq!(
        rpc::strict_u64(&canonical.to_string()),
        Some(canonical),
        "a canonical decimal was refused"
    );
    let Some(text) = text(body) else {
        return false;
    };
    let value = rpc::strict_u64(text);
    assert_eq!(value, decimal(text), "strict u64: {text:?}");
    value.is_some()
}

/// The range `GET /eth/v1/beacon/light_client/updates` asks for: each of its
/// two parameters given once, as a strict integer.
fn updates_query(query: &[u8]) -> bool {
    let pairs = match rpc::query_pairs(query) {
        None => return false,
        Some(Err(refused)) => {
            assert_eq!(refused.0, 400, "a query refused with another status");
            return false;
        }
        Some(Ok(pairs)) => pairs,
    };
    ["start_period", "count"]
        .map(|name| {
            let values: Vec<&str> = pairs
                .iter()
                .filter(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
                .collect();
            let expected = match values[..] {
                [] => Ok(None),
                [value] => decimal(value).map(Some).ok_or(400),
                _ => Err(400),
            };
            let value = rpc::query_u64(&pairs, name).map_err(|refused| refused.0);
            assert_eq!(value, expected, "{name} of {pairs:?}");
            matches!(value, Ok(Some(_)))
        })
        .into_iter()
        .all(|given| given)
}

/// The `Accept` lines of a request, one per line of the input. Several lines
/// weigh as the one list they combine into, and a JSON answer is one a route
/// that answers JSON only gives too.
fn accept(body: &[u8]) -> bool {
    let lines: Vec<&[u8]> = body.split(|&byte| byte == b'\n').take(16).collect();
    let joined = lines.join(&b", "[..]);
    let Some(encoding) = rpc::accepted_encoding(&lines) else {
        return false;
    };
    assert_eq!(
        Some(encoding),
        rpc::accepted_encoding(&[&joined]),
        "Accept lines weigh differently than their list"
    );
    let json = rpc::accepts_json_answer(&lines).expect("the lines make a header");
    assert_eq!(
        Some(json),
        rpc::accepts_json_answer(&[&joined]),
        "Accept lines weigh JSON differently than their list"
    );
    if encoding == Ok(Encoding::Json) {
        assert_eq!(json, Ok(()), "a JSON answer a JSON-only route refuses");
    }
    for refused in [encoding.err(), json.err()].into_iter().flatten() {
        assert_eq!(refused.0, 406, "Accept refused with another status");
    }
    encoding.is_ok()
}

/// A request body's `Content-Type`, for the routes that read JSON only:
/// absent, or `application/json` in any case with any parameters.
fn content_type(value: &[u8]) -> bool {
    assert_eq!(rpc::is_json_body(None), Some(Ok(())), "no Content-Type");
    let Some(answer) = rpc::is_json_body(Some(value)) else {
        return false;
    };
    let is_readable = |byte: &u8| *byte == b'\t' || (b' '..=b'~').contains(byte);
    let is_json = text(value).is_some_and(|text| {
        text.bytes().all(|byte| is_readable(&byte))
            && text
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
    });
    let expected = if is_json { Ok(()) } else { Err(415) };
    assert_eq!(
        answer.map_err(|refused| refused.0),
        expected,
        "Content-Type"
    );
    is_json
}
