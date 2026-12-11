//! The request bodies and parameters the Beacon API and the keymanager API
//! parse from untrusted clients.
//!
//! `ethlambda-rpc`'s handlers live in private modules, but the JSON bodies they
//! accept deserialize straight into `ethlambda-types` containers, which is
//! what is fuzzed here, with the same `serde_json` entry point the handlers
//! call. The keymanager's request types, keystore parser and text parameter
//! parsers are public in `ethlambda-validator` and are fuzzed directly.
//!
//! Not covered: the Beacon API's block and state ID, epoch and query-string
//! parsing. It lives in `ethlambda-rpc`'s private modules (`shared::block_id`,
//! `shared::state_id`, the `beacon` handlers), none of it public, and the
//! harness does not widen production visibility to reach it.
//!
//! The first byte picks the parser (bit 7: a JSON array of the container, the
//! shape of the pool and submission endpoints); the rest is the body. A body
//! that parses must serialize back to JSON that parses to the same value, and
//! a container must also survive SSZ: the JSON decoder must not build a value
//! (an over-long list, say) that the SSZ codec cannot carry.

use std::fmt::Debug;

use ethlambda_types::beacon::builder;
use ethlambda_types::beacon::containers::{altair, capella, electra, gloas, shared};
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
