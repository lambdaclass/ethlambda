//! The `BuilderConfig` a validator client sends with `produceBlockV4`.
//!
//! Its containers are the Beacon API's own (`types/gloas/builder_entry.yaml`
//! and `request_auth.yaml`), not consensus containers. They live in
//! `ethlambda_types::beacon::builder`, shared with the validator client that
//! builds and signs them. Each has the SSZ form the specification gives and
//! the JSON form with quoted integers and hex byte strings.
//!
//! The top-level `min_bid` and `builder_boost_factor` govern the bids this node
//! sees over p2p. Each `builders` entry is a bid request to its `url`
//! (`gloas_builder`), and governs the bid that request returns.

use std::collections::HashSet;

use axum::http::HeaderMap;

use crate::beacon::{ApiError, BodyEncoding};

pub(crate) use ethlambda_types::beacon::builder::{BuilderConfig, BuilderEntry};
#[cfg(test)]
pub(crate) use ethlambda_types::beacon::builder::{
    BuilderRequestAuth, MAX_BUILDER_ENTRIES, MAX_BUILDER_URL_SIZE, SignedBuilderRequestAuth,
};

/// A non-empty url, non-empty `auth.data` and `auth.message.slot == slot`.
/// An unusable entry never fails the request: it yields no bid.
pub(crate) fn is_usable_for(entry: &BuilderEntry, slot: u64) -> bool {
    !entry.url.is_empty() && !entry.auth.message.data.is_empty() && entry.auth.message.slot == slot
}

/// The entries of `config` to request a bid from at `slot`, each with its
/// position in the list.
///
/// beacon-APIs allows no two entries with the same `url` and `auth.data`, and
/// one request per entry, so a repeated pair is asked once, as its first entry.
pub(crate) fn usable_entries(
    config: &BuilderConfig,
    slot: u64,
) -> impl Iterator<Item = (usize, &BuilderEntry)> {
    let mut seen = HashSet::new();
    config
        .builders
        .iter()
        .enumerate()
        .filter(move |(_, entry)| {
            is_usable_for(entry, slot)
                && seen.insert((entry.url.to_vec(), entry.auth.message.data.to_vec()))
        })
}

/// Decodes the request body as a `BuilderConfig`, by its `Content-Type` as
/// every submission endpoint reads it ([`BodyEncoding::from_headers`]): SSZ
/// for `application/octet-stream`, JSON for `application/json` or no
/// `Content-Type` at all. Any other media type is a 415, so a type that only
/// begins like one of the two (`application/octet-streamjunk`) is not taken
/// for it. A missing or undecodable body is a 400.
pub(crate) fn decode_builder_config(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<BuilderConfig, ApiError> {
    let invalid = || ApiError::BadRequest("the body is not a BuilderConfig");
    match BodyEncoding::from_headers(headers)? {
        BodyEncoding::Ssz => {
            <BuilderConfig as libssz::SszDecode>::from_ssz_bytes(body).map_err(|_| invalid())
        }
        BodyEncoding::Json => serde_json::from_slice(body).map_err(|_| invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;
    use ethlambda_types::beacon::primitives::{BlsPubkey, BlsSignature};
    use libssz::SszEncode as _;
    use libssz_types::SszList;

    fn entry(url: &str, data: &[u8], slot: u64) -> BuilderEntry {
        BuilderEntry {
            url: SszList::try_from(url.as_bytes().to_vec()).unwrap(),
            auth: SignedBuilderRequestAuth {
                message: BuilderRequestAuth {
                    data: SszList::try_from(data.to_vec()).unwrap(),
                    slot,
                },
                signature: BlsSignature::default(),
            },
            builder_pubkeys: vec![BlsPubkey::default()].try_into().unwrap(),
            max_execution_payment: 7,
            min_bid: 5,
            builder_boost_factor: 120,
        }
    }

    fn config(entries: Vec<BuilderEntry>) -> BuilderConfig {
        BuilderConfig {
            min_bid: 10_000_000,
            builder_boost_factor: 100,
            builders: entries.try_into().unwrap(),
        }
    }

    fn ssz_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            crate::SSZ_CONTENT_TYPE.parse().unwrap(),
        );
        headers
    }

    #[test]
    fn json_and_ssz_round_trip_with_entries() {
        let original = config(vec![
            entry("https://builder.example.com", b"auth", 9),
            entry("https://other.example.com", b"x", 9),
        ]);
        let json = serde_json::to_vec(&original).unwrap();
        assert_eq!(
            decode_builder_config(&HeaderMap::new(), &json).unwrap(),
            original
        );
        let ssz = original.to_ssz();
        assert_eq!(
            decode_builder_config(&ssz_headers(), &ssz).unwrap(),
            original
        );
    }

    #[test]
    fn the_json_form_quotes_integers_and_writes_bytes_as_hex() {
        let json =
            serde_json::to_value(config(vec![entry("https://b.example", b"\x12\x34", 9)])).unwrap();
        assert_eq!(json["min_bid"], "10000000");
        assert_eq!(json["builder_boost_factor"], "100");
        let builder = &json["builders"][0];
        assert_eq!(builder["url"], "https://b.example");
        assert_eq!(builder["auth"]["message"]["data"], "0x1234");
        assert_eq!(builder["auth"]["message"]["slot"], "9");
        assert_eq!(builder["max_execution_payment"], "7");
        assert_eq!(builder["min_bid"], "5");
        assert_eq!(builder["builder_boost_factor"], "120");
    }

    #[test]
    fn an_unusable_entry_still_decodes() {
        let slot = 9;
        let unusable = [
            entry("", b"auth", slot),
            entry("https://b.example", b"", slot),
            entry("https://b.example", b"auth", slot + 1),
        ];
        for bad in &unusable {
            assert!(!is_usable_for(bad, slot));
        }
        let usable = entry("https://b.example", b"auth", slot);
        assert!(is_usable_for(&usable, slot));
        let original = config(vec![
            unusable[0].clone(),
            unusable[1].clone(),
            unusable[2].clone(),
            usable,
        ]);
        let json = serde_json::to_vec(&original).unwrap();
        let decoded = decode_builder_config(&HeaderMap::new(), &json).unwrap();
        assert_eq!(decoded, original);
        let usable: Vec<usize> = usable_entries(&decoded, slot).map(|(i, _)| i).collect();
        assert_eq!(usable, [3]);
        let ssz = decode_builder_config(&ssz_headers(), &original.to_ssz()).unwrap();
        assert_eq!(ssz, original);
    }

    /// One URL may be asked with several auth data, but a repeated pair once.
    #[test]
    fn a_repeated_url_and_auth_data_is_asked_once() {
        let config = config(vec![
            entry("https://b.example", b"one", 9),
            entry("https://b.example", b"two", 9),
            entry("https://b.example", b"one", 9),
            entry("https://c.example", b"one", 9),
        ]);
        let asked: Vec<usize> = usable_entries(&config, 9).map(|(i, _)| i).collect();
        assert_eq!(asked, [0, 1, 3]);
    }

    #[test]
    fn an_undecodable_or_oversized_body_is_a_400() {
        for body in [
            &b""[..],
            b"not json",
            br#"{"min_bid": "1"}"#,
            br#"{"min_bid": "x", "builder_boost_factor": "1", "builders": []}"#,
        ] {
            assert!(matches!(
                decode_builder_config(&HeaderMap::new(), body),
                Err(ApiError::BadRequest(_))
            ));
        }
        // SSZ: too short, and an offset that points nowhere.
        for body in [&[][..], &[0u8; 19][..], &[1u8; 20][..]] {
            assert!(decode_builder_config(&ssz_headers(), body).is_err());
        }
        // More than MAX_BUILDER_ENTRIES entries.
        let many = serde_json::json!({
            "min_bid": "0",
            "builder_boost_factor": "0",
            "builders": vec![
                serde_json::to_value(entry("https://b.example", b"a", 1)).unwrap();
                MAX_BUILDER_ENTRIES + 1
            ],
        });
        assert!(
            decode_builder_config(&HeaderMap::new(), &serde_json::to_vec(&many).unwrap()).is_err()
        );
        // A url above the bound.
        let long = "a".repeat(MAX_BUILDER_URL_SIZE + 1);
        let mut json = serde_json::to_value(config(vec![entry("https://b", b"a", 1)])).unwrap();
        json["builders"][0]["url"] = long.into();
        assert!(
            decode_builder_config(&HeaderMap::new(), &serde_json::to_vec(&json).unwrap()).is_err()
        );
    }

    /// Only the two media types the endpoint takes are decoded; anything
    /// else, a type that merely starts like one of them included, is a 415
    /// rather than a guess. Parameters after `;` are allowed.
    #[test]
    fn an_unsupported_content_type_is_a_415() {
        let body = br#"{"min_bid":"0","builder_boost_factor":"0","builders":[]}"#;
        for content_type in [
            "text/plain",
            "application/octet-streamjunk",
            "application/jsonx",
            "multipart/form-data",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
            assert!(
                matches!(
                    decode_builder_config(&headers, body),
                    Err(ApiError::UnsupportedMediaType(_))
                ),
                "{content_type}"
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            "application/json; charset=utf-8".parse().unwrap(),
        );
        assert!(decode_builder_config(&headers, body).is_ok());
    }

    /// Media types are case-insensitive: a client spelling one in another
    /// case gets its body decoded, not a 415.
    #[test]
    fn a_content_type_in_any_case_is_decoded() {
        let json = br#"{"min_bid":"0","builder_boost_factor":"0","builders":[]}"#;
        for content_type in [
            "Application/JSON",
            "APPLICATION/JSON",
            "Application/JSON; charset=utf-8",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
            assert_eq!(
                decode_builder_config(&headers, json).unwrap(),
                BuilderConfig::default(),
                "{content_type}"
            );
        }
        let ssz = BuilderConfig::default().to_ssz();
        for content_type in ["Application/Octet-Stream", "APPLICATION/OCTET-STREAM"] {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
            assert_eq!(
                decode_builder_config(&headers, &ssz).unwrap(),
                BuilderConfig::default(),
                "{content_type}"
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            axum::http::HeaderValue::from_bytes(b"application/json\xff").unwrap(),
        );
        assert!(matches!(
            decode_builder_config(&headers, json),
            Err(ApiError::UnsupportedMediaType(_))
        ));
    }

    #[test]
    fn the_empty_local_preferred_config_decodes() {
        let body = br#"{"min_bid":"0","builder_boost_factor":"0","builders":[]}"#;
        let decoded = decode_builder_config(&HeaderMap::new(), body).unwrap();
        assert_eq!(decoded, BuilderConfig::default());
        // Twenty bytes: the two integers and the offset of the empty list.
        let ssz =
            decode_builder_config(&ssz_headers(), &BuilderConfig::default().to_ssz()).unwrap();
        assert_eq!(ssz, decoded);
    }
}
