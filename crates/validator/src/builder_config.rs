//! Each validator's gloas builder configuration: which builders its block
//! requests ask for a bid, and how a bid is weighed against the local payload.
//!
//! Three shapes, one per place the configuration lives:
//!
//! - [`BuilderConfigBody`]: the keymanager API's `BuilderConfig` JSON
//!   (`keymanager-APIs/types/builder_entry.yaml`), every integer a quoted
//!   decimal and every byte string `0x` hex, each field optional. The same
//!   text is what `validator_definitions.yml` holds under an entry's
//!   `builder_config`, so a file and a request read alike.
//! - [`StoredBuilderConfig`]: a body validated by [`StoredBuilderConfig::from_body`],
//!   the one validation the keymanager's `POST` and startup both run. A field
//!   left out stays `None`: it inherits, and is never filled in on disk.
//! - [`ResolvedBuilderConfig`]: what a key actually runs with, every field
//!   filled in by [`resolve`]. The keymanager's `GET` answers it, and a gloas
//!   proposal signs and sends it, so the two cannot disagree.
//!
//! `--self-build-only` overrides every key's configuration: a key resolves to
//! a `min_bid` no bid clears, a boost factor of `0` and no builders, whatever
//! it stores. A stored configuration is kept, and applies again once the
//! client runs without the flag.
//!
//! None of the types here prints a URL or auth data through `Debug`: a URL
//! may carry credentials (`https://user:pw@...`) and auth data may be a
//! credential itself. Neither is echoed in an error either.

use std::collections::HashSet;
use std::net::Ipv6Addr;

use ethlambda_types::beacon::builder::{
    BuilderEntry, MAX_BUILDER_AUTH_DATA_SIZE, MAX_BUILDER_ENTRIES, MAX_BUILDER_PUBKEYS,
    MAX_BUILDER_URL_SIZE, SignedBuilderRequestAuth,
};
use ethlambda_types::beacon::primitives::BlsPubkey;
use serde::{Deserialize, Serialize};

use crate::beacon_node::dto::encode_hex;
use crate::proposal::{DEFAULT_BUILDER_BOOST_FACTOR, SELF_BUILD_ONLY_MIN_BID};

/// The `max_execution_payment` an entry without its own resolves to: the
/// client-wide default, which counts no execution payment toward a bid's
/// value. The client has no flag to change it.
pub const DEFAULT_MAX_EXECUTION_PAYMENT: u64 = 0;

/// The client-wide builder settings every key falls back to: the command
/// line's, held once in `ProposerSettings` so the keymanager and the
/// proposals read the same values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuilderDefaults {
    /// `--builder-min-bid`, in gwei.
    pub min_bid: u64,
    /// The gloas `builder_boost_factor`: `--builder-boost-factor`, or
    /// `u64::MAX` with `--prefer-builder-proposals`.
    pub boost_factor: u64,
    /// `--self-build-only`: every key asks for no bid at all.
    pub self_build_only: bool,
}

impl Default for BuilderDefaults {
    /// beacon-APIs' defaults: no floor and a factor that compares a bid and
    /// the local payload as they are.
    fn default() -> Self {
        Self {
            min_bid: 0,
            boost_factor: DEFAULT_BUILDER_BOOST_FACTOR,
            self_build_only: false,
        }
    }
}

/// A `BuilderConfig` as the keymanager API carries it and the definitions
/// file stores it.
///
/// Unknown fields are refused rather than skipped, so a misspelt field in a
/// request or a hand-edited file is reported instead of silently inheriting
/// the default it meant to replace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuilderConfigBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_boost_factor: Option<String>,
    /// Absent: inherit the client's builders. Present and empty: ask no
    /// builder, so p2p bids are the only ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builders: Option<Vec<BuilderEntryBody>>,
}

/// One `BuilderEntry` as the keymanager API carries it. Only `url` is
/// required.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuilderEntryBody {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_pubkeys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_execution_payment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_boost_factor: Option<String>,
}

impl std::fmt::Debug for BuilderEntryBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuilderEntryBody")
            .field("url_len", &self.url.len())
            .field("auth_data_given", &self.auth_data.is_some())
            .field("builder_pubkeys", &self.builder_pubkeys)
            .field("max_execution_payment", &self.max_execution_payment)
            .field("min_bid", &self.min_bid)
            .field("builder_boost_factor", &self.builder_boost_factor)
            .finish()
    }
}

/// One key's own builder configuration, validated. `None` fields inherit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredBuilderConfig {
    pub min_bid: Option<u64>,
    pub builder_boost_factor: Option<u64>,
    /// `None` inherits the client's builders; `Some(vec![])` names none.
    pub builders: Option<Vec<StoredBuilderEntry>>,
}

/// One builder of a [`StoredBuilderConfig`], validated. Built only by
/// [`StoredBuilderConfig::from_body`], so its URL is known to be one whose
/// default auth data can be derived.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredBuilderEntry {
    url: String,
    auth_data: Option<Vec<u8>>,
    builder_pubkeys: Option<Vec<BlsPubkey>>,
    max_execution_payment: Option<u64>,
    min_bid: Option<u64>,
    builder_boost_factor: Option<u64>,
    /// [`default_auth_data`] of `url`, derived once when the entry was
    /// validated, so resolving it later cannot fail.
    default_auth_data: Vec<u8>,
}

impl std::fmt::Debug for StoredBuilderEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredBuilderEntry")
            .field("url_len", &self.url.len())
            .field("auth_data_given", &self.auth_data.is_some())
            .field(
                "builder_pubkeys",
                &self.builder_pubkeys.as_ref().map(Vec::len),
            )
            .field("max_execution_payment", &self.max_execution_payment)
            .field("min_bid", &self.min_bid)
            .field("builder_boost_factor", &self.builder_boost_factor)
            .finish()
    }
}

impl StoredBuilderEntry {
    /// The auth data this entry sends: its own, else its URL's default.
    pub fn effective_auth_data(&self) -> &[u8] {
        self.auth_data.as_deref().unwrap_or(&self.default_auth_data)
    }
}

impl StoredBuilderConfig {
    /// Whether every field is left out, which configures nothing: what a
    /// `POST` of `{}` stores, the same as a `DELETE`.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Validate `body`, every field and every entry, before anything is
    /// stored: the keymanager's `POST` and the definitions file at startup
    /// both come through here, so a configuration one accepts the other does
    /// too.
    ///
    /// The error names the field (`builders[2].auth_data`) and never echoes
    /// a URL or auth data.
    pub fn from_body(body: &BuilderConfigBody) -> Result<Self, String> {
        let min_bid = body
            .min_bid
            .as_deref()
            .map(|text| parse_uint64_text("min_bid", text))
            .transpose()?;
        let builder_boost_factor = body
            .builder_boost_factor
            .as_deref()
            .map(|text| parse_uint64_text("builder_boost_factor", text))
            .transpose()?;
        let builders = match &body.builders {
            None => None,
            Some(entries) => {
                if entries.len() > MAX_BUILDER_ENTRIES {
                    return Err(format!(
                        "builders holds {} entries; at most {MAX_BUILDER_ENTRIES} are allowed",
                        entries.len()
                    ));
                }
                let entries = entries
                    .iter()
                    .enumerate()
                    .map(|(index, entry)| StoredBuilderEntry::from_body(index, entry))
                    .collect::<Result<Vec<_>, _>>()?;
                // Two entries for one builder under the same authentication
                // would be the same request twice. An omitted `auth_data`
                // counts as the default it resolves to, and the bytes are
                // compared, so `0xAB` and `0xab` are the same.
                let mut seen = HashSet::new();
                for (index, entry) in entries.iter().enumerate() {
                    if !seen.insert((entry.url.as_str(), entry.effective_auth_data())) {
                        return Err(format!(
                            "builders[{index}] repeats the url and auth_data of an earlier entry"
                        ));
                    }
                }
                Some(entries)
            }
        };
        Ok(Self {
            min_bid,
            builder_boost_factor,
            builders,
        })
    }

    /// The text form, for the definitions file: every set field written the
    /// way the keymanager API writes it, every unset one left out.
    pub fn to_body(&self) -> BuilderConfigBody {
        BuilderConfigBody {
            min_bid: self.min_bid.map(|value| value.to_string()),
            builder_boost_factor: self.builder_boost_factor.map(|value| value.to_string()),
            builders: self
                .builders
                .as_ref()
                .map(|entries| entries.iter().map(StoredBuilderEntry::to_body).collect()),
        }
    }
}

impl StoredBuilderEntry {
    fn from_body(index: usize, body: &BuilderEntryBody) -> Result<Self, String> {
        let field = |name: &str| format!("builders[{index}].{name}");
        let url = body.url.clone();
        if url.is_empty() {
            return Err(format!("{} is empty", field("url")));
        }
        if url.len() > MAX_BUILDER_URL_SIZE {
            return Err(format!(
                "{} is {} bytes; at most {MAX_BUILDER_URL_SIZE} are allowed",
                field("url"),
                url.len()
            ));
        }
        let default_auth_data =
            default_auth_data(&url).map_err(|why| format!("{} {why}", field("url")))?;
        let auth_data = body
            .auth_data
            .as_deref()
            .map(|text| {
                parse_auth_data(text).map_err(|why| format!("{} {why}", field("auth_data")))
            })
            .transpose()?;
        let builder_pubkeys = body
            .builder_pubkeys
            .as_ref()
            .map(|keys| {
                if keys.len() > MAX_BUILDER_PUBKEYS {
                    return Err(format!(
                        "{} holds {} keys; at most {MAX_BUILDER_PUBKEYS} are allowed",
                        field("builder_pubkeys"),
                        keys.len()
                    ));
                }
                keys.iter()
                    .enumerate()
                    .map(|(position, key)| {
                        parse_builder_pubkey(key).map_err(|why| {
                            format!("{}[{position}] {why}", field("builder_pubkeys"))
                        })
                    })
                    .collect()
            })
            .transpose()?;
        let uint64 = |name: &str, value: &Option<String>| {
            value
                .as_deref()
                .map(|text| parse_uint64_text(&field(name), text))
                .transpose()
        };
        Ok(Self {
            url,
            auth_data,
            builder_pubkeys,
            max_execution_payment: uint64("max_execution_payment", &body.max_execution_payment)?,
            min_bid: uint64("min_bid", &body.min_bid)?,
            builder_boost_factor: uint64("builder_boost_factor", &body.builder_boost_factor)?,
            default_auth_data,
        })
    }

    fn to_body(&self) -> BuilderEntryBody {
        BuilderEntryBody {
            url: self.url.clone(),
            auth_data: self.auth_data.as_deref().map(encode_hex),
            builder_pubkeys: self
                .builder_pubkeys
                .as_ref()
                .map(|keys| keys.iter().map(|key| encode_hex(&key.0)).collect()),
            max_execution_payment: self.max_execution_payment.map(|value| value.to_string()),
            min_bid: self.min_bid.map(|value| value.to_string()),
            builder_boost_factor: self.builder_boost_factor.map(|value| value.to_string()),
        }
    }
}

/// What one key runs with: every field filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBuilderConfig {
    pub min_bid: u64,
    pub builder_boost_factor: u64,
    pub builders: Vec<ResolvedBuilderEntry>,
}

/// One builder of a [`ResolvedBuilderConfig`].
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedBuilderEntry {
    pub url: String,
    pub auth_data: Vec<u8>,
    pub builder_pubkeys: Vec<BlsPubkey>,
    pub max_execution_payment: u64,
    pub min_bid: u64,
    pub builder_boost_factor: u64,
}

impl std::fmt::Debug for ResolvedBuilderEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedBuilderEntry")
            .field("url_len", &self.url.len())
            .field("auth_data_len", &self.auth_data.len())
            .field("builder_pubkeys", &self.builder_pubkeys.len())
            .field("max_execution_payment", &self.max_execution_payment)
            .field("min_bid", &self.min_bid)
            .field("builder_boost_factor", &self.builder_boost_factor)
            .finish()
    }
}

impl ResolvedBuilderConfig {
    /// The keymanager `GET`'s answer: the body with every field present.
    pub fn to_body(&self) -> BuilderConfigBody {
        BuilderConfigBody {
            min_bid: Some(self.min_bid.to_string()),
            builder_boost_factor: Some(self.builder_boost_factor.to_string()),
            builders: Some(
                self.builders
                    .iter()
                    .map(|entry| BuilderEntryBody {
                        url: entry.url.clone(),
                        auth_data: Some(encode_hex(&entry.auth_data)),
                        builder_pubkeys: Some(
                            entry
                                .builder_pubkeys
                                .iter()
                                .map(|key| encode_hex(&key.0))
                                .collect(),
                        ),
                        max_execution_payment: Some(entry.max_execution_payment.to_string()),
                        min_bid: Some(entry.min_bid.to_string()),
                        builder_boost_factor: Some(entry.builder_boost_factor.to_string()),
                    })
                    .collect(),
            ),
        }
    }
}

impl ResolvedBuilderEntry {
    /// The entry as `produceBlockV4`'s body carries it, with `auth` signed for
    /// the proposal slot. `None` when it does not fit the wire bounds, which
    /// validation already rules out.
    pub fn to_wire(&self, auth: SignedBuilderRequestAuth) -> Option<BuilderEntry> {
        Some(BuilderEntry {
            url: self.url.as_bytes().to_vec().try_into().ok()?,
            auth,
            builder_pubkeys: self.builder_pubkeys.clone().try_into().ok()?,
            max_execution_payment: self.max_execution_payment,
            min_bid: self.min_bid,
            builder_boost_factor: self.builder_boost_factor,
        })
    }
}

/// `stored` (a key's own configuration, if it has one) resolved against the
/// client's `defaults`, as keymanager-APIs' `BuilderConfig` describes:
///
/// - `min_bid` and `builder_boost_factor`: the key's, else the client's;
/// - `builders`: the key's list (an empty one included), else the client's,
///   which is none: this client has no flag that names builders;
/// - per entry, `min_bid` and `builder_boost_factor`: the entry's, else the
///   key's resolved ones; `max_execution_payment`: the entry's, else
///   [`DEFAULT_MAX_EXECUTION_PAYMENT`]; `auth_data`: the entry's, else the
///   default derived from its URL; `builder_pubkeys`: the entry's, else none
///   (any builder).
///
/// Under `--self-build-only` every key resolves to [`SELF_BUILD_ONLY_MIN_BID`],
/// a factor of `0` and no builders, whatever it stores.
pub fn resolve(
    stored: Option<&StoredBuilderConfig>,
    defaults: &BuilderDefaults,
) -> ResolvedBuilderConfig {
    if defaults.self_build_only {
        return ResolvedBuilderConfig {
            min_bid: SELF_BUILD_ONLY_MIN_BID,
            builder_boost_factor: 0,
            builders: Vec::new(),
        };
    }
    let min_bid = stored
        .and_then(|config| config.min_bid)
        .unwrap_or(defaults.min_bid);
    let builder_boost_factor = stored
        .and_then(|config| config.builder_boost_factor)
        .unwrap_or(defaults.boost_factor);
    let builders = stored
        .and_then(|config| config.builders.as_deref())
        .unwrap_or_default()
        .iter()
        .map(|entry| ResolvedBuilderEntry {
            url: entry.url.clone(),
            auth_data: entry.effective_auth_data().to_vec(),
            builder_pubkeys: entry.builder_pubkeys.clone().unwrap_or_default(),
            max_execution_payment: entry
                .max_execution_payment
                .unwrap_or(DEFAULT_MAX_EXECUTION_PAYMENT),
            min_bid: entry.min_bid.unwrap_or(min_bid),
            builder_boost_factor: entry.builder_boost_factor.unwrap_or(builder_boost_factor),
        })
        .collect();
    ResolvedBuilderConfig {
        min_bid,
        builder_boost_factor,
        builders,
    }
}

/// A decimal `u64` with no sign and no leading zero, the keymanager
/// specification's `Uint64` pattern. Stricter than `str::parse`, which takes a
/// leading `+`. `field` names the value in the error.
pub fn parse_uint64_text(field: &str, text: &str) -> Result<u64, String> {
    let well_formed = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if !well_formed {
        return Err(format!(
            "{field} {text:?} is not a decimal unsigned integer"
        ));
    }
    text.parse()
        .map_err(|_| format!("{field} {text} does not fit in 64 bits"))
}

/// `auth_data`: `0x` and an even number of hex digits, `1..=4096` bytes, the
/// specification's `^0x(?:[a-fA-F0-9]{2}){1,4096}$`.
fn parse_auth_data(text: &str) -> Result<Vec<u8>, String> {
    let digits = text
        .strip_prefix("0x")
        .ok_or_else(|| "must be 0x-prefixed hex".to_string())?;
    if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) || digits.len() % 2 != 0 {
        return Err("must be an even number of hex digits".to_string());
    }
    let bytes = hex::decode(digits).map_err(|_| "is not hex".to_string())?;
    if bytes.is_empty() {
        return Err("is empty; a builder request's auth data cannot be".to_string());
    }
    if bytes.len() > MAX_BUILDER_AUTH_DATA_SIZE {
        return Err(format!(
            "is {} bytes; at most {MAX_BUILDER_AUTH_DATA_SIZE} are allowed",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// A builder key: `0x` and 96 hex digits naming a valid BLS public key.
fn parse_builder_pubkey(text: &str) -> Result<BlsPubkey, String> {
    let digits = text
        .strip_prefix("0x")
        .ok_or_else(|| "must be 0x-prefixed hex".to_string())?;
    let bytes = hex::decode(digits).map_err(|_| "is not hex".to_string())?;
    let bytes: [u8; 48] = bytes
        .try_into()
        .map_err(|got: Vec<u8>| format!("is {} bytes, expected 48", got.len()))?;
    blst::min_pk::PublicKey::key_validate(&bytes)
        .map_err(|_| "is not a valid BLS public key".to_string())?;
    Ok(BlsPubkey(bytes))
}

/// builder-specs' default auth data for `url` (`gloas/validator.md`, "Default
/// auth data"): the URL's host, lowercased and in ASCII (a domain in
/// punycode), an IPv6 literal in brackets written in RFC 5952's compressed
/// form with hex groups only. Scheme, userinfo, port, path, query and
/// fragment are dropped.
///
/// The URL must be `http` or `https` with a host. The error never echoes the
/// URL, which may carry credentials.
pub fn default_auth_data(url: &str) -> Result<Vec<u8>, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "is not a valid URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("must be an http or https URL".to_string());
    }
    let host = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| "has no host".to_string())?;
    if let Some(literal) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let address: Ipv6Addr = literal
            .parse()
            .map_err(|_| "has an unreadable IPv6 host".to_string())?;
        return Ok(format!("[{}]", compress_ipv6(&address)).into_bytes());
    }
    // A domain comes out of the parser lowercased and in punycode, and an
    // IPv4 host as a dotted quad; checked anyway, since the specification
    // asks for ASCII and nothing else.
    if !host.is_ascii() {
        return Err("has a host that is not ASCII".to_string());
    }
    Ok(host.to_ascii_lowercase().into_bytes())
}

/// `address` in RFC 5952's canonical text: lowercase hex groups without
/// leading zeros, the longest run of two or more zero groups (the first, of
/// equal runs) written `::`, and never the mixed IPv4 notation that
/// `Ipv6Addr`'s `Display` uses for `::ffff:a.b.c.d`.
fn compress_ipv6(address: &Ipv6Addr) -> String {
    let groups = address.segments();
    let mut longest: Option<(usize, usize)> = None;
    let mut index = 0;
    while index < groups.len() {
        if groups[index] != 0 {
            index += 1;
            continue;
        }
        let start = index;
        while index < groups.len() && groups[index] == 0 {
            index += 1;
        }
        let length = index - start;
        if length >= 2 && longest.is_none_or(|(_, best)| length > best) {
            longest = Some((start, length));
        }
    }
    let hex = |groups: &[u16]| {
        groups
            .iter()
            .map(|group| format!("{group:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    match longest {
        Some((start, length)) => format!(
            "{}::{}",
            hex(&groups[..start]),
            hex(&groups[start + length..])
        ),
        None => hex(&groups),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A valid BLS public key, from a fixed secret.
    pub(crate) fn builder_key(seed: u8) -> String {
        let secret = blst::min_pk::SecretKey::key_gen(&[seed; 32], &[]).expect("key");
        encode_hex(&secret.sk_to_pk().to_bytes())
    }

    fn entry(url: &str) -> BuilderEntryBody {
        BuilderEntryBody {
            url: url.to_string(),
            auth_data: None,
            builder_pubkeys: None,
            max_execution_payment: None,
            min_bid: None,
            builder_boost_factor: None,
        }
    }

    fn body(entries: Vec<BuilderEntryBody>) -> BuilderConfigBody {
        BuilderConfigBody {
            min_bid: None,
            builder_boost_factor: None,
            builders: Some(entries),
        }
    }

    /// The seven examples builder-specs gives for the default auth data.
    #[test]
    fn the_default_auth_data_matches_every_specification_vector() {
        for (url, expected) in [
            ("https://builder.example.com/", "builder.example.com"),
            (
                "HTTPS://Builder.Example.com:443/bids?x=1",
                "builder.example.com",
            ),
            ("https://builder.example.com:8080", "builder.example.com"),
            (
                "https://user:pw@builder.example.com/",
                "builder.example.com",
            ),
            ("https://10.0.0.5:18550/eth/v1/builder", "10.0.0.5"),
            ("https://[0:0:0:0:0:0:0:1]:8443/", "[::1]"),
            ("https://[::ffff:192.0.2.1]/", "[::ffff:c000:201]"),
        ] {
            let derived = default_auth_data(url).expect(url);
            assert_eq!(String::from_utf8(derived).unwrap(), expected, "{url}");
        }
    }

    #[test]
    fn ipv6_compression_follows_rfc_5952() {
        for (address, expected) in [
            // The longest run, not the first.
            ("1:0:0:2:0:0:0:3", "1:0:0:2::3"),
            // Of equal runs, the first.
            ("1:0:0:2:3:0:0:4", "1::2:3:0:0:4"),
            // A single zero group is not compressed.
            ("1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7"),
            // Lowercase, no leading zeros.
            ("2001:0DB8:0000:0000:0000:0000:00AB:0001", "2001:db8::ab:1"),
            ("::", "::"),
            ("1::", "1::"),
            ("::ffff:1.2.3.4", "::ffff:102:304"),
        ] {
            let parsed: Ipv6Addr = address.parse().unwrap();
            assert_eq!(compress_ipv6(&parsed), expected, "{address}");
        }
    }

    #[test]
    fn a_url_without_an_http_host_has_no_default_auth_data() {
        for url in [
            "",
            "builder.example.com",
            "ftp://builder.example.com",
            "https://",
            "unix:/tmp/socket",
        ] {
            assert!(default_auth_data(url).is_err(), "{url:?}");
        }
    }

    #[test]
    fn a_full_body_validates_and_round_trips_through_its_text() {
        let config = BuilderConfigBody {
            min_bid: Some("10000000".into()),
            builder_boost_factor: Some("100".into()),
            builders: Some(vec![
                BuilderEntryBody {
                    auth_data: Some("0x6275696c6465722d61".into()),
                    builder_pubkeys: Some(vec![builder_key(1)]),
                    max_execution_payment: Some("250000000".into()),
                    min_bid: Some("1".into()),
                    builder_boost_factor: Some("18446744073709551615".into()),
                    ..entry("https://builder-a.example.com")
                },
                entry("https://builder-b.example.com"),
            ]),
        };
        let stored = StoredBuilderConfig::from_body(&config).expect("valid");
        assert_eq!(stored.to_body(), config);
        assert_eq!(
            StoredBuilderConfig::from_body(&stored.to_body()),
            Ok(stored)
        );
    }

    #[test]
    fn an_empty_body_stores_nothing_and_an_empty_list_stores_no_builders() {
        let empty = StoredBuilderConfig::from_body(&BuilderConfigBody::default()).unwrap();
        assert!(empty.is_empty());
        let none = StoredBuilderConfig::from_body(&body(Vec::new())).unwrap();
        assert!(!none.is_empty());
        assert_eq!(none.builders, Some(Vec::new()));
    }

    #[test]
    fn every_malformed_field_is_refused_by_name() {
        let cases: Vec<(BuilderConfigBody, &str)> = vec![
            (
                BuilderConfigBody {
                    min_bid: Some("-1".into()),
                    ..Default::default()
                },
                "min_bid",
            ),
            (
                BuilderConfigBody {
                    builder_boost_factor: Some("18446744073709551616".into()),
                    ..Default::default()
                },
                "does not fit",
            ),
            (
                BuilderConfigBody {
                    min_bid: Some("01".into()),
                    ..Default::default()
                },
                "min_bid",
            ),
            (body(vec![entry("")]), "builders[0].url is empty"),
            (
                body(vec![entry(&format!(
                    "https://{}.example",
                    "a".repeat(MAX_BUILDER_URL_SIZE)
                ))]),
                "builders[0].url is",
            ),
            (body(vec![entry("ftp://b.example")]), "http or https"),
            (body(vec![entry("not a url")]), "not a valid URL"),
            (
                body(vec![BuilderEntryBody {
                    auth_data: Some("0x".into()),
                    ..entry("https://b.example")
                }]),
                "builders[0].auth_data is empty",
            ),
            (
                body(vec![BuilderEntryBody {
                    auth_data: Some("abcd".into()),
                    ..entry("https://b.example")
                }]),
                "0x-prefixed",
            ),
            (
                body(vec![BuilderEntryBody {
                    auth_data: Some("0xabc".into()),
                    ..entry("https://b.example")
                }]),
                "even number",
            ),
            (
                body(vec![BuilderEntryBody {
                    auth_data: Some(format!("0x{}", "ab".repeat(MAX_BUILDER_AUTH_DATA_SIZE + 1))),
                    ..entry("https://b.example")
                }]),
                "at most 4096",
            ),
            (
                body(vec![BuilderEntryBody {
                    builder_pubkeys: Some(vec!["0x1234".into()]),
                    ..entry("https://b.example")
                }]),
                "builders[0].builder_pubkeys[0] is 2 bytes",
            ),
            (
                body(vec![BuilderEntryBody {
                    builder_pubkeys: Some(vec![format!("0x{}", "00".repeat(48))]),
                    ..entry("https://b.example")
                }]),
                "not a valid BLS public key",
            ),
            (
                body(vec![BuilderEntryBody {
                    builder_pubkeys: Some(vec![builder_key(1); MAX_BUILDER_PUBKEYS + 1]),
                    ..entry("https://b.example")
                }]),
                "at most 64 are allowed",
            ),
            (
                body(vec![BuilderEntryBody {
                    max_execution_payment: Some("x".into()),
                    ..entry("https://b.example")
                }]),
                "builders[0].max_execution_payment",
            ),
            (
                body(vec![entry("https://b.example"); MAX_BUILDER_ENTRIES + 1]),
                "at most 64 are allowed",
            ),
        ];
        for (config, needle) in cases {
            let err = StoredBuilderConfig::from_body(&config).expect_err(needle);
            assert!(err.contains(needle), "{needle:?} not in {err:?}");
        }
    }

    /// The same URL twice is refused under the same authentication, the
    /// default included (by its bytes, so hex case does not matter), and
    /// allowed under different ones.
    #[test]
    fn duplicate_entries_are_judged_by_url_and_effective_auth_data() {
        let with_auth = |url: &str, auth: Option<&str>| BuilderEntryBody {
            auth_data: auth.map(str::to_string),
            ..entry(url)
        };
        let default_hex = encode_hex(b"b.example");
        let duplicates = [
            vec![entry("https://b.example"), entry("https://b.example")],
            vec![
                entry("https://b.example"),
                with_auth("https://b.example", Some(&default_hex)),
            ],
            vec![
                with_auth("https://b.example", Some("0xABCD")),
                with_auth("https://b.example", Some("0xabcd")),
            ],
        ];
        for entries in duplicates {
            let err = StoredBuilderConfig::from_body(&body(entries)).expect_err("duplicate");
            assert!(err.contains("builders[1] repeats"), "{err}");
        }
        let distinct = [
            vec![
                entry("https://b.example"),
                with_auth("https://b.example", Some("0x01")),
            ],
            // Not the same URL text, even if it names the same host.
            vec![entry("https://b.example"), entry("https://b.example/")],
        ];
        for entries in distinct {
            assert!(StoredBuilderConfig::from_body(&body(entries)).is_ok());
        }
    }

    #[test]
    fn unknown_fields_are_refused() {
        let json = r#"{"min_bids": "1"}"#;
        assert!(serde_json::from_str::<BuilderConfigBody>(json).is_err());
        let json = r#"{"builders": [{"url": "https://b.example", "token": "x"}]}"#;
        assert!(serde_json::from_str::<BuilderConfigBody>(json).is_err());
        let json = r#"{"builders": [{"auth_data": "0x01"}]}"#;
        assert!(
            serde_json::from_str::<BuilderConfigBody>(json).is_err(),
            "url is required"
        );
    }

    #[test]
    fn resolution_fills_every_field_from_the_entry_the_key_or_the_client() {
        let defaults = BuilderDefaults {
            min_bid: 7,
            boost_factor: 90,
            self_build_only: false,
        };
        // No configuration: the client's values, and no builders.
        let resolved = resolve(None, &defaults);
        assert_eq!(
            resolved,
            ResolvedBuilderConfig {
                min_bid: 7,
                builder_boost_factor: 90,
                builders: Vec::new()
            }
        );

        let stored = StoredBuilderConfig::from_body(&BuilderConfigBody {
            min_bid: Some("11".into()),
            builder_boost_factor: None,
            builders: Some(vec![
                entry("https://User:pw@B.example:8443/x"),
                BuilderEntryBody {
                    auth_data: Some("0x0102".into()),
                    builder_pubkeys: Some(vec![builder_key(2)]),
                    max_execution_payment: Some("5".into()),
                    min_bid: Some("3".into()),
                    builder_boost_factor: Some("0".into()),
                    ..entry("http://10.1.2.3")
                },
            ]),
        })
        .unwrap();
        let resolved = resolve(Some(&stored), &defaults);
        assert_eq!(resolved.min_bid, 11);
        assert_eq!(resolved.builder_boost_factor, 90);
        let first = &resolved.builders[0];
        assert_eq!(first.auth_data, b"b.example");
        assert_eq!(first.builder_pubkeys, Vec::new());
        assert_eq!(first.max_execution_payment, DEFAULT_MAX_EXECUTION_PAYMENT);
        assert_eq!((first.min_bid, first.builder_boost_factor), (11, 90));
        let second = &resolved.builders[1];
        assert_eq!(second.auth_data, vec![1, 2]);
        assert_eq!(second.builder_pubkeys.len(), 1);
        assert_eq!(second.max_execution_payment, 5);
        assert_eq!((second.min_bid, second.builder_boost_factor), (3, 0));

        // An explicit empty list is no builders, not the client's.
        let none = StoredBuilderConfig::from_body(&body(Vec::new())).unwrap();
        assert!(resolve(Some(&none), &defaults).builders.is_empty());

        // The answer's text form has every field.
        let answered = resolved.to_body();
        let first = &answered.builders.as_ref().unwrap()[0];
        assert_eq!(first.auth_data.as_deref(), Some("0x622e6578616d706c65"));
        assert_eq!(first.builder_pubkeys.as_deref(), Some(&[][..]));
        assert_eq!(first.max_execution_payment.as_deref(), Some("0"));
        assert_eq!(answered.min_bid.as_deref(), Some("11"));
    }

    #[test]
    fn self_build_only_overrides_every_key() {
        let stored = StoredBuilderConfig::from_body(&BuilderConfigBody {
            min_bid: Some("1".into()),
            builder_boost_factor: Some("500".into()),
            builders: Some(vec![entry("https://b.example")]),
        })
        .unwrap();
        let defaults = BuilderDefaults {
            self_build_only: true,
            ..BuilderDefaults::default()
        };
        assert_eq!(
            resolve(Some(&stored), &defaults),
            ResolvedBuilderConfig {
                min_bid: SELF_BUILD_ONLY_MIN_BID,
                builder_boost_factor: 0,
                builders: Vec::new(),
            }
        );
    }

    #[test]
    fn a_resolved_entry_goes_on_the_wire_whole() {
        let stored = StoredBuilderConfig::from_body(&body(vec![BuilderEntryBody {
            builder_pubkeys: Some(vec![builder_key(3)]),
            ..entry("https://b.example")
        }]))
        .unwrap();
        let resolved = resolve(Some(&stored), &BuilderDefaults::default());
        let wire = resolved.builders[0]
            .to_wire(SignedBuilderRequestAuth::default())
            .expect("fits");
        assert_eq!(&wire.url[..], b"https://b.example");
        assert_eq!(wire.builder_pubkeys.len(), 1);
        assert_eq!(wire.builder_boost_factor, DEFAULT_BUILDER_BOOST_FACTOR);
    }

    #[test]
    fn debug_shows_no_url_or_auth_data() {
        let body = BuilderEntryBody {
            auth_data: Some("0x736563726574".into()),
            ..entry("https://user:hunter2@b.example")
        };
        let stored = StoredBuilderConfig::from_body(&self::body(vec![body.clone()])).unwrap();
        let resolved = resolve(Some(&stored), &BuilderDefaults::default());
        for rendered in [
            format!("{body:?}"),
            format!("{stored:?}"),
            format!("{resolved:?}"),
        ] {
            assert!(!rendered.contains("hunter2"), "{rendered}");
            assert!(!rendered.contains("b.example"), "{rendered}");
            assert!(!rendered.contains("736563726574"), "{rendered}");
        }
    }
}
