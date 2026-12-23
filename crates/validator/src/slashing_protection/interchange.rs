//! The decoder every EIP-3076 interchange from outside this client goes
//! through: the offline `slashing-protection import`, the Keymanager API's
//! `POST /eth/v1/keystores` and `SlashingProtection::import` all read one by
//! way of `SlashingProtection::stage`, which calls [`normalize`] first. One
//! decoder, so a history is accepted or refused the same whichever way it
//! arrives.
//!
//! # Why the record's own reader does not do
//!
//! [`file`] reads the record this client wrote itself, and it is no measure
//! of an interchange someone else wrote. It refuses any member it does not
//! name, where the EIP defines the members an interchange must have and not
//! the only ones it may: whatever else its writer put in it, at any level, is
//! left out here. And it takes more than the EIP allows: an array holding an
//! object's members by position, at any level; a chain root or a pubkey
//! without its `0x` or with blanks around it; a slot or an epoch with a `+`,
//! blanks or leading zeros; and any `signing_root`, `null` and malformed ones
//! included. A history in such a shape is not the one its writer meant to
//! send, so it is refused rather than read.

use std::borrow::Cow;

use ethlambda_types::beacon::primitives::{BLS_PUBKEY_SIZE, BlsPubkey, Root, XmssPubkey};
use serde::{Deserialize, Serialize};

use super::file;

/// Read `interchange` in the JSON shape EIP-3076 gives one, and write it again
/// with the members the EIP defines and no others, for [`file::parse`] to
/// read.
///
/// What the values say is still [`file::parse`]'s to judge: the version,
/// whether a number fits 64 bits, and an attestation no chain has. The error
/// is a reason, as [`file::parse`]'s is.
///
/// One member the EIP does not define is kept: the `pq_leaf_watermark` this
/// client wrote on a leanXMSS key's entry in the version 5 exports it made
/// before EIP-8559. Leaving it out would forget which leaves the key used. On
/// any other entry it is another writer's extension, and left out.
pub(super) fn normalize(interchange: &str) -> Result<String, String> {
    file::refuse_empty(interchange)?;
    serde_json::from_str::<Object<RecognizedInterchange>>(interchange)
        .and_then(|mut recognized| {
            for entry in &mut recognized.0.data {
                if entry.0.pq_leaf_watermark.is_some() && !is_leanxmss_key(&entry.0.pubkey) {
                    entry.0.pq_leaf_watermark = None;
                }
            }
            serde_json::to_string(&recognized)
        })
        .map_err(|err| format!("malformed: {err}"))
}

/// Whether `pubkey`, an [`is_pubkey_text`], is a leanXMSS key in its request
/// form.
fn is_leanxmss_key(pubkey: &str) -> bool {
    let mut bytes = [0; BLS_PUBKEY_SIZE];
    pubkey
        .strip_prefix("0x")
        .is_some_and(|digits| hex::decode_to_slice(digits, &mut bytes).is_ok())
        && XmssPubkey::from_registry_key(&BlsPubkey(bytes)).is_some()
}

/// Whether `text` is a pubkey in the one form both EIP-3076 and the Keymanager
/// API write it, `^0x[a-fA-F0-9]{96}$`: a lowercase `0x` and the 48 bytes in
/// hex.
pub(crate) fn is_pubkey_text(text: &str) -> bool {
    is_prefixed_hex(text, BLS_PUBKEY_SIZE)
}

/// Whether `text` is a lowercase `0x` followed by `size` bytes in hex, in
/// either letter case.
fn is_prefixed_hex(text: &str, size: usize) -> bool {
    text.strip_prefix("0x").is_some_and(|digits| {
        digits.len() == 2 * size && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

/// A `T` read from a JSON object and from nothing else: a derived
/// `Deserialize` would also take the members by position from an array.
#[derive(Serialize)]
#[serde(transparent)]
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ObjectVisitor(std::marker::PhantomData))
    }
}

struct ObjectVisitor<T>(std::marker::PhantomData<T>);

impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectVisitor<T> {
    type Value = Object<T>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an object")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Object<T>, A::Error> {
        T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
    }
}

/// An EIP-3076 interchange, as [`normalize`] reads and writes it. Its strings
/// are borrowed from the text wherever they hold no escape: a complete-format
/// interchange runs to tens of megabytes.
#[derive(Serialize, Deserialize)]
struct RecognizedInterchange<'a> {
    #[serde(borrow)]
    metadata: Object<RecognizedMetadata<'a>>,
    #[serde(borrow)]
    data: Vec<Object<RecognizedEntry<'a>>>,
}

#[derive(Serialize, Deserialize)]
struct RecognizedMetadata<'a> {
    #[serde(borrow)]
    interchange_format_version: Cow<'a, str>,
    #[serde(borrow, deserialize_with = "root_text")]
    genesis_validators_root: Cow<'a, str>,
}

/// One validator's entry of `data`.
#[derive(Serialize, Deserialize)]
struct RecognizedEntry<'a> {
    #[serde(borrow, deserialize_with = "pubkey_text")]
    pubkey: Cow<'a, str>,
    #[serde(borrow)]
    signed_blocks: Vec<Object<RecognizedBlock<'a>>>,
    #[serde(borrow)]
    signed_attestations: Vec<Object<RecognizedAttestation<'a>>>,
    /// Kept for a leanXMSS key alone (see [`normalize`]); its value is
    /// [`file::parse`]'s to judge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_leaf_watermark: Option<serde_json::Value>,
}

#[derive(Serialize, Deserialize)]
struct RecognizedBlock<'a> {
    #[serde(borrow, deserialize_with = "decimal_text")]
    slot: Cow<'a, str>,
    #[serde(
        borrow,
        default,
        deserialize_with = "present_root_text",
        skip_serializing_if = "Option::is_none"
    )]
    signing_root: Option<Cow<'a, str>>,
}

#[derive(Serialize, Deserialize)]
struct RecognizedAttestation<'a> {
    #[serde(borrow, deserialize_with = "decimal_text")]
    source_epoch: Cow<'a, str>,
    #[serde(borrow, deserialize_with = "decimal_text")]
    target_epoch: Cow<'a, str>,
    #[serde(
        borrow,
        default,
        deserialize_with = "present_root_text",
        skip_serializing_if = "Option::is_none"
    )]
    signing_root: Option<Cow<'a, str>>,
}

/// A slot or an epoch: a string, which keeps a 64-bit integer whole in every
/// language, of decimal digits as the EIP's own example writes them, with no
/// sign, blank or leading zero. Whether it fits 64 bits is [`file::parse`]'s to
/// judge.
fn decimal_text<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Cow<'de, str>, D::Error> {
    deserializer.deserialize_str(TextShape {
        expected: "a string of decimal digits",
        matches: |text| {
            text.bytes().all(|byte| byte.is_ascii_digit())
                && (text == "0" || (!text.is_empty() && !text.starts_with('0')))
        },
    })
}

/// A root, `^0x[a-fA-F0-9]{64}$`: nothing before or after it, and its `0x`
/// there.
fn root_text<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Cow<'de, str>, D::Error> {
    deserializer.deserialize_str(TextShape {
        expected: "a root of `0x` and 64 hex digits",
        matches: |text| is_prefixed_hex(text, std::mem::size_of::<Root>()),
    })
}

/// A `signing_root`, when the record has one: a [`root_text`]. The EIP lets it
/// be left out, not be `null`.
fn present_root_text<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Cow<'de, str>>, D::Error> {
    root_text(deserializer).map(Some)
}

/// An entry's `pubkey`: an [`is_pubkey_text`].
fn pubkey_text<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Cow<'de, str>, D::Error> {
    deserializer.deserialize_str(TextShape {
        expected: "a pubkey of `0x` and 96 hex digits",
        matches: is_pubkey_text,
    })
}

/// Reads a string that has one form: `matches` says whether it has it, and
/// `expected` names it when it does not.
struct TextShape {
    expected: &'static str,
    matches: fn(&str) -> bool,
}

impl TextShape {
    fn check<E: serde::de::Error>(&self, text: &str) -> Result<(), E> {
        if (self.matches)(text) {
            Ok(())
        } else {
            Err(E::custom(format_args!("expected {}", self.expected)))
        }
    }
}

impl<'de> serde::de::Visitor<'de> for TextShape {
    type Value = Cow<'de, str>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.expected)
    }

    fn visit_borrowed_str<E: serde::de::Error>(self, text: &'de str) -> Result<Cow<'de, str>, E> {
        self.check(text).map(|()| Cow::Borrowed(text))
    }

    /// A string holding an escape, which serde hands over unescaped and not
    /// borrowed from the text.
    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Cow<'de, str>, E> {
        self.check(text).map(|()| Cow::Owned(text.to_string()))
    }
}
