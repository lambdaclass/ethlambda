//! The EIP-8559 interchange: a leanXMSS key's signing history, version `"6"`.
//!
//! EIP-8559 is EIP-3076 version 5 for leanXMSS keys, plus the leaves each key
//! may have signed at, `used_leaf_ranges`. One file holds leanXMSS keys only,
//! and an EIP-3076 file BLS keys only: the two are told apart by
//! `interchange_format_version` alone ([`super::SlashingProtection::stage`]).
//!
//! # How this client reads the leaves
//!
//! A key's leaves are one counter here ([`crate::pq`]): the next leaf it signs
//! at is the one after the highest it has used. So an import moves the counter
//! past the highest leaf any of the key's ranges names, and a gap between
//! ranges is given up, never signed at: every leaf below the counter counts as
//! used. An export says the same in the other direction, one range from leaf
//! `0` up to the leaf below the counter. The EIP lets a range hold leaves that
//! never signed, so that loses nothing: the importer may sign at no leaf this
//! client could have signed at, and at every leaf above them.
//!
//! The blocks and attestations are read and reduced exactly as an EIP-3076
//! entry's are ([`super::file`]), into the same minimal watermarks, under the
//! key's 48-byte request form: 8 zero bytes, then the key, the handle this
//! client keeps a leanXMSS key under everywhere.
//!
//! # Strict, like the EIP-3076 reader
//!
//! A member the format does not define is an error, as in [`super::file`]. A
//! leaf outside `0..=2^32 - 1`, or a range whose `last` is below its `first`,
//! refuses the whole file, which then changes nothing.

use ethlambda_types::beacon::constants::XMSS_PUBKEY_SIZE;
use ethlambda_types::beacon::primitives::{BlsPubkey, Root, XmssPubkey};
use ethlambda_types::beacon::serde_helpers::{hex_array, quoted_or_bare};
use serde::{Deserialize, Serialize};

use super::Record;
use super::file::{SignedAttestation, SignedBlock, lists_of, record_from};

/// The interchange version EIP-8559 gives a leanXMSS history.
pub const INTERCHANGE_VERSION: &str = "6";

/// The highest leaf a leanXMSS key has: it has `2^32` of them.
pub const LAST_LEAF: u64 = u32::MAX as u64;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Interchange {
    metadata: Metadata,
    data: Vec<Item>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    interchange_format_version: String,
    #[serde(with = "hex_array")]
    genesis_validators_root: [u8; 32],
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    #[serde(with = "hex_array")]
    pubkey: [u8; XMSS_PUBKEY_SIZE],
    used_leaf_ranges: Vec<LeafRange>,
    signed_blocks: Vec<SignedBlock>,
    signed_attestations: Vec<SignedAttestation>,
}

/// Leaves `first` to `last`, both included.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafRange {
    #[serde(with = "quoted_or_bare")]
    first: u64,
    #[serde(with = "quoted_or_bare")]
    last: u64,
}

/// What an EIP-8559 interchange holds, as this client keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Parsed {
    /// The chain it names.
    pub(crate) root: Root,
    /// Each item's watermarks, under the key's request form, in file order: a
    /// key listed more than once is returned more than once, for the import to
    /// merge.
    pub(crate) entries: Vec<(BlsPubkey, Record)>,
    /// Per key (its request form), the leaf after the highest its ranges name,
    /// over all of its items. A key whose items name no range is not here: it
    /// has used no leaf the file knows of.
    pub(crate) watermarks: Vec<(BlsPubkey, u64)>,
}

/// Parse an EIP-8559 interchange. The error is a reason, for the caller to
/// attach to whatever it was reading.
pub(crate) fn parse(text: &str) -> std::result::Result<Parsed, String> {
    if text.trim().is_empty() {
        return Err("empty; refusing to treat it as \"nothing signed\"".to_string());
    }
    let interchange: Interchange =
        serde_json::from_str(text).map_err(|err| format!("malformed: {err}"))?;
    if interchange.metadata.interchange_format_version != INTERCHANGE_VERSION {
        return Err(format!(
            "interchange format version {:?}, expected {INTERCHANGE_VERSION:?}",
            interchange.metadata.interchange_format_version
        ));
    }
    let mut entries = Vec::with_capacity(interchange.data.len());
    let mut watermarks: Vec<(BlsPubkey, u64)> = Vec::new();
    for item in &interchange.data {
        let key = XmssPubkey(item.pubkey).to_request_key();
        let refuse = |reason: String| {
            format!(
                "leanXMSS key {}: {reason}",
                crate::beacon_node::dto::encode_hex(&item.pubkey)
            )
        };
        let record = record_from(&item.signed_blocks, &item.signed_attestations).map_err(refuse)?;
        entries.push((key, record));
        for range in &item.used_leaf_ranges {
            if range.last > LAST_LEAF {
                return Err(refuse(format!(
                    "leaf {} is past the key's last leaf {LAST_LEAF}",
                    range.last
                )));
            }
            if range.last < range.first {
                return Err(refuse(format!(
                    "a leaf range ends at {}, below its first leaf {}",
                    range.last, range.first
                )));
            }
            let next = range.last + 1;
            match watermarks.iter_mut().find(|(held, _)| *held == key) {
                Some((_, watermark)) => *watermark = (*watermark).max(next),
                None => watermarks.push((key, next)),
            }
        }
    }
    Ok(Parsed {
        root: Root::from(interchange.metadata.genesis_validators_root),
        entries,
        watermarks,
    })
}

/// One leanXMSS key's history for [`render`]: its request form, its
/// watermarks, and the leaf after the highest it may have signed at.
pub(crate) struct Export<'a> {
    pub(crate) key: &'a BlsPubkey,
    pub(crate) record: &'a Record,
    pub(crate) watermark: u64,
}

/// `keys` as an EIP-8559 interchange for the chain `genesis_validators_root`,
/// in the minimal form: per key, one leaf range from `0` to the leaf below
/// its watermark (none for a watermark of `0`), its highest block and its
/// highest source and target. Sorted by key, so the bytes depend only on the
/// content.
///
/// Every key must be in request form; the caller has checked that.
pub(crate) fn render<'a>(
    genesis_validators_root: Root,
    keys: impl Iterator<Item = Export<'a>>,
) -> serde_json::Result<String> {
    let mut data: Vec<Item> = keys
        .map(|export| {
            let (signed_blocks, signed_attestations) = lists_of(export.record);
            let used_leaf_ranges = export
                .watermark
                .checked_sub(1)
                .map(|last| LeafRange { first: 0, last })
                .into_iter()
                .collect();
            Item {
                pubkey: XmssPubkey::from_request_key(export.key).0,
                used_leaf_ranges,
                signed_blocks,
                signed_attestations,
            }
        })
        .collect();
    data.sort_by_key(|item| item.pubkey);
    let interchange = Interchange {
        metadata: Metadata {
            interchange_format_version: INTERCHANGE_VERSION.to_string(),
            genesis_validators_root: genesis_validators_root.0,
        },
        data,
    };
    serde_json::to_string(&interchange)
}

#[cfg(test)]
mod tests {
    use super::super::Signed;
    use super::*;

    const KEY: &str =
        "0x9023e9124c4c6a0af5f47af8c4d042dcb93c2341654d727c3d8ec48199d05b041d5a6e0b3c47f2e8";

    fn key() -> BlsPubkey {
        let bytes: [u8; XMSS_PUBKEY_SIZE] = hex::decode(&KEY[2..])
            .expect("hex")
            .try_into()
            .expect("40 bytes");
        XmssPubkey(bytes).to_request_key()
    }

    fn interchange(items: &str) -> String {
        format!(
            r#"{{"metadata":{{"interchange_format_version":"6","genesis_validators_root":"0x{}"}},"data":[{items}]}}"#,
            "11".repeat(32)
        )
    }

    fn item(ranges: &str) -> String {
        format!(
            r#"{{"pubkey":"{KEY}","used_leaf_ranges":[{ranges}],"signed_blocks":[{{"slot":"96250"}}],"signed_attestations":[{{"source_epoch":"3005","target_epoch":"3006"}},{{"source_epoch":"3007","target_epoch":"3008"}}]}}"#
        )
    }

    /// The EIP's own example shape: ranges in any order, a gap between them,
    /// blocks and attestations reduced as EIP-3076 entries are.
    #[test]
    fn an_item_is_read_into_watermarks_and_the_leaf_after_its_highest_range() {
        let text = interchange(&item(
            r#"{"first":"0","last":"0"},{"first":"1610645504","last":"1611415504"},{"first":"32768","last":"35776"}"#,
        ));
        let parsed = parse(&text).expect("parses");
        assert_eq!(parsed.root, Root::from([0x11; 32]));
        assert_eq!(
            parsed.entries,
            vec![(
                key(),
                Record {
                    block_slot: Some(96250),
                    attestation: Some(Signed {
                        source: 3007,
                        target: 3008
                    }),
                }
            )]
        );
        assert_eq!(parsed.watermarks, vec![(key(), 1_611_415_505)]);
    }

    #[test]
    fn a_key_listed_twice_takes_the_highest_leaf_of_both() {
        let items = format!(
            "{},{}",
            item(r#"{"first":"0","last":"40"}"#),
            item(r#"{"first":"7","last":"9"}"#)
        );
        let parsed = parse(&interchange(&items)).expect("parses");
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.watermarks, vec![(key(), 41)]);
    }

    #[test]
    fn a_key_with_no_range_moves_no_leaf() {
        let parsed = parse(&interchange(&item(""))).expect("parses");
        assert_eq!(parsed.entries.len(), 1);
        assert!(parsed.watermarks.is_empty());
    }

    #[test]
    fn the_last_leaf_of_the_key_is_accepted_and_one_past_it_refused() {
        let last = format!(r#"{{"first":"0","last":"{LAST_LEAF}"}}"#);
        let parsed = parse(&interchange(&item(&last))).expect("parses");
        assert_eq!(parsed.watermarks, vec![(key(), LAST_LEAF + 1)]);

        let past = format!(r#"{{"first":"0","last":"{}"}}"#, LAST_LEAF + 1);
        let err = parse(&interchange(&item(&past))).expect_err("past the key");
        assert!(err.contains("past the key's last leaf"), "{err}");
    }

    #[test]
    fn a_range_ending_below_its_start_is_refused() {
        let err =
            parse(&interchange(&item(r#"{"first":"9","last":"8"}"#))).expect_err("backwards range");
        assert!(err.contains("below its first leaf"), "{err}");
    }

    #[test]
    fn another_version_and_a_bls_sized_key_are_refused() {
        let v5 = interchange(&item("")).replace(
            r#""interchange_format_version":"6""#,
            r#""interchange_format_version":"5""#,
        );
        let err = parse(&v5).expect_err("version 5");
        assert!(err.contains("expected \"6\""), "{err}");

        let bls = interchange(&item("")).replace(KEY, &format!("0x{}", "ab".repeat(48)));
        let err = parse(&bls).expect_err("48-byte key");
        assert!(err.contains("malformed"), "{err}");
    }

    #[test]
    fn a_member_the_format_does_not_define_is_refused() {
        let extra = interchange(&item("")).replace(
            r#""used_leaf_ranges""#,
            r#""leaf_watermark":"3","used_leaf_ranges""#,
        );
        let err = parse(&extra).expect_err("unknown member");
        assert!(err.contains("malformed"), "{err}");
    }

    #[test]
    fn a_rendered_history_reads_back_as_it_was() {
        let record = Record {
            block_slot: Some(12),
            attestation: Some(Signed {
                source: 3,
                target: 4,
            }),
        };
        let key = key();
        let exports = [Export {
            key: &key,
            record: &record,
            watermark: 813,
        }];
        let text = render(Root::from([0x11; 32]), exports.into_iter()).expect("renders");
        assert_eq!(
            text,
            interchange(&format!(
                r#"{{"pubkey":"{KEY}","used_leaf_ranges":[{{"first":"0","last":"812"}}],"signed_blocks":[{{"slot":"12"}}],"signed_attestations":[{{"source_epoch":"3","target_epoch":"4"}}]}}"#
            ))
        );
        let parsed = parse(&text).expect("parses");
        assert_eq!(parsed.entries, vec![(key, record)]);
        assert_eq!(parsed.watermarks, vec![(key, 813)]);
    }

    #[test]
    fn a_watermark_of_zero_renders_no_range() {
        let record = Record::default();
        let key = key();
        let exports = [Export {
            key: &key,
            record: &record,
            watermark: 0,
        }];
        let text = render(Root::ZERO, exports.into_iter()).expect("renders");
        assert!(text.contains(r#""used_leaf_ranges":[]"#), "{text}");
    }
}
