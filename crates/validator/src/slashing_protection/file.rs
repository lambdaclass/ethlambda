//! The slashing-protection file: its format, a strict reader, a durable
//! writer, and the lock that keeps a second process away from it.
//!
//! # Format
//!
//! The file is an EIP-3076 version 5 interchange in its minimal form: per
//! validator, at most one `signed_blocks` entry (the highest slot) and at most
//! one `signed_attestations` entry (the highest source and the highest target).
//! Storing the interchange format itself means the record a validator is
//! protected by and the record it would be exported with are the same bytes,
//! with no second encoding to drift from the first.
//!
//! An interchange may also carry a PQ key's leaf history (proposed EIP-8310, section 7).
//! Imports and exports carry it; the record never does.
//! Such an entry names the 32-byte XMSS key, which this client keys by its 48-byte request form.
//! A key's leaves live in the PQ leaf record (`crate::pq::LEAF_RECORD_FILE`).
//! A record that carries leaves is refused, like any file this client did not write.
//!
//! # Reading fails closed
//!
//! Anything other than a well-formed file is an error, never an empty record.
//! An empty record would let every validator sign anything, so a file that is
//! empty, truncated, of another version, or names one validator twice must stop
//! the client rather than be taken as "nothing signed yet". Prysm's minimal
//! store reads an empty file as exactly that.
//!
//! # Writing is durable before it returns
//!
//! Every write goes to a temporary sibling, is flushed to disk, renamed over
//! the real file, and then the directory is flushed so the rename itself
//! survives a power loss. A reader therefore sees the old file or the new one,
//! never a mixture, and a write that returned `Ok` is on disk.

use std::collections::HashMap;
use std::fs::File;
use std::path::Path;

use ethlambda_types::beacon::primitives::{
    BlsPubkey, Epoch, Root, Slot, XMSS_PUBKEY_SIZE, XmssPubkey,
};
use ethlambda_types::beacon::serde_helpers::{hex_array, quoted_or_bare};
use serde::de::IntoDeserializer;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{Record, Signed};
use crate::error::{Error, Result};
use crate::pq::LeafHistory;

/// The record's file name inside the validators directory.
pub const FILE_NAME: &str = "slashing_protection.json";

/// The only EIP-3076 interchange version this client reads or writes.
pub const INTERCHANGE_VERSION: &str = "5";

/// An EIP-3076 version 5 interchange: the shape of this client's own record
/// and of every file it imports. The record reader ([`read`]) and the
/// importer ([`parse`], which `SlashingProtection::stage` calls) share these
/// types, and both read strictly: a field the format does not define is an
/// error rather than ignored, as it is in Lighthouse's EIP-3076 types, so a
/// file that is not the interchange it claims to be is refused whole instead
/// of half read.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Interchange {
    metadata: Metadata,
    data: Vec<Entry>,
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
struct Entry {
    pubkey: EntryKey,
    signed_blocks: Vec<SignedBlock>,
    signed_attestations: Vec<SignedAttestation>,
    /// Left out when absent, so an entry with no PQ key is written as EIP-3076 alone defines it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    xmss_next_leaf_index: Option<Decimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    xmss_signed_leaves: Option<Vec<SignedLeaf>>,
}

/// An entry's `pubkey`.
/// An entry that carries a leaf history names the 32-byte XMSS key (proposed EIP-8310, section 7).
/// Every other entry names a 48-byte key, as EIP-3076 defines it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKey {
    Bls([u8; 48]),
    Xmss([u8; XMSS_PUBKEY_SIZE]),
}

impl EntryKey {
    /// The 48-byte handle this client keys the entry by.
    /// An XMSS key's handle is its request form.
    fn handle(self) -> BlsPubkey {
        match self {
            EntryKey::Bls(key) => BlsPubkey(key),
            EntryKey::Xmss(key) => XmssPubkey(key).to_request_key(),
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            EntryKey::Bls(key) => key,
            EntryKey::Xmss(key) => key,
        }
    }
}

impl<'de> Deserialize<'de> for EntryKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let digits = text.trim();
        let digits = digits.strip_prefix("0x").unwrap_or(digits);
        // The width picks the variant; `hex_array` then reads the text as it reads any key.
        let is_xmss = match digits.len() {
            96 => false,
            64 => true,
            width => {
                return Err(serde::de::Error::custom(format!(
                    "expected 48 or 32 bytes of hex, got {width} characters"
                )));
            }
        };
        let text: serde::de::value::StrDeserializer<'_, D::Error> =
            text.as_str().into_deserializer();
        if is_xmss {
            hex_array::deserialize(text).map(EntryKey::Xmss)
        } else {
            hex_array::deserialize(text).map(EntryKey::Bls)
        }
    }
}

impl Serialize for EntryKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            EntryKey::Bls(key) => hex_array::serialize(key, serializer),
            EntryKey::Xmss(key) => hex_array::serialize(key, serializer),
        }
    }
}

/// One leaf a PQ key signed at, and the root it signed there.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedLeaf {
    leaf_index: Decimal,
    signing_root: HexRoot,
}

/// A `u64` written as a decimal string.
/// It is read strictly: ASCII digits only, with no sign, no whitespace and no JSON number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct Decimal(u64);

impl TryFrom<String> for Decimal {
    type Error = String;

    fn try_from(text: String) -> std::result::Result<Self, String> {
        // `u64::from_str` alone also takes a leading `+`.
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("{text:?} is not a decimal integer"));
        }
        text.parse()
            .map(Decimal)
            .map_err(|err| format!("{text:?}: {err}"))
    }
}

impl From<Decimal> for String {
    fn from(decimal: Decimal) -> Self {
        decimal.0.to_string()
    }
}

/// A 32-byte root written as `0x`-prefixed hex.
/// It is read strictly: the prefix, then exactly 64 hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct HexRoot([u8; 32]);

impl TryFrom<String> for HexRoot {
    type Error = String;

    fn try_from(text: String) -> std::result::Result<Self, String> {
        let digits = text
            .strip_prefix("0x")
            .ok_or_else(|| format!("{text:?} has no 0x prefix"))?;
        let mut root = [0; 32];
        hex::decode_to_slice(digits, &mut root)
            .map_err(|err| format!("{text:?} is not 32 bytes of hex: {err}"))?;
        Ok(HexRoot(root))
    }
}

impl From<HexRoot> for String {
    fn from(root: HexRoot) -> Self {
        crate::beacon_node::dto::encode_hex(&root.0)
    }
}

/// `signing_root` is optional in EIP-3076 and never written here: the minimal
/// rule does not compare roots. It is still accepted on read, so a file another
/// tool wrote in this shape is not rejected for carrying one.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedBlock {
    #[serde(with = "quoted_or_bare")]
    slot: Slot,
    #[serde(default, skip_serializing)]
    #[allow(dead_code)]
    signing_root: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedAttestation {
    #[serde(with = "quoted_or_bare")]
    source_epoch: Epoch,
    #[serde(with = "quoted_or_bare")]
    target_epoch: Epoch,
    #[serde(default, skip_serializing)]
    #[allow(dead_code)]
    signing_root: Option<String>,
}

/// One entry of an interchange: its key, its watermarks, and its leaf history when it carries one.
pub(crate) type ParsedEntry = (BlsPubkey, Record, Option<LeafHistory>);

/// Parse an EIP-3076 version 5 interchange, complete or minimal, into its
/// chain and each entry's watermarks and leaf history, in file order.
///
/// A pubkey listed more than once is returned more than once: an import merges
/// them, while the record this client writes must never contain one twice.
/// The error is a reason, for the caller to attach to whatever it was reading.
pub(crate) fn parse(text: &str) -> std::result::Result<(Root, Vec<ParsedEntry>), String> {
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
    for entry in &interchange.data {
        let parsed = record_of(entry).and_then(|record| Ok((record, leaves_of(entry)?)));
        let (record, leaves) = parsed.map_err(|reason| {
            format!(
                "validator {}: {reason}",
                crate::beacon_node::dto::encode_hex(entry.pubkey.bytes())
            )
        })?;
        entries.push((entry.pubkey.handle(), record, leaves));
    }
    Ok((
        Root::from(interchange.metadata.genesis_validators_root),
        entries,
    ))
}

/// Read and validate the record at `path`.
pub(crate) fn read(path: &Path) -> Result<(Root, HashMap<BlsPubkey, Record>)> {
    let invalid = |reason: String| Error::SlashingProtection {
        path: path.display().to_string(),
        reason,
    };

    let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })?;
    let (root, entries) = parse(&text).map_err(invalid)?;

    let mut records = HashMap::with_capacity(entries.len());
    for (pubkey, record, leaves) in entries {
        // The record never holds leaves, so one that does was not written here.
        if leaves.is_some() {
            return Err(invalid(format!(
                "validator {} carries XMSS leaves, which this record never holds",
                crate::beacon_node::dto::encode_hex(&pubkey.0)
            )));
        }
        if records.insert(pubkey, record).is_some() {
            return Err(invalid(format!(
                "validator {} appears more than once",
                crate::beacon_node::dto::encode_hex(&pubkey.0)
            )));
        }
    }
    Ok((root, records))
}

/// The watermarks one entry stands for: the highest slot, source and target it
/// lists. More than one entry of a kind is reduced rather than refused, since
/// taking the maximum is never less strict than any one of them.
///
/// An attestation whose source is at or past its target is refused outside
/// genesis, the one shape the importer does not absorb: it is never valid, and
/// read into the record it would refuse every honest attestation after it
/// until the chain justified past that source.
fn record_of(entry: &Entry) -> std::result::Result<Record, String> {
    let block_slot = entry.signed_blocks.iter().map(|block| block.slot).max();

    let mut attestation: Option<Signed> = None;
    for signed in &entry.signed_attestations {
        // The same shape the record and the attestation-data check refuse.
        // Read into the record, it would refuse every honest attestation
        // after it.
        if super::is_impossible_source(signed.source_epoch, signed.target_epoch) {
            return Err(format!(
                "attestation source epoch {} is at or after its target epoch {}",
                signed.source_epoch, signed.target_epoch
            ));
        }
        let next = Signed {
            source: signed.source_epoch,
            target: signed.target_epoch,
        };
        attestation = Some(match attestation {
            Some(current) => current.max_with(next),
            None => next,
        });
    }
    Ok(Record {
        block_slot,
        attestation,
    })
}

/// The leaf history one entry carries, or `None` when it has neither field.
///
/// A leaf past leanXMSS's `2^32` leaves is refused.
/// No key of this client has one, and the leaf record reserves the leaf `u64::MAX` for floors.
///
/// An entry carries a history exactly when its `pubkey` is a 32-byte XMSS key.
fn leaves_of(entry: &Entry) -> std::result::Result<Option<LeafHistory>, String> {
    let carries_leaves = entry.xmss_next_leaf_index.is_some() || entry.xmss_signed_leaves.is_some();
    match (entry.pubkey, carries_leaves) {
        (EntryKey::Bls(_), false) => return Ok(None),
        (EntryKey::Xmss(_), true) => {}
        (EntryKey::Bls(_), true) => {
            return Err(
                "carries XMSS leaves, but its pubkey is not a 32-byte XMSS key".to_string(),
            );
        }
        (EntryKey::Xmss(_), false) => {
            return Err("names an XMSS key, but carries no leaf history".to_string());
        }
    }
    let mut signed = Vec::new();
    for leaf in entry.xmss_signed_leaves.iter().flatten() {
        let index = leaf.leaf_index.0;
        if u32::try_from(index).is_err() {
            return Err(format!("leaf index {index} is past leanXMSS's 2^32 leaves"));
        }
        signed.push((index, Root::from(leaf.signing_root.0)));
    }
    signed.sort_unstable_by_key(|(leaf, root)| (*leaf, root.0));
    signed.dedup();
    Ok(Some(LeafHistory {
        next_leaf_index: entry.xmss_next_leaf_index.map(|index| index.0),
        signed,
    }))
}

/// Whether the record at `path` exists, failing closed.
///
/// Only "no such file" is absence. Anything else that is not a regular file
/// (a symlink, perhaps to a volume that is not mounted, or a directory), and
/// any error reading its metadata, is an error: taking any of them for absence
/// would create a fresh record and orphan the real one.
pub(crate) fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(true),
        Ok(_) => Err(Error::SlashingProtection {
            path: path.display().to_string(),
            reason: "is not a regular file (a symlink or a directory); refusing to read or \
                     replace it"
                .to_string(),
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(Error::Io {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// `records` as a minimal EIP-3076 interchange for the chain named by
/// `genesis_validators_root`.
/// An entry whose key has a history in `leaves` carries it, under its 32-byte XMSS key.
///
/// Compact rather than pretty: the record is rewritten once per slot and per
/// block, and its size grows with the number of validators. Entries are
/// written in pubkey order so the bytes depend only on the content, which
/// keeps a diff of two files meaningful.
pub(crate) fn render<'a>(
    genesis_validators_root: Root,
    records: impl Iterator<Item = (&'a BlsPubkey, &'a Record)>,
    leaves: &HashMap<BlsPubkey, LeafHistory>,
) -> serde_json::Result<String> {
    let mut data = records
        .map(|(pubkey, record)| {
            Ok(Entry {
                xmss_next_leaf_index: leaves
                    .get(pubkey)
                    .and_then(|history| history.next_leaf_index)
                    .map(Decimal),
                // Present, even empty, for every key with a history.
                // A reader takes an absent list for a key whose leaves are not tracked.
                xmss_signed_leaves: leaves.get(pubkey).map(|history| {
                    history
                        .signed
                        .iter()
                        .map(|(leaf, root)| SignedLeaf {
                            leaf_index: Decimal(*leaf),
                            signing_root: HexRoot(root.0),
                        })
                        .collect()
                }),
                pubkey: entry_key(pubkey, leaves.contains_key(pubkey))?,
                signed_blocks: record
                    .block_slot
                    .map(|slot| SignedBlock {
                        slot,
                        signing_root: None,
                    })
                    .into_iter()
                    .collect(),
                signed_attestations: record
                    .attestation
                    .map(|signed| SignedAttestation {
                        source_epoch: signed.source,
                        target_epoch: signed.target,
                        signing_root: None,
                    })
                    .into_iter()
                    .collect(),
            })
        })
        .collect::<serde_json::Result<Vec<Entry>>>()?;
    data.sort_by_key(|entry| entry.pubkey.handle().0);

    let interchange = Interchange {
        metadata: Metadata {
            interchange_format_version: INTERCHANGE_VERSION.to_string(),
            genesis_validators_root: genesis_validators_root.0,
        },
        data,
    };
    serde_json::to_string(&interchange)
}

/// The `pubkey` an entry for `handle` is written with.
/// An entry with a leaf history names the XMSS key, so `handle` must then be its request form.
fn entry_key(handle: &BlsPubkey, carries_leaves: bool) -> serde_json::Result<EntryKey> {
    if !carries_leaves {
        return Ok(EntryKey::Bls(handle.0));
    }
    let (prefix, key) = handle.0.split_at(handle.0.len() - XMSS_PUBKEY_SIZE);
    if prefix.iter().any(|&byte| byte != 0) {
        return Err(serde::ser::Error::custom(format!(
            "validator {} has a leaf history, but is not an XMSS key's request form",
            crate::beacon_node::dto::encode_hex(&handle.0)
        )));
    }
    Ok(EntryKey::Xmss(key.try_into().expect("32 bytes")))
}

/// Durably replace the record at `path` with `records`.
pub(crate) fn write<'a>(
    path: &Path,
    genesis_validators_root: Root,
    records: impl Iterator<Item = (&'a BlsPubkey, &'a Record)>,
) -> Result<()> {
    let contents = render(genesis_validators_root, records, &HashMap::new()).map_err(|err| {
        Error::SlashingProtection {
            path: path.display().to_string(),
            reason: format!("could not encode the record: {err}"),
        }
    })?;
    crate::secure_fs::write_private_durably(path, contents).map_err(|err| {
        let path = path.display().to_string();
        if err.after_rename {
            Error::Unflushed {
                path,
                source: err.source,
            }
        } else {
            Error::Io {
                path,
                source: err.source,
            }
        }
    })
}

/// Take the exclusive lock in `directory`, held until the returned file is
/// dropped.
pub(crate) fn lock(directory: &Path) -> Result<File> {
    let io_error = |source| Error::Io {
        path: directory.display().to_string(),
        source,
    };
    // The directory itself, not a lock file beside the record: the record is
    // replaced by a rename on every write, so a lock on it would be on a
    // stale inode; and a lock file can be deleted, after which a second
    // process locks a fresh one and both sign. The directory is the one
    // inode nothing here replaces, and `flock` takes a directory descriptor.
    let file = File::open(directory).map_err(io_error)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::SlashingProtection {
            path: directory.display().to_string(),
            reason: "in use by another process; two processes must never sign with the same keys"
                .to_string(),
        }),
        Err(std::fs::TryLockError::Error(source)) => Err(io_error(source)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon_node::dto::encode_hex;

    /// A source at its target, outside genesis, is refused on read as it is
    /// on write: loaded, it would refuse every honest attestation after it.
    #[test]
    fn an_entry_with_a_source_at_its_target_is_refused() {
        let entry = Entry {
            pubkey: EntryKey::Bls([1; 48]),
            xmss_next_leaf_index: None,
            xmss_signed_leaves: None,
            signed_blocks: vec![],
            signed_attestations: vec![SignedAttestation {
                source_epoch: 5,
                target_epoch: 5,
                signing_root: None,
            }],
        };
        let err = record_of(&entry).expect_err("source at target");
        assert!(err.contains("at or after"), "{err}");

        let genesis = Entry {
            pubkey: EntryKey::Bls([1; 48]),
            xmss_next_leaf_index: None,
            xmss_signed_leaves: None,
            signed_blocks: vec![],
            signed_attestations: vec![SignedAttestation {
                source_epoch: 0,
                target_epoch: 0,
                signing_root: None,
            }],
        };
        assert!(record_of(&genesis).is_ok());
    }

    /// Several entries of a kind for one validator reduce to their maxima:
    /// what keeps a file holding more than one from lowering a watermark.
    #[test]
    fn several_entries_of_a_kind_reduce_to_their_maxima() {
        let entry = Entry {
            pubkey: EntryKey::Bls([1; 48]),
            xmss_next_leaf_index: None,
            xmss_signed_leaves: None,
            signed_blocks: vec![
                SignedBlock {
                    slot: 7,
                    signing_root: None,
                },
                SignedBlock {
                    slot: 3,
                    signing_root: None,
                },
            ],
            signed_attestations: vec![
                SignedAttestation {
                    source_epoch: 5,
                    target_epoch: 9,
                    signing_root: None,
                },
                SignedAttestation {
                    source_epoch: 2,
                    target_epoch: 4,
                    signing_root: None,
                },
            ],
        };

        let record = record_of(&entry).expect("valid");

        assert_eq!(
            record,
            Record {
                block_slot: Some(7),
                attestation: Some(Signed {
                    source: 5,
                    target: 9
                }),
            }
        );
    }

    const ROOT: &str = "0x00000000000000000000000000000000000000000000000000000000000000aa";
    const LEAF_ROOT: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

    /// The handle of the XMSS key `0xc5..c5`: its request form.
    fn pq_handle() -> BlsPubkey {
        XmssPubkey([0xc5; 32]).to_request_key()
    }

    /// An interchange of one entry whose PQ fields are `leaf_fields`.
    /// Its `pubkey` is the 32-byte XMSS key when it has such fields, and a 48-byte key otherwise.
    fn interchange_with(leaf_fields: serde_json::Value) -> String {
        let width = if leaf_fields
            .as_object()
            .is_some_and(|fields| fields.is_empty())
        {
            48
        } else {
            32
        };
        interchange_keyed(&"c5".repeat(width), leaf_fields)
    }

    /// An interchange of one entry with `pubkey` in hex, and `leaf_fields`.
    fn interchange_keyed(pubkey: &str, leaf_fields: serde_json::Value) -> String {
        let mut entry = serde_json::json!({
            "pubkey": format!("0x{pubkey}"),
            "signed_blocks": [{ "slot": "7" }],
            "signed_attestations": [],
        });
        let fields = leaf_fields.as_object().expect("an object").clone();
        entry.as_object_mut().expect("an object").extend(fields);
        serde_json::json!({
            "metadata": {
                "interchange_format_version": INTERCHANGE_VERSION,
                "genesis_validators_root": ROOT,
            },
            "data": [entry],
        })
        .to_string()
    }

    fn written_entry(leaves: &HashMap<BlsPubkey, LeafHistory>) -> serde_json::Value {
        let record = Record {
            block_slot: Some(7),
            attestation: None,
        };
        let pubkey = pq_handle();
        let text = render(Root::ZERO, std::iter::once((&pubkey, &record)), leaves).unwrap();
        let interchange: serde_json::Value = serde_json::from_str(&text).unwrap();
        interchange["data"][0].clone()
    }

    #[test]
    fn a_leaf_history_reads_and_writes_back_as_the_interchange_carries_it() {
        let fields = serde_json::json!({
            "xmss_next_leaf_index": "12346",
            "xmss_signed_leaves": [{ "leaf_index": "12344", "signing_root": LEAF_ROOT }],
        });

        let (_, entries) = parse(&interchange_with(fields.clone())).expect("parses");

        let expected = LeafHistory {
            next_leaf_index: Some(12346),
            signed: vec![(12344, Root::from([0x11; 32]))],
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, pq_handle());
        assert_eq!(entries[0].2.as_ref(), Some(&expected));
        // Written back, the entry carries the same key and the same two fields, same text.
        let leaves = HashMap::from([(entries[0].0, expected)]);
        let entry = written_entry(&leaves);
        assert_eq!(
            entry["xmss_next_leaf_index"],
            fields["xmss_next_leaf_index"]
        );
        assert_eq!(entry["xmss_signed_leaves"], fields["xmss_signed_leaves"]);
        assert_eq!(entry["pubkey"], format!("0x{}", "c5".repeat(32)));
    }

    #[test]
    fn an_entry_without_a_leaf_history_writes_no_leaf_field() {
        // Invariant: a BLS key's entry is EIP-3076's, field for field.
        let entry = written_entry(&HashMap::new());
        let mut keys: Vec<&String> = entry.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["pubkey", "signed_attestations", "signed_blocks"]);
        assert_eq!(entry["pubkey"], encode_hex(&pq_handle().0));
        let (_, entries) = parse(&interchange_with(serde_json::json!({}))).expect("parses");
        assert_eq!(entries[0].2, None);

        // A PQ key that signed at no leaf still lists them, as none.
        let empty = HashMap::from([(pq_handle(), LeafHistory::default())]);
        let entry = written_entry(&empty);
        assert_eq!(entry["xmss_signed_leaves"], serde_json::json!([]));
        assert!(entry.get("xmss_next_leaf_index").is_none());
    }

    #[test]
    fn a_malformed_leaf_history_is_refused_whole() {
        let leaf = |index: serde_json::Value, root: serde_json::Value| {
            serde_json::json!({
                "xmss_signed_leaves": [{ "leaf_index": index, "signing_root": root }]
            })
        };
        let cases = [
            ("a sign", leaf("+5".into(), LEAF_ROOT.into())),
            ("whitespace", leaf(" 5".into(), LEAF_ROOT.into())),
            ("a JSON number", leaf(5.into(), LEAF_ROOT.into())),
            ("hex", leaf("0x5".into(), LEAF_ROOT.into())),
            ("empty", leaf("".into(), LEAF_ROOT.into())),
            (
                "past u64",
                leaf("18446744073709551616".into(), LEAF_ROOT.into()),
            ),
            ("no 0x", leaf("5".into(), LEAF_ROOT[2..].into())),
            ("31 bytes", leaf("5".into(), LEAF_ROOT[..64].into())),
            (
                "not hex",
                leaf("5".into(), format!("0x{}", "zz".repeat(32)).into()),
            ),
            (
                "a bad floor",
                serde_json::json!({ "xmss_next_leaf_index": "1e3" }),
            ),
            (
                "an unknown field",
                serde_json::json!({ "xmss_signed_leaves": [
                    { "leaf_index": "5", "signing_root": LEAF_ROOT, "slot": "1" }
                ] }),
            ),
        ];
        for (case, fields) in cases {
            let err = parse(&interchange_with(fields)).expect_err(case);
            assert!(err.starts_with("malformed: "), "{case}: {err}");
        }
        // Well formed, but past every leaf a leanXMSS key has.
        let err = parse(&interchange_with(leaf(
            "4294967296".into(),
            LEAF_ROOT.into(),
        )))
        .expect_err("past 2^32");
        assert_eq!(
            err,
            format!(
                "validator 0x{}: leaf index 4294967296 is past leanXMSS's 2^32 leaves",
                "c5".repeat(32)
            )
        );
        // Control: the same shape with valid values parses.
        parse(&interchange_with(leaf("5".into(), LEAF_ROOT.into()))).expect("valid");
    }

    #[test]
    fn a_record_that_carries_leaves_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(FILE_NAME);
        std::fs::write(
            &path,
            interchange_with(serde_json::json!({ "xmss_signed_leaves": [] })),
        )
        .unwrap();

        let err = read(&path).expect_err("a record never carries leaves");

        let Error::SlashingProtection { reason, .. } = err else {
            panic!("{err}");
        };
        assert_eq!(
            reason,
            format!(
                "validator {} carries XMSS leaves, which this record never holds",
                encode_hex(&pq_handle().0)
            )
        );
    }

    #[test]
    fn an_entry_carries_leaves_exactly_when_it_names_an_xmss_key() {
        let leaves = serde_json::json!({ "xmss_signed_leaves": [] });
        let err = parse(&interchange_keyed(&"c5".repeat(48), leaves)).expect_err("48 bytes");
        assert_eq!(
            err,
            format!(
                "validator 0x{}: carries XMSS leaves, but its pubkey is not a 32-byte XMSS key",
                "c5".repeat(48)
            )
        );
        let err = parse(&interchange_keyed(&"c5".repeat(32), serde_json::json!({})))
            .expect_err("no history");
        assert_eq!(
            err,
            format!(
                "validator 0x{}: names an XMSS key, but carries no leaf history",
                "c5".repeat(32)
            )
        );
        // A key of neither width is refused by its length.
        let err = parse(&interchange_keyed(&"c5".repeat(40), serde_json::json!({})))
            .expect_err("40 bytes");
        assert!(err.starts_with("malformed: "), "{err}");
    }

    #[test]
    fn a_leaf_history_under_a_handle_that_is_no_request_form_is_not_written() {
        let record = Record {
            block_slot: Some(7),
            attestation: None,
        };
        let pubkey = BlsPubkey([0xc5; 48]);
        let leaves = HashMap::from([(pubkey, LeafHistory::default())]);

        let err = render(Root::ZERO, std::iter::once((&pubkey, &record)), &leaves)
            .expect_err("no XMSS key to name");

        assert_eq!(
            err.to_string(),
            format!(
                "validator 0x{} has a leaf history, but is not an XMSS key's request form",
                "c5".repeat(48)
            )
        );
    }
}
