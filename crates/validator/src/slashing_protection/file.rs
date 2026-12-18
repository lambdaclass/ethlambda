//! EIP-3076 interchanges, the JSON file the record was kept in before
//! [`super::database`], and the lock that keeps a second process away from
//! the record.
//!
//! # Format
//!
//! An interchange this client writes, as an export, is EIP-3076 version 5 in
//! its minimal form: per validator, at most one `signed_blocks` entry (the
//! highest slot) and at most one `signed_attestations` entry (the highest
//! source and the highest target).
//!
//! Up to v3.0.0-rc.3 that same shape was the record itself, kept in
//! `slashing_protection.json` ([`MARKER_NAME`]). A record found there is moved
//! into the database at the next start, and the file is replaced by the
//! marker ([`render_marker`]): the same shape, naming no validator, with
//! [`MARKER_VERSION`] for its version, which is what makes those releases
//! refuse it rather than start with no record.
//!
//! One field of the record is this client's own: a leanXMSS key's entry,
//! listed under the key's 48-byte request form, carries `pq_leaf_watermark`,
//! the key's next unused leaf. An entry of a BLS key never has it.
//!
//! # Interchanges
//!
//! What is exported or imported is one of two formats, told apart by
//! `interchange_format_version`:
//!
//! - **5**, EIP-3076, for BLS keys: the record's own shape without the
//!   watermark, and without the leanXMSS keys ([`render_interchange`]). A
//!   version 5 file this client exported before EIP-8559 lists leanXMSS keys
//!   by their request form with a `pq_leaf_watermark`, and is still read.
//! - **6**, EIP-8559, for leanXMSS keys ([`render_leanxmss`]): each key by its
//!   40 bytes, with `used_leaf_ranges` beside its blocks and attestations.
//!   This client keeps one watermark per key, so it exports a single range,
//!   from leaf 0 to the one below the watermark, and an import keeps the
//!   leaf past the highest range ([`parse_interchange`]): every leaf below is
//!   taken as used, which may waste leaves another client left in a gap but
//!   never reuses one.
//!
//! # Reading fails closed
//!
//! Anything other than a well-formed file is an error, never an empty record.
//! An empty record would let every validator sign anything, so a file that is
//! empty, truncated, of another version, or names one validator twice must stop
//! the client rather than be taken as "nothing signed yet". Prysm's minimal
//! store reads an empty file as exactly that.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::Path;

use ethlambda_types::beacon::constants::XMSS_PUBLIC_KEY_SIZE;
use ethlambda_types::beacon::primitives::{BlsPubkey, Epoch, Root, Slot, XmssPubkey};
use ethlambda_types::beacon::serde_helpers::{hex_array, quoted_or_bare};
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::{Record, Signed};
use crate::error::{Error, Result};

/// Where the record was kept up to v3.0.0-rc.3, inside the validators
/// directory, and where the marker is kept now.
pub const MARKER_NAME: &str = "slashing_protection.json";

/// The EIP-3076 version of the record, and of every interchange of BLS keys.
pub const INTERCHANGE_VERSION: &str = "5";

/// The EIP-8559 version: an interchange of leanXMSS keys.
pub const LEANXMSS_INTERCHANGE_VERSION: &str = "6";

/// The last leaf of a leanXMSS key, `XMSS_KEY_LEAVES - 1`.
const LAST_LEAF: u64 = u32::MAX as u64;

/// The version the marker gives itself: no interchange version, so a client
/// that kept the record in [`MARKER_NAME`] (ethlambda v3.0.0-rc.3 and
/// earlier) refuses it with this text in its error, rather than take the
/// file for "nothing signed" or, with `--init-slashing-protection`, start a
/// fresh record beside the real one.
pub const MARKER_VERSION: &str = "moved: ethlambda now keeps this record in \
                                  slashing_protection.sqlite, which this ethlambda is too old \
                                  to read";

/// What [`MARKER_NAME`] holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TopLevel {
    /// The marker: the record is in the database, for this chain.
    Marker(Root),
    /// The whole record, as v3.0.0-rc.3 and earlier kept it, still to be
    /// moved into the database.
    Record(Root, HashMap<BlsPubkey, Record>),
}

/// An EIP-3076 version 5 interchange: the shape of this client's exports of
/// BLS keys, of the record earlier builds kept, of the marker, and of every
/// version 5 file it imports. The reader of those files ([`read_top_level`])
/// and the importer ([`parse`], which `SlashingProtection::stage` calls)
/// share these types, and both read strictly: a field the format does not
/// define is an error rather than ignored, as it is in Lighthouse's EIP-3076
/// types, so a file that is not the interchange it claims to be is refused
/// whole instead of half read.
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
    #[serde(with = "hex_array")]
    pubkey: [u8; 48],
    signed_blocks: Vec<SignedBlock>,
    signed_attestations: Vec<SignedAttestation>,
    /// A leanXMSS key's next unused leaf. See the module documentation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_leaf_watermark: Option<LeafWatermark>,
}

/// A leaf index, written as the string every integer of the interchange is.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(transparent)]
struct LeafWatermark(#[serde(with = "quoted_or_bare")] u64);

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

/// An EIP-8559 interchange: leanXMSS keys, read as strictly as
/// [`Interchange`].
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeanInterchange {
    metadata: Metadata,
    data: Vec<LeanEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeanEntry {
    #[serde(with = "hex_array")]
    pubkey: [u8; XMSS_PUBLIC_KEY_SIZE],
    used_leaf_ranges: Vec<LeafRange>,
    signed_blocks: Vec<SignedBlock>,
    signed_attestations: Vec<SignedAttestation>,
}

/// Leaves `first..=last`, each of which may have signed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafRange {
    #[serde(with = "quoted_or_bare")]
    first: u64,
    #[serde(with = "quoted_or_bare")]
    last: u64,
}

/// What an interchange's metadata says before the rest is read: which of the
/// two formats it is.
#[derive(Deserialize)]
struct VersionProbe {
    metadata: ProbeMetadata,
}

#[derive(Deserialize)]
struct ProbeMetadata {
    interchange_format_version: String,
}

/// An interchange read by [`parse_interchange`].
#[derive(Debug, Clone)]
pub(crate) struct ParsedInterchange {
    /// The chain it names.
    pub(crate) root: Root,
    /// Each entry's watermarks in file order, a leanXMSS key under its
    /// request form. A key listed more than once is listed more than once.
    pub(crate) entries: Vec<(BlsPubkey, Record)>,
    /// The leanXMSS keys whose leaves it accounts for, each with the first
    /// leaf it leaves unused, the highest over all of the key's entries.
    /// Zero for a key it shows never signed.
    pub(crate) leaves: BTreeMap<XmssPubkey, u64>,
}

/// Parse an EIP-3076 version 5 interchange, complete or minimal, into its
/// chain and each entry's watermarks, in file order: the record an earlier
/// build kept, or an interchange to import.
///
/// A pubkey listed more than once is returned more than once: an import merges
/// them, while the record an earlier release wrote never contains one twice.
/// The error is a reason, for the caller to attach to whatever it was reading.
pub(crate) fn parse(text: &str) -> std::result::Result<(Root, Vec<(BlsPubkey, Record)>), String> {
    refuse_empty(text)?;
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
        let record = record_of(entry).map_err(|reason| {
            format!(
                "validator {}: {reason}",
                crate::beacon_node::dto::encode_hex(&entry.pubkey)
            )
        })?;
        entries.push((BlsPubkey(entry.pubkey), record));
    }
    Ok((
        Root::from(interchange.metadata.genesis_validators_root),
        entries,
    ))
}

/// Parse an interchange to import: EIP-3076 version 5 for BLS keys, or
/// EIP-8559 version 6 for leanXMSS keys, by its `interchange_format_version`.
///
/// A version 6 key's watermark is the leaf past the highest of its ranges,
/// whatever gaps they leave: this client keeps no more than that. A key with
/// no range and nothing signed is one the file shows never signed (the file
/// of a tool that made the key without signing); a key with no range but
/// blocks or attestations contradicts itself, and its leaves are left
/// unaccounted for, as another client's version 5 history leaves them.
pub(crate) fn parse_interchange(text: &str) -> std::result::Result<ParsedInterchange, String> {
    refuse_empty(text)?;
    let probe: VersionProbe =
        serde_json::from_str(text).map_err(|err| format!("malformed: {err}"))?;
    match probe.metadata.interchange_format_version.as_str() {
        INTERCHANGE_VERSION => {
            let (root, entries) = parse(text)?;
            let mut leaves = BTreeMap::new();
            // A version 5 file this client exported before EIP-8559.
            for (pubkey, record) in &entries {
                if let (Some(key), Some(watermark)) = (
                    XmssPubkey::from_registry_key(pubkey),
                    record.pq_leaf_watermark,
                ) {
                    raise(&mut leaves, key, watermark);
                }
            }
            Ok(ParsedInterchange {
                root,
                entries,
                leaves,
            })
        }
        LEANXMSS_INTERCHANGE_VERSION => parse_leanxmss(text),
        other => Err(format!(
            "interchange format version {other:?}, expected {INTERCHANGE_VERSION:?} (EIP-3076, \
             BLS keys) or {LEANXMSS_INTERCHANGE_VERSION:?} (EIP-8559, leanXMSS keys)"
        )),
    }
}

fn parse_leanxmss(text: &str) -> std::result::Result<ParsedInterchange, String> {
    let interchange: LeanInterchange =
        serde_json::from_str(text).map_err(|err| format!("malformed: {err}"))?;
    let mut entries = Vec::with_capacity(interchange.data.len());
    let mut leaves = BTreeMap::new();
    for entry in &interchange.data {
        let key = XmssPubkey(entry.pubkey);
        let named = |reason: String| format!("leanXMSS key 0x{}: {reason}", hex::encode(key.0));
        let (block_slot, attestation) =
            watermarks(&entry.signed_blocks, &entry.signed_attestations).map_err(named)?;
        let watermark = leaf_watermark(&entry.used_leaf_ranges).map_err(named)?;
        let signed = block_slot.is_some() || attestation.is_some();
        match watermark {
            Some(watermark) => raise(&mut leaves, key, watermark),
            None if !signed => raise(&mut leaves, key, 0),
            None => warn!(
                pubkey = %hex::encode(key.0),
                "The interchange lists blocks or attestations this leanXMSS key signed but no \
                 leaf it used: its leaves are unaccounted for"
            ),
        }
        let record = Record {
            block_slot,
            attestation,
            pq_leaf_watermark: watermark,
        };
        entries.push((key.to_request_key(), record));
    }
    Ok(ParsedInterchange {
        root: Root::from(interchange.metadata.genesis_validators_root),
        entries,
        leaves,
    })
}

/// Keep the higher of `leaves[key]` and `watermark`.
fn raise(leaves: &mut BTreeMap<XmssPubkey, u64>, key: XmssPubkey, watermark: u64) {
    let kept = leaves.entry(key).or_insert(watermark);
    *kept = (*kept).max(watermark);
}

/// The leaf past the highest of `ranges`, or `None` when there are none.
fn leaf_watermark(ranges: &[LeafRange]) -> std::result::Result<Option<u64>, String> {
    let mut highest: Option<u64> = None;
    for range in ranges {
        if range.last > LAST_LEAF {
            return Err(format!(
                "leaf range {}..={} passes the last leaf, {LAST_LEAF}",
                range.first, range.last
            ));
        }
        if range.first > range.last {
            return Err(format!(
                "leaf range {}..={} ends before it starts",
                range.first, range.last
            ));
        }
        highest = Some(highest.map_or(range.last, |highest| highest.max(range.last)));
    }
    Ok(highest.map(|last| last + 1))
}

fn refuse_empty(text: &str) -> std::result::Result<(), String> {
    if text.trim().is_empty() {
        return Err("empty; refusing to treat it as \"nothing signed\"".to_string());
    }
    Ok(())
}

/// Read [`MARKER_NAME`] at `path`: the marker, or the record an earlier
/// release kept there, every validator in it once. A marker that names a
/// validator is refused: the marker never does, so it is not one.
pub(crate) fn read_top_level(path: &Path) -> Result<TopLevel> {
    let invalid = |reason: String| Error::SlashingProtection {
        path: path.display().to_string(),
        reason,
    };

    let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })?;
    refuse_empty(&text).map_err(invalid)?;
    let interchange: Interchange =
        serde_json::from_str(&text).map_err(|err| invalid(format!("malformed: {err}")))?;
    if interchange.metadata.interchange_format_version == MARKER_VERSION {
        if !interchange.data.is_empty() {
            return Err(invalid(
                "the marker names validators, which it never does".to_string(),
            ));
        }
        return Ok(TopLevel::Marker(Root::from(
            interchange.metadata.genesis_validators_root,
        )));
    }
    let (root, entries) = parse(&text).map_err(invalid)?;

    let mut records = HashMap::with_capacity(entries.len());
    for (pubkey, record) in entries {
        if records.insert(pubkey, record).is_some() {
            return Err(invalid(format!(
                "validator {} appears more than once",
                crate::beacon_node::dto::encode_hex(&pubkey.0)
            )));
        }
    }
    Ok(TopLevel::Record(root, records))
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
    let (block_slot, attestation) = watermarks(&entry.signed_blocks, &entry.signed_attestations)?;
    Ok(Record {
        block_slot,
        attestation,
        pq_leaf_watermark: entry.pq_leaf_watermark.map(|watermark| watermark.0),
    })
}

/// The highest slot of `blocks` and the highest source and target of
/// `attestations`, for [`record_of`] and a version 6 entry alike.
fn watermarks(
    blocks: &[SignedBlock],
    attestations: &[SignedAttestation],
) -> std::result::Result<(Option<Slot>, Option<Signed>), String> {
    let block_slot = blocks.iter().map(|block| block.slot).max();

    let mut attestation: Option<Signed> = None;
    for signed in attestations {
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
    Ok((block_slot, attestation))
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

/// `records` as the record's file: a minimal EIP-3076 interchange for the
/// chain named by `genesis_validators_root`, leanXMSS keys and their
/// watermarks included.
///
/// Compact rather than pretty, since it grows with the number of validators.
/// Entries are written in pubkey order so the bytes depend only on the
/// content, which keeps a diff of two exports meaningful.
pub(crate) fn render<'a>(
    genesis_validators_root: Root,
    records: impl Iterator<Item = (&'a BlsPubkey, &'a Record)>,
) -> serde_json::Result<String> {
    render_version_5(genesis_validators_root, records, true)
}

/// `records` as a minimal EIP-3076 version 5 interchange of BLS keys: a
/// leanXMSS key, which that format has no place for, is left out, and no
/// entry carries a leaf watermark. Its caller says which keys were left out.
pub(crate) fn render_interchange<'a>(
    genesis_validators_root: Root,
    records: impl Iterator<Item = (&'a BlsPubkey, &'a Record)>,
) -> serde_json::Result<String> {
    let bls = records.filter(|(pubkey, _)| XmssPubkey::is_legacy_request_key(pubkey));
    render_version_5(genesis_validators_root, bls, false)
}

fn render_version_5<'a>(
    genesis_validators_root: Root,
    records: impl Iterator<Item = (&'a BlsPubkey, &'a Record)>,
    with_leaf_watermarks: bool,
) -> serde_json::Result<String> {
    let mut data: Vec<Entry> = records
        .map(|(pubkey, record)| Entry {
            pubkey: pubkey.0,
            signed_blocks: signed_blocks(record),
            signed_attestations: signed_attestations(record),
            pq_leaf_watermark: record
                .pq_leaf_watermark
                .filter(|_| with_leaf_watermarks)
                .map(LeafWatermark),
        })
        .collect();
    data.sort_by_key(|entry| entry.pubkey);

    let interchange = Interchange {
        metadata: Metadata {
            interchange_format_version: INTERCHANGE_VERSION.to_string(),
            genesis_validators_root: genesis_validators_root.0,
        },
        data,
    };
    serde_json::to_string(&interchange)
}

/// `records` as a minimal EIP-8559 version 6 interchange: each leanXMSS key
/// with its blocks and attestations, and as its used leaves the one range
/// from leaf 0 to the leaf below its watermark (none for a watermark of 0).
/// Every key must have a watermark: the caller refuses one that has none,
/// since no range would read as a key that never signed.
pub(crate) fn render_leanxmss<'a>(
    genesis_validators_root: Root,
    records: impl Iterator<Item = (&'a XmssPubkey, &'a Record)>,
) -> std::result::Result<String, String> {
    let mut data = Vec::new();
    for (pubkey, record) in records {
        let watermark = record.pq_leaf_watermark.ok_or_else(|| {
            format!(
                "leanXMSS key 0x{} has no leaf watermark: which leaves it used is unknown",
                hex::encode(pubkey.0)
            )
        })?;
        data.push(LeanEntry {
            pubkey: pubkey.0,
            used_leaf_ranges: watermark
                .checked_sub(1)
                .map(|last| LeafRange { first: 0, last })
                .into_iter()
                .collect(),
            signed_blocks: signed_blocks(record),
            signed_attestations: signed_attestations(record),
        });
    }
    data.sort_by_key(|entry| entry.pubkey);

    let interchange = LeanInterchange {
        metadata: Metadata {
            interchange_format_version: LEANXMSS_INTERCHANGE_VERSION.to_string(),
            genesis_validators_root: genesis_validators_root.0,
        },
        data,
    };
    serde_json::to_string(&interchange).map_err(|err| err.to_string())
}

fn signed_blocks(record: &Record) -> Vec<SignedBlock> {
    record
        .block_slot
        .map(|slot| SignedBlock {
            slot,
            signing_root: None,
        })
        .into_iter()
        .collect()
}

fn signed_attestations(record: &Record) -> Vec<SignedAttestation> {
    record
        .attestation
        .map(|signed| SignedAttestation {
            source_epoch: signed.source,
            target_epoch: signed.target,
            signing_root: None,
        })
        .into_iter()
        .collect()
}

/// The marker for the chain named by `genesis_validators_root`.
pub(crate) fn render_marker(genesis_validators_root: Root) -> String {
    let marker = Interchange {
        metadata: Metadata {
            interchange_format_version: MARKER_VERSION.to_string(),
            genesis_validators_root: genesis_validators_root.0,
        },
        data: Vec::new(),
    };
    serde_json::to_string(&marker).expect("a marker always encodes")
}

/// Durably replace whatever is at `path` with the marker for the chain named
/// by `genesis_validators_root`.
pub(crate) fn write_marker(path: &Path, genesis_validators_root: Root) -> Result<()> {
    let contents = render_marker(genesis_validators_root);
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
    // The directory itself, not a lock file beside the record: the record
    // and the marker are created by a rename, so a lock on either would be
    // on a stale inode; and a lock file can be deleted, after which a second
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

    /// A source at its target, outside genesis, is refused on read as it is
    /// on write: loaded, it would refuse every honest attestation after it.
    #[test]
    fn an_entry_with_a_source_at_its_target_is_refused() {
        let entry = Entry {
            pubkey: [1; 48],
            signed_blocks: vec![],
            signed_attestations: vec![SignedAttestation {
                source_epoch: 5,
                target_epoch: 5,
                signing_root: None,
            }],
            pq_leaf_watermark: None,
        };
        let err = record_of(&entry).expect_err("source at target");
        assert!(err.contains("at or after"), "{err}");

        let genesis = Entry {
            pubkey: [1; 48],
            signed_blocks: vec![],
            signed_attestations: vec![SignedAttestation {
                source_epoch: 0,
                target_epoch: 0,
                signing_root: None,
            }],
            pq_leaf_watermark: None,
        };
        assert!(record_of(&genesis).is_ok());
    }

    /// The record earlier builds kept holds what this client writes and
    /// nothing else, so a member it never writes, at any level, means the
    /// file is not the record it is taken for.
    #[test]
    fn a_record_with_a_member_this_client_never_writes_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(MARKER_NAME);
        let record = serde_json::json!({
            "metadata": {
                "interchange_format_version": INTERCHANGE_VERSION,
                "genesis_validators_root": format!("0x{}", "42".repeat(32)),
            },
            "data": [{
                "pubkey": format!("0x{}", "01".repeat(48)),
                "signed_blocks": [{ "slot": "97" }],
                "signed_attestations": [{ "source_epoch": "2", "target_epoch": "3" }],
            }],
        });
        std::fs::write(&path, record.to_string()).expect("writes");
        read_top_level(&path).expect("the record as this client wrote it");

        for level in [
            "",
            "/metadata",
            "/data/0",
            "/data/0/signed_blocks/0",
            "/data/0/signed_attestations/0",
        ] {
            let mut extended = record.clone();
            extended.pointer_mut(level).expect("an object")["extension"] = serde_json::json!({});
            std::fs::write(&path, extended.to_string()).expect("writes");
            let err = read_top_level(&path).expect_err(level);
            assert!(
                err.to_string().contains("unknown field `extension`"),
                "{level:?}: {err}"
            );
        }
    }

    /// Several entries of a kind for one validator reduce to their maxima:
    /// what keeps a file holding more than one from lowering a watermark.
    #[test]
    fn several_entries_of_a_kind_reduce_to_their_maxima() {
        let entry = Entry {
            pubkey: [1; 48],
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
            pq_leaf_watermark: None,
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
                pq_leaf_watermark: None,
            }
        );
    }

    const CHAIN: &str = "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95";

    fn leanxmss(key: u8) -> XmssPubkey {
        XmssPubkey([key; XMSS_PUBLIC_KEY_SIZE])
    }

    /// A version 6 interchange of `data`'s entries.
    fn version_6(data: serde_json::Value) -> String {
        serde_json::json!({
            "metadata": { "interchange_format_version": "6", "genesis_validators_root": CHAIN },
            "data": data,
        })
        .to_string()
    }

    fn entry(key: u8, ranges: serde_json::Value, blocks: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "pubkey": format!("0x{}", hex::encode(leanxmss(key).0)),
            "used_leaf_ranges": ranges,
            "signed_blocks": blocks,
            "signed_attestations": [],
        })
    }

    /// The EIP's example: ranges in any order with gaps, each key under its
    /// request form, its watermark past the highest range.
    #[test]
    fn a_version_6_interchange_reads_as_a_watermark_past_its_highest_leaf() {
        let text = version_6(serde_json::json!([
            entry(
                1,
                serde_json::json!([
                    { "first": "1610645504", "last": "1611415504" },
                    { "first": "0", "last": "0" },
                    { "first": "32768", "last": "35776" },
                ]),
                serde_json::json!([{ "slot": "96250", "signing_root": format!("0x{}", "4f".repeat(32)) }])
            ),
            entry(
                2,
                serde_json::json!([{ "first": "0", "last": "0" }]),
                serde_json::json!([])
            ),
            // The same key again, its highest range lower: the higher stands.
            entry(
                1,
                serde_json::json!([{ "first": "4", "last": "9" }]),
                serde_json::json!([])
            ),
        ]));
        let parsed = parse_interchange(&text).expect("parses");
        assert_eq!(parsed.root, Root::from(hex_root(CHAIN)));
        assert_eq!(parsed.entries.len(), 3);
        let (pubkey, record) = &parsed.entries[0];
        assert_eq!(*pubkey, leanxmss(1).to_request_key());
        assert_eq!(record.block_slot, Some(96250));
        assert_eq!(record.pq_leaf_watermark, Some(1_611_415_505));
        assert_eq!(
            parsed.leaves.into_iter().collect::<Vec<_>>(),
            [(leanxmss(1), 1_611_415_505), (leanxmss(2), 1)]
        );
    }

    fn hex_root(text: &str) -> [u8; 32] {
        hex::decode(text.trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// No range: a key that never signed, when nothing else is listed; signed
    /// history with no leaves when blocks or attestations are.
    #[test]
    fn a_key_with_no_range_never_signed_unless_it_lists_messages() {
        let text = version_6(serde_json::json!([
            entry(1, serde_json::json!([]), serde_json::json!([])),
            entry(
                2,
                serde_json::json!([]),
                serde_json::json!([{ "slot": "5" }])
            ),
        ]));
        let parsed = parse_interchange(&text).expect("parses");
        assert_eq!(
            parsed.leaves.into_iter().collect::<Vec<_>>(),
            [(leanxmss(1), 0)]
        );
        assert!(
            parsed
                .entries
                .iter()
                .all(|(_, record)| record.pq_leaf_watermark.is_none())
        );
    }

    /// A range that ends before it starts or passes the last leaf, a key of
    /// another width, and a member the format does not define are refused.
    #[test]
    fn a_malformed_version_6_interchange_is_refused() {
        for (ranges, why) in [
            (
                serde_json::json!([{ "first": "9", "last": "8" }]),
                "ends before",
            ),
            (
                serde_json::json!([{ "first": "0", "last": "4294967296" }]),
                "last leaf",
            ),
            (serde_json::json!([{ "first": "0" }]), "malformed"),
        ] {
            let text = version_6(serde_json::json!([entry(1, ranges, serde_json::json!([]))]));
            let err = parse_interchange(&text).unwrap_err();
            assert!(err.contains(why), "{err}");
        }
        let at_the_end = serde_json::json!([{ "first": "4294967295", "last": "4294967295" }]);
        let text = version_6(serde_json::json!([entry(
            1,
            at_the_end,
            serde_json::json!([])
        )]));
        assert_eq!(
            parse_interchange(&text).unwrap().leaves[&leanxmss(1)],
            1 << 32
        );

        let mut short = entry(1, serde_json::json!([]), serde_json::json!([]));
        short["pubkey"] = serde_json::json!(format!("0x{}", "11".repeat(32)));
        assert!(parse_interchange(&version_6(serde_json::json!([short]))).is_err());
        let mut extra = entry(1, serde_json::json!([]), serde_json::json!([]));
        extra["note"] = serde_json::json!("x");
        assert!(parse_interchange(&version_6(serde_json::json!([extra]))).is_err());
        // Every member is required.
        let mut missing = entry(1, serde_json::json!([]), serde_json::json!([]));
        missing.as_object_mut().unwrap().remove("used_leaf_ranges");
        assert!(parse_interchange(&version_6(serde_json::json!([missing]))).is_err());
    }

    /// The version decides the format; the record itself is version 5 only.
    #[test]
    fn the_version_decides_the_format() {
        let version_5 = format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{CHAIN}"}},"data":[{{"pubkey":"0x{}","signed_blocks":[],"signed_attestations":[]}}]}}"#,
            "ab".repeat(48)
        );
        assert_eq!(parse_interchange(&version_5).unwrap().entries.len(), 1);
        let version_6 = version_6(serde_json::json!([]));
        assert!(parse_interchange(&version_6).is_ok());
        let err = parse(&version_6).unwrap_err();
        assert!(err.contains("version \"6\""), "{err}");
        // A version 5 shape under version 6, and an unknown version.
        let mislabeled = version_5.replace("\"5\"", "\"6\"");
        assert!(parse_interchange(&mislabeled).is_err());
        let err = parse_interchange(&version_5.replace("\"5\"", "\"7\"")).unwrap_err();
        assert!(err.contains("EIP-8559"), "{err}");
    }

    /// A version 6 export round-trips; a version 5 one leaves out the
    /// leanXMSS keys and every watermark, which the record keeps.
    #[test]
    fn exports_keep_each_kind_of_key_to_its_format() {
        let bls = BlsPubkey([0xab; 48]);
        let pq = leanxmss(1);
        let record = Record {
            block_slot: Some(64),
            attestation: Some(Signed {
                source: 2,
                target: 3,
            }),
            pq_leaf_watermark: Some(36),
        };
        let bls_record = Record {
            pq_leaf_watermark: None,
            ..record
        };
        let records = [(bls, bls_record), (pq.to_request_key(), record)];
        let root = Root::from(hex_root(CHAIN));

        let own = render(root, records.iter().map(|(key, record)| (key, record))).unwrap();
        assert!(own.contains("pq_leaf_watermark"), "{own}");
        let interchange =
            render_interchange(root, records.iter().map(|(key, record)| (key, record))).unwrap();
        let (_, entries) = parse(&interchange).unwrap();
        assert_eq!(entries, [(bls, bls_record)]);
        assert!(!interchange.contains("pq_leaf_watermark"));

        let exported = render_leanxmss(root, [(&pq, &record)].into_iter()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(
            value["data"][0]["used_leaf_ranges"],
            serde_json::json!([{ "first": "0", "last": "35" }])
        );
        let parsed = parse_interchange(&exported).unwrap();
        assert_eq!(parsed.entries, [(pq.to_request_key(), record)]);
        assert_eq!(parsed.leaves[&pq], 36);

        let unknown = Record {
            pq_leaf_watermark: None,
            ..record
        };
        let err = render_leanxmss(root, [(&pq, &unknown)].into_iter()).unwrap_err();
        assert!(err.contains("no leaf watermark"), "{err}");
    }

    /// A version 5 file this client exported before EIP-8559, a leanXMSS key
    /// in its request form with a watermark, still accounts for its leaves.
    #[test]
    fn an_earlier_version_5_export_of_a_leanxmss_key_is_read() {
        let text = format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{CHAIN}"}},"data":[{{"pubkey":"0x{}","signed_blocks":[],"signed_attestations":[],"pq_leaf_watermark":"12"}}]}}"#,
            hex::encode(leanxmss(1).to_request_key().0)
        );
        let parsed = parse_interchange(&text).unwrap();
        assert_eq!(parsed.leaves[&leanxmss(1)], 12);
        assert_eq!(parsed.entries[0].1.pq_leaf_watermark, Some(12));
    }
}
