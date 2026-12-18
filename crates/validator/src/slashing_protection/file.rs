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
//! Builds before the database (earlier builds of this branch, like ethlambda
//! releases up to v3.0.0-rc.3) kept the record itself in that same shape, in
//! `slashing_protection.json` ([`MARKER_NAME`]). A record found there is moved
//! into the database at the next start, and the file is replaced by the
//! marker ([`render_marker`]): the same shape, naming no validator, with
//! [`MARKER_VERSION`] for its version, which is what makes those builds
//! refuse it rather than start with no record.
//!
//! A leanXMSS key's entry was here too, under its 48-byte request form (8
//! zero bytes, then the key), which this file's 48-byte `pubkey` holds as it
//! holds a BLS key. The database keeps its leaves beside it
//! ([`super::leaves`]). A leanXMSS key's history is exported as an EIP-8559
//! interchange ([`super::leanxmss`]), never in this format.
//!
//! # Reading fails closed
//!
//! Anything other than a well-formed file is an error, never an empty record.
//! An empty record would let every validator sign anything, so a file that is
//! empty, truncated, of another version, or names one validator twice must stop
//! the client rather than be taken as "nothing signed yet". Prysm's minimal
//! store reads an empty file as exactly that.

use std::collections::HashMap;
use std::fs::File;
use std::path::Path;

use ethlambda_types::beacon::primitives::{BlsPubkey, Epoch, Root, Slot};
use ethlambda_types::beacon::serde_helpers::{hex_array, quoted_or_bare};
use serde::{Deserialize, Serialize};

use super::{Record, Signed};
use crate::error::{Error, Result};

/// Where builds before the database kept the record, inside the validators
/// directory, and where the marker is kept now.
pub const MARKER_NAME: &str = "slashing_protection.json";

/// The only EIP-3076 interchange version this client reads or writes.
pub const INTERCHANGE_VERSION: &str = "5";

/// The version the marker gives itself: no interchange version, so a client
/// that kept the record in [`MARKER_NAME`] (a build before the database)
/// refuses it with this text in its error, rather than take the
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
    /// The whole record, as a build before the database kept it, still to be
    /// moved into the database.
    Record(Root, HashMap<BlsPubkey, Record>),
}

/// An EIP-3076 version 5 interchange: the shape of this client's exports, of
/// the record earlier releases kept, of the marker, and of every file it
/// imports. The reader of the marker's place ([`read_top_level`]) and the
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
    #[serde(with = "hex_array")]
    pubkey: [u8; 48],
    signed_blocks: Vec<SignedBlock>,
    signed_attestations: Vec<SignedAttestation>,
}

/// `signing_root` is optional in EIP-3076 and never written here: the minimal
/// rule does not compare roots. It is still accepted on read, so a file another
/// tool wrote in this shape is not rejected for carrying one.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedBlock {
    #[serde(with = "quoted_or_bare")]
    slot: Slot,
    #[serde(default, skip_serializing)]
    #[allow(dead_code)]
    signing_root: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedAttestation {
    #[serde(with = "quoted_or_bare")]
    source_epoch: Epoch,
    #[serde(with = "quoted_or_bare")]
    target_epoch: Epoch,
    #[serde(default, skip_serializing)]
    #[allow(dead_code)]
    signing_root: Option<String>,
}

/// Refuse a file holding nothing but whitespace, which would otherwise read
/// as "nothing signed".
fn refuse_empty(text: &str) -> std::result::Result<(), String> {
    if text.trim().is_empty() {
        return Err("empty; refusing to treat it as \"nothing signed\"".to_string());
    }
    Ok(())
}

/// Parse an EIP-3076 version 5 interchange, complete or minimal, into its
/// chain and each entry's watermarks, in file order: the record an earlier
/// release kept, or an import.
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
    record_from(&entry.signed_blocks, &entry.signed_attestations)
}

/// [`record_of`] over the two lists themselves, which an EIP-8559 item
/// carries as an EIP-3076 entry does ([`super::leanxmss`]).
pub(super) fn record_from(
    signed_blocks: &[SignedBlock],
    signed_attestations: &[SignedAttestation],
) -> std::result::Result<Record, String> {
    let block_slot = signed_blocks.iter().map(|block| block.slot).max();

    let mut attestation: Option<Signed> = None;
    for signed in signed_attestations {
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
///
/// Compact rather than pretty, since it grows with the number of validators.
/// Entries are written in pubkey order so the bytes depend only on the
/// content, which keeps a diff of two exports meaningful.
pub(crate) fn render<'a>(
    genesis_validators_root: Root,
    records: impl Iterator<Item = (&'a BlsPubkey, &'a Record)>,
) -> serde_json::Result<String> {
    let mut data: Vec<Entry> = records
        .map(|(pubkey, record)| {
            let (signed_blocks, signed_attestations) = lists_of(record);
            Entry {
                pubkey: pubkey.0,
                signed_blocks,
                signed_attestations,
            }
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

/// `record` as the minimal form's two lists: its highest slot, and its
/// highest source and target, each one entry or none.
pub(super) fn lists_of(record: &Record) -> (Vec<SignedBlock>, Vec<SignedAttestation>) {
    let signed_blocks = record
        .block_slot
        .map(|slot| SignedBlock {
            slot,
            signing_root: None,
        })
        .into_iter()
        .collect();
    let signed_attestations = record
        .attestation
        .map(|signed| SignedAttestation {
            source_epoch: signed.source,
            target_epoch: signed.target,
            signing_root: None,
        })
        .into_iter()
        .collect();
    (signed_blocks, signed_attestations)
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
        };
        assert!(record_of(&genesis).is_ok());
    }

    /// The record holds what this client writes and nothing else, so a member
    /// it never writes, at any level, means the file is not the record it is
    /// taken for. An interchange from outside may carry such members, which is
    /// why it is not read with this reader alone.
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
}
