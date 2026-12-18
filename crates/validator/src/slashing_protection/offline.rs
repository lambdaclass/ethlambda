//! The `slashing-protection` command's import and export, on a validators
//! directory no client is running in: each holds the directory's lock, which
//! a running client holds too, for its whole run.
//!
//! An import takes either format ([`SlashingProtection::stage`]): an EIP-3076
//! file's history goes into the record, and an EIP-8559 file's into the leaf
//! record ([`crate::pq::raise_leaf_watermarks_offline`]) and then the record,
//! once its chain is checked. Leaves first, so an import cut short between
//! the two costs leaves or leaves the key with no record, which the client
//! refuses to start with, rather than registering a key whose used leaves it
//! would sign at. Both only ever raise what they hold, so a retry finishes
//! the import.
//!
//! An export writes one format: EIP-3076 for BLS keys, or EIP-8559 for
//! leanXMSS keys, never both in one file. Keys of the other kind that the
//! record holds are never silently dropped: named explicitly they fail the
//! export, and left out of an export of every key they are reported back
//! ([`Exported::left_out`]) for the caller to say so.

use std::path::Path;

use ethlambda_types::beacon::primitives::{BlsPubkey, XmssPubkey};

use super::{SlashingProtection, is_leanxmss_key};
use crate::beacon_node::dto::encode_hex;
use crate::error::{Error, Result};

/// Which keys an export covers, and so which format it is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// BLS keys, as an EIP-3076 interchange (version `"5"`).
    Bls,
    /// leanXMSS keys, as an EIP-8559 interchange (version `"6"`).
    LeanXmss,
}

impl Kind {
    fn of(pubkey: &BlsPubkey) -> Self {
        if is_leanxmss_key(pubkey) {
            Self::LeanXmss
        } else {
            Self::Bls
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Bls => "BLS",
            Self::LeanXmss => "leanXMSS",
        }
    }
}

/// `pubkey` as an interchange of its kind names it: a BLS key's 48 bytes, a
/// leanXMSS key's 40 (not the request form the record keeps it under).
pub fn render_key(pubkey: &BlsPubkey) -> String {
    if is_leanxmss_key(pubkey) {
        encode_hex(&XmssPubkey::from_request_key(pubkey).0)
    } else {
        encode_hex(&pubkey.0)
    }
}

/// What [`import`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Imported {
    /// How many distinct validators the history named.
    pub validators: usize,
    /// How many leanXMSS keys' next leaf it moved.
    pub leaves_moved: usize,
}

/// Merge `interchange`, EIP-3076 or EIP-8559, into the record in
/// `validators_dir`, creating one for the chain it names when there is none,
/// and move the leaf record past every leaf an EIP-8559 one names.
pub fn import(validators_dir: &Path, interchange: &str) -> Result<Imported> {
    // Parsed once, before the record is opened: the file can be tens of
    // megabytes in the complete format, and its chain is needed to open it.
    let staged = SlashingProtection::stage(interchange)?;
    let mut protection = SlashingProtection::open_offline(validators_dir, Some(staged.root()))?;
    let leaves_moved = if staged.leaf_watermarks().is_empty() {
        0
    } else {
        protection.check_staged(&staged)?;
        crate::pq::raise_leaf_watermarks_offline(&protection, staged.leaf_watermarks()).map_err(
            |source| Error::Io {
                path: validators_dir
                    .join(crate::pq::LEAF_RECORD_FILE)
                    .display()
                    .to_string(),
                source,
            },
        )?
    };
    let validators = protection.absorb(Some(&staged), &[])?.named;
    Ok(Imported {
        validators,
        leaves_moved,
    })
}

/// What [`export`] wrote.
#[derive(Debug)]
pub struct Exported {
    /// The interchange, in the format of the export's kind.
    pub interchange: String,
    /// How many validators it lists.
    pub validators: usize,
    /// The keys of the other kind an export of every key left out: they go
    /// in an export of their own.
    pub left_out: Vec<BlsPubkey>,
}

/// The history of `requested` keys in `validators_dir`, or of every key of
/// `kind` the record holds when none is requested, in `kind`'s format.
///
/// A requested key of the other kind, or with no record, fails the export, as
/// Lighthouse does for the latter, rather than being left out of a file that
/// then reads as complete. So does a leanXMSS key the leaf record holds no
/// leaf for ([`SlashingProtection::export_leanxmss`]), and an export of every
/// key that would list none while the record holds keys of the other kind.
pub fn export(validators_dir: &Path, requested: &[BlsPubkey], kind: Kind) -> Result<Exported> {
    let protection = SlashingProtection::open_offline(validators_dir, None)?;
    let refuse = |reason: String| Error::SlashingProtection {
        path: "interchange".to_string(),
        reason,
    };
    let (selected, left_out) = if requested.is_empty() {
        let mut every = protection.pubkeys();
        every.sort_by_key(|pubkey| pubkey.0);
        let (selected, left_out): (Vec<BlsPubkey>, Vec<BlsPubkey>) = every
            .into_iter()
            .partition(|pubkey| Kind::of(pubkey) == kind);
        if selected.is_empty()
            && let Some(first) = left_out.first()
        {
            return Err(refuse(format!(
                "the record holds no {} key, only {} {} key(s) (first: {}), whose history is \
                 another format: export those instead",
                kind.name(),
                left_out.len(),
                Kind::of(first).name(),
                render_key(first)
            )));
        }
        (selected, left_out)
    } else {
        let other: Vec<&BlsPubkey> = requested
            .iter()
            .filter(|pubkey| Kind::of(pubkey) != kind)
            .collect();
        if let Some(first) = other.first() {
            return Err(refuse(format!(
                "{} requested key(s) are not {} keys (first: {}): their history is another \
                 format and goes in an export of its own; nothing was written",
                other.len(),
                kind.name(),
                render_key(first)
            )));
        }
        let missing: Vec<&BlsPubkey> = requested
            .iter()
            .filter(|pubkey| !protection.contains(pubkey))
            .collect();
        if let Some(first) = missing.first() {
            return Err(refuse(format!(
                "no slashing-protection record for {} requested validator(s) (first: {}); \
                 nothing was written",
                missing.len(),
                render_key(first)
            )));
        }
        (requested.to_vec(), Vec::new())
    };
    let interchange = match kind {
        Kind::Bls => protection.export(&selected)?,
        Kind::LeanXmss => {
            let watermarks =
                crate::pq::read_leaf_watermarks(validators_dir).map_err(|source| Error::Io {
                    path: validators_dir
                        .join(crate::pq::LEAF_RECORD_FILE)
                        .display()
                        .to_string(),
                    source,
                })?;
            protection.export_leanxmss(&selected, |pubkey| watermarks.get(pubkey).copied())?
        }
    };
    let validators = selected
        .iter()
        .collect::<std::collections::HashSet<_>>()
        .len();
    Ok(Exported {
        interchange,
        validators,
        left_out,
    })
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::constants::XMSS_PUBKEY_SIZE;
    use ethlambda_types::beacon::primitives::{Root, XmssPubkey};

    use super::*;

    const CHAIN: [u8; 32] = [0x42; 32];

    fn bls(byte: u8) -> BlsPubkey {
        BlsPubkey([byte; 48])
    }

    fn xmss(byte: u8) -> [u8; XMSS_PUBKEY_SIZE] {
        [byte; XMSS_PUBKEY_SIZE]
    }

    fn request(byte: u8) -> BlsPubkey {
        XmssPubkey(xmss(byte)).to_request_key()
    }

    fn v5(key: u8, slot: u64) -> String {
        format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"0x{}"}},"data":[{{"pubkey":"0x{}","signed_blocks":[{{"slot":"{slot}"}}],"signed_attestations":[{{"source_epoch":"2","target_epoch":"3"}}]}}]}}"#,
            hex::encode(CHAIN),
            hex::encode([key; 48])
        )
    }

    fn v6_on(chain: [u8; 32], key: u8, ranges: &str) -> String {
        format!(
            r#"{{"metadata":{{"interchange_format_version":"6","genesis_validators_root":"0x{}"}},"data":[{{"pubkey":"0x{}","used_leaf_ranges":[{ranges}],"signed_blocks":[{{"slot":"7"}}],"signed_attestations":[{{"source_epoch":"4","target_epoch":"5"}}]}}]}}"#,
            hex::encode(chain),
            hex::encode(xmss(key))
        )
    }

    fn v6(key: u8, ranges: &str) -> String {
        v6_on(CHAIN, key, ranges)
    }

    /// An EIP-8559 import registers the key, raises its watermarks and moves
    /// its next leaf past every range; the client's next start finds the key
    /// registered (no `--init-slashing-protection`) and its first leaf at the
    /// watermark; and the export says the same leaves are used.
    #[test]
    fn a_leanxmss_history_moves_the_record_and_the_leaves_and_comes_back_out() {
        let dir = tempfile::tempdir().unwrap();
        let imported = import(
            dir.path(),
            &v6(
                0x07,
                r#"{"first":"0","last":"0"},{"first":"500","last":"812"}"#,
            ),
        )
        .expect("imports");
        assert_eq!(
            imported,
            Imported {
                validators: 1,
                leaves_moved: 1
            }
        );
        let watermarks = crate::pq::read_leaf_watermarks(dir.path()).unwrap();
        assert_eq!(watermarks.get(&request(0x07)), Some(&813));

        // The client's next start: the key has a record, so it is not refused.
        let protection =
            SlashingProtection::open(dir.path(), Root::from(CHAIN), &[request(0x07)], false)
                .expect("a key with imported history starts without init");
        assert!(protection.check_block(&request(0x07), 7).is_err());
        assert!(protection.check_block(&request(0x07), 8).is_ok());
        drop(protection);

        let exported = export(dir.path(), &[], Kind::LeanXmss).expect("exports");
        assert_eq!(exported.validators, 1);
        assert!(exported.left_out.is_empty());
        assert_eq!(
            exported.interchange,
            v6(0x07, r#"{"first":"0","last":"812"}"#)
        );
    }

    /// An import for another chain than the record's changes nothing: not the
    /// record, not the leaves.
    #[test]
    fn a_leanxmss_history_for_another_chain_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        import(dir.path(), &v5(0xa1, 3)).expect("creates the record");
        let err = import(
            dir.path(),
            &v6_on([0x99; 32], 0x07, r#"{"first":"0","last":"9"}"#),
        )
        .expect_err("another chain");
        assert!(err.to_string().contains("genesis_validators_root"), "{err}");
        assert!(
            crate::pq::read_leaf_watermarks(dir.path())
                .unwrap()
                .is_empty()
        );
    }

    /// Importing the same history again, or a lower one, moves nothing.
    #[test]
    fn a_repeated_import_moves_no_leaf() {
        let dir = tempfile::tempdir().unwrap();
        import(dir.path(), &v6(0x07, r#"{"first":"0","last":"40"}"#)).expect("imports");
        let again =
            import(dir.path(), &v6(0x07, r#"{"first":"0","last":"12"}"#)).expect("imports again");
        assert_eq!(again.leaves_moved, 0);
        let watermarks = crate::pq::read_leaf_watermarks(dir.path()).unwrap();
        assert_eq!(watermarks.get(&request(0x07)), Some(&41));
    }

    /// A key whose last leaf the history names is recorded as spent rather
    /// than refused.
    #[test]
    fn a_spent_key_is_imported() {
        let dir = tempfile::tempdir().unwrap();
        let last = format!(r#"{{"first":"0","last":"{}"}}"#, u32::MAX);
        let imported = import(dir.path(), &v6(0x07, &last)).expect("imports");
        assert_eq!(imported.leaves_moved, 1);
        let watermarks = crate::pq::read_leaf_watermarks(dir.path()).unwrap();
        assert_eq!(
            watermarks.get(&request(0x07)),
            Some(&(u64::from(u32::MAX) + 1))
        );
    }

    /// One file per format: an export of every key writes the requested
    /// kind's and reports the other kind's, a key of the other kind named
    /// explicitly fails the export, and an export that would list nothing
    /// while the other kind is there fails too.
    #[test]
    fn an_export_never_mixes_kinds_nor_silently_drops_one() {
        let dir = tempfile::tempdir().unwrap();
        import(dir.path(), &v5(0xa1, 3)).expect("BLS history");
        import(dir.path(), &v6(0x07, r#"{"first":"0","last":"9"}"#)).expect("leanXMSS history");

        let bls_only = export(dir.path(), &[], Kind::Bls).expect("exports BLS");
        assert_eq!(bls_only.validators, 1);
        assert_eq!(bls_only.left_out, vec![request(0x07)]);
        assert!(
            bls_only
                .interchange
                .contains(r#""interchange_format_version":"5""#)
        );
        assert!(!bls_only.interchange.contains(&hex::encode(xmss(0x07))));

        let pq_only = export(dir.path(), &[], Kind::LeanXmss).expect("exports leanXMSS");
        assert_eq!(pq_only.left_out, vec![bls(0xa1)]);
        assert!(
            pq_only
                .interchange
                .contains(r#""interchange_format_version":"6""#)
        );

        let err = export(dir.path(), &[bls(0xa1), request(0x07)], Kind::Bls)
            .expect_err("a leanXMSS key named in a BLS export");
        assert!(err.to_string().contains("not BLS keys"), "{err}");
        let err = export(dir.path(), &[bls(0xa1)], Kind::LeanXmss)
            .expect_err("a BLS key named in a leanXMSS export");
        assert!(err.to_string().contains("not leanXMSS keys"), "{err}");

        let only_pq = tempfile::tempdir().unwrap();
        import(only_pq.path(), &v6(0x07, r#"{"first":"0","last":"9"}"#)).expect("imports");
        let err = export(only_pq.path(), &[], Kind::Bls).expect_err("no BLS key at all");
        assert!(err.to_string().contains("holds no BLS key"), "{err}");
    }

    /// A leanXMSS key with a record but no leaf in the leaf record is not
    /// exported with no range: which of its leaves are used is unknown.
    #[test]
    fn a_leanxmss_key_with_no_leaf_is_not_exported() {
        let dir = tempfile::tempdir().unwrap();
        import(dir.path(), &v6(0x07, "")).expect("a history naming no leaf");
        assert!(
            crate::pq::read_leaf_watermarks(dir.path())
                .unwrap()
                .is_empty()
        );
        let err = export(dir.path(), &[], Kind::LeanXmss).expect_err("no leaf known");
        assert!(err.to_string().contains("holds no leaf"), "{err}");
    }

    /// A version 5 file naming a leanXMSS key is refused whole: it carries no
    /// leaves, and the key would start signing at leaves already used.
    #[test]
    fn a_leanxmss_key_in_a_version_5_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let text = v5(0xa1, 3).replace(&hex::encode([0xa1; 48]), &hex::encode(request(0x07).0));
        let err = import(dir.path(), &text).expect_err("leanXMSS key in v5");
        assert!(err.to_string().contains("EIP-8559"), "{err}");
        assert!(!dir.path().join(super::super::file::FILE_NAME).exists());
    }
}
