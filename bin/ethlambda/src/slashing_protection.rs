//! `ethlambda slashing-protection`: move a validator client's signing history
//! in and out of its `--validators-dir`: EIP-3076 (version 5) for BLS keys,
//! EIP-8559 (version 6) for leanXMSS keys, whose history also names the
//! leaves they used.
//!
//! Offline on purpose. It takes the same lock the validator client holds while
//! it runs, so it refuses while one is running there: history imported under a
//! running client could arrive after the client had already signed past it.
//! No beacon node is needed either: the record names its own chain, and an
//! import into a directory with no record yet creates one for the chain the
//! interchange names, which the client checks against its beacon node at its
//! next start.

use std::io::Write as _;
use std::path::PathBuf;

use ethlambda_types::beacon::constants::XMSS_PUBLIC_KEY_SIZE;
use ethlambda_types::beacon::primitives::{BlsPubkey, XmssPubkey};
use ethlambda_validator::beacon_node::dto::{encode_hex, parse_pubkey};
use ethlambda_validator::slashing_protection::SlashingProtection;
use tracing::{info, warn};

#[derive(Debug, clap::Args)]
pub(crate) struct SlashingProtectionOptions {
    #[command(subcommand)]
    pub(crate) action: Action,
}

#[derive(Debug, clap::Subcommand)]
pub(crate) enum Action {
    /// Merge an interchange file, complete or minimal, into the record, never
    /// lowering what is already there: EIP-3076 (version 5) for BLS keys, or
    /// EIP-8559 (version 6) for leanXMSS keys, whose leaf records the client
    /// moves past the leaves it names at its next start.
    Import {
        /// The validator client's `--validators-dir`.
        #[arg(long)]
        validators_dir: PathBuf,
        /// The interchange file, as exported by this or another client.
        file: PathBuf,
    },
    /// Write the record as a minimal interchange file: the BLS keys' as
    /// EIP-3076 (version 5), or with --leanxmss the leanXMSS keys' as
    /// EIP-8559 (version 6).
    Export {
        /// The validator client's `--validators-dir`.
        #[arg(long)]
        validators_dir: PathBuf,
        /// Only these validators, `0x`-prefixed, comma-separated or repeated:
        /// 48-byte BLS keys, or with --leanxmss 40-byte leanXMSS keys. Every
        /// validator of that kind with a record when omitted.
        #[arg(long, value_delimiter = ',')]
        pubkeys: Vec<String>,
        /// Export the leanXMSS keys, as an EIP-8559 interchange (version 6),
        /// instead of the BLS keys. One file holds keys of one kind.
        #[arg(long)]
        leanxmss: bool,
        /// Where to write it. Refused if it exists, rather than overwritten.
        file: PathBuf,
    },
}

pub(crate) fn run(options: SlashingProtectionOptions) -> eyre::Result<()> {
    match options.action {
        Action::Import {
            validators_dir,
            file,
        } => {
            let interchange = std::fs::read_to_string(&file)
                .map_err(|err| eyre::eyre!("{}: {err}", file.display()))?;
            // Parsed once: the file can be tens of megabytes in the complete
            // format, and its chain is needed before the record is opened.
            let staged = SlashingProtection::stage(interchange)?;
            let mut protection =
                SlashingProtection::open_offline(&validators_dir, Some(staged.root()))?;
            let validators = protection.absorb(Some(&staged), &[])?.named;
            // Closed here rather than dropped, so a record that could not be
            // left a single file says so: the import itself is on disk
            // either way.
            protection.close()?;
            info!(
                validators,
                file = %file.display(),
                "Imported slashing-protection history"
            );
        }
        Action::Export {
            validators_dir,
            pubkeys,
            leanxmss,
            file,
        } => {
            let protection = SlashingProtection::open_offline(&validators_dir, None)?;
            let (interchange, exported) = if leanxmss {
                export_leanxmss(&protection, &pubkeys)?
            } else {
                export_bls(&protection, &pubkeys)?
            };
            write_export(&file, &interchange)
                .map_err(|err| eyre::eyre!("{}: {err}", file.display()))?;
            info!(
                validators = exported,
                format = if leanxmss { "EIP-8559" } else { "EIP-3076" },
                file = %file.display(),
                "Exported slashing-protection history"
            );
        }
    }
    Ok(())
}

/// The BLS keys' history, as a version 5 interchange, and how many keys it
/// holds.
fn export_bls(
    protection: &SlashingProtection,
    pubkeys: &[String],
) -> eyre::Result<(String, usize)> {
    let pubkeys: Vec<BlsPubkey> = if pubkeys.is_empty() {
        let mut leanxmss = protection.leanxmss_pubkeys();
        leanxmss.sort();
        if !leanxmss.is_empty() {
            let left_out = leanxmss_list(&leanxmss);
            warn!(
                count = leanxmss.len(),
                %left_out,
                "The record holds leanXMSS keys, which a version 5 interchange has no place for: \
                 they are left out. Export them with --leanxmss into another file"
            );
        }
        protection
            .pubkeys()
            .into_iter()
            .filter(XmssPubkey::is_legacy_request_key)
            .collect()
    } else {
        let parsed = pubkeys
            .iter()
            .map(|text| parse_pubkey(text).map_err(|err| eyre::eyre!("--pubkeys {text}: {err}")))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(leanxmss) = parsed
            .iter()
            .find(|pubkey| !XmssPubkey::is_legacy_request_key(pubkey))
        {
            eyre::bail!(
                "--pubkeys names {}, the request form of a leanXMSS key: export leanXMSS keys \
                 with --leanxmss, by their 40 bytes, into another file; nothing was written",
                encode_hex(&leanxmss.0)
            );
        }
        parsed
    };
    // A requested key with no record fails the export, as Lighthouse does,
    // rather than being left out of a file that then reads as complete: a
    // typo, or the wrong directory, would otherwise be found out at the
    // other end, after the keys moved.
    let missing: Vec<String> = pubkeys
        .iter()
        .filter(|pubkey| !protection.contains(pubkey))
        .map(|pubkey| encode_hex(&pubkey.0))
        .collect();
    if !missing.is_empty() {
        eyre::bail!(
            "no slashing-protection record for {} requested validator(s) (first: {}); nothing \
             was written",
            missing.len(),
            missing[0]
        );
    }
    Ok((protection.export(&pubkeys)?, pubkeys.len()))
}

/// The leanXMSS keys' history, as a version 6 interchange, and how many keys
/// it holds. A key named with no record, or none that shows its leaves,
/// fails the export; with none named, such a key is left out, and named.
fn export_leanxmss(
    protection: &SlashingProtection,
    pubkeys: &[String],
) -> eyre::Result<(String, usize)> {
    if !pubkeys.is_empty() {
        let pubkeys = pubkeys
            .iter()
            .map(|text| parse_leanxmss_pubkey(text))
            .collect::<eyre::Result<Vec<_>>>()?;
        return Ok((protection.export_leanxmss(&pubkeys)?, pubkeys.len()));
    }
    let mut bls: Vec<BlsPubkey> = protection
        .pubkeys()
        .into_iter()
        .filter(XmssPubkey::is_legacy_request_key)
        .collect();
    bls.sort_by_key(|pubkey| pubkey.0);
    if !bls.is_empty() {
        let left_out = bls
            .iter()
            .map(|pubkey| encode_hex(&pubkey.0))
            .collect::<Vec<_>>()
            .join(",");
        warn!(
            count = bls.len(),
            %left_out,
            "The record holds BLS keys, which an EIP-8559 interchange has no place for: they \
             are left out. Export them without --leanxmss into another file"
        );
    }
    let export = protection.export_all_leanxmss()?;
    if !export.left_out.is_empty() {
        warn!(
            count = export.left_out.len(),
            left_out = %leanxmss_list(&export.left_out),
            "Neither the record nor a leaf record shows which leaves these leanXMSS keys used \
             (a version 5 history of another client registers them so): they are left out, \
             as no range would read as a key that never signed"
        );
    }
    if !export.without_history.is_empty() {
        warn!(
            count = export.without_history.len(),
            keys = %leanxmss_list(&export.without_history),
            "These leanXMSS keys have a leaf record and no slashing-protection history: they \
             are exported with their leaves and no block or attestation"
        );
    }
    Ok((export.interchange, export.exported.len()))
}

/// `keys`, `0x`-prefixed and comma-separated.
fn leanxmss_list(keys: &[XmssPubkey]) -> String {
    keys.iter()
        .map(|pubkey| format!("0x{}", hex::encode(pubkey.0)))
        .collect::<Vec<_>>()
        .join(",")
}

/// A leanXMSS key by its 40 bytes, `0x`-prefixed.
fn parse_leanxmss_pubkey(text: &str) -> eyre::Result<XmssPubkey> {
    let refused = || {
        eyre::eyre!(
            "--pubkeys {text}: with --leanxmss, a leanXMSS key is named by its \
             {XMSS_PUBLIC_KEY_SIZE} bytes, 0x-prefixed"
        )
    };
    let digits = text.trim().strip_prefix("0x").ok_or_else(refused)?;
    let bytes = hex::decode(digits).map_err(|_| refused())?;
    let bytes: [u8; XMSS_PUBLIC_KEY_SIZE] = bytes.try_into().map_err(|_| refused())?;
    Ok(XmssPubkey(bytes))
}

/// Write `interchange` to a new file at `path`, refusing an existing one.
///
/// Private to the owner, like the record it was taken from. A write that
/// fails partway removes what it left, so the retry is not refused for a file
/// this run created and never finished.
fn write_export(path: &std::path::Path, interchange: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut output = options.open(path)?;
    output
        .write_all(interchange.as_bytes())
        .and_then(|()| output.sync_all())
        .inspect_err(|_| {
            let _ = std::fs::remove_file(path);
        })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const CHAIN: &str = "0x9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e";

    fn bls_key() -> String {
        format!("0x{}", "ab".repeat(48))
    }

    fn leanxmss_key() -> XmssPubkey {
        XmssPubkey([0x5c; XMSS_PUBLIC_KEY_SIZE])
    }

    fn import(validators_dir: &Path, interchange: &str) -> eyre::Result<()> {
        let source = tempfile::tempdir()?;
        let file = source.path().join("interchange.json");
        std::fs::write(&file, interchange)?;
        run(SlashingProtectionOptions {
            action: Action::Import {
                validators_dir: validators_dir.to_path_buf(),
                file,
            },
        })
    }

    fn export(validators_dir: &Path, pubkeys: &[String], leanxmss: bool) -> eyre::Result<String> {
        let target = tempfile::tempdir()?;
        let file = target.path().join("out.json");
        run(SlashingProtectionOptions {
            action: Action::Export {
                validators_dir: validators_dir.to_path_buf(),
                pubkeys: pubkeys.to_vec(),
                leanxmss,
                file: file.clone(),
            },
        })?;
        Ok(std::fs::read_to_string(file)?)
    }

    /// One BLS key and one leanXMSS key in one directory, as an import of
    /// each format leaves them.
    fn both_kinds(dir: &Path) {
        let bls = format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{CHAIN}"}},"data":[{{"pubkey":"{}","signed_blocks":[{{"slot":"7"}}],"signed_attestations":[]}}]}}"#,
            bls_key()
        );
        import(dir, &bls).expect("a version 5 import");
        let leanxmss = format!(
            r#"{{"metadata":{{"interchange_format_version":"6","genesis_validators_root":"{CHAIN}"}},"data":[{{"pubkey":"0x{}","used_leaf_ranges":[{{"first":"0","last":"0"}},{{"first":"32768","last":"35776"}}],"signed_blocks":[{{"slot":"96"}}],"signed_attestations":[{{"source_epoch":"2","target_epoch":"3"}}]}}]}}"#,
            hex::encode(leanxmss_key().0)
        );
        import(dir, &leanxmss).expect("a version 6 import");
    }

    /// Each format exports its own kind of key.
    #[test]
    fn each_kind_exports_in_its_own_format() {
        let dir = tempfile::tempdir().unwrap();
        both_kinds(dir.path());

        let bls: serde_json::Value =
            serde_json::from_str(&export(dir.path(), &[], false).unwrap()).unwrap();
        assert_eq!(bls["metadata"]["interchange_format_version"], "5");
        assert_eq!(bls["data"].as_array().unwrap().len(), 1);
        assert_eq!(bls["data"][0]["pubkey"], bls_key());

        let leanxmss: serde_json::Value =
            serde_json::from_str(&export(dir.path(), &[], true).unwrap()).unwrap();
        assert_eq!(leanxmss["metadata"]["interchange_format_version"], "6");
        assert_eq!(leanxmss["metadata"]["genesis_validators_root"], CHAIN);
        let entry = &leanxmss["data"][0];
        assert_eq!(
            entry["pubkey"],
            format!("0x{}", hex::encode(leanxmss_key().0))
        );
        assert_eq!(
            entry["used_leaf_ranges"],
            serde_json::json!([{ "first": "0", "last": "35776" }])
        );
        assert_eq!(entry["signed_blocks"][0]["slot"], "96");
        assert_eq!(entry["signed_attestations"][0]["target_epoch"], "3");
    }

    /// A key of the other kind named for an export fails it, writing nothing.
    #[test]
    fn a_key_of_the_other_kind_fails_the_export() {
        let dir = tempfile::tempdir().unwrap();
        both_kinds(dir.path());
        let request_form = format!("0x{}", hex::encode(leanxmss_key().to_request_key().0));
        let err = export(dir.path(), &[request_form], false).unwrap_err();
        assert!(err.to_string().contains("--leanxmss"), "{err}");
        let err = export(dir.path(), &[bls_key()], true).unwrap_err();
        assert!(err.to_string().contains("40 bytes"), "{err}");
        let short = format!("0x{}", "11".repeat(32));
        assert!(export(dir.path(), &[short], true).is_err());
    }

    /// A leanXMSS key whose leaves nothing shows (another client's version 5
    /// history registered it) is left out of an export of every key, which
    /// goes on with the others, and fails an export that names it.
    #[test]
    fn a_key_whose_leaves_are_unknown_is_left_out_unless_named() {
        let dir = tempfile::tempdir().unwrap();
        both_kinds(dir.path());
        let unknown = XmssPubkey([0x6d; XMSS_PUBLIC_KEY_SIZE]);
        let version_5 = format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{CHAIN}"}},"data":[{{"pubkey":"0x{}","signed_blocks":[{{"slot":"9"}}],"signed_attestations":[]}}]}}"#,
            hex::encode(unknown.to_request_key().0)
        );
        import(dir.path(), &version_5).expect("a version 5 import");

        let every: serde_json::Value =
            serde_json::from_str(&export(dir.path(), &[], true).unwrap()).unwrap();
        let data = every["data"].as_array().unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(
            data[0]["pubkey"],
            format!("0x{}", hex::encode(leanxmss_key().0))
        );

        let named = format!("0x{}", hex::encode(unknown.0));
        let err = export(dir.path(), &[named], true).unwrap_err();
        assert!(err.to_string().contains("no leaf watermark"), "{err}");
    }

    /// An EIP-8559 interchange for another chain imports nothing.
    #[test]
    fn a_leanxmss_history_for_another_chain_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        both_kinds(dir.path());
        let other = format!(
            r#"{{"metadata":{{"interchange_format_version":"6","genesis_validators_root":"0x{}"}},"data":[{{"pubkey":"0x{}","used_leaf_ranges":[{{"first":"0","last":"99999"}}],"signed_blocks":[],"signed_attestations":[]}}]}}"#,
            "11".repeat(32),
            hex::encode(leanxmss_key().0)
        );
        let err = import(dir.path(), &other).unwrap_err();
        assert!(err.to_string().contains("genesis_validators_root"), "{err}");
        let leanxmss: serde_json::Value =
            serde_json::from_str(&export(dir.path(), &[], true).unwrap()).unwrap();
        assert_eq!(
            leanxmss["data"][0]["used_leaf_ranges"][0]["last"], "35776",
            "the record is as it was"
        );
    }

    /// A one-validator interchange with `extension` written into each of its
    /// objects.
    fn interchange(slot: u64, extension: &str) -> String {
        format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"0x{}"{extension}}},"data":[{{"pubkey":"0x{}","signed_blocks":[{{"slot":"{slot}"{extension}}}],"signed_attestations":[{{"source_epoch":"2","target_epoch":"3"{extension}}}]{extension}}}]{extension}}}"#,
            "42".repeat(32),
            "01".repeat(48),
        )
    }

    /// A file holding members EIP-3076 does not define is imported for the
    /// ones it does, into a directory with no record yet, and what is
    /// exported from there imports anywhere else as the same record.
    #[test]
    fn a_file_with_members_the_eip_does_not_define_is_imported_without_them() {
        let dir = tempfile::tempdir().expect("temp dir");
        import(dir.path(), &interchange(97, r#","extension":{"a":[null]}"#)).expect("imports");
        let exported = export(dir.path(), &[], false).expect("exports");
        assert_eq!(exported, interchange(97, ""));

        let other = tempfile::tempdir().expect("temp dir");
        import(other.path(), &exported).expect("imports its own export");
        let again = export(other.path(), &[], false).expect("exports");
        assert_eq!(again, exported);
    }

    /// A `signing_root` of `null` is not one left out: the import is refused,
    /// creating no record where there was none and leaving one that exists as
    /// it was.
    #[test]
    fn a_file_with_a_null_signing_root_is_refused_and_changes_nothing() {
        let blocks = r#""slot":"200""#;
        let votes = r#""target_epoch":"3""#;
        for member in [blocks, votes] {
            let history =
                interchange(200, "").replace(member, &format!(r#"{member},"signing_root":null"#));
            let dir = tempfile::tempdir().expect("temp dir");
            let record = dir.path().join("slashing_protection.sqlite");

            assert!(import(dir.path(), &history).is_err(), "{member}");
            assert!(!record.exists(), "a refused import creates no record");

            import(dir.path(), &interchange(97, "")).expect("imports");
            assert!(record.exists());
            let before = export(dir.path(), &[], false).expect("exports");
            assert!(import(dir.path(), &history).is_err(), "{member}");
            assert_eq!(export(dir.path(), &[], false).expect("exports"), before);
        }
    }
}
