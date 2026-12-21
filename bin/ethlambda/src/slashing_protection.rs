//! `ethlambda slashing-protection`: move a validator client's EIP-3076 history
//! in and out of its `--validators-dir`.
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

use ethlambda_validator::beacon_node::dto::{encode_hex, parse_pubkey};
use ethlambda_validator::slashing_protection::SlashingProtection;
use tracing::info;

#[derive(Debug, clap::Args)]
pub(crate) struct SlashingProtectionOptions {
    #[command(subcommand)]
    pub(crate) action: Action,
}

#[derive(Debug, clap::Subcommand)]
pub(crate) enum Action {
    /// Merge an EIP-3076 interchange file (complete or minimal, version 5) into
    /// the record, never lowering what is already there.
    Import {
        /// The validator client's `--validators-dir`.
        #[arg(long)]
        validators_dir: PathBuf,
        /// The interchange file, as exported by this or another client.
        file: PathBuf,
    },
    /// Write the record as a minimal EIP-3076 interchange file (version 5).
    Export {
        /// The validator client's `--validators-dir`.
        #[arg(long)]
        validators_dir: PathBuf,
        /// Only these validators, `0x`-prefixed, comma-separated or repeated.
        /// Every validator with a record when omitted.
        #[arg(long, value_delimiter = ',')]
        pubkeys: Vec<String>,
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
            file,
        } => {
            let protection = SlashingProtection::open_offline(&validators_dir, None)?;
            let pubkeys = if pubkeys.is_empty() {
                protection.pubkeys()
            } else {
                pubkeys
                    .iter()
                    .map(|text| {
                        parse_pubkey(text).map_err(|err| eyre::eyre!("--pubkeys {text}: {err}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?
            };
            // A requested key with no record fails the export, as Lighthouse
            // does, rather than being left out of a file that then reads as
            // complete: a typo, or the wrong directory, would otherwise be
            // found out at the other end, after the keys moved.
            let missing: Vec<String> = pubkeys
                .iter()
                .filter(|pubkey| !protection.contains(pubkey))
                .map(|pubkey| encode_hex(&pubkey.0))
                .collect();
            if !missing.is_empty() {
                eyre::bail!(
                    "no slashing-protection record for {} requested validator(s) (first: {}); \
                     nothing was written",
                    missing.len(),
                    missing[0]
                );
            }
            let exported = pubkeys.len();
            let interchange = protection.export(&pubkeys)?;
            write_export(&file, &interchange)
                .map_err(|err| eyre::eyre!("{}: {err}", file.display()))?;
            info!(
                validators = exported,
                file = %file.display(),
                "Exported slashing-protection history"
            );
        }
    }
    Ok(())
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

    use ethlambda_validator::slashing_protection::database::FILE_NAME;

    use super::*;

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

    fn export(validators_dir: &Path) -> String {
        let out = tempfile::tempdir().expect("temp dir");
        let file = out.path().join("exported.json");
        run(SlashingProtectionOptions {
            action: Action::Export {
                validators_dir: validators_dir.to_path_buf(),
                pubkeys: Vec::new(),
                file: file.clone(),
            },
        })
        .expect("exports");
        std::fs::read_to_string(file).expect("reads the export")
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
        let exported = export(dir.path());
        assert_eq!(exported, interchange(97, ""));

        let other = tempfile::tempdir().expect("temp dir");
        import(other.path(), &exported).expect("imports its own export");
        assert_eq!(export(other.path()), exported);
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
            let record = dir.path().join(FILE_NAME);

            assert!(import(dir.path(), &history).is_err(), "{member}");
            assert!(!record.exists(), "a refused import creates no record");

            import(dir.path(), &interchange(97, "")).expect("imports");
            let before = std::fs::read(&record).expect("reads the record");
            assert!(import(dir.path(), &history).is_err(), "{member}");
            assert_eq!(std::fs::read(&record).expect("reads the record"), before);
        }
    }
}
