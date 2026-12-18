//! `ethlambda slashing-protection`: move a validator client's signing history
//! in and out of its `--validators-dir`: a BLS key's as an EIP-3076
//! interchange (version 5), a leanXMSS key's as an EIP-8559 one (version 6),
//! which also carries the leaves the key has used.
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

use ethlambda_types::beacon::primitives::BlsPubkey;
use ethlambda_validator::beacon_node::dto::parse_pubkey;
use ethlambda_validator::slashing_protection::offline::{self, Kind};
use tracing::{info, warn};

#[derive(Debug, clap::Args)]
pub(crate) struct SlashingProtectionOptions {
    #[command(subcommand)]
    pub(crate) action: Action,
}

#[derive(Debug, clap::Subcommand)]
pub(crate) enum Action {
    /// Merge an interchange file into the record, never lowering what is
    /// already there: EIP-3076 (complete or minimal, version 5) for BLS keys,
    /// or EIP-8559 (version 6) for leanXMSS keys, whose used leaves are then
    /// never signed at.
    Import {
        /// The validator client's `--validators-dir`.
        #[arg(long)]
        validators_dir: PathBuf,
        /// The interchange file, as exported by this or another client.
        file: PathBuf,
    },
    /// Write the record as a minimal interchange file: EIP-3076 (version 5) of
    /// the BLS keys, or with `--leanxmss` EIP-8559 (version 6) of the leanXMSS
    /// keys. One kind per file; the other kind's keys are named in a warning.
    Export {
        /// The validator client's `--validators-dir`.
        #[arg(long)]
        validators_dir: PathBuf,
        /// Only these validators, `0x`-prefixed, comma-separated or repeated:
        /// BLS keys, or with `--leanxmss` leanXMSS keys (40 bytes, or their
        /// 48-byte request form). Every validator of the kind with a record
        /// when omitted.
        #[arg(long, value_delimiter = ',')]
        pubkeys: Vec<String>,
        /// Export the leanXMSS keys, as an EIP-8559 interchange, instead of
        /// the BLS keys.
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
            let imported = offline::import(&validators_dir, &interchange)?;
            info!(
                validators = imported.validators,
                leanxmss_keys_with_leaves_moved = imported.leaves_moved,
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
            let kind = if leanxmss { Kind::LeanXmss } else { Kind::Bls };
            let pubkeys = pubkeys
                .iter()
                .map(|text| {
                    parse_pubkey(text).map_err(|err| eyre::eyre!("--pubkeys {text}: {err}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let exported = offline::export(&validators_dir, &pubkeys, kind)?;
            write_export(&file, &exported.interchange)
                .map_err(|err| eyre::eyre!("{}: {err}", file.display()))?;
            info!(
                validators = exported.validators,
                file = %file.display(),
                "Exported slashing-protection history"
            );
            let rendered = |keys: &[BlsPubkey]| -> String {
                keys.iter()
                    .map(offline::render_key)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            if !exported.left_out.is_empty() {
                let other = if leanxmss {
                    "without --leanxmss"
                } else {
                    "with --leanxmss"
                };
                warn!(
                    left_out = exported.left_out.len(),
                    keys = %rendered(&exported.left_out),
                    "The record also holds keys of the other kind, whose history is another \
                     format and is not in this file: export them {other}"
                );
            }
            if !exported.without_leaves.is_empty() {
                warn!(
                    left_out = exported.without_leaves.len(),
                    keys = %rendered(&exported.without_leaves),
                    "Left out leanXMSS keys whose used leaves the leaf record does not know: an \
                     entry would say they used none. The importer knows nothing of them"
                );
            }
            if !exported.without_record.is_empty() {
                warn!(
                    left_out = exported.without_record.len(),
                    keys = %rendered(&exported.without_record),
                    "Left out leanXMSS keys with used leaves but no slashing-protection history \
                     here: an entry would say they signed nothing slashable. The importer knows \
                     nothing of them"
                );
            }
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
