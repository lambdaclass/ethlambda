//! Replaying real chain history from `.era` files (`ethlambda replay-era`).
//!
//! Era files carry every block of 8192 slots plus the state at their end, so
//! they are a source of real mainnet, Sepolia and Hoodi history that no node
//! has to still hold. The command applies the blocks with the beacon state
//! transition, checking every signature and `state_root`, and compares the end
//! with the stored state. See docs/era_replay.md.

mod download;
mod e2store;
mod replay;
mod report;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use eyre::{WrapErr as _, bail, ensure, eyre};
use tracing::info;

use crate::network::{DEFAULT_NETWORK, NetworkSource, NetworkSpec};
use replay::Replay;
use report::EraReport;

/// One `--era` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EraArg {
    Number(u64),
    /// The newest era the host lists; needs `--download`.
    Latest,
}

/// Exit code when the era host failed to send the files, so nothing was
/// replayed. `era_replay.yml` reads it to tell a host that is down from a
/// failed replay, which exits with 1.
const DOWNLOAD_FAILED: i32 = 3;

/// Exit with [`DOWNLOAD_FAILED`] if the host failed. A local error, such as a
/// full disk, is returned: a connection's I/O error is only ever the source of
/// a `reqwest` one.
fn or_exit<T>(download: eyre::Result<T>) -> eyre::Result<T> {
    match download {
        Err(err) if !err.is::<std::io::Error>() => {
            eprintln!("Error: {err:?}");
            std::process::exit(DOWNLOAD_FAILED)
        }
        result => result,
    }
}

fn parse_era(value: &str) -> Result<EraArg, String> {
    if value == "latest" {
        return Ok(EraArg::Latest);
    }
    value
        .parse()
        .map(EraArg::Number)
        .map_err(|_| format!("`{value}` is neither an era number nor `latest`"))
}

#[derive(Debug, clap::Args)]
pub(crate) struct ReplayEraOptions {
    /// Built-in network name or a directory of published network files.
    #[arg(long, default_value = DEFAULT_NETWORK)]
    network: String,
    /// Directory holding (and receiving) the `.era` files.
    #[arg(long)]
    era_dir: PathBuf,
    /// Era to replay; repeat for several. Consecutive numbers continue from
    /// the same in-memory state. `latest` is the newest era on the host.
    #[arg(long = "era", required = true, value_parser = parse_era)]
    eras: Vec<EraArg>,
    /// Fetch missing era files from https://<network>.era.nimbus.team/.
    #[arg(long)]
    download: bool,
    /// Stop the era after this many applied blocks (smoke mode). The
    /// end-of-era oracle is skipped. Takes a single `--era`, since a smoke run
    /// stops mid-era and has no state to chain from.
    #[arg(long)]
    max_blocks: Option<u64>,
    /// Write a JSON report of every era to this path.
    #[arg(long)]
    report: Option<PathBuf>,
}

/// `--max-blocks` leaves the state mid-era, so a second `--era` could only
/// start fresh from its predecessor's file and apply K more blocks: a run that
/// looks chained and is not. Refuse it instead.
fn check_max_blocks(eras: &[EraArg], max_blocks: Option<u64>) -> eyre::Result<()> {
    ensure!(
        max_blocks.is_none() || eras.len() <= 1,
        "--max-blocks stops an era mid-way, so it cannot be combined with several --era values; \
         run each era as its own smoke run"
    );
    Ok(())
}

pub(crate) fn run(options: ReplayEraOptions) -> eyre::Result<()> {
    check_max_blocks(&options.eras, options.max_blocks)?;
    let spec = NetworkSpec::parse(&options.network)?;
    let source = NetworkSource::resolve(&spec)?;
    let config = source.config();
    // The file prefix and the host name are the config's own name.
    let name = config.config_name.as_str().to_string();
    ensure!(
        !name.is_empty(),
        "the network config has no CONFIG_NAME to name era files by"
    );

    std::fs::create_dir_all(&options.era_dir)
        .wrap_err_with(|| format!("creating {}", options.era_dir.display()))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    // Resolve `latest` and check the numbers before downloading gigabytes.
    let remote = if options.download {
        Some(or_exit(runtime.block_on(download::list_remote(&name)))?)
    } else {
        None
    };
    let mut eras = Vec::new();
    for arg in &options.eras {
        eras.push(match arg {
            EraArg::Number(era) => *era,
            EraArg::Latest => {
                let remote = remote.as_ref().ok_or_else(|| {
                    eyre!("`--era latest` needs --download to learn what is newest")
                })?;
                *remote.keys().next_back().expect("a listing is never empty")
            }
        });
    }
    for &era in &eras {
        ensure!(era >= 1, "era 0 holds no blocks; replay starts at era 1");
    }

    // Files needed: each era's own and its predecessor's.
    let wanted: BTreeSet<u64> = eras.iter().flat_map(|&era| [era - 1, era]).collect();
    let mut paths = std::collections::BTreeMap::new();
    for era in wanted {
        let path = match download::find_local(&options.era_dir, &name, era)? {
            Some(path) => path,
            None => {
                let Some(remote) = &remote else {
                    bail!(
                        "no {name} era {era} file in {}; pass --download to fetch it",
                        options.era_dir.display()
                    );
                };
                let file_name = remote.get(&era).ok_or_else(|| {
                    eyre!("{} does not list {name} era {era}", download::host(&name))
                })?;
                or_exit(runtime.block_on(download::fetch(&name, file_name, &options.era_dir)))?
            }
        };
        paths.insert(era, path);
    }

    let mut replay = Replay::new(&name, config, options.max_blocks);
    let mut reports: Vec<EraReport> = Vec::new();
    for &era in &eras {
        let report = replay.era(era, &paths[&(era - 1)], &paths[&era]);
        let failed = report.error.is_some();
        reports.push(report);
        if failed {
            break;
        }
    }

    if let Some(path) = &options.report {
        write_report(path, &reports)?;
    }
    if let Some(report) = reports.iter().find(|r| r.error.is_some()) {
        bail!(
            "era {} failed: {}",
            report.era,
            report.error.as_deref().unwrap_or_default()
        );
    }
    info!(eras = reports.len(), "All eras replayed");
    Ok(())
}

fn write_report(path: &Path, reports: &[EraReport]) -> eyre::Result<()> {
    let json = serde_json::to_vec_pretty(reports)?;
    std::fs::write(path, json).wrap_err_with(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::BuiltInNetwork;

    #[test]
    fn era_arguments_parse() {
        assert_eq!(parse_era("290"), Ok(EraArg::Number(290)));
        assert_eq!(parse_era("latest"), Ok(EraArg::Latest));
        assert!(parse_era("soon").is_err());
    }

    #[test]
    fn max_blocks_refuses_chained_eras() {
        let one = [EraArg::Number(9)];
        let two = [EraArg::Number(9), EraArg::Number(10)];
        assert!(check_max_blocks(&one, Some(512)).is_ok());
        assert!(check_max_blocks(&two, None).is_ok());
        let err = check_max_blocks(&two, Some(512)).unwrap_err();
        assert!(err.to_string().contains("--max-blocks"), "{err}");
    }

    #[test]
    fn built_in_networks_name_their_era_files_by_config_name() {
        for network in BuiltInNetwork::ALL {
            let source = NetworkSource::resolve(&NetworkSpec::BuiltIn(network)).unwrap();
            assert_eq!(source.config().config_name.as_str(), network.name());
        }
    }
}
