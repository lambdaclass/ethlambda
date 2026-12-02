//! PQ genesis key material (`ethlambda pq-keys`, ERC-8517).
//!
//! A network on consensus-specs' `pq` fork registers, for every genesis
//! validator, a leanXMSS public key and the root of a VRF tree over all
//! `2^31` slots. On `pq-devnet-2` and later, both derive from each account's
//! ERC-8517 account seed at `m/5326/3600/<chain_id>/<role>/<account>`
//! (`ethlambda_crypto::pq_keys`), binding every key file to one mnemonic,
//! network `chain_id`, and role.
//!
//! Writes:
//! - `<name>.bin`, 64 bytes per index (`xmss_pubkey || vrf_root`, with
//!   `vrf_root` all zeros for `--role builder`, which has no VRF tree);
//! - `<name>.vrf`, [`STATE_RECORD_SIZE`] bytes per index (validators only);
//! - `<name>.xmss`, [`XMSS_CACHE_RECORD_SIZE`] bytes per index when
//!   `--write-xmss-cache` is passed (top tree plus genesis attestation and
//!   per-slot bottom trees).

use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ethlambda_crypto::pq_keys::{
    HARDENED_OFFSET, PqRole, account_seed, bip39_seed_with_passphrase, genesis_key_file_name,
    seeds_for_role, xmss_key,
};
use ethlambda_crypto::vrf::{STATE_RECORD_SIZE, VrfTree};
use ethlambda_validator::pq::{XMSS_CACHE_RECORD_SIZE, attestation_leaf, slot_leaf};
use eyre::{Context as _, OptionExt as _, bail};
use tracing::info;

/// The size of one `.bin` record: the leanXMSS key, then the VRF root.
const KEY_RECORD_SIZE: usize = 64;

#[derive(Debug, clap::Args)]
pub(crate) struct PqKeysOptions {
    /// The BIP-39 mnemonic to derive ERC-8517 seeds from.
    #[arg(long, env = "ETHLAMBDA_PQ_KEYS_MNEMONIC", hide_env_values = true)]
    mnemonic: String,

    /// Optional BIP-39 passphrase of `--mnemonic`.
    #[arg(
        long,
        default_value = "",
        env = "ETHLAMBDA_PQ_KEYS_PASSPHRASE",
        hide_env_values = true
    )]
    passphrase: String,

    /// EIP-155 / `DEPOSIT_CHAIN_ID` of the target network (`1 <= chain_id < 2^31`).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..HARDENED_OFFSET))]
    chain_id: u64,

    /// ERC-8517 role (`validator` or `builder`). Builders derive no VRF tree.
    #[arg(long, default_value = "validator")]
    role: PqRole,

    /// The first account index to write.
    #[arg(long, default_value_t = 0)]
    start: u32,

    /// How many accounts to write, starting from `--start`.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    count: u32,

    /// Directory to write `<name>.bin`, `<name>.vrf`, and optional
    /// `<name>.xmss` into. Created if absent; existing valid records are kept.
    #[arg(long)]
    output_dir: PathBuf,

    /// Override the base file name `<name>` (without extension). Defaults to
    /// [`genesis_key_file_name`] of `(mnemonic_seed, chain_id)`.
    #[arg(long)]
    name: Option<String>,

    /// Also write `<name>.xmss` (`14696` bytes per index: top tree + genesis
    /// attestation and slot bottom trees).
    #[arg(long, default_value_t = false)]
    write_xmss_cache: bool,
}

pub(crate) fn run(options: PqKeysOptions) -> eyre::Result<()> {
    let end = u64::from(options.start)
        .checked_add(u64::from(options.count))
        .ok_or_eyre("--start plus --count overflows")?;
    if end > HARDENED_OFFSET {
        bail!(
            "--start ({}) + --count ({}) exceeds ERC-8517's account bound ({HARDENED_OFFSET})",
            options.start,
            options.count
        );
    }

    let seed = bip39_seed_with_passphrase(&options.mnemonic, &options.passphrase);
    let default_name = genesis_key_file_name(&seed, options.chain_id)?;
    let name = options.name.as_deref().unwrap_or(&default_name);
    if name.is_empty() || name.contains(['/', '\\']) {
        bail!("--name must be a non-empty file stem without path separators");
    }

    std::fs::create_dir_all(&options.output_dir)
        .wrap_err_with(|| format!("creating {}", options.output_dir.display()))?;
    let keys_path = options.output_dir.join(format!("{name}.bin"));
    let keys = open(&keys_path)?;
    let states_path = options.output_dir.join(format!("{name}.vrf"));
    let states = (options.role == PqRole::Validator)
        .then(|| open(&states_path))
        .transpose()?;
    let cache_path = options.output_dir.join(format!("{name}.xmss"));
    let xmss_cache = options
        .write_xmss_cache
        .then(|| open(&cache_path))
        .transpose()?;

    info!(
        keys = %keys_path.display(),
        chain_id = options.chain_id,
        role = %options.role,
        start = options.start,
        count = options.count,
        write_xmss_cache = options.write_xmss_cache,
        "Writing ERC-8517 PQ genesis keys"
    );

    let started = Instant::now();
    for index in options.start..(end as u32) {
        let acc_seed = account_seed(&seed, options.chain_id, options.role, u64::from(index))?;
        let (_, maybe_vrf_seed) = seeds_for_role(&acc_seed, options.role);
        if let Some(root) = existing(
            &keys,
            states.as_ref(),
            xmss_cache.as_ref(),
            index,
            maybe_vrf_seed,
        )? {
            info!(index, root = %hex::encode(root), "Already written");
            continue;
        }

        let key_started = Instant::now();
        let xmss = xmss_key(&acc_seed);
        let xmss_pubkey = xmss.public_key().to_bytes();
        if let Some(cache_file) = &xmss_cache {
            xmss.prepare(attestation_leaf(0) as u32);
            xmss.prepare(slot_leaf(0, 0) as u32);
            let cache_bytes = xmss.cache_to_bytes();
            write_at(
                cache_file,
                &cache_bytes,
                index,
                XMSS_CACHE_RECORD_SIZE,
                &cache_path,
            )?;
        }

        let root = match (maybe_vrf_seed, states.as_ref()) {
            (Some(vrf_seed), Some(states_file)) => {
                let tree = VrfTree::build(vrf_seed);
                let root = tree.root();
                let state = tree.to_state_record();
                write_at(states_file, &state, index, STATE_RECORD_SIZE, &states_path)?;
                root
            }
            _ => [0u8; 32],
        };

        let mut record = Vec::with_capacity(KEY_RECORD_SIZE);
        record.extend_from_slice(&xmss_pubkey);
        record.extend_from_slice(&root);
        write_at(&keys, &record, index, KEY_RECORD_SIZE, &keys_path)?;
        info!(
            index,
            xmss_pubkey = %hex::encode(xmss_pubkey),
            vrf_root = %hex::encode(root),
            elapsed_s = key_started.elapsed().as_secs(),
            "Wrote account"
        );
    }
    info!(
        count = options.count,
        elapsed_s = started.elapsed().as_secs(),
        "ERC-8517 PQ genesis keys written"
    );
    Ok(())
}

fn open(path: &Path) -> eyre::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .wrap_err_with(|| format!("opening {}", path.display()))
}

fn existing(
    keys: &File,
    states: Option<&File>,
    xmss_cache: Option<&File>,
    index: u32,
    vrf_seed: Option<[u8; 32]>,
) -> eyre::Result<Option<[u8; 32]>> {
    let Some(key_record) = read_at(keys, index, KEY_RECORD_SIZE)? else {
        return Ok(None);
    };
    if let Some(cache_file) = xmss_cache
        && read_at(cache_file, index, XMSS_CACHE_RECORD_SIZE)?.is_none()
    {
        return Ok(None);
    }
    match (vrf_seed, states) {
        (Some(vrf_seed), Some(states_file)) => {
            let Some(state) = read_at(states_file, index, STATE_RECORD_SIZE)? else {
                return Ok(None);
            };
            let Ok(tree) = VrfTree::from_state_record(vrf_seed, &state) else {
                return Ok(None);
            };
            let root = tree.root();
            if key_record[32..] != root {
                return Ok(None);
            }
            Ok(Some(root))
        }
        _ => Ok(Some(key_record[32..].try_into().expect("32 bytes"))),
    }
}

fn read_at(file: &File, index: u32, size: usize) -> eyre::Result<Option<Vec<u8>>> {
    let offset = u64::from(index) * size as u64;
    if file.metadata()?.len() < offset + size as u64 {
        return Ok(None);
    }
    let mut record = vec![0u8; size];
    file.read_exact_at(&mut record, offset)?;
    Ok((record.iter().any(|&byte| byte != 0)).then_some(record))
}

fn write_at(file: &File, record: &[u8], index: u32, size: usize, path: &Path) -> eyre::Result<()> {
    if record.len() != size {
        bail!(
            "a record of {} bytes where {size} are expected",
            record.len()
        );
    }
    file.write_all_at(record, u64::from(index) * size as u64)
        .and_then(|()| file.sync_data())
        .wrap_err_with(|| format!("writing account {index} to {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        options: PqKeysOptions,
    }

    #[test]
    fn requires_valid_chain_id_and_accepts_role() {
        assert!(
            Cli::try_parse_from([
                "pq-keys",
                "--mnemonic",
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                "--count",
                "1",
                "--output-dir",
                "/tmp/out",
            ])
            .is_err(),
            "--chain-id is required"
        );
        assert!(
            Cli::try_parse_from([
                "pq-keys",
                "--mnemonic",
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                "--chain-id",
                "0",
                "--count",
                "1",
                "--output-dir",
                "/tmp/out",
            ])
            .is_err(),
            "chain_id 0 is refused"
        );
        let parsed = Cli::try_parse_from([
            "pq-keys",
            "--mnemonic",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "--chain-id",
            "3151908",
            "--role",
            "builder",
            "--count",
            "2",
            "--output-dir",
            "/tmp/out",
        ])
        .expect("valid pq-keys args");
        assert_eq!(parsed.options.chain_id, 3_151_908);
        assert_eq!(parsed.options.role, PqRole::Builder);
    }
}
