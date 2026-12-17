//! PQ genesis key material (`ethlambda pq-keys`, ERC-8517).
//!
//! A network on consensus-specs' `pq` fork registers, for every genesis
//! validator, a 40-byte leanXMSS public key and the 40-byte root of a VRF
//! tree. Both derive from each account's ERC-8517 account seed at
//! `m/5326/3600/<chain_id>/<role>/<account>` (`ethlambda_crypto::pq_keys`),
//! binding every key file to one mnemonic, network `chain_id`, and role.
//!
//! leanVM 0.24's keys are built over a range: the leanXMSS key over
//! `--xmss-leaves`, the VRF tree over `--vrf-slots`. A key over another range
//! is another key, so a network's genesis, its precomputed caches and its
//! validator clients must agree on both; the defaults are
//! ethereum-package's.
//!
//! Writes:
//! - `<name>.bin`, [`KEY_RECORD_SIZE`] bytes per index (`xmss_pubkey ||
//!   vrf_root`, with `vrf_root` all zeros for `--role builder`, which has no
//!   VRF tree);
//! - `<name>.vrf`, one record per index of the VRF root and the tree's cache
//!   (validators only), ethereum-package's `vrf_state_url` layout;
//! - `<name>.xmss`, one record per index of the leanXMSS key's cache when
//!   `--write-xmss-cache` is passed, ethereum-package's `xmss_cache_url`
//!   layout.

use std::fs::{File, OpenOptions};
use std::ops::RangeInclusive;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ethlambda_crypto::lean_vrf::{self, VrfKey};
use ethlambda_crypto::lean_xmss;
use ethlambda_crypto::pq_keys::{
    HARDENED_OFFSET, PqRole, account_seed, bip39_seed_with_passphrase, genesis_key_file_name,
    seeds_for_role, xmss_key,
};
use ethlambda_types::beacon::constants::{VRF_ROOT_SIZE, XMSS_PUBKEY_SIZE};
use ethlambda_types::beacon::primitives::VrfRoot;
use eyre::{Context as _, OptionExt as _, bail};
use tracing::info;

/// The size of one `.bin` record: the leanXMSS key, then the VRF root.
const KEY_RECORD_SIZE: usize = XMSS_PUBKEY_SIZE + VRF_ROOT_SIZE;

/// ethereum-package's default leaf and slot range (`DEFAULT_XMSS_LEAVES`,
/// `DEFAULT_VRF_SLOTS`).
const DEFAULT_RANGE: &str = "0:1048575";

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

    /// The leaves every leanXMSS key is built over, `first:last`.
    #[arg(long, default_value = DEFAULT_RANGE, value_parser = parse_range)]
    xmss_leaves: RangeInclusive<u32>,

    /// The slots every VRF tree is built over, `first:last`.
    #[arg(long, default_value = DEFAULT_RANGE, value_parser = parse_range)]
    vrf_slots: RangeInclusive<u32>,

    /// Also write `<name>.xmss`, each key's leanXMSS cache.
    #[arg(long, default_value_t = false)]
    write_xmss_cache: bool,
}

/// `first:last`, inclusive, as ethereum-package writes a range.
fn parse_range(text: &str) -> Result<RangeInclusive<u32>, String> {
    let (first, last) = text
        .split_once(':')
        .ok_or_else(|| format!("{text:?} is not `first:last`"))?;
    let parse = |value: &str| {
        value
            .trim()
            .parse::<u32>()
            .map_err(|err| format!("{value:?}: {err}"))
    };
    let (first, last) = (parse(first)?, parse(last)?);
    if first > last {
        return Err(format!("{text:?} is an empty range"));
    }
    Ok(first..=last)
}

/// The sizes of one record of each file, for keys over the options' ranges.
struct RecordSizes {
    xmss_cache: usize,
    vrf_state: usize,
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
    let sizes = RecordSizes {
        xmss_cache: lean_xmss::cache_size(&options.xmss_leaves),
        vrf_state: VRF_ROOT_SIZE + lean_vrf::cache_size(&options.vrf_slots),
    };
    let leaves = u64::from(*options.xmss_leaves.start())..=u64::from(*options.xmss_leaves.end());
    let slots = u64::from(*options.vrf_slots.start())..=u64::from(*options.vrf_slots.end());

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
        xmss_leaves = ?options.xmss_leaves,
        vrf_slots = ?options.vrf_slots,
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
            &sizes,
            index,
            maybe_vrf_seed,
        )? {
            info!(index, root = %hex::encode(root), "Already written");
            continue;
        }

        let key_started = Instant::now();
        let xmss = xmss_key(&acc_seed, leaves.clone())
            .map_err(|err| eyre::eyre!("building account {index}'s leanXMSS key: {err}"))?;
        let xmss_pubkey = xmss.public_key().to_bytes();
        if let Some(cache_file) = &xmss_cache {
            let cache_bytes = xmss.cache_to_bytes();
            write_at(
                cache_file,
                &cache_bytes,
                index,
                sizes.xmss_cache,
                &cache_path,
            )?;
        }

        let root = match (maybe_vrf_seed, states.as_ref()) {
            (Some(vrf_seed), Some(states_file)) => {
                let tree = VrfKey::pruned(vrf_seed, slots.clone())
                    .map_err(|err| eyre::eyre!("building account {index}'s VRF tree: {err}"))?;
                let root = tree.root().0;
                let mut state = root.to_vec();
                state.extend(tree.cache_to_bytes());
                write_at(states_file, &state, index, sizes.vrf_state, &states_path)?;
                root
            }
            _ => [0u8; VRF_ROOT_SIZE],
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

/// The VRF root of account `index`'s records when every file it is written
/// to already holds them whole, and the VRF state opens under its root with
/// the account's own seed.
fn existing(
    keys: &File,
    states: Option<&File>,
    xmss_cache: Option<&File>,
    sizes: &RecordSizes,
    index: u32,
    vrf_seed: Option<lean_vrf::VrfSeed>,
) -> eyre::Result<Option<[u8; VRF_ROOT_SIZE]>> {
    let Some(key_record) = read_at(keys, index, KEY_RECORD_SIZE)? else {
        return Ok(None);
    };
    if let Some(cache_file) = xmss_cache
        && read_at(cache_file, index, sizes.xmss_cache)?.is_none()
    {
        return Ok(None);
    }
    let recorded: [u8; VRF_ROOT_SIZE] = key_record[XMSS_PUBKEY_SIZE..]
        .try_into()
        .expect("VRF_ROOT_SIZE bytes");
    match (vrf_seed, states) {
        (Some(vrf_seed), Some(states_file)) => {
            let Some(state) = read_at(states_file, index, sizes.vrf_state)? else {
                return Ok(None);
            };
            let (root, cache) = state.split_at(VRF_ROOT_SIZE);
            let root = VrfRoot(root.try_into().expect("VRF_ROOT_SIZE bytes"));
            if root.0 != recorded || VrfKey::from_cache_bytes(vrf_seed, &root, cache).is_err() {
                return Ok(None);
            }
            Ok(Some(recorded))
        }
        _ => Ok(Some(recorded)),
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
        assert_eq!(parsed.options.xmss_leaves, 0..=1_048_575);
        assert_eq!(parsed.options.vrf_slots, 0..=1_048_575);
    }

    #[test]
    fn ranges_read_as_ethereum_package_writes_them() {
        assert_eq!(parse_range("0:1048575"), Ok(0..=1_048_575));
        assert_eq!(parse_range("7:7"), Ok(7..=7));
        assert!(parse_range("8:7").is_err());
        assert!(parse_range("0-10").is_err());
        assert!(parse_range("0:4294967296").is_err());
    }
}
