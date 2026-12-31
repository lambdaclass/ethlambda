//! Key directories laid out as eth2-val-tools' `pq-keys` writes them, for the
//! tests that load or sign with leanXMSS keys: ERC-8519 keystores in the
//! nested layout (`keys/0x<pubkey>/voting-keystore.json`, the password in
//! `secrets/0x<pubkey>`), and beside them one seed's key files
//! (`<fingerprint>-<chain>-validator.{json,bin,xmss,vrf}`), with each key
//! built over a small range so the tests stay fast.
//!
//! The keys are built the way `pq-keys` builds them: an account seed per
//! account, expanded by ERC-8517 into the leanXMSS and VRF seeds, each tree
//! pruned to the range its parameters file names.

use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ethlambda_crypto::{lean_vrf, lean_xmss};
use ethlambda_types::beacon::primitives::{VrfRoot, XmssPubkey};

use super::erc8517::{self, AccountPath, AccountSeed, Role};
use super::key_files::{KEY_RECORD_SIZE, LEANVM_RELEASE, vrf_cache_size, xmss_cache_size};
use super::keystore::{Erc8519Keystore, Identity, Kdf, LogLifetimes};

/// What a key directory holds.
#[derive(Debug, Clone)]
pub struct KeySpec {
    /// Accounts `0..count`.
    pub count: u64,
    pub chain_id: u64,
    pub leaves: RangeInclusive<u32>,
    pub slots: RangeInclusive<u32>,
    /// Whether the `.xmss` and `.vrf` caches are written: without them the
    /// keys are built from their seeds when loaded.
    pub caches: bool,
    pub password: String,
    /// Whether the keystores are of ERC-8519's current format, which records
    /// how many leaves and slots the trees are over: both ranges must then be
    /// `0..=2^b - 1`. Those of #2446's otherwise, whose ranges only the
    /// parameters file names.
    pub current: bool,
    /// Which seeds the accounts take: two specs of one family, range and
    /// count hold the same keys. Each new spec is of a family of its own, so
    /// tests side by side in one process hold different keys; a test that
    /// means two directories to hold one key gives the second spec the first
    /// one's.
    pub family: u64,
}

impl KeySpec {
    /// `count` accounts on chain 1 over `leaves` and `slots`, with caches,
    /// of a family no other spec in this process has.
    pub fn new(count: u64, leaves: RangeInclusive<u32>, slots: RangeInclusive<u32>) -> Self {
        static NEXT_FAMILY: AtomicU64 = AtomicU64::new(0);
        Self {
            count,
            chain_id: 1,
            leaves,
            slots,
            caches: true,
            password: "orbit-test-password".to_string(),
            current: false,
            family: NEXT_FAMILY.fetch_add(1, Ordering::Relaxed),
        }
    }
}

/// One account's keys, as the directory holds them.
#[derive(Debug, Clone)]
pub struct GeneratedKey {
    pub path: AccountPath,
    pub pubkey: XmssPubkey,
    pub vrf_root: VrfRoot,
    pub account_seed: AccountSeed,
}

/// A written key directory.
#[derive(Debug, Clone)]
pub struct KeyDirectory {
    /// The `pq-keys` output directory, where the key files are.
    pub root: PathBuf,
    /// `<root>/keys`: what `--validators-dir` names.
    pub validators_dir: PathBuf,
    /// `<root>/secrets`: what `--secrets-dir` names.
    pub secrets_dir: PathBuf,
    /// The key files' path without extension.
    pub key_files: PathBuf,
    pub keys: Vec<GeneratedKey>,
}

/// The account seed of `account` in `family`: any 32 bytes do, these are
/// fixed so a test rebuilds the same keys.
pub fn account_seed(family: u64, account: u64) -> AccountSeed {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"orbit test account");
    hasher.update(family.to_le_bytes());
    hasher.update(account.to_le_bytes());
    hasher.finalize().into()
}

/// Write `spec`'s key directory under `root`.
pub fn write_key_directory(root: &Path, spec: &KeySpec) -> KeyDirectory {
    let validators_dir = root.join("keys");
    let secrets_dir = root.join("secrets");
    std::fs::create_dir_all(&validators_dir).expect("keys directory");
    std::fs::create_dir_all(&secrets_dir).expect("secrets directory");
    let key_files = root.join(format!("0123456789abcdef-{}-validator", spec.chain_id));
    std::fs::write(
        key_files.with_extension("json"),
        format!(
            r#"{{"leanvm":"{LEANVM_RELEASE}","xmss_leaves":"{}:{}","vrf_slots":"{}:{}"}}"#,
            spec.leaves.start(),
            spec.leaves.end(),
            spec.slots.start(),
            spec.slots.end()
        ),
    )
    .expect("parameters file");

    let built: Vec<(GeneratedKey, Vec<u8>, Vec<u8>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..spec.count)
            .map(|account| scope.spawn(move || build_account(spec, account)))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("a key builds"))
            .collect()
    });

    let mut records = vec![0u8; KEY_RECORD_SIZE * spec.count as usize];
    let xmss_size = xmss_cache_size(&spec.leaves);
    let vrf_size = vrf_root_and_cache_size(&spec.slots);
    let mut xmss_caches = vec![0u8; xmss_size * spec.count as usize];
    let mut vrf_records = vec![0u8; vrf_size * spec.count as usize];
    let mut keys = Vec::with_capacity(built.len());
    for (key, xmss_cache, vrf_record) in built {
        let account = key.path.account as usize;
        let record = &mut records[KEY_RECORD_SIZE * account..KEY_RECORD_SIZE * (account + 1)];
        record[..40].copy_from_slice(&key.pubkey.0);
        record[40..].copy_from_slice(&key.vrf_root.0);
        xmss_caches[xmss_size * account..xmss_size * (account + 1)].copy_from_slice(&xmss_cache);
        vrf_records[vrf_size * account..vrf_size * (account + 1)].copy_from_slice(&vrf_record);

        let name = format!("0x{}", hex::encode(key.pubkey.0));
        let keystore = Erc8519Keystore::encrypt(
            &key.account_seed,
            &spec.password,
            Kdf::Pbkdf2 {
                salt: vec![7; 32],
                iterations: 1,
            },
            [9; 16],
            key.pubkey,
            Identity {
                chain_id: spec.chain_id,
                role: Role::Validator,
                vrf_root: Some(key.vrf_root),
            },
            spec.current.then(|| LogLifetimes {
                xmss: log_lifetime(&spec.leaves),
                vrf: Some(log_lifetime(&spec.slots)),
            }),
            Some(key.path),
            "00000000-0000-0000-0000-000000000000",
            "",
        )
        .expect("a keystore encrypts");
        let directory = validators_dir.join(&name);
        std::fs::create_dir_all(&directory).expect("keystore directory");
        std::fs::write(directory.join("voting-keystore.json"), keystore.to_json())
            .expect("keystore");
        std::fs::write(secrets_dir.join(&name), &spec.password).expect("password");
        keys.push(key);
    }
    std::fs::write(key_files.with_extension("bin"), records).expect("key records");
    if spec.caches {
        std::fs::write(key_files.with_extension("xmss"), xmss_caches).expect("xmss caches");
        std::fs::write(key_files.with_extension("vrf"), vrf_records).expect("vrf records");
    }
    KeyDirectory {
        root: root.to_path_buf(),
        validators_dir,
        secrets_dir,
        key_files,
        keys,
    }
}

/// The `b` of a range `0..=2^b - 1`.
fn log_lifetime(range: &RangeInclusive<u32>) -> u8 {
    let count = u64::from(*range.end()) + 1;
    assert!(*range.start() == 0 && count.is_power_of_two(), "{range:?}");
    count.trailing_zeros() as u8
}

/// The bytes of one `.vrf` record: the root, then the cache.
fn vrf_root_and_cache_size(slots: &RangeInclusive<u32>) -> usize {
    40 + vrf_cache_size(slots)
}

/// One account's keys and its two cache records.
fn build_account(spec: &KeySpec, account: u64) -> (GeneratedKey, Vec<u8>, Vec<u8>) {
    let path = AccountPath {
        chain_id: spec.chain_id,
        role: Role::Validator,
        account,
        generation: spec.current.then_some(0),
    };
    let account_seed = account_seed(spec.family, account);
    let xmss_seed = erc8517::xmss_seed(&account_seed);
    let vrf_seed = erc8517::vrf_seed(&account_seed);
    let leaves = u64::from(*spec.leaves.start())..=u64::from(*spec.leaves.end());
    let slots = u64::from(*spec.slots.start())..=u64::from(*spec.slots.end());
    let xmss = lean_xmss::SecretKey::pruned(&xmss_seed, leaves).expect("a leanXMSS key");
    let vrf = lean_vrf::VrfKey::pruned(*vrf_seed, slots).expect("a VRF key");
    let pubkey = XmssPubkey(xmss.public_key().to_bytes());
    let vrf_root = vrf.root();
    let mut vrf_record = vrf_root.0.to_vec();
    vrf_record.extend(vrf.cache_to_bytes());
    (
        GeneratedKey {
            path,
            pubkey,
            vrf_root,
            account_seed,
        },
        xmss.cache_to_bytes().expect("a pruned key has one"),
        vrf_record,
    )
}
