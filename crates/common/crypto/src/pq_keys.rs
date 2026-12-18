//! Post-quantum validator and builder seed derivation (ERC-8517).
//!
//! On `pq-devnet-2` and later PQ networks, post-quantum secrets derive from a
//! seed (normally a BIP-39 mnemonic's 64-byte seed) through ERC-8517's
//! hardened HMAC-SHA512 tree rather than from a BLS signing key:
//!
//! - Master extended key `(key, chain_code) = HMAC-SHA512("Ethereum PQ seed", seed)`.
//! - Account seed: the `key` at `m/5326/3600/<chain_id>/<role>/<account>`,
//!   every step hardened (`0x00 || key || u32_be(index + 2^31)`).
//! - `xmss_seed = HKDF-Expand-SHA256(account_seed, "leanXMSS key", 32)`.
//! - `vrf_seed  = HKDF-Expand-SHA256(account_seed, "VRF key", 32)` (validators
//!   only; builders have no VRF tree).
//!
//! Out-of-range seeds (`len` outside `16..=64`), `chain_id` outside `[1, 2^31)`,
//! unsupported roles, and child/account indices `>= 2^31` are refused rather
//! than reduced or hashed into range.

use std::fmt;
use std::str::FromStr;

use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization as _;

use std::ops::RangeInclusive;

use crate::{lean_vrf, lean_xmss};

type HmacSha512 = Hmac<Sha512>;

/// Domain key for the ERC-8517 master node (`"Ethereum PQ seed"`).
pub const MASTER_KEY_DOMAIN: &[u8] = b"Ethereum PQ seed";

/// ERC-8517 purpose level (`"lean"` on a phone keypad).
pub const PQ_PURPOSE: u64 = 5326;

/// Consensus coin type shared with ERC-2334.
pub const COIN_TYPE: u64 = 3600;

/// Width of an encoded child index in octets.
pub const INDEX_OCTETS: usize = 4;

/// Hardened child offset (`2^31`). Every valid ERC-8517 index lies below it.
pub const HARDENED_OFFSET: u64 = 1 << 31;

/// Validator role (`0`): derives both a leanXMSS seed and a VRF seed.
pub const ROLE_VALIDATOR: u64 = 0;

/// Builder role (`1`): derives a leanXMSS seed only (builders have no VRF tree).
pub const ROLE_BUILDER: u64 = 1;

/// HKDF-Expand `info` string for the leanXMSS key seed.
pub const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";

/// HKDF-Expand `info` string for the VRF tree seed.
pub const VRF_SEED_INFO: &[u8] = b"VRF key";

/// Minimum root seed length accepted by ERC-8517 (16 octets).
pub const MIN_SEED_BYTES: usize = 16;

/// Maximum root seed length accepted by ERC-8517 (64 octets).
pub const MAX_SEED_BYTES: usize = 64;

/// Role level in an ERC-8517 path (`m/5326/3600/<chain_id>/<role>/<account>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqRole {
    Validator,
    Builder,
}

impl PqRole {
    /// Numeric value placed in the derivation path (`0` or `1`).
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::Validator => ROLE_VALIDATOR,
            Self::Builder => ROLE_BUILDER,
        }
    }

    /// Canonical CLI / configuration name (`"validator"` or `"builder"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::Builder => "builder",
        }
    }
}

impl TryFrom<u64> for PqRole {
    type Error = PqSeedError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            ROLE_VALIDATOR => Ok(Self::Validator),
            ROLE_BUILDER => Ok(Self::Builder),
            other => Err(PqSeedError::UnsupportedRole(other)),
        }
    }
}

impl FromStr for PqRole {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "validator" => Ok(Self::Validator),
            "builder" => Ok(Self::Builder),
            other => Err(format!(
                "unknown PQ role {other:?}, expected \"validator\" or \"builder\""
            )),
        }
    }
}

impl fmt::Display for PqRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Refusals required by ERC-8517 for out-of-range inputs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PqSeedError {
    #[error("seed must be {MIN_SEED_BYTES} to {MAX_SEED_BYTES} bytes, got {0}")]
    SeedLength(usize),
    #[error("chain_id {0} is outside [1, {HARDENED_OFFSET})")]
    ChainIdOutOfRange(u64),
    #[error("unsupported role {0}, expected 0 (validator) or 1 (builder)")]
    UnsupportedRole(u64),
    #[error("derivation index {0} is outside [0, {HARDENED_OFFSET})")]
    IndexOutOfRange(u64),
    #[error("invalid ERC-8517 path {path:?}: {reason}")]
    InvalidPath { path: String, reason: String },
}

/// An ERC-8517 extended key `(key, chain_code)`.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtendedKey {
    pub key: [u8; 32],
    pub chain_code: [u8; 32],
}

impl fmt::Debug for ExtendedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtendedKey(..)")
    }
}

/// Parsed ERC-8517 account path `m/5326/3600/<chain_id>/<role>/<account>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqAccountPath {
    pub chain_id: u64,
    pub role: PqRole,
    pub account: u64,
}

impl PqAccountPath {
    /// Construct and validate an ERC-8517 account path.
    pub fn new(chain_id: u64, role: PqRole, account: u64) -> Result<Self, PqSeedError> {
        validate_chain_id(chain_id)?;
        validate_index(account)?;
        Ok(Self {
            chain_id,
            role,
            account,
        })
    }

    /// Parse and validate an ERC-8517 account path string.
    pub fn parse(path: &str) -> Result<Self, PqSeedError> {
        let bad = |reason: String| PqSeedError::InvalidPath {
            path: path.to_string(),
            reason,
        };
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() != 6 || parts[0] != "m" {
            return Err(bad(
                "expected m/5326/3600/<chain_id>/<role>/<account>".to_string()
            ));
        }
        let parse_seg = |segment: &str, name: &str| -> Result<u64, PqSeedError> {
            if segment.is_empty()
                || (segment.len() > 1 && segment.starts_with('0'))
                || !segment.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(bad(format!("invalid {name} segment {segment:?}")));
            }
            segment
                .parse::<u64>()
                .map_err(|_| bad(format!("{name} overflows u64")))
        };
        let purpose = parse_seg(parts[1], "purpose")?;
        if purpose != PQ_PURPOSE {
            return Err(bad(format!("purpose is {purpose}, expected {PQ_PURPOSE}")));
        }
        let coin_type = parse_seg(parts[2], "coin_type")?;
        if coin_type != COIN_TYPE {
            return Err(bad(format!(
                "coin_type is {coin_type}, expected {COIN_TYPE}"
            )));
        }
        let chain_id = parse_seg(parts[3], "chain_id")?;
        let role_raw = parse_seg(parts[4], "role")?;
        let account = parse_seg(parts[5], "account")?;
        validate_chain_id(chain_id)?;
        let role = PqRole::try_from(role_raw)?;
        validate_index(account)?;
        Ok(Self {
            chain_id,
            role,
            account,
        })
    }
}

impl fmt::Display for PqAccountPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "m/{PQ_PURPOSE}/{COIN_TYPE}/{}/{}/{}",
            self.chain_id,
            self.role.as_u64(),
            self.account
        )
    }
}

fn validate_chain_id(chain_id: u64) -> Result<(), PqSeedError> {
    if !(1..HARDENED_OFFSET).contains(&chain_id) {
        return Err(PqSeedError::ChainIdOutOfRange(chain_id));
    }
    Ok(())
}

fn validate_index(index: u64) -> Result<(), PqSeedError> {
    if index >= HARDENED_OFFSET {
        return Err(PqSeedError::IndexOutOfRange(index));
    }
    Ok(())
}

fn ext_key_from_hmac(hmac_key: &[u8], data: &[u8]) -> ExtendedKey {
    let mut mac = HmacSha512::new_from_slice(hmac_key).expect("HMAC takes any key length");
    mac.update(data);
    let digest = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    chain_code.copy_from_slice(&digest[32..]);
    ExtendedKey { key, chain_code }
}

/// ERC-8517 master extended key `master(seed)`.
///
/// Refuses a seed outside `16..=64` bytes.
pub fn master_ext_key(seed: &[u8]) -> Result<ExtendedKey, PqSeedError> {
    if !(MIN_SEED_BYTES..=MAX_SEED_BYTES).contains(&seed.len()) {
        return Err(PqSeedError::SeedLength(seed.len()));
    }
    Ok(ext_key_from_hmac(MASTER_KEY_DOMAIN, seed))
}

/// Hardened child extended key `child((key, chain_code), index)` for
/// `0 <= index < 2^31`.
pub fn child_ext_key(parent: &ExtendedKey, index: u64) -> Result<ExtendedKey, PqSeedError> {
    validate_index(index)?;
    let hardened = u32::try_from(index + HARDENED_OFFSET).expect("index < 2^31 fits u32");
    let mut data = [0u8; 1 + 32 + INDEX_OCTETS];
    data[0] = 0x00;
    data[1..33].copy_from_slice(&parent.key);
    data[33..].copy_from_slice(&hardened.to_be_bytes());
    Ok(ext_key_from_hmac(&parent.chain_code, &data))
}

/// Format and validate an ERC-8517 account path
/// `m/5326/3600/<chain_id>/<role>/<account>`.
pub fn account_path(chain_id: u64, role: PqRole, account: u64) -> Result<String, PqSeedError> {
    Ok(PqAccountPath::new(chain_id, role, account)?.to_string())
}

/// Derive the 32-byte ERC-8517 account seed at
/// `m/5326/3600/<chain_id>/<role>/<account>`.
pub fn account_seed(
    seed: &[u8],
    chain_id: u64,
    role: PqRole,
    account: u64,
) -> Result<[u8; 32], PqSeedError> {
    validate_chain_id(chain_id)?;
    validate_index(account)?;
    let mut node = master_ext_key(seed)?;
    for step in [PQ_PURPOSE, COIN_TYPE, chain_id, role.as_u64(), account] {
        node = child_ext_key(&node, step)?;
    }
    Ok(node.key)
}

/// Derive an account seed taking a raw numeric role, refusing unsupported
/// role values (`role > 1`).
pub fn account_seed_for_role(
    seed: &[u8],
    chain_id: u64,
    role: u64,
    account: u64,
) -> Result<[u8; 32], PqSeedError> {
    account_seed(seed, chain_id, PqRole::try_from(role)?, account)
}

fn hkdf_expand_32(account_seed: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::from_prk(account_seed).expect("32-byte PRK is valid for SHA-256");
    let mut out = [0u8; 32];
    hkdf.expand(info, &mut out)
        .expect("32-byte output fits HKDF-SHA256");
    out
}

/// Expand the leanXMSS signing key seed from an ERC-8517 `account_seed`:
/// `HKDF-Expand(account_seed, "leanXMSS key", 32)`.
pub fn xmss_seed(account_seed: &[u8; 32]) -> lean_xmss::Seed {
    hkdf_expand_32(account_seed, XMSS_SEED_INFO)
}

/// Expand a validator's VRF seed from an ERC-8517 `account_seed`:
/// `HKDF-Expand(account_seed, "VRF key", 32)`.
///
/// Builders have no VRF tree and do not derive a VRF seed.
pub fn vrf_seed(account_seed: &[u8; 32]) -> lean_vrf::VrfSeed {
    hkdf_expand_32(account_seed, VRF_SEED_INFO)
}

/// Expand the seed(s) appropriate to `role`: `(xmss_seed, Some(vrf_seed))` for
/// a validator, `(xmss_seed, None)` for a builder.
pub fn seeds_for_role(
    account_seed: &[u8; 32],
    role: PqRole,
) -> (lean_xmss::Seed, Option<lean_vrf::VrfSeed>) {
    let xmss = xmss_seed(account_seed);
    let vrf = match role {
        PqRole::Validator => Some(vrf_seed(account_seed)),
        PqRole::Builder => None,
    };
    (xmss, vrf)
}

/// A validator's or builder's leanXMSS key from its `account_seed`, over the
/// leaf indices `leaves` (both ends included): the range a network's keys are
/// built over, which its genesis tooling publishes. Hashes every one-time key
/// of the range on the calling thread.
pub fn xmss_key(
    account_seed: &[u8; 32],
    leaves: RangeInclusive<u64>,
) -> Result<lean_xmss::SecretKey, lean_xmss::LeanXmssError> {
    lean_xmss::SecretKey::pruned(&xmss_seed(account_seed), leaves)
}

/// The public parameter of `account_seed`'s leanXMSS key over `leaves`: the
/// second half of its public key, which finds its registry entry and checks a
/// keystore's public key without building the tree.
pub fn xmss_public_param(
    account_seed: &[u8; 32],
    leaves: &RangeInclusive<u32>,
) -> [u8; lean_xmss::PUBLIC_PARAM_SIZE] {
    lean_xmss::public_param(&xmss_seed(account_seed), leaves)
}

/// A validator's VRF tree from its `account_seed`, over `slots` (both ends
/// included).
pub fn vrf_key(
    account_seed: &[u8; 32],
    slots: RangeInclusive<u64>,
) -> Result<lean_vrf::VrfKey, lean_vrf::LeanVrfError> {
    lean_vrf::VrfKey::pruned(vrf_seed(account_seed), slots)
}

/// The 64-byte BIP-39 seed of `mnemonic` with `passphrase`: PBKDF2-HMAC-SHA512
/// over 2048 iterations, password NFKD-normalized `mnemonic` (whitespace
/// collapsed to single ASCII spaces), salt `"mnemonic"` followed by
/// NFKD-normalized `passphrase`.
pub fn bip39_seed_with_passphrase(mnemonic: &str, passphrase: &str) -> [u8; 64] {
    let normalized_mnemonic: String = mnemonic.nfkd().collect();
    let words: Vec<&str> = normalized_mnemonic.split_whitespace().collect();
    let password = words.join(" ");

    let normalized_passphrase: String = passphrase.nfkd().collect();
    let mut salt = String::with_capacity("mnemonic".len() + normalized_passphrase.len());
    salt.push_str("mnemonic");
    salt.push_str(&normalized_passphrase);

    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<Sha512>(password.as_bytes(), salt.as_bytes(), 2048, &mut seed);
    seed
}

/// The 64-byte BIP-39 seed of `mnemonic` with an empty passphrase.
pub fn bip39_seed(mnemonic: &str) -> [u8; 64] {
    bip39_seed_with_passphrase(mnemonic, "")
}

/// Network-scoped fingerprint naming a mnemonic's precomputed `.bin` / `.vrf`
/// key files on `chain_id`, without extension: the first 8 bytes of
/// `sha256("leanxmss-erc8517-keys" || chain_id_be8 || seed)` in hex.
///
/// Including `chain_id` ensures two networks never share a precomputed key
/// file name for the same mnemonic.
pub fn genesis_key_file_name(seed: &[u8; 64], chain_id: u64) -> Result<String, PqSeedError> {
    validate_chain_id(chain_id)?;
    let mut hasher = Sha256::new();
    hasher.update(b"leanxmss-erc8517-keys");
    hasher.update(chain_id.to_be_bytes());
    hasher.update(seed);
    let digest = hasher.finalize();
    Ok(digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(text: &str) -> [u8; 32] {
        hex::decode(text.trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap()
    }

    const ERC_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    const KURTOSIS_MNEMONIC: &str = "giant issue aisle success illegal bike spike question tent \
                                     bar rely arctic volcano long crawl hungry vocal artwork \
                                     sniff fantasy very lucky have athlete";

    /// Reproduces all five ERC-8517 test vectors, including master extended
    /// keys, builder role (no VRF seed), Hoodi chain ID, and the largest
    /// admissible chain ID and account (`2^31 - 1`).
    #[test]
    fn erc8517_test_vectors() {
        let seed = bip39_seed_with_passphrase(ERC_MNEMONIC, "TREZOR");
        assert_eq!(
            hex::encode(seed),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553\
             1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
        let master = master_ext_key(&seed).unwrap();
        assert_eq!(
            master.key,
            hex32("677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce")
        );
        assert_eq!(
            master.chain_code,
            hex32("608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce")
        );

        // Test Case 0: Mainnet, validator, account 0.
        assert_eq!(
            account_path(1, PqRole::Validator, 0).unwrap(),
            "m/5326/3600/1/0/0"
        );
        let acc0 = account_seed(&seed, 1, PqRole::Validator, 0).unwrap();
        assert_eq!(
            acc0,
            hex32("78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1")
        );
        assert_eq!(
            xmss_seed(&acc0),
            hex32("aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e")
        );
        assert_eq!(
            vrf_seed(&acc0),
            hex32("e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42")
        );

        // Test Case 1: Mainnet, validator, account 1.
        assert_eq!(
            account_path(1, PqRole::Validator, 1).unwrap(),
            "m/5326/3600/1/0/1"
        );
        let acc1 = account_seed(&seed, 1, PqRole::Validator, 1).unwrap();
        assert_eq!(
            acc1,
            hex32("6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1")
        );
        assert_eq!(
            xmss_seed(&acc1),
            hex32("635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb")
        );
        assert_eq!(
            vrf_seed(&acc1),
            hex32("8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b")
        );

        // Test Case 2: Mainnet, builder, account 0 (no VRF seed).
        assert_eq!(
            account_path(1, PqRole::Builder, 0).unwrap(),
            "m/5326/3600/1/1/0"
        );
        let builder0 = account_seed(&seed, 1, PqRole::Builder, 0).unwrap();
        assert_eq!(
            builder0,
            hex32("c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6")
        );
        let (builder_xmss, builder_vrf) = seeds_for_role(&builder0, PqRole::Builder);
        assert_eq!(
            builder_xmss,
            hex32("00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203")
        );
        assert!(builder_vrf.is_none());

        // Test Case 3: Hoodi (chain_id 560048), validator, account 0.
        assert_eq!(
            account_path(560_048, PqRole::Validator, 0).unwrap(),
            "m/5326/3600/560048/0/0"
        );
        let hoodi0 = account_seed(&seed, 560_048, PqRole::Validator, 0).unwrap();
        assert_eq!(
            hoodi0,
            hex32("0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029")
        );
        assert_eq!(
            xmss_seed(&hoodi0),
            hex32("0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea")
        );
        assert_eq!(
            vrf_seed(&hoodi0),
            hex32("170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53")
        );

        // Test Case 4: 32-byte raw seed, largest chain ID and account (2^31 - 1).
        let raw_seed = hex32("3141592653589793238462643383279502884197169399375105820974944592");
        let raw_master = master_ext_key(&raw_seed).unwrap();
        assert_eq!(
            raw_master.key,
            hex32("4c6871abf495324e1cc4cf7822d24dcfca7e268cd86fb81c79447a3bfe33d433")
        );
        assert_eq!(
            raw_master.chain_code,
            hex32("3f1a9d39e9ecb890cc8f41786055e60eef457d02d00c3f330379057556eb5965")
        );
        let max_id = 2_147_483_647;
        assert_eq!(
            account_path(max_id, PqRole::Validator, max_id).unwrap(),
            "m/5326/3600/2147483647/0/2147483647"
        );
        let max_acc = account_seed(&raw_seed, max_id, PqRole::Validator, max_id).unwrap();
        assert_eq!(
            max_acc,
            hex32("467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6")
        );
        assert_eq!(
            xmss_seed(&max_acc),
            hex32("3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6")
        );
        assert_eq!(
            vrf_seed(&max_acc),
            hex32("44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6")
        );
    }

    /// Reproduces the `pq-devnet-2` spec check values: default ethereum-package
    /// mnemonic, empty passphrase, chain ID `3151908`, validator role, accounts
    /// `0` and `1`.
    #[test]
    fn pq_devnet_2_check_values() {
        let seed = bip39_seed(KURTOSIS_MNEMONIC);
        let chain_id = 3_151_908;

        let acc0 = account_seed(&seed, chain_id, PqRole::Validator, 0).unwrap();
        assert_eq!(
            account_path(chain_id, PqRole::Validator, 0).unwrap(),
            "m/5326/3600/3151908/0/0"
        );
        assert_eq!(
            acc0,
            hex32("55fbb215782cdb01ef92bcbdea7b437a5515b505513175c63c89155c75204f8e")
        );
        assert_eq!(
            xmss_seed(&acc0),
            hex32("b4d657dc50d99079133fae51fcc31fad26ec6b0c015fa5935996a3cebe3f92ce")
        );
        assert_eq!(
            vrf_seed(&acc0),
            hex32("8f08bcd86f555c7254b14cb2f9b35afaea02a09eb79e7c60b59d11ec9f5ca9fa")
        );

        let acc1 = account_seed(&seed, chain_id, PqRole::Validator, 1).unwrap();
        assert_eq!(
            account_path(chain_id, PqRole::Validator, 1).unwrap(),
            "m/5326/3600/3151908/0/1"
        );
        assert_eq!(
            acc1,
            hex32("fd3783c0cad0af04cbca453c255fae510bb581569e125798d321be01fb45de13")
        );
        assert_eq!(
            xmss_seed(&acc1),
            hex32("b6903608efa51df64db66792d6000d31fc2d5b95e1f7ed53a8dc203bc1838cb1")
        );
        assert_eq!(
            vrf_seed(&acc1),
            hex32("7982f43ebd688c15a05996ac701abbf8968821a2753ec5d66f30b68971d2292d")
        );
    }

    #[test]
    fn refuses_out_of_range_inputs() {
        assert_eq!(
            master_ext_key(&[0u8; 15]).unwrap_err(),
            PqSeedError::SeedLength(15)
        );
        assert!(master_ext_key(&[0u8; 16]).is_ok());
        assert!(master_ext_key(&[0u8; 64]).is_ok());
        assert_eq!(
            master_ext_key(&[0u8; 65]).unwrap_err(),
            PqSeedError::SeedLength(65)
        );

        let seed = [0u8; 32];
        assert_eq!(
            account_seed(&seed, 0, PqRole::Validator, 0).unwrap_err(),
            PqSeedError::ChainIdOutOfRange(0)
        );
        assert_eq!(
            account_seed(&seed, HARDENED_OFFSET, PqRole::Validator, 0).unwrap_err(),
            PqSeedError::ChainIdOutOfRange(HARDENED_OFFSET)
        );
        assert_eq!(
            account_seed(&seed, u64::MAX, PqRole::Validator, 0).unwrap_err(),
            PqSeedError::ChainIdOutOfRange(u64::MAX)
        );
        assert_eq!(
            account_seed_for_role(&seed, 1, 2, 0).unwrap_err(),
            PqSeedError::UnsupportedRole(2)
        );
        assert_eq!(
            account_seed(&seed, 1, PqRole::Validator, HARDENED_OFFSET).unwrap_err(),
            PqSeedError::IndexOutOfRange(HARDENED_OFFSET)
        );
        let master = master_ext_key(&seed).unwrap();
        assert_eq!(
            child_ext_key(&master, HARDENED_OFFSET).unwrap_err(),
            PqSeedError::IndexOutOfRange(HARDENED_OFFSET)
        );
    }

    #[test]
    fn parses_and_separates_paths_and_key_file_names_by_chain_id() {
        let parsed = PqAccountPath::parse("m/5326/3600/3151908/0/42").unwrap();
        assert_eq!(
            parsed,
            PqAccountPath {
                chain_id: 3_151_908,
                role: PqRole::Validator,
                account: 42,
            }
        );
        assert_eq!(parsed.to_string(), "m/5326/3600/3151908/0/42");
        for bad in [
            "",
            "m/12381/3600/0/0/0",
            "m/5326/3600/0/0/0",
            "m/5326/3600/2147483648/0/0",
            "m/5326/3600/1/2/0",
            "m/5326/3600/1/0/2147483648",
            "m/5326/3600/01/0/0",
            "m/5326/3600/1/0/0'",
        ] {
            assert!(PqAccountPath::parse(bad).is_err(), "{bad}");
        }

        let seed = bip39_seed(KURTOSIS_MNEMONIC);
        let mainnet_name = genesis_key_file_name(&seed, 1).unwrap();
        let devnet_name = genesis_key_file_name(&seed, 3_151_908).unwrap();
        assert_eq!(mainnet_name.len(), 16);
        assert_eq!(devnet_name.len(), 16);
        assert_ne!(mainnet_name, devnet_name);
        assert!(genesis_key_file_name(&seed, 0).is_err());
        assert!(genesis_key_file_name(&seed, HARDENED_OFFSET).is_err());
    }
}
