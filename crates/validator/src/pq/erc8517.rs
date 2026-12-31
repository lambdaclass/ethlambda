//! ERC-8517's account seeds: the leanXMSS and VRF seeds a validator's
//! post-quantum keys derive from, and the derivation path that names the
//! account.
//!
//! An ERC-8519 keystore holds the 32-byte account seed, never the two seeds
//! below it, so this client expands them itself: HKDF-Expand with SHA-256
//! (RFC 5869) on the account seed as the pseudorandom key, with the info
//! strings `"leanXMSS key"` and `"VRF key"`. Both are one HMAC block long, so
//! the expansion is `HMAC-SHA256(account_seed, info || 0x01)`.
//!
//! The tree above the account seed (from a BIP-39 seed through the hardened
//! path) is the key generator's business, not this client's: it never holds
//! the mnemonic.

use std::fmt;
use std::str::FromStr;

use hmac::{Hmac, Mac as _};
use zeroize::Zeroizing;

/// The path's purpose level.
pub const PURPOSE: u64 = 5326;
/// The path's coin type level.
pub const COIN_TYPE: u64 = 3600;
/// Every level is hardened, so an index is below this.
const HARDENED_OFFSET: u64 = 1 << 31;

const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";
const VRF_SEED_INFO: &[u8] = b"VRF key";

/// An account seed: what an ERC-8519 keystore encrypts.
pub type AccountSeed = [u8; 32];

/// The role level of an account path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// A validator: a leanXMSS key and a VRF key.
    Validator,
    /// A builder: a leanXMSS key only.
    Builder,
}

impl Role {
    /// The name the key generator writes in its file names.
    pub fn name(self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::Builder => "builder",
        }
    }

    /// Its level in a path, and its number in a keystore.
    pub fn level(self) -> u64 {
        match self {
            Self::Validator => 0,
            Self::Builder => 1,
        }
    }
}

/// `m/5326/3600/<chain_id>/<role>/<account>/<generation>`, every level
/// hardened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountPath {
    pub chain_id: u64,
    pub role: Role,
    pub account: u64,
    /// 0 for an account's first keys, one more for each rotation. `None` for a
    /// path of the five levels ERC-8517 had before it derived rotated keys,
    /// which keystores of the ERC-8519 formats of that time carry.
    pub generation: Option<u64>,
}

impl fmt::Display for AccountPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "m/{PURPOSE}/{COIN_TYPE}/{}/{}/{}",
            self.chain_id,
            self.role.level(),
            self.account
        )?;
        self.generation
            .map_or(Ok(()), |generation| write!(f, "/{generation}"))
    }
}

impl FromStr for AccountPath {
    type Err = String;

    /// Reads the path the way the key generator writes it: six decimal levels
    /// after `m`, or the earlier five with no generation, without the hardened
    /// marker. The chain ID must be in `[1, 2^31)`, the account and the
    /// generation below `2^31`, and the role one ERC-8517 defines.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = |why: &str| format!("path {text:?} is not an ERC-8517 account path: {why}");
        let mut levels = text.split('/');
        if levels.next() != Some("m") {
            return Err(bad("it does not start at m"));
        }
        let numbers = levels
            .map(|level| {
                // `parse` alone would take a leading `+`.
                level
                    .parse::<u64>()
                    .ok()
                    .filter(|_| level.bytes().all(|byte| byte.is_ascii_digit()))
                    .ok_or_else(|| bad("a level is not a number"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (levels, generation) = match numbers[..] {
            [.., generation] if numbers.len() == 6 => (&numbers[..5], Some(generation)),
            _ => (&numbers[..], None),
        };
        let &[purpose, coin_type, chain_id, role, account] = levels else {
            return Err(bad("it does not have five or six levels"));
        };
        if purpose != PURPOSE || coin_type != COIN_TYPE {
            return Err(bad("its purpose and coin type are not 5326/3600"));
        }
        if !(1..HARDENED_OFFSET).contains(&chain_id) {
            return Err(bad("its chain ID is outside [1, 2^31)"));
        }
        if account >= HARDENED_OFFSET {
            return Err(bad("its account is not below 2^31"));
        }
        if generation.is_some_and(|generation| generation >= HARDENED_OFFSET) {
            return Err(bad("its generation is not below 2^31"));
        }
        let role = match role {
            0 => Role::Validator,
            1 => Role::Builder,
            _ => return Err(bad("its role is neither validator (0) nor builder (1)")),
        };
        Ok(Self {
            chain_id,
            role,
            account,
            generation,
        })
    }
}

/// The leanXMSS key seed of an account.
pub fn xmss_seed(account_seed: &AccountSeed) -> Zeroizing<[u8; 32]> {
    expand(account_seed, XMSS_SEED_INFO)
}

/// The VRF key seed of an account. Only validators use one.
pub fn vrf_seed(account_seed: &AccountSeed) -> Zeroizing<[u8; 32]> {
    expand(account_seed, VRF_SEED_INFO)
}

/// HKDF-Expand(SHA-256) of 32 bytes: one block, `T(1)`.
fn expand(prk: &AccountSeed, info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac =
        <Hmac<sha2::Sha256>>::new_from_slice(prk).expect("HMAC takes a key of any length");
    mac.update(info);
    mac.update(&[0x01]);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes32(text: &str) -> [u8; 32] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    /// ERC-8517's test cases 0 to 5: account seeds, with the leanXMSS and VRF
    /// seeds they expand to. Case 2 is a builder's, which has no VRF.
    #[test]
    fn seeds_expand_as_the_known_answers() {
        let vectors = [
            (
                "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee",
                "ba3b36677abd2e43ea745ce0e5edb213f30ed7d9e57d12af13108bfca66f4143",
                Some("e1519a65ee50baa9d450c011348cc35676a172de941b5f38b627e104001ede12"),
            ),
            (
                "608358cb660b25413ae950b20d1b48a247e48b4639cb367d9d7e0864949217ac",
                "c8d90e161986b65ba4006bde8028cdb6d6e4a48fa7d5deaea918a41024d93da4",
                Some("0456e2076e24bd7881540204d23594b8531e75fdbcd63e03013b56b90efc3149"),
            ),
            (
                "470b58a1f4c83393bb23a1624580572e97498ee71db90638020242ba5e32dfb8",
                "52789e0af71ff8a311bb238c676102c07041405c3459462593751183b1914791",
                None,
            ),
            (
                "18a45e80de0890e3fd960d7c292d99d1f1e47c2f718ca3519a3882765a58374e",
                "77b9c9d51131b2838a1925b1a96b13a8d4365ab2d7422d2ce09cad8b0164101a",
                Some("895afc24e4eb57281c848149244f667446b10ad73f327e0eb5e60471563b4fed"),
            ),
            (
                "ee80d82949019113c4bac1dc6179d02ab0dcf2c2a57cf22a7e34af531d97097e",
                "a25e5720b4f13345f1dff03ef8ecb7498fe88160f0789260a253b24464345d24",
                Some("835f93ded2fcbf3503f479e018dcaa9a0746e637696a2c2b9530131665701239"),
            ),
            (
                "43068227ffb4a0eccf2aa741137bcfce1def34d269be0061751daabdf7e4572e",
                "8d256532b45f1ce581becdb15f4f91c2044bc79d2414d8a0326bdc337c4c51cc",
                Some("b233521492f5a56d01591f0b6ed089747049dd5eee459c581a55858051ee273d"),
            ),
        ];
        for (account, xmss, vrf) in vectors {
            let account = bytes32(account);
            assert_eq!(*xmss_seed(&account), bytes32(xmss), "{account:x?}");
            if let Some(vrf) = vrf {
                assert_eq!(*vrf_seed(&account), bytes32(vrf), "{account:x?}");
            }
        }
    }

    #[test]
    fn a_path_round_trips_and_names_its_levels() {
        for (text, chain_id, role, account) in [
            ("m/5326/3600/1/0/0", 1, Role::Validator, 0),
            ("m/5326/3600/3151908/0/7", 3_151_908, Role::Validator, 7),
            ("m/5326/3600/560048/1/3", 560_048, Role::Builder, 3),
            (
                "m/5326/3600/2147483647/0/2147483647",
                2_147_483_647,
                Role::Validator,
                2_147_483_647,
            ),
        ] {
            let path: AccountPath = text.parse().unwrap();
            assert_eq!(
                path,
                AccountPath {
                    chain_id,
                    role,
                    account,
                    generation: None,
                }
            );
            assert_eq!(path.to_string(), text);
        }
        for (text, account, generation) in [
            ("m/5326/3600/1/0/0/0", 0, 0),
            ("m/5326/3600/1/0/4/2", 4, 2),
            (
                "m/5326/3600/2147483647/0/2147483647/2147483647",
                2_147_483_647,
                2_147_483_647,
            ),
        ] {
            let path: AccountPath = text.parse().unwrap();
            assert_eq!((path.account, path.generation), (account, Some(generation)));
            assert_eq!(path.to_string(), text);
        }
    }

    #[test]
    fn a_path_outside_erc_8517_is_refused() {
        for text in [
            "",
            "m",
            "5326/3600/1/0/0",
            "m/5326/3600/1/0",
            "m/5326/3600/1/0/0/0/0",
            "m/5326/3600/1/0/0/2147483648",
            "m/12381/3600/1/0/0",
            "m/5326/60/1/0/0",
            "m/5326/3600/0/0/0",
            "m/5326/3600/2147483648/0/0",
            "m/5326/3600/1/2/0",
            "m/5326/3600/1/0/2147483648",
            "m/5326/3600/1/0/x",
            "m/5326/3600/1/0/+1",
            "m/5326'/3600'/1'/0'/0'",
        ] {
            assert!(text.parse::<AccountPath>().is_err(), "{text:?}");
        }
    }
}
