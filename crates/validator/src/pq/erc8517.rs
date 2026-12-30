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

/// `m/5326/3600/<chain_id>/<role>/<account>`, every level hardened, and the
/// `/<generation>` of a rotated key that ethereum/ERCs #2454 appends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountPath {
    pub chain_id: u64,
    pub role: Role,
    pub account: u64,
    /// `None` for a path of the five levels ERC-8517 has without #2454.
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

    /// Reads the path the way the key generator writes it: five decimal
    /// levels after `m`, or six with a generation, without the hardened marker. The chain ID must be in
    /// `[1, 2^31)`, the account below `2^31`, and the role one ERC-8517
    /// defines.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = |why: &str| format!("path {text:?} is not an ERC-8517 account path: {why}");
        let mut levels = text.split('/');
        if levels.next() != Some("m") {
            return Err(bad("it does not start at m"));
        }
        let numbers = levels
            .map(|level| {
                level
                    .parse::<u64>()
                    .map_err(|_| bad("a level is not a number"))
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

    /// eth2-val-tools' ERC-8517 vectors: account seeds of the BIP-39 test
    /// mnemonic and of a raw seed, with the leanXMSS and VRF seeds they
    /// expand to.
    #[test]
    fn seeds_expand_as_the_known_answers() {
        let vectors = [
            (
                "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1",
                "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
                Some("e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"),
            ),
            (
                "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1",
                "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb",
                Some("8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b"),
            ),
            (
                "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6",
                "00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203",
                None,
            ),
            (
                "0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029",
                "0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea",
                Some("170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53"),
            ),
            (
                "467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6",
                "3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6",
                Some("44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6"),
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
        let rotated: AccountPath = "m/5326/3600/1/0/4/2".parse().unwrap();
        assert_eq!((rotated.account, rotated.generation), (4, Some(2)));
        assert_eq!(rotated.to_string(), "m/5326/3600/1/0/4/2");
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
            "m/5326'/3600'/1'/0'/0'",
        ] {
            assert!(text.parse::<AccountPath>().is_err(), "{text:?}");
        }
    }
}
