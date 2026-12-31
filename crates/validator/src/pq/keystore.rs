//! ERC-8519 keystores (version 5): the password-encrypted ERC-8517 account
//! seed of a leanXMSS key, beside the key's 40-byte public key and its
//! derivation path.
//!
//! The layout of EIP-2335 with three differences, each of which makes a
//! version 5 file undecryptable by an EIP-2335 reader and the other way
//! round: the KDF derives 64 bytes, not 32; the cipher is AES-256-CTR under
//! the first 32 of them, not AES-128-CTR under 16; and the checksum covers
//! more than the ciphertext. The password is encoded as EIP-2335's is.
//!
//! # Four checksums
//!
//! The ERC's current checksum (ethereum/ERCs `6604c3ba0`) covers the IV, the
//! ciphertext, the public key, a validator's VRF root, the network and the
//! role ([`Identity`]), and how many leaves and slots the trees are over
//! ([`LogLifetimes`]). Keys made before it are still in use, so the checksum
//! says which format a keystore is of:
//!
//! 1. the current one, tried first on a keystore with a network and role;
//! 2. ethereum/ERCs #2446's, the same without the lifetimes, and only on a
//!    keystore with neither lifetime field;
//! 3. for a keystore with none of these fields, an earlier draft's, over the
//!    ciphertext and the public key (eth2-val-tools' `pq-keys` writes it), or
//! 4. over the ciphertext alone (the first devnets' keys).
//!
//! The last three are read with a warning: they do not protect the fields they
//! lack, nor, in the last case, the public key. Each checksum is over a number
//! of bytes no other is, so no keystore matches two of them, and taking a
//! keystore's fields out, or putting some in, never turns it into one of
//! another format: a shortened key whose lifetimes are taken out is a wrong
//! password, not a full key.
//!
//! # What a password proves
//!
//! That whoever wrote the keystore knew it, not that the public key or the VRF
//! root is the seed's. They are of trees over the ranges the lifetimes give,
//! or, in the earlier formats, over the ranges the key files name, which no
//! such keystore records. [`super::keys`] checks both, once it knows the range.

use serde::{Deserialize, Serialize};
use tracing::warn;
use zeroize::Zeroizing;

use ethlambda_types::beacon::constants::{VRF_ROOT_SIZE, XMSS_PUBLIC_KEY_SIZE};
use ethlambda_types::beacon::primitives::{VrfRoot, XmssPubkey};

use super::erc8517::{AccountPath, AccountSeed, Role};
use super::key_files::LEANVM_RELEASE;
use super::level_caches::last_index;
use crate::error::{Error, Result};
use crate::keys::keystore::{derive_pbkdf2, derive_scrypt, normalize_password};

/// The keystore version ERC-8519 defines.
pub const VERSION: u64 = 5;
/// The signature scheme of the keys an ERC-8519 keystore holds.
pub const SCHEME: &str = "leanxmss";
/// The only cipher ERC-8519 defines.
const CIPHER: &str = "aes-256-ctr";
/// The key derivation output: 32 bytes of cipher key, then 32 of checksum key.
const DERIVED_KEY_BYTES: usize = 64;
const CIPHER_KEY_BYTES: usize = 32;
/// The height of both trees, and so the log lifetime of a full one.
const FULL_LOG_LIFETIME: u8 = 32;
/// The chain IDs of mainnet, Holesky, Hoodi and Sepolia. The ERC has shortened
/// keys on development networks only, so these take none whatever the flags.
const PUBLIC_CHAIN_IDS: [u64; 4] = [1, 17_000, 560_048, 11_155_111];
/// The bytes of a public key leanVM 0.23 made, which this client cannot use.
const LEANVM_0_23_PUBKEY_BYTES: usize = 32;

/// One of the keystore's three crypto modules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Module {
    pub function: String,
    #[serde(default)]
    pub params: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Crypto {
    pub kdf: Module,
    pub checksum: Module,
    pub cipher: Module,
}

/// An ERC-8519 keystore, as its JSON file holds it, in that file's field
/// order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Erc8519Keystore {
    pub crypto: Crypto,
    #[serde(default)]
    pub description: String,
    pub scheme: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub chain_id: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub role: Option<u64>,
    /// The base-2 logarithm of how many leaves the leanXMSS tree is over; 32
    /// when absent.
    #[serde(
        default,
        deserialize_with = "xmss_log_lifetime",
        skip_serializing_if = "Option::is_none"
    )]
    pub xmss_log_lifetime: Option<u8>,
    /// The same of the slots of a validator's VRF tree.
    #[serde(
        default,
        deserialize_with = "vrf_log_lifetime",
        skip_serializing_if = "Option::is_none"
    )]
    pub vrf_log_lifetime: Option<u8>,
    /// The leanXMSS public key, hex, with or without `0x`.
    pub pubkey: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub vrf_root: Option<String>,
    /// The ERC-8517 path, or the empty string when it is unknown.
    pub path: String,
    #[serde(default)]
    pub uuid: String,
    pub version: u64,
}

/// A field that is there: a `null` is refused, not read as an absent one.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn xmss_log_lifetime<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u8>, D::Error> {
    log_lifetime(deserializer, "xmss_log_lifetime")
}

fn vrf_log_lifetime<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u8>, D::Error> {
    log_lifetime(deserializer, "vrf_log_lifetime")
}

/// A log lifetime that is there: a JSON number whose exact value is an integer
/// from 0 to 32, however it is written.
fn log_lifetime<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
    field: &str,
) -> std::result::Result<Option<u8>, D::Error> {
    // From the digits, since the nearest float to 31.9999999999999999 is 32.
    let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
    exact_integer(raw.get())
        .filter(|value| *value <= FULL_LOG_LIFETIME)
        .map(Some)
        .ok_or_else(|| {
            serde::de::Error::custom(format!(
                "{field} is {}, not an integer from 0 to {FULL_LOG_LIFETIME}",
                raw.get()
            ))
        })
}

/// The value of a JSON number if it is an integer below 100; `None` for every
/// other JSON value.
fn exact_integer(json: &str) -> Option<u8> {
    let (mantissa, exponent) = json.split_once(['e', 'E']).unwrap_or((json, "0"));
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{}{fraction}", integer.strip_prefix('-').unwrap_or(integer));
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let significant = digits.trim_end_matches('0');
    if significant.is_empty() {
        return Some(0);
    }
    // The value is `significant * 10^exponent`, and `significant` ends in no
    // zero, so a negative exponent leaves a fraction.
    let shift = (digits.len() - significant.len()) as i64 - fraction.len() as i64;
    let exponent = exponent.parse::<i64>().ok()?.checked_add(shift)?;
    let significant = significant.trim_start_matches('0').parse::<u8>().ok()?;
    match exponent {
        _ if integer.starts_with('-') => None,
        0 => Some(significant),
        1 => significant.checked_mul(10),
        _ => None,
    }
}

/// How many leaves and slots a key's trees are over, as base-2 logarithms: each
/// is over the first of them, `0..=2^b - 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogLifetimes {
    pub xmss: u8,
    /// A validator's; a builder has no VRF tree.
    pub vrf: Option<u8>,
}

impl LogLifetimes {
    pub fn leaves(self) -> std::ops::RangeInclusive<u32> {
        0..=last_index(self.xmss)
    }

    pub fn slots(self) -> Option<std::ops::RangeInclusive<u32>> {
        self.vrf.map(|vrf| 0..=last_index(vrf))
    }

    /// The end of the checksum's pre-image, after [`Identity::to_bytes`].
    fn to_bytes(self) -> Vec<u8> {
        [Some(self.xmss), self.vrf]
            .into_iter()
            .flatten()
            .flat_map(|lifetime| u32::from(lifetime).to_be_bytes())
            .collect()
    }

    /// The field that makes the key a shortened one, and its value.
    fn shortened(self) -> Option<(&'static str, u8)> {
        [
            ("xmss_log_lifetime", Some(self.xmss)),
            ("vrf_log_lifetime", self.vrf),
        ]
        .into_iter()
        .filter_map(|(field, lifetime)| Some((field, lifetime?)))
        .find(|(_, lifetime)| *lifetime < FULL_LOG_LIFETIME)
    }
}

/// What the caller of [`Erc8519Keystore::decrypt`] knows of the key from
/// elsewhere.
#[derive(Debug, Clone, Copy)]
pub struct Expected {
    /// The network's `DEPOSIT_CHAIN_ID`. With none the caller checks the
    /// network itself ([`check_chain_id`]), before the key signs.
    pub chain_id: Option<u64>,
    pub role: Role,
    /// `--allow-devnet-pruning`: whether a key over fewer than all `2^32`
    /// leaves or slots may be used.
    pub allow_pruned: bool,
}

/// A keystore its password opened.
#[derive(Debug)]
pub struct Opened {
    pub seed: Zeroizing<AccountSeed>,
    /// `None` for a keystore of an earlier format, which records none: its key
    /// is over the ranges its key files name, or a full one without them.
    pub lifetimes: Option<LogLifetimes>,
}

/// What a keystore's checksum says the key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// The network's `DEPOSIT_CHAIN_ID`.
    pub chain_id: u64,
    pub role: Role,
    /// The root of a validator's VRF tree; a builder has none.
    pub vrf_root: Option<VrfRoot>,
}

impl Identity {
    /// Its part of the checksum's pre-image, after the public key.
    fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VRF_ROOT_SIZE + 8);
        out.extend(self.vrf_root.iter().flat_map(|root| root.0));
        for number in [self.chain_id, self.role.level()] {
            let number = u32::try_from(number).expect("below 2^31");
            out.extend(number.to_be_bytes());
        }
        out
    }
}

/// The KDF of a keystore [`Erc8519Keystore::encrypt`] builds.
#[derive(Debug, Clone)]
pub enum Kdf {
    Pbkdf2 {
        salt: Vec<u8>,
        iterations: u32,
    },
    Scrypt {
        salt: Vec<u8>,
        n: u64,
        r: u32,
        p: u32,
    },
}

/// Whether `json` is a leanXMSS keystore of any release, judged by its
/// `scheme` alone: what a directory scan reads to tell one from an EIP-2335
/// keystore before parsing it as either, so a leanXMSS keystore this client
/// cannot use is refused by name rather than skipped or read as a BLS one.
pub fn is_leanxmss(json: &str) -> bool {
    #[derive(Deserialize)]
    struct Scheme {
        #[serde(default)]
        scheme: String,
    }
    serde_json::from_str::<Scheme>(json).is_ok_and(|parsed| parsed.scheme == SCHEME)
}

impl Erc8519Keystore {
    /// Parse a keystore, refusing what is not an ERC-8519 leanXMSS keystore
    /// of this client's keys: another version or scheme, a public key that is
    /// not 40 bytes (leanVM 0.23's were 32), or a path outside ERC-8517.
    /// `source` names where it came from in errors.
    pub fn from_json(json: &str, source: &str) -> Result<Self> {
        let keystore: Self = serde_json::from_str(json).map_err(|err| Error::Keystore {
            path: source.to_string(),
            reason: format!("not an ERC-8519 keystore: {err}"),
        })?;
        let refuse = |reason: String| Error::Keystore {
            path: source.to_string(),
            reason,
        };
        if keystore.version != VERSION {
            return Err(refuse(format!(
                "unsupported keystore version {}, a leanXMSS keystore is version {VERSION}",
                keystore.version
            )));
        }
        if keystore.scheme != SCHEME {
            return Err(refuse(format!("unknown scheme {:?}", keystore.scheme)));
        }
        let pubkey =
            decode_hex(&keystore.pubkey).map_err(|err| refuse(format!("pubkey: {err}")))?;
        match pubkey.len() {
            XMSS_PUBLIC_KEY_SIZE => {}
            LEANVM_0_23_PUBKEY_BYTES => {
                return Err(refuse(format!(
                    "its pubkey is 32 bytes, a key of leanVM 0.23; this client signs with the \
                     40-byte keys of leanVM {LEANVM_RELEASE}: make the keys again with a pq-keys \
                     of that release"
                )));
            }
            other => {
                return Err(refuse(format!(
                    "its pubkey is {other} bytes, a leanXMSS key is {XMSS_PUBLIC_KEY_SIZE}"
                )));
            }
        }
        keystore.account_path().map_err(refuse)?;
        keystore.identity().map_err(refuse)?;
        Ok(keystore)
    }

    /// The JSON file's content.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a keystore serializes")
    }

    /// The public key the keystore names.
    pub fn xmss_pubkey(&self) -> XmssPubkey {
        let bytes = decode_hex(&self.pubkey).unwrap_or_default();
        XmssPubkey(bytes.try_into().unwrap_or([0; XMSS_PUBLIC_KEY_SIZE]))
    }

    /// The ERC-8517 path the keystore names, or `None` when it says its path is
    /// unknown.
    pub fn account_path(&self) -> std::result::Result<Option<AccountPath>, String> {
        if self.path.is_empty() {
            return Ok(None);
        }
        self.path.parse().map(Some)
    }

    /// The network, role and VRF root the keystore records, or `None` for one
    /// of an earlier draft, which records none of them. Protected by the
    /// password only once [`Self::decrypt`] accepted it.
    pub fn identity(&self) -> std::result::Result<Option<Identity>, String> {
        let (chain_id, role) = match (self.chain_id, self.role) {
            (None, None) if self.vrf_root.is_none() && !self.names_a_lifetime() => {
                return Ok(None);
            }
            (Some(chain_id), Some(role)) => (chain_id, role),
            _ => return Err("it needs both a chain_id and a role".to_string()),
        };
        if !(1..1 << 31).contains(&chain_id) {
            return Err(format!("its chain_id {chain_id} is outside [1, 2^31)"));
        }
        let (role, vrf_root) = match (role, &self.vrf_root) {
            (0, Some(root)) => {
                let bytes = (!root.contains(|c: char| c.is_ascii_uppercase()))
                    .then(|| hex::decode(root).ok())
                    .flatten()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or("its vrf_root is not 80 lowercase hexadecimal digits")?;
                (Role::Validator, Some(VrfRoot(bytes)))
            }
            (0, None) => return Err("a validator's keystore needs a vrf_root".to_string()),
            (1, None) if self.vrf_log_lifetime.is_some() => {
                return Err("a builder's keystore has no vrf_log_lifetime".to_string());
            }
            (1, None) => (Role::Builder, None),
            (1, Some(_)) => return Err("a builder's keystore has no vrf_root".to_string()),
            (other, _) => return Err(format!("its role {other} is not one this client knows")),
        };
        Ok(Some(Identity {
            chain_id,
            role,
            vrf_root,
        }))
    }

    fn names_a_lifetime(&self) -> bool {
        self.xmss_log_lifetime.is_some() || self.vrf_log_lifetime.is_some()
    }

    /// The lifetimes a current keystore of a `role`'s key records, an absent
    /// one being the full tree's.
    fn log_lifetimes(&self, role: Role) -> LogLifetimes {
        LogLifetimes {
            xmss: self.xmss_log_lifetime.unwrap_or(FULL_LOG_LIFETIME),
            vrf: match role {
                Role::Validator => Some(self.vrf_log_lifetime.unwrap_or(FULL_LOG_LIFETIME)),
                Role::Builder => None,
            },
        }
    }

    /// The account seed and the trees' lifetimes, if `password` is the
    /// keystore's and its key is the one `expected`.
    ///
    /// In the ERC's order: the password, then the network and role, the path's
    /// included, then whether a shortened key may be used, then the seed.
    pub fn decrypt(&self, password: &str, expected: Expected) -> Result<Opened> {
        let password = normalize_password(password);
        if self.crypto.cipher.function != CIPHER {
            return Err(self.error(format!(
                "unsupported cipher {:?}",
                self.crypto.cipher.function
            )));
        }
        let derived = derive_key(&password, &self.crypto.kdf).map_err(|why| self.error(why))?;
        let cipher_message = decode_hex(&self.crypto.cipher.message)
            .ok()
            .filter(|message| message.len() == 32)
            .ok_or_else(|| self.error("bad cipher message".to_string()))?;
        if self.crypto.checksum.function != "sha256" {
            return Err(self.error(format!(
                "unsupported checksum {:?}",
                self.crypto.checksum.function
            )));
        }
        let iv = self
            .crypto
            .cipher
            .params
            .get("iv")
            .and_then(serde_json::Value::as_str)
            .and_then(|iv| decode_hex(iv).ok())
            .filter(|iv| iv.len() == 16)
            .ok_or_else(|| self.error("bad iv".to_string()))?;
        let identity = self.identity().map_err(|why| self.error(why))?;
        let pubkey = self.xmss_pubkey().0;
        let recorded = decode_hex(&self.crypto.checksum.message).unwrap_or_default();
        let matches = |parts: &[&[u8]]| {
            bool::from(subtle::ConstantTimeEq::ct_eq(
                checksum(&derived, parts).as_slice(),
                recorded.as_slice(),
            ))
        };
        let earlier = |lacks: &str| {
            warn!(
                pubkey = %format!("0x{}", hex::encode(pubkey)),
                "This keystore is of an earlier format of ERC-8519: {lacks}"
            );
        };
        let lifetimes = if let Some(identity) = identity {
            let context = identity.to_bytes();
            let lifetimes = self.log_lifetimes(identity.role);
            if matches(&[
                &iv,
                &cipher_message,
                &pubkey,
                &context,
                &lifetimes.to_bytes(),
            ]) {
                Some(lifetimes)
            } else if !self.names_a_lifetime()
                && matches(&[&iv, &cipher_message, &pubkey, &context])
            {
                earlier("it does not record how many leaves and slots its trees are over");
                None
            } else {
                return Err(Error::KeystoreBadPassword);
            }
        } else if matches(&[&cipher_message, &pubkey]) {
            earlier("its password does not protect the network, the role or the VRF root");
            None
        } else if matches(&[&cipher_message]) {
            earlier(
                "its password does not protect the public key, the network, the role or the VRF \
                 root",
            );
            None
        } else {
            return Err(Error::KeystoreBadPassword);
        };
        self.check_use(identity, lifetimes, expected)
            .map_err(|why| self.error(why))?;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&cipher_message);
        aes_256_ctr(&derived[..CIPHER_KEY_BYTES], &iv, seed.as_mut());
        Ok(Opened { seed, lifetimes })
    }

    /// Refuses a key of another network or role than the caller's, one of no
    /// named role, a path that names others than the keystore's own fields, and
    /// a shortened key where none is allowed. An earlier draft's network and
    /// role are the path's, which its checksum does not cover: another network
    /// is warned about, not refused. `lifetimes` are those of a keystore of
    /// the current format, whose path must name the key's generation.
    fn check_use(
        &self,
        identity: Option<Identity>,
        lifetimes: Option<LogLifetimes>,
        expected: Expected,
    ) -> std::result::Result<(), String> {
        let path = self.account_path()?;
        if let (Some(identity), Some(path)) = (identity, path)
            && (path.chain_id, path.role) != (identity.chain_id, identity.role)
        {
            return Err(format!(
                "{path} is not on the network {} or not a {}'s, as the keystore says it is",
                identity.chain_id,
                identity.role.name()
            ));
        }
        if lifetimes.is_some()
            && let Some(path) = path
            && path.generation.is_none()
        {
            return Err(format!(
                "its path {path} does not name the key's generation"
            ));
        }
        let its_role = identity
            .map(|identity| identity.role)
            .or(path.map(|path| path.role))
            .ok_or(
                "neither a role nor a path says whether it holds a validator's or a builder's",
            )?;
        if its_role != expected.role {
            return Err(format!("it does not hold a {}'s key", expected.role.name()));
        }
        if let Some(chain_id) = expected.chain_id {
            check_chain_id(identity, path, chain_id)?;
        }
        if let (Some(identity), Some((field, lifetime))) =
            (identity, lifetimes.and_then(LogLifetimes::shortened))
        {
            let shortened = format!("its {field} is {lifetime}, below {FULL_LOG_LIFETIME}");
            if PUBLIC_CHAIN_IDS.contains(&identity.chain_id) {
                return Err(format!(
                    "{shortened}: a shortened key is for development networks, not for the \
                     public one with chain ID {}",
                    identity.chain_id
                ));
            }
            if !expected.allow_pruned {
                return Err(format!(
                    "{shortened}: a shortened key is used on a development network alone, with \
                     --allow-devnet-pruning"
                ));
            }
        }
        Ok(())
    }

    /// The keystore of `account_seed` under `password`, with every parameter
    /// given, so the result is deterministic: in the ERC's current format with
    /// `lifetimes`, or in #2446's, which records none, without.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        account_seed: &AccountSeed,
        password: &str,
        kdf: Kdf,
        iv: [u8; 16],
        pubkey: XmssPubkey,
        identity: Identity,
        lifetimes: Option<LogLifetimes>,
        path: Option<AccountPath>,
        uuid: &str,
        description: &str,
    ) -> Result<Self> {
        let module = match kdf {
            Kdf::Pbkdf2 { salt, iterations } => Module {
                function: "pbkdf2".to_string(),
                params: object(serde_json::json!({
                    "dklen": DERIVED_KEY_BYTES,
                    "c": iterations,
                    "prf": "hmac-sha256",
                    "salt": hex::encode(salt),
                })),
                message: String::new(),
            },
            Kdf::Scrypt { salt, n, r, p } => Module {
                function: "scrypt".to_string(),
                params: object(serde_json::json!({
                    "dklen": DERIVED_KEY_BYTES,
                    "n": n,
                    "r": r,
                    "p": p,
                    "salt": hex::encode(salt),
                })),
                message: String::new(),
            },
        };
        let derived = derive_key(&normalize_password(password), &module).map_err(|reason| {
            Error::Keystore {
                path: "<new keystore>".to_string(),
                reason,
            }
        })?;
        let mut cipher_message = *account_seed;
        aes_256_ctr(&derived[..CIPHER_KEY_BYTES], &iv, &mut cipher_message);
        let covered = [
            &iv,
            &cipher_message[..],
            &pubkey.0,
            &identity.to_bytes(),
            &lifetimes.map(LogLifetimes::to_bytes).unwrap_or_default(),
        ];
        let shortened = |lifetime: &u8| *lifetime != FULL_LOG_LIFETIME;
        let checksum = checksum(&derived, &covered);
        Ok(Self {
            crypto: Crypto {
                kdf: module,
                checksum: Module {
                    function: "sha256".to_string(),
                    params: serde_json::Map::new(),
                    message: hex::encode(checksum),
                },
                cipher: Module {
                    function: CIPHER.to_string(),
                    params: object(serde_json::json!({ "iv": hex::encode(iv) })),
                    message: hex::encode(cipher_message),
                },
            },
            description: description.to_string(),
            scheme: SCHEME.to_string(),
            chain_id: Some(identity.chain_id),
            role: Some(identity.role.level()),
            xmss_log_lifetime: lifetimes.map(|of| of.xmss).filter(shortened),
            vrf_log_lifetime: lifetimes.and_then(|of| of.vrf).filter(shortened),
            pubkey: hex::encode(pubkey.0),
            vrf_root: identity.vrf_root.map(|root| hex::encode(root.0)),
            path: path.map(|path| path.to_string()).unwrap_or_default(),
            uuid: uuid.to_string(),
            version: VERSION,
        })
    }

    fn error(&self, reason: String) -> Error {
        Error::Keystore {
            path: format!(
                "ERC-8519 keystore 0x{}",
                self.pubkey.trim_start_matches("0x")
            ),
            reason,
        }
    }
}

fn object(value: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
    match value {
        serde_json::Value::Object(map) => map,
        _ => unreachable!("built as an object"),
    }
}

/// The 64-byte key the KDF module derives from `password`.
fn derive_key(
    password: &[u8],
    kdf: &Module,
) -> std::result::Result<Zeroizing<[u8; DERIVED_KEY_BYTES]>, String> {
    let params = &kdf.params;
    let dklen = int_param(params, "dklen")?;
    if dklen != DERIVED_KEY_BYTES as u64 {
        return Err(format!("dklen must be {DERIVED_KEY_BYTES}, got {dklen}"));
    }
    let salt = params
        .get("salt")
        .and_then(serde_json::Value::as_str)
        .ok_or("kdf param \"salt\" is missing")?;
    let salt = decode_hex(salt).map_err(|err| format!("bad salt: {err}"))?;
    let mut out = Zeroizing::new([0u8; DERIVED_KEY_BYTES]);
    match kdf.function.as_str() {
        "scrypt" => {
            let cost = (
                int_param(params, "n")?,
                int_param(params, "r")?,
                int_param(params, "p")?,
            );
            derive_scrypt(password, &salt, cost, out.as_mut())?;
        }
        "pbkdf2" => {
            let c = int_param(params, "c")?;
            let prf = params
                .get("prf")
                .and_then(serde_json::Value::as_str)
                .ok_or("kdf param \"prf\" is missing")?;
            derive_pbkdf2(password, &salt, c, prf, out.as_mut())?;
        }
        other => return Err(format!("unsupported kdf {other:?}")),
    }
    Ok(out)
}

/// An integer KDF parameter: a JSON integer, or a number with no fraction.
fn int_param(
    params: &serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> std::result::Result<u64, String> {
    let value = params
        .get(name)
        .filter(|value| value.is_number())
        .ok_or_else(|| format!("kdf param {name:?} is missing"))?;
    if let Some(int) = value.as_u64() {
        return Ok(int);
    }
    match value.as_f64() {
        Some(float) if float.fract() == 0.0 && (0.0..=u32::MAX as f64).contains(&float) => {
            Ok(float as u64)
        }
        _ => Err(format!("kdf param {name:?} is not an integer")),
    }
}

/// `sha256(dk[32..64] | covered)`, the parts of `covered` one after the other.
fn checksum(derived: &[u8; DERIVED_KEY_BYTES], covered: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&derived[CIPHER_KEY_BYTES..]);
    for part in covered {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Refuses a key recorded for another network than the one whose
/// `DEPOSIT_CHAIN_ID` is `chain_id`. A keystore of an earlier draft records it
/// in its path alone, which no password protects, so that one is only warned
/// about. A `chain_id` of 0 is a beacon node that did not serve it.
pub fn check_chain_id(
    identity: Option<Identity>,
    path: Option<AccountPath>,
    chain_id: u64,
) -> std::result::Result<(), String> {
    match (identity, path) {
        (Some(identity), _) if chain_id == 0 => Err(format!(
            "its key is for the network with chain ID {}, and the beacon node does not report \
             its own network's (DEPOSIT_CHAIN_ID): name the network with --network",
            identity.chain_id
        )),
        (None, Some(path)) if chain_id == 0 => {
            warn!(%path, "The beacon node reports no DEPOSIT_CHAIN_ID to compare this key's with");
            Ok(())
        }
        (Some(identity), _) if identity.chain_id != chain_id => Err(format!(
            "its key is for the network with chain ID {}, and this client runs on {chain_id}'s",
            identity.chain_id
        )),
        (None, Some(path)) if path.chain_id != chain_id => {
            warn!(%path, chain_id, "This key was derived for another network");
            Ok(())
        }
        _ => Ok(()),
    }
}

/// AES-256 in counter mode over `data`, in place: encryption and decryption
/// are the same operation.
fn aes_256_ctr(key: &[u8], iv: &[u8], data: &mut [u8]) {
    use aes::cipher::{KeyIvInit as _, StreamCipher as _};
    type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
    Aes256Ctr::new_from_slices(key, iv)
        .expect("a 32-byte key and a 16-byte iv")
        .apply_keystream(data);
}

fn decode_hex(text: &str) -> std::result::Result<Vec<u8>, hex::FromHexError> {
    hex::decode(text.strip_prefix("0x").unwrap_or(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The validator vectors, as of ethereum/ERCs #2446.
    const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
    const SALT: &str = "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3";
    const IV: &str = "264daa3f303d7259501c93d997d84fe6";
    const SECRET: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";
    const PUBKEY: &str =
        "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666";
    const VRF_ROOT: &str =
        "e22c4092384937850e5376b7976d1455e58a0cd8d7c11f6cdd175c6576fc4149cb2332a32d9582eb";
    const PATH: &str = "m/5326/3600/1/0/0";

    fn bytes(text: &str) -> Vec<u8> {
        hex::decode(text).unwrap()
    }

    fn pubkey() -> XmssPubkey {
        XmssPubkey(bytes(PUBKEY).try_into().unwrap())
    }

    fn path() -> AccountPath {
        PATH.parse().unwrap()
    }

    fn identity() -> Identity {
        Identity {
            chain_id: 1,
            role: Role::Validator,
            vrf_root: Some(VrfRoot(bytes(VRF_ROOT).try_into().unwrap())),
        }
    }

    fn expected(chain_id: Option<u64>, role: Role) -> Expected {
        Expected {
            chain_id,
            role,
            allow_pruned: false,
        }
    }

    /// What a mainnet validator gets from `keystore` under the vectors'
    /// password.
    fn open(keystore: &Erc8519Keystore) -> Result<Opened> {
        keystore.decrypt(PASSWORD, expected(Some(1), Role::Validator))
    }

    fn assert_wrong_password(result: Result<Opened>, case: &str) {
        assert!(
            matches!(result, Err(Error::KeystoreBadPassword)),
            "{case}: {result:?}"
        );
    }

    /// Why `keystore` is refused for a reason other than its checksum.
    fn why(result: Result<Opened>) -> String {
        match result {
            Err(Error::Keystore { reason, .. }) => reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn vector(kdf: Kdf, uuid: &str) -> Erc8519Keystore {
        Erc8519Keystore::encrypt(
            &bytes(SECRET).try_into().unwrap(),
            PASSWORD,
            kdf,
            bytes(IV).try_into().unwrap(),
            pubkey(),
            identity(),
            None,
            Some(path()),
            uuid,
            "",
        )
        .unwrap()
    }

    /// #2446's scrypt and PBKDF2 vectors: the ERC's checksum and ciphertext, the same JSON field by field, and the secret
    /// back under the password and nothing under another.
    #[test]
    fn keystores_match_the_known_answers_and_decrypt() {
        let cases = [
            (
                Kdf::Scrypt {
                    salt: bytes(SALT),
                    n: 262_144,
                    r: 8,
                    p: 1,
                },
                "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
                "6ad64b52ca76455f15abdc6cbcb57e3fe370f68506a943afb982d75ecdff5d60",
                "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2",
            ),
            (
                Kdf::Pbkdf2 {
                    salt: bytes(SALT),
                    iterations: 262_144,
                },
                "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
                "504368c659509e1740eb519d252f5c9018f85852d06629ead9b9cb40f6608ae7",
                "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8",
            ),
        ];
        for (kdf, uuid, checksum, cipher) in cases {
            let keystore = vector(kdf, uuid);
            assert_eq!(keystore.crypto.checksum.message, checksum);
            assert_eq!(keystore.crypto.cipher.message, cipher);

            let json = keystore.to_json();
            let parsed = Erc8519Keystore::from_json(&json, "vector").unwrap();
            assert_eq!(parsed, keystore);
            assert_eq!(parsed.version, 5);
            assert_eq!(parsed.scheme, "leanxmss");
            assert_eq!(parsed.xmss_pubkey(), pubkey());
            assert_eq!(parsed.account_path().unwrap(), Some(path()));
            assert_eq!(parsed.identity().unwrap(), Some(identity()));
            let field = |value: &serde_json::Value, name: &str| value[name].clone();
            let value: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(field(&value, "pubkey"), PUBKEY);
            assert_eq!(field(&value, "vrf_root"), VRF_ROOT);
            assert_eq!(
                (field(&value, "chain_id"), field(&value, "role")),
                (1.into(), 0.into())
            );
            assert_eq!(field(&value, "uuid"), uuid);
            assert_eq!(field(&value["crypto"]["cipher"]["params"], "iv"), IV);

            let opened = open(&parsed).unwrap();
            assert_eq!(*opened.seed, bytes(SECRET)[..]);
            assert_eq!(opened.lifetimes, None);
            // The password as a file written by hand holds it.
            let line = format!("{PASSWORD}\r\n");
            assert!(
                parsed
                    .decrypt(&line, expected(None, Role::Validator))
                    .is_ok()
            );
            assert!(matches!(
                parsed.decrypt("wrong", expected(Some(1), Role::Validator)),
                Err(Error::KeystoreBadPassword)
            ));
            // The right password, for another network or a builder.
            let other_network = parsed.decrypt(PASSWORD, expected(Some(2), Role::Validator));
            assert!(why(other_network).contains("chain ID 1"));
            let builder = parsed.decrypt(PASSWORD, expected(Some(1), Role::Builder));
            assert!(why(builder).contains("builder's key"));
        }
    }

    /// #2446's builder keystore: a builder's, and no validator's.
    #[test]
    fn the_builder_vector_is_a_builders_alone() {
        let json = r#"{"crypto":{"kdf":{"function":"pbkdf2","params":{"dklen":64,"c":262144,"prf":"hmac-sha256","salt":"9f9f6b4622dc7b63b6d432cc84d7027a516b770ebca3e116b5d55fef9cfc01a2"},"message":""},"checksum":{"function":"sha256","params":{},"message":"02075b97cba6d1c97791ed839009a8396c5aa110429080576ec1fa9d661013f6"},"cipher":{"function":"aes-256-ctr","params":{"iv":"7198a18d13204adc51e6742d5f3e713b"},"message":"6dfcacb6811092e6bd34a3248be832b9657cdc5a7bc5748a09ad90eaf5c25f20"}},"description":"","scheme":"leanxmss","chain_id":1,"role":1,"pubkey":"c926d2c206749afa76419c5a9a52358d1aba17822543a38bf1ecc73c0422a3042f0e4cf087c1f198","path":"m/5326/3600/1/1/0","uuid":"4cd4b4de-6875-4032-95e6-0c0920d4ea32","version":5}"#;
        let keystore = Erc8519Keystore::from_json(json, "builder").unwrap();
        let secret = keystore
            .decrypt(PASSWORD, expected(Some(1), Role::Builder))
            .unwrap();
        assert_eq!(
            hex::encode(*secret.seed),
            "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6"
        );
        assert!(why(open(&keystore)).contains("validator's key"));
        for root in [
            "\"\"".to_string(),
            "null".to_string(),
            format!("\"{VRF_ROOT}\""),
        ] {
            let with_root = json.replace("\"role\":1", &format!("\"role\":1,\"vrf_root\":{root}"));
            assert!(Erc8519Keystore::from_json(&with_root, "builder").is_err());
        }
    }

    type Edit<'a> = &'a dyn Fn(&mut Erc8519Keystore);

    /// #2446's table of changes to a vector, each under the right password
    /// with the checksum left alone.
    #[test]
    fn a_changed_field_is_refused_as_the_erc_says() {
        let changed = |edit: Edit| {
            let mut keystore = fast();
            edit(&mut keystore);
            keystore
        };
        let unknown_path = changed(&|ks| ks.path.clear());
        assert_eq!(unknown_path.account_path(), Ok(None));
        assert!(open(&unknown_path).is_ok());

        let bad_password: [Edit; 9] = [
            // Lifetimes its checksum does not cover, the default's too.
            &|ks| ks.xmss_log_lifetime = Some(32),
            &|ks| ks.vrf_log_lifetime = Some(16),
            &|ks| {
                let iv = "264daa3f303d7259501c93d997d84fe7";
                ks.crypto.cipher.params.insert("iv".into(), iv.into());
            },
            &|ks| ks.vrf_root = Some(VRF_ROOT.replacen("e2", "e3", 1)),
            &|ks| ks.pubkey = PUBKEY.replacen("a9", "a8", 1),
            &|ks| {
                ks.path.clear();
                ks.chain_id = Some(2);
            },
            &|ks| {
                ks.path.clear();
                ks.role = Some(1);
                ks.vrf_root = None;
            },
            &|ks| ks.crypto.cipher.message = format!("00{}", &ks.crypto.cipher.message[2..]),
            // Its three fields taken out, it is no earlier draft's.
            &|ks| (ks.chain_id, ks.role, ks.vrf_root) = (None, None, None),
        ];
        for (case, edit) in bad_password.iter().enumerate() {
            let result = open(&changed(edit));
            assert!(
                matches!(result, Err(Error::KeystoreBadPassword)),
                "{case}: {result:?}"
            );
        }

        for path in ["m/5326/3600/2/0/0", "m/5326/3600/1/1/0"] {
            let result = open(&changed(&|ks| ks.path = path.to_string()));
            assert!(why(result).contains("as the keystore says"), "{path}");
        }

        let invalid: [(&str, Edit); 8] = [
            ("needs a vrf_root", &|ks| ks.vrf_root = None),
            ("80 lowercase", &|ks| {
                ks.vrf_root = Some(VRF_ROOT.to_uppercase())
            }),
            ("80 lowercase", &|ks| {
                ks.vrf_root = Some(format!("0x{VRF_ROOT}"))
            }),
            ("both a chain_id", &|ks| ks.role = None),
            ("both a chain_id", &|ks| ks.chain_id = None),
            ("outside [1, 2^31)", &|ks| ks.chain_id = Some(0)),
            ("outside [1, 2^31)", &|ks| ks.chain_id = Some(1 << 31)),
            ("role 2", &|ks| ks.role = Some(2)),
        ];
        for (expected, edit) in invalid {
            let reason = refused(&changed(edit).to_json());
            assert!(reason.contains(expected), "{reason} / {expected}");
        }
    }

    /// Keystores of the two earlier drafts still open: eth2-val-tools writes
    /// the one whose checksum covers the public key, the orb-devnet keys are
    /// of the one before.
    #[test]
    fn earlier_drafts_open_without_the_fields_they_lack() {
        let derived = {
            let keystore = fast();
            derive_key(&normalize_password(PASSWORD), &keystore.crypto.kdf).unwrap()
        };
        let earlier = |covers_the_key: bool| {
            let mut keystore = fast();
            (keystore.chain_id, keystore.role, keystore.vrf_root) = (None, None, None);
            let cipher = bytes(&keystore.crypto.cipher.message);
            let pubkey = pubkey().0;
            let parts: &[&[u8]] = if covers_the_key {
                &[&cipher, &pubkey]
            } else {
                &[&cipher]
            };
            keystore.crypto.checksum.message = hex::encode(checksum(&derived, parts));
            Erc8519Keystore::from_json(&keystore.to_json(), "earlier").unwrap()
        };
        for covers_the_key in [true, false] {
            let mut keystore = earlier(covers_the_key);
            assert_eq!(keystore.identity(), Ok(None));
            assert_eq!(*open(&keystore).unwrap().seed, bytes(SECRET)[..]);
            // Its network is only its path's word: another is no refusal.
            assert!(
                keystore
                    .decrypt(PASSWORD, expected(Some(2), Role::Validator))
                    .is_ok()
            );
            assert!(
                why(keystore.decrypt(PASSWORD, expected(None, Role::Builder)))
                    .contains("builder's")
            );
            assert!(matches!(
                keystore.decrypt("wrong", expected(Some(1), Role::Validator)),
                Err(Error::KeystoreBadPassword)
            ));
            keystore.pubkey = PUBKEY.replacen("a9", "a8", 1);
            assert_eq!(open(&keystore).is_err(), covers_the_key);
            keystore.pubkey = PUBKEY.to_string();
            // Nothing says whose key it is once its path is taken out.
            keystore.path.clear();
            for role in [Role::Validator, Role::Builder] {
                let result = keystore.decrypt(PASSWORD, expected(Some(1), role));
                assert!(why(result).contains("neither a role nor a path"));
            }
            keystore.xmss_log_lifetime = Some(16);
            assert!(refused(&keystore.to_json()).contains("both a chain_id"));
        }
    }

    /// The example eth2-val-tools ships parses, and names its key and path;
    /// its password is not published, so a wrong one is reported as such.
    #[test]
    fn the_published_example_parses() {
        let json = r#"{"crypto":{"kdf":{"function":"pbkdf2","params":{"c":262144,"dklen":64,"prf":"hmac-sha256","salt":"dd7e6a2212c029453ed4b02b7258a3a3b62990e9f564296335c60c5ef6169e70"},"message":""},"checksum":{"function":"sha256","params":{},"message":"f99f09d0f3c4dd8c780f0d7ca10e3ea6862619ae8f131f80f6a1bf9dfae9eb73"},"cipher":{"function":"aes-256-ctr","params":{"iv":"09b072ad89c7da9d08e6e2f5e4549ad9"},"message":"f6375a6de6f8102de47cfae27cf7888d51408e4d6d2c4f807af6d9c6d0d0b8cf"}},"description":"0x8b258e1a33a8e2780b3246d52e2143b66df1c214ccd0e44a1f1aca84a96e0d0217675c671b5ad669","scheme":"leanxmss","pubkey":"8b258e1a33a8e2780b3246d52e2143b66df1c214ccd0e44a1f1aca84a96e0d0217675c671b5ad669","path":"m/5326/3600/3151908/0/7","uuid":"e96752f0-1b06-47c0-af10-55ee33731cc3","version":5}"#;
        let keystore = Erc8519Keystore::from_json(json, "example").unwrap();
        assert_eq!(
            hex::encode(keystore.xmss_pubkey().0),
            "8b258e1a33a8e2780b3246d52e2143b66df1c214ccd0e44a1f1aca84a96e0d0217675c671b5ad669"
        );
        assert_eq!(
            keystore.account_path().unwrap(),
            Some(AccountPath {
                chain_id: 3_151_908,
                role: Role::Validator,
                account: 7,
                generation: None,
            })
        );
        assert!(matches!(
            keystore.decrypt("not its password", expected(None, Role::Validator)),
            Err(Error::KeystoreBadPassword)
        ));
    }

    fn fast() -> Erc8519Keystore {
        vector(
            Kdf::Pbkdf2 {
                salt: bytes(SALT),
                iterations: 1,
            },
            "00000000-0000-0000-0000-000000000000",
        )
    }

    fn refused(json: &str) -> String {
        match Erc8519Keystore::from_json(json, "case") {
            Err(Error::Keystore { reason, .. }) => reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn what_is_not_a_leanxmss_keystore_of_this_client_is_refused_at_parse() {
        let mut value: serde_json::Value = serde_json::from_str(&fast().to_json()).unwrap();
        value["version"] = 4.into();
        assert!(refused(&value.to_string()).contains("version 4"));

        let mut value: serde_json::Value = serde_json::from_str(&fast().to_json()).unwrap();
        value["scheme"] = "bls".into();
        assert!(refused(&value.to_string()).contains("unknown scheme"));

        let mut value: serde_json::Value = serde_json::from_str(&fast().to_json()).unwrap();
        value["pubkey"] = "ab".repeat(32).into();
        assert!(refused(&value.to_string()).contains("leanVM 0.23"));

        let mut value: serde_json::Value = serde_json::from_str(&fast().to_json()).unwrap();
        value["pubkey"] = "ab".repeat(48).into();
        assert!(refused(&value.to_string()).contains("48 bytes"));

        let mut value: serde_json::Value = serde_json::from_str(&fast().to_json()).unwrap();
        value["path"] = "m/12381/3600/0/0/0".into();
        assert!(refused(&value.to_string()).contains("ERC-8517"));

        assert!(refused("{").contains("not an ERC-8519 keystore"));
    }

    /// `keystore` with a scrypt KDF of this cost.
    fn scrypt(keystore: &mut Erc8519Keystore, n: u64, r: u64, p: u64) {
        keystore.crypto.kdf.function = "scrypt".into();
        for (name, value) in [("n", n), ("r", r), ("p", p)] {
            keystore.crypto.kdf.params.insert(name.into(), value.into());
        }
    }

    /// One way to damage a keystore.
    type Damage = Box<dyn Fn(&mut Erc8519Keystore)>;

    #[test]
    fn a_damaged_keystore_does_not_decrypt() {
        let cases: Vec<(&str, Damage)> = vec![
            (
                "unsupported cipher",
                Box::new(|ks| ks.crypto.cipher.function = "aes-128-ctr".into()),
            ),
            (
                "unsupported kdf",
                Box::new(|ks| ks.crypto.kdf.function = "argon2".into()),
            ),
            (
                "\"dklen\" is missing",
                Box::new(|ks| ks.crypto.kdf.params.clear()),
            ),
            (
                "\"dklen\" is missing",
                Box::new(|ks| {
                    ks.crypto.kdf.params.insert("dklen".into(), "64".into());
                }),
            ),
            (
                "not an integer",
                Box::new(|ks| {
                    ks.crypto.kdf.params.insert("dklen".into(), 64.5.into());
                }),
            ),
            (
                "pbkdf2 c=10000001 is outside",
                Box::new(|ks| {
                    ks.crypto.kdf.params.insert("c".into(), 10_000_001.into());
                }),
            ),
            (
                "pbkdf2 c=0 is outside",
                Box::new(|ks| {
                    ks.crypto.kdf.params.insert("c".into(), 0.into());
                }),
            ),
            (
                "scrypt n=1099511627776 r=8",
                Box::new(|ks| scrypt(ks, 1 << 40, 8, 1)),
            ),
            (
                "scrypt p=4000000 is outside",
                Box::new(|ks| scrypt(ks, 2, 8, 4_000_000)),
            ),
            (
                "scrypt r=65 is outside",
                Box::new(|ks| scrypt(ks, 2, 65, 1)),
            ),
            ("must be a power of two", Box::new(|ks| scrypt(ks, 3, 8, 1))),
            (
                "dklen must be 64",
                Box::new(|ks| {
                    ks.crypto.kdf.params.insert("dklen".into(), 32.into());
                }),
            ),
            (
                "unsupported prf",
                Box::new(|ks| {
                    ks.crypto
                        .kdf
                        .params
                        .insert("prf".into(), "hmac-sha512".into());
                }),
            ),
            (
                "bad cipher message",
                Box::new(|ks| ks.crypto.cipher.message = "zz".into()),
            ),
            (
                "bad cipher message",
                Box::new(|ks| ks.crypto.cipher.message = ks.crypto.cipher.message[2..].into()),
            ),
            (
                "bad iv",
                Box::new(|ks| {
                    ks.crypto.cipher.params.insert("iv".into(), IV[2..].into());
                }),
            ),
            ("bad iv", Box::new(|ks| ks.crypto.cipher.params.clear())),
        ];
        for (expected, mutate) in cases {
            let mut keystore = fast();
            mutate(&mut keystore);
            match open(&keystore) {
                Err(Error::Keystore { reason, .. }) => {
                    assert!(reason.contains(expected), "{reason} / {expected}")
                }
                other => panic!("{expected}: {other:?}"),
            }
        }
        // A changed ciphertext or checksum reads as a wrong password.
        for mutate in [
            (|ks: &mut Erc8519Keystore| {
                ks.crypto.cipher.message = format!("00{}", &ks.crypto.cipher.message[2..])
            }) as fn(&mut Erc8519Keystore),
            |ks| ks.crypto.checksum.message = format!("00{}", &ks.crypto.checksum.message[2..]),
        ] {
            let mut keystore = fast();
            mutate(&mut keystore);
            assert!(matches!(open(&keystore), Err(Error::KeystoreBadPassword)));
        }
    }

    // ERC-8519's vectors as of ethereum/ERCs 6604c3ba0.
    const CURRENT_SECRET: &str = "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee";
    const CURRENT_PUBKEY: &str =
        "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f";
    const CURRENT_VRF_ROOT: &str =
        "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f";
    const SCRYPT: &str = r#"{"crypto":{"kdf":{"function":"scrypt","params":{"dklen":64,"n":262144,"p":1,"r":8,"salt":"cf891b609508bcbb105fd9147f881d9c9e195e1bbd5817b7185be614015de811"},"message":""},"checksum":{"function":"sha256","params":{},"message":"65b3997a19b966955ccbcbc6ceacb60c8cd0aaddb85d3bc9b19de0d5f4c74bbb"},"cipher":{"function":"aes-256-ctr","params":{"iv":"757fb40f98a9654c92ac2497f32d3e46"},"message":"1eff6e1449779c95f5d2c99d3eb9d6a9a741fdbb8b0cb5a8cec360a4ebf343e1"}},"description":"This is a test keystore that uses scrypt to secure the secret.","scheme":"leanxmss","chain_id":1,"role":0,"pubkey":"a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f","vrf_root":"52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f","path":"m/5326/3600/1/0/0/0","uuid":"8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60","version":5}"#;
    const PBKDF2: &str = r#"{"crypto":{"kdf":{"function":"pbkdf2","params":{"dklen":64,"c":262144,"prf":"hmac-sha256","salt":"794c69e6325692f74cfa6c9c5ec9c9675e5d6027a02acf6152fffc5924cec4eb"},"message":""},"checksum":{"function":"sha256","params":{},"message":"ad26a4489b8010e3bfe4f102e2686fe16f6a4a9e3efdcbc4a26836723e8cb30f"},"cipher":{"function":"aes-256-ctr","params":{"iv":"9e52c11a7896584fcb7adced787c1b07"},"message":"1351dd9ec0b3b38451fb2873e62caea09e200ec01c9f2fb8243dd27c6ada90bb"}},"description":"This is a test keystore that uses PBKDF2 to secure the secret.","scheme":"leanxmss","chain_id":1,"role":0,"pubkey":"a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f","vrf_root":"52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f","path":"m/5326/3600/1/0/0/0","uuid":"3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34","version":5}"#;
    const BUILDER: &str = r#"{"crypto":{"kdf":{"function":"pbkdf2","params":{"dklen":64,"c":262144,"prf":"hmac-sha256","salt":"e1c1abd3a7d8834ed4cbc2a3fc06c25c069b436d8ec3245ced8ebba9c2ba7288"},"message":""},"checksum":{"function":"sha256","params":{},"message":"ac27fcb66a942c3a144363b55a168e6cb68b0e98c70a24d930eb87f18df44190"},"cipher":{"function":"aes-256-ctr","params":{"iv":"8464b4ab65957a6ff69e6f86664e876f"},"message":"67d50f570d7397a9248f459ec6fedc95befca08af74fa59bc73bdddf09dcaa7a"}},"description":"This is a test keystore for a builder that uses PBKDF2 to secure the secret.","scheme":"leanxmss","chain_id":1,"role":1,"pubkey":"ab64f6242ab6f940b5aef800a76804a47858437b985486d0f4e0a1d95a0e2042faa5c5693cd3702c","path":"m/5326/3600/1/1/0/0","uuid":"4cd4b4de-6875-4032-95e6-0c0920d4ea32","version":5}"#;

    /// `json` with `field` written as `value`, JSON text and all, ahead of
    /// its public key.
    fn with_field(json: &str, field: &str, value: &str) -> String {
        json.replacen("\"pubkey\"", &format!("\"{field}\":{value},\"pubkey\""), 1)
    }

    fn parsed(json: &str) -> Erc8519Keystore {
        Erc8519Keystore::from_json(json, "vector").unwrap()
    }

    #[test]
    fn the_current_vectors_decrypt_as_full_keys() {
        use ethlambda_crypto::lean_xmss;

        for (json, role, secret, vrf) in [
            (SCRYPT, Role::Validator, CURRENT_SECRET, Some(32)),
            (PBKDF2, Role::Validator, CURRENT_SECRET, Some(32)),
            (
                BUILDER,
                Role::Builder,
                "470b58a1f4c83393bb23a1624580572e97498ee71db90638020242ba5e32dfb8",
                None,
            ),
        ] {
            let keystore = parsed(json);
            let opened = keystore.decrypt(PASSWORD, expected(Some(1), role)).unwrap();
            assert_eq!(*opened.seed, bytes(secret)[..]);
            let lifetimes = LogLifetimes { xmss: 32, vrf };
            assert_eq!(opened.lifetimes, Some(lifetimes));
            assert_eq!(lifetimes.leaves(), 0..=u32::MAX);
            // The public parameter is the seed's over every leaf.
            let seed = super::super::erc8517::xmss_seed(&opened.seed);
            let pubkey = (&keystore.xmss_pubkey()).into();
            assert!(lean_xmss::is_key_of(&seed, &pubkey, &(0..=u32::MAX)));

            assert_wrong_password(keystore.decrypt("wrong", expected(Some(1), role)), json);
            assert!(why(keystore.decrypt(PASSWORD, expected(Some(2), role))).contains("ID 1"));
            let other = match role {
                Role::Validator => Role::Builder,
                Role::Builder => Role::Validator,
            };
            let refused = why(keystore.decrypt(PASSWORD, expected(Some(1), other)));
            assert!(refused.contains("does not hold"), "{refused}");
        }
        for (field, value) in [
            ("vrf_root", format!("\"{CURRENT_VRF_ROOT}\"")),
            ("vrf_log_lifetime", "32".to_string()),
        ] {
            assert!(refused(&with_field(BUILDER, field, &value)).contains(field));
        }
        assert!(
            parsed(&with_field(BUILDER, "xmss_log_lifetime", "32"))
                .decrypt(PASSWORD, expected(Some(1), Role::Builder))
                .is_ok()
        );
    }

    /// The writer's bytes are the vectors'.
    #[test]
    fn a_current_keystore_is_written_as_the_vector() {
        let vector = parsed(PBKDF2);
        let salt = "794c69e6325692f74cfa6c9c5ec9c9675e5d6027a02acf6152fffc5924cec4eb";
        let written = Erc8519Keystore::encrypt(
            &bytes(CURRENT_SECRET).try_into().unwrap(),
            PASSWORD,
            Kdf::Pbkdf2 {
                salt: bytes(salt),
                iterations: 262_144,
            },
            bytes("9e52c11a7896584fcb7adced787c1b07")
                .try_into()
                .unwrap(),
            vector.xmss_pubkey(),
            vector.identity().unwrap().unwrap(),
            Some(LogLifetimes {
                xmss: 32,
                vrf: Some(32),
            }),
            vector.account_path().unwrap(),
            &vector.uuid,
            &vector.description,
        )
        .unwrap();
        assert_eq!(written, vector);
    }

    /// The ERC's table of changes to the current vectors.
    #[test]
    fn a_changed_current_keystore_is_refused_as_the_erc_says() {
        assert!(open(&parsed(&PBKDF2.replace("m/5326/3600/1/0/0/0", ""))).is_ok());
        for value in ["32", "32.0", "3.2e1", "320E-1"] {
            let xmss = with_field(PBKDF2, "xmss_log_lifetime", value);
            let both = with_field(&xmss, "vrf_log_lifetime", value);
            for json in [&xmss, &both, &with_field(PBKDF2, "vrf_log_lifetime", value)] {
                let opened = open(&parsed(json)).unwrap();
                assert_eq!(opened.lifetimes.unwrap().leaves(), 0..=u32::MAX);
            }
        }
        for field in ["xmss_log_lifetime", "vrf_log_lifetime"] {
            for value in [
                "31.9999999999999999",
                "true",
                "\"32\"",
                "null",
                "-1",
                "33",
                "3.3",
                "1e2",
                "[]",
            ] {
                let reason = refused(&with_field(PBKDF2, field, value));
                assert!(reason.contains(field), "{reason}");
            }
        }
        let changed = |from: &str, to: &str| {
            assert!(PBKDF2.contains(from));
            PBKDF2.replacen(from, to, 1)
        };
        let no_path = changed("m/5326/3600/1/0/0/0", "");
        let root = format!("\"vrf_root\":\"{CURRENT_VRF_ROOT}\",");
        for json in [
            changed("787c1b07", "787c1b06"),
            changed("52ab4f18", "53ab4f18"),
            changed(CURRENT_PUBKEY, &CURRENT_PUBKEY.replacen("a0", "a1", 1)),
            no_path.replace("\"chain_id\":1", "\"chain_id\":2"),
            no_path
                .replace("\"role\":0", "\"role\":1")
                .replace(&root, ""),
            with_field(PBKDF2, "xmss_log_lifetime", "31"),
            with_field(PBKDF2, "vrf_log_lifetime", "0"),
            // As an earlier draft's.
            changed("\"chain_id\":1,\"role\":0,", "").replace(&root, ""),
        ] {
            assert_wrong_password(open(&parsed(&json)), &json);
        }
        assert!(refused(&changed(&root, "")).contains("needs a vrf_root"));
        for (path, reason) in [
            ("m/5326/3600/1/0/0", "does not name the key's generation"),
            ("m/5326/3600/2/0/0/0", "as the keystore says"),
            ("m/5326/3600/1/1/0/0", "as the keystore says"),
        ] {
            let refusal = why(open(&parsed(&changed("m/5326/3600/1/0/0/0", path))));
            assert!(refusal.contains(reason), "{refusal}");
        }
    }

    /// The ERC's shortened keys: opened with their lifetimes when they are
    /// allowed, and never with another's.
    #[test]
    fn the_shortened_vectors_open_only_when_allowed_and_unchanged() {
        let changed = |json: &str, edits: &[(&str, &str)]| {
            let mut json = json.replacen("\"chain_id\":1,", "\"chain_id\":12345,", 1);
            for (from, to) in edits {
                assert!(json.contains(from), "{from}");
                json = json.replacen(from, to, 1);
            }
            json
        };
        let validator = changed(
            PBKDF2,
            &[
                ("m/5326/3600/1/0/0/0", ""),
                (
                    "794c69e6325692f74cfa6c9c5ec9c9675e5d6027a02acf6152fffc5924cec4eb",
                    &"12".repeat(32),
                ),
                ("9e52c11a7896584fcb7adced787c1b07", &"13".repeat(16)),
                (
                    "1351dd9ec0b3b38451fb2873e62caea09e200ec01c9f2fb8243dd27c6ada90bb",
                    "07bd9f1d5e28ee0b3bc1ec6865b5ef2e6320361067cfdeab6e332c20cdf03ff2",
                ),
                (
                    CURRENT_PUBKEY,
                    "e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54",
                ),
                (
                    CURRENT_VRF_ROOT,
                    "365fafdde7525be731d78ac0bfdafb8cb593515d31a6052319eda46c5613efdb41fd9cb5c8cf4654",
                ),
                (
                    "ad26a4489b8010e3bfe4f102e2686fe16f6a4a9e3efdcbc4a26836723e8cb30f",
                    "68769b65992a311387fa0bc46feba4349910523be351662223691c6e280974b1",
                ),
                (
                    "\"pubkey\"",
                    "\"xmss_log_lifetime\":2,\"vrf_log_lifetime\":3,\"pubkey\"",
                ),
            ],
        );
        let builder = changed(
            BUILDER,
            &[
                ("m/5326/3600/1/1/0/0", ""),
                (
                    "e1c1abd3a7d8834ed4cbc2a3fc06c25c069b436d8ec3245ced8ebba9c2ba7288",
                    &"23".repeat(32),
                ),
                ("8464b4ab65957a6ff69e6f86664e876f", &"24".repeat(16)),
                (
                    "67d50f570d7397a9248f459ec6fedc95befca08af74fa59bc73bdddf09dcaa7a",
                    "72010aeaf8bdf023d464fb08fe87db25225381b7ac198ce564b00f21bb3375dd",
                ),
                (
                    "ab64f6242ab6f940b5aef800a76804a47858437b985486d0f4e0a1d95a0e2042faa5c5693cd3702c",
                    "d96d94d22b79eb7a912ac4a314495a0e1e27800e7d421b3b5c20c4cff0c6dbcdac4ecc0907c54180",
                ),
                (
                    "ac27fcb66a942c3a144363b55a168e6cb68b0e98c70a24d930eb87f18df44190",
                    "61e58cf2fa46719562c9c353a4ce280d6ef065231f5683a29050d31bea1a7012",
                ),
                ("\"pubkey\"", "\"xmss_log_lifetime\":0,\"pubkey\""),
            ],
        );
        // The VRF tree alone shortened, the leanXMSS lifetime left out.
        let vrf_only = changed(
            PBKDF2,
            &[
                ("m/5326/3600/1/0/0/0", ""),
                (
                    CURRENT_VRF_ROOT,
                    "382188edb4f959de81718ddfd64528126d5283799071f4ea6ed4f7bab0c5593969cc997906c03978",
                ),
                (
                    "ad26a4489b8010e3bfe4f102e2686fe16f6a4a9e3efdcbc4a26836723e8cb30f",
                    "b861fe008358583660b41aea10c51285759e6b6149ff4a5a7cb7be8f8f61ab1e",
                ),
                ("\"pubkey\"", "\"vrf_log_lifetime\":0,\"pubkey\""),
            ],
        );
        let open = |json: &str, role, allow_pruned| {
            let expected = Expected {
                allow_pruned,
                ..expected(Some(12_345), role)
            };
            parsed(json).decrypt(PASSWORD, expected)
        };
        for (json, role, seed, xmss, vrf, field) in [
            (
                &validator,
                Role::Validator,
                "11".repeat(32),
                2,
                Some(3),
                "xmss_log_lifetime is 2",
            ),
            (
                &builder,
                Role::Builder,
                "22".repeat(32),
                0,
                None,
                "xmss_log_lifetime is 0",
            ),
            (
                &vrf_only,
                Role::Validator,
                CURRENT_SECRET.to_string(),
                32,
                Some(0),
                "vrf_log_lifetime is 0",
            ),
        ] {
            let opened = open(json, role, true).unwrap();
            assert_eq!(hex::encode(*opened.seed), seed);
            assert_eq!(opened.lifetimes, Some(LogLifetimes { xmss, vrf }));
            let refusal = why(open(json, role, false));
            assert!(refusal.contains(field), "{refusal}");
            assert!(refusal.contains("--allow-devnet-pruning"), "{refusal}");
        }
        for (from, to) in [
            ("\"xmss_log_lifetime\":2,", ""),
            ("\"xmss_log_lifetime\":2", "\"xmss_log_lifetime\":3"),
            ("\"vrf_log_lifetime\":3,", ""),
            ("\"vrf_log_lifetime\":3", "\"vrf_log_lifetime\":2"),
            ("\"xmss_log_lifetime\":2,\"vrf_log_lifetime\":3,", ""),
        ] {
            assert!(validator.contains(from));
            let json = validator.replacen(from, to, 1);
            assert_wrong_password(open(&json, Role::Validator, true), from);
        }
    }

    /// A public network takes no shortened key, whatever the flags.
    #[test]
    fn a_public_networks_shortened_key_is_refused() {
        let mut keystore = fast();
        let lifetimes = LogLifetimes {
            xmss: 32,
            vrf: Some(20),
        };
        keystore.path = format!("{PATH}/0");
        keystore.vrf_log_lifetime = Some(20);
        let derived = derive_key(&normalize_password(PASSWORD), &keystore.crypto.kdf).unwrap();
        let covered = [
            &bytes(IV)[..],
            &bytes(&keystore.crypto.cipher.message),
            &pubkey().0,
            &identity().to_bytes(),
            &lifetimes.to_bytes(),
        ];
        keystore.crypto.checksum.message = hex::encode(checksum(&derived, &covered));
        let expected = Expected {
            allow_pruned: true,
            ..expected(Some(1), Role::Validator)
        };
        let refusal = why(keystore.decrypt(PASSWORD, expected));
        assert!(refusal.contains("vrf_log_lifetime is 20"), "{refusal}");
        assert!(refusal.contains("public one with chain ID 1"), "{refusal}");
    }

    #[test]
    fn a_node_that_reports_no_chain_id_is_told_apart_from_another_network() {
        let reason = check_chain_id(Some(identity()), None, 0).unwrap_err();
        assert!(reason.contains("does not report"), "{reason}");
        assert!(reason.contains("--network"), "{reason}");
        assert!(check_chain_id(None, Some(path()), 0).is_ok());
    }

    #[test]
    fn a_number_is_read_exactly() {
        for (json, value) in [
            ("0", Some(0)),
            ("-0.0", Some(0)),
            ("0e99", Some(0)),
            ("16", Some(16)),
            ("0.16e2", Some(16)),
            ("1600e-2", Some(16)),
            ("3e1", Some(30)),
            ("30", Some(30)),
            ("1.6", None),
            ("16.00000000000000000001", None),
            ("-16", None),
            ("1e99999999999999999999", None),
            ("1e9223372036854775807", None),
            ("256", None),
            ("null", None),
            ("true", None),
            ("\"16\"", None),
        ] {
            assert_eq!(exact_integer(json), value, "{json}");
        }
    }
}
