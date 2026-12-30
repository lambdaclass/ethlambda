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
//! # Three checksums
//!
//! The ERC as of ethereum/ERCs #2446 records the key's network, its role and
//! a validator's VRF root ([`Identity`]), and its checksum covers them, the
//! public key and the IV. A keystore with any of those fields is held to that
//! format alone. One with none of them is of an earlier draft, whose checksum
//! covers the ciphertext and the public key, or, before #2445, the ciphertext
//! alone. eth2-val-tools still writes the former and the orb-devnet keys hold
//! the latter, so both are read, with a warning: they do not protect the
//! fields they lack, nor, in the last case, the public key. Taking a new
//! keystore's fields out does not turn it into an old one, since no earlier
//! checksum is its own.
//!
//! # What a password proves
//!
//! That whoever wrote the keystore knew it, not that the public key or the VRF
//! root is the seed's. The ERC's are of the trees over all `2^32` leaves and
//! slots; the devnets' are of trees over the range their key files name, which
//! no keystore records. [`super::keys`] checks both, once it knows the range.

use serde::{Deserialize, Serialize};
use tracing::warn;
use zeroize::Zeroizing;

use ethlambda_types::beacon::constants::{VRF_ROOT_SIZE, XMSS_PUBLIC_KEY_SIZE};
use ethlambda_types::beacon::primitives::{VrfRoot, XmssPubkey};

use super::erc8517::{AccountPath, AccountSeed, Role};
use super::key_files::LEANVM_RELEASE;
use crate::error::{Error, Result};
use crate::keys::keystore::normalize_password;

/// The keystore version ERC-8519 defines.
pub const VERSION: u64 = 5;
/// The signature scheme of the keys an ERC-8519 keystore holds.
pub const SCHEME: &str = "leanxmss";
/// The only cipher ERC-8519 defines.
const CIPHER: &str = "aes-256-ctr";
/// The key derivation output: 32 bytes of cipher key, then 32 of checksum key.
const DERIVED_KEY_BYTES: usize = 64;
const CIPHER_KEY_BYTES: usize = 32;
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
    /// The end of the checksum's pre-image.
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
            (None, None) if self.vrf_root.is_none() => return Ok(None),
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

    /// The account seed, if `password` is the keystore's and its key is a
    /// `role`'s on the network whose `DEPOSIT_CHAIN_ID` is `chain_id`, both
    /// known from elsewhere. With no `chain_id` the caller checks the network
    /// itself, before the key signs.
    ///
    /// In the ERC's order: the password, then the network and role, the path's
    /// included, then the seed.
    pub fn decrypt(
        &self,
        password: &str,
        chain_id: Option<u64>,
        role: Role,
    ) -> Result<Zeroizing<AccountSeed>> {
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
        let expected = decode_hex(&self.crypto.checksum.message).unwrap_or_default();
        let matches = |parts: &[&[u8]]| {
            bool::from(subtle::ConstantTimeEq::ct_eq(
                checksum(&derived, parts).as_slice(),
                expected.as_slice(),
            ))
        };
        match identity {
            Some(identity) => {
                if !matches(&[&iv, &cipher_message, &pubkey, &identity.to_bytes()]) {
                    return Err(Error::KeystoreBadPassword);
                }
            }
            None => {
                let covers_the_key = matches(&[&cipher_message, &pubkey]);
                if !covers_the_key && !matches(&[&cipher_message]) {
                    return Err(Error::KeystoreBadPassword);
                }
                warn!(
                    pubkey = %format!("0x{}", hex::encode(pubkey)),
                    covers_the_key,
                    "This keystore is of an earlier draft of ERC-8519: its password does not \
                     protect the network, the role or the VRF root"
                );
            }
        }
        self.check_use(identity, chain_id, role)
            .map_err(|why| self.error(why))?;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&cipher_message);
        aes_256_ctr(&derived[..CIPHER_KEY_BYTES], &iv, seed.as_mut());
        Ok(seed)
    }

    /// Refuses a key of another network or role than the caller's, and a path
    /// that names others than the keystore's own fields. An earlier draft's
    /// network is the path's, which its checksum does not cover: another one is
    /// warned about, not refused.
    fn check_use(
        &self,
        identity: Option<Identity>,
        chain_id: Option<u64>,
        role: Role,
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
        let its_role = identity.map(|identity| identity.role);
        if its_role.or(path.map(|path| path.role)).unwrap_or(role) != role {
            return Err(format!("it does not hold a {}'s key", role.name()));
        }
        if let Some(chain_id) = chain_id {
            check_chain_id(identity, path, chain_id)?;
        }
        Ok(())
    }

    /// The keystore of `account_seed` under `password`, in the ERC's current
    /// format, with every parameter given, so the result is deterministic.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        account_seed: &AccountSeed,
        password: &str,
        kdf: Kdf,
        iv: [u8; 16],
        pubkey: XmssPubkey,
        identity: Identity,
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
        let covered = [&iv, &cipher_message[..], &pubkey.0, &identity.to_bytes()];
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
            let n = int_param(params, "n")?;
            let r = int_param(params, "r")?;
            let p = int_param(params, "p")?;
            if n < 2 || !n.is_power_of_two() {
                return Err(format!("scrypt n must be a power of two >= 2, got {n}"));
            }
            let r = u32::try_from(r).map_err(|_| format!("scrypt r={r} out of range"))?;
            let p = u32::try_from(p).map_err(|_| format!("scrypt p={p} out of range"))?;
            let params = scrypt::Params::new(n.trailing_zeros() as u8, r, p, DERIVED_KEY_BYTES)
                .map_err(|err| format!("bad scrypt params: {err}"))?;
            scrypt::scrypt(password, &salt, &params, out.as_mut())
                .map_err(|err| format!("scrypt failed: {err}"))?;
        }
        "pbkdf2" => {
            let c = int_param(params, "c")?;
            let c = u32::try_from(c).map_err(|_| format!("pbkdf2 c={c} out of range"))?;
            let prf = params.get("prf").and_then(serde_json::Value::as_str);
            if prf != Some("hmac-sha256") {
                return Err(format!("unsupported prf {prf:?}"));
            }
            pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(password, &salt, c, out.as_mut())
                .map_err(|err| format!("pbkdf2 failed: {err}"))?;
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
/// about.
pub fn check_chain_id(
    identity: Option<Identity>,
    path: Option<AccountPath>,
    chain_id: u64,
) -> std::result::Result<(), String> {
    match (identity, path) {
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

    // ERC-8519's vectors, as of ethereum/ERCs #2446.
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

    /// What a mainnet validator gets from `keystore` under the vectors'
    /// password.
    fn open(keystore: &Erc8519Keystore) -> Result<Zeroizing<AccountSeed>> {
        keystore.decrypt(PASSWORD, Some(1), Role::Validator)
    }

    /// Why `keystore` is refused for a reason other than its checksum.
    fn why(result: Result<Zeroizing<AccountSeed>>) -> String {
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
            Some(path()),
            uuid,
            "",
        )
        .unwrap()
    }

    /// The scrypt and PBKDF2 vectors: the ERC's checksum and ciphertext, the same JSON field by field, and the secret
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

            assert_eq!(*open(&parsed).unwrap(), bytes(SECRET)[..]);
            // The password as a file written by hand holds it.
            let line = format!("{PASSWORD}\r\n");
            assert!(parsed.decrypt(&line, None, Role::Validator).is_ok());
            assert!(matches!(
                parsed.decrypt("wrong", Some(1), Role::Validator),
                Err(Error::KeystoreBadPassword)
            ));
            // The right password, for another network or a builder.
            let other_network = parsed.decrypt(PASSWORD, Some(2), Role::Validator);
            assert!(why(other_network).contains("chain ID 1"));
            let builder = parsed.decrypt(PASSWORD, Some(1), Role::Builder);
            assert!(why(builder).contains("builder's key"));
        }
    }

    /// The ERC's builder keystore: a builder's, and no validator's.
    #[test]
    fn the_builder_vector_is_a_builders_alone() {
        let json = r#"{"crypto":{"kdf":{"function":"pbkdf2","params":{"dklen":64,"c":262144,"prf":"hmac-sha256","salt":"9f9f6b4622dc7b63b6d432cc84d7027a516b770ebca3e116b5d55fef9cfc01a2"},"message":""},"checksum":{"function":"sha256","params":{},"message":"02075b97cba6d1c97791ed839009a8396c5aa110429080576ec1fa9d661013f6"},"cipher":{"function":"aes-256-ctr","params":{"iv":"7198a18d13204adc51e6742d5f3e713b"},"message":"6dfcacb6811092e6bd34a3248be832b9657cdc5a7bc5748a09ad90eaf5c25f20"}},"description":"","scheme":"leanxmss","chain_id":1,"role":1,"pubkey":"c926d2c206749afa76419c5a9a52358d1aba17822543a38bf1ecc73c0422a3042f0e4cf087c1f198","path":"m/5326/3600/1/1/0","uuid":"4cd4b4de-6875-4032-95e6-0c0920d4ea32","version":5}"#;
        let keystore = Erc8519Keystore::from_json(json, "builder").unwrap();
        let secret = keystore.decrypt(PASSWORD, Some(1), Role::Builder).unwrap();
        assert_eq!(
            hex::encode(*secret),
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

    /// The ERC's table of changes to a vector, each under the right password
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

        let bad_password: [Edit; 7] = [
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
            assert_eq!(*open(&keystore).unwrap(), bytes(SECRET)[..]);
            // Its network is only its path's word: another is no refusal.
            assert!(keystore.decrypt(PASSWORD, Some(2), Role::Validator).is_ok());
            assert!(why(keystore.decrypt(PASSWORD, None, Role::Builder)).contains("builder's"));
            assert!(matches!(
                keystore.decrypt("wrong", Some(1), Role::Validator),
                Err(Error::KeystoreBadPassword)
            ));
            keystore.pubkey = PUBKEY.replacen("a9", "a8", 1);
            assert_eq!(open(&keystore).is_err(), covers_the_key);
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
            keystore.decrypt("not its password", None, Role::Validator),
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
}
