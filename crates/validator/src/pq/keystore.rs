//! ERC-8519 keystores (version 5): the password-encrypted ERC-8517 account
//! seed of a leanXMSS key, beside the key's 40-byte public key and its
//! derivation path.
//!
//! The layout of EIP-2335 with three differences, each of which makes a
//! version 5 file undecryptable by an EIP-2335 reader and the other way
//! round: the KDF derives 64 bytes, not 32; the cipher is AES-256-CTR under
//! the first 32 of them, not AES-128-CTR under 16; and the checksum is
//! `sha256(dk[32..64] | ciphertext | pubkey)`. The password is normalized as
//! EIP-2335 has it.
//!
//! Earlier files are read too. ERC-8519 added `pubkey` to the checksum
//! (ethereum/ERCs#2364) without a new version number, and eth2-val-tools still
//! writes the checksum without it, under the password's bytes as they are. No
//! field tells the two apart, so [`Erc8519Keystore::decrypt`] tries both. That
//! does not weaken a current file: making the earlier checksum for it takes
//! the password. Only the current form is written.
//!
//! A keystore names its public key but not the range of leaves the key was
//! built over, and the public key depends on that range. Nothing here checks
//! the key against the seed: [`super::keys`] does, once it knows the range.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use ethlambda_types::beacon::constants::XMSS_PUBLIC_KEY_SIZE;
use ethlambda_types::beacon::primitives::XmssPubkey;

use super::erc8517::{AccountPath, AccountSeed};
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
    /// The leanXMSS public key, hex, with or without `0x`.
    pub pubkey: String,
    pub path: String,
    #[serde(default)]
    pub uuid: String,
    pub version: u64,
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

    /// The ERC-8517 path the keystore names.
    pub fn account_path(&self) -> std::result::Result<AccountPath, String> {
        self.path.parse()
    }

    /// The account seed, if `password` is the keystore's, whether the file is
    /// in the current form or the earlier one (see the module documentation).
    pub fn decrypt(&self, password: &[u8]) -> Result<Zeroizing<AccountSeed>> {
        if self.crypto.cipher.function != CIPHER {
            return Err(self.error(format!(
                "unsupported cipher {:?}",
                self.crypto.cipher.function
            )));
        }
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
        let normalized = normalize(password);
        let mut derived = self.verified_key(&normalized, &cipher_message)?;
        // A second KDF run, only for a password that normalization changes.
        if derived.is_none() && normalized.as_slice() != password {
            derived = self.verified_key(password, &cipher_message)?;
        }
        let derived = derived.ok_or(Error::KeystoreBadPassword)?;
        let iv = self
            .crypto
            .cipher
            .params
            .get("iv")
            .and_then(serde_json::Value::as_str)
            .and_then(|iv| decode_hex(iv).ok())
            .filter(|iv| iv.len() == 16)
            .ok_or_else(|| self.error("bad iv".to_string()))?;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&cipher_message);
        aes_256_ctr(&derived[..CIPHER_KEY_BYTES], &iv, seed.as_mut());
        Ok(seed)
    }

    /// The key derived from `password`, if the keystore's checksum, current or
    /// earlier, verifies under it.
    fn verified_key(
        &self,
        password: &[u8],
        cipher_message: &[u8],
    ) -> Result<Option<Zeroizing<[u8; DERIVED_KEY_BYTES]>>> {
        let derived = derive_key(password, &self.crypto.kdf).map_err(|why| self.error(why))?;
        let expected = decode_hex(&self.crypto.checksum.message).unwrap_or_default();
        let matches = |pubkey: &[u8]| {
            let actual = checksum(&derived, cipher_message, pubkey);
            bool::from(subtle::ConstantTimeEq::ct_eq(
                actual.as_slice(),
                expected.as_slice(),
            ))
        };
        if matches(&self.xmss_pubkey().0) {
            return Ok(Some(derived));
        }
        if matches(&[]) {
            // Once: a devnet's keystores are usually all of one form.
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    pubkey = %self.pubkey,
                    "ERC-8519 keystore has the earlier checksum, which does not cover its public \
                     key; further ones are not reported"
                );
            });
            return Ok(Some(derived));
        }
        Ok(None)
    }

    /// The keystore of `account_seed` under `password`, with every parameter
    /// given, so the result is deterministic.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        account_seed: &AccountSeed,
        password: &[u8],
        kdf: Kdf,
        iv: [u8; 16],
        pubkey: XmssPubkey,
        path: AccountPath,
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
        let derived =
            derive_key(&normalize(password), &module).map_err(|reason| Error::Keystore {
                path: "<new keystore>".to_string(),
                reason,
            })?;
        let mut cipher_message = *account_seed;
        aes_256_ctr(&derived[..CIPHER_KEY_BYTES], &iv, &mut cipher_message);
        let checksum = checksum(&derived, &cipher_message, &pubkey.0);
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
            pubkey: hex::encode(pubkey.0),
            path: path.to_string(),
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

/// `password` normalized as EIP-2335 has it, or as it is when not UTF-8.
fn normalize(password: &[u8]) -> Zeroizing<Vec<u8>> {
    match std::str::from_utf8(password) {
        Ok(text) => normalize_password(text),
        Err(_) => Zeroizing::new(password.to_vec()),
    }
}

/// `sha256(dk[32..64] | cipher_message | pubkey)`; the earlier checksum with
/// an empty `pubkey`.
fn checksum(derived: &[u8; DERIVED_KEY_BYTES], cipher_message: &[u8], pubkey: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&derived[CIPHER_KEY_BYTES..]);
    hasher.update(cipher_message);
    hasher.update(pubkey);
    hasher.finalize().into()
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
    use crate::pq::erc8517::Role;

    // ERC-8519's test vectors.
    const PASSWORD: &str = "7465737470617373776f7264f09f9491";
    const SALT: &str = "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3";
    const IV: &str = "264daa3f303d7259501c93d997d84fe6";
    const SECRET: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";
    const PUBKEY: &str =
        "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666";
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

    fn vector(kdf: Kdf, uuid: &str) -> Erc8519Keystore {
        Erc8519Keystore::encrypt(
            &bytes(SECRET).try_into().unwrap(),
            &bytes(PASSWORD),
            kdf,
            bytes(IV).try_into().unwrap(),
            pubkey(),
            path(),
            uuid,
            "",
        )
        .unwrap()
    }

    /// The scrypt and PBKDF2 vectors: the same checksum and ciphertext as
    /// the ERC gives, the same JSON field by field, and the secret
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
                "94729b1baa92f72f74cebcb4e1b1ee188a69bc1bcd889975a29a94242ef80b14",
                "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2",
            ),
            (
                Kdf::Pbkdf2 {
                    salt: bytes(SALT),
                    iterations: 262_144,
                },
                "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
                "3f25c8415d8756af1a0ee87d01b0b3adfb1b5df854dbc3b0115bc31e9024db7b",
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
            assert_eq!(parsed.account_path().unwrap(), path());
            let field = |value: &serde_json::Value, name: &str| value[name].clone();
            let value: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(field(&value, "pubkey"), PUBKEY);
            assert_eq!(field(&value, "uuid"), uuid);
            assert_eq!(field(&value["crypto"]["cipher"]["params"], "iv"), IV);

            assert_eq!(
                *parsed.decrypt(&bytes(PASSWORD)).unwrap(),
                bytes(SECRET)[..]
            );
            assert!(matches!(
                parsed.decrypt(b"wrong"),
                Err(Error::KeystoreBadPassword)
            ));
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
            AccountPath {
                chain_id: 3_151_908,
                role: Role::Validator,
                account: 7,
            }
        );
        assert!(matches!(
            keystore.decrypt(b"not its password"),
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
            match keystore.decrypt(&bytes(PASSWORD)) {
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
            assert!(matches!(
                keystore.decrypt(&bytes(PASSWORD)),
                Err(Error::KeystoreBadPassword)
            ));
        }
    }

    /// eth2-val-tools' own vectors, whose checksum leaves the public key out.
    #[test]
    fn a_keystore_with_the_earlier_checksum_decrypts() {
        for (kdf, checksum) in [
            (
                Kdf::Scrypt {
                    salt: bytes(SALT),
                    n: 262_144,
                    r: 8,
                    p: 1,
                },
                "beacf7fc11c7cc9d51031d749e111ba5fcbd0d7afc7e4bac9d071b4deb3a1003",
            ),
            (
                Kdf::Pbkdf2 {
                    salt: bytes(SALT),
                    iterations: 262_144,
                },
                "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168",
            ),
        ] {
            let mut keystore = vector(kdf, "");
            keystore.crypto.checksum.message = checksum.into();
            assert_eq!(
                *keystore.decrypt(&bytes(PASSWORD)).unwrap(),
                bytes(SECRET)[..]
            );
            assert!(matches!(
                keystore.decrypt(b"wrong"),
                Err(Error::KeystoreBadPassword)
            ));
        }
    }

    /// Reading the earlier checksum does not let a current keystore's public
    /// key be replaced.
    #[test]
    fn a_replaced_pubkey_is_refused() {
        let mut keystore = fast();
        keystore.pubkey = "ab".repeat(XMSS_PUBLIC_KEY_SIZE);
        assert!(matches!(
            keystore.decrypt(&bytes(PASSWORD)),
            Err(Error::KeystoreBadPassword)
        ));
    }

    fn with_password(password: &[u8]) -> Erc8519Keystore {
        Erc8519Keystore::encrypt(
            &[9; 32],
            password,
            Kdf::Pbkdf2 {
                salt: vec![1; 32],
                iterations: 1,
            },
            [2; 16],
            pubkey(),
            path(),
            "",
            "",
        )
        .unwrap()
    }

    /// NFKD-equivalent spellings are one password, control characters are not
    /// part of it, and the ERC's styled spelling is its vectors' password.
    #[test]
    fn the_password_is_normalized() {
        let keystore = with_password("\u{212b}".as_bytes());
        for same in ["\u{212b}", "A\u{30a}", "\u{c5}", "\u{7f}\u{c5}\u{85}"] {
            assert_eq!(*keystore.decrypt(same.as_bytes()).unwrap(), [9; 32]);
        }
        assert!(keystore.decrypt(b"A").is_err());
        assert_eq!(
            *fast().decrypt("𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑".as_bytes()).unwrap(),
            bytes(SECRET)[..]
        );
    }

    /// An earlier keystore was made under the password's bytes as they are.
    #[test]
    fn a_keystore_made_under_an_unnormalized_password_decrypts() {
        let password = "\u{212b}".as_bytes();
        let mut keystore = with_password(password);
        let derived = derive_key(password, &keystore.crypto.kdf).unwrap();
        let mut message = [9u8; 32];
        aes_256_ctr(&derived[..CIPHER_KEY_BYTES], &[2; 16], &mut message);
        keystore.crypto.cipher.message = hex::encode(message);
        keystore.crypto.checksum.message = hex::encode(checksum(&derived, &message, &[]));
        assert_eq!(*keystore.decrypt(password).unwrap(), [9; 32]);
        assert!(keystore.decrypt("A\u{30a}".as_bytes()).is_err());
    }

    /// A password that is not UTF-8 cannot be normalized, and is its bytes.
    #[test]
    fn a_password_that_is_not_utf8_is_used_as_it_is() {
        let keystore = with_password(b"\xff\x01");
        assert_eq!(*keystore.decrypt(b"\xff\x01").unwrap(), [9; 32]);
        assert!(keystore.decrypt(b"\xff").is_err());
    }
}
