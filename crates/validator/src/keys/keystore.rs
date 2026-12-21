//! EIP-2335 (BLS, v4) and ERC-8519 (`leanxmss`, v5) keystore decryption.
//!
//! Version 4 encrypts a 32-byte BLS secret key under `aes-128-ctr` with a
//! 32-byte KDF output (`derived[0..16]` for the cipher, `derived[16..32]` for
//! the SHA-256 checksum).
//!
//! Version 5 (ERC-8519) encrypts a 32-byte ERC-8517 account seed under
//! `aes-256-ctr` with a 64-byte KDF output (`derived[0..32]` for the cipher,
//! `derived[32..64]` for the SHA-256 checksum), records `scheme: "leanxmss"`
//! and the 40-byte leanXMSS `pubkey` in clear, and records the ERC-8517
//! derivation `path` (or `""` when unknown).

use ethlambda_crypto::pq_keys::{self, PqAccountPath, PqRole};
use ethlambda_types::beacon::constants::XMSS_PUBKEY_SIZE;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::{EIP2335_KEYSTORE_VERSION, ERC8519_KEYSTORE_VERSION, Error, Result};

/// The `scheme` field required by ERC-8519 v5 post-quantum keystores.
pub const LEANXMSS_KEYSTORE_SCHEME: &str = "leanxmss";

/// Decrypted contents of either an EIP-2335 (v4) or ERC-8519 (v5) keystore.
pub enum DecryptedKeystore {
    /// EIP-2335 v4: 32-byte big-endian BLS secret key.
    Bls(Zeroizing<[u8; 32]>),
    /// ERC-8519 v5: 32-byte ERC-8517 account seed, its declared 40-byte
    /// leanXMSS public key, and its optional parsed ERC-8517 path.
    PqAccount {
        account_seed: Zeroizing<[u8; 32]>,
        pubkey: [u8; XMSS_PUBKEY_SIZE],
        path: Option<PqAccountPath>,
    },
}

impl std::fmt::Debug for DecryptedKeystore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bls(_) => f.write_str("DecryptedKeystore::Bls(..)"),
            Self::PqAccount { pubkey, path, .. } => f
                .debug_struct("DecryptedKeystore::PqAccount")
                .field("pubkey", &hex::encode(pubkey))
                .field("path", path)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Keystore {
    /// The key-derivation, checksum and cipher parameters, plus the
    /// encrypted secret.
    pub crypto: Crypto,
    /// Scheme identifier (`"leanxmss"` on ERC-8519 v5 keystores; absent on v4).
    pub scheme: Option<String>,
    /// Public key in hex (48-byte BLS pubkey on v4; 40-byte leanXMSS pubkey on v5).
    pub pubkey: Option<String>,
    /// HD derivation path (`m/12381/...` on v4, `m/5326/3600/...` or `""` on v5).
    pub path: Option<String>,
    /// A UUID identifying this keystore.
    pub uuid: Option<String>,
    /// Schema version: `4` (EIP-2335) or `5` (ERC-8519).
    pub version: u64,
    /// Where this keystore's JSON came from, used only to build error
    /// messages.
    #[serde(skip)]
    source: String,
}

#[derive(Debug, Deserialize)]
pub struct Crypto {
    /// The key-derivation function and its parameters.
    pub kdf: Kdf,
    /// The checksum that verifies the password before decryption runs.
    pub checksum: Checksum,
    /// The cipher that encrypts the secret, and its parameters.
    pub cipher: Cipher,
}

#[derive(Debug, Deserialize)]
pub struct Kdf {
    /// The key-derivation function's name: `scrypt` or `pbkdf2`.
    pub function: String,
    /// The function's parameters, shaped differently depending on `function`.
    pub params: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct Checksum {
    /// The checksum function; only `sha256` is supported.
    pub function: String,
    /// The expected checksum, hex-encoded.
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct Cipher {
    /// The cipher function: `aes-128-ctr` (v4) or `aes-256-ctr` (v5).
    pub function: String,
    /// The cipher's parameters.
    pub params: CipherParams,
    /// The encrypted secret, hex-encoded.
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct CipherParams {
    /// The initialization vector, hex-encoded.
    pub iv: String,
}

/// Verified ERC-8519 v5 keystore material: `(account_seed, xmss_pubkey, path)`.
pub type DecryptedPqKeystore = (
    Zeroizing<[u8; 32]>,
    [u8; XMSS_PUBKEY_SIZE],
    Option<PqAccountPath>,
);

impl Keystore {
    /// Parse a keystore from its JSON form.
    pub fn from_json(json: &str) -> Result<Self> {
        let mut keystore: Self = serde_json::from_str(json).map_err(|err| Error::Keystore {
            path: "<memory>".to_string(),
            reason: err.to_string(),
        })?;
        keystore.source = "<memory>".to_string();
        Ok(keystore)
    }

    fn keystore_error(&self, reason: impl Into<String>) -> Error {
        Error::Keystore {
            path: self.source.clone(),
            reason: reason.into(),
        }
    }

    /// Recover the 32-byte BLS secret key of an EIP-2335 (v4) keystore,
    /// verifying the password first.
    ///
    /// Refuses an ERC-8519 (v5) keystore so a caller expecting a BLS scalar
    /// never mistakes an account seed for one. Call [`Self::decrypt_any`] where
    /// both v4 and v5 keystores are accepted.
    pub fn decrypt(&self, password: &str) -> Result<Zeroizing<[u8; 32]>> {
        if self.version != EIP2335_KEYSTORE_VERSION {
            return Err(Error::KeystoreVersion(self.version));
        }
        self.decrypt_v4(password)
    }

    /// Decrypt either an EIP-2335 (v4) or an ERC-8519 (v5) keystore.
    ///
    /// On v5, checks `scheme == "leanxmss"`, validates `pubkey` (80 lowercase
    /// hex chars) and `path` (empty or a valid ERC-8517 path), verifies the
    /// password checksum over `derived[32..64]`, decrypts under `aes-256-ctr`,
    /// and, once the network's leaf range is known (`pq::xmss_leaves`),
    /// verifies the leanXMSS public parameter (the key's last 20 bytes, which
    /// the seed and the range give) at once. Full 40-byte public-key
    /// verification runs when the key is loaded or built (see
    /// [`Self::decrypt_pq_verified`] and `pq::derive_account`).
    pub fn decrypt_any(&self, password: &str) -> Result<DecryptedKeystore> {
        match self.version {
            EIP2335_KEYSTORE_VERSION => self.decrypt_v4(password).map(DecryptedKeystore::Bls),
            ERC8519_KEYSTORE_VERSION => {
                self.decrypt_v5(password, crate::pq::xmss_leaves().as_ref())
            }
            other => Err(Error::KeystoreVersion(other)),
        }
    }

    /// Decrypt an ERC-8519 (v5) keystore and immediately build its leanXMSS
    /// key over the network's leaf range (`pq::xmss_leaves`) to verify all 40
    /// bytes of `pubkey` against the decrypted account seed, as ERC-8519
    /// requires. Refused while no range is known: a key over another range is
    /// another key.
    pub fn decrypt_pq_verified(&self, password: &str) -> Result<DecryptedPqKeystore> {
        if self.version != ERC8519_KEYSTORE_VERSION {
            return Err(Error::KeystoreVersion(self.version));
        }
        let DecryptedKeystore::PqAccount {
            account_seed,
            pubkey,
            path,
        } = self.decrypt_v5(password, None)?
        else {
            unreachable!("decrypt_v5 always returns PqAccount");
        };
        let leaves = crate::pq::xmss_leaves().ok_or_else(|| {
            self.keystore_error(
                "the leanXMSS leaf range the network's keys are built over is not known yet, so \
                 the keystore's key cannot be checked",
            )
        })?;
        let derived_pubkey = pq_keys::xmss_key(
            &account_seed,
            u64::from(*leaves.start())..=u64::from(*leaves.end()),
        )
        .map_err(|err| self.keystore_error(format!("could not build its key: {err}")))?
        .public_key()
        .to_bytes();
        if derived_pubkey != pubkey {
            return Err(self.keystore_error(format!(
                "keystore pubkey {} does not match leanXMSS key {} derived from its account seed",
                hex::encode(pubkey),
                hex::encode(derived_pubkey)
            )));
        }
        Ok((account_seed, pubkey, path))
    }

    fn decrypt_v4(&self, password: &str) -> Result<Zeroizing<[u8; 32]>> {
        let password = normalize_password(password);
        let derived = self.derive_key::<32>(&password)?;

        let cipher_message = self.decode_hex(&self.crypto.cipher.message)?;
        if !self.checksum_matches(&derived[16..32], &cipher_message)? {
            return Err(Error::KeystoreBadPassword);
        }

        if self.crypto.cipher.function != "aes-128-ctr" {
            return Err(self.keystore_error(format!(
                "unsupported cipher {}",
                self.crypto.cipher.function
            )));
        }

        let iv = self.decode_hex(&self.crypto.cipher.params.iv)?;
        let mut secret = Zeroizing::new(cipher_message);
        self.apply_aes_128_ctr(&derived[..16], &iv, &mut secret)?;

        if secret.len() != 32 {
            return Err(
                self.keystore_error(format!("secret is {} bytes, expected 32", secret.len()))
            );
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&secret);
        Ok(out)
    }

    /// Decrypts a v5 keystore, checking its pubkey's public parameter against
    /// the seed's over `leaves` when given (the full key is checked when it is
    /// built or loaded).
    fn decrypt_v5(
        &self,
        password: &str,
        leaves: Option<&std::ops::RangeInclusive<u32>>,
    ) -> Result<DecryptedKeystore> {
        match self.scheme.as_deref() {
            Some(LEANXMSS_KEYSTORE_SCHEME) => {}
            Some(other) => {
                return Err(self.keystore_error(format!(
                    "unsupported PQ keystore scheme {other:?}, expected {LEANXMSS_KEYSTORE_SCHEME:?}"
                )));
            }
            None => {
                return Err(self.keystore_error("missing required field `scheme` on v5 keystore"));
            }
        }
        let pubkey_text = self
            .pubkey
            .as_deref()
            .ok_or_else(|| self.keystore_error("missing required field `pubkey` on v5 keystore"))?;
        let pubkey = self.parse_v5_pubkey(pubkey_text)?;
        let raw_path = self
            .path
            .as_deref()
            .ok_or_else(|| self.keystore_error("missing required field `path` on v5 keystore"))?;
        let parsed_path = if raw_path.is_empty() {
            None
        } else {
            Some(
                PqAccountPath::parse(raw_path)
                    .map_err(|err| self.keystore_error(err.to_string()))?,
            )
        };
        if self.uuid.is_none() {
            return Err(self.keystore_error("missing required field `uuid` on v5 keystore"));
        }

        let password = normalize_password(password);
        let derived = self.derive_key::<64>(&password)?;

        let cipher_message = self.decode_hex(&self.crypto.cipher.message)?;
        if !self.checksum_matches(&derived[32..64], &cipher_message)? {
            return Err(Error::KeystoreBadPassword);
        }

        if self.crypto.cipher.function != "aes-256-ctr" {
            return Err(self.keystore_error(format!(
                "unsupported cipher {} on v5 keystore, expected aes-256-ctr",
                self.crypto.cipher.function
            )));
        }

        let iv = self.decode_hex(&self.crypto.cipher.params.iv)?;
        let mut secret = Zeroizing::new(cipher_message);
        self.apply_aes_256_ctr(&derived[..32], &iv, &mut secret)?;

        if secret.len() != 32 {
            return Err(
                self.keystore_error(format!("secret is {} bytes, expected 32", secret.len()))
            );
        }
        let mut account_seed = Zeroizing::new([0u8; 32]);
        account_seed.copy_from_slice(&secret);

        let expected_param = leaves.map(|leaves| pq_keys::xmss_public_param(&account_seed, leaves));
        let param_at = XMSS_PUBKEY_SIZE - ethlambda_crypto::lean_xmss::PUBLIC_PARAM_SIZE;
        if expected_param.is_some_and(|expected| pubkey[param_at..] != expected) {
            return Err(self.keystore_error(format!(
                "keystore pubkey {} does not match the leanXMSS public parameter of its account seed",
                hex::encode(pubkey)
            )));
        }

        Ok(DecryptedKeystore::PqAccount {
            account_seed,
            pubkey,
            path: parsed_path,
        })
    }

    fn parse_v5_pubkey(&self, text: &str) -> Result<[u8; XMSS_PUBKEY_SIZE]> {
        let stripped = text.strip_prefix("0x").unwrap_or(text);
        if stripped.len() == 64 {
            return Err(self.keystore_error(
                "v5 keystore pubkey is 32 bytes, a key of leanVM 0.23; this client signs with \
                 the 40-byte keys of leanVM 0.24: make the keys again with a current pq-keys",
            ));
        }
        if stripped.len() != 2 * XMSS_PUBKEY_SIZE
            || !stripped
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(self
                .keystore_error("v5 keystore pubkey must be 80 lowercase hexadecimal characters"));
        }
        let bytes = hex::decode(stripped)
            .map_err(|err| self.keystore_error(format!("bad pubkey hex: {err}")))?;
        bytes
            .try_into()
            .map_err(|_| self.keystore_error("v5 keystore pubkey must be 40 bytes"))
    }

    /// Role recorded in `path`, defaulting to [`PqRole::Validator`] when `path`
    /// is empty.
    pub fn pq_role(path: Option<PqAccountPath>) -> PqRole {
        path.map_or(PqRole::Validator, |parsed| parsed.role)
    }

    /// Run the keystore's KDF over the password, producing an `N`-byte
    /// decryption key (`32` for EIP-2335 v4, `64` for ERC-8519 v5).
    fn derive_key<const N: usize>(&self, password: &[u8]) -> Result<Zeroizing<[u8; N]>> {
        let params = &self.crypto.kdf.params;
        let salt = self.decode_hex(self.string_param(params, "salt")?)?;
        let dklen = self.u64_param(params, "dklen")? as usize;
        if dklen != N {
            return Err(self.keystore_error(format!("dklen is {dklen}, expected {N}")));
        }

        let mut out = Zeroizing::new([0u8; N]);
        match self.crypto.kdf.function.as_str() {
            "scrypt" => {
                let n = self.u64_param(params, "n")?;
                if n < 2 || !n.is_power_of_two() {
                    return Err(self
                        .keystore_error(format!("scrypt n must be a power of two >= 2, got {n}")));
                }
                let r = self.u64_param(params, "r")?;
                let r = u32::try_from(r)
                    .map_err(|_| self.keystore_error(format!("scrypt r={r} out of range")))?;
                let p = self.u64_param(params, "p")?;
                let p = u32::try_from(p)
                    .map_err(|_| self.keystore_error(format!("scrypt p={p} out of range")))?;
                let log_n = n.trailing_zeros() as u8;
                let scrypt_params = scrypt::Params::new(log_n, r, p, N)
                    .map_err(|err| self.keystore_error(format!("bad scrypt params: {err}")))?;
                scrypt::scrypt(password, &salt, &scrypt_params, out.as_mut())
                    .map_err(|err| self.keystore_error(format!("scrypt failed: {err}")))?;
            }
            "pbkdf2" => {
                let c = self.u64_param(params, "c")?;
                let c = u32::try_from(c)
                    .map_err(|_| self.keystore_error(format!("pbkdf2 c={c} out of range")))?;
                let prf = self.string_param(params, "prf")?;
                if prf != "hmac-sha256" {
                    return Err(self.keystore_error(format!("unsupported prf {prf}")));
                }
                pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(password, &salt, c, out.as_mut())
                    .map_err(|err| self.keystore_error(format!("pbkdf2 failed: {err}")))?;
            }
            other => {
                return Err(self.keystore_error(format!("unsupported kdf {other}")));
            }
        }
        Ok(out)
    }

    fn checksum_matches(&self, dk_slice: &[u8], cipher_message: &[u8]) -> Result<bool> {
        if self.crypto.checksum.function != "sha256" {
            return Err(self.keystore_error(format!(
                "unsupported checksum {}",
                self.crypto.checksum.function
            )));
        }
        use sha2::Digest as _;
        let mut hasher = sha2::Sha256::new();
        hasher.update(dk_slice);
        hasher.update(cipher_message);
        let expected = self.decode_hex(&self.crypto.checksum.message)?;
        Ok(hasher.finalize().as_slice() == expected.as_slice())
    }

    fn apply_aes_128_ctr(&self, key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
        use aes::cipher::{KeyIvInit as _, StreamCipher as _};
        type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
        let mut cipher = Aes128Ctr::new_from_slices(key, iv)
            .map_err(|err| self.keystore_error(format!("bad aes key or iv: {err}")))?;
        cipher.apply_keystream(data);
        Ok(())
    }

    fn apply_aes_256_ctr(&self, key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<()> {
        use aes::cipher::{KeyIvInit as _, StreamCipher as _};
        type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
        let mut cipher = Aes256Ctr::new_from_slices(key, iv)
            .map_err(|err| self.keystore_error(format!("bad aes key or iv: {err}")))?;
        cipher.apply_keystream(data);
        Ok(())
    }

    fn decode_hex(&self, value: &str) -> Result<Vec<u8>> {
        hex::decode(value.trim_start_matches("0x"))
            .map_err(|err| self.keystore_error(format!("bad hex: {err}")))
    }

    fn string_param<'a>(&self, params: &'a serde_json::Value, name: &str) -> Result<&'a str> {
        params
            .get(name)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| self.keystore_error(format!("missing kdf param {name}")))
    }

    fn u64_param(&self, params: &serde_json::Value, name: &str) -> Result<u64> {
        params
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| self.keystore_error(format!("missing kdf param {name}")))
    }
}

/// EIP-2335 / ERC-8519 password normalization: NFKD normalization, then
/// stripping the C0, Delete and C1 control codes on Unicode scalar values,
/// then UTF-8 encoding.
fn normalize_password(password: &str) -> Zeroizing<Vec<u8>> {
    use unicode_normalization::UnicodeNormalization as _;
    Zeroizing::new(
        password
            .nfkd()
            .filter(|c| !(*c <= '\u{1f}' || ('\u{7f}'..='\u{9f}').contains(c)))
            .collect::<String>()
            .into_bytes(),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The password from the EIP-2335 and ERC-8519 test vectors.
    const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";

    /// The secret both v4 test keystores encrypt.
    const SECRET: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

    /// The account seed both ERC-8519 v5 test keystores encrypt (ERC-8517 Test Case 0).
    const PQ_ACCOUNT_SEED: &str =
        "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";
    const PQ_PUBKEY: &str =
        "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06";

    const SCRYPT: &str = r#"{
        "crypto": {
            "kdf": {
                "function": "scrypt",
                "params": {
                    "dklen": 32, "n": 262144, "p": 1, "r": 8,
                    "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
                },
                "message": ""
            },
            "checksum": {
                "function": "sha256", "params": {},
                "message": "d2217fe5f3e9a1e34581ef8a78f7c9928e436d36dacc5e846690a5581e8ea484"
            },
            "cipher": {
                "function": "aes-128-ctr",
                "params": { "iv": "264daa3f303d7259501c93d997d84fe6" },
                "message": "06ae90d55fe0a6e9c5c3bc5b170827b2e5cce3929ed3f116c2811e6366dfe20f"
            }
        },
        "description": "This is a test keystore that uses scrypt to secure the secret.",
        "pubkey": "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
        "path": "m/12381/60/3141592653/589793238",
        "uuid": "1d85ae20-35c5-4611-98e8-aa14a633906f",
        "version": 4
    }"#;

    const PBKDF2: &str = r#"{
        "crypto": {
            "kdf": {
                "function": "pbkdf2",
                "params": {
                    "dklen": 32, "c": 262144, "prf": "hmac-sha256",
                    "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
                },
                "message": ""
            },
            "checksum": {
                "function": "sha256", "params": {},
                "message": "8a9f5d9912ed7e75ea794bc5a89bca5f193721d30868ade6f73043c6ea6febf1"
            },
            "cipher": {
                "function": "aes-128-ctr",
                "params": { "iv": "264daa3f303d7259501c93d997d84fe6" },
                "message": "cee03fde2af33149775b7223e7845e4fb2c8ae1792e5f99fe9ecf474cc8c16ad"
            }
        },
        "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
        "pubkey": "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
        "path": "m/12381/60/0/0",
        "uuid": "64625def-3331-4eea-ab6f-782f3ed16a83",
        "version": 4
    }"#;

    const ERC8519_SCRYPT: &str = r#"{
        "crypto": {
            "kdf": {
                "function": "scrypt",
                "params": {
                    "dklen": 64,
                    "n": 262144,
                    "p": 1,
                    "r": 8,
                    "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
                },
                "message": ""
            },
            "checksum": {
                "function": "sha256",
                "params": {},
                "message": "beacf7fc11c7cc9d51031d749e111ba5fcbd0d7afc7e4bac9d071b4deb3a1003"
            },
            "cipher": {
                "function": "aes-256-ctr",
                "params": {
                    "iv": "264daa3f303d7259501c93d997d84fe6"
                },
                "message": "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2"
            }
        },
        "description": "This is a test keystore that uses scrypt to secure the secret.",
        "scheme": "leanxmss",
        "pubkey": "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06",
        "path": "m/5326/3600/1/0/0",
        "uuid": "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
        "version": 5
    }"#;

    pub(crate) const ERC8519_PBKDF2: &str = r#"{
        "crypto": {
            "kdf": {
                "function": "pbkdf2",
                "params": {
                    "dklen": 64,
                    "c": 262144,
                    "prf": "hmac-sha256",
                    "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
                },
                "message": ""
            },
            "checksum": {
                "function": "sha256",
                "params": {},
                "message": "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168"
            },
            "cipher": {
                "function": "aes-256-ctr",
                "params": {
                    "iv": "264daa3f303d7259501c93d997d84fe6"
                },
                "message": "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8"
            }
        },
        "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
        "scheme": "leanxmss",
        "pubkey": "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06",
        "path": "m/5326/3600/1/0/0",
        "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
        "version": 5
    }"#;

    /// An ERC-8519 keystore of `account_seed` under `password`, on
    /// [`ERC8519_PBKDF2`]'s KDF, cipher and path, declaring the leanXMSS
    /// public key the seed derives. For a test that needs a PQ keystore whose
    /// key no other test registers or asserts on.
    pub(crate) fn pq_keystore_json(account_seed: &[u8; 32], password: &str) -> String {
        use sha2::Digest as _;

        let template = Keystore::from_json(ERC8519_PBKDF2).expect("parses");
        let derived = template
            .derive_key::<64>(&normalize_password(password))
            .expect("derives the key");
        let iv = template
            .decode_hex(&template.crypto.cipher.params.iv)
            .expect("hex");
        let mut message = account_seed.to_vec();
        template
            .apply_aes_256_ctr(&derived[..32], &iv, &mut message)
            .expect("encrypts");
        let mut checksum = sha2::Sha256::new();
        checksum.update(&derived[32..64]);
        checksum.update(&message);
        crate::pq::tests::use_test_ranges();
        let leaves = crate::pq::tests::TEST_LEAVES;
        let pubkey = pq_keys::xmss_key(
            account_seed,
            u64::from(*leaves.start())..=u64::from(*leaves.end()),
        )
        .expect("a test range")
        .public_key()
        .to_bytes();

        let mut json: serde_json::Value = serde_json::from_str(ERC8519_PBKDF2).expect("parses");
        json["crypto"]["cipher"]["message"] = hex::encode(&message).into();
        json["crypto"]["checksum"]["message"] = hex::encode(checksum.finalize()).into();
        json["pubkey"] = hex::encode(pubkey).into();
        json.to_string()
    }

    #[test]
    fn decrypts_the_scrypt_vector() {
        let keystore = Keystore::from_json(SCRYPT).expect("parses");
        let secret = keystore.decrypt(PASSWORD).expect("decrypts");
        assert_eq!(hex::encode(*secret), SECRET);
    }

    #[test]
    fn decrypts_the_pbkdf2_vector() {
        let keystore = Keystore::from_json(PBKDF2).expect("parses");
        let secret = keystore.decrypt(PASSWORD).expect("decrypts");
        assert_eq!(hex::encode(*secret), SECRET);
    }

    #[test]
    fn decrypts_and_verifies_erc8519_scrypt_and_pbkdf2_vectors() {
        let scrypt = Keystore::from_json(ERC8519_SCRYPT).expect("parses");
        // v4-only `decrypt` refuses v5 so an account seed is never treated as a BLS key.
        assert!(matches!(
            scrypt.decrypt(PASSWORD),
            Err(Error::KeystoreVersion(5))
        ));
        // The vector names no leaf range, so only decryption is checked here;
        // the key against its seed is checked on a keystore over the test
        // range below.
        let DecryptedKeystore::PqAccount {
            account_seed: seed,
            pubkey,
            path,
        } = scrypt.decrypt_v5(PASSWORD, None).expect("decrypts v5")
        else {
            panic!("expected PqAccount");
        };
        assert_eq!(hex::encode(*seed), PQ_ACCOUNT_SEED);
        assert_eq!(hex::encode(pubkey), PQ_PUBKEY);
        assert_eq!(
            path,
            Some(PqAccountPath {
                chain_id: 1,
                role: PqRole::Validator,
                account: 0,
            })
        );

        let pbkdf2 = Keystore::from_json(ERC8519_PBKDF2).expect("parses");
        let DecryptedKeystore::PqAccount {
            account_seed,
            pubkey: pbkdf2_pubkey,
            path: pbkdf2_path,
        } = pbkdf2.decrypt_v5(PASSWORD, None).expect("decrypts v5")
        else {
            panic!("expected PqAccount");
        };
        assert_eq!(hex::encode(*account_seed), PQ_ACCOUNT_SEED);
        assert_eq!(hex::encode(pbkdf2_pubkey), PQ_PUBKEY);
        assert_eq!(pbkdf2_path, path);

        // Wrong password, unknown scheme, and tampered pubkey are refused.
        assert!(matches!(
            pbkdf2.decrypt_any("wrong"),
            Err(Error::KeystoreBadPassword)
        ));
        let bad_scheme = Keystore::from_json(
            &ERC8519_PBKDF2.replace("\"scheme\": \"leanxmss\"", "\"scheme\": \"unknown\""),
        )
        .unwrap();
        assert!(bad_scheme.decrypt_any(PASSWORD).is_err());
        let short_pubkey =
            Keystore::from_json(&ERC8519_PBKDF2.replace(PQ_PUBKEY, &PQ_PUBKEY[..64])).unwrap();
        assert!(short_pubkey.decrypt_v5(PASSWORD, None).is_err());

        // A keystore over the test range: verified whole, and a tampered
        // pubkey refused, by its public parameter at once.
        let seed = [0x5c; 32];
        let generated = Keystore::from_json(&pq_keystore_json(&seed, PASSWORD)).unwrap();
        let (_, pubkey, _) = generated
            .decrypt_pq_verified(PASSWORD)
            .expect("its key is its seed's");
        let mut tampered = pubkey;
        tampered[XMSS_PUBKEY_SIZE - 1] ^= 1;
        let mut json: serde_json::Value =
            serde_json::from_str(&pq_keystore_json(&seed, PASSWORD)).unwrap();
        json["pubkey"] = hex::encode(tampered).into();
        let tampered = Keystore::from_json(&json.to_string()).unwrap();
        let leaves = crate::pq::tests::TEST_LEAVES;
        assert!(tampered.decrypt_v5(PASSWORD, Some(&leaves)).is_err());
        assert!(tampered.decrypt_pq_verified(PASSWORD).is_err());
    }

    #[test]
    fn rejects_a_wrong_password_before_decrypting() {
        let keystore = Keystore::from_json(SCRYPT).expect("parses");
        let err = keystore
            .decrypt("not the password")
            .expect_err("must reject");
        assert!(matches!(err, Error::KeystoreBadPassword), "got {err:?}");
    }

    #[test]
    fn rejects_an_unsupported_version() {
        let json = SCRYPT.replace("\"version\": 4", "\"version\": 3");
        let keystore = Keystore::from_json(&json).expect("parses");
        let err = keystore.decrypt_any(PASSWORD).expect_err("must reject");
        assert!(matches!(err, Error::KeystoreVersion(3)), "got {err:?}");
    }

    #[test]
    fn rejects_a_non_power_of_two_scrypt_n() {
        let json = SCRYPT.replace("\"n\": 262144", "\"n\": 100000");
        let keystore = Keystore::from_json(&json).expect("parses");
        let err = keystore.decrypt(PASSWORD).expect_err("must reject");
        match &err {
            Error::Keystore { reason, .. } => {
                assert!(reason.contains("power of two"), "got {err:?}");
            }
            _ => panic!("got {err:?}"),
        }
    }

    #[test]
    fn rejects_an_unsupported_kdf_function() {
        let json = SCRYPT.replace("\"function\": \"scrypt\"", "\"function\": \"argon2\"");
        let keystore = Keystore::from_json(&json).expect("parses");
        let err = keystore.decrypt(PASSWORD).expect_err("must reject");
        match &err {
            Error::Keystore { reason, .. } => assert!(reason.contains("argon2"), "got {err:?}"),
            _ => panic!("got {err:?}"),
        }
    }

    #[test]
    fn rejects_an_unsupported_cipher_function() {
        let json = SCRYPT.replace(
            "\"function\": \"aes-128-ctr\"",
            "\"function\": \"aes-256-cbc\"",
        );
        let keystore = Keystore::from_json(&json).expect("parses");
        let err = keystore.decrypt(PASSWORD).expect_err("must reject");
        match &err {
            Error::Keystore { reason, .. } => {
                assert!(reason.contains("aes-256-cbc"), "got {err:?}")
            }
            _ => panic!("got {err:?}"),
        }
    }

    #[test]
    fn rejects_invalid_hex_in_salt() {
        let json = SCRYPT.replace(
            "\"salt\": \"d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3\"",
            "\"salt\": \"not-hex\"",
        );
        let keystore = Keystore::from_json(&json).expect("parses");
        let err = keystore.decrypt(PASSWORD).expect_err("must reject");
        match &err {
            Error::Keystore { reason, .. } => assert!(reason.contains("bad hex"), "got {err:?}"),
            _ => panic!("got {err:?}"),
        }
    }
}
