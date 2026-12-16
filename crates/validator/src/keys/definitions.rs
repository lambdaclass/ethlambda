//! The validator definitions file: which validators this client signs for.
//!
//! One YAML-free, JSON-Lines-free plain list, deliberately separate from the
//! keystores themselves. It is what the keymanager API mutates, so a key
//! imported at runtime is still there after a restart, and so are the fee
//! recipient, graffiti, gas limit and builder configuration it was given.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use ethlambda_types::beacon::primitives::{BlsPubkey, XmssPubkey};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::beacon_node::dto::parse_pubkey;
use crate::builder_config::{BuilderConfigBody, StoredBuilderConfig};
use crate::error::{Error, Result};
use crate::pq::keystore::Erc8519Keystore;
use crate::proposer_settings::{
    GRAFFITI_BYTES, Overrides, ProposerSettings, SettingChange, fee_recipient_from_text,
    fee_recipient_to_text, graffiti_from_text, graffiti_to_text,
};
use crate::secure_fs;

/// The file's name inside the validators directory.
pub const DEFINITIONS_FILE: &str = "validator_definitions.yml";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawDefinition", into = "RawDefinition")]
pub struct ValidatorDefinition {
    /// Whether this validator should perform duties. A disabled entry keeps its
    /// keystore on disk and is simply not loaded.
    pub enabled: bool,
    /// The validator's BLS public key, `0x`-prefixed hex.
    pub voting_public_key: String,
    /// Where the key is and how it signs. Kept at the top level of the entry
    /// in the file, beside a `type` naming it; see [`RawDefinition`].
    pub signing: SigningDefinition,
    /// This validator's own fee recipient, `0x`-prefixed hex, in place of
    /// `--suggested-fee-recipient`. The three fields below are Lighthouse's,
    /// name for name and form for form, so a file Lighthouse wrote loads
    /// here with them. Not the other way round as a rule: saving the file
    /// keeps only the fields this client reads (see [`RawDefinition`]), so
    /// what Lighthouse alone keeps on an entry, its `description` and its
    /// `builder_*` settings, is gone from a file this client has rewritten.
    /// Each is absent from the file, not `null`, when unset.
    pub suggested_fee_recipient: Option<String>,
    /// This validator's own graffiti, as text, in place of `--graffiti`.
    pub graffiti: Option<String>,
    /// This validator's own gas limit.
    pub gas_limit: Option<u64>,
    /// This validator's own gloas builder configuration, in the keymanager
    /// API's `BuilderConfig` form (quoted integers, `0x` hex). This client's
    /// own field, not Lighthouse's (whose `builder_*` fields are not read).
    /// Absent when unset, so a file written before it existed reads, and is
    /// written back, unchanged.
    pub builder_config: Option<BuilderConfigBody>,
}

impl ValidatorDefinition {
    /// The entry's four overrides, parsed. A value the file holds in the
    /// wrong form is an error naming the entry and the field: a validator
    /// proposing to an address the operator did not mean is worse than a
    /// refused start.
    ///
    /// The builder configuration goes through the validation the keymanager's
    /// `POST builder_config` runs, so a hand-edited file is held to the same
    /// rules as a request. One that sets nothing (`builder_config: {}`) is no
    /// configuration.
    pub fn overrides(&self) -> Result<Overrides> {
        let reject = |field: &str, reason: String| Error::Keystore {
            path: format!("validator_definitions.yml entry {}", self.voting_public_key),
            reason: format!("{field} {reason}"),
        };
        let fee_recipient = self
            .suggested_fee_recipient
            .as_deref()
            .map(|text| {
                fee_recipient_from_text(text).map_err(|why| reject("suggested_fee_recipient", why))
            })
            .transpose()?;
        let graffiti = self
            .graffiti
            .as_deref()
            .map(|text| {
                graffiti_from_text(text).ok_or_else(|| {
                    reject(
                        "graffiti",
                        format!(
                            "is {} bytes encoded as UTF-8; the field holds {GRAFFITI_BYTES}",
                            text.len()
                        ),
                    )
                })
            })
            .transpose()?;
        // Refused as `--gas-limit` and the keymanager's `POST gas_limit`
        // refuse it: from gloas this value is signed into the proposer
        // preferences, which cannot be replaced for their dependent root.
        if self.gas_limit == Some(0) {
            return Err(reject(
                "gas_limit",
                "is zero, which cannot be a gas limit".to_string(),
            ));
        }
        let builder_config = self
            .builder_config
            .as_ref()
            .map(|body| {
                StoredBuilderConfig::from_body(body).map_err(|why| reject("builder_config", why))
            })
            .transpose()?
            .filter(|config| !config.is_empty());
        Ok(Overrides {
            fee_recipient,
            graffiti,
            gas_limit: self.gas_limit,
            builder_config,
        })
    }

    /// Write one change into the entry, in the form the file carries.
    pub fn apply(&mut self, change: SettingChange) {
        match change {
            SettingChange::FeeRecipient(address) => {
                self.suggested_fee_recipient = address.as_ref().map(fee_recipient_to_text);
            }
            SettingChange::Graffiti(graffiti) => {
                self.graffiti = graffiti.as_ref().map(graffiti_to_text);
            }
            SettingChange::GasLimit(gas_limit) => self.gas_limit = gas_limit,
            SettingChange::BuilderConfig(config) => {
                self.builder_config = config
                    .filter(|config| !config.is_empty())
                    .map(|config| config.to_body());
            }
        }
    }

    /// Carry another entry's overrides onto this one, for a re-imported key
    /// whose entry is rebuilt from the new keystore.
    pub fn with_overrides_of(mut self, other: &ValidatorDefinition) -> Self {
        self.suggested_fee_recipient = other.suggested_fee_recipient.clone();
        self.graffiti = other.graffiti.clone();
        self.gas_limit = other.gas_limit;
        self.builder_config = other.builder_config.clone();
        self
    }

    /// The 40-byte leanXMSS key the entry names, if it names one: a key the
    /// PQ fork signs with ([`crate::pq`]), never loaded as a BLS key.
    pub fn pq_pubkey(&self) -> Option<XmssPubkey> {
        let text = self.voting_public_key.as_str();
        let bytes = hex::decode(text.strip_prefix("0x").unwrap_or(text)).ok()?;
        bytes.try_into().ok().map(XmssPubkey)
    }

    /// Whether the entry names a leanXMSS key rather than a BLS one.
    pub fn is_pq(&self) -> bool {
        self.pq_pubkey().is_some()
    }

    /// The key the entry names in the 48-byte form this client's records are
    /// keyed by: a BLS key as it is, a leanXMSS key in its request form.
    fn key(&self) -> Result<BlsPubkey> {
        match self.pq_pubkey() {
            Some(pq) => Ok(pq.to_request_key()),
            None => parse_pubkey(&self.voting_public_key),
        }
    }
}

/// How one definition's key signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningDefinition {
    /// An EIP-2335 keystore on disk, decrypted into this process at startup.
    LocalKeystore {
        /// Path to the EIP-2335 keystore.
        voting_keystore_path: PathBuf,
        /// Path to the file holding that keystore's password.
        voting_keystore_password_path: PathBuf,
    },
    /// A Web3Signer holding the key; `url` is the signer's base URL.
    Web3Signer { url: String },
}

/// The `type` of an entry, under the names Lighthouse's definitions file uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SigningKind {
    LocalKeystore,
    Web3signer,
}

/// One entry exactly as the file holds it.
///
/// Every entry is written with a `type`, and one that has a `type` must carry
/// that method's fields and no other's. An entry without one, which is every
/// entry written before remote signers existed, is read by its fields, and is
/// refused when it names both a keystore and a `url`: loading that as either
/// would silently ignore half of what the operator wrote, and loading it as
/// local would bypass the remote signer and its slashing protection.
///
/// A field this client does not read is refused on a web3signer entry and
/// skipped on a local one. On a remote entry it is most likely one of
/// Lighthouse's signer settings (`root_certificate_path`, say), and an
/// operator who set it expects it to take effect: skipped, the key would sign
/// through a connection configured differently from the one they wrote down.
/// A local entry has no such field, so a file Lighthouse wrote, with its own
/// per-validator settings on each entry, still loads.
///
/// A disabled web3signer entry is refused for such a field too, though it is
/// never loaded and the field could not take effect while it stays disabled.
/// The file is rewritten on every keymanager import and delete, and a
/// rewrite keeps only the fields named here, so the entry would lose the
/// field at the first one. Enabled afterwards, it would load with nothing
/// left to refuse it for, which is the silent drop the refusal is there to
/// prevent. Refused at the start, the operator is told while the field is
/// still in the file.
#[derive(Serialize, Deserialize)]
struct RawDefinition {
    enabled: bool,
    voting_public_key: String,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    kind: Option<SigningKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    voting_keystore_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    voting_keystore_password_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    /// The validator's own fee recipient, graffiti and gas limit, read and
    /// written on either kind of entry: they are settings of the validator,
    /// not of how its key signs. Absent, not `null`, when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    suggested_fee_recipient: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    graffiti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gas_limit: Option<u64>,
    /// The validator's own builder configuration; see
    /// [`ValidatorDefinition::builder_config`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    builder_config: Option<BuilderConfigBody>,
    /// Every other field the entry carries, by name: what a web3signer entry
    /// is refused for. Read only, so a rewritten entry holds the fields above
    /// and nothing else.
    #[serde(flatten, skip_serializing)]
    unread: BTreeMap<String, IgnoredAny>,
}

/// The one unread field a web3signer entry may carry. Lighthouse writes
/// `description` on every entry, an empty one included, so refusing it would
/// refuse every remote entry Lighthouse wrote; it is a label, and changes
/// nothing about how the key signs.
const DESCRIPTION_FIELD: &str = "description";

impl TryFrom<RawDefinition> for ValidatorDefinition {
    type Error = String;

    fn try_from(raw: RawDefinition) -> std::result::Result<Self, String> {
        let names_keystore =
            raw.voting_keystore_path.is_some() || raw.voting_keystore_password_path.is_some();
        let names_url = raw.url.is_some();
        let kind = match raw.kind {
            Some(SigningKind::LocalKeystore) if names_url => {
                return Err(format!(
                    "{}: a local_keystore entry must not carry a url",
                    raw.voting_public_key
                ));
            }
            Some(SigningKind::Web3signer) if names_keystore => {
                return Err(format!(
                    "{}: a web3signer entry must not carry keystore paths",
                    raw.voting_public_key
                ));
            }
            Some(kind) => kind,
            None if names_keystore && names_url => {
                return Err(format!(
                    "{}: the entry names both a keystore and a url; remove one, or set \
                     `type: local_keystore` or `type: web3signer`",
                    raw.voting_public_key
                ));
            }
            None if names_url => SigningKind::Web3signer,
            None if names_keystore => SigningKind::LocalKeystore,
            None => {
                return Err(format!(
                    "{}: the entry names no way to sign: it needs keystore paths or a url",
                    raw.voting_public_key
                ));
            }
        };
        if kind == SigningKind::Web3signer {
            let unread: Vec<&str> = raw
                .unread
                .keys()
                .map(String::as_str)
                .filter(|field| *field != DESCRIPTION_FIELD)
                .collect();
            if !unread.is_empty() {
                return Err(format!(
                    "{}: a web3signer entry carries fields this client does not implement: {}",
                    raw.voting_public_key,
                    unread.join(", ")
                ));
            }
        }
        let missing = |field: &str| format!("{}: missing field `{field}`", raw.voting_public_key);
        let signing = match kind {
            SigningKind::LocalKeystore => SigningDefinition::LocalKeystore {
                voting_keystore_path: raw
                    .voting_keystore_path
                    .clone()
                    .ok_or_else(|| missing("voting_keystore_path"))?,
                voting_keystore_password_path: raw
                    .voting_keystore_password_path
                    .clone()
                    .ok_or_else(|| missing("voting_keystore_password_path"))?,
            },
            SigningKind::Web3signer => SigningDefinition::Web3Signer {
                url: raw.url.clone().ok_or_else(|| missing("url"))?,
            },
        };
        Ok(Self {
            enabled: raw.enabled,
            voting_public_key: raw.voting_public_key,
            signing,
            suggested_fee_recipient: raw.suggested_fee_recipient,
            graffiti: raw.graffiti,
            gas_limit: raw.gas_limit,
            builder_config: raw.builder_config,
        })
    }
}

impl From<ValidatorDefinition> for RawDefinition {
    fn from(definition: ValidatorDefinition) -> Self {
        let (kind, voting_keystore_path, voting_keystore_password_path, url) =
            match definition.signing {
                SigningDefinition::LocalKeystore {
                    voting_keystore_path,
                    voting_keystore_password_path,
                } => (
                    SigningKind::LocalKeystore,
                    Some(voting_keystore_path),
                    Some(voting_keystore_password_path),
                    None,
                ),
                SigningDefinition::Web3Signer { url } => {
                    (SigningKind::Web3signer, None, None, Some(url))
                }
            };
        Self {
            enabled: definition.enabled,
            voting_public_key: definition.voting_public_key,
            kind: Some(kind),
            voting_keystore_path,
            voting_keystore_password_path,
            url,
            suggested_fee_recipient: definition.suggested_fee_recipient,
            graffiti: definition.graffiti,
            gas_limit: definition.gas_limit,
            builder_config: definition.builder_config,
            unread: BTreeMap::new(),
        }
    }
}

impl SigningDefinition {
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Web3Signer { .. })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ValidatorDefinitions(pub Vec<ValidatorDefinition>);

impl ValidatorDefinitions {
    /// Read the definitions file from a validators directory, returning an empty
    /// set if it does not exist yet.
    pub fn open(validators_dir: &Path) -> Result<Self> {
        let path = validators_dir.join(DEFINITIONS_FILE);
        match std::fs::read_to_string(&path) {
            Ok(contents) => serde_yaml_ng::from_str(&contents).map_err(|err| Error::Keystore {
                path: path.display().to_string(),
                reason: err.to_string(),
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(Error::Io {
                path: path.display().to_string(),
                source: err,
            }),
        }
    }

    /// Write the definitions back, replacing the file.
    ///
    /// Through [`secure_fs::write_private_durably`] rather than truncating in
    /// place. The keymanager API calls this while validators are signing, and
    /// a crash partway through an in-place write would leave a truncated file
    /// that stops the client booting, losing every validator rather than the
    /// one being changed.
    pub fn save(&self, validators_dir: &Path) -> Result<()> {
        let path = validators_dir.join(DEFINITIONS_FILE);
        let contents = serde_yaml_ng::to_string(self).map_err(|err| Error::Keystore {
            path: path.display().to_string(),
            reason: err.to_string(),
        })?;

        // An after-rename failure is `Error::Unflushed`: the file is replaced
        // and every reader sees the new one, only its survival of a power loss
        // is in doubt. What that means is the caller's to decide. An import
        // can count it as written (a lost entry only removes a key), a delete
        // cannot (a lost removal brings a key back).
        secure_fs::write_private_durably(&path, contents).map_err(|err| {
            let path = path.display().to_string();
            if err.after_rename {
                Error::Unflushed {
                    path,
                    source: err.source,
                }
            } else {
                Error::Io {
                    path,
                    source: err.source,
                }
            }
        })
    }

    /// The entries that should be loaded and signed with.
    /// Write a definitions file for a validators directory that has none, by
    /// discovering the keystores laid out the way Lighthouse lays them out:
    /// `<validators_dir>/<0xpubkey>/voting-keystore.json`, each with its
    /// password in `<secrets_dir>/<0xpubkey>`. This is the layout
    /// `eth2-val-tools`, `staking-deposit-cli` imports and ethereum-package
    /// produce, and what Lighthouse's own client discovers without a
    /// definitions file.
    ///
    /// Does nothing when the file already exists: it is the operator's (and the
    /// keymanager's) record of which validators run, and rescanning would
    /// resurrect a key the keymanager deleted. The public key is read from each
    /// keystore; `ValidatorStore::load` then checks it against the decrypted
    /// secret as it does for every definition. Returns how many were written.
    pub fn discover_if_absent(validators_dir: &Path, secrets_dir: &Path) -> Result<usize> {
        if validators_dir.join(DEFINITIONS_FILE).exists() {
            return Ok(0);
        }
        let entries = std::fs::read_dir(validators_dir).map_err(|source| Error::Io {
            path: validators_dir.display().to_string(),
            source,
        })?;
        let mut definitions = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| Error::Io {
                path: validators_dir.display().to_string(),
                source,
            })?;
            let keystore_path = entry.path().join("voting-keystore.json");
            if !keystore_path.is_file() {
                continue;
            }
            let json = std::fs::read_to_string(&keystore_path).map_err(|source| Error::Io {
                path: keystore_path.display().to_string(),
                source,
            })?;
            // pq-keys lays its ERC-8519 keystores out the same way; one of a
            // leanVM this client cannot use is refused here, by name.
            let pubkey = if crate::pq::keystore::is_leanxmss(&json) {
                let source = keystore_path.display().to_string();
                let keystore = Erc8519Keystore::from_json(&json, &source)?;
                hex::encode(keystore.xmss_pubkey().0)
            } else {
                crate::keys::keystore::Keystore::from_json(&json)
                    .ok()
                    .and_then(|keystore| keystore.pubkey)
                    .ok_or_else(|| Error::Keystore {
                        path: keystore_path.display().to_string(),
                        reason: "a discovered keystore must name its public key".to_string(),
                    })?
            };
            let pubkey = format!("0x{}", pubkey.trim_start_matches("0x"));
            // Absolute, whatever the directories were given as. A relative
            // path in this file is read as relative to the validators
            // directory (`ValidatorStore::load`), so one written as it was
            // found, relative to the working directory, would be looked for
            // under that directory a second time: `--validators-dir keys`
            // wrote `keys/0x…/voting-keystore.json` and then failed to start
            // on `keys/keys/0x…/voting-keystore.json`.
            definitions.push(ValidatorDefinition {
                enabled: true,
                signing: SigningDefinition::LocalKeystore {
                    voting_keystore_path: absolute(&keystore_path)?,
                    voting_keystore_password_path: absolute(&secrets_dir.join(&pubkey))?,
                },
                voting_public_key: pubkey,
                suggested_fee_recipient: None,
                graffiti: None,
                gas_limit: None,
                builder_config: None,
            });
        }
        definitions.extend(discover_flat_pq_keystores(validators_dir, secrets_dir)?);
        // Directory order is not stable across filesystems; sorting makes the
        // written file reproducible.
        definitions.sort_by(|a, b| a.voting_public_key.cmp(&b.voting_public_key));
        let count = definitions.len();
        if count > 0 {
            Self(definitions).save(validators_dir)?;
        }
        Ok(count)
    }

    pub fn enabled(&self) -> impl Iterator<Item = &ValidatorDefinition> {
        self.0.iter().filter(|definition| definition.enabled)
    }

    /// Where the entry that speaks for `pubkey` is: the first enabled one
    /// naming it, or the first one naming it when none is enabled.
    ///
    /// Nothing refuses a file that names one key twice, and the usual way to
    /// get one is a disabled entry left from an earlier setup beside the
    /// enabled entry the key is loaded from. The enabled one is what the
    /// next start reads the key's settings from ([`Self::seed_overrides`]),
    /// so it is the one a settings change is written to and a re-import
    /// replaces: written to whichever came first, a change could land on an
    /// entry no start ever reads, answered as made and gone at the restart.
    ///
    /// Compared as keys, not as text: a hand-written entry may spell its key
    /// in upper case or without the `0x`.
    pub fn position_of(&self, pubkey: &BlsPubkey) -> Option<usize> {
        let names = |definition: &ValidatorDefinition| {
            definition.key().is_ok_and(|parsed| parsed == *pubkey)
        };
        self.0
            .iter()
            .position(|definition| definition.enabled && names(definition))
            .or_else(|| self.0.iter().position(names))
    }

    /// Install every enabled entry's overrides into `settings`, returning how
    /// many keys were given one. What startup does before it loads the keys,
    /// so a malformed value refuses the start before any keystore is
    /// decrypted. A disabled entry keeps its fields in the file for when it
    /// is enabled again, and is skipped here as its key is skipped by `load`.
    ///
    /// Of several enabled entries naming one key, the first speaks for it,
    /// as [`Self::position_of`] has it, so what is read here is what a
    /// settings change wrote.
    pub fn seed_overrides(&self, settings: &ProposerSettings) -> Result<usize> {
        let mut spoken_for = HashSet::new();
        let mut seeded = 0;
        for definition in self.enabled() {
            let overrides = definition.overrides()?;
            let pubkey = match definition.key() {
                Ok(pubkey) => pubkey,
                // Names no key, so there is nothing to seed. Loading the
                // keys is what refuses the entry.
                Err(_) if overrides.is_empty() => continue,
                Err(err) => {
                    return Err(Error::Keystore {
                        path: format!(
                            "validator_definitions.yml entry {}",
                            definition.voting_public_key
                        ),
                        reason: format!("the voting_public_key is unreadable: {err}"),
                    });
                }
            };
            if !spoken_for.insert(pubkey) || overrides.is_empty() {
                continue;
            }
            settings.seed(&pubkey, overrides);
            seeded += 1;
        }
        Ok(seeded)
    }

    /// Every entry beside the key it names, each `voting_public_key` decoded
    /// once.
    ///
    /// What a caller asking about several keys builds its lookup from, rather
    /// than decoding every entry again for each key it asks about. An entry
    /// whose `voting_public_key` does not parse names no key and is left
    /// out: nothing can ask for it by key, and [`Self::remove_where`] keeps
    /// it, so no caller may count it as found.
    pub fn keyed(&self) -> impl Iterator<Item = (BlsPubkey, &ValidatorDefinition)> {
        self.0.iter().filter_map(|definition| {
            let pubkey = definition.key().ok()?;
            Some((pubkey, definition))
        })
    }

    /// Drop every entry `drop` names, judged by its key and by how it signs.
    /// An entry whose key does not parse is kept; see [`Self::keyed`].
    pub fn remove_where(&mut self, drop: impl Fn(&BlsPubkey, &SigningDefinition) -> bool) {
        self.0.retain(|definition| match definition.key() {
            Ok(pubkey) => !drop(&pubkey, &definition.signing),
            Err(_) => true,
        });
    }
}

/// The leanXMSS keystores of the flat layout Teku reads and eth2-val-tools
/// writes for it: `<validators_dir>/0x<pubkey>.json`, the password in
/// `<secrets_dir>/0x<pubkey>.txt` or, failing that, `<secrets_dir>/0x<pubkey>`.
/// Only ERC-8519 keystores: a BLS keystore in this layout, or any other JSON
/// file the directory holds (the slashing-protection record), is left alone.
fn discover_flat_pq_keystores(
    validators_dir: &Path,
    secrets_dir: &Path,
) -> Result<Vec<ValidatorDefinition>> {
    let entries = std::fs::read_dir(validators_dir).map_err(|source| Error::Io {
        path: validators_dir.display().to_string(),
        source,
    })?;
    let mut definitions = Vec::new();
    for entry in entries.flatten() {
        let keystore_path = entry.path();
        if !keystore_path.is_file()
            || keystore_path.extension().and_then(|ext| ext.to_str()) != Some("json")
        {
            continue;
        }
        let Ok(json) = std::fs::read_to_string(&keystore_path) else {
            continue;
        };
        if !crate::pq::keystore::is_leanxmss(&json) {
            continue;
        }
        // A leanXMSS keystore this client cannot use (leanVM 0.23's) is
        // refused by name rather than left out.
        let source = keystore_path.display().to_string();
        let keystore = Erc8519Keystore::from_json(&json, &source)?;
        let pubkey = format!("0x{}", hex::encode(keystore.xmss_pubkey().0));
        let stem = keystore_path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_string();
        let teku = secrets_dir.join(format!("{stem}.txt"));
        let password = if teku.is_file() {
            teku
        } else {
            secrets_dir.join(&stem)
        };
        definitions.push(ValidatorDefinition {
            enabled: true,
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: absolute(&keystore_path)?,
                voting_keystore_password_path: absolute(&password)?,
            },
            voting_public_key: pubkey,
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        });
    }
    Ok(definitions)
}

/// `path` made absolute against the working directory, without touching the
/// filesystem: no symlink is followed, and the path need not exist.
fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A keystore file naming `pubkey`, in the minimal shape discovery reads.
    fn write_keystore(dir: &Path, pubkey: &str) {
        let key_dir = dir.join(format!("0x{pubkey}"));
        std::fs::create_dir_all(&key_dir).unwrap();
        let json = serde_json::json!({
            "crypto": {
                "kdf": { "function": "pbkdf2", "params": { "dklen": 32, "c": 1, "prf": "hmac-sha256", "salt": "00" }, "message": "" },
                "checksum": { "function": "sha256", "params": {}, "message": "00" },
                "cipher": { "function": "aes-128-ctr", "params": { "iv": "00" }, "message": "00" }
            },
            "pubkey": pubkey,
            "path": "",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "version": 4
        });
        std::fs::write(key_dir.join("voting-keystore.json"), json.to_string()).unwrap();
    }

    #[test]
    fn keystores_in_the_lighthouse_layout_are_discovered_when_no_file_exists() {
        let validators = tempfile::tempdir().unwrap();
        let secrets = tempfile::tempdir().unwrap();
        write_keystore(validators.path(), "bb");
        write_keystore(validators.path(), "aa");
        std::fs::create_dir(validators.path().join("not-a-key")).unwrap();

        let written =
            ValidatorDefinitions::discover_if_absent(validators.path(), secrets.path()).unwrap();
        assert_eq!(written, 2);
        let definitions = ValidatorDefinitions::open(validators.path()).unwrap();
        assert_eq!(definitions.0[0].voting_public_key, "0xaa");
        assert_eq!(
            definitions.0[0].signing,
            SigningDefinition::LocalKeystore {
                voting_keystore_path: validators.path().join("0xaa").join("voting-keystore.json"),
                voting_keystore_password_path: secrets.path().join("0xaa"),
            }
        );
        assert!(definitions.0.iter().all(|definition| definition.enabled));
    }

    /// Directories given relative to the working directory are written to
    /// the file as absolute paths. A relative path there is read against the
    /// validators directory, so writing them as found pointed the loader at
    /// `<validators-dir>/<validators-dir>/0x…` and the client did not start.
    #[test]
    fn keystores_discovered_under_relative_directories_are_written_absolute() {
        // Under the working directory, so that a relative path reaches them.
        // `tempfile` hands the directories back absolute, hence the strip.
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        let under_here = |prefix: &str| {
            let dir = tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(".")
                .unwrap();
            let absolute = dir.path().canonicalize().unwrap();
            let relative = absolute.strip_prefix(&here).unwrap().to_path_buf();
            (dir, relative)
        };
        let (_validators_dir, validators) = under_here("relative-validators-");
        let (_secrets_dir, secrets) = under_here("relative-secrets-");
        assert!(validators.is_relative() && secrets.is_relative());
        write_keystore(&validators, "aa");

        let written = ValidatorDefinitions::discover_if_absent(&validators, &secrets).unwrap();
        assert_eq!(written, 1);

        let definitions = ValidatorDefinitions::open(&validators).unwrap();
        let SigningDefinition::LocalKeystore {
            voting_keystore_path,
            voting_keystore_password_path,
        } = &definitions.0[0].signing
        else {
            panic!("a local keystore");
        };
        assert!(voting_keystore_path.is_absolute());
        assert!(
            voting_keystore_path.is_file(),
            "it names the keystore found"
        );
        assert_eq!(
            voting_keystore_password_path,
            &std::path::absolute(&secrets).unwrap().join("0xaa")
        );
        // What the loader does with a path from the file: an absolute one is
        // taken as it is, where the relative one was joined onto the
        // validators directory again.
        assert_eq!(&validators.join(voting_keystore_path), voting_keystore_path);
    }

    #[test]
    fn an_existing_definitions_file_is_never_rescanned() {
        let validators = tempfile::tempdir().unwrap();
        let secrets = tempfile::tempdir().unwrap();
        write_keystore(validators.path(), "aa");
        ValidatorDefinitions(Vec::new())
            .save(validators.path())
            .unwrap();

        let written =
            ValidatorDefinitions::discover_if_absent(validators.path(), secrets.path()).unwrap();
        assert_eq!(written, 0);
        assert!(
            ValidatorDefinitions::open(validators.path())
                .unwrap()
                .0
                .is_empty()
        );
    }

    fn definition(pubkey: &str, enabled: bool) -> ValidatorDefinition {
        ValidatorDefinition {
            enabled,
            voting_public_key: pubkey.to_string(),
            signing: SigningDefinition::LocalKeystore {
                voting_keystore_path: PathBuf::from("keystore.json"),
                voting_keystore_password_path: PathBuf::from("password.txt"),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        }
    }

    fn remote_definition(pubkey: &str, url: &str) -> ValidatorDefinition {
        ValidatorDefinition {
            enabled: true,
            voting_public_key: pubkey.to_string(),
            signing: SigningDefinition::Web3Signer {
                url: url.to_string(),
            },
            suggested_fee_recipient: None,
            graffiti: None,
            gas_limit: None,
            builder_config: None,
        }
    }

    /// An entry with no overrides is written without the three fields: they
    /// are absent, not `null`, so a file this client writes stays readable by
    /// a reader that predates them.
    #[test]
    fn an_entry_without_overrides_is_written_without_the_fields() {
        let yaml = serde_yaml_ng::to_string(&ValidatorDefinitions(vec![
            definition("0xaa", true),
            remote_definition("0xbb", "https://signer:9000"),
        ]))
        .expect("serializes");
        assert!(!yaml.contains("suggested_fee_recipient"), "{yaml}");
        assert!(!yaml.contains("graffiti"), "{yaml}");
        assert!(!yaml.contains("gas_limit"), "{yaml}");
    }

    /// The overrides are the validator's, whichever way its key signs: they
    /// round trip on a local entry and on a remote one alike.
    #[test]
    fn overrides_round_trip_through_the_file() {
        use ethlambda_types::beacon::primitives::H160;

        let dir = tempfile::tempdir().expect("temp dir");
        let with_overrides = |mut entry: ValidatorDefinition| {
            entry.apply(SettingChange::FeeRecipient(Some(H160([0xbb; 20]))));
            entry.apply(SettingChange::Graffiti(Some(
                graffiti_from_text("hello").expect("fits"),
            )));
            entry.apply(SettingChange::GasLimit(Some(30_000_000)));
            entry
        };
        let local = with_overrides(definition("0xaa", true));
        let remote = with_overrides(remote_definition("0xbb", "https://signer:9000"));
        ValidatorDefinitions(vec![
            local.clone(),
            remote.clone(),
            definition("0xcc", true),
        ])
        .save(dir.path())
        .expect("saves");

        let read = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(read.0[0], local);
        assert_eq!(read.0[1], remote);
        for entry in &read.0[..2] {
            assert_eq!(
                entry.overrides().expect("parses"),
                Overrides {
                    fee_recipient: Some(H160([0xbb; 20])),
                    graffiti: Some(graffiti_from_text("hello").expect("fits")),
                    gas_limit: Some(30_000_000),
                    builder_config: None,
                }
            );
        }
        assert_eq!(read.0[2].overrides().expect("parses"), Overrides::default());
    }

    /// Lighthouse's own file, fields it writes that this client does not
    /// included, reads here with the three overrides picked up.
    #[test]
    fn a_lighthouse_written_entry_parses_with_its_overrides() {
        use ethlambda_types::beacon::primitives::H160;

        let yaml = format!(
            "- enabled: true\n  voting_public_key: 0x{}\n  description: \"\"\n  \
             graffiti: from lighthouse\n  suggested_fee_recipient: 0x{}\n  gas_limit: 36000000\n  \
             builder_proposals: false\n  type: local_keystore\n  \
             voting_keystore_path: /keys/voting-keystore.json\n  \
             voting_keystore_password_path: /secrets/password\n",
            "ab".repeat(48),
            "cd".repeat(20)
        );
        let definitions: ValidatorDefinitions = serde_yaml_ng::from_str(&yaml).expect("parses");
        let overrides = definitions.0[0].overrides().expect("valid");
        assert_eq!(overrides.fee_recipient, Some(H160([0xcd; 20])));
        assert_eq!(
            overrides.graffiti,
            Some(graffiti_from_text("from lighthouse").expect("fits"))
        );
        assert_eq!(overrides.gas_limit, Some(36_000_000));
    }

    /// The builder configuration is persisted in the keymanager's own text
    /// form, only what was set, and reads back to the same configuration; a
    /// file without the field (every file written before it existed) reads
    /// with none and is written back without it.
    #[test]
    fn a_builder_config_round_trips_and_an_older_file_reads_unchanged() {
        let dir = tempfile::tempdir().expect("temp dir");
        let body: BuilderConfigBody = serde_json::from_value(serde_json::json!({
            "min_bid": "10",
            "builders": [
                { "url": "https://b.example", "auth_data": "0xABcd" },
                { "url": "https://c.example", "max_execution_payment": "7" },
            ],
        }))
        .expect("a body");
        let stored = StoredBuilderConfig::from_body(&body).expect("valid");
        let mut entry = definition(&format!("0x{}", "11".repeat(48)), true);
        entry.apply(SettingChange::BuilderConfig(Some(stored.clone())));
        ValidatorDefinitions(vec![entry.clone(), definition("0xcc", true)])
            .save(dir.path())
            .expect("saves");

        let yaml = std::fs::read_to_string(dir.path().join(DEFINITIONS_FILE)).expect("reads");
        assert!(yaml.contains("builder_config:"), "{yaml}");
        assert!(yaml.contains("auth_data: '0xabcd'"), "{yaml}");
        assert!(
            !yaml.contains("builder_boost_factor"),
            "unset stays unset: {yaml}"
        );
        assert_eq!(yaml.matches("builder_config").count(), 1, "{yaml}");

        let read = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(read.0[0], entry);
        assert_eq!(
            read.0[0].overrides().expect("valid").builder_config,
            Some(stored)
        );
        assert_eq!(read.0[1].builder_config, None);

        let older = format!(
            "- enabled: true\n  voting_public_key: 0x{}\n  type: local_keystore\n  \
             voting_keystore_path: /keys/k.json\n  voting_keystore_password_path: /secrets/p\n",
            "ab".repeat(48)
        );
        let definitions: ValidatorDefinitions = serde_yaml_ng::from_str(&older).expect("parses");
        assert_eq!(definitions.0[0].builder_config, None);
        assert_eq!(
            definitions.0[0].overrides().expect("valid"),
            Overrides::default()
        );
        let rewritten = serde_yaml_ng::to_string(&definitions).expect("serializes");
        assert!(!rewritten.contains("builder_config"), "{rewritten}");
    }

    /// A hand-edited builder configuration is held to the keymanager's rules,
    /// so a bad one refuses the start and names the field, without echoing a
    /// URL; one that sets nothing is no configuration.
    #[test]
    fn a_bad_builder_config_in_the_file_refuses_the_start() {
        let mut entry = definition("0xaa", true);
        entry.builder_config = Some(
            serde_json::from_value(serde_json::json!({
                "builders": [{ "url": "ftp://user:secret@b.example" }]
            }))
            .expect("a body"),
        );
        let err = entry.overrides().expect_err("not http");
        let text = err.to_string();
        assert!(
            text.contains("builder_config") && text.contains("builders[0].url"),
            "{text}"
        );
        assert!(!text.contains("secret"), "{text}");

        let mut entry = definition("0xaa", true);
        entry.builder_config = Some(BuilderConfigBody::default());
        assert_eq!(entry.overrides().expect("valid").builder_config, None);

        let unknown = "- enabled: true\n  voting_public_key: 0xaa\n  type: local_keystore\n  \
                       voting_keystore_path: /k\n  voting_keystore_password_path: /p\n  \
                       builder_config:\n    minimum_bid: '5'\n";
        assert!(serde_yaml_ng::from_str::<ValidatorDefinitions>(unknown).is_err());
    }

    /// A re-imported key keeps the builder configuration its entry carried,
    /// beside its other overrides.
    #[test]
    fn a_reimported_entry_keeps_its_builder_config() {
        let mut previous = definition("0xaa", true);
        previous.builder_config = Some(BuilderConfigBody {
            min_bid: Some("3".to_string()),
            ..Default::default()
        });
        let rebuilt = definition("0xaa", true).with_overrides_of(&previous);
        assert_eq!(rebuilt.builder_config, previous.builder_config);
    }

    #[test]
    fn a_malformed_override_is_an_error_naming_the_field() {
        let mut entry = definition("0xaa", true);
        entry.suggested_fee_recipient = Some("0x1234".to_string());
        let err = entry.overrides().expect_err("two bytes is not an address");
        assert!(
            err.to_string().contains("suggested_fee_recipient") && err.to_string().contains("0xaa"),
            "got {err}"
        );

        let mut entry = definition("0xaa", true);
        entry.graffiti = Some("a".repeat(GRAFFITI_BYTES + 1));
        let err = entry.overrides().expect_err("33 bytes does not fit");
        assert!(err.to_string().contains("graffiti"), "got {err}");

        let mut entry = definition("0xaa", true);
        entry.gas_limit = Some(0);
        let err = entry.overrides().expect_err("a zero gas limit is refused");
        assert!(err.to_string().contains("gas_limit"), "got {err}");
    }

    /// Startup seeding: enabled entries' overrides land in the settings, a
    /// disabled entry's do not.
    #[test]
    fn seeding_installs_enabled_entries_overrides_only() {
        use ethlambda_types::beacon::primitives::{BlsPubkey, Bytes32, H160};

        let enabled_key = format!("0x{}", "11".repeat(48));
        let disabled_key = format!("0x{}", "22".repeat(48));
        let mut enabled = definition(&enabled_key, true);
        enabled.apply(SettingChange::FeeRecipient(Some(H160([0xbb; 20]))));
        let mut disabled = definition(&disabled_key, false);
        disabled.apply(SettingChange::GasLimit(Some(1)));
        let definitions = ValidatorDefinitions(vec![enabled, disabled, definition("0xcc", true)]);

        let settings = ProposerSettings::new(Bytes32::ZERO, None);
        let seeded = definitions.seed_overrides(&settings).expect("seeds");
        assert_eq!(seeded, 1);
        assert_eq!(
            settings.fee_recipient(&BlsPubkey([0x11; 48])),
            Some(H160([0xbb; 20]))
        );
        assert_eq!(
            settings.overrides(&BlsPubkey([0x22; 48])),
            Overrides::default()
        );
    }

    /// Where a file names one key twice, the first enabled entry speaks for
    /// it, to the lookup a settings change and a re-import go through and to
    /// the seeding a start does alike. A disabled entry speaks only when no
    /// enabled one does, and a key is found however the file spells it.
    #[test]
    fn the_first_enabled_entry_speaks_for_a_key_named_twice() {
        use ethlambda_types::beacon::primitives::{BlsPubkey, Bytes32};

        let key = BlsPubkey([0x11; 48]);
        let spelled = |text: String, enabled: bool, graffiti: &str| {
            let mut entry = definition(&text, enabled);
            entry.graffiti = Some(graffiti.to_string());
            entry
        };
        let lower = format!("0x{}", "11".repeat(48));
        let definitions = ValidatorDefinitions(vec![
            spelled(lower.clone(), false, "disabled"),
            spelled("11".repeat(48).to_uppercase(), true, "first enabled"),
            spelled(lower.clone(), true, "second enabled"),
        ]);
        assert_eq!(definitions.position_of(&key), Some(1));

        let settings = ProposerSettings::new(Bytes32::ZERO, None);
        assert_eq!(definitions.seed_overrides(&settings).expect("seeds"), 1);
        assert_eq!(settings.graffiti(&key), graffiti_from_text("first enabled"));

        let only_disabled = ValidatorDefinitions(vec![
            definition("0xaa", true),
            spelled(lower, false, "disabled"),
        ]);
        assert_eq!(only_disabled.position_of(&key), Some(1));
        assert_eq!(
            only_disabled.position_of(&BlsPubkey([0x22; 48])),
            None,
            "a key no entry names"
        );
    }

    #[test]
    fn clearing_an_override_removes_the_field() {
        let mut entry = definition("0xaa", true);
        entry.apply(SettingChange::GasLimit(Some(1)));
        entry.apply(SettingChange::GasLimit(None));
        assert_eq!(entry, definition("0xaa", true));
    }

    /// A file written before remote signers existed has no `url` and no tag,
    /// and must read back as the local entry it always was.
    #[test]
    fn a_pre_remote_signer_file_still_parses() {
        let dir = tempfile::tempdir().expect("temp dir");
        let legacy = "- enabled: true\n  voting_public_key: '0xaa'\n  \
                      voting_keystore_path: keystore.json\n  \
                      voting_keystore_password_path: password.txt\n";
        std::fs::write(dir.path().join(DEFINITIONS_FILE), legacy).expect("writes");

        let read = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(read.0, vec![definition("0xaa", true)]);
    }

    #[test]
    fn remote_and_local_entries_round_trip_together() {
        let dir = tempfile::tempdir().expect("temp dir");
        let written = ValidatorDefinitions(vec![
            definition("0xaa", true),
            remote_definition("0xbb", "https://signer:9000"),
        ]);
        written.save(dir.path()).expect("saves");

        let text = std::fs::read_to_string(dir.path().join(DEFINITIONS_FILE)).expect("reads");
        assert!(text.contains("url: https://signer:9000"), "{text}");
        assert!(text.contains("type: web3signer"), "{text}");
        assert!(text.contains("type: local_keystore"), "{text}");

        let read = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(read.0, written.0);
        assert!(read.0[1].signing.is_remote());
        assert!(!read.0[0].signing.is_remote());
    }

    /// An entry with neither a keystore nor a URL describes no way to sign,
    /// and must be refused rather than read as one of the variants.
    #[test]
    fn an_entry_with_no_signing_method_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            dir.path().join(DEFINITIONS_FILE),
            "- enabled: true\n  voting_public_key: '0xaa'\n",
        )
        .expect("writes");
        assert!(ValidatorDefinitions::open(dir.path()).is_err());
    }

    /// Open a definitions file holding `yaml`, rendering a refusal as text.
    fn open_text(yaml: &str) -> std::result::Result<ValidatorDefinitions, String> {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join(DEFINITIONS_FILE), yaml).expect("writes");
        ValidatorDefinitions::open(dir.path()).map_err(|err| err.to_string())
    }

    /// An entry naming both a keystore and a url must not load as either:
    /// read as local, it would sign in this process and bypass the remote
    /// signer's slashing protection without a word.
    #[test]
    fn an_untyped_entry_with_two_signing_methods_is_refused() {
        let err = open_text(
            "- enabled: true\n  voting_public_key: '0xaa'\n  \
             voting_keystore_path: keystore.json\n  \
             voting_keystore_password_path: password.txt\n  \
             url: https://signer:9000\n",
        )
        .expect_err("ambiguous entry");
        assert!(err.contains("both a keystore and a url"), "{err}");
    }

    #[test]
    fn a_typed_entry_must_carry_only_its_own_fields() {
        let local_with_url = open_text(
            "- enabled: true\n  voting_public_key: '0xaa'\n  type: local_keystore\n  \
             voting_keystore_path: keystore.json\n  \
             voting_keystore_password_path: password.txt\n  \
             url: https://signer:9000\n",
        );
        assert!(local_with_url.is_err());
        let remote_with_keystore = open_text(
            "- enabled: true\n  voting_public_key: '0xaa'\n  type: web3signer\n  \
             url: https://signer:9000\n  voting_keystore_path: keystore.json\n",
        );
        assert!(remote_with_keystore.is_err());
        let remote = open_text(
            "- enabled: true\n  voting_public_key: '0xaa'\n  type: web3signer\n  \
             url: https://signer:9000\n",
        )
        .expect("a well-formed remote entry");
        assert_eq!(
            remote.0,
            vec![remote_definition("0xaa", "https://signer:9000")]
        );
    }

    /// The refusal names what is missing, rather than serde's generic "did
    /// not match any variant".
    #[test]
    fn a_local_entry_missing_its_password_path_names_the_field() {
        let err = open_text(
            "- enabled: true\n  voting_public_key: '0xaa'\n  \
             voting_keystore_path: keystore.json\n",
        )
        .expect_err("incomplete entry");
        assert!(err.contains("voting_keystore_password_path"), "{err}");
    }

    /// A field this client does not implement is reported on a remote entry,
    /// not ignored: an operator who set `root_certificate_path` expects it to
    /// take effect. Every such field is named, whether the entry says its
    /// `type` or is read as remote by its `url`.
    #[test]
    fn an_unimplemented_field_on_a_remote_entry_is_refused() {
        let typed = open_text(
            "- enabled: true\n  voting_public_key: '0xaa'\n  type: web3signer\n  \
             url: https://signer:9000\n  root_certificate_path: ca.pem\n  \
             request_timeout_ms: 500\n",
        )
        .expect_err("unimplemented fields");
        assert!(
            typed.contains("request_timeout_ms, root_certificate_path"),
            "{typed}"
        );

        let untyped = open_text(
            "- enabled: true\n  voting_public_key: '0xaa'\n  \
             url: https://signer:9000\n  client_identity_path: identity.p12\n",
        )
        .expect_err("unimplemented field");
        assert!(untyped.contains("client_identity_path"), "{untyped}");
    }

    /// A disabled remote entry is refused for the same field, deliberately:
    /// the file would otherwise load, and the first rewrite would drop the
    /// field, so nothing could refuse the entry once it was enabled. The
    /// second half is what makes that so.
    #[test]
    fn an_unimplemented_field_on_a_disabled_remote_entry_is_refused_too() {
        let disabled = open_text(
            "- enabled: false\n  voting_public_key: '0xaa'\n  type: web3signer\n  \
             url: https://signer:9000\n  root_certificate_path: ca.pem\n",
        )
        .expect_err("an unimplemented field, on an entry that is not loaded");
        assert!(disabled.contains("root_certificate_path"), "{disabled}");

        // A rewrite keeps only the fields this client reads: a local entry
        // is read past `builder_proposals`, and written back without it.
        let dir = tempfile::tempdir().expect("temp dir");
        let text = "- enabled: false\n  voting_public_key: '0xaa'\n  \
                    voting_keystore_path: keystore.json\n  \
                    voting_keystore_password_path: password.txt\n  builder_proposals: true\n";
        std::fs::write(dir.path().join(DEFINITIONS_FILE), text).expect("writes");
        let read = ValidatorDefinitions::open(dir.path()).expect("opens");
        read.save(dir.path()).expect("saves");
        let rewritten = std::fs::read_to_string(dir.path().join(DEFINITIONS_FILE)).expect("reads");
        assert!(!rewritten.contains("builder_proposals"), "{rewritten}");
    }

    /// Lighthouse writes `description` on every entry, so a remote entry it
    /// wrote, with no signer settings of its own, has to load.
    #[test]
    fn a_remote_entry_may_carry_a_description() {
        let read = open_text(
            "- enabled: true\n  voting_public_key: '0xaa'\n  description: ''\n  \
             type: web3signer\n  url: https://signer:9000\n",
        )
        .expect("a remote entry as Lighthouse writes it");
        assert_eq!(
            read.0,
            vec![remote_definition("0xaa", "https://signer:9000")]
        );
    }

    /// A local entry is read past the fields this client does not have, typed
    /// or not, so a file Lighthouse wrote loads as it did before entries had
    /// a `type`.
    #[test]
    fn a_field_this_client_does_not_read_is_skipped_on_a_local_entry() {
        let read = open_text(
            "- enabled: true\n  voting_public_key: '0xaa'\n  \
             prefer_builder_proposals: true\n  builder_proposals: true\n  description: ''\n  \
             type: local_keystore\n  voting_keystore_path: keystore.json\n  \
             voting_keystore_password_path: password.txt\n\
             - enabled: false\n  voting_public_key: '0xbb'\n  builder_boost_factor: 100\n  \
             voting_keystore_path: keystore.json\n  \
             voting_keystore_password_path: password.txt\n",
        )
        .expect("local entries with Lighthouse's own fields");
        assert_eq!(
            read.0,
            vec![definition("0xaa", true), definition("0xbb", false)]
        );
    }

    /// The fields read past on the way in are not written back: an entry is
    /// saved as the fields this client has, as it always was.
    #[test]
    fn a_skipped_field_is_not_written_back() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            dir.path().join(DEFINITIONS_FILE),
            "- enabled: true\n  voting_public_key: '0xaa'\n  builder_proposals: true\n  \
             voting_keystore_path: keystore.json\n  \
             voting_keystore_password_path: password.txt\n",
        )
        .expect("writes");

        let read = ValidatorDefinitions::open(dir.path()).expect("opens");
        read.save(dir.path()).expect("saves");
        let text = std::fs::read_to_string(dir.path().join(DEFINITIONS_FILE)).expect("reads");
        assert!(!text.contains("builder_proposals"), "{text}");
        assert_eq!(
            ValidatorDefinitions::open(dir.path()).expect("opens").0,
            read.0
        );
    }

    #[test]
    fn a_missing_file_is_an_empty_set_not_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let definitions = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert!(definitions.0.is_empty());
    }

    #[test]
    fn round_trips_through_the_file() {
        let dir = tempfile::tempdir().expect("temp dir");

        let written =
            ValidatorDefinitions(vec![definition("0xaa", true), definition("0xbb", false)]);
        written.save(dir.path()).expect("saves");

        let read = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(read.0, written.0);
    }

    #[test]
    fn saving_over_an_existing_file_exercises_the_rename_path() {
        let dir = tempfile::tempdir().expect("temp dir");

        let first = ValidatorDefinitions(vec![definition("0xaa", true)]);
        first.save(dir.path()).expect("saves");

        let second = ValidatorDefinitions(vec![definition("0xaa", true), definition("0xbb", true)]);
        second
            .save(dir.path())
            .expect("saves again, renaming over the existing file");

        let read = ValidatorDefinitions::open(dir.path()).expect("opens");
        assert_eq!(read.0, second.0);
    }

    #[test]
    fn only_enabled_entries_are_loaded() {
        let definitions =
            ValidatorDefinitions(vec![definition("0xaa", true), definition("0xbb", false)]);
        let enabled: Vec<_> = definitions.enabled().collect();
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].voting_public_key, "0xaa");
    }

    #[cfg(unix)]
    #[test]
    fn the_saved_file_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("temp dir");
        ValidatorDefinitions(vec![definition("0xaa", true)])
            .save(dir.path())
            .expect("saves");

        let mode = std::fs::metadata(dir.path().join(DEFINITIONS_FILE))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "got {mode:o}");
    }
}
