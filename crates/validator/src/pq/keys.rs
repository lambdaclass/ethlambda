//! The post-quantum keys this client signs with at PQ: per validator, a
//! leanXMSS key and a leanVRF key, both from one ERC-8519 keystore, and the
//! leaves the leanXMSS key signs at.
//!
//! Loading a key: the keystore's account seed is decrypted, ERC-8517 expands
//! it into the leanXMSS and VRF seeds, and both trees are loaded from
//! eth2-val-tools' caches when their files are found
//! ([`super::key_files::KeyFiles`]), else from ethereum-package's
//! precomputed caches when given ([`super::remote_caches`]), else from
//! ERC-8519's cache files beside the keystore ([`super::level_caches`]), or
//! built from the seeds when not.
//!
//! # What a loaded key is checked against
//!
//! The keystore names its public key in the clear, and a cache is a file
//! beside it, so neither is taken at its word:
//!
//! - The public key's parameter half must be the one the seed gives over the
//!   key's range ([`lean_xmss::is_key_of`]). A wrong keystore or range is
//!   refused here, before anything is built.
//! - The keystore's network and role, when it records them, must be this
//!   client's: at load when `--network` names the network, else as soon as the
//!   beacon node does ([`PqKeyStore::check_network`]), before anything signs.
//! - A cache of the key files must be over exactly the key's range, and one
//!   that is not is refused rather than built around: the two files describe
//!   different keys.
//! - The cached level must hash to the public key's root, and its ends must be
//!   the seed's ([`lean_xmss::SecretKey::from_cache_bytes`]). A cache that is
//!   only damaged is built around; one that agrees with a public key the seed
//!   does not give is refused. A key built here is compared with the
//!   keystore's whole public key.
//! - The VRF tree must open under its root at both ends of its range with the
//!   seed's secrets, and the root must be the one the keystore records and the
//!   key files name for the account, when they name one. The registry's is checked before every
//!   proposal ([`super::duties`]).
//! - Every signature is verified under the public key before it is handed out
//!   ([`ReservedLeaf::sign`]), which rebuilds the cached node above its leaf
//!   from the seed.
//!
//! What is left is a public key whose root differs from the seed's only in
//! the middle of its range. It is no validator's: a key signs only for the
//! validator the registry holds under exactly its 40 bytes.
//!
//! # The leaves a key signs at
//!
//! Every signature takes a leaf through [`reserve_leaves`], which moves the
//! key's next leaf in the slashing-protection record past it, in the
//! transaction that records the block or attestation it signs, before the
//! leaf signs ([`super::leaf_counter`]). [`PqKeyStore::bind_leaf_counters`]
//! decides at startup where a key with no leaves recorded starts, or refuses
//! it.
//!
//! The ranges the trees are built over are the ones the keystore records
//! ([`super::keystore::LogLifetimes`]), and key files that name others are
//! refused. A keystore of an earlier format records none: they come from the
//! key files' parameters, and with no key files the keys are the
//! specification's, over every leaf and slot, which takes hours to build. Key
//! files that name no VRF slots (`pq-keys --vrf=false`) take the VRF state
//! file's range, and are refused without one. A key over a range is another
//! key than the full one, so an earlier keystore whose key files are missing
//! does not load under the wrong range: its public key does not match.

use std::collections::{BTreeMap, HashSet};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ethlambda_crypto::{lean_vrf, lean_xmss};
use ethlambda_types::beacon::containers::pq;
use ethlambda_types::beacon::primitives::{
    BlsPubkey, Root, Slot, VrfRoot, XmssPubkey, XmssSignature,
};
use tracing::{info, warn};

use super::erc8517::{self, AccountPath, Role};
use super::key_files::{KeyFiles, LEANVM_RELEASE};
use super::keystore::{self, Erc8519Keystore, Expected, Identity, LogLifetimes};
use super::leaf_counter;
use super::level_caches::{self, LevelCache, Tree};
use super::remote_caches::{self, CacheFile};
use crate::error::{Error, Result};
use crate::keys::definitions::{SigningDefinition, ValidatorDefinitions};
use crate::slashing_protection::{PqSigning, SlashingProtection, database};

/// A range wider than this many leaves or slots is built with a warning: it
/// takes minutes to hours of every core.
const SLOW_BUILD: u64 = 1 << 20;

/// One validator's post-quantum keys.
pub struct PqKey {
    pubkey: XmssPubkey,
    path: Option<AccountPath>,
    /// What the keystore's checksum says the key is for; an earlier draft's
    /// says nothing.
    identity: Option<Identity>,
    xmss: lean_xmss::SecretKey,
    vrf: lean_vrf::VrfKey,
    /// The slashing-protection record that keeps the key's leaves, named by
    /// errors about them.
    record_path: PathBuf,
}

impl std::fmt::Debug for PqKey {
    /// The public parts only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqKey")
            .field("pubkey", &self.pubkey)
            .field("path", &self.path)
            .field("leaves", &self.xmss.leaf_indices())
            .field("slots", &self.vrf.slots())
            .finish_non_exhaustive()
    }
}

impl PqKey {
    /// The 40-byte leanXMSS public key the registry names the validator by.
    pub fn pubkey(&self) -> XmssPubkey {
        self.pubkey
    }

    /// The key in its 48-byte request form, which names it in this client's
    /// records keyed by 48-byte keys (slashing protection, proposer
    /// settings). No BLS key has its zero prefix.
    pub fn request_key(&self) -> BlsPubkey {
        self.pubkey.to_request_key()
    }

    /// The root of the VRF tree: the `vrf_root` the registry must hold.
    pub fn vrf_root(&self) -> VrfRoot {
        self.vrf.root()
    }

    /// The path the keystore names, if it knows it.
    pub fn account_path(&self) -> Option<AccountPath> {
        self.path
    }

    /// The leaves the key can sign at.
    pub fn leaves(&self) -> RangeInclusive<u32> {
        self.xmss.leaf_indices()
    }

    /// The slots the VRF tree can prove.
    pub fn slots(&self) -> RangeInclusive<u64> {
        self.vrf.slots()
    }

    /// The next leaf the key signs at, as `protection` holds it: `None`
    /// before [`PqKeyStore::bind_leaf_counters`] starts it.
    pub fn next_leaf(&self, protection: &SlashingProtection) -> Option<u64> {
        protection
            .next_leaf(&self.pubkey)
            .map(|next| next.max(self.first_unused()))
    }

    /// How many leaves the key has left to sign at, as `protection` holds
    /// them.
    pub fn remaining(&self, protection: &SlashingProtection) -> u64 {
        let next = self.next_leaf(protection).unwrap_or(u64::MAX);
        leaf_counter::end_of(&self.leaves()).saturating_sub(next)
    }

    /// The first leaf the key may sign at: past the range's first, which its
    /// proof of possession used.
    fn first_unused(&self) -> u64 {
        u64::from(*self.leaves().start()) + 1
    }

    /// An error about the key's leaves, naming the record that keeps them.
    fn leaf_error(&self, reason: String) -> Error {
        Error::LeafCounter {
            path: self.record_path.display().to_string(),
            reason,
        }
    }

    /// Why a key whose every leaf is used signs nothing.
    fn spent_error(&self) -> Error {
        let leaves = self.leaves();
        self.leaf_error(format!(
            "every leaf of the key ({}..={}) is used: the key must be rotated",
            leaves.start(),
            leaves.end()
        ))
    }

    /// The RANDAO reveal for `slot`: its VRF secret and the leaf's branch
    /// (`compute_vrf_proof`). Refused for a slot outside the tree's range.
    pub fn vrf_proof(&self, slot: Slot) -> Result<pq::VrfProof> {
        let proof = self
            .vrf
            .proof(slot)
            .map_err(|err| self.signing_error(err.to_string()))?;
        Ok(lean_vrf::proof_to_values(&proof)
            .to_vec()
            .try_into()
            .expect("a proof is VRF_TREE_DEPTH + 1 values"))
    }

    fn signing_error(&self, reason: String) -> Error {
        Error::Signing {
            pubkey: self.request_key(),
            reason,
        }
    }
}

/// A leaf the slashing-protection record has moved past, for one signature.
///
/// Consumed by signing, so a leaf cannot sign twice, and made only by
/// [`reserve_leaves`]. Dropped unused, it is a leaf wasted.
#[derive(Debug)]
pub struct ReservedLeaf {
    key: Arc<PqKey>,
    leaf: u64,
}

impl ReservedLeaf {
    /// `xmss_sign` over `signing_root` at this leaf, verified under the key's
    /// public key before it is handed out. Blocks on hashing the leaf's
    /// subtree, so call it off the async executor.
    pub fn sign(self, signing_root: Root) -> Result<XmssSignature> {
        let Self { key, leaf } = self;
        let message = lean_xmss::message_from_signing_root(&signing_root.0);
        let signature = key
            .xmss
            .sign(&message, leaf)
            .map_err(|err| key.signing_error(err.to_string()))?;
        if !lean_xmss::verify(&(&key.pubkey).into(), &message, &signature) {
            return Err(key.signing_error(format!(
                "its signature at leaf {leaf} does not verify under its public key: the key's \
                 tree cache is not its seed's"
            )));
        }
        Ok(signature.into())
    }
}

/// Take the next unused leaf of each of `keys`, in their order, for one
/// signature each of what `signing` says.
///
/// The slashing-protection record does it all in one transaction for the
/// keys of a batch ([`SlashingProtection::record_pq_signatures`]): each
/// key's block or attestation is checked and recorded, and each key that may
/// sign has its next leaf moved past the leaf it takes. A key it refuses
/// takes no leaf ([`Error::SlashingRefused`]). Only once the transaction is
/// durable is a leaf handed out, to sign once.
///
/// The record is held for the whole of it, so two reservations of one key,
/// however they overlap, take two leaves. A failed write hands out none: a
/// leaf it may have moved past on disk is wasted, never reused. A key listed
/// twice takes its second leaf in a batch of its own, which for a block or
/// an attestation slashing protection refuses.
///
/// Blocks on the write, under `protection`'s lock: run it through
/// [`crate::slashing_protection::blocking`].
pub fn reserve_leaves(
    protection: &mut SlashingProtection,
    keys: &[Arc<PqKey>],
    signing: PqSigning,
) -> Vec<Result<ReservedLeaf>> {
    let mut reserved: BTreeMap<usize, Result<ReservedLeaf>> = BTreeMap::new();
    let mut waiting: Vec<usize> = (0..keys.len()).collect();
    while !waiting.is_empty() {
        let mut taken = HashSet::new();
        let (batch, later) = waiting
            .into_iter()
            .partition(|&position| taken.insert(keys[position].pubkey));
        reserve_batch(protection, keys, batch, &signing, &mut reserved);
        waiting = later;
    }
    reserved.into_values().collect()
}

/// [`reserve_leaves`] for the keys at `batch`'s positions, each key once.
fn reserve_batch(
    protection: &mut SlashingProtection,
    keys: &[Arc<PqKey>],
    batch: Vec<usize>,
    signing: &PqSigning,
    reserved: &mut BTreeMap<usize, Result<ReservedLeaf>>,
) {
    let mut positions = Vec::with_capacity(batch.len());
    let mut signatures = Vec::with_capacity(batch.len());
    for position in batch {
        let key = &keys[position];
        let Some(leaf) = key.next_leaf(protection) else {
            reserved.insert(
                position,
                Err(key.leaf_error(leaf_counter::MISSING.to_string())),
            );
            continue;
        };
        // A spent key takes nothing, and moves nothing.
        if leaf >= leaf_counter::end_of(&key.leaves()) {
            reserved.insert(position, Err(key.spent_error()));
            continue;
        }
        positions.push(position);
        signatures.push((key.pubkey, leaf));
    }
    if signatures.is_empty() {
        return;
    }

    let verdicts = match protection.record_pq_signatures(&signatures, signing) {
        Ok(verdicts) => verdicts,
        Err(err) => {
            for position in positions {
                reserved.insert(position, Err(not_recorded(&keys[position], &err)));
            }
            return;
        }
    };
    for ((position, (_, leaf)), verdict) in positions.into_iter().zip(signatures).zip(verdicts) {
        let outcome = match verdict {
            Ok(()) => Ok(ReservedLeaf {
                key: keys[position].clone(),
                leaf,
            }),
            Err(refusal) => Err(Error::SlashingRefused(refusal)),
        };
        reserved.insert(position, outcome);
    }
}

fn not_recorded(key: &PqKey, err: &Error) -> Error {
    key.leaf_error(format!(
        "the slashing-protection record could not be moved past the leaf, so it signs nothing: \
         {err}"
    ))
}

/// Where a keystore is, and its password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySource {
    pub keystore: PathBuf,
    pub password: PathBuf,
}

/// What loading needs besides the keystores.
#[derive(Debug, Clone, Default)]
pub struct LoadOptions {
    /// The validators directory: where the slashing-protection record that
    /// keeps the keys' leaves lives.
    pub validators_dir: PathBuf,
    /// The `DEPOSIT_CHAIN_ID` of the network `--network` names: keystores of
    /// another are refused before anything is built.
    pub chain_id: Option<u64>,
    /// `--allow-devnet-pruning`: whether a keystore may record fewer than all
    /// `2^32` leaves or slots. A keystore of an earlier format records nothing
    /// to refuse.
    pub allow_pruned: bool,
    /// Directories holding eth2-val-tools' key files, searched first.
    pub key_files_dirs: Vec<PathBuf>,
    /// `--xmss-cache-url`: leanXMSS tree caches by account, read for a key
    /// whose key files hold none.
    pub xmss_caches: Option<Arc<CacheFile>>,
    /// `--vrf-state-url`: VRF roots and caches by account, read for a key
    /// whose key files hold none, and the VRF range of key files that name
    /// none.
    pub vrf_states: Option<Arc<CacheFile>>,
}

/// Every post-quantum key this client signs with, by public key.
#[derive(Debug, Default)]
pub struct PqKeyStore {
    keys: BTreeMap<XmssPubkey, Arc<PqKey>>,
}

impl PqKeyStore {
    /// The keys of the definitions file's enabled entries that name a 40-byte
    /// key. Each keystore must hold the key its entry declares.
    pub fn from_definitions(
        definitions: &ValidatorDefinitions,
        options: &LoadOptions,
    ) -> Result<Self> {
        let mut sources = Vec::new();
        for definition in definitions
            .enabled()
            .filter(|definition| definition.is_pq())
        {
            let SigningDefinition::LocalKeystore {
                voting_keystore_path,
                voting_keystore_password_path,
            } = &definition.signing
            else {
                return Err(Error::PqKeys {
                    path: definition.voting_public_key.clone(),
                    reason: "a leanXMSS key is signed with here, from its keystore: no remote \
                             signer signs leanXMSS"
                        .to_string(),
                });
            };
            let declared = definition.pq_pubkey().ok_or_else(|| Error::PqKeys {
                path: definition.voting_public_key.clone(),
                reason: "unreadable voting_public_key".to_string(),
            })?;
            let source = KeySource {
                keystore: resolve(&options.validators_dir, voting_keystore_path),
                password: resolve(&options.validators_dir, voting_keystore_password_path),
            };
            sources.push((declared, source));
        }
        Self::load(sources, options)
    }

    /// Refuses the store if a keystore's key is for another network than the
    /// one whose `DEPOSIT_CHAIN_ID` the beacon node serves. To be called
    /// before anything signs: a keystore loaded without `--network`
    /// ([`LoadOptions::chain_id`]) was compared with no network yet.
    pub fn check_network(&self, chain_id: u64) -> Result<()> {
        for key in self.keys.values() {
            keystore::check_chain_id(key.identity, key.path, chain_id).map_err(|reason| {
                Error::PqKeys {
                    path: format!("0x{}", hex::encode(key.pubkey.0)),
                    reason,
                }
            })?;
        }
        Ok(())
    }

    /// The keys of `sources`, each checked against the key its source
    /// declares. Built on all cores, one key per thread at a time.
    pub fn load(sources: Vec<(XmssPubkey, KeySource)>, options: &LoadOptions) -> Result<Self> {
        let threads = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
            .min(sources.len().max(1));
        let chunks: Vec<_> = sources
            .chunks(sources.len().div_ceil(threads).max(1))
            .collect();
        let loaded = std::thread::scope(|scope| {
            let handles: Vec<_> = chunks
                .into_iter()
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .map(|(declared, source)| load_key(declared, source, options))
                            .collect::<Result<Vec<_>>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a key loader does not panic"))
                .collect::<Result<Vec<_>>>()
        })?;
        let mut keys = BTreeMap::new();
        for key in loaded.into_iter().flatten() {
            if keys.insert(key.pubkey, Arc::new(key)).is_some() {
                return Err(Error::PqKeys {
                    path: options.validators_dir.display().to_string(),
                    reason: "a leanXMSS key is loaded twice: two signers of one key would sign \
                             at the same leaves"
                        .to_string(),
                });
            }
        }
        if !keys.is_empty() {
            info!(count = keys.len(), "Loaded leanXMSS validator keys");
        }
        Ok(Self { keys })
    }

    pub fn get(&self, pubkey: &XmssPubkey) -> Option<Arc<PqKey>> {
        self.keys.get(pubkey).cloned()
    }

    pub fn pubkeys(&self) -> Vec<XmssPubkey> {
        self.keys.keys().copied().collect()
    }

    /// The keys in their 48-byte request form.
    pub fn request_keys(&self) -> Vec<BlsPubkey> {
        self.keys.keys().map(XmssPubkey::to_request_key).collect()
    }

    /// Start the leaves of every key that `protection` holds none for, when
    /// it may start, or refuse to start; and bring every key's leaves past
    /// the first of its range, which its proof of possession used. Answers
    /// the keys whose leaves were started here, which register them too.
    ///
    /// | Leaves | Entry | |
    /// |---|---|---|
    /// | recorded | any | taken on, when `initialize` or the entry is there |
    /// | none | signed history | refused: the history names no leaves (an interchange of a client that keeps none), unless `initialize` with a `first_unused_leaf`, which the operator vouches is past every one it used |
    /// | none | registered, nothing signed | refused: the leaves it used are unknown |
    /// | none | none | started, only when `initialize` |
    ///
    /// `initialize` is `--init-slashing-protection`. Leaves started here
    /// start at `first_unused_leaf` (`--pq-first-unused-leaf`) when given,
    /// and past the range's first leaf without it. A key whose leaves are
    /// recorded keeps them: `first_unused_leaf` never moves them.
    ///
    /// Every key is judged before anything is written, and every change is
    /// one transaction, so a refusal leaves the record as it was.
    pub fn bind_leaf_counters(
        &self,
        protection: &mut SlashingProtection,
        initialize: bool,
        first_unused_leaf: Option<u64>,
    ) -> Result<Vec<BlsPubkey>> {
        let mut raised = Vec::new();
        let mut started = Vec::new();
        let mut vouched = Vec::new();
        for key in self.keys.values() {
            let request_key = key.request_key();
            let registered = protection.contains(&request_key);
            let first_unused = key.first_unused();
            if let Some(next) = protection.next_leaf(&key.pubkey) {
                if !registered && !initialize {
                    return Err(unregistered(protection, key));
                }
                if next < first_unused || !registered {
                    raised.push((key.pubkey, next.max(first_unused)));
                }
                continue;
            }
            if protection.has_signed(&request_key) {
                let Some(first_unused) = first_unused_leaf.filter(|_| initialize) else {
                    return Err(key.leaf_error(unaccounted_history()));
                };
                leaf_counter::check_first_unused(&key.leaves(), first_unused)
                    .map_err(|reason| key.leaf_error(reason))?;
                vouched.push((key, first_unused));
                continue;
            }
            if registered {
                return Err(key.leaf_error(
                    "the slashing-protection record holds this key, so it may have signed, but \
                     no record of the leaves it used: any leaf may already have signed. \
                     Restore the slashing-protection record, or import the key's EIP-8559 \
                     history, which names them; --init-slashing-protection does not start the \
                     leaves of a key the record holds"
                        .to_string(),
                ));
            }
            if !initialize {
                return Err(key.leaf_error(leaf_counter::MISSING.to_string()));
            }
            let start = first_unused_leaf.unwrap_or(first_unused);
            leaf_counter::check_first_unused(&key.leaves(), start)
                .map_err(|reason| key.leaf_error(reason))?;
            started.push((key, start));
        }
        if let Some(first_unused_leaf) = first_unused_leaf
            && started.is_empty()
            && vouched.is_empty()
            && !self.keys.is_empty()
        {
            warn!(
                first_unused_leaf,
                "--pq-first-unused-leaf changes nothing: every leanXMSS key already has its \
                 leaves recorded, which it never moves"
            );
        }
        let leaves = raised.iter().copied().chain(
            started
                .iter()
                .chain(&vouched)
                .map(|(key, start)| (key.pubkey, *start)),
        );
        protection.raise_leaves(leaves.collect::<Vec<_>>())?;
        for (key, start) in &vouched {
            warn!(
                pubkey = %hex::encode(key.pubkey.0),
                first_unused_leaf = start,
                "Bound a leanXMSS key's signed history, which names no leaves, to the first \
                 unused leaf given (--pq-first-unused-leaf)"
            );
        }
        self.prepare_next_leaves(protection);
        for key in self.keys.values() {
            if key.remaining(protection) == 0 {
                warn!(
                    pubkey = %hex::encode(key.pubkey.0),
                    last_leaf = key.leaves().end(),
                    "Every leaf of this leanXMSS key is used: it signs nothing, and it must be \
                     rotated"
                );
            }
        }
        Ok(started
            .into_iter()
            .map(|(key, _)| key.request_key())
            .collect())
    }

    /// Hashes, before any duty waits for it, the subtree each key's next leaf
    /// is in, which its first signature would. Every one after it stays with
    /// the signature that enters it.
    fn prepare_next_leaves(&self, protection: &SlashingProtection) {
        for key in self.keys.values() {
            let Some(leaf) = key
                .next_leaf(protection)
                .and_then(|leaf| u32::try_from(leaf).ok())
                .filter(|leaf| key.leaves().contains(leaf))
            else {
                continue;
            };
            // The signature that needs it fails with the same reason.
            if let Err(err) = key.xmss.prepare(leaf) {
                warn!(
                    pubkey = %hex::encode(key.pubkey.0),
                    leaf,
                    %err,
                    "This leanXMSS key cannot sign at its next leaf"
                );
            }
        }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Why a key whose leaves are recorded, with no entry, does not sign
/// without `--init-slashing-protection`: an earlier build started its leaves
/// and stopped before it registered the key.
fn unregistered(protection: &SlashingProtection, key: &PqKey) -> Error {
    Error::SlashingProtection {
        path: protection
            .path()
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
        reason: format!(
            "leanXMSS key 0x{} has no slashing-protection record. Start once with \
             --init-slashing-protection only if it has signed nothing anywhere for at least two \
             epochs",
            hex::encode(key.pubkey.0)
        ),
    }
}

/// Why signed history that names no leaves does not sign.
fn unaccounted_history() -> String {
    "the slashing-protection record holds blocks or attestations this key signed, but no \
     leaves (an interchange of a client that keeps none), so nothing shows which leaves they \
     used. Import the key's EIP-8559 history, which names them, or start once with \
     --init-slashing-protection and --pq-first-unused-leaf naming a leaf past every one the \
     key has signed at"
        .to_string()
}

/// The bytes of a leanXMSS public key of leanVM 0.23, which this client
/// cannot sign with.
const LEANVM_0_23_PUBKEY_BYTES: usize = 32;

/// Refuse a definitions file whose enabled entries name a 32-byte key: a
/// leanXMSS key of leanVM 0.23, whose keystore and caches this client cannot
/// use. Checked before any keystore is read, so the refusal names the cause
/// rather than surfacing as an unreadable BLS keystore.
pub fn refuse_earlier_keys(definitions: &ValidatorDefinitions) -> Result<()> {
    for definition in definitions.enabled() {
        let text = definition.voting_public_key.as_str();
        let width =
            hex::decode(text.strip_prefix("0x").unwrap_or(text)).map_or(0, |bytes| bytes.len());
        if width == LEANVM_0_23_PUBKEY_BYTES {
            return Err(Error::PqKeys {
                path: definition.voting_public_key.clone(),
                reason: format!(
                    "a 32-byte key, one of leanVM 0.23; this client signs with the 40-byte keys \
                     of leanVM {LEANVM_RELEASE}: make the keys again with a pq-keys of that release"
                ),
            });
        }
    }
    Ok(())
}

/// A definitions path relative to the validators directory, as the BLS store
/// reads one.
fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// One validator's keys, from its keystore and password.
fn load_key(declared: &XmssPubkey, source: &KeySource, options: &LoadOptions) -> Result<PqKey> {
    let keystore_path = source.keystore.display().to_string();
    let refuse = |reason: String| Error::PqKeys {
        path: keystore_path.clone(),
        reason,
    };
    let json = std::fs::read_to_string(&source.keystore).map_err(|source| Error::Io {
        path: keystore_path.clone(),
        source,
    })?;
    let keystore = Erc8519Keystore::from_json(&json, &keystore_path)?;
    let pubkey = keystore.xmss_pubkey();
    if pubkey != *declared {
        return Err(refuse(format!(
            "the definitions entry declares 0x{} but the keystore names 0x{}",
            hex::encode(declared.0),
            hex::encode(pubkey.0)
        )));
    }
    let path = keystore.account_path().map_err(&refuse)?;
    let identity = keystore.identity().map_err(&refuse)?;
    let password = std::fs::read(&source.password).map_err(|err| Error::Io {
        path: source.password.display().to_string(),
        source: err,
    })?;
    let password = zeroize::Zeroizing::new(password);
    let password = std::str::from_utf8(&password)
        .map_err(|_| refuse(format!("{} is not UTF-8", source.password.display())))?;
    let expected = Expected {
        chain_id: options.chain_id,
        role: Role::Validator,
        allow_pruned: options.allow_pruned,
    };
    let opened = keystore
        .decrypt(password, expected)
        .map_err(|err| match err {
            Error::KeystoreBadPassword => refuse(format!(
                "wrong password (read from {}) or modified keystore: its checksum does not match",
                source.password.display()
            )),
            err => err,
        })?;
    let (account_seed, lifetimes) = (opened.seed, opened.lifetimes);
    let xmss_seed = erc8517::xmss_seed(&account_seed);
    let vrf_seed = erc8517::vrf_seed(&account_seed);

    // Key files are read by account, which only a path names.
    let files = path
        .map(|path| find_key_files(&source.keystore, &path, &pubkey, options))
        .transpose()?
        .flatten();
    let account = path.map_or(0, |path| path.account);
    let recorded_slots = lifetimes.and_then(LogLifetimes::slots);
    if let (Some(lifetimes), Some(files)) = (lifetimes, &files) {
        let named = (files.leaves(), files.slots().or(recorded_slots.clone()));
        if named != (lifetimes.leaves(), recorded_slots.clone()) {
            return Err(refuse(format!(
                "the leaves or slots it records (xmss_log_lifetime {}, vrf_log_lifetime {}) are \
                 not those its key files name ({})",
                lifetimes.xmss,
                lifetimes.vrf.unwrap_or_default(),
                files.params_path().display()
            )));
        }
    }
    let leaves = lifetimes
        .map(LogLifetimes::leaves)
        .or(files.as_ref().map(KeyFiles::leaves))
        .unwrap_or(0..=u32::MAX);
    // A zero root names nothing: `pq-keys --vrf=false` writes a validator's
    // key record without one, as it writes a builder's.
    let named_root = files
        .as_ref()
        .map(|files| files.key_record(account))
        .transpose()?
        .flatten()
        .map(|(_, root)| root)
        .filter(|root| *root != VrfRoot::default());
    let recorded_root = identity.and_then(|identity| identity.vrf_root);
    if let (Some(recorded), Some(named)) = (recorded_root, named_root)
        && recorded != named
    {
        return Err(refuse(
            "the VRF root the keystore records is not the one its key files name".to_string(),
        ));
    }
    let named_root = recorded_root.or(named_root);
    let named_slots = recorded_slots.or(files.as_ref().and_then(KeyFiles::slots));
    let mut vrf_record = files
        .as_ref()
        .map(|files| files.vrf_record(account))
        .transpose()?
        .flatten();
    let mut vrf_from = "key files";
    if vrf_record.is_none()
        && let Some(states) = &options.vrf_states
        && let Some(path) = &path
    {
        vrf_record = states.vrf_record(path, named_slots.as_ref());
        vrf_from = "--vrf-state-url";
    }
    let slots = match (named_slots, &vrf_record) {
        (Some(slots), _) => slots,
        // Key files that name no VRF slots (`pq-keys --vrf=false`): the VRF
        // state's range, which its tree must open over with the seed's
        // secrets below, and the registry's root before every proposal.
        (None, Some(_)) => options
            .vrf_states
            .as_ref()
            .and_then(|states| states.range())
            .expect("a VRF state was read over its file's range"),
        // Their leaves are a testnet's range, and so is the VRF range the
        // registry's root is over: building the specification's full range
        // would take hours for a root no registry holds.
        (None, None) if files.is_some() => {
            return Err(refuse(remote_caches::unknown_vrf_range()));
        }
        (None, None) => 0..=u32::MAX,
    };

    let label = path.map_or_else(|| keystore_path.clone(), |path| path.to_string());
    let xmss = load_xmss(
        &xmss_seed,
        &pubkey,
        &label,
        &source.keystore,
        files.as_ref().map(|files| (files, account)),
        &leaves,
        options.xmss_caches.as_deref().zip(path.as_ref()),
        lifetimes,
    )
    .map_err(&refuse)?;
    let beside = recorded_root
        .filter(|_| vrf_record.is_none())
        .and_then(|root| {
            let (log_lifetime, short_header) =
                beside_lifetime(lifetimes.map(|lifetimes| lifetimes.vrf), &slots)?;
            vrf_beside(
                &vrf_seed,
                &root,
                &label,
                &source.keystore,
                log_lifetime,
                short_header,
            )
        });
    let vrf = match beside {
        Some(vrf) => vrf,
        None => load_vrf(&vrf_seed, vrf_record, vrf_from, &label, named_root, &slots)
            .map_err(&refuse)?,
    };
    if let Some(named) = named_root
        && named != vrf.root()
    {
        return Err(refuse(format!(
            "the VRF tree of the keystore's seed over slots {}..={} is not the one the keystore \
             or its key files name",
            slots.start(),
            slots.end()
        )));
    }
    Ok(PqKey {
        pubkey,
        path,
        identity,
        xmss,
        vrf,
        record_path: options.validators_dir.join(database::FILE_NAME),
    })
}

/// The key files of the keystore's account: in the directories given, then
/// beside the validators directory, then above the keystore, as pq-keys lays
/// them out (`<out>/keys/0x…/voting-keystore.json` beside `<out>/<name>.json`).
fn find_key_files(
    keystore: &Path,
    path: &AccountPath,
    pubkey: &XmssPubkey,
    options: &LoadOptions,
) -> Result<Option<KeyFiles>> {
    let mut dirs: Vec<PathBuf> = options.key_files_dirs.clone();
    dirs.push(options.validators_dir.clone());
    dirs.extend(options.validators_dir.parent().map(Path::to_path_buf));
    dirs.extend(keystore.ancestors().skip(1).take(3).map(Path::to_path_buf));
    let mut searched = Vec::new();
    for dir in dirs {
        if dir.as_os_str().is_empty() || searched.contains(&dir) {
            continue;
        }
        if let Some(files) = KeyFiles::find(&dir, path, pubkey)? {
            return Ok(Some(files));
        }
        searched.push(dir);
    }
    Ok(None)
}

/// Which caches beside a keystore its tree over `range` may load from: the
/// tree's log lifetime and whether the cache may be one that names no range
/// ([`level_caches::read`]). The recorded lifetime of a current keystore; of an
/// earlier one, the full tree alone, which is all its format's caches held.
fn beside_lifetime(
    recorded: Option<Option<u8>>,
    range: &RangeInclusive<u32>,
) -> Option<(u8, bool)> {
    match recorded {
        Some(log_lifetime) => log_lifetime.map(|log_lifetime| (log_lifetime, false)),
        None => (*range == (0..=u32::MAX)).then_some((32, true)),
    }
}

/// The VRF tree from the `.vrfcache` beside its keystore, or `None`, with a
/// warning, when that is not over `2^log_lifetime` slots, not `root`'s or not
/// the seed's.
fn vrf_beside(
    seed: &[u8; 32],
    root: &VrfRoot,
    label: &str,
    keystore: &Path,
    log_lifetime: u8,
    short_header: bool,
) -> Option<lean_vrf::VrfKey> {
    let last = level_caches::last_index(log_lifetime);
    let read = level_caches::read(keystore, Tree::Vrf, log_lifetime, short_header);
    let loaded = read.and_then(|cache| {
        cache
            .map(|cache| lean_vrf::VrfKey::from_level(*seed, root, last, &cache.nodes))
            .transpose()
            .map_err(|err| err.to_string())
    });
    loaded
        .inspect_err(|err| {
            warn!(
                key = label,
                %err,
                "The VRF cache does not load for this keystore; building the VRF tree instead"
            )
        })
        .ok()
        .flatten()
}

/// The leanXMSS key: from the account's tree cache when there is one that
/// loads for this seed, public key and range, built otherwise. The key files'
/// cache (with the account it is kept under) is read first, then `remote`'s
/// (`--xmss-cache-url`), then the one beside its keystore. `lifetimes` are
/// those a current keystore records. The key's public key must be the
/// keystore's; see the module documentation for what is checked.
#[allow(clippy::too_many_arguments)]
fn load_xmss(
    seed: &[u8; 32],
    pubkey: &XmssPubkey,
    label: &str,
    keystore: &Path,
    files: Option<(&KeyFiles, u64)>,
    leaves: &RangeInclusive<u32>,
    remote: Option<(&CacheFile, &AccountPath)>,
    lifetimes: Option<LogLifetimes>,
) -> std::result::Result<lean_xmss::SecretKey, String> {
    let public = lean_xmss::PublicKey::from(pubkey);
    let not_the_keystores = || {
        format!(
            "the leanXMSS key of the keystore's seed over leaves {}..={} is not the keystore's \
             public key: a wrong range (are the key files of pq-keys beside the keystore?) or a \
             wrong keystore",
            leaves.start(),
            leaves.end()
        )
    };
    // First, since it costs one hash: a full range takes hours to build
    // before its public key can be compared.
    if !lean_xmss::is_key_of(seed, &public, leaves) {
        return Err(not_the_keystores());
    }
    let local = files
        .map(|(files, account)| files.xmss_cache(account))
        .transpose()
        .map_err(|err| err.to_string())?
        .flatten();
    let cache =
        local.or_else(|| remote.and_then(|(caches, path)| caches.record(path, Some(leaves))));
    if let Some(cache) = cache {
        let cached_over = lean_xmss::cache_leaf_indices(&cache);
        check_cache_range("leanXMSS tree cache", "leaves", cached_over, leaves.clone())?;
        match lean_xmss::SecretKey::from_cache_bytes(seed, &public, &cache) {
            Ok(key) if key.leaf_indices() == *leaves => return Ok(key),
            Ok(_) => return Err(not_the_keystores()),
            // No key built from the seed ends on this public key either.
            Err(err @ lean_xmss::LeanXmssError::CacheNotOfSeed { .. }) => {
                return Err(err.to_string());
            }
            Err(err) => warn!(
                key = label,
                %err,
                "The leanXMSS tree cache does not load for this keystore; building the key \
                 instead"
            ),
        }
    }
    if let Some((log_lifetime, short_header)) =
        beside_lifetime(lifetimes.map(|lifetimes| Some(lifetimes.xmss)), leaves)
    {
        let ignored = |err: &dyn std::fmt::Display| {
            warn!(
                key = label,
                %err,
                "The leanXMSS cache does not load for this keystore; building the key instead"
            )
        };
        match level_caches::read(keystore, Tree::Xmss, log_lifetime, short_header) {
            Ok(Some(LevelCache { level, nodes })) => {
                match lean_xmss::SecretKey::from_level(seed, &public, *leaves.end(), level, &nodes)
                {
                    Ok(key) => return Ok(key),
                    // As of the key files' cache above.
                    Err(err @ lean_xmss::LeanXmssError::CacheNotOfSeed { .. }) => {
                        return Err(err.to_string());
                    }
                    Err(err) => ignored(&err),
                }
            }
            Ok(None) => {}
            Err(err) => ignored(&err),
        }
    }
    let width = u64::from(*leaves.end()) - u64::from(*leaves.start()) + 1;
    if width > SLOW_BUILD {
        warn!(
            key = label,
            leaves = width,
            "Building a leanXMSS key with no tree cache: this takes long, and a run of pq-keys \
             with --xmss-cache saves it"
        );
    }
    let key =
        lean_xmss::SecretKey::pruned(seed, u64::from(*leaves.start())..=u64::from(*leaves.end()))
            .map_err(|err| err.to_string())?;
    if key.public_key() != public {
        return Err(not_the_keystores());
    }
    Ok(key)
}

/// Refuse a cache over another range than the key's, which the keystore or the
/// parameters file names: the two files are of different keys, and building
/// over the key's range would take one side of a disagreement nobody has
/// looked at.
fn check_cache_range<T: PartialEq + std::fmt::Display>(
    what: &str,
    unit: &str,
    cached: Option<RangeInclusive<T>>,
    named: RangeInclusive<T>,
) -> std::result::Result<(), String> {
    match cached {
        Some(cached) if cached != named => Err(format!(
            "the {what} is over {unit} {}..={}, the key is over {}..={}: the key files are not of \
             one key",
            cached.start(),
            cached.end(),
            named.start(),
            named.end()
        )),
        _ => Ok(()),
    }
}

/// The VRF tree: from the account's VRF record (`from` names where it was
/// read) when it loads for this seed, range and the root the key files name,
/// built otherwise.
fn load_vrf(
    seed: &[u8; 32],
    record: Option<(VrfRoot, Vec<u8>)>,
    from: &str,
    label: &str,
    named_root: Option<VrfRoot>,
    slots: &RangeInclusive<u32>,
) -> std::result::Result<lean_vrf::VrfKey, String> {
    let range = u64::from(*slots.start())..=u64::from(*slots.end());
    if let Some((root, cache)) = record {
        let cached_over = lean_vrf::cache_slots(&cache);
        check_cache_range("VRF tree cache", "slots", cached_over, range.clone())?;
        if named_root.is_some_and(|named| named != root) {
            warn!(
                key = label,
                from,
                "The VRF record's root is not the one the key file names; building the VRF tree \
                 instead"
            );
        } else {
            match lean_vrf::VrfKey::from_cache_bytes(*seed, &root, &cache) {
                Ok(key) if key.slots() == range => return Ok(key),
                Ok(_) => return Err("the VRF tree cache is over another range".to_string()),
                Err(err) => warn!(
                    key = label,
                    from,
                    %err,
                    "The VRF cache does not load for this keystore; building the VRF tree instead"
                ),
            }
        }
    }
    let width = range.end() - range.start() + 1;
    if width > SLOW_BUILD {
        warn!(
            key = label,
            slots = width,
            "Building a VRF tree with no cache: this takes long, and pq-keys saves it"
        );
    }
    lean_vrf::VrfKey::pruned(*seed, range).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::containers::shared::{AttestationData, Checkpoint};

    use super::*;
    use crate::pq::test_keys::{KeyDirectory, KeySpec, write_key_directory};

    /// The definitions file discovery writes for `dir`, read back.
    fn discovered(directory: &crate::pq::test_keys::KeyDirectory) -> ValidatorDefinitions {
        let count = ValidatorDefinitions::discover_if_absent(
            &directory.validators_dir,
            &directory.secrets_dir,
        )
        .unwrap();
        assert_eq!(count, directory.keys.len());
        ValidatorDefinitions::open(&directory.validators_dir).unwrap()
    }

    fn options(directory: &crate::pq::test_keys::KeyDirectory) -> LoadOptions {
        LoadOptions {
            validators_dir: directory.validators_dir.clone(),
            key_files_dirs: Vec::new(),
            ..Default::default()
        }
    }

    /// One account's keys in a fresh directory, and the record its
    /// signatures go through, closed and opened again as a restart does.
    struct Node {
        _dir: tempfile::TempDir,
        directory: KeyDirectory,
        definitions: ValidatorDefinitions,
    }

    /// Every leanXMSS key's leaves taken out of the record, its validators
    /// left: the leaves before the keys they refer to, since the record
    /// refuses either without the other.
    const FORGET_LEAVES: &str = "DELETE FROM leanxmss_leaves; DELETE FROM leanxmss_keys;";

    /// What a running client holds.
    struct Running {
        store: PqKeyStore,
        protection: SlashingProtection,
        started: Vec<BlsPubkey>,
    }

    impl Node {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let spec = KeySpec::new(1, 0..=15, 0..=63);
            let directory = write_key_directory(dir.path(), &spec);
            let definitions = discovered(&directory);
            Self {
                _dir: dir,
                directory,
                definitions,
            }
        }

        fn start(&self, initialize: bool, first_unused: Option<u64>) -> Result<Running> {
            let store = PqKeyStore::from_definitions(&self.definitions, &options(&self.directory))?;
            let validators_dir = &self.directory.validators_dir;
            let root = Root::repeat_byte(0x9e);
            let mut protection = SlashingProtection::open(validators_dir, root, &[], initialize)?;
            let started = store.bind_leaf_counters(&mut protection, initialize, first_unused)?;
            Ok(Running {
                store,
                protection,
                started,
            })
        }

        /// Why a start is refused, whether or not it may initialize.
        fn refusal(&self) -> String {
            let reasons = [false, true].map(|initialize| match self.start(initialize, None) {
                Err(Error::LeafCounter { reason, .. }) => reason,
                Err(other) => panic!("{other:?}"),
                Ok(running) => panic!("started: {:?}", running.store),
            });
            assert_eq!(reasons[0], reasons[1]);
            reasons[0].clone()
        }

        /// The key's next leaf as the record on disk holds it, the client
        /// stopped.
        fn recorded_leaf(&self) -> Option<u64> {
            let validators_dir = &self.directory.validators_dir;
            let protection =
                SlashingProtection::open_offline(validators_dir, None).expect("a record");
            protection.next_leaf(&self.directory.keys[0].pubkey)
        }

        /// The slashing-protection database.
        fn slashing_record(&self) -> PathBuf {
            let name = crate::slashing_protection::database::FILE_NAME;
            self.directory.validators_dir.join(name)
        }

        /// What the slashing-protection record holds, comparable over time.
        fn slashing_history(&self) -> String {
            crate::slashing_protection::database::peek(&self.slashing_record())
        }

        /// Run `sql` on the slashing-protection record, the client stopped.
        fn edit_slashing_record(&self, sql: &str) {
            crate::slashing_protection::database::edit(&self.slashing_record(), sql);
        }
    }

    impl Running {
        fn key(&self) -> Arc<PqKey> {
            self.store.keys.values().next().expect("one key").clone()
        }

        /// The leaf a signature by the key took, the signature verified.
        fn sign(&mut self) -> Result<u32> {
            let key = self.key();
            let root = Root::repeat_byte(0x42);
            let reserved = reserve_leaves(
                &mut self.protection,
                std::slice::from_ref(&key),
                PqSigning::Unslashable,
            )
            .pop();
            let signature = reserved.expect("one leaf")?.sign(root)?;
            assert!(verifies(&key, root, &signature));
            Ok(lean_xmss::signature_leaf_index(&signature.0).unwrap())
        }

        /// The key's next leaf, as the record holds it.
        fn next_leaf(&self) -> Option<u64> {
            self.protection.next_leaf(&self.key().pubkey())
        }

        fn propose(&mut self, slot: Slot) {
            let key = self.key().request_key();
            let recorded = self.protection.check_and_record_block(&key, slot);
            recorded.unwrap().unwrap();
        }
    }

    fn verifies(key: &PqKey, root: Root, signature: &XmssSignature) -> bool {
        let message = lean_xmss::message_from_signing_root(&root.0);
        lean_xmss::verify_container(&key.pubkey(), &message, signature)
    }

    #[test]
    fn keys_load_from_their_caches_and_from_their_seeds_alike() {
        let cached_dir = tempfile::tempdir().unwrap();
        let cached_spec = KeySpec::new(3, 0..=15, 0..=63);
        let cached = write_key_directory(cached_dir.path(), &cached_spec);
        let mut spec = cached_spec.clone();
        spec.caches = false;
        let built_dir = tempfile::tempdir().unwrap();
        let built = write_key_directory(built_dir.path(), &spec);

        for directory in [&cached, &built] {
            let store =
                PqKeyStore::from_definitions(&discovered(directory), &options(directory)).unwrap();
            assert_eq!(store.len(), 3);
            for generated in &directory.keys {
                let key = store.get(&generated.pubkey).expect("loaded");
                assert_eq!(key.vrf_root(), generated.vrf_root);
                assert_eq!(key.account_path(), Some(generated.path));
                assert_eq!(key.leaves(), 0..=15);
                assert_eq!(key.slots(), 0..=63);
                // No leaves started yet: nothing is signed until they are.
                let protection = SlashingProtection::in_memory();
                let mut protection = protection.lock().unwrap();
                assert_eq!(key.next_leaf(&protection), None);
                assert!(matches!(
                    reserve_leaves(
                        &mut protection,
                        std::slice::from_ref(&key),
                        PqSigning::Unslashable
                    )[..],
                    [Err(Error::LeafCounter { .. })]
                ));
                // The reveal opens to the root the registry would hold.
                let proof = key.vrf_proof(5).unwrap();
                let values: [_; ethlambda_types::beacon::constants::VRF_TREE_DEPTH + 1] =
                    proof.to_vec().try_into().unwrap();
                assert!(lean_vrf::verify_proof(
                    &generated.vrf_root,
                    5,
                    &lean_vrf::proof_from_values(&values)
                ));
            }
        }
        // Both paths load one key from one seed and range.
        assert_eq!(
            cached.keys.iter().map(|key| key.pubkey).collect::<Vec<_>>(),
            built.keys.iter().map(|key| key.pubkey).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_damaged_cache_is_not_trusted_and_the_key_is_built_instead() {
        let dir = tempfile::tempdir().unwrap();
        let directory = write_key_directory(dir.path(), &KeySpec::new(2, 0..=15, 0..=63));
        let path = directory.key_files.with_extension("xmss");
        let mut caches = std::fs::read(&path).unwrap();
        let last = caches.len() - 1;
        caches[last] ^= 0xff;
        std::fs::write(&path, caches).unwrap();
        let store =
            PqKeyStore::from_definitions(&discovered(&directory), &options(&directory)).unwrap();
        for generated in &directory.keys {
            assert!(store.get(&generated.pubkey).is_some());
        }
    }

    /// A key directory as ethereum-package's `pq-keys --xmss-cache=false
    /// --vrf=false` run leaves it: no caches, no VRF slots in the parameters
    /// file and a zero VRF root in each key record. The caches the run did
    /// not write are moved to `caches`, as the package publishes them behind
    /// `xmss_cache_url` and `vrf_state_url`.
    fn ethereum_packages_layout(caches: &Path) -> (tempfile::TempDir, KeyDirectory) {
        let dir = tempfile::tempdir().unwrap();
        let directory = write_key_directory(dir.path(), &KeySpec::new(2, 0..=15, 0..=63));
        for ext in ["xmss", "vrf"] {
            let path = directory.key_files.with_extension(ext);
            std::fs::rename(&path, caches.join(format!("states.{ext}"))).unwrap();
        }
        std::fs::write(
            directory.key_files.with_extension("json"),
            r#"{"leanvm":"0.25","xmss_leaves":"0:15"}"#,
        )
        .unwrap();
        let path = directory.key_files.with_extension("bin");
        let mut records = std::fs::read(&path).unwrap();
        for record in records.chunks_mut(80) {
            record[40..].fill(0);
        }
        std::fs::write(&path, records).unwrap();
        (dir, directory)
    }

    #[test]
    fn ethereum_packages_keys_load_from_its_cache_files() {
        let caches = tempfile::tempdir().unwrap();
        let (_dir, directory) = ethereum_packages_layout(caches.path());
        let definitions = discovered(&directory);

        // Without the VRF state the range the registered root is over is
        // not known: refused, naming the flag.
        match PqKeyStore::from_definitions(&definitions, &options(&directory)) {
            Err(Error::PqKeys { reason, .. }) => {
                assert!(reason.contains("--vrf-state-url"), "{reason}")
            }
            other => panic!("{other:?}"),
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let file = |kind, name: &str| {
            let path = caches.path().join(name);
            let source = path.to_str().unwrap();
            Some(Arc::new(
                CacheFile::new(kind, source, runtime.handle().clone()).unwrap(),
            ))
        };
        let with_caches = LoadOptions {
            xmss_caches: file(remote_caches::CacheKind::Xmss, "states.xmss"),
            vrf_states: file(remote_caches::CacheKind::Vrf, "states.vrf"),
            ..options(&directory)
        };
        let store = PqKeyStore::from_definitions(&definitions, &with_caches).unwrap();
        assert_eq!(store.len(), 2);
        for generated in &directory.keys {
            let key = store.get(&generated.pubkey).expect("loaded");
            assert_eq!(key.vrf_root(), generated.vrf_root);
            assert_eq!(key.leaves(), 0..=15);
            assert_eq!(key.slots(), 0..=63);
        }

        // The VRF state alone is enough: the leanXMSS trees are built.
        let vrf_only = LoadOptions {
            vrf_states: file(remote_caches::CacheKind::Vrf, "states.vrf"),
            ..options(&directory)
        };
        let store = PqKeyStore::from_definitions(&definitions, &vrf_only).unwrap();
        assert_eq!(store.len(), 2);
    }

    /// Rewrites the one keystore of `directory` with `edit` applied to what
    /// its checksum covers and to its path.
    fn rewrite_keystore(
        directory: &KeyDirectory,
        edit: impl FnOnce(&mut Identity, &mut Option<AccountPath>),
    ) {
        let key = &directory.keys[0];
        let mut path = Some(key.path);
        let mut identity = Identity {
            chain_id: 1,
            role: Role::Validator,
            vrf_root: Some(key.vrf_root),
        };
        edit(&mut identity, &mut path);
        let keystore = Erc8519Keystore::encrypt(
            &key.account_seed,
            "orbit-test-password",
            crate::pq::keystore::Kdf::Pbkdf2 {
                salt: vec![7; 32],
                iterations: 1,
            },
            [9; 16],
            key.pubkey,
            identity,
            None,
            path,
            "",
            "",
        )
        .unwrap();
        let name = format!("0x{}", hex::encode(key.pubkey.0));
        let file = directory
            .validators_dir
            .join(name)
            .join("voting-keystore.json");
        std::fs::write(file, keystore.to_json()).unwrap();
    }

    /// The network is compared at load when it is known, and when the beacon
    /// node names it otherwise.
    #[test]
    fn a_key_for_another_network_or_role_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let directory = write_key_directory(dir.path(), &KeySpec::new(1, 0..=15, 0..=63));
        let definitions = discovered(&directory);
        let on = |chain_id| LoadOptions {
            chain_id,
            ..options(&directory)
        };
        assert!(PqKeyStore::from_definitions(&definitions, &on(Some(1))).is_ok());
        match PqKeyStore::from_definitions(&definitions, &on(Some(2))) {
            Err(Error::Keystore { reason, .. }) => {
                assert!(reason.contains("chain ID 1"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        let store = PqKeyStore::from_definitions(&definitions, &on(None)).unwrap();
        assert!(store.check_network(1).is_ok());
        assert!(store.check_network(2).is_err());

        rewrite_keystore(&directory, |identity, path| {
            *identity = Identity {
                role: Role::Builder,
                vrf_root: None,
                ..*identity
            };
            *path = None;
        });
        match PqKeyStore::from_definitions(&definitions, &on(Some(1))) {
            Err(Error::Keystore { reason, .. }) => {
                assert!(reason.contains("validator's key"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
    }

    /// The VRF root the keystore records is the one its tree must have, and
    /// the one the key files name.
    #[test]
    fn a_vrf_root_the_keystore_does_not_record_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = KeySpec::new(1, 0..=15, 0..=63);
        spec.caches = false;
        let directory = write_key_directory(dir.path(), &spec);
        let definitions = discovered(&directory);
        rewrite_keystore(&directory, |identity, _| {
            identity.vrf_root = Some(VrfRoot([3; 40]));
        });
        let refusal = || match PqKeyStore::from_definitions(&definitions, &options(&directory)) {
            Err(Error::PqKeys { reason, .. }) => reason,
            other => panic!("{other:?}"),
        };
        assert!(refusal().contains("key files name"), "{}", refusal());
        // The key files naming no root, the tree is what disagrees.
        let records = directory.key_files.with_extension("bin");
        let mut bytes = std::fs::read(&records).unwrap();
        bytes[40..80].fill(0);
        std::fs::write(&records, bytes).unwrap();
        assert!(refusal().contains("VRF tree"), "{}", refusal());
    }

    #[test]
    fn a_vrf_root_the_key_files_do_not_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let directory = write_key_directory(dir.path(), &KeySpec::new(1, 0..=15, 0..=63));
        let path = directory.key_files.with_extension("bin");
        let mut records = std::fs::read(&path).unwrap();
        records[40..80].fill(0x42);
        std::fs::write(&path, records).unwrap();
        // The VRF record still names the right root; the key record does not.
        match PqKeyStore::from_definitions(&discovered(&directory), &options(&directory)) {
            Err(Error::PqKeys { reason, .. }) => assert!(reason.contains("VRF"), "{reason}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_wrong_password_or_another_keys_entry_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let directory = write_key_directory(dir.path(), &KeySpec::new(2, 0..=15, 0..=63));
        let definitions = discovered(&directory);

        let name = format!("0x{}", hex::encode(directory.keys[0].pubkey.0));
        std::fs::write(directory.secrets_dir.join(&name), "not the password").unwrap();
        match PqKeyStore::from_definitions(&definitions, &options(&directory)) {
            Err(Error::PqKeys { path, reason }) => {
                assert!(path.contains(&name), "{path}");
                assert!(reason.contains("wrong password"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        std::fs::write(directory.secrets_dir.join(&name), "orbit-test-password\n").unwrap();
        assert!(PqKeyStore::from_definitions(&definitions, &options(&directory)).is_ok());

        // An entry declaring one key whose keystore holds another.
        let mut swapped = definitions.clone();
        swapped.0[0].voting_public_key = definitions.0[1].voting_public_key.clone();
        match PqKeyStore::from_definitions(&swapped, &options(&directory)) {
            Err(Error::PqKeys { reason, .. }) => assert!(reason.contains("declares"), "{reason}"),
            other => panic!("{other:?}"),
        }
    }

    /// The parameter half of a public key is checked against the seed before
    /// any tree is built or cache read, so a keystore holding another seed
    /// than its public key's is refused at once even over the full range,
    /// which takes hours to build.
    #[test]
    fn a_seed_that_is_not_the_public_keys_is_refused_without_building() {
        let dir = tempfile::tempdir().unwrap();
        let directory = write_key_directory(dir.path(), &KeySpec::new(2, 0..=15, 0..=63));
        let definitions = discovered(&directory);
        let parameters = directory.key_files.with_extension("json");
        let original = std::fs::read_to_string(&parameters).unwrap();
        let full = original.replace("\"0:15\"", "\"full\"");
        assert_ne!(full, original);
        std::fs::write(&parameters, full).unwrap();

        let refusal = || match PqKeyStore::from_definitions(&definitions, &options(&directory)) {
            Err(Error::PqKeys { reason, .. }) => reason,
            other => panic!("{other:?}"),
        };
        let started = std::time::Instant::now();
        assert!(refusal().contains("is not the keystore's public key"));
        assert!(started.elapsed() < std::time::Duration::from_secs(10));

        // The range back, and account 0's keystore holding account 1's seed
        // beside account 0's public key, caches and key record.
        std::fs::write(&parameters, original).unwrap();
        let (own, other) = (&directory.keys[0], &directory.keys[1]);
        let keystore = Erc8519Keystore::encrypt(
            &other.account_seed,
            "orbit-test-password",
            crate::pq::keystore::Kdf::Pbkdf2 {
                salt: vec![7; 32],
                iterations: 1,
            },
            [9; 16],
            own.pubkey,
            Identity {
                chain_id: 1,
                role: Role::Validator,
                vrf_root: Some(own.vrf_root),
            },
            None,
            Some(own.path),
            "",
            "",
        )
        .unwrap();
        let name = format!("0x{}", hex::encode(own.pubkey.0));
        let path = directory.validators_dir.join(name);
        std::fs::write(path.join("voting-keystore.json"), keystore.to_json()).unwrap();
        assert!(refusal().contains("is not the keystore's public key"));
    }

    /// A cache over another range than the parameters file names is of
    /// another key, and neither file says which is right.
    #[test]
    fn a_cache_over_another_range_than_the_parameters_is_refused() {
        for (extension, at, what) in [
            ("xmss", 4, "leanXMSS tree cache"),
            ("vrf", 40 + 4, "VRF tree cache"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let directory = write_key_directory(dir.path(), &KeySpec::new(1, 0..=15, 0..=63));
            let path = directory.key_files.with_extension(extension);
            let mut records = std::fs::read(&path).unwrap();
            // The cache's last leaf or slot, one lower.
            records[at] -= 1;
            std::fs::write(&path, records).unwrap();
            let definitions = discovered(&directory);
            match PqKeyStore::from_definitions(&definitions, &options(&directory)) {
                Err(Error::PqKeys { reason, .. }) => {
                    assert!(reason.contains(what), "{reason}");
                    assert!(reason.contains("the key is over"), "{reason}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn the_leaves_start_only_when_told_to_and_survive_restarts() {
        let node = Node::new();
        match node.start(false, None) {
            Err(Error::LeafCounter { reason, .. }) => {
                assert!(reason.contains("--init-slashing-protection"), "{reason}")
            }
            other => panic!("{:?}", other.map(|running| running.store)),
        }
        let request_key = node.directory.keys[0].pubkey.to_request_key();
        let mut running = node.start(true, None).unwrap();
        assert_eq!(running.started, [request_key]);
        assert!(running.protection.contains(&request_key));

        // The first leaf is the proof of possession's; signatures start past
        // it.
        assert_eq!(running.next_leaf(), Some(1));
        for leaf in 1..=3 {
            assert_eq!(running.sign().unwrap(), leaf);
        }
        assert_eq!(running.next_leaf(), Some(4));
        drop(running);

        // A restart opens it where it stopped, with or without the flag.
        for initialize in [false, true] {
            let running = node.start(initialize, None).unwrap();
            assert!(running.started.is_empty());
            assert_eq!(running.next_leaf(), Some(4));
        }
        let mut running = node.start(false, None).unwrap();
        assert_eq!(running.sign().unwrap(), 4);
        // Spent: refused, never wrapped.
        while running.key().remaining(&running.protection) > 0 {
            running.sign().unwrap();
        }
        match running.sign() {
            Err(Error::LeafCounter { reason, .. }) => {
                assert!(reason.contains("rotated"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(running.next_leaf(), Some(16));
    }

    /// A key whose proof of possession was signed at a later leaf, or that
    /// signed elsewhere, starts past every leaf it used. A leaf it cannot
    /// start at is refused before anything is written, and a key whose
    /// leaves are recorded is never moved.
    #[test]
    fn the_leaves_start_at_the_first_unused_leaf_given() {
        let node = Node::new();
        for refused in [0, 17] {
            match node.start(true, Some(refused)) {
                Err(Error::LeafCounter { reason, .. }) => {
                    assert!(reason.contains("1..=16"), "{reason}")
                }
                other => panic!("{:?}", other.map(|running| running.store)),
            }
            assert_eq!(node.recorded_leaf(), None);
        }
        let mut running = node.start(true, Some(9)).unwrap();
        assert_eq!(running.next_leaf(), Some(9));
        assert_eq!(running.sign().unwrap(), 9);
        drop(running);
        let running = node.start(true, Some(2)).unwrap();
        assert!(running.started.is_empty());
        assert_eq!(running.next_leaf(), Some(10));
    }

    /// A key the record holds with no leaves may have signed at any of them:
    /// it is refused, whatever the flag says, and nothing is started.
    #[test]
    fn a_key_the_record_holds_without_its_leaves_is_refused() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        running.sign().unwrap();
        drop(running);
        node.edit_slashing_record(FORGET_LEAVES);
        assert!(node.refusal().contains("no record of the leaves it used"));
        assert_eq!(node.recorded_leaf(), None, "none is started over");
    }

    /// Leaves with no entry for the key, as a record restored without its
    /// validators leaves it: refused without the flag, registered with it,
    /// the leaves kept.
    #[test]
    fn leaves_with_no_entry_need_the_flag() {
        let node = Node::new();
        let mut running = node.start(true, Some(5)).unwrap();
        running.sign().unwrap();
        drop(running);
        node.edit_slashing_record("DELETE FROM watermarks; DELETE FROM validators;");
        match node.start(false, None) {
            Err(Error::SlashingProtection { reason, .. }) => {
                assert!(reason.contains("--init-slashing-protection"), "{reason}")
            }
            other => panic!("{:?}", other.map(|running| running.store)),
        }
        let mut running = node.start(true, None).unwrap();
        assert!(running.started.is_empty());
        assert!(running.protection.contains(&running.key().request_key()));
        assert_eq!(running.sign().unwrap(), 6);
    }

    /// Signed history with no leaves, as an interchange of another client
    /// leaves it: it names no leaves, so a start is refused until the
    /// operator names a first unused leaf past every one the key used. The
    /// leaves then start there and the history is kept.
    #[test]
    fn signed_history_with_no_leaves_is_refused_until_a_first_unused_leaf_is_named() {
        for moved in [true, false] {
            let node = Node::new();
            let mut running = node.start(true, None).unwrap();
            if moved {
                running.sign().unwrap();
            }
            running.propose(64);
            let key = running.key().request_key();
            drop(running);
            node.edit_slashing_record(FORGET_LEAVES);
            let history = node.slashing_history();

            let refusal = node.refusal();
            assert!(refusal.contains("but no leaves"), "{refusal}");
            match node.start(true, Some(0)) {
                Err(Error::LeafCounter { reason, .. }) => {
                    assert!(reason.contains("1..=16"), "{reason}")
                }
                other => panic!("{:?}", other.map(|running| running.store)),
            }
            assert_eq!(node.slashing_history(), history);

            let running = node.start(true, Some(7)).unwrap();
            assert!(running.started.is_empty());
            assert_eq!(running.next_leaf(), Some(7));
            assert!(running.protection.check_block(&key, 64).is_err());
            drop(running);
            let mut running = node.start(false, None).unwrap();
            assert_eq!(running.next_leaf(), Some(7));
            assert_eq!(running.sign().unwrap(), 7);
        }
    }

    /// The leaves travel with an EIP-8559 export, and merging never lowers
    /// them. A version 5 export has no place for a leanXMSS key.
    #[test]
    fn exported_leaves_survive_an_import() {
        let node = Node::new();
        let mut running = node.start(true, Some(5)).unwrap();
        running.sign().unwrap();
        running.propose(64);
        let pubkey = running.key().pubkey();
        let key = pubkey.to_request_key();
        let exported = running.protection.export_leanxmss(&[pubkey]).unwrap();
        let ranges = serde_json::json!([{ "first": "0", "last": "5" }]);
        let interchange: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(interchange["data"][0]["used_leaf_ranges"], ranges);
        let version_5: serde_json::Value =
            serde_json::from_str(&running.protection.export(&[key]).unwrap()).unwrap();
        assert_eq!(version_5["data"], serde_json::json!([]));
        running.sign().unwrap();
        running.protection.import(&exported).unwrap();
        assert_eq!(running.next_leaf(), Some(7));
        drop(running);
        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaf(), Some(7));
        drop(running);

        let elsewhere = tempfile::tempdir().unwrap();
        let root = Some(Root::repeat_byte(0x9e));
        let mut other = SlashingProtection::open_offline(elsewhere.path(), root).unwrap();
        other.import(&exported).unwrap();
        assert_eq!(other.next_leaf(&pubkey), Some(6));
        assert!(other.check_block(&key, 64).is_err());
    }

    /// An EIP-8559 interchange for `key` on the nodes' chain.
    fn leanxmss_interchange(key: &XmssPubkey, ranges: &[(u64, u64)], blocks: &[Slot]) -> String {
        let ranges: Vec<_> = ranges
            .iter()
            .map(|(first, last)| {
                serde_json::json!({ "first": first.to_string(), "last": last.to_string() })
            })
            .collect();
        let blocks: Vec<_> = blocks
            .iter()
            .map(|slot| serde_json::json!({ "slot": slot.to_string() }))
            .collect();
        serde_json::json!({
            "metadata": {
                "interchange_format_version": "6",
                "genesis_validators_root": format!("0x{}", hex::encode([0x9e; 32])),
            },
            "data": [{
                "pubkey": format!("0x{}", hex::encode(key.0)),
                "used_leaf_ranges": ranges,
                "signed_blocks": blocks,
                "signed_attestations": [],
            }],
        })
        .to_string()
    }

    /// `interchange` imported as `ethlambda slashing-protection import` does,
    /// with the client stopped.
    fn import_offline(node: &Node, interchange: &str) {
        let staged = SlashingProtection::stage(interchange).unwrap();
        let validators_dir = &node.directory.validators_dir;
        let mut protection =
            SlashingProtection::open_offline(validators_dir, Some(staged.root())).unwrap();
        protection.absorb(Some(&staged), &[]).unwrap();
    }

    /// An import of leaves past a key's own raises them, in the write that
    /// records its history.
    #[test]
    fn an_import_raises_the_leaves() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        assert_eq!(running.sign().unwrap(), 1);
        let pubkey = running.key().pubkey();
        drop(running);

        import_offline(
            &node,
            &leanxmss_interchange(&pubkey, &[(0, 0), (5, 9)], &[70]),
        );
        assert_eq!(node.recorded_leaf(), Some(10));
        let mut running = node.start(false, None).unwrap();
        assert!(running.started.is_empty());
        assert_eq!(running.next_leaf(), Some(10));
        assert!(
            running
                .protection
                .check_block(&pubkey.to_request_key(), 70)
                .is_err()
        );
        assert_eq!(running.sign().unwrap(), 10);
        drop(running);
        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaf(), Some(11));
    }

    /// A key that signed under another client, and has no leaves here,
    /// starts past every leaf its history names, with no
    /// --init-slashing-protection: the history names them all.
    #[test]
    fn an_import_starts_a_key_past_its_leaves() {
        let node = Node::new();
        let pubkey = node.directory.keys[0].pubkey;
        import_offline(
            &node,
            &leanxmss_interchange(&pubkey, &[(7, 8), (0, 0)], &[40]),
        );

        let mut running = node.start(false, None).unwrap();
        assert!(running.started.is_empty(), "not started by the flag");
        assert_eq!(running.next_leaf(), Some(9));
        assert!(
            running
                .protection
                .check_block(&pubkey.to_request_key(), 40)
                .is_err()
        );
        assert_eq!(running.sign().unwrap(), 9);
        drop(running);
        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaf(), Some(10));
    }

    /// A key the history shows never signed (a key tool's file, no range)
    /// starts past the proof of possession's leaf, with no flag.
    #[test]
    fn an_import_of_a_key_that_never_signed_starts_it() {
        let node = Node::new();
        let pubkey = node.directory.keys[0].pubkey;
        import_offline(&node, &leanxmss_interchange(&pubkey, &[], &[]));
        assert_eq!(node.recorded_leaf(), Some(0));
        let mut running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaf(), Some(1));
        assert_eq!(running.sign().unwrap(), 1);
    }

    /// Blocks with no range contradict themselves: which leaves they used is
    /// unknown. The key does not start until an interchange naming its
    /// leaves is imported, or the operator names a first unused leaf.
    #[test]
    fn imported_blocks_with_no_leaves_are_refused() {
        let node = Node::new();
        let pubkey = node.directory.keys[0].pubkey;
        import_offline(&node, &leanxmss_interchange(&pubkey, &[], &[40]));
        assert!(node.refusal().contains("but no leaves"));
        assert_eq!(node.recorded_leaf(), None);

        import_offline(&node, &leanxmss_interchange(&pubkey, &[(0, 6)], &[40]));
        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaf(), Some(7));
        assert!(
            running
                .protection
                .check_block(&pubkey.to_request_key(), 40)
                .is_err()
        );
    }

    /// A history whose leaves pass the key's last leaf spends the key: it
    /// starts, signs nothing, and its export keeps every leaf the history
    /// named, beyond the key's own.
    #[test]
    fn an_import_past_the_last_leaf_spends_the_key() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        running.sign().unwrap();
        let pubkey = running.key().pubkey();
        drop(running);

        import_offline(&node, &leanxmss_interchange(&pubkey, &[(0, 99)], &[]));
        let mut running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaf(), Some(100));
        assert_eq!(running.key().remaining(&running.protection), 0);
        match running.sign() {
            Err(Error::LeafCounter { reason, .. }) => {
                assert!(reason.contains("rotated"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        let exported = running.protection.export_leanxmss(&[pubkey]).unwrap();
        let interchange: serde_json::Value = serde_json::from_str(&exported).unwrap();
        let ranges = serde_json::json!([{ "first": "0", "last": "99" }]);
        assert_eq!(interchange["data"][0]["used_leaf_ranges"], ranges);
        drop(running);
        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaf(), Some(100));
    }

    /// A key whose leaves the record does not hold is not exported: no range
    /// would read as a key that never signed.
    #[test]
    fn a_key_with_no_leaves_is_not_exported() {
        let node = Node::new();
        let pubkey = node.directory.keys[0].pubkey;
        import_offline(&node, &leanxmss_interchange(&pubkey, &[], &[40]));
        let validators_dir = &node.directory.validators_dir;
        let protection = SlashingProtection::open_offline(validators_dir, None).unwrap();
        let refused = protection.export_leanxmss(&[pubkey]).unwrap_err();
        assert!(
            refused.to_string().contains("no leaf watermark"),
            "{refused}"
        );
        let unknown = XmssPubkey([3; 40]);
        let refused = protection.export_leanxmss(&[unknown]).unwrap_err();
        assert!(
            refused
                .to_string()
                .contains("no slashing-protection record")
        );
    }

    /// An export of every leanXMSS key leaves out, and names, a key whose
    /// leaves nothing shows, rather than failing the others' export; a key
    /// named alone fails it.
    #[test]
    fn exporting_every_key_leaves_out_one_whose_leaves_are_unknown() {
        let node = Node::new();
        let unknown = node.directory.keys[0].pubkey;
        let known = XmssPubkey([7; 40]);
        // Another client's version 5 history names no leaves.
        let version_5 = serde_json::json!({
            "metadata": {
                "interchange_format_version": "5",
                "genesis_validators_root": format!("0x{}", hex::encode([0x9e; 32])),
            },
            "data": [{
                "pubkey": format!("0x{}", hex::encode(unknown.to_request_key().0)),
                "signed_blocks": [{ "slot": "40" }],
                "signed_attestations": [],
            }],
        });
        import_offline(&node, &version_5.to_string());
        import_offline(&node, &leanxmss_interchange(&known, &[(0, 9)], &[12]));

        let validators_dir = &node.directory.validators_dir;
        let protection = SlashingProtection::open_offline(validators_dir, None).unwrap();
        let export = protection.export_all_leanxmss().unwrap();
        assert_eq!(export.exported, [known]);
        assert_eq!(export.left_out, [unknown]);
        assert!(export.without_history.is_empty());
        let interchange: serde_json::Value = serde_json::from_str(&export.interchange).unwrap();
        assert_eq!(interchange["data"].as_array().unwrap().len(), 1);
        assert_eq!(
            interchange["data"][0]["used_leaf_ranges"],
            serde_json::json!([{ "first": "0", "last": "9" }])
        );

        let refused = protection.export_leanxmss(&[unknown, known]).unwrap_err();
        assert!(
            refused.to_string().contains("no leaf watermark"),
            "{refused}"
        );
        assert!(protection.export_leanxmss(&[known]).is_ok());
    }

    /// A key's leaves show leaves used even with no blocks or attestations
    /// beside them, and with no entry for the key at all: the proof of
    /// possession's and those below `--pq-first-unused-leaf`. An export
    /// takes them, with the key's entry or without one.
    #[test]
    fn a_key_with_only_its_leaves_is_exported_with_them() {
        for registered in [false, true] {
            let node = Node::new();
            let running = node.start(true, Some(5)).unwrap();
            let pubkey = running.key().pubkey();
            drop(running);
            if !registered {
                node.edit_slashing_record("DELETE FROM watermarks; DELETE FROM validators;");
            }

            let validators_dir = &node.directory.validators_dir;
            let protection = SlashingProtection::open_offline(validators_dir, None).unwrap();
            let export = protection.export_all_leanxmss().unwrap();
            assert_eq!(export.exported, [pubkey]);
            assert!(export.left_out.is_empty());
            let without_history: &[XmssPubkey] = if registered { &[] } else { &[pubkey] };
            assert_eq!(export.without_history, without_history);
            let ranges = serde_json::json!([{ "first": "0", "last": "4" }]);
            for interchange in [
                export.interchange,
                protection.export_leanxmss(&[pubkey]).unwrap(),
            ] {
                let interchange: serde_json::Value = serde_json::from_str(&interchange).unwrap();
                assert_eq!(interchange["data"][0]["used_leaf_ranges"], ranges);
                assert_eq!(
                    interchange["data"][0]["signed_blocks"],
                    serde_json::json!([])
                );
            }
        }
    }

    /// A leaf is on disk as used before it is handed out: one reserved and
    /// never signed with, as a crash leaves it, is wasted, never reused.
    #[test]
    fn a_reserved_leaf_is_never_handed_out_again() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        assert_eq!(running.sign().unwrap(), 1);
        let key = running.key();
        let unsigned = reserve_leaves(
            &mut running.protection,
            std::slice::from_ref(&key),
            PqSigning::Unslashable,
        );
        assert!(matches!(unsigned[..], [Ok(_)]));
        drop((unsigned, key, running));
        assert_eq!(node.recorded_leaf(), Some(3));

        let mut running = node.start(false, None).unwrap();
        assert_eq!(running.sign().unwrap(), 3);
        assert_eq!(running.next_leaf(), Some(4));
    }

    /// A slashing-protection record that cannot be written signs nothing and
    /// moves no leaf: the leaf is taken once it can be.
    #[test]
    fn a_failed_slashing_protection_write_signs_nothing_and_wastes_nothing() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        running.sign().unwrap();
        running.protection.refuse_writes();
        for _ in 0..3 {
            match running.sign() {
                Err(Error::LeafCounter { reason, .. }) => {
                    assert!(reason.contains("signs nothing"), "{reason}")
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(running.next_leaf(), Some(2));
        }
        running.protection.accept_writes();
        assert_eq!(running.sign().unwrap(), 2);
        assert_eq!(running.next_leaf(), Some(3));
    }

    /// A block's slot and its leaf are recorded in one write: refused, the
    /// block takes no leaf.
    #[test]
    fn a_block_and_its_leaf_are_recorded_in_one_write() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        let request_key = running.key().request_key();
        let reserve = |running: &mut Running, signing| {
            let key = running.key();
            reserve_leaves(&mut running.protection, std::slice::from_ref(&key), signing)
                .pop()
                .expect("one leaf")
        };
        let leaf = reserve(&mut running, PqSigning::Block(70)).unwrap();
        assert!(running.protection.check_block(&request_key, 70).is_err());
        assert_eq!(running.next_leaf(), Some(2));
        drop(leaf);
        match reserve(&mut running, PqSigning::Block(70)) {
            Err(Error::SlashingRefused(refusal)) => {
                assert!(refusal.to_string().contains("slot 70"), "{refusal}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(running.next_leaf(), Some(2));
        drop(running);
        // After a restart too.
        let mut running = node.start(false, None).unwrap();
        assert!(matches!(
            reserve(&mut running, PqSigning::Block(70)),
            Err(Error::SlashingRefused(_))
        ));
        let leaf = reserve(&mut running, PqSigning::Block(71)).unwrap();
        assert_eq!(running.next_leaf(), Some(3));
        let signature = leaf.sign(Root::ZERO).unwrap();
        assert!(verifies(&running.key(), Root::ZERO, &signature));
    }

    /// Two stores of one key over one record take their leaves from it, so
    /// never the same one.
    #[test]
    fn two_stores_of_one_key_take_distinct_leaves() {
        let node = Node::new();
        let definitions = &node.definitions;
        let load = || PqKeyStore::from_definitions(definitions, &options(&node.directory));
        let in_memory = SlashingProtection::in_memory();
        let mut protection = in_memory.lock().unwrap();
        let (first, second) = (load().unwrap(), load().unwrap());
        let started = first
            .bind_leaf_counters(&mut protection, true, None)
            .unwrap();
        assert_eq!(started.len(), 1);
        assert!(
            second
                .bind_leaf_counters(&mut protection, true, None)
                .unwrap()
                .is_empty()
        );
        let pubkey = node.directory.keys[0].pubkey;
        let keys = [first.get(&pubkey).unwrap(), second.get(&pubkey).unwrap()];
        let mut leaves = Vec::new();
        for _ in 0..2 {
            for key in &keys {
                let reserved = reserve_leaves(
                    &mut protection,
                    std::slice::from_ref(key),
                    PqSigning::Unslashable,
                );
                let signature = reserved
                    .into_iter()
                    .next()
                    .unwrap()
                    .unwrap()
                    .sign(Root::repeat_byte(1))
                    .unwrap();
                leaves.push(lean_xmss::signature_leaf_index(&signature.0).unwrap());
            }
        }
        assert_eq!(leaves, [1, 2, 3, 4]);
    }

    /// A key listed twice takes two leaves.
    #[test]
    fn a_batch_takes_a_leaf_per_signature() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        let key = running.key();
        let keys = vec![key.clone(), key.clone(), key];
        let leaves: Vec<u32> =
            reserve_leaves(&mut running.protection, &keys, PqSigning::Unslashable)
                .into_iter()
                .map(|reserved| {
                    let signature = reserved.unwrap().sign(Root::repeat_byte(1)).unwrap();
                    lean_xmss::signature_leaf_index(&signature.0).unwrap()
                })
                .collect();
        assert_eq!(leaves, [1, 2, 3]);
        assert_eq!(running.next_leaf(), Some(4));
    }

    /// Recording a vote or a block leaves the leaves alone, and the other
    /// way round.
    #[test]
    fn a_vote_and_a_leaf_are_recorded_side_by_side() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        running.sign().unwrap();
        running.propose(70);
        let key = running.key().request_key();
        let data = AttestationData {
            slot: 70,
            index: 0,
            beacon_block_root: Root::ZERO,
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: 2,
                root: Root::ZERO,
            },
        };
        let recorded = running
            .protection
            .check_and_record_attestations(&[key], &data);
        assert_eq!(recorded.unwrap(), [Ok(())]);
        running.sign().unwrap();
        drop(running);

        let mut running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaf(), Some(3));
        assert!(running.protection.check_block(&key, 70).is_err());
        let again = running
            .protection
            .check_and_record_attestations(&[key], &data);
        assert!(again.unwrap()[0].is_err());
    }

    #[test]
    fn keys_of_leanvm_0_23_are_refused_by_name() {
        // A definitions entry naming a 32-byte key.
        let definitions = ValidatorDefinitions(vec![
            serde_yaml_ng::from_str(
                r#"
enabled: true
voting_public_key: "0x1111111111111111111111111111111111111111111111111111111111111111"
type: local_keystore
voting_keystore_path: /nowhere.json
voting_keystore_password_path: /nowhere
"#,
            )
            .unwrap(),
        ]);
        match refuse_earlier_keys(&definitions) {
            Err(Error::PqKeys { reason, .. }) => assert!(reason.contains("0.23"), "{reason}"),
            other => panic!("{other:?}"),
        }

        // A discovered keystore with a 32-byte key.
        let dir = tempfile::tempdir().unwrap();
        let directory = write_key_directory(dir.path(), &KeySpec::new(1, 0..=15, 0..=63));
        let name = format!("0x{}", hex::encode(directory.keys[0].pubkey.0));
        let path = directory
            .validators_dir
            .join(&name)
            .join("voting-keystore.json");
        let mut keystore: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        keystore["pubkey"] = "22".repeat(32).into();
        std::fs::write(&path, keystore.to_string()).unwrap();
        match ValidatorDefinitions::discover_if_absent(
            &directory.validators_dir,
            &directory.secrets_dir,
        ) {
            Err(Error::Keystore { reason, .. }) => assert!(reason.contains("0.23"), "{reason}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn keystores_in_the_flat_layout_are_discovered_beside_their_key_files() {
        let dir = tempfile::tempdir().unwrap();
        let directory = write_key_directory(dir.path(), &KeySpec::new(2, 0..=15, 0..=63));
        // Teku's layout: `<validators>/0x<pubkey>.json`, the password in
        // `<secrets>/0x<pubkey>.txt`, the key files given by directory.
        let flat = dir.path().join("teku-keys");
        let secrets = dir.path().join("teku-secrets");
        std::fs::create_dir_all(&flat).unwrap();
        std::fs::create_dir_all(&secrets).unwrap();
        for generated in &directory.keys {
            let name = format!("0x{}", hex::encode(generated.pubkey.0));
            std::fs::copy(
                directory
                    .validators_dir
                    .join(&name)
                    .join("voting-keystore.json"),
                flat.join(format!("{name}.json")),
            )
            .unwrap();
            std::fs::write(secrets.join(format!("{name}.txt")), "orbit-test-password").unwrap();
        }
        assert_eq!(
            ValidatorDefinitions::discover_if_absent(&flat, &secrets).unwrap(),
            2
        );
        let definitions = ValidatorDefinitions::open(&flat).unwrap();
        assert!(definitions.0.iter().all(|definition| definition.is_pq()));
        let options = LoadOptions {
            validators_dir: flat.clone(),
            key_files_dirs: vec![directory.root.clone()],
            ..Default::default()
        };
        let store = PqKeyStore::from_definitions(&definitions, &options).unwrap();
        assert_eq!(store.len(), 2);
    }

    /// Keystores of the current format beside pq-keys' files: loaded over the
    /// ranges they record, with or without the caches, and refused with files
    /// that name others, or when shortened keys are not allowed.
    #[test]
    fn current_keystores_load_over_the_ranges_they_record() {
        let mut spec = KeySpec::new(2, 0..=15, 0..=63);
        spec.chain_id = 3_151_908;
        spec.current = true;
        for caches in [true, false] {
            spec.caches = caches;
            let dir = tempfile::tempdir().unwrap();
            let directory = write_key_directory(dir.path(), &spec);
            let definitions = discovered(&directory);
            let allowed = LoadOptions {
                allow_pruned: true,
                chain_id: Some(3_151_908),
                ..options(&directory)
            };
            let load = |options: &LoadOptions| PqKeyStore::from_definitions(&definitions, options);
            let store = load(&allowed).unwrap();
            for generated in &directory.keys {
                let key = store.get(&generated.pubkey).expect("loaded");
                assert_eq!((key.leaves(), key.slots()), (0..=15, 0..=63));
                assert_eq!(key.account_path().unwrap().generation, Some(0));
            }
            match load(&options(&directory)) {
                Err(Error::Keystore { reason, .. }) => {
                    assert!(reason.contains("--allow-devnet-pruning"), "{reason}")
                }
                other => panic!("{other:?}"),
            }

            let parameters = directory.key_files.with_extension("json");
            let text = std::fs::read_to_string(&parameters).unwrap();
            std::fs::write(&parameters, text.replace("0:15", "0:31")).unwrap();
            match load(&allowed) {
                Err(Error::PqKeys { reason, .. }) => {
                    assert!(reason.contains("key files name"), "{reason}")
                }
                other => panic!("{other:?}"),
            }

            // With no key files at all the keystore alone is enough.
            for extension in ["json", "bin", "xmss", "vrf"] {
                let _ = std::fs::remove_file(directory.key_files.with_extension(extension));
            }
            assert_eq!(load(&allowed).unwrap().len(), 2);
        }
    }

    /// ERC-8519's shortened validator: its seed, public key, VRF root and
    /// caches, with nothing else beside the keystore.
    struct Shortened {
        _dir: tempfile::TempDir,
        keystore: PathBuf,
        password: PathBuf,
        pubkey: XmssPubkey,
    }

    const SHORTENED_XMSS: &str = "010d0000000003000000de475bc0e98c313618e30e17cb34f32e5701ae3e";
    const SHORTENED_VRF: &str = "010200000000070000001260209ae35a612583aae5a9c8e70c6b928980ccab93c138cc6250df03b00d54f36f5e877f89ddc69c022e58f5ea471f40b8419894546f44f43ff52a889a27db4ed738c88643c3ff125b3fbd5aa4bab5";

    impl Shortened {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let bytes = hex::decode(
                "e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54",
            );
            let this = Self {
                keystore: dir.path().join("voting-keystore.json"),
                password: dir.path().join("password"),
                pubkey: XmssPubkey(bytes.unwrap().try_into().unwrap()),
                _dir: dir,
            };
            std::fs::write(&this.password, "password").unwrap();
            this.write(2, 3);
            this
        }

        /// The keystore, with a checksum of its own, recording these lifetimes.
        fn write(&self, xmss: u8, vrf: u8) {
            let root = hex::decode(
                "365fafdde7525be731d78ac0bfdafb8cb593515d31a6052319eda46c5613efdb41fd9cb5c8cf4654",
            );
            let keystore = Erc8519Keystore::encrypt(
                &[0x11; 32],
                "password",
                crate::pq::keystore::Kdf::Pbkdf2 {
                    salt: vec![0x12; 32],
                    iterations: 1,
                },
                [0x13; 16],
                self.pubkey,
                Identity {
                    chain_id: 12_345,
                    role: Role::Validator,
                    vrf_root: Some(VrfRoot(root.unwrap().try_into().unwrap())),
                },
                Some(LogLifetimes {
                    xmss,
                    vrf: Some(vrf),
                }),
                None,
                "",
                "",
            );
            std::fs::write(&self.keystore, keystore.unwrap().to_json()).unwrap();
        }

        fn write_cache(&self, extension: &str, hex: &str) {
            let path = self.keystore.with_extension(extension);
            std::fs::write(path, hex::decode(hex).unwrap()).unwrap();
        }

        fn load(&self) -> std::result::Result<Arc<PqKey>, String> {
            let source = KeySource {
                keystore: self.keystore.clone(),
                password: self.password.clone(),
            };
            let options = LoadOptions {
                validators_dir: self.keystore.parent().unwrap().to_path_buf(),
                allow_pruned: true,
                ..Default::default()
            };
            match PqKeyStore::load(vec![(self.pubkey, source)], &options) {
                Ok(store) => Ok(store.get(&self.pubkey).unwrap()),
                Err(Error::PqKeys { reason, .. }) => Err(reason),
                Err(other) => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn the_ercs_shortened_validator_loads_from_its_seed_and_its_caches() {
        let shortened = Shortened::new();
        let built = shortened.load().unwrap();
        assert!(built.xmss.cache_to_bytes().is_some());
        shortened.write_cache("xmsscache", SHORTENED_XMSS);
        shortened.write_cache("vrfcache", SHORTENED_VRF);
        let cached = shortened.load().unwrap();
        // From the level 13 file, not built around it.
        assert!(cached.xmss.cache_to_bytes().is_none());

        let root = Root::repeat_byte(0x42);
        for key in [&built, &cached] {
            assert_eq!((key.leaves(), key.slots()), (0..=3, 0..=7));
            // Leaf 0 made the proof of possession, 1 to 3 sign once each, and
            // then nothing does.
            let shared = SlashingProtection::in_memory();
            let mut protection = shared.lock().unwrap();
            let store = PqKeyStore {
                keys: BTreeMap::from([(key.pubkey, key.clone())]),
            };
            store
                .bind_leaf_counters(&mut protection, true, None)
                .unwrap();
            let mut reserve = || {
                reserve_leaves(
                    &mut protection,
                    std::slice::from_ref(key),
                    PqSigning::Unslashable,
                )
                .pop()
                .unwrap()
            };
            for leaf in 1..=3 {
                let signature = reserve().unwrap().sign(root).unwrap();
                assert_eq!(lean_xmss::signature_leaf_index(&signature.0), Ok(leaf));
                assert!(verifies(key, root, &signature));
            }
            assert!(matches!(reserve(), Err(Error::LeafCounter { .. })));
            assert!(key.vrf_proof(7).is_ok());
            assert!(key.vrf_proof(8).is_err());
        }
        for slot in [0, 5, 7] {
            assert_eq!(
                built.vrf_proof(slot).unwrap(),
                cached.vrf_proof(slot).unwrap()
            );
        }

        // Another lifetime under a checksum of its own: the leanXMSS one is in
        // the public parameter, the VRF one shows in the root.
        shortened.write(3, 3);
        assert!(
            shortened
                .load()
                .unwrap_err()
                .contains("is not the keystore's public key")
        );
        shortened.write(2, 4);
        assert!(shortened.load().unwrap_err().contains("VRF tree"));
    }

    /// A key with one leaf has none left once that signed its proof of
    /// possession.
    #[test]
    fn a_key_of_one_leaf_signs_nothing() {
        let mut node = Node::new();
        let dir = tempfile::tempdir().unwrap();
        node.directory = write_key_directory(dir.path(), &KeySpec::new(1, 0..=0, 0..=0));
        node.definitions = discovered(&node.directory);
        let mut running = node.start(true, None).unwrap();
        assert_eq!(running.key().remaining(&running.protection), 0);
        assert!(matches!(running.sign(), Err(Error::LeafCounter { .. })));
    }

    /// A cache beside the keystore that hashes to its public key with nodes
    /// the seed does not give refuses the key: none built from the seed ends
    /// on that public key. One that does not hash to it is built around.
    #[test]
    fn a_cache_beside_the_keystore_of_another_seed_refuses_the_key() {
        let mut shortened = Shortened::new();
        let damaged = SHORTENED_XMSS.replace("de475b", "df475b");
        shortened.write_cache("xmsscache", &damaged);
        assert!(shortened.load().is_ok());

        // The seed's public parameter, with the root a made-up node leads to:
        // `the_ercs_shortened_cache_gives_its_public_key` in the crypto crate.
        let mut forged = shortened.pubkey.0;
        forged[20..]
            .copy_from_slice(&hex::decode("971350efcfa848e6860bd2f52f40f7c1e4df3c08").unwrap());
        shortened.pubkey = XmssPubkey(forged);
        shortened.write(2, 3);
        let file = format!("{}{}", &SHORTENED_XMSS[..20], "77".repeat(20));
        shortened.write_cache("xmsscache", &file);
        let refusal = shortened.load().unwrap_err();
        assert!(refusal.contains("neither the cache nor"), "{refusal}");
    }
}
