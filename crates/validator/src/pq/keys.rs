//! The post-quantum keys this client signs with at PQ: per validator, a
//! leanXMSS key, a leanVRF key and the record of the leaves the leanXMSS key
//! has used, all from one ERC-8519 keystore.
//!
//! Loading a key: the keystore's account seed is decrypted, ERC-8517 expands
//! it into the leanXMSS and VRF seeds, and both trees are loaded from
//! eth2-val-tools' caches when their files are found
//! ([`super::key_files::KeyFiles`]), else from ethereum-package's
//! precomputed caches when given ([`super::remote_caches`]), or built from
//! the seeds when not.
//!
//! # What a loaded key is checked against
//!
//! The keystore names its public key in the clear, and a cache is a file
//! beside it, so neither is taken at its word:
//!
//! - The public key's parameter half must be the one the seed gives over the
//!   parameters file's range ([`lean_xmss::is_key_of`]). A wrong keystore or
//!   range is refused here, before anything is built.
//! - A cache must be over exactly the parameters file's range, and a cache
//!   that is not is refused rather than built around: the two files describe
//!   different keys.
//! - The cached level must hash to the public key's root, and its ends must be
//!   the seed's ([`lean_xmss::SecretKey::from_cache_bytes`]). A cache that is
//!   only damaged is built around; one that agrees with a public key the seed
//!   does not give is refused. A key built here is compared with the
//!   keystore's whole public key.
//! - The VRF tree must open under its root at both ends of its range with the
//!   seed's secrets, and the root must be the one the key files name for the
//!   account, when they name one. The registry's is checked before every
//!   proposal ([`super::duties`]).
//! - Every signature is verified under the public key before it is handed out
//!   ([`ReservedLeaf::sign`]), which rebuilds the cached node above its leaf
//!   from the seed.
//!
//! What is left is a public key whose root differs from the seed's only in
//! the middle of its range. It is no validator's: a key signs only for the
//! validator the registry holds under exactly its 40 bytes.
//!
//! # Two records that move together
//!
//! Every signature takes a leaf through [`reserve_leaves`], which moves the
//! watermark the slashing-protection record keeps for the key past it, in
//! the write that records the block or attestation it signs, then the key's
//! leaf record ([`super::leaf_counter`]), both on disk before the leaf signs.
//! [`PqKeyStore::bind_leaf_counters`] compares the two at startup and refuses
//! a key whose records do not belong together.
//!
//! The ranges the trees are built over come from the key files' parameters;
//! with no key files the keys are the specification's, over every leaf and
//! slot, which takes hours to build. Key files that name no VRF slots
//! (`pq-keys --vrf=false`) take the VRF state file's range, and are refused
//! without one. A key over a range is another key than
//! the full one, so a keystore whose key files are missing does not load
//! under the wrong range: its public key does not match.

use std::collections::{BTreeMap, HashSet};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use ethlambda_crypto::{lean_vrf, lean_xmss};
use ethlambda_types::beacon::containers::pq;
use ethlambda_types::beacon::primitives::{
    BlsPubkey, Root, Slot, VrfRoot, XmssPubkey, XmssSignature,
};
use tracing::{info, warn};

use super::erc8517::{self, AccountPath, Role};
use super::key_files::KeyFiles;
use super::keystore::Erc8519Keystore;
use super::leaf_counter::{self, HeldCounter, LeafCounter};
use super::remote_caches::{self, CacheFile};
use crate::error::{Error, Result};
use crate::keys::definitions::{SigningDefinition, ValidatorDefinitions};
use crate::slashing_protection::{PqSigning, SlashingProtection};

/// A range wider than this many leaves or slots is built with a warning: it
/// takes minutes to hours of every core.
const SLOW_BUILD: u64 = 1 << 20;

/// One validator's post-quantum keys.
pub struct PqKey {
    pubkey: XmssPubkey,
    path: AccountPath,
    xmss: lean_xmss::SecretKey,
    vrf: lean_vrf::VrfKey,
    /// The leaf record, once one is open: at load when the key has one, or
    /// once [`PqKeyStore::bind_leaf_counters`] has decided it may get one.
    /// Until then the key signs nothing.
    counter: OnceLock<LeafCounter>,
    /// Where the leaf record lives.
    validators_dir: PathBuf,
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

    pub fn account_path(&self) -> AccountPath {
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

    /// The leaf record, if one is open.
    pub fn counter(&self) -> Option<&LeafCounter> {
        self.counter.get()
    }

    /// An error naming the key's leaf record.
    fn leaf_error(&self, reason: String) -> Error {
        Error::LeafCounter {
            path: LeafCounter::path_for(&self.validators_dir, &self.pubkey)
                .display()
                .to_string(),
            reason,
        }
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

/// A leaf both records have moved past, for one signature.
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

/// How many leaf records are written at once. Each write waits on its own
/// flushes, so a few side by side are little slower than one.
const RECORD_WRITERS: usize = 16;

/// Take the next unused leaf of each of `keys`, in their order, for one
/// signature each of what `signing` says:
///
/// 1. The slashing-protection record, in one write: each key's block or
///    attestation is checked and recorded, and each key that may sign has its
///    leaf watermark moved past its leaf. A key it refuses takes no leaf
///    ([`Error::SlashingRefused`]).
/// 2. Each such key's leaf record moves past its leaf.
/// 3. The leaf is handed out, to sign once.
///
/// Each key's leaf record is held ([`LeafCounter::hold`]) from before the
/// first step to after the second, so two reservations of one key, however
/// they overlap, take two leaves. A crash between the two writes leaves the
/// watermark a leaf ahead of the leaf record, the leaf in between never
/// signed, which startup takes on by bringing the leaf record up to it; the
/// other order would leave the leaf record ahead of a watermark, which is
/// what slashing history restored from an older copy looks like, and is
/// refused.
///
/// One key's failure costs the others nothing. A failed slashing-protection
/// write hands out none, and moves no leaf record. A failed leaf-record write
/// wastes the leaf its watermark moved past; the key's next reservation brings
/// its leaf record up to the watermark first, so the two never part by more
/// than a leaf. A key listed twice takes its second leaf in a batch of its
/// own, which for a block or an attestation slashing protection refuses.
///
/// Blocks on the writes, under `protection`'s lock: run it through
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
    // Every key's leaf record held, and judged against its watermark.
    let mut held: Vec<(usize, HeldCounter<'_>)> = Vec::with_capacity(batch.len());
    let mut behind: Vec<(usize, u64)> = Vec::new();
    for position in batch {
        let key = &keys[position];
        let Some(counter) = key.counter() else {
            reserved.insert(
                position,
                Err(key.leaf_error(leaf_counter::MISSING.to_string())),
            );
            continue;
        };
        let counter = counter.hold();
        match watermark_beside(protection, key, &counter) {
            Ok(watermark) => {
                if watermark != counter.next() {
                    behind.push((held.len(), watermark));
                }
                held.push((position, counter));
            }
            Err(err) => {
                reserved.insert(position, Err(err));
            }
        }
    }

    // A leaf record a reservation left a leaf behind: brought up to its
    // watermark, once that is on disk, before anything else moves.
    if !behind.is_empty() {
        let durable = if protection.last_write_failed() {
            protection.rewrite()
        } else {
            Ok(())
        };
        let written = match &durable {
            Ok(()) => {
                let writes: Vec<_> = behind
                    .iter()
                    .map(|&(at, watermark)| (&held[at].1, watermark))
                    .collect();
                write_side_by_side(&writes)
            }
            Err(err) => behind
                .iter()
                .map(|&(at, _)| Err(not_recorded(&keys[held[at].0], err)))
                .collect(),
        };
        let mut failed = HashSet::new();
        for (&(at, watermark), outcome) in behind.iter().zip(written) {
            match outcome {
                Ok(()) => held[at].1.moved_to(watermark),
                Err(err) => {
                    reserved.insert(held[at].0, Err(err));
                    failed.insert(held[at].0);
                }
            }
        }
        held.retain(|(position, _)| !failed.contains(position));
    }

    // A spent key takes nothing, and moves neither record.
    held.retain(|(position, counter)| {
        if !counter.spent() {
            return true;
        }
        reserved.insert(*position, Err(counter.spent_error()));
        false
    });
    if held.is_empty() {
        return;
    }

    // 1. The slashing-protection record, in one write.
    let signatures: Vec<(BlsPubkey, u64)> = held
        .iter()
        .map(|(position, counter)| (keys[*position].request_key(), counter.next() + 1))
        .collect();
    let verdicts = match protection.record_pq_signatures(&signatures, signing) {
        Ok(verdicts) => verdicts,
        Err(err) => {
            for (position, _) in held {
                reserved.insert(position, Err(not_recorded(&keys[position], &err)));
            }
            return;
        }
    };
    let mut allowed = Vec::with_capacity(held.len());
    for ((position, counter), verdict) in held.into_iter().zip(verdicts) {
        match verdict {
            Ok(()) => allowed.push((position, counter)),
            Err(refusal) => {
                reserved.insert(position, Err(Error::SlashingRefused(refusal)));
            }
        }
    }

    // 2. Each leaf record, side by side.
    let written = {
        let writes: Vec<_> = allowed
            .iter()
            .map(|(_, counter)| (counter, counter.next() + 1))
            .collect();
        write_side_by_side(&writes)
    };
    // 3. The leaves.
    for ((position, mut counter), outcome) in allowed.into_iter().zip(written) {
        let leaf = counter.next();
        let outcome = outcome.map(|()| {
            counter.moved_to(leaf + 1);
            ReservedLeaf {
                key: keys[position].clone(),
                leaf,
            }
        });
        reserved.insert(position, outcome);
    }
}

/// The watermark the slashing-protection record holds for `key`, when its
/// held leaf record may take a leaf beside it: at the same leaf, or a leaf
/// behind, where a reservation stopped between its two writes.
fn watermark_beside(
    protection: &SlashingProtection,
    key: &PqKey,
    counter: &HeldCounter<'_>,
) -> Result<u64> {
    let watermark = protection
        .pq_leaf_watermark(&key.request_key())
        .ok_or_else(|| {
            key.leaf_error(
                "the slashing-protection record holds no leaf watermark for this key: its leaf \
                 record was never bound to it"
                    .to_string(),
            )
        })?;
    let next = counter.next();
    // A spent key's record is left where it is, whatever leaves past its last
    // the watermark shows used: the reservation refuses it as spent.
    if counter.spent() && watermark >= next {
        return Ok(next);
    }
    if watermark == next || watermark == next + 1 {
        return Ok(watermark);
    }
    let reason = if next > watermark {
        ahead_of_the_watermark(next, watermark)
    } else {
        behind_the_watermark(next, watermark)
    };
    Err(key.leaf_error(reason))
}

/// Write each held leaf record's next leaf, in order, up to
/// [`RECORD_WRITERS`] at once. Moves none of them in memory.
fn write_side_by_side(writes: &[(&HeldCounter<'_>, u64)]) -> Vec<Result<()>> {
    if let [(counter, next)] = writes {
        return vec![counter.write(*next)];
    }
    let share = writes.len().div_ceil(RECORD_WRITERS).max(1);
    std::thread::scope(|scope| {
        let writers: Vec<_> = writes
            .chunks(share)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|(counter, next)| counter.write(*next))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        writers
            .into_iter()
            .flat_map(|writer| {
                writer
                    .join()
                    .expect("a leaf record's writer does not panic")
            })
            .collect()
    })
}

fn not_recorded(key: &PqKey, err: &Error) -> Error {
    key.leaf_error(format!(
        "the slashing-protection record could not be moved past the leaf, so it signs nothing: \
         {err}"
    ))
}

/// What a leaf record more than a leaf below its watermark is.
fn behind_the_watermark(next: u64, watermark: u64) -> String {
    format!(
        "its next leaf is {next}, but the slashing-protection record shows every leaf below \
         {watermark} used: the leaf record is an older copy, and signing from it would use \
         leaves twice. Restore the newest leaf record, the one that was beside this \
         slashing-protection record"
    )
}

/// What a leaf record past its watermark is: the watermark moves first, so
/// the slashing-protection record is the older copy.
fn ahead_of_the_watermark(next: u64, watermark: u64) -> String {
    format!(
        "its next leaf is {next}, but the slashing-protection record stops at leaf \
         {watermark}, and that record moves past every leaf first: it is an older copy, so what \
         this key signed since is unknown, and a conflicting block or vote would not be refused. \
         Restore the newest slashing-protection record"
    )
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
    /// The validators directory: where the leaf records live.
    pub validators_dir: PathBuf,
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

    /// Bring every key's leaf record and its entry in `protection` together
    /// before anything signs, or refuse to start. Answers the keys whose leaf
    /// record was started here.
    ///
    /// The two records move together ([`reserve_leaves`]), the watermark
    /// first and the leaf record never more than one leaf behind it, so any
    /// other difference means one of them is an older copy, or is gone:
    ///
    /// | Leaf record | Slashing-protection record | |
    /// |---|---|---|
    /// | at the watermark | its watermark | taken on |
    /// | a leaf behind the watermark | its watermark | taken on: a reservation stopped between its two writes, and the leaf record is brought up to the watermark, the leaf in between never having signed |
    /// | more than a leaf behind | newer | refused: it would sign at spent leaves |
    /// | ahead of the watermark | older | refused: what the key signed since is unknown, so a conflicting vote would not be refused |
    /// | any | signed history, no watermark | refused, unless `initialize` with a `first_unused_leaf` at or past the leaf record's next leaf: both records then start there |
    /// | leaves handed out | none, or an empty entry | refused for the same reason, whatever `initialize` says |
    /// | missing | any entry | refused: the leaves it used are unknown |
    /// | missing | none | started, only when `initialize` |
    /// | none handed out | none, or an empty entry | registered, when `initialize` or the entry is there |
    /// | spent | past its last leaf | taken on: it signs nothing |
    ///
    /// An import leaves the leaves an EIP-8559 history accounts for beside the
    /// leaf record ([`leaf_counter::record_imported_leaves`]), having raised
    /// the watermark first. A leaf record is judged as it stands once moved
    /// up to them, as far as the key's leaves reach, and a missing one is
    /// started there, or past them, whatever `initialize` says: the history
    /// names every leaf the key used. Signed history that names no leaves
    /// still needs `initialize` and `first_unused_leaf`. Once both records
    /// are past what the import left, it is removed.
    ///
    /// `initialize` is `--init-slashing-protection`. A new leaf record starts
    /// at `first_unused_leaf` (`--pq-first-unused-leaf`) when given. Signed
    /// history with no watermark comes from an interchange of a client that
    /// keeps none: it names no leaves, so the operator names the first one
    /// none of those signatures used.
    ///
    /// Every key is judged before anything is written, so a refusal leaves
    /// both records as they were. A leaf record that is started, or moved to
    /// the leaf the operator names, is written before its watermark: it hands
    /// out no leaf, and a stop between the two writes leaves the same choice
    /// for the next start.
    pub fn bind_leaf_counters(
        &self,
        protection: &mut SlashingProtection,
        initialize: bool,
        first_unused_leaf: Option<u64>,
    ) -> Result<Vec<BlsPubkey>> {
        let mut missing = Vec::new();
        let mut imported_starts: Vec<(&Arc<PqKey>, u64)> = Vec::new();
        let mut moved: Vec<(&Arc<PqKey>, u64)> = Vec::new();
        let mut imported_keys: Vec<(&Arc<PqKey>, u64)> = Vec::new();
        for key in self.keys.values() {
            let request_key = key.request_key();
            let registered = protection.contains(&request_key);
            let imported = leaf_counter::imported_leaves(&key.validators_dir, &key.pubkey)?;
            if let Some(imported) = imported {
                imported_keys.push((key, imported));
            }
            match (key.counter(), imported) {
                (Some(counter), _) => {
                    let bound = judge_bound(
                        protection,
                        key,
                        counter,
                        imported,
                        registered,
                        initialize,
                        first_unused_leaf,
                    )?;
                    if let Some(next) = bound {
                        moved.push((key, next));
                    }
                }
                (None, Some(imported)) => {
                    let start =
                        imported_start(protection, key, imported, initialize, first_unused_leaf)?;
                    imported_starts.push((key, start));
                }
                (None, None) if registered => {
                    return Err(key.leaf_error(
                        "the slashing-protection record holds this key, so it has signed \
                         before, but there is no record of the leaves it used: any leaf may \
                         already have signed. Restore the leaf record, or import the key's \
                         EIP-8559 history, which names them; --init-slashing-protection does \
                         not start one for a key that has signed"
                            .to_string(),
                    ));
                }
                (None, None) if !initialize => {
                    return Err(key.leaf_error(leaf_counter::MISSING.to_string()));
                }
                (None, None) => {
                    if let Some(first_unused) = first_unused_leaf {
                        leaf_counter::check_first_unused(&key.leaves(), first_unused)
                            .map_err(|reason| key.leaf_error(reason))?;
                    }
                    missing.push(key);
                }
            }
        }
        let vouched = moved
            .iter()
            .filter(|(key, _)| protection.pq_leaf_watermark(&key.request_key()).is_none())
            .count();
        if let Some(first_unused_leaf) = first_unused_leaf
            && missing.is_empty()
            && imported_starts.is_empty()
            && vouched == 0
            && !self.keys.is_empty()
        {
            warn!(
                first_unused_leaf,
                "--pq-first-unused-leaf changes nothing: every leanXMSS key already has a leaf \
                 record and a leaf watermark, which it never moves"
            );
        }
        let mut started = Vec::with_capacity(missing.len());
        for key in missing {
            let counter = LeafCounter::create(
                &key.validators_dir,
                key.pubkey,
                key.leaves(),
                first_unused_leaf,
            )?;
            let _ = key.counter.set(counter);
            started.push(key.request_key());
        }
        for (key, start) in imported_starts {
            let counter =
                LeafCounter::create(&key.validators_dir, key.pubkey, key.leaves(), Some(start))?;
            let _ = key.counter.set(counter);
            info!(
                pubkey = %hex::encode(key.pubkey.0),
                first_unused_leaf = start,
                "Started the leaf record of a leanXMSS key from its imported history"
            );
        }
        for (key, next) in moved {
            let counter = key.counter().expect("judged with its leaf record");
            let from = counter.next_leaf_index();
            counter.hold().advance_to(next)?;
            if protection.pq_leaf_watermark(&key.request_key()).is_none() {
                warn!(
                    pubkey = %hex::encode(key.pubkey.0),
                    from,
                    next,
                    "Bound a leanXMSS key's signed history, which names no leaves, to the first \
                     unused leaf given (--pq-first-unused-leaf)"
                );
            } else {
                info!(
                    pubkey = %hex::encode(key.pubkey.0),
                    from,
                    next,
                    "Moved a leanXMSS key's leaf record up to its slashing-protection record"
                );
            }
        }
        protection.raise_pq_leaf_watermarks(self.keys.values().filter_map(|key| {
            let counter = key.counter()?;
            Some((key.request_key(), counter.next_leaf_index()))
        }))?;
        // Both records are past what the imports left, on disk: it has done
        // its work, and left behind it would let a leaf record that went
        // missing later start again from it.
        for (key, imported) in imported_keys {
            let spent_at = leaf_counter::end_of(&key.leaves());
            if imported >= spent_at {
                warn!(
                    pubkey = %hex::encode(key.pubkey.0),
                    first_unused_leaf = imported,
                    last_leaf = key.leaves().end(),
                    "The imported history of this leanXMSS key used leaves past its last: \
                     every leaf of the key is used, it signs nothing, and it must be rotated"
                );
            }
            leaf_counter::clear_imported_leaves(&key.validators_dir, &key.pubkey)?;
        }
        Ok(started)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Whether `key`'s open leaf record and its entry in `protection` belong
/// together: the rows of [`PqKeyStore::bind_leaf_counters`]'s table for a key
/// that has a leaf record. `Some` names the leaf the leaf record moves to
/// before the watermark is written.
///
/// `imported` is the first leaf an import left unused
/// ([`leaf_counter::record_imported_leaves`]): the leaf record is judged as
/// it stands once moved up to it, as far as the key's leaves reach, since the
/// import raised the watermark first.
fn judge_bound(
    protection: &SlashingProtection,
    key: &PqKey,
    counter: &LeafCounter,
    imported: Option<u64>,
    registered: bool,
    initialize: bool,
    first_unused_leaf: Option<u64>,
) -> Result<Option<u64>> {
    let request_key = key.request_key();
    let spent_at = leaf_counter::end_of(&key.leaves());
    let own = counter.next_leaf_index();
    let next = imported.map_or(own, |imported| own.max(imported.min(spent_at)));
    let moved_to = |next: u64| (next > own).then_some(next);
    let untouched = own == counter.initial_leaf_index();
    let reason = match protection.pq_leaf_watermark(&request_key) {
        Some(watermark) if watermark == next => return Ok(moved_to(next)),
        // Spent: every leaf of the key is used, and it signs nothing, however
        // many leaves past its last the watermark shows used (an imported
        // history from a key built over more leaves).
        Some(watermark) if next == spent_at && watermark > next => return Ok(moved_to(next)),
        Some(watermark) if watermark == next + 1 => return Ok(Some(watermark)),
        Some(watermark) if next > watermark => ahead_of_the_watermark(next, watermark),
        Some(watermark) => behind_the_watermark(next, watermark),
        None if protection.has_signed(&request_key) => match first_unused_leaf {
            Some(first_unused) if initialize && first_unused >= next => {
                leaf_counter::check_first_unused(&key.leaves(), first_unused)
                    .map_err(|reason| key.leaf_error(reason))?;
                return Ok(Some(first_unused));
            }
            _ => unaccounted_history(next),
        },
        None if !untouched => format!(
            "it has handed out leaves up to {own}, but the slashing-protection record has no \
             history for this key: it was lost or started over, so a block or vote conflicting \
             with one already signed would not be refused. Restore the slashing-protection \
             record; --init-slashing-protection does not start one for a key that has signed"
        ),
        None if registered || initialize => return Ok(moved_to(next)),
        None => {
            return Err(Error::SlashingProtection {
                path: protection
                    .path()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
                reason: format!(
                    "leanXMSS key 0x{} has no slashing-protection record. Start once with \
                     --init-slashing-protection only if it has signed nothing anywhere for at \
                     least two epochs",
                    hex::encode(key.pubkey.0)
                ),
            });
        }
    };
    Err(key.leaf_error(reason))
}

/// The leaf a key with no leaf record starts at when an import left
/// `imported`, the first leaf its history leaves unused: there, or past it
/// when the watermark or `--pq-first-unused-leaf` says so, and never at the
/// range's first leaf, the proof of possession's. A key whose leaves are
/// spent starts spent.
///
/// Signed history whose leaves no interchange named (another client's
/// version 5 history) is refused as it is beside a leaf record, unless the
/// operator names a first unused leaf.
fn imported_start(
    protection: &SlashingProtection,
    key: &PqKey,
    imported: u64,
    initialize: bool,
    first_unused_leaf: Option<u64>,
) -> Result<u64> {
    let request_key = key.request_key();
    let watermark = protection.pq_leaf_watermark(&request_key);
    let named = first_unused_leaf.filter(|_| initialize);
    if watermark.is_none() && protection.has_signed(&request_key) && named.is_none() {
        return Err(key.leaf_error(unaccounted_history(imported)));
    }
    let leaves = key.leaves();
    let floor = imported.max(watermark.unwrap_or(0)).max(named.unwrap_or(0));
    let start = floor.clamp(
        u64::from(*leaves.start()) + 1,
        leaf_counter::end_of(&leaves),
    );
    leaf_counter::check_first_unused(&leaves, start).map_err(|reason| key.leaf_error(reason))?;
    Ok(start)
}

/// Why signed history that names no leaves does not sign.
fn unaccounted_history(next: u64) -> String {
    format!(
        "the slashing-protection record holds blocks or attestations this key signed, but no \
         leaf watermark (an interchange of a client that keeps none), so nothing shows which \
         leaves they used. Import the key's EIP-8559 history, which names them, or start once \
         with --init-slashing-protection and --pq-first-unused-leaf naming a leaf past every \
         one the key has signed at, and at least {next}, this leaf record's next leaf"
    )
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
                reason: "a 32-byte key, one of leanVM 0.23; this client signs with the 40-byte \
                         keys of leanVM 0.24: make the keys again with a current pq-keys"
                    .to_string(),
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
    if path.role != Role::Validator {
        return Err(refuse(format!(
            "{path} is a builder's key; a validator signs with role 0's"
        )));
    }
    let password = std::fs::read(&source.password).map_err(|err| Error::Io {
        path: source.password.display().to_string(),
        source: err,
    })?;
    let password = zeroize::Zeroizing::new(password);
    let account_seed = keystore.decrypt(trim_newline(&password))?;
    let xmss_seed = erc8517::xmss_seed(&account_seed);
    let vrf_seed = erc8517::vrf_seed(&account_seed);

    let files = find_key_files(&source.keystore, &path, &pubkey, options)?;
    let leaves = files.as_ref().map_or(0..=u32::MAX, KeyFiles::leaves);
    // A zero root names nothing: `pq-keys --vrf=false` writes a validator's
    // key record without one, as it writes a builder's.
    let named_root = files
        .as_ref()
        .map(|files| files.key_record(path.account))
        .transpose()?
        .flatten()
        .map(|(_, root)| root)
        .filter(|root| *root != VrfRoot::default());
    let named_slots = files.as_ref().and_then(KeyFiles::slots);
    let mut vrf_record = files
        .as_ref()
        .map(|files| files.vrf_record(path.account))
        .transpose()?
        .flatten();
    let mut vrf_from = "key files";
    if vrf_record.is_none()
        && let Some(states) = &options.vrf_states
    {
        vrf_record = states.vrf_record(&path, named_slots.as_ref());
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

    let xmss_caches = options.xmss_caches.as_deref();
    let xmss = load_xmss(
        &xmss_seed,
        &pubkey,
        &path,
        files.as_ref(),
        &leaves,
        xmss_caches,
    )
    .map_err(&refuse)?;
    let vrf =
        load_vrf(&vrf_seed, vrf_record, vrf_from, &path, named_root, &slots).map_err(&refuse)?;
    if let Some(named) = named_root
        && named != vrf.root()
    {
        return Err(refuse(format!(
            "the VRF tree of the keystore's seed over slots {}..={} is not the one the key files \
             name",
            slots.start(),
            slots.end()
        )));
    }
    let counter = OnceLock::new();
    if let Some(open) = LeafCounter::load(&options.validators_dir, pubkey, xmss.leaf_indices())? {
        let _ = counter.set(open);
    }
    Ok(PqKey {
        pubkey,
        path,
        xmss,
        vrf,
        counter,
        validators_dir: options.validators_dir.clone(),
    })
}

fn trim_newline(password: &[u8]) -> &[u8] {
    let password = password.strip_suffix(b"\n").unwrap_or(password);
    password.strip_suffix(b"\r").unwrap_or(password)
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

/// The leanXMSS key: from the account's tree cache when there is one that
/// loads for this seed, public key and range, built otherwise. The key files'
/// cache is read first, then `remote`'s (`--xmss-cache-url`). Its public key
/// must be the keystore's; see the module documentation for what is checked.
fn load_xmss(
    seed: &[u8; 32],
    pubkey: &XmssPubkey,
    path: &AccountPath,
    files: Option<&KeyFiles>,
    leaves: &RangeInclusive<u32>,
    remote: Option<&CacheFile>,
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
        .map(|files| files.xmss_cache(path.account))
        .transpose()
        .map_err(|err| err.to_string())?
        .flatten();
    let cache = local.or_else(|| remote.and_then(|caches| caches.record(path, Some(leaves))));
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
                %path,
                %err,
                "The leanXMSS tree cache does not load for this keystore; building the key \
                 instead"
            ),
        }
    }
    let width = u64::from(*leaves.end()) - u64::from(*leaves.start()) + 1;
    if width > SLOW_BUILD {
        warn!(
            %path,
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

/// Refuse a cache over another range than the parameters file's: the two
/// files are of different keys, and building over the parameters' range would
/// take one side of a disagreement nobody has looked at.
fn check_cache_range<T: PartialEq + std::fmt::Display>(
    what: &str,
    unit: &str,
    cached: Option<RangeInclusive<T>>,
    named: RangeInclusive<T>,
) -> std::result::Result<(), String> {
    match cached {
        Some(cached) if cached != named => Err(format!(
            "the {what} is over {unit} {}..={}, the parameters file names {}..={}: the key files \
             are not of one key",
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
    path: &AccountPath,
    named_root: Option<VrfRoot>,
    slots: &RangeInclusive<u32>,
) -> std::result::Result<lean_vrf::VrfKey, String> {
    let range = u64::from(*slots.start())..=u64::from(*slots.end());
    if let Some((root, cache)) = record {
        let cached_over = lean_vrf::cache_slots(&cache);
        check_cache_range("VRF tree cache", "slots", cached_over, range.clone())?;
        if named_root.is_some_and(|named| named != root) {
            warn!(
                %path,
                from,
                "The VRF record's root is not the one the key file names; building the VRF tree \
                 instead"
            );
        } else {
            match lean_vrf::VrfKey::from_cache_bytes(*seed, &root, &cache) {
                Ok(key) if key.slots() == range => return Ok(key),
                Ok(_) => return Err("the VRF tree cache is over another range".to_string()),
                Err(err) => warn!(
                    %path,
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
            %path,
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

    /// One account's keys in a fresh directory, and the two records its
    /// signatures go through, closed and opened again as a restart does.
    struct Node {
        _dir: tempfile::TempDir,
        directory: KeyDirectory,
        definitions: ValidatorDefinitions,
        /// The seed family of its keys.
        family: u64,
    }

    /// What a running client holds.
    struct Running {
        store: PqKeyStore,
        protection: SlashingProtection,
        started: Vec<BlsPubkey>,
    }

    impl Node {
        fn new() -> Self {
            Self::with_spec(&KeySpec::new(1, 0..=15, 0..=63))
        }

        fn with_spec(spec: &KeySpec) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let directory = write_key_directory(dir.path(), spec);
            let definitions = discovered(&directory);
            Self {
                _dir: dir,
                directory,
                definitions,
                family: spec.family,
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

        fn leaf_record(&self) -> PathBuf {
            let pubkey = &self.directory.keys[0].pubkey;
            LeafCounter::path_for(&self.directory.validators_dir, pubkey)
        }

        fn slashing_record(&self) -> PathBuf {
            let name = crate::slashing_protection::file::FILE_NAME;
            self.directory.validators_dir.join(name)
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

        /// The next leaf of the leaf record and of the slashing-protection
        /// record.
        fn next_leaves(&self) -> (u64, Option<u64>) {
            let key = self.key();
            let counter = key.counter().expect("bound").next_leaf_index();
            let watermark = self.protection.pq_leaf_watermark(&key.request_key());
            (counter, watermark)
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
                assert_eq!(key.account_path(), generated.path);
                assert_eq!(key.leaves(), 0..=15);
                assert_eq!(key.slots(), 0..=63);
                // No leaf record yet: nothing is signed until one is open.
                assert!(key.counter().is_none());
                let protection = SlashingProtection::in_memory();
                let mut protection = protection.lock().unwrap();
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
        assert!(matches!(
            PqKeyStore::from_definitions(&definitions, &options(&directory)),
            Err(Error::KeystoreBadPassword)
        ));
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
            b"orbit-test-password",
            crate::pq::keystore::Kdf::Pbkdf2 {
                salt: vec![7; 32],
                iterations: 1,
            },
            [9; 16],
            own.pubkey,
            own.path,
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
                    assert!(reason.contains("parameters file names"), "{reason}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_leaf_record_starts_only_when_told_to_and_survives_restarts() {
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
        // it, and both records move together.
        assert_eq!(running.next_leaves(), (1, Some(1)));
        for leaf in 1..=3 {
            assert_eq!(running.sign().unwrap(), leaf);
        }
        assert_eq!(running.next_leaves(), (4, Some(4)));
        drop(running);

        // A restart opens both where they stopped, with or without the flag.
        for initialize in [false, true] {
            let running = node.start(initialize, None).unwrap();
            assert!(running.started.is_empty());
            assert_eq!(running.next_leaves(), (4, Some(4)));
        }
        let mut running = node.start(false, None).unwrap();
        assert_eq!(running.sign().unwrap(), 4);
        // Spent: refused, never wrapped.
        while running.key().counter().unwrap().remaining() > 0 {
            running.sign().unwrap();
        }
        assert!(matches!(running.sign(), Err(Error::LeafCounter { .. })));
        assert_eq!(running.next_leaves(), (16, Some(16)));
    }

    /// A key whose proof of possession was signed at a later leaf, or that
    /// signed elsewhere, starts past every leaf it used. A leaf it cannot
    /// start at is refused before anything is written, and a key with a leaf
    /// record is never moved.
    #[test]
    fn a_leaf_record_starts_at_the_first_unused_leaf_it_is_given() {
        let node = Node::new();
        for refused in [0, 17] {
            match node.start(true, Some(refused)) {
                Err(Error::LeafCounter { reason, .. }) => {
                    assert!(reason.contains("1..=16"), "{reason}")
                }
                other => panic!("{:?}", other.map(|running| running.store)),
            }
            assert!(!node.leaf_record().exists());
        }
        let mut running = node.start(true, Some(9)).unwrap();
        assert_eq!(running.next_leaves(), (9, Some(9)));
        assert_eq!(running.sign().unwrap(), 9);
        drop(running);
        let running = node.start(true, Some(2)).unwrap();
        assert!(running.started.is_empty());
        assert_eq!(running.next_leaves(), (10, Some(10)));
    }

    /// A leaf record restored from an old copy beside newer slashing history
    /// would sign again at leaves the key spent since. One a single leaf
    /// behind is the shape a stop between a reservation's two writes leaves,
    /// and is taken on past that leaf; see the next test.
    #[test]
    fn a_leaf_record_older_than_the_slashing_record_is_refused() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        running.sign().unwrap();
        let old = std::fs::read(node.leaf_record()).unwrap();
        running.sign().unwrap();
        running.sign().unwrap();
        let newest = std::fs::read(node.leaf_record()).unwrap();
        drop(running);

        std::fs::write(node.leaf_record(), old).unwrap();
        assert!(node.refusal().contains("every leaf below 4 used"));
        std::fs::write(node.leaf_record(), newest).unwrap();
        assert_eq!(node.start(false, None).unwrap().sign().unwrap(), 4);
    }

    /// Slashing history restored from a copy a single leaf old: the
    /// watermark moves first, so a leaf record ahead of it by any number of
    /// leaves shows the slashing-protection record is the older copy, and the
    /// block it missed would be signed again.
    #[test]
    fn slashing_history_one_leaf_behind_the_leaf_record_is_refused() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        running.sign().unwrap();
        let stale = std::fs::read(node.slashing_record()).unwrap();
        let key = running.key();
        let block = reserve_leaves(
            &mut running.protection,
            std::slice::from_ref(&key),
            PqSigning::Block(64),
        );
        assert!(matches!(block[..], [Ok(_)]));
        assert_eq!(running.next_leaves(), (3, Some(3)));
        drop((block, key, running));

        std::fs::write(node.slashing_record(), &stale).unwrap();
        let refusal = node.refusal();
        assert!(refusal.contains("its next leaf is 3"), "{refusal}");
        assert!(refusal.contains("stops at leaf 2"), "{refusal}");
        // Neither refused start touched either record.
        assert_eq!(std::fs::read(node.slashing_record()).unwrap(), stale);
        let leaf_record = std::fs::read_to_string(node.leaf_record()).unwrap();
        assert!(
            leaf_record.contains("\"next_leaf_index\":3"),
            "{leaf_record}"
        );
    }

    /// Slashing history lost, wiped or restored from an old copy beside a
    /// leaf record that went on: a vote conflicting with one already signed
    /// would pass, at a new leaf.
    #[test]
    fn slashing_history_older_than_the_leaf_record_is_refused() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        let empty = running.protection.export(&[]).unwrap();
        let first = std::fs::read(node.slashing_record()).unwrap();
        for _ in 0..3 {
            running.sign().unwrap();
        }
        let newest = std::fs::read(node.slashing_record()).unwrap();
        drop(running);

        std::fs::write(node.slashing_record(), first).unwrap();
        assert!(node.refusal().contains("stops at leaf 1"));
        // No entry for the key, then no record at all. Neither refused start
        // registers the key, or the next one would find it known.
        std::fs::write(node.slashing_record(), empty).unwrap();
        assert!(node.refusal().contains("no history for this key"));
        std::fs::remove_file(node.slashing_record()).unwrap();
        assert!(node.start(true, None).is_err());
        assert!(node.refusal().contains("no history for this key"));

        std::fs::write(node.slashing_record(), newest).unwrap();
        assert_eq!(node.start(false, None).unwrap().sign().unwrap(), 4);
    }

    #[test]
    fn a_missing_leaf_record_of_a_known_key_is_refused() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        running.sign().unwrap();
        drop(running);
        std::fs::remove_file(node.leaf_record()).unwrap();
        assert!(node.refusal().contains("no record of the leaves it used"));
        assert!(!node.leaf_record().exists(), "none is started over");
    }

    /// Signed history with no watermark, as an interchange of another client
    /// leaves it: it names no leaves, so an ordinary start is refused,
    /// whether or not the leaf record has moved, and so is one naming a first
    /// unused leaf below the leaf record's. Once the operator names one at or
    /// past it, both records start there and the history is kept.
    #[test]
    fn signed_history_with_no_watermark_is_refused_until_a_first_unused_leaf_is_named() {
        for moved in [true, false] {
            let node = Node::new();
            let mut running = node.start(true, None).unwrap();
            if moved {
                running.sign().unwrap();
            }
            running.propose(64);
            let key = running.key().request_key();
            let next = running.next_leaves().0;
            drop(running);
            // As a version 5 history of another client leaves the record.
            let record = std::fs::read_to_string(node.slashing_record()).unwrap();
            let mut foreign: serde_json::Value = serde_json::from_str(&record).unwrap();
            let entry = foreign["data"][0].as_object_mut().unwrap();
            assert!(entry.remove("pq_leaf_watermark").is_some());
            std::fs::write(node.slashing_record(), foreign.to_string()).unwrap();
            let leaf_record = std::fs::read(node.leaf_record()).unwrap();

            let refusal = node.refusal();
            assert!(refusal.contains("no leaf watermark"), "{refusal}");
            assert!(refusal.contains(&format!("at least {next}")), "{refusal}");
            if next > 1 {
                match node.start(true, Some(next - 1)) {
                    Err(Error::LeafCounter { reason, .. }) => {
                        assert!(reason.contains("no leaf watermark"), "{reason}")
                    }
                    other => panic!("{:?}", other.map(|running| running.store)),
                }
            }
            assert_eq!(std::fs::read(node.leaf_record()).unwrap(), leaf_record);

            let named = next + 5;
            let running = node.start(true, Some(named)).unwrap();
            assert!(running.started.is_empty());
            assert_eq!(running.next_leaves(), (named, Some(named)));
            assert!(running.protection.check_block(&key, 64).is_err());
            drop(running);
            let mut running = node.start(false, None).unwrap();
            assert_eq!(running.next_leaves(), (named, Some(named)));
            assert_eq!(u64::from(running.sign().unwrap()), named);
        }
    }

    /// The leaves travel with an EIP-8559 export, and merging never lowers
    /// them. A version 5 export has no place for a leanXMSS key.
    #[test]
    fn an_exported_watermark_survives_an_import() {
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
        assert_eq!(running.next_leaves(), (7, Some(7)));
        drop(running);
        // What the import left beside the leaf record is below it: the next
        // start changes nothing, and removes it.
        let imported = leaf_counter::imported_path_for(&node.directory.validators_dir, &pubkey);
        assert!(imported.is_file());
        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaves(), (7, Some(7)));
        assert!(!imported.exists());

        let elsewhere = tempfile::tempdir().unwrap();
        let root = Some(Root::repeat_byte(0x9e));
        let mut other = SlashingProtection::open_offline(elsewhere.path(), root).unwrap();
        other.import(&exported).unwrap();
        assert_eq!(other.pq_leaf_watermark(&key), Some(6));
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

    /// An import of leaves past a key's leaf record raises both: the
    /// watermark at once, the leaf record at the next start, which binds
    /// rather than taking the leaf record for an old copy.
    #[test]
    fn an_import_raises_both_records() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        assert_eq!(running.sign().unwrap(), 1);
        let pubkey = running.key().pubkey();
        drop(running);

        import_offline(
            &node,
            &leanxmss_interchange(&pubkey, &[(0, 0), (5, 9)], &[70]),
        );
        let mut running = node.start(false, None).unwrap();
        assert!(running.started.is_empty());
        assert_eq!(running.next_leaves(), (10, Some(10)));
        assert!(
            running
                .protection
                .check_block(&pubkey.to_request_key(), 70)
                .is_err()
        );
        assert_eq!(running.sign().unwrap(), 10);
        drop(running);
        let leaf_record = std::fs::read_to_string(node.leaf_record()).unwrap();
        assert!(
            leaf_record.contains("\"next_leaf_index\":11"),
            "{leaf_record}"
        );
        // A restart binds as ever.
        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaves(), (11, Some(11)));
    }

    /// A key that signed under another client, and has no leaf record here,
    /// starts past every leaf its history names, with no
    /// --init-slashing-protection: the history names them all.
    #[test]
    fn an_import_starts_a_missing_leaf_record_past_its_leaves() {
        let node = Node::new();
        let pubkey = node.directory.keys[0].pubkey;
        import_offline(
            &node,
            &leanxmss_interchange(&pubkey, &[(7, 8), (0, 0)], &[40]),
        );
        assert!(!node.leaf_record().exists());

        let mut running = node.start(false, None).unwrap();
        assert!(running.started.is_empty(), "not started by the flag");
        assert_eq!(running.next_leaves(), (9, Some(9)));
        assert!(
            running
                .protection
                .check_block(&pubkey.to_request_key(), 40)
                .is_err()
        );
        assert_eq!(running.sign().unwrap(), 9);
        drop(running);
        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaves(), (10, Some(10)));
    }

    /// A key the history shows never signed (a key tool's file, no range)
    /// starts past the proof of possession's leaf, with no flag.
    #[test]
    fn an_import_of_a_key_that_never_signed_starts_it() {
        let node = Node::new();
        let pubkey = node.directory.keys[0].pubkey;
        import_offline(&node, &leanxmss_interchange(&pubkey, &[], &[]));
        let mut running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaves(), (1, Some(1)));
        assert_eq!(running.sign().unwrap(), 1);
    }

    /// Blocks with no range contradict themselves: which leaves they used is
    /// unknown. A key with no leaf record does not start, whatever the flags
    /// say, until an interchange naming its leaves is imported.
    #[test]
    fn imported_blocks_with_no_leaves_are_refused() {
        let node = Node::new();
        let pubkey = node.directory.keys[0].pubkey;
        import_offline(&node, &leanxmss_interchange(&pubkey, &[], &[40]));
        assert!(node.refusal().contains("no record of the leaves it used"));
        match node.start(true, Some(5)) {
            Err(Error::LeafCounter { reason, .. }) => {
                assert!(
                    reason.contains("no record of the leaves it used"),
                    "{reason}"
                )
            }
            other => panic!("{:?}", other.map(|running| running.store)),
        }
        assert!(!node.leaf_record().exists());

        import_offline(&node, &leanxmss_interchange(&pubkey, &[(0, 6)], &[40]));
        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaves(), (7, Some(7)));
        assert!(
            running
                .protection
                .check_block(&pubkey.to_request_key(), 40)
                .is_err()
        );
    }

    /// A history whose leaves pass the key's last leaf spends the key: it
    /// binds, signs nothing, and its export keeps every leaf the history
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
        assert_eq!(running.next_leaves(), (16, Some(100)));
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
        assert_eq!(running.next_leaves(), (16, Some(100)));
    }

    /// A key with no leaf watermark is not exported: no range would read as
    /// a key that never signed.
    #[test]
    fn a_key_with_no_watermark_is_not_exported() {
        let node = Node::new();
        let pubkey = node.directory.keys[0].pubkey;
        import_offline(&node, &leanxmss_interchange(&pubkey, &[], &[]));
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
        // What the import left beside the leaf records is not one.
        assert!(
            leaf_counter::recorded_keys(validators_dir)
                .unwrap()
                .is_empty()
        );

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

    /// A leaf record with no watermark beside it, as a stop between starting
    /// the leaf record and first writing the watermark leaves it, still shows
    /// leaves used: the proof of possession's and those below
    /// `--pq-first-unused-leaf`. An export takes them from it, with no
    /// slashing-protection record of the key at all, or one with no
    /// watermark.
    #[test]
    fn a_key_with_only_a_leaf_record_is_exported_with_its_leaves() {
        for registered in [false, true] {
            let node = Node::new();
            let running = node.start(true, Some(5)).unwrap();
            let pubkey = running.key().pubkey();
            drop(running);
            let record = std::fs::read_to_string(node.slashing_record()).unwrap();
            let mut record: serde_json::Value = serde_json::from_str(&record).unwrap();
            if registered {
                let entry = record["data"][0].as_object_mut().unwrap();
                assert!(entry.remove("pq_leaf_watermark").is_some());
            } else {
                record["data"] = serde_json::json!([]);
            }
            std::fs::write(node.slashing_record(), record.to_string()).unwrap();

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

    /// What an import left that is damaged is refused, not read as nothing.
    #[test]
    fn damaged_imported_leaves_are_refused() {
        let node = Node::new();
        let pubkey = node.directory.keys[0].pubkey;
        import_offline(&node, &leanxmss_interchange(&pubkey, &[(0, 9)], &[]));
        let imported = leaf_counter::imported_path_for(&node.directory.validators_dir, &pubkey);
        let text = std::fs::read_to_string(&imported).unwrap();
        std::fs::write(&imported, text.replace(":10,", ":3,")).unwrap();
        assert!(node.refusal().contains("damaged"));
        assert!(!node.leaf_record().exists());
    }

    /// Stopped between the two writes, the watermark is a leaf ahead of the
    /// leaf record: the leaf it moved past never signed, and the next start
    /// brings the leaf record up to the watermark and goes on past it, so
    /// that leaf is wasted and never signed at.
    #[test]
    fn a_stop_between_the_two_writes_wastes_a_leaf_and_starts_again() {
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        assert_eq!(running.sign().unwrap(), 1);
        let key = running.key().request_key();
        // The first write of a reservation of leaf 2, and no second.
        running
            .protection
            .raise_pq_leaf_watermarks([(key, 3)])
            .unwrap();
        assert_eq!(running.next_leaves(), (2, Some(3)));
        drop(running);

        let running = node.start(false, None).unwrap();
        assert_eq!(running.next_leaves(), (3, Some(3)));
        drop(running);
        // On disk, not only in memory.
        let leaf_record = std::fs::read_to_string(node.leaf_record()).unwrap();
        assert!(
            leaf_record.contains("\"next_leaf_index\":3"),
            "{leaf_record}"
        );
        let mut running = node.start(false, None).unwrap();
        assert_eq!(running.sign().unwrap(), 3);
        assert_eq!(running.next_leaves(), (4, Some(4)));
    }

    /// A slashing-protection record that cannot be written signs nothing and
    /// moves neither record: the leaf is taken once it can be.
    #[cfg(unix)]
    #[test]
    fn a_failed_slashing_protection_write_signs_nothing_and_wastes_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: `geteuid` reads a process attribute and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // Root writes to a read-only directory.
        }
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        running.sign().unwrap();
        let directory = &node.directory.validators_dir;
        let mode = |mode| {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        mode(0o500);
        for _ in 0..3 {
            match running.sign() {
                Err(Error::LeafCounter { reason, .. }) => {
                    assert!(reason.contains("signs nothing"), "{reason}")
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(running.next_leaves(), (2, Some(2)));
        }
        mode(0o700);
        assert_eq!(running.sign().unwrap(), 2);
        assert_eq!(running.next_leaves(), (3, Some(3)));
    }

    /// A leaf record that cannot be written after its watermark moved wastes
    /// that one leaf: nothing signs, the watermark moves no further however
    /// often it is tried, and once the leaf record can be written it is
    /// brought up to the watermark first.
    #[cfg(unix)]
    #[test]
    fn a_failed_leaf_record_write_wastes_one_leaf_and_catches_up() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: `geteuid` reads a process attribute and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // Root writes to a read-only directory.
        }
        let node = Node::new();
        let mut running = node.start(true, None).unwrap();
        running.sign().unwrap();
        let directory = node.leaf_record().parent().unwrap().to_path_buf();
        let mode = |mode| {
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        mode(0o500);
        for _ in 0..3 {
            match running.sign() {
                Err(Error::LeafCounter { reason, .. }) => {
                    assert!(reason.contains("not written"), "{reason}")
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(running.next_leaves(), (2, Some(3)));
        }
        mode(0o700);
        assert_eq!(running.sign().unwrap(), 3);
        assert_eq!(running.next_leaves(), (4, Some(4)));
    }

    /// A block's slot and its leaf are recorded in one write: refused, the
    /// block takes no leaf and moves neither record.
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
        assert_eq!(running.next_leaves(), (2, Some(2)));
        drop(leaf);
        match reserve(&mut running, PqSigning::Block(70)) {
            Err(Error::SlashingRefused(refusal)) => {
                assert!(refusal.to_string().contains("slot 70"), "{refusal}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(running.next_leaves(), (2, Some(2)));
        drop(running);
        // After a restart too.
        let mut running = node.start(false, None).unwrap();
        assert!(matches!(
            reserve(&mut running, PqSigning::Block(70)),
            Err(Error::SlashingRefused(_))
        ));
        let leaf = reserve(&mut running, PqSigning::Block(71)).unwrap();
        assert_eq!(running.next_leaves(), (3, Some(3)));
        let signature = leaf.sign(Root::ZERO).unwrap();
        assert!(verifies(&running.key(), Root::ZERO, &signature));
    }

    /// Two stores of one key in one process would hand out the same leaves,
    /// and so would two in a race to start the key's record.
    #[test]
    fn a_key_is_held_by_one_store_at_a_time() {
        let node = Node::new();
        let definitions = &node.definitions;
        let load = || PqKeyStore::from_definitions(definitions, &options(&node.directory));
        let in_memory = SlashingProtection::in_memory();
        let mut protection = in_memory.lock().unwrap();

        // Neither has a record yet, so both load; only one starts it.
        let (first, second) = (load().unwrap(), load().unwrap());
        first
            .bind_leaf_counters(&mut protection, true, None)
            .unwrap();
        let other = SlashingProtection::in_memory();
        let refused = second.bind_leaf_counters(&mut other.lock().unwrap(), true, None);
        assert!(
            matches!(refused, Err(Error::LeafCounter { .. })),
            "{refused:?}"
        );

        match load() {
            Err(Error::LeafCounter { reason, .. }) => {
                assert!(reason.contains("another signer"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        drop(first);
        assert!(load().is_ok());
    }

    /// A keystore copied into a second validators directory in this process:
    /// the second store loads it before it has a leaf record, and is refused
    /// once it would open one while the first holds its own.
    #[test]
    fn a_key_in_two_validators_directories_signs_from_one() {
        let first = Node::new();
        let mut spec = KeySpec::new(1, 0..=15, 0..=63);
        spec.family = first.family;
        let second = Node::with_spec(&spec);
        assert_eq!(
            first.directory.keys[0].pubkey,
            second.directory.keys[0].pubkey
        );

        let running = first.start(true, None).unwrap();
        match second.start(true, None) {
            Err(Error::LeafCounter { reason, .. }) => {
                assert!(reason.contains("another validators directory"), "{reason}")
            }
            other => panic!("{:?}", other.map(|running| running.store)),
        }
        drop(running);
        // Given back: the second directory starts a record of its own, and
        // then holds the key against the first.
        let running = second.start(true, None).unwrap();
        match first.start(false, None) {
            Err(Error::LeafCounter { reason, .. }) => {
                assert!(reason.contains("another validators directory"), "{reason}")
            }
            other => panic!("{:?}", other.map(|running| running.store)),
        }
        drop(running);
    }

    /// A key listed twice takes two leaves, and the two records agree after.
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
        assert_eq!(running.next_leaves(), (4, Some(4)));
    }

    /// Recording a vote or a block leaves the watermark alone, and the other
    /// way round: one entry holds both.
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
        assert_eq!(running.next_leaves(), (3, Some(3)));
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
}
