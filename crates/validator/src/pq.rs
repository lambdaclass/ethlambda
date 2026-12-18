//! The validator client on the PQ fork (`specs/_features/pq/validator.md`).
//!
//! At PQ a validator signs with leanXMSS and reveals RANDAO with a VRF proof,
//! both expanded from an ERC-8517 account seed (`ethlambda_crypto::pq_keys`)
//! loaded from an ERC-8519 (v5) keystore, a mnemonic + chain ID + account
//! range, or an account-seed file, never from a BLS secret key. Builders
//! derive at role `1` and hold no VRF seed.
//!
//! **Keys over a range.** leanVM 0.24's leanXMSS is one tree of `2^32` leaves
//! and the VRF tree one of `2^32` slots; a devnet's keys are built over a
//! range of each ([`xmss_leaves`], [`vrf_slots`]), and a key over another
//! range is another key. The ranges come from the precomputed caches
//! ethereum-package publishes (`--xmss-cache-url`, `--vrf-state-url`, whose
//! first record names them) or from what an earlier start stored, so a key
//! loads from one level of its tree instead of hashing every leaf.
//!
//! **The VRF tree.** Only proposing needs it, so a key is registered and
//! attests without one, and [`prepare_vrf_tree`] reads or hashes each tree
//! afterwards, off the duty path. A proposal that falls before its key's tree
//! is ready is missed. A tree's cached layer is written under
//! [`VRF_TREE_DIRECTORY`] in the validators directory, so it is hashed once
//! per key, not once per start.
//!
//! **The registry's form.** A PQ state names each validator by its 40-byte
//! XMSS key, which duty and validator responses carry as it is. The client
//! reads it into the 48-byte form an execution-layer request names one by (8
//! zero bytes, then the key; `beacon_node::dto::parse_registry_key`), and no
//! BLS key starts with zero bytes (its first byte carries the compression
//! flag), so [`bls_for_request_key`] maps one back to the local key that owns
//! it, and the client keeps working with BLS-shaped handles everywhere else.
//!
//! **Leaves.** XMSS is stateful: signing two messages at one leaf exposes it.
//! Nothing assigns a leaf to a message any more: every signature takes the
//! key's next unused leaf, the honest validator guide's `XMSSLeafCounter`.
//! The leaves used are kept in [`LEAF_RECORD_FILE`] under the validators
//! directory, each flushed to disk before its signature exists, so a restart,
//! however quick, never signs at a leaf again (see [`open_leaf_record`]).
//! Until the record is open, no key signs. A key whose last leaf is used
//! signs nothing more ([`PqSignError::LeavesExhausted`]): it must be rotated.
//!
//! **Doppelganger protection.** A key that the check has not cleared signs
//! nothing here, whatever the message.
//! Another client running the key keeps its own leaf record, so it can sign
//! at the same leaf: run a key in one client only.
//!
//! **Signing.** A duty signs its keys as one batch ([`sign_all`]): every
//! leaf the batch spends is recorded with one flush, then the keys sign in
//! parallel on rayon's global pool, on tokio's blocking pool rather than the
//! duty's task. Every signature is verified under its key's public key before
//! it is handed out.

use std::collections::HashMap;
use std::io::Write as _;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use ethlambda_crypto::{lean_vrf, lean_xmss, pq_keys};
use ethlambda_types::beacon::constants::{VRF_ROOT_SIZE, XMSS_PUBKEY_SIZE};
use ethlambda_types::beacon::primitives::{
    BlsPubkey, Bytes40, Root, Slot, VrfRoot, XmssPubkey, XmssSignature,
};
use tracing::{debug, warn};

use crate::signing::SigningContext;

/// The file under the validators directory that keeps every leaf this
/// client signed at: [`LEAF_RECORD_SIZE`]-byte records (the key's 48-byte
/// request form, the leaf as a little-endian `u64`, the signing root),
/// appended and flushed before each signature, a batch's records with one
/// flush. A key's next leaf is the one after the highest it holds.
pub const LEAF_RECORD_FILE: &str = "pq_signed_leaves.bin";

const LEAF_RECORD_SIZE: usize = 48 + 8 + 32;

/// The bytes ahead of the key in its 48-byte request form
/// (`XMSS_DEPOSIT_PREFIX`).
const REQUEST_PREFIX_SIZE: usize = 48 - XMSS_PUBKEY_SIZE;

/// The directory under the validators directory that holds each key's VRF
/// tree cache, one file per validator, named by its handle.
pub const VRF_TREE_DIRECTORY: &str = "pq_vrf_trees";

/// The directory under the validators directory that holds each key's
/// leanXMSS tree cache, one file per validator, named by its handle:
/// [`TREE_FILE_MAGIC`], the key's 40-byte public key, leanVM's
/// `cache_to_bytes` (the key's range and one level of its tree), then an
/// HMAC-SHA256 tag over all of it under a key derived from the XMSS seed
/// ([`tree_mac_key`]), so only a file this client wrote for this seed loads.
/// Written once a key is derived, and read first at startup, so a restart
/// needs neither the cache URL nor a rebuild.
pub const XMSS_TREE_DIRECTORY: &str = "pq_xmss_trees";

/// The leaves the network's leanXMSS keys are built over, once known.
static XMSS_LEAVES: OnceLock<RangeInclusive<u32>> = OnceLock::new();
/// The slots the network's VRF trees are built over, once known.
static VRF_SLOTS: OnceLock<RangeInclusive<u32>> = OnceLock::new();

/// Takes `leaves` as the range every leanXMSS key is built over. The first
/// range given stays; a later, different one is refused, since a key over
/// another range is another key.
pub fn set_xmss_leaves(leaves: RangeInclusive<u32>) -> Result<(), String> {
    let held = XMSS_LEAVES.get_or_init(|| leaves.clone());
    (*held == leaves).then_some(()).ok_or_else(|| {
        format!("the leanXMSS keys are built over leaves {held:?}, but a source names {leaves:?}")
    })
}

/// The range every leanXMSS key is built over, once a cache or a stored tree
/// has named it ([`set_xmss_leaves`]).
pub fn xmss_leaves() -> Option<RangeInclusive<u32>> {
    XMSS_LEAVES.get().cloned()
}

/// Takes `slots` as the range every VRF tree is built over; as
/// [`set_xmss_leaves`].
pub fn set_vrf_slots(slots: RangeInclusive<u32>) -> Result<(), String> {
    let held = VRF_SLOTS.get_or_init(|| slots.clone());
    (*held == slots).then_some(()).ok_or_else(|| {
        format!("the VRF trees are built over slots {held:?}, but a source names {slots:?}")
    })
}

/// The range every VRF tree is built over, once known ([`set_vrf_slots`]).
pub fn vrf_slots() -> Option<RangeInclusive<u32>> {
    VRF_SLOTS.get().cloned()
}

/// The bytes of one record of an `xmss_cache_url` file for keys over `leaves`.
pub fn xmss_cache_record_size(leaves: &RangeInclusive<u32>) -> usize {
    lean_xmss::cache_size(leaves)
}

/// The bytes of one record of a `vrf_state_url` file for trees over `slots`:
/// the VRF root, then the tree's cache.
pub fn vrf_state_record_size(slots: &RangeInclusive<u32>) -> usize {
    VRF_ROOT_SIZE + lean_vrf::cache_size(slots)
}

/// The leaves an `xmss_cache_url` file's keys are over, from the header its
/// first record starts with. `None` for a header naming an empty range, as
/// an all-zero or damaged record would: a range read from it would be pinned
/// for the whole process.
pub fn xmss_cache_range(first_record: &[u8]) -> Option<RangeInclusive<u32>> {
    lean_xmss::cache_leaf_indices(first_record).filter(|leaves| leaves.start() < leaves.end())
}

/// The slots a `vrf_state_url` file's trees are over, from its first
/// record's cache header (after the root). `None` for an empty range, as for
/// [`xmss_cache_range`].
pub fn vrf_state_range(first_record: &[u8]) -> Option<RangeInclusive<u32>> {
    let slots = lean_vrf::cache_slots(first_record.get(VRF_ROOT_SIZE..)?)?;
    let slots = u32::try_from(*slots.start()).ok()?..=u32::try_from(*slots.end()).ok()?;
    (slots.start() < slots.end()).then_some(slots)
}

/// Where [`store_trees`] writes and [`derive_account`] reads: the validators
/// directory given to [`use_tree_store`], or nowhere, as in tests.
fn tree_store() -> Option<&'static Path> {
    TREE_STORE.get().map(PathBuf::as_path)
}

static TREE_STORE: OnceLock<PathBuf> = OnceLock::new();

/// Keep each key's leanXMSS tree cache under `validators_dir`
/// ([`XMSS_TREE_DIRECTORY`]). Call once at startup, before
/// [`derive_and_register`]; a second call is ignored.
pub fn use_tree_store(validators_dir: &Path) {
    let _ = TREE_STORE.set(validators_dir.to_path_buf());
}

/// Whether `pubkey` has a stored tree file under `validators_dir`, so that
/// its `xmss_cache_url` record need not be fetched. Whether the file is
/// usable is only known when [`derive_and_register`] loads it.
pub fn has_stored_trees(validators_dir: &Path, pubkey: &BlsPubkey) -> bool {
    xmss_tree_path(validators_dir, pubkey).is_file()
}

/// Index every stored tree file under `validators_dir` by the public
/// parameter in its filename (`0x<96-hex>.bin`, a request-form key: its last
/// [`lean_xmss::PUBLIC_PARAM_SIZE`] bytes). Lets mnemonic- and seed-derived
/// accounts find their stored trees before their tree root is known.
pub fn stored_tree_paths_by_param(
    validators_dir: &Path,
) -> HashMap<[u8; lean_xmss::PUBLIC_PARAM_SIZE], PathBuf> {
    let Ok(entries) = std::fs::read_dir(validators_dir.join(XMSS_TREE_DIRECTORY)) else {
        return HashMap::new();
    };
    let mut by_param = HashMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(stem) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("0x"))
            .and_then(|name| name.strip_suffix(".bin"))
        else {
            continue;
        };
        if stem.len() != 96 {
            continue;
        }
        let Ok(bytes) = hex::decode(stem) else {
            continue;
        };
        if bytes[..REQUEST_PREFIX_SIZE] == [0u8; REQUEST_PREFIX_SIZE]
            && let Ok(param) = <[u8; lean_xmss::PUBLIC_PARAM_SIZE]>::try_from(
                &bytes[48 - lean_xmss::PUBLIC_PARAM_SIZE..],
            )
        {
            by_param.insert(param, path);
        }
    }
    by_param
}

/// The leaves the first readable stored tree file under `validators_dir` is
/// over: every key of a network is over the same range, so a restart with no
/// cache file learns it here.
pub fn stored_tree_range(validators_dir: &Path) -> Option<RangeInclusive<u32>> {
    let entries = std::fs::read_dir(validators_dir.join(XMSS_TREE_DIRECTORY)).ok()?;
    entries.flatten().find_map(|entry| {
        let bytes = std::fs::read(entry.path()).ok()?;
        let cache = bytes
            .strip_prefix(TREE_FILE_MAGIC)?
            .get(XMSS_PUBKEY_SIZE..)?;
        lean_xmss::cache_leaf_indices(cache)
    })
}

fn xmss_tree_path(validators_dir: &Path, pubkey: &BlsPubkey) -> PathBuf {
    validators_dir
        .join(XMSS_TREE_DIRECTORY)
        .join(format!("0x{}.bin", hex::encode(pubkey.0)))
}

/// The first bytes of every [`XMSS_TREE_DIRECTORY`] file, naming its format
/// and version: a later layout gets a new version, and a file of another one
/// is rebuilt rather than misread. Version 2 is leanVM 0.24's single-tree
/// cache.
const TREE_FILE_MAGIC: &[u8; 8] = b"ELXMSS\x00\x02";

/// The size of a tree file's HMAC-SHA256 tag.
const TREE_FILE_TAG_SIZE: usize = 32;

type TreeMac = hmac::Hmac<sha2::Sha256>;

/// The key a tree file's tag is made under: derived from the XMSS seed with a
/// domain of its own, so the tag says the file was written for this seed,
/// and the seed itself never keys anything but leanVM.
fn tree_mac_key(secret: &[u8; 32]) -> [u8; 32] {
    use hmac::Mac as _;
    let mut mac =
        TreeMac::new_from_slice(&pq_keys::xmss_seed(secret)).expect("HMAC takes any key length");
    mac.update(b"ethlambda leanXMSS tree store v2");
    mac.finalize().into_bytes().into()
}

fn tree_file_tag(mac_key: &[u8; 32], content: &[u8]) -> TreeMac {
    use hmac::Mac as _;
    let mut mac = TreeMac::new_from_slice(mac_key).expect("HMAC takes any key length");
    mac.update(content);
    mac
}

/// The key stored at `path`, if the file is one this client wrote for this
/// seed (its tag) and holds the key's cached level whole (leanVM's
/// `from_cache_bytes` checks it against the public key, and its ends against
/// the seed). When the registry's key for the validator is known
/// (`registered`), the file must be for it too. A missing file is an ordinary
/// first start; any other failure is logged, and the caller loads or builds
/// the key instead.
fn stored_key(
    path: &Path,
    secret: &[u8; 32],
    registered: Option<&[u8; XMSS_PUBKEY_SIZE]>,
) -> Option<lean_xmss::SecretKey> {
    use hmac::Mac as _;
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!(path = %path.display(), %err, "Could not read a key's stored leanXMSS tree; building it again");
            return None;
        }
    };
    let Some((content, tag)) = bytes.split_last_chunk::<TREE_FILE_TAG_SIZE>() else {
        warn!(path = %path.display(), "A key's stored leanXMSS tree is truncated; building it again");
        return None;
    };
    let Some(payload) = content.strip_prefix(TREE_FILE_MAGIC) else {
        warn!(path = %path.display(), "A key's stored leanXMSS tree is in another format; building it again");
        return None;
    };
    if tree_file_tag(&tree_mac_key(secret), content)
        .verify_slice(tag)
        .is_err()
    {
        warn!(path = %path.display(), "A key's stored leanXMSS tree was not written for this key, or is damaged; building it again");
        return None;
    }
    let Some((public, cache)) = payload.split_first_chunk::<XMSS_PUBKEY_SIZE>() else {
        warn!(path = %path.display(), "A key's stored leanXMSS tree is truncated; building it again");
        return None;
    };
    if registered.is_some_and(|registered| registered != public) {
        warn!(path = %path.display(), "A key's stored leanXMSS tree is not for its registered key; building it again");
        return None;
    }
    let public_key = lean_xmss::PublicKey::from_bytes(public).ok()?;
    let seed = pq_keys::xmss_seed(secret);
    lean_xmss::SecretKey::from_cache_bytes(&seed, &public_key, cache)
        .inspect_err(|err| {
            warn!(path = %path.display(), %err, "A key's stored leanXMSS tree is not this key's, or damaged; building it again");
        })
        .ok()
}

/// Writes `key`'s tree cache where the next start reads it, when a store is
/// in use ([`use_tree_store`]). A file that cannot be written is logged: the
/// next start loads or builds the key again.
fn store_trees(pubkey: &BlsPubkey, key: &PqKey) {
    if let Some(validators_dir) = tree_store() {
        store_trees_at(&xmss_tree_path(validators_dir, pubkey), key);
    }
}

fn store_trees_at(path: &Path, key: &PqKey) {
    // One writer per key at a time: the durable write stages through a fixed
    // sibling file.
    let mac_key = key
        .storing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut bytes = TREE_FILE_MAGIC.to_vec();
    bytes.extend(key.xmss.public_key().to_bytes());
    bytes.extend(key.xmss.cache_to_bytes());
    let tag = {
        use hmac::Mac as _;
        tree_file_tag(&mac_key, &bytes).finalize().into_bytes()
    };
    bytes.extend(tag);
    let stored = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .map_err(|err| err.to_string())
        .and_then(|()| {
            crate::secure_fs::write_private_durably(path, bytes).map_err(|err| err.to_string())
        });
    if let Err(err) = stored {
        warn!(path = %path.display(), %err, "Could not store a key's leanXMSS tree; the next start loads it again");
    }
}

/// A validator's or builder's PQ key material.
pub struct PqKey {
    /// leanVM's key over the network's leaf range, with one level of its tree.
    xmss: lean_xmss::SecretKey,
    /// The key's public key, checked against every signature it makes.
    public: lean_xmss::PublicKey,
    /// `Some` for a validator (`PqRole::Validator`), `None` for a builder.
    vrf_seed: Option<lean_vrf::VrfSeed>,
    /// Empty until [`prepare_vrf_tree`] has read or hashed the tree.
    vrf: OnceLock<lean_vrf::VrfKey>,
    /// The 48-byte form the PQ registry names the validator by.
    pub request_key: [u8; 48],
    /// The key the tree file's tag is made under ([`tree_mac_key`]), held
    /// while the key's tree is written ([`store_trees`]).
    storing: Mutex<[u8; 32]>,
    /// Which registration this is, set when [`register_prepared`] puts the
    /// key in the registry: a key deleted and imported again under the same
    /// handle is another registration, with another number.
    generation: u64,
}

/// The number the next registration gets ([`PqKey::generation`]).
static NEXT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[derive(Default)]
struct Registry {
    by_bls: HashMap<BlsPubkey, Arc<PqKey>>,
    by_request: HashMap<[u8; 48], BlsPubkey>,
}

fn registry() -> &'static RwLock<Registry> {
    static REGISTRY: OnceLock<RwLock<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

/// The leaves each key has used, and the file that keeps them.
struct LeafRecord {
    /// Per key (its request form), the leaf after the highest it used.
    next: HashMap<[u8; 48], u64>,
    file: std::fs::File,
    path: PathBuf,
    /// The file's length in whole records known to be on disk: where a
    /// failed append is cut back to.
    durable_len: u64,
    /// Set when a failed append could not be cut back, so the file may end
    /// in a fragment of a record. Nothing more is appended then: records
    /// written after a fragment would be read back misaligned at the next
    /// start, as other leaves. No new leaf is taken until a restart, whose
    /// [`Self::open`] drops the torn tail.
    unusable: bool,
    /// Makes the next append fail part-way, for the tests of that path.
    #[cfg(test)]
    fault: Option<AppendFault>,
}

/// How a test makes an append to the leaf record fail.
#[cfg(test)]
#[derive(Clone, Copy)]
struct AppendFault {
    /// How many bytes reach the file before the write fails.
    written: usize,
    /// Whether cutting the file back fails too.
    cut_back_fails: bool,
}

/// One leaf to take: the key, the range it may take a leaf in, and the root
/// it is taken for.
struct LeafClaim {
    request_key: [u8; 48],
    leaves: RangeInclusive<u32>,
    root: Root,
}

impl LeafRecord {
    /// The record at `path`, kept to each key's highest leaf, rewritten that
    /// way so it does not grow without bound, and open for appending. A torn
    /// trailing record is dropped: it was never flushed, so no signature at
    /// its leaf left the process. Returns the record and how many keys it
    /// holds a leaf for.
    fn open(path: &Path) -> std::io::Result<(Self, usize)> {
        let highest = highest_leaves(&read_leaf_file(path)?);
        let kept: Vec<u8> = highest
            .values()
            .flat_map(|(record, _)| record.iter().copied())
            .collect();
        crate::secure_fs::write_private_durably(path, &kept).map_err(std::io::Error::other)?;
        let file = std::fs::OpenOptions::new().append(true).open(path)?;
        let next: HashMap<[u8; 48], u64> = highest
            .into_iter()
            .map(|(key, (_, leaf))| (key, leaf + 1))
            .collect();
        let count = next.len();
        let record = Self {
            next,
            file,
            path: path.to_path_buf(),
            durable_len: kept.len() as u64,
            unusable: false,
            #[cfg(test)]
            fault: None,
        };
        Ok((record, count))
    }

    /// Appends `record`, whole records, and flushes it. When either step
    /// fails the file is cut back to the last record known to be on disk, so
    /// a part-written record does not stay ahead of the ones written next;
    /// when that fails too the record is [`Self::unusable`].
    fn append(&mut self, record: &[u8]) -> std::io::Result<()> {
        self.usable()?;
        let written = self.write_and_flush(record);
        match &written {
            Ok(()) => self.durable_len += record.len() as u64,
            Err(err) => {
                let cut_back = self.cut_back();
                if let Err(cut_err) = cut_back {
                    self.unusable = true;
                    tracing::error!(
                        path = %self.path.display(),
                        %err,
                        %cut_err,
                        "A write to the PQ leaf record failed and the file could not be cut back \
                         to its last whole record; no new leaf will be signed until a restart"
                    );
                }
            }
        }
        written
    }

    /// An error when the record is [`Self::unusable`]: nothing more can be
    /// appended to it, so no key can take a leaf.
    fn usable(&self) -> std::io::Result<()> {
        if self.unusable {
            return Err(std::io::Error::other(
                "an earlier write to the PQ leaf record failed and could not be undone; \
                 restart the client to recover the record",
            ));
        }
        Ok(())
    }

    fn write_and_flush(&mut self, record: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(fault) = self.fault {
            self.file.write_all(&record[..fault.written])?;
            return Err(std::io::Error::other("injected append failure"));
        }
        self.file.write_all(record)?;
        self.file.sync_data()
    }

    /// Cuts the file back to [`Self::durable_len`] and flushes that.
    fn cut_back(&mut self) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fault.take().is_some_and(|fault| fault.cut_back_fails) {
            return Err(std::io::Error::other("injected cut-back failure"));
        }
        self.file.set_len(self.durable_len)?;
        self.file.sync_data()
    }

    /// Takes the next unused leaf of each claim's key, in order, answering in
    /// the same order: a key listed twice takes two leaves. A key whose range
    /// has no unused leaf left takes none. The leaves taken are recorded
    /// together, one write and one flush; when that fails, every one of them
    /// fails with it and none is kept ([`Self::append`]), so the next claim
    /// takes the same leaves, none of which signed.
    fn claim_all(&mut self, claims: &[LeafClaim]) -> Vec<Result<u64, PqSignError>> {
        let mut taken: HashMap<[u8; 48], u64> = HashMap::new();
        let mut record = Vec::new();
        let mut outcomes = Vec::with_capacity(claims.len());
        for claim in claims {
            let first = u64::from(*claim.leaves.start());
            let last = u64::from(*claim.leaves.end());
            let next = taken
                .get(&claim.request_key)
                .or_else(|| self.next.get(&claim.request_key))
                .copied()
                .unwrap_or(first)
                .max(first);
            if next > last {
                outcomes.push(Err(PqSignError::LeavesExhausted { last }));
                continue;
            }
            taken.insert(claim.request_key, next + 1);
            record.extend_from_slice(&claim.request_key);
            record.extend_from_slice(&next.to_le_bytes());
            record.extend_from_slice(&claim.root.0);
            outcomes.push(Ok(next));
        }
        let written = if record.is_empty() {
            Ok(())
        } else {
            self.append(&record)
        };
        match written {
            Ok(()) => {
                self.next.extend(taken);
                outcomes
            }
            Err(err) => outcomes
                .into_iter()
                .map(|outcome| {
                    outcome.and_then(|_| {
                        Err(PqSignError::Record(std::io::Error::new(
                            err.kind(),
                            err.to_string(),
                        )))
                    })
                })
                .collect(),
        }
    }

    /// The leaf `request_key` takes next, if it has used any.
    fn next_leaf(&self, request_key: &[u8; 48]) -> Option<u64> {
        self.next.get(request_key).copied()
    }

    /// Records that every leaf below each key's watermark is used, so the key
    /// takes its next leaf at the watermark or above: what an EIP-8559 import
    /// says of leaves the key used elsewhere. One record per key whose next
    /// leaf is below its watermark, at the leaf just below it, with a zero
    /// signing root; all of them with one write and one flush, or none
    /// ([`Self::append`]). Never lowers a key's next leaf. Returns the keys
    /// it moved, with their new next leaf.
    fn raise(&mut self, watermarks: &[([u8; 48], u64)]) -> std::io::Result<Vec<([u8; 48], u64)>> {
        let mut raised: HashMap<[u8; 48], u64> = HashMap::new();
        for &(key, watermark) in watermarks {
            let current = raised.get(&key).copied().or_else(|| self.next_leaf(&key));
            if watermark > current.unwrap_or(0) {
                raised.insert(key, watermark);
            }
        }
        let mut raised: Vec<([u8; 48], u64)> = raised.into_iter().collect();
        raised.sort();
        let mut record = Vec::with_capacity(raised.len() * LEAF_RECORD_SIZE);
        for (key, watermark) in &raised {
            record.extend_from_slice(key);
            record.extend_from_slice(&(watermark - 1).to_le_bytes());
            record.extend_from_slice(&Root::ZERO.0);
        }
        if !record.is_empty() {
            self.append(&record)?;
            self.next.extend(raised.iter().copied());
        }
        Ok(raised)
    }
}

/// The bytes of the leaf record at `path`, or none when there is no file.
fn read_leaf_file(path: &Path) -> std::io::Result<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

/// Per key, the whole record of the highest leaf `bytes` holds for it, and
/// that leaf. A torn trailing record is left out: it was never flushed, so no
/// signature at its leaf left the process.
fn highest_leaves(bytes: &[u8]) -> HashMap<[u8; 48], ([u8; LEAF_RECORD_SIZE], u64)> {
    let mut highest: HashMap<[u8; 48], ([u8; LEAF_RECORD_SIZE], u64)> = HashMap::new();
    for record in bytes.as_chunks::<LEAF_RECORD_SIZE>().0 {
        let key: [u8; 48] = record[..48].try_into().expect("48 bytes");
        let leaf = u64::from_le_bytes(record[48..56].try_into().expect("8 bytes"));
        let entry = highest.entry(key).or_insert((*record, leaf));
        if leaf > entry.1 {
            *entry = (*record, leaf);
        }
    }
    highest
}

/// Per key (its request form), the leaf it takes next as the leaf record in
/// `validators_dir` holds it: the one after the highest it used. Read only,
/// for an export from a directory no client is running in; a key with no
/// leaf there is absent.
pub fn read_leaf_watermarks(validators_dir: &Path) -> std::io::Result<HashMap<BlsPubkey, u64>> {
    let bytes = read_leaf_file(&validators_dir.join(LEAF_RECORD_FILE))?;
    Ok(highest_leaves(&bytes)
        .into_iter()
        .map(|(key, (_, leaf))| (BlsPubkey(key), leaf + 1))
        .collect())
}

/// The leaf `request_key` takes next in this process's leaf record, if the
/// record is open and holds a leaf for it.
#[cfg(test)]
pub(crate) fn leaf_watermark(request_key: &BlsPubkey) -> Option<u64> {
    signed_leaves()
        .lock()
        .expect("PQ leaf record poisoned")
        .as_ref()?
        .next_leaf(&request_key.0)
}

/// Per key of `request_keys`, the leaf it takes next in this process's leaf
/// record, opened in `validators_dir` when it is not open yet: a client on a
/// network with no PQ fork scheduled opens none at startup, and a key whose
/// keystore is gone loads none, yet its leaves are on disk. A key with no
/// leaf there is absent.
pub fn leaf_watermarks_in(
    validators_dir: &Path,
    request_keys: &[BlsPubkey],
) -> std::io::Result<HashMap<BlsPubkey, u64>> {
    let mut global = signed_leaves().lock().expect("PQ leaf record poisoned");
    let path = validators_dir.join(LEAF_RECORD_FILE);
    match global.as_ref() {
        None => {
            open_in(&mut global, validators_dir)?;
        }
        Some(record) if record.path != path => {
            return Err(std::io::Error::other(format!(
                "the PQ leaf record is open at {}, not {}",
                record.path.display(),
                path.display()
            )));
        }
        Some(_) => {}
    }
    let record = global.as_ref().expect("opened just above");
    Ok(request_keys
        .iter()
        .filter_map(|key| record.next_leaf(&key.0).map(|next| (*key, next)))
        .collect())
}

/// Moves this process's leaf record, opening it in `validators_dir` when it
/// is not open yet ([`open_leaf_record`]), past each key's watermark
/// (`(request form, leaf after the highest used)`), durably, before any of
/// the keys may sign again: an EIP-8559 import's leaves. Never lowers a
/// key's next leaf. Returns how many keys it moved; a key moved past the last
/// leaf of the network's key range is warned about, since it can sign
/// nothing more.
pub fn raise_leaf_watermarks(
    validators_dir: &Path,
    watermarks: &[(BlsPubkey, u64)],
) -> std::io::Result<usize> {
    let watermarks: Vec<([u8; 48], u64)> = watermarks
        .iter()
        .map(|(key, watermark)| (key.0, *watermark))
        .collect();
    let mut global = signed_leaves().lock().expect("PQ leaf record poisoned");
    open_in(&mut global, validators_dir)?;
    let record = global.as_mut().expect("opened just above");
    let raised = record.raise(&watermarks)?;
    drop(global);
    let leaves = xmss_leaves().or_else(|| stored_tree_range(validators_dir));
    warn_if_spent(&raised, leaves);
    Ok(raised.len())
}

/// [`raise_leaf_watermarks`] for the `slashing-protection` command: on the
/// leaf record of the directory `protection` was opened in, read and written
/// here rather than through this process's record. `protection` holds the
/// directory's lock, which a running client holds too, so no client is
/// taking leaves from the file meanwhile.
pub fn raise_leaf_watermarks_offline(
    protection: &crate::slashing_protection::SlashingProtection,
    watermarks: &[(BlsPubkey, u64)],
) -> std::io::Result<usize> {
    let validators_dir = protection
        .path()
        .and_then(Path::parent)
        .ok_or_else(|| std::io::Error::other("the slashing-protection record has no directory"))?;
    let watermarks: Vec<([u8; 48], u64)> = watermarks
        .iter()
        .map(|(key, watermark)| (key.0, *watermark))
        .collect();
    let (mut record, _) = LeafRecord::open(&validators_dir.join(LEAF_RECORD_FILE))?;
    let raised = record.raise(&watermarks)?;
    warn_if_spent(&raised, stored_tree_range(validators_dir));
    Ok(raised.len())
}

/// Warns about each key `raised` past the last leaf it has: of `leaves`, the
/// range the network's keys are built over, when known, else of every key.
fn warn_if_spent(raised: &[([u8; 48], u64)], leaves: Option<RangeInclusive<u32>>) {
    let last = leaves.map_or(u64::from(u32::MAX), |leaves| u64::from(*leaves.end()));
    for (key, watermark) in raised.iter().filter(|(_, watermark)| *watermark > last) {
        warn!(
            pubkey = %crate::beacon_node::dto::encode_hex(&key[REQUEST_PREFIX_SIZE..]),
            next_leaf = watermark,
            last_leaf = last,
            "Imported history uses every leaf of this leanXMSS key: it can sign nothing more \
             and must be rotated"
        );
    }
}

/// This process's leaf record: `None` until [`open_leaf_record`], and no key
/// signs until then.
fn signed_leaves() -> &'static Mutex<Option<LeafRecord>> {
    static SIGNED: OnceLock<Mutex<Option<LeafRecord>>> = OnceLock::new();
    SIGNED.get_or_init(Default::default)
}

/// Opens this process's leaf record in a directory kept for the whole test
/// run, as startup does, for the tests that sign.
/// The directory is never deleted: a static is never dropped.
#[cfg(test)]
pub(crate) fn open_test_leaf_record() {
    open_leaf_record(test_leaf_record_dir()).expect("opens the test leaf record");
}

/// Drops this process's leaf record and opens it again from its file, as a
/// restart does: only what reached the disk is spent afterwards. Returns how
/// many keys the reopened record holds a leaf for.
#[cfg(test)]
pub(crate) fn reopen_leaf_record() -> usize {
    let mut global = signed_leaves().lock().expect("PQ leaf record poisoned");
    let path = global
        .as_ref()
        .expect("the leaf record is open")
        .path
        .clone();
    let validators_dir = path.parent().expect("the record is in a directory");
    *global = None;
    open_in(&mut global, validators_dir).expect("reopens the leaf record")
}

/// The directory [`open_test_leaf_record`] opens this process's leaf record
/// in. A test that imports a PQ keystore imports into it: an import opens the
/// record in its validators directory, and a process keeps one record.
#[cfg(test)]
pub(crate) fn test_leaf_record_dir() -> &'static Path {
    static DIRECTORY: OnceLock<tempfile::TempDir> = OnceLock::new();
    DIRECTORY
        .get_or_init(|| tempfile::tempdir().expect("temp dir"))
        .path()
}

/// Opens `validators_dir`'s leaf record and takes it as this process's: the
/// leaves signed before a restart stay used. Returns how many keys it holds a
/// leaf for.
///
/// Call it before a key can sign: at startup, and when a key is imported.
/// Once open, a call for the same directory returns that count, or an error
/// when a failed write has left the record taking no more leaves until a
/// restart. A call for another directory is an error: one process keeps one
/// record.
pub fn open_leaf_record(validators_dir: &Path) -> std::io::Result<usize> {
    let mut global = signed_leaves().lock().expect("PQ leaf record poisoned");
    open_in(&mut global, validators_dir)
}

/// [`open_leaf_record`] on `slot` rather than this process's record.
fn open_in(slot: &mut Option<LeafRecord>, validators_dir: &Path) -> std::io::Result<usize> {
    let path = validators_dir.join(LEAF_RECORD_FILE);
    if let Some(record) = slot.as_ref() {
        if record.path != path {
            return Err(std::io::Error::other(format!(
                "the PQ leaf record is already open at {}",
                record.path.display()
            )));
        }
        // Open is not enough for the caller, which is about to let a key
        // sign: a record that takes no more leaves would have an imported
        // key reported as ready while every new signature of it is refused.
        record.usable()?;
        return Ok(record.next.len());
    }
    let (record, count) = LeafRecord::open(&path)?;
    *slot = Some(record);
    Ok(count)
}

/// A key's record in the leanXMSS cache, with the public key the registry
/// holds for the validator it was looked up by.
pub struct XmssCacheRecord {
    pub registered: [u8; XMSS_PUBKEY_SIZE],
    pub bytes: Vec<u8>,
}

/// Where [`derive_and_register`] got a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// Loaded from the tree an earlier start stored ([`XMSS_TREE_DIRECTORY`]).
    Stored,
    /// Loaded from its leanXMSS cache record.
    Cached,
    /// Built from its seed; no cache record was offered.
    Built,
    /// Built from its seed after its cache record was refused: not this
    /// key's, or damaged.
    CacheRefused,
}

/// What [`derive_and_register`] did for one key, for the startup log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Derived {
    pub source: KeySource,
    /// Loading the key from its stored tree or cache record, or building it.
    pub key_time: Duration,
}

/// Derives and registers a validator's PQ key from its 32-byte ERC-8517
/// `account_seed` under handle `pubkey`.
pub fn derive_and_register(
    pubkey: BlsPubkey,
    account_seed: &[u8; 32],
    cached: Option<&XmssCacheRecord>,
) -> Result<Derived, String> {
    derive_and_register_account(
        account_seed,
        pq_keys::PqRole::Validator,
        None,
        Some(pubkey),
        None,
        cached,
    )
    .map(|(_, derived)| derived)
}

/// Derives and registers an ERC-8517 account's PQ key: [`derive_account`],
/// then [`register_prepared`]. Returns `(handle, Derived)`.
pub fn derive_and_register_account(
    account_seed: &[u8; 32],
    role: pq_keys::PqRole,
    declared_pubkey: Option<[u8; XMSS_PUBKEY_SIZE]>,
    pubkey_override: Option<BlsPubkey>,
    stored_path_hint: Option<&Path>,
    cached: Option<&XmssCacheRecord>,
) -> Result<(BlsPubkey, Derived), String> {
    let prepared = derive_account(
        account_seed,
        role,
        declared_pubkey,
        pubkey_override,
        stored_path_hint,
        cached,
    )?;
    Ok(register_prepared(prepared))
}

/// A PQ key [`derive_account`] derived and checked, not yet in the registry:
/// nothing signs with it until [`register_prepared`] puts it there, and one
/// dropped instead was never visible to a signer.
pub struct PreparedPqKey {
    handle: BlsPubkey,
    key: PqKey,
    derived: Derived,
}

impl PreparedPqKey {
    /// The handle the key registers under.
    pub fn handle(&self) -> BlsPubkey {
        self.handle
    }
}

/// `pubkey` in the 48-byte request form: 8 zero bytes, then the key.
pub fn to_request_key(pubkey: &[u8; XMSS_PUBKEY_SIZE]) -> [u8; 48] {
    XmssPubkey(*pubkey).to_request_key().0
}

/// Derives an ERC-8517 account's PQ key without registering it, verifying
/// `declared_pubkey` (when supplied by an ERC-8519 keystore) against all 40
/// bytes of the derived leanXMSS public key. The key's handle is
/// `pubkey_override` or the key's request form.
///
/// The key loads from its stored tree, else from `cached`, else is built over
/// [`xmss_leaves`], which takes minutes for a devnet's range; with no range
/// known it is refused.
pub fn derive_account(
    account_seed: &[u8; 32],
    role: pq_keys::PqRole,
    declared_pubkey: Option<[u8; XMSS_PUBKEY_SIZE]>,
    pubkey_override: Option<BlsPubkey>,
    stored_path_hint: Option<&Path>,
    cached: Option<&XmssCacheRecord>,
) -> Result<PreparedPqKey, String> {
    let started = Instant::now();
    let expected_pubkey = declared_pubkey
        .as_ref()
        .or_else(|| cached.map(|record| &record.registered));
    let stored = tree_store().and_then(|validators_dir| {
        if let Some(pubkey) = pubkey_override {
            stored_key(
                &xmss_tree_path(validators_dir, &pubkey),
                account_seed,
                expected_pubkey,
            )
        } else if let Some(path) = stored_path_hint {
            stored_key(path, account_seed, expected_pubkey)
        } else {
            None
        }
    });
    let usable_cache = cached
        .filter(|record| declared_pubkey.is_none_or(|declared| declared == record.registered));
    let cache_rejected_by_declaration = cached.is_some() && usable_cache.is_none();
    let build = || {
        let leaves = xmss_leaves().ok_or_else(|| {
            "the leanXMSS leaf range the network's keys are built over is not known: give \
             --xmss-cache-url, whose records name it"
                .to_string()
        })?;
        pq_keys::xmss_key(
            account_seed,
            u64::from(*leaves.start())..=u64::from(*leaves.end()),
        )
        .map_err(|err| format!("could not build the leanXMSS key: {err}"))
    };
    let (xmss, source) = match stored {
        Some(xmss) => (xmss, KeySource::Stored),
        None => {
            let loaded = usable_cache.map(|record| {
                let seed = pq_keys::xmss_seed(account_seed);
                lean_xmss::PublicKey::from_bytes(&record.registered).and_then(|registered| {
                    lean_xmss::SecretKey::from_cache_bytes(&seed, &registered, &record.bytes)
                })
            });
            match loaded {
                Some(Ok(xmss)) => (xmss, KeySource::Cached),
                Some(Err(err)) => {
                    debug!(%err, "A leanXMSS cache record is not this key's; building the key");
                    (build()?, KeySource::CacheRefused)
                }
                None if cache_rejected_by_declaration => (build()?, KeySource::CacheRefused),
                None => (build()?, KeySource::Built),
            }
        }
    };
    let public = xmss.public_key();
    let actual_pubkey = public.to_bytes();
    if let Some(declared) = declared_pubkey
        && actual_pubkey != declared
    {
        return Err(format!(
            "keystore declares leanXMSS pubkey 0x{} but its decrypted account seed derives 0x{} \
             over leaves {:?}",
            hex::encode(declared),
            hex::encode(actual_pubkey),
            xmss.leaf_indices(),
        ));
    }
    let key_time = started.elapsed();
    let request_key = to_request_key(&actual_pubkey);
    let pubkey = pubkey_override.unwrap_or(BlsPubkey(request_key));
    debug!(
        pubkey = %encode_pubkey(&pubkey),
        ?source,
        role = %role,
        leaves = ?xmss.leaf_indices(),
        key_ms = key_time.as_millis() as u64,
        "Derived a validator's PQ key"
    );
    let (_, vrf_seed) = pq_keys::seeds_for_role(account_seed, role);
    let key = PqKey {
        xmss,
        public,
        vrf_seed,
        vrf: OnceLock::new(),
        request_key,
        storing: Mutex::new(tree_mac_key(account_seed)),
        generation: 0,
    };
    if source != KeySource::Stored {
        store_trees(&pubkey, &key);
    }
    Ok(PreparedPqKey {
        handle: pubkey,
        key,
        derived: Derived { source, key_time },
    })
}

/// Puts `prepared` in the registry, so its handle signs from now on, and
/// returns the handle and what the derivation did.
///
/// A handle that already holds the same key (a re-import, or a password
/// rotation, of a key this process holds) keeps the one it holds, with the
/// VRF tree it has. The fresh key would have to read or build it again, and
/// the validator's proposals would fail until it had.
pub fn register_prepared(prepared: PreparedPqKey) -> (BlsPubkey, Derived) {
    let PreparedPqKey {
        handle,
        mut key,
        derived,
    } = prepared;
    let mut registry = registry().write().expect("PQ key registry poisoned");
    let held = registry
        .by_bls
        .get(&handle)
        .is_some_and(|held| held.request_key == key.request_key && held.vrf_seed == key.vrf_seed);
    if held {
        return (handle, derived);
    }
    let request_key = key.request_key;
    key.generation = NEXT_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let replaced = registry.by_bls.insert(handle, Arc::new(key));
    // A key replaced under the handle takes its request key with it: one
    // still mapped to the handle would resolve to the new key.
    if let Some(replaced) = &replaced
        && replaced.request_key != request_key
        && registry.by_request.get(&replaced.request_key) == Some(&handle)
    {
        registry.by_request.remove(&replaced.request_key);
    }
    registry.by_request.insert(request_key, handle);
    #[cfg(test)]
    count_registration(&handle);
    drop(registry);
    // The replaced registration is gone as if deleted.
    if replaced.is_some() {
        VRF_TREE_WAIT_ENDED.notify_waiters();
    }
    (handle, derived)
}

/// How many times each handle's key was put in the registry, for the tests
/// that check a key is never registered, rather than registered and removed
/// again before they look.
#[cfg(test)]
fn registrations() -> &'static Mutex<HashMap<BlsPubkey, usize>> {
    static REGISTRATIONS: OnceLock<Mutex<HashMap<BlsPubkey, usize>>> = OnceLock::new();
    REGISTRATIONS.get_or_init(Default::default)
}

#[cfg(test)]
fn count_registration(pubkey: &BlsPubkey) {
    *registrations()
        .lock()
        .expect("PQ registration count poisoned")
        .entry(*pubkey)
        .or_default() += 1;
}

/// How many times `pubkey`'s key has been put in the registry in this process.
#[cfg(test)]
pub(crate) fn times_registered(pubkey: &BlsPubkey) -> usize {
    registrations()
        .lock()
        .expect("PQ registration count poisoned")
        .get(pubkey)
        .copied()
        .unwrap_or(0)
}

fn encode_pubkey(pubkey: &BlsPubkey) -> String {
    crate::beacon_node::dto::encode_hex(&pubkey.0)
}

/// The index and registered key of each of `keys`' registry entries: the one
/// whose XMSS key's public parameter (its request form's last
/// [`lean_xmss::PUBLIC_PARAM_SIZE`] bytes) is the one the key's seed gives
/// over `leaves`. What the leanXMSS cache is looked up by, before any key is
/// built. A key with no such entry is left out.
pub fn indices_by_public_param<K: Copy + Eq + std::hash::Hash>(
    keys: &[(K, [u8; 32])],
    registry: &[(u64, [u8; 48])],
    leaves: &RangeInclusive<u32>,
) -> HashMap<K, (u64, [u8; XMSS_PUBKEY_SIZE])> {
    let wanted: HashMap<[u8; lean_xmss::PUBLIC_PARAM_SIZE], K> = keys
        .iter()
        .map(|(handle, account_seed)| (pq_keys::xmss_public_param(account_seed, leaves), *handle))
        .collect();
    registry
        .iter()
        .filter(|(_, request)| request[..REQUEST_PREFIX_SIZE] == [0; REQUEST_PREFIX_SIZE])
        .filter_map(|(index, request)| {
            let param: [u8; lean_xmss::PUBLIC_PARAM_SIZE] = request
                [48 - lean_xmss::PUBLIC_PARAM_SIZE..]
                .try_into()
                .expect("the public parameter's bytes");
            let handle = wanted.get(&param)?;
            let registered = request[REQUEST_PREFIX_SIZE..]
                .try_into()
                .expect("XMSS_PUBKEY_SIZE bytes");
            Some((*handle, (*index, registered)))
        })
        .collect()
}

/// Removes `pubkey`'s PQ key from the registry, so no later request signs with it.
/// Neither its handle nor its request key finds it any more.
/// The leaves it signed at stay in the leaf record.
/// So the key signs none of them again if it is registered later in this process.
/// What waits until no tree is awaited ([`no_vrf_tree_awaited`]) is woken.
pub fn unregister(pubkey: &BlsPubkey) {
    let mut registry = registry().write().expect("PQ key registry poisoned");
    let Some(key) = registry.by_bls.remove(pubkey) else {
        return;
    };
    if registry.by_request.get(&key.request_key) == Some(pubkey) {
        registry.by_request.remove(&key.request_key);
    }
    drop(registry);
    VRF_TREE_WAIT_ENDED.notify_waiters();
}

/// Notified whenever a registration may have stopped awaiting its VRF tree:
/// it was given one ([`install_vrf_tree`]), or it left the registry, removed
/// by [`unregister`] or replaced with another key by [`register_prepared`].
static VRF_TREE_WAIT_ENDED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Gives `key` its VRF tree, unless it has one, and wakes what waits for it
/// to no longer await one ([`no_vrf_tree_awaited`]).
fn install_vrf_tree(key: &PqKey, tree: lean_vrf::VrfKey) {
    let _ = key.vrf.set(tree);
    VRF_TREE_WAIT_ENDED.notify_waiters();
}

/// Whether any PQ key is registered in this process now.
pub fn enabled() -> bool {
    !registry()
        .read()
        .expect("PQ key registry poisoned")
        .by_bls
        .is_empty()
}

/// The local handle whose PQ key `request_key` names, if any.
pub fn bls_for_request_key(request_key: &[u8; 48]) -> Option<BlsPubkey> {
    if request_key[..REQUEST_PREFIX_SIZE] != [0; REQUEST_PREFIX_SIZE] {
        return None;
    }
    registry()
        .read()
        .expect("PQ key registry poisoned")
        .by_request
        .get(request_key)
        .copied()
}

/// The request-key form of `pubkey`'s PQ key, if it has one.
pub fn request_key(pubkey: &BlsPubkey) -> Option<[u8; 48]> {
    key(pubkey).map(|key| key.request_key)
}

/// The signatures under way, per key: counted from the key's lookup until the signature exists.
#[derive(Default)]
struct InFlight {
    counts: Mutex<HashMap<BlsPubkey, usize>>,
    ended: Condvar,
}

fn in_flight() -> &'static InFlight {
    static IN_FLIGHT: OnceLock<InFlight> = OnceLock::new();
    IN_FLIGHT.get_or_init(Default::default)
}

/// One signature under way with a key, counted in [`in_flight`] until it is dropped.
pub(crate) struct Signing(BlsPubkey);

impl Drop for Signing {
    fn drop(&mut self) {
        let in_flight = in_flight();
        let mut counts = in_flight.counts.lock().expect("PQ signing count poisoned");
        let count = counts
            .get_mut(&self.0)
            .expect("a signature is counted until it drops");
        *count -= 1;
        // A wait is for a key's entry to go, so only its removal wakes one.
        if *count == 0 {
            counts.remove(&self.0);
            in_flight.ended.notify_all();
        }
    }
}

/// `pubkey`'s key, with a signature counted as under way until the [`Signing`] drops.
/// The lookup and the count happen under the registry's read lock.
/// So a removal from the registry, under its write lock, either comes first and this finds no key, or comes after the count.
fn begin_signing(registry: &Registry, pubkey: &BlsPubkey) -> Option<(Arc<PqKey>, Signing)> {
    let key = registry.by_bls.get(pubkey)?.clone();
    *in_flight()
        .counts
        .lock()
        .expect("PQ signing count poisoned")
        .entry(*pubkey)
        .or_default() += 1;
    Some((key, Signing(*pubkey)))
}

/// Blocks until no signature of `pubkey`'s key is under way: until the key's
/// count of signatures in flight is zero.
/// A signature counts from its key's lookup in the registry, before it takes its leaf.
/// The count does not tell a signature begun before the call from one begun
/// after it, so a caller that needs later signatures refused takes the key
/// out of the registry first ([`unregister`]). Then none begins, and the
/// wait ends once the ones already counted exist; without that, the count can
/// reach zero and a new signature begin right after this returns.
/// The leaves of the signatures waited for stay in the leaf record.
pub fn wait_for_signatures(pubkey: &BlsPubkey) {
    let in_flight = in_flight();
    let counts = in_flight.counts.lock().expect("PQ signing count poisoned");
    let _ended = in_flight
        .ended
        .wait_while(counts, |counts| counts.contains_key(pubkey))
        .expect("PQ signing count poisoned");
}

/// [`wait_for_signatures`] for each of `pubkeys`, on tokio's blocking pool.
///
/// An error when the wait could not be confirmed: the blocking task failed
/// (it panicked, or the runtime is shutting down), so a signature of one of
/// `pubkeys` may still be under way.
pub async fn finish_signatures(pubkeys: Vec<BlsPubkey>) -> Result<(), String> {
    if pubkeys.is_empty() {
        return Ok(());
    }
    tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        fail_if_told(&pubkeys);
        pubkeys.iter().for_each(wait_for_signatures);
    })
    .await
    .map_err(|err| format!("could not wait for the PQ signatures under way: {err}"))
}

/// The keys whose wait in [`finish_signatures`] fails the way a failed
/// blocking task does, for the tests of a delete whose wait is not confirmed.
#[cfg(test)]
fn failing_waits() -> &'static Mutex<std::collections::HashSet<BlsPubkey>> {
    static FAILING: OnceLock<Mutex<std::collections::HashSet<BlsPubkey>>> = OnceLock::new();
    FAILING.get_or_init(Default::default)
}

/// Makes every later [`finish_signatures`] that waits for `pubkey` fail.
#[cfg(test)]
pub(crate) fn fail_wait_for(pubkey: BlsPubkey) {
    failing_waits()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(pubkey);
}

/// Panics, failing the blocking task it runs on, when one of `pubkeys` was
/// given to [`fail_wait_for`]. The lock is let go first, so the panic does
/// not poison it for the other tests' waits.
#[cfg(test)]
fn fail_if_told(pubkeys: &[BlsPubkey]) {
    let told = {
        let failing = failing_waits()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pubkeys.iter().any(|pubkey| failing.contains(pubkey))
    };
    if told {
        panic!("injected failure of a wait for PQ signatures");
    }
}

/// [`begin_signing`] for a test that holds a signature under way.
#[cfg(test)]
pub(crate) fn hold_signature(pubkey: &BlsPubkey) -> Option<Signing> {
    let registry = registry().read().expect("PQ key registry poisoned");
    begin_signing(&registry, pubkey).map(|(_, signing)| signing)
}

/// How many signatures of `pubkey` are counted as under way.
#[cfg(test)]
fn signatures_under_way(pubkey: &BlsPubkey) -> usize {
    let counts = in_flight()
        .counts
        .lock()
        .expect("PQ signing count poisoned");
    counts.get(pubkey).copied().unwrap_or(0)
}

fn key(pubkey: &BlsPubkey) -> Option<Arc<PqKey>> {
    registry()
        .read()
        .expect("PQ key registry poisoned")
        .by_bls
        .get(pubkey)
        .cloned()
}

#[derive(Debug, thiserror::Error)]
pub enum PqSignError {
    #[error("no PQ key for this validator")]
    UnknownValidator,
    #[error("every leaf of the key, up to {last}, is used: rotate the key")]
    LeavesExhausted { last: u64 },
    #[error("the VRF tree is not ready yet")]
    VrfTreeNotReady,
    #[error("slot {0} is outside the VRF tree's slots")]
    SlotPastVrfTree(Slot),
    #[error("could not record the leaf before signing: {0}")]
    Record(std::io::Error),
    #[error("no PQ leaf record is open")]
    NoRecord,
    #[error("the signing task failed: {0}")]
    Task(String),
    #[error("could not sign at leaf {leaf}: {reason}")]
    Signing { leaf: u64, reason: String },
    #[error("doppelganger protection has not cleared {0:?} to sign")]
    DoppelgangerProtected(BlsPubkey),
}

/// Where [`prepare_vrf_tree`] got a key's VRF tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VrfTreeSource {
    /// Already in memory.
    Held,
    /// Read from the key's file under [`VRF_TREE_DIRECTORY`].
    Stored,
    /// Hashed over [`vrf_slots`], and written for the next start.
    Hashed,
}

/// Why [`adopt_vrf_state`] did not give a key a tree.
#[derive(Debug, thiserror::Error)]
pub enum VrfStateError {
    #[error("no PQ key for this validator")]
    UnknownValidator,
    #[error("the key was deleted and imported again since its state was looked up")]
    Replaced,
    #[error("the state is not this key's: {0}")]
    Invalid(lean_vrf::LeanVrfError),
}

/// The slots the first readable stored VRF tree under `validators_dir` is
/// over: every tree of a network is over the same range, so a restart whose
/// state file cannot be read learns it here.
pub fn stored_vrf_slots(validators_dir: &Path) -> Option<RangeInclusive<u32>> {
    let entries = std::fs::read_dir(validators_dir.join(VRF_TREE_DIRECTORY)).ok()?;
    entries
        .flatten()
        .find_map(|entry| vrf_state_range(&std::fs::read(entry.path()).ok()?))
}

fn vrf_tree_path(validators_dir: &Path, pubkey: &BlsPubkey) -> PathBuf {
    validators_dir
        .join(VRF_TREE_DIRECTORY)
        .join(format!("0x{}.bin", hex::encode(pubkey.0)))
}

/// The tree stored at `path` (its root, then its cache), if the file is
/// `vrf_seed`'s tree: leanVM rebuilds both ends of its range from the seed
/// and checks them under the root. A missing file is the ordinary first
/// start; any other failure is logged, and either way the caller obtains the
/// tree again.
fn stored_vrf_tree(path: &Path, vrf_seed: lean_vrf::VrfSeed) -> Option<lean_vrf::VrfKey> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!(path = %path.display(), %err, "Could not read a stored VRF tree; obtaining it again");
            return None;
        }
    };
    vrf_tree_from_record(vrf_seed, &bytes)
        .inspect_err(|err| {
            warn!(path = %path.display(), %err, "A stored VRF tree is unusable; obtaining it again")
        })
        .ok()
}

/// The tree a `vrf_state_url` record holds: its root, then its cache.
fn vrf_tree_from_record(
    vrf_seed: lean_vrf::VrfSeed,
    record: &[u8],
) -> Result<lean_vrf::VrfKey, lean_vrf::LeanVrfError> {
    let (root, cache) = record
        .split_first_chunk::<VRF_ROOT_SIZE>()
        .ok_or(lean_vrf::LeanVrfError::CacheMismatch)?;
    lean_vrf::VrfKey::from_cache_bytes(vrf_seed, &VrfRoot(*root), cache)
}

/// Writes `tree` where the next start reads it, in a `vrf_state_url`
/// record's layout. A tree that cannot be stored is still used: logged, and
/// obtained again at the next start.
fn store_vrf_tree(path: &Path, tree: &lean_vrf::VrfKey) {
    let mut bytes = tree.root().0.to_vec();
    bytes.extend(tree.cache_to_bytes());
    let stored = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .map_err(|err| err.to_string())
        .and_then(|()| {
            crate::secure_fs::write_private_durably(path, bytes).map_err(|err| err.to_string())
        });
    if let Err(err) = stored {
        warn!(path = %path.display(), %err, "Could not store a VRF tree; it will be obtained again at the next start");
    }
}

/// Whether `pubkey` is a registered validator key with no VRF tree yet: what
/// is left for a preparation of its tree to do. A builder key has no tree to
/// prepare, and a key that is not registered (never imported, or deleted
/// since its preparation was asked for) has no key to give one to.
pub fn awaits_vrf_tree(pubkey: &BlsPubkey) -> bool {
    AwaitingVrfTree::of(pubkey).is_some()
}

fn awaits_tree(key: &PqKey) -> bool {
    key.vrf_seed.is_some() && key.vrf.get().is_none()
}

/// One registration of a validator key that awaits its VRF tree
/// ([`awaits_vrf_tree`]), as registered when a preparation of the tree
/// began. The same pubkey deleted and imported again is a later
/// registration, which this one does not stand for: that import asks for
/// its own preparation, queued behind this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwaitingVrfTree {
    pub pubkey: BlsPubkey,
    generation: u64,
}

impl AwaitingVrfTree {
    /// `pubkey`'s registration now, if it awaits its VRF tree.
    pub fn of(pubkey: &BlsPubkey) -> Option<Self> {
        let key = key(pubkey)?;
        awaits_tree(&key).then_some(Self {
            pubkey: *pubkey,
            generation: key.generation,
        })
    }

    /// A registration of `pubkey` that no key has: never registered, as a
    /// key that is not imported has none.
    #[cfg(test)]
    pub(crate) fn never_registered(pubkey: BlsPubkey) -> Self {
        Self {
            pubkey,
            generation: 0,
        }
    }

    /// Whether this registration is still `pubkey`'s and still awaits its
    /// tree.
    pub fn is_current(&self) -> bool {
        key(&self.pubkey).is_some_and(|key| key.generation == self.generation && awaits_tree(&key))
    }
}

/// Waits until none of `awaiting` is a registration that still awaits its VRF
/// tree ([`AwaitingVrfTree::is_current`]), each having been given its tree,
/// deleted or replaced: there is then nothing left to look a tree up for, even
/// where a pubkey was imported again meanwhile.
pub async fn no_vrf_tree_awaited(awaiting: &[AwaitingVrfTree]) {
    loop {
        // Created before the keys are read, so one that changes right after is
        // not missed.
        let changed = VRF_TREE_WAIT_ENDED.notified();
        if !awaiting.iter().any(AwaitingVrfTree::is_current) {
            return;
        }
        changed.await;
    }
}

/// Gives `pubkey`'s registered key the VRF tree it already has in memory or
/// under `validators_dir`. `None` when there is none to restore (or the key
/// is not registered): the caller then loads a precomputed state for it
/// ([`adopt_vrf_state`]) or hashes it ([`prepare_vrf_tree`]).
///
/// Blocking: checking a stored tree rebuilds both ends of its range.
pub fn restore_vrf_tree(pubkey: &BlsPubkey, validators_dir: &Path) -> Option<VrfTreeSource> {
    let key = key(pubkey)?;
    let vrf_seed = key.vrf_seed?;
    if key.vrf.get().is_some() {
        return Some(VrfTreeSource::Held);
    }
    let tree = stored_vrf_tree(&vrf_tree_path(validators_dir, pubkey), vrf_seed)?;
    install_vrf_tree(&key, tree);
    Some(VrfTreeSource::Stored)
}

/// Gives the registered key of `awaited`, the registration its record was
/// looked up for, the tree one precomputed state record restores
/// (ethereum-package's `vrf_state_url` format: the root, then leanVM's VRF
/// cache), and stores it under `validators_dir` for the next start. The
/// record's cache must open under its root with the key's own secrets at
/// both ends of its range, so a record of another validator's, or a damaged
/// one, is refused rather than leaving the key with proofs no state accepts.
/// So is a record of a registration since deleted: the key imported again
/// under its pubkey is left to its own preparation.
pub fn adopt_vrf_state(
    awaited: &AwaitingVrfTree,
    record: &[u8],
    validators_dir: &Path,
) -> Result<(), VrfStateError> {
    let key = key(&awaited.pubkey).ok_or(VrfStateError::UnknownValidator)?;
    if key.generation != awaited.generation {
        return Err(VrfStateError::Replaced);
    }
    let vrf_seed = key.vrf_seed.ok_or(VrfStateError::UnknownValidator)?;
    let tree = vrf_tree_from_record(vrf_seed, record).map_err(VrfStateError::Invalid)?;
    store_vrf_tree(&vrf_tree_path(validators_dir, &awaited.pubkey), &tree);
    install_vrf_tree(&key, tree);
    Ok(())
}

/// A file of fixed-size records indexed by validator index, read one record
/// at a time: ethereum-package's `vrf_state_url` ([`vrf_state_record_size`])
/// and `xmss_cache_url` ([`xmss_cache_record_size`]) files. The source is an
/// HTTP(S) URL, asked for each record by range, or a path.
///
/// A local file is read once. So is a remote one whose server ignores the
/// range and sends the whole file: kept and sliced from then on, rather than
/// downloaded again per key. Callers fetch one record before fetching the
/// rest concurrently, so a whole-file answer is downloaded once.
pub struct RecordFile {
    client: reqwest::Client,
    source: String,
    record_size: usize,
    whole: tokio::sync::Mutex<Option<Arc<Vec<u8>>>>,
}

/// Default HTTP request timeout for [`RecordFile::fetch`], sized so a server
/// that ignores `Range` and sends the whole file (a few GiB of leanXMSS
/// caches at most) can finish transferring it over a slower link.
pub const WHOLE_FILE_TIMEOUT: Duration = Duration::from_secs(120);

impl RecordFile {
    pub fn new(client: reqwest::Client, source: String, record_size: usize) -> Self {
        Self {
            client,
            source,
            record_size,
            whole: tokio::sync::Mutex::new(None),
        }
    }

    /// The file at `source`, whose records' size its first `header_len`
    /// bytes decide (`record_size`, `None` when they name no range).
    pub async fn sized_by_header(
        client: reqwest::Client,
        source: String,
        header_len: usize,
        record_size: impl FnOnce(&[u8]) -> Option<usize>,
    ) -> Result<Self, String> {
        let probe = Self::new(client, source, header_len);
        let header = probe
            .fetch(0)
            .await?
            .ok_or_else(|| format!("{} holds no record", probe.source))?;
        let record_size = record_size(&header)
            .ok_or_else(|| format!("{}'s first record names no range", probe.source))?;
        let whole = probe.whole.into_inner();
        Ok(Self {
            client: probe.client,
            source: probe.source,
            record_size,
            whole: tokio::sync::Mutex::new(whole),
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn record_size(&self) -> usize {
        self.record_size
    }

    fn slice(&self, whole: &[u8], index: u64) -> Option<Vec<u8>> {
        let first = usize::try_from(index).ok()?.checked_mul(self.record_size)?;
        whole
            .get(first..first.checked_add(self.record_size)?)
            .map(<[u8]>::to_vec)
    }

    /// Record `index`. `None` when the file does not reach it.
    pub async fn fetch(&self, index: u64) -> Result<Option<Vec<u8>>, String> {
        self.fetch_with_timeout(index, WHOLE_FILE_TIMEOUT).await
    }

    /// Record `index`, waiting at most `timeout` for a remote HTTP response.
    /// `None` when the file does not reach it.
    pub async fn fetch_with_timeout(
        &self,
        index: u64,
        timeout: std::time::Duration,
    ) -> Result<Option<Vec<u8>>, String> {
        if let Some(whole) = self.whole.lock().await.clone() {
            return Ok(self.slice(&whole, index));
        }
        let remote = self.source.starts_with("http://") || self.source.starts_with("https://");
        if !remote {
            let mut whole = self.whole.lock().await;
            if whole.is_none() {
                let bytes = tokio::fs::read(&self.source)
                    .await
                    .map_err(|err| format!("{}: {err}", self.source))?;
                *whole = Some(Arc::new(bytes));
            }
            let bytes = whole.clone().expect("just read");
            return Ok(self.slice(&bytes, index));
        }
        let size = self.record_size as u64;
        let first = index * size;
        let response = self
            .client
            .get(&self.source)
            .header(
                reqwest::header::RANGE,
                format!("bytes={first}-{}", first + size - 1),
            )
            .timeout(timeout)
            .send()
            .await
            .map_err(|err| err.to_string())?;
        let status = response.status();
        if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!("{} answered {status}", self.source));
        }
        let body = response.bytes().await.map_err(|err| err.to_string())?;
        if status == reqwest::StatusCode::PARTIAL_CONTENT {
            return Ok(body.get(..self.record_size).map(<[u8]>::to_vec));
        }
        // The server ignored the range and sent the whole file: keep it.
        let whole = Arc::new(body.to_vec());
        let record = self.slice(&whole, index);
        *self.whole.lock().await = Some(whole);
        Ok(record)
    }
}

/// Gives `pubkey`'s registered key its VRF tree: the one stored under
/// `validators_dir` if there is one, else hashed over [`vrf_slots`] and
/// stored. `None` for a key that is not registered, or when no range is
/// known: a tree over another range has another root, which no registry
/// holds.
///
/// Blocking, for as long as hashing the range takes: run it off the async
/// runtime and one key at a time. A tree that cannot be stored is still used;
/// it is hashed again at the next start.
pub fn prepare_vrf_tree(pubkey: &BlsPubkey, validators_dir: &Path) -> Option<VrfTreeSource> {
    if let Some(source) = restore_vrf_tree(pubkey, validators_dir) {
        return Some(source);
    }
    let key = key(pubkey)?;
    let vrf_seed = key.vrf_seed?;
    let Some(slots) = vrf_slots() else {
        warn!(
            pubkey = %encode_pubkey(pubkey),
            "The VRF slot range the network's trees are built over is not known (give \
             --vrf-state-url): this validator cannot propose"
        );
        return None;
    };
    let range = u64::from(*slots.start())..=u64::from(*slots.end());
    let tree = lean_vrf::VrfKey::pruned(vrf_seed, range)
        .inspect_err(
            |err| warn!(pubkey = %encode_pubkey(pubkey), %err, "Could not hash a VRF tree"),
        )
        .ok()?;
    store_vrf_tree(&vrf_tree_path(validators_dir, pubkey), &tree);
    // A concurrent call for the same key hashed the same tree: either copy
    // serves.
    install_vrf_tree(&key, tree);
    Some(VrfTreeSource::Hashed)
}

/// One leanXMSS signature to make: `root` with `pubkey`'s key, at the key's
/// next unused leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignRequest {
    pub pubkey: BlsPubkey,
    pub root: Root,
}

/// Signs each request, answering in the same order, each at a leaf of its
/// key that nothing signed at before. A key that `context`'s doppelganger
/// protection has not cleared is refused.
///
/// Every leaf the batch spends is recorded with one write and one flush
/// before any of its signatures exists, then the keys sign in parallel on
/// rayon's global pool (leanVM signs on one thread, and different keys share
/// nothing).
///
/// # What a signature costs
///
/// A few hundred milliseconds of one core, varying a lot from one signature
/// to the next: leanVM grinds the one-time signature's randomizer until the
/// message digest is a codeword, a geometric number of Keccak permutations.
/// A batch is as slow as its slowest signature: a duty whose messages are due
/// early hands them on one by one with [`sign_each`] rather than waiting for
/// this.
///
/// Blocking, for the batch's slowest signature: [`sign_all`] runs it off
/// the async runtime.
fn sign_batch(
    context: &SigningContext,
    requests: &[SignRequest],
) -> Vec<Result<XmssSignature, PqSignError>> {
    use rayon::prelude::*;
    let checked = claim_batch(context, requests);
    requests
        .par_iter()
        .zip(checked)
        .map(|(request, checked)| checked?.sign(request))
        .collect()
}

/// Each request's key and leaf, the leaf taken for its root in the durable
/// record: what happens before any signature of a batch exists, one write
/// and one flush for all of it. A request whose key is unknown, or has no
/// leaf left, is an error at its position, and takes no leaf. So is a
/// request whose key `context`'s doppelganger protection has not cleared.
/// With no leaf record open, every request is an error and nothing is signed.
///
/// Each request that has a key is counted as under way from its lookup until its signature exists.
fn claim_batch(
    context: &SigningContext,
    requests: &[SignRequest],
) -> Vec<Result<Claimed, PqSignError>> {
    let looked_up: Vec<Result<(Arc<PqKey>, Signing), PqSignError>> = {
        let registry = registry().read().expect("PQ key registry poisoned");
        requests
            .iter()
            .map(|request| {
                if !context.doppelganger_allows(&request.pubkey) {
                    return Err(PqSignError::DoppelgangerProtected(request.pubkey));
                }
                begin_signing(&registry, &request.pubkey).ok_or(PqSignError::UnknownValidator)
            })
            .collect()
    };
    let claims: Vec<LeafClaim> = requests
        .iter()
        .zip(&looked_up)
        .filter_map(|(request, looked_up)| {
            let (key, _) = looked_up.as_ref().ok()?;
            Some(LeafClaim {
                request_key: key.request_key,
                leaves: key.xmss.leaf_indices(),
                root: request.root,
            })
        })
        .collect();
    let mut leaves = claim_in(
        signed_leaves()
            .lock()
            .expect("PQ leaf record poisoned")
            .as_mut(),
        &claims,
    )
    .into_iter();
    looked_up
        .into_iter()
        .map(|looked_up| {
            let (key, signing) = looked_up?;
            let leaf = leaves.next().expect("one leaf per claim")?;
            Ok(Claimed { key, leaf, signing })
        })
        .collect()
}

/// [`LeafRecord::claim_all`] on `record`, or a refusal of every claim when no
/// record is open: a leaf that is not on disk could be signed again after a
/// restart.
fn claim_in(
    record: Option<&mut LeafRecord>,
    claims: &[LeafClaim],
) -> Vec<Result<u64, PqSignError>> {
    match record {
        Some(record) => record.claim_all(claims),
        None => claims.iter().map(|_| Err(PqSignError::NoRecord)).collect(),
    }
}

/// A request ready to sign, counted as a signature under way.
struct Claimed {
    key: Arc<PqKey>,
    /// The leaf taken for the request.
    leaf: u64,
    signing: Signing,
}

impl Claimed {
    /// The signature at the taken leaf, verified under the key's public key.
    /// The count ends once the signature exists.
    fn sign(self, request: &SignRequest) -> Result<XmssSignature, PqSignError> {
        let signature = sign_claimed(request, &self.key, self.leaf);
        drop(self.signing);
        signature
    }
}

/// `sign_batch` on tokio's blocking pool, so neither the flush nor the
/// hashing holds the task that awaits it.
/// A key that `context`'s doppelganger protection has not cleared is refused.
pub async fn sign_all(
    context: &Arc<SigningContext>,
    requests: Vec<SignRequest>,
) -> Vec<Result<XmssSignature, PqSignError>> {
    if requests.is_empty() {
        return Vec::new();
    }
    let count = requests.len();
    let context = Arc::clone(context);
    tokio::task::spawn_blocking(move || sign_batch(&context, &requests))
        .await
        .unwrap_or_else(|err| {
            let reason = err.to_string();
            (0..count)
                .map(|_| Err(PqSignError::Task(reason.clone())))
                .collect()
        })
}

/// [`sign_all`], with each signature handed over the moment it exists rather
/// than all of them once the slowest is made: `(position in requests,
/// signature)`, in the order they finish. The channel closes when every
/// request was answered; one that closes short means the signing task died,
/// and the positions never seen were not signed.
///
/// For a duty whose messages are worth more the earlier they are out.
pub fn sign_each(
    context: &Arc<SigningContext>,
    requests: Vec<SignRequest>,
) -> tokio::sync::mpsc::UnboundedReceiver<(usize, Result<XmssSignature, PqSignError>)> {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    if requests.is_empty() {
        return receiver;
    }
    let context = Arc::clone(context);
    tokio::task::spawn_blocking(move || {
        use rayon::prelude::*;
        let checked = claim_batch(&context, &requests);
        requests
            .par_iter()
            .zip(checked)
            .enumerate()
            .for_each(|(position, (request, checked))| {
                let signed = checked.and_then(|claimed| claimed.sign(request));
                // A receiver that is gone abandoned the duty, as when its
                // slot ended: the leaf is spent either way.
                let _ = sender.send((position, signed));
            });
    });
    receiver
}

/// One [`sign_all`] signature.
pub async fn sign(
    context: &Arc<SigningContext>,
    pubkey: &BlsPubkey,
    root: Root,
) -> Result<XmssSignature, PqSignError> {
    let request = SignRequest {
        pubkey: *pubkey,
        root,
    };
    sign_all(context, vec![request])
        .await
        .pop()
        .expect("one answer per request")
}

/// The signature of `request.root` at `leaf`, a leaf already taken for it,
/// verified under the key's public key before it is handed out: a key loaded
/// from a cache is checked against its seed at the ends of its range only,
/// and a signature that does not verify would cost the validator its duty
/// anyway.
fn sign_claimed(
    request: &SignRequest,
    key: &PqKey,
    leaf: u64,
) -> Result<XmssSignature, PqSignError> {
    let message = lean_xmss::message_from_signing_root(&request.root.0);
    let signature = key
        .xmss
        .sign(&message, leaf)
        .map_err(|err| PqSignError::Signing {
            leaf,
            reason: err.to_string(),
        })?;
    if !lean_xmss::verify(&key.public, &message, &signature) {
        return Err(PqSignError::Signing {
            leaf,
            reason: "the signature does not verify under the key's public key: its tree cache \
                     is not its seed's"
                .to_string(),
        });
    }
    Ok(signature.into())
}

/// `pubkey`'s VRF proof for `slot`, its RANDAO reveal at PQ
/// (`compute_vrf_proof`): the slot's secret, then its leaf's branch.
pub fn vrf_proof(pubkey: &BlsPubkey, slot: Slot) -> Result<Vec<Bytes40>, PqSignError> {
    let key = key(pubkey).ok_or(PqSignError::UnknownValidator)?;
    let tree = key.vrf.get().ok_or(PqSignError::VrfTreeNotReady)?;
    let proof = tree
        .proof(slot)
        .map_err(|_| PqSignError::SlotPastVrfTree(slot))?;
    Ok(lean_vrf::proof_to_values(&proof).to_vec())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The leaves the test process's keys are built over: few, so a key
    /// builds in milliseconds.
    pub(crate) const TEST_LEAVES: RangeInclusive<u32> = 0..=255;
    /// The slots the test process's VRF trees are built over.
    pub(crate) const TEST_SLOTS: RangeInclusive<u32> = 0..=255;

    /// Takes [`TEST_LEAVES`] and [`TEST_SLOTS`] as the process's ranges, as a
    /// cache file would at startup. Every test that derives a key calls it.
    pub(crate) fn use_test_ranges() {
        set_xmss_leaves(TEST_LEAVES).expect("one range per test process");
        set_vrf_slots(TEST_SLOTS).expect("one range per test process");
    }

    /// Registers `pubkey`'s PQ key from `account_seed`, built over
    /// [`TEST_LEAVES`], as startup does for a loaded key.
    pub(crate) fn register_test_key(pubkey: BlsPubkey, account_seed: &[u8; 32]) {
        use_test_ranges();
        derive_and_register(pubkey, account_seed, None).expect("derives a test key");
    }

    /// One signature, on this thread.
    pub(crate) fn sign_now(pubkey: &BlsPubkey, root: Root) -> Result<XmssSignature, PqSignError> {
        let request = SignRequest {
            pubkey: *pubkey,
            root,
        };
        sign_batch(&context(), &[request]).pop().unwrap()
    }

    /// A `vrf_state_url` record of `vrf_seed`'s tree over [`TEST_SLOTS`]: its
    /// root, then its cache.
    pub(crate) fn stand_in_state_record(vrf_seed: lean_vrf::VrfSeed) -> Vec<u8> {
        let slots = u64::from(*TEST_SLOTS.start())..=u64::from(*TEST_SLOTS.end());
        let tree = lean_vrf::VrfKey::pruned(vrf_seed, slots).expect("a test range");
        let mut record = tree.root().0.to_vec();
        record.extend(tree.cache_to_bytes());
        record
    }

    /// A signing context with doppelganger protection off.
    fn context() -> Arc<SigningContext> {
        Arc::new(SigningContext::new(
            ethlambda_types::beacon::config::Config::mainnet(),
            Root::ZERO,
        ))
    }

    fn claim(request_key: [u8; 48], root: u8) -> LeafClaim {
        LeafClaim {
            request_key,
            leaves: 0..=3,
            root: Root::from([root; 32]),
        }
    }

    /// Registers a validator key for `seed` under `handle`, its tree built
    /// over [`TEST_LEAVES`].
    fn register(handle: BlsPubkey, seed: u8) {
        use_test_ranges();
        derive_and_register(handle, &[seed; 32], None).expect("derives a test key");
    }

    /// With no leaf record open, every claim is refused and no leaf is
    /// taken: a leaf kept only in memory could sign again after a restart.
    #[test]
    fn no_leaf_is_taken_without_a_record() {
        let claims = [claim([0; 48], 1), claim([0; 48], 2)];
        let taken = claim_in(None, &claims);
        assert!(
            taken
                .iter()
                .all(|taken| matches!(taken, Err(PqSignError::NoRecord)))
        );
    }

    /// The record opens once per process: a second call for its directory
    /// keeps it as it is, and a call for another directory is refused.
    /// A record that cannot open leaves none open.
    #[test]
    fn the_leaf_record_opens_once_for_one_directory() {
        let (first, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut slot = None;
        std::fs::create_dir(other.path().join(LEAF_RECORD_FILE)).unwrap();
        assert!(open_in(&mut slot, other.path()).is_err());
        assert!(slot.is_none());

        assert_eq!(open_in(&mut slot, first.path()).unwrap(), 0);
        let record = slot.as_mut().unwrap();
        assert_eq!(
            record.claim_all(&[claim([7; 48], 1)])[0].as_ref().ok(),
            Some(&0)
        );
        assert_eq!(open_in(&mut slot, first.path()).unwrap(), 1);
        let err = open_in(&mut slot, other.path()).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("the PQ leaf record is already open at")
        );
    }

    /// Each claim takes the key's next leaf, a key listed twice in a batch
    /// two of them, and a key past its last leaf none.
    #[test]
    fn each_claim_takes_the_next_unused_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let (mut record, _) = LeafRecord::open(&dir.path().join(LEAF_RECORD_FILE)).unwrap();
        let (a, b) = ([1; 48], [2; 48]);
        let taken = record.claim_all(&[claim(a, 1), claim(b, 1), claim(a, 2)]);
        let leaves: Vec<u64> = taken.into_iter().map(Result::unwrap).collect();
        assert_eq!(leaves, vec![0, 0, 1]);
        let taken = record.claim_all(&[claim(a, 3), claim(a, 4), claim(a, 5)]);
        assert_eq!(taken[0].as_ref().ok(), Some(&2));
        assert_eq!(taken[1].as_ref().ok(), Some(&3));
        assert!(matches!(
            taken[2],
            Err(PqSignError::LeavesExhausted { last: 3 })
        ));
        assert_eq!(record.next_leaf(&a), Some(4));
        assert_eq!(record.next_leaf(&b), Some(1));
    }

    /// A key's range that starts past its next leaf starts there.
    #[test]
    fn a_range_starting_later_starts_the_counter_there() {
        let dir = tempfile::tempdir().unwrap();
        let (mut record, _) = LeafRecord::open(&dir.path().join(LEAF_RECORD_FILE)).unwrap();
        let mut later = claim([3; 48], 1);
        later.leaves = 10..=20;
        assert_eq!(record.claim_all(&[later])[0].as_ref().ok(), Some(&10));
    }

    /// What reached the disk survives a restart: the reopened record takes
    /// leaves after every one taken before, and is kept to one record per
    /// key.
    #[test]
    fn the_leaf_record_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEAF_RECORD_FILE);
        let (mut record, _) = LeafRecord::open(&path).unwrap();
        let (a, b) = ([4; 48], [5; 48]);
        record.claim_all(&[claim(a, 1), claim(a, 2), claim(b, 1)]);
        drop(record);
        let (mut record, keys) = LeafRecord::open(&path).unwrap();
        assert_eq!(keys, 2);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            2 * LEAF_RECORD_SIZE as u64
        );
        let taken = record.claim_all(&[claim(a, 3), claim(b, 2)]);
        assert_eq!(taken[0].as_ref().ok(), Some(&2));
        assert_eq!(taken[1].as_ref().ok(), Some(&1));
    }

    /// A write that fails part-way takes none of the batch's leaves and is
    /// cut back, so the next claim takes the same leaves, none of which
    /// signed; a torn tail that cannot be cut off stops every new leaf.
    #[test]
    fn a_failed_write_takes_no_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEAF_RECORD_FILE);
        let (mut record, _) = LeafRecord::open(&path).unwrap();
        let a = [6; 48];
        record.fault = Some(AppendFault {
            written: 10,
            cut_back_fails: false,
        });
        let taken = record.claim_all(&[claim(a, 1), claim(a, 2)]);
        assert!(
            taken
                .iter()
                .all(|taken| matches!(taken, Err(PqSignError::Record(_))))
        );
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        record.fault = None;
        assert_eq!(record.claim_all(&[claim(a, 3)])[0].as_ref().ok(), Some(&0));

        record.fault = Some(AppendFault {
            written: 10,
            cut_back_fails: true,
        });
        assert!(record.claim_all(&[claim(a, 4)])[0].is_err());
        record.fault = None;
        assert!(record.usable().is_err());
        assert!(record.claim_all(&[claim(a, 5)])[0].is_err());
        drop(record);
        // A restart drops the torn tail and takes the next leaf.
        let (mut record, _) = LeafRecord::open(&path).unwrap();
        assert_eq!(record.claim_all(&[claim(a, 6)])[0].as_ref().ok(), Some(&1));
    }

    /// An imported watermark moves a key's next leaf up to it, never down,
    /// for a key with leaves and one without, and survives a restart: the
    /// reopened record takes the key's next leaf at the watermark, and the
    /// read-only reader agrees.
    #[test]
    fn a_raised_watermark_moves_the_next_leaf_and_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEAF_RECORD_FILE);
        let (mut record, _) = LeafRecord::open(&path).unwrap();
        let (signed, fresh) = ([0x0a; 48], [0x0b; 48]);
        record.claim_all(&[claim(signed, 1), claim(signed, 2)]);
        assert_eq!(record.next_leaf(&signed), Some(2));

        let raised = record
            .raise(&[(signed, 1), (fresh, 3), (fresh, 2)])
            .unwrap();
        assert_eq!(raised, vec![(fresh, 3)]);
        let raised = record.raise(&[(signed, 3)]).unwrap();
        assert_eq!(raised, vec![(signed, 3)]);
        assert_eq!(record.next_leaf(&signed), Some(3));
        assert_eq!(record.next_leaf(&fresh), Some(3));
        drop(record);

        let watermarks = read_leaf_watermarks(dir.path()).unwrap();
        assert_eq!(watermarks.get(&BlsPubkey(signed)), Some(&3));
        assert_eq!(watermarks.get(&BlsPubkey(fresh)), Some(&3));
        let (mut record, keys) = LeafRecord::open(&path).unwrap();
        assert_eq!(keys, 2);
        let taken = record.claim_all(&[claim(signed, 3), claim(fresh, 3)]);
        assert_eq!(taken[0].as_ref().ok(), Some(&3));
        assert_eq!(taken[1].as_ref().ok(), Some(&3));
    }

    /// A watermark past the key's last leaf is still recorded, and the key
    /// then signs nothing: an import never gives back a leaf it says is used.
    #[test]
    fn a_watermark_past_the_last_leaf_spends_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let (mut record, _) = LeafRecord::open(&dir.path().join(LEAF_RECORD_FILE)).unwrap();
        let key = [0x0c; 48];
        let spent = u64::from(u32::MAX) + 1;
        assert_eq!(record.raise(&[(key, spent)]).unwrap(), vec![(key, spent)]);
        assert!(matches!(
            record.claim_all(&[claim(key, 1)])[0],
            Err(PqSignError::LeavesExhausted { last: 3 })
        ));
    }

    /// A raise whose write fails moves nothing, on disk or in memory.
    #[test]
    fn a_failed_raise_moves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LEAF_RECORD_FILE);
        let (mut record, _) = LeafRecord::open(&path).unwrap();
        let key = [0x0d; 48];
        record.fault = Some(AppendFault {
            written: 10,
            cut_back_fails: false,
        });
        assert!(record.raise(&[(key, 9)]).is_err());
        assert_eq!(record.next_leaf(&key), None);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }

    /// A registered key signs at its next leaf, each signature verifying under
    /// its public key, and its request form maps back to its handle.
    #[test]
    fn a_registered_key_signs_at_fresh_leaves() {
        open_test_leaf_record();
        let handle = BlsPubkey([0xa1; 48]);
        register(handle, 0xa1);
        let request = request_key(&handle).expect("registered");
        assert_eq!(request[..REQUEST_PREFIX_SIZE], [0; REQUEST_PREFIX_SIZE]);
        assert_eq!(bls_for_request_key(&request), Some(handle));
        let public = XmssPubkey(request[REQUEST_PREFIX_SIZE..].try_into().unwrap());
        let root = Root::from([9; 32]);
        let first = sign_now(&handle, root).expect("signs");
        let second = sign_now(&handle, root).expect("signs again");
        let leaf = |signature: &XmssSignature| {
            lean_xmss::signature_leaf_index(&signature.0).expect("a leaf")
        };
        assert_ne!(leaf(&first), leaf(&second));
        let message = lean_xmss::message_from_signing_root(&root.0);
        for signature in [first, second] {
            assert!(lean_xmss::verify_container(&public, &message, &signature));
        }
        assert!(matches!(
            sign_now(&BlsPubkey([0xa2; 48]), root),
            Err(PqSignError::UnknownValidator)
        ));
    }

    /// A batch answers each request in its place, the unknown key's with an
    /// error, and hands each signature over once.
    #[tokio::test]
    async fn each_signature_is_handed_over_once_at_its_position() {
        open_test_leaf_record();
        let handle = BlsPubkey([0xa3; 48]);
        register(handle, 0xa3);
        let unknown = BlsPubkey([0xa4; 48]);
        let requests = vec![
            SignRequest {
                pubkey: handle,
                root: Root::from([1; 32]),
            },
            SignRequest {
                pubkey: unknown,
                root: Root::from([2; 32]),
            },
            SignRequest {
                pubkey: handle,
                root: Root::from([3; 32]),
            },
        ];
        let mut receiver = sign_each(&context(), requests);
        let mut seen = HashMap::new();
        while let Some((position, signed)) = receiver.recv().await {
            assert!(seen.insert(position, signed.is_ok()).is_none());
        }
        assert_eq!(seen, HashMap::from([(0, true), (1, false), (2, true)]));
    }

    /// A key under the doppelganger check signs nothing and takes no leaf.
    #[tokio::test]
    async fn a_key_under_the_doppelganger_check_signs_nothing() {
        open_test_leaf_record();
        let (handle, cleared) = (BlsPubkey([0xa5; 48]), BlsPubkey([0xb5; 48]));
        register(handle, 0xa5);
        register(cleared, 0xb5);
        let doppelganger = Arc::new(crate::doppelganger::Doppelganger::new());
        doppelganger.register(handle, 100);
        doppelganger.register(cleared, 0);
        let context = Arc::new(
            SigningContext::new(
                ethlambda_types::beacon::config::Config::mainnet(),
                Root::ZERO,
            )
            .with_doppelganger(doppelganger.clone()),
        );
        let root = Root::from([1; 32]);
        let requests = [handle, cleared].map(|pubkey| SignRequest { pubkey, root });
        assert!(matches!(
            sign_all(&context, requests.to_vec()).await[..],
            [Err(PqSignError::DoppelgangerProtected(_)), Ok(_)]
        ));
        let request_key = request_key(&handle).unwrap();
        let taken = signed_leaves()
            .lock()
            .unwrap()
            .as_ref()
            .expect("the test record is open")
            .next_leaf(&request_key);
        assert_eq!(taken, None, "the withheld key took no leaf");
        // Registered at genesis: cleared at once.
        doppelganger.register(handle, 0);
        sign(&context, &handle, root)
            .await
            .expect("a cleared key signs");
    }

    /// A wait returns once the key's signatures under way end, and ignores
    /// another key's.
    #[test]
    fn a_wait_returns_once_the_keys_signatures_under_way_end() {
        open_test_leaf_record();
        let (handle, other) = (BlsPubkey([0xa6; 48]), BlsPubkey([0xa7; 48]));
        register(handle, 0xa6);
        register(other, 0xa7);
        let held = hold_signature(&handle).expect("registered");
        let _other = hold_signature(&other).expect("registered");
        assert_eq!(signatures_under_way(&handle), 1);
        let waiter = std::thread::spawn(move || wait_for_signatures(&handle));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiter.is_finished());
        drop(held);
        waiter.join().unwrap();
        assert_eq!(signatures_under_way(&handle), 0);
    }

    /// An unregistered key signs nothing; registered again, it keeps taking
    /// leaves after the ones it used.
    #[test]
    fn an_unregistered_key_signs_nothing_and_keeps_its_leaves() {
        open_test_leaf_record();
        let handle = BlsPubkey([0xa8; 48]);
        register(handle, 0xa8);
        let root = Root::from([4; 32]);
        let before = sign_now(&handle, root).unwrap();
        unregister(&handle);
        assert!(matches!(
            sign_now(&handle, root),
            Err(PqSignError::UnknownValidator)
        ));
        register(handle, 0xa8);
        let after = sign_now(&handle, root).unwrap();
        let leaf =
            |signature: &XmssSignature| lean_xmss::signature_leaf_index(&signature.0).unwrap();
        assert!(leaf(&after) > leaf(&before));
    }

    /// A precomputed state record gives a key its tree, which proves under the
    /// record's root and is stored for the next start; a record of another
    /// seed is refused.
    #[test]
    fn a_precomputed_state_gives_a_key_its_tree() {
        let dir = tempfile::tempdir().unwrap();
        let handle = BlsPubkey([0xa9; 48]);
        register(handle, 0xa9);
        let awaited = AwaitingVrfTree::of(&handle).expect("awaits its tree");
        let other = stand_in_state_record(pq_keys::vrf_seed(&[0xaa; 32]));
        assert!(matches!(
            adopt_vrf_state(&awaited, &other, dir.path()),
            Err(VrfStateError::Invalid(_))
        ));
        let record = stand_in_state_record(pq_keys::vrf_seed(&[0xa9; 32]));
        adopt_vrf_state(&awaited, &record, dir.path()).expect("the key's own record");
        assert!(!awaits_vrf_tree(&handle));
        let root = VrfRoot(record[..VRF_ROOT_SIZE].try_into().unwrap());
        let proof = vrf_proof(&handle, 9).expect("a slot of the tree");
        let values: [Bytes40; ethlambda_types::beacon::constants::VRF_TREE_DEPTH + 1] =
            proof.try_into().unwrap();
        assert!(lean_vrf::verify_proof(
            &root,
            9,
            &lean_vrf::proof_from_values(&values)
        ));
        assert!(matches!(
            vrf_proof(&handle, 1 << 20),
            Err(PqSignError::SlotPastVrfTree(_))
        ));
        assert!(vrf_tree_path(dir.path(), &handle).is_file());
    }

    /// A stored tree loads back for its own seed and key, and is refused for
    /// another key or once damaged.
    #[test]
    fn stored_trees_load_back_and_a_bad_file_is_refused() {
        use_test_ranges();
        let dir = tempfile::tempdir().unwrap();
        let seed = [0xab; 32];
        let prepared =
            derive_account(&seed, pq_keys::PqRole::Validator, None, None, None, None).unwrap();
        let path = dir.path().join("tree.bin");
        store_trees_at(&path, &prepared.key);
        let public = prepared.key.public.to_bytes();
        let loaded = stored_key(&path, &seed, Some(&public)).expect("loads back");
        assert_eq!(loaded.public_key().to_bytes(), public);
        assert!(stored_key(&path, &[0xac; 32], None).is_none());
        assert!(stored_key(&path, &seed, Some(&[1; XMSS_PUBKEY_SIZE])).is_none());
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(stored_key(&path, &seed, None).is_none());
    }

    /// A key is found in the registry by its public parameter over the
    /// range, and loads from its cache record.
    #[test]
    fn a_key_is_found_by_its_public_parameter_and_loads_from_its_cache_record() {
        use_test_ranges();
        let seed = [0xad; 32];
        let leaves = u64::from(*TEST_LEAVES.start())..=u64::from(*TEST_LEAVES.end());
        let built = pq_keys::xmss_key(&seed, leaves).unwrap();
        let public = built.public_key().to_bytes();
        let registry = vec![
            (0, [9; 48]),
            (7, to_request_key(&public)),
            (8, to_request_key(&[3; XMSS_PUBKEY_SIZE])),
        ];
        let found = indices_by_public_param(&[("key", seed)], &registry, &TEST_LEAVES);
        assert_eq!(found.get("key"), Some(&(7, public)));
        let record = XmssCacheRecord {
            registered: public,
            bytes: built.cache_to_bytes(),
        };
        assert_eq!(record.bytes.len(), xmss_cache_record_size(&TEST_LEAVES));
        assert_eq!(xmss_cache_range(&record.bytes), Some(TEST_LEAVES));
        let prepared = derive_account(
            &seed,
            pq_keys::PqRole::Validator,
            Some(public),
            None,
            None,
            Some(&record),
        )
        .unwrap();
        assert_eq!(prepared.derived.source, KeySource::Cached);
    }

    /// The state record's size and range read back as the file's header says.
    #[test]
    fn a_state_records_range_and_size_read_back() {
        let record = stand_in_state_record(pq_keys::vrf_seed(&[0xae; 32]));
        assert_eq!(record.len(), vrf_state_record_size(&TEST_SLOTS));
        assert_eq!(vrf_state_range(&record), Some(TEST_SLOTS));
    }

    /// A server that ignores the range sends the whole file once.
    #[tokio::test]
    async fn a_local_file_is_read_by_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("records");
        std::fs::write(&path, [[1u8; 4], [2; 4], [3; 4]].concat()).unwrap();
        let file = RecordFile::sized_by_header(
            reqwest::Client::new(),
            path.display().to_string(),
            4,
            |header| (header == [1; 4]).then_some(4),
        )
        .await
        .unwrap();
        assert_eq!(file.fetch(2).await.unwrap(), Some(vec![3; 4]));
        assert_eq!(file.fetch(3).await.unwrap(), None);
    }
}
