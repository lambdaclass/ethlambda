//! The validator client on the PQ fork (`specs/_features/pq/validator.md`).
//!
//! At PQ (`pq-devnet-2` and later) a validator signs with leanXMSS and reveals
//! RANDAO with a VRF proof, both expanded from an ERC-8517 account seed
//! (`ethlambda_crypto::pq_keys`) loaded from an ERC-8519 (v5) keystore, a
//! mnemonic + chain ID + account range, or an account-seed file — never from a
//! BLS secret key. Builders derive at role `1` and hold no VRF seed.
//!
//! **The VRF tree.** The specification's tree has a leaf for each of `2^31`
//! slots, and every one must be hashed to reach the root a validator
//! registered: minutes of every core per key (`ethlambda_crypto::vrf`). Only
//! proposing needs it, so a key is registered and attests without one, and
//! [`prepare_vrf_tree`] hashes each tree afterwards, off the duty path. A
//! proposal that falls before its key's tree is ready is missed. The nodes a
//! tree keeps (1 MiB, commitments only) are written under
//! [`VRF_TREE_DIRECTORY`] in the validators directory, so a tree is hashed
//! once per key, not once per start.
//!
//! **The registry's form.** A PQ state names each validator by its 32-byte
//! XMSS key, which duty and validator responses carry as it is (a node from
//! before the Beacon API's switch to 32 bytes sends the 48-byte form an
//! execution-layer request names one by: 16 zero bytes, then the key). The
//! client reads either into that 48-byte form
//! (`beacon_node::dto::parse_registry_key`), and no BLS key starts with 16
//! zero bytes (its first byte carries the compression flag), so
//! [`bls_for_request_key`] maps one back to the local key that owns it, and
//! the client keeps working with BLS keys everywhere else.
//!
//! **Leaves.** XMSS is stateful: signing two messages at one leaf exposes it.
//! Every message has a leaf of its own (an attestation one per target epoch,
//! everything else one per slot and kind), so the slashing protection record
//! already covers blocks (one per slot) and attestations (one per target).
//! The other per-slot messages (payload attestations, aggregates, proposer
//! preferences, envelopes) are guarded here: one signing root per leaf, kept
//! in [`LEAF_RECORD_FILE`] under the validators directory and flushed to disk
//! before the signature exists, so a restart, however quick, cannot sign a
//! second message at a leaf (see [`open_leaf_record`]).
//! Until the record is open, no key signs.
//!
//! **Doppelganger protection.** A key that the check has not cleared signs
//! nothing here, whatever the message.
//! Another client running the key keeps its own leaf record, so it can sign
//! another message at the same leaf.
//!
//! **Signing.** A duty signs its keys as one batch ([`sign_all`]): every
//! leaf the batch spends is recorded with one flush, then the keys sign in
//! parallel on rayon's global pool, on tokio's blocking pool rather than the
//! duty's task.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use ethlambda_crypto::leanvm_lean_xmss::{self, LeanXmssExpandedSecretKey};
use ethlambda_crypto::{pq_keys, vrf};
use ethlambda_types::beacon::constants::{
    XMSS_ATTESTATION_LEAVES, XMSS_BUILDER_BID_LEAVES, XMSS_LEAVES_PER_SLOT, XMSS_RESERVED_LEAVES,
};
use ethlambda_types::beacon::primitives::{BlsPubkey, Epoch, Root, Slot, XmssSignature};
use tracing::{debug, warn};

use crate::signing::SigningContext;

pub use ethlambda_types::beacon::constants::{
    LEAF_OFFSET_AGGREGATE_AND_PROOF, LEAF_OFFSET_BEACON_PROPOSER,
    LEAF_OFFSET_EXECUTION_PAYLOAD_ENVELOPE, LEAF_OFFSET_PTC_ATTESTER,
};

/// The file under the validators directory that keeps every leaf this
/// client signed at and the root it signed there: [`LEAF_RECORD_SIZE`]-byte
/// records (the 48-byte BLS key, the leaf as a little-endian `u64`, the
/// signing root), appended and flushed before each first signature at a
/// leaf, a batch's records with one flush.
pub const LEAF_RECORD_FILE: &str = "pq_signed_leaves.bin";

const LEAF_RECORD_SIZE: usize = 48 + 8 + 32;

/// How many slots back [`open_leaf_record`] keeps a leaf. The client signs
/// only for the current slot, the next epoch's proposals' preferences and the
/// current target epoch, so a leaf two epochs old is never asked for again.
fn leaf_record_keep_slots() -> Slot {
    2 * ethlambda_types::beacon::preset::slots_per_epoch()
}

/// The directory under the validators directory that holds each key's VRF
/// tree nodes, one file per validator, named by its BLS public key.
pub const VRF_TREE_DIRECTORY: &str = "pq_vrf_trees";

/// The directory under the validators directory that holds each key's
/// leanXMSS trees, one file per validator, named by its BLS public key:
/// [`TREE_FILE_MAGIC`], the key's public key, leanVM's `cache_to_bytes` (the
/// top tree's cached level and that of every bottom tree the key holds, at
/// most `DEFAULT_BOTTOM_TREE_CACHE_SIZE`, eight since leanVM bindings v0.19.0;
/// about 46 KB), then an HMAC-SHA256 tag over
/// all of it under a key derived from the XMSS seed ([`tree_mac_key`]), so
/// only a file this client wrote for this seed loads. Lighthouse's and
/// Teku's PQ branches keep the same thing the same way. Written whenever a
/// key builds a bottom tree, and read first at startup.
///
/// A bottom tree is `2^16` leaves, seconds of hashing per key, and nothing
/// lets a key skip one: every duty's leaf is fixed by the specification, and
/// the path from a leaf needs all the leaves of its tree. The per-slot leaves
/// take eight leaves a slot whatever the validator's duties, so they need a
/// new tree every 8192 slots (the first after 4096), past the two genesis-era
/// trees ethereum-package's `xmss_cache_url` holds. Without this store every
/// restart built the current one again for every key before any duty ran:
/// thirteen minutes for 625 keys on the PQ devnet.
pub const XMSS_TREE_DIRECTORY: &str = "pq_xmss_trees";

/// Where [`store_trees`] writes and [`derive_and_register`] reads: the
/// validators directory given to [`use_tree_store`], or nowhere, as in tests.
fn tree_store() -> Option<&'static Path> {
    TREE_STORE.get().map(PathBuf::as_path)
}

static TREE_STORE: OnceLock<PathBuf> = OnceLock::new();

/// Keep each key's leanXMSS trees under `validators_dir`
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

/// Index every stored tree file under `validators_dir` by the last 16 bytes
/// of the 48-byte hex pubkey in its filename (`0x<96-hex>.bin`), which equals
/// the key's `xmss_public_param` for request-form keys (`[0u8; 16] ++ pubkey`).
/// Lets mnemonic- and seed-derived accounts find their stored trees before
/// their top-tree root is known.
pub fn stored_tree_paths_by_param(validators_dir: &Path) -> HashMap<[u8; 16], PathBuf> {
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
        if bytes[..16] == [0u8; 16]
            && let Ok(param) = <[u8; 16]>::try_from(&bytes[32..48])
        {
            by_param.insert(param, path);
        }
    }
    by_param
}

fn xmss_tree_path(validators_dir: &Path, pubkey: &BlsPubkey) -> PathBuf {
    validators_dir
        .join(XMSS_TREE_DIRECTORY)
        .join(format!("0x{}.bin", hex::encode(pubkey.0)))
}

/// The first bytes of every [`XMSS_TREE_DIRECTORY`] file, naming its format
/// and version: a later layout gets a new version, and a file of another one
/// is rebuilt rather than misread.
const TREE_FILE_MAGIC: &[u8; 8] = b"ELXMSS\x00\x01";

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
    mac.update(b"ethlambda leanXMSS tree store v1");
    mac.finalize().into_bytes().into()
}

fn tree_file_tag(mac_key: &[u8; 32], content: &[u8]) -> TreeMac {
    use hmac::Mac as _;
    let mut mac = TreeMac::new_from_slice(mac_key).expect("HMAC takes any key length");
    mac.update(content);
    mac
}

/// The key stored at `path`, if the file is one this client wrote for this
/// seed (its tag) and holds the key with its cached levels whole (leanVM's
/// `from_cache_bytes` checks them against the public key, and the public
/// key's parameter against the seed). When the registry's key for the
/// validator is known (`registered`), the file must be for it too. A missing
/// file is an ordinary first start; any other failure is logged, and the
/// caller loads or builds the key instead.
fn stored_key(
    path: &Path,
    secret: &[u8; 32],
    registered: Option<&[u8; leanvm_lean_xmss::PUB_KEY_SIZE]>,
) -> Option<LeanXmssExpandedSecretKey> {
    use hmac::Mac as _;
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!(path = %path.display(), %err, "Could not read a key's stored leanXMSS trees; building them again");
            return None;
        }
    };
    let Some((content, tag)) = bytes.split_last_chunk::<TREE_FILE_TAG_SIZE>() else {
        warn!(path = %path.display(), "A key's stored leanXMSS trees are truncated; building them again");
        return None;
    };
    let Some(payload) = content.strip_prefix(TREE_FILE_MAGIC) else {
        warn!(path = %path.display(), "A key's stored leanXMSS trees are in another format; building them again");
        return None;
    };
    if tree_file_tag(&tree_mac_key(secret), content)
        .verify_slice(tag)
        .is_err()
    {
        warn!(path = %path.display(), "A key's stored leanXMSS trees were not written for this key, or are damaged; building them again");
        return None;
    }
    let Some((public, cache)) = payload.split_first_chunk::<{ leanvm_lean_xmss::PUB_KEY_SIZE }>()
    else {
        warn!(path = %path.display(), "A key's stored leanXMSS trees are truncated; building them again");
        return None;
    };
    if registered.is_some_and(|registered| registered != public) {
        warn!(path = %path.display(), "A key's stored leanXMSS trees are not for its registered key; building them again");
        return None;
    }
    let public_key = leanvm_lean_xmss::LeanXmssPublicKey::from_bytes(public);
    let seed = pq_keys::xmss_seed(secret);
    let key = LeanXmssExpandedSecretKey::from_cache_bytes(&seed, &public_key, cache);
    if key.is_none() {
        warn!(path = %path.display(), "A key's stored leanXMSS trees are not this key's, or damaged; building them again");
    }
    key
}

/// Writes `key`'s trees where the next start reads them, when a store is in
/// use ([`use_tree_store`]). A file that cannot be written is logged: the
/// next start builds those trees again.
fn store_trees(pubkey: &BlsPubkey, key: &PqKey) {
    if let Some(validators_dir) = tree_store() {
        store_trees_at(&xmss_tree_path(validators_dir, pubkey), key);
    }
}

fn store_trees_at(path: &Path, key: &PqKey) {
    // One writer per key at a time: the durable write stages through a fixed
    // sibling file, and the startup, the lookahead and a signature can all
    // build one key's trees.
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
        warn!(path = %path.display(), %err, "Could not store a key's leanXMSS trees; the next start builds them again");
    }
}

/// A validator's or builder's PQ key material.
pub struct PqKey {
    /// leanVM's key: it caches the last few bottom trees it signed in.
    xmss: LeanXmssExpandedSecretKey,
    /// `Some` for a validator (`PqRole::Validator`), `None` for a builder.
    vrf_seed: Option<vrf::Node>,
    /// Empty until [`prepare_vrf_tree`] has read or hashed the tree.
    vrf: OnceLock<vrf::VrfTree>,
    /// The 48-byte form the PQ registry names the validator by.
    pub request_key: [u8; 48],
    /// The key the tree file's tag is made under ([`tree_mac_key`]), held
    /// while the key's trees are written ([`store_trees`]).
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

/// Every leaf signed at, with its root, and the file that keeps them.
struct LeafRecord {
    roots: HashMap<(BlsPubkey, u64), Root>,
    file: std::fs::File,
    path: PathBuf,
    /// The file's length in whole records known to be on disk: where a
    /// failed append is cut back to.
    durable_len: u64,
    /// Set when a failed append could not be cut back, so the file may end
    /// in a fragment of a record. Nothing more is appended then: records
    /// written after a fragment would be read back misaligned at the next
    /// start, as other leaves, and theirs would look unspent. No new leaf is
    /// claimed until a restart, whose [`Self::open`] drops the torn tail.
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

impl LeafRecord {
    /// The record at `path`, without the leaves of slots before `keep_from`,
    /// rewritten that way so it does not grow without bound, and open for
    /// appending. A torn trailing record is dropped: it was never flushed, so
    /// no signature at its leaf left the process.
    fn open(path: &Path, keep_from: Slot) -> std::io::Result<(Self, usize)> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => return Err(err),
        };
        let mut roots = HashMap::new();
        let mut kept = Vec::with_capacity(bytes.len());
        for record in bytes.chunks_exact(LEAF_RECORD_SIZE) {
            let pubkey = BlsPubkey(record[..48].try_into().expect("48 bytes"));
            let leaf = u64::from_le_bytes(record[48..56].try_into().expect("8 bytes"));
            let root = Root::from(<[u8; 32]>::try_from(&record[56..]).expect("32 bytes"));
            if leaf_slot(leaf).is_some_and(|slot| slot < keep_from) {
                continue;
            }
            if roots.insert((pubkey, leaf), root).is_none() {
                kept.extend_from_slice(record);
            }
        }
        crate::secure_fs::write_private_durably(path, &kept).map_err(std::io::Error::other)?;
        let file = std::fs::OpenOptions::new().append(true).open(path)?;
        let count = roots.len();
        let record = Self {
            roots,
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
    /// appended to it, so no key can sign a leaf it has not signed before.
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

    /// Claims `leaf` of `pubkey` for `root`: [`Self::claim_all`] of one.
    #[cfg(test)]
    fn claim(&mut self, pubkey: &BlsPubkey, leaf: u64, root: Root) -> Result<(), PqSignError> {
        let request = SignRequest {
            pubkey: *pubkey,
            leaf,
            root,
        };
        self.claim_all(&[request])
            .pop()
            .expect("one outcome per claim")
    }

    /// Claims each request's leaf for its root, in order, answering in the
    /// same order: refused when the leaf already signed another root, before
    /// this call or earlier in `requests`, so a batch cannot spend one leaf
    /// on two roots either. The leaves claimed for the first time are
    /// recorded together, one write and one flush; when that fails, every
    /// one of them fails with it and none is kept ([`Self::append`]).
    fn claim_all(&mut self, requests: &[SignRequest]) -> Vec<Result<(), PqSignError>> {
        let mut fresh: HashMap<(BlsPubkey, u64), Root> = HashMap::new();
        let mut record = Vec::new();
        // `None` for a request whose leaf the write below claims.
        let mut outcomes = Vec::with_capacity(requests.len());
        for request in requests {
            let at = (request.pubkey, request.leaf);
            let held = match self.roots.get(&at) {
                Some(root) => Some((*root, true)),
                None => fresh.get(&at).map(|root| (*root, false)),
            };
            outcomes.push(match held {
                Some((root, _)) if root != request.root => {
                    Some(Err(PqSignError::LeafUsed(request.leaf)))
                }
                Some((_, durable)) => durable.then_some(Ok(())),
                None => {
                    fresh.insert(at, request.root);
                    record.extend_from_slice(&request.pubkey.0);
                    record.extend_from_slice(&request.leaf.to_le_bytes());
                    record.extend_from_slice(&request.root.0);
                    None
                }
            });
        }
        let written = if record.is_empty() {
            Ok(())
        } else {
            self.append(&record)
        };
        if written.is_ok() {
            self.roots.extend(fresh);
        }
        outcomes
            .into_iter()
            .map(|outcome| match (outcome, &written) {
                (Some(outcome), _) => outcome,
                (None, Ok(())) => Ok(()),
                (None, Err(err)) => Err(PqSignError::Record(std::io::Error::new(
                    err.kind(),
                    err.to_string(),
                ))),
            })
            .collect()
    }
}

/// The slot a leaf belongs to (the target epoch's first slot for an
/// attestation's), or `None` for the reserved and builder leaves, which the
/// record keeps for good.
fn leaf_slot(leaf: u64) -> Option<Slot> {
    let per_slot = XMSS_RESERVED_LEAVES + XMSS_ATTESTATION_LEAVES + XMSS_BUILDER_BID_LEAVES;
    if leaf >= per_slot {
        return Some((leaf - per_slot) / XMSS_LEAVES_PER_SLOT);
    }
    let attestations = XMSS_RESERVED_LEAVES..XMSS_RESERVED_LEAVES + XMSS_ATTESTATION_LEAVES;
    attestations
        .contains(&leaf)
        .then(|| (leaf - XMSS_RESERVED_LEAVES) * ethlambda_types::beacon::preset::slots_per_epoch())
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
    open_leaf_record(test_leaf_record_dir(), 0).expect("opens the test leaf record");
}

/// Drops this process's leaf record and opens it again from its file, as a
/// restart does: only what reached the disk is spent afterwards. Returns how
/// many leaves the reopened record holds.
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
    open_in(&mut global, validators_dir, 0).expect("reopens the leaf record")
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
/// leaves signed before a restart stay spent. Leaves of slots more than
/// [`leaf_record_keep_slots`] before `current_slot` are dropped from it.
/// Returns how many leaves it holds.
///
/// Call it before a key can sign: at startup, and when a key is imported.
/// Once open, a call for the same directory returns how many leaves the
/// record holds and drops none, or an error when a failed write has left the
/// record taking no more leaves until a restart.
/// A call for another directory is an error: one process keeps one record.
pub fn open_leaf_record(validators_dir: &Path, current_slot: Slot) -> std::io::Result<usize> {
    let mut global = signed_leaves().lock().expect("PQ leaf record poisoned");
    open_in(&mut global, validators_dir, current_slot)
}

/// [`open_leaf_record`] on `slot` rather than this process's record.
fn open_in(
    slot: &mut Option<LeafRecord>,
    validators_dir: &Path,
    current_slot: Slot,
) -> std::io::Result<usize> {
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
        return Ok(record.roots.len());
    }
    let keep_from = current_slot.saturating_sub(leaf_record_keep_slots());
    let (record, count) = LeafRecord::open(&path, keep_from)?;
    *slot = Some(record);
    Ok(count)
}

/// The size of one record of ethereum-package's leanXMSS cache file
/// (`xmss_cache_url`): what leanVM's `cache_to_bytes` writes for a key holding
/// two bottom trees, its top tree's cached level (4096 bytes) then, for each
/// bottom tree, its index, its top-layer signature and its cached level (5300
/// bytes). leanVM keeps those sizes private; a record of another length is
/// refused by `from_cache_bytes` anyway.
pub const XMSS_CACHE_RECORD_SIZE: usize = 4096 + 2 * 5300;

/// A key's record in the leanXMSS cache, with the public key the registry
/// holds for the validator it was looked up by.
pub struct XmssCacheRecord {
    pub registered: [u8; leanvm_lean_xmss::PUB_KEY_SIZE],
    pub bytes: Vec<u8>,
}

/// Where [`derive_and_register`] got a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// Loaded from the trees an earlier start stored ([`XMSS_TREE_DIRECTORY`]).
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
    /// Loading the key from its cache record, or generating it.
    pub key_time: Duration,
    /// The bottom trees the key had to build to warm its duties' trees (a
    /// cache record may already hold them), and the time they took.
    pub trees_built: usize,
    pub tree_time: Duration,
}

/// Derives and registers a validator's PQ key from its 32-byte ERC-8517
/// `account_seed` under handle `pubkey`.
pub fn derive_and_register(
    pubkey: BlsPubkey,
    account_seed: &[u8; 32],
    current_slot: Slot,
    cached: Option<&XmssCacheRecord>,
) -> Derived {
    derive_and_register_account(
        account_seed,
        pq_keys::PqRole::Validator,
        None,
        Some(pubkey),
        None,
        current_slot,
        cached,
    )
    .expect("unchecked declared_pubkey cannot fail")
    .1
}

/// Derives and registers an ERC-8517 account's PQ key: [`derive_account`],
/// then [`register_prepared`]. Returns `(handle, Derived)`.
pub fn derive_and_register_account(
    account_seed: &[u8; 32],
    role: pq_keys::PqRole,
    declared_pubkey: Option<[u8; 32]>,
    pubkey_override: Option<BlsPubkey>,
    stored_path_hint: Option<&Path>,
    current_slot: Slot,
    cached: Option<&XmssCacheRecord>,
) -> Result<(BlsPubkey, Derived), String> {
    let prepared = derive_account(
        account_seed,
        role,
        declared_pubkey,
        pubkey_override,
        stored_path_hint,
        current_slot,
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

/// Derives an ERC-8517 account's PQ key without registering it, verifying
/// `declared_pubkey` (when supplied by an ERC-8519 keystore) against all 32
/// bytes of the derived leanXMSS public key. The key's handle is
/// `pubkey_override` or `BlsPubkey([0u8; 16] ++ xmss_pubkey)`.
pub fn derive_account(
    account_seed: &[u8; 32],
    role: pq_keys::PqRole,
    declared_pubkey: Option<[u8; 32]>,
    pubkey_override: Option<BlsPubkey>,
    stored_path_hint: Option<&Path>,
    current_slot: Slot,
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
    let (xmss, source) = match stored {
        Some(xmss) => (xmss, KeySource::Stored),
        None => {
            let loaded = usable_cache.map(|record| {
                let registered =
                    leanvm_lean_xmss::LeanXmssPublicKey::from_bytes(&record.registered);
                let seed = pq_keys::xmss_seed(account_seed);
                LeanXmssExpandedSecretKey::from_cache_bytes(&seed, &registered, &record.bytes)
            });
            match loaded {
                Some(Some(xmss)) => (xmss, KeySource::Cached),
                Some(None) => (pq_keys::xmss_key(account_seed), KeySource::CacheRefused),
                None if cache_rejected_by_declaration => {
                    (pq_keys::xmss_key(account_seed), KeySource::CacheRefused)
                }
                None => (pq_keys::xmss_key(account_seed), KeySource::Built),
            }
        }
    };
    let actual_pubkey = xmss.public_key().to_bytes();
    if let Some(declared) = declared_pubkey
        && actual_pubkey != declared
    {
        return Err(format!(
            "keystore declares leanXMSS pubkey 0x{} but its decrypted account seed derives 0x{}",
            hex::encode(declared),
            hex::encode(actual_pubkey)
        ));
    }
    let key_time = started.elapsed();
    let mut request_key = [0u8; 48];
    request_key[16..].copy_from_slice(&actual_pubkey);
    let pubkey = pubkey_override.unwrap_or(BlsPubkey(request_key));
    // Warm the two bottom trees duties sign in, so the first signature of each
    // kind does not pay for one at its deadline. Later ones are
    // `prepare_bottom_tree`'s.
    let mut trees_built = 0;
    let mut tree_time = Duration::ZERO;
    for leaf in duty_leaves(current_slot) {
        let Ok(leaf_index) = u32::try_from(leaf) else {
            continue;
        };
        if let Some(elapsed) = prepare_tree(&xmss, leaf_index) {
            debug!(
                pubkey = %encode_pubkey(&pubkey),
                tree = bottom_tree_of(leaf),
                leaf,
                elapsed_ms = elapsed.as_millis() as u64,
                "Built a leanXMSS bottom tree for the current duties"
            );
            trees_built += 1;
            tree_time += elapsed;
        }
    }
    debug!(
        pubkey = %encode_pubkey(&pubkey),
        ?source,
        role = %role,
        key_ms = key_time.as_millis() as u64,
        trees_built,
        tree_ms = tree_time.as_millis() as u64,
        "Derived a validator's PQ key"
    );
    let (_, vrf_seed) = pq_keys::seeds_for_role(account_seed, role);
    let key = PqKey {
        xmss,
        vrf_seed,
        vrf: OnceLock::new(),
        request_key,
        storing: Mutex::new(tree_mac_key(account_seed)),
        generation: 0,
    };
    if source != KeySource::Stored || trees_built > 0 {
        store_trees(&pubkey, &key);
    }
    Ok(PreparedPqKey {
        handle: pubkey,
        key,
        derived: Derived {
            source,
            key_time,
            trees_built,
            tree_time,
        },
    })
}

/// Puts `prepared` in the registry, so its handle signs from now on, and
/// returns the handle and what the derivation did.
///
/// A handle that already holds the same key (a re-import, or a password
/// rotation, of a key this process holds) keeps the one it holds, with the
/// VRF tree and the bottom trees it has. The fresh key would have to read or
/// build them again, and the validator's proposals would fail until it had.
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

/// The longest [`prepare_tree`] can take and still have found the tree in
/// the key's cache: a hit is a lock and a scan of four entries, a build
/// seconds of hashing. leanVM does not say which it was, so the time does.
/// Only a log line rests on it: a hit slowed past this by a starved core
/// costs one misleading line, never a signature.
const TREE_BUILD_THRESHOLD: Duration = Duration::from_millis(50);

/// Prepares `xmss`'s bottom tree for `leaf_index`, and how long that took
/// when the key had to build it (`None` when it held it already).
fn prepare_tree(xmss: &LeanXmssExpandedSecretKey, leaf_index: u32) -> Option<Duration> {
    let started = Instant::now();
    xmss.prepare(leaf_index);
    let elapsed = started.elapsed();
    (elapsed >= TREE_BUILD_THRESHOLD).then_some(elapsed)
}

fn encode_pubkey(pubkey: &BlsPubkey) -> String {
    crate::beacon_node::dto::encode_hex(&pubkey.0)
}

/// The index of each of `keys`' registry entries: the one whose XMSS key's
/// public parameter (its request form's last 16 bytes) is the one the key's
/// seed gives. What the leanXMSS cache is looked up by, before any key is
/// built. A key with no such entry is left out.
pub fn indices_by_public_param<K: Copy + Eq + std::hash::Hash>(
    keys: &[(K, [u8; 32])],
    registry: &[(u64, [u8; 48])],
) -> HashMap<K, (u64, [u8; leanvm_lean_xmss::PUB_KEY_SIZE])> {
    let wanted: HashMap<[u8; 16], K> = keys
        .iter()
        .map(|(handle, account_seed)| (pq_keys::xmss_public_param(account_seed), *handle))
        .collect();
    registry
        .iter()
        .filter(|(_, request)| request[..16] == [0; 16])
        .filter_map(|(index, request)| {
            let param: [u8; 16] = request[32..].try_into().expect("16 bytes");
            let handle = wanted.get(&param)?;
            let registered = request[16..].try_into().expect("32 bytes");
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
fn install_vrf_tree(key: &PqKey, tree: vrf::VrfTree) {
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

/// The local BLS key whose PQ key `request_key` names, if any.
pub fn bls_for_request_key(request_key: &[u8; 48]) -> Option<BlsPubkey> {
    if request_key[..16] != [0; 16] {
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
/// A signature counts from its key's lookup in the registry, before it claims its leaf.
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

/// The bottom tree `leaf` is in: a leanXMSS layer holds `2^16` leaves.
pub fn bottom_tree_of(leaf: u64) -> u64 {
    leaf >> 16
}

/// The leaves whose bottom trees a validator signs in at `slot`: the
/// attestation leaf of its epoch and its first per-slot leaf. Every per-slot
/// leaf of a slot is in one bottom tree, since a slot's
/// [`XMSS_LEAVES_PER_SLOT`] start at a multiple of it.
pub fn duty_leaves(slot: Slot) -> [u64; 2] {
    let epoch = slot / ethlambda_types::beacon::preset::slots_per_epoch();
    [attestation_leaf(epoch), slot_leaf(slot, 0)]
}

/// Builds the bottom tree `leaf` is in for every registered key that does
/// not hold it yet, so no duty pays for one at its deadline (the per-slot
/// leaves move to a new tree at slot 4096 and every 8192 slots after).
///
/// Blocking: about 2.5 s for each key that builds, single-threaded, the keys
/// across the current rayon pool. A key that holds the tree costs a lookup.
pub fn prepare_bottom_tree(leaf: u64) -> TreeBuilds {
    use rayon::prelude::*;
    let Ok(leaf_index) = u32::try_from(leaf) else {
        return TreeBuilds::default();
    };
    let keys: Vec<(BlsPubkey, Arc<PqKey>)> = registry()
        .read()
        .expect("PQ key registry poisoned")
        .by_bls
        .iter()
        .map(|(pubkey, key)| (*pubkey, Arc::clone(key)))
        .collect();
    let built: Vec<Duration> = keys
        .par_iter()
        .filter_map(|(pubkey, key)| {
            let elapsed = prepare_tree(&key.xmss, leaf_index)?;
            debug!(
                pubkey = %encode_pubkey(pubkey),
                tree = bottom_tree_of(leaf),
                elapsed_ms = elapsed.as_millis() as u64,
                "Built a validator's next leanXMSS bottom tree"
            );
            store_trees(pubkey, key);
            Some(elapsed)
        })
        .collect();
    TreeBuilds {
        keys: keys.len(),
        built: built.len(),
        slowest: built.iter().copied().max().unwrap_or_default(),
    }
}

/// What [`prepare_bottom_tree`] did across the keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TreeBuilds {
    /// The keys registered.
    pub keys: usize,
    /// The keys that had to build the tree; the others held it.
    pub built: usize,
    /// The longest one key's build took.
    pub slowest: Duration,
}

/// `compute_xmss_attestation_leaf_index`.
pub fn attestation_leaf(target_epoch: Epoch) -> u64 {
    XMSS_RESERVED_LEAVES + target_epoch
}

/// `compute_xmss_leaf_index`.
pub fn slot_leaf(slot: Slot, offset: u64) -> u64 {
    XMSS_RESERVED_LEAVES
        + XMSS_ATTESTATION_LEAVES
        + XMSS_BUILDER_BID_LEAVES
        + slot * XMSS_LEAVES_PER_SLOT
        + offset
}

#[derive(Debug, thiserror::Error)]
pub enum PqSignError {
    #[error("no PQ key for this validator")]
    UnknownValidator,
    #[error("leaf {0} already signed a different message")]
    LeafUsed(u64),
    #[error("leaf {0} is past the key's last leaf")]
    LeafOutOfRange(u64),
    #[error("the VRF tree is still being hashed")]
    VrfTreeNotReady,
    #[error("slot {0} is past the VRF tree's last leaf")]
    SlotPastVrfTree(Slot),
    #[error("could not record the leaf before signing: {0}")]
    Record(std::io::Error),
    #[error("no PQ leaf record is open")]
    NoRecord,
    #[error("the signing task failed: {0}")]
    Task(String),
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
    /// Hashed in full, and written for the next start.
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
    Invalid(vrf::VrfTreeError),
}

fn vrf_tree_path(validators_dir: &Path, pubkey: &BlsPubkey) -> PathBuf {
    validators_dir
        .join(VRF_TREE_DIRECTORY)
        .join(format!("0x{}.bin", hex::encode(pubkey.0)))
}

/// The tree stored at `path`, if the file is `vrf_seed`'s tree, whole. A
/// missing file is the ordinary first start; any other failure is logged, and
/// either way the caller hashes the tree.
fn stored_vrf_tree(path: &Path, vrf_seed: vrf::Node) -> Option<vrf::VrfTree> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!(path = %path.display(), %err, "Could not read a stored VRF tree; hashing it again");
            return None;
        }
    };
    vrf::VrfTree::from_bytes(vrf_seed, &bytes)
        .inspect_err(|err| {
            warn!(path = %path.display(), %err, "A stored VRF tree is unusable; hashing it again")
        })
        .ok()
}

/// Writes `tree` where the next start reads it. A tree that cannot be stored
/// is still used: logged, and obtained again at the next start.
fn store_vrf_tree(path: &Path, tree: &vrf::VrfTree) {
    let stored = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .map_err(|err| err.to_string())
        .and_then(|()| {
            crate::secure_fs::write_private_durably(path, tree.to_bytes())
                .map_err(|err| err.to_string())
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
/// Blocking: checking a stored tree hashes one `2^16`-leaf subtree.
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
/// (`vrf::VrfTree::from_state_record`, ethereum-package's `vrf_state_url`
/// format), and stores it under `validators_dir` for the next start. The
/// record must fold the key's own leaf 0 to its root, so a record of another
/// validator's, or a damaged one, is refused rather than leaving the key with
/// proofs no state accepts. So is a record of a registration since deleted:
/// the key imported again under its pubkey is left to its own preparation.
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
    let tree = vrf::VrfTree::from_state_record(vrf_seed, record).map_err(VrfStateError::Invalid)?;
    store_vrf_tree(&vrf_tree_path(validators_dir, &awaited.pubkey), &tree);
    install_vrf_tree(&key, tree);
    Ok(())
}

/// A file of fixed-size records indexed by validator index, read one record
/// at a time: ethereum-package's `vrf_state_url` ([`vrf::STATE_RECORD_SIZE`])
/// and `xmss_cache_url` ([`XMSS_CACHE_RECORD_SIZE`]) files. The source is an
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
/// that ignores `Range` and sends the whole file (~64 MiB of VRF records for
/// 65,536 validators) can finish transferring it over a slower link.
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

    pub fn source(&self) -> &str {
        &self.source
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
/// `validators_dir` if there is one, else hashed in full and stored. `None`
/// for a key that is not registered.
///
/// Blocking, for minutes when it hashes, on every core (rayon's pool): run it
/// off the async runtime and one key at a time. A tree that cannot be stored
/// is still used; it is hashed again at the next start.
pub fn prepare_vrf_tree(pubkey: &BlsPubkey, validators_dir: &Path) -> Option<VrfTreeSource> {
    if let Some(source) = restore_vrf_tree(pubkey, validators_dir) {
        return Some(source);
    }
    let key = key(pubkey)?;
    let vrf_seed = key.vrf_seed?;
    let tree = vrf::VrfTree::build(vrf_seed);
    store_vrf_tree(&vrf_tree_path(validators_dir, pubkey), &tree);
    // A concurrent call for the same key hashed the same tree: either copy
    // serves.
    install_vrf_tree(&key, tree);
    Some(VrfTreeSource::Hashed)
}

/// One leanXMSS signature to make: `root` at `leaf` with `pubkey`'s key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignRequest {
    pub pubkey: BlsPubkey,
    pub leaf: u64,
    pub root: Root,
}

/// Signs each request, answering in the same order. A leaf this process
/// already signed a different root at is refused; the same root again is
/// re-signed, which yields the same bytes (signing is deterministic).
/// A key that `context`'s doppelganger protection has not cleared is refused.
///
/// Every leaf the batch spends is recorded with one write and one flush
/// before any of its signatures exists, then the keys sign in parallel on
/// rayon's global pool (leanVM signs on one thread, and different keys share
/// nothing).
///
/// # What a signature costs
///
/// About 0.3 s of one core on the devnet's 8-vCPU hosts, and it varies a lot
/// from one signature to the next. Most of it is not the Merkle path (a
/// `2^8`-leaf subtree, a 256th of building the bottom tree): leanVM grinds the
/// one-time signature's randomizer until the message digest is a codeword,
/// which takes about a million Keccak permutations on average (a digest is a
/// codeword with probability `2^-12` times that of 58 two-bit digits summing
/// to 106, about `9.5e-7`). The number of trials is geometric, so one
/// signature in ten takes more than 2.3 times the mean and one in a hundred
/// more than 4.6 times. A batch is as slow as its slowest signature: a duty
/// whose messages are due early hands them on one by one with [`sign_each`]
/// rather than waiting for this.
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
        .map(|(request, checked)| Ok(checked?.sign(request)))
        .collect()
}

/// Each request's key and leaf, with the leaf claimed for its root in the
/// durable record: what happens before any signature of a batch exists, one
/// write and one flush for all of it. A request whose key is unknown, whose
/// leaf is out of range or already spent on another root is an error at its
/// position, and claims nothing. So is a request whose key `context`'s
/// doppelganger protection has not cleared.
/// With no leaf record open, every request is an error and nothing is signed.
///
/// Each request that has a key is counted as under way from its lookup until its signature exists.
fn claim_batch(
    context: &SigningContext,
    requests: &[SignRequest],
) -> Vec<Result<Claimed, PqSignError>> {
    let mut checked: Vec<Result<Claimed, PqSignError>> = {
        let registry = registry().read().expect("PQ key registry poisoned");
        requests
            .iter()
            .map(|request| {
                if !context.doppelganger_allows(&request.pubkey) {
                    return Err(PqSignError::DoppelgangerProtected(request.pubkey));
                }
                let (key, signing) = begin_signing(&registry, &request.pubkey)
                    .ok_or(PqSignError::UnknownValidator)?;
                let leaf_index = u32::try_from(request.leaf)
                    .map_err(|_| PqSignError::LeafOutOfRange(request.leaf))?;
                Ok(Claimed {
                    key,
                    leaf_index,
                    signing,
                })
            })
            .collect()
    };
    // Checked before the claim, so an unsignable leaf is not recorded as spent.
    let claimable: Vec<SignRequest> = requests
        .iter()
        .zip(&checked)
        .filter(|(_, checked)| checked.is_ok())
        .map(|(request, _)| *request)
        .collect();
    let claims = claim_in(
        signed_leaves()
            .lock()
            .expect("PQ leaf record poisoned")
            .as_mut(),
        &claimable,
    );
    let signable = checked.iter_mut().filter(|checked| checked.is_ok());
    for (checked, claim) in signable.zip(claims) {
        if let Err(err) = claim {
            *checked = Err(err);
        }
    }
    checked
}

/// [`LeafRecord::claim_all`] on `record`, or a refusal of every request when
/// no record is open: a leaf that is not on disk could be signed again after
/// a restart.
fn claim_in(
    record: Option<&mut LeafRecord>,
    requests: &[SignRequest],
) -> Vec<Result<(), PqSignError>> {
    match record {
        Some(record) => record.claim_all(requests),
        None => requests
            .iter()
            .map(|_| Err(PqSignError::NoRecord))
            .collect(),
    }
}

/// A request ready to sign, counted as a signature under way.
struct Claimed {
    key: Arc<PqKey>,
    /// The request's leaf, as leanXMSS indexes it.
    leaf_index: u32,
    signing: Signing,
}

impl Claimed {
    /// The signature at the claimed leaf.
    /// The count ends once the signature exists.
    fn sign(self, request: &SignRequest) -> XmssSignature {
        let signature = sign_claimed(request, &self.key, self.leaf_index);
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
/// For a duty whose messages are worth more the earlier they are out. The
/// keys sign in parallel, so a batch normally takes a few signatures' time,
/// but one key that has to build a bottom tree first takes seconds, and
/// returned together, every other key's signature would wait for it.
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
                let signed = checked.map(|claimed| claimed.sign(request));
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
    leaf: u64,
    root: Root,
) -> Result<XmssSignature, PqSignError> {
    let request = SignRequest {
        pubkey: *pubkey,
        leaf,
        root,
    };
    sign_all(context, vec![request])
        .await
        .pop()
        .expect("one answer per request")
}

/// The signature at a leaf already claimed for `request.root`.
fn sign_claimed(request: &SignRequest, key: &PqKey, leaf_index: u32) -> XmssSignature {
    // Signing builds the leaf's bottom tree if the key lacks it, seconds on
    // the duty's own deadline; `prepare_bottom_tree` exists so that it never
    // does. Prepared first, timed, so a build that still lands here is seen.
    if let Some(elapsed) = prepare_tree(&key.xmss, leaf_index) {
        warn!(
            pubkey = %encode_pubkey(&request.pubkey),
            tree = bottom_tree_of(request.leaf),
            leaf = request.leaf,
            elapsed_ms = elapsed.as_millis() as u64,
            "Built a leanXMSS bottom tree at signing time"
        );
        store_trees(&request.pubkey, key);
    }
    let signature = leanvm_lean_xmss::sign(&key.xmss, &request.root.0, leaf_index);
    XmssSignature(signature.to_bytes())
}

const _: () =
    assert!(leanvm_lean_xmss::SIG_SIZE == ethlambda_types::beacon::constants::XMSS_SIGNATURE_SIZE);

/// `pubkey`'s VRF proof for `slot`, its RANDAO reveal at PQ
/// (`compute_vrf_proof`): the slot's secret, then its leaf's branch. Blocking
/// for the tens of milliseconds one subtree takes to hash.
pub fn vrf_proof(pubkey: &BlsPubkey, slot: Slot) -> Result<Vec<Root>, PqSignError> {
    let key = key(pubkey).ok_or(PqSignError::UnknownValidator)?;
    let tree = key.vrf.get().ok_or(PqSignError::VrfTreeNotReady)?;
    let proof = tree.proof(slot).ok_or(PqSignError::SlotPastVrfTree(slot))?;
    Ok(proof.into_iter().map(Root::from).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// With no leaf record open, every request is refused and nothing is
    /// claimed: a leaf kept only in memory could sign again after a restart.
    #[test]
    fn no_leaf_is_claimed_without_a_record() {
        let pubkey = BlsPubkey([18; 48]);
        let requests = [1, 2, 3].map(|epoch| request(pubkey, attestation_leaf(epoch), 1));
        let claims = claim_in(None, &requests);
        assert_eq!(claims.len(), 3);
        assert!(
            claims
                .iter()
                .all(|claim| matches!(claim, Err(PqSignError::NoRecord)))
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
        assert!(open_in(&mut slot, other.path(), 0).is_err());
        assert!(slot.is_none());

        assert_eq!(open_in(&mut slot, first.path(), 0).unwrap(), 0);
        let pubkey = BlsPubkey([19; 48]);
        let leaf = slot_leaf(100, LEAF_OFFSET_PTC_ATTESTER);
        let record = slot.as_mut().unwrap();
        record.claim(&pubkey, leaf, Root::from([1; 32])).unwrap();
        // A slot past the leaf's window: a reopen would drop the leaf.
        let later = 100 + leaf_record_keep_slots() + 1;
        assert_eq!(open_in(&mut slot, first.path(), later).unwrap(), 1);
        let err = open_in(&mut slot, other.path(), 0).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("the PQ leaf record is already open at")
        );
        let record = slot.as_mut().unwrap();
        assert!(matches!(
            record.claim(&pubkey, leaf, Root::from([2; 32])),
            Err(PqSignError::LeafUsed(_))
        ));
    }

    /// One signature, on this thread.
    pub(crate) fn sign_now(
        pubkey: &BlsPubkey,
        leaf: u64,
        root: Root,
    ) -> Result<XmssSignature, PqSignError> {
        let request = SignRequest {
            pubkey: *pubkey,
            leaf,
            root,
        };
        sign_batch(&context(), &[request]).pop().unwrap()
    }

    /// A signing context with doppelganger protection off.
    fn context() -> Arc<SigningContext> {
        Arc::new(SigningContext::new(
            ethlambda_types::beacon::config::Config::mainnet(),
            Root::ZERO,
        ))
    }

    fn request(pubkey: BlsPubkey, leaf: u64, root: u8) -> SignRequest {
        SignRequest {
            pubkey,
            leaf,
            root: Root::from([root; 32]),
        }
    }

    #[test]
    fn leaves_follow_the_specification() {
        assert_eq!(attestation_leaf(3), (1 << 15) + 3);
        assert_eq!(
            slot_leaf(10, LEAF_OFFSET_PTC_ATTESTER),
            (1 << 15) + (1 << 29) + (1 << 30) + 80 + 2
        );
        // The slot leaves start halfway into a bottom tree, so the first 4096
        // slots share one (and every later 8192 another), attestations another.
        assert_eq!(slot_leaf(0, 0) >> 16, slot_leaf(4095, 7) >> 16);
        assert_ne!(slot_leaf(0, 0) >> 16, slot_leaf(4096, 0) >> 16);
        assert_ne!(attestation_leaf(0) >> 16, slot_leaf(0, 0) >> 16);
    }

    /// `sign_each` answers every request once, at its position, with the
    /// signature the batch signer makes, and an unsignable request is an
    /// error at its own position only.
    #[tokio::test]
    async fn each_signature_is_handed_over_once_at_its_position() {
        open_test_leaf_record();
        let pubkey = BlsPubkey([41; 48]);
        derive_and_register(pubkey, &[41; 32], 0, None);
        let leaf = attestation_leaf(3);
        let root = Root::from([5; 32]);
        let known = SignRequest { pubkey, leaf, root };
        let unknown = SignRequest {
            pubkey: BlsPubkey([42; 48]),
            leaf,
            root,
        };

        let mut signed = sign_each(&context(), vec![unknown, known]);
        let mut answers = Vec::new();
        while let Some(answer) = signed.recv().await {
            answers.push(answer);
        }
        answers.sort_by_key(|(position, _)| *position);

        assert_eq!(answers.len(), 2);
        assert!(matches!(
            answers[0],
            (0, Err(PqSignError::UnknownValidator))
        ));
        let (1, Ok(signature)) = &answers[1] else {
            panic!("the known key signs at position 1");
        };
        // Signing is deterministic: the batch signer gives the same bytes.
        let batch = sign_batch(&context(), &[known]);
        assert_eq!(batch[0].as_ref().expect("signs").0, signature.0);
        // No requests, no answers.
        assert!(sign_each(&context(), Vec::new()).recv().await.is_none());
    }

    /// A key that doppelganger protection has not cleared signs nothing on
    /// any signing path and spends no leaf. Once cleared, it signs.
    #[tokio::test]
    async fn a_key_under_the_doppelganger_check_signs_nothing() {
        open_test_leaf_record();
        let (pubkey, cleared) = (BlsPubkey([43; 48]), BlsPubkey([45; 48]));
        derive_and_register(pubkey, &[43; 32], 0, None);
        derive_and_register(cleared, &[45; 32], 0, None);
        let doppelganger = Arc::new(crate::doppelganger::Doppelganger::new());
        doppelganger.register(pubkey, 100);
        doppelganger.register(cleared, 0);
        let context = Arc::new(
            SigningContext::new(
                ethlambda_types::beacon::config::Config::mainnet(),
                Root::ZERO,
            )
            .with_doppelganger(doppelganger.clone()),
        );
        let leaf = slot_leaf(6, LEAF_OFFSET_PTC_ATTESTER);
        let root = Root::from([4; 32]);
        let request = SignRequest { pubkey, leaf, root };

        assert!(matches!(
            sign(&context, &pubkey, leaf, root).await,
            Err(PqSignError::DoppelgangerProtected(key)) if key == pubkey
        ));
        // A cleared key in the same batch still signs.
        let other = SignRequest {
            pubkey: cleared,
            ..request
        };
        assert!(matches!(
            sign_all(&context, vec![request, other]).await[..],
            [Err(PqSignError::DoppelgangerProtected(_)), Ok(_)]
        ));
        let answer = sign_each(&context, vec![request]).recv().await;
        assert!(matches!(
            answer,
            Some((0, Err(PqSignError::DoppelgangerProtected(_))))
        ));
        let spent = {
            let record = signed_leaves().lock().unwrap();
            let record = record.as_ref().expect("the test record is open");
            [pubkey, cleared].map(|key| record.roots.contains_key(&(key, leaf)))
        };
        assert_eq!(spent, [false, true]);

        // Registered at genesis: cleared at once.
        doppelganger.register(pubkey, 0);
        sign(&context, &pubkey, leaf, root)
            .await
            .expect("a cleared key signs");
    }

    /// A wait for a key's signatures returns once the last one counted ends, and not before.
    /// The leaf a claimed signature spent stays spent.
    #[test]
    fn a_wait_returns_once_the_keys_signatures_under_way_end() {
        open_test_leaf_record();
        let pubkey = BlsPubkey([53; 48]);
        derive_and_register(pubkey, &[53; 32], 0, None);
        let request = request(pubkey, slot_leaf(7, LEAF_OFFSET_PTC_ATTESTER), 3);
        let claimed = claim_batch(&context(), &[request])
            .pop()
            .expect("one answer")
            .expect("claims the leaf");
        let second = hold_signature(&pubkey).expect("a registered key");

        let (ended, waited) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            wait_for_signatures(&pubkey);
            ended.send(()).expect("the test waits");
        });
        assert!(
            waited.recv_timeout(Duration::from_millis(300)).is_err(),
            "the wait returned with two signatures under way"
        );
        drop(claimed);
        assert!(
            waited.recv_timeout(Duration::from_millis(300)).is_err(),
            "the wait returned with one signature under way"
        );
        drop(second);
        waited
            .recv_timeout(Duration::from_secs(30))
            .expect("the wait returns once the last signature ends");
        waiter.join().expect("the waiter ends");

        assert!(matches!(
            sign_now(&pubkey, request.leaf, Root::from([4; 32])),
            Err(PqSignError::LeafUsed(_))
        ));
    }

    /// A wait is for one key: another key's signature under way does not hold it.
    #[test]
    fn a_wait_ignores_another_keys_signatures() {
        let (pubkey, other) = (BlsPubkey([55; 48]), BlsPubkey([56; 48]));
        derive_and_register(other, &[56; 32], 0, None);
        let held = hold_signature(&other).expect("a registered key");
        let (ended, waited) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            wait_for_signatures(&pubkey);
            let _ = ended.send(());
        });
        waited
            .recv_timeout(Duration::from_secs(30))
            .expect("the wait does not wait for another key");
        drop(held);
    }

    /// A batch counts its signature until the signature exists.
    /// The leaf is in a bottom tree the key has not built, so the signature takes seconds.
    #[test]
    fn a_batch_counts_its_signature_until_it_exists() {
        open_test_leaf_record();
        let pubkey = BlsPubkey([47; 48]);
        derive_and_register(pubkey, &[47; 32], 0, None);
        let request = request(pubkey, slot_leaf(5000, LEAF_OFFSET_PTC_ATTESTER), 1);
        let signer = std::thread::spawn(move || sign_batch(&context(), &[request]));
        let started = Instant::now();
        while signatures_under_way(&pubkey) == 0 && !signer.is_finished() {
            assert!(started.elapsed() < Duration::from_secs(30), "never counted");
            std::thread::yield_now();
        }
        // Building the bottom tree takes seconds, well past this.
        std::thread::sleep(Duration::from_millis(100));
        let counted = signatures_under_way(&pubkey);
        assert!(
            signer.is_finished() || counted == 1,
            "a signature still being made is counted {counted} times"
        );
        wait_for_signatures(&pubkey);
        let signed = signer.join().expect("the signer ends");
        assert!(signed[0].is_ok());
        assert_eq!(signatures_under_way(&pubkey), 0);
    }

    #[test]
    fn a_request_key_maps_back_and_a_leaf_signs_once() {
        open_test_leaf_record();
        let secret = [7u8; 32];
        let pubkey = BlsPubkey([9; 48]);
        derive_and_register(pubkey, &secret, 0, None);
        let request = request_key(&pubkey).unwrap();
        assert_eq!(request[..16], [0; 16]);
        assert_eq!(bls_for_request_key(&request), Some(pubkey));
        assert_eq!(bls_for_request_key(&pubkey.0), None);

        let leaf = slot_leaf(5, LEAF_OFFSET_PTC_ATTESTER);
        let first = sign_now(&pubkey, leaf, Root::from([1; 32])).unwrap();
        assert_eq!(sign_now(&pubkey, leaf, Root::from([1; 32])).unwrap(), first);
        assert!(matches!(
            sign_now(&pubkey, leaf, Root::from([2; 32])),
            Err(PqSignError::LeafUsed(_))
        ));
        let public = request[16..].try_into().unwrap();
        assert!(ethlambda_crypto::lean_xmss::verify(
            &public, leaf, &[1; 32], &first.0
        ));
        assert!(matches!(
            sign_now(&pubkey, 1 << 32, Root::from([1; 32])),
            Err(PqSignError::LeafOutOfRange(_))
        ));
    }

    /// A handle that already holds the same key keeps it when that key is
    /// registered again, with the VRF tree it has; a different key under the
    /// handle replaces it.
    #[test]
    fn registering_a_held_key_again_keeps_the_held_one() {
        let pubkey = BlsPubkey([49; 48]);
        let secret = [49u8; 32];
        derive_and_register(pubkey, &secret, 0, None);
        let directory = tempfile::tempdir().unwrap();
        let state = stand_in_state_record(pq_keys::vrf_seed(&secret));
        let awaited = AwaitingVrfTree::of(&pubkey).unwrap();
        adopt_vrf_state(&awaited, &state, directory.path()).unwrap();
        assert!(vrf_proof(&pubkey, 9).is_ok());
        let registered = times_registered(&pubkey);

        derive_and_register(pubkey, &secret, 0, None);
        assert!(vrf_proof(&pubkey, 9).is_ok(), "the held key was replaced");
        assert_eq!(times_registered(&pubkey), registered);

        // A different key replaces it, and the replaced key's request key
        // names nothing any more.
        let replaced_request = request_key(&pubkey).unwrap();
        derive_and_register(pubkey, &[50; 32], 0, None);
        assert!(matches!(
            vrf_proof(&pubkey, 9),
            Err(PqSignError::VrfTreeNotReady)
        ));
        assert_eq!(times_registered(&pubkey), registered + 1);
        let new_request = request_key(&pubkey).unwrap();
        assert_ne!(new_request, replaced_request);
        assert_eq!(
            bls_for_request_key(&replaced_request),
            None,
            "the replaced key's request key still resolves"
        );
        assert_eq!(bls_for_request_key(&new_request), Some(pubkey));

        unregister(&pubkey);
        assert_eq!(bls_for_request_key(&replaced_request), None);
        assert_eq!(bls_for_request_key(&new_request), None);
    }

    /// An unregistered key signs nothing.
    /// Registered again, it cannot sign at the leaves it spent.
    #[test]
    fn an_unregistered_key_signs_nothing_and_keeps_its_leaves() {
        open_test_leaf_record();
        let pubkey = BlsPubkey([37; 48]);
        derive_and_register(pubkey, &[37; 32], 0, None);
        let request = request_key(&pubkey).unwrap();
        let leaf = slot_leaf(0, LEAF_OFFSET_PTC_ATTESTER);
        sign_now(&pubkey, leaf, Root::from([1; 32])).unwrap();

        unregister(&pubkey);
        assert_eq!(request_key(&pubkey), None);
        assert_eq!(bls_for_request_key(&request), None);
        assert!(matches!(
            sign_now(&pubkey, leaf + 1, Root::from([1; 32])),
            Err(PqSignError::UnknownValidator)
        ));
        // Unregistering twice is a no-op.
        unregister(&pubkey);

        derive_and_register(pubkey, &[37; 32], 0, None);
        assert!(matches!(
            sign_now(&pubkey, leaf, Root::from([2; 32])),
            Err(PqSignError::LeafUsed(_))
        ));
    }

    /// A batch answers each request in its place: a refused one costs only
    /// itself, and a leaf is claimed only for a request that can sign.
    #[test]
    fn a_batch_signs_each_request_in_its_place() {
        open_test_leaf_record();
        let pubkey = BlsPubkey([23; 48]);
        let unknown = BlsPubkey([24; 48]);
        derive_and_register(pubkey, &[23; 32], 0, None);
        // Slot 0's bottom tree, which registering built.
        let spent = slot_leaf(1, LEAF_OFFSET_PTC_ATTESTER);
        let free = slot_leaf(2, LEAF_OFFSET_PTC_ATTESTER);
        let other = slot_leaf(3, LEAF_OFFSET_AGGREGATE_AND_PROOF);
        sign_now(&pubkey, spent, Root::from([1; 32])).unwrap();

        let requests = [
            request(pubkey, free, 1),
            request(pubkey, spent, 2),
            request(unknown, free, 1),
            request(pubkey, other, 3),
            request(pubkey, 1 << 32, 1),
        ];
        let signed = sign_batch(&context(), &requests);
        assert_eq!(signed.len(), requests.len());
        assert!(matches!(signed[1], Err(PqSignError::LeafUsed(_))));
        assert!(matches!(signed[2], Err(PqSignError::UnknownValidator)));
        assert!(matches!(signed[4], Err(PqSignError::LeafOutOfRange(_))));
        let public = request_key(&pubkey).unwrap()[16..].try_into().unwrap();
        for at in [0, 3] {
            let signature = signed[at].as_ref().unwrap();
            let SignRequest { leaf, root, .. } = requests[at];
            assert!(ethlambda_crypto::lean_xmss::verify(
                &public,
                leaf,
                &root.0,
                &signature.0
            ));
        }
        let record = signed_leaves().lock().unwrap();
        let record = record.as_ref().unwrap();
        assert!(!record.roots.contains_key(&(unknown, free)));
        assert!(!record.roots.contains_key(&(pubkey, 1 << 32)));
        assert_eq!(
            record.roots.get(&(pubkey, spent)),
            Some(&Root::from([1; 32]))
        );
    }

    /// A batch cannot spend one leaf on two roots, and what it claims is
    /// written once and found again after a restart.
    #[test]
    fn a_batch_claims_each_leaf_once_and_records_it_in_one_write() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(LEAF_RECORD_FILE);
        let (pubkey, other) = (BlsPubkey([15; 48]), BlsPubkey([16; 48]));
        let (held, fresh) = (
            slot_leaf(100, LEAF_OFFSET_PTC_ATTESTER),
            slot_leaf(101, LEAF_OFFSET_PTC_ATTESTER),
        );
        {
            let (mut record, _) = LeafRecord::open(&path, 0).unwrap();
            record.claim(&pubkey, held, Root::from([1; 32])).unwrap();
            let claims = record.claim_all(&[
                request(pubkey, fresh, 1),
                request(pubkey, fresh, 2),
                request(pubkey, held, 2),
                request(pubkey, held, 1),
                request(other, fresh, 2),
                request(pubkey, fresh, 1),
            ]);
            let refused: Vec<bool> = claims
                .iter()
                .map(|claim| matches!(claim, Err(PqSignError::LeafUsed(_))))
                .collect();
            assert_eq!(refused, [false, true, true, false, false, false]);
            assert!(
                claims
                    .iter()
                    .all(|claim| matches!(claim, Ok(()) | Err(PqSignError::LeafUsed(_))))
            );
        }
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            3 * LEAF_RECORD_SIZE as u64,
            "the held leaf, then the batch's two new ones"
        );
        let (mut record, count) = LeafRecord::open(&path, 0).unwrap();
        assert_eq!(count, 3);
        let claims = record.claim_all(&[request(pubkey, fresh, 2), request(other, fresh, 1)]);
        assert!(
            claims
                .iter()
                .all(|claim| matches!(claim, Err(PqSignError::LeafUsed(_))))
        );
    }

    /// When the batch's write fails, every leaf it claimed for the first
    /// time fails with it and none is kept, so none is signed.
    #[test]
    fn a_failed_write_fails_every_new_leaf_of_the_batch() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(LEAF_RECORD_FILE);
        std::fs::write(&path, []).unwrap();
        let pubkey = BlsPubkey([17; 48]);
        let held = slot_leaf(100, LEAF_OFFSET_PTC_ATTESTER);
        let (mut record, _) = LeafRecord::open(&path, 0).unwrap();
        record.claim(&pubkey, held, Root::from([1; 32])).unwrap();
        // Read-only: the write is refused.
        record.file = std::fs::File::open(&path).unwrap();

        let claims = record.claim_all(&[
            request(pubkey, slot_leaf(101, LEAF_OFFSET_PTC_ATTESTER), 1),
            request(pubkey, held, 1),
            request(pubkey, slot_leaf(102, LEAF_OFFSET_PTC_ATTESTER), 1),
        ]);
        assert!(matches!(claims[0], Err(PqSignError::Record(_))));
        assert!(matches!(claims[1], Ok(())), "already recorded");
        assert!(matches!(claims[2], Err(PqSignError::Record(_))));
        assert_eq!(record.roots.len(), 1);
    }

    /// A key's stored trees load back holding every bottom tree it built,
    /// past the genesis-era ones, and sign what the key signs; a file for
    /// another registered key or another seed, a damaged or truncated one,
    /// and a missing one are not used.
    #[test]
    fn stored_trees_load_back_and_a_bad_file_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let secret = [31u8; 32];
        let pubkey = BlsPubkey([31; 48]);
        let xmss = pq_keys::xmss_key(&secret);
        // The PQ devnet's per-slot tree at slot 9400, which no cache record holds.
        let leaf = slot_leaf(9_400, LEAF_OFFSET_PTC_ATTESTER) as u32;
        xmss.prepare(leaf);
        let public = xmss.public_key().to_bytes();
        let key = PqKey {
            xmss,
            vrf_seed: Some(pq_keys::vrf_seed(&secret)),
            vrf: OnceLock::new(),
            request_key: [0; 48],
            storing: Mutex::new(tree_mac_key(&secret)),
            generation: 0,
        };
        let path = xmss_tree_path(directory.path(), &pubkey);
        store_trees_at(&path, &key);
        assert!(has_stored_trees(directory.path(), &pubkey));

        let loaded = stored_key(&path, &secret, Some(&public)).expect("the stored trees load");
        assert_eq!(loaded.cache_to_bytes(), key.xmss.cache_to_bytes());
        assert!(
            prepare_tree(&loaded, leaf).is_none(),
            "the loaded key holds the tree"
        );
        let expected = leanvm_lean_xmss::sign(&key.xmss, &[4; 32], leaf);
        let signed = leanvm_lean_xmss::sign(&loaded, &[4; 32], leaf);
        assert_eq!(signed.to_bytes(), expected.to_bytes());

        let mut elsewhere = public;
        elsewhere[0] ^= 1;
        assert!(stored_key(&path, &secret, Some(&elsewhere)).is_none());
        assert!(stored_key(&path, &[32u8; 32], None).is_none());
        let mut bytes = std::fs::read(&path).unwrap();
        let mut retagged = bytes.clone();
        *retagged.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &retagged).unwrap();
        assert!(stored_key(&path, &secret, None).is_none(), "a bad tag");
        let untagged = &bytes[TREE_FILE_MAGIC.len()..bytes.len() - TREE_FILE_TAG_SIZE];
        std::fs::write(&path, untagged).unwrap();
        assert!(stored_key(&path, &secret, None).is_none(), "no header");
        bytes[TREE_FILE_MAGIC.len() + leanvm_lean_xmss::PUB_KEY_SIZE + 100] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert!(stored_key(&path, &secret, None).is_none());
        std::fs::write(&path, &bytes[..10]).unwrap();
        assert!(stored_key(&path, &secret, None).is_none());
        let missing = directory.path().join("missing.bin");
        assert!(stored_key(&missing, &secret, None).is_none());
    }

    /// What ethereum-package's leanXMSS cache file holds for the key `secret`
    /// grows: leanVM's `cache_to_bytes` of it holding the bottom trees of the
    /// first attestation and slot leaves. With the key's public key.
    fn cache_record(secret: &[u8; 32]) -> ([u8; 32], Vec<u8>) {
        let key = pq_keys::xmss_key(secret);
        key.prepare(attestation_leaf(0) as u32);
        key.prepare(slot_leaf(0, 0) as u32);
        let bytes = key.cache_to_bytes();
        assert_eq!(bytes.len(), XMSS_CACHE_RECORD_SIZE);
        (key.public_key().to_bytes(), bytes)
    }

    #[test]
    fn a_key_is_found_by_its_public_parameter_and_loads_from_its_cache_record() {
        open_test_leaf_record();
        let secret = [15u8; 32];
        let pubkey = BlsPubkey([15; 48]);
        let (public, bytes) = cache_record(&secret);

        // Found in the registry with no tree built: by its public parameter,
        // past a BLS entry and an XMSS entry with another parameter.
        let mut request = [0u8; 48];
        request[16..].copy_from_slice(&public);
        let mut other = request;
        other[47] ^= 1;
        let mut bls = [0u8; 48];
        bls[0] = 0xa0;
        let registry = [(0, bls), (1, other), (2, request)];
        let found = indices_by_public_param(&[(pubkey, secret)], &registry);
        assert_eq!(found, HashMap::from([(pubkey, (2, public))]));

        let record = XmssCacheRecord {
            registered: public,
            bytes: bytes.clone(),
        };
        assert_eq!(
            derive_and_register(pubkey, &secret, 0, Some(&record)).source,
            KeySource::Cached
        );
        assert_eq!(request_key(&pubkey), Some(request));
        let leaf = slot_leaf(3, LEAF_OFFSET_PTC_ATTESTER);
        let signature = sign_now(&pubkey, leaf, Root::from([4; 32])).unwrap();
        assert!(ethlambda_crypto::lean_xmss::verify(
            &public,
            leaf,
            &[4; 32],
            &signature.0
        ));
        // A loaded key signs what a built one does.
        let built = pq_keys::xmss_key(&secret);
        let expected = leanvm_lean_xmss::sign(&built, &[4; 32], leaf as u32);
        assert_eq!(signature.0, expected.to_bytes());

        // A damaged record, or one under another public key, is refused and
        // the key built.
        let mut damaged = bytes.clone();
        damaged[100] ^= 1;
        let damaged = XmssCacheRecord {
            registered: public,
            bytes: damaged,
        };
        assert_eq!(
            derive_and_register(BlsPubkey([16; 48]), &secret, 0, Some(&damaged)).source,
            KeySource::CacheRefused
        );
        let mut elsewhere = public;
        elsewhere[0] ^= 1;
        let misregistered = XmssCacheRecord {
            registered: elsewhere,
            bytes,
        };
        assert_eq!(
            derive_and_register(BlsPubkey([17; 48]), &secret, 0, Some(&misregistered)).source,
            KeySource::CacheRefused
        );
    }

    /// A server that ignores `Range` sends the whole file each time: it is
    /// downloaded once and sliced from then on.
    #[tokio::test]
    async fn a_whole_file_answer_is_downloaded_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let file: Vec<u8> = (0..30u8).collect();
        let app = {
            let hits = hits.clone();
            axum::Router::new().route(
                "/records",
                axum::routing::get(move || {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let file = file.clone();
                    async move { file }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let records = RecordFile::new(
            reqwest::Client::new(),
            format!("http://{address}/records"),
            10,
        );
        assert_eq!(records.fetch(1).await.unwrap(), Some((10..20).collect()));
        assert_eq!(records.fetch(0).await.unwrap(), Some((0..10).collect()));
        assert_eq!(records.fetch(3).await.unwrap(), None);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// The bytes of a tree for `vrf_seed` that `from_bytes` accepts. A whole
    /// tree takes minutes to hash, so the nodes past the first are arbitrary:
    /// the file's own checks do not rehash them, and its proofs fold to the
    /// root those nodes give.
    fn stand_in_tree_bytes(vrf_seed: vrf::Node) -> Vec<u8> {
        let mut nodes = vec![[7u8; 32]; 1 << 15];
        nodes[0] = vrf::compute_vrf_node(&vrf_seed, 16, 0);
        let mut layer = nodes.clone();
        while layer.len() > 1 {
            layer = layer
                .chunks_exact(2)
                .map(|pair| {
                    use sha3::Digest as _;
                    let mut hasher = sha3::Keccak256::new();
                    hasher.update(pair[0]);
                    hasher.update(pair[1]);
                    hasher.finalize().into()
                })
                .collect();
        }
        let mut bytes = nodes.concat();
        bytes.extend_from_slice(&layer[0]);
        bytes
    }

    #[test]
    fn a_key_signs_before_its_vrf_tree_and_proves_once_it_is_stored() {
        open_test_leaf_record();
        let secret = [8u8; 32];
        let pubkey = BlsPubkey([10; 48]);
        derive_and_register(pubkey, &secret, 0, None);
        // Registered and signing, with no tree yet: a proposal is refused.
        assert!(sign_now(&pubkey, attestation_leaf(0), Root::from([1; 32])).is_ok());
        assert!(matches!(
            vrf_proof(&pubkey, 5),
            Err(PqSignError::VrfTreeNotReady)
        ));

        // A stored tree is read back instead of hashed.
        let directory = tempfile::tempdir().unwrap();
        let path = vrf_tree_path(directory.path(), &pubkey);
        let vrf_seed = pq_keys::vrf_seed(&secret);
        let bytes = stand_in_tree_bytes(vrf_seed);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            prepare_vrf_tree(&pubkey, directory.path()),
            Some(VrfTreeSource::Stored)
        );
        assert_eq!(
            prepare_vrf_tree(&pubkey, directory.path()),
            Some(VrfTreeSource::Held)
        );

        let proof = vrf_proof(&pubkey, 5).unwrap();
        assert_eq!(proof.len(), 32);
        assert_eq!(proof[0].0, vrf::compute_vrf_secret(&vrf_seed, 5));
        let branch = proof[1..].iter().map(|node| &node.0);
        let root: [u8; 32] = bytes[bytes.len() - 32..].try_into().unwrap();
        assert_eq!(vrf::fold_vrf_branch(&proof[0].0, branch, 5), root);
        assert!(matches!(
            vrf_proof(&pubkey, 1 << 31),
            Err(PqSignError::SlotPastVrfTree(_))
        ));
        assert_eq!(
            prepare_vrf_tree(&BlsPubkey([11; 48]), directory.path()),
            None
        );
    }

    /// A record of a `vrf_state_url` file for `vrf_seed`: leaf 0's true
    /// branch in its first subtree and arbitrary siblings above, which is all
    /// a record's own check (folding leaf 0 to the root) reads.
    pub(crate) fn stand_in_state_record(vrf_seed: vrf::Node) -> Vec<u8> {
        let mut branch = vrf::VrfTree::with_depth(vrf_seed, 16).compact_state().1;
        branch.extend((16..31).map(|height| [height as u8; 32]));
        let root = vrf::fold_vrf_branch(&vrf::compute_vrf_secret(&vrf_seed, 0), &branch, 0);
        vrf::VrfTree::from_compact_state(vrf_seed, root, branch)
            .unwrap()
            .to_state_record()
    }

    #[tokio::test]
    async fn a_precomputed_state_gives_a_key_its_tree_for_this_and_the_next_start() {
        let secret = [12u8; 32];
        let pubkey = BlsPubkey([13; 48]);
        derive_and_register(pubkey, &secret, 0, None);
        let vrf_seed = pq_keys::vrf_seed(&secret);
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(restore_vrf_tree(&pubkey, directory.path()), None);

        // A file of two records, this key's second: it is read by index.
        let ours = stand_in_state_record(vrf_seed);
        let theirs = stand_in_state_record([3; 32]);
        let file = directory.path().join("states.vrf");
        std::fs::write(&file, [theirs.clone(), ours.clone()].concat()).unwrap();
        let states = RecordFile::new(
            reqwest::Client::new(),
            file.to_str().unwrap().to_string(),
            vrf::STATE_RECORD_SIZE,
        );
        assert_eq!(states.fetch(1).await.unwrap(), Some(ours.clone()));
        assert_eq!(states.fetch(2).await.unwrap(), None);

        // Another validator's record is refused, ours adopted and stored.
        let awaited = AwaitingVrfTree::of(&pubkey).unwrap();
        assert!(matches!(
            adopt_vrf_state(&awaited, &theirs, directory.path()),
            Err(VrfStateError::Invalid(_))
        ));
        adopt_vrf_state(&awaited, &ours, directory.path()).unwrap();
        let root: [u8; 32] = ours[..32].try_into().unwrap();
        let proof = vrf_proof(&pubkey, 9).unwrap();
        let branch = proof[1..].iter().map(|node| &node.0);
        assert_eq!(vrf::fold_vrf_branch(&proof[0].0, branch, 9), root);

        // The next start reads the compact tree back from the directory.
        let stored = stored_vrf_tree(&vrf_tree_path(directory.path(), &pubkey), vrf_seed).unwrap();
        assert_eq!(stored.root(), root);
        assert_eq!(
            stored.proof(9).unwrap(),
            proof.iter().map(|node| node.0).collect::<Vec<_>>()
        );
    }

    /// The wait for a batch's keys to no longer await their VRF trees ends
    /// with the last of them, whichever way it stops awaiting one. A key that
    /// is deleted first wakes the wait while another still awaits its tree, so
    /// the tree that one is then given has to wake it again: adopted from a
    /// state record, or read back from disk.
    #[tokio::test]
    async fn a_tree_given_to_the_last_key_awaiting_one_ends_the_wait() {
        let (kept, deleted) = (BlsPubkey([0xe1; 48]), BlsPubkey([0xe2; 48]));
        let (kept_secret, deleted_secret) = ([0xe1u8; 32], [0xe2u8; 32]);
        let directory = tempfile::tempdir().unwrap();
        let record = stand_in_state_record(pq_keys::vrf_seed(&kept_secret));
        let adopt = || {
            let awaited = AwaitingVrfTree::of(&kept).unwrap();
            adopt_vrf_state(&awaited, &record, directory.path()).unwrap();
        };
        // Finds the tree the adoption before it stored.
        let restore = || {
            let source = restore_vrf_tree(&kept, directory.path());
            assert_eq!(source, Some(VrfTreeSource::Stored));
        };
        for (case, install) in [
            ("adopted", &adopt as &dyn Fn()),
            ("restored", &restore as &dyn Fn()),
        ] {
            derive_and_register(kept, &kept_secret, 0, None);
            derive_and_register(deleted, &deleted_secret, 0, None);
            let awaiting = [kept, deleted].map(|key| AwaitingVrfTree::of(&key).unwrap());
            let mut wait = std::pin::pin!(no_vrf_tree_awaited(&awaiting));
            assert!(futures_util::poll!(wait.as_mut()).is_pending(), "{case}");

            unregister(&deleted);
            assert!(futures_util::poll!(wait.as_mut()).is_pending(), "{case}");

            install();
            assert!(futures_util::poll!(wait.as_mut()).is_ready(), "{case}");
            unregister(&kept);
        }
    }

    /// A record looked up for a registration that was deleted, and its key
    /// imported again before the record arrived, is not the new
    /// registration's: it is refused, and the new one still awaits the tree
    /// its own preparation gives it.
    #[test]
    fn a_record_of_a_deleted_registration_is_not_adopted_by_its_reimport() {
        let pubkey = BlsPubkey([0xe3; 48]);
        let secret = [0xe3u8; 32];
        let directory = tempfile::tempdir().unwrap();
        let record = stand_in_state_record(pq_keys::vrf_seed(&secret));
        derive_and_register(pubkey, &secret, 0, None);
        let deleted = AwaitingVrfTree::of(&pubkey).unwrap();

        unregister(&pubkey);
        derive_and_register(pubkey, &secret, 0, None);
        let imported = AwaitingVrfTree::of(&pubkey).unwrap();
        assert_ne!(deleted, imported);

        assert!(matches!(
            adopt_vrf_state(&deleted, &record, directory.path()),
            Err(VrfStateError::Replaced)
        ));
        assert!(
            awaits_vrf_tree(&pubkey),
            "the new registration awaits its tree"
        );
        assert!(!vrf_tree_path(directory.path(), &pubkey).exists());

        adopt_vrf_state(&imported, &record, directory.path()).unwrap();
        assert!(!awaits_vrf_tree(&pubkey));
        unregister(&pubkey);
    }

    /// An append that fails part-way leaves no fragment ahead of the records
    /// written next: the file is cut back to its last whole record, the
    /// failed leaf is not claimed, and what is claimed afterwards reads back
    /// as itself after a restart.
    #[test]
    fn a_failed_append_is_cut_back_to_the_last_whole_record() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(LEAF_RECORD_FILE);
        let pubkey = BlsPubkey([15; 48]);
        let leaf = |slot| slot_leaf(slot, LEAF_OFFSET_PTC_ATTESTER);
        let size = LEAF_RECORD_SIZE as u64;
        {
            let (mut record, _) = LeafRecord::open(&path, 0).unwrap();
            record.claim(&pubkey, leaf(1), Root::from([1; 32])).unwrap();

            record.fault = Some(AppendFault {
                written: LEAF_RECORD_SIZE / 2,
                cut_back_fails: false,
            });
            assert!(matches!(
                record.claim(&pubkey, leaf(2), Root::from([1; 32])),
                Err(PqSignError::Record(_))
            ));
            assert_eq!(std::fs::metadata(&path).unwrap().len(), size);

            // The leaf was never signed at, so it is free for any root, and
            // the record goes on taking leaves.
            record.claim(&pubkey, leaf(2), Root::from([2; 32])).unwrap();
            record.claim(&pubkey, leaf(3), Root::from([3; 32])).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().len(), 3 * size);
        }
        let (mut record, count) = LeafRecord::open(&path, 0).unwrap();
        assert_eq!(count, 3);
        for (slot, root) in [(1, [1; 32]), (2, [2; 32]), (3, [3; 32])] {
            record.claim(&pubkey, leaf(slot), Root::from(root)).unwrap();
            assert!(matches!(
                record.claim(&pubkey, leaf(slot), Root::from([9; 32])),
                Err(PqSignError::LeafUsed(_))
            ));
        }
    }

    /// A record that takes no more leaves is not one a key can be imported
    /// against: opening it again says so, where it would otherwise answer as
    /// if the key about to be registered could sign.
    #[test]
    fn an_unusable_leaf_record_does_not_open_again() {
        let directory = tempfile::tempdir().unwrap();
        let mut slot = None;
        assert_eq!(open_in(&mut slot, directory.path(), 0).unwrap(), 0);
        let pubkey = BlsPubkey([20; 48]);
        let leaf = |slot| slot_leaf(slot, LEAF_OFFSET_PTC_ATTESTER);
        let record = slot.as_mut().unwrap();
        record.claim(&pubkey, leaf(1), Root::from([1; 32])).unwrap();
        assert_eq!(open_in(&mut slot, directory.path(), 0).unwrap(), 1);

        let record = slot.as_mut().unwrap();
        record.fault = Some(AppendFault {
            written: LEAF_RECORD_SIZE / 2,
            cut_back_fails: true,
        });
        assert!(record.claim(&pubkey, leaf(2), Root::from([1; 32])).is_err());
        let err = open_in(&mut slot, directory.path(), 0).unwrap_err();
        assert!(err.to_string().contains("restart the client"), "got {err}");
        assert!(slot.is_some(), "the record stays, for the leaves it holds");
    }

    /// When the fragment of a failed append cannot be cut off, nothing more
    /// is appended behind it and no new leaf is claimed: records written
    /// after a fragment would read back as other leaves at the next start.
    /// A leaf already on disk still signs its own root, which needs no write,
    /// and a restart recovers the record.
    #[test]
    fn a_fragment_that_cannot_be_cut_off_stops_new_leaves() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(LEAF_RECORD_FILE);
        let pubkey = BlsPubkey([16; 48]);
        let leaf = |slot| slot_leaf(slot, LEAF_OFFSET_PTC_ATTESTER);
        let size = LEAF_RECORD_SIZE as u64;
        {
            let (mut record, _) = LeafRecord::open(&path, 0).unwrap();
            record.claim(&pubkey, leaf(1), Root::from([1; 32])).unwrap();
            record.fault = Some(AppendFault {
                written: LEAF_RECORD_SIZE / 2,
                cut_back_fails: true,
            });
            assert!(matches!(
                record.claim(&pubkey, leaf(2), Root::from([1; 32])),
                Err(PqSignError::Record(_))
            ));
            let torn = size + size / 2;
            assert_eq!(std::fs::metadata(&path).unwrap().len(), torn);

            // No fault is set any more: the refusal is the record's own.
            assert!(matches!(
                record.claim(&pubkey, leaf(3), Root::from([1; 32])),
                Err(PqSignError::Record(_))
            ));
            assert_eq!(std::fs::metadata(&path).unwrap().len(), torn);
            record.claim(&pubkey, leaf(1), Root::from([1; 32])).unwrap();
            assert!(matches!(
                record.claim(&pubkey, leaf(1), Root::from([2; 32])),
                Err(PqSignError::LeafUsed(_))
            ));
        }
        let (mut record, count) = LeafRecord::open(&path, 0).unwrap();
        assert_eq!(count, 1, "the fragment is dropped");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), size);
        record.claim(&pubkey, leaf(3), Root::from([1; 32])).unwrap();
    }

    /// A leaf claimed for one root stays claimed across a reopening of the
    /// record, which drops only the leaves of slots before its window and a
    /// torn trailing record.
    #[test]
    fn the_leaf_record_survives_a_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(LEAF_RECORD_FILE);
        let pubkey = BlsPubkey([14; 48]);
        let recent = slot_leaf(100, LEAF_OFFSET_PTC_ATTESTER);
        let old = slot_leaf(10, LEAF_OFFSET_PTC_ATTESTER);
        let reserved = 7;
        {
            let (mut record, count) = LeafRecord::open(&path, 0).unwrap();
            assert_eq!(count, 0);
            for leaf in [recent, old, reserved] {
                record.claim(&pubkey, leaf, Root::from([1; 32])).unwrap();
            }
            record.claim(&pubkey, recent, Root::from([1; 32])).unwrap();
            assert!(matches!(
                record.claim(&pubkey, recent, Root::from([2; 32])),
                Err(PqSignError::LeafUsed(_))
            ));
        }
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            3 * LEAF_RECORD_SIZE as u64
        );
        // A write torn by a crash: never flushed, never signed.
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(&[9; LEAF_RECORD_SIZE - 1]).unwrap();
        drop(file);

        let (mut record, count) = LeafRecord::open(&path, 50).unwrap();
        assert_eq!(
            count, 2,
            "the old slot's leaf is dropped, the reserved one kept"
        );
        assert!(matches!(
            record.claim(&pubkey, recent, Root::from([2; 32])),
            Err(PqSignError::LeafUsed(_))
        ));
        assert!(matches!(
            record.claim(&pubkey, reserved, Root::from([2; 32])),
            Err(PqSignError::LeafUsed(_))
        ));
        record.claim(&pubkey, old, Root::from([2; 32])).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            3 * LEAF_RECORD_SIZE as u64
        );
        assert_eq!(leaf_slot(attestation_leaf(3)), Some(96));
    }

    #[test]
    fn a_stored_vrf_tree_of_another_seed_or_a_damaged_one_is_not_used() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tree.bin");
        assert!(stored_vrf_tree(&path, [1; 32]).is_none());

        let bytes = stand_in_tree_bytes([1; 32]);
        std::fs::write(&path, &bytes).unwrap();
        assert!(stored_vrf_tree(&path, [1; 32]).is_some());
        assert!(stored_vrf_tree(&path, [2; 32]).is_none());

        let mut damaged = bytes.clone();
        damaged[40_000] ^= 1;
        std::fs::write(&path, &damaged).unwrap();
        assert!(stored_vrf_tree(&path, [1; 32]).is_none());
        std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert!(stored_vrf_tree(&path, [1; 32]).is_none());
    }
}
