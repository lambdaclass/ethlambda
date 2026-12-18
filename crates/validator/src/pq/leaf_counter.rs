//! The durable record of the leaves a leanXMSS key has used: the honest
//! validator guide's `XMSSLeafCounter`, kept so that no leaf ever signs twice.
//!
//! A leanXMSS key signs each message at a one-time leaf. Two different
//! messages at one leaf expose it, and anyone can then forge signatures
//! there. So every signature takes the next leaf from this record, and the
//! record moves past the leaf on disk before the signature exists, after the
//! slashing-protection record has ([`super::keys::reserve_leaves`]): a crash
//! after either write wastes the leaf, never reuses it, and a restart,
//! however quick, starts past it.
//!
//! One file per key under [`LEAF_COUNTER_DIRECTORY`] in the validators
//! directory, named by the key, replaced whole on each write (a temporary,
//! flushed, renamed over the record, then the directory flushed). It holds
//! the key, the range of leaves it was built over, the leaf it started at,
//! the next leaf and a SHA-256 checksum of all of them, so a record of
//! another key or range, or one damaged on disk, is refused rather than read
//! as a lower counter. A record of the first format, which names no starting
//! leaf, is read too: every such record started past its range's first leaf,
//! and its checksum covers the rest.
//!
//! # One owner
//!
//! An open record is owned: an exclusive lock on the key's `.lock` file
//! beside it, which another process meets, and an entry in this process's own
//! table, by the lock file's path and by the key, which a second open here
//! meets even when the lock file was deleted in between, or when the same key
//! is opened from another validators directory. Two counters over one key
//! would each hand out the same leaves. The validators directory's lock (the
//! slashing-protection record's) keeps a second client out as a whole; this
//! one holds for whatever opens a record without it.
//!
//! # A record restored from a copy
//!
//! A record from an old copy reads as whole, and its counter is too low.
//! Nothing in it can tell, so the slashing-protection record keeps each
//! key's next leaf as well, and the two are compared before anything signs
//! ([`super::keys::PqKeyStore::bind_leaf_counters`]).
//!
//! # A missing record
//!
//! It is not an empty one: the key may have signed elsewhere, or the record
//! may have been lost, and starting at the first leaf again would reuse every
//! leaf the key spent. One is created ([`LeafCounter::create`], which never
//! replaces a record, even one another writer puts there meanwhile) only for
//! a key the operator says has never signed and the slashing-protection
//! record does not hold. It starts past the range's first leaf, which
//! eth2-val-tools' registration signs its proof of possession at, or past a
//! later leaf the operator names.
//!
//! # Leaves an import accounts for
//!
//! An EIP-8559 interchange names the leaves a key used under another client.
//! Its import raises the slashing-protection record's watermark, but cannot
//! move this record: that needs the key's range of leaves, which only loading
//! the key gives, and the import runs with the client stopped. So it leaves
//! the first leaf the interchange leaves unused beside the record, in
//! `0x<pubkey>.imported.json` ([`record_imported_leaves`]), with a checksum.
//! The next start moves the record up to it, or starts a missing record
//! there, before comparing the record with its watermark, and then removes
//! it ([`super::keys::PqKeyStore::bind_leaf_counters`]). It only ever raises
//! a record, so one applied twice changes nothing; it is what lets a key that
//! signed elsewhere, and has no record here, start without
//! `--init-slashing-protection`.

use std::collections::HashSet;
use std::fs::File;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use ethlambda_types::beacon::constants::XMSS_PUBLIC_KEY_SIZE;
use ethlambda_types::beacon::primitives::XmssPubkey;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::secure_fs;

/// The directory under the validators directory that holds the records.
pub const LEAF_COUNTER_DIRECTORY: &str = "pq_leaf_counters";

/// Why a key with no record does not sign.
pub const MISSING: &str = "there is no record of the leaves this key has used, so any leaf may \
                           already have signed: restore the record, or, for a key that has never \
                           signed anywhere, start once with --init-slashing-protection";

/// The records open in this process.
#[derive(Debug, Default)]
struct Owned {
    /// By the path of their lock files.
    paths: HashSet<PathBuf>,
    /// By key, whichever directory holds the record.
    keys: HashSet<XmssPubkey>,
}

static OWNED: LazyLock<Mutex<Owned>> = LazyLock::new(Mutex::default);

fn owned() -> MutexGuard<'static, Owned> {
    OWNED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The exclusive right to one key's record, until dropped.
#[derive(Debug)]
struct Ownership {
    path: PathBuf,
    pubkey: XmssPubkey,
    /// Holds the lock. An `Option` so that dropping can release it before
    /// the path leaves [`OWNED`].
    lock: Option<File>,
}

impl Ownership {
    /// Take the record of `pubkey` in `directory`, which must exist.
    fn take(directory: &Path, pubkey: &XmssPubkey) -> Result<Self> {
        // The directory's own path, so two spellings of it name one record.
        let directory = directory.canonicalize().map_err(|source| Error::Io {
            path: directory.display().to_string(),
            source,
        })?;
        let path = directory.join(format!("0x{}.lock", hex::encode(pubkey.0)));
        let refuse = |reason: &str| Error::LeafCounter {
            path: path.display().to_string(),
            reason: reason.to_string(),
        };
        let io = |source| Error::Io {
            path: path.display().to_string(),
            source,
        };
        {
            let mut owned = owned();
            if owned.paths.contains(&path) {
                return Err(refuse(
                    "another signer has this key's leaf record open: two would sign different \
                     messages at the same leaves",
                ));
            }
            if owned.keys.contains(pubkey) {
                return Err(refuse(
                    "another signer in this process has this key's leaf record open, from \
                     another validators directory: two would sign different messages at the \
                     same leaves",
                ));
            }
            owned.paths.insert(path.clone());
            owned.keys.insert(*pubkey);
        }
        // From here on, dropping this gives the path and the key back.
        let mut ownership = Self {
            path: path.clone(),
            pubkey: *pubkey,
            lock: None,
        };
        let file = secure_fs::open_private_lock(&path).map_err(io)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(refuse(
                    "another signer has this key's leaf record open: two would sign different \
                     messages at the same leaves",
                ));
            }
            Err(std::fs::TryLockError::Error(source)) => return Err(io(source)),
        }
        ownership.lock = Some(file);
        Ok(ownership)
    }
}

impl Drop for Ownership {
    fn drop(&mut self) {
        drop(self.lock.take());
        let mut owned = owned();
        owned.paths.remove(&self.path);
        owned.keys.remove(&self.pubkey);
    }
}

/// The record as the file holds it.
#[derive(Debug, Serialize, Deserialize)]
struct Record {
    pubkey: String,
    first_leaf: u32,
    last_leaf: u32,
    /// Absent from a record of the first format: see [`checksum_v1`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    initial_leaf_index: Option<u64>,
    next_leaf_index: u64,
    checksum: String,
}

/// The leaves one key has used.
#[derive(Debug)]
pub struct LeafCounter {
    path: PathBuf,
    pubkey: XmssPubkey,
    leaves: RangeInclusive<u32>,
    /// The next leaf the record started at.
    initial: u64,
    /// The next unused leaf, as the file holds it. Held for a whole
    /// reservation ([`Self::hold`]), file writes included, so two signatures
    /// of one key never take the same leaf.
    next: Mutex<u64>,
    _owner: Ownership,
}

/// One key's record, held for a reservation: nothing else reads or moves its
/// counter until this is dropped.
///
/// Its writes take `&self`, so records of several keys can be written side by
/// side from other threads while the holder keeps every guard; the holder
/// then says which writes landed ([`Self::moved_to`]).
#[derive(Debug)]
pub(crate) struct HeldCounter<'a> {
    counter: &'a LeafCounter,
    next: MutexGuard<'a, u64>,
}

impl HeldCounter<'_> {
    /// The next unused leaf.
    pub(crate) fn next(&self) -> u64 {
        *self.next
    }

    /// Whether every leaf of the key is used: the key must be rotated.
    pub(crate) fn spent(&self) -> bool {
        *self.next >= end_of(&self.counter.leaves)
    }

    /// Record durably that every leaf below `next` is used. Never lowers the
    /// counter, nor moves it past the key's last leaf. Moves nothing in
    /// memory: once it has returned `Ok`, [`Self::moved_to`] does.
    pub(crate) fn write(&self, next: u64) -> Result<()> {
        let counter = self.counter;
        if next < *self.next || next > end_of(&counter.leaves) {
            return Err(Error::LeafCounter {
                path: counter.path.display().to_string(),
                reason: format!(
                    "its next leaf cannot move from {} to {next}: the key is over leaves {}..={}",
                    *self.next,
                    counter.leaves.start(),
                    counter.leaves.end()
                ),
            });
        }
        write(
            &counter.path,
            &counter.pubkey,
            &counter.leaves,
            counter.initial,
            next,
        )
    }

    /// Take `next`, which [`Self::write`] has put on disk, as the counter.
    pub(crate) fn moved_to(&mut self, next: u64) {
        *self.next = (*self.next).max(next);
    }

    /// [`Self::write`], then [`Self::moved_to`].
    pub(crate) fn advance_to(&mut self, next: u64) -> Result<()> {
        self.write(next)?;
        self.moved_to(next);
        Ok(())
    }

    /// Why a spent key signs nothing.
    pub(crate) fn spent_error(&self) -> Error {
        let counter = self.counter;
        Error::LeafCounter {
            path: counter.path.display().to_string(),
            reason: format!(
                "every leaf of the key ({}..={}) is used: the key must be rotated",
                counter.leaves.start(),
                counter.leaves.end()
            ),
        }
    }
}

impl LeafCounter {
    /// Where the record of `pubkey` lives under `validators_dir`.
    pub fn path_for(validators_dir: &Path, pubkey: &XmssPubkey) -> PathBuf {
        validators_dir
            .join(LEAF_COUNTER_DIRECTORY)
            .join(format!("0x{}.json", hex::encode(pubkey.0)))
    }

    /// The record of `pubkey`, a key over `leaves`, owned until dropped, or
    /// `None` when it has none. Refuses one another signer has open, one of
    /// another key or range and a damaged one.
    pub(crate) fn load(
        validators_dir: &Path,
        pubkey: XmssPubkey,
        leaves: RangeInclusive<u32>,
    ) -> Result<Option<Self>> {
        let path = Self::path_for(validators_dir, &pubkey);
        let refuse = |reason: String| Error::LeafCounter {
            path: path.display().to_string(),
            reason,
        };
        if !exists(&path)? {
            return Ok(None);
        }
        // Owned before it is read: read first, it could be moved on by its
        // owner in between.
        let owner = Ownership::take(&validators_dir.join(LEAF_COUNTER_DIRECTORY), &pubkey)?;
        let Checked {
            range,
            initial,
            next,
        } = read_checked(&path, &pubkey)?;
        if range != leaves {
            return Err(refuse(format!(
                "it is the record of the key over leaves {}..={}, the key loaded is over \
                 {}..={}",
                range.start(),
                range.end(),
                leaves.start(),
                leaves.end()
            )));
        }
        check_first_unused(&leaves, initial).map_err(refuse)?;
        if next < initial || next > end_of(&leaves) {
            return Err(refuse(format!(
                "its next leaf {next} is outside the leaves {initial}..={} it may sign at",
                leaves.end()
            )));
        }
        Ok(Some(Self {
            path,
            pubkey,
            leaves,
            initial,
            next: Mutex::new(next),
            _owner: owner,
        }))
    }

    /// A new record for `pubkey`, a key over `leaves` that has never signed,
    /// whose next leaf is `first_unused`, or the one after the range's first
    /// without it: the first is where eth2-val-tools' registration signs its
    /// proof of possession. A key whose proof of possession was signed later,
    /// or that signed under another client, names the leaf past the last it
    /// used.
    ///
    /// Create-only: a key that has a record keeps it, and this is refused,
    /// whoever put the record there and whenever, since the file is linked
    /// in under its name, which fails on a name already taken. Only for a key
    /// known to have signed nothing here; the caller decides that
    /// ([`super::keys::PqKeyStore::bind_leaf_counters`]).
    pub(crate) fn create(
        validators_dir: &Path,
        pubkey: XmssPubkey,
        leaves: RangeInclusive<u32>,
        first_unused: Option<u64>,
    ) -> Result<Self> {
        let path = Self::path_for(validators_dir, &pubkey);
        let refuse = |reason: String| Error::LeafCounter {
            path: path.display().to_string(),
            reason,
        };
        let initial = first_unused.unwrap_or(u64::from(*leaves.start()) + 1);
        check_first_unused(&leaves, initial).map_err(refuse)?;
        let directory = validators_dir.join(LEAF_COUNTER_DIRECTORY);
        // Flushed too: a directory lost to a power failure takes the record
        // with it, and the key could then not start again.
        std::fs::create_dir_all(&directory)
            .and_then(|()| secure_fs::sync_directory(validators_dir))
            .map_err(|source| Error::Io {
                path: directory.display().to_string(),
                source,
            })?;
        let owner = Ownership::take(&directory, &pubkey)?;
        let text = render(&pubkey, &leaves, initial, initial);
        secure_fs::create_private_durably(&path, text).map_err(|err| {
            if err.source.kind() == std::io::ErrorKind::AlreadyExists {
                refuse(
                    "the key already has a leaf record, which a new one would lower: it is never \
                     replaced"
                        .to_string(),
                )
            } else {
                refuse(format!("not written: {err}"))
            }
        })?;
        Ok(Self {
            path,
            pubkey,
            leaves,
            initial,
            next: Mutex::new(initial),
            _owner: owner,
        })
    }

    /// Hold the record for one reservation. Blocks while another holds it;
    /// [`Self::next_leaf_index`] and [`Self::remaining`] wait for it too, so
    /// neither is asked by the holder.
    pub(crate) fn hold(&self) -> HeldCounter<'_> {
        HeldCounter {
            counter: self,
            next: self.next.lock().unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// The next leaf a reservation takes.
    pub fn next_leaf_index(&self) -> u64 {
        self.hold().next()
    }

    /// The next leaf the record started at: as long as
    /// [`Self::next_leaf_index`] is this, the record has handed out none.
    pub fn initial_leaf_index(&self) -> u64 {
        self.initial
    }

    /// How many leaves are left.
    pub fn remaining(&self) -> u64 {
        end_of(&self.leaves).saturating_sub(self.next_leaf_index())
    }

    /// Where the record lives.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Take the next unused leaf in this record alone, as the tests here
    /// exercise it: a signature takes its leaf through
    /// [`super::keys::reserve_leaves`], which moves the slashing-protection
    /// record first.
    #[cfg(test)]
    pub(crate) fn reserve(&self) -> Result<u64> {
        let mut held = self.hold();
        if held.spent() {
            return Err(held.spent_error());
        }
        let leaf = held.next();
        held.advance_to(leaf + 1)?;
        Ok(leaf)
    }
}

/// One past the last of `leaves`: the next leaf of a spent key.
pub(crate) fn end_of(leaves: &RangeInclusive<u32>) -> u64 {
    u64::from(*leaves.end()) + 1
}

/// A record whose checksum and key are as they should be.
struct Checked {
    range: RangeInclusive<u32>,
    initial: u64,
    next: u64,
}

/// Read the record at `path`, refusing one whose checksum does not match
/// its content, or that is another key's.
fn read_checked(path: &Path, pubkey: &XmssPubkey) -> Result<Checked> {
    let refuse = |reason: String| Error::LeafCounter {
        path: path.display().to_string(),
        reason,
    };
    let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })?;
    let record: Record =
        serde_json::from_str(&text).map_err(|err| refuse(format!("unreadable: {err}")))?;
    let range = record.first_leaf..=record.last_leaf;
    let next = record.next_leaf_index;
    let (initial, expected) = match record.initial_leaf_index {
        Some(initial) => (initial, checksum(pubkey, &range, initial, next)),
        None => (
            u64::from(record.first_leaf) + 1,
            checksum_v1(pubkey, &range, next),
        ),
    };
    if record.checksum != expected {
        return Err(refuse(
            "its checksum does not match its content: the record is damaged, and its \
             counter cannot be trusted"
                .to_string(),
        ));
    }
    if record.pubkey != format!("0x{}", hex::encode(pubkey.0)) {
        return Err(refuse(format!("it is the record of {}", record.pubkey)));
    }
    Ok(Checked {
        range,
        initial,
        next,
    })
}

/// The keys with a leaf record under `validators_dir`, by the records'
/// names. Nothing for a directory with none.
pub(crate) fn recorded_keys(validators_dir: &Path) -> Result<Vec<XmssPubkey>> {
    let directory = validators_dir.join(LEAF_COUNTER_DIRECTORY);
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(Error::Io {
                path: directory.display().to_string(),
                source,
            });
        }
    };
    let mut keys = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io {
            path: directory.display().to_string(),
            source,
        })?;
        let name = entry.file_name();
        let key = name
            .to_str()
            .and_then(|name| name.strip_prefix("0x")?.strip_suffix(".json"))
            .and_then(|digits| hex::decode(digits).ok())
            .and_then(|bytes| <[u8; XMSS_PUBLIC_KEY_SIZE]>::try_from(bytes).ok());
        // What an import left (`.imported.json`) and the locks are not
        // records, and do not parse as a key.
        if let Some(key) = key {
            keys.push(XmssPubkey(key));
        }
    }
    keys.sort();
    Ok(keys)
}

/// The next leaf of `pubkey`'s leaf record, checked as [`LeafCounter::load`]
/// checks it against its own range, which the record names: every leaf
/// below it is used. `None` when the key has none.
///
/// Read without taking the record, and without the key, whose range is not
/// known here: for an export, with the validators directory's lock held,
/// which keeps every client off it.
pub(crate) fn recorded_next_leaf(
    validators_dir: &Path,
    pubkey: &XmssPubkey,
) -> Result<Option<u64>> {
    let path = LeafCounter::path_for(validators_dir, pubkey);
    if !exists(&path)? {
        return Ok(None);
    }
    let Checked {
        range,
        initial,
        next,
    } = read_checked(&path, pubkey)?;
    let refuse = |reason: String| Error::LeafCounter {
        path: path.display().to_string(),
        reason,
    };
    check_first_unused(&range, initial).map_err(refuse)?;
    if next < initial || next > end_of(&range) {
        return Err(refuse(format!(
            "its next leaf {next} is outside the leaves {initial}..={} it may sign at",
            range.end()
        )));
    }
    Ok(Some(next))
}

/// The leaves an import accounts for, as the file beside a key's record
/// holds them.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Imported {
    pubkey: String,
    /// The first leaf the import leaves unused: 0 for a key it shows never
    /// signed.
    first_unused_leaf: u64,
    checksum: String,
}

/// Where the leaves an import accounts for are left for `pubkey`'s record.
pub fn imported_path_for(validators_dir: &Path, pubkey: &XmssPubkey) -> PathBuf {
    validators_dir
        .join(LEAF_COUNTER_DIRECTORY)
        .join(format!("0x{}.imported.json", hex::encode(pubkey.0)))
}

/// Leave `first_unused` for `pubkey`'s leaf record, for its next start: an
/// import's account of the leaves the key used, every one below it. Merged
/// by maximum with what an earlier import left, and written durably. See the
/// module documentation.
///
/// For the offline import, with the validators directory's lock held, as it
/// is by whatever opens the slashing-protection record.
pub fn record_imported_leaves(
    validators_dir: &Path,
    pubkey: XmssPubkey,
    first_unused: u64,
) -> Result<()> {
    let path = imported_path_for(validators_dir, &pubkey);
    let kept = imported_leaves(validators_dir, &pubkey)?;
    if kept.is_some_and(|kept| kept >= first_unused) {
        return Ok(());
    }
    let directory = validators_dir.join(LEAF_COUNTER_DIRECTORY);
    std::fs::create_dir_all(&directory)
        .and_then(|()| secure_fs::sync_directory(validators_dir))
        .map_err(|source| Error::Io {
            path: directory.display().to_string(),
            source,
        })?;
    let record = Imported {
        pubkey: format!("0x{}", hex::encode(pubkey.0)),
        first_unused_leaf: first_unused,
        checksum: imported_checksum(&pubkey, first_unused),
    };
    let text = serde_json::to_string(&record).expect("a record serializes");
    secure_fs::write_private_durably(&path, text).map_err(|err| Error::LeafCounter {
        path: path.display().to_string(),
        reason: format!("not written: {err}"),
    })
}

/// The first leaf an import left unused for `pubkey`, if one left any.
/// A file that is not whole, or is another key's, is refused, not read as
/// none: it may be all that shows which leaves the key used.
pub(crate) fn imported_leaves(validators_dir: &Path, pubkey: &XmssPubkey) -> Result<Option<u64>> {
    let path = imported_path_for(validators_dir, pubkey);
    let refuse = |reason: String| Error::LeafCounter {
        path: path.display().to_string(),
        reason,
    };
    if !exists(&path)? {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })?;
    let record: Imported = serde_json::from_str(&text)
        .map_err(|err| refuse(format!("the leaves an import left are unreadable: {err}")))?;
    if record.pubkey != format!("0x{}", hex::encode(pubkey.0))
        || record.checksum != imported_checksum(pubkey, record.first_unused_leaf)
    {
        return Err(refuse(
            "the leaves an import left are damaged or another key's: import the key's history \
             again"
                .to_string(),
        ));
    }
    Ok(Some(record.first_unused_leaf))
}

/// Remove what an import left for `pubkey`, once its leaf record and the
/// watermark are past it.
pub(crate) fn clear_imported_leaves(validators_dir: &Path, pubkey: &XmssPubkey) -> Result<()> {
    let path = imported_path_for(validators_dir, pubkey);
    let io = |source| Error::Io {
        path: path.display().to_string(),
        source,
    };
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(io(source)),
    }
    secure_fs::sync_directory(&validators_dir.join(LEAF_COUNTER_DIRECTORY)).map_err(io)
}

/// SHA-256 of the key and the first unused leaf an import left, as hex.
fn imported_checksum(pubkey: &XmssPubkey, first_unused: u64) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"leanxmss-imported-leaves");
    hasher.update(pubkey.0);
    hasher.update(first_unused.to_le_bytes());
    hex::encode(hasher.finalize())
}

/// Whether a key over `leaves` may start at `first_unused`: past the range's
/// first leaf, which its proof of possession used, and at most one past its
/// last, where nothing is left to sign at.
pub(crate) fn check_first_unused(
    leaves: &RangeInclusive<u32>,
    first_unused: u64,
) -> std::result::Result<(), String> {
    let allowed = u64::from(*leaves.start()) + 1..=end_of(leaves);
    if allowed.contains(&first_unused) {
        return Ok(());
    }
    Err(format!(
        "first unused leaf {first_unused} is not within {}..={}: the key is over leaves \
         {}..={}, and its first is the one its proof of possession was signed at",
        allowed.start(),
        allowed.end(),
        leaves.start(),
        leaves.end()
    ))
}

/// Whether there is a record at `path`, failing closed: only "no such file"
/// is absence. A symlink whose target is missing (a volume not mounted) is
/// there, and reading it then fails.
fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(Error::Io {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// The record's text.
fn render(pubkey: &XmssPubkey, leaves: &RangeInclusive<u32>, initial: u64, next: u64) -> String {
    let record = Record {
        pubkey: format!("0x{}", hex::encode(pubkey.0)),
        first_leaf: *leaves.start(),
        last_leaf: *leaves.end(),
        initial_leaf_index: Some(initial),
        next_leaf_index: next,
        checksum: checksum(pubkey, leaves, initial, next),
    };
    serde_json::to_string(&record).expect("a record serializes")
}

/// Replace the record at `path` durably.
fn write(
    path: &Path,
    pubkey: &XmssPubkey,
    leaves: &RangeInclusive<u32>,
    initial: u64,
    next: u64,
) -> Result<()> {
    let text = render(pubkey, leaves, initial, next);
    secure_fs::write_private_durably(path, text).map_err(|err| Error::LeafCounter {
        path: path.display().to_string(),
        reason: format!("not written: {err}"),
    })
}

/// SHA-256 of the key, the range, the leaf it started at and the next leaf,
/// as hex.
fn checksum(pubkey: &XmssPubkey, leaves: &RangeInclusive<u32>, initial: u64, next: u64) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"leanxmss-leaf-counter");
    hasher.update(pubkey.0);
    hasher.update(leaves.start().to_le_bytes());
    hasher.update(leaves.end().to_le_bytes());
    hasher.update(initial.to_le_bytes());
    hasher.update(next.to_le_bytes());
    hex::encode(hasher.finalize())
}

/// The checksum of a record of the first format, which names no starting
/// leaf: [`checksum`] without it. Every such record was started past its
/// range's first leaf.
fn checksum_v1(pubkey: &XmssPubkey, leaves: &RangeInclusive<u32>, next: u64) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"leanxmss-leaf-counter");
    hasher.update(pubkey.0);
    hasher.update(leaves.start().to_le_bytes());
    hasher.update(leaves.end().to_le_bytes());
    hasher.update(next.to_le_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// A key no other test uses: the table of open records is the process's,
    /// and tests run side by side in one process.
    fn key() -> XmssPubkey {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut bytes = [5; 40];
        bytes[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        XmssPubkey(bytes)
    }

    fn create(dir: &Path, key: XmssPubkey, leaves: RangeInclusive<u32>) -> LeafCounter {
        LeafCounter::create(dir, key, leaves, None).unwrap()
    }

    fn load(
        dir: &Path,
        key: XmssPubkey,
        leaves: RangeInclusive<u32>,
    ) -> Result<Option<LeafCounter>> {
        LeafCounter::load(dir, key, leaves)
    }

    fn reason(result: Result<impl std::fmt::Debug>) -> String {
        match result {
            Err(Error::LeafCounter { reason, .. }) => reason,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_new_record_starts_past_the_first_leaf_and_a_missing_one_is_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let key = key();
        assert!(load(dir.path(), key, 10..=20).unwrap().is_none());
        assert!(!dir.path().join(LEAF_COUNTER_DIRECTORY).exists());
        let counter = create(dir.path(), key, 10..=20);
        assert_eq!(counter.next_leaf_index(), 11);
        assert_eq!(counter.initial_leaf_index(), 11);
        assert!(counter.path().is_file());
    }

    #[test]
    fn a_record_can_start_at_a_later_leaf_within_the_key() {
        for (first_unused, remaining) in [(11, 10), (15, 6), (20, 1), (21, 0)] {
            let dir = tempfile::tempdir().unwrap();
            let key = key();
            let counter =
                LeafCounter::create(dir.path(), key, 10..=20, Some(first_unused)).unwrap();
            assert_eq!(counter.next_leaf_index(), first_unused);
            assert_eq!(counter.remaining(), remaining);
            drop(counter);
            let counter = load(dir.path(), key, 10..=20).unwrap().expect("a record");
            assert_eq!(counter.initial_leaf_index(), first_unused);
            assert_eq!(counter.reserve().is_ok(), remaining > 0);
        }
        // The proof of possession's leaf, one before the key, and one past
        // where a spent key stands.
        for first_unused in [10, 0, 22, u64::MAX] {
            let dir = tempfile::tempdir().unwrap();
            let key = key();
            let refused = reason(LeafCounter::create(
                dir.path(),
                key,
                10..=20,
                Some(first_unused),
            ));
            assert!(refused.contains("proof of possession"), "{refused}");
            assert!(load(dir.path(), key, 10..=20).unwrap().is_none());
        }
    }

    #[test]
    fn a_reserved_leaf_is_never_answered_again_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let key = key();
        let mut seen = Vec::new();
        {
            let counter = create(dir.path(), key, 0..=9);
            seen.push(counter.reserve().unwrap());
            seen.push(counter.reserve().unwrap());
        }
        // A restart reads where the last one stopped.
        let counter = load(dir.path(), key, 0..=9).unwrap().expect("a record");
        assert_eq!(counter.next_leaf_index(), 3);
        while let Ok(leaf) = counter.reserve() {
            seen.push(leaf);
        }
        assert_eq!(seen, (1..=9).collect::<Vec<u64>>());
        assert_eq!(counter.remaining(), 0);

        // Spent: refused now and after a restart.
        assert!(reason(counter.reserve()).contains("rotated"));
        drop(counter);
        let reopened = load(dir.path(), key, 0..=9).unwrap().expect("a record");
        assert!(reopened.reserve().is_err());
    }

    #[test]
    fn concurrent_reservations_take_distinct_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let counter = create(dir.path(), key(), 0..=63);
        let leaves = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        (0..4)
                            .map(|_| counter.reserve().unwrap())
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        let mut sorted = leaves.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 32);
        assert_eq!(counter.next_leaf_index(), 33);
    }

    /// A held record is never lowered nor moved past its last leaf, and a
    /// write that has not landed moves nothing.
    #[test]
    fn a_held_record_only_moves_forward_within_its_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let key = key();
        let counter = create(dir.path(), key, 0..=9);
        let mut held = counter.hold();
        held.advance_to(5).unwrap();
        for refused in [4, 11] {
            assert!(reason(held.write(refused)).contains("cannot move"));
        }
        held.write(10).unwrap();
        assert_eq!(held.next(), 5, "moved only once the holder says so");
        held.moved_to(10);
        assert!(held.spent());
        drop(held);
        drop(counter);
        let reopened = load(dir.path(), key, 0..=9).unwrap().expect("a record");
        assert_eq!(reopened.next_leaf_index(), 10);
    }

    /// Creating never replaces a record, open or not: a second one would
    /// start again at leaves the first handed out.
    #[test]
    fn creating_over_a_record_is_refused_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let key = key();
        let counter = create(dir.path(), key, 0..=9);
        counter.reserve().unwrap();
        let path = counter.path().to_path_buf();
        drop(counter);
        let before = std::fs::read(&path).unwrap();
        let refused = reason(LeafCounter::create(dir.path(), key, 0..=9, None));
        assert!(refused.contains("already has a leaf record"), "{refused}");
        assert_eq!(std::fs::read(&path).unwrap(), before);

        // Nor one that cannot be read: what it counted is unknown, not zero.
        std::fs::write(&path, "{").unwrap();
        assert!(LeafCounter::create(dir.path(), key, 0..=9, None).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{");
        #[cfg(unix)]
        {
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(dir.path().join("unmounted"), &path).unwrap();
            assert!(LeafCounter::create(dir.path(), key, 0..=9, None).is_err());
            assert!(load(dir.path(), key, 0..=9).is_err());
            assert!(
                !dir.path().join("unmounted").exists(),
                "nothing written through it"
            );
        }
    }

    /// One counter per record at a time, whichever way the second is asked
    /// for, and another key's beside it untouched.
    #[test]
    fn a_record_has_one_owner_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let key = key();
        let counter = create(dir.path(), key, 0..=9);
        for refused in [
            reason(load(dir.path(), key, 0..=9)),
            reason(LeafCounter::create(dir.path(), key, 0..=9, None)),
            // Another spelling of the same directory.
            reason(load(&dir.path().join("."), key, 0..=9)),
        ] {
            assert!(refused.contains("another signer"), "{refused}");
        }
        let other = create(dir.path(), self::key(), 0..=9);

        // The table refuses what a deleted lock file no longer can.
        let lock = counter.path().with_extension("lock");
        std::fs::remove_file(&lock).unwrap();
        assert!(reason(load(dir.path(), key, 0..=9)).contains("another signer"));

        drop(counter);
        assert!(load(dir.path(), key, 0..=9).unwrap().is_some());
        drop(other);
    }

    /// One key's records in two validators directories, as a keystore copied
    /// into a second one leaves them: whichever opens first owns the key in
    /// this process, and the other is refused until it is given back.
    #[test]
    fn a_key_is_open_once_whichever_directory_holds_its_record() {
        let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let key = key();
        drop(create(first.path(), key, 0..=9));
        let open = create(second.path(), key, 0..=9);
        for refused in [
            reason(load(first.path(), key, 0..=9)),
            reason(LeafCounter::create(
                tempfile::tempdir().unwrap().path(),
                key,
                0..=9,
                None,
            )),
        ] {
            assert!(
                refused.contains("another validators directory"),
                "{refused}"
            );
        }
        drop(open);
        let open = load(first.path(), key, 0..=9).unwrap().expect("a record");
        assert!(reason(load(second.path(), key, 0..=9)).contains("another signer"));
        drop(open);
        assert!(load(second.path(), key, 0..=9).unwrap().is_some());
    }

    /// What another process meets: the lock on the file, with nothing in this
    /// process's table.
    #[test]
    fn a_lock_held_outside_this_process_is_met_too() {
        let dir = tempfile::tempdir().unwrap();
        let key = key();
        drop(create(dir.path(), key, 0..=9));
        let lock = LeafCounter::path_for(dir.path(), &key).with_extension("lock");
        let elsewhere = File::open(&lock).unwrap();
        elsewhere.try_lock().unwrap();
        assert!(reason(load(dir.path(), key, 0..=9)).contains("another signer"));
        drop(elsewhere);
        // A refusal gives the record back.
        assert!(load(dir.path(), key, 0..=9).unwrap().is_some());
    }

    #[test]
    fn a_record_of_another_key_or_range_or_a_damaged_one_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let key = key();
        create(dir.path(), key, 0..=9).reserve().unwrap();
        let path = LeafCounter::path_for(dir.path(), &key);

        // The same key over another range.
        assert!(reason(load(dir.path(), key, 0..=10)).contains("leaves 0..=9"));

        // Another key's record copied over this one's.
        let other = self::key();
        drop(create(dir.path(), other, 0..=9));
        let original = std::fs::read(&path).unwrap();
        std::fs::copy(LeafCounter::path_for(dir.path(), &other), &path).unwrap();
        assert!(load(dir.path(), key, 0..=9).is_err());
        std::fs::write(&path, &original).unwrap();
        let restored = load(dir.path(), key, 0..=9).unwrap().expect("a record");
        assert_eq!(restored.next_leaf_index(), 2);
        drop(restored);

        // A counter lowered by hand, or text that is not a record.
        let lowered = String::from_utf8(original.clone())
            .unwrap()
            .replace("\"next_leaf_index\":2", "\"next_leaf_index\":1");
        assert_ne!(lowered.as_bytes(), original.as_slice());
        std::fs::write(&path, lowered).unwrap();
        assert!(reason(load(dir.path(), key, 0..=9)).contains("checksum"));
        std::fs::write(&path, "{").unwrap();
        assert!(load(dir.path(), key, 0..=9).is_err());
    }

    /// A record of the first format, as the client wrote it before records
    /// named their starting leaf.
    fn first_format(key: &XmssPubkey, leaves: RangeInclusive<u32>, next: u64) -> String {
        serde_json::json!({
            "pubkey": format!("0x{}", hex::encode(key.0)),
            "first_leaf": leaves.start(),
            "last_leaf": leaves.end(),
            "next_leaf_index": next,
            "checksum": checksum_v1(key, &leaves, next),
        })
        .to_string()
    }

    /// A record of the first format keeps its counter, starts past its
    /// range's first leaf, and is written in the current format by its next
    /// reservation. Its checksum still guards it.
    #[test]
    fn a_record_of_the_first_format_loads_with_its_counter() {
        let dir = tempfile::tempdir().unwrap();
        let key = key();
        let path = LeafCounter::path_for(dir.path(), &key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, first_format(&key, 10..=20, 15)).unwrap();

        let counter = load(dir.path(), key, 10..=20).unwrap().expect("a record");
        assert_eq!(counter.next_leaf_index(), 15);
        assert_eq!(counter.initial_leaf_index(), 11);
        assert_eq!(counter.reserve().unwrap(), 15);
        drop(counter);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"initial_leaf_index\":11"), "{text}");
        let counter = load(dir.path(), key, 10..=20).unwrap().expect("a record");
        assert_eq!(counter.next_leaf_index(), 16);
        assert_eq!(counter.initial_leaf_index(), 11);
        drop(counter);

        // Untouched since it started, then lowered by hand under the first
        // format's checksum of another counter.
        std::fs::write(&path, first_format(&key, 10..=20, 11)).unwrap();
        let counter = load(dir.path(), key, 10..=20).unwrap().expect("a record");
        assert_eq!(counter.next_leaf_index(), counter.initial_leaf_index());
        drop(counter);
        let lowered = first_format(&key, 10..=20, 16)
            .replace("\"next_leaf_index\":16", "\"next_leaf_index\":12");
        std::fs::write(&path, lowered).unwrap();
        assert!(reason(load(dir.path(), key, 10..=20)).contains("checksum"));
        // Below the leaf every record of the format started past.
        std::fs::write(&path, first_format(&key, 10..=20, 10)).unwrap();
        assert!(reason(load(dir.path(), key, 10..=20)).contains("outside the leaves"));
    }
}
