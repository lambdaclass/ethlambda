//! Slashing protection: the durable record of what each validator has signed.
//!
//! # The rule
//!
//! EIP-3076's minimal variant, per validator:
//!
//! - an attestation may be signed only if its target epoch is above the
//!   highest one signed and its source epoch is not below the highest one
//!   signed;
//! - a block may be signed only if its slot is above the highest one signed.
//!
//! That is stricter than the full slashing conditions, which would need the
//! whole signing history to evaluate: with one record per validator it cannot
//! tell "surrounds an attestation from six epochs ago" from "surrounds
//! nothing", and requiring monotonic progress makes the question unnecessary.
//! An honest validator's messages already advance this way. What the
//! strictness costs is a byte-identical re-sign after a crash, which is
//! refused; that is one missed attestation, against a slashing.
//!
//! # Order of operations
//!
//! Check, record durably, then sign. The record reaches the disk before the
//! signature exists, so a signature that escapes is always one the record
//! already accounts for, whether the process then crashes, the duty is
//! abandoned at its deadline, or the beacon node rejects it. A record that
//! cannot be written means nothing is signed.
//!
//! # A leanXMSS key's leaves
//!
//! A leanXMSS key is registered here under its 48-byte request form, and its
//! blocks and attestations are judged as a BLS key's are. The record also
//! holds, under the key's own 40 bytes, the next leaf it has not signed at
//! (the honest validator guide's `XMSSLeafCounter`), whatever the leaf signs:
//! payload votes, envelopes and preferences take leaves too. Every signature
//! moves it past its leaf before the leaf signs, in the transaction that
//! records the block or attestation the leaf signs, one transaction for a
//! whole batch of keys ([`SlashingProtection::record_pq_signatures`]): the
//! two never part, so a crash wastes a leaf rather than reusing one, and a
//! record restored from a copy restores both together.
//!
//! A leanXMSS key's history moves between clients as an EIP-8559 interchange
//! (version 6), never in a version 5 one ([`SlashingProtection::export`]
//! leaves those keys out; [`SlashingProtection::export_leanxmss`] writes
//! them). An import raises the key's next leaf in the transaction that
//! raises its watermarks.
//!
//! # What it guards against
//!
//! - **A restart.** The record outlives the process, in a SQLite database in
//!   the validators directory; see [`database`] for how it is written and why
//!   reading it fails closed. Up to v3.0.0-rc.4 it was a JSON file, which the
//!   first start moves into the database, leaving in its place a marker those
//!   releases refuse (see [`file`]), so a downgrade stops rather than signs
//!   with no record.
//! - **A second process on the same directory.** [`SlashingProtection::open`]
//!   takes an exclusive lock in the validators directory for the life of the
//!   process, so a second validator client pointed at that directory refuses
//!   to start. The lock is per directory, not per key: the same keystore
//!   copied into a second directory gets a second record and a second lock.
//! - **Another chain.** The record names the chain's `genesis_validators_root`
//!   and is refused for any other.
//! - **A backward clock step or a duty schedule replaced mid-epoch**, the two
//!   in-run shapes the in-memory guards this replaces were written for.
//!
//! # What it costs
//!
//! Every write is one commit: a slot's attestation batch is one row in a log
//! naming the validators it raised, a block another, and the leaves leanXMSS
//! keys take one more in the same commit, appended to SQLite's write-ahead
//! log and flushed once, whatever the number of keys, so the cost of a write
//! does not grow with the record. It sits on the signing path, off the
//! executor: milliseconds on a local disk. Every few dozen writes, at the end
//! of a slot (about once an epoch for BLS keys, every few slots for leanXMSS
//! keys, which write for their payload votes, envelopes and preferences too),
//! the logs are folded into the keys' rows and the write-ahead log
//! checkpointed ([`SlashingProtection::compact_if_due`]), which is the one
//! step whose cost grows with the number of keys, and which no signature
//! waits for. On a network volume whose flush takes tens of milliseconds or
//! more, `ethlambda_validator_slashing_protection_write_seconds` is the
//! number to watch, and the directory should be a local disk.
//!
//! It cannot see keys running in another client on another machine: no record
//! kept here can. A key moved here from elsewhere must bring its history with
//! it, which is why a key with no record is refused at startup unless the
//! operator says otherwise. A key registered with no history starts as never
//! having signed: the migration window, where the key may have signed
//! elsewhere a moment ago, is doppelganger protection's to close, not this
//! record's.

pub mod database;
pub mod file;
pub(crate) mod interchange;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ethlambda_types::beacon::containers::shared::AttestationData;
use ethlambda_types::beacon::primitives::{BlsPubkey, Epoch, Root, Slot, XmssPubkey};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::beacon_node::dto::encode_hex;
use crate::error::{Error, Result};

/// The handle the duty services and the keymanager share.
///
/// A `std::sync::Mutex`: every critical section is a lookup, an insert and, on
/// a change, a database write, with no `.await` inside. Async callers go through
/// [`blocking`], so neither the write nor waiting for another holder's write
/// holds up the executor.
///
/// It also carries the signal that the record has become unusable. A panic
/// while the lock is held poisons it for the life of the process, since
/// nothing here recovers a record a panic may have left half-updated in
/// memory: from then on no attestation and no block can be signed. The
/// remedy is a restart, which reads the record back from disk, where every
/// write either committed whole or left it alone. [`blocking`] raises the
/// signal from the access that poisons the lock, or first finds it poisoned,
/// and [`crate::run`] stops the client on it, for its supervisor to restart.
#[derive(Clone)]
pub struct SharedProtection {
    record: Arc<Mutex<SlashingProtection>>,
    unusable: CancellationToken,
    /// The record's own, shared so it is read without the mutex.
    outcomes: Arc<Outcomes>,
}

impl SharedProtection {
    pub fn new(protection: SlashingProtection) -> Self {
        Self {
            outcomes: protection.outcomes.clone(),
            record: Arc::new(Mutex::new(protection)),
            unusable: CancellationToken::new(),
        }
    }

    /// Whether the record's last write succeeded and the last access through
    /// [`blocking`] reached it within [`RECORD_WAIT`]: what `/health` reports
    /// as `slashing_protection.last_write_ok`. A failed write keeps it false
    /// until a later write succeeds, whatever is read in between.
    ///
    /// Never waits on the record's lock, which a stuck write may be holding.
    pub fn last_write_ok(&self) -> bool {
        self.outcomes.last_write_ok()
    }

    /// Lock the record on the calling thread, waiting out any other holder.
    /// For synchronous callers; an async one goes through [`blocking`].
    pub fn lock(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, SlashingProtection>> {
        self.record.lock()
    }

    /// Resolves once the record is unusable, and never on a healthy one.
    pub async fn unusable(&self) {
        self.unusable.cancelled().await;
    }
}

/// How long [`blocking`] waits for the record before refusing, and how often
/// it looks. A flush takes milliseconds on a healthy disk; a quarter of a
/// 12-second slot is what a slow one gets.
const RECORD_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
const RECORD_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// How the record's last write and last wait for it went, for
/// [`SharedProtection::last_write_ok`]. Two flags, not one: an access that
/// reaches the record clears the wait's, and only a write that succeeds
/// clears the write's, so a read in between never hides a failed write.
#[derive(Debug, Default)]
struct Outcomes {
    /// The last write of the record failed, whatever reached the disk.
    write_failed: AtomicBool,
    /// The last access through [`blocking`] gave up after [`RECORD_WAIT`].
    wait_timed_out: AtomicBool,
}

impl Outcomes {
    fn last_write_ok(&self) -> bool {
        !self.write_failed.load(Ordering::Relaxed) && !self.wait_timed_out.load(Ordering::Relaxed)
    }
}

/// Run `operation` on the record on tokio's blocking pool, and wait for it.
///
/// Every async caller goes through here, including ones that only read: the
/// mutex can be held by another caller's write and its flush, or by a fold
/// of the logs, and waiting for it on an executor thread would stall
/// whatever else that thread runs.
///
/// The operation's own error comes back as it is, so a caller can still tell
/// a write that failed (`Error::Io`, a disk to look at) from a record that
/// could not be reached at all (`Error::SlashingProtectionUnusable`): the
/// lock is poisoned, because an operation panicked while holding it. The call
/// whose own operation panicked sees that as the blocking task's `JoinError`
/// and is told the panic was its own; every later call is told an earlier
/// access panicked. Either way the access raises the handle's signal (see
/// [`SharedProtection`]), from the blocking task rather than from the caller,
/// who may be gone by then.
///
/// The operation runs to completion even if the caller is dropped, as a duty
/// abandoned at its deadline is: that is safe, since a record written for a
/// message that is then never signed only costs that message.
///
/// A caller that finds the record held for [`RECORD_WAIT`] is refused, and
/// the duty is not retried within the slot: the holder is a flush still
/// running, and a retry would wait on that same flush. Nothing was recorded
/// for the refused duty, so the next slot's are unaffected; the write itself
/// is not bounded, since a flush cannot be interrupted, only outwaited.
pub async fn blocking<T: Send + 'static>(
    protection: &SharedProtection,
    operation: impl FnOnce(&mut SlashingProtection) -> Result<T> + Send + 'static,
) -> Result<T> {
    let SharedProtection {
        record,
        unusable,
        outcomes,
    } = protection.clone();
    tokio::task::spawn_blocking(move || {
        // Declared before the guard, so on a panic in `operation` it drops
        // after the guard has poisoned the lock: nobody is told the record is
        // unusable before it is.
        let _signal = SignalIfPanicking(&unusable);
        // A bounded wait rather than `lock()`: a write normally holds the
        // record for milliseconds, so a wait this long means a flush is
        // stuck, and refusing then keeps a stuck disk from piling up one
        // blocking task per slot until the pool is full. Nothing is signed
        // on a refusal.
        let deadline = std::time::Instant::now() + RECORD_WAIT;
        let mut protection = loop {
            match record.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    unusable.cancel();
                    return Err(poisoned_earlier());
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        outcomes.wait_timed_out.store(true, Ordering::Relaxed);
                        return Err(Error::SlashingProtectionUnusable {
                            reason: format!(
                                "the record has been held by other accesses for {} s: a write \
                                 may be stuck, or the keymanager may be busy",
                                RECORD_WAIT.as_secs()
                            ),
                        });
                    }
                    std::thread::sleep(RECORD_POLL);
                }
            }
        };
        outcomes.wait_timed_out.store(false, Ordering::Relaxed);
        operation(&mut protection)
    })
    .await
    .map_err(|err| {
        let reason = if err.is_panic() {
            // This call's own operation panicked, and it held the record when
            // it did: nothing else in the task can panic. Said as this
            // access's failure, since "an earlier access" would send whoever
            // reads it looking for another event. The panic's message and
            // location are what the panic hook printed, so they are not
            // repeated here.
            "this access panicked while holding the record, so no attestation or block is signed \
             until the validator client is restarted; the panic is reported just before this"
                .to_string()
        } else {
            format!("the record could not be consulted: {err}")
        };
        Error::SlashingProtectionUnusable { reason }
    })?
}

/// Raises the record's signal when dropped by a panic unwinding past it.
struct SignalIfPanicking<'a>(&'a CancellationToken);

impl Drop for SignalIfPanicking<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.cancel();
        }
    }
}

/// What a caller is told when it finds the record's lock already poisoned.
fn poisoned_earlier() -> Error {
    Error::SlashingProtectionUnusable {
        reason: "an earlier access panicked while holding the record, so no attestation or block \
                 is signed until the validator client is restarted"
            .to_string(),
    }
}

/// Whether an attestation's source epoch is at or past its target, which is
/// never valid outside genesis: with unsigned epochs, `(0, 0)` is the only
/// such pair that is. One predicate for the three places that refuse it,
/// the attestation-data check, the record and the file reader, so they
/// cannot drift.
pub(crate) fn is_impossible_source(source: Epoch, target: Epoch) -> bool {
    source >= target && source != 0
}

/// The highest source and target epoch signed for one validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Signed {
    source: Epoch,
    target: Epoch,
}

impl Signed {
    /// Each epoch's maximum, so that merging two records never lowers either
    /// bar.
    fn max_with(self, other: Signed) -> Signed {
        Signed {
            source: self.source.max(other.source),
            target: self.target.max(other.target),
        }
    }
}

/// An export of every leanXMSS key
/// ([`SlashingProtection::export_all_leanxmss`]).
#[derive(Debug, Default)]
pub struct LeanxmssExport {
    /// The EIP-8559 interchange.
    pub interchange: String,
    /// The keys it holds.
    pub exported: Vec<XmssPubkey>,
    /// The keys it leaves out: the record does not show which leaves they
    /// used.
    pub left_out: Vec<XmssPubkey>,
    /// The keys it holds from their leaves alone: no block or attestation,
    /// since the record holds no history of them.
    pub without_history: Vec<XmssPubkey>,
}

/// A leanXMSS key's record as an export gives it.
struct LeanxmssHistory {
    record: Record,
    /// The next leaf it has not signed at, when the record holds it.
    next_leaf: Option<u64>,
    /// Whether the record holds its leaves and no history.
    leaves_only: bool,
}

fn export_refused(reason: String) -> Error {
    Error::SlashingProtection {
        path: "interchange".to_string(),
        reason,
    }
}

/// An interchange (EIP-3076 version 5, or EIP-8559 version 6) parsed once,
/// for [`SlashingProtection::absorb`]: the chain it names, each validator's
/// watermarks, reduced as [`SlashingProtection::import`] describes, and the
/// leaves it accounts for.
#[derive(Debug, Clone)]
pub struct StagedHistory {
    root: Root,
    entries: Vec<(BlsPubkey, Record)>,
    leaves: BTreeMap<XmssPubkey, u64>,
}

impl StagedHistory {
    /// The chain the interchange names: what a record created for it must
    /// belong to.
    pub fn root(&self) -> Root {
        self.root
    }

    /// Whether it holds the history of a leanXMSS key: an EIP-8559
    /// interchange, or a version 5 one this client exported before it. The
    /// keymanager, which loads no leanXMSS key, refuses one; the offline
    /// import takes it.
    pub fn names_leanxmss_keys(&self) -> bool {
        self.entries
            .iter()
            .any(|(pubkey, _)| !XmssPubkey::is_legacy_request_key(pubkey))
    }
}

/// What [`SlashingProtection::absorb`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Absorbed {
    /// How many distinct validators the history named.
    pub named: usize,
    /// How many keys were newly registered as never having signed.
    pub registered: usize,
    /// The validators that already had a record and whose watermarks the
    /// history raised: a caller running some of them can say so.
    pub raised: Vec<BlsPubkey>,
}

/// What one validator has signed: its watermarks.
///
/// `None` is "never signed", kept distinct from zero so that slot 0 and epoch
/// 0 stay signable once and only once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Record {
    block_slot: Option<Slot>,
    attestation: Option<Signed>,
}

impl Record {
    /// Whether it holds a block or an attestation.
    fn has_history(&self) -> bool {
        self.block_slot.is_some() || self.attestation.is_some()
    }

    fn check_block(&self, slot: Slot) -> std::result::Result<(), Refusal> {
        match self.block_slot {
            Some(signed) if slot <= signed => Err(Refusal::SlotNotAdvanced {
                signed,
                proposed: slot,
            }),
            _ => Ok(()),
        }
    }

    fn check_attestation(&self, data: &AttestationData) -> std::result::Result<(), Refusal> {
        let (source, target) = (data.source.epoch, data.target.epoch);
        // `validate_attestation_data` refuses the shape before it reaches the
        // record; this is the record defending itself, since recording such a
        // pair would refuse every honest attestation after it.
        if is_impossible_source(source, target) {
            return Err(Refusal::SourceAfterTarget { source, target });
        }
        let Some(signed) = self.attestation else {
            return Ok(());
        };
        if target <= signed.target {
            return Err(Refusal::TargetNotAdvanced {
                signed: signed.target,
                proposed: target,
            });
        }
        if source < signed.source {
            return Err(Refusal::SourceRegressed {
                signed: signed.source,
                proposed: source,
            });
        }
        Ok(())
    }

    fn with_block(self, slot: Slot) -> Record {
        Record {
            block_slot: Some(self.block_slot.map_or(slot, |signed| signed.max(slot))),
            ..self
        }
    }

    /// Both records' maxima: what an import leaves when it meets an existing
    /// record. Never less strict than either.
    fn merged(self, other: Record) -> Record {
        Record {
            block_slot: self.block_slot.max(other.block_slot),
            attestation: match (self.attestation, other.attestation) {
                (Some(ours), Some(theirs)) => Some(ours.max_with(theirs)),
                (ours, theirs) => ours.or(theirs),
            },
        }
    }

    fn with_attestation(self, data: &AttestationData) -> Record {
        let next = Signed {
            source: data.source.epoch,
            target: data.target.epoch,
        };
        Record {
            attestation: Some(
                self.attestation
                    .map_or(next, |signed| signed.max_with(next)),
            ),
            ..self
        }
    }
}

/// Rows of the record: validators' watermarks, and leanXMSS keys' next
/// unused leaves. What one write changes, or what the database holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Rows {
    pub(crate) records: HashMap<BlsPubkey, Record>,
    pub(crate) leaves: HashMap<XmssPubkey, u64>,
}

impl Rows {
    fn is_empty(&self) -> bool {
        self.records.is_empty() && self.leaves.is_empty()
    }

    /// Whether every record's attestation watermarks are exactly `source` and
    /// `target`: what one `attestation_log` row says of each of them.
    fn attest_to(&self, source: Epoch, target: Epoch) -> bool {
        let pair = Some(Signed { source, target });
        self.records
            .values()
            .all(|record| record.attestation == pair)
    }

    /// Take `changes` in, each replacing its key's row or adding one.
    fn extend(&mut self, changes: Rows) {
        self.records.extend(changes.records);
        self.leaves.extend(changes.leaves);
    }

    /// Raise `key`'s next leaf to `next`, never lowering it. Whether it
    /// rose.
    fn raise_leaf(&mut self, key: XmssPubkey, next: u64) -> bool {
        let current = self.leaves.get(&key).copied();
        if current.is_some_and(|current| current >= next) {
            return false;
        }
        self.leaves.insert(key, next);
        true
    }
}

impl From<HashMap<BlsPubkey, Record>> for Rows {
    fn from(records: HashMap<BlsPubkey, Record>) -> Self {
        Self {
            records,
            leaves: HashMap::new(),
        }
    }
}

/// What a leanXMSS signature is, for the record: a block or an attestation is
/// judged and recorded as a BLS key's would be, and every signature moves the
/// key's next leaf past its own ([`SlashingProtection::record_pq_signatures`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqSigning {
    /// A block at this slot.
    Block(Slot),
    /// An attestation over this data.
    Attestation(AttestationData),
    /// A payload vote, a payload envelope or a proposer preference: nothing
    /// the slashing conditions cover, only its leaf.
    Unslashable,
}

/// Why a message was refused.
///
/// Carried out to the caller so the log says which rule fired: a repeated
/// target usually means the clock moved or a schedule was replaced, while a
/// regressed source or an unregistered key means something stranger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The key has no record, so nothing is known about what it signed.
    ///
    /// Not reachable through ordinary operation: startup refuses a key with no
    /// record, and the keymanager registers a key before loading it. Refused
    /// rather than signed if it is ever reached, since signing with no record
    /// is exactly what this module exists to prevent.
    Unregistered,
    /// The attestation's target epoch is at or below one already signed.
    ///
    /// The double-vote shape. Equality is refused as well as regression: the
    /// same target signed twice is a double vote unless the two attestations
    /// are byte-identical, and the record deliberately does not keep enough to
    /// tell those apart.
    TargetNotAdvanced { signed: Epoch, proposed: Epoch },
    /// The attestation's source epoch is below one already signed.
    ///
    /// The surround shape: a lower source with a higher target surrounds the
    /// earlier attestation.
    SourceRegressed { signed: Epoch, proposed: Epoch },
    /// The attestation's source epoch is after its own target epoch. Never
    /// valid, and never produced by an honest beacon node.
    SourceAfterTarget { source: Epoch, target: Epoch },
    /// The block's slot is at or below one already signed.
    ///
    /// Equality is refused for the reason it is for an attestation's target,
    /// and it would not help to allow it: a block re-produced for the same
    /// slot is almost never identical, since the beacon node packs whatever
    /// attestations have arrived since.
    SlotNotAdvanced { signed: Slot, proposed: Slot },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unregistered => write!(f, "the validator has no slashing-protection record"),
            Self::TargetNotAdvanced { signed, proposed } => write!(
                f,
                "target epoch {proposed} does not advance past {signed}, already signed"
            ),
            Self::SourceRegressed { signed, proposed } => write!(
                f,
                "source epoch {proposed} is below {signed}, already signed"
            ),
            Self::SourceAfterTarget { source, target } => {
                write!(
                    f,
                    "source epoch {source} is at or after target epoch {target}"
                )
            }
            Self::SlotNotAdvanced { signed, proposed } => write!(
                f,
                "slot {proposed} does not advance past {signed}, already signed"
            ),
        }
    }
}

/// Where the record lives, and the lock that keeps it to this process.
#[derive(Debug)]
struct Storage {
    /// The database's path, whether or not it exists yet.
    path: PathBuf,
    /// The marker's path: where the record was kept up to v3.0.0-rc.4.
    marker: PathBuf,
    /// `None` until the first write, for an offline open that found no
    /// database: an open that changes nothing creates nothing. `None` again
    /// once closed.
    database: Option<database::Database>,
    /// Validators whose record in memory the database does not hold yet,
    /// because an earlier release's record raised or added it at open:
    /// written with the next change, and at once by [`SlashingProtection::open`].
    unsaved: HashSet<BlsPubkey>,
    /// Whether the marker is still to be written, which the next write does
    /// once the database holds everything.
    marker_due: bool,
    /// Whether the record has been closed: every later write is refused.
    closed: bool,
    /// Held, never read: dropping it releases the lock. Declared after
    /// `database`, so the database is closed before the lock is released.
    _lock: std::fs::File,
}

/// A write that failed, and whether what it was writing reached the
/// database anyway: when only the marker, or only the directory's flush
/// after the database was created, failed.
struct Unwritten {
    err: Error,
    on_disk: bool,
}

/// What a write records, which decides how it is written: what a signature
/// records as log rows, anything else as rows written whole.
#[derive(Debug, Clone, Copy)]
enum Change {
    /// Every record raises a validator's attestation watermarks to exactly
    /// this pair, as an accepted attestation does.
    Attestations { source: Epoch, target: Epoch },
    /// The one record raises a validator's block watermark to exactly this
    /// slot.
    Block { slot: Slot },
    /// [`Self::Attestations`] by leanXMSS keys, and the leaves they sign at.
    PqAttestations { source: Epoch, target: Epoch },
    /// [`Self::Block`] by a leanXMSS key, and the leaf it signs at.
    PqBlock { slot: Slot },
    /// The leaves leanXMSS keys sign anything else at, and no record.
    PqLeaves,
    /// Registrations, imports, and leaves started or raised: rows written
    /// whole.
    Rows,
}

impl Storage {
    /// Write `changes`, and every validator still unsaved, into the database
    /// in one transaction, creating the database with all of `rows` and
    /// `changes` if there is none yet; then the marker, if it is due.
    ///
    /// What the running client signs is logged: an attestation batch or a
    /// block is one log row, and the leaves leanXMSS keys sign at one more in
    /// the same transaction. Everything else, and every write without the
    /// client running, writes the keys' rows themselves.
    fn write(
        &mut self,
        root: Root,
        rows: &Rows,
        changes: &Rows,
        change: Change,
    ) -> std::result::Result<(), Unwritten> {
        let unwritten = |err| Unwritten {
            err,
            on_disk: false,
        };
        if self.closed {
            return Err(unwritten(self.closed_error()));
        }
        let unchanged = |pubkey: &&BlsPubkey| !changes.records.contains_key(*pubkey);
        if self.database.is_none() {
            // Never over a database already there: one that could not be
            // reopened leaves `None` behind, and creating would replace it.
            if file::exists(&self.path).map_err(unwritten)? {
                return Err(unwritten(Error::SlashingProtection {
                    path: self.path.display().to_string(),
                    reason: "it is not open: an earlier write could not reopen it".to_string(),
                }));
            }
            let records = rows
                .records
                .iter()
                .filter(|(pubkey, _)| unchanged(pubkey))
                .chain(&changes.records);
            let leaves = rows
                .leaves
                .iter()
                .filter(|(pubkey, _)| !changes.leaves.contains_key(*pubkey))
                .chain(&changes.leaves);
            let mut database = database::Database::create(&self.path, root, records, leaves)
                .map_err(|err| Unwritten {
                    on_disk: matches!(err, Error::Unflushed { .. }),
                    err,
                })?;
            // Everything is on disk from here, whatever fails next.
            database
                .prepare_rollback(rows)
                .map_err(|err| Unwritten { err, on_disk: true })?;
            self.database = Some(database);
        } else {
            if self
                .database
                .as_ref()
                .is_some_and(|database| !database.is_writable())
            {
                let read_only = self.database.take().expect("checked above");
                let mut database = read_only.reopen_writable().map_err(unwritten)?;
                database.prepare_rollback(rows).map_err(unwritten)?;
                self.database = Some(database);
            }
            let database = self.database.as_mut().expect("checked above");
            let logged = database.is_wal() && self.unsaved.is_empty() && database.knows(changes);
            let written = match change {
                Change::Attestations { source, target } if logged => {
                    debug_assert!(changes.attest_to(source, target));
                    debug_assert!(changes.leaves.is_empty());
                    database.write_attestations(source, target, changes.records.keys())
                }
                Change::PqAttestations { source, target } if logged => {
                    debug_assert!(changes.attest_to(source, target));
                    let pubkeys = changes.records.keys();
                    database.write_pq_attestations(source, target, pubkeys, &changes.leaves)
                }
                Change::Block { slot } if logged && changes.records.len() == 1 => {
                    let (pubkey, record) = changes.records.iter().next().expect("one record");
                    debug_assert_eq!(record.block_slot, Some(slot));
                    debug_assert!(changes.leaves.is_empty());
                    database.write_block(pubkey, slot)
                }
                Change::PqBlock { slot } if logged && changes.records.len() == 1 => {
                    let (pubkey, record) = changes.records.iter().next().expect("one record");
                    debug_assert_eq!(record.block_slot, Some(slot));
                    database.write_pq_block(pubkey, slot, &changes.leaves)
                }
                Change::PqLeaves if logged && changes.records.is_empty() => {
                    database.write_leaves(&changes.leaves)
                }
                _ => {
                    let unsaved = self
                        .unsaved
                        .iter()
                        .filter(unchanged)
                        .filter_map(|pubkey| rows.records.get_key_value(pubkey));
                    database.write_rows(unsaved.chain(&changes.records), &changes.leaves)
                }
            };
            written.map_err(unwritten)?;
        }
        self.unsaved.clear();
        self.write_marker(root)
            .map_err(|err| Unwritten { err, on_disk: true })
    }

    /// Fold what was written since the last fold, if `due` says so of how
    /// much that is.
    fn compact(&mut self, rows: &Rows, due: impl FnOnce(usize) -> bool) -> Result<bool> {
        match &mut self.database {
            Some(database) if due(database.pending_writes()) => database.compact(rows),
            _ => Ok(false),
        }
    }

    /// Close the database, leaving it a single file when that succeeds (see
    /// [`database::Database::close_cleanly`]). Every later write is refused.
    fn close(&mut self, rows: &Rows) -> Result<()> {
        self.closed = true;
        match self.database.take() {
            Some(database) => database.close_cleanly(rows),
            None => Ok(()),
        }
    }

    fn closed_error(&self) -> Error {
        Error::SlashingProtection {
            path: self.path.display().to_string(),
            reason: "the record is closed, as the validator client is stopping; nothing more is \
                     recorded or signed"
                .to_string(),
        }
    }

    /// Write the marker if it is due.
    fn write_marker(&mut self, root: Root) -> Result<()> {
        if self.marker_due {
            file::write_marker(&self.marker, root)?;
            self.marker_due = false;
        }
        Ok(())
    }
}

/// What an open finds in the validators directory, before anything is
/// written: the database, the marker or the record an earlier release kept
/// where the marker goes, and the records they hold between them.
struct Found {
    path: PathBuf,
    marker: PathBuf,
    database: Option<database::Database>,
    /// The chain the directory's record is for, when it has one.
    root: Option<Root>,
    rows: Rows,
    unsaved: HashSet<BlsPubkey>,
    marker_due: bool,
    /// How many validators an earlier release's record named, when there is
    /// one still to be moved into the database.
    moving: Option<usize>,
}

impl Found {
    /// Read what `validators_dir` holds, refusing any state that is not a
    /// record, or not one chain's.
    ///
    /// An earlier release's record is merged into the database's by taking
    /// each watermark's maximum: it is the whole record when the database does
    /// not exist yet, and what a move cut short by a crash left behind when it
    /// does, which the merge finishes without lowering anything.
    ///
    /// `writable` opens the database to be written, as the running client
    /// does; otherwise it is opened to be read, writing nothing.
    fn read(validators_dir: &Path, writable: bool) -> Result<Self> {
        let path = validators_dir.join(database::FILE_NAME);
        let marker = validators_dir.join(file::MARKER_NAME);
        let top = match file::exists(&marker)? {
            true => Some(file::read_top_level(&marker)?),
            false => None,
        };
        let (database, mut root, mut rows) = match file::exists(&path)? {
            true => {
                let (database, root, rows) = match writable {
                    true => database::Database::open_writable(&path)?,
                    false => database::Database::open_read_only(&path)?,
                };
                (Some(database), Some(root), rows)
            }
            false => (None, None, Rows::default()),
        };
        let one_chain = |root: Option<Root>, other: Root| match root {
            Some(root) if root != other => Err(Error::SlashingProtection {
                path: marker.display().to_string(),
                reason: format!(
                    "it names genesis_validators_root {}, but {} is for {}; one directory \
                     holds one chain's record",
                    encode_hex(&other.0),
                    path.display(),
                    encode_hex(&root.0)
                ),
            }),
            _ => Ok(()),
        };

        let mut unsaved = HashSet::new();
        let mut moving = None;
        let marker_due = match top {
            Some(file::TopLevel::Marker(marker_root)) => {
                if database.is_none() {
                    return Err(Error::SlashingProtection {
                        path: path.display().to_string(),
                        reason: format!(
                            "missing, though {} says the record was moved into it; restore \
                             it from a backup, or import the validators' history",
                            marker.display()
                        ),
                    });
                }
                one_chain(root, marker_root)?;
                false
            }
            Some(file::TopLevel::Record(earlier_root, earlier)) => {
                one_chain(root, earlier_root)?;
                root = Some(earlier_root);
                moving = Some(earlier.len());
                for (pubkey, record) in earlier {
                    let current = rows.records.get(&pubkey).copied();
                    let merged = current.unwrap_or_default().merged(record);
                    if current != Some(merged) {
                        rows.records.insert(pubkey, merged);
                        unsaved.insert(pubkey);
                    }
                }
                true
            }
            None => true,
        };
        Ok(Self {
            path,
            marker,
            database,
            root,
            rows,
            unsaved,
            marker_due,
            moving,
        })
    }
}

/// Every registered validator's watermarks, and where they are kept.
///
/// Not `Clone`: one per process is the point. A copy would be a second opinion
/// about what has been signed, which is worse than none.
#[derive(Debug)]
pub struct SlashingProtection {
    genesis_validators_root: Root,
    /// Every validator's watermarks, and each leanXMSS key's next unused
    /// leaf, by its 40 bytes.
    rows: Rows,
    /// `None` only for [`Self::in_memory`].
    storage: Option<Storage>,
    /// Written by [`Self::commit`], read through [`SharedProtection`].
    outcomes: Arc<Outcomes>,
}

impl SlashingProtection {
    /// Open the record in `validators_dir` for the chain named by
    /// `genesis_validators_root`, and hold its lock until the returned record is
    /// dropped.
    ///
    /// Every key in `keys` must already have a record. A key without one is
    /// refused unless `init` is set, in which case it is registered as never
    /// having signed: the operator's statement that this key has signed
    /// nothing the record should know about. A missing file is created only
    /// on the same terms, or when there are no keys at all.
    pub fn open(
        validators_dir: &Path,
        genesis_validators_root: Root,
        keys: &[BlsPubkey],
        init: bool,
    ) -> Result<Self> {
        let lock = Self::lock(validators_dir)?;
        Self::open_locked(lock, validators_dir, genesis_validators_root, keys, init)
    }

    /// Take the directory's exclusive lock ahead of [`Self::open_locked`], so
    /// it can be held from before the keys are loaded: taken only at `open`,
    /// a second process could load a key, wait for the first to delete it and
    /// exit, then take the lock and sign with a key the file no longer lists.
    pub fn lock(validators_dir: &Path) -> Result<std::fs::File> {
        file::lock(validators_dir)
    }

    /// [`Self::open`] with the lock already held, from [`Self::lock`].
    pub fn open_locked(
        lock: std::fs::File,
        validators_dir: &Path,
        genesis_validators_root: Root,
        keys: &[BlsPubkey],
        init: bool,
    ) -> Result<Self> {
        let found = Found::read(validators_dir, true)?;
        let shown = found.path.display().to_string();
        let refused = |reason: String| Error::SlashingProtection {
            path: shown.clone(),
            reason,
        };
        if let Some(stored_root) = found.root
            && stored_root != genesis_validators_root
        {
            return Err(refused(format!(
                "the record is for genesis_validators_root {}, but the beacon node is on {}; \
                 these keys' history belongs to another chain",
                encode_hex(&stored_root.0),
                encode_hex(&genesis_validators_root.0)
            )));
        }
        let Found {
            path,
            marker,
            database,
            mut rows,
            mut unsaved,
            marker_due,
            moving,
            ..
        } = found;

        let missing: Vec<BlsPubkey> = keys
            .iter()
            .filter(|key| !rows.records.contains_key(*key))
            .copied()
            .collect();
        if !missing.is_empty() && !init {
            let first = encode_hex(&missing[0].0);
            return Err(refused(format!(
                "{} validator key(s) have no slashing-protection record (first: {first}). \
                 Start once with --init-slashing-protection only once they have signed \
                 nothing anywhere for at least two epochs: stop the client that last ran \
                 them and wait. That rules out a double vote, not a surround of an older \
                 vote, so a key with a history should bring it instead: export it from the \
                 client that ran the key and load it with `ethlambda slashing-protection \
                 import`",
                missing.len()
            )));
        }
        for key in &missing {
            debug!(
                pubkey = %encode_hex(&key.0),
                "Registering a validator with no slashing-protection history"
            );
            rows.records.insert(*key, Record::default());
            unsaved.insert(*key);
        }
        if !missing.is_empty() {
            warn!(
                registered = missing.len(),
                "Registered validators with no slashing-protection history \
                 (--init-slashing-protection); each starts as never having signed"
            );
        }
        if init && missing.is_empty() && !keys.is_empty() {
            warn!(
                "--init-slashing-protection is set but every key already has a record; remove \
                 the flag, or a keystore copied into the directory later is registered with no \
                 history without anyone noticing"
            );
        }

        let mut storage = Storage {
            path,
            marker,
            database,
            unsaved,
            marker_due,
            closed: false,
            _lock: lock,
        };
        // Written once whatever its state, as a probe: a record that cannot
        // be written, or a filesystem that refuses to flush a directory (some
        // FUSE, CIFS and overlay mounts answer EINVAL), would otherwise fail
        // every slot's write, with the records advancing in memory and
        // nothing ever signed, and nothing at startup to say why. Here it is
        // a startup error naming the path. The same write brings in what the
        // earlier release's record or `init` added, folds whatever a crash
        // left in the logs, and puts the record in WAL mode for the run.
        match &mut storage.database {
            Some(database) => {
                let unsaved = storage
                    .unsaved
                    .iter()
                    .filter_map(|pubkey| rows.records.get_key_value(pubkey));
                database.activate(unsaved, &rows)?;
            }
            None => {
                let created = database::Database::create(
                    &storage.path,
                    genesis_validators_root,
                    &rows.records,
                    &rows.leaves,
                )?;
                storage
                    .database
                    .insert(created)
                    .activate(std::iter::empty(), &rows)?;
            }
        }
        storage.unsaved.clear();
        storage.write_marker(genesis_validators_root)?;
        if let Some(validators) = moving {
            info!(
                validators,
                path = %storage.path.display(),
                "Moved the slashing-protection record of an earlier release into its database"
            );
        }
        Ok(Self {
            genesis_validators_root,
            rows,
            storage: Some(storage),
            outcomes: Arc::default(),
        })
    }

    /// Open the record in `validators_dir` without a beacon node, for the
    /// `slashing-protection` command, holding its lock until the returned record
    /// is dropped.
    ///
    /// The chain is whatever the record names. With no record yet, one is
    /// started for `create_for` if given, which is how an interchange is
    /// imported into a directory before the client first runs there; with
    /// neither, this is an error. Nothing is written before the first change,
    /// not even an earlier release's record moved into the database, so an
    /// import that fails, or imports nothing, leaves the directory as it found
    /// it, and an export needs no write access to it. A record created for the
    /// wrong chain is not dangerous either: [`Self::open`] refuses it at the
    /// client's next start.
    ///
    /// A record a validator client left in WAL mode by not stopping cleanly
    /// is read with its `-wal`, never without; where the database file cannot
    /// be opened for writing, which reading the `-wal` without a `-shm` file
    /// needs, the open fails, saying so. The first change folds it and takes
    /// it out of WAL mode. Changes are written through a rollback journal and
    /// [`Self::close`] (or dropping the record) leaves the database a single
    /// file.
    pub fn open_offline(validators_dir: &Path, create_for: Option<Root>) -> Result<Self> {
        let lock = Self::lock(validators_dir)?;
        let found = Found::read(validators_dir, false)?;
        let Some(genesis_validators_root) = found.root.or(create_for) else {
            return Err(Error::SlashingProtection {
                path: found.path.display().to_string(),
                reason: "there is no slashing-protection record in this directory".to_string(),
            });
        };
        Ok(Self {
            genesis_validators_root,
            rows: found.rows,
            storage: Some(Storage {
                path: found.path,
                marker: found.marker,
                database: found.database,
                unsaved: found.unsaved,
                marker_due: found.marker_due,
                closed: false,
                _lock: lock,
            }),
            outcomes: Arc::default(),
        })
    }

    /// A record kept in memory only, with every key treated as registered on
    /// first use.
    ///
    /// For tests, here and in other crates driving the duty services: it
    /// protects within one process and nothing more, which is exactly what the
    /// in-memory guards this module replaced did. The client itself only ever
    /// uses [`Self::open`], and this is behind the `test-utils` feature so no
    /// production caller can reach it.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn in_memory() -> SharedProtection {
        SharedProtection::new(Self {
            genesis_validators_root: Root::ZERO,
            rows: Rows::default(),
            storage: None,
            outcomes: Arc::default(),
        })
    }

    /// The record's path, the database's, whether or not it exists yet; or
    /// `None` for the in-memory record of the tests.
    pub fn path(&self) -> Option<&Path> {
        self.storage.as_ref().map(|storage| storage.path.as_path())
    }

    /// How many validators have a record.
    pub fn len(&self) -> usize {
        self.rows.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.records.is_empty()
    }

    fn record(&self, pubkey: &BlsPubkey) -> std::result::Result<Record, Refusal> {
        match self.rows.records.get(pubkey) {
            Some(record) => Ok(*record),
            None if self.storage.is_none() => Ok(Record::default()),
            None => Err(Refusal::Unregistered),
        }
    }

    /// Whether a block for `slot` may be signed for `pubkey`, recording
    /// nothing.
    ///
    /// For deciding before paying for a block: production costs the beacon
    /// node an execution payload build. Not a substitute for
    /// [`Self::check_and_record_block`], which is the check that counts.
    pub fn check_block(&self, pubkey: &BlsPubkey, slot: Slot) -> std::result::Result<(), Refusal> {
        self.record(pubkey)?.check_block(slot)
    }

    /// Check a block for `slot` and, if it may be signed, record it durably.
    ///
    /// The outer `Err` is a record that could not be written, and nothing may
    /// be signed. Nothing changed either, with one exception: a write that
    /// failed after its changes reached the database has the slot on disk
    /// and in memory (see [`Self::commit`]), so a retry is refused as already
    /// proposed. Treat every `Err` as "do not sign"; none of them means the
    /// old watermark is still the one in force.
    pub fn check_and_record_block(
        &mut self,
        pubkey: &BlsPubkey,
        slot: Slot,
    ) -> Result<std::result::Result<(), Refusal>> {
        let record = match self.record(pubkey) {
            Ok(record) => record,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = record.check_block(slot) {
            return Ok(Err(refusal));
        }
        let changes = HashMap::from([(*pubkey, record.with_block(slot))]);
        self.commit(changes.into(), Change::Block { slot })?;
        Ok(Ok(()))
    }

    /// Check one slot's attestations, all over `data`, and durably record every
    /// one that may be signed, in a single write.
    ///
    /// The verdicts are in `pubkeys` order. A key listed twice is judged, at
    /// its later position, against the verdict of its earlier one, so it is
    /// refused the second time: same target as the one just staged. The outer
    /// `Err` is a record that could not be written, and none of them may be
    /// signed. Nothing changed either, with one exception: a write that failed
    /// after its changes reached the database has the target on disk and in
    /// memory (see [`Self::commit`]), so a retry is refused as already signed.
    /// Treat every `Err` as "do not sign"; none of them means the old
    /// watermarks are still the ones in force.
    pub fn check_and_record_attestations(
        &mut self,
        pubkeys: &[BlsPubkey],
        data: &AttestationData,
    ) -> Result<Vec<std::result::Result<(), Refusal>>> {
        let mut staged: HashMap<BlsPubkey, Record> = HashMap::new();
        let verdicts = pubkeys
            .iter()
            .map(|pubkey| {
                let record = match staged.get(pubkey) {
                    Some(record) => *record,
                    None => self.record(pubkey)?,
                };
                record.check_attestation(data)?;
                staged.insert(*pubkey, record.with_attestation(data));
                Ok(())
            })
            .collect();
        if !staged.is_empty() {
            let change = Change::Attestations {
                source: data.source.epoch,
                target: data.target.epoch,
            };
            self.commit(staged.into(), change)?;
        }
        Ok(verdicts)
    }

    /// The next leaf the leanXMSS key `pubkey` has not signed at, or `None`
    /// when the record holds none for it.
    pub fn next_leaf(&self, pubkey: &XmssPubkey) -> Option<u64> {
        self.rows.leaves.get(pubkey).copied()
    }

    /// Whether the record holds a block or an attestation `pubkey` signed.
    pub fn has_signed(&self, pubkey: &BlsPubkey) -> bool {
        self.rows
            .records
            .get(pubkey)
            .is_some_and(Record::has_history)
    }

    /// Check what each leanXMSS key in `signatures` is about to sign, each at
    /// the leaf beside it, its next ([`Self::next_leaf`]), and, for every one
    /// that may sign it, record it and move the key's next leaf past that
    /// leaf: all of it in one transaction, whatever the number of keys, which
    /// is what [`crate::pq::reserve_leaves`] hands the leaves out on. A
    /// refused key records nothing, and its leaf stays unused.
    ///
    /// The verdicts are in `signatures` order, each key listed once. The outer
    /// `Err` is a record that could not be written, and none of them may
    /// sign, as for [`Self::check_and_record_attestations`]: on
    /// [`Error::Unflushed`] memory holds the new leaves, which is never
    /// weaker than the disk, and the leaves are wasted, never reused.
    pub(crate) fn record_pq_signatures(
        &mut self,
        signatures: &[(XmssPubkey, u64)],
        signing: &PqSigning,
    ) -> Result<Vec<std::result::Result<(), Refusal>>> {
        let mut staged = Rows::default();
        let verdicts = signatures
            .iter()
            .map(|&(pubkey, leaf)| {
                let request_key = pubkey.to_request_key();
                let record = match staged.records.get(&request_key) {
                    Some(record) => *record,
                    None => self.record(&request_key)?,
                };
                let recorded = match signing {
                    PqSigning::Block(slot) => {
                        record.check_block(*slot)?;
                        record.with_block(*slot)
                    }
                    PqSigning::Attestation(data) => {
                        record.check_attestation(data)?;
                        record.with_attestation(data)
                    }
                    PqSigning::Unslashable => record,
                };
                staged.records.insert(request_key, recorded);
                let next = self
                    .rows
                    .leaves
                    .get(&pubkey)
                    .copied()
                    .unwrap_or(0)
                    .max(leaf + 1);
                staged.raise_leaf(pubkey, next);
                Ok(())
            })
            .collect();
        staged
            .records
            .retain(|pubkey, record| self.rows.records.get(pubkey) != Some(record));
        staged
            .leaves
            .retain(|pubkey, next| self.rows.leaves.get(pubkey) != Some(next));
        if !staged.is_empty() {
            let change = match *signing {
                PqSigning::Block(slot) => Change::PqBlock { slot },
                PqSigning::Attestation(data) => Change::PqAttestations {
                    source: data.source.epoch,
                    target: data.target.epoch,
                },
                PqSigning::Unslashable => Change::PqLeaves,
            };
            self.commit(staged, change)?;
        }
        Ok(verdicts)
    }

    /// Raise each leanXMSS key's next leaf to the one given, in one write,
    /// starting it for a key that has none, and registering the key's
    /// request form with no history when it has no record yet. A next leaf
    /// already there or past it stays.
    ///
    /// On an `Err` no leaf below the new ones may sign: as with every other
    /// write, nothing is recorded, or on [`Error::Unflushed`] it may not
    /// last.
    pub(crate) fn raise_leaves(
        &mut self,
        leaves: impl IntoIterator<Item = (XmssPubkey, u64)>,
    ) -> Result<()> {
        let mut changes = Rows::default();
        for (pubkey, next) in leaves {
            if self
                .rows
                .leaves
                .get(&pubkey)
                .is_none_or(|current| *current < next)
            {
                changes.raise_leaf(pubkey, next);
            }
            let request_key = pubkey.to_request_key();
            if !self.rows.records.contains_key(&request_key) {
                changes.records.insert(request_key, Record::default());
            }
        }
        if changes.is_empty() {
            return Ok(());
        }
        self.commit(changes, Change::Rows)
    }

    /// Register keys with no record as never having signed, and persist them
    /// in one write.
    ///
    /// For keys added at runtime through the keymanager API, which loads a key
    /// only after this returns. A key that already has a record keeps it:
    /// registering never lowers a watermark. Returns how many were new.
    pub fn register(&mut self, pubkeys: &[BlsPubkey]) -> Result<usize> {
        self.absorb(None, pubkeys)
            .map(|absorbed| absorbed.registered)
    }

    /// The chain this record belongs to.
    pub fn genesis_validators_root(&self) -> Root {
        self.genesis_validators_root
    }

    /// Whether `pubkey` has a record.
    pub fn contains(&self, pubkey: &BlsPubkey) -> bool {
        self.rows.records.contains_key(pubkey)
    }

    /// Every validator with a record.
    pub fn pubkeys(&self) -> Vec<BlsPubkey> {
        self.rows.records.keys().copied().collect()
    }

    /// Merge an interchange, complete or minimal, into the record, in one
    /// durable write: EIP-3076 version 5 for BLS keys, or EIP-8559 version 6
    /// for leanXMSS keys, whose watermark moves to the leaf past the highest
    /// of each key's ranges, never down.
    ///
    /// Each validator in it is reduced to its highest slot, source and target
    /// and merged with any existing record by taking the maximum of each, so an
    /// import never lowers a watermark, and slashable data inside it (two
    /// blocks for one slot, a surround) is absorbed rather than refused: the
    /// result is at least as strict as every message the file lists. The one
    /// shape refused is an attestation whose source is at or past its target
    /// outside genesis: never valid, and read into the record it would refuse
    /// every honest attestation until the chain justified past that source.
    /// A validator it names that has no record yet is registered with the
    /// imported watermarks.
    ///
    /// All or nothing: an interchange for another chain or of another version,
    /// or one that does not parse, changes nothing. Members EIP-3076 does not
    /// define are no fault and are ignored; see [`Self::stage`]. Returns how
    /// many distinct validators it named.
    pub fn import(&mut self, interchange: &str) -> Result<usize> {
        let staged = Self::stage(interchange)?;
        self.absorb(Some(&staged), &[])
            .map(|absorbed| absorbed.named)
    }

    /// Parse `interchange` into what [`Self::absorb`] takes, off any lock:
    /// its version and shape are judged here, its chain by `absorb`.
    ///
    /// Every import goes through here, so every one is read the same, and a
    /// version 5 one never with the rules of the record earlier builds kept
    /// (see `file::parse_interchange`). A text passed by value is freed as
    /// soon as it can be.
    pub fn stage(interchange: impl AsRef<str>) -> Result<StagedHistory> {
        let parsed =
            file::parse_interchange(interchange).map_err(|reason| Error::SlashingProtection {
                path: "interchange".to_string(),
                reason,
            })?;
        Ok(StagedHistory {
            root: parsed.root,
            entries: parsed.entries,
            leaves: parsed.leaves,
        })
    }

    /// Whether `staged` is for this record's chain, changing nothing.
    fn check_staged(&self, staged: &StagedHistory) -> Result<()> {
        if staged.root != self.genesis_validators_root {
            return Err(Error::SlashingProtection {
                path: "interchange".to_string(),
                reason: format!(
                    "it is for genesis_validators_root {}, but this record is for {}",
                    encode_hex(&staged.root.0),
                    encode_hex(&self.genesis_validators_root.0)
                ),
            });
        }
        Ok(())
    }

    /// Merge `history`, if any, as [`Self::import`] describes, and register
    /// every key in `register` that then still has no record, in one durable
    /// write: either all of it is on disk or none of it is. Reports how many
    /// validators the history named, how many keys were newly registered,
    /// and which existing records the history raised.
    ///
    /// A key in `register` that already has a record and is not in the
    /// history keeps that record, with a warning: it is what this client last
    /// signed with the key, which says nothing about what the key signed
    /// elsewhere since. Nothing is written when no watermark would change,
    /// so absorbing a history twice costs one write, not two.
    ///
    /// The leaves the history accounts for raise each leanXMSS key's next
    /// leaf, never lowering it, in the same write: the next start takes a key
    /// with no leaves of its own on from there.
    pub fn absorb(
        &mut self,
        history: Option<&StagedHistory>,
        register: &[BlsPubkey],
    ) -> Result<Absorbed> {
        let mut staged: HashMap<BlsPubkey, Record> = HashMap::new();
        let mut leaves = HashMap::new();
        if let Some(history) = history {
            self.check_staged(history)?;
            for (pubkey, imported) in &history.entries {
                let current = staged
                    .get(pubkey)
                    .or_else(|| self.rows.records.get(pubkey))
                    .copied()
                    .unwrap_or_default();
                staged.insert(*pubkey, current.merged(*imported));
            }
            for (pubkey, first_unused) in &history.leaves {
                if self
                    .rows
                    .leaves
                    .get(pubkey)
                    .is_none_or(|current| current < first_unused)
                {
                    leaves.insert(*pubkey, *first_unused);
                }
            }
        }
        let named = staged.len();
        let mut registered = 0;
        for pubkey in register {
            if staged.contains_key(pubkey) {
                continue;
            }
            if self.rows.records.contains_key(pubkey) {
                warn!(
                    pubkey = %encode_hex(&pubkey.0),
                    "Registering a validator that already has a slashing-protection record and \
                     brought no history; it continues from what this client last signed with it"
                );
                continue;
            }
            staged.insert(*pubkey, Record::default());
            registered += 1;
        }
        staged.retain(|pubkey, record| self.rows.records.get(pubkey) != Some(record));
        let raised = staged
            .keys()
            .filter(|pubkey| self.rows.records.contains_key(*pubkey))
            .copied()
            .collect();
        let changes = Rows {
            records: staged,
            leaves,
        };
        if !changes.is_empty() {
            self.commit(changes, Change::Rows)?;
        }
        Ok(Absorbed {
            named,
            registered,
            raised,
        })
    }

    /// The records of `pubkeys` as a minimal EIP-3076 version 5 interchange.
    ///
    /// A key with no record is left out rather than listed as never having
    /// signed: an empty entry would tell the importer something this client
    /// does not know. A key listed twice is exported once: an interchange that
    /// names a validator twice is refused by stricter importers, this client's
    /// own record reader among them. A leanXMSS key (its request form) is left
    /// out too: version 5 has no place for its leaves, which travel only in
    /// [`Self::export_leanxmss`]'s version 6. A caller that names one says so.
    pub fn export(&self, pubkeys: &[BlsPubkey]) -> Result<String> {
        let mut seen = HashSet::with_capacity(pubkeys.len());
        let selected = pubkeys
            .iter()
            .filter(|pubkey| seen.insert(**pubkey))
            .filter_map(|pubkey| self.rows.records.get_key_value(pubkey));
        file::render_interchange(self.genesis_validators_root, selected).map_err(|err| {
            Error::SlashingProtection {
                path: "interchange".to_string(),
                reason: format!("could not encode the export: {err}"),
            }
        })
    }

    /// The leanXMSS keys `pubkeys` as a minimal EIP-8559 version 6
    /// interchange: each key's blocks and attestations, and as used every
    /// leaf below its next unused one.
    ///
    /// Every key must have a record that shows its leaves: a key named that
    /// does not is refused, naming it, rather than left out or written with
    /// no range, which would read as a key that never signed. A key listed
    /// twice is exported once.
    pub fn export_leanxmss(&self, pubkeys: &[XmssPubkey]) -> Result<String> {
        let mut seen = HashSet::with_capacity(pubkeys.len());
        let mut selected = Vec::with_capacity(pubkeys.len());
        for pubkey in pubkeys.iter().filter(|pubkey| seen.insert(**pubkey)) {
            let history = self.leanxmss_history(pubkey).ok_or_else(|| {
                export_refused(format!(
                    "leanXMSS key 0x{} has no slashing-protection record",
                    hex::encode(pubkey.0)
                ))
            })?;
            selected.push((*pubkey, history.record, history.next_leaf));
        }
        let selected = selected
            .iter()
            .map(|(pubkey, record, next_leaf)| (pubkey, record, *next_leaf));
        file::render_leanxmss(self.genesis_validators_root, selected)
            .map_err(|reason| export_refused(format!("could not export: {reason}")))
    }

    /// Every leanXMSS key the record holds, as [`Self::export_leanxmss`]
    /// writes them, except that a key whose leaves it does not show (a key
    /// registered by a version 5 history of another client, say) is left
    /// out, and named, rather than failing the export of the others.
    pub fn export_all_leanxmss(&self) -> Result<LeanxmssExport> {
        let mut pubkeys = self.leanxmss_pubkeys();
        pubkeys.extend(self.rows.leaves.keys().copied());
        pubkeys.sort();
        pubkeys.dedup();
        let mut export = LeanxmssExport::default();
        let mut selected = Vec::with_capacity(pubkeys.len());
        for pubkey in pubkeys {
            let Some(history) = self.leanxmss_history(&pubkey) else {
                continue;
            };
            if history.next_leaf.is_none() {
                export.left_out.push(pubkey);
                continue;
            }
            if history.leaves_only {
                export.without_history.push(pubkey);
            }
            export.exported.push(pubkey);
            selected.push((pubkey, history.record, history.next_leaf));
        }
        let selected = selected
            .iter()
            .map(|(pubkey, record, next_leaf)| (pubkey, record, *next_leaf));
        export.interchange = file::render_leanxmss(self.genesis_validators_root, selected)
            .map_err(|reason| export_refused(format!("could not export: {reason}")))?;
        Ok(export)
    }

    /// What an export says of the leanXMSS key `pubkey`: its blocks and
    /// attestations and its next unused leaf, every leaf below it being used.
    /// `None` when the record holds neither.
    ///
    /// A key can have leaves and no entry: a record restored from an older
    /// copy, or moved from an earlier build that started the key's leaves
    /// before it first wrote the key's entry. Its leaves below the first it
    /// may sign at are used all the same (the proof of possession's, and any
    /// `--pq-first-unused-leaf` passed).
    fn leanxmss_history(&self, pubkey: &XmssPubkey) -> Option<LeanxmssHistory> {
        let record = self.rows.records.get(&pubkey.to_request_key()).copied();
        let next_leaf = self.next_leaf(pubkey);
        if record.is_none() && next_leaf.is_none() {
            return None;
        }
        Some(LeanxmssHistory {
            record: record.unwrap_or_default(),
            next_leaf,
            leaves_only: record.is_none(),
        })
    }

    /// The leanXMSS keys with a record, by their 40 bytes.
    pub fn leanxmss_pubkeys(&self) -> Vec<XmssPubkey> {
        self.rows
            .records
            .keys()
            .filter_map(XmssPubkey::from_registry_key)
            .collect()
    }

    /// Apply `changes` to the record: written to disk first, in one
    /// transaction, and taken into memory only once the write has succeeded,
    /// so a failed write leaves both as they were and nothing is signed. One
    /// kind of failure is the exception: a write whose changes reached the
    /// database before something after it failed (the marker, or the flush
    /// of the directory a new database was renamed into) has the new
    /// watermarks on disk, perhaps only until a power loss, and memory takes
    /// them too, so that what this process holds is never weaker than what a
    /// reader of the record sees. Nothing is signed on that path either.
    ///
    /// A write that brings the uncompacted writes to
    /// [`database::MAX_UNCOMPACTED_LOG_ENTRIES`] then folds them, so the
    /// write-ahead log stays bounded when [`Self::compact_if_due`] is not
    /// called. That fold failing fails nothing: the write is on disk.
    fn commit(&mut self, changes: Rows, change: Change) -> Result<()> {
        let Some(storage) = &mut self.storage else {
            self.rows.extend(changes);
            return Ok(());
        };
        let written = {
            let _timing = crate::metrics::time_slashing_protection_write();
            storage.write(self.genesis_validators_root, &self.rows, &changes, change)
        };
        let failed = &self.outcomes.write_failed;
        failed.store(written.is_err(), Ordering::Relaxed);
        if let Err(Unwritten { err, on_disk }) = written {
            crate::metrics::inc_slashing_protection_write_failures();
            if on_disk {
                self.rows.extend(changes);
            }
            return Err(err);
        }
        self.rows.extend(changes);
        let backstop = storage.compact(&self.rows, |pending| {
            pending >= database::MAX_UNCOMPACTED_LOG_ENTRIES
        });
        let _ = backstop.inspect_err(
            |err| warn!(%err, "Could not fold the slashing-protection record's write-ahead log"),
        );
        Ok(())
    }

    /// Fold what was written since the last fold into the keys' rows and
    /// checkpoint the write-ahead log, once [`database::COMPACT_LOG_ENTRIES`]
    /// writes have built up: about once an epoch for BLS keys, every few
    /// slots for leanXMSS keys. Returns whether it did.
    ///
    /// For the duty loops to call at the end of a slot, off the signing path.
    /// Nothing depends on it for safety: every write is durable on its own,
    /// and a start reads the logs whether they were folded or not.
    pub fn compact_if_due(&mut self) -> Result<bool> {
        match &mut self.storage {
            Some(storage) => storage.compact(&self.rows, |pending| {
                pending >= database::COMPACT_LOG_ENTRIES
            }),
            None => Ok(false),
        }
    }

    /// Close the record: fold the logs, mark it shut down cleanly and leave
    /// the database a single file, `slashing_protection.sqlite`, with no
    /// write-ahead log beside it. Every later write is refused, so nothing
    /// more can be signed. Dropping the record does the same, quietly.
    ///
    /// A close that fails leaves the files as a crash would, the
    /// write-ahead log with them, which the next start recovers from.
    pub fn close(&mut self) -> Result<()> {
        match &mut self.storage {
            Some(storage) => storage.close(&self.rows),
            None => Ok(()),
        }
    }

    /// Make every later write fail inside SQLite, as a full disk would.
    #[cfg(test)]
    pub(crate) fn refuse_writes(&mut self) {
        self.database_for_tests().refuse_writes();
    }

    /// Undo [`Self::refuse_writes`].
    #[cfg(test)]
    pub(crate) fn accept_writes(&mut self) {
        self.database_for_tests().accept_writes();
    }

    #[cfg(test)]
    fn database_for_tests(&mut self) -> &mut database::Database {
        self.storage
            .as_mut()
            .and_then(|storage| storage.database.as_mut())
            .expect("a record with a database")
    }
}

impl Drop for SlashingProtection {
    /// Close the record if nothing did, so a command, a test or an unwind
    /// leaves it as [`Self::close`] does. Never panics: a close that fails
    /// leaves the files as a crash would, for the next start to recover.
    fn drop(&mut self) {
        if let Some(storage) = &mut self.storage {
            let closed = storage.close(&self.rows);
            let _ = closed.inspect_err(|err| {
                warn!(
                    %err,
                    "Could not close the slashing-protection record cleanly; the next start \
                     recovers it from its write-ahead log"
                )
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::containers::shared::Checkpoint;
    use ethlambda_types::beacon::primitives::H256;

    use super::*;

    fn pubkey(byte: u8) -> BlsPubkey {
        BlsPubkey([byte; 48])
    }

    fn root(byte: u8) -> Root {
        H256([byte; 32])
    }

    /// An attestation at `slot` voting source `source` and target `target`.
    ///
    /// `beacon_block_root` is a parameter because the double-vote case that
    /// matters most is two attestations with one target epoch and *different*
    /// roots, which is what a re-fetch after a block arrival produces.
    fn data(slot: u64, source: Epoch, target: Epoch, block_root: u8) -> AttestationData {
        AttestationData {
            slot,
            index: 0,
            beacon_block_root: H256([block_root; 32]),
            source: Checkpoint {
                epoch: source,
                root: Root::ZERO,
            },
            target: Checkpoint {
                epoch: target,
                root: Root::ZERO,
            },
        }
    }

    /// One attestation, judged and recorded on its own.
    fn attest(
        protection: &mut SlashingProtection,
        key: u8,
        data: &AttestationData,
    ) -> std::result::Result<(), Refusal> {
        let mut verdicts = protection
            .check_and_record_attestations(&[pubkey(key)], data)
            .expect("the record is written");
        verdicts.pop().expect("one verdict")
    }

    fn propose(
        protection: &mut SlashingProtection,
        key: u8,
        slot: Slot,
    ) -> std::result::Result<(), Refusal> {
        protection
            .check_and_record_block(&pubkey(key), slot)
            .expect("the record is written")
    }

    /// What [`SlashingProtection::in_memory`] shares, held directly.
    fn memory() -> SlashingProtection {
        SlashingProtection {
            genesis_validators_root: Root::ZERO,
            rows: Rows::default(),
            storage: None,
            outcomes: Arc::default(),
        }
    }

    fn open(dir: &Path, keys: &[u8], init: bool) -> Result<SlashingProtection> {
        let keys: Vec<BlsPubkey> = keys.iter().map(|byte| pubkey(*byte)).collect();
        SlashingProtection::open(dir, root(0x42), &keys, init)
    }

    fn database_path(dir: &Path) -> PathBuf {
        dir.join(database::FILE_NAME)
    }

    /// Where the record was kept up to v3.0.0-rc.4, and the marker is now.
    fn marker(dir: &Path) -> PathBuf {
        dir.join(file::MARKER_NAME)
    }

    /// The record in `dir` as its database holds it, comparable across
    /// directories and over time.
    fn stored(dir: &Path) -> String {
        database::peek(&database_path(dir))
    }

    /// One validator's entry in a minimal interchange.
    fn entry(key: u8, slot: Slot, source: Epoch, target: Epoch) -> String {
        format!(
            r#"{{"pubkey":"{}","signed_blocks":[{{"slot":"{slot}"}}],"signed_attestations":[{{"source_epoch":"{source}","target_epoch":"{target}"}}]}}"#,
            encode_hex(&pubkey(key).0)
        )
    }

    /// Whether the permission-based failure tests can run: root bypasses
    /// directory permissions, so as root the write they expect to fail
    /// succeeds. Docker CI commonly runs as root.
    #[cfg(unix)]
    fn running_as_root() -> bool {
        // SAFETY: `geteuid` reads a process attribute and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    // The rule. Carried over from the in-memory guards this replaces.

    #[test]
    fn a_first_attestation_is_allowed() {
        assert!(attest(&mut memory(), 1, &data(96, 2, 3, 0xaa)).is_ok());
    }

    #[test]
    fn advancing_the_target_is_allowed() {
        let mut protection = memory();
        attest(&mut protection, 1, &data(96, 2, 3, 0xaa)).expect("first");
        assert!(attest(&mut protection, 1, &data(128, 3, 4, 0xbb)).is_ok());
    }

    /// The backward-clock-step case: same validator, same target epoch, a
    /// different block root because the data was re-fetched after a block
    /// arrived.
    #[test]
    fn re_attesting_one_target_with_different_data_is_refused() {
        let mut protection = memory();
        attest(&mut protection, 1, &data(96, 2, 3, 0xaa)).expect("first");
        assert_eq!(
            attest(&mut protection, 1, &data(96, 2, 3, 0xbb)),
            Err(Refusal::TargetNotAdvanced {
                signed: 3,
                proposed: 3
            })
        );
    }

    /// The mid-epoch schedule replacement case: a different slot in the same
    /// epoch is still one target epoch and still a double vote.
    #[test]
    fn a_different_slot_in_the_same_target_epoch_is_refused() {
        let mut protection = memory();
        attest(&mut protection, 1, &data(96, 2, 3, 0xaa)).expect("first");
        assert!(attest(&mut protection, 1, &data(101, 2, 3, 0xbb)).is_err());
    }

    #[test]
    fn a_regressed_target_is_refused() {
        let mut protection = memory();
        attest(&mut protection, 1, &data(128, 3, 4, 0xaa)).expect("first");
        assert!(attest(&mut protection, 1, &data(96, 2, 3, 0xbb)).is_err());
    }

    /// The surround shape: a later target with an earlier source.
    #[test]
    fn a_regressed_source_under_an_advancing_target_is_refused() {
        let mut protection = memory();
        attest(&mut protection, 1, &data(128, 3, 4, 0xaa)).expect("first");
        assert_eq!(
            attest(&mut protection, 1, &data(160, 1, 5, 0xbb)),
            Err(Refusal::SourceRegressed {
                signed: 3,
                proposed: 1
            })
        );
    }

    #[test]
    fn a_source_after_its_target_is_refused() {
        assert_eq!(
            attest(&mut memory(), 1, &data(96, 4, 3, 0xaa)),
            Err(Refusal::SourceAfterTarget {
                source: 4,
                target: 3
            })
        );
    }

    #[test]
    fn one_validator_does_not_block_another_in_the_same_epoch() {
        let mut protection = memory();
        attest(&mut protection, 1, &data(96, 2, 3, 0xaa)).expect("first validator");
        assert!(attest(&mut protection, 2, &data(101, 2, 3, 0xaa)).is_ok());
    }

    /// A refusal must not move the bar it was measured against.
    #[test]
    fn a_refusal_records_nothing() {
        let mut protection = memory();
        attest(&mut protection, 1, &data(128, 3, 4, 0xaa)).expect("first");
        attest(&mut protection, 1, &data(160, 1, 5, 0xbb)).expect_err("surround refused");
        assert!(
            attest(&mut protection, 1, &data(160, 3, 5, 0xcc)).is_ok(),
            "the refused attempt must not have lowered the recorded source"
        );
    }

    #[test]
    fn a_key_twice_in_one_batch_is_refused_the_second_time() {
        let mut protection = memory();
        let verdicts = protection
            .check_and_record_attestations(
                &[pubkey(1), pubkey(2), pubkey(1)],
                &data(96, 2, 3, 0xaa),
            )
            .expect("written");
        assert!(verdicts[0].is_ok());
        assert!(verdicts[1].is_ok());
        assert!(verdicts[2].is_err(), "the same vote twice in one batch");
    }

    #[test]
    fn proposing_the_same_slot_twice_is_refused() {
        let mut protection = memory();
        propose(&mut protection, 1, 96).expect("first");
        assert_eq!(
            propose(&mut protection, 1, 96),
            Err(Refusal::SlotNotAdvanced {
                signed: 96,
                proposed: 96
            })
        );
    }

    #[test]
    fn a_regressed_slot_is_refused_and_another_validator_is_not() {
        let mut protection = memory();
        propose(&mut protection, 1, 128).expect("first");
        assert!(propose(&mut protection, 1, 96).is_err());
        assert!(propose(&mut protection, 2, 96).is_ok());
    }

    #[test]
    fn check_block_alone_records_nothing() {
        let protection = memory();
        protection.check_block(&pubkey(1), 96).expect("allowed");
        protection
            .check_block(&pubkey(1), 96)
            .expect("still allowed, because check records nothing");
    }

    /// Slot 0 is a real slot: "never proposed" must not be spelled as zero.
    #[test]
    fn slot_zero_is_recorded_like_any_other() {
        let mut protection = memory();
        propose(&mut protection, 1, 0).expect("first");
        assert!(propose(&mut protection, 1, 0).is_err());
    }

    /// A proposal and an attestation are judged on separate watermarks: a
    /// validator can legitimately propose in an epoch it also attests in.
    #[test]
    fn a_proposal_does_not_block_an_attestation() {
        let mut protection = memory();
        propose(&mut protection, 1, 100).expect("block");
        assert!(attest(&mut protection, 1, &data(100, 2, 3, 0xaa)).is_ok());
    }

    // Durability: the record outlives the process.

    #[test]
    fn a_reopened_record_remembers_what_was_signed() {
        let dir = tempfile::tempdir().expect("temp dir");
        {
            let mut protection = open(dir.path(), &[1], true).expect("init");
            attest(&mut protection, 1, &data(96, 2, 3, 0xaa)).expect("attest");
            propose(&mut protection, 1, 97).expect("propose");
        }

        let mut protection = open(dir.path(), &[1], false).expect("reopen without init");
        assert!(
            attest(&mut protection, 1, &data(96, 2, 3, 0xbb)).is_err(),
            "the double vote from before the restart must be refused"
        );
        assert!(propose(&mut protection, 1, 97).is_err());
        assert!(attest(&mut protection, 1, &data(128, 3, 4, 0xcc)).is_ok());
    }

    #[test]
    fn a_key_with_no_record_is_refused_without_init() {
        let dir = tempfile::tempdir().expect("temp dir");
        drop(open(dir.path(), &[1], true).expect("init"));

        let err = open(dir.path(), &[1, 2], false).expect_err("key 2 has no record");
        assert!(
            err.to_string().contains("--init-slashing-protection"),
            "{err}"
        );

        drop(open(dir.path(), &[1, 2], true).expect("init registers key 2"));
        open(dir.path(), &[1, 2], false).expect("both now registered");
    }

    #[test]
    fn a_missing_record_is_created_only_with_init_or_no_keys() {
        let dir = tempfile::tempdir().expect("temp dir");
        open(dir.path(), &[1], false).expect_err("keys but no record");
        assert!(!database_path(dir.path()).exists());
        assert!(!marker(dir.path()).exists());

        drop(open(dir.path(), &[], false).expect("no keys, nothing to protect yet"));
        assert!(database_path(dir.path()).exists());
        assert_eq!(
            file::read_top_level(&marker(dir.path())).expect("reads"),
            file::TopLevel::Marker(root(0x42)),
            "a fresh record has its marker too, against a later downgrade"
        );
    }

    #[test]
    fn init_never_lowers_an_existing_record() {
        let dir = tempfile::tempdir().expect("temp dir");
        {
            let mut protection = open(dir.path(), &[1], true).expect("init");
            propose(&mut protection, 1, 97).expect("propose");
        }
        let mut protection = open(dir.path(), &[1], true).expect("init again");
        assert!(propose(&mut protection, 1, 97).is_err());
    }

    #[test]
    fn another_chain_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        drop(open(dir.path(), &[1], true).expect("init"));

        let err = SlashingProtection::open(dir.path(), root(0x99), &[pubkey(1)], true)
            .expect_err("another genesis_validators_root");
        assert!(err.to_string().contains("another chain"), "{err}");
    }

    #[test]
    fn a_second_process_is_refused_while_the_first_holds_the_lock() {
        let dir = tempfile::tempdir().expect("temp dir");
        let first = open(dir.path(), &[1], true).expect("first");

        let err = open(dir.path(), &[1], false).expect_err("locked");
        assert!(err.to_string().contains("another process"), "{err}");

        drop(first);
        open(dir.path(), &[1], false).expect("free once the first is gone");
    }

    /// Every damaged shape is a startup error, never an empty record: of the
    /// database, and of the record an earlier release kept.
    #[test]
    fn a_damaged_file_fails_closed() {
        for (name, contents) in [
            ("empty", Vec::new()),
            ("text", b"garbage".to_vec()),
            (
                "an interchange",
                interchange(0x42, 1, 97, 2, 3).into_bytes(),
            ),
            ("a truncated database", {
                let dir = tempfile::tempdir().expect("temp dir");
                drop(open(dir.path(), &[1], true).expect("init"));
                let bytes = std::fs::read(database_path(dir.path())).expect("reads");
                bytes[..bytes.len() / 2].to_vec()
            }),
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            std::fs::write(database_path(dir.path()), contents).expect("write");
            assert!(
                open(dir.path(), &[], true).is_err(),
                "database: {name} must fail closed"
            );
        }

        let cases = [
            ("empty", String::new()),
            ("whitespace", "  \n".to_string()),
            ("truncated", r#"{"metadata":{"interchange_format_version":"5","#.to_string()),
            ("not json", "garbage".to_string()),
            (
                "wrong version",
                r#"{"metadata":{"interchange_format_version":"4","genesis_validators_root":"0x4242424242424242424242424242424242424242424242424242424242424242"},"data":[]}"#.to_string(),
            ),
        ];
        for (name, contents) in cases {
            let dir = tempfile::tempdir().expect("temp dir");
            std::fs::write(marker(dir.path()), contents).expect("write");
            assert!(
                open(dir.path(), &[], true).is_err(),
                "earlier record: {name} must fail closed"
            );
        }
    }

    #[test]
    fn a_validator_listed_twice_fails_closed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = encode_hex(&pubkey(1).0);
        let entry = format!(r#"{{"pubkey":"{key}","signed_blocks":[],"signed_attestations":[]}}"#);
        let contents = format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{}"}},"data":[{entry},{entry}]}}"#,
            encode_hex(&root(0x42).0)
        );
        std::fs::write(marker(dir.path()), contents).expect("write");

        let err = open(dir.path(), &[1], false).expect_err("duplicate");
        assert!(err.to_string().contains("more than once"), "{err}");
    }

    /// A write that fails changes nothing: not the record, and not what the
    /// process believes was signed.
    #[test]
    fn a_failed_write_refuses_and_changes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        attest(&mut protection, 1, &data(96, 2, 3, 0xaa)).expect("attest");
        let before = stored(dir.path());

        protection.refuse_writes();
        let result = protection.check_and_record_attestations(&[pubkey(1)], &data(128, 3, 4, 0xbb));
        assert!(result.is_err(), "the write must fail");
        assert_eq!(stored(dir.path()), before);
        drop(protection);

        let mut protection = open(dir.path(), &[1], false).expect("reopens");
        assert!(
            attest(&mut protection, 1, &data(128, 3, 4, 0xbb)).is_ok(),
            "the failed write must not have recorded target 4"
        );
    }

    /// The batch is one transaction: a write that fails records none of it.
    #[test]
    fn a_failed_batch_records_none_of_its_validators() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1, 2, 3], true).expect("init");
        protection.refuse_writes();
        let keys = [pubkey(1), pubkey(2), pubkey(3)];
        let result = protection.check_and_record_attestations(&keys, &data(96, 2, 3, 0xaa));
        assert!(result.is_err(), "the write must fail");
        drop(protection);

        let mut protection = open(dir.path(), &[1, 2, 3], false).expect("reopens");
        let verdicts = protection
            .check_and_record_attestations(&keys, &data(96, 2, 3, 0xaa))
            .expect("written");
        assert!(
            verdicts.iter().all(|verdict| verdict.is_ok()),
            "{verdicts:?}"
        );
    }

    #[test]
    fn an_export_is_an_eip_3076_minimal_interchange() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        attest(&mut protection, 1, &data(96, 2, 3, 0xaa)).expect("attest");
        propose(&mut protection, 1, 97).expect("propose");

        let text = protection.export(&[pubkey(1)]).expect("exports");
        let json: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(json["metadata"]["interchange_format_version"], "5");
        assert_eq!(
            json["metadata"]["genesis_validators_root"],
            encode_hex(&root(0x42).0)
        );
        let entry = &json["data"][0];
        assert_eq!(entry["pubkey"], encode_hex(&pubkey(1).0));
        assert_eq!(entry["signed_blocks"][0]["slot"], "97");
        assert_eq!(entry["signed_attestations"][0]["source_epoch"], "2");
        assert_eq!(entry["signed_attestations"][0]["target_epoch"], "3");
    }

    /// The lock is on the directory, so a second opener of the same one is
    /// refused, with nothing beside the record an operator could delete to
    /// get around it.
    #[test]
    fn a_second_opener_of_the_same_directory_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let _first = open(dir.path(), &[1], true).expect("init");

        let err = open(dir.path(), &[1], false).expect_err("locked");
        assert!(
            err.to_string().contains("in use by another process"),
            "{err}"
        );
        assert!(
            !dir.path().join("slashing_protection.lock").exists(),
            "no lock file to delete"
        );
    }

    #[test]
    fn registering_keeps_an_existing_record() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        propose(&mut protection, 1, 97).expect("propose");

        assert_eq!(
            protection
                .register(&[pubkey(1), pubkey(2)])
                .expect("register"),
            1
        );
        assert!(propose(&mut protection, 1, 97).is_err());
        assert!(propose(&mut protection, 2, 97).is_ok());
    }

    /// A key registered with no history, at startup or at runtime, starts as
    /// never having signed: slot 0 and epoch 0 are signable once.
    #[test]
    fn a_key_registered_with_no_history_starts_as_never_signed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        protection.register(&[pubkey(2)]).expect("register");

        for key in [1, 2] {
            assert!(propose(&mut protection, key, 0).is_ok(), "key {key}");
            assert!(propose(&mut protection, key, 0).is_err(), "key {key}");
            assert!(
                attest(&mut protection, key, &data(0, 0, 0, 0xaa)).is_ok(),
                "key {key}"
            );
            assert!(
                attest(&mut protection, key, &data(0, 0, 0, 0xbb)).is_err(),
                "key {key}"
            );
        }
    }

    /// A symlink in the record's place or the marker's, perhaps to a volume
    /// that is not mounted, must not be taken for "no record" and replaced.
    #[cfg(unix)]
    #[test]
    fn a_record_that_is_not_a_regular_file_fails_closed() {
        for place in [database_path, marker] {
            let dir = tempfile::tempdir().expect("temp dir");
            let path = place(dir.path());
            std::os::unix::fs::symlink(dir.path().join("unmounted/record"), &path)
                .expect("symlinks");

            let err = open(dir.path(), &[], true).expect_err("a dangling symlink");
            assert!(err.to_string().contains("not a regular file"), "{err}");
            assert!(
                std::fs::symlink_metadata(&path)
                    .expect("still there")
                    .file_type()
                    .is_symlink(),
                "the symlink must not have been replaced"
            );
        }
    }

    /// A minimal interchange for `key` on `root`.
    fn interchange(root_byte: u8, key: u8, slot: Slot, source: Epoch, target: Epoch) -> String {
        format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{}"}},"data":[{{"pubkey":"{}","signed_blocks":[{{"slot":"{slot}"}}],"signed_attestations":[{{"source_epoch":"{source}","target_epoch":"{target}"}}]}}]}}"#,
            encode_hex(&root(root_byte).0),
            encode_hex(&pubkey(key).0)
        )
    }

    #[test]
    fn an_import_raises_the_watermarks_and_survives_a_restart() {
        let dir = tempfile::tempdir().expect("temp dir");
        {
            let mut protection = open(dir.path(), &[], false).expect("opens");
            assert_eq!(
                protection
                    .import(&interchange(0x42, 1, 97, 2, 3))
                    .expect("imports"),
                1
            );
        }
        let mut protection = open(dir.path(), &[1], false).expect("the imported key has a record");
        assert!(propose(&mut protection, 1, 97).is_err());
        assert!(attest(&mut protection, 1, &data(96, 2, 3, 0xaa)).is_err());
        assert!(attest(&mut protection, 1, &data(128, 3, 4, 0xaa)).is_ok());
    }

    /// A newer history imported over an older record raises it, and the raised
    /// watermarks survive a restart: the merge updates an existing entry, not
    /// only inserts a missing one.
    #[test]
    fn an_import_raises_an_existing_watermark() {
        let dir = tempfile::tempdir().expect("temp dir");
        {
            let mut protection = open(dir.path(), &[1], true).expect("init");
            propose(&mut protection, 1, 10).expect("propose");
            attest(&mut protection, 1, &data(96, 2, 3, 0xaa)).expect("attest");

            protection
                .import(&interchange(0x42, 1, 50, 4, 6))
                .expect("imports");
            assert!(propose(&mut protection, 1, 40).is_err());
            assert!(attest(&mut protection, 1, &data(160, 3, 5, 0xaa)).is_err());
        }
        let mut protection = open(dir.path(), &[1], false).expect("reopens");
        assert!(propose(&mut protection, 1, 50).is_err());
        assert!(propose(&mut protection, 1, 51).is_ok());
        assert!(attest(&mut protection, 1, &data(192, 4, 6, 0xaa)).is_err());
        assert!(attest(&mut protection, 1, &data(224, 4, 7, 0xaa)).is_ok());
    }

    /// `absorb` says which existing records it raised, and only those: a
    /// record the history creates, or leaves as it was, is not one.
    #[test]
    fn absorb_reports_the_records_it_raised() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1, 2], true).expect("init");
        propose(&mut protection, 1, 10).expect("propose");
        propose(&mut protection, 2, 200).expect("propose");

        let staged = SlashingProtection::stage(interchange(0x42, 1, 50, 4, 6)).expect("stages");
        let absorbed = protection.absorb(Some(&staged), &[]).expect("absorbs");
        assert_eq!(absorbed.raised, vec![pubkey(1)]);
        assert_eq!(absorbed.named, 1);

        // Already at these watermarks: nothing raised, nothing registered.
        let again = protection
            .absorb(Some(&staged), &[pubkey(1)])
            .expect("absorbs");
        assert_eq!(
            again,
            Absorbed {
                named: 1,
                ..Absorbed::default()
            }
        );

        // A record the history creates is not a raised one.
        let fresh = SlashingProtection::stage(interchange(0x42, 3, 50, 4, 6)).expect("stages");
        let created = protection.absorb(Some(&fresh), &[]).expect("absorbs");
        assert!(created.raised.is_empty());
        assert!(protection.contains(&pubkey(3)));
    }

    /// A source at or past its target is refused whole outside genesis, where
    /// `(0, 0)` is what every validator's first attestation looks like.
    #[test]
    fn an_import_with_a_source_past_its_target_is_refused_whole() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[], false).expect("opens");
        let err = protection
            .import(&interchange(0x42, 1, 97, 5, 2))
            .expect_err("source past target");
        assert!(err.to_string().contains("at or after"), "{err}");
        protection
            .import(&interchange(0x42, 1, 97, 5, 5))
            .expect_err("source at target");
        assert!(protection.is_empty(), "nothing of a refused import is held");

        protection
            .import(&interchange(0x42, 1, 0, 0, 0))
            .expect("the genesis attestation imports");
        assert!(attest(&mut protection, 1, &data(32, 0, 1, 0xaa)).is_ok());
    }

    /// An older history imported over a newer record must not lower it.
    #[test]
    fn an_import_never_lowers_a_watermark() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        propose(&mut protection, 1, 200).expect("propose");
        attest(&mut protection, 1, &data(320, 9, 10, 0xaa)).expect("attest");

        protection
            .import(&interchange(0x42, 1, 97, 2, 3))
            .expect("imports");
        assert!(propose(&mut protection, 1, 150).is_err());
        assert!(attest(&mut protection, 1, &data(160, 4, 5, 0xaa)).is_err());
    }

    #[test]
    fn an_import_for_another_chain_changes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[], false).expect("opens");
        let err = protection
            .import(&interchange(0x99, 1, 97, 2, 3))
            .expect_err("another chain");
        assert!(err.to_string().contains("genesis_validators_root"), "{err}");
        assert!(protection.is_empty());
    }

    #[test]
    fn an_export_lists_only_keys_with_a_record() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        propose(&mut protection, 1, 97).expect("propose");

        let exported = protection.export(&[pubkey(1), pubkey(2)]).expect("exports");
        let json: serde_json::Value = serde_json::from_str(&exported).expect("json");
        assert_eq!(json["data"].as_array().expect("array").len(), 1);
        assert_eq!(json["data"][0]["signed_blocks"][0]["slot"], "97");

        // And it imports back into a fresh record as the same watermarks.
        let other = tempfile::tempdir().expect("temp dir");
        let mut fresh = open(other.path(), &[], false).expect("opens");
        fresh.import(&exported).expect("round trip");
        assert!(propose(&mut fresh, 1, 97).is_err());
    }

    /// A key requested twice is exported once: this client's own record
    /// reader refuses a file naming a validator twice, and so may others'.
    #[test]
    fn an_export_lists_a_key_requested_twice_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        propose(&mut protection, 1, 97).expect("propose");

        let exported = protection.export(&[pubkey(1), pubkey(1)]).expect("exports");
        let json: serde_json::Value = serde_json::from_str(&exported).expect("json");
        assert_eq!(json["data"].as_array().expect("array").len(), 1);

        let other = tempfile::tempdir().expect("temp dir");
        let mut fresh = open(other.path(), &[], false).expect("opens");
        fresh.import(&exported).expect("round trip");
        assert!(propose(&mut fresh, 1, 97).is_err());
    }

    /// An export writes nothing to the validators directory, and the lock is
    /// an `flock` on the directory itself, which a read-only descriptor can
    /// take: keys mounted read-only, the record's file with them, can still
    /// hand their history over.
    #[cfg(unix)]
    #[test]
    fn an_export_needs_no_writable_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        if running_as_root() {
            eprintln!("skipped: root bypasses directory permissions");
            return;
        }
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        propose(&mut protection, 1, 97).expect("propose");
        drop(protection);

        let record = database_path(dir.path());
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o400)).expect("chmod");
        let read_only = std::fs::Permissions::from_mode(0o500);
        std::fs::set_permissions(dir.path(), read_only).expect("chmod");
        let exported = SlashingProtection::open_offline(dir.path(), None)
            .and_then(|protection| protection.export(&[pubkey(1)]));
        let writable = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(dir.path(), writable).expect("chmod back");

        let exported = exported.expect("locks, reads and exports with no write access");
        let json: serde_json::Value = serde_json::from_str(&exported).expect("json");
        assert_eq!(json["data"][0]["signed_blocks"][0]["slot"], "97");
    }

    #[test]
    fn opening_offline_needs_a_record_or_a_chain_to_create_one_for() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = database_path(dir.path());
        SlashingProtection::open_offline(dir.path(), None).expect_err("nothing to open");
        let mut created =
            SlashingProtection::open_offline(dir.path(), Some(root(0x42))).expect("creates");
        assert_eq!(created.genesis_validators_root(), root(0x42));
        // Nothing is on disk until something is recorded, so an import that
        // fails leaves no record behind for a chain nothing then runs on.
        assert!(!path.exists(), "the record is not written at open");
        created
            .import(&interchange(0x42, 1, 97, 2, 3))
            .expect("imports");
        assert!(path.exists(), "the first change writes the record");
        drop(created);
        let reopened = SlashingProtection::open_offline(dir.path(), Some(root(0x99)))
            .expect("an existing record keeps its own chain");
        assert_eq!(reopened.genesis_validators_root(), root(0x42));
    }

    /// Importing a history twice is the same as importing it once: the merge
    /// takes maxima, so the second pass changes nothing.
    #[test]
    fn an_import_is_idempotent() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[], false).expect("opens");
        let history = interchange(0x42, 1, 97, 2, 3);
        protection.import(&history).expect("imports");
        let once = protection.export(&[pubkey(1)]).expect("exports");
        assert_eq!(protection.import(&history).expect("imports again"), 1);
        let twice = protection.export(&[pubkey(1)]).expect("exports");
        assert_eq!(once, twice);
        assert!(propose(&mut protection, 1, 97).is_err());
        assert!(propose(&mut protection, 1, 98).is_ok());
    }

    #[test]
    fn an_empty_interchange_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[], false).expect("opens");
        for text in ["", "{}", "[]"] {
            protection.import(text).expect_err("not an interchange");
            SlashingProtection::stage(text).expect_err("not an interchange");
        }
        for text in ["", " \n"] {
            let err = protection.import(text).expect_err("nothing in it");
            assert!(err.to_string().contains("empty"), "{err}");
        }
        assert!(protection.is_empty());
    }

    // What an import reads: EIP-3076's shape, not the record's own.

    /// [`interchange`] as a JSON value, to change one part of it.
    fn history(key: u8, slot: Slot, source: Epoch, target: Epoch) -> serde_json::Value {
        serde_json::from_str(&interchange(0x42, key, slot, source, target)).expect("json")
    }

    const BLOCK: &str = "/data/0/signed_blocks/0";
    const ATTESTATION: &str = "/data/0/signed_attestations/0";

    /// `history` with the value at `pointer` replaced, or added to its object.
    fn with(
        mut history: serde_json::Value,
        pointer: &str,
        value: serde_json::Value,
    ) -> serde_json::Value {
        let (parent, member) = pointer.rsplit_once('/').expect("a pointer");
        history.pointer_mut(parent).expect("an object")[member] = value;
        history
    }

    /// EIP-3076 says which members an interchange has, not that it has no
    /// other. One its writer extended, at any level and with any value, is
    /// the history without the extension: the record it leaves is the same to
    /// the byte, and importing it again changes nothing.
    #[test]
    fn an_import_ignores_members_the_eip_does_not_define_at_every_level() {
        let plain = history(1, 97, 2, 3);
        let expected = tempfile::tempdir().expect("temp dir");
        open(expected.path(), &[], false)
            .expect("opens")
            .import(&plain.to_string())
            .expect("imports");
        let expected = stored(expected.path());

        let everywhere = [
            "/extension",
            "/metadata/extension",
            "/data/0/extension",
            "/data/0/signed_blocks/0/extension",
            "/data/0/signed_attestations/0/extension",
        ];
        let values = [
            serde_json::json!(null),
            serde_json::json!("0.1.0"),
            serde_json::json!(7),
            serde_json::json!({ "slot": "1000", "nested": [1, null, { "deep": [] }] }),
        ];
        let mut extended: Vec<serde_json::Value> = everywhere
            .iter()
            .flat_map(|pointer| values.iter().map(move |value| (pointer, value)))
            .map(|(pointer, value)| with(plain.clone(), pointer, value.clone()))
            .collect();
        extended.push(everywhere.iter().fold(plain, |history, pointer| {
            with(history, pointer, values[0].clone())
        }));

        for history in extended {
            let history = history.to_string();
            let dir = tempfile::tempdir().expect("temp dir");
            let mut protection = open(dir.path(), &[], false).expect("opens");
            for attempt in ["first", "second"] {
                let named = protection.import(&history).expect("imports");
                assert_eq!(named, 1, "{attempt}: {history}");
                assert_eq!(stored(dir.path()), expected, "{attempt}: {history}");
            }
            let staged = SlashingProtection::stage(&history).expect("stages");
            assert_eq!(staged.root(), root(0x42), "{history}");
        }
    }

    /// A `signing_root` may be left out or be a root. A `null` one is neither:
    /// the EIP types the member a string, so it is refused wherever it is.
    #[test]
    fn a_null_signing_root_is_refused_and_an_absent_one_is_not() {
        let signing_root = encode_hex(&root(0xab).0);
        for level in [BLOCK, ATTESTATION] {
            let member = format!("{level}/signing_root");
            let dir = tempfile::tempdir().expect("temp dir");
            let mut protection = open(dir.path(), &[], false).expect("opens");

            let null = with(history(1, 97, 2, 3), &member, serde_json::Value::Null).to_string();
            let err = protection.import(&null).expect_err("a null signing root");
            assert!(err.to_string().contains("malformed"), "{level}: {err}");
            SlashingProtection::stage(&null).expect_err("a null signing root");
            assert!(protection.is_empty(), "{level}");

            let absent = history(1, 97, 2, 3);
            protection.import(&absent.to_string()).expect("left out");
            let present = with(history(1, 98, 2, 4), &member, signing_root.clone().into());
            protection.import(&present.to_string()).expect("a root");
            assert!(propose(&mut protection, 1, 98).is_err(), "{level}");
            assert!(propose(&mut protection, 1, 99).is_ok(), "{level}");
        }
    }

    /// Every import that is refused leaves the record on disk as it was and the watermarks in memory where they were, though each of
    /// these would have raised them.
    #[test]
    fn a_refused_import_leaves_the_record_as_it_was() {
        use serde_json::json;

        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        protection
            .import(&interchange(0x42, 1, 97, 2, 3))
            .expect("imports");
        let before = stored(dir.path());

        let newer = || history(1, 200, 8, 9);
        let chain = "/metadata/genesis_validators_root";
        let digits = "42".repeat(32);
        let key = "01".repeat(48);
        let slot = "/data/0/signed_blocks/0/slot";
        let source = "/data/0/signed_attestations/0/source_epoch";
        let changed = |pointer: &str, value| with(newer(), pointer, value).to_string();
        let refused = [
            ("empty", String::new()),
            ("truncated", newer().to_string()[..150].to_string()),
            ("trailing text", format!("{} {{}}", newer())),
            ("another chain", interchange(0x99, 1, 200, 8, 9)),
            (
                "another version",
                changed("/metadata/interchange_format_version", json!("4")),
            ),
            (
                "no data",
                json!({ "metadata": newer()["metadata"] }).to_string(),
            ),
            ("no blocks", changed("/data/0/signed_blocks", json!(null))),
            (
                "positional interchange",
                json!([newer()["metadata"], newer()["data"]]).to_string(),
            ),
            (
                "positional metadata",
                changed("/metadata", json!(["5", encode_hex(&root(0x42).0)])),
            ),
            (
                "positional block",
                changed("/data/0/signed_blocks", json!([["200"]])),
            ),
            (
                "positional attestation",
                changed("/data/0/signed_attestations", json!([["8", "9"]])),
            ),
            ("unprefixed chain", changed(chain, json!(digits))),
            (
                "padded chain",
                changed(chain, json!(format!(" 0x{digits}"))),
            ),
            ("unprefixed pubkey", changed("/data/0/pubkey", json!(key))),
            (
                "padded pubkey",
                changed("/data/0/pubkey", json!(format!("0x{key} "))),
            ),
            ("bare slot", changed(slot, json!(200))),
            ("signed slot", changed(slot, json!("+200"))),
            ("padded slot", changed(slot, json!(" 200"))),
            ("zero-padded slot", changed(slot, json!("0200"))),
            (
                "slot past 64 bits",
                changed(slot, json!("18446744073709551616")),
            ),
            ("zero-padded epoch", changed(source, json!("08"))),
            ("source past target", changed(source, json!("10"))),
            (
                "null block signing root",
                changed("/data/0/signed_blocks/0/signing_root", json!(null)),
            ),
            (
                "null attestation signing root",
                changed("/data/0/signed_attestations/0/signing_root", json!(null)),
            ),
            (
                "short signing root",
                changed("/data/0/signed_blocks/0/signing_root", json!("0x42")),
            ),
        ];
        for (name, text) in refused {
            assert!(protection.import(&text).is_err(), "{name} must be refused");
            assert_eq!(stored(dir.path()), before, "{name}");
            protection
                .check_block(&pubkey(1), 98)
                .unwrap_or_else(|refusal| panic!("{name} raised a watermark: {refusal:?}"));
        }

        protection.import(&newer().to_string()).expect("imports");
        assert_ne!(stored(dir.path()), before);
    }

    /// A leanXMSS key's `pq_leaf_watermark`, which this client wrote in its
    /// version 5 exports before EIP-8559, is not an extension to leave out:
    /// the leaves it accounts for survive the import. On a BLS key's entry it
    /// is one, whatever it holds.
    #[test]
    fn a_leaf_watermark_is_kept_for_a_leanxmss_key_alone() {
        let key = XmssPubkey([0x5c; ethlambda_types::beacon::constants::XMSS_PUBLIC_KEY_SIZE]);
        let mut history = history(1, 97, 2, 3);
        let member = "/data/0/pq_leaf_watermark";
        history = with(history, member, serde_json::json!({ "not": "a number" }));
        let staged = SlashingProtection::stage(history.to_string()).expect("a BLS key's");
        assert!(staged.leaves.is_empty());

        let request_form = encode_hex(&key.to_request_key().0);
        history = with(history, "/data/0/pubkey", request_form.into());
        SlashingProtection::stage(history.to_string()).expect_err("no watermark");
        history = with(history, member, serde_json::json!("35777"));
        let staged = SlashingProtection::stage(history.to_string()).expect("a leanXMSS key's");
        assert_eq!(staged.leaves.get(&key), Some(&35_777));
    }

    /// What this client writes is what it imports: an export of validators
    /// with every combination of watermarks, at both ends of their range,
    /// becomes the same record elsewhere.
    #[test]
    fn an_export_imports_back_to_the_same_record() {
        let dir = tempfile::tempdir().expect("temp dir");
        let keys = [1, 2, 3, 4, 5];
        let mut protection = open(dir.path(), &keys, true).expect("init");
        propose(&mut protection, 2, 0).expect("propose");
        attest(&mut protection, 3, &data(0, 0, 0, 0xaa)).expect("attest");
        propose(&mut protection, 4, 97).expect("propose");
        attest(&mut protection, 4, &data(96, 2, 3, 0xaa)).expect("attest");
        propose(&mut protection, 5, u64::MAX).expect("propose");
        attest(&mut protection, 5, &data(0, u64::MAX - 1, u64::MAX, 0xaa)).expect("attest");

        let exported = protection.export(&keys.map(pubkey)).expect("exports");
        let other = tempfile::tempdir().expect("temp dir");
        let mut fresh = open(other.path(), &[], false).expect("opens");
        assert_eq!(fresh.import(&exported).expect("imports back"), keys.len());
        assert_eq!(stored(other.path()), stored(dir.path()));
    }

    #[test]
    fn an_unregistered_key_is_refused_on_a_persisted_record() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        assert_eq!(propose(&mut protection, 2, 97), Err(Refusal::Unregistered));
        assert_eq!(
            attest(&mut protection, 2, &data(96, 2, 3, 0xaa)),
            Err(Refusal::Unregistered)
        );
    }

    // Where the record is kept: the database, and the marker in place of the
    // file earlier releases kept it in.

    /// An earlier release's record, all of it in `slashing_protection.json`,
    /// is moved into the database, and the marker takes its place.
    #[test]
    fn an_earlier_release_record_is_moved_into_the_database() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(marker(dir.path()), interchange(0x42, 1, 97, 2, 3)).expect("write");

        let mut protection = open(dir.path(), &[1], false).expect("moves the record");
        assert!(propose(&mut protection, 1, 97).is_err());
        assert!(attest(&mut protection, 1, &data(96, 2, 3, 0xbb)).is_err());
        drop(protection);

        let expected = tempfile::tempdir().expect("temp dir");
        open(expected.path(), &[], false)
            .expect("opens")
            .import(&interchange(0x42, 1, 97, 2, 3))
            .expect("imports");
        assert_eq!(stored(dir.path()), stored(expected.path()));
        assert_eq!(
            file::read_top_level(&marker(dir.path())).expect("reads"),
            file::TopLevel::Marker(root(0x42))
        );
        let mut protection = open(dir.path(), &[1], false).expect("reopens");
        assert!(propose(&mut protection, 1, 97).is_err());
        assert!(propose(&mut protection, 1, 98).is_ok());
    }

    /// A move cut short, the database written and the old record still in
    /// place, is done again at the next start, and lowers nothing the
    /// database had moved past since.
    #[test]
    fn a_move_cut_short_is_done_again_and_lowers_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        {
            let mut protection = open(dir.path(), &[1], true).expect("init");
            propose(&mut protection, 1, 200).expect("propose");
        }
        // An earlier release's record put back: lower for key 1, and the
        // only record of key 3.
        let earlier = format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{}"}},"data":[{},{}]}}"#,
            encode_hex(&root(0x42).0),
            entry(1, 97, 2, 3),
            entry(3, 50, 1, 2),
        );
        std::fs::write(marker(dir.path()), earlier).expect("write");

        let mut protection = open(dir.path(), &[1, 3], false).expect("moves again");
        assert!(
            propose(&mut protection, 1, 200).is_err(),
            "kept the database's"
        );
        assert!(propose(&mut protection, 1, 201).is_ok());
        assert!(
            propose(&mut protection, 3, 50).is_err(),
            "moved the record's"
        );
        assert!(attest(&mut protection, 3, &data(64, 1, 2, 0xaa)).is_err());
        drop(protection);
        assert_eq!(
            file::read_top_level(&marker(dir.path())).expect("reads"),
            file::TopLevel::Marker(root(0x42))
        );
        let mut protection = open(dir.path(), &[1, 3], false).expect("reopens");
        assert!(propose(&mut protection, 3, 50).is_err(), "written at start");
    }

    /// An earlier release reads the marker as an interchange of a version it
    /// does not know, and refuses it, saying why, instead of taking the
    /// directory for one with nothing signed.
    #[test]
    fn an_earlier_release_refuses_the_marker() {
        let dir = tempfile::tempdir().expect("temp dir");
        drop(open(dir.path(), &[1], true).expect("init"));

        let text = std::fs::read_to_string(marker(dir.path())).expect("reads");
        let refusal = file::parse(&text).expect_err("not a version 5 interchange");
        assert!(refusal.contains("too old to read"), "{refusal}");
        assert!(refusal.contains("expected \"5\""), "{refusal}");
    }

    /// An offline open writes nothing, not even an earlier release's record
    /// moved, so an export needs no write access; the first change moves it.
    #[test]
    fn an_offline_open_moves_the_earlier_record_at_its_first_change() {
        let dir = tempfile::tempdir().expect("temp dir");
        let earlier = interchange(0x42, 1, 97, 2, 3);
        std::fs::write(marker(dir.path()), &earlier).expect("write");

        let mut protection = SlashingProtection::open_offline(dir.path(), None).expect("opens");
        let exported = protection.export(&[pubkey(1)]).expect("exports");
        assert_eq!(exported, earlier);
        assert_eq!(
            std::fs::read_to_string(marker(dir.path())).expect("reads"),
            earlier
        );
        assert!(!database_path(dir.path()).exists());

        protection
            .import(&interchange(0x42, 2, 10, 0, 1))
            .expect("imports");
        drop(protection);
        assert_eq!(
            file::read_top_level(&marker(dir.path())).expect("reads"),
            file::TopLevel::Marker(root(0x42))
        );
        let mut protection = open(dir.path(), &[1, 2], false).expect("both moved");
        assert!(propose(&mut protection, 1, 97).is_err());
        assert!(propose(&mut protection, 2, 10).is_err());
    }

    /// The marker says the record was moved into the database: with the
    /// database gone, the directory has lost its record, which is refused
    /// rather than started over, `--init-slashing-protection` or not.
    #[test]
    fn a_marker_without_its_database_fails_closed() {
        let dir = tempfile::tempdir().expect("temp dir");
        drop(open(dir.path(), &[1], true).expect("init"));
        std::fs::remove_file(database_path(dir.path())).expect("removes");

        for init in [false, true] {
            let err = open(dir.path(), &[1], init).expect_err("no database");
            assert!(err.to_string().contains("restore it"), "{err}");
        }
        let err = SlashingProtection::open_offline(dir.path(), Some(root(0x42)))
            .expect_err("no database");
        assert!(err.to_string().contains("restore it"), "{err}");
    }

    /// One directory holds one chain's record: a marker or an earlier
    /// release's record naming another chain than the database is refused.
    #[test]
    fn a_database_and_a_marker_of_two_chains_fail_closed() {
        let other_chain = [
            file::render_marker(root(0x43)),
            interchange(0x43, 1, 97, 2, 3),
        ];
        for contents in other_chain {
            let dir = tempfile::tempdir().expect("temp dir");
            drop(open(dir.path(), &[1], true).expect("init"));
            std::fs::write(marker(dir.path()), &contents).expect("write");

            let err = open(dir.path(), &[1], false).expect_err("two chains");
            assert!(err.to_string().contains("one chain's record"), "{err}");
            let err = SlashingProtection::open_offline(dir.path(), None).expect_err("two chains");
            assert!(err.to_string().contains("one chain's record"), "{err}");
        }
    }

    /// A record that cannot be written is found at startup, before anything
    /// is signed, though nothing at startup had to change it.
    #[cfg(unix)]
    #[test]
    fn a_record_that_cannot_be_written_fails_at_startup() {
        use std::os::unix::fs::PermissionsExt as _;

        if running_as_root() {
            eprintln!("skipped: root bypasses file permissions");
            return;
        }
        let dir = tempfile::tempdir().expect("temp dir");
        drop(open(dir.path(), &[1], true).expect("init"));
        let path = database_path(dir.path());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).expect("chmod");

        let err = open(dir.path(), &[1], false).expect_err("read-only record");
        assert!(err.to_string().contains("could not write"), "{err}");
    }

    // The write-ahead log: what the running record writes, how it stops, and
    // what a crash or a copy leaves.

    /// The file names in `dir`, sorted.
    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("lists")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn wal_path(dir: &Path) -> PathBuf {
        database::sibling(&database_path(dir), "-wal")
    }

    /// Copy the record in `from` into `to` as a crash, or a backup taken
    /// while the client runs, would leave it: the database, with its
    /// write-ahead log or without it.
    fn copy_record(from: &Path, to: &Path, with_wal: bool) {
        std::fs::copy(database_path(from), database_path(to)).expect("copies the database");
        if with_wal {
            std::fs::copy(wal_path(from), wal_path(to)).expect("copies the write-ahead log");
        }
    }

    /// A running record in `dir` with one attestation batch and two blocks
    /// in its logs, not yet folded: key 1 and 2 attested (2, 3), key 3
    /// attested (3, 4), key 1 proposed 97 and key 2 98.
    fn running_with_logs(dir: &Path) -> SlashingProtection {
        let mut protection = open(dir, &[1, 2, 3], true).expect("init");
        protection
            .check_and_record_attestations(&[pubkey(1), pubkey(2)], &data(96, 2, 3, 0xaa))
            .expect("written");
        attest(&mut protection, 3, &data(128, 3, 4, 0xaa)).expect("attest");
        propose(&mut protection, 1, 97).expect("propose");
        propose(&mut protection, 2, 98).expect("propose");
        let database = protection.database_for_tests();
        assert_eq!(database.count("attestation_log"), 2);
        assert_eq!(database.count("block_log"), 2);
        protection
    }

    /// What [`running_with_logs`] recorded is refused, and the next message
    /// for each key is not.
    fn remembers_the_logs(protection: &mut SlashingProtection) {
        assert!(attest(protection, 1, &data(96, 2, 3, 0xbb)).is_err());
        assert!(attest(protection, 2, &data(96, 2, 3, 0xbb)).is_err());
        assert!(attest(protection, 3, &data(128, 3, 4, 0xbb)).is_err());
        assert!(propose(protection, 1, 97).is_err());
        assert!(propose(protection, 2, 98).is_err());
        assert!(attest(protection, 1, &data(160, 3, 5, 0xcc)).is_ok());
        assert!(propose(protection, 2, 99).is_ok());
    }

    /// The running record keeps a write-ahead log and no `-shm`, and a clean
    /// stop leaves the database alone: logs folded, `clean_shutdown = 1`, in
    /// rollback mode, readable by plain SQLite and by an export from a
    /// directory and a file nobody may write.
    #[cfg(unix)]
    #[test]
    fn a_clean_stop_leaves_a_single_file_readable_from_a_read_only_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = running_with_logs(dir.path());
        let running = [
            file::MARKER_NAME.to_string(),
            database::FILE_NAME.to_string(),
            format!("{}-wal", database::FILE_NAME),
        ];
        assert_eq!(files(dir.path()), running, "no -shm and no journal");
        let before = stored(dir.path());
        protection.close().expect("closes");
        let err = protection
            .check_and_record_block(&pubkey(1), 200)
            .expect_err("a closed record writes nothing");
        assert!(err.to_string().contains("closed"), "{err}");
        drop(protection);

        assert_eq!(files(dir.path()), [file::MARKER_NAME, database::FILE_NAME]);
        let bytes = std::fs::read(database_path(dir.path())).expect("reads");
        assert_eq!((bytes[18], bytes[19]), (1, 1), "rollback mode");
        let read_only =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let count = |connection: &rusqlite::Connection, sql: &str| -> i64 {
            connection
                .query_row(sql, [], |row| row.get(0))
                .expect("queries")
        };
        {
            let plain = rusqlite::Connection::open_with_flags(database_path(dir.path()), read_only)
                .expect("opens");
            assert_eq!(count(&plain, "SELECT count(*) FROM attestation_log"), 0);
            assert_eq!(count(&plain, "SELECT count(*) FROM block_log"), 0);
            assert_eq!(count(&plain, "SELECT clean_shutdown FROM chain"), 1);
        }
        assert_eq!(stored(dir.path()), before);

        if running_as_root() {
            eprintln!("skipped the read-only half: root bypasses permissions");
            return;
        }
        let record = database_path(dir.path());
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o400)).expect("chmod");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500))
            .expect("chmod");
        let exported = SlashingProtection::open_offline(dir.path(), None)
            .and_then(|protection| protection.export(&[pubkey(1)]));
        let plain = rusqlite::Connection::open_with_flags(&record, read_only)
            .map(|plain| count(&plain, "SELECT count(*) FROM validator_watermarks"));
        let after = files(dir.path());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod back");

        let exported = exported.expect("an export from a directory nobody may write");
        let json: serde_json::Value = serde_json::from_str(&exported).expect("json");
        assert_eq!(json["data"][0]["signed_blocks"][0]["slot"], "97");
        assert_eq!(plain.expect("plain SQLite reads it read-only"), 3);
        assert_eq!(after, [file::MARKER_NAME, database::FILE_NAME]);
    }

    /// A crash leaves the database and its write-ahead log: a start on the
    /// two recovers every attestation and block the logs held, folds them,
    /// and is a clean record again once stopped.
    #[test]
    fn a_crash_is_recovered_from_the_write_ahead_log() {
        let dir = tempfile::tempdir().expect("temp dir");
        let protection = running_with_logs(dir.path());
        let crashed = tempfile::tempdir().expect("temp dir");
        copy_record(dir.path(), crashed.path(), true);
        drop(protection);

        let mut recovered = open(crashed.path(), &[1, 2, 3], false).expect("recovers");
        let database = recovered.database_for_tests();
        assert_eq!(database.count("attestation_log"), 0, "folded at the start");
        assert_eq!(database.count("block_log"), 0, "folded at the start");
        remembers_the_logs(&mut recovered);
        drop(recovered);
        assert_eq!(
            files(crashed.path()),
            [file::MARKER_NAME, database::FILE_NAME]
        );
        let mut reopened = open(crashed.path(), &[1, 2, 3], false).expect("reopens");
        assert!(
            propose(&mut reopened, 2, 99).is_err(),
            "kept after recovery"
        );
    }

    /// An export of a crashed record reads the write-ahead log, never the
    /// database without it, and writes nothing: no file changes, none is
    /// added.
    #[test]
    fn an_export_of_a_crashed_record_reads_its_write_ahead_log_and_writes_nothing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let protection = running_with_logs(dir.path());
        let crashed = tempfile::tempdir().expect("temp dir");
        copy_record(dir.path(), crashed.path(), true);
        drop(protection);
        let before = (
            files(crashed.path()),
            database::raw_bytes(&database_path(crashed.path())),
        );

        let offline = SlashingProtection::open_offline(crashed.path(), None).expect("opens");
        let exported = offline.export(&[pubkey(1), pubkey(3)]).expect("exports");
        drop(offline);
        let json: serde_json::Value = serde_json::from_str(&exported).expect("json");
        assert_eq!(json["data"][0]["signed_blocks"][0]["slot"], "97");
        assert_eq!(
            json["data"][1]["signed_attestations"][0]["target_epoch"],
            "4"
        );
        let after = (
            files(crashed.path()),
            database::raw_bytes(&database_path(crashed.path())),
        );
        assert_eq!(after, before);
    }

    /// An import into a crashed record folds what the logs held, takes the
    /// record out of WAL mode and leaves it a single file.
    #[test]
    fn an_import_into_a_crashed_record_folds_it_and_leaves_a_single_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let protection = running_with_logs(dir.path());
        let crashed = tempfile::tempdir().expect("temp dir");
        copy_record(dir.path(), crashed.path(), true);
        drop(protection);

        let mut offline = SlashingProtection::open_offline(crashed.path(), None).expect("opens");
        offline
            .import(&interchange(0x42, 4, 10, 0, 1))
            .expect("imports");
        drop(offline);
        assert_eq!(
            files(crashed.path()),
            [file::MARKER_NAME, database::FILE_NAME],
            "the database alone, and the marker the first write leaves"
        );

        let mut reopened = open(crashed.path(), &[1, 2, 3, 4], false).expect("reopens");
        remembers_the_logs(&mut reopened);
        assert!(propose(&mut reopened, 4, 10).is_err(), "the import");
    }

    /// The database copied without its write-ahead log while the client
    /// runs lacks the latest commits, and is refused by every open, naming
    /// the missing file, rather than read; and refusing it leaves nothing
    /// beside it that would let a second attempt through.
    #[test]
    fn a_copy_without_its_write_ahead_log_fails_closed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let _protection = running_with_logs(dir.path());
        let stale = tempfile::tempdir().expect("temp dir");
        copy_record(dir.path(), stale.path(), false);

        for attempt in 0..2 {
            let err = open(stale.path(), &[1, 2, 3], false).expect_err("a stale copy");
            assert!(err.to_string().contains("-wal"), "{attempt}: {err}");
            let err = open(stale.path(), &[1, 2, 3], true).expect_err("a stale copy");
            assert!(err.to_string().contains("-wal"), "{attempt}: {err}");
            let err =
                SlashingProtection::open_offline(stale.path(), None).expect_err("a stale copy");
            assert!(err.to_string().contains("-wal"), "{attempt}: {err}");
            assert_eq!(files(stale.path()), [database::FILE_NAME], "{attempt}");
        }
    }

    /// A clean stop's last checkpoint has carried everything into the
    /// database, `clean_shutdown = 1` included, before the `-wal` is deleted
    /// and the header goes back to rollback mode. A crash in between leaves a
    /// WAL database with no `-wal` that is complete, and it opens. In a
    /// directory whose name a SQLite URI would misread unescaped.
    #[test]
    fn a_checkpointed_wal_database_without_its_wal_opens() {
        let parent = tempfile::tempdir().expect("temp dir");
        let dir = parent.path().join("keys?mode=rw#a%20b c");
        std::fs::create_dir(&dir).expect("creates");
        drop(running_with_logs(&dir));
        {
            // The header in WAL mode, as the last checkpoint leaves it; the
            // default close checkpoints and deletes the `-wal`.
            let plain = rusqlite::Connection::open(database_path(&dir)).expect("opens");
            let mode: String = plain
                .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
                .expect("switches");
            assert_eq!(mode, "wal");
        }
        let bytes = std::fs::read(database_path(&dir)).expect("reads");
        assert_eq!((bytes[18], bytes[19]), (2, 2), "WAL mode");
        assert_eq!(files(&dir), [file::MARKER_NAME, database::FILE_NAME]);

        let offline = SlashingProtection::open_offline(&dir, None).expect("opens offline");
        assert!(offline.check_block(&pubkey(2), 98).is_err());
        drop(offline);
        assert_eq!(
            files(&dir),
            [file::MARKER_NAME, database::FILE_NAME],
            "read through `immutable`, creating nothing"
        );
        let mut protection = open(&dir, &[1, 2, 3], false).expect("opens");
        remembers_the_logs(&mut protection);
    }

    /// A crashed record in a directory nobody may write: read with its
    /// write-ahead log when the database file can be opened for writing,
    /// which writes nothing; refused, naming the `-wal`, when it cannot,
    /// rather than read without it.
    #[cfg(unix)]
    #[test]
    fn a_crashed_record_in_a_read_only_directory_is_never_read_without_its_wal() {
        use std::os::unix::fs::PermissionsExt as _;

        if running_as_root() {
            eprintln!("skipped: root bypasses permissions");
            return;
        }
        let dir = tempfile::tempdir().expect("temp dir");
        let protection = running_with_logs(dir.path());
        let crashed = tempfile::tempdir().expect("temp dir");
        copy_record(dir.path(), crashed.path(), true);
        drop(protection);
        let record = database_path(crashed.path());
        let before = (files(crashed.path()), database::raw_bytes(&record));
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod")
        };

        mode(&record, 0o400);
        mode(crashed.path(), 0o500);
        let refused = SlashingProtection::open_offline(crashed.path(), None).map(drop);
        mode(&record, 0o600);
        let exported = SlashingProtection::open_offline(crashed.path(), None)
            .and_then(|protection| protection.export(&[pubkey(1)]));
        mode(crashed.path(), 0o700);

        let err = refused.expect_err("a read-only file cannot be read with its -wal");
        assert!(err.to_string().contains("-wal"), "{err}");
        let exported = exported.expect("a writable file is read with its -wal");
        let json: serde_json::Value = serde_json::from_str(&exported).expect("json");
        assert_eq!(json["data"][0]["signed_blocks"][0]["slot"], "97");
        assert_eq!(
            (files(crashed.path()), database::raw_bytes(&record)),
            before
        );
    }

    /// A companion file that is not a regular file is refused before SQLite
    /// can follow it or replace it.
    #[cfg(unix)]
    #[test]
    fn a_companion_that_is_not_a_regular_file_fails_closed() {
        for suffix in ["-wal", "-shm", "-journal"] {
            let dir = tempfile::tempdir().expect("temp dir");
            drop(open(dir.path(), &[1], true).expect("init"));
            let companion = database::sibling(&database_path(dir.path()), suffix);
            std::os::unix::fs::symlink(dir.path().join("elsewhere"), &companion).expect("symlinks");

            let err = open(dir.path(), &[1], false).expect_err("a symlinked companion");
            assert!(
                err.to_string().contains("not a regular file"),
                "{suffix}: {err}"
            );
            let err = SlashingProtection::open_offline(dir.path(), None)
                .expect_err("a symlinked companion");
            assert!(
                err.to_string().contains("not a regular file"),
                "{suffix}: {err}"
            );
            assert!(
                std::fs::symlink_metadata(&companion)
                    .expect("still there")
                    .file_type()
                    .is_symlink(),
                "{suffix}: the symlink must not have been replaced"
            );
        }
    }

    /// A non-empty `-wal` beside a database not in WAL mode is from some other
    /// database, or another moment of this one: SQLite would read pages from
    /// it, so it is refused. An empty one, which a crash just before the
    /// switch to WAL leaves, holds nothing, and is accepted.
    #[test]
    fn a_wal_beside_a_database_not_in_wal_mode_fails_closed_unless_empty() {
        let dir = tempfile::tempdir().expect("temp dir");
        {
            let mut protection = open(dir.path(), &[1], true).expect("init");
            propose(&mut protection, 1, 97).expect("propose");
        }
        std::fs::write(wal_path(dir.path()), vec![0x37; 4152]).expect("writes");
        let err = open(dir.path(), &[1], false).expect_err("a stray write-ahead log");
        assert!(err.to_string().contains("not in WAL mode"), "{err}");
        let err = SlashingProtection::open_offline(dir.path(), None).expect_err("stray");
        assert!(err.to_string().contains("not in WAL mode"), "{err}");

        std::fs::write(wal_path(dir.path()), "").expect("empties");
        let mut protection = open(dir.path(), &[1], false).expect("an empty one holds nothing");
        assert!(propose(&mut protection, 1, 97).is_err());
    }

    /// A close that fails leaves the files as a crash would, the write-ahead
    /// log with them, and the next start recovers what the logs held rather
    /// than refuse the database as a copy taken without it.
    #[test]
    fn a_failed_close_leaves_the_logs_for_the_next_start() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = running_with_logs(dir.path());
        protection.refuse_writes();
        drop(protection);
        assert!(wal_path(dir.path()).exists(), "the -wal is kept");

        let mut recovered = open(dir.path(), &[1, 2, 3], false).expect("recovers");
        remembers_the_logs(&mut recovered);
    }

    /// `compact_if_due` folds the logs into the rows once
    /// [`database::COMPACT_LOG_ENTRIES`] writes have built up, empties them
    /// and truncates the write-ahead log, changing no watermark.
    #[test]
    fn compaction_folds_the_logs_and_truncates_the_write_ahead_log() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1, 2], true).expect("init");
        for epoch in 1..database::COMPACT_LOG_ENTRIES as u64 {
            attest(
                &mut protection,
                1,
                &data(epoch * 32, epoch - 1, epoch, 0xaa),
            )
            .expect("attest");
        }
        assert!(!protection.compact_if_due().expect("not due"));
        propose(&mut protection, 2, 97).expect("the write that makes it due");
        let before = stored(dir.path());
        assert!(wal_path(dir.path()).metadata().expect("exists").len() > 0);

        assert!(protection.compact_if_due().expect("folds"));
        let database = protection.database_for_tests();
        assert_eq!(database.count("attestation_log"), 0);
        assert_eq!(database.count("block_log"), 0);
        assert_eq!(database.pending_writes(), 0);
        assert_eq!(
            wal_path(dir.path()).metadata().expect("still there").len(),
            0,
            "truncated, not deleted"
        );
        assert_eq!(stored(dir.path()), before);
        assert!(!protection.compact_if_due().expect("nothing to fold"));
        drop(protection);

        let mut reopened = open(dir.path(), &[1, 2], false).expect("reopens");
        let last = database::COMPACT_LOG_ENTRIES as u64 - 1;
        assert!(attest(&mut reopened, 1, &data(last * 32, last - 1, last, 0xbb)).is_err());
        assert!(propose(&mut reopened, 2, 97).is_err());
        assert!(attest(&mut reopened, 1, &data(0, last, last + 1, 0xbb)).is_ok());
    }

    /// With nothing calling `compact_if_due`, the write that brings the
    /// uncompacted writes to [`database::MAX_UNCOMPACTED_LOG_ENTRIES`] folds
    /// them, so the write-ahead log stays bounded.
    #[test]
    fn the_write_ahead_log_is_folded_regardless_past_its_bound() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open(dir.path(), &[1], true).expect("init");
        for slot in 1..database::MAX_UNCOMPACTED_LOG_ENTRIES as u64 {
            propose(&mut protection, 1, slot).expect("propose");
        }
        let database = protection.database_for_tests();
        assert_eq!(
            database.pending_writes(),
            database::MAX_UNCOMPACTED_LOG_ENTRIES - 1
        );
        propose(&mut protection, 1, 5000).expect("the write that reaches the bound");
        let database = protection.database_for_tests();
        assert_eq!(database.pending_writes(), 0);
        assert_eq!(database.count("block_log"), 0);
        assert!(propose(&mut protection, 1, 5000).is_err());
    }

    // The same, for leanXMSS keys, whose leaves are logged too.

    fn leanxmss(byte: u8) -> XmssPubkey {
        XmssPubkey([byte; 40])
    }

    fn open_leanxmss(dir: &Path, keys: &[u8], init: bool) -> Result<SlashingProtection> {
        let keys: Vec<BlsPubkey> = keys
            .iter()
            .map(|byte| leanxmss(*byte).to_request_key())
            .collect();
        SlashingProtection::open(dir, root(0x42), &keys, init)
    }

    /// `keys` each signing `signing` at its next leaf, as
    /// [`crate::pq::reserve_leaves`] records a batch.
    fn sign(
        protection: &mut SlashingProtection,
        keys: &[u8],
        signing: PqSigning,
    ) -> Vec<std::result::Result<(), Refusal>> {
        let signatures: Vec<(XmssPubkey, u64)> = keys
            .iter()
            .map(|byte| {
                let pubkey = leanxmss(*byte);
                (pubkey, protection.next_leaf(&pubkey).unwrap_or(0))
            })
            .collect();
        protection
            .record_pq_signatures(&signatures, &signing)
            .expect("the record is written")
    }

    fn next_leaves(protection: &SlashingProtection, keys: &[u8]) -> Vec<Option<u64>> {
        let next = |byte: &u8| protection.next_leaf(&leanxmss(*byte));
        keys.iter().map(next).collect()
    }

    /// How many rows each log holds: attestations, blocks, leaves.
    fn logged(protection: &mut SlashingProtection) -> [i64; 3] {
        let database = protection.database_for_tests();
        ["attestation_log", "block_log", "leaf_log"].map(|log| database.count(log))
    }

    /// A running record in `dir` with a PQ slot's writes in its logs, not yet
    /// folded: leanXMSS keys 1 and 2 attested (2, 3), key 1 proposed 97 and
    /// signed its envelope, and keys 2 and 3 voted on the payload. From leaf
    /// 1 each, that leaves their next leaves at 4, 3 and 2.
    fn running_with_leaf_logs(dir: &Path) -> SlashingProtection {
        let mut protection = open_leanxmss(dir, &[1, 2, 3], true).expect("init");
        protection
            .raise_leaves([1, 2, 3].map(|byte| (leanxmss(byte), 1)))
            .expect("starts the leaves");
        assert_eq!(logged(&mut protection), [0, 0, 0], "started as rows");
        let started = protection.database_for_tests().pending_writes();

        let vote = PqSigning::Attestation(data(96, 2, 3, 0xaa));
        for (keys, signing) in [
            (&[1, 2][..], vote),
            (&[1], PqSigning::Block(97)),
            (&[1], PqSigning::Unslashable),
            (&[2, 3], PqSigning::Unslashable),
        ] {
            let verdicts = sign(&mut protection, keys, signing);
            assert!(verdicts.iter().all(|verdict| verdict.is_ok()));
        }
        assert_eq!(logged(&mut protection), [1, 1, 4]);
        let database = protection.database_for_tests();
        assert_eq!(database.pending_writes() - started, 4, "one commit each");
        protection
    }

    /// What [`running_with_leaf_logs`] recorded is refused and takes no leaf,
    /// and what each key signs next takes its next one.
    fn remembers_the_leaf_logs(protection: &mut SlashingProtection) {
        assert_eq!(
            next_leaves(protection, &[1, 2, 3]),
            [Some(4), Some(3), Some(2)]
        );
        let double_vote = PqSigning::Attestation(data(96, 2, 3, 0xbb));
        let verdicts = sign(protection, &[1, 2], double_vote);
        assert!(verdicts.iter().all(|verdict| verdict.is_err()));
        assert!(sign(protection, &[1], PqSigning::Block(97))[0].is_err());
        assert_eq!(
            next_leaves(protection, &[1, 2, 3]),
            [Some(4), Some(3), Some(2)]
        );
        let next_vote = PqSigning::Attestation(data(128, 3, 4, 0xcc));
        let verdicts = sign(protection, &[1, 2, 3], next_vote);
        assert!(verdicts.iter().all(|verdict| verdict.is_ok()));
        assert!(sign(protection, &[1], PqSigning::Block(98))[0].is_ok());
        assert_eq!(
            next_leaves(protection, &[1, 2, 3]),
            [Some(6), Some(4), Some(3)]
        );
    }

    /// A crash with a PQ slot's writes in all three logs: the next start
    /// recovers every leaf with the watermarks it was recorded with, folds
    /// them, and stops clean.
    #[test]
    fn a_crash_is_recovered_with_every_leaf_the_logs_held() {
        let dir = tempfile::tempdir().expect("temp dir");
        let protection = running_with_leaf_logs(dir.path());
        let crashed = tempfile::tempdir().expect("temp dir");
        copy_record(dir.path(), crashed.path(), true);
        drop(protection);

        let mut recovered = open_leanxmss(crashed.path(), &[1, 2, 3], false).expect("recovers");
        assert_eq!(logged(&mut recovered), [0, 0, 0], "folded at the start");
        remembers_the_leaf_logs(&mut recovered);
        drop(recovered);
        assert_eq!(
            files(crashed.path()),
            [file::MARKER_NAME, database::FILE_NAME]
        );
        let reopened = open_leanxmss(crashed.path(), &[1, 2, 3], false).expect("reopens");
        assert_eq!(
            next_leaves(&reopened, &[1, 2, 3]),
            [Some(6), Some(4), Some(3)],
            "kept after recovery"
        );
    }

    /// `compact_if_due` folds the leaves with the watermarks: the logs empty,
    /// the write-ahead log truncated, and no leaf lowered, neither in memory
    /// nor for the next start.
    #[test]
    fn compaction_folds_the_leaf_log_and_never_lowers_a_leaf() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = running_with_leaf_logs(dir.path());
        while protection.database_for_tests().pending_writes() + 1 < database::COMPACT_LOG_ENTRIES {
            assert!(sign(&mut protection, &[3], PqSigning::Unslashable)[0].is_ok());
        }
        assert!(!protection.compact_if_due().expect("not due"));
        assert!(sign(&mut protection, &[2], PqSigning::Unslashable)[0].is_ok());
        let leaves = next_leaves(&protection, &[1, 2, 3]);
        assert_eq!(leaves[..2], [Some(4), Some(4)]);
        let before = stored(dir.path());
        assert!(wal_path(dir.path()).metadata().expect("exists").len() > 0);

        assert!(protection.compact_if_due().expect("folds"));
        assert_eq!(logged(&mut protection), [0, 0, 0]);
        let database = protection.database_for_tests();
        assert_eq!(database.pending_writes(), 0);
        assert_eq!(database.count("leanxmss_leaves"), 3);
        assert_eq!(
            wal_path(dir.path()).metadata().expect("still there").len(),
            0,
            "truncated, not deleted"
        );
        assert_eq!(stored(dir.path()), before);
        assert_eq!(next_leaves(&protection, &[1, 2, 3]), leaves);
        assert!(!protection.compact_if_due().expect("nothing to fold"));

        // What is logged after a fold is read on top of the folded rows.
        assert!(sign(&mut protection, &[1], PqSigning::Unslashable)[0].is_ok());
        let (_, rows) = database::read_copy(&database_path(dir.path()));
        assert_eq!(rows.leaves[&leanxmss(1)], 5);
        assert_eq!(Some(rows.leaves[&leanxmss(3)]), leaves[2]);
    }

    /// A key slashing protection refuses is in neither log, whatever the rest
    /// of its batch signs, and a batch refused whole writes nothing.
    #[test]
    fn a_refused_key_logs_neither_its_vote_nor_its_leaf() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = running_with_leaf_logs(dir.path());
        let writes = protection.database_for_tests().pending_writes();

        let vote = PqSigning::Attestation(data(97, 2, 3, 0xbb));
        assert!(
            sign(&mut protection, &[1, 2], vote)
                .iter()
                .all(|v| v.is_err())
        );
        assert_eq!(logged(&mut protection), [1, 1, 4], "nothing to write");
        assert_eq!(protection.database_for_tests().pending_writes(), writes);

        let verdicts = sign(&mut protection, &[1, 3], vote);
        assert!(verdicts[0].is_err() && verdicts[1].is_ok());
        assert_eq!(logged(&mut protection), [2, 1, 5]);
        let (_, rows) = database::read_copy(&database_path(dir.path()));
        assert_eq!(rows, protection.rows);
        assert_eq!(rows.leaves[&leanxmss(1)], 4, "it took no leaf");
        assert_eq!(rows.leaves[&leanxmss(3)], 3);
    }

    /// A key whose leaves the record does not hold yet has no row for a log
    /// to name: its first is written as a row, with what it signs, in one
    /// transaction, and logged from then on.
    #[test]
    fn the_first_leaf_of_a_key_is_written_as_a_row() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = open_leanxmss(dir.path(), &[1], true).expect("init");
        assert!(sign(&mut protection, &[1], PqSigning::Block(97))[0].is_ok());
        assert_eq!(logged(&mut protection), [0, 0, 0]);
        assert_eq!(protection.database_for_tests().count("leanxmss_leaves"), 1);
        assert!(sign(&mut protection, &[1], PqSigning::Block(98))[0].is_ok());
        assert_eq!(logged(&mut protection), [0, 1, 1]);
        drop(protection);

        let mut reopened = open_leanxmss(dir.path(), &[1], false).expect("reopens");
        assert_eq!(reopened.next_leaf(&leanxmss(1)), Some(2));
        assert!(sign(&mut reopened, &[1], PqSigning::Block(98))[0].is_err());
    }

    /// A clean stop after PQ writes leaves the database alone, every leaf
    /// folded into its row, `clean_shutdown = 1`, readable by plain SQLite
    /// and by an EIP-8559 export from a directory and a file nobody may
    /// write.
    #[cfg(unix)]
    #[test]
    fn a_clean_stop_after_pq_writes_leaves_a_single_readable_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("temp dir");
        let mut protection = running_with_leaf_logs(dir.path());
        let before = stored(dir.path());
        protection.close().expect("closes");
        protection
            .record_pq_signatures(&[(leanxmss(1), 4)], &PqSigning::Unslashable)
            .expect_err("a closed record hands out no leaf");
        assert_eq!(protection.next_leaf(&leanxmss(1)), Some(4));
        drop(protection);

        assert_eq!(files(dir.path()), [file::MARKER_NAME, database::FILE_NAME]);
        let record = database_path(dir.path());
        let bytes = std::fs::read(&record).expect("reads");
        assert_eq!((bytes[18], bytes[19]), (1, 1), "rollback mode");
        assert_eq!(stored(dir.path()), before);

        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod")
        };
        mode(&record, 0o400);
        mode(dir.path(), 0o500);
        let exported = SlashingProtection::open_offline(dir.path(), None)
            .and_then(|protection| protection.export_leanxmss(&[leanxmss(1)]));
        let read_only =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let plain = rusqlite::Connection::open_with_flags(&record, read_only).and_then(|plain| {
            let count = |sql: &str| plain.query_row(sql, [], |row| row.get::<_, i64>(0));
            Ok([
                count("SELECT clean_shutdown FROM chain")?,
                count("SELECT count(*) FROM leaf_log")?,
                count("SELECT count(*) FROM attestation_log")?,
                count("SELECT count(*) FROM block_log")?,
                count("SELECT sum(next_leaf) FROM leanxmss_leaf_counters")?,
            ])
        });
        let after = files(dir.path());
        mode(dir.path(), 0o700);

        let exported = exported.expect("an export from a directory nobody may write");
        let json: serde_json::Value = serde_json::from_str(&exported).expect("json");
        assert_eq!(json["data"][0]["signed_blocks"][0]["slot"], "97");
        assert_eq!(json["data"][0]["used_leaf_ranges"][0]["last"], "3");
        assert_eq!(plain.expect("plain SQLite reads it"), [1, 0, 0, 0, 9]);
        assert_eq!(after, [file::MARKER_NAME, database::FILE_NAME]);
    }

    /// A leaf log that names no key, or is not whole, and a leanXMSS key
    /// without its leaves or leaves without their key, are refused by a start
    /// and by an offline open, whatever the flag says: a leaf read too low
    /// would sign twice.
    #[test]
    fn damaged_leaves_fail_closed() {
        for (name, sql, expected) in [
            (
                "an unknown key",
                "INSERT INTO leaf_log (updates) VALUES (x'090000000200000000000000')",
                "it names leanXMSS key 9",
            ),
            (
                "a partial update",
                "INSERT INTO leaf_log (updates) VALUES (x'01000000020000000000000001')",
                "not a positive multiple of 12",
            ),
            (
                "an empty row",
                "INSERT INTO leaf_log (updates) VALUES (x'')",
                "not a positive multiple of 12",
            ),
            (
                "a key without its leaves",
                "DELETE FROM leanxmss_leaves WHERE key_id = 2",
                "has no leaves row",
            ),
            (
                "leaves without their key",
                "DELETE FROM leanxmss_keys WHERE id = 2",
                "names no leanXMSS key",
            ),
        ] {
            let dir = tempfile::tempdir().expect("temp dir");
            drop(running_with_leaf_logs(dir.path()));
            database::edit(
                &database_path(dir.path()),
                &format!("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; {sql};"),
            );
            let before = files(dir.path());
            for refusal in [
                open_leanxmss(dir.path(), &[1, 2, 3], false),
                open_leanxmss(dir.path(), &[1, 2, 3], true),
                SlashingProtection::open_offline(dir.path(), None),
            ] {
                let err = refusal.expect_err(name).to_string();
                assert!(
                    err.contains(expected) || err.contains("CHECK constraint failed"),
                    "{name}: {err}"
                );
            }
            assert_eq!(files(dir.path()), before, "{name}: nothing made beside it");
        }
    }

    /// An EIP-8559 import into a crashed record folds the leaves its logs
    /// held and merges the import's by maximum, one ahead of the logs and one
    /// behind them, and leaves a single file.
    #[test]
    fn an_eip_8559_import_into_a_crashed_record_folds_its_leaves() {
        let elsewhere = tempfile::tempdir().expect("temp dir");
        let mut other = open_leanxmss(elsewhere.path(), &[1, 2], true).expect("init");
        other
            .raise_leaves([(leanxmss(1), 2), (leanxmss(2), 40)])
            .expect("raises");
        let history = other
            .export_leanxmss(&[leanxmss(1), leanxmss(2)])
            .expect("exports");

        let dir = tempfile::tempdir().expect("temp dir");
        let protection = running_with_leaf_logs(dir.path());
        let crashed = tempfile::tempdir().expect("temp dir");
        copy_record(dir.path(), crashed.path(), true);
        drop(protection);

        let mut offline = SlashingProtection::open_offline(crashed.path(), None).expect("opens");
        offline.import(&history).expect("imports");
        offline.close().expect("closes");
        drop(offline);
        assert_eq!(
            files(crashed.path()),
            [file::MARKER_NAME, database::FILE_NAME]
        );
        let mut reopened = open_leanxmss(crashed.path(), &[1, 2, 3], false).expect("reopens");
        assert_eq!(
            next_leaves(&reopened, &[1, 2, 3]),
            [Some(4), Some(40), Some(2)]
        );
        let double_vote = PqSigning::Attestation(data(96, 2, 3, 0xbb));
        let verdicts = sign(&mut reopened, &[1, 2], double_vote);
        assert!(verdicts.iter().all(|verdict| verdict.is_err()));
    }

    // A poisoned record.

    /// How long a test waits for a signal that should have been raised.
    const RAISED: std::time::Duration = std::time::Duration::from_secs(5);
    /// How long a test watches for a signal that should not be.
    const QUIET: std::time::Duration = std::time::Duration::from_millis(20);

    /// Poisoned the way a bug would poison it: a panic while the lock is
    /// held. Around [`blocking`], so nothing has observed it yet.
    fn poison(protection: &SharedProtection) {
        let held = protection.clone();
        std::thread::spawn(move || {
            let _guard = held.lock().expect("not poisoned yet");
            panic!("a bug while holding the record");
        })
        .join()
        .expect_err("the thread panics");
    }

    /// The access whose own operation panics is told the panic was its own,
    /// and only the ones after it that an earlier access panicked: the same
    /// wording for both points the first at an event that never happened. It
    /// also raises the signal the client stops on, with nothing else having
    /// to touch the record first.
    #[tokio::test]
    async fn the_access_that_panics_is_told_so_and_raises_the_signal() {
        let protection = SlashingProtection::in_memory();
        blocking(&protection, |_| Ok(()))
            .await
            .expect("a healthy record answers");
        tokio::time::timeout(QUIET, protection.unusable())
            .await
            .expect_err("a healthy record raises nothing");

        let own = blocking(&protection, |_| -> Result<()> {
            panic!("a bug in the record")
        })
        .await
        .expect_err("the operation panicked");
        assert!(
            matches!(own, Error::SlashingProtectionUnusable { .. }),
            "got {own}"
        );
        assert!(!own.is_retryable(), "nothing to try again");
        assert!(own.to_string().contains("this access panicked"), "{own}");
        tokio::time::timeout(RAISED, protection.unusable())
            .await
            .expect("the panicking access raises the signal");

        let later = blocking(&protection, |_| Ok(()))
            .await
            .expect_err("the record is poisoned")
            .to_string();
        assert!(later.contains("an earlier access panicked"), "{later}");
    }

    /// A lock poisoned without anyone seeing it raises nothing until an
    /// access finds it so, and that access raises the signal.
    #[tokio::test]
    async fn the_access_that_finds_the_record_poisoned_raises_the_signal() {
        let protection = SlashingProtection::in_memory();
        poison(&protection);
        tokio::time::timeout(QUIET, protection.unusable())
            .await
            .expect_err("nothing has looked at the record yet");

        blocking(&protection, |_| Ok(()))
            .await
            .expect_err("the record is poisoned");
        tokio::time::timeout(RAISED, protection.unusable())
            .await
            .expect("the access that found it raises the signal");
    }

    /// The signal comes from the blocking task, not from the caller awaiting
    /// it: a duty abandoned at its deadline drops the caller and leaves the
    /// task running, and a panic after that must still stop the client.
    #[tokio::test]
    async fn the_signal_is_raised_even_when_the_caller_is_gone() {
        let protection = SlashingProtection::in_memory();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let call = blocking(&protection, move |_| -> Result<()> {
            held.recv().expect("released");
            panic!("a bug after the caller left")
        });
        // Polled, so the task is running, then dropped at the timeout.
        tokio::time::timeout(QUIET, call)
            .await
            .expect_err("the operation is still held");

        release.send(()).expect("the task is still running");
        tokio::time::timeout(RAISED, protection.unusable())
            .await
            .expect("the task itself raises the signal");
    }

    /// A failed write turns `last_write_ok` off, an access that writes
    /// nothing leaves it off, and the next write that succeeds turns it back
    /// on.
    #[tokio::test]
    async fn a_failed_write_is_reported_until_a_later_write_succeeds() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut record = open(dir.path(), &[1], true).expect("init");
        record.refuse_writes();
        let protection = SharedProtection::new(record);
        assert!(protection.last_write_ok(), "nothing has failed yet");

        let failed = blocking(&protection, |record| {
            record.check_and_record_block(&pubkey(1), 10)
        })
        .await;
        protection.lock().expect("not poisoned").accept_writes();
        assert!(failed.is_err(), "the write must fail");
        assert!(!protection.last_write_ok());

        let read = blocking(&protection, |record| Ok(record.check_block(&pubkey(1), 10)));
        assert!(read.await.expect("reached").is_ok(), "nothing was recorded");
        assert!(
            !protection.last_write_ok(),
            "an access that writes nothing does not clear a failed write"
        );

        blocking(&protection, |record| {
            record.check_and_record_block(&pubkey(1), 10)
        })
        .await
        .expect("written")
        .expect("slot 10 is still signable");
        assert!(protection.last_write_ok());
    }

    /// An access that gives up on a record held past [`RECORD_WAIT`] turns
    /// `last_write_ok` off, and the next access that reaches it turns it back
    /// on. Waits out the real `RECORD_WAIT`, since the wait is on a blocking
    /// thread's clock. The record is held until the refused access returns,
    /// however late its task starts.
    #[tokio::test]
    async fn a_record_held_past_the_wait_is_reported_until_an_access_reaches_it() {
        let protection = SlashingProtection::in_memory();
        let (locked, held) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let holder = {
            let protection = protection.clone();
            std::thread::spawn(move || {
                let _guard = protection.lock().expect("not poisoned");
                locked.send(()).expect("the test is waiting");
                released.recv().expect("released");
            })
        };
        held.recv().expect("the holder took the record");

        let refused = blocking(&protection, |_| Ok(())).await;
        assert!(
            matches!(refused, Err(Error::SlashingProtectionUnusable { .. })),
            "got {refused:?}"
        );
        assert!(!protection.last_write_ok());

        release.send(()).expect("the holder is waiting");
        holder.join().expect("the holder ends");
        blocking(&protection, |_| Ok(()))
            .await
            .expect("the record is free again");
        assert!(protection.last_write_ok());
    }
}
