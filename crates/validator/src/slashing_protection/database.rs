//! The record itself: a SQLite database in the validators directory holding
//! each validator's watermarks and each leanXMSS key's next unused leaf, and
//! the log of what was recorded since they were last brought up to date.
//!
//! # Why a database, and why a log
//!
//! A slot's attestations are one write whatever the number of keys, and a
//! block another. Neither touches the watermarks: an attestation batch is one
//! row in `attestation_log` (the batch's source and target, and the sorted
//! ids of the validators it raised, packed four bytes each), and a block one
//! row in `block_log`. What moves leanXMSS keys' leaves is one row in
//! `leaf_log`, in the same commit as the attestation or block row when the
//! leaves sign one. Those rows are appended to the write-ahead log and the
//! log flushed, so the cost of a write is a few pages and one flush, not a
//! rewrite of every row the batch changed. Every [`COMPACT_LOG_ENTRIES`]
//! writes, off the signing path, [`Database::compact`] folds the logs into
//! the `watermarks` and `leanxmss_leaves` rows and checkpoints the
//! write-ahead log into the database. Import and export still speak EIP-3076
//! and EIP-8559 (see [`super::file`]); the database is only how the record is
//! kept.
//!
//! The process holds every watermark and next leaf in memory, so nothing on
//! the signing path reads the database. What it reads at a start is each
//! validator's `watermarks` row, and each leanXMSS key's `leanxmss_leaves`
//! row, with every log row naming it replayed on top, each value the maximum
//! of the two, exactly what memory held. A fold works the same way, from the
//! database rather than from memory: it replays the logs into the rows inside
//! the transaction that empties them, so a fold can never leave a watermark
//! or a leaf below one the disk held, whatever memory says. Memory's values
//! are merged in too, which can only raise one.
//!
//! # A leanXMSS key's leaves
//!
//! A leanXMSS key's blocks and attestations are kept as a BLS key's are,
//! under a `validators` row naming its 48-byte request form. Its leaves are
//! kept under the key's own 40 bytes: a `leanxmss_keys` row, and one
//! `leanxmss_leaves` row holding the next leaf it has not signed at, the
//! honest validator guide's `XMSSLeafCounter`, whatever the leaf signs. A
//! signature that is judged as well (a block, an attestation) logs both in
//! one transaction ([`Database::write_pq_attestations`],
//! [`Database::write_pq_block`]), so the two never part.
//!
//! # Files
//!
//! Stopped cleanly, the record is `slashing_protection.sqlite` alone, in
//! SQLite's rollback mode, readable by any SQLite tool. While the client runs,
//! and after a crash, `slashing_protection.sqlite-wal` is beside it, holding
//! the commits since the last checkpoint; the two belong together, and a
//! backup or a restore takes both. No `-shm` file is ever made: the
//! connection takes SQLite's exclusive lock before its first access, so the
//! write-ahead log's index is kept in memory.
//!
//! # Durability
//!
//! `synchronous = FULL`, and on macOS `fullfsync`, so a commit that returned
//! is on the disk, not in the drive's cache: in WAL mode that is the
//! write-ahead log flushed at every commit. The automatic checkpoint is off;
//! checkpoints run at compaction and at a clean shutdown, both off the
//! signing path. Writes made without the client running (an `import`) use a
//! rollback journal in `TRUNCATE` mode instead, as WAL would leave a second
//! file behind a command that never runs again to fold it.
//!
//! # A copy without its write-ahead log fails closed
//!
//! Copying `slashing_protection.sqlite` alone while the client runs, or after
//! a crash, takes a database whose latest commits are in the file left behind:
//! read on its own, it would lack the newest watermarks. The `chain` row's
//! `clean_shutdown` says which state the file is in. A start writes 0 into the
//! database file itself before the file can be in WAL mode without it: through
//! the rollback journal before it switches to WAL, or, recovering from a
//! crash, by checkpointing the commit that writes it. Only a clean shutdown
//! writes 1, in the commit that its final checkpoint then carries into the
//! file. A database whose header says WAL, with no `-wal` beside it and
//! `clean_shutdown = 0`, is such a copy, and is refused. It is inspected first
//! through SQLite's `immutable` mode, which creates no file, so a refused copy
//! is not given an empty `-wal` that would let the next attempt pass. Two
//! windows are closed explicitly: the `-wal` file is created, and its
//! directory entry flushed, before the header switches to WAL, and no
//! connection checkpoints or deletes the `-wal` as it closes
//! (`SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`): a close that is not a clean shutdown
//! leaves the files as a crash would, for the next start to recover.
//!
//! # Reading fails closed
//!
//! Only a database this client created opens: its `application_id` and
//! schema version are checked, `PRAGMA quick_check` must pass, the one row
//! naming the chain must be there, every validator must have one watermarks
//! row and every leanXMSS key one leaves row, and every log row must name
//! validators or leanXMSS keys that exist, with a source below its target. An
//! empty file, which SQLite would take for an empty database, is refused by
//! name, as an empty JSON record was: either would read as "nothing signed".
//! A companion file (`-wal`, `-shm`, `-journal`) that is not a regular file is
//! refused before SQLite can follow it, and so is a non-empty `-wal` beside a
//! database not in WAL mode, which SQLite would read pages from. So that a
//! crash can never leave a half-made record, the database is created whole in
//! a temporary file and renamed into place ([`Database::create`]).
//!
//! # Numbers
//!
//! Slots, epochs and leaves are `u64`, and SQLite's integers are `i64`: each
//! is stored as the `i64` with the same bits, so the full range round-trips, a
//! watermark at `u64::MAX` included. Nothing compares them in SQL. Validator
//! and leanXMSS key ids are SQLite rowids from 1, each table's its own, kept
//! below 2^32 so a log row packs each in four little-endian bytes. A
//! `leaf_log` row packs each key's id and its next leaf, the leaf in eight
//! little-endian bytes.
//!
//! # Schema version
//!
//! [`SCHEMA_VERSION`] is 101, not main's 1: a build of main, which has no
//! leaf tables, refuses this record by its version rather than reading its
//! validators and dropping the leaves.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use ethlambda_types::beacon::primitives::{BlsPubkey, Epoch, Root, Slot, XmssPubkey};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, Transaction, params};
use tracing::warn;

use super::{Record, Rows, Signed};
use crate::error::{Error, Result};

/// The record's file name inside the validators directory.
pub const FILE_NAME: &str = "slashing_protection.sqlite";

/// Written into the database header, so a SQLite file this client did not
/// create, another client's slashing database among them, is refused rather
/// than read as an empty record. "ELSP": ethlambda slashing protection.
const APPLICATION_ID: i32 = 0x454c_5350;

/// The schema below. A database of any other version is refused: there is
/// no migration yet, and reading one as this version could miss what it
/// records. Past main's 1, which holds no leaves (see the module docs).
const SCHEMA_VERSION: i32 = 101;

/// How many writes [`super::SlashingProtection::compact_if_due`] lets build
/// up before it folds them: about an epoch's for BLS keys, one attestation
/// batch a slot, and several slots' for leanXMSS keys, whose payload votes,
/// envelopes and preferences are writes too.
pub(crate) const COMPACT_LOG_ENTRIES: usize = 32;

/// How many writes are folded regardless, by the write that reaches it, so
/// the write-ahead log stays bounded when nothing calls `compact_if_due`.
pub(crate) const MAX_UNCOMPACTED_LOG_ENTRIES: usize = 1024;

const SCHEMA: &str = "
    CREATE TABLE chain (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        genesis_validators_root BLOB NOT NULL CHECK (length(genesis_validators_root) = 32),
        starts INTEGER NOT NULL,
        clean_shutdown INTEGER NOT NULL CHECK (clean_shutdown IN (0, 1))
    ) STRICT;
    CREATE TABLE validators (
        id INTEGER PRIMARY KEY,
        pubkey BLOB NOT NULL UNIQUE CHECK (length(pubkey) = 48)
    ) STRICT;
    CREATE TABLE watermarks (
        validator_id INTEGER PRIMARY KEY REFERENCES validators(id),
        block_slot INTEGER,
        source_epoch INTEGER,
        target_epoch INTEGER,
        CHECK ((source_epoch IS NULL) = (target_epoch IS NULL))
    ) STRICT;
    CREATE TABLE leanxmss_keys (
        id INTEGER PRIMARY KEY,
        pubkey BLOB NOT NULL UNIQUE CHECK (length(pubkey) = 40)
    ) STRICT;
    CREATE TABLE leanxmss_leaves (
        key_id INTEGER PRIMARY KEY REFERENCES leanxmss_keys(id),
        next_leaf INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE attestation_log (
        id INTEGER PRIMARY KEY,
        source_epoch INTEGER NOT NULL,
        target_epoch INTEGER NOT NULL,
        validator_ids BLOB NOT NULL CHECK (length(validator_ids) > 0 AND length(validator_ids) % 4 = 0)
    ) STRICT;
    CREATE TABLE block_log (
        id INTEGER PRIMARY KEY,
        validator_id INTEGER NOT NULL REFERENCES validators(id),
        slot INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE leaf_log (
        id INTEGER PRIMARY KEY,
        updates BLOB NOT NULL CHECK (length(updates) > 0 AND length(updates) % 12 = 0)
    ) STRICT;
    CREATE VIEW validator_watermarks AS
    SELECT
        v.pubkey,
        w.block_slot,
        w.source_epoch,
        w.target_epoch
    FROM validators v
    JOIN watermarks w ON w.validator_id = v.id;
    CREATE VIEW leanxmss_leaf_counters AS
    SELECT
        k.pubkey,
        l.next_leaf
    FROM leanxmss_keys k
    JOIN leanxmss_leaves l ON l.key_id = k.id;
";

/// How many bytes a `leaf_log` row packs per key: its id, then its next leaf.
const LEAF_UPDATE_SIZE: usize = 12;

/// What a connection may do, and how it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Opened to be read, for an export: never written.
    ReadOnly,
    /// Open for writing, not yet set up to write: what [`Database::open_writable`]
    /// and [`Database::create`] return.
    Unprepared,
    /// Written through a rollback journal, with `clean_shutdown = 1` all
    /// along: an offline `import`.
    Rollback,
    /// The running client's: WAL, the logs on the signing path.
    Wal,
}

/// The open record. A writable one holds SQLite's exclusive lock until it is
/// closed.
#[derive(Debug)]
pub(crate) struct Database {
    connection: Connection,
    path: PathBuf,
    mode: Mode,
    /// Every validator's row id, as committed.
    ids: HashMap<BlsPubkey, u32>,
    /// The id the next validator gets. A `u64`, so the one past `u32::MAX`
    /// can be held and refused when it is used rather than wrap.
    next_id: u64,
    /// Every leanXMSS key's row id, as committed.
    leaf_ids: HashMap<XmssPubkey, u32>,
    /// The id the next leanXMSS key gets, as `next_id`.
    next_leaf_id: u64,
    /// Writes committed to the write-ahead log since the last fold: logged
    /// and direct ones alike, since both grow it. One per commit, whatever
    /// the number of rows.
    pending_writes: usize,
}

/// What a signature the slashing conditions cover logs beside its leaves.
enum Judged {
    /// An `attestation_log` row: the validators' ids, packed and in order.
    Attestations {
        source: Epoch,
        target: Epoch,
        validator_ids: Vec<u8>,
    },
    /// A `block_log` row.
    Block { validator_id: u32, slot: Slot },
}

/// What the files at the record's path say, read before SQLite opens it.
struct OnDisk {
    /// The header's read and write versions say WAL.
    header_is_wal: bool,
    /// The length of the `-wal` beside it, if there is one.
    wal: Option<u64>,
}

/// What [`Database::load`] read.
struct Loaded {
    root: Root,
    clean_shutdown: bool,
    rows: Rows,
    ids: HashMap<BlsPubkey, u32>,
    next_id: u64,
    leaf_ids: HashMap<XmssPubkey, u32>,
    next_leaf_id: u64,
    log_entries: usize,
}

/// One validator as the database holds it.
struct Validator {
    pubkey: BlsPubkey,
    /// Its `watermarks` row.
    stored: Record,
    /// That row with every log row naming it replayed on top.
    replayed: Record,
}

/// One leanXMSS key as the database holds it.
struct LeafCounter {
    pubkey: XmssPubkey,
    /// Its `leanxmss_leaves` row's next leaf.
    stored: u64,
    /// That leaf, or the highest a log row moved it to.
    replayed: u64,
}

/// Every validator and every leanXMSS key by id, and how many log rows were
/// replayed.
struct State {
    validators: HashMap<u32, Validator>,
    leaf_counters: HashMap<u32, LeafCounter>,
    log_entries: usize,
}

/// The ids a transaction gave to rows it added, kept once it has committed.
#[derive(Default)]
struct Assigned {
    validators: Vec<(BlsPubkey, u32)>,
    leanxmss: Vec<(XmssPubkey, u32)>,
}

impl Database {
    /// Open the record at `path`, which the caller has found to be a regular
    /// file, to write it, and read it whole: the chain it is for, every
    /// validator's watermarks and every leanXMSS key's next leaf, with the
    /// logs replayed. Writes nothing yet; [`Self::activate`] or the first
    /// offline write does.
    pub(crate) fn open_writable(path: &Path) -> Result<(Self, Root, Rows)> {
        let disk = inspect(path)?;
        if disk.header_is_wal && disk.wal.is_none() {
            // Read through `immutable` first, which creates nothing: a plain
            // open would make an empty `-wal`, and a copy refused here would
            // pass the check at the next attempt.
            let probe = Self::wrap(open_immutable(path)?, path, Mode::ReadOnly);
            if !probe.load()?.clean_shutdown {
                return Err(stale_copy(path));
            }
        }
        let connection = open_exclusive(path)?;
        let read_only = connection
            .is_readonly(rusqlite::MAIN_DB)
            .map_err(|err| failed(path, "could not open it", err))?;
        if read_only {
            return Err(refused(
                path,
                "could not write: SQLite can only open it read-only; check the file's owner \
                 and permissions",
            ));
        }
        Self::wrap(connection, path, Mode::Unprepared).loaded()
    }

    /// Open the record at `path` to read it, for an export: writes nothing,
    /// and needs no write access to the directory.
    ///
    /// A database with writes a crash left in its `-wal` is read through a
    /// writable connection, which keeps the write-ahead log's index in
    /// memory and still writes nothing; a read-only one would need a `-shm`
    /// file. Where the file cannot be opened for writing, that fails closed,
    /// rather than read the database without its latest commits.
    pub(crate) fn open_read_only(path: &Path) -> Result<(Self, Root, Rows)> {
        let disk = inspect(path)?;
        let crashed = disk.header_is_wal && disk.wal.is_some();
        let connection = if !disk.header_is_wal {
            let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            Connection::open_with_flags(path, flags)
                .map_err(|err| failed(path, "could not open it", err))?
        } else if !crashed {
            open_immutable(path)?
        } else {
            let connection = open_exclusive(path).map_err(|err| uncheckpointed(path, &err))?;
            let read_only = connection
                .is_readonly(rusqlite::MAIN_DB)
                .map_err(|err| uncheckpointed(path, &failed(path, "could not open it", err)))?;
            if read_only {
                let reason = refused(path, "SQLite can only open it read-only");
                return Err(uncheckpointed(path, &reason));
            }
            connection
        };
        let database = Self::wrap(connection, path, Mode::ReadOnly);
        let loaded = database.load().map_err(|err| match crashed {
            true => uncheckpointed(path, &err),
            false => err,
        })?;
        if disk.header_is_wal && !crashed && !loaded.clean_shutdown {
            return Err(stale_copy(path));
        }
        database.apply(loaded)
    }

    /// Create the record at `path` for the chain named by `root`, holding
    /// `records` and `leaves`, and open it to write.
    ///
    /// Built whole in a temporary sibling, flushed, and renamed into place,
    /// so `path` holds either nothing or a complete record, never a database
    /// a crash left without its chain. An error after the rename, when only
    /// the directory's flush is missing, is [`Error::Unflushed`].
    pub(crate) fn create<'a>(
        path: &Path,
        root: Root,
        records: impl IntoIterator<Item = (&'a BlsPubkey, &'a Record)>,
        leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
    ) -> Result<Self> {
        let temporary = sibling(path, ".tmp");
        let leftovers = [
            temporary.clone(),
            sibling(&temporary, "-journal"),
            sibling(&temporary, "-wal"),
            sibling(&temporary, "-shm"),
        ];
        for leftover in &leftovers {
            remove_if_present(leftover)?;
        }
        let built = build(&temporary, root, records, leaves);
        for companion in &leftovers[1..] {
            let _ = std::fs::remove_file(companion);
        }
        // Companions at the record's own path are leftovers of a record no
        // longer there: opened beside the new one, SQLite would roll a
        // journal's pages into it or replay a write-ahead log's.
        let placed = built
            .and_then(|()| {
                ["-journal", "-wal", "-shm"]
                    .iter()
                    .try_for_each(|suffix| remove_if_present(&sibling(path, suffix)))
            })
            .and_then(|()| {
                std::fs::rename(&temporary, path).map_err(|source| Error::Io {
                    path: path.display().to_string(),
                    source,
                })
            });
        if let Err(err) = placed {
            let _ = std::fs::remove_file(&temporary);
            return Err(err);
        }
        crate::secure_fs::sync_directory(directory_of(path)).map_err(|source| {
            Error::Unflushed {
                path: path.display().to_string(),
                source,
            }
        })?;
        Self::open_writable(path).map(|(database, _, _)| database)
    }

    /// Make the record the running client's: write `unsaved` and fold
    /// whatever the logs hold, then switch to WAL, with `clean_shutdown = 0`
    /// in the database file before the header says WAL. Counts the start.
    ///
    /// A real write whatever the record's state, so a record that cannot be
    /// written is found at startup, naming the path, rather than at the
    /// first duty, which it would fail with nothing signed and nothing to
    /// say why.
    pub(crate) fn activate<'a>(
        &mut self,
        unsaved: impl IntoIterator<Item = (&'a BlsPubkey, &'a Record)>,
        memory: &Rows,
    ) -> Result<()> {
        self.require(Mode::Unprepared)?;
        self.prepare_writes()?;
        let path = self.path.clone();
        let write = |err| failed(&path, "could not write", err);
        if self.journal_mode()? == "wal" {
            // A crash left the record in WAL mode, its `-wal` beside it:
            // recover into the rows, then checkpoint, which keeps the `-wal`
            // file (empty) while the client runs.
            self.connection
                .pragma_update(None, "wal_autocheckpoint", 0)
                .map_err(write)?;
            self.transact(|database, transaction| {
                let assigned = database.upsert(transaction, unsaved, [])?;
                fold(transaction, &database.path, memory)?;
                transaction
                    .execute(
                        "UPDATE chain SET clean_shutdown = 0, starts = starts + 1",
                        [],
                    )
                    .map_err(|err| failed(&database.path, "could not write", err))?;
                Ok(assigned)
            })?;
            self.checkpoint()?;
        } else {
            self.set_journal_mode("truncate")?;
            self.transact(|database, transaction| {
                let assigned = database.upsert(transaction, unsaved, [])?;
                fold(transaction, &database.path, memory)?;
                transaction
                    .execute("UPDATE chain SET clean_shutdown = 0", [])
                    .map_err(|err| failed(&database.path, "could not write", err))?;
                Ok(assigned)
            })?;
            // The `-wal` exists, and its directory entry is on the disk,
            // before the header says WAL: from then on, a database whose
            // header says WAL with no `-wal` is a copy, never a crash.
            create_wal(&self.path)?;
            self.set_journal_mode("wal")?;
            self.connection
                .pragma_update(None, "wal_autocheckpoint", 0)
                .map_err(write)?;
            self.connection
                .execute("UPDATE chain SET starts = starts + 1", [])
                .map_err(write)?;
        }
        self.mode = Mode::Wal;
        self.pending_writes = 0;
        Ok(())
    }

    /// Set the record up for writes without the client running, the
    /// `import` command's: a rollback journal, `clean_shutdown = 1` all
    /// along. A record a crash left in WAL mode is first folded and taken
    /// out of it, so nothing is left in a `-wal` the command will not come
    /// back for.
    pub(crate) fn prepare_rollback(&mut self, memory: &Rows) -> Result<()> {
        if self.mode == Mode::Rollback {
            return Ok(());
        }
        self.require(Mode::Unprepared)?;
        self.prepare_writes()?;
        if self.journal_mode()? == "wal" {
            self.transact(|database, transaction| {
                fold(transaction, &database.path, memory)?;
                transaction
                    .execute("UPDATE chain SET clean_shutdown = 1", [])
                    .map_err(|err| failed(&database.path, "could not write", err))?;
                Ok(Assigned::default())
            })?;
        }
        self.set_journal_mode("truncate")?;
        self.mode = Mode::Rollback;
        Ok(())
    }

    /// Reopen a record opened to be read so it can be written, for the
    /// first change of an offline open.
    pub(crate) fn reopen_writable(self) -> Result<Self> {
        let path = self.path.clone();
        // The old connection goes first: one reading a crash's `-wal` holds
        // the exclusive lock.
        drop(self);
        Self::open_writable(&path).map(|(database, _, _)| database)
    }

    /// Whether the record can be written as it is, without reopening it.
    pub(crate) fn is_writable(&self) -> bool {
        matches!(self.mode, Mode::Rollback | Mode::Wal)
    }

    /// Whether the record is the running client's, written through the logs.
    pub(crate) fn is_wal(&self) -> bool {
        self.mode == Mode::Wal
    }

    /// Whether every validator and every leanXMSS key in `changes` has a row,
    /// so that the logs can name them.
    pub(crate) fn knows(&self, changes: &Rows) -> bool {
        let known = |pubkey: &BlsPubkey| self.ids.contains_key(pubkey);
        let known_leaves = |pubkey: &XmssPubkey| self.leaf_ids.contains_key(pubkey);
        changes.records.keys().all(known) && changes.leaves.keys().all(known_leaves)
    }

    /// Writes committed since the last fold.
    pub(crate) fn pending_writes(&self) -> usize {
        self.pending_writes
    }

    /// Record that every validator in `pubkeys` signed an attestation with
    /// `source` and `target`: one `attestation_log` row, one commit.
    ///
    /// Each validator must have a row and the batch must raise each one's
    /// watermarks to exactly this pair, as an accepted attestation does.
    pub(crate) fn write_attestations<'a>(
        &mut self,
        source: Epoch,
        target: Epoch,
        pubkeys: impl IntoIterator<Item = &'a BlsPubkey>,
    ) -> Result<()> {
        self.write_pq_attestations(source, target, pubkeys, [])
    }

    /// Record that `pubkey` signed a block at `slot`: one `block_log` row,
    /// one commit.
    pub(crate) fn write_block(&mut self, pubkey: &BlsPubkey, slot: Slot) -> Result<()> {
        self.write_pq_block(pubkey, slot, [])
    }

    /// [`Self::write_attestations`] for leanXMSS keys, by their request
    /// forms, each signing at a leaf: its next leaf is moved to the one
    /// beside it in `leaves`, in a `leaf_log` row of the same commit.
    pub(crate) fn write_pq_attestations<'a>(
        &mut self,
        source: Epoch,
        target: Epoch,
        pubkeys: impl IntoIterator<Item = &'a BlsPubkey>,
        leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
    ) -> Result<()> {
        let mut ids = pubkeys
            .into_iter()
            .map(|pubkey| self.id_of(pubkey))
            .collect::<Result<Vec<u32>>>()?;
        ids.sort_unstable();
        ids.dedup();
        let judged = (!ids.is_empty()).then(|| Judged::Attestations {
            source,
            target,
            validator_ids: ids.into_iter().flat_map(u32::to_le_bytes).collect(),
        });
        let updates = self.pack_leaves(leaves)?;
        self.append(judged, updates)
    }

    /// [`Self::write_block`] for a leanXMSS key, by its request form, signing
    /// at a leaf: its next leaf is moved to the one in `leaves`, in a
    /// `leaf_log` row of the same commit.
    pub(crate) fn write_pq_block<'a>(
        &mut self,
        pubkey: &BlsPubkey,
        slot: Slot,
        leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
    ) -> Result<()> {
        let validator_id = self.id_of(pubkey)?;
        let updates = self.pack_leaves(leaves)?;
        self.append(Some(Judged::Block { validator_id, slot }), updates)
    }

    /// Record that each leanXMSS key in `leaves` signed something the
    /// slashing conditions do not cover, below the next leaf beside it: one
    /// `leaf_log` row, one commit.
    pub(crate) fn write_leaves<'a>(
        &mut self,
        leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
    ) -> Result<()> {
        let updates = self.pack_leaves(leaves)?;
        self.append(None, updates)
    }

    /// Commit the signing path's log rows in one transaction, flushed once:
    /// `judged`, the attestation or block row, and a `leaf_log` row of
    /// `updates`, each if there is one. Both are on disk when this returns
    /// `Ok`, and neither is when it returns an error.
    fn append(&mut self, judged: Option<Judged>, updates: Vec<u8>) -> Result<()> {
        self.require(Mode::Wal)?;
        if judged.is_none() && updates.is_empty() {
            return Ok(());
        }
        let path = &self.path;
        let write = |err| failed(path, "could not write", err);
        // Dropped without a commit, on any error below, it rolls back.
        let transaction = self.connection.unchecked_transaction().map_err(write)?;
        match judged {
            Some(Judged::Attestations {
                source,
                target,
                validator_ids,
            }) => {
                transaction
                    .prepare_cached(
                        "INSERT INTO attestation_log (source_epoch, target_epoch, validator_ids)
                         VALUES (?1, ?2, ?3)",
                    )
                    .and_then(|mut insert| {
                        insert.execute(params![signed(source), signed(target), validator_ids])
                    })
                    .map_err(write)?;
            }
            Some(Judged::Block { validator_id, slot }) => {
                transaction
                    .prepare_cached("INSERT INTO block_log (validator_id, slot) VALUES (?1, ?2)")
                    .and_then(|mut insert| insert.execute(params![validator_id, signed(slot)]))
                    .map_err(write)?;
            }
            None => {}
        }
        if !updates.is_empty() {
            transaction
                .prepare_cached("INSERT INTO leaf_log (updates) VALUES (?1)")
                .and_then(|mut insert| insert.execute([updates]))
                .map_err(write)?;
        }
        transaction.commit().map_err(write)?;
        self.pending_writes += 1;
        Ok(())
    }

    /// `leaves` as a `leaf_log` row packs them, in id order.
    fn pack_leaves<'a>(
        &self,
        leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
    ) -> Result<Vec<u8>> {
        let mut updates = leaves
            .into_iter()
            .map(|(pubkey, next_leaf)| Ok((self.leaf_id_of(pubkey)?, *next_leaf)))
            .collect::<Result<Vec<(u32, u64)>>>()?;
        updates.sort_unstable();
        let mut packed = Vec::with_capacity(updates.len() * LEAF_UPDATE_SIZE);
        for (id, next_leaf) in updates {
            packed.extend_from_slice(&id.to_le_bytes());
            packed.extend_from_slice(&next_leaf.to_le_bytes());
        }
        Ok(packed)
    }

    /// Write `records` and `leaves`, each replacing its key's row or adding
    /// the key, in one transaction: all of them are on disk when this returns
    /// `Ok`, and none of them is when it returns an error.
    pub(crate) fn write_rows<'a>(
        &mut self,
        records: impl IntoIterator<Item = (&'a BlsPubkey, &'a Record)>,
        leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
    ) -> Result<()> {
        if !self.is_writable() {
            return Err(self.misuse("written before it was set up to write"));
        }
        self.transact(|database, transaction| database.upsert(transaction, records, leaves))?;
        if self.mode == Mode::Wal {
            self.pending_writes += 1;
        }
        Ok(())
    }

    /// Fold the logs into the watermarks and the next leaves, and checkpoint
    /// the write-ahead log into the database file, truncating it. Nothing to
    /// do, and `false`, when nothing was written since the last fold or the
    /// record is not the running client's.
    ///
    /// The fold replays the logs as a start reads them, inside the
    /// transaction that empties them, and merges in `memory`'s rows, so it can
    /// raise a watermark or a leaf but never lower one.
    pub(crate) fn compact(&mut self, memory: &Rows) -> Result<bool> {
        if self.mode != Mode::Wal || self.pending_writes == 0 {
            return Ok(false);
        }
        self.transact(|database, transaction| {
            fold(transaction, &database.path, memory)?;
            Ok(Assigned::default())
        })?;
        // Left as it was if the checkpoint fails, so the next call tries
        // again: the logs are folded either way.
        self.checkpoint()?;
        self.pending_writes = 0;
        Ok(true)
    }

    /// Close the record, leaving the database file alone, complete, in
    /// rollback mode: for the running client's, the logs folded,
    /// `clean_shutdown = 1`, and the write-ahead log checkpointed and
    /// deleted.
    ///
    /// Returns at the first step that fails, and the connection is then
    /// closed without a checkpoint, leaving the files as a crash would: the
    /// next start recovers from the `-wal`.
    pub(crate) fn close_cleanly(self, memory: &Rows) -> Result<()> {
        match self.mode {
            Mode::ReadOnly | Mode::Unprepared => {}
            Mode::Rollback => self.set_journal_mode("delete")?,
            Mode::Wal => {
                let mut database = self;
                database.transact(|database, transaction| {
                    fold(transaction, &database.path, memory)?;
                    transaction
                        .execute("UPDATE chain SET clean_shutdown = 1", [])
                        .map_err(|err| failed(&database.path, "could not write", err))?;
                    Ok(Assigned::default())
                })?;
                database
                    .connection
                    .pragma_update(None, "locking_mode", "NORMAL")
                    .map_err(|err| failed(&database.path, "could not close it", err))?;
                // Checkpoints, deletes the `-wal` and puts the header back
                // in rollback mode.
                database.set_journal_mode("delete")?;
                return database.close();
            }
        }
        self.close()
    }

    fn close(self) -> Result<()> {
        let path = self.path;
        self.connection
            .close()
            .map_err(|(_, err)| failed(&path, "could not close it", err))
    }

    /// Wrap `connection`, holding nothing read yet.
    fn wrap(connection: Connection, path: &Path, mode: Mode) -> Self {
        Self {
            connection,
            path: path.to_path_buf(),
            mode,
            ids: HashMap::new(),
            next_id: 1,
            leaf_ids: HashMap::new(),
            next_leaf_id: 1,
            pending_writes: 0,
        }
    }

    /// Load the database and keep its ids.
    fn loaded(self) -> Result<(Self, Root, Rows)> {
        let loaded = self.load()?;
        self.apply(loaded)
    }

    fn apply(mut self, loaded: Loaded) -> Result<(Self, Root, Rows)> {
        self.ids = loaded.ids;
        self.next_id = loaded.next_id;
        self.leaf_ids = loaded.leaf_ids;
        self.next_leaf_id = loaded.next_leaf_id;
        self.pending_writes = loaded.log_entries;
        Ok((self, loaded.root, loaded.rows))
    }

    /// The chain, every validator's watermarks and every leanXMSS key's next
    /// leaf, as the database holds them now: each one's row with the logs
    /// replayed on top.
    fn load(&self) -> Result<Loaded> {
        let path = &self.path;
        let read = |err| failed(path, "could not read it", err);
        let connection = &self.connection;

        let application_id: i32 = connection
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(read)?;
        if application_id != APPLICATION_ID {
            return Err(refused(
                path,
                format!(
                    "not a slashing-protection record this client wrote (application_id \
                     {application_id:#x}); refusing to read it as one"
                ),
            ));
        }
        let version: i32 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(read)?;
        if version != SCHEMA_VERSION {
            return Err(refused(
                path,
                format!("schema version {version}, this client reads {SCHEMA_VERSION}"),
            ));
        }
        let check: String = connection
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .map_err(read)?;
        if check != "ok" {
            return Err(refused(path, format!("damaged: {check}")));
        }

        let (root, clean_shutdown): (Vec<u8>, i64) = connection
            .query_row(
                "SELECT genesis_validators_root, clean_shutdown FROM chain WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(read)?
            .ok_or_else(|| refused(path, "it names no chain"))?;
        let root: [u8; 32] = root
            .try_into()
            .map_err(|_| refused(path, "its chain is not 32 bytes"))?;
        let clean_shutdown = match clean_shutdown {
            0 => false,
            1 => true,
            other => return Err(refused(path, format!("clean_shutdown is {other}"))),
        };

        let state = read_state(connection, path)?;
        let past = |last: Option<&u32>| last.map_or(1, |id| u64::from(*id) + 1);
        let next_id = past(state.validators.keys().max());
        let next_leaf_id = past(state.leaf_counters.keys().max());
        let mut rows = Rows::default();
        let mut ids = HashMap::with_capacity(state.validators.len());
        for (id, validator) in state.validators {
            rows.records.insert(validator.pubkey, validator.replayed);
            ids.insert(validator.pubkey, id);
        }
        let mut leaf_ids = HashMap::with_capacity(state.leaf_counters.len());
        for (id, counter) in state.leaf_counters {
            rows.leaves.insert(counter.pubkey, counter.replayed);
            leaf_ids.insert(counter.pubkey, id);
        }
        Ok(Loaded {
            root: Root::from(root),
            clean_shutdown,
            rows,
            ids,
            next_id,
            leaf_ids,
            next_leaf_id,
            log_entries: state.log_entries,
        })
    }

    /// Insert each of `records` and `leaves` whose key has no row, with the
    /// next ids in pubkey order, and replace the rows of the rest, inside
    /// `transaction`. Returns the ids given, for the caller to keep once the
    /// transaction has committed.
    fn upsert<'a>(
        &self,
        transaction: &Transaction<'_>,
        records: impl IntoIterator<Item = (&'a BlsPubkey, &'a Record)>,
        leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
    ) -> Result<Assigned> {
        Ok(Assigned {
            validators: self.upsert_records(transaction, records)?,
            leanxmss: self.upsert_leaves(transaction, leaves)?,
        })
    }

    fn upsert_records<'a>(
        &self,
        transaction: &Transaction<'_>,
        records: impl IntoIterator<Item = (&'a BlsPubkey, &'a Record)>,
    ) -> Result<Vec<(BlsPubkey, u32)>> {
        let path = &self.path;
        let write = |err| failed(path, "could not write", err);
        let mut update = transaction
            .prepare_cached(
                "UPDATE watermarks SET block_slot = ?1, source_epoch = ?2, target_epoch = ?3
                 WHERE validator_id = ?4",
            )
            .map_err(write)?;
        let mut new = Vec::new();
        for (pubkey, record) in records {
            let Some(id) = self.ids.get(pubkey) else {
                new.push((pubkey, record));
                continue;
            };
            let (block_slot, source, target) = columns(record);
            let updated = update
                .execute(params![block_slot, source, target, id])
                .map_err(write)?;
            if updated != 1 {
                return Err(refused(
                    path,
                    format!("could not write: validator {id} has no watermarks row"),
                ));
            }
        }
        new.sort_by_key(|(pubkey, _)| pubkey.0);
        let mut insert_validator = transaction
            .prepare_cached("INSERT INTO validators (id, pubkey) VALUES (?1, ?2)")
            .map_err(write)?;
        let mut insert_watermarks = transaction
            .prepare_cached(
                "INSERT INTO watermarks (validator_id, block_slot, source_epoch, target_epoch)
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(write)?;
        let mut assigned = Vec::with_capacity(new.len());
        for (next_id, (pubkey, record)) in (self.next_id..).zip(new) {
            let id = u32::try_from(next_id).map_err(|_| {
                refused(
                    path,
                    "could not write: every validator id below 2^32 is taken",
                )
            })?;
            let (block_slot, source, target) = columns(record);
            insert_validator
                .execute(params![id, pubkey.0.as_slice()])
                .map_err(write)?;
            insert_watermarks
                .execute(params![id, block_slot, source, target])
                .map_err(write)?;
            assigned.push((*pubkey, id));
        }
        Ok(assigned)
    }

    fn upsert_leaves<'a>(
        &self,
        transaction: &Transaction<'_>,
        leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
    ) -> Result<Vec<(XmssPubkey, u32)>> {
        let path = &self.path;
        let write = |err| failed(path, "could not write", err);
        let mut update = transaction
            .prepare_cached("UPDATE leanxmss_leaves SET next_leaf = ?1 WHERE key_id = ?2")
            .map_err(write)?;
        let mut new = Vec::new();
        for (pubkey, next_leaf) in leaves {
            let Some(id) = self.leaf_ids.get(pubkey) else {
                new.push((pubkey, next_leaf));
                continue;
            };
            let updated = update
                .execute(params![signed(*next_leaf), id])
                .map_err(write)?;
            if updated != 1 {
                return Err(refused(
                    path,
                    format!("could not write: leanXMSS key {id} has no leaves row"),
                ));
            }
        }
        new.sort_by_key(|(pubkey, _)| pubkey.0);
        let mut insert_key = transaction
            .prepare_cached("INSERT INTO leanxmss_keys (id, pubkey) VALUES (?1, ?2)")
            .map_err(write)?;
        let mut insert_leaf = transaction
            .prepare_cached("INSERT INTO leanxmss_leaves (key_id, next_leaf) VALUES (?1, ?2)")
            .map_err(write)?;
        let mut assigned = Vec::with_capacity(new.len());
        for (next_id, (pubkey, next_leaf)) in (self.next_leaf_id..).zip(new) {
            let id = u32::try_from(next_id).map_err(|_| {
                refused(
                    path,
                    "could not write: every leanXMSS key id below 2^32 is taken",
                )
            })?;
            insert_key
                .execute(params![id, pubkey.0.as_slice()])
                .map_err(write)?;
            insert_leaf
                .execute(params![id, signed(*next_leaf)])
                .map_err(write)?;
            assigned.push((*pubkey, id));
        }
        Ok(assigned)
    }

    /// Run `body` in one transaction and commit it, then keep the ids it
    /// gave: only once they are on disk, so a failed write leaves the ids as
    /// the database holds them.
    fn transact(
        &mut self,
        body: impl FnOnce(&Self, &Transaction<'_>) -> Result<Assigned>,
    ) -> Result<()> {
        let path = self.path.clone();
        let write = |err| failed(&path, "could not write", err);
        let transaction = self.connection.unchecked_transaction().map_err(write)?;
        let assigned = body(self, &transaction)?;
        transaction.commit().map_err(write)?;
        for (pubkey, id) in assigned.validators {
            self.ids.insert(pubkey, id);
            self.next_id = self.next_id.max(u64::from(id) + 1);
        }
        for (pubkey, id) in assigned.leanxmss {
            self.leaf_ids.insert(pubkey, id);
            self.next_leaf_id = self.next_leaf_id.max(u64::from(id) + 1);
        }
        Ok(())
    }

    /// The settings every write relies on, as the module docs describe.
    fn prepare_writes(&self) -> Result<()> {
        let path = &self.path;
        let write = |err| failed(path, "could not write", err);
        let read_only = self
            .connection
            .is_readonly(rusqlite::MAIN_DB)
            .map_err(write)?;
        if read_only {
            return Err(refused(
                path,
                "could not write: SQLite opened it read-only; check the file's owner and \
                 permissions",
            ));
        }
        self.connection
            .pragma_update(None, "foreign_keys", true)
            .map_err(write)?;
        self.connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(write)?;
        self.connection
            .pragma_update(None, "fullfsync", true)
            .map_err(write)?;
        self.connection
            .pragma_update(None, "checkpoint_fullfsync", true)
            .map_err(write)
    }

    fn journal_mode(&self) -> Result<String> {
        self.connection
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .map(|mode| mode.to_ascii_lowercase())
            .map_err(|err| failed(&self.path, "could not read it", err))
    }

    /// Switch the journal mode, refusing to go on if SQLite kept another.
    fn set_journal_mode(&self, mode: &str) -> Result<()> {
        let set: String = self
            .connection
            .pragma_update_and_check(None, "journal_mode", mode, |row| row.get(0))
            .map_err(|err| failed(&self.path, "could not write", err))?;
        if !set.eq_ignore_ascii_case(mode) {
            return Err(refused(
                &self.path,
                format!(
                    "could not write: SQLite kept journal mode {set:?} where {mode:?} was asked for"
                ),
            ));
        }
        Ok(())
    }

    /// Checkpoint the whole write-ahead log into the database and truncate
    /// it. A checkpoint SQLite reports as blocked is logged, not an error:
    /// nothing else holds this database, and what it did not copy stays in
    /// the write-ahead log, which a start reads.
    fn checkpoint(&self) -> Result<()> {
        let (busy, log, checkpointed): (i64, i64, i64) = self
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|err| failed(&self.path, "could not checkpoint it", err))?;
        if busy != 0 {
            warn!(
                path = %self.path.display(),
                log,
                checkpointed,
                "The slashing-protection record's checkpoint was blocked; its write-ahead log \
                 keeps what was not copied"
            );
        }
        Ok(())
    }

    fn id_of(&self, pubkey: &BlsPubkey) -> Result<u32> {
        self.ids.get(pubkey).copied().ok_or_else(|| {
            refused(
                &self.path,
                format!(
                    "could not write: validator {} has no row",
                    crate::beacon_node::dto::encode_hex(&pubkey.0)
                ),
            )
        })
    }

    fn leaf_id_of(&self, pubkey: &XmssPubkey) -> Result<u32> {
        self.leaf_ids.get(pubkey).copied().ok_or_else(|| {
            refused(
                &self.path,
                format!(
                    "could not write: leanXMSS key 0x{} has no row",
                    hex::encode(pubkey.0)
                ),
            )
        })
    }

    fn require(&self, mode: Mode) -> Result<()> {
        match self.mode == mode {
            true => Ok(()),
            false => Err(self.misuse(&format!("used as {mode:?} while {:?}", self.mode))),
        }
    }

    fn misuse(&self, what: &str) -> Error {
        refused(
            &self.path,
            format!("could not write: the record was {what}"),
        )
    }

    /// Make every later write fail inside SQLite, as a full disk or a
    /// failing drive would: the failure path, exercised through SQLite
    /// itself rather than through a switch in the code that writes.
    #[cfg(test)]
    pub(crate) fn refuse_writes(&mut self) {
        self.connection
            .pragma_update(None, "query_only", true)
            .expect("sets query_only");
    }

    /// Undo [`Self::refuse_writes`].
    #[cfg(test)]
    pub(crate) fn accept_writes(&mut self) {
        self.connection
            .pragma_update(None, "query_only", false)
            .expect("clears query_only");
    }

    /// A setting the connection runs with, as text, for tests.
    #[cfg(test)]
    pub(crate) fn pragma(&self, name: &str) -> String {
        self.connection
            .pragma_query_value(None, name, |row| row.get::<_, rusqlite::types::Value>(0))
            .map(|value| match value {
                rusqlite::types::Value::Integer(value) => value.to_string(),
                rusqlite::types::Value::Text(value) => value.to_lowercase(),
                other => format!("{other:?}"),
            })
            .expect("reads the setting")
    }

    /// How many rows `table` holds, for tests that inspect the logs.
    #[cfg(test)]
    pub(crate) fn count(&self, table: &str) -> i64 {
        self.connection
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .expect("counts")
    }
}

/// The record at `path` as a restart would read it, as text: the chain, then
/// every validator, then every leanXMSS key's next leaf, in pubkey order.
/// Read from a copy of the database and its `-wal`, opened as a start opens a
/// record after a crash, so it sees every commit whichever file holds it,
/// while the record's own connection keeps its lock. For tests comparing
/// records with each other and over time.
#[cfg(test)]
pub(crate) fn peek(path: &Path) -> String {
    let (root, rows) = read_copy(path);
    let mut records: Vec<_> = rows.records.into_iter().collect();
    records.sort_by_key(|(pubkey, _)| pubkey.0);
    let mut leaves: Vec<_> = rows.leaves.into_iter().collect();
    leaves.sort();
    format!("{root:?} {records:?} {leaves:?}")
}

/// Run `sql` on the record at `path`, with no client holding it: a test's
/// stand-in for a record edited by hand, or left by another client.
#[cfg(test)]
pub(crate) fn edit(path: &Path, sql: &str) {
    Connection::open(path)
        .and_then(|connection| connection.execute_batch(sql))
        .expect("edits the record");
}

/// The bytes of the database at `path` followed by its `-wal`'s, if any:
/// every byte a write can change, whichever file it lands in. For tests that
/// check a refused change wrote nothing.
#[cfg(test)]
pub(crate) fn raw_bytes(path: &Path) -> Vec<u8> {
    let mut bytes = std::fs::read(path).expect("reads the database");
    match std::fs::read(sibling(path, "-wal")) {
        Ok(wal) => bytes.extend(wal),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => panic!("reads the write-ahead log: {err}"),
    }
    bytes
}

/// The chain and rows of a copy of `path` and its `-wal`, read as a restart
/// after a crash would read them.
#[cfg(test)]
pub(crate) fn read_copy(path: &Path) -> (Root, Rows) {
    let copy = tempfile::tempdir().expect("temp dir");
    let target = copy.path().join(FILE_NAME);
    std::fs::copy(path, &target).expect("copies the database");
    let wal = sibling(path, "-wal");
    if wal.exists() {
        std::fs::copy(&wal, sibling(&target, "-wal")).expect("copies the write-ahead log");
    }
    let (_, root, rows) = Database::open_writable(&target).expect("reads the copy");
    (root, rows)
}

/// Every validator and every leanXMSS key by id, its row and the logs
/// replayed on top, checking every row on the way: refused, never skipped.
fn read_state(connection: &Connection, path: &Path) -> Result<State> {
    let (validators, judged) = read_validators(connection, path)?;
    let (leaf_counters, moved) = read_leaf_counters(connection, path)?;
    Ok(State {
        validators,
        leaf_counters,
        log_entries: judged + moved,
    })
}

/// [`read_state`]'s validators, and how many rows `attestation_log` and
/// `block_log` hold.
fn read_validators(
    connection: &Connection,
    path: &Path,
) -> Result<(HashMap<u32, Validator>, usize)> {
    let read = |err| failed(path, "could not read it", err);
    let mut validators: HashMap<u32, Validator> = HashMap::new();
    let mut pubkeys = HashSet::new();
    let mut statement = connection
        .prepare("SELECT id, pubkey FROM validators")
        .map_err(read)?;
    let mut rows = statement.query([]).map_err(read)?;
    while let Some(row) = rows.next().map_err(read)? {
        let id: i64 = row.get(0).map_err(read)?;
        let pubkey: Vec<u8> = row.get(1).map_err(read)?;
        let id = u32::try_from(id)
            .ok()
            .filter(|id| *id > 0)
            .ok_or_else(|| refused(path, format!("validator id {id} is not in 1..2^32")))?;
        let pubkey: [u8; 48] = pubkey
            .try_into()
            .map_err(|_| refused(path, format!("validator {id}'s pubkey is not 48 bytes")))?;
        if !pubkeys.insert(pubkey) {
            return Err(refused(
                path,
                format!("validator {id}'s pubkey is listed twice"),
            ));
        }
        let validator = Validator {
            pubkey: BlsPubkey(pubkey),
            stored: Record::default(),
            replayed: Record::default(),
        };
        validators.insert(id, validator);
    }
    drop(rows);

    let mut watermarked = HashSet::with_capacity(validators.len());
    let mut statement = connection
        .prepare("SELECT validator_id, block_slot, source_epoch, target_epoch FROM watermarks")
        .map_err(read)?;
    let mut rows = statement.query([]).map_err(read)?;
    while let Some(row) = rows.next().map_err(read)? {
        let id: i64 = row.get(0).map_err(read)?;
        let block_slot: Option<i64> = row.get(1).map_err(read)?;
        let source: Option<i64> = row.get(2).map_err(read)?;
        let target: Option<i64> = row.get(3).map_err(read)?;
        let validator = u32::try_from(id)
            .ok()
            .and_then(|id| validators.get_mut(&id))
            .ok_or_else(|| refused(path, format!("watermarks row {id} names no validator")))?;
        let invalid = |reason: String| {
            refused(
                path,
                format!(
                    "validator {}: {reason}",
                    crate::beacon_node::dto::encode_hex(&validator.pubkey.0)
                ),
            )
        };
        let attestation = match (source.map(unsigned), target.map(unsigned)) {
            (None, None) => None,
            (Some(source), Some(target)) => {
                if super::is_impossible_source(source, target) {
                    return Err(invalid(format!(
                        "attestation source epoch {source} is at or after its target epoch \
                         {target}"
                    )));
                }
                Some(Signed { source, target })
            }
            _ => return Err(invalid("a source epoch without a target".to_string())),
        };
        validator.stored = Record {
            block_slot: block_slot.map(unsigned),
            attestation,
        };
        validator.replayed = validator.stored;
        watermarked.insert(id);
    }
    drop(rows);
    if let Some(id) = validators
        .keys()
        .find(|id| !watermarked.contains(&i64::from(**id)))
    {
        return Err(refused(
            path,
            format!("validator {id} has no watermarks row"),
        ));
    }

    let mut log_entries = 0;
    let mut statement = connection
        .prepare(
            "SELECT id, source_epoch, target_epoch, validator_ids FROM attestation_log ORDER BY id",
        )
        .map_err(read)?;
    let mut rows = statement.query([]).map_err(read)?;
    while let Some(row) = rows.next().map_err(read)? {
        let row_id: i64 = row.get(0).map_err(read)?;
        let source = unsigned(row.get(1).map_err(read)?);
        let target = unsigned(row.get(2).map_err(read)?);
        let packed: Vec<u8> = row.get(3).map_err(read)?;
        let invalid =
            |reason: String| refused(path, format!("attestation_log row {row_id}: {reason}"));
        if super::is_impossible_source(source, target) {
            return Err(invalid(format!(
                "source epoch {source} is at or after its target epoch {target}"
            )));
        }
        if packed.is_empty() || !packed.len().is_multiple_of(4) {
            return Err(invalid(format!(
                "its validator ids are {} bytes, not a positive multiple of 4",
                packed.len()
            )));
        }
        let signed_one = Signed { source, target };
        for chunk in packed.chunks_exact(4) {
            let id = u32::from_le_bytes(chunk.try_into().expect("four bytes"));
            let validator = validators
                .get_mut(&id)
                .ok_or_else(|| invalid(format!("it names validator {id}, which has no row")))?;
            let replayed = &mut validator.replayed;
            replayed.attestation = Some(
                replayed
                    .attestation
                    .map_or(signed_one, |held| held.max_with(signed_one)),
            );
        }
        log_entries += 1;
    }
    drop(rows);

    let mut statement = connection
        .prepare("SELECT id, validator_id, slot FROM block_log ORDER BY id")
        .map_err(read)?;
    let mut rows = statement.query([]).map_err(read)?;
    while let Some(row) = rows.next().map_err(read)? {
        let row_id: i64 = row.get(0).map_err(read)?;
        let id: i64 = row.get(1).map_err(read)?;
        let slot = unsigned(row.get(2).map_err(read)?);
        let validator = u32::try_from(id)
            .ok()
            .and_then(|id| validators.get_mut(&id))
            .ok_or_else(|| {
                refused(
                    path,
                    format!("block_log row {row_id}: it names validator {id}, which has no row"),
                )
            })?;
        let replayed = &mut validator.replayed;
        replayed.block_slot = Some(replayed.block_slot.map_or(slot, |held| held.max(slot)));
        log_entries += 1;
    }
    Ok((validators, log_entries))
}

/// [`read_state`]'s leanXMSS keys, and how many rows `leaf_log` holds.
fn read_leaf_counters(
    connection: &Connection,
    path: &Path,
) -> Result<(HashMap<u32, LeafCounter>, usize)> {
    let read = |err| failed(path, "could not read it", err);
    let mut keys: HashMap<u32, XmssPubkey> = HashMap::new();
    let mut pubkeys = HashSet::new();
    let mut statement = connection
        .prepare("SELECT id, pubkey FROM leanxmss_keys")
        .map_err(read)?;
    let mut rows = statement.query([]).map_err(read)?;
    while let Some(row) = rows.next().map_err(read)? {
        let id: i64 = row.get(0).map_err(read)?;
        let pubkey: Vec<u8> = row.get(1).map_err(read)?;
        let id = u32::try_from(id)
            .ok()
            .filter(|id| *id > 0)
            .ok_or_else(|| refused(path, format!("leanXMSS key id {id} is not in 1..2^32")))?;
        let pubkey: [u8; 40] = pubkey
            .try_into()
            .map_err(|_| refused(path, format!("leanXMSS key {id}'s pubkey is not 40 bytes")))?;
        if !pubkeys.insert(pubkey) {
            return Err(refused(
                path,
                format!("leanXMSS key {id}'s pubkey is listed twice"),
            ));
        }
        keys.insert(id, XmssPubkey(pubkey));
    }
    drop(rows);

    let mut counters: HashMap<u32, LeafCounter> = HashMap::with_capacity(keys.len());
    let mut statement = connection
        .prepare("SELECT key_id, next_leaf FROM leanxmss_leaves")
        .map_err(read)?;
    let mut rows = statement.query([]).map_err(read)?;
    while let Some(row) = rows.next().map_err(read)? {
        let id: i64 = row.get(0).map_err(read)?;
        let stored = unsigned(row.get(1).map_err(read)?);
        let (id, pubkey) = u32::try_from(id)
            .ok()
            .and_then(|id| Some((id, *keys.get(&id)?)))
            .ok_or_else(|| {
                refused(
                    path,
                    format!("leanxmss_leaves row {id} names no leanXMSS key"),
                )
            })?;
        let counter = LeafCounter {
            pubkey,
            stored,
            replayed: stored,
        };
        counters.insert(id, counter);
    }
    drop(rows);
    if let Some(id) = keys.keys().find(|id| !counters.contains_key(id)) {
        return Err(refused(
            path,
            format!("leanXMSS key {id} has no leaves row"),
        ));
    }

    let mut log_entries = 0;
    let mut statement = connection
        .prepare("SELECT id, updates FROM leaf_log ORDER BY id")
        .map_err(read)?;
    let mut rows = statement.query([]).map_err(read)?;
    while let Some(row) = rows.next().map_err(read)? {
        let row_id: i64 = row.get(0).map_err(read)?;
        let updates: Vec<u8> = row.get(1).map_err(read)?;
        let invalid = |reason: String| refused(path, format!("leaf_log row {row_id}: {reason}"));
        if updates.is_empty() || !updates.len().is_multiple_of(LEAF_UPDATE_SIZE) {
            return Err(invalid(format!(
                "its updates are {} bytes, not a positive multiple of {LEAF_UPDATE_SIZE}",
                updates.len()
            )));
        }
        for update in updates.chunks_exact(LEAF_UPDATE_SIZE) {
            let (id, next_leaf) = update.split_at(4);
            let id = u32::from_le_bytes(id.try_into().expect("four bytes"));
            let next_leaf = u64::from_le_bytes(next_leaf.try_into().expect("eight bytes"));
            let counter = counters
                .get_mut(&id)
                .ok_or_else(|| invalid(format!("it names leanXMSS key {id}, which has no row")))?;
            counter.replayed = counter.replayed.max(next_leaf);
        }
        log_entries += 1;
    }
    Ok((counters, log_entries))
}

/// Fold the three logs into the watermarks and the next leaves inside
/// `transaction`, and empty them: each validator's row becomes its replayed
/// watermarks merged with `memory`'s record, and each leanXMSS key's the
/// highest of its replayed next leaf and `memory`'s, written only where that
/// changes the row.
fn fold(transaction: &Transaction<'_>, path: &Path, memory: &Rows) -> Result<()> {
    let write = |err| failed(path, "could not write", err);
    let state = read_state(transaction, path)?;
    if state.log_entries == 0 {
        return Ok(());
    }
    let mut update = transaction
        .prepare_cached(
            "UPDATE watermarks SET block_slot = ?1, source_epoch = ?2, target_epoch = ?3
             WHERE validator_id = ?4",
        )
        .map_err(write)?;
    for (id, validator) in &state.validators {
        let folded = memory
            .records
            .get(&validator.pubkey)
            .map_or(validator.replayed, |held| validator.replayed.merged(*held));
        if folded != validator.stored {
            let (block_slot, source, target) = columns(&folded);
            update
                .execute(params![block_slot, source, target, id])
                .map_err(write)?;
        }
    }
    let mut update = transaction
        .prepare_cached("UPDATE leanxmss_leaves SET next_leaf = ?1 WHERE key_id = ?2")
        .map_err(write)?;
    for (id, counter) in &state.leaf_counters {
        let folded = memory
            .leaves
            .get(&counter.pubkey)
            .map_or(counter.replayed, |held| counter.replayed.max(*held));
        if folded != counter.stored {
            update.execute(params![signed(folded), id]).map_err(write)?;
        }
    }
    for empty in [
        "DELETE FROM attestation_log",
        "DELETE FROM block_log",
        "DELETE FROM leaf_log",
    ] {
        transaction.execute(empty, []).map_err(write)?;
    }
    Ok(())
}

/// A record's three watermark columns.
fn columns(record: &Record) -> (Option<i64>, Option<i64>, Option<i64>) {
    let attestation = record.attestation;
    (
        record.block_slot.map(signed),
        attestation.map(|held| signed(held.source)),
        attestation.map(|held| signed(held.target)),
    )
}

/// Read what the files at `path` say before SQLite opens them, refusing
/// any state SQLite should not be handed.
fn inspect(path: &Path) -> Result<OnDisk> {
    let mut wal = None;
    for suffix in ["-wal", "-shm", "-journal"] {
        let companion = sibling(path, suffix);
        match std::fs::symlink_metadata(&companion) {
            Ok(meta) if meta.file_type().is_file() => {
                if suffix == "-wal" {
                    wal = Some(meta.len());
                }
            }
            Ok(_) => {
                return Err(refused(
                    &companion,
                    "not a regular file; refusing to let SQLite follow or replace it",
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(Error::Io {
                    path: companion.display().to_string(),
                    source,
                });
            }
        }
    }
    let io = |source| Error::Io {
        path: path.display().to_string(),
        source,
    };
    let mut file = std::fs::File::open(path).map_err(io)?;
    let len = file.metadata().map_err(io)?.len();
    if len == 0 {
        return Err(refused(
            path,
            "empty; refusing to treat it as \"nothing signed\"",
        ));
    }
    if len < 100 {
        return Err(refused(
            path,
            format!("truncated or damaged: {len} bytes, shorter than a SQLite header"),
        ));
    }
    let mut header = [0u8; 100];
    file.read_exact(&mut header).map_err(io)?;
    if &header[..16] != b"SQLite format 3\0" {
        return Err(refused(path, "not a SQLite database"));
    }
    let header_is_wal = header[18] == 2 && header[19] == 2;
    if let Some(wal_len) = wal
        && !header_is_wal
        && wal_len > 0
    {
        return Err(refused(
            path,
            format!(
                "{} holds {wal_len} bytes of write-ahead log, but the database is not in WAL \
                 mode; refusing to guess which of the two is current. Restore both files from \
                 the same backup",
                sibling(path, "-wal").display()
            ),
        ));
    }
    Ok(OnDisk { header_is_wal, wal })
}

/// A writable connection set up as the module docs describe before its first
/// access: the exclusive lock, so the write-ahead log's index is kept in
/// memory and no `-shm` is made, and no checkpoint at close, so a close that
/// is not [`Database::close_cleanly`] leaves the `-wal` as a crash would.
fn open_exclusive(path: &Path) -> Result<Connection> {
    // No `SQLITE_OPEN_NOFOLLOW`: it refuses a symlink anywhere in the path,
    // a validators directory reached through one included. The caller
    // refuses one in the record's own place, and `inspect` in its
    // companions'.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path, flags)
        .map_err(|err| failed(path, "could not open it", err))?;
    let setting = |err| failed(path, "could not configure it", err);
    connection
        .pragma_update(None, "locking_mode", "EXCLUSIVE")
        .map_err(setting)?;
    connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
        .map_err(setting)?;
    Ok(connection)
}

/// A read-only connection to a WAL database with no `-wal`, through SQLite's
/// `immutable` mode, which reads the file as it is and creates nothing beside
/// it. Sound only because nothing writes it meanwhile: the caller holds the
/// directory's lock, and there is no `-wal` for a writer to have left.
fn open_immutable(path: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let uri = immutable_uri(path).map_err(|source| Error::Io {
        path: path.display().to_string(),
        source,
    })?;
    Connection::open_with_flags(uri, flags).map_err(|err| failed(path, "could not open it", err))
}

/// `path` as a SQLite URI naming it read-only and immutable: absolute, and
/// every byte outside the unreserved set and `/` percent-encoded, `?`, `#`
/// and `%` among them, so no file name can add a parameter or end the path.
fn immutable_uri(path: &Path) -> std::io::Result<String> {
    let absolute = std::path::absolute(path)?;
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt as _;
        absolute.as_os_str().as_bytes().to_vec()
    };
    #[cfg(not(unix))]
    let bytes = absolute.to_string_lossy().into_owned().into_bytes();
    let mut uri = String::from("file://");
    for byte in bytes {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                uri.push(char::from(byte));
            }
            other => uri.push_str(&format!("%{other:02X}")),
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

/// Create the empty `-wal` beside `path` if there is none, and flush it and
/// its directory entry.
fn create_wal(path: &Path) -> Result<()> {
    let wal = sibling(path, "-wal");
    let io = |source| Error::Io {
        path: wal.display().to_string(),
        source,
    };
    match crate::secure_fs::create_private(&wal) {
        Ok(file) => file.sync_all().map_err(io)?,
        // A regular file, as `inspect` found, and empty, or the open would
        // have been refused.
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(source) => return Err(io(source)),
    }
    crate::secure_fs::sync_directory(directory_of(path)).map_err(io)
}

/// Build the record at `temporary`, a path nothing else is at, in rollback
/// mode and shut down cleanly.
fn build<'a>(
    temporary: &Path,
    root: Root,
    records: impl IntoIterator<Item = (&'a BlsPubkey, &'a Record)>,
    leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
) -> Result<()> {
    let write = |err| failed(temporary, "could not create it", err);
    crate::secure_fs::create_private(temporary).map_err(|source| Error::Io {
        path: temporary.display().to_string(),
        source,
    })?;
    // Created just above, as a new regular file: no symlink to follow.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(temporary, flags).map_err(write)?;
    let mode: String = connection
        .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
        .map_err(write)?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(refused(
            temporary,
            format!("SQLite kept journal mode {mode:?} where \"delete\" was asked for"),
        ));
    }
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(write)?;
    connection
        .pragma_update(None, "fullfsync", true)
        .map_err(write)?;
    let mut database = Database::wrap(connection, temporary, Mode::Rollback);
    database.transact(|database, transaction| {
        transaction
            .pragma_update(None, "application_id", APPLICATION_ID)
            .map_err(write)?;
        transaction
            .pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(write)?;
        transaction.execute_batch(SCHEMA).map_err(write)?;
        transaction
            .execute(
                "INSERT INTO chain (id, genesis_validators_root, starts, clean_shutdown)
                 VALUES (1, ?1, 0, 1)",
                [root.0.as_slice()],
            )
            .map_err(write)?;
        database.upsert(transaction, records, leaves)
    })?;
    database.close()
}

/// The error for a WAL database found without its `-wal` and not shut down
/// cleanly.
fn stale_copy(path: &Path) -> Error {
    let wal = sibling(path, "-wal");
    refused(
        path,
        format!(
            "it is in WAL mode and was not shut down cleanly, but {} is missing: this is a \
             copy taken without its write-ahead log, or one whose -wal was lost, and it may \
             lack the latest watermarks and leaves. Restore both files together from the \
             same backup, or import the validators' history",
            wal.display()
        ),
    )
}

/// `err`, for a database whose `-wal` a crash left beside it and that could
/// not be read with it.
fn uncheckpointed(path: &Path, err: &Error) -> Error {
    let wal = sibling(path, "-wal");
    refused(
        path,
        format!(
            "{} holds writes not yet checkpointed into the database (a validator client did \
             not stop cleanly), and reading them failed: {err}. Copy {} and {} together into \
             a writable directory and run this there, or start the validator client on this \
             directory once, which folds them in",
            wal.display(),
            path.file_name().unwrap_or_default().to_string_lossy(),
            wal.file_name().unwrap_or_default().to_string_lossy(),
        ),
    )
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::Io {
            path: path.display().to_string(),
            source,
        }),
    }
}

fn directory_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// A slot, an epoch or a leaf as the `i64` with its bits (see the module
/// docs).
fn signed(value: u64) -> i64 {
    value.cast_signed()
}

/// The inverse of [`signed`].
fn unsigned(value: i64) -> u64 {
    value.cast_unsigned()
}

/// `path` with `suffix` appended to its file name.
pub(crate) fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

fn refused(path: &Path, reason: impl Into<String>) -> Error {
    Error::SlashingProtection {
        path: path.display().to_string(),
        reason: reason.into(),
    }
}

fn failed(path: &Path, what: &str, err: rusqlite::Error) -> Error {
    refused(path, format!("{what}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pubkey(byte: u8) -> BlsPubkey {
        BlsPubkey([byte; 48])
    }

    fn leanxmss(byte: u8) -> XmssPubkey {
        XmssPubkey([byte; 40])
    }

    fn record(slot: Option<u64>, source: u64, target: u64) -> Record {
        Record {
            block_slot: slot,
            attestation: Some(Signed { source, target }),
        }
    }

    const ROOT: Root = Root::repeat_byte(0x42);

    /// `records` as rows, with no leaves.
    fn rows(records: &HashMap<BlsPubkey, Record>) -> Rows {
        records.clone().into()
    }

    /// The key `byte` as a leanXMSS key, by the request form its watermarks
    /// are kept under.
    fn request_key(byte: u8) -> BlsPubkey {
        leanxmss(byte).to_request_key()
    }

    /// leanXMSS keys with a record and leaves: each `(byte, record, next
    /// leaf)`.
    fn leanxmss_rows(keys: &[(u8, Record, u64)]) -> Rows {
        Rows {
            records: keys
                .iter()
                .map(|(byte, record, _)| (request_key(*byte), *record))
                .collect(),
            leaves: keys
                .iter()
                .map(|(byte, _, next)| (leanxmss(*byte), *next))
                .collect(),
        }
    }

    /// A record at `path` holding `rows`, opened and set up as the running
    /// client's.
    fn running(path: &Path, rows: &Rows) -> Database {
        let mut database =
            Database::create(path, ROOT, &rows.records, &rows.leaves).expect("creates");
        database
            .activate(std::iter::empty(), rows)
            .expect("activates");
        database
    }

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

    /// A plain connection to a database this client is not holding, for
    /// edits by hand.
    fn by_hand(path: &Path) -> Connection {
        Connection::open(path).expect("opens")
    }

    #[test]
    fn every_watermark_round_trips_at_both_ends_of_its_range() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let records = HashMap::from([
            (pubkey(1), Record::default()),
            (pubkey(2), record(Some(0), 0, 0)),
            (pubkey(3), record(Some(u64::MAX), u64::MAX - 1, u64::MAX)),
            (
                pubkey(4),
                Record {
                    block_slot: Some(1 << 63),
                    attestation: None,
                },
            ),
        ]);
        // The leaves a key can have, from the first to one past the last,
        // and the ends of what the column holds.
        let leaves = HashMap::from([
            (leanxmss(1), 0),
            (leanxmss(2), 1 << 31),
            (leanxmss(3), 1 << 32),
            (leanxmss(4), 1 << 63),
            (leanxmss(5), u64::MAX),
        ]);
        let written = Rows { records, leaves };
        Database::create(&path, ROOT, &written.records, &written.leaves)
            .expect("creates")
            .close_cleanly(&written)
            .expect("closes");

        let (_, read_root, read) = Database::open_writable(&path).expect("opens");
        assert_eq!(read_root, ROOT);
        assert_eq!(read, written);
    }

    #[test]
    fn a_write_replaces_rows_and_adds_new_ones() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let first = Rows {
            records: HashMap::from([(pubkey(1), record(Some(97), 2, 3))]),
            leaves: HashMap::from([(leanxmss(1), 5)]),
        };
        let mut database = running(&path, &first);

        let next = Rows {
            records: HashMap::from([
                (pubkey(1), record(Some(98), 3, 4)),
                (pubkey(2), Record::default()),
            ]),
            leaves: HashMap::from([(leanxmss(1), 6), (leanxmss(2), 1)]),
        };
        database
            .write_rows(&next.records, &next.leaves)
            .expect("writes");
        database.close_cleanly(&next).expect("closes");

        let (_, _, read) = Database::open_writable(&path).expect("opens");
        assert_eq!(read, next);
    }

    /// The log rows are what a start reads on top of the rows: an
    /// attestation batch raises every validator it names, a block its one,
    /// each to the maximum of row and log.
    #[test]
    fn the_logs_are_replayed_on_top_of_the_rows() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let records = HashMap::from([
            (pubkey(1), record(Some(97), 2, 3)),
            (pubkey(2), record(Some(500), 2, 3)),
            (pubkey(3), Record::default()),
        ]);
        let mut database = running(&path, &rows(&records));
        database
            .write_attestations(3, 4, &[pubkey(1), pubkey(3)])
            .expect("logs");
        database.write_block(&pubkey(1), 98).expect("logs");
        database
            .write_block(&pubkey(2), 99)
            .expect("logs a lower slot");
        assert_eq!(database.pending_writes(), 3);
        assert_eq!(database.count("attestation_log"), 1);
        assert_eq!(database.count("block_log"), 2);

        let (_, read) = read_copy(&path);
        let read = read.records;
        assert_eq!(read[&pubkey(1)], record(Some(98), 3, 4));
        assert_eq!(read[&pubkey(2)], record(Some(500), 2, 3), "never lowered");
        assert_eq!(read[&pubkey(3)], record(None, 3, 4));
    }

    /// A fold replays the logs from the database, not from memory: memory
    /// can raise a watermark but never lower what the logs recorded.
    #[test]
    fn a_fold_never_lowers_what_the_logs_recorded() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let records = HashMap::from([
            (pubkey(1), Record::default()),
            (pubkey(2), Record::default()),
        ]);
        let mut database = running(&path, &rows(&records));
        database
            .write_attestations(3, 4, &[pubkey(1)])
            .expect("logs");
        database.write_block(&pubkey(2), 10).expect("logs");

        // Memory behind the logs for key 1, ahead of them for key 2.
        let memory = HashMap::from([
            (pubkey(1), Record::default()),
            (pubkey(2), record(Some(10), 5, 6)),
        ]);
        assert!(database.compact(&rows(&memory)).expect("folds"));
        assert_eq!(database.count("attestation_log"), 0);
        assert_eq!(database.count("block_log"), 0);
        database.close_cleanly(&rows(&memory)).expect("closes");

        let (_, _, read) = Database::open_writable(&path).expect("opens");
        let read = read.records;
        assert_eq!(read[&pubkey(1)], record(None, 3, 4));
        assert_eq!(read[&pubkey(2)], record(Some(10), 5, 6));
    }

    /// What a leanXMSS batch signs is one commit whatever it holds: an
    /// attestation or a block with its leaves, or leaves alone. Read back,
    /// each key has the highest leaf of its row and the log.
    #[test]
    fn a_leanxmss_batch_logs_its_watermarks_and_its_leaves_in_one_commit() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let started = leanxmss_rows(&[
            (1, Record::default(), 1),
            (2, Record::default(), 1),
            (3, record(Some(97), 2, 3), 900),
        ]);
        let mut database = running(&path, &started);

        let leaves = HashMap::from([(leanxmss(1), 2), (leanxmss(2), 2)]);
        let attesters = [request_key(1), request_key(2)];
        database
            .write_pq_attestations(3, 4, &attesters, &leaves)
            .expect("logs");
        assert_eq!(database.pending_writes(), 1, "one commit");
        assert_eq!(database.count("attestation_log"), 1);
        assert_eq!(database.count("leaf_log"), 1);

        let leaves = HashMap::from([(leanxmss(1), 3)]);
        database
            .write_pq_block(&request_key(1), 98, &leaves)
            .expect("logs");
        assert_eq!(database.pending_writes(), 2, "one commit");
        assert_eq!(database.count("block_log"), 1);
        assert_eq!(database.count("leaf_log"), 2);

        // A leaf below the row's, which no caller asks for, lowers nothing.
        let leaves = HashMap::from([(leanxmss(2), 1 << 32), (leanxmss(3), 7)]);
        database.write_leaves(&leaves).expect("logs");
        assert_eq!(database.pending_writes(), 3, "one commit");
        assert_eq!(database.count("attestation_log"), 1);
        assert_eq!(database.count("block_log"), 1);
        assert_eq!(database.count("leaf_log"), 3);

        // A batch that moves nothing writes nothing.
        database.write_leaves([]).expect("nothing to log");
        assert_eq!(database.pending_writes(), 3);

        let (_, read) = read_copy(&path);
        let expected = leanxmss_rows(&[
            (1, record(Some(98), 3, 4), 3),
            (2, record(None, 3, 4), 1 << 32),
            (3, record(Some(97), 2, 3), 900),
        ]);
        assert_eq!(read, expected);
        assert_eq!(database.count("watermarks"), 3, "the rows are untouched");
    }

    /// The packed form is what a start on another machine reads: each key's
    /// id then its next leaf, little-endian, in id order, the whole `u64`
    /// range included.
    #[test]
    fn a_leaf_log_row_packs_ids_and_leaves_in_little_endian() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let started = leanxmss_rows(&[(1, Record::default(), 0), (2, Record::default(), 0)]);
        let mut database = running(&path, &started);
        let leaves = HashMap::from([(leanxmss(2), u64::MAX), (leanxmss(1), 0x0102)]);
        database.write_leaves(&leaves).expect("logs");

        let updates: Vec<u8> = database
            .connection
            .query_row("SELECT updates FROM leaf_log", [], |row| row.get(0))
            .expect("one row");
        assert_eq!(
            hex::encode(updates),
            "01000000020100000000000002000000ffffffffffffffff"
        );
        let (_, read) = read_copy(&path);
        assert_eq!(read.leaves, leaves);
    }

    /// A fold takes each key's highest leaf of its row, the log and memory:
    /// memory behind the log lowers nothing.
    #[test]
    fn a_fold_never_lowers_a_leaf() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let started = leanxmss_rows(&[
            (1, Record::default(), 1),
            (2, Record::default(), 1),
            (3, Record::default(), 50),
        ]);
        let mut database = running(&path, &started);
        let leaves = HashMap::from([(leanxmss(1), 9), (leanxmss(2), 9), (leanxmss(3), 9)]);
        database.write_leaves(&leaves).expect("logs");
        let leaves = HashMap::from([(leanxmss(1), 8)]);
        database.write_leaves(&leaves).expect("logs a lower leaf");

        // Memory behind the log for key 1, ahead of it for key 2, and
        // without key 3.
        let memory = Rows {
            records: HashMap::new(),
            leaves: HashMap::from([(leanxmss(1), 2), (leanxmss(2), 12)]),
        };
        assert!(database.compact(&memory).expect("folds"));
        assert_eq!(database.count("leaf_log"), 0);
        assert_eq!(database.pending_writes(), 0);
        database.close_cleanly(&memory).expect("closes");

        let (_, _, read) = Database::open_writable(&path).expect("opens");
        let expected = HashMap::from([(leanxmss(1), 9), (leanxmss(2), 12), (leanxmss(3), 50)]);
        assert_eq!(read.leaves, expected);
    }

    /// A transaction that fails part way writes none of it, whichever way it
    /// is written: the watermarks and the leaves of one signature move
    /// together or not at all. A trigger refuses the leaves, after the
    /// attestation, the block or the validator's row is in.
    #[test]
    fn a_failed_write_moves_neither_watermarks_nor_leaves() {
        type Write = fn(&mut Database, &Rows) -> Result<()>;
        let cases: [(&str, &str, Write); 3] = [
            (
                "an attestation",
                "INSERT ON leaf_log",
                |database, raised| {
                    database.write_pq_attestations(3, 4, raised.records.keys(), &raised.leaves)
                },
            ),
            ("a block", "INSERT ON leaf_log", |database, raised| {
                database.write_pq_block(&request_key(1), 98, &raised.leaves)
            }),
            ("rows", "UPDATE ON leanxmss_leaves", |database, raised| {
                database.write_rows(&raised.records, &raised.leaves)
            }),
        ];
        for (name, refused, write) in cases {
            let dir = tempfile::tempdir().expect("temp dir");
            let path = dir.path().join(FILE_NAME);
            let started = leanxmss_rows(&[(1, record(Some(97), 2, 3), 5)]);
            Database::create(&path, ROOT, &started.records, &started.leaves)
                .expect("creates")
                .close_cleanly(&started)
                .expect("closes");
            edit(
                &path,
                &format!(
                    "CREATE TRIGGER refuse BEFORE {refused}
                     BEGIN SELECT RAISE(ABORT, 'refused'); END;"
                ),
            );
            let (mut database, _, _) = Database::open_writable(&path).expect("opens");
            database
                .activate(std::iter::empty(), &started)
                .expect("activates");

            let raised = leanxmss_rows(&[(1, record(Some(98), 3, 4), 6)]);
            let err = write(&mut database, &raised).expect_err(name);
            assert!(err.to_string().contains("refused"), "{name}: {err}");
            assert_eq!(database.pending_writes(), 0, "{name}");
            for log in ["attestation_log", "block_log", "leaf_log"] {
                assert_eq!(database.count(log), 0, "{name}: {log}");
            }
            let (_, read) = read_copy(&path);
            assert_eq!(read, started, "{name}");
        }
    }

    /// A key with no row has no id for a log to name: refused, with nothing
    /// of the batch written.
    #[test]
    fn a_leaf_of_a_key_with_no_row_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let started = leanxmss_rows(&[(1, Record::default(), 1)]);
        let mut database = running(&path, &started);
        let leaves = HashMap::from([(leanxmss(1), 2), (leanxmss(2), 2)]);
        let changes = Rows {
            records: HashMap::new(),
            leaves: leaves.clone(),
        };
        assert!(!database.knows(&changes));

        let err = database.write_leaves(&leaves).expect_err("no row");
        assert!(err.to_string().contains("has no row"), "{err}");
        let err = database
            .write_pq_attestations(2, 3, &[request_key(1)], &leaves)
            .expect_err("no row");
        assert!(err.to_string().contains("has no row"), "{err}");
        let (_, read) = read_copy(&path);
        assert_eq!(read, started);
    }

    /// Ids are given in pubkey order, kept only once committed, and a row
    /// that would need one past `u32::MAX` is refused, not wrapped.
    #[test]
    fn ids_are_kept_once_committed_and_never_wrap() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let records = HashMap::from([
            (pubkey(2), Record::default()),
            (pubkey(1), Record::default()),
        ]);
        let database = Database::create(&path, ROOT, &records, []).expect("creates");
        assert_eq!(database.ids[&pubkey(1)], 1);
        assert_eq!(database.ids[&pubkey(2)], 2);
        database.close_cleanly(&rows(&records)).expect("closes");

        let edit = by_hand(&path);
        edit.execute_batch(&format!(
            "INSERT INTO validators VALUES ({}, x'{}');
             INSERT INTO watermarks VALUES ({}, NULL, NULL, NULL);",
            u32::MAX,
            "03".repeat(48),
            u32::MAX
        ))
        .expect("edits");
        drop(edit);

        let (mut database, _, _) = Database::open_writable(&path).expect("opens");
        database
            .prepare_rollback(&Rows::default())
            .expect("prepares");
        let new = HashMap::from([(pubkey(4), Record::default())]);
        let err = database.write_rows(&new, []).expect_err("no id left");
        assert!(err.to_string().contains("below 2^32"), "{err}");
        assert!(
            !database.knows(&rows(&new)),
            "nothing kept from the failed write"
        );
        database.close_cleanly(&Rows::default()).expect("closes");

        let edit = by_hand(&path);
        edit.execute_batch(&format!(
            "PRAGMA foreign_keys = OFF;
             UPDATE validators SET id = {} WHERE id = {};
             UPDATE watermarks SET validator_id = {} WHERE validator_id = {};",
            u64::from(u32::MAX) + 1,
            u32::MAX,
            u64::from(u32::MAX) + 1,
            u32::MAX
        ))
        .expect("edits");
        drop(edit);
        let err = Database::open_writable(&path).expect_err("an id past 2^32");
        assert!(err.to_string().contains("not in 1..2^32"), "{err}");
    }

    /// leanXMSS keys' ids are their own, given and kept as validators' are:
    /// a write that fails after giving some keeps none, a validator's
    /// neither.
    #[test]
    fn leanxmss_ids_are_kept_once_committed_and_never_wrap() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let started = Rows {
            records: HashMap::from([(pubkey(9), Record::default())]),
            leaves: HashMap::from([(leanxmss(2), 1), (leanxmss(1), 1)]),
        };
        let database =
            Database::create(&path, ROOT, &started.records, &started.leaves).expect("creates");
        assert_eq!(database.leaf_ids[&leanxmss(1)], 1);
        assert_eq!(database.leaf_ids[&leanxmss(2)], 2);
        database.close_cleanly(&started).expect("closes");

        let last = u32::MAX;
        edit(
            &path,
            &format!(
                "INSERT INTO leanxmss_keys VALUES ({last}, x'{}');
                 INSERT INTO leanxmss_leaves VALUES ({last}, 1);",
                "03".repeat(40)
            ),
        );
        let (mut database, _, _) = Database::open_writable(&path).expect("opens");
        database
            .prepare_rollback(&Rows::default())
            .expect("prepares");
        let new = leanxmss_rows(&[(4, Record::default(), 1)]);
        let err = database
            .write_rows(&new.records, &new.leaves)
            .expect_err("no id left");
        assert!(err.to_string().contains("below 2^32"), "{err}");
        assert!(database.ids.keys().all(|key| *key == pubkey(9)));
        assert!(!database.leaf_ids.contains_key(&leanxmss(4)));
        database.close_cleanly(&Rows::default()).expect("closes");

        let past = u64::from(last) + 1;
        edit(
            &path,
            &format!(
                "PRAGMA foreign_keys = OFF;
                 UPDATE leanxmss_keys SET id = {past} WHERE id = {last};
                 UPDATE leanxmss_leaves SET key_id = {past} WHERE key_id = {last};"
            ),
        );
        let err = Database::open_writable(&path).expect_err("an id past 2^32");
        assert!(err.to_string().contains("not in 1..2^32"), "{err}");
    }

    /// A crash while building leaves its temporary, never a record: the
    /// next create replaces the leftover rather than reopening it.
    #[test]
    fn a_leftover_temporary_is_replaced_not_reused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        for suffix in [".tmp", ".tmp-journal", ".tmp-wal", ".tmp-shm"] {
            std::fs::write(sibling(&path, suffix), "left by a crash").expect("writes");
        }

        Database::create(&path, ROOT, [], [])
            .expect("creates")
            .close_cleanly(&Rows::default())
            .expect("closes");
        assert_eq!(files(dir.path()), [FILE_NAME]);
        Database::open_writable(&path).expect("opens");
    }

    /// Companions left beside the record's path by a record no longer there
    /// are removed before a new one is put in its place, rather than rolled
    /// or replayed into it.
    #[test]
    fn stale_companions_are_removed_before_a_new_record_takes_their_place() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        for suffix in ["-journal", "-wal", "-shm"] {
            std::fs::write(sibling(&path, suffix), vec![0xd9; 4096]).expect("writes");
        }

        let records = HashMap::from([(pubkey(1), record(Some(97), 2, 3))]);
        let database = Database::create(&path, ROOT, &records, []).expect("creates");
        assert_eq!(files(dir.path()), [FILE_NAME]);
        database.close_cleanly(&rows(&records)).expect("closes");
        let (_, _, read) = Database::open_writable(&path).expect("opens");
        assert_eq!(read, rows(&records));
    }

    /// The settings durability rests on are the ones the connection runs
    /// with, not only the ones asked for, and the running record makes no
    /// `-shm` file.
    #[test]
    fn the_running_record_runs_with_the_durable_settings_and_no_shm() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let records = HashMap::from([(pubkey(1), Record::default())]);
        let mut database = running(&path, &rows(&records));
        database
            .write_attestations(2, 3, &[pubkey(1)])
            .expect("logs");
        database.write_block(&pubkey(1), 97).expect("logs");

        assert_eq!(database.pragma("journal_mode"), "wal");
        assert_eq!(database.pragma("locking_mode"), "exclusive");
        // 2 is FULL.
        assert_eq!(database.pragma("synchronous"), "2");
        assert_eq!(database.pragma("fullfsync"), "1");
        assert_eq!(database.pragma("checkpoint_fullfsync"), "1");
        assert_eq!(database.pragma("wal_autocheckpoint"), "0");
        assert_eq!(database.pragma("foreign_keys"), "1");
        assert_eq!(
            files(dir.path()),
            [FILE_NAME.to_string(), format!("{FILE_NAME}-wal")],
            "no -shm and no journal while running"
        );
    }

    /// Without the client, writes go through a rollback journal, and the
    /// record is a single file again once closed.
    #[test]
    fn an_offline_write_leaves_a_single_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let records = HashMap::from([(pubkey(1), Record::default())]);
        let mut database = Database::create(&path, ROOT, &records, []).expect("creates");
        database
            .prepare_rollback(&rows(&records))
            .expect("prepares");
        assert_eq!(database.pragma("journal_mode"), "truncate");
        let next = HashMap::from([(pubkey(1), record(Some(97), 2, 3))]);
        database.write_rows(&next, []).expect("writes");
        database.close_cleanly(&rows(&next)).expect("closes");

        assert_eq!(files(dir.path()), [FILE_NAME]);
        let (_, _, read) = Database::open_read_only(&path).expect("opens");
        assert_eq!(read, rows(&next));
    }

    #[test]
    fn a_database_this_client_did_not_create_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let other = by_hand(&path);
        other
            .execute_batch("CREATE TABLE validators (pubkey BLOB PRIMARY KEY);")
            .expect("a table");
        drop(other);

        let err = Database::open_writable(&path).expect_err("not ours");
        assert!(err.to_string().contains("application_id"), "{err}");
    }

    #[test]
    fn an_empty_or_short_file_is_refused_by_name() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        std::fs::write(&path, "").expect("writes");
        for open in [Database::open_writable, Database::open_read_only] {
            let err = open(&path).expect_err("empty");
            assert!(err.to_string().contains("nothing signed"), "{err}");
        }

        std::fs::write(&path, "SQLite format 3\0").expect("writes");
        let err = Database::open_writable(&path).expect_err("short");
        assert!(err.to_string().contains("truncated"), "{err}");
        assert_eq!(files(dir.path()), [FILE_NAME], "nothing made beside it");
    }

    #[test]
    fn another_schema_version_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        Database::create(&path, ROOT, [], [])
            .expect("creates")
            .close_cleanly(&Rows::default())
            .expect("closes");
        let other = by_hand(&path);
        other
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .expect("sets");
        drop(other);

        let err = Database::open_writable(&path).expect_err("newer schema");
        assert!(err.to_string().contains("schema version"), "{err}");
    }

    /// A record of main's schema, which keeps no leaves, is refused by its
    /// version rather than read as one whose leanXMSS keys never signed.
    #[test]
    fn a_record_of_mains_schema_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        Database::create(&path, ROOT, [], [])
            .expect("creates")
            .close_cleanly(&Rows::default())
            .expect("closes");
        edit(
            &path,
            "DROP VIEW leanxmss_leaf_counters; DROP TABLE leaf_log;
             DROP TABLE leanxmss_leaves; DROP TABLE leanxmss_keys;
             PRAGMA user_version = 1;",
        );

        for open in [Database::open_writable, Database::open_read_only] {
            let err = open(&path).expect_err("main's schema");
            assert!(
                err.to_string()
                    .contains("schema version 1, this client reads 101"),
                "{err}"
            );
        }
    }

    /// This branch's builds before the logs wrote version 101 with the
    /// watermarks in `validators` itself. Such a record is refused, never
    /// read as one with nothing signed.
    #[test]
    fn a_version_101_record_from_before_the_logs_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        edit(
            &path,
            &format!(
                "PRAGMA application_id = {APPLICATION_ID};
                 PRAGMA user_version = {SCHEMA_VERSION};
                 CREATE TABLE chain (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     genesis_validators_root BLOB NOT NULL,
                     starts INTEGER NOT NULL
                 ) STRICT;
                 INSERT INTO chain VALUES (1, x'{}', 1);
                 CREATE TABLE validators (
                     pubkey BLOB PRIMARY KEY NOT NULL,
                     block_slot INTEGER, source_epoch INTEGER, target_epoch INTEGER
                 ) STRICT, WITHOUT ROWID;
                 INSERT INTO validators VALUES (x'{}', 97, 2, 3);
                 CREATE TABLE leanxmss_leaves (
                     pubkey BLOB PRIMARY KEY NOT NULL,
                     next_leaf INTEGER NOT NULL
                 ) STRICT, WITHOUT ROWID;",
                "42".repeat(32),
                "01".repeat(48)
            ),
        );

        for open in [Database::open_writable, Database::open_read_only] {
            let err = open(&path).expect_err("the earlier layout");
            assert!(err.to_string().contains("could not read it"), "{err}");
        }
    }

    /// Rows SQLite's own constraints would refuse cannot be written through
    /// here, but a file edited by hand, with the constraints switched off,
    /// can still hold them: every such shape is refused, by `quick_check`
    /// where it breaks a `CHECK` constraint and by the reader where it breaks
    /// a rule only the reader knows, by the read-only open as by the writable
    /// one.
    #[test]
    fn rows_edited_by_hand_into_an_impossible_shape_are_refused() {
        let key = |byte: u8| format!("{byte:02x}").repeat(48);
        let leaf_key = |byte: u8| format!("{byte:02x}").repeat(40);
        let cases = [
            (
                "a source past its target",
                format!(
                    "INSERT INTO validators VALUES (1, x'{}');
                     INSERT INTO watermarks VALUES (1, NULL, 5, 4);",
                    key(1)
                ),
                "at or after its target",
            ),
            (
                "a validator with no watermarks",
                format!("INSERT INTO validators VALUES (1, x'{}');", key(1)),
                "has no watermarks row",
            ),
            (
                "watermarks with no validator",
                "INSERT INTO watermarks VALUES (7, NULL, NULL, NULL);".to_string(),
                "names no validator",
            ),
            (
                "a short pubkey",
                "INSERT INTO validators VALUES (1, x'0101');
                 INSERT INTO watermarks VALUES (1, NULL, NULL, NULL);"
                    .to_string(),
                "not 48 bytes",
            ),
            (
                "an attestation log naming an unknown validator",
                format!(
                    "INSERT INTO validators VALUES (1, x'{}');
                     INSERT INTO watermarks VALUES (1, NULL, NULL, NULL);
                     INSERT INTO attestation_log VALUES (1, 2, 3, x'0100000009000000');",
                    key(1)
                ),
                "it names validator 9",
            ),
            (
                "an attestation log with a source past its target",
                format!(
                    "INSERT INTO validators VALUES (1, x'{}');
                     INSERT INTO watermarks VALUES (1, NULL, NULL, NULL);
                     INSERT INTO attestation_log VALUES (1, 4, 3, x'01000000');",
                    key(1)
                ),
                "at or after its target",
            ),
            (
                "an attestation log whose ids are not whole",
                format!(
                    "INSERT INTO validators VALUES (1, x'{}');
                     INSERT INTO watermarks VALUES (1, NULL, NULL, NULL);
                     INSERT INTO attestation_log VALUES (1, 2, 3, x'010000');",
                    key(1)
                ),
                "not a positive multiple of 4",
            ),
            (
                "an empty attestation log row",
                format!(
                    "INSERT INTO validators VALUES (1, x'{}');
                     INSERT INTO watermarks VALUES (1, NULL, NULL, NULL);
                     INSERT INTO attestation_log VALUES (1, 2, 3, x'');",
                    key(1)
                ),
                "not a positive multiple of 4",
            ),
            (
                "a block log naming an unknown validator",
                format!(
                    "INSERT INTO validators VALUES (1, x'{}');
                     INSERT INTO watermarks VALUES (1, NULL, NULL, NULL);
                     INSERT INTO block_log VALUES (1, 9, 97);",
                    key(1)
                ),
                "it names validator 9",
            ),
            (
                "a leanXMSS key with no leaves",
                format!("INSERT INTO leanxmss_keys VALUES (1, x'{}');", leaf_key(1)),
                "has no leaves row",
            ),
            (
                "leaves with no leanXMSS key",
                "INSERT INTO leanxmss_leaves VALUES (7, 1);".to_string(),
                "names no leanXMSS key",
            ),
            (
                "a leanXMSS key of a BLS key's length",
                format!(
                    "INSERT INTO leanxmss_keys VALUES (1, x'{}');
                     INSERT INTO leanxmss_leaves VALUES (1, 1);",
                    key(1)
                ),
                "not 40 bytes",
            ),
            (
                "a leaf log naming an unknown key",
                format!(
                    "INSERT INTO leanxmss_keys VALUES (1, x'{}');
                     INSERT INTO leanxmss_leaves VALUES (1, 1);
                     INSERT INTO leaf_log
                     VALUES (1, x'010000000200000000000000090000000200000000000000');",
                    leaf_key(1)
                ),
                "it names leanXMSS key 9",
            ),
            (
                "a leaf log naming a validator's id",
                format!(
                    "INSERT INTO validators VALUES (1, x'{}');
                     INSERT INTO watermarks VALUES (1, NULL, NULL, NULL);
                     INSERT INTO leaf_log VALUES (1, x'010000000200000000000000');",
                    key(1)
                ),
                "it names leanXMSS key 1",
            ),
            (
                "a leaf log whose updates are not whole",
                format!(
                    "INSERT INTO leanxmss_keys VALUES (1, x'{}');
                     INSERT INTO leanxmss_leaves VALUES (1, 1);
                     INSERT INTO leaf_log VALUES (1, x'0100000002000000');",
                    leaf_key(1)
                ),
                "not a positive multiple of 12",
            ),
            (
                "an empty leaf log row",
                "INSERT INTO leaf_log VALUES (1, x'');".to_string(),
                "not a positive multiple of 12",
            ),
        ];
        for (name, edit, expected) in cases {
            let dir = tempfile::tempdir().expect("temp dir");
            let path = dir.path().join(FILE_NAME);
            Database::create(&path, ROOT, [], [])
                .expect("creates")
                .close_cleanly(&Rows::default())
                .expect("closes");
            let other = by_hand(&path);
            other
                .execute_batch(&format!(
                    "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON; {edit}"
                ))
                .unwrap_or_else(|err| panic!("{name}: {err}"));
            drop(other);

            for open in [Database::open_writable, Database::open_read_only] {
                let err = open(&path).expect_err(name).to_string();
                // A writable connection's `quick_check` refuses a row that
                // breaks a `CHECK` constraint before the reader sees it.
                assert!(
                    err.contains(expected) || err.contains("CHECK constraint failed"),
                    "{name}: {err}"
                );
            }
        }
    }

    #[test]
    fn a_database_naming_no_chain_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        Database::create(&path, ROOT, [], [])
            .expect("creates")
            .close_cleanly(&Rows::default())
            .expect("closes");
        let other = by_hand(&path);
        other.execute("DELETE FROM chain", []).expect("deletes");
        drop(other);

        let err = Database::open_writable(&path).expect_err("no chain");
        assert!(err.to_string().contains("names no chain"), "{err}");
    }

    /// The `immutable` URI names the file whatever its name holds: a `?`
    /// cannot start the parameters, a `#` cannot end the path, a `%` cannot
    /// start an escape.
    #[test]
    fn the_immutable_uri_escapes_every_byte_that_could_change_its_meaning() {
        let uri = immutable_uri(Path::new("/keys/a?b#c%d e/x.sqlite")).expect("a uri");
        assert_eq!(
            uri,
            "file:///keys/a%3Fb%23c%25d%20e/x.sqlite?mode=ro&immutable=1"
        );
    }
}
