//! The record itself: a SQLite database in the validators directory, one row
//! per validator holding its watermarks, and one per leanXMSS key holding the
//! next leaf it has not signed at.
//!
//! # Why a database
//!
//! A slot's attestations are one transaction, whatever the number of keys:
//! the rows that changed are written and the database flushed, where the JSON
//! file it replaces was rewritten whole for every batch, with a cost growing
//! with every key the client held. The cost of a write is flat, not smaller:
//! a commit is a few flushes where the file took two, so for a small record
//! on a disk whose flush is slow it can take longer. Import and export still
//! speak EIP-3076 (see [`super::file`]); the database is only how the record
//! is kept.
//!
//! # Files
//!
//! The database, and beside it `slashing_protection.sqlite-journal`, the
//! rollback journal: empty between writes, and after a crash in the middle of
//! one, what SQLite needs to roll it back. The two belong together: a backup
//! or a restore takes both, with the client stopped.
//!
//! # Durability
//!
//! A rollback journal in `TRUNCATE` mode, `synchronous = FULL`, and on macOS
//! `fullfsync`, so a commit that returned is on the disk, not in the drive's
//! cache, as the JSON file's own writes were. `TRUNCATE` rather than SQLite's
//! default `DELETE`: with `FULL`, `DELETE` does not flush the directory after
//! unlinking the journal, and a power loss just after a commit could bring
//! the journal back and roll the commit, and the watermark it recorded, back
//! with it. `TRUNCATE` flushes the emptied journal instead. Not WAL: a
//! WAL-mode database cannot be read from a directory the reader cannot write,
//! which an export from keys mounted read-only needs, and the committed rows
//! of a WAL database live partly in a second file a copy of the database
//! alone would leave behind.
//!
//! The connection takes SQLite's exclusive lock on its first access and keeps
//! it: the record belongs to one process, which [`super::file::lock`] already
//! enforces for ethlambda; this keeps any other SQLite reader out as well,
//! one that could otherwise hold the database while a duty waits to write.
//!
//! # Reading fails closed
//!
//! Only a database this client created opens: its `application_id` and
//! schema version are checked, `PRAGMA quick_check` must pass, and the one
//! row naming the chain must be there. An empty file, which SQLite would
//! take for an empty database, is refused by name, as an empty JSON record
//! was: either would read as "nothing signed". So that a crash can never
//! leave one, the database is created whole in a temporary file and renamed
//! into place ([`Database::create`]).
//!
//! # Numbers
//!
//! Slots, epochs and leaves are `u64`, and SQLite's integers are `i64`: each
//! is stored as the `i64` with the same bits, so the full range round-trips,
//! a watermark at `u64::MAX` included. Nothing compares them in SQL.
//!
//! # A leanXMSS key's leaves
//!
//! A leanXMSS key's blocks and attestations are a row of `validators` under
//! its 48-byte request form, as a BLS key's are. Its leaves are a row of
//! `leanxmss_leaves`, under the key's own 40 bytes: the next leaf it has not
//! signed at, the honest validator guide's `XMSSLeafCounter`, whatever the
//! leaf signs. A signature that is judged as well (a block, an attestation)
//! moves both in the same transaction ([`Database::write`]), so the two
//! never part.
//!
//! # Schema version
//!
//! [`SCHEMA_VERSION`] is 101, not main's 1: a build of main, which has no
//! leaf table, refuses this record by its version rather than reading its
//! validators and dropping the leaves.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ethlambda_types::beacon::primitives::{BlsPubkey, Root, XmssPubkey};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, Transaction, params};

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

const SCHEMA: &str = "
    CREATE TABLE chain (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        genesis_validators_root BLOB NOT NULL CHECK (length(genesis_validators_root) = 32),
        starts INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE validators (
        pubkey BLOB PRIMARY KEY NOT NULL CHECK (length(pubkey) = 48),
        block_slot INTEGER,
        source_epoch INTEGER,
        target_epoch INTEGER,
        CHECK ((source_epoch IS NULL) = (target_epoch IS NULL))
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE leanxmss_leaves (
        pubkey BLOB PRIMARY KEY NOT NULL CHECK (length(pubkey) = 40),
        next_leaf INTEGER NOT NULL
    ) STRICT, WITHOUT ROWID;
";

/// The open record, holding SQLite's exclusive lock until dropped.
#[derive(Debug)]
pub(crate) struct Database {
    connection: Connection,
    path: PathBuf,
}

impl Database {
    /// Open the record at `path`, which the caller has found to be a regular
    /// file, and read it whole: the chain it is for, every validator's
    /// watermarks and every leanXMSS key's next leaf. Writes nothing; a
    /// journal left by a crash is rolled back, which is how SQLite restores
    /// the last commit.
    pub(crate) fn open(path: &Path) -> Result<(Self, Root, Rows)> {
        let empty = std::fs::metadata(path)
            .map_err(|source| Error::Io {
                path: path.display().to_string(),
                source,
            })?
            .len()
            == 0;
        if empty {
            return Err(refused(
                path,
                "empty; refusing to treat it as \"nothing signed\"",
            ));
        }
        // No `SQLITE_OPEN_NOFOLLOW`: it refuses a symlink anywhere in the
        // path, a validators directory reached through one included. The
        // caller refuses one in the record's own place.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let connection = Connection::open_with_flags(path, flags)
            .map_err(|err| failed(path, "could not open it", err))?;
        configure(&connection, path)?;
        let database = Self {
            connection,
            path: path.to_path_buf(),
        };
        let (root, rows) = database.load()?;
        Ok((database, root, rows))
    }

    /// Create the record at `path` for the chain named by `root`, holding
    /// `records` and `leaves`, and open it.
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
        let journal = sibling(&temporary, "-journal");
        for leftover in [&temporary, &journal] {
            match std::fs::remove_file(leftover) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(Error::Io {
                        path: leftover.display().to_string(),
                        source,
                    });
                }
            }
        }
        let built = build(&temporary, root, records, leaves);
        // The emptied journal SQLite leaves beside the temporary.
        let _ = std::fs::remove_file(&journal);
        // A journal at the record's own path is a leftover of a record no
        // longer there: opened beside the new one, SQLite would roll its
        // pages into it.
        let stale = sibling(path, "-journal");
        let placed = built
            .and_then(|()| match std::fs::remove_file(&stale) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(source) => Err(Error::Io {
                    path: stale.display().to_string(),
                    source,
                }),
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
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        crate::secure_fs::sync_directory(directory).map_err(|source| Error::Unflushed {
            path: path.display().to_string(),
            source,
        })?;
        Self::open(path).map(|(database, _, _)| database)
    }

    /// Write `records` and `leaves`, each replacing its key's row or adding
    /// one, in one transaction: all of them are on disk when this returns
    /// `Ok`, and none of them is when it returns an error.
    pub(crate) fn write<'a>(
        &mut self,
        records: impl IntoIterator<Item = (&'a BlsPubkey, &'a Record)>,
        leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
    ) -> Result<()> {
        let path = self.path.clone();
        let transaction = self
            .connection
            .transaction()
            .map_err(|err| failed(&path, "could not write", err))?;
        insert(&transaction, records).map_err(|err| failed(&path, "could not write", err))?;
        insert_leaves(&transaction, leaves).map_err(|err| failed(&path, "could not write", err))?;
        transaction
            .commit()
            .map_err(|err| failed(&path, "could not write", err))
    }

    /// Count a start of the validator client. A real write, so a record that
    /// cannot be written is found at startup, naming the path, rather than at
    /// the first duty, which it would fail with nothing signed and nothing
    /// to say why.
    pub(crate) fn record_start(&mut self) -> Result<()> {
        self.connection
            .execute("UPDATE chain SET starts = starts + 1", [])
            .map(drop)
            .map_err(|err| failed(&self.path, "could not write", err))
    }

    /// The chain, every validator's watermarks and every leanXMSS key's next
    /// leaf, as the database holds them now.
    pub(crate) fn load(&self) -> Result<(Root, Rows)> {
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

        let root: Vec<u8> = connection
            .query_row(
                "SELECT genesis_validators_root FROM chain WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(read)?
            .ok_or_else(|| refused(path, "it names no chain"))?;
        let root: [u8; 32] = root
            .try_into()
            .map_err(|_| refused(path, "its chain is not 32 bytes"))?;

        let mut statement = connection
            .prepare("SELECT pubkey, block_slot, source_epoch, target_epoch FROM validators")
            .map_err(read)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            })
            .map_err(read)?;
        let mut records = HashMap::new();
        for row in rows {
            let (pubkey, block_slot, source, target) = row.map_err(read)?;
            let pubkey: [u8; 48] = pubkey
                .try_into()
                .map_err(|_| refused(path, "a validator's pubkey is not 48 bytes"))?;
            let pubkey = BlsPubkey(pubkey);
            let invalid = |reason: String| {
                refused(
                    path,
                    format!(
                        "validator {}: {reason}",
                        crate::beacon_node::dto::encode_hex(&pubkey.0)
                    ),
                )
            };
            let attestation = match (source.map(unsigned), target.map(unsigned)) {
                (None, None) => None,
                (Some(source), Some(target)) => {
                    if super::is_impossible_source(source, target) {
                        return Err(invalid(format!(
                            "attestation source epoch {source} is at or after its target \
                             epoch {target}"
                        )));
                    }
                    Some(Signed { source, target })
                }
                _ => return Err(invalid("a source epoch without a target".to_string())),
            };
            let record = Record {
                block_slot: block_slot.map(unsigned),
                attestation,
            };
            records.insert(pubkey, record);
        }

        let mut statement = connection
            .prepare("SELECT pubkey, next_leaf FROM leanxmss_leaves")
            .map_err(read)?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(read)?;
        let mut leaves = HashMap::new();
        for row in rows {
            let (pubkey, next_leaf) = row.map_err(read)?;
            let pubkey = <[u8; 40]>::try_from(pubkey)
                .map_err(|_| refused(path, "a leanXMSS key is not 40 bytes"))?;
            leaves.insert(XmssPubkey(pubkey), unsigned(next_leaf));
        }
        Ok((Root::from(root), Rows { records, leaves }))
    }

    /// Reopen the database read-only, so every later write fails as a full
    /// disk or a failing drive would make it: the failure path, exercised
    /// through SQLite itself rather than through a switch in the code that
    /// writes.
    #[cfg(test)]
    pub(crate) fn refuse_writes(&mut self) {
        self.reopen(OpenFlags::SQLITE_OPEN_READ_ONLY);
    }

    /// Undo [`Self::refuse_writes`].
    #[cfg(test)]
    pub(crate) fn accept_writes(&mut self) {
        self.reopen(OpenFlags::SQLITE_OPEN_READ_WRITE);
    }

    #[cfg(test)]
    fn reopen(&mut self, mode: OpenFlags) {
        let flags = mode | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        // Assigning drops the old connection, which releases its lock
        // before the new one first reads.
        self.connection = Connection::open_with_flags(&self.path, flags).expect("reopens");
        configure(&self.connection, &self.path).expect("configures");
    }
}

/// The record at `path` as text, read without taking SQLite's lock, which
/// the record's own connection holds: the chain, then every validator, then
/// every leanXMSS key's next leaf, in pubkey order. For tests comparing records with each other and over time.
/// With a rollback journal every committed transaction is in the database
/// file itself, so this sees exactly what has been committed.
#[cfg(test)]
pub(crate) fn peek(path: &Path) -> String {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let uri = format!("file:{}?immutable=1", path.display());
    let connection = Connection::open_with_flags(uri, flags).expect("opens");
    let database = Database {
        connection,
        path: path.to_path_buf(),
    };
    let (root, rows) = database.load().expect("reads");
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

/// Set the connection up as the module docs describe, before its first
/// access.
fn configure(connection: &Connection, path: &Path) -> Result<()> {
    let setting = |err| failed(path, "could not configure it", err);
    connection
        .pragma_update(None, "locking_mode", "EXCLUSIVE")
        .map_err(setting)?;
    let mode: String = connection
        .pragma_update_and_check(None, "journal_mode", "TRUNCATE", |row| row.get(0))
        .map_err(setting)?;
    // A database the process may not write keeps its mode; it is read and
    // never written, so the mode never applies.
    let read_only = connection.is_readonly(rusqlite::MAIN_DB).map_err(setting)?;
    if !read_only && !mode.eq_ignore_ascii_case("truncate") {
        return Err(refused(
            path,
            format!("SQLite kept journal mode {mode:?} where \"truncate\" was asked for"),
        ));
    }
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(setting)?;
    connection
        .pragma_update(None, "fullfsync", true)
        .map_err(setting)
}

/// Build the record at `temporary`, a path nothing else is at.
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
    let mut connection = Connection::open_with_flags(temporary, flags).map_err(write)?;
    configure(&connection, temporary)?;
    let transaction = connection.transaction().map_err(write)?;
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(write)?;
    transaction
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(write)?;
    transaction.execute_batch(SCHEMA).map_err(write)?;
    transaction
        .execute(
            "INSERT INTO chain (id, genesis_validators_root, starts) VALUES (1, ?1, 0)",
            [root.0.as_slice()],
        )
        .map_err(write)?;
    insert(&transaction, records).map_err(write)?;
    insert_leaves(&transaction, leaves).map_err(write)?;
    transaction.commit().map_err(write)?;
    connection.close().map_err(|(_, err)| write(err))
}

/// Write `records` inside `transaction`, each replacing its validator's row.
fn insert<'a>(
    transaction: &Transaction<'_>,
    records: impl IntoIterator<Item = (&'a BlsPubkey, &'a Record)>,
) -> rusqlite::Result<()> {
    let mut upsert = transaction.prepare_cached(
        "INSERT INTO validators (pubkey, block_slot, source_epoch, target_epoch)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (pubkey) DO UPDATE SET
             block_slot = excluded.block_slot,
             source_epoch = excluded.source_epoch,
             target_epoch = excluded.target_epoch",
    )?;
    for (pubkey, record) in records {
        let attestation = record.attestation;
        upsert.execute(params![
            pubkey.0.as_slice(),
            record.block_slot.map(signed),
            attestation.map(|signed_one| signed(signed_one.source)),
            attestation.map(|signed_one| signed(signed_one.target)),
        ])?;
    }
    Ok(())
}

/// Write `leaves` inside `transaction`, each replacing its key's row.
fn insert_leaves<'a>(
    transaction: &Transaction<'_>,
    leaves: impl IntoIterator<Item = (&'a XmssPubkey, &'a u64)>,
) -> rusqlite::Result<()> {
    let mut upsert = transaction.prepare_cached(
        "INSERT INTO leanxmss_leaves (pubkey, next_leaf) VALUES (?1, ?2)
         ON CONFLICT (pubkey) DO UPDATE SET next_leaf = excluded.next_leaf",
    )?;
    for (pubkey, next_leaf) in leaves {
        upsert.execute(params![pubkey.0.as_slice(), signed(*next_leaf)])?;
    }
    Ok(())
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
fn sibling(path: &Path, suffix: &str) -> PathBuf {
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

    fn no_leaves() -> HashMap<XmssPubkey, u64> {
        HashMap::new()
    }

    fn record(slot: Option<u64>, source: u64, target: u64) -> Record {
        Record {
            block_slot: slot,
            attestation: Some(Signed { source, target }),
        }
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
        // The leaves a key can have, from the first to one past the last.
        let leaves = HashMap::from([
            (leanxmss(1), 0),
            (leanxmss(2), 1 << 31),
            (leanxmss(3), 1 << 32),
        ]);
        let root = Root::from([0x42; 32]);
        drop(Database::create(&path, root, &records, &leaves).expect("creates"));

        let (_, read_root, read) = Database::open(&path).expect("opens");
        assert_eq!(read_root, root);
        assert_eq!(read, Rows { records, leaves });
    }

    #[test]
    fn a_write_replaces_rows_and_adds_new_ones() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let first = HashMap::from([(pubkey(1), record(Some(97), 2, 3))]);
        let first_leaves = HashMap::from([(leanxmss(1), 5)]);
        let root = Root::from([0x42; 32]);
        let mut database = Database::create(&path, root, &first, &first_leaves).expect("creates");

        let next = HashMap::from([
            (pubkey(1), record(Some(98), 3, 4)),
            (pubkey(2), Record::default()),
        ]);
        let next_leaves = HashMap::from([(leanxmss(1), 6), (leanxmss(2), 1)]);
        database.write(&next, &next_leaves).expect("writes");
        drop(database);

        let (_, _, read) = Database::open(&path).expect("opens");
        let expected = Rows {
            records: next,
            leaves: next_leaves,
        };
        assert_eq!(read, expected);
    }

    /// A transaction that fails part way writes none of it: the watermarks
    /// and the leaves of one signature move together or not at all.
    #[test]
    fn a_failed_write_moves_neither_watermarks_nor_leaves() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let records = HashMap::from([(pubkey(1), record(Some(97), 2, 3))]);
        let leaves = HashMap::from([(leanxmss(1), 5)]);
        let root = Root::from([0x42; 32]);
        drop(Database::create(&path, root, &records, &leaves).expect("creates"));
        // A trigger refuses the leaf row, after the validator row is in.
        let other = Connection::open(&path).expect("opens");
        other
            .execute_batch(
                "CREATE TRIGGER refuse BEFORE UPDATE ON leanxmss_leaves
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )
            .expect("a trigger");
        drop(other);
        let (mut database, _, _) = Database::open(&path).expect("opens");

        let raised = HashMap::from([(pubkey(1), record(Some(98), 3, 4))]);
        let raised_leaves = HashMap::from([(leanxmss(1), 6)]);
        database
            .write(&raised, &raised_leaves)
            .expect_err("the trigger refuses");
        drop(database);

        let (_, _, read) = Database::open(&path).expect("opens");
        assert_eq!(read, Rows { records, leaves });
    }

    /// A crash while building leaves its temporary, never a record: the
    /// next create replaces the leftover rather than reopening it.
    #[test]
    fn a_leftover_temporary_is_replaced_not_reused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        std::fs::write(sibling(&path, ".tmp"), "left by a crash").expect("writes");
        std::fs::write(sibling(&path, ".tmp-journal"), "left by a crash").expect("writes");

        drop(Database::create(&path, Root::from([0x42; 32]), [], []).expect("creates"));
        assert!(!sibling(&path, ".tmp").exists());
        Database::open(&path).expect("opens");
    }

    /// A journal left beside the record's path by a record no longer there
    /// is removed before a new one is put in its place, rather than rolled
    /// into it.
    #[test]
    fn a_stale_journal_is_removed_before_a_new_record_takes_its_place() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let journal = sibling(&path, "-journal");
        std::fs::write(&journal, vec![0xd9; 4096]).expect("writes");

        let records = HashMap::from([(pubkey(1), record(Some(97), 2, 3))]);
        let root = Root::from([0x42; 32]);
        drop(Database::create(&path, root, &records, &no_leaves()).expect("creates"));
        assert!(!journal.exists());
        let (_, _, read) = Database::open(&path).expect("opens");
        assert_eq!(read.records, records);
    }

    /// The settings durability rests on are the ones the connection runs
    /// with, not only the ones asked for.
    #[test]
    fn the_connection_runs_with_the_durable_settings() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let database = Database::create(&path, Root::from([0x42; 32]), [], []).expect("creates");
        let pragma = |name: &str| -> String {
            database
                .connection
                .pragma_query_value(None, name, |row| row.get::<_, rusqlite::types::Value>(0))
                .map(|value| match value {
                    rusqlite::types::Value::Integer(value) => value.to_string(),
                    rusqlite::types::Value::Text(value) => value.to_lowercase(),
                    other => format!("{other:?}"),
                })
                .expect("reads")
        };
        assert_eq!(pragma("journal_mode"), "truncate");
        assert_eq!(pragma("locking_mode"), "exclusive");
        // 2 is FULL.
        assert_eq!(pragma("synchronous"), "2");
        assert_eq!(pragma("fullfsync"), "1");
    }

    #[test]
    fn a_database_this_client_did_not_create_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        let other = Connection::open(&path).expect("creates");
        other
            .execute_batch("CREATE TABLE validators (pubkey BLOB PRIMARY KEY);")
            .expect("a table");
        drop(other);

        let err = Database::open(&path).expect_err("not ours");
        assert!(err.to_string().contains("application_id"), "{err}");
    }

    #[test]
    fn an_empty_file_is_refused_by_name() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        std::fs::write(&path, "").expect("writes");

        let err = Database::open(&path).expect_err("empty");
        assert!(err.to_string().contains("nothing signed"), "{err}");
    }

    #[test]
    fn another_schema_version_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        drop(Database::create(&path, Root::from([0x42; 32]), [], []).expect("creates"));
        let other = Connection::open(&path).expect("opens");
        other
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .expect("sets");
        drop(other);

        let err = Database::open(&path).expect_err("newer schema");
        assert!(err.to_string().contains("schema version"), "{err}");
    }

    /// A record of main's schema, which keeps no leaves, is refused by its
    /// version rather than read as one whose leanXMSS keys never signed.
    #[test]
    fn a_record_of_mains_schema_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        drop(Database::create(&path, Root::from([0x42; 32]), [], []).expect("creates"));
        let other = Connection::open(&path).expect("opens");
        other
            .execute_batch("DROP TABLE leanxmss_leaves; PRAGMA user_version = 1;")
            .expect("main's schema");
        drop(other);

        let err = Database::open(&path).expect_err("main's schema");
        assert!(
            err.to_string()
                .contains("schema version 1, this client reads 101"),
            "{err}"
        );
    }

    /// A row SQLite's own constraints would refuse cannot be written through
    /// here, but a file edited by hand can still hold the one shape the
    /// reader checks itself.
    #[test]
    fn a_source_past_its_target_is_refused_on_read() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        drop(Database::create(&path, Root::from([0x42; 32]), [], []).expect("creates"));
        let other = Connection::open(&path).expect("opens");
        other
            .execute(
                "INSERT INTO validators VALUES (?1, NULL, 5, 4)",
                [pubkey(1).0.as_slice()],
            )
            .expect("inserts");
        drop(other);

        let err = Database::open(&path).expect_err("impossible source");
        assert!(err.to_string().contains("at or after its target"), "{err}");
    }

    #[test]
    fn a_database_naming_no_chain_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(FILE_NAME);
        drop(Database::create(&path, Root::from([0x42; 32]), [], []).expect("creates"));
        let other = Connection::open(&path).expect("opens");
        other.execute("DELETE FROM chain", []).expect("deletes");
        drop(other);

        let err = Database::open(&path).expect_err("no chain");
        assert!(err.to_string().contains("names no chain"), "{err}");
    }
}
