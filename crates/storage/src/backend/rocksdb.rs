//! RocksDB storage backend.

use crate::api::{
    ALL_TABLES, Entry, Error, KeyResult, PrefixResult, StorageBackend, StorageReadView,
    StorageWriteBatch, Table,
};
use rocksdb::{
    BlockBasedOptions, Cache, ColumnFamilyDescriptor, DBCompressionType,
    DBRawIteratorWithThreadMode, DBWithThreadMode, Direction, IteratorMode, MultiThreaded, Options,
    SnapshotWithThreadMode, WriteBatch, WriteOptions,
};
use std::path::Path;
use std::sync::Arc;

/// Returns the column family name for a table.
///
/// Delegates to [`Table::name`] so the CF name and the metrics label share a
/// single source of truth (and a new table only needs one mapping).
fn cf_name(table: Table) -> &'static str {
    table.name()
}

/// The smallest value a blob-file table stores out of line.
///
/// RocksDB's default data block size: a larger value would get an oversized
/// block of its own anyway, so it gains nothing from staying inline.
const MIN_BLOB_SIZE: u64 = 4 * 1024;

/// Whether a table keeps its values in blob files rather than inline in SSTs.
///
/// `States` holds full state snapshots (100+ MB on mainnet-sized beacon
/// chains) and `StateDiffs` the deltas between them (hundreds of KB). Inline,
/// every compaction that touches a file rewrites those values, and a lookup
/// that misses still reads the data block around the key, which here can be
/// a whole snapshot. In a blob file a value is written once, and the SSTs
/// hold only small references to it.
///
/// `DataColumns` and `PendingDataColumns` hold data column sidecars: one
/// blob's cell is 2 KiB, so a sidecar runs from a few to a few hundred KiB,
/// and a supernode writes every column of every block. Inline, those values
/// would be rewritten by every compaction of the levels they sit in, the
/// write amplification that dominates a column-heavy directory; in blob files
/// a sidecar is written once and its key stays small, so the SSTs a key scan
/// walks stay small too. A sidecar under [`MIN_BLOB_SIZE`] (a block with one
/// blob) stays inline.
fn stores_values_in_blob_files(table: Table) -> bool {
    matches!(
        table,
        Table::States | Table::StateDiffs | Table::DataColumns | Table::PendingDataColumns
    )
}

/// Moves a column family's large values into blob files.
///
/// RocksDB applies the change to an existing database as it goes: new
/// writes land in blob files, and inline values move out as compaction
/// rewrites their SSTs. So a data directory written without it opens
/// unchanged, and no `DB_VERSION` bump is needed.
fn enable_blob_files(cf_opts: &mut Options) {
    cf_opts.set_enable_blob_files(true);
    cf_opts.set_min_blob_size(MIN_BLOB_SIZE);
    // SST blocks get RocksDB's default Snappy, but blob files default to no
    // compression, so moving the values out would otherwise grow the tables
    // on disk. The values are raw SSZ.
    cf_opts.set_blob_compression_type(DBCompressionType::Lz4);
    // No blob garbage collection. RocksDB drops a blob file once no SST
    // links to it and every blob in it is garbage (`AddBlobFileIfNeeded` in
    // `db/version_builder.cc`), and compaction marks a blob garbage as it
    // drops the key that referenced it, whether a range tombstone or a point
    // delete covered that key. The states and the verified columns are
    // pruned by whole slot ranges, and a blob file holds the values of one
    // flush, so the files written for pruned slots empty out and are deleted
    // without GC. Parked columns are taken back one by one with point
    // deletes, but they live for a slot or two at most (a replay takes them,
    // finality evicts the rest, and startup clears the table), so their files
    // empty out the same way, a little later. GC would only relocate live
    // blobs. No blob cache either: the store caches decoded states itself, a
    // snapshot-sized entry would evict the whole block cache, and a column is
    // read back only to serve a peer or rebuild its block's missing ones.
}

/// RocksDB storage backend.
#[derive(Clone)]
pub struct RocksDBBackend {
    db: Arc<DBWithThreadMode<MultiThreaded>>,
}

/// The column families of the database at `path` that belong to no
/// [`Table`] of this build: RocksDB's own `default`, and any a newer build
/// added. None when there is no database there yet, which RocksDB's `CURRENT`
/// file tells: listing the families of one that does not exist is an error.
fn foreign_column_families(opts: &Options, path: &Path) -> Result<Vec<String>, Error> {
    if !path.join("CURRENT").try_exists()? {
        return Ok(Vec::new());
    }
    let mut names = DBWithThreadMode::<MultiThreaded>::list_cf(opts, path)?;
    names.retain(|name| ALL_TABLES.iter().all(|table| cf_name(*table) != name));
    Ok(names)
}

impl RocksDBBackend {
    /// Open a RocksDB database at the given path.
    ///
    /// RocksDB refuses to open a database unless every column family in it is
    /// named, so the ones this build has no table for are opened too, and
    /// left as they are. Otherwise a table added without a `DB_VERSION` bump
    /// would keep an operator from going back to the build before it.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);

        opts.set_max_open_files(-1);
        opts.set_max_file_opening_threads(8);
        opts.set_max_background_jobs(8);
        opts.set_max_subcompactions(2);
        opts.set_compaction_readahead_size(4 * 1024 * 1024);
        opts.set_level_compaction_dynamic_level_bytes(true);
        opts.set_bytes_per_sync(32 * 1024 * 1024);
        opts.set_wal_bytes_per_sync(32 * 1024 * 1024);
        opts.set_max_total_wal_size(256 * 1024 * 1024);
        opts.set_use_fsync(false);
        opts.set_enable_pipelined_write(true);

        let block_cache = Cache::new_lru_cache(128 * 1024 * 1024);
        let mut block_opts = BlockBasedOptions::default();
        block_opts.set_block_cache(&block_cache);

        let foreign = foreign_column_families(&opts, path)?
            .into_iter()
            .map(|name| ColumnFamilyDescriptor::new(name, Options::default()));
        let cf_descriptors: Vec<_> = ALL_TABLES
            .iter()
            .map(|t| {
                let mut cf_opts = Options::default();
                cf_opts.set_block_based_table_factory(&block_opts);
                if stores_values_in_blob_files(*t) {
                    enable_blob_files(&mut cf_opts);
                }
                ColumnFamilyDescriptor::new(cf_name(*t), cf_opts)
            })
            .chain(foreign)
            .collect();

        let db =
            DBWithThreadMode::<MultiThreaded>::open_cf_descriptors(&opts, path, cf_descriptors)?;

        Ok(Self { db: Arc::new(db) })
    }
}

impl StorageBackend for RocksDBBackend {
    fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, Error> {
        Ok(Box::new(RocksDBReadView {
            db: Arc::clone(&self.db),
        }))
    }

    fn begin_snapshot_read(&self) -> Result<Box<dyn StorageReadView + '_>, Error> {
        Ok(Box::new(RocksDBSnapshotView {
            db: &self.db,
            snapshot: self.db.snapshot(),
        }))
    }

    fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, Error> {
        Ok(Box::new(RocksDBWriteBatch {
            db: Arc::clone(&self.db),
            batch: WriteBatch::default(),
        }))
    }

    fn estimate_table_bytes(&self, table: Table) -> u64 {
        let Some(cf) = self.db.cf_handle(cf_name(table)) else {
            return 0;
        };
        let sst_bytes = self
            .db
            .property_int_value_cf(&cf, "rocksdb.estimate-live-data-size")
            .ok()
            .flatten()
            .unwrap_or(0);
        let memtable_bytes = self
            .db
            .property_int_value_cf(&cf, "rocksdb.cur-size-all-mem-tables")
            .ok()
            .flatten()
            .unwrap_or(0);
        // `estimate-live-data-size` counts SST files only, so a blob-file
        // table's values would otherwise vanish from the estimate.
        let blob_bytes = self
            .db
            .property_int_value_cf(&cf, "rocksdb.live-blob-file-size")
            .ok()
            .flatten()
            .unwrap_or(0);
        sst_bytes + memtable_bytes + blob_bytes
    }
}

/// Read-only view into RocksDB.
struct RocksDBReadView {
    db: Arc<DBWithThreadMode<MultiThreaded>>,
}

impl StorageReadView for RocksDBReadView {
    fn read(
        &self,
        table: Table,
        key: &[u8],
        read_fn: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        // Pinned: references RocksDB's own buffer instead of copying the
        // value into a `Vec`.
        let Some(value) = self.db.get_pinned_cf(&cf, key)? else {
            return Ok(false);
        };
        read_fn(&value)?;
        Ok(true)
    }

    fn prefix_iterator(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> Result<Box<dyn Iterator<Item = PrefixResult> + '_>, Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        let prefix_owned = prefix.to_vec();
        let iter = self
            .db
            .prefix_iterator_cf(&cf, prefix)
            .map(|result| result.map_err(|e| Box::new(e) as Error))
            .take_while(move |result| match result {
                Ok((key, _)) => key.starts_with(&prefix_owned),
                Err(_) => true, // propagate errors
            });

        Ok(Box::new(iter))
    }

    fn prefix_keys(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> Result<Box<dyn Iterator<Item = KeyResult> + '_>, Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        // A raw iterator, read through `key()` alone, so no value is ever
        // copied out of RocksDB. No column family has a prefix extractor, so
        // the seek is in total key order and the prefix check ends the walk.
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(prefix);
        Ok(Box::new(PrefixKeys {
            iter,
            prefix: prefix.to_vec(),
            done: false,
        }))
    }

    fn first_at_or_after(&self, table: Table, key: &[u8]) -> Result<Option<Entry>, Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        // No column family has a prefix extractor, so this seek is in total
        // key order.
        let mode = IteratorMode::From(key, Direction::Forward);
        let first = self.db.iterator_cf(&cf, mode).next().transpose()?;
        Ok(first)
    }
}

/// Read-only view into RocksDB through a snapshot taken when it began
/// ([`StorageBackend::begin_snapshot_read`]): every read, point or
/// iterator, sees the database as of that moment, so a batch committed while
/// the view is held is invisible to it, whole.
///
/// The snapshot is released when the view drops (`SnapshotWithThreadMode`'s
/// own `Drop`), and it borrows the database for the view's lifetime, which is
/// the backend's.
struct RocksDBSnapshotView<'a> {
    db: &'a DBWithThreadMode<MultiThreaded>,
    snapshot: SnapshotWithThreadMode<'a, DBWithThreadMode<MultiThreaded>>,
}

impl StorageReadView for RocksDBSnapshotView<'_> {
    fn read(
        &self,
        table: Table,
        key: &[u8],
        read_fn: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        let Some(value) = self.snapshot.get_pinned_cf(&cf, key)? else {
            return Ok(false);
        };
        read_fn(&value)?;
        Ok(true)
    }

    fn prefix_iterator(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> Result<Box<dyn Iterator<Item = PrefixResult> + '_>, Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        // No column family has a prefix extractor, so the seek is in total key
        // order and the prefix check ends the walk.
        let prefix_owned = prefix.to_vec();
        let iter = self
            .snapshot
            .iterator_cf(&cf, IteratorMode::From(prefix, Direction::Forward))
            .map(|result| result.map_err(|e| Box::new(e) as Error))
            .take_while(move |result| match result {
                Ok((key, _)) => key.starts_with(&prefix_owned),
                Err(_) => true, // propagate errors
            });

        Ok(Box::new(iter))
    }

    fn prefix_keys(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> Result<Box<dyn Iterator<Item = KeyResult> + '_>, Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        let mut iter = self.snapshot.raw_iterator_cf(&cf);
        iter.seek(prefix);
        Ok(Box::new(PrefixKeys {
            iter,
            prefix: prefix.to_vec(),
            done: false,
        }))
    }

    fn first_at_or_after(&self, table: Table, key: &[u8]) -> Result<Option<Entry>, Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        let mode = IteratorMode::From(key, Direction::Forward);
        let first = self.snapshot.iterator_cf(&cf, mode).next().transpose()?;
        Ok(first)
    }
}

/// [`RocksDBReadView::prefix_keys`]'s walk: the keys from the seek on, while
/// they carry the prefix, then the iterator's own status, so a read error
/// ends the walk as an `Err` rather than looking like the end of the prefix.
struct PrefixKeys<'a> {
    iter: DBRawIteratorWithThreadMode<'a, DBWithThreadMode<MultiThreaded>>,
    prefix: Vec<u8>,
    done: bool,
}

impl Iterator for PrefixKeys<'_> {
    type Item = KeyResult;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.iter.key() {
            Some(key) if key.starts_with(&self.prefix) => {
                let key = Box::from(key);
                self.iter.next();
                Some(Ok(key))
            }
            _ => {
                self.done = true;
                self.iter
                    .status()
                    .err()
                    .map(|err| Err(Box::new(err) as Error))
            }
        }
    }
}

/// Write batch for RocksDB.
struct RocksDBWriteBatch {
    db: Arc<DBWithThreadMode<MultiThreaded>>,
    batch: WriteBatch,
}

impl StorageWriteBatch for RocksDBWriteBatch {
    fn put_batch(&mut self, table: Table, batch: Vec<(Vec<u8>, Vec<u8>)>) -> Result<(), Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        for (key, value) in batch {
            self.batch.put_cf(&cf, key, value);
        }
        Ok(())
    }

    fn put(&mut self, table: Table, key: &[u8], value: &[u8]) -> Result<(), Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;
        // The batch copies the bytes, so the caller's buffer is never cloned.
        self.batch.put_cf(&cf, key, value);
        Ok(())
    }

    fn delete_batch(&mut self, table: Table, keys: Vec<Vec<u8>>) -> Result<(), Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        for key in keys {
            self.batch.delete_cf(&cf, key);
        }
        Ok(())
    }

    fn delete_range(&mut self, table: Table, from: &[u8], to: &[u8]) -> Result<(), Error> {
        let cf = self
            .db
            .cf_handle(cf_name(table))
            .ok_or_else(|| format!("Column family {} not found", cf_name(table)))?;

        self.batch.delete_range_cf(&cf, from, to);
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<(), Error> {
        let mut write_opts = WriteOptions::default();
        write_opts.set_sync(false);

        self.db.write_opt(self.batch, &write_opts)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Table;
    use crate::backend::tests::run_backend_tests;
    use tempfile::tempdir;

    #[test]
    fn test_rocksdb_backend() {
        let dir = tempdir().unwrap();
        let backend = RocksDBBackend::open(dir.path()).unwrap();
        run_backend_tests(&backend);
    }

    /// A batch committed while a snapshot view is held is invisible to it,
    /// whole, while a plain view sees it at once: what keeps a slot range
    /// planned row by row on one branch across a reorg's index rewrite.
    #[test]
    fn a_snapshot_view_does_not_see_a_batch_committed_after_it_began() {
        let dir = tempdir().unwrap();
        let backend = RocksDBBackend::open(dir.path()).unwrap();
        let write = |entries: Vec<(Vec<u8>, Vec<u8>)>| {
            let mut batch = backend.begin_write().unwrap();
            batch.put_batch(Table::BlockRoots, entries).unwrap();
            batch.commit().unwrap();
        };
        write(vec![
            (b"slot:1".to_vec(), b"old branch 1".to_vec()),
            (b"slot:2".to_vec(), b"old branch 2".to_vec()),
        ]);

        let snapshot = backend.begin_snapshot_read().unwrap();
        assert_eq!(
            snapshot.get(Table::BlockRoots, b"slot:1").unwrap(),
            Some(b"old branch 1".to_vec())
        );
        // A reorg rewrites both slots in one batch while the plan is half
        // read.
        write(vec![
            (b"slot:1".to_vec(), b"new branch 1".to_vec()),
            (b"slot:2".to_vec(), b"new branch 2".to_vec()),
            (b"slot:3".to_vec(), b"new branch 3".to_vec()),
        ]);

        assert_eq!(
            snapshot.get(Table::BlockRoots, b"slot:2").unwrap(),
            Some(b"old branch 2".to_vec()),
            "the rest of the plan reads the branch it started on"
        );
        assert_eq!(snapshot.get(Table::BlockRoots, b"slot:3").unwrap(), None);
        let keys: Vec<Box<[u8]>> = snapshot
            .prefix_keys(Table::BlockRoots, b"slot:")
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(
            snapshot
                .first_at_or_after(Table::BlockRoots, b"slot:3")
                .unwrap(),
            None
        );

        let plain = backend.begin_read().unwrap();
        assert_eq!(
            plain.get(Table::BlockRoots, b"slot:2").unwrap(),
            Some(b"new branch 2".to_vec())
        );
        drop(snapshot);
        let fresh = backend.begin_snapshot_read().unwrap();
        assert_eq!(
            fresh.get(Table::BlockRoots, b"slot:3").unwrap(),
            Some(b"new branch 3".to_vec())
        );
    }

    /// A value big enough for a blob file, and the property counting them.
    const BLOB_VALUE_LEN: usize = 64 * 1024;
    const NUM_BLOB_FILES: &str = "rocksdb.num-blob-files";

    fn num_blob_files(backend: &RocksDBBackend, table: Table) -> u64 {
        let cf = backend.db.cf_handle(cf_name(table)).unwrap();
        backend
            .db
            .property_int_value_cf(&cf, NUM_BLOB_FILES)
            .unwrap()
            .unwrap()
    }

    fn put_and_flush(backend: &RocksDBBackend, table: Table, key: &[u8], value: Vec<u8>) {
        let mut batch = backend.begin_write().unwrap();
        batch.put_batch(table, vec![(key.to_vec(), value)]).unwrap();
        batch.commit().unwrap();
        let cf = backend.db.cf_handle(cf_name(table)).unwrap();
        backend.db.flush_cf(&cf).unwrap();
    }

    #[test]
    fn large_state_values_live_in_blob_files() {
        let dir = tempdir().unwrap();
        let backend = RocksDBBackend::open(dir.path()).unwrap();
        let value: Vec<u8> = (0..BLOB_VALUE_LEN).map(|i| (i % 251) as u8).collect();

        for table in [Table::States, Table::StateDiffs] {
            put_and_flush(&backend, table, b"big", value.clone());
            assert_eq!(num_blob_files(&backend, table), 1, "{table:?}");

            let view = backend.begin_read().unwrap();
            assert_eq!(view.get(table, b"big").unwrap(), Some(value.clone()));
            assert!(view.contains(table, b"big").unwrap());
            assert!(!view.contains(table, b"absent").unwrap());
        }
        assert!(backend.estimate_table_bytes(Table::States) > 0);

        // A sidecar is large too, verified or parked.
        for table in [Table::DataColumns, Table::PendingDataColumns] {
            put_and_flush(&backend, table, b"column", value.clone());
            assert_eq!(num_blob_files(&backend, table), 1, "{table:?}");
            let view = backend.begin_read().unwrap();
            assert_eq!(view.get(table, b"column").unwrap(), Some(value.clone()));
            // A key-only walk finds a blob-file row like an inline one.
            let keys: Vec<Box<[u8]>> = view
                .prefix_keys(table, b"col")
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(keys, vec![Box::from(&b"column"[..])]);
        }

        // Small values, and every other table, stay inline.
        put_and_flush(&backend, Table::States, b"small", vec![7; 16]);
        assert_eq!(num_blob_files(&backend, Table::States), 1);
        put_and_flush(&backend, Table::BlockHeaders, b"big", value);
        assert_eq!(num_blob_files(&backend, Table::BlockHeaders), 0);
    }

    #[test]
    fn a_directory_written_without_blob_files_still_reads() {
        let dir = tempdir().unwrap();
        let value: Vec<u8> = (0..BLOB_VALUE_LEN).map(|i| (i % 251) as u8).collect();

        // The layout a data directory had before blob files: every table
        // with plain options.
        {
            let mut opts = Options::default();
            opts.create_if_missing(true);
            opts.create_missing_column_families(true);
            let cfs = ALL_TABLES.iter().map(|t| cf_name(*t));
            let db = DBWithThreadMode::<MultiThreaded>::open_cf(&opts, dir.path(), cfs).unwrap();
            let cf = db.cf_handle(cf_name(Table::States)).unwrap();
            db.put_cf(&cf, b"old", &value).unwrap();
            db.flush_cf(&cf).unwrap();
        }

        let backend = RocksDBBackend::open(dir.path()).unwrap();
        assert_eq!(num_blob_files(&backend, Table::States), 0);
        put_and_flush(&backend, Table::States, b"new", value.clone());
        assert_eq!(num_blob_files(&backend, Table::States), 1);

        let view = backend.begin_read().unwrap();
        assert_eq!(
            view.get(Table::States, b"old").unwrap(),
            Some(value.clone())
        );
        assert_eq!(view.get(Table::States, b"new").unwrap(), Some(value));
    }

    /// A directory a newer build added a table to opens, with this build's
    /// tables readable and the other's left as it was.
    #[test]
    fn a_directory_with_a_newer_builds_table_opens_and_keeps_it() {
        const NEWER: &str = "a_table_of_a_newer_build";
        let dir = tempdir().unwrap();
        let open_as_newer = || {
            let mut opts = Options::default();
            opts.create_if_missing(true);
            opts.create_missing_column_families(true);
            let cfs = ALL_TABLES.iter().map(|t| cf_name(*t)).chain([NEWER]);
            DBWithThreadMode::<MultiThreaded>::open_cf(&opts, dir.path(), cfs).unwrap()
        };
        {
            let db = open_as_newer();
            for name in [cf_name(Table::BlockHeaders), NEWER] {
                let cf = db.cf_handle(name).unwrap();
                db.put_cf(&cf, b"key", name).unwrap();
            }
        }

        // Twice: the first run must not leave the directory worse off.
        for _ in 0..2 {
            let backend = RocksDBBackend::open(dir.path()).unwrap();
            let view = backend.begin_read().unwrap();
            assert_eq!(
                view.get(Table::BlockHeaders, b"key").unwrap(),
                Some(cf_name(Table::BlockHeaders).as_bytes().to_vec())
            );
        }

        let db = open_as_newer();
        let cf = db.cf_handle(NEWER).unwrap();
        assert_eq!(
            db.get_cf(&cf, b"key").unwrap(),
            Some(NEWER.as_bytes().to_vec())
        );
    }

    #[test]
    fn test_persistence() {
        let dir = tempdir().unwrap();

        // Write data
        {
            let backend = RocksDBBackend::open(dir.path()).unwrap();
            let mut batch = backend.begin_write().unwrap();
            batch
                .put_batch(
                    Table::BlockHeaders,
                    vec![(b"key1".to_vec(), b"value1".to_vec())],
                )
                .unwrap();
            batch.commit().unwrap();
        }

        // Reopen and read
        {
            let backend = RocksDBBackend::open(dir.path()).unwrap();
            let view = backend.begin_read().unwrap();
            let value = view.get(Table::BlockHeaders, b"key1").unwrap();
            assert_eq!(value, Some(b"value1".to_vec()));
        }
    }
}
