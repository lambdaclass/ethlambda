use super::Table;

/// Storage error type.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// One table entry as a view hands it out: the key and the value, owned.
pub type Entry = (Box<[u8]>, Box<[u8]>);

/// Result type for prefix iterator operations.
pub type PrefixResult = Result<Entry, Error>;

/// Result type for key-only prefix iteration ([`StorageReadView::prefix_keys`]).
pub type KeyResult = Result<Box<[u8]>, Error>;

/// A storage backend that can read and write data through views and batches.
pub trait StorageBackend: Send + Sync {
    /// Begin a read-only view.
    fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, Error>;

    /// Begin a read-only view that sees the store as it was when the view
    /// began: a batch committed while it is held is invisible to it, whole.
    ///
    /// For a reader that takes several rows from one view and needs them to
    /// agree (a slot range planned row by row off an index a writer rewrites
    /// in one batch). [`Self::begin_read`] does not promise this: a RocksDB
    /// view reads each row at the moment it is asked for. Pins the data the
    /// view can see for as long as it is held, so hold it briefly.
    ///
    /// The default is [`Self::begin_read`], right for a backend whose views
    /// already exclude writers while they are held (the in-memory backend's
    /// read lock does).
    fn begin_snapshot_read(&self) -> Result<Box<dyn StorageReadView + '_>, Error> {
        self.begin_read()
    }

    /// Begin a write batch.
    fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, Error>;

    /// Estimated live data size in bytes for a table.
    /// Returns 0 if the backend does not support this (e.g. in-memory).
    fn estimate_table_bytes(&self, table: Table) -> u64 {
        let _ = table;
        0
    }
}

/// A read-only view of the storage.
pub trait StorageReadView {
    /// Calls `read_fn` with a borrow of the value stored under `key`, if any,
    /// and returns whether the key was present.
    ///
    /// The value is never copied: `read_fn` sees the backend's own buffer, so
    /// a caller that only decodes or inspects the bytes avoids allocating a
    /// value-sized `Vec` (full state snapshots are 100+ MB on mainnet-sized
    /// beacon chains). `read_fn` runs at most once, and its error is returned
    /// as-is. A `&mut dyn FnMut` rather than a generic closure, so the trait
    /// stays usable as `dyn StorageReadView`.
    fn read(
        &self,
        table: Table,
        key: &[u8],
        read_fn: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<bool, Error>;

    /// Get a value by key from a table, copied into an owned `Vec`.
    ///
    /// Prefer [`StorageReadViewExt::read_with`] when the bytes are only
    /// decoded: it decodes from the backend's buffer without the copy.
    fn get(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        self.read_with(table, key, <[u8]>::to_vec)
    }

    /// Whether `key` is present in a table.
    ///
    /// Same answer as `get(..)?.is_some()` but never materializes the value, so
    /// the cost does not scale with its size. Prefer it for pure existence
    /// checks on large values.
    fn contains(&self, table: Table, key: &[u8]) -> Result<bool, Error> {
        self.read(table, key, &mut |_| Ok(()))
    }

    /// Iterate over all entries with a given key prefix.
    fn prefix_iterator(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> Result<Box<dyn Iterator<Item = PrefixResult> + '_>, Error>;

    /// The keys with a given prefix, in the table's byte-wise key order,
    /// without the values.
    ///
    /// Same keys as [`Self::prefix_iterator`], but no value is copied out of
    /// the backend: a caller that only asks which keys exist (which columns
    /// of a block are stored, say, where each value is a sidecar of tens of
    /// kilobytes) does not allocate a value-sized buffer per entry. The
    /// default goes through [`Self::prefix_iterator`] and drops the values,
    /// which is right for a backend whose values are already in memory; a
    /// backend that would copy them should override it.
    ///
    /// What the backend reads to find a key is its own business: RocksDB still
    /// resolves a value kept in a blob file when its iterator lands on the
    /// entry, since its C API offers no way to defer that. So this saves the
    /// copies, not necessarily the reads.
    fn prefix_keys(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> Result<Box<dyn Iterator<Item = KeyResult> + '_>, Error> {
        let keys = self
            .prefix_iterator(table, prefix)?
            .map(|entry| entry.map(|(key, _)| key));
        Ok(Box::new(keys))
    }

    /// The first entry of a table whose key is at or after `key`, in the
    /// table's byte-wise key order, or `None` when every key is before it.
    ///
    /// One seek, whatever the distance to that entry: over a table keyed by
    /// big-endian slot this finds the next slot that has a row without
    /// probing the empty slots in between.
    fn first_at_or_after(&self, table: Table, key: &[u8]) -> Result<Option<Entry>, Error>;
}

/// Generic conveniences over [`StorageReadView::read`].
///
/// A separate trait because its methods are generic, which would make
/// `StorageReadView` itself unusable as a trait object. The blanket impl
/// covers every view, `dyn StorageReadView` included.
pub trait StorageReadViewExt: StorageReadView {
    /// Decodes the value stored under `key` straight from the backend's
    /// buffer, without copying it first. `None` when the key is absent.
    fn read_with<T>(
        &self,
        table: Table,
        key: &[u8],
        decode: impl FnOnce(&[u8]) -> T,
    ) -> Result<Option<T>, Error> {
        let mut decode = Some(decode);
        let mut value = None;
        self.read(table, key, &mut |bytes| {
            let decode = decode.take().expect("read calls read_fn at most once");
            value = Some(decode(bytes));
            Ok(())
        })?;
        Ok(value)
    }
}

impl<V: StorageReadView + ?Sized> StorageReadViewExt for V {}

/// A write batch that can be committed atomically.
pub trait StorageWriteBatch: Send {
    /// Put multiple key-value pairs into a table.
    fn put_batch(&mut self, table: Table, batch: Vec<(Vec<u8>, Vec<u8>)>) -> Result<(), Error>;

    /// Put one key-value pair into a table, from borrowed bytes.
    ///
    /// For a value the caller keeps after the write, so it need not clone one
    /// only to hand it over: a beacon snapshot is hundreds of megabytes, and
    /// RocksDB copies the value into its batch either way. The default goes
    /// through [`put_batch`](Self::put_batch), cloning the value, so a backend
    /// that can copy from a borrow should override it: on the snapshot path
    /// the default brings back a full-state clone.
    fn put(&mut self, table: Table, key: &[u8], value: &[u8]) -> Result<(), Error> {
        self.put_batch(table, vec![(key.to_vec(), value.to_vec())])
    }

    /// Delete multiple keys from a table.
    fn delete_batch(&mut self, table: Table, keys: Vec<Vec<u8>>) -> Result<(), Error>;

    /// Delete every key in the half-open range `[from, to)` from a table.
    ///
    /// Unlike [`delete_batch`](Self::delete_batch), the caller does not need to
    /// know the keys, so the write cost need not scale with the number of
    /// entries covered: RocksDB records a single range tombstone instead of one
    /// delete per key. Operations within a batch apply in call order, so a later
    /// `put_batch` for a key inside the range still wins.
    fn delete_range(&mut self, table: Table, from: &[u8], to: &[u8]) -> Result<(), Error>;

    /// Commit the batch, consuming it.
    fn commit(self: Box<Self>) -> Result<(), Error>;
}
