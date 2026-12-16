//! Shared tests for storage backends.
//!
//! This module provides a generic test suite that can be run against any
//! `StorageBackend` implementation to verify correct behavior.
//!
//! Note: These tests use simple text keys (e.g., `b"test_put_get_key"`) rather
//! than real production data (SSZ-encoded H256 hashes, validator indices, etc.).
//! This may cause issues if a backend implementation relies on specific key
//! formats or lengths. If adding a backend with such constraints, consider
//! adding backend-specific tests with realistic data.

use crate::api::{StorageBackend, Table};

/// Run the full test suite against a backend.
pub fn run_backend_tests(backend: &dyn StorageBackend) {
    test_put_and_get(backend);
    test_put_from_borrowed_bytes(backend);
    test_delete(backend);
    test_prefix_iterator(backend);
    test_prefix_keys(backend);
    test_first_at_or_after(backend);
    test_nonexistent_key(backend);
    test_contains(backend);
    test_read(backend);
    test_delete_then_put(backend);
    test_put_then_delete(backend);
    test_delete_range(backend);
    test_delete_range_then_put(backend);
    test_multiple_tables(backend);
    test_snapshot_read_sees_what_a_read_sees(backend);
}

fn test_put_and_get(backend: &dyn StorageBackend) {
    // Write data
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(b"test_put_get_key".to_vec(), b"value1".to_vec())],
            )
            .unwrap();
        batch.commit().unwrap();
    }

    // Read data
    {
        let view = backend.begin_read().unwrap();
        let value = view.get(Table::BlockHeaders, b"test_put_get_key").unwrap();
        assert_eq!(value, Some(b"value1".to_vec()));
    }
}

fn test_put_from_borrowed_bytes(backend: &dyn StorageBackend) {
    let value = b"borrowed_value".to_vec();
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put(Table::BlockHeaders, b"test_put_borrowed_key", &value)
            .unwrap();
        batch.commit().unwrap();
    }

    let view = backend.begin_read().unwrap();
    let stored = view
        .get(Table::BlockHeaders, b"test_put_borrowed_key")
        .unwrap();
    assert_eq!(stored, Some(value), "the caller's buffer is still its own");
}

fn test_contains(backend: &dyn StorageBackend) {
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(b"test_contains_key".to_vec(), b"value1".to_vec())],
            )
            .unwrap();
        batch.commit().unwrap();
    }
    let view = backend.begin_read().unwrap();
    assert!(
        view.contains(Table::BlockHeaders, b"test_contains_key")
            .unwrap()
    );
    assert!(
        !view
            .contains(Table::BlockHeaders, b"test_contains_missing")
            .unwrap()
    );
}

fn test_read(backend: &dyn StorageBackend) {
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(b"test_read_key".to_vec(), b"value1".to_vec())],
            )
            .unwrap();
        batch.commit().unwrap();
    }
    let view = backend.begin_read().unwrap();

    let mut seen = Vec::new();
    let found = view
        .read(Table::BlockHeaders, b"test_read_key", &mut |bytes| {
            seen.push(bytes.to_vec());
            Ok(())
        })
        .unwrap();
    assert!(found);
    assert_eq!(seen, vec![b"value1".to_vec()]);

    // A missing key never reaches the callback.
    let mut calls = 0;
    let found = view
        .read(Table::BlockHeaders, b"test_read_missing", &mut |_| {
            calls += 1;
            Ok(())
        })
        .unwrap();
    assert!(!found);
    assert_eq!(calls, 0);

    // The callback's own error is what `read` returns.
    let err = view
        .read(Table::BlockHeaders, b"test_read_key", &mut |_| {
            Err("decode failed".into())
        })
        .unwrap_err();
    assert_eq!(err.to_string(), "decode failed");
}

fn test_delete(backend: &dyn StorageBackend) {
    // Write data
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(b"test_delete_key".to_vec(), b"value1".to_vec())],
            )
            .unwrap();
        batch.commit().unwrap();
    }

    // Delete data
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .delete_batch(Table::BlockHeaders, vec![b"test_delete_key".to_vec()])
            .unwrap();
        batch.commit().unwrap();
    }

    // Verify deleted
    {
        let view = backend.begin_read().unwrap();
        let value = view.get(Table::BlockHeaders, b"test_delete_key").unwrap();
        assert_eq!(value, None);
    }
}

/// Over big-endian slot keys, as `BlockRoots` has them: the seek lands on
/// the key itself when it is there, on the next one across any gap when it
/// is not, and on nothing past the last key.
fn test_first_at_or_after(backend: &dyn StorageBackend) {
    let key = |slot: u64| slot.to_be_bytes().to_vec();
    // Slots chosen so that byte order and numeric order would differ under a
    // little-endian or a prefix-bound seek: 255 and 256 share no prefix.
    let slots = [3u64, 255, 256, 1_000_000];
    {
        let mut batch = backend.begin_write().unwrap();
        let rows = slots
            .iter()
            .map(|&slot| (key(slot), vec![slot as u8]))
            .collect();
        batch.put_batch(Table::BlockRoots, rows).unwrap();
        batch.commit().unwrap();
    }

    let view = backend.begin_read().unwrap();
    let found = |from: u64| {
        view.first_at_or_after(Table::BlockRoots, &key(from))
            .unwrap()
            .map(|(found, value)| {
                let slot = u64::from_be_bytes(found.as_ref().try_into().unwrap());
                assert_eq!(&*value, &[slot as u8]);
                slot
            })
    };
    assert_eq!(found(0), Some(3));
    assert_eq!(found(3), Some(3));
    assert_eq!(found(4), Some(255));
    assert_eq!(found(255), Some(255));
    assert_eq!(found(256), Some(256));
    assert_eq!(found(257), Some(1_000_000));
    assert_eq!(found(1_000_000), Some(1_000_000));
    assert_eq!(found(1_000_001), None);
    assert_eq!(found(u64::MAX), None);
}

fn test_prefix_iterator(backend: &dyn StorageBackend) {
    // Write data with common prefix
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::Metadata,
                vec![
                    (b"test_prefix:a".to_vec(), b"1".to_vec()),
                    (b"test_prefix:b".to_vec(), b"2".to_vec()),
                    (b"test_other:x".to_vec(), b"3".to_vec()),
                ],
            )
            .unwrap();
        batch.commit().unwrap();
    }

    // Query by prefix
    {
        let view = backend.begin_read().unwrap();
        let mut results: Vec<_> = view
            .prefix_iterator(Table::Metadata, b"test_prefix:")
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        results.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(results.len(), 2);
        assert_eq!(&*results[0].0, b"test_prefix:a");
        assert_eq!(&*results[1].0, b"test_prefix:b");
    }
}

fn test_prefix_keys(backend: &dyn StorageBackend) {
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::DataColumns,
                vec![
                    (b"keys:b".to_vec(), vec![2; 8 * 1024]),
                    (b"keys:a".to_vec(), vec![1; 16]),
                    (b"keyz:a".to_vec(), b"other prefix".to_vec()),
                    (b"key".to_vec(), b"shorter than the prefix".to_vec()),
                ],
            )
            .unwrap();
        batch.commit().unwrap();
    }

    let view = backend.begin_read().unwrap();
    let keys: Vec<Box<[u8]>> = view
        .prefix_keys(Table::DataColumns, b"keys:")
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    // The prefix iterator's keys, in the same ascending order, and nothing
    // past the prefix: neither a longer key nor a shorter one sharing bytes.
    let expected: Vec<Box<[u8]>> = vec![Box::from(&b"keys:a"[..]), Box::from(&b"keys:b"[..])];
    assert_eq!(keys, expected);
    assert_eq!(
        view.prefix_keys(Table::DataColumns, b"none:")
            .unwrap()
            .count(),
        0
    );
}

fn test_nonexistent_key(backend: &dyn StorageBackend) {
    let view = backend.begin_read().unwrap();
    let value = view
        .get(Table::BlockHeaders, b"test_nonexistent_key_12345")
        .unwrap();
    assert_eq!(value, None);
}

fn test_delete_then_put(backend: &dyn StorageBackend) {
    // Initial value
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(b"test_del_put_key".to_vec(), b"old".to_vec())],
            )
            .unwrap();
        batch.commit().unwrap();
    }

    // Delete then put in same batch - put should win
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .delete_batch(Table::BlockHeaders, vec![b"test_del_put_key".to_vec()])
            .unwrap();
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(b"test_del_put_key".to_vec(), b"new".to_vec())],
            )
            .unwrap();
        batch.commit().unwrap();
    }

    let view = backend.begin_read().unwrap();
    assert_eq!(
        view.get(Table::BlockHeaders, b"test_del_put_key").unwrap(),
        Some(b"new".to_vec())
    );
}

fn test_put_then_delete(backend: &dyn StorageBackend) {
    // Put then delete in same batch - delete should win
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(b"test_put_del_key".to_vec(), b"value".to_vec())],
            )
            .unwrap();
        batch
            .delete_batch(Table::BlockHeaders, vec![b"test_put_del_key".to_vec()])
            .unwrap();
        batch.commit().unwrap();
    }

    let view = backend.begin_read().unwrap();
    assert_eq!(
        view.get(Table::BlockHeaders, b"test_put_del_key").unwrap(),
        None
    );
}

fn test_delete_range(backend: &dyn StorageBackend) {
    // Keys sort lexicographically, so `b` and `c` fall inside [b, d) while the
    // bounds' neighbours `a` and `d` stay: the range is half-open.
    {
        let mut batch = backend.begin_write().unwrap();
        let entries = ["a", "b", "c", "d"]
            .iter()
            .map(|suffix| (format!("test_range:{suffix}").into_bytes(), b"v".to_vec()))
            .collect();
        batch.put_batch(Table::LiveChain, entries).unwrap();
        batch.commit().unwrap();
    }

    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .delete_range(Table::LiveChain, b"test_range:b", b"test_range:d")
            .unwrap();
        batch.commit().unwrap();
    }

    let view = backend.begin_read().unwrap();
    let mut keys: Vec<_> = view
        .prefix_iterator(Table::LiveChain, b"test_range:")
        .unwrap()
        .map(|entry| entry.unwrap().0)
        .collect();

    keys.sort();
    assert_eq!(keys.len(), 2);
    assert_eq!(&*keys[0], b"test_range:a");
    assert_eq!(&*keys[1], b"test_range:d");
}

fn test_delete_range_then_put(backend: &dyn StorageBackend) {
    // Range delete then put of a key inside the range - put should win.
    {
        let mut batch = backend.begin_write().unwrap();
        let entries = vec![(b"test_range_put:b".to_vec(), b"old".to_vec())];
        batch.put_batch(Table::LiveChain, entries).unwrap();
        batch.commit().unwrap();
    }

    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .delete_range(Table::LiveChain, b"test_range_put:a", b"test_range_put:z")
            .unwrap();
        let entries = vec![(b"test_range_put:b".to_vec(), b"new".to_vec())];
        batch.put_batch(Table::LiveChain, entries).unwrap();
        batch.commit().unwrap();
    }

    let view = backend.begin_read().unwrap();
    assert_eq!(
        view.get(Table::LiveChain, b"test_range_put:b").unwrap(),
        Some(b"new".to_vec())
    );
}

fn test_multiple_tables(backend: &dyn StorageBackend) {
    // Write to different tables
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::BlockHeaders,
                vec![(b"test_multi_key".to_vec(), b"block".to_vec())],
            )
            .unwrap();
        batch
            .put_batch(
                Table::States,
                vec![(b"test_multi_key".to_vec(), b"state".to_vec())],
            )
            .unwrap();
        batch.commit().unwrap();
    }

    // Verify isolation
    {
        let view = backend.begin_read().unwrap();
        assert_eq!(
            view.get(Table::BlockHeaders, b"test_multi_key").unwrap(),
            Some(b"block".to_vec())
        );
        assert_eq!(
            view.get(Table::States, b"test_multi_key").unwrap(),
            Some(b"state".to_vec())
        );
    }
}

/// A snapshot view answers every read a plain view does, for data committed
/// before it began. Nothing is written while it is held: the in-memory
/// backend's views hold its read lock, so a commit would wait on the view.
fn test_snapshot_read_sees_what_a_read_sees(backend: &dyn StorageBackend) {
    {
        let mut batch = backend.begin_write().unwrap();
        batch
            .put_batch(
                Table::BlockRoots,
                vec![
                    (b"snap:a".to_vec(), b"first".to_vec()),
                    (b"snap:b".to_vec(), vec![7; 8 * 1024]),
                    (b"snaq:a".to_vec(), b"other prefix".to_vec()),
                ],
            )
            .unwrap();
        batch.commit().unwrap();
    }

    let plain = backend.begin_read().unwrap();
    let snapshot = backend.begin_snapshot_read().unwrap();
    for key in [&b"snap:a"[..], b"snap:b", b"snap:c"] {
        assert_eq!(
            snapshot.get(Table::BlockRoots, key).unwrap(),
            plain.get(Table::BlockRoots, key).unwrap()
        );
    }
    let entries = |view: &dyn crate::api::StorageReadView| -> Vec<crate::api::Entry> {
        view.prefix_iterator(Table::BlockRoots, b"snap:")
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(entries(snapshot.as_ref()), entries(plain.as_ref()));
    assert_eq!(entries(snapshot.as_ref()).len(), 2);
    let keys: Vec<Box<[u8]>> = snapshot
        .prefix_keys(Table::BlockRoots, b"snap:")
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(
        snapshot
            .first_at_or_after(Table::BlockRoots, b"snap:aa")
            .unwrap()
            .map(|(key, _)| key),
        Some(Box::from(&b"snap:b"[..]))
    );
}
