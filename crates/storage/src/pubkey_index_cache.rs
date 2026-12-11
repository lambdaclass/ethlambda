//! The pubkey to validator-index cache: a compact table answering "which
//! registry position holds this pubkey?" without walking the registry.
//!
//! A sibling of [`crate::active_balance_cache::ActiveBalanceCache`], held by
//! the `Store` for the same reasons (one table shared by the chain actor's
//! state transition, block production, and anything else holding a `Store`
//! clone). A caller with no `Store` of its own (a spec runner, a unit test, the
//! era replay) holds a fresh [`PubkeyIndexCache::default`] for as long as that
//! work lasts.
//!
//! This module knows nothing about a `BeaconState`. It stores positions it is
//! told about and answers *candidates*; the consensus logic that feeds it a
//! state's registry and verifies a candidate against that state lives in
//! `ethlambda-state-transition`'s `beacon::helpers::accessors`, in the
//! `PubkeyIndexCacheExt` trait this type implements there.
//!
//! # Why a candidate, not an answer
//!
//! The table is process-wide, so it is fed by whichever state asked first. The
//! registry is append-only along one chain, so a pubkey's index never changes
//! there; across forks an unfinalized index may differ between branches, and
//! two keys can share a [`PubkeyIndexCache::key_of`] prefix. Both only ever
//! make a candidate wrong, never make a right one disappear, so the caller
//! checks every candidate against its own state and falls back to a scan when
//! none passes. A missing or wrong entry is a slower lookup, never a wrong
//! validator, and the index a fallback scan finds is recorded
//! ([`PubkeyIndexCache::insert`]), so it costs one scan, not one per lookup.
//!
//! # Layout
//!
//! A pubkey is keyed by eight bytes of itself ([`PubkeyIndexCache::key_of`]),
//! not all 48: that is 12 bytes per validator in the sorted base (an 8 byte
//! key and a 4 byte index) instead of 52, and eight bytes taken from where
//! both a compressed BLS point and a PQ key's request form are uniformly
//! distributed make a collision between two real keys negligible.
//!
//! Entries live in a sorted base (two parallel arrays, binary searched) plus
//! a small ordered set holding entries added since the base was last built.
//! The registry grows by a handful of validators a block at most, so the tail
//! absorbs that growth cheaply; when it reaches [`TAIL_MERGE_THRESHOLD`] it is
//! merged into the base in one linear pass. Both halves keep every index
//! recorded under a key, so equal keys (a prefix collision, or one pubkey at
//! two indices on two forks) are all returned as candidates.

use std::collections::BTreeSet;
use std::sync::RwLock;

use ethlambda_types::beacon::primitives::BlsPubkey;

/// How many entries the tail holds before it is merged into the sorted base.
///
/// A merge is linear in the whole table, so it must be rare: this many appends
/// is on the order of the validators a mainnet day adds. It is also small
/// enough that the tail's per-entry cost (a B-tree slot, a few times a base
/// entry) stays a rounding error next to the base.
const TAIL_MERGE_THRESHOLD: usize = 8192;

/// Pubkey-prefix to validator-index table. See the module documentation.
///
/// Internally synchronized, so every method takes `&self`. Nothing slow runs
/// under the write lock except a merge: callers collect a state's keys into a
/// buffer first, and [`Self::extend`] builds and sorts its batch before taking
/// the lock. What it holds the lock for is the splice: a tail insert per
/// appended position, or one linear merge into the base, which happens on the
/// first (bulk) ingest and once every [`TAIL_MERGE_THRESHOLD`] entries after.
#[derive(Debug, Default)]
pub struct PubkeyIndexCache {
    inner: RwLock<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Sorted ascending by `(key, index)`; `indices[i]` belongs to `keys[i]`.
    keys: Vec<u64>,
    indices: Vec<u32>,
    /// `(key, index)` entries added since the base was built: appended
    /// registry positions, and indices a fallback scan found. Ordered, so a
    /// key's entries are one range and a merge needs no sort.
    tail: BTreeSet<(u64, u32)>,
    /// How many registry positions have been ingested: positions
    /// `0..covered_len` of some chain's registry, in order.
    covered_len: usize,
}

impl PubkeyIndexCache {
    /// The table key for `pubkey`: bytes `16..24` as a big-endian integer.
    ///
    /// Uniformly distributed in both kinds of key a registry holds. A BLS key
    /// is a compressed point, whose byte 0 carries flag bits that are the same
    /// for nearly every key; bytes `16..24` lie inside its x-coordinate. A PQ
    /// validator's XMSS key is held in its 48-byte request form, 16 zero bytes
    /// then the 32-byte key (`XmssPubkey::to_request_key`), so its bytes
    /// `0..16` are zero and its bytes `16..24` are the first eight of its tree
    /// root, a Keccak output. Keyed on any of the first sixteen bytes, every
    /// PQ validator would share one key, and each lookup would take every
    /// index the table holds as a candidate, checked one by one against the
    /// caller's registry.
    pub fn key_of(pubkey: &BlsPubkey) -> u64 {
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&pubkey.0[16..24]);
        u64::from_be_bytes(prefix)
    }

    /// How many registry positions have been ingested.
    pub fn covered_len(&self) -> usize {
        self.inner.read().unwrap().covered_len
    }

    /// The indices recorded under `pubkey`'s key: usually one, empty for a
    /// pubkey the table has never seen. Each must be verified against the
    /// caller's own registry.
    pub fn candidates(&self, pubkey: &BlsPubkey) -> Vec<u64> {
        let key = Self::key_of(pubkey);
        let inner = self.inner.read().unwrap();
        let mut found: Vec<u64> = inner
            .base_range(key)
            .map(|position| u64::from(inner.indices[position]))
            .collect();
        found.extend(
            inner
                .tail
                .range((key, 0)..=(key, u32::MAX))
                .map(|(_, index)| u64::from(*index)),
        );
        found
    }

    /// Records the pubkeys of registry positions `start..start + keys.len()`,
    /// where `keys` are [`Self::key_of`] values in position order.
    ///
    /// Positions already covered are skipped, so two callers that both saw the
    /// table short and both scanned the same tail do not double-insert. A
    /// `start` past `covered_len` would leave a gap that nothing could later
    /// fill in order, so it is refused (returns `false`); callers pass the
    /// `covered_len` they read, which only grows.
    ///
    /// A position whose index does not fit the table's `u32` is counted as
    /// covered but not stored: such a lookup finds no candidate and takes the
    /// caller's scan, which is correct and unreachable in practice.
    pub fn extend(&self, start: usize, keys: &[u64]) -> bool {
        // Every position follows from `start`, so the batch is built, and a
        // bulk one sorted, before the lock is taken: the first ingest of a
        // whole registry sorts millions of entries, which no reader should
        // wait on.
        let mut batch: Vec<(u64, u32)> = keys
            .iter()
            .enumerate()
            .filter_map(|(offset, key)| {
                u32::try_from(start + offset)
                    .ok()
                    .map(|index| (*key, index))
            })
            .collect();
        let bulk = batch.len() >= TAIL_MERGE_THRESHOLD;
        if bulk {
            // Sorting directly beats funnelling millions of entries through
            // the tail.
            batch.sort_unstable();
        }

        let mut inner = self.inner.write().unwrap();
        let covered = inner.covered_len;
        if start > covered {
            return false;
        }
        let end = start + keys.len();
        if end <= covered {
            return true;
        }
        if covered > start {
            // A racing caller ingested part of this range first.
            batch.retain(|(_, index)| *index as usize >= covered);
        }
        if bulk {
            inner.merge(batch);
        } else {
            inner.tail.extend(batch);
            inner.merge_tail_if_full();
        }
        inner.covered_len = end;
        true
    }

    /// Records that `pubkey` sits at `index`, as a scan of some registry
    /// found: a candidate like any other, verified by whoever asks next.
    ///
    /// For the lookups the table could not answer from what it ingested: a
    /// second key under a shared prefix, or a position the table took in from
    /// another fork's registry. Without this such a pubkey would cost a scan on
    /// every lookup for as long as the process runs, since ingestion only ever
    /// appends positions past `covered_len`. Recording an entry already held is
    /// a no-op; an index past `u32` is not stored, as in [`Self::extend`].
    pub fn insert(&self, pubkey: &BlsPubkey, index: u64) {
        let Ok(index) = u32::try_from(index) else {
            return;
        };
        let key = Self::key_of(pubkey);
        let mut inner = self.inner.write().unwrap();
        let in_base = inner
            .base_range(key)
            .any(|position| inner.indices[position] == index);
        if !in_base && inner.tail.insert((key, index)) {
            inner.merge_tail_if_full();
        }
    }
}

impl Inner {
    /// Positions in the base whose key is `key`.
    fn base_range(&self, key: u64) -> std::ops::Range<usize> {
        let start = self.keys.partition_point(|candidate| *candidate < key);
        let end = start + self.keys[start..].partition_point(|candidate| *candidate == key);
        start..end
    }

    /// Merges the tail into the base once it holds [`TAIL_MERGE_THRESHOLD`]
    /// entries.
    fn merge_tail_if_full(&mut self) {
        if self.tail.len() >= TAIL_MERGE_THRESHOLD {
            let batch: Vec<(u64, u32)> = std::mem::take(&mut self.tail).into_iter().collect();
            self.merge(batch);
        }
    }

    /// Merges `batch`, sorted ascending, into the sorted base in one linear
    /// pass, ordering ties by index so the earlier registry position is
    /// returned first.
    fn merge(&mut self, batch: Vec<(u64, u32)>) {
        debug_assert!(batch.is_sorted());
        let total = self.keys.len() + batch.len();
        let mut keys = Vec::with_capacity(total);
        let mut indices = Vec::with_capacity(total);
        let (mut base, mut fresh) = (0, 0);
        while base < self.keys.len() || fresh < batch.len() {
            let take_base = fresh == batch.len()
                || (base < self.keys.len()
                    && (self.keys[base], self.indices[base]) <= batch[fresh]);
            if take_base {
                keys.push(self.keys[base]);
                indices.push(self.indices[base]);
                base += 1;
            } else {
                keys.push(batch[fresh].0);
                indices.push(batch[fresh].1);
                fresh += 1;
            }
        }
        self.keys = keys;
        self.indices = indices;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::primitives::XmssPubkey;

    /// A BLS-shaped key (compressed-point flag in byte 0) whose
    /// [`PubkeyIndexCache::key_of`] is `seed`.
    fn pubkey(seed: u64) -> BlsPubkey {
        let mut bytes = [0u8; 48];
        bytes[0] = 0x80;
        bytes[16..24].copy_from_slice(&seed.to_be_bytes());
        BlsPubkey(bytes)
    }

    fn keys(seeds: std::ops::Range<u64>) -> Vec<u64> {
        seeds
            .map(|seed| PubkeyIndexCache::key_of(&pubkey(seed)))
            .collect()
    }

    /// Heap bytes held by the sorted base: the capacity of its two arrays.
    fn base_bytes(cache: &PubkeyIndexCache) -> usize {
        let inner = cache.inner.read().unwrap();
        inner.keys.capacity() * size_of::<u64>() + inner.indices.capacity() * size_of::<u32>()
    }

    #[test]
    fn a_small_extend_is_served_from_the_tail() {
        let cache = PubkeyIndexCache::default();
        assert!(cache.extend(0, &keys(10..20)));
        assert_eq!(cache.covered_len(), 10);
        assert_eq!(cache.candidates(&pubkey(13)), vec![3]);
        assert!(cache.candidates(&pubkey(99)).is_empty());
    }

    #[test]
    fn a_bulk_extend_and_a_later_tail_both_resolve() {
        let cache = PubkeyIndexCache::default();
        let bulk = TAIL_MERGE_THRESHOLD as u64 * 2;
        assert!(cache.extend(0, &keys(1..bulk + 1)));
        assert!(cache.extend(bulk as usize, &keys(bulk + 1..bulk + 4)));
        assert_eq!(cache.covered_len(), bulk as usize + 3);
        assert_eq!(cache.candidates(&pubkey(1)), vec![0]);
        assert_eq!(cache.candidates(&pubkey(bulk)), vec![bulk - 1]);
        assert_eq!(cache.candidates(&pubkey(bulk + 2)), vec![bulk + 1]);
    }

    #[test]
    fn a_tail_reaching_the_threshold_merges_into_the_base() {
        let cache = PubkeyIndexCache::default();
        let step = TAIL_MERGE_THRESHOLD as u64 - 1;
        assert!(cache.extend(0, &keys(0..step)));
        assert_eq!(cache.inner.read().unwrap().keys.len(), 0);
        assert!(cache.extend(step as usize, &keys(step..step + 5)));
        {
            let inner = cache.inner.read().unwrap();
            assert_eq!(inner.keys.len(), step as usize + 5);
            assert!(inner.tail.is_empty());
            assert!(inner.keys.is_sorted());
        }
        assert_eq!(cache.candidates(&pubkey(step + 4)), vec![step + 4]);
    }

    #[test]
    fn already_covered_positions_are_skipped_and_gaps_refused() {
        let cache = PubkeyIndexCache::default();
        assert!(cache.extend(0, &keys(0..5)));
        // A second caller that scanned the same tail.
        assert!(cache.extend(3, &keys(3..8)));
        assert_eq!(cache.covered_len(), 8);
        assert_eq!(cache.candidates(&pubkey(4)), vec![4]);
        assert!(!cache.extend(20, &keys(20..22)));
        assert_eq!(cache.covered_len(), 8);
    }

    #[test]
    fn a_racing_bulk_extend_skips_what_was_ingested_first() {
        let cache = PubkeyIndexCache::default();
        let bulk = TAIL_MERGE_THRESHOLD as u64 * 2;
        assert!(cache.extend(0, &keys(0..10)));
        // A caller that read `covered_len == 0` and scanned the whole registry.
        assert!(cache.extend(0, &keys(0..bulk)));
        assert_eq!(cache.covered_len(), bulk as usize);
        assert_eq!(cache.candidates(&pubkey(4)), vec![4]);
        assert_eq!(cache.candidates(&pubkey(bulk - 1)), vec![bulk - 1]);
    }

    #[test]
    fn equal_keys_return_every_candidate_in_index_order() {
        let cache = PubkeyIndexCache::default();
        let bulk = TAIL_MERGE_THRESHOLD as u64;
        let mut all = keys(100..100 + bulk);
        all[7] = all[2];
        assert!(cache.extend(0, &all));
        assert_eq!(cache.candidates(&pubkey(102)), vec![2, 7]);
    }

    #[test]
    fn equal_keys_in_the_tail_are_all_kept() {
        let cache = PubkeyIndexCache::default();
        let mut few = keys(100..110);
        few[7] = few[2];
        assert!(cache.extend(0, &few));
        assert_eq!(cache.candidates(&pubkey(102)), vec![2, 7]);
    }

    #[test]
    fn an_inserted_index_becomes_a_candidate_without_covering_a_position() {
        let cache = PubkeyIndexCache::default();
        assert!(cache.extend(0, &keys(0..5)));
        // A scan elsewhere found pubkey 3 at index 9 (another fork's layout).
        cache.insert(&pubkey(3), 9);
        assert_eq!(cache.covered_len(), 5);
        assert_eq!(cache.candidates(&pubkey(3)), vec![3, 9]);
        // Recording it again, or recording what the base holds, adds nothing.
        cache.insert(&pubkey(3), 9);
        cache.insert(&pubkey(3), 3);
        assert_eq!(cache.candidates(&pubkey(3)), vec![3, 9]);
    }

    #[test]
    fn an_insert_matching_the_base_is_not_duplicated() {
        let cache = PubkeyIndexCache::default();
        let bulk = TAIL_MERGE_THRESHOLD as u64;
        assert!(cache.extend(0, &keys(0..bulk)));
        cache.insert(&pubkey(5), 5);
        assert!(cache.inner.read().unwrap().tail.is_empty());
        assert_eq!(cache.candidates(&pubkey(5)), vec![5]);
    }

    /// `count` distinct PQ validators' keys in the 48-byte request form a PQ
    /// registry holds them in: 16 zero bytes, then a 32-byte XMSS key whose
    /// bytes are splitmix64 outputs, so its first eight differ per key.
    fn pq_request_keys(count: u64) -> Vec<BlsPubkey> {
        let splitmix = |seed: u64| {
            let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        (0..count)
            .map(|index| {
                let mut xmss = [0u8; 32];
                for (word, chunk) in xmss.chunks_exact_mut(8).enumerate() {
                    chunk.copy_from_slice(&splitmix(index * 4 + word as u64).to_be_bytes());
                }
                XmssPubkey(xmss).to_request_key()
            })
            .collect()
    }

    /// The reason the key is not taken from the front of a pubkey: a PQ
    /// request key's first sixteen bytes are zero, so under bytes `1..9`
    /// every PQ validator shared key 0, and each lookup took every index the
    /// table held as a candidate. Bytes `16..24` are its XMSS key's own, and
    /// tell the keys apart.
    #[test]
    fn pq_request_form_keys_are_told_apart() {
        let pubkeys = pq_request_keys(256);
        assert!(
            pubkeys.iter().all(|pubkey| pubkey.0[..16] == [0u8; 16]),
            "the request form leads with sixteen zero bytes"
        );
        let distinct: BTreeSet<u64> = pubkeys.iter().map(PubkeyIndexCache::key_of).collect();
        assert_eq!(distinct.len(), pubkeys.len());
    }

    /// Each PQ validator resolves to its own index alone, from the tail and
    /// from the base, rather than to every index the table holds.
    #[test]
    fn a_pq_request_key_has_one_candidate() {
        for count in [64, TAIL_MERGE_THRESHOLD as u64 * 2] {
            let pubkeys = pq_request_keys(count);
            let keys: Vec<u64> = pubkeys.iter().map(PubkeyIndexCache::key_of).collect();
            let cache = PubkeyIndexCache::default();
            assert!(cache.extend(0, &keys));
            for index in [0, 1, count / 2, count - 1] {
                let pubkey = &pubkeys[index as usize];
                assert_eq!(
                    cache.candidates(pubkey),
                    vec![index],
                    "{count} keys, index {index}"
                );
            }
            let absent = &pq_request_keys(count + 1)[count as usize];
            assert!(cache.candidates(absent).is_empty());
        }
    }

    #[test]
    fn the_base_costs_twelve_bytes_an_entry() {
        let cache = PubkeyIndexCache::default();
        let count = TAIL_MERGE_THRESHOLD as u64 * 4;
        assert!(cache.extend(0, &keys(0..count)));
        assert_eq!(base_bytes(&cache), count as usize * 12);
    }

    /// Sizing check for a mainnet-scale registry; prints, asserts nothing
    /// about time. Run with `-- --ignored --nocapture`.
    #[test]
    #[ignore = "measurement, not a check"]
    fn a_mainnet_scale_ingest_measured() {
        const COUNT: u64 = 2_400_000;
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let keys: Vec<u64> = (0..COUNT)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                state
            })
            .collect();
        let cache = PubkeyIndexCache::default();
        let started = std::time::Instant::now();
        cache.extend(0, &keys);
        let ingest = started.elapsed();
        let started = std::time::Instant::now();
        let hits = (0..COUNT as usize)
            .step_by(1000)
            .filter(|position| {
                let key = keys[*position];
                let inner = cache.inner.read().unwrap();
                inner.keys.binary_search(&key).is_ok()
            })
            .count();
        println!(
            "ingest {COUNT} keys: {ingest:?}; {hits} lookups: {:?}; base {} bytes",
            started.elapsed(),
            base_bytes(&cache)
        );
    }
}
