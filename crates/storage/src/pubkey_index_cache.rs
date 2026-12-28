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
//! there, but the PQ upgrade replaces the key at every index: positions are
//! ingested once per [`KeyForm`], and a BLS key's entry stays beside its
//! successor's for the branches and past states that still hold it. Across forks an unfinalized index may differ between branches, and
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
//! key and a 4 byte index) instead of 52, and eight bytes taken from the
//! uniformly distributed part of a compressed point make a collision between
//! two real keys negligible.
//!
//! Entries live in a sorted base (two parallel arrays, binary searched) plus
//! a small ordered set holding entries added since the base was last built.
//! The registry grows by a handful of validators a block at most, so the tail
//! absorbs that growth cheaply; when it reaches [`TAIL_MERGE_THRESHOLD`] it is
//! merged into the base in one linear pass. Both halves keep every index
//! recorded under a key, so equal keys (a prefix collision, or one pubkey at
//! two indices on two forks) are all returned as candidates.

use std::collections::BTreeSet;
use std::sync::{PoisonError, RwLock};

use ethlambda_types::beacon::primitives::BlsPubkey;

/// How many entries the tail holds before it is merged into the sorted base.
///
/// A merge is linear in the whole table, so it must be rare: this many appends
/// is on the order of the validators a mainnet day adds. It is also small
/// enough that the tail's per-entry cost (a B-tree slot, a few times a base
/// entry) stays a rounding error next to the base.
const TAIL_MERGE_THRESHOLD: usize = 8192;

/// Which keys a registry holds: every validator's BLS key, or, from the PQ
/// upgrade, the 48-byte form of every validator's XMSS key. The upgrade swaps
/// one for the other without changing the registry's length, so how much of
/// it is ingested is counted for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyForm {
    Bls,
    Xmss,
}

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
    /// How many registry positions have been ingested, by [`KeyForm`]:
    /// positions `0..covered_len` of some chain's registry, in order.
    covered_len: [usize; 2],
}

impl PubkeyIndexCache {
    /// The table key for `pubkey`: bytes `1..9` as a big-endian integer.
    ///
    /// Byte 0 carries the compressed-point flag bits, which are the same for
    /// nearly every key, so it is skipped; the next eight bytes are uniformly
    /// distributed.
    ///
    /// A PQ registry holds each XMSS key in its 48-byte form, eight zero bytes
    /// then the key (`XMSS_DEPOSIT_PREFIX`), which no compressed BLS key
    /// starts with (its first byte has the top bit set). Those eight bytes
    /// say nothing, so such a key is keyed by its first eight key bytes
    /// instead, bytes `8..16`.
    pub fn key_of(pubkey: &BlsPubkey) -> u64 {
        const XMSS_FORM_PREFIX: usize = 8;
        let start = if pubkey.0[..XMSS_FORM_PREFIX].iter().all(|byte| *byte == 0) {
            XMSS_FORM_PREFIX
        } else {
            1
        };
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&pubkey.0[start..start + 8]);
        u64::from_be_bytes(prefix)
    }

    /// How many positions of a registry of `form` keys have been ingested.
    pub fn covered_len(&self, form: KeyForm) -> usize {
        self.inner.read().unwrap().covered_len[form as usize]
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

    /// The first index recorded under `pubkey`'s key that `accept` takes, in
    /// [`Self::candidates`]' order: one lookup under one read lock, with no
    /// list of candidates built. `accept` is where the caller verifies a
    /// candidate against its own registry, and must not call back into this
    /// cache (see [`Self::with_reader`]).
    pub fn find_candidate(
        &self,
        pubkey: &BlsPubkey,
        accept: impl FnMut(u64) -> bool,
    ) -> Option<u64> {
        self.with_reader(|reader| reader.find_candidate(pubkey, accept))
    }

    /// Runs `read` under one hold of the table's read lock, for looking up a
    /// batch of pubkeys without a lock round trip per pubkey.
    ///
    /// The lock is held for as long as `read` runs, and a write (an ingest,
    /// an [`Self::insert`]) waits for it, so a caller with many pubkeys reads
    /// them in bounded chunks, one call each, rather than holding it across
    /// all of them. `read` must not call back into this cache: a reentrant
    /// read with a writer queued between the two can deadlock.
    pub fn with_reader<R>(&self, read: impl FnOnce(&PubkeyIndexReader<'_>) -> R) -> R {
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        read(&PubkeyIndexReader { inner: &inner })
    }

    /// Records the pubkeys of registry positions `start..start + keys.len()`,
    /// where `keys` are [`Self::key_of`] values in position order, of a
    /// registry of `form` keys.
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
    pub fn extend(&self, form: KeyForm, start: usize, keys: &[u64]) -> bool {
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
        let covered = inner.covered_len[form as usize];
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
        inner.covered_len[form as usize] = end;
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

/// A read-only view of a [`PubkeyIndexCache`], valid for one
/// [`PubkeyIndexCache::with_reader`] call.
pub struct PubkeyIndexReader<'a> {
    inner: &'a Inner,
}

impl PubkeyIndexReader<'_> {
    /// The first index recorded under `pubkey`'s key that `accept` takes,
    /// trying them in [`PubkeyIndexCache::candidates`]' order (the base, by
    /// index, then the tail): the same answer as filtering that list, with
    /// nothing allocated.
    pub fn find_candidate(
        &self,
        pubkey: &BlsPubkey,
        mut accept: impl FnMut(u64) -> bool,
    ) -> Option<u64> {
        let key = PubkeyIndexCache::key_of(pubkey);
        let inner = self.inner;
        let base = inner
            .base_range(key)
            .map(|position| u64::from(inner.indices[position]));
        let tail = inner
            .tail
            .range((key, 0)..=(key, u32::MAX))
            .map(|(_, index)| u64::from(*index));
        base.chain(tail).find(|index| accept(*index))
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

    /// A PQ key in its 48-byte form is keyed by its own bytes, not by the
    /// prefix every such key shares, so two of them land in different
    /// buckets.
    #[test]
    fn a_pq_key_form_is_keyed_past_its_zero_prefix() {
        let form = |byte: u8| {
            let mut key = [0u8; 48];
            key[8..].fill(byte);
            BlsPubkey(key)
        };
        assert_ne!(
            PubkeyIndexCache::key_of(&form(1)),
            PubkeyIndexCache::key_of(&form(2))
        );
        assert_eq!(
            PubkeyIndexCache::key_of(&form(1)),
            u64::from_be_bytes([1; 8])
        );
        let mut bls = [0u8; 48];
        bls[0] = 0x80;
        bls[1..9].copy_from_slice(&[7; 8]);
        assert_eq!(
            PubkeyIndexCache::key_of(&BlsPubkey(bls)),
            u64::from_be_bytes([7; 8])
        );
    }
    use super::*;

    fn pubkey(seed: u64) -> BlsPubkey {
        let mut bytes = [0u8; 48];
        bytes[0] = 0x80;
        bytes[1..9].copy_from_slice(&seed.to_be_bytes());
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

    /// The PQ upgrade swaps every key and leaves the registry's length alone:
    /// its keys are ingested although the BLS ones cover every position, and
    /// both answer.
    #[test]
    fn a_registry_of_the_other_key_form_is_ingested_from_its_start() {
        let cache = PubkeyIndexCache::default();
        assert!(cache.extend(KeyForm::Bls, 0, &keys(0..5)));
        assert_eq!(cache.covered_len(KeyForm::Xmss), 0);
        assert!(cache.extend(KeyForm::Xmss, 0, &keys(10..15)));
        assert_eq!(cache.covered_len(KeyForm::Xmss), 5);
        assert_eq!(cache.covered_len(KeyForm::Bls), 5);
        assert_eq!(cache.candidates(&pubkey(12)), vec![2]);
        assert_eq!(cache.candidates(&pubkey(2)), vec![2]);
    }

    #[test]
    fn a_small_extend_is_served_from_the_tail() {
        let cache = PubkeyIndexCache::default();
        assert!(cache.extend(KeyForm::Bls, 0, &keys(10..20)));
        assert_eq!(cache.covered_len(KeyForm::Bls), 10);
        assert_eq!(cache.candidates(&pubkey(13)), vec![3]);
        assert!(cache.candidates(&pubkey(99)).is_empty());
    }

    #[test]
    fn a_bulk_extend_and_a_later_tail_both_resolve() {
        let cache = PubkeyIndexCache::default();
        let bulk = TAIL_MERGE_THRESHOLD as u64 * 2;
        assert!(cache.extend(KeyForm::Bls, 0, &keys(1..bulk + 1)));
        assert!(cache.extend(KeyForm::Bls, bulk as usize, &keys(bulk + 1..bulk + 4)));
        assert_eq!(cache.covered_len(KeyForm::Bls), bulk as usize + 3);
        assert_eq!(cache.candidates(&pubkey(1)), vec![0]);
        assert_eq!(cache.candidates(&pubkey(bulk)), vec![bulk - 1]);
        assert_eq!(cache.candidates(&pubkey(bulk + 2)), vec![bulk + 1]);
    }

    #[test]
    fn a_tail_reaching_the_threshold_merges_into_the_base() {
        let cache = PubkeyIndexCache::default();
        let step = TAIL_MERGE_THRESHOLD as u64 - 1;
        assert!(cache.extend(KeyForm::Bls, 0, &keys(0..step)));
        assert_eq!(cache.inner.read().unwrap().keys.len(), 0);
        assert!(cache.extend(KeyForm::Bls, step as usize, &keys(step..step + 5)));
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
        assert!(cache.extend(KeyForm::Bls, 0, &keys(0..5)));
        // A second caller that scanned the same tail.
        assert!(cache.extend(KeyForm::Bls, 3, &keys(3..8)));
        assert_eq!(cache.covered_len(KeyForm::Bls), 8);
        assert_eq!(cache.candidates(&pubkey(4)), vec![4]);
        assert!(!cache.extend(KeyForm::Bls, 20, &keys(20..22)));
        assert_eq!(cache.covered_len(KeyForm::Bls), 8);
    }

    #[test]
    fn a_racing_bulk_extend_skips_what_was_ingested_first() {
        let cache = PubkeyIndexCache::default();
        let bulk = TAIL_MERGE_THRESHOLD as u64 * 2;
        assert!(cache.extend(KeyForm::Bls, 0, &keys(0..10)));
        // A caller that read `covered_len == 0` and scanned the whole registry.
        assert!(cache.extend(KeyForm::Bls, 0, &keys(0..bulk)));
        assert_eq!(cache.covered_len(KeyForm::Bls), bulk as usize);
        assert_eq!(cache.candidates(&pubkey(4)), vec![4]);
        assert_eq!(cache.candidates(&pubkey(bulk - 1)), vec![bulk - 1]);
    }

    #[test]
    fn equal_keys_return_every_candidate_in_index_order() {
        let cache = PubkeyIndexCache::default();
        let bulk = TAIL_MERGE_THRESHOLD as u64;
        let mut all = keys(100..100 + bulk);
        all[7] = all[2];
        assert!(cache.extend(KeyForm::Bls, 0, &all));
        assert_eq!(cache.candidates(&pubkey(102)), vec![2, 7]);
    }

    #[test]
    fn equal_keys_in_the_tail_are_all_kept() {
        let cache = PubkeyIndexCache::default();
        let mut few = keys(100..110);
        few[7] = few[2];
        assert!(cache.extend(KeyForm::Bls, 0, &few));
        assert_eq!(cache.candidates(&pubkey(102)), vec![2, 7]);
    }

    #[test]
    fn an_inserted_index_becomes_a_candidate_without_covering_a_position() {
        let cache = PubkeyIndexCache::default();
        assert!(cache.extend(KeyForm::Bls, 0, &keys(0..5)));
        // A scan elsewhere found pubkey 3 at index 9 (another fork's layout).
        cache.insert(&pubkey(3), 9);
        assert_eq!(cache.covered_len(KeyForm::Bls), 5);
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
        assert!(cache.extend(KeyForm::Bls, 0, &keys(0..bulk)));
        cache.insert(&pubkey(5), 5);
        assert!(cache.inner.read().unwrap().tail.is_empty());
        assert_eq!(cache.candidates(&pubkey(5)), vec![5]);
    }

    /// `find_candidate` answers what filtering `candidates` answers, base
    /// and tail alike, equal keys included: the first index the predicate
    /// takes, or none.
    #[test]
    fn find_candidate_agrees_with_filtering_the_candidates() {
        let cache = PubkeyIndexCache::default();
        let bulk = TAIL_MERGE_THRESHOLD as u64;
        let mut all = keys(0..bulk);
        all[9] = all[4];
        assert!(cache.extend(KeyForm::Bls, 0, &all));
        // A tail entry under a key the base holds, and one in the tail alone.
        cache.insert(&pubkey(4), bulk + 7);
        assert!(cache.extend(KeyForm::Bls, bulk as usize, &keys(bulk..bulk + 3)));

        let predicates: [&dyn Fn(u64) -> bool; 4] = [
            &|_| true,
            &|index| index != 4,
            &|index| index > bulk,
            &|_| false,
        ];
        for seed in [0, 4, 5, bulk + 1, bulk + 99] {
            let pubkey = pubkey(seed);
            for accept in predicates {
                let expected = cache
                    .candidates(&pubkey)
                    .into_iter()
                    .find(|index| accept(*index));
                assert_eq!(
                    cache.find_candidate(&pubkey, accept),
                    expected,
                    "seed {seed}"
                );
                let batched = cache.with_reader(|reader| reader.find_candidate(&pubkey, accept));
                assert_eq!(batched, expected, "seed {seed}, batched");
            }
        }
        assert_eq!(cache.find_candidate(&pubkey(4), |_| true), Some(4));
        assert_eq!(
            cache.find_candidate(&pubkey(4), |index| index > 4),
            Some(9),
            "the colliding key's second base entry"
        );
        assert_eq!(
            cache.find_candidate(&pubkey(4), |index| index > 9),
            Some(bulk + 7),
            "then the tail"
        );
    }

    /// One reader answers a whole batch of pubkeys, each as a lookup of its
    /// own would.
    #[test]
    fn one_reader_answers_a_batch_as_single_lookups_do() {
        let cache = PubkeyIndexCache::default();
        assert!(cache.extend(KeyForm::Bls, 0, &keys(100..140)));
        let seeds: Vec<u64> = (90..150).collect();
        let batched: Vec<Option<u64>> = cache.with_reader(|reader| {
            seeds
                .iter()
                .map(|seed| reader.find_candidate(&pubkey(*seed), |_| true))
                .collect()
        });
        let single: Vec<Option<u64>> = seeds
            .iter()
            .map(|seed| cache.candidates(&pubkey(*seed)).first().copied())
            .collect();
        assert_eq!(batched, single);
        assert_eq!(batched.iter().flatten().count(), 40);
    }

    #[test]
    fn the_base_costs_twelve_bytes_an_entry() {
        let cache = PubkeyIndexCache::default();
        let count = TAIL_MERGE_THRESHOLD as u64 * 4;
        assert!(cache.extend(KeyForm::Bls, 0, &keys(0..count)));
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
        cache.extend(KeyForm::Bls, 0, &keys);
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
