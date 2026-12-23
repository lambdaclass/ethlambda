//! Hashing a whole merkle layer per call.
//!
//! Every inner node of an SSZ tree is `SHA-256(left || right)`, and the pairs
//! of one layer are independent of each other. Every fold in this crate goes
//! through this module, which hands libssz a layer at a time
//! ([`Sha256Hasher::hash_layer`]) rather than a pair: with the CPU's SHA-256
//! instructions, its kernel interleaves up to four pairs, so the processor
//! works on one while it waits for the others. Without them it falls back to
//! the `sha2` crate, one pair at a time.

use libssz_merkle::{Sha2Hasher, Sha256Hasher, ZERO_HASHES};

use crate::Hash256;

/// Hashes every adjacent pair of `input` (`SHA-256(input[2i] || input[2i + 1])`)
/// into `output[i]`.
///
/// # Panics
///
/// If `input.len() != 2 * output.len()`.
pub(crate) fn hash_pairs_into(input: &[Hash256], output: &mut [Hash256]) {
    assert_eq!(input.len(), 2 * output.len(), "a pair per output");
    #[cfg(test)]
    if tests::LEGACY.load(std::sync::atomic::Ordering::Relaxed) {
        // One `Digest` per pair, kept under test so the benchmark can time it
        // against a layer per call in one process.
        for (pair, out) in input.chunks_exact(2).zip(output.iter_mut()) {
            *out = Sha2Hasher.hash(pair.as_flattened());
        }
        return;
    }
    // The zero hash stands in for a missing last node, which pairs never have.
    Sha2Hasher.hash_layer(input, output, &ZERO_HASHES[0]);
}

/// `SHA-256(left || right)`.
pub(crate) fn hash_pair(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut out = [[0u8; 32]];
    hash_pairs_into(&[*left, *right], &mut out);
    out[0]
}

/// Folds `layer` one level up in place: node `i` of the result is the hash of
/// nodes `2i` and `2i + 1`, and a last odd node is paired with `zero`, the root
/// of an empty subtree of its own height. The layer ends up
/// `layer.len().div_ceil(2)` long.
pub(crate) fn hash_layer(layer: &mut Vec<Hash256>, zero: &Hash256) {
    #[cfg(test)]
    if tests::LEGACY.load(std::sync::atomic::Ordering::Relaxed) {
        if layer.len() % 2 == 1 {
            layer.push(*zero);
        }
        let mut parents = vec![[0u8; 32]; layer.len() / 2];
        hash_pairs_into(layer, &mut parents);
        *layer = parents;
        return;
    }
    let parents = layer.len().div_ceil(2);
    Sha2Hasher.hash_layer_in_place(layer, zero);
    layer.truncate(parents);
}

/// The merkle root of `chunks` padded with zero chunks to `limit` leaves.
///
/// The same function as `libssz_merkle::merkleize(&Sha2Hasher, chunks,
/// Some(limit))`, with each level hashed as a batch. Padding is virtual: a
/// subtree wholly beyond `chunks` is read from [`ZERO_HASHES`].
///
/// # Panics
///
/// If `chunks.len() > limit`, which callers rule out by construction.
pub(crate) fn merkleize(chunks: &[Hash256], limit: usize) -> Hash256 {
    assert!(chunks.len() <= limit, "chunk count exceeds the limit");
    let depth = limit.next_power_of_two().trailing_zeros() as usize;
    if chunks.is_empty() {
        return ZERO_HASHES[depth];
    }
    let real_depth = chunks.len().next_power_of_two().trailing_zeros() as usize;
    let mut layer = chunks.to_vec();
    for zero in &ZERO_HASHES[..real_depth] {
        hash_layer(&mut layer, zero);
    }
    let mut root = layer[0];
    for zero in &ZERO_HASHES[real_depth..depth] {
        root = hash_pair(&root, zero);
    }
    root
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
    use libssz_merkle::merkleize as libssz_merkleize;
    use proptest::prelude::*;

    use crate::List;

    /// Routes [`hash_pairs_into`] through the per-pair `Digest` path.
    pub(super) static LEGACY: AtomicBool = AtomicBool::new(false);

    use super::*;

    /// `SHA-256(left || right)` through the `sha2` crate, none of it through
    /// the kernel under test.
    fn digest(left: &Hash256, right: &Hash256) -> Hash256 {
        Sha2Hasher.hash([*left, *right].as_flattened())
    }

    fn nodes(seed: u64, n: usize) -> Vec<Hash256> {
        let mut state = seed | 1;
        (0..n)
            .map(|_| {
                let mut node = [0u8; 32];
                for byte in &mut node {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *byte = (state >> 24) as u8;
                }
                node
            })
            .collect()
    }

    #[test]
    fn batched_pairs_match_the_plain_digest() {
        // Every remainder of the kernel's four, two and one pairs, then larger.
        for pairs in (0usize..=9).chain([255, 256, 257, 1000, 5000]) {
            let input = nodes(pairs as u64 + 1, 2 * pairs);
            let mut out = vec![[0u8; 32]; pairs];
            hash_pairs_into(&input, &mut out);
            for (i, got) in out.iter().enumerate() {
                let want = digest(&input[2 * i], &input[2 * i + 1]);
                assert_eq!(*got, want, "pairs {pairs}, pair {i}");
            }
        }
    }

    #[test]
    fn hash_layer_matches_the_plain_digest_for_odd_and_even_layers() {
        let zero = [0xab; 32];
        for len in [0usize, 1, 2, 3, 4, 5, 511, 512, 513, 4097] {
            let mut layer = nodes(len as u64 + 9, len);
            let want: Vec<Hash256> = layer
                .chunks(2)
                .map(|p| digest(&p[0], p.get(1).unwrap_or(&zero)))
                .collect();
            hash_layer(&mut layer, &zero);
            assert_eq!(layer, want, "len {len}");
        }
    }

    proptest! {
        #[test]
        fn merkleize_matches_libssz(len in 0usize..300, extra in 0u32..4, seed in any::<u64>()) {
            let chunks = nodes(seed, len);
            let limit = (len.max(1)).next_power_of_two() << extra;
            prop_assert_eq!(
                merkleize(&chunks, limit),
                libssz_merkleize(&Sha2Hasher, &chunks, Some(limit))
            );
        }
    }

    /// The edges the proptest above does not reach: a limit that is not a
    /// power of two (both sides round it up), a limit equal to the chunk
    /// count, a limit of zero, and the registry's `1 << 40`, whose virtual
    /// padding is a 40-level tail of zero hashes.
    #[test]
    fn merkleize_matches_libssz_at_edge_limits() {
        for len in [0usize, 1, 2, 3, 4, 5, 255, 256, 257, 511, 512, 513, 1025] {
            let chunks = nodes(len as u64 + 17, len);
            let pow2 = len.max(1).next_power_of_two();
            for limit in [len, len + 1, pow2, pow2 + pow2 / 2 + 1, 1 << 40] {
                assert_eq!(
                    merkleize(&chunks, limit),
                    libssz_merkleize(&Sha2Hasher, &chunks, Some(limit)),
                    "len {len}, limit {limit}"
                );
            }
        }
    }

    /// Validator-sized composite: public key, credentials and four more words.
    #[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
    struct Validator {
        pubkey: [u8; 48],
        credentials: [u8; 32],
        balance: u64,
        slashed: bool,
        activation: u64,
        exit: u64,
        withdrawable: u64,
        effective: u64,
    }

    /// Runs `hash` on a fresh `setup()` value on each path and prints the
    /// median times of the hashing alone (setup is not timed). The two paths
    /// alternate so drift in machine load reaches both.
    fn report<S>(name: &str, setup: impl Fn() -> S, hash: impl Fn(S) -> Hash256) {
        LEGACY.store(true, Ordering::Relaxed);
        let old_root = hash(setup());
        LEGACY.store(false, Ordering::Relaxed);
        assert_eq!(old_root, hash(setup()), "{name}: roots differ");
        let reps = 9;
        let (mut old, mut new) = (Vec::new(), Vec::new());
        for _ in 0..reps {
            for legacy in [true, false] {
                let input = setup();
                LEGACY.store(legacy, Ordering::Relaxed);
                let start = Instant::now();
                std::hint::black_box(hash(input));
                let us = start.elapsed().as_secs_f64() * 1e6;
                LEGACY.store(false, Ordering::Relaxed);
                if legacy { old.push(us) } else { new.push(us) }
            }
        }
        old.sort_by(f64::total_cmp);
        new.sort_by(f64::total_cmp);
        let (old, new) = (old[reps / 2], new[reps / 2]);
        println!(
            "{name:<34} old {old:>10.0} us  new {new:>10.0} us  old/new {:.3}",
            old / new
        );
    }

    /// `cargo test -p ethlambda-ssz-tree --profile release-fast -- --ignored --nocapture batch_bench`
    #[test]
    #[ignore = "timing benchmark"]
    fn batch_bench() {
        let layer = nodes(7, 1 << 20);
        report(
            "layer fold, 2^20 nodes",
            || layer.clone(),
            |mut l| {
                while l.len() > 1 {
                    hash_layer(&mut l, &[0; 32]);
                }
                l[0]
            },
        );

        let balances: Vec<u64> = (0..1u64 << 20).collect();
        report(
            "List<u64> 2^20 fresh root",
            || List::<u64, { 1 << 40 }>::try_from(balances.clone()).unwrap(),
            |list| libssz_merkle::HashTreeRoot::hash_tree_root(&list, &Sha2Hasher),
        );

        let validators: Vec<Validator> = (0..1u64 << 18)
            .map(|i| Validator {
                pubkey: [i as u8; 48],
                credentials: [(i >> 8) as u8; 32],
                balance: i,
                slashed: false,
                activation: 0,
                exit: u64::MAX,
                withdrawable: u64::MAX,
                effective: 32,
            })
            .collect();
        report(
            "List<Validator> 2^18 fresh root",
            || List::<Validator, { 1 << 40 }>::try_from(validators.clone()).unwrap(),
            |list| libssz_merkle::HashTreeRoot::hash_tree_root(&list, &Sha2Hasher),
        );
    }
}
