//! Hashing many merkle pairs per call.
//!
//! Every inner node of an SSZ tree is `SHA-256(left || right)`, and the pairs
//! of one level are independent of each other. Every hash in this crate goes
//! through [`hash_pairs_into`]: a slice of pairs in, a slice of digests out, so
//! the callers gather a whole level's pairs into one call. It hands them to
//! libssz ([`Sha256Hasher::hash_layer`]), which picks a kernel for the CPU: with
//! SHA-256 instructions it interleaves up to four pairs, so the processor works
//! on one while it waits for the others, and on x86-64 AVX-512 hashes sixteen at
//! once, or AVX2 eight if there are no SHA-256 instructions. Without any of them
//! it falls back to the `sha2` crate, one pair at a time. [`hash_pairs`] splits a
//! large call over rayon.

use libssz_merkle::{Sha2Hasher, Sha256Hasher, ZERO_HASHES};
use rayon::prelude::*;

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

/// At or above this many pairs in one call, [`hash_pairs`] splits them over
/// rayon.
const PARALLEL_PAIRS: usize = 4096;

/// Pairs per rayon task when [`hash_pairs`] splits a call.
const PARALLEL_BLOCK: usize = 1024;

/// [`hash_pairs_into`], split over rayon when there are many pairs.
///
/// # Panics
///
/// If `pairs.len() != 2 * hashes.len()`. Checked here as well as per block:
/// `zip` stops at the shorter side, so a split call could otherwise leave
/// hashes unwritten without any block seeing a mismatch.
pub(crate) fn hash_pairs(pairs: &[Hash256], hashes: &mut [Hash256]) {
    assert_eq!(pairs.len(), 2 * hashes.len(), "a pair per hash");
    if hashes.len() >= PARALLEL_PAIRS && rayon::current_num_threads() > 1 {
        pairs
            .par_chunks(2 * PARALLEL_BLOCK)
            .zip(hashes.par_chunks_mut(PARALLEL_BLOCK))
            .for_each(|(pairs, hashes)| hash_pairs_into(pairs, hashes));
    } else {
        hash_pairs_into(pairs, hashes);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};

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
    fn split_pairs_match_one_call() {
        // Around the threshold for splitting, and around a block's end.
        for pairs in [
            PARALLEL_PAIRS - 1,
            PARALLEL_PAIRS,
            PARALLEL_PAIRS + 1,
            5 * PARALLEL_BLOCK - 1,
            5 * PARALLEL_BLOCK + 1,
            10_000,
        ] {
            let input = nodes(pairs as u64, 2 * pairs);
            let mut whole = vec![[0u8; 32]; pairs];
            hash_pairs_into(&input, &mut whole);
            let mut split = vec![[0u8; 32]; pairs];
            hash_pairs(&input, &mut split);
            assert!(whole == split, "pairs {pairs}");
        }
    }

    #[test]
    #[should_panic(expected = "a pair per hash")]
    fn split_pairs_refuse_a_mismatched_output() {
        // A whole block short: every block that runs is well formed.
        let input = nodes(1, 2 * (PARALLEL_PAIRS + PARALLEL_BLOCK));
        hash_pairs(&input, &mut vec![[0u8; 32]; PARALLEL_PAIRS]);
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

    fn validator(i: u64) -> Validator {
        let word = nodes(i + 1, 2);
        Validator {
            pubkey: word.as_flattened()[..48].try_into().unwrap(),
            credentials: word[1],
            balance: i,
            slashed: i.is_multiple_of(3),
            activation: i / 2,
            exit: u64::MAX,
            withdrawable: u64::MAX - i,
            effective: 32,
        }
    }

    /// A leaf hashes its containers' own trees together. The expected root
    /// comes from each container hashed alone, field by field.
    #[test]
    fn batched_element_roots_match_one_at_a_time() {
        const LIMIT: usize = 1 << 10;
        let per_leaf = 1 << crate::max_leaf_height::<Validator>();
        for len in [
            0,
            1,
            2,
            per_leaf - 1,
            per_leaf,
            per_leaf + 1,
            5 * per_leaf + 3,
        ] {
            let values: Vec<Validator> = (0..len as u64).map(validator).collect();
            let roots: Vec<Hash256> = values
                .iter()
                .map(|v| {
                    let key = digest(&v.pubkey[..32].try_into().unwrap(), &{
                        let mut chunk = [0; 32];
                        chunk[..16].copy_from_slice(&v.pubkey[32..]);
                        chunk
                    });
                    let word = |x: u64| {
                        let mut chunk = [0; 32];
                        chunk[..8].copy_from_slice(&x.to_le_bytes());
                        chunk
                    };
                    let left = digest(
                        &digest(&key, &v.credentials),
                        &digest(&word(v.balance), &word(v.slashed.into())),
                    );
                    let right = digest(
                        &digest(&word(v.activation), &word(v.exit)),
                        &digest(&word(v.withdrawable), &word(v.effective)),
                    );
                    digest(&left, &right)
                })
                .collect();
            let want = libssz_merkle::mix_in_length(
                &Sha2Hasher,
                &libssz_merkle::merkleize(&Sha2Hasher, &roots, Some(LIMIT)),
                len,
            );
            let list = List::<Validator, LIMIT>::try_from(values).unwrap();
            let got = libssz_merkle::HashTreeRoot::hash_tree_root(&list, &Sha2Hasher);
            assert_eq!(got, want, "len {len}");
        }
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
