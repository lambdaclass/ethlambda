//! A leanXMSS key signing from one stored level of its tree, whichever level
//! that is: what ERC-8519's `.xmsscache` holds.
//!
//! leanVM's own key ([`leanvm_lean_xmss::LeanXmssExpandedSecretKey`]) loads
//! level 10 alone, which is 84 MB for a full tree. The ERC's level 13 is
//! 10 MB, and level 10's nodes cannot be had from it without hashing every
//! one-time key again. So the signature is put together here, from the
//! building blocks the scheme exports: the one-time signature as its own
//! `sign` makes it, byte for byte, and the path from the stored level and one
//! subtree rebuilt from the seed. The subtree is kept until a leaf of another
//! one signs, since a key uses its leaves in order.
//!
//! The key's leaves are `0..=last`, with `last` one below a power of two, as
//! the ERC has them. The real nodes of a level, those with such a leaf below
//! them, are then node 0 alone or an even number of nodes from node 0 on. So
//! the only surrogate a path or a parent needs is node 1 of a level whose one
//! real node is node 0, and it is kept beside that node.

use std::sync::{Arc, Mutex, PoisonError};

use leanvm_lean_xmss::internals::{self, Digest, N, PublicParam, V};
use leanvm_lean_xmss::{LOG_LIFETIME, LeanXmssPublicKey};
use rayon::prelude::*;

use super::{
    LeafIndex, LeanXmssError, Message, Seed, Signature, one_time_leaf, one_time_secrets, surrogate,
};
use ethlambda_types::beacon::constants::XMSS_SIGNATURE_SIZE;

/// The levels a cache may store. Below 10 the file is over 160 MB; above 16
/// a new subtree takes seconds of every core before its first signature.
pub const LEVELS: std::ops::RangeInclusive<usize> = 10..=16;

/// Randomizers tried side by side before the least one that fits is taken.
const TRIALS_AT_ONCE: u32 = 1 << 16;

/// Levels `0..=level` of one subtree, the leaves first.
type Subtree = Arc<Vec<Vec<Digest>>>;

pub(super) struct LevelKey {
    seed: Seed,
    sk_prf: internals::SkPrf,
    public_key: LeanXmssPublicKey,
    /// The last leaf of the key, whose first is 0.
    last: LeafIndex,
    /// The stored level's height.
    level: usize,
    /// The tree from the stored level up to the root.
    upper: Vec<Vec<Digest>>,
    /// The subtree the last signature's leaf is in, by its index.
    recent: Mutex<Option<(u32, Subtree)>>,
}

impl Drop for LevelKey {
    fn drop(&mut self) {
        internals::wipe(&mut self.seed);
        internals::wipe(&mut self.sk_prf);
    }
}

impl LevelKey {
    /// The key of `seed` over `0..=last` whose tree has `nodes` at `level`.
    /// They must hash to
    /// `public_key`'s root, and the first and last must be the seed's, as
    /// [`super::SecretKey::from_cache_bytes`] asks of its own cache.
    pub(super) fn load(
        seed: &Seed,
        public_key: LeanXmssPublicKey,
        last: LeafIndex,
        level: usize,
        nodes: Vec<Digest>,
    ) -> Result<Self, LeanXmssError> {
        if !LEVELS.contains(&level)
            || last & last.wrapping_add(1) != 0
            || nodes.len() != (last >> level) as usize + 1
        {
            return Err(LeanXmssError::CacheMismatch);
        }
        let (public_param, sk_prf) = internals::key_values(seed, &(0..=last));
        let mut key = Self {
            seed: *seed,
            sk_prf,
            public_key,
            last,
            level,
            upper: Vec::new(),
            recent: Mutex::new(None),
        };
        if public_param != *internals::pk_public_param(&public_key) {
            return Err(LeanXmssError::CacheMismatch);
        }
        key.upper = key.tree().levels_above(level, 0, LOG_LIFETIME, nodes);
        if key.upper[LOG_LIFETIME - level][0] != *internals::pk_root(&public_key) {
            return Err(LeanXmssError::CacheMismatch);
        }
        // The first one last: it stays cached, and a new key signs in it.
        for index in [last >> level, 0] {
            key.subtree(index)?;
        }
        Ok(key)
    }

    pub(super) fn public_key(&self) -> LeanXmssPublicKey {
        self.public_key
    }

    pub(super) fn leaf_indices(&self) -> std::ops::RangeInclusive<LeafIndex> {
        0..=self.last
    }

    /// Rebuilds and keeps the subtree `leaf_index` is in. Refuses a leaf past
    /// the key's last, which may be in no subtree of it.
    pub(super) fn prepare(&self, leaf_index: LeafIndex) -> Result<(), LeanXmssError> {
        if leaf_index > self.last {
            return Err(LeanXmssError::LeafOutsideKey {
                leaf_index,
                first: 0,
                last: self.last,
            });
        }
        self.subtree(leaf_index >> self.level).map(drop)
    }

    fn tree(&self) -> Tree<'_> {
        Tree {
            seed: &self.seed,
            public_param: internals::pk_public_param(&self.public_key),
            last: self.last,
        }
    }

    /// The signature of `message` at `leaf_index`, the one the scheme's own
    /// `sign` makes. Refuses a leaf whose stored node is not the seed's.
    pub(super) fn sign(
        &self,
        message: &Message,
        leaf_index: LeafIndex,
    ) -> Result<Signature, LeanXmssError> {
        let subtree = self.subtree(leaf_index >> self.level)?;
        let one_time = one_time_signature(
            &self.seed,
            &self.sk_prf,
            &self.public_key,
            message,
            leaf_index,
        );
        let mut bytes = Vec::with_capacity(XMSS_SIGNATURE_SIZE);
        bytes.extend_from_slice(&one_time);
        for height in 0..LOG_LIFETIME {
            let sibling = (leaf_index >> height) ^ 1;
            let node = match height.checked_sub(self.level) {
                None => {
                    let first = (leaf_index >> self.level) << (self.level - height);
                    subtree[height][(sibling - first) as usize]
                }
                Some(above) => self.upper[above][sibling as usize],
            };
            bytes.extend_from_slice(&node);
        }
        Signature::from_bytes(&bytes)
    }

    /// The subtree under node `index` of the stored level, rebuilt from the
    /// seed and held to that node.
    fn subtree(&self, index: u32) -> Result<Subtree, LeanXmssError> {
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((held, subtree)) = &*recent
            && *held == index
        {
            return Ok(subtree.clone());
        }
        let subtree = self.tree().subtree(self.level, index);
        if subtree[self.level][0] != self.upper[0][index as usize] {
            return Err(LeanXmssError::CacheNotOfSeed {
                leaf_index: index << self.level,
            });
        }
        let subtree = Arc::new(subtree);
        *recent = Some((index, subtree.clone()));
        Ok(subtree)
    }
}

/// What the nodes of a key's tree follow from.
struct Tree<'a> {
    seed: &'a Seed,
    public_param: &'a PublicParam,
    last: LeafIndex,
}

impl Tree<'_> {
    /// Levels `0..=level` of the tree under node `index` of `level`, which has
    /// a leaf of the key below it.
    fn subtree(&self, level: usize, index: u32) -> Vec<Vec<Digest>> {
        let first = index << level;
        let leaves = (first..=self.last.min(first | ((1 << level) - 1)))
            .into_par_iter()
            .map(|leaf| one_time_leaf(self.seed, self.public_param, leaf))
            .collect();
        self.levels_above(0, first, level, leaves)
    }

    /// `nodes`, the real ones of level `from` starting at index `first`, and
    /// every level above them up to `to`.
    fn levels_above(
        &self,
        from: usize,
        first: u32,
        to: usize,
        nodes: Vec<Digest>,
    ) -> Vec<Vec<Digest>> {
        let mut levels = vec![self.with_surrogate(from, nodes)];
        for level in from + 1..=to {
            let below = levels[level - from - 1].as_chunks::<2>().0;
            let first = first >> (level - from);
            let nodes = below
                .par_iter()
                .with_min_len(1 << 10)
                .enumerate()
                .map(|(offset, children)| {
                    internals::node(self.public_param, level, first + offset as u32, children)
                })
                .collect();
            levels.push(self.with_surrogate(level, nodes));
        }
        levels
    }

    /// `nodes` of `level`, and node 1's surrogate after them when node 0 is
    /// the level's only real one.
    fn with_surrogate(&self, level: usize, mut nodes: Vec<Digest>) -> Vec<Digest> {
        if level < LOG_LIFETIME && self.last >> level == 0 {
            nodes.push(surrogate(self.seed, self.public_param, level, 1));
        }
        nodes
    }
}

/// The bytes of a signature before its path: the leaf index, the randomizer
/// and the chain values.
const ONE_TIME_SIZE: usize = XMSS_SIGNATURE_SIZE - LOG_LIFETIME * N;

/// The one-time signature of `message` at `leaf_index`: the scheme's
/// `wots_sign`. The randomizer is the least of those counted up from a hash of
/// the message and leaf under `sk_prf` whose digest is a codeword, so signing
/// a message again at its leaf gives the same signature.
fn one_time_signature(
    seed: &Seed,
    sk_prf: &internals::SkPrf,
    public_key: &LeanXmssPublicKey,
    message: &Message,
    leaf_index: LeafIndex,
) -> [u8; ONE_TIME_SIZE] {
    use sha3::Digest as _;

    let public_param = internals::pk_public_param(public_key);
    let root = internals::pk_root(public_key);
    let mut hasher = sha3::Keccak256::new();
    hasher.update(sk_prf);
    hasher.update(public_param);
    hasher.update(internals::FRAME);
    hasher.update(message);
    hasher.update(leaf_index.to_be_bytes());
    let digest = hasher.finalize();
    let base = *digest.first_chunk().expect("a digest is longer");

    let (randomizer, digits) = (0u64..)
        .step_by(TRIALS_AT_ONCE as usize)
        .find_map(|first| {
            (0..TRIALS_AT_ONCE)
                .into_par_iter()
                .with_min_len(1 << 10)
                .find_map_first(|trial| {
                    let randomizer = plus(&base, first + u64::from(trial));
                    let digest = internals::message_digest(
                        &randomizer,
                        public_param,
                        root,
                        leaf_index,
                        message,
                    );
                    Some((randomizer, internals::codeword(&digest)?))
                })
        })
        .expect("one digest in about two million is a codeword");

    let mut out = [0; ONE_TIME_SIZE];
    let (head, chains) = out.split_at_mut(4 + N);
    head[..4].copy_from_slice(&leaf_index.to_be_bytes());
    head[4..].copy_from_slice(&randomizer);
    let mut secrets = [[0; N]; V];
    one_time_secrets(seed, public_param, leaf_index, &mut secrets);
    for (chain, (start, value)) in secrets
        .iter()
        .zip(chains.as_chunks_mut::<N>().0)
        .enumerate()
    {
        let steps = usize::from(digits[chain]);
        *value = internals::chain(public_param, leaf_index, chain, 0, steps, *start);
    }
    internals::wipe(secrets.as_flattened_mut());
    out
}

/// `base + trial`, both big endian, modulo `2^160`.
fn plus(base: &Digest, trial: u64) -> Digest {
    let mut out = *base;
    let mut carry = trial;
    for byte in out.iter_mut().rev() {
        let sum = u64::from(*byte) + (carry & 0xff);
        *byte = sum as u8;
        carry = (carry >> 8) + (sum >> 8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::{SecretKey, message_from_signing_root, verify};
    use super::*;

    const SEED: Seed = [0x5e; 32];

    fn unhex<const L: usize>(text: &str) -> [u8; L] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    /// The one-time part of a signature is leanVM's own, whatever the leaf
    /// and message: a second implementation that differed would sign two
    /// digests at one leaf for one message.
    #[test]
    fn a_one_time_signature_is_the_schemes_byte_for_byte() {
        let leaves = 5..=9;
        let key = SecretKey::pruned(&SEED, 5..=9).unwrap();
        let public_key = key.public_key();
        let (_, sk_prf) = internals::key_values(&SEED, &leaves);
        for leaf in leaves {
            let message = message_from_signing_root(&[leaf as u8; 32]);
            let expected = key.sign(&message, leaf.into()).unwrap().to_bytes();
            let made = one_time_signature(&SEED, &sk_prf, &public_key.0, &message, leaf);
            assert_eq!(made, expected[..ONE_TIME_SIZE]);
        }
    }

    #[test]
    fn a_trial_carries_into_the_randomizers_high_bytes() {
        assert_eq!(plus(&[0xff; N], 1), [0; N]);
        let mut base = [0; N];
        base[8..].fill(0xff);
        let mut expected = [0; N];
        expected[7] = 1;
        expected[19] = 1;
        assert_eq!(plus(&base, 2), expected);
    }

    fn full<'a>(seed: &'a Seed, public_param: &'a PublicParam) -> Tree<'a> {
        Tree {
            seed,
            public_param,
            last: LeafIndex::MAX,
        }
    }

    /// A shorter key signs from every level as the scheme's own key over the
    /// same leaves does, and at no other leaf: ranges below one stored node,
    /// of exactly one, and of several.
    #[test]
    fn a_shorter_key_signs_as_the_schemes_own() {
        let message = message_from_signing_root(&[7; 32]);
        for (log_lifetime, level) in [(0, 13), (2, 13), (2, 10), (12, 13), (13, 13), (15, 13)] {
            let last = (1u32 << log_lifetime) - 1;
            let own = SecretKey::pruned(&SEED, 0..=last.into()).unwrap();
            let public_key = own.public_key();
            let tree = Tree {
                seed: &SEED,
                public_param: internals::pk_public_param(&public_key.0),
                last,
            };
            let nodes: Vec<Digest> = (0..=last >> level)
                .map(|index| tree.subtree(level, index)[level][0])
                .collect();
            let load = |last, nodes: &[Digest]| {
                SecretKey::from_level(&SEED, &public_key, last, level, nodes.as_flattened())
            };
            let key = load(last, &nodes).unwrap();
            assert_eq!(key.leaf_indices(), 0..=last);
            for leaf in [0, last / 2, last] {
                key.prepare(leaf).unwrap();
                assert_eq!(
                    key.sign(&message, leaf.into()),
                    own.sign(&message, leaf.into()),
                    "2^{log_lifetime} leaves, level {level}, leaf {leaf}"
                );
            }
            assert!(matches!(
                key.sign(&message, u64::from(last) + 1),
                Err(LeanXmssError::LeafOutsideKey { .. })
            ));
            // The next leaf, and one under a stored node the key does not have.
            for past in [last + 1, (last | ((1 << level) - 1)) + 1] {
                assert!(matches!(
                    key.prepare(past),
                    Err(LeanXmssError::LeafOutsideKey { .. })
                ));
            }
            // Another range, or one that is no power of two.
            for other in [2 * last + 1, last + 1, last + 2] {
                assert_eq!(
                    load(other, &nodes).err(),
                    Some(LeanXmssError::CacheMismatch)
                );
            }
        }
    }

    /// ERC-8519's shortened validator: leaves 0 to 3 under one node of level
    /// 13. The second root is what a made-up node there leads to, which the
    /// validator client's test of a forged cache names.
    #[test]
    fn the_ercs_shortened_cache_gives_its_public_key() {
        let seed = unhex("bcb87658344e5b7d392e08e62892996d035d25b31d369825d8c04540a39448ac");
        let public_key: [u8; 40] = unhex(
            "e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54",
        );
        let (public_param, _) = internals::key_values(&seed, &(0..=3));
        assert_eq!(public_param, public_key[..N]);
        let tree = Tree {
            seed: &seed,
            public_param: &public_param,
            last: 3,
        };
        let node = tree.subtree(13, 0)[13][0];
        assert_eq!(
            hex::encode(node),
            "de475bc0e98c313618e30e17cb34f32e5701ae3e"
        );
        let root = |node| tree.levels_above(13, 0, LOG_LIFETIME, vec![node])[19][0];
        assert_eq!(root(node), public_key[N..]);
        assert_eq!(
            hex::encode(root([0x77; N])),
            "971350efcfa848e6860bd2f52f40f7c1e4df3c08"
        );
    }

    /// The first node of ERC-8519's level 13 cache vector, whose key is
    /// ERC-8517's test case 2. The file's other 524,287
    /// nodes take hours to build.
    #[test]
    fn the_ercs_level_13_cache_starts_with_our_first_node() {
        let seed = unhex("52789e0af71ff8a311bb238c676102c07041405c3459462593751183b1914791");
        let public_key: [u8; 40] = unhex(
            "ab64f6242ab6f940b5aef800a76804a47858437b985486d0f4e0a1d95a0e2042faa5c5693cd3702c",
        );
        let (public_param, _) = internals::key_values(&seed, &(0..=LeafIndex::MAX));
        assert_eq!(public_param, public_key[..N]);
        let node = full(&seed, &public_param).subtree(13, 0)[13][0];
        assert_eq!(hex::encode(&node[..6]), "6a11ced2ab94");
    }

    /// Level 13 of a tree whose first and last nodes are the seed's and the
    /// rest made up, with the public key it hashes to: a full tree takes
    /// hours, and only the subtrees a test signs in have to be the seed's.
    fn made_up() -> (LeanXmssPublicKey, Vec<Digest>) {
        let (public_param, _) = internals::key_values(&SEED, &(0..=LeafIndex::MAX));
        let last = LeafIndex::MAX >> 13;
        let mut nodes: Vec<Digest> = (0..=last)
            .map(|index| {
                let mut node = [0; N];
                node[..4].copy_from_slice(&index.to_le_bytes());
                node
            })
            .collect();
        for index in [0, last] {
            nodes[index as usize] = full(&SEED, &public_param).subtree(13, index)[13][0];
        }
        let root =
            full(&SEED, &public_param).levels_above(13, 0, LOG_LIFETIME, nodes.clone())[19][0];
        let mut bytes = [0; 40];
        bytes[..N].copy_from_slice(&public_param);
        bytes[N..].copy_from_slice(&root);
        (LeanXmssPublicKey::from_bytes(&bytes), nodes)
    }

    #[test]
    fn a_key_of_a_stored_level_signs_and_refuses_what_is_not_the_seeds() {
        let (public_key, nodes) = made_up();
        let flat = nodes.as_flattened();
        let load = |seed: &Seed, key: LeanXmssPublicKey, level, nodes: &[u8]| {
            let key = super::super::PublicKey(key);
            SecretKey::from_level(seed, &key, LeafIndex::MAX, level, nodes)
        };
        let key = load(&SEED, public_key, 13, flat).unwrap();
        assert_eq!(key.leaf_indices(), 0..=LeafIndex::MAX);
        assert!(key.cache_to_bytes().is_none());
        let message = message_from_signing_root(&[7; 32]);
        for leaf in [0, 1, 8191, LeafIndex::MAX - 8191, LeafIndex::MAX] {
            let signature = key.sign(&message, leaf.into()).unwrap();
            assert_eq!(signature.leaf_index(), leaf);
            assert!(verify(&key.public_key(), &message, &signature), "{leaf}");
        }
        // A leaf under a node that is not the seed's: no path, no signature.
        assert_eq!(
            key.prepare(8192).unwrap_err(),
            LeanXmssError::CacheNotOfSeed { leaf_index: 8192 }
        );
        assert_eq!(
            key.sign(&message, 8192).unwrap_err(),
            LeanXmssError::CacheNotOfSeed { leaf_index: 8192 }
        );

        let mismatch = Some(LeanXmssError::CacheMismatch);
        assert_eq!(load(&[1; 32], public_key, 13, flat).err(), mismatch);
        assert_eq!(load(&SEED, public_key, 12, flat).err(), mismatch);
        assert_eq!(load(&SEED, public_key, 13, &flat[1..]).err(), mismatch);
        assert_eq!(load(&SEED, public_key, 9, flat).err(), mismatch);
        let mut damaged = flat.to_vec();
        damaged[300 * N] ^= 1;
        assert_eq!(load(&SEED, public_key, 13, &damaged).err(), mismatch);

        // A public key and a level forged together, the first node not the
        // seed's.
        let mut forged = nodes.clone();
        forged[0][0] ^= 1;
        let mut bytes = public_key.to_bytes();
        let root = full(&SEED, internals::pk_public_param(&public_key)).levels_above(
            13,
            0,
            LOG_LIFETIME,
            forged.clone(),
        )[19][0];
        bytes[N..].copy_from_slice(&root);
        assert_eq!(
            load(
                &SEED,
                LeanXmssPublicKey::from_bytes(&bytes),
                13,
                forged.as_flattened()
            )
            .err(),
            Some(LeanXmssError::CacheNotOfSeed { leaf_index: 0 })
        );
    }
}
