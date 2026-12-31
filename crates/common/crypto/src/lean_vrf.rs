//! leanVRF, the PQ fork's RANDAO commitment (EIP-8530): a Merkle tree of depth
//! [`VRF_TREE_DEPTH`] over SHAKE256 with one leaf per slot, each committing
//! to that slot's secret. A validator's `vrf_root` is the root; its RANDAO
//! reveal for a slot is the slot's secret and the leaf's branch, a
//! [`VRF_PROOF_SIZE`]-byte `VRFProof`, which `process_randao` checks with
//! `is_valid_vrf_proof` ([`verify_proof`]).
//!
//! The tree is leanVM's `lean_vrf` crate at the `bindings-v0.25.0` tag,
//! the construction the specification's honest validator guide writes out
//! (`compute_vrf_secret`, `compute_vrf_leaf`, `compute_vrf_node`): every value
//! is the first 40 bytes of a SHAKE256 output.
//!
//! A full tree hashes all `2^32` slots. [`VrfKey::pruned`] builds one over a
//! range of slots only, for testnets and tests: subtrees holding no slot of
//! the range are surrogates nobody can open, so its root is not the full
//! tree's, and it proves only slots of its range.
//!
//! Inputs from outside (proof bytes, a cache, a slot past the tree) are
//! checked here and turned into a [`LeanVrfError`] or a `false`, never a panic.

use std::ops::RangeInclusive;

use ethlambda_types::beacon::constants::{
    VRF_PROOF_SIZE, VRF_ROOT_SIZE, VRF_TREE_DEPTH, VRF_VALUE_SIZE,
};
use ethlambda_types::beacon::primitives::{Bytes40, VrfRoot};
use leanvm_lean_vrf as tree;

// Pinned against the scheme crate, as `crate::lean_xmss` pins leanXMSS's.
const _: [(); VRF_TREE_DEPTH] = [(); tree::VRF_TREE_DEPTH];
const _: [(); VRF_VALUE_SIZE] = [(); tree::VRF_VALUE_LEN];
const _: [(); VRF_ROOT_SIZE] = [(); tree::VRF_VALUE_LEN];
const _: [(); VRF_PROOF_SIZE] = [(); size_of::<tree::VrfProof>()];

/// The bytes of a VRF seed (`vrf_seed`, `Bytes32`), the secret a tree derives
/// from.
pub const VRF_SEED_SIZE: usize = 32;

/// The level a [`VrfKey`] over `2^log_lifetime` slots keeps: the one ERC-8519's
/// `.vrfcache` stores by default, so [`VrfKey::from_level`] loads that level
/// alone.
pub const fn cache_level(log_lifetime: u8) -> usize {
    (log_lifetime as usize).div_ceil(2)
}

/// A validator's VRF seed.
pub type VrfSeed = [u8; VRF_SEED_SIZE];

/// One value of the tree: a secret, a leaf or a node.
pub type VrfValue = [u8; VRF_VALUE_SIZE];

/// A slot's secret, then its leaf's [`VRF_TREE_DEPTH`] siblings, from the leaf
/// up: the specification's `VRFProof` as values.
pub type Proof = [VrfValue; VRF_TREE_DEPTH + 1];

/// Why a leanVRF operation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LeanVrfError {
    /// Bytes handed in as a proof are not a proof's width.
    #[error("a leanVRF proof is {expected} bytes, got {actual}")]
    WrongLength { expected: usize, actual: usize },
    /// A slot past the tree's `2^32` leaves.
    #[error("slot {0} is past the last of a VRF tree's 2^32 leaves")]
    SlotOutOfRange(u64),
    /// A slot the key holds no secret for: outside its pruned range.
    #[error("slot {slot} is outside the VRF key's slots {first}..={last}")]
    SlotOutsideKey { slot: u64, first: u64, last: u64 },
    /// A range of slots that holds none.
    #[error("slot range {first}..={last} holds no slot")]
    EmptySlotRange { first: u64, last: u64 },
    /// A saved cache that is malformed, or not the cache of this seed and root.
    #[error("the VRF key cache does not belong to this seed and root")]
    CacheMismatch,
}

/// A validator's VRF tree over a range of slots, from one cached layer up.
#[derive(Clone)]
pub struct VrfKey {
    inner: tree::VrfKey,
    /// The range, both ends included, as the specification's slots.
    slots: RangeInclusive<u64>,
}

impl std::fmt::Debug for VrfKey {
    /// The range only: the seed is secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VrfKey")
            .field("slots", &self.slots)
            .finish_non_exhaustive()
    }
}

impl VrfKey {
    /// The tree of `seed` over `slots`, both ends included. Hashes every slot
    /// of the range once; unless the range is every slot, the root is not the
    /// specification's full tree's. Refuses an empty range and one that ends
    /// past the tree.
    pub fn pruned(seed: VrfSeed, slots: RangeInclusive<u64>) -> Result<Self, LeanVrfError> {
        let (first, last) = (*slots.start(), *slots.end());
        let empty = LeanVrfError::EmptySlotRange { first, last };
        if first > last {
            return Err(empty);
        }
        let range = tree_slot(first)?..=tree_slot(last)?;
        let inner = tree::VrfKey::pruned(seed, range).ok_or(empty)?;
        Ok(Self { inner, slots })
    }

    /// Reloads a tree from its seed, its root and the bytes of
    /// [`VrfKey::cache_to_bytes`], without rehashing its range. Refuses a
    /// cache that is malformed or does not lead to `root`, and one that is
    /// not the seed's at either end of its range: the subtrees of the first
    /// and last slot are rebuilt from the seed and must open under `root`.
    pub fn from_cache_bytes(
        seed: VrfSeed,
        root: &VrfRoot,
        cache: &[u8],
    ) -> Result<Self, LeanVrfError> {
        let inner = tree::VrfKey::from_cache_bytes(seed, &root.0, cache)
            .ok_or(LeanVrfError::CacheMismatch)?;
        // Read and checked by `from_cache_bytes`: its first and last slots
        // open under the root with the seed's own secrets.
        let slots = cache_slots(cache).ok_or(LeanVrfError::CacheMismatch)?;
        Ok(Self { inner, slots })
    }

    /// The tree of `seed` under `root`, over slots `0..=last`, from its nodes
    /// at [`cache_level`], node 0 first. Checked as [`Self::from_cache_bytes`]
    /// checks its own cache.
    pub fn from_level(
        seed: VrfSeed,
        root: &VrfRoot,
        last: u32,
        nodes: &[u8],
    ) -> Result<Self, LeanVrfError> {
        let mut cache = Vec::with_capacity(8 + nodes.len());
        cache.extend_from_slice(&0u32.to_le_bytes());
        cache.extend_from_slice(&last.to_le_bytes());
        cache.extend_from_slice(nodes);
        Self::from_cache_bytes(seed, root, &cache)
    }

    /// The tree's range and one cached layer, which hold no secret.
    pub fn cache_to_bytes(&self) -> Vec<u8> {
        self.inner.cache_to_bytes()
    }

    /// The tree's root: the validator's `vrf_root`.
    pub fn root(&self) -> VrfRoot {
        VrfRoot(self.inner.root())
    }

    /// The slots the key can prove.
    pub fn slots(&self) -> RangeInclusive<u64> {
        self.slots.clone()
    }

    /// The RANDAO reveal for `slot` (`compute_vrf_proof`): the slot's secret
    /// and its leaf's branch. Refuses a slot outside the key's range.
    pub fn proof(&self, slot: u64) -> Result<Proof, LeanVrfError> {
        let outside = LeanVrfError::SlotOutsideKey {
            slot,
            first: *self.slots.start(),
            last: *self.slots.end(),
        };
        if !self.slots.contains(&slot) {
            return Err(outside);
        }
        self.inner.proof(tree_slot(slot)?).ok_or(outside)
    }
}

/// The slots a saved cache says its tree is over: what its first eight bytes
/// name, checked by nothing. `None` for bytes too short to name a range.
pub fn cache_slots(cache: &[u8]) -> Option<RangeInclusive<u64>> {
    let (first, rest) = cache.split_first_chunk()?;
    let (last, _) = rest.split_first_chunk()?;
    Some(u64::from(u32::from_le_bytes(*first))..=u64::from(u32::from_le_bytes(*last)))
}

/// `is_valid_vrf_proof`'s check against a root: whether `proof` reveals the
/// secret the leaf at index `slot` of the tree under `root` commits to.
///
/// The leaf commits to all 64 bits of `slot`, and its low 32 bits choose the
/// path, as the specification's `slot // 2**height % 2` does; no proof opens a
/// slot past the tree.
pub fn verify_proof(root: &VrfRoot, slot: u64, proof: &Proof) -> bool {
    tree::verify_vrf_proof(&root.0, slot, proof)
}

/// [`verify_proof`] on a proof's encoded bytes: `false` for bytes that are not
/// a proof's width rather than an error, since a malformed reveal is as
/// invalid as a forged one.
pub fn verify_proof_bytes(root: &VrfRoot, slot: u64, proof: &[u8]) -> bool {
    proof_from_bytes(proof).is_ok_and(|proof| verify_proof(root, slot, &proof))
}

/// A proof's SSZ encoding, its [`VRF_TREE_DEPTH`] + 1 values concatenated.
pub fn proof_to_bytes(proof: &Proof) -> [u8; VRF_PROOF_SIZE] {
    let mut out = [0u8; VRF_PROOF_SIZE];
    out.copy_from_slice(proof.as_flattened());
    out
}

/// The proof of exactly [`VRF_PROOF_SIZE`] bytes.
pub fn proof_from_bytes(bytes: &[u8]) -> Result<Proof, LeanVrfError> {
    let (values, rest) = bytes.as_chunks::<VRF_VALUE_SIZE>();
    if !rest.is_empty() || values.len() != VRF_TREE_DEPTH + 1 {
        return Err(LeanVrfError::WrongLength {
            expected: VRF_PROOF_SIZE,
            actual: bytes.len(),
        });
    }
    Ok(core::array::from_fn(|i| values[i]))
}

/// The proof as the containers' `Bytes40` elements, in order.
pub fn proof_to_values(proof: &Proof) -> [Bytes40; VRF_TREE_DEPTH + 1] {
    core::array::from_fn(|i| Bytes40(proof[i]))
}

/// The proof the containers' `Bytes40` elements make up.
pub fn proof_from_values(values: &[Bytes40; VRF_TREE_DEPTH + 1]) -> Proof {
    core::array::from_fn(|i| values[i].0)
}

/// The specification's `shake256`: the first 40 bytes of the SHAKE256 output
/// of `parts`, concatenated (`shake256(data) -> Bytes40`). The hash the VRF
/// tree is built from. The legacy key derivations used it too until
/// consensus-specs #6021 moved them to Keccak-256.
pub fn shake256(parts: &[&[u8]]) -> Bytes40 {
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; VRF_VALUE_SIZE];
    hasher.finalize_xof().read(&mut out);
    Bytes40(out)
}

/// The specification's `Slot` as the tree's `u32` leaf index.
fn tree_slot(slot: u64) -> Result<u32, LeanVrfError> {
    u32::try_from(slot).map_err(|_| LeanVrfError::SlotOutOfRange(slot))
}

#[cfg(test)]
mod tests {
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    use super::*;
    use ethlambda_types::beacon::constants::{
        VRF_LEAF_DOMAIN, VRF_SECRET_BATCH_SIZE, VRF_SECRET_DOMAIN,
    };

    const SEED: VrfSeed = [0x3c; VRF_SEED_SIZE];
    /// The level a full tree keeps.
    const CACHE_LEVEL: usize = cache_level(32);

    /// The exported `shake256` is the one the tree hashes with: a leaf over
    /// a proof's secret, computed both ways, is the same 40 bytes.
    #[test]
    fn the_exported_shake256_is_the_trees_hash() {
        let key = VrfKey::pruned(SEED, 3..=3).unwrap();
        let proof = key.proof(3).unwrap();
        let leaf = shake256(&[VRF_LEAF_DOMAIN, &proof[0], &3u64.to_le_bytes()]);
        assert_eq!(
            leaf.0,
            shake40(&[VRF_LEAF_DOMAIN, &proof[0], &3u64.to_le_bytes()])
        );
        assert_eq!(shake256(&[b"ab", b"c"]), shake256(&[b"abc"]));
    }

    /// The specification's `shake256`, read to `length` bytes, independently
    /// of the scheme crate.
    fn shake(parts: &[&[u8]], length: usize) -> Vec<u8> {
        let mut hasher = Shake256::default();
        for part in parts {
            hasher.update(part);
        }
        let mut out = vec![0u8; length];
        hasher.finalize_xof().read(&mut out);
        out
    }

    fn shake40(parts: &[&[u8]]) -> VrfValue {
        shake(parts, 40).try_into().unwrap()
    }

    /// The honest validator guide's `compute_vrf_secret`.
    fn spec_secret(seed: &VrfSeed, index: u64) -> VrfValue {
        let batch = index / VRF_SECRET_BATCH_SIZE;
        let offset = 40 * (index % VRF_SECRET_BATCH_SIZE) as usize;
        let secrets = shake(
            &[VRF_SECRET_DOMAIN, seed, &batch.to_le_bytes()],
            offset + 40,
        );
        secrets[offset..].try_into().unwrap()
    }

    /// The specification's `is_valid_vrf_proof`, against a root.
    fn spec_is_valid(root: &VrfRoot, slot: u64, proof: &Proof) -> bool {
        let mut value = shake40(&[VRF_LEAF_DOMAIN, &proof[0], &slot.to_le_bytes()]);
        for height in 0..VRF_TREE_DEPTH {
            value = if (slot >> height) % 2 == 1 {
                shake40(&[&proof[height + 1], &value])
            } else {
                shake40(&[&value, &proof[height + 1]])
            };
        }
        value == root.0
    }

    fn key(slots: RangeInclusive<u64>) -> VrfKey {
        VrfKey::pruned(SEED, slots).expect("a non-empty range")
    }

    #[test]
    fn a_proof_verifies_and_has_the_specifications_sizes() {
        let key = key(0..=63);
        let root = key.root();
        assert_eq!(root.0.len(), 40);
        for slot in [0, 1, 31, 32, 63] {
            let proof = key.proof(slot).unwrap();
            assert_eq!(proof.len(), 33);
            assert_eq!(proof[0].len(), 40);
            let bytes = proof_to_bytes(&proof);
            assert_eq!(bytes.len(), 1320);
            assert!(verify_proof(&root, slot, &proof), "{slot}");
            assert!(verify_proof_bytes(&root, slot, &bytes), "{slot}");
            assert_eq!(proof_from_bytes(&bytes).unwrap(), proof);
            assert_eq!(proof_from_values(&proof_to_values(&proof)), proof);
        }
    }

    /// The scheme crate's proof is what the specification's own functions
    /// check: the revealed value is `compute_vrf_secret`'s, and the
    /// specification's `is_valid_vrf_proof`, computed here with an
    /// independent SHAKE256, accepts it.
    #[test]
    fn a_proof_is_the_specifications_secret_and_branch() {
        // Two secret batches, so the batch index is part of what is checked.
        let first = VRF_SECRET_BATCH_SIZE - 2;
        let key = key(first..=first + 3);
        let root = key.root();
        for slot in first..=first + 3 {
            let proof = key.proof(slot).unwrap();
            assert_eq!(proof[0], spec_secret(&SEED, slot), "{slot}");
            assert!(spec_is_valid(&root, slot, &proof), "{slot}");
        }
    }

    #[test]
    fn a_tampered_proof_root_or_slot_is_rejected() {
        let key = key(8..=15);
        let root = key.root();
        let proof = key.proof(10).unwrap();
        assert!(verify_proof(&root, 10, &proof));

        // Another slot of the key, a slot outside it, and the same low 32
        // bits with a high bit set: the leaf commits to all 64.
        for slot in [11, 9, 7, 16, 10 + (1 << 32)] {
            assert!(!verify_proof(&root, slot, &proof), "{slot}");
        }
        // Another root.
        let mut other_root = root;
        other_root.0[39] ^= 1;
        assert!(!verify_proof(&other_root, 10, &proof));
        assert!(!verify_proof(
            &VrfKey::pruned([0x11; 32], 8..=15).unwrap().root(),
            10,
            &proof
        ));
        // A flipped bit in the secret and in each of a few siblings.
        for value in [0, 1, 4, 32] {
            let mut tampered = proof;
            tampered[value][0] ^= 1;
            assert!(!verify_proof(&root, 10, &tampered), "{value}");
        }
        // Two siblings swapped.
        let mut swapped = proof;
        swapped.swap(1, 2);
        assert!(!verify_proof(&root, 10, &swapped));
    }

    #[test]
    fn a_slot_outside_the_key_or_past_the_tree_is_refused() {
        let key = key(100..=103);
        assert_eq!(key.slots(), 100..=103);
        assert_eq!(
            key.proof(99).unwrap_err(),
            LeanVrfError::SlotOutsideKey {
                slot: 99,
                first: 100,
                last: 103,
            }
        );
        assert!(matches!(
            key.proof(104),
            Err(LeanVrfError::SlotOutsideKey { slot: 104, .. })
        ));
        assert!(matches!(
            key.proof(1 << 32),
            Err(LeanVrfError::SlotOutsideKey { .. })
        ));
        assert_eq!(
            VrfKey::pruned(SEED, 0..=(1 << 32)).unwrap_err(),
            LeanVrfError::SlotOutOfRange(1 << 32)
        );
        assert_eq!(
            VrfKey::pruned(SEED, RangeInclusive::new(5, 4)).unwrap_err(),
            LeanVrfError::EmptySlotRange { first: 5, last: 4 }
        );
        // The last slot of the tree is a slot like any other.
        let top = VrfKey::pruned(SEED, u64::from(u32::MAX)..=u64::from(u32::MAX)).unwrap();
        let proof = top.proof(u64::from(u32::MAX)).unwrap();
        assert!(verify_proof(&top.root(), u64::from(u32::MAX), &proof));
    }

    #[test]
    fn proof_bytes_of_the_wrong_length_are_refused() {
        let proof = key(0..=1).proof(0).unwrap();
        let bytes = proof_to_bytes(&proof);
        for length in [0, 40, 1319, 1321, 1360] {
            let wrong: Vec<u8> = bytes.iter().copied().cycle().take(length).collect();
            assert_eq!(
                proof_from_bytes(&wrong).unwrap_err(),
                LeanVrfError::WrongLength {
                    expected: 1320,
                    actual: length,
                }
            );
            assert!(!verify_proof_bytes(&key(0..=1).root(), 0, &wrong));
        }
    }

    /// The root depends on the seed and, for a pruned tree, on the range.
    #[test]
    fn the_root_is_the_seeds_and_the_ranges() {
        assert_eq!(key(0..=7).root(), key(0..=7).root());
        assert_ne!(key(0..=7).root(), key(0..=8).root());
        assert_ne!(
            key(0..=7).root(),
            VrfKey::pruned([0x11; 32], 0..=7).unwrap().root()
        );
    }

    #[test]
    fn a_key_reloads_from_its_cache_and_refuses_another_s() {
        let original = key(40..=47);
        let root = original.root();
        let cache = original.cache_to_bytes();

        let reloaded = VrfKey::from_cache_bytes(SEED, &root, &cache).unwrap();
        assert_eq!(reloaded.root(), root);
        assert_eq!(reloaded.slots(), 40..=47);
        assert_eq!(reloaded.proof(45).unwrap(), original.proof(45).unwrap());

        assert_eq!(
            VrfKey::from_cache_bytes([0x11; 32], &root, &cache).unwrap_err(),
            LeanVrfError::CacheMismatch
        );
        let mut other_root = root;
        other_root.0[0] ^= 1;
        assert!(VrfKey::from_cache_bytes(SEED, &other_root, &cache).is_err());
        assert!(VrfKey::from_cache_bytes(SEED, &root, &cache[..cache.len() - 1]).is_err());
        assert!(VrfKey::from_cache_bytes(SEED, &root, &cache[..7]).is_err());
        assert!(VrfKey::from_cache_bytes(SEED, &root, &[]).is_err());
    }

    /// The first node of ERC-8519's level 16 cache vector, whose VRF seed is
    /// ERC-8517's test case 0: the sibling, at height 16, of the slot past its
    /// subtree. The file's other 65,535 nodes take hours to build.
    #[test]
    fn the_ercs_cache_starts_with_our_first_node() {
        let seed: VrfSeed =
            hex::decode("e1519a65ee50baa9d450c011348cc35676a172de941b5f38b627e104001ede12")
                .unwrap()
                .try_into()
                .unwrap();
        let key = VrfKey::pruned(seed, 0..=(1 << 16)).unwrap();
        let node = key.proof(1 << 16).unwrap()[1 + CACHE_LEVEL];
        assert_eq!(hex::encode(&node[..6]), "edc3f6c1553e");
    }

    /// A full tree whose first and last nodes at [`CACHE_LEVEL`] are the
    /// seed's and the rest made up: it opens where it is the seed's, and is
    /// refused when either end, the root or the length is not.
    #[test]
    fn a_full_tree_loads_from_its_level_and_refuses_anothers() {
        let last = u64::from(u32::MAX);
        let first_node = key(0..=(1 << 16)).proof(1 << 16).unwrap()[1 + CACHE_LEVEL];
        let last_node = key(last - (1 << 16)..=last)
            .proof(last - (1 << 16))
            .unwrap()[1 + CACHE_LEVEL];
        let mut nodes = vec![[7u8; VRF_VALUE_SIZE]; 1 << 16];
        nodes[0] = first_node;
        nodes[(1 << 16) - 1] = last_node;
        let root_of = |nodes: &[VrfValue]| {
            let mut level = nodes.to_vec();
            while level.len() > 1 {
                level = level
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[left, right]| shake40(&[left, right]))
                    .collect();
            }
            VrfRoot(level[0])
        };
        let root = root_of(&nodes);
        let loaded = VrfKey::from_level(SEED, &root, u32::MAX, nodes.as_flattened()).unwrap();
        assert_eq!((loaded.root(), loaded.slots()), (root, 0..=last));
        for slot in [0, 65_535, last] {
            let proof = loaded.proof(slot).unwrap();
            assert!(verify_proof(&root, slot, &proof), "{slot}");
        }

        let short = &nodes.as_flattened()[40..];
        assert!(VrfKey::from_level(SEED, &root, u32::MAX, short).is_err());
        assert!(VrfKey::from_level([1; 32], &root, u32::MAX, nodes.as_flattened()).is_err());
        nodes[0][0] ^= 1;
        assert!(VrfKey::from_level(SEED, &root, u32::MAX, nodes.as_flattened()).is_err());
        let forged = root_of(&nodes);
        assert!(VrfKey::from_level(SEED, &forged, u32::MAX, nodes.as_flattened()).is_err());
    }

    #[test]
    fn the_debug_output_holds_no_seed() {
        let debug = format!("{:?}", key(0..=1));
        assert_eq!(debug, "VrfKey { slots: 0..=1, .. }");
    }
}
