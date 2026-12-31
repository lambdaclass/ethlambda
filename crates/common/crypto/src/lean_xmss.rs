//! leanXMSS, the hash-based signature scheme the Beacon Chain's PQ fork signs
//! with (the specification's `xmss_sign` and `xmss_verify`).
//!
//! **Not** the XMSS that lean consensus signs with ([`crate::signature`]). That
//! one is leanVM's own scheme over BLAKE2s. This one is leanVM's `lean_xmss`
//! crate at the `bindings-v0.25.0` tag (lean-xmss `627950c`, context
//! `leanXMSS:160-v1`): one XMSS tree of height 32 over
//! WOTS+C one-time keys, hashed with Keccak-256 truncated to 160 bits. Its
//! sizes are the ones consensus-specs `eda0e51e` gives its containers:
//!
//! - a public key is [`XMSS_PUBLIC_KEY_SIZE`] (40) bytes, the public
//!   parameter then the Merkle root (`P || root`),
//! - a message is [`XMSS_MESSAGE_SIZE`] (40) bytes, a 32-byte signing root
//!   followed by 8 zero bytes ([`message_from_signing_root`]),
//! - a signature is [`XMSS_SIGNATURE_SIZE`] (2264) bytes, and starts with its
//!   leaf index, four bytes big endian.
//!
//! Consensus verifies `(pubkey, message, signature)` at whatever leaf the
//! signature names: nothing ties a leaf to a slot or an epoch. Keeping a leaf
//! from signing twice is the signer's job (the honest validator guide's leaf
//! counter); nothing here records which leaves a key has used.
//!
//! # Keys over a range of leaves
//!
//! A full key hashes all `2^32` one-time keys, which takes hours. A
//! [`SecretKey::pruned`] key covers a range of leaf indices only, for testnets
//! and tests; its public key is not the full key's, and it refuses to sign
//! outside its range. The secret is a 32-byte seed; what [`SecretKey`] keeps
//! beside it is one level of the tree, which [`SecretKey::cache_to_bytes`]
//! saves and [`SecretKey::from_cache_bytes`] reloads without rehashing.
//! A key over leaves `0..=last` also loads from any level of [`CACHE_LEVELS`]
//! ([`SecretKey::from_level`]), as ERC-8519's `.xmsscache` files store it.
//!
//! # What ties a cache to its seed
//!
//! The second half of a public key, its public parameter, is a hash of the
//! seed and the range, so [`is_key_of`] tells at once whether a public key is
//! of a seed over a range. The first half, the Merkle root, is not: only
//! hashing the whole range shows that a root is the seed's. A reloaded key is
//! held to what can be checked without that. Its stored level must hash to
//! the public key's root, and the first and the last node of that level are
//! rebuilt from the seed, 2048 one-time keys at most
//! ([`LeanXmssError::CacheNotOfSeed`]). A level whose ends are the seed's and
//! whose middle is not still passes, under a public key that is not the
//! seed's: that key is nobody's on chain, and the caller must only sign for a
//! public key the registry holds.
//!
//! Every input that comes from outside, bytes of a key, a signature or a
//! cache, a leaf index wider than the scheme's, is checked here and turned
//! into a [`LeanXmssError`] or a `false`, never a panic.

mod level_key;

use std::ops::RangeInclusive;

pub use level_key::LEVELS as CACHE_LEVELS;

use ethlambda_types::beacon::constants::{
    XMSS_KEY_LEAVES, XMSS_LEAF_INDEX_SIZE, XMSS_MESSAGE_SIZE, XMSS_PUBLIC_KEY_SIZE,
    XMSS_SIGNATURE_SIZE,
};
use ethlambda_types::beacon::primitives::{XmssPubkey, XmssSignature};
use leanvm_lean_xmss as scheme;
use leanvm_lean_xmss::internals;

// `ethlambda-types` sizes the PQ containers from its own constants so it can
// stay free of the signing backend; this crate sees both sides, so it pins
// them together. Written as array-length mismatches so a failure prints both
// numbers (see `crate::signature`). When one fires, correct the constant in
// `ethlambda_types::beacon::constants`, not these lines.
const _: [(); XMSS_PUBLIC_KEY_SIZE] = [(); scheme::PUB_KEY_SIZE];
const _: [(); XMSS_SIGNATURE_SIZE] = [(); scheme::SIG_SIZE];
const _: [(); XMSS_MESSAGE_SIZE] = [(); scheme::MESSAGE_LEN];
const _: [(); SEED_SIZE] = [(); scheme::SECRET_KEY_LEN];
const _: [(); XMSS_LEAF_INDEX_SIZE] = [(); size_of::<scheme::LeafIndex>()];
const _: () = assert!(XMSS_KEY_LEAVES == 1 << scheme::LOG_LIFETIME);

/// The level of the tree a key keeps and its cache stores: `2^10` leaves
/// under each node. The scheme crate does not export it;
/// [`SecretKey::from_cache_bytes`] would refuse every cache if it moved.
const CACHED_LEVEL: usize = 10;
/// The range a cache starts with: its first and last leaf, four bytes little
/// endian each.
const CACHE_RANGE_SIZE: usize = 2 * size_of::<scheme::LeafIndex>();

/// The bytes of a secret key: the seed everything else derives from.
pub const SEED_SIZE: usize = 32;

/// A leanXMSS secret seed (the specification's `privkey`, `Bytes32`).
pub type Seed = [u8; SEED_SIZE];

/// What a leanXMSS key signs: a signing root and 8 zero bytes.
pub type Message = [u8; XMSS_MESSAGE_SIZE];

/// The leaf a signature is made at: one of a key's `2^32` one-time keys.
pub type LeafIndex = u32;

/// Why a leanXMSS operation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LeanXmssError {
    /// Bytes handed in as a key, message or signature are not that value's
    /// width.
    #[error("a leanXMSS {what} is {expected} bytes, got {actual}")]
    WrongLength {
        what: &'static str,
        expected: usize,
        actual: usize,
    },
    /// A leaf index past the last of a key's `2^32` leaves.
    #[error("leaf index {0} is past the last of a leanXMSS key's 2^32 leaves")]
    LeafIndexOutOfRange(u64),
    /// A leaf the key holds no one-time key for: outside its pruned range.
    #[error("leaf index {leaf_index} is outside the key's leaves {first}..={last}")]
    LeafOutsideKey {
        leaf_index: LeafIndex,
        first: LeafIndex,
        last: LeafIndex,
    },
    /// A range of leaf indices that holds none, or ends past the last one.
    #[error("leaf range {first}..={last} holds no leaf of a leanXMSS key")]
    EmptyLeafRange { first: u64, last: u64 },
    /// A saved cache that is malformed, or not the cache of this seed and
    /// public key.
    #[error("the leanXMSS key cache does not belong to this seed and public key")]
    CacheMismatch,
    /// A saved cache that hashes to the public key, but is not the seed's
    /// tree: the public key is not the seed's either, and no rebuild from
    /// the seed ends on it.
    #[error(
        "the leanXMSS key cache hashes to this public key, but its node above leaf {leaf_index} \
         is not the one the seed gives: neither the cache nor the public key is this seed's"
    )]
    CacheNotOfSeed { leaf_index: LeafIndex },
}

/// The message a leanXMSS key signs for `signing_root`, as the PQ fork's
/// `compute_signing_root` returns it: the 32-byte root right-padded with 8
/// zero bytes (`Bytes40(signing_root + Bytes8())`).
pub fn message_from_signing_root(signing_root: &[u8; 32]) -> Message {
    let mut message = [0u8; XMSS_MESSAGE_SIZE];
    message[..32].copy_from_slice(signing_root);
    message
}

/// A leanXMSS public key, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(scheme::LeanXmssPublicKey);

impl PublicKey {
    /// Decodes a key from exactly [`XMSS_PUBLIC_KEY_SIZE`] bytes. Any 40
    /// bytes are a key; one no signature verifies under is caught at
    /// verification.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LeanXmssError> {
        let bytes = sized::<XMSS_PUBLIC_KEY_SIZE>("public key", bytes)?;
        Ok(Self(scheme::LeanXmssPublicKey::from_bytes(bytes)))
    }

    pub fn to_bytes(&self) -> [u8; XMSS_PUBLIC_KEY_SIZE] {
        self.0.to_bytes()
    }
}

impl From<&XmssPubkey> for PublicKey {
    fn from(key: &XmssPubkey) -> Self {
        Self(scheme::LeanXmssPublicKey::from_bytes(&key.0))
    }
}

impl From<PublicKey> for XmssPubkey {
    fn from(key: PublicKey) -> Self {
        XmssPubkey(key.to_bytes())
    }
}

/// A leanXMSS signature, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(scheme::LeanXmssSignature);

impl Signature {
    /// Decodes a signature from exactly [`XMSS_SIGNATURE_SIZE`] bytes. Every
    /// such byte string decodes; a forged or damaged one fails verification.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LeanXmssError> {
        let bytes = sized::<XMSS_SIGNATURE_SIZE>("signature", bytes)?;
        Ok(Self(scheme::LeanXmssSignature::from_bytes(bytes)))
    }

    pub fn to_bytes(&self) -> [u8; XMSS_SIGNATURE_SIZE] {
        self.0.to_bytes()
    }

    /// The leaf index the signature carries in its first four bytes.
    pub fn leaf_index(&self) -> LeafIndex {
        self.0.leaf_index()
    }
}

impl From<&XmssSignature> for Signature {
    fn from(signature: &XmssSignature) -> Self {
        Self(scheme::LeanXmssSignature::from_bytes(&signature.0))
    }
}

impl From<Signature> for XmssSignature {
    fn from(signature: Signature) -> Self {
        XmssSignature(signature.to_bytes())
    }
}

/// The leaf index at the front of an encoded signature, without decoding the
/// rest: four bytes, big endian. Refuses bytes that are not a signature's
/// width.
pub fn signature_leaf_index(signature: &[u8]) -> Result<LeafIndex, LeanXmssError> {
    let bytes = sized::<XMSS_SIGNATURE_SIZE>("signature", signature)?;
    let mut index = [0u8; XMSS_LEAF_INDEX_SIZE];
    index.copy_from_slice(&bytes[..XMSS_LEAF_INDEX_SIZE]);
    Ok(LeafIndex::from_be_bytes(index))
}

/// `xmss_verify`: whether `signature` signs `message` under `pubkey` at the
/// leaf the signature names.
pub fn verify(pubkey: &PublicKey, message: &Message, signature: &Signature) -> bool {
    scheme::verify(&pubkey.0, message, &signature.0)
}

/// `xmss_verify` on the containers' own types.
pub fn verify_container(pubkey: &XmssPubkey, message: &Message, signature: &XmssSignature) -> bool {
    verify(&pubkey.into(), message, &signature.into())
}

/// `xmss_verify` on raw bytes, from the wire or a store: `false` for a key,
/// message or signature of the wrong width rather than a panic or an error,
/// since a malformed signature is as invalid as a forged one.
pub fn verify_bytes(pubkey: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(pubkey), Ok(message), Ok(signature)) = (
        PublicKey::from_bytes(pubkey),
        sized::<XMSS_MESSAGE_SIZE>("message", message),
        Signature::from_bytes(signature),
    ) else {
        return false;
    };
    verify(&pubkey, message, &signature)
}

/// Whether the public parameter of `public_key`, its first half, is the one
/// `seed` gives over `leaves`: a hash of the two, so this costs one
/// permutation. `false` for a key of another seed or of another range. `true`
/// says nothing of the key's root.
pub fn is_key_of(seed: &Seed, public_key: &PublicKey, leaves: &RangeInclusive<LeafIndex>) -> bool {
    let (public_param, mut sk_prf) = internals::key_values(seed, leaves);
    internals::wipe(&mut sk_prf);
    public_param == *internals::pk_public_param(&public_key.0)
}

/// The leaves a saved cache says its key is over: what its first eight bytes
/// name, checked by nothing. `None` for bytes too short to name a range.
pub fn cache_leaf_indices(cache: &[u8]) -> Option<RangeInclusive<LeafIndex>> {
    let (first, rest) = cache.split_first_chunk()?;
    let (last, _) = rest.split_first_chunk()?;
    Some(LeafIndex::from_le_bytes(*first)..=LeafIndex::from_le_bytes(*last))
}

/// The scheme's derivation of a secret, or of a surrogate node, at `address`.
fn secrets(
    seed: &Seed,
    public_param: &internals::PublicParam,
    address: &internals::Adrs,
    out: &mut [u8],
) {
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    let mut hasher = sha3::Shake256::default();
    hasher.update(public_param);
    hasher.update(address);
    hasher.update(seed);
    hasher.finalize_xof().read(out);
}

/// The starts of the chains of the one-time key at `leaf`, into `out`, which
/// the caller wipes.
fn one_time_secrets(
    seed: &Seed,
    public_param: &internals::PublicParam,
    leaf: LeafIndex,
    out: &mut [internals::Digest; internals::V],
) {
    let address = internals::adrs(internals::ADRS_WOTS_PRF, leaf, 0, 0);
    secrets(seed, public_param, &address, out.as_flattened_mut());
}

/// The tree's node over the one-time key at `leaf`.
fn one_time_leaf(
    seed: &Seed,
    public_param: &internals::PublicParam,
    leaf: LeafIndex,
) -> internals::Digest {
    let mut values = [[0u8; internals::N]; internals::V];
    one_time_secrets(seed, public_param, leaf, &mut values);
    let mut ends = [[0u8; internals::N]; internals::V];
    let steps = internals::CHAIN_LEN - 1;
    for (chain, (start, end)) in values.iter().zip(&mut ends).enumerate() {
        *end = internals::chain(public_param, leaf, chain, 0, steps, *start);
    }
    internals::wipe(values.as_flattened_mut());
    internals::wots_pk(public_param, leaf, &ends)
}

/// The scheme's stand-in for node `index` of `level`, one with no leaf of the
/// key's range below it.
fn surrogate(
    seed: &Seed,
    public_param: &internals::PublicParam,
    level: usize,
    index: u32,
) -> internals::Digest {
    let mut out: internals::Digest = [0; internals::N];
    let address = internals::adrs(internals::ADRS_SURROGATE, 0, level as u32, index);
    secrets(seed, public_param, &address, &mut out);
    out
}

/// Node `j` of [`CACHED_LEVEL`] as `seed` gives it, for the key of public
/// parameter `public_param` over `leaves`: rebuilt from the one-time keys
/// below it, at most `2^10`. The scheme's own rule: a node with no leaf of
/// the range below it is a surrogate, derived from the seed in place of its
/// subtree. Signs nothing.
fn cached_node(
    seed: &Seed,
    public_param: &internals::PublicParam,
    leaves: &RangeInclusive<LeafIndex>,
    j: LeafIndex,
) -> internals::Digest {
    let surrogate = |level, index| surrogate(seed, public_param, level, index);
    // Whether a leaf of the range is below node `index` of `level`.
    let is_real = |level: usize, index: u32| {
        (leaves.start() >> level..=leaves.end() >> level).contains(&index)
    };

    // The level below, from its first node on: `width` nodes under node `j`.
    let first_leaf = j << CACHED_LEVEL;
    let mut nodes: Vec<internals::Digest> = (0..1u32 << CACHED_LEVEL)
        .map(|offset| {
            let leaf = first_leaf + offset;
            if leaves.contains(&leaf) {
                one_time_leaf(seed, public_param, leaf)
            } else {
                surrogate(0, leaf)
            }
        })
        .collect();
    for level in 1..=CACHED_LEVEL {
        let first = first_leaf >> level;
        nodes = nodes
            .as_chunks::<2>()
            .0
            .iter()
            .zip(first..)
            .map(|(children, index)| {
                if is_real(level, index) {
                    internals::node(public_param, level, index, children)
                } else {
                    surrogate(level, index)
                }
            })
            .collect();
    }
    nodes[0]
}

/// A leanXMSS secret key with its tree, over every leaf of its range.
///
/// The seed is wiped when the key is dropped.
pub struct SecretKey(Expanded);

enum Expanded {
    /// The scheme's own, from its level 10 up.
    Scheme(scheme::LeanXmssExpandedSecretKey),
    /// One from another level up, over leaf 0 up to a last one.
    Level(level_key::LevelKey),
}

impl std::fmt::Debug for SecretKey {
    /// The public key and the range only: the seed is secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("public_key", &self.public_key())
            .field("leaf_indices", &self.leaf_indices())
            .finish_non_exhaustive()
    }
}

impl SecretKey {
    /// The key of `seed` over the leaf indices `leaves`, both ends included.
    /// Hashes every one-time key of the range once, so its cost grows with the
    /// range's length; unless the range is every leaf, the public key is not
    /// the specification's full key. Refuses an empty range and one that ends
    /// past the last leaf.
    pub fn pruned(seed: &Seed, leaves: RangeInclusive<u64>) -> Result<Self, LeanXmssError> {
        let (first, last) = (*leaves.start(), *leaves.end());
        let empty = LeanXmssError::EmptyLeafRange { first, last };
        if first > last {
            return Err(empty);
        }
        let first = leaf_index(first)?;
        let last = leaf_index(last)?;
        scheme::LeanXmssExpandedSecretKey::pruned(seed, first..=last)
            .map(|key| Self(Expanded::Scheme(key)))
            .ok_or(empty)
    }

    /// Reloads a key from its seed, its public key and the bytes of
    /// [`SecretKey::cache_to_bytes`], without rehashing its range.
    ///
    /// `public_key` must be the key's authentic public key (the one the
    /// registry holds), never a copy stored beside the cache: the cache is
    /// checked against it, and a forged pair would let the key sign again at
    /// a leaf it already used. A forged pair is refused when it differs from
    /// the seed's tree at either end of the stored level (see the module
    /// documentation), which takes about a tenth of a second whatever the
    /// range.
    pub fn from_cache_bytes(
        seed: &Seed,
        public_key: &PublicKey,
        cache: &[u8],
    ) -> Result<Self, LeanXmssError> {
        let key = scheme::LeanXmssExpandedSecretKey::from_cache_bytes(seed, &public_key.0, cache)
            .map(|key| Self(Expanded::Scheme(key)))
            .ok_or(LeanXmssError::CacheMismatch)?;
        let leaves = key.leaf_indices();
        // `from_cache_bytes` read as many whole nodes as the range has.
        let stored = cache[CACHE_RANGE_SIZE..].as_chunks::<{ internals::N }>().0;
        let (first, last) = (leaves.start() >> CACHED_LEVEL, leaves.end() >> CACHED_LEVEL);
        let public_param = internals::pk_public_param(&public_key.0);
        let mut ends = vec![(first, *leaves.start())];
        if last != first {
            ends.push((last, *leaves.end()));
        }
        for (j, leaf_index) in ends {
            let of_seed = cached_node(seed, public_param, &leaves, j);
            if stored.get((j - first) as usize) != Some(&of_seed) {
                return Err(LeanXmssError::CacheNotOfSeed { leaf_index });
            }
        }
        Ok(key)
    }

    /// The key of `seed` over leaves `0..=last` from the nodes of one level of
    /// its tree that have a leaf of the range below them, node 0 first:
    /// ERC-8519's cache. `level` must be one of [`CACHE_LEVELS`], and `last`
    /// one below a power of two.
    ///
    /// `public_key` and the nodes are held to each other and to the seed as
    /// [`Self::from_cache_bytes`] holds them, and every node a signature's
    /// path goes through is rebuilt from the seed before it signs, so a
    /// forged one is [`LeanXmssError::CacheNotOfSeed`] then. The first
    /// signature under a node rebuilds its `2^level` leaves.
    pub fn from_level(
        seed: &Seed,
        public_key: &PublicKey,
        last: LeafIndex,
        level: usize,
        nodes: &[u8],
    ) -> Result<Self, LeanXmssError> {
        let (nodes, []) = nodes.as_chunks::<{ internals::N }>() else {
            return Err(LeanXmssError::CacheMismatch);
        };
        level_key::LevelKey::load(seed, public_key.0, last, level, nodes.to_vec())
            .map(|key| Self(Expanded::Level(key)))
    }

    /// The key's range and one level of its tree, which hold no secret: what
    /// [`Self::from_cache_bytes`] reads. `None` for a key loaded from another
    /// level ([`Self::from_level`]), which does not hold this one.
    pub fn cache_to_bytes(&self) -> Option<Vec<u8>> {
        match &self.0 {
            Expanded::Scheme(key) => Some(key.cache_to_bytes()),
            Expanded::Level(_) => None,
        }
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(match &self.0 {
            Expanded::Scheme(key) => key.public_key(),
            Expanded::Level(key) => key.public_key(),
        })
    }

    /// The leaf indices the key can sign at.
    pub fn leaf_indices(&self) -> RangeInclusive<LeafIndex> {
        match &self.0 {
            Expanded::Scheme(key) => key.leaf_indices(),
            Expanded::Level(key) => key.leaf_indices(),
        }
    }

    /// Does ahead of time what the first signature under `leaf_index`'s stored
    /// node would do: rebuild its subtree, which a key of another level
    /// ([`Self::from_level`]) keeps for the leaves after it. The scheme's own
    /// key rebuilds its small one for every signature and keeps none.
    pub fn prepare(&self, leaf_index: LeafIndex) -> Result<(), LeanXmssError> {
        match &self.0 {
            Expanded::Scheme(_) => Ok(()),
            Expanded::Level(key) => key.prepare(leaf_index),
        }
    }

    /// `xmss_sign`: the signature of `message` at `leaf_index`.
    ///
    /// Signing is deterministic, so signing the same message at the same leaf
    /// again gives the same signature; signing a *different* message at a leaf
    /// already used breaks the key, and the caller must never do it. Refuses a
    /// leaf the key holds no one-time key for, instead of the scheme crate's
    /// panic.
    pub fn sign(&self, message: &Message, leaf_index: u64) -> Result<Signature, LeanXmssError> {
        let leaf_index = self::leaf_index(leaf_index)?;
        let leaves = self.leaf_indices();
        if !leaves.contains(&leaf_index) {
            return Err(LeanXmssError::LeafOutsideKey {
                leaf_index,
                first: *leaves.start(),
                last: *leaves.end(),
            });
        }
        match &self.0 {
            Expanded::Scheme(key) => Ok(Signature(scheme::sign(key, message, leaf_index))),
            Expanded::Level(key) => key.sign(message, leaf_index),
        }
    }
}

/// The specification's `Uint64` leaf index as the scheme's `u32`, refusing
/// one past the last leaf.
fn leaf_index(index: u64) -> Result<LeafIndex, LeanXmssError> {
    LeafIndex::try_from(index).map_err(|_| LeanXmssError::LeafIndexOutOfRange(index))
}

/// `bytes` as an array of exactly `N` bytes, or the error naming `what`.
fn sized<'a, const N: usize>(
    what: &'static str,
    bytes: &'a [u8],
) -> Result<&'a [u8; N], LeanXmssError> {
    bytes.try_into().map_err(|_| LeanXmssError::WrongLength {
        what,
        expected: N,
        actual: bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: Seed = [0x5e; SEED_SIZE];

    /// A key over a handful of leaves, cheap enough for a unit test: its tree
    /// is built over the range alone, never the full `2^32`.
    fn key(leaves: RangeInclusive<u64>) -> SecretKey {
        SecretKey::pruned(&SEED, leaves).expect("a non-empty range")
    }

    fn message(byte: u8) -> Message {
        message_from_signing_root(&[byte; 32])
    }

    #[test]
    fn a_signature_verifies_and_has_the_specifications_sizes() {
        let sk = key(0..=7);
        let pk = sk.public_key();
        let signature = sk.sign(&message(1), 5).unwrap();

        assert_eq!(pk.to_bytes().len(), 40);
        let bytes = signature.to_bytes();
        assert_eq!(bytes.len(), 2264);
        // The leaf index, four bytes big endian, leads the signature.
        assert_eq!(bytes[..4], 5u32.to_be_bytes());
        assert_eq!(signature.leaf_index(), 5);
        assert_eq!(signature_leaf_index(&bytes), Ok(5));

        assert!(verify(&pk, &message(1), &signature));
        assert!(verify_bytes(&pk.to_bytes(), &message(1), &bytes));
        // Through the containers' own types, both ways.
        let container_pk = XmssPubkey::from(pk);
        let container_sig = XmssSignature::from(signature.clone());
        assert_eq!(container_sig.leaf_index(), 5);
        assert!(verify_container(&container_pk, &message(1), &container_sig));
        assert_eq!(PublicKey::from(&container_pk), pk);
        assert_eq!(Signature::from(&container_sig), signature);
    }

    #[test]
    fn signing_is_deterministic_and_round_trips_through_bytes() {
        let sk = key(10..=12);
        let first = sk.sign(&message(2), 11).unwrap();
        let again = sk.sign(&message(2), 11).unwrap();
        assert_eq!(first, again);
        let decoded = Signature::from_bytes(&first.to_bytes()).unwrap();
        assert_eq!(decoded, first);
        let pk = PublicKey::from_bytes(&sk.public_key().to_bytes()).unwrap();
        assert_eq!(pk, sk.public_key());
    }

    #[test]
    fn the_message_is_the_signing_root_then_eight_zero_bytes() {
        let root: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        let message = message_from_signing_root(&root);
        assert_eq!(message[..32], root);
        assert_eq!(message[32..], [0; 8]);
    }

    #[test]
    fn a_tampered_signature_message_or_key_is_rejected() {
        let sk = key(0..=3);
        let pk = sk.public_key();
        let signature = sk.sign(&message(3), 2).unwrap();
        let bytes = signature.to_bytes();

        // Another message.
        assert!(!verify(&pk, &message(4), &signature));
        // The padding is part of the message: a non-zero tail is another one.
        let mut padded = message(3);
        padded[39] = 1;
        assert!(!verify(&pk, &padded, &signature));

        // One flipped bit in each part of the signature: past the leaf index,
        // the randomizer, a chain value and the last path node.
        for at in [4, 4 + 20, 100, 2263] {
            let mut tampered = bytes;
            tampered[at] ^= 1;
            assert!(
                !verify_bytes(&pk.to_bytes(), &message(3), &tampered),
                "{at}"
            );
        }

        // Another key, of another seed or of the same seed's other range.
        let other_seed = SecretKey::pruned(&[0x11; SEED_SIZE], 0..=3).unwrap();
        assert!(!verify(&other_seed.public_key(), &message(3), &signature));
        let other_range = key(0..=4);
        assert_ne!(other_range.public_key(), pk);
        assert!(!verify(&other_range.public_key(), &message(3), &signature));
        let mut pk_bytes = pk.to_bytes();
        pk_bytes[0] ^= 1;
        assert!(!verify_bytes(&pk_bytes, &message(3), &bytes));
        pk_bytes[0] ^= 1;
        pk_bytes[39] ^= 1;
        assert!(!verify_bytes(&pk_bytes, &message(3), &bytes));
    }

    /// The leaf index is bound into what the signature commits to: the same
    /// signature relabelled with another leaf, the key's own or not, fails.
    #[test]
    fn a_signature_moved_to_another_leaf_is_rejected() {
        let sk = key(0..=3);
        let pk = sk.public_key();
        let mut bytes = sk.sign(&message(5), 1).unwrap().to_bytes();
        for leaf in [0u32, 2, 3, 1 << 20, u32::MAX] {
            bytes[..4].copy_from_slice(&leaf.to_be_bytes());
            assert!(!verify_bytes(&pk.to_bytes(), &message(5), &bytes), "{leaf}");
        }
    }

    #[test]
    fn bytes_of_the_wrong_length_are_refused_not_read() {
        let sk = key(0..=1);
        let pk = sk.public_key().to_bytes();
        let signature = sk.sign(&message(6), 0).unwrap().to_bytes();

        assert_eq!(
            PublicKey::from_bytes(&pk[..39]),
            Err(LeanXmssError::WrongLength {
                what: "public key",
                expected: 40,
                actual: 39,
            })
        );
        assert!(PublicKey::from_bytes(&[pk.as_slice(), &[0]].concat()).is_err());
        assert!(Signature::from_bytes(&signature[..2263]).is_err());
        assert!(Signature::from_bytes(&[signature.as_slice(), &[0]].concat()).is_err());
        assert!(Signature::from_bytes(&[]).is_err());
        assert!(signature_leaf_index(&signature[..3]).is_err());

        // Verification reads a malformed input as invalid.
        assert!(!verify_bytes(&pk[..39], &message(6), &signature));
        assert!(!verify_bytes(&pk, &message(6)[..32], &signature));
        assert!(!verify_bytes(&pk, &message(6), &signature[..2200]));
        assert!(verify_bytes(&pk, &message(6), &signature));
    }

    #[test]
    fn a_leaf_outside_the_key_is_refused_not_signed() {
        let sk = key(4..=6);
        assert_eq!(sk.leaf_indices(), 4..=6);
        assert_eq!(
            sk.sign(&message(7), 3).unwrap_err(),
            LeanXmssError::LeafOutsideKey {
                leaf_index: 3,
                first: 4,
                last: 6,
            }
        );
        assert!(matches!(
            sk.sign(&message(7), 7),
            Err(LeanXmssError::LeafOutsideKey { leaf_index: 7, .. })
        ));
        // A leaf the specification's `Uint64` can name but the scheme cannot.
        assert_eq!(
            sk.sign(&message(7), 1 << 32).unwrap_err(),
            LeanXmssError::LeafIndexOutOfRange(1 << 32)
        );
        assert!(sk.sign(&message(7), 6).is_ok());
    }

    #[test]
    fn an_empty_or_too_wide_range_is_refused() {
        assert!(matches!(
            SecretKey::pruned(&SEED, RangeInclusive::new(5, 4)),
            Err(LeanXmssError::EmptyLeafRange { first: 5, last: 4 })
        ));
        assert_eq!(
            SecretKey::pruned(&SEED, 0..=(1 << 32)).unwrap_err(),
            LeanXmssError::LeafIndexOutOfRange(1 << 32)
        );
        assert_eq!(
            SecretKey::pruned(&SEED, (1 << 32)..=(1 << 32)).unwrap_err(),
            LeanXmssError::LeafIndexOutOfRange(1 << 32)
        );
        // The last leaf of the full range is a leaf like any other.
        let top = key(u64::from(u32::MAX)..=u64::from(u32::MAX));
        let signature = top.sign(&message(8), u64::from(u32::MAX)).unwrap();
        assert_eq!(signature.to_bytes()[..4], u32::MAX.to_be_bytes());
        assert!(verify(&top.public_key(), &message(8), &signature));
    }

    #[test]
    fn a_key_reloads_from_its_cache_and_refuses_another_s() {
        let sk = key(0..=9);
        let pk = sk.public_key();
        let cache = sk.cache_to_bytes().unwrap();

        let reloaded = SecretKey::from_cache_bytes(&SEED, &pk, &cache).unwrap();
        assert_eq!(reloaded.public_key(), pk);
        assert_eq!(reloaded.leaf_indices(), 0..=9);
        let signature = reloaded.sign(&message(9), 9).unwrap();
        assert_eq!(signature, sk.sign(&message(9), 9).unwrap());
        assert!(verify(&pk, &message(9), &signature));

        // Another seed, another public key, or a damaged cache.
        assert_eq!(
            SecretKey::from_cache_bytes(&[0x11; SEED_SIZE], &pk, &cache).unwrap_err(),
            LeanXmssError::CacheMismatch
        );
        let other = key(0..=8).public_key();
        assert!(SecretKey::from_cache_bytes(&SEED, &other, &cache).is_err());
        assert!(SecretKey::from_cache_bytes(&SEED, &pk, &cache[..cache.len() - 1]).is_err());
        assert!(SecretKey::from_cache_bytes(&SEED, &pk, &[]).is_err());
        let mut damaged = cache.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(SecretKey::from_cache_bytes(&SEED, &pk, &damaged).is_err());
    }

    /// The stored level rebuilt from the seed is leanVM's own, whole
    /// subtrees and the surrogates of cut ones alike: ranges that start, end
    /// or fit inside one node of it, and both ends of the tree.
    #[test]
    fn a_stored_node_is_the_one_its_seed_gives() {
        let top = u32::MAX;
        for leaves in [0..=0, 0..=15, 7..=1023, 1000..=3000, top - 1030..=top] {
            let key = key(u64::from(*leaves.start())..=u64::from(*leaves.end()));
            let cache = key.cache_to_bytes().unwrap();
            assert_eq!(cache_leaf_indices(&cache), Some(leaves.clone()));
            let public_key = key.public_key();
            let public_param = internals::pk_public_param(&public_key.0);
            let stored = cache[CACHE_RANGE_SIZE..].as_chunks::<{ internals::N }>().0;
            for (j, node) in (leaves.start() >> CACHED_LEVEL..).zip(stored) {
                let rebuilt = cached_node(&SEED, public_param, &leaves, j);
                assert_eq!(rebuilt, *node, "{leaves:?} node {j}");
            }
            assert!(SecretKey::from_cache_bytes(&SEED, &public_key, &cache).is_ok());
        }
    }

    #[test]
    fn a_public_key_names_its_seed_and_its_range() {
        let public_key = key(0..=9).public_key();
        assert!(is_key_of(&SEED, &public_key, &(0..=9)));
        assert!(!is_key_of(&SEED, &public_key, &(0..=10)));
        assert!(!is_key_of(&[0x11; SEED_SIZE], &public_key, &(0..=9)));
        // The root, the key's second half, is not bound: only the parameter
        // half is read.
        let mut bytes = public_key.to_bytes();
        let root_at = bytes.len() - internals::N;
        bytes[root_at] ^= 1;
        let other_root = PublicKey::from_bytes(&bytes).unwrap();
        assert!(is_key_of(&SEED, &other_root, &(0..=9)));
    }

    /// A public key and a cache forged together, the seed's own public
    /// parameter kept: every check that does not go back to the seed passes,
    /// and the key would sign at the seed's one-time keys under another root.
    /// Refused whichever end of the stored level was changed, and fast.
    #[test]
    fn a_cache_and_public_key_that_agree_but_are_not_the_seeds_are_refused() {
        let leaves = 0..=3000;
        let key = key(leaves);
        let cache = key.cache_to_bytes().unwrap();
        let last_node = cache.len() - internals::N;
        for (at, leaf_index) in [(CACHE_RANGE_SIZE, 0), (last_node, 3000)] {
            let mut forged = cache.clone();
            forged[at] ^= 1;
            let public_key = forged_public_key(&key, &forged);
            assert!(
                scheme::LeanXmssExpandedSecretKey::from_cache_bytes(&SEED, &public_key.0, &forged)
                    .is_some(),
                "the forged pair agrees with itself"
            );
            let started = std::time::Instant::now();
            assert_eq!(
                SecretKey::from_cache_bytes(&SEED, &public_key, &forged).unwrap_err(),
                LeanXmssError::CacheNotOfSeed { leaf_index }
            );
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
        }
    }

    /// The public key of `key`'s parameter whose root is the one `cache`'s
    /// stored level hashes to, every node above the level as the scheme
    /// computes it.
    fn forged_public_key(key: &SecretKey, cache: &[u8]) -> PublicKey {
        let public_key = key.public_key();
        let public_param = internals::pk_public_param(&public_key.0);
        let mut nodes = cache[CACHE_RANGE_SIZE..]
            .as_chunks::<{ internals::N }>()
            .0
            .to_vec();
        for level in CACHED_LEVEL + 1..=scheme::LOG_LIFETIME {
            if !nodes.len().is_multiple_of(2) {
                // The range starts at leaf 0, so what is missing is to the
                // right: the surrogate the seed puts there.
                nodes.push(surrogate_of(
                    &SEED,
                    public_param,
                    level - 1,
                    nodes.len() as u32,
                ));
            }
            nodes = nodes
                .as_chunks::<2>()
                .0
                .iter()
                .zip(0..)
                .map(|(children, index)| internals::node(public_param, level, index, children))
                .collect();
        }
        // The root is the key's second half (`P || root`).
        let mut bytes = public_key.to_bytes();
        let root_at = bytes.len() - internals::N;
        bytes[root_at..].copy_from_slice(&nodes[0]);
        PublicKey::from_bytes(&bytes).unwrap()
    }

    fn surrogate_of(
        seed: &Seed,
        public_param: &internals::PublicParam,
        level: usize,
        index: u32,
    ) -> internals::Digest {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let address = internals::adrs(internals::ADRS_SURROGATE, 0, level as u32, index);
        let mut hasher = sha3::Shake256::default();
        hasher.update(public_param);
        hasher.update(&address);
        hasher.update(seed);
        let mut out = [0; internals::N];
        hasher.finalize_xof().read(&mut out);
        out
    }

    /// eth2-val-tools' known answer (its ERC-8519 keystore vectors, at its
    /// leanVM 0.25 commit a75bec2f): the public key, over leaves `0..=15`, of
    /// the leanXMSS seed ERC-8517 expands from the account seed of
    /// `m/5326/3600/1/0/0` of the BIP-39 test mnemonic. Another implementation
    /// of the same scheme gets the same key from the same seed and range.
    #[test]
    fn a_pruned_key_matches_eth2_val_tools_known_answer() {
        let seed: Seed =
            hex::decode("aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e")
                .unwrap()
                .try_into()
                .unwrap();
        let key = SecretKey::pruned(&seed, 0..=15).unwrap();
        assert_eq!(
            hex::encode(key.public_key().to_bytes()),
            "2800e8e0ff40c6fe75454b44d343a50f126e1d06a7bf79c61f70c4fa58f1ada34499a949a72a7b58"
        );
    }

    #[test]
    fn the_debug_output_holds_no_seed() {
        let sk = key(0..=1);
        let debug = format!("{sk:?}");
        assert!(debug.contains("leaf_indices"));
        assert!(!debug.contains("5e, 5e") && !debug.contains("94, 94"));
    }
}
