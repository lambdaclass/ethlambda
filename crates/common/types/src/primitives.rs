/// Convenience wrapper for SSZ merkle hashing with the default Sha2 hasher.
///
/// All types that derive `libssz_derive::HashTreeRoot` automatically implement this
/// via blanket impl, so callers can use `value.hash_tree_root()` without passing
/// a hasher explicitly.
pub trait HashTreeRoot: libssz_merkle::HashTreeRoot {
    fn hash_tree_root(&self) -> H256 {
        #[cfg(feature = "root-counter")]
        hash_tree_roots_computed::count();
        H256(libssz_merkle::HashTreeRoot::hash_tree_root(
            self,
            &libssz_merkle::Sha2Hasher,
        ))
    }
}

impl<T: libssz_merkle::HashTreeRoot> HashTreeRoot for T {}

/// With the test-only `root-counter` feature: how many roots of any type this
/// thread has computed through [`HashTreeRoot::hash_tree_root`].
///
/// The counterpart of `beacon::containers::message_roots_computed`, which sees
/// only a `SignedBeaconBlock`'s message root. A lean `Block` is merkleized
/// through this trait directly, so a test showing a lean code path computes
/// no root on its thread reads this one. A build without the feature, every
/// shipped one, compiles none of it.
#[cfg(feature = "root-counter")]
pub mod hash_tree_roots_computed {
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn count() {
        COUNT.with(|count| count.set(count.get() + 1));
    }

    /// How many roots the calling thread has computed so far.
    pub fn on_this_thread() -> u64 {
        COUNT.with(Cell::get)
    }
}

/// Byte length of a consensus SSZ hash/root digest.
pub const HASH_SIZE: usize = 32;

/// Hex digit length of a consensus SSZ hash/root digest (without `"0x"` prefix).
pub const HASH_HEX_LEN: usize = HASH_SIZE * 2;

pub type ByteList<const N: usize> = libssz_types::SszList<u8, N>;

/// 256-bit hash digest used as a block root, state root, etc.
///
/// Encoded as a fixed 32-byte array (transparent SSZ wrapper).
/// Serialized as a `"0x..."` hex string.
#[derive(
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    libssz_derive::SszEncode,
    libssz_derive::SszDecode,
)]
#[ssz(transparent)]
pub struct H256(pub [u8; 32]);

/// Written out rather than derived so that `is_basic_type` can say `true`. A
/// `Bytes32` is composite in the specification, and libssz answers `false` for
/// `[u8; 32]`, but at exactly one chunk wide packing the elements and giving
/// each a leaf build the same tree. Saying `false` would keep the root and have
/// a tree-backed list cache a second copy of every element (see
/// `ethlambda_ssz_tree`).
impl libssz_merkle::HashTreeRoot for H256 {
    fn hash_tree_root(&self, hasher: &impl libssz_merkle::Sha256Hasher) -> libssz_merkle::Node {
        libssz_merkle::HashTreeRoot::hash_tree_root(&self.0, hasher)
    }

    #[inline]
    fn is_basic_type() -> bool {
        true
    }
}

/// Through `collect_str`, which serde_json writes straight into its output:
/// no intermediate `String`, and the hex is one 66-byte `write_str` (see
/// [`Display`](std::fmt::Display)). Other serializers fall back to
/// `serialize_str(&self.to_string())`, the same text.
impl serde::Serialize for H256 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for H256 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let s = String::deserialize(deserializer)?;
        Self::from_hex_str(&s).map_err(D::Error::custom)
    }
}

/// Error returned by [`H256::from_hex_str`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexDecodeError {
    InvalidHex,
    InvalidLength(usize),
}

impl std::fmt::Display for HexDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidHex => f.write_str("H256: invalid hex string"),
            Self::InvalidLength(got) => write!(f, "H256: expected 32 bytes, got {got}"),
        }
    }
}

impl std::error::Error for HexDecodeError {}

impl H256 {
    pub const ZERO: Self = Self([0u8; 32]);

    /// Every byte set to `byte`.
    ///
    /// Test fixtures want a hash that is obviously not the zero hash and is
    /// obviously not any other fixture's hash, which one repeated byte gives
    /// while staying short enough to read at a call site.
    pub const fn repeat_byte(byte: u8) -> Self {
        Self([byte; 32])
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn try_from_slice(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(Self(arr))
    }

    pub fn from_slice(bytes: &[u8]) -> Self {
        let arr: [u8; 32] = bytes
            .try_into()
            .expect("H256::from_slice requires exactly 32 bytes");
        Self(arr)
    }

    /// Parses a hex-encoded hash with an optional `"0x"` prefix without heap
    /// allocation.
    pub fn from_hex_str(s: &str) -> Result<Self, HexDecodeError> {
        let hex_str = s.strip_prefix("0x").unwrap_or(s);
        if hex_str.len() == 64 {
            let mut arr = [0u8; 32];
            hex::decode_to_slice(hex_str, &mut arr).map_err(|_| HexDecodeError::InvalidHex)?;
            return Ok(Self(arr));
        }
        if hex_str.len().is_multiple_of(2) && hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            Err(HexDecodeError::InvalidLength(hex_str.len() / 2))
        } else {
            Err(HexDecodeError::InvalidHex)
        }
    }
}

impl From<[u8; 32]> for H256 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<H256> for [u8; 32] {
    fn from(h: H256) -> Self {
        h.0
    }
}

/// The 64 digits, unprefixed, built in a stack buffer and written in one
/// call rather than one `write!` per byte. Ignores the formatter's flags
/// (width, `#`), as the per-byte writes did.
impl std::fmt::LowerHex for H256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut digits = [0u8; std::mem::size_of::<Self>() * 2];
        crate::beacon::serde_helpers::encode_hex_lower(&self.0, &mut digits);
        f.write_str(std::str::from_utf8(&digits).map_err(|_| std::fmt::Error)?)
    }
}

/// `0x` and the 64 digits, written in one call through
/// [`HexPrefixed`](crate::beacon::serde_helpers::HexPrefixed).
impl std::fmt::Display for H256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&crate::beacon::serde_helpers::HexPrefixed(&self.0), f)
    }
}

/// Same as [`Display`](std::fmt::Display), rather than derived.
///
/// A derived `Debug` prints the inner array, so a hash comes out as 32 decimal
/// numbers: unreadable on its own, and unreadable in bulk inside the `Debug` of
/// a container holding thousands of roots. Assertion failures in the spec suites
/// print roots this way, so the hex is the whole point. Truncate at a call site
/// that wants it short with [`crate::ShortRoot`].
impl std::fmt::Debug for H256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h256_serialize_has_0x_prefix() {
        let h = H256([0xab; 32]);
        let json = serde_json::to_string(&h).unwrap();
        assert!(json.starts_with("\"0x"), "expected 0x prefix, got: {json}");
    }

    #[test]
    fn h256_roundtrip_serialization() {
        let h = H256([0xab; 32]);
        let json = serde_json::to_string(&h).unwrap();
        let deserialized: H256 = serde_json::from_str(&json).unwrap();
        assert_eq!(h, deserialized);
    }

    #[test]
    fn h256_deserialize_without_prefix() {
        let hex_str = format!("\"{}\"", hex::encode([0xcd; 32]));
        let h: H256 = serde_json::from_str(&hex_str).unwrap();
        assert_eq!(h, H256([0xcd; 32]));
    }

    /// Not the derived `Debug`, which would print the inner array as 32 decimal
    /// numbers. Spec-suite assertion failures print roots through `Debug`, so
    /// this is the difference between a readable diff and an unreadable one.
    #[test]
    fn h256_debug_is_the_same_hex_as_display() {
        let h = H256::repeat_byte(0xab);
        assert_eq!(format!("{h:?}"), format!("{h}"));
        assert_eq!(format!("{h:?}"), format!("0x{}", "ab".repeat(32)));
    }

    /// Every byte value through each of the three hex writers, against
    /// `hex::encode`: the JSON string, `Display` (prefixed) and `LowerHex`
    /// (not).
    #[test]
    fn h256_hex_writers_are_hex_encode() {
        for first in (0..=u8::MAX).step_by(32) {
            let bytes: [u8; 32] = std::array::from_fn(|i| first.wrapping_add(i as u8));
            let h = H256(bytes);
            let digits = hex::encode(bytes);
            assert_eq!(format!("{h:x}"), digits);
            assert_eq!(format!("0x{h:x}"), format!("{h}"));
            assert_eq!(h.to_string(), format!("0x{digits}"));
            assert_eq!(
                serde_json::to_string(&h).unwrap(),
                format!("\"0x{digits}\"")
            );
        }
    }

    #[test]
    fn h256_from_slice_exact_32_bytes() {
        let bytes = [0x42u8; 32];
        let h = H256::from_slice(&bytes);
        assert_eq!(h.0, bytes);
    }

    #[test]
    #[should_panic(expected = "H256::from_slice requires exactly 32 bytes")]
    fn h256_from_slice_too_short() {
        H256::from_slice(&[0u8; 31]);
    }

    #[test]
    #[should_panic(expected = "H256::from_slice requires exactly 32 bytes")]
    fn h256_from_slice_too_long() {
        H256::from_slice(&[0u8; 33]);
    }

    #[test]
    fn h256_try_from_slice_and_from_hex_str() {
        let expected = H256::repeat_byte(0xab);
        assert_eq!(H256::try_from_slice(&[0xab; 32]), Some(expected));
        assert_eq!(H256::try_from_slice(&[0xab; 31]), None);
        assert_eq!(H256::try_from_slice(&[0xab; 33]), None);

        let raw = "ab".repeat(HASH_SIZE);
        assert_eq!(H256::from_hex_str(&raw), Ok(expected));
        assert_eq!(H256::from_hex_str(&format!("0x{raw}")), Ok(expected));
        assert_eq!(
            H256::from_hex_str("0xzzzz"),
            Err(HexDecodeError::InvalidHex)
        );
        assert_eq!(H256::from_hex_str("0xabc"), Err(HexDecodeError::InvalidHex));
        assert_eq!(
            H256::from_hex_str(&format!("0x{}", "zz".repeat(32))),
            Err(HexDecodeError::InvalidHex)
        );
        assert_eq!(
            H256::from_hex_str("0xab"),
            Err(HexDecodeError::InvalidLength(1))
        );
        assert_eq!(
            H256::from_hex_str("0x"),
            Err(HexDecodeError::InvalidLength(0))
        );
        assert_eq!(
            H256::from_hex_str(&format!("0x{}", "ab".repeat(33))),
            Err(HexDecodeError::InvalidLength(33))
        );
        assert_eq!(
            HexDecodeError::InvalidHex.to_string(),
            "H256: invalid hex string"
        );
        assert_eq!(
            HexDecodeError::InvalidLength(1).to_string(),
            "H256: expected 32 bytes, got 1"
        );
    }

    /// Reporting `H256` as basic must not change any root: a collection of it
    /// merkleizes like one of the plain arrays it wraps.
    mod basic_type {
        use super::*;
        use libssz_types::{SszList, SszVector};

        #[derive(libssz_derive::HashTreeRoot)]
        struct WithH256 {
            list: SszList<H256, 64>,
            vector: SszVector<H256, 8>,
            tail: u64,
        }

        #[derive(libssz_derive::HashTreeRoot)]
        struct WithArrays {
            list: SszList<[u8; 32], 64>,
            vector: SszVector<[u8; 32], 8>,
            tail: u64,
        }

        fn items(n: usize) -> Vec<[u8; 32]> {
            (0..n).map(|i| [i as u8 ^ 0x5a; 32]).collect()
        }

        #[test]
        fn h256_reports_basic_so_its_lists_pack() {
            assert!(<H256 as libssz_merkle::HashTreeRoot>::is_basic_type());
        }

        #[test]
        fn list_and_vector_of_h256_hash_like_arrays() {
            for n in [0, 1, 2, 3, 33, 64] {
                let arrays = items(n);
                let hashes: Vec<H256> = arrays.iter().copied().map(H256).collect();
                let a = SszList::<[u8; 32], 64>::try_from(arrays).unwrap();
                let h = SszList::<H256, 64>::try_from(hashes).unwrap();
                assert_eq!(
                    HashTreeRoot::hash_tree_root(&a),
                    HashTreeRoot::hash_tree_root(&h),
                    "list of {n}"
                );
            }
            let arrays = items(8);
            let hashes: Vec<H256> = arrays.iter().copied().map(H256).collect();
            let a = SszVector::<[u8; 32], 8>::try_from(arrays).unwrap();
            let h = SszVector::<H256, 8>::try_from(hashes).unwrap();
            assert_eq!(
                HashTreeRoot::hash_tree_root(&a),
                HashTreeRoot::hash_tree_root(&h)
            );
        }

        #[test]
        fn a_container_holding_h256_collections_keeps_its_root() {
            let arrays = items(8);
            let hashes: Vec<H256> = arrays.iter().copied().map(H256).collect();
            let with_arrays = WithArrays {
                list: arrays.clone().try_into().unwrap(),
                vector: arrays.try_into().unwrap(),
                tail: 7,
            };
            let with_h256 = WithH256 {
                list: hashes.clone().try_into().unwrap(),
                vector: hashes.try_into().unwrap(),
                tail: 7,
            };
            assert_eq!(
                HashTreeRoot::hash_tree_root(&with_arrays),
                HashTreeRoot::hash_tree_root(&with_h256)
            );
        }

        /// The lean state's `H256` lists go through the same path.
        #[test]
        fn lean_state_root_is_unchanged_by_the_basic_report() {
            use crate::state::State;
            let mut state = State::from_genesis(0, Vec::new());
            let hashes: Vec<H256> = items(5).into_iter().map(H256).collect();
            state.historical_block_hashes = hashes.try_into().unwrap();
            let mirror = SszList::<[u8; 32], 262_144>::try_from(items(5)).unwrap();
            let expected =
                libssz_merkle::HashTreeRoot::hash_tree_root(&mirror, &libssz_merkle::Sha2Hasher);
            let got = libssz_merkle::HashTreeRoot::hash_tree_root(
                &state.historical_block_hashes,
                &libssz_merkle::Sha2Hasher,
            );
            assert_eq!(got, expected);
            // The container root is computed and stable across calls.
            assert_eq!(
                HashTreeRoot::hash_tree_root(&state),
                HashTreeRoot::hash_tree_root(&state.clone())
            );
        }
    }
}
