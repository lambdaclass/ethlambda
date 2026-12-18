//! Progressive collections with a `LIMIT` (consensus-specs #5642).
//!
//! A progressive list or bitlist (EIP-7916) is merkleized without a limit:
//! its root is `mix_in_length(merkleize_progressive(chunks), len)` whatever
//! the bound, so a bound changes no root. Since v1.7.0-beta.6 the
//! specification still gives most of them one (`class Attestations(
//! ProgressiveList[Attestation]): LIMIT = MAX_ATTESTATIONS_ELECTRA`), which
//! deserialization enforces: a value holding more elements does not decode.
//! That replaced the length assertions the state transition and the gossip
//! rules used to make on such lists.
//!
//! [`BoundedProgressiveList`] and [`BoundedProgressiveBitlist`] are libssz's
//! [`ProgressiveList`] and [`ProgressiveBitlist`] with that check added to
//! decoding and to construction from a `Vec` (which JSON input goes
//! through). The bound is a [`Length`] marker, as for [`super::preset_sized`]'s
//! collections, since several limits differ between the presets. Both
//! dereference to the libssz type, so code reading or appending to one reads
//! as it did before. An append is not checked, and neither is wrapping a
//! libssz value (`From<ProgressiveList<T>>`): a list this node builds that way
//! is bounded by whatever builds it, as before.
//!
//! A progressive list whose specification sets `LIMIT = None` (the registry,
//! the balances, the pending queues) stays a plain [`ProgressiveList`].

use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use libssz::{DecodeError, SszDecode, SszEncode, decode_list_with_max};
use libssz_merkle::{HashTreeRoot, Node, Sha256Hasher};
use libssz_types::{ProgressiveBitlist, ProgressiveList, TypeError};

use crate::beacon::preset::Length;

/// A [`ProgressiveList`] of at most `L::get()` elements.
pub struct BoundedProgressiveList<T, L> {
    list: ProgressiveList<T>,
    limit: PhantomData<fn() -> L>,
}

/// A [`ProgressiveBitlist`] of at most `L::get()` bits.
pub struct BoundedProgressiveBitlist<L> {
    bits: ProgressiveBitlist,
    limit: PhantomData<fn() -> L>,
}

// The derives would bound `L` too, which a marker type need not satisfy.

impl<T: Clone, L> Clone for BoundedProgressiveList<T, L> {
    fn clone(&self) -> Self {
        Self::wrap(self.list.clone())
    }
}

impl<T: PartialEq, L> PartialEq for BoundedProgressiveList<T, L> {
    fn eq(&self, other: &Self) -> bool {
        self.list == other.list
    }
}

impl<T: Eq, L> Eq for BoundedProgressiveList<T, L> {}

impl<T: core::hash::Hash, L> core::hash::Hash for BoundedProgressiveList<T, L> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.list.hash(state);
    }
}

impl<T: core::fmt::Debug, L> core::fmt::Debug for BoundedProgressiveList<T, L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("BoundedProgressiveList")
            .field(&&*self.list)
            .finish()
    }
}

impl<T, L> Default for BoundedProgressiveList<T, L> {
    fn default() -> Self {
        Self::wrap(ProgressiveList::new())
    }
}

impl<L> Clone for BoundedProgressiveBitlist<L> {
    fn clone(&self) -> Self {
        Self::wrap(self.bits.clone())
    }
}

impl<L> PartialEq for BoundedProgressiveBitlist<L> {
    fn eq(&self, other: &Self) -> bool {
        self.bits == other.bits
    }
}

impl<L> Eq for BoundedProgressiveBitlist<L> {}

impl<L> core::hash::Hash for BoundedProgressiveBitlist<L> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bits.hash(state);
    }
}

impl<L> core::fmt::Debug for BoundedProgressiveBitlist<L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("BoundedProgressiveBitlist")
            .field(&self.bits)
            .finish()
    }
}

impl<L> Default for BoundedProgressiveBitlist<L> {
    fn default() -> Self {
        Self::wrap(ProgressiveBitlist::new())
    }
}

impl<T, L> BoundedProgressiveList<T, L> {
    fn wrap(list: ProgressiveList<T>) -> Self {
        Self {
            list,
            limit: PhantomData,
        }
    }

    /// An empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// The elements, without the bound.
    pub fn into_inner(self) -> Vec<T> {
        self.list.into_inner()
    }
}

impl<T: Clone, L: Length> BoundedProgressiveList<T, L> {
    /// The elements of a [`PresetList`](super::preset_sized::PresetList) with
    /// the same bound, which therefore fit without a check.
    pub fn within_bound_of(list: &super::preset_sized::PresetList<T, L>) -> Self {
        Self::wrap(ProgressiveList::from(list.to_vec()))
    }
}

impl<L> BoundedProgressiveBitlist<L> {
    fn wrap(bits: ProgressiveBitlist) -> Self {
        Self {
            bits,
            limit: PhantomData,
        }
    }

    /// An empty bitlist.
    pub fn new() -> Self {
        Self::default()
    }

    /// `len` zero bits. Not checked against the bound, like an append: the
    /// caller sizes it from what it builds.
    pub fn with_length(len: usize) -> Self {
        Self::wrap(ProgressiveBitlist::with_length(len))
    }
}

impl<T, L> Deref for BoundedProgressiveList<T, L> {
    type Target = ProgressiveList<T>;

    fn deref(&self) -> &ProgressiveList<T> {
        &self.list
    }
}

impl<T, L> DerefMut for BoundedProgressiveList<T, L> {
    fn deref_mut(&mut self) -> &mut ProgressiveList<T> {
        &mut self.list
    }
}

impl<L> Deref for BoundedProgressiveBitlist<L> {
    type Target = ProgressiveBitlist;

    fn deref(&self) -> &ProgressiveBitlist {
        &self.bits
    }
}

impl<L> DerefMut for BoundedProgressiveBitlist<L> {
    fn deref_mut(&mut self) -> &mut ProgressiveBitlist {
        &mut self.bits
    }
}

fn check_bound(len: usize, max: usize) -> Result<(), TypeError> {
    if len > max {
        return Err(TypeError::OverCapacity { max, got: len });
    }
    Ok(())
}

/// Rejects an encoded bitlist longer than `max` bits from its bytes alone.
///
/// [`ProgressiveBitlist::from_ssz_bytes`] copies the whole input before its
/// length is known, so decoding first and checking after would allocate as
/// much as a peer chooses to send. The delimiter bit in the last byte fixes
/// the length, which no bitlist of at most `max` bits puts past byte
/// `max / 8 + 1`. An encoding without a delimiter is left to libssz, which
/// rejects it with its own error.
fn check_encoded_bitlist_bound(bytes: &[u8], max: usize) -> Result<(), DecodeError> {
    let Some(&last_byte) = bytes.last().filter(|&&byte| byte != 0) else {
        return Ok(());
    };
    let max_bytes = (max / 8).saturating_add(1);
    if bytes.len() > max_bytes {
        return Err(DecodeError::InvalidByteLength {
            expected: max,
            got: bytes.len().saturating_mul(8),
        });
    }
    // `bytes.len() - 1 <= max / 8`, so this is at most `max / 8 * 8 + 7`,
    // which fits in a `usize`.
    let bit_len = (bytes.len() - 1) * 8 + (7 - last_byte.leading_zeros() as usize);
    if bit_len > max {
        return Err(DecodeError::InvalidByteLength {
            expected: max,
            got: bit_len,
        });
    }
    Ok(())
}

/// Checked: JSON input reaches the type through this conversion.
impl<T, L: Length> TryFrom<Vec<T>> for BoundedProgressiveList<T, L> {
    type Error = TypeError;

    fn try_from(items: Vec<T>) -> Result<Self, TypeError> {
        check_bound(items.len(), L::get())?;
        Ok(Self::wrap(ProgressiveList::from(items)))
    }
}

/// Unchecked, like an append: the caller vouches for the bound.
impl<T, L> From<ProgressiveList<T>> for BoundedProgressiveList<T, L> {
    fn from(list: ProgressiveList<T>) -> Self {
        Self::wrap(list)
    }
}

/// Unchecked, like [`BoundedProgressiveBitlist::with_length`].
impl<L> From<ProgressiveBitlist> for BoundedProgressiveBitlist<L> {
    fn from(bits: ProgressiveBitlist) -> Self {
        Self::wrap(bits)
    }
}

impl<T, L> IntoIterator for BoundedProgressiveList<T, L> {
    type Item = T;
    type IntoIter = <ProgressiveList<T> as IntoIterator>::IntoIter;

    fn into_iter(self) -> Self::IntoIter {
        self.list.into_iter()
    }
}

impl<'a, T, L> IntoIterator for &'a BoundedProgressiveList<T, L> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.list.iter()
    }
}

impl<T: SszEncode, L> SszEncode for BoundedProgressiveList<T, L> {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn encoded_len(&self) -> usize {
        self.list.encoded_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.list.ssz_append(buf);
    }
}

impl<T: SszDecode, L: Length> SszDecode for BoundedProgressiveList<T, L> {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_list_with_max(bytes, L::get()).map(|items| Self::wrap(ProgressiveList::from(items)))
    }
}

impl<T: HashTreeRoot + SszEncode, L> HashTreeRoot for BoundedProgressiveList<T, L> {
    fn hash_tree_root(&self, hasher: &impl Sha256Hasher) -> Node {
        self.list.hash_tree_root(hasher)
    }
}

impl<L> SszEncode for BoundedProgressiveBitlist<L> {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn encoded_len(&self) -> usize {
        self.bits.encoded_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.bits.ssz_append(buf);
    }
}

impl<L: Length> SszDecode for BoundedProgressiveBitlist<L> {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let max = L::get();
        check_encoded_bitlist_bound(bytes, max)?;
        let bits = ProgressiveBitlist::from_ssz_bytes(bytes)?;
        // The check above already rules this out; kept so a mistake there
        // cannot let an oversized bitlist through.
        if bits.len() > max {
            return Err(DecodeError::InvalidByteLength {
                expected: max,
                got: bits.len(),
            });
        }
        Ok(Self::wrap(bits))
    }
}

impl<L> HashTreeRoot for BoundedProgressiveBitlist<L> {
    fn hash_tree_root(&self, hasher: &impl Sha256Hasher) -> Node {
        self.bits.hash_tree_root(hasher)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::preset::Const;
    use crate::beacon::primitives::HashTreeRoot as RootOf;

    type Three = BoundedProgressiveList<u64, Const<3>>;
    type ThreeBits = BoundedProgressiveBitlist<Const<3>>;

    #[test]
    fn a_list_at_its_limit_decodes_and_keeps_the_unbounded_root() {
        let unbounded = ProgressiveList::from(vec![1u64, 2, 3]);
        let bytes = unbounded.to_ssz();
        let bounded = Three::from_ssz_bytes(&bytes).expect("three elements fit");
        assert_eq!(bounded.to_ssz(), bytes);
        assert_eq!(
            RootOf::hash_tree_root(&bounded),
            RootOf::hash_tree_root(&unbounded)
        );
    }

    #[test]
    fn a_list_past_its_limit_does_not_decode() {
        let bytes = ProgressiveList::from(vec![1u64, 2, 3, 4]).to_ssz();
        assert!(Three::from_ssz_bytes(&bytes).is_err());
    }

    #[test]
    fn a_list_of_variable_size_elements_past_its_limit_does_not_decode() {
        type Two = BoundedProgressiveList<ProgressiveList<u8>, Const<2>>;
        let element = || ProgressiveList::from(vec![7u8]);
        let at_limit = ProgressiveList::from(vec![element(), element()]).to_ssz();
        let over_limit = ProgressiveList::from(vec![element(), element(), element()]).to_ssz();
        assert!(Two::from_ssz_bytes(&at_limit).is_ok());
        assert!(Two::from_ssz_bytes(&over_limit).is_err());
    }

    #[test]
    fn a_zero_limit_takes_only_the_empty_list() {
        type Nothing = BoundedProgressiveList<u64, Const<0>>;
        assert!(Nothing::from_ssz_bytes(&[]).is_ok());
        let one = ProgressiveList::from(vec![1u64]).to_ssz();
        assert!(Nothing::from_ssz_bytes(&one).is_err());
        assert!(Nothing::try_from(vec![1u64]).is_err());
    }

    #[test]
    fn construction_from_a_vec_is_checked() {
        assert!(Three::try_from(vec![1, 2, 3]).is_ok());
        assert!(Three::try_from(vec![1, 2, 3, 4]).is_err());
    }

    #[test]
    fn a_bitlist_past_its_limit_does_not_decode() {
        let mut at_limit = ProgressiveBitlist::with_length(3);
        at_limit.set(2, true).unwrap();
        let bytes = at_limit.to_ssz();
        let bounded = ThreeBits::from_ssz_bytes(&bytes).expect("three bits fit");
        assert_eq!(
            RootOf::hash_tree_root(&bounded),
            RootOf::hash_tree_root(&at_limit)
        );

        let over_limit = ProgressiveBitlist::with_length(4).to_ssz();
        assert!(ThreeBits::from_ssz_bytes(&over_limit).is_err());
    }

    fn over(expected: usize, got: usize) -> Result<(), DecodeError> {
        Err(DecodeError::InvalidByteLength { expected, got })
    }

    /// The pre-decode check on its own: these cases also fail the check after
    /// decoding, so only a direct call shows they are refused before libssz
    /// copies the input. An overlong input reports its byte length in bits.
    #[test]
    fn an_oversized_bitlist_is_refused_from_its_encoding() {
        assert_eq!(check_encoded_bitlist_bound(&[0x00, 0x01], 8), Ok(()));
        assert_eq!(check_encoded_bitlist_bound(&[0x00, 0x02], 8), over(8, 9));
        assert_eq!(
            check_encoded_bitlist_bound(&[0x00, 0x00, 0x01], 8),
            over(8, 24)
        );
        // Past `SmallVec`'s 64 inline bytes, where the copy would reach the heap.
        assert_eq!(
            check_encoded_bitlist_bound(&[0xff; 4096], 8),
            over(8, 4096 * 8)
        );

        assert_eq!(check_encoded_bitlist_bound(&[0x01], 0), Ok(()));
        assert_eq!(check_encoded_bitlist_bound(&[0x02], 0), over(0, 1));
        assert_eq!(check_encoded_bitlist_bound(&[0x00, 0x01], 0), over(0, 16));

        // No delimiter: left for libssz to refuse.
        assert_eq!(check_encoded_bitlist_bound(&[], 8), Ok(()));
        assert_eq!(check_encoded_bitlist_bound(&[0x00], 8), Ok(()));
        assert_eq!(check_encoded_bitlist_bound(&[0x00; 4096], 8), Ok(()));
    }

    #[test]
    fn a_bitlist_decodes_up_to_its_limit_and_no_further() {
        type EightBits = BoundedProgressiveBitlist<Const<8>>;
        type NoBits = BoundedProgressiveBitlist<Const<0>>;

        let eight = EightBits::from_ssz_bytes(&[0x00, 0x01]).expect("eight bits fit");
        assert_eq!(eight.len(), 8);
        assert_eq!(
            EightBits::from_ssz_bytes(&[0x00, 0x02]).unwrap_err(),
            DecodeError::InvalidByteLength {
                expected: 8,
                got: 9
            }
        );
        assert_eq!(
            EightBits::from_ssz_bytes(&[0x00, 0x00, 0x01]).unwrap_err(),
            DecodeError::InvalidByteLength {
                expected: 8,
                got: 24
            }
        );

        let empty = NoBits::from_ssz_bytes(&[0x01]).expect("an empty bitlist fits");
        assert_eq!(empty.len(), 0);
        assert!(NoBits::from_ssz_bytes(&[0x02]).is_err());
        assert!(NoBits::from_ssz_bytes(&[0x00, 0x01]).is_err());
    }

    #[test]
    fn an_encoding_without_a_delimiter_fails_as_libssz_fails_it() {
        type EightBits = BoundedProgressiveBitlist<Const<8>>;
        for bytes in [&[][..], &[0x00], &[0x00; 4096]] {
            assert_eq!(
                EightBits::from_ssz_bytes(bytes).unwrap_err(),
                ProgressiveBitlist::from_ssz_bytes(bytes).unwrap_err()
            );
            assert_eq!(
                EightBits::from_ssz_bytes(bytes).unwrap_err(),
                DecodeError::MissingDelimiterBit
            );
        }
    }

    /// Every one- and two-byte encoding is accepted or refused exactly as
    /// decoding first and checking the length after did, with the same bits.
    fn decodes_as_when_checked_after<L: Length>() {
        let max = L::get();
        let one_byte = (0..=u8::MAX).map(|byte| vec![byte]);
        let two_bytes = (0..=u16::MAX).map(|word| word.to_le_bytes().to_vec());
        for bytes in one_byte.chain(two_bytes) {
            let checked_after = ProgressiveBitlist::from_ssz_bytes(&bytes)
                .ok()
                .filter(|bits| bits.len() <= max);
            let checked_before = BoundedProgressiveBitlist::<L>::from_ssz_bytes(&bytes)
                .ok()
                .map(|bounded| bounded.bits);
            assert_eq!(
                checked_before, checked_after,
                "max {max}, bytes {bytes:02x?}"
            );
        }
    }

    #[test]
    fn checking_the_encoding_first_changes_no_verdict() {
        decodes_as_when_checked_after::<Const<0>>();
        decodes_as_when_checked_after::<Const<3>>();
        decodes_as_when_checked_after::<Const<7>>();
        decodes_as_when_checked_after::<Const<8>>();
        decodes_as_when_checked_after::<Const<9>>();
        decodes_as_when_checked_after::<Const<15>>();
        decodes_as_when_checked_after::<Const<16>>();
    }
}
