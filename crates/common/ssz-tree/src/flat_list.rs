//! [`FlatList`] and [`ProgressiveFlatList`]: SSZ lists of a packed type for
//! writes that land all over the list at every block. See the `flat` module for
//! how they are kept and hashed.

use std::fmt;
use std::iter::FusedIterator;
use std::marker::PhantomData;
use std::ops::{Index, IndexMut};
use std::sync::Arc;

use libssz::{DecodeError, SszDecode, SszEncode};
use libssz_merkle::{HashTreeRoot, Sha2Hasher, Sha256Hasher, hash_nodes, mix_in_length};
use libssz_types::TypeError;

use crate::flat::{Flat, decode_values, encoded_count};
use crate::{Const, Hash256, Length, Value, packing_factor, tree_depth};

/// An SSZ `List[T, L::get()]` of a packed type, kept in flat pages with
/// the Merkle nodes above each.
///
/// The same root, encoding and element API as [`ListOf`](crate::ListOf), with
/// two differences: writes are not buffered, and [`FlatListOf::get`] is an array
/// access rather than a descent. A clone copies one pointer per 4 KiB of values
/// and of hashes, and each version written all over holds its own hashes too, so
/// a list with few writes per version belongs in a `List`.
///
/// # Panics
///
/// Building one panics if `T` is not a packed type.
pub struct FlatListOf<T, L> {
    flat: Flat<T>,
    limit: PhantomData<fn() -> L>,
}

/// A [`FlatListOf`] whose length bound is the compile-time constant `N`.
pub type FlatList<T, const N: usize> = FlatListOf<T, Const<N>>;

impl<T: Value, L: Length> FlatListOf<T, L> {
    fn new(flat: Flat<T>) -> Self {
        Self {
            flat,
            limit: PhantomData,
        }
    }

    fn check_capacity(len: usize) -> Result<(), TypeError> {
        let max = L::get();
        if len > max {
            return Err(TypeError::OverCapacity { max, got: len });
        }
        Ok(())
    }

    /// An empty list.
    pub fn empty() -> Self {
        Self::new(Flat::from_values(&[], tree_depth::<T>(L::get())))
    }

    /// `len` copies of `T::default()`, sharing one page and hashed already.
    ///
    /// # Panics
    ///
    /// If the default value does not encode as zero bytes.
    pub fn zeros(len: usize) -> Result<Self, TypeError>
    where
        T: Default,
    {
        Self::check_capacity(len)?;
        Ok(Self::new(Flat::zeros(len, tree_depth::<T>(L::get()))))
    }

    /// The number of elements.
    #[inline]
    pub fn len(&self) -> usize {
        self.flat.len()
    }

    /// Whether the list holds no elements.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The element at `index`, or `None` past the end.
    #[inline]
    pub fn get(&self, index: usize) -> Option<&T> {
        self.flat.get(index)
    }

    /// The element at `index`, to be written. Its chunk is rehashed whether or
    /// not the caller changes it, unlike with [`FlatListOf::set`].
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.flat.get_mut(index)
    }

    /// Overwrites the element at `index`. Returns `false`, writing nothing,
    /// past the end. A write of the value already there costs only the read.
    #[must_use = "a write past the end is refused"]
    pub fn set(&mut self, index: usize, value: T) -> bool {
        self.flat.set(index, value)
    }

    /// Appends `value`.
    pub fn push(&mut self, value: T) -> Result<(), TypeError> {
        // Cannot overflow: the length is at most the limit.
        if self.len() >= L::get() {
            return Err(TypeError::OverCapacity {
                max: L::get(),
                got: self.len() + 1,
            });
        }
        self.flat.push(value);
        Ok(())
    }

    /// The elements in order.
    pub fn iter(&self) -> FlatIter<'_, T> {
        FlatIter::new(std::slice::from_ref(&self.flat), self.len())
    }

    /// A `Vec` copy of the elements.
    pub fn to_vec(&self) -> Vec<T> {
        self.iter().cloned().collect()
    }

    /// Hashes the list in place, so that the next root is already there.
    pub fn apply_updates(&mut self) {
        self.flat.commit();
    }

    /// Makes this list share every page equal to `base`'s. The contents do not
    /// change.
    pub fn rebase_on(&mut self, base: &Self) {
        self.flat.rebase_on(&base.flat);
    }

    /// Whether both lists hold the same allocations: a cheap check of sharing,
    /// not of equality.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        self.flat.ptr_eq(&other.flat)
    }
}

/// By hand rather than derived, since a derive would require `L: Clone` of a
/// marker type that is never instantiated.
impl<T: Clone, L> Clone for FlatListOf<T, L> {
    fn clone(&self) -> Self {
        Self {
            flat: self.flat.clone(),
            limit: PhantomData,
        }
    }
}

impl<T: Value, L: Length> PartialEq for FlatListOf<T, L> {
    fn eq(&self, other: &Self) -> bool {
        self.flat == other.flat
    }
}

impl<T: Value, L: Length> crate::Buffered for FlatListOf<T, L> {
    /// Hashes the list in place. Writes are never buffered, but hashing here,
    /// where the list is not shared yet, copies less than the root would.
    fn apply_updates(&mut self) {
        FlatListOf::apply_updates(self);
    }

    /// Never: a write goes straight to its place.
    fn has_pending_updates(&self) -> bool {
        false
    }
}

impl<T: Value, L: Length> Default for FlatListOf<T, L> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<T: Value, L: Length> Index<usize> for FlatListOf<T, L> {
    type Output = T;

    fn index(&self, index: usize) -> &T {
        self.get(index)
            .unwrap_or_else(|| out_of_bounds(index, self.len()))
    }
}

impl<T: Value, L: Length> IndexMut<usize> for FlatListOf<T, L> {
    fn index_mut(&mut self, index: usize) -> &mut T {
        let len = self.len();
        self.get_mut(index)
            .unwrap_or_else(|| out_of_bounds(index, len))
    }
}

impl<T: Value + Eq, L: Length> Eq for FlatListOf<T, L> {}

impl<T: Value + fmt::Debug, L: Length> fmt::Debug for FlatListOf<T, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<T: Value, L: Length> TryFrom<Vec<T>> for FlatListOf<T, L> {
    type Error = TypeError;

    fn try_from(values: Vec<T>) -> Result<Self, TypeError> {
        Self::check_capacity(values.len())?;
        let depth = tree_depth::<T>(L::get());
        Ok(Self::new(Flat::from_values(&values, depth)))
    }
}

impl<T: Value, L: Length> SszEncode for FlatListOf<T, L> {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn encoded_len(&self) -> usize {
        self.flat.encoded_len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        self.flat.ssz_append(buf);
    }
}

impl<T: Value, L: Length> SszDecode for FlatListOf<T, L> {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        // Checked before anything is decoded, so an oversized input costs
        // nothing.
        let count = encoded_count::<T>(bytes)?;
        if count > L::get() {
            return Err(DecodeError::InvalidByteLength {
                expected: L::get(),
                got: count,
            });
        }
        let depth = tree_depth::<T>(L::get());
        Ok(Self::new(Flat::from_values(&decode_values(bytes)?, depth)))
    }
}

impl<T: Value, L: Length> HashTreeRoot for FlatListOf<T, L> {
    /// Ignores `hasher` and uses SHA-256: see the crate docs.
    fn hash_tree_root(&self, _hasher: &impl Sha256Hasher) -> Hash256 {
        mix_in_length(&Sha2Hasher, &self.flat.root(), self.len())
    }
}

/// An SSZ `ProgressiveList[T]` (EIP-7916) of a packed type, each of its
/// subtrees kept flat: to [`ProgressiveList`](crate::ProgressiveList) what
/// [`FlatListOf`] is to [`ListOf`](crate::ListOf).
///
/// Subtree `k` holds `4^k` chunks, and all but the last are full.
///
/// # Panics
///
/// Building one panics if `T` is not a packed type.
#[derive(Clone)]
pub struct ProgressiveFlatList<T> {
    subtrees: Vec<Flat<T>>,
    len: usize,
}

impl<T: Value> ProgressiveFlatList<T> {
    /// How many elements subtree `k` holds.
    fn capacity(k: usize) -> usize {
        packing_factor::<T>() << (2 * k)
    }

    /// The subtree holding element `index`, and the element's offset in it.
    #[inline]
    fn locate(index: usize) -> (usize, usize) {
        // Subtree `k` starts at chunk `(4^k - 1) / 3`, so `k` is the largest
        // with `4^k <= 3 * chunk + 1`.
        let packing = packing_factor::<T>();
        let k = (3 * (index / packing) + 1).ilog2() as usize / 2;
        (k, index - packing * (((1 << (2 * k)) - 1) / 3))
    }

    /// An empty list.
    pub fn empty() -> Self {
        Self {
            subtrees: Vec::new(),
            len: 0,
        }
    }

    /// `len` copies of `T::default()`, sharing pages and hashed already.
    ///
    /// # Panics
    ///
    /// If the default value does not encode as zero bytes.
    pub fn zeros(len: usize) -> Self
    where
        T: Default,
    {
        let mut subtrees = Vec::new();
        let mut remaining = len;
        while remaining > 0 {
            let k = subtrees.len();
            let count = remaining.min(Self::capacity(k));
            subtrees.push(Flat::zeros(count, 2 * k));
            remaining -= count;
        }
        Self { subtrees, len }
    }

    /// The number of elements.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the list holds no elements.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The element at `index`, or `None` past the end.
    #[inline]
    pub fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len {
            return None;
        }
        let (k, offset) = Self::locate(index);
        self.subtrees[k].get(offset)
    }

    /// The element at `index`, to be written. Its chunk is rehashed whether or
    /// not the caller changes it, unlike with [`ProgressiveFlatList::set`].
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len {
            return None;
        }
        let (k, offset) = Self::locate(index);
        self.subtrees[k].get_mut(offset)
    }

    /// Overwrites the element at `index`. Returns `false`, writing nothing,
    /// past the end. A write of the value already there costs only the read.
    #[must_use = "a write past the end is refused"]
    pub fn set(&mut self, index: usize, value: T) -> bool {
        if index >= self.len {
            return false;
        }
        let (k, offset) = Self::locate(index);
        self.subtrees[k].set(offset, value)
    }

    /// Appends `value`. Never fails, as the list has no limit: the `Result`
    /// matches [`ProgressiveList::push`](crate::ProgressiveList::push).
    pub fn push(&mut self, value: T) -> Result<(), TypeError> {
        let (k, _) = Self::locate(self.len);
        if k == self.subtrees.len() {
            self.subtrees.push(Flat::from_values(&[], 2 * k));
        }
        self.subtrees[k].push(value);
        self.len += 1;
        Ok(())
    }

    /// The elements in order.
    pub fn iter(&self) -> FlatIter<'_, T> {
        FlatIter::new(&self.subtrees, self.len)
    }

    /// A `Vec` copy of the elements.
    pub fn to_vec(&self) -> Vec<T> {
        self.iter().cloned().collect()
    }

    /// Hashes the list in place, so that the next root is already there.
    pub fn apply_updates(&mut self) {
        self.subtrees.iter_mut().for_each(Flat::commit);
    }

    /// Makes this list share every page equal to `base`'s. The contents do not
    /// change.
    pub fn rebase_on(&mut self, base: &Self) {
        for (own, base) in self.subtrees.iter_mut().zip(&base.subtrees) {
            own.rebase_on(base);
        }
    }

    /// Whether both lists hold the same allocations: a cheap check of sharing,
    /// not of equality.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        self.subtrees.len() == other.subtrees.len()
            && self
                .subtrees
                .iter()
                .zip(&other.subtrees)
                .all(|(a, b)| a.ptr_eq(b))
    }
}

impl<T: Value> PartialEq for ProgressiveFlatList<T> {
    fn eq(&self, other: &Self) -> bool {
        self.subtrees == other.subtrees
    }
}

impl<T: Value> crate::Buffered for ProgressiveFlatList<T> {
    /// Hashes the list in place. Writes are never buffered, but hashing here,
    /// where the list is not shared yet, copies less than the root would.
    fn apply_updates(&mut self) {
        ProgressiveFlatList::apply_updates(self);
    }

    /// Never: a write goes straight to its place.
    fn has_pending_updates(&self) -> bool {
        false
    }
}

impl<T: Value> Default for ProgressiveFlatList<T> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<T: Value> Index<usize> for ProgressiveFlatList<T> {
    type Output = T;

    fn index(&self, index: usize) -> &T {
        self.get(index)
            .unwrap_or_else(|| out_of_bounds(index, self.len()))
    }
}

impl<T: Value> IndexMut<usize> for ProgressiveFlatList<T> {
    fn index_mut(&mut self, index: usize) -> &mut T {
        let len = self.len();
        self.get_mut(index)
            .unwrap_or_else(|| out_of_bounds(index, len))
    }
}

impl<T: Value + Eq> Eq for ProgressiveFlatList<T> {}

impl<T: Value + fmt::Debug> fmt::Debug for ProgressiveFlatList<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<T: Value> From<Vec<T>> for ProgressiveFlatList<T> {
    fn from(values: Vec<T>) -> Self {
        let len = values.len();
        let mut rest = values.as_slice();
        let mut subtrees = Vec::new();
        while !rest.is_empty() {
            let k = subtrees.len();
            let (chunk, after) = rest.split_at(rest.len().min(Self::capacity(k)));
            subtrees.push(Flat::from_values(chunk, 2 * k));
            rest = after;
        }
        Self { subtrees, len }
    }
}

impl<T: Value> SszEncode for ProgressiveFlatList<T> {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn encoded_len(&self) -> usize {
        self.subtrees.iter().map(Flat::encoded_len).sum()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        for subtree in &self.subtrees {
            subtree.ssz_append(buf);
        }
    }
}

impl<T: Value> SszDecode for ProgressiveFlatList<T> {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        encoded_count::<T>(bytes)?;
        Ok(Self::from(decode_values(bytes)?))
    }
}

impl<T: Value> HashTreeRoot for ProgressiveFlatList<T> {
    /// Ignores `hasher` and uses SHA-256: see the crate docs.
    fn hash_tree_root(&self, _hasher: &impl Sha256Hasher) -> Hash256 {
        let chain = self.subtrees.iter().rev().fold([0u8; 32], |rest, subtree| {
            hash_nodes(&Sha2Hasher, &subtree.root(), &rest)
        });
        mix_in_length(&Sha2Hasher, &chain, self.len)
    }
}

#[cold]
fn out_of_bounds(index: usize, len: usize) -> ! {
    panic!("index {index} out of bounds for a list of length {len}")
}

/// The elements of a [`FlatListOf`] or a [`ProgressiveFlatList`], in order.
pub struct FlatIter<'a, T> {
    subtrees: std::slice::Iter<'a, Flat<T>>,
    /// What is left of the current subtree, and of its current page.
    pages: std::slice::Iter<'a, Arc<[T]>>,
    page: std::slice::Iter<'a, T>,
    remaining: usize,
}

impl<'a, T> FlatIter<'a, T> {
    fn new(subtrees: &'a [Flat<T>], len: usize) -> Self {
        Self {
            subtrees: subtrees.iter(),
            pages: [].iter(),
            page: [].iter(),
            remaining: len,
        }
    }
}

impl<'a, T: Value> Iterator for FlatIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<&'a T> {
        loop {
            if let Some(value) = self.page.next() {
                self.remaining -= 1;
                return Some(value);
            }
            match self.pages.next() {
                Some(page) => self.page = page.iter(),
                None => self.pages = self.subtrees.next()?.pages().iter(),
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<T: Value> ExactSizeIterator for FlatIter<'_, T> {}

impl<T: Value> FusedIterator for FlatIter<'_, T> {}

impl<'a, T: Value, L: Length> IntoIterator for &'a FlatListOf<T, L> {
    type Item = &'a T;
    type IntoIter = FlatIter<'a, T>;

    fn into_iter(self) -> FlatIter<'a, T> {
        self.iter()
    }
}

impl<'a, T: Value> IntoIterator for &'a ProgressiveFlatList<T> {
    type Item = &'a T;
    type IntoIter = FlatIter<'a, T>;

    fn into_iter(self) -> FlatIter<'a, T> {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::{List, ProgressiveList};

    const LIMIT: usize = 1 << 40;
    /// Values per 4 KiB page of `u8`s.
    const PAGE: usize = 4096;

    /// What the tests need of both flat lists and of the lists of nodes they
    /// are checked against.
    trait Subject: Clone + PartialEq + fmt::Debug + SszEncode + SszDecode + HashTreeRoot {
        type Item: Value + fmt::Debug;
        type Reference: SszEncode + HashTreeRoot;
        /// The most elements it takes.
        const MAX: usize;
        fn build(values: Vec<Self::Item>) -> Self;
        fn reference(values: Vec<Self::Item>) -> Self::Reference;
        fn zeroed(len: usize) -> Self;
        fn read(&self) -> Vec<Self::Item>;
        fn at(&self, index: usize) -> Option<&Self::Item>;
        fn at_mut(&mut self, index: usize) -> Option<&mut Self::Item>;
        fn write(&mut self, index: usize, value: Self::Item) -> bool;
        fn append(&mut self, value: Self::Item) -> Result<(), TypeError>;
        fn commit(&mut self);
        fn rebase(&mut self, base: &Self);
        fn shares(&self, other: &Self) -> bool;
    }

    macro_rules! subject_methods {
        () => {
            fn read(&self) -> Vec<Self::Item> {
                assert_eq!(self.iter().len(), self.len());
                self.to_vec()
            }
            fn at(&self, index: usize) -> Option<&Self::Item> {
                self.get(index)
            }
            fn at_mut(&mut self, index: usize) -> Option<&mut Self::Item> {
                self.get_mut(index)
            }
            fn write(&mut self, index: usize, value: Self::Item) -> bool {
                self.set(index, value)
            }
            fn append(&mut self, value: Self::Item) -> Result<(), TypeError> {
                self.push(value)
            }
            fn commit(&mut self) {
                self.apply_updates();
            }
            fn rebase(&mut self, base: &Self) {
                self.rebase_on(base);
            }
            fn shares(&self, other: &Self) -> bool {
                self.ptr_eq(other)
            }
        };
    }

    impl<T: Value + Default + fmt::Debug, const N: usize> Subject for FlatList<T, N> {
        type Item = T;
        type Reference = List<T, N>;
        const MAX: usize = N;
        fn build(values: Vec<T>) -> Self {
            values.try_into().unwrap()
        }
        fn reference(values: Vec<T>) -> List<T, N> {
            values.try_into().unwrap()
        }
        fn zeroed(len: usize) -> Self {
            Self::zeros(len).unwrap()
        }
        subject_methods!();
    }

    impl<T: Value + Default + fmt::Debug> Subject for ProgressiveFlatList<T> {
        type Item = T;
        type Reference = ProgressiveList<T>;
        const MAX: usize = usize::MAX;
        fn build(values: Vec<T>) -> Self {
            values.into()
        }
        fn reference(values: Vec<T>) -> ProgressiveList<T> {
            values.into()
        }
        fn zeroed(len: usize) -> Self {
            Self::zeros(len)
        }
        subject_methods!();
    }

    fn root(list: &impl HashTreeRoot) -> Hash256 {
        list.hash_tree_root(&Sha2Hasher)
    }

    /// `list` holds `model`: same elements, encoding and root as the list of
    /// nodes built from it, and as itself decoded.
    fn check<S: Subject>(list: &S, model: &[S::Item]) {
        let reference = S::reference(model.to_vec());
        assert_eq!(root(list), root(&reference), "{} elements", model.len());
        // The second root is the kept one.
        assert_eq!(root(list), root(&reference));
        assert_eq!(list.read(), model);
        let encoded = list.to_ssz();
        assert_eq!(encoded, reference.to_ssz());
        assert_eq!(encoded.len(), list.encoded_len());
        let decoded = S::from_ssz_bytes(&encoded).unwrap();
        assert_eq!(&decoded, list);
        assert_eq!(root(&decoded), root(&reference));
    }

    #[derive(Debug, Clone)]
    enum Op<T> {
        Set(usize, T),
        Mutate(usize, T),
        Push(Vec<T>),
        Commit,
        /// A root through `&self`.
        Root,
        /// Keeps a clone, which must not see what follows.
        Keep,
        /// Rebases on the last clone kept.
        Rebase,
        /// Decodes the list from its encoding, dropping every hash.
        Reload,
    }

    fn ops<T: Arbitrary + Clone + 'static>() -> impl Strategy<Value = Vec<Op<T>>> {
        let op = prop_oneof![
            6 => (any::<usize>(), any::<T>()).prop_map(|(i, v)| Op::Set(i, v)),
            2 => (any::<usize>(), any::<T>()).prop_map(|(i, v)| Op::Mutate(i, v)),
            2 => prop::collection::vec(any::<T>(), 0..200).prop_map(Op::Push),
            1 => Just(Op::Commit),
            1 => Just(Op::Root),
            1 => Just(Op::Keep),
            1 => Just(Op::Rebase),
            1 => Just(Op::Reload),
        ];
        prop::collection::vec(op, 0..40)
    }

    fn run<S: Subject>(mut list: S, mut model: Vec<S::Item>, ops: Vec<Op<S::Item>>) {
        let mut kept = vec![(list.clone(), model.clone())];
        for op in ops {
            match op {
                Op::Set(index, value) if !model.is_empty() => {
                    let index = index % model.len();
                    model[index] = value.clone();
                    assert!(list.write(index, value));
                    assert_eq!(list.at(index), model.get(index));
                }
                Op::Mutate(index, value) if !model.is_empty() => {
                    let index = index % model.len();
                    model[index] = value.clone();
                    *list.at_mut(index).unwrap() = value;
                }
                Op::Set(..) | Op::Mutate(..) => {}
                Op::Push(values) => {
                    for value in values {
                        let pushed = list.append(value.clone()).is_ok();
                        assert_eq!(pushed, model.len() < S::MAX);
                        if pushed {
                            model.push(value);
                        }
                    }
                }
                Op::Commit => list.commit(),
                Op::Root => drop(root(&list)),
                Op::Keep => kept.push((list.clone(), model.clone())),
                Op::Rebase => list.rebase(&kept.last().unwrap().0),
                Op::Reload => list = S::from_ssz_bytes(&list.to_ssz()).unwrap(),
            }
        }
        check(&list, &model);
        for (list, model) in &kept {
            check(list, model);
        }
    }

    /// `len` values, long runs of them zero, which padding must not confuse.
    fn sparse(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| if i / 700 % 2 == 0 { (i % 251) as u8 } else { 0 })
            .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn bounded_u8(len in 0..3 * PAGE, ops in ops::<u8>()) {
            run::<FlatList<u8, LIMIT>>(sparse(len).try_into().unwrap(), sparse(len), ops);
        }

        #[test]
        fn bounded_u64(values in prop::collection::vec(any::<u64>(), 0..1500), ops in ops::<u64>()) {
            run::<FlatList<u64, LIMIT>>(values.clone().try_into().unwrap(), values, ops);
        }

        /// Fills up, so the data reaches the tree's full height and a push is
        /// refused.
        #[test]
        fn bounded_up_to_the_limit(len in 0usize..=600, ops in ops::<u8>()) {
            run::<FlatList<u8, 512>>(sparse(len.min(512)).try_into().unwrap(), sparse(len.min(512)), ops.clone());
            run::<FlatList<u8, 600>>(sparse(len).try_into().unwrap(), sparse(len), ops);
        }

        #[test]
        fn bounded_from_zeros(len in 0..3 * PAGE, ops in ops::<u8>()) {
            run::<FlatList<u8, LIMIT>>(FlatList::zeroed(len), vec![0; len], ops);
        }

        #[test]
        fn progressive_u8(len in 0..6 * PAGE, ops in ops::<u8>()) {
            run::<ProgressiveFlatList<u8>>(sparse(len).into(), sparse(len), ops);
        }

        #[test]
        fn progressive_u16(values in prop::collection::vec(any::<u16>(), 0..3000), ops in ops::<u16>()) {
            run::<ProgressiveFlatList<u16>>(values.clone().into(), values, ops);
        }

        #[test]
        fn progressive_from_zeros(len in 0..6 * PAGE, ops in ops::<u8>()) {
            run::<ProgressiveFlatList<u8>>(ProgressiveFlatList::zeros(len), vec![0; len], ops);
        }
    }

    /// Lengths around a chunk, a page, and the progressive subtrees' ends.
    const LENGTHS: [usize; 17] = [
        0, 1, 31, 32, 33, 64, 159, 160, 161, 672, 2_720, 2_721, 4_095, 4_096, 4_097, 10_912, 70_001,
    ];

    fn check_boundaries<S: Subject<Item = u8>>() {
        for len in LENGTHS {
            check(&S::build(sparse(len)), &sparse(len));
            check(&S::zeroed(len), &vec![0; len]);
            let list = S::build(sparse(len));
            for index in 0..len {
                assert_eq!(list.at(index), Some(&sparse(len)[index]), "of {len}");
                if len > 5_000 {
                    break;
                }
            }
            for past in [len, len + 1, len + PAGE, usize::MAX] {
                let mut list = list.clone();
                assert_eq!(list.at(past), None);
                assert_eq!(list.at_mut(past), None);
                assert!(!list.write(past, 1));
                check(&list, &sparse(len));
            }
        }
    }

    #[test]
    fn bounded_boundaries() {
        check_boundaries::<FlatList<u8, LIMIT>>();
    }

    #[test]
    fn progressive_boundaries() {
        check_boundaries::<ProgressiveFlatList<u8>>();
    }

    /// Enough dirty pages to be split over rayon, and a
    /// root taken from several threads at once.
    fn check_large<S: Subject<Item = u8> + Sync>() {
        let mut model = sparse(600_000);
        let mut list = S::build(model.clone());
        list.commit();
        for index in (0..model.len()).step_by(37) {
            model[index] ^= 4;
            assert!(list.write(index, model[index]));
        }
        let expected = root(&S::reference(model.clone()));
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| assert_eq!(root(&list), expected));
            }
        });
        check(&list, &model);
    }

    #[test]
    fn bounded_large() {
        check_large::<FlatList<u8, LIMIT>>();
    }

    #[test]
    fn progressive_large() {
        check_large::<ProgressiveFlatList<u8>>();
    }

    /// A decoded copy with a few writes shares everything else with its base,
    /// hashes included, whichever of the two is longer.
    fn check_rebase<S: Subject<Item = u8>>() {
        for (base_len, len) in [
            (20_000, 20_000),
            (20_000, 20_001),
            (20_000, 41_000),
            (20_001, 20_000),
            (2 * PAGE, PAGE),
            (PAGE, 2 * PAGE),
            (0, 100),
            (100, 0),
        ] {
            for written in [None, Some(len / 2)] {
                for hashed in [false, true] {
                    let mut base = S::build(sparse(base_len));
                    base.commit();
                    let mut model = sparse(len);
                    if let Some(byte) = written.and_then(|index| model.get_mut(index)) {
                        *byte ^= 1;
                    }
                    let mut list = S::build(model.clone());
                    if hashed {
                        list.commit();
                    }
                    list.rebase(&base);
                    check(&list, &model);
                    check(&base, &sparse(base_len));
                    if base_len == len && written.is_none() {
                        assert!(list.shares(&base));
                    }
                }
            }
        }
    }

    #[test]
    fn bounded_rebase() {
        check_rebase::<FlatList<u8, LIMIT>>();
    }

    #[test]
    fn progressive_rebase() {
        check_rebase::<ProgressiveFlatList<u8>>();
    }

    /// Values appended to a list already hashed, across the ends of a chunk, a
    /// page and a progressive subtree, are in its next root. A clone taken
    /// before each keeps its own.
    fn check_append<S: Subject<Item = u8>>() {
        for len in [0, 31, 32, 160, 672, PAGE - 1, PAGE, 10_912] {
            let mut model = sparse(len);
            let mut list = S::build(model.clone());
            for value in 1..=3 {
                list.commit();
                let before = list.clone();
                list.append(value).unwrap();
                model.push(value);
                check(&list, &model);
                check(&before, &model[..model.len() - 1]);
            }
        }
    }

    #[test]
    fn an_append_changes_the_root_and_not_a_clone() {
        check_append::<FlatList<u8, LIMIT>>();
        check_append::<ProgressiveFlatList<u8>>();
    }

    #[test]
    fn a_write_that_changes_nothing_keeps_sharing() {
        let list = FlatList::<u8, LIMIT>::build(sparse(5_000));
        let mut same = list.clone();
        let old = sparse(5_000)[4_500];
        assert!(same.set(4_500, old));
        assert!(same.ptr_eq(&list));
        assert!(same.set(4_500, old ^ 1));
        assert!(!same.ptr_eq(&list));
    }

    #[test]
    fn a_list_past_the_limit_is_refused() {
        type Short = FlatList<u8, 3>;
        assert!(Short::try_from(vec![0; 4]).is_err());
        assert!(Short::zeros(4).is_err());
        assert!(Short::from_ssz_bytes(&[0; 4]).is_err());
    }

    #[test]
    fn a_partial_element_is_refused() {
        assert!(FlatList::<u64, LIMIT>::from_ssz_bytes(&[0; 9]).is_err());
        assert!(ProgressiveFlatList::<u64>::from_ssz_bytes(&[0; 9]).is_err());
    }

    #[test]
    #[should_panic(expected = "packed type")]
    fn a_composite_type_is_refused() {
        let _ = FlatList::<[u8; 48], LIMIT>::try_from(vec![[0; 48]]);
    }

    /// A packed type whose default is not zero bytes.
    #[derive(Debug, Clone, PartialEq)]
    struct One(u8);

    impl Default for One {
        fn default() -> Self {
            Self(1)
        }
    }

    impl SszEncode for One {
        fn is_fixed_size() -> bool {
            true
        }
        fn fixed_size() -> usize {
            1
        }
        fn encoded_len(&self) -> usize {
            1
        }
        fn ssz_append(&self, buf: &mut Vec<u8>) {
            buf.push(self.0);
        }
    }

    impl SszDecode for One {
        fn is_fixed_size() -> bool {
            true
        }
        fn fixed_size() -> usize {
            1
        }
        fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
            u8::from_ssz_bytes(bytes).map(Self)
        }
    }

    impl HashTreeRoot for One {
        fn hash_tree_root(&self, hasher: &impl Sha256Hasher) -> Hash256 {
            self.0.hash_tree_root(hasher)
        }
        fn is_basic_type() -> bool {
            true
        }
    }

    /// Not `should_panic`: `planted/run.sh` looks for a failed test under its
    /// plain name.
    #[test]
    fn zeros_of_a_nonzero_default_is_refused() {
        let panic = std::panic::catch_unwind(|| FlatList::<One, LIMIT>::zeros(1).is_ok())
            .expect_err("a list of nonzero defaults");
        let message = panic.downcast_ref::<&str>().expect("a message");
        assert!(message.contains("encodes as zeros"), "{message}");
    }
}
