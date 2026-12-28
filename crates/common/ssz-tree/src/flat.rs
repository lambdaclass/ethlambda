//! A run of packed values kept in flat pages, each with the Merkle nodes above
//! it: the core that [`FlatList`](crate::FlatList) and
//! [`ProgressiveFlatList`](crate::ProgressiveFlatList) share.
//!
//! [`List`](crate::List) is a tree of nodes: a write rebuilds the leaf it
//! lands in and the inner nodes above it, and hashing walks down to the
//! rebuilt ones. That suits a list whose writes touch a few places. A list
//! written all over at every block, as current epoch participation is (tens of
//! thousands of flags a mainnet block, in nearly every 4 KiB of the list), pays
//! for buffering and sorting the writes, for rebuilding nearly every leaf, and
//! for rehashing whole leaves, which keep no hashes inside them.
//!
//! Here a write goes straight to its place and marks its chunk dirty. Values
//! are in pages of 128 chunks, and every node of the tree over a page is stored
//! in a block next to it, so a root rehashes only the paths of the chunks
//! written since the last one. Pages do not depend on each other, so they are
//! copied and hashed in parallel. The few levels above the pages are not
//! stored: folding a mainnet registry's page roots is some hundred hashes.
//! Pages and blocks are shared through `Arc`, so a clone copies only pointers,
//! and a write copies only the page it lands in, once.

use std::sync::{Arc, LazyLock, OnceLock};

use libssz::{DecodeError, SszDecode, SszEncode};
use libssz_merkle::ZERO_HASHES;
use rayon::prelude::*;

use crate::batch::hash_pairs_into;
use crate::{BYTES_PER_CHUNK, Hash256, Value, is_packed, packing_factor};

/// The height of the tree over one page.
const PAGE_HEIGHT: usize = 7;

/// Chunks per page: 4 KiB of them.
const PAGE_CHUNKS: usize = 1 << PAGE_HEIGHT;

/// Dirty pages hashed together, as one rayon task. A page's upper levels are a
/// pair or two each, too few for a SHA-256 kernel that takes four at a time;
/// this many pages' worth are not, and still fit in a core's own cache.
const PAGES_PER_TASK: usize = 16;

/// The nodes above one page's chunks, level by level: 64 parents of chunks,
/// then their 32 parents, up to the page's root.
type Nodes = [Hash256; PAGE_CHUNKS - 1];

/// Where level `k` above the chunks starts in [`Nodes`], for `k` from 1 to
/// [`PAGE_HEIGHT`].
const fn level_start(k: usize) -> usize {
    PAGE_CHUNKS - (PAGE_CHUNKS >> (k - 1))
}

/// The nodes over a page of zeros.
static ZERO_NODES: LazyLock<Arc<Nodes>> = LazyLock::new(|| {
    let mut nodes = [[0; 32]; PAGE_CHUNKS - 1];
    for k in 1..=PAGE_HEIGHT {
        nodes[level_start(k)..][..PAGE_CHUNKS >> k].fill(ZERO_HASHES[k]);
    }
    Arc::new(nodes)
});

/// The nodes over every page of the current values, and the data root.
#[derive(Clone)]
struct Hashed {
    nodes: Vec<Arc<Nodes>>,
    root: Hash256,
}

/// Values of a packed type and the Merkle tree of height `depth` over them.
///
/// The hashes are in one of two states. With `hashed` set they are current,
/// and `stale` and `dirty` mean nothing. Without it, `stale` and `dirty` have
/// an entry per page: nodes that are right but for the paths of the chunks
/// whose bit is set.
#[derive(Clone)]
pub(crate) struct Flat<T> {
    len: usize,
    depth: usize,
    /// Every page but the last is full.
    values: Vec<Arc<[T]>>,
    stale: Vec<Arc<Nodes>>,
    dirty: Vec<u128>,
    /// Set through `&self`, so a root taken of a shared list is kept.
    hashed: OnceLock<Hashed>,
}

impl<T: Value> Flat<T> {
    /// Values per page.
    #[inline]
    fn per_page() -> usize {
        PAGE_CHUNKS * packing_factor::<T>()
    }

    /// `values` in a tree of height `depth`, not hashed yet. The caller checks
    /// the type's limit.
    ///
    /// # Panics
    ///
    /// If `T` is not a packed type, which has no place in a chunk.
    pub(crate) fn from_values(values: &[T], depth: usize) -> Self {
        assert!(is_packed::<T>(), "a flat list holds a packed type");
        let len = values.len();
        let values: Vec<Arc<[T]>> = values.chunks(Self::per_page()).map(Arc::from).collect();
        Self {
            len,
            depth,
            stale: vec![Arc::clone(&ZERO_NODES); values.len()],
            dirty: vec![u128::MAX; values.len()],
            values,
            hashed: OnceLock::new(),
        }
    }

    /// `len` copies of `T::default()`, sharing one page and its nodes. The
    /// caller checks the type's limit.
    ///
    /// # Panics
    ///
    /// If `T` is not a packed type, or if its default value does not encode as
    /// zeros: the hashes are the zero tree's, so the list would claim a root it
    /// does not have.
    pub(crate) fn zeros(len: usize, depth: usize) -> Self
    where
        T: Default,
    {
        assert!(is_packed::<T>(), "a flat list holds a packed type");
        let zero = T::default();
        assert!(
            zero.to_ssz().iter().all(|&byte| byte == 0),
            "the default value encodes as zeros"
        );
        let per_page = Self::per_page();
        let mut values = Vec::with_capacity(len.div_ceil(per_page));
        if len >= per_page {
            let page: Arc<[T]> = vec![zero.clone(); per_page].into();
            values.resize(len / per_page, page);
        }
        if !len.is_multiple_of(per_page) {
            values.push(vec![zero; len % per_page].into());
        }
        Self {
            len,
            depth,
            stale: Vec::new(),
            dirty: Vec::new(),
            hashed: OnceLock::from(Hashed {
                nodes: vec![Arc::clone(&ZERO_NODES); values.len()],
                root: ZERO_HASHES[depth],
            }),
            values,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn get(&self, index: usize) -> Option<&T> {
        // Every page but the last is full, so an index past the end is past
        // its page's end or past the pages.
        let per_page = Self::per_page();
        self.values.get(index / per_page)?.get(index % per_page)
    }

    /// The value at `index`, to be written: its page is copied if another
    /// version shares it, and its chunk is rehashed whether or not the value
    /// ends up different.
    pub(crate) fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len {
            return None;
        }
        self.mark(index);
        let per_page = Self::per_page();
        Some(&mut Arc::make_mut(&mut self.values[index / per_page])[index % per_page])
    }

    /// Overwrites the value at `index`. Returns `false`, writing nothing, past
    /// the end. A write of the value already there copies and rehashes nothing.
    pub(crate) fn set(&mut self, index: usize, value: T) -> bool {
        match self.get(index) {
            None => return false,
            Some(old) if *old == value => return true,
            Some(_) => {}
        }
        *self.get_mut(index).expect("in range, read above") = value;
        true
    }

    /// Appends `value`, copying the last page: a list grows by a few values a
    /// block, and a page of fixed length reads faster than one with room to
    /// grow. The caller checks the limit.
    pub(crate) fn push(&mut self, value: T) {
        self.unhash();
        if self.len.is_multiple_of(Self::per_page()) {
            self.values.push(Arc::from([value]));
            self.stale.push(Arc::clone(&ZERO_NODES));
            self.dirty.push(0);
        } else {
            let last = self.values.last_mut().expect("a partly filled page");
            *last = last.iter().cloned().chain([value]).collect();
        }
        self.mark(self.len);
        self.len += 1;
    }

    /// The values, every page but the last full.
    pub(crate) fn pages(&self) -> &[Arc<[T]>] {
        &self.values
    }

    /// Marks the chunk of value `index` as written since the last root.
    #[inline]
    fn mark(&mut self, index: usize) {
        self.unhash();
        let chunk = index / packing_factor::<T>();
        self.dirty[chunk / PAGE_CHUNKS] |= 1 << (chunk % PAGE_CHUNKS);
    }

    /// Makes the current hashes the ones a write starts from.
    #[inline]
    fn unhash(&mut self) {
        // Asked first: `take` moves the whole cell, and a block's writes come
        // here tens of thousands of times.
        if self.hashed.get().is_some()
            && let Some(hashed) = self.hashed.take()
        {
            self.stale = hashed.nodes;
            self.dirty.clear();
            self.dirty.resize(self.values.len(), 0);
        }
    }

    /// The data root (before any length mix-in), rehashing the paths of the
    /// chunks written since the last one.
    ///
    /// The nodes it computes are kept, but next to the stale ones, which
    /// `&self` cannot drop: [`Self::commit`] first avoids that.
    pub(crate) fn root(&self) -> Hash256 {
        // Not `get_or_init`: hashing splits over rayon, and a worker waiting
        // on it could steal a job that asks for this same root and deadlock.
        if let Some(hashed) = self.hashed.get() {
            return hashed.root;
        }
        let hashed = self.rehash(self.stale.clone(), &self.dirty);
        let root = hashed.root;
        let _ = self.hashed.set(hashed);
        root
    }

    /// Computes the root in place, writing over the stale nodes where no other
    /// list shares them.
    pub(crate) fn commit(&mut self) {
        if self.hashed.get().is_none() {
            let nodes = std::mem::take(&mut self.stale);
            let dirty = std::mem::take(&mut self.dirty);
            self.hashed = OnceLock::from(self.rehash(nodes, &dirty));
        }
    }

    /// Brings `nodes` up to date with the values, given the chunks written.
    fn rehash(&self, mut nodes: Vec<Arc<Nodes>>, dirty: &[u128]) -> Hashed {
        let mut pages: Vec<DirtyPage<'_, T>> = nodes
            .iter_mut()
            .zip(&self.values)
            .zip(dirty)
            .filter(|&(_, &dirty)| dirty != 0)
            .map(|((nodes, values), &dirty)| DirtyPage {
                nodes,
                values,
                dirty,
            })
            .collect();
        pages.par_chunks_mut(PAGES_PER_TASK).for_each(rehash_pages);
        let root = self.fold(&nodes);
        Hashed { nodes, root }
    }

    /// The data root, from the nodes over each page.
    fn fold(&self, nodes: &[Arc<Nodes>]) -> Hash256 {
        if nodes.is_empty() {
            return ZERO_HASHES[self.depth];
        }
        // The data of a tree of one chunk is that chunk.
        if self.depth == 0 {
            let mut chunk = Vec::with_capacity(BYTES_PER_CHUNK);
            T::ssz_append_fixed_slice(&self.values[0], &mut chunk);
            chunk.resize(BYTES_PER_CHUNK, 0);
            return chunk.try_into().expect("one chunk");
        }
        // A tree shorter than a page is the left edge of one.
        if self.depth < PAGE_HEIGHT {
            return nodes[0][level_start(self.depth)];
        }
        let mut level: Vec<Hash256> = nodes
            .iter()
            .map(|nodes| nodes[level_start(PAGE_HEIGHT)])
            .collect();
        for zero in &ZERO_HASHES[PAGE_HEIGHT..self.depth] {
            if !level.len().is_multiple_of(2) {
                level.push(*zero);
            }
            let mut parents = vec![[0; 32]; level.len() / 2];
            hash_pairs_into(&level, &mut parents);
            level = parents;
        }
        level[0]
    }

    /// Shares every page equal to `base`'s at the same position, and its nodes.
    /// The contents do not change.
    ///
    /// On a list not hashed yet (it was just decoded), a page shared with a
    /// hashed `base` needs no hashing either.
    pub(crate) fn rebase_on(&mut self, base: &Self) {
        let mut own_hashed = self.hashed.take();
        let base_nodes = base.hashed.get().map(|hashed| &hashed.nodes);
        for (at, (page, shared)) in self.values.iter_mut().zip(&base.values).enumerate() {
            if !Arc::ptr_eq(page, shared) && page != shared {
                continue;
            }
            *page = Arc::clone(shared);
            let Some(shared) = base_nodes.map(|nodes| &nodes[at]) else {
                continue;
            };
            match &mut own_hashed {
                Some(hashed) => hashed.nodes[at] = Arc::clone(shared),
                None => {
                    self.stale[at] = Arc::clone(shared);
                    self.dirty[at] = 0;
                }
            }
        }
        if let Some(hashed) = own_hashed {
            self.hashed = OnceLock::from(hashed);
        }
    }

    /// Whether both hold the same pages of values: a cheap check of sharing,
    /// not of equality.
    pub(crate) fn ptr_eq(&self, other: &Self) -> bool {
        self.values.len() == other.values.len()
            && self
                .values
                .iter()
                .zip(&other.values)
                .all(|(a, b)| Arc::ptr_eq(a, b))
    }

    pub(crate) fn encoded_len(&self) -> usize {
        <T as SszEncode>::fixed_size() * self.len
    }

    pub(crate) fn ssz_append(&self, buf: &mut Vec<u8>) {
        buf.reserve(self.encoded_len());
        for page in &self.values {
            T::ssz_append_fixed_slice(page, buf);
        }
    }
}

/// Equal values, whatever their hashes' state.
impl<T: Value> PartialEq for Flat<T> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len
            && self
                .values
                .iter()
                .zip(&other.values)
                .all(|(a, b)| Arc::ptr_eq(a, b) || a == b)
    }
}

/// A page to rehash the paths of the chunks set in `dirty` in.
struct DirtyPage<'a, T> {
    nodes: &'a mut Arc<Nodes>,
    values: &'a [T],
    dirty: u128,
}

/// Rehashes the dirty paths of `pages`, a level at a time across all of them.
fn rehash_pages<T: Value>(pages: &mut [DirtyPage<'_, T>]) {
    const PAGE_BYTES: usize = PAGE_CHUNKS * BYTES_PER_CHUNK;
    let mut pairs: Vec<Hash256> = Vec::with_capacity(PAGE_CHUNKS * pages.len());
    let mut hashes = vec![[0; 32]; PAGE_CHUNKS / 2 * pages.len()];
    let mut bytes = Vec::with_capacity(PAGE_BYTES);
    for k in 1..=PAGE_HEIGHT {
        pairs.clear();
        for page in &*pages {
            let children = if k == 1 {
                bytes.clear();
                T::ssz_append_fixed_slice(page.values, &mut bytes);
                // `resize` would otherwise truncate a value's bytes and hash
                // the rest.
                assert!(bytes.len() <= PAGE_BYTES, "a page holds {PAGE_BYTES} bytes");
                bytes.resize(PAGE_BYTES, 0);
                bytes.as_chunks::<BYTES_PER_CHUNK>().0
            } else {
                &page.nodes[level_start(k - 1)..level_start(k)]
            };
            for parent in dirty_parents(page.dirty) {
                pairs.extend_from_slice(&children[2 * parent..][..2]);
            }
        }
        let hashes = &mut hashes[..pairs.len() / 2];
        hash_pairs_into(&pairs, hashes);
        let mut hashes = hashes.iter();
        for page in &mut *pages {
            let nodes = &mut Arc::make_mut(page.nodes)[level_start(k)..];
            let mut dirty = 0;
            for (parent, hash) in dirty_parents(page.dirty).zip(&mut hashes) {
                nodes[parent] = *hash;
                dirty |= 1 << parent;
            }
            page.dirty = dirty;
        }
    }
}

/// The parents of the nodes set in `dirty`, ascending.
fn dirty_parents(mut dirty: u128) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if dirty == 0 {
            return None;
        }
        let parent = dirty.trailing_zeros() as usize / 2;
        dirty &= !(0b11 << (2 * parent));
        Some(parent)
    })
}

/// How many values of a packed type `bytes` encodes.
pub(crate) fn encoded_count<T: Value>(bytes: &[u8]) -> Result<usize, DecodeError> {
    let size = <T as SszDecode>::fixed_size();
    if size == 0 || !bytes.len().is_multiple_of(size) {
        return Err(DecodeError::InvalidByteLength {
            expected: size,
            got: bytes.len(),
        });
    }
    Ok(bytes.len() / size)
}

/// Decodes the values of a packed type, whose length [`encoded_count`] has
/// checked.
pub(crate) fn decode_values<T: Value>(bytes: &[u8]) -> Result<Vec<T>, DecodeError> {
    bytes
        .chunks_exact(<T as SszDecode>::fixed_size())
        .map(T::from_ssz_bytes)
        .collect()
}
