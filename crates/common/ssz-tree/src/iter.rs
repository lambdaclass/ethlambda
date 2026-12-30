//! In-order iteration over a tree, and over a tree plus its pending writes.

use std::iter::FusedIterator;
use std::sync::Arc;

use crate::tree::Tree;
use crate::update_map::UpdateMap;
use crate::{BYTES_PER_CHUNK, Value, child_height, packing_factor};

/// Walks a tree's elements left to right from a given index.
pub(crate) struct TreeIter<'a, T> {
    /// For each inner node on the path to the current leaf, its children still
    /// to visit; the innermost node's on top.
    stack: Vec<std::slice::Iter<'a, Arc<Tree<T>>>>,
    /// What is left of the current leaf.
    leaf: std::slice::Iter<'a, T>,
}

impl<'a, T: Value> TreeIter<'a, T> {
    /// An iterator at element `start` of `tree`, a tree of height `depth`.
    pub(crate) fn new(tree: &'a Tree<T>, depth: usize, start: usize) -> Self {
        let packing = packing_factor::<T>();
        let chunk_index = start / packing;
        let mut stack = Vec::new();
        let mut node = tree;
        let mut height = depth;
        let leaf = loop {
            match node {
                // As in `Tree::get`, but deferring the children right of the
                // path, which come after `start`.
                Tree::Node(inner) => {
                    let below = child_height::<T>(height);
                    let slot = (chunk_index >> below) & ((1 << (height - below)) - 1);
                    let Some(child) = inner.children.get(slot) else {
                        // `start` is past the data.
                        break std::slice::Iter::default();
                    };
                    stack.push(inner.children[slot + 1..].iter());
                    node = child;
                    height = below;
                }
                // `start % span` (a bitmask when `packing` is a power of two)
                // is its offset in the leaf's aligned run.
                Tree::Leaf(leaf) => {
                    let span = packing << height;
                    let offset = if BYTES_PER_CHUNK.is_power_of_two() || packing.is_power_of_two() {
                        start & (span - 1)
                    } else {
                        start % span
                    };
                    break leaf.values.get(offset..).unwrap_or(&[]).iter();
                }
                Tree::Zero(_) => break std::slice::Iter::default(),
            }
        };
        Self { stack, leaf }
    }
}

impl<'a, T> Iterator for TreeIter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<&'a T> {
        loop {
            if let Some(value) = self.leaf.next() {
                return Some(value);
            }
            // The next unvisited child of the innermost node that has one.
            let mut node = loop {
                match self.stack.last_mut()?.next() {
                    Some(child) => break &**child,
                    None => {
                        self.stack.pop();
                    }
                }
            };
            // Descend to its leftmost leaf, deferring the other children of
            // each node on the way down.
            self.leaf = loop {
                match node {
                    Tree::Node(inner) => {
                        let mut children = inner.children.iter();
                        let Some(first) = children.next() else {
                            self.stack.clear();
                            return None;
                        };
                        self.stack.push(children);
                        node = first;
                    }
                    Tree::Leaf(leaf) => break leaf.values.iter(),
                    // The data is a prefix of the tree, so everything from the
                    // first zero subtree on is padding.
                    Tree::Zero(_) => {
                        self.stack.clear();
                        return None;
                    }
                }
            };
        }
    }
}

/// An iterator over the elements of a [`List`](crate::List) or
/// [`Vector`](crate::Vector), pending writes included.
///
/// The pending writes are taken once, in index order, and merged into the
/// walk, rather than looked up for every element: a pass over millions of
/// elements with a few hundred writes pending would otherwise pay a lookup in
/// the write buffer per element.
pub struct Iter<'a, T, U> {
    pub(crate) tree: TreeIter<'a, T>,
    /// The pending writes at or after the next index, ascending.
    pub(crate) pending: std::iter::Peekable<std::vec::IntoIter<(usize, &'a T)>>,
    pub(crate) buffer: std::marker::PhantomData<&'a U>,
    pub(crate) index: usize,
    /// Elements the tree holds; the rest up to `end` are pending pushes.
    pub(crate) committed_len: usize,
    pub(crate) end: usize,
}

impl<'a, T: Value, U: UpdateMap<T>> Iterator for Iter<'a, T, U> {
    type Item = &'a T;

    fn next(&mut self) -> Option<&'a T> {
        if self.index >= self.end {
            return None;
        }
        let index = self.index;
        self.index += 1;
        // Advance the tree walk even when a pending write overrides this
        // element, so the two stay aligned.
        let committed = if index < self.committed_len {
            self.tree.next()
        } else {
            None
        };
        match self.pending.peek() {
            Some(&(at, value)) if at == index => {
                self.pending.next();
                Some(value)
            }
            _ => committed,
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.end - self.index;
        (remaining, Some(remaining))
    }
}

impl<T: Value, U: UpdateMap<T>> ExactSizeIterator for Iter<'_, T, U> {}

impl<T: Value, U: UpdateMap<T>> FusedIterator for Iter<'_, T, U> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_iter_yields_every_value_from_any_start() {
        let values: Vec<u64> = (0..37).collect();
        let (tree, _) = Tree::from_values(values.clone(), 4);
        for start in 0..=values.len() {
            let got: Vec<u64> = TreeIter::new(&tree, 4, start).copied().collect();
            assert_eq!(got, values[start..], "start {start}");
        }
    }

    #[test]
    fn tree_iter_walks_composite_leaves() {
        let values: Vec<[u8; 48]> = (0..6u8).map(|i| [i; 48]).collect();
        let (tree, _) = Tree::from_values(values.clone(), 3);
        let got: Vec<[u8; 48]> = TreeIter::new(&tree, 3, 2).copied().collect();
        assert_eq!(got, values[2..]);
    }

    #[test]
    fn tree_iter_crosses_leaf_boundaries_from_any_start() {
        // Three leaves, the last partial.
        let leaf = crate::packing_factor::<u64>() << crate::max_leaf_height::<u64>();
        let len = 2 * leaf + 20;
        let values: Vec<u64> = (0..len as u64).collect();
        let (tree, _) = Tree::from_values(values.clone(), 9);
        for start in [
            0,
            1,
            leaf - 1,
            leaf,
            leaf + 1,
            2 * leaf - 1,
            2 * leaf,
            len - 1,
            len,
        ] {
            let got: Vec<u64> = TreeIter::new(&tree, 9, start).copied().collect();
            assert_eq!(got, values[start..], "start {start}");
        }
    }

    #[test]
    fn tree_iter_over_an_empty_tree_is_empty() {
        let (tree, _) = Tree::<u64>::from_values(Vec::new(), 4);
        assert_eq!(TreeIter::new(&tree, 4, 0).count(), 0);
    }
}
