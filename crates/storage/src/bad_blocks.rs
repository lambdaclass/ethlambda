//! Blocks whose validation failed, remembered so gossip and by-root fetches
//! stop treating them as still importing.
//!
//! A block that fails import is never written to `Table::States` (and never
//! stored at all when rejected before persisting), while a block removed by
//! `invalidate_subtree` loses its `LiveChain` row yet keeps its state row.
//! Without this cache, gossip cannot distinguish a failed block from one that
//! is merely still importing, and by-root fetches keep asking peers for a
//! root that can never import.
//!
//! Held by the `Store` because fork choice writes it on import failure or
//! execution-layer invalidation, while P2P gossip validation, P2P by-root
//! fetches, and the chain actor all read it through their `Store` clones.
//! Runtime-only, bounded in size, and pruned as finality advances.

use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard};

use ethlambda_types::primitives::H256;
use lru::LruCache;

/// Maximum number of failed block roots retained in memory.
pub const BAD_BLOCKS_CAPACITY: usize = 1024;

/// What gossip and pruning need to know about a block that failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadBlock {
    /// Slot of the failed block, used to prune entries below finality.
    pub slot: u64,
    /// Whether an execution client judged this block's payload (`VALID` or
    /// `INVALID`). Under bellatrix's gossip rule, a child whose parent failed
    /// with an execution verdict is `IGNORE` rather than `REJECT`.
    pub execution_verified: bool,
}

/// Bounded set of block roots that failed validation, keyed by unsigned
/// message root.
///
/// Lookups use `LruCache::peek` / `contains` so reads do not perturb eviction
/// order: entries age out strictly in insertion order (FIFO) when the cap is
/// reached, or earlier when [`Self::prune`] drops slots below finality.
#[derive(Debug)]
pub struct BadBlocks(Mutex<LruCache<H256, BadBlock>>);

impl Default for BadBlocks {
    fn default() -> Self {
        Self::with_capacity(
            NonZeroUsize::new(BAD_BLOCKS_CAPACITY).expect("BAD_BLOCKS_CAPACITY must be non-zero"),
        )
    }
}

impl BadBlocks {
    fn with_capacity(capacity: NonZeroUsize) -> Self {
        Self(Mutex::new(LruCache::new(capacity)))
    }

    fn lock(&self) -> MutexGuard<'_, LruCache<H256, BadBlock>> {
        self.0.lock().expect("bad blocks lock poisoned")
    }

    /// Record `root` as failed.
    ///
    /// `execution_verified` is sticky: re-recording a root that was already
    /// marked execution-verified never downgrades it to `false`.
    pub fn record(&self, root: H256, mut block: BadBlock) {
        let mut blocks = self.lock();
        if let Some(existing) = blocks.peek(&root) {
            block.execution_verified |= existing.execution_verified;
        }
        blocks.put(root, block);
    }

    /// Return the failure metadata for `root`, without changing eviction order.
    pub fn get(&self, root: &H256) -> Option<BadBlock> {
        self.lock().peek(root).copied()
    }

    /// Whether `root` is recorded as failed, without changing eviction order.
    pub fn contains(&self, root: &H256) -> bool {
        self.lock().contains(root)
    }

    /// Drop every entry whose slot is strictly below `finalized_slot`.
    pub fn prune(&self, finalized_slot: u64) {
        let mut blocks = self.lock();
        let stale: Vec<H256> = blocks
            .iter()
            .filter(|(_, block)| block.slot < finalized_slot)
            .map(|(root, _)| *root)
            .collect();
        for root in stale {
            blocks.pop(&root);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(byte: u8) -> H256 {
        H256::from([byte; 32])
    }

    #[test]
    fn evicts_oldest_entry_at_capacity_without_reads_refreshing_order() {
        let bad = BadBlocks::with_capacity(NonZeroUsize::new(2).unwrap());
        bad.record(
            root(1),
            BadBlock {
                slot: 10,
                execution_verified: false,
            },
        );
        bad.record(
            root(2),
            BadBlock {
                slot: 11,
                execution_verified: false,
            },
        );

        // Reads must not refresh root(1) ahead of root(2).
        assert!(bad.contains(&root(1)));
        assert_eq!(
            bad.get(&root(1)),
            Some(BadBlock {
                slot: 10,
                execution_verified: false,
            })
        );

        bad.record(
            root(3),
            BadBlock {
                slot: 12,
                execution_verified: true,
            },
        );

        assert!(!bad.contains(&root(1)), "oldest entry should be evicted");
        assert!(bad.contains(&root(2)));
        assert!(bad.contains(&root(3)));
    }

    #[test]
    fn execution_verified_is_sticky_on_rerecord() {
        let bad = BadBlocks::default();
        let r = root(7);
        bad.record(
            r,
            BadBlock {
                slot: 20,
                execution_verified: false,
            },
        );
        bad.record(
            r,
            BadBlock {
                slot: 20,
                execution_verified: true,
            },
        );
        assert_eq!(
            bad.get(&r),
            Some(BadBlock {
                slot: 20,
                execution_verified: true,
            })
        );

        bad.record(
            r,
            BadBlock {
                slot: 20,
                execution_verified: false,
            },
        );
        assert_eq!(
            bad.get(&r),
            Some(BadBlock {
                slot: 20,
                execution_verified: true,
            })
        );
    }

    #[test]
    fn prune_drops_only_entries_strictly_below_finalized_slot() {
        let bad = BadBlocks::default();
        bad.record(
            root(1),
            BadBlock {
                slot: 31,
                execution_verified: false,
            },
        );
        bad.record(
            root(2),
            BadBlock {
                slot: 32,
                execution_verified: true,
            },
        );
        bad.record(
            root(3),
            BadBlock {
                slot: 33,
                execution_verified: false,
            },
        );

        bad.prune(32);

        assert!(!bad.contains(&root(1)));
        assert!(bad.contains(&root(2)));
        assert!(bad.contains(&root(3)));
    }
}
