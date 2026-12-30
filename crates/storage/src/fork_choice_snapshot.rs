//! An immutable picture of the beacon fork choice, for the Beacon API's debug
//! routes (`/eth/v1/debug/fork_choice`, `/eth/v2/debug/fork_choice`,
//! `/eth/v2/debug/beacon/heads`).
//!
//! The weights live in the cached proto-array, behind the scratch lock the
//! chain actor's head computation holds, and reading them may rebuild the
//! array from every latest message. So an HTTP request never reads them: the
//! chain actor publishes a [`ForkChoiceSnapshot`] after each head computation
//! that succeeded ([`Store::publish_fork_choice_snapshot`]), copied out under
//! one short hold of that lock, and a request reads the latest one
//! ([`Store::fork_choice_snapshot`]). Each publish takes the next
//! [`ForkChoiceSnapshot::version`], so two reads can tell whether they saw
//! the same picture.
//!
//! What a node reports beyond its weight comes from what import recorded for
//! its block ([`ForkChoiceNodeRecord`]): the post-state's justified and
//! finalized checkpoints, and the execution block hashes its nodes name. A
//! block imported before a restart has its hashes recorded again on resume
//! (they are read off the block), but not its checkpoints, which only its
//! post-state holds; such a node's record says so
//! ([`ForkChoiceNodeRecord::checkpoints`] is `None`) and the API fills it in
//! once, off the actor ([`Store::record_fork_choice_checkpoints`]).

use std::collections::HashMap;
use std::sync::Arc;

use ethlambda_types::{
    beacon::{
        containers::{Checkpoint as BeaconCheckpoint, SignedBeaconBlock},
        fork_choice::{BlockPayloadLink, PayloadStatus, PayloadStatusEnum},
        primitives::{ExecutionBlockHash, Gwei},
    },
    primitives::H256,
};

use crate::{Store, store::Chain};

/// The execution block hashes a block's fork-choice nodes name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeExecutionHashes {
    /// The FULL node's: the block's own payload hash before gloas (zero for a
    /// block without an execution payload), the bid's `block_hash` from gloas.
    pub payload: ExecutionBlockHash,
    /// The PENDING and EMPTY nodes' from gloas: the bid's `parent_block_hash`.
    /// `None` before gloas, which has no such nodes.
    pub bid_parent: Option<ExecutionBlockHash>,
}

impl NodeExecutionHashes {
    /// The hashes `block` names.
    pub fn of(block: &SignedBeaconBlock) -> Self {
        match block {
            SignedBeaconBlock::Gloas(block) => {
                let bid = &block.message.body.signed_execution_payload_bid.message;
                Self {
                    payload: bid.block_hash,
                    bid_parent: Some(bid.parent_block_hash),
                }
            }
            // A lean block, never in a beacon store, names no payload either.
            SignedBeaconBlock::Phase0(_)
            | SignedBeaconBlock::Altair(_)
            | SignedBeaconBlock::Bellatrix(_)
            | SignedBeaconBlock::Capella(_)
            | SignedBeaconBlock::Deneb(_)
            | SignedBeaconBlock::Electra(_)
            | SignedBeaconBlock::Fulu(_)
            | SignedBeaconBlock::Lean(_) => Self {
                payload: block.execution_block_hash().unwrap_or_default(),
                bid_parent: None,
            },
        }
    }
}

/// What import recorded about one block for the debug snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkChoiceNodeRecord {
    /// The block's slot, which the finality prune bounds the records by.
    pub slot: u64,
    pub hashes: NodeExecutionHashes,
    /// The block's post-state `(current_justified_checkpoint,
    /// finalized_checkpoint)`. `None` for a block imported before a restart
    /// whose state has not been read since.
    pub checkpoints: Option<(BeaconCheckpoint, BeaconCheckpoint)>,
}

/// The execution validity the debug routes report for a chain of payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeValidity {
    Valid,
    Invalid,
    Optimistic,
}

impl NodeValidity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Optimistic => "optimistic",
        }
    }

    fn of_status(status: PayloadStatusEnum) -> Self {
        match status {
            PayloadStatusEnum::Valid => Self::Valid,
            PayloadStatusEnum::Invalid | PayloadStatusEnum::InvalidBlockHash => Self::Invalid,
            PayloadStatusEnum::Syncing | PayloadStatusEnum::Accepted => Self::Optimistic,
        }
    }
}

/// The payload timeliness committee's votes on one gloas block, counted by
/// committee position: a validator holding two positions is counted twice.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PtcCounts {
    /// Positions that voted at all.
    pub attesters: u64,
    /// Positions that voted the payload arrived in time.
    pub payload_present: u64,
    /// Positions that voted the blob data is available.
    pub blob_data_available: u64,
}

impl PtcCounts {
    /// The counts of one block's two vote vectors, which have one entry per
    /// committee position.
    pub fn of(timeliness: &[Option<bool>], data_availability: &[Option<bool>]) -> Self {
        Self {
            attesters: timeliness.iter().filter(|vote| vote.is_some()).count() as u64,
            payload_present: timeliness
                .iter()
                .filter(|vote| **vote == Some(true))
                .count() as u64,
            blob_data_available: data_availability
                .iter()
                .filter(|vote| **vote == Some(true))
                .count() as u64,
        }
    }
}

/// One block of the snapshot, with its weights and what its nodes report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotBlock {
    pub root: H256,
    pub slot: u64,
    pub parent_root: H256,
    /// Whether the parent block has nodes in this snapshot too.
    pub parent_retained: bool,
    /// How the block links to its parent's payload. `None` when neither the
    /// fork choice nor its records know (a block the array was built without).
    pub link: Option<BlockPayloadLink>,
    /// The cached subtree weights, raw Gwei before any proposer boost,
    /// indexed by `PayloadStatus as usize`. A pre-gloas block's one (FULL)
    /// node weighs its `Pending` total, which counts every vote on it and
    /// below it.
    pub weights: [Gwei; 3],
    /// What import recorded; `None` when nothing was (see the module doc).
    pub record: Option<ForkChoiceNodeRecord>,
    /// Gloas: whether the block's payload envelope has been verified, which
    /// is what gives it a FULL node.
    pub payload_verified: bool,
    pub ptc: PtcCounts,
    /// The validity of the payload chain the block itself builds on: a
    /// pre-gloas block's own payload, a gloas block's `bid.parent_block_hash`
    /// (its PENDING and EMPTY nodes).
    pub builds_on_validity: NodeValidity,
    /// The validity of the block's own payload (its FULL node).
    pub payload_validity: NodeValidity,
}

impl SnapshotBlock {
    /// Whether the block is handled under the gloas rules (three nodes): by
    /// its link, or, with none known, by whether its record names a bid.
    pub fn is_gloas(&self) -> bool {
        match self.link {
            Some(link) => link.is_gloas(),
            None => self
                .record
                .is_some_and(|record| record.hashes.bid_parent.is_some()),
        }
    }

    /// The weight of `status`'s node.
    pub fn weight(&self, status: PayloadStatus) -> Gwei {
        if self.is_gloas() {
            self.weights[status as usize]
        } else {
            self.weights[PayloadStatus::Pending as usize]
        }
    }
}

/// The fork choice as the chain actor's last head computation left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkChoiceSnapshot {
    /// One more than the previous publish's.
    pub version: u64,
    pub justified: BeaconCheckpoint,
    pub finalized: BeaconCheckpoint,
    /// Every block fork choice holds, parents before their children.
    pub blocks: Vec<SnapshotBlock>,
}

/// One proto-array node's raw totals, copied out under the scratch lock.
pub(crate) struct NodeTotals {
    pub(crate) root: H256,
    pub(crate) slot: u64,
    pub(crate) parent: Option<H256>,
    pub(crate) link: Option<BlockPayloadLink>,
    pub(crate) total: [Gwei; 3],
}

/// A block's payload link worked out from the recorded execution hashes, for
/// a block the fork choice holds no link for (a block imported before a
/// restart, under the pre-gloas rules, which never derive one). A block whose
/// record names no bid is pre-gloas. A gloas block builds on its parent's FULL
/// branch when its bid's parent hash is the parent's payload hash, or when
/// the parent is pre-gloas, and on the EMPTY branch otherwise; with its
/// parent not retained (`parent` is `None`), on neither.
fn link_from_records(
    records: &HashMap<H256, ForkChoiceNodeRecord>,
    root: H256,
    parent: Option<H256>,
) -> Option<BlockPayloadLink> {
    let record = records.get(&root)?;
    let Some(bid_parent) = record.hashes.bid_parent else {
        return Some(BlockPayloadLink::PreGloas);
    };
    let parent_status = match parent.map(|parent| records.get(&parent)) {
        None => None,
        Some(None) => return None,
        Some(Some(parent)) => Some(
            if parent.hashes.bid_parent.is_none() || parent.hashes.payload == bid_parent {
                PayloadStatus::Full
            } else {
                PayloadStatus::Empty
            },
        ),
    };
    Some(BlockPayloadLink::Gloas { parent_status })
}

impl Store {
    /// The snapshot the chain actor published last, `None` before its first
    /// head computation.
    pub fn fork_choice_snapshot(&self) -> Option<Arc<ForkChoiceSnapshot>> {
        self.fork_choice_snapshot
            .lock()
            .expect("fork-choice snapshot lock poisoned")
            .clone()
    }

    /// Replaces the published snapshot with `snapshot`, renumbered to follow
    /// the previous one. For tests of the readers.
    #[doc(hidden)]
    pub fn install_fork_choice_snapshot(&self, mut snapshot: ForkChoiceSnapshot) {
        let mut slot = self
            .fork_choice_snapshot
            .lock()
            .expect("fork-choice snapshot lock poisoned");
        snapshot.version = slot.as_ref().map_or(1, |held| held.version + 1);
        *slot = Some(Arc::new(snapshot));
    }

    /// Records what the debug snapshot reports for the block at `root`,
    /// `slot`: its execution hashes and, when its post-state is in hand, that
    /// state's justified and finalized checkpoints. Import calls this; a
    /// record with checkpoints is never replaced by one without.
    pub fn record_fork_choice_node(
        &self,
        root: H256,
        slot: u64,
        hashes: NodeExecutionHashes,
        checkpoints: Option<(BeaconCheckpoint, BeaconCheckpoint)>,
    ) {
        if self.chain != Chain::Beacon {
            return;
        }
        let mut beacon = self.beacon.lock().unwrap();
        let entry = beacon
            .fork_choice_records
            .entry(root)
            .or_insert(ForkChoiceNodeRecord {
                slot,
                hashes,
                checkpoints: None,
            });
        entry.hashes = hashes;
        if checkpoints.is_some() {
            entry.checkpoints = checkpoints;
        }
    }

    /// What import recorded for the block at `root`, if anything.
    pub fn fork_choice_record(&self, root: &H256) -> Option<ForkChoiceNodeRecord> {
        self.beacon
            .lock()
            .unwrap()
            .fork_choice_records
            .get(root)
            .copied()
    }

    /// Fills in the checkpoints of a block whose record has none, from its
    /// post-state read off the actor. Does nothing for a block with no record
    /// (finalized past since), so a late answer cannot grow the map.
    pub fn record_fork_choice_checkpoints(
        &self,
        root: H256,
        justified: BeaconCheckpoint,
        finalized: BeaconCheckpoint,
    ) {
        if let Some(record) = self
            .beacon
            .lock()
            .unwrap()
            .fork_choice_records
            .get_mut(&root)
        {
            record.checkpoints = Some((justified, finalized));
        }
    }

    /// Drops the records of blocks below `finalized_slot`, keeping `keep`'s
    /// (the finalized block, which can sit below its checkpoint's slot).
    pub fn prune_fork_choice_records(&self, finalized_slot: u64, keep: H256) {
        self.beacon
            .lock()
            .unwrap()
            .fork_choice_records
            .retain(|root, record| record.slot >= finalized_slot || *root == keep);
    }

    /// Publishes a snapshot of the fork choice over `index` (the block index
    /// the head computation just walked), for the debug routes to read.
    ///
    /// Copies everything out under one hold of the scratch lock: the cached
    /// weights (refreshed if a vote moved since the head walk, never
    /// rebuilt), the payload links, records, verified payloads, PTC votes and
    /// execution verdicts. Nothing is decoded or read from disk under it. A
    /// stale array (a prune or a removal since the walk) publishes nothing,
    /// leaving the previous snapshot in place. Returns whether it published.
    pub fn publish_fork_choice_snapshot(&self, index: &HashMap<H256, (u64, H256)>) -> bool {
        if self.chain != Chain::Beacon {
            return false;
        }
        let (Ok(justified), Ok(finalized)) = (self.latest_justified(), self.latest_finalized())
        else {
            return false;
        };
        let justified = Self::as_beacon_checkpoint(justified);
        let finalized = Self::as_beacon_checkpoint(finalized);

        let mut blocks = {
            let mut guard = self.beacon.lock().unwrap();
            let scratch = &mut *guard;
            scratch.proto_array.refresh();
            let Some(nodes) = scratch.proto_array.node_totals(index) else {
                return false;
            };
            nodes
                .into_iter()
                .map(|node| {
                    let link = scratch
                        .payload_links
                        .get(&node.root)
                        .map(|&(_, link)| link)
                        .or(node.link)
                        .or_else(|| {
                            link_from_records(&scratch.fork_choice_records, node.root, node.parent)
                        });
                    let is_gloas = link.is_some_and(BlockPayloadLink::is_gloas);
                    let ptc = match (
                        scratch.payload_timeliness_vote.get(&node.root),
                        scratch.payload_data_availability_vote.get(&node.root),
                    ) {
                        (Some(timeliness), Some(availability)) if is_gloas => {
                            PtcCounts::of(timeliness, availability)
                        }
                        _ => PtcCounts::default(),
                    };
                    let payload_validity = if is_gloas {
                        scratch
                            .block_payload_statuses
                            .get(&node.root)
                            .map_or(NodeValidity::Optimistic, |&(_, status)| {
                                NodeValidity::of_status(status)
                            })
                    } else if scratch.optimistic_roots.contains_key(&node.root) {
                        NodeValidity::Optimistic
                    } else {
                        NodeValidity::Valid
                    };
                    let parent_root = node
                        .parent
                        .or_else(|| index.get(&node.root).map(|&(_, parent)| parent))
                        .unwrap_or_default();
                    SnapshotBlock {
                        root: node.root,
                        slot: node.slot,
                        parent_root,
                        parent_retained: node.parent.is_some(),
                        link,
                        weights: node.total,
                        record: scratch.fork_choice_records.get(&node.root).copied(),
                        payload_verified: is_gloas
                            && scratch.verified_payloads.contains(&node.root),
                        ptc,
                        // Filled in below, parents first.
                        builds_on_validity: payload_validity,
                        payload_validity,
                    }
                })
                .collect::<Vec<_>>()
        };

        // A pre-gloas block builds on its own payload. A gloas block builds on
        // the payload its link names: its parent's own when FULL, or whatever
        // its parent builds on when EMPTY. Parents come first, so each parent
        // is settled before its children read it.
        let mut settled: HashMap<H256, (NodeValidity, NodeValidity)> =
            HashMap::with_capacity(blocks.len());
        for block in &mut blocks {
            if block.is_gloas() {
                let parent = settled.get(&block.parent_root).copied();
                block.builds_on_validity =
                    match (block.link.and_then(|l| l.parent_status()), parent) {
                        (Some(PayloadStatus::Full), Some((_, parent_payload))) => parent_payload,
                        (Some(PayloadStatus::Empty), Some((parent_builds_on, _))) => {
                            parent_builds_on
                        }
                        // The parent is below the retained window (the oldest
                        // block), or the link is unknown: the store's own rule.
                        _ => {
                            if self.is_beacon_block_optimistic(block.root) {
                                NodeValidity::Optimistic
                            } else {
                                NodeValidity::Valid
                            }
                        }
                    };
            }
            settled.insert(
                block.root,
                (block.builds_on_validity, block.payload_validity),
            );
        }

        let mut slot = self
            .fork_choice_snapshot
            .lock()
            .expect("fork-choice snapshot lock poisoned");
        let version = slot.as_ref().map_or(1, |held| held.version + 1);
        *slot = Some(Arc::new(ForkChoiceSnapshot {
            version,
            justified,
            finalized,
            blocks,
        }));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptc_counts_count_positions_not_validators() {
        // Positions 0 and 2 belong to one validator; both count.
        let timeliness = [Some(true), None, Some(true), Some(false)];
        let availability = [Some(true), None, Some(false), Some(true)];
        let counts = PtcCounts::of(&timeliness, &availability);
        assert_eq!(counts.attesters, 3);
        assert_eq!(counts.payload_present, 2);
        assert_eq!(counts.blob_data_available, 2);
    }

    #[test]
    fn a_missing_link_is_worked_out_from_the_recorded_hashes() {
        let record = |slot, payload: u8, bid_parent: Option<u8>| ForkChoiceNodeRecord {
            slot,
            hashes: NodeExecutionHashes {
                payload: H256::repeat_byte(payload),
                bid_parent: bid_parent.map(H256::repeat_byte),
            },
            checkpoints: None,
        };
        let (fulu, g1, full, empty) = (
            H256::repeat_byte(1),
            H256::repeat_byte(2),
            H256::repeat_byte(3),
            H256::repeat_byte(4),
        );
        let records: HashMap<H256, ForkChoiceNodeRecord> = [
            (fulu, record(1, 0xa, None)),
            (g1, record(2, 0xb, Some(0xa))),
            (full, record(3, 0xc, Some(0xb))),
            (empty, record(3, 0xd, Some(0xa))),
        ]
        .into_iter()
        .collect();
        let gloas = |parent_status| Some(BlockPayloadLink::Gloas { parent_status });
        assert_eq!(
            link_from_records(&records, fulu, None),
            Some(BlockPayloadLink::PreGloas)
        );
        assert_eq!(
            link_from_records(&records, g1, Some(fulu)),
            gloas(Some(PayloadStatus::Full)),
            "a pre-gloas parent is built on as FULL"
        );
        assert_eq!(
            link_from_records(&records, full, Some(g1)),
            gloas(Some(PayloadStatus::Full))
        );
        assert_eq!(
            link_from_records(&records, empty, Some(g1)),
            gloas(Some(PayloadStatus::Empty))
        );
        assert_eq!(link_from_records(&records, g1, None), gloas(None));
        assert_eq!(
            link_from_records(&records, H256::repeat_byte(9), None),
            None
        );
    }

    #[test]
    fn a_pre_gloas_block_weighs_its_pending_total_on_its_one_node() {
        let block = SnapshotBlock {
            root: H256::repeat_byte(1),
            slot: 1,
            parent_root: H256::ZERO,
            parent_retained: false,
            link: Some(BlockPayloadLink::PreGloas),
            weights: [3, 4, 9],
            record: None,
            payload_verified: false,
            ptc: PtcCounts::default(),
            builds_on_validity: NodeValidity::Valid,
            payload_validity: NodeValidity::Valid,
        };
        assert_eq!(block.weight(PayloadStatus::Full), 9);
        let gloas = SnapshotBlock {
            link: Some(BlockPayloadLink::Gloas {
                parent_status: Some(PayloadStatus::Full),
            }),
            ..block
        };
        assert_eq!(gloas.weight(PayloadStatus::Empty), 3);
        assert_eq!(gloas.weight(PayloadStatus::Full), 4);
        assert_eq!(gloas.weight(PayloadStatus::Pending), 9);
    }
}
