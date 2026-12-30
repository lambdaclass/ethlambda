//! The light client sync protocol, altair through gloas.
//!
//! Both sides of it. A full node derives light client data from its blocks and
//! states (`full-node.md`: [`create_light_client_bootstrap`],
//! [`create_light_client_update`]) and keeps the best update of each sync
//! committee period ([`is_better_update`]). A light client follows the chain
//! from that data alone (`sync-protocol.md`: [`LightClientStore`] and the
//! functions over it), bringing older data forward to its own fork first
//! (`fork.md`: [`upgrade_light_client_data`]).
//!
//! The containers are in [`ethlambda_types::beacon::light_client`], re-exported
//! here.
//!
//! # Merkle proofs
//!
//! Nothing here goes through a generic proof routine. The field roots of a
//! state or a block body are the leaves of one small tree, whose nodes are
//! hashed once and then read for every branch: a state's three branches cost
//! what its `hash_tree_root` does. Two layouts exist, `MerkleTree` for the
//! ordinary containers and `ProgressiveTree` for gloas's (EIP-7495).

use core::cmp::Reverse;

pub use ethlambda_types::beacon::light_client::*;

use crate::beacon::bls;
use crate::beacon::config::Config;
use crate::beacon::constants::{DOMAIN_SYNC_COMMITTEE, GENESIS_SLOT};
use crate::beacon::containers::altair::SyncCommittee;
use crate::beacon::containers::shared::BeaconBlockHeader;
use crate::beacon::containers::{self, BeaconState, SignedBeaconBlock};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::fork::ForkName;
use crate::beacon::hash::hash_concat;
use crate::beacon::helpers::altair::compute_sync_committee_period;
use crate::beacon::helpers::misc::{compute_domain, compute_epoch_at_slot, compute_signing_root};
use crate::beacon::preset;
use crate::beacon::primitives::{BlsPubkey, Bytes32, HashTreeRoot as _, Root, Slot};
use crate::beacon::{lean_block_unreachable, lean_fork_unreachable, lean_state_unreachable};

// ---------------------------------------------------------------------------
// Merkle proofs
// ---------------------------------------------------------------------------

/// `latest_block_header`'s position among a state's fields, in every fork.
const LATEST_BLOCK_HEADER_FIELD: usize = 4;
/// `finalized_checkpoint`'s position among a state's fields, altair on.
const FINALIZED_CHECKPOINT_FIELD: usize = 20;
/// `current_sync_committee`'s position among a state's fields, altair on.
const CURRENT_SYNC_COMMITTEE_FIELD: usize = 22;
/// `next_sync_committee`'s position among a state's fields, altair on.
const NEXT_SYNC_COMMITTEE_FIELD: usize = 23;
/// `execution_payload`'s position among a body's fields, capella through fulu.
const EXECUTION_PAYLOAD_FIELD: usize = 9;
/// `signed_execution_payload_bid`'s position among a gloas body's fields.
const SIGNED_EXECUTION_PAYLOAD_BID_FIELD: usize = 10;
/// `parent_block_hash`'s position among a bid's fields.
const PARENT_BLOCK_HASH_FIELD: usize = 0;
/// `block_hash`'s position among an execution payload header's fields.
const BLOCK_HASH_FIELD: usize = 12;

/// A perfect binary merkle tree with every node kept, so that each is hashed
/// once however many branches are read from it.
struct MerkleTree {
    /// By generalized index: the root at 1, the leaves in the upper half.
    /// Position 0 is unused.
    nodes: Vec<Root>,
}

impl MerkleTree {
    /// A container's tree: `leaves` padded with zero to the next power of two.
    fn of_container(leaves: &[Root]) -> Self {
        Self::with_width(leaves, leaves.len().next_power_of_two())
    }

    /// `leaves` padded with zero to `width`, a power of two no smaller than
    /// their count.
    fn with_width(leaves: &[Root], width: usize) -> Self {
        let mut nodes = vec![Root::ZERO; 2 * width];
        nodes[width..width + leaves.len()].copy_from_slice(leaves);
        for node in (1..width).rev() {
            nodes[node] = hash_concat(nodes[2 * node].as_slice(), nodes[2 * node + 1].as_slice());
        }
        Self { nodes }
    }

    fn width(&self) -> usize {
        self.nodes.len() / 2
    }

    fn root(&self) -> Root {
        self.nodes[1]
    }

    /// Appends the siblings on the way from leaf `index` to the root.
    fn extend_branch(&self, index: usize, branch: &mut Vec<Bytes32>) {
        let mut node = self.width() + index;
        while node > 1 {
            branch.push(self.nodes[node ^ 1]);
            node /= 2;
        }
    }
}

/// A progressive container's tree (EIP-7495): perfect subtrees of 1, 4, 16, ...
/// leaves chained from the root down, each on the left of everything after it,
/// with the bitvector of active fields mixed in on top.
struct ProgressiveTree {
    subtrees: Vec<MerkleTree>,
    /// `chain[i]` is what subtree `i` and all after it fold into. The last,
    /// past the final subtree, is the zero node that ends the chain.
    chain: Vec<Root>,
    active_fields: Root,
}

impl ProgressiveTree {
    /// The tree of a container whose fields are all active, as gloas's are.
    fn of_container(leaves: &[Root]) -> Self {
        Self::with_gaps(leaves, &[])
    }

    /// The tree of a container with inactive positions, as heze's state and
    /// body have: `leaves` holds a zero leaf at each position in `gaps`, which
    /// the active-fields bitvector leaves unset.
    fn with_gaps(leaves: &[Root], gaps: &[usize]) -> Self {
        let mut subtrees = Vec::new();
        let mut remaining = leaves;
        let mut width = 1;
        while !remaining.is_empty() {
            let (subtree, rest) = remaining.split_at(remaining.len().min(width));
            subtrees.push(MerkleTree::with_width(subtree, width));
            remaining = rest;
            width *= 4;
        }

        let mut chain = vec![Root::ZERO; subtrees.len() + 1];
        for (position, subtree) in subtrees.iter().enumerate().rev() {
            chain[position] =
                hash_concat(subtree.root().as_slice(), chain[position + 1].as_slice());
        }

        let mut active_fields = Root::ZERO;
        for field in (0..leaves.len()).filter(|field| !gaps.contains(field)) {
            active_fields.0[field / 8] |= 1 << (field % 8);
        }
        Self {
            subtrees,
            chain,
            active_fields,
        }
    }

    fn root(&self) -> Root {
        hash_concat(self.chain[0].as_slice(), self.active_fields.as_slice())
    }

    /// Appends the siblings on the way from field `index` to the root: up its
    /// own subtree, then everything chained after it, then each subtree before
    /// it, then the active fields.
    fn extend_branch(&self, mut index: usize, branch: &mut Vec<Bytes32>) {
        let mut position = 0;
        while index >= self.subtrees[position].width() {
            index -= self.subtrees[position].width();
            position += 1;
        }
        self.subtrees[position].extend_branch(index, branch);
        branch.push(self.chain[position + 1]);
        let before = self.subtrees[..position].iter().rev();
        branch.extend(before.map(MerkleTree::root));
        branch.push(self.active_fields);
    }
}

/// The tree of one container's fields, in whichever layout it has.
enum FieldTree {
    Ordinary(MerkleTree),
    Progressive(ProgressiveTree),
}

impl FieldTree {
    /// The tree of a state's fields.
    fn of_state(state: &BeaconState, field_roots: &[Root]) -> Self {
        match state {
            BeaconState::Gloas(_) => Self::Progressive(ProgressiveTree::of_container(field_roots)),
            BeaconState::Heze(_) => Self::Progressive(ProgressiveTree::with_gaps(
                field_roots,
                &containers::heze::BEACON_STATE_INACTIVE_FIELDS,
            )),
            BeaconState::Phase0(_)
            | BeaconState::Altair(_)
            | BeaconState::Bellatrix(_)
            | BeaconState::Capella(_)
            | BeaconState::Deneb(_)
            | BeaconState::Electra(_)
            | BeaconState::Fulu(_) => Self::Ordinary(MerkleTree::of_container(field_roots)),
            BeaconState::Lean(_) => lean_state_unreachable("FieldTree::of_state"),
        }
    }

    fn root(&self) -> Root {
        match self {
            Self::Ordinary(tree) => tree.root(),
            Self::Progressive(tree) => tree.root(),
        }
    }

    /// The branch from field `index` to the root, after `below`: the siblings
    /// further down, for a leaf inside that field.
    fn branch(&self, index: usize, mut below: Vec<Bytes32>) -> Vec<Bytes32> {
        match self {
            Self::Ordinary(tree) => tree.extend_branch(index, &mut below),
            Self::Progressive(tree) => tree.extend_branch(index, &mut below),
        }
        below
    }
}

/// The three branches light client data takes from one state, and the root they
/// prove against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightClientStateProofs {
    /// The state's root, as [`BeaconState::compute_state_root`] gives it.
    pub state_root: Root,
    /// Proves `current_sync_committee`.
    pub current_sync_committee_branch: Vec<Bytes32>,
    /// Proves `next_sync_committee`.
    pub next_sync_committee_branch: Vec<Bytes32>,
    /// Proves `finalized_checkpoint.root`.
    pub finality_branch: Vec<Bytes32>,
}

impl LightClientStateProofs {
    /// Computes every branch from one pass over the state's field roots.
    ///
    /// The root the node may have cached in `latest_block_header` is left out
    /// (see [`BeaconState::to_canonical`]): the branches prove against the state
    /// the specification has, whichever of the two `state` is.
    ///
    /// [`Error::UnsupportedForFork`] for phase0, which has no sync committees.
    pub fn new(state: &BeaconState) -> Result<Self> {
        let mut field_roots = state.field_roots()?;
        let header = state.latest_block_header();
        if state.slot() == header.slot && !header.state_root.is_zero() {
            let canonical = BeaconBlockHeader {
                state_root: Root::ZERO,
                ..header.clone()
            };
            field_roots[LATEST_BLOCK_HEADER_FIELD] = canonical.hash_tree_root();
        }
        let tree = FieldTree::of_state(state, &field_roots);
        // A checkpoint is a two-leaf tree of its own, with the root on the
        // right, so the epoch is the finalized root's first sibling.
        let finalized_epoch = state.finalized_checkpoint().epoch.hash_tree_root();

        Ok(Self {
            state_root: tree.root(),
            current_sync_committee_branch: tree.branch(CURRENT_SYNC_COMMITTEE_FIELD, Vec::new()),
            next_sync_committee_branch: tree.branch(NEXT_SYNC_COMMITTEE_FIELD, Vec::new()),
            finality_branch: tree.branch(FINALIZED_CHECKPOINT_FIELD, vec![finalized_epoch]),
        })
    }
}

/// The branch and root of an ordinary body whose `execution_payload` is the
/// leaf.
fn execution_branch_and_body_root(field_roots: &[Root]) -> (capella::ExecutionBranch, Root) {
    let body = MerkleTree::of_container(field_roots);
    let mut branch = Vec::with_capacity(floorlog2(EXECUTION_PAYLOAD_GINDEX));
    body.extend_branch(EXECUTION_PAYLOAD_FIELD, &mut branch);
    (fixed_branch(branch), body.root())
}

/// `block_hash`'s branch within an execution payload header with these field
/// roots.
fn block_hash_branch(field_roots: &[Root]) -> Vec<Bytes32> {
    let mut branch = Vec::new();
    MerkleTree::of_container(field_roots).extend_branch(BLOCK_HASH_FIELD, &mut branch);
    branch
}

/// A branch this module just built, as the vector its schema holds it in.
fn fixed_branch<const DEPTH: usize>(branch: Vec<Bytes32>) -> MerkleBranch<DEPTH> {
    branch
        .try_into()
        .expect("a branch is as long as its generalized index is deep")
}

/// The specification's `normalize_merkle_branch`: `branch` as a vector of
/// `DEPTH` nodes, zeros in front.
fn normalize_merkle_branch<const DEPTH: usize>(branch: &[Bytes32]) -> MerkleBranch<DEPTH> {
    let padding = DEPTH
        .checked_sub(branch.len())
        .expect("no later schema has a shorter branch");
    let mut normalized = vec![Bytes32::ZERO; padding];
    normalized.extend_from_slice(branch);
    fixed_branch(normalized)
}

/// The specification's `compute_merkle_branch_root`: what `leaf` at `gindex`
/// folds up to through `branch`.
fn compute_merkle_branch_root(leaf: Bytes32, branch: &[Bytes32], gindex: GeneralizedIndex) -> Root {
    let mut node = leaf;
    let mut position = gindex;
    for sibling in branch {
        node = if position % 2 == 1 {
            hash_concat(sibling.as_slice(), node.as_slice())
        } else {
            hash_concat(node.as_slice(), sibling.as_slice())
        };
        position /= 2;
    }
    node
}

/// The specification's `is_valid_normalized_merkle_branch`: whether `branch`
/// proves `leaf` at `gindex` under `root`.
///
/// `schema_depth` is the branch length the data's schema has. It is more than
/// `gindex` is deep for data brought forward from an earlier fork, and every
/// node of the difference, which comes first, has to be zero: nothing else
/// would read them. A branch of any other length is refused, where
/// [`is_valid_merkle_branch`](crate::beacon::helpers::misc::is_valid_merkle_branch)
/// ignores what a longer one holds past the depth.
pub fn is_valid_normalized_merkle_branch(
    leaf: Bytes32,
    branch: &[Bytes32],
    gindex: GeneralizedIndex,
    schema_depth: usize,
    root: Root,
) -> bool {
    if gindex == 0 || branch.len() != schema_depth {
        return false;
    }
    let Some(padding) = schema_depth.checked_sub(floorlog2(gindex)) else {
        return false;
    };
    let (padding, branch) = branch.split_at(padding);
    padding.iter().all(Bytes32::is_zero) && compute_merkle_branch_root(leaf, branch, gindex) == root
}

/// The generalized indices of what light client data proves from a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateGindices {
    pub finalized_root: GeneralizedIndex,
    pub current_sync_committee: GeneralizedIndex,
    pub next_sync_committee: GeneralizedIndex,
}

impl StateGindices {
    /// The indices in `fork`'s state.
    ///
    /// Phase0 answers altair's, as the specification's `*_gindex_at_slot`
    /// functions do for a slot that early.
    pub fn of(fork: ForkName) -> Self {
        match fork {
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb => Self {
                finalized_root: FINALIZED_ROOT_GINDEX,
                current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX,
                next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX,
            },
            ForkName::Electra | ForkName::Fulu => Self {
                finalized_root: FINALIZED_ROOT_GINDEX_ELECTRA,
                current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA,
                next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX_ELECTRA,
            },
            // Heze's retired state fields are inactive gaps, so every other
            // field keeps gloas's generalized index.
            ForkName::Gloas | ForkName::Heze => Self {
                finalized_root: FINALIZED_ROOT_GINDEX_GLOAS,
                current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX_GLOAS,
                next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX_GLOAS,
            },
            ForkName::Lean => lean_fork_unreachable("StateGindices::of"),
        }
    }

    /// The specification's `finalized_root_gindex_at_slot` and its two
    /// siblings: the indices in a state at `slot`.
    pub fn at_slot(slot: Slot, config: &Config) -> Self {
        Self::of(fork_at_slot(slot, config))
    }
}

pub(crate) fn fork_at_slot(slot: Slot, config: &Config) -> ForkName {
    config.fork_at_epoch(compute_epoch_at_slot(slot))
}

/// The specification's `compute_sync_committee_period_at_slot`.
pub fn compute_sync_committee_period_at_slot(slot: Slot) -> u64 {
    compute_sync_committee_period(compute_epoch_at_slot(slot))
}

// ---------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------

/// The specification's `block_to_light_client_header`, in the block's own fork.
///
/// The body is merkleized once: its root, and the branch proving what the
/// header says about execution, come out of the same tree, and a payload's
/// transactions and withdrawals are rooted only for its header.
///
/// A phase0 block, which an altair update can finalize, gives an altair header.
/// A bellatrix block gives one too, without its payload, as the specification
/// has it.
///
/// # Panics
///
/// On [`SignedBeaconBlock::Lean`].
pub fn block_to_light_client_header(block: &SignedBeaconBlock) -> LightClientHeader {
    let beacon = |body_root| BeaconBlockHeader {
        slot: block.slot(),
        proposer_index: block.proposer_index(),
        parent_root: block.parent_root(),
        state_root: block.state_root(),
        body_root,
    };
    let beacon_only = || altair::LightClientHeader {
        beacon: beacon(block.body_root()),
    };
    // Deneb's payload, which electra and fulu bodies carry too.
    let deneb_header = |payload: &containers::deneb::ExecutionPayload,
                        field_roots: &dyn Fn(Root) -> Vec<Root>| {
        let execution = containers::deneb::ExecutionPayloadHeader::from(payload);
        let (execution_branch, body_root) =
            execution_branch_and_body_root(&field_roots(execution.hash_tree_root()));
        deneb::LightClientHeader {
            beacon: beacon(body_root),
            execution,
            execution_branch,
        }
    };

    match block {
        SignedBeaconBlock::Phase0(_) | SignedBeaconBlock::Altair(_) => {
            LightClientHeader::Altair(beacon_only())
        }
        SignedBeaconBlock::Bellatrix(_) => LightClientHeader::Bellatrix(beacon_only()),
        SignedBeaconBlock::Capella(block) => {
            let body = &block.message.body;
            let execution =
                containers::capella::ExecutionPayloadHeader::from(&body.execution_payload);
            let (execution_branch, body_root) =
                execution_branch_and_body_root(&body.field_roots(execution.hash_tree_root()));
            LightClientHeader::Capella(capella::LightClientHeader {
                beacon: beacon(body_root),
                execution,
                execution_branch,
            })
        }
        SignedBeaconBlock::Deneb(block) => {
            let body = &block.message.body;
            LightClientHeader::Deneb(deneb_header(&body.execution_payload, &|payload_root| {
                body.field_roots(payload_root)
            }))
        }
        SignedBeaconBlock::Electra(block) => {
            let body = &block.message.body;
            LightClientHeader::Electra(deneb_header(&body.execution_payload, &|payload_root| {
                body.field_roots(payload_root)
            }))
        }
        SignedBeaconBlock::Fulu(block) => {
            let body = &block.message.body;
            LightClientHeader::Fulu(deneb_header(&body.execution_payload, &|payload_root| {
                body.field_roots(payload_root)
            }))
        }
        SignedBeaconBlock::Gloas(block) => {
            let body = &block.message.body;
            let signed_bid = &body.signed_execution_payload_bid;
            let bid = ProgressiveTree::of_container(&signed_bid.message.field_roots());
            let signature_root = signed_bid.signature.hash_tree_root();
            let signed_bid_root = hash_concat(bid.root().as_slice(), signature_root.as_slice());
            let body_tree = ProgressiveTree::of_container(&body.field_roots(signed_bid_root));

            let mut branch = Vec::with_capacity(floorlog2(EXECUTION_BLOCK_HASH_GINDEX_GLOAS));
            bid.extend_branch(PARENT_BLOCK_HASH_FIELD, &mut branch);
            branch.push(signature_root);
            body_tree.extend_branch(SIGNED_EXECUTION_PAYLOAD_BID_FIELD, &mut branch);
            LightClientHeader::Gloas(gloas::LightClientHeader {
                beacon: beacon(body_tree.root()),
                execution_block_hash: signed_bid.message.parent_block_hash,
                execution_branch: fixed_branch(branch),
            })
        }
        // Gloas's header, from a body whose retired fields are inactive gaps:
        // the bid keeps gloas's position, so the branch has gloas's depth.
        SignedBeaconBlock::Heze(block) => {
            let body = &block.message.body;
            let signed_bid = &body.signed_execution_payload_bid;
            let bid = ProgressiveTree::of_container(&signed_bid.message.field_roots());
            let signature_root = signed_bid.signature.hash_tree_root();
            let signed_bid_root = hash_concat(bid.root().as_slice(), signature_root.as_slice());
            let body_tree = ProgressiveTree::with_gaps(
                &body.field_roots(signed_bid_root),
                &containers::heze::BEACON_BLOCK_BODY_INACTIVE_FIELDS,
            );

            let mut branch = Vec::with_capacity(floorlog2(EXECUTION_BLOCK_HASH_GINDEX_GLOAS));
            bid.extend_branch(PARENT_BLOCK_HASH_FIELD, &mut branch);
            branch.push(signature_root);
            body_tree.extend_branch(SIGNED_EXECUTION_PAYLOAD_BID_FIELD, &mut branch);
            LightClientHeader::Heze(gloas::LightClientHeader {
                beacon: beacon(body_tree.root()),
                execution_block_hash: signed_bid.message.parent_block_hash,
                execution_branch: fixed_branch(branch),
            })
        }
        SignedBeaconBlock::Lean(_) => lean_block_unreachable("block_to_light_client_header"),
    }
}

/// A capella payload header out of the deneb one it was brought forward as,
/// whose root is the one the capella body committed to.
fn without_blob_gas(
    execution: &containers::deneb::ExecutionPayloadHeader,
) -> containers::capella::ExecutionPayloadHeader {
    containers::capella::ExecutionPayloadHeader {
        parent_hash: execution.parent_hash,
        fee_recipient: execution.fee_recipient,
        state_root: execution.state_root,
        receipts_root: execution.receipts_root,
        logs_bloom: execution.logs_bloom.clone(),
        prev_randao: execution.prev_randao,
        block_number: execution.block_number,
        gas_limit: execution.gas_limit,
        gas_used: execution.gas_used,
        timestamp: execution.timestamp,
        extra_data: execution.extra_data.clone(),
        base_fee_per_gas: execution.base_fee_per_gas,
        block_hash: execution.block_hash,
        transactions_root: execution.transactions_root,
        withdrawals_root: execution.withdrawals_root,
    }
}

/// The specification's `get_lc_execution_root`: the root of the execution
/// payload header a block of that slot committed to, or from gloas on the
/// execution block hash. Zero before capella.
///
/// A gloas header keeps only the block hash of an older one, so there the root
/// is folded back up from the part of the branch inside the payload header.
pub fn get_lc_execution_root(header: &LightClientHeader, config: &Config) -> Root {
    let fork = fork_at_slot(header.beacon().slot, config);
    if fork < ForkName::Capella {
        return Root::ZERO;
    }
    match header {
        LightClientHeader::Altair(_) | LightClientHeader::Bellatrix(_) => Root::ZERO,
        LightClientHeader::Capella(header) => header.execution.hash_tree_root(),
        LightClientHeader::Deneb(header)
        | LightClientHeader::Electra(header)
        | LightClientHeader::Fulu(header) => {
            if fork >= ForkName::Deneb {
                header.execution.hash_tree_root()
            } else {
                without_blob_gas(&header.execution).hash_tree_root()
            }
        }
        LightClientHeader::Gloas(header) | LightClientHeader::Heze(header) => {
            if fork >= ForkName::Gloas {
                return header.execution_block_hash;
            }
            let (block_hash_gindex, empty_root) = if fork >= ForkName::Deneb {
                (
                    EXECUTION_BLOCK_HASH_GINDEX_DENEB,
                    containers::deneb::ExecutionPayloadHeader::empty().hash_tree_root(),
                )
            } else {
                (
                    EXECUTION_BLOCK_HASH_GINDEX,
                    containers::capella::ExecutionPayloadHeader::empty().hash_tree_root(),
                )
            };
            // The empty header, not a block's at slot 0 (v1.7.0-beta.6).
            if *header == gloas::LightClientHeader::empty() {
                return empty_root;
            }
            // The last nodes of the branch lead from the payload header to the
            // body's root, and the ones before them from the block hash to the
            // payload header's.
            let within_body = header.execution_branch.len() - floorlog2(EXECUTION_PAYLOAD_GINDEX);
            let padding = header.execution_branch.len() - floorlog2(block_hash_gindex);
            compute_merkle_branch_root(
                header.execution_block_hash,
                &header.execution_branch[padding..within_body],
                block_hash_gindex,
            )
        }
    }
}

/// The specification's `is_valid_light_client_header`: whether what `header`
/// says about execution is proven by its beacon header's body root, or absent
/// for a block from before its fork carried any.
pub fn is_valid_light_client_header(header: &LightClientHeader, config: &Config) -> bool {
    let fork = fork_at_slot(header.beacon().slot, config);
    let body_root = header.beacon().body_root;
    let proves_payload = |execution_branch: &[Bytes32]| {
        is_valid_normalized_merkle_branch(
            get_lc_execution_root(header, config),
            execution_branch,
            EXECUTION_PAYLOAD_GINDEX,
            floorlog2(EXECUTION_PAYLOAD_GINDEX),
            body_root,
        )
    };

    match header {
        LightClientHeader::Altair(_) | LightClientHeader::Bellatrix(_) => true,
        LightClientHeader::Capella(header) => {
            if fork < ForkName::Capella {
                return header.execution == containers::capella::ExecutionPayloadHeader::empty()
                    && header.execution_branch.iter().all(Bytes32::is_zero);
            }
            proves_payload(&header.execution_branch)
        }
        LightClientHeader::Deneb(header)
        | LightClientHeader::Electra(header)
        | LightClientHeader::Fulu(header) => {
            if fork < ForkName::Deneb
                && (header.execution.blob_gas_used != 0 || header.execution.excess_blob_gas != 0)
            {
                return false;
            }
            if fork < ForkName::Capella {
                return header.execution == containers::deneb::ExecutionPayloadHeader::empty()
                    && header.execution_branch.iter().all(Bytes32::is_zero);
            }
            proves_payload(&header.execution_branch)
        }
        LightClientHeader::Gloas(header) | LightClientHeader::Heze(header) => {
            let gindex = if fork >= ForkName::Gloas {
                EXECUTION_BLOCK_HASH_GINDEX_GLOAS
            } else if fork >= ForkName::Deneb {
                EXECUTION_BLOCK_HASH_GINDEX_DENEB
            } else if fork >= ForkName::Capella {
                EXECUTION_BLOCK_HASH_GINDEX
            } else {
                return header.execution_block_hash.is_zero()
                    && header.execution_branch.iter().all(Bytes32::is_zero);
            };
            is_valid_normalized_merkle_branch(
                header.execution_block_hash,
                &header.execution_branch,
                gindex,
                floorlog2(EXECUTION_BLOCK_HASH_GINDEX_GLOAS),
                body_root,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Upgrades
// ---------------------------------------------------------------------------

/// Capella's `upgrade_lc_header_to_capella`. What the block's payload held is
/// not recovered: the header says nothing about execution.
pub fn upgrade_lc_header_to_capella(pre: altair::LightClientHeader) -> capella::LightClientHeader {
    capella::LightClientHeader {
        beacon: pre.beacon,
        ..capella::LightClientHeader::empty()
    }
}

/// Deneb's `upgrade_lc_header_to_deneb`.
pub fn upgrade_lc_header_to_deneb(pre: capella::LightClientHeader) -> deneb::LightClientHeader {
    deneb::LightClientHeader {
        beacon: pre.beacon,
        execution: containers::deneb::ExecutionPayloadHeader {
            parent_hash: pre.execution.parent_hash,
            fee_recipient: pre.execution.fee_recipient,
            state_root: pre.execution.state_root,
            receipts_root: pre.execution.receipts_root,
            logs_bloom: pre.execution.logs_bloom,
            prev_randao: pre.execution.prev_randao,
            block_number: pre.execution.block_number,
            gas_limit: pre.execution.gas_limit,
            gas_used: pre.execution.gas_used,
            timestamp: pre.execution.timestamp,
            extra_data: pre.execution.extra_data,
            base_fee_per_gas: pre.execution.base_fee_per_gas,
            block_hash: pre.execution.block_hash,
            transactions_root: pre.execution.transactions_root,
            withdrawals_root: pre.execution.withdrawals_root,
            blob_gas_used: 0,
            excess_blob_gas: 0,
        },
        execution_branch: pre.execution_branch,
    }
}

/// Electra's `upgrade_lc_header_to_electra`: the header does not change.
pub fn upgrade_lc_header_to_electra(pre: deneb::LightClientHeader) -> electra::LightClientHeader {
    pre
}

/// Fulu keeps electra's light client data, so the specification has no upgrade
/// to it. This and the other `_to_fulu` functions are the identity.
pub fn upgrade_lc_header_to_fulu(pre: electra::LightClientHeader) -> electra::LightClientHeader {
    pre
}

/// Gloas's `upgrade_lc_header_to_gloas`: the payload header is reduced to its
/// block hash, proven through where it sat in that header.
///
/// The header alone does not say whether it is a capella one brought forward,
/// whose payload header is a level shallower than deneb's, so its slot does.
pub fn upgrade_lc_header_to_gloas(
    pre: electra::LightClientHeader,
    config: &Config,
) -> gloas::LightClientHeader {
    if pre == electra::LightClientHeader::empty() {
        return gloas::LightClientHeader::empty();
    }
    let fork = fork_at_slot(pre.beacon.slot, config);
    let mut branch = if fork >= ForkName::Deneb {
        block_hash_branch(&pre.execution.field_roots())
    } else if fork >= ForkName::Capella {
        block_hash_branch(&without_blob_gas(&pre.execution).field_roots())
    } else {
        return gloas::LightClientHeader {
            beacon: pre.beacon,
            ..gloas::LightClientHeader::empty()
        };
    };
    branch.extend_from_slice(&pre.execution_branch);
    gloas::LightClientHeader {
        beacon: pre.beacon,
        execution_block_hash: pre.execution.block_hash,
        execution_branch: normalize_merkle_branch(&branch),
    }
}

/// Capella's `upgrade_lc_bootstrap_to_capella`.
pub fn upgrade_lc_bootstrap_to_capella(
    pre: altair::LightClientBootstrap,
) -> capella::LightClientBootstrap {
    capella::LightClientBootstrap {
        header: upgrade_lc_header_to_capella(pre.header),
        current_sync_committee: pre.current_sync_committee,
        current_sync_committee_branch: pre.current_sync_committee_branch,
    }
}

/// Deneb's `upgrade_lc_bootstrap_to_deneb`.
pub fn upgrade_lc_bootstrap_to_deneb(
    pre: capella::LightClientBootstrap,
) -> deneb::LightClientBootstrap {
    deneb::LightClientBootstrap {
        header: upgrade_lc_header_to_deneb(pre.header),
        current_sync_committee: pre.current_sync_committee,
        current_sync_committee_branch: pre.current_sync_committee_branch,
    }
}

/// Electra's `upgrade_lc_bootstrap_to_electra`.
pub fn upgrade_lc_bootstrap_to_electra(
    pre: deneb::LightClientBootstrap,
) -> electra::LightClientBootstrap {
    electra::LightClientBootstrap {
        header: upgrade_lc_header_to_electra(pre.header),
        current_sync_committee: pre.current_sync_committee,
        current_sync_committee_branch: normalize_merkle_branch(&pre.current_sync_committee_branch),
    }
}

/// See [`upgrade_lc_header_to_fulu`].
pub fn upgrade_lc_bootstrap_to_fulu(
    pre: electra::LightClientBootstrap,
) -> electra::LightClientBootstrap {
    pre
}

/// Gloas's `upgrade_lc_bootstrap_to_gloas`.
pub fn upgrade_lc_bootstrap_to_gloas(
    pre: electra::LightClientBootstrap,
    config: &Config,
) -> gloas::LightClientBootstrap {
    gloas::LightClientBootstrap {
        header: upgrade_lc_header_to_gloas(pre.header, config),
        current_sync_committee: pre.current_sync_committee,
        current_sync_committee_branch: normalize_merkle_branch(&pre.current_sync_committee_branch),
    }
}

/// Capella's `upgrade_lc_update_to_capella`.
pub fn upgrade_lc_update_to_capella(pre: altair::LightClientUpdate) -> capella::LightClientUpdate {
    capella::LightClientUpdate {
        attested_header: upgrade_lc_header_to_capella(pre.attested_header),
        next_sync_committee: pre.next_sync_committee,
        next_sync_committee_branch: pre.next_sync_committee_branch,
        finalized_header: upgrade_lc_header_to_capella(pre.finalized_header),
        finality_branch: pre.finality_branch,
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// Deneb's `upgrade_lc_update_to_deneb`.
pub fn upgrade_lc_update_to_deneb(pre: capella::LightClientUpdate) -> deneb::LightClientUpdate {
    deneb::LightClientUpdate {
        attested_header: upgrade_lc_header_to_deneb(pre.attested_header),
        next_sync_committee: pre.next_sync_committee,
        next_sync_committee_branch: pre.next_sync_committee_branch,
        finalized_header: upgrade_lc_header_to_deneb(pre.finalized_header),
        finality_branch: pre.finality_branch,
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// Electra's `upgrade_lc_update_to_electra`.
pub fn upgrade_lc_update_to_electra(pre: deneb::LightClientUpdate) -> electra::LightClientUpdate {
    electra::LightClientUpdate {
        attested_header: upgrade_lc_header_to_electra(pre.attested_header),
        next_sync_committee: pre.next_sync_committee,
        next_sync_committee_branch: normalize_merkle_branch(&pre.next_sync_committee_branch),
        finalized_header: upgrade_lc_header_to_electra(pre.finalized_header),
        finality_branch: normalize_merkle_branch(&pre.finality_branch),
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// See [`upgrade_lc_header_to_fulu`].
pub fn upgrade_lc_update_to_fulu(pre: electra::LightClientUpdate) -> electra::LightClientUpdate {
    pre
}

/// Gloas's `upgrade_lc_update_to_gloas`.
pub fn upgrade_lc_update_to_gloas(
    pre: electra::LightClientUpdate,
    config: &Config,
) -> gloas::LightClientUpdate {
    gloas::LightClientUpdate {
        attested_header: upgrade_lc_header_to_gloas(pre.attested_header, config),
        next_sync_committee: pre.next_sync_committee,
        next_sync_committee_branch: normalize_merkle_branch(&pre.next_sync_committee_branch),
        finalized_header: upgrade_lc_header_to_gloas(pre.finalized_header, config),
        finality_branch: normalize_merkle_branch(&pre.finality_branch),
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// Capella's `upgrade_lc_finality_update_to_capella`.
pub fn upgrade_lc_finality_update_to_capella(
    pre: altair::LightClientFinalityUpdate,
) -> capella::LightClientFinalityUpdate {
    capella::LightClientFinalityUpdate {
        attested_header: upgrade_lc_header_to_capella(pre.attested_header),
        finalized_header: upgrade_lc_header_to_capella(pre.finalized_header),
        finality_branch: pre.finality_branch,
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// Deneb's `upgrade_lc_finality_update_to_deneb`.
pub fn upgrade_lc_finality_update_to_deneb(
    pre: capella::LightClientFinalityUpdate,
) -> deneb::LightClientFinalityUpdate {
    deneb::LightClientFinalityUpdate {
        attested_header: upgrade_lc_header_to_deneb(pre.attested_header),
        finalized_header: upgrade_lc_header_to_deneb(pre.finalized_header),
        finality_branch: pre.finality_branch,
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// Electra's `upgrade_lc_finality_update_to_electra`.
pub fn upgrade_lc_finality_update_to_electra(
    pre: deneb::LightClientFinalityUpdate,
) -> electra::LightClientFinalityUpdate {
    electra::LightClientFinalityUpdate {
        attested_header: upgrade_lc_header_to_electra(pre.attested_header),
        finalized_header: upgrade_lc_header_to_electra(pre.finalized_header),
        finality_branch: normalize_merkle_branch(&pre.finality_branch),
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// See [`upgrade_lc_header_to_fulu`].
pub fn upgrade_lc_finality_update_to_fulu(
    pre: electra::LightClientFinalityUpdate,
) -> electra::LightClientFinalityUpdate {
    pre
}

/// Gloas's `upgrade_lc_finality_update_to_gloas`.
pub fn upgrade_lc_finality_update_to_gloas(
    pre: electra::LightClientFinalityUpdate,
    config: &Config,
) -> gloas::LightClientFinalityUpdate {
    gloas::LightClientFinalityUpdate {
        attested_header: upgrade_lc_header_to_gloas(pre.attested_header, config),
        finalized_header: upgrade_lc_header_to_gloas(pre.finalized_header, config),
        finality_branch: normalize_merkle_branch(&pre.finality_branch),
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// Capella's `upgrade_lc_optimistic_update_to_capella`.
pub fn upgrade_lc_optimistic_update_to_capella(
    pre: altair::LightClientOptimisticUpdate,
) -> capella::LightClientOptimisticUpdate {
    capella::LightClientOptimisticUpdate {
        attested_header: upgrade_lc_header_to_capella(pre.attested_header),
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// Deneb's `upgrade_lc_optimistic_update_to_deneb`.
pub fn upgrade_lc_optimistic_update_to_deneb(
    pre: capella::LightClientOptimisticUpdate,
) -> deneb::LightClientOptimisticUpdate {
    deneb::LightClientOptimisticUpdate {
        attested_header: upgrade_lc_header_to_deneb(pre.attested_header),
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// Electra's `upgrade_lc_optimistic_update_to_electra`.
pub fn upgrade_lc_optimistic_update_to_electra(
    pre: deneb::LightClientOptimisticUpdate,
) -> electra::LightClientOptimisticUpdate {
    electra::LightClientOptimisticUpdate {
        attested_header: upgrade_lc_header_to_electra(pre.attested_header),
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// See [`upgrade_lc_header_to_fulu`].
pub fn upgrade_lc_optimistic_update_to_fulu(
    pre: electra::LightClientOptimisticUpdate,
) -> electra::LightClientOptimisticUpdate {
    pre
}

/// Gloas's `upgrade_lc_optimistic_update_to_gloas`.
pub fn upgrade_lc_optimistic_update_to_gloas(
    pre: electra::LightClientOptimisticUpdate,
    config: &Config,
) -> gloas::LightClientOptimisticUpdate {
    gloas::LightClientOptimisticUpdate {
        attested_header: upgrade_lc_header_to_gloas(pre.attested_header, config),
        sync_aggregate: pre.sync_aggregate,
        signature_slot: pre.signature_slot,
    }
}

/// Light client data that a later fork's client can still use, once brought
/// forward to that fork's schema: what [`upgrade_light_client_data`] takes.
pub trait LightClientData: Sized {
    /// The fork this data is from.
    fn fork_name(&self) -> ForkName;

    /// The same data one fork later. Heze's, the newest, is returned as it is.
    fn upgrade_once(self, config: &Config) -> Self;
}

impl LightClientData for LightClientHeader {
    fn fork_name(&self) -> ForkName {
        self.fork_name()
    }

    fn upgrade_once(self, config: &Config) -> Self {
        match self {
            Self::Altair(pre) => Self::Bellatrix(pre),
            Self::Bellatrix(pre) => Self::Capella(upgrade_lc_header_to_capella(pre)),
            Self::Capella(pre) => Self::Deneb(upgrade_lc_header_to_deneb(pre)),
            Self::Deneb(pre) => Self::Electra(upgrade_lc_header_to_electra(pre)),
            Self::Electra(pre) => Self::Fulu(upgrade_lc_header_to_fulu(pre)),
            Self::Fulu(pre) => Self::Gloas(upgrade_lc_header_to_gloas(pre, config)),
            // Heze keeps gloas's containers, so its upgrade is the identity.
            Self::Gloas(pre) => Self::Heze(pre),
            Self::Heze(_) => self,
        }
    }
}

impl LightClientData for LightClientBootstrap {
    fn fork_name(&self) -> ForkName {
        self.fork_name()
    }

    fn upgrade_once(self, config: &Config) -> Self {
        match self {
            Self::Altair(pre) => Self::Bellatrix(pre),
            Self::Bellatrix(pre) => Self::Capella(upgrade_lc_bootstrap_to_capella(pre)),
            Self::Capella(pre) => Self::Deneb(upgrade_lc_bootstrap_to_deneb(pre)),
            Self::Deneb(pre) => Self::Electra(upgrade_lc_bootstrap_to_electra(pre)),
            Self::Electra(pre) => Self::Fulu(upgrade_lc_bootstrap_to_fulu(pre)),
            Self::Fulu(pre) => Self::Gloas(upgrade_lc_bootstrap_to_gloas(pre, config)),
            // Heze keeps gloas's containers, so its upgrade is the identity.
            Self::Gloas(pre) => Self::Heze(pre),
            Self::Heze(_) => self,
        }
    }
}

impl LightClientData for LightClientUpdate {
    fn fork_name(&self) -> ForkName {
        self.fork_name()
    }

    fn upgrade_once(self, config: &Config) -> Self {
        match self {
            Self::Altair(pre) => Self::Bellatrix(pre),
            Self::Bellatrix(pre) => Self::Capella(upgrade_lc_update_to_capella(pre)),
            Self::Capella(pre) => Self::Deneb(upgrade_lc_update_to_deneb(pre)),
            Self::Deneb(pre) => Self::Electra(upgrade_lc_update_to_electra(pre)),
            Self::Electra(pre) => Self::Fulu(upgrade_lc_update_to_fulu(pre)),
            Self::Fulu(pre) => Self::Gloas(upgrade_lc_update_to_gloas(pre, config)),
            // Heze keeps gloas's containers, so its upgrade is the identity.
            Self::Gloas(pre) => Self::Heze(pre),
            Self::Heze(_) => self,
        }
    }
}

impl LightClientData for LightClientFinalityUpdate {
    fn fork_name(&self) -> ForkName {
        self.fork_name()
    }

    fn upgrade_once(self, config: &Config) -> Self {
        match self {
            Self::Altair(pre) => Self::Bellatrix(pre),
            Self::Bellatrix(pre) => Self::Capella(upgrade_lc_finality_update_to_capella(pre)),
            Self::Capella(pre) => Self::Deneb(upgrade_lc_finality_update_to_deneb(pre)),
            Self::Deneb(pre) => Self::Electra(upgrade_lc_finality_update_to_electra(pre)),
            Self::Electra(pre) => Self::Fulu(upgrade_lc_finality_update_to_fulu(pre)),
            Self::Fulu(pre) => Self::Gloas(upgrade_lc_finality_update_to_gloas(pre, config)),
            // Heze keeps gloas's containers, so its upgrade is the identity.
            Self::Gloas(pre) => Self::Heze(pre),
            Self::Heze(_) => self,
        }
    }
}

impl LightClientData for LightClientOptimisticUpdate {
    fn fork_name(&self) -> ForkName {
        self.fork_name()
    }

    fn upgrade_once(self, config: &Config) -> Self {
        match self {
            Self::Altair(pre) => Self::Bellatrix(pre),
            Self::Bellatrix(pre) => Self::Capella(upgrade_lc_optimistic_update_to_capella(pre)),
            Self::Capella(pre) => Self::Deneb(upgrade_lc_optimistic_update_to_deneb(pre)),
            Self::Deneb(pre) => Self::Electra(upgrade_lc_optimistic_update_to_electra(pre)),
            Self::Electra(pre) => Self::Fulu(upgrade_lc_optimistic_update_to_fulu(pre)),
            Self::Fulu(pre) => Self::Gloas(upgrade_lc_optimistic_update_to_gloas(pre, config)),
            // Heze keeps gloas's containers, so its upgrade is the identity.
            Self::Gloas(pre) => Self::Heze(pre),
            Self::Heze(_) => self,
        }
    }
}

/// Brings `data` forward to `fork`, one fork at a time.
///
/// Data from a later fork is returned as it is when the two share a schema
/// (bellatrix data for an altair client), and is an error otherwise: there is
/// no way back to an older one.
pub fn upgrade_light_client_data<T: LightClientData>(
    mut data: T,
    fork: ForkName,
    config: &Config,
) -> Result<T> {
    // Ahead of the loop, which would never reach lean, not a beacon fork.
    let target = schema(fork);
    while data.fork_name() < fork {
        data = data.upgrade_once(config);
    }
    verify(
        schema(data.fork_name()) == target,
        "light client data is not from a later fork than the one it is wanted in",
    )?;
    Ok(data)
}

// ---------------------------------------------------------------------------
// Full node: deriving light client data
// ---------------------------------------------------------------------------

/// The light client header of `block`, once `state` is shown to be its
/// immediate post-state.
///
/// `state` may hold its own root in `latest_block_header` or still have it
/// zero; either way that header with `state_root` filled in has to be the
/// block's. Comparing the fields is comparing the roots, as the specification
/// does. The caller still has to show `block.state_root` is the state's root.
fn header_with_post_state(
    state: &BeaconState,
    block: &SignedBeaconBlock,
) -> Result<LightClientHeader> {
    verify(
        state.slot() == state.latest_block_header().slot,
        "state.slot == state.latest_block_header.slot",
    )?;
    let header = block_to_light_client_header(block);
    let committed = BeaconBlockHeader {
        state_root: block.state_root(),
        ..state.latest_block_header().clone()
    };
    verify(
        committed == *header.beacon(),
        "hash_tree_root(header) == hash_tree_root(block.message)",
    )?;
    Ok(header)
}

/// The specification's `create_light_client_bootstrap`: what a light client
/// trusting `block` starts from. `state` is the block's immediate post-state,
/// with no empty slots applied.
pub fn create_light_client_bootstrap(
    state: &BeaconState,
    block: &SignedBeaconBlock,
) -> Result<LightClientBootstrap> {
    let (current_sync_committee, _) = state.sync_committees()?;
    let header = header_with_post_state(state, block)?;
    let proofs = LightClientStateProofs::new(state)?;
    verify(
        proofs.state_root == block.state_root(),
        "block.message.state_root == hash_tree_root(state)",
    )?;
    LightClientBootstrap::new(
        header,
        current_sync_committee.clone(),
        proofs.current_sync_committee_branch,
    )
}

/// The specification's `create_light_client_update`: what `block`'s sync
/// aggregate says about its parent.
///
/// - `state` is `block`'s post-state, and `attested_state` that of
///   `attested_block`, its parent.
/// - `finalized_block` is the block `attested_state.finalized_checkpoint` names,
///   or `None` when it is not available, which leaves the update without
///   finality. While that checkpoint is still genesis's all-zero one it is the
///   genesis block, and the update proves the zero root beside an empty
///   finalized header. A chain whose first epoch after genesis is empty can
///   finalize the genesis block by its own root, and the update then carries
///   its header like any other block's (consensus-specs #5707).
///
/// The next sync committee is left out when `block` is in a later period than
/// its parent: the committee that signed is then the one it would prove.
///
/// The result is in the attested block's fork, the finalized header brought
/// forward to it.
pub fn create_light_client_update(
    state: &BeaconState,
    block: &SignedBeaconBlock,
    attested_state: &BeaconState,
    attested_block: &SignedBeaconBlock,
    finalized_block: Option<&SignedBeaconBlock>,
    config: &Config,
) -> Result<LightClientUpdate> {
    header_with_post_state(state, block)?;
    verify(
        state.compute_state_root() == block.state_root(),
        "block.message.state_root == hash_tree_root(state)",
    )?;
    derive_light_client_update(
        block,
        attested_state,
        attested_block,
        finalized_block,
        config,
    )
}

/// [`create_light_client_update`] for a `block` its caller imported, whose
/// post-state is therefore known to be the one it commits to: everything the
/// update holds comes from `block` and its parent, so that state is not
/// needed, and neither is the cost of rebuilding or rooting it.
pub fn derive_light_client_update(
    block: &SignedBeaconBlock,
    attested_state: &BeaconState,
    attested_block: &SignedBeaconBlock,
    finalized_block: Option<&SignedBeaconBlock>,
    config: &Config,
) -> Result<LightClientUpdate> {
    let (_, next_sync_committee) = attested_state.sync_committees()?;
    let sync_aggregate = block.sync_aggregate().ok_or(Error::UnsupportedForFork {
        function: "derive_light_client_update",
        fork: block.fork_name(),
    })?;
    verify(
        sync_aggregate.sync_committee_bits.count_ones() as u64
            >= preset::MIN_SYNC_COMMITTEE_PARTICIPANTS,
        "get_set_bit_count(sync_aggregate.sync_committee_bits) >= MIN_SYNC_COMMITTEE_PARTICIPANTS",
    )?;

    let attested_header = header_with_post_state(attested_state, attested_block)?;
    verify(
        attested_header.beacon().hash_tree_root() == block.parent_root(),
        "hash_tree_root(attested_header) == block.message.parent_root",
    )?;
    let proofs = LightClientStateProofs::new(attested_state)?;
    verify(
        proofs.state_root == attested_block.state_root(),
        "attested_block.message.state_root == hash_tree_root(attested_state)",
    )?;

    let same_period = compute_sync_committee_period_at_slot(attested_block.slot())
        == compute_sync_committee_period_at_slot(block.slot());
    let next_sync_committee = same_period.then(|| {
        (
            next_sync_committee.clone(),
            proofs.next_sync_committee_branch,
        )
    });

    let finality = match finalized_block {
        Some(finalized_block) => {
            // The zero root stands for a checkpoint nothing has finalized yet.
            // Genesis by its own root, which a chain whose first blocks skip
            // a whole epoch finalizes, has a header like any other block
            // (v1.7.0-beta.6).
            let finalized_root = attested_state.finalized_checkpoint().root;
            let header = if finalized_root.is_zero() {
                verify(
                    finalized_block.slot() == GENESIS_SLOT,
                    "finalized_block.message.slot == GENESIS_SLOT",
                )?;
                attested_header.empty_like()
            } else {
                let header = block_to_light_client_header(finalized_block);
                verify(
                    header.beacon().hash_tree_root() == finalized_root,
                    "hash_tree_root(finalized_header.beacon) == attested_state.finalized_checkpoint.root",
                )?;
                upgrade_light_client_data(header, attested_header.fork_name(), config)?
            };
            Some((header, proofs.finality_branch))
        }
        None => None,
    };

    LightClientUpdate::new(
        attested_header,
        next_sync_committee,
        finality,
        sync_aggregate.clone(),
        block.slot(),
    )
}

/// The specification's `create_light_client_finality_update`.
pub fn create_light_client_finality_update(
    update: &LightClientUpdate,
) -> LightClientFinalityUpdate {
    update.into()
}

/// The specification's `create_light_client_optimistic_update`.
pub fn create_light_client_optimistic_update(
    update: &LightClientUpdate,
) -> LightClientOptimisticUpdate {
    update.into()
}

// ---------------------------------------------------------------------------
// Ranking
// ---------------------------------------------------------------------------

/// Whether at least two thirds of a committee of `committee_size` signed.
pub fn has_sync_committee_supermajority(participants: u64, committee_size: u64) -> bool {
    participants * 3 >= committee_size * 2
}

/// The specification's `is_sync_committee_update`: whether the update carries
/// the next sync committee.
pub fn is_sync_committee_update(update: &LightClientUpdate) -> bool {
    !update
        .next_sync_committee_branch()
        .iter()
        .all(Bytes32::is_zero)
}

/// The specification's `is_finality_update`: whether the update carries a
/// finalized header, genesis's empty one included.
pub fn is_finality_update(update: &LightClientUpdate) -> bool {
    !update.finality_branch().iter().all(Bytes32::is_zero)
}

/// What [`is_better_update`] compares of an update, for ranking one that is
/// not at hand: kept beside an update in storage, or not derived yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RankedFacts {
    pub participants: u64,
    pub committee_size: u64,
    /// Whether the update carries the next sync committee
    /// ([`is_sync_committee_update`]).
    pub has_next_sync_committee: bool,
    /// Whether it carries a finalized header ([`is_finality_update`]).
    pub has_finality: bool,
    pub attested_slot: Slot,
    pub finalized_slot: Slot,
    pub signature_slot: Slot,
}

impl RankedFacts {
    /// `update`'s.
    pub fn of(update: &LightClientUpdate) -> Self {
        let bits = &update.sync_aggregate().sync_committee_bits;
        Self {
            participants: bits.count_ones() as u64,
            committee_size: bits.len() as u64,
            has_next_sync_committee: is_sync_committee_update(update),
            has_finality: is_finality_update(update),
            attested_slot: update.attested_beacon().slot,
            finalized_slot: update.finalized_beacon().slot,
            signature_slot: update.signature_slot(),
        }
    }
}

/// How good an update is for its sync committee period: the greater rank is
/// the better update, and equal ranks are equally good.
///
/// The derived order compares the fields from the top, stopping at the first
/// that differs, so their order here is the specification's order of
/// precedence. Keeping an update's rank beside it makes comparing a candidate
/// with it a comparison of two small values.
///
/// A rank does not depend on the update's schema, so updates of different forks
/// compare without bringing either forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UpdateRank {
    has_supermajority: bool,
    /// Zero with a supermajority, which leaves the count to `participants`
    /// below.
    participants_below_supermajority: u64,
    /// The next sync committee, signed by the committee it follows.
    has_relevant_sync_committee: bool,
    has_finality: bool,
    /// The finalized header is in the attested one's period.
    has_sync_committee_finality: bool,
    participants: u64,
    /// Older data is better, so that the best update changes less.
    attested_slot: Reverse<Slot>,
    signature_slot: Reverse<Slot>,
}

impl UpdateRank {
    /// `update`'s rank.
    pub fn of(update: &LightClientUpdate) -> Self {
        Self::from(RankedFacts::of(update))
    }
}

impl From<RankedFacts> for UpdateRank {
    fn from(facts: RankedFacts) -> Self {
        let has_supermajority =
            has_sync_committee_supermajority(facts.participants, facts.committee_size);
        let attested_period = compute_sync_committee_period_at_slot(facts.attested_slot);
        Self {
            has_supermajority,
            participants_below_supermajority: if has_supermajority {
                0
            } else {
                facts.participants
            },
            has_relevant_sync_committee: facts.has_next_sync_committee
                && attested_period == compute_sync_committee_period_at_slot(facts.signature_slot),
            has_finality: facts.has_finality,
            has_sync_committee_finality: facts.has_finality
                && attested_period == compute_sync_committee_period_at_slot(facts.finalized_slot),
            participants: facts.participants,
            attested_slot: Reverse(facts.attested_slot),
            signature_slot: Reverse(facts.signature_slot),
        }
    }
}

/// The specification's `is_better_update`: whether `new_update` should replace
/// `old_update` as its period's best. An equally good one should not.
pub fn is_better_update(new_update: &LightClientUpdate, old_update: &LightClientUpdate) -> bool {
    UpdateRank::of(new_update) > UpdateRank::of(old_update)
}

// ---------------------------------------------------------------------------
// Light client: following the chain
// ---------------------------------------------------------------------------

/// What a light client knows of the chain.
///
/// Every header, the pending update's included, is of one schema, which
/// [`upgrade_light_client_store`] moves forward. An update of an older one has
/// to be brought forward with [`upgrade_light_client_data`] before it is
/// processed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightClientStore {
    /// The finalized header.
    pub finalized_header: LightClientHeader,
    /// The sync committee of `finalized_header`'s period.
    pub current_sync_committee: SyncCommittee,
    /// The one after it, empty until an update proves it.
    pub next_sync_committee: SyncCommittee,
    /// The best update seen that did not finalize anything, to fall back on
    /// when finality stalls.
    pub best_valid_update: Option<LightClientUpdate>,
    /// The most recent header that is reasonably safe.
    pub optimistic_header: LightClientHeader,
    /// The most signers seen on one update in the previous period and in this
    /// one, which the safety threshold is taken from.
    pub previous_max_active_participants: u64,
    pub current_max_active_participants: u64,
}

impl LightClientStore {
    /// The fork whose schema every header here has (see [`schema`]).
    pub fn schema(&self) -> ForkName {
        schema(self.finalized_header.fork_name())
    }

    fn finalized_period(&self) -> u64 {
        compute_sync_committee_period_at_slot(self.finalized_header.beacon().slot)
    }
}

/// The specification's `is_next_sync_committee_known`.
pub fn is_next_sync_committee_known(store: &LightClientStore) -> bool {
    !store.next_sync_committee.is_empty()
}

/// The specification's `get_safety_threshold`: half the most signers seen
/// lately, which an update has to exceed to move the optimistic header.
fn get_safety_threshold(store: &LightClientStore) -> u64 {
    store
        .previous_max_active_participants
        .max(store.current_max_active_participants)
        / 2
}

/// The specification's `initialize_light_client_store`, in `bootstrap`'s
/// schema.
pub fn initialize_light_client_store(
    trusted_block_root: Root,
    bootstrap: &LightClientBootstrap,
    config: &Config,
) -> Result<LightClientStore> {
    let header = bootstrap.header();
    verify(
        is_valid_light_client_header(&header, config),
        "is_valid_light_client_header(bootstrap.header)",
    )?;
    verify(
        header.beacon().hash_tree_root() == trusted_block_root,
        "hash_tree_root(bootstrap.header.beacon) == trusted_block_root",
    )?;
    verify(
        is_valid_normalized_merkle_branch(
            bootstrap.current_sync_committee().hash_tree_root(),
            bootstrap.current_sync_committee_branch(),
            StateGindices::at_slot(header.beacon().slot, config).current_sync_committee,
            floorlog2(StateGindices::of(bootstrap.fork_name()).current_sync_committee),
            header.beacon().state_root,
        ),
        "is_valid_normalized_merkle_branch(bootstrap.current_sync_committee_branch)",
    )?;

    Ok(LightClientStore {
        finalized_header: header.clone(),
        current_sync_committee: bootstrap.current_sync_committee().clone(),
        next_sync_committee: SyncCommittee::empty(),
        best_valid_update: None,
        optimistic_header: header,
        previous_max_active_participants: 0,
        current_max_active_participants: 0,
    })
}

/// The specification's `validate_light_client_update`.
///
/// `update` has to be of the store's schema already: another is an error, not
/// something this brings forward.
pub fn validate_light_client_update(
    store: &LightClientStore,
    update: &LightClientUpdate,
    current_slot: Slot,
    genesis_validators_root: Root,
    config: &Config,
) -> Result<()> {
    verify(
        schema(update.fork_name()) == store.schema(),
        "the update is of the light client store's schema",
    )?;

    // Verify sync committee has sufficient participants
    let sync_aggregate = update.sync_aggregate();
    verify(
        sync_aggregate.sync_committee_bits.count_ones() as u64
            >= preset::MIN_SYNC_COMMITTEE_PARTICIPANTS,
        "get_set_bit_count(sync_aggregate.sync_committee_bits) >= MIN_SYNC_COMMITTEE_PARTICIPANTS",
    )?;

    // Verify update does not skip a sync committee period
    let attested = update.attested_beacon();
    let signature_slot = update.signature_slot();
    let finalized_slot = update.finalized_beacon().slot;
    let attested_header = update.attested_header();
    verify(
        is_valid_light_client_header(&attested_header, config),
        "is_valid_light_client_header(update.attested_header)",
    )?;
    verify(
        current_slot >= signature_slot
            && signature_slot > attested.slot
            && attested.slot >= finalized_slot,
        "current_slot >= update.signature_slot > update_attested_slot >= update_finalized_slot",
    )?;
    let store_period = store.finalized_period();
    let signature_period = compute_sync_committee_period_at_slot(signature_slot);
    let next_sync_committee_known = is_next_sync_committee_known(store);
    verify(
        signature_period == store_period
            || (next_sync_committee_known && signature_period == store_period + 1),
        "update_signature_period is one the store knows the sync committee of",
    )?;

    // Verify update is relevant
    let attested_period = compute_sync_committee_period_at_slot(attested.slot);
    let has_next_sync_committee = is_sync_committee_update(update);
    verify(
        attested.slot > store.finalized_header.beacon().slot
            || (!next_sync_committee_known
                && has_next_sync_committee
                && attested_period == store_period),
        "update_attested_slot > store.finalized_header.beacon.slot or update_has_next_sync_committee",
    )?;

    let at_slot = StateGindices::at_slot(attested.slot, config);
    let in_schema = StateGindices::of(update.fork_name());

    // Verify that the `finality_branch`, if present, confirms `finalized_header`
    // to match the finalized checkpoint root saved in the state of
    // `attested_header`. Note that the genesis finalized checkpoint root is
    // represented as a zero hash, beside an empty header; genesis finalized by
    // its own root comes with its own header.
    let finalized_header = update.finalized_header();
    if !is_finality_update(update) {
        verify(
            finalized_header.is_empty(),
            "update.finalized_header == LightClientHeader.empty()",
        )?;
    } else {
        // An empty header proves the zero root, of a checkpoint nothing has
        // finalized yet; genesis's own header is checked like any other
        // (v1.7.0-beta.6).
        let finalized_root = if finalized_header.is_empty() {
            Bytes32::ZERO
        } else {
            verify(
                is_valid_light_client_header(&finalized_header, config),
                "is_valid_light_client_header(update.finalized_header)",
            )?;
            finalized_header.beacon().hash_tree_root()
        };
        verify(
            is_valid_normalized_merkle_branch(
                finalized_root,
                update.finality_branch(),
                at_slot.finalized_root,
                floorlog2(in_schema.finalized_root),
                attested.state_root,
            ),
            "is_valid_normalized_merkle_branch(update.finality_branch)",
        )?;
    }

    // Verify that the `next_sync_committee`, if present, actually is the next
    // sync committee saved in the state of the `attested_header`
    if !has_next_sync_committee {
        verify(
            update.next_sync_committee().is_empty(),
            "update.next_sync_committee == SyncCommittee.empty()",
        )?;
    } else {
        if attested_period == store_period && next_sync_committee_known {
            verify(
                *update.next_sync_committee() == store.next_sync_committee,
                "update.next_sync_committee == store.next_sync_committee",
            )?;
        }
        verify(
            is_valid_normalized_merkle_branch(
                update.next_sync_committee().hash_tree_root(),
                update.next_sync_committee_branch(),
                at_slot.next_sync_committee,
                floorlog2(in_schema.next_sync_committee),
                attested.state_root,
            ),
            "is_valid_normalized_merkle_branch(update.next_sync_committee_branch)",
        )?;
    }

    // Verify sync committee aggregate signature
    let sync_committee = if signature_period == store_period {
        &store.current_sync_committee
    } else {
        &store.next_sync_committee
    };
    let participant_pubkeys: Vec<BlsPubkey> = sync_committee
        .pubkeys
        .iter()
        .enumerate()
        .filter(|(seat, _)| {
            sync_aggregate
                .sync_committee_bits
                .get(*seat)
                .unwrap_or(false)
        })
        .map(|(_, pubkey)| *pubkey)
        .collect();
    let fork_version = config.fork_version(fork_at_slot(signature_slot.saturating_sub(1), config));
    let domain = compute_domain(DOMAIN_SYNC_COMMITTEE, fork_version, genesis_validators_root);
    let signing_root = compute_signing_root(attested.hash_tree_root(), domain);
    if bls::fast_aggregate_verify(
        &participant_pubkeys,
        signing_root,
        &sync_aggregate.sync_committee_signature,
    ) {
        Ok(())
    } else {
        Err(Error::InvalidSignature(
            "a light client update's sync aggregate",
        ))
    }
}

/// The specification's `apply_light_client_update`. `update` has been
/// validated against this store.
pub fn apply_light_client_update(
    store: &mut LightClientStore,
    update: &LightClientUpdate,
) -> Result<()> {
    let store_period = store.finalized_period();
    let finalized_slot = update.finalized_beacon().slot;
    let finalized_period = compute_sync_committee_period_at_slot(finalized_slot);
    if !is_next_sync_committee_known(store) {
        verify(
            finalized_period == store_period,
            "update_finalized_period == store_period",
        )?;
        store.next_sync_committee = update.next_sync_committee().clone();
    } else if finalized_period == store_period + 1 {
        store.current_sync_committee = core::mem::replace(
            &mut store.next_sync_committee,
            update.next_sync_committee().clone(),
        );
        store.previous_max_active_participants = store.current_max_active_participants;
        store.current_max_active_participants = 0;
    }
    if finalized_slot > store.finalized_header.beacon().slot {
        store.finalized_header = update.finalized_header();
        if finalized_slot > store.optimistic_header.beacon().slot {
            store.optimistic_header = store.finalized_header.clone();
        }
    }
    Ok(())
}

/// The specification's `process_light_client_store_force_update`: once nothing
/// has finalized for a whole sync committee period, takes the best update seen
/// as if its attested header were final, so the client does not fall off the
/// end of the committees it knows.
pub fn process_light_client_store_force_update(
    store: &mut LightClientStore,
    current_slot: Slot,
) -> Result<()> {
    let finalized_slot = store.finalized_header.beacon().slot;
    if current_slot <= finalized_slot.saturating_add(preset::update_timeout()) {
        return Ok(());
    }
    let Some(mut update) = store.best_valid_update.take() else {
        return Ok(());
    };
    // Because the apply logic waits for `finalized_header.beacon.slot` to
    // indicate sync committee finality, the `attested_header` may be treated as
    // `finalized_header` in extended periods of non-finality to guarantee
    // progression into later sync committee periods according to
    // `is_better_update`.
    if update.finalized_beacon().slot <= finalized_slot {
        update.finalize_attested_header();
    }
    apply_light_client_update(store, &update)
}

/// The specification's `process_light_client_update`. An update that does not
/// validate leaves the store as it was.
pub fn process_light_client_update(
    store: &mut LightClientStore,
    update: &LightClientUpdate,
    current_slot: Slot,
    genesis_validators_root: Root,
    config: &Config,
) -> Result<()> {
    validate_light_client_update(store, update, current_slot, genesis_validators_root, config)?;

    let bits = &update.sync_aggregate().sync_committee_bits;
    let participants = bits.count_ones() as u64;
    let attested_slot = update.attested_beacon().slot;
    let finalized_slot = update.finalized_beacon().slot;

    // Update the best update in case we have to force-update to it if the
    // timeout elapses
    if store
        .best_valid_update
        .as_ref()
        .is_none_or(|best| is_better_update(update, best))
    {
        store.best_valid_update = Some(update.clone());
    }

    // Track the maximum number of active participants in the committee
    // signatures
    store.current_max_active_participants = store.current_max_active_participants.max(participants);

    // Update the optimistic header
    if participants > get_safety_threshold(store)
        && attested_slot > store.optimistic_header.beacon().slot
    {
        store.optimistic_header = update.attested_header();
    }

    // Update finalized header
    let has_finalized_next_sync_committee = !is_next_sync_committee_known(store)
        && is_sync_committee_update(update)
        && is_finality_update(update)
        && compute_sync_committee_period_at_slot(finalized_slot)
            == compute_sync_committee_period_at_slot(attested_slot);
    if has_sync_committee_supermajority(participants, bits.len() as u64)
        && (finalized_slot > store.finalized_header.beacon().slot
            || has_finalized_next_sync_committee)
    {
        // Normal update through 2/3 threshold
        apply_light_client_update(store, update)?;
        store.best_valid_update = None;
    }
    Ok(())
}

/// The specification's `upgrade_lc_store_to_*`: the store in `fork`'s schema,
/// which may be done ahead of that fork. An error when the store's is already
/// later.
pub fn upgrade_light_client_store(
    store: LightClientStore,
    fork: ForkName,
    config: &Config,
) -> Result<LightClientStore> {
    Ok(LightClientStore {
        finalized_header: upgrade_light_client_data(store.finalized_header, fork, config)?,
        best_valid_update: store
            .best_valid_update
            .map(|update| upgrade_light_client_data(update, fork, config))
            .transpose()?,
        optimistic_header: upgrade_light_client_data(store.optimistic_header, fork, config)?,
        current_sync_committee: store.current_sync_committee,
        next_sync_committee: store.next_sync_committee,
        previous_max_active_participants: store.previous_max_active_participants,
        current_max_active_participants: store.current_max_active_participants,
    })
}

#[cfg(test)]
mod tests;
