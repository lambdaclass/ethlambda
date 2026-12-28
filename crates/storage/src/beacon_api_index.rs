//! The Beacon API's own indexes: additive rows in `Table::Metadata`, every
//! key under `beacon_api/v1/`.
//!
//! The consensus tables answer the questions fork choice and req/resp ask:
//! `BlockHeaders` by block root, `BlockRoots` by canonical slot, `LiveChain`
//! for the unfinalized window, and states by the root of the block they
//! belong to. The Beacon API asks others: every block at a slot or under a
//! parent on any branch, a state by its own root, and whether a payload was
//! ever judged by the execution client after the scratch memory that
//! recorded it has been pruned. These rows answer those.
//!
//! # Compatibility
//!
//! Additive keys in an existing table, not new tables, and no change to any
//! existing row: [`crate::DB_VERSION`] stays where it is, an older build opens
//! the directory and never looks at these keys, and a directory written
//! before they existed is indexed by [`Store::backfill_beacon_api_index`]
//! rather than refused. Each row carries its own fixed-width encoding, and
//! [`INDEX_REVISION`] versions all of them together: a directory indexed under
//! another revision is re-indexed from scratch by the same backfill.
//!
//! An older build that writes blocks into a directory this build indexed
//! leaves those blocks unindexed while [`IndexState::complete`] still says
//! the index is whole. Additive keys cannot stop that, so it is detected
//! instead: [`Store::reconcile_beacon_api_index`], run before the API serves,
//! checks that every block an older build's run would have left behind (the
//! head, the checkpoints and every unfinalized block) has its summary, and
//! sends the backfill over the whole directory again when one does not. A
//! reader also treats a missing summary as "derive it from the block row"
//! rather than "no such block" (see [`Store::api_block_summary`]).
//!
//! # Keys
//!
//! | Key | Value |
//! |---|---|
//! | `beacon_api/v1/block/<root>` | [`BlockSummary`], 209 bytes |
//! | `beacon_api/v1/slot/<slot be>/<root>` | empty |
//! | `beacon_api/v1/parent/<parent>/<slot be>/<root>` | empty |
//! | `beacon_api/v1/state/<state root>` | [`StateLocation`], 41 bytes |
//! | `beacon_api/v1/execution/<root>` | [`ExecutionVerdict`], 1 byte |
//! | `beacon_api/v1/execution_promotion_cursor` | a block root, 32 bytes |
//! | `beacon_api/v1/pending_proposer/<slot be><proposer be>` | the roots of the blocks parked for that slot and proposer, 32 or 64 bytes |
//! | `beacon_api/v1/pending_proposer_tracked` | [`ProposerTracking`]: `1` (every parked block has a row), or the slot through which an older build's parked blocks may have none, 8 bytes |
//! | `beacon_api/v1/index_state` | [`IndexState`] |
//!
//! `beacon_api/v1/lc/` holds the light client rows, versioned on their own (see
//! [`crate::light_client`]), and `beacon_api/v1/rewards/` the block rewards
//! computed so far (see [`crate::block_rewards`]).
//!
//! Slots are big-endian so a prefix scan returns them in slot order.

use ethlambda_types::{
    beacon::{
        containers::{BeaconState, SignedBeaconBlock},
        fork::ForkName,
        fork_choice::PayloadStatusEnum,
        primitives::{BlsSignature, Root},
    },
    primitives::HASH_SIZE,
};

use crate::{
    StorageReadView, Store, Table,
    api::StorageReadViewExt as _,
    error::Error,
    store::{Chain, MAX_PENDING_PROPOSER_ROOTS, encode_slot_root_key},
};

/// Every key this module writes starts with this.
#[cfg(test)]
pub(crate) const PREFIX: &[u8] = b"beacon_api/v1/";
const BLOCK: &[u8] = b"beacon_api/v1/block/";
const SLOT: &[u8] = b"beacon_api/v1/slot/";
const PARENT: &[u8] = b"beacon_api/v1/parent/";
const STATE: &[u8] = b"beacon_api/v1/state/";
const EXECUTION: &[u8] = b"beacon_api/v1/execution/";
const INDEX_STATE: &[u8] = b"beacon_api/v1/index_state";
/// Where unfinished `VALID` promotions resume: see
/// [`Store::promote_durable_ancestors`]. Absent when none is unfinished.
const PROMOTION_CURSOR: &[u8] = b"beacon_api/v1/execution_promotion_cursor";
/// The roots of the beacon blocks parked before import (waiting for a parent
/// or for custody columns), by slot and proposer: see
/// [`Store::has_pending_competing_block`]. Pruned below the finalized slot.
const PENDING_PROPOSER: &[u8] = b"beacon_api/v1/pending_proposer/";
/// Whether every parked block has a [`PENDING_PROPOSER`] row: see
/// [`ProposerTracking`]. Outside [`PENDING_PROPOSER`]'s prefix (`_` is not
/// `/`), so neither the row scan nor the prune reaches it.
const PENDING_PROPOSER_TRACKED: &[u8] = b"beacon_api/v1/pending_proposer_tracked";
/// [`PENDING_PROPOSER_TRACKED`]'s value for a directory whose every parked
/// block has a row.
const TRACKED_FROM_THE_START: [u8; 1] = [1];

/// The encoding revision of every row above. A directory whose
/// [`IndexState::revision`] differs is backfilled again from the start.
pub const INDEX_REVISION: u64 = 1;

/// How many blocks [`Store::backfill_beacon_api_index`] indexes per call when
/// the background task drives it.
pub const BACKFILL_BATCH: usize = 256;

/// The fields of a signed beacon block header, kept so header queries never
/// decode a whole block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSummary {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: Root,
    /// The block's declared post-state root.
    pub state_root: Root,
    pub body_root: Root,
    pub fork: ForkName,
    pub signature: BlsSignature,
}

const BLOCK_SUMMARY_LEN: usize = 8 + 8 + 3 * HASH_SIZE + 1 + 96;

impl BlockSummary {
    /// The summary of `block`. Hashes the body once, for `body_root`.
    pub fn of(block: &SignedBeaconBlock) -> Self {
        Self {
            slot: block.slot(),
            proposer_index: block.proposer_index(),
            parent_root: block.parent_root(),
            state_root: block.state_root(),
            body_root: block.body_root(),
            fork: block.fork_name(),
            signature: block.signature(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(BLOCK_SUMMARY_LEN);
        bytes.extend_from_slice(&self.slot.to_be_bytes());
        bytes.extend_from_slice(&self.proposer_index.to_be_bytes());
        bytes.extend_from_slice(&self.parent_root.0);
        bytes.extend_from_slice(&self.state_root.0);
        bytes.extend_from_slice(&self.body_root.0);
        bytes.push(self.fork.selector());
        bytes.extend_from_slice(&self.signature.0);
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != BLOCK_SUMMARY_LEN {
            return None;
        }
        let u64_at = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
        let root_at = |at: usize| Root::from_slice(&bytes[at..at + HASH_SIZE]);
        Some(Self {
            slot: u64_at(0),
            proposer_index: u64_at(8),
            parent_root: root_at(16),
            state_root: root_at(16 + HASH_SIZE),
            body_root: root_at(16 + 2 * HASH_SIZE),
            fork: ForkName::from_selector(bytes[16 + 3 * HASH_SIZE])?,
            signature: BlsSignature(bytes[16 + 3 * HASH_SIZE + 1..].try_into().ok()?),
        })
    }
}

/// Whether a state root names a block's own post-state or a state advanced
/// past its block through empty slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateLocationKind {
    /// The state applying the block produced, at the block's own slot.
    BlockPostState,
    /// A state at a later slot than its latest block: a checkpoint anchor
    /// advanced to its epoch boundary, or a skipped-slot state.
    Advanced,
}

/// Where the state with a given root can be rebuilt from: the block whose
/// stored state it is, or is advanced from, and the slot it is at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateLocation {
    pub block_root: Root,
    pub state_slot: u64,
    pub kind: StateLocationKind,
}

const STATE_LOCATION_LEN: usize = HASH_SIZE + 8 + 1;

impl StateLocation {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(STATE_LOCATION_LEN);
        bytes.extend_from_slice(&self.block_root.0);
        bytes.extend_from_slice(&self.state_slot.to_be_bytes());
        bytes.push(match self.kind {
            StateLocationKind::BlockPostState => 0,
            StateLocationKind::Advanced => 1,
        });
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STATE_LOCATION_LEN {
            return None;
        }
        Some(Self {
            block_root: Root::try_from_slice(&bytes[..HASH_SIZE])?,
            state_slot: u64::from_be_bytes(bytes[HASH_SIZE..HASH_SIZE + 8].try_into().ok()?),
            kind: match bytes[HASH_SIZE + 8] {
                0 => StateLocationKind::BlockPostState,
                1 => StateLocationKind::Advanced,
                _ => return None,
            },
        })
    }

    /// Where `state`, stored under `block_root`, lives, and its canonical root.
    ///
    /// The root is [`BeaconState::compute_state_root`]'s: the header cache
    /// when the state is inside its block's slot and a writer filled it, the
    /// merkle root otherwise. Never the stored representation's plain
    /// `hash_tree_root`, which differs from the canonical root whenever the
    /// cache is filled.
    pub fn of(block_root: Root, state: &BeaconState) -> (Root, Self) {
        let kind = if state.slot() == state.latest_block_header().slot {
            StateLocationKind::BlockPostState
        } else {
            StateLocationKind::Advanced
        };
        let location = Self {
            block_root,
            state_slot: state.slot(),
            kind,
        };
        (state.compute_state_root(), location)
    }
}

/// What this node's execution client said about a payload, kept after the
/// scratch verdicts are pruned and across restarts. The absence of a row is
/// "unknown", which is not the same as any of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionVerdict {
    /// Imported or recorded on `SYNCING`/`ACCEPTED`, not resolved since.
    NotValidated,
    Valid,
    Invalid,
}

impl ExecutionVerdict {
    fn encode(self) -> u8 {
        match self {
            Self::NotValidated => 1,
            Self::Valid => 2,
            Self::Invalid => 3,
        }
    }

    fn decode(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::NotValidated),
            2 => Some(Self::Valid),
            3 => Some(Self::Invalid),
            _ => None,
        }
    }
}

impl From<PayloadStatusEnum> for ExecutionVerdict {
    fn from(status: PayloadStatusEnum) -> Self {
        match status {
            PayloadStatusEnum::Valid => Self::Valid,
            PayloadStatusEnum::Invalid | PayloadStatusEnum::InvalidBlockHash => Self::Invalid,
            PayloadStatusEnum::Syncing | PayloadStatusEnum::Accepted => Self::NotValidated,
        }
    }
}

/// How far [`Store::backfill_beacon_api_index`] has come.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IndexState {
    /// The [`INDEX_REVISION`] the rows were written under; 0 when nothing has
    /// been recorded yet.
    pub revision: u64,
    /// Whether every block row the directory held when backfill ran has been
    /// visited. Blocks written since are indexed by the write path itself.
    pub complete: bool,
    /// The last `BlockHeaders` key the backfill visited, from which the next
    /// call resumes. `None` before the first batch.
    pub cursor: Option<Vec<u8>>,
    /// How many block rows the backfill has indexed so far.
    pub indexed: u64,
}

/// How long an [`IndexState::cursor`] is: a `BlockHeaders` key, which is a
/// block root.
const INDEX_CURSOR_LEN: usize = HASH_SIZE;

/// An encoded [`IndexState`] before its cursor: revision, completeness flag,
/// indexed count and the cursor's length.
const INDEX_STATE_HEADER_LEN: usize = 8 + 1 + 8 + 2;

impl IndexState {
    /// The row's bytes: revision, completeness flag, indexed count, then the
    /// cursor behind its length. `None` for a cursor that is not a block
    /// root ([`INDEX_CURSOR_LEN`] bytes), which [`Self::decode`] would refuse:
    /// such a state is never written, rather than written cut short.
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        let cursor = match self.cursor.as_deref() {
            None => &[][..],
            Some(cursor) if cursor.len() == INDEX_CURSOR_LEN => cursor,
            Some(_) => return None,
        };
        let len = u16::try_from(cursor.len()).ok()?;
        let mut bytes = Vec::with_capacity(INDEX_STATE_HEADER_LEN + cursor.len());
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.push(u8::from(self.complete));
        bytes.extend_from_slice(&self.indexed.to_be_bytes());
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(cursor);
        Some(bytes)
    }

    /// The state [`Self::encode`] wrote, or `None` unless `bytes` is exactly
    /// one: a known completeness flag, a cursor of no bytes or of
    /// [`INDEX_CURSOR_LEN`], and nothing after it.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let header = bytes.get(..INDEX_STATE_HEADER_LEN)?;
        let revision = u64::from_be_bytes(header[..8].try_into().ok()?);
        let complete = match header[8] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let indexed = u64::from_be_bytes(header[9..17].try_into().ok()?);
        let len = usize::from(u16::from_be_bytes(header[17..19].try_into().ok()?));
        if len != 0 && len != INDEX_CURSOR_LEN {
            return None;
        }
        let cursor = &bytes[INDEX_STATE_HEADER_LEN..];
        if cursor.len() != len {
            return None;
        }
        Some(Self {
            revision,
            complete,
            cursor: (!cursor.is_empty()).then(|| cursor.to_vec()),
            indexed,
        })
    }
}

/// Where a block stands on the chain, by [`Store::beacon_block_statuses`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockStatus {
    /// Whether the block is on the branch ending at the head.
    pub canonical: bool,
    /// Whether it is at or below the finalized checkpoint, on its chain.
    pub finalized: bool,
}

/// What one [`Store::backfill_beacon_api_index`] call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackfillProgress {
    /// Visited this many block rows; more remain.
    Partial(usize),
    /// Every block row has been visited.
    Complete,
}

fn block_key(root: &Root) -> Vec<u8> {
    [BLOCK, &root.0].concat()
}

fn slot_key(slot: u64, root: &Root) -> Vec<u8> {
    [SLOT, &slot.to_be_bytes(), &root.0].concat()
}

fn parent_key(parent: &Root, slot: u64, root: &Root) -> Vec<u8> {
    [PARENT, &parent.0, &slot.to_be_bytes(), &root.0].concat()
}

fn state_key(state_root: &Root) -> Vec<u8> {
    [STATE, &state_root.0].concat()
}

fn execution_key(root: &Root) -> Vec<u8> {
    [EXECUTION, &root.0].concat()
}

fn pending_proposer_key(slot: u64, proposer: u64) -> Vec<u8> {
    [
        PENDING_PROPOSER,
        &slot.to_be_bytes(),
        &proposer.to_be_bytes(),
    ]
    .concat()
}

/// The roots a parked-proposer row records: one or two. `None` for a row of
/// any other length, which reads as unknown.
fn decode_pending_proposer_roots(bytes: &[u8]) -> Option<Vec<Root>> {
    let count = bytes.len() / HASH_SIZE;
    if !bytes.len().is_multiple_of(HASH_SIZE) || count == 0 || count > MAX_PENDING_PROPOSER_ROOTS {
        return None;
    }
    Some(
        bytes
            .chunks_exact(HASH_SIZE)
            .map(Root::from_slice)
            .collect(),
    )
}

/// What a newly parked block does to its parked-proposer row
/// ([`Store::pending_proposer_row`]).
pub(crate) struct PendingProposerRow {
    /// The row to write in the block's own batch; `None` when the row already
    /// records the root or holds as many roots as it keeps.
    pub(crate) entry: Option<(Vec<u8>, Vec<u8>)>,
    /// Whether the roots the row recorded could be read. One that could not
    /// is rewritten empty, which reads as unknown, so the check fails closed
    /// for its slot (now and after a restart) rather than miss a root the row
    /// held.
    pub(crate) known: bool,
}

/// What a directory's [`PENDING_PROPOSER_TRACKED`] row says about blocks
/// parked with no parked-proposer row, which a build that predates those rows
/// left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProposerTracking {
    /// No row, or one that does not read: a directory an older build wrote,
    /// opened for the first time by a build that writes the rows. Its parked
    /// blocks have none.
    Untracked,
    /// Every parked block has a row: the directory was created by a build
    /// that writes them.
    FromTheStart,
    /// Blocks an older build parked at or below this slot may have no row;
    /// every block parked since has one.
    OlderBuildThrough(u64),
}

/// The [`PENDING_PROPOSER_TRACKED`] row of a directory created by a build
/// that writes the parked-proposer rows, written with its first metadata.
pub(crate) fn pending_proposer_tracked_entry() -> (Vec<u8>, Vec<u8>) {
    (
        PENDING_PROPOSER_TRACKED.to_vec(),
        TRACKED_FROM_THE_START.to_vec(),
    )
}

/// What [`Store::write_promotions`] does with the promotion cursor row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CursorUpdate {
    /// Leave the row as it is: it did not read, so the promotion it records
    /// is unknown, and deleting it could strand that promotion's
    /// `NotValidated` ancestors for good.
    Keep,
    /// Record where the unfinished promotion resumes.
    Set(Root),
    /// Remove the row: no promotion is unfinished.
    Clear,
}

/// The three rows a beacon block contributes: its summary and its slot and
/// parent entries. Written in the batch that writes the block itself.
pub(crate) fn block_entries(root: &Root, block: &SignedBeaconBlock) -> Vec<(Vec<u8>, Vec<u8>)> {
    let summary = BlockSummary::of(block);
    vec![
        (block_key(root), summary.encode()),
        (slot_key(summary.slot, root), Vec::new()),
        (
            parent_key(&summary.parent_root, summary.slot, root),
            Vec::new(),
        ),
    ]
}

/// The keys of [`block_entries`]' rows for the block at `root`, from its
/// `LiveChain` row alone.
pub(crate) fn block_entry_keys(root: &Root, slot: u64, parent_root: &Root) -> [Vec<u8>; 3] {
    [
        block_key(root),
        slot_key(slot, root),
        parent_key(parent_root, slot, root),
    ]
}

/// The lowest slot at or above `from` with an indexed block, on any branch.
pub(crate) fn first_indexed_slot_in(
    view: &dyn StorageReadView,
    from: u64,
) -> Result<Option<u64>, Error> {
    let first = view
        .first_at_or_after(Table::Metadata, &[SLOT, &from.to_be_bytes()].concat())
        .map_err(storage)?;
    let Some((key, _)) = first else {
        return Ok(None);
    };
    // Past the last slot row the seek lands on another key of the table.
    let Some(rest) = key.strip_prefix(SLOT) else {
        return Ok(None);
    };
    let slot = rest
        .first_chunk::<8>()
        .ok_or_else(|| Error::CorruptIndex("slot index key".to_owned()))?;
    Ok(Some(u64::from_be_bytes(*slot)))
}

/// Every indexed block root at `slot`, read through `view`.
pub(crate) fn roots_at_slot_in(view: &dyn StorageReadView, slot: u64) -> Result<Vec<Root>, Error> {
    roots_at_slot_capped_in(view, slot, usize::MAX)
}

fn roots_at_slot_capped_in(
    view: &dyn StorageReadView,
    slot: u64,
    limit: usize,
) -> Result<Vec<Root>, Error> {
    let prefix = [SLOT, &slot.to_be_bytes()].concat();
    view.prefix_iterator(Table::Metadata, &prefix)
        .map_err(storage)?
        .take(limit)
        .map(|entry| {
            let (key, _) = entry.map_err(storage)?;
            key.get(prefix.len()..)
                .and_then(Root::try_from_slice)
                .ok_or_else(|| Error::CorruptIndex("slot index key".to_owned()))
        })
        .collect()
}

/// Every key of this index about the block at `root`, for the prune that
/// deletes the block: what [`block_entries`] wrote, its execution verdict and
/// the location of its post-state. A block with no summary was never indexed,
/// so only a verdict can be about it.
pub(crate) fn keys_of_block_in(
    view: &dyn StorageReadView,
    root: &Root,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut keys = vec![execution_key(root)];
    if let Some(summary) = indexed_block_summary_in(view, root)? {
        keys.extend(block_entry_keys(root, summary.slot, &summary.parent_root));
        keys.push(state_key(&summary.state_root));
    }
    Ok(keys)
}

/// The row recording where the state with `state_root` lives.
pub(crate) fn state_entry(state_root: &Root, location: &StateLocation) -> (Vec<u8>, Vec<u8>) {
    (state_key(state_root), location.encode())
}

/// The root that follows `key` in byte order: the least key strictly after it.
fn successor(key: &[u8]) -> Vec<u8> {
    let mut next = key.to_vec();
    next.push(0);
    next
}

/// A storage error as the store's own error type.
fn storage(err: crate::api::Error) -> Error {
    Error::Storage(err)
}

/// Whether a summary row is indexed for the block at `root`, which only an
/// import or the backfill writes.
pub(crate) fn is_indexed_in(view: &dyn StorageReadView, root: &Root) -> Result<bool, Error> {
    view.contains(Table::Metadata, &block_key(root))
        .map_err(storage)
}

/// The summary row indexed for the block at `root`, read through `view`;
/// `None` when no row is indexed for it, whether or not the block is stored.
/// Never derived from the block row, so this costs one ~200-byte read.
///
/// Read failures and rows that do not decode are errors, never a `None`.
pub(crate) fn indexed_block_summary_in(
    view: &dyn StorageReadView,
    root: &Root,
) -> Result<Option<BlockSummary>, Error> {
    match view
        .read_with(Table::Metadata, &block_key(root), BlockSummary::decode)
        .map_err(storage)?
    {
        Some(Some(summary)) => Ok(Some(summary)),
        Some(None) => Err(Error::CorruptIndex(format!("block summary {root}"))),
        None => Ok(None),
    }
}

/// A block's slot and parent root, read through `view`: off its summary row
/// when one is indexed, else out of its block row.
pub(crate) fn block_link_in(
    view: &dyn StorageReadView,
    root: &Root,
) -> Result<Option<(u64, Root)>, Error> {
    if let Some(summary) = indexed_block_summary_in(view, root)? {
        return Ok(Some((summary.slot, summary.parent_root)));
    }
    crate::store::beacon_block_link_in(view, root)
}

/// The blocks the finalized checkpoint makes final, as one view sees them.
///
/// A block is finalized when it is at or below the checkpoint's slot and the
/// finalized block is it or descends from it. `BlockRoots` names one block
/// per slot on the branch ending at the stored head, which once the head has
/// followed finality holds the finalized block and, below it, only its
/// ancestors. Until then it need not: fork choice commits a new finalized
/// checkpoint before the head that follows it, and in between the index still
/// names the old head's branch, whose blocks below the checkpoint's slot are
/// not final. So the index answers only below a block of the finalized chain
/// it names. When it names the finalized block itself (the usual case), that
/// is every slot below; otherwise the finalized block's ancestors are walked
/// back to the first one the index names, and those above it answer instead.
///
/// The walk is bounded by the blocks the old head's branch and the finalized
/// one do not share, which both descend from the previous finalized block,
/// and by the lowest slot the caller asks about. A finalized block that is not
/// stored vouches for its own root alone.
pub(crate) struct FinalizedChain {
    checkpoint: ethlambda_types::checkpoint::Checkpoint,
    /// The slot at and below which the index names only the finalized
    /// block's ancestors. `None` when no row of it is known to.
    indexed_through: Option<u64>,
    /// The finalized block's ancestors above `indexed_through`, by slot.
    walked: std::collections::BTreeMap<u64, Root>,
}

impl FinalizedChain {
    /// The finalized chain as `view` holds it, walked no lower than
    /// `lowest_slot`, the lowest slot of any block about to be asked about.
    pub(crate) fn read(view: &dyn StorageReadView, lowest_slot: u64) -> Result<Self, Error> {
        let checkpoint = crate::store::finalized_checkpoint_in(view)?;
        let mut chain = Self {
            checkpoint,
            indexed_through: None,
            walked: std::collections::BTreeMap::new(),
        };
        let mut root = checkpoint.root;
        let Some((mut slot, mut parent)) = block_link_in(view, &root)? else {
            return Ok(chain);
        };
        loop {
            if crate::store::canonical_root_in(view, slot)? == Some(root) {
                chain.indexed_through = Some(slot);
                return Ok(chain);
            }
            chain.walked.insert(slot, root);
            if slot <= lowest_slot {
                return Ok(chain);
            }
            // The oldest block stored has no parent to go on to.
            let Some((parent_slot, grandparent)) = block_link_in(view, &parent)? else {
                return Ok(chain);
            };
            // A parent is strictly older than its child. A link that is not
            // (a row naming its own block as parent) would keep this walk
            // going forever.
            if parent_slot >= slot {
                return Err(Error::CorruptIndex(format!(
                    "block {parent} at slot {parent_slot} is the parent of a block at slot {slot}"
                )));
            }
            (root, slot, parent) = (parent, parent_slot, grandparent);
        }
    }

    /// Whether the block at `root` and `slot` is finalized. `indexed` says
    /// whether the canonical index, in the view this was read from, names it
    /// at its slot.
    pub(crate) fn contains(&self, root: &Root, slot: u64, indexed: bool) -> bool {
        if slot > self.checkpoint.slot {
            return false;
        }
        if *root == self.checkpoint.root {
            return true;
        }
        match self.indexed_through {
            Some(through) if slot <= through => indexed,
            _ => self.walked.get(&slot) == Some(root),
        }
    }
}

impl Store {
    /// The summary of the block at `root`: its index row, or, for a block
    /// written before the index existed (or by a build without it), derived
    /// from the block row. `None` when no block is stored under `root`, and for
    /// one stored without having been admitted to fork choice
    /// ([`Store::has_admitted_block`]).
    ///
    /// Read failures and rows that do not decode are errors, never a `None`,
    /// and so is a block row that decodes as a lean block: it has no beacon
    /// summary (its accessors panic), and a beacon store never writes one.
    pub fn api_block_summary(&self, root: &Root) -> Result<Option<BlockSummary>, Error> {
        if let Some(summary) = self.api_indexed_block_summary(root)? {
            return Ok(Some(summary));
        }
        match self.get_admitted_block(root)? {
            Some(SignedBeaconBlock::Lean(_)) => Err(Error::CorruptBlock(*root)),
            block => Ok(block.map(|block| BlockSummary::of(&block))),
        }
    }

    /// The summary row indexed for the block at `root` alone, never derived
    /// from the block: `None` when no row is indexed for it, which a block
    /// written before the index existed still is until the backfill reaches
    /// it. For a caller that needs only a few of the summary's fields and has
    /// a cheaper way to them than [`Store::api_block_summary`]'s fallback,
    /// which decodes the whole block and hashes its body.
    ///
    /// Read failures and rows that do not decode are errors, never a `None`.
    pub fn api_indexed_block_summary(&self, root: &Root) -> Result<Option<BlockSummary>, Error> {
        let view = self.backend_ref().begin_read().map_err(storage)?;
        indexed_block_summary_in(view.as_ref(), root)
    }

    /// Every indexed block root at `slot`, on any branch, in root order.
    pub fn api_block_roots_at_slot(&self, slot: u64) -> Result<Vec<Root>, Error> {
        self.api_block_roots_at_slot_capped(slot, usize::MAX)
    }

    /// The first `limit` of [`Self::api_block_roots_at_slot`]'s roots: the
    /// scan stops there, so a caller that only needs to know whether a slot
    /// holds more than some count never reads or keeps the rest.
    pub fn api_block_roots_at_slot_capped(
        &self,
        slot: u64,
        limit: usize,
    ) -> Result<Vec<Root>, Error> {
        let view = self.backend_ref().begin_read().map_err(storage)?;
        roots_at_slot_capped_in(view.as_ref(), slot, limit)
    }

    /// Every indexed child of `parent_root`, on any branch, as
    /// `(slot, root)` in slot order.
    pub fn api_block_children(&self, parent_root: &Root) -> Result<Vec<(u64, Root)>, Error> {
        self.api_block_children_capped(parent_root, None, usize::MAX)
    }

    /// The first `limit` of [`Self::api_block_children`]'s children, only
    /// those at `slot` when one is given. The slot narrows the scanned key
    /// prefix (a parent row's key is `parent || slot || root`) and the scan
    /// stops at `limit`, so neither filter reads or keeps rows it drops.
    pub fn api_block_children_capped(
        &self,
        parent_root: &Root,
        slot: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, Root)>, Error> {
        let mut prefix = [PARENT, &parent_root.0].concat();
        let parent_prefix_len = prefix.len();
        if let Some(slot) = slot {
            prefix.extend_from_slice(&slot.to_be_bytes());
        }
        let view = self.backend_ref().begin_read().map_err(storage)?;
        let mut children = Vec::new();
        for entry in view
            .prefix_iterator(Table::Metadata, &prefix)
            .map_err(storage)?
            .take(limit)
        {
            let (key, _) = entry.map_err(storage)?;
            let rest = key
                .get(parent_prefix_len..)
                .filter(|rest| rest.len() == 8 + HASH_SIZE)
                .ok_or_else(|| Error::CorruptIndex("parent index key".to_owned()))?;
            let slot = u64::from_be_bytes(rest[..8].try_into().expect("8 bytes"));
            children.push((slot, Root::from_slice(&rest[8..])));
        }
        Ok(children)
    }

    /// Where the state whose canonical root is `state_root` was stored: the
    /// locations of states handed to the writer but not yet committed first,
    /// then the index. `None` when the root was never recorded.
    ///
    /// A hit says where the state *was* stored, not that it still is: a
    /// caller rebuilding it must still find the block's state, which
    /// finalized-state pruning may since have deleted.
    pub fn api_state_location(&self, state_root: &Root) -> Result<Option<StateLocation>, Error> {
        if let Some(location) = self.recent_state_location(state_root) {
            return Ok(Some(location));
        }
        let view = self.backend_ref().begin_read().map_err(storage)?;
        match view
            .read_with(
                Table::Metadata,
                &state_key(state_root),
                StateLocation::decode,
            )
            .map_err(storage)?
        {
            Some(Some(location)) => Ok(Some(location)),
            Some(None) => Err(Error::CorruptIndex(format!("state location {state_root}"))),
            None => Ok(None),
        }
    }

    /// The persisted execution verdict on `root`'s payload, `None` when none
    /// was ever recorded.
    pub fn api_execution_verdict(&self, root: &Root) -> Result<Option<ExecutionVerdict>, Error> {
        let view = self.backend_ref().begin_read().map_err(storage)?;
        Self::read_execution_verdict(view.as_ref(), root)
    }

    /// Persist `verdict` for `root`'s payload, replacing an earlier one,
    /// except that a settled row (`Valid` or `Invalid`) is never replaced by
    /// `NotValidated`.
    ///
    /// An execution client never takes back a `VALID` or an `INVALID`; what
    /// does write `NotValidated` over one is this node itself, reseeding its
    /// scratch verdicts as `SYNCING` after a restart until the execution
    /// client answers again. Letting that through over `Valid` would lose,
    /// for every payload finalized before the client answers, the one record
    /// that it was valid; over `Invalid` it would let a later `VALID` answer,
    /// or a restart without an execution client, which trusts a
    /// `NotValidated` payload, promote a payload the client refused. A row
    /// that cannot be read is not guarded here: the restart seed leaves it
    /// alone itself (`seed_beacon_block_payload_status_scratch_only`), and
    /// refusing on every failed read would also drop the first record of a
    /// payload whose read failed for a moment.
    ///
    /// A failed write is logged rather than returned: the callers are the
    /// chain actor's import and validation paths, whose consensus work must
    /// not stop over an API-only row, and a missing row reads as "unknown",
    /// which the API answers conservatively.
    pub fn record_execution_verdict(&self, root: Root, verdict: ExecutionVerdict) {
        if self.chain != Chain::Beacon {
            return;
        }
        if verdict == ExecutionVerdict::NotValidated
            && matches!(
                self.api_execution_verdict(&root),
                Ok(Some(ExecutionVerdict::Valid | ExecutionVerdict::Invalid))
            )
        {
            return;
        }
        let entries = vec![(execution_key(&root), vec![verdict.encode()])];
        let written = self.backend_ref().begin_write().and_then(|mut batch| {
            batch.put_batch(Table::Metadata, entries)?;
            batch.commit()
        });
        if let Err(err) = written {
            tracing::warn!(%root, %err, "Failed to persist an execution verdict");
        }
    }

    /// The root an unfinished `VALID` promotion resumes from, `None` when
    /// every promotion finished. A row that is not one root is an error.
    pub(crate) fn api_promotion_cursor(&self) -> Result<Option<Root>, Error> {
        let view = self.backend_ref().begin_read().map_err(storage)?;
        let Some(bytes) = view
            .get(Table::Metadata, PROMOTION_CURSOR)
            .map_err(storage)?
        else {
            return Ok(None);
        };
        if bytes.len() != HASH_SIZE {
            return Err(Error::CorruptIndex("execution promotion cursor".to_owned()));
        }
        Ok(Some(Root::from_slice(&bytes)))
    }

    /// Mark every root in `promoted` `Valid` and apply `cursor` to the
    /// promotion cursor row, in one batch, so a crash never keeps the one
    /// without the other.
    pub(crate) fn write_promotions(
        &self,
        promoted: &[Root],
        cursor: CursorUpdate,
    ) -> Result<(), Error> {
        let valid = vec![ExecutionVerdict::Valid.encode()];
        let entries: Vec<_> = promoted
            .iter()
            .map(|root| (execution_key(root), valid.clone()))
            .collect();
        let mut batch = self.backend_ref().begin_write().map_err(storage)?;
        if !entries.is_empty() {
            batch.put_batch(Table::Metadata, entries).map_err(storage)?;
        }
        match cursor {
            CursorUpdate::Keep => {}
            CursorUpdate::Set(root) => batch
                .put_batch(
                    Table::Metadata,
                    vec![(PROMOTION_CURSOR.to_vec(), root.0.to_vec())],
                )
                .map_err(storage)?,
            CursorUpdate::Clear => batch
                .delete_batch(Table::Metadata, vec![PROMOTION_CURSOR.to_vec()])
                .map_err(storage)?,
        }
        batch.commit().map_err(storage)
    }

    /// The row `root`, a block parked for `proposer` at `slot`, leaves: the
    /// roots recorded there with `root` added, up to
    /// [`MAX_PENDING_PROPOSER_ROOTS`] distinct ones, which answer "is a root
    /// other than this one parked" exactly. Read before the batch that writes
    /// the row opens, never while it is.
    pub(crate) fn pending_proposer_row(
        &self,
        slot: u64,
        proposer: u64,
        root: Root,
    ) -> PendingProposerRow {
        let key = pending_proposer_key(slot, proposer);
        let held = self
            .backend_ref()
            .begin_read()
            .and_then(|view| view.read_with(Table::Metadata, &key, decode_pending_proposer_roots));
        let roots = match held {
            Ok(None) => Vec::new(),
            Ok(Some(Some(roots))) => roots,
            Ok(Some(None)) => {
                tracing::warn!(
                    slot,
                    proposer,
                    "A parked block proposer row does not decode; recording it as unknown"
                );
                return PendingProposerRow {
                    entry: Some((key, Vec::new())),
                    known: false,
                };
            }
            Err(err) => {
                tracing::warn!(slot, proposer, %err, "Reading a parked block proposer row failed; recording it as unknown");
                return PendingProposerRow {
                    entry: Some((key, Vec::new())),
                    known: false,
                };
            }
        };
        if roots.contains(&root) || roots.len() >= MAX_PENDING_PROPOSER_ROOTS {
            return PendingProposerRow {
                entry: None,
                known: true,
            };
        }
        let value = roots
            .iter()
            .chain([&root])
            .flat_map(|held| held.0)
            .collect();
        PendingProposerRow {
            entry: Some((key, value)),
            known: true,
        }
    }

    /// Every parked-proposer row at or above `from_slot`, in slot and
    /// proposer order, handed to `each` as `(slot, proposer, roots)`, with
    /// `None` for a row whose roots do not read. A read that fails, or a key
    /// of another shape, ends the scan with an error, the rows before it
    /// already handed over.
    pub(crate) fn for_each_pending_proposer_row(
        &self,
        from_slot: u64,
        mut each: impl FnMut(u64, u64, Option<Vec<Root>>),
    ) -> Result<(), Error> {
        let view = self.backend_ref().begin_read().map_err(storage)?;
        for entry in view
            .prefix_iterator(Table::Metadata, PENDING_PROPOSER)
            .map_err(storage)?
        {
            let (key, value) = entry.map_err(storage)?;
            let rest = key
                .get(PENDING_PROPOSER.len()..)
                .filter(|rest| rest.len() == 16)
                .ok_or_else(|| Error::CorruptIndex("pending proposer key".to_owned()))?;
            let slot = u64::from_be_bytes(rest[..8].try_into().expect("8 bytes"));
            if slot < from_slot {
                continue;
            }
            let proposer = u64::from_be_bytes(rest[8..].try_into().expect("8 bytes"));
            each(slot, proposer, decode_pending_proposer_roots(&value));
        }
        Ok(())
    }

    /// What the directory's [`PENDING_PROPOSER_TRACKED`] row says. A read
    /// that fails, or a value of another shape, is [`ProposerTracking::Untracked`],
    /// so the caller fails closed.
    pub(crate) fn pending_proposer_tracking(&self) -> ProposerTracking {
        let read = self.backend_ref().begin_read().and_then(|view| {
            view.read_with(Table::Metadata, PENDING_PROPOSER_TRACKED, |bytes| {
                if bytes == TRACKED_FROM_THE_START {
                    Some(ProposerTracking::FromTheStart)
                } else {
                    let slot = <[u8; 8]>::try_from(bytes).ok()?;
                    Some(ProposerTracking::OlderBuildThrough(u64::from_be_bytes(
                        slot,
                    )))
                }
            })
        });
        match read {
            Ok(Some(Some(tracking))) => tracking,
            Ok(None) => ProposerTracking::Untracked,
            Ok(Some(None)) => {
                tracing::warn!(
                    "The parked block tracking row does not decode; treating it as absent"
                );
                ProposerTracking::Untracked
            }
            Err(err) => {
                tracing::warn!(%err, "Reading the parked block tracking row failed; treating it as absent");
                ProposerTracking::Untracked
            }
        }
    }

    /// Records that blocks an older build parked at or below `through` may
    /// have no parked-proposer row, and that every block parked from now on
    /// has one.
    pub(crate) fn record_older_build_parked_through(&self, through: u64) -> Result<(), Error> {
        let entry = (
            PENDING_PROPOSER_TRACKED.to_vec(),
            through.to_be_bytes().to_vec(),
        );
        let mut batch = self.backend_ref().begin_write().map_err(storage)?;
        batch
            .put_batch(Table::Metadata, vec![entry])
            .map_err(storage)?;
        batch.commit().map_err(storage)
    }

    /// Deletes every parked-proposer row below `finalized_slot`, in one range
    /// delete: the keys lead with the big-endian slot.
    pub(crate) fn prune_pending_proposer_rows(&self, finalized_slot: u64) -> Result<(), Error> {
        let end = [PENDING_PROPOSER, &finalized_slot.to_be_bytes()].concat();
        let mut batch = self.backend_ref().begin_write().map_err(storage)?;
        batch
            .delete_range(Table::Metadata, PENDING_PROPOSER, &end)
            .map_err(storage)?;
        batch.commit().map_err(storage)
    }

    /// The persisted verdict on `root`, read through an open view: the resume
    /// path's form of [`Self::api_execution_verdict`].
    pub(crate) fn read_execution_verdict(
        view: &dyn StorageReadView,
        root: &Root,
    ) -> Result<Option<ExecutionVerdict>, Error> {
        match view
            .read_with(Table::Metadata, &execution_key(root), |bytes| {
                bytes.first().copied().and_then(ExecutionVerdict::decode)
            })
            .map_err(storage)?
        {
            Some(Some(verdict)) => Ok(Some(verdict)),
            Some(None) => Err(Error::CorruptIndex(format!("execution verdict {root}"))),
            None => Ok(None),
        }
    }

    /// Whether the block at `root` and `slot` is finalized: at or below the
    /// finalized checkpoint's slot **and** on the finalized chain, by
    /// [`FinalizedChain`]'s rule, read off one snapshot.
    pub fn is_beacon_block_finalized(&self, root: &Root, slot: u64) -> Result<bool, Error> {
        let view = self.backend_ref().begin_snapshot_read().map_err(storage)?;
        let finalized = FinalizedChain::read(view.as_ref(), slot)?;
        let indexed = crate::store::canonical_root_in(view.as_ref(), slot)? == Some(*root);
        Ok(finalized.contains(root, slot, indexed))
    }

    /// Where each of `blocks`, given as `(root, slot)`, stands on the chain:
    /// whether the canonical index names it at its slot, and whether it is
    /// finalized, by [`FinalizedChain`]'s rule.
    ///
    /// Every answer is read off one snapshot, so they all describe one chain:
    /// a head or finality move commits in one batch, and a list answered one
    /// block at a time across one could call both sides of a reorg canonical.
    pub fn beacon_block_statuses(&self, blocks: &[(Root, u64)]) -> Result<Vec<BlockStatus>, Error> {
        let view = self.backend_ref().begin_snapshot_read().map_err(storage)?;
        let lowest = blocks
            .iter()
            .map(|&(_, slot)| slot)
            .min()
            .unwrap_or(u64::MAX);
        let finalized = FinalizedChain::read(view.as_ref(), lowest)?;
        blocks
            .iter()
            .map(|&(root, slot)| {
                let canonical = view
                    .read_with(Table::BlockRoots, &slot.to_be_bytes(), |bytes| {
                        bytes == root.0.as_slice()
                    })
                    .map_err(storage)?
                    .unwrap_or(false);
                Ok(BlockStatus {
                    canonical,
                    finalized: finalized.contains(&root, slot, canonical),
                })
            })
            .collect()
    }

    /// Where the Beacon API index stands.
    pub fn api_index_state(&self) -> Result<IndexState, Error> {
        let view = self.backend_ref().begin_read().map_err(storage)?;
        match view
            .read_with(Table::Metadata, INDEX_STATE, IndexState::decode)
            .map_err(storage)?
        {
            Some(Some(state)) if state.revision == INDEX_REVISION => Ok(state),
            // Another revision's rows are rebuilt from the start.
            Some(Some(_)) | None => Ok(IndexState::default()),
            Some(None) => Err(Error::CorruptIndex("index state".to_owned())),
        }
    }

    /// Index up to `max_rows` more `BlockHeaders` rows the index has not
    /// visited, resuming where the last call stopped.
    ///
    /// Bounded and restartable: the cursor is committed in the batch that
    /// writes the rows it covers, so a crash between calls repeats nothing
    /// and loses nothing, and rewriting a row that is already there is
    /// harmless since every write is idempotent. Never called on an HTTP
    /// request; the RPC server drives it from a background task.
    ///
    /// Every admitted block row is indexed, on every branch, so a complete
    /// index answers `/eth/v1/beacon/headers` for all of them. A row is
    /// admitted only on evidence of an import: a `LiveChain` entry, the
    /// canonical index naming it, or its stored state. A stored parent row is
    /// no such evidence: a block parked for its custody columns on a known
    /// parent has one, and was never imported. So a block on a branch that
    /// lost, whose `LiveChain` entry and state finality pruned before this
    /// index existed, is left out of a rescan too; one imported since was
    /// indexed by its import's own batch (`insert_signed_block`), which no
    /// rescan undoes. The state location
    /// of every indexed block with a stored state is recorded too: a diff is
    /// always a block's own post-state, and a snapshot is read for its slot so
    /// an advanced checkpoint anchor gets its own root rather than its block's.
    pub fn backfill_beacon_api_index(&self, max_rows: usize) -> Result<BackfillProgress, Error> {
        let mut index = self.api_index_state()?;
        if self.chain != Chain::Beacon || index.complete {
            if self.chain != Chain::Beacon && !index.complete {
                index.revision = INDEX_REVISION;
                index.complete = true;
                self.write_index_state(&index, Vec::new())?;
            }
            return Ok(BackfillProgress::Complete);
        }
        index.revision = INDEX_REVISION;

        let mut entries = Vec::new();
        let mut advanced = Vec::new();
        let mut visited = 0;
        let mut finished = false;
        {
            let view = self.backend_ref().begin_read().map_err(storage)?;
            let mut next = index.cursor.as_deref().map(successor).unwrap_or_default();
            while visited < max_rows {
                let Some((key, value)) = view
                    .first_at_or_after(Table::BlockHeaders, &next)
                    .map_err(storage)?
                else {
                    finished = true;
                    break;
                };
                visited += 1;
                next = successor(&key);
                index.cursor = Some(key.to_vec());
                let Some(root) = Root::try_from_slice(&key) else {
                    return Err(Error::CorruptIndex("block row key".to_owned()));
                };
                let block = crate::store::try_decode_beacon_block_value(&value)
                    .ok_or_else(|| Error::CorruptIndex(format!("block row {root}")))?;
                let slot = block.slot();
                let stored_state = stored_state_kind(view.as_ref(), slot, &root)?;
                // Every read goes through the one view this batch holds:
                // opening a second while holding it can deadlock against a
                // writer queued between the two on a non-reentrant backend.
                let admitted = stored_state.is_some()
                    || view
                        .contains(Table::LiveChain, &encode_slot_root_key(slot, &root))
                        .map_err(storage)?
                    || view
                        .read_with(Table::BlockRoots, &slot.to_be_bytes(), |bytes| {
                            bytes == root.0.as_slice()
                        })
                        .map_err(storage)?
                        .unwrap_or(false);
                if !admitted {
                    continue;
                }
                entries.extend(block_entries(&root, &block));
                index.indexed += 1;
                match stored_state {
                    Some(StoredState::Diff) => {
                        let location = StateLocation {
                            block_root: root,
                            state_slot: slot,
                            kind: StateLocationKind::BlockPostState,
                        };
                        entries.push(state_entry(&block.state_root(), &location));
                    }
                    Some(StoredState::Snapshot { state_slot }) if state_slot == slot => {
                        let location = StateLocation {
                            block_root: root,
                            state_slot: slot,
                            kind: StateLocationKind::BlockPostState,
                        };
                        entries.push(state_entry(&block.state_root(), &location));
                    }
                    // An anchor advanced past its block: its root is its own,
                    // computed from the state itself once this view is gone.
                    Some(StoredState::Snapshot { .. }) => advanced.push(root),
                    None => {}
                }
            }
        }
        // At most one per directory, so the rebuild is bounded.
        for root in advanced {
            if let Some(state) = self.get_state(&root)? {
                let (state_root, location) = StateLocation::of(root, &state);
                entries.push(state_entry(&state_root, &location));
            }
        }
        index.complete = finished;
        self.write_index_state(&index, entries)?;
        Ok(if finished {
            BackfillProgress::Complete
        } else {
            BackfillProgress::Partial(visited)
        })
    }

    /// Check that a complete index still covers every block an older
    /// build's run would have written without indexing it, and send the
    /// backfill over the whole directory again when it does not. Returns
    /// whether it did.
    ///
    /// An older build writes `BlockHeaders` and `LiveChain` rows but no
    /// summaries, and any run of it that imports a block moves the head onto
    /// one, or leaves the block in `LiveChain` while it is unfinalized. So
    /// the head, the justified and finalized checkpoints' blocks and every
    /// `LiveChain` block having a summary rules such a run out, at a cost
    /// bounded by the unfinalized window rather than the whole directory.
    /// The rescan is the backfill's own, idempotent and restartable; while it
    /// runs the index is incomplete, which the API answers with a `503`.
    ///
    /// Run once, before the Beacon API serves.
    pub fn reconcile_beacon_api_index(&self) -> Result<bool, Error> {
        if self.chain != Chain::Beacon {
            return Ok(false);
        }
        let index = self.api_index_state()?;
        if !index.complete {
            return Ok(false);
        }
        let mut roots = vec![
            self.head()?,
            self.latest_justified()?.root,
            self.latest_finalized()?.root,
        ];
        let missing = {
            let view = self.backend_ref().begin_read().map_err(storage)?;
            for entry in view
                .prefix_iterator(Table::LiveChain, &[])
                .map_err(storage)?
            {
                let (key, _) = entry.map_err(storage)?;
                let root = key
                    .get(8..)
                    .and_then(Root::try_from_slice)
                    .ok_or_else(|| Error::CorruptIndex("LiveChain key".to_owned()))?;
                roots.push(root);
            }
            let mut missing = None;
            for root in roots {
                // A root with no block row (a zero checkpoint) has nothing to
                // index.
                let stored = view
                    .contains(Table::BlockHeaders, &root.0)
                    .map_err(storage)?;
                if stored
                    && !view
                        .contains(Table::Metadata, &block_key(&root))
                        .map_err(storage)?
                {
                    missing = Some(root);
                    break;
                }
            }
            missing
        };
        let Some(root) = missing else {
            return Ok(false);
        };
        tracing::warn!(
            %root,
            "A block this directory holds has no Beacon API index row, as one written by an older build would not; re-indexing the directory"
        );
        let restart = IndexState {
            revision: INDEX_REVISION,
            ..IndexState::default()
        };
        self.write_index_state(&restart, Vec::new())?;
        Ok(true)
    }

    pub(crate) fn write_index_state(
        &self,
        index: &IndexState,
        mut entries: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), Error> {
        let Some(encoded) = index.encode() else {
            return Err(Error::CorruptIndex(
                "index state cursor is not a block root".to_owned(),
            ));
        };
        entries.push((INDEX_STATE.to_vec(), encoded));
        let mut batch = self.backend_ref().begin_write().map_err(storage)?;
        batch.put_batch(Table::Metadata, entries).map_err(storage)?;
        batch.commit().map_err(storage)
    }
}

/// How a block's state is stored, if it is.
enum StoredState {
    Diff,
    Snapshot { state_slot: u64 },
}

fn stored_state_kind(
    view: &dyn StorageReadView,
    block_slot: u64,
    root: &Root,
) -> Result<Option<StoredState>, Error> {
    let key = encode_slot_root_key(block_slot, root);
    if view.contains(Table::StateDiffs, &key).map_err(storage)? {
        return Ok(Some(StoredState::Diff));
    }
    // A snapshot's slot is read at its fixed offset, without a decode.
    let snapshot_slot = view
        .read_with(Table::States, &key, |bytes| {
            crate::state_codec::snapshot_state_slot(bytes)
        })
        .map_err(storage)?;
    match snapshot_slot {
        Some(Some(state_slot)) => Ok(Some(StoredState::Snapshot { state_slot })),
        Some(None) => Err(Error::CorruptIndex(format!("state snapshot {root}"))),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_summary_round_trips() {
        let summary = BlockSummary {
            slot: 77,
            proposer_index: 9,
            parent_root: Root::repeat_byte(1),
            state_root: Root::repeat_byte(2),
            body_root: Root::repeat_byte(3),
            fork: ForkName::Fulu,
            signature: BlsSignature([7; 96]),
        };
        let bytes = summary.encode();
        assert_eq!(bytes.len(), BLOCK_SUMMARY_LEN);
        assert_eq!(BlockSummary::decode(&bytes), Some(summary));
        assert_eq!(BlockSummary::decode(&bytes[1..]), None);
    }

    #[test]
    fn a_state_location_round_trips() {
        for kind in [
            StateLocationKind::BlockPostState,
            StateLocationKind::Advanced,
        ] {
            let location = StateLocation {
                block_root: Root::repeat_byte(4),
                state_slot: 1 << 40,
                kind,
            };
            assert_eq!(StateLocation::decode(&location.encode()), Some(location));
        }
        let mut bytes = StateLocation {
            block_root: Root::ZERO,
            state_slot: 0,
            kind: StateLocationKind::Advanced,
        }
        .encode();
        bytes[HASH_SIZE + 8] = 9;
        assert_eq!(StateLocation::decode(&bytes), None);
    }

    #[test]
    fn an_index_state_round_trips_with_and_without_a_cursor() {
        for state in [
            IndexState::default(),
            IndexState {
                revision: INDEX_REVISION,
                complete: true,
                cursor: Some(vec![0xab; HASH_SIZE]),
                indexed: 12,
            },
        ] {
            let encoded = state.encode().expect("a valid state encodes");
            assert_eq!(IndexState::decode(&encoded), Some(state));
        }
    }

    /// Only the exact bytes an index state encodes to decode: nothing after
    /// the cursor, nothing missing from it, and a cursor of no bytes or of a
    /// block root's 32, whatever its length field claims.
    #[test]
    fn an_index_state_decodes_only_its_exact_encoding() {
        let state = IndexState {
            revision: INDEX_REVISION,
            complete: false,
            cursor: Some(vec![0x5a; 32]),
            indexed: 7,
        };
        let encoded = state.encode().unwrap();
        assert_eq!(encoded.len(), INDEX_STATE_HEADER_LEN + 32);

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(IndexState::decode(&trailing), None, "a trailing byte");
        let mut empty_trailing = IndexState::default().encode().unwrap();
        empty_trailing.extend_from_slice(&[0; 32]);
        assert_eq!(
            IndexState::decode(&empty_trailing),
            None,
            "bytes after an empty cursor"
        );
        assert_eq!(
            IndexState::decode(&encoded[..encoded.len() - 1]),
            None,
            "a cursor cut short"
        );
        assert_eq!(
            IndexState::decode(&encoded[..INDEX_STATE_HEADER_LEN - 1]),
            None
        );

        for len in [1u16, 31, 33, u16::MAX] {
            let mut bytes = encoded[..17].to_vec();
            bytes.extend_from_slice(&len.to_be_bytes());
            bytes.resize(INDEX_STATE_HEADER_LEN + usize::from(len), 0x5a);
            assert_eq!(IndexState::decode(&bytes), None, "a {len}-byte cursor");
        }
        let mut flag = encoded.clone();
        flag[8] = 2;
        assert_eq!(IndexState::decode(&flag), None, "an unknown flag");
    }

    /// A cursor that is not a block root does not encode, so
    /// `write_index_state` refuses it rather than truncating it into a row
    /// that decodes as another cursor.
    #[test]
    fn an_index_state_with_a_cursor_that_is_not_a_root_is_not_written() {
        for cursor in [
            vec![],
            vec![1; 31],
            vec![1; 33],
            vec![1; usize::from(u16::MAX) + 1],
        ] {
            let state = IndexState {
                cursor: Some(cursor.clone()),
                ..IndexState::default()
            };
            assert_eq!(state.encode(), None, "{} bytes", cursor.len());
        }
    }

    #[test]
    fn verdicts_map_from_payload_statuses() {
        assert_eq!(
            ExecutionVerdict::from(PayloadStatusEnum::Valid),
            ExecutionVerdict::Valid
        );
        assert_eq!(
            ExecutionVerdict::from(PayloadStatusEnum::InvalidBlockHash),
            ExecutionVerdict::Invalid
        );
        assert_eq!(
            ExecutionVerdict::from(PayloadStatusEnum::Accepted),
            ExecutionVerdict::NotValidated
        );
        for verdict in [
            ExecutionVerdict::NotValidated,
            ExecutionVerdict::Valid,
            ExecutionVerdict::Invalid,
        ] {
            assert_eq!(ExecutionVerdict::decode(verdict.encode()), Some(verdict));
        }
        assert_eq!(ExecutionVerdict::decode(0), None);
    }

    #[test]
    fn slot_keys_sort_in_slot_order() {
        let root = Root::repeat_byte(5);
        assert!(slot_key(255, &root) < slot_key(256, &root));
        assert!(parent_key(&root, 1, &root) < parent_key(&root, 1 << 32, &root));
        assert!(successor(&[1, 2]) > vec![1, 2]);
        assert!(successor(&[1, 2]) < vec![1, 3]);
    }
}
