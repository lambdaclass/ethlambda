use std::sync::Arc;

use ethlambda_types::checkpoint::Checkpoint;
use ethlambda_types::primitives::H256;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("storage error: {0}")]
    Storage(#[from] crate::api::Error),
    #[error("unexpected missing block header for root {0}")]
    UnexpectedMissingBlockHeader(H256),
    #[error("unexpected missing state for root {0}")]
    UnexpectedMissingState(H256),
    /// A stored state did not decode, or a delta on the way to it did not
    /// apply to its base. [`Store::from_db_state`](crate::store::Store::from_db_state)
    /// has already refused a directory of another format version, so this is
    /// corruption at rest rather than an old database.
    ///
    /// `root` is the state being read, which for a delta can be built on the
    /// corrupt row rather than be it: a snapshot that does not decode is
    /// reported against every state read through it.
    #[error("the stored state for root {root} is corrupt: {reason}")]
    CorruptState { root: H256, reason: String },
    /// Every error a state rebuild returns, as
    /// [`Store::get_state`](crate::store::Store::get_state) gives it. It wraps
    /// [`Error::Storage`] or [`Error::CorruptState`], so match through it
    /// rather than on those directly. A corrupt state is shared: the caller
    /// that ran the rebuild and every concurrent read of the same root that
    /// waited on it get the same one (`StateRebuilds` in `state_writer.rs`).
    /// A failed read is not: a caller only returns one from a read it ran
    /// itself, and a waiter handed one reads again. Reference-counted because
    /// `Error` is not `Clone`; it displays as the error it wraps.
    #[error(transparent)]
    StateRebuild(Arc<Error>),
    /// The data directory was written by a build with a different on-disk
    /// format. There is no migration: the `States` value layout changed, so
    /// every state already written would decode as the wrong shape.
    ///
    /// `found` is `0` for a directory written before versioning existed.
    #[error(
        "data directory has database version {found}, this build requires {expected}; \
         wipe the data directory and resync"
    )]
    DbVersionMismatch { found: u64, expected: u64 },
    /// The data directory was written by a process running the other SSZ
    /// preset. The preset sets every preset-sized container bound, so the
    /// states already written have a different shape than this process would
    /// give them, and their hash tree roots differ too. There is no migration
    /// for the same reason there is none for [`Error::DbVersionMismatch`].
    /// In practice this is a data directory reused across networks: the
    /// preset follows the network's `PRESET_BASE`.
    ///
    /// `found` is `None` for a directory written before the preset was
    /// recorded, or carrying a selector byte this build does not know.
    #[error(
        "data directory was written for the {} preset, but this network runs {expected}; \
         wipe the data directory or point --data-dir at one for this network",
        .found.unwrap_or("unknown")
    )]
    PresetMismatch {
        found: Option<&'static str>,
        expected: &'static str,
    },
    /// A directory's finalized checkpoint names no root. This is a defensive
    /// guard, not a state either bootstrap path can reach: `init_beacon_anchor`
    /// writes the anchor in the same atomic batch as the rest of the
    /// metadata, and `init_store` always anchors at a real block root, so a
    /// crash either leaves no metadata at all (later reads panic in
    /// `get_metadata` rather than returning this) or a fully anchored
    /// directory. Reaching this variant means either a store was built
    /// directly with a zero checkpoint, or the metadata value was corrupted
    /// at rest.
    #[error("data directory has no anchor; wipe it and resync")]
    UnanchoredDirectory,
    /// [`Store::repair_head`](crate::store::Store::repair_head)'s walk, looking
    /// for the newest ancestor of a stale head with a persisted state, went
    /// further back than the writer's queue could ever explain.
    ///
    /// The walk is bounded at `STATE_WRITE_QUEUE_CAPACITY + 1` blocks: the
    /// queue plus the one write the worker thread can be holding. Past that,
    /// this is not an unclean shutdown racing the writer, it is a corrupt
    /// directory.
    #[error(
        "head {start} has no persisted state {hops} blocks back (stalled at {stalled_at}), \
         more than the state writer's queue can explain; the data directory is corrupt: \
         wipe it and resync"
    )]
    HeadRepairExceededWindow {
        start: H256,
        stalled_at: H256,
        hops: usize,
    },
    /// A checkpoint (justified or finalized) names a root this directory has
    /// no state for.
    ///
    /// Unlike a stale head, [`Store::repair_head`](crate::store::Store::repair_head)
    /// never repairs this: justified and finalized are consensus statements,
    /// and inventing an earlier one to paper over a missing state is not
    /// something a storage-layer repair may do. [`Store::verify_anchor_states`](crate::store::Store::verify_anchor_states)
    /// reports it instead, for a resuming caller to treat the same way it
    /// already treats a stale directory: fall back to checkpoint sync if a
    /// URL is configured, or fail naming the remedy below if not.
    #[error(
        "the state for the checkpoint at slot {} (root {}) is missing; wipe the data \
         directory, or configure a checkpoint-sync URL to re-anchor",
        .checkpoint.slot, .checkpoint.root
    )]
    AnchorStateLost { checkpoint: Checkpoint },
    /// A stored block row did not decode as the fork its tag names, or a read
    /// that checks it ([`Store::try_block_entry_verified`](crate::store::Store::try_block_entry_verified))
    /// found another block than the root it is stored under names.
    #[error("the stored block for root {0} is corrupt")]
    CorruptBlock(H256),
    /// A Beacon API index row (`beacon_api/v1/...` in `Metadata`) did not
    /// decode. The index is derived data, so this is corruption at rest, not
    /// an old directory: a directory written before the index has no rows.
    #[error("the Beacon API index row {0} is corrupt")]
    CorruptIndex(String),
    /// A light client row (`crate::light_client`) did not decode as what its
    /// key holds. Carries the key, so the row can be repaired alone: the
    /// others are derived data whose blocks' states may be gone.
    #[error("the light client row {} is corrupt", .0.escape_ascii())]
    CorruptLightClientRow(Vec<u8>),
    /// A `Metadata` row every directory is created with is not there.
    #[error("the metadata row {0} is missing")]
    MissingMetadata(&'static str),
    /// A `Metadata` row did not decode as the value its key holds.
    #[error("the metadata row {0} is corrupt")]
    CorruptMetadata(&'static str),
    /// A beacon checkpoint names an epoch whose first slot is past `u64::MAX`,
    /// so it has no stored form ([`Store::try_beacon_checkpoint_as_stored`](crate::store::Store::try_beacon_checkpoint_as_stored))
    /// and no block can be its checkpoint block.
    #[error("the first slot of checkpoint epoch {epoch} is past u64::MAX")]
    CheckpointEpochOutOfRange { epoch: u64 },
    /// A stored gloas execution payload envelope did not decode.
    #[error("the stored execution payload envelope for root {0} is corrupt")]
    CorruptEnvelope(H256),
    /// A stored data column sidecar did not decode as the fork its slot
    /// names. The table keeps no tag beside the bytes, so the fork is read off
    /// the row's slot and the config's schedule; a disagreement means the
    /// row was written under another schedule or corrupted at rest.
    #[error("data column sidecar at slot {slot} does not decode as a {fork:?} sidecar")]
    UndecodableDataColumn {
        slot: u64,
        fork: ethlambda_types::beacon::fork::ForkName,
    },
    /// A stored data column sidecar decoded, but names another slot, block
    /// root or column than the key it is stored under: written under the
    /// wrong key, or corrupted at rest into another valid sidecar.
    #[error(
        "the data column sidecar stored for column {index} of block {root} at slot {slot} names another"
    )]
    MisplacedDataColumn { slot: u64, root: H256, index: u64 },
}
