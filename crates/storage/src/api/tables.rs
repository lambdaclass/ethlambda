/// Tables in the storage layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Table {
    /// Block header storage: H256 -> BlockHeader
    BlockHeaders,
    /// Block body storage: H256 -> BlockBody
    BlockBodies,
    /// Block proof storage: (slot || root) -> BlockProof
    ///
    /// Stored separately from blocks because the genesis block has no proof.
    /// Keyed by slot || root so pruning can scan in slot order and stop early.
    /// Non-genesis blocks have an entry until finalized: proofs below the
    /// finalized boundary are pruned (`prune_old_block_proofs`), while
    /// headers and bodies are kept forever.
    BlockProof,
    /// Canonical block index: slot -> block root
    BlockRoots,
    /// State storage: slot || root -> State
    ///
    /// Holds full-state snapshots only: the bootstrap anchor plus one anchor
    /// every `SNAPSHOT_ANCHOR_INTERVAL` slots. Non-anchor states live in
    /// `StateDiffs` and are reconstructed on demand (memoized by an in-memory
    /// cache).
    ///
    /// The key is the slot (big-endian) of the block the state belongs to,
    /// then that block's root. The slot comes first so that everything below
    /// a finalized slot is one contiguous key range that
    /// `Store::prune_finalized_states` drops with a range delete; a bare root
    /// key would scatter finalized states across the keyspace. Readers holding
    /// only a root recover the slot from its `BlockHeaders` row.
    States,
    /// State diffs: slot || root -> StateDiff
    ///
    /// Diff written for every non-anchor state, keyed like `States`. Lean's is
    /// parent-linked; a beacon diff is taken against the nearest snapshot on
    /// its branch, so a beacon state is one snapshot plus one delta. Pruned
    /// below the finalized snapshot interval together with `States`. See
    /// `get_state` for reconstruction.
    StateDiffs,
    /// Metadata: string keys -> various scalar values
    Metadata,
    /// Live chain index: (slot || root) -> parent_root
    ///
    /// Fast lookup for fork choice without deserializing full blocks.
    /// Includes finalized blocks (anchor) and all non-finalized blocks.
    /// Pruned when slots become finalized (keeps finalized block itself).
    LiveChain,
    /// Data column sidecars: (slot || block_root || column_index) -> DataColumnSidecar
    ///
    /// Written on arrival rather than at block import, so the availability
    /// check can read them before the block they belong to is imported, and so
    /// a restart keeps what this node already paid to verify. Keyed slot-first
    /// for the same reason `BlockProof` is: the by-range handler scans a slot
    /// window, and the pruner drops a whole slot range with one range delete.
    ///
    /// Pruned at finality below the retention window peers must serve
    /// (`MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS`, from the network's
    /// config), held below the finalized slot; the floor is the `Metadata`
    /// row `data_columns_pruned_below` (`Store::prune_data_columns_before`).
    /// Values live in blob files, like the states'.
    DataColumns,
    /// Data column sidecars parked until their parent block has a post-state:
    /// (slot || block_root || column_index) -> DataColumnSidecar
    ///
    /// Deliberately not `DataColumns`. A sidecar lands here before its
    /// inclusion proof, its KZG batch and its proposer signature have been
    /// checked, because the proposer check needs a post-state the parent does
    /// not have yet, and the other two are held back so a replay pays for them
    /// once rather than once per attempt. `DataColumns` is what
    /// [`Store::data_column_indices_for`] reads and so what the data
    /// availability gate believes; an unverified row there would let a peer
    /// satisfy the gate with a column nothing ever judged.
    ///
    /// Same key as `DataColumns`, so a row moves between the two without
    /// re-deriving anything. Emptied by the replay that verifies a row and by
    /// the finality eviction that gives up on one.
    PendingDataColumns,
    /// Verified gloas execution payload envelopes:
    /// (slot || beacon_block_root) -> `SignedExecutionPayloadEnvelope`
    ///
    /// A row exists only for an envelope that passed verification, so the
    /// table is the durable form of the store's `verified_payloads` set: a
    /// restart rebuilds that set from it. Keyed slot-first, with the slot of
    /// the block the envelope fulfills (the envelope carries none itself), so
    /// a by-range handler can scan a slot window, like `DataColumns`.
    ///
    /// Never pruned, as beacon block rows are not either.
    ExecutionPayloadEnvelopes,
    /// Block timeliness: beacon_block_root -> one byte per deadline (0 or 1)
    ///
    /// The durable form of the store's `block_timeliness` map. Fork choice
    /// reads it on the ordinary head-computation path, and a block whose entry
    /// is lost fails the whole head walk, so it cannot be left to memory.
    ///
    /// Never pruned; a row is a few bytes.
    BlockTimeliness,
    /// Beacon per-block unrealized justified checkpoint: root ->
    /// `(slot, Checkpoint)`.
    ///
    /// The specification's `store.unrealized_justifications[block_root]`,
    /// consensus-specs' own scratch, used to live only in
    /// `BeaconScratch::unrealized_justifications`. A restart emptied that map,
    /// and nothing refilled it, so `get_voting_source`/`is_ffg_competitive`
    /// hit a hard `SpecAssert` on the first pre-restart leaf from an epoch
    /// older than the store's clock, freezing `get_head`. This table is what
    /// makes the value survive a restart; the in-memory map stays too, as a
    /// write-through cache over it, since `get_voting_source` reads this for
    /// every block from a prior epoch.
    ///
    /// An import writes a block's row in the block's own batch, so a miss is
    /// possible only for a block an older build stored: it wrote the row after
    /// the block, and a crash in between could leave the post-state on disk
    /// without it, which resume's `has_state` check then takes for an imported
    /// block. `get_voting_source` no longer raises on that miss; it
    /// falls back to the store's justified checkpoint (see its own doc
    /// comment). `is_ffg_competitive` still raises, since nothing in
    /// production calls it.
    ///
    /// Keyed by root alone rather than `slot ‖ root` (`encode_slot_root_key`,
    /// as `LiveChain`/`BlockProof` are): both readers of this table
    /// (`get_voting_source`, `is_ffg_competitive`) look up a root with no slot
    /// in hand, so a root-only key keeps that lookup a single point read. The
    /// slot rides
    /// along in the *value* instead, purely so the pruner (which does need it)
    /// does not have to decode a whole block to find it. The trade is a
    /// pruning pass that scans the whole table rather than stopping early on a
    /// slot-ordered prefix, which is cheap here: the table only ever holds the
    /// unfinalized window's worth of leaves between two finalizations.
    ///
    /// Pruned on finalization, on the same horizon `LiveChain` is (the
    /// finalized block's own slot): see `Store::update_checkpoints`'s
    /// `Chain::Beacon` arm.
    BeaconUnrealizedJustifications,
    /// Beacon block headers: beacon_block_root -> `BeaconBlockHeader`, 112
    /// bytes of SSZ
    ///
    /// One row per beacon block admitted to fork choice, written in the batch
    /// that admits it. A block and its header have the same root, so a chain
    /// walked through these rows is checked against its blocks' roots like one
    /// walked through `BlockHeaders`, which holds whole signed blocks here,
    /// without decoding and hashing each one
    /// (`Store::try_block_entry_verified`).
    ///
    /// Never pruned, as beacon block rows are not either. A directory written
    /// before this table has no row for the blocks it already held: a reader
    /// goes on to the whole block, and a resume under a weak subjectivity
    /// checkpoint writes the rows its walk found missing.
    BeaconBlockHeaders,
}

/// All table variants.
pub const ALL_TABLES: [Table; 14] = [
    Table::BlockHeaders,
    Table::BlockBodies,
    Table::BlockProof,
    Table::BlockRoots,
    Table::States,
    Table::StateDiffs,
    Table::Metadata,
    Table::LiveChain,
    Table::DataColumns,
    Table::PendingDataColumns,
    Table::ExecutionPayloadEnvelopes,
    Table::BlockTimeliness,
    Table::BeaconUnrealizedJustifications,
    Table::BeaconBlockHeaders,
];

impl Table {
    /// Human-readable name for metrics labels.
    pub fn name(self) -> &'static str {
        match self {
            Table::BlockHeaders => "block_headers",
            Table::BlockBodies => "block_bodies",
            Table::BlockProof => "block_proof",
            Table::BlockRoots => "block_roots",
            Table::States => "states",
            Table::StateDiffs => "state_diffs",
            Table::Metadata => "metadata",
            Table::LiveChain => "live_chain",
            Table::DataColumns => "data_columns",
            Table::PendingDataColumns => "pending_data_columns",
            Table::ExecutionPayloadEnvelopes => "execution_payload_envelopes",
            Table::BlockTimeliness => "block_timeliness",
            Table::BeaconUnrealizedJustifications => "beacon_unrealized_justifications",
            Table::BeaconBlockHeaders => "beacon_block_headers",
        }
    }
}
