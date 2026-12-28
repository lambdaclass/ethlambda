# 💾 Storage: What Lives Where

This doc explains how ethlambda saves data. Especially,
the split between the fork choice `Store` and the `StorageBackend` trait,
what each of the thirteen tables holds, and which data is in-memory only.

## Overview

All chain data flows through a single high-level type, the **`Store`**
(`crates/storage/src/store.rs`), which persists it through a small pluggable
key-value abstraction, the **`StorageBackend`** trait
(`crates/storage/src/api/traits.rs`). Two backends implement the trait:
[**RocksDB**](https://rocksdb.org/) for production and an **in-memory** backend for tests.
Everything persisted is SSZ-encoded bytes.

```text
                        LAYERED ARCHITECTURE
                        ────────────────────

   ┌──────────────────┐          ┌──────────────────┐
   │ BlockChain actor │          │    P2P actor     │
   └────────┬─────────┘          └────────┬─────────┘
            │      (cloned Store: shared  │
            │       backend + buffers)    │
            ▼                             ▼
   ┌─────────────────────────────────────────────────┐
   │                     Store                       │
   │        crates/storage/src/store.rs              │
   │                                                 │
   │  • table selection, key encoding, SSZ codec     │
   │  • snapshot-vs-diff decisions, pruning          │
   │  • in-memory attestation buffers + state cache  │
   └────────────────────────┬────────────────────────┘
                            │ begin_read() / begin_write()
                            ▼
   ┌─────────────────────────────────────────────────┐
   │              StorageBackend trait               │
   │        crates/storage/src/api/traits.rs         │
   │                                                 │
   │        raw bytes in, raw bytes out              │
   └───────────┬─────────────────────────┬───────────┘
               │ (production)            │ (test)
               ▼                         ▼
   ┌───────────────────────┐   ┌───────────────────────┐
   │    RocksDBBackend     │   │    InMemoryBackend    │
   │  (production, one     │   │  (tests, HashMap per  │
   │   column family per   │   │   table, lost on      │
   │   table)              │   │   drop)               │
   └───────────────────────┘   └───────────────────────┘
```

## The Store / StorageBackend Split

### StorageBackend: dumb bytes

The `StorageBackend` trait knows nothing about consensus types. It moves raw
bytes in and out of named tables:

- `begin_read()` returns a `StorageReadView`. Its one required lookup is
  `read(table, key, read_fn)`, which lends the value to `read_fn` without
  copying it; `get` (an owned copy) and `contains` are built on it, and
  `StorageReadViewExt::read_with` decodes straight from the borrowed bytes.
  It also has `prefix_iterator(table, prefix)`.
- `begin_write()` returns a `StorageWriteBatch` with `put_batch`,
  `delete_batch`, and `commit()`. A batch stages puts and deletes across
  **multiple tables** and applies them **atomically** on commit.

The two implementations live in `crates/storage/src/backend/`:

| Backend           | Details                                                                                                                                                                                                                       |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RocksDBBackend`  | One column family per table. Writes go through a native `WriteBatch` with `sync=false` (no fsync per commit). `States` and `StateDiffs` keep values of 4 KiB and up in LZ4-compressed blob files, so compaction never rewrites a snapshot and a lookup miss never reads one. A column family this build has no table for, as one a newer build added, is opened with the rest and left alone: RocksDB refuses to open a database with any of its families unnamed, and going back a build would otherwise need a resync. `DataColumns` and `PendingDataColumns` do the same, for the reason given under [DataColumns](#datacolumns). |
| `InMemoryBackend` | A `HashMap` per table behind an `RwLock`. Its `prefix_iterator` sorts keys lexicographically to match RocksDB's iteration order, because pruning relies on slot-ordered early-stop scans (see [Key encoding](#key-encoding)). |

### Store: all the semantics

The `Store` owns everything the backend doesn't: which table each datum goes
to, how keys are built, SSZ encoding/decoding, when to write a full state
snapshot versus a diff, and when to prune. It is the **only** writer to the
backend.

A naming subtlety: the `Store` _struct_ lives in the storage crate
(`crates/storage/src/store.rs`), while the fork choice _logic_ that drives it
(`on_block`, `on_tick`, `update_head`, ...) lives in
`crates/blockchain/src/store.rs` as free functions taking `&mut Store`.

`Store` is `Clone`, and every field is an `Arc`, so clones are cheap and all
clones share the same backend and the same in-memory pools. At startup
(`bin/ethlambda/src/main.rs`) one `Arc<RocksDBBackend>` is opened, one `Store`
is built from it, and clones are handed to the BlockChain and P2P actors.

```text
                        INSIDE THE STORE
                        ────────────────

   ┌───────────────────────────────── Store ──────────────────────────────────┐
   │                                                                          │
   │   PERSISTED (via backend)                    IN-MEMORY ONLY              │
   │   ───────────────────────                    ──────────────              │
   │   ┌────────────────────────────────┐         ┌──────────────────────┐    │
   │   │ BlockHeaders                   │         │ new_payloads         │    │
   │   │ BlockBodies                    │         │ (pending aggregated  │    │
   │   │ BlockProof                     │         │ attestations)        │    │
   │   │ BlockRoots                     │         │ known_payloads       │    │
   │   │ States                         │         │ (fork-choice-active  │    │
   │   │ StateDiffs                     │         │ attestations)        │    │
   │   │ Metadata                       │         │ gossip_signatures    │    │
   │   │ LiveChain                      │         │ (raw XMSS sigs       │    │
   │   │ DataColumns                    │         │ awaiting             │    │
   │   │ PendingDataColumns             │         │ aggregation)         │    │
   │   │ ExecutionPayloadEnvelopes      │         │ state_cache (LRU)    │    │
   │   │ BlockTimeliness                │         └──────────────────────┘    │
   │   │ BeaconUnrealizedJustifications │                                     │
   │   └────────────────────────────────┘                                     │
   │   Survives restarts, except                                              │
   │   PendingDataColumns, which                  Lost on restart.            │
   │   is cleared at startup.                                                 │
   └──────────────────────────────────────────────────────────────────────────┘
```

## The Tables

The thirteen variants of the `Table` enum (`crates/storage/src/api/tables.rs`):

| Table              | Key                        | Value                                     | Pruned?                          |
| ------------------ | --------------------------- | ----------------------------------------- | --------------------------------- |
| `BlockHeaders`     | root                        | `BlockHeader`, or a whole beacon block    | lean: never; beacon: [past the window peers must serve](#block-history-pruning) |
| `BlockBodies`      | root                        | `BlockBody` (lean only)                   | never                            |
| `BlockProof`       | slot ‖ root                 | aggregate proof (`MultiMessageAggregate`) | yes: finalized older than ~1 day |
| `BlockRoots`       | slot                        | block root (`H256`)                       | with the beacon blocks; lean: never |
| `States`           | slot ‖ root                 | full `State` snapshot                     | yes: finalized snapshot intervals |
| `StateDiffs`       | slot ‖ root                 | `StateDiff`                               | yes: finalized snapshot intervals |
| `Metadata`         | string                      | SSZ scalars                               | never                            |
| `LiveChain`        | slot ‖ root                 | `parent_root`                             | yes: below finalized             |
| `DataColumns`      | slot ‖ root ‖ column_index  | `DataColumnSidecar` (SSZ-encoded)         | yes: below the retention window, at finality (see [DataColumns](#datacolumns) below) |
| `PendingDataColumns` | slot ‖ root ‖ column_index | `DataColumnSidecar` (SSZ-encoded), unverified | yes: on replay, below finalized, and wholly at startup |
| `ExecutionPayloadEnvelopes` | slot ‖ root          | gloas `SignedExecutionPayloadEnvelope` (SSZ), verified only | with the beacon blocks |
| `BlockTimeliness`  | root                        | one byte per timeliness deadline (0 or 1), gloas blocks only | with the beacon blocks |
| `BeaconUnrealizedJustifications` | root | `(slot, Checkpoint)` (beacon only) | yes: below the finalized block's own slot (see [below](#beaconunrealizedjustifications)) |

### Key encoding

Four key layouts are used:

- **Root-keyed** tables use the 32-byte SSZ encoding of the block root
  (`root.to_ssz()`).
- **Slot-prefixed** tables (`BlockProof`, `LiveChain`, `States`,
  `StateDiffs`) use `encode_slot_root_key`: an 8-byte **big-endian** slot
  followed by the 32-byte root. Big-endian means lexicographic key order
  equals numeric slot order, so pruning can iterate from the start of the
  table and stop at the first key past its cutoff, or drop a whole slot range
  with one range delete. For `States` and `StateDiffs` the slot is the slot of
  the block the state belongs to (the slot in that root's `BlockHeaders` row,
  equal to the state's `latest_block_header.slot`), not `state.slot()`: a
  beacon anchor state can be advanced past its block. A reader that only has
  a root looks the slot up in `BlockHeaders`; a root with no block row has no
  state.
- **Slot-prefixed, then column** (`DataColumns`) extends the same
  `slot ‖ root` prefix with an 8-byte big-endian `column_index`, via
  `data_column_key`. A block's own sidecars therefore share one lexicographic
  run under their `slot ‖ root`, so a prefix scan over just that pair (what
  `data_column_indices_for` does, reading keys only; see
  [DataColumns](#datacolumns)) recovers every column of one block without
  touching any other block's, and everything below a slot is one key range
  the retention pruner drops with a single range delete.
- **Slot-only** (`BlockRoots`) uses `encode_block_root_key`: just the 8-byte
  big-endian slot, since the value already holds the root. The order makes
  "the earliest canonical block" one seek and lets the beacon block prune drop
  a run of slots with one range delete.
- **Root-keyed with the slot in the value** (`BeaconUnrealizedJustifications`)
  is the inverse trade from the slot-prefixed tables above: both of this
  table's readers (`get_voting_source`, `is_ffg_competitive`) look up a root
  with no slot in hand, so keying by root alone keeps that lookup a single
  point read, and the slot rides along in the value purely for the pruner
  to read back. The cost is on the pruner's side instead: with no slot
  prefix to stop early on, it decodes every row's value to compare its slot,
  cheap here since the table only ever holds the unfinalized window's worth
  of leaves between two finalizations. See
  [BeaconUnrealizedJustifications](#beaconunrealizedjustifications) below.

### BlockHeaders

`root → BlockHeader`. Written for every block, including the genesis/anchor
block. Lean headers are never pruned: they are the permanent record of the
chain. Beacon blocks are, see [Block history pruning](#block-history-pruning).
Headers are also read back during state reconstruction (see
[State Storage](#state-storage-snapshots--diffs)).

On a **beacon** directory this row holds the whole `SignedBeaconBlock`
instead, prefixed with a one-byte fork selector the way a `States` value is,
since a beacon block's shape varies by fork and SSZ carries no type tag. The
two shapes never coexist in one table: a data directory holds one chain for
its whole life (see `Chain`).

`Store::block_entry` is the chain-agnostic reader for a stored block's slot
and parent root, and is what the fork-choice tree walk and the `BlockRoots`
index diff share. On the beacon arm it decodes the whole block to reach those
two fields, so a caller walking a chain of them should build
`Store::block_index` once instead, which reads the same links out of
`LiveChain`.

### BlockBodies

`root → BlockBody`, **lean only**. Written for every block **except** those
with an empty body: if `header.body_root == EMPTY_BODY_ROOT` (the hash tree
root of `BlockBody::default()`), nothing is stored and reads synthesize
`BlockBody::default()`. This covers the genesis block and checkpoint sync
anchors, whose bodies are either empty or unavailable. Never pruned.

The split exists so a header-only query need not pay for the body, and so an
empty body can be left out entirely. A beacon block has neither property, and
nothing reads a beacon header without its block, so the beacon arm writes no
row here at all: a second row would only add a write and a way for the two to
disagree.

### BlockProof

`slot ‖ root → MultiMessageAggregate`. This table stores the block's **merged
aggregate proof blob**. It is keyed by `slot ‖ root` so that pruning can scan in
slot order and stop early.

Stored separately from headers/bodies because the genesis block has no proof.
`get_signed_block` synthesizes an empty proof for the slot-0 anchor only; for
any other block a missing entry (a pruned finalized block) surfaces as `None`
rather than a fabricated block.

This is the one block table that **is** pruned; see [Pruning](#pruning).

### BlockRoots

`slot → H256`, the canonical block root at each slot. Rewritten on every head
update inside `update_checkpoints`: `block_root_index_changes` walks the old
and new head's branches back to their common ancestor, deleting the slots
that leave the canonical chain and writing the ones that join it. A reorg
therefore touches only the affected slot range, not the whole table. Never
pruned on lean; on beacon a pruned block's row goes with it.

That walk never writes the common ancestor itself, and at bootstrap the head
is the anchor, so the anchor's own slot is written separately: by `init_store`
on a lean directory, and by `init_beacon_anchor` (called from the beacon
`get_forkchoice_store`) on a beacon one, keyed by the anchor block's slot
rather than the anchor state's. A beacon directory bootstrapped before the
bootstrap wrote this row has none for its anchor.

Backs the plans of both chains' BlocksByRange answers over req/resp
(`Store::canonical_beacon_blocks`, and `Store::canonical_blocks` on lean,
called from `crates/net/p2p/src/req_resp/handlers.rs`): the window's roots are
read from one snapshot view of this index, which is released before the answer
is written, and each block is then read by root as its chunk goes out
(`StoredBlocks`), on the blocking pool, so no answer is ever held whole. A
head change while an answer is written cannot splice two branches into it,
since the plan names blocks by root. BlocksByRoot answers are planned the same
way from the roots asked for (`beacon_blocks_of`, `blocks_of`), each root once.
It does **not**
back the RPC `GET /lean/v0/blocks/:slot` endpoint: that handler resolves a
slot through the head state's `historical_block_hashes` instead
(`resolve_slot` in `crates/net/rpc/src/blocks.rs`), so a block on a side fork
is reachable there only by root, never by slot.

### States

`slot ‖ root → State` (full SSZ snapshot). Holds full-state snapshots
**only**: the bootstrap anchor written at initialization, plus one anchor
whenever a block crosses a `SNAPSHOT_ANCHOR_INTERVAL`-slot boundary. These
anchors are the base every diff chain resolves against, so reconstruction
always terminates. Pruned below the finalized block's snapshot interval (see
[Pruning](#pruning)), which never removes a snapshot a kept state's chain
still needs, nor the genesis snapshot at slot 0.

The genesis validator registry is constant for the life of the chain
(`validators` is fixed at genesis; the lean STF never mutates it), but it has
no table of its own: it rides inside every `States` snapshot alongside
`config`, which `StateDiff` reconstruction relies on (see
[State Storage](#state-storage-snapshots--diffs)).

### StateDiffs

`slot ‖ root → StateDiff`. A diff written for **every** non-anchor state,
pruned together with `States`. Lean's is parent-linked; a beacon diff is a
byte delta against the nearest snapshot on its branch, so a beacon state is one
snapshot plus one delta. See [State Storage](#state-storage-snapshots--diffs) for what a
diff contains and how states are rebuilt.

### Metadata

String keys mapping to (mostly) SSZ-encoded scalars — the `Store`'s own
persistent fields. Four are written on every directory, whichever chain it
holds; the rest are chain-specific, since lean and a beacon directory keep
different checkpoints.

| Key                            | Type         | Chain  | Meaning                                                       |
| ------------------------------ | ------------ | ------ | ------------------------------------------------------------- |
| `db_version`                   | `u64`        | both   | On-disk format version this directory was written at          |
| `chain`                        | raw byte     | both   | Which consensus protocol this directory holds (`Chain`)       |
| `preset`                       | raw byte     | both   | Which SSZ preset the writing build used (`Preset`)            |
| `time`                         | `u64`        | both   | The store clock, as a **UNIX timestamp in milliseconds**      |
| `config`                       | `Config`     | both   | The node's runtime configuration, except the keys below that have rows of their own |
| `config_gas_limit_schedule`    | `List[GasLimitScheduleEntry, 32]` | both | `GAS_LIMIT_SCHEDULE` (gloas, EIP-8261); absent in a directory written before it |
| `config_min_transaction_gas`   | `u64`        | both   | `MIN_TRANSACTION_GAS` (gloas, consensus-specs v1.7.0-beta.5); absent in a directory written before it |
| `config_attester_slashings_disabled_epoch` | `u64` | both | `ATTESTER_SLASHINGS_DISABLED_EPOCH` (fulu, EIP-8560); absent in a directory written before it |
| `head`                         | `H256`       | both   | Current fork choice head                                      |
| `anchor_slot`                  | `u64`        | both   | The slot this directory's chain begins at                     |
| `block_history_pruned_below`   | `u64`        | beacon | Exclusive upper bound of the slots whose beacon blocks and envelopes have been deleted, except slot 0; absent means 0 (see [Block history pruning](#block-history-pruning)) |
| `states_pruned_below`          | `u64`        | both   | Exclusive upper bound of the `States`/`StateDiffs` slots already range-deleted, except slot 0 (the genesis state), which is never deleted; absent means 0 |
| `safe_target`                  | `H256`       | lean   | Current safe target (see [lmd_ghost.md](lmd_ghost.md))        |
| `latest_justified`             | `Checkpoint` | both   | Latest justified checkpoint                                   |
| `latest_finalized`             | `Checkpoint` | both   | Latest finalized checkpoint                                   |
| `beacon_unrealized_justified`  | `Checkpoint` | beacon | Unrealized justified checkpoint (beacon `Checkpoint`)         |
| `beacon_unrealized_finalized`  | `Checkpoint` | beacon | Unrealized finalized checkpoint (beacon `Checkpoint`)         |
| `beacon_fast_confirmed_root`   | `H256`       | beacon | The root the [Fast Confirmation Rule](beacon_stf.md#fast-confirmation-rule) last reported as confirmed; rewritten whenever a run reports a different root, and read once per process (`Store::fast_confirmation_restart_root`) for `get_restart_resilient_confirmed_root`. Absent until a run has confirmed anything |
| `validator_custody_count`      | `u64`        | beacon | Highest custody group count attached validators have required; only ever raised, absent until one has (see [Validator custody](beacon_wire.md#validator-custody)) |
| `custodied_group_count`        | `u64`        | beacon | Custody groups whose columns the last start held (its sampling size); written with `custody_since_slot`, just before the chain actor spawns. Both rows are absent in a directory written before them, which reads as no record |
| `custody_since_slot`           | `u64`        | beacon | First slot from which every column of `custodied_group_count` is held; `Status` reports it when later than the anchor |
| `p2p_metadata_seq_number`      | `u64`        | beacon | Highest p2p `MetaData` `seq_number` the node has served, written when the P2P actor starts and at every bump, before a peer can be told it, and never lowered; a restart serves one past this (staying at `u64::MAX`), and a start with no row `0`. A row that cannot be read or does not decode refuses the start and is left as it is (see [The MetaData sequence number](beacon_wire.md#the-metadata-sequence-number)). Absent until a beacon node of a build that writes it has started |
| `local_enr`                    | RLP `NodeRecord` | both | The ENR this node last served over discovery, written when the P2P actor starts, when a dial tick, a fork boundary's `eth2` republish, a sync committee subnet change's `syncnets` republish or a validator custody raise's `cgc` republish finds the served record's `seq` moved, and on a graceful shutdown; a restart starts its record from this one's address and above its `seq` (see [Peer discovery](discovery.md)). Absent until discovery has run |

Rows marked for one chain are never written on the other, so reaching one
through the wrong chain's accessor panics naming the key rather than reading a
zero. That is deliberate: a data directory holds one chain for its whole life.

`config` is a positional SSZ container, so a field added to it would leave
every row written before it undecodable. A `Config` key added since
`DB_VERSION` 7 therefore takes zero bytes there and gets a `config_*` row of its
own (`CONFIG_ROWS` in `store.rs`). An older directory just lacks the row: a
beacon resume reports the key as missing, adds the config file's value and
writes the row, instead of failing. An older build never reads the row. Every
`config*` row is written in one batch, at bootstrap and by `replace_config`.
A lean resume never rewrites `config`, so a lean directory that predates a row
goes on lacking it and runs on the field's zero-width default; each such key's
default must therefore be the value `Config::lean` holds, as
`GAS_LIMIT_SCHEDULE`'s empty schedule is.

#### One clock, three readings

`time` is the only clock either chain keeps, and it is a UNIX millisecond.
Milliseconds because the row has to be fine enough for the finest grid either
chain schedules on, which is lean's interval: with `INTERVALS_PER_SLOT`
intervals to a slot, most interval boundaries fall strictly between two whole
seconds, and a second-resolution row could not name them.

Everything coarser is derived from it, exactly and in one direction:

| Reading | Method | Used by |
| --- | --- | --- |
| Milliseconds past genesis | `Store::ms_since_genesis` | placing a moment within the current slot, against the beacon basis-point deadlines |
| Intervals past genesis | `Store::intervals_since_genesis` | lean's tick pipeline, its future-slot guards, its fork-choice fixtures and the Hive driver |
| Slot | `Store::current_slot` | both chains, including the beacon `get_slots_since_genesis` |

Nothing stores a derived reading, so none of them can fall out of step with
the row or with each other. The beacon specification keeps `Store.time_ms` in
milliseconds too (consensus-specs #5667), which `on_tick_ms` and
`on_tick_per_slot_ms` take as is; the seconds-taking `on_tick` the fixture
harness ticks with multiplies on the way in, and the harness divides on the way
out for the fixtures' `time` check, a whole-second reading.

Lean's `on_tick` writes the row only at interval boundaries, since the
boundary is what it has actually processed: it walks forward one interval at a
time running that interval's duty, and the leftover milliseconds up to the
tick's own timestamp carry no duty that has run. The one time it moves the
clock backwards is the deliberate rewind that replays a slot after a gap.

#### Format and shape tags

`db_version`, `chain` and `preset` are what `from_db_state` checks before it
decodes anything else, and the two tags are raw bytes rather than SSZ for that
reason: they have to be readable by a build that would decode the rest of the
directory into the wrong shape. `db_version` catches a layout change this build
knows about; `chain` catches lean rows being opened as beacon or the reverse;
`preset` catches a minimal-preset network reusing a mainnet directory, which
the other two cannot, since both presets write the same layout at the same
version while bounding every SSZ container differently. None of the three has a
migration path.

`DB_VERSION` (`crates/storage/src/store.rs`) is 7. It is bumped whenever a
table's key or value layout changes, and `from_db_state` refuses every other
value rather than migrating: a lean devnet resyncs in minutes, and a wrong
guess about an old layout corrupts silently.

| Version | Change |
| --- | --- |
| 2 | Added `anchor_slot`, which `from_db_state` requires |
| 3 | Widened `config` with the runtime keys a `config.yaml` supplies, so an older row decodes into the wrong fields |
| 4 | Added `PRESET_BASE` and `CONFIG_NAME` at the front of `config`'s encoding, with the same consequence |
| 5 | Added `BeaconUnrealizedJustifications`: an older directory has no row there for any block it already imported, which would read as "not computed yet" rather than "this directory predates the table" |
| 6 | Widened `config` with the gloas schedule, timing and churn keys |
| 7 | Moved `States` and `StateDiffs` from root keys to `slot ‖ root` keys (see [Key encoding](#key-encoding)), so `prune_finalized_states` can drop finalized states with a range delete; an older directory's rows are ones no lookup finds |

A `Metadata` row that an older directory simply lacks needs no bump, as long as
its absence reads as the right answer there. The `config_*` rows above, the
validator custody rows, `beacon_fast_confirmed_root`, `local_enr`,
`data_columns_pruned_below`, `block_history_pruned_below`, the
[Beacon API indexes](#beacon-api-indexes) and the
[light client data](#light-client-data) were all added that way. The
`ExecutionPayloadEnvelopes` and `BlockTimeliness` tables were added without a
bump too.

`config` and `chain` are the odd ones out among the mutable rows: written at
bootstrap (`init_store` for lean, `init_beacon_anchor` for beacon) and not mutated as
the chain progresses. `chain` is never rewritten (it has a getter,
`Store::chain`, and no setter). `config` (with its `config_*` rows) is
rewritten in one place, `Store::replace_config`, by a beacon resume whose
config file changed values the directory does not contradict (see below) or
whose directory predates a `config_*` row, and that method panics unless
its `Store` holds the only handle to the cached copy. Because neither changes
once a `Store` is shared, the `Store` keeps a copy of each in memory, and
reads of them never reach the backend. Every other `Metadata` key is mutated
in place as the chain progresses.

`config` used to double as the DB's fingerprint on its own, with
`from_db_state` refusing to resume a data directory belonging to another
network. `from_db_state` no longer judges the network or the chain (see
[Startup and Restore](#startup-and-restore)): it reads `config` and `chain`
back and hands both to the caller, which compares `config`'s `genesis_time`
and slot duration (and `genesis_validators_root`, computed off the anchored
state itself rather than stored in `Metadata`) against the network it was
configured for, and `chain` against the sub-command it is running. A beacon
resume goes further, comparing every chain value in `config` (the slot time,
`PRESET_BASE`, the churn limits, ...) against the `config.yaml` it was started
with, in `first_config_difference`. `CONFIG_NAME` is exempt: a label with no
consensus effect, so a changed one is only warned about.

The fork schedule and `BLOB_SCHEDULE` are compared against what the directory
holds instead, because scheduling a fork is an edit to exactly those values,
made after every existing node initialized its directory. A fork's version or
epoch may change as long as both the stored and the new epoch lie past the
latest epoch the directory has processed: the highest `LiveChain` slot, or the
finalized state's slot when that is later (a checkpoint-sync anchor advanced
through empty slots). So a fork that was unset and is now scheduled ahead of
the chain resumes, while one moved onto or off a processed epoch is refused.
A resume that passes then writes the config file over `config` with
`Store::replace_config`: the node runs on the stored config, so keeping the
old one would leave it on the old schedule. From then on the file's values,
`CONFIG_NAME` included, are the ones the node reports.

A beacon directory **shares** `head`, `latest_justified` and `latest_finalized`
rather than keeping parallel ones. `init_beacon_anchor` seeds all three from one
trusted anchor, exactly as `init_store` seeds them on a lean directory, so
`update_checkpoints` is a single writer for both chains instead of growing an
absent-key branch per chain. The specification gives a trusted anchor's
finality the same starting value as its justification, rather than one actually
reached through the FFG rules, which is why both start equal.

The two chains denominate a checkpoint differently, and the stored form is
lean's: a beacon epoch is written as its own start slot. That is what makes the
conversion exact in both directions, through
`Store::beacon_checkpoint_as_stored` on the way in and
`Store::beacon_finalized_checkpoint` on the way out, and it is what lets the
shared finalization-advance comparison read a beacon checkpoint with no second
rule for it.

Note what is *not* in the table. There is no stored beacon head row:
`beacon_head()` derives its pair from `head` plus the head block's own entry,
because a second row denominated in `slot ‖ root` would be a value that could
drift from the first.

`init_beacon_anchor` writes the two beacon-only keys plus `db_version`, `chain`,
`preset`, `config` and its `config_*` rows, `time`, `head`, `anchor_slot`,
`latest_justified` and `latest_finalized` in one atomic batch, together with
the anchor block and state (see [Startup and Restore](#startup-and-restore)).

`anchor_slot` is the odd one among these: every other row is either a format
tag or something a later writer moves, while this one is written once at
bootstrap and never again, like `config` and `chain`. It has to be persisted
rather than derived because it is the store's only record of where its chain
starts. `latest_finalized` is seeded to the anchor as well, but climbs away
from it at the first finalization, so after that nothing else on disk can
answer the question. Both bootstrap paths take it from the anchor block's own
slot — `anchor_state.latest_block_header.slot` on lean, `anchor_state.slot()`
on beacon — rather than from the anchor checkpoint, whose beacon form is
epoch-denominated and would name the epoch's start slot instead. `from_db_state`
reads it back into a `Store` field, so `Store::anchor_slot()` costs no backend
round trip. The `Status` message's `earliest_available_slot` and the
`data_column_sidecars_by_range/1` floor both start from that value, which is
what keeps a refusal from contradicting an advertisement, and both move past it
once [block history pruning](#block-history-pruning) does. A directory's finalized state root, whichever chain it
holds, is read through `Store::finalized_state_root`. That needs no
chain-specific branch: both chains keep their finalized checkpoint in
`latest_finalized`, and the epoch-to-slot conversion above touches only the
slot, never the root. It treats a zero root as `Error::UnanchoredDirectory`
rather than a valid answer, since both `init_store` and `init_beacon_anchor` always
anchor at a real block root, so a zero root means the directory was built some
other way or its metadata was corrupted at rest.

Note that this is *not* the SSZ `StateConfig` carried inside `State`. That one is
merkleized into the state root, so its layout is fixed by the spec and holds only
`genesis_time`; the runtime `Config` adds the slot duration and the beacon fork
schedule, which the node needs to schedule duties but which never enter a state
root.

#### Beacon API indexes

The Beacon API keeps its own indexes as additive `Metadata` rows, every key
under `beacon_api/v1/` (`crates/storage/src/beacon_api_index.rs`). Additive
keys rather than new tables: `DB_VERSION` stays 7, an older build opens the
directory and never reads them, and no existing row changes.

| Key | Value | Written |
|---|---|---|
| `beacon_api/v1/block/<root>` | `BlockSummary`: slot, proposer, parent, declared state root, body root, fork, signature (209 bytes) | in `insert_signed_block`'s own batch |
| `beacon_api/v1/slot/<slot be>/<root>` | empty: every admitted block at a slot, any branch | same batch |
| `beacon_api/v1/parent/<parent>/<slot be>/<root>` | empty: every admitted child of a block | same batch |
| `beacon_api/v1/state/<state root>` | `StateLocation`: the block whose stored state it is (or is advanced from), the state's slot, block post-state or advanced | in the state writer's batch for that state; visible before the commit from an in-memory map |
| `beacon_api/v1/execution/<root>` | `ExecutionVerdict`: not validated, valid, invalid | when the optimistic set or the gloas verdict map records one, and on validation, carried to the ancestors the validated payload builds on; a `VALID` or `INVALID` is never downgraded to not validated |
| `beacon_api/v1/execution_promotion_cursor` | the root an unfinished `valid` promotion resumes from (32 bytes); absent when none is unfinished | with the `valid` rows of the promotion that stopped, in one batch |
| `beacon_api/v1/pending_proposer/<slot be><proposer be>` | the roots of the blocks parked before import for that slot and proposer, at most two (32 or 64 bytes); empty when an earlier row did not read, which reads as unknown | in `insert_pending_block`'s own batch, for a block at or above the finalized slot; range-deleted below it once finality moves |
| `beacon_api/v1/pending_proposer_tracked` | `1` when the directory was created with the `pending_proposer` rows; otherwise the slot (8 bytes, big-endian) through which blocks an older build parked may have none | with the first metadata of a new beacon directory; at the first resume of a directory an older build wrote |
| `beacon_api/v1/index_state` | revision, completeness, the backfill cursor, rows indexed | by the backfill |
| `beacon_api/v1/rewards/block/<root>` | the proposer and what each kind of operation earned it (40 bytes) | when the Beacon API first computes a canonical block's rewards |
| `beacon_api/v1/lc/…` | light client data | see [Light client data](#light-client-data) |

The state-root row is keyed by the state's **canonical** root
(`BeaconState::compute_state_root`), never by the stored representation's
plain merkle root, which differs whenever import cached the root in the
state's `latest_block_header`. An advanced checkpoint anchor gets its own root,
not its block's declared one. The rows about a block (all but the light client
ones) are deleted with it by [block history pruning](#block-history-pruning).
A row says where a state was stored, not that
it still is: a reader rebuilding it must still find the block's state, which
finalized-state pruning may have deleted (a `404`).

A directory written before the indexes is indexed by
`Store::backfill_beacon_api_index`, which the RPC server drives from a
background task, `BACKFILL_BATCH` block rows at a time, never from a request.
The cursor commits with the rows it covers, so a restart resumes rather than
repeats. A block row is indexed only when the block is known to have been
admitted: a `LiveChain` entry, a canonical `BlockRoots` row, or a stored
state. A stored parent row is not enough: a block parked for its custody
columns on a known parent has one and was never imported. Left out, then, is
every parked block, and also a block on a branch that lost whose `LiveChain`
entry and state finality pruned before the index existed; a block imported
since is indexed by its import's own batch. A reader of a block summary falls back to
decoding the block row when the summary is missing and the block passes that
same test (`Store::has_admitted_block`), so an unindexed block is
never reported absent and a parked one is never served. That test also refuses
a block an `INVALID` verdict took out of fork choice, whatever rows it left
([beacon_engine.md](./beacon_engine.md#what-an-evicted-block-leaves-behind)). `Store::block_entry` and
`Store::block_slot_and_state_root`, which fork choice and block import read,
never use the summary: they decode the block row, so a summary row that
disagrees with its block cannot reach consensus. Only the head's own fields
are kept in memory against its root by `Store::beacon_head`, read from that
same block row.

An older build writing into an indexed directory leaves its blocks without
summaries while the index still reads complete.
`Store::reconcile_beacon_api_index`, run once before the Beacon API serves,
checks that the head, the justified and finalized checkpoints' blocks and
every `LiveChain` block have their summaries (an older build's run moves the
head onto, or leaves in `LiveChain`, every block it imports), and sends the
backfill over the whole directory again when one does not. Until it finishes,
`/eth/v1/beacon/headers` answers `503`.

A `VALID` verdict reaches ancestors the chain actor's own walk no longer
covers. That walk follows the optimistic set and `LiveChain`, which finality
prunes, so `Store::promote_durable_ancestors` carries it on through the
stored blocks: a pre-gloas payload's parent block, a gloas payload's ancestor
whose payload hash its bid names, turning each `not validated` record into
`valid` until it meets one that is not `not validated`. One walk promotes at
most 8192 ancestors. A walk that stops there with more to promote writes its
`valid` rows and `beacon_api/v1/execution_promotion_cursor` in one batch (as
does a walk stopped by a read that fails, so a later one retries it), so
a `valid` prefix is never left in front of a `not validated` suffix that
later walks, which stop at the first `valid` record, would never reach; each
later promotion resumes from the cursor first, and the chain actor keeps
calling it while the cursor is present (`Store::durable_verdicts_may_lag`).
There is one cursor: a second walk stopping at the bound while it is taken
leaves its remaining ancestors `not validated`, read as optimistic. A cursor
row that does not read is kept as it is, never deleted or rewritten, since
the promotion it records is unknown: walks meanwhile write their `valid` rows
without it (it counts as the one unfinished promotion), the gate stays open,
and the promotion resumes once the row reads again. An
`invalid` record is read before the slot rule, so an invalidated block above
finality is never reported validated.

#### Light client data

`crates/storage/src/light_client.rs`, additive `Metadata` rows under
`beacon_api/v1/lc/`, written by the chain actor's collector
(`crates/blockchain/src/light_client.rs`). They have a revision of their own
(`LIGHT_CLIENT_INDEX_REVISION`), so changing their encoding rebuilds them and
nothing else.

| Key | Value | Kept |
|---|---|---|
| `bootstrap/<root>` | fork, slot, `LightClientBootstrap` SSZ (about 25 KiB) | for the last block before each epoch; once finality passes it, only if it is that epoch's finalized checkpoint block, and then for good |
| `best/<period be>` | provenance, `LightClientUpdate` SSZ | one per sync committee period, for good |
| `candidate/<period be>/<signature root>` | the same | every update that beat all those before it in its period, while a reorg can still make it the best |
| `latest_finality`, `latest_optimistic` | provenance, the update's SSZ | one each |
| `unfinalized/<slot be>/<root>` | empty: a bootstrap finality has not judged | until it has |
| `collected`, `collected_from` | the last head collected; the slot every canonical block since which was collected as it came | one each |
| `index_state` | as the other index's: revision, completeness, cursor, count | one |

The provenance is the update's fork, the signature block's, attested and
finalized roots and slots, and everything its ranking compares, so a kept
update is checked against the canonical chain, or against a candidate, without
decoding it. An update is canonical when its signature block is.

After each head computation the collector walks from the last head it collected
to the current one, takes what the newly canonical blocks give, drops what a
reorg displaced however it ranked, and commits all of it in one batch. The
candidates of a period rank in slot order, so the best one a reorg leaves is the
last one left. The latest updates are then swapped in memory as a pair and only
after that announced on the event stream. Finality settles the candidates whose
signature slot it covers: all but the last of them are dropped, and a period
wholly before the finalized one keeps none.

A directory written before these rows, or by a build without them since, is
filled in by a background task of the RPC server
(`ethlambda_blockchain::light_client::backfill`), 32 blocks at a time from the
oldest one whose parent's state can still be held, with its cursor in
`index_state`. Data of periods whose states are gone is not recoverable, so
the rows are only deleted together when they are of another revision. A row
that does not decode is deleted alone (`index_state` is restarted at the
current revision instead) and collected again while its states are held, and a
read that fails changes nothing and is tried again. A restart too far behind
the head to go on from the last head collected restarts `index_state` and
clears `collected_from`, so the backfill waits for the collector's first head
and then covers the gap; it never stops for good, since the collector can hand
it more at any time.

The collector and the backfill change these rows only through
`Store::light_client_writer`, which gives the right to write them to one
thread at a time. `crates/blockchain/tests/light_client_collection.rs` runs the
official `light_client/data_collection` vectors (reorgs across forks and sync
committee periods, checked against what a full node serves after every head)
through the same collector. The release ships them for the minimal preset only,
so they run under `make test-beacon-minimal`.

On resume, every pre-gloas block at or above the finalized block (the
finalized block included) whose record is still `not validated` goes back
into the in-memory optimistic set, so a block imported on `SYNCING` stays
optimistic across a restart, to fork choice and to the Beacon API alike,
until a `VALID` verdict clears it.

The `pending_proposer` rows are what lets the publish endpoints'
`consensus_and_equivocation` check see a competing block parked before import
(no `LiveChain` entry) after a restart: on resume, the rows at or above the
finalized slot refill the in-memory index (8192 keys at most). A key that
bound drops or turns away, a row that does not read, or a scan that fails
marks the index incomplete through that slot (every slot, for a failed scan),
and the check then answers `503` for a slot it cannot vouch for rather than
"no competitor", until finality passes it.

A directory an older build wrote has no `pending_proposer_tracked` row, and
the blocks that build parked have no `pending_proposer` row. Their slots are
not known without scanning every block, so the first resume marks the index
incomplete through the head's slot plus one and records that slot in the
tracking row, which every later resume marks again while finality is at or
below it. A proposal above that slot is never held back. A block the older
build parked above it (a block far ahead of the head, during a sync) is not
covered.

### LiveChain

`slot ‖ root → parent_root`. A pure **index** for fork choice: it lets
`get_live_chain()` build the `root → (slot, parent_root)` block tree without
deserializing a single block. It contains the finalized anchor plus all
non-finalized blocks, and is pruned as finalization advances (the finalized
block itself is kept) on both chains.

The pruning horizon differs by chain because the two store their finalized
checkpoint's slot differently. Lean's is always a real block's own slot, so
`update_checkpoints` prunes to it directly. A beacon checkpoint's stored slot
is its epoch's *start* slot (`Store::beacon_checkpoint_as_stored`), which can
name a slot nobody ever built a block for; pruning to it directly would
delete the finalized block's own row whenever that start slot was skipped,
since the block then sits strictly below it, and every fork-choice walk that
asks for the ancestor at that start slot (`get_checkpoint_block`) would fall
through the gap into a hard `SpecAssert` instead of finding it. So the beacon
arm looks up the finalized root's own slot (from `BlockHeaders`, which always
holds the finalized block) and prunes to that instead: lower than or equal to the epoch
start slot, and always a slot some row actually occupies.

Beacon gossip's finalized-ancestry rule (blocks, columns, and votes whose
state's `block_roots` no longer reach the finalized block) asks about one
block at a time, so it walks the table by point reads instead of building
the whole tree (`Store::live_chain_ancestor`). The key starts with the slot,
so each hop first reads the block's slot (off its Beacon API summary, or its
`BlockHeaders` row for a block parked before import), then the row. A parent
link that does not go down in slot, or a row that does not decode, ends the
walk as untrustworthy rather than looping. Settled answers are cached in
memory per finalized checkpoint and block root
(`Store::settled_finalized_ancestry`, 4,096 entries), and every delete or
standalone rewrite of a `LiveChain` row forgets them.

Presence in `LiveChain` is what makes a block _visible to fork choice_:
`insert_pending_block` deliberately writes a block's header/body/proof
**without** a `LiveChain` entry, persisting the heavy proof data (~3 KB+)
while the block waits for its parent. When the block is later processed,
`insert_signed_block` overwrites the same keys (idempotent) and adds the
`LiveChain` entry.

### DataColumns

`slot ‖ root ‖ column_index → DataColumnSidecar` (SSZ-encoded). Beacon only:
this is where a fulu data-availability-sampling follower keeps the column
sidecars its own node id assigned it custody of, so it can verify a block's
availability and answer `data_column_sidecars_by_{root,range}/1` for peers;
see [beacon_wire.md](./beacon_wire.md#data-column-sidecars) for the wire side
and how a node's custody set is selected.

Keyed slot-first, ahead of the root, for the same reason `BlockProof` is: a
by-range answer looks up each slot's canonical block and that block's rows
instead of scanning the table, and the pruner drops every slot below its cutoff
with one range delete.
Every writer and reader already has the slot in hand — an arriving sidecar
carries `signed_block_header.message.slot`, and the availability check and the
held-block release path both start from the block itself — so the slot prefix
costs nothing to supply.

Sidecars are written on arrival, once the p2p layer has verified one (gossip
validation for a sidecar gossip accepted, the chain checks in
`beacon::gossip::column::chain_checks` for any other), rather than at block
import. This node's own fulu proposal's custody columns skip the p2p checks:
the Beacon API verified them before publishing (`data_columns::verified_sidecars`). That ordering is what lets the availability
gate read a block's columns before the block itself is allowed to import (a
column has to exist first for the gate to find it), and what lets a restart
keep every sidecar this node already paid a KZG batch to verify rather than
re-fetching and re-verifying them. The same property is what lets block import
(and a gloas envelope's import) treat a present column as verified: the availability
gate checks presence only and hands fork choice `DataAvailability::ColumnsVerified`,
so the stored sidecars are not decoded and their KZG proofs are not checked a second
time. A row damaged on disk after it was written therefore does not stop an import;
it surfaces when a by-root or by-range answer reads it, since the codec checks every row
before it goes out and ends the answer there with a `SERVER_ERROR` chunk, as it does on a
read error (see below). One consequence: a sidecar is stored for
any block whose header, parent and proposer check out, whether or not that
block ever actually imports — an equivocation or an orphaned fork's sidecars
land here too, since gossip only requires a known, unfinalized parent, not a
canonical one. `canonical_data_column_sidecars` (the by-range handler's source)
compensates by restricting each slot's answer to that slot's canonical root
via `BlockRoots`, so a losing sibling's columns are stored but never served.

Values live in blob files (RocksDB BlobDB), like the states': a supernode
writes every column of every block, and inline those sidecars would be
rewritten by every compaction of their level. A directory written before
opens unchanged; RocksDB moves the old values out as compaction rewrites them,
so no `DB_VERSION` bump. The trade is that a RocksDB iterator resolves a blob
value when it lands on its entry (the C API rust-rocksdb wraps offers no way
to defer that), so a prefix scan over a block's rows reads its sidecars even
when only the keys are wanted. Two things keep that off the hot paths:

- **The chain actor keeps every block's stored columns as a `u128` mask**
  (`beacon_reconstruction::ColumnMasks`, bit `i` for column `i`), loaded from
  the keys the first time it looks at a block and updated as it writes, since
  it is the only writer of this table.
  Duplicate checks, the custody completeness check and the reconstruction
  threshold read the mask, not the table. A mask is only ever made from a
  complete key scan (`data_column_indices_for_strict`): a scan that fails
  partway keeps no entry, and the next look reads again. New columns are
  written in one `WriteBatch` per delivery (`Store::put_data_columns`), never
  below the retention prune's floor. Because presence is read from the mask,
  a test that writes columns straight into the store after the actor has
  looked at the block must call the test-only `column_masks.forget` for it,
  or the actor goes on answering from the mask it loaded before the write.
- **The two request handlers plan, then read by key.** `canonical_data_column_sidecars`
  and `data_column_sidecars_of` decide which `(slot, root, column)` keys answer
  a request without touching a row (a range reads its `BlockRoots` rows through
  one `StorageBackend::begin_snapshot_read` view, a RocksDB snapshot, so a
  reorg mid-plan cannot mix two branches); the
  codec then reads the rows with point lookups, in batches of at most 16 rows
  on the blocking pool, and writes the stored bytes as they are, never
  re-encoded (`StoredDataColumns::next_checked_batch`). Each batch reads under
  one of 8 permits shared by every answer to every peer
  (`MAX_STORED_COLUMN_READERS`), given back before its chunks are written, so
  a slow peer holds none and at most 8 blocking threads read columns at once.
  Each row is decoded
  there only to check it names the slot, block root and column it is keyed
  under; a row that does not, fails to read, or is larger than one chunk
  carries ends the answer: the rows before it go out, then a `SERVER_ERROR`
  chunk. A column this node does not hold is a miss and is left
  out. The answer is never in memory whole, where a supernode's full range
  answer (`MAX_REQUEST_DATA_COLUMN_SIDECARS`, 16,384 sidecars) used to be
  read, decoded and held on the p2p actor.

**Pruning.** At every finality check (after every tick and import, like the
finalized states), the chain actor drops every sidecar of a slot below the
retention cutoff: the first slot of epoch
`current_epoch - MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS`, the window
peers MUST serve, read from the network's config (4096 epochs on mainnet, about
18 days), and never past the finalized block's own slot (which is below the
finalized checkpoint's epoch start when the boundary slots were skipped; with
no readable slot for it, nothing is pruned). The same config value bounds the
availability gate (`da_check_required_for_slot`), so the node never insists on
a column it would itself have pruned. `Store::prune_data_columns_before` does
it with one range delete over the slot-major key and records the cutoff in the
`Metadata` row `data_columns_pruned_below`, in the same batch; a call with an
unchanged cutoff is one metadata read. That floor is part of what
`DataColumnSidecarsByRange` refuses below with `RESOURCE_UNAVAILABLE`, beside
the anchor and the custody record, so a node never serves a range it pruned.
`Status` advertises it as `earliest_available_slot` only while it falls inside
the retention window; pruning only drops columns that have left the window, so
once the window is whole `Status` names the earliest block instead. The chain
actor (`store_checked_columns`) drops a checked sidecar below the floor rather
than write it, since
finality can move it between the p2p checks and the write, and a row below it
would escape every later prune, which starts at the floor. The row is
additive: an older directory has none, and nothing was pruned there, so no
`DB_VERSION` bump.

Size: the window times the columns custodied. At the blob cap this is roughly
360 KB per slot for the 8 columns a default node samples, and sixteen times
that for a supernode's 128; `lean_table_bytes{table="data_columns"}` (see
[metrics.md](./metrics.md)) shows it, blob files included.

### ExecutionPayloadEnvelopes and BlockTimeliness

Gloas only. A row in `ExecutionPayloadEnvelopes` exists for an envelope that
passed verification, keyed by the slot of the block it fulfills (the envelope
has no slot of its own) so a by-range handler can scan a slot window. The
table is the durable form of the store's `verified_payloads` set. Losing that
set on restart would silently drop every full payload branch from fork choice.
`BlockTimeliness` is the durable form of the gloas part of `block_timeliness`.
Pre-gloas blocks write no row, since nothing reads their timeliness after a
restart.

`Store::from_db_state` reloads both for every `LiveChain` block at or above the
finalized block's slot, and reseeds the in-memory payload-committee vote
vectors empty for each gloas block in that window. The votes themselves are not
persisted: the next block's payload attestations refill them. Rows outside the
window are not read here, and are pruned with their blocks.

The execution client's verdict on each reloaded payload is in-memory scratch
too, so the chain actor seeds one at startup: `SYNCING` when an execution
client is configured, so its first `forkchoiceUpdated` `VALID` for the head
promotes them, and `VALID` without one, as the follower trusts every envelope it
applies then. A payload whose persisted record says `invalid` is seeded
`INVALID` either way, so no later `VALID` answer promotes it, and one whose
record cannot be read is seeded `SYNCING` either way, in the scratch alone:
its record is left as it is, so a later restart reads it the same way. A
verified payload above finality recorded `invalid` is one whose condemnation
a crash cut short, so startup finishes it: its envelope row is deleted and
the blocks built on its payload leave `LiveChain`, as they would have. A
payload whose condemnation finished before the restart has no envelope row
left to reload, so startup also reads the persisted record of every gloas
block in `LiveChain`, and one recorded `invalid` is seeded `INVALID` in the
scratch alone: envelope admission reads the scratch, so without it a copy of
the refused envelope would be verified again. The head node's payload status (`Store::head_payload_status`) is
likewise not stored; it is unknown until the first head computation after a
restart, and the envelope by-range server withholds the head's envelope until it
is known.

### Block history pruning

Beacon only, and on unless the node runs with `--history archive` (see
[cli.md](./cli.md)). Once an epoch the chain actor
(`crates/blockchain/src/block_history.rs`) deletes the beacon blocks and
execution payload envelopes below `Config::block_history_cutoff`: the first slot
of epoch `current_epoch - compute_min_epochs_for_block_requests()`, by the wall
clock. The specification computes that window from the config, with other
arithmetic from gloas on: 33,024 epochs on mainnet before the fork (about 147
days) and 14,299 from it (about 64). On a network whose column window
(`MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS`) is the longer one, as in the
minimal preset's config, blocks are kept for that instead, since a by-range
column answer is planned off the canonical index.

`Store::prune_block_history_before` does the deleting:

- **What goes.** Every block of a pruned slot, canonical (named by `BlockRoots`)
  or on a branch that lost (named by the Beacon API's `slot` index), with its
  envelope, timeliness, canonical index row and Beacon API rows: summary, slot,
  parent, post-state location, execution verdict and rewards.
- **What stays.** Genesis (slot 0); every block at or above
  `states_pruned_below`, whatever the cutoff, which covers the finalized block,
  all after it, and the block of every state still stored; and the light client
  rows, which are whole by themselves and kept for good. A block parked before
  import that was never admitted is in neither index, so it stays too.
- **The floor.** `block_history_pruned_below` commits in the same batch as the
  deletes, so a crash never leaves it wrong and the next run goes on from it.
  `Store::earliest_servable_block_slot` reads it: the `BeaconBlocksByRange` and
  `ExecutionPayloadEnvelopesByRange` answers refuse a window starting below
  with `RESOURCE_UNAVAILABLE`, and `Status` advertises the same slot once the
  column window is whole. It may name an empty slot.
- **How fast.** The work runs on the blocking pool, in batches of 256 slots and
  at most 4,096 slots an epoch. Normally that is the 32 slots that just left
  the window. A backlog (the first run over an old directory, or mainnet's
  gloas fork, which makes about 83 days prunable at once) is worked off over
  many epochs: those 83 days take about 146 of them, some 16 hours.
- **When it waits.** Nothing is pruned while the Beacon API index is being
  backfilled over a directory written before it existed: a losing block it
  does not name yet would be passed over for good.

RocksDB gives the space back as compaction reaches the deleted rows, not at
once.

### Block history backfill

`Store::insert_block_history` writes the blocks a
[backfill](./beacon_wire.md#block-backfill) fetched from below the oldest one
held, with their envelopes, in one batch: `BlockHeaders`, `BlockRoots`,
`ExecutionPayloadEnvelopes` and the Beacon API's summary, slot and parent rows.
Those last two kinds of row are what marks any finalized block as admitted, so
`Store::get_admitted_block` serves the new ones without a case of their own.
They get no `LiveChain` row and no state: fork choice never sees them.

Where the backfill stands has no row either. `Store::oldest_linked_block` walks
parent by parent from the finalized block to the last one held, once per start,
at one small read per block. It is not simply the lowest row of `BlockRoots`: a
directory given a new checkpoint after a long stop also holds the chain from
before the stop, with a gap in between, which a backfill then closes.

A prune and a backfill write are serialized, and a write that reaches below
`block_history_pruned_below` is dropped, since no later prune looks there.

### PendingDataColumns

Same key and same encoding as `DataColumns`, holding sidecars that have **not
been verified yet**. A sidecar lands here when its block's parent has no
post-state for the chain checks to check the proposer against: the parent may
still be in flight, or it may be a block the availability gate is itself
holding. The specification's gossip rule for that case is `[IGNORE]` with an
explicit licence to come back to it, so the sidecar is parked rather than
dropped, and sent back through the chain checks when the parent gains a
post-state.

Two tables rather than one, and that is the whole point of this one. A parked
sidecar has not passed every check: its proposer signature against its
parent's state, the expected proposer and the finalized ancestry wait for the
parent's post-state, so a replay pays for them once. What needs no parent
state is settled before a sidecar takes a row. A fulu sidecar's inclusion
proof and KZG cell proofs read nothing but the sidecar, so both are verified
before it is parked: a row is kept per `(slot, block_root, index)`, and an
altered copy (a cell, a proof or a commitment changed) is refused rather than
left to hold the key against the authentic one. A gloas sidecar, whose
commitments are in its block's bid, is parked without them, its proofs
checked when it is sent back. `data_column_indices_for`
reads `DataColumns` and nothing else, and that read is what the data
availability gate believes; an unverified row there would let a peer satisfy
the gate with a column nothing ever judged. A row moves from here to
`DataColumns` only by passing every check when it is sent back.

A key holds one copy (`crates/blockchain/src/beacon_columns.rs`). Fulu copies
that pass the proofs differ only in their header signature
(`CopyIdentity::Signature`), and the p2p layer says whether a recent state
verified it (`HeaderSignature`). A verified copy replaces an unchecked one under
the same key, and a verified one held is never replaced. A second unchecked copy
that differs does not replace the held one, since neither can be told forged
here, but marks the key contested: when the held copy is replayed, its column
is asked for again by root, so a forged copy keeps the authentic one out for no
longer than that replay. A gloas copy carries no signature and is parked before
its proofs are checked, so any cell or proof of it can differ; copies are told
apart by their hash tree root instead (`CopyIdentity::Content`), and a second,
different one marks the key contested the same way.

A gloas sidecar's slot is not vouched for either, and a root is parked at one
slot. Once the block is stored, held or not, its own slot is the only one taken,
and sidecars parked under another are dropped, rows included. Before that the
first slot to arrive keeps the root, and the columns that came under another are
remembered (`ColumnParking::turned_away`): those not parked at the block's own
slot when it imports are asked for by root in the same request as the contested
keys. A forged slot therefore costs the honest columns that lost to it one
request, never their place.

The chain actor keeps one key per parked row in memory
(`sidecars_awaiting_parent`, keyed by the parent root it waits on) and the
bytes here, because a sidecar carries a cell per blob and the queue's size is
chosen by whichever peer is gossiping.

No count caps that queue. The finality sweep that evicts held blocks also
deletes the rows of parked sidecars at or below the finalized slot, and that is
the only thing reclaiming them, so it bounds how *long* a row lives. How fast
rows arrive is bounded per slot instead: a slot keeps sidecars for at most
`MAX_PARKED_ROOTS_PER_SLOT` (4) distinct block roots, roots of blocks the chain
actor already holds exempt. Made-up roots can fill a slot ahead of an honest
block this node does not hold yet; that block's sidecars are then dropped
rather than parked, and its columns fetched by root once the block is held.
That includes columns range sync fetched ahead of their block; the by-root
fetch for a held block is exempt.
The chain checks do not require a sidecar's
`parent_root` to name a block this node knows. Every parked fulu sidecar has
had its header's signature checked against a recent state (the head's, else
the finalized checkpoint's) before it gets this far, when one is cached *and*
the header's `proposer_index` names a validator in it. A gossiped sidecar
whose header that check cannot judge is ignored rather than parked, since
anyone can send one. A fetched one is still parked: with no cached state, or
a proposer index that names none (`u64::MAX`, say), the checks skip that step
and a made-up header from a peer this node asked still reaches here. A gloas
sidecar carries no signature at all. The per-slot bound is what limits both: a fulu sidecar
counts by its own header's root, so inventing parents does not get past it.
Watch `lean_sidecars_awaiting_parent`: unlike `DataColumns` these rows were
written on a peer's say-so.

That in-memory map is also the *only* index into this table, and it does not
survive a restart, so `start_actor` clears the table outright before building
an empty one. Nothing is lost: a parked sidecar had passed no check worth
preserving, and the block it belongs to asks for its columns again. Without
that, every crash would leave every row it had parked unreadable, kept until
the directory was deleted.

### BeaconUnrealizedJustifications

`root → (slot, Checkpoint)`, **beacon only**. Persists the beacon fork
choice's per-block unrealized justified checkpoint — consensus-specs'
`store.unrealized_justifications[block_root]` — which used to live only in
`BeaconScratch::unrealized_justifications`, an in-memory `HashMap` with no
backing table. A restart emptied that map with nothing to refill it: once a
pre-restart block was a leaf from an epoch older than the store's clock,
`get_voting_source` (and, through it, `filter_block_tree`/`get_head`) hit a
hard `SpecAssert("block_root in store.unrealized_justifications")` on every
tick, freezing the head. This table is what makes the value survive a
restart; `Store::unrealized_justification`/`Store::set_unrealized_justification`
keep the in-memory map too, as a write-through cache in front of it, since
`get_voting_source` reads this for every block from a prior epoch and a cache
hit costs no backend round trip.

Keyed by root alone rather than `slot ‖ root`, unlike `LiveChain`/`BlockProof`:
see [Key encoding](#key-encoding) above for why. The slot travels in the value
instead, written alongside the checkpoint by `Store::set_unrealized_justification`.

Two writers: the anchor, at bootstrap (`init_beacon_anchor`, in the batch that
writes the rest of it), and `compute_pulled_up_tip`, called from `on_block` for
every newly imported block. The second calls `Store::set_unrealized_justification`
after the block's own `insert_signed_block`/`insert_state` have already run — it
needs the block's post-state, which does not exist until those have — so that
write is not in the same atomic batch as the block's import. A crash between
the two leaves that one block without an unrealized-justification entry;
`has_state` then skips re-importing it on resume, so nothing ever fills the
row in afterward either. `get_voting_source` no longer treats that miss as
fatal: it falls back to `store.beacon_justified_checkpoint()` and logs at
`debug` rather than raising. That is safe because the fallback only affects whether the block
counts as viable in `filter_block_tree` (`voting_source.epoch ==
store.justified.epoch` is always true for it), never how much weight it
casts once it does. `is_ffg_competitive` still raises on a miss: nothing in
production calls it.

Pruned on finalization, on the same horizon `LiveChain` is (the finalized
block's own slot, read from `BlockHeaders` via `block_entry`, not the stored
checkpoint's epoch-start slot — see [LiveChain](#livechain) above for why):
`Store::prune_unrealized_justifications` deletes every entry below that slot
and evicts the same roots from the in-memory cache, keeping the finalized
block's own entry. That entry has to survive: after a restart with nothing
yet imported past the anchor, the anchor itself is the only leaf `get_head`
has to work with.

## State Storage: Snapshots + Diffs

Storing a full `State` per block would be wasteful: most fields never change
or change predictably. Instead, `insert_state` writes:

1. **Always** a `StateDiff` keyed by the block's slot and root, linked to its parent via
   `base_root` (the block's `parent_root`).
2. **Only at anchors** a full snapshot into `States`. A block is an anchor
   when it crosses a `SNAPSHOT_ANCHOR_INTERVAL` slot boundary relative
   to its parent (~68 minutes at 4-second slots). This bounds any
   reconstruction walk to at most `SNAPSHOT_ANCHOR_INTERVAL` diff applications.

The one exception is the first child of a state that is past its own block, as an
anchor advanced over empty slots is: it is a full snapshot with no diff. Its
history grew from that block's slot, and a diff would measure it from the
advanced state's.

This is the lean arm. A beacon state is also a diff or, at an anchor, a
snapshot, but the diff is a byte delta (`beacon_state_delta`) taken against the
**nearest snapshot on its branch**, not against its parent, and its frame names
that snapshot as `base_root`. Reading a beacon state is therefore one snapshot
plus exactly one delta, however far into the interval the state sits; the cost
is that a delta carries every change since its snapshot, so it grows across
the interval. The reader follows each frame's `base_root` and does not assume
one hop, so a directory whose diffs were written parent-linked by an earlier
build still reads correctly (no `DB_VERSION` bump was needed), and a diff after
a restart or on a fork finds its snapshot by walking `StateDiffs` frames until
a root with no diff row.

What a frame says is not trusted, since a row can be corrupt at rest. One too
short for its header, a base not earlier than the block it is the base of, more
deltas in a row than an interval has slots (which no build's writer leaves), and
a target length past 1 GiB (`MAX_STATE_LEN`) are each `Error::CorruptState`,
before anything is allocated for the state. The writer, which walks the same
frames to find its base, writes the state as a snapshot instead when its parent's
frames or block row are corrupt, or lead to a block with no `States` row.

A `StateDiff` stores only what cannot be recovered elsewhere: the target slot,
justified/finalized checkpoints, and the justification fields
(`justified_slots`, `justifications_roots`, `justifications_validators`,
stored in full — they are bounded by the non-finalized window, so they stay
small under healthy finality). The rest is deliberately omitted:

| Omitted field             | Recovered from                                                                                                                                                |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `config`, `validators`    | The snapshot (they never change)                                                                                                                              |
| `latest_block_header`     | The `BlockHeaders` table                                                                                                                                      |
| `historical_block_hashes` | Regenerated from `base_root` + the slot gap |

The `historical_block_hashes` append is checked rather
than trusted blindly: `validate_history_append`
(`crates/storage/src/state_diff.rs`) rejects a diff whose appended hashes
don't match the expected slot gap or aren't zero-filled for skipped slots,
so a broken append surfaces at diff-creation time instead of corrupting a
later reconstruction.

The `config`/`validators` row has no such check. Lean's diff is lossless only
because the lean state transition never mutates either field; a change that
made it mutate one would fail nothing, and every state rebuilt from a diff
would silently carry its snapshot's values instead. The assumptions are listed
on `StateDiff::from_states`. A beacon diff is a byte delta and assumes none of
this.

Reads go through `get_state`, which tries three levels:

1. An in-memory LRU cache (`STATE_CACHE_CAPACITY = 32` states, keyed by block
   root). States are content-addressed and immutable, so the cache never
   needs invalidation. The common case — reading the parent state right
   after importing its block — is a cache hit.
2. A full snapshot in `States`.
3. Reconstruction: walk `base_root` pointers back through `StateDiffs` until
   a snapshot is found, then replay the diffs forward. On lean that is a chain
   of parent-linked diffs; on beacon it is one hop, to the interval's snapshot.

```text
                    STATE RECONSTRUCTION
                    ────────────────────

   get_state(D): not in the cache and no snapshot → rebuild in two passes.

   Pass 1: walk backward from D, following each diff's base_root pointer
           and collecting diffs, until a block with a snapshot is found:

   ┌────────┐  base=C   ┌────────┐  base=B   ┌────────┐  base=A   ┌──────────┐
   │ diff D │ ───────▶  │ diff C │ ───────▶  │ diff B │ ───────▶  │ snapshot │
   └────────┘           └────────┘           └────────┘           │   at A   │
    (target)           (StateDiffs table)                         └──────────┘
                                                                 (States table)

   Pass 2: starting from the snapshot, apply the diffs oldest-first:

   state A ──apply B──▶ state B ──apply C──▶ state C ──apply D──▶ state D ✓

   The rebuilt state D gets its latest_block_header from the BlockHeaders
   table and is memoized in the LRU cache before being returned.
```

On lean, pass 1 reads the `BlockHeaders` row of every block on the way, which
has to hash to the root it is kept under, and holds what it follows to it: a
diff's slot and `base_root` have to be the block's slot and `parent_root`, each
block older than the one built on it, and none more than
`HISTORICAL_ROOTS_LIMIT` slots before the target, which is as far as a state's
history goes. A block with a diff whose header has a zero `state_root` is refused
too, while one with no state row, as a block waiting for its parent is, has no
state whatever its header says. Of the diffs before the target's it keeps the
slot and `base_root` alone, which is all pass 2 takes from them.

A lean snapshot, whether the walk ends on it or the target has one of its own
and needs no walk, is held to the block by its `latest_block_header`, every
field of which has to be the stored header's. A `state_root` still zero in a
snapshot at its block's own slot is the one exception: the snapshot then has to
hash to the stored header's `state_root`, and is returned and cached with it
filled in, so that the diff of a child written on it is based on the block's real
root. A snapshot the walk ends on also has to be at the block's slot, since a
diff is taken from its parent's post-state. The target's own can be past it, for
an anchor advanced over empty slots, if its header has the root filled in. None
can be before its block, and a block whose own `state_root` is zero has no
snapshot.

If the diff chain is broken or a block's header is missing, `get_state`
returns `None` rather than a partial state. If a read fails, or a row on the
way does not decode or does not fit the ones around it (a snapshot, a delta
that does not apply to its base, a lean snapshot, diff or header), it returns an
error rather than panicking: `Error::StateRebuild` wrapping `Error::Storage` or
`Error::CorruptState`. The store logs every failed rebuild at `error`
(`State rebuild failed`, with the root), once per read rather than once per
caller, since most callers report the error as something else or not at all.
Each caller decides what an error costs: p2p's column checks drop the sidecar
whose check read it, and do not remember the error, so the next sidecar of the
same block reads again; fork choice and the state writer still panic on it.

Concurrent misses on one root rebuild it once (`StateRebuilds` in
`crates/storage/src/state_writer.rs`, a `OnceLock` per root under way). The
first caller rebuilds. Every other caller that misses on that root while the
rebuild is under way waits for it and gets the same state, so p2p's column
checks of separate deliveries of one block's columns (each gossiped column
gossip queued is a delivery of its own; a fetched answer or a replayed batch
reads the parent state once for the whole block, through `ChainPrechecks`),
the chain actor and the RPC asking for one evicted parent state cost one
snapshot read and one decode, not one each. A corrupt state is shared the same way, so it is
read once rather than once per caller, and every caller waiting on it fails;
since a later read fails again, a late block's custody columns are all dropped
when their parent's state does not decode. A failed read
(`Error::Storage`) is not shared, since it can be transient: a caller only
ever gets one from a read it ran itself, and the callers that waited on it go
round again and share a read of their own. That keeps a p2p column check's
failed read from reaching fork choice's or the state writer's panic on a read
they never made. The first caller out removes the rebuild's entry; a miss
arriving before that takes the settled result (or, for a failed read, goes
round again), and any later miss reads storage again. A rebuild that panics
hands the waiting callers nothing, and one of them rebuilds for the rest.

Misses on *distinct* roots are bounded too, for p2p's column checks.
They read a parent state through `get_state_rationed`, which answers from
the cache or the write buffer, and otherwise rebuilds only while fewer than
`MAX_COLD_STATE_READS` (2) other roots are being rebuilt for such checks
(`ColdStateReads`); a caller asking for a root already being rebuilt there
joins it. Past that it answers `Busy` at once rather than waiting, since its
caller holds a validation permit the rest of its pool needs, and the column
is dropped as overloaded, to be fetched again. The column checks are its only
caller: block import and every other reader go through `get_state`, and are
never refused.

A checkpoint state (a block's post-state advanced to an epoch's first slot,
cached under `CacheKey::CheckpointState { epoch, root }` beside the block
states) is advanced for gossip checks through `advance_checkpoint_state`:
every caller asking for one key while it is being advanced shares that one
`process_slots`, and at most `MAX_CHECKPOINT_ADVANCES` (4) distinct keys are
advanced at once, a caller for another one getting `None` without advancing.
Bids, proposer preferences and the column checks' proposer lookup past a
parent's lookahead go through it; the last reads the proposer of a pre-fulu
slot, which has no lookahead, by running the epoch-start state on to the slot
outside it. Nothing outlives an advancement: whether it
gave a state, gave `None` or panicked, its entry is removed, so the next
caller advances again rather than inheriting the failure.

The Beacon API's duty and attestation data requests (`state_for_epoch`) and
the chain actor's epoch precompute advance a head state through
`advance_checkpoint_state_shared`, which takes part in the same advancements:
it joins one of the key under way, a gossip check's included, and a gossip
check joins one it started, so one `process_slots` serves them all. It is
never refused for the cap, since those callers are bounded by their own gates,
but an advancement it starts counts under the cap while it runs.

## Write Paths: What a Block Import Persists

Block import (`on_block` in `crates/blockchain/src/store.rs`) commits a
sequence of independent write batches:

```text
                 BLOCK IMPORT WRITE SEQUENCE
                 ───────────────────────────

  on_block(signed_block)
   │
   ├─ 1. update_checkpoints()          Metadata: head,
   │      (only if the post-state      latest_justified
   │       justified a higher slot)    (+ triggers pruning)
   │
   ├─ 2. insert_signed_block()  ┐            BlockHeaders[root]
   │                            │            BlockBodies[root]    (lean, if non-empty)
   │                            ├─one batch─ BlockProof[slot‖root]
   │                            │            LiveChain[slot‖root]
   │                            ┘
   │
   ├─ 3. insert_state()                 cache + PendingStates insert (synchronous),
   │      (hands the state to the        then a hand-off to the background writer
   │       storage crate's own writer     thread, which commits
   │       thread; see below)                   StateDiffs[slot‖root]
   │                                            States[slot‖root]    (anchors only)
   │                                      on its own schedule, not this one
   │
   └─ 4. update_head()                 Metadata: head
          (re-runs fork choice)        (+ justified/finalized if advanced,
                                          + BlockRoots diff (canonical index),
                                          + pruning on finalization)
```

Each numbered step is atomic on its own, but the import as a whole is **not**
one transaction, and step 3 is no longer one write at all: `insert_state`
returns once the state is cached and buffered (see `crates/storage/src/state_writer.rs`),
not once the writer thread has actually committed it. That thread drains a
FIFO one state behind the importer at most (`STATE_WRITE_QUEUE_CAPACITY = 2`,
plus the one write it can be holding), so steps 1, 2 and 4 can all reach disk
before step 3's own commit does. An unclean shutdown inside that window can
therefore leave `head` (from step 4), or `latest_justified` (from step 1, for
an even earlier block whose own step 3 might itself still be mid-flight), or
the finalized checkpoint `update_head` derives from the head state, naming a
root this directory has no state for yet — the exact thing "never leave
metadata referencing missing data" used to rule out, before the state write
moved off the importer's thread.

`Store::repair_head`, called by a resuming caller (see
[Startup and Restore](#startup-and-restore) below), is what restores that
property for the head: it walks back to the newest ancestor with a persisted
state and rewinds there, dropping the `LiveChain` rows of whatever it hops
over so fork choice does not walk straight back to the stateless tip. The same
shutdown leaves the last blocks of any other branch without their states, and
the head, healthy or not, says nothing of those: one such leaf fails every head
computation that reaches it. So the repair looks at every live block above the
finalized one and removes each that has no state and no descendant with one,
its `LiveChain` row and its Beacon API summary, slot and parent rows, in one
batch with the head's move. Which blocks have a state is read off the state
tables' keys. A stateless block that leads to one with a state is left alone:
the writer commits in import order and never leaves that gap, and removing it
would strand the blocks built on it, which read as imported already.
Justified and finalized are never rewound the same way — they are consensus
statements, not a pointer a repair may quietly move to an earlier one — so
`Store::verify_anchor_states` checks them instead, and a directory that fails
it is treated as needing a fresh anchor. Re-importing a block whose `LiveChain`
row was dropped this way is idempotent the same way any duplicate is: the skip
check is keyed on `has_state`, not on whether the block is already on record,
so a stateless block is reprocessed rather than skipped. Import asks it through
`Store::has_state_at`, which takes the block's slot and gives the same answer
without looking up `BlockHeaders` for a block that has no state yet: that
table is keyed by root alone, so finding no row there costs a read from disk.

## Pruning

Pruning is driven by finalization and splits into a cheap immediate phase and
a deferred heavy phase.

**Immediately, when finalization advances** (inside `update_checkpoints`):

- `prune_live_chain`: deletes `LiveChain` entries below a horizon, keeping the
  finalized block itself. This keeps the fork choice working set bounded to
  the non-finalized chain. The horizon is `finalized.slot` on lean, and the
  finalized block's own slot (read from `BlockHeaders`) on beacon — see
  [LiveChain](#livechain) for why the two differ.
- `prune_gossip_signatures`: drops buffered in-memory gossip signatures at or
  below the finalized slot.
- `prune_stale_aggregated_payloads`: drops in-memory aggregated payloads
  (both pending and known) whose target slot is at or below the finalized
  slot.
- `prune_unrealized_justifications`: **beacon only**, and only alongside
  `prune_live_chain` in the same `Chain::Beacon` arm, on the same horizon
  (the finalized block's own slot) — see
  [BeaconUnrealizedJustifications](#beaconunrealizedjustifications) above.
  Deletes entries below that slot from the table and evicts the same roots
  from the in-memory cache, keeping the finalized block's own entry.

**Deferred** (`prune_old_data`, called after a batch of blocks has been
processed):

- `prune_old_block_proofs`: deletes `BlockProof` entries below
  `cutoff = tip_slot − BLOCK_PROOF_PRUNING_RANGE` (21,600 slots, ~1 day at
  4-second slots) — but **only** when `cutoff ≤ finalized_slot`, i.e. the
  entire pruned range lies within finalized history. Non-finalized proofs
  are never touched. Finalized blocks can never revert, so their proofs are
  not needed for fork choice, reorg safety, or re-aggregation once outside
  the window.

- `prune_finalized_states`: range-deletes `States` and `StateDiffs` over
  `[watermark, cut)`, where `cut` is the start of the snapshot interval that
  holds the finalized **block** (its own slot from `BlockHeaders`, not the
  checkpoint's epoch-start slot) and `watermark` is `states_pruned_below`
  (`KEY_STATES_PRUNED_BELOW`), the previous call's `cut`. Slot 0 is never in
  the range (the first call starts at slot 1), so a directory anchored at
  genesis keeps its genesis state for good, as it keeps its genesis block: the
  Beacon API's `genesis` state id reads it (soundness invariant `STORE-001`).
  The watermark is written in the same atomic batch as the deletes, so
  consecutive ranges are adjacent and never overlap, even across restarts.
  Safe because a diff-chain walk stops at the first snapshot on its branch,
  and the first block of any branch inside an interval is a snapshot, so every
  walk from a kept state stops at or after `cut`; blocks below finality are
  never imported again, so nothing is written below the watermark afterwards.
  A state handed to the writer thread *before* finality moved can still be
  queued, though, so a call that has a range to delete first flushes that
  thread (`StateWriterHandle::flush`), and every earlier write commits before
  the tombstones do. Lean runs it inside `prune_old_data`; beacon runs it from
  the chain actor's finality horizon (`evict_held_blocks_at_or_below_finality`),
  after every tick and import, where the common case is one metadata read.
  Lean does not cut behind its current finalized checkpoint alone, since a
  reorg can move it back: it takes the lower of that and the finalized
  checkpoint recorded in the justified block's state, which no head built on
  that block can finalize less than. A justified checkpoint that moves to
  another branch can still take finality below it.

**Never pruned, by design:** `BlockHeaders`, `BlockBodies`, `BlockRoots`, and
`Metadata`. Headers, bodies and the canonical slot index are the full
historical record (and the slot lookup every state read depends on); only the
proof blobs, the finalized states and the (non-finalized) fork choice index are
disposable.

**Pruned by retention, not by finality alone:** `DataColumns`, below the
window peers must serve (`MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS`, from
the network's config), held below the finalized slot; see
[DataColumns](#datacolumns).

## In-Memory Only (Lost on Restart)

Five `Store` fields never touch the backend directly, `beacon` with the
exceptions its row below names. All are bounded buffers (or, for
`beacon`, bounded in practice by the validator set and the unfinalized
window) shared across `Store` clones:

| Buffer              | Capacity        | Contents                                                                                 |
| ------------------- | --------------- | ---------------------------------------------------------------------------------------- |
| `new_payloads`      | 64 messages     | Pending aggregated attestation proofs, not yet active for fork choice                    |
| `known_payloads`    | 512 messages    | Fork-choice-active aggregated proofs                                                     |
| `gossip_signatures` | 2048 signatures | Raw per-validator XMSS signatures awaiting aggregation (each ~3 KB, so ~6 MB worst case) |
| `state_cache`       | 32 states       | LRU memoization of block *and* checkpoint post-states (either chain), each held behind an `Arc` so a hit is not a copy; one bound covers both kinds, keyed apart by a small enum, and a miss is just a reconstruction rather than an error |
| `beacon`            | unbounded       | Beacon fork-choice scratch: proposer boost root, block timeliness, equivocating validator indices, latest messages, PoW blocks, and unrealized justifications. Most of it is not persisted: proposer boost resets every slot, pre-gloas timeliness is read only by the same-slot reorg helpers, equivocators come back from replaying attester slashings on sync, latest messages from one epoch of attestations, and PoW blocks stand in for an execution-client call a restarted node would simply make again. The exceptions are a gloas block's timeliness and verified payload (see [ExecutionPayloadEnvelopes and BlockTimeliness](#executionpayloadenvelopes-and-blocktimeliness)) and unrealized justifications: this map is a write-through cache in front of `BeaconUnrealizedJustifications` (see [that table](#beaconunrealizedjustifications) above), so it is not lost, only refilled lazily on the next miss |

The payload buffers evict FIFO when full, and redundant proofs (whose
participants are a subset of an existing proof for the same attestation data)
are skipped on insert.

Note that the per-validator "latest attestation" maps used by fork choice are
not stored anywhere — they are derived on demand from these buffers via
`extract_latest_known_attestations` and friends. See the attestation pipeline
section of [lmd_ghost.md](lmd_ghost.md) for how attestations move between the
pools.

After a restart these buffers start empty: pending attestations and
un-aggregated gossip signatures are lost and must be re-collected from the
network. Everything persisted in the thirteen tables survives, except `PendingDataColumns`, which is cleared outright: its only index is in memory.

## Startup and Restore

A `Store` is created through one of four constructors in
`crates/storage/src/store.rs`:

| Constructor            | When                                    | What it does                                                                                       |
| ---------------------- | ---------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `from_anchor_state`    | Lean genesis boot                       | Initializes from the genesis state (no anchor block body)                                          |
| `get_forkchoice_store` | Lean [checkpoint sync](checkpoint_sync.md) | Initializes from a downloaded finalized state + anchor block, after validating they are consistent |
| `init_beacon_anchor`   | Beacon [checkpoint sync](checkpoint_sync.md), or a loaded network's genesis | Initializes from an anchor state + block that `ethlambda_state_transition::beacon::fork_choice::get_forkchoice_store` has checked (the specification's own construction rules, which this crate cannot depend on) |
| `from_db_state`        | Resume from an existing data directory   | Loads whichever chain the directory holds, without judging whether it is the right one            |

The first two funnel into `init_store`, which writes the anchor in **one
atomic batch**: the `Metadata` keys a lean directory needs (the format version
and the chain and preset tags, time, config and its `config_*` rows, head =
safe_target = anchor root,
justified = finalized = anchor checkpoint), the anchor header, its
`BlockRoots` entry, the body if non-empty, a full snapshot into `States` keyed by the anchor's slot and root (the
base of every future diff chain), and the anchor's `LiveChain` entry. `time`
starts at genesis rather than at zero because it is an absolute timestamp, so
genesis is the value that means "the clock has not moved yet"; every derived
reading is zero there.

`init_beacon_anchor` writes its anchor in **one atomic batch** as well: the
beacon-directory keys listed under [Metadata](#metadata) above, with `time` at
the anchor's own clock, the anchor block's `BlockHeaders` row (a beacon block has
no `BlockBodies` row), its `LiveChain` and `BlockRoots` entries, the state as a
full snapshot in `States`, its `BeaconUnrealizedJustifications` row, its Beacon
API index rows and, for a gloas block, its `BlockTimeliness` row. A backend that
refuses any of it fails the call with an error and keeps none of it, so no crash
or full disk leaves metadata naming a head with no block or state behind it.
Overwriting an older directory, it also deletes the `StateDiffs` row the state
may have had there. `init_beacon`, which writes the `Metadata` rows alone, is
what tests build a store without an anchor block with.

`from_db_state` is the restore path: it reads `db_version`, `preset`, `chain`,
`config` (with whichever `config_*` rows the directory has) and `anchor_slot`
from `Metadata`, returning `None` for an empty DB. A format
mismatch is still fatal, failing with `Error::DbVersionMismatch` or
`Error::PresetMismatch` rather than reading on, but `from_db_state` no longer
judges the network or the chain, and it does not mutate anything either: it
hands back whichever chain the directory holds, without comparing either
against anything or repairing anything. Both are now the caller's job, in a
fixed order: `fetch_initial_state` (lean) and `fetch_initial_beacon_state`
(beacon) each check `Store::chain()` against the sub-command they are running
under, then call `Store::verify_anchor_states` — which reads back both the
justified and finalized checkpoints (see [Metadata](#metadata) above) and
confirms each has a persisted state, returning the finalized state — before
running `verify_state_genesis` against it. Only once both of those pass does
either caller call `Store::repair_head`, described under
[Write Paths](#write-paths-what-a-block-import-persists) above: it is a
mutation, so it waits until the store it would mutate has been judged fit to
resume at all, and it leans on `verify_anchor_states` having already confirmed
finalized has a state, which is what lets it treat reaching finalized's slot
during its own walk as a plain stopping point rather than something it has to
guard against.

A chain mismatch aborts with `CheckpointSyncError::WrongChain`; a genesis
mismatch aborts with `CheckpointSyncError::Genesis`, wrapping
`GenesisMismatch::GenesisTime` or `::GenesisValidatorsRoot`; a missing anchor
state (`storage::Error::AnchorStateLost`) is treated exactly like a stale DB,
described next. All three used to be raised (the first two) or were not yet
possible to raise (the third) from inside `from_db_state` itself; none of that
judgment lives in the storage crate anymore, now that the checks that need it
moved one layer up, to the caller that actually knows which network and which
chain it wants. None of these failures are treated as an empty directory:
writing a fresh anchor on top would leave the foreign (or merely incomplete)
chain's rows in place, to be served to peers.

At startup, each chain prefers this path but only accepts the on-disk store if
its head is at most `MAX_RESUMABLE_DB_STATE_AGE = 450` slots behind the
current slot: ~30 minutes at lean's four-second slots, ~90 minutes at beacon's
twelve-second ones. A staler DB, or one whose anchor checkpoint state is
missing, falls through to checkpoint sync, which writes a fresh anchor on top
of the existing data.

One file in `--data-dir` is not RocksDB's: `node.key`, the node's secp256k1
libp2p and discv5 identity. When `--node-key` is absent, `run_node` reads it on
every start and generates it on the first (hex, mode `0600`). It never goes
through the `StorageBackend`, is written only after the DB is open so RocksDB's
lock covers it, and is lost with the directory when the directory is wiped,
together with the custody columns that identity selected. A `node.key` that
fails to load stops startup rather than being replaced; deleting it is how to
ask for a new identity.

## Key Files

| File                                      | Component                                                            |
| ----------------------------------------- | -------------------------------------------------------------------- |
| `crates/storage/src/store.rs`             | `Store`: persistence logic, in-memory buffers, pruning, constructors |
| `crates/storage/src/api/traits.rs`        | `StorageBackend`, `StorageReadView`, `StorageWriteBatch`             |
| `crates/storage/src/api/tables.rs`        | The `Table` enum                                                     |
| `crates/storage/src/state_diff.rs`        | `StateDiff`: diff creation and state reconstruction                  |
| `crates/storage/src/backend/rocksdb.rs`   | Production RocksDB backend                                           |
| `crates/storage/src/backend/in_memory.rs` | Test backend                                                         |
| `crates/blockchain/src/store.rs`          | Fork choice logic driving the `Store` (`on_block`, `on_tick`, ...)   |
