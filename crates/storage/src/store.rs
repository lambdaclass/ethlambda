use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use lru::LruCache;

use crate::active_balance_cache::ActiveBalanceCache;
use crate::api::{StorageBackend, StorageReadView, StorageReadViewExt, StorageWriteBatch, Table};
use crate::beacon_api_index::{ExecutionVerdict, ProposerTracking, StateLocation};
use crate::committee_cache::CommitteeCache;
use crate::error::Error;
use crate::execution_optimistic::VerdictSource;
use crate::light_client::LatestLightClientHandle;
use crate::liveness::ObservedLiveness;
use crate::pools::{AttestationPool, OperationPool};
use crate::proto_array::{ProtoArray, ProtoArrayError, RebuildReason, WeightRules};
use crate::pubkey_index_cache::PubkeyIndexCache;
use crate::target_balance_cache::TargetBalanceCache;

use ethlambda_crypto::signature::ValidatorSignature;
use ethlambda_types::{
    ShortRoot,
    attestation::{
        AggregatedAttestation, AggregationBits, AttestationData, HashedAttestationData,
        bits_is_subset, validator_indices,
    },
    beacon::{
        config::{AttesterSlashingsDisabledEpoch, Config, GasLimitSchedule, MinTransactionGas},
        constants::{GENESIS_SLOT, NUM_BLOCK_TIMELINESS_DEADLINES},
        containers::{
            BeaconState, Checkpoint as BeaconCheckpoint, DataColumnSidecar, SignedBeaconBlock,
            gloas,
        },
        fork::ForkName,
        fork_choice::{
            BlockPayloadLink, FastConfirmationVariables, ForkChoiceNode, JustifiedBalances,
            LatestMessage, PayloadStatus, PayloadStatusEnum, PayloadStatusV1, PowBlock,
        },
        preset::{Preset, ptc_size, slots_per_epoch},
        primitives::ExecutionBlockHash,
    },
    block::{
        Block, BlockBody, BlockHeader, MultiMessageAggregate, SignedBlock, SingleMessageAggregate,
    },
    checkpoint::Checkpoint,
    primitives::{H256, HASH_SIZE, HashTreeRoot as _},
    state::{State, anchor_pair_is_consistent},
};
use libssz::{SszDecode, SszEncode};

use crate::metrics::StateCacheMethod;
use crate::state_codec::encode_state_value;
use crate::state_writer::{
    CacheKey, Caching, PendingStates, STATE_WRITE_QUEUE_CAPACITY, StateCache, StateRebuilds,
    StateWriteRequest, StateWriterHandle, cache_get, read_state,
};
use thiserror::Error;
use tracing::{info, warn};

/// Errors returned by [`Store::get_forkchoice_store`].
#[derive(Debug, Error)]
pub enum GetForkchoiceStoreError {
    #[error(
        "anchor block doesn't match anchor state: \
         state header = {anchor_state:?}, block = {anchor_block:?}"
    )]
    AnchorPairInconsistent {
        anchor_state: Box<State>,
        anchor_block: Box<Block>,
    },
}

/// The tree hash root of an empty block body.
///
/// Used to detect genesis/anchor blocks that have no attestations,
/// allowing us to skip storing empty bodies and reconstruct them on read.
static EMPTY_BODY_ROOT: LazyLock<H256> = LazyLock::new(|| BlockBody::default().hash_tree_root());

/// Checkpoints to update in the forkchoice store.
///
/// Used with `Store::update_checkpoints` to update head and optionally
/// update justified/finalized checkpoints (only if higher slot).
pub struct ForkCheckpoints {
    head: H256,
    justified: Option<Checkpoint>,
    finalized: Option<Checkpoint>,
}

impl ForkCheckpoints {
    /// Create checkpoints update with only the head.
    pub fn head_only(head: H256) -> Self {
        Self {
            head,
            justified: None,
            finalized: None,
        }
    }

    /// Create checkpoints update with optional justified and finalized.
    ///
    /// The head is passed through unchanged.
    pub fn new(head: H256, justified: Option<Checkpoint>, finalized: Option<Checkpoint>) -> Self {
        Self {
            head,
            justified,
            finalized,
        }
    }
}

/// Which data columns a beacon directory holds: every column of
/// `group_count` custody groups, from `since_slot` on.
///
/// A node that starts with more custody groups than its directory was last
/// run with holds the new groups' columns only for blocks it imports from
/// then on, so from the slot after the highest block already stored; nothing
/// backfills the older ones. `since_slot` is what its
/// `Status` `earliest_available_slot` reports, so peers do not ask it for
/// columns it never stored. Persisted under [`KEY_CUSTODIED_GROUP_COUNT`] and
/// [`KEY_CUSTODY_SINCE_SLOT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyRecord {
    /// How many custody groups' columns are held: the sampling size, which is
    /// what the node stores and serves, not the count it advertises.
    pub group_count: u64,
    /// The first slot from which all of them are held.
    pub since_slot: u64,
}

// ============ Metadata Keys ============

/// Key for "time" field of the Store: a UNIX timestamp in **milliseconds**, on
/// both chains. Its value has type [`u64`] and it's SSZ-encoded.
///
/// The single clock. Milliseconds because it has to be fine enough for the
/// finest grid either chain schedules on, which is lean's interval: with
/// `INTERVALS_PER_SLOT` intervals to a slot, most interval boundaries fall
/// strictly between two whole seconds, and a second-resolution row could not
/// name them. Everything coarser is derived, exactly and in one direction:
/// [`Store::current_slot`] for either chain, [`Store::intervals_since_genesis`]
/// for lean's tick pipeline, and a plain division by a thousand for the beacon
/// specification's second-denominated `Store.time`.
///
/// Absolute rather than an offset from genesis, so that a reader holding no
/// configuration can still compare it against a wall clock.
const KEY_TIME: &[u8] = b"time";
/// Key for "config" field of the Store. Its value has type [`Config`] and it's SSZ-encoded.
///
/// Every key added to `Config` after [`DB_VERSION`] 7 takes zero bytes in this
/// row's encoding and lives in a row of its own instead: see [`CONFIG_ROWS`].
const KEY_CONFIG: &[u8] = b"config";

/// A `Config` key stored in a `Metadata` row of its own, outside
/// [`KEY_CONFIG`]'s encoding.
///
/// `KEY_CONFIG` holds a positional SSZ container, which has no notion of a
/// missing key: a field added to it leaves every row written before it
/// undecodable, so each one used to cost a [`DB_VERSION`] bump and a resync of
/// every data directory. A key with a row of its own does not:
/// - **an older directory** has no row, which [`Store::fill_missing_config_keys`]
///   reports and a beacon resume fills from the config file, then writes, instead
///   of failing;
/// - **an older build** never looks for the row, and still decodes `KEY_CONFIG`,
///   since the key's field takes zero bytes there.
///
/// So a new `Config` key gets an entry in [`CONFIG_ROWS`], a zero-width field
/// encoding inside `Config`, and a row codec of its own. Its zero-width decode
/// must give the value `Config::lean` holds: a lean resume never fills a
/// missing row, so a lean directory that predates the key runs on that decode.
struct ConfigRow {
    /// The key's name in a `config.yaml`, for logs.
    name: &'static str,
    /// Its `Metadata` key.
    key: &'static [u8],
    /// The field's value, as its row stores it.
    encode: fn(&Config) -> Vec<u8>,
    /// Decode a row into the field.
    decode: fn(&[u8], &mut Config) -> Result<(), libssz::DecodeError>,
    /// Copy the field from the first config into the second.
    copy: fn(&Config, &mut Config),
}

/// Every [`ConfigRow`], in no particular order.
const CONFIG_ROWS: &[ConfigRow] = &[
    ConfigRow {
        name: "GAS_LIMIT_SCHEDULE",
        key: b"config_gas_limit_schedule",
        encode: |config| config.gas_limit_schedule.to_row_ssz(),
        decode: |bytes, config| {
            config.gas_limit_schedule = GasLimitSchedule::from_row_ssz(bytes)?;
            Ok(())
        },
        copy: |from, into| into.gas_limit_schedule = from.gas_limit_schedule.clone(),
    },
    ConfigRow {
        name: "MIN_TRANSACTION_GAS",
        key: b"config_min_transaction_gas",
        encode: |config| config.min_transaction_gas.to_row_ssz(),
        decode: |bytes, config| {
            config.min_transaction_gas = MinTransactionGas::from_row_ssz(bytes)?;
            Ok(())
        },
        copy: |from, into| into.min_transaction_gas = from.min_transaction_gas,
    },
    ConfigRow {
        name: "ATTESTER_SLASHINGS_DISABLED_EPOCH",
        key: b"config_attester_slashings_disabled_epoch",
        encode: |config| config.attester_slashings_disabled_epoch.to_row_ssz(),
        decode: |bytes, config| {
            config.attester_slashings_disabled_epoch =
                AttesterSlashingsDisabledEpoch::from_row_ssz(bytes)?;
            Ok(())
        },
        copy: |from, into| {
            into.attester_slashings_disabled_epoch = from.attester_slashings_disabled_epoch;
        },
    },
];

/// The `Metadata` entries that store `config`: [`KEY_CONFIG`] and every
/// [`CONFIG_ROWS`] row. Written together, so the rows can never describe two
/// different configs.
fn config_entries(config: &Config) -> Vec<(Vec<u8>, Vec<u8>)> {
    let rows = CONFIG_ROWS
        .iter()
        .map(|row| (row.key.to_vec(), (row.encode)(config)));
    std::iter::once((KEY_CONFIG.to_vec(), config.to_ssz()))
        .chain(rows)
        .collect()
}

/// Key for "head" field of the Store. Its value has type [`H256`] and it's SSZ-encoded.
const KEY_HEAD: &[u8] = b"head";
/// Key for "safe_target" field of the Store. Its value has type [`H256`] and it's SSZ-encoded.
const KEY_SAFE_TARGET: &[u8] = b"safe_target";
/// Key for "latest_justified" field of the Store. Its value has type [`Checkpoint`] and it's SSZ-encoded.
const KEY_LATEST_JUSTIFIED: &[u8] = b"latest_justified";
/// Key for "latest_finalized" field of the Store. Its value has type [`Checkpoint`] and it's SSZ-encoded.
const KEY_LATEST_FINALIZED: &[u8] = b"latest_finalized";
/// Key for the on-disk format version. Its value has type [`u64`] and it's SSZ-encoded.
const KEY_DB_VERSION: &[u8] = b"db_version";
/// Key for which chain this directory holds. Its value is a single
/// [`Chain::selector`] byte, not SSZ: it predates being able to decode
/// anything else in the directory.
const KEY_CHAIN: &[u8] = b"chain";
/// Key for which SSZ preset the process that wrote this directory ran
/// ([`Preset::active`]). Its value is a single [`Preset::selector`] byte, raw
/// for the same reason [`KEY_CHAIN`] is, and more sharply: the preset is what
/// *decides* the shape of the containers in `States`, so it has to be readable
/// before anything in the directory is decoded, including by a process that
/// would decode them into the wrong shape.
///
/// Written beside [`KEY_CONFIG`] by both bootstrap paths and checked by
/// [`Store::from_db_state`] against the preset the network selected. Unlike
/// [`KEY_DB_VERSION`], a mismatch here is not something this build could fix
/// by migrating: the other preset's states are a different protocol's states
/// (see `ethlambda_types::beacon::preset`), so the only answer is to refuse.
const KEY_PRESET: &[u8] = b"preset";
/// Key for the beacon store's unrealized justified checkpoint.
///
/// The *realized* pair has no beacon-specific key: both chains record theirs
/// under [`KEY_LATEST_JUSTIFIED`]/[`KEY_LATEST_FINALIZED`] as a slot-denominated
/// [`Checkpoint`], so one `update_checkpoints` advances either chain. A beacon
/// epoch converts to that shape losslessly, since an epoch names its own start
/// slot; see [`Store::beacon_justified_checkpoint`].
const KEY_BEACON_UNREALIZED_JUSTIFIED: &[u8] = b"beacon_unrealized_justified";
/// Key for the beacon store's unrealized finalized checkpoint.
const KEY_BEACON_UNREALIZED_FINALIZED: &[u8] = b"beacon_unrealized_finalized";
/// The slot this directory's chain begins at: the anchor block's own slot,
/// whether that anchor is genesis or a checkpoint. Its value has type [`u64`]
/// and it's SSZ-encoded.
///
/// Written once by each bootstrap path and never rewritten, like [`KEY_CHAIN`].
/// It is the store's only record of where it started:
/// [`KEY_LATEST_FINALIZED`] is seeded to the anchor too, but moves with the
/// chain, so after the first finalization nothing else on disk can answer this.
const KEY_ANCHOR_SLOT: &[u8] = b"anchor_slot";
/// The root the Fast Confirmation Rule last reported as confirmed, the one
/// piece of its state worth keeping across a restart. Its value has type
/// [`H256`] and it's SSZ-encoded; absent means no run has confirmed anything
/// yet.
///
/// Read once per process, by [`Store::fast_confirmation_restart_root`], for the
/// specification's `get_restart_resilient_confirmed_root`; rewritten whenever
/// a run reports a different root. Adding it did not bump [`DB_VERSION`]: an
/// older directory simply has no row.
const KEY_BEACON_FAST_CONFIRMED_ROOT: &[u8] = b"beacon_fast_confirmed_root";
/// The exclusive upper bound of every slot [`Store::prune_finalized_states`]
/// has already deleted from `States` and `StateDiffs`, which is also the start
/// of the next range it will delete. Slot 0, the genesis state's, is never
/// deleted, whatever the watermark. Its value has type [`u64`] and it's
/// SSZ-encoded; absent means nothing has been pruned yet, i.e. zero.
///
/// Written in the same atomic batch as the range deletes it describes, so the
/// watermark and the tombstones can never disagree, and consecutive ranges
/// stay adjacent rather than overlapping, across restarts included.
const KEY_STATES_PRUNED_BELOW: &[u8] = b"states_pruned_below";
/// The highest custody group count the validators attached to this node have
/// required of it (fulu `validator.md`, "Validator custody"). Its value has
/// type [`u64`] and it's SSZ-encoded; absent means no attached validator has
/// required anything yet.
///
/// Only ever raised ([`Store::raise_validator_custody_count`]): the
/// specification has a node keep custodying its highest count when its
/// validators' balance falls, across restarts too, which is what this row is
/// for. Startup reads it into the count the node custodies and advertises.
/// Adding it did not bump [`DB_VERSION`]: an older directory simply has no row.
const KEY_VALIDATOR_CUSTODY_COUNT: &[u8] = b"validator_custody_count";
/// The number of custody groups whose columns this directory holds, as of the
/// last start that got as far as spawning its chain actor: the sampling size
/// the node ran with. Its value has type
/// [`u64`] and it's SSZ-encoded. Written with [`KEY_CUSTODY_SINCE_SLOT`], in
/// one batch; see [`CustodyRecord`].
const KEY_CUSTODIED_GROUP_COUNT: &[u8] = b"custodied_group_count";
/// The first slot from which this directory holds every column of
/// [`KEY_CUSTODIED_GROUP_COUNT`]'s groups. Its value has type [`u64`] and
/// it's SSZ-encoded. Both rows are absent in a directory written before they
/// existed, which did not bump [`DB_VERSION`] either.
const KEY_CUSTODY_SINCE_SLOT: &[u8] = b"custody_since_slot";
/// The ENR this node last served over discovery, RLP-encoded as on the wire.
/// Written by the P2P actor at startup, whenever it finds the served record's
/// `seq` has moved (it looks on each dial tick and right after a fork boundary
/// republishes `eth2`), and on a graceful shutdown. Read at startup, so a restart's record starts from the
/// address the last one carried and above its `seq`; `ethlambda-p2p`'s
/// `discovery` says why. Absent until a node has run discovery from this
/// directory, and in one written before the row existed, which did not bump
/// [`DB_VERSION`].
const KEY_LOCAL_ENR: &[u8] = b"local_enr";
/// The highest beacon `MetaData` `seq_number` this node has served, or is
/// about to: the p2p layer writes each one before a peer can be told it.
/// Its value has type [`u64`] and it's SSZ-encoded; absent means nothing has
/// been recorded, as in a directory no beacon node has started from since the
/// row existed.
///
/// Read once per start, which serves a number above it, since a peer that
/// is told a number lower than the one it last saw counts it against the node
/// (Prysm disconnects after five). Never lowered, and never written over when
/// it does not decode. Not the `Metadata` table this row is in: `MetaData` is
/// the p2p specification's message. Adding it did not bump [`DB_VERSION`]: an
/// older directory simply has no row.
const KEY_P2P_METADATA_SEQ_NUMBER: &[u8] = b"p2p_metadata_seq_number";
/// The slot below which `Table::DataColumns` has been pruned: every verified
/// sidecar of an earlier slot is gone. Its value has type [`u64`] and it's
/// SSZ-encoded; absent means nothing has been pruned yet.
///
/// Written in the same batch as the range delete it describes, like
/// [`KEY_STATES_PRUNED_BELOW`], so consecutive prunes stay adjacent and the
/// floor the node advertises (`Status`'s `earliest_available_slot`) and
/// refuses `DataColumnSidecarsByRange` below never claims a pruned slot, across
/// restarts included. Adding it did not bump [`DB_VERSION`]: an older
/// directory simply has no row, and nothing was pruned there.
const KEY_DATA_COLUMNS_PRUNED_BELOW: &[u8] = b"data_columns_pruned_below";
/// The slot below which beacon block history has been pruned: every block of an
/// earlier slot, except genesis at slot 0, is gone with its execution payload
/// envelope and the rows about it. Its value has type [`u64`] and it's
/// SSZ-encoded; absent means nothing has been pruned yet.
///
/// Written in the same batch as the deletes it describes, so what `Status` and
/// the by-range answers read off it is right at any point of a long prune and
/// after a crash in one. Adding it did not bump [`DB_VERSION`]: an older
/// directory simply has no row, and nothing was pruned there.
const KEY_BLOCK_HISTORY_PRUNED_BELOW: &[u8] = b"block_history_pruned_below";
/// The on-disk format this build reads and writes.
///
/// Bumped whenever a table's key or value layout changes. `from_db_state`
/// refuses any other value rather than migrating: a lean devnet resyncs in
/// minutes, and a wrong guess about an old layout corrupts silently.
///
/// 2 added [`KEY_ANCHOR_SLOT`], which [`Store::from_db_state`] requires and a
/// version 1 directory does not carry.
///
/// 3 widened `Config` with the runtime keys a `config.yaml` carries: the struct
/// is SSZ-encoded under [`KEY_CONFIG`], so a directory written by the previous
/// version decodes into the wrong fields. There is no migration, by the same
/// policy every previous change followed.
///
/// 4 added `PRESET_BASE` and `CONFIG_NAME` to `Config`, at the front of its
/// encoding, for the same reason and with the same consequence as 3.
///
/// 5 added `Table::BeaconUnrealizedJustifications`: a directory written by the
/// previous version has no row there for any block it already imported, which
/// would otherwise look identical to "no unrealized justification computed
/// yet" rather than "this directory predates the table", the same silent
/// wrong answer every prior bump exists to rule out.
///
/// 6 widened `Config` with the gloas schedule, timing and churn keys
/// (`max_request_payloads` was already claimed before this version bump), so a
/// directory written by version 5 decodes into the wrong fields.
///
/// 7 moved `States` and `StateDiffs` from block-root keys to slot||root keys,
/// so finalized states can be dropped with a range delete (see
/// [`Store::prune_finalized_states`]). A directory written by the previous
/// version holds rows no lookup can find, and there is no migration, by the
/// same policy every previous change followed.
///
/// A `Config` key added since 7 needs no bump: it gets a row of its own (see
/// `ConfigRow`), which a directory written before it simply lacks.
pub const DB_VERSION: u64 = 7;

/// The consensus protocol a data directory holds.
///
/// Written once at bootstrap and never rewritten. A
/// directory is one chain or the other for its whole life: the two use
/// different state shapes, different checkpoint types and different clock
/// units, and nothing migrates between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Lean,
    Beacon,
}

impl Chain {
    /// The byte this chain is stored under. Spelled out rather than derived
    /// from the variant order, because it is a storage format and not a
    /// discriminant: reordering the variants must not reinterpret a directory.
    pub const fn selector(self) -> u8 {
        match self {
            Chain::Lean => 0,
            Chain::Beacon => 1,
        }
    }

    /// The inverse of [`Chain::selector`].
    pub const fn from_selector(byte: u8) -> Option<Chain> {
        match byte {
            0 => Some(Chain::Lean),
            1 => Some(Chain::Beacon),
            _ => None,
        }
    }
}

/// Number of reconstructed/imported states memoized in memory.
///
/// States are content-addressed by block root and immutable, so the cache never
/// needs invalidation; it only bounds how many recent states stay hot for reads
/// (e.g. a block's `parent_state` right after import). A miss falls back to a
/// snapshot read or a diff-chain reconstruction.
const STATE_CACHE_CAPACITY: usize = 32;

/// The marker for an unset slot: [`Store::network_head`] with no peer
/// reporting, and [`Store::judged_head_slot`] before the chain actor's first
/// judgment. No slot reaches it.
///
/// No report can be this slot: P2P drops a head more than a slot past the
/// wall clock. `Relaxed` is enough on both sides, since the value is the
/// whole message: nothing else is published with it.
const UNSET_SLOT: u64 = u64::MAX;

/// Keep block proofs for at least this many slots below the tip, even once
/// finalized. Proofs older than this window are pruned only when the window
/// lies entirely within finalized history; see [`Store::prune_old_block_proofs`].
/// ~1 day at the default 4-second slots, proportionally longer on a slower one.
const BLOCK_PROOF_PRUNING_RANGE: u64 = 21_600;

/// Resume window, in slots. A slot count rather than a wall-clock window: the
/// cost of resuming is replaying this many slots, whatever they last. ~30
/// minutes at the default 4-second slots (1800 / 4 = 450).
pub const MAX_RESUMABLE_DB_STATE_AGE: u64 = 450;

/// Hard cap for the known aggregated payload buffer (number of distinct attestation messages).
/// With 1 attestation/slot, this holds ~500 messages (~33 min at the default
/// 4s/slot).
const AGGREGATED_PAYLOAD_CAP: usize = 512;

/// Hard cap for the new (pending) aggregated payload buffer.
/// Smaller than known since new payloads are drained every interval.
/// Public so pool-seeding callers (the block-building benchmark) can reject
/// workloads that a single insertion batch would silently evict.
pub const NEW_PAYLOAD_CAP: usize = 64;

/// Hard cap for the gossip signature buffer (individual signatures, not distinct data_roots).
/// With 4 validators, 2048 signatures covers ~512 slots (~34 min at the
/// default 4-second slots).
/// Each XMSS signature is ~3KB, so worst-case memory is ~6 MB.
const GOSSIP_SIGNATURE_CAP: usize = 2048;

/// The most distinct parked block roots kept per `(slot, proposer)`, in
/// memory ([`PendingProposers`]) and in its durable row. Two answer whether a
/// root other than a given one is parked: with two distinct roots held, at
/// least one differs from any root asked about.
pub(crate) const MAX_PENDING_PROPOSER_ROOTS: usize = 2;

/// The most `(slot, proposer)` keys of parked blocks kept in memory at once,
/// a few hundred kilobytes. A range sync parking more drops the lowest slots
/// first (the equivocation check asks about the slot being proposed, the
/// newest one) and records how far the index is no longer complete.
const MAX_PENDING_PROPOSER_KEYS: usize = 8192;

/// [`Store::has_pending_competing_block`] cannot rule a competing block out:
/// the parked-block index dropped, turned away or could not read roots at a
/// slot at or above the one asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the parked block index is incomplete through slot {through}")]
pub struct PendingProposersIncomplete {
    /// The highest slot whose parked roots the index may be missing.
    pub through: u64,
}

/// The roots of the beacon blocks parked by [`Store::insert_pending_block`],
/// by `(slot, proposer)`, in memory: a bounded copy of their durable rows
/// (`beacon_api/v1/pending_proposer/*`), which the equivocation check reads.
#[derive(Default)]
pub(crate) struct PendingProposers {
    /// At most [`MAX_PENDING_PROPOSER_ROOTS`] distinct roots per key, at most
    /// [`MAX_PENDING_PROPOSER_KEYS`] keys, nothing below the finalized slot.
    roots: BTreeMap<(u64, u64), Vec<H256>>,
    /// The highest slot, at or above the finalized one when recorded, whose
    /// roots `roots` may not hold in full: a key pushed out or turned away by
    /// the key bound, a durable row that did not read, or, in a directory an
    /// older build wrote, the head's slot plus one at the first resume by a
    /// build that writes the rows (blocks that build parked have none). No
    /// slot at or below it can be answered "no competitor". Cleared once
    /// finality passes it.
    incomplete_through: Option<u64>,
    /// The finalized slot the durable rows were last pruned below, so a
    /// prune with finality unchanged writes nothing.
    durable_pruned_below: u64,
}

impl PendingProposers {
    /// Adds `roots` under `(slot, proposer)`, within the bounds: a key keeps
    /// the first [`MAX_PENDING_PROPOSER_ROOTS`] distinct roots, and a new key
    /// past [`MAX_PENDING_PROPOSER_KEYS`] pushes out the lowest one, or is not
    /// kept when it is itself the lowest; either way the slot that left is
    /// recorded as incomplete.
    fn insert(&mut self, slot: u64, proposer: u64, roots: &[H256]) {
        let key = (slot, proposer);
        if let Some(held) = self.roots.get_mut(&key) {
            add_pending_roots(held, roots);
            return;
        }
        if self.roots.len() >= MAX_PENDING_PROPOSER_KEYS {
            match self.roots.first_key_value() {
                Some((&lowest, _)) if lowest < key => {
                    self.roots.remove(&lowest);
                    self.mark_incomplete(lowest.0);
                }
                _ => {
                    self.mark_incomplete(slot);
                    return;
                }
            }
        }
        let mut held = Vec::with_capacity(MAX_PENDING_PROPOSER_ROOTS);
        add_pending_roots(&mut held, roots);
        self.roots.insert(key, held);
    }

    /// Records that the roots parked at `slot` may not all be held.
    fn mark_incomplete(&mut self, slot: u64) {
        self.incomplete_through = Some(self.incomplete_through.map_or(slot, |held| held.max(slot)));
    }

    /// Drops every key below `finalized_slot`, and the incompleteness mark
    /// once finality has passed it.
    fn prune_below(&mut self, finalized_slot: u64) {
        while self
            .roots
            .first_key_value()
            .is_some_and(|(&(slot, _), _)| slot < finalized_slot)
        {
            self.roots.pop_first();
        }
        if self
            .incomplete_through
            .is_some_and(|through| through < finalized_slot)
        {
            self.incomplete_through = None;
        }
    }

    /// Whether a root other than `root` is parked for `proposer` at `slot`;
    /// an error when none is held but the index cannot vouch for the slot.
    fn competes(
        &self,
        slot: u64,
        proposer: u64,
        root: H256,
    ) -> Result<bool, PendingProposersIncomplete> {
        if self
            .roots
            .get(&(slot, proposer))
            .is_some_and(|roots| roots.iter().any(|held| *held != root))
        {
            return Ok(true);
        }
        match self.incomplete_through {
            Some(through) if slot <= through => Err(PendingProposersIncomplete { through }),
            _ => Ok(false),
        }
    }
}

/// Adds each of `roots` that `held` does not hold yet, up to
/// [`MAX_PENDING_PROPOSER_ROOTS`] in all.
fn add_pending_roots(held: &mut Vec<H256>, roots: &[H256]) {
    for root in roots {
        if !held.contains(root) && held.len() < MAX_PENDING_PROPOSER_ROOTS {
            held.push(*root);
        }
    }
}

/// An entry in the payload buffer: attestation data + set of proofs.
#[derive(Clone)]
struct PayloadEntry {
    data: AttestationData,
    proofs: Vec<SingleMessageAggregate>,
}

/// Fixed-size circular buffer for aggregated payloads.
///
/// Groups proofs by attestation data (via data_root). Each distinct
/// attestation message stores the full `AttestationData` plus all
/// `SingleMessageAggregate`s covering that message.
///
/// Entries are evicted FIFO (by insertion order of the data_root)
/// when the buffer reaches capacity.
#[derive(Clone)]
struct PayloadBuffer {
    data: HashMap<H256, PayloadEntry>,
    order: VecDeque<H256>,
    capacity: usize,
    total_proofs: usize,
}

impl PayloadBuffer {
    fn new(capacity: usize) -> Self {
        Self {
            data: HashMap::with_capacity(capacity),
            order: VecDeque::with_capacity(capacity),
            capacity,
            total_proofs: 0,
        }
    }

    /// Insert a proof for an attestation, FIFO-evicting oldest data_roots
    /// when total proofs reach capacity. Also ensures the buffer doesn't
    /// include proofs which are a subset of other proofs for the same
    /// attestation data:
    ///
    /// - If the incoming proof's participants are a subset (incl. equal) of
    ///   any existing proof, the incoming proof is redundant and skipped.
    /// - Otherwise, any existing proof whose participants are a strict subset
    ///   of the incoming proof's is removed before inserting.
    fn push(&mut self, hashed: HashedAttestationData, proof: SingleMessageAggregate) {
        let (data_root, att_data) = hashed.into_parts();

        if let Some(entry) = self.data.get_mut(&data_root) {
            let mut to_remove: Vec<usize> = Vec::new();
            for (i, p) in entry.proofs.iter().enumerate() {
                // Incoming is subsumed by an existing proof (incl. equal). Skip.
                if bits_is_subset(&proof.participants, &p.participants) {
                    return;
                }
                // Existing is a strict subset of incoming. Mark for removal.
                // (Non-strict equality was ruled out by the check above.)
                if bits_is_subset(&p.participants, &proof.participants) {
                    to_remove.push(i);
                }
            }

            // Remove subsumed proofs (reverse order so earlier indices stay valid).
            for i in to_remove.into_iter().rev() {
                entry.proofs.swap_remove(i);
                self.total_proofs -= 1;
            }

            entry.proofs.push(proof);
            self.total_proofs += 1;
        } else {
            self.data.insert(
                data_root,
                PayloadEntry {
                    data: att_data,
                    proofs: vec![proof],
                },
            );
            self.order.push_back(data_root);
            self.total_proofs += 1;
        }
        // Evict oldest data_roots until under capacity
        while self.total_proofs > self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                if let Some(removed) = self.data.remove(&evicted) {
                    self.total_proofs -= removed.proofs.len();
                }
            } else {
                break;
            }
        }
    }

    /// Insert a batch of (hashed_attestation_data, proof) entries.
    fn push_batch(&mut self, entries: Vec<(HashedAttestationData, SingleMessageAggregate)>) {
        for (hashed, proof) in entries {
            self.push(hashed, proof);
        }
    }

    /// Take all entries, leaving the buffer empty.
    ///
    /// Drains in insertion order (via `self.order`) so downstream consumers
    /// like `promote_new_aggregated_payloads` re-insert into known_payloads
    /// deterministically; `self.data` iteration alone would be RandomState-seeded.
    /// (Fork-choice vote extraction no longer depends on this order: it resolves
    /// same-slot equivocation by canonical attestation-data root, see
    /// `extract_latest_attestations`.)
    fn drain(&mut self) -> Vec<(HashedAttestationData, SingleMessageAggregate)> {
        self.total_proofs = 0;
        let mut result = Vec::with_capacity(self.data.values().map(|e| e.proofs.len()).sum());
        while let Some(data_root) = self.order.pop_front() {
            if let Some(entry) = self.data.remove(&data_root) {
                for proof in entry.proofs {
                    result.push((HashedAttestationData::new(entry.data.clone()), proof));
                }
            }
        }
        result
    }

    /// Return the number of distinct attestation messages in the buffer.
    fn len(&self) -> usize {
        self.data.len()
    }

    /// Return the number of proofs for a given data_root without cloning.
    fn proof_count_for_root(&self, data_root: &H256) -> usize {
        self.data.get(data_root).map_or(0, |e| e.proofs.len())
    }

    /// Return cloned proofs for a given data_root, or empty vec if none.
    fn proofs_for_root(&self, data_root: &H256) -> Vec<SingleMessageAggregate> {
        self.data
            .get(data_root)
            .map_or_else(Vec::new, |e| e.proofs.clone())
    }

    /// Return attestation data entries keyed by data_root.
    fn attestation_data_keys(&self) -> Vec<(H256, AttestationData)> {
        self.data
            .iter()
            .map(|(&root, entry)| (root, entry.data.clone()))
            .collect()
    }

    /// Prune payload entries whose attestation target slot is at or below `finalized_slot`.
    ///
    /// Mirrors leanSpec's `prune_stale_attestation_data`: an entry is stale once its
    /// target checkpoint is finalized — it can no longer contribute to fork choice and
    /// keeping it around only pollutes `existing_proofs_for_data` lookups, occasionally
    /// forcing recursive aggregation when plain XMSS aggregation would suffice.
    ///
    /// Returns the number of data_root entries removed.
    fn prune(&mut self, finalized_slot: u64) -> usize {
        let before = self.data.len();
        let total_proofs = &mut self.total_proofs;
        self.data.retain(|_root, entry| {
            if entry.data.target.slot > finalized_slot {
                true
            } else {
                *total_proofs -= entry.proofs.len();
                false
            }
        });
        let pruned = before - self.data.len();
        if pruned > 0 {
            self.order.retain(|r| self.data.contains_key(r));
        }
        pruned
    }
}

/// Gossip signatures grouped by attestation data.
///
/// Signatures are stored in a `BTreeMap` keyed by validator_id to guarantee
/// ascending iteration order. XMSS aggregate proofs are order-dependent:
/// verification reconstructs pubkeys from the participation bitfield (low-to-high),
/// so aggregation must produce them in the same ascending order.
struct GossipDataEntry {
    data: AttestationData,
    signatures: BTreeMap<u64, ValidatorSignature>,
}

/// Gossip signatures snapshot: (hashed_attestation_data, Vec<(validator_id, signature)>).
pub type GossipSignatureSnapshot = Vec<(HashedAttestationData, Vec<(u64, ValidatorSignature)>)>;

type StorageKey = Vec<u8>;
type StorageEntry = (StorageKey, Vec<u8>);
type BlockRootIndexChanges = (Vec<StorageKey>, Vec<StorageEntry>);

/// The head-vote baseline a proposer scores against: the last
/// `HEAD_VOTE_WINDOW_BLOCKS` blocks of the branch it is extending.
///
/// The two halves answer different questions and are both needed.
///
/// `roots` answers "is this entry's head still in play". A vote naming a head
/// older than the window moves nothing a proposer can influence: the block it
/// names is already buried under the window's worth of descendants, and fork
/// choice settled that stretch of chain before the window opened. Crediting it
/// would also let a vote be packed again once the block that carried it ages
/// out of `votes`, paying a block entry per cycle for weight nobody is
/// contesting.
///
/// `votes` answers "does this branch already carry the vote", so an entry is
/// valued for the weight it would ADD rather than for its whole coverage.
///
/// They come from one walk because they must agree: a root in `roots` whose
/// votes are missing from `votes` reads as a head still in play that nobody
/// has voted on, which is exactly backwards.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadVoteWindow {
    /// Roots of the blocks in the window, the head itself included.
    pub roots: HashSet<H256>,
    /// Latest vote per validator those blocks carry, by the same
    /// latest-message rule fork choice uses.
    pub votes: HashMap<u64, AttestationData>,
}

#[derive(Clone, Default)]
struct ForkChoiceState {
    known_votes: HashMap<u64, AttestationData>,
    new_votes: HashMap<u64, AttestationData>,
}

/// Bounded buffer for gossip signatures with FIFO eviction.
///
/// Groups signatures by attestation data (via data_root). Each distinct
/// attestation message stores the full `AttestationData` plus individual
/// validator signatures in ascending order (required for XMSS aggregation).
///
/// Entries are evicted FIFO (by insertion order of the data_root) when
/// total_signatures exceeds capacity, matching the `PayloadBuffer` pattern.
struct GossipSignatureBuffer {
    data: HashMap<H256, GossipDataEntry>,
    order: VecDeque<H256>,
    capacity: usize,
    total_signatures: usize,
}

impl GossipSignatureBuffer {
    fn new(capacity: usize) -> Self {
        Self {
            data: HashMap::new(),
            order: VecDeque::new(),
            capacity,
            total_signatures: 0,
        }
    }

    /// Insert a gossip signature, FIFO-evicting oldest data_roots when over capacity.
    ///
    /// Last-write-wins: if (validator_id, data_root) already exists, the signature is overwritten.
    fn insert(
        &mut self,
        hashed: HashedAttestationData,
        validator_id: u64,
        signature: ValidatorSignature,
    ) {
        let (data_root, att_data) = hashed.into_parts();

        if let Some(entry) = self.data.get_mut(&data_root) {
            let is_new = entry.signatures.insert(validator_id, signature).is_none();
            if is_new {
                self.total_signatures += 1;
            }
        } else {
            let mut signatures = BTreeMap::new();
            signatures.insert(validator_id, signature);
            self.data.insert(
                data_root,
                GossipDataEntry {
                    data: att_data,
                    signatures,
                },
            );
            self.order.push_back(data_root);
            self.total_signatures += 1;
        }

        // Evict oldest data_roots until under capacity
        while self.total_signatures > self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                if let Some(removed) = self.data.remove(&evicted) {
                    self.total_signatures -= removed.signatures.len();
                }
            } else {
                break;
            }
        }
    }

    /// Delete gossip entries for the given (validator_id, data_root) pairs.
    ///
    /// When all signatures for a data_root are removed, the entry is cleaned up.
    /// Collects emptied roots and batch-cleans the VecDeque in one pass.
    fn delete(&mut self, keys: &[(u64, H256)]) {
        if keys.is_empty() {
            return;
        }
        let mut emptied_roots: HashSet<H256> = HashSet::new();
        for &(vid, data_root) in keys {
            if let Some(entry) = self.data.get_mut(&data_root) {
                if entry.signatures.remove(&vid).is_some() {
                    self.total_signatures -= 1;
                }
                if entry.signatures.is_empty() {
                    self.data.remove(&data_root);
                    emptied_roots.insert(data_root);
                }
            }
        }
        if !emptied_roots.is_empty() {
            self.order.retain(|r| !emptied_roots.contains(r));
        }
    }

    /// Prune gossip signatures for slots <= finalized_slot.
    ///
    /// Returns the number of data_root entries pruned.
    fn prune(&mut self, finalized_slot: u64) -> usize {
        let before = self.data.len();
        self.data.retain(|_root, entry| {
            if entry.data.slot > finalized_slot {
                true
            } else {
                self.total_signatures -= entry.signatures.len();
                false
            }
        });
        let pruned = before - self.data.len();
        if pruned > 0 {
            self.order.retain(|r| self.data.contains_key(r));
        }
        pruned
    }

    /// Returns a snapshot of all gossip signatures grouped by attestation data.
    fn snapshot(&self) -> GossipSignatureSnapshot {
        self.data
            .values()
            .map(|entry| {
                let sigs: Vec<_> = entry
                    .signatures
                    .iter()
                    .map(|(&vid, sig)| (vid, sig.clone()))
                    .collect();
                (HashedAttestationData::new(entry.data.clone()), sigs)
            })
            .collect()
    }

    /// Largest signature count among data groups whose attestation slot is `slot`.
    fn max_group_count_for_slot(&self, slot: u64) -> usize {
        self.data
            .values()
            .filter(|entry| entry.data.slot == slot)
            .map(|entry| entry.signatures.len())
            .max()
            .unwrap_or(0)
    }

    /// Extract per-validator latest attestations from the raw signature pool.
    ///
    /// Votes are processed newest-first with an equal-slot tie broken toward the
    /// larger canonical attestation-data root, so the extracted winner is
    /// independent of arrival or insertion order (leanSpec #1181). This matches the leanSpec
    /// `location == "signatures"` checker, which folds `attestation_signatures`
    /// keeping each validator's canonical-precedence winner.
    fn extract_latest_attestations(&self) -> HashMap<u64, AttestationData> {
        let mut ordered: Vec<(&H256, &GossipDataEntry)> = self.data.iter().collect();
        // Descending by (slot, data_root): the larger tuple is the canonical winner.
        ordered.sort_unstable_by(|a, b| (b.1.data.slot, b.0).cmp(&(a.1.data.slot, a.0)));

        let mut result: HashMap<u64, AttestationData> = HashMap::new();
        for (_data_root, entry) in ordered {
            for &vid in entry.signatures.keys() {
                // Descending order means the first vote seen for a validator wins.
                result.entry(vid).or_insert_with(|| entry.data.clone());
            }
        }
        result
    }

    /// Returns the total number of individual signatures stored.
    fn total_signatures(&self) -> usize {
        self.total_signatures
    }

    /// Returns the number of distinct data_roots.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.data.len()
    }
}

/// Bound on a validator index [`Store::set_latest_message`] accepts in debug
/// builds. Far above any registry this client will meet, far below what a
/// corrupt index would need to exhaust memory: the dense vote table has one slot
/// per index up to the highest seen.
const MAX_PLAUSIBLE_VALIDATOR_INDEX: u64 = 1 << 26;

/// Spare entries [`Store::set_latest_message`] reserves past the index that
/// outgrew the dense vote table, so a registry growing by a few validators an
/// epoch reallocates the table rarely rather than on every new index. The
/// table never shrinks, which is fine because the registry does not either.
const LATEST_MESSAGES_HEADROOM: usize = 1 << 12;

/// The dense vote table's slot for validator `index`.
///
/// The assertion is the tripwire for an index that did not come from a
/// validated attestation; see [`Store::set_latest_message`].
fn latest_message_slot(index: u64) -> usize {
    debug_assert!(
        index < MAX_PLAUSIBLE_VALIDATOR_INDEX,
        "validator index {index} would grow the dense vote table far past any registry"
    );
    usize::try_from(index).expect("validator index fits in usize")
}

/// Grows the vote table's capacity to hold `slot`, plus
/// [`LATEST_MESSAGES_HEADROOM`] spare entries; does nothing when it already
/// holds `slot`.
///
/// Exact growth plus headroom rather than `resize`'s amortized doubling:
/// successive attestations reference validators in no particular order, so the
/// table is first sized by one high index and then doubled by a slightly higher one,
/// leaving about half of a registry-sized table unused for the life of the
/// process.
fn reserve_latest_message_slot(messages: &mut Vec<Option<LatestMessage>>, slot: usize) {
    if messages.capacity() <= slot {
        let target = slot
            .checked_add(1 + LATEST_MESSAGES_HEADROOM)
            .expect("validator index plus headroom fits in usize");
        // `len <= capacity <= slot < target`, so this cannot underflow.
        messages.reserve_exact(target - messages.len());
    }
}

/// How many epoch-boundary [`JustifiedBalances`] snapshots the store keeps.
const JUSTIFIED_BALANCES_CAPACITY: usize = 8;

/// A small cache of [`JustifiedBalances`], keyed by their checkpoint.
///
/// Filled at block import, for the epoch-boundary checkpoint a block makes
/// available, so that the tick which moves the justified checkpoint finds the
/// snapshot already built and the head computation never has to rebuild a
/// state. Eviction is not a plain FIFO, since a network with many forks
/// (several blocks crossing one boundary from different parents) could push
/// the canonical entry out of a FIFO within one epoch:
///
/// 1. when full, the entry with the lowest epoch goes first (ties: the oldest
///    insert), because an old boundary is the least likely to be justified;
/// 2. the entry for the store's current justified checkpoint is never evicted.
#[derive(Default)]
pub(crate) struct JustifiedBalancesCache {
    /// Insert sequence number (for tie-breaking) and the snapshot.
    entries: Vec<(u64, Arc<JustifiedBalances>)>,
    next_sequence: u64,
}

impl JustifiedBalancesCache {
    fn get(&self, checkpoint: &BeaconCheckpoint) -> Option<Arc<JustifiedBalances>> {
        self.entries
            .iter()
            .find(|(_, balances)| balances.checkpoint() == *checkpoint)
            .map(|(_, balances)| Arc::clone(balances))
    }

    /// Adds `balances`, evicting by the policy above if the cache is full.
    /// `current_justified` is the entry that must survive.
    fn insert(&mut self, balances: Arc<JustifiedBalances>, current_justified: &BeaconCheckpoint) {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        let checkpoint = balances.checkpoint();
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|(_, existing)| existing.checkpoint() == checkpoint)
        {
            *entry = (sequence, balances);
            return;
        }
        if self.entries.len() >= JUSTIFIED_BALANCES_CAPACITY {
            let victim = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, (_, entry))| entry.checkpoint() != *current_justified)
                .min_by_key(|(_, (sequence, entry))| (entry.checkpoint().epoch, *sequence))
                .map(|(index, _)| index);
            if let Some(victim) = victim {
                self.entries.swap_remove(victim);
            }
        }
        self.entries.push((sequence, balances));
    }
}

/// Where [`BeaconScratch::fast_confirmation_restart_root`] stands.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartRoot {
    /// Not asked for yet: the previous process's persisted root, if any, is
    /// still to be read.
    #[default]
    Unread,
    /// A root the rule may restore.
    Held(H256),
    /// Nothing to restore: none was persisted, or the held one was dropped.
    Gone,
}

/// Beacon fork-choice state that is per-slot or per-epoch scratch rather than
/// chain history: apart from the entries named below, nothing here
/// survives a restart, and nothing else here is worth the write
/// amplification of persisting.
///
/// `proposer_boost_root` resets every slot, pre-gloas `block_timeliness` is
/// read only by the same-slot reorg helpers, `equivocating_indices` is rebuilt
/// by replaying attester slashings on sync, `latest_messages` is rebuilt by
/// the first epoch of attestations, and `pow_blocks` stands in for a call to
/// an execution client that a restarted node would simply make again.
/// `payload_statuses` is likewise an answer an execution client can be asked
/// for again, and `el_block_hashes` and `payload_links` are caches over data
/// already decodable from the block itself.
///
/// `optimistic_roots` is rebuilt on resume from the Beacon API's persisted
/// execution verdicts (`beacon_api_index`): every pre-gloas block in the
/// unfinalized window whose record still says `NotValidated` is put back. An
/// empty set would read those blocks as validated until a `VALID` verdict
/// for a descendant came, which a restart gives no reason to expect soon.
///
/// `unrealized_justifications` is an exception: it is a write-through
/// cache over `Table::BeaconUnrealizedJustifications`, not scratch that a
/// restart may safely lose. A resumed node does *not* re-import the
/// unfinalized window from its anchor the way a fresh sync would, so a value
/// computed only in memory would be gone for good the moment a pre-restart
/// leaf from an older epoch needed it again, and `get_voting_source` would
/// fail outright rather than recompute it. See
/// [`Store::unrealized_justification`] and
/// [`Store::set_unrealized_justification`].
///
/// Gloas's `verified_payloads` and `block_timeliness` are exceptions too: they
/// live in this scratch for reading, but a gloas block's entries are written
/// through to `Table::ExecutionPayloadEnvelopes` and `Table::BlockTimeliness`,
/// and [`Store::from_db_state`] rebuilds both for every block at or above the
/// finalized one. Losing `verified_payloads` would not error, it would
/// silently drop every full payload branch from fork choice. Losing a
/// `block_timeliness` entry does not error either: a missing entry reads as
/// not timely by either deadline, which quietly changes what
/// `should_apply_proposer_boost` withholds. Pre-gloas timeliness is never
/// persisted: nothing reads it after a restart.
///
/// `payload_timeliness_vote` and `payload_data_availability_vote` stay in
/// memory on purpose. They are the payload timeliness committee's per-slot
/// ballot, read only while the slot they were cast for is being decided. A
/// resumed store reseeds them empty (every member `None`) for each restored
/// gloas block, which is what a block just imported holds, and the next
/// block's payload attestations refill them: the loss lasts about a slot.
///
/// Most of this is uncapped: the per-validator maps are bounded by the
/// validator set, and the per-block ones (`block_timeliness` and gloas's own
/// three) grow with the blocks this process has imported. Three are the
/// exception, `el_block_hashes`, `payload_links` and `optimistic_roots`, each
/// pruned to the unfinalized window by its own `prune_*` method. All three
/// fill on a path that runs for the whole life of the process and has no other
/// way of emptying them: `forkchoiceUpdated` reads the first once per head
/// move, the head walk reads the second for every block it visits, and an
/// execution client doing a long state sync answers `NOT_VALIDATED` to every
/// block, which writes the third once per import. `unrealized_justifications`
/// is bounded too: [`Store::prune_unrealized_justifications`] evicts it along
/// with the table rows it caches.
#[derive(Default)]
pub(crate) struct BeaconScratch {
    pub(crate) proposer_boost_root: H256,
    /// Gloas widens this from one bool to two, `[ATTESTATION_TIMELINESS_INDEX,
    /// PTC_TIMELINESS_INDEX]`: a block is now timed against both the
    /// attestation deadline and the (later) payload-attestation-committee
    /// deadline. Pre-gloas code reads `ATTESTATION_TIMELINESS_INDEX` only,
    /// the same deadline it always checked.
    pub(crate) block_timeliness: HashMap<H256, [bool; NUM_BLOCK_TIMELINESS_DEADLINES]>,
    pub(crate) equivocating_indices: HashSet<u64>,
    /// Dense, indexed by validator index: the vote loop reads votes and
    /// snapshot balances in index order, not hash order. `None` is a validator
    /// that has not voted (or an index below the highest one seen).
    pub(crate) latest_messages: Vec<Option<LatestMessage>>,
    /// The head walk's weights, kept current as `latest_messages` and
    /// `equivocating_indices` change (see [`crate::proto_array`]). Beside them
    /// under the one lock, so a vote and its weight change are one step.
    /// Scratch like its inputs: a restart starts it stale, and the first head
    /// computation rebuilds it from the latest messages it has by then.
    pub(crate) proto_array: ProtoArray,
    /// Epoch-boundary balances, flattened for the vote loop
    /// and keyed by their own checkpoint. A derived cache: a miss is rebuilt
    /// from `checkpoint_states`, so nothing needs to persist it.
    pub(crate) justified_balances: JustifiedBalancesCache,
    pub(crate) pow_blocks: HashMap<H256, PowBlock>,
    /// The Fast Confirmation Rule's variables and the slot of the run that
    /// wrote them. `None` until the first run of this process, and again after
    /// [`Store::reset_fast_confirmation`]; the next run then starts from
    /// `get_fast_confirmation_store`'s conservative values. Not persisted: the
    /// variables are rebuilt within an epoch, as the specification intends for
    /// a restarted node.
    pub(crate) fast_confirmation: Option<(u64, FastConfirmationVariables)>,
    /// The root the last run reported as confirmed (see
    /// `fast_confirmation::run_fast_confirmation`), which `forkchoiceUpdated`'s
    /// safe block reads and [`KEY_BEACON_FAST_CONFIRMED_ROOT`] persists. Not
    /// always the variables' `confirmed_root`: while a restored root wins, it
    /// is that one. Kept as `(slot, root)`, so the safe block's on-chain check
    /// reads the slot without decoding the block.
    pub(crate) fast_confirmed_root: Option<(u64, H256)>,
    /// The root the previous process reported last, which
    /// `get_restart_resilient_confirmed_root` may restore.
    pub(crate) fast_confirmation_restart_root: RestartRoot,
    /// In-memory half of `Table::BeaconUnrealizedJustifications`; see this
    /// struct's own documentation for why this map, unlike its neighbours,
    /// has a persisted backing table.
    pub(crate) unrealized_justifications: HashMap<H256, BeaconCheckpoint>,
    /// Gloas: beacon block roots whose execution payload envelope has been
    /// locally delivered and verified (`on_execution_payload_envelope`'s own
    /// `store.payloads[root] = envelope`), the in-memory index of
    /// `Table::ExecutionPayloadEnvelopes` for `is_payload_verified`'s
    /// membership test. The envelopes themselves are read from the table.
    pub(crate) verified_payloads: HashSet<H256>,
    /// Each imported block's payload link (which rules it is handled under,
    /// and which of its parent's payload branches it builds on), so the head
    /// computation reads both without decoding a block. Written by `on_block`,
    /// and by the head computation itself for a block it finds missing (a block
    /// imported before a restart), the one decode that block ever costs.
    ///
    /// A cache over data already decodable from the block, like
    /// `el_block_hashes`, and bounded the same way: each entry carries its
    /// block's slot, and `prune_beacon_payload_links` drops the ones below
    /// finality. A pruned link is derived again by decoding if anything asks
    /// for it.
    pub(crate) payload_links: HashMap<H256, (u64, BlockPayloadLink)>,
    /// The head node fork choice last picked, as its block root and payload
    /// branch: `Full` when the node is the block with the payload revealed,
    /// `Empty` when it is the block alone. A pre-gloas head is `Full` (see
    /// `fork_choice::get_head_node`).
    ///
    /// The root is stored with the status so a reader can tell whether the
    /// status belongs to the head it sees: the head root lives in the backend
    /// and this does not, so the two cannot be written atomically, and a
    /// status alone could be paired with the wrong root. Readers compare roots
    /// and treat a mismatch as unknown.
    ///
    /// `None` until the first head computation of this process: nothing
    /// persists it, and a resumed directory recomputes it on the first tick
    /// rather than storing a second source of truth for what the head walk
    /// derives. Readers treat `None` as "not known to be `Full`".
    pub(crate) head_node_payload_status: Option<(H256, PayloadStatus)>,
    /// The head node recorded before `head_node_payload_status`'s, for
    /// another root. Fork choice records a new head's status before it
    /// writes the head root, so a snapshot taken between the two still names
    /// the earlier head, whose status this keeps
    /// ([`Store::snapshot_with_head_status`]).
    pub(crate) previous_head_node_payload_status: Option<(H256, PayloadStatus)>,
    /// Gloas: the payload timeliness committee's per-member vote on whether
    /// the block's payload showed up on time, one slot per `PTC_SIZE` index,
    /// `None` until that member votes. Keyed by beacon block root, like
    /// `block_timeliness`.
    pub(crate) payload_timeliness_vote: HashMap<H256, Vec<Option<bool>>>,
    /// Gloas: the payload timeliness committee's per-member vote on whether
    /// the block's blob data was available, the sibling of
    /// `payload_timeliness_vote`.
    pub(crate) payload_data_availability_vote: HashMap<H256, Vec<Option<bool>>>,
    /// Beacon roots imported on an execution client's `NOT_VALIDATED` answer,
    /// against the slot the unfinalized-window bound prunes them by.
    ///
    /// An entry leaves on a later `VALID` or `INVALIDATED` verdict, and, for
    /// the ones that get neither, on finality. Bounded like `el_block_hashes`
    /// and for the same kind of reason: an execution client stuck on `SYNCING`
    /// answers `NOT_VALIDATED` to every block, and without
    /// `prune_beacon_optimistic_roots` nothing would ever take those entries
    /// back out.
    ///
    /// Read through [`Store::is_beacon_optimistic`] by
    /// `fork_choice::mark_validated`'s ancestor walk, by the Beacon API (every
    /// `execution_optimistic` response field, `/eth/v1/node/syncing` and
    /// `/eth/v1/node/health`, and the validator endpoints that refuse with a
    /// `503` rather than hand out a vote for an unvalidated block), and by the
    /// chain events that carry the same field.
    pub(crate) optimistic_roots: HashMap<H256, u64>,
    /// The roots of beacon blocks parked by [`Store::insert_pending_block`]
    /// (waiting for a parent or for custody columns), by `(slot, proposer)`:
    /// blocks this node holds that `LiveChain` does not list, which the
    /// Beacon API's equivocation check
    /// ([`Store::has_pending_competing_block`]) must still see.
    ///
    /// Bounded (see [`PendingProposers`]), restored on resume from the
    /// durable rows written with each parked block, and pruned below the
    /// finalized slot ([`Store::prune_pending_block_proposers`]).
    pub(crate) pending_block_proposers: PendingProposers,
    /// Payload statuses keyed by execution block hash, standing in for a call
    /// to an execution client exactly as `pow_blocks` does. Written only by
    /// the `sync/optimistic` fixture runner's `on_payload_info` step; the
    /// production path carries its verdict as an `on_block` parameter instead.
    pub(crate) payload_statuses: HashMap<ExecutionBlockHash, PayloadStatusV1>,
    /// Beacon root to `(slot, execution block hash)`. A cache, not a source of
    /// truth: every entry is recoverable by decoding the block. Filled at
    /// import, for the checkpoint anchor (the one block never imported), and on
    /// resume for the unfinalized window. Unlike its
    /// neighbours it *is* bounded, by `prune_beacon_el_block_hashes`, because
    /// forkchoiceUpdated reads it once per head move for the whole life of the
    /// process.
    pub(crate) el_block_hashes: HashMap<H256, (u64, ExecutionBlockHash)>,
    /// Gloas: the execution client's verdict on each beacon block's payload,
    /// against the block's slot for pruning. Keyed by beacon root because a
    /// gloas block's payload hash lives in its bid and envelope rather than in
    /// `el_block_hashes`. Read by the attestation gossip rules as the
    /// specification's `block_payload_statuses`; an absent root reads as
    /// `NOT_VALIDATED`.
    pub(crate) block_payload_statuses: HashMap<H256, (u64, PayloadStatusEnum)>,
    /// Gloas: beacon root to `(slot, milliseconds past genesis the block's
    /// envelope reached this node)`. What the payload timeliness committee's
    /// `payload_present` is decided from: the specification's vote is "an
    /// envelope was seen before `get_payload_due_ms()` into the slot", and
    /// nothing else this store keeps records *when*. A cache like
    /// `el_block_hashes`, not chain history, and pruned with it by
    /// `prune_beacon_el_block_hashes`; a restart forgets it, which can only
    /// turn a late `payload_present` into `false` for the one slot in flight.
    pub(crate) envelope_seen_ms: HashMap<H256, (u64, u64)>,
    /// The finalized root and where its `execution_optimistic` flag is read
    /// from, remembered so finality's sweep does not walk for it on every
    /// tick. See `Store::finalized_verdict_source`.
    pub(crate) finalized_verdict_source: Option<(H256, VerdictSource)>,
    /// What the Beacon API's fork-choice debug snapshot reports per block
    /// beyond its weight (see [`crate::fork_choice_snapshot`]): recorded at
    /// import, refilled on resume for the unfinalized window (hashes only),
    /// and pruned at finality by [`Store::prune_fork_choice_records`].
    pub(crate) fork_choice_records:
        HashMap<H256, crate::fork_choice_snapshot::ForkChoiceNodeRecord>,
}

/// Encode a LiveChain key (slot, root) to bytes.
/// Layout: slot (8 bytes big-endian) || root (32 bytes)
/// Big-endian ensures lexicographic ordering matches numeric ordering.
///
/// Also the key of `States` and `StateDiffs`, where the slot is the slot of the
/// block the state belongs to (see [`block_slot`]).
pub(crate) fn encode_slot_root_key(slot: u64, root: &H256) -> Vec<u8> {
    let mut result = slot.to_be_bytes().to_vec();
    result.extend_from_slice(&root.0);
    result
}

/// Decode a slot||root key (LiveChain / BlockProof) from bytes.
fn decode_slot_root_key(bytes: &[u8]) -> (u64, H256) {
    let slot = u64::from_be_bytes(bytes[..8].try_into().expect("valid slot bytes"));
    let root = H256::from_slice(&bytes[8..]);
    (slot, root)
}

/// Encode a `Table::BeaconUnrealizedJustifications` value: the block's own
/// slot (8 bytes big-endian, matching [`encode_slot_root_key`]'s convention,
/// though nothing here depends on byte order since this is a value rather
/// than a key), then the checkpoint's SSZ.
///
/// The slot rides in the value rather than the key; see the table's own doc
/// comment (`crates/storage/src/api/tables.rs`) for why keying by root alone
/// is what keeps [`Store::unrealized_justification`] a single point read.
fn encode_unrealized_justification_value(slot: u64, checkpoint: BeaconCheckpoint) -> Vec<u8> {
    let mut bytes = slot.to_be_bytes().to_vec();
    bytes.extend_from_slice(&checkpoint.to_ssz());
    bytes
}

/// The inverse of [`encode_unrealized_justification_value`].
fn decode_unrealized_justification_value(bytes: &[u8]) -> (u64, BeaconCheckpoint) {
    let slot = u64::from_be_bytes(bytes[..8].try_into().expect("valid slot bytes"));
    let checkpoint = BeaconCheckpoint::from_ssz_bytes(&bytes[8..]).expect("valid checkpoint");
    (slot, checkpoint)
}

fn encode_block_root_key(slot: u64) -> Vec<u8> {
    slot.to_be_bytes().to_vec()
}

/// The length of every [`data_column_key`]: slot, root, column index.
const DATA_COLUMN_KEY_LEN: usize = 8 + HASH_SIZE + 8;

/// The key one sidecar is stored under: slot, then block root, then column.
///
/// Extends [`encode_slot_root_key`]'s slot||root pair with the column index,
/// so a block's sidecars share the same slot-major prefix `LiveChain` and
/// `BlockProof` already use, and a prefix scan over just that pair (see
/// [`data_column_block_prefix`]) recovers every column of one block.
fn data_column_key(slot: u64, block_root: &H256, column_index: u64) -> Vec<u8> {
    let mut key = encode_slot_root_key(slot, block_root);
    key.extend_from_slice(&column_index.to_be_bytes());
    key
}

/// The prefix every sidecar of one block shares: its slot||root pair.
fn data_column_block_prefix(slot: u64, block_root: &H256) -> Vec<u8> {
    encode_slot_root_key(slot, block_root)
}

/// Encodes a beacon `BlockHeaders` value: the block's fork selector, then the
/// variant's own SSZ.
///
/// The same tag-then-payload shape as [`encode_state_value`], and for the same
/// reason: a beacon block's shape varies by fork, and SSZ carries no type tag
/// of its own.
fn encode_beacon_block_value(block: &SignedBeaconBlock) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.push(block.fork_name().selector());
    bytes.extend_from_slice(&block.to_ssz());
    bytes
}

/// [`decode_beacon_block_value`], returning `None` for a value that does not
/// decode rather than panicking, for readers that report corruption as an
/// error (the Beacon API and its index backfill).
pub(crate) fn try_decode_beacon_block_value(bytes: &[u8]) -> Option<SignedBeaconBlock> {
    let (tag, ssz) = bytes.split_first()?;
    let fork = ForkName::from_selector(*tag)?;
    SignedBeaconBlock::from_ssz(fork, ssz).ok()
}

/// The bytes [`ValidatedRawBlockCache`] holds at most, across every row.
const VALIDATED_RAW_BLOCK_CACHE_BYTES: usize = 32 << 20;

/// A row longer than this is decoded on every raw read instead of being kept:
/// one such block would push out the many ordinary ones the cache is for.
const VALIDATED_RAW_BLOCK_MAX_ENTRY_BYTES: usize = 4 << 20;

/// Beacon `BlockHeaders` rows, byte for byte (fork tag included), that
/// [`SignedBeaconBlock::from_ssz`] has decoded under the fork their tag names,
/// so [`Store::get_signed_block_raw_ssz`] can serve a row it has already
/// checked without decoding it again.
///
/// An entry only ever says "these exact bytes decode". A reader still reads the
/// live row and uses an entry only when it equals that row byte for byte, so a
/// row deleted, rewritten or corrupted after it was kept is never answered from
/// here: a deleted row reads as absent, and a changed one is decoded again.
///
/// Least recently used rows are evicted to keep the total at or under
/// `budget` bytes; a row longer than `max_entry` is not kept at all.
pub(crate) struct ValidatedRawBlockCache {
    entries: LruCache<H256, Arc<[u8]>>,
    /// The summed length of every kept row.
    bytes: usize,
    budget: usize,
    max_entry: usize,
}

impl ValidatedRawBlockCache {
    fn new(budget: usize, max_entry: usize) -> Self {
        Self {
            entries: LruCache::unbounded(),
            bytes: 0,
            budget,
            max_entry,
        }
    }

    /// The row kept for `root`, marked as just used.
    fn get(&mut self, root: &H256) -> Option<Arc<[u8]>> {
        self.entries.get(root).cloned()
    }

    /// Keeps `row` as `root`'s decoded row, replacing what was kept for it.
    fn insert(&mut self, root: H256, row: Arc<[u8]>) {
        if row.len() > self.max_entry || row.len() > self.budget {
            // Whatever was kept for this root is not the live row any more.
            self.remove(&root);
            return;
        }
        let len = row.len();
        if let Some(replaced) = self.entries.put(root, row) {
            self.bytes -= replaced.len();
        }
        self.bytes += len;
        // The row just kept is the most recently used, and fits the budget on
        // its own, so it is never the one evicted.
        while self.bytes > self.budget {
            let Some((_, evicted)) = self.entries.pop_lru() else {
                break;
            };
            self.bytes -= evicted.len();
        }
    }

    fn remove(&mut self, root: &H256) {
        if let Some(removed) = self.entries.pop(root) {
            self.bytes -= removed.len();
        }
    }
}

impl Default for ValidatedRawBlockCache {
    fn default() -> Self {
        Self::new(
            VALIDATED_RAW_BLOCK_CACHE_BYTES,
            VALIDATED_RAW_BLOCK_MAX_ENTRY_BYTES,
        )
    }
}

/// The inverse of [`encode_beacon_block_value`].
///
/// Panics on a value this build cannot tag-decode, matching every other read
/// in this file: `from_db_state` has already rejected a directory of the wrong
/// format version, so anything reaching here is corruption rather than an old
/// database.
fn decode_beacon_block_value(bytes: &[u8]) -> SignedBeaconBlock {
    let (tag, ssz) = bytes.split_first().expect("value is never empty");
    let fork = ForkName::from_selector(*tag).expect("value carries a known fork selector");
    SignedBeaconBlock::from_ssz(fork, ssz).expect("valid signed block")
}

/// The bid's two payload hashes of the block stored under `root` in `view`:
/// the payload it builds on (`parent_block_hash`) and the one it commits its
/// own to (`block_hash`). `None` when no block is stored under `root`, or
/// before gloas.
///
/// A row that does not decode, or decodes as a lean block, which a beacon
/// directory never holds, is [`Error::CorruptBlock`] rather than a panic: a
/// peer's range request reaches this.
fn stored_bid_hashes(view: &dyn StorageReadView, root: H256) -> Result<Option<BidHashes>, Error> {
    let Some(bytes) = view.get(Table::BlockHeaders, &root.to_ssz())? else {
        return Ok(None);
    };
    let block = try_decode_beacon_block_value(&bytes).ok_or(Error::CorruptBlock(root))?;
    match block {
        SignedBeaconBlock::Gloas(block) => {
            let bid = &block.message.body.signed_execution_payload_bid.message;
            Ok(Some(BidHashes {
                builds_on: bid.parent_block_hash,
                commits_to: bid.block_hash,
            }))
        }
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_)
        | SignedBeaconBlock::Deneb(_)
        | SignedBeaconBlock::Electra(_)
        | SignedBeaconBlock::Fulu(_) => Ok(None),
        SignedBeaconBlock::Lean(_) => Err(Error::CorruptBlock(root)),
    }
}

/// The first canonical block in `view`'s index at or after `slot`, when it is
/// at or below the head's `head_slot`: the successor of a window's last
/// block, found with one seek however long the gap to it. The index has no
/// row for an empty slot, and probing them one by one would cost a read per
/// slot of whatever gap the chain has, which no request count bounds.
fn next_canonical_block(
    view: &dyn StorageReadView,
    slot: u64,
    head_slot: u64,
) -> Result<Option<(u64, H256)>, Error> {
    let Some((key, root)) =
        view.first_at_or_after(Table::BlockRoots, &encode_block_root_key(slot))?
    else {
        return Ok(None);
    };
    let slot = <[u8; 8]>::try_from(key.as_ref())
        .map(u64::from_be_bytes)
        .map_err(|_| Error::CorruptIndex("block root index key".to_string()))?;
    let root = H256::from_ssz_bytes(&root)
        .map_err(|_| Error::CorruptIndex(format!("block root of slot {slot}")))?;
    Ok((slot <= head_slot).then_some((slot, root)))
}

/// [`stored_bid_hashes`]: all a range answer keeps of a gloas block it
/// decodes.
#[derive(Debug, Clone, Copy)]
struct BidHashes {
    /// The bid's `parent_block_hash`.
    builds_on: ExecutionBlockHash,
    /// The bid's `block_hash`.
    commits_to: ExecutionBlockHash,
}

/// How many times [`Store::snapshot_with_head_status`] reads the recorded
/// head status and opens a snapshot, looking for the snapshot head's status.
const HEAD_STATUS_ATTEMPTS: usize = 3;

/// A snapshot view with its own head and that head's node, as
/// [`Store::snapshot_with_head_status`] pairs them.
struct HeadSnapshot<'a> {
    view: Box<dyn StorageReadView + 'a>,
    /// The view's `KEY_HEAD`.
    head_root: Option<H256>,
    /// Whether fork choice picked `head_root`'s FULL node.
    head_is_full: bool,
}

/// What makes a stored envelope's payload part of the canonical chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PayloadLink {
    /// The next canonical block's bid builds on this `parent_block_hash`: the
    /// payload is on the chain when its own `block_hash` equals it.
    BuiltOnBy(ExecutionBlockHash),
    /// The block is the head and fork choice picked its FULL node.
    FullHead,
}

/// A block whose envelope [`CanonicalEnvelopes`] has yet to read.
#[derive(Debug, Clone, Copy)]
struct EnvelopeCandidate {
    slot: u64,
    root: H256,
    link: PayloadLink,
}

/// Decodes the envelope row of the block `root` at `slot`, as a check on
/// bytes about to go on the wire as they are.
///
/// A requester that cannot decode one chunk drops the whole answer, the
/// envelopes that came before it included. So a row is decoded before it is
/// handed over, whether or not anything is read out of it, and one that does
/// not decode is an error the answer can end at.
fn decode_stored_envelope(
    slot: u64,
    root: &H256,
    ssz: &[u8],
) -> Result<gloas::SignedExecutionPayloadEnvelope, Error> {
    gloas::SignedExecutionPayloadEnvelope::from_ssz_bytes(ssz).map_err(|err| {
        let root = ShortRoot(&root.0);
        let reason = format!(
            "the stored execution payload envelope of block {root} at slot {slot} does not decode: {err:?}"
        );
        Error::Storage(reason.into())
    })
}

/// One envelope out of [`CanonicalEnvelopes`], as it goes on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEnvelope {
    /// The slot of the block the envelope fulfills, which is also its
    /// payload's `slot_number`.
    pub slot: u64,
    /// The `SignedExecutionPayloadEnvelope`'s SSZ encoding, exactly as stored.
    pub ssz: Vec<u8>,
}

/// The canonical chain's envelopes for a slot window, in ascending slot order,
/// read from the store one at a time.
///
/// [`Store::canonical_execution_payload_envelopes`] decides which blocks are
/// on the chain and what each payload must be built on, from a single view,
/// without touching the envelope table; this then reads envelope rows as
/// [`Iterator::next`] is called, stopping at the first that is on the chain.
/// An execution payload can be megabytes, so a caller that stops early (a
/// response byte budget, a closed stream) never loads the rows it does not
/// send, and holds one envelope at a time rather than the window.
///
/// The rows are read after the view that planned them is gone. That is sound
/// because the plan fixes the chain, and a row is judged only by its payload's
/// `block_hash`, which a later write cannot change: a block's `slot || root`
/// row only ever holds an envelope checked against that block's bid, which
/// names the hash. A row may be written again (an envelope delivered again is
/// recorded again), with the same payload. A row deleted since (a payload the
/// execution client found invalid, [`Store::remove_verified_payload`]) is
/// skipped, which leaves a gap in the answer.
///
/// Reading never panics, unlike the plan: an answer is read on the stream's
/// own task, where a panic takes the swarm down. A row that fails to read or
/// decode comes out as an `Err`.
#[derive(Clone)]
pub struct CanonicalEnvelopes {
    backend: Arc<dyn StorageBackend>,
    candidates: VecDeque<EnvelopeCandidate>,
}

impl CanonicalEnvelopes {
    /// How many blocks are still to be looked at: the most this can still
    /// yield, since a block may turn out to hold no envelope, or one the
    /// chain did not build on.
    pub fn remaining(&self) -> usize {
        self.candidates.len()
    }

    /// Reads `candidate`'s envelope: `None` when the row is gone, or when the
    /// payload it carries is not the one the chain went on to build on.
    fn read(&self, candidate: EnvelopeCandidate) -> Result<Option<StoredEnvelope>, Error> {
        let EnvelopeCandidate { slot, root, link } = candidate;
        let key = encode_slot_root_key(slot, &root);
        let view = self.backend.begin_read()?;
        let Some(ssz) = view.get(Table::ExecutionPayloadEnvelopes, &key)? else {
            return Ok(None);
        };
        // Every row is decoded, the head's too, though only a successor's bid
        // needs a field out of it; see `decode_stored_envelope`.
        let envelope = decode_stored_envelope(slot, &root, &ssz)?;
        let on_chain = match link {
            PayloadLink::FullHead => true,
            PayloadLink::BuiltOnBy(parent_block_hash) => {
                envelope.message.payload.block_hash == parent_block_hash
            }
        };
        Ok(on_chain.then_some(StoredEnvelope { slot, ssz }))
    }
}

impl Iterator for CanonicalEnvelopes {
    type Item = Result<StoredEnvelope, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(candidate) = self.candidates.pop_front() {
            match self.read(candidate) {
                Ok(Some(envelope)) => return Some(Ok(envelope)),
                Ok(None) => continue,
                Err(err) => return Some(Err(err)),
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining()))
    }
}

/// The stored envelopes of a list of blocks, in the order the blocks were
/// named, read from the store one at a time.
///
/// What [`Store::execution_payload_envelopes_of`] returns, and
/// [`CanonicalEnvelopes`]' counterpart for a request that names its blocks:
/// there is no chain rule to apply, so nothing is read out of a row. It is
/// decoded all the same, as a check on bytes that go on the wire as stored
/// ([`decode_stored_envelope`]). The same holds otherwise: one row is read
/// per [`Iterator::next`], a block with no envelope is passed over, and a row
/// that fails to read or decode comes out as an `Err` rather than a panic.
#[derive(Clone)]
pub struct EnvelopesOfBlocks {
    backend: Arc<dyn StorageBackend>,
    /// Each block's slot and root: its row's key.
    blocks: VecDeque<(u64, H256)>,
}

impl EnvelopesOfBlocks {
    /// How many blocks are still to be looked at: the most this can still
    /// yield.
    pub fn remaining(&self) -> usize {
        self.blocks.len()
    }

    fn read(&self, slot: u64, root: &H256) -> Result<Option<StoredEnvelope>, Error> {
        let view = self.backend.begin_read()?;
        let key = encode_slot_root_key(slot, root);
        let Some(ssz) = view.get(Table::ExecutionPayloadEnvelopes, &key)? else {
            return Ok(None);
        };
        decode_stored_envelope(slot, root, &ssz)?;
        Ok(Some(StoredEnvelope { slot, ssz }))
    }
}

impl Iterator for EnvelopesOfBlocks {
    type Item = Result<StoredEnvelope, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some((slot, root)) = self.blocks.pop_front() {
            match self.read(slot, &root) {
                Ok(Some(envelope)) => return Some(Ok(envelope)),
                Ok(None) => continue,
                Err(err) => return Some(Err(err)),
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining()))
    }
}

impl std::fmt::Debug for EnvelopesOfBlocks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopesOfBlocks")
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for CanonicalEnvelopes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CanonicalEnvelopes")
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}

/// One block out of [`StoredBlocks`], as it goes on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlock {
    pub root: H256,
    /// The fork its row is tagged with, which its bytes decode as.
    pub fork: ForkName,
    /// The `SignedBeaconBlock`'s SSZ encoding, exactly as stored.
    pub ssz: Vec<u8>,
}

/// This node's answer to a block request, by range or by root, on either
/// chain, planned as the roots to send and read from the store one block per
/// [`Iterator::next`].
///
/// The plan is made up front ([`Store::canonical_beacon_blocks`],
/// [`Store::beacon_blocks_of`], and on lean [`Store::canonical_blocks`],
/// [`Store::blocks_of`]) and holds roots only, so the answer is never
/// in memory whole: a block is read, through
/// [`Store::get_admitted_block_raw_ssz`], only when its turn comes, and a
/// caller that stops early (a closed stream) never reads the rest. A block is
/// content-addressed by its root, so the rows read later are the blocks the
/// plan named, whatever the canonical index says by then. A root with no row
/// is passed over, as a request naming a block this node does not hold
/// allows (on lean, so is a block whose proof was pruned), and so is one that
/// was never admitted or that an `INVALID` verdict took out of fork choice
/// ([`Store::has_admitted_block`]): a peer chooses the roots it asks for, and
/// a parked block has not been checked. A beacon row that
/// fails to read, or whose bytes do not decode as the fork they are tagged
/// with, comes out as an `Err`, never a panic: an answer is read on the
/// stream's own task. Lean's reassembly still panics on a row that does not
/// decode, so its reader runs each read where a panic ends only that answer.
#[derive(Clone)]
pub struct StoredBlocks {
    store: Store,
    roots: VecDeque<H256>,
}

impl StoredBlocks {
    /// How many blocks are still to be looked at: the most this can still
    /// yield.
    pub fn remaining(&self) -> usize {
        self.roots.len()
    }

    /// The rest of the plan, leaving this one empty: for a caller that moves
    /// the plan to a blocking task for one read and back.
    pub fn take_remaining(&mut self) -> Self {
        Self {
            store: self.store.clone(),
            roots: std::mem::take(&mut self.roots),
        }
    }
}

impl Iterator for StoredBlocks {
    type Item = Result<StoredBlock, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(root) = self.roots.pop_front() {
            match self.store.get_admitted_block_raw_ssz(&root) {
                Ok(Some((fork, ssz))) => return Some(Ok(StoredBlock { root, fork, ssz })),
                Ok(None) => continue,
                Err(err) => return Some(Err(err)),
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining()))
    }
}

impl std::fmt::Debug for StoredBlocks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredBlocks")
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}

/// One stored data column sidecar, as it goes on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDataColumn {
    /// The slot of the block the sidecar belongs to: what its chunk's context
    /// bytes are computed from, and the fork its bytes are shaped by.
    pub slot: u64,
    /// The root of the block the row is keyed under.
    pub root: H256,
    /// The column the row is keyed under.
    pub index: u64,
    /// The sidecar's SSZ encoding, exactly as stored.
    ///
    /// Not checked against the key it was read from: a caller serving it
    /// decodes it and compares its slot, column and block root with
    /// [`Self::slot`], [`Self::index`] and [`Self::root`] before it goes out,
    /// since a row corrupted at rest would otherwise be served as a valid
    /// answer.
    pub ssz: Vec<u8>,
}

/// One block's share of a [`StoredDataColumns`] answer: the columns still to
/// look up for it, from `next` on.
#[derive(Debug, Clone)]
struct BlockColumns {
    slot: u64,
    root: H256,
    columns: Arc<[u64]>,
    next: usize,
}

/// What one lookup of a [`StoredDataColumns`] answer found.
enum ColumnLookup {
    /// Nothing is left to look up, or the limit is spent.
    Done,
    /// The column is not stored, and is passed over.
    Miss,
    /// A stored row, or the read that failed.
    Row(Result<StoredDataColumn, Error>),
}

/// The stored sidecars a data column request names, read from the store as
/// they go on the wire.
///
/// What [`Store::canonical_data_column_sidecars`] and
/// [`Store::data_column_sidecars_of`] return. The planner fixes which blocks
/// and which columns answer the request, from one view, without reading a
/// single sidecar; this then reads them by point lookup, a bounded batch at a
/// time ([`Self::next_batch`]) or one per [`Iterator::next`]. So the answer is
/// never in memory whole (a full range is up to
/// `MAX_REQUEST_DATA_COLUMN_SIDECARS` sidecars, hundreds of megabytes), a
/// caller that stops early never reads the rest, and no row is encoded again:
/// the bytes go out as stored.
///
/// A column this node does not hold is a miss, and is passed over: the answer
/// carries what is stored, as the protocols allow. At most `limit` sidecars
/// come out, the request's `MAX_REQUEST_DATA_COLUMN_SIDECARS` bound.
///
/// Rows are read after the planning view is gone, which is sound because a
/// row is never rewritten with other bytes: its key names the block and the
/// column, and only a sidecar verified against that block is stored under it.
/// A row pruned since is a miss like any other.
///
/// Reading never panics: an answer is read on the stream's own task, where a
/// panic takes the swarm down. A row that fails to read comes out as an
/// `Err`, and ends the answer: nothing after it is looked up.
#[derive(Clone)]
pub struct StoredDataColumns {
    backend: Arc<dyn StorageBackend>,
    /// The store's config, whose fork schedule tells which fork a row's
    /// bytes are shaped by ([`Self::next_checked_batch`]).
    config: Arc<Config>,
    blocks: VecDeque<BlockColumns>,
    /// How many more sidecars may come out.
    limit: usize,
}

impl StoredDataColumns {
    fn new(
        backend: Arc<dyn StorageBackend>,
        config: Arc<Config>,
        blocks: VecDeque<BlockColumns>,
        limit: usize,
    ) -> Self {
        Self {
            backend,
            config,
            blocks,
            limit,
        }
    }

    /// How many lookups are still to be made, capped by what may still come
    /// out: the most this can still yield, since any lookup may miss.
    pub fn remaining(&self) -> usize {
        let lookups: usize = self
            .blocks
            .iter()
            .map(|block| block.columns.len().saturating_sub(block.next))
            .sum();
        lookups.min(self.limit)
    }

    /// Whether nothing more can come out.
    pub fn is_exhausted(&self) -> bool {
        self.remaining() == 0
    }

    /// Move the rest of the answer out, leaving an exhausted one in its
    /// place: for a caller holding it by `&mut` that reads it on another
    /// thread and puts what is left back.
    ///
    /// Not named `take`: by value, `Iterator::take` would win method
    /// resolution over an inherent `&mut self` method of that name.
    pub fn take_remaining(&mut self) -> Self {
        let exhausted = Self::new(
            Arc::clone(&self.backend),
            Arc::clone(&self.config),
            VecDeque::new(),
            0,
        );
        std::mem::replace(self, exhausted)
    }

    /// Up to `max_rows` stored rows, from at most `max_lookups` lookups, all
    /// through one read view.
    ///
    /// Both bounds hold whatever is stored: `max_rows` bounds what the batch
    /// holds in memory, and `max_lookups` bounds the work of a batch that
    /// mostly misses (a node asked for columns it never custodied). A batch
    /// ends at the first read that fails, which comes last and ends the
    /// answer. An empty batch with [`Self::is_exhausted`] false is a run of
    /// misses: ask again.
    pub fn next_batch(
        &mut self,
        max_rows: usize,
        max_lookups: usize,
    ) -> Vec<Result<StoredDataColumn, Error>> {
        let mut rows = Vec::new();
        if self.is_exhausted() || max_rows == 0 || max_lookups == 0 {
            return rows;
        }
        let backend = Arc::clone(&self.backend);
        let view = match backend.begin_read() {
            Ok(view) => view,
            Err(err) => {
                self.limit = 0;
                rows.push(Err(Error::Storage(err)));
                return rows;
            }
        };
        for _ in 0..max_lookups {
            match self.lookup(view.as_ref()) {
                ColumnLookup::Done => break,
                ColumnLookup::Miss => {}
                ColumnLookup::Row(row) => {
                    let failed = row.is_err();
                    rows.push(row);
                    if failed || rows.len() >= max_rows {
                        break;
                    }
                }
            }
        }
        rows
    }

    /// [`Self::next_batch`], with every row checked before it is handed out:
    /// it must decode as the fork its slot names
    /// ([`Error::UndecodableDataColumn`] otherwise), and the sidecar it holds
    /// must name the slot, block root and column it is keyed under
    /// ([`Error::MisplacedDataColumn`] otherwise).
    ///
    /// For a caller serving the rows to a peer: a row corrupted at rest, or
    /// written under another key, would otherwise go out as a valid answer
    /// and cost this node the peer's score. Each row is decoded on its own
    /// and dropped once checked, so the batch holds the stored bytes only.
    /// A row that fails the check comes last, as a failed read does, and ends
    /// the answer.
    pub fn next_checked_batch(
        &mut self,
        max_rows: usize,
        max_lookups: usize,
    ) -> Vec<Result<StoredDataColumn, Error>> {
        let mut rows = self.next_batch(max_rows, max_lookups);
        for position in 0..rows.len() {
            // A failed read is already the batch's last row, and has already
            // ended the answer.
            let Ok(row) = &rows[position] else {
                break;
            };
            if let Err(failure) = check_stored_column(&self.config, row) {
                rows[position] = Err(failure);
                rows.truncate(position + 1);
                self.limit = 0;
                break;
            }
        }
        rows
    }

    /// Make the next lookup through `view`.
    fn lookup(&mut self, view: &dyn StorageReadView) -> ColumnLookup {
        loop {
            if self.limit == 0 {
                return ColumnLookup::Done;
            }
            let Some(block) = self.blocks.front_mut() else {
                return ColumnLookup::Done;
            };
            let Some(&index) = block.columns.get(block.next) else {
                self.blocks.pop_front();
                continue;
            };
            block.next += 1;
            let (slot, root) = (block.slot, block.root);
            return match view.get(Table::DataColumns, &data_column_key(slot, &root, index)) {
                Ok(Some(ssz)) => {
                    self.limit -= 1;
                    ColumnLookup::Row(Ok(StoredDataColumn {
                        slot,
                        root,
                        index,
                        ssz,
                    }))
                }
                Ok(None) => ColumnLookup::Miss,
                Err(err) => {
                    // The answer ends at a failed read: nothing after it is
                    // looked up.
                    self.limit = 0;
                    ColumnLookup::Row(Err(Error::Storage(err)))
                }
            };
        }
    }
}

/// Decode a stored sidecar row as the fork `slot`'s epoch names under
/// `config`'s schedule: what [`Store::decode_data_column_sidecar`] does, for a
/// caller holding only the config.
fn decode_column_row(
    config: &Config,
    slot: u64,
    encoded: &[u8],
) -> Result<DataColumnSidecar, Error> {
    let fork = config.fork_at_epoch(slot / slots_per_epoch());
    DataColumnSidecar::from_ssz(fork, encoded)
        .map_err(|_| Error::UndecodableDataColumn { slot, fork })
}

/// Whether `row` holds a sidecar that decodes and names the slot, block root
/// and column it is keyed under: [`StoredDataColumns::next_checked_batch`]'s
/// check.
fn check_stored_column(config: &Config, row: &StoredDataColumn) -> Result<(), Error> {
    let sidecar = decode_column_row(config, row.slot, &row.ssz)?;
    if sidecar.slot() != row.slot
        || sidecar.index() != row.index
        || sidecar.block_root() != row.root
    {
        return Err(Error::MisplacedDataColumn {
            slot: row.slot,
            root: row.root,
            index: row.index,
        });
    }
    Ok(())
}

impl Iterator for StoredDataColumns {
    type Item = Result<StoredDataColumn, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.is_exhausted() {
            return None;
        }
        let backend = Arc::clone(&self.backend);
        let view = match backend.begin_read() {
            Ok(view) => view,
            Err(err) => {
                self.limit = 0;
                return Some(Err(Error::Storage(err)));
            }
        };
        loop {
            match self.lookup(view.as_ref()) {
                ColumnLookup::Done => return None,
                ColumnLookup::Miss => continue,
                ColumnLookup::Row(row) => return Some(row),
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining()))
    }
}

impl std::fmt::Debug for StoredDataColumns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredDataColumns")
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}

/// `root`'s slot on a beacon chain, read without a `Store`, for the writer
/// thread's anchor decision.
///
/// `None` when no block is on record for `root`, which is how the store's
/// first-ever beacon state is recognised: it has no parent block, so there is
/// no base to diff against and it is always a snapshot.
///
/// Beacon directories only: the row is a tagged [`SignedBeaconBlock`], which
/// is the wrong shape for a lean directory's bare [`BlockHeader`]. Use
/// [`block_slot`] when the chain is not known statically.
pub(crate) fn beacon_block_slot(backend: &dyn StorageBackend, root: &H256) -> Option<u64> {
    let view = backend.begin_read().expect("read view");
    block_slot_in(view.as_ref(), Chain::Beacon, root)
}

/// The fork of the beacon block stored under `root`, from its row's tag;
/// `None` when no block is on record. For [`Store::restore_beacon_scratch`].
fn beacon_block_fork(view: &dyn StorageReadView, root: &H256) -> Option<ForkName> {
    view.get(Table::BlockHeaders, &root.to_ssz())
        .expect("get")
        .and_then(|bytes| bytes.first().copied())
        .and_then(ForkName::from_selector)
}

/// Whether the persisted execution verdict on `root`'s payload is still
/// `NotValidated`: a pre-gloas block that was optimistic when the process
/// stopped. A record that cannot be read counts as one, the cautious answer,
/// since the next `VALID` verdict clears it either way.
fn unvalidated_pre_gloas_payload(view: &dyn StorageReadView, root: &H256) -> bool {
    match Store::read_execution_verdict(view, root) {
        Ok(Some(ExecutionVerdict::NotValidated)) => true,
        Ok(Some(ExecutionVerdict::Valid | ExecutionVerdict::Invalid) | None) => false,
        Err(err) => {
            warn!(%err, %root, "Reading a persisted execution verdict failed; restoring it as optimistic");
            true
        }
    }
}

/// The fixed part of a `SignedBeaconBlock`'s SSZ in every fork so far: the
/// four-byte offset to `message`, then the 96-byte signature. The offset a
/// well-formed row names is at least this, and a fork that grows the fixed
/// part only raises it.
const SIGNED_BEACON_BLOCK_MIN_FIXED_LEN: usize = 4 + 96;

/// Reads a beacon block's slot straight out of a `BlockHeaders` value, without
/// decoding the block.
///
/// The value is a fork selector byte followed by the SSZ of a
/// `SignedBeaconBlock`, which is `{ message: BeaconBlock (variable), signature }`:
/// its fixed part opens with a 4-byte little-endian offset to `message`, and
/// `BeaconBlock`'s first field is `slot: u64`. The offset is read rather than
/// assumed, so a fork that grows the fixed part of the signed block keeps this
/// correct. A full decode would materialise the whole body just to learn eight
/// bytes, and this runs on every state read.
///
/// `None` for a row that is corrupt: when the fork selector names no beacon
/// fork, when the offset to `message` points inside the fixed part, or when
/// the row is too short to hold the offset or the slot behind it. Every bound
/// is checked before it is used, so no row makes this panic.
fn try_peek_beacon_block_slot(value: &[u8]) -> Option<u64> {
    let (&selector, ssz) = value.split_first()?;
    match ForkName::from_selector(selector) {
        Some(ForkName::Lean) | None => return None,
        Some(_) => {}
    }
    let offset = u32::from_le_bytes(ssz.get(..4)?.try_into().ok()?) as usize;
    if offset < SIGNED_BEACON_BLOCK_MIN_FIXED_LEN {
        return None;
    }
    let slot = ssz.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(slot.try_into().ok()?))
}

/// `root`'s block slot, for the reads the Beacon API makes: a failed read is
/// [`Error::Storage`] and a row that cannot name a slot is
/// [`Error::CorruptBlock`], never a panic on a request path. `None` when no
/// block is on record.
pub(crate) fn try_block_slot(
    backend: &dyn StorageBackend,
    chain: Chain,
    root: &H256,
) -> Result<Option<u64>, Error> {
    let view = backend.begin_read().map_err(Error::Storage)?;
    checked_block_slot_in(view.as_ref(), chain, root)
}

/// [`try_block_slot`] through a view the caller already holds (see
/// [`block_slot_in`] for why a walk must not open a second one): a failed
/// read is [`Error::Storage`], and a row that cannot name a slot, beacon or
/// lean, is [`Error::CorruptBlock`]. For the paths a peer's request reaches,
/// where a corrupt row must be answered with an error rather than panic the
/// task serving it.
pub(crate) fn checked_block_slot_in(
    view: &dyn StorageReadView,
    chain: Chain,
    root: &H256,
) -> Result<Option<u64>, Error> {
    let slot = match chain {
        Chain::Beacon => view.read_with(
            Table::BlockHeaders,
            &root.to_ssz(),
            try_peek_beacon_block_slot,
        ),
        Chain::Lean => view.read_with(Table::BlockHeaders, &root.to_ssz(), |bytes| {
            BlockHeader::from_ssz_bytes(bytes)
                .ok()
                .map(|header| header.slot)
        }),
    }
    .map_err(Error::Storage)?;
    match slot {
        Some(Some(slot)) => Ok(Some(slot)),
        Some(None) => Err(Error::CorruptBlock(*root)),
        None => Ok(None),
    }
}

/// `root`'s block slot on either chain, or `None` when no block is on record.
///
/// This is the slot `States` and `StateDiffs` are keyed by: a state lives at
/// the slot of the block it belongs to, which is the slot in that root's
/// `BlockHeaders` row and equals the state's own `latest_block_header.slot`.
/// It is deliberately not `state.slot()`: a beacon checkpoint-sync anchor state
/// can be advanced past its block (a skipped boundary slot), and a reader that
/// only has a root can recover the block's slot but not the state's.
///
/// A root with no block row has no state either, so every state reader treats
/// `None` as "absent" rather than as an error.
pub(crate) fn block_slot(backend: &dyn StorageBackend, chain: Chain, root: &H256) -> Option<u64> {
    let view = backend.begin_read().expect("read view");
    block_slot_in(view.as_ref(), chain, root)
}

/// [`block_slot`] through a view the caller already holds.
///
/// A walk that keeps one view open across its hops has to use this: opening a
/// second read view while holding the first can deadlock against a writer
/// queued between the two on a backend whose read lock is not reentrant.
pub(crate) fn block_slot_in(view: &dyn StorageReadView, chain: Chain, root: &H256) -> Option<u64> {
    try_block_slot_in(view, chain, root).expect("read")
}

/// [`block_slot_in`], returning a failed read rather than panicking on it,
/// for the state rebuild in `read_state`, whose callers handle a storage error.
///
/// A block row that cannot name a slot (truncated or corrupt at rest) is an
/// error too, not a panic: [`checked_block_slot_in`] reads it, and its
/// [`Error::CorruptBlock`] comes back as the backend's error type.
pub(crate) fn try_block_slot_in(
    view: &dyn StorageReadView,
    chain: Chain,
    root: &H256,
) -> Result<Option<u64>, crate::api::Error> {
    checked_block_slot_in(view, chain, root).map_err(|err| match err {
        Error::Storage(err) => err,
        other => Box::new(other) as crate::api::Error,
    })
}

/// The SSZ value the bootstrap path wrote under the `Metadata` key `key`, read
/// through a view the caller already holds. An absent key is an error: every
/// key read this way is written with the directory.
fn metadata_in<T: SszDecode>(view: &dyn StorageReadView, key: &'static [u8]) -> Result<T, Error> {
    let name = || std::str::from_utf8(key).unwrap_or("with a binary key");
    view.read_with(Table::Metadata, key, |bytes| T::from_ssz_bytes(bytes).ok())
        .map_err(Error::Storage)?
        .ok_or_else(|| Error::MissingMetadata(name()))?
        .ok_or_else(|| Error::CorruptMetadata(name()))
}

/// A slot a prune recorded under the `Metadata` key `key` as its exclusive
/// upper bound; zero when it has never run. A row that is not an SSZ `u64` is
/// an error, never a panic: the network's request path reads these.
fn pruned_floor_in(view: &dyn StorageReadView, key: &'static [u8]) -> Result<u64, Error> {
    match metadata_in(view, key) {
        Err(Error::MissingMetadata(_)) => Ok(0),
        floor => floor,
    }
}

/// The lowest slot at or above `from` with a canonical block.
fn first_canonical_slot_in(view: &dyn StorageReadView, from: u64) -> Result<Option<u64>, Error> {
    let first = view
        .first_at_or_after(Table::BlockRoots, &encode_block_root_key(from))
        .map_err(Error::Storage)?;
    let Some((key, _root)) = first else {
        return Ok(None);
    };
    let slot = <[u8; 8]>::try_from(key.as_ref())
        .map_err(|_| Error::CorruptIndex(format!("block root index key of {} bytes", key.len())))?;
    Ok(Some(u64::from_be_bytes(slot)))
}

/// [`Store::latest_finalized`] through a view the caller already holds.
pub(crate) fn finalized_checkpoint_in(view: &dyn StorageReadView) -> Result<Checkpoint, Error> {
    metadata_in(view, KEY_LATEST_FINALIZED)
}

/// [`Store::canonical_root_at_slot`] through a view the caller already holds.
pub(crate) fn canonical_root_in(
    view: &dyn StorageReadView,
    slot: u64,
) -> Result<Option<H256>, Error> {
    match view
        .read_with(Table::BlockRoots, &encode_block_root_key(slot), |bytes| {
            H256::from_ssz_bytes(bytes).ok()
        })
        .map_err(Error::Storage)?
    {
        Some(Some(root)) => Ok(Some(root)),
        Some(None) => Err(Error::CorruptIndex(format!(
            "canonical root at slot {slot}"
        ))),
        None => Ok(None),
    }
}

/// [`Store::has_admitted_block`] through a view the caller already holds.
pub(crate) fn has_admitted_block_in(
    view: &dyn StorageReadView,
    chain: Chain,
    root: &H256,
) -> Result<bool, Error> {
    if chain == Chain::Beacon
        && Store::read_execution_verdict(view, root)? == Some(ExecutionVerdict::Invalid)
        && !refused_payload_spares_block_in(view, root)?
    {
        return Ok(false);
    }
    if crate::beacon_api_index::is_indexed_in(view, root)? {
        return Ok(true);
    }
    let Some(slot) = checked_block_slot_in(view, chain, root)? else {
        return Ok(false);
    };
    has_import_row_in(view, slot, root)
}

/// Whether anything only an import leaves is stored for the block at `slot`
/// and `root`, besides a beacon block's summary row: what
/// [`has_admitted_block_in`] goes by for a lean block.
fn has_import_row_in(view: &dyn StorageReadView, slot: u64, root: &H256) -> Result<bool, Error> {
    let key = encode_slot_root_key(slot, root);
    for table in [Table::LiveChain, Table::StateDiffs, Table::States] {
        if view.contains(table, &key).map_err(Error::Storage)? {
            return Ok(true);
        }
    }
    let canonical = view
        .read_with(Table::BlockRoots, &encode_block_root_key(slot), |bytes| {
            bytes == root.0.as_slice()
        })
        .map_err(Error::Storage)?;
    Ok(canonical.unwrap_or(false))
}

/// Whether the block at `root`, whose execution verdict is `INVALID`, is
/// still one of this node's blocks.
///
/// Never for a pre-gloas block: the payload is the block's own, so the verdict
/// is the block's. From gloas on the verdict is about a payload that travels
/// apart, and the block stays in fork choice with its EMPTY branch, which
/// peers have to be able to fetch. A gloas block loses its place only with a
/// refused ancestor payload it builds on, which deletes its `LiveChain` row
/// and records the same verdict. So the row answers, and once finality has
/// pruned it, the canonical index does: at or below the finalized slot it
/// names only finalized blocks, while above it can still name a refused one
/// until the head moves.
fn refused_payload_spares_block_in(view: &dyn StorageReadView, root: &H256) -> Result<bool, Error> {
    let gloas = view
        .read_with(Table::BlockHeaders, &root.to_ssz(), |row| {
            row.first()
                .and_then(|&selector| ForkName::from_selector(selector))
                .is_some_and(ForkName::has_payload_envelopes)
        })
        .map_err(Error::Storage)?;
    if gloas != Some(true) {
        return Ok(false);
    }
    let Some(slot) = checked_block_slot_in(view, Chain::Beacon, root)? else {
        return Ok(false);
    };
    if view
        .contains(Table::LiveChain, &encode_slot_root_key(slot, root))
        .map_err(Error::Storage)?
    {
        return Ok(true);
    }
    Ok(
        slot <= finalized_checkpoint_in(view)?.slot
            && canonical_root_in(view, slot)? == Some(*root),
    )
}

/// A beacon block's slot and parent root, read through `view` out of its
/// `BlockHeaders` row without decoding it: the fields after
/// [`try_peek_beacon_block_slot`]'s slot are the proposer index and then the
/// parent root. `None` when no block is stored under `root`; a row that
/// cannot name them is [`Error::CorruptBlock`].
pub(crate) fn beacon_block_link_in(
    view: &dyn StorageReadView,
    root: &H256,
) -> Result<Option<(u64, H256)>, Error> {
    let peek = |value: &[u8]| {
        let slot = try_peek_beacon_block_slot(value)?;
        let ssz = value.get(1..)?;
        let offset = u32::from_le_bytes(ssz.get(..4)?.try_into().ok()?) as usize;
        let at = offset.checked_add(16)?;
        let parent = ssz.get(at..at.checked_add(32)?)?;
        Some((slot, H256(parent.try_into().ok()?)))
    };
    match view
        .read_with(Table::BlockHeaders, &root.to_ssz(), peek)
        .map_err(Error::Storage)?
    {
        Some(Some(link)) => Ok(Some(link)),
        Some(None) => Err(Error::CorruptBlock(*root)),
        None => Ok(None),
    }
}

/// Where a [`Store::live_chain_ancestor`] walk ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveChainAncestor {
    /// The first block at or below the slot asked for, every block on the way
    /// to it, it included, having a `LiveChain` row.
    Found(H256),
    /// The walk reached `root`, which has no `LiveChain` row: finality pruned
    /// it, `delete_live_chain_entries` removed it, or it was never indexed.
    /// `slot` is its block's own slot, `None` when no block is stored under
    /// it, which leaves nothing to place it by.
    Missing { root: H256, slot: Option<u64> },
    /// The walk cannot be trusted past `root`: a row on the way could not be
    /// read or decoded, or a parent link does not go down in slot, which no
    /// chain of blocks can hold. Never a verdict about forks.
    Broken(H256),
}

/// How many settled finalized-ancestry verdicts [`FinalizedAncestryCache`]
/// keeps: far more distinct roots than votes name in a slot, at 73 bytes of
/// key and value each.
const FINALIZED_ANCESTRY_CACHE_CAPACITY: usize = 4096;

/// Settled answers to "is the finalized checkpoint an ancestor of this
/// block", so a root asked about again does not walk `LiveChain` again. See
/// [`Store::settled_finalized_ancestry`].
///
/// Keyed by the finalized checkpoint (epoch and root) and the block root, so
/// a finality advance never reads a verdict given for the checkpoint before
/// it. A settled verdict follows from parent links, which a block's content
/// fixes, and from where those links lead relative to the finalized block, so
/// a new block's row can neither make nor unmake one. Only a `LiveChain` row
/// going can: every delete of one forgets the whole cache
/// ([`Store::forget_finalized_ancestry`]).
#[derive(Debug)]
struct FinalizedAncestryCache {
    /// Moved by every forget. A verdict is kept only if no forget came
    /// between the lookup that missed and the walk's end, since the walk may
    /// have read a row the forget's delete removed.
    generation: u64,
    /// `(finalized epoch, finalized root, block root)` to whether the block
    /// descends from that checkpoint.
    verdicts: LruCache<(u64, H256, H256), bool>,
}

impl Default for FinalizedAncestryCache {
    fn default() -> Self {
        Self {
            generation: 0,
            verdicts: LruCache::new(
                NonZeroUsize::new(FINALIZED_ANCESTRY_CACHE_CAPACITY).expect("non-zero capacity"),
            ),
        }
    }
}

/// The anchor [`Store::init_beacon_anchor`] builds a beacon store at, as the
/// beacon fork choice's `get_forkchoice_store` worked it out.
pub struct BeaconAnchor {
    /// `block`'s root, which every row of the anchor is keyed by.
    pub root: H256,
    pub block: SignedBeaconBlock,
    /// The state paired with `block`: its post-state, or that state some empty
    /// slots later.
    pub state: BeaconState,
    /// What all four of the store's checkpoints, and the anchor's own
    /// unrealized justification, start at.
    pub checkpoint: BeaconCheckpoint,
    /// The store clock, as [`Store::time_ms`] reads it back.
    pub time_ms: u64,
    /// The anchor's two timeliness deadlines, `None` for a block of a fork
    /// before gloas, which records none.
    pub gloas_timeliness: Option<[bool; NUM_BLOCK_TIMELINESS_DEADLINES]>,
}

/// The `Metadata` rows every beacon directory starts with: the format, chain
/// and preset tags, the config, the clock, the head, the four checkpoints and
/// the anchor's slot.
///
/// `KEY_HEAD`, `KEY_LATEST_JUSTIFIED` and `KEY_LATEST_FINALIZED` are seeded for
/// the same reason `init_store` seeds them on a lean directory:
/// `update_checkpoints` reads the head it is moving *from* and the finalized
/// slot it is advancing *past*, so both chains have to start with those rows
/// present rather than have that one writer grow an absent-key branch.
fn beacon_metadata_entries(
    config: &Config,
    time_ms: u64,
    anchor_block_root: H256,
    anchor_checkpoint: Checkpoint,
    unrealized: BeaconCheckpoint,
    anchor_slot: u64,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut entries = vec![
        (KEY_DB_VERSION.to_vec(), DB_VERSION.to_ssz()),
        (KEY_CHAIN.to_vec(), vec![Chain::Beacon.selector()]),
        (KEY_PRESET.to_vec(), vec![Preset::active().selector()]),
        (KEY_TIME.to_vec(), time_ms.to_ssz()),
        (KEY_HEAD.to_vec(), anchor_block_root.to_ssz()),
        (KEY_LATEST_JUSTIFIED.to_vec(), anchor_checkpoint.to_ssz()),
        (KEY_LATEST_FINALIZED.to_vec(), anchor_checkpoint.to_ssz()),
        (
            KEY_BEACON_UNREALIZED_JUSTIFIED.to_vec(),
            unrealized.to_ssz(),
        ),
        (
            KEY_BEACON_UNREALIZED_FINALIZED.to_vec(),
            unrealized.to_ssz(),
        ),
        (KEY_ANCHOR_SLOT.to_vec(), anchor_slot.to_ssz()),
        // A new directory: every block it parks gets a parked-proposer
        // row, so a resume has no older build's blocks to distrust.
        crate::beacon_api_index::pending_proposer_tracked_entry(),
    ];
    entries.extend(config_entries(config));
    entries
}

/// Fork choice store backed by a pluggable storage backend.
///
/// The Store maintains all state required for fork choice and block processing:
///
/// - **Metadata**: time, config, head, safe_target, justified/finalized checkpoints
/// - **Blocks**: headers and bodies stored separately for efficient header-only queries
/// - **BlockRoots**: canonical block roots indexed by slot
/// - **States**: post-states indexed by block slot then root (finalized intervals pruned)
/// - **Attestations**: latest known and pending ("new") attestations per validator
/// - **Signatures**: gossip signatures and aggregated proofs for signature verification
/// - **LiveChain**: slot index for efficient fork choice traversal (pruned on finalization)
///
/// # Constructors
///
/// - [`from_anchor_state`](Self::from_anchor_state): Initialize from a checkpoint state (no block body)
/// - [`get_forkchoice_store`](Self::get_forkchoice_store): Initialize from state + block (stores body)
#[derive(Clone)]
pub struct Store {
    backend: Arc<dyn StorageBackend>,
    /// The node's runtime configuration: genesis time and slot duration for
    /// both chains, plus the beacon fork schedule when this is a beacon
    /// directory.
    ///
    /// Behind an `Arc` rather than a plain copy: every beacon fork-choice call
    /// takes `&mut Store` alongside the config, so a caller has to hold it
    /// across a mutable borrow of the store it came from. Cloning the `Arc` is
    /// one atomic increment, not a copy of the fork schedule.
    ///
    /// Written at bootstrap, and rewritten only by [`Store::replace_config`],
    /// which refuses to run once this copy is shared, so a per-`Store` copy
    /// cannot go stale. It stays in `Table::Metadata` under `KEY_CONFIG`
    /// because `from_db_state` reads it back to reject a DB whose genesis time
    /// or slot duration disagrees with the config file; this field only spares
    /// every caller a backend round trip and a `Result` it could never act on.
    config: Arc<Config>,
    /// Which chain this directory holds. Cached for the same reason
    /// [`Store::config`] is: written once at bootstrap, so a per-`Store` copy
    /// cannot go stale.
    pub(crate) chain: Chain,
    /// The slot this store's chain begins at, from [`KEY_ANCHOR_SLOT`]. Cached
    /// for the same reason [`Store::chain`] is, and it is read on the
    /// `data_column_sidecars_by_range` path, where a backend round trip per
    /// request would buy nothing: the value cannot change while the process
    /// runs.
    ///
    /// A node that bootstrapped from genesis has zero here; one that
    /// checkpoint-synced has the checkpoint's slot. The one thing written
    /// below it is the anchor block, when the checkpoint state's slot was
    /// empty (see [`Store::earliest_canonical_block_slot`]); nothing else
    /// below it was ever written, so nothing else below it is servable.
    anchor_slot: u64,
    new_payloads: Arc<Mutex<PayloadBuffer>>,
    known_payloads: Arc<Mutex<PayloadBuffer>>,
    /// Fork-choice votes, independent from bounded proof/signature buffers.
    fork_choice: Arc<Mutex<ForkChoiceState>>,
    /// In-memory gossip signatures, consumed at interval 2 aggregation.
    gossip_signatures: Arc<Mutex<GossipSignatureBuffer>>,
    /// Beacon attestation pool. See [`Store::attestation_pool`].
    attestation_pool: Arc<Mutex<AttestationPool>>,
    /// The fork-choice picture the chain actor published last, for the
    /// Beacon API's debug routes. See [`crate::fork_choice_snapshot`].
    pub(crate) fork_choice_snapshot:
        Arc<Mutex<Option<Arc<crate::fork_choice_snapshot::ForkChoiceSnapshot>>>>,
    /// Beacon operation pool. See [`Store::operation_pool`].
    operation_pool: Arc<Mutex<OperationPool>>,
    /// LRU memoization of states by block root, shared across `Store` clones.
    ///
    /// Holds the same fork-ladder enum the `States` table stores, so a lean
    /// entry is a `BeaconState::Lean`. This is the only state cache: it is what
    /// bounds the beacon fork choice, which previously held whole states in
    /// unbounded maps.
    ///
    /// Behind an `Arc` because a hit must not copy: a mainnet `BeaconState` is
    /// large enough that returning an owned one would give back much of what
    /// the cache saves. Lean callers that need an owned `State` clone through
    /// the `Arc`, which is cheap at lean's sizes.
    ///
    /// A miss is never an error. Every caller derives the value by
    /// reconstructing from the nearest snapshot, which is what makes this a
    /// cache rather than the store's record of anything, and why the capacity
    /// is a pure speed and memory trade with no correctness stake. Nothing
    /// here may become a consensus input: a decision that changed with cache
    /// residency would be a bug, not a tuning choice.
    state_cache: Arc<StateCache>,
    /// States handed to the writer but not yet committed; see
    /// [`PendingStates`].
    pending_states: Arc<PendingStates>,
    /// Block-state rebuilds under way, shared with the writer thread, so
    /// concurrent misses on one root read it from storage once; see
    /// [`StateRebuilds`].
    state_rebuilds: Arc<StateRebuilds>,
    /// Committee shufflings shared across everything that asks a beacon state
    /// which validators attest at a slot: the state transition as it
    /// processes a block's attestations, fork choice as it replays those same
    /// attestations into the latest-message store, and p2p's gossip
    /// validation tasks, on their own blocking threads, doing the same for a
    /// gossiped aggregate or subnet attestation.
    ///
    /// Held here, by the `Store` both actors already share (rather than by
    /// the chain actor alone, as it used to be), because it is exactly what
    /// makes the sharing above possible: a `Store` clone is cheap and every
    /// caller already has one, where a second field threaded down from the
    /// chain actor alone would not reach p2p's tasks at all. Internally
    /// synchronized like [`Self::state_cache`], so every method takes
    /// `&self`; see [`CommitteeCache`]'s own documentation for the cache
    /// itself, and `ethlambda-state-transition`'s
    /// `beacon::helpers::accessors::CommitteeCacheExt` for the state-aware
    /// half built on top of it.
    ///
    /// Always empty on lean, which has no beacon committees.
    committee_cache: Arc<CommitteeCache>,
    /// Validators this node has seen act, by epoch, for the Beacon API's
    /// liveness endpoint. Written by P2P (accepted gossip), the chain actor
    /// (imported blocks' proposers) and the RPC (submissions through this
    /// node's own API), which is why it lives on the `Store` all three share.
    /// See [`ObservedLiveness`]. Always empty on lean.
    observed_liveness: Arc<ObservedLiveness>,
    /// The highest head slot this node's peers report in `Status` that it has
    /// not already imported, as P2P last published it, or [`UNSET_SLOT`]
    /// while no connected peer reports one. Written by P2P, read by the chain
    /// actor's sync tracker; see [`Store::network_head`].
    network_head: Arc<AtomicU64>,
    /// The head slot as the chain actor last judged the sync gate at, or
    /// [`UNSET_SLOT`] before its first judgment. Written by the chain
    /// actor, read by P2P; see [`Store::judged_head_slot`].
    judged_head_slot: Arc<AtomicU64>,
    /// The total active balance per epoch, shared the way
    /// [`Self::committee_cache`] is: by the chain actor's state transition
    /// and anything else holding a `Store` clone. See
    /// [`ActiveBalanceCache`], and `ethlambda-state-transition`'s
    /// `beacon::helpers::accessors::ActiveBalanceCacheExt` for the
    /// state-aware half. Always empty on lean.
    active_balance_cache: Arc<ActiveBalanceCache>,
    /// Each imported block's unslashed target balances, so the pulled-up tip
    /// extends its parent's instead of rescanning the registry. See
    /// [`TargetBalanceCache`]. Always empty on lean.
    target_balance_cache: Arc<TargetBalanceCache>,
    /// Pubkey to validator index, shared like [`Self::active_balance_cache`].
    /// See [`PubkeyIndexCache`], and `ethlambda-state-transition`'s
    /// `beacon::helpers::accessors::PubkeyIndexCacheExt` for the state-aware
    /// half. Always empty on lean.
    pubkey_index_cache: Arc<PubkeyIndexCache>,
    /// States read back from storage for gossip checks: the one kept, the
    /// read under way and the pace; see [`Self::read_back_gossip_state`].
    gossip_reads: Arc<GossipReads>,
    /// The block states [`Self::get_state_rationed`] is rebuilding from
    /// storage, by root, with how many callers wait on each.
    cold_state_reads: Arc<ColdStateReads>,
    /// The checkpoint states [`Self::advance_checkpoint_state`] and
    /// [`Self::advance_checkpoint_state_shared`] are advancing, by key, each
    /// shared by every caller that asks for it meanwhile.
    checkpoint_advances: Arc<CheckpointAdvances>,
    /// Beacon fork-choice scratch. Empty and untouched on a lean chain.
    pub(crate) beacon: Arc<Mutex<BeaconScratch>>,
    /// How many times the recorded head node
    /// (`BeaconScratch::head_node_payload_status`) has changed. Bumped under
    /// the `beacon` lock with the record, and read without it too, so a
    /// reader holding a snapshot can tell whether a record changed since it
    /// read them ([`Store::snapshot_with_head_status`]).
    head_status_generation: Arc<AtomicU64>,
    /// The last head [`Store::beacon_head`] resolved, as its root and its
    /// `(slot, parent_root, state_root)`, so the Beacon API's many reads of
    /// the head's fields cost no storage read while the head stays put.
    ///
    /// Keyed by root, and a root names one block, so an entry can never
    /// answer for a different block: a head that moves (a reorg, or a test
    /// writing `KEY_HEAD` directly) is just a miss, re-read and re-cached.
    ///
    /// Its own lock rather than a field of [`BeaconScratch`]: that mutex is
    /// held across whole-registry vote walks, and every block read
    /// ([`Store::block_entry`]) checks this cache, so sharing it would queue
    /// the API's, p2p's and fork choice's block reads behind those walks.
    /// Always `None` on lean.
    head_block_fields: Arc<Mutex<Option<(H256, BlockFields)>>>,
    /// Beacon block rows [`Store::get_signed_block_raw_ssz`] has already
    /// decoded, so a repeat read of an unchanged row is a byte comparison
    /// rather than a decode. Shared across clones; its own lock, held only to
    /// look a row up or keep one, never across a read or a decode. Always
    /// empty on lean.
    validated_raw_blocks: Arc<Mutex<ValidatedRawBlockCache>>,
    /// The background writer, joined when the last clone of this `Store`
    /// drops. See [`StateWriterHandle`].
    state_writer: Arc<StateWriterHandle>,
    /// The span [`Self::insert_state`] spent handing states to the writer
    /// since the last [`Self::take_state_handoff`]: the first start and the
    /// last end. Shared across clones, like the writer it describes.
    state_handoff: Arc<Mutex<Option<(Instant, Instant)>>>,
    /// The Beacon API state-root locations of the states most recently handed
    /// to the writer, so a state root resolves before the writer commits its
    /// `beacon_api/v1/state/` row. See [`Store::api_state_location`].
    recent_state_locations: Arc<Mutex<LruCache<H256, StateLocation>>>,
    /// The chain's `genesis_validators_root`, read once from the anchor
    /// state and kept: it never changes for a directory's whole life.
    genesis_validators_root: Arc<std::sync::OnceLock<H256>>,
    /// The latest light client updates, already encoded. See
    /// [`Store::latest_light_client`].
    pub(crate) latest_light_client: LatestLightClientHandle,
    /// Held by whoever changes the light client rows. See
    /// [`Store::light_client_writer`].
    pub(crate) light_client_turn: Arc<Mutex<()>>,
    /// Settled finalized-ancestry verdicts, shared by every clone: p2p's
    /// gossip checks read them, and the chain actor's `LiveChain` deletes
    /// forget them. See [`Store::settled_finalized_ancestry`].
    finalized_ancestry: Arc<Mutex<FinalizedAncestryCache>>,
    /// Whether this node enforces EIP-8560 (temporarily disable attester
    /// slashings). See [`Store::eip_8560_applies`].
    ///
    /// A runtime policy, not chain data: never persisted, neither in
    /// `Metadata` nor in [`Config`]'s encoding, so turning it off or on
    /// across a restart is no config change and needs no migration. On by
    /// default in every constructor; `ethlambda beacon --disable-eip-8560`
    /// turns it off at startup, before the store is cloned into any actor,
    /// which is why a plain copy per clone is enough.
    enforce_eip_8560: bool,
    /// Whether the chain actor prunes block history past the window peers must
    /// serve. A per-run policy like [`Self::enforce_eip_8560`], set at startup
    /// from `ethlambda beacon --history`. Off in every constructor, so nothing
    /// deletes blocks unless the node was started to.
    prunes_block_history: bool,
    /// Held by a prune of block history and by a write of it
    /// ([`Self::insert_block_history`]), each of which reads the pruned floor
    /// and then acts on it, on different threads.
    block_history_lock: Arc<Mutex<()>>,
}

/// The lowest block of the chain held. See [`Store::oldest_linked_block`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldestBlock {
    pub slot: u64,
    pub root: H256,
    pub parent_root: H256,
}

/// A block's `(slot, parent_root, state_root)`, as [`Store::block_fields`]
/// reads them.
type BlockFields = (u64, H256, H256);

/// How many state-root locations [`Store::recent_state_location`] keeps in
/// memory. Comfortably more than the writer's queue, which is all it has to
/// cover: past that, the committed row answers.
const RECENT_STATE_LOCATIONS: usize = 1024;

/// Build an empty state cache sized to [`STATE_CACHE_CAPACITY`].
fn new_state_cache() -> Arc<StateCache> {
    let capacity = NonZeroUsize::new(STATE_CACHE_CAPACITY).expect("cache capacity is non-zero");
    Arc::new(Mutex::new(LruCache::new(capacity)))
}

impl Store {
    /// Initialize a Store from an anchor state only.
    ///
    /// Uses the state's `latest_block_header` as the anchor block header.
    /// No block body is stored since it's not available.
    ///
    /// `milliseconds_per_slot` comes from the network's config file: the anchor
    /// state carries the genesis time but not the cadence, which the spec's SSZ
    /// `Config` has no field for.
    pub fn from_anchor_state(
        backend: Arc<dyn StorageBackend>,
        anchor_state: State,
        milliseconds_per_slot: u64,
    ) -> Self {
        Self::init_store(backend, anchor_state, None, milliseconds_per_slot)
            .expect("store initialization should succeed in from_anchor_state")
    }

    /// Initialize a Store from an anchor state and block.
    ///
    /// The block must match the state's `latest_block_header`.
    /// Named to mirror the spec's `get_forkchoice_store` function.
    ///
    /// # Errors
    ///
    /// Returns [`GetForkchoiceStoreError::AnchorPairInconsistent`] if the block's header
    /// doesn't match the state's `latest_block_header` (comparing all fields
    /// except `state_root`, which is computed internally).
    pub fn get_forkchoice_store(
        backend: Arc<dyn StorageBackend>,
        mut anchor_state: State,
        anchor_block: Block,
        milliseconds_per_slot: u64,
    ) -> Result<Self, GetForkchoiceStoreError> {
        if !anchor_pair_is_consistent(&mut anchor_state, &anchor_block) {
            return Err(GetForkchoiceStoreError::AnchorPairInconsistent {
                anchor_state: Box::new(anchor_state),
                anchor_block: Box::new(anchor_block),
            });
        }

        Ok(Self::init_store(
            backend,
            anchor_state,
            Some(anchor_block.body),
            milliseconds_per_slot,
        )
        .expect("store initialization should succeed in get_forkchoice_store"))
    }

    /// Load the chain a data directory holds, without judging whether it is
    /// ours.
    ///
    /// Returns `None` when the backend has never held a chain of either kind,
    /// leaving the caller to initialize one from genesis or a checkpoint.
    ///
    /// **The caller must check [`Store::chain`] and verify the finalized
    /// state's genesis against the network it was configured for before
    /// writing anything.** This returns a usable `Store` for a foreign chain
    /// as readily as for our own, and initializing a new anchor on top of a
    /// foreign one would leave that chain's rows in place, reachable through
    /// the slot-indexed reads that serve `BlocksByRange`, so peers would be
    /// served another network's blocks.
    ///
    /// Loading and judging are separate because the judgement needs the
    /// configured network and this crate does not know it. `main`'s
    /// `fetch_initial_state` is the caller, and it discharges the obligation
    /// immediately; the beacon path grows its own alongside it.
    ///
    /// **The caller must also call [`Store::repair_head`], after its own
    /// checks, before trusting this store for anything else.** This does not
    /// do it itself: repairing the head is a mutation, and this function's own
    /// contract (like every other read here) is to load without writing.
    /// `repair_head` also wants the caller's checks to have already run: it
    /// assumes justified and finalized both have persisted states (see
    /// [`Store::verify_anchor_states`]), which is what lets it bound its walk
    /// against finalized rather than potentially rewinding past it.
    ///
    /// # Errors
    ///
    /// [`Error::DbVersionMismatch`] when the directory was written by a build
    /// with a different on-disk format. There is no migration.
    pub fn from_db_state(backend: Arc<dyn StorageBackend>) -> Result<Option<Self>, Error> {
        let (config, chain, anchor_slot) = {
            // Written by both `init_store` and `init_beacon`, so a backend
            // missing this has never held a chain of either kind.
            let view = backend.begin_read().expect("read view");
            // Kept as raw bytes: it may only be decoded once the version and
            // preset checks below have passed.
            let Some(bytes) = view.get(Table::Metadata, KEY_CONFIG).expect("get config") else {
                return Ok(None);
            };

            let found = view
                .read_with(Table::Metadata, KEY_DB_VERSION, |bytes| {
                    u64::from_ssz_bytes(bytes).expect("valid db version")
                })
                .expect("read db version")
                .unwrap_or(0);
            if found != DB_VERSION {
                return Err(Error::DbVersionMismatch {
                    found,
                    expected: DB_VERSION,
                });
            }

            // Before the config decode below and well before any state read:
            // the preset fixes every preset-sized container bound in the
            // directory, so a process running the other one would not be
            // reading the same shapes back. The version check above cannot stand in for this,
            // since both presets write the same *layout* at the same version.
            let found_preset = view
                .read_with(Table::Metadata, KEY_PRESET, |bytes| bytes.first().copied())
                .expect("read preset")
                .flatten()
                .and_then(Preset::from_selector);
            if found_preset != Some(Preset::active()) {
                return Err(Error::PresetMismatch {
                    found: found_preset.map(Preset::name),
                    expected: Preset::active().name(),
                });
            }

            let chain = view
                .read_with(Table::Metadata, KEY_CHAIN, |bytes| bytes.first().copied())
                .expect("read chain")
                .flatten()
                .and_then(Chain::from_selector)
                .expect("a versioned directory always carries a chain tag");

            // Both bootstrap paths write this, and the version check above
            // already turned away every directory written before they did, so
            // an absent key here is not an old directory but a corrupt one.
            let anchor_slot = view
                .read_with(Table::Metadata, KEY_ANCHOR_SLOT, |bytes| {
                    u64::from_ssz_bytes(bytes).expect("valid anchor slot")
                })
                .expect("read anchor slot")
                .expect("a versioned directory always carries an anchor slot");

            let mut config = Config::from_ssz_bytes(&bytes).expect("valid config");
            // A key whose row is absent stays as `KEY_CONFIG` decoded it
            // (empty): the directory predates it, and a resume fills it from
            // the config file (`fill_missing_config_keys`).
            for row in CONFIG_ROWS {
                let Some(bytes) = view.get(Table::Metadata, row.key).expect("get config row")
                else {
                    continue;
                };
                (row.decode)(&bytes, &mut config)
                    .unwrap_or_else(|err| panic!("invalid {} row: {err:?}", row.name));
            }

            (config, chain, anchor_slot)
        };

        info!(?chain, anchor_slot, "Loaded store from persisted DB state");
        let store = Self::from_parts(backend, Arc::new(config), chain, anchor_slot);
        match chain {
            Chain::Lean => {}
            Chain::Beacon => store.restore_beacon_scratch(),
        }
        Ok(Some(store))
    }

    /// Checks that both the justified and finalized checkpoints have a
    /// persisted state, returning the finalized state (which a resuming
    /// caller needs anyway, to verify genesis) or [`Error::AnchorStateLost`]
    /// naming whichever checkpoint does not.
    ///
    /// Call this, and act on its error, before [`Store::repair_head`]:
    /// unlike the head, justified and finalized are consensus statements. A
    /// repair may roll the head back to a recent ancestor because fork choice
    /// reprocesses forward from there on its own (see `repair_head`'s doc),
    /// but there is no equivalent recovery for a checkpoint a repair cannot
    /// simply invent an earlier version of. So this reports the loss instead,
    /// for the caller's own retry logic to treat exactly like a stale
    /// directory: fall back to checkpoint sync if a URL is configured, or
    /// fail naming the remedy in [`Error::AnchorStateLost`] if not.
    ///
    /// This is also what lets `repair_head` bound its own walk against
    /// finalized: once this has passed, finalized's state is known good, so a
    /// walk that reaches it (rather than running past it) is a normal
    /// termination, not a case `repair_head` has to guard against on its own.
    pub fn verify_anchor_states(&self) -> Result<Arc<BeaconState>, Error> {
        let justified = self.latest_justified()?;
        if !self.has_state(&justified.root)? {
            return Err(Error::AnchorStateLost {
                checkpoint: justified,
            });
        }
        let finalized = self.latest_finalized()?;
        self.get_state(&finalized.root)?
            .ok_or(Error::AnchorStateLost {
                checkpoint: finalized,
            })
    }

    /// Rewinds the head to the newest ancestor with a persisted state, if the
    /// recorded head has none, and removes from fork choice every block whose
    /// state was never written.
    ///
    /// A resuming caller (see [`Store::from_db_state`]'s doc) calls this
    /// after [`Store::verify_anchor_states`] has already confirmed justified
    /// and finalized both have one; this method assumes that and does not
    /// re-check it.
    ///
    /// # Why the head can outrun its own state
    ///
    /// The writer thread (see [`crate::state_writer::StateWriterHandle`])
    /// commits a block's post-state asynchronously; the caller that hands it
    /// off gets control back once the state is cached and buffered, not once
    /// it is on disk. The importer's `update_head` writes `KEY_HEAD` (and the
    /// canonical `BlockRoots` index) synchronously, right after that hand-off,
    /// so an unclean shutdown can catch the head pointer on disk before the
    /// state it names is. Before the writer thread existed the state write
    /// was synchronous and always preceded the head write, so a persisted
    /// head implied a persisted state; this restores that invariant on the
    /// way back up, once per resume, rather than requiring every future
    /// reader of the head to re-check it.
    ///
    /// The head pointer, the canonical `BlockRoots` index and the removals
    /// below are written in one batch. Justified and finalized are never
    /// touched here; see [`Store::verify_anchor_states`] for why.
    ///
    /// `KEY_SAFE_TARGET` is left exactly as stale as it already was: it can
    /// still name a hopped block whose `LiveChain` row this method just
    /// deleted. Harmless, deliberately not fixed up here: its only reader
    /// (the lean tick pipeline's block-building guard) takes the block's
    /// header, never its state, and the next interval-3 tick recomputes it
    /// from `get_live_chain()`, which already reflects the deletion.
    ///
    /// # This also removes stateless branches from fork choice
    ///
    /// The blocks walked past, and just as well the last blocks imported on
    /// any other branch: the same shutdown catches those with a `LiveChain`
    /// row and no state too, whether or not the head has one, and a leaf with
    /// no state fails every head computation that reaches it. So this looks at
    /// every live block, on a healthy head as well
    /// ([`Self::stateless_branches`]).
    ///
    /// Each block removed keeps its `BlockHeaders`/`BlockBodies`/
    /// `BlockProof` rows; its `LiveChain` row is deleted, and on beacon its
    /// Beacon API summary, which would otherwise go on vouching for it as
    /// imported ([`Store::has_admitted_block`]). A missing `LiveChain` row is
    /// already this codebase's encoding of "invisible to fork choice" (see
    /// [`Store::insert_pending_block`]'s doc), and it is what makes the
    /// rewind stick: leaving the row behind would keep the stateless tip
    /// visible to `compute_lmd_ghost_head`, which does not consult
    /// `has_state`, so the very next fork-choice run would walk right back to
    /// it. Deleting it composes with machinery that already exists to bring a
    /// stateless block back: `on_block_core` keys its duplicate check on
    /// `has_state`, not on the block being on record, so re-processing it is
    /// not treated as a no-op; range sync asks peers for blocks starting at
    /// `head_slot + 1`, which is now this block's slot again; and the
    /// pending-block walk that runs when a new block's parent has no state
    /// pulls a stateless ancestor back out of storage with
    /// [`Store::get_signed_block`] and re-imports it. Nothing here has to
    /// reach across into the blockchain crate to trigger any of that; it
    /// falls out of a block just being stateless again, which is the
    /// ordinary case those three already handle.
    ///
    /// # Termination
    ///
    /// On the lean arm, guaranteed: [`Store::init_store`] writes the anchor's
    /// snapshot synchronously, in the same atomic batch as the rest of the
    /// metadata, and a lean head always names a block (`init_store` writes it
    /// in that same batch), so the walk always reaches a persisted state
    /// before it could reach a root with no block entry at all.
    ///
    /// On the beacon arm [`Store::init_beacon_anchor`] gives the same
    /// guarantee, but only to the directories it bootstrapped: earlier builds
    /// queued the anchor's state behind the metadata like any other, so the
    /// same unclean-shutdown window that motivates this method could catch the
    /// anchor itself without a state. Two independent bounds cover such a
    /// directory, checked together since
    /// [`Store::anchor_slot`] `<=` [`Store::latest_finalized`]'s slot always
    /// holds and the two therefore coincide on a fresh checkpoint-sync
    /// anchor with no finalization progress yet:
    ///
    /// - Below or at [`Store::latest_finalized`]'s slot,
    ///   [`Store::prune_live_chain`] has already deleted `LiveChain` rows for
    ///   every slot down there, so a head rewound that far would be invisible
    ///   to fork choice regardless — worse than the state it is missing.
    ///   Reported as [`Error::AnchorStateLost`], the same error
    ///   `verify_anchor_states` reports; reaching it here means that check's
    ///   invariant did not hold, which this treats as an error rather than
    ///   trusting. This is what the tie above resolves to, since it names the
    ///   checkpoint and a remedy.
    /// - Strictly below [`Store::anchor_slot`] *and* strictly below
    ///   finalized's slot (so distinguishable from the tie), this directory
    ///   could never have held a state to fall back to at all. Reported as
    ///   [`Error::UnexpectedMissingState`] naming the original head, not an
    ///   unfamiliar ancestor the operator never saw the walk step onto.
    ///
    /// Independently of both, at most [`STATE_WRITE_QUEUE_CAPACITY`] + 1
    /// blocks can have an unwritten state behind the head at once (the queue
    /// plus the one write the worker thread can be holding), so a walk
    /// longer than that means something other than this window caused it.
    /// That case is reported as [`Error::HeadRepairExceededWindow`] rather
    /// than walked past. A root with no block entry at all, reached partway
    /// through the walk (not at the start; see below), is a broken parent
    /// chain and is reported as [`Error::UnexpectedMissingBlockHeader`].
    ///
    /// # A head with no block at all
    ///
    /// On a lean directory this is corruption: `init_store` writes the head's
    /// own block in the same batch as `KEY_HEAD`, so nothing legitimate
    /// leaves that row pointing at an absent header. Reported as
    /// [`Error::UnexpectedMissingBlockHeader`].
    ///
    /// On a beacon directory this can be legitimate: [`Store::init_beacon`]
    /// alone seeds `KEY_HEAD` at the checkpoint root without the anchor block
    /// and state that pair with it, which is also what a bootstrap by an
    /// earlier build left when it was cut short, and `from_db_state`'s
    /// contract is to load that directory anyway.
    /// The writer-outran-the-head race this method repairs cannot produce
    /// that shape on its own: it requires the head's own block to already be
    /// on disk, only its state to be missing. So this bails out untouched,
    /// rather than reporting corruption for a directory `from_db_state` has
    /// always accepted.
    pub fn repair_head(&mut self) -> Result<(), Error> {
        let start = self.head()?;
        // `has_state` checks `pending_states` before the backend, but that
        // buffer is always empty here: this runs once per resume, right after
        // `from_parts` built a fresh one, before anything has been inserted.
        // So this is a pure backend check, not a reason to reach for a raw
        // table read instead.
        if self.has_state(&start)? {
            return self.drop_stateless_branches(start, start);
        }

        // See "A head with no block at all" above.
        let Some((mut slot, mut parent_root)) = self.block_entry(&start) else {
            return match self.chain {
                Chain::Lean => Err(Error::UnexpectedMissingBlockHeader(start)),
                Chain::Beacon => Ok(()),
            };
        };

        let finalized = self.latest_finalized()?;
        let mut cursor = start;
        let mut hops = 0usize;

        loop {
            // `anchor_slot <= finalized.slot` always holds, so the two bounds
            // coincide on a fresh checkpoint-sync anchor with no finalization
            // progress yet. The tie, and everything at or below finalized in
            // general, is reported as `AnchorStateLost`: it names the
            // checkpoint and a remedy, which `UnexpectedMissingState` does
            // not. Only where the anchor sits strictly *above* finalized
            // does a stop at or below it get the more specific error: there,
            // "this directory never held that block" is the more accurate
            // statement than a reader would get from the checkpoint's own
            // (later) slot.
            if slot <= finalized.slot {
                return Err(
                    if slot <= self.anchor_slot && self.anchor_slot < finalized.slot {
                        Error::UnexpectedMissingState(start)
                    } else {
                        Error::AnchorStateLost {
                            checkpoint: finalized,
                        }
                    },
                );
            }

            hops += 1;
            if hops > STATE_WRITE_QUEUE_CAPACITY + 1 {
                return Err(Error::HeadRepairExceededWindow {
                    start,
                    stalled_at: cursor,
                    hops,
                });
            }

            cursor = parent_root;
            if self.has_state(&cursor)? {
                break;
            }
            let Some(next) = self.block_entry(&cursor) else {
                return Err(Error::UnexpectedMissingBlockHeader(cursor));
            };
            slot = next.0;
            parent_root = next.1;
        }

        warn!(
            from = %start,
            to = %cursor,
            hops,
            "head outran the state writer; rewinding to the newest ancestor with a persisted state"
        );
        self.drop_stateless_branches(start, cursor)
    }

    /// The write half of [`Self::repair_head`]: moves the head from
    /// `old_head` to `new_head`, the same block or an ancestor of it, and
    /// takes every one of [`Self::stateless_branches`] out of fork choice, in
    /// one batch. A crash leaves the directory as it was or repaired, and so
    /// does a write that fails.
    fn drop_stateless_branches(&mut self, old_head: H256, new_head: H256) -> Result<(), Error> {
        let stateless = self.stateless_branches()?;
        if stateless.is_empty() && old_head == new_head {
            return Ok(());
        }
        let (block_root_deletes, block_root_entries) =
            self.block_root_index_changes(old_head, new_head)?;

        let live_chain_keys = stateless
            .iter()
            .map(|(slot, root, _)| encode_slot_root_key(*slot, root))
            .collect();
        let mut batch = self.backend.begin_write()?;
        batch.delete_batch(Table::LiveChain, live_chain_keys)?;
        if self.chain == Chain::Beacon {
            let index_keys = stateless
                .iter()
                .flat_map(|(slot, root, parent_root)| {
                    crate::beacon_api_index::block_entry_keys(root, *slot, parent_root)
                })
                .collect();
            batch.delete_batch(Table::Metadata, index_keys)?;
        }
        batch.delete_batch(Table::BlockRoots, block_root_deletes)?;
        batch.put_batch(Table::BlockRoots, block_root_entries)?;
        batch.put_batch(
            Table::Metadata,
            vec![(KEY_HEAD.to_vec(), new_head.to_ssz())],
        )?;
        batch.commit()?;
        self.live_chain_rows_removed();

        for (slot, root, _) in &stateless {
            warn!(
                slot,
                root = %ShortRoot(&root.0),
                "Removed a block from fork choice: its state was never written"
            );
        }
        Ok(())
    }

    /// Every live block above the finalized one that has no stored state and
    /// no descendant with one, as `(slot, root, parent root)`: what the state
    /// writer had still to write when the process stopped.
    ///
    /// The writer commits states in import order, so every block after the
    /// first it missed is one it missed too, and this is each such block with
    /// all its descendants. A stateless block *below* one with a state is a
    /// gap that order does not leave. Fork choice walks past it without
    /// reading it, while removing it would take the blocks built on it, the
    /// justified one or the head possibly among them, out as well, and they
    /// could not come back: their states read as already imported.
    ///
    /// Asked of the state tables by key, never of a value: a snapshot is over
    /// a hundred megabytes on beacon, and RocksDB reads all of it to answer a
    /// point lookup. A state still on its way to them counts as stored.
    fn stateless_branches(&self) -> Result<Vec<(u64, H256, H256)>, Error> {
        let finalized = self.latest_finalized()?;
        // The finalized block's own slot: on beacon the checkpoint's is its
        // epoch's first, which the block can sit below.
        let floor = self
            .stored_block_slot(&finalized.root)?
            .unwrap_or(finalized.slot);
        let index = self.get_live_chain()?;
        let slots: HashSet<u64> = index
            .values()
            .map(|(slot, _)| *slot)
            .filter(|slot| *slot > floor)
            .collect();

        let mut with_state: Vec<H256> = index
            .keys()
            .filter(|root| self.holds_state_in_memory(root))
            .copied()
            .collect();
        {
            let view = self.backend.begin_read()?;
            for slot in slots {
                for table in [Table::StateDiffs, Table::States] {
                    for key in view.prefix_keys(table, &slot.to_be_bytes())? {
                        with_state.push(decode_slot_root_key(&key?).1);
                    }
                }
            }
        }
        // Every block leading to one with a state stays, whatever it has.
        let mut kept = HashSet::new();
        while let Some(root) = with_state.pop() {
            if let Some((_, parent_root)) = index.get(&root)
                && kept.insert(root)
            {
                with_state.push(*parent_root);
            }
        }
        Ok(index
            .into_iter()
            .filter(|(root, (slot, _))| *slot > floor && !kept.contains(root))
            .map(|(root, (slot, parent_root))| (slot, root, parent_root))
            .collect())
    }

    /// Internal helper to initialize the store with anchor data.
    ///
    /// Header is taken from `anchor_state.latest_block_header`.
    fn init_store(
        backend: Arc<dyn StorageBackend>,
        mut anchor_state: State,
        anchor_body: Option<BlockBody>,
        milliseconds_per_slot: u64,
    ) -> Result<Self, Error> {
        // Save original state_root for validation
        let original_state_root = anchor_state.latest_block_header.state_root;

        // Zero out state_root before computing (state contains header, header contains state_root)
        anchor_state.latest_block_header.state_root = H256::ZERO;

        // Compute state root with zeroed header
        let anchor_state_root = anchor_state.hash_tree_root();

        // Validate: original must be zero (genesis) or match computed (checkpoint sync)
        assert!(
            original_state_root == H256::ZERO || original_state_root == anchor_state_root,
            "anchor header state_root mismatch: expected {anchor_state_root:?}, got {original_state_root:?}"
        );

        // Populate the correct state_root
        anchor_state.latest_block_header.state_root = anchor_state_root;

        let anchor_block_root = anchor_state.latest_block_header.hash_tree_root();

        let anchor_slot = anchor_state.latest_block_header.slot;
        let anchor_checkpoint = Checkpoint {
            root: anchor_block_root,
            slot: anchor_slot,
        };

        // The runtime config a lean directory bootstraps with: built once here
        // so the same value backs both the persisted row and the in-memory
        // `Store`, rather than reconstructing it twice.
        let runtime_config = Arc::new(Config::lean(
            anchor_state.config.genesis_time,
            milliseconds_per_slot,
        ));

        // Insert initial data
        {
            let mut batch = backend.begin_write().expect("write batch");

            // Metadata
            let mut metadata_entries = vec![
                (KEY_DB_VERSION.to_vec(), DB_VERSION.to_ssz()),
                (KEY_CHAIN.to_vec(), vec![Chain::Lean.selector()]),
                (KEY_PRESET.to_vec(), vec![Preset::active().selector()]),
                // Genesis, not zero: `KEY_TIME` is an absolute UNIX
                // millisecond, so the value that means "the clock has not
                // advanced past genesis" is genesis itself.
                (KEY_TIME.to_vec(), runtime_config.genesis_time_ms().to_ssz()),
                (KEY_HEAD.to_vec(), anchor_block_root.to_ssz()),
                (KEY_SAFE_TARGET.to_vec(), anchor_block_root.to_ssz()),
                (KEY_LATEST_JUSTIFIED.to_vec(), anchor_checkpoint.to_ssz()),
                (KEY_LATEST_FINALIZED.to_vec(), anchor_checkpoint.to_ssz()),
                (KEY_ANCHOR_SLOT.to_vec(), anchor_slot.to_ssz()),
            ];
            metadata_entries.extend(config_entries(&runtime_config));
            batch
                .put_batch(Table::Metadata, metadata_entries)
                .expect("put metadata");

            // Block header
            let header_entries = vec![(
                anchor_block_root.to_ssz(),
                anchor_state.latest_block_header.to_ssz(),
            )];
            batch
                .put_batch(Table::BlockHeaders, header_entries)
                .expect("put block header");

            batch
                .put_batch(
                    Table::BlockRoots,
                    vec![(
                        encode_block_root_key(anchor_state.latest_block_header.slot),
                        anchor_block_root.to_ssz(),
                    )],
                )
                .expect("put block root index");

            // Block body (if provided)
            if let Some(body) = anchor_body {
                let body_entries = vec![(anchor_block_root.to_ssz(), body.to_ssz())];
                batch
                    .put_batch(Table::BlockBodies, body_entries)
                    .expect("put block body");
            }

            // State snapshot. The anchor has no parent in the store, so it is
            // the base of every diff chain: store it as a full snapshot in
            // `States` so reconstruction always terminates here. It is only
            // removed by `prune_finalized_states`, once a later snapshot
            // interval is finalized and no kept state's walk reaches it, and
            // never when it is the genesis state at slot 0, which that prune
            // keeps for good.
            let state_entries = vec![(
                encode_slot_root_key(anchor_slot, &anchor_block_root),
                encode_state_value(&BeaconState::Lean(anchor_state.clone())),
            )];
            batch
                .put_batch(Table::States, state_entries)
                .expect("put state");

            // Live chain index
            let index_entries = vec![(
                encode_slot_root_key(anchor_state.latest_block_header.slot, &anchor_block_root),
                anchor_state.latest_block_header.parent_root.to_ssz(),
            )];
            batch
                .put_batch(Table::LiveChain, index_entries)
                .expect("put live chain index");

            batch.commit().expect("commit");
        }

        info!(%anchor_state_root, %anchor_block_root, anchor_slot, "Initialized store");

        Ok(Self::from_parts(
            backend,
            runtime_config,
            Chain::Lean,
            anchor_slot,
        ))
    }

    /// Initialize an empty beacon-chain store.
    ///
    /// Writes only what every later read assumes exists: the format version,
    /// the chain tag, the config, a zero clock and zeroed checkpoints. The
    /// store has no anchor block or state: a node's is built by
    /// [`Store::init_beacon_anchor`], and a caller of this one writes whatever
    /// rows it needs itself.
    ///
    /// `anchor_slot` is that caller's `anchor_state.slot()`, taken as its own
    /// argument rather than read off `anchor_checkpoint`: the stored checkpoint
    /// is epoch-denominated, so its slot is the epoch's *start*, which sits
    /// below the anchor's own slot whenever the anchor is not itself a boundary
    /// block.
    pub fn init_beacon(
        backend: Arc<dyn StorageBackend>,
        genesis_time: u64,
        config: Config,
        anchor_block_root: H256,
        anchor_checkpoint: Checkpoint,
        anchor_slot: u64,
    ) -> Self {
        let runtime_config = Arc::new(Config {
            genesis_time,
            ..config
        });
        let metadata_entries = beacon_metadata_entries(
            &runtime_config,
            // Genesis rather than zero, for the reason `init_store` gives.
            runtime_config.genesis_time_ms(),
            anchor_block_root,
            anchor_checkpoint,
            BeaconCheckpoint::default(),
            anchor_slot,
        );

        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::Metadata, metadata_entries)
            .expect("put metadata");
        batch.commit().expect("commit");

        info!(genesis_time, anchor_slot, "Initialized beacon store");

        Self::from_parts(backend, runtime_config, Chain::Beacon, anchor_slot)
    }

    /// Initialize a beacon-chain store at `anchor`, whole or not at all.
    ///
    /// Every row the anchor needs goes into one batch, the ones
    /// [`Store::init_beacon`] writes included, so a failed write or a crash
    /// leaves the directory as it was: a directory holding the metadata alone
    /// would be resumed as a chain whose head has neither block nor state. The
    /// in-memory copies are filled in only once that batch has committed.
    ///
    /// The construction rules (which pairs are an anchor, what the clock and
    /// checkpoints start at) are the beacon fork choice's
    /// `get_forkchoice_store`, which needs helpers this crate cannot call and
    /// hands their results over in [`BeaconAnchor`].
    ///
    /// The state is written here rather than through the state writer, whose
    /// commit is its own. It is a full snapshot, having no parent to be
    /// diffed against, and keyed by its block's slot, as the writer keys one.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when the backend refuses the batch or its commit.
    pub fn init_beacon_anchor(
        backend: Arc<dyn StorageBackend>,
        config: Config,
        anchor: BeaconAnchor,
    ) -> Result<Self, Error> {
        let BeaconAnchor {
            root,
            block,
            mut state,
            checkpoint,
            time_ms,
            gloas_timeliness,
        } = anchor;
        // A cached `Arc` cannot be flushed later; see `insert_state`.
        state.apply_pending_mutations();
        let runtime_config = Arc::new(Config {
            genesis_time: state.genesis_time(),
            ..config
        });
        let anchor_slot = state.slot();
        let block_slot = block.slot();
        let slot_root_key = encode_slot_root_key(block_slot, &root);

        let mut metadata_entries = beacon_metadata_entries(
            &runtime_config,
            time_ms,
            root,
            Self::beacon_checkpoint_as_stored(checkpoint),
            checkpoint,
            anchor_slot,
        );
        metadata_entries.extend(crate::beacon_api_index::block_entries(&root, &block));
        let (state_root, location) = StateLocation::of(root, &state);
        metadata_entries.push(crate::beacon_api_index::state_entry(&state_root, &location));

        let block_entries = vec![(root.to_ssz(), encode_beacon_block_value(&block))];
        let live_chain_entries = vec![(slot_root_key.clone(), block.parent_root().to_ssz())];
        // The head-diff that maintains the canonical index never writes the
        // block it starts from; see `index_beacon_anchor`.
        let block_root_entries = vec![(encode_block_root_key(block_slot), root.to_ssz())];
        let unrealized_entries = vec![(
            root.to_ssz(),
            encode_unrealized_justification_value(block_slot, checkpoint),
        )];

        let mut batch = backend.begin_write()?;
        batch.put_batch(Table::Metadata, metadata_entries)?;
        batch.put_batch(Table::BlockHeaders, block_entries)?;
        batch.put_batch(Table::LiveChain, live_chain_entries)?;
        batch.put_batch(Table::BlockRoots, block_root_entries)?;
        // A directory being re-anchored may hold this state as a diff, and a
        // root with a diff row does not read as a snapshot to the state writer
        // (`nearest_snapshot_root`).
        batch.delete_batch(Table::StateDiffs, vec![slot_root_key.clone()])?;
        batch.put_batch(
            Table::States,
            vec![(slot_root_key, encode_state_value(&state))],
        )?;
        batch.put_batch(Table::BeaconUnrealizedJustifications, unrealized_entries)?;
        if let Some(timely) = gloas_timeliness {
            let timeliness_entries = vec![(root.to_ssz(), timely.map(u8::from).to_vec())];
            batch.put_batch(Table::BlockTimeliness, timeliness_entries)?;
        }
        batch.commit()?;

        info!(
            genesis_time = runtime_config.genesis_time,
            anchor_slot, "Initialized beacon store"
        );

        let mut store = Self::from_parts(backend, runtime_config, Chain::Beacon, anchor_slot);
        store.cache_state(CacheKey::BlockState(root), Arc::new(state));
        store
            .beacon
            .lock()
            .unwrap()
            .unrealized_justifications
            .insert(root, checkpoint);
        if let Some(timely) = gloas_timeliness {
            store.set_block_timeliness(root, timely);
        }
        Ok(store)
    }

    /// Assembles a `Store` from the fields that vary across constructors,
    /// filling in the rest with fresh, empty buffers shared by every bootstrap
    /// path: [`Store::init_store`] (used by both [`Store::from_anchor_state`]
    /// and [`Store::get_forkchoice_store`]), [`Store::init_beacon`],
    /// [`Store::init_beacon_anchor`] and [`Store::from_db_state`].
    ///
    /// `anchor_slot` is the one field the resume path cannot derive, which is
    /// why the `init_*` paths persist it under [`KEY_ANCHOR_SLOT`] for
    /// [`Store::from_db_state`] to read back.
    fn from_parts(
        backend: Arc<dyn StorageBackend>,
        config: Arc<Config>,
        chain: Chain,
        anchor_slot: u64,
    ) -> Self {
        let state_cache = new_state_cache();
        let pending_states = Arc::new(PendingStates::default());
        let state_rebuilds = Arc::new(StateRebuilds::default());
        let state_writer = Arc::new(StateWriterHandle::spawn(
            backend.clone(),
            chain,
            state_cache.clone(),
            pending_states.clone(),
            state_rebuilds.clone(),
        ));
        Self {
            backend,
            config,
            chain,
            anchor_slot,
            new_payloads: Arc::new(Mutex::new(PayloadBuffer::new(NEW_PAYLOAD_CAP))),
            known_payloads: Arc::new(Mutex::new(PayloadBuffer::new(AGGREGATED_PAYLOAD_CAP))),
            fork_choice: Default::default(),
            gossip_signatures: Arc::new(Mutex::new(GossipSignatureBuffer::new(
                GOSSIP_SIGNATURE_CAP,
            ))),
            attestation_pool: Default::default(),
            fork_choice_snapshot: Default::default(),
            operation_pool: Default::default(),
            state_cache,
            pending_states,
            state_rebuilds,
            committee_cache: Arc::new(CommitteeCache::default()),
            observed_liveness: Arc::new(ObservedLiveness::default()),
            network_head: Arc::new(AtomicU64::new(UNSET_SLOT)),
            judged_head_slot: Arc::new(AtomicU64::new(UNSET_SLOT)),
            active_balance_cache: Arc::new(ActiveBalanceCache::default()),
            target_balance_cache: Arc::new(TargetBalanceCache::default()),
            pubkey_index_cache: Arc::new(PubkeyIndexCache::default()),
            gossip_reads: Default::default(),
            cold_state_reads: Default::default(),
            checkpoint_advances: Default::default(),
            beacon: Default::default(),
            head_status_generation: Default::default(),
            head_block_fields: Default::default(),
            validated_raw_blocks: Default::default(),
            state_writer,
            state_handoff: Default::default(),
            recent_state_locations: Arc::new(Mutex::new(LruCache::new(
                NonZeroUsize::new(RECENT_STATE_LOCATIONS).expect("non-zero capacity"),
            ))),
            genesis_validators_root: Default::default(),
            latest_light_client: Default::default(),
            light_client_turn: Default::default(),
            finalized_ancestry: Default::default(),
            enforce_eip_8560: true,
            prunes_block_history: false,
            block_history_lock: Default::default(),
        }
    }

    /// The backend, for the sibling modules that read their own rows
    /// (`beacon_api_index`).
    pub(crate) fn backend_ref(&self) -> &dyn StorageBackend {
        self.backend.as_ref()
    }

    /// The location of a state handed to the writer recently, if still held.
    pub(crate) fn recent_state_location(&self, state_root: &H256) -> Option<StateLocation> {
        self.recent_state_locations
            .lock()
            .expect("recent state locations lock poisoned")
            .get(state_root)
            .copied()
    }

    /// The chain's `genesis_validators_root`, read from the finalized anchor
    /// state the first time and kept in memory after: it is a property of the
    /// chain, carried unchanged by every state, so one read serves the
    /// process's whole life.
    pub fn beacon_genesis_validators_root(&self) -> Result<H256, Error> {
        if let Some(root) = self.genesis_validators_root.get() {
            return Ok(*root);
        }
        let finalized = self.latest_finalized()?;
        let state = self
            .get_state(&finalized.root)?
            .ok_or(Error::UnexpectedMissingState(finalized.root))?;
        let root = state.genesis_validators_root();
        Ok(*self.genesis_validators_root.get_or_init(|| root))
    }

    /// The beacon attestation pool: validated votes and single-committee
    /// aggregates, read by the aggregate endpoint and block production.
    ///
    /// Shared by every clone of this `Store`, so there is exactly one per
    /// node. Hold the guard briefly and never across an `.await`. Always empty
    /// on lean.
    pub fn attestation_pool(&self) -> MutexGuard<'_, AttestationPool> {
        self.attestation_pool
            .lock()
            .expect("attestation pool lock poisoned")
    }

    /// The beacon operation pool. Same sharing and locking rules as
    /// [`Store::attestation_pool`].
    pub fn operation_pool(&self) -> MutexGuard<'_, OperationPool> {
        self.operation_pool
            .lock()
            .expect("operation pool lock poisoned")
    }

    // ============ Metadata Helpers ============

    /// Reads an SSZ metadata value that the store's bootstrap path guarantees
    /// exists.
    ///
    /// Names the key on the way out: the lean and beacon paths seed different
    /// key sets, so an absent key means the wrong chain's accessor was reached
    /// on this store, and the key is what says which one.
    pub(crate) fn get_metadata<T: SszDecode>(&self, key: &'static [u8]) -> T {
        self.try_get_metadata(key)
            .unwrap_or_else(|err| panic!("{err} (a {:?} store)", self.chain))
    }

    /// [`Self::get_metadata`] for an accessor that returns a `Result`: a failed
    /// read, a value that does not decode and a key that is absent are errors
    /// for the caller to answer. The Beacon API answers them with a `500`,
    /// where a panic would take the request's task down.
    pub(crate) fn try_get_metadata<T: SszDecode>(&self, key: &'static [u8]) -> Result<T, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        metadata_in(view.as_ref(), key)
    }

    pub(crate) fn set_metadata<T: SszEncode>(&self, key: &[u8], value: &T) {
        self.set_metadata_batch(&[(key, value)]);
    }

    /// Writes several SSZ metadata values under one commit.
    ///
    /// [`Store::set_metadata`] opens and commits a batch per call, so a caller
    /// advancing a set of related keys through it would pay a commit each and
    /// leave a window in which only some of them had landed. An empty slice
    /// writes nothing rather than committing an empty batch, so a caller can
    /// pass only the values that actually changed.
    pub(crate) fn set_metadata_batch<T: SszEncode>(&self, values: &[(&[u8], &T)]) {
        if values.is_empty() {
            return;
        }
        let mut batch = self.backend.begin_write().expect("write batch");
        let entries = values
            .iter()
            .map(|(key, value)| (key.to_vec(), value.to_ssz()))
            .collect();
        batch
            .put_batch(Table::Metadata, entries)
            .expect("put metadata");
        batch.commit().expect("commit");
    }

    // ============ Time ============

    /// The store clock, as a UNIX timestamp in milliseconds. One row, one unit,
    /// both chains.
    ///
    /// Named for its unit because the beacon specification's `Store.time` is
    /// the same quantity in seconds, and the two would otherwise be one
    /// unmarked factor of a thousand apart at every call site. A caller that
    /// wants the specification's number divides; see
    /// [`Self::ms_since_genesis`] for the callers that want an offset instead.
    pub fn time_ms(&self) -> Result<u64, Error> {
        self.try_get_metadata(KEY_TIME)
    }

    /// Sets the store clock. See [`Self::time_ms`] for the unit.
    pub fn set_time_ms(&mut self, time_ms: u64) -> Result<(), Error> {
        self.set_metadata(KEY_TIME, &time_ms);
        Ok(())
    }

    /// How far past genesis the store clock reads, in milliseconds.
    ///
    /// The base of both derived clocks below, and the one place the genesis
    /// subtraction and its saturation are written. Saturates rather than
    /// wrapping: a store seeded at genesis never reads earlier, but an
    /// externally supplied anchor time can.
    ///
    /// Public because it is also what a caller placing a moment *within* the
    /// current slot wants: `ms_since_genesis() % slot_duration_ms` is how far
    /// into its slot the clock reads, which the beacon reorg and
    /// block-timeliness rules compare against their basis-point deadlines.
    pub fn ms_since_genesis(&self) -> u64 {
        self.time_ms()
            .expect("store time exists")
            .saturating_sub(self.config.genesis_time_ms())
    }

    /// How many intervals have elapsed since genesis, each a fifth of the
    /// configured slot.
    ///
    /// Derived from [`Self::time_ms`], not stored: it is the same clock read on
    /// a finer grid, and a second row would be a second thing to keep in step.
    /// This is the grid lean's `on_tick` steps through, running a duty per
    /// step, and the one lean's fork-choice fixtures report.
    ///
    /// The slot is `intervals_since_genesis() / INTERVALS_PER_SLOT` and the
    /// interval within it is the remainder; the former agrees with
    /// [`Self::current_slot`] by construction, since both divide the same
    /// millisecond offset.
    ///
    /// Meaningful on lean only, but not gated: a beacon directory shares the
    /// row this reads, so the answer is well-defined there and simply names a
    /// grid that chain does not schedule on.
    pub fn intervals_since_genesis(&self) -> u64 {
        self.ms_since_genesis() / self.config.milliseconds_per_interval()
    }

    /// The slot the store clock falls in, on either chain.
    ///
    /// Divides by [`Config::slot_duration_ms`] rather than
    /// [`Config::seconds_per_slot`] so a cadence that is not a whole number of
    /// seconds still lands on the right slot: `Config::lean` derives
    /// `seconds_per_slot` by truncating the millisecond value, so for lean the
    /// millisecond field is the authoritative one. The two agree wherever
    /// `slot_duration_ms == seconds_per_slot * 1000`, which every beacon
    /// configuration holds to.
    pub fn current_slot(&self) -> u64 {
        self.ms_since_genesis() / self.config.slot_duration_ms
    }

    // ============ Config ============

    /// The node's runtime configuration.
    ///
    /// Returns an owned handle rather than a reference so the caller can hold
    /// it across the `&mut Store` that every beacon fork-choice entry point
    /// takes alongside it; cloning the `Arc` is one atomic increment, not a
    /// copy of the fork schedule.
    ///
    /// Infallible: fixed at bootstrap and cached, so this never reads the
    /// backend.
    pub fn config(&self) -> Arc<Config> {
        Arc::clone(&self.config)
    }

    // ============ EIP-8560 ============

    /// Whether this node enforces EIP-8560 (temporarily disable attester
    /// slashings) at all. `true` unless the operator turned it off.
    pub fn enforce_eip_8560(&self) -> bool {
        self.enforce_eip_8560
    }

    /// Turns EIP-8560 enforcement on or off for this `Store` and every clone
    /// taken from it afterwards. A clone taken before keeps its own copy, so
    /// call this before handing the store to anything else.
    ///
    /// Off, the node behaves as if it did not implement EIP-8560, including
    /// for blocks it refused while it was on: nothing about a refusal is
    /// remembered, so such a block imports when it is delivered again.
    pub fn set_enforce_eip_8560(&mut self, enforce: bool) {
        self.enforce_eip_8560 = enforce;
    }

    /// Whether EIP-8560 applies at `epoch`: enforcement is on, `epoch` is at
    /// or after `ATTESTER_SLASHINGS_DISABLED_EPOCH`, and its fork is fulu or
    /// later, the forks whose rules read that key.
    ///
    /// `epoch` is a block's own slot's epoch for the block and the attester
    /// slashings it carries, and the clock's epoch for an attester slashing
    /// that arrives on its own, read with the gossip clock disparity allowance
    /// where gossip and the Beacon API validate it. A block from before the
    /// epoch is never subject to it, whenever it is processed.
    ///
    /// EIP-8560 ends at `IZAR_FORK_EPOCH`, which this build has no fork for
    /// yet; once it does, the upper bound `&& epoch <
    /// self.config.izar_fork_epoch` goes here.
    pub fn eip_8560_applies(&self, epoch: u64) -> bool {
        self.enforce_eip_8560
            && epoch >= self.config.attester_slashings_disabled_epoch.0
            && self.config.fork_at_epoch(epoch) >= ForkName::Fulu
    }

    /// Whether block history past the window peers must serve is to be pruned
    /// ([`Self::prune_block_history_before`]).
    pub fn prunes_block_history(&self) -> bool {
        self.prunes_block_history
    }

    /// Turns block history pruning on or off for this `Store` and every clone
    /// taken from it afterwards.
    pub fn set_prunes_block_history(&mut self, prune: bool) {
        self.prunes_block_history = prune;
    }

    /// Replaces the persisted configuration with `config`, on disk and in
    /// this `Store`'s cached copy.
    ///
    /// For a resume only, and nothing here checks `config` against what the
    /// directory holds: the caller must already have done that (a beacon
    /// resume does it in `first_config_difference`). This is what lets a
    /// directory follow a fork its network scheduled after the directory was
    /// initialized.
    ///
    /// # Panics
    ///
    /// If the cached config is shared, that is, if this `Store` has been
    /// cloned or a handle from [`Store::config`] is still alive. Either would
    /// go on serving the old configuration after this returns.
    pub fn replace_config(&mut self, config: Config) {
        assert!(
            Arc::get_mut(&mut self.config).is_some(),
            "replace_config needs the only handle to the cached config"
        );
        // `KEY_CONFIG` and every `CONFIG_ROWS` row, in one commit; this is also
        // what adds a row the directory predates.
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::Metadata, config_entries(&config))
            .expect("put config");
        batch.commit().expect("commit");
        self.config = Arc::new(config);
    }

    /// This store's config with every key the directory predates taken from
    /// `supplied`, plus those keys' names.
    ///
    /// A predated key is a `ConfigRow` with no row in this directory. Its
    /// field holds whatever [`Store::from_db_state`] left there (empty), which
    /// is not a value this directory ever recorded. So the caller should
    /// compare the returned config, not [`Store::config`], against the config
    /// file, then hand the file's to [`Store::replace_config`] to write the
    /// missing rows. Reads only.
    pub fn fill_missing_config_keys(&self, supplied: &Config) -> (Config, Vec<&'static str>) {
        let view = self.backend.begin_read().expect("read view");
        let mut config = (*self.config).clone();
        let mut missing = Vec::new();
        for row in CONFIG_ROWS {
            if view
                .get(Table::Metadata, row.key)
                .expect("get config row")
                .is_none()
            {
                (row.copy)(supplied, &mut config);
                missing.push(row.name);
            }
        }
        (config, missing)
    }

    /// Which consensus protocol this data directory holds.
    ///
    /// Infallible for the same reason [`Store::config`] is: fixed at bootstrap
    /// and cached, so this never reads the backend.
    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// Refuse a lean-only accessor on a beacon store, naming the accessor.
    ///
    /// `Table::BlockHeaders` holds a different shape per chain: a lean
    /// directory a [`BlockHeader`], a beacon one the whole signed block. An
    /// accessor that decodes lean's own types out of it therefore answers
    /// nothing on a beacon directory, and left unchecked it fails inside SSZ
    /// with a length mismatch that names neither the accessor nor the caller.
    ///
    /// A P2P handler reached one through a peer's request on 2026-09-11 and
    /// took the whole swarm actor down with exactly that error, so the check
    /// is here rather than left to every call site to remember. Callers that
    /// need these fields on either chain have
    /// [`block_entry`](Self::block_entry) and
    /// [`block_slot_and_state_root`](Self::block_slot_and_state_root), which
    /// decode per chain.
    #[cold]
    #[track_caller]
    fn lean_only(accessor: &str) -> ! {
        panic!("{accessor} is lean-only and was called on a beacon store");
    }

    // ============ Head ============

    /// Returns the current head block root.
    pub fn head(&self) -> Result<H256, Error> {
        self.try_get_metadata(KEY_HEAD)
    }

    // ============ Safe Target ============

    /// Returns the safe target block root for attestations.
    pub fn safe_target(&self) -> Result<H256, Error> {
        self.try_get_metadata(KEY_SAFE_TARGET)
    }

    /// Sets the safe target block root.
    pub fn set_safe_target(&mut self, safe_target: H256) -> Result<(), Error> {
        self.set_metadata(KEY_SAFE_TARGET, &safe_target);
        Ok(())
    }

    // ============ Checkpoints ============

    /// Returns the latest justified checkpoint.
    pub fn latest_justified(&self) -> Result<Checkpoint, Error> {
        self.try_get_metadata(KEY_LATEST_JUSTIFIED)
    }

    /// Returns the latest finalized checkpoint.
    pub fn latest_finalized(&self) -> Result<Checkpoint, Error> {
        self.try_get_metadata(KEY_LATEST_FINALIZED)
    }

    /// [`Store::latest_finalized`] for a caller that must not panic: `None`
    /// when the row cannot be read, does not decode or is missing.
    pub(crate) fn try_latest_finalized(&self) -> Option<Checkpoint> {
        let view = self.backend.begin_read().ok()?;
        view.read_with(Table::Metadata, KEY_LATEST_FINALIZED, |bytes| {
            Checkpoint::from_ssz_bytes(bytes).ok()
        })
        .ok()
        .flatten()
        .flatten()
    }

    /// The root of the finalized state, whichever chain this store holds.
    ///
    /// Reads [`KEY_LATEST_FINALIZED`] without asking which chain it is on:
    /// both keep their finalized checkpoint there, and the epoch-to-slot
    /// conversion the beacon accessors apply
    /// ([`Store::beacon_finalized_checkpoint`]) touches only the slot, never
    /// the root. So a caller that wants just the anchor, such as a resume
    /// path's genesis check, needs no chain-specific branch at all.
    ///
    /// Every initialized directory has one: `init_store` anchors at the
    /// genesis or checkpoint block, and `init_beacon_anchor` takes its anchor
    /// as an argument and writes it in the same atomic batch as the rest of
    /// the metadata. A zero root is therefore not a state either bootstrap path
    /// can produce; see [`Error::UnanchoredDirectory`] for what it takes to
    /// reach one.
    pub fn finalized_state_root(&self) -> Result<H256, Error> {
        let root = self.latest_finalized()?.root;
        if root.is_zero() {
            return Err(Error::UnanchoredDirectory);
        }
        Ok(root)
    }

    // ============ Checkpoint Updates ============

    /// Updates head, justified, and finalized checkpoints.
    ///
    /// - Head is always updated to the new value.
    /// - Justified is updated if provided.
    /// - Finalized is updated if provided.
    ///
    /// When finalization advances, prunes the LiveChain index.
    pub fn update_checkpoints(&mut self, checkpoints: ForkCheckpoints) -> Result<(), Error> {
        // Read old finalized slot before updating metadata
        let old_finalized_slot = self.latest_finalized()?.slot;
        let old_head = self.head()?;
        let (block_root_deletes, block_root_entries) =
            self.block_root_index_changes(old_head, checkpoints.head)?;

        let mut entries = vec![(KEY_HEAD.to_vec(), checkpoints.head.to_ssz())];

        if let Some(justified) = checkpoints.justified {
            entries.push((KEY_LATEST_JUSTIFIED.to_vec(), justified.to_ssz()));
        }

        if let Some(finalized) = checkpoints.finalized {
            entries.push((KEY_LATEST_FINALIZED.to_vec(), finalized.to_ssz()));
        }

        let mut batch = self.backend.begin_write().expect("write batch");
        batch.put_batch(Table::Metadata, entries).expect("put");
        batch
            .delete_batch(Table::BlockRoots, block_root_deletes)
            .expect("delete old canonical block roots");
        batch
            .put_batch(Table::BlockRoots, block_root_entries)
            .expect("put canonical block roots");
        batch.commit().expect("commit");

        // Lightweight pruning that should happen immediately on finalization advance:
        // live chain index, signatures, and attestation data. These are cheap and
        // affect fork choice correctness (live chain) or attestation processing.
        // Heavy state/block pruning is deferred to prune_old_data().
        if let Some(finalized) = checkpoints.finalized
            && finalized.slot > old_finalized_slot
        {
            match self.chain {
                Chain::Lean => {
                    // The gossip-signature and aggregated payload buffers hold
                    // lean attestations, which a beacon directory never has, so
                    // those two are lean-only. `finalized.slot` is safe to prune
                    // to directly here: lean checkpoints name a real block's own
                    // slot, not an epoch boundary that block may not sit on.
                    let pruned_chain = self
                        .prune_live_chain(finalized.slot)
                        .expect("prune live chain");
                    let pruned_sigs = self.prune_gossip_signatures(finalized.slot);
                    let pruned_payloads = self.prune_stale_aggregated_payloads(finalized.slot);

                    if pruned_chain > 0 || pruned_sigs > 0 || pruned_payloads > 0 {
                        info!(
                            finalized_slot = finalized.slot,
                            pruned_chain, pruned_sigs, pruned_payloads, "Pruned finalized data"
                        );
                    }
                }
                Chain::Beacon => {
                    // An entry below the finalized epoch is never read again:
                    // a block consults its parent's only within one epoch.
                    self.target_balance_cache
                        .prune_below(finalized.slot / slots_per_epoch());
                    // `finalized.slot` is the finalized *epoch's* start slot
                    // (`Store::beacon_checkpoint_as_stored`), which can name a
                    // slot nobody ever built a block for. Pruning to it
                    // directly would delete the finalized block's own row
                    // whenever that start slot was skipped, since the block
                    // itself then sits strictly below it: `filter_block_tree`
                    // and `on_block`'s own checkpoint-descendant check both ask
                    // `get_checkpoint_block` for the ancestor at that start
                    // slot, and `get_ancestor` keeps walking parents past it
                    // looking for a row that no longer exists, a hard
                    // `SpecAssert` rather than a degraded read.
                    //
                    // Use the finalized block's own slot instead:
                    // `prune_live_chain(h)` keeps every row with `slot >= h`,
                    // so the finalized block's row always survives, and any
                    // walk from one of its descendants down to a slot at or
                    // above it stops at or above the finalized block rather
                    // than falling through a gap. Read from `BlockHeaders`
                    // rather than `LiveChain`/`block_index()`: the former
                    // always holds the finalized block (its prune stops below
                    // it), while the latter is exactly the table being pruned
                    // here.
                    match self.block_entry(&finalized.root) {
                        Some((block_slot, _)) => {
                            let pruned_chain =
                                self.prune_live_chain(block_slot).expect("prune live chain");
                            // Same horizon as `LiveChain` above, and for the
                            // same reason: the finalized block's own row must
                            // survive, since a resumed node with nothing
                            // imported past the anchor needs the anchor's own
                            // entry to be a leaf `get_head` can still walk to.
                            let pruned_justifications = self
                                .prune_unrealized_justifications(block_slot)
                                .expect("prune unrealized justifications");
                            if pruned_chain > 0 || pruned_justifications > 0 {
                                info!(
                                    finalized_slot = finalized.slot,
                                    block_slot,
                                    pruned_chain,
                                    pruned_justifications,
                                    "Pruned finalized beacon live chain"
                                );
                            }
                        }
                        None => {
                            warn!(
                                finalized_slot = finalized.slot,
                                finalized_root = %ShortRoot(&finalized.root.0),
                                "Skipping beacon LiveChain prune: no block entry for the finalized root"
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Prune finalized data to keep storage bounded.
    ///
    /// Block headers and bodies are retained for the full history. Proofs of
    /// finalized blocks older than the pruning window are removed, and so are
    /// the states (snapshots and diffs) of finalized snapshot intervals; see
    /// [`prune_finalized_states`](Self::prune_finalized_states). This is the
    /// lean call site for the latter; beacon prunes from the chain actor's
    /// finality horizon instead.
    ///
    /// This is separated from `update_checkpoints` so callers can defer heavy
    /// pruning until after a batch of blocks has been fully processed.
    pub fn prune_old_data(&mut self) -> Result<(), Error> {
        let finalized_slot = self
            .latest_finalized()
            .expect("Failed to get latest finalized checkpoint")
            .slot;
        let tip_slot = self
            .get_block_header(&self.head().expect("Failed to get head block root"))
            .map_or(finalized_slot, |header| {
                header.expect("Failed to get block header").slot
            });
        let pruned_below_slot = self
            .prune_old_block_proofs(finalized_slot, tip_slot)
            .expect("prune old block proofs");
        if pruned_below_slot > 0 {
            info!(pruned_below_slot, "Pruned old finalized block proofs");
        }
        if let Some(pruned) = self.prune_finalized_states()? {
            info!(
                from_slot = pruned.start,
                below_slot = pruned.end,
                "Pruned finalized states"
            );
        }
        Ok(())
    }

    // ============ Blocks ============

    /// `BlockRoots` index diff between the branch ending at `old_root` and the one
    /// ending at `new_root`: slot keys to delete (canonical only on the old branch)
    /// and slot -> root entries to write (canonical on the new branch).
    ///
    /// Both branches must be walkable down to their common ancestor. A root with no
    /// header, genesis' zero parent included, means they have none in common, and
    /// yields [`Error::UnexpectedMissingBlockHeader`] instead of a partial diff.
    fn block_root_index_changes(
        &self,
        mut old_root: H256,
        mut new_root: H256,
    ) -> Result<BlockRootIndexChanges, Error> {
        let mut deletes = Vec::new();
        let mut entries = Vec::new();

        // The head did not move, so the canonical index cannot have changed.
        // Answered before the two reads below because a checkpoint-only
        // advance passes the head through unchanged, and on the beacon arm
        // that is the common case rather than an edge one.
        if old_root == new_root {
            return Ok((deletes, entries));
        }

        // Through `block_entry` rather than `get_block_header`: the walk wants
        // only a slot and a parent root, which both chains' header rows carry,
        // so this diff is the same computation on either.
        let mut old_entry = self
            .block_entry(&old_root)
            .ok_or(Error::UnexpectedMissingBlockHeader(old_root))?;
        let mut new_entry = self
            .block_entry(&new_root)
            .ok_or(Error::UnexpectedMissingBlockHeader(new_root))?;

        // Walk both branches back toward their common ancestor, until we find the common ancestor.
        while old_root != new_root {
            let (old_slot, old_parent) = old_entry;
            let (new_slot, new_parent) = new_entry;
            if old_slot < new_slot {
                entries.push((encode_block_root_key(new_slot), new_root.to_ssz()));
                new_root = new_parent;
                new_entry = self
                    .block_entry(&new_root)
                    .ok_or(Error::UnexpectedMissingBlockHeader(new_root))?;
            } else {
                deletes.push(encode_block_root_key(old_slot));
                old_root = old_parent;
                old_entry = self
                    .block_entry(&old_root)
                    .ok_or(Error::UnexpectedMissingBlockHeader(old_root))?;
            }
        }

        Ok((deletes, entries))
    }

    /// Get block data for fork choice: root -> (slot, parent_root).
    ///
    /// Iterates only the LiveChain table, avoiding Block deserialization.
    /// Returns only non-finalized blocks, automatically pruned on finalization.
    pub fn get_live_chain(&self) -> Result<HashMap<H256, (u64, H256)>, Error> {
        let view = self.backend.begin_read().expect("read view");
        Ok(view
            .prefix_iterator(Table::LiveChain, &[])
            .expect("iterator")
            .filter_map(|res| res.ok())
            .map(|(k, v)| {
                let (slot, root) = decode_slot_root_key(&k);
                let parent_root = H256::from_ssz_bytes(&v).expect("valid parent_root");
                (root, (slot, parent_root))
            })
            .collect())
    }

    /// Return the highest slot in the live chain.
    pub fn max_live_chain_slot(&self) -> Result<Option<u64>, Error> {
        let view = self.backend.begin_read().expect("read view");
        Ok(view
            .prefix_iterator(Table::LiveChain, &[])
            .expect("iterator")
            .filter_map(Result::ok)
            .map(|(key, _)| decode_slot_root_key(&key).0)
            .max())
    }

    /// Get all known block roots as HashSet.
    ///
    /// Useful for checking block existence without deserializing.
    pub fn get_block_roots(&self) -> Result<HashSet<H256>, Error> {
        let view = self.backend.begin_read().expect("read view");
        Ok(view
            .prefix_iterator(Table::LiveChain, &[])
            .expect("iterator")
            .filter_map(|res| res.ok())
            .map(|(k, _)| {
                let (_, root) = decode_slot_root_key(&k);
                root
            })
            .collect())
    }

    /// Prune slot index entries with slot < finalized_slot.
    ///
    /// Blocks/states are retained for historical queries, only the
    /// LiveChain index is pruned.
    ///
    /// Returns the number of entries pruned.
    pub fn prune_live_chain(&mut self, finalized_slot: u64) -> Result<usize, Error> {
        let view = self.backend.begin_read().expect("read view");

        // Collect keys to delete - stop once we hit finalized_slot
        // Keys are sorted by slot (big-endian encoding) so we can stop early
        let keys_to_delete: Vec<_> = view
            .prefix_iterator(Table::LiveChain, &[])
            .expect("iterator")
            .filter_map(|res| res.ok())
            .take_while(|(k, _)| {
                let (slot, _) = decode_slot_root_key(k);
                slot < finalized_slot
            })
            .map(|(k, _)| k.to_vec())
            .collect();
        drop(view);

        let count = keys_to_delete.len();
        if count == 0 {
            return Ok(0);
        }

        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .delete_batch(Table::LiveChain, keys_to_delete)
            .expect("delete non-finalized chain entries");
        batch.commit().expect("commit");
        self.forget_finalized_ancestry();
        // The cached fork-choice weights drop the same blocks by rebuilding.
        self.beacon
            .lock()
            .unwrap()
            .proto_array
            .mark_stale(RebuildReason::Prune);
        Ok(count)
    }

    /// Writes one live-chain index row.
    ///
    /// `insert_signed_block` writes these as part of a block's own batch; this
    /// is the standalone form, for tests and for any caller that needs to put a
    /// row back. Unlike a block's own row, this one can replace a row with
    /// another parent, so it forgets the settled finalized-ancestry verdicts
    /// ([`Self::settled_finalized_ancestry`]) as a delete does.
    pub fn insert_live_chain_entry(&mut self, slot: u64, root: H256, parent_root: H256) {
        let entries = vec![(encode_slot_root_key(slot, &root), parent_root.to_ssz())];
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::LiveChain, entries)
            .expect("put live chain entry");
        batch.commit().expect("commit");
        self.forget_finalized_ancestry();
    }

    /// Deletes the named live-chain index rows.
    ///
    /// Unlike [`prune_live_chain`](Self::prune_live_chain), which drops a whole
    /// slot range below a horizon on either chain, this removes exactly the
    /// `(slot, root)` pairs given. That is what invalidating an execution
    /// payload needs: the roots to drop are a subtree, not a slot window, and
    /// the blocks either side of them at the same slots must survive.
    ///
    /// Dropping the row is the whole of "remove this block from fork choice":
    /// `LiveChain` is the only block source `filter_block_tree`,
    /// `compute_node_weights` and `walk_head` read (through
    /// [`block_index`](Self::block_index)), and the gossip finalized-ancestry
    /// walk reads it too ([`live_chain_ancestor`](Self::live_chain_ancestor)),
    /// so a root with no row contributes no weight to any ancestor and can
    /// never be walked to. The cached fork-choice weights are marked stale
    /// here, so the next head computation rebuilds them from the index
    /// without the rows, and the settled finalized-ancestry verdicts are
    /// forgotten, so none given through a removed row outlives it.
    ///
    /// The block and its state stay in their own tables. Nothing reads them
    /// once the index row is gone, and keeping them means an operator can still
    /// inspect what was rejected.
    pub fn delete_live_chain_entries(&mut self, entries: &[(u64, H256)]) {
        if entries.is_empty() {
            return;
        }
        let keys: Vec<Vec<u8>> = entries
            .iter()
            .map(|(slot, root)| encode_slot_root_key(*slot, root))
            .collect();
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .delete_batch(Table::LiveChain, keys)
            .expect("delete live chain entries");
        batch.commit().expect("commit");
        self.live_chain_rows_removed();
    }

    /// Drops what was computed from `LiveChain` rows that are now deleted.
    fn live_chain_rows_removed(&self) {
        self.forget_finalized_ancestry();
        // A removed block's votes must stop counting for its ancestors. The
        // cached fork-choice weights drop them by rebuilding, which also
        // forgets the node indices the removal invalidates.
        self.beacon
            .lock()
            .unwrap()
            .proto_array
            .mark_stale(RebuildReason::Removal);
    }

    /// Prune gossip signatures for slots <= finalized_slot.
    ///
    /// Returns the number of entries pruned.
    pub fn prune_gossip_signatures(&mut self, finalized_slot: u64) -> usize {
        let mut gossip = self.gossip_signatures.lock().unwrap();
        gossip.prune(finalized_slot)
    }

    /// Prune aggregated payload buffers (new + known) whose target slot is at or below
    /// `finalized_slot`.
    ///
    /// Mirrors leanSpec's `prune_stale_attestation_data` for the two aggregated payload
    /// pools (gossip signatures are pruned separately by `prune_gossip_signatures`).
    /// Returns the total number of data_root entries removed across both buffers.
    pub fn prune_stale_aggregated_payloads(&mut self, finalized_slot: u64) -> usize {
        let pruned_new = self.new_payloads.lock().unwrap().prune(finalized_slot);
        let pruned_known = self.known_payloads.lock().unwrap().prune(finalized_slot);
        pruned_new + pruned_known
    }

    /// Prune proofs of old finalized blocks, keeping a recent window.
    ///
    /// Proofs within [`BLOCK_PROOF_PRUNING_RANGE`] slots of `tip_slot` are
    /// always kept, as are all proofs of non-finalized blocks. Concretely,
    /// with `cutoff = tip_slot - BLOCK_PROOF_PRUNING_RANGE`:
    ///
    /// - if `cutoff <= finalized_slot` (healthy finality): delete proofs for
    ///   `slot < cutoff` (entirely within finalized history);
    /// - otherwise (the non-finalized range exceeds the window): prune nothing,
    ///   since pruning up to `cutoff` would touch non-finalized blocks.
    ///
    /// Headers and bodies are always retained. Finalized blocks can never be
    /// reverted, so their proofs are not needed for fork choice, re-org
    /// safety, or re-aggregation once outside the window.
    ///
    /// Returns the exclusive slot below which proofs were dropped, or 0 when
    /// nothing was pruned. This is a range delete, so the count of removed keys
    /// is not known without reading the table back.
    pub fn prune_old_block_proofs(
        &mut self,
        finalized_slot: u64,
        tip_slot: u64,
    ) -> Result<u64, Error> {
        let cutoff = tip_slot.saturating_sub(BLOCK_PROOF_PRUNING_RANGE);
        // Only prune when the whole window is finalized; never touch
        // non-finalized proofs. A zero cutoff covers nothing.
        if cutoff > finalized_slot || cutoff == 0 {
            return Ok(0);
        }

        // Keys are slot||root in big-endian slot order, so the cutoff's bare
        // slot prefix is an exact upper bound: keys below the cutoff sort
        // before it, and keys at the cutoff sort after it (they extend it with
        // a root). A single range delete drops them all without reading the
        // table (and without walking the tombstones left by earlier prunes).
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .delete_range(
                Table::BlockProof,
                &0u64.to_be_bytes(),
                &cutoff.to_be_bytes(),
            )
            .expect("delete finalized block proofs");
        batch.commit().expect("commit");

        Ok(cutoff)
    }

    /// Deletes the states of finalized snapshot intervals, as one range delete
    /// per call, and returns the slot range it covered (`None` when nothing
    /// new could be deleted, or on lean when the justified block has no state
    /// to choose the cut by).
    ///
    /// `States` and `StateDiffs` are keyed by slot||root, so everything below a
    /// slot is one contiguous key range. Each call deletes
    /// `[watermark, cut)`, where the watermark ([`KEY_STATES_PRUNED_BELOW`]) is
    /// where the previous call stopped, and stores `cut` as the new watermark in
    /// the same atomic batch. Consecutive ranges therefore start exactly where
    /// the last one ended and never overlap, even across a restart, and a
    /// repeated call with unchanged finality is a single metadata read.
    ///
    /// Slot 0 is never in the range: the first call deletes from slot 1. The
    /// genesis state is the one state below finality the node is still asked
    /// for (the Beacon API's `genesis` state id, a tool reading the chain from
    /// its start), so a directory anchored at genesis keeps it for good, like
    /// its genesis block. One anchored past genesis holds nothing at slot 0.
    ///
    /// `cut` is the start of the snapshot interval that holds a finalized
    /// checkpoint's **block**, `b / interval * interval`, where `b` is that
    /// block's own slot taken from its `BlockHeaders` row. The checkpoint is:
    ///
    /// - on beacon, [`latest_finalized`](Self::latest_finalized), which never
    ///   moves back there;
    /// - on lean, [`lean_state_prune_anchor`](Self::lean_state_prune_anchor),
    ///   at or below `latest_finalized`, which a lean reorg can move back.
    ///
    /// The block's slot, not the checkpoint's: on beacon the stored checkpoint
    /// is epoch-denominated, so its slot is the epoch start, which sits above
    /// the block whenever the boundary slot was skipped, and cutting there
    /// would delete the finalized state itself. The interval is the one of the
    /// fork at the block's epoch, so a future per-fork interval is not silently
    /// wrong; on lean it is [`ForkName::Lean`]'s.
    ///
    /// # Why nothing kept can reference a deleted key
    ///
    /// Every state the node can still be asked for is the finalized block's or
    /// a descendant's. A diff-chain walk stops at the first snapshot on its
    /// branch. The first block of any branch inside a snapshot interval is a
    /// snapshot (`is_anchor`: its parent sits in an earlier interval), and the
    /// store's first-ever state is always one, so every such walk stops at or
    /// after `cut`: no kept row references a deleted key.
    ///
    /// Blocks below finality are never imported again (lean's
    /// `process_or_pend_block` drops `slot <= finalized`; beacon's `on_block`
    /// requires a finalized descendant), so no state is written below the
    /// watermark after it moves. That is what makes "never revisit a range"
    /// sound, provided nothing handed off *before* finality moved lands after
    /// the delete. [`insert_state`](Self::insert_state) only queues its write,
    /// so a state of a block imported just before finality advanced past it
    /// may still be waiting on the writer thread; committed after the
    /// tombstones, it would survive them below the watermark for good. The
    /// writer is therefore flushed first, and only once there is a range to
    /// delete, so the common no-op call never waits on it.
    ///
    /// The bare 8-byte slot prefixes are exact range bounds for slot||root
    /// keys: keys below a slot sort before its prefix, and keys at that slot
    /// extend it with a root and so sort after it (see
    /// [`prune_old_block_proofs`](Self::prune_old_block_proofs)).
    pub fn prune_finalized_states(&mut self) -> Result<Option<Range<u64>>, Error> {
        match self.chain {
            Chain::Lean => {
                let Some(anchor) = self.lean_state_prune_anchor()? else {
                    return Ok(None);
                };
                self.prune_states_behind(anchor)
            }
            Chain::Beacon => {
                let finalized = self.latest_finalized()?;
                self.prune_states_behind(finalized)
            }
        }
    }

    /// The checkpoint lean states are pruned behind: the finalized checkpoint
    /// recorded in the justified block's state, or
    /// [`latest_finalized`](Self::latest_finalized) if that is lower.
    ///
    /// Not `latest_finalized` alone: lean derives that from the head's state,
    /// so a reorg to a sibling that finalized less moves it back. Pruning
    /// behind it could delete the state of the checkpoint it moves back to,
    /// which [`verify_anchor_states`](Self::verify_anchor_states) requires on
    /// the next resume. The head always descends from the justified block and
    /// finality never moves back along one branch, so no head built on that
    /// justified block can finalize less than the justified block's own state
    /// does.
    ///
    /// That does not cover `latest_justified` itself moving to another branch
    /// whose state finalized less. It takes any higher justified slot, which
    /// can be a sibling branch's, even one that descends from the finalized
    /// checkpoint, and getting there takes no double or surround votes. The
    /// head follows it, and `latest_finalized` can then fall back to a
    /// checkpoint whose state an earlier call already deleted.
    ///
    /// `None` when there is nothing to prune, or no justified state to judge by.
    fn lean_state_prune_anchor(&self) -> Result<Option<Checkpoint>, Error> {
        let finalized = self.latest_finalized()?;
        // Nothing to prune even behind the upper bound: skip the state read.
        let interval = self.snapshot_interval_at(finalized.slot);
        if finalized.slot / interval * interval <= self.states_pruned_below()? {
            return Ok(None);
        }
        let justified = self.latest_justified()?;
        let Some(state) = self.get_state(&justified.root)? else {
            warn!(
                justified_slot = justified.slot,
                justified_root = %ShortRoot(&justified.root.0),
                "Skipping state prune: the justified block has no state"
            );
            return Ok(None);
        };
        let anchor = state.expect_lean().latest_finalized;
        Ok(Some(std::cmp::min_by_key(anchor, finalized, |c| c.slot)))
    }

    /// Deletes the states below the snapshot interval that holds `finalized`'s
    /// block. See [`prune_finalized_states`](Self::prune_finalized_states).
    fn prune_states_behind(&mut self, finalized: Checkpoint) -> Result<Option<Range<u64>>, Error> {
        let watermark = self.states_pruned_below()?;

        // The checkpoint's slot is never below its block's, so if even that
        // upper bound's interval start is at or below the watermark there is
        // nothing to prune, and the block read is skipped. This runs after
        // every tick and import on beacon, so the common case is the two
        // metadata reads above.
        let hint_interval = self.snapshot_interval_at(finalized.slot);
        if finalized.slot / hint_interval * hint_interval <= watermark {
            return Ok(None);
        }

        let Some(block_slot) = block_slot(self.backend.as_ref(), self.chain, &finalized.root)
        else {
            return Ok(None);
        };
        let interval = self.snapshot_interval_at(block_slot);
        let cut = block_slot / interval * interval;
        // The genesis state at slot 0 is kept: see the doc above. The range is
        // checked against `from`, not the watermark, so an empty one (a cut of
        // 1, under an interval of 1) is never flushed for or returned.
        let from = watermark.max(GENESIS_SLOT + 1);
        if cut <= from {
            return Ok(None);
        }

        // Every write queued before this call commits before the range delete
        // below, so none can resurrect a key under the new watermark.
        self.state_writer.flush();
        let mut batch = self.backend.begin_write().expect("write batch");
        for table in [Table::States, Table::StateDiffs] {
            batch
                .delete_range(table, &from.to_be_bytes(), &cut.to_be_bytes())
                .expect("delete finalized states");
        }
        let watermark_entries = vec![(KEY_STATES_PRUNED_BELOW.to_vec(), cut.to_ssz())];
        batch
            .put_batch(Table::Metadata, watermark_entries)
            .expect("put states pruned below");
        batch.commit().expect("commit");

        Ok(Some(from..cut))
    }

    /// The slot below which finalized states have already been deleted; zero
    /// before the first prune. Slot 0 is the one exception: the genesis state
    /// is never deleted, whatever the watermark (see
    /// [`prune_finalized_states`](Self::prune_finalized_states)).
    pub fn states_pruned_below(&self) -> Result<u64, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        match view
            .read_with(Table::Metadata, KEY_STATES_PRUNED_BELOW, |bytes| {
                u64::from_ssz_bytes(bytes).ok()
            })
            .map_err(Error::Storage)?
        {
            Some(Some(slot)) => Ok(slot),
            Some(None) => Err(Error::CorruptMetadata("states_pruned_below")),
            None => Ok(0),
        }
    }

    /// The snapshot interval of the fork in force at `slot`.
    ///
    /// Lean has one. On beacon it goes through the fork schedule rather than a
    /// shared constant, so a per-fork interval would be picked up here.
    fn snapshot_interval_at(&self, slot: u64) -> u64 {
        let fork = match self.chain {
            Chain::Lean => ForkName::Lean,
            Chain::Beacon => self.config.fork_at_epoch(slot / slots_per_epoch()),
        };
        fork.snapshot_interval()
    }

    /// Get the block header by root.
    pub fn get_block_header(&self, root: &H256) -> Result<Option<BlockHeader>, Error> {
        if self.chain != Chain::Lean {
            Self::lean_only("Store::get_block_header");
        }
        let view = self.backend.begin_read().expect("read view");
        Ok(view
            .read_with(Table::BlockHeaders, &root.to_ssz(), |bytes| {
                BlockHeader::from_ssz_bytes(bytes).expect("valid header")
            })
            .expect("read"))
    }

    // ============ Signed Blocks ============

    /// Insert a block as pending (parent state not yet available).
    ///
    /// One method for both chains, mirroring [`insert_signed_block`](Self::insert_signed_block):
    /// the lean arm stores block data in `BlockHeaders`/`BlockBodies`/`BlockProof`,
    /// the beacon arm stores the whole signed block in a single `BlockHeaders`
    /// row. Neither arm writes to `LiveChain`, which is the one and only
    /// difference from `insert_signed_block`: that omission is exactly what
    /// keeps a pending block invisible to fork choice until its parent
    /// arrives and it is re-inserted as admitted. Lean's proof data
    /// (~3KB+ per block) is persisted to disk in the meantime rather than
    /// held in memory.
    ///
    /// When the block is later processed via [`insert_signed_block`](Self::insert_signed_block),
    /// the same keys are overwritten (idempotent) and a `LiveChain` entry is added.
    ///
    /// Unlike `insert_signed_block`, this never calls
    /// `record_known_attestation_votes`: that call records votes carried by
    /// blocks fork choice has actually admitted, and a pending block is not
    /// admitted.
    ///
    /// A beacon block at or above the finalized slot is also recorded by
    /// `(slot, proposer)`, so the Beacon API's equivocation check sees a
    /// competing block this node holds but has not admitted
    /// ([`Self::has_pending_competing_block`]): in a durable
    /// `beacon_api/v1/pending_proposer/*` row written in the block's own
    /// batch, so a restart keeps it, and in memory.
    pub fn insert_pending_block(
        &mut self,
        root: H256,
        block: SignedBeaconBlock,
    ) -> Result<(), Error> {
        let proposer_key = match &block {
            SignedBeaconBlock::Lean(_) => None,
            beacon_block => Some((beacon_block.slot(), beacon_block.proposer_index())),
        };
        // Read before the batch opens, never while it is: the finalized slot,
        // and the parked-proposer row this block joins.
        let pending_proposer = match proposer_key {
            Some((slot, proposer)) => {
                let finalized_slot = self.latest_finalized()?.slot;
                (slot >= finalized_slot).then(|| {
                    let row = self.pending_proposer_row(slot, proposer, root);
                    (slot, proposer, finalized_slot, row)
                })
            }
            None => None,
        };
        let mut batch = self.backend.begin_write().expect("write batch");

        match block {
            SignedBeaconBlock::Lean(signed_block) => {
                write_signed_block(batch.as_mut(), &root, signed_block);
            }
            beacon_block => {
                // The whole signed block, in one row, through the same
                // `write_beacon_block` `insert_signed_block`'s beacon arm
                // uses: no `BlockBodies` row (a beacon block has no
                // header/body split) and no `BlockProof` row (its signature
                // lives inside the block, not in a separate proof blob).
                write_beacon_block(batch.as_mut(), &root, &beacon_block);
            }
        }

        if let Some((_, _, _, row)) = &pending_proposer
            && let Some(entry) = row.entry.clone()
        {
            batch
                .put_batch(Table::Metadata, vec![entry])
                .expect("put pending proposer row");
        }

        // One commit for both arms, so the write stays atomic.
        batch.commit().expect("commit");

        if let Some((slot, proposer, finalized_slot, row)) = pending_proposer {
            self.record_pending_block_proposer(slot, proposer, root, finalized_slot);
            if !row.known {
                self.beacon
                    .lock()
                    .unwrap()
                    .pending_block_proposers
                    .mark_incomplete(slot);
            }
        }
        Ok(())
    }

    /// Records a parked beacon block's root under `(slot, proposer)` in
    /// memory, unless it is below `finalized_slot`. Prunes what finality has
    /// passed first, then keeps the index within its bounds
    /// ([`PendingProposers::insert`]).
    fn record_pending_block_proposer(
        &self,
        slot: u64,
        proposer: u64,
        root: H256,
        finalized_slot: u64,
    ) {
        if slot < finalized_slot {
            return;
        }
        let mut scratch = self.beacon.lock().unwrap();
        let index = &mut scratch.pending_block_proposers;
        index.prune_below(finalized_slot);
        index.insert(slot, proposer, &[root]);
    }

    /// Whether a beacon block parked by [`Self::insert_pending_block`] is held
    /// for `proposer` at `slot` under a root other than `root`: a competing
    /// block this node holds that `LiveChain` does not list, so the Beacon
    /// API's equivocation check must ask here as well as there.
    ///
    /// An error when none is held but the index cannot vouch for `slot`: its
    /// key bound dropped or turned away a key at or above it, a durable row
    /// did not read, or the directory was written by an older build, whose
    /// parked blocks have no rows (through the head's slot plus one at the
    /// first resume since). That lasts until finality passes the slot recorded;
    /// a durable scan that failed at startup records every slot, so it lasts
    /// until a restart. The check then fails closed rather than answer "no
    /// competitor" for a block this node may hold.
    ///
    /// A parked block's proposer signature was checked before it was parked,
    /// against the head's state (a missing parent) or its parent's (missing
    /// columns), except when the head's state could not name the proposer's
    /// key; such a block counts here too.
    pub fn has_pending_competing_block(
        &self,
        slot: u64,
        proposer: u64,
        root: H256,
    ) -> Result<bool, PendingProposersIncomplete> {
        self.beacon
            .lock()
            .unwrap()
            .pending_block_proposers
            .competes(slot, proposer, root)
    }

    /// Drops the parked-block proposers recorded below `finalized_slot`,
    /// where no publish is accepted any more, in memory and, once finality
    /// has moved since the last prune, their durable rows. A failed durable
    /// prune is logged and retried by the next call: the rows are the API's,
    /// and a resume skips the ones below finality anyway.
    pub fn prune_pending_block_proposers(&mut self, finalized_slot: u64) {
        let prune_durable = {
            let mut scratch = self.beacon.lock().unwrap();
            let index = &mut scratch.pending_block_proposers;
            index.prune_below(finalized_slot);
            finalized_slot > index.durable_pruned_below
        };
        if !prune_durable || self.chain != Chain::Beacon {
            return;
        }
        match self.prune_pending_proposer_rows(finalized_slot) {
            Ok(()) => {
                let mut scratch = self.beacon.lock().unwrap();
                let index = &mut scratch.pending_block_proposers;
                index.durable_pruned_below = index.durable_pruned_below.max(finalized_slot);
            }
            Err(err) => {
                warn!(%err, finalized_slot, "Pruning parked block proposer rows failed");
            }
        }
    }

    /// Insert a signed block, storing the block and signatures separately.
    ///
    /// Blocks and signatures are stored in separate tables because the genesis
    /// block has no signatures. This allows uniform storage of all blocks while
    /// only storing signatures for non-genesis blocks.
    ///
    /// Takes ownership to avoid cloning large signature data.
    ///
    /// One method for both chains, split inline rather than behind a per-chain
    /// helper: the two arms write different tables, and that difference is
    /// exactly what a reader of this function needs to see. Because a beacon
    /// [`Root`](ethlambda_types::beacon::primitives::Root) is already [`H256`],
    /// there is one key type shared by both arms and nothing to bridge.
    pub fn insert_signed_block(
        &mut self,
        root: H256,
        block: SignedBeaconBlock,
    ) -> Result<(), Error> {
        let mut batch = self.backend.begin_write().expect("write batch");

        // The lean arm's post-commit attestation-vote recording has nothing to
        // do for a beacon block, which carries no lean attestations, so the
        // decision is handed back out of the match rather than run
        // unconditionally after the commit.
        let lean_block = match block {
            SignedBeaconBlock::Lean(signed_block) => {
                let block = write_signed_block(batch.as_mut(), &root, signed_block);

                let index_entries = vec![(
                    encode_slot_root_key(block.slot, &root),
                    block.parent_root.to_ssz(),
                )];
                batch
                    .put_batch(Table::LiveChain, index_entries)
                    .expect("put non-finalized chain index");

                Some(block)
            }
            beacon_block => {
                let slot = beacon_block.slot();
                let parent_root = beacon_block.parent_root();

                // The whole signed block, in one row. `BlockHeaders` holds a
                // full lean `BlockHeader` on a lean directory and a whole
                // beacon block here; the two shapes never coexist in one
                // table, since a data directory holds one chain for its whole
                // life (see `Chain`).
                //
                // `BlockBodies` is not written at all on this arm. Lean splits
                // header from body so a header-only query need not pay for the
                // body, and so an empty body can be left out entirely; a
                // beacon block has no such empty case and nothing reads a
                // beacon header without its block, so a second row would only
                // add a write and a way for the two to disagree.
                write_beacon_block(batch.as_mut(), &root, &beacon_block);

                // `BlockRoots` is not written here, on either chain: it
                // indexes the canonical branch, which import order does not
                // determine, so `update_checkpoints` maintains it as the head
                // moves. `BlockProof` is lean's alone, since a beacon block
                // carries its signature inside the block rather than in a
                // separate proof blob.
                let index_entries = vec![(encode_slot_root_key(slot, &root), parent_root.to_ssz())];
                batch
                    .put_batch(Table::LiveChain, index_entries)
                    .expect("put non-finalized chain index");

                // The Beacon API's summary and its slot and parent rows, in
                // the same batch, so an admitted block is never visible
                // without them (see `beacon_api_index`).
                batch
                    .put_batch(
                        Table::Metadata,
                        crate::beacon_api_index::block_entries(&root, &beacon_block),
                    )
                    .expect("put beacon api block index");

                None
            }
        };

        // One commit for both arms, so the write stays atomic: a half-written
        // block would be visible to the LiveChain scan without being
        // decodable from BlockHeaders/BlockBodies.
        batch.commit().expect("commit");

        if let Some(block) = lean_block {
            self.record_known_attestation_votes(&block.body.attestations);
        }
        Ok(())
    }

    // ============ Beacon Checkpoints ============

    /// Returns the beacon store's justified checkpoint.
    ///
    /// Reads the same slot-denominated [`KEY_LATEST_JUSTIFIED`] row lean uses
    /// and converts back. The conversion is exact in both directions: a
    /// checkpoint's epoch is stored as that epoch's own start slot, so
    /// dividing recovers it, and this pair of helpers is the only place either
    /// chain's checkpoint changes units.
    pub fn beacon_justified_checkpoint(&self) -> BeaconCheckpoint {
        Self::as_beacon_checkpoint(
            self.latest_justified()
                .expect("justified checkpoint exists"),
        )
    }

    /// Returns the beacon store's finalized checkpoint. See
    /// [`Store::beacon_justified_checkpoint`] for the unit conversion.
    pub fn beacon_finalized_checkpoint(&self) -> BeaconCheckpoint {
        Self::as_beacon_checkpoint(
            self.latest_finalized()
                .expect("finalized checkpoint exists"),
        )
    }

    /// A stored, slot-denominated [`Checkpoint`] read as a beacon one.
    pub(crate) fn as_beacon_checkpoint(checkpoint: Checkpoint) -> BeaconCheckpoint {
        BeaconCheckpoint {
            epoch: checkpoint.slot / slots_per_epoch(),
            root: checkpoint.root,
        }
    }

    /// A beacon checkpoint in the slot-denominated form both chains store.
    ///
    /// An epoch is stored as its own start slot, which is what makes
    /// [`Store::as_beacon_checkpoint`] recover it exactly, and what lets the
    /// shared finalization-advance comparison read a beacon checkpoint
    /// without a second rule for it.
    pub fn beacon_checkpoint_as_stored(checkpoint: BeaconCheckpoint) -> Checkpoint {
        Checkpoint {
            root: checkpoint.root,
            slot: checkpoint.epoch * slots_per_epoch(),
        }
    }

    /// Returns the beacon store's unrealized justified checkpoint.
    pub fn beacon_unrealized_justified_checkpoint(&self) -> BeaconCheckpoint {
        self.get_metadata(KEY_BEACON_UNREALIZED_JUSTIFIED)
    }

    /// Sets the beacon store's unrealized justified checkpoint.
    ///
    /// No monotonicity check: the specification's own
    /// `update_unrealized_checkpoints` owns that rule, and this is a plain
    /// write underneath it.
    pub fn set_beacon_unrealized_justified_checkpoint(&mut self, checkpoint: BeaconCheckpoint) {
        self.set_metadata(KEY_BEACON_UNREALIZED_JUSTIFIED, &checkpoint);
    }

    /// Returns the beacon store's unrealized finalized checkpoint.
    pub fn beacon_unrealized_finalized_checkpoint(&self) -> BeaconCheckpoint {
        self.get_metadata(KEY_BEACON_UNREALIZED_FINALIZED)
    }

    /// Sets the beacon store's unrealized finalized checkpoint. See
    /// [`Store::set_beacon_unrealized_justified_checkpoint`] for why there is
    /// no monotonicity check here either.
    pub fn set_beacon_unrealized_finalized_checkpoint(&mut self, checkpoint: BeaconCheckpoint) {
        self.set_metadata(KEY_BEACON_UNREALIZED_FINALIZED, &checkpoint);
    }

    /// Advances whichever of the unrealized justified and finalized
    /// checkpoints is `Some`, under one commit.
    ///
    /// The fork choice moves the two as a pair, so they are written as one:
    /// separate commits leave a window in which one has advanced and the
    /// other has not. Passing `None` for one leaves that key alone, and
    /// `None` for both writes nothing at all.
    ///
    /// The *realized* pair has no counterpart here: it goes through
    /// [`Store::update_checkpoints`], the writer both chains share.
    pub fn set_beacon_unrealized_checkpoints(
        &mut self,
        justified: Option<BeaconCheckpoint>,
        finalized: Option<BeaconCheckpoint>,
    ) {
        let mut values: Vec<(&[u8], &BeaconCheckpoint)> = Vec::with_capacity(2);
        if let Some(justified) = justified.as_ref() {
            values.push((KEY_BEACON_UNREALIZED_JUSTIFIED, justified));
        }
        if let Some(finalized) = finalized.as_ref() {
            values.push((KEY_BEACON_UNREALIZED_FINALIZED, finalized));
        }
        self.set_metadata_batch(&values);
    }

    // ============ Beacon Head ============

    /// The payload status of the head node fork choice last picked, for the
    /// store's *current* head root only: `None` before this process has
    /// computed a head, and also while the recorded node is not the current
    /// head (a head move whose status is not recorded yet). Never a status
    /// belonging to another root.
    pub fn head_payload_status(&self) -> Option<PayloadStatus> {
        let head = self.head().ok()?;
        self.payload_status_of_head_node(head)
    }

    /// The payload status fork choice recorded with its head, if the head it
    /// was recorded for is `head`: for a caller that captured the head root
    /// earlier and must not pair it with a status recorded for a later head.
    pub fn payload_status_of_head(&self, head: H256) -> Option<PayloadStatus> {
        self.payload_status_of_head_node(head)
    }

    /// The recorded status, if it was recorded for `head`.
    fn payload_status_of_head_node(&self, head: H256) -> Option<PayloadStatus> {
        self.beacon
            .lock()
            .unwrap()
            .head_node_payload_status
            .filter(|(root, _)| *root == head)
            .map(|(_, status)| status)
    }

    /// Records the head node fork choice just picked: its block `root` and
    /// payload `status`. Order against [`Store::update_checkpoints`] does not
    /// matter, since readers only use the status for a head whose root equals
    /// the recorded one. The record it replaces, when for another root, is
    /// kept as the previous one, for a snapshot that still names that head.
    /// A record that changes bumps the generation
    /// [`Store::snapshot_with_head_status`] checks.
    pub fn set_head_payload_status(&self, root: H256, status: PayloadStatus) {
        let mut beacon = self.beacon.lock().unwrap();
        if beacon.head_node_payload_status == Some((root, status)) {
            return;
        }
        let replaced = beacon.head_node_payload_status.replace((root, status));
        if let Some(replaced) = replaced
            && replaced.0 != root
        {
            beacon.previous_head_node_payload_status = Some(replaced);
        }
        self.head_status_generation.fetch_add(1, Ordering::AcqRel);
    }

    /// A snapshot view, the head root it holds (`KEY_HEAD`), and whether fork
    /// choice picked that head's FULL node: one moment's answer, for a range
    /// answer whose canonical rows and head decision must describe the same
    /// branch.
    ///
    /// Fork choice records a head's status, with its root, in memory, and
    /// writes the head root to the backend as a separate step after it. The
    /// status is paired with the snapshot's own head by root: the record for
    /// it, or the one before, which is still the snapshot head's when the
    /// snapshot was taken between fork choice's two writes. A head recorded
    /// after the status was read (the head moved between the two reads) has
    /// no record yet, so both are read again, up to
    /// [`HEAD_STATUS_ATTEMPTS`] times. A head still without a record is not
    /// known to be FULL, as a status recorded for another root never is.
    ///
    /// A root alone cannot tell a record from the head's latest: fork choice
    /// can leave a root and pick it again on its other node (A EMPTY, then B,
    /// then A FULL), and a snapshot holding the second write of A would pair
    /// it with A's EMPTY record, read before it. So the records are read with
    /// their generation, which every change of record bumps, and kept only
    /// when the generation is the same once the snapshot is open: no record
    /// changed in between, so the head the snapshot holds was written after
    /// its latest record. A changed generation reads both again, and is not
    /// known to be FULL once the attempts run out.
    ///
    /// The status is read before each snapshot is opened, never while one is
    /// held: fork choice reads the backend under the scratch lock, and an
    /// in-memory view is a read lock a queued writer would stall. The
    /// generation is read again with the snapshot held, without that lock.
    fn snapshot_with_head_status(&self) -> Result<HeadSnapshot<'_>, Error> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (recorded, generation) = {
                let beacon = self.beacon.lock().unwrap();
                (
                    [
                        beacon.head_node_payload_status,
                        beacon.previous_head_node_payload_status,
                    ],
                    self.head_status_generation.load(Ordering::Acquire),
                )
            };
            let view = self.backend.begin_snapshot_read()?;
            let head_root = view
                .get(Table::Metadata, KEY_HEAD)?
                .map(|bytes| H256::from_ssz_bytes(&bytes))
                .transpose()
                .map_err(|_| Error::CorruptIndex("head root".to_string()))?;
            let settled = self.head_status_generation.load(Ordering::Acquire) == generation;
            let status = head_root.filter(|_| settled).and_then(|head| {
                recorded
                    .into_iter()
                    .flatten()
                    .find(|&(root, _)| root == head)
                    .map(|(_, status)| status)
            });
            if status.is_some() || head_root.is_none() || attempt >= HEAD_STATUS_ATTEMPTS {
                return Ok(HeadSnapshot {
                    view,
                    head_root,
                    head_is_full: status == Some(PayloadStatus::Full),
                });
            }
        }
    }

    /// The beacon fork-choice head as `(slot, root)`, or `None` if the head
    /// row names a block this store has no header for.
    ///
    /// Derived rather than stored: the head itself is [`KEY_HEAD`], the row
    /// both chains keep and [`Store::update_checkpoints`] is the single writer
    /// of, and the slot comes from the head's own
    /// [`block_entry`](Self::block_entry). A second head row denominated in
    /// `slot || root` would be a value that could drift from the first.
    ///
    /// On a beacon store the head's fields are then kept in memory against
    /// its root (see the `head_block_fields` field), so asking again while
    /// the head stays put costs the `KEY_HEAD` read alone.
    pub fn beacon_head(&self) -> Option<(u64, H256)> {
        self.try_beacon_head().expect("head block reads")
    }

    /// [`Self::beacon_head`] for a request path: a failed read and a block row
    /// that does not decode are errors for the caller to answer (the Beacon
    /// API's `500`), never a panic.
    pub fn try_beacon_head(&self) -> Result<Option<(u64, H256)>, Error> {
        let root = self.head()?;
        let Some(fields) = self.try_block_fields(&root)? else {
            return Ok(None);
        };
        if self.chain == Chain::Beacon {
            *self.head_block_fields.lock().unwrap() = Some((root, fields));
        }
        Ok(Some((fields.0, root)))
    }

    /// `root`'s slot and parent root, without decoding its body.
    ///
    /// The two chains keep different shapes in `Table::BlockHeaders`: a lean
    /// directory a full [`BlockHeader`], a beacon one the whole signed block.
    /// Both answer this question, so the decode is what varies and the caller
    /// does not have to care which chain it is on. That is what lets the
    /// fork-choice tree walk and the `BlockRoots` index diff be written once
    /// for both.
    ///
    /// On the beacon arm this decodes the whole block to reach two fields,
    /// unless `root` is the head [`Store::beacon_head`] last resolved (see
    /// [`block_fields`](Self::block_fields)). Callers walking a chain of them
    /// should build [`Store::block_index`] once instead, which reads the same
    /// links out of `LiveChain`.
    pub fn block_entry(&self, root: &H256) -> Option<(u64, H256)> {
        self.block_fields(root)
            .map(|(slot, parent_root, _)| (slot, parent_root))
    }

    /// [`Self::block_entry`] for a request path, with errors as
    /// [`Self::try_beacon_head`] has them.
    pub fn try_block_entry(&self, root: &H256) -> Result<Option<(u64, H256)>, Error> {
        let fields = self.try_block_fields(root)?;
        Ok(fields.map(|(slot, parent_root, _)| (slot, parent_root)))
    }

    /// `root`'s slot and state root, without decoding its body on lean.
    ///
    /// The sibling of [`block_entry`](Self::block_entry), which answers the
    /// parent-root question instead, and chain-generic for the same reason:
    /// a lean directory keeps a [`BlockHeader`] in `Table::BlockHeaders` and a
    /// beacon one the whole signed block, so the decode is what varies and the
    /// caller does not have to know which chain it is on. On the beacon arm
    /// this decodes the whole block, as [`block_entry`](Self::block_entry)
    /// does.
    ///
    /// Both fields come out of one read, so a caller emitting them together
    /// cannot pair a slot with a state root from a different block. That is
    /// what the chain-event emission needs, and why it does not read them
    /// through two accessors.
    pub fn block_slot_and_state_root(&self, root: &H256) -> Option<(u64, H256)> {
        self.block_fields(root)
            .map(|(slot, _, state_root)| (slot, state_root))
    }

    /// `root`'s slot, parent root and state root: the one read and the one
    /// per-chain decode that [`block_entry`](Self::block_entry) and
    /// [`block_slot_and_state_root`](Self::block_slot_and_state_root) project
    /// out of.
    ///
    /// One decode rather than one per accessor, so the `Table::BlockHeaders`
    /// row shape is stated once and the two public accessors cannot disagree
    /// about which block a row is. Returning all three costs nothing: every
    /// field is already in hand once the row is decoded.
    ///
    /// A beacon block row is the whole signed block (~140 KiB on mainnet), so
    /// the beacon arm first tries the head's fields kept by
    /// [`Store::beacon_head`], when `root` is that head: they were read from
    /// this same `Table::BlockHeaders` row, so they answer exactly what the
    /// decode would. Every other block is decoded from `Table::BlockHeaders`.
    ///
    /// The Beacon API's block summary row (`beacon_api_index`) is never read
    /// here, even though it is smaller: fork choice, block import and the
    /// chain events read their blocks through this, and consensus must answer
    /// from the block row itself, never from an RPC index that could disagree
    /// with it.
    fn block_fields(&self, root: &H256) -> Option<BlockFields> {
        self.try_block_fields(root).expect("block row reads")
    }

    /// [`Self::block_fields`], with a failed read as [`Error::Storage`] and a
    /// row that does not decode as [`Error::CorruptBlock`].
    fn try_block_fields(&self, root: &H256) -> Result<Option<BlockFields>, Error> {
        if self.chain == Chain::Beacon {
            let cached = *self.head_block_fields.lock().unwrap();
            if let Some((cached_root, fields)) = cached
                && cached_root == *root
            {
                return Ok(Some(fields));
            }
        }
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        let fields = view
            .read_with(Table::BlockHeaders, &root.to_ssz(), |bytes| {
                match self.chain {
                    Chain::Lean => {
                        let header = BlockHeader::from_ssz_bytes(bytes).ok()?;
                        Some((header.slot, header.parent_root, header.state_root))
                    }
                    Chain::Beacon => {
                        let block = try_decode_beacon_block_value(bytes)?;
                        Some((block.slot(), block.parent_root(), block.state_root()))
                    }
                }
            })
            .map_err(Error::Storage)?;
        match fields {
            Some(Some(fields)) => Ok(Some(fields)),
            Some(None) => Err(Error::CorruptBlock(*root)),
            None => Ok(None),
        }
    }

    /// Whether a block is stored under `root`.
    pub fn has_block(&self, root: &H256) -> bool {
        let view = self.backend.begin_read().expect("read view");
        view.contains(Table::BlockHeaders, &root.to_ssz())
            .expect("contains")
    }

    /// [`Self::has_block`] for a request path: a failed read is an error for
    /// the caller to answer (the Beacon API's `500`), never a panic.
    pub fn try_has_block(&self, root: &H256) -> Result<bool, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        view.contains(Table::BlockHeaders, &root.to_ssz())
            .map_err(Error::Storage)
    }

    /// Whether the block stored under `root` was admitted to fork choice.
    ///
    /// [`Self::has_block`] answers for a parked block too:
    /// [`Self::insert_pending_block`] writes the same row an import does, for a
    /// block still waiting for its parent or its columns, whose state
    /// transition has not run. It may be invalid, and may never be imported, so
    /// nothing outside this node may be told it exists.
    ///
    /// Told apart by what only an import leaves behind: the Beacon API's
    /// summary row, or, for a block imported before that index existed, what
    /// its backfill goes by (a `LiveChain` entry, the canonical index naming
    /// it, or a stored state). All of it is read through one view, since
    /// opening a second while holding one can deadlock against a writer queued
    /// between the two.
    ///
    /// All of that outlives an `INVALID` verdict, which takes the block out of
    /// fork choice and leaves its state and its summary, so the verdict is
    /// asked first: a refused block is as little for others as a parked one.
    /// The exception is a gloas block whose own payload was refused, which is
    /// still a valid block; see `refused_payload_spares_block_in`.
    pub fn has_admitted_block(&self, root: &H256) -> Result<bool, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        has_admitted_block_in(view.as_ref(), self.chain, root)
    }

    /// The block stored under `root`, if it was admitted to fork choice: what a
    /// request naming a block by root is answered from, where
    /// [`Self::get_signed_block`] would hand out a parked one. See
    /// [`Self::has_admitted_block`].
    pub fn get_admitted_block(&self, root: &H256) -> Result<Option<SignedBeaconBlock>, Error> {
        if !self.has_admitted_block(root)? {
            return Ok(None);
        }
        self.get_signed_block(root)
    }

    /// [`Self::get_signed_block_raw_ssz`] of an admitted block, as
    /// [`Self::get_admitted_block`] is of [`Self::get_signed_block`].
    ///
    /// A lean block is read before its admission is looked up, which needs
    /// the slot in its header row: asked the other way round, every block of
    /// an answer would have that row read twice.
    pub fn get_admitted_block_raw_ssz(
        &self,
        root: &H256,
    ) -> Result<Option<(ForkName, Vec<u8>)>, Error> {
        if self.chain == Chain::Lean {
            let Some(block) = self.get_signed_block(root)? else {
                return Ok(None);
            };
            let view = self.backend.begin_read().map_err(Error::Storage)?;
            let admitted = has_import_row_in(view.as_ref(), block.slot(), root)?;
            return Ok(admitted.then(|| (block.fork_name(), block.to_ssz())));
        }
        if !self.has_admitted_block(root)? {
            return Ok(None);
        }
        self.get_signed_block_raw_ssz(root)
    }

    /// How long the SSZ of the admitted beacon block stored under `root` is,
    /// without copying or decoding it: what a response carrying the block is
    /// admitted by before any of it is built.
    ///
    /// `None` for a block parked before import as for one never stored, as
    /// [`Self::get_admitted_block`] answers: a request about a parked block is
    /// then refused the way an unknown root is, never by a gate that only a
    /// long stored row reaches. Admission and length come out of one view.
    pub fn admitted_block_ssz_len(&self, root: &H256) -> Result<Option<usize>, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        if !has_admitted_block_in(view.as_ref(), self.chain, root)? {
            return Ok(None);
        }
        // One byte of the row is the fork's tag.
        view.read_with(Table::BlockHeaders, &root.to_ssz(), |row| {
            row.len().saturating_sub(1)
        })
        .map_err(Error::Storage)
    }

    /// Every stored beacon block as `root -> (slot, parent_root)`.
    ///
    /// Built once per tree walk and passed down rather than re-read per hop:
    /// `get_weight` calls `get_ancestor` once per active validator, so a point
    /// lookup per hop would multiply a scan the specification already writes
    /// as naive by a backend round trip.
    ///
    /// The same `LiveChain` scan lean's fork choice reads through
    /// [`Store::get_live_chain`], under the name the beacon specification uses
    /// and without the `Result`: the beacon fork choice's error type lives in
    /// `ethlambda-types` and cannot name a storage error, like the rest of the
    /// scratch accessors below.
    pub fn block_index(&self) -> HashMap<H256, (u64, H256)> {
        self.get_live_chain().expect("live chain scan")
    }

    /// The [`block_index`](Self::block_index) rows at one `slot`: every
    /// stored, unfinalized block at that slot as `root -> (slot, parent_root)`.
    ///
    /// A seek to the slot's key prefix rather than a scan of the whole
    /// `LiveChain`, for a caller that asks about one slot only: a gossip rule
    /// an unauthenticated message can reach must not cost a pass over every
    /// unfinalized block, which a stalled finality makes long.
    pub fn block_index_at_slot(&self, slot: u64) -> HashMap<H256, (u64, H256)> {
        let view = self.backend.begin_read().expect("read view");
        view.prefix_iterator(Table::LiveChain, &slot.to_be_bytes())
            .expect("iterator")
            .filter_map(|res| res.ok())
            .map(|(k, v)| {
                let (slot, root) = decode_slot_root_key(&k);
                let parent_root = H256::from_ssz_bytes(&v).expect("valid parent_root");
                (root, (slot, parent_root))
            })
            .collect()
    }

    /// Whether some live block at a slot past `slot` has `parent_root` as its
    /// parent.
    ///
    /// Seeks to the first row past `slot` and goes forward, so it costs one
    /// seek per live block after `slot` and none for those before it, however
    /// many a stalled finality has kept.
    pub fn has_live_chain_child_after(&self, parent_root: &H256, slot: u64) -> Result<bool, Error> {
        let Some(first) = slot.checked_add(1) else {
            return Ok(false);
        };
        let view = self.backend.begin_read()?;
        let mut from = first.to_be_bytes().to_vec();
        while let Some((key, parent)) = view.first_at_or_after(Table::LiveChain, &from)? {
            if *parent == parent_root.0 {
                return Ok(true);
            }
            from = key.into_vec();
            from.push(0);
        }
        Ok(false)
    }

    /// Get a block (header + body, no signatures) by root.
    ///
    /// Unlike [`get_signed_block`](Self::get_signed_block), this works for the
    /// genesis block, which has no signature entry.
    pub fn get_block(&self, root: &H256) -> Result<Option<Block>, Error> {
        if self.chain != Chain::Lean {
            Self::lean_only("Store::get_block");
        }
        let view = self.backend.begin_read().expect("read view");
        let key = root.to_ssz();

        let Some(header) = view
            .read_with(Table::BlockHeaders, &key, |bytes| {
                BlockHeader::from_ssz_bytes(bytes).expect("valid header")
            })
            .expect("read")
        else {
            return Ok(None);
        };

        let body = if header.body_root == *EMPTY_BODY_ROOT {
            BlockBody::default()
        } else {
            let Some(body) = view
                .read_with(Table::BlockBodies, &key, |bytes| {
                    BlockBody::from_ssz_bytes(bytes).expect("valid body")
                })
                .expect("read")
            else {
                return Ok(None);
            };
            body
        };

        Ok(Some(Block::from_header_and_body(header, body)))
    }

    /// Get a signed block by root, as the fork it was written under.
    ///
    /// One method for both chains, split inline the same way
    /// [`insert_signed_block`](Self::insert_signed_block) is: dispatched on
    /// `self.chain` rather than by trial-decoding, since a data directory
    /// holds one chain for its whole life and the tag is authoritative.
    ///
    /// The lean arm returns None if the header or body (for non-empty
    /// bodies) is missing, or if the proof row is missing for any block
    /// other than the slot-0 anchor.
    ///
    /// Proofs are absent in two cases: genesis-style anchor blocks (no
    /// proposer ever signed them), and finalized blocks whose proofs were
    /// pruned by [`prune_old_block_proofs`](Self::prune_old_block_proofs).
    /// To keep BlocksByRoot symmetric with the fork-choice view for peers,
    /// synthesize an empty proof for the slot-0 anchor only; for any other slot
    /// a missing proof surfaces as `None` (a pruned finalized block can no
    /// longer be served with its proof) rather than as a fabricated block.
    pub fn get_signed_block(&self, root: &H256) -> Result<Option<SignedBeaconBlock>, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;

        match self.chain {
            Chain::Lean => {
                Ok(Self::signed_block_from_view(view.as_ref(), root).map(SignedBeaconBlock::Lean))
            }
            // A failed read or a row that does not decode is an error for
            // the caller to report, not a panic: the Beacon API reads blocks
            // through here and answers a storage failure with a 500.
            Chain::Beacon => match view
                .read_with(
                    Table::BlockHeaders,
                    &root.to_ssz(),
                    try_decode_beacon_block_value,
                )
                .map_err(Error::Storage)?
            {
                Some(Some(block)) => Ok(Some(block)),
                Some(None) => Err(Error::CorruptBlock(*root)),
                None => Ok(None),
            },
        }
    }

    /// The block stored under `root` as the SSZ bytes it was written with,
    /// and the fork its row is tagged with: what
    /// [`get_signed_block`](Self::get_signed_block)`(root)?.to_ssz()` gives,
    /// without decoding the block or encoding it again.
    ///
    /// A beacon `BlockHeaders` row is the fork selector and then the block's
    /// own SSZ (`encode_beacon_block_value`), so the bytes after the tag are
    /// served as they are, never encoded again. They are served only once
    /// they are known to decode, so this read and
    /// [`get_signed_block`](Self::get_signed_block) agree on every row: a row
    /// that is empty, carries a selector this build does not know, carries
    /// lean's (which no beacon row is written with), or does not decode as
    /// the fork its tag names is [`Error::CorruptBlock`], never bytes served
    /// under a fork they may not be.
    ///
    /// The live row is read on every call. A row this store already decoded
    /// is kept (see [`ValidatedRawBlockCache`]), and a read whose row equals
    /// the kept one byte for byte skips the decode; any other row, including
    /// one rewritten since it was kept, is decoded again. A missing row is
    /// `None`, whatever was kept for it.
    ///
    /// A lean store's rows are untagged headers with the body and proof in
    /// tables of their own, so its arm reassembles the block through
    /// [`get_signed_block`](Self::get_signed_block) and encodes it.
    pub fn get_signed_block_raw_ssz(
        &self,
        root: &H256,
    ) -> Result<Option<(ForkName, Vec<u8>)>, Error> {
        match self.chain {
            Chain::Lean => Ok(self
                .get_signed_block(root)?
                .map(|block| (block.fork_name(), block.to_ssz()))),
            Chain::Beacon => {
                let view = self.backend.begin_read().map_err(Error::Storage)?;
                let found = view
                    .read_with(Table::BlockHeaders, &root.to_ssz(), |row| {
                        self.validated_block_ssz(root, row)
                    })
                    .map_err(Error::Storage)?;
                match found {
                    Some(Ok(found)) => Ok(Some(found)),
                    Some(Err(())) => {
                        self.validated_raw_blocks().remove(root);
                        Err(Error::CorruptBlock(*root))
                    }
                    None => {
                        self.validated_raw_blocks().remove(root);
                        Ok(None)
                    }
                }
            }
        }
    }

    /// `row`, a beacon `BlockHeaders` value, as its fork and its block's SSZ,
    /// once it is known to decode as that fork; `Err` for a row that does not.
    /// See [`get_signed_block_raw_ssz`](Self::get_signed_block_raw_ssz).
    fn validated_block_ssz(&self, root: &H256, row: &[u8]) -> Result<(ForkName, Vec<u8>), ()> {
        let (tag, ssz) = row.split_first().ok_or(())?;
        let fork = ForkName::from_selector(*tag)
            .filter(|fork| *fork != ForkName::Lean)
            .ok_or(())?;
        // The lock is held for the lookup only; the comparison and any decode
        // run without it.
        let kept = self.validated_raw_blocks().get(root);
        if kept.as_deref() != Some(row) {
            SignedBeaconBlock::from_ssz(fork, ssz).map_err(|_| ())?;
            self.validated_raw_blocks()
                .insert(*root, Arc::<[u8]>::from(row));
        }
        Ok((fork, ssz.to_vec()))
    }

    /// The validated raw-row cache, recovered from a poisoned lock: every
    /// operation on it leaves it consistent, and it only ever saves a decode.
    fn validated_raw_blocks(&self) -> MutexGuard<'_, ValidatedRawBlockCache> {
        self.validated_raw_blocks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn signed_block_from_view(view: &dyn StorageReadView, root: &H256) -> Option<SignedBlock> {
        let key = root.to_ssz();

        let header = view
            .read_with(Table::BlockHeaders, &key, |bytes| {
                BlockHeader::from_ssz_bytes(bytes).expect("valid header")
            })
            .expect("read")?;

        // Use empty body if header indicates empty, otherwise fetch from DB
        let body = if header.body_root == *EMPTY_BODY_ROOT {
            BlockBody::default()
        } else {
            view.read_with(Table::BlockBodies, &key, |bytes| {
                BlockBody::from_ssz_bytes(bytes).expect("valid body")
            })
            .expect("read")?
        };

        let sig_key = encode_slot_root_key(header.slot, root);
        let proof = view
            .read_with(Table::BlockProof, &sig_key, |bytes| {
                MultiMessageAggregate::from_ssz_bytes(bytes).expect("valid block proof")
            })
            .expect("read");
        let proof = match proof {
            Some(proof) => proof,
            // Synthesis only covers the genesis-style anchor (slot 0). For any
            // other slot a missing proof (pruned finalized block, or genuine
            // corruption) surfaces as `None` rather than a fabricated block.
            None if header.slot == 0 => MultiMessageAggregate::default(),
            None => return None,
        };

        let block = Block::from_header_and_body(header, body);

        Some(SignedBlock {
            message: block,
            proof,
        })
    }

    /// Return the canonical block root at `slot`, or `None` when the canonical
    /// chain has no block there.
    ///
    /// The index is maintained atomically with the head in
    /// [`update_checkpoints`](Self::update_checkpoints), so it always describes
    /// the branch ending at the stored head. It can lag a freshly imported block
    /// that fork choice has not selected yet, but it never runs ahead of the head.
    ///
    /// A `None` covers two cases the index cannot tell apart: a slot the
    /// canonical chain skipped, and a slot below the anchor this store was
    /// bootstrapped from (or, on a beacon directory bootstrapped before
    /// [`index_beacon_anchor`](Self::index_beacon_anchor) existed, the
    /// anchor's own slot). Callers that use this to *reject* something must
    /// treat `None` as "unknown" rather than "not canonical".
    pub fn canonical_root_at_slot(&self, slot: u64) -> Result<Option<H256>, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        canonical_root_in(view.as_ref(), slot)
    }

    /// The canonical blocks at the slots in `[from, until)`, as `(slot, root)`
    /// in slot order, at most `limit` of them.
    ///
    /// One seek per block rather than a read per slot: the index has no row
    /// for an empty slot, so a run of them costs nothing however long it is.
    /// Read off one snapshot, so every block is of one branch.
    pub fn canonical_blocks_in(
        &self,
        from: u64,
        until: u64,
        limit: usize,
    ) -> Result<Vec<(u64, H256)>, Error> {
        let view = self.backend.begin_snapshot_read().map_err(Error::Storage)?;
        let mut blocks = Vec::new();
        let mut next = from;
        while next < until && blocks.len() < limit {
            let Some((key, value)) = view
                .first_at_or_after(Table::BlockRoots, &encode_block_root_key(next))
                .map_err(Error::Storage)?
            else {
                break;
            };
            let slot = <[u8; 8]>::try_from(key.as_ref())
                .map(u64::from_be_bytes)
                .map_err(|_| Error::CorruptIndex("canonical root key".to_owned()))?;
            if slot >= until {
                break;
            }
            let root = H256::from_ssz_bytes(&value)
                .map_err(|_| Error::CorruptIndex(format!("canonical root at slot {slot}")))?;
            blocks.push((slot, root));
            let Some(after) = slot.checked_add(1) else {
                break;
            };
            next = after;
        }
        Ok(blocks)
    }

    /// The lowest slot the canonical `BlockRoots` index has a row for, at or
    /// above the floor block history was pruned to, or `None` while it has
    /// none. The floor leaves out the genesis row, which pruning keeps: the
    /// blocks after it are gone, so the chain held does not start there.
    ///
    /// On a beacon directory this is the anchor block's slot once
    /// [`index_beacon_anchor`](Self::index_beacon_anchor) has run, which sits
    /// below [`anchor_slot`](Self::anchor_slot) whenever the checkpoint
    /// state's own slot was empty, until
    /// [`prune_block_history_before`](Self::prune_block_history_before) moves
    /// past it, or a backfill
    /// ([`insert_block_history`](Self::insert_block_history)) moves it down.
    /// Read from the index rather than cached, so it holds across a resume
    /// with no row of its own: one seek, since the index is keyed by
    /// big-endian slot.
    pub fn earliest_canonical_block_slot(&self) -> Result<Option<u64>, Error> {
        Ok(self.block_floor_and_earliest()?.1)
    }

    /// The floor block history was pruned to and the earliest canonical block
    /// at or above it, off one snapshot, so a prune in between cannot pair one
    /// of its floors with the blocks of another.
    fn block_floor_and_earliest(&self) -> Result<(u64, Option<u64>), Error> {
        let view = self.backend.begin_snapshot_read().map_err(Error::Storage)?;
        let floor = pruned_floor_in(view.as_ref(), KEY_BLOCK_HISTORY_PRUNED_BELOW)?;
        Ok((floor, first_canonical_slot_in(view.as_ref(), floor)?))
    }

    /// The lowest slot a by-range answer about blocks or their envelopes may
    /// start at: the earliest canonical block held
    /// ([`Self::earliest_canonical_block_slot`]).
    ///
    /// Never above the anchor slot while that is still held: an index with no
    /// row yet, or none at the anchor block (a directory indexed before the
    /// anchor's row was written), is served from the anchor slot on. Once
    /// pruning has passed the anchor it is never above the pruned floor
    /// instead, which can name an empty slot.
    pub fn earliest_servable_block_slot(&self) -> Result<u64, Error> {
        let (floor, earliest) = self.block_floor_and_earliest()?;
        let limit = self.anchor_slot.max(floor);
        Ok(earliest.map_or(limit, |slot| slot.min(limit)))
    }

    /// Write a beacon anchor's own slot into the canonical `BlockRoots` index.
    ///
    /// For a caller that wrote its anchor block with
    /// [`insert_signed_block`](Self::insert_signed_block):
    /// [`init_beacon_anchor`](Self::init_beacon_anchor) writes this row in the
    /// batch that writes the block.
    ///
    /// [`update_checkpoints`](Self::update_checkpoints), the index's other
    /// writer, records the blocks between the old head and the new one but
    /// never their common ancestor, and at bootstrap the head *is* the anchor.
    /// Without this row the anchor would be the one canonical block the index
    /// never names, so `/eth/v1/beacon/headers/head` answered `canonical: false`
    /// until the first import moved the head. Lean's `init_store` writes the
    /// same row.
    ///
    /// Keyed by the block's own slot, read back from the block row the caller
    /// has already written, rather than by the anchor state's: a checkpoint
    /// state sits at an epoch's first slot, which is after its latest block
    /// whenever that slot was empty.
    pub fn index_beacon_anchor(&mut self, root: H256) -> Result<(), Error> {
        let (slot, _parent_root) = self
            .block_entry(&root)
            .ok_or(Error::UnexpectedMissingBlockHeader(root))?;
        let entries = vec![(encode_block_root_key(slot), root.to_ssz())];
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::BlockRoots, entries)
            .expect("put anchor block root");
        batch.commit().expect("commit");
        Ok(())
    }

    /// Beacon: the plan of a `BeaconBlocksByRange` answer, the canonical
    /// blocks of `start_slot..=end_slot` in ascending slot order, read one at
    /// a time out of the returned [`StoredBlocks`].
    ///
    /// The plan comes from one snapshot view of the canonical index
    /// ([`StorageBackend::begin_snapshot_read`]), so a head change while it is
    /// made cannot splice two branches into it, and the view is released
    /// before this returns: nothing is held while the answer is written. A
    /// head change after it cannot splice one in either, since the plan names
    /// blocks by root. A skipped slot has no index row and is left out. Only
    /// the index is read here; no block is.
    pub fn canonical_beacon_blocks(
        &self,
        start_slot: u64,
        end_slot: u64,
    ) -> Result<StoredBlocks, Error> {
        assert!(
            self.chain == Chain::Beacon,
            "canonical_beacon_blocks is beacon-only and was called on a lean store"
        );
        self.canonical_blocks(start_slot, end_slot)
    }

    /// The plan of a `BlocksByRange` answer on this store's chain: what
    /// [`canonical_beacon_blocks`](Self::canonical_beacon_blocks) plans, on
    /// either chain. Lean's `blocks_by_range` answers come from here; each
    /// block is read when its turn comes through
    /// [`get_admitted_block_raw_ssz`](Self::get_admitted_block_raw_ssz), whose
    /// lean arm reassembles the block from its header, body and proof rows.
    pub fn canonical_blocks(&self, start_slot: u64, end_slot: u64) -> Result<StoredBlocks, Error> {
        let view = self.backend.begin_snapshot_read().map_err(Error::Storage)?;
        let mut roots = VecDeque::new();
        for slot in start_slot..=end_slot {
            let root = view
                .get(Table::BlockRoots, &encode_block_root_key(slot))
                .map_err(Error::Storage)?;
            if let Some(bytes) = root {
                let root = H256::from_ssz_bytes(&bytes).map_err(|_| {
                    Error::Storage(format!("the index row of slot {slot} is not a root").into())
                })?;
                roots.push_back(root);
            }
        }
        Ok(StoredBlocks {
            store: self.clone(),
            roots,
        })
    }

    /// Beacon: the plan of a `BeaconBlocksByRoot` answer, `roots` in the
    /// order given, read one at a time out of the returned [`StoredBlocks`].
    /// Reads nothing here: a root this node holds no block for is passed over
    /// when its turn comes. A root named twice is planned twice; a caller
    /// that wants each block once passes each root once.
    pub fn beacon_blocks_of(&self, roots: impl IntoIterator<Item = H256>) -> StoredBlocks {
        assert!(
            self.chain == Chain::Beacon,
            "beacon_blocks_of is beacon-only and was called on a lean store"
        );
        self.blocks_of(roots)
    }

    /// The plan of a `BlocksByRoot` answer on this store's chain: what
    /// [`beacon_blocks_of`](Self::beacon_blocks_of) plans, on either chain.
    /// Lean's `blocks_by_root` answers come from here. Reads nothing here,
    /// and a root named twice is planned twice, as there.
    pub fn blocks_of(&self, roots: impl IntoIterator<Item = H256>) -> StoredBlocks {
        StoredBlocks {
            store: self.clone(),
            roots: roots.into_iter().collect(),
        }
    }

    // ============ States ============
    // ============ States ============

    /// Returns the state for the given block root.
    ///
    /// One method for both chains, split inline the same way
    /// [`get_signed_block`](Self::get_signed_block) is: dispatched on
    /// `self.chain` rather than on the returned value's own shape, since a
    /// data directory holds one chain for its whole life and the tag is
    /// authoritative.
    ///
    /// The lookup order (cache, then the `pending_states` write-buffer, then
    /// the backend) and the per-chain reconstruction live on
    /// [`read_state`](crate::state_writer::read_state), which this calls
    /// directly rather than restating: one copy of the algorithm is one copy
    /// that can go stale.
    ///
    /// Safe to call from many threads for the same root at once: a miss
    /// that finds a rebuild of `root` already under way waits for it and
    /// returns its state rather than reading the state again. See
    /// [`StateRebuilds`].
    ///
    /// `Ok(None)` when no state is stored for `root`. `Err` when a read from
    /// the backend fails or a stored row does not decode
    /// ([`Error::CorruptState`]), wrapped in [`Error::StateRebuild`]. A
    /// corrupt state is shared with every caller that waited on its rebuild;
    /// a failed read is returned only by the caller that ran it, and a caller
    /// that waited on it reads again.
    pub fn get_state(&self, root: &H256) -> Result<Option<Arc<BeaconState>>, Error> {
        read_state(
            self.backend.as_ref(),
            self.chain,
            &self.state_cache,
            &self.pending_states,
            &self.state_rebuilds,
            root,
            Caching::Cache,
        )
    }

    /// [`Self::get_state`] for a reader that is not consensus: the state for
    /// `root` from the cache or the write buffer when it is there, otherwise
    /// rebuilt from storage and returned *without* being put in the cache.
    ///
    /// The cache holds the states fork choice and gossip validation are
    /// about to need (the head, recent parents, checkpoint states). A
    /// historical state the Beacon API serves (the finalized one, a state
    /// rebuilt for a skipped slot) is rarely one of them, and caching it
    /// would evict one that is, which the next import then rebuilds. A hit
    /// is promoted like any lookup; nothing is evicted.
    ///
    /// Shares [`Self::get_state`]'s rebuilds: concurrent misses on one root
    /// read it once whichever method each called, and a [`Self::get_state`]
    /// that waited on a rebuild led from here caches the state itself, so
    /// that method's caching is the same however its rebuild was led. The
    /// rebuilt state is still rebased onto a resident one, so it shares the
    /// registry with the cached states rather than holding a private copy.
    ///
    /// Errors as [`Self::get_state`] does.
    pub fn get_state_without_caching(
        &self,
        root: &H256,
    ) -> Result<Option<Arc<BeaconState>>, Error> {
        read_state(
            self.backend.as_ref(),
            self.chain,
            &self.state_cache,
            &self.pending_states,
            &self.state_rebuilds,
            root,
            Caching::Skip,
        )
    }

    /// The memoized state for `key`, if it is still resident.
    pub fn cached_state(&self, key: CacheKey) -> Option<Arc<BeaconState>> {
        cache_get(&self.state_cache, key, StateCacheMethod::Cached)
    }

    /// Test support: drops `key` from the state cache, so the next read of it
    /// is served from the pending writes or the backend.
    #[doc(hidden)]
    pub fn uncache_state(&self, key: CacheKey) {
        self.state_cache.lock().unwrap().pop(&key);
    }

    /// Memoizes `state` under `key`.
    ///
    /// Takes `&self`, not `&mut self`: the read-only fork-choice helpers derive
    /// on a miss and must be able to record the result. The interior mutex is
    /// what makes that sound, and it is why `checkpoint_state` and the helpers
    /// that reach it can stay `&Store`.
    pub fn cache_state(&self, key: CacheKey, state: Arc<BeaconState>) {
        debug_assert!(
            !state.has_pending_mutations(),
            "a cached Arc cannot be flushed later; flush before wrapping the state in one"
        );
        self.state_cache.lock().unwrap().put(key, state);
    }

    /// Loads the head block's post-state into the state cache, unless it is
    /// there already.
    ///
    /// Beacon gossip validation reads states only through
    /// [`Self::cached_state`], and checks the proposer signature of a block
    /// whose parent has no post-state yet against the head's, dropping one it
    /// finds no state for. An import caches its own post-state, but nothing
    /// else puts the head's there: not after a resume, before the first
    /// import (fork choice judges a head from an earlier epoch by its
    /// persisted unrealized justification, not its state), and not once other
    /// state reads push it out while nothing imports. So the resume path calls
    /// this, and so does the beacon chain actor's slot tick, where it is
    /// usually a cache hit.
    ///
    /// A head with no state leaves the cache as it was: the resume path has
    /// already refused a directory like that before it gets here.
    pub fn cache_head_state(&self) -> Result<(), Error> {
        let head = self.head()?;
        if let Some(state) = self.get_state(&head)? {
            self.cache_state(CacheKey::BlockState(head), state);
        }
        Ok(())
    }

    /// The committee-shuffling cache shared by every clone of this `Store`.
    ///
    /// Returns a cloned `Arc` (an atomic increment, like [`Self::config`])
    /// rather than a borrow of `&self`: a caller that also needs `&mut self`
    /// in the same call, such as `fork_choice::on_block`'s `store` and
    /// `committees` parameters, cannot borrow `self` both ways at once, and
    /// an owned handle sidesteps that rather than forcing every such caller
    /// to split its call in two. The clone is cheap, and every method on the
    /// returned cache takes `&self` regardless of which handle reaches it.
    pub fn committee_cache(&self) -> Arc<CommitteeCache> {
        Arc::clone(&self.committee_cache)
    }

    /// The validators this node has seen act, shared by every clone of this
    /// `Store`. See [`ObservedLiveness`].
    pub fn observed_liveness(&self) -> &ObservedLiveness {
        &self.observed_liveness
    }

    /// The highest head slot this node's peers report that it has not already
    /// imported, or `None` while no connected peer reports one.
    ///
    /// The sync tracker's evidence that the network is ahead of this node. It
    /// is a peer *claim*, not a verified block: P2P drops a head past the wall
    /// clock and does not count a head this node already holds, and the
    /// tracker requires the node's own head to trail the clock, so no claim
    /// can stop a node that is current, and gives up on a lead its head does
    /// not advance towards, so no claim can hold a stalled node for long.
    /// Runtime-only and shared by every clone of this `Store`.
    pub fn network_head(&self) -> Option<u64> {
        let slot = self.network_head.load(Ordering::Relaxed);
        (slot != UNSET_SLOT).then_some(slot)
    }

    /// Publish the peers' head; see [`Self::network_head`]. P2P is the only
    /// writer.
    pub fn set_network_head(&self, slot: Option<u64>) {
        // A slot at the sentinel would read back as no report: clamp it.
        let slot = slot.map_or(UNSET_SLOT, |slot| slot.min(UNSET_SLOT - 1));
        self.network_head.store(slot, Ordering::Relaxed);
    }

    /// The head slot the chain actor last judged the sync gate at, which P2P
    /// reads instead of the head itself: on beacon, reading the head decodes
    /// the whole head block, and the chain actor has just read it anyway.
    /// `None` before the actor's first judgment, and while a beacon head row
    /// names a block the store holds no header for yet (see
    /// [`Store::beacon_head`]). As old as the latest judgment, which follows
    /// every head change on both chains (a lean tick that moved the head
    /// judges again after it, and an import cascade judges between its blocks
    /// once a wall-clock slot, beacon running fork choice for it). Runtime-only
    /// and shared by every clone of this `Store`.
    pub fn judged_head_slot(&self) -> Option<u64> {
        let slot = self.judged_head_slot.load(Ordering::Relaxed);
        (slot != UNSET_SLOT).then_some(slot)
    }

    /// Publish the head slot, `None` for no head; see
    /// [`Self::judged_head_slot`]. The chain actor is the only writer.
    pub fn set_judged_head_slot(&self, slot: Option<u64>) {
        // A slot at the sentinel would read back as no head: clamp it.
        let slot = slot.map_or(UNSET_SLOT, |slot| slot.min(UNSET_SLOT - 1));
        self.judged_head_slot.store(slot, Ordering::Relaxed);
    }

    /// The total-active-balance cache shared by every clone of this store.
    ///
    /// An owned `Arc` for the same reason as [`Self::committee_cache`].
    pub fn active_balance_cache(&self) -> Arc<ActiveBalanceCache> {
        Arc::clone(&self.active_balance_cache)
    }

    /// The per-block target-balance cache shared by every clone of this store.
    ///
    /// An owned `Arc` for the same reason as [`Self::committee_cache`].
    pub fn target_balance_cache(&self) -> Arc<TargetBalanceCache> {
        Arc::clone(&self.target_balance_cache)
    }

    /// The pubkey-index cache shared by every clone of this store.
    ///
    /// An owned `Arc` for the same reason as [`Self::committee_cache`].
    pub fn pubkey_index_cache(&self) -> Arc<PubkeyIndexCache> {
        Arc::clone(&self.pubkey_index_cache)
    }

    /// The state [`Self::read_back_gossip_state`] last kept, if it is the
    /// post-state of `root`.
    pub fn gossip_loaded_state(&self, root: &H256) -> Option<Arc<BeaconState>> {
        self.gossip_reads.lock().kept_for(root)
    }

    /// Keep `state`, `root`'s post-state read back for a gossip check, in a
    /// slot of its own, replacing whichever it held.
    ///
    /// Not in the state cache: such a state is one that cache let go of, and
    /// putting it back would evict one fork choice or the next import reads.
    /// Kept rather than dropped because the votes for one block arrive
    /// together (an aggregate from every committee), and each would otherwise
    /// rebuild it again.
    pub fn keep_gossip_loaded_state(&self, root: H256, state: Arc<BeaconState>) {
        self.gossip_reads.lock().kept = Some((root, state));
    }

    /// Drop the state [`Self::keep_gossip_loaded_state`] kept once it is
    /// below `finalized_slot`, unless it is `keep`'s (the finalized block,
    /// which a skipped epoch boundary puts below that slot): a vote for any
    /// other such block no longer descends from the finalized checkpoint, so
    /// none is checked against it again.
    pub fn prune_gossip_loaded_state(&self, finalized_slot: u64, keep: H256) {
        let mut reads = self.gossip_reads.lock();
        if reads
            .kept
            .as_ref()
            .is_some_and(|(root, state)| state.slot() < finalized_slot && *root != keep)
        {
            reads.kept = None;
        }
    }

    /// Whether [`Self::read_back_gossip_state`] would give `root`'s state, or
    /// try to, if asked now: it is kept, a read of it has room for one more
    /// waiting check, or no read is under way and the pace has passed. For a
    /// caller with costly checks to make before asking, to skip them when
    /// the answer would be no anyway. Only a hint: the read decides again.
    pub fn gossip_read_open(&self, root: &H256, pace: std::time::Duration) -> bool {
        !matches!(
            self.gossip_reads.lock().admit(root, pace),
            ReadAdmission::Refused
        )
    }

    /// `root`'s post-state for a gossip check, read back from storage by
    /// `read` when it is not kept already, or `None` when no read is allowed
    /// or `read` finds nothing. Shared by every clone of this store.
    ///
    /// Rebuilding a state is expensive and gossip arrives at a peer's pace, so
    /// reads are rationed:
    ///
    /// - One root is read at a time. A check for the root being read waits for
    ///   that read and takes its outcome, without running `read` itself, but
    ///   only [`MAX_GOSSIP_READ_WAITERS`] wait at once and each for at most
    ///   [`GOSSIP_READ_WAIT`]: a waiting check holds its caller's validation
    ///   permit, which the rest of gossip needs. Past either, and for another
    ///   root, a check goes on without the state.
    /// - A new root is read no sooner than `pace` after the last read that
    ///   found a state. A `read` that finds nothing (`read` is where a caller
    ///   refuses a root it should not rebuild) leaves the pace as it was, so a
    ///   refused root cannot spend another's turn.
    ///
    /// A state found is kept ([`Self::keep_gossip_loaded_state`]) before the
    /// waiting checks are woken. The read under way ends with `read`, a panic
    /// included.
    pub fn read_back_gossip_state(
        &self,
        root: H256,
        pace: std::time::Duration,
        read: impl FnOnce() -> Option<Arc<BeaconState>>,
    ) -> Option<Arc<BeaconState>> {
        let mut reads = self.gossip_reads.lock();
        match reads.admit(&root, pace) {
            ReadAdmission::Kept(state) => return Some(state),
            ReadAdmission::Refused => return None,
            ReadAdmission::Wait => {
                reads.waiting += 1;
                let (mut reads, _) = self
                    .gossip_reads
                    .done
                    .wait_timeout_while(reads, GOSSIP_READ_WAIT, |reads| {
                        reads.running == Some(root)
                    })
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                reads.waiting -= 1;
                return reads.kept_for(&root);
            }
            ReadAdmission::Lead => {}
        }
        reads.running = Some(root);
        drop(reads);

        let mut lead = GossipRead {
            reads: &self.gossip_reads,
            root,
            found: None,
        };
        lead.found = read();
        lead.found.clone()
    }

    /// The state cached under `key`, or else `advance`'s result, cached under
    /// `key`, with every caller that asks for `key` while it is being
    /// advanced sharing that one call of `advance`.
    ///
    /// For gossip checks that advance a cached block state to an epoch
    /// boundary (`process_slots`, an epoch transition) to read a proposer
    /// lookahead. Each such check used to run its own advancement on a miss,
    /// so a burst of messages naming one `(epoch, root)` ran the same epoch
    /// transition once per message, at once.
    ///
    /// - A caller that finds `key` cached returns it at once.
    /// - Otherwise it joins the advancement of `key` under way, or leads a
    ///   new one: the leader looks in the cache once more (an advancement
    ///   that ended just before may have filled it), then runs `advance`
    ///   with no lock held, caches what it returns, and every caller waiting
    ///   on it returns the same `Arc`.
    /// - At most [`MAX_CHECKPOINT_ADVANCES`] keys are advanced at once. A
    ///   caller for another key gets `None` without running `advance`: to a
    ///   gossip check, a state not available, which is a miss and nothing
    ///   worse.
    /// - Nothing outlives an advancement. Once `advance` has given a state or
    ///   `None`, its entry is removed by the first caller to leave, so the
    ///   next caller for `key` advances again rather than inheriting a
    ///   failure. An `advance` that panicked (the panic still reaches the
    ///   caller that ran it) settles nothing: a caller already waiting runs
    ///   its own `advance` in its place, and the entry stays, still counted
    ///   under the cap, until the last caller inside it leaves. So a caller
    ///   arriving after the panic joins that advancement rather than starting
    ///   a second one beside it, and a panic with no one waiting leaves no
    ///   entry behind.
    pub fn advance_checkpoint_state(
        &self,
        key: CacheKey,
        advance: impl FnOnce() -> Option<Arc<BeaconState>>,
    ) -> Option<Arc<BeaconState>> {
        if let Some(state) = self.cached_state(key) {
            return Some(state);
        }
        let joined = self.checkpoint_advances.join(key)?;
        self.settle_checkpoint_advance(key, joined, advance)
    }

    /// [`Self::advance_checkpoint_state`] for a caller already bounded by an
    /// admission of its own: the Beacon API's duty and attestation data
    /// requests, and the chain actor's one epoch precompute worker.
    ///
    /// It takes part in the same advancements, so it joins one a gossip check
    /// or another such caller started for `key`, and a gossip check joins one
    /// it started: `process_slots` runs once for all of them. Unlike a gossip
    /// check it is never refused for the cap. Its callers have been admitted
    /// already, and to them a miss is a failed request or a lost precompute,
    /// so a burst of gossip filling [`MAX_CHECKPOINT_ADVANCES`] must not turn
    /// them away. A new advancement it starts still counts under the cap
    /// while it runs, so gossip checks never start one past it.
    ///
    /// `None` when `advance`, its own or that of the advancement it joined,
    /// gave nothing; nothing is remembered then, as for a gossip check.
    pub fn advance_checkpoint_state_shared(
        &self,
        key: CacheKey,
        advance: impl FnOnce() -> Option<Arc<BeaconState>>,
    ) -> Option<Arc<BeaconState>> {
        if let Some(state) = self.cached_state(key) {
            return Some(state);
        }
        let joined = self.checkpoint_advances.join_shared(key);
        self.settle_checkpoint_advance(key, joined, advance)
    }

    /// Test support: how many callers are inside the advancement of `key`
    /// under way, 0 when none is. A caller counts from the moment it joins,
    /// before it waits for the advancement's state, so a test can hold an
    /// advancement open until a second caller is known to be waiting on it.
    #[doc(hidden)]
    pub fn checkpoint_advance_callers(&self, key: CacheKey) -> usize {
        self.checkpoint_advances
            .lock()
            .get(&key)
            .map_or(0, |advance| advance.callers)
    }

    /// The result of the advancement `joined` is a place in: the one already
    /// settled, or `advance`'s, run here when no caller has settled it yet
    /// (the cache is looked in once more first) and cached when it gives a
    /// state. `joined` is given up on the way out, a panic included.
    fn settle_checkpoint_advance(
        &self,
        key: CacheKey,
        joined: JoinedAdvance<'_>,
        advance: impl FnOnce() -> Option<Arc<BeaconState>>,
    ) -> Option<Arc<BeaconState>> {
        joined
            .cell
            .get_or_init(|| {
                if let Some(state) = self.cached_state(key) {
                    return Some(state);
                }
                let state = advance();
                if let Some(state) = &state {
                    self.cache_state(key, Arc::clone(state));
                }
                state
            })
            .clone()
    }

    /// `root`'s post-state for a check that would rather give up than queue
    /// behind other rebuilds: the state when it is cached or in the write
    /// buffer, [`RationedState::Absent`] when none is stored, and otherwise
    /// [`Self::get_state`]'s rebuild, unless [`MAX_COLD_STATE_READS`] other
    /// roots are being rebuilt for such checks already, which is
    /// [`RationedState::Busy`].
    ///
    /// A rebuild reads a snapshot and folds a diff into it, about a second of
    /// CPU and several hundred megabytes at its peak on mainnet (see
    /// `StateRebuilds`). Misses on one root already share one rebuild, but
    /// misses on distinct roots each ran their own, so data column sidecars
    /// naming many cold parents rebuilt that many states at once. A caller
    /// asking for a root already being rebuilt here joins that rebuild and
    /// takes no slot of its own.
    ///
    /// Never waits for a slot: its callers hold a validation permit, which
    /// the rest of their pool needs, so a busy answer is returned at once and
    /// what was being checked is dropped rather than held. Block import does
    /// not come through here and is never refused.
    pub fn get_state_rationed(&self, root: &H256) -> Result<RationedState, Error> {
        let cached = self
            .cached_state(CacheKey::BlockState(*root))
            .or_else(|| self.pending_states.get(root));
        if let Some(state) = cached {
            return Ok(RationedState::Found(state));
        }
        if !self.has_state(root)? {
            return Ok(RationedState::Absent);
        }
        let Some(_read) = self.cold_state_reads.admit(*root) else {
            return Ok(RationedState::Busy);
        };
        Ok(match self.get_state(root)? {
            Some(state) => RationedState::Found(state),
            None => RationedState::Absent,
        })
    }

    /// Returns whether a state is available for the given block root.
    ///
    /// True if the state cache or `pending_states` holds the state, a snapshot
    /// exists, or the state can be reconstructed from a diff. Never reads a
    /// value: existence checks only.
    ///
    /// [`Self::has_state_at`] answers the same without reading the block row,
    /// for a caller that knows the block's slot.
    pub fn has_state(&self, root: &H256) -> Result<bool, Error> {
        if self.holds_state_in_memory(root) {
            return Ok(true);
        }
        // Both tables are keyed by block slot then root; no block row, no state.
        // A failed read is an error for the caller (the Beacon API answers it
        // with a 500), never a panic.
        let Some(slot) = try_block_slot(self.backend.as_ref(), self.chain, root)? else {
            return Ok(false);
        };
        self.has_state_row(slot, root)
    }

    /// [`Self::has_state`] for a block whose slot the caller knows, as an
    /// importer does.
    ///
    /// `slot` has to be the block's own. The memory lookups are by root alone
    /// and do not check it, so with another slot a state held in memory is
    /// still found while one on disk is not.
    ///
    /// The answer is the same and the cost is not, for a block not imported
    /// yet. `has_state` first looks up the block row for the slot, by root
    /// alone. Roots are spread over the whole key space and there is no bloom
    /// filter, so finding no row reads a data block of `BlockHeaders` from
    /// disk. The state tables are keyed by slot first: a new block's key lies
    /// past the last one written, which RocksDB tells from the key ranges it
    /// holds in memory.
    ///
    /// Not looking the block row up also means not noticing a corrupt one: for
    /// a block with no state this answers `false` where `has_state` answers
    /// [`Error::CorruptBlock`]. With a state row on record the block row is
    /// read, and a corrupt one is that error here too.
    pub fn has_state_at(&self, slot: u64, root: &H256) -> Result<bool, Error> {
        if self.holds_state_in_memory(root) {
            return Ok(true);
        }
        if !self.has_state_row(slot, root)? {
            return Ok(false);
        }
        // No block row, no state, as in `has_state`.
        let stored = try_block_slot(self.backend.as_ref(), self.chain, root)?;
        Ok(stored == Some(slot))
    }

    /// Whether the state cache or `pending_states` holds `root`'s post-state.
    fn holds_state_in_memory(&self, root: &H256) -> bool {
        // A cached block state is always one that was handed to the writer
        // (`insert_state`, so in `pending_states` until committed) or read back
        // from the backend (`read_state`). A cached state can be one whose rows
        // `prune_finalized_states` has since deleted; that is fine, because
        // nothing below finality is ever asked for as a parent again.
        // `peek`, not `get`: an existence check must not reorder the LRU.
        // Without this, a state stored as a snapshot only (a beacon epoch
        // anchor) costs a full-value read from RocksDB just to be found.
        //
        // Cache first, the same order as `read_state`: a state in flight is in
        // both, so the order changes no answer, and cache first is what makes
        // every call a counted lookup rather than only the ones
        // `pending_states` missed.
        let key = CacheKey::BlockState(*root);
        let cached = self.state_cache.lock().unwrap().peek(&key).is_some();
        crate::metrics::inc_state_cache_lookups(StateCacheMethod::Has, &key, cached);
        // Same pending-before-backend order as `read_state`; see its doc for
        // why the backend never has to consult `pending_states` on its own.
        cached || self.pending_states.get(root).is_some()
    }

    /// Whether a state is stored under `slot || root`, by key alone.
    fn has_state_row(&self, slot: u64, root: &H256) -> Result<bool, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        let key = encode_slot_root_key(slot, root);
        // Diffs first: every non-anchor state has one, so most roots never
        // touch `States`, where even a miss is costly (no bloom filter).
        Ok(view
            .contains(Table::StateDiffs, &key)
            .map_err(Error::Storage)?
            || view.contains(Table::States, &key).map_err(Error::Storage)?)
    }

    /// Persist a post-block state.
    ///
    /// One method for both chains, split inline: dispatched on `state`'s own
    /// variant rather than on `self.chain`, since the write already has a
    /// concrete value in hand (mirrors [`insert_signed_block`](Self::insert_signed_block),
    /// which dispatches its write the same way while its `get_signed_block`
    /// counterpart dispatches reads on `self.chain`).
    ///
    /// The byte-producing half of each arm, and the backend reads, the
    /// commit and the snapshot memo, all live on the background writer in
    /// [`crate::state_writer`]; this method only builds the request and hands
    /// it off.
    ///
    /// Lean: a parent-linked diff, snapshotting at anchors. Every non-genesis
    /// state gets a `StateDiffs` entry. A full snapshot is written to `States`
    /// only when the block crosses a [`ForkName::snapshot_interval`] boundary;
    /// these anchors bound the reconstruction walk. The first child of a state
    /// past its own block is a snapshot with no diff. Both tables are keyed by
    /// the slot of the state's own block, then its root, and are pruned below
    /// finality by [`prune_finalized_states`](Self::prune_finalized_states). The
    /// state is also inserted into the in-memory cache so the immediate next
    /// read (e.g. as a child block's parent state) is hot without
    /// reconstruction. The diff is built against the parent state, identified
    /// by the post-state's own `latest_block_header.parent_root` (the state
    /// transition sets it to the block's parent) and fetched via
    /// [`get_state`](Self::get_state). The parent was persisted when its own
    /// block was imported, so this read is normally a cache hit; a cold cache
    /// falls back to a snapshot read or a diff-chain reconstruction.
    ///
    /// Beacon: a byte-domain [`beacon_state_delta`](crate::beacon_state_delta)
    /// diff, snapshotting at anchors, similar to lean's but working in
    /// the SSZ byte domain rather than the field domain: a beacon validator
    /// registry breaks lean's [`StateDiff`](crate::state_diff::StateDiff)'s "`validators` never changes"
    /// assumption every epoch, so lean's diff cannot be reused as-is. The
    /// delta is computed against the *encoded* bytes of the nearest snapshot
    /// on the state's branch, not against its parent: the snapshot is found
    /// from the post-state's own `latest_block_header.parent_root`, and every
    /// diff in an interval names the same snapshot, so a cold read is one
    /// snapshot plus one delta. The writer thread's `StateWriter::load_snapshot_base`
    /// explains how that snapshot is found and kept without a read per import.
    /// The store's first-ever beacon
    /// state (a bootstrap or checkpoint-sync anchor) has no parent block on
    /// record, so it is always a snapshot regardless of the interval math:
    /// there is no base to diff against.
    ///
    /// The work itself happens on the writer thread; this call returns once
    /// the state is in the cache and the handoff buffer, which is what makes
    /// it readable before it is written. A full queue blocks here.
    ///
    /// # Panics
    ///
    /// If the writer thread has already died from a previous write's panic;
    /// see [`StateWriterHandle::send`](crate::state_writer::StateWriterHandle::send).
    /// The invariant that a child state's parent must already be persisted is
    /// still enforced, and still panics on violation, but on the writer
    /// thread now rather than in this call.
    pub fn insert_state(&mut self, root: H256, mut state: BeaconState) -> Result<(), Error> {
        // A cached `Arc` cannot be flushed later, so every root taken
        // through it would pay the slow, uncached hashing path.
        state.apply_pending_mutations();
        // The Beacon API's state-root row, by the state's canonical root. Free
        // for an imported block's post-state, whose root the import cached in
        // its header; an advanced anchor is hashed once, here.
        let api_state = match &state {
            BeaconState::Lean(_) => None,
            beacon => {
                let (state_root, location) = StateLocation::of(root, beacon);
                self.recent_state_locations
                    .lock()
                    .expect("recent state locations lock poisoned")
                    .put(state_root, location);
                Some((state_root, location))
            }
        };
        let state = Arc::new(state);
        // Both the cache and the buffer take a handle to the same state. The
        // cache is the hot path for the immediate next read; the buffer is
        // what keeps the state readable if the cache evicts it before the
        // writer has committed. See `PendingStates`.
        self.cache_state(CacheKey::BlockState(root), state.clone());
        self.pending_states.insert(root, state.clone());
        crate::metrics::inc_state_write_queue_depth();
        let (start, end) = self.state_writer.send(StateWriteRequest {
            root,
            state,
            api_state,
        });
        // Repeated hand-offs keep the first start and the last end, so the
        // span covers every wait since the caller last took it.
        let mut handoff = self.state_handoff.lock().unwrap();
        *handoff = Some(match *handoff {
            Some((first, _)) => (first, end),
            None => (start, end),
        });
        Ok(())
    }

    /// Takes the span `insert_state` spent handing states to the writer since
    /// the last call, clearing it. `None` when no state was inserted.
    ///
    /// The span is the blocking `send` only, so it is the importer's wait for
    /// the writer (a full queue), not the encode/diff/commit work, which runs
    /// on the writer thread.
    pub fn take_state_handoff(&self) -> Option<(Instant, Instant)> {
        self.state_handoff.lock().unwrap().take()
    }

    // ============ Attestation Extraction ============

    fn record_vote(
        votes: &mut HashMap<u64, AttestationData>,
        validator_id: u64,
        data: &AttestationData,
    ) {
        let should_replace = votes
            .get(&validator_id)
            .is_none_or(|existing| data.supersedes(existing));
        if should_replace {
            votes.insert(validator_id, data.clone());
        }
    }

    /// Record a block's attestations as fork-choice votes.
    ///
    /// Feeds `known_votes`, which is what fork choice weighs: every vote this
    /// node knows, however it arrived. Block production does NOT score against
    /// this map; it reads the branch it is building on through
    /// [`Self::extract_head_vote_window`].
    fn record_known_attestation_votes(&self, attestations: &[AggregatedAttestation]) {
        let mut fork_choice = self.fork_choice.lock().unwrap();
        for attestation in attestations {
            for validator_id in validator_indices(&attestation.aggregation_bits) {
                Self::record_vote(
                    &mut fork_choice.known_votes,
                    validator_id,
                    &attestation.data,
                );
            }
        }
    }

    /// Extract per-validator latest attestations from known fork-choice votes.
    pub fn extract_latest_known_attestations(&self) -> HashMap<u64, AttestationData> {
        self.fork_choice.lock().unwrap().known_votes.clone()
    }

    /// The last `blocks` blocks of the branch ending at `head_root`: which
    /// blocks they are, and the latest vote per validator they carry.
    ///
    /// The baseline for scoring how much fork-choice weight a candidate body
    /// would ADD to the branch it is built on. See [`HeadVoteWindow`] for what
    /// each half answers and why the two must come from one walk.
    ///
    /// Deliberately not [`Self::extract_latest_known_attestations`]. That map
    /// advances in lockstep with the aggregated-payload pool bodies are built
    /// from: [`Self::insert_new_aggregated_payload`] writes `new_votes` and
    /// `new_payloads` in one call, and [`Self::promote_new_aggregated_payloads`]
    /// drains both into their `known` counterparts in one call. A body built
    /// out of that pool can therefore never carry a vote newer than
    /// `known_votes`, so scoring against it reports zero for every candidate
    /// and the head-vote axis is dead.
    ///
    /// Read from the block store on demand rather than kept as a running map
    /// because the answer is branch-relative. `insert_signed_block` runs for
    /// every valid block, including ones on branches this node never adopts,
    /// so a running map would report a vote as carried by the branch we are
    /// building on when only an abandoned sibling carried it. The proposer
    /// would then score the vote at zero on both axes and drop it, leaving the
    /// branch it kept with nothing to pack.
    ///
    /// The walk follows headers, so a block whose body the store does not hold
    /// still bounds the window; only the votes it carried are unreadable. That
    /// is the checkpoint-sync anchor, and it resolves on the first import. The
    /// walk stops at a root with no header at all, which is the normal
    /// terminator: the anchor's parent names no block.
    ///
    /// A read error is treated like a missing record, so it shortens the window
    /// rather than failing the proposal, but it is logged: unlike a missing
    /// record it is never expected.
    pub fn extract_head_vote_window(&self, head_root: H256, blocks: usize) -> HeadVoteWindow {
        let mut window = HeadVoteWindow::default();
        let mut root = head_root;
        for _ in 0..blocks {
            let header = match self.get_block_header(&root) {
                Ok(Some(header)) => header,
                Ok(None) => break,
                Err(err) => {
                    warn!(
                        %err,
                        block_root = %ShortRoot(&root.0),
                        "Head-vote window cut short: failed to read block header"
                    );
                    break;
                }
            };
            window.roots.insert(root);
            match self.get_block(&root) {
                Ok(Some(block)) => {
                    for attestation in block.body.attestations.iter() {
                        for validator_id in validator_indices(&attestation.aggregation_bits) {
                            Self::record_vote(&mut window.votes, validator_id, &attestation.data);
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    warn!(
                        %err,
                        block_root = %ShortRoot(&root.0),
                        "Head-vote window missing a block's votes: failed to read block"
                    );
                }
            }
            root = header.parent_root;
        }
        window
    }

    /// Extract per-validator latest attestations from new (pending) payloads.
    pub fn extract_latest_new_attestations(&self) -> HashMap<u64, AttestationData> {
        self.fork_choice.lock().unwrap().new_votes.clone()
    }

    /// Extract per-validator latest attestations from the raw gossip signature
    /// pool (the spec's `attestation_signatures`).
    ///
    /// Unlike the aggregated pools, this pool holds one entry per validator per
    /// vote, so it reflects raw per-validator signatures before aggregation.
    /// Each validator maps to its highest-slot vote (first-seen-wins on ties).
    pub fn extract_latest_signature_attestations(&self) -> HashMap<u64, AttestationData> {
        self.gossip_signatures
            .lock()
            .unwrap()
            .extract_latest_attestations()
    }

    // ============ Known Aggregated Payloads ============
    //
    // "Known" aggregated payloads are active in fork choice weight calculations.
    // Promoted from "new" payloads at specific intervals (0 with proposal, 4).

    /// Returns a snapshot of known payloads as (AttestationData, Vec<proof>) pairs.
    pub fn known_aggregated_payloads(
        &self,
    ) -> HashMap<H256, (AttestationData, Vec<SingleMessageAggregate>)> {
        let buf = self.known_payloads.lock().unwrap();
        buf.data
            .iter()
            .map(|(root, entry)| (*root, (entry.data.clone(), entry.proofs.clone())))
            .collect()
    }

    /// Combined proof count for a data_root across new and known buffers.
    ///
    /// Cheap check (no cloning) to short-circuit before calling the more
    /// expensive `existing_proofs_for_data` which clones all proof bytes.
    pub fn proof_count_for_data(&self, data_root: &H256) -> usize {
        let new = self
            .new_payloads
            .lock()
            .unwrap()
            .proof_count_for_root(data_root);
        let known = self
            .known_payloads
            .lock()
            .unwrap()
            .proof_count_for_root(data_root);
        new + known
    }

    /// Look up existing proofs for a given data_root from both new and known buffers.
    ///
    /// Returns `(new_proofs, known_proofs)` in priority order: new payloads first
    /// (uncommitted work from the current round), then known payloads (already active
    /// in fork choice). This ordering is used by greedy proof selection to prefer
    /// reusing recent work.
    pub fn existing_proofs_for_data(
        &self,
        data_root: &H256,
    ) -> (Vec<SingleMessageAggregate>, Vec<SingleMessageAggregate>) {
        let new = self.new_payloads.lock().unwrap().proofs_for_root(data_root);
        let known = self
            .known_payloads
            .lock()
            .unwrap()
            .proofs_for_root(data_root);
        (new, known)
    }

    /// Return attestation data entries from the new (pending) payload buffer.
    ///
    /// Used to iterate over data that has pending proofs but may lack gossip
    /// signatures, matching the spec's `new.keys() | gossip_sigs.keys()` union.
    pub fn new_payload_keys(&self) -> Vec<(H256, AttestationData)> {
        self.new_payloads.lock().unwrap().attestation_data_keys()
    }

    /// Batch-insert proofs into the known buffer.
    pub fn insert_known_aggregated_payloads_batch(
        &mut self,
        entries: Vec<(HashedAttestationData, SingleMessageAggregate)>,
    ) {
        let mut fork_choice = self.fork_choice.lock().unwrap();
        for (hashed, proof) in &entries {
            for validator_id in proof.participant_indices() {
                Self::record_vote(&mut fork_choice.known_votes, validator_id, hashed.data());
            }
        }
        self.known_payloads.lock().unwrap().push_batch(entries);
    }

    // ============ New Aggregated Payloads ============
    //
    // "New" aggregated payloads are pending — not yet counted in fork choice.
    // Promoted to "known" via `promote_new_aggregated_payloads`.

    /// Insert a single proof into the new (pending) buffer.
    pub fn insert_new_aggregated_payload(
        &mut self,
        hashed: HashedAttestationData,
        proof: SingleMessageAggregate,
    ) {
        {
            let mut fork_choice = self.fork_choice.lock().unwrap();
            for validator_id in proof.participant_indices() {
                Self::record_vote(&mut fork_choice.new_votes, validator_id, hashed.data());
            }
        }
        self.new_payloads.lock().unwrap().push(hashed, proof);
    }

    /// Batch-insert proofs into the new buffer.
    pub fn insert_new_aggregated_payloads_batch(
        &mut self,
        entries: Vec<(HashedAttestationData, SingleMessageAggregate)>,
    ) {
        let mut fork_choice = self.fork_choice.lock().unwrap();
        for (hashed, proof) in &entries {
            for validator_id in proof.participant_indices() {
                Self::record_vote(&mut fork_choice.new_votes, validator_id, hashed.data());
            }
        }
        self.new_payloads.lock().unwrap().push_batch(entries);
    }

    // ============ Pruning Helpers ============

    /// Promotes all new aggregated payloads to known, making them active in fork choice.
    ///
    /// Drains the new buffer and pushes all entries into the known buffer.
    pub fn promote_new_aggregated_payloads(&mut self) {
        let drained = self.new_payloads.lock().unwrap().drain();
        {
            let mut fork_choice = self.fork_choice.lock().unwrap();
            let mut new_votes = std::mem::take(&mut fork_choice.new_votes);
            for (validator_id, data) in new_votes.drain() {
                Self::record_vote(&mut fork_choice.known_votes, validator_id, &data);
            }
            // Reuse the underlying buffer to keep memory constant
            fork_choice.new_votes = new_votes;
        }
        self.known_payloads.lock().unwrap().push_batch(drained);
    }

    /// Returns the number of entries in the new (pending) aggregated payloads buffer.
    pub fn new_aggregated_payloads_count(&self) -> usize {
        self.new_payloads.lock().unwrap().len()
    }

    /// Returns the number of entries in the known (fork-choice-active) aggregated payloads buffer.
    pub fn known_aggregated_payloads_count(&self) -> usize {
        self.known_payloads.lock().unwrap().len()
    }

    /// Returns the participant bitfields of every pending (new) aggregated
    /// payload, one entry per proof, each tagged with its attestation
    /// `data.slot`.
    ///
    /// Used by the attestation aggregate coverage report, which needs only the
    /// bitfields. Clones just the `AggregationBits` — not the proofs — so it
    /// avoids deep-copying the multi-megabyte `proof_data` blobs that a full
    /// payload snapshot would carry.
    pub fn new_aggregated_payload_participants(&self) -> Vec<(u64, AggregationBits)> {
        let buf = self.new_payloads.lock().unwrap();
        buf.data
            .values()
            .flat_map(|entry| {
                let slot = entry.data.slot;
                entry
                    .proofs
                    .iter()
                    .map(move |proof| (slot, proof.participants.clone()))
            })
            .collect()
    }

    /// Returns the number of gossip signature entries stored.
    pub fn gossip_signatures_count(&self) -> usize {
        let gossip = self.gossip_signatures.lock().unwrap();
        gossip.total_signatures()
    }

    /// Largest per-group signature count among gossip groups voting for `slot`.
    ///
    /// One lock, no signature clones — cheap enough to call per gossip insert.
    /// Drives the early-aggregation threshold check.
    pub fn max_gossip_group_count_for_slot(&self, slot: u64) -> usize {
        let gossip = self.gossip_signatures.lock().unwrap();
        gossip.max_group_count_for_slot(slot)
    }

    /// Estimated live data size in bytes for a table, as reported by the backend.
    pub fn estimate_table_bytes(&self, table: Table) -> u64 {
        self.backend.estimate_table_bytes(table)
    }

    // ============ Gossip Signatures ============
    //
    // Gossip signatures are individual validator signatures received via P2P.
    // They're transient (consumed at interval 2 aggregation) so stored in-memory.
    // Keyed by AttestationData (via data_root) matching the leanSpec structure:
    //   gossip_signatures: dict[AttestationData, set[GossipSignature]]

    /// Delete gossip entries for the given (validator_id, data_root) pairs.
    pub fn delete_gossip_signatures(&mut self, keys: &[(u64, H256)]) {
        let mut gossip = self.gossip_signatures.lock().unwrap();
        gossip.delete(keys);
    }

    /// Returns a snapshot of gossip signatures grouped by attestation data.
    pub fn iter_gossip_signatures(&self) -> GossipSignatureSnapshot {
        let gossip = self.gossip_signatures.lock().unwrap();
        gossip.snapshot()
    }

    /// Stores a gossip signature for later aggregation.
    pub fn insert_gossip_signature(
        &mut self,
        hashed: HashedAttestationData,
        validator_id: u64,
        signature: ValidatorSignature,
    ) {
        let mut gossip = self.gossip_signatures.lock().unwrap();
        gossip.insert(hashed, validator_id, signature);
    }

    // ============ Derived Accessors ============

    /// Returns the slot of the current head block.
    pub fn head_slot(&self) -> u64 {
        if self.chain != Chain::Lean {
            Self::lean_only("Store::head_slot");
        }
        self.get_block_header(&self.head().expect("head block exists"))
            .expect("head block exists")
            .unwrap()
            .slot
    }

    /// Returns the slot of the current safe target block.
    pub fn safe_target_slot(&self) -> u64 {
        if self.chain != Chain::Lean {
            Self::lean_only("Store::safe_target_slot");
        }
        self.get_block_header(&self.safe_target().expect("safe target exists"))
            .expect("safe target exists")
            .unwrap()
            .slot
    }

    /// Returns a clone of the head state.
    ///
    /// Lean-only: every caller of this accessor wants the concrete lean
    /// `State`, so the `BeaconState::Lean` wrapper is peeled off here rather
    /// than at each call site.
    pub fn head_state(&self) -> State {
        let state = self
            .get_state(&self.head().expect("head block exists"))
            .expect("head state is always available")
            .unwrap();
        state.expect_lean().clone()
    }

    // ============ Beacon Fork-Choice Scratch ============
    //
    // The accessors on in-memory scratch carry no `Result`: the beacon fork
    // choice's error type lives in `ethlambda-types` and cannot name a storage
    // error, so they take and return plain values. The gloas write-through
    // ones (`set_gloas_block_timeliness`, `insert_verified_payload`) write a
    // row and so `expect` on the backend like the other infallible writers.

    /// The block root proposer boost currently applies to. Resets every slot.
    pub fn proposer_boost_root(&self) -> H256 {
        self.beacon.lock().unwrap().proposer_boost_root
    }

    /// Sets the block root proposer boost currently applies to.
    pub fn set_proposer_boost_root(&mut self, root: H256) {
        self.beacon.lock().unwrap().proposer_boost_root = root;
    }

    /// `root`'s two timeliness deadlines,
    /// `[ATTESTATION_TIMELINESS_INDEX, PTC_TIMELINESS_INDEX]`. `None` when no
    /// timeliness has been recorded for the block yet.
    ///
    /// A pre-gloas caller wants `ATTESTATION_TIMELINESS_INDEX`, the same-slot
    /// reorg deadline this answered alone before gloas added the second;
    /// `is_head_late` reads exactly that index rather than a narrower
    /// accessor existing beside this one, since gloas and pre-gloas share
    /// one record per block and pre-gloas code writes both entries of it
    /// (see [`Store::set_block_timeliness`]).
    pub fn block_timeliness(&self, root: &H256) -> Option<[bool; NUM_BLOCK_TIMELINESS_DEADLINES]> {
        self.beacon
            .lock()
            .unwrap()
            .block_timeliness
            .get(root)
            .copied()
    }

    /// Records `root`'s two timeliness deadlines in memory only. See
    /// [`Store::block_timeliness`]. A gloas block uses
    /// [`Store::set_gloas_block_timeliness`] instead, since only gloas reads
    /// the entry back after a restart.
    pub fn set_block_timeliness(
        &mut self,
        root: H256,
        timely: [bool; NUM_BLOCK_TIMELINESS_DEADLINES],
    ) {
        self.beacon
            .lock()
            .unwrap()
            .block_timeliness
            .insert(root, timely);
    }

    /// Records a gloas block's timeliness in memory and in
    /// `Table::BlockTimeliness`, so a resumed store still has it.
    pub fn set_gloas_block_timeliness(
        &mut self,
        root: H256,
        timely: [bool; NUM_BLOCK_TIMELINESS_DEADLINES],
    ) {
        let entries = vec![(root.to_ssz(), timely.map(u8::from).to_vec())];
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::BlockTimeliness, entries)
            .expect("put block timeliness");
        batch.commit().expect("commit");
        self.set_block_timeliness(root, timely);
    }

    /// Whether `index` has been observed equivocating (via a processed
    /// attester slashing).
    pub fn is_equivocating(&self, index: u64) -> bool {
        self.beacon
            .lock()
            .unwrap()
            .equivocating_indices
            .contains(&index)
    }

    /// Marks `index` as equivocating, and takes its vote out of the cached
    /// fork-choice weights: an equivocator's vote counts for neither side.
    pub fn insert_equivocating_index(&mut self, index: u64) {
        let mut beacon = self.beacon.lock().unwrap();
        beacon.equivocating_indices.insert(index);
        beacon.proto_array.remove_vote(index);
    }

    /// Gloas: whether `root`'s execution payload envelope has been locally
    /// delivered and verified, the specification's `is_payload_verified`.
    pub fn has_verified_payload(&self, root: &H256) -> bool {
        self.beacon.lock().unwrap().verified_payloads.contains(root)
    }

    /// Gloas: stores a verified execution payload envelope and records that
    /// its block's payload is verified.
    ///
    /// `slot` is the slot of the block the envelope fulfills, which the
    /// caller has already read while verifying the envelope against it; the
    /// envelope carries none and the row is keyed by it.
    pub fn insert_verified_payload(
        &mut self,
        slot: u64,
        envelope: &gloas::SignedExecutionPayloadEnvelope,
    ) {
        let root = envelope.message.beacon_block_root;
        debug_assert_eq!(
            beacon_block_slot(self.backend.as_ref(), &root),
            Some(slot),
            "the slot must be the envelope's block's own"
        );
        let entries = vec![(encode_slot_root_key(slot, &root), envelope.to_ssz())];
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::ExecutionPayloadEnvelopes, entries)
            .expect("put execution payload envelope");
        batch.commit().expect("commit");
        self.beacon.lock().unwrap().verified_payloads.insert(root);
    }

    /// Gloas: forgets that `root`'s payload is verified and deletes its stored
    /// envelope, for a payload the execution layer later found invalid.
    ///
    /// The FULL node of the block stops existing for fork choice (it is
    /// derived from [`Self::has_verified_payload`]) and the envelope is no
    /// longer served to peers. Returns whether `root` was verified.
    pub fn remove_verified_payload(&mut self, root: &H256) -> bool {
        let was_verified = {
            let mut scratch = self.beacon.lock().unwrap();
            // The cached hash goes too: nothing may resolve a payload this
            // store no longer holds as a FULL node.
            scratch.el_block_hashes.remove(root);
            scratch.verified_payloads.remove(root)
        };
        if let Some(slot) = beacon_block_slot(self.backend.as_ref(), root) {
            let keys = vec![encode_slot_root_key(slot, root)];
            let mut batch = self.backend.begin_write().expect("write batch");
            batch
                .delete_batch(Table::ExecutionPayloadEnvelopes, keys)
                .expect("delete execution payload envelope");
            batch.commit().expect("commit");
        }
        was_verified
    }

    /// Gloas: the roots whose payload is verified, in no particular order.
    pub fn verified_payload_roots(&self) -> Vec<H256> {
        self.beacon
            .lock()
            .unwrap()
            .verified_payloads
            .iter()
            .copied()
            .collect()
    }

    /// Gloas: the verified envelope stored for `root`, if any.
    pub fn get_execution_payload_envelope(
        &self,
        root: &H256,
    ) -> Result<Option<gloas::SignedExecutionPayloadEnvelope>, Error> {
        // Every failure is an error for the caller, never a panic: the Beacon
        // API reads envelopes through here and answers one with a 500.
        let Some(slot) = try_block_slot(self.backend.as_ref(), Chain::Beacon, root)? else {
            return Ok(None);
        };
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        let bytes = view
            .get(
                Table::ExecutionPayloadEnvelopes,
                &encode_slot_root_key(slot, root),
            )
            .map_err(Error::Storage)?;
        bytes
            .map(|bytes| {
                gloas::SignedExecutionPayloadEnvelope::from_ssz_bytes(&bytes)
                    .map_err(|_| Error::CorruptEnvelope(*root))
            })
            .transpose()
    }

    /// Gloas: the stored envelopes of the blocks `roots` names, in that order.
    ///
    /// Serves `ExecutionPayloadEnvelopesByRoot`. Like
    /// [`Self::canonical_execution_payload_envelopes`] this plans the answer
    /// and does not touch `Table::ExecutionPayloadEnvelopes`: it resolves
    /// each root to its block's slot, which is half of the row's key, and
    /// leaves out the roots this node holds no block for. The envelopes come
    /// out of the returned [`EnvelopesOfBlocks`], one row per step. A root
    /// named twice is planned twice; a caller that wants each envelope once
    /// passes each root once.
    ///
    /// `Err` when a read fails or a named block's row names no slot: a peer
    /// chooses the roots, so nothing it can reach here may panic.
    pub fn execution_payload_envelopes_of(
        &self,
        roots: impl IntoIterator<Item = H256>,
    ) -> Result<EnvelopesOfBlocks, Error> {
        if self.chain != Chain::Beacon {
            Self::lean_only("execution_payload_envelopes_of");
        }
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        let blocks = roots
            .into_iter()
            .filter_map(|root| {
                checked_block_slot_in(view.as_ref(), Chain::Beacon, &root)
                    .map(|slot| slot.map(|slot| (slot, root)))
                    .transpose()
            })
            .collect::<Result<_, _>>()?;
        Ok(EnvelopesOfBlocks {
            backend: self.backend.clone(),
            blocks,
        })
    }

    /// The first slot of the gloas fork, or `None` when no slot is one: the
    /// configuration schedules the fork at an epoch that starts past
    /// `u64::MAX`, as `FAR_FUTURE_EPOCH`, which stands for not scheduled, does.
    fn first_gloas_slot(&self) -> Option<u64> {
        self.config.gloas_fork_epoch.checked_mul(slots_per_epoch())
    }

    /// Gloas: the stored envelopes of payloads on the canonical chain, for the
    /// slots `start_slot..=end_slot`, in ascending slot order.
    ///
    /// Serves `ExecutionPayloadEnvelopesByRange`. A payload is part of the
    /// chain when the next canonical block builds on it: that block's bid
    /// `parent_block_hash` equals the payload's `block_hash`. A block whose
    /// successor builds on its empty branch has its envelope left out, even
    /// when this node holds one. The head has no successor, so its envelope is
    /// served only when the head node fork choice picked is `Full`
    /// ([`Self::head_payload_status`]); before this process has computed a head
    /// the status is unknown and the head's envelope is withheld.
    ///
    /// This plans the answer and does not touch
    /// `Table::ExecutionPayloadEnvelopes`: the envelopes come out of the
    /// returned [`CanonicalEnvelopes`], one row per step, so the caller
    /// decides how many to load. Not even to ask whether a block has one: on
    /// RocksDB an existence check loads the value it finds, and the rows are
    /// megabytes. So every canonical block whose payload could be on the
    /// chain is planned, and a block with no envelope is passed over when its
    /// turn comes, at the cost of one point read that misses.
    ///
    /// Slots before the gloas fork are cut off the front of the window before
    /// anything is read. They hold no envelope, and planning them would decode
    /// the block after each, which before gloas carries a whole execution
    /// payload: a request costing megabytes a slot that the byte budget on
    /// the answer never sees. A window that ends before gloas reads nothing.
    ///
    /// The plan itself is made from one snapshot, with the head and its status
    /// paired to it ([`Self::snapshot_with_head_status`]), so a reorg while it
    /// is made cannot mix two branches' rows in one answer:
    /// canonical blocks come from `BlockRoots`, each paired with the
    /// `parent_block_hash` its successor builds on. A row past the head's
    /// slot is not on the head's chain (a stale index row), so it is dropped
    /// before any block is paired with its successor, and never decides the
    /// payload of the block before it. The successor of the last block in
    /// the window may lie past `end_slot`, so the index is sought once for
    /// the next row after it, up to the head ([`next_canonical_block`]).
    ///
    /// A row that fails to read or decode is an error, never a panic: a
    /// peer's request reaches this.
    pub fn canonical_execution_payload_envelopes(
        &self,
        start_slot: u64,
        end_slot: u64,
    ) -> Result<CanonicalEnvelopes, Error> {
        if self.chain != Chain::Beacon {
            Self::lean_only("canonical_execution_payload_envelopes");
        }
        // No block before gloas has an envelope, and the plan decodes the
        // block after each one it looks at. Before gloas that block carries
        // its whole execution payload, so a window down there would cost a
        // peer one request and this node megabytes of decoding per slot, to
        // answer nothing. From gloas on a block holds a bid instead.
        let nothing = || CanonicalEnvelopes {
            backend: self.backend.clone(),
            candidates: VecDeque::new(),
        };
        let Some(first_gloas_slot) = self.first_gloas_slot() else {
            return Ok(nothing());
        };
        let start_slot = start_slot.max(first_gloas_slot);
        if start_slot > end_slot {
            return Ok(nothing());
        }
        // One snapshot for every row, the head and its status
        // ([`Self::snapshot_with_head_status`]): a plain RocksDB view reads
        // each row at the moment it is asked for, and a reorg partway through
        // could take the lower slots from the old branch and the higher ones
        // from the new.
        let HeadSnapshot {
            view,
            head_root,
            head_is_full,
        } = self.snapshot_with_head_status()?;

        let mut window = Vec::new();
        for slot in start_slot..=end_slot {
            let Some(root) = view.get(Table::BlockRoots, &encode_block_root_key(slot))? else {
                continue;
            };
            let root = H256::from_ssz_bytes(&root)
                .map_err(|_| Error::CorruptIndex(format!("block root of slot {slot}")))?;
            window.push((slot, root));
        }
        // The head is decoded for its slot only once the window holds a
        // block, which puts the head at a gloas slot as well.
        if !window.is_empty() {
            let head_slot = match head_root {
                Some(head) => match view.get(Table::BlockHeaders, &head.to_ssz())? {
                    Some(bytes) => Some(
                        try_decode_beacon_block_value(&bytes)
                            .ok_or(Error::CorruptBlock(head))?
                            .slot(),
                    ),
                    None => None,
                },
                None => None,
            };
            if let Some(head_slot) = head_slot {
                window.retain(|&(slot, _)| slot <= head_slot);
                let successor = match end_slot.checked_add(1) {
                    Some(after) => next_canonical_block(view.as_ref(), after, head_slot)?,
                    None => None,
                };
                window.extend(successor);
            }
        }

        let mut candidates = VecDeque::new();
        for (index, &(slot, root)) in window.iter().enumerate() {
            if slot > end_slot {
                break;
            }
            let link = match window.get(index + 1) {
                // No successor: this is the head, whose envelope is part of
                // the chain only on the FULL node. A last block that is not
                // the snapshot's head itself (an index lacking the head's
                // row) is not judged by the head's node.
                None => (head_is_full && head_root == Some(root)).then_some(PayloadLink::FullHead),
                // A successor that is missing, or from before gloas, builds
                // on no payload.
                Some(&(_, next_root)) => stored_bid_hashes(view.as_ref(), next_root)?
                    .map(|bid| PayloadLink::BuiltOnBy(bid.builds_on)),
            };
            if let Some(link) = link {
                candidates.push_back(EnvelopeCandidate { slot, root, link });
            }
        }
        Ok(CanonicalEnvelopes {
            backend: self.backend.clone(),
            candidates,
        })
    }

    /// Rebuilds the in-memory `verified_payloads` and `block_timeliness` from
    /// their tables, for every block fork choice can still reach.
    ///
    /// Walks `LiveChain` from the finalized block's slot up: the finalized
    /// block is included because its payload status decides which branch its
    /// children build on. Older rows stay on disk unread, but the walk still
    /// iterates every `LiveChain` key to find the window (the index is not
    /// pruned on a beacon directory), so the scan grows with chain length;
    /// only the point reads are limited to the window.
    ///
    /// Also restores `optimistic_roots` for every pre-gloas block in the
    /// window (the finalized block included) whose persisted execution
    /// verdict is still `NotValidated`, and seeds both payload-committee
    /// vote vectors, empty, for every gloas block in the window. Nothing persists the votes, and the head walk and
    /// `notify_ptc_messages` read a gloas block's vectors, so an absent entry
    /// would fail them with a `SpecAssert`. Empty is what `on_block` gives a
    /// block it just imported, and is true here: this process has seen no
    /// votes for it.
    fn restore_beacon_scratch(&self) {
        let finalized = self.beacon_finalized_checkpoint();
        // Without the finalized block the epoch start would be wrong, since a
        // finalized block can sit below its checkpoint's epoch start; the
        // anchor is the lowest slot this directory holds.
        let floor =
            beacon_block_slot(self.backend.as_ref(), &finalized.root).unwrap_or(self.anchor_slot);

        let view = self.backend.begin_read().expect("read view");
        let mut timeliness = HashMap::new();
        let mut payloads = HashSet::new();
        let mut gloas_roots = Vec::new();
        let mut el_hashes = Vec::new();
        let mut node_hashes = Vec::new();
        let mut optimistic = Vec::new();
        let mut finalized_visited = false;
        for (key, _) in view
            .prefix_iterator(Table::LiveChain, &[])
            .expect("iterator")
            .filter_map(Result::ok)
        {
            let (slot, root) = decode_slot_root_key(&key);
            if slot < floor {
                continue;
            }
            finalized_visited |= root == finalized.root;
            if let Some(bytes) = view
                .get(Table::BlockTimeliness, &root.to_ssz())
                .expect("get")
            {
                let bytes: [u8; NUM_BLOCK_TIMELINESS_DEADLINES] = bytes
                    .as_slice()
                    .try_into()
                    .expect("a stored timeliness has one byte per deadline");
                timeliness.insert(root, bytes.map(|byte| byte != 0));
            }
            // `el_block_hashes` is a cache of what the block body says, and a
            // restart empties it; without it every stored block would read as
            // "not an execution block" to `is_optimistic_candidate_block` and
            // the `latestValidHash` walk. Cached against the block's own slot,
            // so `prune_beacon_el_block_hashes` still bounds it.
            //
            // The same decode refills the hashes the fork-choice debug
            // snapshot reports for the block (its checkpoints need the
            // post-state, which this does not read).
            if let Some((el_hash, hashes)) = view
                .read_with(Table::BlockHeaders, &root.to_ssz(), |bytes| {
                    let block = decode_beacon_block_value(bytes);
                    (
                        block.execution_block_hash_if_execution_block(),
                        crate::fork_choice_snapshot::NodeExecutionHashes::of(&block),
                    )
                })
                .expect("read")
            {
                if let Some(hash) = el_hash {
                    el_hashes.push((root, slot, hash));
                }
                node_hashes.push((root, slot, hashes));
            }
            let fork = view
                .get(Table::BlockHeaders, &root.to_ssz())
                .expect("get")
                .and_then(|bytes| bytes.first().copied())
                .and_then(ForkName::from_selector);
            let is_gloas = match fork {
                Some(ForkName::Gloas) => true,
                Some(
                    ForkName::Phase0
                    | ForkName::Altair
                    | ForkName::Bellatrix
                    | ForkName::Capella
                    | ForkName::Deneb
                    | ForkName::Electra
                    | ForkName::Fulu,
                ) => false,
                // A beacon directory never holds a lean block row.
                Some(ForkName::Lean) => unreachable!("lean block row in a beacon directory"),
                // A LiveChain row with no block: nothing to seed.
                None => false,
            };
            if is_gloas {
                gloas_roots.push(root);
            } else if unvalidated_pre_gloas_payload(view.as_ref(), &root) {
                optimistic.push((root, slot));
            }
            if view
                .get(Table::ExecutionPayloadEnvelopes, &key)
                .expect("get")
                .is_some()
            {
                payloads.insert(root);
            }
        }
        // The finalized block is the window's floor, and its optimistic status
        // is read after finality (see `prune_beacon_optimistic_roots`), so it
        // is restored even when it has no `LiveChain` row to be found by.
        if !finalized_visited
            && beacon_block_fork(view.as_ref(), &finalized.root)
                .is_some_and(|fork| fork < ForkName::Gloas)
            && unvalidated_pre_gloas_payload(view.as_ref(), &finalized.root)
        {
            optimistic.push((finalized.root, floor));
        }
        drop(view);

        // The parked blocks' proposers, which the Beacon API's equivocation
        // check reads: their durable rows at or above the finalized slot (the
        // horizon `insert_pending_block` and the prune use), through the same
        // bounds as at runtime, so an overflow records where the index stops
        // being complete. A row that does not read records its slot; a scan
        // that fails records every slot, until a restart reads it again.
        let finalized_slot = self
            .latest_finalized()
            .map_or(0, |checkpoint| checkpoint.slot);
        let mut pending_proposers = PendingProposers::default();
        let scanned = self.for_each_pending_proposer_row(
            finalized_slot,
            |slot, proposer, roots| match roots {
                Some(roots) => pending_proposers.insert(slot, proposer, &roots),
                None => {
                    warn!(
                        slot,
                        proposer,
                        "A parked block proposer row does not read; its slot is unverifiable"
                    );
                    pending_proposers.mark_incomplete(slot);
                }
            },
        );
        if let Err(err) = scanned {
            tracing::error!(
                %err,
                "Reading the parked block proposer rows failed; the equivocation check fails closed until a restart"
            );
            pending_proposers.mark_incomplete(u64::MAX);
        }
        // A directory an older build wrote holds parked blocks with no row.
        // Their slots are not known without a block scan, so the check fails
        // closed through the head's slot plus one, recorded at the first such
        // resume so a resume before finality passes it fails closed too. A
        // block parked above that slot by the older build is not covered.
        match self.pending_proposer_tracking() {
            ProposerTracking::FromTheStart => {}
            ProposerTracking::OlderBuildThrough(through) => {
                if through >= finalized_slot {
                    pending_proposers.mark_incomplete(through);
                }
            }
            ProposerTracking::Untracked => {
                let head_slot = self
                    .head()
                    .ok()
                    .and_then(|head| beacon_block_slot(self.backend.as_ref(), &head));
                match head_slot {
                    Some(head_slot) => {
                        let through = head_slot.saturating_add(1);
                        warn!(
                            through,
                            "The directory predates the parked block proposer rows; the equivocation check fails closed through this slot until finality passes it"
                        );
                        pending_proposers.mark_incomplete(through);
                        // A failed write repeats this at the next resume,
                        // with that resume's head.
                        if let Err(err) = self.record_older_build_parked_through(through) {
                            warn!(%err, "Recording the parked block tracking row failed");
                        }
                    }
                    None => {
                        tracing::error!(
                            "The directory predates the parked block proposer rows and its head slot does not read; the equivocation check fails closed until a restart"
                        );
                        pending_proposers.mark_incomplete(u64::MAX);
                    }
                }
            }
        }

        let mut scratch = self.beacon.lock().unwrap();
        scratch.pending_block_proposers = pending_proposers;
        scratch.block_timeliness.extend(timeliness);
        scratch.verified_payloads.extend(payloads);
        // A pre-gloas block imported on `SYNCING` and not resolved before the
        // restart is optimistic still: its persisted verdict says so, and
        // without this the scratch would read it as validated, to consensus
        // (`mark_validated`'s walk, the head's safety checks) and to the
        // Beacon API alike, until finality pruned it.
        scratch.optimistic_roots.extend(optimistic);
        for (root, slot, hash) in el_hashes {
            scratch.el_block_hashes.insert(root, (slot, hash));
        }
        for (root, slot, hashes) in node_hashes {
            scratch.fork_choice_records.entry(root).or_insert(
                crate::fork_choice_snapshot::ForkChoiceNodeRecord {
                    slot,
                    hashes,
                    checkpoints: None,
                },
            );
        }
        for root in gloas_roots {
            scratch
                .payload_timeliness_vote
                .insert(root, vec![None; ptc_size()]);
            scratch
                .payload_data_availability_vote
                .insert(root, vec![None; ptc_size()]);
        }
    }

    /// `root`'s payload link, if one has been recorded. See
    /// [`BlockPayloadLink`] for what it holds and why a missing entry is not
    /// an error.
    pub fn payload_link(&self, root: &H256) -> Option<BlockPayloadLink> {
        self.beacon
            .lock()
            .unwrap()
            .payload_links
            .get(root)
            .map(|(_slot, link)| *link)
    }

    /// Records `root`'s payload link, against the block's `slot` that the
    /// unfinalized-window bound prunes it by.
    ///
    /// `&self`, unlike the other setters here: the head computation records the
    /// link of a block it had to decode and only has a shared reference to the
    /// store, and the scratch is behind its own lock either way.
    pub fn set_payload_link(&self, root: H256, slot: u64, link: BlockPayloadLink) {
        self.beacon
            .lock()
            .unwrap()
            .payload_links
            .insert(root, (slot, link));
    }

    /// Drops payload links strictly below `finalized_slot`, always keeping
    /// `keep`.
    ///
    /// The same bound and exemption as
    /// [`Store::prune_beacon_el_block_hashes`], with one refinement. The head
    /// walk weighs only blocks at or above the finalized block, so nothing
    /// below that block's own slot is read again, and a link asked for after
    /// all is derived again. That slot can be below `finalized_slot` (the
    /// checkpoint's stored slot is its epoch's start, and a skipped boundary
    /// leaves the block earlier), so the bound is the lower of the two, read
    /// from `keep`'s own recorded link.
    ///
    /// Prunes nothing when `keep` has no recorded link, since the block's own
    /// slot is then unknown and a bound taken from the checkpoint could drop
    /// links the walk still reads. A caller records that link first (see
    /// `fork_choice::ensure_payload_link`); it is missing after this method
    /// only when the block is not stored at all.
    pub fn prune_beacon_payload_links(&mut self, finalized_slot: u64, keep: H256) {
        let mut beacon = self.beacon.lock().unwrap();
        let Some(&(keep_slot, _link)) = beacon.payload_links.get(&keep) else {
            return;
        };
        let bound = keep_slot.min(finalized_slot);
        beacon
            .payload_links
            .retain(|root, (slot, _link)| *slot >= bound || *root == keep);
    }

    /// The latest attestation recorded for validator `index`, if any.
    pub fn latest_message(&self, index: u64) -> Option<LatestMessage> {
        self.beacon
            .lock()
            .unwrap()
            .latest_messages
            .get(usize::try_from(index).ok()?)
            .copied()
            .flatten()
    }

    /// Records the latest attestation for validator `index`.
    ///
    /// The table grows to hold `index`, so an index must come from a validated
    /// attestation (a member of a committee of the registry), never from raw
    /// input: a wild index would allocate a table to match. The assertion is
    /// the tripwire for that in debug builds and fixtures.
    ///
    /// A batch of one for the cached fork-choice weights; an equivocator's
    /// message is recorded but counts nowhere. The production path records a
    /// whole attestation at once through [`Store::record_latest_messages`],
    /// which reserves the table for its batch itself; a caller recording a
    /// batch through this one should call [`Store::reserve_latest_messages`]
    /// first.
    pub fn set_latest_message(&mut self, index: u64, message: LatestMessage) {
        let slot = latest_message_slot(index);
        let mut guard = self.beacon.lock().unwrap();
        let beacon = &mut *guard;
        if beacon.latest_messages.len() <= slot {
            reserve_latest_message_slot(&mut beacon.latest_messages, slot);
            // Capacity now exceeds `slot`, so this cannot reallocate.
            beacon.latest_messages.resize(slot + 1, None);
        }
        beacon.latest_messages[slot] = Some(message);
        let equivocating =
            !beacon.equivocating_indices.is_empty() && beacon.equivocating_indices.contains(&index);
        if equivocating {
            beacon.proto_array.remove_vote(index);
        } else {
            beacon.proto_array.apply_votes(&[index], &message);
        }
    }

    /// Makes room in the vote table for every index up to `highest`, so the
    /// batch of [`Store::set_latest_message`] calls that follows reallocates
    /// the table once at most.
    ///
    /// An aggregate lists its attesters in ascending index order. Grown one
    /// index at a time, the table would be copied whenever an index passed the
    /// headroom: hundreds of copies of a table sized to the registry, for a
    /// single aggregate that spans it. [`Store::record_latest_messages`], the
    /// production path, makes the same reservation for its own batch.
    ///
    /// The same precondition as [`Store::set_latest_message`]: `highest` must
    /// come from a validated attestation, since this allocates a table up to it
    /// at once.
    pub fn reserve_latest_messages(&mut self, highest: u64) {
        let slot = latest_message_slot(highest);
        let mut beacon = self.beacon.lock().unwrap();
        reserve_latest_message_slot(&mut beacon.latest_messages, slot);
    }

    /// Records `message` as the latest message of every validator in
    /// `indices` that is not a known equivocator and whose current latest
    /// message `should_replace` answers `true` for (a validator with none is
    /// always recorded), and moves their weight in the cached fork-choice
    /// weights: one vote batch, under one lock.
    ///
    /// `should_replace` is the fork's ordering of messages, which this crate
    /// cannot name: target epoch before gloas, slot from gloas on.
    ///
    /// The indices must come from a validated attestation, for the reason
    /// [`Store::set_latest_message`] gives. Its one production caller, fork
    /// choice's `update_latest_messages`, runs only on attestations whose
    /// committees were already resolved against the registry, and it is the
    /// only production path recording votes at all; the table is rebuilt from
    /// fresh attestations through it after a restart.
    pub fn record_latest_messages(
        &mut self,
        indices: &[u64],
        message: LatestMessage,
        should_replace: impl Fn(&LatestMessage) -> bool,
    ) {
        let mut guard = self.beacon.lock().unwrap();
        let beacon = &mut *guard;
        // One reservation for the whole batch. The table grows exactly (plus
        // a fixed headroom) rather than by doubling, and an indexed
        // attestation's indices are sorted, so growing it per index would copy
        // it every time an ascending index passed the headroom. Equivocators
        // skipped below count towards the highest index on purpose: they are
        // in the registry, so the table reaches them anyway, and leaving them
        // out would cost a pass over the equivocation set for at most one
        // headroom of capacity. `max` rather than `last`, so an unsorted list
        // still reserves enough.
        if let Some(&highest) = indices.iter().max() {
            let highest_slot = latest_message_slot(highest);
            reserve_latest_message_slot(&mut beacon.latest_messages, highest_slot);
        }
        let mut recorded = Vec::with_capacity(indices.len());
        // Most of the time nobody has equivocated, so skip the set probe per
        // attester, as `for_each_non_equivocating_latest_message` does.
        let any_equivocators = !beacon.equivocating_indices.is_empty();
        for &index in indices {
            let slot = latest_message_slot(index);
            if any_equivocators && beacon.equivocating_indices.contains(&index) {
                continue;
            }
            if beacon.latest_messages.len() <= slot {
                // Capacity covers the batch's highest index, so this cannot
                // reallocate.
                beacon.latest_messages.resize(slot + 1, None);
            }
            let entry = &mut beacon.latest_messages[slot];
            if entry.as_ref().is_none_or(&should_replace) {
                *entry = Some(message);
                recorded.push(index);
            }
        }
        beacon.proto_array.apply_votes(&recorded, &message);
    }

    /// Adds a block to the cached fork-choice weights, for `on_block` to call
    /// just before it stores the block itself. In that order, a head
    /// computation on another thread never reads a block index row whose node
    /// is missing, which would cost it a full rebuild.
    ///
    /// A block stored any other way still counts: the next head computation
    /// finds its row without a node and rebuilds.
    pub fn insert_fork_choice_node(
        &self,
        root: H256,
        slot: u64,
        parent_root: H256,
        link: BlockPayloadLink,
    ) {
        self.beacon
            .lock()
            .unwrap()
            .proto_array
            .insert_node(root, slot, parent_root, link);
    }

    /// The head walk's node weights from the cached fork-choice weights:
    /// every node at or above `bound` that `index` holds, before the proposer
    /// boost, with zero weights left out. The same map
    /// `fork_choice::compute_node_weights` builds from its tally, which is what
    /// this replaces on the head computation's path.
    ///
    /// Rebuilds the cache first when it is stale or does not follow these
    /// inputs (another balances snapshot, the other rule set, a block in
    /// `index` it has no node for), and refreshes its subtree totals when a
    /// vote moved since the last read. Payload links are read from this
    /// store's records: under the gloas rules the caller records those of the
    /// blocks at or above `bound` first.
    ///
    /// Holds the scratch lock throughout, calling nothing that takes it again.
    pub fn proto_array_weights(
        &self,
        index: &HashMap<H256, (u64, H256)>,
        balances: &Arc<JustifiedBalances>,
        bound: u64,
        rules: WeightRules,
    ) -> Result<HashMap<ForkChoiceNode, u64>, ProtoArrayError> {
        let mut guard = self.beacon.lock().unwrap();
        let BeaconScratch {
            proto_array,
            payload_links,
            latest_messages,
            equivocating_indices,
            ..
        } = &mut *guard;
        proto_array.fill_missing_links(payload_links);
        if let Some(reason) = proto_array.rebuild_reason(index, balances, rules) {
            crate::metrics::inc_proto_array_rebuilds(reason.label());
            let _timing = crate::metrics::time_proto_array_rebuild();
            // Rebuilt from a scan made now, under the lock, not from the
            // caller's `index`: a caller on another thread scanned before
            // locking, and a removal committed in between (whose stale mark
            // comes after its commit) would otherwise be rebuilt back in and
            // its mark cleared. The chain actor's own `index` is this scan,
            // since nothing else writes the table. The caller's `index` still
            // filters what is read out below.
            let live_chain = self.get_live_chain().expect("live chain scan");
            proto_array.rebuild(
                &live_chain,
                |root| payload_links.get(root).map(|&(_, link)| link),
                latest_messages,
                equivocating_indices,
                Arc::clone(balances),
                rules,
            );
        }
        proto_array.refresh();
        proto_array.weights(index, bound)
    }

    /// Test support: whether the cached fork-choice weights, as votes, blocks
    /// and equivocations have moved them since their last rebuild, equal a
    /// rebuild from the same inputs, node by node and vote by vote. `Err`
    /// describes the first difference, or says the cache is stale (nothing
    /// incremental to compare). `index` is the block index the cache follows.
    #[doc(hidden)]
    pub fn proto_array_diff_against_rebuild(
        &self,
        index: &HashMap<H256, (u64, H256)>,
    ) -> Result<(), String> {
        let beacon = self.beacon.lock().unwrap();
        beacon.proto_array.diff_against_rebuild(
            index,
            |root| beacon.payload_links.get(root).map(|&(_, link)| link),
            &beacon.latest_messages,
            &beacon.equivocating_indices,
        )
    }

    /// Gloas: the payload timeliness committee's per-member votes on whether
    /// `root`'s payload was timely, one entry per PTC member and `None` for a
    /// member that has not voted yet. `None` when `root` has no vote vector at
    /// all yet (`get_forkchoice_store`/`on_block` seed one per block).
    pub fn payload_timeliness_vote(&self, root: &H256) -> Option<Vec<Option<bool>>> {
        self.beacon
            .lock()
            .unwrap()
            .payload_timeliness_vote
            .get(root)
            .cloned()
    }

    /// Replaces `root`'s payload-timeliness vote vector.
    pub fn set_payload_timeliness_vote(&mut self, root: H256, votes: Vec<Option<bool>>) {
        self.beacon
            .lock()
            .unwrap()
            .payload_timeliness_vote
            .insert(root, votes);
    }

    /// Gloas: the payload timeliness committee's per-member votes on whether
    /// `root`'s blob data was available. The sibling of
    /// [`Store::payload_timeliness_vote`].
    pub fn payload_data_availability_vote(&self, root: &H256) -> Option<Vec<Option<bool>>> {
        self.beacon
            .lock()
            .unwrap()
            .payload_data_availability_vote
            .get(root)
            .cloned()
    }

    /// Replaces `root`'s payload-data-availability vote vector.
    pub fn set_payload_data_availability_vote(&mut self, root: H256, votes: Vec<Option<bool>>) {
        self.beacon
            .lock()
            .unwrap()
            .payload_data_availability_vote
            .insert(root, votes);
    }

    /// Calls `f` with `(validator_index, latest_message)` for every latest
    /// message whose validator has not been observed equivocating, in
    /// ascending validator index.
    ///
    /// Takes a closure rather than returning an iterator or a cloned map:
    /// the data lives behind a mutex, so a borrow of it cannot escape the
    /// lock. The equivocator filter lives here, at the read, because
    /// `get_weight` must exclude an equivocator's vote entirely rather than
    /// let it count for either side of the fork it created.
    pub fn for_each_non_equivocating_latest_message(&self, mut f: impl FnMut(u64, LatestMessage)) {
        let beacon = self.beacon.lock().unwrap();
        // Most of the time nobody has equivocated, so skip the set probe per vote.
        let any_equivocators = !beacon.equivocating_indices.is_empty();
        for (index, message) in beacon.latest_messages.iter().enumerate() {
            let Some(message) = message else {
                continue;
            };
            let index = index as u64;
            if any_equivocators && beacon.equivocating_indices.contains(&index) {
                continue;
            }
            f(index, *message);
        }
    }

    /// The cached balances snapshot for exactly `checkpoint`, if there is one.
    ///
    /// The checkpoint is the whole key, so a caller never has to know which
    /// code moved the justified checkpoint: an unknown checkpoint just misses.
    pub fn justified_balances(
        &self,
        checkpoint: &BeaconCheckpoint,
    ) -> Option<Arc<JustifiedBalances>> {
        self.beacon
            .lock()
            .unwrap()
            .justified_balances
            .get(checkpoint)
    }

    /// Adds a balances snapshot to the cache, replacing one for the same
    /// checkpoint. See [`JustifiedBalancesCache`] for the eviction policy.
    ///
    /// Takes `&self`, like [`Self::cache_state`]: the read-only fork-choice
    /// helpers fill it on a miss.
    pub fn insert_justified_balances(&self, balances: Arc<JustifiedBalances>) {
        // Read before taking the lock: it is the one entry eviction must keep.
        let current_justified = self.beacon_justified_checkpoint();
        self.beacon
            .lock()
            .unwrap()
            .justified_balances
            .insert(balances, &current_justified);
    }

    /// Looks up a PoW block by its own hash, standing in for the
    /// specification's `get_pow_block(hash)`.
    pub fn beacon_pow_block(&self, hash: H256) -> Option<PowBlock> {
        self.beacon.lock().unwrap().pow_blocks.get(&hash).copied()
    }

    /// Records a PoW block, keyed by its own `block_hash` rather than a
    /// caller-supplied key, matching the specification's lookup by that same
    /// hash.
    pub fn insert_beacon_pow_block(&mut self, block: PowBlock) {
        self.beacon
            .lock()
            .unwrap()
            .pow_blocks
            .insert(block.block_hash, block);
    }

    /// Looks up an execution client's answer for a payload, by that payload's
    /// own execution block hash.
    pub fn beacon_payload_status(&self, block_hash: ExecutionBlockHash) -> Option<PayloadStatusV1> {
        self.beacon
            .lock()
            .unwrap()
            .payload_statuses
            .get(&block_hash)
            .cloned()
    }

    /// The execution client's verdict on a gloas block's payload, as the
    /// specification's `block_payload_statuses.get(root,
    /// PAYLOAD_STATUS_NOT_VALIDATED)`: a root with no recorded verdict reads as
    /// `Syncing`, which is `NOT_VALIDATED`.
    ///
    /// Gloas roots only: a pre-gloas root's verdict is its block's own, which
    /// `fork_choice::block_payload_status` derives. Envelope import is what
    /// records a gloas root's verdict; nothing else writes it. The map is
    /// scratch, so after a restart the verdicts of gloas blocks imported before
    /// it are absent and votes for their full payload are ignored until those
    /// blocks age out of the attestation window. A known, bounded gap.
    pub fn beacon_block_payload_status(&self, root: H256) -> PayloadStatusEnum {
        self.beacon
            .lock()
            .unwrap()
            .block_payload_statuses
            .get(&root)
            .map_or(PayloadStatusEnum::Syncing, |(_slot, status)| *status)
    }

    /// Whether the scratch map holds a verdict for `root` at all, which
    /// [`Store::beacon_block_payload_status`] cannot say: it reads an absent
    /// root as `Syncing`.
    pub fn has_beacon_block_payload_status(&self, root: H256) -> bool {
        self.beacon
            .lock()
            .unwrap()
            .block_payload_statuses
            .contains_key(&root)
    }

    /// Whether any recorded gloas payload verdict is still `NOT_VALIDATED`.
    ///
    /// The cheap half of resolving optimistic payloads, like
    /// [`Self::has_beacon_optimistic_roots`]: with a healthy execution client
    /// it is always `false`, so callers can skip a `block_index` scan.
    pub fn has_unvalidated_block_payloads(&self) -> bool {
        self.beacon
            .lock()
            .unwrap()
            .block_payload_statuses
            .values()
            .any(|(_slot, status)| status.is_not_validated())
    }

    /// Records the execution client's verdict on `root`'s payload, against the
    /// block's slot. A later verdict replaces an earlier one, since an
    /// optimistic payload is resolved one way or the other.
    pub fn insert_beacon_block_payload_status(
        &mut self,
        root: H256,
        slot: u64,
        status: PayloadStatusEnum,
    ) {
        self.beacon
            .lock()
            .unwrap()
            .block_payload_statuses
            .insert(root, (slot, status));
        // Kept past the scratch map's finality prune and across restarts, for
        // the Beacon API's `execution_optimistic` (`beacon_api_index`).
        self.record_execution_verdict(root, ExecutionVerdict::from(status));
    }

    /// [`Self::insert_beacon_block_payload_status`] without its persisted
    /// record: only the scratch map gets `status`, and whatever the record
    /// holds is left as it is.
    ///
    /// For the restart seed of a payload whose record cannot be read. That
    /// record may be a verdict, `INVALID` included, so writing the seed's
    /// `NOT_VALIDATED` over it would replace an answer with no answer, and a
    /// later restart without an execution client, which trusts a
    /// `NOT_VALIDATED` payload, would then seed it `VALID`.
    ///
    /// Also for the restart seed of a payload whose record already says
    /// `INVALID` and whose envelope is gone: the scratch map is what envelope
    /// admission reads, and the record needs no second write.
    pub fn seed_beacon_block_payload_status_scratch_only(
        &mut self,
        root: H256,
        slot: u64,
        status: PayloadStatusEnum,
    ) {
        self.beacon
            .lock()
            .unwrap()
            .block_payload_statuses
            .insert(root, (slot, status));
    }

    /// Drops payload verdicts strictly below `finalized_slot`, which no
    /// attestation rule can ask about any more, always keeping two: `keep`'s
    /// own and the one of the payload `keep` builds on.
    ///
    /// `keep` is the finalized checkpoint's root. Its own verdict is exempted
    /// for the reason [`Store::prune_beacon_el_block_hashes`] gives: a skipped
    /// epoch boundary leaves the block below the slot bound, and a child that
    /// builds on its payload reads this verdict for its `execution_optimistic`
    /// flag. The payload `keep` builds on is always below the bound, and its
    /// verdict is what `keep`'s own flag, and so every finalized block's, is
    /// read from ([`Store::beacon_finalized_payload_base`]).
    ///
    /// A dropped verdict is still answered by its persisted record
    /// (`beacon_api_index`), which [`Store::insert_beacon_block_payload_status`]
    /// writes beside every entry. These two stay so that this map keeps
    /// answering for them first, as it does for every payload above the bound,
    /// and the chain actor keeps working from it: a resume reseeds the second
    /// one here (`NOT_VALIDATED` while an execution client is configured or
    /// its persisted record cannot be read, `INVALID` when that record says
    /// so), and
    /// [`Store::has_unvalidated_block_payloads`] counts it until a `VALID`
    /// answer moves it by name.
    ///
    /// Finality's sweep calls this on every tick and import, on either chain.
    /// Working out the payload `keep` builds on decodes blocks, so it is done
    /// only on a beacon store and only when an entry is actually up for
    /// dropping: a lean store never holds a gloas verdict, and with nothing
    /// to drop the walk could only fail a read for no answer.
    pub fn prune_beacon_block_payload_statuses(&mut self, finalized_slot: u64, keep: H256) {
        if self.chain != Chain::Beacon {
            return;
        }
        let needs_prune = self
            .beacon
            .lock()
            .unwrap()
            .block_payload_statuses
            .iter()
            .any(|(root, (slot, _status))| *slot < finalized_slot && *root != keep);
        if !needs_prune {
            return;
        }
        // Worked out before the lock: the walk reads the scratch itself.
        let base = self.gloas_payload_base(keep);
        self.beacon
            .lock()
            .unwrap()
            .block_payload_statuses
            .retain(|root, (slot, _status)| {
                *slot >= finalized_slot || *root == keep || Some(*root) == base
            });
    }

    /// Records an execution client's answer for a payload. The fixture format
    /// allows the same payload's status to be updated several times over a
    /// case, so this overwrites rather than preserving a first answer.
    pub fn insert_beacon_payload_status(
        &mut self,
        block_hash: ExecutionBlockHash,
        status: PayloadStatusV1,
    ) {
        self.beacon
            .lock()
            .unwrap()
            .payload_statuses
            .insert(block_hash, status);
    }

    /// Whether `root` was imported on a `NOT_VALIDATED` answer and has not
    /// since been resolved.
    ///
    /// Only a pre-gloas block can be: a gloas block's import asks the
    /// execution layer nothing, so this is `false` for every gloas root. The
    /// `execution_optimistic` flag a response or event carries is
    /// [`Store::is_beacon_block_optimistic`], which reads a gloas block's
    /// payload verdicts too.
    pub fn is_beacon_optimistic(&self, root: H256) -> bool {
        self.beacon
            .lock()
            .unwrap()
            .optimistic_roots
            .contains_key(&root)
    }

    /// Whether this store holds any optimistic root at all.
    ///
    /// The cheap half of [`Store::is_beacon_optimistic`], for callers that
    /// would otherwise pay for a `block_index` scan only to walk a set that is
    /// empty. With a healthy execution client it always is.
    pub fn has_beacon_optimistic_roots(&self) -> bool {
        !self.beacon.lock().unwrap().optimistic_roots.is_empty()
    }

    /// Marks `root` as imported on a payload the execution layer has not
    /// vouched for yet, against the slot the unfinalized-window bound prunes
    /// it by.
    pub fn insert_beacon_optimistic_root(&mut self, root: H256, slot: u64) {
        self.beacon
            .lock()
            .unwrap()
            .optimistic_roots
            .insert(root, slot);
        // Kept past the set's finality prune and across restarts, for the
        // Beacon API's `execution_optimistic` (`beacon_api_index`).
        self.record_execution_verdict(root, ExecutionVerdict::NotValidated);
    }

    /// Clears `root`'s optimistic marker, once its payload has been resolved
    /// either way.
    pub fn remove_beacon_optimistic_root(&mut self, root: H256) {
        self.beacon.lock().unwrap().optimistic_roots.remove(&root);
    }

    /// Drops optimistic roots strictly below `finalized_slot`, always keeping
    /// `keep`.
    ///
    /// A root below finality is never invalidated (nothing at or below
    /// finality leaves fork choice), and its flag is read from its persisted
    /// record once it is dropped here (`beacon_api_index`, written by
    /// [`Store::insert_beacon_optimistic_root`]). A `VALID` answer still
    /// reaches that record: carried down from a validated payload above it
    /// ([`Store::promote_durable_ancestors`]), or by name for the pre-gloas
    /// payload a gloas finalized block builds on
    /// ([`Store::beacon_finalized_execution_base`]). So holding it here only
    /// costs memory. `keep` is the finalized checkpoint's own root, exempted
    /// for the reason [`Store::prune_beacon_el_block_hashes`] gives: a skipped
    /// epoch boundary leaves it below the slot bound. Its optimistic status is
    /// read after this prune, by the `finalized_checkpoint` chain event and by
    /// the Beacon API's `execution_optimistic` on a `finalized` id, and the set
    /// (which a resume refills for it too) stays its first answer.
    pub fn prune_beacon_optimistic_roots(&mut self, finalized_slot: u64, keep: H256) {
        self.beacon
            .lock()
            .unwrap()
            .optimistic_roots
            .retain(|root, slot| *slot >= finalized_slot || *root == keep);
    }

    /// The execution block hash cached for a beacon root at import.
    pub fn beacon_el_block_hash(&self, root: H256) -> Option<ExecutionBlockHash> {
        self.beacon
            .lock()
            .unwrap()
            .el_block_hashes
            .get(&root)
            .map(|(_slot, hash)| *hash)
    }

    /// Caches the execution block hash a beacon block carries, against the slot
    /// the unfinalized-window bound prunes it by.
    pub fn insert_beacon_el_block_hash(
        &mut self,
        root: H256,
        slot: u64,
        block_hash: ExecutionBlockHash,
    ) {
        self.beacon
            .lock()
            .unwrap()
            .el_block_hashes
            .insert(root, (slot, block_hash));
    }

    /// Records when `root`'s envelope reached this node, in milliseconds past
    /// genesis. The earliest arrival wins: a later copy says nothing about
    /// whether the envelope was on time.
    pub fn insert_beacon_envelope_seen(&mut self, root: H256, slot: u64, seen_ms: u64) {
        self.beacon
            .lock()
            .unwrap()
            .envelope_seen_ms
            .entry(root)
            .and_modify(|(_, held)| *held = (*held).min(seen_ms))
            .or_insert((slot, seen_ms));
    }

    /// When `root`'s envelope reached this node, in milliseconds past genesis,
    /// if it has.
    pub fn beacon_envelope_seen_ms(&self, root: &H256) -> Option<u64> {
        self.beacon
            .lock()
            .unwrap()
            .envelope_seen_ms
            .get(root)
            .map(|(_, seen_ms)| *seen_ms)
    }

    /// Drops cached hashes strictly below `finalized_slot`, always keeping
    /// `keep`. The envelope arrival times go with them, below the same bound
    /// (they are only ever read for a slot in flight, so `keep` needs no
    /// exemption there).
    ///
    /// Strictly below, not at or below: the justified and head blocks
    /// `forkchoiceUpdated` reads are at or above that slot, so this bound keeps
    /// every root the call reads but one.
    ///
    /// That one is `keep`, the finalized checkpoint's own root, whose hash the
    /// same call sends as `finalized_block_hash`. The slot bound alone does not
    /// reach it: `finalized_slot` comes from a checkpoint, and
    /// [`Store::beacon_checkpoint_as_stored`] stores an epoch as its own start
    /// slot, while the checkpoint root is the last block at *or before* that
    /// boundary. A missed proposal at an epoch boundary therefore leaves the
    /// finalized block below the bound, and dropping its hash makes every later
    /// `forkchoiceUpdated` carry `finalized_block_hash = 0x00..0`, which stops
    /// the execution client advancing its own finalized block for as long as
    /// the process runs.
    pub fn prune_beacon_el_block_hashes(&mut self, finalized_slot: u64, keep: H256) {
        self.beacon
            .lock()
            .unwrap()
            .el_block_hashes
            .retain(|root, (slot, _hash)| *slot >= finalized_slot || *root == keep);
        self.beacon
            .lock()
            .unwrap()
            .envelope_seen_ms
            .retain(|_, (slot, _)| *slot >= finalized_slot);
    }

    // ============ Fast Confirmation Rule ============

    /// The Fast Confirmation Rule's variables, or `None` before this process
    /// has run it (or after a reset).
    pub fn fast_confirmation(&self) -> Option<FastConfirmationVariables> {
        self.beacon
            .lock()
            .unwrap()
            .fast_confirmation
            .map(|(_, variables)| variables)
    }

    /// The slot of the run that wrote [`Self::fast_confirmation`]'s variables.
    pub fn fast_confirmation_slot(&self) -> Option<u64> {
        self.beacon
            .lock()
            .unwrap()
            .fast_confirmation
            .map(|(slot, _)| slot)
    }

    /// The root the last run reported as confirmed, or `None` before the
    /// first run (and after a reset).
    ///
    /// What `forkchoiceUpdated`'s safe block is read from: callers fall back
    /// to the finalized root, which is where the rule's own initialization
    /// puts `confirmed_root`.
    pub fn fast_confirmed_root(&self) -> Option<H256> {
        self.fast_confirmed_block().map(|(_, root)| root)
    }

    /// [`Self::fast_confirmed_root`] with its block's slot.
    pub fn fast_confirmed_block(&self) -> Option<(u64, H256)> {
        self.beacon.lock().unwrap().fast_confirmed_root
    }

    /// Records a run for `slot`: the rule's `variables` and the block it
    /// reported (`confirmed_slot`, `confirmed_root`), persisting that root when
    /// it differs from the last one.
    pub fn set_fast_confirmation(
        &self,
        slot: u64,
        variables: FastConfirmationVariables,
        confirmed_slot: u64,
        confirmed_root: H256,
    ) {
        let previous = {
            let mut scratch = self.beacon.lock().unwrap();
            scratch.fast_confirmation = Some((slot, variables));
            scratch
                .fast_confirmed_root
                .replace((confirmed_slot, confirmed_root))
        };
        if previous.map(|(_, root)| root) != Some(confirmed_root) {
            self.set_metadata(KEY_BEACON_FAST_CONFIRMED_ROOT, &confirmed_root);
        }
    }

    /// Forgets the rule's variables and the root it reported, so the safe
    /// block falls back to the finalized one and the next run starts from the
    /// finalized checkpoint, as the rule's initialization does.
    ///
    /// For a run that cannot follow on from the previous one: a slot went by
    /// without a run, a run failed, or the node is too far behind the clock to
    /// run at all (its stored heads would be stale then, and may be pruned).
    /// Each of those breaks the synchrony the rule assumes, so the root
    /// reported before it is *not* offered to
    /// `get_restart_resilient_confirmed_root`: the specification restores a
    /// root only across a node restart, and only the previous process's
    /// persisted root is that ([`Self::fast_confirmation_restart_root`]).
    pub fn reset_fast_confirmation(&self) {
        let mut scratch = self.beacon.lock().unwrap();
        scratch.fast_confirmation = None;
        scratch.fast_confirmed_root = None;
    }

    /// The root the previous process reported last, read on the first ask of
    /// this process. Held until [`Self::drop_fast_confirmation_restart_root`].
    ///
    /// The specification's implementation-defined
    /// `get_root_confirmed_before_restart`.
    pub fn fast_confirmation_restart_root(&self) -> Option<H256> {
        let mut scratch = self.beacon.lock().unwrap();
        if scratch.fast_confirmation_restart_root == RestartRoot::Unread {
            let view = self.backend.begin_read().expect("read view");
            let persisted = view
                .read_with(Table::Metadata, KEY_BEACON_FAST_CONFIRMED_ROOT, |bytes| {
                    H256::from_ssz_bytes(bytes).expect("valid encoding")
                })
                .expect("read");
            scratch.fast_confirmation_restart_root =
                persisted.map_or(RestartRoot::Gone, RestartRoot::Held);
        }
        match scratch.fast_confirmation_restart_root {
            RestartRoot::Held(root) => Some(root),
            RestartRoot::Unread | RestartRoot::Gone => None,
        }
    }

    /// Lets go of the restart root, once the rule no longer needs it.
    pub fn drop_fast_confirmation_restart_root(&self) {
        self.beacon.lock().unwrap().fast_confirmation_restart_root = RestartRoot::Gone;
    }

    /// Every validator index observed equivocating, as one snapshot.
    ///
    /// For a reader that needs the whole set and would otherwise take this
    /// store's lock once per validator through [`Store::is_equivocating`].
    pub fn equivocating_indices(&self) -> HashSet<u64> {
        self.beacon.lock().unwrap().equivocating_indices.clone()
    }

    /// Returns `root`'s unrealized justification, if this store has computed
    /// one.
    ///
    /// `get_voting_source` reads this for every block from a prior epoch, so
    /// the in-memory cache is checked first and a hit costs no backend round
    /// trip. A miss falls through to `Table::BeaconUnrealizedJustifications`,
    /// which is what lets this answer correctly right after a restart, before
    /// anything has repopulated the cache: see that table's own doc comment
    /// for the `get_head` freeze a purely in-memory map used to cause.
    ///
    /// `None` can still come back genuinely, in the narrow crash window that
    /// table's doc comment describes; `get_voting_source` is the caller that
    /// falls back for it rather than treating this as unreachable.
    pub fn unrealized_justification(&self, root: &H256) -> Option<BeaconCheckpoint> {
        if let Some(checkpoint) = self
            .beacon
            .lock()
            .unwrap()
            .unrealized_justifications
            .get(root)
            .copied()
        {
            return Some(checkpoint);
        }

        let view = self.backend.begin_read().expect("read view");
        view.get(Table::BeaconUnrealizedJustifications, &root.to_ssz())
            .expect("get")
            .map(|bytes| decode_unrealized_justification_value(&bytes).1)
    }

    /// Records `root`'s unrealized justification, persisting it to
    /// `Table::BeaconUnrealizedJustifications` and updating the in-memory
    /// cache the same call.
    ///
    /// `slot` is `root`'s own block slot, not the checkpoint's epoch: the
    /// table keys by root alone (see its own doc comment for why), so the
    /// slot travels in the value instead, for
    /// [`Store::prune_unrealized_justifications`] to read back without
    /// decoding a whole block.
    ///
    /// Called from `compute_pulled_up_tip` right after `insert_signed_block`
    /// has already committed the block's own row, not inside that commit's
    /// batch: `compute_pulled_up_tip` needs the block's *post-state*, which
    /// only exists once `insert_signed_block`/`insert_state` have run, and
    /// `insert_state` itself hands off to the background state writer (see
    /// `state_writer.rs`) rather than committing synchronously. A crash
    /// between the block's commit and this one leaves an imported block with
    /// no unrealized-justification row, exactly the state a version-3
    /// directory is in for every block it already holds; `get_voting_source`
    /// then fails on that one root the same way it used to fail on all of
    /// them, rather than losing the whole restart.
    pub fn set_unrealized_justification(
        &mut self,
        root: H256,
        slot: u64,
        checkpoint: BeaconCheckpoint,
    ) {
        self.beacon
            .lock()
            .unwrap()
            .unrealized_justifications
            .insert(root, checkpoint);

        let mut batch = self.backend.begin_write().expect("write batch");
        let entries = vec![(
            root.to_ssz(),
            encode_unrealized_justification_value(slot, checkpoint),
        )];
        batch
            .put_batch(Table::BeaconUnrealizedJustifications, entries)
            .expect("put unrealized justification");
        batch.commit().expect("commit");
    }

    /// Prune `Table::BeaconUnrealizedJustifications` entries whose own block
    /// sits strictly below `finalized_block_slot`, always keeping any entry
    /// at or above it.
    ///
    /// `finalized_block_slot` is the finalized block's *own* slot, the same
    /// horizon `prune_live_chain` is called with from `update_checkpoints`'s
    /// `Chain::Beacon` arm (`block_entry(&finalized.root)`, not the stored
    /// checkpoint's epoch-start slot) — see that arm's own comment for why the
    /// two differ, and why using it here means the finalized block's own
    /// entry, needed the moment nothing has imported past it yet, always
    /// survives.
    ///
    /// Unlike [`prune_live_chain`](Self::prune_live_chain), this table is
    /// keyed by root, not `slot ‖ root`, so there is no slot-ordered prefix to
    /// stop early on: every row's value has to be decoded to read its slot
    /// back out. That is cheap here, since the table only ever holds the
    /// unfinalized window's worth of leaves between two finalizations.
    ///
    /// Also evicts the same roots from the in-memory cache, so a stale answer
    /// there cannot outlive the row backing it.
    pub fn prune_unrealized_justifications(
        &mut self,
        finalized_block_slot: u64,
    ) -> Result<usize, Error> {
        let view = self.backend.begin_read().expect("read view");
        let keys_to_delete: Vec<Vec<u8>> = view
            .prefix_iterator(Table::BeaconUnrealizedJustifications, &[])
            .expect("iterator")
            .filter_map(|res| res.ok())
            .filter(|(_, value)| {
                decode_unrealized_justification_value(value).0 < finalized_block_slot
            })
            .map(|(key, _)| key.to_vec())
            .collect();
        drop(view);

        let count = keys_to_delete.len();
        if count == 0 {
            return Ok(0);
        }

        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .delete_batch(
                Table::BeaconUnrealizedJustifications,
                keys_to_delete.clone(),
            )
            .expect("delete pruned unrealized justifications");
        batch.commit().expect("commit");

        let mut scratch = self.beacon.lock().unwrap();
        for key in &keys_to_delete {
            scratch
                .unrealized_justifications
                .remove(&H256::from_slice(key));
        }

        Ok(count)
    }

    /// Deletes `root`'s unrealized-justification row and its in-memory cache
    /// entry, without touching anything else.
    ///
    /// Not a production writer: `prune_unrealized_justifications` is the only
    /// other thing that removes a row, and it always removes a whole slot
    /// range at once, never one arbitrary root. This exists for tests that
    /// need to simulate the one crash window
    /// [`Store::unrealized_justification`]'s own doc comment describes, where
    /// a block's post-state committed but its unrealized-justification write
    /// never landed.
    pub fn delete_unrealized_justification(&mut self, root: H256) {
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .delete_batch(Table::BeaconUnrealizedJustifications, vec![root.to_ssz()])
            .expect("delete unrealized justification");
        batch.commit().expect("commit");

        self.beacon
            .lock()
            .unwrap()
            .unrealized_justifications
            .remove(&root);
    }

    // ============ Data Columns ============
    //
    // Written on arrival (after verification), not at block import: the
    // availability check needs a block's columns before that block imports,
    // and a restart should keep what this node already paid to verify. See
    // `Table::DataColumns`.

    /// Store one verified sidecar.
    ///
    /// Takes the encoded bytes rather than the container: the caller has just
    /// decoded them off the wire, and re-encoding a sidecar to store it would
    /// pay a second SSZ pass on the hot gossip path for nothing.
    ///
    /// No earliest-slot bookkeeping rides along. The floor the by-range handler
    /// refuses below is where this directory's chain begins, raised by the
    /// custody record and by retention pruning
    /// ([`Self::data_columns_pruned_below`]); deriving it from the sidecars
    /// actually written would make a hot-path read-decide-write span out of a
    /// value that only moves at startup and at finality.
    ///
    /// `&self` rather than `&mut self`, unlike most other writers in this
    /// file, matching `set_metadata`: nothing here mutates a `Store` field
    /// itself, only the shared backend behind it, so a shared reference
    /// suffices no matter how many read-only clones exist elsewhere.
    pub fn put_data_column_sidecar(
        &self,
        slot: u64,
        block_root: &H256,
        column_index: u64,
        encoded: Vec<u8>,
    ) -> Result<(), Error> {
        self.put_column_row(Table::DataColumns, slot, block_root, column_index, encoded)
    }

    /// Park a sidecar whose parent block has no post-state to check it against.
    ///
    /// The same key and the same encoded bytes as
    /// [`Self::put_data_column_sidecar`], in `Table::PendingDataColumns`
    /// instead. Nothing that decides data availability reads that table, which
    /// is the whole point: this row has passed only the cheap structural
    /// checks, and the expensive ones run when
    /// [`Self::take_pending_data_column_sidecar`] hands it back.
    pub fn put_pending_data_column_sidecar(
        &self,
        slot: u64,
        block_root: &H256,
        column_index: u64,
        encoded: Vec<u8>,
    ) -> Result<(), Error> {
        self.put_column_row(
            Table::PendingDataColumns,
            slot,
            block_root,
            column_index,
            encoded,
        )
    }

    /// Commit one sidecar row, under the same key in whichever of the two
    /// column tables the caller named.
    ///
    /// Which table a sidecar belongs in is what separates the two writers
    /// above; how a row is committed is not, and the availability gate's whole
    /// safety rests on a parked row and a verified one being the same bytes
    /// under the same key in different tables.
    fn put_column_row(
        &self,
        table: Table,
        slot: u64,
        block_root: &H256,
        column_index: u64,
        encoded: Vec<u8>,
    ) -> Result<(), Error> {
        let mut batch = self.backend.begin_write().expect("write batch");
        let entries = vec![(data_column_key(slot, block_root, column_index), encoded)];
        batch
            .put_batch(table, entries)
            .expect("put data column sidecar");
        batch.commit().expect("commit");
        Ok(())
    }

    /// Decode a stored sidecar row, as the fork its slot's epoch names.
    ///
    /// The rows carry no fork tag (and gaining one would need a `DB_VERSION`
    /// bump), but a fork is a function of the slot and the config, both known
    /// here, so the schedule tells a fulu row from a gloas one.
    pub fn decode_data_column_sidecar(
        &self,
        slot: u64,
        encoded: &[u8],
    ) -> Result<DataColumnSidecar, Error> {
        decode_column_row(&self.config, slot, encoded)
    }

    /// [`Self::put_data_column_sidecar`], for a sidecar in hand.
    pub fn put_data_column(&self, sidecar: &DataColumnSidecar) -> Result<(), Error> {
        self.put_data_column_sidecar(
            sidecar.slot(),
            &sidecar.block_root(),
            sidecar.index(),
            sidecar.to_ssz(),
        )
    }

    /// Store several verified sidecars in one write batch.
    ///
    /// [`Self::put_data_column`] for each, committed together: a supernode
    /// takes up to `NUMBER_OF_COLUMNS` sidecars of one block in one delivery,
    /// and one commit per sidecar paid a WAL write and a memtable insert
    /// round each. Either every row lands or none does.
    pub fn put_data_columns(&self, sidecars: &[&DataColumnSidecar]) -> Result<(), Error> {
        if sidecars.is_empty() {
            return Ok(());
        }
        let entries: Vec<(Vec<u8>, Vec<u8>)> = sidecars
            .iter()
            .map(|sidecar| {
                let key = data_column_key(sidecar.slot(), &sidecar.block_root(), sidecar.index());
                (key, sidecar.to_ssz())
            })
            .collect();
        let mut batch = self.backend.begin_write()?;
        batch.put_batch(Table::DataColumns, entries)?;
        batch.commit()?;
        Ok(())
    }

    /// [`Self::put_pending_data_column_sidecar`], for a sidecar in hand.
    pub fn put_pending_data_column(&self, sidecar: &DataColumnSidecar) -> Result<(), Error> {
        self.put_pending_data_column_sidecar(
            sidecar.slot(),
            &sidecar.block_root(),
            sidecar.index(),
            sidecar.to_ssz(),
        )
    }

    /// [`Self::take_pending_data_column_sidecar`], decoded. A row that does not
    /// decode is still taken, so it cannot be replayed into the same failure.
    pub fn take_pending_data_column(
        &self,
        slot: u64,
        block_root: &H256,
        column_index: u64,
    ) -> Result<Option<DataColumnSidecar>, Error> {
        self.take_pending_data_column_sidecar(slot, block_root, column_index)?
            .map(|encoded| self.decode_data_column_sidecar(slot, &encoded))
            .transpose()
    }

    /// [`Self::get_data_column_sidecar`], decoded.
    pub fn get_data_column(
        &self,
        slot: u64,
        block_root: &H256,
        column_index: u64,
    ) -> Result<Option<DataColumnSidecar>, Error> {
        self.get_data_column_sidecar(slot, block_root, column_index)?
            .map(|encoded| self.decode_data_column_sidecar(slot, &encoded))
            .transpose()
    }

    /// Drop every parked row this directory holds.
    ///
    /// Called once at startup. The only index into `PendingDataColumns` is the
    /// chain actor's in-memory `sidecars_awaiting_parent`, which does not
    /// survive a restart, so every row written before one is unreachable by
    /// construction — kept, unverified, and never read again. Nothing is lost
    /// by dropping them: a parked sidecar had passed no check worth
    /// preserving, and the block it belongs to will ask for its columns again.
    pub fn clear_pending_data_column_sidecars(&self) -> Result<(), Error> {
        // `delete_range` is half-open, and every key here is 48 bytes, so the
        // upper bound is one byte longer and all ones: a shorter key sorts
        // before its own extension, which is what makes this a strict bound on
        // even an all-ones key rather than one that spares it.
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .delete_range(
                Table::PendingDataColumns,
                &[0u8; DATA_COLUMN_KEY_LEN],
                &[u8::MAX; DATA_COLUMN_KEY_LEN + 1],
            )
            .expect("clear parked data column sidecars");
        batch.commit().expect("commit");
        Ok(())
    }

    /// Read a parked sidecar back and drop its row in one step.
    ///
    /// Take rather than get: every caller is either about to verify the
    /// sidecar, after which it belongs in `DataColumns` and not here, or about
    /// to give up on it. Leaving the row behind for the caller to delete is
    /// the shape that leaks one on every path that returns early.
    pub fn take_pending_data_column_sidecar(
        &self,
        slot: u64,
        block_root: &H256,
        column_index: u64,
    ) -> Result<Option<Vec<u8>>, Error> {
        let key = data_column_key(slot, block_root, column_index);
        let view = self.backend.begin_read().expect("read view");
        let encoded = view.get(Table::PendingDataColumns, &key).expect("get");
        drop(view);
        if encoded.is_some() {
            let mut batch = self.backend.begin_write().expect("write batch");
            batch
                .delete_batch(Table::PendingDataColumns, vec![key])
                .expect("delete pending data column sidecar");
            batch.commit().expect("commit");
        }
        Ok(encoded)
    }

    /// Drop parked rows without reading them, for sidecars being given up on.
    pub fn delete_pending_data_column_sidecars(
        &self,
        keys: impl IntoIterator<Item = (u64, H256, u64)>,
    ) -> Result<(), Error> {
        let keys: Vec<Vec<u8>> = keys
            .into_iter()
            .map(|(slot, block_root, column_index)| {
                data_column_key(slot, &block_root, column_index)
            })
            .collect();
        if keys.is_empty() {
            return Ok(());
        }
        let mut batch = self.backend.begin_write().expect("write batch");
        batch
            .delete_batch(Table::PendingDataColumns, keys)
            .expect("delete pending data column sidecars");
        batch.commit().expect("commit");
        Ok(())
    }

    /// One sidecar, or `None` if this node never custodied it.
    pub fn get_data_column_sidecar(
        &self,
        slot: u64,
        block_root: &H256,
        column_index: u64,
    ) -> Result<Option<Vec<u8>>, Error> {
        let view = self.backend.begin_read().expect("read view");
        Ok(view
            .get(
                Table::DataColumns,
                &data_column_key(slot, block_root, column_index),
            )
            .expect("get"))
    }

    /// Whether this node already holds a specific column of one block.
    ///
    /// A point `get` on the same key [`Self::put_data_column_sidecar`] writes,
    /// unlike [`Self::data_column_indices_for`]'s prefix scan: a RocksDB
    /// iterator resolves every value it walks past that sits in a blob file,
    /// so scanning a whole block's columns just to ask about one of them reads
    /// every sibling sidecar this node custodies, which is too costly to pay
    /// inline for every incoming gossip column.
    pub fn has_data_column(&self, slot: u64, root: &H256, index: u64) -> bool {
        let view = self.backend.begin_read().expect("read view");
        view.contains(Table::DataColumns, &data_column_key(slot, root, index))
            .expect("contains")
    }

    /// Which columns of one block this node holds, ascending.
    ///
    /// What the availability check asks: it compares this against the columns
    /// the node owes rather than fetching the sidecars themselves, so a block
    /// missing one column costs no decoding at all.
    ///
    /// Sorted explicitly rather than trusted from the backend: both current
    /// backends already return a prefix scan in lexicographic key order (see
    /// `InMemoryBackend::prefix_iterator`), which for a fixed slot||root
    /// prefix and a big-endian index is already ascending, but a future
    /// backend need not repeat that guarantee.
    /// [`Self::data_column_indices_for`], failing on any read error rather
    /// than skipping the entry it hit: for the Beacon API, which answers a
    /// storage failure with a 500 instead of a partial column set.
    pub fn data_column_indices_for_strict(
        &self,
        slot: u64,
        block_root: &H256,
    ) -> Result<Vec<u64>, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        let prefix = data_column_block_prefix(slot, block_root);
        let mut indices = Vec::new();
        for key in view
            .prefix_keys(Table::DataColumns, &prefix)
            .map_err(Error::Storage)?
        {
            let key = key.map_err(Error::Storage)?;
            let index_bytes: [u8; 8] = key
                .get(key.len().saturating_sub(8)..)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| Error::CorruptIndex("data column key".to_owned()))?;
            indices.push(u64::from_be_bytes(index_bytes));
        }
        indices.sort_unstable();
        Ok(indices)
    }

    /// Every column of one block this node holds, as `(index, encoded
    /// sidecar)` in ascending index order, failing on any read error rather
    /// than skipping the entry: for the Beacon API, which answers a storage
    /// failure with a 500 rather than a partial column set. Reads the
    /// verified table only; a parked, unverified sidecar is never returned.
    pub fn data_column_rows_for_strict(
        &self,
        slot: u64,
        block_root: &H256,
    ) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        let prefix = data_column_block_prefix(slot, block_root);
        let mut rows = Vec::new();
        for entry in view
            .prefix_iterator(Table::DataColumns, &prefix)
            .map_err(Error::Storage)?
        {
            let (key, value) = entry.map_err(Error::Storage)?;
            let index_bytes: [u8; 8] = key
                .get(key.len().saturating_sub(8)..)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| Error::CorruptIndex("data column key".to_owned()))?;
            rows.push((u64::from_be_bytes(index_bytes), value.to_vec()));
        }
        rows.sort_unstable_by_key(|(index, _)| *index);
        Ok(rows)
    }

    /// The columns of one block this node holds among `indices`, as
    /// `(index, encoded sidecar)` in ascending index order: what
    /// [`data_column_rows_for_strict`](Self::data_column_rows_for_strict)
    /// gives filtered to `indices`, read with one point lookup per index
    /// asked for instead of a scan over every column held.
    ///
    /// Every lookup goes through one backend read handle (`begin_read`),
    /// opened once rather than per index. That handle is not a point-in-time
    /// snapshot on every backend: on RocksDB each lookup reads the latest
    /// committed row, so a column stored or pruned while the lookups run may
    /// or may not be in the answer. Each row returned is read whole, and is
    /// a verified sidecar of this block. An index with no row is left out; a
    /// failed read is an error, never a gap. Reads the verified table only,
    /// like its unfiltered sibling.
    pub fn data_column_rows_selected_strict(
        &self,
        slot: u64,
        block_root: &H256,
        indices: &BTreeSet<u64>,
    ) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        let mut rows = Vec::with_capacity(indices.len());
        for &index in indices {
            let key = data_column_key(slot, block_root, index);
            if let Some(encoded) = view.get(Table::DataColumns, &key).map_err(Error::Storage)? {
                rows.push((index, encoded));
            }
        }
        Ok(rows)
    }

    /// Which columns of one block this node holds, ascending, from the keys
    /// alone ([`StorageReadView::prefix_keys`]): no sidecar is copied out of
    /// the backend to answer it.
    pub fn data_column_indices_for(&self, slot: u64, block_root: &H256) -> Result<Vec<u64>, Error> {
        let view = self.backend.begin_read().expect("read view");
        let prefix = data_column_block_prefix(slot, block_root);
        let mut indices: Vec<u64> = view
            .prefix_keys(Table::DataColumns, &prefix)
            .expect("iterator")
            .filter_map(|res| res.ok())
            .map(|key| {
                let index_bytes: [u8; 8] = key[key.len() - 8..]
                    .try_into()
                    .expect("a column key ends in an eight-byte index");
                u64::from_be_bytes(index_bytes)
            })
            .collect();
        indices.sort_unstable();
        Ok(indices)
    }

    /// The canonical chain's sidecars in `start_slot..=end_slot` whose column
    /// is in `columns`, in slot then column order, at most `limit` of them:
    /// what the `DataColumnSidecarsByRange` handler serves, planned here and
    /// read as the answer is written ([`StoredDataColumns`]).
    ///
    /// Restricted to each slot's canonical block. The specification asks a
    /// response to be "consistent from a single chain within the context of
    /// the request", but gossip import only requires a sidecar's block to
    /// name a known, finalized-descendant parent, not a canonical one: a live
    /// fork can leave both siblings' columns stored at one slot, and an
    /// orphaned sidecar would otherwise leak into every range answer covering
    /// that slot until it is pruned. `Table::BlockRoots` is the canonical
    /// slot-to-root index [`Self::canonical_blocks`] and the block-range
    /// handlers already key off, kept current by
    /// [`Self::update_checkpoints`] on both chains; a slot with no entry
    /// there has no canonical block, and per the same "no block is returned
    /// for an empty slot" rule the block-range handler applies, it contributes
    /// no sidecars either.
    ///
    /// The plan reads one `BlockRoots` row per slot and no `DataColumns` row:
    /// the requested columns are looked up by key as the answer goes out,
    /// rather than found by a prefix scan here, since a scan over blob-file
    /// rows resolves each one. `columns` is taken ascending and once each,
    /// whatever its order or repeats.
    ///
    /// The `BlockRoots` rows are read through one
    /// [`StorageBackend::begin_snapshot_read`] view, so a head change that
    /// rewrites the index while the plan is being made (a reorg's
    /// `update_checkpoints` batch) is seen whole or not at all: every slot of
    /// one answer comes from the same branch. A plain RocksDB view reads each
    /// row at the moment it is asked for, and could take the lower slots from
    /// the old branch and the higher ones from the new.
    ///
    /// From gloas on a block's columns belong to its payload, so only a
    /// canonical block whose payload is on the canonical chain contributes
    /// them, by the rule [`Self::canonical_execution_payload_envelopes`]
    /// applies: the next canonical block's bid builds on this block's bid
    /// `block_hash`, or, for the head, fork choice picked its FULL node. An
    /// EMPTY block's columns stay unserved even when they were stored before
    /// its payload was withheld. Before gloas every canonical block
    /// contributes, as before.
    pub fn canonical_data_column_sidecars(
        &self,
        start_slot: u64,
        end_slot: u64,
        columns: &[u64],
        limit: usize,
    ) -> Result<StoredDataColumns, Error> {
        let mut columns = columns.to_vec();
        columns.sort_unstable();
        columns.dedup();
        let columns: Arc<[u64]> = columns.into();
        let HeadSnapshot {
            view,
            head_root,
            head_is_full,
        } = self.snapshot_with_head_status()?;
        let mut blocks = VecDeque::new();
        if !columns.is_empty() {
            let mut window = Vec::new();
            for slot in start_slot..=end_slot {
                let Some(root) = view.get(Table::BlockRoots, &encode_block_root_key(slot))? else {
                    continue;
                };
                let root = H256::from_ssz_bytes(&root)
                    .map_err(|_| Error::CorruptIndex(format!("block root of slot {slot}")))?;
                window.push((slot, root));
            }
            let window = self.retain_canonical_payloads(
                view.as_ref(),
                window,
                end_slot,
                head_root,
                head_is_full,
            )?;
            blocks.extend(window.into_iter().map(|(slot, root)| BlockColumns {
                slot,
                root,
                columns: Arc::clone(&columns),
                next: 0,
            }));
        }
        Ok(StoredDataColumns::new(
            self.backend.clone(),
            Arc::clone(&self.config),
            blocks,
            limit,
        ))
    }

    /// `window` (canonical blocks in ascending slot order, none past
    /// `end_slot`) less its gloas blocks whose payload is not on the canonical
    /// chain, read from `view`, whose head is `head_root`. Every block before
    /// gloas stays, and a window with no gloas block reads nothing more.
    ///
    /// A gloas block's payload is on the chain when the next canonical block
    /// builds on it: that block's bid `parent_block_hash` is this block's bid
    /// `block_hash`. A row past the head's slot is not on the head's chain (a
    /// stale index row), so it is dropped before any block is paired with its
    /// successor, and never decides the payload of the block before it. The
    /// successor of the window's last block may lie past `end_slot`, so the
    /// index is sought once for the next row after it, up to the head
    /// ([`next_canonical_block`]). A block with no successor is on the chain
    /// only as the head on its FULL node (`head_is_full`, for `head_root`).
    ///
    /// Only the two bid hashes of each gloas block are kept, never the
    /// decoded block, and a block row that does not decode, or decodes as a
    /// lean block, is [`Error::CorruptBlock`] rather than a panic: a peer's
    /// request reaches this.
    fn retain_canonical_payloads(
        &self,
        view: &dyn StorageReadView,
        mut window: Vec<(u64, H256)>,
        end_slot: u64,
        head_root: Option<H256>,
        head_is_full: bool,
    ) -> Result<Vec<(u64, H256)>, Error> {
        let Some(first_gloas_slot) = self.first_gloas_slot() else {
            return Ok(window);
        };
        if window
            .last()
            .is_none_or(|&(slot, _)| slot < first_gloas_slot)
        {
            return Ok(window);
        }
        let head_slot = match &head_root {
            Some(head) => checked_block_slot_in(view, Chain::Beacon, head)?,
            None => None,
        };
        let successor = match head_slot {
            Some(head_slot) => {
                window.retain(|&(slot, _)| slot <= head_slot);
                match end_slot.checked_add(1) {
                    Some(after) => next_canonical_block(view, after, head_slot)?,
                    None => None,
                }
            }
            None => None,
        };

        let window_len = window.len();
        let mut chain = window;
        chain.extend(successor);
        // Each gloas block is decoded once, for its own bid and as the
        // successor of the block before it, and dropped once its bid's hashes
        // are read. A block before gloas is never decoded: it carries its
        // whole payload.
        let bids = chain
            .iter()
            .map(|&(slot, root)| {
                if slot < first_gloas_slot {
                    return Ok(None);
                }
                stored_bid_hashes(view, root)
            })
            .collect::<Result<Vec<Option<BidHashes>>, Error>>()?;
        let mut retained = Vec::with_capacity(window_len);
        for (index, &(slot, root)) in chain[..window_len].iter().enumerate() {
            let on_chain = if slot < first_gloas_slot {
                true
            } else if index + 1 < chain.len() {
                match (bids[index], bids[index + 1]) {
                    (Some(own), Some(next)) => next.builds_on == own.commits_to,
                    _ => false,
                }
            } else {
                head_is_full && head_root == Some(root)
            };
            if on_chain {
                retained.push((slot, root));
            }
        }
        Ok(retained)
    }

    /// The stored sidecars `identifiers` name, each a block root and the
    /// columns asked of it, in the order asked, at most `limit` of them: what
    /// the `DataColumnSidecarsByRoot` handler serves, read as the answer is
    /// written ([`StoredDataColumns`]).
    ///
    /// The store keys a sidecar by slot, root and column, but the wire names
    /// only the root, so each root's slot is read from its block row; a root
    /// this node holds no block for is passed over whole, and a block row
    /// that cannot name a slot (truncated or corrupt at rest) is
    /// [`Error::CorruptBlock`] rather than a panic, since a peer's request
    /// reaches this. No `DataColumns` row is read here.
    ///
    /// Passed over too, as if this node held nothing for them: a block parked
    /// before import ([`Self::has_admitted_block`]), and one whose payload the
    /// execution client found `INVALID`. The admission check alone lets the
    /// second through, since what an import leaves behind outlives the verdict.
    pub fn data_column_sidecars_of(
        &self,
        identifiers: impl IntoIterator<Item = (H256, Vec<u64>)>,
        limit: usize,
    ) -> Result<StoredDataColumns, Error> {
        let view = self.backend.begin_read()?;
        let mut blocks = VecDeque::new();
        for (root, columns) in identifiers {
            if columns.is_empty() {
                continue;
            }
            let Some(slot) = checked_block_slot_in(view.as_ref(), self.chain, &root)? else {
                continue;
            };
            if !has_admitted_block_in(view.as_ref(), self.chain, &root)?
                || Self::read_execution_verdict(view.as_ref(), &root)?
                    == Some(crate::beacon_api_index::ExecutionVerdict::Invalid)
            {
                continue;
            }
            blocks.push_back(BlockColumns {
                slot,
                root,
                columns: columns.into(),
                next: 0,
            });
        }
        Ok(StoredDataColumns::new(
            self.backend.clone(),
            Arc::clone(&self.config),
            blocks,
            limit,
        ))
    }

    /// The slot of the block stored under `root`, read from its row without
    /// decoding the block: `None` when no block is on record, and
    /// [`Error::CorruptBlock`] for a row that cannot name a slot.
    ///
    /// For a caller that needs one block's own slot often (the chain actor's
    /// retention prune, after every tick), where [`Self::block_entry`] would
    /// decode the whole block each time.
    pub fn stored_block_slot(&self, root: &H256) -> Result<Option<u64>, Error> {
        try_block_slot(self.backend.as_ref(), self.chain, root)
    }

    /// Whether the beacon block at `root` was imported and has since been taken
    /// out of fork choice by an `INVALID` verdict on a payload it carries or
    /// builds on (`fork_choice::invalidate_subtree`).
    ///
    /// Such a block keeps its post-state, which is what everything else reads
    /// as "imported", so a copy of it, a child or an envelope would be taken
    /// up again. What it lost is its `LiveChain` row, and the removal left a
    /// verdict on record for it. The verdict's value is not asked for: from
    /// gloas on `INVALID` is also recorded for a block that stays, and a
    /// `VALID` the execution client answers late replaces the record without
    /// bringing the row back. `false` for a block at or below the finalized
    /// slot, whose row finality pruned.
    ///
    /// The post-state is asked first and the finalized slot last: an import
    /// writes the row before the state, and finality moves the checkpoint
    /// before it prunes, so neither running on another thread makes a block
    /// read as evicted.
    pub fn is_evicted_block(&self, root: &H256) -> Result<bool, Error> {
        if self.chain != Chain::Beacon {
            return Ok(false);
        }
        let Some(slot) = self.stored_block_slot(root)? else {
            return Ok(false);
        };
        if !self.has_state_at(slot, root)? {
            return Ok(false);
        }
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        if view
            .contains(Table::LiveChain, &encode_slot_root_key(slot, root))
            .map_err(Error::Storage)?
        {
            return Ok(false);
        }
        if Self::read_execution_verdict(view.as_ref(), root)?.is_none() {
            return Ok(false);
        }
        let finalized = finalized_checkpoint_in(view.as_ref())?;
        Ok(slot > finalized.slot && *root != finalized.root)
    }

    /// `root`'s `LiveChain` row, its slot and parent root, by two point reads
    /// (the block's slot from its own row, then the row under that slot and
    /// `root`) rather than a scan. `None` when no block is stored under `root`
    /// or it has no row: finality has pruned it, or it was never indexed.
    ///
    /// For a gossip check that walks a few parents back from a vote block,
    /// where [`Self::block_index`] would scan every unfinalized block.
    pub fn live_chain_entry(&self, root: &H256) -> Option<(u64, H256)> {
        let slot = self.stored_block_slot(root).ok().flatten()?;
        let view = self.backend.begin_read().ok()?;
        let key = encode_slot_root_key(slot, root);
        let parent = view
            .read_with(Table::LiveChain, &key, |bytes| {
                H256::from_ssz_bytes(bytes).ok()
            })
            .ok()
            .flatten()
            .flatten()?;
        Some((slot, parent))
    }

    /// `root`'s ancestor at `slot` along `LiveChain`: the first block at or
    /// below `slot` down `root`'s parent links, every block on the way, that
    /// one included, having a `LiveChain` row. The answer
    /// `fork_choice::get_ancestor_or_missing` gives over
    /// [`Self::block_index`], except that a corrupt row ends the walk as
    /// [`LiveChainAncestor::Broken`] rather than panicking or looping.
    ///
    /// By point reads, never that scan: each hop reads the block's slot (off
    /// its ~200-byte Beacon API summary, or, for a block parked before
    /// import, out of its block row without decoding it) and then its
    /// `LiveChain` row, all through one read view. A gossip rule an
    /// unauthenticated message reaches must not cost a pass over every
    /// unfinalized block, which a stalled finality makes long. The walk costs
    /// the blocks between `root` and `slot` instead, and
    /// [`Self::settled_finalized_ancestry`] spares a root asked about again
    /// even that.
    ///
    /// A parent whose block slot is not below its child's ends the walk as
    /// [`LiveChainAncestor::Broken`], so rows that link back on themselves
    /// stop it rather than loop it; so does a row that does not read or
    /// decode. Beacon only: the rows it reads a slot from are a beacon
    /// block's.
    pub fn live_chain_ancestor(&self, root: H256, slot: u64) -> LiveChainAncestor {
        assert!(
            self.chain == Chain::Beacon,
            "Store::live_chain_ancestor is beacon-only and was called on a lean store"
        );
        let Ok(view) = self.backend.begin_read() else {
            return LiveChainAncestor::Broken(root);
        };
        let mut current = root;
        let mut child_slot: Option<u64> = None;
        loop {
            let block_slot = match crate::beacon_api_index::block_link_in(view.as_ref(), &current) {
                Ok(Some((block_slot, _))) => block_slot,
                Ok(None) => {
                    return LiveChainAncestor::Missing {
                        root: current,
                        slot: None,
                    };
                }
                Err(_) => return LiveChainAncestor::Broken(current),
            };
            if child_slot.is_some_and(|child_slot| block_slot >= child_slot) {
                return LiveChainAncestor::Broken(current);
            }
            let key = encode_slot_root_key(block_slot, &current);
            let parent = match view.read_with(Table::LiveChain, &key, |bytes| {
                H256::from_ssz_bytes(bytes).ok()
            }) {
                Ok(Some(Some(parent))) => parent,
                Ok(None) => {
                    return LiveChainAncestor::Missing {
                        root: current,
                        slot: Some(block_slot),
                    };
                }
                Ok(Some(None)) | Err(_) => return LiveChainAncestor::Broken(current),
            };
            if block_slot <= slot {
                return LiveChainAncestor::Found(current);
            }
            child_slot = Some(block_slot);
            current = parent;
        }
    }

    /// Whether `root` descends from the checkpoint `finalized`, as `judge`
    /// settles it, remembered so the same question asked again is answered
    /// without calling `judge`: `Some(true)` descends, `Some(false)` does not.
    ///
    /// `judge` answering `None` (cannot tell yet) is passed on and never
    /// kept, so a block whose ancestry a later row settles is judged again.
    /// A verdict is kept only when no `LiveChain` row was deleted while
    /// `judge` ran (see [`FinalizedAncestryCache`]), and every such delete
    /// forgets every verdict kept before it, so none read through a row
    /// outlives that row. The lock is held for the lookup and the insertion,
    /// never across `judge`, which may walk thousands of rows.
    ///
    /// Bounded to the [`FINALIZED_ANCESTRY_CACHE_CAPACITY`] most recently used
    /// verdicts, shared by every clone of this store.
    pub fn settled_finalized_ancestry(
        &self,
        finalized: BeaconCheckpoint,
        root: H256,
        judge: impl FnOnce() -> Option<bool>,
    ) -> Option<bool> {
        let key = (finalized.epoch, finalized.root, root);
        let generation = {
            let mut cache = self
                .finalized_ancestry
                .lock()
                .expect("finalized ancestry cache lock poisoned");
            if let Some(&descends) = cache.verdicts.get(&key) {
                return Some(descends);
            }
            cache.generation
        };
        let verdict = judge();
        if let Some(descends) = verdict {
            let mut cache = self
                .finalized_ancestry
                .lock()
                .expect("finalized ancestry cache lock poisoned");
            if cache.generation == generation {
                cache.verdicts.put(key, descends);
            }
        }
        verdict
    }

    /// Forgets every settled finalized-ancestry verdict, and keeps any walk
    /// under way from storing the one it settles. Called after every commit
    /// that deletes or replaces a `LiveChain` row.
    fn forget_finalized_ancestry(&self) {
        let mut cache = self
            .finalized_ancestry
            .lock()
            .expect("finalized ancestry cache lock poisoned");
        cache.generation = cache.generation.wrapping_add(1);
        cache.verdicts.clear();
    }

    /// The slot below which every verified sidecar has been pruned
    /// ([`Self::prune_data_columns_before`]); zero before the first prune.
    ///
    /// Part of the floor `DataColumnSidecarsByRange` refuses below, beside
    /// where the chain begins and where the custody set became complete.
    /// `Status` advertises that floor only while it is inside the column
    /// retention window (see the p2p crate's `earliest_available_slot`).
    ///
    /// Read on the network's request path and in the chain actor, so a failed
    /// read or a row that is not an SSZ `u64` is an error, never a panic.
    pub fn data_columns_pruned_below(&self) -> Result<u64, Error> {
        pruned_floor_in(
            self.backend.begin_read()?.as_ref(),
            KEY_DATA_COLUMNS_PRUNED_BELOW,
        )
    }

    /// The slot below which every beacon block but genesis has been pruned
    /// ([`Self::prune_block_history_before`]); zero before the first prune.
    pub fn block_history_pruned_below(&self) -> Result<u64, Error> {
        pruned_floor_in(
            self.backend.begin_read()?.as_ref(),
            KEY_BLOCK_HISTORY_PRUNED_BELOW,
        )
    }

    /// Delete the beacon blocks below `cutoff_slot`, on every branch, with
    /// their envelopes and the rows about them, `max_slots` slots at a time,
    /// and record how far it got as the new floor. Returns the slots dropped,
    /// or `None` when there is nothing below the cutoff.
    ///
    /// Everything is one batch: a crash leaves either the blocks and the old
    /// floor or neither, and the next call goes on from the floor. A caller
    /// with a backlog calls again until it answers `None`.
    ///
    /// What it never deletes:
    /// - **genesis**, block and all (invariant `STORE-001`);
    /// - **a block at or above [`Self::states_pruned_below`]**, whatever the
    ///   cutoff. That mark is the start of the finalized block's snapshot
    ///   interval, so this keeps the finalized block and everything after it,
    ///   and the block row of every state still stored, whose slot a reader
    ///   holding only the root looks up there;
    /// - **light client rows**: a bootstrap and a period's best update are
    ///   whole by themselves, and documented as kept for good.
    ///
    /// `BlockHeaders` is keyed by root, so the blocks are found through the
    /// canonical index and the Beacon API's index of every admitted block by
    /// slot, which is what reaches the branches that lost. A directory whose
    /// API index is still being backfilled is left alone until it is complete:
    /// a side block the index does not name yet would be passed over, and
    /// nothing looks below the floor again. A block parked before import and
    /// never admitted is in neither index, and stays.
    ///
    /// Reads a row per block, so call it off the chain actor's thread.
    pub fn prune_block_history_before(
        &self,
        cutoff_slot: u64,
        max_slots: u64,
    ) -> Result<Option<Range<u64>>, Error> {
        if self.chain != Chain::Beacon || !self.api_index_state()?.complete {
            return Ok(None);
        }
        let _guard = self.block_history_lock.lock().unwrap();
        let floor = self.block_history_pruned_below()?;
        let from = floor.max(GENESIS_SLOT + 1);
        let cutoff = cutoff_slot.min(self.states_pruned_below()?);
        if cutoff <= from {
            return Ok(None);
        }
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        // Skip to the first block held: a chain anchored at a checkpoint has
        // nothing in the slots below it.
        let first_canonical = first_canonical_slot_in(view.as_ref(), from)?;
        let first_indexed = crate::beacon_api_index::first_indexed_slot_in(view.as_ref(), from)?;
        let Some(start) = first_canonical
            .into_iter()
            .chain(first_indexed)
            .min()
            .filter(|&start| start < cutoff)
        else {
            return Ok(None);
        };
        let end = cutoff.min(start.saturating_add(max_slots));

        let mut roots = HashSet::new();
        let mut metadata_keys = Vec::new();
        for slot in start..end {
            roots.extend(canonical_root_in(view.as_ref(), slot)?);
            roots.extend(crate::beacon_api_index::roots_at_slot_in(
                view.as_ref(),
                slot,
            )?);
        }
        for root in &roots {
            metadata_keys.extend(crate::beacon_api_index::keys_of_block_in(
                view.as_ref(),
                root,
            )?);
            metadata_keys.push(crate::block_rewards::block_rewards_key(root));
        }
        drop(view);

        let root_keys: Vec<Vec<u8>> = roots.iter().map(|root| root.to_ssz()).collect();
        let mut batch = self.backend.begin_write().map_err(Error::Storage)?;
        batch.delete_batch(Table::BlockTimeliness, root_keys.clone())?;
        batch.delete_batch(Table::BlockHeaders, root_keys)?;
        batch.delete_batch(Table::Metadata, metadata_keys)?;
        // Both keys lead with the big-endian slot, as in
        // `prune_data_columns_before`.
        for table in [Table::BlockRoots, Table::ExecutionPayloadEnvelopes] {
            batch.delete_range(table, &from.to_be_bytes(), &end.to_be_bytes())?;
        }
        let floor_entries = vec![(KEY_BLOCK_HISTORY_PRUNED_BELOW.to_vec(), end.to_ssz())];
        batch.put_batch(Table::Metadata, floor_entries)?;
        batch.commit()?;
        Ok(Some(start..end))
    }

    /// The lowest block the chain held reaches from `from` without a gap: the
    /// last ancestor, parent by parent, that is held and that the canonical
    /// index names. `None` when `from` itself is not.
    ///
    /// Not simply the lowest row of the index: a directory given a new
    /// checkpoint after a long stop holds the chain from before the stop as
    /// well, with a gap in between.
    ///
    /// One small read per block passed over, so on a long history call it off
    /// the actors.
    pub fn oldest_linked_block(&self, from: H256) -> Result<Option<OldestBlock>, Error> {
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        let mut oldest = None;
        let mut root = from;
        while let Some((slot, parent_root)) =
            crate::beacon_api_index::block_link_in(view.as_ref(), &root)?
        {
            let older = oldest.is_none_or(|oldest: OldestBlock| slot < oldest.slot);
            if !older || canonical_root_in(view.as_ref(), slot)? != Some(root) {
                break;
            }
            oldest = Some(OldestBlock {
                slot,
                root,
                parent_root,
            });
            root = parent_root;
        }
        Ok(oldest)
    }

    /// Store finalized blocks fetched from below the oldest one held, `above`,
    /// with their envelopes: `blocks` in slot order, each the parent of the
    /// next and the last one `above`'s. Returns whether they were stored.
    ///
    /// Everything is one batch, so a crash leaves the chain held without a gap
    /// whichever side of it the write fell. The caller has verified every
    /// signature; these blocks are history, and get none of what an import
    /// writes for fork choice (no `LiveChain` row, no state). What marks them
    /// admitted ([`Self::has_admitted_block`]) is what marks any finalized
    /// block: their Beacon API rows and the canonical index naming them.
    ///
    /// The rows the index had for the slots between are dropped, since a
    /// branch that lost may have left them there before a gap.
    ///
    /// Answers `false`, writing nothing, when `above` is not held any more or
    /// the blocks reach below the pruned floor: a prune got there first.
    pub fn insert_block_history(
        &self,
        above: H256,
        blocks: &[(H256, SignedBeaconBlock)],
        envelopes: &[gloas::SignedExecutionPayloadEnvelope],
    ) -> Result<bool, Error> {
        let (Some((_, first)), Some((last_root, _))) = (blocks.first(), blocks.last()) else {
            return Ok(false);
        };
        let _guard = self.block_history_lock.lock().unwrap();
        let view = self.backend.begin_read().map_err(Error::Storage)?;
        let floor = pruned_floor_in(view.as_ref(), KEY_BLOCK_HISTORY_PRUNED_BELOW)?;
        let link = |root: &H256| crate::beacon_api_index::block_link_in(view.as_ref(), root);
        let above_slot = match link(&above)? {
            Some((slot, parent_root)) if parent_root == *last_root => slot,
            _ => return Ok(false),
        };
        if first.slot() < floor.max(GENESIS_SLOT + 1) {
            return Ok(false);
        }
        let from = link(&first.parent_root())?.map_or(first.slot(), |(slot, _)| slot + 1);
        drop(view);

        let mut headers = Vec::with_capacity(blocks.len());
        let mut canonical = Vec::with_capacity(blocks.len());
        let mut index = Vec::new();
        for (root, block) in blocks {
            headers.push((root.to_ssz(), encode_beacon_block_value(block)));
            canonical.push((encode_block_root_key(block.slot()), root.to_ssz()));
            index.extend(crate::beacon_api_index::block_entries(root, block));
        }
        let envelopes = envelopes
            .iter()
            .map(|envelope| {
                let message = &envelope.message;
                let slot = message.payload.slot_number;
                let key = encode_slot_root_key(slot, &message.beacon_block_root);
                (key, envelope.to_ssz())
            })
            .collect();
        let mut batch = self.backend.begin_write().map_err(Error::Storage)?;
        batch.delete_range(
            Table::BlockRoots,
            &encode_block_root_key(from),
            &encode_block_root_key(above_slot),
        )?;
        batch.put_batch(Table::BlockHeaders, headers)?;
        batch.put_batch(Table::BlockRoots, canonical)?;
        batch.put_batch(Table::Metadata, index)?;
        batch.put_batch(Table::ExecutionPayloadEnvelopes, envelopes)?;
        batch.commit()?;
        Ok(true)
    }

    /// Delete every verified sidecar of a slot below `cutoff_slot`, and record
    /// `cutoff_slot` as the new floor. Returns the slots dropped, or `None`
    /// when `cutoff_slot` is not above the floor already recorded.
    ///
    /// One range delete over the slot-major key: a key is the slot (eight
    /// bytes, big-endian), the block root and the column, so every key of a
    /// slot below `cutoff_slot` sorts before `cutoff_slot`'s eight bytes and
    /// every key of `cutoff_slot` itself sorts after them (it extends them).
    /// The half-open `[floor, cutoff_slot)` range therefore covers exactly the
    /// slots `floor..cutoff_slot`, and never `cutoff_slot` or anything later.
    /// The floor is written in the same batch, so it and the tombstone cannot
    /// disagree. The caller picks the cutoff (the chain actor's retention
    /// window, held below the finalized slot); nothing here reads the clock.
    pub fn prune_data_columns_before(&self, cutoff_slot: u64) -> Result<Option<Range<u64>>, Error> {
        let floor = self.data_columns_pruned_below()?;
        if cutoff_slot <= floor {
            return Ok(None);
        }
        let mut batch = self.backend.begin_write()?;
        batch.delete_range(
            Table::DataColumns,
            &floor.to_be_bytes(),
            &cutoff_slot.to_be_bytes(),
        )?;
        let floor_entries = vec![(KEY_DATA_COLUMNS_PRUNED_BELOW.to_vec(), cutoff_slot.to_ssz())];
        batch.put_batch(Table::Metadata, floor_entries)?;
        batch.commit()?;
        Ok(Some(floor..cutoff_slot))
    }

    /// The slot this store's chain begins at.
    ///
    /// Zero for a directory bootstrapped from genesis, the checkpoint's slot
    /// for one bootstrapped from a checkpoint. Fixed for the life of the
    /// directory, which is what lets this be a field read rather than a
    /// backend round trip; see [`KEY_ANCHOR_SLOT`].
    ///
    /// This is the floor the `Status` message's `earliest_available_slot` and
    /// the column and envelope `by_range` handlers serve from. The anchor
    /// block is the one thing written below it, when the checkpoint state's
    /// slot was empty, which is why the block `by_range` handler reads
    /// [`Self::earliest_canonical_block_slot`] as well.
    pub fn anchor_slot(&self) -> u64 {
        self.anchor_slot
    }

    /// The highest custody group count attached validators have required of
    /// this directory's node, from [`KEY_VALIDATOR_CUSTODY_COUNT`]. `None`
    /// before any has, including in a directory written before the row
    /// existed.
    pub fn validator_custody_count(&self) -> Option<u64> {
        self.read_optional_metadata(KEY_VALIDATOR_CUSTODY_COUNT)
    }

    /// Record that attached validators require `count` custody groups, and
    /// answer the highest count recorded so far, this one included.
    ///
    /// Never lowers the row: a count below the recorded one leaves it as it
    /// is, since the specification has a node keep custodying its highest
    /// count when its validators' balance falls. Writes only when the count
    /// rises. One writer (the p2p layer's once-an-epoch run), so the read and
    /// the write need no lock between them.
    pub fn raise_validator_custody_count(&self, count: u64) -> u64 {
        match self.validator_custody_count() {
            Some(recorded) if recorded >= count => recorded,
            _ => {
                self.set_metadata(KEY_VALIDATOR_CUSTODY_COUNT, &count);
                count
            }
        }
    }

    /// The custody groups this directory holds columns for, and since when.
    /// `None` until a startup has recorded it, including in a directory
    /// written before the rows existed.
    pub fn custody_record(&self) -> Option<CustodyRecord> {
        let group_count = self.read_optional_metadata(KEY_CUSTODIED_GROUP_COUNT)?;
        let since_slot = self.read_optional_metadata(KEY_CUSTODY_SINCE_SLOT)?;
        Some(CustodyRecord {
            group_count,
            since_slot,
        })
    }

    /// Persist `record`, both rows in one commit.
    pub fn set_custody_record(&self, record: CustodyRecord) {
        self.set_metadata_batch(&[
            (KEY_CUSTODIED_GROUP_COUNT, &record.group_count),
            (KEY_CUSTODY_SINCE_SLOT, &record.since_slot),
        ]);
    }

    /// The ENR this node last served over discovery, as the bytes
    /// [`Self::set_local_enr`] was given. `None` until one was saved.
    ///
    /// Read and written by the P2P actor, so a failed read is an error for it
    /// to log and do without, never a panic.
    pub fn local_enr(&self) -> Result<Option<Vec<u8>>, Error> {
        let view = self.backend.begin_read()?;
        let record = view.read_with(Table::Metadata, KEY_LOCAL_ENR, |bytes| bytes.to_vec())?;
        Ok(record)
    }

    /// Save the ENR this node serves over discovery, replacing the last one.
    /// The bytes are the caller's encoding and come back as given. A failed
    /// write leaves the last saved record in place.
    pub fn set_local_enr(&self, record: &[u8]) -> Result<(), Error> {
        let mut batch = self.backend.begin_write()?;
        let entries = vec![(KEY_LOCAL_ENR.to_vec(), record.to_vec())];
        batch.put_batch(Table::Metadata, entries)?;
        batch.commit()?;
        Ok(())
    }

    /// The highest beacon `MetaData` sequence number recorded by
    /// [`Self::raise_p2p_metadata_seq_number`]. `None` until one was,
    /// including in a directory written before the row existed.
    ///
    /// A failed read, or a row that does not decode
    /// ([`Error::CorruptMetadata`]), is an error and never `None`: the P2P
    /// layer refuses to start on one, since a start that took it for nothing
    /// recorded would serve a number below one peers may hold.
    pub fn p2p_metadata_seq_number(&self) -> Result<Option<u64>, Error> {
        let view = self.backend.begin_read()?;
        let decode = |bytes: &[u8]| u64::from_ssz_bytes(bytes).ok();
        match view.read_with(Table::Metadata, KEY_P2P_METADATA_SEQ_NUMBER, decode)? {
            None => Ok(None),
            Some(Some(seq_number)) => Ok(Some(seq_number)),
            Some(None) => Err(Error::CorruptMetadata("p2p_metadata_seq_number")),
        }
    }

    /// Record `seq_number` as the highest beacon `MetaData` sequence number
    /// served.
    ///
    /// Never lowers the row: a number at or below the recorded one leaves it
    /// as it is, so a restart always starts above the highest number served.
    /// A row that cannot be read, or does not decode, is the error
    /// [`Self::p2p_metadata_seq_number`] gives and is left as it is, never
    /// written over. Writes only when the number rises, and a failed write
    /// leaves the last recorded number in place. One writer (the P2P actor,
    /// and its startup before it), so the read and the write need no lock
    /// between them.
    pub fn raise_p2p_metadata_seq_number(&self, seq_number: u64) -> Result<(), Error> {
        match self.p2p_metadata_seq_number()? {
            Some(recorded) if recorded >= seq_number => Ok(()),
            _ => {
                let mut batch = self.backend.begin_write()?;
                let entries = vec![(KEY_P2P_METADATA_SEQ_NUMBER.to_vec(), seq_number.to_ssz())];
                batch.put_batch(Table::Metadata, entries)?;
                batch.commit()?;
                Ok(())
            }
        }
    }

    /// An SSZ `u64` metadata row that may be absent.
    fn read_optional_metadata(&self, key: &[u8]) -> Option<u64> {
        let view = self.backend.begin_read().expect("read view");
        view.read_with(Table::Metadata, key, |bytes| {
            u64::from_ssz_bytes(bytes).expect("valid encoding")
        })
        .expect("read")
    }
}

/// Write a whole beacon signed block onto an existing batch, as one
/// `BlockHeaders` row.
///
/// The beacon counterpart of [`write_signed_block`], and a function for the
/// same reason: both `insert_signed_block` and `insert_pending_block` write
/// this row, so the key encoding, the value encoding and the table are stated
/// once. No `BlockBodies` row (a beacon block has no header/body split) and no
/// `BlockProof` row (its signature lives inside the block).
fn write_beacon_block(batch: &mut dyn StorageWriteBatch, root: &H256, block: &SignedBeaconBlock) {
    let header_entries = vec![(root.to_ssz(), encode_beacon_block_value(block))];
    batch
        .put_batch(Table::BlockHeaders, header_entries)
        .expect("put beacon block");
}

/// Write block header, body, and the merged proof blob onto an existing batch.
///
/// Returns the deserialized [`Block`] so callers can access fields like
/// `slot` and `parent_root` without re-deserializing.
fn write_signed_block(
    batch: &mut dyn StorageWriteBatch,
    root: &H256,
    signed_block: SignedBlock,
) -> Block {
    let SignedBlock {
        message: block,
        proof,
    } = signed_block;

    let header = block.header();
    let root_bytes = root.to_ssz();

    let header_entries = vec![(root_bytes.clone(), header.to_ssz())];
    batch
        .put_batch(Table::BlockHeaders, header_entries)
        .expect("put block header");

    // Skip storing empty bodies - they can be reconstructed from the header's body_root
    if header.body_root != *EMPTY_BODY_ROOT {
        let body_entries = vec![(root_bytes.clone(), block.body.to_ssz())];
        batch
            .put_batch(Table::BlockBodies, body_entries)
            .expect("put block body");
    }

    // Store the merged multi-message aggregate proof blob, keyed by slot||root
    // so proof pruning can scan in slot order and stop early.
    let proof_entries = vec![(encode_slot_root_key(header.slot, root), proof.to_ssz())];
    batch
        .put_batch(Table::BlockProof, proof_entries)
        .expect("put block proof");

    block
}

/// A block root and its post-state, read back for a gossip check; see
/// [`Store::keep_gossip_loaded_state`].
type LoadedState = (H256, Arc<BeaconState>);

/// How many distinct block states [`Store::get_state_rationed`] rebuilds from
/// storage at once, across every clone of the store.
pub const MAX_COLD_STATE_READS: usize = 2;

/// How many distinct checkpoint states may be advancing, across every clone
/// of the store, for [`Store::advance_checkpoint_state`] to start another.
/// [`Store::advance_checkpoint_state_shared`] starts one whatever the count,
/// and each of its own counts here while it runs.
pub const MAX_CHECKPOINT_ADVANCES: usize = 4;

/// One checkpoint advancement's result, shared by every caller of its key.
type AdvanceCell = OnceLock<Option<Arc<BeaconState>>>;

/// The checkpoint states [`Store::advance_checkpoint_state`] and
/// [`Store::advance_checkpoint_state_shared`] are advancing, by key.
#[derive(Default)]
struct CheckpointAdvances(Mutex<HashMap<CacheKey, Advance>>);

/// One key's advancement under way: its shared result, and how many callers
/// have joined it and not left yet.
struct Advance {
    cell: Arc<AdvanceCell>,
    callers: usize,
}

impl CheckpointAdvances {
    fn lock(&self) -> MutexGuard<'_, HashMap<CacheKey, Advance>> {
        // Every operation leaves the map consistent, so a poisoned lock still
        // holds the advancements under way.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A place in the advancement of `key`: the one under way, or a new one
    /// while fewer than [`MAX_CHECKPOINT_ADVANCES`] keys are being advanced;
    /// `None` otherwise. An advancement counts under the cap for as long as
    /// its entry stands, a panicked one that a waiter took over included.
    fn join(&self, key: CacheKey) -> Option<JoinedAdvance<'_>> {
        let mut advances = self.lock();
        if !advances.contains_key(&key) && advances.len() >= MAX_CHECKPOINT_ADVANCES {
            return None;
        }
        let advance = advances.entry(key).or_insert_with(|| Advance {
            cell: Arc::new(AdvanceCell::new()),
            callers: 0,
        });
        advance.callers += 1;
        Some(JoinedAdvance {
            advances: self,
            key,
            cell: Arc::clone(&advance.cell),
        })
    }

    /// A place in the advancement of `key`: the one under way, or a new one
    /// whatever the cap, for [`Store::advance_checkpoint_state_shared`]. A
    /// new one counts under the cap while its entry stands, as every other
    /// does.
    fn join_shared(&self, key: CacheKey) -> JoinedAdvance<'_> {
        let mut advances = self.lock();
        let advance = advances.entry(key).or_insert_with(|| Advance {
            cell: Arc::new(AdvanceCell::new()),
            callers: 0,
        });
        advance.callers += 1;
        JoinedAdvance {
            advances: self,
            key,
            cell: Arc::clone(&advance.cell),
        }
    }
}

/// A caller's place in one key's advancement, given up when dropped: on
/// every way out of [`Store::advance_checkpoint_state`] and
/// [`Store::advance_checkpoint_state_shared`], a panic in `advance` included.
struct JoinedAdvance<'a> {
    advances: &'a CheckpointAdvances,
    key: CacheKey,
    cell: Arc<AdvanceCell>,
}

impl Drop for JoinedAdvance<'_> {
    /// Leave the advancement: remove its entry once it has settled (the first
    /// caller out), or when this was the last caller in it (an `advance` that
    /// panicked with no one left to take over). A later caller may have
    /// started a fresh advancement under the key, which this must not touch.
    fn drop(&mut self) {
        let mut advances = self.advances.lock();
        let Some(advance) = advances.get_mut(&self.key) else {
            return;
        };
        if !Arc::ptr_eq(&advance.cell, &self.cell) {
            return;
        }
        advance.callers -= 1;
        if advance.callers == 0 || self.cell.get().is_some() {
            advances.remove(&self.key);
        }
    }
}

/// What [`Store::get_state_rationed`] found for a root.
#[derive(Debug, Clone)]
pub enum RationedState {
    /// The post-state: cached, in the write buffer, or rebuilt from storage.
    Found(Arc<BeaconState>),
    /// No post-state is stored for the root.
    Absent,
    /// A post-state is stored but not cached, and [`MAX_COLD_STATE_READS`]
    /// other roots are being rebuilt already.
    Busy,
}

/// The roots [`Store::get_state_rationed`] is rebuilding, each with how many
/// callers hold a [`ColdStateRead`] for it.
#[derive(Default)]
struct ColdStateReads(Mutex<HashMap<H256, usize>>);

impl ColdStateReads {
    fn lock(&self) -> MutexGuard<'_, HashMap<H256, usize>> {
        // Every operation leaves the map consistent, so a poisoned lock is
        // still a correct count.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A hold on `root`'s rebuild: a new slot when fewer than
    /// [`MAX_COLD_STATE_READS`] roots are held, a share of the existing one
    /// when `root` is, and `None` otherwise.
    fn admit(&self, root: H256) -> Option<ColdStateRead<'_>> {
        let mut held = self.lock();
        let roots = held.len();
        match held.entry(root) {
            std::collections::hash_map::Entry::Occupied(mut entry) => *entry.get_mut() += 1,
            std::collections::hash_map::Entry::Vacant(entry) if roots < MAX_COLD_STATE_READS => {
                entry.insert(1);
            }
            std::collections::hash_map::Entry::Vacant(_) => return None,
        }
        Some(ColdStateRead { reads: self, root })
    }
}

/// One caller's hold on a root's rebuild. Released on drop, a panic in the
/// rebuild included, so a slot is never kept by a caller that is gone.
struct ColdStateRead<'a> {
    reads: &'a ColdStateReads,
    root: H256,
}

impl Drop for ColdStateRead<'_> {
    fn drop(&mut self) {
        let mut held = self.reads.lock();
        if let std::collections::hash_map::Entry::Occupied(mut entry) = held.entry(self.root) {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
}

/// How many checks may wait at once on a state being read back for gossip
/// ([`Store::read_back_gossip_state`]). Each holds a blocking thread and its
/// caller's validation permit while it waits, so this is kept small beside
/// the pools those permits come from.
pub const MAX_GOSSIP_READ_WAITERS: usize = 8;

/// The longest a check waits on a state being read back for gossip
/// ([`Store::read_back_gossip_state`]) before it goes on without it.
pub const GOSSIP_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// [`Store::read_back_gossip_state`]'s bookkeeping, and the condition the
/// checks waiting on a read are woken by.
#[derive(Default)]
struct GossipReads {
    state: Mutex<GossipReadState>,
    done: std::sync::Condvar,
}

#[derive(Default)]
struct GossipReadState {
    /// The last state read back, by block root.
    kept: Option<LoadedState>,
    /// The root being read back.
    running: Option<H256>,
    /// How many checks are waiting on that read.
    waiting: usize,
    /// When the last read that found a state ended.
    last_read: Option<Instant>,
}

impl GossipReads {
    fn lock(&self) -> MutexGuard<'_, GossipReadState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What [`GossipReadState::admit`] lets a check asking for a root do.
enum ReadAdmission {
    /// The root's state is kept: take it.
    Kept(Arc<BeaconState>),
    /// The root is being read and has room for another waiting check.
    Wait,
    /// No read is under way and the pace has passed: read it.
    Lead,
    /// Another root is being read, the waiting room is full, or the pace
    /// has not passed.
    Refused,
}

impl GossipReadState {
    /// The one place the rules of [`Store::read_back_gossip_state`] are
    /// decided, for it and [`Store::gossip_read_open`] alike.
    fn admit(&self, root: &H256, pace: std::time::Duration) -> ReadAdmission {
        if let Some(state) = self.kept_for(root) {
            return ReadAdmission::Kept(state);
        }
        match self.running {
            Some(running) if running == *root && self.waiting < MAX_GOSSIP_READ_WAITERS => {
                ReadAdmission::Wait
            }
            Some(_) => ReadAdmission::Refused,
            None if self.last_read.is_some_and(|at| at.elapsed() < pace) => ReadAdmission::Refused,
            None => ReadAdmission::Lead,
        }
    }

    fn kept_for(&self, root: &H256) -> Option<Arc<BeaconState>> {
        self.kept
            .as_ref()
            .filter(|(kept, _)| kept == root)
            .map(|(_, state)| Arc::clone(state))
    }
}

/// The read [`Store::read_back_gossip_state`] runs: ends it when dropped,
/// keeping what it found, and wakes the checks waiting on it.
struct GossipRead<'a> {
    reads: &'a GossipReads,
    root: H256,
    found: Option<Arc<BeaconState>>,
}

impl Drop for GossipRead<'_> {
    fn drop(&mut self) {
        let mut reads = self.reads.lock();
        if let Some(state) = self.found.take() {
            reads.kept = Some((self.root, state));
            reads.last_read = Some(Instant::now());
        }
        reads.running = None;
        drop(reads);
        self.reads.done.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::InMemoryBackend;
    use crate::committee_cache::{Lookup, ShufflingKey};
    use ethlambda_types::beacon::committees::EpochCommittees;
    use ethlambda_types::beacon::containers::Checkpoint as BeaconCheckpoint;
    // Only the tests name a status variant: the store itself stores and hands
    // back whole `PayloadStatusV1` values without ever reading the tag.
    use ethlambda_types::beacon::fork_choice::PayloadStatusEnum;
    use ethlambda_types::beacon::primitives::Uint256;
    use ethlambda_types::constants::{DEFAULT_MILLISECONDS_PER_SLOT, INTERVALS_PER_SLOT};

    /// Insert a block header (and dummy body + proof) for a given root, slot,
    /// and parent. The stored header equals `header_at(slot, parent_root)`, so a
    /// state built from the same `(slot, parent_root)` reconstructs byte-identically.
    fn insert_header(backend: &dyn StorageBackend, root: H256, slot: u64, parent_root: H256) {
        let header = header_at(slot, parent_root);
        let mut batch = backend.begin_write().expect("write batch");
        let key = root.to_ssz();
        batch
            .put_batch(Table::BlockHeaders, vec![(key.clone(), header.to_ssz())])
            .expect("put header");
        batch
            .put_batch(Table::BlockBodies, vec![(key.clone(), vec![0u8; 4])])
            .expect("put body");
        batch
            .put_batch(
                Table::BlockProof,
                vec![(encode_slot_root_key(slot, &root), vec![0u8; 4])],
            )
            .expect("put proof");
        batch
            .put_batch(
                Table::BlockRoots,
                vec![(encode_block_root_key(slot), root.to_ssz())],
            )
            .expect("put block root");
        batch.commit().expect("commit");
    }

    /// Insert a real full-state snapshot for a given root (seeds a diff-chain base).
    fn insert_snapshot(backend: &dyn StorageBackend, root: H256, state: &State) {
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(
                Table::States,
                vec![(
                    encode_slot_root_key(state.latest_block_header.slot, &root),
                    encode_state_value(&BeaconState::Lean(state.clone())),
                )],
            )
            .expect("put snapshot");
        batch.commit().expect("commit");
    }

    /// Count entries in a table.
    fn count_entries(backend: &dyn StorageBackend, table: Table) -> usize {
        let view = backend.begin_read().expect("read view");
        view.prefix_iterator(table, &[])
            .expect("iterator")
            .filter_map(|r| r.ok())
            .count()
    }

    /// Check if a state row exists at `slot || root` in `table`.
    fn has_state_row(backend: &dyn StorageBackend, table: Table, slot: u64, root: &H256) -> bool {
        let view = backend.begin_read().expect("read view");
        view.contains(table, &encode_slot_root_key(slot, root))
            .expect("contains")
    }

    /// Check whether a block proof exists for a (slot, root) pair.
    fn has_block_proof(backend: &dyn StorageBackend, slot: u64, root: &H256) -> bool {
        let view = backend.begin_read().expect("read view");
        view.contains(Table::BlockProof, &encode_slot_root_key(slot, root))
            .expect("contains")
    }

    /// Canonical block root at `slot`, for storage-index assertions.
    fn canonical_root(store: &Store, slot: u64) -> Option<H256> {
        store
            .canonical_root_at_slot(slot)
            .expect("canonical block root")
    }

    /// Generate a deterministic H256 root from an index.
    fn root(index: u64) -> H256 {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&index.to_be_bytes());
        H256::from(bytes)
    }

    fn signed_block(slot: u64, parent_root: H256) -> SignedBlock {
        SignedBlock {
            message: Block {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body: BlockBody::default(),
            },
            proof: MultiMessageAggregate::default(),
        }
    }

    fn signed_block_with_attestations(
        slot: u64,
        parent_root: H256,
        attestations: Vec<AggregatedAttestation>,
    ) -> SignedBlock {
        SignedBlock {
            message: Block {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body: BlockBody {
                    attestations: attestations.try_into().unwrap(),
                },
            },
            proof: MultiMessageAggregate::default(),
        }
    }

    /// A signed beacon block with an empty body and a zero signature, for
    /// tests that only care about `slot` and `parent_root`. Phase0-shaped
    /// since nothing under test here reads anything fork-specific, mirroring
    /// the `block` helper in `state_transition`'s beacon fork-choice tests.
    fn beacon_test_block(slot: u64, parent_root: H256) -> SignedBeaconBlock {
        use ethlambda_types::beacon::containers::phase0;

        SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body: phase0::BeaconBlockBody {
                    randao_reveal: Default::default(),
                    eth1_data: Default::default(),
                    graffiti: H256::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                },
            },
            signature: Default::default(),
        })
    }

    #[test]
    fn a_beacon_block_round_trips_through_the_store() {
        // A beacon directory, not the lean `test_store`: `block_entry` decodes
        // the header row through the store's own chain tag, so a beacon row
        // read from a lean-tagged store is the one thing that cannot work.
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let block = beacon_test_block(5, H256::from([1u8; 32]));
        let root = block.message_hash_tree_root();

        store
            .insert_signed_block(root, block.clone())
            .expect("insert beacon block");

        assert_eq!(store.block_entry(&root), Some((5, H256::from([1u8; 32]))));
        assert!(store.has_block(&root));
    }

    #[test]
    fn a_lean_block_still_records_its_attestation_votes() {
        // The lean arm's post-commit side effect must survive the split: a
        // beacon block has no lean attestations, so the decision has to be
        // made per arm rather than unconditionally.
        let mut store = Store::test_store();
        let data = make_att_data_for_target(8, root(8));
        let signed = signed_block_with_attestations(
            1,
            H256::ZERO,
            vec![AggregatedAttestation {
                aggregation_bits: make_proof_for_validators(&[1, 3]).participants,
                data: data.clone(),
            }],
        );
        let block_root = signed.message.hash_tree_root();

        store
            .insert_signed_block(block_root, SignedBeaconBlock::Lean(signed))
            .expect("insert lean block");

        let votes = store.extract_latest_known_attestations();
        assert_eq!(votes[&1], data);
        assert_eq!(votes[&3], data);
    }

    #[test]
    fn an_unknown_root_has_no_block() {
        let store = Store::test_store();
        assert!(!store.has_block(&H256::from([9u8; 32])));
        assert_eq!(store.block_entry(&H256::from([9u8; 32])), None);
    }

    /// A beacon store anchored at the zero root, for the tests that only need
    /// the chain tag rather than a real anchor block.
    fn beacon_test_store(backend: Arc<dyn StorageBackend>) -> Store {
        Store::init_beacon(
            backend,
            0,
            Config::mainnet(),
            H256::ZERO,
            Checkpoint::default(),
            0,
        )
    }

    /// The validator custody count only ever rises: a lower requirement
    /// leaves the recorded one in place and is answered with it.
    #[test]
    fn the_validator_custody_count_never_decreases() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        assert_eq!(store.validator_custody_count(), None);

        assert_eq!(store.raise_validator_custody_count(8), 8);
        assert_eq!(store.validator_custody_count(), Some(8));

        assert_eq!(store.raise_validator_custody_count(32), 32);
        assert_eq!(store.raise_validator_custody_count(16), 32);
        assert_eq!(store.raise_validator_custody_count(8), 32);
        assert_eq!(store.validator_custody_count(), Some(32));
    }

    /// The count and the custody record are on disk, not in this `Store`: a
    /// second `Store` over the same backend, which is what a restart opens,
    /// reads them back.
    #[test]
    fn the_custody_rows_survive_a_reopen() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = beacon_test_store(Arc::clone(&backend));
        assert_eq!(store.custody_record(), None);

        store.raise_validator_custody_count(64);
        let record = CustodyRecord {
            group_count: 64,
            since_slot: 1_234,
        };
        store.set_custody_record(record);

        let reopened = beacon_test_store(backend);
        assert_eq!(reopened.validator_custody_count(), Some(64));
        assert_eq!(reopened.custody_record(), Some(record));
    }

    /// The served ENR is in the backend, not in this `Store`: a second
    /// `Store` over the same in-memory backend reads back the bytes the first
    /// saved, and a later save replaces them. The RocksDB test below checks
    /// the bytes against a directory opened again from disk.
    #[test]
    fn the_served_enr_survives_a_reopen() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = beacon_test_store(Arc::clone(&backend));
        assert_eq!(store.local_enr().expect("reads"), None);

        store.set_local_enr(b"first record").expect("writes");
        store.set_local_enr(b"the record after it").expect("writes");

        let reopened = beacon_test_store(backend);
        assert_eq!(
            reopened.local_enr().expect("reads"),
            Some(b"the record after it".to_vec())
        );
    }

    /// The `MetaData` sequence number reads as nothing recorded until one is
    /// written, then as the last one written, from a second `Store` over the
    /// same backend too. A row that does not decode is an error, not a panic.
    #[test]
    fn the_metadata_seq_number_survives_a_reopen() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = beacon_test_store(Arc::clone(&backend));
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), None);

        store.raise_p2p_metadata_seq_number(7).expect("writes");
        store.raise_p2p_metadata_seq_number(8).expect("writes");

        let reopened = beacon_test_store(Arc::clone(&backend));
        assert_eq!(reopened.p2p_metadata_seq_number().expect("reads"), Some(8));

        write_metadata_seq_number_row(&backend, vec![1, 2, 3]);
        assert!(matches!(
            reopened.p2p_metadata_seq_number(),
            Err(Error::CorruptMetadata(_))
        ));
    }

    /// Writes `bytes` as the `MetaData` sequence number row, as no `Store`
    /// method would.
    fn write_metadata_seq_number_row(backend: &Arc<dyn StorageBackend>, bytes: Vec<u8>) {
        let mut batch = backend.begin_write().expect("write batch");
        let entries = vec![(KEY_P2P_METADATA_SEQ_NUMBER.to_vec(), bytes)];
        batch.put_batch(Table::Metadata, entries).expect("put");
        batch.commit().expect("commit");
    }

    /// The `MetaData` sequence number row as it is stored, decoded or not.
    fn metadata_seq_number_row(backend: &Arc<dyn StorageBackend>) -> Option<Vec<u8>> {
        let view = backend.begin_read().expect("read view");
        view.get(Table::Metadata, KEY_P2P_METADATA_SEQ_NUMBER)
            .expect("reads")
    }

    /// The recorded `MetaData` sequence number only ever rises: a lower
    /// number, or the same one, leaves it as it is, at the top of the range
    /// too, so a restart never starts below a number already served.
    #[test]
    fn a_lower_metadata_seq_number_never_lowers_the_record() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));

        store.raise_p2p_metadata_seq_number(9).expect("writes");
        store
            .raise_p2p_metadata_seq_number(3)
            .expect("a lower number is no error");
        store
            .raise_p2p_metadata_seq_number(0)
            .expect("a lower number is no error");
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(9));
        store
            .raise_p2p_metadata_seq_number(9)
            .expect("the same number is no error");
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(9));

        store
            .raise_p2p_metadata_seq_number(u64::MAX)
            .expect("writes");
        store
            .raise_p2p_metadata_seq_number(u64::MAX)
            .expect("the top again is no error");
        store
            .raise_p2p_metadata_seq_number(10)
            .expect("a lower number is no error");
        assert_eq!(
            store.p2p_metadata_seq_number().expect("reads"),
            Some(u64::MAX)
        );
    }

    /// A row that does not decode is refused by the write as by the read, and
    /// kept byte for byte: writing over it would take whatever it held for
    /// nothing recorded, and a later start could serve a number below one
    /// peers hold.
    #[test]
    fn a_corrupt_metadata_seq_number_row_is_refused_and_kept() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = beacon_test_store(Arc::clone(&backend));
        let corrupt = vec![1, 2, 3];
        write_metadata_seq_number_row(&backend, corrupt.clone());

        assert!(matches!(
            store.p2p_metadata_seq_number(),
            Err(Error::CorruptMetadata("p2p_metadata_seq_number"))
        ));
        for seq_number in [0, 1, u64::MAX] {
            assert!(matches!(
                store.raise_p2p_metadata_seq_number(seq_number),
                Err(Error::CorruptMetadata("p2p_metadata_seq_number"))
            ));
            assert_eq!(metadata_seq_number_row(&backend), Some(corrupt.clone()));
        }
    }

    /// What a restart does: the `Store` and the database it held are closed,
    /// and the directory is opened again from disk and resumed, which reads
    /// back the ENR the last run saved.
    #[cfg(feature = "rocksdb")]
    #[test]
    fn the_served_enr_survives_a_rocksdb_reopen() {
        use crate::backend::RocksDBBackend;

        let dir = tempfile::tempdir().expect("a temporary directory");
        {
            let backend = RocksDBBackend::open(dir.path()).expect("the directory opens");
            let store = beacon_test_store(Arc::new(backend));
            store.set_local_enr(b"the served record").expect("writes");
            // Dropping the only `Store` joins its state writer, which holds
            // the only other reference to the database, so the open below
            // would fail on RocksDB's lock if anything still held it.
        }

        let backend = RocksDBBackend::open(dir.path()).expect("the directory opens again");
        let reopened = Store::from_db_state(Arc::new(backend))
            .expect("the directory resumes")
            .expect("the directory holds a chain");
        assert_eq!(
            reopened.local_enr().expect("reads"),
            Some(b"the served record".to_vec())
        );
    }

    #[test]
    fn a_beacon_block_reads_back_as_the_fork_it_was_written_as() {
        // `get_signed_block` dispatches on the store's own chain tag, so this
        // needs a real beacon store rather than the lean `test_store` helper:
        // on a lean store the tag would send a beacon-shaped body row through
        // the lean decode path.
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend);
        let block = beacon_test_block(5, H256::from([1u8; 32]));
        let root = block.message_hash_tree_root();

        store
            .insert_signed_block(root, block.clone())
            .expect("insert beacon block");

        // The body row carries a fork selector, so the reader recovers the
        // shape without the caller having to know which chain it opened.
        let read = store
            .get_signed_block(&root)
            .expect("get")
            .expect("present");
        assert_eq!(read.fork_name(), block.fork_name());
        assert_eq!(read.slot(), 5);
        assert_eq!(read.parent_root(), H256::from([1u8; 32]));
    }

    #[test]
    fn a_lean_block_still_reads_back_through_the_same_method() {
        let mut store = Store::test_store();
        let signed = signed_block_with_attestations(1, H256::ZERO, Vec::new());
        let root = signed.message.hash_tree_root();

        store
            .insert_signed_block(root, SignedBeaconBlock::Lean(signed.clone()))
            .expect("insert lean block");

        let read = store
            .get_signed_block(&root)
            .expect("get")
            .expect("present");
        match read {
            SignedBeaconBlock::Lean(lean) => assert_eq!(lean.message.slot, signed.message.slot),
            other => panic!("expected a lean block, got {}", other.fork_name()),
        }
    }

    #[test]
    fn block_slot_and_state_root_returns_a_lean_blocks_own_slot_and_state_root() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let anchor_root = store.head().expect("head root");

        let block = signed_block(1, anchor_root);
        let state_root = block.message.state_root;
        let block_root = block.message.hash_tree_root();
        store
            .insert_signed_block(block_root, SignedBeaconBlock::Lean(block))
            .expect("insert lean block");

        assert_eq!(
            store.block_slot_and_state_root(&block_root),
            Some((1, state_root))
        );
    }

    #[test]
    fn block_slot_and_state_root_returns_a_beacon_blocks_own_slot_and_state_root() {
        // Distinctive slot and state_root (not the zeroed defaults
        // `beacon_test_block` uses), so a decode that silently returned the
        // wrong field, or the wrong block, would not pass by coincidence.
        use ethlambda_types::beacon::containers::phase0;

        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let state_root = H256::from([7u8; 32]);
        let block = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot: 42,
                proposer_index: 0,
                parent_root: H256::from([1u8; 32]),
                state_root,
                body: phase0::BeaconBlockBody {
                    randao_reveal: Default::default(),
                    eth1_data: Default::default(),
                    graffiti: H256::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                },
            },
            signature: Default::default(),
        });
        let block_root = block.message_hash_tree_root();

        store
            .insert_signed_block(block_root, block)
            .expect("insert beacon block");

        assert_eq!(
            store.block_slot_and_state_root(&block_root),
            Some((42, state_root))
        );
    }

    #[test]
    fn block_slot_and_state_root_returns_none_for_an_absent_root() {
        let store = Store::test_store();
        assert_eq!(
            store.block_slot_and_state_root(&H256::from([9u8; 32])),
            None
        );
    }

    #[test]
    fn block_slot_and_state_root_agrees_with_block_entry_on_slot_for_a_lean_block() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let anchor_root = store.head().expect("head root");

        let block = signed_block(1, anchor_root);
        let block_root = block.message.hash_tree_root();
        store
            .insert_signed_block(block_root, SignedBeaconBlock::Lean(block))
            .expect("insert lean block");

        let (entry_slot, _) = store.block_entry(&block_root).expect("block entry");
        let (read_slot, _) = store
            .block_slot_and_state_root(&block_root)
            .expect("block slot and state root");
        // Both accessors read the same BlockHeaders row, so they must not
        // disagree about which block it is.
        assert_eq!(entry_slot, read_slot);
    }

    #[test]
    fn block_slot_and_state_root_agrees_with_block_entry_on_slot_for_a_beacon_block() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let block = beacon_test_block(5, H256::from([1u8; 32]));
        let block_root = block.message_hash_tree_root();
        store
            .insert_signed_block(block_root, block)
            .expect("insert beacon block");

        let (entry_slot, _) = store.block_entry(&block_root).expect("block entry");
        let (read_slot, _) = store
            .block_slot_and_state_root(&block_root)
            .expect("block slot and state root");
        assert_eq!(entry_slot, read_slot);
    }

    impl Store {
        /// Create a Store with an in-memory backend for tests.
        fn test_store() -> Self {
            let backend = Arc::new(InMemoryBackend::new());
            Self::from_parts(
                backend,
                Arc::new(Config::lean(0, DEFAULT_MILLISECONDS_PER_SLOT)),
                Chain::Lean,
                0,
            )
        }

        /// Create a Store with a shared in-memory backend for tests that need
        /// direct backend access.
        fn test_store_with_backend(backend: Arc<InMemoryBackend>) -> Self {
            Self::from_parts(
                backend,
                Arc::new(Config::lean(0, DEFAULT_MILLISECONDS_PER_SLOT)),
                Chain::Lean,
                0,
            )
        }
    }

    // ============ Chain / DB Version Tests ============

    #[test]
    fn a_fresh_lean_store_records_its_chain_and_db_version() {
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(7, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        assert_eq!(store.chain(), Chain::Lean);

        let view = backend.begin_read().expect("read view");
        let version = view
            .get(Table::Metadata, KEY_DB_VERSION)
            .expect("get")
            .expect("db version written at bootstrap");
        assert_eq!(
            u64::from_ssz_bytes(&version).expect("valid version"),
            DB_VERSION
        );
    }

    #[test]
    fn a_fresh_lean_store_records_the_preset_it_was_built_against() {
        let backend = Arc::new(InMemoryBackend::new());
        let _ = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(7, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        let view = backend.begin_read().expect("read view");
        let preset = view
            .get(Table::Metadata, KEY_PRESET)
            .expect("get")
            .expect("preset written at bootstrap");
        assert_eq!(
            preset.first().copied().and_then(Preset::from_selector),
            Some(Preset::active())
        );
    }

    #[test]
    fn from_db_state_refuses_a_directory_written_against_another_preset() {
        let backend = Arc::new(InMemoryBackend::new());
        let _ = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(7, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        // Rewrite only the preset byte, to whichever this build is not. Which
        // one that is depends on the feature this crate was compiled with, and
        // the check must hold either way round, so the value is derived rather
        // than written as a literal.
        let other = match Preset::active() {
            Preset::Mainnet => Preset::Minimal,
            Preset::Minimal => Preset::Mainnet,
        };
        let mut batch = backend.begin_write().expect("write batch");
        let entries = vec![(KEY_PRESET.to_vec(), vec![other.selector()])];
        batch
            .put_batch(Table::Metadata, entries)
            .expect("put preset");
        batch.commit().expect("commit");

        let Err(err) = Store::from_db_state(backend) else {
            panic!("a directory built against another preset must not be reused");
        };
        let Error::PresetMismatch { found, expected } = err else {
            panic!("expected a preset mismatch, got {err}");
        };
        assert_eq!(found, Some(other.name()));
        assert_eq!(expected, Preset::active().name());
    }

    #[test]
    fn from_db_state_refuses_a_directory_with_no_preset_recorded() {
        let backend = Arc::new(InMemoryBackend::new());
        let _ = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(7, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        // A directory from before the preset was recorded. It cannot be
        // assumed to be this build's: the whole point of the row is that
        // nothing else in the directory says which shapes it holds.
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .delete_batch(Table::Metadata, vec![KEY_PRESET.to_vec()])
            .expect("delete preset");
        batch.commit().expect("commit");

        let Err(err) = Store::from_db_state(backend) else {
            panic!("a directory with no preset recorded must not be reused");
        };
        assert!(matches!(err, Error::PresetMismatch { found: None, .. }));
    }

    #[test]
    fn a_fresh_lean_store_starts_its_clock_at_genesis() {
        const GENESIS_TIME: u64 = 1_770_407_233;
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(
            backend,
            State::from_genesis(GENESIS_TIME, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        // The row is an absolute Unix millisecond, so "not moved yet" is
        // genesis itself; both derived clocks read zero off it.
        assert_eq!(store.time_ms().expect("time"), GENESIS_TIME * 1_000);
        assert_eq!(store.ms_since_genesis(), 0);
        assert_eq!(store.intervals_since_genesis(), 0);
        assert_eq!(store.current_slot(), 0);
    }

    #[test]
    fn the_derived_clocks_agree_at_every_interval_boundary() {
        // One row, three readings. The interval grid is the finest, so it is
        // the one that can disagree with the slot: it must not.
        const GENESIS_TIME: u64 = 1_770_407_233;
        const MILLISECONDS_PER_SLOT: u64 = 4_000;
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend,
            State::from_genesis(GENESIS_TIME, vec![]),
            MILLISECONDS_PER_SLOT,
        );
        let genesis_ms = GENESIS_TIME * 1_000;
        let ms_per_interval = MILLISECONDS_PER_SLOT / INTERVALS_PER_SLOT;

        for intervals in 0..4 * INTERVALS_PER_SLOT {
            store
                .set_time_ms(genesis_ms + intervals * ms_per_interval)
                .expect("set time");
            assert_eq!(store.intervals_since_genesis(), intervals);
            assert_eq!(
                store.current_slot(),
                intervals / INTERVALS_PER_SLOT,
                "interval {intervals}"
            );
        }

        // And a reading between two boundaries names the interval it is inside,
        // which is the whole reason the row is finer than a second: four of
        // every five of these boundaries are not on a whole second.
        store
            .set_time_ms(genesis_ms + ms_per_interval + 1)
            .expect("set time");
        assert_eq!(store.intervals_since_genesis(), 1);
    }

    #[test]
    fn current_slot_follows_the_slot_duration_not_the_truncated_second() {
        // A cadence that is not a whole number of seconds: `Config::lean`
        // truncates `seconds_per_slot`, so dividing by that would put this
        // store a slot ahead of itself within a few slots. `current_slot`
        // divides by the millisecond duration instead.
        const GENESIS_TIME: u64 = 1_000;
        const MILLISECONDS_PER_SLOT: u64 = 6_500;
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend,
            State::from_genesis(GENESIS_TIME, vec![]),
            MILLISECONDS_PER_SLOT,
        );
        let genesis_ms = GENESIS_TIME * 1_000;

        for (elapsed_ms, expected_slot) in
            [(0, 0), (6_499, 0), (6_500, 1), (13_000, 2), (26_000, 4)]
        {
            store
                .set_time_ms(genesis_ms + elapsed_ms)
                .expect("set time");
            assert_eq!(
                store.current_slot(),
                expected_slot,
                "{elapsed_ms}ms after genesis at a {MILLISECONDS_PER_SLOT}ms cadence"
            );
        }
    }

    #[test]
    fn the_store_clock_never_reads_before_genesis() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend,
            State::from_genesis(1_770_407_233, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        // An externally supplied anchor time is the one way this row lands
        // below genesis; saturating is what keeps every derived clock at the
        // first slot of the chain rather than the last of a u64.
        store.set_time_ms(1).expect("set time");
        assert_eq!(store.ms_since_genesis(), 0);
        assert_eq!(store.intervals_since_genesis(), 0);
        assert_eq!(store.current_slot(), 0);
    }

    #[test]
    fn from_db_state_rejects_an_unversioned_database() {
        let backend = Arc::new(InMemoryBackend::new());
        let _ = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(7, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        // A pre-versioning database is exactly one with no version key, so
        // deleting it reproduces the format this build must refuse.
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .delete_batch(Table::Metadata, vec![KEY_DB_VERSION.to_vec()])
            .expect("delete db version");
        batch.commit().expect("commit");

        // Matched rather than `expect_err`: that would need `Store: Debug`, and
        // the store holds a `dyn StorageBackend` and buffers with no `Debug`.
        let Err(err) = Store::from_db_state(backend) else {
            panic!("an unversioned database must not be reused");
        };
        assert!(matches!(
            err,
            Error::DbVersionMismatch {
                found: 0,
                expected: DB_VERSION
            }
        ));
    }

    #[test]
    fn a_directory_written_by_the_previous_format_is_refused() {
        let backend = Arc::new(InMemoryBackend::new());

        // A directory from the format one version back: only `KEY_CONFIG` and
        // `KEY_DB_VERSION` need to be present to reach the check, since it
        // runs before the preset and chain reads.
        let mut batch = backend.begin_write().expect("write batch");
        let entries = vec![
            (KEY_CONFIG.to_vec(), Config::mainnet().to_ssz()),
            (KEY_DB_VERSION.to_vec(), (DB_VERSION - 1).to_ssz()),
        ];
        batch
            .put_batch(Table::Metadata, entries)
            .expect("put metadata");
        batch.commit().expect("commit");

        // Matched rather than `expect_err`: that would need `Store: Debug`, and
        // the store holds a `dyn StorageBackend` and buffers with no `Debug`.
        let Err(err) = Store::from_db_state(backend) else {
            panic!("a directory written by the previous format must not be reused");
        };
        assert!(
            matches!(
                err,
                Error::DbVersionMismatch { found, expected }
                if found == DB_VERSION - 1 && expected == DB_VERSION
            ),
            "got {err:?}"
        );
    }

    // ============ Block Signature Pruning Tests ============

    #[test]
    fn block_root_index_tracks_canonical_chain_across_reorgs() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let anchor_root = store.head().expect("head root");

        let block_1 = signed_block(1, anchor_root);
        let root_1 = block_1.message.hash_tree_root();
        store
            .insert_signed_block(root_1, SignedBeaconBlock::Lean(block_1))
            .expect("insert block 1");

        let block_3 = signed_block(3, root_1);
        let root_3 = block_3.message.hash_tree_root();
        store
            .insert_signed_block(root_3, SignedBeaconBlock::Lean(block_3))
            .expect("insert block 3");
        store
            .update_checkpoints(ForkCheckpoints::head_only(root_3))
            .expect("update head to block 3");

        assert_eq!(canonical_root(&store, 0), Some(anchor_root));
        assert_eq!(canonical_root(&store, 1), Some(root_1));
        assert_eq!(canonical_root(&store, 2), None);
        assert_eq!(canonical_root(&store, 3), Some(root_3));

        let side_block_2 = signed_block(2, anchor_root);
        let side_root_2 = side_block_2.message.hash_tree_root();
        store
            .insert_signed_block(side_root_2, SignedBeaconBlock::Lean(side_block_2))
            .expect("insert side block 2");

        let side_block_4 = signed_block(4, side_root_2);
        let side_root_4 = side_block_4.message.hash_tree_root();
        store
            .insert_signed_block(side_root_4, SignedBeaconBlock::Lean(side_block_4))
            .expect("insert side block 4");
        store
            .update_checkpoints(ForkCheckpoints::head_only(side_root_4))
            .expect("update head to side block 4");

        assert_eq!(canonical_root(&store, 0), Some(anchor_root));
        assert_eq!(canonical_root(&store, 1), None);
        assert_eq!(canonical_root(&store, 2), Some(side_root_2));
        assert_eq!(canonical_root(&store, 3), None);
        assert_eq!(canonical_root(&store, 4), Some(side_root_4));
    }

    /// The lean half of what a peer's by-root request is answered with: a
    /// block still waiting for its parent is left out, and an imported one
    /// stays in once finality pruned its live-chain row, by the canonical
    /// index.
    #[test]
    fn a_lean_by_root_answer_leaves_out_parked_blocks_and_keeps_pruned_ones() {
        let mut store = Store::from_anchor_state(
            Arc::new(InMemoryBackend::new()),
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let imported = signed_block(1, store.head().expect("head root"));
        let imported_root = imported.message.hash_tree_root();
        store
            .insert_signed_block(imported_root, SignedBeaconBlock::Lean(imported))
            .expect("insert");
        let parked = signed_block(5, H256::repeat_byte(0xee));
        let parked_root = parked.message.hash_tree_root();
        store
            .insert_pending_block(parked_root, SignedBeaconBlock::Lean(parked))
            .expect("park");
        let served = |store: &Store| -> Vec<H256> {
            store
                .blocks_of([parked_root, imported_root])
                .map(|block| block.expect("read").root)
                .collect()
        };
        assert_eq!(served(&store), [imported_root]);

        store
            .update_checkpoints(ForkCheckpoints::head_only(imported_root))
            .expect("move head");
        store.delete_live_chain_entries(&[(1, imported_root)]);
        assert_eq!(served(&store), [imported_root], "canonical, its row pruned");
    }

    #[test]
    fn from_db_state_preserves_block_root_index() {
        // No state is ever inserted for the block below, and none needs to
        // be: `from_db_state` only loads (see its doc); `repair_head` is a
        // separate, explicit step a resuming caller takes afterward (see
        // `main.rs`'s `fetch_initial_state`), so nothing here mutates the
        // head this test is checking the index survives around.
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(12345, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        let block = signed_block(1, store.head().expect("head root"));
        let block_root = block.message.hash_tree_root();
        store
            .insert_signed_block(block_root, SignedBeaconBlock::Lean(block.clone()))
            .expect("insert block");
        store
            .update_checkpoints(ForkCheckpoints::head_only(block_root))
            .expect("update head");

        let restored = Store::from_db_state(backend)
            .expect("restore store")
            .expect("store exists");
        let served: Vec<_> = restored
            .canonical_blocks(1, 1)
            .expect("plan the slot range")
            .map(|block| block.expect("read the block"))
            .collect();
        assert_eq!(served.len(), 1, "one block at slot 1");
        // The bytes served, not only the root the plan named: they decode as
        // the block inserted, and hash to its root.
        assert_eq!(served[0].root, block_root);
        assert_eq!(served[0].fork, ForkName::Lean);
        let decoded = SignedBlock::from_ssz_bytes(&served[0].ssz).expect("the stored bytes decode");
        assert_eq!(decoded.message.hash_tree_root(), block_root);
        assert_eq!(served[0].ssz, block.to_ssz());
    }

    /// A lean chain rooted at a real anchor, up to `head_slot`. Every block
    /// gets a real `insert_signed_block` (so it carries a `LiveChain` row,
    /// like production data would), and every state is a [`child_of`] the
    /// anchor, so the diff chain reconstructs against real, consistent
    /// `config`/`validators` rather than an unrelated fixture's.
    ///
    /// `stateless_from` marks the first slot whose state is never inserted
    /// (standing in for the writer never having gotten to it); every slot
    /// from there to `head_slot` is left stateless the same way. Returns the
    /// roots in slot order, `r0` (the anchor) included, and does not move
    /// `KEY_HEAD` itself: callers do that with `set_metadata`, the same way a
    /// crash would leave it pointing further than the writer had reached.
    fn lean_chain_with_stateless_tail(
        store: &mut Store,
        head_slot: u64,
        stateless_from: u64,
    ) -> Vec<H256> {
        let r0 = store.head().expect("head root");
        let anchor_state = store
            .get_state(&r0)
            .expect("get anchor state")
            .expect("anchor state exists")
            .expect_lean()
            .clone();

        let mut roots = vec![r0];
        let mut parent_root = r0;
        let mut hbh = Vec::new();
        for slot in 1..=head_slot {
            hbh.push(parent_root);
            let root = signed_block(slot, parent_root).message.hash_tree_root();
            store
                .insert_signed_block(
                    root,
                    SignedBeaconBlock::Lean(signed_block(slot, parent_root)),
                )
                .expect("insert block");
            if slot < stateless_from {
                let state = child_of(&anchor_state, slot, parent_root, hbh.clone());
                store
                    .insert_state(root, BeaconState::Lean(state))
                    .expect("insert state");
            }
            roots.push(root);
            parent_root = root;
        }
        roots
    }

    /// The regression this whole repair exists for, walking back more than
    /// one hop: three blocks in a row whose states the writer never got to
    /// (standing in for an unclean shutdown inside the writer's queue
    /// window) are rewound past. Each of their `LiveChain` rows -- fork
    /// choice's only record of them -- goes with the rewind, which is what
    /// makes it stick rather than have the very next fork-choice run walk
    /// right back to the stateless tip.
    #[test]
    fn repair_head_rewinds_three_hops_and_drops_them_from_fork_choice() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let roots = lean_chain_with_stateless_tail(&mut store, 4, 2);
        let (r1, r2, r3, r4) = (roots[1], roots[2], roots[3], roots[4]);
        store.set_metadata(KEY_HEAD, &r4);

        // Settle every write before resuming; r2, r3 and r4 never get one.
        drop(store);

        let mut resumed = Store::from_db_state(backend.clone())
            .expect("restore store")
            .expect("store exists");
        resumed.repair_head().expect("repair head");
        assert_eq!(
            resumed.head().expect("head"),
            r1,
            "rewound three hops to the newest ancestor with a persisted state"
        );

        let live_chain = resumed.get_live_chain().expect("get live chain");
        for hopped in [r2, r3, r4] {
            assert!(
                !live_chain.contains_key(&hopped),
                "a hopped block's LiveChain row must be gone"
            );
        }
        assert!(
            live_chain.contains_key(&r1),
            "the repaired head's own LiveChain row must survive"
        );

        // Persisted, not just an in-memory correction: a second Store over
        // the same backend reads back the repaired head.
        drop(resumed);
        let reread = Store::from_db_state(backend)
            .expect("restore store")
            .expect("store exists");
        assert_eq!(reread.head().expect("head"), r1);
    }

    /// The shutdown that leaves a head without its state leaves the last
    /// blocks of any other branch without theirs, and there the head says
    /// nothing. The leaf and what was built on it leave fork choice and the
    /// Beacon API's index, neither of the healthy branches is touched, and
    /// importing them again brings them back.
    #[test]
    fn repair_head_drops_stateless_branches_beside_a_healthy_head() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let chain: Vec<H256> = (0..4).map(beacon_chain_root).collect();
        insert_beacon_chain(&mut store, 0..=3, H256::ZERO);
        store.set_metadata(KEY_HEAD, &chain[3]);
        store.set_metadata(
            KEY_LATEST_FINALIZED,
            &Checkpoint {
                root: chain[0],
                slot: 0,
            },
        );
        // A second healthy branch, and a branch cut short: its first block is
        // on the chain at slot 1, neither it nor its child has a state.
        let sibling = H256::repeat_byte(0x51);
        store
            .insert_signed_block(sibling, beacon_test_block(2, chain[1]))
            .expect("insert");
        store
            .insert_state(sibling, beacon_test_state_with_parent(2, chain[1]))
            .expect("insert");
        let cut = [H256::repeat_byte(0xc1), H256::repeat_byte(0xc2)];
        let cut_blocks = [
            (cut[0], beacon_test_block(2, chain[1])),
            (cut[1], beacon_test_block(3, cut[0])),
        ];
        for (root, block) in &cut_blocks {
            store
                .insert_signed_block(*root, block.clone())
                .expect("insert");
        }
        drop(store);

        let mut resumed = beacon_test_store_resumed(&backend);
        assert!(resumed.has_admitted_block(&cut[0]).unwrap(), "the premise");
        resumed.repair_head().expect("repair");

        assert_eq!(resumed.head().expect("head"), chain[3], "the head stays");
        let live = resumed.get_live_chain().expect("live chain");
        assert_eq!(
            live.keys().copied().collect::<HashSet<_>>(),
            chain.iter().copied().chain([sibling]).collect()
        );
        for root in cut {
            assert!(resumed.has_block(&root), "the block itself is kept");
            assert!(!resumed.has_admitted_block(&root).unwrap());
            assert_eq!(resumed.api_indexed_block_summary(&root).unwrap(), None);
            assert!(!resumed.is_evicted_block(&root).unwrap(), "not refused");
        }
        assert_eq!(resumed.api_block_roots_at_slot(3).unwrap(), [chain[3]]);
        assert_eq!(
            resumed.api_block_children(&chain[1]).unwrap().len(),
            2,
            "the two healthy children"
        );
        assert!(resumed.api_block_children(&cut[0]).unwrap().is_empty());
        for root in chain.iter().chain([&sibling]) {
            assert!(resumed.has_admitted_block(root).unwrap());
        }

        for (root, block) in cut_blocks {
            let state = beacon_test_state_with_parent(block.slot(), block.parent_root());
            resumed.insert_signed_block(root, block).expect("insert");
            resumed.insert_state(root, state).expect("insert");
        }
        drop(resumed);
        let mut again = beacon_test_store_resumed(&backend);
        again.repair_head().expect("nothing to repair");
        assert_eq!(again.get_live_chain().expect("live chain").len(), 7);
        assert!(again.has_admitted_block(&cut[1]).unwrap());
    }

    /// Rewinding the head takes the rows that vouched for the blocks it hops
    /// over with it, on beacon the Beacon API's too, and the canonical index
    /// follows.
    #[test]
    fn repair_head_unindexes_the_blocks_it_hops_over() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let tip = insert_beacon_chain(&mut store, 0..=1, H256::ZERO);
        store.set_metadata(KEY_HEAD, &beacon_chain_root(0));
        let hopped = [beacon_chain_root(2), beacon_chain_root(3)];
        for (slot, root, parent) in [(2, hopped[0], tip), (3, hopped[1], hopped[0])] {
            store
                .insert_signed_block(root, beacon_test_block(slot, parent))
                .expect("insert");
        }
        store
            .update_checkpoints(ForkCheckpoints::head_only(hopped[1]))
            .expect("move head");
        store.set_metadata(
            KEY_LATEST_FINALIZED,
            &Checkpoint {
                root: beacon_chain_root(0),
                slot: 0,
            },
        );
        drop(store);

        let mut resumed = beacon_test_store_resumed(&backend);
        resumed.repair_head().expect("repair");

        assert_eq!(resumed.head().expect("head"), tip);
        assert_eq!(canonical_root(&resumed, 1), Some(tip));
        for (slot, root) in [(2, hopped[0]), (3, hopped[1])] {
            assert_eq!(canonical_root(&resumed, slot), None);
            assert!(!resumed.has_admitted_block(&root).unwrap());
            assert!(resumed.api_block_roots_at_slot(slot).unwrap().is_empty());
        }
    }

    /// A stateless block under one with a state is not what a cut-short
    /// writer leaves, and removing it would take the blocks built on it, the
    /// head among them, out for good: they read as imported, so nothing would
    /// import them again.
    #[test]
    fn repair_head_keeps_a_stateless_block_that_leads_to_a_state() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let tip = insert_beacon_chain(&mut store, 0..=3, H256::ZERO);
        store.set_metadata(KEY_HEAD, &tip);
        store.set_metadata(
            KEY_LATEST_FINALIZED,
            &Checkpoint {
                root: beacon_chain_root(0),
                slot: 0,
            },
        );
        drop(store);
        let gap = encode_slot_root_key(2, &beacon_chain_root(2));
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .delete_batch(Table::StateDiffs, vec![gap])
            .expect("delete");
        batch.commit().expect("commit");

        let mut resumed = beacon_test_store_resumed(&backend);
        assert!(!resumed.has_state(&beacon_chain_root(2)).unwrap());
        resumed.repair_head().expect("repair");
        assert_eq!(resumed.head().expect("head"), tip);
        assert_eq!(resumed.get_live_chain().expect("live chain").len(), 4);
    }

    /// `backend`'s directory as a restart opens it.
    fn beacon_test_store_resumed(backend: &Arc<dyn StorageBackend>) -> Store {
        Store::from_db_state(Arc::clone(backend))
            .expect("restore store")
            .expect("store exists")
    }

    /// The walk's own bound: exactly `STATE_WRITE_QUEUE_CAPACITY + 1` missing
    /// states behind the head is still within what the writer's queue can
    /// explain, and repairs cleanly.
    #[test]
    fn repair_head_accepts_a_rewind_exactly_at_the_writer_queue_bound() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        // r1 has a state; r2, r3 and r4 (three hops) do not.
        let roots = lean_chain_with_stateless_tail(&mut store, 4, 2);
        let (r1, r4) = (roots[1], roots[4]);
        store.set_metadata(KEY_HEAD, &r4);

        drop(store);
        let mut resumed = Store::from_db_state(backend)
            .expect("restore store")
            .expect("store exists");
        resumed
            .repair_head()
            .expect("three hops is within the bound");
        assert_eq!(resumed.head().expect("head"), r1);
    }

    /// One hop past that bound is no longer explained by the writer's queue,
    /// and is reported rather than walked past.
    #[test]
    fn repair_head_rejects_a_rewind_one_hop_past_the_writer_queue_bound() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        // r1 has a state; r2 through r5 (four hops) do not.
        let roots = lean_chain_with_stateless_tail(&mut store, 5, 2);
        let r5 = roots[5];
        store.set_metadata(KEY_HEAD, &r5);

        drop(store);
        let mut resumed = Store::from_db_state(backend)
            .expect("restore store")
            .expect("store exists");
        let err = resumed
            .repair_head()
            .expect_err("four missing states is past the bound");
        assert!(
            matches!(err, Error::HeadRepairExceededWindow { hops: 4, .. }),
            "unexpected error: {err:?}"
        );
    }

    /// A broken parent chain reached partway through the walk is corruption,
    /// not this race: the race requires the head's own block, and every
    /// block it walks through, to already be on disk, only their states
    /// missing.
    #[test]
    fn repair_head_reports_a_broken_parent_chain_mid_walk() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        // r1 has a block on record and no state, but its own parent root
        // names nothing this directory ever held.
        let ghost = H256::repeat_byte(0xee);
        let r1 = signed_block(1, ghost).message.hash_tree_root();
        store
            .insert_signed_block(r1, SignedBeaconBlock::Lean(signed_block(1, ghost)))
            .expect("insert block");
        store.set_metadata(KEY_HEAD, &r1);

        drop(store);
        let mut resumed = Store::from_db_state(backend)
            .expect("restore store")
            .expect("store exists");
        let err = resumed
            .repair_head()
            .expect_err("a broken parent chain is corruption");
        assert!(
            matches!(err, Error::UnexpectedMissingBlockHeader(root) if root == ghost),
            "unexpected error: {err:?}"
        );
    }

    /// `anchor_slot` and finalized's slot are both zero on a freshly
    /// bootstrapped store (`init_store` seeds finalized at the anchor
    /// itself), so a walk that bottoms out there hits the tie between the
    /// two bounds. It must resolve to `AnchorStateLost`, which names the
    /// checkpoint and a remedy, not `UnexpectedMissingState`, which names
    /// neither.
    #[test]
    fn repair_head_resolves_the_anchor_finalized_tie_to_anchor_state_lost() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        assert_eq!(
            store.latest_finalized().expect("finalized").slot,
            0,
            "the tie this test needs: nothing has finalized past the anchor yet"
        );

        // A block on record at slot 0 itself, with no state and a parent
        // this directory never held: not a descendant of the real anchor,
        // just something at the same slot the walk's bound checks compare
        // against.
        let unknown_parent = H256::repeat_byte(0xcc);
        let stale = signed_block(0, unknown_parent);
        let r_stale = stale.message.hash_tree_root();
        store
            .insert_signed_block(r_stale, SignedBeaconBlock::Lean(stale))
            .expect("insert block");
        store.set_metadata(KEY_HEAD, &r_stale);

        drop(store);
        let mut resumed = Store::from_db_state(backend)
            .expect("restore store")
            .expect("store exists");
        let err = resumed
            .repair_head()
            .expect_err("nothing to rewind to below the tie");
        assert!(
            matches!(err, Error::AnchorStateLost { .. }),
            "unexpected error: {err:?}"
        );
    }

    /// Every row of `backend`, table by table.
    fn all_rows(backend: &dyn StorageBackend) -> Vec<(Table, crate::api::Entry)> {
        let view = backend.begin_read().expect("read view");
        crate::api::ALL_TABLES
            .into_iter()
            .flat_map(|table| {
                let rows = view.prefix_iterator(table, &[]).expect("iterator");
                rows.map(move |row| (table, row.expect("row")))
            })
            .collect()
    }

    /// The anchor's one batch holds what the separate writers put down for the
    /// same block and state, row for row, so everything that reads a directory
    /// reads an anchored one the same way. That stays true over a directory
    /// that already held the state as a diff: the diff goes, or the anchor
    /// would not be the snapshot its descendants are diffed against.
    #[test]
    fn an_anchor_batch_writes_the_rows_the_separate_writers_do() {
        let config = gloas_config_from(0);
        let block = gloas_test_block(70, H256::repeat_byte(0xbb));
        let root = block.message_hash_tree_root();
        // Past its block, so that the two slots cannot be mixed up.
        let mut state = beacon_test_state_with_parent(70, H256::repeat_byte(0xbb));
        state.latest_block_header_mut().state_root = H256::repeat_byte(0xcc);
        *state.slot_mut() = 96;
        *state.genesis_time_mut() = 1_000;
        let checkpoint = BeaconCheckpoint { epoch: 3, root };
        let time_ms = 2_152_000;

        let separate = Arc::new(InMemoryBackend::new());
        let mut store = Store::init_beacon(
            separate.clone(),
            1_000,
            config.clone(),
            root,
            Store::beacon_checkpoint_as_stored(checkpoint),
            96,
        );
        store.set_time_ms(time_ms).expect("set time");
        store.set_beacon_unrealized_checkpoints(Some(checkpoint), Some(checkpoint));
        store
            .insert_signed_block(root, block.clone())
            .expect("insert block");
        store.index_beacon_anchor(root).expect("index anchor");
        store
            .insert_state(root, state.clone())
            .expect("insert state");
        store.set_unrealized_justification(root, 70, checkpoint);
        store.set_gloas_block_timeliness(root, [true, true]);
        // Joins the state writer, so the state's rows are down too.
        drop(store);

        let backend = Arc::new(InMemoryBackend::new());
        let mut batch = backend.begin_write().expect("write batch");
        let stale_diff = vec![(encode_slot_root_key(70, &root), vec![0xff])];
        batch
            .put_batch(Table::StateDiffs, stale_diff)
            .expect("put stale diff");
        batch.commit().expect("commit");
        let anchor = BeaconAnchor {
            root,
            block,
            state: state.clone(),
            checkpoint,
            time_ms,
            gloas_timeliness: Some([true, true]),
        };
        let store = Store::init_beacon_anchor(backend.clone(), config, anchor)
            .expect("the backend takes the batch");

        assert_eq!(all_rows(backend.as_ref()), all_rows(separate.as_ref()));

        // In memory it holds what a store built by the separate writers does.
        assert_eq!(store.time_ms().expect("time"), time_ms);
        assert_eq!(store.beacon_head(), Some((70, root)));
        assert_eq!(store.anchor_slot(), 96);
        assert_eq!(store.unrealized_justification(&root), Some(checkpoint));
        assert_eq!(store.block_timeliness(&root), Some([true, true]));
        let cached = store.cached_state(CacheKey::BlockState(root));
        assert_eq!(cached.as_deref(), Some(&state));
    }

    /// `repair_head` works the same way on a beacon directory with a real
    /// chain behind it, not just at `init_beacon`'s bare bootstrap (see
    /// `from_db_state_loads_a_beacon_directory_as_beacon` for that case).
    #[test]
    fn repair_head_rewinds_a_beacon_head_past_bootstrap() {
        let backend = Arc::new(InMemoryBackend::new());
        let anchor_root = H256::repeat_byte(0xaa);
        // Never given its own block, which is what makes the anchor state a
        // snapshot rather than a diff (see `is_anchor`): a real checkpoint
        // sync anchor's parent is exactly as unknown to this directory.
        let unknown_parent = H256::repeat_byte(0xbb);
        let mut store = Store::init_beacon(
            backend.clone(),
            0,
            Config::mainnet(),
            anchor_root,
            Checkpoint {
                root: anchor_root,
                slot: 0,
            },
            0,
        );
        store
            .insert_signed_block(anchor_root, beacon_test_block(0, unknown_parent))
            .expect("insert anchor block");
        store
            .insert_state(
                anchor_root,
                beacon_test_state_with_parent(0, unknown_parent),
            )
            .expect("insert anchor state");

        // r1: a real, committed state.
        let block1 = beacon_test_block(1, anchor_root);
        let r1 = block1.message_hash_tree_root();
        store.insert_signed_block(r1, block1).expect("insert block");
        store
            .insert_state(r1, beacon_test_state_with_parent(1, anchor_root))
            .expect("insert state");

        // r2: a block on record, but the writer never got to its state.
        let block2 = beacon_test_block(2, r1);
        let r2 = block2.message_hash_tree_root();
        store.insert_signed_block(r2, block2).expect("insert block");
        store.set_metadata(KEY_HEAD, &r2);

        drop(store);
        let mut resumed = Store::from_db_state(backend)
            .expect("restore store")
            .expect("store exists");
        resumed.repair_head().expect("repair head");
        assert_eq!(resumed.head().expect("head"), r1);
    }

    /// The anchor's `BlockRoots` row is keyed by its block's slot. A checkpoint
    /// state at an epoch's first slot sits above its latest block whenever
    /// that slot was empty, and the state's slot would index the anchor at a
    /// slot it was not proposed in.
    #[test]
    fn index_beacon_anchor_keys_the_row_by_the_blocks_slot() {
        let anchor_root = H256::repeat_byte(0xaa);
        let (block_slot, state_slot) = (30, 32);
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            Config::mainnet(),
            anchor_root,
            Checkpoint {
                root: anchor_root,
                slot: state_slot,
            },
            state_slot,
        );
        let anchor_block = beacon_test_block(block_slot, H256::repeat_byte(0xbb));
        store
            .insert_signed_block(anchor_root, anchor_block)
            .expect("insert anchor block");
        assert_eq!(
            store.canonical_root_at_slot(block_slot).expect("read"),
            None,
            "inserting a block does not index it"
        );

        store
            .index_beacon_anchor(anchor_root)
            .expect("index anchor");

        assert_eq!(
            store.canonical_root_at_slot(block_slot).expect("read"),
            Some(anchor_root)
        );
        assert_eq!(
            store.canonical_root_at_slot(state_slot).expect("read"),
            None
        );
    }

    /// The earliest canonical block is the indexed anchor block, below a
    /// checkpoint state whose slot was empty, and a resumed store reads the
    /// same slot back; an index with no row yet has none.
    #[test]
    fn the_earliest_canonical_block_is_the_anchor_block_and_survives_a_resume() {
        let backend = Arc::new(InMemoryBackend::new());
        let anchor_root = H256::repeat_byte(0xaa);
        let (block_slot, state_slot) = (60, 64);
        let mut store = Store::init_beacon(
            backend.clone(),
            0,
            Config::mainnet(),
            anchor_root,
            Checkpoint {
                root: anchor_root,
                slot: state_slot,
            },
            state_slot,
        );
        assert_eq!(store.earliest_canonical_block_slot().expect("read"), None);

        store
            .insert_signed_block(anchor_root, beacon_test_block(block_slot, H256::ZERO))
            .expect("insert anchor block");
        store
            .index_beacon_anchor(anchor_root)
            .expect("index anchor");
        assert_eq!(
            store.earliest_canonical_block_slot().expect("read"),
            Some(block_slot)
        );

        let resumed = Store::from_db_state(backend).unwrap().unwrap();
        assert_eq!(resumed.anchor_slot(), state_slot);
        assert_eq!(
            resumed.earliest_canonical_block_slot().expect("read"),
            Some(block_slot)
        );
    }

    /// The common case: nothing for `repair_head` to do when the recorded
    /// head already has a persisted state. Same head back, and the slot-1
    /// `BlockRoots` entry survives untouched, which is what proves no rewind
    /// through `update_checkpoints` ran to produce that answer.
    #[test]
    fn repair_head_leaves_an_already_settled_head_alone() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let roots = lean_chain_with_stateless_tail(&mut store, 1, 2);
        let r1 = roots[1];
        store
            .update_checkpoints(ForkCheckpoints::head_only(r1))
            .expect("update head");

        drop(store);

        let mut resumed = Store::from_db_state(backend)
            .expect("restore store")
            .expect("store exists");
        resumed.repair_head().expect("repair head");
        assert_eq!(
            resumed.head().expect("head"),
            r1,
            "a head whose state is already settled is left exactly where it was"
        );
        assert_eq!(
            canonical_root(&resumed, 1),
            Some(r1),
            "no rewind ran: the slot-1 canonical entry update_checkpoints would \
             otherwise have touched is untouched"
        );
    }

    #[test]
    fn insert_signed_block_records_block_attestation_votes() {
        let mut store = Store::test_store();
        let data = make_att_data_for_target(8, root(8));
        let block = signed_block_with_attestations(
            1,
            H256::ZERO,
            vec![AggregatedAttestation {
                aggregation_bits: make_proof_for_validators(&[1, 3]).participants,
                data: data.clone(),
            }],
        );
        let block_root = block.message.hash_tree_root();

        store
            .insert_signed_block(block_root, SignedBeaconBlock::Lean(block))
            .expect("insert signed block");

        let votes = store.extract_latest_known_attestations();
        assert_eq!(votes[&1], data);
        assert_eq!(votes[&3], data);
    }

    /// Build a chain of `count` blocks on top of the anchor, block `i`
    /// carrying one attestation from validator `i` for target slot `i + 1`.
    /// Returns the roots and datas, oldest first.
    fn chain_of_attesting_blocks(
        store: &mut Store,
        count: u64,
    ) -> (Vec<H256>, Vec<AttestationData>) {
        let mut parent = store.head().expect("head root");
        let mut roots = Vec::new();
        let mut datas = Vec::new();
        for i in 0..count {
            let slot = i + 1;
            let data = make_att_data_for_target(slot, root(slot));
            let block = signed_block_with_attestations(
                slot,
                parent,
                vec![AggregatedAttestation {
                    aggregation_bits: make_proof_for_validator(i as usize).participants,
                    data: data.clone(),
                }],
            );
            let block_root = block.message.hash_tree_root();
            store
                .insert_signed_block(block_root, SignedBeaconBlock::Lean(block))
                .expect("insert block");
            parent = block_root;
            roots.push(block_root);
            datas.push(data);
        }
        (roots, datas)
    }

    fn anchored_store() -> Store {
        let backend = Arc::new(InMemoryBackend::new());
        Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        )
    }

    /// The window is exactly the head block plus the `blocks - 1` blocks it
    /// descends from; anything older is outside it and reads as not carried.
    #[test]
    fn head_vote_window_covers_the_head_and_its_recent_ancestors() {
        let mut store = anchored_store();
        let (roots, datas) = chain_of_attesting_blocks(&mut store, 4);
        let head = *roots.last().expect("four blocks");

        let window = store.extract_head_vote_window(head, 3);

        assert_eq!(
            window.roots,
            HashSet::from([roots[3], roots[2], roots[1]]),
            "the head and the two blocks it descends from are in play"
        );
        assert!(
            !window.roots.contains(&roots[0]),
            "the fourth block back is behind the window, so an entry naming it \
             as head scores nothing"
        );

        assert_eq!(window.votes.len(), 3, "three blocks, one validator each");
        assert_eq!(window.votes[&3], datas[3], "the head block");
        assert_eq!(window.votes[&2], datas[2]);
        assert_eq!(window.votes[&1], datas[1]);
        assert!(
            !window.votes.contains_key(&0),
            "a vote carried only behind the window is not part of the baseline"
        );
    }

    /// The regression this window exists for. `insert_signed_block` runs for
    /// every valid block, so a sibling this node never adopts would enter a
    /// running on-chain map and suppress packing on the branch it kept. The
    /// window is anchored at a head, so it cannot see the sibling at all.
    #[test]
    fn head_vote_window_ignores_a_block_on_an_abandoned_branch() {
        let mut store = anchored_store();
        let anchor = store.head().expect("head root");

        // The branch we keep: validator 0's slot-1 vote.
        let kept_data = make_att_data_for_target(1, root(1));
        let kept = signed_block_with_attestations(
            1,
            anchor,
            vec![AggregatedAttestation {
                aggregation_bits: make_proof_for_validator(0).participants,
                data: kept_data.clone(),
            }],
        );
        let kept_root = kept.message.hash_tree_root();
        store
            .insert_signed_block(kept_root, SignedBeaconBlock::Lean(kept))
            .expect("insert kept block");

        // A sibling off the same anchor, carrying a LATER vote from the same
        // validator. A running per-validator map would let this win.
        let orphan_data = make_att_data_for_target(2, root(2));
        let orphan = signed_block_with_attestations(
            2,
            anchor,
            vec![AggregatedAttestation {
                aggregation_bits: make_proof_for_validator(0).participants,
                data: orphan_data.clone(),
            }],
        );
        let orphan_root = orphan.message.hash_tree_root();
        store
            .insert_signed_block(orphan_root, SignedBeaconBlock::Lean(orphan))
            .expect("insert orphan block");

        let window = store.extract_head_vote_window(kept_root, 3);

        assert_eq!(
            window.votes[&0], kept_data,
            "the baseline must name what the branch we build on carries"
        );
        assert!(
            !window.votes.values().any(|vote| *vote == orphan_data),
            "a branch we abandoned must not suppress packing on the branch we \
             kept"
        );
        assert!(
            !window.roots.contains(&orphan_root),
            "nor may it put its own block in play as a head worth voting for"
        );
    }

    /// Within the window the latest-message rule still decides, so a validator
    /// that voted in two of the last three blocks reads as carrying the newer
    /// vote whichever order the walk visits them in.
    #[test]
    fn head_vote_window_keeps_the_latest_vote_per_validator() {
        let mut store = anchored_store();
        let anchor = store.head().expect("head root");

        let older = make_att_data_for_target(1, root(1));
        let first = signed_block_with_attestations(
            1,
            anchor,
            vec![AggregatedAttestation {
                aggregation_bits: make_proof_for_validator(0).participants,
                data: older.clone(),
            }],
        );
        let first_root = first.message.hash_tree_root();
        store
            .insert_signed_block(first_root, SignedBeaconBlock::Lean(first))
            .expect("insert first block");

        let newer = make_att_data_for_target(2, root(2));
        let second = signed_block_with_attestations(
            2,
            first_root,
            vec![AggregatedAttestation {
                aggregation_bits: make_proof_for_validator(0).participants,
                data: newer.clone(),
            }],
        );
        let second_root = second.message.hash_tree_root();
        store
            .insert_signed_block(second_root, SignedBeaconBlock::Lean(second))
            .expect("insert second block");

        assert_eq!(
            store.extract_head_vote_window(second_root, 3).votes[&0],
            newer
        );
    }

    /// The pool and `known_votes` are written in lockstep, so a candidate body
    /// built from the pool can never carry a vote newer than `known_votes`.
    /// The window baseline must NOT move with them, or head-vote scoring
    /// reports zero for every candidate and the whole axis is dead.
    ///
    /// This is the regression guard for exactly that: scoring a body's
    /// head-vote value against `known_votes` looks reasonable and silently
    /// always returns nothing.
    #[test]
    fn head_vote_window_does_not_move_with_the_aggregated_payload_pool() {
        let mut store = anchored_store();
        let head = store.head().expect("head root");
        let data = make_att_data_for_target(8, root(8));

        store.insert_new_aggregated_payload(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validator(0),
        );
        store.promote_new_aggregated_payloads();

        assert_eq!(
            store.extract_latest_known_attestations()[&0],
            data,
            "the pool write must reach the fork-choice map"
        );
        assert!(
            store.extract_head_vote_window(head, 3).votes.is_empty(),
            "no block on this branch has carried this vote"
        );
    }

    /// A pooled vote strictly newer than what the window carries must read as
    /// new against it. This is the property the whole axis turns on: if it
    /// fails, candidates score zero again.
    #[test]
    fn a_pooled_vote_newer_than_the_window_supersedes_the_baseline() {
        let mut store = anchored_store();
        let anchor = store.head().expect("head root");
        let carried = make_att_data_for_target(8, root(8));
        let block = signed_block_with_attestations(
            8,
            anchor,
            vec![AggregatedAttestation {
                aggregation_bits: make_proof_for_validator(0).participants,
                data: carried.clone(),
            }],
        );
        let head = block.message.hash_tree_root();
        store
            .insert_signed_block(head, SignedBeaconBlock::Lean(block))
            .expect("insert signed block");

        // A later attestation from the same validator, still only in the pool.
        let fresher = make_att_data_for_target(9, root(9));
        store.insert_new_aggregated_payload(
            HashedAttestationData::new(fresher.clone()),
            make_proof_for_validator(0),
        );
        store.promote_new_aggregated_payloads();

        let window = store.extract_head_vote_window(head, 3);
        assert_eq!(
            window.votes[&0], carried,
            "the pool must not advance the branch-relative baseline"
        );
        assert!(
            fresher.supersedes(&window.votes[&0]),
            "the pooled vote must read as new against what the branch carries"
        );
        assert!(
            !fresher.supersedes(&store.extract_latest_known_attestations()[&0]),
            "and must read as NOT new against known_votes, which is the bug \
             this baseline exists to avoid"
        );
    }

    #[test]
    fn prune_old_block_proofs_within_retention() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::test_store_with_backend(backend.clone());

        // Blocks at slots 0..12, each with header + body + proof.
        for i in 0..13u64 {
            insert_header(backend.as_ref(), root(i), i, H256::ZERO);
        }

        // Healthy finality: non-finalized gap (5) < BLOCK_PROOF_PRUNING_RANGE.
        // tip = range + 10, finalized = range + 5, so cutoff = tip - range = 10.
        let tip_slot = BLOCK_PROOF_PRUNING_RANGE + 10;
        let finalized_slot = BLOCK_PROOF_PRUNING_RANGE + 5;
        let pruned_below_slot = store
            .prune_old_block_proofs(finalized_slot, tip_slot)
            .expect("prune");

        // cutoff = 10: slots 0..9 pruned, slots 10..12 kept (within the window).
        assert_eq!(pruned_below_slot, 10);
        assert_eq!(count_entries(backend.as_ref(), Table::BlockProof), 3);

        // Oldest proofs are gone, but headers, bodies, and roots stay queryable.
        for i in 0..10u64 {
            assert!(!has_block_proof(backend.as_ref(), i, &root(i)));
        }
        for i in 10..13u64 {
            assert!(has_block_proof(backend.as_ref(), i, &root(i)));
        }

        // Headers and bodies are always retained for the whole history.
        assert_eq!(count_entries(backend.as_ref(), Table::BlockHeaders), 13);
        assert_eq!(count_entries(backend.as_ref(), Table::BlockBodies), 13);
        assert_eq!(count_entries(backend.as_ref(), Table::BlockRoots), 13);
    }

    #[test]
    fn prune_block_proofs_noop_when_non_finalized_range_exceeds_window() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::test_store_with_backend(backend.clone());

        for i in 0..10u64 {
            insert_header(backend.as_ref(), root(i), i, H256::ZERO);
        }

        // Deep non-finality: gap (tip - finalized) > BLOCK_PROOF_PRUNING_RANGE, so
        // cutoff = tip - range > finalized → prune nothing.
        let tip_slot = BLOCK_PROOF_PRUNING_RANGE + 100;
        let finalized_slot = 5;
        let pruned_below_slot = store
            .prune_old_block_proofs(finalized_slot, tip_slot)
            .expect("prune");
        assert_eq!(pruned_below_slot, 0);
        assert_eq!(count_entries(backend.as_ref(), Table::BlockProof), 10);
    }

    #[test]
    fn prune_block_proofs_noop_when_tip_within_window() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::test_store_with_backend(backend.clone());

        for i in 0..10u64 {
            insert_header(backend.as_ref(), root(i), i, H256::ZERO);
        }

        // Early chain: tip < BLOCK_PROOF_PRUNING_RANGE → cutoff saturates to 0,
        // so nothing is old enough to prune even though slots are finalized.
        let pruned_below_slot = store.prune_old_block_proofs(9, 9).expect("prune");
        assert_eq!(pruned_below_slot, 0);
        assert_eq!(count_entries(backend.as_ref(), Table::BlockProof), 10);
    }

    // ============ State Diff Reconstruction Tests ============

    use ethlambda_types::state::Validator;

    /// The header `insert_header` writes for a given slot and parent.
    fn header_at(slot: u64, parent_root: H256) -> BlockHeader {
        BlockHeader {
            slot,
            proposer_index: 0,
            parent_root,
            // Any root but zero, which no block with a state commits to.
            state_root: root(901),
            body_root: H256::ZERO,
        }
    }

    /// A real `State` at `slot` whose `latest_block_header` matches what
    /// `insert_header` stores for `(slot, parent_root)`; `parent_root` is also the
    /// base the diff is built against (`insert_state` reads it back from the
    /// post-state's `latest_block_header`).
    fn sample_state(slot: u64, parent_root: H256, hbh: Vec<H256>) -> State {
        let validators = vec![Validator {
            attestation_pubkey: [7u8; 32],
            proposal_pubkey: [9u8; 32],
            index: 0,
        }];
        let mut state = State::from_genesis(1_000, validators);
        state.slot = slot;
        state.latest_block_header = header_at(slot, parent_root);
        state.historical_block_hashes = hbh.try_into().unwrap();
        state
    }

    /// A child of `anchor` at `slot`, inheriting its `config` and
    /// `validators` rather than starting a fresh, unrelated
    /// `State::from_genesis`.
    ///
    /// `StateDiff` omits both fields, trusting they never change from parent
    /// to child, so a diff chain built on a child from an unrelated fixture
    /// would still reconstruct using the *real* anchor's values: a test that
    /// compared against the fixture's own (different) values would be
    /// checking a premise the store never held, whether or not that
    /// happened to matter for what it asserted.
    fn child_of(anchor: &State, slot: u64, parent_root: H256, hbh: Vec<H256>) -> State {
        let mut child = anchor.clone();
        child.slot = slot;
        child.latest_block_header = header_at(slot, parent_root);
        child.historical_block_hashes = hbh.try_into().unwrap();
        child
    }

    #[test]
    fn get_state_reconstructs_from_diff() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::test_store_with_backend(backend.clone());

        // Genesis snapshot at slot 0; its block root is its header's hash.
        let s0 = sample_state(0, H256::ZERO, vec![]);
        let r0 = s0.latest_block_header.hash_tree_root();
        insert_header(backend.as_ref(), r0, 0, H256::ZERO);
        insert_snapshot(backend.as_ref(), r0, &s0);

        // Child at slot 1 (parent r0): appends r0 (slot 0's block root), sets a checkpoint.
        let mut s1 = sample_state(1, r0, vec![r0]);
        s1.latest_justified = Checkpoint {
            root: root(7),
            slot: 0,
        };
        let r1 = s1.latest_block_header.hash_tree_root();
        insert_header(backend.as_ref(), r1, 1, r0);
        store
            .insert_state(r1, BeaconState::Lean(s1.clone()))
            .expect("insert state");

        // Hot path: the just-imported state is memoized in the cache, readable
        // immediately regardless of whether the writer thread has committed
        // it yet.
        assert_eq!(
            store
                .get_state(&r1)
                .expect("get state")
                .expect("state exists")
                .to_ssz(),
            s1.to_ssz()
        );

        // A cold store (empty cache, shared backend) reconstructs from the
        // diff, byte-identically. Dropping the writing store first joins its
        // writer thread, which is what settles the backend.
        drop(store);
        let cold = Store::test_store_with_backend(backend.clone());
        let reconstructed = cold
            .get_state(&r1)
            .expect("reconstructs from diff")
            .expect("state exists");
        assert_eq!(reconstructed.to_ssz(), s1.to_ssz());
    }

    type BackendError = Box<dyn std::error::Error + Send + Sync>;

    /// Backend wrapper counting value reads and existence checks per table, to
    /// show which tables `has_state` touches and that it never copies a value.
    #[derive(Default)]
    struct ReadCounts {
        gets: Mutex<HashMap<Table, usize>>,
        /// Reads through `read`, which hands the value over in place.
        reads: Mutex<HashMap<Table, usize>>,
        contains: Mutex<HashMap<Table, usize>>,
        seeks: Mutex<HashMap<Table, usize>>,
    }

    impl ReadCounts {
        fn gets(&self, table: Table) -> usize {
            self.gets.lock().unwrap().get(&table).copied().unwrap_or(0)
        }
        fn reads(&self, table: Table) -> usize {
            self.reads.lock().unwrap().get(&table).copied().unwrap_or(0)
        }
        fn contains(&self, table: Table) -> usize {
            self.contains
                .lock()
                .unwrap()
                .get(&table)
                .copied()
                .unwrap_or(0)
        }
        fn seeks(&self, table: Table) -> usize {
            self.seeks.lock().unwrap().get(&table).copied().unwrap_or(0)
        }
    }

    struct CountingBackend {
        inner: InMemoryBackend,
        counts: Arc<ReadCounts>,
    }

    struct CountingView<'a> {
        inner: Box<dyn StorageReadView + 'a>,
        counts: Arc<ReadCounts>,
    }

    impl StorageBackend for CountingBackend {
        fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
            Ok(Box::new(CountingView {
                inner: self.inner.begin_read()?,
                counts: self.counts.clone(),
            }))
        }

        fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    impl StorageReadView for CountingView<'_> {
        fn read(
            &self,
            table: Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
        ) -> Result<bool, BackendError> {
            *self.counts.reads.lock().unwrap().entry(table).or_default() += 1;
            self.inner.read(table, key, read_fn)
        }

        // `get` and `contains` are overridden, not left to their defaults, so
        // the two can be counted apart.
        fn get(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>, BackendError> {
            *self.counts.gets.lock().unwrap().entry(table).or_default() += 1;
            self.inner.get(table, key)
        }

        fn contains(&self, table: Table, key: &[u8]) -> Result<bool, BackendError> {
            *self
                .counts
                .contains
                .lock()
                .unwrap()
                .entry(table)
                .or_default() += 1;
            self.inner.contains(table, key)
        }

        fn prefix_iterator(
            &self,
            table: Table,
            prefix: &[u8],
        ) -> Result<Box<dyn Iterator<Item = crate::api::PrefixResult> + '_>, BackendError> {
            self.inner.prefix_iterator(table, prefix)
        }

        fn first_at_or_after(
            &self,
            table: Table,
            key: &[u8],
        ) -> Result<Option<crate::api::Entry>, BackendError> {
            *self.counts.seeks.lock().unwrap().entry(table).or_default() += 1;
            self.inner.first_at_or_after(table, key)
        }
    }

    fn counting_store() -> (Store, Arc<ReadCounts>) {
        let counts = Arc::new(ReadCounts::default());
        let backend = Arc::new(CountingBackend {
            inner: InMemoryBackend::new(),
            counts: counts.clone(),
        });
        let store = Store::from_parts(
            backend,
            Arc::new(Config::lean(0, DEFAULT_MILLISECONDS_PER_SLOT)),
            Chain::Lean,
            0,
        );
        (store, counts)
    }

    /// Writes a junk row for `root` at slot 1, with the block row a reader
    /// needs to find the slot it is keyed under.
    fn put_raw(store: &Store, table: Table, root: H256) {
        insert_header(store.backend.as_ref(), root, 1, H256::ZERO);
        let mut batch = store.backend.begin_write().expect("write batch");
        batch
            .put_batch(table, vec![(encode_slot_root_key(1, &root), vec![1, 2, 3])])
            .expect("put");
        batch.commit().expect("commit");
    }

    /// A cached state answers without any backend read, so a snapshot-only
    /// anchor state is not copied out of the database to test existence.
    #[test]
    fn has_state_is_answered_by_the_cache_without_touching_the_backend() {
        let (store, counts) = counting_store();
        let root = H256::from([7u8; 32]);
        let state = BeaconState::Lean(sample_state(1, H256::ZERO, vec![]));
        store.cache_state(CacheKey::BlockState(root), Arc::new(state));

        assert!(store.has_state(&root).expect("has_state"));
        for table in [Table::States, Table::StateDiffs] {
            assert_eq!(counts.gets(table), 0);
            assert_eq!(counts.contains(table), 0);
        }
    }

    /// The existence check must not promote the entry in the LRU.
    #[test]
    fn has_state_does_not_reorder_the_state_cache() {
        let (store, _counts) = counting_store();
        let first = H256::from([1u8; 32]);
        let second = H256::from([2u8; 32]);
        for root in [first, second] {
            let state = BeaconState::Lean(sample_state(1, H256::ZERO, vec![]));
            store.cache_state(CacheKey::BlockState(root), Arc::new(state));
        }
        assert!(store.has_state(&first).expect("has_state"));
        let cache = store.state_cache.lock().unwrap();
        let (lru_key, _) = cache.iter().next_back().expect("non-empty");
        assert_eq!(*lru_key, CacheKey::BlockState(first));
    }

    /// A root with a diff is found without consulting `States`.
    #[test]
    fn has_state_checks_diffs_first_and_skips_states_on_a_hit() {
        let (store, counts) = counting_store();
        let root = H256::from([3u8; 32]);
        put_raw(&store, Table::StateDiffs, root);

        assert!(store.has_state(&root).expect("has_state"));
        assert_eq!(counts.contains(Table::StateDiffs), 1);
        assert_eq!(counts.contains(Table::States), 0);
        // Never a value read.
        assert_eq!(counts.gets(Table::StateDiffs), 0);
        assert_eq!(counts.gets(Table::States), 0);
    }

    /// A snapshot-only root (a beacon epoch anchor has no diff) is found.
    #[test]
    fn has_state_finds_a_snapshot_only_root() {
        let (store, counts) = counting_store();
        let root = H256::from([4u8; 32]);
        put_raw(&store, Table::States, root);

        assert!(store.has_state(&root).expect("has_state"));
        assert_eq!(counts.gets(Table::States), 0);
    }

    #[test]
    fn has_state_is_false_for_an_absent_root() {
        let (store, _counts) = counting_store();
        assert!(!store.has_state(&H256::from([5u8; 32])).expect("has_state"));
    }

    /// The check import makes of every new block: no `BlockHeaders` lookup,
    /// which for a root with no row there is a read from disk.
    #[test]
    fn has_state_at_never_looks_up_the_block_row_of_an_absent_state() {
        let (store, counts) = counting_store();
        let root = H256::from([5u8; 32]);
        assert!(!store.has_state_at(1, &root).expect("has_state_at"));
        assert_eq!(counts.reads(Table::BlockHeaders), 0);
        assert_eq!(counts.gets(Table::BlockHeaders), 0);
        assert_eq!(counts.contains(Table::BlockHeaders), 0);

        // What the assertions above would see, had the row been looked up.
        assert!(!store.has_state(&root).expect("has_state"));
        assert_eq!(counts.reads(Table::BlockHeaders), 1);
    }

    /// `has_state_at` and `has_state` agree wherever a state can be: the
    /// cache, the write buffer, a diff, a snapshot, and nowhere, a block
    /// stored without its state and a state without its block included.
    #[test]
    fn has_state_at_agrees_with_has_state() {
        let state = || Arc::new(BeaconState::Lean(sample_state(1, H256::ZERO, vec![])));
        let root = H256::from([6u8; 32]);
        let put_row_without_block = |store: &Store| {
            let mut batch = store.backend.begin_write().expect("write batch");
            let rows = vec![(encode_slot_root_key(1, &root), vec![1, 2, 3])];
            batch.put_batch(Table::StateDiffs, rows).expect("put");
            batch.commit().expect("commit");
        };
        type Setup<'a> = &'a dyn Fn(&Store);
        let cases: [(&str, bool, Setup); 7] = [
            ("cached", true, &|store| {
                store.cache_state(CacheKey::BlockState(root), state())
            }),
            ("pending", true, &|store| {
                store.pending_states.insert(root, state());
            }),
            ("diff", true, &|store| {
                put_raw(store, Table::StateDiffs, root)
            }),
            ("snapshot", true, &|store| {
                put_raw(store, Table::States, root)
            }),
            ("block without state", false, &|store| {
                insert_header(store.backend.as_ref(), root, 1, H256::ZERO)
            }),
            ("state without block", false, &put_row_without_block),
            ("nothing", false, &|_| {}),
        ];
        for (case, expected, setup) in cases {
            let (store, _counts) = counting_store();
            setup(&store);
            assert_eq!(store.has_state(&root).expect("read"), expected, "{case}");
            let at = store.has_state_at(1, &root).expect("read");
            assert_eq!(at, expected, "{case}, by slot");
        }
    }

    /// A slot that is not the block's own finds no state on disk, not even
    /// under a stray state row at that slot: the block row has the last word.
    /// The memory lookups go by root and do not look at the slot.
    #[test]
    fn has_state_at_finds_a_stored_state_only_at_its_blocks_slot() {
        let (store, _counts) = counting_store();
        let root = H256::from([6u8; 32]);
        put_raw(&store, Table::StateDiffs, root);
        assert!(store.has_state_at(1, &root).expect("read"));
        assert!(!store.has_state_at(2, &root).expect("read"));

        let mut batch = store.backend.begin_write().expect("write batch");
        let rows = vec![(encode_slot_root_key(2, &root), vec![1, 2, 3])];
        batch.put_batch(Table::StateDiffs, rows).expect("put");
        batch.commit().expect("commit");
        assert!(!store.has_state_at(2, &root).expect("read"));

        let state = BeaconState::Lean(sample_state(1, H256::ZERO, vec![]));
        store.cache_state(CacheKey::BlockState(root), Arc::new(state));
        assert!(store.has_state_at(2, &root).expect("read"));
    }

    /// A block row that names no slot is an error once there is a state it
    /// should vouch for. With no state it is not read, so `has_state_at`
    /// answers that there is none where `has_state` reports the row.
    #[test]
    fn has_state_at_reports_a_corrupt_block_row_only_beside_a_state() {
        let (store, _counts) = counting_store();
        let root = H256::from([6u8; 32]);
        put_raw_block_row(&store, root, Some(vec![1, 2, 3]));
        let corrupt = |answer| matches!(answer, Err(Error::CorruptBlock(at)) if at == root);
        assert!(corrupt(store.has_state(&root)));
        assert!(!store.has_state_at(1, &root).expect("read"));

        let mut batch = store.backend.begin_write().expect("write batch");
        let rows = vec![(encode_slot_root_key(1, &root), vec![1, 2, 3])];
        batch.put_batch(Table::States, rows).expect("put");
        batch.commit().expect("commit");
        assert!(corrupt(store.has_state(&root)));
        assert!(corrupt(store.has_state_at(1, &root)));
    }

    /// A state that only the handoff buffer holds is still readable. The LRU
    /// is cleared first, so a pass here cannot come from the cache, and the
    /// backend was never written for this root, so it cannot come from disk.
    #[test]
    fn a_pending_state_is_readable_without_the_cache_or_the_backend() {
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::test_store_with_backend(backend.clone());

        let s = sample_state(1, H256::ZERO, vec![]);
        let r = s.latest_block_header.hash_tree_root();
        store
            .pending_states
            .insert(r, Arc::new(BeaconState::Lean(s.clone())));
        store.state_cache.lock().unwrap().clear();

        assert!(store.has_state(&r).expect("has_state"));
        assert_eq!(
            store
                .get_state(&r)
                .expect("get state")
                .expect("pending state is readable")
                .to_ssz(),
            s.to_ssz()
        );
    }

    #[test]
    fn get_state_reconstructs_across_multiple_diffs() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::test_store_with_backend(backend.clone());

        // Snapshot s0, then two chained diffs s1 -> s2; each block root is the
        // hash of its header, as in production.
        let s0 = sample_state(0, H256::ZERO, vec![]);
        let r0 = s0.latest_block_header.hash_tree_root();
        insert_header(backend.as_ref(), r0, 0, H256::ZERO);
        insert_snapshot(backend.as_ref(), r0, &s0);

        let s1 = sample_state(1, r0, vec![r0]);
        let r1 = s1.latest_block_header.hash_tree_root();
        insert_header(backend.as_ref(), r1, 1, r0);
        store
            .insert_state(r1, BeaconState::Lean(s1.clone()))
            .expect("insert state");

        let s2 = sample_state(2, r1, vec![r0, r1]);
        let r2 = s2.latest_block_header.hash_tree_root();
        insert_header(backend.as_ref(), r2, 2, r1);
        store
            .insert_state(r2, BeaconState::Lean(s2.clone()))
            .expect("insert state");

        // Neither child is an anchor, so a cold store reconstructs s2 by walking
        // the diff chain back to the s0 snapshot. Dropping the writing store
        // first joins its writer thread, which is what settles the backend.
        drop(store);
        let cold = Store::test_store_with_backend(backend.clone());
        let reconstructed = cold
            .get_state(&r2)
            .expect("reconstructs across diffs")
            .expect("state exists");
        assert_eq!(reconstructed.to_ssz(), s2.to_ssz());
    }

    /// A read that skips the cache rebuilds a state the cache does not hold
    /// and leaves the cache as it found it: every resident state stays, the
    /// rebuilt one is not added, and with the cache full nothing is evicted
    /// for it. A `get_state` of the same root then caches it as before.
    #[test]
    fn get_state_without_caching_evicts_nothing_and_caches_nothing() {
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::test_store_with_backend(backend.clone());
        let s0 = sample_state(0, H256::ZERO, vec![]);
        let r0 = s0.latest_block_header.hash_tree_root();
        insert_header(backend.as_ref(), r0, 0, H256::ZERO);
        insert_snapshot(backend.as_ref(), r0, &s0);

        store.state_cache.lock().unwrap().clear();
        let resident: Vec<CacheKey> = (0..STATE_CACHE_CAPACITY)
            .map(|i| {
                let mut bytes = [0xA0u8; 32];
                bytes[0] = i as u8;
                CacheKey::BlockState(H256::from(bytes))
            })
            .collect();
        for key in &resident {
            let state = BeaconState::Lean(sample_state(1, H256::ZERO, vec![]));
            store.cache_state(*key, Arc::new(state));
        }
        let order = |store: &Store| -> Vec<CacheKey> {
            let cache = store.state_cache.lock().unwrap();
            cache.iter().map(|(key, _)| *key).collect()
        };
        let before = order(&store);

        let read = store
            .get_state_without_caching(&r0)
            .expect("no error")
            .expect("the stored state");
        assert_eq!(read.to_ssz(), BeaconState::Lean(s0.clone()).to_ssz());
        assert_eq!(order(&store), before, "nothing evicted, added or reordered");
        assert!(store.cached_state(CacheKey::BlockState(r0)).is_none());

        let cached = store.get_state(&r0).expect("no error").expect("the state");
        assert_eq!(cached.to_ssz(), read.to_ssz());
        assert!(store.cached_state(CacheKey::BlockState(r0)).is_some());
        assert!(
            store.cached_state(resident[0]).is_none(),
            "a caching read still evicts the least recently used state"
        );
    }

    /// A resident state is answered from the cache without a storage read.
    #[test]
    fn get_state_without_caching_answers_a_resident_state_from_memory() {
        let (store, counts) = counting_store();
        let root = H256::from([0xB1u8; 32]);
        let state = Arc::new(BeaconState::Lean(sample_state(1, H256::ZERO, vec![])));
        store.cache_state(CacheKey::BlockState(root), state.clone());
        let read = store
            .get_state_without_caching(&root)
            .expect("no error")
            .expect("the resident state");
        assert!(Arc::ptr_eq(&read, &state));
        for table in [Table::States, Table::StateDiffs] {
            assert_eq!(counts.gets(table), 0);
        }
    }

    /// Dropping the store joins the writer, so every state inserted through
    /// it is on the backend afterwards and a fresh store reads them all back.
    ///
    /// The chain is longer than the writer's queue capacity, but that does not
    /// make this a test of the blocking send path or of commit ordering: these
    /// are small in-memory lean states the worker drains faster than the loop
    /// can fill the queue, and the lean parent lookup goes through the shared
    /// LRU rather than the backend, so an out-of-order commit would still
    /// pass here. What this actually proves is narrower and still the point
    /// of the task: drop joins the writer, and every write made it to the
    /// backend by the time a fresh store reads it back.
    #[test]
    fn dropping_the_store_settles_every_queued_write() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::test_store_with_backend(backend.clone());

        let s0 = sample_state(0, H256::ZERO, vec![]);
        let r0 = s0.latest_block_header.hash_tree_root();
        insert_header(backend.as_ref(), r0, 0, H256::ZERO);
        insert_snapshot(backend.as_ref(), r0, &s0);

        let mut parent = s0;
        let mut parent_root = r0;
        let mut expected = Vec::new();
        for slot in 1..=6u64 {
            let mut hbh = parent.historical_block_hashes.to_vec();
            hbh.push(parent_root);
            let state = sample_state(slot, parent_root, hbh);
            let root = state.latest_block_header.hash_tree_root();
            insert_header(backend.as_ref(), root, slot, parent_root);
            store
                .insert_state(root, BeaconState::Lean(state.clone()))
                .expect("insert state");
            expected.push((root, state.clone()));
            parent = state;
            parent_root = root;
        }

        drop(store);

        let cold = Store::test_store_with_backend(backend.clone());
        for (root, state) in expected {
            assert_eq!(
                cold.get_state(&root)
                    .expect("reconstructs from the settled backend")
                    .expect("state exists")
                    .to_ssz(),
                state.to_ssz(),
            );
        }
    }

    // ============ State Value Fork Tagging Tests ============

    #[test]
    fn states_values_carry_a_fork_selector() {
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(7, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let anchor = store.head().expect("head root");

        let view = backend.begin_read().expect("read view");
        let value = view
            .get(Table::States, &encode_slot_root_key(0, &anchor))
            .expect("get")
            .expect("anchor snapshot written at bootstrap");
        assert_eq!(value[0], ForkName::Lean.selector());
    }

    // ============ Beacon State Persistence Tests ============

    /// A minimal phase0 beacon state at `slot`, with an empty validator
    /// registry. Nothing under test here reads validators or history, so
    /// every fixed-length vector is filled with zeroes rather than built out
    /// with real content, mirroring `beacon_test_block`'s "phase0-shaped,
    /// nothing fork-specific" approach.
    fn beacon_test_state(slot: u64) -> BeaconState {
        use ethlambda_types::beacon::containers::phase0;
        use ethlambda_types::beacon::preset;

        BeaconState::Phase0(phase0::BeaconState {
            genesis_time: 0,
            genesis_validators_root: H256::ZERO,
            slot,
            fork: Default::default(),
            // The state is keyed by its block's slot, which is this header's:
            // the block is `beacon_test_block(slot, ..)`.
            latest_block_header: ethlambda_types::beacon::containers::BeaconBlockHeader {
                slot,
                ..Default::default()
            },
            block_roots: vec![H256::ZERO; preset::slots_per_historical_root()]
                .try_into()
                .expect("the vector is built at its exact length"),
            state_roots: vec![H256::ZERO; preset::slots_per_historical_root()]
                .try_into()
                .expect("the vector is built at its exact length"),
            historical_roots: Default::default(),
            eth1_data: Default::default(),
            eth1_data_votes: Default::default(),
            eth1_deposit_index: 0,
            validators: Default::default(),
            balances: Default::default(),
            randao_mixes: vec![H256::ZERO; preset::epochs_per_historical_vector()]
                .try_into()
                .expect("the vector is built at its exact length"),
            slashings: vec![0; preset::epochs_per_slashings_vector()]
                .try_into()
                .expect("the vector is built at its exact length"),
            previous_epoch_attestations: Default::default(),
            current_epoch_attestations: Default::default(),
            justification_bits: Default::default(),
            previous_justified_checkpoint: Default::default(),
            current_justified_checkpoint: Default::default(),
            finalized_checkpoint: Default::default(),
        })
    }

    #[test]
    fn a_beacon_state_round_trips_through_the_states_table() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::from([1u8; 32]);
        let state = beacon_test_state(7);

        store
            .insert_state(root, state.clone())
            .expect("insert beacon state");

        let read = store.get_state(&root).expect("get").expect("state present");
        assert_eq!(read.fork_name(), state.fork_name());
        assert_eq!(read.slot(), 7);
    }

    #[test]
    fn insert_state_records_the_writer_handoff_and_taking_it_clears_it() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        assert!(store.take_state_handoff().is_none());

        store
            .insert_state(H256::from([1u8; 32]), beacon_test_state(7))
            .expect("insert beacon state");

        let (start, end) = store.take_state_handoff().expect("a hand-off was recorded");
        assert!(start <= end);
        assert!(store.take_state_handoff().is_none());
    }

    #[test]
    fn a_beacon_state_with_no_known_parent_block_is_its_own_snapshot() {
        // A bootstrap or checkpoint-sync anchor is the store's first-ever
        // beacon state: its parent block was never imported here, so there is
        // no base to diff against and `insert_state` must fall back to an
        // unconditional snapshot rather than panicking on a missing parent.
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let orphan_root = H256::from([9u8; 32]);

        store
            .insert_state(orphan_root, beacon_test_state(42))
            .expect("insert");

        // Nothing else was inserted, so this can only succeed if the value is
        // self-contained.
        assert_eq!(
            store
                .get_state(&orphan_root)
                .expect("get")
                .expect("present")
                .slot(),
            42
        );
    }

    #[test]
    fn a_beacon_state_read_misses_cleanly_for_an_unknown_root() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        assert!(
            store
                .get_state(&H256::from([5u8; 32]))
                .expect("get")
                .is_none()
        );
    }

    #[test]
    fn the_state_cache_is_shared_across_store_clones() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let clone = store.clone();
        let key = CacheKey::BlockState(H256::from([1u8; 32]));

        clone.cache_state(key, Arc::new(beacon_test_state(7)));
        assert!(store.cached_state(key).is_some());
    }

    #[test]
    fn the_network_head_is_shared_across_store_clones() {
        let store = Store::test_store();
        let clone = store.clone();
        assert_eq!(store.network_head(), None);
        clone.set_network_head(Some(42));
        assert_eq!(store.network_head(), Some(42));
        clone.set_network_head(None);
        assert_eq!(store.network_head(), None);
    }

    #[test]
    fn observed_liveness_is_shared_across_store_clones() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let clone = store.clone();
        clone.observed_liveness().record(3, 7);
        assert!(store.observed_liveness().is_live(3, 7));
    }

    #[test]
    fn the_committee_cache_is_shared_across_store_clones() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let clone = store.clone();
        let key = ShufflingKey {
            epoch: 1,
            decision_root: H256::from([1u8; 32]),
        };

        let (first, first_lookup) = clone
            .committee_cache()
            .get_or_init(key, || EpochCommittees::new(1, Vec::new(), 1));
        let (second, second_lookup) = store
            .committee_cache()
            .get_or_init(key, || panic!("should not rebuild"));

        assert_eq!(first_lookup, Lookup::Miss);
        assert_eq!(second_lookup, Lookup::Hit);
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn the_active_balance_cache_is_shared_across_store_clones() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let clone = store.clone();
        let key = crate::ActiveBalanceKey {
            epoch: 1,
            decision_root: H256::from([1u8; 32]),
        };

        let (first, first_lookup) = clone.active_balance_cache().get_or_compute(key, || 42);
        let (second, second_lookup) = store
            .active_balance_cache()
            .get_or_compute(key, || panic!("should not recompute"));

        assert_eq!((first, first_lookup), (42, Lookup::Miss));
        assert_eq!((second, second_lookup), (42, Lookup::Hit));
    }

    #[test]
    fn the_state_cache_is_bounded() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        for i in 0..(STATE_CACHE_CAPACITY + 4) {
            let mut bytes = [0u8; 32];
            bytes[0] = i as u8;
            let key = CacheKey::BlockState(H256::from(bytes));
            store.cache_state(key, Arc::new(beacon_test_state(i as u64)));
        }
        // The bound is the whole point: the beacon fork choice previously held
        // whole states in maps with no cap at all.
        let oldest = CacheKey::BlockState(H256::from([0u8; 32]));
        assert!(store.cached_state(oldest).is_none());
    }

    #[test]
    fn block_and_checkpoint_states_share_one_bound() {
        // Two kinds in one cache, so a single capacity bounds the total. Keyed
        // distinctly, so a checkpoint state never masquerades as a block state.
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::from([2u8; 32]);

        store.cache_state(CacheKey::BlockState(root), Arc::new(beacon_test_state(1)));
        store.cache_state(
            CacheKey::CheckpointState { epoch: 5, root },
            Arc::new(beacon_test_state(2)),
        );

        assert_eq!(
            store
                .cached_state(CacheKey::BlockState(root))
                .expect("block state")
                .slot(),
            1
        );
        assert_eq!(
            store
                .cached_state(CacheKey::CheckpointState { epoch: 5, root })
                .expect("checkpoint state")
                .slot(),
            2
        );
        // The same root at a different epoch is a different entry, since a
        // checkpoint's root is the last block at or before its boundary slot.
        assert!(
            store
                .cached_state(CacheKey::CheckpointState { epoch: 6, root })
                .is_none()
        );
    }

    #[test]
    fn a_resumed_store_caches_its_head_state_on_request() {
        let backend = Arc::new(InMemoryBackend::new());
        {
            // `beacon_test_store` names `H256::ZERO` as the head. Dropping the
            // store drains its state writer, so the state is on the backend,
            // not only in this instance's cache, before the resume below.
            // The block row comes first: a state is keyed by its block's slot,
            // which a read finds through that row. Its parent is one the store
            // never saw, so the state is written as a snapshot.
            let parent = H256::repeat_byte(0xcc);
            let mut store = beacon_test_store(backend.clone());
            store
                .insert_signed_block(H256::ZERO, beacon_test_block(7, parent))
                .expect("insert block");
            store
                .insert_state(H256::ZERO, beacon_test_state_with_parent(7, parent))
                .expect("insert");
        }

        let resumed = Store::from_db_state(backend).unwrap().unwrap();
        let key = CacheKey::BlockState(H256::ZERO);
        assert!(resumed.cached_state(key).is_none());

        resumed.cache_head_state().expect("cache head state");
        let cached = resumed.cached_state(key).expect("the head state is cached");
        assert_eq!(cached.slot(), 7);
    }

    #[test]
    fn a_beacon_state_read_is_served_from_the_cache_the_second_time() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::from([3u8; 32]);
        store
            .insert_state(root, beacon_test_state(9))
            .expect("insert");

        // Both reads must agree; the second one is the cached path.
        let first = store.get_state(&root).expect("get").expect("present");
        let second = store.get_state(&root).expect("get").expect("present");
        assert_eq!(first.slot(), 9);
        assert_eq!(second.slot(), 9);
        assert!(store.cached_state(CacheKey::BlockState(root)).is_some());
    }

    #[test]
    fn a_decoded_beacon_state_shares_its_registry_with_the_resident_parent() {
        use ethlambda_types::beacon::containers::Validator;

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let parent_root = H256::from([1u8; 32]);
        let child_root = H256::from([2u8; 32]);

        let mut parent = beacon_test_state(10);
        for i in 0..8u64 {
            let validator = Validator {
                effective_balance: i,
                ..Default::default()
            };
            parent.push_validator(validator, i).unwrap();
        }
        parent.apply_pending_mutations();
        store
            .insert_signed_block(parent_root, beacon_test_block(10, H256::ZERO))
            .expect("insert parent block");
        store
            .insert_state(parent_root, parent.clone())
            .expect("insert parent state");

        let mut child = parent;
        *child.slot_mut() = 11;
        child.latest_block_header_mut().parent_root = parent_root;
        // The state is keyed by its block's slot, which is the header's.
        child.latest_block_header_mut().slot = 11;
        *child.balance_mut(0).unwrap() += 1;
        child.apply_pending_mutations();
        store
            .insert_signed_block(child_root, beacon_test_block(11, parent_root))
            .expect("insert child block");
        store
            .insert_state(child_root, child.clone())
            .expect("insert child state");

        // Dropping the store joins the writer, so both states are on the
        // backend. A fresh store then has to decode them: the parent first,
        // so that it is resident when the child is decoded.
        drop(store);
        let cold = beacon_test_store(backend);
        let resident_parent = cold.get_state(&parent_root).expect("get").expect("present");
        let decoded = cold.get_state(&child_root).expect("get").expect("present");

        assert!(decoded.validators_ptr_eq(&resident_parent));
        assert_eq!(decoded.to_ssz(), child.to_ssz());
    }

    /// The tree-backed fields beyond the registry share with the resident
    /// parent too, across a state whose scores and previous participation did
    /// not change but whose balances did.
    #[test]
    fn a_decoded_electra_state_shares_its_tree_fields_with_the_resident_parent() {
        use crate::beacon_state_delta::tests::electra_state_with_validators;
        use ethlambda_types::beacon::containers::HistoricalSummary;

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let parent_root = H256::from([1u8; 32]);
        let child_root = H256::from([2u8; 32]);

        let mut electra = electra_state_with_validators(600);
        for i in 0..4u8 {
            let summary = HistoricalSummary {
                block_summary_root: H256::from([i; 32]),
                state_summary_root: H256::from([i + 1; 32]),
            };
            electra.historical_summaries.push(summary).unwrap();
        }
        let mut parent = BeaconState::Electra(electra);
        // States are keyed by their header's slot and read back by their
        // block's, so each state names its own block's slot there.
        parent.latest_block_header_mut().slot = 10;
        parent.apply_pending_mutations();
        store
            .insert_signed_block(parent_root, beacon_test_block(10, H256::ZERO))
            .expect("insert parent block");
        store
            .insert_state(parent_root, parent.clone())
            .expect("insert parent state");

        let mut child = parent;
        *child.slot_mut() += 1;
        child.latest_block_header_mut().parent_root = parent_root;
        child.latest_block_header_mut().slot = 11;
        *child.balance_mut(0).unwrap() += 1;
        child.block_roots_mut()[10] = parent_root;
        child.apply_pending_mutations();
        store
            .insert_signed_block(child_root, beacon_test_block(11, parent_root))
            .expect("insert child block");
        store
            .insert_state(child_root, child.clone())
            .expect("insert child state");

        drop(store);
        let cold = beacon_test_store(backend);
        let resident = cold.get_state(&parent_root).expect("get").expect("present");
        let decoded = cold.get_state(&child_root).expect("get").expect("present");

        assert!(decoded.validators_ptr_eq(&resident));
        let (_, _, decoded_scores) = decoded.altair_validator_lists().unwrap();
        let (_, _, resident_scores) = resident.altair_validator_lists().unwrap();
        assert!(decoded_scores.ptr_eq(&resident_scores));
        assert!(decoded.randao_mixes().ptr_eq(resident.randao_mixes()));
        assert!(decoded.slashings().ptr_eq(resident.slashings()));
        assert!(
            decoded
                .historical_roots()
                .ptr_eq(resident.historical_roots())
        );
        assert!(decoded.eth1_data_votes().ptr_eq(resident.eth1_data_votes()));
        let (BeaconState::Electra(decoded_electra), BeaconState::Electra(resident_electra)) =
            (decoded.as_ref(), resident.as_ref())
        else {
            panic!("both states are electra");
        };
        assert!(!resident_electra.historical_summaries.is_empty());
        assert!(
            decoded_electra
                .historical_summaries
                .ptr_eq(&resident_electra.historical_summaries)
        );
        assert_eq!(decoded.to_ssz(), child.to_ssz());
    }

    #[test]
    fn a_cold_beacon_state_reads_back_as_its_snapshot_plus_one_delta() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let interval = ForkName::Electra.snapshot_interval();

        // Slot 0 and slot `interval` are snapshots (no parent, then a boundary
        // crossing), and every slot between them is a delta on the interval's
        // snapshot. So the reads cover a borrowed snapshot with nothing to
        // fold, and a single delta applied to the borrowed snapshot however
        // deep into the interval the state sits.
        let mut expected = Vec::new();
        let mut parent = H256::ZERO;
        for slot in 0..=interval {
            let root = H256::from([(slot + 1) as u8; 32]);
            let state = beacon_test_state_with_parent(slot, parent);
            store
                .insert_signed_block(root, beacon_test_block(slot, parent))
                .expect("insert block");
            expected.push((root, state.to_ssz()));
            store.insert_state(root, state).expect("insert state");
            parent = root;
        }

        // Dropping the store joins the writer; a fresh one has an empty cache,
        // so every read below reconstructs from the backend.
        drop(store);
        let cold = beacon_test_store(backend);
        for (root, encoded) in expected.into_iter().rev() {
            let state = cold.get_state(&root).expect("get").expect("present");
            assert_eq!(state.to_ssz(), encoded);
        }
    }

    #[test]
    fn a_corrupt_beacon_state_reads_back_as_an_error_and_is_not_cached() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        // Slot 0 is a snapshot and slot 1 a delta on it, so the two reads
        // below cover a snapshot that does not decode and a delta that has
        // the wrong base to apply to.
        let tip = insert_beacon_chain(&mut store, 0..=1, H256::ZERO);
        drop(store);

        let snapshot_root = beacon_chain_root(0);
        let truncated = vec![(
            encode_slot_root_key(0, &snapshot_root),
            vec![ForkName::Electra.selector(), 0, 1, 2],
        )];
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::States, truncated)
            .expect("put state");
        batch.commit().expect("commit");

        let cold = beacon_test_store(backend);
        for root in [snapshot_root, tip] {
            let err = cold
                .get_state(&root)
                .expect_err("a corrupt state is an error, not a panic");
            assert!(
                matches!(
                    &err,
                    Error::StateRebuild(shared)
                        if matches!(**shared, Error::CorruptState { root: r, .. } if r == root)
                ),
                "got {err:?}"
            );
            assert!(cold.cached_state(CacheKey::BlockState(root)).is_none());
        }
    }

    /// `beacon_test_state` with its parent linked in, the way `insert_state`'s
    /// beacon arm expects: it reads the base to diff against off the
    /// post-state's own `latest_block_header.parent_root`, mirroring how the
    /// lean arm already recovers its base.
    fn beacon_test_state_with_parent(slot: u64, parent_root: H256) -> BeaconState {
        let mut state = beacon_test_state(slot);
        state.latest_block_header_mut().parent_root = parent_root;
        state
    }

    /// The root `insert_beacon_chain` gives the block at `slot`.
    fn beacon_chain_root(slot: u64) -> H256 {
        H256::from([(slot + 1) as u8; 32])
    }

    /// Inserts a linear beacon chain over `slots`, each block's parent being
    /// the previous slot's (the first one's being `parent`), and returns the
    /// last root.
    fn insert_beacon_chain(
        store: &mut Store,
        slots: std::ops::RangeInclusive<u64>,
        mut parent: H256,
    ) -> H256 {
        for slot in slots {
            let root = beacon_chain_root(slot);
            store
                .insert_signed_block(root, beacon_test_block(slot, parent))
                .expect("insert block");
            store
                .insert_state(root, beacon_test_state_with_parent(slot, parent))
                .expect("insert state");
            parent = root;
        }
        parent
    }

    /// Every `StateDiffs` row on the backend as `(slot, root, base_root)`.
    fn beacon_diff_bases(backend: &Arc<dyn StorageBackend>) -> Vec<(u64, H256, H256)> {
        let view = backend.begin_read().expect("read view");
        view.prefix_iterator(Table::StateDiffs, &[])
            .expect("iterator")
            .map(|row| {
                let (key, value) = row.expect("row");
                let slot = u64::from_be_bytes(key[..8].try_into().unwrap());
                let root = H256::from_slice(&key[8..]);
                let (base_root, ..) =
                    crate::beacon_state_delta::unframe(&value).expect("a whole frame");
                (slot, root, base_root)
            })
            .collect()
    }

    #[test]
    fn every_beacon_diff_in_an_interval_names_the_intervals_snapshot() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let interval = ForkName::Electra.snapshot_interval();

        insert_beacon_chain(&mut store, 0..=interval, H256::ZERO);
        // Dropping the store joins the writer, which settles the backend.
        drop(store);

        let diffs = beacon_diff_bases(&backend);
        assert_eq!(
            diffs.len() as u64,
            interval - 1,
            "slots 1..interval are diffs"
        );
        for (slot, _, base_root) in diffs {
            assert_eq!(
                base_root,
                beacon_chain_root(0),
                "the diff at slot {slot} must name the snapshot, not its parent"
            );
        }
    }

    #[test]
    fn two_children_of_a_mid_interval_block_both_diff_against_the_snapshot() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let fork_parent = insert_beacon_chain(&mut store, 0..=5, H256::ZERO);

        // Two siblings of one parent: the second skips a slot, so the two
        // states differ. The writer's last-written state is the first sibling,
        // not the second's parent, so this is the fork-off-an-older-block path.
        let first = H256::from([100u8; 32]);
        let second = H256::from([101u8; 32]);
        let first_state = beacon_test_state_with_parent(6, fork_parent);
        let second_state = beacon_test_state_with_parent(7, fork_parent);
        let expected = [
            (first, first_state.to_ssz()),
            (second, second_state.to_ssz()),
        ];
        store
            .insert_signed_block(first, beacon_test_block(6, fork_parent))
            .expect("insert block");
        store
            .insert_state(first, first_state)
            .expect("insert state");
        store
            .insert_signed_block(second, beacon_test_block(7, fork_parent))
            .expect("insert block");
        store
            .insert_state(second, second_state)
            .expect("insert state");
        drop(store);

        let bases = beacon_diff_bases(&backend);
        for sibling in [first, second] {
            let (_, _, base_root) = bases
                .iter()
                .find(|(_, root, _)| *root == sibling)
                .expect("the sibling has a diff");
            assert_eq!(*base_root, beacon_chain_root(0));
        }

        let cold = beacon_test_store(backend);
        for (root, encoded) in expected {
            let state = cold.get_state(&root).expect("get").expect("present");
            assert_eq!(state.to_ssz(), encoded);
        }
    }

    #[test]
    fn a_restart_mid_interval_keeps_diffing_against_the_snapshot() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let interval = ForkName::Electra.snapshot_interval();
        let half = interval / 2;

        let mut store = beacon_test_store(backend.clone());
        let tip = insert_beacon_chain(&mut store, 0..=half, H256::ZERO);
        drop(store);

        // A fresh store has an empty snapshot memo and no last-written state,
        // so the next write has to find its snapshot by walking the frames.
        let mut store = beacon_test_store(backend.clone());
        insert_beacon_chain(&mut store, half + 1..=interval, tip);
        drop(store);

        let diffs = beacon_diff_bases(&backend);
        assert_eq!(diffs.len() as u64, interval - 1);
        for (slot, _, base_root) in diffs {
            assert_eq!(base_root, beacon_chain_root(0), "diff at slot {slot}");
        }

        let cold = beacon_test_store(backend);
        for slot in 0..=interval {
            let state = cold
                .get_state(&beacon_chain_root(slot))
                .expect("get")
                .expect("present");
            assert_eq!(state.slot(), slot);
        }
    }

    #[test]
    fn the_snapshot_walk_follows_old_parent_linked_rows_to_the_snapshot() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let (s, a, b) = (
            beacon_chain_root(10),
            beacon_chain_root(11),
            beacon_chain_root(12),
        );
        store
            .insert_signed_block(s, beacon_test_block(10, H256::ZERO))
            .expect("insert block");
        store
            .insert_signed_block(a, beacon_test_block(11, s))
            .expect("insert block");
        store
            .insert_signed_block(b, beacon_test_block(12, a))
            .expect("insert block");

        // Hand-written rows: S is a snapshot (no diff row), A diffs against S,
        // and B diffs against A, the way a parent-linked older build wrote it.
        let mut batch = backend.begin_write().expect("write batch");
        let snapshot = vec![(encode_slot_root_key(10, &s), b"snapshot".to_vec())];
        batch.put_batch(Table::States, snapshot).expect("put");
        let diffs = vec![
            (
                encode_slot_root_key(11, &a),
                crate::beacon_state_delta::frame(s, 11, 0, b""),
            ),
            (
                encode_slot_root_key(12, &b),
                crate::beacon_state_delta::frame(a, 12, 0, b""),
            ),
        ];
        batch.put_batch(Table::StateDiffs, diffs).expect("put");
        batch.commit().expect("commit");

        let view = backend.begin_read().expect("read view");
        for root in [s, a, b] {
            assert_eq!(
                crate::state_writer::nearest_snapshot_root(view.as_ref(), &root).unwrap(),
                Some(s)
            );
        }
        assert_eq!(
            crate::state_writer::nearest_snapshot_root(view.as_ref(), &H256::from([99u8; 32]))
                .unwrap(),
            None,
            "a root with no block has no snapshot"
        );
    }

    /// A store with a block, and no state, at each of `slots`, named by
    /// [`beacon_chain_root`], and the `StateDiffs` rows `rows` gives as
    /// `(slot, row)`.
    fn store_with_delta_rows(slots: std::ops::Range<u64>, rows: Vec<(u64, Vec<u8>)>) -> Store {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        for slot in slots {
            store
                .insert_signed_block(beacon_chain_root(slot), beacon_test_block(slot, H256::ZERO))
                .expect("insert block");
        }
        let rows = rows
            .into_iter()
            .map(|(slot, row)| (encode_slot_root_key(slot, &beacon_chain_root(slot)), row))
            .collect();
        let mut batch = backend.begin_write().expect("write batch");
        batch.put_batch(Table::StateDiffs, rows).expect("put");
        batch.commit().expect("commit");
        store
    }

    /// Why `root`'s state does not read, asked both ways a delta's base is
    /// followed: rebuilding the state, and finding the snapshot its children
    /// are to be written against. The two agree.
    fn corrupt_delta_reason(store: &Store, root: H256) -> String {
        let Err(Error::StateRebuild(read)) = store.get_state(&root) else {
            panic!("the state read must fail");
        };
        let view = store.backend.begin_read().expect("read view");
        let walked = crate::state_writer::nearest_snapshot_root(view.as_ref(), &root)
            .expect_err("the snapshot walk must fail");
        let reason = |err: &Error| match err {
            Error::CorruptState {
                root: named,
                reason,
            } if *named == root => reason.clone(),
            other => panic!("not a corrupt state: {other:?}"),
        };
        assert_eq!(reason(&read), reason(&walked));
        reason(&walked)
    }

    /// Frames that name each other, or themselves, as their base would have a
    /// walk go round for ever, collecting the same deltas each time.
    #[test]
    fn a_state_delta_not_based_on_an_earlier_block_is_an_error() {
        let frame = |base: u64, slot| {
            crate::beacon_state_delta::frame(beacon_chain_root(base), slot, 8, b"delta")
        };
        let store = store_with_delta_rows(
            1..5,
            vec![
                (1, frame(1, 1)),
                (2, frame(3, 2)),
                (3, frame(2, 3)),
                (4, frame(3, 4)),
            ],
        );
        for (slot, reason) in [
            (1, "a state delta at slot 1 is based on slot 1"),
            (2, "a state delta at slot 2 is based on slot 3"),
            (3, "a state delta at slot 2 is based on slot 3"),
            (4, "a state delta at slot 2 is based on slot 3"),
        ] {
            assert_eq!(
                corrupt_delta_reason(&store, beacon_chain_root(slot)),
                reason
            );
        }
    }

    /// The longest chain an older build linked parent by parent, one delta for
    /// each slot of an interval after its snapshot's, is still followed; one
    /// longer than any interval is refused, though every base in it is
    /// earlier.
    #[test]
    fn a_run_of_state_deltas_longer_than_an_interval_is_an_error() {
        let interval = ForkName::Electra.snapshot_interval();
        let last = interval + 1;
        let linked = |slot: u64| {
            let base = beacon_chain_root(slot - 1);
            (
                slot,
                crate::beacon_state_delta::frame(base, slot, 8, b"delta"),
            )
        };
        let store = store_with_delta_rows(0..last + 1, (1..=last).map(linked).collect());

        let view = store.backend.begin_read().expect("read view");
        for slot in [interval - 1, interval] {
            assert_eq!(
                crate::state_writer::nearest_snapshot_root(view.as_ref(), &beacon_chain_root(slot))
                    .expect("no longer than an interval"),
                Some(beacon_chain_root(0))
            );
        }
        drop(view);
        let reason = corrupt_delta_reason(&store, beacon_chain_root(last));
        assert!(reason.contains("lead to no snapshot"), "{reason}");
    }

    #[test]
    fn a_truncated_state_delta_is_an_error() {
        let store = store_with_delta_rows(1..3, vec![(1, vec![7; 47]), (2, Vec::new())]);
        for (slot, len) in [(1, 47), (2, 0)] {
            let reason = corrupt_delta_reason(&store, beacon_chain_root(slot));
            assert_eq!(
                reason,
                format!("a state delta of {len} bytes is shorter than its 48-byte header")
            );
        }
    }

    /// A block [`assert_written_whole_over`] stores without a state.
    const STATELESS_ROOT: H256 = H256([0xdd; 32]);

    /// The writer finds its snapshot through the parent's block row and, after
    /// a restart, its delta. When either is corrupt the state is written whole,
    /// and reads back; the writer's thread neither dies nor walks for ever.
    fn assert_written_whole_over(table: Table, key: impl Fn(&H256) -> Vec<u8>, row: Vec<u8>) {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let tip = insert_beacon_chain(&mut store, 0..=2, H256::ZERO);
        store
            .insert_signed_block(STATELESS_ROOT, beacon_test_block(1, H256::ZERO))
            .expect("insert block");
        drop(store);
        let mut batch = backend.begin_write().expect("write batch");
        batch.put_batch(table, vec![(key(&tip), row)]).expect("put");
        batch.commit().expect("commit");

        let mut store = beacon_test_store(backend.clone());
        insert_beacon_chain(&mut store, 3..=4, tip);
        drop(store);

        let bases = beacon_diff_bases(&backend);
        assert!(bases.iter().all(|(slot, ..)| *slot != 3), "slot 3 is whole");
        assert!(
            bases.contains(&(4, beacon_chain_root(4), beacon_chain_root(3))),
            "and what its child is diffed against"
        );
        let cold = beacon_test_store(backend);
        for slot in 3..=4 {
            let state = cold.get_state(&beacon_chain_root(slot)).expect("get");
            assert_eq!(state.expect("present").slot(), slot);
        }
    }

    #[test]
    fn a_state_over_a_corrupt_parent_delta_is_written_whole() {
        let looped = beacon_chain_root(2);
        let unknown = H256::from([0xee; 32]);
        for base in [looped, unknown, STATELESS_ROOT] {
            let row = crate::beacon_state_delta::frame(base, 2, 8, b"delta");
            let key = |tip: &H256| encode_slot_root_key(2, tip);
            assert_written_whole_over(Table::StateDiffs, key, row);
        }
    }

    #[test]
    fn a_state_over_a_corrupt_parent_block_row_is_written_whole() {
        let key = |tip: &H256| tip.to_ssz();
        assert_written_whole_over(Table::BlockHeaders, key, vec![0xff; 4]);
    }

    #[test]
    fn a_beacon_state_reconstructs_across_a_whole_snapshot_interval() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let interval = ForkName::Electra.snapshot_interval();

        // A chain one slot longer than the interval, so the reads cross a
        // snapshot boundary and the deltas have real work to do.
        let mut roots = Vec::new();
        let mut parent = H256::ZERO;
        for slot in 0..=interval {
            let root = H256::from([(slot + 1) as u8; 32]);
            let block = beacon_test_block(slot, parent);
            store
                .insert_signed_block(root, block)
                .expect("insert block");
            store
                .insert_state(root, beacon_test_state_with_parent(slot, parent))
                .expect("insert state");
            roots.push((root, slot));
            parent = root;
        }

        for (root, slot) in roots {
            let state = store.get_state(&root).expect("get").expect("present");
            assert_eq!(state.slot(), slot, "wrong state for root at slot {slot}");
        }
    }

    #[test]
    fn a_beacon_delta_chain_writes_snapshots_only_at_the_interval() {
        // The point of the delta layer: one snapshot per interval, not one per
        // block. A full mainnet snapshot per block is what this replaces.
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let interval = ForkName::Electra.snapshot_interval();

        let mut parent = H256::ZERO;
        for slot in 0..interval {
            let root = H256::from([(slot + 1) as u8; 32]);
            store
                .insert_signed_block(root, beacon_test_block(slot, parent))
                .expect("insert block");
            store
                .insert_state(root, beacon_test_state_with_parent(slot, parent))
                .expect("insert state");
            parent = root;
        }

        // Dropping the store joins the writer, which is what settles the
        // backend; counting rows against an unsettled writer would only make
        // this one-sided assertion easier to pass, not harder.
        drop(store);
        let view = backend.begin_read().expect("read view");
        let snapshots = view
            .prefix_iterator(Table::States, &[])
            .expect("iterator")
            .filter_map(Result::ok)
            .count();
        assert!(
            snapshots < interval as usize,
            "expected fewer snapshots than blocks, got {snapshots} for {interval} blocks"
        );
    }

    // ============ PayloadBuffer Tests ============

    fn make_proof() -> SingleMessageAggregate {
        use ethlambda_types::attestation::AggregationBits;
        SingleMessageAggregate::empty(AggregationBits::new())
    }

    /// Create a proof with a specific validator bit set (distinct participants).
    fn make_proof_for_validator(vid: usize) -> SingleMessageAggregate {
        use ethlambda_types::attestation::AggregationBits;
        let mut bits = AggregationBits::with_length(vid + 1).unwrap();
        bits.set(vid, true).unwrap();
        SingleMessageAggregate::empty(bits)
    }

    /// Create a proof with bits set for every validator in `vids`.
    fn make_proof_for_validators(vids: &[u64]) -> SingleMessageAggregate {
        use ethlambda_types::attestation::AggregationBits;
        let max = vids.iter().copied().max().unwrap_or(0) as usize;
        let mut bits = AggregationBits::with_length(max + 1).unwrap();
        for &v in vids {
            bits.set(v as usize, true).unwrap();
        }
        SingleMessageAggregate::empty(bits)
    }

    fn make_att_data(slot: u64) -> AttestationData {
        AttestationData {
            slot,
            head: Checkpoint::default(),
            target: Checkpoint::default(),
            source: Checkpoint::default(),
        }
    }

    #[test]
    fn payload_buffer_fifo_eviction() {
        let mut buf = PayloadBuffer::new(3);

        // Insert 3 distinct attestation data entries (different slots → different roots)
        for slot in 1..=3u64 {
            let data = make_att_data(slot);
            buf.push(HashedAttestationData::new(data), make_proof());
        }
        assert_eq!(buf.len(), 3);

        // Pushing a 4th should evict the oldest (slot 1)
        let data = make_att_data(4);
        buf.push(HashedAttestationData::new(data), make_proof());
        assert_eq!(buf.len(), 3);

        // The oldest (slot 1) should be gone
        let att_data_1 = make_att_data(1);
        assert!(!buf.data.contains_key(&att_data_1.hash_tree_root()));
    }

    #[test]
    fn payload_buffer_multiple_proofs_per_data() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data(1);
        let data_root = data.hash_tree_root();

        // Insert 3 proofs with distinct participants for the same attestation data
        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validator(0),
        );
        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validator(1),
        );
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validator(2),
        );

        // Should be 1 distinct data entry with 3 proofs
        assert_eq!(buf.len(), 1);
        assert_eq!(buf.data[&data_root].proofs.len(), 3);
    }

    #[test]
    fn payload_buffer_drain_empties_buffer() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data(1);

        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validator(0),
        );
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validator(1),
        );

        let drained = buf.drain();
        assert_eq!(drained.len(), 2); // 2 proofs flattened
        assert!(buf.data.is_empty());
        assert!(buf.order.is_empty());
    }

    #[test]
    fn promote_moves_new_to_known() {
        let mut store = Store::test_store();
        let data = make_att_data(1);
        let data_root = data.hash_tree_root();

        store.insert_new_aggregated_payload(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validator(0),
        );
        store.insert_new_aggregated_payload(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validator(1),
        );

        assert_eq!(store.new_payloads.lock().unwrap().len(), 1);
        assert_eq!(store.known_payloads.lock().unwrap().len(), 0);
        assert_eq!(store.extract_latest_new_attestations()[&0], data);
        assert_eq!(store.extract_latest_new_attestations()[&1], data);
        assert!(store.extract_latest_known_attestations().is_empty());

        store.promote_new_aggregated_payloads();

        assert_eq!(store.new_payloads.lock().unwrap().len(), 0);
        assert_eq!(store.known_payloads.lock().unwrap().len(), 1);
        assert!(store.extract_latest_new_attestations().is_empty());
        assert_eq!(store.extract_latest_known_attestations()[&0], data);
        assert_eq!(store.extract_latest_known_attestations()[&1], data);
        // The known buffer should have 2 proofs for this data
        assert_eq!(
            store.known_payloads.lock().unwrap().data[&data_root]
                .proofs
                .len(),
            2
        );
    }

    #[test]
    fn cloned_store_shares_payload_buffers() {
        let mut store = Store::test_store();
        let cloned = store.clone();
        let data = make_att_data(1);

        store.insert_new_aggregated_payload(HashedAttestationData::new(data), make_proof());

        // Modification on original should be visible in clone
        assert_eq!(cloned.new_payloads.lock().unwrap().len(), 1);

        store.promote_new_aggregated_payloads();

        assert_eq!(cloned.new_payloads.lock().unwrap().len(), 0);
        assert_eq!(cloned.known_payloads.lock().unwrap().len(), 1);
    }

    #[test]
    fn payload_buffer_push_superset_removes_strict_subset() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data(1);
        let data_root = data.hash_tree_root();

        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[1, 2]),
        );
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validators(&[1, 2, 3]),
        );

        assert_eq!(buf.total_proofs, 1);
        assert_eq!(buf.data[&data_root].proofs.len(), 1);
        let kept: HashSet<u64> = buf.data[&data_root].proofs[0]
            .participant_indices()
            .collect();
        assert_eq!(kept, HashSet::from([1, 2, 3]));
    }

    #[test]
    fn payload_buffer_push_subset_is_skipped() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data(1);
        let data_root = data.hash_tree_root();

        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[1, 2, 3]),
        );
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validators(&[1, 2]),
        );

        assert_eq!(buf.total_proofs, 1);
        assert_eq!(buf.data[&data_root].proofs.len(), 1);
        let kept: HashSet<u64> = buf.data[&data_root].proofs[0]
            .participant_indices()
            .collect();
        assert_eq!(kept, HashSet::from([1, 2, 3]));
    }

    #[test]
    fn payload_buffer_push_equal_participants_is_skipped() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data(1);
        let data_root = data.hash_tree_root();

        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[1, 2]),
        );
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validators(&[1, 2]),
        );

        assert_eq!(buf.total_proofs, 1);
        assert_eq!(buf.data[&data_root].proofs.len(), 1);
    }

    #[test]
    fn payload_buffer_push_incomparable_proofs_coexist() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data(1);
        let data_root = data.hash_tree_root();

        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[1, 2]),
        );
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validators(&[3, 4]),
        );

        assert_eq!(buf.total_proofs, 2);
        assert_eq!(buf.data[&data_root].proofs.len(), 2);
    }

    #[test]
    fn payload_buffer_push_superset_absorbs_multiple_subsets() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data(1);
        let data_root = data.hash_tree_root();

        // Three pairwise-incomparable singletons: all retained.
        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[1]),
        );
        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[2]),
        );
        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[3]),
        );
        assert_eq!(buf.total_proofs, 3);

        // Superset push absorbs all three at once.
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validators(&[1, 2, 3]),
        );

        assert_eq!(buf.total_proofs, 1);
        assert_eq!(buf.data[&data_root].proofs.len(), 1);
        // `order` still contains the single entry.
        assert_eq!(buf.order.len(), 1);
        assert_eq!(buf.order.front().copied(), Some(data_root));
    }

    #[test]
    fn payload_buffer_push_mixed_kept_and_removed() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data(1);
        let data_root = data.hash_tree_root();

        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[1, 2]),
        );
        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[5, 6]),
        );
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validators(&[1, 2, 3]),
        );

        assert_eq!(buf.total_proofs, 2);

        let sets: HashSet<Vec<u64>> = buf.data[&data_root]
            .proofs
            .iter()
            .map(|p| {
                let mut v: Vec<u64> = p.participant_indices().collect();
                v.sort_unstable();
                v
            })
            .collect();
        assert!(sets.contains(&vec![5, 6]));
        assert!(sets.contains(&vec![1, 2, 3]));
    }

    #[test]
    fn payload_buffer_push_empty_participants_subsumed_by_anything() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data(1);
        let data_root = data.hash_tree_root();

        // Empty-participant proof inserted first: anything that follows absorbs it.
        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[]),
        );
        assert_eq!(buf.total_proofs, 1);
        buf.push(
            HashedAttestationData::new(data.clone()),
            make_proof_for_validators(&[1, 2]),
        );
        assert_eq!(buf.total_proofs, 1);
        assert_eq!(
            buf.data[&data_root].proofs[0]
                .participant_indices()
                .collect::<Vec<u64>>(),
            vec![1, 2]
        );

        // Empty-participant proof pushed against existing non-empty: incoming is subsumed, skipped.
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validators(&[]),
        );
        assert_eq!(buf.total_proofs, 1);
    }

    #[test]
    fn payload_buffer_push_cross_data_root_independence() {
        let mut buf = PayloadBuffer::new(10);
        let data_a = make_att_data(1);
        let data_b = make_att_data(2);
        let root_a = data_a.hash_tree_root();
        let root_b = data_b.hash_tree_root();

        buf.push(
            HashedAttestationData::new(data_a),
            make_proof_for_validators(&[1, 2, 3]),
        );
        buf.push(
            HashedAttestationData::new(data_b),
            make_proof_for_validators(&[1, 2]),
        );

        // Different data_roots → no cross-entry subsumption.
        assert_eq!(buf.total_proofs, 2);
        assert_eq!(buf.data[&root_a].proofs.len(), 1);
        assert_eq!(buf.data[&root_b].proofs.len(), 1);
    }

    #[test]
    fn payload_buffer_push_fifo_eviction_uses_total_proofs() {
        let mut buf = PayloadBuffer::new(2);
        let data_a = make_att_data(1);
        let data_b = make_att_data(2);
        let data_c = make_att_data(3);
        let root_a = data_a.hash_tree_root();
        let root_c = data_c.hash_tree_root();

        buf.push(
            HashedAttestationData::new(data_a),
            make_proof_for_validators(&[1]),
        );
        buf.push(
            HashedAttestationData::new(data_b),
            make_proof_for_validators(&[2, 3]),
        );
        // total_proofs == 3, over capacity → evict oldest (root_a).
        // Pushing a third distinct data_root triggers eviction via capacity.
        buf.push(
            HashedAttestationData::new(data_c),
            make_proof_for_validators(&[4]),
        );

        assert!(!buf.data.contains_key(&root_a));
        assert!(buf.data.contains_key(&root_c));
        assert_eq!(buf.total_proofs, 2);
    }

    #[test]
    fn payload_buffer_prune_drops_entries_with_finalized_target() {
        let mut buf = PayloadBuffer::new(10);
        let target_a = H256([0xaa; 32]);
        let target_b = H256([0xbb; 32]);
        let target_c = H256([0xcc; 32]);

        // Three entries at different target slots: 3, 5, 7.
        let data_3 = make_att_data_for_target(3, target_a);
        let data_5 = make_att_data_for_target(5, target_b);
        let data_7 = make_att_data_for_target(7, target_c);
        let root_3 = data_3.hash_tree_root();
        let root_5 = data_5.hash_tree_root();
        let root_7 = data_7.hash_tree_root();

        buf.push(
            HashedAttestationData::new(data_3),
            make_proof_for_validators(&[0]),
        );
        buf.push(
            HashedAttestationData::new(data_5),
            make_proof_for_validators(&[1, 2]),
        );
        buf.push(
            HashedAttestationData::new(data_7),
            make_proof_for_validators(&[3]),
        );
        assert_eq!(buf.total_proofs, 3);

        // Finalized slot 5 prunes targets 3 and 5 (≤ 5), keeps target 7.
        let pruned = buf.prune(5);
        assert_eq!(pruned, 2);
        assert!(!buf.data.contains_key(&root_3));
        assert!(!buf.data.contains_key(&root_5));
        assert!(buf.data.contains_key(&root_7));
        assert_eq!(buf.total_proofs, 1);
        assert_eq!(buf.order.len(), 1);
        assert_eq!(buf.order.front(), Some(&root_7));
    }

    #[test]
    fn payload_buffer_prune_noop_when_nothing_stale() {
        let mut buf = PayloadBuffer::new(10);
        let data = make_att_data_for_target(10, H256([0xaa; 32]));
        buf.push(
            HashedAttestationData::new(data),
            make_proof_for_validators(&[0]),
        );

        let pruned = buf.prune(5);
        assert_eq!(pruned, 0);
        assert_eq!(buf.total_proofs, 1);
        assert_eq!(buf.order.len(), 1);
    }

    #[test]
    fn store_prune_stale_aggregated_payloads_clears_both_buffers() {
        let mut store = Store::test_store();

        let stale = make_att_data_for_target(2, H256([0xaa; 32]));
        let fresh = make_att_data_for_target(10, H256([0xbb; 32]));

        store.insert_new_aggregated_payload(
            HashedAttestationData::new(stale.clone()),
            make_proof_for_validators(&[0]),
        );
        store.insert_known_aggregated_payloads_batch(vec![(
            HashedAttestationData::new(stale),
            make_proof_for_validators(&[1]),
        )]);
        store.insert_new_aggregated_payload(
            HashedAttestationData::new(fresh.clone()),
            make_proof_for_validators(&[2]),
        );
        store.insert_known_aggregated_payloads_batch(vec![(
            HashedAttestationData::new(fresh),
            make_proof_for_validators(&[3]),
        )]);

        assert_eq!(store.new_aggregated_payloads_count(), 2);
        assert_eq!(store.known_aggregated_payloads_count(), 2);

        // Finalized slot 5: stale (target.slot == 2) is dropped from both buffers.
        let pruned = store.prune_stale_aggregated_payloads(5);
        assert_eq!(pruned, 2);
        assert_eq!(store.new_aggregated_payloads_count(), 1);
        assert_eq!(store.known_aggregated_payloads_count(), 1);
    }

    #[test]
    fn known_votes_survive_payload_fifo_eviction() {
        let mut store = Store::test_store();
        let vote = make_att_data_for_target(100, root(100));
        let vote_root = vote.hash_tree_root();

        store.insert_known_aggregated_payloads_batch(vec![(
            HashedAttestationData::new(vote.clone()),
            make_proof_for_validator(0),
        )]);

        for i in 0..=AGGREGATED_PAYLOAD_CAP {
            let slot = i as u64 + 1;
            let data = make_att_data_for_target(slot, root(1_000 + slot));
            store.insert_known_aggregated_payloads_batch(vec![(
                HashedAttestationData::new(data),
                make_proof_for_validator(1),
            )]);
        }

        assert!(
            !store
                .known_payloads
                .lock()
                .unwrap()
                .data
                .contains_key(&vote_root)
        );
        assert_eq!(store.extract_latest_known_attestations()[&0], vote);
    }

    #[test]
    fn known_votes_survive_finalized_payload_pruning() {
        let mut store = Store::test_store();
        let stale = make_att_data_for_target(2, root(2));
        let fresh = make_att_data_for_target(10, root(10));

        store.insert_known_aggregated_payloads_batch(vec![(
            HashedAttestationData::new(stale.clone()),
            make_proof_for_validator(0),
        )]);
        store.insert_known_aggregated_payloads_batch(vec![(
            HashedAttestationData::new(fresh.clone()),
            make_proof_for_validator(1),
        )]);

        assert_eq!(store.prune_stale_aggregated_payloads(5), 1);
        let votes = store.extract_latest_known_attestations();
        assert_eq!(votes[&0], stale);
        assert_eq!(votes[&1], fresh);
    }

    /// Build an attestation message at `slot` whose target points at `target_root`,
    /// distinct from the default zero target so two such datas have different roots.
    fn make_att_data_for_target(slot: u64, target_root: H256) -> AttestationData {
        AttestationData {
            slot,
            head: Checkpoint::default(),
            target: Checkpoint {
                root: target_root,
                slot,
            },
            source: Checkpoint::default(),
        }
    }

    /// `drain` must hand back entries in insertion order so that
    /// `promote_new_aggregated_payloads` lands them in known_payloads in the
    /// same order, preserving same-slot equivocation semantics through the
    /// new → known migration.
    #[test]
    fn drain_preserves_insertion_order() {
        let target_a = H256([0xaa; 32]);
        let target_b = H256([0xbb; 32]);
        let target_c = H256([0xcc; 32]);
        let data_a = make_att_data_for_target(1, target_a);
        let data_b = make_att_data_for_target(2, target_b);
        let data_c = make_att_data_for_target(3, target_c);

        let mut buf = PayloadBuffer::new(10);
        buf.push(HashedAttestationData::new(data_a), make_proof());
        buf.push(HashedAttestationData::new(data_b), make_proof());
        buf.push(HashedAttestationData::new(data_c), make_proof());

        let drained = buf.drain();
        let slots: Vec<u64> = drained.iter().map(|(h, _)| h.data().slot).collect();
        assert_eq!(slots, vec![1, 2, 3]);
        assert!(buf.data.is_empty());
        assert!(buf.order.is_empty());
        assert_eq!(buf.total_proofs, 0);
    }

    // ============ GossipSignatureBuffer Tests ============

    fn make_dummy_sig() -> ValidatorSignature {
        // These tests never check signature validity, only that a signature
        // decodes and carries through the buffers. An all-zero blob is a
        // structurally valid (unverifiable) XMSS signature.
        use ethlambda_types::attestation::SIGNATURE_SIZE;
        ValidatorSignature::from_bytes(&vec![0u8; SIGNATURE_SIZE])
            .expect("all-zero test signature decodes")
    }

    #[test]
    fn gossip_buffer_fifo_eviction() {
        // Capacity of 3 signatures total
        let mut buf = GossipSignatureBuffer::new(3);

        // Insert 3 sigs across 3 data_roots (1 sig each)
        for slot in 1..=3u64 {
            let data = make_att_data(slot);
            buf.insert(HashedAttestationData::new(data), 0, make_dummy_sig());
        }
        assert_eq!(buf.total_signatures(), 3);
        assert_eq!(buf.len(), 3);

        // Insert a 4th — should evict the oldest (slot 1)
        let data4 = make_att_data(4);
        buf.insert(HashedAttestationData::new(data4), 0, make_dummy_sig());
        assert_eq!(buf.total_signatures(), 3);
        assert_eq!(buf.len(), 3);

        // Slot 1 should be gone
        let slot1_root = HashedAttestationData::new(make_att_data(1)).root();
        assert!(!buf.data.contains_key(&slot1_root));

        // Slots 2, 3, 4 should remain
        let slot2_root = HashedAttestationData::new(make_att_data(2)).root();
        let slot4_root = HashedAttestationData::new(make_att_data(4)).root();
        assert!(buf.data.contains_key(&slot2_root));
        assert!(buf.data.contains_key(&slot4_root));
    }

    #[test]
    fn gossip_buffer_dedup_last_write_wins() {
        let mut buf = GossipSignatureBuffer::new(100);
        let data = make_att_data(1);
        let hashed = HashedAttestationData::new(data);

        buf.insert(hashed.clone(), 0, make_dummy_sig());
        buf.insert(hashed.clone(), 0, make_dummy_sig());

        // Last-write-wins: overwrites the signature but count stays at 1
        assert_eq!(buf.total_signatures(), 1);
        assert_eq!(buf.len(), 1);
    }

    #[test]
    fn gossip_buffer_multiple_validators_per_root() {
        let mut buf = GossipSignatureBuffer::new(100);
        let data = make_att_data(1);

        buf.insert(
            HashedAttestationData::new(data.clone()),
            0,
            make_dummy_sig(),
        );
        buf.insert(
            HashedAttestationData::new(data.clone()),
            1,
            make_dummy_sig(),
        );
        buf.insert(
            HashedAttestationData::new(data.clone()),
            2,
            make_dummy_sig(),
        );

        assert_eq!(buf.total_signatures(), 3);
        assert_eq!(buf.len(), 1); // One data_root
    }

    #[test]
    fn gossip_buffer_delete_cleans_up() {
        let mut buf = GossipSignatureBuffer::new(100);
        let data = make_att_data(1);
        let root = HashedAttestationData::new(data.clone()).root();

        buf.insert(
            HashedAttestationData::new(data.clone()),
            0,
            make_dummy_sig(),
        );
        buf.insert(
            HashedAttestationData::new(data.clone()),
            1,
            make_dummy_sig(),
        );
        assert_eq!(buf.total_signatures(), 2);

        // Delete one sig — root should remain
        buf.delete(&[(0, root)]);
        assert_eq!(buf.total_signatures(), 1);
        assert_eq!(buf.len(), 1);

        // Delete last sig — root should be fully removed
        buf.delete(&[(1, root)]);
        assert_eq!(buf.total_signatures(), 0);
        assert_eq!(buf.len(), 0);
        assert!(buf.order.is_empty());
    }

    #[test]
    fn gossip_buffer_prune_by_slot() {
        let mut buf = GossipSignatureBuffer::new(100);

        // Insert sigs at slots 1, 2, 3, 4, 5
        for slot in 1..=5u64 {
            buf.insert(
                HashedAttestationData::new(make_att_data(slot)),
                0,
                make_dummy_sig(),
            );
        }
        assert_eq!(buf.total_signatures(), 5);

        // Prune slots <= 3
        let pruned = buf.prune(3);
        assert_eq!(pruned, 3);
        assert_eq!(buf.total_signatures(), 2);
        assert_eq!(buf.len(), 2);
        assert_eq!(buf.order.len(), 2);
    }

    #[test]
    fn gossip_buffer_eviction_removes_whole_root() {
        // Capacity of 4 signatures
        let mut buf = GossipSignatureBuffer::new(4);

        // Slot 1: 3 validators
        let data1 = make_att_data(1);
        buf.insert(
            HashedAttestationData::new(data1.clone()),
            0,
            make_dummy_sig(),
        );
        buf.insert(
            HashedAttestationData::new(data1.clone()),
            1,
            make_dummy_sig(),
        );
        buf.insert(
            HashedAttestationData::new(data1.clone()),
            2,
            make_dummy_sig(),
        );

        // Slot 2: 1 validator
        let data2 = make_att_data(2);
        buf.insert(
            HashedAttestationData::new(data2.clone()),
            0,
            make_dummy_sig(),
        );
        assert_eq!(buf.total_signatures(), 4);

        // Insert slot 3 — should evict slot 1 (3 sigs), now total = 2
        let data3 = make_att_data(3);
        buf.insert(HashedAttestationData::new(data3), 0, make_dummy_sig());

        let slot1_root = HashedAttestationData::new(data1).root();
        assert!(!buf.data.contains_key(&slot1_root));
        assert_eq!(buf.total_signatures(), 2); // slot 2 (1) + slot 3 (1)
        assert_eq!(buf.len(), 2);
    }

    /// `Store::from_anchor_state` writes the header but no `BlockProof`
    /// row for the slot-0 anchor. `get_signed_block` must synthesize an empty
    /// proof so the genesis block can still be served on BlocksByRoot /
    /// `/lean/v0/blocks/finalized`.
    #[test]
    fn get_signed_block_synthesizes_blank_proof_for_genesis_anchor() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        let head_root = store.head().expect("head root must exist");
        let signed = store
            .get_signed_block(&head_root)
            .expect("genesis block must be retrievable with synthetic proof")
            .expect("genesis block must be retrievable with synthetic proof");
        let SignedBeaconBlock::Lean(signed) = signed else {
            panic!("a lean store must read back a lean block");
        };

        assert_eq!(signed.message.slot, 0);
        assert_eq!(signed.proof, MultiMessageAggregate::default());
    }

    /// The raw read is what decoding and encoding again would give, on both
    /// chains: a beacon row's bytes after its tag, under that tag's fork, and
    /// a lean block reassembled from its tables. An absent root is `None`.
    #[test]
    fn the_raw_block_read_is_the_decoded_blocks_encoding() {
        let mut beacon = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let block = beacon_test_block(3, H256::repeat_byte(1));
        let root = block.message_hash_tree_root();
        beacon.insert_signed_block(root, block.clone()).unwrap();
        assert_eq!(
            beacon.get_signed_block_raw_ssz(&root).unwrap(),
            Some((block.fork_name(), block.to_ssz()))
        );
        assert_eq!(
            beacon
                .get_signed_block_raw_ssz(&H256::repeat_byte(9))
                .unwrap(),
            None
        );

        let lean = Store::from_anchor_state(
            Arc::new(InMemoryBackend::new()),
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let head = lean.head().expect("head root must exist");
        let decoded = lean.get_signed_block(&head).unwrap().unwrap();
        assert_eq!(
            lean.get_signed_block_raw_ssz(&head).unwrap(),
            Some((ForkName::Lean, decoded.to_ssz()))
        );
    }

    /// One block of each of several fork shapes, at distinct slots so their
    /// roots differ.
    fn raw_read_test_blocks() -> Vec<SignedBeaconBlock> {
        use ethlambda_types::beacon::containers::{altair, electra, gloas};

        let electra_block = |slot| electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 9,
                parent_root: root(3),
                state_root: root(4),
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        };
        vec![
            beacon_test_block(10, root(1)),
            SignedBeaconBlock::Altair(altair::SignedBeaconBlock {
                message: altair::BeaconBlock {
                    slot: 11,
                    proposer_index: 3,
                    parent_root: root(1),
                    state_root: root(2),
                    body: Default::default(),
                },
                signature: Default::default(),
            }),
            SignedBeaconBlock::Electra(electra_block(12)),
            SignedBeaconBlock::Fulu(electra_block(13)),
            SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
                message: gloas::BeaconBlock {
                    slot: 14,
                    proposer_index: 5,
                    parent_root: root(6),
                    state_root: root(7),
                    body: gloas::BeaconBlockBody::empty(),
                },
                signature: Default::default(),
            }),
        ]
    }

    /// Writes `row` as `root`'s `BlockHeaders` value behind the store's back,
    /// as a corrupted or rewritten row would be; `None` deletes the row.
    fn put_raw_block_row(store: &Store, root: H256, row: Option<Vec<u8>>) {
        let mut batch = store.backend.begin_write().unwrap();
        match row {
            Some(row) => batch
                .put_batch(Table::BlockHeaders, vec![(root.to_ssz(), row)])
                .unwrap(),
            None => batch
                .delete_batch(Table::BlockHeaders, vec![root.to_ssz()])
                .unwrap(),
        }
        batch.commit().unwrap();
    }

    fn kept_raw_block_row(store: &Store, root: &H256) -> Option<Arc<[u8]>> {
        store.validated_raw_blocks().entries.peek(root).cloned()
    }

    /// Every fork's row is decoded on its first raw read and kept, byte for
    /// byte, so a repeat read is answered from the comparison alone; both give
    /// the block's own encoding under its fork. The cache is shared by clones.
    #[test]
    fn a_raw_block_read_decodes_a_row_once_and_keeps_it() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let clone = store.clone();
        let blocks = raw_read_test_blocks();
        let forks: BTreeSet<ForkName> = blocks.iter().map(|b| b.fork_name()).collect();
        assert_eq!(forks.len(), blocks.len(), "one block per fork: {forks:?}");
        for block in &blocks {
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block.clone()).unwrap();
            let expected = Some((block.fork_name(), block.to_ssz()));

            assert_eq!(kept_raw_block_row(&store, &root), None);
            assert_eq!(store.get_signed_block_raw_ssz(&root).unwrap(), expected);
            let kept = kept_raw_block_row(&store, &root).expect("a decoded row is kept");
            assert_eq!(kept.as_ref(), encode_beacon_block_value(block).as_slice());

            // A hit, through a clone sharing the cache.
            assert_eq!(clone.get_signed_block_raw_ssz(&root).unwrap(), expected);
            // The JSON path agrees on the same row.
            assert_eq!(store.get_signed_block(&root).unwrap().as_ref(), Some(block));
        }
    }

    /// A row that does not decode is `CorruptBlock` on the raw read as on the
    /// decoding one, and is never kept: empty, an unknown tag, lean's tag,
    /// a truncated payload, and garbage under a real tag.
    #[test]
    fn a_corrupt_raw_block_row_is_refused_and_never_kept() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let block = beacon_test_block(10, root(1));
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block.clone()).unwrap();
        let valid = encode_beacon_block_value(&block);
        let truncated = valid[..valid.len() - 1].to_vec();
        let garbage = vec![ForkName::Phase0.selector(), 0xff, 0xff, 0xff];
        for payload in [&truncated[1..], &garbage[1..]] {
            assert!(
                SignedBeaconBlock::from_ssz(ForkName::Phase0, payload).is_err(),
                "the payload must not decode for this test to mean anything"
            );
        }
        let lean_tagged = [&[ForkName::Lean.selector()][..], &valid[1..]].concat();
        let unknown_tagged = [&[0xee_u8][..], &valid[1..]].concat();
        for row in [Vec::new(), unknown_tagged, lean_tagged, truncated, garbage] {
            put_raw_block_row(&store, root, Some(row.clone()));
            assert!(
                matches!(
                    store.get_signed_block_raw_ssz(&root),
                    Err(Error::CorruptBlock(r)) if r == root
                ),
                "row {row:?}"
            );
            assert!(
                matches!(store.get_signed_block(&root), Err(Error::CorruptBlock(_))),
                "the JSON path refuses row {row:?} too"
            );
            assert_eq!(kept_raw_block_row(&store, &root), None, "row {row:?}");
        }
    }

    /// The cache never answers for a row that changed after it was kept: a
    /// corrupted row is refused (and dropped from the cache), a row rewritten
    /// with another valid block is served as that block, a deleted row is
    /// absent, and a repaired row is served again.
    #[test]
    fn a_raw_block_read_never_serves_a_kept_row_that_changed() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let blocks = raw_read_test_blocks();
        let block = &blocks[0];
        let other = &blocks[2];
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block.clone()).unwrap();
        let valid = encode_beacon_block_value(block);
        let expected = Some((block.fork_name(), block.to_ssz()));
        assert_eq!(store.get_signed_block_raw_ssz(&root).unwrap(), expected);

        // Corrupted after warming.
        put_raw_block_row(&store, root, Some(valid[..valid.len() - 1].to_vec()));
        assert!(matches!(
            store.get_signed_block_raw_ssz(&root),
            Err(Error::CorruptBlock(_))
        ));
        assert_eq!(kept_raw_block_row(&store, &root), None);

        // Repaired.
        put_raw_block_row(&store, root, Some(valid.clone()));
        assert_eq!(store.get_signed_block_raw_ssz(&root).unwrap(), expected);

        // Rewritten with another fork's valid block: served as that block.
        put_raw_block_row(&store, root, Some(encode_beacon_block_value(other)));
        assert_eq!(
            store.get_signed_block_raw_ssz(&root).unwrap(),
            Some((other.fork_name(), other.to_ssz()))
        );
        put_raw_block_row(&store, root, Some(valid.clone()));
        assert_eq!(store.get_signed_block_raw_ssz(&root).unwrap(), expected);

        // Deleted after warming.
        assert!(kept_raw_block_row(&store, &root).is_some());
        put_raw_block_row(&store, root, None);
        assert_eq!(store.get_signed_block_raw_ssz(&root).unwrap(), None);
        assert_eq!(kept_raw_block_row(&store, &root), None);

        // Repaired again.
        put_raw_block_row(&store, root, Some(valid));
        assert_eq!(store.get_signed_block_raw_ssz(&root).unwrap(), expected);
    }

    /// The cache holds at most its budget, evicting the least recently used
    /// rows, keeps no row longer than its per-row limit (and drops what it kept
    /// for that root), and accounts for a replaced row's length.
    #[test]
    fn the_validated_raw_block_cache_stays_within_its_byte_budget() {
        let row = |byte: u8, len: usize| Arc::<[u8]>::from(vec![byte; len]);
        let mut cache = ValidatedRawBlockCache::new(10, 6);
        cache.insert(root(1), row(1, 4));
        cache.insert(root(2), row(2, 4));
        assert_eq!(cache.bytes, 8);
        // Root 1 becomes the most recently used, so root 2 is evicted.
        assert!(cache.get(&root(1)).is_some());
        cache.insert(root(3), row(3, 4));
        assert_eq!(cache.bytes, 8);
        assert!(cache.get(&root(2)).is_none());
        assert!(cache.get(&root(1)).is_some() && cache.get(&root(3)).is_some());

        // Replacing a row counts the new length only.
        cache.insert(root(3), row(3, 6));
        assert_eq!(cache.bytes, 10);
        assert_eq!(cache.entries.len(), 2);
        // One more byte than the budget evicts the oldest (root 1).
        cache.insert(root(4), row(4, 1));
        assert_eq!(cache.bytes, 7);
        assert!(cache.get(&root(1)).is_none());

        // A row past the per-row limit is not kept, and drops the old one.
        cache.insert(root(3), row(3, 7));
        assert!(cache.get(&root(3)).is_none());
        assert_eq!(cache.bytes, 1);
        cache.remove(&root(4));
        assert_eq!((cache.bytes, cache.entries.len()), (0, 0));

        // Through the store: a budget one byte short of every row keeps all
        // but the least recently read, and an evicted row is decoded again
        // rather than refused.
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let blocks = raw_read_test_blocks();
        let rows: Vec<usize> = blocks
            .iter()
            .map(|b| encode_beacon_block_value(b).len())
            .collect();
        let budget = rows.iter().sum::<usize>() - 1;
        *store.validated_raw_blocks() = ValidatedRawBlockCache::new(budget, budget);
        let roots: Vec<H256> = blocks
            .iter()
            .map(|block| {
                let root = block.message_hash_tree_root();
                store.insert_signed_block(root, block.clone()).unwrap();
                root
            })
            .collect();
        for _ in 0..2 {
            for (block, root) in blocks.iter().zip(&roots) {
                assert_eq!(
                    store.get_signed_block_raw_ssz(root).unwrap(),
                    Some((block.fork_name(), block.to_ssz()))
                );
                let cache = store.validated_raw_blocks();
                assert!(cache.bytes <= budget);
                assert_eq!(
                    cache.bytes,
                    cache
                        .entries
                        .iter()
                        .map(|(_, row)| row.len())
                        .sum::<usize>()
                );
                assert!(cache.entries.contains(root));
            }
        }
        // Every row was read, but they do not all fit: the cache gave one up.
        let cache = store.validated_raw_blocks();
        assert!(cache.entries.len() < blocks.len());
    }

    /// The synthesis branch must be confined to the slot-0 anchor: a
    /// non-genesis block whose `BlockProof` row is missing is treated
    /// as storage corruption and surfaces as `None`, not a fabricated block.
    #[test]
    fn get_signed_block_returns_none_for_non_genesis_with_missing_proof() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());

        // Hand-insert a slot-1 header (and empty body, via `EMPTY_BODY_ROOT`)
        // but skip the `BlockProof` row. This mimics the corruption case
        // the guard is meant to catch, without going through the normal
        // `insert_signed_block` write path which always writes all three rows.
        let header = BlockHeader {
            slot: 1,
            proposer_index: 0,
            parent_root: H256::ZERO,
            state_root: H256::ZERO,
            body_root: *EMPTY_BODY_ROOT,
        };
        let root = header.hash_tree_root();
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::BlockHeaders, vec![(root.to_ssz(), header.to_ssz())])
            .expect("put header");
        batch.commit().expect("commit");

        let store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        assert!(
            store
                .get_signed_block(&root)
                .expect("Failed to get signed block")
                .is_none()
        );
    }

    /// The bootstrap anchor is stored as a full snapshot in `States`, the base of
    /// every diff chain that reconstruction terminates at.
    #[test]
    fn from_anchor_state_stores_bootstrap_snapshot() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        let anchor_root = store.head().expect("Failed to get head block root");
        assert!(has_state_row(
            backend.as_ref(),
            Table::States,
            0,
            &anchor_root
        ));
    }

    // ============ from_db_state Tests ============

    #[test]
    fn from_db_state_is_none_on_an_untouched_backend() {
        let backend = Arc::new(InMemoryBackend::new());

        assert!(Store::from_db_state(backend).unwrap().is_none());
    }

    #[test]
    fn from_db_state_loads_a_lean_directory_as_lean() {
        let backend = Arc::new(InMemoryBackend::new());
        Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(0, Vec::new()),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        let store = Store::from_db_state(backend).unwrap().unwrap();

        assert_eq!(store.chain(), Chain::Lean);
    }

    /// A beacon directory loads rather than erroring: judging whether it is
    /// the chain the caller wanted is the caller's job now.
    #[test]
    fn from_db_state_loads_a_beacon_directory_as_beacon() {
        let backend = Arc::new(InMemoryBackend::new());
        let anchor = BeaconCheckpoint {
            epoch: 0,
            root: H256::from([1u8; 32]),
        };
        Store::init_beacon(
            backend.clone(),
            1_606_824_023,
            Config::mainnet(),
            anchor.root,
            Store::beacon_checkpoint_as_stored(anchor),
            0,
        );

        let mut store = Store::from_db_state(backend).unwrap().unwrap();

        assert_eq!(store.chain(), Chain::Beacon);
        assert_eq!(store.config().genesis_time, 1_606_824_023);

        // `init_beacon` alone seeds the head at the checkpoint root before
        // the anchor block/state pair that follows it is ever inserted, so
        // `repair_head` must leave a directory shaped exactly like this one
        // alone rather than reporting corruption; see its doc. Pinned here,
        // on purpose, rather than left to be covered incidentally by
        // whichever other test happens to build this shape.
        store.repair_head().expect("repair head leaves this alone");
        assert_eq!(store.head().expect("head"), anchor.root);
    }

    /// A beacon directory over `config`, as `init_beacon` writes one.
    fn beacon_directory(config: Config) -> Arc<InMemoryBackend> {
        let backend = Arc::new(InMemoryBackend::new());
        let anchor = BeaconCheckpoint {
            epoch: 0,
            root: H256::from([1u8; 32]),
        };
        Store::init_beacon(
            backend.clone(),
            1_606_824_023,
            config,
            anchor.root,
            Store::beacon_checkpoint_as_stored(anchor),
            0,
        );
        backend
    }

    fn scheduled_config() -> Config {
        use ethlambda_types::beacon::config::GasLimitScheduleEntry;
        let mut config = Config::mainnet();
        config.gas_limit_schedule = vec![GasLimitScheduleEntry {
            epoch: 100,
            gas_limit: 200_000_000,
        }]
        .into();
        config
    }

    /// Every `CONFIG_ROWS` key is written at bootstrap and read back on a
    /// resume, and none is reported missing.
    #[test]
    fn a_config_key_stored_in_its_own_row_is_read_back() {
        let scheduled = scheduled_config();
        let backend = beacon_directory(scheduled.clone());

        let store = Store::from_db_state(backend).unwrap().unwrap();

        assert_eq!(
            store.config().gas_limit_schedule,
            scheduled.gas_limit_schedule
        );
        let (filled, missing) = store.fill_missing_config_keys(&Config::mainnet());
        assert!(missing.is_empty(), "{missing:?}");
        assert_eq!(filled.gas_limit_schedule, scheduled.gas_limit_schedule);

        // An empty schedule is written as a row too, so every later resume
        // finds it rather than adding it again.
        let mut empty = Config::mainnet();
        empty.gas_limit_schedule = Default::default();
        let unscheduled = Store::from_db_state(beacon_directory(empty))
            .unwrap()
            .unwrap();
        let (filled, missing) = unscheduled.fill_missing_config_keys(&scheduled);
        assert!(missing.is_empty(), "{missing:?}");
        assert!(filled.gas_limit_schedule.is_empty());
    }

    /// A directory written before a key's row existed loads, reports the key
    /// missing, and takes its value from the supplied config. Its `config`
    /// row is the same bytes an older build wrote and reads.
    #[test]
    fn a_directory_that_predates_a_config_row_reports_the_key_missing() {
        let scheduled = scheduled_config();
        let backend = beacon_directory(scheduled.clone());
        let config_row = backend
            .begin_read()
            .unwrap()
            .get(Table::Metadata, KEY_CONFIG)
            .unwrap()
            .expect("config row");
        assert_eq!(
            config_row,
            Config::mainnet().to_ssz(),
            "the config row does not carry the schedule"
        );
        let mut batch = backend.begin_write().unwrap();
        let keys = CONFIG_ROWS.iter().map(|row| row.key.to_vec()).collect();
        batch.delete_batch(Table::Metadata, keys).unwrap();
        batch.commit().unwrap();

        let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
        assert!(store.config().gas_limit_schedule.is_empty());
        let (filled, missing) = store.fill_missing_config_keys(&scheduled);
        assert_eq!(
            missing,
            [
                "GAS_LIMIT_SCHEDULE",
                "MIN_TRANSACTION_GAS",
                "ATTESTER_SLASHINGS_DISABLED_EPOCH"
            ]
        );
        assert_eq!(filled, scheduled);

        // What a resume does next: the file's config, rows included.
        store.replace_config(scheduled.clone());
        let reopened = Store::from_db_state(backend).unwrap().unwrap();
        assert_eq!(
            reopened.config().gas_limit_schedule,
            scheduled.gas_limit_schedule
        );
        assert!(
            reopened
                .fill_missing_config_keys(&Config::mainnet())
                .1
                .is_empty()
        );
    }

    #[test]
    fn a_store_hands_back_the_runtime_config_it_persisted() {
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(7, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        // Returned by value behind an Arc, so a caller can hold it across the
        // &mut Store that every beacon fork-choice entry point takes.
        let config = store.config();
        assert_eq!(config.genesis_time, 7);

        // A lean store's config is the lean preset: no beacon fork ever reads
        // as activated, which is what stops a beacon-shaped gate firing here.
        assert_eq!(
            config.altair_fork_epoch,
            ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH
        );

        // And it survives a reopen through Metadata["config"].
        let reopened = Store::from_db_state(backend)
            .expect("reopen")
            .expect("populated directory");
        assert_eq!(reopened.config().genesis_time, 7);
    }

    #[test]
    fn a_replaced_config_is_served_and_survives_a_reopen() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(7, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        let mut config = (*store.config()).clone();
        config.fulu_fork_epoch = 100;
        store.replace_config(config);
        assert_eq!(store.config().fulu_fork_epoch, 100);

        let reopened = Store::from_db_state(backend)
            .expect("reopen")
            .expect("populated directory");
        assert_eq!(reopened.config().fulu_fork_epoch, 100);
    }

    #[test]
    #[should_panic(expected = "only handle to the cached config")]
    fn replacing_the_config_of_a_cloned_store_panics() {
        let mut store = Store::from_anchor_state(
            Arc::new(InMemoryBackend::new()),
            State::from_genesis(7, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        // The clone would go on serving the old config.
        let _clone = store.clone();
        let config = (*store.config()).clone();
        store.replace_config(config);
    }

    // ============ Beacon Fork-Choice Scratch Tests ============

    #[test]
    fn fork_choice_scratch_is_shared_across_store_clones() {
        let store = Store::test_store();
        let mut clone = store.clone();

        // Shared behind a mutex like the payload buffers, so a handler holding
        // one clone sees what another wrote.
        clone.set_proposer_boost_root(H256::from([9u8; 32]));
        assert_eq!(store.proposer_boost_root(), H256::from([9u8; 32]));

        clone.insert_equivocating_index(42);
        assert!(store.is_equivocating(42));
        assert!(!store.is_equivocating(43));

        clone.set_block_timeliness(H256::from([1u8; 32]), [true, false]);
        assert_eq!(
            store.block_timeliness(&H256::from([1u8; 32])),
            Some([true, false])
        );
        assert_eq!(store.block_timeliness(&H256::from([2u8; 32])), None);
    }

    /// An envelope for `root` with every field at its zero value.
    fn test_envelope(root: H256) -> gloas::SignedExecutionPayloadEnvelope {
        let payload = gloas::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: vec![0u8; ethlambda_types::beacon::preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Default::default(),
            block_number: 7,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Default::default(),
            block_hash: Default::default(),
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: 0,
        };
        gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 3,
                beacon_block_root: root,
                parent_beacon_block_root: H256::ZERO,
            },
            signature: Default::default(),
        }
    }

    /// A beacon directory whose finalized checkpoint is the epoch-1 boundary
    /// checkpoint naming `finalized_root`, so the finalized slot is the first
    /// slot of that epoch.
    fn beacon_backend_finalized_at(finalized_root: H256) -> Arc<InMemoryBackend> {
        let backend = Arc::new(InMemoryBackend::new());
        let finalized = BeaconCheckpoint {
            epoch: 1,
            root: finalized_root,
        };
        Store::init_beacon(
            backend.clone(),
            0,
            Config::mainnet(),
            finalized_root,
            Store::beacon_checkpoint_as_stored(finalized),
            0,
        );
        backend
    }

    fn reopen(backend: Arc<InMemoryBackend>) -> Store {
        Store::from_db_state(backend)
            .expect("reopen")
            .expect("populated directory")
    }

    /// A gloas signed block with an empty body and a zero signature.
    fn gloas_test_block(slot: u64, parent_root: H256) -> SignedBeaconBlock {
        SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body: Default::default(),
            },
            signature: Default::default(),
        })
    }

    /// Mainnet's configuration with gloas starting at `epoch` instead of
    /// mainnet's own. The envelope planner serves nothing before the fork.
    fn gloas_config_from(epoch: u64) -> Config {
        Config {
            gloas_fork_epoch: epoch,
            ..Config::mainnet()
        }
    }

    /// Every envelope [`Store::canonical_execution_payload_envelopes`] yields
    /// for the window, decoded.
    fn canonical_envelopes(
        store: &Store,
        start_slot: u64,
        end_slot: u64,
    ) -> Vec<gloas::SignedExecutionPayloadEnvelope> {
        store
            .canonical_execution_payload_envelopes(start_slot, end_slot)
            .expect("plan")
            .map(|stored| {
                let stored = stored.expect("read");
                gloas::SignedExecutionPayloadEnvelope::from_ssz_bytes(&stored.ssz).expect("decode")
            })
            .collect()
    }

    /// The head's envelope belongs to the served chain only on the FULL node:
    /// an EMPTY head, or a head whose status this process has not computed,
    /// withholds it.
    #[test]
    fn the_heads_envelope_is_served_only_when_the_head_node_is_full() {
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let block = gloas_test_block(1, H256::ZERO);
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).expect("insert head");
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .expect("advance head");
        let envelope = test_envelope(root);
        store.insert_verified_payload(1, &envelope);

        assert_eq!(store.head_payload_status(), None);
        assert!(canonical_envelopes(&store, 1, 1).is_empty());

        store.set_head_payload_status(root, PayloadStatus::Empty);
        assert_eq!(store.head_payload_status(), Some(PayloadStatus::Empty));
        assert!(canonical_envelopes(&store, 1, 1).is_empty());

        // A FULL status recorded for another root (the previous head, say)
        // must not release this head's envelope.
        store.set_head_payload_status(H256::repeat_byte(0xee), PayloadStatus::Full);
        assert_eq!(store.head_payload_status(), None);
        assert!(canonical_envelopes(&store, 1, 1).is_empty());

        store.set_head_payload_status(root, PayloadStatus::Full);
        assert_eq!(canonical_envelopes(&store, 1, 1), vec![envelope]);
    }

    /// Planning an answer reads no envelope, and each step reads one: a row
    /// that does not decode surfaces at its own step, as an error rather
    /// than a panic, and the rows after it are still there to read.
    #[test]
    fn canonical_envelopes_are_read_one_per_step_and_a_corrupt_row_is_an_error() {
        let counts = Arc::new(ReadCounts::default());
        let backend = Arc::new(CountingBackend {
            inner: InMemoryBackend::new(),
            counts: counts.clone(),
        });
        let envelope_reads = || counts.gets(Table::ExecutionPayloadEnvelopes);
        let mut store = Store::init_beacon(
            backend.clone(),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        // Slots 1 to 3, each bid building on a zero `parent_block_hash`, which
        // is the `block_hash` every `test_envelope` reveals.
        let mut parent = H256::ZERO;
        let mut roots = Vec::new();
        for slot in 1..=3 {
            let block = gloas_test_block(slot, parent);
            parent = block.message_hash_tree_root();
            store.insert_signed_block(parent, block).expect("insert");
            store
                .update_checkpoints(ForkCheckpoints::head_only(parent))
                .expect("advance head");
            store.insert_verified_payload(slot, &test_envelope(parent));
            roots.push(parent);
        }
        store.set_head_payload_status(parent, PayloadStatus::Full);
        // Slot 2's row is garbage.
        let mut batch = backend.begin_write().expect("write batch");
        let rows = vec![(encode_slot_root_key(2, &roots[1]), vec![0xff; 16])];
        batch
            .put_batch(Table::ExecutionPayloadEnvelopes, rows)
            .expect("put");
        batch.commit().expect("commit");

        // The plan is made without going near the envelope table, not even
        // to ask whether a row exists: on RocksDB that loads the value.
        let reads_before = envelope_reads();
        let probes_before = counts.contains(Table::ExecutionPayloadEnvelopes);
        let mut envelopes = store
            .canonical_execution_payload_envelopes(1, 3)
            .expect("plan");
        assert_eq!(envelopes.remaining(), 3);
        assert_eq!(envelope_reads(), reads_before);
        assert_eq!(
            counts.contains(Table::ExecutionPayloadEnvelopes),
            probes_before
        );

        let first = envelopes.next().expect("slot 1").expect("reads");
        assert_eq!(first.slot, 1);
        assert_eq!(first.ssz, test_envelope(roots[0]).to_ssz());
        assert_eq!(envelopes.remaining(), 2);
        // One step, one row.
        assert_eq!(envelope_reads(), reads_before + 1);

        assert!(envelopes.next().expect("slot 2").is_err());

        let third = envelopes.next().expect("slot 3").expect("reads");
        assert_eq!(third.slot, 3);
        assert!(envelopes.next().is_none());
        assert_eq!(envelope_reads(), reads_before + 3);
    }

    /// Planning a by-root answer resolves slots and reads no envelope; each
    /// step then reads one row, in the order the roots were named, and roots
    /// with no block or no envelope are passed over.
    #[test]
    fn envelopes_of_named_blocks_are_read_one_per_step_in_the_order_named() {
        let counts = Arc::new(ReadCounts::default());
        let backend = Arc::new(CountingBackend {
            inner: InMemoryBackend::new(),
            counts: counts.clone(),
        });
        let envelope_reads = || counts.gets(Table::ExecutionPayloadEnvelopes);
        let mut store = Store::init_beacon(
            backend,
            0,
            Config::mainnet(),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let mut parent = H256::ZERO;
        let mut roots = Vec::new();
        for slot in 1..=3 {
            let block = gloas_test_block(slot, parent);
            parent = block.message_hash_tree_root();
            store.insert_signed_block(parent, block).expect("insert");
            roots.push(parent);
        }
        // Slots 1 and 3 have an envelope; slot 2's block has none.
        store.insert_verified_payload(1, &test_envelope(roots[0]));
        store.insert_verified_payload(3, &test_envelope(roots[2]));
        let unknown = H256::repeat_byte(0xee);

        let reads_before = envelope_reads();
        let probes_before = counts.contains(Table::ExecutionPayloadEnvelopes);
        let asked = [roots[2], unknown, roots[1], roots[0]];
        let mut envelopes = store.execution_payload_envelopes_of(asked).expect("plan");
        // The unknown root has no block, so it is not planned at all.
        assert_eq!(envelopes.remaining(), 3);
        assert_eq!(envelope_reads(), reads_before);
        assert_eq!(
            counts.contains(Table::ExecutionPayloadEnvelopes),
            probes_before
        );

        let first = envelopes.next().expect("slot 3").expect("reads");
        assert_eq!(
            (first.slot, &first.ssz),
            (3, &test_envelope(roots[2]).to_ssz())
        );
        assert_eq!(envelope_reads(), reads_before + 1);

        // Slot 2's missing row is passed over on the way to slot 1's.
        let second = envelopes.next().expect("slot 1").expect("reads");
        assert_eq!(
            (second.slot, &second.ssz),
            (1, &test_envelope(roots[0]).to_ssz())
        );
        assert!(envelopes.next().is_none());
    }

    /// A named block's row is decoded before it is handed over, though no
    /// rule reads anything out of it: a row that does not decode is an error
    /// at its own step, and the rows named after it are still there.
    #[test]
    fn a_corrupt_row_of_a_named_block_is_an_error() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::init_beacon(
            backend.clone(),
            0,
            Config::mainnet(),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let mut parent = H256::ZERO;
        let mut roots = Vec::new();
        for slot in 1..=3 {
            let block = gloas_test_block(slot, parent);
            parent = block.message_hash_tree_root();
            store.insert_signed_block(parent, block).expect("insert");
            store.insert_verified_payload(slot, &test_envelope(parent));
            roots.push(parent);
        }
        // Slot 2's row is garbage.
        let mut batch = backend.begin_write().expect("write batch");
        let rows = vec![(encode_slot_root_key(2, &roots[1]), vec![0xff; 16])];
        batch
            .put_batch(Table::ExecutionPayloadEnvelopes, rows)
            .expect("put");
        batch.commit().expect("commit");

        let mut envelopes = store
            .execution_payload_envelopes_of(roots.clone())
            .expect("plan");
        assert_eq!(envelopes.next().expect("slot 1").expect("reads").slot, 1);
        assert!(envelopes.next().expect("slot 2").is_err());
        assert_eq!(envelopes.next().expect("slot 3").expect("reads").slot, 3);
        assert!(envelopes.next().is_none());
    }

    /// The head's row is checked like any other before it is sent: its
    /// payload is compared with no successor's bid, but a requester that
    /// cannot decode it would drop the whole answer.
    #[test]
    fn a_corrupt_row_at_the_full_head_is_an_error() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::init_beacon(
            backend.clone(),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let mut parent = H256::ZERO;
        for slot in 1..=2 {
            let block = gloas_test_block(slot, parent);
            parent = block.message_hash_tree_root();
            store.insert_signed_block(parent, block).expect("insert");
            store
                .update_checkpoints(ForkCheckpoints::head_only(parent))
                .expect("advance head");
            store.insert_verified_payload(slot, &test_envelope(parent));
        }
        store.set_head_payload_status(parent, PayloadStatus::Full);
        let mut batch = backend.begin_write().expect("write batch");
        let rows = vec![(encode_slot_root_key(2, &parent), vec![0xff; 16])];
        batch
            .put_batch(Table::ExecutionPayloadEnvelopes, rows)
            .expect("put");
        batch.commit().expect("commit");

        let mut envelopes = store
            .canonical_execution_payload_envelopes(1, 2)
            .expect("plan");
        assert_eq!(envelopes.next().expect("slot 1").expect("reads").slot, 1);
        assert!(envelopes.next().expect("the head").is_err());
        assert!(envelopes.next().is_none());
    }

    /// The block after the window is found with one seek, whatever the run
    /// of empty slots before it: planning costs the same reads when that
    /// block is a hundred thousand slots on as when it is the next slot.
    #[test]
    fn the_successor_past_the_window_is_sought_not_scanned_for() {
        const GAP: u64 = 100_000;
        let counts = Arc::new(ReadCounts::default());
        let backend = Arc::new(CountingBackend {
            inner: InMemoryBackend::new(),
            counts: counts.clone(),
        });
        let mut store = Store::init_beacon(
            backend,
            0,
            gloas_config_from(0),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        // Blocks at slots 1 and 2, then nothing until the head.
        let mut parent = H256::ZERO;
        let mut roots = Vec::new();
        for slot in [1, 2, 2 + GAP] {
            let block = gloas_test_block(slot, parent);
            parent = block.message_hash_tree_root();
            store.insert_signed_block(parent, block).expect("insert");
            store
                .update_checkpoints(ForkCheckpoints::head_only(parent))
                .expect("advance head");
            store.insert_verified_payload(slot, &test_envelope(parent));
            roots.push(parent);
        }

        let gets_before = counts.gets(Table::BlockRoots);
        let seeks_before = counts.seeks(Table::BlockRoots);
        let envelopes = store
            .canonical_execution_payload_envelopes(1, 2)
            .expect("plan");
        // The window's own two slots, and nothing for the gap.
        assert_eq!(counts.gets(Table::BlockRoots) - gets_before, 2);
        assert_eq!(counts.seeks(Table::BlockRoots) - seeks_before, 1);
        // Slot 2's payload is judged by the block across the gap.
        let slots: Vec<u64> = envelopes
            .map(|stored| stored.expect("reads").slot)
            .collect();
        assert_eq!(slots, vec![1, 2]);

        // A window that ends at the head has no successor to find.
        let envelopes = store
            .canonical_execution_payload_envelopes(2 + GAP, 2 + GAP)
            .expect("plan");
        assert_eq!(envelopes.remaining(), 0);
        store.set_head_payload_status(roots[2], PayloadStatus::Full);
        let envelopes = store
            .canonical_execution_payload_envelopes(2 + GAP, 2 + GAP)
            .expect("plan");
        assert_eq!(envelopes.remaining(), 1);
    }

    /// A window before gloas is answered without reading the chain, and one
    /// that straddles the fork is planned from the fork's first slot: the
    /// blocks before it, which carry whole execution payloads, are never
    /// loaded to look for a bid they do not have.
    #[test]
    fn slots_before_gloas_are_not_planned() {
        let counts = Arc::new(ReadCounts::default());
        let backend = Arc::new(CountingBackend {
            inner: InMemoryBackend::new(),
            counts: counts.clone(),
        });
        let first_gloas = slots_per_epoch();
        let mut store = Store::init_beacon(
            backend,
            0,
            gloas_config_from(1),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, beacon_test_block(0, H256::ZERO))
            .expect("insert anchor");
        // A block in every slot: pre-gloas ones up to the fork, then three
        // gloas blocks, each with an envelope the next one builds on.
        let mut parent = H256::ZERO;
        let mut gloas_roots = Vec::new();
        for slot in 1..first_gloas + 3 {
            let block = if slot < first_gloas {
                beacon_test_block(slot, parent)
            } else {
                gloas_test_block(slot, parent)
            };
            parent = block.message_hash_tree_root();
            store.insert_signed_block(parent, block).expect("insert");
            store
                .update_checkpoints(ForkCheckpoints::head_only(parent))
                .expect("advance head");
            if slot >= first_gloas {
                store.insert_verified_payload(slot, &test_envelope(parent));
                gloas_roots.push(parent);
            }
        }
        store.set_head_payload_status(parent, PayloadStatus::Full);
        let reads = || {
            [Table::BlockRoots, Table::BlockHeaders, Table::Metadata]
                .map(|table| counts.gets(table))
        };

        // Entirely before the fork: nothing is read, nothing is planned.
        let before = reads();
        let mut envelopes = store
            .canonical_execution_payload_envelopes(1, first_gloas - 1)
            .expect("plan");
        assert_eq!(envelopes.remaining(), 0);
        assert!(envelopes.next().is_none());
        assert_eq!(reads(), before);

        // Across the fork: the plan starts at the fork's first slot, so the
        // only blocks decoded are gloas ones (the successors of the first two
        // gloas blocks, and the head for its slot).
        let before = reads();
        let envelopes = store
            .canonical_execution_payload_envelopes(1, first_gloas + 2)
            .expect("plan");
        assert_eq!(envelopes.remaining(), 3);
        let [_, headers_before, _] = before;
        let [_, headers_after, _] = reads();
        assert_eq!(headers_after - headers_before, 3);
        let slots: Vec<u64> = envelopes
            .map(|stored| stored.expect("reads").slot)
            .collect();
        assert_eq!(slots, vec![first_gloas, first_gloas + 1, first_gloas + 2]);

        // A chain that schedules no gloas: every window is before the fork.
        let mut config = Config::mainnet();
        config.gloas_fork_epoch = ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH;
        let unscheduled = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            config,
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        let envelopes = unscheduled
            .canonical_execution_payload_envelopes(0, u64::MAX)
            .expect("plan");
        assert_eq!(envelopes.remaining(), 0);
    }

    #[test]
    fn an_unverified_payload_is_forgotten_across_reopen() {
        let root = H256::from([1u8; 32]);
        let backend = beacon_backend_finalized_at(root);
        let mut store = reopen(backend.clone());
        store
            .insert_signed_block(root, gloas_test_block(slots_per_epoch(), H256::ZERO))
            .expect("insert block");
        store.insert_verified_payload(slots_per_epoch(), &test_envelope(root));
        store.insert_beacon_el_block_hash(root, slots_per_epoch(), H256::from([9u8; 32]));

        assert!(store.remove_verified_payload(&root));
        assert_eq!(store.beacon_el_block_hash(root), None);
        assert!(!store.remove_verified_payload(&root));

        assert!(!store.has_verified_payload(&root));
        assert_eq!(store.get_execution_payload_envelope(&root).unwrap(), None);
        assert!(!reopen(backend).has_verified_payload(&root));
    }

    #[test]
    fn a_verified_payload_survives_reopen() {
        let root = H256::from([1u8; 32]);
        let backend = beacon_backend_finalized_at(root);
        let mut store = reopen(backend.clone());
        store
            .insert_signed_block(root, gloas_test_block(slots_per_epoch(), H256::ZERO))
            .expect("insert block");
        let envelope = test_envelope(root);
        store.insert_verified_payload(slots_per_epoch(), &envelope);
        assert!(store.has_verified_payload(&root));

        let reopened = reopen(backend);

        assert!(reopened.has_verified_payload(&root));
        assert_eq!(
            reopened
                .get_execution_payload_envelope(&root)
                .expect("read"),
            Some(envelope)
        );
    }

    #[test]
    fn block_timeliness_survives_reopen() {
        let root = H256::from([1u8; 32]);
        let backend = beacon_backend_finalized_at(root);
        let mut store = reopen(backend.clone());
        store
            .insert_signed_block(root, gloas_test_block(slots_per_epoch(), H256::ZERO))
            .expect("insert block");
        store.set_gloas_block_timeliness(root, [true, false]);

        let reopened = reopen(backend);

        assert_eq!(reopened.block_timeliness(&root), Some([true, false]));
    }

    #[test]
    fn pre_gloas_timeliness_is_not_persisted() {
        let root = H256::from([1u8; 32]);
        let backend = beacon_backend_finalized_at(root);
        let mut store = reopen(backend.clone());
        store
            .insert_signed_block(root, beacon_test_block(slots_per_epoch(), H256::ZERO))
            .expect("insert block");
        store.set_block_timeliness(root, [true, true]);

        let reopened = reopen(backend);

        assert_eq!(reopened.block_timeliness(&root), None);
    }

    #[test]
    fn resume_reseeds_empty_vote_vectors_for_gloas_blocks_only() {
        let gloas_root = H256::from([1u8; 32]);
        let phase0_root = H256::from([2u8; 32]);
        let backend = beacon_backend_finalized_at(gloas_root);
        let mut store = reopen(backend.clone());
        store
            .insert_signed_block(gloas_root, gloas_test_block(slots_per_epoch(), H256::ZERO))
            .expect("insert block");
        store
            .insert_signed_block(
                phase0_root,
                beacon_test_block(slots_per_epoch() + 1, gloas_root),
            )
            .expect("insert block");

        let reopened = reopen(backend);

        let empty = vec![None; ptc_size()];
        assert_eq!(
            reopened.payload_timeliness_vote(&gloas_root),
            Some(empty.clone())
        );
        assert_eq!(
            reopened.payload_data_availability_vote(&gloas_root),
            Some(empty)
        );
        assert_eq!(reopened.payload_timeliness_vote(&phase0_root), None);
    }

    fn fulu_test_block(
        slot: u64,
        parent_root: H256,
        el_hash: ExecutionBlockHash,
    ) -> SignedBeaconBlock {
        use ethlambda_types::beacon::containers::electra;

        let mut body = electra::BeaconBlockBody::empty();
        body.execution_payload.block_hash = el_hash;
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body,
            },
            signature: Default::default(),
        })
    }

    #[test]
    fn resume_rebuilds_execution_hashes_for_the_unfinalized_window() {
        let old = H256::from([1u8; 32]);
        let finalized = H256::from([2u8; 32]);
        let child = H256::from([3u8; 32]);
        let premerge = H256::from([4u8; 32]);
        let backend = beacon_backend_finalized_at(finalized);
        let mut store = reopen(backend.clone());
        let rows = [
            (old, slots_per_epoch() - 3, H256::ZERO, 0xa1),
            (finalized, slots_per_epoch() - 2, old, 0xa2),
            (child, slots_per_epoch() - 1, finalized, 0xa3),
            // A zero payload hash is a pre-merge shape: no entry.
            (premerge, slots_per_epoch(), child, 0),
        ];
        for (root, slot, parent, byte) in rows {
            let hash = ExecutionBlockHash::repeat_byte(byte);
            store
                .insert_signed_block(root, fulu_test_block(slot, parent, hash))
                .expect("insert block");
        }

        let reopened = reopen(backend);

        assert_eq!(reopened.beacon_el_block_hash(old), None);
        assert_eq!(
            reopened.beacon_el_block_hash(finalized),
            Some(ExecutionBlockHash::repeat_byte(0xa2))
        );
        assert_eq!(
            reopened.beacon_el_block_hash(child),
            Some(ExecutionBlockHash::repeat_byte(0xa3))
        );
        assert_eq!(reopened.beacon_el_block_hash(premerge), None);
    }

    #[test]
    fn resume_skips_payloads_below_finality() {
        // The finalized block sits below its checkpoint's epoch start, and its
        // child sits between the two: a floor at the epoch start would skip
        // both, so the child loading shows the floor is the block's own slot.
        let old = H256::from([1u8; 32]);
        let finalized = H256::from([2u8; 32]);
        let child = H256::from([3u8; 32]);
        let backend = beacon_backend_finalized_at(finalized);
        let mut store = reopen(backend.clone());
        let slots = [
            (old, slots_per_epoch() - 3, H256::ZERO),
            (finalized, slots_per_epoch() - 2, old),
            (child, slots_per_epoch() - 1, finalized),
        ];
        for (root, slot, parent) in slots {
            store
                .insert_signed_block(root, gloas_test_block(slot, parent))
                .expect("insert block");
            store.insert_verified_payload(slot, &test_envelope(root));
            store.set_gloas_block_timeliness(root, [true, true]);
        }

        let reopened = reopen(backend);

        assert!(!reopened.has_verified_payload(&old));
        assert_eq!(reopened.block_timeliness(&old), None);
        assert_eq!(reopened.payload_timeliness_vote(&old), None);
        for root in [finalized, child] {
            assert!(reopened.has_verified_payload(&root));
            assert_eq!(reopened.block_timeliness(&root), Some([true, true]));
        }
        // Skipped in memory only: the row stays on disk.
        assert!(
            reopened
                .get_execution_payload_envelope(&old)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn resume_without_the_finalized_block_floors_at_the_anchor_slot() {
        // The finalized block has no row, so the floor falls back; a block
        // below the checkpoint's epoch start must still load.
        let finalized = H256::from([2u8; 32]);
        let block = H256::from([3u8; 32]);
        let backend = beacon_backend_finalized_at(finalized);
        let mut store = reopen(backend.clone());
        store
            .insert_signed_block(block, gloas_test_block(5, H256::ZERO))
            .expect("insert block");
        store.set_gloas_block_timeliness(block, [true, true]);

        let reopened = reopen(backend);

        assert_eq!(reopened.block_timeliness(&block), Some([true, true]));
    }

    #[test]
    fn latest_messages_skip_equivocators() {
        let mut store = Store::test_store();
        let message = LatestMessage {
            epoch: 3,
            slot: 24,
            root: H256::from([7u8; 32]),
            payload_present: false,
        };

        store.set_latest_message(1, message);
        store.set_latest_message(2, message);
        store.insert_equivocating_index(2);

        // get_weight excludes an equivocator's vote entirely rather than
        // letting it count for either side of the fork it created, so the
        // filter belongs with the read.
        let mut seen = Vec::new();
        store.for_each_non_equivocating_latest_message(|index, _| seen.push(index));
        assert_eq!(seen, vec![1]);
    }

    #[test]
    fn latest_messages_are_visited_in_validator_index_order_and_gaps_are_skipped() {
        let mut store = Store::test_store();
        let message = |epoch| LatestMessage {
            epoch,
            slot: epoch * slots_per_epoch(),
            root: H256::from([epoch as u8; 32]),
            payload_present: false,
        };

        // Written out of order, with a gap, and one overwritten.
        store.set_latest_message(9, message(1));
        store.set_latest_message(2, message(2));
        store.set_latest_message(5, message(3));
        store.set_latest_message(5, message(4));

        let mut seen = Vec::new();
        store
            .for_each_non_equivocating_latest_message(|index, vote| seen.push((index, vote.epoch)));
        assert_eq!(seen, vec![(2, 2), (5, 4), (9, 1)]);

        assert_eq!(store.latest_message(5).map(|vote| vote.epoch), Some(4));
        assert_eq!(store.latest_message(3), None, "a gap is not a vote");
        assert_eq!(store.latest_message(1_000), None, "past the table");
        assert_eq!(store.latest_message(u64::MAX), None);
    }

    #[test]
    fn the_latest_message_table_grows_with_headroom_rather_than_doubling() {
        let mut store = Store::test_store();
        let message = LatestMessage {
            epoch: 1,
            slot: slots_per_epoch(),
            root: H256::from([1u8; 32]),
            payload_present: false,
        };
        let capacity = |store: &Store| store.beacon.lock().unwrap().latest_messages.capacity();

        let headroom = u64::try_from(LATEST_MESSAGES_HEADROOM).unwrap();
        let slot = |index: u64| usize::try_from(index).unwrap();

        // The first vote sizes the table to its index plus the headroom. The
        // upper bounds below are what tell exact growth from doubling, so they
        // stay: `reserve_exact` promises only "at least", but std's `Vec` takes
        // exactly what it asks for, and a doubling would overshoot by a whole
        // table rather than by any rounding.
        let first = 100_000;
        store.set_latest_message(first, message);
        let sized = capacity(&store);
        assert!(sized > slot(first));
        assert!(sized <= slot(first) + 1 + LATEST_MESSAGES_HEADROOM);

        // The highest index inside the headroom fits without a reallocation.
        store.set_latest_message(first + headroom, message);
        assert_eq!(capacity(&store), sized);

        // Past the headroom, the table grows to the new index plus headroom.
        let higher = first + headroom + 1_000;
        store.set_latest_message(higher, message);
        let grown = capacity(&store);
        assert!(grown > slot(higher));
        assert!(grown <= slot(higher) + 1 + LATEST_MESSAGES_HEADROOM);
        assert_eq!(store.latest_message(higher).map(|vote| vote.epoch), Some(1));
    }

    #[test]
    fn a_reserved_batch_of_ascending_votes_never_moves_the_table() {
        let mut store = Store::test_store();
        let message = LatestMessage {
            epoch: 1,
            slot: slots_per_epoch(),
            root: H256::from([1u8; 32]),
            payload_present: false,
        };
        let table = |store: &Store| {
            let beacon = store.beacon.lock().unwrap();
            (
                beacon.latest_messages.as_ptr(),
                beacon.latest_messages.capacity(),
            )
        };

        // An aggregate's attesters, ascending and spread wider apart than
        // the headroom: grown index by index, each would reallocate.
        let stride = u64::try_from(LATEST_MESSAGES_HEADROOM).unwrap() + 1;
        let attesters: Vec<u64> = (1..=64).map(|i| i * stride).collect();
        let highest = *attesters.last().unwrap();

        store.reserve_latest_messages(highest);
        let reserved = table(&store);
        assert!(reserved.1 > usize::try_from(highest).unwrap());
        for &index in &attesters {
            store.set_latest_message(index, message);
            assert_eq!(table(&store), reserved, "index {index} moved the table");
        }
        assert_eq!(
            store.latest_message(highest).map(|vote| vote.epoch),
            Some(1)
        );
    }

    #[test]
    fn a_pow_block_is_looked_up_by_its_own_hash() {
        let mut store = Store::test_store();
        let block = PowBlock {
            block_hash: H256::from([4u8; 32]),
            parent_hash: H256::from([3u8; 32]),
            total_difficulty: Uint256::from(99u64),
        };
        store.insert_beacon_pow_block(block);

        assert_eq!(
            store
                .beacon_pow_block(H256::from([4u8; 32]))
                .map(|b| b.parent_hash),
            Some(H256::from([3u8; 32]))
        );
        assert!(store.beacon_pow_block(H256::from([5u8; 32])).is_none());
    }

    #[test]
    fn a_payload_status_is_looked_up_by_the_execution_block_hash() {
        let mut store = Store::test_store();
        let status = PayloadStatusV1 {
            status: PayloadStatusEnum::Syncing,
            latest_valid_hash: None,
            validation_error: None,
        };

        store.insert_beacon_payload_status(ExecutionBlockHash::repeat_byte(4), status.clone());

        assert_eq!(
            store.beacon_payload_status(ExecutionBlockHash::repeat_byte(4)),
            Some(status)
        );
        assert_eq!(
            store.beacon_payload_status(ExecutionBlockHash::repeat_byte(5)),
            None
        );
    }

    /// The restart root is the persisted row, read on the first ask and held,
    /// not taken, until it is dropped; a reset forgets the run and the root it
    /// reported, and does not make that root a restart root.
    #[test]
    fn the_fast_confirmation_restart_root_is_held_until_dropped() {
        let store = Store::test_store();
        let variables = FastConfirmationVariables::at_finalized(BeaconCheckpoint::default());
        let (first, second) = (H256::repeat_byte(1), H256::repeat_byte(2));

        // The row an earlier process left, read on the first ask.
        store.set_fast_confirmation(5, variables, 4, first);
        assert_eq!(store.fast_confirmed_root(), Some(first));
        assert_eq!(store.fast_confirmed_block(), Some((4, first)));
        assert_eq!(store.fast_confirmation_slot(), Some(5));
        assert_eq!(store.fast_confirmation_restart_root(), Some(first));
        assert_eq!(store.fast_confirmation_restart_root(), Some(first), "held");
        store.drop_fast_confirmation_restart_root();
        assert_eq!(
            store.fast_confirmation_restart_root(),
            None,
            "not read again"
        );

        store.set_fast_confirmation(6, variables, 5, second);
        store.reset_fast_confirmation();
        assert_eq!(store.fast_confirmation(), None);
        assert_eq!(store.fast_confirmation_slot(), None);
        assert_eq!(store.fast_confirmed_root(), None);
        assert_eq!(
            store.fast_confirmation_restart_root(),
            None,
            "a reset within a process restores nothing"
        );
    }

    #[test]
    fn optimistic_roots_round_trip_and_clear() {
        let mut store = Store::test_store();
        assert!(!store.is_beacon_optimistic(H256::repeat_byte(1)));
        assert!(!store.has_beacon_optimistic_roots());

        store.insert_beacon_optimistic_root(H256::repeat_byte(1), 7);
        assert!(store.is_beacon_optimistic(H256::repeat_byte(1)));
        assert!(store.has_beacon_optimistic_roots());

        store.remove_beacon_optimistic_root(H256::repeat_byte(1));
        assert!(!store.is_beacon_optimistic(H256::repeat_byte(1)));
        assert!(!store.has_beacon_optimistic_roots());
    }

    /// While a root is read back, a check for the same root waits and takes
    /// the state that read found, without reading it again, and a check for
    /// another root is refused.
    #[test]
    fn a_gossip_read_back_is_joined_for_its_root_and_refuses_another() {
        let store = Store::test_store();
        let root = H256::repeat_byte(1);
        let none = std::time::Duration::ZERO;
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (started, has_started) = std::sync::mpsc::channel::<()>();

        let leader = {
            let store = store.clone();
            std::thread::spawn(move || {
                store.read_back_gossip_state(root, none, || {
                    started.send(()).unwrap();
                    released.recv().unwrap();
                    Some(Arc::new(beacon_test_state(5)))
                })
            })
        };
        has_started.recv().unwrap();
        let joiner = {
            let store = store.clone();
            std::thread::spawn(move || {
                store.read_back_gossip_state(root, none, || panic!("a joiner reads nothing"))
            })
        };
        let other = H256::repeat_byte(2);
        assert!(
            store
                .read_back_gossip_state(other, none, || panic!("refused"))
                .is_none()
        );
        // Give the joiner time to start waiting; it gets the state either way.
        std::thread::sleep(std::time::Duration::from_millis(50));
        release.send(()).unwrap();

        assert!(leader.join().unwrap().is_some());
        assert!(joiner.join().unwrap().is_some());
        assert!(store.gossip_loaded_state(&root).is_some());
    }

    /// The pre-check answers as the read would: open for a kept root, for
    /// the root being read while there is room to wait, and for a new root
    /// once the pace has passed; closed otherwise.
    #[test]
    fn a_gossip_read_open_answers_as_the_read_would() {
        let store = Store::test_store();
        let hour = std::time::Duration::from_secs(3600);
        let none = std::time::Duration::ZERO;
        let kept = H256::repeat_byte(1);
        let running = H256::repeat_byte(2);
        let other = H256::repeat_byte(3);

        assert!(store.gossip_read_open(&other, hour));
        store
            .read_back_gossip_state(kept, hour, || Some(Arc::new(beacon_test_state(5))))
            .expect("read");
        assert!(store.gossip_read_open(&kept, hour));
        assert!(!store.gossip_read_open(&other, hour), "paced");
        assert!(store.gossip_read_open(&other, none));

        store.gossip_reads.lock().running = Some(running);
        assert!(store.gossip_read_open(&running, none));
        assert!(
            !store.gossip_read_open(&other, none),
            "another root is read"
        );
        store.gossip_reads.lock().waiting = MAX_GOSSIP_READ_WAITERS;
        assert!(!store.gossip_read_open(&running, none), "no room to wait");
    }

    /// Past [`MAX_GOSSIP_READ_WAITERS`] waiting on a read, a check for the
    /// same root goes on at once; one that waits gives up after
    /// [`GOSSIP_READ_WAIT`].
    #[test]
    fn waits_on_a_gossip_read_back_are_capped_and_timed_out() {
        let store = Store::test_store();
        let root = H256::repeat_byte(1);
        let none = std::time::Duration::ZERO;
        store.gossip_reads.lock().running = Some(root);

        store.gossip_reads.lock().waiting = MAX_GOSSIP_READ_WAITERS;
        let started = Instant::now();
        assert!(
            store
                .read_back_gossip_state(root, none, || panic!("a waiter reads nothing"))
                .is_none()
        );
        assert!(started.elapsed() < GOSSIP_READ_WAIT);

        store.gossip_reads.lock().waiting = 0;
        let started = Instant::now();
        assert!(
            store
                .read_back_gossip_state(root, none, || panic!("a waiter reads nothing"))
                .is_none()
        );
        assert!(started.elapsed() >= GOSSIP_READ_WAIT);
        assert_eq!(store.gossip_reads.lock().waiting, 0);
    }

    /// A stored block's `LiveChain` row is found by point reads; a root with
    /// no stored block has none.
    #[test]
    fn a_live_chain_entry_is_read_by_root() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend);
        let parent = H256::repeat_byte(1);
        let indexed = H256::repeat_byte(2);
        store
            .insert_signed_block(indexed, beacon_test_block(11, parent))
            .expect("insert block");

        assert_eq!(store.live_chain_entry(&indexed), Some((11, parent)));
        assert_eq!(store.live_chain_entry(&H256::repeat_byte(4)), None);
    }

    /// The walk by point reads finds the first block at or below the slot,
    /// stops where a row is missing (with the block's slot when a block is
    /// stored, read off its block row when it has no summary), and ends as
    /// broken, rather than looping or answering, where a parent link does not
    /// go down in slot or a row does not decode.
    #[test]
    fn the_live_chain_walk_stops_where_a_link_does_not_go_down() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(Arc::clone(&backend));
        let [genesis, middle, tip, parked, unknown] = [1, 2, 3, 4, 5].map(H256::repeat_byte);
        for (root, slot, parent) in [
            (genesis, 0, H256::ZERO),
            (middle, 4, genesis),
            (tip, 9, middle),
        ] {
            store
                .insert_signed_block(root, beacon_test_block(slot, parent))
                .expect("insert block");
        }
        assert_eq!(
            store.live_chain_ancestor(tip, 9),
            LiveChainAncestor::Found(tip)
        );
        assert_eq!(
            store.live_chain_ancestor(tip, 8),
            LiveChainAncestor::Found(middle)
        );
        assert_eq!(
            store.live_chain_ancestor(tip, 0),
            LiveChainAncestor::Found(genesis)
        );

        store
            .insert_pending_block(parked, beacon_test_block(7, middle))
            .expect("insert pending block");
        assert_eq!(
            store.live_chain_ancestor(parked, 0),
            LiveChainAncestor::Missing {
                root: parked,
                slot: Some(7)
            }
        );
        assert_eq!(
            store.live_chain_ancestor(unknown, 0),
            LiveChainAncestor::Missing {
                root: unknown,
                slot: None
            }
        );

        // Two blocks naming each other as parent, and one naming itself.
        let [up, down, looped] = [6, 7, 8].map(H256::repeat_byte);
        for (root, slot, parent) in [(down, 10, up), (up, 12, down), (looped, 5, looped)] {
            store
                .insert_signed_block(root, beacon_test_block(slot, parent))
                .expect("insert block");
        }
        assert_eq!(
            store.live_chain_ancestor(up, 0),
            LiveChainAncestor::Broken(up)
        );
        assert_eq!(
            store.live_chain_ancestor(looped, 0),
            LiveChainAncestor::Broken(looped)
        );

        // A row that is not a root.
        let mut batch = backend.begin_write().expect("write batch");
        let corrupt = vec![(encode_slot_root_key(4, &middle), vec![0xff; 3])];
        batch.put_batch(Table::LiveChain, corrupt).expect("put row");
        batch.commit().expect("commit");
        assert_eq!(
            store.live_chain_ancestor(tip, 0),
            LiveChainAncestor::Broken(middle)
        );
    }

    /// A settled finalized-ancestry verdict is answered again without
    /// judging, under the same checkpoint only; an unsettled one is never
    /// kept; and a `LiveChain` row deleted (by root or by finality pruning)
    /// or replaced forgets every kept verdict.
    #[test]
    fn a_settled_finalized_ancestry_is_kept_until_a_live_chain_row_goes() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let finalized = BeaconCheckpoint {
            epoch: 1,
            root: H256::repeat_byte(0xf0),
        };
        let [root, unsettled] = [1, 2].map(H256::repeat_byte);
        let judged = std::cell::Cell::new(0);
        let ask = |store: &Store, checkpoint: BeaconCheckpoint, root, verdict: Option<bool>| {
            store.settled_finalized_ancestry(checkpoint, root, || {
                judged.set(judged.get() + 1);
                verdict
            })
        };

        assert_eq!(ask(&store, finalized, root, Some(true)), Some(true));
        assert_eq!(ask(&store, finalized, root, Some(false)), Some(true));
        assert_eq!(judged.get(), 1, "the second answer came from the cache");
        let next = BeaconCheckpoint {
            epoch: 2,
            ..finalized
        };
        assert_eq!(ask(&store, next, root, Some(false)), Some(false));
        assert_eq!(judged.get(), 2, "another checkpoint is another question");
        assert_eq!(ask(&store, finalized, unsettled, None), None);
        assert_eq!(ask(&store, finalized, unsettled, None), None);
        assert_eq!(judged.get(), 4, "an unsettled verdict is never kept");

        let forgets: [&dyn Fn(&mut Store); 3] = [
            &|store| store.insert_live_chain_entry(9, root, H256::ZERO),
            &|store| store.delete_live_chain_entries(&[(9, root)]),
            &|store| {
                store.insert_live_chain_entry(9, root, H256::ZERO);
                assert_eq!(store.prune_live_chain(10).expect("prune"), 1);
            },
        ];
        for forget in forgets {
            assert_eq!(ask(&store, finalized, root, Some(true)), Some(true));
            let before = judged.get();
            forget(&mut store);
            assert_eq!(ask(&store, finalized, root, Some(true)), Some(true));
            assert_eq!(
                judged.get(),
                before + 1,
                "the row change forgot the verdict"
            );
        }
    }

    /// The cache keeps at most its capacity, dropping the least recently
    /// used verdict first, and keeps no verdict whose judgment a `LiveChain`
    /// delete overlapped, since the judgment may have read the deleted row.
    #[test]
    fn the_finalized_ancestry_cache_is_bounded_and_skips_judgments_a_delete_overlapped() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let finalized = BeaconCheckpoint {
            epoch: 1,
            root: H256::repeat_byte(0xf0),
        };
        let nth = |n: usize| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
            H256(bytes)
        };
        let judged = std::cell::Cell::new(0);
        let ask = |root| {
            store.settled_finalized_ancestry(finalized, root, || {
                judged.set(judged.get() + 1);
                Some(true)
            })
        };

        for n in 0..=FINALIZED_ANCESTRY_CACHE_CAPACITY {
            assert_eq!(ask(nth(n)), Some(true));
        }
        assert_eq!(
            store.finalized_ancestry.lock().unwrap().verdicts.len(),
            FINALIZED_ANCESTRY_CACHE_CAPACITY
        );
        let before = judged.get();
        assert_eq!(ask(nth(FINALIZED_ANCESTRY_CACHE_CAPACITY)), Some(true));
        assert_eq!(judged.get(), before, "the newest verdict is kept");
        assert_eq!(ask(nth(0)), Some(true));
        assert_eq!(judged.get(), before + 1, "the oldest verdict was dropped");

        // The chain actor deletes a row, on its own clone, while the walk runs.
        let overlapped = H256::repeat_byte(0xee);
        let mut actor = store.clone();
        let verdict = store.settled_finalized_ancestry(finalized, overlapped, || {
            actor.delete_live_chain_entries(&[(9, overlapped)]);
            Some(true)
        });
        assert_eq!(verdict, Some(true), "the judgment is still answered");
        let before = judged.get();
        assert_eq!(ask(overlapped), Some(true));
        assert_eq!(judged.get(), before + 1, "but it was not kept");
    }

    /// Only a read that finds a state spends the pace: a refused root does
    /// not hold the next one back.
    #[test]
    fn only_a_gossip_read_back_that_finds_a_state_spends_the_pace() {
        let store = Store::test_store();
        let hour = std::time::Duration::from_secs(3600);
        let refused = H256::repeat_byte(1);
        let found = H256::repeat_byte(2);
        let next = H256::repeat_byte(3);

        assert!(
            store
                .read_back_gossip_state(refused, hour, || None)
                .is_none()
        );
        let state =
            store.read_back_gossip_state(found, hour, || Some(Arc::new(beacon_test_state(5))));
        assert!(state.is_some());
        // Kept, so asked again it needs no read and no pace.
        assert!(
            store
                .read_back_gossip_state(found, hour, || panic!("kept"))
                .is_some()
        );
        assert!(
            store
                .read_back_gossip_state(next, hour, || panic!("paced"))
                .is_none()
        );
    }

    /// The read-back state goes once finality passes it, except the
    /// finalized block's own.
    #[test]
    fn gossip_loaded_state_is_pruned_below_finality() {
        let store = Store::test_store();
        let root = H256::repeat_byte(1);
        store.keep_gossip_loaded_state(root, Arc::new(beacon_test_state(5)));

        store.prune_gossip_loaded_state(5, H256::ZERO);
        assert!(store.gossip_loaded_state(&root).is_some());
        store.prune_gossip_loaded_state(6, root);
        assert!(store.gossip_loaded_state(&root).is_some());
        store.prune_gossip_loaded_state(6, H256::ZERO);
        assert!(store.gossip_loaded_state(&root).is_none());
    }

    /// The set fills once per import while an execution client is state
    /// syncing, and neither `mark_validated` nor `invalidate_subtree` ever
    /// sees those roots, so finality is the only thing that empties it.
    #[test]
    fn optimistic_roots_prune_strictly_below_the_finalized_slot() {
        let mut store = Store::test_store();
        let below = H256::repeat_byte(1);
        let at = H256::repeat_byte(2);
        let above = H256::repeat_byte(3);
        store.insert_beacon_optimistic_root(below, 4);
        store.insert_beacon_optimistic_root(at, 5);
        store.insert_beacon_optimistic_root(above, 6);

        store.prune_beacon_optimistic_roots(5, at);

        assert!(!store.is_beacon_optimistic(below));
        assert!(store.is_beacon_optimistic(at));
        assert!(store.is_beacon_optimistic(above));
    }

    /// The optimistic counterpart of
    /// `el_block_hashes_keep_the_finalized_root_below_a_skipped_epoch_boundary`:
    /// the finalized block sits below the stored checkpoint slot, and its flag
    /// is still read after the prune.
    #[test]
    fn optimistic_roots_keep_the_finalized_root_below_a_skipped_epoch_boundary() {
        let mut store = Store::test_store();
        let finalized = H256::repeat_byte(1);
        let stale = H256::repeat_byte(2);
        store.insert_beacon_optimistic_root(finalized, 30);
        store.insert_beacon_optimistic_root(stale, 29);

        store.prune_beacon_optimistic_roots(32, finalized);

        assert!(store.is_beacon_optimistic(finalized));
        assert!(!store.is_beacon_optimistic(stale));
    }

    /// A parked beacon block, which `LiveChain` does not list, competes with
    /// any other root its proposer has at its slot, never with its own root
    /// and never with another proposer's or another slot's; with two of its
    /// roots parked, every root has a competitor. Finality prunes it.
    #[test]
    fn a_parked_block_competes_for_its_slot_and_proposer() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let parked = beacon_test_block(9, H256::repeat_byte(0xee));
        let parked_root = parked.message_hash_tree_root();
        store.insert_pending_block(parked_root, parked).unwrap();
        assert!(store.block_index_at_slot(9).is_empty(), "never admitted");

        let other = H256::repeat_byte(1);
        let competes = |store: &Store, slot, proposer, root| {
            store.has_pending_competing_block(slot, proposer, root)
        };
        assert_eq!(competes(&store, 9, 0, other), Ok(true));
        assert_eq!(competes(&store, 9, 0, parked_root), Ok(false));
        assert_eq!(competes(&store, 9, 1, other), Ok(false));
        assert_eq!(competes(&store, 8, 0, other), Ok(false));

        let second = beacon_test_block(9, H256::repeat_byte(0xef));
        let second_root = second.message_hash_tree_root();
        store.insert_pending_block(second_root, second).unwrap();
        assert_eq!(competes(&store, 9, 0, parked_root), Ok(true));
        assert_eq!(competes(&store, 9, 0, second_root), Ok(true));

        store.prune_pending_block_proposers(9);
        assert_eq!(
            competes(&store, 9, 0, other),
            Ok(true),
            "kept at the finalized slot"
        );
        store.prune_pending_block_proposers(10);
        assert_eq!(competes(&store, 9, 0, other), Ok(false));
    }

    /// The parked-block index stays bounded: nothing below the finalized
    /// slot, two distinct roots per key, and past its key bound the lowest
    /// slot gives way to a newer one, while a key lower than every one held
    /// is not kept. A slot that lost a key, and every slot below it, cannot
    /// be answered "no competitor" any more (the check fails closed) while
    /// slots above it still are, until finality passes it.
    #[test]
    fn the_parked_block_index_is_bounded_and_fails_closed_past_its_bound() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::repeat_byte;
        store.record_pending_block_proposer(4, 0, root(1), 5);
        assert_eq!(store.has_pending_competing_block(4, 0, root(9)), Ok(false));

        for byte in 1..=4 {
            store.record_pending_block_proposer(10, 0, root(byte), 5);
        }
        assert_eq!(
            store.beacon.lock().unwrap().pending_block_proposers.roots[&(10, 0)],
            vec![root(1), root(2)]
        );
        assert_eq!(
            store.has_pending_competing_block(10, 0, root(1)),
            Ok(true),
            "the root cap is exact, not a loss"
        );

        let first_slot = 100;
        for offset in 0..MAX_PENDING_PROPOSER_KEYS as u64 {
            store.record_pending_block_proposer(first_slot + offset, 0, root(1), 5);
        }
        let held = |slot| store.has_pending_competing_block(slot, 0, root(9));
        let unverifiable = |through| Err(PendingProposersIncomplete { through });
        assert_eq!(held(10), unverifiable(10), "the lowest slot gave way");
        assert_eq!(
            store.has_pending_competing_block(9, 3, root(9)),
            unverifiable(10),
            "nor is any slot below it vouched for"
        );
        assert_eq!(held(first_slot), Ok(true));
        assert_eq!(
            store.has_pending_competing_block(first_slot, 0, root(1)),
            Ok(false),
            "a slot above the loss still answers"
        );
        assert_eq!(
            store
                .beacon
                .lock()
                .unwrap()
                .pending_block_proposers
                .roots
                .len(),
            MAX_PENDING_PROPOSER_KEYS
        );
        store.record_pending_block_proposer(50, 0, root(1), 5);
        assert_eq!(
            held(50),
            unverifiable(50),
            "a key below every held one is not kept"
        );
        let newest = first_slot + MAX_PENDING_PROPOSER_KEYS as u64;
        store.record_pending_block_proposer(newest, 0, root(1), 5);
        assert_eq!(held(newest), Ok(true));
        assert_eq!(
            held(first_slot),
            unverifiable(first_slot),
            "the next lowest gave way"
        );
        assert_eq!(
            store.has_pending_competing_block(first_slot + 1, 0, root(1)),
            Ok(false)
        );

        store.record_pending_block_proposer(newest + 1, 0, root(1), first_slot + 5);
        assert_eq!(
            held(first_slot + 4),
            Ok(false),
            "finality passed the loss: pruned, and vouched for again"
        );
        assert_eq!(held(first_slot + 5), Ok(true));
    }

    #[test]
    fn block_payload_statuses_default_to_not_validated_and_prune_below_finality() {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let below = H256::repeat_byte(1);
        let at = H256::repeat_byte(2);
        assert!(
            store.beacon_block_payload_status(below).is_not_validated(),
            "an absent root reads as the specification's default"
        );

        store.insert_beacon_block_payload_status(below, 4, PayloadStatusEnum::Valid);
        store.insert_beacon_block_payload_status(at, 5, PayloadStatusEnum::Invalid);
        assert_eq!(
            store.beacon_block_payload_status(below),
            PayloadStatusEnum::Valid
        );

        // The finalized root is exempt from the slot bound, as in the other
        // prunes at this horizon.
        let finalized = H256::repeat_byte(3);
        store.insert_beacon_block_payload_status(finalized, 3, PayloadStatusEnum::Valid);

        store.prune_beacon_block_payload_statuses(5, finalized);

        assert!(store.beacon_block_payload_status(below).is_not_validated());
        assert_eq!(
            store.beacon_block_payload_status(at),
            PayloadStatusEnum::Invalid
        );
        assert_eq!(
            store.beacon_block_payload_status(finalized),
            PayloadStatusEnum::Valid
        );
    }

    #[test]
    fn envelope_arrival_keeps_the_earliest_and_is_pruned_with_the_hash_cache() {
        let mut store = Store::test_store();
        let old = H256::repeat_byte(1);
        let fresh = H256::repeat_byte(2);
        store.insert_beacon_envelope_seen(old, 4, 100);
        store.insert_beacon_envelope_seen(fresh, 6, 900);
        store.insert_beacon_envelope_seen(fresh, 6, 2_000);
        store.insert_beacon_envelope_seen(fresh, 6, 500);

        assert_eq!(store.beacon_envelope_seen_ms(&fresh), Some(500));
        assert_eq!(store.beacon_envelope_seen_ms(&H256::repeat_byte(9)), None);

        store.prune_beacon_el_block_hashes(5, H256::repeat_byte(7));
        assert_eq!(store.beacon_envelope_seen_ms(&old), None);
        assert_eq!(store.beacon_envelope_seen_ms(&fresh), Some(500));
    }

    #[test]
    fn el_block_hashes_prune_strictly_below_the_finalized_slot() {
        let mut store = Store::test_store();
        let below = H256::repeat_byte(1);
        let at = H256::repeat_byte(2);
        let above = H256::repeat_byte(3);
        store.insert_beacon_el_block_hash(below, 4, ExecutionBlockHash::repeat_byte(0xa1));
        store.insert_beacon_el_block_hash(at, 5, ExecutionBlockHash::repeat_byte(0xa2));
        store.insert_beacon_el_block_hash(above, 6, ExecutionBlockHash::repeat_byte(0xa3));

        store.prune_beacon_el_block_hashes(5, at);

        // Slot 4 is gone; the finalized block itself (slot 5) is kept, because
        // forkchoiceUpdated needs its hash for `finalized_block_hash`.
        assert_eq!(store.beacon_el_block_hash(below), None);
        assert_eq!(
            store.beacon_el_block_hash(at),
            Some(ExecutionBlockHash::repeat_byte(0xa2))
        );
        assert_eq!(
            store.beacon_el_block_hash(above),
            Some(ExecutionBlockHash::repeat_byte(0xa3))
        );
    }

    /// A checkpoint names the last block at *or before* its epoch boundary, so
    /// a missed proposal there puts the finalized block below the slot the
    /// checkpoint is stored as. The slot bound alone would drop exactly the
    /// hash `forkchoiceUpdated` sends as `finalized_block_hash`.
    #[test]
    fn el_block_hashes_keep_the_finalized_root_below_a_skipped_epoch_boundary() {
        let mut store = Store::test_store();
        let finalized = H256::repeat_byte(1);
        let stale = H256::repeat_byte(2);
        let head = H256::repeat_byte(3);
        // Slot 30 proposed, 31 skipped: the epoch that starts at 32 finalizes
        // with its checkpoint root still sitting at slot 30.
        store.insert_beacon_el_block_hash(finalized, 30, ExecutionBlockHash::repeat_byte(0xb1));
        store.insert_beacon_el_block_hash(stale, 29, ExecutionBlockHash::repeat_byte(0xb2));
        store.insert_beacon_el_block_hash(head, 33, ExecutionBlockHash::repeat_byte(0xb3));

        store.prune_beacon_el_block_hashes(32, finalized);

        assert_eq!(
            store.beacon_el_block_hash(finalized),
            Some(ExecutionBlockHash::repeat_byte(0xb1)),
            "the finalized checkpoint's own hash must survive its epoch's prune"
        );
        assert_eq!(store.beacon_el_block_hash(stale), None);
        assert_eq!(
            store.beacon_el_block_hash(head),
            Some(ExecutionBlockHash::repeat_byte(0xb3))
        );
    }

    /// Payload links are pruned like the execution hashes: strictly below the
    /// finalized slot, keeping the finalized root even when its block sits
    /// below that slot.
    #[test]
    fn payload_links_prune_strictly_below_the_finalized_slot_and_keep_its_root() {
        let mut store = Store::test_store();
        let finalized = H256::repeat_byte(1);
        let stale = H256::repeat_byte(2);
        let at = H256::repeat_byte(3);
        let above = H256::repeat_byte(4);
        let link = BlockPayloadLink::PreGloas;
        store.set_payload_link(finalized, 30, link);
        let between = H256::repeat_byte(5);
        store.set_payload_link(stale, 29, link);
        // Between the finalized block (30) and the checkpoint's slot (32): a
        // fork block the head walk still reads.
        store.set_payload_link(between, 31, link);
        store.set_payload_link(at, 32, link);
        store.set_payload_link(above, 33, link);

        store.prune_beacon_payload_links(32, finalized);

        assert_eq!(store.payload_link(&finalized), Some(link));
        assert_eq!(store.payload_link(&stale), None);
        assert_eq!(store.payload_link(&between), Some(link));
        assert_eq!(store.payload_link(&at), Some(link));
        assert_eq!(store.payload_link(&above), Some(link));
    }

    /// Without a link for the finalized root its own slot is unknown, so the
    /// prune leaves every link alone rather than bounding on the checkpoint.
    #[test]
    fn payload_links_are_not_pruned_when_the_finalized_root_has_none() {
        let mut store = Store::test_store();
        let finalized = H256::repeat_byte(1);
        let stale = H256::repeat_byte(2);
        let link = BlockPayloadLink::PreGloas;
        store.set_payload_link(stale, 29, link);

        store.prune_beacon_payload_links(32, finalized);

        assert_eq!(store.payload_link(&stale), Some(link));
    }

    #[test]
    fn a_fresh_beacon_store_seeds_every_key_its_accessors_read() {
        let backend = Arc::new(InMemoryBackend::new());
        let config = Config::mainnet();
        let store = Store::init_beacon(
            backend,
            1_606_824_023,
            config,
            H256::ZERO,
            Checkpoint::default(),
            0,
        );

        assert_eq!(store.chain(), Chain::Beacon);
        assert_eq!(store.config().genesis_time, 1_606_824_023);

        // Every beacon key an accessor reads must be seeded, or the first read
        // panics. This is the test that makes get_metadata's panic honest.
        // Seeded at genesis rather than at zero: `KEY_TIME` is an absolute Unix
        // millisecond on both chains, so genesis is the value that means "the
        // clock has not moved yet".
        assert_eq!(store.time_ms().expect("time"), 1_606_824_023 * 1_000);
        assert_eq!(store.current_slot(), 0);
        assert_eq!(
            store.beacon_justified_checkpoint(),
            BeaconCheckpoint::default()
        );
        assert_eq!(
            store.beacon_finalized_checkpoint(),
            BeaconCheckpoint::default()
        );
        assert_eq!(
            store.beacon_unrealized_justified_checkpoint(),
            BeaconCheckpoint::default()
        );
        assert_eq!(
            store.beacon_unrealized_finalized_checkpoint(),
            BeaconCheckpoint::default()
        );
        // Seeded, unlike every other beacon key: the anchor is the store's
        // first head. `beacon_head` still answers `None` here, because it
        // pairs that root with the slot from its own header row and this
        // store has no block under the zero root yet.
        assert_eq!(store.head().expect("head"), H256::ZERO);
        assert_eq!(store.beacon_head(), None);
    }

    #[test]
    fn finalized_state_root_answers_on_a_lean_directory() {
        let backend = Arc::new(InMemoryBackend::new());
        let state = State::from_genesis(0, Vec::new());
        let store = Store::from_anchor_state(backend, state, DEFAULT_MILLISECONDS_PER_SLOT);

        let root = store.finalized_state_root().unwrap();

        assert_eq!(root, store.latest_finalized().unwrap().root);
    }

    #[test]
    fn finalized_state_root_answers_on_a_beacon_directory() {
        let anchor = BeaconCheckpoint {
            epoch: 4,
            root: H256::from([5u8; 32]),
        };
        let store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            Config::mainnet(),
            anchor.root,
            Store::beacon_checkpoint_as_stored(anchor),
            0,
        );

        assert_eq!(store.finalized_state_root().unwrap(), anchor.root);
    }

    /// A directory whose checkpoint names no root was written and never
    /// anchored. There is nothing to resume from, and it is not an empty
    /// directory either.
    #[test]
    fn finalized_state_root_rejects_a_directory_with_no_anchor() {
        let store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            Config::mainnet(),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );

        assert!(matches!(
            store.finalized_state_root(),
            Err(Error::UnanchoredDirectory)
        ));
    }

    #[test]
    fn the_beacon_clock_head_and_checkpoints_round_trip() {
        // Anchored at a block the store then holds, mirroring
        // `get_forkchoice_store`: the head row names the anchor from
        // bootstrap on, and moving off it diffs the canonical index across
        // both branches, so the anchor's own header has to be there.
        let anchor = beacon_test_block(0, H256::ZERO);
        let anchor_root = anchor.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            Config::mainnet(),
            anchor_root,
            Checkpoint::default(),
            0,
        );
        store
            .insert_signed_block(anchor_root, anchor)
            .expect("insert anchor");

        // Metadata["time"] is one Unix-millisecond row for both chains, so it
        // means the same thing here as on a lean directory, and the beacon
        // handlers convert to the specification's seconds at their own edges
        // rather than the store keeping a second unit for them.
        store.set_time_ms(1_606_824_023_000).expect("set time");
        assert_eq!(store.time_ms().expect("time"), 1_606_824_023_000);

        // The realized pair lives in lean's own rows, slot-denominated: an
        // epoch is stored as its start slot and divides back out exactly. The
        // head is passed through unchanged here, which is what a
        // checkpoint-only advance looks like on the beacon arm.
        let cp = BeaconCheckpoint {
            epoch: 3,
            root: H256::from([7u8; 32]),
        };
        let stored = Store::beacon_checkpoint_as_stored(cp);
        assert_eq!(stored.slot, 3 * slots_per_epoch());
        store
            .update_checkpoints(ForkCheckpoints::new(anchor_root, Some(stored), None))
            .expect("advance justified");
        assert_eq!(store.beacon_justified_checkpoint(), cp);
        assert_eq!(store.beacon_head(), Some((0, anchor_root)));

        // A real head move: derived from `KEY_HEAD` plus that block's own
        // header row, so the slot comes back with it.
        let child = beacon_test_block(9, anchor_root);
        let child_root = child.message_hash_tree_root();
        store
            .insert_signed_block(child_root, child)
            .expect("insert child");
        store
            .update_checkpoints(ForkCheckpoints::head_only(child_root))
            .expect("record head");
        assert_eq!(store.beacon_head(), Some((9, child_root)));
        assert_eq!(store.head().expect("head"), child_root);
    }

    #[test]
    fn beacon_finalization_prunes_live_chain_to_the_finalized_blocks_own_slot() {
        // Epoch 1 starts at slot 32, but nobody built a block there: the
        // finalized checkpoint's own block sits at slot 31. Pruning to the
        // stored checkpoint's slot (32, `Store::beacon_checkpoint_as_stored`)
        // would delete that block's own row; pruning to its real slot,
        // looked up from `BlockHeaders`, must not.
        let anchor = beacon_test_block(0, H256::ZERO);
        let anchor_root = anchor.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            Config::mainnet(),
            anchor_root,
            Checkpoint::default(),
            0,
        );
        store
            .insert_signed_block(anchor_root, anchor)
            .expect("insert anchor");

        let block_31 = beacon_test_block(31, anchor_root);
        let root_31 = block_31.message_hash_tree_root();
        store
            .insert_signed_block(root_31, block_31)
            .expect("insert block 31");

        let head = beacon_test_block(33, root_31);
        let head_root = head.message_hash_tree_root();
        store
            .insert_signed_block(head_root, head)
            .expect("insert head");

        let finalized = Store::beacon_checkpoint_as_stored(BeaconCheckpoint {
            epoch: 1,
            root: root_31,
        });
        assert_eq!(
            finalized.slot, 32,
            "the epoch's own start slot, not block 31's, must be what gets stored"
        );
        store
            .update_checkpoints(ForkCheckpoints::new(head_root, None, Some(finalized)))
            .expect("advance finalized");

        let index = store.block_index();
        assert!(
            !index.contains_key(&anchor_root),
            "rows below the finalized block must be pruned"
        );
        assert!(
            index.contains_key(&root_31),
            "the finalized block's own row must survive"
        );
        assert!(
            index.contains_key(&head_root),
            "rows above the finalized block must remain"
        );
    }

    #[test]
    fn beacon_finalization_skips_pruning_when_the_finalized_root_has_no_block_entry() {
        // Defensive path: a finalized root with no `BlockHeaders` row leaves
        // no horizon to prune to. The fix is to skip pruning outright rather
        // than guess one, so every row already in `LiveChain` must survive.
        let anchor = beacon_test_block(0, H256::ZERO);
        let anchor_root = anchor.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            Config::mainnet(),
            anchor_root,
            Checkpoint::default(),
            0,
        );
        store
            .insert_signed_block(anchor_root, anchor)
            .expect("insert anchor");

        let unknown_root = H256::repeat_byte(0xee);
        let finalized = Store::beacon_checkpoint_as_stored(BeaconCheckpoint {
            epoch: 1,
            root: unknown_root,
        });
        store
            .update_checkpoints(ForkCheckpoints::new(anchor_root, None, Some(finalized)))
            .expect("advance finalized despite the missing block entry");

        assert!(
            store.block_index().contains_key(&anchor_root),
            "nothing should be pruned when the finalized root cannot be resolved"
        );
    }

    #[test]
    fn an_unrealized_justification_persists_across_a_reopened_store() {
        // Shared across clones of one `Store`, since the write-through cache
        // sits behind an `Arc`, and still answers on a reopened store, whose
        // cache starts empty but shares the same backend: that fall-through
        // to `Table::BeaconUnrealizedJustifications` is what a restart no
        // longer loses.
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());
        let root = H256::from([1u8; 32]);
        let slot = 40;
        let cp = BeaconCheckpoint {
            epoch: 5,
            root: H256::from([2u8; 32]),
        };

        store.set_unrealized_justification(root, slot, cp);
        assert_eq!(store.unrealized_justification(&root), Some(cp));
        assert_eq!(store.unrealized_justification(&H256::from([3u8; 32])), None);
        assert_eq!(store.clone().unrealized_justification(&root), Some(cp));

        let reopened = beacon_test_store(backend);
        assert_eq!(
            reopened.unrealized_justification(&root),
            Some(cp),
            "a fresh store's empty cache must fall through to the persisted row"
        );
    }

    #[test]
    fn beacon_finalization_prunes_unrealized_justifications_to_the_finalized_blocks_own_slot() {
        // Same empty-epoch-start-slot shape as
        // `beacon_finalization_prunes_live_chain_to_the_finalized_blocks_own_slot`:
        // epoch 1 starts at slot 32, but nobody built a block there, so the
        // finalized checkpoint's own block sits at slot 31. Pruning to the
        // stored (epoch-start) slot would delete that block's own entry;
        // pruning to its real slot must not.
        let anchor = beacon_test_block(0, H256::ZERO);
        let anchor_root = anchor.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            Config::mainnet(),
            anchor_root,
            Checkpoint::default(),
            0,
        );
        store
            .insert_signed_block(anchor_root, anchor)
            .expect("insert anchor");
        store.set_unrealized_justification(anchor_root, 0, BeaconCheckpoint::default());

        let block_31 = beacon_test_block(31, anchor_root);
        let root_31 = block_31.message_hash_tree_root();
        store
            .insert_signed_block(root_31, block_31)
            .expect("insert block 31");
        store.set_unrealized_justification(root_31, 31, BeaconCheckpoint::default());

        let head = beacon_test_block(33, root_31);
        let head_root = head.message_hash_tree_root();
        store
            .insert_signed_block(head_root, head)
            .expect("insert head");
        store.set_unrealized_justification(head_root, 33, BeaconCheckpoint::default());

        let finalized = Store::beacon_checkpoint_as_stored(BeaconCheckpoint {
            epoch: 1,
            root: root_31,
        });
        assert_eq!(
            finalized.slot, 32,
            "the epoch's own start slot, not block 31's, must be what gets stored"
        );
        store
            .update_checkpoints(ForkCheckpoints::new(head_root, None, Some(finalized)))
            .expect("advance finalized");

        assert_eq!(
            store.unrealized_justification(&anchor_root),
            None,
            "entries below the finalized block must be pruned"
        );
        assert!(
            store.unrealized_justification(&root_31).is_some(),
            "the finalized block's own entry must survive"
        );
        assert!(
            store.unrealized_justification(&head_root).is_some(),
            "entries above the finalized block must remain"
        );
    }

    // ============ Data Column Tests ============

    fn sidecar_bytes(marker: u8) -> Vec<u8> {
        vec![marker; 16]
    }

    /// A beacon store whose config puts gloas at epoch 2, so slots below
    /// `2 * SLOTS_PER_EPOCH` are fulu and the rest gloas.
    fn gloas_scheduled_store() -> Store {
        let config = Config {
            fulu_fork_epoch: 0,
            gloas_fork_epoch: 2,
            ..Config::mainnet()
        };
        Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            config,
            H256::ZERO,
            Checkpoint::default(),
            0,
        )
    }

    fn fulu_sidecar_at(slot: u64, index: u64) -> DataColumnSidecar {
        let mut sidecar = ethlambda_types::beacon::containers::fulu::DataColumnSidecar {
            index,
            column: Default::default(),
            kzg_commitments: Default::default(),
            kzg_proofs: Default::default(),
            signed_block_header: Default::default(),
            kzg_commitments_inclusion_proof: vec![
                H256::ZERO;
                ethlambda_types::beacon::preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
            ]
            .try_into()
            .expect("exactly the required depth"),
        };
        sidecar.signed_block_header.message.slot = slot;
        DataColumnSidecar::Fulu(sidecar)
    }

    fn gloas_sidecar_at(slot: u64, index: u64, root: H256) -> DataColumnSidecar {
        DataColumnSidecar::Gloas(
            ethlambda_types::beacon::containers::gloas::DataColumnSidecar {
                index,
                slot,
                beacon_block_root: root,
                ..Default::default()
            },
        )
    }

    #[test]
    fn a_gloas_sidecar_round_trips_through_both_column_tables() {
        let store = gloas_scheduled_store();
        let root = H256::repeat_byte(7);
        let slot = 2 * slots_per_epoch() + 3;
        let sidecar = gloas_sidecar_at(slot, 4, root);

        store.put_data_column(&sidecar).unwrap();
        assert!(store.has_data_column(slot, &root, 4));
        assert_eq!(
            store.get_data_column(slot, &root, 4).unwrap(),
            Some(sidecar.clone())
        );

        let parked = gloas_sidecar_at(slot, 5, root);
        store.put_pending_data_column(&parked).unwrap();
        // Parked rows are not custodied ones.
        assert!(!store.has_data_column(slot, &root, 5));
        assert_eq!(
            store.take_pending_data_column(slot, &root, 5).unwrap(),
            Some(parked)
        );
        assert_eq!(
            store.take_pending_data_column(slot, &root, 5).unwrap(),
            None
        );
    }

    #[test]
    fn a_row_decodes_as_the_fork_its_slot_names() {
        let store = gloas_scheduled_store();
        let fulu = fulu_sidecar_at(slots_per_epoch(), 1);
        let root = fulu.block_root();
        store.put_data_column(&fulu).unwrap();
        assert_eq!(
            store.get_data_column(slots_per_epoch(), &root, 1).unwrap(),
            Some(fulu)
        );

        // The same bytes filed under a gloas slot are not a gloas sidecar.
        let gloas_slot = 2 * slots_per_epoch();
        let encoded = fulu_sidecar_at(gloas_slot, 1).to_ssz();
        assert!(matches!(
            store.decode_data_column_sidecar(gloas_slot, &encoded),
            Err(Error::UndecodableDataColumn { .. })
        ));
    }

    #[test]
    fn a_sidecar_round_trips_by_slot_root_and_index() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::repeat_byte(1);
        store
            .put_data_column_sidecar(7, &root, 3, sidecar_bytes(0xab))
            .unwrap();
        assert_eq!(
            store.get_data_column_sidecar(7, &root, 3).unwrap(),
            Some(sidecar_bytes(0xab))
        );
        assert_eq!(store.get_data_column_sidecar(7, &root, 4).unwrap(), None);
    }

    #[test]
    fn has_data_column_reads_the_same_key_the_verified_table_is_written_under() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::repeat_byte(1);
        store
            .put_data_column_sidecar(7, &root, 3, sidecar_bytes(0xab))
            .unwrap();

        assert!(store.has_data_column(7, &root, 3));
        assert!(
            !store.has_data_column(7, &root, 4),
            "a different index at the same slot and root must not be reported present"
        );
        assert!(
            !store.has_data_column(7, &H256::repeat_byte(2), 3),
            "a different root must not be reported present"
        );
    }

    /// The Beacon API's read returns the verified rows of one block only,
    /// ascending by index, and never a parked one.
    #[test]
    fn the_strict_column_rows_are_the_verified_ones_of_one_block_ascending() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::repeat_byte(1);
        for index in [9, 2, 5] {
            store
                .put_data_column_sidecar(7, &root, index, sidecar_bytes(index as u8))
                .unwrap();
        }
        store
            .put_pending_data_column_sidecar(7, &root, 3, sidecar_bytes(0xee))
            .unwrap();
        store
            .put_data_column_sidecar(7, &H256::repeat_byte(2), 4, sidecar_bytes(0xdd))
            .unwrap();
        store
            .put_data_column_sidecar(8, &root, 1, sidecar_bytes(0xcc))
            .unwrap();
        let rows = store.data_column_rows_for_strict(7, &root).unwrap();
        assert_eq!(
            rows,
            vec![
                (2, sidecar_bytes(2)),
                (5, sidecar_bytes(5)),
                (9, sidecar_bytes(9)),
            ]
        );
    }

    /// The point reads give exactly the scan's rows filtered to the indices
    /// asked for: ascending, an index not held left out, a parked row, a
    /// sibling's and another slot's never returned.
    #[test]
    fn the_selected_column_rows_are_the_scan_filtered_to_the_indices() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::repeat_byte(1);
        for index in [9, 2, 5, 127] {
            store
                .put_data_column_sidecar(7, &root, index, sidecar_bytes(index as u8))
                .unwrap();
        }
        store
            .put_pending_data_column_sidecar(7, &root, 3, sidecar_bytes(0xee))
            .unwrap();
        store
            .put_data_column_sidecar(7, &H256::repeat_byte(2), 4, sidecar_bytes(0xdd))
            .unwrap();
        store
            .put_data_column_sidecar(8, &root, 1, sidecar_bytes(0xcc))
            .unwrap();

        let scanned = store.data_column_rows_for_strict(7, &root).unwrap();
        let wanted_sets: [&[u64]; 5] = [
            &[],
            &[5],
            &[127, 2, 9],
            &[1, 3, 4, 6],
            &[0, 2, 3, 5, 9, 127],
        ];
        for wanted in wanted_sets {
            let wanted: BTreeSet<u64> = wanted.iter().copied().collect();
            let selected = store
                .data_column_rows_selected_strict(7, &root, &wanted)
                .unwrap();
            let filtered: Vec<(u64, Vec<u8>)> = scanned
                .iter()
                .filter(|(index, _)| wanted.contains(index))
                .cloned()
                .collect();
            assert_eq!(selected, filtered, "{wanted:?}");
        }
    }

    #[test]
    fn a_parked_sidecar_is_invisible_to_the_verified_table() {
        // The separation the availability gate rests on: `PendingDataColumns`
        // holds rows nothing has verified, and `data_column_indices_for` is
        // what decides whether a held block's custody set is complete.
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::repeat_byte(1);
        store
            .put_pending_data_column_sidecar(7, &root, 3, sidecar_bytes(0xab))
            .unwrap();

        assert_eq!(
            store.data_column_indices_for(7, &root).unwrap(),
            Vec::<u64>::new()
        );
        assert_eq!(store.get_data_column_sidecar(7, &root, 3).unwrap(), None);
    }

    #[test]
    fn taking_a_parked_sidecar_hands_it_back_once() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::repeat_byte(1);
        store
            .put_pending_data_column_sidecar(7, &root, 3, sidecar_bytes(0xab))
            .unwrap();

        assert_eq!(
            store.take_pending_data_column_sidecar(7, &root, 3).unwrap(),
            Some(sidecar_bytes(0xab))
        );
        assert_eq!(
            store.take_pending_data_column_sidecar(7, &root, 3).unwrap(),
            None,
            "the row goes with the read, so a replayed key cannot be replayed twice"
        );
    }

    #[test]
    fn clearing_the_parked_table_spares_nothing_and_touches_no_other_table() {
        // Run at startup, when the in-memory index into this table is gone.
        // The bound has to cover an all-ones key too, which a `u64::MAX` slot
        // prefix would sort before rather than delete.
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::repeat_byte(1);
        let extreme = H256::repeat_byte(0xff);
        store
            .put_pending_data_column_sidecar(0, &root, 0, sidecar_bytes(1))
            .unwrap();
        store
            .put_pending_data_column_sidecar(u64::MAX, &extreme, u64::MAX, sidecar_bytes(2))
            .unwrap();
        store
            .put_data_column_sidecar(7, &root, 3, sidecar_bytes(3))
            .unwrap();

        store.clear_pending_data_column_sidecars().unwrap();

        assert_eq!(
            store.take_pending_data_column_sidecar(0, &root, 0).unwrap(),
            None
        );
        assert_eq!(
            store
                .take_pending_data_column_sidecar(u64::MAX, &extreme, u64::MAX)
                .unwrap(),
            None
        );
        assert_eq!(
            store.get_data_column_sidecar(7, &root, 3).unwrap(),
            Some(sidecar_bytes(3)),
            "the verified table is not what a restart throws away"
        );
    }

    #[test]
    fn the_indices_of_one_block_are_listed_in_order() {
        let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        let root = H256::repeat_byte(2);
        for index in [9, 1, 4] {
            store
                .put_data_column_sidecar(11, &root, index, sidecar_bytes(index as u8))
                .unwrap();
        }
        // A sibling block at the same slot must not leak into the answer.
        store
            .put_data_column_sidecar(11, &H256::repeat_byte(3), 7, sidecar_bytes(7))
            .unwrap();

        assert_eq!(
            store.data_column_indices_for(11, &root).unwrap(),
            vec![1, 4, 9]
        );
    }

    #[test]
    fn the_anchor_slot_survives_a_resume_and_no_write_moves_it() {
        // The whole reason this is persisted rather than derived: by the time a
        // resumed store reads it back, `latest_finalized` has moved off the
        // anchor, and storing sidecars must not be able to move it either.
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::init_beacon(
            backend.clone(),
            0,
            Config::mainnet(),
            H256::ZERO,
            Checkpoint::default(),
            4_096,
        );
        assert_eq!(store.anchor_slot(), 4_096);

        let root = H256::repeat_byte(4);
        for slot in [4_200, 4_100, 9_000] {
            store
                .put_data_column_sidecar(slot, &root, 0, sidecar_bytes(1))
                .unwrap();
        }
        assert_eq!(store.anchor_slot(), 4_096);

        let resumed = Store::from_db_state(backend).unwrap().unwrap();
        assert_eq!(resumed.anchor_slot(), 4_096);
    }

    #[test]
    fn a_genesis_bootstrapped_lean_store_anchors_at_zero() {
        let store = Store::from_anchor_state(
            Arc::new(InMemoryBackend::new()),
            State::from_genesis(0, Vec::new()),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        assert_eq!(store.anchor_slot(), 0);
    }

    /// A beacon store with a real anchor block behind its head, unlike
    /// `beacon_test_store`'s bare zero-root stub: `update_checkpoints` walks
    /// back from the old head to find the common ancestor with the new one,
    /// and that walk needs a block entry for whatever root it starts from.
    /// The data-column range tests below need to move the head, since
    /// `canonical_data_column_sidecars` reads `Table::BlockRoots` to learn
    /// each slot's canonical root.
    fn beacon_test_store_with_anchor() -> Store {
        let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
        store
            .insert_signed_block(H256::ZERO, beacon_test_block(0, H256::ZERO))
            .expect("insert anchor block");
        store
    }

    /// Inserts `block` and advances the store's head to its root, so the
    /// slot it names reads back as canonical from `Table::BlockRoots`: what
    /// `update_checkpoints` maintains on every head move, on both chains.
    fn make_canonical(store: &mut Store, block: SignedBeaconBlock) -> H256 {
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).expect("insert");
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .expect("advance head");
        root
    }

    #[test]
    fn sidecars_are_scanned_in_slot_order_across_a_range() {
        // A real linear chain, not three siblings of the anchor: advancing
        // the head to `root_3` in one move is what makes slots 1, 2 and 3 all
        // canonical at once, since `update_checkpoints` walks every
        // intermediate ancestor on its way back to the common ancestor with
        // the old head.
        let mut store = beacon_test_store_with_anchor();
        let block_1 = beacon_test_block(1, H256::ZERO);
        let root_1 = block_1.message_hash_tree_root();
        store.insert_signed_block(root_1, block_1).expect("insert");
        let block_2 = beacon_test_block(2, root_1);
        let root_2 = block_2.message_hash_tree_root();
        store.insert_signed_block(root_2, block_2).expect("insert");
        let root_3 = make_canonical(&mut store, beacon_test_block(3, root_2));

        for (slot, root) in [(1, root_1), (2, root_2), (3, root_3)] {
            store
                .put_data_column_sidecar(slot, &root, 0, sidecar_bytes(slot as u8))
                .unwrap();
        }
        let found = range_ssz(&store, 1, 2, &[0], usize::MAX);
        assert_eq!(
            found,
            vec![sidecar_bytes(1), sidecar_bytes(2)],
            "slot 2 is in the window and slot 3 is not"
        );
    }

    #[test]
    fn the_range_query_returns_exactly_the_requested_columns() {
        // Every existing test before this one wrote and queried only column
        // index 0, so an inverted or dropped column filter would have passed
        // the whole suite regardless.
        let mut store = beacon_test_store_with_anchor();
        let root = make_canonical(&mut store, beacon_test_block(9, H256::ZERO));
        for index in [0, 1, 2, 3] {
            store
                .put_data_column_sidecar(9, &root, index, sidecar_bytes(0x10 + index as u8))
                .unwrap();
        }

        let found = range_ssz(&store, 9, 9, &[2, 1, 2], usize::MAX);

        // Columns 0 and 3 must not appear at all, and the requested ones come
        // back ascending and once each, whatever order and repeats asked.
        assert_eq!(found, vec![sidecar_bytes(0x11), sidecar_bytes(0x12)]);
    }

    #[test]
    fn a_sibling_roots_columns_never_leak_into_a_range_answer() {
        // Gossip import only requires a sidecar's block to name a known,
        // finalized-descendant parent, not a canonical one, so a live fork
        // can leave both siblings' columns stored at one slot. The
        // specification asks a range response to be "consistent from a
        // single chain within the context of the request": only the
        // canonical root's columns may come back, even though this node
        // holds both.
        let mut store = beacon_test_store_with_anchor();
        let canonical_root = make_canonical(&mut store, beacon_test_block(9, H256::ZERO));

        let mut sibling = match beacon_test_block(9, H256::ZERO) {
            SignedBeaconBlock::Phase0(block) => block,
            other => panic!("expected phase0, got {}", other.fork_name()),
        };
        sibling.message.body.graffiti = H256::repeat_byte(0xee);
        let sibling = SignedBeaconBlock::Phase0(sibling);
        let sibling_root = sibling.message_hash_tree_root();
        assert_ne!(
            sibling_root, canonical_root,
            "the fixture's premise changed"
        );
        store
            .insert_signed_block(sibling_root, sibling)
            .expect("insert sibling, never made canonical");

        store
            .put_data_column_sidecar(9, &canonical_root, 1, sidecar_bytes(0xaa))
            .unwrap();
        store
            .put_data_column_sidecar(9, &sibling_root, 1, sidecar_bytes(0xbb))
            .unwrap();

        let found = range_ssz(&store, 9, 9, &[1], usize::MAX);
        assert_eq!(found, vec![sidecar_bytes(0xaa)]);
    }

    /// A gloas block whose bid builds on the payload `parent_block_hash` and
    /// commits its own to `block_hash`.
    fn gloas_bid_block(
        slot: u64,
        parent_root: H256,
        parent_block_hash: H256,
        block_hash: H256,
    ) -> SignedBeaconBlock {
        let SignedBeaconBlock::Gloas(mut block) = gloas_test_block(slot, parent_root) else {
            unreachable!("built as gloas")
        };
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = parent_block_hash;
        bid.block_hash = block_hash;
        SignedBeaconBlock::Gloas(block)
    }

    /// From gloas on, a canonical block's columns are served only when its
    /// payload is on the canonical chain. Slot 1's successor builds on its
    /// EMPTY node, so its stored columns stay unserved; slots 2 and 3 are
    /// built on; the head at slot 4 is served only once fork choice picks its
    /// FULL node. A window ending at a block is judged by the successor past
    /// it.
    #[test]
    fn a_gloas_blocks_columns_are_served_only_when_its_payload_is_canonical() {
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Checkpoint::default(),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let payload = |slot: u8| H256::repeat_byte(0x10 + slot);
        let empty_1 = make_canonical(
            &mut store,
            gloas_bid_block(1, H256::ZERO, H256::ZERO, payload(1)),
        );
        // Built on slot 1's EMPTY node: on the payload slot 1 built on.
        let full_2 = make_canonical(
            &mut store,
            gloas_bid_block(2, empty_1, H256::ZERO, payload(2)),
        );
        let full_3 = make_canonical(
            &mut store,
            gloas_bid_block(3, full_2, payload(2), payload(3)),
        );
        let head_4 = make_canonical(
            &mut store,
            gloas_bid_block(4, full_3, payload(3), payload(4)),
        );
        for (slot, root) in [(1, empty_1), (2, full_2), (3, full_3), (4, head_4)] {
            store
                .put_data_column_sidecar(slot, &root, 0, sidecar_bytes(slot as u8))
                .unwrap();
        }
        store.set_head_payload_status(head_4, PayloadStatus::Empty);

        let served = |store: &Store, start, end| range_ssz(store, start, end, &[0], usize::MAX);
        assert_eq!(
            served(&store, 1, 4),
            vec![sidecar_bytes(2), sidecar_bytes(3)]
        );
        // Slot 1 alone, its successor at slot 2 past the window.
        assert!(served(&store, 1, 1).is_empty());
        assert_eq!(served(&store, 2, 2), vec![sidecar_bytes(2)]);
        assert!(served(&store, 4, 4).is_empty(), "an EMPTY head");

        store.set_head_payload_status(head_4, PayloadStatus::Full);
        assert_eq!(served(&store, 4, 4), vec![sidecar_bytes(4)]);
        assert_eq!(
            served(&store, 1, 4),
            vec![sidecar_bytes(2), sidecar_bytes(3), sidecar_bytes(4)]
        );
    }

    /// A fulu block contributes its columns as it always did, even when the
    /// first gloas block after it builds on no payload of its.
    #[test]
    fn a_pre_gloas_blocks_columns_are_served_beside_the_gloas_boundary() {
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            gloas_config_from(1),
            H256::ZERO,
            Checkpoint::default(),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, beacon_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let last_before = slots_per_epoch() - 1;
        let pre_gloas = make_canonical(
            &mut store,
            fulu_test_block(last_before, H256::ZERO, H256::repeat_byte(0xcc)),
        );
        let first_gloas = make_canonical(
            &mut store,
            gloas_bid_block(
                last_before + 1,
                pre_gloas,
                H256::repeat_byte(0xaa),
                H256::repeat_byte(0xbb),
            ),
        );
        store
            .put_data_column_sidecar(last_before, &pre_gloas, 0, sidecar_bytes(1))
            .unwrap();
        store
            .put_data_column_sidecar(last_before + 1, &first_gloas, 0, sidecar_bytes(2))
            .unwrap();

        let found = range_ssz(&store, last_before, last_before + 1, &[0], usize::MAX);
        assert_eq!(found, vec![sidecar_bytes(1)]);
    }

    /// A canonical gloas block row that still names its slot but does not
    /// decode, or that decodes as a lean block, is an error for either range
    /// answer, never a panic: the handler answers the request with a server
    /// error. The damaged block sits between two others, so the envelope
    /// planner meets it as the successor it decodes.
    #[test]
    fn a_canonical_gloas_block_row_that_does_not_decode_is_an_error() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::init_beacon(
            backend.clone(),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Checkpoint::default(),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let payload = |byte: u8| H256::repeat_byte(byte);
        let first = make_canonical(
            &mut store,
            gloas_bid_block(1, H256::ZERO, H256::ZERO, payload(1)),
        );
        let damaged = make_canonical(
            &mut store,
            gloas_bid_block(2, first, payload(1), payload(2)),
        );
        let head = make_canonical(
            &mut store,
            gloas_bid_block(3, damaged, payload(2), payload(3)),
        );
        store.set_head_payload_status(head, PayloadStatus::Full);
        let write_row = |row: Vec<u8>| {
            let mut batch = backend.begin_write().unwrap();
            batch
                .put_batch(Table::BlockHeaders, vec![(damaged.to_ssz(), row)])
                .unwrap();
            batch.commit().unwrap();
        };
        let assert_both_refused = |store: &Store, case: &str| {
            match store.canonical_data_column_sidecars(1, 3, &[0], usize::MAX) {
                Err(Error::CorruptBlock(root)) => assert_eq!(root, damaged, "{case}"),
                Err(other) => panic!("{case}: not the damaged block: {other:?}"),
                Ok(_) => panic!("{case}: the damaged block row was planned"),
            }
            match store.canonical_execution_payload_envelopes(1, 3) {
                Err(Error::CorruptBlock(root)) => assert_eq!(root, damaged, "{case}"),
                Err(other) => panic!("{case}: not the damaged block: {other:?}"),
                Ok(_) => panic!("{case}: the damaged block row was planned"),
            }
        };

        // The fork tag and the start of the block, its slot included, stay;
        // the rest is cut off.
        let row = backend
            .begin_read()
            .unwrap()
            .get(Table::BlockHeaders, &damaged.to_ssz())
            .unwrap()
            .unwrap();
        write_row(row[..120].to_vec());
        assert_eq!(store.stored_block_slot(&damaged).unwrap(), Some(2));
        assert_both_refused(&store, "cut short");

        // A whole lean block under the lean tag, which a beacon directory
        // never holds.
        write_row(
            [
                vec![ForkName::Lean.selector()],
                signed_block(2, first).to_ssz(),
            ]
            .concat(),
        );
        assert!(matches!(
            store.get_signed_block(&damaged),
            Ok(Some(SignedBeaconBlock::Lean(_)))
        ));
        assert_both_refused(&store, "lean");
    }

    /// A head move is seen whole or not at all. Fork choice records the new
    /// head's status before it writes the head root: an answer planned
    /// between the two serves the old head's branch, its head on the FULL
    /// node recorded for it, rather than dropping that head for want of a
    /// status. Once the root is written, the new branch is served.
    #[test]
    fn a_head_move_under_way_serves_the_old_branch_whole_then_the_new_one() {
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Checkpoint::default(),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let payload = |byte: u8| H256::repeat_byte(byte);
        let first = make_canonical(
            &mut store,
            gloas_bid_block(1, H256::ZERO, H256::ZERO, payload(1)),
        );
        let old_head = make_canonical(
            &mut store,
            gloas_bid_block(2, first, payload(1), payload(2)),
        );
        // A sibling of the old head, on slot 1's payload as well.
        let new_head_block = gloas_bid_block(2, first, payload(1), payload(3));
        let new_head = new_head_block.message_hash_tree_root();
        store
            .insert_signed_block(new_head, new_head_block)
            .expect("insert");
        for (slot, root, marker) in [(1, first, 1), (2, old_head, 2), (2, new_head, 3)] {
            store
                .put_data_column_sidecar(slot, &root, 0, sidecar_bytes(marker))
                .unwrap();
        }
        store.set_head_payload_status(old_head, PayloadStatus::Full);
        let served = |store: &Store| range_ssz(store, 1, 2, &[0], usize::MAX);
        let old_branch = vec![sidecar_bytes(1), sidecar_bytes(2)];
        assert_eq!(served(&store), old_branch);

        // Recorded, not yet written.
        store.set_head_payload_status(new_head, PayloadStatus::Full);
        assert_eq!(served(&store), old_branch);

        store
            .update_checkpoints(ForkCheckpoints::head_only(new_head))
            .expect("move the head");
        assert_eq!(served(&store), vec![sidecar_bytes(1), sidecar_bytes(3)]);
    }

    /// What [`HookedBackend`] runs on its first snapshot.
    type SnapshotHook = Box<dyn FnOnce(&InMemoryBackend) + Send>;

    /// An in-memory backend that runs a hook once, when the first snapshot is
    /// opened: whatever lands there falls between a range planner's status
    /// read and its snapshot.
    #[derive(Default)]
    struct HookedBackend {
        inner: InMemoryBackend,
        hook: Mutex<Option<SnapshotHook>>,
    }

    impl StorageBackend for HookedBackend {
        fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
            self.inner.begin_read()
        }

        fn begin_snapshot_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
            if let Some(hook) = self.hook.lock().unwrap().take() {
                hook(&self.inner);
            }
            self.inner.begin_snapshot_read()
        }

        fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    /// The head moves while an answer is planned, after its status read and
    /// before its snapshot: fork choice records the new head and writes it,
    /// as a reorg does. The snapshot names a head the status read had no
    /// record for, so both are read again, and the new branch is served
    /// whole, its head on the FULL node recorded for it.
    #[test]
    fn a_head_move_during_planning_is_read_again_and_served_whole() {
        let backend = Arc::new(HookedBackend::default());
        let mut store = Store::init_beacon(
            backend.clone(),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Checkpoint::default(),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let payload = |byte: u8| H256::repeat_byte(byte);
        let first = make_canonical(
            &mut store,
            gloas_bid_block(1, H256::ZERO, H256::ZERO, payload(1)),
        );
        let old_head = make_canonical(
            &mut store,
            gloas_bid_block(2, first, payload(1), payload(2)),
        );
        let new_head_block = gloas_bid_block(2, first, payload(1), payload(3));
        let new_head = new_head_block.message_hash_tree_root();
        store
            .insert_signed_block(new_head, new_head_block)
            .expect("insert");
        for (slot, root, marker) in [(1, first, 1), (2, old_head, 2), (2, new_head, 3)] {
            store
                .put_data_column_sidecar(slot, &root, 0, sidecar_bytes(marker))
                .unwrap();
        }
        store.set_head_payload_status(old_head, PayloadStatus::Full);
        let fork_choice = store.clone();
        *backend.hook.lock().unwrap() = Some(Box::new(move |inner: &InMemoryBackend| {
            fork_choice.set_head_payload_status(new_head, PayloadStatus::Full);
            // `update_checkpoints`'s batch for this reorg.
            let mut batch = inner.begin_write().unwrap();
            batch
                .put_batch(
                    Table::Metadata,
                    vec![(KEY_HEAD.to_vec(), new_head.to_ssz())],
                )
                .unwrap();
            batch
                .put_batch(
                    Table::BlockRoots,
                    vec![(encode_block_root_key(2), new_head.to_ssz())],
                )
                .unwrap();
            batch.commit().unwrap();
        }));

        assert_eq!(
            range_ssz(&store, 1, 2, &[0], usize::MAX),
            vec![sidecar_bytes(1), sidecar_bytes(3)]
        );
        assert!(
            backend.hook.lock().unwrap().is_none(),
            "moved while planned"
        );
    }

    /// Fork choice leaves a root and picks it again on its other node while
    /// an answer is planned, after its status read and before its snapshot:
    /// the snapshot holds the root's second write, and the record read
    /// before it for that root is the first's. Its generation moved, so both
    /// are read again: A EMPTY, then B, then A FULL serves A's columns, and A
    /// FULL, then B, then A EMPTY withholds A's envelope.
    #[test]
    fn a_head_reselected_on_its_other_node_during_planning_is_read_again() {
        let backend = Arc::new(HookedBackend::default());
        let mut store = Store::init_beacon(
            backend.clone(),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let a = make_canonical(
            &mut store,
            gloas_bid_block(1, H256::ZERO, H256::ZERO, H256::repeat_byte(1)),
        );
        let b_block = gloas_bid_block(1, H256::ZERO, H256::ZERO, H256::repeat_byte(2));
        let b = b_block.message_hash_tree_root();
        store.insert_signed_block(b, b_block).expect("insert");
        for (root, marker) in [(a, 1), (b, 2)] {
            store.insert_verified_payload(1, &test_envelope(root));
            store
                .put_data_column_sidecar(1, &root, 0, sidecar_bytes(marker))
                .unwrap();
        }
        // Fork choice picks A again on `status`, as `get_head` does: the
        // record, then the head batch.
        let reselect_a = |store: &Store, status: PayloadStatus| {
            let fork_choice = store.clone();
            let hook: SnapshotHook = Box::new(move |inner: &InMemoryBackend| {
                fork_choice.set_head_payload_status(a, status);
                let mut batch = inner.begin_write().unwrap();
                batch
                    .put_batch(Table::Metadata, vec![(KEY_HEAD.to_vec(), a.to_ssz())])
                    .unwrap();
                batch
                    .put_batch(
                        Table::BlockRoots,
                        vec![(encode_block_root_key(1), a.to_ssz())],
                    )
                    .unwrap();
                batch.commit().unwrap();
            });
            *backend.hook.lock().unwrap() = Some(hook);
        };

        store.set_head_payload_status(a, PayloadStatus::Empty);
        store.set_head_payload_status(b, PayloadStatus::Full);
        store
            .update_checkpoints(ForkCheckpoints::head_only(b))
            .expect("move the head");
        reselect_a(&store, PayloadStatus::Full);
        assert_eq!(
            range_ssz(&store, 1, 1, &[0], usize::MAX),
            vec![sidecar_bytes(1)]
        );
        assert!(backend.hook.lock().unwrap().is_none(), "reselected");

        store.set_head_payload_status(b, PayloadStatus::Full);
        store
            .update_checkpoints(ForkCheckpoints::head_only(b))
            .expect("move the head");
        reselect_a(&store, PayloadStatus::Empty);
        assert!(canonical_envelopes(&store, 1, 1).is_empty());
        assert!(backend.hook.lock().unwrap().is_none(), "reselected");
        // A's envelope is served once A is FULL: the answer above was
        // withheld for A's status, not for want of an envelope.
        store.set_head_payload_status(a, PayloadStatus::Full);
        assert_eq!(canonical_envelopes(&store, 1, 1), vec![test_envelope(a)]);
    }

    /// The envelope planner pairs the head's status with its snapshot's head
    /// the same way: between fork choice's two writes the old head's
    /// envelope is served, and once the new head root is written, the new
    /// head's.
    #[test]
    fn a_head_move_under_way_serves_the_old_heads_envelope_then_the_new_ones() {
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let payload = |byte: u8| H256::repeat_byte(byte);
        let old_head = make_canonical(
            &mut store,
            gloas_bid_block(1, H256::ZERO, H256::ZERO, payload(1)),
        );
        let new_head_block = gloas_bid_block(1, H256::ZERO, H256::ZERO, payload(2));
        let new_head = new_head_block.message_hash_tree_root();
        store
            .insert_signed_block(new_head, new_head_block)
            .expect("insert");
        let old_envelope = test_envelope(old_head);
        let new_envelope = test_envelope(new_head);
        store.insert_verified_payload(1, &old_envelope);
        store.insert_verified_payload(1, &new_envelope);
        store.set_head_payload_status(old_head, PayloadStatus::Full);
        assert_eq!(
            canonical_envelopes(&store, 1, 1),
            vec![old_envelope.clone()]
        );

        // Recorded, not yet written.
        store.set_head_payload_status(new_head, PayloadStatus::Full);
        assert_eq!(canonical_envelopes(&store, 1, 1), vec![old_envelope]);

        store
            .update_checkpoints(ForkCheckpoints::head_only(new_head))
            .expect("move the head");
        assert_eq!(canonical_envelopes(&store, 1, 1), vec![new_envelope]);
    }

    /// An index row past the head (here written by hand) is not on the
    /// head's chain: it is never served, and in a window that holds the head
    /// as well it never stands as the head's successor, so the head's own
    /// node decides the head's payload, whichever payload the row builds on.
    /// And the last canonical block of a window with no successor is judged
    /// by the head's node only when it is the head itself: with the head's
    /// own row missing from the index, the block before it is not served on
    /// the FULL head's account.
    #[test]
    fn an_index_row_past_the_head_is_not_served_as_the_head() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::init_beacon(
            backend.clone(),
            0,
            gloas_config_from(0),
            H256::ZERO,
            Store::beacon_checkpoint_as_stored(BeaconCheckpoint::default()),
            0,
        );
        store
            .insert_signed_block(H256::ZERO, gloas_test_block(0, H256::ZERO))
            .expect("insert anchor");
        let payload = |byte: u8| H256::repeat_byte(byte);
        let first = make_canonical(
            &mut store,
            gloas_bid_block(1, H256::ZERO, H256::ZERO, payload(1)),
        );
        // The head commits to the zero hash every `test_envelope` reveals, so
        // a successor building on it would take the head's envelope as well
        // as its columns.
        let head = make_canonical(
            &mut store,
            gloas_bid_block(2, first, payload(1), H256::ZERO),
        );
        // Two blocks past the head: one building on the head's payload, one
        // on another.
        let on_head_block = gloas_bid_block(3, head, H256::ZERO, payload(3));
        let on_head = on_head_block.message_hash_tree_root();
        let elsewhere_block = gloas_bid_block(3, head, payload(9), payload(4));
        let elsewhere = elsewhere_block.message_hash_tree_root();
        store
            .insert_signed_block(on_head, on_head_block)
            .expect("insert");
        store
            .insert_signed_block(elsewhere, elsewhere_block)
            .expect("insert");
        for (slot, root, marker) in [
            (1, first, 1),
            (2, head, 2),
            (3, on_head, 3),
            (3, elsewhere, 4),
        ] {
            store.insert_verified_payload(slot, &test_envelope(root));
            store
                .put_data_column_sidecar(slot, &root, 0, sidecar_bytes(marker))
                .unwrap();
        }
        let write_index = |slot: u64, root: Option<H256>| {
            let mut batch = backend.begin_write().unwrap();
            let key = encode_block_root_key(slot);
            match root {
                Some(root) => batch.put_batch(Table::BlockRoots, vec![(key, root.to_ssz())]),
                None => batch.delete_batch(Table::BlockRoots, vec![key]),
            }
            .unwrap();
            batch.commit().unwrap();
        };

        // A row past the head that builds on the head's payload does not make
        // an EMPTY head's payload canonical.
        write_index(3, Some(on_head));
        store.set_head_payload_status(head, PayloadStatus::Empty);
        assert!(canonical_envelopes(&store, 2, 3).is_empty());
        assert!(range_ssz(&store, 2, 3, &[0], usize::MAX).is_empty());

        // One that builds on another payload does not take it off a FULL
        // head, and is not served itself.
        write_index(3, Some(elsewhere));
        store.set_head_payload_status(head, PayloadStatus::Full);
        assert_eq!(canonical_envelopes(&store, 2, 3), vec![test_envelope(head)]);
        assert_eq!(
            range_ssz(&store, 2, 3, &[0], usize::MAX),
            vec![sidecar_bytes(2)]
        );
        assert!(canonical_envelopes(&store, 3, 3).is_empty());
        assert!(range_ssz(&store, 3, 3, &[0], usize::MAX).is_empty());

        // The head's own row missing: slot 1 ends the window with no
        // successor, and is not the head.
        write_index(2, None);
        assert!(canonical_envelopes(&store, 1, 1).is_empty());
        assert!(range_ssz(&store, 1, 1, &[0], usize::MAX).is_empty());
    }

    /// Every sidecar of a [`StoredDataColumns`] answer, bytes only.
    fn collect_ssz(answer: StoredDataColumns) -> Vec<Vec<u8>> {
        answer
            .map(|row| row.expect("an in-memory read does not fail").ssz)
            .collect()
    }

    fn range_ssz(
        store: &Store,
        start: u64,
        end: u64,
        columns: &[u64],
        limit: usize,
    ) -> Vec<Vec<u8>> {
        collect_ssz(
            store
                .canonical_data_column_sidecars(start, end, columns, limit)
                .expect("plan"),
        )
    }

    #[test]
    fn a_range_answer_reads_no_row_until_asked_and_stops_at_its_limit() {
        let mut store = beacon_test_store_with_anchor();
        let root = make_canonical(&mut store, beacon_test_block(9, H256::ZERO));
        for index in [1, 3, 5] {
            store
                .put_data_column_sidecar(9, &root, index, sidecar_bytes(index as u8))
                .unwrap();
        }

        // Five lookups planned (columns 1 to 5), at most three can be stored.
        let mut answer = store
            .canonical_data_column_sidecars(9, 9, &[1, 2, 3, 4, 5], usize::MAX)
            .unwrap();
        assert_eq!(answer.remaining(), 5);
        // A row written after the plan is still served: the plan names keys,
        // not bytes.
        store
            .put_data_column_sidecar(9, &root, 2, sidecar_bytes(2))
            .unwrap();
        let first = answer.next().unwrap().unwrap();
        assert_eq!(
            first,
            StoredDataColumn {
                slot: 9,
                root,
                index: 1,
                ssz: sidecar_bytes(1)
            }
        );
        let rest: Vec<Vec<u8>> = collect_ssz(answer);
        assert_eq!(
            rest,
            vec![sidecar_bytes(2), sidecar_bytes(3), sidecar_bytes(5)]
        );

        // The limit counts sidecars served, not lookups: the misses before
        // it do not spend it.
        assert_eq!(
            range_ssz(&store, 9, 9, &[0, 1, 2, 3, 4, 5], 2),
            vec![sidecar_bytes(1), sidecar_bytes(2)]
        );
        assert!(range_ssz(&store, 9, 9, &[], usize::MAX).is_empty());
    }

    /// A batch holds at most its row bound, makes at most its lookup bound
    /// (a run of misses is an empty batch, not the end), and reads through
    /// one view.
    #[test]
    fn a_batch_stops_at_its_row_bound_and_its_lookup_bound() {
        let mut store = beacon_test_store_with_anchor();
        let root = make_canonical(&mut store, beacon_test_block(9, H256::ZERO));
        for index in [0, 1, 2, 120, 121] {
            store
                .put_data_column_sidecar(9, &root, index, sidecar_bytes(index as u8))
                .unwrap();
        }
        let all: Vec<u64> = (0..128).collect();
        let mut answer = store
            .canonical_data_column_sidecars(9, 9, &all, usize::MAX)
            .unwrap();

        let indices = |batch: Vec<Result<StoredDataColumn, Error>>| -> Vec<u64> {
            batch.into_iter().map(|row| row.unwrap().index).collect()
        };
        assert_eq!(indices(answer.next_batch(2, 100)), vec![0, 1]);
        // Lookups 2..=11: one hit, then misses up to the lookup bound.
        assert_eq!(indices(answer.next_batch(16, 10)), vec![2]);
        let mut misses = 0;
        loop {
            let batch = answer.next_batch(16, 10);
            if !batch.is_empty() {
                assert_eq!(indices(batch), vec![120, 121]);
                break;
            }
            assert!(!answer.is_exhausted(), "a run of misses is not the end");
            misses += 1;
        }
        assert_eq!(misses, 10, "lookups 12..=111 come back as empty batches");
        assert!(answer.next_batch(16, 10).is_empty());
        assert!(answer.is_exhausted());
        assert!(answer.next_batch(16, 10).is_empty());
    }

    /// A window ending at `u64::MAX` holds that slot. The block there is a
    /// gloas one only when the fork's first slot is one a `u64` holds: on a
    /// chain that never schedules gloas, or schedules it at an epoch starting
    /// past `u64::MAX`, its columns are served though its node is not the FULL
    /// head, which a gloas block's need.
    #[test]
    fn a_column_range_ending_at_the_last_slot_serves_it() {
        let top = u64::MAX;
        let store_with = |config: Config, block: &SignedBeaconBlock, status: PayloadStatus| {
            let mut store = Store::init_beacon(
                Arc::new(InMemoryBackend::new()),
                0,
                config,
                H256::ZERO,
                Checkpoint::default(),
                top - 1,
            );
            store
                .insert_signed_block(H256::ZERO, beacon_test_block(top - 1, H256::ZERO))
                .expect("insert anchor");
            let root = make_canonical(&mut store, block.clone());
            store.set_head_payload_status(root, status);
            store
                .put_data_column_sidecar(top, &root, 0, sidecar_bytes(1))
                .unwrap();
            store
        };

        let fulu = fulu_test_block(top, H256::ZERO, H256::repeat_byte(0xcc));
        let gloas = gloas_bid_block(top, H256::ZERO, H256::ZERO, H256::repeat_byte(1));
        // The epoch `top` is in, the last one to start at a slot at all.
        let last_epoch = top / slots_per_epoch();
        let never = gloas_config_from(ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH);
        let past_the_end = gloas_config_from(last_epoch + 1);
        assert!(past_the_end.gloas_fork_epoch < never.gloas_fork_epoch);
        for store in [
            store_with(never, &fulu, PayloadStatus::Empty),
            store_with(past_the_end, &fulu, PayloadStatus::Empty),
            store_with(gloas_config_from(last_epoch), &gloas, PayloadStatus::Full),
            store_with(gloas_config_from(0), &gloas, PayloadStatus::Full),
        ] {
            for start in [top - 1, top] {
                assert_eq!(
                    range_ssz(&store, start, top, &[0], usize::MAX),
                    vec![sidecar_bytes(1)]
                );
            }
        }
        let empty_head = store_with(gloas_config_from(last_epoch), &gloas, PayloadStatus::Empty);
        assert!(range_ssz(&empty_head, top, top, &[0], usize::MAX).is_empty());
    }

    /// `take` hands the rest of the answer over and leaves an exhausted one,
    /// so a caller can read it elsewhere and put back what is left.
    #[test]
    fn taking_an_answer_leaves_nothing_behind() {
        let mut store = beacon_test_store_with_anchor();
        let root = make_canonical(&mut store, beacon_test_block(9, H256::ZERO));
        store
            .put_data_column_sidecar(9, &root, 4, sidecar_bytes(4))
            .unwrap();
        let mut answer = store
            .canonical_data_column_sidecars(9, 9, &[4], usize::MAX)
            .unwrap();
        let mut taken = answer.take_remaining();
        assert!(answer.is_exhausted());
        assert!(answer.next().is_none());
        assert_eq!(taken.remaining(), 1);
        assert_eq!(collect_ssz(taken.take_remaining()), vec![sidecar_bytes(4)]);
    }

    /// A checked batch hands a row out only once it decodes as its slot's
    /// fork and names the slot, block and column it is keyed under. A row
    /// that does not comes after the good rows before it, as an error, and
    /// ends the answer: nothing after it is read.
    #[test]
    fn a_checked_batch_ends_the_answer_at_a_row_that_is_not_what_its_key_names() {
        let mut store = gloas_scheduled_store();
        let slot = 2 * slots_per_epoch() + 3;
        let root = H256::repeat_byte(7);
        let other = H256::repeat_byte(8);
        for block_root in [root, other] {
            store
                .insert_signed_block(block_root, beacon_test_block(slot, H256::ZERO))
                .unwrap();
        }
        store
            .put_data_column(&gloas_sidecar_at(slot, 0, root))
            .unwrap();
        store
            .put_data_column(&gloas_sidecar_at(slot, 4, root))
            .unwrap();
        // Column 1's key holds column 2's sidecar.
        let misplaced = gloas_sidecar_at(slot, 2, root).to_ssz();
        store
            .put_data_column_sidecar(slot, &root, 1, misplaced)
            .unwrap();
        // Column 3's key holds bytes that decode as no sidecar.
        store
            .put_data_column_sidecar(slot, &root, 3, vec![0xff; 7])
            .unwrap();
        // Another block's column 0 holds this block's.
        let foreign = gloas_sidecar_at(slot, 0, root).to_ssz();
        store
            .put_data_column_sidecar(slot, &other, 0, foreign)
            .unwrap();
        let plan = |identifiers: Vec<(H256, Vec<u64>)>| {
            store
                .data_column_sidecars_of(identifiers, usize::MAX)
                .unwrap()
        };

        // Well-formed rows pass, and a miss (column 2) is passed over.
        let mut answer = plan(vec![(root, vec![0, 2, 4])]);
        let served: Vec<u64> = answer
            .next_checked_batch(16, 16)
            .into_iter()
            .map(|row| row.unwrap().index)
            .collect();
        assert_eq!(served, vec![0, 4]);

        let mut answer = plan(vec![(root, vec![0, 1, 4])]);
        let batch = answer.next_checked_batch(16, 16);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].as_ref().unwrap().index, 0);
        assert!(matches!(
            batch[1],
            Err(Error::MisplacedDataColumn { index: 1, .. })
        ));
        assert!(answer.is_exhausted(), "column 4 is never read");

        let mut answer = plan(vec![(root, vec![3, 4])]);
        let batch = answer.next_checked_batch(16, 16);
        assert!(matches!(
            batch.as_slice(),
            [Err(Error::UndecodableDataColumn { .. })]
        ));
        assert!(answer.is_exhausted());

        let mut answer = plan(vec![(other, vec![0]), (root, vec![0])]);
        let batch = answer.next_checked_batch(16, 16);
        assert!(matches!(
            batch.as_slice(),
            [Err(Error::MisplacedDataColumn { root: misplaced_root, index: 0, .. })]
                if *misplaced_root == other
        ));
        assert!(answer.is_exhausted());
    }

    /// A by-root plan reads each root's slot out of its block row, so a row
    /// truncated or corrupt at rest is an error the request handler answers
    /// with `SERVER_ERROR`, never a panic on the swarm's task: too short for
    /// the offset, an offset pointing past the row or inside the fixed part,
    /// and a selector naming no beacon fork.
    #[test]
    fn a_corrupt_block_row_is_an_error_when_planning_by_root() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = beacon_test_store(Arc::clone(&backend));
        let good = beacon_test_block(9, H256::ZERO);
        let good_root = good.message_hash_tree_root();
        let mut store_mut = store.clone();
        store_mut.insert_signed_block(good_root, good).unwrap();
        let good_row = backend
            .begin_read()
            .unwrap()
            .get(Table::BlockHeaders, &good_root.to_ssz())
            .unwrap()
            .expect("the block row");

        let mut far_offset = good_row.clone();
        far_offset[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut inside_fixed_part = good_row.clone();
        inside_fixed_part[1..5].copy_from_slice(&4u32.to_le_bytes());
        let mut lean_selector = good_row.clone();
        lean_selector[0] = 255;
        let mut unknown_selector = good_row.clone();
        unknown_selector[0] = 200;
        let corrupt_rows: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0],
            vec![0, 100, 0],
            good_row[..good_row.len().min(104)].to_vec(),
            far_offset,
            inside_fixed_part,
            lean_selector,
            unknown_selector,
        ];
        for (n, row) in corrupt_rows.into_iter().enumerate() {
            let root = H256::repeat_byte(0x40 + n as u8);
            let mut batch = backend.begin_write().unwrap();
            batch
                .put_batch(Table::BlockHeaders, vec![(root.to_ssz(), row)])
                .unwrap();
            batch.commit().unwrap();
            assert!(
                matches!(
                    store.data_column_sidecars_of(vec![(root, vec![0])], usize::MAX),
                    Err(Error::CorruptBlock(corrupt)) if corrupt == root
                ),
                "corrupt row {n} is an error"
            );
            assert!(matches!(
                store.stored_block_slot(&root),
                Err(Error::CorruptBlock(corrupt)) if corrupt == root
            ));
            // The state rebuild's slot read fails the read rather than
            // panicking on the row.
            let view = backend.begin_read().unwrap();
            assert!(try_block_slot_in(view.as_ref(), Chain::Beacon, &root).is_err());
        }

        // The well-formed row still plans, and an unknown root is skipped.
        let plan = store
            .data_column_sidecars_of(
                vec![(H256::repeat_byte(0x99), vec![0]), (good_root, vec![0])],
                usize::MAX,
            )
            .unwrap();
        assert_eq!(plan.remaining(), 1);
        assert_eq!(store.stored_block_slot(&good_root).unwrap(), Some(9));
        assert_eq!(
            store.stored_block_slot(&H256::repeat_byte(0x99)).unwrap(),
            None
        );
    }

    /// A by-root answer carries no column of a block parked before import,
    /// nor of one whose payload the execution client refused, though both keep
    /// their block row and their columns. Importing the parked one brings its
    /// columns into the next answer. A gloas block stays admitted when its own
    /// payload is refused, and its columns are left out all the same.
    #[test]
    fn a_root_answer_leaves_out_the_columns_of_parked_and_refused_blocks() {
        use crate::beacon_api_index::ExecutionVerdict;

        let mut store = beacon_test_store_with_anchor();
        let root_of = |block: SignedBeaconBlock| {
            let slot = block.slot();
            let root = block.message_hash_tree_root();
            for index in [0, 7] {
                store
                    .put_data_column_sidecar(slot, &root, index, sidecar_bytes(slot as u8))
                    .unwrap();
            }
            (root, block)
        };
        let (imported, imported_block) = root_of(beacon_test_block(9, H256::ZERO));
        let (parked, parked_block) = root_of(beacon_test_block(10, H256::repeat_byte(0xee)));
        let (gloas, gloas_block) = root_of(gloas_test_block(11, imported));
        store.insert_signed_block(imported, imported_block).unwrap();
        store
            .insert_pending_block(parked, parked_block.clone())
            .unwrap();
        let served = |store: &Store| -> Vec<(u64, H256)> {
            store
                .data_column_sidecars_of(
                    [gloas, parked, imported].map(|root| (root, vec![0, 7])),
                    16,
                )
                .unwrap()
                .map(|row| row.unwrap())
                .map(|row| (row.slot, row.root))
                .collect()
        };

        assert!(store.has_block(&parked), "the premise: its row is stored");
        assert_eq!(served(&store), [(9, imported); 2]);
        store.insert_signed_block(parked, parked_block).unwrap();
        assert_eq!(
            served(&store),
            [(10, parked), (10, parked), (9, imported), (9, imported)]
        );

        for (verdict, columns) in [
            (ExecutionVerdict::NotValidated, 4),
            (ExecutionVerdict::Valid, 4),
            (ExecutionVerdict::Invalid, 2),
        ] {
            store.record_execution_verdict(parked, verdict);
            assert_eq!(served(&store).len(), columns, "{verdict:?}");
        }
        assert!(store.has_admitted_block(&imported).unwrap());
        assert_eq!(served(&store), [(9, imported); 2]);

        // The admission check lets a refused gloas block through, so only the
        // verdict on its payload keeps its columns back.
        store.insert_signed_block(gloas, gloas_block).unwrap();
        for verdict in [ExecutionVerdict::NotValidated, ExecutionVerdict::Valid] {
            store.record_execution_verdict(gloas, verdict);
            assert_eq!(
                served(&store),
                [(11, gloas), (11, gloas), (9, imported), (9, imported)],
                "{verdict:?}"
            );
        }
        store.record_execution_verdict(gloas, ExecutionVerdict::Invalid);
        assert!(store.has_admitted_block(&gloas).unwrap(), "the premise");
        assert_eq!(served(&store), [(9, imported); 2]);
    }

    #[test]
    fn a_root_answer_follows_the_order_asked_and_skips_unknown_roots() {
        let mut store = beacon_test_store_with_anchor();
        let block_9 = beacon_test_block(9, H256::ZERO);
        let root_9 = block_9.message_hash_tree_root();
        store.insert_signed_block(root_9, block_9).expect("insert");
        let root_10 = make_canonical(&mut store, beacon_test_block(10, root_9));
        for (slot, root) in [(9, root_9), (10, root_10)] {
            for index in [0, 7] {
                store
                    .put_data_column_sidecar(
                        slot,
                        &root,
                        index,
                        sidecar_bytes(slot as u8 + index as u8),
                    )
                    .unwrap();
            }
        }

        let identifiers = vec![
            (root_10, vec![7, 0]),
            (H256::repeat_byte(0x55), vec![0]),
            (root_9, vec![3, 0]),
        ];
        let answer = store
            .data_column_sidecars_of(identifiers.clone(), usize::MAX)
            .unwrap();
        let rows: Vec<StoredDataColumn> = answer.map(Result::unwrap).collect();
        let found: Vec<(u64, Vec<u8>)> = rows.into_iter().map(|row| (row.slot, row.ssz)).collect();
        assert_eq!(
            found,
            vec![
                (10, sidecar_bytes(17)),
                (10, sidecar_bytes(10)),
                (9, sidecar_bytes(9)),
            ]
        );

        let limited = store.data_column_sidecars_of(identifiers, 1).unwrap();
        assert_eq!(collect_ssz(limited), vec![sidecar_bytes(17)]);
    }

    #[test]
    fn many_sidecars_are_written_in_one_batch() {
        let store = gloas_scheduled_store();
        let root = H256::repeat_byte(4);
        let slot = 2 * slots_per_epoch() + 1;
        let sidecars: Vec<DataColumnSidecar> = [9, 2, 64]
            .into_iter()
            .map(|index| gloas_sidecar_at(slot, index, root))
            .collect();
        let refs: Vec<&DataColumnSidecar> = sidecars.iter().collect();
        store.put_data_columns(&refs).unwrap();
        store.put_data_columns(&[]).unwrap();

        assert_eq!(
            store.data_column_indices_for(slot, &root).unwrap(),
            vec![2, 9, 64]
        );
        assert_eq!(
            store.data_column_indices_for_strict(slot, &root).unwrap(),
            vec![2, 9, 64]
        );
        for sidecar in &sidecars {
            assert_eq!(
                store
                    .get_data_column(slot, &root, sidecar.index())
                    .unwrap()
                    .as_ref(),
                Some(sidecar)
            );
        }
    }

    #[test]
    fn pruning_drops_exactly_the_slots_below_the_cutoff_and_records_the_floor() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = beacon_test_store(Arc::clone(&backend));
        let roots = [H256::repeat_byte(1), H256::repeat_byte(0xff)];
        for slot in [0, 5, 6, 7, u64::from(u32::MAX) + 6] {
            for root in &roots {
                for index in [0, 127] {
                    store
                        .put_data_column_sidecar(slot, root, index, sidecar_bytes(slot as u8))
                        .unwrap();
                }
            }
        }
        // A parked row is not the pruner's: finality and startup handle those.
        store
            .put_pending_data_column_sidecar(1, &roots[0], 0, sidecar_bytes(1))
            .unwrap();
        let held = |slot: u64| -> Vec<u64> {
            roots
                .iter()
                .flat_map(|root| store.data_column_indices_for(slot, root).unwrap())
                .collect()
        };
        assert_eq!(store.data_columns_pruned_below().unwrap(), 0);

        assert_eq!(store.prune_data_columns_before(6).unwrap(), Some(0..6));
        assert!(held(0).is_empty());
        assert!(
            held(5).is_empty(),
            "every root and column of a pruned slot goes"
        );
        assert_eq!(
            held(6),
            vec![0, 127, 0, 127],
            "the cutoff slot itself stays"
        );
        assert_eq!(held(7), vec![0, 127, 0, 127]);
        assert_eq!(store.data_columns_pruned_below().unwrap(), 6);
        assert_eq!(
            store
                .take_pending_data_column_sidecar(1, &roots[0], 0)
                .unwrap(),
            Some(sidecar_bytes(1))
        );

        // Not above the floor: nothing to do.
        assert_eq!(store.prune_data_columns_before(6).unwrap(), None);
        assert_eq!(store.prune_data_columns_before(3).unwrap(), None);
        assert_eq!(store.data_columns_pruned_below().unwrap(), 6);

        // The next prune starts where the last one stopped, and a slot whose
        // big-endian bytes share a prefix with the cutoff's is judged by its
        // whole value.
        assert_eq!(store.prune_data_columns_before(8).unwrap(), Some(6..8));
        assert!(held(6).is_empty() && held(7).is_empty());
        assert_eq!(held(u64::from(u32::MAX) + 6), vec![0, 127, 0, 127]);

        // The floor is on disk, not in this `Store`.
        let reopened = beacon_test_store(backend);
        assert_eq!(reopened.data_columns_pruned_below().unwrap(), 8);
    }

    /// A gloas chain over genesis for the block history prune: a block at
    /// every slot of `1..=last` but slot 5, a second block at slot 3 that lost,
    /// an envelope for each, and the rows an import, an execution verdict and
    /// a rewards query leave. States count as pruned below `states_from`.
    ///
    /// Returns the store, the canonical `(slot, root)`s from genesis on, and
    /// the losing block's root.
    fn store_with_block_history(
        backend: Arc<dyn StorageBackend>,
        last: u64,
        states_from: u64,
    ) -> (Store, Vec<(u64, H256)>, H256) {
        let genesis = beacon_test_block(0, H256::ZERO);
        let genesis_root = genesis.message_hash_tree_root();
        let checkpoint = Checkpoint {
            root: genesis_root,
            slot: 0,
        };
        let config = gloas_config_from(0);
        let mut store = Store::init_beacon(backend, 0, config, genesis_root, checkpoint, 0);
        store.insert_signed_block(genesis_root, genesis).unwrap();
        store.index_beacon_anchor(genesis_root).unwrap();

        let mut chain = vec![(0, genesis_root)];
        let mut side = H256::ZERO;
        for slot in (1..=last).filter(|&slot| slot != 5) {
            let parent = chain.last().unwrap().1;
            if slot == 3 {
                // Its state root sets it apart from the canonical block.
                let mut block = gloas_test_block(slot, parent);
                if let SignedBeaconBlock::Gloas(block) = &mut block {
                    block.message.state_root = H256::repeat_byte(0x51);
                }
                side = block.message_hash_tree_root();
                store.insert_signed_block(side, block).unwrap();
                store.insert_verified_payload(slot, &test_envelope(side));
            }
            let root = make_canonical(&mut store, gloas_test_block(slot, parent));
            store.insert_verified_payload(slot, &test_envelope(root));
            chain.push((slot, root));
        }
        let rewards = crate::block_rewards::StoredBlockRewards {
            proposer_index: 0,
            attestations: 1,
            sync_aggregate: 2,
            proposer_slashings: 3,
            attester_slashings: 4,
        };
        for root in chain.iter().map(|&(_, root)| root).chain([side]) {
            store.set_gloas_block_timeliness(root, [true, true]);
            store.record_execution_verdict(root, crate::beacon_api_index::ExecutionVerdict::Valid);
            store.put_block_rewards(&root, &rewards).unwrap();
        }
        store.backfill_beacon_api_index(usize::MAX).unwrap();
        store.set_metadata(KEY_STATES_PRUNED_BELOW, &states_from);
        (store, chain, side)
    }

    /// How many rows of the block tables, and how many `Metadata` keys, name
    /// `root` as the block they are about.
    fn rows_about(backend: &dyn StorageBackend, root: &H256) -> usize {
        let view = backend.begin_read().unwrap();
        let tables = [
            Table::BlockHeaders,
            Table::BlockTimeliness,
            Table::ExecutionPayloadEnvelopes,
            Table::Metadata,
        ];
        let keys = tables.iter().flat_map(|&table| {
            view.prefix_keys(table, &[])
                .unwrap()
                .map(|key| key.unwrap())
                .collect::<Vec<_>>()
        });
        keys.filter(|key| key.ends_with(&root.0)).count()
    }

    #[test]
    fn pruning_block_history_drops_every_branch_and_every_row_below_the_cutoff() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let (store, chain, side) = store_with_block_history(backend.clone(), 12, 10);
        let genesis_rows = rows_about(backend.as_ref(), &chain[0].1);
        // Block, timeliness, envelope; summary, slot, parent, verdict, rewards.
        assert_eq!(rows_about(backend.as_ref(), &side), 8);
        assert_eq!(store.earliest_servable_block_slot().unwrap(), 0);

        assert_eq!(
            store.prune_block_history_before(6, 100).unwrap(),
            Some(1..6)
        );

        for &(slot, root) in &chain[1..] {
            let kept = slot >= 6;
            let rows = rows_about(backend.as_ref(), &root);
            assert_eq!(rows, if kept { 8 } else { 0 }, "slot {slot}");
            assert_eq!(store.has_admitted_block(&root).unwrap(), kept);
            assert_eq!(store.canonical_root_at_slot(slot).unwrap().is_some(), kept);
        }
        assert_eq!(rows_about(backend.as_ref(), &side), 0, "the losing block");
        // Genesis keeps everything (STORE-001), but the chain no longer
        // starts there.
        assert_eq!(rows_about(backend.as_ref(), &chain[0].1), genesis_rows);
        assert_eq!(
            store.canonical_root_at_slot(0).unwrap(),
            Some(chain[0].1),
            "genesis stays canonical"
        );
        assert_eq!(store.block_history_pruned_below().unwrap(), 6);
        assert_eq!(store.earliest_canonical_block_slot().unwrap(), Some(6));
        assert_eq!(store.earliest_servable_block_slot().unwrap(), 6);

        // Not above the floor: nothing to do.
        assert_eq!(store.prune_block_history_before(6, 100).unwrap(), None);
        assert_eq!(store.prune_block_history_before(2, 100).unwrap(), None);
    }

    /// Whatever cutoff it is given, the prune stops where states are still
    /// held, which is at or below the finalized block.
    #[test]
    fn pruning_block_history_never_reaches_a_block_whose_state_may_be_held() {
        let (store, chain, _) = store_with_block_history(Arc::new(InMemoryBackend::new()), 12, 8);
        assert_eq!(
            store.prune_block_history_before(u64::MAX, 100).unwrap(),
            Some(1..8)
        );
        let kept = chain.iter().filter(|(slot, _)| *slot >= 8);
        for (slot, root) in kept {
            assert!(store.has_admitted_block(root).unwrap(), "slot {slot}");
        }
        assert_eq!(
            store.prune_block_history_before(u64::MAX, 100).unwrap(),
            None
        );
    }

    /// A prune stopped between two batches leaves a floor that is right for
    /// what is left, and a reopened store goes on from it. The floor may name
    /// an empty slot, which is where answers then start.
    #[test]
    fn an_interrupted_block_history_prune_resumes_from_its_floor() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let (store, chain, _) = store_with_block_history(backend.clone(), 12, 10);
        assert_eq!(store.prune_block_history_before(9, 4).unwrap(), Some(1..5));
        drop(store);

        let store = Store::from_db_state(backend.clone()).unwrap().unwrap();
        assert_eq!(store.block_history_pruned_below().unwrap(), 5);
        assert_eq!(store.earliest_canonical_block_slot().unwrap(), Some(6));
        assert_eq!(
            store.earliest_servable_block_slot().unwrap(),
            5,
            "slot 5 was empty, and saying so is an answer"
        );
        // The next batch starts at the first block left.
        assert_eq!(store.prune_block_history_before(9, 4).unwrap(), Some(6..9));
        assert_eq!(store.prune_block_history_before(9, 4).unwrap(), None);
        assert_eq!(rows_about(backend.as_ref(), &chain[7].1), 0, "slot 8");
        assert_eq!(store.earliest_servable_block_slot().unwrap(), 9);
    }

    /// While the Beacon API index is being backfilled a losing block may not
    /// be in it yet, so nothing is pruned past it.
    #[test]
    fn block_history_is_not_pruned_while_the_api_index_is_incomplete() {
        let (store, _, _) = store_with_block_history(Arc::new(InMemoryBackend::new()), 12, 10);
        store
            .write_index_state(&Default::default(), Vec::new())
            .expect("reset the index state");
        assert_eq!(store.prune_block_history_before(9, 100).unwrap(), None);
        store.backfill_beacon_api_index(usize::MAX).unwrap();
        assert_eq!(
            store.prune_block_history_before(9, 100).unwrap(),
            Some(1..9)
        );
    }

    /// Block history goes in as one run of the chain: admitted and canonical,
    /// out of fork choice, and over whatever rows a branch that lost had left
    /// in between.
    #[test]
    fn block_history_joins_the_chain_below_the_oldest_block() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let blocks = {
            let mut parent = H256::repeat_byte(9);
            [3, 4, 6, 7].map(|slot| {
                let block = gloas_test_block(slot, parent);
                parent = block.message_hash_tree_root();
                (parent, block)
            })
        };
        let anchor = blocks[3].0;
        let checkpoint = Checkpoint {
            root: anchor,
            slot: 7,
        };
        let config = gloas_config_from(0);
        let mut store = Store::init_beacon(backend, 0, config, anchor, checkpoint, 7);
        store
            .insert_signed_block(anchor, blocks[3].1.clone())
            .unwrap();
        store.index_beacon_anchor(anchor).unwrap();
        // The chain from before a long stop: a block at slot 2 that the new
        // ones do not reach yet, and a stale row at slot 5, empty on this one.
        let mut batch = store.backend.begin_write().unwrap();
        let stale = [(5, H256::repeat_byte(5)), (2, H256::repeat_byte(2))]
            .map(|(slot, root)| (encode_block_root_key(slot), root.to_ssz()));
        batch.put_batch(Table::BlockRoots, stale.into()).unwrap();
        batch.commit().unwrap();

        let oldest = |store: &Store| store.oldest_linked_block(anchor).unwrap().unwrap().slot;
        assert_eq!(oldest(&store), 7, "not the lowest row of the index");

        let live = store.block_index().len();
        let envelope = {
            let mut envelope = test_envelope(blocks[2].0);
            envelope.message.payload.slot_number = 6;
            envelope
        };
        // Not the parent of what is above it: refused.
        assert!(
            !store
                .insert_block_history(anchor, &blocks[..2], &[])
                .unwrap()
        );
        assert!(
            store
                .insert_block_history(anchor, &blocks[..3], &[envelope])
                .unwrap()
        );

        assert_eq!(oldest(&store), 3);
        for (root, block) in &blocks[..3] {
            assert!(store.has_admitted_block(root).unwrap());
            let canonical = store.canonical_root_at_slot(block.slot()).unwrap();
            assert_eq!(canonical, Some(*root));
        }
        assert_eq!(store.canonical_root_at_slot(5).unwrap(), None);
        assert_eq!(store.block_index().len(), live, "nothing for fork choice");
        let envelope = store.get_execution_payload_envelope(&blocks[2].0).unwrap();
        assert!(envelope.is_some());
    }

    /// A prune that passed the slots first wins: nothing is stored below its
    /// floor, where no later prune would look.
    #[test]
    fn block_history_below_the_pruned_floor_is_not_stored() {
        let (store, chain, _) = store_with_block_history(Arc::new(InMemoryBackend::new()), 12, 10);
        let block = store.get_signed_block(&chain[5].1).unwrap().unwrap();
        assert_eq!(block.slot(), 6);
        assert!(store.prune_block_history_before(8, 100).unwrap().is_some());
        let above = chain[7];
        assert_eq!(above.0, 8);
        let parent = gloas_test_block(7, chain[5].1);
        let parent_root = parent.message_hash_tree_root();
        assert_eq!(parent_root, chain[6].1);
        let stored = store.insert_block_history(above.1, &[(parent_root, parent)], &[]);
        assert!(!stored.unwrap());
        assert!(!store.has_admitted_block(&parent_root).unwrap());
    }

    /// A prune floor row that is not an SSZ `u64` (a short or long value) is
    /// an error from the read and from the prune that starts at it, never a
    /// panic: the read sits on the network's request path.
    #[test]
    fn a_corrupt_prune_floor_is_an_error_not_a_panic() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = beacon_test_store(backend.clone());
        for corrupt in [vec![1u8, 2, 3], vec![0u8; 9]] {
            let row = vec![(KEY_DATA_COLUMNS_PRUNED_BELOW.to_vec(), corrupt)];
            let mut batch = backend.begin_write().unwrap();
            batch.put_batch(Table::Metadata, row).unwrap();
            batch.commit().unwrap();

            assert!(matches!(
                store.data_columns_pruned_below(),
                Err(Error::CorruptMetadata("data_columns_pruned_below"))
            ));
            assert!(matches!(
                store.prune_data_columns_before(8),
                Err(Error::CorruptMetadata(_))
            ));
        }
    }

    #[test]
    fn deleting_live_chain_entries_removes_exactly_those_roots() {
        let mut store = Store::test_store();
        let kept = H256::repeat_byte(1);
        let removed = H256::repeat_byte(2);

        store.insert_live_chain_entry(9, kept, H256::ZERO);
        store.insert_live_chain_entry(9, removed, H256::ZERO);
        assert_eq!(store.block_index().len(), 2);

        store.delete_live_chain_entries(&[(9, removed)]);

        let index = store.block_index();
        assert!(index.contains_key(&kept));
        assert!(!index.contains_key(&removed));
    }

    /// The lookup seeks past the slot asked about and stops at the first
    /// child: the live blocks up to that slot are never read.
    #[test]
    fn a_live_child_is_looked_for_past_the_slot_only() {
        let (mut store, counts) = counting_store();
        let parent = H256::repeat_byte(0xaa);
        let other = H256::repeat_byte(0xbb);
        for slot in 1..=50 {
            store.insert_live_chain_entry(slot, H256::repeat_byte(slot as u8), parent);
        }
        store.insert_live_chain_entry(60, H256::repeat_byte(60), other);
        store.insert_live_chain_entry(61, H256::repeat_byte(61), parent);
        store.insert_live_chain_entry(62, H256::repeat_byte(62), other);
        let seeks_for = |parent: &H256, slot| {
            let before = counts.seeks(Table::LiveChain);
            let found = store
                .has_live_chain_child_after(parent, slot)
                .expect("read");
            (found, counts.seeks(Table::LiveChain) - before)
        };

        assert_eq!(seeks_for(&parent, 50), (true, 2));
        assert_eq!(seeks_for(&parent, 61), (false, 2));
        assert_eq!(seeks_for(&other, 0), (true, 51));
        assert_eq!(seeks_for(&parent, u64::MAX), (false, 0));
    }

    #[test]
    fn block_index_at_slot_holds_exactly_that_slots_rows() {
        let mut store = Store::test_store();
        let parent = H256::repeat_byte(9);
        let first = H256::repeat_byte(1);
        let second = H256::repeat_byte(2);
        let below = H256::repeat_byte(3);
        let above = H256::repeat_byte(4);

        store.insert_live_chain_entry(9, first, parent);
        store.insert_live_chain_entry(9, second, parent);
        store.insert_live_chain_entry(8, below, parent);
        store.insert_live_chain_entry(10, above, first);

        let at_nine = store.block_index_at_slot(9);
        let expected: HashMap<H256, (u64, H256)> =
            [(first, (9, parent)), (second, (9, parent))].into();
        assert_eq!(at_nine, expected);

        let full = store.block_index();
        let from_full: HashMap<H256, (u64, H256)> = full
            .into_iter()
            .filter(|(_, (slot, _))| *slot == 9)
            .collect();
        assert_eq!(at_nine, from_full);

        assert!(store.block_index_at_slot(11).is_empty());
    }

    // ============ Finalized State Pruning Tests ============

    /// The slot a beacon block's row yields through the cheap read must be the
    /// slot a full decode yields, for every fork shape the table can hold.
    #[test]
    fn peeking_a_beacon_block_slot_equals_decoding_it() {
        use ethlambda_types::beacon::containers::{altair, electra, gloas};

        let altair_block = SignedBeaconBlock::Altair(altair::SignedBeaconBlock {
            message: altair::BeaconBlock {
                slot: 0x0102_0304_0506,
                proposer_index: 3,
                parent_root: root(1),
                state_root: root(2),
                body: Default::default(),
            },
            signature: Default::default(),
        });
        let electra_block = |slot| electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 9,
                parent_root: root(3),
                state_root: root(4),
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        };
        let blocks = [
            beacon_test_block(0, H256::ZERO),
            beacon_test_block(13_000_000, root(5)),
            altair_block,
            SignedBeaconBlock::Electra(electra_block(77)),
            SignedBeaconBlock::Fulu(electra_block(u64::MAX - 1)),
            SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
                message: gloas::BeaconBlock {
                    slot: 0x0a0b_0c0d,
                    proposer_index: 5,
                    parent_root: root(6),
                    state_root: root(7),
                    body: gloas::BeaconBlockBody::empty(),
                },
                signature: Default::default(),
            }),
        ];
        // The fork tag is part of the value; the newest fork in `ALL` is among
        // the blocks above.
        assert_eq!(blocks[5].fork_name(), *ForkName::ALL.last().unwrap());
        for block in blocks {
            let value = encode_beacon_block_value(&block);
            assert_eq!(
                try_peek_beacon_block_slot(&value),
                Some(decode_beacon_block_value(&value).slot()),
                "fork {:?}",
                block.fork_name()
            );
        }
    }

    /// Writes a lean block's header row and a snapshot for it, so a state
    /// exists at `slot` and a reader can find its key. Returns the block's root.
    fn seed_lean_snapshot(backend: &dyn StorageBackend, slot: u64) -> H256 {
        seed_lean_snapshot_finalizing(backend, slot, Checkpoint::default())
    }

    /// Like [`seed_lean_snapshot`], with a state that finalized `finalized`:
    /// what lean prunes behind while this block is the justified one.
    fn seed_lean_snapshot_finalizing(
        backend: &dyn StorageBackend,
        slot: u64,
        finalized: Checkpoint,
    ) -> H256 {
        // `historical_block_hashes` is one entry per slot, which is what a
        // child's diff is checked against.
        let mut state = sample_state(slot, root(900), vec![H256::ZERO; slot as usize]);
        state.latest_finalized = finalized;
        let block_root = state.latest_block_header.hash_tree_root();
        insert_header(backend, block_root, slot, root(900));
        insert_snapshot(backend, block_root, &state);
        block_root
    }

    fn set_finalized(store: &Store, block_root: H256, slot: u64) {
        store.set_metadata(
            KEY_LATEST_FINALIZED,
            &Checkpoint {
                root: block_root,
                slot,
            },
        );
    }

    fn set_justified(store: &Store, block_root: H256, slot: u64) {
        store.set_metadata(
            KEY_LATEST_JUSTIFIED,
            &Checkpoint {
                root: block_root,
                slot,
            },
        );
    }

    /// Prunes behind `latest_finalized` itself: the range-delete and watermark
    /// mechanics, without lean's choice of checkpoint in
    /// [`Store::prune_finalized_states`].
    fn prune_behind_finalized(store: &mut Store) -> Option<Range<u64>> {
        let finalized = store.latest_finalized().expect("finalized");
        store.prune_states_behind(finalized).expect("prune")
    }

    #[test]
    fn pruning_finalized_states_keeps_the_finalized_state_and_its_descendants() {
        let interval = ForkName::Lean.snapshot_interval();
        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let genesis_root = store.head().expect("head");
        drop(store);

        // Below the cut: an old snapshot, and a diff row (a junk value is fine,
        // since it is only ever deleted).
        let old = seed_lean_snapshot(backend.as_ref(), 100);
        let junk_diff = root(2);
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(
                Table::StateDiffs,
                vec![(encode_slot_root_key(101, &junk_diff), vec![1, 2, 3])],
            )
            .expect("put diff");
        batch.commit().expect("commit");

        // The finalized block opens the interval that starts at `2 * interval`,
        // so it is a snapshot; its child is a diff on it.
        let finalized_slot = 2 * interval + 5;
        // The root is the header's real hash: the child's diff appends it to
        // `historical_block_hashes`, and that append is validated against it.
        let finalized_state = sample_state(
            finalized_slot,
            root(900),
            vec![H256::ZERO; finalized_slot as usize],
        );
        let finalized_root = finalized_state.latest_block_header.hash_tree_root();
        insert_header(backend.as_ref(), finalized_root, finalized_slot, root(900));
        insert_snapshot(backend.as_ref(), finalized_root, &finalized_state);
        let mut child_hbh = finalized_state.historical_block_hashes.to_vec();
        child_hbh.push(finalized_root);
        let child_state = sample_state(finalized_slot + 1, finalized_root, child_hbh);
        let child_root = child_state.latest_block_header.hash_tree_root();
        insert_header(
            backend.as_ref(),
            child_root,
            finalized_slot + 1,
            finalized_root,
        );
        let mut writer = Store::test_store_with_backend(backend.clone());
        writer
            .insert_state(child_root, BeaconState::Lean(child_state.clone()))
            .expect("insert child state");
        drop(writer);

        let mut store = Store::test_store_with_backend(backend.clone());
        set_finalized(&store, finalized_root, finalized_slot);

        let pruned = prune_behind_finalized(&mut store);
        assert_eq!(pruned, Some(1..2 * interval));
        assert_eq!(
            store.get_metadata::<u64>(KEY_STATES_PRUNED_BELOW),
            2 * interval
        );

        // The deleted rows are gone, from both tables, but not the genesis
        // state, which is kept for good.
        let b = backend.as_ref();
        assert!(has_state_row(b, Table::States, 0, &genesis_root));
        assert!(!has_state_row(b, Table::States, 100, &old));
        assert!(!has_state_row(b, Table::StateDiffs, 101, &junk_diff));
        assert!(has_state_row(
            b,
            Table::States,
            finalized_slot,
            &finalized_root
        ));

        // A fresh store has an empty cache, so these reads really hit the
        // tables: the finalized snapshot, and the child rebuilt from its diff.
        let cold = Store::test_store_with_backend(backend.clone());
        let read = cold
            .get_state(&finalized_root)
            .expect("get")
            .expect("finalized state survives");
        assert_eq!(read.to_ssz(), BeaconState::Lean(finalized_state).to_ssz());
        let read = cold
            .get_state(&child_root)
            .expect("get")
            .expect("descendant survives");
        assert_eq!(read.to_ssz(), BeaconState::Lean(child_state).to_ssz());
        assert!(cold.get_state(&old).expect("get").is_none());
    }

    #[test]
    fn consecutive_state_prunes_cover_adjacent_ranges_and_persist_the_watermark() {
        let interval = ForkName::Lean.snapshot_interval();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        // Finality still inside the anchor's own interval: nothing to prune.
        assert_eq!(prune_behind_finalized(&mut store), None);

        let first_slot = 2 * interval + 1;
        let first = seed_lean_snapshot(backend.as_ref(), first_slot);
        set_finalized(&store, first, first_slot);
        assert_eq!(prune_behind_finalized(&mut store), Some(1..2 * interval));
        // Unchanged finality: the watermark answers without a second delete.
        assert_eq!(prune_behind_finalized(&mut store), None);

        let second_slot = 5 * interval + 7;
        let second = seed_lean_snapshot(backend.as_ref(), second_slot);
        set_finalized(&store, second, second_slot);
        assert_eq!(
            prune_behind_finalized(&mut store),
            Some(2 * interval..5 * interval)
        );
        assert_eq!(prune_behind_finalized(&mut store), None);

        // The watermark outlives the store: a reopened one carries on from it.
        drop(store);
        let mut reopened = Store::from_db_state(backend.clone())
            .expect("restore store")
            .expect("store exists");
        assert_eq!(prune_behind_finalized(&mut reopened), None);
        let third_slot = 6 * interval;
        let third = seed_lean_snapshot(backend.as_ref(), third_slot);
        set_finalized(&reopened, third, third_slot);
        assert_eq!(
            prune_behind_finalized(&mut reopened),
            Some(5 * interval..6 * interval)
        );
    }

    /// A directory anchored at genesis keeps its genesis block and state
    /// however far finality moves: every prune deletes the finalized intervals
    /// below it but leaves slot 0 alone. Read back through a reopened store,
    /// whose empty cache sends both reads to the tables.
    #[test]
    fn finality_never_prunes_the_genesis_block_or_state() {
        let interval = ForkName::Lean.snapshot_interval();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let genesis_root = store.head().expect("head");
        let genesis_state = store
            .get_state(&genesis_root)
            .expect("get")
            .expect("genesis state")
            .to_ssz();
        let genesis_block = store
            .get_signed_block(&genesis_root)
            .expect("get")
            .expect("genesis block")
            .to_ssz();

        // Finality moves three times, each move past another interval, through
        // the call site lean prunes from. The last one is also far enough past
        // the proof retention window for block proofs to be pruned from slot 0.
        let last_slot = 25 * interval;
        assert!(last_slot > BLOCK_PROOF_PRUNING_RANGE + 2 * interval + 1);
        let finalized = [2 * interval + 1, 5 * interval + 7, last_slot].map(|slot| {
            let block_root = seed_lean_snapshot(backend.as_ref(), slot);
            store.set_metadata(KEY_HEAD, &block_root);
            set_finalized(&store, block_root, slot);
            // Lean prunes behind what the justified block's state finalized.
            let checkpoint = store.latest_finalized().expect("finalized");
            let justified = seed_lean_snapshot_finalizing(backend.as_ref(), slot + 1, checkpoint);
            set_justified(&store, justified, slot + 1);
            store.prune_old_data().expect("prune");
            block_root
        });
        assert_eq!(store.states_pruned_below().expect("watermark"), last_slot);
        drop(store);

        let reopened = Store::from_db_state(backend.clone())
            .expect("restore store")
            .expect("store exists");
        // The prunes did run: the first finalized block's state and proof are
        // gone.
        let first = finalized[0];
        assert!(reopened.get_state(&first).expect("get").is_none());
        assert!(!has_block_proof(backend.as_ref(), 2 * interval + 1, &first));
        let state = reopened
            .get_state(&genesis_root)
            .expect("get")
            .expect("the genesis state is kept");
        assert_eq!(state.to_ssz(), genesis_state);
        let block = reopened
            .get_signed_block(&genesis_root)
            .expect("get")
            .expect("the genesis block is kept");
        assert_eq!(block.to_ssz(), genesis_block);
    }

    /// `insert_state` only queues its write, so finality can move past a state
    /// still waiting on the writer thread. Committed after the range delete,
    /// that write would survive it below the watermark, and no later prune
    /// would revisit the range.
    #[test]
    fn a_state_write_queued_before_a_prune_does_not_survive_it() {
        let interval = ForkName::Lean.snapshot_interval();
        let backend = Arc::new(InMemoryBackend::new());

        // A parent with a snapshot, so the queued child's diff has a base.
        let parent_state = sample_state(1, root(900), vec![H256::ZERO]);
        let parent_root = parent_state.latest_block_header.hash_tree_root();
        insert_header(backend.as_ref(), parent_root, 1, root(900));
        insert_snapshot(backend.as_ref(), parent_root, &parent_state);
        let child_state = sample_state(2, parent_root, vec![H256::ZERO, parent_root]);

        let finalized_slot = 3 * interval + 1;
        let finalized = seed_lean_snapshot(backend.as_ref(), finalized_slot);

        // Park the writer, then queue the child's write behind it. The parent
        // is read first so it is cached: its snapshot is about to be pruned,
        // and the writer needs it as the diff base either way.
        let mut store = Store::test_store_with_backend(backend.clone());
        store.get_state(&parent_root).expect("get").expect("parent");
        let resume = store.state_writer.pause();
        store
            .insert_state(root(2), BeaconState::Lean(child_state))
            .expect("insert child state");
        set_finalized(&store, finalized, finalized_slot);

        // Prune while that write is still queued. Give it time to finish
        // ahead of the write if it does not wait for it, then let the writer
        // go either way.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let mut pruner = store.clone();
        let prune = std::thread::spawn(move || {
            let pruned = prune_behind_finalized(&mut pruner);
            done_tx.send(()).expect("test is waiting");
            pruned
        });
        let _ = done_rx.recv_timeout(std::time::Duration::from_millis(500));
        drop(resume);
        let pruned = prune.join().expect("prune thread");
        assert_eq!(pruned, Some(1..3 * interval));
        // Dropping the last clone joins the writer, so every write has landed.
        drop(store);

        let cut = 3 * interval;
        let view = backend.begin_read().expect("read view");
        for table in [Table::States, Table::StateDiffs] {
            let below_cut: Vec<_> = view
                .prefix_iterator(table, &[])
                .expect("iterator")
                .map(|entry| entry.expect("entry").0)
                .filter(|key| u64::from_be_bytes(key[..8].try_into().unwrap()) < cut)
                .collect();
            assert!(
                below_cut.is_empty(),
                "{table:?} kept {} row(s) below the watermark",
                below_cut.len()
            );
        }
    }

    /// Lean's `latest_finalized` follows the head and can move back, so lean
    /// prunes behind the finalized checkpoint the justified block's state
    /// records, and never above `latest_finalized`.
    #[test]
    fn lean_prunes_states_behind_the_justified_states_finalized_checkpoint() {
        let interval = ForkName::Lean.snapshot_interval();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let b = backend.as_ref();
        let seed = |slot| Checkpoint {
            root: seed_lean_snapshot(b, slot),
            slot,
        };

        let old = seed(100);
        let anchor = seed(2 * interval + 1);
        let finalized = seed(5 * interval + 1);
        let justified_slot = 5 * interval + 2;
        let justified = seed_lean_snapshot_finalizing(b, justified_slot, anchor);
        set_finalized(&store, finalized.root, finalized.slot);
        set_justified(&store, justified, justified_slot);

        // The cut is behind `anchor`, not behind `finalized`.
        assert_eq!(
            store.prune_finalized_states().expect("prune"),
            Some(1..2 * interval)
        );
        assert!(!has_state_row(b, Table::States, old.slot, &old.root));
        assert!(has_state_row(b, Table::States, anchor.slot, &anchor.root));
        assert_eq!(store.prune_finalized_states().expect("prune"), None);

        // A justified state that finalized more than `latest_finalized` does
        // not raise the cut above it. `prune_old_data`, the lean call site,
        // goes through the same choice.
        let lower = seed(3 * interval + 1);
        let justified_slot = 5 * interval + 3;
        let justified = seed_lean_snapshot_finalizing(b, justified_slot, finalized);
        set_finalized(&store, lower.root, lower.slot);
        set_justified(&store, justified, justified_slot);
        store.prune_old_data().expect("prune old data");
        assert_eq!(
            store.states_pruned_below().expect("watermark"),
            3 * interval
        );
        assert!(has_state_row(b, Table::States, lower.slot, &lower.root));
    }

    /// With no state for the justified block there is nothing to judge the
    /// cut by, so the lean prune skips rather than guess or panic.
    #[test]
    fn a_lean_prune_without_a_justified_state_deletes_nothing() {
        let interval = ForkName::Lean.snapshot_interval();
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend.clone(),
            State::from_genesis(1_000, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let genesis_root = store.head().expect("head");
        let b = backend.as_ref();

        let old = seed_lean_snapshot(b, 100);
        // Past the first interval, so the prune gets as far as the justified
        // state rather than stopping at the watermark.
        let finalized_slot = 2 * interval + 1;
        let finalized = seed_lean_snapshot(b, finalized_slot);
        let justified_slot = finalized_slot + 1;
        let justified = header_at(justified_slot, finalized).hash_tree_root();
        insert_header(b, justified, justified_slot, finalized);
        set_finalized(&store, finalized, finalized_slot);
        set_justified(&store, justified, justified_slot);
        assert!(store.get_state(&justified).expect("get").is_none());

        assert_eq!(store.prune_finalized_states().expect("prune"), None);
        store.prune_old_data().expect("prune old data");
        assert_eq!(store.states_pruned_below().expect("watermark"), 0);
        assert!(has_state_row(b, Table::States, 0, &genesis_root));
        assert!(has_state_row(b, Table::States, 100, &old));
    }

    /// A beacon checkpoint is epoch-denominated: its slot is the epoch start,
    /// above the finalized block's own slot whenever the boundary was skipped.
    /// Cutting at the checkpoint's slot would delete the finalized state.
    #[test]
    fn a_beacon_finalized_block_below_its_epoch_start_is_not_pruned() {
        let interval = ForkName::Phase0.snapshot_interval();
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = beacon_test_store(backend.clone());

        // `a` is in the first interval; `b` opens the third (a snapshot), and
        // `c` is the finalized block, a diff on `b` just below epoch 3's start.
        let (a_slot, b_slot, c_slot) = (10, 2 * interval + 1, 2 * interval + 5);
        let (a, b, c) = (root(1), root(2), root(3));
        let mut parent = H256::ZERO;
        for (block_root, slot) in [(a, a_slot), (b, b_slot), (c, c_slot)] {
            store
                .insert_signed_block(block_root, beacon_test_block(slot, parent))
                .expect("insert block");
            store
                .insert_state(block_root, beacon_test_state_with_parent(slot, parent))
                .expect("insert state");
            parent = block_root;
        }
        drop(store);

        let mut cold = beacon_test_store(backend.clone());
        set_finalized(&cold, c, 3 * interval);
        assert!(3 * interval > c_slot);

        let pruned = cold.prune_finalized_states().expect("prune");
        assert_eq!(pruned, Some(1..2 * interval));

        assert!(cold.get_state(&a).expect("get").is_none());
        for (block_root, slot) in [(b, b_slot), (c, c_slot)] {
            let state = cold
                .get_state(&block_root)
                .expect("get")
                .expect("kept state is readable");
            assert_eq!(state.slot(), slot);
        }
    }

    // ---- justified-balances cache ----

    fn snapshot(epoch: u64, root_byte: u8) -> Arc<JustifiedBalances> {
        Arc::new(JustifiedBalances::new(
            BeaconCheckpoint {
                epoch,
                root: H256::repeat_byte(root_byte),
            },
            vec![1].into(),
            1,
            vec![1].into(),
            Box::default(),
            1,
        ))
    }

    fn cached(cache: &JustifiedBalancesCache, snapshot: &JustifiedBalances) -> bool {
        cache.get(&snapshot.checkpoint()).is_some()
    }

    #[test]
    fn the_balances_cache_is_bounded_and_evicts_the_lowest_epoch_first() {
        let mut cache = JustifiedBalancesCache::default();
        let current = snapshot(100, 0);
        // Inserted in an order that is not epoch order, so "lowest epoch"
        // differs from "oldest insert".
        let epochs = [5, 3, 9, 4, 8, 7, 6, 10];
        let entries: Vec<_> = epochs.iter().map(|&epoch| snapshot(epoch, 1)).collect();
        for entry in &entries {
            cache.insert(Arc::clone(entry), &current.checkpoint());
        }
        assert_eq!(cache.entries.len(), JUSTIFIED_BALANCES_CAPACITY);

        let newest = snapshot(11, 1);
        cache.insert(Arc::clone(&newest), &current.checkpoint());
        assert_eq!(cache.entries.len(), JUSTIFIED_BALANCES_CAPACITY);
        assert!(cached(&cache, &newest));
        assert!(!cached(&cache, &entries[1]), "epoch 3, the lowest, is gone");
        assert!(cached(&cache, &entries[3]), "epoch 4 survives for now");

        cache.insert(snapshot(12, 1), &current.checkpoint());
        assert!(!cached(&cache, &entries[3]), "then epoch 4");
        assert_eq!(cache.entries.len(), JUSTIFIED_BALANCES_CAPACITY);
    }

    #[test]
    fn equal_epochs_evict_the_oldest_insert_first() {
        let mut cache = JustifiedBalancesCache::default();
        let current = snapshot(100, 0);
        let forks: Vec<_> = (0..JUSTIFIED_BALANCES_CAPACITY as u8)
            .map(|byte| snapshot(7, byte))
            .collect();
        for fork in &forks {
            cache.insert(Arc::clone(fork), &current.checkpoint());
        }
        cache.insert(snapshot(7, 200), &current.checkpoint());
        assert!(!cached(&cache, &forks[0]), "the oldest of the tie goes");
        assert!(cached(&cache, &forks[1]));
    }

    #[test]
    fn the_current_justified_entry_is_never_evicted() {
        let mut cache = JustifiedBalancesCache::default();
        // The lowest epoch of all, and the one that must survive.
        let current = snapshot(1, 0);
        cache.insert(Arc::clone(&current), &current.checkpoint());
        for epoch in 2..2 + 3 * JUSTIFIED_BALANCES_CAPACITY as u64 {
            cache.insert(snapshot(epoch, 1), &current.checkpoint());
            assert!(cached(&cache, &current), "after inserting epoch {epoch}");
            assert!(cache.entries.len() <= JUSTIFIED_BALANCES_CAPACITY);
        }
    }

    #[test]
    fn inserting_a_known_checkpoint_replaces_it_without_evicting() {
        let mut cache = JustifiedBalancesCache::default();
        let current = snapshot(100, 0);
        for epoch in 0..JUSTIFIED_BALANCES_CAPACITY as u64 {
            cache.insert(snapshot(epoch, 1), &current.checkpoint());
        }
        let again = snapshot(0, 1);
        cache.insert(Arc::clone(&again), &current.checkpoint());
        assert_eq!(cache.entries.len(), JUSTIFIED_BALANCES_CAPACITY);
        let found = cache.get(&again.checkpoint()).expect("still cached");
        assert!(Arc::ptr_eq(&found, &again), "the new snapshot replaced it");
    }

    /// The Beacon API's additive `beacon_api/v1/` rows.
    mod beacon_api_index {
        use super::*;
        use crate::beacon_api_index::{
            BackfillProgress, BlockStatus, BlockSummary, ExecutionVerdict, PREFIX, StateLocation,
            StateLocationKind,
        };

        /// Removes every `beacon_api/v1/` row, leaving the directory as a build
        /// that predates the index would have written it.
        fn forget_index(backend: &dyn StorageBackend) {
            let mut end = PREFIX.to_vec();
            *end.last_mut().expect("non-empty prefix") += 1;
            let mut batch = backend.begin_write().expect("write batch");
            batch
                .delete_range(Table::Metadata, PREFIX, &end)
                .expect("delete index rows");
            batch.commit().expect("commit");
        }

        /// A parked block has the same row an imported one has, and is told
        /// apart by what only an import leaves: its summary row, or, in a
        /// directory written before that index, each thing the backfill goes by.
        #[test]
        fn only_an_imported_block_is_admitted() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let mut store = beacon_test_store(Arc::clone(&backend));
            let block = beacon_test_block(9, H256::repeat_byte(0xee));
            let root = block.message_hash_tree_root();
            assert!(!store.has_admitted_block(&root).unwrap(), "never stored");

            store.insert_pending_block(root, block.clone()).unwrap();
            assert!(store.has_block(&root), "parked blocks are stored");
            assert!(!store.has_admitted_block(&root).unwrap());
            assert_eq!(store.get_admitted_block(&root).unwrap(), None);
            assert_eq!(store.get_admitted_block_raw_ssz(&root).unwrap(), None);
            assert_eq!(store.admitted_block_ssz_len(&root).unwrap(), None);
            assert_eq!(store.api_block_summary(&root).unwrap(), None);

            store.insert_signed_block(root, block.clone()).unwrap();
            assert!(store.has_admitted_block(&root).unwrap());
            assert_eq!(
                store.get_admitted_block(&root).unwrap(),
                Some(block.clone())
            );
            assert_eq!(
                store.get_admitted_block_raw_ssz(&root).unwrap(),
                Some((block.fork_name(), block.to_ssz()))
            );
            assert_eq!(
                store.admitted_block_ssz_len(&root).unwrap(),
                Some(block.to_ssz().len())
            );
            assert!(store.api_block_summary(&root).unwrap().is_some());

            // With the summary gone, its `LiveChain` entry still answers, and
            // once finality pruned that, the canonical index or a state does.
            forget_index(backend.as_ref());
            assert!(store.has_admitted_block(&root).unwrap());
            store.delete_live_chain_entries(&[(9, root)]);
            assert!(!store.has_admitted_block(&root).unwrap());
            for (table, key, value) in [
                (Table::BlockRoots, encode_block_root_key(9), root.0.to_vec()),
                (Table::StateDiffs, encode_slot_root_key(9, &root), vec![1]),
                (Table::States, encode_slot_root_key(9, &root), vec![1]),
            ] {
                let write = |change: &dyn Fn(&mut dyn StorageWriteBatch)| {
                    let mut batch = backend.begin_write().unwrap();
                    change(batch.as_mut());
                    batch.commit().unwrap();
                };
                write(&|batch| {
                    batch
                        .put_batch(table, vec![(key.clone(), value.clone())])
                        .unwrap()
                });
                assert!(store.has_admitted_block(&root).unwrap(), "{table:?}");
                write(&|batch| batch.delete_batch(table, vec![key.clone()]).unwrap());
                assert!(!store.has_admitted_block(&root).unwrap(), "{table:?}");
            }
            // A sibling the canonical index names instead is no evidence.
            let mut batch = backend.begin_write().unwrap();
            let sibling = vec![(encode_block_root_key(9), vec![7; 32])];
            batch.put_batch(Table::BlockRoots, sibling).unwrap();
            batch.commit().unwrap();
            assert!(!store.has_admitted_block(&root).unwrap());
        }

        /// What a peer's by-root request is answered with: the imported
        /// blocks among the ones it names, never one parked for its parent or
        /// one an `INVALID` verdict took out of fork choice, though both keep
        /// their block row and the refused one its state and summary too.
        #[test]
        fn a_by_root_answer_leaves_out_parked_and_refused_blocks() {
            let (mut store, anchor) = anchored_store(Arc::new(InMemoryBackend::new()));
            let roots = insert_consistent_chain(&mut store, 1..=2, anchor);
            let parked = beacon_test_block(3, H256::repeat_byte(0xee));
            let parked_root = parked.message_hash_tree_root();
            store.insert_pending_block(parked_root, parked).unwrap();
            let served = |store: &Store| -> Vec<H256> {
                store
                    .beacon_blocks_of([parked_root, roots[1], roots[0]])
                    .map(|block| block.expect("read").root)
                    .collect()
            };
            assert_eq!(served(&store), [roots[1], roots[0]]);

            store.record_execution_verdict(roots[1], ExecutionVerdict::Invalid);
            store.delete_live_chain_entries(&[(2, roots[1])]);
            assert!(store.has_state(&roots[1]).unwrap(), "the premise");
            assert!(
                store
                    .api_indexed_block_summary(&roots[1])
                    .unwrap()
                    .is_some()
            );
            assert_eq!(served(&store), [roots[0]]);
            assert_eq!(store.get_admitted_block(&roots[1]).unwrap(), None);
        }

        /// From gloas on an `INVALID` verdict is about a payload that travels
        /// apart from its block, which stays in fork choice, on its EMPTY
        /// branch, and is still served. It stops being served only when it is
        /// taken out too, for building on a refused payload, and one finality
        /// made canonical is served whatever became of its payload.
        #[test]
        fn a_gloas_block_whose_own_payload_was_refused_is_still_admitted() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (mut store, anchor) = anchored_store(Arc::clone(&backend));
            let block = gloas_test_block(9, anchor);
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block).unwrap();
            store.record_execution_verdict(root, ExecutionVerdict::Invalid);
            assert!(store.has_admitted_block(&root).unwrap());

            store.delete_live_chain_entries(&[(9, root)]);
            assert!(!store.has_admitted_block(&root).unwrap());

            // The index can name a refused head until the head moves, so it
            // counts only at or below the finalized slot.
            let mut batch = backend.begin_write().unwrap();
            let canonical = vec![(encode_block_root_key(9), root.0.to_vec())];
            batch.put_batch(Table::BlockRoots, canonical).unwrap();
            batch.commit().unwrap();
            assert!(!store.has_admitted_block(&root).unwrap());
            store.set_metadata(
                KEY_LATEST_FINALIZED,
                &Checkpoint {
                    root: H256::repeat_byte(0xf1),
                    slot: 32,
                },
            );
            assert!(store.has_admitted_block(&root).unwrap());
        }

        /// A block is evicted once a verdict on record goes with its missing
        /// `LiveChain` row while its post-state is stored, above finality
        /// only: finality prunes the rows of blocks that stay part of the
        /// chain. A `VALID` that arrives late does not bring it back.
        #[test]
        fn a_block_is_evicted_only_with_its_state_kept_and_above_finality() {
            let (mut store, anchor) = anchored_store(Arc::new(InMemoryBackend::new()));
            let roots = insert_consistent_chain(&mut store, 1..=2, anchor);
            let parked = beacon_test_block(3, roots[1]);
            let parked_root = parked.message_hash_tree_root();
            store.insert_pending_block(parked_root, parked).unwrap();
            let evicted = |store: &Store, root| store.is_evicted_block(&root).unwrap();
            assert!(!evicted(&store, roots[1]), "in fork choice");
            assert!(!evicted(&store, parked_root), "never imported");
            assert!(!evicted(&store, H256::repeat_byte(0x77)), "never stored");

            store.record_execution_verdict(roots[1], ExecutionVerdict::Invalid);
            assert!(!evicted(&store, roots[1]), "refused, still in fork choice");
            store.delete_live_chain_entries(&[(2, roots[1])]);
            assert!(evicted(&store, roots[1]));
            store.record_execution_verdict(roots[1], ExecutionVerdict::Valid);
            assert!(evicted(&store, roots[1]), "a late answer");

            let finalized = |slot, root| Checkpoint { root, slot };
            store.set_metadata(KEY_LATEST_FINALIZED, &finalized(1, roots[1]));
            assert!(!evicted(&store, roots[1]), "the finalized block itself");
            store.set_metadata(KEY_LATEST_FINALIZED, &finalized(2, roots[0]));
            assert!(!evicted(&store, roots[1]), "finality pruned its row");
        }

        /// The statuses of a list all describe one chain, even while the head
        /// moves between two branches.
        #[test]
        fn block_statuses_never_mix_two_chains() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (mut store, anchor) = anchored_store(Arc::clone(&backend));
            let roots = insert_consistent_chain(&mut store, 1..=2, anchor);
            let branch = |store: &mut Store, seed: u8| {
                let SignedBeaconBlock::Phase0(mut block) = beacon_test_block(3, roots[1]) else {
                    unreachable!("built as phase0")
                };
                block.message.proposer_index = seed.into();
                let block = SignedBeaconBlock::Phase0(block);
                let root = block.message_hash_tree_root();
                store.insert_signed_block(root, block).unwrap();
                root
            };
            let (left, right) = (branch(&mut store, 1), branch(&mut store, 2));
            store
                .update_checkpoints(ForkCheckpoints::new(
                    left,
                    None,
                    Some(Checkpoint {
                        root: roots[0],
                        slot: 1,
                    }),
                ))
                .unwrap();
            let blocks = [(roots[0], 1), (roots[1], 2), (left, 3), (right, 3)];
            let status = |canonical, finalized| BlockStatus {
                canonical,
                finalized,
            };
            assert_eq!(
                store.beacon_block_statuses(&blocks).unwrap(),
                [
                    status(true, true),
                    status(true, false),
                    status(true, false),
                    status(false, false)
                ]
            );

            let done = std::sync::atomic::AtomicBool::new(false);
            std::thread::scope(|scope| {
                let mut writer = store.clone();
                let done = &done;
                scope.spawn(move || {
                    for turn in 0..500 {
                        let head = if turn % 2 == 0 { right } else { left };
                        writer
                            .update_checkpoints(ForkCheckpoints::head_only(head))
                            .unwrap();
                    }
                    done.store(true, std::sync::atomic::Ordering::Release);
                });
                while !done.load(std::sync::atomic::Ordering::Acquire) {
                    let statuses = store.beacon_block_statuses(&blocks).unwrap();
                    assert_ne!(statuses[2].canonical, statuses[3].canonical);
                }
            });
        }

        /// The accessors that return a `Result` return one for a row that is
        /// missing or does not decode, where they used to panic.
        #[test]
        fn unreadable_metadata_is_an_error_and_not_a_panic() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let store = beacon_test_store(Arc::clone(&backend));
            type Read = fn(&Store) -> Result<(), Error>;
            let reads: [(&[u8], Read); 5] = [
                (KEY_TIME, |store| store.time_ms().map(drop)),
                (KEY_HEAD, |store| store.head().map(drop)),
                (KEY_HEAD, |store| store.try_beacon_head().map(drop)),
                (KEY_LATEST_JUSTIFIED, |store| {
                    store.latest_justified().map(drop)
                }),
                (KEY_LATEST_FINALIZED, |store| {
                    store.latest_finalized().map(drop)
                }),
            ];
            for (key, read) in reads {
                let held = backend
                    .begin_read()
                    .unwrap()
                    .get(Table::Metadata, key)
                    .unwrap()
                    .expect("written at bootstrap");
                let write = |value: Vec<u8>| {
                    let mut batch = backend.begin_write().unwrap();
                    batch
                        .put_batch(Table::Metadata, vec![(key.to_vec(), value)])
                        .unwrap();
                    batch.commit().unwrap();
                };
                write(vec![1; held.len() + 1]);
                assert!(matches!(read(&store), Err(Error::CorruptMetadata(_))));
                let mut batch = backend.begin_write().unwrap();
                batch
                    .delete_batch(Table::Metadata, vec![key.to_vec()])
                    .unwrap();
                batch.commit().unwrap();
                assert!(matches!(read(&store), Err(Error::MissingMetadata(_))));
                write(held);
            }
        }

        /// A block row that does not decode is an error for a request path, and
        /// a head naming no stored block is an absence.
        #[test]
        fn the_heads_block_row_is_read_without_a_panic() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let mut store = beacon_test_store(Arc::clone(&backend));
            assert_eq!(store.try_beacon_head().unwrap(), None, "no block row yet");
            let roots = insert_consistent_chain(&mut store, 1..=1, H256::ZERO);
            store.set_metadata(KEY_HEAD, &roots[0]);
            let mut batch = backend.begin_write().unwrap();
            let corrupt = vec![(roots[0].to_ssz(), vec![0xff; 4])];
            batch.put_batch(Table::BlockHeaders, corrupt).unwrap();
            batch.commit().unwrap();
            assert!(matches!(
                store.try_beacon_head(),
                Err(Error::CorruptBlock(root)) if root == roots[0]
            ));
            assert!(store.try_block_entry(&roots[0]).is_err());
            assert!(store.has_admitted_block(&roots[0]).is_ok(), "never panics");
        }

        #[test]
        fn an_admitted_block_is_indexed_and_a_parked_one_is_not() {
            let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
            let parent = H256::repeat_byte(7);
            let block = beacon_test_block(5, parent);
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block.clone()).unwrap();

            assert_eq!(
                store.api_block_summary(&root).unwrap(),
                Some(BlockSummary::of(&block))
            );
            assert_eq!(store.api_block_roots_at_slot(5).unwrap(), vec![root]);
            assert_eq!(store.api_block_children(&parent).unwrap(), vec![(5, root)]);

            let parked = beacon_test_block(6, H256::repeat_byte(8));
            let parked_root = parked.message_hash_tree_root();
            store.insert_pending_block(parked_root, parked).unwrap();
            assert!(store.api_block_roots_at_slot(6).unwrap().is_empty());
            assert!(
                store
                    .api_block_children(&H256::repeat_byte(8))
                    .unwrap()
                    .is_empty()
            );
        }

        /// The capped reads stop at their limit, and a slot given to the
        /// children read narrows it before the limit applies, so children at
        /// an earlier slot never use up the cap.
        #[test]
        fn capped_index_reads_stop_at_the_limit_after_the_slot_filter() {
            let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
            let parent = H256::repeat_byte(7);
            let mut insert = |slot: u64, proposer: u64| {
                let SignedBeaconBlock::Phase0(mut block) = beacon_test_block(slot, parent) else {
                    unreachable!("the helper builds a phase0 block");
                };
                block.message.proposer_index = proposer;
                let block = SignedBeaconBlock::Phase0(block);
                let root = block.message_hash_tree_root();
                store.insert_signed_block(root, block).unwrap();
                root
            };
            let at_five: Vec<H256> = (0..3).map(|proposer| insert(5, proposer)).collect();
            let at_six: Vec<H256> = (0..2).map(|proposer| insert(6, proposer)).collect();

            let all_at_five = store.api_block_roots_at_slot(5).unwrap();
            assert_eq!(all_at_five.len(), at_five.len());
            assert_eq!(
                store.api_block_roots_at_slot_capped(5, 2).unwrap(),
                all_at_five[..2]
            );
            assert!(
                store
                    .api_block_roots_at_slot_capped(5, 0)
                    .unwrap()
                    .is_empty()
            );

            let children = store.api_block_children(&parent).unwrap();
            assert_eq!(children.len(), at_five.len() + at_six.len());
            assert_eq!(
                store.api_block_children_capped(&parent, None, 2).unwrap(),
                children[..2]
            );
            let mut sixes: Vec<H256> = store
                .api_block_children_capped(&parent, Some(6), usize::MAX)
                .unwrap()
                .into_iter()
                .map(|(slot, root)| {
                    assert_eq!(slot, 6);
                    root
                })
                .collect();
            sixes.sort();
            let mut expected = at_six.clone();
            expected.sort();
            assert_eq!(sixes, expected);
            let one_six = store
                .api_block_children_capped(&parent, Some(6), 1)
                .unwrap();
            assert_eq!(one_six.len(), 1);
            assert_eq!(one_six[0].0, 6, "the slot filter applies before the cap");
            assert!(
                store
                    .api_block_children_capped(&parent, Some(7), usize::MAX)
                    .unwrap()
                    .is_empty()
            );
        }

        /// A block written before the index has no summary row, but is still
        /// summarized from its block row: a missing row is not a missing block.
        #[test]
        fn an_unindexed_block_is_summarized_from_its_row() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let mut store = beacon_test_store(Arc::clone(&backend));
            let block = beacon_test_block(3, H256::repeat_byte(1));
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block.clone()).unwrap();
            forget_index(backend.as_ref());

            assert_eq!(
                store.api_block_summary(&root).unwrap(),
                Some(BlockSummary::of(&block))
            );
            assert_eq!(
                store.api_block_summary(&H256::repeat_byte(9)).unwrap(),
                None
            );
            assert_eq!(store.api_indexed_block_summary(&root).unwrap(), None);
        }

        /// Overwrites the block row stored under `root` with bytes that are no
        /// block, so any read that decodes it panics: what proves a read was
        /// answered without decoding the block.
        fn spoil_block_row(backend: &dyn StorageBackend, root: &H256) {
            let mut batch = backend.begin_write().expect("write batch");
            batch
                .put_batch(Table::BlockHeaders, vec![(root.to_ssz(), vec![0xff; 4])])
                .expect("put");
            batch.commit().expect("commit");
        }

        /// Points `root`'s Beacon API summary row at `other`'s fields, so the
        /// index and the block row disagree about which block `root` is.
        fn overwrite_summary(backend: &dyn StorageBackend, root: &H256, other: &SignedBeaconBlock) {
            let entries = crate::beacon_api_index::block_entries(root, other);
            let summary_row = entries.into_iter().take(1).collect();
            let mut batch = backend.begin_write().expect("write batch");
            batch.put_batch(Table::Metadata, summary_row).expect("put");
            batch.commit().expect("commit");
        }

        /// A beacon block's slot, parent and state root come from its block
        /// row in `BlockHeaders`, never from the Beacon API's summary row: a
        /// summary that disagrees with the block is ignored, and only the
        /// head's fields, read from that same block row, are kept in memory.
        #[test]
        fn block_fields_are_read_from_the_block_row_not_the_summary() {
            let mut store = beacon_test_store_with_anchor();
            let backend = Arc::clone(&store.backend);
            let parent = H256::repeat_byte(7);
            let block = beacon_test_block(5, parent);
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block).unwrap();

            let liar = beacon_test_block(99, H256::repeat_byte(0xaa));
            overwrite_summary(backend.as_ref(), &root, &liar);
            assert_eq!(
                store
                    .api_indexed_block_summary(&root)
                    .unwrap()
                    .map(|summary| (summary.slot, summary.parent_root)),
                Some((99, H256::repeat_byte(0xaa))),
                "the summary row disagrees with the block"
            );
            assert_eq!(store.block_entry(&root), Some((5, parent)));
            assert_eq!(
                store.block_slot_and_state_root(&root),
                Some((5, H256::ZERO))
            );

            // A summary row that does not decode is ignored the same way.
            let mut batch = backend.begin_write().expect("write batch");
            let garbage = vec![(
                crate::beacon_api_index::block_entries(&root, &liar)
                    .swap_remove(0)
                    .0,
                vec![0xff; 4],
            )];
            batch.put_batch(Table::Metadata, garbage).expect("put");
            batch.commit().expect("commit");
            assert!(store.api_indexed_block_summary(&root).is_err());
            assert_eq!(store.block_entry(&root), Some((5, parent)));
            assert_eq!(store.block_entry(&H256::repeat_byte(9)), None);

            // The head's fields are cached from its block row, not the
            // disagreeing summary, and answered from memory while it stays put.
            let head = make_canonical(&mut store, beacon_test_block(6, H256::ZERO));
            overwrite_summary(backend.as_ref(), &head, &liar);
            assert_eq!(store.beacon_head(), Some((6, head)));
            spoil_block_row(backend.as_ref(), &head);
            assert_eq!(store.beacon_head(), Some((6, head)));
            assert_eq!(store.block_entry(&head), Some((6, H256::ZERO)));
            assert_eq!(
                store.block_slot_and_state_root(&head),
                Some((6, H256::ZERO))
            );
        }

        /// `beacon_head` keeps the head's fields against its root: while the
        /// head stays put they are answered from memory, with neither its
        /// summary row nor its block row readable, and once it moves the new
        /// head is read and answered, never the old one's fields.
        #[test]
        fn the_head_fields_are_kept_by_root_and_never_go_stale() {
            let mut store = beacon_test_store_with_anchor();
            let backend = Arc::clone(&store.backend);
            let first = make_canonical(&mut store, beacon_test_block(5, H256::ZERO));
            assert_eq!(store.beacon_head(), Some((5, first)));

            forget_index(backend.as_ref());
            spoil_block_row(backend.as_ref(), &first);
            assert_eq!(store.beacon_head(), Some((5, first)));
            assert_eq!(store.block_entry(&first), Some((5, H256::ZERO)));

            // A clone shares the kept fields, as the API's `Store` does the
            // chain actor's.
            assert_eq!(store.clone().block_entry(&first), Some((5, H256::ZERO)));

            let second = make_canonical(&mut store, beacon_test_block(6, first));
            assert_eq!(store.beacon_head(), Some((6, second)));
            assert_eq!(
                store.block_slot_and_state_root(&second),
                Some((6, H256::ZERO))
            );

            // A head written straight to its row, as tests do, is a miss too.
            let third = beacon_test_block(7, second);
            let third_root = third.message_hash_tree_root();
            store.insert_signed_block(third_root, third).unwrap();
            store.set_metadata(KEY_HEAD, &third_root);
            assert_eq!(store.beacon_head(), Some((7, third_root)));
        }

        /// A state's root resolves while the writer still holds it, and from
        /// the committed row once a fresh `Store` (a restart) has nothing in
        /// memory.
        #[test]
        fn a_state_root_resolves_before_and_after_the_writer_commits() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let mut store = beacon_test_store(Arc::clone(&backend));
            let tip = insert_beacon_chain(&mut store, 1..=3, H256::ZERO);
            let state = store.get_state(&tip).unwrap().unwrap();
            let state_root = state.compute_state_root();
            let expected = StateLocation {
                block_root: tip,
                state_slot: 3,
                kind: StateLocationKind::BlockPostState,
            };
            assert_eq!(
                store.api_state_location(&state_root).unwrap(),
                Some(expected)
            );

            store.state_writer.flush();
            drop(store);
            let reopened = beacon_test_store(backend);
            assert_eq!(reopened.recent_state_location(&state_root), None);
            assert_eq!(
                reopened.api_state_location(&state_root).unwrap(),
                Some(expected)
            );
        }

        /// A checkpoint anchor advanced past its block is found by its own
        /// root, not its block's declared post-state root.
        #[test]
        fn an_advanced_anchor_state_is_indexed_by_its_own_root() {
            let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
            let anchor = beacon_test_block(30, H256::repeat_byte(2));
            let anchor_root = anchor.message_hash_tree_root();
            store.insert_signed_block(anchor_root, anchor).unwrap();
            let mut state = beacon_test_state_with_parent(32, H256::repeat_byte(2));
            state.latest_block_header_mut().slot = 30;
            state.latest_block_header_mut().state_root = H256::repeat_byte(3);
            let own_root = state.hash_tree_root();
            store.insert_state(anchor_root, state).unwrap();

            let location = store.api_state_location(&own_root).unwrap().unwrap();
            assert_eq!(location.kind, StateLocationKind::Advanced);
            assert_eq!(location.state_slot, 32);
            assert_eq!(location.block_root, anchor_root);
            assert_eq!(
                store.api_state_location(&H256::repeat_byte(3)).unwrap(),
                None,
                "the header's cached root names the block's post-state, which is not stored"
            );
        }

        /// A chain over `slots` whose blocks declare their states' real roots,
        /// as an imported chain's do. Returns the roots in slot order.
        fn insert_consistent_chain(
            store: &mut Store,
            slots: std::ops::RangeInclusive<u64>,
            mut parent: H256,
        ) -> Vec<H256> {
            let mut roots = Vec::new();
            for slot in slots {
                let state = beacon_test_state_with_parent(slot, parent);
                let mut block = beacon_test_block(slot, parent);
                if let SignedBeaconBlock::Phase0(signed) = &mut block {
                    signed.message.state_root = state.hash_tree_root();
                }
                let root = block.message_hash_tree_root();
                store.insert_signed_block(root, block).unwrap();
                store.insert_state(root, state).unwrap();
                roots.push(root);
                parent = root;
            }
            roots
        }

        /// A beacon store anchored at a real block at slot 0, so the head can
        /// move off it.
        fn anchored_store(backend: Arc<dyn StorageBackend>) -> (Store, H256) {
            let anchor_block = beacon_test_block(0, H256::ZERO);
            let anchor = anchor_block.message_hash_tree_root();
            let mut store = Store::init_beacon(
                backend,
                0,
                Config::mainnet(),
                anchor,
                Checkpoint {
                    root: anchor,
                    slot: 0,
                },
                0,
            );
            store.insert_signed_block(anchor, anchor_block).unwrap();
            store
                .insert_state(anchor, beacon_test_state_with_parent(0, H256::ZERO))
                .unwrap();
            store.index_beacon_anchor(anchor).unwrap();
            (store, anchor)
        }

        /// A directory with no index rows is indexed by bounded batches, and a
        /// batch interrupted by a restart resumes from its committed cursor.
        #[test]
        fn backfill_indexes_an_old_directory_and_resumes_after_a_restart() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let mut store = beacon_test_store(Arc::clone(&backend));
            let roots = insert_consistent_chain(&mut store, 1..=5, H256::ZERO);
            let tip = roots[4];
            let parked = beacon_test_block(9, H256::repeat_byte(0xee));
            let parked_root = parked.message_hash_tree_root();
            store.insert_pending_block(parked_root, parked).unwrap();
            let tip_state_root = store.get_state(&tip).unwrap().unwrap().compute_state_root();
            store.state_writer.flush();
            drop(store);
            forget_index(backend.as_ref());

            let store = beacon_test_store(Arc::clone(&backend));
            assert!(store.api_block_roots_at_slot(1).unwrap().is_empty());
            assert_eq!(store.api_state_location(&tip_state_root).unwrap(), None);
            assert_eq!(
                store.backfill_beacon_api_index(2).unwrap(),
                BackfillProgress::Partial(2)
            );
            let cursor = store.api_index_state().unwrap().cursor;
            assert!(cursor.is_some());
            drop(store);

            // A restart: the cursor is on disk, and the next batches go on from it.
            let store = beacon_test_store(Arc::clone(&backend));
            assert_eq!(store.api_index_state().unwrap().cursor, cursor);
            let mut rounds = 0;
            while store.backfill_beacon_api_index(2).unwrap() != BackfillProgress::Complete {
                rounds += 1;
                assert!(rounds < 10, "backfill never finished");
            }
            let index = store.api_index_state().unwrap();
            assert!(index.complete);
            assert_eq!(index.indexed, 5, "the parked block is not admitted");

            for (slot, root) in (1..=5).zip(&roots) {
                assert_eq!(store.api_block_roots_at_slot(slot).unwrap(), vec![*root]);
            }
            assert!(store.api_block_roots_at_slot(9).unwrap().is_empty());
            assert_eq!(
                store.api_state_location(&tip_state_root).unwrap(),
                Some(StateLocation {
                    block_root: tip,
                    state_slot: 5,
                    kind: StateLocationKind::BlockPostState,
                })
            );
            assert_eq!(
                store.backfill_beacon_api_index(2).unwrap(),
                BackfillProgress::Complete,
                "a complete index stays complete"
            );
        }

        /// Finality is the finalized chain, not the slot: a sibling below the
        /// finalized slot is not finalized.
        #[test]
        fn a_block_off_the_finalized_chain_is_not_finalized() {
            let (mut store, anchor) = anchored_store(Arc::new(InMemoryBackend::new()));
            let roots = insert_consistent_chain(&mut store, 1..=4, anchor);
            let mut sibling = beacon_test_block(2, roots[0]);
            if let SignedBeaconBlock::Phase0(block) = &mut sibling {
                block.message.proposer_index = 9;
            }
            let sibling_root = sibling.message_hash_tree_root();
            store.insert_signed_block(sibling_root, sibling).unwrap();
            let finalized = Checkpoint {
                root: roots[2],
                slot: 3,
            };
            store
                .update_checkpoints(ForkCheckpoints::new(roots[3], None, Some(finalized)))
                .unwrap();

            assert!(store.is_beacon_block_finalized(&anchor, 0).unwrap());
            assert!(store.is_beacon_block_finalized(&roots[1], 2).unwrap());
            assert!(store.is_beacon_block_finalized(&roots[2], 3).unwrap());
            assert!(!store.is_beacon_block_finalized(&sibling_root, 2).unwrap());
            assert!(!store.is_beacon_block_finalized(&roots[3], 4).unwrap());
        }

        /// A summary row naming its own block as parent, met while the
        /// finalized chain is walked because the head is not on it yet, is a
        /// corrupt index: an error at once, not a walk that never ends.
        #[test]
        fn a_self_parent_link_ends_the_finalized_walk_with_an_error() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (mut store, anchor) = anchored_store(Arc::clone(&backend));
            let head_branch = insert_consistent_chain(&mut store, 1..=4, anchor);
            let mut finalized_branch = Vec::new();
            let mut parent = head_branch[0];
            for slot in 2..=4 {
                let mut block = beacon_test_block(slot, parent);
                if let SignedBeaconBlock::Phase0(block) = &mut block {
                    block.message.proposer_index = 9;
                }
                parent = block.message_hash_tree_root();
                store.insert_signed_block(parent, block).unwrap();
                finalized_branch.push(parent);
            }
            let finalized = Checkpoint {
                root: parent,
                slot: 4,
            };
            store
                .update_checkpoints(ForkCheckpoints::new(head_branch[3], None, Some(finalized)))
                .unwrap();
            let shared = head_branch[0];
            assert!(store.is_beacon_block_finalized(&shared, 1).unwrap());

            // The finalized block's parent, at slot 3, above the slot asked
            // about, now names itself as its parent.
            let looping = finalized_branch[1];
            let summary =
                crate::beacon_api_index::block_entries(&looping, &beacon_test_block(3, looping))
                    .into_iter()
                    .next()
                    .expect("the summary row comes first");
            let mut batch = backend.begin_write().unwrap();
            batch.put_batch(Table::Metadata, vec![summary]).unwrap();
            batch.commit().unwrap();

            let (answered, answer) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let outcome = (
                    store.is_beacon_block_finalized(&shared, 1),
                    store.beacon_block_statuses(&[(shared, 1)]),
                );
                let _ = answered.send(outcome);
            });
            let (finalized, statuses) = answer
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("the walk ends");
            assert!(
                matches!(finalized, Err(Error::CorruptIndex(_))),
                "{finalized:?}"
            );
            assert!(
                matches!(statuses, Err(Error::CorruptIndex(_))),
                "{statuses:?}"
            );
        }

        /// The finalized chain is walked over the block rows alone when no
        /// summary is indexed, right after finality moved to a branch the head
        /// is not on yet: the same answers as with the index, and the parent
        /// read off a row is the block's own, in every shape of block.
        #[test]
        fn the_finalized_chain_is_walked_without_an_index() {
            let backend = Arc::new(InMemoryBackend::new());
            let (mut store, anchor) = anchored_store(backend.clone());
            let head_branch = insert_consistent_chain(&mut store, 1..=4, anchor);
            let mut finalized_branch = Vec::new();
            let mut parent = head_branch[0];
            for slot in 2..=4 {
                let mut block = beacon_test_block(slot, parent);
                if let SignedBeaconBlock::Phase0(block) = &mut block {
                    block.message.proposer_index = 9;
                }
                parent = block.message_hash_tree_root();
                store.insert_signed_block(parent, block).unwrap();
                finalized_branch.push(parent);
            }
            let finalized = Checkpoint {
                root: parent,
                slot: 4,
            };
            store
                .update_checkpoints(ForkCheckpoints::new(head_branch[3], None, Some(finalized)))
                .unwrap();
            let check = |store: &Store| {
                for (slot, root) in (2..=4).zip(&finalized_branch) {
                    assert!(store.is_beacon_block_finalized(root, slot).unwrap());
                }
                for (slot, root) in (1..=4).zip(&head_branch) {
                    let shared = slot == 1;
                    assert_eq!(store.is_beacon_block_finalized(root, slot).unwrap(), shared);
                }
            };
            check(&store);
            forget_index(backend.as_ref());
            assert_eq!(store.api_indexed_block_summary(&parent).unwrap(), None);
            check(&store);

            let named = H256::repeat_byte(0x5a);
            for block in [beacon_test_block(7, named), gloas_test_block(8, named)] {
                let root = block.message_hash_tree_root();
                let slot = block.slot();
                store.insert_signed_block(root, block).unwrap();
                let view = backend.begin_read().unwrap();
                assert_eq!(
                    beacon_block_link_in(view.as_ref(), &root).unwrap(),
                    Some((slot, named))
                );
            }
            let view = backend.begin_read().unwrap();
            assert_eq!(beacon_block_link_in(view.as_ref(), &named).unwrap(), None);
        }

        /// A `VALID` record survives the `NOT_VALIDATED` a restart reseeds,
        /// while `INVALID` still overrides it, and an `INVALID` record
        /// survives that `NOT_VALIDATED` too. Only an answer replaces a
        /// settled record.
        #[test]
        fn a_settled_verdict_is_never_downgraded_to_not_validated() {
            let store = beacon_test_store(Arc::new(InMemoryBackend::new()));
            let root = H256::repeat_byte(4);
            assert_eq!(store.api_execution_verdict(&root).unwrap(), None);
            store.record_execution_verdict(root, ExecutionVerdict::NotValidated);
            assert_eq!(
                store.api_execution_verdict(&root).unwrap(),
                Some(ExecutionVerdict::NotValidated)
            );
            store.record_execution_verdict(root, ExecutionVerdict::Valid);
            store.record_execution_verdict(root, ExecutionVerdict::NotValidated);
            assert_eq!(
                store.api_execution_verdict(&root).unwrap(),
                Some(ExecutionVerdict::Valid)
            );
            store.record_execution_verdict(root, ExecutionVerdict::Invalid);
            assert_eq!(
                store.api_execution_verdict(&root).unwrap(),
                Some(ExecutionVerdict::Invalid)
            );
            store.record_execution_verdict(root, ExecutionVerdict::NotValidated);
            assert_eq!(
                store.api_execution_verdict(&root).unwrap(),
                Some(ExecutionVerdict::Invalid)
            );
            store.record_execution_verdict(root, ExecutionVerdict::Valid);
            assert_eq!(
                store.api_execution_verdict(&root).unwrap(),
                Some(ExecutionVerdict::Valid)
            );
        }

        /// The scratch setters persist what they record.
        #[test]
        fn the_scratch_verdict_setters_persist_their_verdicts() {
            let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
            let (pre_gloas, gloas) = (H256::repeat_byte(5), H256::repeat_byte(6));
            store.insert_beacon_optimistic_root(pre_gloas, 1);
            store.insert_beacon_block_payload_status(gloas, 1, PayloadStatusEnum::Valid);
            assert_eq!(
                store.api_execution_verdict(&pre_gloas).unwrap(),
                Some(ExecutionVerdict::NotValidated)
            );
            assert_eq!(
                store.api_execution_verdict(&gloas).unwrap(),
                Some(ExecutionVerdict::Valid)
            );
        }

        /// The genesis validators root is read once and served from memory.
        #[test]
        fn the_genesis_validators_root_is_read_from_the_finalized_state() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let anchor = beacon_chain_root(1);
            let mut store = Store::init_beacon(
                Arc::clone(&backend),
                0,
                Config::mainnet(),
                anchor,
                Checkpoint {
                    root: anchor,
                    slot: 1,
                },
                1,
            );
            let mut state = beacon_test_state_with_parent(1, H256::ZERO);
            *state.genesis_validators_root_mut() = H256::repeat_byte(0x42);
            store
                .insert_signed_block(anchor, beacon_test_block(1, H256::ZERO))
                .unwrap();
            store.insert_state(anchor, state).unwrap();
            assert_eq!(
                store.beacon_genesis_validators_root().unwrap(),
                H256::repeat_byte(0x42)
            );
            assert_eq!(
                store.genesis_validators_root.get(),
                Some(&H256::repeat_byte(0x42))
            );
        }

        /// A block parked for its custody columns on a known parent, its slot
        /// since passed by finality, was never imported: the backfill leaves
        /// it out, though its parent's row is stored, and indexes the block
        /// that was imported at that slot.
        #[test]
        fn backfill_leaves_out_a_block_parked_on_a_known_parent() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (mut store, anchor) = anchored_store(Arc::clone(&backend));
            let roots = insert_consistent_chain(&mut store, 1..=4, anchor);
            let mut parked = beacon_test_block(2, roots[0]);
            if let SignedBeaconBlock::Phase0(block) = &mut parked {
                block.message.proposer_index = 9;
            }
            let parked_root = parked.message_hash_tree_root();
            store.insert_pending_block(parked_root, parked).unwrap();
            let finalized = Checkpoint {
                root: roots[2],
                slot: 3,
            };
            store
                .update_checkpoints(ForkCheckpoints::new(roots[3], None, Some(finalized)))
                .unwrap();
            store.state_writer.flush();
            forget_index(backend.as_ref());

            while store.backfill_beacon_api_index(2).unwrap() != BackfillProgress::Complete {}
            assert_eq!(store.api_block_roots_at_slot(2).unwrap(), vec![roots[1]]);
            assert_eq!(
                store.api_block_children(&roots[0]).unwrap(),
                vec![(2, roots[1])],
                "the parked block is not a child in the index"
            );
            assert_eq!(
                store.api_index_state().unwrap().indexed,
                5,
                "the anchor and its four descendants, not the parked block"
            );
        }

        /// A complete index that an older build's run left a block out of
        /// (the head, here) is sent back to the backfill, which indexes it;
        /// a consistent one is left alone.
        #[test]
        fn a_complete_index_missing_a_block_is_rebuilt() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (mut store, anchor) = anchored_store(Arc::clone(&backend));
            let roots = insert_consistent_chain(&mut store, 1..=3, anchor);
            store
                .update_checkpoints(ForkCheckpoints::head_only(roots[2]))
                .unwrap();
            while store.backfill_beacon_api_index(16).unwrap() != BackfillProgress::Complete {}
            assert!(!store.reconcile_beacon_api_index().unwrap());
            assert!(store.api_index_state().unwrap().complete);

            // An older build imports a block and moves the head onto it,
            // writing no index row, while the index still reads complete.
            let older = insert_consistent_chain(&mut store, 4..=4, roots[2])[0];
            store
                .update_checkpoints(ForkCheckpoints::head_only(older))
                .unwrap();
            store.state_writer.flush();
            forget_index(backend.as_ref());
            let stamped = crate::beacon_api_index::IndexState {
                revision: crate::beacon_api_index::INDEX_REVISION,
                complete: true,
                cursor: None,
                indexed: 3,
            };
            store.write_index_state(&stamped, Vec::new()).unwrap();
            assert!(store.api_block_roots_at_slot(4).unwrap().is_empty());

            assert!(store.reconcile_beacon_api_index().unwrap());
            let index = store.api_index_state().unwrap();
            assert!(!index.complete, "an incomplete index is a 503, not a gap");
            assert_eq!(index.cursor, None, "the rescan starts over");
            while store.backfill_beacon_api_index(16).unwrap() != BackfillProgress::Complete {}
            assert_eq!(store.api_block_roots_at_slot(4).unwrap(), vec![older]);
            for (slot, root) in (1..=3).zip(&roots) {
                assert_eq!(store.api_block_roots_at_slot(slot).unwrap(), vec![*root]);
            }
            assert!(!store.reconcile_beacon_api_index().unwrap());
        }

        /// A `VALID` verdict is carried to every ancestor whose record still
        /// says `NotValidated`, through the stored blocks alone, and stops at
        /// the first record that says anything else.
        #[test]
        fn a_valid_verdict_is_carried_to_ancestors_through_the_records() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (mut store, anchor) = anchored_store(Arc::clone(&backend));
            let roots = insert_consistent_chain(&mut store, 1..=5, anchor);
            for root in &roots[..4] {
                store.record_execution_verdict(*root, ExecutionVerdict::NotValidated);
            }
            store.record_execution_verdict(roots[0], ExecutionVerdict::Invalid);
            store.record_execution_verdict(roots[4], ExecutionVerdict::Valid);

            store.promote_durable_ancestors(roots[4]);
            for root in &roots[1..] {
                assert_eq!(
                    store.api_execution_verdict(root).unwrap(),
                    Some(ExecutionVerdict::Valid)
                );
            }
            assert_eq!(
                store.api_execution_verdict(&roots[0]).unwrap(),
                Some(ExecutionVerdict::Invalid),
                "an INVALID record stops the walk and is never overwritten"
            );
            assert_eq!(store.api_execution_verdict(&anchor).unwrap(), None);
        }

        /// A gloas payload's ancestors are the ones its bid builds on: a
        /// payload the chain skipped keeps its record.
        #[test]
        fn a_gloas_verdict_skips_payloads_the_chain_skipped() {
            let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
            let gloas_block = |slot: u64, parent: H256, parent_hash: u8, hash: u8| {
                let SignedBeaconBlock::Gloas(mut block) = gloas_test_block(slot, parent) else {
                    unreachable!("built as gloas")
                };
                let bid = &mut block.message.body.signed_execution_payload_bid.message;
                bid.parent_block_hash = H256::repeat_byte(parent_hash);
                bid.block_hash = H256::repeat_byte(hash);
                SignedBeaconBlock::Gloas(block)
            };
            let g0 = gloas_block(1, H256::ZERO, 0, 0xa0);
            let g0_root = g0.message_hash_tree_root();
            store.insert_signed_block(g0_root, g0).unwrap();
            let g1 = gloas_block(2, g0_root, 0xa0, 0xa1);
            let g1_root = g1.message_hash_tree_root();
            store.insert_signed_block(g1_root, g1).unwrap();
            // g2 builds on g0's payload: g1's was skipped.
            let g2 = gloas_block(3, g1_root, 0xa0, 0xa2);
            let g2_root = g2.message_hash_tree_root();
            store.insert_signed_block(g2_root, g2).unwrap();
            for root in [g0_root, g1_root] {
                store.record_execution_verdict(root, ExecutionVerdict::NotValidated);
            }

            store.promote_durable_ancestors(g2_root);
            assert_eq!(
                store.api_execution_verdict(&g0_root).unwrap(),
                Some(ExecutionVerdict::Valid)
            );
            assert_eq!(
                store.api_execution_verdict(&g1_root).unwrap(),
                Some(ExecutionVerdict::NotValidated),
                "a skipped payload is not vouched for"
            );
        }

        fn verdicts(store: &Store, roots: &[H256]) -> Vec<Option<ExecutionVerdict>> {
            roots
                .iter()
                .map(|root| store.api_execution_verdict(root).unwrap())
                .collect()
        }

        /// A promotion longer than one walk's bound is finished by the calls
        /// after it: each writes its `Valid` rows and where it stopped in one
        /// batch, and the gate stays open, even with the finalized block's own
        /// record `Valid`, until the last call clears the cursor. No call
        /// leaves a `Valid` prefix that hides an unpromoted suffix.
        #[test]
        fn a_promotion_past_the_hop_bound_resumes_from_its_cursor() {
            let (mut store, anchor) = anchored_store(Arc::new(InMemoryBackend::new()));
            let roots = insert_consistent_chain(&mut store, 1..=8, anchor);
            for root in &roots[..7] {
                store.record_execution_verdict(*root, ExecutionVerdict::NotValidated);
            }
            store.record_execution_verdict(roots[7], ExecutionVerdict::Valid);
            store.record_execution_verdict(anchor, ExecutionVerdict::Valid);
            assert!(!store.durable_verdicts_may_lag());

            store.promote_durable_ancestors_within(roots[7], 3);
            let not_validated = Some(ExecutionVerdict::NotValidated);
            let valid = Some(ExecutionVerdict::Valid);
            assert_eq!(verdicts(&store, &roots[4..7]), vec![valid; 3]);
            assert_eq!(verdicts(&store, &roots[..4]), vec![not_validated; 4]);
            assert_eq!(store.api_promotion_cursor().unwrap(), Some(roots[4]));
            assert!(
                store.durable_verdicts_may_lag(),
                "an unfinished promotion keeps the gate open"
            );

            // The next verdicts resume it, their own walks ending at once.
            store.promote_durable_ancestors_within(roots[7], 3);
            assert_eq!(verdicts(&store, &roots[1..4]), vec![valid; 3]);
            assert_eq!(verdicts(&store, &roots[..1]), vec![not_validated]);
            assert_eq!(store.api_promotion_cursor().unwrap(), Some(roots[1]));

            store.promote_durable_ancestors_within(roots[7], 3);
            assert_eq!(verdicts(&store, &roots), vec![valid; 8]);
            assert_eq!(store.api_promotion_cursor().unwrap(), None);
            assert!(!store.durable_verdicts_may_lag());
        }

        /// `NotValidated`'s one-byte verdict row.
        const NOT_VALIDATED_ROW: u8 = 1;

        /// Writes `bytes` as `root`'s raw execution verdict row: an empty one
        /// does not read, and fails the walk that reaches it.
        fn write_raw_verdict(store: &Store, root: H256, bytes: Vec<u8>) {
            let key = [b"beacon_api/v1/execution/".as_slice(), &root.0].concat();
            let mut batch = store.backend_ref().begin_write().unwrap();
            batch
                .put_batch(Table::Metadata, vec![(key, bytes)])
                .unwrap();
            batch.commit().unwrap();
        }

        /// A verdict that does not read stops a walk where it is, fresh or
        /// resumed: what was promoted before it is written with the cursor
        /// at the stopping point, not without one, so once the row reads
        /// again a later walk promotes the ancestors behind it.
        #[test]
        fn a_read_error_mid_walk_keeps_the_promotion_cursor() {
            let (mut store, anchor) = anchored_store(Arc::new(InMemoryBackend::new()));
            let roots = insert_consistent_chain(&mut store, 1..=8, anchor);
            for root in &roots[..7] {
                store.record_execution_verdict(*root, ExecutionVerdict::NotValidated);
            }
            store.record_execution_verdict(roots[7], ExecutionVerdict::Valid);
            store.record_execution_verdict(anchor, ExecutionVerdict::Valid);
            let not_validated = Some(ExecutionVerdict::NotValidated);
            let valid = Some(ExecutionVerdict::Valid);

            // A fresh walk: roots[6] is promoted, roots[5] does not read.
            write_raw_verdict(&store, roots[5], Vec::new());
            store.promote_durable_ancestors_within(roots[7], 3);
            assert_eq!(verdicts(&store, &roots[6..]), vec![valid; 2]);
            assert_eq!(store.api_promotion_cursor().unwrap(), Some(roots[6]));
            assert!(store.durable_verdicts_may_lag());

            // Readable again: the resumed walk stops at its bound, and then at
            // a row that does not read, keeping the cursor both times.
            write_raw_verdict(&store, roots[5], vec![NOT_VALIDATED_ROW]);
            write_raw_verdict(&store, roots[1], Vec::new());
            store.promote_durable_ancestors_within(roots[7], 3);
            assert_eq!(
                verdicts(&store, &roots[2..6]),
                vec![not_validated, valid, valid, valid]
            );
            assert_eq!(store.api_promotion_cursor().unwrap(), Some(roots[3]));
            store.promote_durable_ancestors_within(roots[7], 3);
            assert_eq!(verdicts(&store, &roots[2..3]), vec![valid]);
            assert_eq!(store.api_promotion_cursor().unwrap(), Some(roots[2]));

            write_raw_verdict(&store, roots[1], vec![NOT_VALIDATED_ROW]);
            store.promote_durable_ancestors_within(roots[7], 3);
            assert_eq!(verdicts(&store, &roots), vec![valid; 8]);
            assert_eq!(store.api_promotion_cursor().unwrap(), None);
            assert!(!store.durable_verdicts_may_lag());
        }

        /// A walk that promotes exactly its bound and finds nothing after it
        /// records no cursor.
        #[test]
        fn a_promotion_that_ends_at_the_bound_leaves_no_cursor() {
            let (mut store, anchor) = anchored_store(Arc::new(InMemoryBackend::new()));
            let roots = insert_consistent_chain(&mut store, 1..=4, anchor);
            for root in &roots[..3] {
                store.record_execution_verdict(*root, ExecutionVerdict::NotValidated);
            }
            store.record_execution_verdict(roots[3], ExecutionVerdict::Valid);

            store.promote_durable_ancestors_within(roots[3], 3);
            assert_eq!(
                verdicts(&store, &roots),
                vec![Some(ExecutionVerdict::Valid); 4]
            );
            assert_eq!(store.api_promotion_cursor().unwrap(), None);
        }

        const PROMOTION_CURSOR_KEY: &[u8] = b"beacon_api/v1/execution_promotion_cursor";

        /// Writes `bytes` as the raw promotion cursor row.
        fn write_raw_cursor(store: &Store, bytes: Vec<u8>) {
            let mut batch = store.backend_ref().begin_write().unwrap();
            batch
                .put_batch(
                    Table::Metadata,
                    vec![(PROMOTION_CURSOR_KEY.to_vec(), bytes)],
                )
                .unwrap();
            batch.commit().unwrap();
        }

        fn raw_cursor(store: &Store) -> Option<Vec<u8>> {
            let view = store.backend_ref().begin_read().unwrap();
            view.get(Table::Metadata, PROMOTION_CURSOR_KEY).unwrap()
        }

        /// A cursor row that does not read is kept, never deleted or
        /// rewritten: a walk meanwhile promotes what it reaches without
        /// touching the row, and the gate stays open. Once the row reads
        /// again, later walks resume the promotion it records and finish it.
        #[test]
        fn an_unreadable_promotion_cursor_is_kept_until_it_reads_again() {
            let (mut store, anchor) = anchored_store(Arc::new(InMemoryBackend::new()));
            let roots = insert_consistent_chain(&mut store, 1..=10, anchor);
            for root in &roots[..7] {
                store.record_execution_verdict(*root, ExecutionVerdict::NotValidated);
            }
            store.record_execution_verdict(roots[7], ExecutionVerdict::Valid);
            store.record_execution_verdict(roots[8], ExecutionVerdict::NotValidated);
            store.record_execution_verdict(roots[9], ExecutionVerdict::Valid);
            store.record_execution_verdict(anchor, ExecutionVerdict::Valid);
            let not_validated = Some(ExecutionVerdict::NotValidated);
            let valid = Some(ExecutionVerdict::Valid);

            store.promote_durable_ancestors_within(roots[7], 3);
            assert_eq!(store.api_promotion_cursor().unwrap(), Some(roots[4]));

            // The row stops reading. A walk from the newer tip promotes the
            // payload under it and leaves the row as it was.
            let corrupt = vec![7; 5];
            write_raw_cursor(&store, corrupt.clone());
            store.promote_durable_ancestors_within(roots[9], 3);
            assert_eq!(verdicts(&store, &roots[8..9]), vec![valid]);
            assert_eq!(
                raw_cursor(&store),
                Some(corrupt.clone()),
                "kept, not deleted"
            );
            assert!(store.durable_verdicts_may_lag());
            assert_eq!(verdicts(&store, &roots[..4]), vec![not_validated; 4]);
            // A walk with nothing to promote writes nothing.
            store.promote_durable_ancestors_within(roots[9], 3);
            assert_eq!(raw_cursor(&store), Some(corrupt));

            // Readable again: the recorded promotion resumes and finishes.
            write_raw_cursor(&store, roots[4].0.to_vec());
            store.promote_durable_ancestors_within(roots[9], 3);
            assert_eq!(verdicts(&store, &roots[1..4]), vec![valid; 3]);
            assert_eq!(store.api_promotion_cursor().unwrap(), Some(roots[1]));
            store.promote_durable_ancestors_within(roots[9], 3);
            assert_eq!(verdicts(&store, &roots), vec![valid; 10]);
            assert_eq!(store.api_promotion_cursor().unwrap(), None);
            assert!(!store.durable_verdicts_may_lag());
        }

        /// A pre-gloas block still `NotValidated` when the process stopped is
        /// back in the optimistic set once the directory is reopened; one
        /// that was resolved is not.
        #[test]
        fn an_unvalidated_pre_gloas_block_is_optimistic_after_a_reopen() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (mut store, anchor) = anchored_store(Arc::clone(&backend));
            let roots = insert_consistent_chain(&mut store, 1..=3, anchor);
            store.insert_beacon_optimistic_root(roots[1], 2);
            store.insert_beacon_optimistic_root(roots[2], 3);
            store.remove_beacon_optimistic_root(roots[1]);
            store.record_execution_verdict(roots[1], ExecutionVerdict::Valid);
            store.state_writer.flush();
            drop(store);

            let reopened = Store::from_db_state(backend).unwrap().unwrap();
            assert!(reopened.is_beacon_optimistic(roots[2]));
            assert!(reopened.is_beacon_block_optimistic(roots[2]));
            assert!(!reopened.is_beacon_optimistic(roots[1]));
            assert!(!reopened.is_beacon_block_optimistic(roots[1]));
            assert!(!reopened.is_beacon_optimistic(roots[0]));
        }

        fn pending_proposer_key(slot: u64, proposer: u64) -> Vec<u8> {
            [
                b"beacon_api/v1/pending_proposer/".as_slice(),
                &slot.to_be_bytes(),
                &proposer.to_be_bytes(),
            ]
            .concat()
        }

        fn write_raw_rows(backend: &dyn StorageBackend, rows: Vec<(Vec<u8>, Vec<u8>)>) {
            let mut batch = backend.begin_write().unwrap();
            batch.put_batch(Table::Metadata, rows).unwrap();
            batch.commit().unwrap();
        }

        fn reopen(backend: &Arc<dyn StorageBackend>) -> Store {
            Store::from_db_state(Arc::clone(backend)).unwrap().unwrap()
        }

        /// A block parked before import is still a competitor after a
        /// restart: its durable row refills the index, a block parked after
        /// the restart joins the same row, and a row finality pruned is gone
        /// for the next restart too.
        #[test]
        fn a_parked_competing_block_is_found_after_a_reopen() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (mut store, _anchor) = anchored_store(Arc::clone(&backend));
            let parked = beacon_test_block(9, H256::repeat_byte(0xee));
            let parked_root = parked.message_hash_tree_root();
            store.insert_pending_block(parked_root, parked).unwrap();
            store.state_writer.flush();
            drop(store);

            let other = H256::repeat_byte(1);
            let mut store = reopen(&backend);
            assert_eq!(store.has_pending_competing_block(9, 0, other), Ok(true));
            assert_eq!(
                store.has_pending_competing_block(9, 0, parked_root),
                Ok(false)
            );
            assert_eq!(store.has_pending_competing_block(9, 1, other), Ok(false));

            let second = beacon_test_block(9, H256::repeat_byte(0xef));
            let second_root = second.message_hash_tree_root();
            store.insert_pending_block(second_root, second).unwrap();
            store.state_writer.flush();
            drop(store);

            let mut store = reopen(&backend);
            assert_eq!(
                store.has_pending_competing_block(9, 0, parked_root),
                Ok(true)
            );
            assert_eq!(
                store.has_pending_competing_block(9, 0, second_root),
                Ok(true)
            );

            store.prune_pending_block_proposers(10);
            store.state_writer.flush();
            drop(store);
            let store = reopen(&backend);
            assert_eq!(
                store.has_pending_competing_block(9, 0, other),
                Ok(false),
                "the pruned row is not restored"
            );
        }

        /// The rows an older build leaves: no tracking row, and no
        /// parked-proposer row for the block it parked at the head's slot.
        fn forget_parked_proposer_rows(backend: &dyn StorageBackend, slot: u64, tracking: bool) {
            let mut keys = vec![pending_proposer_key(slot, 0)];
            if tracking {
                keys.push(b"beacon_api/v1/pending_proposer_tracked".to_vec());
            }
            let mut batch = backend.begin_write().unwrap();
            batch.delete_batch(Table::Metadata, keys).unwrap();
            batch.commit().unwrap();
        }

        /// An anchored store with a chain through slot 8, its head at slot 5
        /// and a block parked for proposer 0 at the head's slot.
        fn store_with_a_parked_block_at_the_head(
            backend: &Arc<dyn StorageBackend>,
        ) -> (Store, Vec<H256>) {
            let (mut store, anchor) = anchored_store(Arc::clone(backend));
            let roots = insert_consistent_chain(&mut store, 1..=8, anchor);
            store
                .update_checkpoints(ForkCheckpoints::head_only(roots[4]))
                .unwrap();
            let parked = beacon_test_block(5, H256::repeat_byte(0xee));
            let parked_root = parked.message_hash_tree_root();
            store.insert_pending_block(parked_root, parked).unwrap();
            store.state_writer.flush();
            (store, roots)
        }

        /// A directory an older build wrote holds parked blocks with no
        /// parked-proposer row. Its first resume by this build fails closed
        /// through the head's slot plus one, never above it, and so does a
        /// second resume before finality passes that slot; finality past it
        /// clears the check, in memory and for the next resume.
        #[test]
        fn an_older_builds_directory_fails_closed_through_the_head_slot_plus_one() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (store, roots) = store_with_a_parked_block_at_the_head(&backend);
            drop(store);
            forget_parked_proposer_rows(backend.as_ref(), 5, true);

            let other = H256::repeat_byte(1);
            let unverifiable = Err(PendingProposersIncomplete { through: 6 });
            let store = reopen(&backend);
            assert_eq!(store.has_pending_competing_block(5, 0, other), unverifiable);
            assert_eq!(store.has_pending_competing_block(6, 3, other), unverifiable);
            assert_eq!(
                store.has_pending_competing_block(7, 0, other),
                Ok(false),
                "a proposal above the head's slot plus one is not held back"
            );
            store.state_writer.flush();
            drop(store);

            let mut store = reopen(&backend);
            assert_eq!(
                store.has_pending_competing_block(5, 0, other),
                unverifiable,
                "a second resume before finality fails closed too"
            );
            store.prune_pending_block_proposers(6);
            assert_eq!(
                store.has_pending_competing_block(6, 0, other),
                unverifiable,
                "finality at the slot itself does not clear it"
            );
            store.prune_pending_block_proposers(7);
            assert_eq!(store.has_pending_competing_block(6, 0, other), Ok(false));

            let finalized = Checkpoint {
                root: roots[6],
                slot: 7,
            };
            store
                .update_checkpoints(ForkCheckpoints::new(roots[7], None, Some(finalized)))
                .unwrap();
            store.state_writer.flush();
            drop(store);
            let store = reopen(&backend);
            assert_eq!(
                store.has_pending_competing_block(7, 0, other),
                Ok(false),
                "a resume after finality passed the slot does not fail closed"
            );
        }

        /// A directory this build created vouches for its parked blocks after
        /// a resume: with its tracking row kept, a missing parked-proposer row
        /// at the head's slot is not taken for an older build's block.
        #[test]
        fn a_directory_created_with_the_rows_does_not_fail_closed_after_a_resume() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (store, _roots) = store_with_a_parked_block_at_the_head(&backend);
            drop(store);
            forget_parked_proposer_rows(backend.as_ref(), 5, false);

            let store = reopen(&backend);
            let other = H256::repeat_byte(1);
            assert_eq!(store.has_pending_competing_block(5, 0, other), Ok(false));
            assert_eq!(store.has_pending_competing_block(6, 0, other), Ok(false));
        }

        /// Restored rows go through the in-memory bound: past it the lowest
        /// slot gives way and the check fails closed there, while the slots
        /// above still answer, until finality passes it.
        #[test]
        fn a_reopen_past_the_index_bound_fails_closed_for_the_lowest_slot() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (store, _anchor) = anchored_store(Arc::clone(&backend));
            store.state_writer.flush();
            drop(store);
            let held = H256::repeat_byte(1);
            let first_slot = 100;
            let rows = (0..=MAX_PENDING_PROPOSER_KEYS as u64)
                .map(|offset| {
                    (
                        pending_proposer_key(first_slot + offset, 0),
                        held.0.to_vec(),
                    )
                })
                .collect();
            write_raw_rows(backend.as_ref(), rows);

            let mut store = reopen(&backend);
            let other = H256::repeat_byte(9);
            let unverifiable = Err(PendingProposersIncomplete {
                through: first_slot,
            });
            assert_eq!(
                store.has_pending_competing_block(first_slot, 0, held),
                unverifiable
            );
            assert_eq!(
                store.has_pending_competing_block(first_slot + 1, 0, other),
                Ok(true)
            );
            assert_eq!(
                store.has_pending_competing_block(first_slot + 1, 0, held),
                Ok(false)
            );

            store.prune_pending_block_proposers(first_slot + 1);
            assert_eq!(
                store.has_pending_competing_block(first_slot, 0, held),
                Ok(false),
                "finality passed the slot that gave way"
            );
        }

        /// A row that does not read leaves its slot unverifiable after a
        /// restart, and a block parked into it keeps it unknown rather than
        /// write a row that would vouch for its slot again.
        #[test]
        fn an_unreadable_parked_proposer_row_fails_closed_for_its_slot() {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (store, _anchor) = anchored_store(Arc::clone(&backend));
            store.state_writer.flush();
            drop(store);
            let held = H256::repeat_byte(1);
            write_raw_rows(
                backend.as_ref(),
                vec![
                    (pending_proposer_key(50, 0), vec![3; 5]),
                    (pending_proposer_key(60, 0), held.0.to_vec()),
                ],
            );

            let mut store = reopen(&backend);
            let other = H256::repeat_byte(9);
            let unverifiable = Err(PendingProposersIncomplete { through: 50 });
            assert_eq!(
                store.has_pending_competing_block(50, 0, other),
                unverifiable
            );
            assert_eq!(
                store.has_pending_competing_block(49, 4, other),
                unverifiable
            );
            assert_eq!(store.has_pending_competing_block(60, 0, other), Ok(true));
            assert_eq!(store.has_pending_competing_block(60, 0, held), Ok(false));

            let parked = beacon_test_block(50, H256::repeat_byte(0xee));
            let parked_root = parked.message_hash_tree_root();
            store.insert_pending_block(parked_root, parked).unwrap();
            assert_eq!(
                store.has_pending_competing_block(50, 0, other),
                Ok(true),
                "the block parked now is a competitor"
            );
            assert_eq!(
                store.has_pending_competing_block(50, 0, parked_root),
                unverifiable,
                "but the row's earlier roots are still unknown"
            );
            store.state_writer.flush();
            drop(store);
            let store = reopen(&backend);
            assert_eq!(
                store.has_pending_competing_block(50, 0, parked_root),
                unverifiable,
                "and stay unknown across a restart"
            );
        }

        /// An `INVALID` record makes a block optimistic whatever its slot:
        /// above finality, out of the optimistic set, it is never reported
        /// as validated.
        #[test]
        fn an_invalid_record_is_optimistic_above_finality() {
            let mut store = beacon_test_store(Arc::new(InMemoryBackend::new()));
            let block = beacon_test_block(5, H256::repeat_byte(7));
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block).unwrap();
            assert!(!store.is_beacon_block_optimistic(root));
            store.record_execution_verdict(root, ExecutionVerdict::Invalid);
            assert!(!store.is_beacon_optimistic(root));
            assert!(store.is_beacon_block_optimistic(root));
        }

        /// A backend whose reads can be made to fail, for the read paths the
        /// Beacon API takes. It counts every read it is asked for, failed or
        /// not, so a test can tell a path that reads nothing from one whose
        /// failed read is swallowed.
        struct FailingReads {
            inner: InMemoryBackend,
            failing: std::sync::atomic::AtomicBool,
            reads: std::sync::atomic::AtomicUsize,
        }

        impl StorageBackend for FailingReads {
            fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
                self.reads.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                if self.failing.load(std::sync::atomic::Ordering::Acquire) {
                    return Err("the backend refuses reads".into());
                }
                self.inner.begin_read()
            }

            fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
                self.inner.begin_write()
            }
        }

        /// A failed read and a corrupt envelope row are errors the API can
        /// answer with a 500, never a panic.
        #[test]
        fn api_reads_return_errors_rather_than_panicking() {
            let backend = Arc::new(FailingReads {
                inner: InMemoryBackend::new(),
                failing: std::sync::atomic::AtomicBool::new(false),
                reads: std::sync::atomic::AtomicUsize::new(0),
            });
            let mut store = beacon_test_store(backend.clone());
            let block = gloas_test_block(9, H256::repeat_byte(1));
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block).unwrap();
            let mut batch = backend.begin_write().unwrap();
            batch
                .put_batch(
                    Table::ExecutionPayloadEnvelopes,
                    vec![(encode_slot_root_key(9, &root), vec![0xde, 0xad])],
                )
                .unwrap();
            batch.commit().unwrap();
            assert!(matches!(
                store.get_execution_payload_envelope(&root),
                Err(Error::CorruptEnvelope(corrupt)) if corrupt == root
            ));

            backend
                .failing
                .store(true, std::sync::atomic::Ordering::Release);
            assert!(matches!(
                store.get_signed_block(&root),
                Err(Error::Storage(_))
            ));
            assert!(matches!(store.has_state(&root), Err(Error::Storage(_))));
            assert!(matches!(
                store.has_state_at(9, &root),
                Err(Error::Storage(_))
            ));
            assert!(matches!(store.try_has_block(&root), Err(Error::Storage(_))));
            assert!(matches!(
                store.get_execution_payload_envelope(&root),
                Err(Error::Storage(_))
            ));
        }

        /// Every `execution_optimistic` answer reads the finalized checkpoint.
        /// A row that cannot be read, does not decode or is missing gives the
        /// cautious answer (optimistic, no base to keep), never a panic.
        #[test]
        fn an_unreadable_finalized_checkpoint_reads_as_optimistic() {
            let backend = Arc::new(FailingReads {
                inner: InMemoryBackend::new(),
                failing: std::sync::atomic::AtomicBool::new(false),
                reads: std::sync::atomic::AtomicUsize::new(0),
            });
            // A gloas finalized block building on its gloas parent's payload:
            // the empty bids' hashes match, so the derived link is FULL.
            let parent = gloas_test_block(1, H256::ZERO);
            let parent_root = parent.message_hash_tree_root();
            let finalized = gloas_test_block(2, parent_root);
            let finalized_root = finalized.message_hash_tree_root();
            let checkpoint = Checkpoint {
                root: finalized_root,
                slot: 2,
            };
            let mut store = Store::init_beacon(
                backend.clone(),
                0,
                Config::mainnet(),
                finalized_root,
                checkpoint,
                2,
            );
            store.insert_signed_block(parent_root, parent).unwrap();
            store
                .insert_signed_block(finalized_root, finalized)
                .unwrap();
            store.record_execution_verdict(parent_root, ExecutionVerdict::Valid);
            // A pre-gloas block above finality: its own payload's answer reads
            // the finalized slot too.
            let pre_gloas = beacon_test_block(3, finalized_root);
            let pre_gloas_root = pre_gloas.message_hash_tree_root();
            store
                .insert_signed_block(pre_gloas_root, pre_gloas)
                .unwrap();

            assert!(!store.is_beacon_block_optimistic(finalized_root));
            assert_eq!(store.beacon_finalized_payload_base(), Some(parent_root));
            assert_eq!(store.beacon_finalized_execution_base(), Some(parent_root));
            assert!(!store.is_beacon_payload_optimistic(pre_gloas_root));

            let assert_cautious = |case: &str| {
                assert!(store.is_beacon_block_optimistic(finalized_root), "{case}");
                assert_eq!(store.beacon_finalized_payload_base(), None, "{case}");
                assert_eq!(store.beacon_finalized_execution_base(), None, "{case}");
                assert!(store.is_beacon_payload_optimistic(pre_gloas_root), "{case}");
            };

            backend
                .failing
                .store(true, std::sync::atomic::Ordering::Release);
            assert_cautious("a failed read");
            backend
                .failing
                .store(false, std::sync::atomic::Ordering::Release);

            let mut batch = backend.begin_write().unwrap();
            let malformed = vec![(KEY_LATEST_FINALIZED.to_vec(), vec![0xde, 0xad])];
            batch.put_batch(Table::Metadata, malformed).unwrap();
            batch.commit().unwrap();
            assert_cautious("a row that does not decode");

            let mut batch = backend.begin_write().unwrap();
            let keys = vec![KEY_LATEST_FINALIZED.to_vec()];
            batch.delete_batch(Table::Metadata, keys).unwrap();
            batch.commit().unwrap();
            assert_cautious("a missing row");
        }

        /// Inserts `block` and returns its root.
        fn insert_block(store: &mut Store, block: SignedBeaconBlock) -> H256 {
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block).unwrap();
            root
        }

        /// Finalizes `root` at `slot` and moves the head there, which puts it
        /// and its ancestors in the canonical index.
        fn finalize_at(store: &mut Store, root: H256, slot: u64) {
            let checkpoint = Checkpoint { root, slot };
            store
                .update_checkpoints(ForkCheckpoints::new(root, None, Some(checkpoint)))
                .unwrap();
        }

        /// A block from before bellatrix carries no execution payload, so it
        /// is never optimistic, even below an optimistic finalized block,
        /// whose flag every block from bellatrix on below it still takes,
        /// one validated on its own included.
        #[test]
        fn a_block_before_bellatrix_is_not_optimistic_below_an_optimistic_finalized_block() {
            use ethlambda_types::beacon::containers::altair;

            let (mut store, anchor) = anchored_store(Arc::new(InMemoryBackend::new()));
            let phase0 = insert_block(&mut store, beacon_test_block(1, anchor));
            let altair = SignedBeaconBlock::Altair(altair::SignedBeaconBlock {
                message: altair::BeaconBlock {
                    slot: 2,
                    proposer_index: 0,
                    parent_root: phase0,
                    state_root: H256::ZERO,
                    body: Default::default(),
                },
                signature: Default::default(),
            });
            let altair = insert_block(&mut store, altair);
            let fulu = fulu_test_block(3, altair, H256::repeat_byte(3));
            let fulu = insert_block(&mut store, fulu);
            let finalized = fulu_test_block(4, fulu, H256::repeat_byte(4));
            let finalized = insert_block(&mut store, finalized);
            finalize_at(&mut store, finalized, 4);
            store.record_execution_verdict(fulu, ExecutionVerdict::Valid);
            for root in [finalized, fulu, altair, phase0, anchor] {
                assert!(!store.is_beacon_block_optimistic(root));
            }

            store.insert_beacon_optimistic_root(finalized, 4);

            assert!(store.is_beacon_block_optimistic(finalized));
            assert!(store.is_beacon_block_optimistic(fulu));
            for root in [altair, phase0, anchor] {
                assert!(!store.is_beacon_block_optimistic(root));
            }
        }

        /// Whether a block is one the finalized block descends from is read
        /// from the blocks' summaries and the canonical index. A row there that
        /// does not read leaves that unknown, which is optimistic: the
        /// block's own record must not answer instead, or a block validated
        /// on its own would read as validated below an optimistic finalized
        /// block.
        #[test]
        fn an_unreadable_ancestry_row_reads_as_optimistic() {
            let backend = Arc::new(InMemoryBackend::new());
            let (mut store, anchor) = anchored_store(backend.clone());
            let below = fulu_test_block(1, anchor, H256::repeat_byte(1));
            let below = insert_block(&mut store, below);
            let finalized = fulu_test_block(2, below, H256::repeat_byte(2));
            let finalized = insert_block(&mut store, finalized);
            finalize_at(&mut store, finalized, 2);
            store.insert_beacon_optimistic_root(finalized, 2);
            store.record_execution_verdict(below, ExecutionVerdict::Valid);
            assert!(store.is_beacon_block_optimistic(below));

            let write_row = |table: Table, key: Vec<u8>, value: Vec<u8>| {
                let mut batch = backend.begin_write().unwrap();
                batch.put_batch(table, vec![(key, value)]).unwrap();
                batch.commit().unwrap();
            };
            let rows = [
                (
                    "the block's index row",
                    Table::BlockRoots,
                    encode_block_root_key(1),
                ),
                (
                    "the finalized block's index row",
                    Table::BlockRoots,
                    encode_block_root_key(2),
                ),
                (
                    "the finalized block's summary row",
                    Table::Metadata,
                    [PREFIX, b"block/".as_slice(), finalized.0.as_slice()].concat(),
                ),
            ];
            for (case, table, key) in rows {
                let view = backend.begin_read().unwrap();
                let original = view.get(table, &key).unwrap().expect("a stored row");
                drop(view);
                write_row(table, key.clone(), vec![0xde, 0xad]);
                assert!(store.is_beacon_block_optimistic(below), "{case}");
                write_row(table, key, original);
                assert!(store.is_beacon_block_optimistic(below), "{case}, restored");
            }
        }

        /// A beacon block row tagged as a lean block decodes as one, which
        /// has no beacon summary. With no summary indexed for it, the summary
        /// read is an error rather than a panic, and the block's
        /// `execution_optimistic` flag, read through that summary, is the
        /// cautious one.
        #[test]
        fn a_lean_tagged_block_row_has_no_summary() {
            let backend = Arc::new(InMemoryBackend::new());
            let (store, _anchor) = anchored_store(backend.clone());
            let root = H256::repeat_byte(0x1e);
            let lean_tag = ForkName::Lean.selector();
            let row = [vec![lean_tag], signed_block(1, H256::ZERO).to_ssz()].concat();
            let mut batch = backend.begin_write().unwrap();
            batch
                .put_batch(Table::BlockHeaders, vec![(root.to_ssz(), row)])
                .unwrap();
            batch.commit().unwrap();
            assert!(matches!(
                store.get_signed_block(&root),
                Ok(Some(SignedBeaconBlock::Lean(_)))
            ));
            assert_eq!(store.api_indexed_block_summary(&root).unwrap(), None);

            assert!(matches!(
                store.api_block_summary(&root),
                Err(Error::CorruptBlock(corrupt)) if corrupt == root
            ));
            assert!(store.is_beacon_block_optimistic(root));
            assert!(store.is_beacon_payload_optimistic(root));
        }

        /// Finality's sweep prunes the gloas verdicts on every tick and import,
        /// on either chain. A lean store holds no payload to keep a verdict
        /// for, so neither the prune nor the finalized-base lookups may read
        /// it: its blocks decode through readers that panic on a failed read.
        /// The verdict below the bound makes the chain, not an empty map, what
        /// stops the walk.
        #[test]
        fn a_lean_store_prunes_payload_verdicts_without_reading() {
            let backend = Arc::new(FailingReads {
                inner: InMemoryBackend::new(),
                failing: std::sync::atomic::AtomicBool::new(false),
                reads: std::sync::atomic::AtomicUsize::new(0),
            });
            let mut store = Store::from_anchor_state(
                backend.clone(),
                State::from_genesis(0, vec![]),
                DEFAULT_MILLISECONDS_PER_SLOT,
            );
            let finalized = store.latest_finalized().expect("finalized");
            let below = H256::repeat_byte(1);
            store.insert_beacon_block_payload_status(
                below,
                finalized.slot,
                PayloadStatusEnum::Valid,
            );
            assert!(store.has_beacon_block_payload_status(below));
            store.state_writer.flush();

            backend
                .failing
                .store(true, std::sync::atomic::Ordering::Release);
            let reads = backend.reads.load(std::sync::atomic::Ordering::Acquire);
            store.prune_beacon_block_payload_statuses(finalized.slot + 1, finalized.root);
            assert!(
                store.has_beacon_block_payload_status(below),
                "the prune leaves a lean store alone"
            );
            assert_eq!(store.beacon_finalized_payload_base(), None);
            assert_eq!(store.beacon_finalized_execution_base(), None);
            assert_eq!(
                backend.reads.load(std::sync::atomic::Ordering::Acquire),
                reads,
                "a lean store reads nothing"
            );
        }

        /// On a beacon store the walk for the verdict to keep runs only when
        /// an entry is up for dropping: below the bound and not the finalized
        /// root's own. With none, the sweep reads nothing; with one, it still
        /// asks, and drops it.
        #[test]
        fn a_beacon_prune_with_nothing_to_drop_reads_nothing() {
            let backend = Arc::new(FailingReads {
                inner: InMemoryBackend::new(),
                failing: std::sync::atomic::AtomicBool::new(false),
                reads: std::sync::atomic::AtomicUsize::new(0),
            });
            let mut store = beacon_test_store(backend.clone());
            store.state_writer.flush();
            backend
                .failing
                .store(true, std::sync::atomic::Ordering::Release);
            let keep = H256::repeat_byte(1);
            let reads_of_one_prune = |store: &mut Store| {
                let before = backend.reads.load(std::sync::atomic::Ordering::Acquire);
                store.prune_beacon_block_payload_statuses(5, keep);
                backend.reads.load(std::sync::atomic::Ordering::Acquire) - before
            };

            assert_eq!(reads_of_one_prune(&mut store), 0, "an empty map");

            let at_bound = H256::repeat_byte(2);
            store.insert_beacon_block_payload_status(keep, 3, PayloadStatusEnum::Valid);
            store.insert_beacon_block_payload_status(at_bound, 5, PayloadStatusEnum::Valid);
            assert_eq!(
                reads_of_one_prune(&mut store),
                0,
                "only the kept root's own verdict is below the bound"
            );

            let below = H256::repeat_byte(3);
            store.insert_beacon_block_payload_status(below, 4, PayloadStatusEnum::Valid);
            assert!(
                reads_of_one_prune(&mut store) > 0,
                "an entry to drop asks which verdict to keep"
            );
            assert!(!store.has_beacon_block_payload_status(below));
            assert!(store.has_beacon_block_payload_status(keep));
            assert!(store.has_beacon_block_payload_status(at_bound));
        }
    }

    /// A backend whose `States` reads wait until [`Self::open`], recording the
    /// most that waited at once. Every other read, existence checks of
    /// `States` included, goes straight through.
    #[derive(Default)]
    struct HeldStateReads {
        inner: InMemoryBackend,
        open: Mutex<bool>,
        opened: std::sync::Condvar,
        waiting: std::sync::atomic::AtomicUsize,
        most_waiting: std::sync::atomic::AtomicUsize,
    }

    impl HeldStateReads {
        fn hold(&self) {
            let now = self.waiting.fetch_add(1, Ordering::SeqCst) + 1;
            self.most_waiting.fetch_max(now, Ordering::SeqCst);
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.opened.wait(open).unwrap();
            }
            drop(open);
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    /// Opens the held reads when dropped, so a failed assertion that unwinds
    /// past it does not leave the thread scope waiting on them forever.
    struct OpenStateReadsOnDrop<'a>(&'a HeldStateReads);

    impl Drop for OpenStateReadsOnDrop<'_> {
        fn drop(&mut self) {
            self.0.open();
        }
    }

    struct HeldStateView<'a> {
        inner: Box<dyn StorageReadView + 'a>,
        backend: &'a HeldStateReads,
    }

    impl StorageBackend for HeldStateReads {
        fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
            Ok(Box::new(HeldStateView {
                inner: self.inner.begin_read()?,
                backend: self,
            }))
        }

        fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    impl StorageReadView for HeldStateView<'_> {
        fn read(
            &self,
            table: Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
        ) -> Result<bool, BackendError> {
            if table == Table::States {
                self.backend.hold();
            }
            self.inner.read(table, key, read_fn)
        }

        fn contains(&self, table: Table, key: &[u8]) -> Result<bool, BackendError> {
            self.inner.contains(table, key)
        }

        fn prefix_iterator(
            &self,
            table: Table,
            prefix: &[u8],
        ) -> Result<Box<dyn Iterator<Item = crate::api::PrefixResult> + '_>, BackendError> {
            self.inner.prefix_iterator(table, prefix)
        }

        fn first_at_or_after(
            &self,
            table: Table,
            key: &[u8],
        ) -> Result<Option<crate::api::Entry>, BackendError> {
            self.inner.first_at_or_after(table, key)
        }
    }

    /// Callers asking for the states of more distinct roots than
    /// [`MAX_COLD_STATE_READS`], none of them cached, rebuild at most that
    /// many at once: the rest are told the store is busy at once rather than
    /// queued behind the rebuilds. A slot is given back when its rebuild
    /// ends, so every root reads afterwards.
    #[test]
    fn rationed_state_reads_rebuild_a_bounded_number_of_distinct_roots_at_once() {
        const CALLERS: usize = 6;
        let backend = Arc::new(HeldStateReads::default());
        let store = Store::from_parts(
            backend.clone(),
            Arc::new(Config::lean(0, DEFAULT_MILLISECONDS_PER_SLOT)),
            Chain::Lean,
            0,
        );
        // Six blocks at one slot, each on a parent of its own.
        let roots: Vec<H256> = (1..=CALLERS as u64)
            .map(|index| {
                let state = sample_state(0, root(index), vec![]);
                let block_root = state.latest_block_header.hash_tree_root();
                insert_header(backend.as_ref(), block_root, 0, root(index));
                insert_snapshot(backend.as_ref(), block_root, &state);
                block_root
            })
            .collect();
        let busy = std::sync::atomic::AtomicUsize::new(0);

        let answers: Vec<RationedState> = std::thread::scope(|scope| {
            let _open = OpenStateReadsOnDrop(&backend);
            let callers: Vec<_> = roots
                .iter()
                .map(|root| {
                    let (store, busy) = (&store, &busy);
                    scope.spawn(move || {
                        let answer = store.get_state_rationed(root).expect("the reads succeed");
                        if matches!(answer, RationedState::Busy) {
                            busy.fetch_add(1, Ordering::SeqCst);
                        }
                        answer
                    })
                })
                .collect();
            // Every caller that was not admitted has its answer before any
            // rebuild is let through.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while busy.load(Ordering::SeqCst) < CALLERS - MAX_COLD_STATE_READS
                || backend.waiting.load(Ordering::SeqCst) < MAX_COLD_STATE_READS
            {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{} callers refused and {} rebuilds waiting, after 10 s",
                    busy.load(Ordering::SeqCst),
                    backend.waiting.load(Ordering::SeqCst)
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            backend.open();
            callers
                .into_iter()
                .map(|caller| caller.join().expect("no caller panics"))
                .collect()
        });

        let found = answers
            .iter()
            .filter(|answer| matches!(answer, RationedState::Found(_)))
            .count();
        assert_eq!(found, MAX_COLD_STATE_READS);
        assert_eq!(busy.load(Ordering::SeqCst), CALLERS - MAX_COLD_STATE_READS);
        assert_eq!(
            backend.most_waiting.load(Ordering::SeqCst),
            MAX_COLD_STATE_READS,
            "more distinct rebuilds ran at once than the bound"
        );
        for root in &roots {
            assert!(
                matches!(store.get_state_rationed(root), Ok(RationedState::Found(_))),
                "every slot was given back"
            );
        }
        assert!(matches!(
            store.get_state_rationed(&H256([0xee; 32])),
            Ok(RationedState::Absent)
        ));
    }

    /// A fresh lean state behind its own `Arc`, so two advancements' results
    /// are told apart by pointer.
    fn fresh_checkpoint_state() -> Arc<BeaconState> {
        Arc::new(BeaconState::Lean(State::from_genesis(0, vec![])))
    }

    fn lean_test_store() -> Store {
        Store::from_parts(
            Arc::new(InMemoryBackend::new()),
            Arc::new(Config::lean(0, DEFAULT_MILLISECONDS_PER_SLOT)),
            Chain::Lean,
            0,
        )
    }

    /// Callers asking for one checkpoint state while it is being advanced
    /// share one advancement: `advance` runs once, and every caller gets the
    /// same state, which is cached. The advancement is held open until every
    /// caller has asked, so they all ask while it is under way; one that
    /// asks after it ended finds the state cached, which is the same `Arc`.
    #[test]
    fn a_checkpoint_state_is_advanced_once_however_many_ask() {
        const CALLERS: usize = 8;
        let store = lean_test_store();
        let key = CacheKey::CheckpointState {
            epoch: 3,
            root: H256([7u8; 32]),
        };
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let advances = std::sync::atomic::AtomicUsize::new(0);

        let states: Vec<Arc<BeaconState>> = std::thread::scope(|scope| {
            let callers: Vec<_> = (0..CALLERS)
                .map(|_| {
                    let (store, asked, advances) = (&store, &asked, &advances);
                    scope.spawn(move || {
                        asked.fetch_add(1, Ordering::SeqCst);
                        store.advance_checkpoint_state(key, || {
                            advances.fetch_add(1, Ordering::SeqCst);
                            let deadline =
                                std::time::Instant::now() + std::time::Duration::from_secs(10);
                            while asked.load(Ordering::SeqCst) < CALLERS
                                && std::time::Instant::now() < deadline
                            {
                                std::thread::sleep(std::time::Duration::from_millis(1));
                            }
                            Some(fresh_checkpoint_state())
                        })
                    })
                })
                .collect();
            callers
                .into_iter()
                .map(|caller| {
                    caller
                        .join()
                        .expect("no caller panics")
                        .expect("every caller gets the state")
                })
                .collect()
        });

        assert_eq!(
            advances.load(Ordering::SeqCst),
            1,
            "one advancement for every caller of the key"
        );
        let cached = store.cached_state(key).expect("the state is cached");
        assert!(
            states.iter().all(|state| Arc::ptr_eq(state, &cached)),
            "every caller got the one advanced state"
        );
    }

    /// An advancement that fails, or panics, leaves nothing behind: the next
    /// caller for its key advances again, and its slot under the cap is
    /// given back, so as many advancements as the cap allows can still run.
    #[test]
    fn a_failed_or_panicking_checkpoint_advance_is_not_remembered() {
        let store = lean_test_store();
        let key = |epoch| CacheKey::CheckpointState {
            epoch,
            root: H256([9u8; 32]),
        };

        assert!(store.advance_checkpoint_state(key(1), || None).is_none());
        for epoch in 1..=MAX_CHECKPOINT_ADVANCES as u64 + 1 {
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                store.advance_checkpoint_state(key(epoch), || panic!("the advancement failed"))
            }));
            assert!(
                panicked.is_err(),
                "the panic reaches the caller that ran it"
            );
        }

        let runs = std::sync::atomic::AtomicUsize::new(0);
        let state = store.advance_checkpoint_state(key(1), || {
            runs.fetch_add(1, Ordering::SeqCst);
            Some(fresh_checkpoint_state())
        });
        assert!(state.is_some(), "a later caller advances again");
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert!(
            store.checkpoint_advances.lock().is_empty(),
            "no advancement outlives its callers"
        );
    }

    /// With [`MAX_CHECKPOINT_ADVANCES`] keys being advanced, a caller for
    /// another key gets `None` at once, without running its advancement; once
    /// they end, it advances.
    #[test]
    fn distinct_checkpoint_advances_are_capped() {
        let store = lean_test_store();
        let held = |epoch| CacheKey::CheckpointState {
            epoch,
            root: H256([3u8; 32]),
        };
        let other = CacheKey::CheckpointState {
            epoch: 99,
            root: H256([4u8; 32]),
        };
        let gate = (Mutex::new(false), std::sync::Condvar::new());
        let open = || {
            *gate.0.lock().unwrap() = true;
            gate.1.notify_all();
        };
        struct OpenOnDrop<F: Fn()>(F);
        impl<F: Fn()> Drop for OpenOnDrop<F> {
            fn drop(&mut self) {
                (self.0)();
            }
        }
        let entered = std::sync::atomic::AtomicUsize::new(0);

        std::thread::scope(|scope| {
            let _open = OpenOnDrop(open);
            for epoch in 0..MAX_CHECKPOINT_ADVANCES as u64 {
                let (store, gate, entered) = (&store, &gate, &entered);
                scope.spawn(move || {
                    store.advance_checkpoint_state(held(epoch), || {
                        entered.fetch_add(1, Ordering::SeqCst);
                        let mut open = gate.0.lock().unwrap();
                        while !*open {
                            open = gate.1.wait(open).unwrap();
                        }
                        None
                    })
                });
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while entered.load(Ordering::SeqCst) < MAX_CHECKPOINT_ADVANCES {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the held advancements did not start"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let ran = std::sync::atomic::AtomicBool::new(false);
            let refused = store.advance_checkpoint_state(other, || {
                ran.store(true, Ordering::SeqCst);
                Some(fresh_checkpoint_state())
            });
            assert!(refused.is_none(), "a key past the cap is a miss");
            assert!(!ran.load(Ordering::SeqCst), "and its advancement never ran");
        });

        assert!(
            store
                .advance_checkpoint_state(other, || Some(fresh_checkpoint_state()))
                .is_some(),
            "once the held advancements end, another key advances"
        );
    }

    /// An advancement whose leader panics while a waiter is inside keeps its
    /// entry for that waiter, which runs its own `advance`: a third caller
    /// arriving meanwhile joins it rather than advancing beside it, the key
    /// still counts under the cap (with three other keys held, a fifth is
    /// refused), and nothing is left once every caller is out.
    #[test]
    fn a_leaders_panic_keeps_the_single_flight_and_the_cap_for_its_waiters() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        let store = lean_test_store();
        let key = |epoch| CacheKey::CheckpointState {
            epoch,
            root: H256([5u8; 32]),
        };
        let contested = key(0);
        let callers_of = |key| {
            store
                .checkpoint_advances
                .lock()
                .get(&key)
                .map_or(0, |advance| advance.callers)
        };
        let wait_until = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !done() {
                assert!(std::time::Instant::now() < deadline, "{what}");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
        let released = AtomicBool::new(false);
        let held = AtomicUsize::new(0);
        let runs = AtomicUsize::new(0);
        let running = AtomicUsize::new(0);
        let most_running = AtomicUsize::new(0);
        let hold = || {
            while !released.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };

        let advance = || {
            let run = runs.fetch_add(1, Ordering::SeqCst);
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            most_running.fetch_max(now, Ordering::SeqCst);
            if run == 0 {
                // The leader: unwinds once the waiter is inside.
                wait_until("the waiter never joined", &|| callers_of(contested) == 2);
                running.fetch_sub(1, Ordering::SeqCst);
                panic!("the advancement failed");
            }
            // The waiter that took over: holds until the test lets it go.
            hold();
            running.fetch_sub(1, Ordering::SeqCst);
            Some(fresh_checkpoint_state())
        };
        // Released on every way out of the scope, a failed assertion
        // included, so a held advancement never keeps the scope waiting.
        struct ReleaseOnDrop<'a>(&'a AtomicBool);
        impl Drop for ReleaseOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(&released);
            // Three other keys, held until the end: the contested key is the
            // fourth advancement under the cap.
            for epoch in 1..MAX_CHECKPOINT_ADVANCES as u64 {
                let (store, held, hold) = (&store, &held, &hold);
                scope.spawn(move || {
                    store.advance_checkpoint_state(key(epoch), || {
                        held.fetch_add(1, Ordering::SeqCst);
                        hold();
                        Some(fresh_checkpoint_state())
                    })
                });
            }
            wait_until("the other keys did not start", &|| {
                held.load(Ordering::SeqCst) == MAX_CHECKPOINT_ADVANCES - 1
            });

            let leader = scope.spawn(|| {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    store.advance_checkpoint_state(contested, advance)
                }))
            });
            // Inside its advance, not only registered: a waiter spawned before
            // that could take the lead itself.
            wait_until("the leader never started", &|| {
                runs.load(Ordering::SeqCst) == 1
            });
            let waiter = scope.spawn(|| store.advance_checkpoint_state(contested, advance));
            assert!(
                leader.join().expect("caught").is_err(),
                "the leader's panic reaches the leader"
            );
            wait_until("the waiter never took over", &|| {
                runs.load(Ordering::SeqCst) == 2
            });
            assert_eq!(callers_of(contested), 1, "the waiter keeps the entry");

            let late = scope.spawn(|| store.advance_checkpoint_state(contested, advance));
            wait_until("the late caller never joined", &|| {
                callers_of(contested) == 2
            });
            let fifth = AtomicBool::new(false);
            let refused = store.advance_checkpoint_state(key(99), || {
                fifth.store(true, Ordering::SeqCst);
                Some(fresh_checkpoint_state())
            });
            assert!(refused.is_none(), "the cap still counts the contested key");
            assert!(!fifth.load(Ordering::SeqCst));

            released.store(true, Ordering::SeqCst);
            let from_waiter = waiter.join().unwrap().expect("the waiter advanced");
            let from_late = late.join().unwrap().expect("the late caller shared it");
            assert!(Arc::ptr_eq(&from_waiter, &from_late));
        });

        assert_eq!(
            runs.load(Ordering::SeqCst),
            2,
            "the late caller ran nothing"
        );
        assert_eq!(most_running.load(Ordering::SeqCst), 1);
        assert!(
            store.checkpoint_advances.lock().is_empty(),
            "no advancement outlives its callers"
        );
    }

    /// Released on every way out of a scope, a failed assertion included, so
    /// a held advancement never keeps the scope waiting.
    struct ReleaseOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

    impl Drop for ReleaseOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Spins until `done`, failing with `what` after ten seconds.
    fn wait_until(what: &str, done: &dyn Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "{what}");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// A shared advancement and a gossip one are the same flight: a shared
    /// caller and a gossip check both join the advancement a shared caller
    /// leads, a shared caller joins the one a gossip check leads, and
    /// `advance` runs once per key, every caller getting the one state.
    #[test]
    fn a_shared_checkpoint_advance_is_one_flight_with_gossip_and_shared_callers() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        let store = lean_test_store();
        let led_by_shared = CacheKey::CheckpointState {
            epoch: 1,
            root: H256([6u8; 32]),
        };
        let led_by_gossip = CacheKey::CheckpointState {
            epoch: 2,
            root: H256([6u8; 32]),
        };
        let callers_of = |key| {
            store
                .checkpoint_advances
                .lock()
                .get(&key)
                .map_or(0, |advance| advance.callers)
        };
        let released = AtomicBool::new(false);
        let runs = AtomicUsize::new(0);
        let leading = || {
            runs.fetch_add(1, Ordering::SeqCst);
            while !released.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Some(fresh_checkpoint_state())
        };
        let joining = || {
            runs.fetch_add(1, Ordering::SeqCst);
            Some(fresh_checkpoint_state())
        };

        let (shared_led, gossip_led) = std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(&released);
            let leader =
                scope.spawn(|| store.advance_checkpoint_state_shared(led_by_shared, leading));
            wait_until("the shared leader never started", &|| {
                runs.load(Ordering::SeqCst) == 1
            });
            let shared =
                scope.spawn(|| store.advance_checkpoint_state_shared(led_by_shared, joining));
            let gossip = scope.spawn(|| store.advance_checkpoint_state(led_by_shared, joining));
            wait_until("a caller never joined the shared leader", &|| {
                callers_of(led_by_shared) == 3
            });

            let gossip_leader =
                scope.spawn(|| store.advance_checkpoint_state(led_by_gossip, leading));
            wait_until("the gossip leader never started", &|| {
                runs.load(Ordering::SeqCst) == 2
            });
            let shared_joiner =
                scope.spawn(|| store.advance_checkpoint_state_shared(led_by_gossip, joining));
            wait_until("the shared caller never joined the gossip leader", &|| {
                callers_of(led_by_gossip) == 2
            });

            released.store(true, Ordering::SeqCst);
            let shared_led: Vec<_> = [leader, shared, gossip]
                .into_iter()
                .map(|caller| caller.join().unwrap().expect("every caller gets the state"))
                .collect();
            let gossip_led: Vec<_> = [gossip_leader, shared_joiner]
                .into_iter()
                .map(|caller| caller.join().unwrap().expect("every caller gets the state"))
                .collect();
            (shared_led, gossip_led)
        });

        assert_eq!(runs.load(Ordering::SeqCst), 2, "one advancement per key");
        for (key, states) in [(led_by_shared, shared_led), (led_by_gossip, gossip_led)] {
            let cached = store.cached_state(key).expect("the state is cached");
            assert!(
                states.iter().all(|state| Arc::ptr_eq(state, &cached)),
                "every caller got the one advanced state"
            );
        }
        assert!(
            store.checkpoint_advances.lock().is_empty(),
            "no advancement outlives its callers"
        );
    }

    /// With [`MAX_CHECKPOINT_ADVANCES`] gossip advancements under way, a
    /// gossip check for another key is refused, but a shared caller for it
    /// still advances. The advancement a shared caller starts counts under
    /// the cap while it runs: beside three gossip ones it leaves gossip no
    /// room for a fifth key.
    #[test]
    fn a_shared_checkpoint_advance_is_not_refused_when_gossip_fills_the_cap() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        let store = lean_test_store();
        let key = |epoch| CacheKey::CheckpointState {
            epoch,
            root: H256([8u8; 32]),
        };
        let other = key(99);
        let released = AtomicBool::new(false);
        let held = AtomicUsize::new(0);
        let hold = || {
            held.fetch_add(1, Ordering::SeqCst);
            while !released.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Some(fresh_checkpoint_state())
        };

        std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(&released);
            for epoch in 0..MAX_CHECKPOINT_ADVANCES as u64 {
                let (store, hold) = (&store, &hold);
                scope.spawn(move || store.advance_checkpoint_state(key(epoch), hold));
            }
            wait_until("the gossip advancements did not start", &|| {
                held.load(Ordering::SeqCst) == MAX_CHECKPOINT_ADVANCES
            });

            let gossip_ran = AtomicBool::new(false);
            let refused = store.advance_checkpoint_state(other, || {
                gossip_ran.store(true, Ordering::SeqCst);
                Some(fresh_checkpoint_state())
            });
            assert!(refused.is_none(), "gossip is refused past the cap");
            assert!(!gossip_ran.load(Ordering::SeqCst));

            let mut advancing = 0;
            let shared = store.advance_checkpoint_state_shared(other, || {
                advancing = store.checkpoint_advances.lock().len();
                Some(fresh_checkpoint_state())
            });
            assert!(shared.is_some(), "a shared caller is not refused");
            assert_eq!(
                advancing,
                MAX_CHECKPOINT_ADVANCES + 1,
                "it advanced beside every gossip advancement"
            );
        });
        assert!(store.checkpoint_advances.lock().is_empty());

        let released = AtomicBool::new(false);
        let held = AtomicUsize::new(0);
        let hold = || {
            held.fetch_add(1, Ordering::SeqCst);
            while !released.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Some(fresh_checkpoint_state())
        };
        std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(&released);
            let (store, hold) = (&store, &hold);
            scope.spawn(move || store.advance_checkpoint_state_shared(key(100), hold));
            for epoch in 101..100 + MAX_CHECKPOINT_ADVANCES as u64 {
                scope.spawn(move || store.advance_checkpoint_state(key(epoch), hold));
            }
            wait_until("the advancements did not start", &|| {
                held.load(Ordering::SeqCst) == MAX_CHECKPOINT_ADVANCES
            });
            let gossip_ran = AtomicBool::new(false);
            let refused = store.advance_checkpoint_state(key(200), || {
                gossip_ran.store(true, Ordering::SeqCst);
                Some(fresh_checkpoint_state())
            });
            assert!(
                refused.is_none(),
                "the shared advancement counts under the cap"
            );
            assert!(!gossip_ran.load(Ordering::SeqCst));
        });
        assert!(
            store.checkpoint_advances.lock().is_empty(),
            "no advancement outlives its callers"
        );
    }
}
