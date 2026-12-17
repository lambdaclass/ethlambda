use ethlambda_engine::{
    CustodyColumns, EngineClient, EngineError, PayloadStatusV1 as EnginePayloadStatus,
};
use ethlambda_network_api::{
    AggregateArrival, BlockAnnouncement, BlockArrival, BlockChainToP2PRef, BlockSource,
    DeferredFrom, FetchRequest, InitP2P, P2PToBlockChainRef, ToP2PToBlockChainRef,
};
use ethlambda_state_transition::beacon::error::Error as BeaconError;
use ethlambda_state_transition::beacon::fast_confirmation;
use ethlambda_state_transition::beacon::fork_choice;
use ethlambda_state_transition::beacon::helpers::accessors::CommitteeCacheExt;
use ethlambda_state_transition::beacon::precheck::{PrecheckError, Reference, precheck_block};
use ethlambda_state_transition::is_proposer;
use ethlambda_storage::beacon_api_index::ExecutionVerdict;
use ethlambda_storage::{ALL_TABLES, CacheKey, Chain, Store};
use ethlambda_types::{
    ShortRoot,
    aggregator::AggregatorController,
    attestation::{SignedAggregatedAttestation, SignedAttestation},
    beacon::{
        config::Config,
        constants,
        containers::{
            DataColumnSidecar, SignedAggregateAndProof, SignedBeaconBlock, electra, gloas,
        },
        preset,
        primitives::ValidatorIndex,
        signing::compute_epoch_at_slot,
    },
    block::SignedBlock,
    chain_config::ChainConfig,
    primitives::{H256, HashTreeRoot as _},
    time::unix_now_ms,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant, SystemTime};

use crate::aggregation::{
    AggregateProduced, AggregationDeadline, AggregationDone, AggregationSession,
    EARLY_AGGREGATION_WINDOW, EarlyAggregationCheck, MAX_AGGREGATION_JOBS,
    PRIOR_WORKER_JOIN_TIMEOUT, aggregation_deadline, run_aggregation_worker,
};
use crate::key_manager::ValidatorKeyPair;
use crate::sync_status::{SyncStatusTracker, SyncThresholds};
use spawned_concurrency::actor;
use spawned_concurrency::error::ActorError;
use spawned_concurrency::protocol;
use spawned_concurrency::tasks::{
    Actor, ActorRef, ActorStart, Backend, Context, Handler, send_after,
};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, error, info, trace, warn};

use crate::beacon_columns::{ColumnParking, ParkedColumn};
use crate::beacon_envelope::EnvelopeQueues;
use crate::beacon_reconstruction::{ColumnMasks, Reconstructions, column_bit, missing_from};
use crate::block_builder::ProposerConfig;
use crate::events::ChainEvents;
use crate::import_timing::{
    BlockImportReport, CascadeTelemetry, CascadeTimings, EngineAnswer, HeadTimings, ImportSummary,
    ImportTimings, SpeculationOutcome,
};
use crate::light_client::LightClientCollector;
use crate::store::StoreError;

pub use events::{
    ChainEvent, EventBus, EventReceiver, Received, SharedEvent, Topic, TopicSubscription,
    UnknownTopic,
};
pub use payload_attributes::{
    BuildAttributes, FeeRecipients, PayloadPreparation, PreparedPayloads,
};

pub mod aggregation;
mod beacon_aggregates;
mod beacon_blobs;
mod beacon_columns;
pub mod beacon_engine;
mod beacon_envelope;
mod beacon_payloads;
pub use beacon_payloads::checkpoint_hash;
mod beacon_reconstruction;
pub mod block_builder;
pub(crate) mod coverage;
mod epoch_precompute;
pub mod events;
pub(crate) mod fork_choice_tree;
mod glamsterdam;
pub mod import_timing;
pub mod key_manager;
pub mod light_client;
pub mod metrics;
pub mod payload_attributes;
pub mod reaggregate;
pub mod spec_test_runner;
pub mod store;
mod sync_status;

pub struct BlockChain {
    handle: ActorRef<BlockChainServer>,
}

/// Startup configuration for the [`BlockChain`] actor: the distinct
/// dependencies wired in once at spawn, grouped to keep the constructor's
/// signature small.
pub struct BlockChainConfig {
    /// Committee-aggregator role, toggleable at runtime via the admin API.
    pub aggregator: AggregatorController,
    /// Runtime-readable sync status: written by the actor each tick and read
    /// by the RPC `/lean/v0/node/syncing` endpoint.
    pub sync_status_controller: SyncStatusController,
    /// Number of attestation committees (= subnet count).
    pub attestation_committee_count: u64,
    /// Whether the sync-gate suppresses validator duties (vs observe-only).
    pub gate_duties: bool,
    /// Attestation subnets this node subscribes to.
    pub subscribed_subnets: HashSet<u64>,
    /// The subnet this aggregator is responsible for when scoring recursive
    /// aggregation. Aggregators on different duty subnets merge different
    /// children, which is what stops them all producing the same proof.
    pub aggregation_duty_subnet: u64,
    /// Whether the aggregator sits out candidates whose level another duty
    /// subnet owns in the slot, trading window overlap for less duplicated prover
    /// work.
    pub skip_redundant_aggregation: bool,
    /// Proposer-side block-building policy.
    pub proposer_config: ProposerConfig,
}

// The interval grid lives in `ethlambda-types` because `ethlambda-storage` also
// derives slots from the store clock and must not carry a second copy of a
// consensus-critical constant.
pub use ethlambda_types::block::MAX_ATTESTATIONS_DATA;
pub use ethlambda_types::constants::{DEFAULT_MILLISECONDS_PER_SLOT, INTERVALS_PER_SLOT};
pub use sync_status::SyncStatusController;
/// Future-slot tolerance for gossip attestations, expressed in intervals.
///
/// Bounds the clock skew the time check is willing to absorb when admitting a
/// vote whose slot has not yet started locally. One interval is a fifth of the
/// configured slot, the lean analogue of mainnet's
/// [`MAXIMUM_GOSSIP_CLOCK_DISPARITY`].
///
/// See: leanSpec PR #682.
pub const GOSSIP_DISPARITY_INTERVALS: u64 = 1;

/// How far ahead of the wall clock a beacon block may sit and still be held
/// for its slot rather than rejected.
///
/// The phase0 p2p-interface constant of the same name, which is what
/// [`GOSSIP_DISPARITY_INTERVALS`] is lean's analogue of. Mainnet clients
/// admit a block this far early and queue it to its slot; past it the block
/// is not early, it is wrong.
///
/// It is also what keeps [`BlockChainServer::defer_early_block`] from being a
/// flood target: a hold keeps the whole block in memory until its slot
/// starts, so holding anything merely "in the future" would let one peer
/// spend this node's memory on blocks for slots years away.
///
/// Wraps [`ethlambda_types::beacon::constants::MAXIMUM_GOSSIP_CLOCK_DISPARITY`]
/// as a `Duration`, rather than defining the number here: the p2p crate's own
/// data-column gossip check needs the same value, and a `Duration` is no more
/// use to it than a bare millisecond count is to anything in this module that
/// converts one to the other anyway.
pub const MAXIMUM_GOSSIP_CLOCK_DISPARITY: Duration =
    Duration::from_millis(ethlambda_types::beacon::constants::MAXIMUM_GOSSIP_CLOCK_DISPARITY);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotInterval {
    BlockPublication,
    AttestationProduction,
    Aggregation,
    SafeTargetUpdate,
    EndOfSlot,
}

impl SlotInterval {
    pub(crate) fn from_ms_since_genesis(ms_since_genesis: u64, config: &ChainConfig) -> Self {
        Self::from_intervals_since_genesis(ms_since_genesis / config.milliseconds_per_interval())
    }

    pub(crate) fn from_intervals_since_genesis(intervals_since_genesis: u64) -> Self {
        match intervals_since_genesis % INTERVALS_PER_SLOT {
            0 => Self::BlockPublication,
            1 => Self::AttestationProduction,
            2 => Self::Aggregation,
            3 => Self::SafeTargetUpdate,
            4 => Self::EndOfSlot,
            _ => unreachable!("slots only have {INTERVALS_PER_SLOT} intervals"),
        }
    }

    /// Milliseconds from genesis to the start of this interval in `slot`.
    ///
    /// Inverse of [`Self::from_ms_since_genesis`].
    pub(crate) fn to_ms_since_genesis(self, slot: u64, config: &ChainConfig) -> u64 {
        let interval = match self {
            Self::BlockPublication => 0,
            Self::AttestationProduction => 1,
            Self::Aggregation => 2,
            Self::SafeTargetUpdate => 3,
            Self::EndOfSlot => 4,
        };
        // Saturating so a caller that has not yet bounded `slot` (arrival
        // metrics see gossip slots before validation) cannot panic the actor in
        // a debug build or wrap into a small timestamp in a release one. The
        // clamped value is still meaningless: callers wanting a usable delta
        // must bound the slot themselves.
        slot.saturating_mul(config.milliseconds_per_slot)
            .saturating_add(interval * config.milliseconds_per_interval())
    }
}

/// Milliseconds until the next `cadence_ms` boundary, measured relative to
/// genesis. Before genesis, milliseconds until genesis itself.
///
/// Both tick cadences run through this: lean's is one fifth of a slot
/// ([`ms_until_next_interval`]), beacon's a whole slot
/// ([`ms_until_next_beacon_slot`]). One body, so the pre-genesis case and the
/// "a sample exactly on a boundary waits a whole cadence rather than zero"
/// property cannot hold on one grid and not the other.
fn ms_until_next_boundary(now_ms: u64, genesis_time_ms: u64, cadence_ms: u64) -> u64 {
    let Some(ms_since_genesis) = now_ms.checked_sub(genesis_time_ms) else {
        return genesis_time_ms - now_ms;
    };
    cadence_ms - (ms_since_genesis % cadence_ms)
}

/// Milliseconds until the next interval boundary: lean's tick cadence, one
/// fifth of a slot.
fn ms_until_next_interval(now_ms: u64, config: &ChainConfig) -> u64 {
    ms_until_next_boundary(
        now_ms,
        config.genesis_time_ms(),
        config.milliseconds_per_interval(),
    )
}

/// Milliseconds until the next slot boundary: beacon's tick cadence.
///
/// A beacon follower has no sub-slot duties (see [`ChainDuties::Beacon`]'s
/// documentation), so it ticks once per slot rather than once per lean
/// interval.
fn ms_until_next_beacon_slot(now_ms: u64, genesis_time_ms: u64, slot_duration_ms: u64) -> u64 {
    ms_until_next_boundary(now_ms, genesis_time_ms, slot_duration_ms)
}

impl BlockChain {
    /// Spawn the blockchain actor for the lean chain.
    ///
    /// `events` is the chain-event publication bus: the spawned actor is its
    /// sole publisher; consumers subscribe read-only receivers.
    ///
    /// Asserts `store.chain() == Chain::Lean`: pairing a lean-shaped
    /// `BlockChainConfig` (validator keys, aggregator role, proposer policy)
    /// with a beacon store would corrupt the directory the moment any duty
    /// touched it, so this is a programming error to catch here rather than
    /// a runtime condition to branch on. Use [`Self::spawn_beacon`] for a
    /// beacon store.
    pub fn spawn(
        store: Store,
        validator_keys: HashMap<u64, ValidatorKeyPair>,
        config: BlockChainConfig,
        events: EventBus,
    ) -> BlockChain {
        assert_eq!(
            store.chain(),
            Chain::Lean,
            "BlockChain::spawn requires a lean store; use BlockChain::spawn_beacon for a beacon one"
        );

        let BlockChainConfig {
            aggregator,
            sync_status_controller,
            attestation_committee_count,
            gate_duties,
            subscribed_subnets,
            aggregation_duty_subnet,
            skip_redundant_aggregation,
            proposer_config,
        } = config;

        metrics::set_is_aggregator(aggregator.is_enabled());
        metrics::set_node_sync_status(metrics::SyncStatus::Idle);
        let time_config = store.config().time_grid();
        let key_manager = key_manager::KeyManager::new(validator_keys);

        let lean = LeanDuties {
            key_manager,
            aggregator,
            current_aggregation: None,
            attestation_committee_count,
            subscribed_subnets,
            aggregation_duty_subnet,
            skip_redundant_aggregation,
            proposer_config,
            pre_merge_coverage: None,
        };

        // Warm the XMSS signing caches for the next duties before the first
        // tick, which fires right away and runs the current interval's duty.
        // The store clock doesn't work here: after an offline gap it lags
        // wall-clock by exactly the gap the first duty will be at.
        let ms_since_genesis = unix_now_ms().saturating_sub(time_config.genesis_time_ms());
        let current_slot = ms_since_genesis / time_config.milliseconds_per_slot;
        match SlotInterval::from_ms_since_genesis(ms_since_genesis, &time_config) {
            // The first tick still attests at the current slot. No proposal
            // key: the current slot's block was due at the previous slot's
            // interval 4, before we started, and the interval-1 tick warms the
            // next slot's.
            SlotInterval::BlockPublication | SlotInterval::AttestationProduction => {
                lean.key_manager.prepare_keys_for(current_slot as u32, None);
            }
            // This slot's attestations are behind us, so the next signatures
            // are the next slot's block, built at this slot's interval 4, and
            // that slot's attestations.
            SlotInterval::Aggregation
            | SlotInterval::SafeTargetUpdate
            | SlotInterval::EndOfSlot => {
                let num_validators = store.head_state().validators.len() as u64;
                let next_slot = current_slot + 1;
                let proposer = lean.our_proposer(next_slot, num_validators);
                lean.key_manager
                    .prepare_keys_for(next_slot as u32, proposer);
            }
        }

        Self::start_actor(
            store,
            SyncStatusTracker::new(gate_duties, SyncThresholds::LEAN),
            sync_status_controller,
            events,
            ChainDuties::Lean(Box::new(lean)),
            Vec::new(),
            None,
            constants::SAFE_SLOTS_TO_IMPORT_OPTIMISTICALLY,
            Default::default(),
        )
    }

    /// Spawn the blockchain actor for the beacon chain, as a follower with no
    /// validator duties.
    ///
    /// No validator keys, no key advance, no aggregator role: a beacon
    /// follower only imports blocks and runs fork choice (see
    /// [`ChainDuties::Beacon`]). Feeding it gossip and calling this from
    /// `run_node` are later slices; this constructor only builds the actor.
    ///
    /// Uses [`SyncStatusTracker::new`]`(false, ..)`: the tracker still drives the
    /// `lean_node_sync_status` metric (the name predates beacon support), but
    /// there are no duties on this arm for it to gate.
    ///
    /// Asserts `store.chain() == Chain::Beacon`, the mirror image of
    /// [`Self::spawn`]'s assertion, for the same reason: a mismatch here is a
    /// programming error, not a condition to recover from.
    ///
    /// `custody_columns` feeds the data-availability gate in `process_block`.
    /// It is computed once at startup from this node's id (see
    /// `das::custody_columns`).
    ///
    /// `engine` is the execution client to validate payloads against, `None`
    /// when `--execution-endpoint` was not given, and
    /// `safe_slots_to_import_optimistically` is
    /// `--safe-slots-to-import-optimistically`.
    ///
    /// `preparation` says which proposers the `payload_attributes` event is
    /// published for: the fee recipients the Beacon API records, shared with
    /// it, and `--always-prepare-payload`.
    pub fn spawn_beacon(
        store: Store,
        sync_status_controller: SyncStatusController,
        events: EventBus,
        custody_columns: Vec<u64>,
        engine: Option<EngineClient>,
        safe_slots_to_import_optimistically: u64,
        preparation: PayloadPreparation,
    ) -> BlockChain {
        assert_eq!(
            store.chain(),
            Chain::Beacon,
            "BlockChain::spawn_beacon requires a beacon store; use BlockChain::spawn for a lean one"
        );

        metrics::set_node_sync_status(metrics::SyncStatus::Idle);

        Self::start_actor(
            store,
            SyncStatusTracker::new(false, SyncThresholds::beacon()),
            sync_status_controller,
            events,
            ChainDuties::Beacon,
            custody_columns,
            engine,
            safe_slots_to_import_optimistically,
            payload_attributes::PayloadAttributesPublisher::new(preparation),
        )
    }

    /// Start the actor and arm its first tick: everything the two public
    /// constructors above do identically, once.
    ///
    /// The first `Tick` is armed for genesis, or immediately when genesis is
    /// already past (`unwrap_or_default` on a negative duration). That is the
    /// contract both chains' tick loops are entered through, which is why it
    /// is stated in one place rather than per chain.
    ///
    /// `custody_columns` and `engine` are both meaningless on
    /// [`ChainDuties::Lean`]: lean carries no
    /// `DataAvailability::Columns` evidence to gate on and has no execution
    /// layer, so [`BlockChain::spawn`] passes an empty vector and `None`. It
    /// passes the specification's own default for
    /// `safe_slots_to_import_optimistically`, which nothing on that arm reads,
    /// and an inert `payload_attributes` publisher.
    #[allow(clippy::too_many_arguments)]
    fn start_actor(
        mut store: Store,
        sync_status: SyncStatusTracker,
        sync_status_controller: SyncStatusController,
        events: EventBus,
        duties: ChainDuties,
        custody_columns: Vec<u64>,
        engine: Option<EngineClient>,
        safe_slots_to_import_optimistically: u64,
        payload_attributes: payload_attributes::PayloadAttributesPublisher,
    ) -> BlockChain {
        let genesis_time = store.config().genesis_time;

        // Payloads verified before a restart have no recorded verdict, since
        // the map is scratch; see `seed_resumed_payload_statuses`.
        if matches!(duties, ChainDuties::Beacon) {
            beacon_payloads::seed_resumed_payload_statuses(&mut store, engine.is_some());
        }

        // `sidecars_awaiting_parent` starts empty below, and it is the only
        // index into `Table::PendingDataColumns`. Anything a previous run
        // parked there is unreachable from here on, so it goes now rather than
        // sitting unverified and unread until the directory is deleted.
        let _ = store
            .clear_pending_data_column_sidecars()
            .inspect_err(|err| error!(%err, "Failed to clear parked data column sidecars"));

        let events = ChainEvents::new(events, &store);
        // Here rather than on the first head, so the updates a previous run
        // kept are served from the start.
        let light_client =
            (store.chain() == Chain::Beacon).then(|| LightClientCollector::resume(&store));
        let handle = BlockChainServer {
            store,
            light_client,
            p2p: None,
            own: None,
            pending_blocks: HashMap::new(),
            pending_block_parents: HashMap::new(),
            parent_waits_swept_at: 0,
            rejected_orphans: RejectedOrphans::default(),
            blocks_awaiting_columns: HashMap::new(),
            held_timings: HashMap::new(),
            cascade_telemetry: CascadeTelemetry::default(),
            sidecars_awaiting_parent: HashMap::new(),
            column_parking: ColumnParking::default(),
            envelopes: EnvelopeQueues::default(),
            beacon_aggregates: Default::default(),
            glamsterdam_banner: Default::default(),
            payload_attributes,
            custody_columns,
            blob_asks: beacon_blobs::AskBudget::default(),
            column_masks: ColumnMasks::default(),
            reconstructions: Reconstructions::default(),
            engine,
            safe_slots_to_import_optimistically,
            last_tick_instant: None,
            epoch_precompute_in_flight: None,
            key_sums_warming: Default::default(),
            sync_status,
            sync_status_controller,
            events,
            duties,
        }
        // Own thread: these handlers are long synchronous CPU that starves a shared runtime.
        .start_with_backend(Backend::Thread);
        let time_until_genesis = (SystemTime::UNIX_EPOCH + Duration::from_secs(genesis_time))
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        send_after(
            time_until_genesis,
            handle.context(),
            block_chain_protocol::Tick,
        );
        BlockChain { handle }
    }

    pub fn actor_ref(&self) -> &ActorRef<BlockChainServer> {
        &self.handle
    }
}

/// How many orphaned block roots [`RejectedOrphans`] remembers.
///
/// Eviction forgets a root, it never misjudges one: a block built on an
/// evicted root is handled as one with an unknown missing parent. Where that
/// root has a stored row (a block the finality sweep dropped), the parent
/// walk reaches the finalized ancestor and rejects the block again. Where it
/// has none (a block rejected before it was stored), a block whose own root
/// is still recorded is rejected by that root; any other is parked and the
/// root requested, and both go once the root arrives and is rejected again,
/// or once finality passes the parked block's own slot.
const MAX_REJECTED_ORPHANS: usize = 4096;

/// Roots of blocks that can never be imported because they build, directly
/// or through stored ancestors, on a block at or below the finalized slot
/// that has no post-state. Bounded by [`MAX_REJECTED_ORPHANS`], oldest
/// evicted first.
///
/// Membership is permanent truth, not a guess: a root commits to its slot and
/// its parent's root, a block at or below the finalized slot is never
/// imported, and finality does not move back, so neither such a block nor
/// anything built on it can ever gain a post-state. Only roots without a
/// post-state are ever recorded, and the parent walk asks only about roots
/// without one.
#[derive(Default)]
struct RejectedOrphans {
    roots: HashSet<H256>,
    /// The same roots in insertion order, oldest first.
    order: VecDeque<H256>,
}

impl RejectedOrphans {
    fn contains(&self, root: &H256) -> bool {
        self.roots.contains(root)
    }

    /// Record `root`, evicting the oldest root when full. A root already
    /// recorded keeps its place.
    fn insert(&mut self, root: H256) {
        if !self.roots.insert(root) {
            return;
        }
        self.order.push_back(root);
        if self.order.len() > MAX_REJECTED_ORPHANS
            && let Some(oldest) = self.order.pop_front()
        {
            self.roots.remove(&oldest);
        }
    }
}

/// GenServer that sequences all blockchain updates.
///
/// Any head or finalization updates are done by this server.
/// Right now it also handles block processing, but in the future
/// those updates might be done in parallel with only writes being
/// processed by this server.
pub struct BlockChainServer {
    store: Store,

    // P2P protocol ref (set via InitP2P message)
    p2p: Option<BlockChainToP2PRef>,
    /// The actor's own mailbox, as the p2p layer reaches it: where a
    /// reconstruction of an old block hands its columns, with no gossip on
    /// the way (see `beacon_reconstruction`). Set with [`Self::p2p`] by
    /// `InitP2P`.
    own: Option<P2PToBlockChainRef>,

    // Pending block roots waiting for their parent (block data stored in DB)
    pending_blocks: HashMap<H256, HashSet<H256>>,
    // Maps pending block_root → its cached missing ancestor. Resolved by walking the
    // chain at lookup time, since a cached ancestor may itself have become pending with
    // a deeper missing parent after the entry was created.
    pending_block_parents: HashMap<H256, H256>,
    /// The finalized slot [`Self::evict_held_blocks_at_or_below_finality`]
    /// last looked through `pending_block_parents` at, so it looks again only
    /// once finality moves: the look costs a store read per parked block, on
    /// a sweep that runs after every import, which a cascade through a deep
    /// parked chain would make quadratic. A block arriving at or below the
    /// finalized slot is discarded rather than parked; a stored ancestor the
    /// parent walk parks, whatever its slot, goes at the next move.
    parent_waits_swept_at: u64,
    /// Blocks discarded because finality passed what they build on, so a
    /// block built on one is discarded at once rather than stored, parked
    /// and walked back to the finalized ancestor again.
    rejected_orphans: RejectedOrphans,

    /// Beacon blocks admitted past the parent check (see
    /// [`Self::process_or_pend_block`]) but held from fork choice because a
    /// column this node custodies for them had not yet arrived, keyed by root
    /// with the block's own slot cached alongside so
    /// [`Self::release_block_if_columns_complete`] can re-check presence
    /// without decoding the block back out of storage first. A separate map
    /// from `pending_blocks` above: a held block already has a known parent,
    /// which is the one thing that map tracks the absence of. Always empty on
    /// lean, which carries no `DataAvailability::Columns` evidence to gate on.
    blocks_awaiting_columns: HashMap<H256, u64>,

    /// Timing timings for every block currently held, keyed by root.
    ///
    /// One map for all three hold kinds rather than a field widening each of
    /// the hold maps, because what has to survive a hold is the same thing
    /// whichever hold it is: the block's original arrival, so that its
    /// end-to-end time still starts where it really started. Entries are taken
    /// on release and removed by [`Self::discard_pending_subtree`], the funnel
    /// both eviction paths already use for `pending_blocks` and
    /// `blocks_awaiting_columns`, so a block nobody ever redelivers cannot
    /// leave one behind.
    held_timings: HashMap<H256, ImportTimings>,

    /// The running import cascade's telemetry record: reset when `on_block`
    /// opens a cascade, read once its head is recomputed.
    cascade_telemetry: CascadeTelemetry,

    /// Sidecars whose block's parent this node cannot yet transition from,
    /// keyed by that parent's root and replayed when it gains a post-state.
    ///
    /// The specification's gossip rule for a sidecar whose parent is not
    /// usable is `[IGNORE]`, and it says so with an explicit licence to come
    /// back to it: "MAY be queued for processing once the parent block is
    /// retrieved". Dropping instead is what deadlocks a follower running the
    /// availability gate, because the gate manufactures exactly this
    /// condition: a held block never reaches `on_block`, so it never writes a
    /// post-state, so every sidecar of every *child* of it fails the parent
    /// lookup. Held block and un-arrived parent are indistinguishable here and
    /// both are temporary, so both queue.
    ///
    /// Only the keys live here. The sidecar's own bytes go straight into
    /// `Table::PendingDataColumns` and are read back on replay, because a
    /// sidecar carries a cell per blob and a queue of them is the one
    /// structure on this actor whose size a peer gets to choose.
    ///
    /// Uncapped, and swept only by
    /// [`Self::evict_sidecars_awaiting_parent_at_or_below_finality`], on the
    /// same schedule held blocks are. A peer naming parents this node will
    /// never have can therefore grow it until finality reclaims the slots;
    /// see [`Self::queue_sidecar_awaiting_parent`]. Always empty on lean.
    ///
    /// Keyed by the root whose post-state the sidecar is judged against: its
    /// parent for a fulu sidecar, its own block for a gloas one, whose
    /// commitments are in that block's bid ([`awaited_root`]).
    ///
    /// A set per root, so "the same column is never parked twice" is the
    /// container's own rule rather than a scan every arrival pays for. Order
    /// is not one: a replay checks and stores each sidecar on its own, and a
    /// held block is released by its last column arriving, whichever that is.
    sidecars_awaiting_parent: HashMap<H256, HashSet<ParkedColumn>>,
    /// What bounds [`Self::sidecars_awaiting_parent`]: its running size, and
    /// which gloas roots are parked at each slot.
    column_parking: ColumnParking,

    /// Gloas execution payload envelopes held for their block or columns, and
    /// blocks held for their parent's envelope. See `beacon_envelope`.
    envelopes: EnvelopeQueues,

    /// The columns this node samples, computed once at startup from its node
    /// id (see `das::custody_columns`). Empty on lean.
    custody_columns: Vec<u64>,

    /// Admission limits on asking the execution client for a held block's
    /// blobs (see `beacon_blobs::AskBudget`).
    blob_asks: beacon_blobs::AskBudget,

    /// Which columns of each block are stored, one bit per column, shared
    /// with the reconstruction tasks (see `beacon_reconstruction`). The actor
    /// is the only writer of `Table::DataColumns`, so it keeps these current
    /// as it writes. Empty on lean.
    column_masks: ColumnMasks,

    /// The blocks a supernode reconstruction was scheduled for, and the
    /// permits bounding how many run at once (see `beacon_reconstruction`).
    reconstructions: Reconstructions,

    /// The execution client this follower validates payloads against, when one
    /// is configured. `None` is `--execution-endpoint` absent, in which case
    /// every block gets [`fork_choice::PayloadValidity::NotRequired`] and the
    /// follower behaves exactly as it did before any engine existed.
    ///
    /// Always `None` on lean, which has no execution layer.
    engine: Option<EngineClient>,

    /// `--safe-slots-to-import-optimistically`. Bounds
    /// [`fork_choice::is_optimistic_candidate_block`]'s age condition; the
    /// specification requires the value to be operator-configurable.
    safe_slots_to_import_optimistically: u64,

    /// Last tick instant for measuring interval duration.
    last_tick_instant: Option<Instant>,

    /// The epoch precompute worker running right now, if any (beacon only). At
    /// most one runs at a time; see [`epoch_precompute`].
    epoch_precompute_in_flight: Option<epoch_precompute::PrecomputeKey>,

    /// Whether a warm-only key-sum task is running: one started because the
    /// epoch's state was already cached, so no precompute worker ran to warm
    /// the sums. At most one runs at a time; see [`epoch_precompute`].
    key_sums_warming: std::sync::Arc<std::sync::atomic::AtomicBool>,

    /// Stateful sync heuristic used by `lean_node_sync_status`. Also gates
    /// validator duties while syncing, unless that gating was disabled at
    /// startup via `--disable-duty-sync-gate` (then it is metric-only). On a
    /// beacon follower ([`BlockChain::spawn_beacon`]) there are no duties to
    /// gate, so it is always constructed observe-only there.
    sync_status: SyncStatusTracker,

    /// Shared, read-only mirror of `sync_status` for readers outside the actor
    /// (the RPC `/lean/v0/node/syncing` endpoint). Written from
    /// `judge_sync_status` with the same `SyncStatus` fed to the metric.
    sync_status_controller: SyncStatusController,

    /// Chain-event publication: the bus and what decides what goes out on
    /// it. The actor is the sole publisher; consumers only subscribe to the
    /// bus inside, preserving the one-directional write flow. See
    /// [`ChainEvents`].
    events: ChainEvents,

    /// The `beacon_aggregate_and_proof` seen-sets and deferral queue. Always
    /// empty on lean, which subscribes to no such topic. See
    /// [`crate::beacon_aggregates`] for why all three live on the actor rather
    /// than in the p2p layer that first sees an aggregate.
    beacon_aggregates: crate::beacon_aggregates::AggregateGossip,

    /// Whether the Glamsterdam banner may still be logged. Beacon-only; see
    /// [`crate::glamsterdam`].
    glamsterdam_banner: crate::glamsterdam::GlamsterdamBanner,

    /// What the `payload_attributes` event is published for, and the last
    /// one published. Beacon-only, inert on lean; see
    /// [`crate::payload_attributes`].
    payload_attributes: payload_attributes::PayloadAttributesPublisher,

    /// What keeps the light client data in line with the head. `None` on
    /// lean, which has no light clients, and in a replay, which serves none.
    light_client: Option<LightClientCollector>,

    /// The lean-only or beacon-only half of this actor's state. See
    /// [`ChainDuties`].
    duties: ChainDuties,
}

/// The lean-only or beacon-only half of [`BlockChainServer`]'s state.
///
/// Every field a lean validator needs (key material, aggregator role, the
/// in-flight aggregation session, proposer policy, ...) means nothing on a
/// beacon follower: it has no validator keys, casts no votes, and builds no
/// blocks of its own. Splitting them behind this enum, rather than leaving
/// them on [`BlockChainServer`] directly and trusting every call site to
/// check the chain before touching one, turns "beacon has no validator
/// duties" into a compile-time fact instead of a convention: the field
/// simply is not there to read on that arm.
///
/// A lean-only *message handler* opens with
/// `let ChainDuties::Lean(_) = &self.duties else { return };`: dropping a
/// message that does not apply to this chain is a legitimate runtime outcome,
/// and the handler is the actor's outer boundary where that decision belongs.
///
/// Everything below that boundary reads the payload through
/// [`BlockChainServer::lean`]/[`BlockChainServer::lean_mut`], which panic
/// rather than return. Since [`BlockChain::spawn`] and
/// [`BlockChain::spawn_beacon`] each assert their store's chain tag matches
/// the duties they build, reaching one from a beacon follower is a
/// programming error, not a condition to absorb: a silent `return` in the
/// middle of a duty would leave it half-done and look exactly like a real
/// early exit.
///
/// Boxes the `Lean` payload: `LeanDuties` carries a key manager, a subnet
/// set and an aggregation session, and clippy's `large_enum_variant` flags
/// the gap against a `Beacon` arm that carries nothing at all.
enum ChainDuties {
    /// Validator duties: signing, committee aggregation, proposing. See
    /// [`LeanDuties`].
    Lean(Box<LeanDuties>),
    /// Chain-following only: import blocks, run fork choice, tick once per
    /// slot boundary. A follower holds no state of its own beyond the store:
    /// even a block that arrives before its slot waits in a timer rather than
    /// in a field here (see [`BlockChainServer::defer_early_block`]).
    Beacon,
}

/// Panics, naming the validator duty a beacon follower reached.
///
/// The same shape as `state_transition`'s `lean_boundary` helpers, and for
/// the mirror-image reason: `ChainDuties::Beacon` carries no validator state,
/// so a duty asking for it means the caller dispatched on the wrong chain.
/// `#[cold]` and `#[track_caller]` so the panic still reports the duty's own
/// file and line, the way an `unreachable!` written inline there would have.
#[cold]
#[track_caller]
fn beacon_has_no_duties() -> ! {
    unreachable!(
        "a beacon follower reached a lean validator duty; \
         BlockChain::spawn_beacon builds ChainDuties::Beacon, so the caller \
         must dispatch on the chain before this point"
    )
}

/// Validator-duty state, live only on [`ChainDuties::Lean`].
struct LeanDuties {
    key_manager: key_manager::KeyManager,

    /// Whether this node acts as a committee aggregator.
    ///
    /// Read fresh on every tick and gossip event so runtime toggles via the
    /// admin API take effect without a restart. Seeded from the CLI
    /// `--is-aggregator` flag at spawn.
    aggregator: AggregatorController,

    /// The slot's one committee-signature aggregation session (started at
    /// interval 2, or early via the 2/3 trigger). Deliberately persists after
    /// the worker finishes (that persistence is the once-per-slot latch the
    /// early trigger and the interval-2 skip both check) until the next
    /// session start replaces it.
    current_aggregation: Option<AggregationSession>,

    /// Number of attestation committees (= subnet count). Used by the
    /// attestation aggregate coverage emission and the early-aggregation
    /// threshold.
    attestation_committee_count: u64,

    /// Attestation subnets this node subscribes to (its validators' own
    /// subnets plus any aggregator-only subnets), computed once at startup and
    /// shared with the P2P swarm via [`ethlambda_p2p::attestation_subscription_subnets`].
    /// Used to scale the early-aggregation threshold.
    subscribed_subnets: HashSet<u64>,

    /// The subnet this aggregator is responsible for. Scores which children
    /// recursive aggregation merges, so aggregators on different duty subnets
    /// build different proofs.
    aggregation_duty_subnet: u64,

    /// Whether to sit out aggregation candidates whose level another duty
    /// subnet owns this slot, trading window overlap for less duplicated
    /// prover work. See [`aggregation::owns_width`] for the rotation.
    skip_redundant_aggregation: bool,

    /// Proposer-side block-building policy
    proposer_config: ProposerConfig,

    /// Pre-merge `new_payloads` snapshot for the attestation aggregate coverage
    /// report. Captured at the end-of-slot promote (interval 4), read at the
    /// next slot boundary. Owned solely by the actor and only touched from the
    /// single-threaded message loop, so no synchronization is needed.
    /// Observability-only.
    pre_merge_coverage: Option<coverage::CoverageSnapshot>,
}

impl LeanDuties {
    /// Returns the validator ID if any of our validators is the proposer for
    /// this slot.
    fn our_proposer(&self, slot: u64, num_validators: u64) -> Option<u64> {
        self.key_manager
            .validator_ids()
            .into_iter()
            .find(|&vid| is_proposer(vid, slot, num_validators))
    }
}

/// Error from importing a block, whichever chain it belongs to.
///
/// [`BlockChainServer::process_block`] runs one of two import calls
/// depending on the block's variant: lean's [`store::on_block`] returns
/// [`StoreError`], beacon's [`fork_choice::on_block`] returns
/// [`BeaconError`]. Wrapping both here, rather than picking one chain's
/// error type to stand in for both, keeps each chain's own error type
/// exactly as its own module defines it.
///
/// [`ImportError::Precheck`] is the chain actor's own: a beacon block refused
/// before it could be held for its custody columns (see
/// [`BlockChainServer::precheck_before_waiting`]).
#[derive(Debug, thiserror::Error)]
enum ImportError {
    #[error(transparent)]
    Lean(#[from] StoreError),
    #[error(transparent)]
    Beacon(#[from] BeaconError),
    #[error("refused before waiting for its custody columns: {0}")]
    Precheck(#[from] PrecheckError),
}

/// What a beacon block would wait for, if [`BlockChainServer::precheck_before_waiting`]
/// lets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wait {
    /// Its parent, which has no post-state yet.
    Parent,
    /// Its own custody columns, with the parent already imported.
    Columns,
}

impl Wait {
    fn label(self) -> &'static str {
        match self {
            Self::Parent => "parent",
            Self::Columns => "columns",
        }
    }
}

/// The incident a failed beacon head computation opens (`E-FORK-001`), and
/// the next successful one resolves.
const HEAD_INCIDENT_CODE: &str = "E-FORK-001";
const HEAD_INCIDENT_SCOPE: &str = "head";

/// What [`BlockChainServer::process_block`] did with the block it was given.
///
/// The distinction exists for [`BlockChainServer::process_or_pend_block`]:
/// only [`ImportOutcome::Imported`] means a post-state now exists under
/// `block_root`, so only it may unblock anything pending on that root.
/// `process_block` used to return a bare `Ok(())` for a held block too, which
/// made its caller call `collect_pending_children` as if the hold had
/// produced a state to build on. A child block naming a held block as parent
/// would then have its ancestor walk find the held block's row in
/// `BlockHeaders` (written by `hold_block_for_columns`'s own
/// `insert_pending_block`) and re-enqueue it into the very cascade the child
/// arrived on; reprocessing re-held it, which called
/// `collect_pending_children` again, which re-enqueued the same child again —
/// forever, inside `run_import_cascade`'s synchronous loop, with no yield
/// point and a duplicate column fetch to peers on every turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportOutcome {
    /// A post-state now exists under the block's root, whether this call
    /// wrote it or it already had one. Safe to unblock anything pending on
    /// this root.
    Imported,
    /// The block left the cascade without a post-state under its root, so
    /// nothing pending on that root may be unblocked.
    ///
    /// Two reasons reach this, and they differ in what happens next:
    ///
    /// - A fulu block whose custody columns have not all arrived. The block is
    ///   persisted and readable back by root, and
    ///   [`BlockChainServer::release_block_if_columns_complete`] eventually
    ///   re-imports it and reaches `collect_pending_children` for real.
    /// - No verdict from the execution client, or a `NOT_VALIDATED` verdict on
    ///   a block that is not an optimistic candidate. Nothing is recorded and
    ///   the block is simply dropped: unlike a column hold, no timer re-drives
    ///   it, which is what the terminal retry policy on the engine ladder
    ///   means. See `EngineClient::call`'s own documentation. The next arrival
    ///   whose missing ancestor is this block does: `process_or_pend_block`'s
    ///   DB walk re-queues it if it was ever pended, and otherwise asks the
    ///   network for it.
    ///
    /// The name reads as "held for columns" for historical reasons; it is the
    /// general "produced no post-state" outcome.
    Held,
}

/// Why a beacon import has no verdict on its block's payload. Either way the
/// block is held, but only the first is the execution client's doing, so the
/// two are logged and counted apart.
enum NoVerdict {
    /// No answer after the client's whole retry ladder, or a JSON-RPC error
    /// answer. Counted in `lean_engine_no_verdict_total`.
    Engine(EngineError),
    /// The task that sent the request panicked or was cancelled. A fault in
    /// this node, not in the execution client, so it is logged as an error
    /// and not counted as the execution client's no-verdict.
    Task(tokio::task::JoinError),
}

/// Whether a block at `block_slot` still falls inside the window this node may
/// insist on data availability for.
///
/// The boundary is the specification's own
/// `max(current_epoch - MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS,
/// FULU_FORK_EPOCH)`: the epoch range peers "MUST support serving requests of
/// data columns on". The window is the network's own config value, the one
/// [`data_column_retention_cutoff`] prunes by, so this node never insists on
/// a column it would itself have pruned. Below it a peer "MAY respond with
/// error code `3: ResourceUnavailable` or not include the data column sidecar
/// in the response", so a block there can be unavailable through no fault of
/// anyone, and holding it would stall the chain against data the network is
/// entitled to have dropped. Above it, refusing to import without the columns
/// is the point.
///
/// Pre-fulu blocks are never gated: the column matrix does not exist for them,
/// and their own blob shape has no pipeline here (see [`data_availability_for`]).
fn da_check_required_for_slot(block_slot: u64, current_slot: u64, config: &Config) -> bool {
    let block_epoch = block_slot / preset::slots_per_epoch();
    let current_epoch = current_slot / preset::slots_per_epoch();
    let boundary = current_epoch
        .saturating_sub(config.min_epochs_for_data_column_sidecars_requests)
        .max(config.fulu_fork_epoch);
    block_epoch >= boundary
}

/// The slot below which this node drops its data column sidecars, at
/// `current_slot`: the first slot of the oldest epoch peers may still ask for
/// (`current_epoch - MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS`, from the
/// network's config, 4096 epochs on mainnet), and never past
/// `finalized_slot`.
///
/// The window is the same one [`da_check_required_for_slot`] stops insisting
/// on columns at, so this node drops exactly what the network is entitled to
/// have dropped. The finalized slot bounds it because a column of an
/// unfinalized block can still be needed to import it or a branch built on
/// it, whatever the clock says; the cutoff itself is kept, since the prune
/// spares the slot it is given. Before the window has passed (an epoch count
/// below the window's), the cutoff is zero and nothing is pruned.
fn data_column_retention_cutoff(current_slot: u64, finalized_slot: u64, config: &Config) -> u64 {
    let current_epoch = current_slot / preset::slots_per_epoch();
    current_epoch
        .saturating_sub(config.min_epochs_for_data_column_sidecars_requests)
        .saturating_mul(preset::slots_per_epoch())
        .min(finalized_slot)
}

/// The availability evidence for `block`, or `None` if a column this node
/// custodies has not arrived yet.
///
/// `None` is not "unavailable": it means the question cannot be answered yet,
/// which is why the caller holds the block rather than rejecting it. A partial
/// set must never be passed on as evidence, because
/// `is_data_available_columns` is vacuously true over an empty list and would
/// import a block whose data nobody has.
///
/// Only fulu blocks reach the column shape. A deneb or electra block carrying
/// blobs would need the blob-and-proof shape, which this node has no source
/// for, so it is admitted with a log rather than held forever against a
/// pipeline that does not exist.
///
/// A fulu block whose custody columns are all present gets
/// [`fork_choice::DataAvailability::ColumnsVerified`]: the sidecars are not
/// read or decoded, because the table only ever holds ones already checked in
/// full (structure, inclusion proof, KZG), and the spec's per-sidecar check
/// would repeat that work on the import thread. The p2p layer checks every
/// sidecar it receives; this node's own proposal's are checked by the Beacon
/// API before it publishes them (`data_columns::verified_sidecars`). Debug
/// builds keep a safety net on the write side instead, in
/// `on_checked_data_columns`. Nothing in the column's type carries the proof
/// that it was checked, so the write gate (only checked sidecars reach the
/// table) is the invariant this rests on.
///
/// `stored_columns` answers which columns of a block are stored, as a mask
/// (the actor's [`ColumnMasks`]); it is asked only for a fulu block with
/// commitments.
fn data_availability_for(
    block: &SignedBeaconBlock,
    custody_columns: &[u64],
    stored_columns: impl FnOnce(u64, &H256) -> u128,
) -> Option<fork_choice::DataAvailability> {
    match block {
        SignedBeaconBlock::Deneb(inner) => {
            if !inner.message.body.blob_kzg_commitments.is_empty() {
                warn_no_blob_pipeline(block);
            }
            Some(fork_choice::DataAvailability::NotRequired)
        }
        SignedBeaconBlock::Electra(inner) => {
            if !inner.message.body.blob_kzg_commitments.is_empty() {
                warn_no_blob_pipeline(block);
            }
            Some(fork_choice::DataAvailability::NotRequired)
        }
        SignedBeaconBlock::Fulu(inner) => {
            if inner.message.body.blob_kzg_commitments.is_empty() {
                return Some(fork_choice::DataAvailability::NotRequired);
            }

            // An empty custody set means there is nothing outstanding, not
            // that the question is unanswerable: `custody_columns_present`
            // below is vacuously true and the resulting evidence is
            // vacuously available, which is the right answer for a caller
            // that supplied every block itself. Only the replay harness
            // (`BlockChainServer::for_replay`) is in that position. A node
            // cannot be: `run_node` asserts a non-empty set before spawning,
            // `MainnetOptions::custody_group_count` floors at
            // `CUSTODY_REQUIREMENT`, and `das::custody_columns` never returns
            // an empty set.
            let slot = block.slot();
            let block_root = block.message_hash_tree_root();

            // Presence first, over the full set: a column this node has not
            // yet stored must not be waved through, since evidence built from
            // a partial set would read as complete to the caller.
            let stored = stored_columns(slot, &block_root);
            if !beacon_reconstruction::has_every_column(stored, custody_columns) {
                return None;
            }

            // Present means verified: `DataColumns` takes only sidecars the
            // p2p layer's column checks accepted, or this node's own
            // proposal's, which the Beacon API verified before publishing them
            // (see `on_checked_data_columns`), keyed by the root of the header
            // they were checked against. So the sidecars are neither read back
            // nor verified again here; the KZG batch they would cost is the
            // one each already paid on arrival.
            Some(fork_choice::DataAvailability::ColumnsVerified)
        }
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_) => Some(fork_choice::DataAvailability::NotRequired),
        // ePBS (EIP-7732) moves the availability question onto the payload
        // envelope: the commitments are in the block's bid, and the columns
        // they commit to gate the envelope that reveals the payload, not the
        // block's own import (see `beacon_envelope`). So a gloas block has
        // nothing to wait for here, and `on_block` reads no availability
        // evidence for it.
        SignedBeaconBlock::Gloas(_) => Some(fork_choice::DataAvailability::NotRequired),
        // `process_block` dispatches a lean block to `store::on_block` before
        // this function is ever reached, so this arm is never observed for
        // one; named on its own rather than folded into the group above so
        // this value is not read as a claim about lean blocks' own
        // availability.
        SignedBeaconBlock::Lean(_) => Some(fork_choice::DataAvailability::NotRequired),
    }
}

/// Warns that `block` is being admitted with no availability check: this node
/// has no blob-and-proof pipeline to source `DataAvailability::Blobs`
/// evidence from for a deneb or electra block, and holding such a block
/// forever against a source that will never fill in would be worse than
/// admitting it unchecked.
///
/// Logged on every occurrence, with the fork and the block root, rather than
/// on the first one only: the held side of this gate is fully observable
/// (`lean_blocks_held_for_columns` plus `hold_block_for_columns`'s own log
/// line), and this is the admitted-without-checking side of the same gate, so
/// an operator needs to be able to tell how often it fires and for which block
/// just as much.
fn warn_no_blob_pipeline(block: &SignedBeaconBlock) {
    let fork = block.fork_name().as_str();
    let block_root = block.message_hash_tree_root();
    warn!(
        fork,
        block_root = %ShortRoot(&block_root.0),
        "Admitting a block carrying blobs with no availability check: this node \
         has no blob-and-proof pipeline"
    );
}

impl BlockChainServer {
    /// One tick, then the sync gate judged if the tick did not judge it.
    ///
    /// A lean tick judges the gate itself, and a beacon tick judges it in the
    /// head recompute at its end. Judging again every time would decode the
    /// beacon head block a second time, so this judges only when the tick
    /// returned before doing so, or when a lean tick moved the head after
    /// judging (its duties can). That keeps a return added to the tick later
    /// from leaving the gate unjudged. A judgment by a block arrival earlier
    /// in the slot counts too: arrivals judge after any head move, so a tick
    /// that returned early has nothing newer to judge.
    async fn on_tick(&mut self, timestamp_ms: u64, ctx: &Context<Self>) {
        let slot = self.run_tick(timestamp_ms, ctx).await;
        // A lean tick judges before its duties, which can move the head (a
        // proposal, attestations accepted): judged again when they did, so
        // the published head slot follows it. The lean head is a header read.
        let lean_head_moved = self.store.chain() == Chain::Lean
            && self.store.judged_head_slot() != Some(self.store.head_slot());
        if self.sync_status.judged_through() < slot || lean_head_moved {
            self.update_sync_status(slot);
        }
    }

    /// One tick at `timestamp_ms`; returns its wall-clock slot.
    async fn run_tick(&mut self, timestamp_ms: u64, ctx: &Context<Self>) -> u64 {
        let time_config = self.store.config().time_grid();

        // Calculate current slot and interval from milliseconds
        let time_since_genesis_ms = timestamp_ms.saturating_sub(time_config.genesis_time_ms());
        let slot = time_since_genesis_ms / time_config.milliseconds_per_slot;
        let interval = SlotInterval::from_ms_since_genesis(time_since_genesis_ms, &time_config);

        // Idempotency guard
        //
        // `slot`/`interval` come from the wall clock, but the tick cadence is driven
        // by the monotonic clock (`tokio::sleep`). The wall clock can drift behind it
        // inside VMs, so a tick scheduled for the next interval boundary can fire
        // while the wall clock still reads the previous interval.
        //
        // The store clock is one Unix millisecond row on either chain, but the
        // grids differ: lean counts intervals since genesis, beacon Unix
        // seconds. This tick's own position and the store's own reading are
        // both derived in whichever unit that chain keeps, so the comparison
        // below has one unit per arm rather than one across both.
        let (tick_time, store_time) = match self.store.chain() {
            Chain::Lean => (
                time_since_genesis_ms / time_config.milliseconds_per_interval(),
                self.store.intervals_since_genesis(),
            ),
            Chain::Beacon => (
                timestamp_ms / 1000,
                self.store.time_ms().expect("store time exists") / 1_000,
            ),
        };

        if store_time > 0 && tick_time <= store_time {
            debug!(
                %slot,
                ?interval,
                tick_time,
                store_time,
                "Skipping already-processed tick"
            );
            return slot;
        }

        // Fail fast: a state with zero validators is invalid and would cause
        // panics in proposer selection and attestation processing. Lean-only:
        // `head_state` peels a lean `State` and panics on a beacon store, which
        // has no validator set of its own to check. Read once per tick, since
        // `head_state` clones the whole state. Zero on a beacon follower, where
        // nothing reads it: `get_our_proposer` answers `None` there first.
        let num_validators = match self.store.chain() {
            Chain::Lean => self.store.head_state().validators.len() as u64,
            Chain::Beacon => 0,
        };
        if self.store.chain() == Chain::Lean && num_validators == 0 {
            error!("Head state has no validators, skipping tick");
            return slot;
        }

        // Update current slot metric
        metrics::update_current_slot(slot);
        // Beacon judges the gate in the head recompute this tick ends in (see
        // `update_head_from_fork_choice`), off the head it has just read;
        // judging here too would only be overwritten moments later. `on_tick`
        // judges after this if nothing did.
        if self.store.chain() == Chain::Lean {
            self.update_sync_status(slot);
        }

        // Snapshot the aggregator flag once per tick so all read sites within
        // the tick see a consistent value even if the admin API toggles it
        // mid-tick. Mirror it to the gauge from the actor side so
        // `lean_is_aggregator` reflects the value the actor is acting on.
        // Always false on a beacon follower, which holds no such role.
        let is_aggregator = self.is_aggregator();
        metrics::set_is_aggregator(is_aggregator);

        // ==== interval 4 (pre-tick) ====

        // Snapshot the pre-merge `new_payloads` set at the end-of-slot promote
        // (interval 4), so the post-block report for this round sees its
        // "timely" cohort just before it is promoted out of `new_payloads`.
        //
        // Only interval 4 — not the proposer's interval-0 promote. By interval 0
        // the round's votes have already been promoted at the previous slot's
        // interval 4; `new_payloads` then holds only stragglers, and snapshotting
        // them here would overwrite the good interval-4 snapshot the report still
        // needs (those stragglers surface in the `late` section instead). Skip
        // empty snapshots so a missed round keeps the last set we saw. Pure
        // observability.
        if interval == SlotInterval::EndOfSlot
            && let Some(snapshot) = coverage::snapshot_new_payloads(&self.store)
            && let ChainDuties::Lean(lean) = &mut self.duties
        {
            lean.pre_merge_coverage = Some(snapshot);
        }

        // Whether one of our validators proposes this slot. Drives the store's
        // interval-0 attestation acceptance. `get_our_proposer` answers `None`
        // on a beacon follower, which carries no validator keys.
        let is_proposer = (interval == SlotInterval::BlockPublication && slot > 0)
            .then(|| self.get_our_proposer(slot, num_validators))
            .flatten()
            .is_some();

        // Tick the store first - this accepts attestations at interval 0 if we have a proposal.
        //
        // Which call that is depends on the chain. Lean's `store::on_tick`
        // carries its own fork-choice work; beacon's clock advance does not, so
        // the head recompute follows it here. It is still needed for a slot in
        // which nothing arrived, the block path having one of its own (see
        // [`Self::recompute_beacon_head`], which both share).
        //
        // Both chains then diff the events' view, so attestation-driven head
        // or finalization moves surface as chain events: lean right after its
        // store call, beacon at the end of its head recompute.
        match self.store.chain() {
            Chain::Lean => {
                store::on_tick(&mut self.store, timestamp_ms, is_proposer);
                // `slot` above is already derived from `timestamp_ms` (the
                // wall clock at tick time), so it doubles as the wall-clock
                // slot for the gate.
                self.events.publish_lean_changes(&self.store, slot);
            }
            Chain::Beacon => {
                let config = self.store.config();
                // Loops `on_tick_per_slot` over every boundary crossed since the
                // last call, so a tick delayed by a long import still resets
                // proposer boost and pulls up unrealized checkpoints for each
                // slot it skipped, not just the latest one.
                fork_choice::on_tick_ms(&mut self.store, timestamp_ms, &config);
                // Between the clock and the head: an aggregate for the slot
                // that just ended becomes applicable exactly now, and its
                // votes have to be in fork choice before the head this tick
                // reports is chosen.
                self.drain_deferred_aggregates();
                // The Fast Confirmation Rule runs inside this recompute, once
                // per slot: after the clock advance and the deferred
                // aggregates (so past slots' attestations are applied) and
                // after the head, but before `forkchoiceUpdated`, whose safe
                // block it decides.
                self.recompute_beacon_head_with(true).await;
                // Gossip reads states from the cache only, and drops a block
                // whose parent's post-state is not there unless the head's is,
                // to check its signature against. Without this, a head state
                // pushed out of the cache while nothing imports (by Beacon
                // API state reads, say) would stay out: every gossip block
                // built on that head is dropped, so none imports to cache a
                // newer one.
                self.store
                    .cache_head_state()
                    .inspect_err(|err| warn!(%err, "Could not cache the head state"))
                    .ok();
            }
        }

        // The other of the two places (with a genuine `process_block` import)
        // beacon finality can move; see the method's own documentation for
        // why nothing else evicts a held block nobody redelivers.
        self.evict_held_blocks_at_or_below_finality();
        self.evict_sidecars_awaiting_parent_at_or_below_finality();
        self.evict_envelope_queues_at_or_below_finality();
        self.redrive_held_blocks().await;
        self.redrive_envelopes_awaiting_columns();
        self.redrive_envelopes_awaiting_engine();
        self.redrive_missing_envelopes();
        self.settle_envelopes().await;
        self.report_pending_blocks();

        // Beacon only (both calls are no-ops on lean): a last slot arms its
        // three-quarter precompute check, and a redrive above may have made a
        // last-slot block the head without passing through the block handler.
        self.arm_epoch_precompute_check(slot, ctx);
        self.maybe_start_epoch_precompute(epoch_precompute::Trigger::Head, ctx);
        // Beacon only: the next slot's `payload_attributes`, at this slot's
        // lookahead point, and now if a catch-up tick lands past it.
        self.arm_payload_attributes_check(slot, ctx);
        self.maybe_prepare_payload_attributes(ctx);

        // Per-interval duties for this tick. Lean-only, so this is where a
        // beacon follower's tick ends: it has no validator duties (see
        // [`ChainDuties::Beacon`]), and everything a tick owes it happened
        // above.
        self.run_interval_duties(interval, slot, num_validators, is_aggregator, ctx)
            .await;

        // Update safe target slot metric (updated by store.on_tick at interval 3).
        // Lean-only: a beacon store keeps no safe target.
        if self.store.chain() == Chain::Lean {
            metrics::update_safe_target_slot(self.store.safe_target_slot());
        }

        // Head may change when attestations are promoted at intervals 0/4.
        // Beacon moves the justified and finalized pair without importing
        // anything, when the clock advance above crosses an epoch boundary and
        // pulls up unrealized checkpoints.
        self.refresh_chain_metrics();
        slot
    }

    /// Push the head, justified and finalized slots to their gauges.
    ///
    /// The two places a tick or an import can move any of the three
    /// ([`Self::on_tick`] and [`Self::process_block`]) refresh all three, so
    /// they read the chain the same way: head through [`Self::head_slot`],
    /// which is the only spelling of that dispatch.
    fn refresh_chain_metrics(&self) {
        metrics::update_head_slot(self.head_slot());
        let latest_justified_slot = self
            .store
            .latest_justified()
            .expect("Error: Latest justified checkpoint does not exist")
            .slot;
        metrics::update_latest_justified_slot(latest_justified_slot);
        let latest_finalized_slot = self
            .store
            .latest_finalized()
            .expect("Error: Latest finalized checkpoint does not exist")
            .slot;
        metrics::update_latest_finalized_slot(latest_finalized_slot);
    }

    /// Run this tick's validator duties, the interval grid `on_tick` sits on.
    ///
    /// Lean-only, and it says so itself rather than making the caller ask:
    /// [`ChainDuties::Beacon`] carries no validator state for any of these to
    /// read, and a beacon follower ticks once per slot, which lands it on
    /// [`SlotInterval::BlockPublication`] where there is nothing to do anyway.
    ///
    /// `is_aggregator` is passed in rather than read here so every duty in the
    /// tick acts on the one value the tick started with, even if the admin API
    /// toggles the role underneath it. `num_validators` is the head state's,
    /// read once by `on_tick` since `head_state` clones the whole state.
    async fn run_interval_duties(
        &mut self,
        interval: SlotInterval,
        slot: u64,
        num_validators: u64,
        is_aggregator: bool,
        ctx: &Context<Self>,
    ) {
        if !matches!(self.duties, ChainDuties::Lean(_)) {
            return;
        }
        let time_config = self.store.config().time_grid();

        // Per-interval duties for this tick. Intervals 0 (block publish) and 3
        // (safe-target update) are driven inside `store::on_tick` above, so they
        // carry only a note below.
        match interval {
            // ==== interval 0 ====
            //
            // No actor work at interval 0. The block is published here
            // conceptually (at the slot boundary), but the build+publish code
            // path runs at interval 4 of the previous slot — where it also
            // advances the store to this slot's interval 0 before building (see
            // `propose_block`). The real interval-0 tick is then skipped by the
            // idempotency guard above, since the store clock is already here.
            SlotInterval::BlockPublication => {}

            // ==== interval 1 ====
            //
            // Produce attestations at interval 1 (all validators including
            // proposer). Reuse the same snapshot so self-delivery decisions
            // match the rest of the tick.
            SlotInterval::AttestationProduction => {
                // Emit the post-block coverage report for the previous slot.
                // Fired at interval 1 (not 0) so the block carrying `slot - 1`'s
                // votes — proposed at interval 0 of this slot — has typically
                // been received and processed, letting the `block` section see
                // the same round.
                if slot > 0 {
                    coverage::emit_post_block_coverage(
                        &self.store,
                        self.lean().pre_merge_coverage.as_ref(),
                        self.lean().attestation_committee_count,
                        slot - 1,
                    );
                }
                if self.sync_status.duties_allowed() {
                    self.produce_attestations(slot, is_aggregator);
                } else if !self.lean().key_manager.validator_ids().is_empty() {
                    info!(%slot, "Skipping attestations while syncing");
                }

                // Schedule the early-aggregation window check. This tick is
                // one interval before T2, so the timer fires right as the
                // window opens at T2 - EARLY_AGGREGATION_WINDOW.
                if is_aggregator {
                    send_after(
                        Duration::from_millis(time_config.milliseconds_per_interval())
                            - EARLY_AGGREGATION_WINDOW,
                        ctx.clone(),
                        EarlyAggregationCheck,
                    );
                }

                // Warm the XMSS signing caches for the next slot so the signing
                // paths don't have to, now that this slot's attestations are
                // signed: a key caches one bottom subtree, so warming any earlier
                // evicts the subtree this slot's attestation signs with whenever
                // the two slots straddle a subtree boundary. This lands before
                // interval 4 signs the next slot's block. A skipped interval-1
                // tick costs only latency, since `sign` rebuilds the subtree
                // itself on a miss. Runs off the actor so a subtree boundary
                // doesn't stall the tick.
                let next_slot = slot + 1;
                let proposer = self.get_our_proposer(next_slot, num_validators);
                self.lean_mut()
                    .key_manager
                    .prepare_keys_in_background(next_slot as u32, proposer);
            }

            // ==== interval 2 ====
            SlotInterval::Aggregation => {
                if is_aggregator {
                    // The early trigger may have already started this slot's
                    // session (running or finished) — it IS the slot's session,
                    // so don't start a second one.
                    let already_started = self
                        .lean()
                        .current_aggregation
                        .as_ref()
                        .is_some_and(|session| session.session_id == slot);
                    if !already_started {
                        self.start_aggregation_session(slot, ctx).await;
                    }
                } else {
                    metrics::inc_aggregator_skipped_not_aggregator();
                }
            }

            // ==== interval 3 ====
            //
            // Safe-target update is handled inside `store::on_tick`.
            SlotInterval::SafeTargetUpdate => {}

            // ==== interval 4 ====
            //
            // Build and publish the NEXT slot's block here, one interval early,
            // so the heavy leanVM work happens during this otherwise-idle
            // interval. `propose_block` blocks the actor for the build and aligns
            // publication to the slot boundary. Doing the whole proposal here —
            // rather than stashing it for the interval-0 tick — keeps it robust:
            // `on_tick` skips the interval-0 tick whenever this build overruns
            // its interval.
            SlotInterval::EndOfSlot => {
                let next_slot = slot + 1;
                let next_proposer = self
                    .get_our_proposer(next_slot, num_validators)
                    .filter(|_| self.sync_status.duties_allowed());

                if let Some(validator_id) = next_proposer {
                    self.propose_block(next_slot, validator_id).await;
                }
            }
        }
    }

    /// This chain's head slot: [`Self::known_head_slot`], zero on a beacon
    /// store with no head recorded yet.
    fn head_slot(&self) -> u64 {
        self.known_head_slot().unwrap_or(0)
    }

    /// This chain's head slot: `Store::head_slot` on lean,
    /// `Store::beacon_head` on beacon, which decode different tables. `None`
    /// on a beacon store with no head recorded yet.
    fn known_head_slot(&self) -> Option<u64> {
        match self.store.chain() {
            Chain::Lean => Some(self.store.head_slot()),
            Chain::Beacon => self.store.beacon_head().map(|(slot, _)| slot),
        }
    }

    /// Whether this node acts as a committee aggregator, read fresh so a
    /// runtime toggle takes effect without a restart. Always false on a beacon
    /// follower: the role is a lean validator duty.
    fn is_aggregator(&self) -> bool {
        matches!(&self.duties, ChainDuties::Lean(lean) if lean.aggregator.is_enabled())
    }

    /// This node's validator-duty state, for a caller that has already
    /// established it is running the lean chain.
    ///
    /// Panics on a beacon follower, through the same reasoning as
    /// `state_transition`'s `lean_boundary` pair: the two spawn constructors
    /// assert the store's chain tag against the duties they build, so a
    /// beacon follower reaching a validator duty is a dispatch bug above this
    /// method. `#[track_caller]` so the panic names the duty that asked
    /// rather than this accessor. A lean-only *message* is dropped at its
    /// handler instead, which is the boundary where that is a real outcome;
    /// see [`ChainDuties`].
    #[track_caller]
    fn lean(&self) -> &LeanDuties {
        match &self.duties {
            ChainDuties::Lean(lean) => lean,
            ChainDuties::Beacon => beacon_has_no_duties(),
        }
    }

    /// [`Self::lean`] for a duty that mutates its own state (the key manager,
    /// the aggregation session). Same panic, same reason.
    #[track_caller]
    fn lean_mut(&mut self) -> &mut LeanDuties {
        match &mut self.duties {
            ChainDuties::Lean(lean) => lean,
            ChainDuties::Beacon => beacon_has_no_duties(),
        }
    }

    /// Kick off a committee-signature aggregation session:
    /// 1. If a prior session is still running (pathological), warn and join it.
    /// 2. Snapshot the aggregation inputs from the store, capped at a single job
    ///    when we propose next slot.
    /// 3. Spawn a `spawn_blocking` worker that streams results back as messages.
    /// 4. Schedule the `AggregationDeadline` self-message at one interval out.
    ///
    /// Both entry points land here — the interval-2 tick and the early
    /// 2/3-threshold trigger — so the proposer cap applies to whichever one
    /// starts the slot's session. Lean-only.
    async fn start_aggregation_session(&mut self, slot: u64, ctx: &Context<Self>) {
        if let Some(prior) = self.lean_mut().current_aggregation.take() {
            prior.cancel.cancel();
            if !prior.worker.is_finished() {
                warn!(
                    prior_session_id = prior.session_id,
                    new_session_id = slot,
                    "Prior aggregation worker still running at next session start; joining before proceeding"
                );
            }
            match tokio::time::timeout(PRIOR_WORKER_JOIN_TIMEOUT, prior.worker).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => warn!(?err, "Prior aggregation worker task ended abnormally"),
                Err(_) => warn!(
                    timeout_secs = PRIOR_WORKER_JOIN_TIMEOUT.as_secs(),
                    "Timed out joining prior aggregation worker"
                ),
            }
        }

        let attestation_committee_count = self.lean().attestation_committee_count;
        coverage::emit_agg_start_new_coverage(&self.store, attestation_committee_count);

        // Limit ourselves to a single round of aggregation if we propose next round.
        // This buys us time to build the block before the next slot's interval-0 tick.
        let num_validators = self.store.head_state().validators.len() as u64;
        let next_proposer = self
            .get_our_proposer(slot + 1, num_validators)
            .filter(|_| self.sync_status.duties_allowed());
        let max_jobs = if next_proposer.is_some() {
            1
        } else {
            MAX_AGGREGATION_JOBS
        };

        let lean = self.lean();
        let window_config = aggregation::AggregationWindowConfig {
            duty_subnet: lean.aggregation_duty_subnet,
            committee_count: attestation_committee_count,
            skip_redundant: lean.skip_redundant_aggregation,
        };
        let Some(snapshot) =
            aggregation::snapshot_aggregation_inputs(&self.store, slot, max_jobs, window_config)
        else {
            // No current-slot gossip sigs — nothing to aggregate this slot.
            return;
        };

        let session_id = slot;
        let time_config = self.store.config().time_grid();
        let t2_ms = time_config.genesis_time_ms()
            + SlotInterval::Aggregation.to_ms_since_genesis(slot, &time_config);
        // Interval-2 boundary as a wall-clock instant; the worker holds each
        // produced aggregate until this before sending it back, so nothing
        // reaches gossip early.
        let publish_at = SystemTime::UNIX_EPOCH + Duration::from_millis(t2_ms);
        let now_ms = unix_now_ms();
        let early = now_ms < t2_ms;
        if early {
            let lead = Duration::from_millis(t2_ms - now_ms);
            metrics::inc_aggregation_early_starts();
            metrics::observe_aggregation_early_start_lead(lead);
            info!(
                %slot,
                lead_ms = lead.as_millis() as u64,
                "Starting aggregation session early"
            );
        }

        // Independent token per session. Shutdown propagates via our
        // #[stopped] hook which cancels any current session; the deadline
        // timer cancels this specific session at +`aggregation_deadline`.
        let cancel = CancellationToken::new();
        let actor_ref = ctx.actor_ref();

        let worker_cancel = cancel.clone();
        let worker_actor = actor_ref.clone();
        let worker = tokio::task::spawn_blocking(move || {
            run_aggregation_worker(
                snapshot,
                worker_actor,
                worker_cancel,
                session_id,
                publish_at,
            );
        });

        let _deadline_timer = send_after(
            aggregation_deadline(time_config.milliseconds_per_interval()),
            ctx.clone(),
            AggregationDeadline { session_id },
        );

        self.lean_mut().current_aggregation = Some(AggregationSession {
            session_id,
            early,
            cancel,
            worker,
        });
    }

    /// Early-aggregation trigger: start the slot's session ahead of the
    /// interval-2 tick when, inside the window `[T2 - EARLY_AGGREGATION_WINDOW, T2)`,
    /// a single attestation-data group already holds 2/3 of the signatures
    /// expected from this node's aggregation subnets. Called after every
    /// stored current-slot gossip signature and once at the window opening via
    /// [`EarlyAggregationCheck`]. Fires at most once per slot: the started
    /// session stays in `current_aggregation` (running or finished) until the
    /// next session replaces it. The latch has one hole: if the snapshot
    /// yields no jobs (possible only when no signer's pubkey resolves, i.e. a
    /// corrupted validator registry), no session is installed and the check
    /// retries on later inserts — each retry is a no-op session attempt.
    /// Lean-only.
    async fn maybe_start_early_aggregation(&mut self, ctx: &Context<Self>) {
        let lean = self.lean();
        if !lean.aggregator.is_enabled() {
            return;
        }
        // Only fire inside the early-aggregation window
        // `[T2 - EARLY_AGGREGATION_WINDOW, T2)`, where T2 is the current
        // slot's interval-2 boundary; the slot is derived from the wall clock.
        let time_config = self.store.config().time_grid();
        let Some(ms_since_genesis) = unix_now_ms().checked_sub(time_config.genesis_time_ms())
        else {
            return;
        };
        let ms_per_interval = time_config.milliseconds_per_interval();
        let ms_into_slot = ms_since_genesis % time_config.milliseconds_per_slot;
        let t2_offset = 2 * ms_per_interval;
        let window_ms = EARLY_AGGREGATION_WINDOW.as_millis() as u64;
        if ms_into_slot < t2_offset - window_ms || ms_into_slot >= t2_offset {
            return;
        }
        let slot = ms_since_genesis / time_config.milliseconds_per_slot;
        if lean
            .current_aggregation
            .as_ref()
            .is_some_and(|session| session.session_id == slot)
        {
            return;
        }
        let max_group = self.store.max_gossip_group_count_for_slot(slot);
        // Trigger once the largest current-slot group holds two-thirds of the
        // votes we expect it to collect, rounded up. Groups are keyed by
        // attestation data (not by subnet), so one group gathers signatures
        // from every subnet we subscribe to; the expected count is therefore
        // the number of network validators whose committee subnet is one of
        // ours, not a single committee's worth. With `N` validators across `C`
        // committees, subnet `s` holds `N / C` validators, plus one more when
        // `s < N % C`. (0 only when there are no such validators, which never
        // triggers.)
        let min_group_sigs = if lean.attestation_committee_count == 0 {
            0
        } else {
            let validator_count = self.store.head_state().validators.len() as u64;
            let committee_count = lean.attestation_committee_count;
            let expected_votes: u64 = lean
                .subscribed_subnets
                .iter()
                .filter(|&&subnet| subnet < committee_count)
                .map(|&subnet| {
                    validator_count / committee_count
                        + u64::from(subnet < validator_count % committee_count)
                })
                .sum();
            (2 * expected_votes).div_ceil(3) as usize
        };
        if min_group_sigs == 0 || max_group < min_group_sigs {
            return;
        }
        info!(
            %slot,
            max_group,
            min_group_sigs,
            "Early-aggregation threshold met"
        );
        self.start_aggregation_session(slot, ctx).await;
    }

    /// Returns the validator ID if any of our validators is the proposer for
    /// this slot.
    ///
    /// Answers `None` on a beacon follower rather than panicking through
    /// [`Self::lean`], and that is load-bearing: `on_tick` is chain-generic
    /// and asks this on every [`SlotInterval::BlockPublication`], which is the
    /// one interval a beacon follower's once-per-slot tick lands on.
    fn get_our_proposer(&self, slot: u64, num_validators: u64) -> Option<u64> {
        let ChainDuties::Lean(lean) = &self.duties else {
            return None;
        };
        lean.our_proposer(slot, num_validators)
    }

    /// Lean-only.
    fn produce_attestations(&mut self, slot: u64, is_aggregator: bool) {
        let validator_ids = self.lean().key_manager.validator_ids();

        let _timing = metrics::time_attestations_production();

        // Produce attestation data once for all validators
        let attestation_data = store::produce_attestation_data(&self.store, slot);

        // Sign every validator's attestation at once, then deliver and publish
        // each. Signing them in parallel is what keeps a node's last vote from
        // trailing its first by the sum of every signature before it.
        let signatures = self
            .lean()
            .key_manager
            .sign_attestations(&validator_ids, &attestation_data);
        for (validator_id, signature) in validator_ids.into_iter().zip(signatures) {
            let Ok(signature) = signature.inspect_err(|err| {
                error!(
                    code = "E-SIGN-001",
                    %slot,
                    %validator_id,
                    corr_id = %ethlambda_logging::val_corr_id(slot, validator_id),
                    %err,
                    "Failed to sign attestation"
                )
            }) else {
                continue;
            };

            // Create signed attestation
            let signed_attestation = SignedAttestation {
                validator_id,
                data: attestation_data.clone(),
                signature,
            };

            // Self-deliver: store our own attestation locally for aggregation.
            // Gossipsub does not deliver messages back to the sender, so without
            // this the aggregator never sees its own validator's signature in
            // gossip_signatures and it is excluded from aggregated proofs.
            if is_aggregator {
                let _ = store::on_gossip_attestation(&mut self.store, &signed_attestation, true)
                    .inspect_err(|err| {
                        warn!(%slot, %validator_id, %err, "Self-delivery of attestation failed")
                    });
            }

            // Publish to gossip network. Only a handoff the P2P actor took is
            // reported as published.
            let Some(ref p2p) = self.p2p else {
                warn!(%slot, %validator_id, "Attestation not published: no P2P actor");
                continue;
            };
            let _ = p2p
                .publish_attestation(signed_attestation)
                .inspect(|()| info!(%slot, %validator_id, "Published attestation"))
                .inspect_err(
                    |err| error!(%slot, %validator_id, %err, "Failed to publish attestation"),
                );
        }
    }

    /// Build the target slot's block and publish it, one interval early.
    ///
    /// Runs at the previous slot's interval 4, blocking the actor for the build
    /// (the expensive part is the leanVM single-message → multi-message
    /// aggregate merge). It first
    /// advances the store to the target slot's interval 0 (accepting
    /// attestations) so the block is built on exactly the interval-0 state a
    /// non-prebuilding proposer would see, then builds and publishes — aligned
    /// to the slot boundary: if the build finishes before the slot opens we wait
    /// out the remainder so the block is not published early; if it overran (the
    /// common case under load) we publish at once. The whole proposal is
    /// self-contained here, so it never depends on the interval-0 tick — which
    /// `handle_tick` skips whenever this build overruns its interval.
    ///
    /// Lean-only: a beacon follower has no validator duties, so it never
    /// proposes.
    async fn propose_block(&mut self, slot: u64, validator_id: u64) {
        info!(%slot, %validator_id, "We are the proposer for this slot");

        let time_config = self.store.config().time_grid();
        let slot_start_ms = time_config.genesis_time_ms()
            + SlotInterval::BlockPublication.to_ms_since_genesis(slot, &time_config);

        let proposer_config = self.lean().proposer_config;

        // Build the block. `produce_block_with_signatures` advances the store to
        // this slot's interval 0 (accepting attestations) before building — one
        // interval ahead of the interval-4 tick we are running in — so the block
        // is built on the interval-0 state rather than the previous slot's end
        // state. Building early is safe because we publish below (nothing is
        // stashed for a later tick), and the real interval-0 tick is then skipped
        // by the idempotency guard in `on_tick`, since the store clock is already
        // here.
        //
        // That interval-0 catch-up can move head/justified/finalized (it is the
        // same attestation-acceptance step a non-proposing node runs at its
        // interval-0 tick). Diffed right after the build so those moves surface
        // as chain events here, matching an observer node, rather than being
        // folded into the later block import's own diff.
        let timing = metrics::time_block_building();
        let build_result = store::produce_block_with_signatures(
            &mut self.store,
            slot,
            validator_id,
            proposer_config,
        )
        .inspect_err(|err| {
            error!(
                duty = "proposal",
                %slot,
                %validator_id,
                corr_id = %ethlambda_logging::val_corr_id(slot, validator_id),
                %err,
                "Failed to build block"
            )
        });

        // `get_proposal_head` advances the store (interval-0 catch-up) inside
        // `produce_block_with_signatures` *before* the build can fail, so emit
        // the resulting head/checkpoint moves on both paths — a build failure
        // must not leave a real finalization move to be reported late, by the
        // next diff. Ordered before the freshly built block's own import (which
        // emits its `block` + head/checkpoint events). The catch-up advanced
        // the store to `slot`'s interval 0, so the head-recency gate uses `slot`.
        self.events.publish_lean_changes(&self.store, slot);

        let Ok((block, single_message_aggregates, _post_checkpoints)) = build_result else {
            metrics::inc_block_building_failures();
            return;
        };

        coverage::emit_proposal_coverage(
            &self.store,
            self.lean().attestation_committee_count,
            block.body.attestations.iter(),
        );

        // Sign the block root, wrap the signature as a singleton single-message
        // aggregate, and merge it with every attestation aggregate into the
        // block's multi-message aggregate.
        let head_state = self.store.head_state();
        let Ok(signed_block) = block_builder::seal_block(
            &head_state,
            &mut self.lean_mut().key_manager,
            block,
            single_message_aggregates,
        )
        .inspect_err(|err| error!(%slot, %validator_id, %err, "Failed to seal block")) else {
            metrics::inc_block_building_failures();
            return;
        };

        // Stop timing here: the build is done, and the alignment wait below must
        // not count toward the block-building metric.
        drop(timing);

        info!(%slot, %validator_id, "Finished building block");

        let now_ms = unix_now_ms();

        // Align publication to the slot boundary. If the build finished before
        // the slot opened, wait out the remainder so the block is not published
        // early; if it overran, publish immediately.
        if now_ms < slot_start_ms {
            let wait_ms = slot_start_ms.saturating_sub(now_ms);
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        }

        self.process_and_publish_block(slot, validator_id, signed_block)
            .await;
    }

    /// Import a freshly built block locally, then publish it to gossip. On
    /// import failure, logs and counts it, and returns without publishing.
    /// Lean-only: the block this builds and imports is always a lean
    /// [`SignedBlock`].
    async fn process_and_publish_block(
        &mut self,
        slot: u64,
        validator_id: u64,
        signed_block: SignedBlock,
    ) {
        let block_root = signed_block.message.hash_tree_root();
        let parent_root = signed_block.message.parent_root;
        let attestations = signed_block.message.body.attestations.len();
        let timings = ImportTimings::starting_now();
        let (timings, outcome) = self
            .process_block(SignedBeaconBlock::Lean(signed_block.clone()), timings)
            .await;
        let summary = self.log_import_report(slot, block_root, attestations, &outcome, timings);
        let imported = matches!(outcome, Ok(ImportOutcome::Imported));
        if let Err(err) = outcome {
            error!(%slot, %validator_id, %err, "Failed to process built block");
            metrics::inc_block_building_failures();
            return;
        }
        if imported {
            self.log_block_imported(slot, validator_id, block_root, parent_root, &summary);
        }

        metrics::inc_block_building_success();

        // Only a handoff the P2P actor took is reported as published.
        let Some(ref p2p) = self.p2p else {
            warn!(%slot, %validator_id, "Block not published: no P2P actor");
            return;
        };
        let _ = p2p
            .publish_block(signed_block)
            .inspect(|()| info!(%slot, %validator_id, "Published block"))
            .inspect_err(|err| {
                error!(
                    duty = "proposal",
                    %slot,
                    %validator_id,
                    corr_id = %ethlambda_logging::val_corr_id(slot, validator_id),
                    %err,
                    "Failed to publish block"
                )
            });
    }

    /// Run block import, emit the resulting chain events, and refresh
    /// metrics. Chain-generic: `signed_block`'s own variant selects which
    /// chain's import call runs.
    async fn process_block(
        &mut self,
        signed_block: SignedBeaconBlock,
        mut timings: ImportTimings,
    ) -> (ImportTimings, Result<ImportOutcome, ImportError>) {
        #[cfg(test)]
        tests::PROCESS_BLOCK_CALLS.with(|calls| calls.set(calls.get() + 1));
        // Gate the `block` event on whether this root is actually new, so a
        // re-delivery does not announce the same block twice.
        //
        // Only lean's `store::on_block` returns early for an already-imported
        // block. Beacon's `fork_choice::on_block` does not: it goes from
        // cloning the parent state straight into `state_transition`, so a
        // known root would pay the whole import again. `process_or_pend_block`
        // is what keeps that from happening, by skipping a beacon block whose
        // post-state the store already holds before ever reaching here.
        let slot = signed_block.slot();
        let block_root = signed_block.message_hash_tree_root();
        // Copied out before `signed_block` is moved below: the `block` event of
        // a gloas block names its bid's builder and payload hash.
        let bid = crate::beacon_payloads::bid_of(&signed_block)
            .map(|bid| (bid.builder_index, bid.block_hash));
        let is_new = !self
            .store
            .has_state(&block_root)
            .expect("DB read should succeed");
        let outcome = match signed_block {
            SignedBeaconBlock::Lean(lean_block) => {
                match store::on_block(&mut self.store, lean_block) {
                    Ok(store_timings) => {
                        timings.absorb_store(store_timings);
                        ImportOutcome::Imported
                    }
                    Err(err) => return (timings, Err(err.into())),
                }
            }
            // Already imported: skip the whole transition rather than redo
            // it. Lean's `store::on_block` makes exactly this `has_state`
            // check itself and returns `Ok` early; beacon's `on_block` has no
            // such guard, so without this a re-delivered block pays a full
            // state transition (two whole-state merkleizations) and a state
            // write to reach the same store it already produced. Range sync
            // and gossip overlap at the tip make that the common case, not a
            // rare one.
            _ if !is_new => ImportOutcome::Imported,
            beacon_block => {
                let config = self.store.config();
                // Cloned out before `fork_choice::on_block` below takes
                // `&mut self.store`: an owned `Arc` handle, rather than a
                // borrow through `self.store.committee_cache()`, is what lets
                // this call also pass `&mut self.store` in the same
                // expression, since the two would otherwise both borrow
                // `self.store` at once.
                let committees = self.store.committee_cache();
                // Extracted before `beacon_block` moves into `fork_choice::on_block`
                // below, which takes ownership of it.
                let (attestations, slashings) = fork_choice::block_operations(&beacon_block);

                // Gate on this node's own custody columns before `on_block`
                // ever runs `state_transition`: an unavailable block is not
                // worth transitioning. `None` holds rather than rejects,
                // since the columns may simply not have arrived yet; see
                // `data_availability_for`'s own documentation for why a
                // partial set must never reach `on_block` as evidence.
                //
                // Only inside the availability boundary, though: below it no
                // peer is obliged to answer for a column at all, so gating
                // there would hold a block against data the network has
                // legitimately forgotten. See `da_check_required_for_slot`.
                let current_slot = fork_choice::get_current_slot(&self.store, &config);
                let within_da_window =
                    da_check_required_for_slot(beacon_block.slot(), current_slot, &config);
                let evidence = if within_da_window {
                    timings.da_check_start = Some(Instant::now());
                    let evidence = data_availability_for(
                        &beacon_block,
                        &self.custody_columns,
                        |slot, root| self.column_masks.get_or_load(&self.store, slot, root),
                    );
                    timings.da_check_end = Some(Instant::now());
                    match evidence {
                        Some(evidence) => evidence,
                        None => {
                            if let Err(err) = self.precheck_before_waiting(
                                &beacon_block,
                                block_root,
                                Wait::Columns,
                            ) {
                                return (timings, Err(err.into()));
                            }
                            timings.columns_wait_start =
                                timings.columns_wait_start.or(timings.da_check_end);
                            self.hold_block_for_columns(beacon_block, current_slot, timings);
                            return (timings, Ok(ImportOutcome::Held));
                        }
                    }
                } else {
                    fork_choice::DataAvailability::NotRequired
                };

                // The engine round trip sits here, between the
                // data-availability gate above and `fork_choice::on_block`
                // below. That order is the specification's:
                // `is_data_available` runs before `state_transition`, so a
                // block about to be held for its custody columns is never one
                // this node asks an execution client about.
                //
                // The block's state transition is computed here, ahead of
                // `on_block`, for every block. With an execution client and a
                // request to send, the question goes out first, from a task of
                // its own, and the transition runs while the answer is
                // awaited, so the two cost `max(engine wait, transition)`
                // instead of their sum. Without one (no engine, pre-merge
                // forks, gloas) the transition runs on its own. Either way it
                // stays a local value: it reaches the store only through
                // `fork_choice::on_block_speculative`, after every check
                // `on_block` makes and only for a verdict that agrees with the
                // transition it assumed (see `SpeculativeTransition`). Keeping
                // it out of `on_block` is what leaves that call the store
                // writes alone, the `store` section after the `cl` one.
                //
                // The overlap needs the spawned task to run on another thread
                // while this one computes. In the node it does: this actor runs
                // on `Backend::Thread`, whose thread blocks on a multi-thread
                // tokio runtime of its own, and the task runs on that
                // runtime's workers. On a current-thread runtime (a
                // `#[tokio::test]` calling this directly) the request only
                // leaves at the `await`, and the two add up again: the same
                // result, without the gain.
                //
                // The `engine` pair spans the whole question, from building the
                // request to the later of its answer and the transition's end.
                // The transition lies inside it and the report subtracts it, so
                // the `el_wait` row is what the question cost beyond the
                // transition: building the request, and any wait left once the
                // transition is done. A recorded zero without a request, taken
                // before the transition. The execution client's own time is
                // `lean_engine_new_payload_seconds`, observed around the
                // request itself.
                let no_wait = Instant::now();
                (timings.engine_start, timings.engine_end) = (Some(no_wait), Some(no_wait));
                // Per pass, like every import-pass mark: a block held here and
                // re-imported later must not report the earlier pass's
                // transition as this one's.
                (timings.cl_start, timings.cl_end) = (None, None);
                timings.speculation = None;
                // Likewise the `el_start` and `el_end` rows: only this
                // pass's answer, if it got one.
                timings.engine_answer = None;
                let parent_root = beacon_block.parent_root();
                let request = self.engine.as_ref().and_then(|client| {
                    let request = beacon_engine::new_payload_request(&beacon_block)?;
                    Some((client.clone(), request.into_owned()))
                });
                // Aborted when dropped, so an import abandoned mid-await (a
                // timeout or `select!` around this handler) does not leave the
                // request running for the rest of its retry ladder with
                // nobody to read the answer.
                let task = request.map(|(client, request)| {
                    AbortOnDropHandle::new(tokio::spawn(async move {
                        let sent = Instant::now();
                        let answer = beacon_engine::ask_request(&client, request).await;
                        (answer, sent, Instant::now())
                    }))
                });
                // Whether the execution client was asked: only then is the
                // transition a speculation on its verdict, which is what the
                // log line's `speculation` field and
                // `lean_engine_speculation_total` count.
                let asked = task.is_some();
                let transition_start = Instant::now();
                let speculation = fork_choice::speculate_transition(
                    &self.store,
                    &beacon_block,
                    &config,
                    &committees,
                );
                let transition_end = Instant::now();
                // Reported as `cl` whether or not the import ends up using
                // it: it is state-transition work either way. `None` for a
                // block `on_block` refuses before its transition, which then
                // fails there without running one.
                if speculation.is_some() {
                    timings.cl_start = Some(transition_start);
                    timings.cl_end = Some(transition_end);
                }
                let verdict = match task {
                    None => Ok(fork_choice::PayloadValidity::NotRequired),
                    Some(task) => {
                        let (answer, answered_at) = match task.await {
                            Ok((answer, sent, answered_at)) => {
                                // The request's own instants, taken on the
                                // task that sent it, for the `el_start` and
                                // `el_end` rows: the `engine` pair also
                                // spans building the request and the
                                // transition computed meanwhile.
                                if let Some(verdict) = answer.as_ref().ok().and_then(verdict_label)
                                {
                                    timings.engine_answer = Some(EngineAnswer {
                                        sent,
                                        answered: answered_at,
                                        verdict,
                                    });
                                    // The Engine API leg of this block's
                                    // `corr_id` chain: gossip, transition,
                                    // `newPayload`, `forkchoiceUpdated`, head.
                                    debug!(
                                        %slot,
                                        verdict,
                                        new_payload_ms = answered_at
                                            .saturating_duration_since(sent)
                                            .as_secs_f64()
                                            * 1_000.0,
                                        corr_id = %ethlambda_logging::block_corr_id(&format!("{block_root:x}")),
                                        "newPayload answered"
                                    );
                                }
                                (answer.map_err(NoVerdict::Engine), answered_at)
                            }
                            Err(err) => (Err(NoVerdict::Task(err)), Instant::now()),
                        };
                        // From building the request (`no_wait`) to the later
                        // of the answer and the transition's end; the report
                        // takes the transition back out.
                        timings.engine_end = Some(answered_at.max(transition_end));
                        answer
                    }
                };
                // No verdict, whatever the reason. `optimistic-sync.md`: a
                // consensus engine MUST NOT import the block and MUST NOT
                // apply it to the fork choice store. Returning `Held` leaves
                // the block out of the store without marking it imported, so
                // the cascade does not treat it as having produced a
                // post-state.
                let validity = match verdict {
                    Ok(validity) => validity,
                    Err(no_verdict) => {
                        match no_verdict {
                            // The execution client's doing: no answer after
                            // the whole ladder, or a JSON-RPC error answer.
                            NoVerdict::Engine(err) => {
                                warn!(
                                    code = "W-EL-001",
                                    %slot,
                                    block_root = %ShortRoot(&block_root.0),
                                    corr_id = %ethlambda_logging::block_corr_id(&format!("{block_root:x}")),
                                    err = %err.local_summary(),
                                    el_error = err.remote_text(),
                                    "No verdict from the execution client; not importing"
                                );
                                metrics::inc_engine_no_verdict();
                            }
                            // This node's: the task that sent the request
                            // panicked or was cancelled. Not counted as the
                            // execution client's no-verdict.
                            NoVerdict::Task(err) => {
                                error!(
                                    %slot,
                                    block_root = %ShortRoot(&block_root.0),
                                    %err,
                                    "The engine request task failed; not importing"
                                );
                            }
                        }
                        if speculation.is_some() {
                            timings.record_speculation(SpeculationOutcome::DiscardedHeld);
                        }
                        return (timings, Ok(ImportOutcome::Held));
                    }
                };

                // An optimistic import is only permitted for a block that
                // qualifies. A block that does not, and got a NOT_VALIDATED
                // answer, is not imported at all.
                if matches!(validity, fork_choice::PayloadValidity::Optimistic) {
                    let current_slot = self.wall_clock_slot();
                    if !fork_choice::is_optimistic_candidate_block(
                        &self.store,
                        current_slot,
                        slot,
                        parent_root,
                        self.safe_slots_to_import_optimistically,
                    ) {
                        warn!(
                            code = "W-EL-002",
                            %slot,
                            block_root = %ShortRoot(&block_root.0),
                            corr_id = %ethlambda_logging::block_corr_id(&format!("{block_root:x}")),
                            "Not importing: the execution client has not validated this \
                             block and it is not an optimistic candidate"
                        );
                        metrics::inc_engine_not_optimistic_candidate();
                        if speculation.is_some() {
                            timings.record_speculation(SpeculationOutcome::DiscardedHeld);
                        }
                        return (timings, Ok(ImportOutcome::Held));
                    }
                }

                // The speculation is only worth handing on for a verdict its
                // `valid()` engine agrees with. `INVALIDATED` makes `on_block`
                // run the transition itself with `invalid()`, exactly as
                // before. A discarded speculation stays in the `cl` row, and
                // `store` holds the second transition, so it shows as twice.
                // `stands_in_for` is the question `on_block_speculative`
                // itself asks, so `used` is counted exactly when it is used.
                // A block nobody was asked about is not counted: its
                // transition speculated on nothing (`NotRequired` always
                // takes it).
                let speculation = speculation.and_then(|speculation| {
                    let outcome = if speculation.stands_in_for(block_root, parent_root, &validity) {
                        SpeculationOutcome::Used
                    } else if !speculation.is_for(block_root, parent_root) {
                        SpeculationOutcome::DiscardedMismatch
                    } else {
                        SpeculationOutcome::DiscardedInvalidated
                    };
                    if asked {
                        timings.record_speculation(outcome);
                    }
                    (outcome == SpeculationOutcome::Used).then_some(speculation)
                });

                // Drop any hand-off span left by an insert outside this call,
                // so the one taken below is this block's alone.
                let _ = self.store.take_state_handoff();
                timings.store_start = Some(Instant::now());
                let imported = fork_choice::on_block_speculative(
                    &mut self.store,
                    beacon_block,
                    &config,
                    &evidence,
                    &validity,
                    &committees,
                    speculation,
                );
                timings.store_end = Some(Instant::now());
                (timings.writer_wait_start, timings.writer_wait_end) =
                    match self.store.take_state_handoff() {
                        Some((start, end)) => (Some(start), Some(end)),
                        None => (None, None),
                    };
                if let Err(err) = imported {
                    return (timings, Err(err.into()));
                }

                // The block is already in the store whatever the rest of this
                // arm does with its body, so nothing below may turn into an
                // `Err` that fails the import: that would make this function's
                // caller (`run_import_cascade`) stop the pending-block cascade,
                // leaving every held descendant stuck behind a block that in
                // fact did import.
                //
                // `get_state(&block_root)` is a direct hit rather than a
                // `fork_choice::block_state`-style lookup: `on_block` just
                // wrote this block's post-state under `block_root`, and the
                // committee source for a block's own attestations is that
                // post-state, not each attestation's target checkpoint state.
                // See `fork_choice::on_block_attestation`'s documentation for
                // why the two name the same committees, and for what asking
                // the checkpoint instead costs.
                timings.block_atts_start = Some(Instant::now());
                let block_state = self
                    .store
                    .get_state(&block_root)
                    .expect("DB read should succeed");
                match block_state {
                    Some(block_state) => {
                        // One `Table::LiveChain` scan for the whole body, not
                        // one per attestation: the table carries a row per
                        // unfinalized block, and every attestation in the
                        // block asks the same question of it, so building the
                        // index once is what keeps that a single scan rather
                        // than one per attestation.
                        let index = self.store.block_index();
                        for attestation in &attestations {
                            let _ = fork_choice::on_block_attestation(
                                &mut self.store,
                                attestation,
                                &block_state,
                                &config,
                                &index,
                                &committees,
                            )
                            .inspect_err(|err| {
                                trace!(%slot, ?err, "Ignoring an unusable attestation from a block")
                            });
                        }
                    }
                    // A checkpoint-synced follower hits this legitimately for
                    // the first epochs after its anchor: an attestation may
                    // name a target up to `SLOTS_PER_EPOCH` slots back, and a
                    // target below the anchor was never fetched, so
                    // `validate_on_attestation`'s "target.root in store.blocks"
                    // check rejects it. Expected, not a defect, so this warns
                    // once and skips the body rather than failing the import.
                    None => {
                        warn!(
                            %slot,
                            block_root = %ShortRoot(&block_root.0),
                            "Skipping a block's attestations: its own post-state is unreachable"
                        );
                    }
                }
                for slashing in &slashings {
                    let _ = fork_choice::on_attester_slashing(&mut self.store, slashing)
                        .inspect_err(
                            |err| trace!(%slot, ?err, "Ignoring an unusable slashing from a block"),
                        );
                }
                timings.block_atts_end = Some(Instant::now());

                ImportOutcome::Imported
            }
        };

        // `block` goes out first so subscribers see it ahead of the
        // justified/head/finalized moves its import triggers.
        if is_new {
            self.events
                .publish_block(&self.store, slot, block_root, bid);
        }
        // Lean only: a beacon import moves no head of its own, and the
        // cascade's head recompute publishes beacon's events once it runs.
        // Block import has no ready-made "now" slot like `on_tick`'s, so read
        // the wall-clock slot fresh for the head-recency gate.
        if self.store.chain() == Chain::Lean {
            let wall_clock_slot = self.wall_clock_slot();
            self.events
                .publish_lean_changes(&self.store, wall_clock_slot);
        }

        // A genuine import is one of the two places (with `on_tick`) beacon
        // finality can move, and finality is the only thing that evicts a
        // held block nobody redelivers; see the method's own documentation.
        self.evict_held_blocks_at_or_below_finality();
        self.evict_sidecars_awaiting_parent_at_or_below_finality();
        self.evict_envelope_queues_at_or_below_finality();

        self.refresh_chain_metrics();

        // Lean-only: a beacon follower tracks no validator keys of its own.
        if let ChainDuties::Lean(lean) = &self.duties {
            metrics::update_validators_count(lean.key_manager.validator_ids().len() as u64);
        }

        for table in ALL_TABLES {
            metrics::update_table_bytes(table.name(), self.store.estimate_table_bytes(table));
        }
        // Everything since the import call returned is bookkeeping it caused:
        // the events, the finality sweep and the gauge refresh. It is charged
        // to the section it follows rather than to sections of its own.
        timings.absorb_tail(Instant::now());
        (timings, Ok(outcome))
    }

    /// Build an unspawned server for offline replay.
    ///
    /// No mailbox, no tick loop, no p2p: the caller drives every import
    /// itself with [`Self::import_block`], on its own task. Every field is
    /// what `start_actor` would give it, with three deliberate differences:
    /// `p2p` is `None` (every use of it is guarded, so nothing here needs a
    /// stub), the custody set is empty (a corpus supplies every block, so
    /// there are no columns to wait on; see `data_availability_for`), and no
    /// first tick is armed.
    ///
    /// The store clock is not placed here. Fork choice rejects a block from
    /// the future, and a beacon store's clock starts at zero, so the caller
    /// sets it per block through its own `Store` clone: the clock is a row in
    /// the shared backend's metadata, not per-handle state.
    pub fn for_replay(
        store: Store,
        engine: Option<EngineClient>,
        safe_slots_to_import_optimistically: u64,
    ) -> Self {
        assert_eq!(
            store.chain(),
            Chain::Beacon,
            "BlockChainServer::for_replay requires a beacon store"
        );

        Self {
            p2p: None,
            own: None,
            pending_blocks: HashMap::new(),
            pending_block_parents: HashMap::new(),
            parent_waits_swept_at: 0,
            rejected_orphans: RejectedOrphans::default(),
            blocks_awaiting_columns: HashMap::new(),
            held_timings: HashMap::new(),
            cascade_telemetry: CascadeTelemetry::default(),
            sidecars_awaiting_parent: HashMap::new(),
            column_parking: ColumnParking::default(),
            envelopes: EnvelopeQueues::default(),
            custody_columns: Vec::new(),
            blob_asks: beacon_blobs::AskBudget::default(),
            column_masks: ColumnMasks::default(),
            reconstructions: Reconstructions::default(),
            engine,
            safe_slots_to_import_optimistically,
            last_tick_instant: None,
            epoch_precompute_in_flight: None,
            key_sums_warming: Default::default(),
            sync_status: SyncStatusTracker::new(false, SyncThresholds::beacon()),
            sync_status_controller: SyncStatusController::default(),
            events: ChainEvents::new(EventBus::default(), &store),
            duties: ChainDuties::Beacon,
            beacon_aggregates: Default::default(),
            glamsterdam_banner: Default::default(),
            payload_attributes: Default::default(),
            light_client: None,
            store,
        }
    }

    /// Import one block on the caller's task.
    ///
    /// [`ImportOutcome::Imported`] means a post-state now exists under the
    /// block's root; `Held` means none does; `None` means the block was
    /// rejected. That return value is the completion signal, so no caller
    /// needs to subscribe to the event bus and time out.
    ///
    /// Timed with [`ImportTimings::starting_now`], which is what that
    /// constructor documents for a block entering from storage rather than
    /// the wire, and tagged [`BlockSource::Replay`]. The tag is what gets the
    /// sections published at all (a sourceless import publishes nothing, and
    /// the replay harness reads its phases back from the histogram), and it
    /// keeps them under a label of their own: a replayed block crossed no
    /// wire, so its zero decode section folded into `gossip` or `sync` would
    /// understate either one.
    pub async fn import_block(&mut self, block: SignedBeaconBlock) -> Option<ImportOutcome> {
        let timings = ImportTimings {
            source: Some(BlockSource::Replay),
            ..ImportTimings::starting_now()
        };
        self.on_block(block, timings).await
    }

    /// Process a newly received block, whichever chain it belongs to.
    ///
    /// For beacon this is also where fork choice is re-run and the two clock
    /// gauges are republished, because an import records no head of its own
    /// (see [`Self::recompute_beacon_head`]) and the tick that used to be the
    /// sole writer of both is starved by the very imports whose progress they
    /// are meant to report. Once per arrival rather than once per block in the
    /// cascade, matching what `Handler<NewBlock>` already does with the store
    /// clock: a cascade's blocks are all processed at one instant. A cascade
    /// that runs into a new wall-clock slot also judges the gate between its
    /// blocks, publishing the head slot as it goes (see
    /// [`Self::judge_within_cascade`]).
    ///
    /// Returns what became of `signed_block` itself, for the one caller that
    /// has to know: see [`Self::release_block_if_columns_complete`]. `None`
    /// means it never reached [`Self::process_block`], so some other structure
    /// is now responsible for it (a pending-parent entry, a fresh column hold)
    /// or it was deliberately discarded.
    async fn on_block(
        &mut self,
        signed_block: SignedBeaconBlock,
        timings: ImportTimings,
    ) -> Option<ImportOutcome> {
        let mut cascade = CascadeTimings {
            source: timings.source,
            ..CascadeTimings::starting_now()
        };
        let mut queue = VecDeque::new();
        queue.push_back((signed_block, timings));
        self.cascade_telemetry = CascadeTelemetry::default();
        let (outcome, blocks) = self.run_import_cascade(queue, &mut cascade).await;

        if self.store.chain() == Chain::Beacon {
            // `lean_current_slot` had the same single writer the head did, so
            // both gauges went stale together on a catching-up follower and
            // `lean_current_slot - lean_head_slot` was a difference between
            // two stale numbers rather than the head lag every panel and
            // alert reads it as. Published from the wall clock rather than
            // the store clock, which only `on_tick` and an early arrival
            // advance.
            metrics::update_current_slot(self.wall_clock_slot());
            // Judges the sync gate too.
            let head = self.recompute_beacon_head().await;
            cascade.absorb_head(head);
        } else {
            // Lean duties read the gate in the tick that judges it, but the
            // tick waits behind a catch-up's blocks the same way beacon's
            // does, and the Lean API, the status gauge and the next arrival's
            // reaggregation check read it in between.
            self.update_sync_status(self.wall_clock_slot());
        }

        cascade.observe(blocks);
        cascade.log(blocks);
        ethlambda_telemetry::emit(|| {
            let on_head = self.head_chain_since(&self.cascade_telemetry.imported);
            self.cascade_telemetry
                .events(&cascade, |root| on_head.contains(root))
        });
        outcome
    }

    /// The roots on the head's chain from the head back to the lowest slot
    /// among `imported`: the blocks of a cascade the new head includes, for
    /// their `fc_head_*` rows. A handful of point lookups, one per slot the
    /// cascade spans, and none when it imported nothing.
    fn head_chain_since(&self, imported: &[(u64, H256, &'static str)]) -> HashSet<H256> {
        let mut on_head = HashSet::new();
        let Some(lowest) = imported.iter().map(|&(slot, _, _)| slot).min() else {
            return on_head;
        };
        let Some((mut slot, mut root)) = self.store.beacon_head() else {
            return on_head;
        };
        while slot >= lowest {
            on_head.insert(root);
            let Some((_, parent)) = self.store.block_entry(&root) else {
                break;
            };
            let Some((parent_slot, _)) = self.store.block_entry(&parent) else {
                break;
            };
            (slot, root) = (parent_slot, parent);
        }
        on_head
    }

    /// Drain `queue`, importing each block and enqueuing any pending children
    /// its import unblocks, iteratively rather than recursively so a long
    /// chain of arrivals cannot overflow the stack.
    ///
    /// Reports on the block the cascade was handed, and only that one: a
    /// caller re-delivering a block asks about that block, while the children
    /// its import unblocks are the cascade's own business and each have their
    /// own tracking already. The count beside it is every block the cascade
    /// imported, which is what the timing tree reports.
    ///
    /// Between two blocks, once the wall clock has moved into a slot not
    /// judged yet, the sync gate is judged ([`Self::judge_within_cascade`]),
    /// so the published head slot follows a long cascade.
    ///
    /// After each imported block, a beacon checkpoint that block moved is
    /// logged ([`ChainEvents::log_beacon_checkpoint_move`]), so a
    /// cascade that crosses several moves logs each one rather than only
    /// where the checkpoints stand once it drains.
    async fn run_import_cascade(
        &mut self,
        mut queue: VecDeque<(SignedBeaconBlock, ImportTimings)>,
        cascade: &mut CascadeTimings,
    ) -> (Option<ImportOutcome>, usize) {
        let mut first = None;
        let mut is_first = true;
        let mut blocks = 0;
        while let Some((block, mut timings)) = queue.pop_front() {
            // A block released by its parent's import waited here, behind
            // whatever siblings were ahead of it in the same cascade.
            if timings.cascade_wait_start.is_some() {
                timings.cascade_wait_end = Some(Instant::now());
            }
            blocks += 1;
            let outcome = self.process_or_pend_block(block, timings, &mut queue).await;
            if outcome == Some(ImportOutcome::Imported) {
                #[cfg(test)]
                cascade_hook::after_import(&mut self.store);
                self.events.log_beacon_checkpoint_move(&self.store);
            }
            // The last block's judgment is `on_block`'s, right after this.
            if outcome == Some(ImportOutcome::Imported) && !queue.is_empty() {
                self.judge_within_cascade(self.wall_clock_slot());
            }
            if is_first {
                first = outcome;
                is_first = false;
            }
        }
        cascade.cascade_end = Some(Instant::now());
        self.report_pending_blocks();

        // Prune old states and blocks AFTER the entire cascade completes.
        // Running this mid-cascade would delete states that pending children
        // still need, causing re-processing loops when fallback pruning is active.
        //
        // Lean-only: `prune_old_data` prunes `BlockProof`, a table beacon
        // never writes, and deciding whether there is anything to prune costs
        // a whole-block decode (`Store::get_block_header`) on a beacon
        // directory.
        if self.store.chain() == Chain::Lean {
            cascade.prune_start = Some(Instant::now());
            self.store
                .prune_old_data()
                .expect("DB pruning should succeed");
            cascade.prune_end = Some(Instant::now());
        }

        (first, blocks)
    }

    /// Judge the sync gate between two blocks of a cascade once the wall clock
    /// has moved into a slot not judged yet, which publishes the head slot
    /// (`Store::judged_head_slot`) as the cascade moves the head.
    ///
    /// A cascade is one message: the tick waits behind it, and `on_block`
    /// judges once it has drained. P2P reads the published slot to tell range
    /// blocks that never import (`expire_range_watermark`), so a cascade
    /// outlasting the stall window (a by-root backfill releasing a long chain
    /// of pending children) looked like a flat head there however many blocks
    /// it imported: the watermark was dropped, the range session ended and the
    /// sender of the lowest batch suspected. Once a slot is what the tick the
    /// cascade starves would have judged.
    ///
    /// Lean moves the head on every import, so this judges it as it stands.
    /// Beacon records no head on an import, so this runs fork choice first
    /// ([`Self::update_head_from_fork_choice`], which judges). The
    /// `forkchoiceUpdated` call and the head events stay at the cascade's end
    /// ([`Self::recompute_beacon_head`]): the judgment needs only the head,
    /// and an `INVALID` verdict mid-cascade would invalidate blocks the queue
    /// was built on.
    fn judge_within_cascade(&mut self, wall_slot: u64) {
        if self.sync_status.judged_through() >= wall_slot {
            return;
        }
        match self.store.chain() {
            Chain::Lean => self.update_sync_status(wall_slot),
            Chain::Beacon => {
                self.update_head_from_fork_choice();
            }
        }
    }

    /// Re-deliver `block` to this actor once its own slot has started.
    ///
    /// Beacon's `on_block` requires a block's slot to already be in the past;
    /// the specification says an early block's consideration "must be delayed
    /// until they are in the past", not that the block should be dropped. A
    /// single dropped early block wedged a live follower permanently on
    /// 2026-09-03: every later block became an orphan of a root the node
    /// would never obtain.
    ///
    /// The block rides in the message rather than through the DB, so the hold
    /// costs one timer and leaves nothing behind to reconcile if this process
    /// stops before the slot arrives. [`MAXIMUM_GOSSIP_CLOCK_DISPARITY`] is
    /// what bounds how many such holds one peer can buy, and how long each
    /// one lasts.
    ///
    /// Re-delivery goes through `NewBlock`, the same message the p2p layer
    /// uses, tagged [`BlockSource::Deferred`] so that the arrival bookkeeping
    /// its handler does for a genuine arrival is skipped for a block that
    /// already arrived once.
    ///
    /// Beacon-only: lean absorbs an early block with a margin instead of a
    /// wait, since `store::on_block` admits any block up to a whole slot
    /// ahead. Beacon cannot copy the margin, as its own `on_block` carries
    /// the specification's assertion and the fork-choice fixture suite tests
    /// it.
    fn defer_early_block(
        &self,
        block: SignedBeaconBlock,
        timings: ImportTimings,
        ctx: &Context<Self>,
    ) {
        let delay = Duration::from_millis(self.ms_until_slot_start(block.slot()));
        let now = Instant::now();
        // The re-delivery carries the block's original arrival rather than a
        // fresh one, so the hold shows up as the `defer` row of one report
        // instead of vanishing between two.
        let redelivery = NewBlock {
            block,
            source: BlockSource::Deferred,
            arrival: BlockArrival {
                decode_start: timings.decode_start,
                // The original hand-off, so the first mailbox wait stays the
                // `queue` row and the hold becomes `defer` rather than more
                // queue.
                handed_off: timings.queue_start.unwrap_or(now),
                // The source travels with the hold so the re-delivery reports
                // under it rather than under `Deferred`.
                deferred_from: Some(DeferredFrom {
                    at: now,
                    source: timings.source.unwrap_or(BlockSource::Gossip),
                }),
            },
            // The first delivery already announced it, if anything did.
            announcement: BlockAnnouncement::Silent,
        };
        send_after(delay, ctx.clone(), redelivery);
    }

    /// Print one block's import tree.
    ///
    /// The single consumer of [`ImportTimings`], and therefore the only place
    /// any of them is subtracted from another. `outcome` is borrowed rather
    /// than taken because the caller still has to act on it.
    fn log_import_report(
        &mut self,
        slot: u64,
        block_root: H256,
        attestations: usize,
        outcome: &Result<ImportOutcome, ImportError>,
        timings: ImportTimings,
    ) -> ImportSummary {
        let report = BlockImportReport {
            slot,
            block_root,
            attestations,
            outcome: match outcome {
                Ok(ImportOutcome::Imported) => "imported",
                Ok(ImportOutcome::Held) => "held",
                Err(_) => "failed",
            },
            slot_offset_ms: Some(self.ms_into_slot(slot)),
            timings,
        };
        report.observe();
        ethlambda_telemetry::emit(|| report.telemetry_events());
        // `process_and_publish_block` also reaches here outside any
        // `on_block`; harmless, since a locally built block has no source
        // label and so is never recorded.
        if report.imported_here()
            && let Some(source) = report.timings.source_label()
        {
            self.cascade_telemetry
                .imported
                .push((report.slot, report.block_root, source));
        }
        report.log();
        let summary = report.summary();
        // Only this pass's own import: a re-delivery of a stored block is no
        // second sample for the import-latency drift detector.
        if report.imported_here() {
            ethlambda_logging::observe::block_imported(
                self.store.chain() == Chain::Beacon,
                ethlambda_logging::observe::ImportObservation {
                    e2e_ms: summary.e2e_ms,
                    cl_ms: summary.cl_ms,
                    el_wait_ms: summary.el_wait_ms,
                    new_payload_ms: summary.new_payload_ms,
                    verdict: report.timings.engine_answer.map(|answer| answer.verdict),
                },
            );
        }
        summary
    }

    /// The one INFO row per imported block: what it cost on either side of the
    /// Engine API and where the import finished in its slot. Its parent and
    /// the checkpoints after it are on a DEBUG row of their own, since a moved
    /// checkpoint gets an INFO line when it moves (beacon: `ChainEvents`;
    /// lean: the state transition's own), and the per-section tree is at DEBUG
    /// too ([`BlockImportReport::log`]).
    ///
    /// Only for a block this pass imported: one the store already held (a
    /// re-delivery, which lean's import also reports as imported) gets a
    /// DEBUG line of its own instead, so the INFO rows, and the counts and
    /// latencies read from them, hold each import once.
    fn log_block_imported(
        &self,
        slot: u64,
        proposer: u64,
        block_root: H256,
        parent_root: H256,
        summary: &ImportSummary,
    ) {
        if !summary.imported_here {
            debug!(
                %slot,
                proposer,
                block_root = %ShortRoot(&block_root.0),
                "Duplicate block skipped"
            );
            return;
        }
        let epoch = (self.store.chain() == Chain::Beacon)
            .then(|| ethlambda_types::beacon::signing::compute_epoch_at_slot(slot));
        // Gloas only: whether this block's payload envelope is verified yet.
        // EMPTY is the ordinary state at import, since the envelope follows
        // its block, and FULL says only that the envelope passed its checks,
        // not that the execution client judged the payload valid.
        let payload = epoch
            .filter(|&epoch| {
                self.store
                    .config()
                    .fork_at_epoch(epoch)
                    .has_payload_envelopes()
            })
            .map(|_| {
                if self.store.has_verified_payload(&block_root) {
                    "FULL"
                } else {
                    "EMPTY"
                }
            });
        info!(
            %slot,
            epoch,
            block_root = %ShortRoot(&block_root.0),
            proposer,
            cl_ms = summary.cl_ms,
            el_wait_ms = summary.el_wait_ms,
            new_payload_ms = summary.new_payload_ms,
            e2e_ms = summary.e2e_ms,
            slot_offset_ms = summary.slot_offset_ms,
            payload,
            corr_id = %ethlambda_logging::block_corr_id(&format!("{block_root:x}")),
            "Imported block"
        );
        // A message of its own: a reader that counts the import rows must not
        // count this one too.
        debug!(
            %slot,
            block_root = %ShortRoot(&block_root.0),
            parent_root = %ShortRoot(&parent_root.0),
            justified_slot = self.store.latest_justified().ok().map(|cp| cp.slot),
            finalized_slot = self.store.latest_finalized().ok().map(|cp| cp.slot),
            corr_id = %ethlambda_logging::block_corr_id(&format!("{block_root:x}")),
            "Imported block lineage"
        );
    }

    /// Milliseconds since `slot` started on the wall clock, negative while it
    /// has not.
    ///
    /// The deadline number: an import that finishes past the interval its
    /// chain expects attestations at was late whatever its sections say.
    fn ms_into_slot(&self, slot: u64) -> i64 {
        let time_config = self.store.config().time_grid();
        let slot_start_ms = time_config
            .genesis_time_ms()
            .saturating_add(SlotInterval::BlockPublication.to_ms_since_genesis(slot, &time_config));
        unix_now_ms() as i64 - slot_start_ms as i64
    }

    /// Milliseconds from now until `slot` starts on the wall clock, zero once
    /// it has.
    ///
    /// Goes through the `time_grid()` [`ChainConfig`], the same grid the tick
    /// cadence and `propose_block`'s own slot-start read use, so "the slot has
    /// started" means the same thing to a held block as it does to the tick
    /// that will import it.
    fn ms_until_slot_start(&self, slot: u64) -> u64 {
        let time_config = self.store.config().time_grid();
        let slot_start_ms = time_config
            .genesis_time_ms()
            .saturating_add(SlotInterval::BlockPublication.to_ms_since_genesis(slot, &time_config));
        slot_start_ms.saturating_sub(unix_now_ms())
    }

    /// The slot the wall clock is in right now.
    ///
    /// Distinct from the store clock, which advances only when something
    /// advances it (`on_tick`, or an arrival whose slot has already started),
    /// and from `on_tick`'s own `slot`, which is derived from the timestamp
    /// that tick was scheduled for. The block path has neither, so anything
    /// there that needs "now" reads it here.
    ///
    /// One grid for both chains: `slot_duration_ms` is authoritative on
    /// either, since `Config::lean` takes it from the network config file
    /// rather than leaving it a placeholder beside a compile-time constant.
    fn wall_clock_slot(&self) -> u64 {
        let time_config = self.store.config().time_grid();
        unix_now_ms().saturating_sub(time_config.genesis_time_ms())
            / time_config.milliseconds_per_slot
    }

    /// Bring the light client data in line with the head just computed and
    /// send the events that calls for.
    ///
    /// Run on every head computation, with or without an event stream or a
    /// client asking for updates: what a block gives has to be taken while its
    /// parent's state is still held. After the head's own events, which a
    /// validator client waits for.
    fn collect_light_client_data(&mut self) {
        if let Some(collector) = &mut self.light_client {
            let events = collector.collect(&self.store);
            self.events.publish_light_client(events);
        }
    }

    /// Re-run beacon fork choice and republish the head gauge.
    ///
    /// `fork_choice::on_block` may compute a head of its own now (to gate its
    /// proposer-boost logic), but never records it: `Store::beacon_head` only
    /// reads back whatever the last [`fork_choice::get_head`] recorded, so
    /// without this an import moves no *visible* head at all: it just adds a
    /// block and a post-state. Until the block path called this too,
    /// [`Self::on_tick`] was the only caller, and it is one message per slot in
    /// the same mailbox as every arriving block. A follower catching up
    /// imports back-to-back and never drains that mailbox, so the tick did not
    /// run, the head stayed pinned at the checkpoint-sync anchor, and
    /// `lean_head_slot` sat flat for the entire catch-up even while imports
    /// were landing every few seconds. That is what "the head is not
    /// advancing" looked like on the dashboard.
    ///
    /// A failure here means fork choice could not find a head (for instance
    /// every known block is unjustifiable), which is a condition to log and
    /// wait out, not a reason to crash a follower.
    ///
    /// Also where the beacon chain events for a head or finality move go
    /// out, since every such move ends here: the tick's clock advance and the
    /// import cascade both call this after moving finality, and the one head
    /// change not made by the recompute itself (an `INVALID`
    /// `forkchoiceUpdated` verdict's) happens inside it. After the
    /// `forkchoiceUpdated` round trip, so `execution_optimistic` reflects the
    /// verdict it carried.
    ///
    /// And where the sync gate is judged between ticks, for the same reason
    /// the head is: on a catch-up the tick waits behind every block range sync
    /// forwarded, so a gate judged only there kept answering `Synced` to the
    /// validator client for the whole catch-up, however far behind. The
    /// judgment is in [`Self::update_head_from_fork_choice`], so it lands
    /// before the `forkchoiceUpdated` round trip (a slow execution client does
    /// not delay it by one more engine call) and again whenever an `INVALID`
    /// verdict moves the head inside that call.
    async fn recompute_beacon_head(&mut self) -> HeadTimings {
        self.recompute_beacon_head_with(false).await
    }

    /// [`Self::recompute_beacon_head`], optionally running the Fast
    /// Confirmation Rule between the head computation and the
    /// `forkchoiceUpdated` that carries its confirmed block as the safe one.
    /// Only the per-slot tick passes `true`: the rule must run exactly once per
    /// slot, and imports recompute the head many times a slot.
    async fn recompute_beacon_head_with(&mut self, run_fast_confirmation: bool) -> HeadTimings {
        let (mut timings, index) = self.update_head_keeping_index();
        if run_fast_confirmation && !timings.head_failed {
            self.run_fast_confirmation(index);
        }
        if let Some((start, end)) = self.notify_forkchoice_updated().await {
            timings.fcu_start = Some(start);
            timings.fcu_end = Some(end);
        }
        let wall_clock_slot = self.wall_clock_slot();
        self.events
            .publish_beacon_changes(&self.store, wall_clock_slot);
        if !timings.head_failed {
            self.collect_light_client_data();
        }
        timings
    }

    /// Apply an aggregate that already passed every gossip condition, or hold
    /// it until its own slot has passed.
    ///
    /// Two producers: `ethlambda-p2p`'s gossip validation on `Accept`, and
    /// the Beacon API for one this node's validator client submitted, which
    /// runs the same checks before publishing it. Both take this path, so an
    /// aggregate of this node's own reaches fork choice the way anyone else's
    /// does.
    ///
    /// The applied-bits gate runs first, before anything else: a valid
    /// aggregate whose votes are already covered is the common case on this
    /// topic, since a committee's sixteen aggregators mostly converge on the
    /// same bits, and dropping one here costs a hash and two lookups instead
    /// of another `apply_verified_aggregate` call.
    ///
    /// The hold is not an optimization. `validate_on_attestation` requires
    /// `get_current_slot(store) >= data.slot + 1`, and aggregates are
    /// published two thirds of the way through the slot they vote for, so
    /// every one of them arrives too early. Applying only what is already late
    /// would be applying almost nothing.
    fn on_gossip_beacon_aggregate(
        &mut self,
        aggregate: Box<SignedAggregateAndProof>,
        attesting_indices: Vec<ValidatorIndex>,
        arrival: AggregateArrival,
    ) {
        // Every aggregate that reaches here passed the gossip conditions, so
        // it is announced before the covered-bits and hold checks, which
        // decide only what fork choice does with it.
        self.events.publish_beacon_aggregate(&aggregate);

        if let Some(dropped) = self.beacon_aggregates.already_covered(&aggregate) {
            metrics::inc_beacon_aggregate_outcome(dropped.label());
            return;
        }

        let config = self.store.config();
        let current_slot = fork_choice::get_current_slot(&self.store, &config);
        if current_slot < aggregate.slot().saturating_add(1) {
            if let Some(dropped) = self.beacon_aggregates.defer(aggregate, attesting_indices) {
                metrics::inc_beacon_aggregate_outcome(dropped.label());
            }
            metrics::update_beacon_aggregates_deferred(self.beacon_aggregates.deferred_len());
            return;
        }

        let index = self.store.block_index();
        self.apply_beacon_aggregate(&aggregate, &attesting_indices, &index, Some(arrival));
    }

    /// Apply one already-verified aggregate to fork choice and record what
    /// became of it.
    ///
    /// The applied-bits gate is written here, on success only: an aggregate
    /// [`fork_choice::apply_verified_aggregate`] refused (a target this node
    /// has since finalized past, say) must not be able to mark its bits
    /// covered, or a forged claim of coverage would suppress a later,
    /// applicable aggregate for the same committee.
    ///
    /// `index` is [`ethlambda_storage::Store::block_index`], taken as a
    /// parameter so [`Self::drain_deferred_aggregates`] builds it once for the
    /// whole drain rather than once per aggregate; see that function's own
    /// documentation.
    ///
    /// `arrival` is `Some` only on the path that applies an aggregate as it
    /// arrives. A drained one waits a deliberate slot for its own slot to
    /// pass, so reporting its end-to-end time would report that design as
    /// latency.
    fn apply_beacon_aggregate(
        &mut self,
        aggregate: &SignedAggregateAndProof,
        attesting_indices: &[ValidatorIndex],
        index: &HashMap<H256, (u64, H256)>,
        arrival: Option<AggregateArrival>,
    ) {
        let started = Instant::now();
        let config = self.store.config();
        let outcome = fork_choice::apply_verified_aggregate(
            &mut self.store,
            aggregate.data(),
            attesting_indices,
            &config,
            index,
        );
        metrics::observe_beacon_aggregate_processing(started.elapsed());
        if let Some(arrival) = arrival {
            metrics::observe_beacon_aggregate_end_to_end(arrival.decode_start.elapsed());
        }

        match outcome {
            Ok(()) => {
                self.beacon_aggregates.record(aggregate);
                metrics::inc_beacon_aggregate_outcome("applied");
            }
            // Expected in normal operation rather than a defect: a
            // checkpoint-synced follower sees aggregates naming targets below
            // its anchor, and any peer may send one for a block this node has
            // not imported yet.
            Err(err) => {
                trace!(
                    slot = aggregate.slot(),
                    aggregator = aggregate.aggregator_index(),
                    ?err,
                    "Ignoring an unusable gossip aggregate"
                );
                metrics::inc_beacon_aggregate_outcome("invalid");
            }
        }
    }

    /// Run fork choice's `on_attester_slashing` on an attester slashing that
    /// arrived on its own, accepted from gossip or submitted through the
    /// Beacon API, rather than in a block (block import runs it for those).
    ///
    /// The specification runs it "immediately upon receiving a new attester
    /// slashing from either within a block or directly on the wire": the
    /// validators both attestations name join the equivocation set now, and
    /// their votes leave every block's weight at once, rather than once some
    /// block includes the slashing.
    ///
    /// `on_attester_slashing` checks both attestations again, against the
    /// justified state rather than the head state gossip judged them under,
    /// so this costs two aggregate signature checks on the actor's thread.
    /// That is affordable because few arrive: neither producer sends one
    /// that slashes no validator it has not already seen slashed. One that
    /// fails the checks changes nothing, as for a block's own. Like an
    /// aggregate's votes, the change reaches the head the next time it is
    /// recomputed.
    ///
    /// Electra's container serves every fork that carries operations here:
    /// gloas's has the same fields, and its `is_valid_indexed_attestation`
    /// makes the same checks.
    fn on_wire_attester_slashing(&mut self, slashing: electra::AttesterSlashing) {
        let slashing = fork_choice::AttesterSlashing::Electra(slashing);
        match fork_choice::on_attester_slashing(&mut self.store, &slashing) {
            Ok(()) => debug!("Applied an attester slashing to fork choice"),
            Err(err) => debug!(?err, "Ignoring an unusable attester slashing"),
        }
    }

    /// Apply every held aggregate whose slot has now passed, and prune what
    /// the clock and finality have put out of reach.
    ///
    /// Called once per beacon tick, between the store clock advancing and the
    /// head being recomputed, so the votes released here are in fork choice
    /// before the head this tick reports is chosen.
    ///
    /// Builds [`ethlambda_storage::Store::block_index`] once for the whole
    /// drain: it is a full `Table::LiveChain` scan, and paying for it once per
    /// aggregate here would undo the reason `on_block`'s own attestations
    /// already share one. Skipped entirely when nothing is ready, since most
    /// beacon ticks find no deferred aggregate and a scan has nothing to serve.
    fn drain_deferred_aggregates(&mut self) {
        let config = self.store.config();
        let current_slot = fork_choice::get_current_slot(&self.store, &config);
        let current_epoch = fork_choice::get_current_store_epoch(&self.store, &config);

        let finalized_slot = self
            .store
            .latest_finalized()
            .expect("finalized checkpoint exists")
            .slot;
        self.beacon_aggregates.prune(current_epoch, finalized_slot);

        let ready = self.beacon_aggregates.take_ready(current_slot);
        if !ready.is_empty() {
            let index = self.store.block_index();
            for entry in ready {
                // Re-checked rather than trusted from when it was held: an
                // aggregate applied in the meantime may already cover this one, and
                // that is the whole point of the gate.
                if let Some(dropped) = self.beacon_aggregates.already_covered(&entry.aggregate) {
                    metrics::inc_beacon_aggregate_outcome(dropped.label());
                    continue;
                }
                self.apply_beacon_aggregate(
                    &entry.aggregate,
                    &entry.attesting_indices,
                    &index,
                    None,
                );
            }
        }

        metrics::update_beacon_aggregates_deferred(self.beacon_aggregates.deferred_len());
    }

    /// Re-run beacon fork choice, write the head it finds, and republish the
    /// gauge, without telling the execution client about it.
    ///
    /// The half of [`Self::recompute_beacon_head`] that touches only this
    /// node's own store. Split out because [`Self::apply_forkchoice_verdict`]
    /// runs *inside* `forkchoiceUpdated`'s own response handling and must not
    /// re-enter the call it is answering; the execution client hears about the
    /// new head on the next cascade or tick, the same cadence every other head
    /// move is announced on.
    ///
    /// A failure here means fork choice could not find a head (for instance
    /// every known block is unjustifiable), which is a condition to log and
    /// wait out, not a reason to crash a follower.
    ///
    /// Also the beacon sync gate's one judge, since the gate reads the head:
    /// every tick, arrival and envelope release ends here through
    /// [`Self::recompute_beacon_head`], and so does an `INVALID`
    /// `forkchoiceUpdated` verdict that moves the head back, which would
    /// otherwise leave the gate judging a head that no longer is. Judged off
    /// the head read here rather than reading it again: on beacon that read is
    /// a whole-block decode.
    pub(crate) fn update_head_from_fork_choice(&mut self) -> HeadTimings {
        self.update_head_keeping_index().0
    }

    /// [`Self::update_head_from_fork_choice`], also handing back the
    /// [`ethlambda_storage::Store::block_index`] the head computation walked,
    /// so the Fast Confirmation Rule run right after it does not scan
    /// `LiveChain` again.
    fn update_head_keeping_index(&mut self) -> (HeadTimings, HashMap<H256, (u64, H256)>) {
        let _timing = metrics::time_beacon_head_compute();
        let mut timings = HeadTimings {
            head_start: Some(Instant::now()),
            ..HeadTimings::default()
        };
        let config = self.store.config();
        let index = self.store.block_index();
        if let Err(err) = fork_choice::get_head_with_index(&mut self.store, &config, &index) {
            // An invalidated justified checkpoint reaches here:
            // `filter_block_tree` fails its `block_root in store.blocks` assert
            // once the justified root's row is gone. `optimistic-sync.md`
            // sanctions alerting and refusing rather than degrading, which is
            // what this does: the head simply does not move.
            // A persisting condition, so an incident: logged at ERROR when it
            // opens and as a reminder while it lasts, not once a slot.
            ethlambda_logging::IncidentTracker::global().open_or_update(
                HEAD_INCIDENT_CODE,
                HEAD_INCIDENT_SCOPE,
                "failed",
                &format!("fork choice could not compute a head: {err}"),
                "keep the flight recorder dump in <log.dir>/incidents/ and report it; a fresh --data-dir with checkpoint sync recovers · run `ethlambda explain E-FORK-001`",
            );
            timings.head_end = Some(Instant::now());
            timings.head_failed = true;
            // The head did not move, but the clock did. Judged on the head
            // slot judged last, which takes no decode of the head block.
            let head_slot = self
                .store
                .judged_head_slot()
                .or_else(|| self.known_head_slot());
            self.judge_sync_status(self.wall_clock_slot(), head_slot);
            return (timings, index);
        }
        timings.head_end = Some(Instant::now());
        timings.head_ok = true;
        ethlambda_logging::IncidentTracker::global().resolve(
            HEAD_INCIDENT_CODE,
            HEAD_INCIDENT_SCOPE,
            "fork choice computed a head again",
        );
        // The Beacon API's fork-choice debug routes read this picture rather
        // than the cached weights themselves, so no request ever takes the
        // scratch lock for a rebuild. One copy of the live window per head
        // computation, taken while the weights the walk just read are fresh.
        self.store.publish_fork_choice_snapshot(&index);
        let head = self.store.beacon_head();
        if let Some((head_slot, _)) = head {
            metrics::update_head_slot(head_slot);
        }
        self.pin_head_shufflings(head);
        self.judge_sync_status(self.wall_clock_slot(), head.map(|(slot, _)| slot));
        (timings, index)
    }

    /// Run the Fast Confirmation Rule once and publish its `fast_confirmation`
    /// event, from the head fork choice just recorded.
    ///
    /// Skipped, and the rule reset ([`Store::reset_fast_confirmation`]), while
    /// the head is more than [`events::HEAD_EVENT_RECENCY_SLOTS`] behind the
    /// wall clock: the rule assumes synchrony from the start of the previous
    /// slot, a catching-up node has none, and its stored heads would be stale
    /// (and eventually pruned). Same staleness gate as the `head` event.
    ///
    /// Also skipped once the slot's attestation deadline has passed (a tick
    /// held up behind a long import, say): the specification requires
    /// `update_fast_confirmation_variables` to run before
    /// `get_attestation_due_ms` into the slot. The slot then has no run, and
    /// the next one starts over (see `fast_confirmation::run_fast_confirmation`,
    /// which also logs that). A failed run is logged and the event withheld,
    /// and the rule is reset.
    ///
    /// `index` is the [`ethlambda_storage::Store::block_index`] the head
    /// computation just walked, handed on so the run does not scan again.
    fn run_fast_confirmation(&mut self, index: HashMap<H256, (u64, H256)>) {
        let Some((head_slot, head_root)) = self.store.beacon_head() else {
            return;
        };
        if head_slot + events::HEAD_EVENT_RECENCY_SLOTS < self.wall_clock_slot() {
            self.store.reset_fast_confirmation();
            return;
        }
        let config = self.store.config();
        // Read now, after the head computation, rather than at the tick: the
        // variables are updated by the run below.
        let slot = fork_choice::get_current_slot(&self.store, &config);
        // This slot already had its run (a tick that fired while the store
        // clock still read the slot before). Checked before the deadline,
        // which for that earlier slot has long passed and would be reported
        // as a late run.
        if self.store.fast_confirmation_slot() == Some(slot) {
            return;
        }
        let deadline_ms = config
            .genesis_time_ms()
            .saturating_add(slot.saturating_mul(config.slot_duration_ms))
            .saturating_add(fork_choice::get_attestation_due_ms(
                compute_epoch_at_slot(slot),
                &config,
            ));
        let now_ms = unix_now_ms();
        if now_ms >= deadline_ms {
            warn!(
                %slot,
                late_ms = now_ms - deadline_ms,
                "Skipping this slot's fast confirmation run: past the attestation deadline; \
                 the next slot's run starts over"
            );
            return;
        }
        let result = {
            let _timing = metrics::time_beacon_fast_confirmation();
            fast_confirmation::run_fast_confirmation_with_index(
                &self.store,
                &config,
                head_root,
                index,
            )
        };
        match result {
            Ok(Some(confirmation)) => self.events.publish_fast_confirmation(
                confirmation.block,
                confirmation.slot,
                confirmation.current_slot,
            ),
            // Already answered above; the run checks again for its other
            // callers.
            Ok(None) => {}
            Err(err) => warn!(%err, "Fast confirmation run failed; falling back to finalized"),
        }
    }

    /// Point the committee cache's eviction at the head fork choice just
    /// recorded, so the shufflings that head's children will ask for are
    /// never the ones a full cache drops; see `CommitteeCache::update_head`.
    ///
    /// Reads the head's post-state from the store's state cache only, never
    /// reconstructing it: pinning only steers which entry a full cache evicts,
    /// and the head is almost always a block this node just imported, whose
    /// post-state `insert_state` left resident. A head whose state is no
    /// longer cached (a reorg back to an old block) keeps the previous head's
    /// pinning until a later head is resident, which at worst lets one of its
    /// shufflings be evicted and rebuilt, never serves a wrong committee.
    fn pin_head_shufflings(&mut self, head: Option<(u64, H256)>) {
        let Some((_, head_root)) = head else {
            return;
        };
        let committees = self.store.committee_cache();
        if committees.head_root() == Some(head_root) {
            return;
        }
        if let Some(head_state) = self.store.cached_state(CacheKey::BlockState(head_root)) {
            committees.update_head(head_root, &head_state);
        }
    }

    /// Tell the execution client where the chain's head, safe and finalized
    /// blocks are.
    ///
    /// Sent once per cascade and once per tick, not once per block: the caller
    /// already runs after the cascade has drained. Sent even when nothing moved,
    /// because an execution client doing state sync needs to keep being fed a
    /// recent head or its sync cannot converge.
    ///
    /// The response carries a `PayloadStatusV1` of its own, which is the channel
    /// by which a block imported on `SYNCING` later becomes `VALID` or is found
    /// to be `INVALID`.
    async fn notify_forkchoice_updated(&mut self) -> Option<(Instant, Instant)> {
        let client = self.engine.clone()?;
        let (_head_slot, head_root) = self.store.beacon_head()?;

        // A gloas head is ambiguous without its payload status (FULL names the
        // revealed payload, EMPTY the one before), and a head whose status has
        // not been computed yet is skipped. The plan also carries the hashes
        // for a pre-gloas head, which keeps its own cached payload hash;
        // `None` there means a follower still on its checkpoint anchor.
        let plan = beacon_payloads::forkchoice_plan(&self.store, head_root)?;
        let state = plan.state;
        let gloas = plan.gloas;

        // `head_root` stays valid across the await: this is a single-threaded
        // actor, so no other message is handled until this one returns. An
        // `Invalidated` verdict leaves `KEY_HEAD` and `Table::BlockRoots`
        // naming roots whose `LiveChain` rows are gone, which is a stale store
        // and not merely a stale gauge: the req/resp handlers advertise the
        // head in `Status` and serve blocks out of `BlockRoots`. Which is why
        // `apply_forkchoice_verdict` recomputes the head itself rather than
        // leaving it to the next tick.
        let start = Instant::now();
        // V4 from gloas on: it carries the custody columns the execution
        // client must keep. The follower sends `null` attributes either way.
        let response = if gloas {
            let custody = CustodyColumns::from_indices(self.custody_columns.iter().copied());
            client.forkchoice_updated_v4(&state, custody).await
        } else {
            client.forkchoice_updated(&state).await
        };
        let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
        ethlambda_logging::observe::engine_forkchoice(elapsed_ms, response.is_ok());
        let corr_id = ethlambda_logging::block_corr_id(&format!("{head_root:x}"));
        match response {
            Ok(status) => {
                debug!(
                    corr_id = %corr_id,
                    status = ?status.status,
                    fcu_ms = elapsed_ms,
                    "forkchoiceUpdated answered"
                );
                self.apply_forkchoice_verdict(head_root, state.head_block_hash, gloas, &status);
                // A verdict can mark the head validated, or optimistic again,
                // without moving it: no view diff would tell the vitals.
                events::observe_head_optimism(&self.store);
            }
            Err(err) => warn!(
                code = "W-EL-001",
                corr_id = %corr_id,
                http_status = err.http_status(),
                err = %err.local_summary(),
                el_error = err.remote_text(),
                "forkchoiceUpdated failed"
            ),
        }
        Some((start, Instant::now()))
    }

    /// Apply a `forkchoiceUpdated` response to the optimistic bookkeeping.
    ///
    /// `VALID` clears the head and every optimistic ancestor; `INVALID` cuts the
    /// condemned branch out of fork choice. `SYNCING` and `ACCEPTED` say the
    /// execution client is still working: a head already optimistic stays so,
    /// and a pre-gloas head with no `VALID` verdict on record is marked
    /// optimistic again ([`Self::remark_unvalidated_head`]), which puts the
    /// validator duty endpoints back to refusing it.
    ///
    /// For a gloas head the verdict is about `head_hash`, which names a payload
    /// rather than a block: the head's own (FULL) or an ancestor's (EMPTY). It
    /// is resolved to the block carrying that payload first, and an `INVALID`
    /// verdict then takes that payload's FULL node and what builds on it, not
    /// the block (see `beacon_payloads`).
    fn apply_forkchoice_verdict(
        &mut self,
        head_root: H256,
        head_hash: H256,
        gloas: bool,
        status: &EnginePayloadStatus,
    ) {
        if gloas {
            self.apply_gloas_forkchoice_verdict(head_root, head_hash, status);
            return;
        }
        match beacon_engine::verdict(status) {
            fork_choice::PayloadValidity::Validated => {
                fork_choice::mark_validated(&mut self.store, head_root);
            }
            fork_choice::PayloadValidity::Invalidated { latest_valid_hash } => {
                let index = self.store.block_index();
                let parent_root = index
                    .get(&head_root)
                    .map(|(_slot, parent)| *parent)
                    .unwrap_or(H256::ZERO);
                let condemned = fork_choice::resolve_invalid_block(
                    &self.store,
                    &index,
                    head_root,
                    parent_root,
                    latest_valid_hash,
                );
                // Unlike the `newPayload` path, `head_root` *is* in the index
                // here: this verdict is about a block already imported, which is
                // why an invalidation reached through `forkchoiceUpdated` can
                // remove the head itself rather than only its descendants.
                let removed = fork_choice::invalidate_subtree(&mut self.store, condemned);
                error!(
                    code = "E-EL-001",
                    condemned = %ShortRoot(&condemned.0),
                    removed,
                    corr_id = %ethlambda_logging::block_corr_id(&format!("{head_root:x}")),
                    "Execution client invalidated the head's branch"
                );

                // The rows are gone from fork choice, but `KEY_HEAD` and
                // `Table::BlockRoots` still name them, and the p2p req/resp
                // handlers read both: `Status` would advertise the
                // invalidated root, and `BlocksByRange`/`BlocksByRoot` would
                // serve the invalidated block to peers, until the next tick or
                // cascade recomputed the head. Do it here instead, so no peer
                // is handed a block this node has just refused.
                //
                // Head only, deliberately not `recompute_beacon_head`: this
                // runs inside `forkchoiceUpdated`'s own response handling, and
                // announcing the new head from here would re-enter the call
                // being answered.
                if removed > 0 {
                    self.update_head_from_fork_choice();
                }
            }
            fork_choice::PayloadValidity::Optimistic => self.remark_unvalidated_head(head_root),
            fork_choice::PayloadValidity::NotRequired => {}
        }
    }

    /// Mark the head optimistic again on a `SYNCING`/`ACCEPTED` answer when
    /// nothing says its payload was validated.
    ///
    /// The marker is normally already there: import put it there, and a
    /// resume rebuilds it from the persisted verdicts. A head can still lack
    /// both, as in a data directory written before verdicts were persisted
    /// and resumed while its head was optimistic, and without the marker it
    /// reads as validated: validator duties would be served for a payload the
    /// execution client has not validated (`optimistic-sync.md`, "Validator
    /// assignments"). A `VALID` verdict is never taken back, so a head the
    /// execution client vouched for before stays validated whatever it
    /// answers while it resyncs.
    fn remark_unvalidated_head(&mut self, head_root: H256) {
        if self.store.is_beacon_optimistic(head_root) {
            return;
        }
        if matches!(
            self.store.api_execution_verdict(&head_root),
            Ok(Some(ExecutionVerdict::Valid))
        ) {
            return;
        }
        // Read off the block's row, not `block_index`, which scans every
        // `LiveChain` row to answer for one block.
        let slot = self
            .store
            .stored_block_slot(&head_root)
            .inspect_err(|err| warn!(%err, "Failed to read the head block's slot"));
        let Ok(Some(slot)) = slot else {
            return;
        };
        warn!(
            code = "W-EL-002",
            %slot,
            head_root = %ShortRoot(&head_root.0),
            corr_id = %ethlambda_logging::block_corr_id(&format!("{head_root:x}")),
            "Execution client has not validated the head's payload; marking it optimistic"
        );
        self.store.insert_beacon_optimistic_root(head_root, slot);
    }

    /// Try to process a single block. If its parent state is missing, store it
    /// as pending. On success, collect any unblocked children into `queue` for
    /// the caller to process next (iteratively, avoiding deep recursion).
    ///
    /// `None` is every route that does not reach [`Self::process_block`]: a
    /// block discarded as final or early, one parked on a missing parent, or
    /// one whose import failed outright. What they have in common is that this
    /// block is either already tracked somewhere else or deliberately gone, so
    /// nothing upstream should put it back. `Some` is `process_block`'s own
    /// verdict, which is the only case that distinguishes "imported" from
    /// "dropped with nothing left holding it".
    async fn process_or_pend_block(
        &mut self,
        signed_block: SignedBeaconBlock,
        mut timings: ImportTimings,
        queue: &mut VecDeque<(SignedBeaconBlock, ImportTimings)>,
    ) -> Option<ImportOutcome> {
        let slot = signed_block.slot();
        let block_root = signed_block.message_hash_tree_root();
        // The first block a cascade processes is the one that arrived.
        self.cascade_telemetry
            .arrival
            .get_or_insert((slot, block_root));
        let parent_root = signed_block.parent_root();
        let proposer = signed_block.proposer_index();
        timings.guards_start = Some(Instant::now());

        // Asked before the parent check, so that an absent `columns_wait` row
        // can be read two ways rather than one: the columns were never
        // missing, or they landed while this block was held for its parent.
        // Beacon-only, and only on the first pass, since a later pass would
        // answer for a different moment than the one the field names.
        if timings.da_complete_on_arrival.is_none() && !self.custody_columns.is_empty() {
            timings.da_complete_on_arrival = Some(self.custody_columns_present(slot, &block_root));
        }

        // Never process blocks at or below the finalized slot — they are
        // already part of the canonical chain and cannot affect fork choice.
        // Discard any pending children: since we won't process this block,
        // children referencing it as parent would remain stuck indefinitely.
        let latest_finalized_slot = self
            .store
            .latest_finalized()
            .expect("Error: Latest finalized checkpoint does not exist")
            .slot;
        if slot <= latest_finalized_slot {
            self.discard_orphaned_blocks([block_root], latest_finalized_slot);
            return None;
        }

        // Beacon: a block whose post-state is already here needs no work.
        // `fork_choice::on_block` also returns early on a root that already
        // has a post-state now (`Store::has_state`, the specification's own
        // `store.blocks` guard, mapped onto what that membership means here;
        // see that call site's own doc for why `has_block` alone is the
        // wrong check), so calling it again costs little more than that one
        // lookup. This check still
        // matters because `on_block` answers a bare `Ok(())` either way, with
        // no signal that nothing happened, while this call site needs to
        // collect the root's pending children and answer
        // `ImportOutcome::Imported` regardless of which delivery actually did
        // the importing. Before `on_block` had its own guard, that
        // distinction was also a real cost: on mainnet 2026-09-08, a
        // re-delivery recomputing the whole post-state was 37 of 116 imports,
        // a third of the actor's import budget. Children are still collected:
        // this root did import, so anything pending on it is ready whether or
        // not this delivery is the one that imported it. Beacon-only, because
        // lean's `store::on_block` has its own already-imported early return.
        if self.store.chain() == Chain::Beacon
            && self
                .store
                .has_state(&block_root)
                .expect("DB read should succeed")
        {
            debug!(
                %slot,
                block_root = %ShortRoot(&block_root.0),
                "Skipping a beacon block already in the store"
            );
            self.collect_pending_children(block_root, queue);
            return Some(ImportOutcome::Imported);
        }

        // Lean rejects a block for a slot that has not started outright,
        // mirroring the attestation time check in `validate_attestation_data`
        // with the same whole-slot-margin reasoning: a wider bound would let
        // an adversary pre-publish next-slot blocks ahead of any honest
        // proposer. Beacon holds one instead, and does it at arrival rather
        // than here (see `Handler<NewBlock>`), so nothing reaching this point
        // on that chain is still early.
        if self.store.chain() == Chain::Lean {
            let block_start_interval = slot.saturating_mul(INTERVALS_PER_SLOT);
            let store_time = self.store.intervals_since_genesis();
            if block_start_interval > store_time + GOSSIP_DISPARITY_INTERVALS {
                warn!(
                    %slot,
                    store_time,
                    proposer,
                    block_root = %ShortRoot(&block_root.0),
                    parent_root = %ShortRoot(&parent_root.0),
                    "Rejecting block: slot is too far in future"
                );
                self.discard_pending_subtree(block_root);
                return None;
            }
        }

        // Check if parent state exists before attempting to process. A lookup
        // that fails refuses this delivery rather than panicking the actor:
        // with no answer, neither parking the block nor running its
        // transition is safe.
        let parent_has_state = match self.store.has_state(&parent_root) {
            Ok(has_state) => has_state,
            Err(err) => {
                warn!(
                    %slot,
                    proposer,
                    block_root = %ShortRoot(&block_root.0),
                    parent_root = %ShortRoot(&parent_root.0),
                    %err,
                    "Refusing a block: could not tell whether its parent has a post-state"
                );
                if self.store.chain() == Chain::Beacon {
                    metrics::inc_beacon_blocks_refused_before_transition(
                        "parent_state_read_failed",
                    );
                }
                return None;
            }
        };
        if !parent_has_state {
            // A block or parent already known to be orphaned settles this
            // block with a set lookup, ahead of the precheck's signature work:
            // its root commits to that parent, so no copy of it, validly
            // signed or not, can ever be imported. The block's own root is
            // asked too because the set is bounded: it can have evicted the
            // parent while still holding the block, and a block whose parent
            // was rejected before it was stored has no row to walk to.
            if self.rejected_orphans.contains(&block_root)
                || self.rejected_orphans.contains(&parent_root)
            {
                self.reject_orphan_chain(slot, block_root, parent_root, &[], latest_finalized_slot);
                return None;
            }
            if self.store.chain() == Chain::Beacon
                && let Err(err) =
                    self.precheck_before_waiting(&signed_block, block_root, Wait::Parent)
            {
                warn!(
                    %slot,
                    proposer,
                    block_root = %ShortRoot(&block_root.0),
                    parent_root = %ShortRoot(&parent_root.0),
                    %err,
                    "Refusing a block before it waits for its parent"
                );
                // Only this copy is refused. A block's root does not commit
                // to its signature, so anything parked on this root keeps
                // waiting for a validly signed copy, as it does after a
                // failed import; discarding it would let any peer that
                // answers with a garbled signature drop a parked chain.
                return None;
            }
            timings.guards_end = Some(Instant::now());
            timings.parent_wait_start = timings.parent_wait_start.or(timings.guards_end);

            // Resolve the actual missing ancestor by walking the chain. A stale entry
            // can occur when a cached ancestor was itself received and became pending
            // with its own missing parent — the children still point to the old value.
            //
            // An entry also goes stale the other way: the recorded ancestor gets a
            // post-state while a block between it and this one is still missing,
            // e.g. one dropped for lack of an execution verdict after its parent
            // imported. Following it would land on an imported block, which the
            // DB walk below re-queues as a no-op, so the real gap would never be
            // retried or requested. Stop there; the DB walk finds the gap.
            let mut missing_root = parent_root;
            while !self.rejected_orphans.contains(&missing_root)
                && let Some(&ancestor) = self.pending_block_parents.get(&missing_root)
            {
                if self
                    .store
                    .has_state(&ancestor)
                    .expect("DB read should succeed")
                {
                    break;
                }
                missing_root = ancestor;
            }
            // The ancestor this block records as the one it waits on.
            let waits_on = missing_root;

            // Walk up through DB: if missing_root is already stored from a previous
            // session, the actual missing block is further up the chain.
            // Nothing is stored or registered until the walk ends, so a chain
            // that turns out to be orphaned leaves no row or index entry
            // behind for a later block to walk through again.
            // Note: this loop always terminates — blocks reference parents by hash,
            // so a cycle would require a hash collision. `block_entry` reads just
            // the two fields this walk needs and decodes per chain, unlike
            // `get_block_header`, which is lean-only.
            let mut walked = Vec::new();
            let parent_ready = loop {
                // Known orphaned already: settled before its row is read.
                if self.rejected_orphans.contains(&missing_root) {
                    self.reject_orphan_chain(
                        slot,
                        block_root,
                        missing_root,
                        &walked,
                        latest_finalized_slot,
                    );
                    return None;
                }
                let Some((ancestor_slot, ancestor_parent_root)) =
                    self.store.block_entry(&missing_root)
                else {
                    break false;
                };
                // A stored ancestor at or below the finalized slot is never
                // imported (see the finalized-slot check above), so nothing
                // built on it can be either. Its row outlives the finality
                // sweep that took it out of the parent-wait indexes, and that
                // sweep looks again only once finality moves, so registering
                // it here would leave it and everything on it parked with
                // nothing to release them.
                if ancestor_slot <= latest_finalized_slot {
                    self.reject_orphan_chain(
                        slot,
                        block_root,
                        missing_root,
                        &walked,
                        latest_finalized_slot,
                    );
                    return None;
                }
                if self
                    .store
                    .has_state(&ancestor_parent_root)
                    .expect("DB read should succeed")
                {
                    break true;
                }
                // Block exists but parent doesn't have state — registered as
                // pending below so the cascade works when the true ancestor
                // arrives
                walked.push((missing_root, ancestor_parent_root));
                missing_root = ancestor_parent_root;
            };

            debug!(
                %slot,
                block_root = %ShortRoot(&block_root.0),
                parent_root = %ShortRoot(&parent_root.0),
                "Block parent missing, storing as pending"
            );
            self.hold_timings(block_root, timings);
            self.pending_block_parents.insert(block_root, waits_on);

            // Persist block data to DB (no LiveChain entry — invisible to fork choice)
            self.store
                .insert_pending_block(block_root, signed_block)
                .expect("DB insert should succeed");

            // Store only the H256 reference in memory
            self.pending_blocks
                .entry(parent_root)
                .or_default()
                .insert(block_root);
            for (root, ancestor_parent_root) in walked {
                self.pending_blocks
                    .entry(ancestor_parent_root)
                    .or_default()
                    .insert(root);
                self.pending_block_parents
                    .insert(root, ancestor_parent_root);
            }

            if !parent_ready {
                // Request the actual missing block from network
                self.request_missing_block(missing_root);
                return None;
            }

            // Held for its custody columns: its parent has a state
            // because it already reached the availability gate, and
            // re-importing it would only hold it again. Its release
            // (`release_block_if_columns_complete`) is what imports it
            // and cascades to this block through `pending_blocks`.
            // Without this, every child of a held block re-ran its
            // import: on a mainnet follower's first range batch after
            // a checkpoint sync, the 68 blocks behind the first one
            // re-held it 68 times over 54 s while its columns were
            // already on their way.
            if self.blocks_awaiting_columns.contains_key(&missing_root)
                || self.envelopes.is_block_held(&missing_root)
            {
                return None;
            }
            // Parent state available — enqueue for processing, cascade
            // handles the rest via the outer loop.
            let fetched = self
                .store
                .get_signed_block(&missing_root)
                .expect("header and parent state exist, so the full signed block must too")
                .unwrap();
            // A block taken back out of storage has no arrival to
            // report, so its clock starts at the moment it was taken.
            let mut fetched_timings =
                self.held_timings.remove(&missing_root).unwrap_or_else(|| {
                    let mut fresh = ImportTimings::starting_now();
                    // The arrival's source, except that only the
                    // block a by-root answer carried counts as
                    // fetched by root: this ancestor was not, so no
                    // block waiting on it may veto it
                    // (`refuse_before_transition`).
                    fresh.source = timings.source.map(|source| match source {
                        BlockSource::ByRoot => BlockSource::Sync,
                        source => source,
                    });
                    fresh
                });
            fetched_timings.parent_wait_end = Some(Instant::now());
            queue.push_back((fetched, fetched_timings));
            return None;
        }

        // Beacon: judged before its state transition runs, which advances the
        // parent's state slot by slot to this block's slot before it checks
        // anything about the block itself.
        if self.store.chain() == Chain::Beacon
            && let Some(reason) =
                self.refuse_before_transition(&signed_block, block_root, timings.source)
        {
            metrics::inc_beacon_blocks_refused_before_transition(reason);
            return None;
        }

        // A gloas block built on its parent's FULL node cannot be imported
        // until that parent's envelope is verified (`on_block` asserts
        // `is_payload_verified`). Held until the envelope arrives rather than
        // failed, since it is a block the network accepted. `None`: the
        // payload queue is now responsible for it.
        if self.parent_payload_unverified(&signed_block) {
            timings.guards_end = Some(Instant::now());
            self.hold_block_for_parent_payload(signed_block, timings);
            return None;
        }

        // Parent exists, proceed with processing. Clone the block so we
        // can run post-import reaggregation against its merged proof —
        // `process_block` consumes the original for the storage layer.
        //
        // Only when that pass will actually run: a beacon block carries no
        // lean attestations to reaggregate, and a backfilling node discards
        // the result rather than spamming gossip with it, so cloning either
        // one would be a whole block body copied and dropped unread. Beacon
        // bodies carry an execution payload, which makes that the largest
        // single allocation on the import path.
        let block_for_reaggregate = match &signed_block {
            SignedBeaconBlock::Lean(lean_block) if self.sync_status.duties_allowed() => {
                Some(lean_block.clone())
            }
            _ => None,
        };
        timings.guards_end = Some(Instant::now());
        let attestations = match &signed_block {
            SignedBeaconBlock::Lean(lean) => lean.message.body.attestations.len(),
            _ => 0,
        };
        let (timings, outcome) = self.process_block(signed_block, timings).await;
        let summary = self.log_import_report(slot, block_root, attestations, &outcome, timings);
        match outcome {
            Ok(ImportOutcome::Imported) => {
                self.log_block_imported(slot, proposer, block_root, parent_root, &summary);
                // After the block's own import log, so the banner follows the
                // block it marks.
                self.glamsterdam_banner.on_block_imported(
                    &self.store,
                    slot,
                    block_root,
                    parent_root,
                );

                // The proposer acted in this block's epoch, for the Beacon
                // API's liveness endpoint. Recorded here rather than where
                // gossip accepts a block, so a block that arrived by range
                // sync or through this node's own API counts too.
                if self.store.chain() == Chain::Beacon {
                    let epoch = ethlambda_types::beacon::signing::compute_epoch_at_slot(slot);
                    self.store.observed_liveness().record(epoch, proposer);
                }

                // Recover per-attestation single-message aggregates from the
                // block's merged multi-message aggregate and fold them into
                // the local pool. `Some` only for a lean block imported while
                // in sync, which is what selects this pass; see the clone
                // above.
                if let Some(ref lean_block) = block_for_reaggregate {
                    self.run_reaggregate_from_block(lean_block);
                }

                // Enqueue any pending blocks that were waiting for this parent
                self.collect_pending_children(block_root, queue);

                // This root now has a post-state, which is the one thing every
                // sidecar parked under it was waiting for.
                self.drain_sidecars_awaiting_parent(block_root);
                // And every vote for it the p2p layer is holding.
                self.announce_block_state_ready(block_root);

                // An envelope that arrived ahead of this block can be judged now.
                self.note_block_imported_for_envelope(block_root);

                Some(ImportOutcome::Imported)
            }
            // A hold writes no post-state, so nothing pending on this root is
            // actually unblocked yet. Calling `collect_pending_children` here
            // regardless, as a bare `Ok(())` from `process_block` used to make
            // this arm do, re-queues children that can only pend again. It
            // was an infinite cycle, with no yield point, while a child's
            // ancestor walk (see the "Block parent missing" branch above)
            // still re-fetched and re-enqueued a held block: that walk now
            // stops at a block in `blocks_awaiting_columns`, but collecting
            // here would still be work for nothing.
            // `release_block_if_columns_complete` is what reaches
            // `collect_pending_children` for real, once this root actually
            // has a post-state to unblock anything with.
            Ok(ImportOutcome::Held) => {
                debug!(
                    %slot,
                    block_root = %ShortRoot(&block_root.0),
                    "Block held pending its custody columns; nothing pending on it is unblocked yet"
                );

                Some(ImportOutcome::Held)
            }
            Err(err) => {
                warn!(
                    %slot,
                    proposer,
                    block_root = %ShortRoot(&block_root.0),
                    parent_root = %ShortRoot(&parent_root.0),
                    %err,
                    "Failed to process block"
                );

                // Deliberately not `Held`: an import that failed on this
                // block's own contents fails the same way every time it is
                // retried, so re-driving it once a slot until finality evicts
                // it would buy a state transition per slot and nothing else.
                None
            }
        }
    }

    /// Run the post-import reaggregation pass and publish the resulting
    /// aggregates when this node is in the aggregator role. Lean-only: the
    /// caller only invokes this for a [`SignedBeaconBlock::Lean`] import.
    fn run_reaggregate_from_block(&mut self, signed_block: &SignedBlock) {
        let aggregates = reaggregate::reaggregate_from_block(&mut self.store, signed_block);
        if aggregates.is_empty() {
            return;
        }
        let count = aggregates.len();
        let is_aggregator = self.lean().aggregator.is_enabled();
        info!(
            count,
            is_aggregator, "Reaggregated block-borne attestations"
        );
        if !is_aggregator {
            return;
        }
        let Some(ref p2p) = self.p2p else {
            return;
        };
        for aggregate in aggregates {
            let _ = p2p
                .publish_aggregated_attestation(aggregate)
                .inspect_err(|err| warn!(%err, "Failed to publish reaggregated attestation"));
        }
    }

    /// Ask the network for a block this node is missing an ancestor of.
    ///
    /// Chain-agnostic, and deliberately so: the request carries a root and
    /// what is missing under it, and the p2p layer picks the protocol from the
    /// wire it already speaks, so neither this method nor the actor protocol
    /// grows a chain argument. Deduplication is the p2p layer's too, keyed on
    /// the root.
    fn request_missing_block(&mut self, block_root: H256) {
        if let Some(ref p2p) = self.p2p {
            let _ = p2p
                .fetch_block(FetchRequest {
                    block_root,
                    needs_block: true,
                    needs_envelope: false,
                    // Nothing to name: a block this node has never seen has
                    // told it nothing about what it committed to.
                    columns: Vec::new(),
                })
                .inspect(|_| {
                    debug!(
                        block_root = %ShortRoot(&block_root.0),
                        "Requested missing block from network"
                    )
                })
                .inspect_err(
                    |err| error!(%block_root, %err, "Failed to send FetchBlock message to P2P"),
                );
        }
    }

    /// Ask the network for the custody columns of a block this node already has.
    ///
    /// The partner of [`Self::request_missing_block`], and the reason
    /// `needs_block` is a field of its own rather than "the column list is
    /// empty": the block is in this node's DB, so asking for it again would put
    /// a redundant by-root lookup on the wire behind every column request.
    fn request_missing_columns(&self, block_root: H256, missing: Vec<u64>) {
        if let Some(ref p2p) = self.p2p {
            let request = FetchRequest {
                block_root,
                needs_block: false,
                needs_envelope: false,
                columns: missing,
            };
            let _ = p2p.fetch_block(request).inspect_err(
                |err| error!(%block_root, %err, "Failed to request a held block's missing data columns"),
            );
        }
    }

    /// Tell the p2p layer `block_root` has a post-state now, so the votes for
    /// it that arrived while it was still importing can be checked.
    ///
    /// Beacon only: lean gossip has no verdicts to hold.
    pub(crate) fn announce_block_state_ready(&self, block_root: H256) {
        if self.store.chain() != Chain::Beacon {
            return;
        }
        if let Some(ref p2p) = self.p2p {
            let _ = p2p.block_state_ready(block_root).inspect_err(
                |err| error!(%block_root, %err, "Failed to tell the p2p layer a block's state is ready"),
            );
        }
    }

    /// Move pending children of `parent_root` into the work queue for iterative
    /// processing. This replaces the old recursive `process_pending_children`.
    fn collect_pending_children(
        &mut self,
        parent_root: H256,
        queue: &mut VecDeque<(SignedBeaconBlock, ImportTimings)>,
    ) {
        let Some(child_roots) = self.pending_blocks.remove(&parent_root) else {
            return;
        };

        debug!(
            parent_root = %ShortRoot(&parent_root.0),
            num_children = child_roots.len(),
            "Processing pending blocks after parent arrival"
        );

        for block_root in child_roots {
            // Clean up lineage tracking
            self.pending_block_parents.remove(&block_root);

            // Load block data from DB
            let Ok(Some(fetched)) = self.store.get_signed_block(&block_root) else {
                warn!(
                    block_root = %ShortRoot(&block_root.0),
                    "Pending block missing from DB, skipping"
                );
                continue;
            };

            let slot = fetched.slot();
            trace!(%parent_root, %slot, "Processing pending child block");

            // The parent's import is what ended this child's wait. Whatever
            // passes between here and the child being popped is the cascade's
            // own queueing, which is a separate row.
            let released = Instant::now();
            let mut timings = self
                .held_timings
                .remove(&block_root)
                .unwrap_or_else(ImportTimings::starting_now);
            timings.parent_wait_end = Some(released);
            timings.cascade_wait_start = Some(released);
            queue.push_back((fetched, timings));
        }
    }

    /// Whether a beacon block whose parent has a post-state is refused before
    /// its state transition runs, and if so why, as a fixed metric label.
    ///
    /// The transition advances the parent's state slot by slot to the
    /// block's slot (`process_slots`, an epoch transition at every boundary)
    /// before it checks the block's header or its proposer's signature. A
    /// block fetched by root carries whatever slot its sender chose, so one
    /// naming a slot thousands past its parent costs thousands of slot and
    /// epoch transitions before anything can refuse it. Two cheaper rules
    /// come first:
    ///
    /// - The pending blocks waiting on this one as their parent. A child at or
    ///   below this block's slot can never import on it (a block's slot must
    ///   be after its parent's), so that child and everything waiting on it
    ///   are dropped, whatever becomes of this block: such a child is invalid
    ///   by its own content, unlike one whose signature failed. One such
    ///   child cannot veto the block for the others: a block with any child
    ///   after it goes on. A block this node fetched by root
    ///   (`BlockSource::ByRoot`) that every child waiting on it contradicts
    ///   is not processed at all, since the children it was fetched for
    ///   cannot use it; were it a real block of the chain, the next child that
    ///   names it fetches it again, with no contradicting child left by then.
    ///   Any other block goes on once its contradicting children are dropped:
    ///   a gossiped one, its own gossip checks having judged it, and a
    ///   range-synced one (`BlockSource::Sync`), which was asked for by slot
    ///   rather than for any waiting child, so a child anyone can make up
    ///   naming it must not keep it out of the chain range sync is building.
    ///   A child whose slot cannot be read is left out of the count and kept
    ///   waiting: the cascade that releases it reads it again, and skips it
    ///   if that read fails too. Such a child may be one after the block, so
    ///   while any is waiting a fetched block is not refused either: refused,
    ///   it would leave that child parked with nothing asking for its parent.
    /// - A block more than one slot after its parent is judged by
    ///   [`precheck_block`] against the parent's post-state, the state its
    ///   transition starts from: its slot after the parent's, the proposer the
    ///   parent's lookahead fixed when it can say, a proposer the parent's
    ///   registry holds, and that proposer's signature. A validator added by
    ///   epoch processing on the way cannot be the proposer, since it cannot
    ///   be activated without finality moving, which no slot without a block
    ///   does. A block one slot after its parent crosses at most one epoch
    ///   boundary and is left to the transition's own checks, so the common
    ///   case pays no second signature check. A parent post-state that fails
    ///   to read refuses the block rather than letting its transition run
    ///   unchecked: the caller saw that state stored, so the block is not
    ///   lost, only this delivery of it.
    fn refuse_before_transition(
        &mut self,
        block: &SignedBeaconBlock,
        block_root: H256,
        source: Option<BlockSource>,
    ) -> Option<&'static str> {
        let slot = block.slot();
        if let Some(children) = self.pending_blocks.get(&block_root) {
            let mut after = 0usize;
            let mut unreadable = 0usize;
            let mut not_after = Vec::new();
            for child in children {
                // The slot alone, read without decoding the child: a child's
                // row that fails to read or does not name a slot costs that
                // child its say here, never this block's import.
                match self.store.stored_block_slot(child) {
                    Ok(Some(child_slot)) if child_slot > slot => after += 1,
                    Ok(Some(_)) => not_after.push(*child),
                    // Not in storage: `collect_pending_children` skips it.
                    Ok(None) => warn!(
                        %slot,
                        block_root = %ShortRoot(&block_root.0),
                        child_root = %ShortRoot(&child.0),
                        "A pending block waiting on this one has no stored row; leaving it out"
                    ),
                    Err(err) => {
                        unreadable += 1;
                        warn!(
                            %slot,
                            block_root = %ShortRoot(&block_root.0),
                            child_root = %ShortRoot(&child.0),
                            %err,
                            "Could not read the slot of a pending block waiting on this one; leaving it out"
                        );
                    }
                }
            }
            for child in &not_after {
                warn!(
                    %slot,
                    block_root = %ShortRoot(&block_root.0),
                    child_root = %ShortRoot(&child.0),
                    "Dropping a pending block that is not after the parent it waits for"
                );
                if let Some(children) = self.pending_blocks.get_mut(&block_root) {
                    children.remove(child);
                }
                self.pending_block_parents.remove(child);
                self.discard_pending_subtree(*child);
            }
            if self
                .pending_blocks
                .get(&block_root)
                .is_some_and(HashSet::is_empty)
            {
                self.pending_blocks.remove(&block_root);
            }
            if !not_after.is_empty()
                && after == 0
                && unreadable == 0
                && source == Some(BlockSource::ByRoot)
            {
                warn!(
                    %slot,
                    block_root = %ShortRoot(&block_root.0),
                    dropped_children = not_after.len(),
                    "Refusing a fetched block before its state transition: every block waiting on it is at or below its slot"
                );
                return Some("children_not_after_it");
            }
        }

        // The parent's post-state exists (the caller checked). One that does
        // not read back now refuses this delivery rather than letting the
        // transition run without the precheck below: the transition reads
        // the same state, and its multi-slot advance is what the precheck
        // exists to keep from running unchecked.
        let parent_root = block.parent_root();
        let parent_state = match self.store.get_state(&parent_root) {
            Ok(Some(state)) => state,
            Ok(None) => {
                warn!(
                    %slot,
                    block_root = %ShortRoot(&block_root.0),
                    parent_root = %ShortRoot(&parent_root.0),
                    "Refusing a block before its state transition: its parent's post-state is gone"
                );
                return Some("parent_state_missing");
            }
            Err(err) => {
                warn!(
                    %slot,
                    block_root = %ShortRoot(&block_root.0),
                    parent_root = %ShortRoot(&parent_root.0),
                    %err,
                    "Refusing a block before its state transition: its parent's post-state failed to read"
                );
                return Some("parent_state_read_failed");
            }
        };
        let parent_slot = parent_state.slot();
        if slot <= parent_slot.saturating_add(1) {
            return None;
        }
        let config = self.store.config();
        let verdict = precheck_block(block, block_root, Reference::Parent(&parent_state), &config);
        verdict.err().map(|err| {
            warn!(
                %slot,
                parent_slot,
                block_root = %ShortRoot(&block_root.0),
                %err,
                "Refusing a block before its state transition advances its parent's state"
            );
            err.label()
        })
    }

    /// Judge a beacon block by [`precheck_block`] before it is kept waiting,
    /// for its parent or for its custody columns.
    ///
    /// A waiting block is kept unjudged until what it waits for arrives, and
    /// a held one has its columns asked for again every slot until finality
    /// evicts it. Mainnet gossip carries altered copies of real blocks (a
    /// blob transaction re-encoded after signing, the original signature
    /// kept) whose root nobody signed and no peer has columns for, so a block
    /// that would fail its import is refused before it waits rather than
    /// after. Gossip validation already refuses those, but range sync and
    /// by-root fetches never pass through it.
    ///
    /// Judged against the parent's post-state when it waits for its columns
    /// (every rule), and against the head's when it waits for its parent (the
    /// signature only). A proposer the head state does not hold is let
    /// through to wait for its parent rather than refused: a node catching up
    /// after downtime has a head older than the validators registered since,
    /// and range sync parks every block behind a parent still held for its
    /// columns, so refusing would throw away real blocks and their parked
    /// descendants exactly when the node needs them. Only a signature the
    /// head state shows is forged refuses such a block. Gossip validation
    /// drops one instead (`gossip::block::queue_if_signed`), which costs a
    /// real block only its gossip delivery.
    fn precheck_before_waiting(
        &self,
        block: &SignedBeaconBlock,
        block_root: H256,
        wait: Wait,
    ) -> Result<(), PrecheckError> {
        let config = self.store.config();
        let reference_root = match wait {
            Wait::Parent => self.store.head().expect("the head row exists"),
            Wait::Columns => block.parent_root(),
        };
        // Both are post-states the store must have: the head's by the
        // invariant every head move keeps, the parent's because the caller
        // only asks once `has_state` said so.
        let reference_state = self
            .store
            .get_state(&reference_root)
            .expect("DB read should succeed")
            .expect("the reference block has a post-state");
        let reference = match wait {
            Wait::Parent => Reference::Recent(&reference_state),
            Wait::Columns => Reference::Parent(&reference_state),
        };
        let verdict = match (precheck_block(block, block_root, reference, &config), wait) {
            // See the doc comment: unanswerable, not forged.
            (Err(PrecheckError::UnknownProposer { .. }), Wait::Parent) => Ok(()),
            (verdict, _) => verdict,
        };
        verdict.inspect_err(|err| {
            metrics::inc_beacon_blocks_refused_before_waiting(err.label(), wait.label())
        })
    }

    /// Keep `block` until every column this node custodies for it has arrived.
    ///
    /// The same shape as a block held for a missing parent: the block itself is
    /// already in the DB, so only its root is remembered here, and the map is
    /// cleared by the finality eviction the pending path already performs.
    /// There is no timer on the block: the specification (`das-core.md`)
    /// leaves the timing question open, and what bounds the wait is the
    /// finality eviction, which drops a block finality has passed, and the
    /// availability boundary, past which a block is no longer gated.
    ///
    /// Nothing is asked for here for a block still at or ahead of
    /// `current_slot`. A block's columns are published alongside it, so a
    /// block that reaches the gate short of them almost always has the rest
    /// in flight on gossip, and asking peers at this moment races that
    /// delivery: the peers asked usually do not have the columns yet either,
    /// so they answer empty and burn the lookup's attempts. Measured on
    /// mainnet followers at the tip, gossip completed a held block within
    /// 0.3 s at p99, and every stored column came from gossip. Each arriving
    /// column releases the block through
    /// [`Self::release_block_if_columns_complete`]; whatever is still missing
    /// at the next slot's [`Self::redrive_held_blocks`] is asked for there.
    ///
    /// A block older than `current_slot` gets no such courtesy: whatever
    /// gossiped it did so long before this node held it, so there is no
    /// delivery left in flight to race, and asking immediately is strictly
    /// better than waiting out a redrive. Range-synced catch-up is exactly
    /// this case, since every synced block is already older than the slot it
    /// arrives in; leaving it to the redrive cadence instead made a follower
    /// recovering from a checkpoint sync import roughly one such block per
    /// slot.
    ///
    /// The execution client is asked for the block's blobs once, on the first
    /// hold of a fulu block that commits to any, is at most
    /// [`beacon_blobs::MAX_ASK_AGE_SLOTS`] behind `current_slot`, and whose
    /// proposer signature verifies against its parent's state (see
    /// [`beacon_blobs`]). Unlike the peer ask, that one is made at the tip:
    /// it asks no peer, so it burns no lookup attempt, and a hit hands the
    /// custody columns back through the same path gossip uses, so it just
    /// races gossip to complete the block. A block further behind (range
    /// sync's) is not asked about; its peer ask starts at once below.
    fn hold_block_for_columns(
        &mut self,
        block: SignedBeaconBlock,
        current_slot: u64,
        timings: ImportTimings,
    ) {
        let slot = block.slot();
        let block_root = block.message_hash_tree_root();

        let present = self
            .column_masks
            .get_or_load(&self.store, slot, &block_root);
        let missing = missing_from(present, &self.custody_columns);

        debug!(
            %slot,
            block_root = %ShortRoot(&block_root.0),
            missing = ?missing,
            "Holding block: its custody columns have not all arrived yet"
        );

        // Before the block is moved into the store. Only the first hold asks:
        // a redelivery of a held root must not re-query the execution client.
        // Only a recent block does, checked before the signature so range
        // sync pays for neither the ask nor a second signature check (the
        // caller's `precheck_before_waiting` already ran the first). Only
        // within the ask budget (per block slot and in flight, see
        // `beacon_blobs::AskBudget`), spent before the signature so a flood
        // of distinct roots for one recent slot cannot buy unbounded BLS work
        // here. Only a block whose proposer signature verifies does: the
        // built columns go through every chain check before they leave
        // `beacon_blobs`, but a block that already fails here is not worth an
        // engine call and a cell computation.
        if let (Some(engine), Some(p2p), SignedBeaconBlock::Fulu(inner)) =
            (&self.engine, &self.p2p, &block)
            && !inner.message.body.blob_kzg_commitments.is_empty()
            && !self.blocks_awaiting_columns.contains_key(&block_root)
            && beacon_blobs::recent_enough_to_ask(slot, current_slot)
            && let Some(permit) = self.blob_asks.admit(slot, current_slot)
            && beacon_blobs::signed_by_its_proposer(&self.store, &block, block_root)
        {
            beacon_blobs::spawn_fetch(
                engine.clone(),
                p2p.clone(),
                self.store.clone(),
                inner.clone(),
                block_root,
                self.custody_columns.clone(),
                permit,
            );
        }

        // Written the same way a parent-missing block is (see
        // `process_or_pend_block`): no `LiveChain` entry, so it stays
        // invisible to fork choice until it is re-admitted, but readable back
        // by root once its columns land.
        self.store
            .insert_pending_block(block_root, block)
            .expect("DB insert should succeed");

        // See the doc comment above: an old block's columns are not still
        // arriving on gossip, so this is its first ask rather than the next
        // redrive's.
        if slot < current_slot {
            self.request_missing_columns(block_root, missing);
        }

        self.blocks_awaiting_columns.insert(block_root, slot);
        self.hold_timings(block_root, timings);
        metrics::set_blocks_held_for_columns(self.blocks_awaiting_columns.len() as u64);
    }

    /// Keep `timings` for a block about to wait, its parent or its columns,
    /// under the source an earlier delivery recorded for it unless that one
    /// was a by-root answer too.
    ///
    /// Only a by-root answer can be refused for the blocks waiting on it
    /// ([`Self::refuse_before_transition`]), and the source kept here is the
    /// one the block is judged under when its wait ends. A block that range
    /// sync or gossip delivered first was not fetched for those blocks, so the
    /// same block arriving again in a by-root answer must not make it one they
    /// can veto: range sync does not ask for it again, so a veto would lose it.
    fn hold_timings(&mut self, block_root: H256, mut timings: ImportTimings) {
        if timings.source == Some(BlockSource::ByRoot)
            && let Some(held) = self.held_timings.get(&block_root)
            && held
                .source
                .is_some_and(|source| source != BlockSource::ByRoot)
        {
            timings.source = held.source;
        }
        self.held_timings.insert(block_root, timings);
    }

    /// Discard a block and all its pending descendants.
    ///
    /// Used when a block is rejected (e.g., at/below finalized slot) to clean up
    /// children that would otherwise remain stuck in the pending maps indefinitely.
    ///
    /// A worklist, not a call per descendant: nothing caps how deep a chain of
    /// pending blocks gets (a block by a proposer the head state lacks waits
    /// for its parent unsigned, see [`Self::precheck_before_waiting`]), and
    /// this runs on the chain actor's thread, where a call per block
    /// overflowed the stack some thousands of blocks down and aborted the
    /// process.
    ///
    /// `block_root` itself may be parked waiting for its own parent (a
    /// finalized block redelivered while it waited, say), so it is taken out
    /// of that parent's child set first: the walk below only unlinks the
    /// blocks it reaches through a child set.
    pub(crate) fn discard_pending_subtree(&mut self, block_root: H256) {
        self.detach_pending_child(block_root);
        let mut to_discard = vec![block_root];
        while let Some(block_root) = to_discard.pop() {
            // A block held for its custody columns already had a known parent
            // when it was held (see `hold_block_for_columns`), so it carries no
            // entry of its own in `pending_blocks` and would not be reached by
            // the lookup below. This has to run unconditionally, ahead of
            // that lookup, so both of this function's callers reach it: a
            // redelivery of this exact root finding it at or below the finalized
            // slot (see `process_or_pend_block`), and the periodic sweep in
            // `evict_held_blocks_at_or_below_finality`, which calls this directly
            // on a root with no redelivery in sight.
            if self.blocks_awaiting_columns.remove(&block_root).is_some() {
                metrics::set_blocks_held_for_columns(self.blocks_awaiting_columns.len() as u64);
            }

            self.forget_block_held_for_parent_payload(block_root);
            // An envelope held for this block has nothing left to wait for.
            self.forget_envelopes_awaiting_import(block_root);

            // Both eviction paths reach this function, so removing here is what
            // keeps `held_timings` from outliving the blocks it describes.
            self.held_timings.remove(&block_root);

            let Some(child_roots) = self.pending_blocks.remove(&block_root) else {
                continue;
            };
            for child_root in child_roots {
                self.pending_block_parents.remove(&child_root);
                to_discard.push(child_root);
            }
        }
    }

    /// Take `block_root` out of the parent-wait indexes as a child: its
    /// `pending_block_parents` entry, and its place in its parent's child set
    /// in `pending_blocks`, dropping the set once it is empty. Nothing to do
    /// for a block that is not waiting for its parent.
    ///
    /// The child set is keyed by the block's own parent, while
    /// `pending_block_parents` records the missing ancestor it waits on, which
    /// is that parent only when the gap is one block deep. So the parent is
    /// read from the block parked with the entry, and the recorded ancestor is
    /// the fallback only for a block that cannot be read back.
    fn detach_pending_child(&mut self, block_root: H256) {
        let Some(recorded_ancestor) = self.pending_block_parents.remove(&block_root) else {
            return;
        };
        let parent_root = self
            .store
            .block_entry(&block_root)
            .map_or(recorded_ancestor, |(_, parent_root)| parent_root);
        if let Some(children) = self.pending_blocks.get_mut(&parent_root) {
            children.remove(&block_root);
            if children.is_empty() {
                self.pending_blocks.remove(&parent_root);
            }
        }
    }

    /// How many blocks are held from import: for a missing parent, for their
    /// custody columns, or for their parent's payload.
    fn pending_block_count(&self) -> usize {
        self.pending_block_parents.len()
            + self.blocks_awaiting_columns.len()
            + self.envelopes.held_block_count()
    }

    /// Tells the vitals how many blocks are held from import.
    ///
    /// Called where the maps settle, at the end of an import cascade and of a
    /// tick, rather than at each of the places that change them: one block
    /// passes through several on its way in, and the heartbeat that shows the
    /// count runs every half minute.
    fn report_pending_blocks(&self) {
        let count = self.pending_block_count() as u64;
        #[cfg(test)]
        let _serialized = observe_lock::for_report();
        ethlambda_logging::observe::report_pending_blocks(count);
    }

    /// Discard a block whose missing ancestor `ancestor_root` is at or below
    /// the finalized slot or already known to be orphaned, with `walked`, the
    /// stored blocks between the two, none of which this delivery stored or
    /// registered. For a block itself known to be orphaned, `ancestor_root`
    /// is its parent, orphaned with it. All of them are recorded as orphaned,
    /// so a block built on any of them is discarded at once, and anything
    /// already parked on one of them goes too.
    fn reject_orphan_chain(
        &mut self,
        slot: u64,
        block_root: H256,
        ancestor_root: H256,
        walked: &[(H256, H256)],
        finalized_slot: u64,
    ) {
        debug!(
            %slot,
            block_root = %ShortRoot(&block_root.0),
            ancestor_root = %ShortRoot(&ancestor_root.0),
            finalized_slot,
            "Block builds on an orphaned ancestor, discarding"
        );
        let chain: Vec<H256> = std::iter::once(ancestor_root)
            .chain(walked.iter().map(|&(root, _)| root))
            .chain(std::iter::once(block_root))
            .collect();
        for &root in &chain {
            self.rejected_orphans.insert(root);
        }
        self.discard_orphaned_blocks(chain, finalized_slot);
    }

    /// Discard `roots` and everything parked on them because finality reached
    /// their slots first, or the slot of a stored ancestor they build on, and
    /// warn when that dropped any held block: what it waited for never came,
    /// so it was orphaned or withheld.
    ///
    /// Silent otherwise, as for a finalized block that is merely redelivered.
    ///
    /// Each root without a post-state is recorded as orphaned, with every
    /// block parked on it, so that a block built on one later is discarded
    /// at once. A root with a post-state (the finalized block redelivered,
    /// say) is imported, not orphaned, and is not recorded.
    ///
    /// Reports the new count to the vitals at once rather than leaving it to
    /// the next cascade or tick: the import of a block this node built
    /// itself runs the finality sweep with no cascade around it.
    pub(crate) fn discard_orphaned_blocks(
        &mut self,
        roots: impl IntoIterator<Item = H256>,
        finalized_slot: u64,
    ) {
        let held_before = self.pending_block_count();
        for root in roots {
            if self.rejected_orphans.contains(&root)
                || !self.store.has_state(&root).expect("DB read should succeed")
            {
                self.record_orphaned_subtree(root);
            }
            self.discard_pending_subtree(root);
        }
        let discarded = held_before.saturating_sub(self.pending_block_count());
        if discarded > 0 {
            warn!(
                finalized_slot,
                discarded,
                pending = self.pending_block_count(),
                "Orphaned blocks discarded: finality passed them"
            );
            self.report_pending_blocks();
        }
    }

    /// Record `root` and every block parked on it, at any depth, as
    /// orphaned. Called before [`Self::discard_pending_subtree`] takes the
    /// same blocks out of the parent-wait indexes.
    fn record_orphaned_subtree(&mut self, root: H256) {
        let mut to_record = vec![root];
        while let Some(root) = to_record.pop() {
            self.rejected_orphans.insert(root);
            if let Some(children) = self.pending_blocks.get(&root) {
                to_record.extend(children.iter().copied());
            }
        }
    }

    /// Drop every held block whose slot is now at or below the finalized
    /// slot, held for its columns or parked for a missing parent, via
    /// [`Self::discard_orphaned_blocks`] so any pending children still
    /// waiting on one as their parent are cleaned up too, not just the hold
    /// itself.
    ///
    /// Needed because nothing else evicts a withheld hold. A parked block
    /// leaves only when its parent arrives or the block itself is delivered
    /// again, and a parent on an abandoned branch may never come. A block
    /// missing its parent needs a genuine gap in this node's own chain to end
    /// up pending; a block held for its columns needs only its proposer's
    /// signature, since [`Self::precheck_before_waiting`] is all that is
    /// checked before the gate can hold it (`data_availability_for` runs on
    /// the bare `blob_kzg_commitments` field ahead of `fork_choice::on_block`'s
    /// own verification). A proposer can therefore sign a block on any known,
    /// unfinalized parent, claim commitments, and never publish the columns,
    /// pinning the claimed block in this node's memory
    /// and in its `BlockHeaders`/`BlockBodies` rows (written by
    /// `hold_block_for_columns`'s `insert_pending_block`) for as long as it
    /// likes, at no cost to itself. Calling this after every tick and every
    /// import — the two places beacon finality can move — bounds that by the
    /// unfinalized window rather than by this node's uptime.
    ///
    /// Also prunes the states of finalized snapshot intervals on beacon (see
    /// [`Store::prune_finalized_states`]), which shares this horizon and these
    /// two call sites; lean does that in `Store::prune_old_data` instead.
    ///
    /// Also bounds the three beacon scratch caches with the same horizon, the
    /// execution-hash cache, the payload-link cache and the optimistic-root
    /// set, which is why they are pruned ahead of the held blocks, whose half
    /// returns early when nothing is stale: all four share a horizon and
    /// these two call sites, but the caches fill on every beacon import
    /// whether or not anything is being held.
    ///
    /// The held-block half is a no-op whenever nothing is held; on lean only
    /// blocks parked for a missing parent are ever held. The cache halves are
    /// no-ops there, since only a beacon import ever writes to them.
    fn evict_held_blocks_at_or_below_finality(&mut self) {
        let finalized = self
            .store
            .latest_finalized()
            .expect("finalized checkpoint exists");
        let finalized_slot = finalized.slot;

        // Bound the execution-hash cache to the unfinalized window, so it
        // cannot grow without limit on a long-running follower. Strictly
        // below, and the checkpoint root exempted by name, so the finalized
        // block's own hash survives for `forkchoiceUpdated`'s
        // `finalized_block_hash` even when the epoch boundary slot this
        // checkpoint is stored as was itself skipped.
        self.store
            .prune_beacon_el_block_hashes(finalized_slot, finalized.root);

        // The head walk's per-block payload links share that horizon: the walk
        // weighs only blocks at or above the finalized block, so a link below
        // it is never read again. The prune keys its bound on the finalized
        // block's own link, which a restart loses, so it is recorded first.
        if self.store.chain() == Chain::Beacon {
            fork_choice::ensure_payload_link(&self.store, finalized.root)
                .inspect_err(|err| {
                    warn!(?err, "Could not record the finalized block's payload link")
                })
                .ok();
        }
        self.store
            .prune_beacon_payload_links(finalized_slot, finalized.root);
        // The Beacon API's fork-choice debug records: the snapshot covers
        // only the blocks fork choice still holds, at or above the finalized
        // block.
        self.store
            .prune_fork_choice_records(finalized_slot, finalized.root);

        // Same horizon, same reason, same exemption. An execution client
        // doing a long state sync answers `NOT_VALIDATED` to every block, so
        // the optimistic set takes one root per import and neither
        // `mark_validated` nor `invalidate_subtree` ever comes for them. The
        // finalized root's flag is still read afterwards: the
        // `finalized_checkpoint` event reports it once the head recompute
        // that follows the import cascade runs.
        self.store
            .prune_beacon_optimistic_roots(finalized_slot, finalized.root);
        // A vote state read back for an aggregate: no vote for it is checked
        // once finality has passed it.
        self.store
            .prune_gossip_loaded_state(finalized_slot, finalized.root);
        // The gloas verdicts share the horizon and keep two entries: the
        // finalized block's own, and the one of the payload it builds on,
        // which every finalized block's flag is read from.
        self.store
            .prune_beacon_block_payload_statuses(finalized_slot, finalized.root);
        // The parked blocks the Beacon API's equivocation check reads: no
        // publish is accepted below the finalized slot.
        self.store.prune_pending_block_proposers(finalized_slot);

        // Same horizon again: the states of finalized snapshot intervals. Beacon
        // only, since lean prunes them inside `Store::prune_old_data`, and doing
        // it here too would prune twice. A call with unchanged finality is one
        // metadata read, which is what makes running it after every tick safe.
        if self.store.chain() == Chain::Beacon
            && let Some(pruned) = self
                .store
                .prune_finalized_states()
                .expect("prune finalized states")
        {
            info!(
                from_slot = pruned.start,
                below_slot = pruned.end,
                "Pruned finalized states"
            );
        }

        // The column masks and the reconstruction record cover the
        // unfinalized window; nothing at or below the finalized slot is
        // imported, held or rebuilt again. The finalized block's own record
        // is kept, and its job, if any, left to run: a checkpoint anchor's
        // gloas envelope can still wait on its columns. Every other job for
        // a block finality passed is cancelled.
        self.column_masks.prune_at_or_below(finalized_slot);
        self.reconstructions
            .prune_at_or_below(finalized_slot, finalized.root);

        // Columns past the retention window peers must serve, held below the
        // finalized block. A call with an unchanged cutoff is one metadata
        // read and one block-row read.
        if self.store.chain() == Chain::Beacon {
            self.prune_data_columns_past_retention(finalized_slot, finalized.root);
        }

        let mut stale: Vec<H256> = self
            .blocks_awaiting_columns
            .iter()
            .filter(|&(_, &slot)| slot <= finalized_slot)
            .map(|(&root, _)| root)
            .collect();
        stale.extend(self.parent_waits_at_or_below(finalized_slot));
        if stale.is_empty() {
            return;
        }
        self.discard_orphaned_blocks(stale, finalized_slot);
    }

    /// The blocks parked for a missing parent whose own slot is at or below
    /// `finalized_slot`: whatever they wait for can no longer be imported,
    /// so nothing else would ever take them out. Empty until finality has
    /// moved past the slot of the last look (see `parent_waits_swept_at`).
    ///
    /// A block whose slot cannot be read back stays parked; the next
    /// finality move looks again.
    fn parent_waits_at_or_below(&mut self, finalized_slot: u64) -> Vec<H256> {
        if finalized_slot <= self.parent_waits_swept_at {
            return Vec::new();
        }
        self.parent_waits_swept_at = finalized_slot;
        self.pending_block_parents
            .keys()
            .filter(|root| {
                self.store
                    .stored_block_slot(root)
                    .inspect_err(|err| {
                        warn!(
                            block_root = %ShortRoot(&root.0),
                            %err,
                            "Could not read a parked block's slot"
                        )
                    })
                    .ok()
                    .flatten()
                    .is_some_and(|slot| slot <= finalized_slot)
            })
            .copied()
            .collect()
    }

    /// Drop the data column sidecars past the retention window
    /// ([`data_column_retention_cutoff`]), never reaching the finalized
    /// block's own slot.
    ///
    /// `finalized_slot` is the finalized checkpoint's epoch start slot, which
    /// is past the finalized block's own slot when the boundary slots before
    /// it were skipped; the block's columns are still needed (a gloas anchor's
    /// envelope waits on them, and the block is served by root), so the
    /// cutoff stops at the block's slot too, which the prune spares. With no
    /// readable slot for the finalized block, nothing is pruned: a cutoff
    /// that cannot be bounded by it is not one to range-delete by.
    fn prune_data_columns_past_retention(&self, finalized_slot: u64, finalized_root: H256) {
        let finalized_block_slot = match self.store.stored_block_slot(&finalized_root) {
            Ok(Some(slot)) => slot,
            Ok(None) => {
                debug!(
                    finalized_slot,
                    finalized_root = %ShortRoot(&finalized_root.0),
                    "No stored block for the finalized root; not pruning data columns"
                );
                return;
            }
            Err(err) => {
                error!(%err, finalized_slot, "Failed to read the finalized block's slot; not pruning data columns");
                return;
            }
        };
        let config = self.store.config();
        let current_slot = fork_choice::get_current_slot(&self.store, &config);
        let kept_from = finalized_block_slot.min(finalized_slot);
        let cutoff = data_column_retention_cutoff(current_slot, kept_from, &config);
        match self.store.prune_data_columns_before(cutoff) {
            Ok(Some(pruned)) => info!(
                from_slot = pruned.start,
                below_slot = pruned.end,
                "Pruned data column sidecars past the retention window"
            ),
            Ok(None) => {}
            Err(err) => error!(%err, cutoff, "Failed to prune data column sidecars"),
        }
    }

    /// Lean-only.
    fn on_gossip_attestation(&mut self, attestation: &SignedAttestation) {
        // Read fresh here too: a gossip event can arrive between ticks, and
        // if the admin API just toggled, the first gossip after the toggle
        // should already use the new value.
        let is_aggregator = self.lean().aggregator.is_enabled();
        let accepted = store::on_gossip_attestation(&mut self.store, attestation, is_aggregator)
            .inspect_err(|err| {
                ethlambda_logging::observe::gossip_rejected();
                warn!(code = "W-GOSSIP-001", %err, "Failed to process gossiped attestation")
            })
            .is_ok();

        // Surface only votes that passed data validation and signature
        // verification, so subscribers see the same attestations fork choice
        // does.
        if accepted {
            self.events.publish_lean_attestation(attestation);
        }
    }

    fn on_gossip_aggregated_attestation(&mut self, attestation: SignedAggregatedAttestation) {
        // The store consumes the aggregate, so take the event inputs first.
        // Aggregates are low-rate (~one per subnet per slot), so building these
        // unconditionally is cheap; the bus drops them on an unsubscribed
        // node.
        let participants: Vec<u64> = attestation.proof.participant_indices().collect();
        let data = attestation.data.clone();
        let accepted = store::on_gossip_aggregated_attestation(&mut self.store, attestation)
            .inspect_err(|err| warn!(%err, "Failed to process gossiped aggregated attestation"))
            .is_ok();

        // Emit only for aggregates the store accepted, mirroring `attestation`.
        if accepted {
            self.events.publish_lean_aggregate(participants, data);
        }
    }

    /// Keep sidecars the p2p layer has already checked.
    ///
    /// Nothing here judges them. Every rule ran in the p2p layer, off this
    /// actor's single thread: gossip validation for a sidecar gossip
    /// accepted, and the chain checks
    /// (`ethlambda_state_transition::beacon::gossip::column::chain_checks`)
    /// for any other. Those cost a KZG batch and a BLS verification per
    /// sidecar, which on this thread delayed every block import behind them.
    /// The one batch that skips the p2p checks, this node's own proposal's
    /// custody columns, was verified by the Beacon API before it was published
    /// (`ethlambda_state_transition::beacon::data_columns::verified_sidecars`).
    /// Block import counts on all of this: it takes a stored column as
    /// verified and does not check it again.
    ///
    /// Debug builds run the chain checks once more, so a p2p path that
    /// forwards a sidecar it never checked fails a test instead of reaching
    /// the store. A sidecar that has become a duplicate or fallen below
    /// finality since it was checked (an `Ignore`) is not a disagreement: the
    /// verdict was right when it was given.
    ///
    /// Beacon-only: a lean node subscribes to no column subnet, so nothing
    /// ever delivers this message there.
    async fn on_checked_data_columns(&mut self, sidecars: Vec<DataColumnSidecar>) {
        #[cfg(debug_assertions)]
        for sidecar in &sidecars {
            use ethlambda_state_transition::beacon::gossip::{
                Outcome,
                column::{ChainVerdict, chain_checks_for},
            };
            let verdict = chain_checks_for(&self.store, sidecar, unix_now_ms());
            assert!(
                matches!(
                    verdict,
                    ChainVerdict::Keep | ChainVerdict::Drop(Outcome::Ignore(_))
                ),
                "the p2p layer sent a data column sidecar the chain checks refuse: {verdict:?}"
            );
        }
        self.store_checked_columns(sidecars).await;
    }

    /// Store checked sidecars, in one write batch, and release what they
    /// complete.
    ///
    /// Two copies of one column can pass the checks at once (from gossip and
    /// from a fetch, say), and one delivery can repeat a column. Either is
    /// dropped by the block's column mask before anything is written, so no
    /// row is written, counted or announced twice, and no held block is
    /// re-checked for nothing: no store read, where it used to be a prefix
    /// scan per sidecar. Every new sidecar then goes into one batch rather
    /// than one commit each, which a supernode taking a block's 128 columns
    /// at once paid 128 times.
    ///
    /// Then, per block touched: release the held block it may complete, queue
    /// a held gloas envelope for a look, and on a supernode schedule the
    /// reconstruction of whatever is still missing once half the columns are
    /// in (`beacon_reconstruction`).
    async fn store_checked_columns(&mut self, sidecars: Vec<DataColumnSidecar>) {
        // Nothing is written below the retention prune's floor. Finality can
        // move between a sidecar's checks (in p2p) and this write, and a row
        // below the floor would never be pruned: every later prune starts at
        // the floor it recorded.
        //
        // A floor that cannot be read guards nothing: every column is
        // written. Dropping checked columns would cost the blocks waiting on
        // them, and a prune that cannot read its floor prunes nothing either.
        let floor = self
            .store
            .data_columns_pruned_below()
            .inspect_err(|err| {
                error!(%err, "Failed to read the data column prune floor; writing every checked column");
            })
            .unwrap_or(0);
        let mut fresh: Vec<DataColumnSidecar> = Vec::with_capacity(sidecars.len());
        // The new columns of each block, in the order the blocks appear.
        let mut blocks: Vec<(u64, H256, u128)> = Vec::new();
        let mut below_floor = 0usize;
        for sidecar in sidecars {
            let (slot, root, index) = (sidecar.slot(), sidecar.block_root(), sidecar.index());
            if slot < floor {
                below_floor += 1;
                continue;
            }
            let Some(bit) = column_bit(index) else {
                // The checks refuse an index past the matrix before this
                // point, so this is not expected.
                error!(%slot, index, "A checked data column sidecar names a column past the matrix");
                continue;
            };
            let stored = self.column_masks.get_or_load(&self.store, slot, &root);
            let position = match blocks.iter().position(|&(s, r, _)| s == slot && r == root) {
                Some(position) => position,
                None => {
                    blocks.push((slot, root, 0));
                    blocks.len() - 1
                }
            };
            let added = &mut blocks[position].2;
            if (stored | *added) & bit != 0 {
                continue;
            }
            *added |= bit;
            fresh.push(sidecar);
        }
        if below_floor > 0 {
            debug!(
                below_floor,
                floor, "Dropped checked data column sidecars below the pruned floor"
            );
        }
        if fresh.is_empty() {
            return;
        }

        let batch: Vec<&DataColumnSidecar> = fresh.iter().collect();
        if let Err(err) = self.store.put_data_columns(&batch) {
            error!(
                code = "E-STORE-001",
                %err,
                columns = fresh.len(),
                "Failed to store data column sidecars"
            );
            return;
        }
        metrics::inc_data_columns_stored(fresh.len() as u64);
        for sidecar in &fresh {
            self.events
                .publish_data_column(sidecar.block_root(), sidecar);
        }

        for (slot, root, added) in blocks {
            if added == 0 {
                continue;
            }
            let present = self.column_masks.add(&self.store, slot, &root, added);
            // A held block may now be complete.
            self.release_block_if_columns_complete(root).await;
            // And so may a held gloas envelope.
            self.note_column_stored_for_envelope(root);
            self.maybe_schedule_reconstruction(slot, root, present);
        }
    }

    /// Whether every custody column of `(slot, root)` is stored: one mask
    /// comparison against the block's [`ColumnMasks`] entry.
    pub(crate) fn custody_columns_present(&self, slot: u64, root: &H256) -> bool {
        let present = self.column_masks.get_or_load(&self.store, slot, root);
        beacon_reconstruction::has_every_column(present, &self.custody_columns)
    }

    /// Once a slot, revisit every held block: release the ones whose columns
    /// have quietly completed, and ask for whatever the rest are still
    /// missing.
    ///
    /// The only repeat asker. [`Self::hold_block_for_columns`] already asks
    /// once, immediately, for a block old enough that gossip has nothing left
    /// to deliver; a block still at or ahead of the current slot when held
    /// gets no such ask and is left to gossip instead, so its first ask is
    /// the first tick after it was held, by which time a column still
    /// missing is unlikely to be on its way. Either way, every tick from here
    /// on asks again, which is what a lookup that fails needs: the only
    /// other thing that revisits a hold is a sidecar for that exact block
    /// arriving. A block whose missing columns no connected peer custodies
    /// gets neither: every peer answers `DataColumnsByRoot` with an empty
    /// list, the lookup spends its retry ladder against the peer set in a few
    /// seconds, and without this the hold would be left with nothing that
    /// will ever disturb it again while the chain stops behind it.
    ///
    /// Seen following mainnet with the gate on: every connected peer
    /// advertised the minimum `custody_group_count`, so a dozen peers between
    /// them custodied a small fraction of the columns, and two of the eight
    /// this node samples were not among them. Peers churn constantly, and one
    /// that connects a minute later may custody exactly the column that was
    /// missing, so an ask that fails now is worth repeating. A slot is the
    /// cadence blocks arrive at, and the held set is normally empty and
    /// bounded by finality when it is not, so repeating it costs one store
    /// read per held block per slot.
    ///
    /// A no-op whenever nothing is held, which is always true on lean.
    async fn redrive_held_blocks(&mut self) {
        if self.blocks_awaiting_columns.is_empty() {
            return;
        }

        // Collected up front: releasing re-enters the import path, which
        // mutates the very map this would otherwise be iterating.
        let held: Vec<(H256, u64)> = self
            .blocks_awaiting_columns
            .iter()
            .map(|(&block_root, &slot)| (block_root, slot))
            .collect();

        for (block_root, slot) in held {
            let present = self
                .column_masks
                .get_or_load(&self.store, slot, &block_root);
            let missing = missing_from(present, &self.custody_columns);
            // A supernode that holds half the columns rebuilds the rest rather
            // than waiting on peers; a no-op for a block already tried (a
            // restart is what leaves one untried with columns stored).
            self.maybe_schedule_reconstruction(slot, block_root, present);

            // Complete and still held: whatever completed it did not reach
            // `release_block_if_columns_complete`. Release it here rather than
            // leave a block waiting on columns this node already has.
            if missing.is_empty() {
                self.release_block_if_columns_complete(block_root).await;
                continue;
            }

            self.request_missing_columns(block_root, missing);
        }
    }

    /// Re-import a held block once its last missing column lands.
    async fn release_block_if_columns_complete(&mut self, block_root: H256) {
        let Some(&slot) = self.blocks_awaiting_columns.get(&block_root) else {
            return;
        };

        // Cheap presence check before paying for a DB read and decode of the
        // whole block: most sidecar arrivals are not the last column of a
        // held block, and this is the same check `data_availability_for`'s
        // fulu arm makes.
        if !self.custody_columns_present(slot, &block_root) {
            return;
        }

        self.blocks_awaiting_columns.remove(&block_root);
        let mut timings = self
            .held_timings
            .remove(&block_root)
            .unwrap_or_else(ImportTimings::starting_now);
        timings.columns_wait_end = Some(Instant::now());
        metrics::set_blocks_held_for_columns(self.blocks_awaiting_columns.len() as u64);

        let Ok(Some(block)) = self.store.get_signed_block(&block_root) else {
            error!(
                block_root = %ShortRoot(&block_root.0),
                "A held block vanished from the store before its columns completed"
            );
            return;
        };

        debug!(
            %slot,
            block_root = %ShortRoot(&block_root.0),
            "Held block's custody columns are complete; re-importing"
        );
        // The same path a new block takes (`Handler<NewBlock>` ends with this
        // same call): iterative, not recursive, so a released block's own
        // pending children still cascade through `run_import_cascade`'s loop
        // rather than growing the stack.
        //
        let outcome = self.on_block(block, timings).await;

        // The re-import can fail for a reason that has nothing to do with
        // columns: no verdict from the execution client, or a `NOT_VALIDATED`
        // verdict on a block that is not yet an optimistic candidate. Both
        // record nothing, so without this the hold removed above is simply
        // gone, and with it every route back to the block:
        // `redrive_held_blocks` and `evict_held_blocks_at_or_below_finality`
        // would both stop seeing it, and it and all its descendants would wait
        // for a restart. Both reasons resolve on their own: the execution
        // client comes back, and the horizon passes, so the block belongs back
        // in the held set where the per-slot redrive can try it again.
        //
        // Safe to re-insert here rather than racing the cycle: the hold came
        // off before the call, so the re-entry this edge allows has already
        // unwound by the time this line runs. It cannot re-drive the edge, it
        // only puts the block back where the redrive and the finality eviction
        // can still find it. A `process_block` that re-held the block for its
        // columns has already inserted the same entry, and writing it twice
        // costs nothing.
        if outcome == Some(ImportOutcome::Held) {
            self.blocks_awaiting_columns.insert(block_root, slot);
            metrics::set_blocks_held_for_columns(self.blocks_awaiting_columns.len() as u64);
            // The cascade `on_block` ran reported the count with the hold
            // still off, so the vitals would otherwise show one block fewer
            // until the next tick.
            self.report_pending_blocks();
            debug!(
                %slot,
                block_root = %ShortRoot(&block_root.0),
                "Re-import produced no post-state; the block stays held for the next redrive"
            );
        }
    }

    /// [`Self::judge_sync_status`] off the head read through
    /// [`Self::known_head_slot`], which is where the per-chain part of that lives
    /// (lean's `Store::head_slot` and beacon's `Store::beacon_head` decode
    /// different tables). For a caller that has not just read the head.
    fn update_sync_status(&mut self, current_slot: u64) {
        let head_slot = self.known_head_slot();
        self.judge_sync_status(current_slot, head_slot);
    }

    /// Refresh the sync-status tracker and its two outputs (the
    /// `lean_node_sync_status` metric and [`SyncStatusController`]).
    ///
    /// The network's head comes from [`Store::network_head`], the highest head
    /// the node's peers report in `Status` that it does not already hold. The
    /// tracker itself is chain-agnostic, with per-chain thresholds; see
    /// [`SyncThresholds`]. On a beacon follower, once the clock is past a fork
    /// the node does not follow (see [`Self::clock_is_past_followed_forks`])
    /// the network is treated as being at the clock, since no peer on that
    /// fork can tell it so.
    ///
    /// `head_slot` is `None` with no head recorded yet, which is judged as a
    /// head at slot zero.
    fn judge_sync_status(&mut self, current_slot: u64, head_slot: Option<u64>) {
        // P2P reads the head slot from here rather than decoding the head.
        self.store.set_judged_head_slot(head_slot);
        let head_slot = head_slot.unwrap_or(0);
        let past_followed_forks = self.store.chain() == Chain::Beacon
            && Self::clock_is_past_followed_forks(&self.store.config(), current_slot, head_slot);
        let network_head = (!past_followed_forks).then(|| self.store.network_head());
        let status = match network_head {
            None => self
                .sync_status
                .update_with_network_at_clock(current_slot, head_slot),
            Some(network_head) => self
                .sync_status
                .update(current_slot, head_slot, network_head),
        };
        metrics::set_node_sync_status(status);
        let previous = self.sync_status_controller.get();
        self.sync_status_controller.set(status);
        if previous != status {
            debug!(
                event_id = "sync.fsm.transition",
                from = previous.as_str(),
                to = status.as_str(),
                %current_slot,
                head_slot,
                corr_id = %ethlambda_logging::slot_corr_id(current_slot),
                "Sync state changed"
            );
        }
        self.observe_clock(current_slot, status, network_head.flatten());
    }

    /// What the vitals report about the wall clock, the fork and the sync
    /// gate, refreshed with every sync judgement. Takes no store read beyond
    /// the configuration.
    fn observe_clock(
        &self,
        current_slot: u64,
        status: metrics::SyncStatus,
        network_head: Option<u64>,
    ) {
        use ethlambda_logging::observe;

        let config = self.store.config();
        let beacon = self.store.chain() == Chain::Beacon;
        let epoch =
            beacon.then(|| ethlambda_types::beacon::signing::compute_epoch_at_slot(current_slot));
        observe::clock(observe::ClockObservation {
            slot: current_slot,
            epoch,
            slot_ms: config.time_grid().milliseconds_per_slot,
        });
        observe::fork(match epoch {
            Some(epoch) => config.fork_at_epoch(epoch).as_str(),
            None => "lean",
        });
        observe::sync_gate(status.as_str());
        if let Some(network_head) = network_head {
            observe::network_head(network_head);
        }
    }

    /// Whether the clock is at a fork this node does not follow while the
    /// node's own head is still from one it does.
    ///
    /// Every fork is followed today, so this is false; it stays as the guard
    /// for the next fork the node cannot follow.
    ///
    /// Past such a fork the peers that moved on answer `Status` from a digest
    /// this node cannot sync from, so none of their heads is recorded (see the
    /// Status handlers in p2p), and the peers left behind report heads as
    /// stale as ours. The sync tracker would read that silence as a stalled
    /// network and report `Synced` for good on a node that follows nothing.
    /// Nothing else tells the node the network is ahead: gossip blocks past the
    /// fork are ignored in p2p. The fork digest rolls over at runtime, so a node
    /// that runs across a fork it can follow switches topics and Status
    /// digests on its own; for a fork it cannot follow that switch brings
    /// nothing in. The clock is the one signal that is always there, and
    /// treating the network as being at the clock lets head lag decide.
    fn clock_is_past_followed_forks(config: &Config, current_slot: u64, head_slot: u64) -> bool {
        let fork_at = |slot: u64| config.fork_at_epoch(compute_epoch_at_slot(slot));
        !fork_at(current_slot).is_followed() && fork_at(head_slot).is_followed()
    }

    /// Advances a beacon store's clock to `event_ms` (Unix milliseconds), for
    /// an event whose handler reads the clock to judge a sub-slot deadline.
    ///
    /// The beacon tick fires once per slot, so between ticks the store sits at
    /// the slot's start and [`fork_choice::on_block`] would find every
    /// current-slot block inside both the attestation and the payload
    /// timeliness deadlines. The specification has no such gap: its `on_tick`
    /// is called "whenever `time > store.time`", so the clock is wherever the
    /// last event put it. The follower's tick was per slot only because it has
    /// no sub-slot duties of its own, which nothing here changes.
    ///
    /// Never backwards (a re-delivered block brings an old arrival), and never
    /// across a slot boundary: crossing one is the tick's job, since it also
    /// drains deferred aggregates and recomputes the head, which this does
    /// not. An event from a later slot than the store reads is clamped to the
    /// last instant of the current one. The specification's clock is in
    /// milliseconds since consensus-specs v1.7.0-beta.3 (#5667), so the
    /// deadlines are judged on the millisecond the event arrived at.
    fn advance_beacon_clock_to(&mut self, event_ms: u64) {
        if self.store.chain() != Chain::Beacon {
            return;
        }
        let config = self.store.config();
        let current_slot = fork_choice::get_current_slot(&self.store, &config);
        let slot_end_ms = config
            .genesis_time_ms()
            .saturating_add(
                current_slot
                    .saturating_add(1)
                    .saturating_mul(config.slot_duration_ms),
            )
            .saturating_sub(1);
        let time_ms = event_ms.min(slot_end_ms);
        let store_time_ms = self.store.time_ms().expect("store time exists");
        if time_ms > store_time_ms {
            fork_choice::on_tick_ms(&mut self.store, time_ms, &config);
        }
    }

    /// Applies a gossip payload attestation message to fork choice, with the
    /// clock first advanced to the instant it arrived: the specification's
    /// `on_payload_attestation_message` rejects a vote outside its own slot,
    /// and only the arrival says which slot that is.
    ///
    /// An error is logged at `debug` and the vote dropped. The common cause
    /// is a vote for a block not imported here yet. The vote is only valid
    /// within its own slot and the specification makes queueing it optional,
    /// so it is not held.
    ///
    /// The message passed gossip validation in `ethlambda-p2p`, which
    /// verified its signature and the sender's committee seat, so only the
    /// store-state checks run here.
    fn apply_payload_attestation_message(
        &mut self,
        message: &gloas::PayloadAttestationMessage,
        arrival: &BlockArrival,
    ) {
        self.advance_beacon_clock_to(arrival.wire_ms(Instant::now(), unix_now_ms()));
        let config = self.store.config();
        let slot = message.data.slot;
        let validator = message.validator_index;
        let block_root = message.data.beacon_block_root;
        let _ =
            fork_choice::on_payload_attestation_message(&mut self.store, message, false, &config)
                .inspect_err(|err| {
                    debug!(
                        slot,
                        validator,
                        block_root = %ShortRoot(&block_root.0),
                        %err,
                        "Dropping a payload attestation message"
                    )
                });
    }

    /// Milliseconds until this actor's next tick, dispatched by chain: lean's
    /// interval grid via [`ms_until_next_interval`], beacon's once-per-slot
    /// cadence via [`ms_until_next_beacon_slot`].
    fn ms_until_next_tick(&self, now_ms: u64) -> u64 {
        let config = self.store.config();
        match &self.duties {
            ChainDuties::Lean(_) => ms_until_next_interval(now_ms, &config.time_grid()),
            ChainDuties::Beacon => {
                ms_until_next_beacon_slot(now_ms, config.genesis_time_ms(), config.slot_duration_ms)
            }
        }
    }

    /// Whether `slot` is close enough to the store clock for its arrival to be
    /// worth measuring.
    ///
    /// Arrival metrics are observed before `on_block` /
    /// `on_gossip_attestation` validate anything, so a gossip-supplied slot
    /// reaches them unchecked. Reuse the same future bound both validators
    /// reject on: past it the delta is not a timeliness measurement but an
    /// attacker-chosen number, and one fabricated far-future slot would
    /// dominate the histogram's sum and mislabel its `position` bucket for the
    /// lifetime of the process.
    fn is_arrival_observable(&self, slot: u64) -> bool {
        let slot_start_interval = slot.saturating_mul(INTERVALS_PER_SLOT);
        let store_time = self.store.intervals_since_genesis();
        slot_start_interval <= store_time + GOSSIP_DISPARITY_INTERVALS
    }
}

// Protocol trait for internal messages only (tick scheduling).
// Network-api messages are handled via manual Handler impls to allow
// Recipient<M> to work across actor boundaries.
#[protocol]
pub(crate) trait BlockChainProtocol: Send + Sync {
    #[allow(dead_code)] // invoked via send_after(Tick), not called directly
    fn tick(&self) -> Result<(), ActorError>;
}

#[actor(protocol = BlockChainProtocol)]
impl BlockChainServer {
    #[send_handler]
    async fn handle_tick(&mut self, _msg: block_chain_protocol::Tick, ctx: &Context<Self>) {
        // Observe the interval between tick-handler invocations here, at the
        // scheduler level, so a sample is taken for *every* tick — including the
        // ones `on_tick` drops via its idempotency guard. The main case is the
        // interval-0 tick after a proposer builds the next block one interval
        // early: the build advances the store clock to interval 0, so that tick
        // is skipped. Recording only inside `on_tick` (after the guard) would
        // miss it, so the following tick's sample would span two intervals and
        // show a false ~1.6s spike in `lean_tick_interval_duration_seconds` even
        // though ticks are firing on their ~800ms cadence.
        //
        // Ticks that fire early from wall-clock drift and are then guard-skipped
        // are also sampled here; that only adds occasional sub-interval samples,
        // which is acceptable for a metric meant to surface *late* ticks.
        if let Some(prev_instant) = self.last_tick_instant {
            metrics::observe_tick_interval_duration(prev_instant.elapsed());
        }
        self.last_tick_instant = Some(Instant::now());

        let now_ms = unix_now_ms();
        self.on_tick(now_ms, ctx).await;

        let remaining_at_entry = self.ms_until_next_tick(now_ms);
        let now_after_tick = unix_now_ms();
        let elapsed = now_after_tick.saturating_sub(now_ms);

        // If on_tick ran past the next interval boundary, tick again
        // immediately so that interval's duty still runs (issue #413).
        let ms_to_next_interval = if elapsed >= remaining_at_entry {
            0
        } else {
            // Schedule the next tick at the next interval boundary
            self.ms_until_next_tick(now_after_tick)
        };
        send_after(
            Duration::from_millis(ms_to_next_interval),
            ctx.clone(),
            block_chain_protocol::Tick,
        );
    }

    /// Actor lifecycle hook: wait for any in-flight aggregation worker to exit
    /// before the actor is fully stopped. We cancel the session's token and
    /// wait up to PRIOR_WORKER_JOIN_TIMEOUT for the worker's current
    /// `aggregate_job` call to finish (the proof itself cannot be interrupted).
    /// Lean-only: a beacon follower never starts an aggregation session.
    #[stopped]
    async fn on_stopped(&mut self, _ctx: &Context<Self>) {
        let ChainDuties::Lean(lean) = &mut self.duties else {
            return;
        };
        let Some(session) = lean.current_aggregation.take() else {
            return;
        };
        session.cancel.cancel();
        match tokio::time::timeout(PRIOR_WORKER_JOIN_TIMEOUT, session.worker).await {
            Ok(Ok(())) => {
                info!(
                    session_id = session.session_id,
                    "Aggregation worker joined on shutdown"
                );
            }
            Ok(Err(err)) => warn!(?err, "Aggregation worker task ended abnormally on shutdown"),
            Err(_) => warn!(
                timeout_secs = PRIOR_WORKER_JOIN_TIMEOUT.as_secs(),
                "Timed out joining aggregation worker on shutdown"
            ),
        }
    }
}

// --- Manual Handler impls for network-api messages ---

use ethlambda_network_api::p2p_to_block_chain::{
    DataColumnSidecarsAwaitingParent, NewAggregatedAttestation, NewAttestation,
    NewAttesterSlashing, NewBeaconAggregate, NewBlock, NewDataColumnSidecars,
    NewExecutionPayloadEnvelope, NewPayloadAttestationMessage, NewProposerPreferences,
};

impl Handler<InitP2P> for BlockChainServer {
    async fn handle(&mut self, msg: InitP2P, ctx: &Context<Self>) {
        self.p2p = Some(msg.p2p);
        self.own = Some(ctx.actor_ref().to_p2p_to_block_chain_ref());
        info!("P2P protocol ref initialized");
    }
}

impl Handler<NewBlock> for BlockChainServer {
    async fn handle(&mut self, msg: NewBlock, ctx: &Context<Self>) {
        let arrival_ms = unix_now_ms();
        // The mailbox hop ends here. Everything before it happened in the p2p
        // actor and rode in on the message, because nothing on this side can
        // see how long the block waited to be picked up.
        let picked_up = Instant::now();
        // A re-delivery reports under the source the block first arrived on,
        // not under `Deferred`. `Deferred` describes this hop, and the hold it
        // names is already a section of the import; letting it stand as the
        // source would move a gossip block out of the gossip population for
        // every section it has left to cross.
        let deferred = msg.arrival.deferred_from;
        let mut timings = ImportTimings {
            source: Some(deferred.map_or(msg.source, |from| from.source)),
            // Gossip decodes the block itself and reports both ends; the
            // req/resp codec has already decoded by the time a handler sees a
            // block, so that path reports no decode at all rather than a zero.
            decode_start: msg.arrival.decode_start,
            decode_end: msg.arrival.decode_start.map(|_| msg.arrival.handed_off),
            queue_start: Some(msg.arrival.handed_off),
            // A re-delivered block waited in this mailbox twice. The first wait
            // is the queue; the second is part of the hold, and ends here.
            queue_end: Some(deferred.map_or(picked_up, |from| from.at)),
            defer_start: deferred.map(|from| from.at),
            defer_end: deferred.map(|_| picked_up),
            admit_start: Some(picked_up),
            ..ImportTimings::default()
        };
        self.events
            .publish_block_gossip(&self.store, &msg.block, msg.announcement);
        // If message came from gossip, record its arrival.
        if msg.source == BlockSource::Gossip {
            let slot = msg.block.slot();
            if self.is_arrival_observable(slot) {
                metrics::observe_gossip_block_arrival(
                    arrival_ms,
                    &self.store.config().time_grid(),
                    slot,
                );
            }
        }

        // Beacon decides here, at arrival, what to do with a block whose
        // slot has not started: hold it if it is early only by clock
        // disparity, reject it otherwise. Arrival is the only place holding
        // it is still possible, since by the time the import cascade has the
        // block its caller is a loop with nowhere to put it back. See
        // `Self::defer_early_block`. Lean makes its own future-slot decision
        // inside that cascade, where rejecting is all it has to do.
        if self.store.chain() == Chain::Beacon {
            let slot = msg.block.slot();
            let ms_early = self.ms_until_slot_start(slot);
            if ms_early > 0 {
                let block_root = msg.block.message_hash_tree_root();
                if Duration::from_millis(ms_early) > MAXIMUM_GOSSIP_CLOCK_DISPARITY {
                    warn!(
                        %slot,
                        ms_early,
                        block_root = %ShortRoot(&block_root.0),
                        "Rejecting block: its slot starts further ahead than clock disparity allows"
                    );
                    self.discard_pending_subtree(block_root);
                    return;
                }
                info!(
                    %slot,
                    ms_early,
                    block_root = %ShortRoot(&block_root.0),
                    "Deferring block: its slot has not started yet"
                );
                self.defer_early_block(msg.block, timings, ctx);
                return;
            }
            // The slot has started on the wall clock. Make the store clock
            // agree before importing, since that is the clock `on_block`
            // asserts against and only the tick advances it: a tick still
            // owed for this slot (it is armed for the same instant a held
            // block is, and an import ahead of it can run long) would
            // otherwise turn a perfectly good block into a rejected one.
            // `on_tick` is idempotent through the store-clock guard in
            // `begin_tick`, and the comparison here keeps sync backfill, whose
            // blocks are never near the clock, from paying for the check at
            // all.
            let config = self.store.config();
            if fork_choice::get_current_slot(&self.store, &config) < slot {
                self.on_tick(unix_now_ms(), ctx).await;
            }
        }

        // The import path itself is common to every source and both chains.
        // Everything above ran on this block's behalf between the mailbox and
        // the import, the catch-up tick included, so it is its own section
        // rather than the head of the first pass's guards.
        timings.admit_end = Some(Instant::now());
        // Time the import at the block's arrival on this node, not at the
        // slot's start where the tick left the clock: `on_block` reads it for
        // the attestation and payload timeliness deadlines. The arrival is the
        // wire receipt (`decode_start`), which predates validation and the
        // mailbox wait; `arrival_ms` was sampled at pickup.
        self.advance_beacon_clock_to(msg.arrival.wire_ms(picked_up, arrival_ms));
        self.on_block(msg.block, timings).await;
        // A gloas envelope that arrived ahead of this block is judgeable now.
        self.settle_envelopes().await;

        // The import above may have left a last-slot block as head: the
        // moment to start the next epoch's transition (no-op on lean).
        self.maybe_start_epoch_precompute(epoch_precompute::Trigger::Head, ctx);
        // A head that moved past the lookahead point gets its own attributes.
        self.maybe_prepare_payload_attributes(ctx);
    }
}

impl Handler<NewExecutionPayloadEnvelope> for BlockChainServer {
    async fn handle(&mut self, msg: NewExecutionPayloadEnvelope, ctx: &Context<Self>) {
        // Beacon-only: lean has no execution payload envelopes.
        let ChainDuties::Beacon = &self.duties else {
            return;
        };
        let arrival_ms = unix_now_ms();
        let picked_up = Instant::now();
        self.receive_envelope(*msg.envelope, msg.arrival.wire_ms(picked_up, arrival_ms))
            .await;
        self.settle_envelopes().await;
        // A verified envelope can turn the head FULL, which changes the
        // execution block the next proposal extends.
        self.maybe_prepare_payload_attributes(ctx);
    }
}

impl Handler<NewPayloadAttestationMessage> for BlockChainServer {
    async fn handle(&mut self, msg: NewPayloadAttestationMessage, ctx: &Context<Self>) {
        // Beacon-only: lean has no payload timeliness committee.
        let ChainDuties::Beacon = &self.duties else {
            return;
        };
        // The catch-up tick a block gets: a tick still owed for the vote's
        // slot would otherwise leave the store a slot behind and drop every
        // vote of the new slot as not current.
        let slot = msg.message.data.slot;
        let config = self.store.config();
        if self.ms_until_slot_start(slot) == 0
            && fork_choice::get_current_slot(&self.store, &config) < slot
        {
            self.on_tick(unix_now_ms(), ctx).await;
        }
        self.apply_payload_attestation_message(&msg.message, &msg.arrival);
        // The PTC's votes on the head's payload decide whether the next
        // proposal extends it, and they arrive after the lookahead point.
        self.maybe_prepare_payload_attributes(ctx);
    }
}

impl Handler<NewProposerPreferences> for BlockChainServer {
    async fn handle(&mut self, msg: NewProposerPreferences, ctx: &Context<Self>) {
        // Beacon-only, and only the next slot's preferences change an event:
        // they name its fee recipient and gas target.
        let ChainDuties::Beacon = &self.duties else {
            return;
        };
        if msg.proposal_slot == self.wall_clock_slot() + 1 {
            self.maybe_prepare_payload_attributes(ctx);
        }
    }
}

impl Handler<NewAttestation> for BlockChainServer {
    async fn handle(&mut self, msg: NewAttestation, ctx: &Context<Self>) {
        // Lean-only. A beacon node subscribes to no attestation subnet, so
        // nothing delivers this message there; fork choice learns its votes
        // from block bodies inside `on_block` instead. `current_slot` below is
        // lean-only regardless, since it reads the store clock in intervals.
        let ChainDuties::Lean(_) = &self.duties else {
            return;
        };
        let arrival_ms = unix_now_ms();
        let data_slot = msg.attestation.data.slot;
        if self.is_arrival_observable(data_slot) {
            metrics::observe_gossip_attestation_arrival(
                arrival_ms,
                &self.store.config().time_grid(),
                data_slot,
            );
        }
        self.on_gossip_attestation(&msg.attestation);
        // Early aggregation only advances the current slot's group counts, so a
        // late- or future-slot attestation can never cross the threshold; skip
        // the check unless this attestation is for the store's current slot.
        // From the interval clock, the one the tick pipeline drives: this
        // gates on the slot the store has actually ticked into, not on the one
        // the wall clock has reached.
        let current_slot = self.store.intervals_since_genesis() / INTERVALS_PER_SLOT;
        if data_slot == current_slot {
            self.maybe_start_early_aggregation(ctx).await;
        }
    }
}

impl Handler<NewAggregatedAttestation> for BlockChainServer {
    async fn handle(&mut self, msg: NewAggregatedAttestation, _ctx: &Context<Self>) {
        // Lean-only: beacon gossip aggregates are out of scope for this actor.
        let ChainDuties::Lean(_) = &self.duties else {
            return;
        };
        let arrival_ms = unix_now_ms();
        metrics::observe_gossip_aggregation_arrival(arrival_ms, &self.store.config().time_grid());
        self.on_gossip_aggregated_attestation(msg.attestation);
    }
}

impl Handler<NewDataColumnSidecars> for BlockChainServer {
    async fn handle(&mut self, msg: NewDataColumnSidecars, ctx: &Context<Self>) {
        self.on_checked_data_columns(msg.sidecars).await;
        self.settle_envelopes().await;
        // The last column a held block or a parked envelope waited for imports
        // it, which can move the head or turn it FULL.
        self.maybe_prepare_payload_attributes(ctx);
    }
}

impl Handler<DataColumnSidecarsAwaitingParent> for BlockChainServer {
    async fn handle(&mut self, msg: DataColumnSidecarsAwaitingParent, _ctx: &Context<Self>) {
        self.park_data_columns(msg.sidecars, msg.signature);
    }
}

impl Handler<NewBeaconAggregate> for BlockChainServer {
    async fn handle(&mut self, msg: NewBeaconAggregate, _ctx: &Context<Self>) {
        // Beacon-only: nothing subscribes a lean node to this topic, so a
        // message here would be a dispatch bug rather than a chain that has
        // nothing to do with it. Dropped rather than panicked on, the way
        // every other handler treats a message for the other chain.
        let ChainDuties::Beacon = &self.duties else {
            return;
        };
        // Read before anything else: this is the wait no timing on the far
        // side of the mailbox can see, and it is where a backlog would show.
        metrics::observe_beacon_aggregate_mailbox_wait(msg.arrival.handed_off.elapsed());
        self.on_gossip_beacon_aggregate(msg.aggregate, msg.attesting_indices, msg.arrival);
    }
}

impl Handler<NewAttesterSlashing> for BlockChainServer {
    async fn handle(&mut self, msg: NewAttesterSlashing, _ctx: &Context<Self>) {
        // Beacon-only, and dropped on a lean node, for the reason
        // `NewBeaconAggregate` is.
        let ChainDuties::Beacon = &self.duties else {
            return;
        };
        self.on_wire_attester_slashing(*msg.slashing);
    }
}

// -------------------------------------------------------------------------
// Aggregation message handlers (worker → actor, actor → self for deadline)
// -------------------------------------------------------------------------
//
// All four are lean-only: a beacon follower never starts an aggregation
// session, so none of these messages are ever sent to one in practice. Each
// still opens with the `else { return }` guard rather than reaching for
// `lean()`, because a handler is the actor's outer boundary: dropping a
// message that does not apply to this chain is a real outcome there, while
// below it the same situation is a dispatch bug. See `ChainDuties`.

impl Handler<AggregateProduced> for BlockChainServer {
    async fn handle(&mut self, msg: AggregateProduced, _ctx: &Context<Self>) {
        let ChainDuties::Lean(lean) = &self.duties else {
            return;
        };
        let arrival_ms = unix_now_ms();

        // Drop results from a prior session (or from an unexpected late worker).
        // Current session may be None if the actor already cleaned it up; accept
        // the message only when ids match.
        let current = lean.current_aggregation.as_ref().map(|s| s.session_id);
        if current != Some(msg.session_id) {
            trace!(
                incoming_session_id = msg.session_id,
                current_session_id = ?current,
                "Dropping stale aggregate produced for non-current session"
            );
            return;
        }

        // Count our own aggregate in the same series as gossip-received ones,
        // so an aggregator does not report an empty aggregate arrival profile.
        // Delivery of this message is held to the interval-2 boundary upstream,
        // so a local aggregate lands near zero unless proving overran the
        // interval. Sharing one series with received aggregates is deliberate
        // and costs little in practice: a late aggregate is late for every node
        // at once, so both populations are dominated by production time rather
        // than propagation and their distributions look alike.
        metrics::observe_gossip_aggregation_arrival(arrival_ms, &self.store.config().time_grid());

        // Publish alignment is enforced upstream: the worker delays delivery of
        // this message until the interval-2 boundary, so by the time it lands
        // the aggregate is safe to apply and gossip immediately.
        aggregation::apply_aggregated_group(&mut self.store, &msg.output);

        // Surface our own freshly produced aggregate, the counterpart of the
        // gossip-received path in `on_gossip_aggregated_attestation` (we never
        // receive our own aggregate back over gossip). Low-rate.
        self.events.publish_lean_aggregate(
            msg.output.participants.clone(),
            msg.output.hashed.data().clone(),
        );

        if let Some(ref p2p) = self.p2p {
            let aggregate = SignedAggregatedAttestation {
                data: msg.output.hashed.data().clone(),
                proof: msg.output.proof,
            };
            let _ = p2p
                .publish_aggregated_attestation(aggregate)
                .inspect_err(|err| error!(%err, "Failed to publish aggregated attestation"));
        }
    }
}

impl Handler<EarlyAggregationCheck> for BlockChainServer {
    async fn handle(&mut self, _msg: EarlyAggregationCheck, ctx: &Context<Self>) {
        let ChainDuties::Lean(_) = &self.duties else {
            return;
        };
        self.maybe_start_early_aggregation(ctx).await;
    }
}

impl Handler<AggregationDone> for BlockChainServer {
    async fn handle(&mut self, msg: AggregationDone, _ctx: &Context<Self>) {
        let ChainDuties::Lean(lean) = &self.duties else {
            return;
        };
        aggregation::finalize_aggregation_session(&self.store);
        metrics::observe_committee_signatures_aggregation(msg.total_elapsed);

        let aggregation_elapsed = msg.total_elapsed;
        let early = lean
            .current_aggregation
            .as_ref()
            .is_some_and(|s| s.session_id == msg.session_id && s.early);
        info!(
            ?aggregation_elapsed,
            session_id = msg.session_id,
            groups_considered = msg.groups_considered,
            groups_aggregated = msg.groups_aggregated,
            total_raw_sigs = msg.total_raw_sigs,
            total_children = msg.total_children,
            cancelled = msg.cancelled,
            early,
            aggregation_deadline_ms =
                aggregation_deadline(self.store.config().milliseconds_per_interval()).as_millis()
                    as u64,
            "Committee signatures aggregated"
        );
    }
}

impl Handler<AggregationDeadline> for BlockChainServer {
    async fn handle(&mut self, msg: AggregationDeadline, _ctx: &Context<Self>) {
        let ChainDuties::Lean(lean) = &self.duties else {
            return;
        };
        if let Some(session) = &lean.current_aggregation
            && session.session_id == msg.session_id
        {
            session.cancel.cancel();
        }
    }
}

/// The `verdict` a `block_events` row records for an execution client's answer.
///
/// `NotRequired` is never one: a block that needs no verdict is not sent, and
/// a status the execution client returns always reads as one of the other
/// three (see `beacon_engine::outcome_label`). It writes no `el_end` row
/// rather than a value outside the documented set.
fn verdict_label(validity: &fork_choice::PayloadValidity) -> Option<&'static str> {
    match validity {
        fork_choice::PayloadValidity::NotRequired => None,
        fork_choice::PayloadValidity::Validated => Some("Valid"),
        fork_choice::PayloadValidity::Optimistic => Some("Optimistic"),
        fork_choice::PayloadValidity::Invalidated { .. } => Some("Invalid"),
    }
}

/// Serializes the pending-block count's writes to the process-wide observe
/// hub with the tests that read it back.
///
/// Every cascade and tick in this test binary reports its own count to the
/// one hub. A test that reads the count takes [`hold`] before it acts and
/// keeps it past its read, so every other test's report waits until it is
/// done, while the reports its own actions make on its thread go straight
/// through.
#[cfg(test)]
pub(crate) mod observe_lock {
    use std::cell::Cell;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    static LOCK: Mutex<()> = Mutex::new(());

    thread_local! {
        static HELD_HERE: Cell<bool> = const { Cell::new(false) };
    }

    /// The hub's pending count, written by this thread's reports alone for
    /// as long as it lives.
    pub(crate) struct Held {
        _guard: MutexGuard<'static, ()>,
    }

    impl Drop for Held {
        fn drop(&mut self) {
            HELD_HERE.with(|held| held.set(false));
        }
    }

    /// Takes the lock for a test that reads the pending count back. The
    /// lock guards no data, so one a failed test poisoned is taken anyway.
    pub(crate) fn hold() -> Held {
        let guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        HELD_HERE.with(|held| held.set(true));
        Held { _guard: guard }
    }

    /// The lock for one report, or `None` on the thread holding it.
    pub(crate) fn for_report() -> Option<MutexGuard<'static, ()>> {
        (!HELD_HERE.with(Cell::get)).then(|| LOCK.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// A step a test runs inside an import cascade, after each import and before
/// the checkpoint line that import may log, where a real block's own state
/// transition would have moved the checkpoints.
#[cfg(test)]
pub(crate) mod cascade_hook {
    use std::cell::RefCell;

    use ethlambda_storage::Store;

    type AfterImport = Box<dyn FnMut(&mut Store)>;

    thread_local! {
        static AFTER_IMPORT: RefCell<Option<AfterImport>> = const { RefCell::new(None) };
    }

    /// Runs `hook` after every import a cascade on this thread makes, until
    /// the returned value is dropped.
    pub(crate) fn install(hook: impl FnMut(&mut Store) + 'static) -> Installed {
        AFTER_IMPORT.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Installed
    }

    pub(crate) struct Installed;

    impl Drop for Installed {
        fn drop(&mut self) {
            AFTER_IMPORT.with(|slot| slot.borrow_mut().take());
        }
    }

    pub(crate) fn after_import(store: &mut Store) {
        AFTER_IMPORT.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(store);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    thread_local! {
        /// How many times `process_block`, the start of a block's state
        /// transition, has run on this thread: a test reads it before and
        /// after a call to show the call refused a block without starting
        /// one. Tests drive the actor's methods on their own thread.
        pub(crate) static PROCESS_BLOCK_CALLS: std::cell::Cell<u64> =
            const { std::cell::Cell::new(0) };
    }

    use std::sync::Arc;

    use super::*;
    use ethlambda_state_transition::beacon::fork_choice::seconds_to_milliseconds;
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::{
        BeaconState, deneb, electra, fulu, gloas, phase0, shared,
    };
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::preset;
    use ethlambda_types::checkpoint::Checkpoint;
    use ethlambda_types::state::State;
    use libssz::SszEncode as _;

    pub(crate) const GENESIS_TIME: u64 = 1_000;

    /// The JSON lines a DEBUG log file holds after `log` ran under it, on this
    /// thread.
    ///
    /// The directory is a fresh one the test alone created, made under the
    /// temporary directory's real path: the file sink refuses a symbolic link
    /// at any component of `--log.dir`, and on macOS the temporary directory
    /// sits under one (`/var` is a link to `/private/var`). It is removed when
    /// its guard drops, after the file is read.
    pub(crate) fn logged_lines(log: impl FnOnce()) -> Vec<serde_json::Value> {
        let parent = std::env::temp_dir()
            .canonicalize()
            .expect("the temporary directory's real path");
        let dir = tempfile::TempDir::new_in(parent).expect("a fresh temporary directory");
        let config = ethlambda_logging::LogConfig {
            filter: ethlambda_logging::FilterDefaults::Level(tracing::Level::DEBUG),
            console_stream: ethlambda_logging::ConsoleStream::Stderr,
            dir: Some(dir.path().to_path_buf()),
            file_format: ethlambda_logging::FileLogFormat::Json,
            flight_recorder_mb: 0,
            ..ethlambda_logging::LogConfig::default()
        };
        let (dispatch, guards) = ethlambda_logging::LoggingBuilder::new(&config)
            .env_lookup(|_| None)
            .build()
            .into_dispatch();
        tracing::dispatcher::with_default(&dispatch, log);
        let file = guards.file_path().expect("a log file").to_path_buf();
        drop(guards);
        let text = std::fs::read_to_string(&file).expect("the log file");
        drop(dir);
        text.lines()
            .map(|line| serde_json::from_str(line).expect("JSON"))
            .collect()
    }

    /// The names of a logged line's fields, sorted.
    fn field_names(line: &serde_json::Value) -> Vec<&str> {
        let fields = line["fields"].as_object().expect("fields");
        let mut names: Vec<&str> = fields.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    #[test]
    fn an_import_is_one_short_info_row_and_its_lineage_a_debug_one() {
        let server = beacon_server(beacon_store(GENESIS_TIME, 64));
        let mut root = H256::repeat_byte(0x5a);
        root.0[..2].copy_from_slice(&[0xb6, 0x4e]);
        let summary = ImportSummary {
            e2e_ms: Some(10_640.0),
            slot_offset_ms: Some(1_139_000),
            cl_ms: Some(312.6),
            new_payload_ms: None,
            el_wait_ms: Some(0.0),
            imported_here: true,
        };
        let lines = logged_lines(|| {
            server.log_block_imported(96, 7, root, H256::repeat_byte(0x11), &summary)
        });
        let [import, lineage] = lines.as_slice() else {
            panic!("two lines: {lines:#?}");
        };
        assert_eq!(import["level"], "INFO");
        assert_eq!(import["message"], "Imported block");
        assert_eq!(
            field_names(import),
            [
                "block_root",
                "cl_ms",
                "e2e_ms",
                "el_wait_ms",
                "epoch",
                "proposer",
                "slot",
                "slot_offset_ms"
            ]
        );
        assert_eq!(import["fields"]["block_root"], "0xb64e..5a5a");
        assert_eq!(import["fields"]["epoch"], 96 / preset::slots_per_epoch());

        assert_eq!(lineage["level"], "DEBUG");
        assert_eq!(lineage["message"], "Imported block lineage");
        assert_eq!(lineage["fields"]["parent_root"], "0x1111..1111");
        assert_eq!(lineage["fields"]["finalized_slot"], 64);
        assert!(lineage["fields"]["justified_slot"].is_u64(), "{lineage}");
        assert_eq!(lineage["corr_id"], import["corr_id"]);
    }

    /// A call site's own short root and a whole root the console shortens
    /// read the same.
    #[test]
    fn short_roots_have_the_consoles_shape() {
        for root in [
            H256::ZERO,
            H256::repeat_byte(0xff),
            H256(std::array::from_fn(|index| index as u8 * 7 + 3)),
        ] {
            let short = ShortRoot(&root.0).to_string();
            for ascii in [false, true] {
                assert_eq!(
                    ethlambda_logging::widgets::shorten_hash(&root.to_string(), ascii),
                    short
                );
            }
            assert_eq!(short.len(), "0x1234..abcd".len());
        }
    }

    /// Blocks finality passed while they waited are dropped with one warning
    /// that counts them all; a sweep with nothing to drop says nothing.
    #[test]
    fn finality_passing_held_blocks_is_one_warning() {
        let finalized_slot = 10;
        let mut store = beacon_store_fulu_at_genesis(GENESIS_TIME, finalized_slot);
        store
            .insert_signed_block(H256::ZERO, fulu_block(H256::ZERO, finalized_slot, 0))
            .unwrap();
        let mut server = beacon_server(store);
        let [stale, child, grandchild, live] = [1, 2, 3, 4].map(H256::repeat_byte);
        server.blocks_awaiting_columns.insert(stale, finalized_slot);
        server
            .blocks_awaiting_columns
            .insert(live, finalized_slot + 1);
        for (parent, child) in [(stale, child), (child, grandchild)] {
            server
                .pending_blocks
                .entry(parent)
                .or_default()
                .insert(child);
            server.pending_block_parents.insert(child, parent);
        }
        assert_eq!(server.pending_block_count(), 4);

        let warnings = |lines: Vec<serde_json::Value>| -> Vec<serde_json::Value> {
            lines
                .into_iter()
                .filter(|line| line["level"] == "WARN")
                .collect()
        };
        let first = warnings(logged_lines(|| {
            server.evict_held_blocks_at_or_below_finality()
        }));
        let [warning] = first.as_slice() else {
            panic!("one warning: {first:#?}");
        };
        assert_eq!(
            warning["message"],
            "Orphaned blocks discarded: finality passed them"
        );
        assert_eq!(warning["fields"]["finalized_slot"], finalized_slot);
        assert_eq!(warning["fields"]["discarded"], 3);
        assert_eq!(warning["fields"]["pending"], 1);
        assert_eq!(server.pending_block_count(), 1);
        assert!(server.blocks_awaiting_columns.contains_key(&live));

        let second = warnings(logged_lines(|| {
            server.evict_held_blocks_at_or_below_finality()
        }));
        assert!(second.is_empty(), "{second:#?}");
    }

    /// A block parked for a parent that never arrives is dropped by the
    /// finality sweep once finality passes its own slot, counted in the
    /// orphan warning, and the vitals' pending count drops with it. Before
    /// finality reaches it, the sweep leaves it alone.
    #[test]
    fn finality_passing_a_parked_block_drops_it() {
        let mut store = beacon_store(GENESIS_TIME, 0);
        let [missing_low, missing_high] = [0xa1, 0xa2].map(H256::repeat_byte);
        let low = bare_block(5, missing_low);
        let low_root = low.message_hash_tree_root();
        let high = bare_block(40, missing_high);
        let high_root = high.message_hash_tree_root();
        for (root, block) in [(low_root, low), (high_root, high)] {
            store.insert_pending_block(root, block).expect("insert");
        }
        let mut server = beacon_server(store);
        for (child, parent) in [(low_root, missing_low), (high_root, missing_high)] {
            server
                .pending_blocks
                .entry(parent)
                .or_default()
                .insert(child);
            server.pending_block_parents.insert(child, parent);
        }
        let orphan_warnings = |server: &mut BlockChainServer| -> Vec<serde_json::Value> {
            logged_lines(|| server.evict_held_blocks_at_or_below_finality())
                .into_iter()
                .filter(|line| line["message"] == "Orphaned blocks discarded: finality passed them")
                .collect()
        };
        let finalize = |server: &mut BlockChainServer, slot: u64| {
            let finalized = Checkpoint {
                root: H256::ZERO,
                slot,
            };
            let update = ForkCheckpoints::new(H256::ZERO, Some(finalized), Some(finalized));
            server.store.update_checkpoints(update).expect("update");
        };
        let observed = || ethlambda_logging::observe::snapshot().pending_blocks;
        let _hub = observe_lock::hold();
        server.report_pending_blocks();
        assert_eq!(observed(), Some(2), "the premise: both parked blocks");

        let quiet = orphan_warnings(&mut server);
        assert!(quiet.is_empty(), "{quiet:#?}");
        assert_eq!(server.pending_block_count(), 2);

        finalize(&mut server, 32);
        let first = orphan_warnings(&mut server);
        let [warning] = first.as_slice() else {
            panic!("one warning: {first:#?}");
        };
        assert_eq!(warning["level"], "WARN");
        assert_eq!(warning["fields"]["finalized_slot"], 32);
        assert_eq!(warning["fields"]["discarded"], 1);
        assert_eq!(warning["fields"]["pending"], 1);
        assert!(!server.pending_block_parents.contains_key(&low_root));
        assert!(!server.pending_blocks.contains_key(&missing_low));
        assert!(server.pending_block_parents.contains_key(&high_root));
        assert_eq!(observed(), Some(1), "the sweep reports what it dropped");

        finalize(&mut server, 64);
        let second = orphan_warnings(&mut server);
        let [warning] = second.as_slice() else {
            panic!("one warning: {second:#?}");
        };
        assert_eq!(warning["level"], "WARN");
        assert_eq!(warning["fields"]["discarded"], 1);
        assert_eq!(warning["fields"]["pending"], 0);
        assert!(server.pending_block_parents.is_empty());
        assert!(server.pending_blocks.is_empty());
        assert_eq!(observed(), Some(0));
    }

    /// A beacon server whose finality sweep at `finalized_slot` dropped a
    /// slot-30 block parked for its parent, leaving that block's row stored;
    /// with a runtime to drive it and the dropped block's root.
    fn server_after_sweeping_a_parked_block(
        finalized_slot: u64,
    ) -> (BlockChainServer, tokio::runtime::Runtime, H256) {
        let mut store = beacon_store(GENESIS_TIME, 0);
        // The head's block and post-state, for the precheck a block runs
        // before it waits for its parent. No validators, so proposer 0 is
        // one the head state lacks, and such a block is let through to wait.
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, bare_state())
            .expect("insert");
        let mut server = beacon_server(store);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");

        let missing = H256::repeat_byte(0xa1);
        let stale = bare_block(30, missing);
        let stale_root = stale.message_hash_tree_root();
        let outcome = runtime.block_on(server.process_or_pend_block(
            stale,
            ImportTimings::default(),
            &mut VecDeque::new(),
        ));
        assert_eq!(outcome, None, "its parent has no post-state");
        assert_eq!(
            server.pending_block_parents.get(&stale_root),
            Some(&missing),
            "the premise: the slot-30 block is parked for its parent"
        );

        let finalized = Checkpoint {
            root: H256::ZERO,
            slot: finalized_slot,
        };
        let update = ForkCheckpoints::new(H256::ZERO, Some(finalized), Some(finalized));
        server.store.update_checkpoints(update).expect("update");
        server.evict_held_blocks_at_or_below_finality();
        assert_eq!(server.parent_waits_swept_at, finalized_slot);
        assert_eq!(server.pending_block_count(), 0, "the sweep drops it");
        assert!(server.held_timings.is_empty());
        assert!(
            server.store.block_entry(&stale_root).is_some(),
            "the premise: its row outlives the sweep"
        );
        assert!(
            server.rejected_orphans.contains(&stale_root),
            "the sweep records the block it drops"
        );
        (server, runtime, stale_root)
    }

    /// A block whose missing ancestor is at or below the finalized slot is
    /// discarded without being stored or parked: that ancestor can never be
    /// imported, so neither can anything built on it. The ancestor's row
    /// outlives the sweep that took it out of the parent-wait indexes, and
    /// the sweep looks again only once finality moves, so parking the child
    /// would keep it held until then, with nothing to release it.
    ///
    /// The sweep records the block it drops as orphaned, so its child is
    /// settled with one set lookup; the child is recorded in turn, and its
    /// grandchild, with no row of the child to walk through, is settled by
    /// the set alone, even once the bounded set has evicted the child but
    /// still holds the grandchild. A node that forgot the set (a restart)
    /// still rejects the child by walking to the swept block's row. None of
    /// it is the WARN an orphaned held block gets, since nothing held is
    /// dropped, and a finalized block with a post-state is never recorded.
    #[test]
    fn a_child_of_a_swept_finalized_block_is_not_parked() {
        let finalized_slot = 32;
        let (mut server, runtime, stale_root) =
            server_after_sweeping_a_parked_block(finalized_slot);
        let child = bare_block(33, stale_root);
        let child_root = child.message_hash_tree_root();
        let grandchild = bare_block(34, child_root);
        let grandchild_root = grandchild.message_hash_tree_root();

        let _hub = observe_lock::hold();
        // Delivers one block through a cascade and checks that it was
        // discarded with nothing stored, parked or warned about, returning
        // the ancestor the discard names.
        let deliver = |server: &mut BlockChainServer, block: SignedBeaconBlock| {
            let root = block.message_hash_tree_root();
            // A count no report makes, so a cascade that reports nothing
            // fails the read below too.
            ethlambda_logging::observe::report_pending_blocks(u64::MAX);
            let lines = logged_lines(|| {
                let queue = VecDeque::from([(block, ImportTimings::default())]);
                let mut cascade = CascadeTimings::starting_now();
                let (outcome, _) = runtime.block_on(server.run_import_cascade(queue, &mut cascade));
                assert_eq!(outcome, None, "nothing it builds on can be imported");
            });

            assert!(
                server.store.block_entry(&root).is_none(),
                "the block is not stored"
            );
            assert!(
                server.pending_blocks.is_empty(),
                "no child set is kept: {:?}",
                server.pending_blocks
            );
            assert!(
                server.pending_block_parents.is_empty(),
                "nothing waits for a parent: {:?}",
                server.pending_block_parents
            );
            assert!(server.held_timings.is_empty(), "no timings are kept");
            assert!(server.rejected_orphans.contains(&root));
            assert_eq!(
                ethlambda_logging::observe::snapshot().pending_blocks,
                Some(0),
                "the vitals count no held block"
            );
            let warnings: Vec<_> = lines
                .iter()
                .filter(|line| line["level"] == "WARN")
                .collect();
            assert!(
                warnings.is_empty(),
                "nothing held was dropped: {warnings:#?}"
            );
            let discards: Vec<_> = lines
                .iter()
                .filter(|line| {
                    line["message"] == "Block builds on an orphaned ancestor, discarding"
                })
                .collect();
            let [discard] = discards.as_slice() else {
                panic!("one discard line: {lines:#?}");
            };
            assert_eq!(discard["level"], "DEBUG");
            assert_eq!(discard["fields"]["finalized_slot"], finalized_slot);
            discard["fields"]["ancestor_root"].clone()
        };
        let short = |root: H256| serde_json::Value::from(ShortRoot(&root.0).to_string());

        assert_eq!(deliver(&mut server, child.clone()), short(stale_root));
        assert_eq!(
            deliver(&mut server, grandchild.clone()),
            short(child_root),
            "the child, which has no row to walk through, settles it"
        );
        assert!(server.rejected_orphans.contains(&grandchild_root));

        // The set is bounded and evicts its oldest roots first, so it can
        // forget the child while it still holds the grandchild. The
        // grandchild, delivered again, is then settled by its own root: its
        // parent has no row to walk to.
        let mut filler = 0u64;
        while server.rejected_orphans.contains(&child_root) {
            assert!(
                filler <= MAX_REJECTED_ORPHANS as u64,
                "the set never evicts the child"
            );
            let mut root = H256::repeat_byte(0xf0);
            root.0[..8].copy_from_slice(&filler.to_be_bytes());
            server.rejected_orphans.insert(root);
            filler += 1;
        }
        assert!(
            server.rejected_orphans.contains(&grandchild_root),
            "the premise: the grandchild outlives the child in the set"
        );
        assert_eq!(
            deliver(&mut server, grandchild),
            short(child_root),
            "the grandchild's own root settles it"
        );

        // A restart forgets the set but keeps the swept block's row.
        server.rejected_orphans = RejectedOrphans::default();
        assert_eq!(
            deliver(&mut server, child),
            short(stale_root),
            "the walk reaches the swept block's row"
        );
        assert!(server.rejected_orphans.contains(&stale_root));

        // A block at or below finality that has a post-state is imported,
        // not orphaned.
        let imported = bare_block(31, H256::ZERO);
        let imported_root = imported.message_hash_tree_root();
        server
            .store
            .insert_signed_block(imported_root, imported.clone())
            .expect("insert");
        server
            .store
            .insert_state(imported_root, bare_state())
            .expect("insert");
        let outcome = runtime.block_on(server.process_or_pend_block(
            imported,
            ImportTimings::default(),
            &mut VecDeque::new(),
        ));
        assert_eq!(outcome, None, "a finalized block is not imported again");
        assert!(!server.rejected_orphans.contains(&imported_root));

        assert_eq!(
            server.parent_waits_swept_at, finalized_slot,
            "the premise: finality never moved, so no sweep would look again"
        );
    }

    /// A block already parked on one that is then rejected as orphaned goes
    /// with it, under the WARN an orphaned held block gets: the grandchild
    /// of a swept block arrives first and waits for the child, and the
    /// child, built on the swept block, can never be imported.
    #[test]
    fn a_block_parked_on_a_rejected_orphan_goes_with_it() {
        let finalized_slot = 32;
        let (mut server, runtime, stale_root) =
            server_after_sweeping_a_parked_block(finalized_slot);
        let child = bare_block(33, stale_root);
        let child_root = child.message_hash_tree_root();
        let grandchild = bare_block(34, child_root);
        let grandchild_root = grandchild.message_hash_tree_root();

        let outcome = runtime.block_on(server.process_or_pend_block(
            grandchild,
            ImportTimings::default(),
            &mut VecDeque::new(),
        ));
        assert_eq!(outcome, None, "its parent has no post-state");
        assert_eq!(
            server.pending_block_parents.get(&grandchild_root),
            Some(&child_root),
            "the premise: the grandchild is parked for the child"
        );

        let lines = logged_lines(|| {
            let outcome = runtime.block_on(server.process_or_pend_block(
                child,
                ImportTimings::default(),
                &mut VecDeque::new(),
            ));
            assert_eq!(outcome, None, "nothing it builds on can be imported");
        });
        let warnings: Vec<_> = lines
            .iter()
            .filter(|line| line["level"] == "WARN")
            .collect();
        let [warning] = warnings.as_slice() else {
            panic!("one warning: {lines:#?}");
        };
        assert_eq!(
            warning["message"],
            "Orphaned blocks discarded: finality passed them"
        );
        assert_eq!(warning["fields"]["finalized_slot"], finalized_slot);
        assert_eq!(warning["fields"]["discarded"], 1, "the grandchild alone");
        assert_eq!(warning["fields"]["pending"], 0);
        assert!(server.pending_blocks.is_empty());
        assert!(server.pending_block_parents.is_empty());
        assert!(server.held_timings.is_empty());
        assert!(server.store.block_entry(&child_root).is_none());
        assert!(server.rejected_orphans.contains(&child_root));
        assert!(server.rejected_orphans.contains(&grandchild_root));
    }

    #[test]
    fn the_rejected_orphans_set_keeps_the_newest_roots_up_to_its_bound() {
        let root = |index: usize| {
            let mut root = H256::ZERO;
            root.0[..8].copy_from_slice(&(index as u64).to_be_bytes());
            root
        };
        let consistent = |set: &RejectedOrphans| {
            assert_eq!(set.roots.len(), set.order.len());
            assert!(set.order.iter().all(|root| set.roots.contains(root)));
        };
        let mut set = RejectedOrphans::default();

        for index in 0..MAX_REJECTED_ORPHANS {
            set.insert(root(index));
        }
        // A root already held is not inserted twice, nor moved to the back.
        set.insert(root(0));
        assert_eq!(set.order.len(), MAX_REJECTED_ORPHANS);
        assert_eq!(set.order.front(), Some(&root(0)));
        consistent(&set);

        let overflow = 3;
        for index in MAX_REJECTED_ORPHANS..MAX_REJECTED_ORPHANS + overflow {
            set.insert(root(index));
        }
        assert_eq!(set.order.len(), MAX_REJECTED_ORPHANS);
        consistent(&set);
        for index in 0..overflow {
            assert!(!set.contains(&root(index)), "the oldest go first");
        }
        for index in overflow..MAX_REJECTED_ORPHANS + overflow {
            assert!(set.contains(&root(index)));
        }
        assert_eq!(set.order.front(), Some(&root(overflow)));
        assert_eq!(
            set.order.back(),
            Some(&root(MAX_REJECTED_ORPHANS + overflow - 1))
        );
    }

    fn config(milliseconds_per_slot: u64) -> ChainConfig {
        ChainConfig::new(GENESIS_TIME, milliseconds_per_slot)
    }

    #[test]
    fn interval_boundaries_scale_with_the_slot_duration() {
        let default = config(DEFAULT_MILLISECONDS_PER_SLOT);
        let doubled = config(2 * DEFAULT_MILLISECONDS_PER_SLOT);

        // Same interval index, twice the offset.
        for interval in [
            SlotInterval::BlockPublication,
            SlotInterval::AttestationProduction,
            SlotInterval::Aggregation,
            SlotInterval::SafeTargetUpdate,
            SlotInterval::EndOfSlot,
        ] {
            let at_default = interval.to_ms_since_genesis(7, &default);
            assert_eq!(interval.to_ms_since_genesis(7, &doubled), 2 * at_default);
        }
    }

    #[test]
    fn a_hostile_slot_saturates_instead_of_overflowing() {
        let config = config(DEFAULT_MILLISECONDS_PER_SLOT);

        // Arrival metrics reach `to_ms_since_genesis` with an unvalidated
        // gossip slot, so neither the multiply nor the interval offset may
        // panic in a debug build or wrap in a release one.
        for interval in [
            SlotInterval::BlockPublication,
            SlotInterval::AttestationProduction,
            SlotInterval::Aggregation,
            SlotInterval::SafeTargetUpdate,
            SlotInterval::EndOfSlot,
        ] {
            assert_eq!(interval.to_ms_since_genesis(u64::MAX, &config), u64::MAX);
        }
    }

    #[test]
    fn interval_conversions_round_trip() {
        let config = config(8_000);

        for slot in [0, 1, 42] {
            for interval in [
                SlotInterval::BlockPublication,
                SlotInterval::AttestationProduction,
                SlotInterval::Aggregation,
                SlotInterval::SafeTargetUpdate,
                SlotInterval::EndOfSlot,
            ] {
                let start = interval.to_ms_since_genesis(slot, &config);
                assert_eq!(
                    SlotInterval::from_ms_since_genesis(start, &config),
                    interval
                );
                // Still the same interval one millisecond before the next boundary.
                let last_ms = start + config.milliseconds_per_interval() - 1;
                assert_eq!(
                    SlotInterval::from_ms_since_genesis(last_ms, &config),
                    interval
                );
            }
        }
    }

    #[test]
    fn next_interval_is_a_full_interval_away_at_a_boundary() {
        let config = config(8_000);
        let genesis_ms = config.genesis_time_ms();

        assert_eq!(ms_until_next_interval(genesis_ms, &config), 1_600);
        assert_eq!(ms_until_next_interval(genesis_ms + 1, &config), 1_599);
        assert_eq!(ms_until_next_interval(genesis_ms + 1_599, &config), 1);
        assert_eq!(ms_until_next_interval(genesis_ms + 1_600, &config), 1_600);
    }

    #[test]
    fn before_genesis_the_next_tick_is_genesis_itself() {
        let config = config(8_000);
        let genesis_ms = config.genesis_time_ms();

        assert_eq!(ms_until_next_interval(genesis_ms - 500, &config), 500);
    }

    #[test]
    fn aggregation_deadline_is_one_interval() {
        let config = config(8_000);
        assert_eq!(
            aggregation_deadline(config.milliseconds_per_interval()),
            Duration::from_millis(1_600)
        );
    }

    // -----------------------------------------------------------------
    // ms_until_next_interval / ms_until_next_beacon_slot
    //
    // Both helpers share one shape (elapsed-since-genesis modulo a
    // cadence, with a special case before genesis); these mirror each
    // other's cases so a regression in one grid shows up the same way
    // as in the other.
    // -----------------------------------------------------------------

    #[test]
    fn ms_until_next_interval_returns_a_whole_interval_exactly_on_a_boundary() {
        // A sample taken right on an interval boundary must still schedule a
        // full interval ahead. Regression guard: the beacon slice refactored
        // this function's only caller (`ms_until_next_tick`) to dispatch by
        // chain, and a boundary sample returning zero here would spin the
        // tick loop instead of waiting out the interval.
        let cfg = config(DEFAULT_MILLISECONDS_PER_SLOT);
        assert_eq!(
            ms_until_next_interval(cfg.genesis_time_ms(), &cfg),
            cfg.milliseconds_per_interval()
        );
    }

    #[test]
    fn ms_until_next_interval_returns_the_remainder_mid_interval() {
        let cfg = config(DEFAULT_MILLISECONDS_PER_SLOT);
        let elapsed_into_interval = 300;
        let now_ms = cfg.genesis_time_ms() + elapsed_into_interval;
        assert_eq!(
            ms_until_next_interval(now_ms, &cfg),
            cfg.milliseconds_per_interval() - elapsed_into_interval
        );
    }

    #[test]
    fn ms_until_next_interval_waits_for_genesis_itself_when_called_early() {
        let cfg = config(DEFAULT_MILLISECONDS_PER_SLOT);
        let now_ms = cfg.genesis_time_ms() - 600;
        assert_eq!(
            ms_until_next_interval(now_ms, &cfg),
            cfg.genesis_time_ms() - now_ms
        );
    }

    #[test]
    fn ms_until_next_beacon_slot_returns_a_whole_slot_exactly_on_a_boundary() {
        // Beacon's counterpart to the interval case above: a boundary sample
        // must schedule a whole slot ahead, since the beacon tick loop has no
        // sub-slot grid to fall back on if this ever returned less.
        let genesis_time_ms = 1_000;
        let slot_duration_ms = Config::mainnet().slot_duration_ms;
        assert_eq!(
            ms_until_next_beacon_slot(genesis_time_ms, genesis_time_ms, slot_duration_ms),
            slot_duration_ms
        );
    }

    #[test]
    fn ms_until_next_beacon_slot_returns_the_remainder_mid_slot() {
        let genesis_time_ms = 1_000;
        let slot_duration_ms = Config::mainnet().slot_duration_ms;
        let elapsed_into_slot = 5_000;
        let now_ms = genesis_time_ms + elapsed_into_slot;
        assert_eq!(
            ms_until_next_beacon_slot(now_ms, genesis_time_ms, slot_duration_ms),
            slot_duration_ms - elapsed_into_slot
        );
    }

    #[test]
    fn ms_until_next_beacon_slot_waits_for_genesis_itself_when_called_early() {
        let genesis_time_ms = 1_000;
        let slot_duration_ms = Config::mainnet().slot_duration_ms;
        let now_ms = 400;
        assert_eq!(
            ms_until_next_beacon_slot(now_ms, genesis_time_ms, slot_duration_ms),
            genesis_time_ms - now_ms
        );
    }

    /// A beacon store anchored at a zero root, with `genesis_time` (Unix
    /// seconds) and both realized checkpoints at `finalized_slot`.
    ///
    /// No anchor state is written: its only caller asserts on the chain tag
    /// `Store::init_beacon` sets, which is seeded before any state is.
    pub(crate) fn beacon_store(genesis_time: u64, finalized_slot: u64) -> Store {
        beacon_store_with_config(genesis_time, finalized_slot, Config::mainnet())
    }

    /// A beacon store whose fulu activation is genesis, so a fulu-shaped block
    /// at a single-digit slot is a coherent fixture rather than one sitting
    /// thousands of epochs before its own fork.
    ///
    /// Needed by anything exercising the availability gate: that gate stops at
    /// the fulu fork (see `da_check_required_for_slot`), so under
    /// [`Config::mainnet`]'s real schedule a slot-2 block is simply not a
    /// block the gate has any business holding.
    fn beacon_store_fulu_at_genesis(genesis_time: u64, finalized_slot: u64) -> Store {
        beacon_store_with_config(
            genesis_time,
            finalized_slot,
            Config::mainnet().with_fork_epoch(ForkName::Fulu, 0),
        )
    }

    pub(crate) fn beacon_store_with_config(
        genesis_time: u64,
        finalized_slot: u64,
        config: Config,
    ) -> Store {
        let backend = Arc::new(InMemoryBackend::default());
        beacon_store_on(backend, genesis_time, finalized_slot, config)
    }

    /// [`beacon_store_with_config`] over `backend`, for a test that reaches
    /// into the rows behind the store.
    fn beacon_store_on(
        backend: Arc<dyn ethlambda_storage::StorageBackend>,
        genesis_time: u64,
        finalized_slot: u64,
        config: Config,
    ) -> Store {
        let anchor_root = H256::ZERO;
        let anchor_checkpoint = Checkpoint {
            root: anchor_root,
            slot: finalized_slot,
        };
        Store::init_beacon(
            backend,
            genesis_time,
            config,
            anchor_root,
            anchor_checkpoint,
            finalized_slot,
        )
    }

    // -----------------------------------------------------------------
    // spawn / spawn_beacon chain assertions
    //
    // Both panic on their very first line, before either constructor
    // touches anything that would need a running actor context, so a
    // plain #[test] (no tokio runtime) is enough to observe them.
    // -----------------------------------------------------------------

    #[test]
    #[should_panic(expected = "BlockChain::spawn requires a lean store")]
    fn spawn_panics_when_handed_a_beacon_store() {
        // Guards against pairing a lean-shaped BlockChainConfig (validator
        // keys, aggregator role, proposer policy) with a beacon store, which
        // would corrupt the directory the moment any duty touched it.
        let store = beacon_store(0, 0);
        let config = BlockChainConfig {
            aggregator: AggregatorController::new(false),
            sync_status_controller: SyncStatusController::default(),
            attestation_committee_count: 0,
            gate_duties: true,
            subscribed_subnets: HashSet::new(),
            aggregation_duty_subnet: 0,
            skip_redundant_aggregation: false,
            proposer_config: ProposerConfig {
                enable_proposer_aggregation: false,
                max_attestations_per_block: 0,
            },
        };

        let _ = BlockChain::spawn(store, HashMap::new(), config, EventBus::default());
    }

    #[test]
    #[should_panic(expected = "BlockChain::spawn_beacon requires a beacon store")]
    fn spawn_beacon_panics_when_handed_a_lean_store() {
        // Mirror of the assertion above: a beacon follower's spawn path must
        // never run against lean-shaped state either.
        let backend = Arc::new(InMemoryBackend::default());
        let store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, Vec::new()),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        let _ = BlockChain::spawn_beacon(
            store,
            SyncStatusController::default(),
            EventBus::default(),
            Vec::new(),
            None,
            constants::SAFE_SLOTS_TO_IMPORT_OPTIMISTICALLY,
            PayloadPreparation::default(),
        );
    }

    // -----------------------------------------------------------------
    // Data column sidecars: keeping, parking and replaying them
    //
    // These call the methods directly on a plain `BlockChainServer`, built
    // the way `start_actor` builds one but never spawned: there is no mailbox
    // to drive. The checks themselves run in the p2p layer and are tested
    // with `beacon::gossip::column`.
    // -----------------------------------------------------------------

    /// [`beacon_server`] for a lean store, with lean's sync thresholds. The
    /// chain duties stay the beacon arm's: nothing these tests drive reaches
    /// a lean duty.
    pub(crate) fn lean_server(store: Store) -> BlockChainServer {
        let mut server = beacon_server(store);
        server.sync_status = SyncStatusTracker::new(false, SyncThresholds::LEAN);
        server
    }

    pub(crate) fn beacon_server(store: Store) -> BlockChainServer {
        let light_client =
            (store.chain() == Chain::Beacon).then(|| LightClientCollector::resume(&store));
        BlockChainServer {
            light_client,
            events: ChainEvents::new(EventBus::default(), &store),
            store,
            p2p: None,
            own: None,
            pending_blocks: HashMap::new(),
            pending_block_parents: HashMap::new(),
            parent_waits_swept_at: 0,
            rejected_orphans: RejectedOrphans::default(),
            blocks_awaiting_columns: HashMap::new(),
            held_timings: HashMap::new(),
            cascade_telemetry: CascadeTelemetry::default(),
            sidecars_awaiting_parent: HashMap::new(),
            column_parking: ColumnParking::default(),
            envelopes: EnvelopeQueues::default(),
            beacon_aggregates: Default::default(),
            glamsterdam_banner: Default::default(),
            payload_attributes: Default::default(),
            custody_columns: Vec::new(),
            blob_asks: beacon_blobs::AskBudget::default(),
            column_masks: ColumnMasks::default(),
            reconstructions: Reconstructions::default(),
            engine: None,
            safe_slots_to_import_optimistically: constants::SAFE_SLOTS_TO_IMPORT_OPTIMISTICALLY,
            last_tick_instant: None,
            epoch_precompute_in_flight: None,
            key_sums_warming: Default::default(),
            sync_status: SyncStatusTracker::new(false, SyncThresholds::beacon()),
            sync_status_controller: SyncStatusController::default(),
            duties: ChainDuties::Beacon,
        }
    }

    /// A sidecar naming `slot` and `parent_root`, structurally valid enough to
    /// clear `verify_data_column_sidecar` (one commitment, one proof, one
    /// column cell, all the same length), so the chain checks judge it on its
    /// parent rather than its shape; every other field is its type's default,
    /// since nothing under test reads past the header.
    pub(crate) fn sidecar_at(slot: u64, parent_root: H256) -> fulu::DataColumnSidecar {
        let cell: fulu::Cell = libssz_types::SszVector::try_from(vec![0u8; preset::BYTES_PER_CELL])
            .expect("exact cell size");
        fulu::DataColumnSidecar {
            index: 0,
            column: vec![cell].try_into().expect("within the per-block limit"),
            kzg_commitments: vec![ethlambda_types::beacon::primitives::KzgCommitment::default()]
                .try_into()
                .expect("within the per-block limit"),
            kzg_proofs: vec![ethlambda_types::beacon::primitives::KzgProof::default()]
                .try_into()
                .expect("within the per-block limit"),
            signed_block_header: shared::SignedBeaconBlockHeader {
                message: shared::BeaconBlockHeader {
                    slot,
                    parent_root,
                    ..Default::default()
                },
                signature: Default::default(),
            },
            // `SszVector` carries its length in the type, so unlike the
            // `SszList` fields above there is no length-zero default for it.
            kzg_commitments_inclusion_proof: vec![
                H256::ZERO;
                preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
            ]
            .try_into()
            .expect("exactly the required depth"),
        }
    }

    /// A phase0 block good for nothing but its `(slot, parent_root)` pair:
    /// what `Store::insert_signed_block` writes into `LiveChain`, which is
    /// all `get_checkpoint_block`'s ancestry walk ever reads. The fork is
    /// irrelevant to that walk, so the cheapest shape to build stands in.
    pub(crate) fn bare_block(slot: u64, parent_root: H256) -> SignedBeaconBlock {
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

    /// A structurally minimal phase0 state, good for nothing but existing.
    /// The parent check under test never reads a state's contents, only
    /// whether `Store::get_state` finds one at all, so this only needs to
    /// satisfy the type checker and `Store::insert_state`.
    ///
    /// `latest_block_header.parent_root` is set to a root nothing else in a
    /// test ever writes, so `Store::block_entry` reports it unknown and
    /// `insert_state` takes that as "first state on record" and stores a
    /// plain snapshot, rather than trying to diff against a parent state
    /// this helper never creates.
    pub(crate) fn bare_state() -> BeaconState {
        let block_roots = vec![H256::ZERO; preset::slots_per_historical_root()]
            .try_into()
            .expect("exactly the preset length");
        let state_roots = vec![H256::ZERO; preset::slots_per_historical_root()]
            .try_into()
            .expect("exactly the preset length");
        let randao_mixes = vec![H256::ZERO; preset::epochs_per_historical_vector()]
            .try_into()
            .expect("exactly the preset length");
        let slashings = vec![0u64; preset::epochs_per_slashings_vector()]
            .try_into()
            .expect("exactly the preset length");
        BeaconState::Phase0(phase0::BeaconState {
            genesis_time: 0,
            genesis_validators_root: H256::ZERO,
            slot: 0,
            fork: Default::default(),
            latest_block_header: shared::BeaconBlockHeader {
                parent_root: H256::repeat_byte(0xee),
                ..Default::default()
            },
            block_roots,
            state_roots,
            historical_roots: Default::default(),
            eth1_data: Default::default(),
            eth1_data_votes: Default::default(),
            eth1_deposit_index: 0,
            validators: Default::default(),
            balances: Default::default(),
            randao_mixes,
            slashings,
            previous_epoch_attestations: Default::default(),
            current_epoch_attestations: Default::default(),
            justification_bits: Default::default(),
            previous_justified_checkpoint: Default::default(),
            current_justified_checkpoint: Default::default(),
            finalized_checkpoint: Default::default(),
        })
    }

    /// [`bare_state`] with validator 0, the proposer of every block these
    /// tests build, registered under the key [`signed_by_proposer`] signs
    /// with: a block has to pass `precheck_block` against a state like this
    /// before it may wait, for its parent (against the head's) or for its
    /// custody columns (against its parent's).
    pub(crate) fn keyed_bare_state() -> BeaconState {
        use ethlambda_state_transition::beacon::helpers::test_state;

        let keyed = test_state::with_signing_validators_at(ForkName::Phase0, 1);
        let validator = keyed.validator(0).expect("one validator").clone();
        let mut state = bare_state();
        state
            .push_validator(validator, preset::MAX_EFFECTIVE_BALANCE)
            .expect("one validator fits the registry");
        state.apply_pending_mutations();
        state
    }

    /// `block` signed by its proposer's [`keyed_bare_state`] key, under
    /// `config`'s fork version at the block's epoch: the signature
    /// `precheck_block` verifies.
    pub(crate) fn signed_by_proposer(
        mut block: SignedBeaconBlock,
        config: &Config,
    ) -> SignedBeaconBlock {
        use ethlambda_state_transition::beacon::helpers::test_state::sign_for;
        use ethlambda_types::beacon::constants::DOMAIN_BEACON_PROPOSER;
        use ethlambda_types::beacon::signing::{
            compute_domain, compute_epoch_at_slot, compute_signing_root,
        };

        let fork_version =
            config.fork_version(config.fork_at_epoch(compute_epoch_at_slot(block.slot())));
        // `bare_state`'s genesis validators root.
        let domain = compute_domain(DOMAIN_BEACON_PROPOSER, fork_version, H256::ZERO);
        let signing_root = compute_signing_root(block.message_hash_tree_root(), domain);
        let signature = sign_for(block.proposer_index() as usize, signing_root);
        match &mut block {
            SignedBeaconBlock::Phase0(inner) => inner.signature = signature,
            SignedBeaconBlock::Fulu(inner) => inner.signature = signature,
            _ => unreachable!("these tests build phase0 and fulu blocks only"),
        }
        block
    }

    #[test]
    fn the_availability_gate_stops_at_the_window_peers_must_serve() {
        let config = Config::mainnet();
        let fulu_start = config.fulu_fork_epoch * preset::slots_per_epoch();
        // Far enough past fulu that the retention window, not the fork, is
        // what sets the boundary.
        let window = config.min_epochs_for_data_column_sidecars_requests;
        assert_eq!(
            window,
            constants::MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS
        );
        let current_epoch = config.fulu_fork_epoch + window + 100;
        let current_slot = current_epoch * preset::slots_per_epoch();
        let boundary_epoch = current_epoch - window;

        // Inside the window: peers MUST be able to serve these, so insisting
        // is fair.
        assert!(da_check_required_for_slot(
            current_slot,
            current_slot,
            &config
        ));
        assert!(da_check_required_for_slot(
            boundary_epoch * preset::slots_per_epoch(),
            current_slot,
            &config
        ));

        // One epoch below it a peer MAY answer ResourceUnavailable, so holding
        // a block there would stall the chain against data the network is
        // entitled to have dropped.
        assert!(!da_check_required_for_slot(
            (boundary_epoch - 1) * preset::slots_per_epoch(),
            current_slot,
            &config
        ));

        // Before fulu there is no column matrix to be available at all, and
        // the boundary must not walk below the fork even when the retention
        // window reaches past it.
        let just_after_fork = fulu_start + preset::slots_per_epoch();
        assert!(da_check_required_for_slot(
            just_after_fork,
            just_after_fork,
            &config
        ));
        assert!(!da_check_required_for_slot(
            fulu_start - 1,
            just_after_fork,
            &config
        ));
    }

    /// The window is the network's config value, not mainnet's constant: a
    /// devnet that keeps 256 epochs stops insisting on columns, and prunes
    /// them, at 256 epochs, and the two boundaries are the same slot.
    #[test]
    fn the_retention_window_is_the_networks_own() {
        let mainnet = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let devnet = Config {
            min_epochs_for_data_column_sidecars_requests: 256,
            ..mainnet.clone()
        };
        let spe = preset::slots_per_epoch();
        let current_slot = 10_000 * spe + 3;
        let unbounded = u64::MAX;

        for (config, window) in [(&mainnet, 4_096), (&devnet, 256)] {
            let cutoff = data_column_retention_cutoff(current_slot, unbounded, config);
            assert_eq!(cutoff, (10_000 - window) * spe);
            // The first slot kept is the first the gate still insists on, and
            // the last one dropped is the last it no longer does.
            assert!(da_check_required_for_slot(cutoff, current_slot, config));
            assert!(!da_check_required_for_slot(
                cutoff - 1,
                current_slot,
                config
            ));
        }

        // Never past the finalized slot, whatever the clock says.
        assert_eq!(data_column_retention_cutoff(current_slot, 77, &devnet), 77);
        // Before the window has run once, nothing is pruned.
        assert_eq!(
            data_column_retention_cutoff(255 * spe, unbounded, &devnet),
            0
        );
    }

    /// Finality prunes the columns past the retention window, records the
    /// floor `Status` advertises, and drops the masks of finalized blocks.
    #[test]
    fn finality_prunes_columns_past_the_window_and_forgets_their_masks() {
        let spe = preset::slots_per_epoch();
        let config = Config {
            min_epochs_for_data_column_sidecars_requests: 2,
            ..Config::mainnet().with_fork_epoch(ForkName::Fulu, 0)
        };
        // Finalized well past the window, the clock at epoch 10: the cutoff is
        // the first slot of epoch 8.
        let finalized_slot = 9 * spe;
        let mut store = beacon_store_with_config(0, finalized_slot, config.clone());
        store
            .set_time_ms(10 * spe * config.slot_duration_ms)
            .unwrap();
        // The finalized root's block, at the checkpoint's own slot.
        store
            .insert_signed_block(H256::ZERO, fulu_block(H256::ZERO, finalized_slot, 0))
            .unwrap();
        let mut server = beacon_server(store);
        let root = H256::repeat_byte(4);
        for slot in [8 * spe - 1, 8 * spe] {
            server
                .store
                .put_data_column_sidecar(slot, &root, 0, vec![1])
                .unwrap();
        }
        server
            .column_masks
            .get_or_load(&server.store, 8 * spe, &root);
        server
            .column_masks
            .get_or_load(&server.store, 9 * spe + 1, &root);

        server.evict_held_blocks_at_or_below_finality();

        assert!(
            server
                .store
                .data_column_indices_for(8 * spe - 1, &root)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            server
                .store
                .data_column_indices_for(8 * spe, &root)
                .unwrap(),
            vec![0]
        );
        assert_eq!(server.store.data_columns_pruned_below().unwrap(), 8 * spe);
        assert_eq!(server.column_masks.get(8 * spe, &root), None);
        assert_eq!(server.column_masks.get(9 * spe + 1, &root), Some(0));
    }

    /// When the boundary slots before the finalized block were skipped, the
    /// checkpoint's epoch start slot is past the block's own slot: the
    /// retention cutoff stops at the block, whose columns are kept, rather
    /// than at the epoch start, which would drop them. With no stored block
    /// for the finalized root, nothing is pruned.
    #[test]
    fn retention_pruning_keeps_the_finalized_blocks_columns_past_skipped_boundary_slots() {
        let spe = preset::slots_per_epoch();
        let config = Config {
            min_epochs_for_data_column_sidecars_requests: 2,
            ..Config::mainnet().with_fork_epoch(ForkName::Fulu, 0)
        };
        // Finalized at epoch 9, whose first slots were skipped: the block is
        // five slots before the epoch starts. The clock is far past the
        // window, so it alone would cut at epoch 18.
        let checkpoint_slot = 9 * spe;
        let block_slot = checkpoint_slot - 5;
        let mut store = beacon_store_with_config(0, checkpoint_slot, config.clone());
        store
            .set_time_ms(20 * spe * config.slot_duration_ms)
            .unwrap();
        let root = H256::ZERO;
        for slot in [block_slot - 1, block_slot] {
            store
                .put_data_column_sidecar(slot, &root, 0, vec![1])
                .unwrap();
        }

        let server = beacon_server(store);
        // No block row for the finalized root yet: nothing is pruned.
        server.prune_data_columns_past_retention(checkpoint_slot, root);
        assert_eq!(server.store.data_columns_pruned_below().unwrap(), 0);

        server
            .store
            .clone()
            .insert_signed_block(root, fulu_block(H256::ZERO, block_slot, 0))
            .unwrap();
        server.prune_data_columns_past_retention(checkpoint_slot, root);
        assert_eq!(
            server.store.data_columns_pruned_below().unwrap(),
            block_slot
        );
        assert_eq!(
            server
                .store
                .data_column_indices_for(block_slot, &root)
                .unwrap(),
            vec![0],
            "the finalized block's columns are kept"
        );
        assert!(
            server
                .store
                .data_column_indices_for(block_slot - 1, &root)
                .unwrap()
                .is_empty()
        );
    }

    /// A checked sidecar that reaches the chain actor after finality moved
    /// the prune floor past its slot is dropped, never written: a row below
    /// the floor would escape every later prune, which starts at the floor.
    #[tokio::test]
    async fn a_checked_sidecar_below_the_pruned_floor_is_not_written() {
        let store = beacon_store(0, 0);
        let mut server = beacon_server(store);
        server.store.prune_data_columns_before(50).unwrap();
        let below = fulu_column_at(49, 3);
        let at_floor = fulu_column_at(50, 3);

        server
            .store_checked_columns(vec![below.clone(), at_floor.clone()])
            .await;

        assert!(
            !server.store.has_data_column(49, &below.block_root(), 3),
            "nothing written below the floor"
        );
        assert!(server.store.has_data_column(50, &at_floor.block_root(), 3));
    }

    /// A fulu sidecar for column `index` of a block at `slot`, shaped enough
    /// for the store (the chain checks are not run on this path).
    fn fulu_column_at(slot: u64, index: u64) -> DataColumnSidecar {
        let mut sidecar = ethlambda_types::beacon::containers::fulu::DataColumnSidecar {
            index,
            column: Default::default(),
            kzg_commitments: Default::default(),
            kzg_proofs: Default::default(),
            signed_block_header: Default::default(),
            kzg_commitments_inclusion_proof: vec![
                H256::ZERO;
                preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
            ]
            .try_into()
            .expect("exactly the required depth"),
        };
        sidecar.signed_block_header.message.slot = slot;
        DataColumnSidecar::Fulu(sidecar)
    }

    /// Every `BlockChainToP2P` message the chain actor sends, kept for a test
    /// to read back. Only `check_data_column_sidecars`, `fetch_block` and
    /// `block_state_ready` are recorded: nothing under test here sends the
    /// others.
    #[derive(Default)]
    pub(crate) struct RecordingP2P {
        pub(crate) checks: std::sync::Mutex<Vec<Vec<DataColumnSidecar>>>,
        /// The origin each entry of `checks` was handed over with, in order.
        pub(crate) check_origins: std::sync::Mutex<Vec<ethlambda_network_api::SidecarOrigin>>,
        pub(crate) fetches: std::sync::Mutex<Vec<FetchRequest>>,
        /// Every root announced through `block_state_ready`, in order.
        pub(crate) states_ready: std::sync::Mutex<Vec<H256>>,
    }

    impl ethlambda_network_api::BlockChainToP2P for RecordingP2P {
        fn publish_block(
            &self,
            _block: ethlambda_types::block::SignedBlock,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            Ok(())
        }
        fn publish_attestation(
            &self,
            _attestation: ethlambda_types::attestation::SignedAttestation,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            Ok(())
        }
        fn publish_aggregated_attestation(
            &self,
            _attestation: ethlambda_types::attestation::SignedAggregatedAttestation,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            Ok(())
        }
        fn fetch_block(
            &self,
            request: FetchRequest,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.fetches.lock().unwrap().push(request);
            Ok(())
        }
        fn check_data_column_sidecars(
            &self,
            sidecars: Vec<DataColumnSidecar>,
            origin: ethlambda_network_api::SidecarOrigin,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            // Origin first: a test waits on `checks`, then reads the origin.
            self.check_origins.lock().unwrap().push(origin);
            self.checks.lock().unwrap().push(sidecars);
            Ok(())
        }
        fn block_state_ready(
            &self,
            block_root: H256,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.states_ready.lock().unwrap().push(block_root);
            Ok(())
        }
    }

    /// `beacon_server(store)` with a [`RecordingP2P`] wired in as its p2p ref.
    pub(crate) fn beacon_server_recording(store: Store) -> (BlockChainServer, Arc<RecordingP2P>) {
        let p2p = Arc::new(RecordingP2P::default());
        let mut server = beacon_server(store);
        server.p2p = Some(p2p.clone());
        (server, p2p)
    }

    #[test]
    fn a_ready_beacon_state_is_announced_and_a_lean_one_is_not() {
        let (server, p2p) = beacon_server_recording(beacon_store(GENESIS_TIME, 0));
        server.announce_block_state_ready(H256::repeat_byte(7));
        assert_eq!(
            *p2p.states_ready.lock().unwrap(),
            vec![H256::repeat_byte(7)]
        );

        // Lean gossip has no verdicts held, so there is nothing to release.
        let store = Store::from_anchor_state(
            Arc::new(InMemoryBackend::default()),
            State::from_genesis(0, Vec::new()),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let mut server = lean_server(store);
        let p2p = Arc::new(RecordingP2P::default());
        server.p2p = Some(p2p.clone());
        server.announce_block_state_ready(H256::repeat_byte(7));
        assert!(p2p.states_ready.lock().unwrap().is_empty());
    }

    /// A beacon store whose clock reads slot 10, so a sidecar at slot 10 is
    /// neither future nor finalized. Fulu is active from genesis, since a
    /// stored sidecar is decoded as the fork its slot names.
    pub(crate) fn beacon_store_at_slot_10() -> Store {
        let mut store = beacon_store_fulu_at_genesis(GENESIS_TIME, 0);
        store
            .set_time_ms(seconds_to_milliseconds(
                GENESIS_TIME + 10 * Config::mainnet().seconds_per_slot,
            ))
            .unwrap();
        store
    }

    /// How far into its slot the store clock reads, in milliseconds.
    fn ms_into_slot(server: &BlockChainServer) -> u64 {
        server.store.ms_since_genesis() % server.store.config().slot_duration_ms
    }

    /// A payload attestation message advances the clock to its arrival before
    /// it is judged, and one naming a block that is not imported here is
    /// dropped without touching the store.
    #[tokio::test]
    async fn a_payload_attestation_for_an_unknown_block_advances_the_clock_and_is_dropped() {
        let mut server = beacon_server(beacon_store_at_slot_10());
        assert_eq!(ms_into_slot(&server), 0);
        let mut message = gloas::PayloadAttestationMessage {
            validator_index: 0,
            data: Default::default(),
            signature: Default::default(),
        };
        message.data.slot = 10;
        message.data.beacon_block_root = H256::repeat_byte(9);

        server.apply_payload_attestation_message(&message, &BlockArrival::now());

        // The wall clock is long past the store's slot, so the clock is
        // clamped to that slot's last second.
        assert!(ms_into_slot(&server) > 0);
        assert!(
            server
                .store
                .payload_timeliness_vote(&message.data.beacon_block_root)
                .is_none()
        );
    }

    /// A fulu-era block arriving after the attestation deadline used to be
    /// judged against the slot-start clock the once-per-slot tick leaves the
    /// store on, so `block_timeliness` saw zero milliseconds into the slot and
    /// called every current-slot block timely. Advancing the clock to the
    /// arrival puts the store past the deadline that verdict is read against.
    #[test]
    fn a_late_arrival_moves_the_store_clock_past_the_attestation_deadline() {
        let mut server = beacon_server(beacon_store_at_slot_10());
        let config = server.store.config();
        let slot_start_ms = config.genesis_time_ms() + 10 * config.slot_duration_ms;
        let deadline_ms = fork_choice::get_attestation_due_ms(10 / 32, &config);
        assert_eq!(
            ms_into_slot(&server),
            0,
            "the tick leaves the clock at slot start"
        );

        server.advance_beacon_clock_to(slot_start_ms + deadline_ms + 500);

        assert!(ms_into_slot(&server) >= deadline_ms);
    }

    #[test]
    fn an_early_arrival_keeps_the_store_clock_inside_the_attestation_window() {
        let mut server = beacon_server(beacon_store_at_slot_10());
        let config = server.store.config();
        let slot_start_ms = config.genesis_time_ms() + 10 * config.slot_duration_ms;
        let deadline_ms = fork_choice::get_attestation_due_ms(10 / 32, &config);

        server.advance_beacon_clock_to(slot_start_ms + 1_000);

        assert!(ms_into_slot(&server) < deadline_ms);
    }

    #[test]
    fn the_store_clock_never_moves_backwards_on_an_arrival() {
        let mut server = beacon_server(beacon_store_at_slot_10());
        let config = server.store.config();
        let slot_start_ms = config.genesis_time_ms() + 10 * config.slot_duration_ms;
        server.advance_beacon_clock_to(slot_start_ms + 6_000);
        let before = server.store.time_ms().unwrap();

        // A held block re-delivered with its original, earlier arrival.
        server.advance_beacon_clock_to(slot_start_ms + 2_000);

        assert_eq!(server.store.time_ms().unwrap(), before);
    }

    #[test]
    fn an_arrival_past_the_slot_does_not_cross_the_boundary_ahead_of_the_tick() {
        // Crossing it is the tick's job: it also drains deferred aggregates
        // and recomputes the head, which this advance does not.
        let mut server = beacon_server(beacon_store_at_slot_10());
        let config = server.store.config();
        let slot_start_ms = config.genesis_time_ms() + 10 * config.slot_duration_ms;

        server.advance_beacon_clock_to(slot_start_ms + 3 * config.slot_duration_ms);

        assert_eq!(fork_choice::get_current_slot(&server.store, &config), 10);
    }

    #[tokio::test]
    async fn a_checked_sidecar_is_stored_as_it_is() {
        // Nothing on this path judges the sidecar (that is the p2p layer's
        // job), so storing it is the whole contract. `store_checked_columns`
        // rather than `on_checked_data_columns`, since this placeholder
        // sidecar would fail the debug-build re-check.
        let mut server = beacon_server(beacon_store_at_slot_10());
        let sidecar = sidecar_at(10, H256::repeat_byte(9));
        let block_root = sidecar.signed_block_header.message.hash_tree_root();

        server
            .store_checked_columns(vec![DataColumnSidecar::Fulu(sidecar)])
            .await;

        assert_eq!(
            server
                .store
                .data_column_indices_for(10, &block_root)
                .expect("DB read should succeed"),
            vec![0]
        );
    }

    /// The debug-build safety net: a sidecar the p2p layer forwarded as
    /// checked, but that the chain checks would not have kept, stops the
    /// actor rather than reaching the store. Release builds skip the re-check
    /// and store it.
    #[cfg(debug_assertions)]
    #[tokio::test]
    #[should_panic(expected = "the chain checks refuse")]
    async fn a_sidecar_the_p2p_layer_never_checked_fails_the_debug_recheck() {
        let mut server = beacon_server(beacon_store_at_slot_10());
        // Its parent has no state, so the chain checks would park it, never
        // keep it.
        let sidecar = sidecar_at(10, H256::repeat_byte(9));

        server
            .on_checked_data_columns(vec![DataColumnSidecar::Fulu(sidecar)])
            .await;
    }

    /// [`beacon_store_at_slot_10`] with gloas active from genesis too, so a
    /// slot-10 sidecar decodes as gloas's shape.
    pub(crate) fn gloas_store_at_slot_10() -> Store {
        let mut store = beacon_store_with_config(
            GENESIS_TIME,
            0,
            Config::mainnet()
                .with_fork_epoch(ForkName::Fulu, 0)
                .with_fork_epoch(ForkName::Gloas, 0),
        );
        store
            .set_time_ms(seconds_to_milliseconds(
                GENESIS_TIME + 10 * Config::mainnet().seconds_per_slot,
            ))
            .unwrap();
        store
    }

    /// One blob's worth of column and proof, the smallest shape the parking
    /// lot accepts.
    pub(crate) fn gloas_sidecar_at(slot: u64, block_root: H256, index: u64) -> DataColumnSidecar {
        let cell: fulu::Cell = libssz_types::SszVector::try_from(vec![0u8; preset::BYTES_PER_CELL])
            .expect("exact cell size");
        DataColumnSidecar::Gloas(gloas::DataColumnSidecar {
            index,
            slot,
            beacon_block_root: block_root,
            column: vec![cell].try_into().expect("one cell"),
            kzg_proofs: vec![Default::default()].try_into().expect("one proof"),
        })
    }

    #[tokio::test]
    async fn a_checked_gloas_sidecar_is_stored_as_it_is() {
        let mut server = beacon_server(gloas_store_at_slot_10());
        let block_root = H256::repeat_byte(5);
        let sidecar = gloas_sidecar_at(10, block_root, 3);

        server.store_checked_columns(vec![sidecar.clone()]).await;

        assert_eq!(
            server
                .store
                .data_column_indices_for(10, &block_root)
                .expect("DB read should succeed"),
            vec![3]
        );
        assert_eq!(
            server.store.get_data_column(10, &block_root, 3).unwrap(),
            Some(sidecar)
        );
    }

    // -----------------------------------------------------------------
    // data_availability_for / hold_block_for_columns /
    // release_block_if_columns_complete
    //
    // Neither the KZG proofs nor the signature are checked by the function
    // under test in any of these, so `fulu_block_with_commitments` and
    // `sidecar_for` build structurally minimal values: present or absent in
    // the store is all that matters here.
    // -----------------------------------------------------------------

    /// The columns this node is pretending to custody in these three tests.
    const CUSTODY: [u64; 2] = [0, 1];

    /// A fulu block at `slot`, naming `parent_root`, whose body carries
    /// `commitment_count` blob commitments; everything else is a
    /// structurally minimal placeholder. Neither the KZG proofs nor the
    /// signature are checked by `data_availability_for`, the function every
    /// caller of this helper is exercising, so nothing here needs to be real:
    /// only structurally present, so `message_hash_tree_root` and `to_ssz`
    /// succeed.
    pub(crate) fn fulu_block(
        parent_root: H256,
        slot: u64,
        commitment_count: usize,
    ) -> SignedBeaconBlock {
        let payload = deneb::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: H256::ZERO,
            receipts_root: H256::ZERO,
            logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .expect("exactly the preset length"),
            prev_randao: H256::ZERO,
            block_number: 0,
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
        };
        let body = electra::BeaconBlockBody {
            randao_reveal: Default::default(),
            eth1_data: Default::default(),
            graffiti: H256::ZERO,
            proposer_slashings: Default::default(),
            attester_slashings: Default::default(),
            attestations: Default::default(),
            deposits: Default::default(),
            voluntary_exits: Default::default(),
            sync_aggregate: Default::default(),
            execution_payload: payload,
            bls_to_execution_changes: Default::default(),
            blob_kzg_commitments: vec![Default::default(); commitment_count]
                .try_into()
                .expect("commitment_count stays well within MAX_BLOB_COMMITMENTS_PER_BLOCK here"),
            execution_requests: electra::ExecutionRequests {
                deposits: Default::default(),
                withdrawals: Default::default(),
                consolidations: Default::default(),
            },
        };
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

    /// A fulu block whose body carries `commitment_count` blob commitments,
    /// off a zero parent root, at one past `store`'s finalized slot —
    /// matching what would actually reach `data_availability_for` in
    /// `process_block` off a zero-rooted anchor. See [`fulu_block`] for what
    /// the rest of the block looks like.
    fn fulu_block_with_commitments(store: &Store, commitment_count: usize) -> SignedBeaconBlock {
        let slot = store
            .latest_finalized()
            .expect("finalized checkpoint exists")
            .slot
            + 1;
        fulu_block(H256::ZERO, slot, commitment_count)
    }

    /// A sidecar naming `block`'s own header at `index`; every other field is
    /// its type's default, the same minimalism `sidecar_at` uses above.
    fn sidecar_for(block: &SignedBeaconBlock, index: u64) -> fulu::DataColumnSidecar {
        fulu::DataColumnSidecar {
            index,
            column: Default::default(),
            kzg_commitments: Default::default(),
            kzg_proofs: Default::default(),
            signed_block_header: shared::SignedBeaconBlockHeader {
                message: shared::BeaconBlockHeader {
                    slot: block.slot(),
                    proposer_index: block.proposer_index(),
                    parent_root: block.parent_root(),
                    state_root: block.state_root(),
                    body_root: H256::ZERO,
                },
                signature: Default::default(),
            },
            kzg_commitments_inclusion_proof: vec![
                H256::ZERO;
                preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
            ]
            .try_into()
            .expect("exactly the required depth"),
        }
    }

    #[test]
    fn a_block_with_no_commitments_needs_no_columns() {
        let store = beacon_store(0, 0);
        let block = fulu_block_with_commitments(&store, 0);
        assert!(matches!(
            data_availability_for(&block, &CUSTODY, |slot, root| {
                crate::beacon_reconstruction::stored_mask(&store, slot, root).unwrap()
            })
            .unwrap(),
            fork_choice::DataAvailability::NotRequired
        ));
    }

    #[test]
    fn a_block_missing_one_custody_column_is_not_available() {
        let store = beacon_store(0, 0);
        let block = fulu_block_with_commitments(&store, 2);
        let root = block.message_hash_tree_root();
        store
            .put_data_column_sidecar(block.slot(), &root, 0, vec![1])
            .unwrap();
        // Column 1 is custodied and absent, so the question cannot be answered
        // yet. `None` must not collapse into an empty Columns list: that list
        // is vacuously available and would import a block nobody has data for.
        assert!(
            data_availability_for(&block, &CUSTODY, |slot, root| {
                crate::beacon_reconstruction::stored_mask(&store, slot, root).unwrap()
            })
            .is_none()
        );
    }

    #[test]
    fn a_block_with_every_custody_column_is_available() {
        // Fulu at genesis: stored rows decode by the fork their slot names.
        let store = beacon_store_fulu_at_genesis(0, 0);
        let block = fulu_block_with_commitments(&store, 2);
        let root = block.message_hash_tree_root();
        for index in CUSTODY {
            let sidecar = sidecar_for(&block, index);
            store
                .put_data_column_sidecar(block.slot(), &root, index, sidecar.to_ssz())
                .unwrap();
        }
        assert!(matches!(
            data_availability_for(&block, &CUSTODY, |slot, root| {
                crate::beacon_reconstruction::stored_mask(&store, slot, root).unwrap()
            })
            .unwrap(),
            fork_choice::DataAvailability::ColumnsVerified
        ));
    }

    #[test]
    fn complete_columns_are_vouched_for_without_being_read() {
        // The rows are bytes no sidecar decodes from, so any read of them
        // would fail: presence alone is what the evidence rests on, since the
        // table holds only sidecars the p2p layer already checked.
        let store = beacon_store_fulu_at_genesis(0, 0);
        let block = fulu_block_with_commitments(&store, 2);
        let root = block.message_hash_tree_root();
        for index in CUSTODY {
            store
                .put_data_column_sidecar(block.slot(), &root, index, vec![0xff])
                .unwrap();
        }
        assert!(matches!(
            data_availability_for(&block, &CUSTODY, |slot, root| {
                crate::beacon_reconstruction::stored_mask(&store, slot, root).unwrap()
            }),
            Some(fork_choice::DataAvailability::ColumnsVerified)
        ));
    }

    #[test]
    fn an_empty_custody_set_means_nothing_to_wait_for() {
        // The replay harness is the one legitimate caller with no custody set:
        // it supplies every block itself and has no columns to wait on. The
        // invariant that a real node custodies a non-empty set is enforced
        // where a node is configured, not re-derived per block.
        //
        // With no column to require, `custody_columns_present` is vacuously
        // true and the evidence is `ColumnsVerified` rather than
        // `NotRequired`: the commitments are still there, so this is "nothing
        // outstanding", not "no check needed", but the two are equally
        // admissible to `is_data_available_columns`.
        let store = beacon_store(0, 0);
        let block = fulu_block_with_commitments(&store, 1);

        let evidence = data_availability_for(&block, &[], |slot, root| {
            crate::beacon_reconstruction::stored_mask(&store, slot, root).unwrap()
        });

        assert!(
            matches!(
                evidence,
                Some(fork_choice::DataAvailability::ColumnsVerified)
            ),
            "an empty custody set has nothing outstanding, so the block is admissible"
        );
    }

    #[test]
    fn holding_a_block_persists_it_and_records_its_root() {
        let store = beacon_store(GENESIS_TIME, 0);
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();
        let block = fulu_block_with_commitments(&server.store, 2);
        let root = block.message_hash_tree_root();
        let slot = block.slot();

        server.hold_block_for_columns(block, slot, ImportTimings::default());

        assert_eq!(server.blocks_awaiting_columns.get(&root), Some(&slot));
        assert!(server.store.get_signed_block(&root).unwrap().is_some());
    }

    #[tokio::test]
    async fn releasing_before_every_custody_column_arrives_is_a_no_op() {
        let store = beacon_store(GENESIS_TIME, 0);
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();
        let block = fulu_block_with_commitments(&server.store, 2);
        let root = block.message_hash_tree_root();
        let slot = block.slot();
        server.hold_block_for_columns(block, slot, ImportTimings::default());

        // Only one of the two custody columns has arrived.
        server
            .store
            .put_data_column_sidecar(slot, &root, 0, vec![1])
            .unwrap();

        server.release_block_if_columns_complete(root).await;

        assert!(server.blocks_awaiting_columns.contains_key(&root));
    }

    #[tokio::test]
    async fn releasing_once_every_custody_column_arrives_clears_the_hold() {
        let mut store = beacon_store(GENESIS_TIME, 0);
        // The release re-imports the block through `on_block`, and a parent
        // with no post-state would send it to wait for that parent, judged
        // against the head's state first. The anchor at the zero root is both
        // here, so give it one.
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, bare_state())
            .expect("insert");
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();
        let block = fulu_block_with_commitments(&server.store, 2);
        let root = block.message_hash_tree_root();
        let slot = block.slot();
        server.hold_block_for_columns(block.clone(), slot, ImportTimings::default());

        for index in CUSTODY {
            let sidecar = sidecar_for(&block, index);
            server
                .store
                .put_data_column_sidecar(slot, &root, index, sidecar.to_ssz())
                .unwrap();
        }

        // Written straight into the store, past the actor's column masks.
        server.column_masks.forget(slot, &root);
        server.release_block_if_columns_complete(root).await;

        assert!(!server.blocks_awaiting_columns.contains_key(&root));
    }

    // -----------------------------------------------------------------
    // End-to-end: a held block's fan-out must not livelock the cascade
    //
    // Regression coverage for the defect a bare `Ok(())` from `process_block`
    // used to hide: `process_or_pend_block` treated a hold exactly like an
    // import, called `collect_pending_children` on it, and a child block
    // naming the still-held block as parent turned that into an unbounded
    // cycle on `run_import_cascade`'s own synchronous queue (re-fetch the
    // held block from `BlockHeaders` → re-hold it → re-collect the same
    // child → repeat), with no yield point, spinning the actor at full CPU
    // and starving every tick and gossip message behind it.
    //
    // This test drives the real entry point (`on_block`, what
    // `Handler<NewBlock>` calls) end to end rather than the lower-level
    // methods the tests above call directly, so it is the one that actually
    // exercises `process_or_pend_block`'s handling of `process_block`'s
    // return value — nothing else in this file does.
    //
    // It does not assert that either block ends up with a post-state.
    // `fork_choice::on_block`'s state transition needs a real BLS-signed
    // RANDAO reveal against a real proposer, a real sync-committee
    // aggregate, and a KZG batch over the sidecars this test stores — none
    // of which a structurally-minimal block or a placeholder sidecar can
    // satisfy, and building ones that could means reproducing the
    // spec-fixture machinery `ethlambda-state-transition`'s own test suite
    // uses, in a crate this task does not own. What this gate owns, and what
    // this test asserts instead, is that a held block's fan-out is bounded:
    // the cascade always terminates, the held block is never double-counted,
    // and the release path clears the hold regardless of what the resulting
    // import attempt does with it.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn a_childs_fan_out_does_not_livelock_a_held_parent() {
        // Fulu at genesis: the gate under test only applies inside the
        // availability window, which starts at the fulu fork, and this
        // fixture's blocks live at single-digit slots.
        let mut store = beacon_store_fulu_at_genesis(GENESIS_TIME, 0);
        // `get_ancestor`'s finalized-chain walk (inside `fork_choice::on_block`,
        // reached once the parent's columns are present) needs a block at the
        // zero root to walk from, the same reason
        // `the_finalized_root_itself_is_on_the_finalized_chain` needs one.
        // Keyed: a block is held for its columns, or parked behind a held
        // parent, only once its proposer signature verifies against it.
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, keyed_bare_state())
            .expect("insert");
        store
            .set_time_ms(seconds_to_milliseconds(
                GENESIS_TIME + 5 * Config::mainnet().seconds_per_slot,
            ))
            .unwrap();
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();
        let config = server.store.config();

        let parent = signed_by_proposer(fulu_block_with_commitments(&server.store, 2), &config);
        let parent_root = parent.message_hash_tree_root();

        // First arrival: no columns yet, so the parent must be held, not
        // imported.
        server
            .on_block(parent.clone(), ImportTimings::default())
            .await;
        assert!(
            !server.store.has_state(&parent_root).unwrap(),
            "a held block must not have a post-state"
        );
        assert!(server.blocks_awaiting_columns.contains_key(&parent_root));

        // A child names the still-held block as its parent, in a later,
        // separate `on_block` call — exactly the fan-out the defect this
        // guards against needs. Under the bug this reproduces, this call
        // never returns.
        let child = signed_by_proposer(fulu_block(parent_root, parent.slot() + 1, 0), &config);
        let child_root = child.message_hash_tree_root();
        server.on_block(child, ImportTimings::default()).await;

        // Reaching this line at all is most of the proof: the cascade
        // terminated. What it terminated *into* matters too — the parent
        // still held (not re-held into some duplicated bookkeeping) and the
        // child parked behind it exactly once, the same shape a genuinely
        // missing parent leaves.
        assert!(!server.store.has_state(&parent_root).unwrap());
        assert!(server.blocks_awaiting_columns.contains_key(&parent_root));
        assert_eq!(
            server.pending_blocks.get(&parent_root),
            Some(&HashSet::from([child_root]))
        );

        // The parent's custody columns land and it releases for real.
        for index in CUSTODY {
            let sidecar = sidecar_for(&parent, index);
            server
                .store
                .put_data_column_sidecar(parent.slot(), &parent_root, index, sidecar.to_ssz())
                .unwrap();
        }
        // Written straight into the store, past the actor's column masks.
        server.column_masks.forget(parent.slot(), &parent_root);
        server.release_block_if_columns_complete(parent_root).await;

        // The hold clears unconditionally, before the resulting re-import
        // attempt runs (see `release_block_if_columns_complete`'s own
        // ordering) — so this holds whether or not that attempt itself
        // succeeds, and it does not hang either way.
        assert!(!server.blocks_awaiting_columns.contains_key(&parent_root));
    }

    /// A beacon server scheduling gloas at `gloas_epoch` (never, for `None`),
    /// holding nothing past its anchor: no block of any fork arrives in these
    /// tests.
    fn syncing_server(gloas_epoch: Option<u64>) -> BlockChainServer {
        let config = match gloas_epoch {
            Some(epoch) => Config::mainnet().with_fork_epoch(ForkName::Gloas, epoch),
            None => Config::mainnet(),
        };
        beacon_server(beacon_store_with_config(GENESIS_TIME, 0, config))
    }

    /// Three epochs in: past the beacon tracker's two-epoch clock tolerance
    /// with the head still at the anchor (slot 0).
    fn three_epochs() -> u64 {
        3 * preset::slots_per_epoch()
    }

    #[test]
    fn the_clock_reaching_a_followed_fork_does_not_force_syncing() {
        // Gloas is followed, so the fork rule stays out of it and the peers
        // decide: every peer as stale as we are is a stalled network, read as
        // synced, the same as when no fork is scheduled.
        let mut server = syncing_server(Some(1));
        server.store.set_network_head(Some(0));
        server.update_sync_status(three_epochs());
        assert_eq!(
            server.sync_status_controller.get(),
            crate::metrics::SyncStatus::Synced
        );
    }

    #[test]
    fn a_stalled_network_with_no_fork_ahead_still_reads_as_synced() {
        // The same silence with no gloas scheduled is a stalled network, which
        // the tracker deliberately reports as synced.
        let mut server = syncing_server(None);
        server.store.set_network_head(Some(0));
        server.update_sync_status(three_epochs());
        assert_eq!(
            server.sync_status_controller.get(),
            crate::metrics::SyncStatus::Synced
        );
    }

    #[test]
    fn a_follower_behind_its_peers_reads_as_syncing() {
        // The mainnet follower `docs/beacon_wire.md` describes: catching up,
        // two epochs and more behind the clock, with peers at the clock. It
        // used to read synced, since the freshest block it knew of was its own
        // head.
        let mut server = syncing_server(None);
        server.store.set_network_head(Some(three_epochs()));
        server.update_sync_status(three_epochs());
        assert_eq!(
            server.sync_status_controller.get(),
            crate::metrics::SyncStatus::Syncing
        );
    }

    #[test]
    fn a_head_recompute_judges_the_gate_on_its_own() {
        // An `INVALID` `forkchoiceUpdated` verdict moves the head through
        // `update_head_from_fork_choice` alone, inside the engine call and
        // after `recompute_beacon_head` has judged the gate. The gate has to
        // follow that head too, so the recompute itself is what judges it.
        let mut server = syncing_server(None);
        server
            .store
            .set_network_head(Some(server.wall_clock_slot()));
        server.update_head_from_fork_choice();
        assert_eq!(
            server.sync_status_controller.get(),
            crate::metrics::SyncStatus::Syncing
        );
    }

    /// Each successful head computation publishes the fork-choice snapshot
    /// the Beacon API's debug routes read, carrying what the anchor's import
    /// recorded, and each publish takes the next version.
    #[test]
    fn a_head_recompute_publishes_the_fork_choice_snapshot() {
        use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
        use ethlambda_types::beacon::containers::{BeaconState, SignedBeaconBlock, electra};
        use ethlambda_types::primitives::HashTreeRoot as _;

        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let mut state = with_validators_at(ForkName::Fulu, 16);
        let body = electra::BeaconBlockBody::empty();
        let slot = state.slot();
        let header = state.latest_block_header_mut();
        header.slot = slot;
        header.body_root = body.hash_tree_root();
        header.state_root = H256::ZERO;
        state.apply_pending_mutations();
        let header = state.latest_block_header().clone();
        let anchor = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: header.proposer_index,
                parent_root: header.parent_root,
                state_root: BeaconState::hash_tree_root(&state),
                body,
            },
            signature: Default::default(),
        });
        let anchor_root = anchor.message_hash_tree_root();
        let store = fork_choice::get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            anchor,
            &config,
        )
        .expect("anchor store");
        let mut server = beacon_server(store);
        assert!(server.store.fork_choice_snapshot().is_none());

        server.update_head_from_fork_choice();
        let snapshot = server.store.fork_choice_snapshot().expect("published");
        assert_eq!(snapshot.blocks.len(), 1);
        let block = &snapshot.blocks[0];
        assert_eq!(block.root, anchor_root);
        let record = block.record.expect("the anchor's import recorded it");
        assert!(record.checkpoints.is_some());
        assert_eq!(record.hashes.bid_parent, None, "a fulu block names no bid");

        server.update_head_from_fork_choice();
        assert_eq!(
            server.store.fork_choice_snapshot().unwrap().version,
            snapshot.version + 1
        );
    }

    #[tokio::test]
    async fn a_block_arrival_judges_the_gate_without_waiting_for_the_tick() {
        // A node reconnecting to peers far ahead of it: range sync forwards
        // the whole catch-up at once, and the tick waits in the mailbox behind
        // every block of it. The gate has to move on the arrivals themselves,
        // or it answers `Synced` for the whole catch-up. A block whose parent
        // is unknown is enough: whatever becomes of a block, its arrival ends
        // in the head recompute.
        let mut server = syncing_server(None);
        // The orphan's signature is checked against the head's post-state
        // before it waits for its parent, so the head needs one. `bare_state`
        // holds no validators, and a block by a proposer the head state
        // cannot answer for still waits.
        server
            .store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        server
            .store
            .insert_state(H256::ZERO, bare_state())
            .expect("insert");
        let orphan = || bare_block(1, H256::repeat_byte(0xee));

        // Peers as stale as the node: a stall, synced.
        server.store.set_network_head(Some(0));
        server.on_block(orphan(), ImportTimings::default()).await;
        assert_eq!(
            server.sync_status_controller.get(),
            crate::metrics::SyncStatus::Synced
        );

        // A peer reports a head at the clock; the next arrival closes the gate.
        let wall_clock_slot = server.wall_clock_slot();
        server.store.set_network_head(Some(wall_clock_slot));
        server.on_block(orphan(), ImportTimings::default()).await;
        assert_eq!(
            server.sync_status_controller.get(),
            crate::metrics::SyncStatus::Syncing
        );
    }

    /// Gloas at epoch 1, so slot `SLOTS_PER_EPOCH` is the first gloas slot.
    fn gloas_at_epoch_one() -> Config {
        Config::mainnet().with_fork_epoch(ForkName::Gloas, 1)
    }

    #[test]
    fn the_clock_rule_never_holds_while_every_fork_is_followed() {
        // The rule is a guard for a fork the node cannot follow; with gloas
        // followed there is none, whatever the clock and head say.
        let first_gloas_slot = preset::slots_per_epoch();
        for (current_slot, head_slot) in [
            (first_gloas_slot + 8, 0),
            (first_gloas_slot - 1, 0),
            (first_gloas_slot + 8, first_gloas_slot),
        ] {
            assert!(
                !BlockChainServer::clock_is_past_followed_forks(
                    &gloas_at_epoch_one(),
                    current_slot,
                    head_slot
                ),
                "clock {current_slot}, head {head_slot}"
            );
        }
    }

    #[tokio::test]
    async fn a_lean_block_is_not_refused_as_an_unfollowed_fork() {
        // The import path serves both chains, so a lean block reaches the
        // fork check, and `ForkName::Lean` has no answer to "is it followed".
        // With an unknown parent the block is parked, which is all that has to
        // happen: the point is that it gets that far without a panic.
        let backend = Arc::new(InMemoryBackend::default());
        let store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, Vec::new()),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let mut server = beacon_server(store);
        let block = SignedBeaconBlock::Lean(ethlambda_types::block::SignedBlock {
            message: ethlambda_types::block::Block {
                slot: 5,
                proposer_index: 0,
                parent_root: H256::repeat_byte(9),
                state_root: H256::ZERO,
                body: ethlambda_types::block::BlockBody::default(),
            },
            proof: ethlambda_types::block::MultiMessageAggregate::default(),
        });
        let mut queue = VecDeque::new();
        let outcome = server
            .process_or_pend_block(block, ImportTimings::default(), &mut queue)
            .await;
        assert_eq!(outcome, None);
    }

    /// The arriving block is recorded whatever becomes of it, but only a
    /// block whose own state transition ran counts as imported: a held one
    /// does not, and neither does a re-delivery of a stored one, so neither
    /// gets arrival rows filed under it.
    #[tokio::test]
    async fn only_a_block_imported_here_gets_arrival_rows() {
        let mut store = beacon_store_fulu_at_genesis(GENESIS_TIME, 0);
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, bare_state())
            .expect("insert");
        store
            .set_time_ms(seconds_to_milliseconds(
                GENESIS_TIME + 5 * Config::mainnet().seconds_per_slot,
            ))
            .unwrap();
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();
        let gossip = || ImportTimings {
            source: Some(BlockSource::Gossip),
            ..ImportTimings::starting_now()
        };
        let cascade = |base: Instant| CascadeTimings {
            source: Some(BlockSource::Gossip),
            cascade_start: Some(base),
            cascade_end: Some(base),
            head_start: Some(base),
            head_end: Some(base),
            head_ok: true,
            ..CascadeTimings::default()
        };

        // Held for its columns: recorded as the arrival, not imported.
        let held = fulu_block_with_commitments(&server.store, 2);
        let held_root = held.message_hash_tree_root();
        server.on_block(held.clone(), gossip()).await;
        assert_eq!(
            server.cascade_telemetry.arrival,
            Some((held.slot(), held_root))
        );
        assert!(server.cascade_telemetry.imported.is_empty());
        assert!(
            server
                .cascade_telemetry
                .events(&cascade(Instant::now()), |_| true)
                .is_empty()
        );

        // A re-delivery of a stored beacon block returns early at the
        // `has_state` check, before any report is logged: it files no arrival
        // rows. (`imported_here` itself is pinned by import_timing's
        // `a_block_already_imported_writes_nothing`.)
        let stored = fulu_block(H256::ZERO, 1, 0);
        let stored_root = stored.message_hash_tree_root();
        server
            .store
            .insert_signed_block(stored_root, stored.clone())
            .expect("insert");
        server
            .store
            .insert_state(stored_root, bare_state())
            .expect("insert");
        server.on_block(stored.clone(), gossip()).await;
        assert_eq!(
            server.cascade_telemetry.arrival,
            Some((stored.slot(), stored_root))
        );
        assert!(server.cascade_telemetry.imported.is_empty());
        assert!(
            server
                .cascade_telemetry
                .events(&cascade(Instant::now()), |_| true)
                .is_empty()
        );
    }

    /// The arrival is the cascade's first block, not the latest one processed:
    /// later blocks of the same cascade must not overwrite it.
    #[tokio::test]
    async fn the_arrival_is_the_first_block_a_cascade_processes() {
        let mut store = beacon_store_fulu_at_genesis(GENESIS_TIME, 0);
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, bare_state())
            .expect("insert");
        store
            .set_time_ms(seconds_to_milliseconds(
                GENESIS_TIME + 5 * Config::mainnet().seconds_per_slot,
            ))
            .unwrap();
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();

        let first = fulu_block_with_commitments(&server.store, 2);
        let first_root = first.message_hash_tree_root();
        let first_slot = first.slot();
        let child = fulu_block(first_root, first_slot + 1, 0);

        server.cascade_telemetry = CascadeTelemetry::default();
        for block in [first, child] {
            let mut queue = VecDeque::new();
            server
                .process_or_pend_block(block, ImportTimings::default(), &mut queue)
                .await;
        }

        assert_eq!(
            server.cascade_telemetry.arrival,
            Some((first_slot, first_root))
        );
    }

    /// Through `on_block`: the arrival is the block that arrived, even though
    /// the cascade then processes a stored ancestor the walk queued behind it,
    /// and the record is reset once per arrival, not once per block.
    #[tokio::test]
    async fn the_arrival_is_the_block_on_block_was_called_with() {
        let mut store = beacon_store_fulu_at_genesis(GENESIS_TIME, 0);
        // Keyed: the child waits for its parent and the ancestor is held for
        // its columns, each only once its signature verifies against this
        // state.
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, keyed_bare_state())
            .expect("insert");
        store
            .set_time_ms(seconds_to_milliseconds(
                GENESIS_TIME + 5 * Config::mainnet().seconds_per_slot,
            ))
            .unwrap();
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();
        let config = server.store.config();

        // Stored as pending from an earlier session: the child's walk finds
        // it, its parent has a state, and it is queued behind the child. It is
        // then held for its columns, so no state transition is needed.
        let first = signed_by_proposer(fulu_block_with_commitments(&server.store, 2), &config);
        let first_root = first.message_hash_tree_root();
        server
            .store
            .insert_pending_block(first_root, first.clone())
            .expect("insert");
        let child = signed_by_proposer(fulu_block(first_root, first.slot() + 1, 0), &config);
        let child_root = child.message_hash_tree_root();
        let child_slot = child.slot();

        server
            .on_block(
                child,
                ImportTimings {
                    source: Some(BlockSource::Gossip),
                    ..ImportTimings::starting_now()
                },
            )
            .await;

        assert!(
            server.blocks_awaiting_columns.contains_key(&first_root),
            "the walk queued the stored ancestor, which then held"
        );
        assert_eq!(
            server.cascade_telemetry.arrival,
            Some((child_slot, child_root))
        );
    }

    #[tokio::test]
    async fn a_lean_block_arrival_judges_the_gate_without_waiting_for_the_tick() {
        // The lean half of the beacon test above: lean duties read the gate in
        // the tick, but the tick waits behind a catch-up's blocks, so each
        // arrival judges it too. An orphan is enough, since every arrival ends
        // in the judgment whatever becomes of the block.
        let backend = Arc::new(InMemoryBackend::default());
        let store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, Vec::new()),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let mut server = lean_server(store);
        let orphan = || {
            SignedBeaconBlock::Lean(ethlambda_types::block::SignedBlock {
                message: ethlambda_types::block::Block {
                    slot: 5,
                    proposer_index: 0,
                    parent_root: H256::repeat_byte(9),
                    state_root: H256::ZERO,
                    body: ethlambda_types::block::BlockBody::default(),
                },
                proof: ethlambda_types::block::MultiMessageAggregate::default(),
            })
        };

        // No peer has reported: judged, and synced.
        server.on_block(orphan(), ImportTimings::default()).await;
        assert_eq!(
            server.sync_status_controller.get(),
            crate::metrics::SyncStatus::Synced
        );

        // A peer at the clock: the next arrival closes the gate.
        let wall_clock_slot = server.wall_clock_slot();
        server.store.set_network_head(Some(wall_clock_slot));
        server.on_block(orphan(), ImportTimings::default()).await;
        assert_eq!(
            server.sync_status_controller.get(),
            crate::metrics::SyncStatus::Syncing
        );
    }

    #[tokio::test]
    async fn a_cascade_publishes_the_head_slot_between_its_blocks() {
        // Finding: the head slot P2P reads was published once a cascade had
        // drained, so a cascade outlasting the stall window looked like a flat
        // head to the range watermark, which dropped the batch above it and
        // suspected its sender. Two blocks that already have post-states
        // cascade without a state transition; the fresh tracker has judged no
        // slot, so the wall clock is past it and the first block's import
        // judges. `run_import_cascade` alone, so `on_block`'s own judgment
        // after the cascade cannot be what publishes.
        let mut store = event_store(GENESIS_TIME);
        let parent = bare_block(1, G);
        let parent_root = parent.message_hash_tree_root();
        let child = bare_block(2, parent_root);
        let child_root = child.message_hash_tree_root();
        for (root, block) in [(parent_root, parent.clone()), (child_root, child)] {
            store.insert_signed_block(root, block).expect("insert");
            store.insert_state(root, bare_state()).expect("insert");
        }
        let mut server = beacon_server(store);
        server
            .pending_blocks
            .insert(parent_root, HashSet::from([child_root]));
        assert_eq!(server.store.judged_head_slot(), None);

        let queue = VecDeque::from([(parent, ImportTimings::default())]);
        let mut cascade = CascadeTimings::starting_now();
        let (outcome, blocks) = server.run_import_cascade(queue, &mut cascade).await;
        assert_eq!(outcome, Some(ImportOutcome::Imported));
        assert_eq!(blocks, 2);
        assert!(server.store.judged_head_slot().is_some());
    }

    #[test]
    fn a_cascade_judges_once_a_wall_clock_slot() {
        // The judgment within a cascade is the starved tick's, so at most one
        // a slot; on lean it reads the head each import has moved.
        let backend = Arc::new(InMemoryBackend::default());
        let store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, Vec::new()),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let mut server = lean_server(store);
        server.judge_within_cascade(10);
        assert_eq!(server.store.judged_head_slot(), Some(0));

        let block = ethlambda_types::block::SignedBlock {
            message: ethlambda_types::block::Block {
                slot: 5,
                proposer_index: 0,
                parent_root: server.store.head().expect("a head"),
                state_root: H256::ZERO,
                body: ethlambda_types::block::BlockBody::default(),
            },
            proof: ethlambda_types::block::MultiMessageAggregate::default(),
        };
        let root = block.message.hash_tree_root();
        server
            .store
            .insert_signed_block(root, SignedBeaconBlock::Lean(block))
            .expect("insert");
        let head = ForkCheckpoints::head_only(root);
        server.store.update_checkpoints(head).expect("advance head");

        // Within the slot judged: nothing new.
        server.judge_within_cascade(10);
        assert_eq!(server.store.judged_head_slot(), Some(0));
        // Into the next one: the head as the imports left it.
        server.judge_within_cascade(11);
        assert_eq!(server.store.judged_head_slot(), Some(5));
    }

    #[tokio::test]
    async fn the_descendants_of_a_held_block_wait_for_it_without_re_importing_it() {
        // A range batch hands the actor a whole chain at once. When its first
        // block is held for columns, every later block names a held ancestor,
        // and each used to re-queue that ancestor for another import that
        // could only hold it again: 68 re-holds of one block on a mainnet
        // follower's first batch after a checkpoint sync.
        let mut store = beacon_store_fulu_at_genesis(GENESIS_TIME, 0);
        // The held block's parent, as in the test above: a known state is what
        // lets it reach the availability gate at all, and a keyed one is what
        // lets each block's signature pass the precheck before it waits.
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, keyed_bare_state())
            .expect("insert");
        store
            .set_time_ms(seconds_to_milliseconds(
                GENESIS_TIME + 5 * Config::mainnet().seconds_per_slot,
            ))
            .unwrap();
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();
        let config = server.store.config();

        let held = signed_by_proposer(fulu_block_with_commitments(&server.store, 2), &config);
        let held_root = held.message_hash_tree_root();
        server
            .on_block(held.clone(), ImportTimings::default())
            .await;
        assert!(server.blocks_awaiting_columns.contains_key(&held_root));

        let child = signed_by_proposer(fulu_block(held_root, held.slot() + 1, 0), &config);
        let child_root = child.message_hash_tree_root();
        let grandchild = signed_by_proposer(fulu_block(child_root, held.slot() + 2, 0), &config);
        let grandchild_root = grandchild.message_hash_tree_root();

        for block in [child, grandchild] {
            let mut queue = VecDeque::new();
            let outcome = server
                .process_or_pend_block(block, ImportTimings::default(), &mut queue)
                .await;
            assert_eq!(outcome, None, "a block with a held ancestor pends");
            assert!(
                queue.is_empty(),
                "the held ancestor must not be queued for another import"
            );
        }

        // Each waits on its own parent, so the held block's release cascades
        // down the chain one import at a time.
        assert!(server.blocks_awaiting_columns.contains_key(&held_root));
        assert_eq!(
            server.pending_blocks.get(&held_root),
            Some(&HashSet::from([child_root]))
        );
        assert_eq!(
            server.pending_blocks.get(&child_root),
            Some(&HashSet::from([grandchild_root]))
        );
    }

    #[tokio::test]
    async fn a_block_dropped_below_an_imported_ancestor_is_retried_by_the_next_arrival() {
        // A Hoodi follower behind a snap-syncing geth: a run of blocks pended
        // while their oldest ancestor was missing, so each recorded that
        // ancestor in `pending_block_parents`. It then imported, its child got
        // no execution verdict and was dropped, and every later arrival still
        // resolved to the imported ancestor. The DB walk re-queued that
        // ancestor as a no-op and never reached the dropped block, so the
        // head stayed put for three hours.
        let mut store = beacon_store(GENESIS_TIME, 0);
        // The head: keyed, since the arrival's parent has no post-state, so
        // its signature is checked against the head's state before it waits.
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, keyed_bare_state())
            .expect("insert");
        let mut server = beacon_server(store);

        // The ancestor the stale pointer names, imported since.
        let imported = bare_block(1, H256::ZERO);
        let imported_root = imported.message_hash_tree_root();
        server
            .store
            .insert_pending_block(imported_root, imported)
            .expect("insert");
        server
            .store
            .insert_state(imported_root, bare_state())
            .expect("insert");

        // Its child, dropped without a verdict: stored, but with no state.
        let dropped = bare_block(2, imported_root);
        let dropped_root = dropped.message_hash_tree_root();
        server
            .store
            .insert_pending_block(dropped_root, dropped)
            .expect("insert");

        // The dropped block's child, still pending and still pointing at the
        // ancestor that was missing when it arrived.
        let pending = bare_block(3, dropped_root);
        let pending_root = pending.message_hash_tree_root();
        server
            .store
            .insert_pending_block(pending_root, pending)
            .expect("insert");
        server
            .pending_blocks
            .insert(dropped_root, HashSet::from([pending_root]));
        server
            .pending_block_parents
            .insert(pending_root, imported_root);

        let arrival = signed_by_proposer(bare_block(4, pending_root), &server.store.config());
        let mut queue = VecDeque::new();
        let outcome = server
            .process_or_pend_block(arrival, ImportTimings::default(), &mut queue)
            .await;

        assert_eq!(outcome, None, "the arrival itself still pends");
        let queued: Vec<H256> = queue
            .iter()
            .map(|(block, _)| block.message_hash_tree_root())
            .collect();
        assert_eq!(
            queued,
            vec![dropped_root],
            "the dropped block is retried, not the imported ancestor"
        );
    }

    /// Parks `block`, whose parent the store has never seen, on a head whose
    /// post-state is `head_state`, and says whether it was kept waiting.
    async fn waits_for_its_parent(head_state: BeaconState, block: SignedBeaconBlock) -> bool {
        let mut store = beacon_store(GENESIS_TIME, 0);
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store.insert_state(H256::ZERO, head_state).expect("insert");
        let mut server = beacon_server(store);

        let block_root = block.message_hash_tree_root();
        let mut queue = VecDeque::new();
        let outcome = server
            .process_or_pend_block(block, ImportTimings::default(), &mut queue)
            .await;
        assert_eq!(outcome, None, "a block with no parent state never imports");
        server.pending_block_parents.contains_key(&block_root)
    }

    #[tokio::test]
    async fn a_block_by_a_proposer_the_head_state_lacks_still_waits_for_its_parent() {
        // A node catching up after downtime: its head predates validators
        // registered since, and range sync parks blocks behind a parent still
        // held for its columns. The head state cannot check such a block's
        // signature, which is no evidence that it is forged. `bare_state`
        // has no validators, so proposer 0 is one it lacks.
        let block = bare_block(2, H256::repeat_byte(0x11));
        assert!(waits_for_its_parent(bare_state(), block).await);
    }

    #[tokio::test]
    async fn a_block_the_head_state_shows_forged_is_refused_before_it_waits() {
        // `keyed_bare_state` holds proposer 0's key, and an unsigned block
        // carries no signature of that key.
        let forged = bare_block(2, H256::repeat_byte(0x11));
        assert!(!waits_for_its_parent(keyed_bare_state(), forged).await);

        let signed = signed_by_proposer(
            bare_block(2, H256::repeat_byte(0x11)),
            &beacon_store(GENESIS_TIME, 0).config(),
        );
        assert!(waits_for_its_parent(keyed_bare_state(), signed).await);
    }

    #[tokio::test]
    async fn a_forged_copy_of_a_missing_parent_leaves_its_parked_children_waiting() {
        // A block's root does not commit to its signature, so a copy with a
        // bad one says nothing about the block: a peer can answer a by-root
        // request with a real block's message and a garbled signature, and
        // the validly signed copy can still follow. What is parked on that
        // root has to still be there when it does.
        let mut store = beacon_store(GENESIS_TIME, 0);
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, keyed_bare_state())
            .expect("insert");
        let mut server = beacon_server(store);
        let config = server.store.config();

        let forged_parent = bare_block(2, H256::repeat_byte(0x11));
        let parent_root = forged_parent.message_hash_tree_root();
        let child = signed_by_proposer(bare_block(3, parent_root), &config);
        let child_root = child.message_hash_tree_root();

        let mut queue = VecDeque::new();
        for block in [child, forged_parent] {
            let outcome = server
                .process_or_pend_block(block, ImportTimings::default(), &mut queue)
                .await;
            assert_eq!(outcome, None, "neither block has a parent state");
        }

        assert!(
            !server.pending_block_parents.contains_key(&parent_root),
            "the forged copy is refused"
        );
        assert_eq!(
            server.pending_block_parents.get(&child_root),
            Some(&parent_root),
            "the child still waits for a validly signed parent"
        );
    }

    /// A chain of parked blocks is discarded whole, however deep, on a thread
    /// with the stack `std::thread::spawn` gives by default, which is what the
    /// chain actor's thread runs on (`Backend::Thread`).
    ///
    /// The chain is parked the way a peer can park one: each block arrives
    /// after its child and names a parent the store has never seen. None is
    /// signed, since a proposer the head state lacks is let through to wait
    /// (see `precheck_before_waiting`), and nothing compares a parked block's
    /// slot with its child's, so the chain's depth is not bounded by the
    /// unfinalized window. The last block to arrive is at the finalized slot,
    /// which discards everything parked on it.
    ///
    /// A discard that called itself once per parked descendant overflowed
    /// that stack about 2,200 blocks down under the test profile and about
    /// 12,700 under `release`, measured with this test. A stack overflow
    /// aborts the whole test binary rather than failing this test alone, so a
    /// run that loses every test at once points here.
    #[test]
    fn a_parked_chain_is_discarded_whole_without_overflowing_a_default_stack() {
        const DEPTH: usize = 50_000;
        // `std::thread`'s documented default, unless `RUST_MIN_STACK` says
        // otherwise. Set explicitly so the environment cannot hide a
        // regression.
        const DEFAULT_THREAD_STACK: usize = 2 * 1024 * 1024;

        let discard = std::thread::Builder::new()
            .name("deep-parked-chain-discard".into())
            .stack_size(DEFAULT_THREAD_STACK)
            .spawn(|| {
                let mut store = beacon_store(GENESIS_TIME, 0);
                store
                    .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
                    .expect("insert");
                // No validators, so proposer 0 is one the head state lacks.
                store
                    .insert_state(H256::ZERO, bare_state())
                    .expect("insert");
                let mut server = beacon_server(store);

                // Built from the finalized-slot block up, since each block
                // names its parent's root.
                let mut chain = vec![bare_block(0, H256::repeat_byte(0x11))];
                for _ in 0..DEPTH {
                    let parent_root = chain.last().expect("non-empty").message_hash_tree_root();
                    chain.push(bare_block(2, parent_root));
                }
                let stale_ancestor = chain.remove(0);

                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .expect("builds a runtime");
                runtime.block_on(async {
                    let mut queue = VecDeque::new();
                    // Tip first, so every block finds its parent missing.
                    for block in chain.into_iter().rev() {
                        let outcome = server
                            .process_or_pend_block(block, ImportTimings::default(), &mut queue)
                            .await;
                        assert_eq!(outcome, None, "no block has a parent state");
                    }
                    let parked = (
                        server.pending_blocks.len(),
                        server.pending_block_parents.len(),
                        server.held_timings.len(),
                    );
                    assert_eq!(parked, (DEPTH, DEPTH, DEPTH), "the whole chain is parked");

                    let outcome = server
                        .process_or_pend_block(stale_ancestor, ImportTimings::default(), &mut queue)
                        .await;
                    assert_eq!(
                        outcome, None,
                        "a block at the finalized slot is not imported"
                    );
                    assert!(queue.is_empty(), "nothing parked on it is released");
                });

                (
                    server.pending_blocks.len(),
                    server.pending_block_parents.len(),
                    server.held_timings.len(),
                )
            })
            .expect("spawns the discard thread");

        let left = discard.join().expect("the discard thread does not panic");
        assert_eq!(left, (0, 0, 0), "every parked block is forgotten");
    }

    /// The discard reaches every branch below the root it is given, and
    /// nothing parked elsewhere.
    #[test]
    fn a_discard_takes_every_branch_and_leaves_other_parked_chains() {
        let mut server = beacon_server(beacon_store(GENESIS_TIME, 0));
        let [root, left, right, grandchild, other, other_child] =
            [1, 2, 3, 4, 5, 6].map(H256::repeat_byte);
        let edges = [
            (root, left),
            (root, right),
            (right, grandchild),
            (other, other_child),
        ];
        for (parent, child) in edges {
            server
                .pending_blocks
                .entry(parent)
                .or_default()
                .insert(child);
            server.pending_block_parents.insert(child, parent);
            server.held_timings.insert(child, ImportTimings::default());
        }

        server.discard_pending_subtree(root);

        let parents: HashSet<_> = server.pending_blocks.keys().copied().collect();
        assert_eq!(parents, HashSet::from([other]));
        let parked: HashSet<_> = server.pending_block_parents.keys().copied().collect();
        assert_eq!(parked, HashSet::from([other_child]));
        let timed: HashSet<_> = server.held_timings.keys().copied().collect();
        assert_eq!(timed, HashSet::from([other_child]));
    }

    /// A block parked for its parent that finality then passes is dropped
    /// from both parent-wait indexes when it is redelivered, under the WARN an
    /// orphan gets. Whether its gap is one block deep (the ancestor it waits
    /// on is its parent) or deeper (the ancestor is further up, and its child
    /// set is its parent's own).
    #[test]
    fn a_finalized_block_parked_for_its_parent_is_dropped_when_redelivered() {
        let finalized_slot = 64;
        let mut server = beacon_server(beacon_store(GENESIS_TIME, finalized_slot));
        let missing = H256::repeat_byte(0x0a);
        let shallow = bare_block(10, missing);
        let parked_parent = bare_block(19, missing);
        let parked_parent_root = parked_parent.message_hash_tree_root();
        let deep = bare_block(20, parked_parent_root);
        let [shallow_root, deep_root] =
            [&shallow, &deep].map(|block| block.message_hash_tree_root());
        // As `process_or_pend_block` leaves them: each block in its parent's
        // child set, and the missing block recorded as the ancestor all three
        // wait on.
        for block in [shallow.clone(), parked_parent, deep.clone()] {
            let root = block.message_hash_tree_root();
            server
                .pending_blocks
                .entry(block.parent_root())
                .or_default()
                .insert(root);
            server.pending_block_parents.insert(root, missing);
            server
                .store
                .insert_pending_block(root, block)
                .expect("insert");
        }
        assert_eq!(server.pending_block_count(), 3);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let redeliver = |server: &mut BlockChainServer, block: SignedBeaconBlock| {
            let lines = logged_lines(|| {
                let outcome = runtime.block_on(server.process_or_pend_block(
                    block,
                    ImportTimings::default(),
                    &mut VecDeque::new(),
                ));
                assert_eq!(outcome, None, "a finalized block is not imported");
            });
            let warnings: Vec<_> = lines
                .into_iter()
                .filter(|line| line["level"] == "WARN")
                .collect();
            let [warning] = warnings.as_slice() else {
                panic!("one warning: {warnings:#?}");
            };
            assert_eq!(
                warning["message"],
                "Orphaned blocks discarded: finality passed them"
            );
            assert_eq!(warning["fields"]["finalized_slot"], finalized_slot);
            assert_eq!(warning["fields"]["discarded"], 1);
            warning["fields"]["pending"].clone()
        };

        assert_eq!(redeliver(&mut server, shallow), 2);
        assert_eq!(
            server.pending_blocks.get(&missing),
            Some(&HashSet::from([parked_parent_root])),
            "the shallow block leaves the set it shared"
        );
        assert!(!server.pending_block_parents.contains_key(&shallow_root));

        assert_eq!(redeliver(&mut server, deep), 1);
        assert!(
            !server.pending_blocks.contains_key(&parked_parent_root),
            "the deep block's parent keeps no emptied child set"
        );
        assert!(!server.pending_block_parents.contains_key(&deep_root));
        assert_eq!(
            server.pending_block_parents.keys().collect::<Vec<_>>(),
            [&parked_parent_root],
            "the block nothing redelivered still waits"
        );
        assert_eq!(server.pending_block_count(), 1);
    }

    #[tokio::test]
    async fn a_forged_copy_of_a_held_block_leaves_the_signed_one_held() {
        // The columns-wait check runs on every delivery, not only the first
        // hold: a copy with the held block's root and a garbled signature
        // must not replace the stored block that the release imports.
        let mut store = beacon_store_fulu_at_genesis(GENESIS_TIME, 0);
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, keyed_bare_state())
            .expect("insert");
        store
            .set_time_ms(seconds_to_milliseconds(
                GENESIS_TIME + 5 * Config::mainnet().seconds_per_slot,
            ))
            .unwrap();
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();
        let config = server.store.config();

        let forged = fulu_block_with_commitments(&server.store, 2);
        let signed = signed_by_proposer(forged.clone(), &config);
        let root = signed.message_hash_tree_root();
        assert_eq!(
            forged.message_hash_tree_root(),
            root,
            "the signature is not part of the root"
        );

        server
            .on_block(signed.clone(), ImportTimings::default())
            .await;
        assert!(server.blocks_awaiting_columns.contains_key(&root));

        server.on_block(forged, ImportTimings::default()).await;
        assert!(
            server.blocks_awaiting_columns.contains_key(&root),
            "the signed copy is still held"
        );
        let stored = server
            .store
            .get_signed_block(&root)
            .expect("DB read should succeed")
            .expect("the held block is stored");
        assert_eq!(stored, signed, "the stored copy is the signed one");
    }

    // -----------------------------------------------------------------
    // The test above proves the cascade cannot livelock; it does not prove
    // the fix's whole point, that a released parent actually unblocks what
    // was waiting on it. It cannot: `fork_choice::on_block` requires a real
    // BLS-signed RANDAO reveal and proposer signature, which a
    // structurally-fake block never has, so its own release attempt takes
    // the `Err` arm and never reaches `collect_pending_children`.
    //
    // Building a block that clears real verification needs a genuinely
    // signed fulu state: a validator with a real BLS keypair whose
    // effective balance and activation make it the deterministic proposer,
    // a RANDAO reveal and proposer signature computed over that state's own
    // domains, a `state_root` matching the actual resulting post-state, and
    // a sync aggregate set to the zero-participant identity-point
    // convention rather than left at its all-zero default. `crate::beacon::bls`
    // cannot even produce half of that today: it wraps `blst`'s
    // verification functions only (`verify`, `aggregate_verify`, ...), with
    // no `sign`, and `fulu::BeaconState` alone carries sync committees,
    // deposit/exit/consolidation churn queues, and a participation registry
    // beyond what a hand-built state can fake its way past. That is exactly
    // the spec-fixture machinery this crate does not own; `ethlambda-blockchain`
    // depends on `ethlambda-test-fixtures` only to *deserialize* downloaded
    // leanSpec vectors, not to synthesize new ones, and no such vector
    // targets this implementation-specific regression.
    //
    // What the test below instead exercises is the nearest reachable case:
    // `process_or_pend_block`'s *other* early return, the "beacon block
    // already in the store" branch just above the `process_block` call, for
    // a root whose post-state exists by the time `on_block` re-delivers it
    // (the same shape a redelivery racing an independent import would
    // leave). That branch calls `collect_pending_children` directly without
    // ever constructing an `ImportOutcome` — a different line than the
    // fix's own `Ok(ImportOutcome::Imported)` arm, but the same promise: a
    // root with a post-state must not leave its parked children behind. It
    // is real production code, not a fake, and seeding the state this way
    // is indistinguishable to it from that state having arrived by any
    // other route.
    //
    // It is not a regression guard for the `Held`/`Imported` distinction
    // itself: reverting that distinction alone would not make this test
    // fail, since the parent here never reaches `process_block` to begin
    // with. `_ if !is_new` — `process_block`'s own no-crypto route to
    // `Ok(ImportOutcome::Imported)` — is unreachable from `on_block` for the
    // same reason: `process_or_pend_block`'s guard intercepts a root whose
    // state already exists before `process_block` is ever called, so
    // `process_block` only ever sees `is_new == true` through this caller.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn releasing_a_parent_whose_post_state_already_exists_drains_its_parked_child() {
        let store = beacon_store(GENESIS_TIME, 0);
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();

        let parent = fulu_block_with_commitments(&server.store, 2);
        let parent_root = parent.message_hash_tree_root();
        let slot = parent.slot();
        server.hold_block_for_columns(parent.clone(), slot, ImportTimings::default());

        // A child parked behind the still-held parent, seeded directly in
        // the same shape `process_or_pend_block`'s "parent missing" branch
        // leaves one in: readable back by root, and recorded in both
        // pending maps. `a_childs_fan_out_does_not_livelock_a_held_parent`
        // above already proves a child arriving that way lands here; this
        // test starts from that end state to isolate the release side alone.
        let child = fulu_block(parent_root, slot + 1, 0);
        let child_root = child.message_hash_tree_root();
        server
            .store
            .insert_pending_block(child_root, child)
            .expect("insert");
        server
            .pending_blocks
            .insert(parent_root, HashSet::from([child_root]));
        server.pending_block_parents.insert(child_root, parent_root);

        // Every custody column arrives.
        for index in CUSTODY {
            let sidecar = sidecar_for(&parent, index);
            server
                .store
                .put_data_column_sidecar(slot, &parent_root, index, sidecar.to_ssz())
                .unwrap();
        }

        // The parent's post-state exists before release runs, standing in
        // for whatever independent path put it there; `bare_state` needs no
        // parent of its own to diff against (see its own doc), so this
        // writes a plain snapshot under `parent_root` with no further setup.
        server
            .store
            .insert_state(parent_root, bare_state())
            .expect("insert");

        // Written straight into the store, past the actor's column masks.
        server.column_masks.forget(slot, &parent_root);
        server.release_block_if_columns_complete(parent_root).await;

        // `collect_pending_children` ran: the child is gone from both
        // pending maps, whatever its own (real, crypto-checked) re-import
        // attempt then did with it.
        assert!(!server.pending_blocks.contains_key(&parent_root));
        assert!(!server.pending_block_parents.contains_key(&child_root));
    }

    #[tokio::test]
    async fn a_tick_releases_a_held_block_whose_columns_landed_without_waking_it() {
        let store = beacon_store(GENESIS_TIME, 0);
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();

        let block = fulu_block_with_commitments(&server.store, 2);
        let block_root = block.message_hash_tree_root();
        let slot = block.slot();
        server.hold_block_for_columns(block, slot, ImportTimings::default());

        // Every custody column is written straight to the store, the way a
        // fetched sidecar that never reached `release_block_if_columns_complete`
        // would leave it: the hold is satisfied and nothing knows.
        for index in CUSTODY {
            let sidecar = sidecar_for(
                &server.store.get_signed_block(&block_root).unwrap().unwrap(),
                index,
            );
            server
                .store
                .put_data_column_sidecar(slot, &block_root, index, sidecar.to_ssz())
                .unwrap();
        }
        // Same stand-in as `releasing_a_parent_whose_post_state_already_exists_
        // drains_its_parked_child`: a post-state under this root sends the
        // re-import down `process_or_pend_block`'s already-in-store branch
        // rather than through crypto a hand-built block cannot pass.
        server
            .store
            .insert_state(block_root, bare_state())
            .expect("insert");

        // Written straight into the store, past the actor's column masks.
        server.column_masks.forget(slot, &block_root);
        server.redrive_held_blocks().await;

        assert!(
            !server.blocks_awaiting_columns.contains_key(&block_root),
            "a block whose columns are all present must not stay held"
        );
    }

    /// A release removes the hold *before* re-importing, which is what makes
    /// the re-entry terminate. But the re-import can then fail for a reason
    /// that has nothing to do with columns, and until it put the hold back
    /// that left the block tracked by nothing at all: neither
    /// `redrive_held_blocks` nor `evict_held_blocks_at_or_below_finality`
    /// could still see it, so it and every descendant waited for a restart.
    ///
    /// Driven through the real engine client against a closed port, since an
    /// unreachable execution client is exactly the production shape of this:
    /// `beacon_engine::ask_request` spends its retry ladder and
    /// `process_block` answers `Held` with nothing recorded.
    ///
    /// The vitals' pending count counts the block again too: the cascade the
    /// re-import ran reported it with the hold still off.
    #[tokio::test]
    async fn a_release_that_gets_no_engine_verdict_puts_the_block_back_on_hold() {
        let store = beacon_store(GENESIS_TIME, 0);
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();
        // Port 1 has nothing listening, so every attempt is refused at once
        // rather than waiting out `ENGINE_TIMEOUT`.
        server.engine = Some(
            EngineClient::new(
                "http://127.0.0.1:1".to_string(),
                ethlambda_engine::JwtSecret::new([0u8; 32]),
            )
            .expect("client builds"),
        );

        let block = fulu_block_with_commitments(&server.store, 2);
        let block_root = block.message_hash_tree_root();
        let parent_root = block.parent_root();
        let slot = block.slot();
        server.hold_block_for_columns(block, slot, ImportTimings::default());

        // The parent's post-state, so the re-import reaches `process_block`
        // rather than parking the block on a missing parent.
        server
            .store
            .insert_state(parent_root, bare_state())
            .expect("insert");

        for index in CUSTODY {
            let sidecar = sidecar_for(
                &server.store.get_signed_block(&block_root).unwrap().unwrap(),
                index,
            );
            server
                .store
                .put_data_column_sidecar(slot, &block_root, index, sidecar.to_ssz())
                .unwrap();
        }
        // Written straight into the store, past the actor's column masks:
        // without this the release still sees the columns missing and returns
        // before it re-imports anything.
        server.column_masks.forget(slot, &block_root);

        // No other test's report reaches the hub until the read below, and
        // a count no report makes stands in first, so a release that
        // reports nothing at all fails too.
        let _hub = observe_lock::hold();
        ethlambda_logging::observe::report_pending_blocks(u64::MAX);

        server.release_block_if_columns_complete(block_root).await;

        assert_eq!(
            server.cascade_telemetry.arrival,
            Some((slot, block_root)),
            "the premise: the release re-imported the block"
        );
        assert_eq!(
            server.blocks_awaiting_columns.get(&block_root),
            Some(&slot),
            "a re-import that produced no post-state must leave the block \
             somewhere the per-slot redrive can still reach it"
        );
        assert!(
            !server
                .store
                .has_state(&block_root)
                .expect("DB read should succeed"),
            "the premise: the engine never answered, so nothing imported"
        );

        // Without the report after the re-hold, the hub keeps the count the
        // cascade reported with the hold still off.
        assert_eq!(server.pending_block_count(), 1);
        assert_eq!(
            ethlambda_logging::observe::snapshot().pending_blocks,
            Some(1),
            "the vitals' pending count must include the block put back on hold"
        );
    }

    // -----------------------------------------------------------------
    // The state transition overlapped with an answering execution client.
    //
    // `process_block` sends `engine_newPayloadV4` from a task and computes
    // the block's transition meanwhile. These drive it against the mock
    // execution client the envelope tests use, for the verdicts that must
    // throw that speculation away. The block is the structurally minimal
    // fulu one over `bare_state`, so its transition fails whatever the
    // verdict; what is under test is the verdict's routing, not the import.
    // -----------------------------------------------------------------

    /// A server asking `client`, holding a post-state for a zero parent root,
    /// and a payload-carrying fulu block at slot 1 on that parent.
    fn server_asking(
        client: EngineClient,
        genesis_time: u64,
    ) -> (BlockChainServer, SignedBeaconBlock) {
        let mut server = beacon_server(beacon_store(genesis_time, 0));
        server.engine = Some(client);
        // A block at the zero root too, for `on_block`'s finalized-chain walk.
        server
            .store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        server
            .store
            .insert_state(H256::ZERO, bare_state())
            .expect("insert");
        (server, fulu_block(H256::ZERO, 1, 0))
    }

    fn new_payload_v4_requests(
        mock: &Arc<std::sync::Mutex<crate::beacon_envelope::tests::MockState>>,
    ) -> usize {
        crate::beacon_envelope::tests::methods(mock)
            .iter()
            .filter(|method| *method == "engine_newPayloadV4")
            .count()
    }

    /// The `engine` pair runs from building the request to the later of the
    /// answer and the transition's end, so the speculative transition lies
    /// inside it and the report can take it back out: nothing the question
    /// cost before the transition started (building the request) is lost.
    fn assert_engine_pair_spans_the_speculation(timings: &ImportTimings) {
        let (Some(engine_start), Some(engine_end)) = (timings.engine_start, timings.engine_end)
        else {
            panic!("an asked block records the engine pair");
        };
        let (Some(start), Some(end)) = (timings.cl_start, timings.cl_end) else {
            panic!("the premise: a speculation was computed");
        };
        assert!(
            engine_start <= start && end <= engine_end,
            "the engine pair must span the speculative transition"
        );
    }

    /// `INVALID`: the speculation, computed with a `valid()` engine, is
    /// dropped, `on_block` runs the transition itself with `invalid()`, and
    /// nothing is imported.
    #[tokio::test]
    async fn an_invalid_verdict_discards_the_speculation_and_imports_nothing() {
        use crate::beacon_envelope::tests::{mock_engine, status_json};

        let (client, mock) =
            mock_engine(status_json("INVALID", None), status_json("SYNCING", None)).await;
        let (mut server, block) = server_asking(client, GENESIS_TIME);
        let block_root = block.message_hash_tree_root();
        // The store's clock at the block's slot, so `on_block` gets past its
        // future-block guard and reaches the verdict.
        let config = server.store.config();
        fork_choice::on_tick(
            &mut server.store,
            GENESIS_TIME + config.seconds_per_slot,
            &config,
        );

        let (timings, result) = server.process_block(block, ImportTimings::default()).await;

        assert_eq!(new_payload_v4_requests(&mock), 1, "asked exactly once");
        assert!(
            timings.cl_start.is_some(),
            "the premise: a speculation was computed while the request was in flight"
        );
        assert_engine_pair_spans_the_speculation(&timings);
        assert_eq!(
            timings.speculation,
            Some(SpeculationOutcome::DiscardedInvalidated)
        );
        let err = format!(
            "{:?}",
            result.expect_err("an INVALID payload does not import")
        );
        // The minimal block's own transition error (a fulu block on a phase0
        // state): `on_block` got past every guard before the transition and
        // failed in the transition it ran itself, which is where the verdict
        // is applied, rather than at a guard in front of it.
        assert!(
            err.contains("the block's fork matches the state's"),
            "the import must fail in the transition, not at a guard before it: {err}"
        );
        assert!(!server.store.has_state(&block_root).expect("DB read"));
    }

    /// `SYNCING` for a block that is not an optimistic candidate: there is a
    /// verdict, but not one the block may be imported on, so it is held and
    /// the speculation is dropped.
    #[tokio::test]
    async fn a_syncing_verdict_for_a_non_candidate_holds_the_block_and_discards_the_speculation() {
        use crate::beacon_envelope::tests::{mock_engine, status_json};

        let (client, mock) =
            mock_engine(status_json("SYNCING", None), status_json("SYNCING", None)).await;
        // Genesis now, so slot 1 is recent by the wall clock and only an
        // execution parent could make the block a candidate. It has none.
        let genesis_time = unix_now_ms() / 1000;
        let (mut server, block) = server_asking(client, genesis_time);
        let block_root = block.message_hash_tree_root();
        // The store's clock at the block's slot, as the arrival handler leaves
        // it, so the block is not refused as one from the future before the
        // verdict is read. The wall clock, which decides candidacy, stays put.
        let config = server.store.config();
        fork_choice::on_tick(
            &mut server.store,
            genesis_time + config.seconds_per_slot,
            &config,
        );
        assert!(
            !fork_choice::is_optimistic_candidate_block(
                &server.store,
                server.wall_clock_slot(),
                block.slot(),
                block.parent_root(),
                server.safe_slots_to_import_optimistically,
            ),
            "the premise: the block is not an optimistic candidate"
        );

        let (timings, result) = server.process_block(block, ImportTimings::default()).await;

        assert_eq!(new_payload_v4_requests(&mock), 1, "asked exactly once");
        assert!(
            timings.cl_start.is_some(),
            "the premise: a speculation was computed while the request was in flight"
        );
        assert_engine_pair_spans_the_speculation(&timings);
        assert_eq!(timings.speculation, Some(SpeculationOutcome::DiscardedHeld));
        assert_eq!(
            result.expect("a hold is not a failure"),
            ImportOutcome::Held
        );
        assert!(!server.store.has_state(&block_root).expect("DB read"));
    }

    /// Without an execution client the transition is still computed ahead of
    /// `on_block`, so the `store` pair that follows holds the store writes
    /// alone. Nobody was asked, so nothing is counted as a speculation.
    #[tokio::test]
    async fn a_block_nobody_is_asked_about_gets_its_transition_ahead_of_on_block() {
        let mut server = beacon_server(beacon_store(GENESIS_TIME, 0));
        assert!(server.engine.is_none(), "the premise: no execution client");
        server
            .store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        server
            .store
            .insert_state(H256::ZERO, bare_state())
            .expect("insert");
        let config = server.store.config();
        fork_choice::on_tick(
            &mut server.store,
            GENESIS_TIME + config.seconds_per_slot,
            &config,
        );
        let block = fulu_block(H256::ZERO, 1, 0);

        let (timings, result) = server.process_block(block, ImportTimings::default()).await;

        let (Some(transition_end), Some(store_start)) = (timings.cl_end, timings.store_start)
        else {
            panic!("the transition ran ahead of `on_block`, and `on_block` ran");
        };
        assert!(transition_end <= store_start);
        assert_eq!(timings.engine_start, timings.engine_end, "a recorded zero");
        assert_eq!(timings.speculation, None, "not a speculation on a verdict");
        let err = format!("{:?}", result.expect_err("the minimal block fails"));
        // The minimal block's own transition error (a fulu block on a phase0
        // state), now reported from the transition computed ahead of it.
        assert!(
            err.contains("the block's fork matches the state's"),
            "the import must fail in the transition: {err}"
        );
    }

    #[tokio::test]
    async fn a_tick_leaves_a_block_held_while_a_column_is_still_missing() {
        let store = beacon_store(GENESIS_TIME, 0);
        let mut server = beacon_server(store);
        server.custody_columns = CUSTODY.to_vec();

        let block = fulu_block_with_commitments(&server.store, 2);
        let block_root = block.message_hash_tree_root();
        let slot = block.slot();
        server.hold_block_for_columns(block, slot, ImportTimings::default());

        // All but one column. The re-drive re-asks for the last one; what it
        // must not do is decide the block is available without it.
        for index in &CUSTODY[..CUSTODY.len() - 1] {
            let sidecar = sidecar_for(
                &server.store.get_signed_block(&block_root).unwrap().unwrap(),
                *index,
            );
            server
                .store
                .put_data_column_sidecar(slot, &block_root, *index, sidecar.to_ssz())
                .unwrap();
        }

        server.redrive_held_blocks().await;

        assert!(
            server.blocks_awaiting_columns.contains_key(&block_root),
            "one missing column is still a missing column"
        );
    }

    #[tokio::test]
    async fn a_new_hold_is_left_to_gossip_and_the_tick_asks_for_what_is_still_missing() {
        let store = beacon_store(GENESIS_TIME, 0);
        let (mut server, p2p) = beacon_server_recording(store);
        server.custody_columns = CUSTODY.to_vec();

        let block = fulu_block_with_commitments(&server.store, 2);
        let block_root = block.message_hash_tree_root();
        let slot = block.slot();
        server.hold_block_for_columns(block, slot, ImportTimings::default());

        assert!(
            p2p.fetches.lock().unwrap().is_empty(),
            "a new hold must not ask peers for columns gossip is still delivering"
        );

        // Gossip delivers all but the last column before the tick.
        let (last, delivered) = CUSTODY.split_last().expect("CUSTODY is not empty");
        for index in delivered {
            let sidecar = sidecar_for(
                &server.store.get_signed_block(&block_root).unwrap().unwrap(),
                *index,
            );
            server
                .store
                .put_data_column_sidecar(slot, &block_root, *index, sidecar.to_ssz())
                .unwrap();
        }

        // Written straight into the store, past the actor's column masks.
        server.column_masks.forget(slot, &block_root);
        server.redrive_held_blocks().await;

        let fetches = p2p.fetches.lock().unwrap();
        let [request] = fetches.as_slice() else {
            panic!(
                "the tick must ask exactly once, got {} requests",
                fetches.len()
            );
        };
        assert_eq!(request.block_root, block_root);
        assert!(!request.needs_block, "the held block is already in the DB");
        assert_eq!(
            request.columns,
            vec![*last],
            "only the column gossip did not deliver"
        );
    }

    /// The counterpart above: a block that is already older than the current
    /// slot when it is held gets no gossip window left to race, so this is
    /// where it gets its first ask rather than the next redrive.
    #[tokio::test]
    async fn holding_a_block_older_than_the_current_slot_asks_for_its_columns_at_once() {
        let store = beacon_store_at_slot_10();
        let config = store.config();
        let current_slot = fork_choice::get_current_slot(&store, &config);
        let (mut server, p2p) = beacon_server_recording(store);
        server.custody_columns = CUSTODY.to_vec();

        // One past the store's finalized slot, the shape a range-synced
        // block arrives in: well behind `current_slot`.
        let block = fulu_block_with_commitments(&server.store, 2);
        let block_root = block.message_hash_tree_root();

        server.hold_block_for_columns(block, current_slot, ImportTimings::default());

        let fetches = p2p.fetches.lock().unwrap();
        let [request] = fetches.as_slice() else {
            panic!(
                "an old block must be asked for at hold time, got {} requests",
                fetches.len()
            );
        };
        assert_eq!(request.block_root, block_root);
        assert!(!request.needs_block, "the held block is already in the DB");
        assert_eq!(
            request.columns,
            CUSTODY.to_vec(),
            "neither custody column has arrived yet"
        );
    }

    // -----------------------------------------------------------------
    // Beacon chain events
    //
    // The view diff runs against a real store with hand-built blocks and
    // post-states: each block's post-state records its ancestors in
    // `block_roots`, which is all the reorg check and the dependent roots
    // read. Fork choice never runs, so the head is moved by hand with the
    // same writer `get_head` uses.
    // -----------------------------------------------------------------

    use crate::events::{
        BeaconAttestationEvent, BeaconChainReorgEvent, BeaconFinalizedCheckpointEvent,
        BeaconHeadEvent, BeaconHeadV2Event, DataColumnSidecarEvent, ExecutionPayloadAvailableEvent,
        ExecutionPayloadEvent, HEAD_EVENT_RECENCY_SLOTS, Versioned,
    };
    use ethlambda_storage::ForkCheckpoints;
    use ethlambda_types::beacon::fork_choice::{
        BlockPayloadLink, PayloadStatus, PayloadStatusEnum,
    };

    const G: H256 = H256::repeat_byte(0x10);
    const A: H256 = H256::repeat_byte(0x11);
    const B: H256 = H256::repeat_byte(0x12);
    const C: H256 = H256::repeat_byte(0x13);

    /// The post-state root a test block names, derived so each block's is
    /// distinct from every root in play.
    fn post_state_root(root: H256) -> H256 {
        H256::repeat_byte(!root.0[0])
    }

    /// A beacon store anchored at `G`, a real block at slot zero, so the
    /// head can move off it: the canonical-index diff walks from the old head
    /// to the new one and needs a block at both ends.
    fn event_store(genesis_time: u64) -> Store {
        let anchor = Checkpoint { root: G, slot: 0 };
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            genesis_time,
            Config::mainnet(),
            G,
            anchor,
            0,
        );
        insert_event_block(&mut store, G, 0, H256::repeat_byte(0xee), &[]);
        store
    }

    /// Insert `root` at `slot` under `parent`, with a post-state whose
    /// `block_roots` names, for every slot below `slot`, the latest of
    /// `ancestors` at or before it, as a state transition would have left it.
    fn insert_event_block(
        store: &mut Store,
        root: H256,
        slot: u64,
        parent: H256,
        ancestors: &[(u64, H256)],
    ) {
        let SignedBeaconBlock::Phase0(mut block) = bare_block(slot, parent) else {
            unreachable!("bare_block builds a phase0 block");
        };
        block.message.state_root = post_state_root(root);
        store
            .insert_signed_block(root, SignedBeaconBlock::Phase0(block))
            .expect("insert");

        let mut state = bare_state();
        let BeaconState::Phase0(inner) = &mut state else {
            unreachable!("bare_state builds a phase0 state");
        };
        inner.slot = slot;
        for below in 0..slot {
            let latest = ancestors
                .iter()
                .filter(|(ancestor_slot, _)| *ancestor_slot <= below)
                .max_by_key(|(ancestor_slot, _)| *ancestor_slot)
                .map_or(H256::ZERO, |(_, root)| *root);
            inner.block_roots[below as usize % preset::slots_per_historical_root()] = latest;
        }
        store.insert_state(root, state).expect("insert");
    }

    fn set_head(store: &mut Store, root: H256) {
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .expect("update head");
    }

    /// What is on the channel but `head_v2`, which rides every `head` and is
    /// tested apart (see [`drain_all`]).
    fn drain(rx: &mut crate::events::EventReceiver) -> Vec<ChainEvent> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter(|event| !matches!(event, ChainEvent::BeaconHeadV2(_)))
            .collect()
    }

    fn as_head(event: &ChainEvent) -> &BeaconHeadEvent {
        match event {
            ChainEvent::BeaconHead(head) => head,
            other => panic!("expected a beacon head event, got {other:?}"),
        }
    }

    fn as_reorg(event: &ChainEvent) -> &BeaconChainReorgEvent {
        match event {
            ChainEvent::BeaconChainReorg(reorg) => reorg,
            other => panic!("expected a chain_reorg event, got {other:?}"),
        }
    }

    /// G(0) <- A(1) <- B(2), and C(3) a second child of A: the store, the
    /// actor's events started with the head at `head`, and a subscriber.
    fn fork_fixture(head: H256) -> (Store, ChainEvents, crate::events::EventReceiver) {
        let mut store = event_store(GENESIS_TIME);
        insert_event_block(&mut store, A, 1, G, &[(0, G)]);
        insert_event_block(&mut store, B, 2, A, &[(0, G), (1, A)]);
        insert_event_block(&mut store, C, 3, A, &[(0, G), (1, A)]);
        set_head(&mut store, head);
        let events = ChainEvents::new(EventBus::new(16), &store);
        let rx = events.subscribe();
        (store, events, rx)
    }

    #[test]
    fn an_unchanged_view_emits_nothing() {
        let (store, mut events, mut rx) = fork_fixture(B);
        events.publish_beacon_changes(&store, 2);
        assert!(drain(&mut rx).is_empty());
    }

    #[test]
    fn a_head_moving_to_a_descendant_emits_head_alone() {
        let (mut store, mut events, mut rx) = fork_fixture(A);
        set_head(&mut store, B);
        events.publish_beacon_changes(&store, 2);

        let emitted = drain(&mut rx);
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        assert_eq!(
            as_head(&emitted[0]),
            &BeaconHeadEvent {
                slot: 2,
                block: B,
                state: post_state_root(B),
                epoch_transition: false,
                // Epoch 0: both dependent roots underflow to genesis.
                previous_duty_dependent_root: G,
                current_duty_dependent_root: G,
                execution_optimistic: false,
            }
        );
    }

    #[test]
    fn a_head_moving_to_another_branch_emits_chain_reorg_then_head() {
        let (mut store, mut events, mut rx) = fork_fixture(B);
        set_head(&mut store, C);
        events.publish_beacon_changes(&store, 3);

        let emitted = drain(&mut rx);
        assert_eq!(emitted.len(), 2, "{emitted:?}");
        assert_eq!(
            as_reorg(&emitted[0]),
            &BeaconChainReorgEvent {
                slot: 3,
                // B at slot 2, the common ancestor A at slot 1.
                depth: 1,
                old_head_block: B,
                new_head_block: C,
                old_head_state: post_state_root(B),
                new_head_state: post_state_root(C),
                epoch: 0,
                execution_optimistic: false,
            }
        );
        assert_eq!(as_head(&emitted[1]).block, C);
    }

    /// What an `INVALID` `forkchoiceUpdated` verdict leaves: the head moves
    /// back to an ancestor, so the previous head is not on the new chain.
    #[test]
    fn a_head_moving_back_to_an_ancestor_is_a_reorg() {
        let (mut store, mut events, mut rx) = fork_fixture(B);
        set_head(&mut store, A);
        events.publish_beacon_changes(&store, 2);

        let emitted = drain(&mut rx);
        assert_eq!(emitted.len(), 2, "{emitted:?}");
        let reorg = as_reorg(&emitted[0]);
        assert_eq!((reorg.slot, reorg.depth), (1, 1));
        assert_eq!(as_head(&emitted[1]).block, A);
    }

    #[test]
    fn crossing_an_epoch_sets_epoch_transition_and_the_dependent_roots() {
        let x = H256::repeat_byte(0x21);
        let y = H256::repeat_byte(0x22);
        let z = H256::repeat_byte(0x23);
        let mut store = event_store(GENESIS_TIME);
        insert_event_block(&mut store, x, 31, G, &[(0, G)]);
        insert_event_block(&mut store, y, 32, x, &[(0, G), (31, x)]);
        insert_event_block(&mut store, z, 65, y, &[(0, G), (31, x), (32, y)]);
        set_head(&mut store, x);
        let mut events = ChainEvents::new(EventBus::new(16), &store);
        let mut rx = events.subscribe();

        set_head(&mut store, y);
        events.publish_beacon_changes(&store, 32);
        let emitted = drain(&mut rx);
        let head = as_head(&emitted[0]);
        assert!(head.epoch_transition);
        // Epoch 1: current is the last root of epoch 0, previous underflows.
        assert_eq!(head.current_duty_dependent_root, x);
        assert_eq!(head.previous_duty_dependent_root, G);

        set_head(&mut store, z);
        events.publish_beacon_changes(&store, 65);
        let emitted = drain(&mut rx);
        let head = as_head(&emitted[0]);
        assert!(head.epoch_transition);
        // Epoch 2: the last roots of epochs 1 and 0.
        assert_eq!(head.current_duty_dependent_root, y);
        assert_eq!(head.previous_duty_dependent_root, x);
    }

    #[test]
    fn a_stale_head_is_gated_but_the_view_still_moves() {
        let (mut store, mut events, mut rx) = fork_fixture(A);
        set_head(&mut store, B);
        events.publish_beacon_changes(&store, 2 + HEAD_EVENT_RECENCY_SLOTS + 1);
        // Neither `head` nor `head_v2`.
        assert!(drain_all(&mut rx).is_empty());

        // The move was recorded: a recent diff now has nothing to report.
        events.publish_beacon_changes(&store, 2);
        assert!(drain_all(&mut rx).is_empty());
    }

    #[test]
    fn a_stale_reorg_is_still_reported() {
        let (mut store, mut events, mut rx) = fork_fixture(B);
        set_head(&mut store, C);
        events.publish_beacon_changes(&store, 3 + HEAD_EVENT_RECENCY_SLOTS + 1);

        let emitted = drain(&mut rx);
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        assert_eq!(as_reorg(&emitted[0]).new_head_block, C);
    }

    #[test]
    fn a_head_with_an_optimistic_payload_says_so() {
        let (mut store, mut events, mut rx) = fork_fixture(A);
        store.insert_beacon_optimistic_root(B, 2);
        set_head(&mut store, B);
        events.publish_beacon_changes(&store, 2);

        assert!(as_head(&drain(&mut rx)[0]).execution_optimistic);
    }

    /// Records A and B as gloas blocks: A on its pre-gloas parent, B on A's
    /// payload (`b_parent`). The fixture's bodies are phase0, but the
    /// optimistic rule reads the recorded link before it would decode one.
    fn as_gloas_chain(store: &Store, b_parent: PayloadStatus) {
        let link = |parent_status| BlockPayloadLink::Gloas {
            parent_status: Some(parent_status),
        };
        store.set_payload_link(A, 1, link(PayloadStatus::Full));
        store.set_payload_link(B, 2, link(b_parent));
    }

    /// A gloas head is optimistic iff the payload it builds on is not `VALID`.
    /// A gloas block never enters the optimistic set, so reading only that set
    /// reported every gloas head as validated, `head_v2` included.
    #[test]
    fn a_gloas_head_on_an_unvalidated_payload_says_so_in_head_and_head_v2() {
        for (verdict, optimistic) in [
            (PayloadStatusEnum::Syncing, true),
            (PayloadStatusEnum::Accepted, true),
            (PayloadStatusEnum::Valid, false),
        ] {
            let (mut store, mut events, mut rx) = fork_fixture(A);
            as_gloas_chain(&store, PayloadStatus::Full);
            store.insert_beacon_block_payload_status(A, 1, verdict);
            assert!(!store.is_beacon_optimistic(B), "never in the set");

            set_head(&mut store, B);
            events.publish_beacon_changes(&store, 2);

            let emitted = drain_all(&mut rx);
            assert_eq!(emitted.len(), 2, "{emitted:?}");
            assert_eq!(
                as_head(&emitted[0]).execution_optimistic,
                optimistic,
                "{verdict:?}"
            );
            let v2 = &as_head_v2(&emitted[1]).data;
            assert_eq!(v2.execution_optimistic, optimistic, "{verdict:?}");
        }
    }

    /// A head that skipped its parent's payload rests on the one before it:
    /// A's unvalidated payload does not make B optimistic when B built on A's
    /// EMPTY branch and A on a validated pre-gloas parent.
    #[test]
    fn a_gloas_head_that_skipped_its_parents_payload_reads_the_one_before() {
        let (mut store, mut events, mut rx) = fork_fixture(A);
        as_gloas_chain(&store, PayloadStatus::Empty);
        store.insert_beacon_block_payload_status(A, 1, PayloadStatusEnum::Syncing);

        set_head(&mut store, B);
        events.publish_beacon_changes(&store, 2);
        assert!(!as_head(&drain(&mut rx)[0]).execution_optimistic);

        // The pre-gloas block the chain rests on is itself optimistic.
        store.insert_beacon_optimistic_root(G, 0);
        set_head(&mut store, A);
        events.publish_beacon_changes(&store, 2);
        set_head(&mut store, B);
        events.publish_beacon_changes(&store, 2);
        let emitted = drain(&mut rx);
        assert!(as_head(emitted.last().unwrap()).execution_optimistic);
    }

    /// The second `head_v2`, sent when the head's payload arrives, carries the
    /// flag of the payload the head builds on, as the first one does.
    #[test]
    fn the_head_v2_for_an_arrived_payload_reads_the_payload_the_head_builds_on() {
        let (mut store, mut events, mut rx) = fork_fixture(B);
        as_gloas_chain(&store, PayloadStatus::Full);
        store.insert_beacon_block_payload_status(A, 1, PayloadStatusEnum::Syncing);
        store.set_head_payload_status(B, PayloadStatus::Empty);
        events.publish_beacon_changes(&store, 2);
        assert!(drain_all(&mut rx).is_empty());

        store.set_head_payload_status(B, PayloadStatus::Full);
        events.publish_beacon_changes(&store, 2);
        let emitted = drain_all(&mut rx);
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        assert!(as_head_v2(&emitted[0]).data.execution_optimistic);
    }

    /// Two finality steps between diffs coalesce into one event naming the
    /// latest, with the epoch recovered from the stored start slot.
    #[test]
    fn finality_emits_one_event_in_epochs() {
        let (mut store, mut events, mut rx) = fork_fixture(B);
        store.insert_beacon_optimistic_root(A, 1);
        for finalized in [
            Checkpoint { root: G, slot: 32 },
            Checkpoint { root: A, slot: 64 },
        ] {
            let checkpoints = ForkCheckpoints::new(B, Some(finalized), Some(finalized));
            store.update_checkpoints(checkpoints).expect("update");
        }
        events.publish_beacon_changes(&store, 2);

        let emitted = drain(&mut rx);
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        let ChainEvent::BeaconFinalizedCheckpoint(finalized) = &emitted[0] else {
            panic!("expected finalized_checkpoint, got {:?}", emitted[0]);
        };
        assert_eq!(
            finalized,
            &BeaconFinalizedCheckpointEvent {
                block: A,
                state: post_state_root(A),
                epoch: 2,
                execution_optimistic: true,
            }
        );
    }

    /// Each checkpoint move a beacon import cascade makes gets one
    /// `Checkpoint` line, at the import that made it, and the head recompute
    /// that ends the cascade repeats none of them.
    ///
    /// A block moves the checkpoints inside its own state transition, which
    /// a test block cannot pass, so a cascade hook makes each move on the
    /// store right after one of two already-stored blocks imports, where
    /// that transition would have made it. A check made only once the
    /// cascade is over would log the second move alone.
    #[test]
    fn each_checkpoint_move_in_a_beacon_cascade_is_logged_once() {
        let mut store = event_store(GENESIS_TIME);
        let first = bare_block(70, G);
        let first_root = first.message_hash_tree_root();
        let second = bare_block(71, first_root);
        let second_root = second.message_hash_tree_root();
        for (root, block) in [(first_root, first.clone()), (second_root, second)] {
            store.insert_signed_block(root, block).expect("insert");
            store.insert_state(root, bare_state()).expect("insert");
        }
        let mut server = beacon_server(store);
        server
            .pending_blocks
            .insert(first_root, HashSet::from([second_root]));
        let moves = [
            (
                Checkpoint { root: G, slot: 32 },
                Checkpoint { root: G, slot: 0 },
            ),
            (
                Checkpoint { root: A, slot: 64 },
                Checkpoint { root: G, slot: 32 },
            ),
        ];
        let mut moves_left = moves.into_iter();
        let _hook = cascade_hook::install(move |store| {
            if let Some((justified, finalized)) = moves_left.next() {
                let update = ForkCheckpoints::new(G, Some(justified), Some(finalized));
                store.update_checkpoints(update).expect("update");
            }
        });
        let checkpoint_rows = |lines: Vec<serde_json::Value>| -> Vec<serde_json::Value> {
            lines
                .into_iter()
                .filter(|line| line["message"] == "Checkpoint")
                .collect()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");

        let queue = VecDeque::from([(first, ImportTimings::default())]);
        let in_cascade = checkpoint_rows(logged_lines(|| {
            let mut cascade = CascadeTimings::starting_now();
            let (outcome, blocks) =
                runtime.block_on(server.run_import_cascade(queue, &mut cascade));
            assert_eq!((outcome, blocks), (Some(ImportOutcome::Imported), 2));
        }));
        let at_recompute = checkpoint_rows(logged_lines(|| {
            server.events.publish_beacon_changes(&server.store, 72);
        }));

        assert_eq!(in_cascade.len(), 2, "one row per move: {in_cascade:#?}");
        for (row, (justified, finalized)) in in_cascade.iter().zip(moves) {
            assert_eq!(row["level"], "INFO");
            assert_eq!(row["fields"]["head"], 0, "the head fork choice recorded");
            assert_eq!(row["fields"]["justified"], justified.slot);
            assert_eq!(row["fields"]["finalized"], finalized.slot);
        }
        assert_eq!(in_cascade[0]["fields"]["finalized_root"], "0x1010..1010");
        assert!(at_recompute.is_empty(), "{at_recompute:#?}");
    }

    /// With nobody listening the diff reads nothing but the two roots, and
    /// still moves the view, so a client connecting later is not handed a
    /// stale move.
    #[test]
    fn without_a_subscriber_the_view_still_moves() {
        let mut store = event_store(GENESIS_TIME);
        insert_event_block(&mut store, A, 1, G, &[(0, G)]);
        let mut events = ChainEvents::new(EventBus::new(16), &store);

        set_head(&mut store, A);
        events.publish_beacon_changes(&store, 1);

        let mut rx = events.subscribe();
        events.publish_beacon_changes(&store, 1);
        assert!(drain(&mut rx).is_empty());
    }

    /// The bug this view replaces: a head move made outside any snapshot
    /// window (a beacon import cascade moves the head in its head recompute,
    /// after the import's own diff has run) was never announced. The
    /// recompute now publishes whatever moved since the last diff.
    #[tokio::test]
    async fn the_head_recompute_announces_a_head_move() {
        // A recent genesis, so slot 1 is within the recency window of the
        // real wall clock the recompute reads.
        let genesis_time = unix_now_ms() / 1000 - Config::mainnet().seconds_per_slot;
        let mut store = event_store(genesis_time);
        insert_event_block(&mut store, A, 1, G, &[(0, G)]);
        let mut server = beacon_server(store);
        let mut rx = server.events.subscribe();

        set_head(&mut server.store, A);
        // Fork choice finds no head in this hand-built store (no justified
        // state to weigh from), so the head stays where it was put.
        server.recompute_beacon_head().await;

        let emitted = drain(&mut rx);
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        assert_eq!(as_head(&emitted[0]).block, A);
    }

    #[tokio::test]
    async fn a_newly_stored_column_is_announced_once() {
        let mut server = beacon_server(beacon_store_at_slot_10());
        let mut rx = server.events.subscribe();
        let sidecar = sidecar_at(10, H256::repeat_byte(9));
        let block_root = sidecar.signed_block_header.message.hash_tree_root();

        server
            .store_checked_columns(vec![DataColumnSidecar::Fulu(sidecar.clone())])
            .await;
        server
            .store_checked_columns(vec![DataColumnSidecar::Fulu(sidecar)])
            .await;

        let emitted = drain(&mut rx);
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        let ChainEvent::DataColumnSidecar(column) = &emitted[0] else {
            panic!("expected data_column_sidecar, got {:?}", emitted[0]);
        };
        assert_eq!(
            column,
            &DataColumnSidecarEvent {
                block_root,
                index: 0,
                slot: 10,
            }
        );
    }

    /// Announced on arrival, before the hold decides it is too early for fork
    /// choice: every aggregate that reaches the actor passed the gossip
    /// conditions, whatever fork choice then does with it.
    #[test]
    fn an_aggregate_is_announced_and_then_held() {
        let mut server = beacon_server(beacon_store(GENESIS_TIME, 0));
        let mut rx = server.events.subscribe();
        let aggregate = electra::SignedAggregateAndProof {
            message: electra::AggregateAndProof {
                aggregator_index: 0,
                aggregate: electra::Attestation {
                    aggregation_bits: Default::default(),
                    data: shared::AttestationData {
                        slot: 10,
                        ..Default::default()
                    },
                    signature: Default::default(),
                    committee_bits: Default::default(),
                },
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        };

        server.on_gossip_beacon_aggregate(
            Box::new(SignedAggregateAndProof::Electra(aggregate.clone())),
            vec![1, 2],
            AggregateArrival::now(),
        );

        let emitted = drain(&mut rx);
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        let ChainEvent::BeaconAttestation(attestation) = &emitted[0] else {
            panic!("expected attestation, got {:?}", emitted[0]);
        };
        assert_eq!(
            attestation.as_ref(),
            &BeaconAttestationEvent::Electra(aggregate.message.aggregate)
        );
        // The store clock is at slot 0, so a slot-10 aggregate waits.
        assert_eq!(server.beacon_aggregates.deferred_len(), 1);
    }

    /// How many validators the slashing fixtures below register.
    const SLASHING_VALIDATORS: usize = 8;

    /// A fulu block at `slot` on `parent_root`, told apart from a sibling by
    /// its `proposer_index`.
    fn slashing_fixture_block(
        slot: u64,
        parent_root: H256,
        proposer_index: u64,
        state_root: H256,
    ) -> SignedBeaconBlock {
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        })
    }

    /// A fork-choice store anchored, through `get_forkchoice_store`, on a
    /// fulu state whose validators hold the keys `sign_for` signs under, so
    /// its justified checkpoint resolves to that state. Two blocks, `a` and
    /// `b`, build on the anchor in its own epoch. Validators 0 and 3 vote for
    /// `a`, and 1, 2 and 4 for `b`, so `b` is the head.
    ///
    /// Returns the store, the anchor state, and the roots of `a` and `b`.
    fn forked_store_with_votes(config: &Config) -> (Store, BeaconState, H256, H256) {
        use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;

        let mut anchor_state = with_signing_validators_at(ForkName::Fulu, SLASHING_VALIDATORS);
        let parent_root = anchor_state.latest_block_header().parent_root;
        *anchor_state.latest_block_header_mut() = shared::BeaconBlockHeader {
            slot: anchor_state.slot(),
            proposer_index: 0,
            parent_root,
            state_root: H256::ZERO,
            body_root: electra::BeaconBlockBody::empty().hash_tree_root(),
        };
        let anchor_block = slashing_fixture_block(
            anchor_state.slot(),
            parent_root,
            0,
            anchor_state.hash_tree_root(),
        );
        let anchor_root = anchor_block.message_hash_tree_root();
        let mut store = fork_choice::get_forkchoice_store(
            Arc::new(InMemoryBackend::default()),
            anchor_state.clone(),
            anchor_block,
            config,
        )
        .expect("the anchor block matches its state");

        // Each child is stored the way `on_block` leaves one for fork choice
        // (block, post-state, pulled-up tip), without a state transition,
        // which would need signed blocks nothing here depends on.
        let slot = anchor_state.slot() + 1;
        let mut child = |proposer_index| {
            let block = slashing_fixture_block(slot, anchor_root, proposer_index, H256::ZERO);
            let root = block.message_hash_tree_root();
            let mut post_state = anchor_state.clone();
            *post_state.slot_mut() = slot;
            post_state.latest_block_header_mut().slot = slot;
            *post_state.current_justified_checkpoint_mut() = shared::Checkpoint {
                epoch: compute_epoch_at_slot(anchor_state.slot()),
                root: anchor_root,
            };
            store.insert_signed_block(root, block).expect("stored");
            store.insert_state(root, post_state).expect("stored");
            fork_choice::compute_pulled_up_tip(&mut store, root, slot, config, None)
                .expect("pulled-up tip");
            root
        };
        let a = child(1);
        let b = child(2);

        for (validators, root) in [(&[0, 3][..], a), (&[1, 2, 4][..], b)] {
            let data = shared::AttestationData {
                slot,
                index: 0,
                beacon_block_root: root,
                source: shared::Checkpoint::default(),
                target: shared::Checkpoint {
                    epoch: compute_epoch_at_slot(slot),
                    root: anchor_root,
                },
            };
            fork_choice::update_latest_messages(
                &mut store,
                validators,
                data,
                fork_choice::ForkRules::PreGloas,
            );
        }
        (store, anchor_state, a, b)
    }

    /// A double vote in `state`'s epoch: the same target and two different
    /// heads, each half signed by every validator it names.
    fn double_vote(
        state: &BeaconState,
        first: &[u64],
        second: &[u64],
    ) -> electra::AttesterSlashing {
        use ethlambda_state_transition::beacon::bls;
        use ethlambda_state_transition::beacon::helpers::accessors::get_domain;
        use ethlambda_state_transition::beacon::helpers::test_state::sign_for;
        use ethlambda_types::beacon::constants::DOMAIN_BEACON_ATTESTER;
        use ethlambda_types::beacon::signing::compute_signing_root;

        let epoch = compute_epoch_at_slot(state.slot());
        let domain = get_domain(state, DOMAIN_BEACON_ATTESTER, Some(epoch));
        let half = |indices: &[u64], head: u8| {
            let data = shared::AttestationData {
                slot: state.slot(),
                index: 0,
                beacon_block_root: H256::repeat_byte(head),
                source: shared::Checkpoint::default(),
                target: shared::Checkpoint {
                    epoch,
                    root: H256::ZERO,
                },
            };
            let message = compute_signing_root(data.hash_tree_root(), domain);
            let signatures: Vec<_> = indices
                .iter()
                .map(|&index| sign_for(index as usize, message))
                .collect();
            electra::IndexedAttestation {
                attesting_indices: indices.to_vec().try_into().expect("a short index list"),
                data,
                signature: bls::aggregate(&signatures).expect("aggregated"),
            }
        };
        electra::AttesterSlashing {
            attestation_1: half(first, 1),
            attestation_2: half(second, 2),
        }
    }

    /// A slashing from the wire takes the equivocators' votes out of every
    /// weight at once, before any block includes it: only the validators on
    /// both halves, and enough here to move the head. A repeat (gossip and
    /// the Beacon API may both deliver one) changes nothing more.
    #[test]
    fn a_wire_attester_slashing_moves_the_head_off_the_equivocators_votes() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let (store, anchor_state, a, b) = forked_store_with_votes(&config);
        let weight = |store: &Store, root| {
            fork_choice::get_weight(store, &store.block_index(), root, &config).expect("weighed")
        };
        let mut server = beacon_server(store);
        let balance = weight(&server.store, a) / 2;
        assert!(balance > 0);
        assert_eq!(weight(&server.store, b), 3 * balance);
        assert_eq!(
            fork_choice::get_head(&mut server.store, &config).expect("a head"),
            b
        );

        // Validators 1 and 2 are on both halves; 5 and 6 on one each.
        let slashing = double_vote(&anchor_state, &[1, 2, 5], &[1, 2, 6]);
        server.on_wire_attester_slashing(slashing.clone());

        assert_eq!(server.store.equivocating_indices(), HashSet::from([1, 2]));
        assert_eq!(weight(&server.store, a), 2 * balance);
        assert_eq!(weight(&server.store, b), balance);
        assert_eq!(
            fork_choice::get_head(&mut server.store, &config).expect("a head"),
            a
        );

        server.on_wire_attester_slashing(slashing);
        assert_eq!(server.store.equivocating_indices(), HashSet::from([1, 2]));
        assert_eq!(weight(&server.store, b), balance);
        assert_eq!(
            fork_choice::get_head(&mut server.store, &config).expect("a head"),
            a
        );
    }

    /// A slashing `on_attester_slashing` refuses leaves fork choice as it
    /// was: one whose second half carries the first half's signature, and
    /// one whose two halves are the same vote, which slashes nobody.
    #[test]
    fn a_wire_attester_slashing_that_fails_its_checks_changes_nothing() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let (store, anchor_state, _a, b) = forked_store_with_votes(&config);
        let mut server = beacon_server(store);

        let mut forged = double_vote(&anchor_state, &[1, 2], &[1, 2]);
        forged.attestation_2.signature = forged.attestation_1.signature;
        server.on_wire_attester_slashing(forged);

        let honest = double_vote(&anchor_state, &[1, 2], &[1, 2]);
        let repeated_vote = electra::AttesterSlashing {
            attestation_1: honest.attestation_1.clone(),
            attestation_2: honest.attestation_1,
        };
        server.on_wire_attester_slashing(repeated_vote);

        assert!(server.store.equivocating_indices().is_empty());
        assert_eq!(
            fork_choice::get_head(&mut server.store, &config).expect("a head"),
            b
        );
    }

    #[test]
    fn block_gossip_follows_the_senders_announcement() {
        let server = beacon_server(beacon_store(GENESIS_TIME, 0));
        let mut rx = server.events.subscribe();
        let block = bare_block(4, H256::repeat_byte(3));
        let root = block.message_hash_tree_root();

        let silent = BlockAnnouncement::Silent;
        server
            .events
            .publish_block_gossip(&server.store, &block, silent);
        assert!(drain(&mut rx).is_empty());

        let announce = BlockAnnouncement::Announce;
        server
            .events
            .publish_block_gossip(&server.store, &block, announce);
        let emitted = drain(&mut rx);
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        let ChainEvent::BeaconBlockGossip(gossip) = &emitted[0] else {
            panic!("expected block_gossip, got {:?}", emitted[0]);
        };
        assert_eq!((gossip.slot, gossip.block), (4, root));
    }

    // -----------------------------------------------------------------
    // `head_v2`
    // -----------------------------------------------------------------

    /// Everything on the channel, `head_v2` included. [`drain`] leaves it
    /// out, so the tests of `head` and `chain_reorg` keep reading the
    /// events they name.
    fn drain_all(rx: &mut crate::events::EventReceiver) -> Vec<ChainEvent> {
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    fn as_head_v2(event: &ChainEvent) -> &Versioned<BeaconHeadV2Event> {
        match event {
            ChainEvent::BeaconHeadV2(head) => head,
            other => panic!("expected a head_v2 event, got {other:?}"),
        }
    }

    /// Every head move announces `head`, then `head_v2` for the same block,
    /// and a pre-gloas head is `full`.
    #[test]
    fn a_head_move_emits_head_v2_right_after_head_and_it_is_full_before_gloas() {
        let (mut store, mut events, mut rx) = fork_fixture(A);
        set_head(&mut store, B);
        events.publish_beacon_changes(&store, 2);

        let emitted = drain_all(&mut rx);
        assert_eq!(emitted.len(), 2, "{emitted:?}");
        assert_eq!(as_head(&emitted[0]).block, B);
        let v2 = as_head_v2(&emitted[1]);
        assert_eq!(v2.version, "phase0");
        assert_eq!(
            v2.data,
            BeaconHeadV2Event {
                slot: 2,
                block: B,
                state: post_state_root(B),
                payload_status: "full",
                epoch_transition: false,
                // Epoch 0: both dependent roots underflow to genesis.
                current_epoch_dependent_root: G,
                next_epoch_dependent_root: G,
                execution_optimistic: false,
            }
        );
    }

    /// `head_v2`'s roots are `head`'s shifted one epoch: current is the root
    /// at `start_slot(epoch - 1) - 1`, next the root at `start_slot(epoch) - 1`,
    /// both the genesis block's on underflow.
    #[test]
    fn head_v2_dependent_roots_follow_the_epoch_and_underflow_to_genesis() {
        let x = H256::repeat_byte(0x21);
        let y = H256::repeat_byte(0x22);
        let z = H256::repeat_byte(0x23);
        let mut store = event_store(GENESIS_TIME);
        insert_event_block(&mut store, x, 31, G, &[(0, G)]);
        insert_event_block(&mut store, y, 32, x, &[(0, G), (31, x)]);
        insert_event_block(&mut store, z, 65, y, &[(0, G), (31, x), (32, y)]);
        set_head(&mut store, x);
        let mut events = ChainEvents::new(EventBus::new(16), &store);
        let mut rx = events.subscribe();

        set_head(&mut store, y);
        events.publish_beacon_changes(&store, 32);
        let emitted = drain_all(&mut rx);
        let head = &as_head_v2(&emitted[1]).data;
        assert!(head.epoch_transition);
        // Epoch 1 (slot 32): `start_slot(0) - 1` underflows, `start_slot(1) - 1`
        // is slot 31.
        assert_eq!(head.current_epoch_dependent_root, G);
        assert_eq!(head.next_epoch_dependent_root, x);

        set_head(&mut store, z);
        events.publish_beacon_changes(&store, 65);
        let emitted = drain_all(&mut rx);
        let head = &as_head_v2(&emitted[1]).data;
        assert!(head.epoch_transition);
        // Epoch 2 (slot 65): slots 31 and 63.
        assert_eq!(head.current_epoch_dependent_root, x);
        assert_eq!(head.next_epoch_dependent_root, y);
    }

    /// A head whose payload arrives gets `head_v2` a second time, for the same
    /// block and with no epoch transition; nothing else moves.
    #[test]
    fn a_head_whose_payload_arrives_gets_head_v2_again() {
        let (store, mut events, mut rx) = fork_fixture(B);
        store.set_head_payload_status(B, PayloadStatus::Empty);
        // The view starts from the empty head, as after the head's own move.
        events.publish_beacon_changes(&store, 2);
        assert!(drain_all(&mut rx).is_empty());

        store.set_head_payload_status(B, PayloadStatus::Full);
        events.publish_beacon_changes(&store, 2);

        let emitted = drain_all(&mut rx);
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        let v2 = &as_head_v2(&emitted[0]).data;
        assert_eq!((v2.slot, v2.block), (2, B));
        assert!(!v2.epoch_transition);

        // Reported once: the view now holds FULL.
        events.publish_beacon_changes(&store, 2);
        assert!(drain_all(&mut rx).is_empty());
    }

    /// The second `head_v2` keeps the recency gate the first one has: a
    /// payload arriving for a head too old to announce is not announced
    /// either, and the view still records it.
    #[test]
    fn a_stale_heads_payload_arrival_is_gated_but_the_view_still_moves() {
        let (store, mut events, mut rx) = fork_fixture(B);
        store.set_head_payload_status(B, PayloadStatus::Empty);
        events.publish_beacon_changes(&store, 2);
        assert!(drain_all(&mut rx).is_empty());

        store.set_head_payload_status(B, PayloadStatus::Full);
        events.publish_beacon_changes(&store, 2 + HEAD_EVENT_RECENCY_SLOTS + 1);
        assert!(drain_all(&mut rx).is_empty());

        // The arrival was recorded: a recent diff now has nothing to report.
        events.publish_beacon_changes(&store, 2);
        assert!(drain_all(&mut rx).is_empty());
    }

    /// Other transitions are optional in the specification and left out here:
    /// full to empty, and an empty head that stays empty.
    #[test]
    fn only_empty_to_full_repeats_head_v2() {
        let (store, mut events, mut rx) = fork_fixture(B);
        store.set_head_payload_status(B, PayloadStatus::Full);
        events.publish_beacon_changes(&store, 2);
        store.set_head_payload_status(B, PayloadStatus::Empty);
        events.publish_beacon_changes(&store, 2);
        assert!(drain_all(&mut rx).is_empty());
    }

    // -----------------------------------------------------------------
    // Envelope import events
    // -----------------------------------------------------------------

    /// An envelope the chain actor imports publishes `execution_payload` and
    /// `execution_payload_available`, in that order.
    #[test]
    fn an_imported_envelope_publishes_execution_payload_then_available() {
        let (_store, events, mut rx) = fork_fixture(B);

        events.publish_envelope_imported(
            2,
            42,
            H256::repeat_byte(0x77),
            B,
            PayloadStatusEnum::Valid,
        );

        let emitted = drain_all(&mut rx);
        assert_eq!(emitted.len(), 2, "{emitted:?}");
        match &emitted[0] {
            ChainEvent::ExecutionPayload(payload) => assert_eq!(
                payload,
                &ExecutionPayloadEvent {
                    slot: 2,
                    builder_index: 42,
                    block_hash: H256::repeat_byte(0x77),
                    block_root: B,
                    execution_optimistic: false,
                }
            ),
            other => panic!("expected execution_payload first, got {other:?}"),
        }
        match &emitted[1] {
            ChainEvent::ExecutionPayloadAvailable(available) => assert_eq!(
                available,
                &ExecutionPayloadAvailableEvent {
                    slot: 2,
                    block_root: B
                }
            ),
            other => panic!("expected execution_payload_available second, got {other:?}"),
        }
    }

    /// An envelope imported on a verdict short of `VALID` is reported
    /// optimistic, whatever the store's optimistic set says: a gloas root never
    /// enters that set.
    #[test]
    fn an_envelope_imported_on_syncing_or_accepted_is_optimistic() {
        let (store, events, mut rx) = fork_fixture(B);
        assert!(!store.is_beacon_optimistic(B));

        for verdict in [PayloadStatusEnum::Syncing, PayloadStatusEnum::Accepted] {
            events.publish_envelope_imported(2, 42, H256::repeat_byte(0x77), B, verdict);
            match drain_all(&mut rx).as_slice() {
                [
                    ChainEvent::ExecutionPayload(payload),
                    ChainEvent::ExecutionPayloadAvailable(_),
                ] => {
                    assert!(payload.execution_optimistic, "{verdict:?}")
                }
                other => panic!("expected execution_payload then available, got {other:?}"),
            }
        }
    }

    /// A gloas block's `block` event names its bid's builder and payload
    /// hash; an earlier block's carries neither.
    #[test]
    fn the_block_event_carries_the_bid_of_a_gloas_block_only() {
        let (store, events, mut rx) = fork_fixture(B);

        events.publish_block(&store, 2, B, Some((42, H256::repeat_byte(0x77))));
        events.publish_block(&store, 2, B, None);

        let emitted = drain_all(&mut rx);
        let json: Vec<_> = emitted
            .iter()
            .map(|event| serde_json::to_value(event).unwrap())
            .collect();
        assert_eq!(json[0]["builder_index"], "42");
        assert_eq!(
            json[0]["block_hash"],
            format!("0x{}", "77".repeat(32)).as_str()
        );
        assert!(json[1].get("builder_index").is_none());
        assert!(json[1].get("block_hash").is_none());
    }

    /// A store whose head is the anchor at slot 0, with `bare_state()` (an
    /// empty registry) as its post-state, and whose clock reads `now_slot`.
    fn store_with_bare_head(now_slot: u64) -> Store {
        store_with_bare_head_on(Arc::new(InMemoryBackend::default()), now_slot)
    }

    /// [`store_with_bare_head`] over `backend`.
    pub(crate) fn store_with_bare_head_on(
        backend: Arc<dyn ethlambda_storage::StorageBackend>,
        now_slot: u64,
    ) -> Store {
        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let mut store = beacon_store_on(backend, GENESIS_TIME, 0, config);
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, bare_state())
            .expect("insert");
        store
            .set_time_ms(seconds_to_milliseconds(
                GENESIS_TIME + now_slot * Config::mainnet().seconds_per_slot,
            ))
            .unwrap();
        store
    }

    /// `bare_block(slot, parent_root)` by `proposer`, which no state here
    /// holds, so a head-state precheck lets it wait for its parent.
    fn bare_block_by(slot: u64, parent_root: H256, proposer: u64) -> SignedBeaconBlock {
        let mut block = bare_block(slot, parent_root);
        if let SignedBeaconBlock::Phase0(block) = &mut block {
            block.message.proposer_index = proposer;
        }
        block
    }

    fn transitions_started() -> u64 {
        PROCESS_BLOCK_CALLS.with(std::cell::Cell::get)
    }

    /// Timings of a block delivered by range sync.
    fn fetched() -> ImportTimings {
        ImportTimings {
            source: Some(BlockSource::Sync),
            ..ImportTimings::starting_now()
        }
    }

    /// Timings of a block a by-root answer delivered: one this node fetched
    /// for the blocks waiting on it.
    fn fetched_by_root() -> ImportTimings {
        ImportTimings {
            source: Some(BlockSource::ByRoot),
            ..ImportTimings::starting_now()
        }
    }

    /// A block fetched by root for pending children that are all at or below
    /// its own slot is refused without its state transition starting
    /// (`process_block` never runs), and those children are dropped, since
    /// none of them can ever build on it.
    #[tokio::test]
    async fn a_fetched_parent_every_waiting_child_contradicts_is_refused_before_its_transition() {
        let mut server = beacon_server(store_with_bare_head(4_000));
        let parent = bare_block(3_200, H256::ZERO);
        let parent_root = parent.message_hash_tree_root();
        // At the head's next slot, below the parent it names.
        let child = bare_block_by(1, parent_root, 77);
        let child_root = child.message_hash_tree_root();
        let mut queue = VecDeque::new();
        assert_eq!(
            server
                .process_or_pend_block(child, fetched(), &mut queue)
                .await,
            None
        );
        assert!(
            server.pending_blocks[&parent_root].contains(&child_root),
            "the child waits for its parent"
        );

        let started = transitions_started();
        let outcome = server
            .process_or_pend_block(parent, fetched_by_root(), &mut queue)
            .await;
        assert_eq!(outcome, None);
        assert_eq!(
            transitions_started(),
            started,
            "the parent's state transition ran"
        );
        assert!(!server.store.has_state(&parent_root).expect("read"));
        assert!(!server.pending_blocks.contains_key(&parent_root));
        assert!(!server.pending_block_parents.contains_key(&child_root));
        assert!(queue.is_empty());
    }

    /// One pending child at or below a block's slot cannot veto it for a
    /// child after it: the bad child is dropped, the block's state
    /// transition starts (`process_block` runs once; whether the import then
    /// succeeds does not matter here), and the good child is still waiting on
    /// it or queued behind it. The block is one slot after its parent, so no
    /// signature precheck stands in its way either.
    #[tokio::test]
    async fn one_contradicting_child_does_not_veto_a_parent_for_the_others() {
        let mut server = beacon_server(store_with_bare_head(10));
        let parent = bare_block(1, H256::ZERO);
        let parent_root = parent.message_hash_tree_root();
        let bad = bare_block_by(1, parent_root, 77);
        let bad_root = bad.message_hash_tree_root();
        let good = bare_block_by(2, parent_root, 78);
        let good_root = good.message_hash_tree_root();
        let mut queue = VecDeque::new();
        for child in [bad, good] {
            assert_eq!(
                server
                    .process_or_pend_block(child, fetched(), &mut queue)
                    .await,
                None
            );
        }

        let started = transitions_started();
        server
            .process_or_pend_block(parent, fetched(), &mut queue)
            .await;
        assert_eq!(
            transitions_started(),
            started + 1,
            "the parent reached its state transition"
        );
        assert!(!server.pending_block_parents.contains_key(&bad_root));
        let good_waits = server
            .pending_blocks
            .get(&parent_root)
            .is_some_and(|children| children.contains(&good_root));
        let good_queued = queue
            .iter()
            .any(|(block, _)| block.message_hash_tree_root() == good_root);
        assert!(
            good_waits || good_queued,
            "the good child is still on its way"
        );
        assert!(
            !server
                .pending_blocks
                .get(&parent_root)
                .is_some_and(|children| children.contains(&bad_root))
        );
    }

    /// A block thousands of slots past its parent is held to its proposer's
    /// signature against the parent's post-state before that state is
    /// advanced: here the parent's registry holds no such proposer, so it is
    /// refused without its state transition running.
    #[tokio::test]
    async fn a_block_far_past_its_parent_is_prechecked_before_its_transition() {
        let mut server = beacon_server(store_with_bare_head(4_000));
        let far = bare_block(3_200, H256::ZERO);
        let far_root = far.message_hash_tree_root();
        let mut queue = VecDeque::new();

        let started = transitions_started();
        let outcome = server
            .process_or_pend_block(far, fetched(), &mut queue)
            .await;
        assert_eq!(outcome, None);
        assert_eq!(
            transitions_started(),
            started,
            "the block's state transition ran"
        );
        assert!(!server.store.has_state(&far_root).expect("read"));
    }

    /// A range-synced block is never vetoed by the blocks waiting on it, even
    /// when every one of them contradicts it: it was asked for by slot, not
    /// for them, and a child anyone can make up naming a real block must not
    /// keep that block out of the chain range sync is building. The child is
    /// dropped and the block reaches its state transition.
    #[tokio::test]
    async fn a_range_synced_parent_is_not_vetoed_by_the_children_waiting_on_it() {
        let mut server = beacon_server(store_with_bare_head(10));
        let parent = bare_block(1, H256::ZERO);
        let parent_root = parent.message_hash_tree_root();
        let bogus = bare_block_by(1, parent_root, 77);
        let bogus_root = bogus.message_hash_tree_root();
        let mut queue = VecDeque::new();
        assert_eq!(
            server
                .process_or_pend_block(bogus, fetched_by_root(), &mut queue)
                .await,
            None
        );
        assert!(server.pending_blocks[&parent_root].contains(&bogus_root));

        let started = transitions_started();
        server
            .process_or_pend_block(parent, fetched(), &mut queue)
            .await;
        assert_eq!(
            transitions_started(),
            started + 1,
            "the range-synced parent reached its state transition"
        );
        assert!(!server.pending_block_parents.contains_key(&bogus_root));
        assert!(!server.pending_blocks.contains_key(&parent_root));
    }

    /// A range-synced block parked for its parent keeps its range-sync source
    /// when a by-root answer carries the same block again: once its parent
    /// imports, a child contradicting it is dropped and the block reaches its
    /// state transition, rather than being vetoed as one fetched for that
    /// child. Range sync does not ask for it again, so a veto would lose it.
    /// The parent's import is the cascade's own step after an import: its
    /// post-state stored, then its pending children collected.
    #[tokio::test]
    async fn a_by_root_redelivery_does_not_make_a_parked_range_block_vetoable() {
        let mut server = beacon_server(store_with_bare_head(10));
        let grandparent = bare_block(1, H256::ZERO);
        let grandparent_root = grandparent.message_hash_tree_root();
        let parent = bare_block(2, grandparent_root);
        let parent_root = parent.message_hash_tree_root();
        let bogus = bare_block_by(2, parent_root, 77);
        let bogus_root = bogus.message_hash_tree_root();
        let mut queue = VecDeque::new();
        for (block, timings) in [
            (parent.clone(), fetched()),
            (bogus, fetched_by_root()),
            (parent, fetched_by_root()),
        ] {
            assert_eq!(
                server
                    .process_or_pend_block(block, timings, &mut queue)
                    .await,
                None
            );
        }
        assert_eq!(
            server.held_timings[&parent_root].source,
            Some(BlockSource::Sync),
            "the by-root redelivery took over the range-synced block's source"
        );
        assert!(server.pending_blocks[&parent_root].contains(&bogus_root));

        let mut grandparent_state = bare_state();
        *grandparent_state.slot_mut() = 1;
        server
            .store
            .insert_signed_block(grandparent_root, grandparent)
            .expect("insert");
        server
            .store
            .insert_state(grandparent_root, grandparent_state)
            .expect("insert");
        server.collect_pending_children(grandparent_root, &mut queue);
        let (block, timings) = queue.pop_front().expect("the parked block is released");
        assert_eq!(block.message_hash_tree_root(), parent_root);

        let started = transitions_started();
        server
            .process_or_pend_block(block, timings, &mut queue)
            .await;
        assert_eq!(
            transitions_started(),
            started + 1,
            "the range-synced block was vetoed by the child waiting on it"
        );
        assert!(!server.pending_block_parents.contains_key(&bogus_root));
    }

    /// A block held for its custody columns keeps its range-sync source too
    /// when a by-root answer carries it again: that source is the one it is
    /// judged under when its columns complete.
    #[test]
    fn a_by_root_redelivery_keeps_a_held_blocks_range_sync_source() {
        let mut server = beacon_server(beacon_store(GENESIS_TIME, 0));
        server.custody_columns = CUSTODY.to_vec();
        let block = fulu_block_with_commitments(&server.store, 2);
        let root = block.message_hash_tree_root();
        let slot = block.slot();

        server.hold_block_for_columns(block.clone(), slot, fetched());
        server.hold_block_for_columns(block, slot, fetched_by_root());

        assert_eq!(
            server.held_timings[&root].source,
            Some(BlockSource::Sync),
            "the by-root redelivery took over the held block's source"
        );
    }

    /// A pending child whose stored row cannot name a slot is left out of the
    /// children's say rather than panicking the actor: the healthy parent it
    /// waits on still reaches its state transition.
    #[tokio::test]
    async fn an_unreadable_pending_child_does_not_stop_its_parents_import() {
        let backend = Arc::new(InMemoryBackend::default());
        let store = store_with_bare_head_on(backend.clone(), 10);
        let mut server = beacon_server(store);
        let parent = bare_block(1, H256::ZERO);
        let parent_root = parent.message_hash_tree_root();
        let corrupt_root = H256::repeat_byte(0xc0);
        // A row whose fork selector names no fork: no slot can be read from it.
        let mut batch =
            ethlambda_storage::StorageBackend::begin_write(backend.as_ref()).expect("write batch");
        let rows = vec![(corrupt_root.0.to_vec(), vec![0xff; 4])];
        batch
            .put_batch(ethlambda_storage::Table::BlockHeaders, rows)
            .expect("put");
        batch.commit().expect("commit");
        server
            .pending_blocks
            .entry(parent_root)
            .or_default()
            .insert(corrupt_root);
        server
            .pending_block_parents
            .insert(corrupt_root, parent_root);

        let started = transitions_started();
        let mut queue = VecDeque::new();
        server
            .process_or_pend_block(parent, fetched_by_root(), &mut queue)
            .await;
        assert_eq!(
            transitions_started(),
            started + 1,
            "the parent reached its state transition"
        );
    }

    /// Write a `BlockHeaders` row under `root` whose fork selector names no
    /// fork, so no slot can be read from it.
    fn put_unreadable_block_row(backend: &InMemoryBackend, root: H256) {
        let mut batch =
            ethlambda_storage::StorageBackend::begin_write(backend).expect("write batch");
        let rows = vec![(root.0.to_vec(), vec![0xff; 4])];
        batch
            .put_batch(ethlambda_storage::Table::BlockHeaders, rows)
            .expect("put");
        batch.commit().expect("commit");
    }

    /// A fetched block is not refused for its contradicting children while
    /// another child waiting on it cannot have its slot read: that child may
    /// be one after it, and refusing the block would leave it parked with
    /// nothing asking for its parent. The contradicting child is still
    /// dropped, and the block reaches its state transition.
    #[tokio::test]
    async fn an_unreadable_child_keeps_a_fetched_parent_from_being_vetoed() {
        let backend = Arc::new(InMemoryBackend::default());
        let mut server = beacon_server(store_with_bare_head_on(backend.clone(), 10));
        let parent = bare_block(1, H256::ZERO);
        let parent_root = parent.message_hash_tree_root();
        let bad = bare_block_by(1, parent_root, 77);
        let bad_root = bad.message_hash_tree_root();
        let mut queue = VecDeque::new();
        assert_eq!(
            server
                .process_or_pend_block(bad, fetched(), &mut queue)
                .await,
            None
        );
        let unreadable_root = H256::repeat_byte(0xc0);
        put_unreadable_block_row(&backend, unreadable_root);
        server
            .pending_blocks
            .entry(parent_root)
            .or_default()
            .insert(unreadable_root);
        server
            .pending_block_parents
            .insert(unreadable_root, parent_root);

        let started = transitions_started();
        server
            .process_or_pend_block(parent, fetched_by_root(), &mut queue)
            .await;
        assert_eq!(
            transitions_started(),
            started + 1,
            "the fetched parent was vetoed while a child's slot could not be read"
        );
        assert!(!server.pending_block_parents.contains_key(&bad_root));
    }

    /// A block whose parent's post-state cannot be looked up, because the
    /// parent's stored row does not read, is refused for this delivery (not
    /// parked, not run) rather than panicking the chain actor.
    #[tokio::test]
    async fn a_failed_parent_state_lookup_refuses_the_block_instead_of_panicking() {
        let backend = Arc::new(InMemoryBackend::default());
        let mut server = beacon_server(store_with_bare_head_on(backend.clone(), 10));
        let parent_root = H256::repeat_byte(0xc1);
        put_unreadable_block_row(&backend, parent_root);
        assert!(
            server.store.has_state(&parent_root).is_err(),
            "the parent's lookup fails"
        );
        let block = bare_block(2, parent_root);
        let block_root = block.message_hash_tree_root();

        let started = transitions_started();
        let mut queue = VecDeque::new();
        let outcome = server
            .process_or_pend_block(block, fetched(), &mut queue)
            .await;
        assert_eq!(outcome, None);
        assert_eq!(transitions_started(), started);
        assert!(
            !server.pending_block_parents.contains_key(&block_root),
            "parked on a parent it could not look up"
        );
        assert!(!server.held_timings.contains_key(&block_root));
        assert!(queue.is_empty());
    }

    /// An in-memory backend whose state rows (`States`, `StateDiffs`) fail to
    /// read while `failing` is set, as a RocksDB read of a damaged file
    /// would. Existence checks still answer, so a state is known to be stored
    /// and only reading it fails.
    type BackendError = Box<dyn std::error::Error + Send + Sync>;

    #[derive(Default)]
    struct FailingStateReads {
        inner: InMemoryBackend,
        failing: std::sync::atomic::AtomicBool,
    }

    struct FailingStateView<'a> {
        inner: Box<dyn ethlambda_storage::StorageReadView + 'a>,
        failing: bool,
    }

    impl ethlambda_storage::StorageBackend for FailingStateReads {
        fn begin_read(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageReadView + '_>, BackendError> {
            Ok(Box::new(FailingStateView {
                inner: self.inner.begin_read()?,
                failing: self.failing.load(std::sync::atomic::Ordering::SeqCst),
            }))
        }

        fn begin_write(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    impl ethlambda_storage::StorageReadView for FailingStateView<'_> {
        fn read(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
        ) -> Result<bool, BackendError> {
            if self.failing
                && matches!(
                    table,
                    ethlambda_storage::Table::States | ethlambda_storage::Table::StateDiffs
                )
            {
                return Err("the file holding this state is unreadable".into());
            }
            self.inner.read(table, key, read_fn)
        }

        fn contains(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
        ) -> Result<bool, BackendError> {
            self.inner.contains(table, key)
        }

        fn prefix_iterator(
            &self,
            table: ethlambda_storage::Table,
            prefix: &[u8],
        ) -> Result<
            Box<dyn Iterator<Item = Result<ethlambda_storage::StorageEntry, BackendError>> + '_>,
            BackendError,
        > {
            self.inner.prefix_iterator(table, prefix)
        }

        fn first_at_or_after(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
        ) -> Result<Option<ethlambda_storage::StorageEntry>, BackendError> {
            self.inner.first_at_or_after(table, key)
        }
    }

    /// A parent post-state that is stored but fails to read refuses the
    /// block before its state transition, rather than letting the transition
    /// run without the precheck that stands before a multi-slot advance.
    #[tokio::test]
    async fn a_parent_state_that_fails_to_read_refuses_the_block_before_its_transition() {
        let backend = Arc::new(FailingStateReads::default());
        // Written through one store, dropped so its writer commits the
        // anchor's state, then read through a fresh one with nothing cached.
        drop(store_with_bare_head_on(backend.clone(), 10));
        let store = Store::from_db_state(backend.clone())
            .expect("read")
            .expect("a store is on record");
        store.uncache_state(ethlambda_storage::CacheKey::BlockState(H256::ZERO));
        let mut server = beacon_server(store);
        backend
            .failing
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let block = bare_block(3, H256::ZERO);
        let block_root = block.message_hash_tree_root();
        let started = transitions_started();
        let mut queue = VecDeque::new();
        let outcome = server
            .process_or_pend_block(block, fetched(), &mut queue)
            .await;
        assert_eq!(outcome, None);
        assert_eq!(
            transitions_started(),
            started,
            "the block's state transition ran on a parent state that did not read"
        );
        backend
            .failing
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!server.store.has_state(&block_root).expect("read"));
    }
}
