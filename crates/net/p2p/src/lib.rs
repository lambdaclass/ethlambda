pub mod muxers {
    //! Why the TCP transport offers mplex as well as yamux.
    //!
    //! Measured against live mainnet peers on 2026-08-13, dialing with a
    //! throwaway probe binary carrying nothing but `identify`, so that none of
    //! this crate's own protocols can be the cause:
    //!
    //! ```text
    //! yamux only      Proposed /yamux/1.0.0  ->  NotAvailable
    //!                 connection dies ~250ms in, no Goodbye, yamux frame
    //!                 decode error: multistream-select negotiates the muxer
    //!                 optimistically, so we are already writing yamux frames
    //!                 when the refusal arrives and we parse their reply as one
    //!
    //! yamux + mplex   Proposed /yamux/1.0.0, then /mplex/6.7.0
    //!                 Negotiated /mplex/6.7.0, identify completes both ways
    //! ```
    //!
    //! The same probe against a non-Ethereum libp2p node (an IPFS bootstrapper)
    //! completes identify with yamux alone, which is what rules out this crate's
    //! transport setup and points at the beacon network's own convention.
    //!
    //! mplex is deprecated in libp2p and the facade crate has already dropped
    //! its re-export, so `libp2p-mplex` is depended on directly. When mainnet
    //! peers accept yamux, this goes away; until then a yamux-only beacon node
    //! peers with nothing over TCP.
}

use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry},
    fmt, io,
    net::{IpAddr, SocketAddr},
    num::{NonZeroU8, NonZeroUsize},
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use either::Either;
use ethlambda_network_api::{
    ConnectedPeer, FetchRequest, GossipEventSink, InitBlockChain, MetaDataController,
    P2PToBlockChainRef, PeerDirection, PeerTableController, PublishOutcome, SidecarOrigin,
    block_chain_to_p2p::{
        BlockStateReady, CheckDataColumnSidecars, FetchBlock, FetchBlocks,
        PublishAggregatedAttestation, PublishAttestation, PublishBlock,
    },
    rpc_to_p2p::{
        PublishBeaconAggregate, PublishBeaconAttestation, PublishBeaconBlock,
        PublishBeaconOperation, PublishExecutionPayloadBid, PublishExecutionPayloadEnvelope,
        PublishPayloadAttestationMessage, PublishProposerPreferences,
        PublishSyncCommitteeContribution, PublishSyncCommitteeContributionReporting,
        PublishSyncCommitteeMessage, PublishSyncCommitteeMessageReporting,
        SubscribeAttestationSubnets, SubscribeSyncCommitteeSubnets,
    },
};
use ethlambda_state_transition::beacon::aggregate::max_aggregates_per_slot;
use ethlambda_state_transition::beacon::gossip::{
    SeenBlockColumns, SeenBlocks, SeenColumns,
    aggregate::SeenAggregates,
    attestation::SeenAttestations,
    envelope::SeenEnvelopes,
    operations::SeenOperations,
    payload_attestation::SeenPayloadAttestations,
    sync_committee::{SeenSyncCommitteeMessages, SeenSyncContributions},
};
use ethlambda_state_transition::beacon::{
    builder_market::SharedBuilderMarket, payload_attestation_pool::SharedPayloadAttestationPool,
    sync_committee_pool::SharedSyncCommitteePool,
};
use ethlambda_storage::{Chain, Store};
use ethlambda_types::beacon::containers::SignedBeaconBlock;
use ethlambda_types::beacon::preset::{MAX_VALIDATORS_PER_COMMITTEE, slots_per_epoch};
use ethlambda_types::beacon::primitives::ForkDigest;
use ethlambda_types::block::SignedBlock;
use ethlambda_types::enr::EnrForkId;
use ethlambda_types::primitives::H256;
use ethlambda_types::time::unix_now_ms;
use ethrex_p2p::types::NodeRecord;
use ethrex_rlp::decode::RLPDecode;
use futures::StreamExt;
use libp2p::{
    Multiaddr,
    gossipsub::{MessageAuthenticity, ValidationMode},
    identity::{Keypair, PublicKey, secp256k1},
    multiaddr::Protocol,
    swarm::{ConnectionError, ConnectionId, NetworkBehaviour, SwarmEvent},
};
use sha2::Digest;
use spawned_concurrency::actor;
use spawned_concurrency::error::ActorError;
use spawned_concurrency::message::Message;
use spawned_concurrency::protocol;
use spawned_concurrency::tasks::{
    Actor, ActorRef, ActorStart, Context, Handler, send_after, spawn_listener,
};
use tracing::{debug, info, trace, warn};

use crate::{
    admission_limits::{AdmissionDenied, AdmissionLimits, DialBudget, lean_connection_limits},
    discovery::{
        DIAL_INTERVAL_AT_ZERO_PEERS, DiscoveryError, DiscoverySpawnConfig,
        dial::{
            BootnodeDials, DialPacer, DiscoveryState, PEER_REDIAL_INTERVAL, RedialHolds,
            dial_bootnode, dial_ended, dial_tick, forget_discovered_peer, lookup_target,
            next_dial_tick, on_dial_denied, report_connection_closed, report_peer_connected,
            report_peer_disconnected, save_served_enr, save_served_enr_on_tick,
        },
        enr::{EnrEndpoints, dialable_port, read_public_key},
        spawn_discovery,
    },
    gossipsub::{
        aggregation_topic, attestation_subnet_topic, block_topic, publish_aggregated_attestation,
        publish_attestation, publish_beacon_aggregate, publish_beacon_attestation,
        publish_beacon_block, publish_beacon_operation, publish_block,
    },
    lean::{messages::Status, protocols::MAX_REQUEST_BLOCKS},
    peer_lifecycle::PeerLifecycles,
    req_resp::{
        Codec, MAX_COMPRESSED_PAYLOAD_SIZE, ReqResp, Request, build_status, fetch_block_from_peer,
        fetch_envelope_from_peer,
        handlers::{
            ColumnBatch, ColumnReport, columns_custodied_by, queue_column_lookup,
            queue_unasked_columns, resume_held_range_batch, send_column_batch,
        },
    },
    swarm_adapter::{DialDenial, SwarmHandle},
};

mod admission_limits;
pub mod beacon;
pub mod discovery;
mod gossipsub;
pub mod lean;
pub mod metrics;
mod peer_heads;
mod peer_lifecycle;
mod req_resp;
mod subscription_filter;
pub(crate) mod swarm_adapter;

pub use libp2p::PeerId;

/// Asking a peer for beacon blocks, by range and by root.
///
/// Both are driven from inside this crate: `fetch_block_from_peer` sends the
/// by-root one, and `request_next_beacon_range_batch` the by-range one, off a
/// peer's `Status`. They stay public because the answer stops at this crate:
/// this node has no beacon `BlockChain` actor to import into, so a fetched
/// block is checked and dropped, and the importer that changes that is expected
/// to drive its own fetches from outside rather than through the range session.
pub use req_resp::{request_beacon_block_by_root, request_beacon_blocks_by_range};

/// `MAX_PAYLOAD_SIZE`, the ceiling on an uncompressed gossip or req/resp
/// payload. Public because a beacon `config.yaml` carries it too, and startup
/// refuses a network whose value differs from this one.
pub use req_resp::MAX_PAYLOAD_SIZE;

/// The raw-snappy decode the gossip handler runs every payload through, bounded
/// by a topic's own limit ([`beacon::size_bounds::gossip_payload_bound`]) or
/// `MAX_PAYLOAD_SIZE`. Public so the fuzz harness decodes gossip with the
/// handler's own function rather than a copy of it.
pub use gossipsub::{DecompressError, decompress_message_within};

// 5ms, 10ms, 20ms, 40ms, 80ms, 160ms, 320ms, 640ms, 1280ms, 2560ms
//
// This ladder, not a separate wall-clock budget, is what actually bounds how
// long a lookup persists: `MAX_FETCH_RETRIES` attempts, each capped by the
// request-response layer's own per-request timeout, with a doubling backoff
// between them. A held block is evicted by finality on its own schedule
// regardless, so the ladder only needs to stay well inside that window, which
// it comfortably does. A `COLUMN_LOOKUP_MAX_DURATION` used to sit alongside
// this, copied from Lighthouse without checking it against these timings: it
// was long enough that the attempts ladder above always ran out first, so it
// could never fire, while its own doc claimed it was what stopped the asking.
const MAX_FETCH_RETRIES: u32 = 10;
const INITIAL_BACKOFF_MS: u64 = 5;
const BACKOFF_MULTIPLIER: u64 = 2;

/// How long an entry in `pending_column_requests` may go without a new request
/// before a fresh [`FetchRequest`] for that root starts its own lookup
/// instead of folding into it.
///
/// The entry exists to deduplicate: while a lookup is running, a second ask
/// for the same root merges its columns rather than opening a parallel ladder.
/// That is only correct while the lookup it defers to is actually alive. An
/// entry whose round never reported back leaves the root deduplicated against
/// a lookup that will never ask anything again, and the chain actor's
/// per-slot re-drive of a held block would then be swallowed silently, which
/// is precisely the case the re-drive exists for.
///
/// Comfortably longer than a full ladder (`MAX_FETCH_RETRIES` attempts whose
/// backoffs sum to a few seconds, plus each attempt's round trips) and shorter
/// than a mainnet slot, so a re-drive arriving on the next tick finds either a
/// live lookup or no entry at all.
///
/// Shorter than the request-response timeout (libp2p's default 10 s), so a
/// replaced lookup's requests can still report back after the new one has
/// started. Each request carries its lookup's id
/// ([`PendingRequestKind::Columns`]), so such a report delivers its columns
/// but settles nothing of the new lookup's.
const STALE_COLUMN_LOOKUP: Duration = Duration::from_secs(8);

/// How many peers of unknown custody one `DataColumnsByRange` prefetch may
/// speculatively ask for the columns no known custodian covers.
///
/// A peer's custody is only known once its `metadata/3` answer or its ENR
/// `cgc` has been recorded, and there is always a handful of connected peers
/// that have supplied neither. Those are worth asking; peers that *have* told
/// us what they keep, and do not keep this column, are not. Two rather than
/// all of them, because a range answer is megabytes when it lands.
const UNKNOWN_CUSTODY_RANGE_PEERS: usize = 2;

/// How long a beacon range batch may be held back waiting for every one of
/// this node's custody columns to have a known custodian among the connected
/// peers.
///
/// A batch sends its blocks and its `DataColumnsByRange` together, and the
/// column request can only be aimed at peers whose custody is already known.
/// Right after startup that is almost nobody: a peer's custody arrives with its
/// `metadata/3` answer, after it connects. A batch sent then aims its column
/// request at peers that may not keep the columns, a short or empty answer is
/// not retried, and every block it leaves uncovered is held and chased by root
/// one at a time. The wait is what gives the one range request a custodian to
/// go to.
///
/// Bounded rather than open-ended, unlike lighthouse's range sync, which waits
/// for custody peers as long as it takes. Nothing here goes looking for a
/// custodian of a specific column, so a column no connected peer keeps may stay
/// uncovered for a long time; past this deadline the batch goes anyway, and the
/// uncovered columns get the unknown-custody fallback and the by-root path, as
/// they did before the wait existed.
const RANGE_BATCH_CUSTODY_WAIT: Duration = Duration::from_secs(30);

/// How many beacon range batches may be with the chain actor, not imported,
/// before the next one is held back.
///
/// Import is slower than the wire, and the actor holds only four batches of
/// envelopes for blocks it has not imported (`MAX_ENVELOPES_AWAITING_IMPORT`,
/// in the blockchain crate). Past that it drops them, and each dropped one is
/// asked for again by root when its block's child comes up, a round trip per
/// block. One batch fewer than it holds, so gossip has room beside them.
const MAX_RANGE_BATCHES_AWAITING_IMPORT: usize = 3;

/// How often a batch held back for import is looked at again. Short beside the
/// time a batch takes to import, so the actor never runs out of blocks.
const RANGE_BATCH_IMPORT_POLL: Duration = Duration::from_millis(500);

/// How many of one peer's addresses a dial attempt starts at once.
///
/// One, so that libp2p walks [`dial_addrs`] in order rather than racing it, and
/// the QUIC address that list puts first is genuinely tried first. Under
/// libp2p's default factor both transports start together and TCP wins most of
/// the races, which is not a free choice between two equal wires: a TCP
/// connection to a mainnet beacon peer negotiates mplex (see [`muxers`]), and
/// `libp2p_mplex`'s waker bookkeeping was the single largest symbol in a
/// profile of the mainnet follower, ahead of the whole state transition. QUIC
/// carries its own multiplexing and reaches none of that code.
///
/// The cost is the one the race existed to avoid, now bounded rather than
/// removed: a peer advertising a `quic` port nothing answers waits out
/// `libp2p_quic`'s handshake timeout before its `tcp` address is tried. A peer
/// whose ENR carries no `quic` entry pays nothing, because TCP is then the only
/// address in the list, and neither does lean, whose records advertise `quic`
/// alone.
const DIAL_ADDRESS_CONCURRENCY: NonZeroU8 = NonZeroU8::new(1).expect("1 > 0");

const MAX_SYNC_RANGE: u64 = MAX_REQUEST_BLOCKS * 64; // 65,536 slots (~3 days)

// `status_sync_target` measures a refresh's lead on a target this caps, so a
// cap at or under a chain's peer lead would stop refreshes from ever
// starting a range sync on it.
const _: () = assert!(
    MAX_SYNC_RANGE > ethlambda_network_api::sync::SyncThresholds::LEAN.peer_lead
        && MAX_SYNC_RANGE
            > ethlambda_network_api::sync::SyncThresholds::beacon_for(
                ethlambda_types::beacon::preset::mainnet::SLOTS_PER_EPOCH,
            )
            .peer_lead
        && MAX_SYNC_RANGE
            > ethlambda_network_api::sync::SyncThresholds::beacon_for(
                ethlambda_types::beacon::preset::minimal::SLOTS_PER_EPOCH,
            )
            .peer_lead
);

/// How many beacon gossip messages may be in stateful validation at once. A
/// message arriving with none free is ignored rather than queued. Revisit once
/// `lean_beacon_gossip_validation_seconds` has data from a follower.
const GOSSIP_VALIDATION_PERMITS: usize = 128;

/// How many gossiped data column sidecars may be waiting for their stateful
/// checks or in them. They are checked in batches ([`beacon::batched`]) by a
/// few workers, so this bounds what waits, not what runs: four blocks' worth
/// for a node that custodies every column, at up to about 45 KiB each with 21
/// blobs. One arriving with none free goes on to the chain checks instead (see
/// [`beacon::verdict::spawn_stateful_checks`]).
const COLUMN_VALIDATION_PERMITS: usize = 512;

/// How many `sync_committee_{subnet_id}` messages may be waiting for their
/// stateful checks or in them. Like [`COLUMN_VALIDATION_PERMITS`], a bound on
/// what waits: the committee's 512 members all send at about the same moment,
/// so a pool smaller than that drops honest messages on a node subscribed to
/// every subnet. Four committees' worth.
const SYNC_MESSAGE_VALIDATION_PERMITS: usize = 2048;

/// How many blocking threads the chain checks of fetched and parked data
/// column sidecars, and of fetched execution payload envelopes, may occupy at
/// once (see [`beacon::column_checks`] and [`beacon::envelope_checks`]). A
/// permit covers one block's column prechecks and first KZG sub-batch, one
/// further KZG sub-batch of at most 16 columns, or one envelope: not one
/// sidecar, as it once did, nor all of a block's proofs. A separate pool from
/// [`GOSSIP_VALIDATION_PERMITS`], so a range batch's hundreds of sidecars
/// cannot take every permit and leave gossip reporting `Overloaded`. Work
/// arriving with none free waits for one, in arrival order. Revisit with data,
/// as for gossip.
const COLUMN_CHECK_PERMITS: usize = 16;

/// How many gossiped data column sidecars may be in their chain checks, or
/// waiting for one of the [`COLUMN_CHECK_PERMITS`] to start them, at once.
///
/// Those permits are shared with the columns and envelopes this node asked
/// for, and whatever waits for one keeps its sidecars in memory, so what
/// strangers can put in that queue has a limit of its own: four blocks' worth
/// of columns, as many as [`beacon::deferred_columns`] holds. Past it a
/// gossiped sidecar is dropped, and fetched by root if its block needs it.
pub(crate) const GOSSIP_COLUMN_CHECKS: usize =
    4 * ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS;

/// How many beacon by-root answers may be hashed on blocking threads at once
/// (`check_beacon_by_root_answer`). Each answer is up to
/// `MAX_REQUEST_BLOCKS_DENEB` blocks to merkleize, payloads included, and one
/// arrives for every by-root request this node has on the wire, which nothing
/// else bounds; past this many, an answer is retired as a failed attempt
/// rather than queued on the blocking pool behind the others.
pub(crate) const BY_ROOT_CHECK_PERMITS: usize = 4;

/// How many `beacon_aggregate_and_proof` and `beacon_attestation_{subnet_id}`
/// stateful checks may run at once.
///
/// A pool of its own, not [`GOSSIP_VALIDATION_PERMITS`]'s: a mainnet slot
/// carries up to `MAX_COMMITTEES_PER_SLOT * TARGET_AGGREGATORS_PER_COMMITTEE`
/// aggregates plus whatever this node's backbone subnets add, a burst that
/// arrives every slot rather than only during a range sync. Sharing the block
/// and column pool with that burst would let it take every permit and answer
/// `Ignore(Overloaded)` for a block or a column instead, which must never
/// happen: neither topic gates anything the way this one gates fork choice's
/// votes for the current head. Sized the same as [`GOSSIP_VALIDATION_PERMITS`]
/// for now, since both do comparable per-item work (one state read, one to
/// three BLS verifications); revisit once
/// `lean_beacon_gossip_validation_seconds{kind="beacon_aggregate_and_proof"}`
/// has data from a follower.
const ATTESTATION_VALIDATION_PERMITS: usize = 128;

/// How many batches of parked votes may be checked again at once (see
/// `beacon::parked_votes`).
///
/// A pool of its own, a quarter of [`ATTESTATION_VALIDATION_PERMITS`]: a
/// block's votes are released together, and on the attestation pool a big
/// release would take the permits of the votes arriving meanwhile, which
/// would be ignored as overloaded. A batch waits for a permit here rather
/// than failing without one.
const RECHECK_PERMITS: usize = 32;

/// Gossipsub's heartbeat. With [`GOSSIPSUB_HISTORY_LENGTH`] it bounds how long
/// gossipsub holds a message awaiting its verdict, which parked votes must
/// stay inside (see `beacon::parked_votes`).
pub(crate) const GOSSIPSUB_HEARTBEAT: Duration = Duration::from_millis(700);

/// How many heartbeats of message history gossipsub keeps.
pub(crate) const GOSSIPSUB_HISTORY_LENGTH: usize = 6;

/// How many `execution_payload_bid` and `proposer_preferences` stateful checks
/// may run at once. A pool of its own, so a burst of bids (each costs a BLS
/// verification) cannot starve blocks, columns or attestations of permits.
const BUILDER_VALIDATION_PERMITS: usize = 32;

/// How many `attester_slashing` stateful checks may run at once.
///
/// A pool of its own, sized to the thread pool their signature checks run on
/// (`ATTESTER_SLASHING_THREADS` in `gossip::operations`). One slashing can
/// name two attestations' worth of signers, `MAX_VALIDATORS_PER_SLOT` each,
/// every key of which is validated unless the process-wide key cache holds it.
/// On [`ATTESTATION_VALIDATION_PERMITS`], which the other operation topics
/// use, a burst of them would hold the permits aggregates and subnet
/// attestations need; here it holds two. A slashing arriving with none free is
/// ignored as overloaded, like every other kind, and an honest one is
/// gossiped by many peers and packed by the next proposer that has it.
const ATTESTER_SLASHING_VALIDATION_PERMITS: usize = 2;

/// How many `sync_committee_contribution_and_proof` stateful checks may run at
/// once. The messages have [`SYNC_MESSAGE_VALIDATION_PERMITS`].
///
/// A pool of its own: the sync committee's burst comes a third of the way into
/// the slot, where the attestations' does, so sharing
/// [`ATTESTATION_VALIDATION_PERMITS`] would let each starve the other. A
/// message arriving with none free is ignored, like every other kind.
const SYNC_VALIDATION_PERMITS: usize = 64;

/// Capacity of the first-valid-sync-message cache, keyed by `(slot, validator
/// index, subnet)`. A subnet carries one message per member per slot, at most
/// a subcommittee's worth, so this holds a few slots of every subnet.
const SEEN_SYNC_MESSAGES_CAPACITY: NonZeroUsize = NonZeroUsize::new(4096).expect("non-zero");

/// Capacity of the accepted-contribution cache by `(slot, aggregator index,
/// subcommittee)`. The rule only asks about the current slot.
const SEEN_SYNC_AGGREGATORS_CAPACITY: NonZeroUsize = NonZeroUsize::new(4096).expect("non-zero");

/// Capacity of the accepted-contribution cache by `(slot, root, subcommittee)`,
/// which holds the participation bits seen for that key.
const SEEN_SYNC_DATA_CAPACITY: NonZeroUsize = NonZeroUsize::new(256).expect("non-zero");

/// Capacity of the first-valid-block cache, keyed by `(slot, proposer)`.
/// How often to leave aggregator subnets whose slot has passed. One slot's
/// worth: a subnet outlives its need by at most this, which costs a little
/// relayed traffic and nothing else.
const AGGREGATOR_SUBNET_SWEEP_INTERVAL: Duration = Duration::from_secs(12);

const SEEN_BLOCKS_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).expect("non-zero");

/// Capacity of the first-valid-sidecar cache, keyed by `(slot, proposer, index)`.
const SEEN_COLUMNS_CAPACITY: NonZeroUsize = NonZeroUsize::new(4096).expect("non-zero");

/// Capacity of the first-valid-envelope cache, keyed by `(block root,
/// builder index)`. One block a slot carries one envelope, so this is sized
/// like [`SEEN_BLOCKS_CAPACITY`].
const SEEN_ENVELOPES_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).expect("non-zero");

/// Capacity of the first-valid-payload-attestation cache, keyed by `(slot,
/// validator index)`. The rule only asks about the current slot, so one
/// committee's worth of votes for a few slots is generous headroom, in the
/// spirit of [`SEEN_COLUMNS_CAPACITY`].
const SEEN_PAYLOAD_ATTESTATIONS_CAPACITY: NonZeroUsize = NonZeroUsize::new(4096).expect("non-zero");

/// How many `(target_epoch, aggregator_index)` pairs the accepted-aggregate
/// cache remembers, and how many `(hash_tree_root(data), committee_index)`
/// bitfields alongside it (`SeenAggregates::new`'s two capacities, both sized
/// the same here).
///
/// [`MAX_AGGREGATES_PER_SLOT`] bounds how many aggregators one slot can select
/// at all, mainnet's largest number this topic ever has to hold coordinates
/// for. `is_current_or_previous_epoch` is the only gossip condition either
/// half of this cache backs, so a key from further back than two epochs is
/// never asked about again; sizing for two epochs of that per-slot bound is
/// generous headroom rather than a tight derivation, in the same spirit
/// [`SEEN_BLOCKS_CAPACITY`] and [`SEEN_COLUMNS_CAPACITY`] are sized in.
fn seen_aggregates_capacity() -> NonZeroUsize {
    NonZeroUsize::new((max_aggregates_per_slot() * slots_per_epoch() * 2) as usize)
        .expect("non-zero")
}

/// Capacity of the accepted-attestation cache, keyed by `(target_epoch,
/// attester_index)`, for a node relaying `backbone_subnets` attestation
/// subnets.
///
/// Unlike [`SEEN_AGGREGATES_CAPACITY`], there is no per-slot cap on how many
/// distinct attesters this topic can name: every validator attests once per
/// epoch, and on mainnet a single backbone subnet can carry on the order of a
/// thousand of them per slot. The real bound instead comes from
/// `compute_subnet_for_attestation` (see
/// `beacon::gossip::attestation::compute_subnet_for_attestation`), which is
/// `(committees_per_slot * slot_in_epoch + committee_index) %
/// attestation_subnet_count`. `committees_per_slot` never exceeds
/// `MAX_COMMITTEES_PER_SLOT`, which itself never exceeds
/// `attestation_subnet_count` (64 of 64 on both mainnet and minimal), so the
/// `committees_per_slot` committee indices of one slot are consecutive
/// integers spanning no more residues than there are subnets: they land on
/// distinct subnets without wrapping into a collision. One subnet therefore
/// carries at most one committee per slot, i.e. at most
/// [`MAX_VALIDATORS_PER_COMMITTEE`] attesters.
///
/// The capacity is two epochs (the only window `is_current_or_previous_epoch`
/// accepts) of `SLOTS_PER_EPOCH` slots, each contributing at most that many
/// attesters per subnet this node backbones. `backbone_subnets` is runtime
/// (`BeaconWire::attestation_subnets`), so this is computed at `P2PServer`
/// construction rather than as a const, and floored to one subnet so a lean
/// node, which backbones none, still gets a valid non-zero capacity. As with
/// [`SEEN_AGGREGATES_CAPACITY`], the LRU only grows to what actually arrives,
/// so this bound costs memory only under that load.
fn seen_attestations_capacity(backbone_subnets: usize) -> NonZeroUsize {
    let subnets = backbone_subnets.max(1);
    let capacity = 2 * slots_per_epoch() as usize * MAX_VALIDATORS_PER_COMMITTEE * subnets;
    NonZeroUsize::new(capacity).expect("positive factors give a positive capacity")
}

pub(crate) struct PendingRequest {
    pub(crate) attempts: u32,
    pub(crate) failed_peers: HashSet<PeerId>,
    /// The request a block-root fetch has on the wire, so an answer checked
    /// off the actor is taken only while that request is still the one the
    /// fetch waits on (see
    /// [`req_resp::finish_beacon_blocks_by_root_response`]), and a failure or
    /// a retry timer acts only for that request too. `None` for the envelope
    /// lookups, which check their answers on the actor.
    pub(crate) in_flight: Option<ReqRespRequestId>,
    /// How many answers in a row were turned away unchecked because every
    /// by-root check permit was taken, each asked for again without charging
    /// an attempt. Bounded by `MAX_BUSY_BY_ROOT_RETRIES` in the handlers, and
    /// started over whenever an attempt is spent.
    pub(crate) busy_retries: u32,
}

/// A block-root fetch's counterpart for a column lookup: the same
/// attempt/failed-peer bookkeeping [`PendingRequest`] carries, plus what
/// [`PendingRequest`] never needed to, since (unlike a block-root fetch, whose
/// body is the root already keying this map) a column request also names
/// which columns, and one lookup is split across several peers.
pub(crate) struct PendingColumnRequest {
    /// The columns still missing: asked and not yet answered, or waiting to be
    /// asked. A column leaves once a sidecar for it has passed the checks, or
    /// once the store has it when a retry is about to ask.
    pub(crate) columns: Vec<u64>,
    /// This lookup's own id, which each of its requests carries
    /// ([`PendingRequestKind::Columns`]). A request from a lookup this one
    /// replaced (see [`STALE_COLUMN_LOOKUP`]) can still report back, and must
    /// not settle this one's requests or spend its attempts.
    pub(crate) lookup: u64,
    /// Rounds spent on a request that left out a column it was asked for. A
    /// request that delivered everything it asked for spends nothing.
    pub(crate) attempts: u32,
    /// Peers not asked again in this lookup: a request to them failed, or
    /// they sent a sidecar the checks refused. A peer that answered without a
    /// column is not here: at the tip it may simply not have it yet.
    pub(crate) failed_peers: HashSet<PeerId>,
    /// `(peer, column)` pairs asked in this lookup that did not deliver. While
    /// the block is at the tip a retry prefers another peer for that column
    /// and comes back to this one only when there is none; past the tip it
    /// does not come back (see `plan_column_requests`).
    pub(crate) missed: HashSet<(PeerId, u64)>,
    /// Whether this lookup has asked a peer for columns outside its known
    /// custody, which it does once at most (see `plan_column_requests`).
    pub(crate) asked_beyond_custody: bool,
    /// The columns on the wire, each with the peer asked for it.
    ///
    /// One lookup fans out across the peers that custody its columns, so it
    /// can have several requests open at once, and they ask disjoint sets: a
    /// column is asked again only once the request that asked for it has
    /// reported back. That is what lets a request's leftover be asked at once
    /// without waiting for its siblings, and why their failures cannot
    /// multiply into one fan-out each: a retry asks only what is not on the
    /// wire. A request is "on the wire" until its answer has been through the
    /// checks, so a column being verified is not asked again meanwhile.
    pub(crate) asked: HashMap<u64, PeerId>,
    /// A retry is scheduled. Whatever another request leaves out meanwhile
    /// rides on it rather than spending an attempt of its own.
    pub(crate) retry_due: bool,
    /// When this lookup last put requests on the wire, for
    /// [`STALE_COLUMN_LOOKUP`] to measure against.
    pub(crate) last_asked: Instant,
    /// The block's slot, the other half of the store's column key, read once
    /// when a retry first checks the store.
    pub(crate) slot: Option<u64>,
    /// Since when its columns had been waiting for a peer that keeps them, for
    /// a lookup that such a peer set off ([`ask_new_custodian`]) and the chain
    /// actor has not asked for since. What it ends without waits on from there.
    pub(crate) unasked_since: Option<Instant>,
}

impl PendingColumnRequest {
    pub(crate) fn new(columns: Vec<u64>, lookup: u64) -> Self {
        Self {
            columns,
            lookup,
            attempts: 1,
            failed_peers: HashSet::new(),
            missed: HashSet::new(),
            asked_beyond_custody: false,
            asked: HashMap::new(),
            retry_due: false,
            last_asked: Instant::now(),
            slot: None,
            unasked_since: None,
        }
    }

    /// The columns still missing that no open request asks for.
    pub(crate) fn unasked(&self) -> Vec<u64> {
        self.columns
            .iter()
            .copied()
            .filter(|column| !self.asked.contains_key(column))
            .collect()
    }
}

/// One block's share of a `DataColumnsByRoot` request: the columns one
/// lookup asked one peer for.
///
/// A lookup's bookkeeping lives in `pending_column_requests`, keyed by the
/// root, but one lookup fans out across peers with a subset each, and an
/// answer is judged against its own request's subset (whether its peer left
/// anything out), so the subset travels with the request. So does the
/// lookup's id: a lookup can be replaced while its requests are still open,
/// and their reports must not be taken for the new one's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ColumnAsk {
    pub(crate) block_root: H256,
    pub(crate) columns: Vec<u64>,
    /// The lookup that asked (see [`PendingColumnRequest::lookup`]).
    pub(crate) lookup: u64,
}

pub(crate) enum PendingRequestKind {
    Root(H256),
    Range {
        start_slot: u64,
        end_slot: u64,
        /// The range session that sent it; see [`RangeSyncState::id`].
        /// `None` for a request sent outside any session
        /// ([`request_beacon_blocks_by_range`]), whose answer is forwarded
        /// and nothing more: it completes, fails or paces no session, and
        /// ending a session leaves it out.
        session: Option<u64>,
    },
    /// A `DataColumnsByRoot` request for missing columns of one or more
    /// blocks, one [`ColumnAsk`] per block, each of its own lookup: what one
    /// step asked of one peer travels in one request (see
    /// `req_resp::handlers::ColumnBatch`). Its answer, or its failure, is
    /// settled block by block, as if each ask had been a request of its own.
    Columns(Vec<ColumnAsk>),
    /// A `DataColumnsByRange` sweep for a range sync batch, covering the same
    /// slots the matching `BlocksByRange` asked for.
    ///
    /// Carries no per-root bookkeeping, unlike [`Self::Columns`]: this is not
    /// a lookup for one block's missing columns but a bulk prefetch, so a
    /// short or empty answer is not a failure to retry. The blocks it is
    /// paired with arrive on their own request, and any column still missing
    /// when a block is held still gets the by-root path.
    ColumnRange {
        start_slot: u64,
        end_slot: u64,
        /// The column indices asked for; an answer's other sidecars are
        /// dropped.
        columns: Vec<u64>,
    },
    /// An `ExecutionPayloadEnvelopesByRoot` lookup for this block root's
    /// envelope. Its attempts and failed peers live in
    /// `pending_envelope_requests`, keyed by the same root.
    EnvelopeRoot(H256),
    /// An `ExecutionPayloadEnvelopesByRange` sweep for a range sync batch,
    /// asked for the slots a `BeaconBlocksByRange` answer just delivered.
    ///
    /// Like [`Self::ColumnRange`] it carries no per-root bookkeeping: a short
    /// or empty answer is not a failure to retry. An answer that stops short
    /// of `end_slot` is followed by another of these for the slots after its
    /// last envelope, and the chain actor asks by root for every parent
    /// still missing its envelope after that.
    EnvelopeRange {
        start_slot: u64,
        end_slot: u64,
        /// The range session that asked, whose gate the answer (or its
        /// failure) releases; see [`RangeSyncState::id`]. `None` when no
        /// session waits on the answer: there was none, or it ran out of
        /// range with this request still out
        /// (`release_envelope_requests_of`).
        session: Option<u64>,
        /// Until when a short answer is still followed by a request for the
        /// rest of the span; see `ENVELOPE_FOLLOW_UP_WINDOW`.
        follow_ups_until: Instant,
    },
}

/// Which single-protocol field of [`ReqResp`] an outbound request travels
/// through.
///
/// Splitting one shared `request_response::Behaviour` into one per protocol
/// (see [`ReqResp`]'s doc comment) gives each field its own
/// `OutboundRequestId` sequence, starting at 1: two different protocols can
/// mint the same numeric id for two unrelated requests. The swarm adapter
/// therefore keys libp2p's ids by this too when it pairs them with its own
/// ([`RequestId`]), and [`ReqRespRequestId`] carries it beside the adapter's.
///
/// One variant per field, sharing that field's name so the two stay easy to
/// line up by eye; `swarm_adapter::send_on_swarm` matches exhaustively on this
/// to choose which field actually sends, and [`req_resp::ReqRespEvent::into_tagged`]
/// matches exhaustively on the derived `ReqRespEvent` to tag every event with
/// the variant that produced it. Public because [`request_beacon_block_by_root`] and
/// [`request_beacon_blocks_by_range`] carry a [`ReqRespRequestId`] in their
/// return type and are themselves public, for the reason their own doc
/// comments give.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReqRespProtocol {
    LeanStatus,
    LeanBlocksByRoot,
    LeanBlocksByRange,
    BeaconStatusV1,
    BeaconStatusV2,
    BeaconPing,
    BeaconMetadataV1,
    BeaconMetadataV2,
    BeaconMetadataV3,
    BeaconGoodbye,
    BeaconBlocksByRange,
    BeaconBlocksByRoot,
    DataColumnSidecarsByRange,
    DataColumnSidecarsByRoot,
    ExecutionPayloadEnvelopesByRange,
    ExecutionPayloadEnvelopesByRoot,
}

/// An outbound request's id, with the protocol it was sent on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReqRespRequestId {
    pub protocol: ReqRespProtocol,
    pub id: RequestId,
}

/// The id the swarm adapter gives an outbound request when it takes it.
///
/// Not libp2p's `OutboundRequestId`, which libp2p mints only when the request
/// is handed to it: a request may first wait for a free place under
/// `MAX_CONCURRENT_REQUESTS` (see `req_resp::request_gate`), and its caller
/// needs the id at once. The adapter pairs the two when the request goes out,
/// and reports every end under this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId(pub(crate) u64);

/// How long the store's head has stayed where it is while blocks were being
/// handed over above it, as the once-a-slot refresh timer sees it; see
/// [`P2PServer::expire_range_watermark`].
#[derive(Debug, Default)]
pub(crate) struct HeadWatch {
    /// The head slot last seen, and the wall-clock slot it was first seen at.
    seen: Option<(u64, u64)>,
    /// The wall-clock slot of the first tick, since the head last moved, that
    /// saw blocks being handed over. Later deliveries do not move it: blocks
    /// that a whole window of deliveries has not moved the head with are not
    /// importing, however many more keep coming.
    delivering_since: Option<u64>,
    /// The peers that handed blocks over, each with the last slot of every
    /// batch the head has not reached yet (the most recent
    /// [`Self::MAX_TRACKED_BATCHES`]).
    deliverers: HashMap<PeerId, VecDeque<u64>>,
    /// Watermark drops at the current head, each of which doubles the wait
    /// before the next one.
    drops: u32,
    /// The watermark as the last tick saw it. A watermark that has moved
    /// since means blocks were handed over, by a range session the once-a-slot
    /// tick may never have seen running.
    watermark: u64,
    /// The wall-clock slot of the last [`Self::flat_for`], to tell a tick
    /// from a resume after the process was not running, or from a wall clock
    /// stepped back.
    ticked_at: Option<u64>,
    /// The batch handed over last, when its blocks stopped short of the end
    /// it was asked for; see [`Self::note_delivery`].
    short_tail: Option<ShortTail>,
}

/// A batch whose last block handed over sits below the end it was asked for:
/// either the chain has no block in the slots between (missed slots), or its
/// sender withheld them. The next batch's first block tells which.
#[derive(Debug, Clone, Copy)]
struct ShortTail {
    peer: PeerId,
    /// The last slot the batch was asked for, which its sender answers for.
    end: u64,
    /// The last block it handed over.
    last: BatchBlock,
}

/// A block at one edge of a range batch, as [`HeadWatch::note_delivery`]
/// links batches by.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BatchBlock {
    pub(crate) slot: u64,
    /// Its own root for the batch's last block; its parent's for the first.
    pub(crate) root: H256,
}

impl HeadWatch {
    /// Most doublings of the wait: 16 windows, about 17 minutes on lean and
    /// under two hours on beacon.
    const MAX_BACKOFF: u32 = 4;

    /// Batches kept per deliverer; older ones are forgotten.
    const MAX_TRACKED_BATCHES: usize = 16;

    /// Most wall-clock slots one tick counts. The timer ticks once a slot, so
    /// a longer gap is time the process was not running (a `docker pause`, a
    /// host suspend): the chain actor imported nothing then either, and a
    /// resume must not find the head flat for longer than it was watched.
    const MAX_TICK_STEP: u64 = 2;

    /// Note the head at `wall_slot`, and whether blocks are being handed over,
    /// returning how many slots it has stayed at `head_slot` since the first
    /// delivery after it last moved (since it moved, with none). Zero
    /// whenever it has just moved, in either direction. A gap since the last
    /// call counts as [`Self::MAX_TICK_STEP`] slots at most, and a wall clock
    /// stepped back since counts nothing.
    pub(crate) fn flat_for(&mut self, head_slot: u64, wall_slot: u64, delivering: bool) -> u64 {
        // Slots not watched are not counted: the starts move forward by them.
        // A wall clock stepped back (one that ran ahead, corrected) moves them
        // back by the step, or the count would stop until the clock passed
        // them again.
        if let Some(ticked_at) = self.ticked_at.replace(wall_slot) {
            let unwatched = wall_slot
                .saturating_sub(ticked_at)
                .saturating_sub(Self::MAX_TICK_STEP);
            let stepped_back = ticked_at.saturating_sub(wall_slot);
            for since in self
                .seen
                .as_mut()
                .map(|(_, since)| since)
                .into_iter()
                .chain(self.delivering_since.as_mut())
            {
                *since = since.saturating_add(unwatched).saturating_sub(stepped_back);
            }
        }
        if self.seen.is_none_or(|(slot, _)| slot != head_slot) {
            self.seen = Some((head_slot, wall_slot));
            self.delivering_since = None;
            // A peer whose blocks the head has not reached yet is still
            // answerable for them: a valid prefix that moved the head must
            // not clear the invalid rest.
            self.deliverers.retain(|_, ends| {
                ends.retain(|end| *end > head_slot);
                !ends.is_empty()
            });
            self.drops = 0;
        }
        if delivering {
            self.delivering_since.get_or_insert(wall_slot);
        }
        let since = self
            .delivering_since
            .or(self.seen.map(|(_, since)| since))
            .unwrap_or(wall_slot);
        wall_slot.saturating_sub(since)
    }

    /// Forget every delivery, held against nobody: what was handed over is
    /// off the chain the head now follows.
    pub(crate) fn forget_deliveries(&mut self) {
        self.deliverers.clear();
        self.delivering_since = None;
        self.short_tail = None;
    }

    /// Forget when deliveries started, nothing being above the head.
    pub(crate) fn clear_delivery(&mut self) {
        self.delivering_since = None;
    }

    /// The head slot last seen.
    pub(crate) fn last_head(&self) -> Option<u64> {
        self.seen.map(|(head_slot, _)| head_slot)
    }

    /// The deliverers the head at `head_slot` has reached a batch of: they
    /// served what they claimed, whatever else of theirs is still queued.
    /// Batches reached are forgotten.
    pub(crate) fn reached(&mut self, head_slot: u64) -> Vec<PeerId> {
        let mut reached = Vec::new();
        self.deliverers.retain(|peer, ends| {
            let before = ends.len();
            ends.retain(|end| *end > head_slot);
            if ends.len() != before {
                reached.push(*peer);
            }
            !ends.is_empty()
        });
        reached
    }

    /// Note that `peer` handed over a batch it was asked for through slot
    /// `end`. Over the cap, a batch end is forgotten, never the lowest (which
    /// a drop blames by) or the highest (which a suspicion runs through).
    ///
    /// A batch is held to the end it was asked for, not to its last block:
    /// one cut short of a real gap is what the batches above it fail to
    /// connect through. But a batch whose tail is empty on the chain (missed
    /// slots) would then wait for the head to pass blocks that do not exist,
    /// and take the blame for the next batch if that one never imports. The
    /// next batch tells the two apart: when its first block sits past the
    /// short batch's end and names the short batch's last block as its parent,
    /// the slots between are empty on that chain, and the short batch is held
    /// only to its last block.
    ///
    /// The link is the upper batch's sender's word: it chooses the parent its
    /// first block names. A match only ever credits the peer below, so a liar
    /// gains nothing by faking one. A mismatch leaves the peer below held to
    /// its requested end, so a liar above an honest short batch can still push
    /// a drop's blame down onto it by naming a parent it never delivered.
    /// Holding both senders on a mismatch would close that, but blames an
    /// honest upper peer whenever the batch below is the bad one, which is
    /// the case the lowest-batch rule exists for.
    ///
    /// `first` is the batch's lowest block, with its parent's root;
    /// `short_tail` its highest block handed over, with its own root, when
    /// that sits below `end` (`None` otherwise).
    pub(crate) fn note_delivery(
        &mut self,
        peer: PeerId,
        end: u64,
        first: BatchBlock,
        short_tail: Option<BatchBlock>,
    ) {
        if let Some(below) = self.short_tail.take()
            && first.slot > below.end
            && first.root == below.last.root
            && let Some(ends) = self.deliverers.get_mut(&below.peer)
            && let Some(held_to) = ends.iter_mut().find(|held_to| **held_to == below.end)
        {
            *held_to = below.last.slot;
        }
        self.short_tail = short_tail
            .filter(|last| last.slot < end)
            .map(|last| ShortTail { peer, end, last });
        let ends = self.deliverers.entry(peer).or_default();
        ends.push_back(end);
        if ends.len() > Self::MAX_TRACKED_BATCHES {
            // One copy of the lowest and one of the highest stay, whatever
            // order the ends came in: the one at index 1 may be the only copy
            // of either.
            let lowest = ends.iter().copied().min();
            let highest = ends.iter().copied().max();
            let kept_lowest = ends.iter().position(|end| Some(*end) == lowest);
            let kept_highest = ends.iter().rposition(|end| Some(*end) == highest);
            let forgettable = (0..ends.len())
                .find(|index| Some(*index) != kept_lowest && Some(*index) != kept_highest);
            // Over the cap there are more than two ends, so one is found.
            ends.remove(forgettable.unwrap_or(1));
        }
    }

    /// [`Self::note_delivery`] for a batch whose last block sits at its end,
    /// linking to no batch below it.
    #[cfg(test)]
    pub(crate) fn note_whole_batch(&mut self, peer: PeerId, end: u64) {
        let first = BatchBlock {
            slot: end,
            root: H256::ZERO,
        };
        self.note_delivery(peer, end, first, None);
    }

    /// How long the head must stay flat before the next drop: `window`,
    /// doubled for every drop already made at this head.
    pub(crate) fn patience(&self, window: u64) -> u64 {
        window.saturating_mul(1 << self.drops.min(Self::MAX_BACKOFF))
    }

    /// Note `watermark`, returning whether it has moved since the last call.
    pub(crate) fn watermark_moved(&mut self, watermark: u64) -> bool {
        std::mem::replace(&mut self.watermark, watermark) != watermark
    }

    /// Note a drop of the watermark to `head_slot` at `wall_slot`, starting
    /// the count over, and return the peers to blame, each with the highest
    /// slot it handed over: those that handed over the lowest batch the head
    /// never reached. Batches above it could not connect without it, so
    /// their senders are forgotten, held against no one.
    pub(crate) fn note_drop(&mut self, head_slot: u64, wall_slot: u64) -> Vec<(PeerId, u64)> {
        self.seen = Some((head_slot, wall_slot));
        self.delivering_since = None;
        self.short_tail = None;
        self.watermark = head_slot;
        self.drops = self.drops.saturating_add(1);
        let lowest = self.deliverers.values().flatten().copied().min();
        self.deliverers
            .drain()
            .filter(|(_, ends)| ends.iter().copied().min() == lowest)
            .filter_map(|(peer, ends)| Some((peer, ends.into_iter().max()?)))
            .collect()
    }
}

/// What a cached beacon `Status` was built from (see
/// [`P2PServer::beacon_status_v2`]), all of it read without the head block.
/// Nothing else in a `Status` can change under it: the fork digest is
/// compared off the `Status` itself, and `earliest_available_slot` is the
/// store's anchor, fixed for its life (a backfill that moved it would need
/// it here).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatusKey {
    wall_slot: u64,
    head: Option<H256>,
    finalized: Option<ethlambda_types::checkpoint::Checkpoint>,
}

/// The next [`RangeSyncState::id`].
static NEXT_RANGE_SESSION: AtomicU64 = AtomicU64::new(0);

pub(crate) struct RangeSyncState {
    /// This session's identity, carried by what is scheduled for it, so that
    /// something outliving the session is not taken for a later one's.
    pub(crate) id: u64,
    /// Remaining slots to request, with an exclusive end.
    pub(crate) current_range: Range<u64>,
    /// Latest advertised head slot for each peer.
    pub(crate) peer_set: HashMap<PeerId, u64>,
    /// The last slot each peer has answered empty through, from
    /// `current_range.start` on, below the head it claims.
    ///
    /// An honest chain can skip every slot of a batch, and a peer claiming a
    /// head it does not serve answers the same way, so an empty answer is its
    /// sender's word and nobody else's: it moves that peer's own next request
    /// past the slots (see [`Self::next_batch`]) and never `current_range`,
    /// which only delivered blocks move. The word is settled by the next
    /// batch delivered ([`Self::settle_empty_answers`]), or against the peer
    /// once it has stood for a stall window ([`Self::overdue_empty_answers`])
    /// or when the peer leaves before that.
    empty_through: HashMap<PeerId, EmptyAnswers>,
    pub(crate) in_flight: bool,
    /// The peer asked for the batch in flight, and the batch's last slot.
    asked: Option<(PeerId, u64)>,
    /// Whom the session is waiting on, and since when: the peer asked for the
    /// batch in flight, or `None` while the next batch is held back for
    /// import. The wait is held against no other peer's empty answers; see
    /// [`EmptyAnswers::excused`].
    waiting_on: Option<(Option<PeerId>, Instant)>,
    /// Set while the envelopes of the batch just delivered are being fetched
    /// and checked, which only gloas spans have.
    ///
    /// The chain actor holds an envelope whose block has not imported only
    /// briefly and in small numbers, and imports a batch in order, so the next
    /// batch's blocks must not reach it before this batch's envelopes have.
    /// Holding the next request back on the answer is what guarantees that.
    pub(crate) envelopes_pending: bool,
    /// When the next batch was first held back for custody, while it still is.
    /// Beacon-only; see [`RANGE_BATCH_CUSTODY_WAIT`].
    pub(crate) custody_wait_since: Option<Instant>,
    /// When the next batch, held back for import, is next looked at. Beacon
    /// only; see [`MAX_RANGE_BATCHES_AWAITING_IMPORT`].
    import_poll_at: Option<Instant>,
}

/// A peer's empty range answers that nothing has settled yet; see
/// [`RangeSyncState::empty_through`].
#[derive(Debug, Clone, Copy)]
struct EmptyAnswers {
    /// The last slot answered empty.
    through: u64,
    /// The wall-clock slot of the first of them.
    since: u64,
    /// How long since then the session waited on another peer's answer, or on
    /// this node's own import. Peers are asked for a gap in turn, so without
    /// this a slow one would run out the window of every other.
    excused: Duration,
}

/// A peer's empty range answers that a block another peer delivered from the
/// same slots contradicts, until that block is seen imported.
///
/// Handed over, a block is only its sender's word: its signature is checked at
/// import. Taken for proof before that, one forged block in a run of missed
/// slots would fail every honest peer that reported the run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Contradiction {
    pub(crate) peer: PeerId,
    /// The last slot the peer answered empty.
    pub(crate) through: u64,
    /// The batch's first block, the one block of it certain to lie in the
    /// slots of every peer it contradicts.
    pub(crate) block: H256,
}

/// Most [`Contradiction`]s kept at once; past it the oldest are forgotten,
/// held against nobody.
const MAX_CONTRADICTIONS: usize = 1_024;

/// Where a beacon range batch held back for custody stands, as
/// [`RangeSyncState::wait_for_custody`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CustodyWait {
    /// The batch has only now started waiting, so its deadline still needs
    /// scheduling.
    Started,
    /// Still inside [`RANGE_BATCH_CUSTODY_WAIT`].
    Waiting,
    /// The deadline has passed: the batch goes with whatever custody is known.
    Expired,
}

impl RangeSyncState {
    pub(crate) fn new(current_range: Range<u64>, peer: PeerId, peer_head: u64) -> Self {
        Self {
            id: NEXT_RANGE_SESSION.fetch_add(1, Ordering::Relaxed),
            current_range,
            peer_set: HashMap::from([(peer, peer_head)]),
            empty_through: HashMap::new(),
            in_flight: false,
            asked: None,
            waiting_on: None,
            envelopes_pending: false,
            custody_wait_since: None,
            import_poll_at: None,
        }
    }

    /// Hold the next batch back for import. Returns whether the caller has to
    /// schedule the next look: not while one is still due, so the other calls
    /// that find the batch held do not each start a timer.
    pub(crate) fn wait_for_import(&mut self, now: Instant) -> bool {
        if self.import_poll_at.is_some_and(|at| now < at) {
            return false;
        }
        self.import_poll_at = Some(now + RANGE_BATCH_IMPORT_POLL);
        self.wait_on(None, now);
        true
    }

    pub(crate) fn end_import_wait(&mut self, now: Instant) {
        if self.import_poll_at.take().is_some() {
            self.end_wait(now);
        }
    }

    /// Note that `peer` was asked at `now` for the session's next batch, whose
    /// last slot is `through`.
    pub(crate) fn batch_sent(&mut self, peer: PeerId, through: u64, now: Instant) {
        self.in_flight = true;
        self.asked = Some((peer, through));
        self.wait_on(Some(peer), now);
    }

    /// Wait on `whom` from `now`: a peer's answer, or `None`, this node's own
    /// import, which runs out: no more blocks are handed over while empty
    /// answers stand. A custody wait is not noted here. Every batch can have
    /// one, so excusing them would let a lone peer answer empty for hours.
    fn wait_on(&mut self, whom: Option<PeerId>, now: Instant) {
        self.end_wait(now);
        self.waiting_on = Some((whom, now));
    }

    /// End the wait running at `now`, excusing every peer but the one waited
    /// on.
    fn end_wait(&mut self, now: Instant) {
        let Some((whom, since)) = self.waiting_on.take() else {
            return;
        };
        let waited = now.saturating_duration_since(since);
        for (peer, empty) in &mut self.empty_through {
            if Some(*peer) != whom {
                empty.excused = empty.excused.saturating_add(waited);
            }
        }
    }

    /// Note that the batch in flight is over: answered, failed or dropped.
    pub(crate) fn end_batch(&mut self) {
        self.in_flight = false;
        self.asked = None;
        self.end_wait(Instant::now());
    }

    /// The last slot of the batch in flight, if `peer` is in the session and
    /// was asked for it. A peer that left owes it no longer: that was settled
    /// when it left.
    pub(crate) fn batch_owed_by(&self, peer: &PeerId) -> Option<u64> {
        self.asked
            .filter(|(asked, _)| asked == peer && self.peer_set.contains_key(peer))
            .map(|(_, through)| through)
    }

    /// Whether the next batch is currently held back, for custody or import.
    pub(crate) fn is_held_back(&self) -> bool {
        self.is_waiting_for_custody() || self.import_poll_at.is_some()
    }

    /// Hold the next batch back for custody, starting its wait on the first
    /// call, and say whether it may keep waiting at `now`.
    ///
    /// The wait belongs to the batch rather than the session: sending clears
    /// it (see [`Self::end_custody_wait`]), so a batch that finds custody
    /// uncovered later on, after a custodian disconnected, gets a wait of its
    /// own rather than inheriting an expired one.
    pub(crate) fn wait_for_custody(&mut self, now: Instant) -> CustodyWait {
        match self.custody_wait_since {
            None => {
                self.custody_wait_since = Some(now);
                CustodyWait::Started
            }
            Some(since) if now.duration_since(since) < RANGE_BATCH_CUSTODY_WAIT => {
                CustodyWait::Waiting
            }
            Some(_) => CustodyWait::Expired,
        }
    }

    /// End the custody wait of the batch being sent, returning how long it
    /// waited, or `None` if it never did.
    pub(crate) fn end_custody_wait(&mut self, now: Instant) -> Option<Duration> {
        self.custody_wait_since
            .take()
            .map(|since| now.duration_since(since))
    }

    /// Whether the next batch is currently held back for custody.
    pub(crate) fn is_waiting_for_custody(&self) -> bool {
        self.custody_wait_since.is_some()
    }

    pub(crate) fn merge_peer(&mut self, peer: PeerId, peer_head: u64, end_exclusive: u64) {
        self.peer_set.insert(peer, peer_head);
        self.current_range.end = self.current_range.end.max(end_exclusive);
        self.drop_stale_peers();
    }

    /// The next batch, and the peer to ask: of those that have answered empty
    /// through the fewest slots, the one with the highest head.
    ///
    /// Fewest first, so that a peer answering empty takes one batch before
    /// every other peer has had its turn at the same slots, not every batch
    /// up to the head it claims.
    ///
    /// Among peers at the same slot, those `contradictions` names go last:
    /// either they or the block's sender lied, and which is not known before
    /// the block imports. Last, not left out, or one forged block would keep
    /// every honest peer that answered a gap from being asked again.
    pub(crate) fn next_batch(
        &self,
        contradictions: &[Contradiction],
    ) -> Option<(PeerId, Range<u64>)> {
        if self.in_flight || self.envelopes_pending || self.current_range.is_empty() {
            return None;
        }

        let (peer, start, peer_head) = self
            .peer_set
            .iter()
            .map(|(peer, head)| (*peer, self.next_slot_for(peer), *head))
            .filter(|(_, start, head)| head >= start)
            .min_by_key(|(peer, start, head)| {
                let contradicted = contradictions.iter().any(|c| c.peer == *peer);
                (*start, contradicted, std::cmp::Reverse(*head))
            })?;
        let batch_end = start
            .saturating_add(MAX_REQUEST_BLOCKS)
            .min(self.current_range.end)
            .min(peer_head.saturating_add(1));

        (batch_end > start).then_some((peer, start..batch_end))
    }

    /// The first slot `peer` has not answered for.
    fn next_slot_for(&self, peer: &PeerId) -> u64 {
        self.empty_through(peer)
            .map_or(self.current_range.start, |through| {
                through.saturating_add(1)
            })
    }

    /// The last slot `peer` has answered empty through, if its word for it is
    /// not settled yet.
    pub(crate) fn empty_through(&self, peer: &PeerId) -> Option<u64> {
        self.empty_through.get(peer).map(|empty| empty.through)
    }

    /// The peers whose empty answers nothing has settled yet.
    pub(crate) fn unsettled_peers(&self) -> Vec<PeerId> {
        self.empty_through.keys().copied().collect()
    }

    /// Whether some peer has answered empty through `slot`, so that the batch
    /// ending there has been asked for before.
    pub(crate) fn answered_empty_through(&self, slot: u64) -> bool {
        self.empty_through
            .values()
            .any(|empty| empty.through >= slot)
    }

    /// Take `peer`'s word that its chain has no block from its last answer
    /// through `end_slot`, given at `wall_slot`. Returns whether it can be: a peer whose claimed
    /// head is in those slots contradicts itself, there being a block at its
    /// head.
    pub(crate) fn note_empty_answer(
        &mut self,
        peer: &PeerId,
        end_slot: u64,
        wall_slot: u64,
    ) -> bool {
        let Some(&head) = self.peer_set.get(peer).filter(|head| **head > end_slot) else {
            return false;
        };
        self.end_batch();
        self.empty_through
            .entry(*peer)
            .and_modify(|empty| empty.through = end_slot)
            .or_insert(EmptyAnswers {
                through: end_slot,
                since: wall_slot,
                excused: Duration::ZERO,
            });
        // The range is capped at `MAX_SYNC_RANGE` from where it began, and a
        // gap may be longer: keep a batch above it to ask for.
        let next = end_slot.saturating_add(1);
        let end = head
            .saturating_add(1)
            .min(next.saturating_add(MAX_SYNC_RANGE));
        self.current_range.end = self.current_range.end.max(end);
        true
    }

    /// Settle every empty answer by the batch just delivered, whose first
    /// block is at `first_slot`: from the session's cursor, or from past the
    /// slots its own sender answered empty. Returns the peers it contradicts,
    /// which answered `first_slot` empty, each with the last slot it did so
    /// through; the others' answers cover slots the batch shows empty too.
    /// The block is not verified yet, so contradicted is not failed: see
    /// [`Contradiction`].
    pub(crate) fn settle_empty_answers(&mut self, first_slot: u64) -> Vec<(PeerId, u64)> {
        self.empty_through
            .drain()
            .map(|(peer, empty)| (peer, empty.through))
            .filter(|(_, through)| *through >= first_slot)
            .collect()
    }

    /// The peers whose empty answers nothing has settled for `window` slots at
    /// `wall_slot`, which is `now`, less the time they are excused
    /// ([`EmptyAnswers::excused`]), rounded up to a slot of `slot_ms`.
    ///
    /// A peer's own answers and the time nobody is asked anything are never
    /// excused, so a peer that answers slowly runs out its own window, and all
    /// of them together keep a session going for a window each, not for good.
    pub(crate) fn overdue_empty_answers(
        &self,
        wall_slot: u64,
        window: u64,
        now: Instant,
        slot_ms: u64,
    ) -> Vec<PeerId> {
        let overdue = |peer: &PeerId, empty: &EmptyAnswers| {
            let running = self
                .waiting_on
                .filter(|(whom, _)| *whom != Some(*peer))
                .map_or(Duration::ZERO, |(_, since)| {
                    now.saturating_duration_since(since)
                });
            let excused_ms = empty.excused.saturating_add(running).as_millis();
            let excused = excused_ms.div_ceil(u128::from(slot_ms.max(1)));
            empty
                .since
                .saturating_add(window)
                .saturating_add(u64::try_from(excused).unwrap_or(u64::MAX))
                < wall_slot
        };
        self.empty_through
            .iter()
            .filter(|(peer, empty)| overdue(peer, empty))
            .map(|(peer, _)| *peer)
            .collect()
    }

    pub(crate) fn remove_peer(&mut self, peer: &PeerId) {
        self.peer_set.remove(peer);
        self.empty_through.remove(peer);
    }

    pub(crate) fn complete_batch(&mut self, end_slot: u64) {
        self.end_batch();
        self.current_range.start = self.current_range.start.max(end_slot.saturating_add(1));
        self.drop_stale_peers();
    }

    pub(crate) fn fail_peer(&mut self, peer: &PeerId) {
        self.end_batch();
        self.remove_peer(peer);
        self.drop_stale_peers();
    }

    fn drop_stale_peers(&mut self) {
        let start_slot = self.current_range.start;
        self.peer_set.retain(|_, head| *head >= start_slot);
        self.empty_through
            .retain(|peer, _| self.peer_set.contains_key(peer));
    }
}

// --- Swarm construction ---

/// [libp2p Behaviour](libp2p::swarm::NetworkBehaviour) combining identify,
/// Gossipsub and the request/response protocols.
///
/// `identify` is registered purely for interop: go-libp2p (gean) gates gossipsub
/// GRAFT on the identify exchange completing, so a peer that doesn't respond to
/// `/ipfs/id/1.0.0` is silently excluded from the mesh. Events from this
/// behaviour are intentionally not handled: the registration alone is enough
/// to satisfy probing peers. ream and zeam follow the same pattern.
///
/// Not handling its events is *not* the same as it having no effect, which is
/// why it is built with the address cache off. See [`build_swarm`].
///
/// The request/response side is a nested [`ReqResp`]: one
/// `request_response::Behaviour` per protocol id rather than one shared
/// behaviour registering every id. Its doc comment has why, and
/// [`ReqRespProtocol`] names its fields for anything that has to pick one
/// at runtime.
#[derive(NetworkBehaviour)]
pub(crate) struct Behaviour {
    /// Refuses connections past the configured ceiling. A deny from any member
    /// behaviour denies the connection, so registering this is the whole
    /// mechanism; see [`beacon::swarm::connection_limits`] and
    /// [`admission_limits::lean_connection_limits`] for each chain's numbers.
    ///
    /// First, and it has to stay first. The derive asks each field for a
    /// handler in declaration order and stops at the first refusal, and a
    /// refused connection never produces a `ConnectionClosed`. Every
    /// `request_response::Behaviour` in [`ReqResp`] records a connection the
    /// moment it is asked, so behind this field a refusal left them holding a
    /// connection the swarm never had (libp2p/rust-libp2p#4773, #4870).
    connection_limits: libp2p::connection_limits::Behaviour,
    /// Refuses a dial past its class's share of the pending budget, and a
    /// connection past what one network prefix may hold. Second, for the
    /// reason above: everything below records the connections it is asked
    /// about.
    admission: AdmissionLimits,
    identify: libp2p::identify::Behaviour,
    gossipsub: Gossipsub,
    req_resp: ReqResp,
}

/// Gossipsub with this node's subscription filter in place of the default.
///
/// libp2p-gossipsub 0.50 made `MaxCountSubscriptionFilter` the default, with
/// upstream limits of 100 topics per peer and per RPC, and a peer over either
/// limit has its whole subscription RPC ignored. A mainnet beacon peer
/// custodying every column subscribes to all `DATA_COLUMN_SIDECAR_SUBNET_COUNT`
/// column subnets alone, and every peer doubles its topic set around a
/// fork-digest rollover, so that default would leave such peers out of every
/// mesh.
///
/// Accepting everything instead, as this node did before, let one connected
/// peer grow its stored topic set without limit. [`subscription_filter`] is
/// the middle: an allowlist of the topics this node could subscribe or publish
/// to, which bounds what one peer holds, with no count limit of its own.
pub(crate) type Gossipsub = libp2p::gossipsub::Behaviour<
    libp2p::gossipsub::IdentityTransform,
    subscription_filter::Allowlist,
>;

/// Configuration for building the libp2p swarm.
///
/// These are the parameters both networks take; [`WireConfig`] carries what only
/// one of them does. One config and one [`build_swarm`] rather than a pair per
/// network, because the transport, the two listeners and the merged bootnode
/// list are identical and were duplicated line for line while there were two
/// builders.
pub struct SwarmConfig {
    pub node_key: Vec<u8>,
    pub bootnodes: Vec<Bootnode>,
    pub listening_socket: SocketAddr,
    /// How many peers this node is asking for, from
    /// `--discovery.target-peers`. The same number
    /// [`DiscoverySpawnConfig::target_peers`] carries to the dial loop, because
    /// the connection limits are derived from it: what this node refuses and
    /// what it goes looking for have to be two readings of one number, or a
    /// reservation the swarm does not keep is one the dial loop chases forever.
    /// Lean holds no more than `admission_limits::LEAN_MAX_CONNECTIONS`
    /// whatever it says.
    pub target_peers: usize,
    /// Which network's wire to build. Decides the gossip topics, the req/resp
    /// protocol set, the gossipsub `seen_ttl`, the identify protocol version,
    /// the connection limits and whether peers are scored, and so decides the
    /// [`Wire`] the built swarm carries.
    pub wire: WireConfig,
    /// The identify `agentVersion`, which crawlers read to name a peer's
    /// client. Left unset, rust-libp2p reports its own crate version instead.
    pub agent_version: &'static str,
}

/// The half of [`SwarmConfig`] the two networks disagree about.
pub enum WireConfig {
    Lean(LeanWireConfig),
    /// Boxed for the reason [`Wire::Beacon`] is: it carries a whole `Config`,
    /// and every lean node would otherwise pay for it in each config it moves.
    Beacon(Box<beacon::swarm::BeaconWireConfig>),
}

/// The lean network's swarm parameters.
///
/// INVARIANT: `subscription_subnets` is the fixed set of attestation subnets
/// this node subscribes to. It is computed once by the caller via
/// [`attestation_subscription_subnets`] and shared with the blockchain actor,
/// so both agree on exactly which subnets feed this node's gossip groups. The
/// set is consumed during [`build_swarm`] and NOT stored on [`P2PServer`]:
/// runtime toggles of the aggregator role via the admin API (see
/// [`ethlambda_types::aggregator::AggregatorController`]) intentionally do not
/// resubscribe gossip subnets; this is the leanSpec PR #636 "hot-standby model"
/// scope limitation. A node that may aggregate at runtime must include those
/// subnets here at startup.
pub struct LeanWireConfig {
    pub validator_ids: Vec<u64>,
    pub attestation_committee_count: u64,
    /// Attestation subnets to subscribe to, precomputed via
    /// [`attestation_subscription_subnets`].
    pub subscription_subnets: HashSet<u64>,
    /// Slot duration from the network's config file. Gossipsub's duplicate
    /// cache is specified in slots, so it has to follow the network's cadence.
    pub milliseconds_per_slot: u64,
}

/// Width of gossipsub's duplicate cache, in slots: leanSpec sets
/// `seen_ttl = SECONDS_PER_SLOT * JUSTIFICATION_LOOKBACK_SLOTS * 2`.
const DUPLICATE_CACHE_SLOTS: u64 = 3 * 2;

/// The attestation subnets a node subscribes to: every validator subscribes
/// to its own committee subnet (`validator_id % attestation_committee_count`)
/// for mesh health, and an aggregator additionally subscribes to any explicit
/// `aggregate_subnet_ids`, falling back to subnet 0 when it would otherwise
/// subscribe to none.
pub fn attestation_subscription_subnets(
    validator_ids: &[u64],
    attestation_committee_count: u64,
    is_aggregator: bool,
    aggregate_subnet_ids: Option<&[u64]>,
) -> HashSet<u64> {
    let mut subnets: HashSet<u64> = validator_ids
        .iter()
        .map(|vid| vid % attestation_committee_count)
        .collect();
    if is_aggregator {
        if let Some(ids) = aggregate_subnet_ids {
            subnets.extend(ids.iter().copied());
        }
        // Fall back to subnet 0 only when the aggregator has no validators and
        // no explicit subnets; otherwise leave the set as configured.
        if subnets.is_empty() {
            subnets.insert(0);
        }
    }
    subnets
}

/// Which network's wire this node speaks.
///
/// One `P2PServer` serves both, dispatching on this once at the top of each
/// handler, exactly as `BlockChainServer` dispatches on the state variant.
/// Nothing is shared below the match: the topic names, the req/resp protocol
/// ids, the handshake and the decode are all different, and the parts that
/// genuinely coincide (the discv5 stack, the `ssz_snappy` framing,
/// `compute_message_id`) sit one layer down and are the beacon spec's anyway.
pub enum Wire {
    Lean(LeanWire),
    /// Boxed because a `BeaconWire` carries a whole `Config` and so is four
    /// times the size of a `LeanWire`; unboxed, every lean node would pay for
    /// it in each `Wire` it moves.
    Beacon(Box<beacon::BeaconWire>),
}

/// The lean network's gossip topics.
pub struct LeanWire {
    pub(crate) attestation_topics: HashMap<u64, libp2p::gossipsub::IdentTopic>,
    pub(crate) attestation_committee_count: u64,
    pub(crate) block_topic: libp2p::gossipsub::IdentTopic,
    pub(crate) aggregation_topic: libp2p::gossipsub::IdentTopic,
}

impl Wire {
    pub(crate) fn lean(&self) -> Option<&LeanWire> {
        match self {
            Wire::Lean(lean) => Some(lean),
            Wire::Beacon(_) => None,
        }
    }

    pub(crate) fn beacon(&self) -> Option<&beacon::BeaconWire> {
        match self {
            Wire::Beacon(beacon) => Some(beacon),
            Wire::Lean(_) => None,
        }
    }

    /// Which chain's handler a shared request belongs to.
    ///
    /// The two block requests are one `Request` variant for both wires, so the
    /// dispatch reads this instead of a tag on the message. A node speaks one
    /// wire for its whole life, so this is the same answer every time and is
    /// already recorded here; carrying it on the message would be a second copy
    /// of it.
    pub(crate) fn is_beacon(&self) -> bool {
        matches!(self, Wire::Beacon(_))
    }
}

/// Result of building the swarm — contains all pieces needed to start the P2P actor.
pub struct BuiltSwarm {
    /// This node's libp2p peer ID, derived from the node key. Exposed so the
    /// caller can report it (e.g. via the RPC `/lean/v0/node/identity` endpoint).
    pub local_peer_id: PeerId,
    pub(crate) swarm: libp2p::Swarm<Behaviour>,
    pub(crate) wire: Wire,
    /// Every dial target per bootnode; see [`dial_addrs`]. Empty entries are never
    /// inserted; see [`bootnode_dial_addrs`].
    pub(crate) bootnode_addrs: HashMap<PeerId, Vec<Multiaddr>>,
    /// What each bootnode's record said about its fork; see [`Bootnode::fork`].
    pub(crate) bootnode_forks: HashMap<PeerId, (EnrForkId, Option<ForkDigest>)>,
    /// A handle on the list the swarm's gossipsub filters subscriptions by,
    /// which the fork rollover adds a digest to before joining one that is
    /// not on it.
    pub(crate) subscription_allowlist: subscription_filter::Allowlist,
    /// The peer count the swarm's connection limits were derived from.
    pub(crate) target_peers: usize,
}

/// Why [`build_swarm`] could not produce a usable swarm.
///
/// Both listeners are fatal rather than best-effort. Carrying on after a failed
/// TCP bind would leave the node advertising a `tcp` entry nothing answers,
/// which is the failure this transport exists to remove, inverted. The
/// configuration cases are caught before anything binds (`validate_ports` in
/// the CLI), so reaching this means the port is genuinely taken.
#[derive(Debug, thiserror::Error)]
pub enum SwarmBuildError {
    #[error("failed to bind the gossipsub {transport} listener on {addr}: {source}")]
    Listen {
        transport: &'static str,
        addr: Multiaddr,
        #[source]
        source: libp2p::TransportError<std::io::Error>,
    },
    #[error("failed to subscribe to a gossipsub topic: {0}")]
    Subscription(#[from] libp2p::gossipsub::SubscriptionError),
}

/// Why [`P2P::spawn`] could not start the P2P layer. Every variant is fatal
/// at startup.
#[derive(Debug, thiserror::Error)]
pub enum SpawnError {
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    /// The beacon `MetaData` sequence number recorded in the data directory
    /// could not be read or does not decode, or this start's own number could
    /// not be recorded. Starting anyway could serve a number below one peers
    /// hold, which Prysm counts against the node, so the start is refused and
    /// the row left as it was. See
    /// [`beacon::BeaconWire::resume_metadata_seq_number`].
    #[error(
        "could not resume the MetaData sequence number from the data directory's \
         p2p_metadata_seq_number row (left as it was; a corrupt row means the data directory \
         is damaged): {0}"
    )]
    MetadataSeqNumber(#[source] ethlambda_storage::Error),
}

/// Gossipsub's target mesh size, the spec's `D`. Named because beacon peer
/// scoring sizes its first-delivery caps by it; see
/// [`beacon::scoring::ScoreSettings`].
pub(crate) const MESH_N: usize = 8;

/// How long gossipsub backs off from a peer after either side pruned the
/// other, and, the case this value is chosen for, after a mesh peer
/// unsubscribes from a topic.
///
/// Gossipsub v1.1's default *unsubscribe* backoff (10 s), not its prune
/// backoff (60 s). libp2p-gossipsub 0.50 backs off from a mesh peer that sends
/// UNSUBSCRIBE for this value, before it reads the PRUNE that follows, and a
/// backoff once set is never shortened. A peer on the gossipsub defaults
/// (Lodestar, Prysm, Teku, Nimbus) leaves a topic with a 10 s backoff in that
/// PRUNE and grafts again once it is over. At 60 s here every such graft was
/// refused and charged a behaviour penalty, one per topic, and that penalty is
/// quadratic past its threshold: a peer rejoining about 40 topics at once went
/// past the graylist on it alone and was disconnected.
///
/// It is also the backoff this node's PRUNE carries when it prunes a peer for
/// any reason other than leaving the topic, so such a peer may graft again
/// after 10 s rather than 60 s. And being no longer than gossipsub's
/// `graft_flood_threshold` (10 s), it makes every graft refused for a backoff
/// draw gossipsub's extra flood penalty, not only one inside the first 10 s.
const PRUNE_BACKOFF: Duration = Duration::from_secs(10);

/// How long this node waits, after leaving a topic, before grafting into it
/// again, and the backoff its PRUNE carries to the mesh it leaves.
///
/// Longer than [`PRUNE_BACKOFF`] on purpose. A rust-libp2p peer on the default
/// prune backoff (lighthouse, an ethlambda from before the split) that sees a
/// mesh peer unsubscribe backs off from it for 60 s, which the leaver's PRUNE
/// cannot shorten. Rejoining a topic inside that window sends grafts every
/// such peer rejects and penalizes, so the mesh stays empty either way and the
/// node pays a behaviour penalty for it. Leaving an aggregator subnet at the
/// end of a duty and rejoining it for one two epochs later does exactly that.
///
/// Gossipsub sizes its backoff bookkeeping by [`PRUNE_BACKOFF`] and rechecks a
/// longer backoff once per turn of it, every 17 heartbeats, so the rejoin may
/// wait up to about 12 s past this. Waiting longer is the safe side.
const UNSUBSCRIBE_BACKOFF: Duration = Duration::from_secs(60);

/// How long a message this node forwards may wait in a peer's send queue
/// before gossipsub drops it.
///
/// Gossipsub's publish queue duration (5 s), up from its 1 s default for
/// forwards. A proposal's data column sidecars arrive and are forwarded
/// together, and on a busy uplink some wait in a queue for more than a
/// second. Gossipsub charges each forward that expires to the peer whose queue
/// it was in (`slow_peer_weight`, -10 a time), not to this node, and a peer
/// below zero is pruned from every mesh at the next heartbeat: one burst of
/// this node's own lag could strip an honest peer from all of them.
const FORWARD_QUEUE_DURATION: Duration = Duration::from_secs(5);

/// How long a peer has to deliver a message this node asked it for with
/// IWANT before gossipsub counts the promise as broken.
///
/// 12 s, one mainnet slot and Lodestar's `gossipsubIWantFollowupMs`, up from
/// gossipsub's 3 s default. libp2p-gossipsub tracks every message id in an
/// IWANT, not one per request as go-libp2p-pubsub does, and charges a
/// behaviour penalty for each one still missing. A subscribed topic's
/// messages come by IWANT from every peer outside its mesh, which under blob
/// load means a proposal's columns, asked of peers loaded by the same burst:
/// they answer late, not never. At 3 s one slot's late answers took honest
/// peers past the graylist on the quadratic behaviour penalty.
const IWANT_FOLLOWUP_TIME: Duration = Duration::from_secs(12);

/// The most messages one inbound gossipsub RPC may carry.
///
/// libp2p-gossipsub refuses a bigger RPC whole and closes its stream, so this
/// has to cover what an honest peer packs into one. Teku's jvm-libp2p merges
/// the publishes it has queued for a peer into one RPC of up to 1000
/// (`MAX_PUBLISHED_MESSAGES` in its `LibP2PParamsFactory`).
const MAX_PUBLISH_MESSAGES_PER_RPC: usize = 1000;

/// The most message ids this node asks one peer for with IWANT in a heartbeat,
/// and names per topic in one IHAVE. Lighthouse's value.
///
/// It must not exceed [`MAX_PUBLISH_MESSAGES_PER_RPC`]: a peer that answers an
/// IWANT in one RPC, as go-libp2p-pubsub does, would be refused for sending
/// what was asked for.
const MAX_IWANT_IDS_PER_HEARTBEAT: usize = 500;

/// The most bytes of subscriptions and control messages (IHAVE, IWANT,
/// GRAFT, PRUNE, IDONTWANT) one inbound gossipsub RPC may carry. gossipsub
/// refuses a bigger RPC whole, as a decode error that closes its stream, and
/// a peer whose streams keep being closed this way ends up with its gossipsub
/// handler disabled, so the cap must never refuse an honest peer.
///
/// Bounded below the frame size because of what an IWANT costs to answer:
/// the gossipsub release in use clones each cached message an IWANT names
/// before it checks how often that peer has asked for it, so one RPC repeating
/// the id of a large cached message is that many copies of it. A 20-byte
/// message id takes 22 bytes of an IWANT, so at the frame bound
/// ([`MAX_COMPRESSED_PAYLOAD_SIZE`], about 12 MB) one RPC could name over
/// 556,000 ids; under this cap it names fewer than 48,000. That bounds the
/// copies per RPC, it does not remove them: the check order is gossipsub's.
///
/// Sized from the largest control traffic an honest peer sends. A
/// go-libp2p-pubsub peer (Prysm's stack) sends every topic's IHAVE of a
/// heartbeat to a peer in one RPC, up to 5,000 ids per topic (about 110 KB
/// each): from v0.17.0 on it splits that RPC at 512 KiB of control (its
/// `DefaultMaxControlMessageSize`), half this cap. Before v0.17.0 it split
/// only at its maximum message size, 1 MiB by default, but Prysm v5.3.3 runs
/// such a release configured with the Ethereum gossip frame size, larger than
/// this cap: one of its heartbeats naming full IHAVEs on more than nine topics
/// at once would come as more than 1 MiB of control, which this cap refuses.
/// The hello of a peer holding every topic of five fork digests and one full
/// single-topic IHAVE, computed in
/// `the_control_cap_holds_the_largest_honest_control_rpcs`, take a sixth of it.
pub(crate) const MAX_CONTROL_MESSAGE_SIZE: usize = 1024 * 1024;

const _: () = assert!(MAX_CONTROL_MESSAGE_SIZE < MAX_COMPRESSED_PAYLOAD_SIZE);

/// How long gossipsub is sure to hold a received message waiting for its
/// verdict. A message enters the message cache's newest window and leaves
/// when that window shifts out, `history_length` heartbeats after the first
/// heartbeat that follows its arrival: between five and six heartbeats later,
/// so five is what every message gets. A verdict reported after gossipsub
/// dropped the message forwards nothing and penalizes nobody, and is counted
/// as expired.
pub(crate) const MESSAGE_CACHE_WINDOW: Duration =
    GOSSIPSUB_HEARTBEAT.saturating_mul(GOSSIPSUB_HISTORY_LENGTH as u32 - 1);

/// The gossipsub parameters both wires share.
///
/// `mesh_n` 8, low 6, high 12, the 700ms heartbeat, and the 6/3 history already
/// match the beacon spec, so `seen_ttl` is the only value that differs between
/// the two networks: lean's is its slot duration times a 3-slot justification
/// lookback times two, mainnet's epoch is 32 slots of 12s.
///
/// The backoffs are asymmetric ([`PRUNE_BACKOFF`] 10 s, [`UNSUBSCRIBE_BACKOFF`]
/// 60 s) so that neither a peer leaving a topic on gossipsub's defaults nor this
/// node leaving one is penalized on rejoining. Publishing goes to the mesh, not
/// to every subscriber, and [`FORWARD_QUEUE_DURATION`] and
/// [`IWANT_FOLLOWUP_TIME`] are longer than gossipsub's defaults: without them a
/// burst of data columns drove honest peers below zero, and then past the
/// graylist, for this node's own lag or theirs.
///
/// `validate_messages` holds every received message until the application
/// reports a verdict for it. Beacon only: every beacon topic gets one from
/// `beacon::verdict`, while lean handlers produce none, so turning it on there
/// would stop lean gossip from propagating at all.
pub(crate) fn gossipsub_config(
    seen_ttl: Duration,
    validate_messages: bool,
) -> libp2p::gossipsub::Config {
    let mut builder = libp2p::gossipsub::ConfigBuilder::default();
    builder
        // d
        .mesh_n(MESH_N)
        // d_low
        .mesh_n_low(6)
        // d_high
        .mesh_n_high(12)
        // d_lazy
        .gossip_lazy(6)
        .heartbeat_interval(GOSSIPSUB_HEARTBEAT)
        .fanout_ttl(Duration::from_secs(60))
        .history_length(GOSSIPSUB_HISTORY_LENGTH)
        .history_gossip(3)
        .prune_backoff(PRUNE_BACKOFF)
        .unsubscribe_backoff(UNSUBSCRIBE_BACKOFF)
        // Publish to the mesh, as lighthouse does, topped up to `mesh_n` with
        // other subscribers when it is smaller, rather than to every
        // subscriber. Flooding sent a proposal's data columns to every peer on
        // each column subnet at once, and the queues that filled are what
        // expire the forwards behind them.
        .flood_publish(false)
        .forward_queue_duration(FORWARD_QUEUE_DURATION)
        .iwant_followup_time(IWANT_FOLLOWUP_TIME)
        .duplicate_cache_time(seen_ttl)
        .validation_mode(ValidationMode::Anonymous)
        .message_id_fn(compute_message_id)
        // Taken from ream
        .max_transmit_size(MAX_COMPRESSED_PAYLOAD_SIZE)
        // Since libp2p-gossipsub 0.50, an RPC over this limit fails to decode
        // and its inbound stream is closed; earlier releases processed
        // messages up to the limit and dropped the rest.
        .max_publish_messages(MAX_PUBLISH_MESSAGES_PER_RPC)
        // How many message ids this node asks one peer for with IWANT in a
        // heartbeat, and names per topic in one IHAVE. go-libp2p-pubsub
        // (Prysm) answers an IWANT with every message it named in one RPC,
        // split only by size, so asking for more than the cap above would
        // have that answer refused whole: its stream closed, and every id in
        // it left a broken promise that scoring charges to an honest peer.
        // The default, 5000, is over it.
        .max_control_messages_sent(MAX_IWANT_IDS_PER_HEARTBEAT)
        // libp2p-gossipsub 0.50 refuses an RPC whose subscriptions and control
        // messages add up to more than this, 16 KiB by default, as a decode
        // error that closes the stream it came on. A beacon peer on every
        // subnet passes that with the hello it sends on connecting once it
        // holds two digests' topics, as every peer does around a fork or
        // blob-parameter boundary, and an IHAVE naming more than about 700
        // message ids passes it on its own. See `MAX_CONTROL_MESSAGE_SIZE`
        // for why the cap is not the frame bound either.
        .max_control_message_size(MAX_CONTROL_MESSAGE_SIZE)
        .allow_self_origin(true)
        .idontwant_message_size_threshold(1000);
    if validate_messages {
        builder.validate_messages();
    }
    builder.build().expect("invalid gossipsub config")
}

/// Build and configure the libp2p swarm and subscribe to topics.
///
/// One builder for both networks. Five things differ at the behaviour level and
/// are resolved in the first match below, peer scoring (beacon only) just after
/// it; the topic set differs and is resolved in the last one. Everything in
/// between, the transport and the QUIC and TCP listeners, is the same on
/// either wire.
///
/// Nothing is dialed here. The bootnodes are handed to the actor, which dials
/// them a few at a time and again whenever one is refused: a dial the swarm
/// refuses reports itself to its caller alone, and a list longer than the
/// pending budget has some refused from the start.
pub fn build_swarm(config: SwarmConfig) -> Result<BuiltSwarm, SwarmBuildError> {
    let filter = subscription_filter::Allowlist::for_wire(&config.wire);
    build_swarm_with_filter(config, filter)
}

/// [`build_swarm`] with the subscription filter handed in rather than derived
/// from the wire, which is the only thing a caller can vary here. A test uses
/// it to stand up a peer that subscribes to topics this node does not list,
/// as peers running other clients do.
fn build_swarm_with_filter(
    config: SwarmConfig,
    subscription_filter: subscription_filter::Allowlist,
) -> Result<BuiltSwarm, SwarmBuildError> {
    let SwarmConfig {
        node_key,
        bootnodes,
        listening_socket,
        target_peers,
        wire,
        agent_version,
    } = config;

    // The codec comes out of this match too, not from `Default`: the two beacon
    // block protocols frame their chunks against the fork schedule and the
    // chain, so whatever decides that the protocols are registered has to decide
    // that the context is there. See [`Codec`].
    let (seen_ttl, identify_version, connection_limits, dial_budget, codec) = match &wire {
        WireConfig::Lean(lean) => (
            Duration::from_millis(lean.milliseconds_per_slot * DUPLICATE_CACHE_SLOTS),
            // Use the same `protocol_version` string as zeam
            "/ipfs/0.1.0",
            lean_connection_limits(target_peers),
            DialBudget::LEAN,
            Codec::lean(),
        ),
        WireConfig::Beacon(beacon) => (
            beacon::swarm::seen_ttl(&beacon.config),
            beacon::swarm::IDENTIFY_PROTOCOL_VERSION,
            beacon::swarm::connection_limits(target_peers),
            DialBudget::BEACON,
            Codec::beacon(beacon::BeaconContext {
                config: beacon.config.clone(),
                genesis_validators_root: beacon.genesis_validators_root,
            }),
        ),
    };

    let validate_messages = matches!(wire, WireConfig::Beacon(_));
    let gossipsub = Gossipsub::new_with_subscription_filter(
        MessageAuthenticity::Anonymous,
        gossipsub_config(seen_ttl, validate_messages),
        subscription_filter.clone(),
    )
    .expect("failed to initiate behaviour");
    let (mut gossipsub, gossip_bytes) = gossipsub::byte_metrics::instrument(gossipsub);
    // A process has one swarm, except in tests, where the first is served.
    let _ = ethlambda_metrics::register(Box::new(gossip_bytes));
    // Beacon only: the parameters are sized from the beacon chain's topics
    // and message rates, and lean has no set of its own. Without a verdict
    // on each message (lean's are auto-accepted) the invalid-message term
    // would have nothing to count either. Built for a placeholder validator
    // count; `P2PServer`'s first scoring refresh, at startup, replaces the
    // topic parameters with the head's.
    if let WireConfig::Beacon(beacon) = &wire {
        let settings = beacon::scoring::ScoreSettings::new(&beacon.config, MESH_N);
        let params = settings.peer_score_params(
            beacon.fork_digest,
            beacon::scoring::ScoreInputs::placeholder(),
        );
        gossipsub
            .with_peer_score(params, beacon::scoring::thresholds())
            .expect("valid peer score parameters");
    }

    let req_resp = ReqResp::new(codec, &wire);

    let secret_key = secp256k1::SecretKey::try_from_bytes(node_key).expect("invalid node key");
    let identity = libp2p::identity::Keypair::from(secp256k1::Keypair::from(secret_key));

    // Cache off, as lighthouse does: with it, identify pushes every `listenAddrs` a
    // peer reports into the address book, loopback included, and `req_resp` dials those.
    let identify = libp2p::identify::Behaviour::new(
        libp2p::identify::Config::new(identify_version.to_owned(), identity.public())
            .with_agent_version(agent_version.to_owned())
            .with_cache_size(0),
    );

    let behavior = Behaviour {
        connection_limits,
        admission: AdmissionLimits::new(dial_budget, bootnodes.iter().map(|bootnode| bootnode.ip)),
        identify,
        gossipsub,
        req_resp,
    };

    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(identity)
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default().nodelay(true),
            libp2p::noise::Config::new,
            // mplex is not decoration: mainnet beacon peers answer `na` to a
            // yamux-only proposal. See [`muxers`] for the measurement. Lean
            // peers all speak yamux, so offering both costs that wire nothing
            // and keeps one transport stack rather than two.
            #[allow(deprecated)]
            (
                libp2p::yamux::Config::default,
                libp2p_mplex::MplexConfig::default,
            ),
        )
        .expect("failed to add TCP transport to swarm")
        .with_quic()
        .with_behaviour(|_| behavior)
        .expect("failed to add behaviour to swarm")
        .with_swarm_config(|c| {
            c.with_idle_connection_timeout(peer_lifecycle::IDLE_CONNECTION_TIMEOUT)
                // Address order is a preference, not a race. See
                // `DIAL_ADDRESS_CONCURRENCY`.
                .with_dial_concurrency_factor(DIAL_ADDRESS_CONCURRENCY)
        })
        .build();
    let local_peer_id = *swarm.local_peer_id();
    let bootnode_forks = bootnodes
        .iter()
        .filter_map(|bootnode| Some((bootnode.peer_id(), bootnode.fork?)))
        .collect();
    let (bootnode_addrs, undialable_bootnodes) =
        merge_bootnode_dial_addrs(bootnodes, local_peer_id);
    // Every skip in the merge is individually unremarkable and logged at
    // `debug`, but a list that produces no dial target at all leaves the node
    // isolated unless discovery is on, which is worth one line at `warn`.
    if bootnode_addrs.is_empty() && undialable_bootnodes > 0 {
        warn!(
            undialable_bootnodes,
            "No bootnode advertises a quic or tcp port, so nothing will be dialed statically; \
             peering depends entirely on discv5 discovery"
        );
    }
    let quic_addr = Multiaddr::empty()
        .with(listening_socket.ip().into())
        .with(Protocol::Udp(listening_socket.port()))
        .with(Protocol::QuicV1);
    swarm
        .listen_on(quic_addr.clone())
        .map_err(|source| SwarmBuildError::Listen {
            transport: "QUIC",
            addr: quic_addr,
            source,
        })?;
    // Same port number as the QUIC listener above: TCP and UDP are separate
    // namespaces, so this cannot collide with it.
    let tcp_addr = Multiaddr::empty()
        .with(listening_socket.ip().into())
        .with(Protocol::Tcp(listening_socket.port()));
    swarm
        .listen_on(tcp_addr.clone())
        .map_err(|source| SwarmBuildError::Listen {
            transport: "TCP",
            addr: tcp_addr,
            source,
        })?;

    let wire = match wire {
        WireConfig::Lean(lean) => {
            // Subscribe to block topic (all nodes)
            let block_topic = block_topic();
            swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(&block_topic)
                .unwrap();

            // Subscribe to aggregation topic (all validators)
            let aggregation_topic = aggregation_topic();
            swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(&aggregation_topic)
                .unwrap();

            // The committee metric should reflect validator membership only, not
            // aggregator-only subscriptions.
            let metric_subnet = lean
                .validator_ids
                .iter()
                .map(|vid| vid % lean.attestation_committee_count)
                .min()
                .unwrap_or(0);
            metrics::set_attestation_committee_subnet(metric_subnet);

            let mut attestation_topics: HashMap<u64, libp2p::gossipsub::IdentTopic> =
                HashMap::new();
            for &subnet_id in &lean.subscription_subnets {
                let topic = attestation_subnet_topic(subnet_id);
                swarm.behaviour_mut().gossipsub.subscribe(&topic)?;
                info!(subnet_id, "Subscribed to attestation subnet");
                attestation_topics.insert(subnet_id, topic);
            }

            info!(socket=%listening_socket, "P2P node started");

            Wire::Lean(LeanWire {
                attestation_topics,
                attestation_committee_count: lean.attestation_committee_count,
                block_topic,
                aggregation_topic,
            })
        }
        WireConfig::Beacon(beacon) => {
            // The custody set is columns, not subnets: a column's subnet is
            // `column % DATA_COLUMN_SIDECAR_SUBNET_COUNT`, computed rather than
            // assumed so a network that ever separates the two counts still
            // subscribes to the right topic.
            let column_subnets = beacon::topics::column_subnets(&beacon.custody_columns);
            let topics = beacon::topics::BeaconTopics::for_fork(
                beacon.fork,
                beacon.fork_digest,
                &column_subnets,
                &beacon.attestation_subnets,
            );
            for topic in &topics.topics {
                swarm.behaviour_mut().gossipsub.subscribe(topic)?;
                info!(topic = %topic, "Subscribed to beacon topic");
            }

            info!(
                socket = %listening_socket,
                fork_digest = %hex::encode(beacon.fork_digest),
                topics = topics.topics.len(),
                columns = beacon.custody_columns.len(),
                attestation_subnets = ?beacon.attestation_subnets,
                "Beacon P2P node started"
            );

            // Only the current digest is joined here. The rest of the window
            // around a boundary (the next digest's topics, or the previous
            // one's if the node started just after one) is joined by the first
            // `AdvanceForkSchedule`, which `P2P::spawn` sends at once, so that
            // startup and a live crossing run one code path.
            let schedule = beacon::fork_schedule::ForkSchedule::new(
                &beacon.config,
                beacon.genesis_validators_root,
            );
            let wire = beacon::BeaconWire {
                fork_digest: beacon.fork_digest,
                fork: beacon.fork,
                schedule,
                topics,
                window_topics: Vec::new(),
                config: beacon.config,
                genesis_time: beacon.genesis_time,
                genesis_validators_root: beacon.genesis_validators_root,
                metadata_seq_number: 0,
                custody_columns: beacon.custody_columns,
                custody_group_count: beacon.custody_group_count,
                custody_since_slot: beacon.custody_since_slot,
                // The startup count's sampling size: the same computation
                // `custody_columns` came from, so the ceiling a runtime raise
                // respects is exactly the set this node holds.
                validator_custody: beacon::validator_custody::ValidatorCustody::new(
                    beacon.attached_validators,
                    ethlambda_state_transition::beacon::das::sampling_size(
                        beacon.custody_group_count,
                    ),
                ),
                attestation_subnets: beacon.attestation_subnets,
                sync_committee_subnets: std::collections::BTreeMap::new(),
                metadata: MetaDataController::default(),
            };
            wire.publish_metadata();
            Wire::Beacon(Box::new(wire))
        }
    };

    Ok(BuiltSwarm {
        local_peer_id,
        swarm,
        wire,
        bootnode_addrs,
        bootnode_forks,
        subscription_allowlist: subscription_filter,
        target_peers,
    })
}

// --- P2P Actor ---

/// Public handle to the P2P actor.
pub struct P2P {
    handle: ActorRef<P2PServer>,
    /// This node's ENR as discovery currently serves it, for the Beacon API's
    /// `/eth/v1/node/identity`. `None` when discovery is disabled.
    local_enr: Option<discovery::LocalEnr>,
    /// The beacon `MetaData` this node answers peers with, for the same
    /// endpoint. `None` on a lean wire, which has no `MetaData`.
    local_metadata: Option<MetaDataController>,
    /// The peers this node is connected to, for the Beacon API's
    /// `/eth/v1/node/peers`.
    peer_table: PeerTableController,
}

impl P2P {
    /// Start discovery, start the I/O adapter, spawn the actor, and wire the
    /// swarm event stream.
    ///
    /// `discovery` is `Some` when discv5 runs: the server is started here, and
    /// its handle seeds the dial loop's state and schedules its first tick. It
    /// is started before the swarm adapter so a fatal discovery failure (a busy
    /// UDP port, say) surfaces before any actor is running. `None` leaves the
    /// dial loop unscheduled, so peering relies solely on the static bootnode
    /// list, which is dialed from here either way.
    ///
    /// Always `Some` on beacon, which has no other way to find a peer:
    /// published mainnet bootnode ENRs carry no `quic` entry, so none of them
    /// is statically dialable. Opt-in on lean, where nothing else speaks discv5
    /// and co-located devnet nodes would otherwise all claim one UDP port.
    ///
    /// On beacon, the `MetaData` sequence number is resumed from `store`
    /// before anything else ([`beacon::BeaconWire::resume_metadata_seq_number`]);
    /// a record that cannot be read or written is [`SpawnError::MetadataSeqNumber`].
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn(
        mut built: BuiltSwarm,
        store: Store,
        node_names: HashMap<PeerId, String>,
        discovery: Option<DiscoverySpawnConfig>,
        payload_attestation_pool: SharedPayloadAttestationPool,
        builder_market: SharedBuilderMarket,
        sync_committee_pool: SharedSyncCommitteePool,
        gossip_events: Option<Arc<dyn GossipEventSink>>,
    ) -> Result<P2P, SpawnError> {
        // First, before discovery or the swarm starts, so no peer is answered
        // under a number a previous run of this directory may have passed,
        // and a record that cannot be read or written refuses the start
        // before anything is bound or spawned.
        if let Wire::Beacon(wire) = &mut built.wire {
            wire.resume_metadata_seq_number(&store)
                .map_err(SpawnError::MetadataSeqNumber)?;
        }
        let (discovery, local_enr) = match discovery {
            Some(config) => {
                let lookup_target = lookup_target(&built.wire, config.target_peers);
                // The record this node last served, which the new one starts
                // from. One that cannot be read or does not decode is as good
                // as none: the start goes on from the clock and the configured
                // address, as a first start would.
                let previous = store
                    .local_enr()
                    .inspect_err(|err| warn!(%err, "Could not read the saved local ENR"))
                    .ok()
                    .flatten()
                    .and_then(|bytes| {
                        NodeRecord::decode(&bytes)
                            .inspect_err(|err| warn!(%err, "Ignoring the saved local ENR"))
                            .ok()
                    });
                let discovery = spawn_discovery(config, lookup_target, previous).await?;
                let local_enr = discovery.local_enr.clone();
                (Some(discovery), Some(local_enr))
            }
            None => {
                info!("discv5 discovery disabled; peering from the static bootnode list only");
                (None, None)
            }
        };
        let (swarm_stream, swarm_handle) =
            swarm_adapter::start_swarm_adapter(built.swarm, node_names.clone());

        // Seeded from the anchor the store was bootstrapped at, so the first
        // range request starts where the chain does rather than at slot 0.
        // Lean reads its head beside it, which is the same floor.
        let range_fetched_through = match store.chain() {
            Chain::Beacon => store.beacon_head().map_or(0, |(slot, _)| slot),
            Chain::Lean => 0,
        };
        // Read before `built.wire` moves into the server below; absent on a
        // lean wire, which `seen_attestations_capacity` floors for.
        let backbone_attestation_subnets = built
            .wire
            .beacon()
            .map_or(0, |beacon| beacon.attestation_subnets.len());
        let peer_scoring = built
            .wire
            .beacon()
            .map(|beacon| beacon::scoring::PeerScoring::new(&beacon.config, beacon.fork_digest));
        let local_metadata = built.wire.beacon().map(|beacon| beacon.metadata.clone());
        let first_status_refresh = status_refresh_tick(&store);
        let peer_table = PeerTableController::default();

        let mut server = P2PServer {
            swarm_handle,
            store,
            blockchain: None,
            wire: built.wire,
            subscription_allowlist: built.subscription_allowlist,
            connected_peers: HashMap::new(),
            lifecycles: PeerLifecycles::default(),
            coverage: Default::default(),
            custody_ledger: Default::default(),
            bad_column_peers: HashMap::new(),
            peer_table: peer_table.clone(),
            peer_custody: HashMap::new(),
            peer_metadata: HashMap::new(),
            pending_root_requests: HashMap::new(),
            pending_envelope_requests: HashMap::new(),
            payload_vote_fetches: Default::default(),
            pending_column_requests: HashMap::new(),
            unasked_columns: HashMap::new(),
            outbound_requests: HashMap::new(),
            range_sync_state: None,
            range_fetched_through,
            batches_awaiting_import: VecDeque::new(),
            contradictions: Vec::new(),
            range_tail: None,
            beacon_status: None,
            head_watch: HeadWatch::default(),
            peer_heads: Default::default(),
            target_peers: built.target_peers,
            bootnode_addrs: built.bootnode_addrs,
            bootnode_forks: built.bootnode_forks,
            bootnode_dials: BootnodeDials::default(),
            redial_holds: RedialHolds::default(),
            dial_pacer: DialPacer::default(),
            node_names,
            discovery: discovery.map(|handle| DiscoveryState::new(handle, built.local_peer_id)),
            seen_blocks: SeenBlocks::new(SEEN_BLOCKS_CAPACITY),
            seen_columns: SeenColumns::new(SEEN_COLUMNS_CAPACITY),
            engine_published_columns: beacon::engine_columns::PublishedColumns::new(
                SEEN_COLUMNS_CAPACITY,
            ),
            seen_block_columns: SeenBlockColumns::new(SEEN_COLUMNS_CAPACITY),
            deferred_columns: Default::default(),
            seen_envelopes: SeenEnvelopes::new(SEEN_ENVELOPES_CAPACITY),
            seen_payload_attestations: SeenPayloadAttestations::new(
                SEEN_PAYLOAD_ATTESTATIONS_CAPACITY,
            ),
            seen_aggregates: SeenAggregates::new(
                seen_aggregates_capacity(),
                seen_aggregates_capacity(),
            ),
            seen_attestations: SeenAttestations::new(seen_attestations_capacity(
                backbone_attestation_subnets,
            )),
            seen_operations: SeenOperations::default(),
            seen_sync_messages: SeenSyncCommitteeMessages::new(SEEN_SYNC_MESSAGES_CAPACITY)
                .with_shared_pool(sync_committee_pool.clone()),
            seen_sync_contributions: SeenSyncContributions::new(
                SEEN_SYNC_AGGREGATORS_CAPACITY,
                SEEN_SYNC_DATA_CAPACITY,
            )
            .with_shared_pool(sync_committee_pool.clone()),
            column_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::COLUMN_VALIDATION_PERMITS,
            )),
            sync_message_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::SYNC_MESSAGE_VALIDATION_PERMITS,
            )),
            batched_checks: Default::default(),
            gossip_validation_permits: Arc::new(tokio::sync::Semaphore::new(
                GOSSIP_VALIDATION_PERMITS,
            )),
            sync_validation_permits: Arc::new(tokio::sync::Semaphore::new(SYNC_VALIDATION_PERMITS)),
            column_check_permits: Arc::new(tokio::sync::Semaphore::new(COLUMN_CHECK_PERMITS)),
            gossip_column_checks: Arc::new(tokio::sync::Semaphore::new(GOSSIP_COLUMN_CHECKS)),
            by_root_check_permits: Arc::new(tokio::sync::Semaphore::new(BY_ROOT_CHECK_PERMITS)),
            attestation_validation_permits: Arc::new(tokio::sync::Semaphore::new(
                ATTESTATION_VALIDATION_PERMITS,
            )),
            recheck_permits: Arc::new(tokio::sync::Semaphore::new(RECHECK_PERMITS)),
            payload_attestation_pool,
            builder_market,
            builder_validation_permits: Arc::new(tokio::sync::Semaphore::new(
                BUILDER_VALIDATION_PERMITS,
            )),
            attester_slashing_validation_permits: Arc::new(tokio::sync::Semaphore::new(
                ATTESTER_SLASHING_VALIDATION_PERMITS,
            )),
            sync_committee_pool,
            gossip_events,
            aggregator_subnets: HashMap::new(),
            parked_votes: Default::default(),
            peer_scoring,
        };
        // The startup record goes to disk now rather than at the first dial
        // tick, so a node stopped before that tick still leaves the record it
        // served (and the `seq` the next start must sign above). A failed
        // write is logged, and dial ticks try again once the back-off after
        // a failed save has passed (see `save_served_enr_on_tick`).
        save_served_enr(&server);
        let scores_peers = server.peer_scoring.is_some();
        let discovery_enabled = server.discovery.is_some();
        let runs_validator_custody = server.wire.beacon().is_some();
        // Through the same message a redial uses, so a bootnode the swarm has
        // no room for yet is tried again. The actor spaces the dials.
        let bootnodes: Vec<PeerId> = server.bootnode_addrs.keys().copied().collect();
        for peer_id in &bootnodes {
            server.bootnode_dials.arm(*peer_id);
        }
        let handle = server.start();
        for peer_id in bootnodes {
            send_after(
                Duration::ZERO,
                handle.context(),
                p2p_protocol::RetryPeerRedial { peer_id },
            );
        }
        send_after(
            peer_lifecycle::SWEEP_INTERVAL,
            handle.context(),
            p2p_protocol::SweepPeerLifecycles,
        );
        // At once rather than a slot in: the swarm starts on placeholder
        // topic scores, and the head's are already known.
        if scores_peers {
            send_after(
                Duration::ZERO,
                handle.context(),
                p2p_protocol::RefreshPeerScoring,
            );
        }
        send_after(
            AGGREGATOR_SUBNET_SWEEP_INTERVAL,
            handle.context(),
            p2p_protocol::LeaveExpiredAggregatorSubnets,
        );
        // Validator custody's first check, which then keeps itself scheduled.
        if runs_validator_custody {
            send_after(
                Duration::ZERO,
                handle.context(),
                p2p_protocol::RefreshValidatorCustody,
            );
        }
        // The refresh timer's first tick. A peer is first due an interval
        // after its handshake, which `peer_heads` tracks per peer.
        send_after(
            first_status_refresh,
            handle.context(),
            p2p_protocol::RefreshPeerStatus,
        );
        // The dial loop's first tick. Nothing else schedules one, so without
        // discovery the loop never runs.
        if discovery_enabled {
            send_after(
                DIAL_INTERVAL_AT_ZERO_PEERS,
                handle.context(),
                p2p_protocol::DiscoverPeers,
            );
        }
        // Immediate on a beacon wire: joins the rest of a window the node
        // started inside, then keeps itself scheduled. A no-op on lean.
        let _ = handle
            .context()
            .send(p2p_protocol::AdvanceForkSchedule)
            .inspect_err(|err| warn!(%err, "Could not schedule the fork schedule"));
        spawn_listener(handle.context(), swarm_stream.map(WrappedSwarmEvent));
        Ok(P2P {
            handle,
            local_enr,
            local_metadata,
            peer_table,
        })
    }

    pub fn actor_ref(&self) -> &ActorRef<P2PServer> {
        &self.handle
    }

    /// A reader for this node's ENR as discovery serves it, which follows the
    /// re-signed record when discv5's IP voting changes the external address.
    /// `None` when discovery is disabled, since then no ENR is published.
    pub fn local_enr(&self) -> Option<discovery::LocalEnr> {
        self.local_enr.clone()
    }

    /// A live view of the beacon `MetaData` this node answers peers with,
    /// updated whenever it changes. `None` on a lean wire.
    pub fn local_metadata(&self) -> Option<MetaDataController> {
        self.local_metadata.clone()
    }

    /// A live view of the peers this node is connected to. Written only by
    /// the P2P actor.
    pub fn peer_table(&self) -> PeerTableController {
        self.peer_table.clone()
    }
}

/// Message wrapper for what the swarm adapter reports. Not part of the
/// protocol because `SwarmEvent` contains non-Clone types (e.g.
/// `ResponseChannel`).
pub(crate) struct WrappedSwarmEvent(swarm_adapter::AdapterEvent);
impl Message for WrappedSwarmEvent {
    type Result = ();
}

/// P2P actor state.
pub struct P2PServer {
    pub(crate) swarm_handle: SwarmHandle,
    pub(crate) store: Store,

    // BlockChain protocol ref (set via InitBlockChain message)
    pub(crate) blockchain: Option<P2PToBlockChainRef>,

    pub(crate) wire: Wire,

    /// A handle on the list the swarm's gossipsub filters subscriptions by.
    /// The fork rollover lists a digest here before it joins one that is not
    /// listed, which only a clock stepped back makes it do; see
    /// [`subscription_filter::Allowlist`].
    pub(crate) subscription_allowlist: subscription_filter::Allowlist,

    /// Every peer holding at least one established connection, and which side
    /// opened the first one.
    ///
    /// Keyed by peer rather than connection: a peer may hold up to
    /// [`beacon::swarm::MAX_CONNECTIONS_PER_PEER`] of them, and every consumer
    /// here asks "can I talk to this peer", not "over how many sockets". The
    /// direction is the first connection's, which is the one that decides
    /// whether this peer was our choice or the network's.
    pub(crate) connected_peers: HashMap<PeerId, ConnectionDirection>,
    /// Every open connection, and how long each peer has gone without proving
    /// it belongs here. See [`peer_lifecycle`].
    pub(crate) lifecycles: PeerLifecycles,
    /// The gossip subnets each peer has been seen to join. Beacon only. See
    /// [`beacon::coverage`].
    pub(crate) coverage: beacon::coverage::Coverage,
    /// What came of asking each peer for the columns it custodies. Beacon
    /// only. See [`beacon::coverage`].
    pub(crate) custody_ledger: beacon::coverage::CustodyLedger,
    /// When each peer that served an invalid column may be asked for columns
    /// again. Kept across a disconnect, or reconnecting would clear it.
    pub(crate) bad_column_peers: HashMap<PeerId, Instant>,
    /// [`Self::connected_peers`] plus what the Beacon API reports about each
    /// peer, shared with the RPC layer. This actor is its only writer.
    pub(crate) peer_table: PeerTableController,
    /// The columns each peer custodies, as computed from its own node id and
    /// its advertised custody group count.
    ///
    /// Deterministic on both sides, which is the whole point: the spec notes
    /// that "due to the deterministic custody functions, a node knows exactly
    /// what a peer should be able to respond to", so a column request can be
    /// aimed at a peer that actually holds it instead of scattered at random.
    /// At mainnet's `CUSTODY_REQUIREMENT` a peer holds 8 of 128 columns, so
    /// asking an arbitrary one for a specific column nearly always comes back
    /// empty.
    ///
    /// Absent for any peer that has not answered `metadata/3` and arrived with
    /// no usable `cgc`; [`columns_custodied_by`] treats absent as "no opinion",
    /// never as "custodies nothing".
    pub(crate) peer_custody: HashMap<PeerId, Vec<u64>>,
    /// For each connected beacon peer, the sequence number of the `MetaData`
    /// it last gave and when it was last asked, so a ping naming a later one
    /// has it asked again (`beacon::handler::refresh_metadata_if_newer`).
    /// Dropped with the peer.
    pub(crate) peer_metadata: HashMap<PeerId, beacon::handler::MetaDataAge>,
    pub(crate) pending_root_requests: HashMap<H256, PendingRequest>,
    /// One entry per block root with an in-flight or backed-off
    /// `ExecutionPayloadEnvelopesByRoot` lookup: `pending_root_requests`'s
    /// counterpart for envelopes, deduplicating a repeated ask and carrying
    /// the retry ladder.
    pub(crate) pending_envelope_requests: HashMap<H256, PendingRequest>,
    /// Envelope lookups gossip votes started, at most one a slot per root.
    /// See [`req_resp::PayloadVoteFetches`].
    pub(crate) payload_vote_fetches: req_resp::PayloadVoteFetches,
    /// One entry per block root with an in-flight or backed-off
    /// `DataColumnsByRoot` lookup. Mirrors `pending_root_requests`'s role for
    /// the block path: `queue_missing_columns` dedupes against it, and
    /// `retire_column_lookup` is the only place an entry is retired, once its
    /// columns have all arrived, its ladder has run out, or nobody is left to
    /// ask (`queue_missing_columns` also drops a stale one to replace it).
    pub(crate) pending_column_requests: HashMap<H256, PendingColumnRequest>,
    /// Columns nobody could be asked for when their block's lookup ended, or
    /// before it had one, and since when. Asked for as soon as a peer says it
    /// keeps them ([`ask_new_custodian`]), rather than at the chain actor's
    /// next per-slot re-ask, which replaces the entry. One the chain actor
    /// stopped asking about is dropped after [`UNASKED_COLUMNS_KEPT`].
    pub(crate) unasked_columns: HashMap<H256, (Instant, Vec<u64>)>,
    pub(crate) outbound_requests: HashMap<ReqRespRequestId, PendingRequestKind>,
    pub(crate) range_sync_state: Option<RangeSyncState>,

    /// Highest slot a range answer has handed to the chain actor, whether or
    /// not it has been imported yet, on either chain. Gossip never advances
    /// it, so range sync reads it beside the store's head; see
    /// `range_sync_target`. Dropped back to the head when the blocks above
    /// the head never import; see [`Self::expire_range_watermark`].
    pub(crate) range_fetched_through: u64,
    /// The last block of each beacon range batch handed to the chain actor and
    /// not seen imported yet, oldest first; see
    /// [`MAX_RANGE_BATCHES_AWAITING_IMPORT`].
    pub(crate) batches_awaiting_import: VecDeque<H256>,
    /// Empty range answers contradicted by a block not seen imported yet,
    /// oldest first, on either chain. Kept here rather than in the session,
    /// which can end before its last blocks import.
    pub(crate) contradictions: Vec<Contradiction>,
    /// The last block a range answer handed to the chain actor, by its own
    /// root. A batch from above a gap links to it before it is imported; see
    /// `req_resp::handlers::builds_below`.
    pub(crate) range_tail: Option<BatchBlock>,
    /// This node's beacon `Status` (v2), with what it was built from; see
    /// [`Self::beacon_status_v2`].
    pub(crate) beacon_status: Option<(StatusKey, beacon::messages::StatusV2)>,
    /// How long the store's head has stayed put, for
    /// [`Self::expire_range_watermark`].
    pub(crate) head_watch: HeadWatch,
    /// Every connected peer's latest `Status` head, published on
    /// `Store::network_head` for the sync tracker. See [`peer_heads`].
    pub(crate) peer_heads: peer_heads::PeerHeads,
    /// The peer count the swarm's connection limits were derived from, kept
    /// here for a node without discovery, which has bootnodes to dial too.
    pub(crate) target_peers: usize,
    pub(crate) bootnode_addrs: HashMap<PeerId, Vec<Multiaddr>>,
    /// What each bootnode's record said about its fork; see [`Bootnode::fork`].
    pub(crate) bootnode_forks: HashMap<PeerId, (EnrForkId, Option<ForkDigest>)>,
    /// The bootnodes waiting to be dialed, or dialed again.
    pub(crate) bootnode_dials: BootnodeDials,
    /// The peers not to dial for now, going by the `Goodbye` each sent.
    pub(crate) redial_holds: RedialHolds,
    /// Spaces the dials this node starts, whatever each is for.
    pub(crate) dial_pacer: DialPacer,
    node_names: HashMap<PeerId, String>,

    /// The dial loop's state. `None` when discv5 is off, which only a lean
    /// node started without `--discovery.enable` is.
    pub(crate) discovery: Option<DiscoveryState>,

    /// The first valid block per `(slot, proposer)` accepted from gossip.
    pub(crate) seen_blocks: SeenBlocks,
    /// The first valid sidecar per `(slot, proposer, index)` accepted from
    /// gossip. Bounded by capacity, so a fabricated slot cannot grow it.
    pub(crate) seen_columns: SeenColumns,
    /// Gossipsub message ids of the columns the execution-layer path
    /// published, so a gossip copy of one that was still in validation keeps
    /// its `Accept`. See [`beacon::engine_columns::PublishedColumns`].
    pub(crate) engine_published_columns: beacon::engine_columns::PublishedColumns,
    /// Gloas's counterpart of [`Self::seen_columns`]: the first valid sidecar
    /// per `(block root, index)`, since a gloas sidecar names no proposer.
    pub(crate) seen_block_columns: SeenBlockColumns,
    /// Gossip verdicts of gloas sidecars waiting on their deferred validation.
    /// See [`beacon::deferred_columns`].
    pub(crate) deferred_columns: beacon::deferred_columns::DeferredColumns,
    /// The first valid `execution_payload` per `(block root, builder index)`
    /// accepted from gossip.
    pub(crate) seen_envelopes: SeenEnvelopes,
    /// The first valid `payload_attestation_message` per `(slot, validator
    /// index)` accepted from gossip.
    pub(crate) seen_payload_attestations: SeenPayloadAttestations,
    /// Accepted `beacon_aggregate_and_proof`s, by `(target_epoch,
    /// aggregator_index)` and by `(hash_tree_root(data), committee_index)`.
    pub(crate) seen_aggregates: SeenAggregates,
    /// Accepted `beacon_attestation_{subnet_id}`s, by `(target_epoch,
    /// attester_index)`.
    pub(crate) seen_attestations: SeenAttestations,
    /// The first valid operation per validator (or per attesting index, for
    /// attester slashings) accepted from gossip on the four operation topics.
    /// Recorded only after the stateful check passes and never pruned: an
    /// entry needs a validator to really exit, be slashed or change
    /// credentials, so it is bounded by the registry.
    pub(crate) seen_operations: SeenOperations,
    /// Accepted `sync_committee_{subnet_id}` messages, by `(slot, validator
    /// index, subnet)`. A cache beside [`Self::sync_committee_pool`]'s own
    /// record, which it reads first: the Beacon API admits there.
    pub(crate) seen_sync_messages: SeenSyncCommitteeMessages,
    /// Accepted `sync_committee_contribution_and_proof`s, by aggregator and by
    /// the bits seen for `(slot, root, subcommittee)`. Beside the pool's
    /// record, like [`Self::seen_sync_messages`].
    pub(crate) seen_sync_contributions: SeenSyncContributions,
    /// Permits for block and envelope stateful gossip checks in flight on
    /// blocking threads.
    pub(crate) gossip_validation_permits: Arc<tokio::sync::Semaphore>,
    /// Permits for data columns waiting for their stateful gossip checks or in
    /// them; see [`COLUMN_VALIDATION_PERMITS`].
    pub(crate) column_validation_permits: Arc<tokio::sync::Semaphore>,
    /// Permits for sync committee messages waiting for their stateful gossip
    /// checks or in them; see [`SYNC_MESSAGE_VALIDATION_PERMITS`].
    pub(crate) sync_message_validation_permits: Arc<tokio::sync::Semaphore>,
    /// The queues those two kinds are checked through, many at a time.
    pub(crate) batched_checks: beacon::batched::BatchedChecks,
    /// Permits for data column chain checks in flight on blocking threads.
    pub(crate) column_check_permits: Arc<tokio::sync::Semaphore>,
    /// Places for gossiped sidecars in the queue for
    /// [`Self::column_check_permits`]; see [`GOSSIP_COLUMN_CHECKS`].
    pub(crate) gossip_column_checks: Arc<tokio::sync::Semaphore>,
    /// Permits for beacon by-root answers being hashed on blocking threads;
    /// see [`BY_ROOT_CHECK_PERMITS`].
    pub(crate) by_root_check_permits: Arc<tokio::sync::Semaphore>,
    /// Permits for aggregate and subnet-attestation stateful gossip checks in
    /// flight on blocking threads. Separate from
    /// [`Self::gossip_validation_permits`]; see
    /// [`ATTESTATION_VALIDATION_PERMITS`].
    pub(crate) attestation_validation_permits: Arc<tokio::sync::Semaphore>,
    /// Permits for batches of parked votes checked again once their block's
    /// post-state is ready. See [`RECHECK_PERMITS`].
    pub(crate) recheck_permits: Arc<tokio::sync::Semaphore>,
    /// Permits for sync committee contribution stateful gossip checks in
    /// flight on blocking threads. Separate from the other pools; see
    /// [`SYNC_VALIDATION_PERMITS`].
    pub(crate) sync_validation_permits: Arc<tokio::sync::Semaphore>,

    /// Accepted `payload_attestation_message` votes, shared with the Beacon
    /// API that serves and fills the same pool. Filled by `verdict::forward`;
    /// lean never touches it.
    pub(crate) payload_attestation_pool: SharedPayloadAttestationPool,

    /// Bids, proposer preferences and known payloads, shared with the Beacon
    /// API (which posts bids and preferences, and builds blocks from the pool).
    /// Gossip's stateful checks read it from blocking threads, so it cannot
    /// live in the chain actor; lean never touches it.
    pub(crate) builder_market: SharedBuilderMarket,
    /// Permits for `execution_payload_bid` and `proposer_preferences` stateful
    /// checks, see [`BUILDER_VALIDATION_PERMITS`].
    pub(crate) builder_validation_permits: Arc<tokio::sync::Semaphore>,
    /// Permits for `attester_slashing` stateful checks, see
    /// [`ATTESTER_SLASHING_VALIDATION_PERMITS`].
    pub(crate) attester_slashing_validation_permits: Arc<tokio::sync::Semaphore>,

    /// Accepted sync committee messages and contributions, shared with the
    /// Beacon API that serves and fills the same pool (block production reads
    /// it). Filled by `verdict::forward`; lean never touches it.
    pub(crate) sync_committee_pool: SharedSyncCommitteePool,

    /// Where gloas gossip objects that passed validation are reported for the
    /// Beacon API's event stream. `None` on a node with no event bus.
    pub(crate) gossip_events: Option<Arc<dyn GossipEventSink>>,

    /// The attestation subnets joined for a validator client's aggregators,
    /// each with the last slot it is needed for. Short-lived by design: never
    /// advertised in `attnets`, and left once the slot has passed. Votes on the
    /// subnets here are pooled for those aggregators, so a backbone subnet is
    /// here too while a duty needs it, but its topic is never left.
    pub(crate) aggregator_subnets: HashMap<u64, u64>,

    /// Subnet attestations and aggregates whose verdict waits for the block
    /// they vote for to have a post-state. See [`beacon::parked_votes`].
    pub(crate) parked_votes: beacon::parked_votes::ParkedVotes,

    /// Gossipsub scoring's inputs and gate. `None` on lean, which runs
    /// without peer scoring. See [`beacon::scoring`].
    pub(crate) peer_scoring: Option<beacon::scoring::PeerScoring>,
}

impl P2PServer {
    fn resolve_node_name(&self, peer_id: Option<&PeerId>) -> &str {
        peer_id
            .and_then(|p| self.node_names.get(p))
            .map(String::as_str)
            .unwrap_or("unknown")
    }

    /// Republish the peer gauges from the state that actually decides them.
    ///
    /// Set from a full re-count rather than incremented and decremented per
    /// event, because a gauge kept by arithmetic is only ever as right as the
    /// least reliable event that touches it: one missed decrement and it is
    /// wrong until restart, in the direction that hides a problem. These are
    /// the gauges used to tell whether connections leak, so they must not be
    /// able to leak themselves.
    ///
    /// Cheap enough to call on every connect and disconnect: the work is
    /// proportional to the peer count, which is bounded by
    /// [`beacon::swarm::max_connections`]. The swarm's own connection counters
    /// are the other half of the leak question, and the swarm lives in
    /// [`swarm_adapter`]'s task rather than here, so those are published from
    /// its metric tick instead.
    pub(crate) fn refresh_peer_metrics(&self) {
        let (mut inbound, mut outbound) = (0, 0);
        for direction in self.connected_peers.values() {
            match direction {
                ConnectionDirection::Inbound => inbound += 1,
                ConnectionDirection::Outbound => outbound += 1,
            }
        }
        metrics::set_peers_by_direction(inbound, outbound);
        self.refresh_custody_column_metrics();
    }

    /// Record a peer's first connection, in [`Self::connected_peers`] and in
    /// the table the Beacon API reads. The two are written only here and in
    /// [`Self::remove_connected_peer`], so they cannot drift apart.
    ///
    /// `remote` is the address of the connection that made the peer connected,
    /// normalized by [`peer_p2p_address`] to end in `/p2p/<peer id>`. For an
    /// inbound peer that is the remote's ephemeral source port, not a dialable
    /// address, as in Lighthouse; it is not updated when later connections
    /// open. The ENR is whatever the dial loop kept from discovery for this
    /// peer id, whichever side opened the first connection, so it is absent
    /// only when discovery never supplied one: a peer that found us first, or
    /// a bootnode dialed from `--bootnodes`.
    fn add_connected_peer(
        &mut self,
        peer_id: PeerId,
        direction: ConnectionDirection,
        remote: &Multiaddr,
    ) {
        self.connected_peers.insert(peer_id, direction);
        self.peer_table.insert(ConnectedPeer {
            peer_id: peer_id.to_string(),
            direction: direction.into(),
            last_seen_p2p_address: peer_p2p_address(remote, peer_id).to_string(),
            enr: self
                .discovery
                .as_ref()
                .and_then(|discovery| discovery.enr_of(&peer_id)),
        });
    }

    /// Drop a peer whose last connection closed, from [`Self::connected_peers`]
    /// and the Beacon API's table together. Returns the direction it was
    /// counted under, if it was connected.
    fn remove_connected_peer(&mut self, peer_id: &PeerId) -> Option<ConnectionDirection> {
        self.peer_table.remove(&peer_id.to_string());
        self.connected_peers.remove(peer_id)
    }

    /// Note a connection to `peer_id`, its first or a further one. What its
    /// record said about the next fork is carried over from the dial, if this
    /// node dialed it from discovery, or read off the record it was configured
    /// with, if it is a bootnode.
    fn connection_opened(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        direction: ConnectionDirection,
        now: Instant,
    ) {
        self.lifecycles
            .connected(peer_id, connection_id, direction, now);
        // A bootnode's record is always at hand, so it is read once a stay: a
        // second transport must not put off a question already due.
        let first = self.lifecycles.connections_of(&peer_id).len() == 1;
        let recheck = self
            .discovery
            .as_mut()
            .and_then(|discovery| discovery.take_fork_recheck(&peer_id))
            .or_else(|| self.bootnode_fork_recheck(&peer_id).filter(|_| first));
        if let Some(epoch) = recheck {
            self.lifecycles.recheck_at(&peer_id, epoch);
        }
    }

    /// When bootnode `peer_id` has to be asked for its `Status` again, going by
    /// the record it was configured with and this node's own fork now.
    fn bootnode_fork_recheck(
        &self,
        peer_id: &PeerId,
    ) -> Option<ethlambda_types::beacon::primitives::Epoch> {
        let wire = self.wire.beacon()?;
        let (remote, remote_next_digest) = self.bootnode_forks.get(peer_id)?;
        let epoch = beacon::transition::epoch_at_ms(&wire.config, wire.genesis_time, unix_now_ms());
        crate::discovery::admission::fork_recheck(
            &wire.schedule.enr_fork_id(epoch),
            wire.schedule.enr_next_fork_digest(epoch),
            remote,
            *remote_next_digest,
        )
    }

    /// Note that `peer_id` joined a gossip topic. Only for a connected peer,
    /// so an event handled after its peer left leaves nothing behind.
    fn peer_joined_topic(&mut self, peer_id: PeerId, topic: &str) {
        if self.connected_peers.contains_key(&peer_id)
            && let Some(wire) = self.wire.beacon()
        {
            self.coverage.subscribed(&wire.schedule, peer_id, topic);
        }
    }

    /// Note that `peer_id` left a gossip topic.
    fn peer_left_topic(&mut self, peer_id: &PeerId, topic: &str) {
        if let Some(wire) = self.wire.beacon() {
            self.coverage.unsubscribed(&wire.schedule, peer_id, topic);
        }
    }

    /// Publish, per column this node samples, how many connected peers are
    /// known to custody it.
    ///
    /// This is the supply side of the data-availability gate: a block is held
    /// until every sampled column arrives, so a column sitting at zero peers is
    /// a stall waiting to happen, and it is invisible in a total peer count.
    ///
    /// Only the columns this node samples get a series. Publishing all 128
    /// would bury the eight that can actually block an import, and the custody
    /// set is fixed for the life of the node, so the label set is stable.
    ///
    /// Counted through [`columns_custodied_by`], the same answer the fetch path
    /// picks its peers with, so the gauge cannot say a column has custodians
    /// that a lookup for it would not find.
    ///
    /// Called from every writer of either input, which is both ends of a
    /// connection and [`req_resp::handlers::record_peer_custody`]. The last of
    /// those is the one that matters: a peer's custody arrives with its
    /// `metadata/3` answer, *after* it connects, so a gauge refreshed on
    /// connection events alone would read every column at the zero it had
    /// before the peer said anything — which is the exact reading this gauge
    /// was added to mean "a stall waiting to happen".
    pub(crate) fn refresh_custody_column_metrics(&self) {
        let Some(wire) = self.wire.beacon() else {
            return;
        };
        for column in wire.custody_columns.iter().copied() {
            metrics::set_custody_column_peers(column, columns_custodied_by(self, column).len());
        }
    }
}

// Protocol trait for internal messages only (retry scheduling).
// Network-api messages and swarm events are handled via manual Handler impls.
#[protocol]
pub(crate) trait P2PProtocol: Send + Sync {
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn retry_block_fetch(&self, root: H256, after: ReqRespRequestId) -> Result<(), ActorError>;
    /// The retries column lookups scheduled for the same moment, each
    /// `(block_root, lookup)`, asked for together.
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn retry_data_column_fetch(&self, lookups: Vec<(H256, u64)>) -> Result<(), ActorError>;
    /// A `DataColumnsByRoot` answer has been through the chain checks: settle
    /// its lookup on what passed.
    #[allow(dead_code)] // sent by the column checks' completion callback
    fn column_answer_checked(&self, report: ColumnReport) -> Result<(), ActorError>;
    /// A `DataColumnsByRange` answer `peer` gave during `stay` (`None`: over a
    /// connection it no longer held) has been through the chain checks: credit
    /// the peer with what was new and passed.
    #[allow(dead_code)] // sent by the column checks' completion callback
    fn range_columns_checked(
        &self,
        peer: PeerId,
        stay: Option<peer_lifecycle::Stay>,
        verdicts: Vec<(u64, beacon::column_checks::ColumnVerdict)>,
    ) -> Result<(), ActorError>;
    /// A gloas gossip sidecar whose verdict is held has been through the
    /// chain checks: report what they decided for the held verdicts they were
    /// run for (`decides`, by gossip message). See [`beacon::deferred_columns`].
    #[allow(dead_code)] // sent by the column checks' completion callback
    fn deferred_columns_checked(
        &self,
        block_root: H256,
        verdicts: Vec<(u64, beacon::column_checks::ColumnVerdict)>,
        decides: beacon::deferred_columns::Decides,
    ) -> Result<(), ActorError>;
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn retry_envelope_fetch(&self, block_root: H256) -> Result<(), ActorError>;
    /// A `BeaconBlocksByRoot` answer's blocks were hashed off the actor, and
    /// `block` is the one under the requested root, if any; see
    /// [`req_resp::finish_beacon_blocks_by_root_response`].
    #[allow(dead_code)] // sent by the check's blocking task
    fn beacon_by_root_checked(
        &self,
        peer: PeerId,
        request_id: ReqRespRequestId,
        requested_root: H256,
        block: Option<Box<SignedBeaconBlock>>,
        received: usize,
    ) -> Result<(), ActorError>;
    /// A `BeaconBlocksByRange` answer's chain check ran off the actor; see
    /// [`req_resp::finish_beacon_blocks_by_range_response`].
    #[allow(dead_code)] // sent by the check's blocking task
    #[allow(clippy::too_many_arguments)]
    fn beacon_range_chain_checked(
        &self,
        peer: PeerId,
        session: Option<u64>,
        blocks: Vec<SignedBeaconBlock>,
        start_slot: u64,
        end_slot: u64,
        received: usize,
        checked: Result<H256, String>,
    ) -> Result<(), ActorError>;
    /// A lean `BlocksByRange` answer was checked off the actor; see
    /// [`req_resp::finish_lean_blocks_by_range_response`].
    #[allow(dead_code)] // sent by the check's blocking task
    fn lean_range_checked(
        &self,
        peer: PeerId,
        session: Option<u64>,
        blocks: Vec<SignedBlock>,
        start_slot: u64,
        end_slot: u64,
        checked: Result<H256, String>,
    ) -> Result<(), ActorError>;
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn resume_range_after_envelopes(
        &self,
        session: Option<u64>,
        rest: Option<req_resp::UnansweredEnvelopes>,
    ) -> Result<(), ActorError>;
    /// Dial a bootnode, for the first time or again. See
    /// [`discovery::dial::dial_bootnode`].
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn retry_peer_redial(&self, peer_id: PeerId) -> Result<(), ActorError>;
    /// Act on what is due for each connected peer: a probe, a `Status` to ask
    /// for again, a disconnect. See [`peer_lifecycle`].
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn sweep_peer_lifecycles(&self) -> Result<(), ActorError>;
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn discover_peers(&self) -> Result<(), ActorError>;
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn leave_expired_aggregator_subnets(&self) -> Result<(), ActorError>;
    /// Report the first verdict of the parked votes past their deadline; see
    /// [`beacon::parked_votes`]. Scheduled only while votes are parked.
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn sweep_parked_votes(&self) -> Result<(), ActorError>;
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn retry_beacon_range_batch(&self) -> Result<(), ActorError>;
    /// Apply the fork schedule at the wall-clock epoch. Sent once at startup and
    /// then by its own timer for the next join, switch or leave.
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn advance_fork_schedule(&self) -> Result<(), ActorError>;
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn refresh_peer_scoring(&self) -> Result<(), ActorError>;
    /// Run validator custody when the wall clock has entered an epoch it has
    /// not run in yet. Beacon only, checked once a slot; see
    /// [`beacon::validator_custody::refresh`].
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn refresh_validator_custody(&self) -> Result<(), ActorError>;
    /// A validator custody run's blocking task is done: act on what it
    /// concluded. See [`beacon::validator_custody::finish`].
    #[allow(dead_code)] // sent by the run's blocking task
    fn validator_custody_computed(
        &self,
        epoch: u64,
        run: beacon::validator_custody::CustodyRun,
    ) -> Result<(), ActorError>;
    /// Re-ask the connected peers that are due for their `Status`; see
    /// [`peer_heads`].
    #[allow(dead_code)] // invoked via send_after, not called directly
    fn refresh_peer_status(&self) -> Result<(), ActorError>;
}

#[actor(protocol = P2PProtocol)]
impl P2PServer {
    #[send_handler]
    async fn handle_retry_block_fetch(
        &mut self,
        msg: p2p_protocol::RetryBlockFetch,
        _ctx: &Context<Self>,
    ) {
        req_resp::retry_block_fetch(self, msg.root, msg.after).await;
    }

    /// A by-root answer's blocks, hashed off the actor, are back: forward
    /// the requested block, or fail the attempt. Dropped if the fetch no
    /// longer waits on that request.
    #[send_handler]
    async fn handle_beacon_by_root_checked(
        &mut self,
        msg: p2p_protocol::BeaconByRootChecked,
        ctx: &Context<Self>,
    ) {
        req_resp::finish_beacon_blocks_by_root_response(
            self,
            msg.peer,
            msg.request_id,
            msg.requested_root,
            msg.block.map(|block| *block),
            msg.received,
            ctx,
        )
        .await;
    }

    /// A range answer's chain check, run off the actor, is back: forward the
    /// blocks it passed, or fail the request. Dropped if the range session
    /// that asked has ended since; one no session asked for is only
    /// forwarded.
    #[send_handler]
    async fn handle_beacon_range_chain_checked(
        &mut self,
        msg: p2p_protocol::BeaconRangeChainChecked,
        ctx: &Context<Self>,
    ) {
        req_resp::finish_beacon_blocks_by_range_response(
            self,
            msg.peer,
            msg.session,
            msg.blocks,
            msg.start_slot,
            msg.end_slot,
            msg.received,
            msg.checked,
            ctx,
        )
        .await;
    }

    /// A lean range answer's check, run off the actor, is back: as
    /// [`Self::handle_beacon_range_chain_checked`].
    #[send_handler]
    async fn handle_lean_range_checked(
        &mut self,
        msg: p2p_protocol::LeanRangeChecked,
        _ctx: &Context<Self>,
    ) {
        req_resp::finish_lean_blocks_by_range_response(
            self,
            msg.peer,
            msg.session,
            msg.blocks,
            msg.start_slot,
            msg.end_slot,
            msg.checked,
        )
        .await;
    }

    /// A range answer's envelopes are checked and forwarded: ask for the
    /// slots the answer stopped short of, or let range sync go on. The check
    /// runs on its own task, so the session that asked for them may have
    /// ended meanwhile (`end_range_session`), and a later one may be waiting
    /// on envelopes of its own, which this must neither release nor ask on
    /// behalf of.
    #[send_handler]
    async fn handle_resume_range_after_envelopes(
        &mut self,
        msg: p2p_protocol::ResumeRangeAfterEnvelopes,
        ctx: &Context<Self>,
    ) {
        req_resp::resume_range_after_envelopes(self, ctx, msg.session, msg.rest).await;
    }

    #[send_handler]
    async fn handle_retry_envelope_fetch(
        &mut self,
        msg: p2p_protocol::RetryEnvelopeFetch,
        _ctx: &Context<Self>,
    ) {
        let block_root = msg.block_root;
        // Same "might have completed during backoff" guard as
        // `handle_retry_block_fetch`.
        if !self.pending_envelope_requests.contains_key(&block_root) {
            trace!(%block_root, "Envelope fetch completed during backoff, skipping retry");
            return;
        }
        trace!(%block_root, "Retrying envelope fetch after backoff");
        if !fetch_envelope_from_peer(self, block_root).await {
            tracing::error!(%block_root, "Failed to retry envelope fetch, giving up");
            self.pending_envelope_requests.remove(&block_root);
        }
    }

    #[send_handler]
    async fn handle_retry_data_column_fetch(
        &mut self,
        msg: p2p_protocol::RetryDataColumnFetch,
        _ctx: &Context<Self>,
    ) {
        req_resp::handlers::retry_column_lookups(self, msg.lookups).await;
    }

    #[send_handler]
    async fn handle_column_answer_checked(
        &mut self,
        msg: p2p_protocol::ColumnAnswerChecked,
        ctx: &Context<Self>,
    ) {
        req_resp::handlers::settle_column_request(self, msg.report, ctx);
    }

    #[send_handler]
    async fn handle_range_columns_checked(
        &mut self,
        msg: p2p_protocol::RangeColumnsChecked,
        _ctx: &Context<Self>,
    ) {
        req_resp::handlers::settle_range_columns(self, msg.peer, msg.stay, &msg.verdicts);
    }

    #[send_handler]
    async fn handle_deferred_columns_checked(
        &mut self,
        msg: p2p_protocol::DeferredColumnsChecked,
        _ctx: &Context<Self>,
    ) {
        beacon::deferred_columns::settle(self, msg.block_root, msg.verdicts, msg.decides);
    }

    #[send_handler]
    async fn handle_retry_peer_redial(
        &mut self,
        msg: p2p_protocol::RetryPeerRedial,
        ctx: &Context<Self>,
    ) {
        let peer_id = msg.peer_id;
        if let Some(delay) = dial_bootnode(self, peer_id, Instant::now()).await {
            schedule_bootnode_dial(self, ctx, peer_id, delay);
        }
    }

    #[send_handler]
    async fn handle_sweep_peer_lifecycles(
        &mut self,
        _msg: p2p_protocol::SweepPeerLifecycles,
        ctx: &Context<Self>,
    ) {
        send_after(
            peer_lifecycle::SWEEP_INTERVAL,
            ctx.clone(),
            p2p_protocol::SweepPeerLifecycles,
        );
        self.sweep_peer_lifecycles_at(Instant::now());
    }

    #[send_handler]
    async fn handle_leave_expired_aggregator_subnets(
        &mut self,
        _msg: p2p_protocol::LeaveExpiredAggregatorSubnets,
        ctx: &Context<Self>,
    ) {
        send_after(
            AGGREGATOR_SUBNET_SWEEP_INTERVAL,
            ctx.clone(),
            p2p_protocol::LeaveExpiredAggregatorSubnets,
        );
        gossipsub::leave_expired_aggregator_subnets(self);
        gossipsub::prune_attestation_pool(self);
        gossipsub::prune_operation_pool(self);
        beacon::sync_committee::leave_expired_sync_committee_subnets(self);
        beacon::sync_committee::prune_sync_committee_pool(self);
    }

    #[send_handler]
    async fn handle_sweep_parked_votes(
        &mut self,
        _msg: p2p_protocol::SweepParkedVotes,
        ctx: &Context<Self>,
    ) {
        if beacon::verdict::sweep_parked_votes(self) {
            beacon::verdict::schedule_parked_vote_sweep(ctx);
        }
    }

    #[send_handler]
    async fn handle_advance_fork_schedule(
        &mut self,
        _msg: p2p_protocol::AdvanceForkSchedule,
        ctx: &Context<Self>,
    ) {
        let digest = self.wire.beacon().map(|wire| wire.fork_digest);
        if let Some(delay) = beacon::transition::advance(self) {
            send_after(delay, ctx.clone(), p2p_protocol::AdvanceForkSchedule);
        }
        // A switch is when every peer following the fork has joined the new
        // digest's topics, so what reached no peer before can now. It is also
        // when every `Status` this node holds stops saying anything: each peer
        // is asked again shortly, so that the ones that crossed go on counting
        // and the ones that did not are found now rather than at their next
        // refresh.
        if self.wire.beacon().map(|wire| wire.fork_digest) != digest {
            self.lifecycles.recheck_everyone(Instant::now());
            beacon::builder_market::publish_owed_proposer_preferences(self).await;
        }
    }

    #[send_handler]
    async fn handle_discover_peers(
        &mut self,
        _msg: p2p_protocol::DiscoverPeers,
        ctx: &Context<Self>,
    ) {
        // `P2P::spawn` schedules the first tick only with discovery on, so this
        // never returns. If it did, not rescheduling is what "off" means.
        let Some(target_peers) = self.discovery.as_ref().map(DiscoveryState::target_peers) else {
            return;
        };
        save_served_enr_on_tick(self, Instant::now());
        let tick = dial_tick(self, target_peers, Instant::now()).await;
        // Rescheduled on every path out of the tick, so nothing above can stop
        // the loop.
        let interval = next_dial_tick(self, target_peers, tick, Instant::now());
        send_after(interval, ctx.clone(), p2p_protocol::DiscoverPeers);
    }

    /// Rebuild the gossipsub topic scores from the head, once a slot. Beacon
    /// only: never scheduled on lean. See [`beacon::scoring::refresh`].
    #[send_handler]
    async fn handle_refresh_peer_scoring(
        &mut self,
        _msg: p2p_protocol::RefreshPeerScoring,
        ctx: &Context<Self>,
    ) {
        if let Some(wire) = self.wire.beacon() {
            let slot = Duration::from_millis(wire.config.slot_duration_ms);
            send_after(slot, ctx.clone(), p2p_protocol::RefreshPeerScoring);
        }
        beacon::scoring::refresh(self);
        // Riding the same once-a-slot tick: held column verdicts are
        // otherwise swept only when another is held or settled.
        beacon::deferred_columns::report_expired(self, Instant::now());
    }

    /// Check once a slot whether a new epoch's validator custody run is due.
    /// Beacon only: never scheduled on lean.
    #[send_handler]
    async fn handle_refresh_validator_custody(
        &mut self,
        _msg: p2p_protocol::RefreshValidatorCustody,
        ctx: &Context<Self>,
    ) {
        let Some(wire) = self.wire.beacon() else {
            return;
        };
        let slot = Duration::from_millis(wire.config.slot_duration_ms);
        send_after(slot, ctx.clone(), p2p_protocol::RefreshValidatorCustody);
        beacon::validator_custody::refresh(self, ctx);
    }

    /// A validator custody run's state read and computation, done off the
    /// actor, came back. A count it raised goes into the ENR at once.
    #[send_handler]
    async fn handle_validator_custody_computed(
        &mut self,
        msg: p2p_protocol::ValidatorCustodyComputed,
        _ctx: &Context<Self>,
    ) {
        if let Wire::Beacon(wire) = &mut self.wire {
            beacon::validator_custody::finish(wire, &self.store, msg.epoch, msg.run);
        }
        beacon::validator_custody::publish_enr_custody(self);
    }

    /// Re-ask the connected peers whose `Status` is an interval old, so the
    /// head each one reported at the handshake does not go stale while it
    /// stays connected. Ticks every slot and asks only that slot's share of
    /// the peers, so the requests are spread over the interval rather than
    /// sent to every peer at once. Both chains; see [`peer_heads`] for the
    /// pace.
    #[send_handler]
    async fn handle_refresh_peer_status(
        &mut self,
        _msg: p2p_protocol::RefreshPeerStatus,
        ctx: &Context<Self>,
    ) {
        send_after(
            status_refresh_tick(&self.store),
            ctx.clone(),
            p2p_protocol::RefreshPeerStatus,
        );
        self.refresh_due_peer_statuses().await;
    }

    /// The deadline of a range batch held back for custody, or the next look at
    /// one held back for import. The first is scheduled once, when the batch
    /// starts waiting; see [`RANGE_BATCH_CUSTODY_WAIT`]. One
    /// that outlives its session only re-checks: a later session's batch
    /// waits from its own start (`RangeSyncState::wait_for_custody`).
    #[send_handler]
    async fn handle_retry_beacon_range_batch(
        &mut self,
        _msg: p2p_protocol::RetryBeaconRangeBatch,
        ctx: &Context<Self>,
    ) {
        resume_held_range_batch(self, ctx).await;
    }

    /// Actor lifecycle hook: stop discovery, then save the served ENR one last
    /// time. discv5's IP voting can re-sign the record between the last dial
    /// tick and a graceful shutdown, and the next start takes its address and
    /// `seq` floor from what was saved; see [`save_served_enr`]. Stopping
    /// discovery first is what keeps a vote from landing after the save, when
    /// it stops within the 2 s [`DiscoveryState::stop_server`] waits for it.
    /// One that does not is left running, and the save goes ahead with the
    /// record as it stands, so a late vote can still race with it or follow
    /// it.
    #[stopped]
    async fn on_stopped(&mut self, _ctx: &Context<Self>) {
        if let Some(discovery) = self.discovery.as_ref() {
            discovery.stop_server().await;
        }
        save_served_enr(self);
    }
}

// --- Manual Handler impls for network-api messages ---

impl Handler<InitBlockChain> for P2PServer {
    async fn handle(&mut self, msg: InitBlockChain, _ctx: &Context<Self>) {
        self.blockchain = Some(msg.blockchain);
        info!("BlockChain protocol ref initialized");
    }
}

impl Handler<PublishBlock> for P2PServer {
    async fn handle(&mut self, msg: PublishBlock, _ctx: &Context<Self>) {
        publish_block(self, msg.block).await;
    }
}

impl Handler<PublishAttestation> for P2PServer {
    async fn handle(&mut self, msg: PublishAttestation, _ctx: &Context<Self>) {
        publish_attestation(self, msg.attestation).await;
    }
}

impl Handler<PublishAggregatedAttestation> for P2PServer {
    async fn handle(&mut self, msg: PublishAggregatedAttestation, _ctx: &Context<Self>) {
        publish_aggregated_attestation(self, msg.attestation).await;
    }
}

impl Handler<PublishBeaconAggregate> for P2PServer {
    async fn handle(&mut self, msg: PublishBeaconAggregate, _ctx: &Context<Self>) {
        publish_beacon_aggregate(self, msg.aggregate, msg.attesting_indices).await;
    }
}

impl Handler<PublishBeaconOperation> for P2PServer {
    async fn handle(&mut self, msg: PublishBeaconOperation, _ctx: &Context<Self>) {
        publish_beacon_operation(self, msg.operation).await;
    }
}

impl Handler<PublishBeaconBlock> for P2PServer {
    async fn handle(&mut self, msg: PublishBeaconBlock, _ctx: &Context<Self>) {
        publish_beacon_block(self, msg.block, msg.sidecars).await;
    }
}

impl Handler<PublishExecutionPayloadEnvelope> for P2PServer {
    async fn handle(&mut self, msg: PublishExecutionPayloadEnvelope, _ctx: &Context<Self>) {
        gossipsub::publish_execution_payload_envelope(self, *msg.envelope, msg.sidecars).await;
    }
}

impl Handler<PublishExecutionPayloadBid> for P2PServer {
    async fn handle(&mut self, msg: PublishExecutionPayloadBid, _ctx: &Context<Self>) {
        beacon::builder_market::publish_execution_payload_bid(self, msg.bid).await;
    }
}

impl Handler<PublishProposerPreferences> for P2PServer {
    async fn handle(&mut self, msg: PublishProposerPreferences, _ctx: &Context<Self>) {
        beacon::builder_market::publish_proposer_preferences(self, msg.preferences).await;
    }
}

impl Handler<PublishPayloadAttestationMessage> for P2PServer {
    async fn handle(&mut self, msg: PublishPayloadAttestationMessage, _ctx: &Context<Self>) {
        gossipsub::publish_payload_attestation_message(self, msg.message).await;
    }
}

impl Handler<SubscribeAttestationSubnets> for P2PServer {
    async fn handle(&mut self, msg: SubscribeAttestationSubnets, _ctx: &Context<Self>) {
        gossipsub::join_aggregator_subnets(self, msg.subnets);
    }
}

impl Handler<PublishSyncCommitteeMessage> for P2PServer {
    async fn handle(&mut self, msg: PublishSyncCommitteeMessage, _ctx: &Context<Self>) {
        beacon::sync_committee::publish_sync_committee_message(self, msg.subnet_ids, msg.message)
            .await;
    }
}

impl Handler<PublishSyncCommitteeMessageReporting> for P2PServer {
    async fn handle(
        &mut self,
        msg: PublishSyncCommitteeMessageReporting,
        _ctx: &Context<Self>,
    ) -> Vec<(u64, PublishOutcome)> {
        beacon::sync_committee::publish_sync_committee_message(self, msg.subnet_ids, msg.message)
            .await
    }
}

impl Handler<PublishSyncCommitteeContribution> for P2PServer {
    async fn handle(&mut self, msg: PublishSyncCommitteeContribution, _ctx: &Context<Self>) {
        beacon::sync_committee::publish_sync_committee_contribution(self, msg.contribution).await;
    }
}

impl Handler<PublishSyncCommitteeContributionReporting> for P2PServer {
    async fn handle(
        &mut self,
        msg: PublishSyncCommitteeContributionReporting,
        _ctx: &Context<Self>,
    ) -> PublishOutcome {
        beacon::sync_committee::publish_sync_committee_contribution(self, msg.contribution).await
    }
}

impl Handler<SubscribeSyncCommitteeSubnets> for P2PServer {
    async fn handle(&mut self, msg: SubscribeSyncCommitteeSubnets, _ctx: &Context<Self>) {
        beacon::sync_committee::join_sync_committee_subnets(self, msg.subnets);
    }
}

impl Handler<PublishBeaconAttestation> for P2PServer {
    async fn handle(&mut self, msg: PublishBeaconAttestation, _ctx: &Context<Self>) {
        publish_beacon_attestation(self, msg.subnet_id, msg.attestation).await;
    }
}

impl Handler<FetchBlock> for P2PServer {
    async fn handle(&mut self, msg: FetchBlock, _ctx: &Context<Self>) {
        fetch_missing(self, vec![msg.request]).await;
    }
}

impl Handler<FetchBlocks> for P2PServer {
    async fn handle(&mut self, msg: FetchBlocks, _ctx: &Context<Self>) {
        fetch_missing(self, msg.requests).await;
    }
}

impl Handler<CheckDataColumnSidecars> for P2PServer {
    async fn handle(&mut self, msg: CheckDataColumnSidecars, ctx: &Context<Self>) {
        match msg.origin {
            // Parked sidecars handed back once their block imported: their
            // arrival was recorded when they were parked.
            SidecarOrigin::Parked => beacon::deferred_columns::recheck(self, ctx, msg.sidecars),
            SidecarOrigin::ExecutionLayer => beacon::engine_columns::publish_and_forward(
                self,
                msg.sidecars,
                beacon::engine_columns::BuiltHere::ExecutionLayer,
            ),
            SidecarOrigin::Reconstruction => beacon::engine_columns::publish_and_forward(
                self,
                msg.sidecars,
                beacon::engine_columns::BuiltHere::Reconstruction,
            ),
        }
    }
}

impl Handler<BlockStateReady> for P2PServer {
    async fn handle(&mut self, msg: BlockStateReady, ctx: &Context<Self>) {
        beacon::verdict::release_parked_votes(self, ctx, msg.block_root);
    }
}

/// Ask for whatever each [`FetchRequest`] says is missing.
///
/// Every half is a by-root lookup with its own dedup and retry ladder, and a
/// request may name any of them. There is no by-range arm here: a caller on
/// the chain side has a root, not a span, and the span worth asking for is
/// the one this crate is already syncing, so
/// [`req_resp::request_beacon_data_columns_by_range`] rides every
/// `BeaconBlocksByRange` batch instead of waiting to be asked.
///
/// The column halves of all the requests are planned first and sent last, in
/// one [`ColumnBatch`]: each peer gets one `DataColumnsByRoot` request for
/// every block it is asked about here. A lone request is a batch of one,
/// sent at once like any other.
///
/// Requests naming one block are one ask for all their columns, since each
/// ask may end the block's lookup and start another: what the first planned
/// would be sent for a lookup nothing waits on.
async fn fetch_missing(server: &mut P2PServer, requests: Vec<FetchRequest>) {
    let mut missing: Vec<(H256, Vec<u64>)> = Vec::new();
    let mut asked_about: HashMap<H256, usize> = HashMap::new();
    for request in requests {
        let FetchRequest {
            block_root,
            needs_block,
            needs_envelope,
            columns,
        } = request;
        if needs_envelope {
            fetch_missing_envelope(server, block_root).await;
        }
        if needs_block {
            fetch_missing_block(server, block_root).await;
        }
        if columns.is_empty() {
            continue;
        }
        let index = *asked_about.entry(block_root).or_insert(missing.len());
        match missing.get_mut(index) {
            Some((_, merged)) => merged.extend(columns),
            None => missing.push((block_root, columns)),
        }
    }
    let mut batch = ColumnBatch::default();
    for (block_root, columns) in missing {
        server.unasked_columns.remove(&block_root);
        queue_missing_columns(server, block_root, columns, &mut batch);
        // Asked for again, so a wait that starts now starts anew.
        if let Some(pending) = server.pending_column_requests.get_mut(&block_root) {
            pending.unasked_since = None;
        }
    }
    send_column_batch(server, batch).await;
}

/// The by-root block half of a [`FetchRequest`].
async fn fetch_missing_block(server: &mut P2PServer, root: H256) {
    // Deduplicate - if already pending, ignore
    if server.pending_root_requests.contains_key(&root) {
        trace!(%root, "Block fetch already in progress, ignoring duplicate");
        return;
    }
    fetch_block_from_peer(server, root).await;
}

/// The by-root envelope half of a [`FetchRequest`].
async fn fetch_missing_envelope(server: &mut P2PServer, block_root: H256) {
    // The chain actor re-asks once per slot for every parent still missing its
    // envelope, so a root already in flight is the normal case, not a fault.
    if server.pending_envelope_requests.contains_key(&block_root) {
        trace!(%block_root, "Envelope fetch already in progress, ignoring duplicate");
        return;
    }
    fetch_envelope_from_peer(server, block_root).await;
}

/// The by-root column half of a [`FetchRequest`], planned into `batch`.
fn queue_missing_columns(
    server: &mut P2PServer,
    block_root: H256,
    columns: Vec<u64>,
    batch: &mut ColumnBatch,
) {
    // Same one-lookup-per-root rule as the block half, but merged rather
    // than dropped: the availability gate may re-ask for a root already
    // in flight with a wider column set than the first ask named, as
    // columns trickle in, and dropping the difference would rest on an
    // unenforced invariant that a re-ask is always a subset of what is
    // already pending. The requests already on the wire cannot be widened
    // after they were sent, so whatever none of them covers is asked for at
    // once, in a request of its own, unless a retry is already due to ask
    // for it. A column one of them does cover is left to that request.
    //
    // "In flight" has to mean it, though: an entry whose requests never
    // reported back would otherwise deduplicate this root against a lookup
    // that will never ask anything again. Past `STALE_COLUMN_LOOKUP` the
    // entry is dropped and this ask starts a lookup of its own.
    if let Some(pending) = server.pending_column_requests.get_mut(&block_root) {
        if pending.last_asked.elapsed() < STALE_COLUMN_LOOKUP {
            for column in columns {
                if !pending.columns.contains(&column) {
                    trace!(%block_root, column, "Merging a new column into an in-flight data column fetch");
                    pending.columns.push(column);
                }
            }
            if !pending.retry_due {
                queue_unasked_columns(server, block_root, batch);
            }
            return;
        }
        debug!(%block_root, "Replacing a data column lookup that stopped asking");
        server.pending_column_requests.remove(&block_root);
    }
    if !queue_column_lookup(server, block_root, columns.clone(), batch) {
        remember_unasked_columns(server, block_root, columns, Instant::now());
    }
}

/// How long [`P2PServer::unasked_columns`] keeps an entry: past the slot in
/// which the chain actor asks again for a block it still holds.
const UNASKED_COLUMNS_KEPT: Duration = Duration::from_secs(30);

/// Keep `columns` of `block_root`, waiting since `since`, for
/// [`ask_new_custodian`], beside the ones already kept: an ask for some of a
/// block's columns that reached nobody leaves the others waiting. An entry still
/// counts from when it was first made, so asks that keep failing, whether or not
/// a peer took them, do not keep it past [`UNASKED_COLUMNS_KEPT`].
pub(crate) fn remember_unasked_columns(
    server: &mut P2PServer,
    block_root: H256,
    columns: Vec<u64>,
    since: Instant,
) {
    let unasked = &mut server.unasked_columns;
    unasked.retain(|_, (since, _)| since.elapsed() < UNASKED_COLUMNS_KEPT);
    if since.elapsed() >= UNASKED_COLUMNS_KEPT {
        return;
    }
    let (_, kept) = unasked
        .entry(block_root)
        .or_insert_with(|| (since, Vec::new()));
    for column in columns {
        if !kept.contains(&column) {
            kept.push(column);
        }
    }
}

/// Ask for the missing columns nobody was asked for, among `learned`: columns
/// a connected peer has just said it keeps.
///
/// At startup the first lookup often comes before any custodian is known. It
/// ends there, and the chain actor's re-ask is up to a slot away.
///
/// Each peer sets this off once per column it announces, and what is asked for
/// is no longer unasked, so a peer cannot repeat a request by answering again.
pub(crate) async fn ask_new_custodian(server: &mut P2PServer, learned: &[u64]) {
    let mut wanted: Vec<(H256, Instant, Vec<u64>)> = Vec::new();
    server.unasked_columns.retain(|root, (since, columns)| {
        let now_kept: Vec<u64> = columns
            .extract_if(.., |column| learned.contains(column))
            .collect();
        let fresh = since.elapsed() < UNASKED_COLUMNS_KEPT;
        if fresh && !now_kept.is_empty() {
            wanted.push((*root, *since, now_kept));
        }
        // Kept while the ask is made even with no column left in it: if the
        // ask reaches nobody, the columns go back in with their wait running
        // from where it was.
        fresh
    });
    // A lookup still waiting on another request can have columns nobody was
    // asked for as well.
    let open: Vec<H256> = server
        .pending_column_requests
        .iter()
        .filter(|(_, pending)| {
            !pending.retry_due && pending.unasked().iter().any(|c| learned.contains(c))
        })
        .map(|(root, _)| *root)
        .collect();

    let mut batch = ColumnBatch::default();
    for root in open {
        queue_unasked_columns(server, root, &mut batch);
    }
    for (root, since, mut columns) in wanted {
        // Gossip may have delivered some since.
        if let Some(slot) = server.store.stored_block_slot(&root).ok().flatten()
            && let Ok(stored) = server.store.data_column_indices_for(slot, &root)
        {
            columns.retain(|column| !stored.contains(column));
        }
        if !columns.is_empty() {
            let running = server.pending_column_requests.contains_key(&root);
            queue_missing_columns(server, root, columns, &mut batch);
            if !running && let Some(pending) = server.pending_column_requests.get_mut(&root) {
                pending.unasked_since = Some(since);
            }
        }
    }
    send_column_batch(server, batch).await;
    server
        .unasked_columns
        .retain(|_, (_, columns)| !columns.is_empty());
}

// --- Manual Handler for swarm events ---

/// The slot the wall clock is in, on the store's time grid. Zero before
/// genesis.
///
/// The one p2p-wide answer: the builder market's gossip verdicts and the
/// peer-head tracker all read "now" through it. [`beacon::BeaconWire::wall_slot`]
/// is the same formula off the wire's copy of the config, for code that holds
/// a wire rather than a store.
pub(crate) fn wall_clock_slot(store: &Store) -> u64 {
    let grid = store.config().time_grid();
    unix_now_ms().saturating_sub(grid.genesis_time_ms()) / grid.milliseconds_per_slot.max(1)
}

/// The refresh timer's period: one slot, each tick asking that slot's share
/// of the peers that are due.
fn status_refresh_tick(store: &Store) -> Duration {
    // The same slot length `wall_clock_slot` divides by, floored the same way.
    Duration::from_millis(store.config().time_grid().milliseconds_per_slot.max(1))
}

/// The `Status` the periodic refresh sends, built once per refresh tick
/// however many peers it asks: on beacon, building one decodes the head
/// block.
enum RefreshStatus {
    Lean(Status),
    /// Built in v2, the superset; a peer that speaks only v1 gets it with
    /// `earliest_available_slot` dropped.
    Beacon(beacon::messages::StatusV2),
}

impl RefreshStatus {
    fn build(server: &mut P2PServer) -> Self {
        match server.beacon_status_v2() {
            Some(status) => Self::Beacon(status),
            None => Self::Lean(build_status(&server.store)),
        }
    }
}

impl P2PServer {
    /// The head slot: as the chain actor last published it
    /// (`Store::judged_head_slot`), or read from the head while it publishes
    /// none (before its first judgment, and while a beacon head names no
    /// stored block yet). On beacon, reading the head decodes the whole head
    /// block. The actor publishes it on every judgment, including once a
    /// wall-clock slot within a long import cascade, so a cascade still
    /// importing does not read here as a flat head.
    ///
    /// Read by the watermark expiry (both chains) and the beacon `Status`
    /// handlers. Lean's own `Status` handling reads `Store::head_slot` instead,
    /// a header read, to size its range requests on the head as it is at
    /// that moment.
    pub(crate) fn head_slot(&self) -> u64 {
        self.store
            .judged_head_slot()
            .unwrap_or_else(|| match self.store.chain() {
                Chain::Lean => self.store.head_slot(),
                Chain::Beacon => self.store.beacon_head().map_or(0, |(slot, _)| slot),
            })
    }

    /// This node's beacon `Status` in v2, shared by every inbound request, the
    /// handshake and the refresh: building one decodes the head block, and
    /// requests are not rate limited on the wire.
    ///
    /// Rebuilt whenever what it says can have changed: a new head root (a
    /// reorg within the slot included), a new finalized checkpoint, a new
    /// fork digest, and at least once a wall-clock slot. One built while the
    /// head root names no stored block yet (the anchor, before the fork
    /// choice inserts it) is not kept, since the block's arrival changes no
    /// part of the key. The head root and the finalized checkpoint are
    /// metadata reads; it is the head's slot that takes the decode. `None` on
    /// a lean node.
    pub(crate) fn beacon_status_v2(&mut self) -> Option<beacon::messages::StatusV2> {
        let wire = self.wire.beacon()?;
        let key = StatusKey {
            wall_slot: wall_clock_slot(&self.store),
            head: self.store.head().ok(),
            finalized: self.store.latest_finalized().ok(),
        };
        // A fork-digest switch within the slot counts too: a peer that
        // switched would take the old digest for another network.
        if let Some((built_from, status)) = &self.beacon_status
            && *built_from == key
            && status.fork_digest == beacon::transition::wall_clock_digest(wire, unix_now_ms())
        {
            return Some(status.clone());
        }
        let head = self.store.beacon_head();
        let status = beacon::handler::status_at_head(&self.store, wire, head);
        self.beacon_status = head.map(|_| (key, status.clone()));
        Some(status)
    }

    /// Drop [`Self::range_fetched_through`] back to the store's head once the
    /// head has stayed below it, without moving, for longer than the stall
    /// window (`SyncThresholds::stall_window`) counted from the first
    /// delivery since it last moved, whether or not a range session is still
    /// running.
    ///
    /// The watermark measures every later `Status` from the highest slot a
    /// range answer handed to the chain actor, which keeps a catch-up from
    /// fetching blocks still queued for import again. Blocks that never
    /// import (invalid ones, a fork the head did not follow) would otherwise
    /// keep it above the head for good, and an honest peer's head below it
    /// would never be synced from.
    ///
    /// The count starts at the first tick that sees blocks being handed over
    /// (a range session running, or the watermark moved since the last tick)
    /// after the head last moved, so the first batch gets a whole window to
    /// import; later deliveries do not restart it, since a whole window of
    /// them that has not moved the head is not importing. A head that is
    /// still importing moves. A gap between ticks counts as two slots at
    /// most (`HeadWatch::flat_for`), so a process that was paused does not
    /// find the window spent at its first tick after the resume, and a wall
    /// clock stepped back counts nothing, rather than stopping the count until
    /// it passes its old reading again. On a drop,
    /// the session running ends with its batch in flight, and the senders of
    /// the lowest batch the head never reached become suspects until the head
    /// passes what they handed over (see `PeerHeads::suspects`); batches
    /// above it could not connect without it, so their senders are not held
    /// to them. A batch is held to the end it was asked for unless the batch
    /// above shows its tail empty (`HeadWatch::note_delivery`). Each drop at
    /// the same head doubles the wait before the next one, so a head that
    /// cannot move at all re-fetches the gap ever more rarely.
    pub(crate) fn expire_range_watermark(&mut self, wall_slot: u64) {
        let head_slot = self.head_slot();
        // Peers whose blocks the head has reached served what they handed
        // over: that, not an answer merely reaching the chain actor, ends
        // their run of range failures. First, before a move back forgets the
        // deliveries or `flat_for`'s clean-up on a head move drops them, so
        // neither takes the credit away.
        for peer in self.head_watch.reached(head_slot) {
            self.peer_heads.note_range_success(&peer);
        }
        // Before anything below forgets the contradictions still waiting: one
        // whose block has imported is settled whatever became of the rest.
        peer_heads::fail_contradicted_peers(self);
        // A head that moved back below the watermark (an `INVALID` cut, a
        // reorg onto a shorter branch) leaves what was handed over above it
        // off the chain being followed: the watermark is no floor there any
        // more, and goes at once. So does a running session, whose cursor is
        // past the cut-out span and whose batch in flight would raise the
        // watermark again; and what was delivered above the head is nobody's
        // fault, so it is not held against its senders. Nothing is suspected
        // and the backoff is not counted.
        if self
            .head_watch
            .last_head()
            .is_some_and(|last| head_slot < last)
            && self.range_fetched_through > head_slot
        {
            debug!(
                head_slot,
                fetched_through = self.range_fetched_through,
                "The head moved back below the range watermark; lowering it"
            );
            self.range_fetched_through = head_slot;
            self.batches_awaiting_import.clear();
            self.contradictions.clear();
            self.end_range_session();
            self.head_watch.forget_deliveries();
        }
        // Blocks being handed over: a session running, or the watermark moved
        // since the last tick (a short session can start and end between
        // two), and only with blocks above the head to show for it. A session
        // that has delivered nothing yet, or the watermark seeded at the
        // anchor on startup, must not start the count the first real batch
        // would then be measured from.
        let watermark_moved = self.head_watch.watermark_moved(self.range_fetched_through);
        let above_head = self.range_fetched_through > head_slot;
        let delivering = above_head && (self.range_sync_state.is_some() || watermark_moved);
        if !above_head {
            self.head_watch.clear_delivery();
            // The head passed everything handed over, and these blocks are
            // still not imported: they were on no chain it follows.
            self.contradictions.clear();
        }
        peer_heads::fail_overdue_empty_answers(self, wall_slot);
        // Suspects the head has passed, or that have served their time.
        peer_heads::clear_suspects(self, head_slot, wall_slot);
        let flat_for = self.head_watch.flat_for(head_slot, wall_slot, delivering);
        let window = peer_heads::thresholds(&self.store).stall_window;
        if self.range_fetched_through <= head_slot || flat_for <= self.head_watch.patience(window) {
            return;
        }
        debug!(
            head_slot,
            fetched_through = self.range_fetched_through,
            flat_for,
            "Blocks handed over above the head never imported; fetching them again"
        );
        self.range_fetched_through = head_slot;
        self.batches_awaiting_import.clear();
        // Nor did the blocks that contradicted empty answers, which leaves
        // those answers unrefuted.
        self.contradictions.clear();
        // A session still running is fetching past blocks that never
        // imported, and its batch in flight would raise the watermark again:
        // both go, and an answer to that batch now matches no request (nor
        // to its envelope request, for the same blocks). Whoever handed over
        // the lowest batch the head never reached was not serving the chain
        // the head can follow, and is a suspect until the head passes what it
        // handed over; batches above it could not connect without it.
        self.end_range_session();
        let deliverers = self.head_watch.note_drop(head_slot, wall_slot);
        peer_heads::suspect(self, deliverers, wall_slot);
    }

    /// End the range session, with its requests in flight: an answer to one
    /// now matches no request, so it cannot raise the watermark again, and
    /// its envelope requests go too, being for the blocks given up on. The
    /// envelope gate and a batch held for custody belong to the session and
    /// go with it, so a later session starts with its gate open. Nor can
    /// anything of this one's that outlives it act on a later one: an
    /// envelope request names its session, and so does every release it
    /// leads to (its answer, its failure, and the check after the answer),
    /// and a custody deadline only re-checks a wait that runs from the later
    /// session's own start. A block request sent outside any session is not
    /// the session's, so it stays.
    pub(crate) fn end_range_session(&mut self) {
        self.range_sync_state = None;
        self.outbound_requests.retain(|_, kind| {
            !matches!(
                kind,
                PendingRequestKind::Range {
                    session: Some(_),
                    ..
                } | PendingRequestKind::EnvelopeRange { .. }
            )
        });
    }

    /// Hold `peers`, each with the last slot it answered empty, to `block`,
    /// handed over from those slots, once it imports; see [`Contradiction`].
    pub(crate) fn note_contradictions(&mut self, peers: Vec<(PeerId, u64)>, block: H256) {
        let contradiction = |(peer, through)| Contradiction {
            peer,
            through,
            block,
        };
        self.contradictions
            .extend(peers.into_iter().map(contradiction));
        let over = self.contradictions.len().saturating_sub(MAX_CONTRADICTIONS);
        self.contradictions.drain(..over);
    }

    /// Act on what each connected peer is due at `now`; see
    /// [`peer_lifecycle`].
    fn sweep_peer_lifecycles_at(&mut self, now: Instant) {
        let epoch = self.wire.beacon().map(|wire| {
            beacon::transition::epoch_at_ms(&wire.config, wire.genesis_time, unix_now_ms())
        });
        for due in self.lifecycles.sweep(now, epoch) {
            match due {
                peer_lifecycle::Due::Probe(peer) => self.probe_peer(peer),
                peer_lifecycle::Due::Recheck(peer) => self.ask_for_status(peer),
                peer_lifecycle::Due::Disconnect(peer, reason) => {
                    debug!(%peer, reason = reason.as_str(), "Disconnecting peer");
                    self.close_peer(peer);
                }
            }
        }
    }

    /// Close every connection `peer` holds now, and none it may open later.
    /// The close is counted here if nothing counted it yet; see
    /// [`PeerLifecycles::close_to_count`](peer_lifecycle::PeerLifecycles::close_to_count).
    pub(crate) fn close_peer(&mut self, peer: PeerId) {
        self.count_close(&peer);
        let connections = self.lifecycles.connections_of(&peer);
        if !connections.is_empty() {
            self.swarm_handle.disconnect(peer, connections);
        }
    }

    /// Count the close of `peer` under way, once.
    pub(crate) fn count_close(&mut self, peer: &PeerId) {
        if let Some(reason) = self.lifecycles.close_to_count(peer) {
            metrics::inc_peers_closed(reason.as_str());
        }
    }

    /// Ask `peer` something every peer on this chain answers: beacon's `Ping`,
    /// which carries nothing but a number, or lean's `Status`, the one request
    /// it has to ask with. Sent beside a `Status` already out: each probe
    /// counts towards the close, so each has to be one the peer was sent.
    fn probe_peer(&mut self, peer: PeerId) {
        match self.wire.beacon() {
            Some(wire) => {
                let ping = beacon::messages::Ping {
                    seq_number: wire.metadata_seq_number,
                };
                let connections = self.lifecycles.connections_of(&peer);
                self.swarm_handle.send_untracked(
                    peer,
                    connections,
                    Request::Ping(ping),
                    ReqRespProtocol::BeaconPing,
                );
            }
            None => self.send_status_request(peer),
        }
    }

    /// Ask `peer` for its `Status`, unless it is being asked already: the
    /// answers are read in the order the requests went out.
    fn ask_for_status(&mut self, peer: PeerId) {
        if !self.peer_heads.is_awaiting_answer(&peer) {
            self.send_status_request(peer);
        }
    }

    fn send_status_request(&mut self, peer: PeerId) {
        let (request, protocol) = match self.beacon_status_v2() {
            Some(status) => {
                let version = self.peer_heads.status_version(&peer);
                let status = beacon::handler::status_in_version(&status, version);
                let protocol = beacon::handler::status_protocol(version);
                (Request::Status(status), protocol)
            }
            None => (
                Request::LeanStatus(build_status(&self.store)),
                ReqRespProtocol::LeanStatus,
            ),
        };
        let wall_slot = wall_clock_slot(&self.store);
        self.peer_heads.begin_status_request(peer, wall_slot);
        let connections = self.lifecycles.connections_of(&peer);
        self.swarm_handle
            .send_untracked(peer, connections, request, protocol);
    }

    /// Re-ask this slot's share of the connected peers that are due for their
    /// `Status`; see [`peer_heads`]. The half of
    /// [`Self::handle_refresh_peer_status`] that needs no actor context.
    ///
    /// Asks a beacon peer that refused `status/2` in `status/1`, so it does not
    /// refuse (and is not retried) on every refresh.
    pub(crate) async fn refresh_due_peer_statuses(&mut self) {
        let wall_slot = wall_clock_slot(&self.store);
        self.refresh_due_peer_statuses_at(wall_slot).await;
    }

    /// [`Self::refresh_due_peer_statuses`] at `wall_slot`. Asks at most once
    /// a slot: the timer drifting so that it fires twice in one would
    /// otherwise ask two shares of the peers.
    pub(crate) async fn refresh_due_peer_statuses_at(&mut self, wall_slot: u64) {
        // Once a slot, the same cadence as the refresh: a report past its
        // lifetime is no longer evidence of where the network is, and a
        // watermark the head never reaches is no longer a floor.
        peer_heads::publish(self);
        self.expire_range_watermark(wall_slot);
        if !self.peer_heads.begin_refresh_slot(wall_slot) {
            return;
        }
        let interval = peer_heads::thresholds(&self.store).status_refresh_slots;
        let peers = self.peer_heads.due_for_refresh(
            self.connected_peers.keys().copied(),
            wall_slot,
            interval,
        );
        if peers.is_empty() {
            return;
        }
        let status = RefreshStatus::build(self);
        for peer in peers {
            // One request in flight per peer: no refresh until this is over.
            self.peer_heads.begin_status_request(peer, wall_slot);
            match &status {
                RefreshStatus::Beacon(v2) => {
                    let version = self.peer_heads.status_version(&peer);
                    let status = beacon::handler::status_in_version(v2, version);
                    beacon::handler::send_status(self, peer, status).await;
                }
                RefreshStatus::Lean(status) => {
                    let connections = self.lifecycles.connections_of(&peer);
                    self.swarm_handle
                        .send_request_over(
                            peer,
                            connections,
                            Request::LeanStatus(status.clone()),
                            ReqRespProtocol::LeanStatus,
                        )
                        .await;
                }
            }
        }
    }
}

impl Handler<WrappedSwarmEvent> for P2PServer {
    async fn handle(&mut self, msg: WrappedSwarmEvent, ctx: &Context<Self>) {
        match msg.0 {
            swarm_adapter::AdapterEvent::Swarm(event) => handle_swarm_event(self, event, ctx).await,
            swarm_adapter::AdapterEvent::Outbound(end) => {
                req_resp::handle_outbound_end(self, end, ctx).await;
            }
        }
    }
}

async fn handle_swarm_event(
    server: &mut P2PServer,
    event: SwarmEvent<BehaviourEvent>,
    ctx: &Context<P2PServer>,
) {
    match event {
        SwarmEvent::Behaviour(behaviour_event) => {
            handle_behaviour_event(server, behaviour_event, ctx).await;
        }
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id,
            endpoint,
            num_established,
            ..
        } => {
            let direction = ConnectionDirection::from(&endpoint);
            server.connection_opened(peer_id, connection_id, direction, Instant::now());
            if direction == ConnectionDirection::Outbound {
                dial_ended(server, &connection_id);
                server.bootnode_dials.settled(&peer_id);
            }
            // Read off the connection's own address rather than which one we
            // dialed: with both QUIC and TCP offered, libp2p races every
            // address in a dial and may connect over either. This is what
            // answers "did the TCP fallback actually help", as a metric because
            // the trace field alone is invisible at default verbosity.
            let transport = transport_label(endpoint.get_remote_address());
            metrics::inc_peer_connection_transport(direction.as_str(), transport);
            if num_established.get() == 1 {
                server.add_connected_peer(peer_id, direction, endpoint.get_remote_address());
                // Both chains send the handshake below; no refresh until it
                // is answered or fails.
                let wall_slot = wall_clock_slot(&server.store);
                server.peer_heads.begin_status_request(peer_id, wall_slot);
                server.refresh_peer_metrics();
                report_peer_connected(server, &peer_id, direction);
                let peer_count = server.connected_peers.len();
                metrics::notify_peer_connected(
                    server.resolve_node_name(Some(&peer_id)),
                    direction.as_str(),
                    "success",
                );
                // Compute the beacon status and its log fields first, so no
                // borrow of `server` is alive across the send. The cached
                // `Status`, as an inbound request gets: a burst of connections
                // would otherwise decode the head block once each.
                let beacon_status = server.beacon_status_v2().map(|status| {
                    let digest = hex::encode(status.fork_digest);
                    let status = beacon::handler::status_in_version(
                        &status,
                        beacon::handler::StatusVersion::V2,
                    );
                    (status, digest)
                });
                match beacon_status {
                    Some((status, digest)) => {
                        trace!(
                            %peer_id,
                            %direction,
                            %transport,
                            peer_count,
                            fork_digest = %digest,
                            "Peer connected"
                        );
                        beacon::handler::send_status(server, peer_id, status).await;
                        // Behind the handshake rather than in place of it: this
                        // is what tells us which columns the peer custodies, and
                        // an inbound peer has no ENR here to read a `cgc` from.
                        beacon::handler::request_metadata(server, peer_id).await;
                    }
                    None => {
                        let our_status = build_status(&server.store);
                        let our_finalized_slot = our_status.finalized.slot;
                        let our_head_slot = our_status.head.slot;
                        trace!(
                            %peer_id,
                            %direction,
                            %transport,
                            peer_count,
                            our_finalized_slot,
                            our_head_slot,
                            "Peer connected"
                        );
                        let connections = server.lifecycles.connections_of(&peer_id);
                        server
                            .swarm_handle
                            .send_request_over(
                                peer_id,
                                connections,
                                Request::LeanStatus(our_status),
                                ReqRespProtocol::LeanStatus,
                            )
                            .await;
                    }
                }
            } else {
                // A further connection to a peer already counted. Discovery
                // hears of it all the same: on beacon it is told of a peer at
                // its first outbound connection, which this one may be.
                report_peer_connected(server, &peer_id, direction);
                trace!(%peer_id, %direction, %transport, "Added peer connection");
            }
        }
        SwarmEvent::ConnectionClosed {
            peer_id,
            connection_id,
            endpoint,
            num_established,
            cause,
            ..
        } => {
            let closed_direction = ConnectionDirection::from(&endpoint);
            server.lifecycles.disconnected(&peer_id, &connection_id);
            let reason = match &cause {
                None => "remote_close",
                Some(err) => {
                    // Categorize disconnection reasons
                    let err_str = err.to_string().to_lowercase();
                    if err_str.contains("timeout")
                        || err_str.contains("timedout")
                        || err_str.contains("keepalive")
                    {
                        "timeout"
                    } else if err_str.contains("reset") || err_str.contains("connectionreset") {
                        "remote_close"
                    } else {
                        "error"
                    }
                }
            };
            let cause_label = disconnect_cause(cause.as_ref());
            if num_established == 0 {
                // Report the direction this peer was *counted* under, not the
                // one the last socket happened to carry. A peer may hold both
                // an inbound and an outbound connection, and whichever closes
                // last decides `closed_direction`; attributing the disconnect
                // to that would let the per-direction connect and disconnect
                // counters drift apart, and those counters are exactly what a
                // "peers held" figure gets derived from.
                let direction = server
                    .remove_connected_peer(&peer_id)
                    .unwrap_or(closed_direction);
                report_peer_disconnected(server, &peer_id);
                forget_discovered_peer(server, &peer_id);
                // Keeps the peer's suspicion and range-failure run: a reconnect
                // must not shed them (see `PeerHeads::forget`).
                peer_heads::forget(server, &peer_id);
                server.refresh_peer_metrics();
                let peer_count = server.connected_peers.len();
                metrics::notify_peer_disconnected(
                    server.resolve_node_name(Some(&peer_id)),
                    direction.as_str(),
                    reason,
                );
                // Charged here rather than on every closed connection, so this
                // totals to the same count as the metric above and the two can
                // be read against each other directly.
                metrics::inc_peer_disconnect_cause(direction.as_str(), cause_label);

                // `debug!` rather than the `trace!` below, and carrying the
                // cause itself: `cause_label` deliberately cannot name what an
                // `io_other` was, so this is the only place that answer exists.
                debug!(
                    %peer_id,
                    %direction,
                    %cause_label,
                    cause = ?cause,
                    "Peer connection closed"
                );
                trace!(
                    %peer_id,
                    %direction,
                    %reason,
                    peer_count,
                    "Peer disconnected"
                );

                // Schedule redial if this is a bootnode
                if server.bootnode_addrs.contains_key(&peer_id) {
                    schedule_bootnode_dial(server, ctx, peer_id, PEER_REDIAL_INTERVAL);
                    trace!(%peer_id, interval = ?PEER_REDIAL_INTERVAL, "Scheduled bootnode redial");
                }
            } else {
                // A `Status` request out to it may have gone with this
                // connection, and its failure will name a connection the peer
                // no longer holds: taken as over, so that the next one goes
                // out, over a connection that is left. At once, if the peer
                // still owes the one that keeps it here: the ordinary refresh
                // would come after its deadline.
                server.peer_heads.end_status_request(&peer_id);
                if server.lifecycles.owes_status(&peer_id) {
                    server.ask_for_status(peer_id);
                }
                // The peer stays, but discovery's report of it may not: on
                // beacon that report stands for its outbound connections.
                report_connection_closed(server, &peer_id, closed_direction);
                trace!(%peer_id, direction = %closed_direction, %reason, "Peer connection closed but other connections remain");
            }
        }
        // Refused by this node's own limits once its connection was up: a
        // refusal like one made before the dial went out, with its back-off,
        // not a peer that could not be reached.
        SwarmEvent::OutgoingConnectionError {
            connection_id,
            peer_id: Some(peer_id),
            error: libp2p::swarm::DialError::Denied { cause },
        } => {
            let denial = DialDenial::from(&cause);
            debug!(%peer_id, %cause, "Dial refused by this node's own limits");
            let denied = on_dial_denied(server, peer_id, connection_id, denial, Instant::now());
            if let Some(wait) = denied.redial_in {
                schedule_bootnode_dial(server, ctx, peer_id, wait);
            }
        }
        SwarmEvent::OutgoingConnectionError {
            connection_id,
            peer_id,
            error,
        } => {
            dial_ended(server, &connection_id);
            let result = if error.to_string().to_lowercase().contains("timed out") {
                "timeout"
            } else {
                "error"
            };
            metrics::notify_peer_connected(
                server.resolve_node_name(peer_id.as_ref()),
                "outbound",
                result,
            );
            debug!(?peer_id, %error, "Outgoing connection error");

            if let Some(pid) = peer_id {
                server.bootnode_dials.settled(&pid);
                // A dial that never establishes ends up here rather than in
                // `ConnectionClosed`, so this is the only place a peer we dialed
                // but never connected to can be forgotten. Gated on the peer
                // being gone: a *second* dial to an already-connected peer can
                // fail here (the bootnode redial path is one way), and dropping
                // a live peer's `attnets` would make `covered_subnets`
                // under-count subnets we do in fact cover.
                if !server.connected_peers.contains_key(&pid) {
                    forget_discovered_peer(server, &pid);
                }

                // Schedule redial if this was a bootnode
                if server.bootnode_addrs.contains_key(&pid)
                    && !server.connected_peers.contains_key(&pid)
                {
                    schedule_bootnode_dial(server, ctx, pid, PEER_REDIAL_INTERVAL);
                    trace!(%pid, "Scheduled bootnode redial after connection error");
                }
            }
        }
        SwarmEvent::IncomingConnectionError { peer_id, error, .. } => {
            // A connection our own limit refused is policy working, not a
            // fault. Once the cap is reached every further dial arrives here,
            // so counting these as errors would bury the real ones under the
            // steady rate of peers we are deliberately turning away, and warn
            // once per rejection while doing it. See `beacon::swarm::connection_limits`.
            if let Some(refusal) = inbound_refusal(&error) {
                metrics::notify_peer_connected(
                    server.resolve_node_name(peer_id.as_ref()),
                    "inbound",
                    refusal,
                );
                let peer_count = server.connected_peers.len();
                debug!(peer_count, refusal, %error, "Refused an inbound connection");
            } else {
                metrics::notify_peer_connected(
                    server.resolve_node_name(peer_id.as_ref()),
                    "inbound",
                    "error",
                );
                debug!(%error, "Incoming connection error");
            }
        }
        _ => {
            trace!(?event, "Ignored swarm event");
        }
    }
}

/// The `result` label of an inbound connection one of this node's own limits
/// refused, or `None` for one that failed by itself.
fn inbound_refusal(error: &libp2p::swarm::ListenError) -> Option<&'static str> {
    let libp2p::swarm::ListenError::Denied { cause } = error else {
        return None;
    };
    if cause
        .downcast_ref::<libp2p::connection_limits::Exceeded>()
        .is_some()
    {
        return Some("refused_at_capacity");
    }
    cause
        .downcast_ref::<AdmissionDenied>()
        .map(|_| "refused_prefix_full")
}

/// Have bootnode `peer_id` dialed in `delay`, unless it is already waiting to
/// be.
fn schedule_bootnode_dial(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
    peer_id: PeerId,
    delay: Duration,
) {
    if server.bootnode_dials.arm(peer_id) {
        send_after(
            delay,
            ctx.clone(),
            p2p_protocol::RetryPeerRedial { peer_id },
        );
    }
}

/// Dispatch one [`BehaviourEvent`], tagging every req/resp field's event with
/// the [`ReqRespProtocol`] variant that names it.
///
/// The tag is the whole of what each req/resp arm decides, so the match yields
/// it as a value and the one call that consumes it sits below, rather than
/// each arm repeating the call with a different constant.
///
/// Deliberately exhaustive, with no wildcard arm: `handle_swarm_event`'s own
/// catch-all would otherwise silently swallow a `BehaviourEvent` variant this
/// function forgot to name, for the same reason libp2p's `DialError`
/// conversion is matched exhaustively (see `DialOutcome`'s `From` impl in
/// `swarm_adapter.rs`). Adding a fifteenth [`ReqResp`] field forces this to
/// grow an arm rather than falling through unnoticed.
async fn handle_behaviour_event(
    server: &mut P2PServer,
    event: BehaviourEvent,
    ctx: &Context<P2PServer>,
) {
    let (protocol, event) = match event {
        // Registered for interop only; see `Behaviour`'s doc comment for why
        // its events are never read.
        BehaviourEvent::Identify(_) => return,
        // A deny from this behaviour already denied the connection at the
        // swarm level; nothing here needs to react to it a second time.
        BehaviourEvent::ConnectionLimits(_) | BehaviourEvent::Admission(_) => return,
        BehaviourEvent::Gossipsub(libp2p::gossipsub::Event::Message {
            propagation_source,
            message_id,
            message,
        }) => {
            return gossipsub::handle_gossip_message(
                server,
                ctx,
                propagation_source,
                message_id,
                message,
            )
            .await;
        }
        // A peer joined a topic: it may cover a subnet this node is short of,
        // and proposer preferences whose publish found no peer on it go out
        // now. The second is how a publish waits for a peer.
        BehaviourEvent::Gossipsub(libp2p::gossipsub::Event::Subscribed { peer_id, topic }) => {
            server.peer_joined_topic(peer_id, topic.as_str());
            return beacon::builder_market::on_peer_subscribed(server, topic.as_str()).await;
        }
        BehaviourEvent::Gossipsub(libp2p::gossipsub::Event::Unsubscribed { peer_id, topic }) => {
            return server.peer_left_topic(&peer_id, topic.as_str());
        }
        BehaviourEvent::Gossipsub(_) => return,
        BehaviourEvent::ReqResp(event) => event.into_tagged(),
    };

    req_resp::handle_req_resp_message(server, protocol, event, ctx).await;
}

// --- Node identity helpers ---

/// Derive each entry's `PeerId` from its secp256k1 private key.
///
/// Drops entries whose key fails to parse, with a `warn!` per drop.
pub fn derive_peer_ids(names_and_privkeys: HashMap<String, [u8; 32]>) -> HashMap<PeerId, String> {
    names_and_privkeys
        .into_iter()
        .filter_map(|(name, mut privkey)| {
            match secp256k1::SecretKey::try_from_bytes(&mut privkey) {
                Ok(privkey) => {
                    let pubkey = Keypair::from(secp256k1::Keypair::from(privkey)).public();
                    Some((PeerId::from_public_key(&pubkey), name))
                }
                Err(err) => {
                    warn!(%name, %err, "Skipping node-name registry entry: invalid secp256k1 privkey");
                    None
                }
            }
        })
        .collect()
}

// --- Bootnode parsing ---

/// [`Clone`] so one parse of the bootnode file can serve both `build_swarm` and
/// discovery: every field is plain data, and cloning beats reading the file twice.
#[derive(Clone, Debug)]
pub struct Bootnode {
    pub(crate) ip: IpAddr,
    /// The libp2p QUIC port, when the ENR advertises one or the bootnode is a
    /// `/udp/<port>/quic-v1` multiaddr.
    ///
    /// `None` for a record that does not advertise one. See
    /// [`Bootnode::tcp_port`] for the other transport that can still make such
    /// a record dialable: every beacon-chain bootnode published today is
    /// exactly that case, `tcp` and `udp` but no `quic`.
    pub(crate) quic_port: Option<u16>,
    /// The libp2p TCP port, when the ENR advertises one or the bootnode is a
    /// `/tcp/<port>` multiaddr.
    ///
    /// `None` for the ENRs lean-quickstart generates today, which carry only
    /// `ip`/`quic`/`secp256k1`. Every published mainnet beacon-chain bootnode
    /// carries this instead of `quic`, which is what makes them statically
    /// dialable now that the swarm speaks both transports.
    pub(crate) tcp_port: Option<u16>,
    /// The discv5 UDP port, when the ENR advertises one or the bootnode is a
    /// bare `/udp/<port>` multiaddr.
    ///
    /// `None` for the ENRs lean-quickstart generates today, which carry only
    /// `ip`/`quic`/`secp256k1`. Such a bootnode is still dialed statically over
    /// QUIC or TCP; it just cannot seed the discv5 routing table.
    pub(crate) udp_port: Option<u16>,
    pub(crate) public_key: PublicKey,
    /// The `eth2` and `nfd` entries of its record, when it was given as one.
    /// A bootnode is dialed by this node whether or not discovery runs, so
    /// this is what has one whose record disagrees about the next fork asked
    /// for its `Status` again at the boundary, as a discovered peer is.
    pub(crate) fork: Option<(EnrForkId, Option<ForkDigest>)>,
}

impl Bootnode {
    /// The peer id this bootnode is dialed and merged under.
    pub fn peer_id(&self) -> PeerId {
        PeerId::from_public_key(&self.public_key)
    }

    /// This bootnode as a discv5 seed, or `None` when it has no `udp` port (or
    /// a key discv5 cannot use) and therefore cannot be reached by discovery.
    ///
    /// `tcp_port` carries this bootnode's real TCP port when it has one, now
    /// that ethlambda dials TCP too; it is `0` only when the bootnode has none,
    /// which ethrex reads as "no TCP listener".
    pub(crate) fn as_discovery_node(&self) -> Option<ethrex_p2p::types::Node> {
        let udp_port = self.udp_port?;
        // libp2p and ethrex hold the same key in different representations:
        // ethrex wants the 65-byte uncompressed SEC1 form with its leading 0x04
        // tag stripped.
        let uncompressed = self
            .public_key
            .clone()
            .try_into_secp256k1()
            .ok()?
            .to_bytes_uncompressed();
        // `Node::from_enr` would compute the same identity from the record, but
        // it falls back to `tcp` when `udp` is absent, which would seed a
        // tcp-only bootnode under a port discv5 does not listen on.
        Some(ethrex_p2p::types::Node::new(
            self.ip,
            udp_port,
            self.tcp_port.unwrap_or(0),
            ethrex_common::H512::from_slice(&uncompressed[1..]),
        ))
    }
}

/// Decode `enr:`-prefixed records into usable bootnodes.
///
/// Records that cannot be decoded, or that lack an IP, a public key or any
/// dialable port at all, are skipped with a warning rather than aborting
/// startup: one malformed entry in the bootnode file should not stop the node
/// from booting. A record carrying only one of `quic`, `tcp` and `udp` is kept,
/// since each is useful on its own.
pub fn parse_enrs(enrs: Vec<String>) -> Vec<Bootnode> {
    let configured = enrs.len();
    let bootnodes: Vec<Bootnode> = enrs
        .into_iter()
        .filter_map(|enr_str| {
            parse_enr(&enr_str)
                .inspect_err(
                    |reason| warn!(%reason, enr = %enr_str, "Skipping unusable bootnode ENR"),
                )
                .ok()
        })
        .collect();
    // Each rejection above already warned, but a list where *every* entry is
    // unusable contributes nothing, which otherwise looks identical to having
    // configured none at all. Worded for the list, not the node: `beacon` adds
    // its own `--bootnodes` entries to this one, so an empty result here need
    // not leave the node with no bootnodes.
    if bootnodes.is_empty() && configured > 0 {
        warn!(configured, "No bootnode ENR in this list could be used");
    }
    bootnodes
}

fn parse_enr(enr_str: &str) -> Result<Bootnode, String> {
    let stripped = enr_str
        .strip_prefix("enr:")
        .ok_or_else(|| "missing enr: prefix".to_string())?;
    let decoded = ethrex_common::base64::decode(stripped.as_bytes());
    let record = NodeRecord::decode(&decoded).map_err(|err| format!("RLP decode failed: {err}"))?;

    let public_key = read_public_key(record.pairs())
        .ok_or_else(|| "node record missing or malformed public key".to_string())?;

    let mut endpoints = EnrEndpoints::of(&record).iter().peekable();
    if endpoints.peek().is_none() {
        return Err("node record missing IP address".to_string());
    }

    // A bootnode is kept at one address: IPv4 when the record names both, unless
    // only the IPv6 one has a port.
    //
    // Its ports are independently optional. A record with no dialable `quic`
    // entry is not an error: it may still advertise `tcp`, the transport every
    // published beacon-chain bootnode advertises, and even a record with neither
    // is worth keeping as a discv5 seed. Keep it and let `build_swarm` skip it
    // when it picks static dial targets. But one with none of `quic`, `tcp` and
    // `udp`, a `0` counting as none, is reachable by nothing we speak: it can be
    // neither dialed nor seeded. Drop it here rather than carry a contact no
    // code path can use.
    let endpoint = endpoints
        .find(|endpoint| endpoint.is_dialable() || endpoint.udp_port.is_some())
        .ok_or_else(|| "node advertises none of quic, tcp, or udp".to_string())?;

    Ok(Bootnode {
        ip: endpoint.ip,
        quic_port: endpoint.quic_port,
        tcp_port: endpoint.tcp_port,
        udp_port: endpoint.udp_port,
        public_key: public_key.into(),
        fork: crate::discovery::admission::record_fork(&record),
    })
}

/// Read one `--bootnodes` entry: an ENR, with or without its `enr:` prefix, or
/// a libp2p multiaddr, the two forms Lighthouse's `--boot-nodes` takes. ENRs
/// are URL-safe base64 and never contain `/`, so a leading `/` is what tells
/// the two apart.
///
/// A multiaddr names one transport, so it sets one port: `/tcp/<port>` is a
/// TCP dial target, `/udp/<port>/quic-v1` a QUIC one, and a bare `/udp/<port>`
/// a discv5 contact, which is how Lighthouse reads a UDP multiaddr. Lighthouse
/// asks that contact for its ENR before using it; here the key in the peer id
/// is all discv5 needs, so it is seeded directly, with no round trip.
///
/// Two departures from Lighthouse, both deliberate:
/// - `/p2p/<peer id>` is required. Lighthouse dials a TCP multiaddr without one
///   anonymously, but a bootnode here is keyed by its peer id (merging its dial
///   addresses, skipping our own entry, redialing it) and seeds discv5 with the
///   key the id embeds, so an anonymous entry has no place to go.
/// - QUIC multiaddrs are dialed. Lighthouse's multiaddr bootnodes dial TCP only;
///   this node prefers QUIC wherever a peer offers it.
///
/// `/dns*` is refused: a [`Bootnode`] holds an address, and the swarm has no
/// DNS transport to resolve a name with. So is an IPv6 entry, of either form,
/// that is only a discv5 contact when `discovery_ip`, the address the caller
/// binds discovery to, is IPv4. Unlike [`parse_enrs`], a bad entry is an error
/// rather than a warning, since an operator typed it on the command line.
pub fn parse_bootnode(entry: &str, discovery_ip: IpAddr) -> Result<Bootnode, String> {
    let entry = entry.trim();
    if entry.is_empty() {
        return Err("empty bootnode entry".to_string());
    }
    let bootnode = if entry.starts_with('/') {
        parse_bootnode_multiaddr(entry)?
    } else if entry.starts_with("enr:") {
        parse_enr(entry).map_err(|reason| format!("invalid ENR: {reason}"))?
    } else {
        // Without the prefix the entry could equally be a mistyped address
        // (say `1.2.3.4:9000`), so say both readings failed rather than report
        // a bare RLP error for an entry that was never meant as an ENR.
        parse_enr(&format!("enr:{entry}")).map_err(|reason| {
            format!("neither a multiaddr (those start with /) nor a valid ENR: {reason}")
        })?
    };

    // A discv5 contact and nothing else, at an IPv6 address, cannot be reached
    // from discovery bound to IPv4: an IPv4 socket cannot send to an IPv6
    // address. Refused for the reason a non-secp256k1 discv5 contact is (see
    // `parse_bootnode_multiaddr`): nothing could use it. An IPv6 entry with a
    // QUIC or TCP port is kept, since the swarm dials it, not the discovery
    // socket. The other mismatch, an IPv4 contact for discovery bound to IPv6,
    // is let through: a `::` socket is dual-stack unless the host's default
    // says otherwise (Linux's is), and then it reaches IPv4 too.
    if discovery_ip.is_ipv4()
        && bootnode.ip.is_ipv6()
        && bootnode.quic_port.is_none()
        && bootnode.tcp_port.is_none()
    {
        return Err(format!(
            "an IPv6 bootnode with only a discv5 (udp) port cannot be reached: discovery \
             is bound to IPv4 ({discovery_ip}), so give its IPv4 address"
        ));
    }
    Ok(bootnode)
}

/// The multiaddr half of [`parse_bootnode`], walked component by component so
/// that anything after the one transport and the peer id is refused rather
/// than ignored.
fn parse_bootnode_multiaddr(entry: &str) -> Result<Bootnode, String> {
    const EXPECTED_TRANSPORT: &str = "expected /tcp/<port>, /udp/<port>/quic-v1 or /udp/<port>";

    enum Transport {
        Quic,
        Tcp,
        Discv5,
    }

    let addr: Multiaddr = entry
        .parse()
        .map_err(|err| format!("invalid multiaddr: {err}"))?;
    let mut components = addr.iter().peekable();

    let ip = match components.next() {
        Some(Protocol::Ip4(ip)) => IpAddr::V4(ip),
        Some(Protocol::Ip6(ip)) => IpAddr::V6(ip),
        Some(Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_)) => {
            return Err("DNS multiaddrs are not supported, use /ip4 or /ip6".to_string());
        }
        Some(other) => {
            return Err(format!(
                "multiaddr must start with /ip4 or /ip6, not {other}"
            ));
        }
        None => return Err("empty multiaddr".to_string()),
    };

    let (transport, port) = match components.next() {
        Some(Protocol::Tcp(port)) => (Transport::Tcp, port),
        Some(Protocol::Udp(port)) => match components.peek() {
            Some(Protocol::QuicV1) => {
                components.next();
                (Transport::Quic, port)
            }
            Some(Protocol::Quic) => {
                return Err("draft-29 QUIC (/quic) is not spoken, use /quic-v1".to_string());
            }
            _ => (Transport::Discv5, port),
        },
        Some(Protocol::P2p(_)) | None => {
            return Err(format!(
                "multiaddr names no transport; {EXPECTED_TRANSPORT}"
            ));
        }
        Some(other) => {
            return Err(format!(
                "unsupported transport {other}; {EXPECTED_TRANSPORT}"
            ));
        }
    };
    let port = dialable_port(port).ok_or_else(|| "port 0 is not dialable".to_string())?;

    let peer_id = match components.next() {
        Some(Protocol::P2p(peer_id)) => peer_id,
        Some(other) => {
            return Err(format!(
                "unsupported {other} after the transport; expected /p2p/<peer id>"
            ));
        }
        None => {
            return Err(
                "missing /p2p/<peer id>: a bootnode is keyed by its peer id and \
                 seeds discv5 with the public key in it, so an address without one is refused"
                    .to_string(),
            );
        }
    };
    if let Some(extra) = components.next() {
        return Err(format!("unexpected {extra} after /p2p/<peer id>"));
    }

    let mut bootnode = Bootnode {
        ip,
        quic_port: None,
        tcp_port: None,
        udp_port: None,
        public_key: embedded_public_key(&peer_id)?,
        fork: None,
    };
    match transport {
        Transport::Quic => bootnode.quic_port = Some(port),
        Transport::Tcp => bootnode.tcp_port = Some(port),
        Transport::Discv5 => bootnode.udp_port = Some(port),
    }

    // A bare UDP address is only a discv5 contact, and discv5 takes secp256k1
    // keys alone: with any other key nothing could use the entry, and
    // `parse_enr` likewise drops a record nothing can use.
    if bootnode.udp_port.is_some() && bootnode.as_discovery_node().is_none() {
        return Err(
            "a /udp/<port> bootnode is a discv5 contact and needs a secp256k1 peer id".to_string(),
        );
    }
    Ok(bootnode)
}

/// The public key a peer id carries inline.
///
/// libp2p inlines a key of up to 42 encoded bytes (secp256k1, ed25519) under
/// the identity multihash and hashes a longer one (RSA) with sha256, which
/// keeps no key to read back.
///
/// The key must also re-encode to the id it came from. The protobuf decoder
/// takes its two fields in either order, so a hand-built id can embed a valid
/// key and still not be that key's id. [`Bootnode`] keeps only the key, so the
/// node would dial and log the key's canonical id instead of the one typed.
fn embedded_public_key(peer_id: &PeerId) -> Result<PublicKey, String> {
    const IDENTITY_MULTIHASH_CODE: u64 = 0;
    let multihash: &libp2p::multihash::Multihash<64> = peer_id.as_ref();
    if multihash.code() != IDENTITY_MULTIHASH_CODE {
        return Err(
            "peer id does not embed its public key (it is a hash, as for an RSA key)".to_string(),
        );
    }
    let key = PublicKey::try_decode_protobuf(multihash.digest())
        .map_err(|err| format!("peer id embeds no decodable public key: {err}"))?;
    if PeerId::from_public_key(&key) != *peer_id {
        return Err("peer id is not the canonical encoding of the key it embeds".to_string());
    }
    Ok(key)
}

// --- Utility functions ---

/// Every address worth trying for one peer, from whichever of its two ports are
/// present.
///
/// Empty when neither is, which is a discv5-only seed: it can still answer
/// FINDNODE, but there is nothing for the swarm to dial.
///
/// The order *is* the preference, and `quic` leads it. libp2p starts
/// `dial_concurrency_factor` of these at a time, which
/// [`DIAL_ADDRESS_CONCURRENCY`] pins to one, so a peer's `tcp` address is
/// reached only once the QUIC attempt ahead of it has failed. Under the default
/// factor both went into one `FuturesUnordered` and the faster handshake won,
/// which sounds neutral and is not: TCP won most of those races and every win
/// was another mplex connection.
///
/// Shared by both dial paths, so a change to what counts as dialable cannot
/// apply to static bootnodes and discovered peers differently: static bootnodes
/// in [`build_swarm`] and discovered peers in
/// [`admission::admit`](discovery::admission).
pub(crate) fn dial_addrs(
    ip: IpAddr,
    quic_port: Option<u16>,
    tcp_port: Option<u16>,
    peer_id: PeerId,
) -> Vec<Multiaddr> {
    let mut addrs = Vec::with_capacity(2);
    if let Some(port) = quic_port {
        addrs.push(quic_multiaddr(ip, port, peer_id));
    }
    if let Some(port) = tcp_port {
        addrs.push(tcp_multiaddr(ip, port, peer_id));
    }
    addrs
}

/// Static dial targets, one entry per peer id, merged across duplicate bootnode
/// entries. Also reports how many entries named no dialable transport at all.
///
/// Two entries can name one peer: the same ENR pasted twice, or an old and a new
/// record for a single secp256k1 key. `parse_enrs` does not dedup, and
/// `DialOpts::peer_id` dials under the default `DisconnectedAndNotDialing`
/// condition, so a second dial to a peer already being dialed is refused
/// outright.
///
/// Merging before dialing rather than while dialing is what puts every address
/// into the one attempt the peer gets. Dialing per entry would take only the
/// first entry's addresses: with a stale QUIC-only record listed ahead of a
/// newer one carrying a live TCP port, startup would race a dead address alone,
/// burn the full connect timeout, and reach the live one only on the redial.
fn merge_bootnode_dial_addrs(
    bootnodes: Vec<Bootnode>,
    local_peer_id: PeerId,
) -> (HashMap<PeerId, Vec<Multiaddr>>, usize) {
    let mut merged: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
    let mut undialable = 0usize;
    for bootnode in bootnodes {
        let peer_id = bootnode.peer_id();
        if peer_id == local_peer_id {
            continue;
        }
        let addrs = bootnode_dial_addrs(&bootnode, peer_id);
        if addrs.is_empty() {
            // Discovery-only seed: reachable over discv5, but with no QUIC or
            // TCP port there is nothing for the swarm to dial.
            undialable += 1;
            debug!(%peer_id, ip = %bootnode.ip, "Bootnode advertises no dialable transport, discv5 seed only");
            continue;
        }
        match merged.entry(peer_id) {
            Entry::Occupied(mut known) => {
                debug!(
                    %peer_id,
                    ip = %bootnode.ip,
                    "Bootnode list names this peer more than once, merging its addresses"
                );
                let known = known.get_mut();
                for addr in addrs {
                    if !known.contains(&addr) {
                        known.push(addr);
                    }
                }
            }
            Entry::Vacant(unknown) => {
                unknown.insert(addrs);
            }
        }
    }
    (merged, undialable)
}

/// Dial targets for a static bootnode. See [`dial_addrs`].
pub(crate) fn bootnode_dial_addrs(bootnode: &Bootnode, peer_id: PeerId) -> Vec<Multiaddr> {
    dial_addrs(bootnode.ip, bootnode.quic_port, bootnode.tcp_port, peer_id)
}

/// The address of a libp2p QUIC listener, as [`dial_addrs`] spells it.
///
/// Infallible: `with_p2p` only rejects a multiaddr that already carries a `p2p`
/// component, and this one is built fresh.
pub(crate) fn quic_multiaddr(ip: IpAddr, quic_port: u16, peer_id: PeerId) -> Multiaddr {
    Multiaddr::empty()
        .with(ip.into())
        .with(Protocol::Udp(quic_port))
        .with(Protocol::QuicV1)
        .with_p2p(peer_id)
        .expect("a freshly built multiaddr carries no p2p component")
}

/// The address of a libp2p TCP listener, the fallback path for a peer whose
/// advertised `quic` entry does not answer.
///
/// Infallible for the same reason [`quic_multiaddr`] is.
pub(crate) fn tcp_multiaddr(ip: IpAddr, tcp_port: u16, peer_id: PeerId) -> Multiaddr {
    Multiaddr::empty()
        .with(ip.into())
        .with(Protocol::Tcp(tcp_port))
        .with_p2p(peer_id)
        .expect("a freshly built multiaddr carries no p2p component")
}

/// Which side opened a connection.
///
/// Carried per peer rather than derived where needed, because the two are not
/// interchangeable and only one of them is ours to choose. Inbound supply on
/// mainnet is effectively unbounded and arrives with no say in who it is; an
/// outbound peer is one this node picked, which is the only lever it has on its
/// own custody-column coverage. Mixing the two into a single count is what lets
/// inbound demand quietly crowd the dial loop out of its own reservation, so the
/// direction is kept alongside the peer. See
/// [`beacon::swarm::connection_limits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionDirection {
    /// The remote dialed us.
    Inbound,
    /// We dialed the remote.
    Outbound,
}

/// `remote` ending in `/p2p/<peer_id>`, the form the Beacon API's
/// `last_seen_p2p_address` takes.
///
/// Only the last component counts: an address can name another peer earlier
/// on (a relay, in `/p2p/<relay>/p2p-circuit`), so a `/p2p` somewhere in it
/// does not mean it already names this one. A trailing `/p2p` naming a
/// different peer is replaced, since the address is reported as this peer's.
fn peer_p2p_address(remote: &Multiaddr, peer_id: PeerId) -> Multiaddr {
    let mut address = remote.clone();
    let tail = address.iter().last();
    let names_this_peer = matches!(tail, Some(Protocol::P2p(id)) if id == peer_id);
    let names_another = matches!(tail, Some(Protocol::P2p(_)));
    if names_this_peer {
        return address;
    }
    if names_another {
        address.pop();
    }
    address.push(Protocol::P2p(peer_id));
    address
}

impl From<ConnectionDirection> for PeerDirection {
    fn from(direction: ConnectionDirection) -> Self {
        match direction {
            ConnectionDirection::Inbound => Self::Inbound,
            ConnectionDirection::Outbound => Self::Outbound,
        }
    }
}

impl ConnectionDirection {
    /// The label this direction carries in metrics and logs.
    ///
    /// The two strings are leanMetrics-specified label values on
    /// `lean_peer_connection_events_total`, so they are fixed, not cosmetic.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }
}

impl fmt::Display for ConnectionDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&libp2p::core::ConnectedPoint> for ConnectionDirection {
    fn from(endpoint: &libp2p::core::ConnectedPoint) -> Self {
        if endpoint.is_dialer() {
            Self::Outbound
        } else {
            Self::Inbound
        }
    }
}

/// "quic" or "tcp", read off which protocol the connection's own multiaddr
/// carries. `"unknown"` is unreachable in practice: every address this swarm
/// ever connects over came from one of the two transports it was built with,
/// but a swarm event is not proof of that, so this stays total rather than
/// panicking on a shape it does not expect.
fn transport_label(addr: &Multiaddr) -> &'static str {
    for protocol in addr.iter() {
        match protocol {
            Protocol::Quic | Protocol::QuicV1 => return "quic",
            Protocol::Tcp(_) => return "tcp",
            _ => {}
        }
    }
    "unknown"
}

/// What ended a connection, as the label
/// [`metrics::inc_peer_disconnect_cause`] counts it under.
///
/// Read off the `ConnectionError` variant and the error types inside it,
/// rather than sniffed out of the whole `Display` string the way the
/// leanMetrics-specified `reason` beside it still has to be. That string test
/// is why nine closes in ten on a mainnet follower read only `error`: it looks
/// for "timeout" and "reset" and calls everything else a fault, and a peer
/// hanging up on us produces neither word.
///
/// `clean_close` is `None`, which libp2p reports when a connection ended with
/// no error at all. For a beacon peer that is the ordinary shape of a
/// deliberate disconnect, so it should be read against `lean_peer_goodbye_total`
/// rather than on its own.
///
/// An I/O close's kind is rarely the answer on its own. `StreamMuxerBox` wraps
/// every muxer error in `io::Error::other`, so almost every close arrives as
/// `ErrorKind::Other` with the muxer's own error behind it, and that inner
/// error is read by downcasting to the two muxers this node runs; see
/// [`io_disconnect_cause`].
///
/// `io_other` is the residue: an I/O error that is neither one of the kinds
/// below nor one of those two muxers' errors. It should stay near empty; a
/// rise means a close shape this function does not know yet, and the `debug!`
/// at the call site prints the full cause for exactly that case.
///
/// Matched exhaustively on purpose. `ConnectionError` is not `#[non_exhaustive]`,
/// so a new variant upstream should fail this build rather than quietly join
/// the residue.
fn disconnect_cause(cause: Option<&ConnectionError>) -> &'static str {
    match cause {
        None => "clean_close",
        Some(ConnectionError::KeepAliveTimeout) => "keep_alive_timeout",
        Some(ConnectionError::IO(err)) => io_disconnect_cause(err),
    }
}

/// The label for an I/O close: its kind when that names something, otherwise
/// whatever the muxer error inside it says.
///
/// Each transport is boxed on its own by the swarm builder, so the error
/// behind an `Other` is exactly one of two types: `libp2p::quic::Error` for a
/// QUIC connection, or the TCP stack's muxer selection,
/// `Either<libp2p::yamux::Error, io::Error>` (mplex reports plain I/O errors).
fn io_disconnect_cause(err: &io::Error) -> &'static str {
    if let Some(label) = io_kind_label(err.kind()) {
        return label;
    }
    let Some(inner) = err.get_ref() else {
        return "io_other";
    };
    if let Some(err) = inner.downcast_ref::<libp2p::quic::Error>() {
        return quic_disconnect_cause(err);
    }
    if let Some(err) = inner.downcast_ref::<Either<libp2p::yamux::Error, io::Error>>() {
        return tcp_muxer_disconnect_cause(err);
    }
    "io_other"
}

/// The I/O kinds worth a label of their own. `None` for the rest, `Other`
/// included, which is where the muxer's error has to be read instead.
fn io_kind_label(kind: io::ErrorKind) -> Option<&'static str> {
    match kind {
        io::ErrorKind::ConnectionReset => Some("connection_reset"),
        io::ErrorKind::ConnectionAborted => Some("connection_aborted"),
        io::ErrorKind::BrokenPipe => Some("broken_pipe"),
        io::ErrorKind::NotConnected => Some("not_connected"),
        io::ErrorKind::TimedOut => Some("timed_out"),
        io::ErrorKind::UnexpectedEof => Some("unexpected_eof"),
        // `io::ErrorKind` *is* `#[non_exhaustive]`, so this arm is required
        // rather than chosen.
        _ => None,
    }
}

/// A QUIC connection's close.
///
/// Matched exhaustively, like [`disconnect_cause`], so a new variant fails the
/// build. Only `Connection` and `Io` can end an established connection; the
/// rest are dial and listener errors, kept apart from the residue anyway so a
/// surprise shows up under its own transport.
fn quic_disconnect_cause(err: &libp2p::quic::Error) -> &'static str {
    use libp2p::quic::Error;
    match err {
        Error::Connection(err) => quic_close_label(&err.to_string()),
        Error::Io(err) => io_kind_label(err.kind()).unwrap_or("quic_other"),
        Error::Reach(_)
        | Error::HandshakeTimedOut
        | Error::NoActiveListenerForDialAsListener
        | Error::HolePunchInProgress(_) => "quic_other",
    }
}

/// Which `quinn::ConnectionError` a QUIC close was, read off its `Display`.
///
/// Read off the text because it is the only way in: `libp2p::quic`'s
/// `ConnectionError` keeps the quinn error in a private field and forwards
/// nothing but `Display`. What makes this safe to match is that each of
/// quinn-proto 0.11's messages opens with a fixed string of quinn's own, and
/// anything the peer supplies (the close reason and code) only follows the
/// colon. So the prefix is chosen by quinn, never by the remote.
///
/// `quic_application_close` is the peer's application closing the connection
/// (libp2p's normal close, and go-libp2p's connection gater); the reason is
/// in the `debug!` line, deliberately not in a label. `quic_transport_close`
/// is a transport-level `CONNECTION_CLOSE`.
fn quic_close_label(display: &str) -> &'static str {
    if display.starts_with("closed by peer: ") {
        "quic_application_close"
    } else if display.starts_with("aborted by peer: ") {
        "quic_transport_close"
    } else if display == "reset by peer" {
        "quic_reset"
    } else if display == "timed out" {
        "quic_timed_out"
    } else if display == "closed" {
        "quic_local_close"
    } else {
        // Version mismatch, a locally detected transport error, exhausted
        // connection ids: none of them a peer leaving.
        "quic_other"
    }
}

/// A TCP connection's close, through whichever muxer it negotiated.
///
/// yamux hides its variants too, but forwards `source` down to the I/O error
/// beneath an `Io` or a `Decode` failure, so the chain is walked for one
/// before falling back to the one variant worth naming, a clean `Closed`.
fn tcp_muxer_disconnect_cause(err: &Either<libp2p::yamux::Error, io::Error>) -> &'static str {
    match err {
        Either::Right(err) => io_kind_label(err.kind()).unwrap_or("mplex_other"),
        Either::Left(err) => {
            let mut source = std::error::Error::source(err);
            while let Some(err) = source {
                if let Some(label) = err
                    .downcast_ref::<io::Error>()
                    .and_then(|err| io_kind_label(err.kind()))
                {
                    return label;
                }
                source = err.source();
            }
            // yamux's own `Closed` message, in both versions libp2p carries.
            if err.to_string() == "connection is closed" {
                "yamux_closed"
            } else {
                "yamux_other"
            }
        }
    }
}

/// `MESSAGE_DOMAIN_INVALID_SNAPPY`: what [`compute_message_id`] prefixes a
/// message that does not decompress with.
///
/// Public, like [`MESSAGE_DOMAIN_VALID_SNAPPY`], because a beacon
/// `config.yaml` carries both: startup refuses a network that sets either to
/// something else, since this node would compute message ids its peers do not.
pub const MESSAGE_DOMAIN_INVALID_SNAPPY: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

/// `MESSAGE_DOMAIN_VALID_SNAPPY`: what [`compute_message_id`] prefixes a
/// message that decompresses with.
pub const MESSAGE_DOMAIN_VALID_SNAPPY: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

fn compute_message_id(message: &libp2p::gossipsub::Message) -> libp2p::gossipsub::MessageId {
    let decompressed = gossipsub::decompress_message(&message.data).ok();
    match decompressed.as_deref() {
        Some(data) => message_id(MESSAGE_DOMAIN_VALID_SNAPPY, &message.topic, data),
        None => message_id(MESSAGE_DOMAIN_INVALID_SNAPPY, &message.topic, &message.data),
    }
}

/// The id gossipsub gives a message this node publishes on `topic`, given its
/// uncompressed payload: [`compute_message_id`] of what `publish` sends, which
/// is always valid snappy.
pub(crate) fn published_message_id(
    topic: &libp2p::gossipsub::TopicHash,
    uncompressed: &[u8],
) -> libp2p::gossipsub::MessageId {
    message_id(MESSAGE_DOMAIN_VALID_SNAPPY, topic, uncompressed)
}

fn message_id(
    domain: [u8; 4],
    topic: &libp2p::gossipsub::TopicHash,
    data: &[u8],
) -> libp2p::gossipsub::MessageId {
    let mut hasher = sha2::Sha256::new();
    let topic = topic.as_str().as_bytes();
    let topic_len = (topic.len() as u64).to_le_bytes();
    hasher.update(domain);
    hasher.update(topic_len);
    hasher.update(topic);
    hasher.update(data);
    let hash = hasher.finalize();
    libp2p::gossipsub::MessageId(hash[..20].to_vec())
}

/// Test scaffolding shared by the beacon gossip handler's `triage_*` tests
/// (`gossipsub::handler`) and the verdict module's `settle` tests
/// (`beacon::verdict`): a real, unconnected beacon `P2PServer`, and a sidecar
/// shaped to clear structural validation. Lives here, rather than duplicated
/// in each of those two test modules, because both need the identical
/// beacon-shaped environment; `req_resp::handlers::tests::unconnected_server`
/// keeps its own lean-flavored copy, since that one builds a different wire.
#[cfg(test)]
pub(crate) mod test_support {
    /// Keep a test swarm's event stream consumed. The swarm task exits on
    /// its first event once nothing receives them, which takes the command
    /// channel down with it and leaves `send_request` racing a dead task.
    pub(crate) fn drain_swarm_events(
        stream: impl futures::Stream<Item = crate::swarm_adapter::AdapterEvent> + Send + 'static,
    ) {
        use futures::StreamExt as _;
        tokio::spawn(async move {
            let mut stream = Box::pin(stream);
            while stream.next().await.is_some() {}
        });
    }

    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use ethlambda_storage::Store;
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::{fulu, shared};
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::{KzgCommitment, KzgProof, Root};
    use ethlambda_types::checkpoint::Checkpoint;
    use ethlambda_types::enr::EnrForkId;
    use ethlambda_types::primitives::H256;
    use libssz_types::SszVector;

    use crate::beacon::swarm::BeaconWireConfig;
    use crate::{P2PServer, SwarmConfig, WireConfig, build_swarm};

    /// A chain actor stand-in recording what reaches it: each block's
    /// announcement, each aggregate with its attesting indices, each column
    /// batch, each proposer preferences report and each attester slashing.
    /// The rest of the protocol is accepted and dropped.
    #[derive(Default)]
    pub(crate) struct RecordingChain {
        pub(crate) announcements: std::sync::Mutex<Vec<ethlambda_network_api::BlockAnnouncement>>,
        /// How each block handed over is said to have arrived.
        pub(crate) sources: std::sync::Mutex<Vec<ethlambda_network_api::BlockSource>>,
        pub(crate) aggregates: std::sync::Mutex<
            Vec<(
                ethlambda_types::beacon::containers::SignedAggregateAndProof,
                Vec<ethlambda_types::beacon::primitives::ValidatorIndex>,
            )>,
        >,
        /// Each `new_data_column_sidecars` batch, in arrival order.
        pub(crate) sidecar_batches:
            std::sync::Mutex<Vec<Vec<ethlambda_types::beacon::containers::DataColumnSidecar>>>,
        /// Each `new_proposer_preferences` proposal slot, in arrival order.
        pub(crate) preference_slots: std::sync::Mutex<Vec<u64>>,
        /// Each `new_attester_slashing`, in arrival order.
        pub(crate) attester_slashings:
            std::sync::Mutex<Vec<ethlambda_types::beacon::containers::electra::AttesterSlashing>>,
    }

    impl ethlambda_network_api::P2PToBlockChain for RecordingChain {
        fn new_block(
            &self,
            _block: ethlambda_types::beacon::containers::SignedBeaconBlock,
            source: ethlambda_network_api::BlockSource,
            _arrival: ethlambda_network_api::BlockArrival,
            announcement: ethlambda_network_api::BlockAnnouncement,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.announcements.lock().unwrap().push(announcement);
            self.sources.lock().unwrap().push(source);
            Ok(())
        }
        fn new_attestation(
            &self,
            _attestation: ethlambda_types::attestation::SignedAttestation,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            Ok(())
        }
        fn new_aggregated_attestation(
            &self,
            _attestation: ethlambda_types::attestation::SignedAggregatedAttestation,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            Ok(())
        }
        fn new_data_column_sidecars(
            &self,
            sidecars: Vec<ethlambda_types::beacon::containers::DataColumnSidecar>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.sidecar_batches.lock().unwrap().push(sidecars);
            Ok(())
        }
        fn data_column_sidecars_awaiting_parent(
            &self,
            _sidecars: Vec<ethlambda_types::beacon::containers::DataColumnSidecar>,
            _signature: ethlambda_network_api::HeaderSignature,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            Ok(())
        }
        fn new_beacon_aggregate(
            &self,
            aggregate: Box<ethlambda_types::beacon::containers::SignedAggregateAndProof>,
            attesting_indices: Vec<ethlambda_types::beacon::primitives::ValidatorIndex>,
            _arrival: ethlambda_network_api::AggregateArrival,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.aggregates
                .lock()
                .unwrap()
                .push((*aggregate, attesting_indices));
            Ok(())
        }
        fn new_execution_payload_envelope(
            &self,
            _envelope: Box<ethlambda_types::beacon::containers::SignedExecutionPayloadEnvelope>,
            _arrival: ethlambda_network_api::BlockArrival,
            _: ethlambda_network_api::EnvelopeColumns,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            Ok(())
        }
        fn new_payload_attestation_message(
            &self,
            _message: ethlambda_types::beacon::containers::gloas::PayloadAttestationMessage,
            _arrival: ethlambda_network_api::BlockArrival,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            Ok(())
        }
        fn new_proposer_preferences(
            &self,
            proposal_slot: u64,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.preference_slots.lock().unwrap().push(proposal_slot);
            Ok(())
        }
        fn new_attester_slashing(
            &self,
            slashing: Box<ethlambda_types::beacon::containers::electra::AttesterSlashing>,
        ) -> Result<(), spawned_concurrency::error::ActorError> {
            self.attester_slashings.lock().unwrap().push(*slashing);
            Ok(())
        }
    }

    /// A gloas envelope for `(root_byte, builder)` at slot `slot_number`
    /// zero. Only what the cheap gossip checks and the seen cache read is
    /// meaningful; nothing here is signature-valid.
    pub(crate) fn envelope(
        root_byte: u8,
        builder_index: u64,
    ) -> ethlambda_types::beacon::containers::SignedExecutionPayloadEnvelope {
        use ethlambda_types::beacon::containers::{bellatrix, gloas};
        use ethlambda_types::beacon::primitives::{
            Bytes32, ExecutionAddress, ExecutionBlockHash, Uint256,
        };
        let payload = gloas::ExecutionPayload {
            parent_hash: ExecutionBlockHash::ZERO,
            fee_recipient: ExecutionAddress::ZERO,
            state_root: Bytes32::ZERO,
            receipts_root: Bytes32::ZERO,
            logs_bloom: bellatrix::LogsBloom::try_from(vec![0u8; preset::BYTES_PER_LOGS_BLOOM])
                .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Bytes32::ZERO,
            block_number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Uint256::ZERO,
            block_hash: ExecutionBlockHash::ZERO,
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
                builder_index,
                beacon_block_root: Root::repeat_byte(root_byte),
                parent_beacon_block_root: Root::ZERO,
            },
            signature: Default::default(),
        }
        .into()
    }

    /// A real, unconnected beacon `P2PServer`, built the same way
    /// `req_resp::handlers::tests::unconnected_server` builds a lean one:
    /// port `0` throughout, so this cannot collide with a running node or a
    /// sibling test, and no bootnodes or peers.
    ///
    /// Neither `triage_*` nor `settle` ever reads `swarm_handle` or
    /// `discovery`, but both are required fields, and building the real thing
    /// is no more expensive than faking one would be.
    /// The swarm configuration of a beacon test node on `config`'s chain,
    /// listening on a free loopback port.
    pub(crate) fn beacon_test_swarm_config(config: &Config) -> SwarmConfig {
        SwarmConfig {
            node_key: vec![9u8; 32],
            bootnodes: Vec::new(),
            listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
            target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
            agent_version: "ethlambda/test",
            wire: WireConfig::Beacon(Box::new(BeaconWireConfig {
                fork_digest: [0u8; 4],
                fork: config.fork_at_epoch(0),
                config: config.clone(),
                genesis_time: config.genesis_time,
                genesis_validators_root: Root::ZERO,
                custody_columns: Vec::new(),
                custody_group_count: ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
                custody_since_slot: 0,
                attached_validators: Default::default(),
                attestation_subnets: Vec::new(),
            })),
        }
    }

    /// [`unconnected_beacon_server`] on a chain in fulu from genesis on, and on
    /// the digest its schedule names rather than a made-up one.
    pub(crate) async fn scheduled_beacon_server() -> P2PServer {
        use ethlambda_types::beacon::fork::ForkName;

        let config = ForkName::ALL
            .into_iter()
            .filter(|fork| *fork <= ForkName::Fulu)
            .fold(Config::mainnet(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            });
        let mut server = unconnected_beacon_server(config, 0).await;
        let crate::Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        let now_ms = ethlambda_types::time::unix_now_ms();
        let epoch = crate::beacon::transition::epoch_at_ms(&wire.config, wire.genesis_time, now_ms);
        wire.fork_digest = wire.schedule.digest_at(epoch);
        server
    }

    pub(crate) async fn unconnected_beacon_server(
        config: Config,
        finalized_slot: u64,
    ) -> P2PServer {
        let built = build_swarm(beacon_test_swarm_config(&config)).expect("swarm builds");

        let (swarm_stream, swarm_handle) =
            crate::swarm_adapter::start_swarm_adapter(built.swarm, HashMap::new());
        drain_swarm_events(swarm_stream);

        let discovery = crate::discovery::spawn_discovery(
            crate::discovery::DiscoverySpawnConfig {
                node_key: secp256k1::SecretKey::new(&mut rand::rngs::OsRng)
                    .secret_bytes()
                    .to_vec(),
                bind_ip: IpAddr::from(Ipv4Addr::LOCALHOST),
                discovery_port: 0,
                p2p_port: 0,
                subscription_subnets: HashSet::new(),
                attestation_committee_count: 1,
                bootnodes: Vec::new(),
                advertise_ip: None,
                target_peers: 0,
                fork_id: EnrForkId::local(),
                next_fork_digest: None,
                custody_group_count: None,
                public_addresses_only: false,
            },
            0,
            None,
        )
        .await
        .expect("discovery spawns");

        let backend = Arc::new(InMemoryBackend::new());
        let anchor_checkpoint = Checkpoint {
            root: H256::ZERO,
            slot: finalized_slot,
        };
        // The caller's own `config`, genesis time included, not a fresh
        // `Config::mainnet()`: a caller that builds a clock-sensitive `config`
        // (a recent `genesis_time`, say) needs the store's clock to agree with
        // it, since `cheap_checks`/`stateful_checks` read the store's own
        // config rather than the wire's.
        let store = Store::init_beacon(
            backend,
            config.genesis_time,
            config,
            H256::ZERO,
            anchor_checkpoint,
            finalized_slot,
        );
        // Read before `built.wire` moves into the server below, mirroring
        // `P2P::spawn`.
        let backbone_attestation_subnets = built
            .wire
            .beacon()
            .map_or(0, |beacon| beacon.attestation_subnets.len());
        let sync_committee_pool = crate::SharedSyncCommitteePool::default();

        P2PServer {
            swarm_handle,
            store,
            blockchain: None,
            wire: built.wire,
            subscription_allowlist: built.subscription_allowlist,
            connected_peers: HashMap::new(),
            lifecycles: Default::default(),
            coverage: Default::default(),
            custody_ledger: Default::default(),
            bad_column_peers: HashMap::new(),
            peer_table: ethlambda_network_api::PeerTableController::default(),
            peer_custody: HashMap::new(),
            peer_metadata: HashMap::new(),
            pending_root_requests: HashMap::new(),
            pending_envelope_requests: HashMap::new(),
            payload_vote_fetches: Default::default(),
            pending_column_requests: HashMap::new(),
            unasked_columns: HashMap::new(),
            outbound_requests: HashMap::new(),
            range_sync_state: None,
            range_fetched_through: 0,
            batches_awaiting_import: Default::default(),
            contradictions: Default::default(),
            range_tail: None,
            beacon_status: None,
            head_watch: crate::HeadWatch::default(),
            peer_heads: Default::default(),
            target_peers: built.target_peers,
            bootnode_addrs: HashMap::new(),
            bootnode_forks: HashMap::new(),
            bootnode_dials: Default::default(),
            redial_holds: Default::default(),
            dial_pacer: Default::default(),
            node_names: HashMap::new(),
            discovery: Some(crate::discovery::dial::DiscoveryState::new(
                discovery,
                built.local_peer_id,
            )),
            seen_blocks: ethlambda_state_transition::beacon::gossip::SeenBlocks::new(
                crate::SEEN_BLOCKS_CAPACITY,
            ),
            seen_columns: ethlambda_state_transition::beacon::gossip::SeenColumns::new(
                crate::SEEN_COLUMNS_CAPACITY,
            ),
            engine_published_columns: crate::beacon::engine_columns::PublishedColumns::new(
                crate::SEEN_COLUMNS_CAPACITY,
            ),
            seen_block_columns: ethlambda_state_transition::beacon::gossip::SeenBlockColumns::new(
                crate::SEEN_COLUMNS_CAPACITY,
            ),
            deferred_columns: Default::default(),
            seen_envelopes: ethlambda_state_transition::beacon::gossip::envelope::SeenEnvelopes::new(
                crate::SEEN_ENVELOPES_CAPACITY,
            ),
            seen_payload_attestations:
                ethlambda_state_transition::beacon::gossip::payload_attestation::SeenPayloadAttestations::new(
                    crate::SEEN_PAYLOAD_ATTESTATIONS_CAPACITY,
                ),
            seen_aggregates:
                ethlambda_state_transition::beacon::gossip::aggregate::SeenAggregates::new(
                    crate::seen_aggregates_capacity(),
                    crate::seen_aggregates_capacity(),
                ),
            seen_attestations:
                ethlambda_state_transition::beacon::gossip::attestation::SeenAttestations::new(
                    crate::seen_attestations_capacity(backbone_attestation_subnets),
                ),
            seen_operations: Default::default(),
            column_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::COLUMN_VALIDATION_PERMITS,
            )),
            sync_message_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::SYNC_MESSAGE_VALIDATION_PERMITS,
            )),
            batched_checks: Default::default(),
            gossip_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::GOSSIP_VALIDATION_PERMITS,
            )),
            column_check_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::COLUMN_CHECK_PERMITS,
            )),
            gossip_column_checks: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::GOSSIP_COLUMN_CHECKS,
            )),
            by_root_check_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::BY_ROOT_CHECK_PERMITS,
            )),
            attestation_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::ATTESTATION_VALIDATION_PERMITS,
            )),
            recheck_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::RECHECK_PERMITS,
            )),
            seen_sync_messages:
                ethlambda_state_transition::beacon::gossip::sync_committee::SeenSyncCommitteeMessages::new(
                    crate::SEEN_SYNC_MESSAGES_CAPACITY,
                )
                .with_shared_pool(sync_committee_pool.clone()),
            seen_sync_contributions:
                ethlambda_state_transition::beacon::gossip::sync_committee::SeenSyncContributions::new(
                    crate::SEEN_SYNC_AGGREGATORS_CAPACITY,
                    crate::SEEN_SYNC_DATA_CAPACITY,
                )
                .with_shared_pool(sync_committee_pool.clone()),
            sync_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::SYNC_VALIDATION_PERMITS,
            )),
            payload_attestation_pool: Default::default(),
            builder_market: Default::default(),
            builder_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::BUILDER_VALIDATION_PERMITS,
            )),
            attester_slashing_validation_permits: std::sync::Arc::new(
                tokio::sync::Semaphore::new(crate::ATTESTER_SLASHING_VALIDATION_PERMITS),
            ),
            sync_committee_pool,
            gossip_events: None,
            aggregator_subnets: HashMap::new(),
            parked_votes: Default::default(),
            peer_scoring: None,
        }
    }

    /// Column `index` of the all-zero blob: its cell, its cell proof and the
    /// blob's commitment, all real. Computed once per test binary.
    fn zero_blob_column(index: u64) -> (fulu::Cell, KzgProof, KzgCommitment) {
        use std::sync::LazyLock;

        use ethlambda_state_transition::beacon::kzg;

        struct ZeroBlob {
            commitment: KzgCommitment,
            cells: Vec<Vec<u8>>,
            proofs: Vec<KzgProof>,
        }
        static ZERO_BLOB: LazyLock<ZeroBlob> = LazyLock::new(|| {
            let blob = vec![0u8; preset::BYTES_PER_BLOB];
            let commitment = kzg::blob_to_kzg_commitment(&blob).expect("the zero blob commits");
            let (cells, proofs) =
                kzg::compute_cells_and_kzg_proofs(&blob).expect("the zero blob extends");
            ZeroBlob {
                commitment,
                cells: cells.iter().map(|cell| cell.to_bytes().to_vec()).collect(),
                proofs: proofs.to_vec(),
            }
        });
        let column = index as usize;
        let cell = SszVector::try_from(ZERO_BLOB.cells[column].clone()).expect("exact cell size");
        (cell, ZERO_BLOB.proofs[column], ZERO_BLOB.commitment)
    }

    /// A sidecar that clears every check that reads only the sidecar: its
    /// structure (one commitment, one proof, one column cell), its inclusion
    /// proof (its header's body root is that of a fulu body holding its one
    /// commitment) and its KZG proof (column `index` of the all-zero blob).
    /// Whatever it comes to is decided by its header and its parent: the
    /// chain checks settle the inclusion and KZG proofs before they park a
    /// sidecar whose parent has no state yet, so one without real ones would
    /// be refused before the parent-dependent paths under test. Its header is
    /// not signed.
    pub(crate) fn valid_shaped_sidecar(slot: u64, index: u64) -> fulu::DataColumnSidecar {
        use ethlambda_types::primitives::HashTreeRoot as _;

        let (cell, proof, commitment) = zero_blob_column(index);
        let mut sidecar = unproven_sidecar(slot, index);
        sidecar.column = vec![cell].try_into().expect("within the per-block limit");
        sidecar.kzg_proofs = vec![proof].try_into().expect("within the per-block limit");
        sidecar.kzg_commitments = vec![commitment]
            .try_into()
            .expect("within the per-block limit");
        let mut body = ethlambda_types::beacon::containers::electra::BeaconBlockBody::empty();
        body.blob_kzg_commitments = sidecar.kzg_commitments.clone();
        sidecar.kzg_commitments_inclusion_proof =
            ethlambda_state_transition::beacon::data_columns::blob_kzg_commitments_inclusion_proof(
                &body,
            );
        sidecar.signed_block_header.message.body_root = body.hash_tree_root();
        sidecar
    }

    /// [`valid_shaped_sidecar`] with an all-zero inclusion proof under a zero
    /// body root, which no commitment list proves against.
    fn unproven_sidecar(slot: u64, index: u64) -> fulu::DataColumnSidecar {
        let cell: fulu::Cell =
            SszVector::try_from(vec![0u8; preset::BYTES_PER_CELL]).expect("exact cell size");
        fulu::DataColumnSidecar {
            index,
            column: vec![cell].try_into().expect("within the per-block limit"),
            kzg_commitments: vec![KzgCommitment::default()]
                .try_into()
                .expect("within the per-block limit"),
            kzg_proofs: vec![KzgProof::default()]
                .try_into()
                .expect("within the per-block limit"),
            signed_block_header: shared::SignedBeaconBlockHeader {
                message: shared::BeaconBlockHeader {
                    slot,
                    proposer_index: 7,
                    ..Default::default()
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::req_resp::ReqRespEvent;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use ethlambda_types::constants::DEFAULT_MILLISECONDS_PER_SLOT;

    fn random_peer() -> PeerId {
        PeerId::from_public_key(&Keypair::generate_ed25519().public())
    }

    #[test]
    fn a_peer_address_ends_in_that_peers_own_p2p_component() {
        let peer = random_peer();
        let other = random_peer();
        let suffixed = |base: &str| format!("{base}/p2p/{peer}");

        // A bare transport address gets the peer's id appended.
        let tcp: Multiaddr = "/ip4/10.0.0.1/tcp/9000".parse().unwrap();
        assert_eq!(
            peer_p2p_address(&tcp, peer).to_string(),
            suffixed("/ip4/10.0.0.1/tcp/9000")
        );

        // One that already ends in it is left alone.
        let named: Multiaddr = suffixed("/ip4/10.0.0.1/tcp/9000").parse().unwrap();
        assert_eq!(peer_p2p_address(&named, peer), named);

        // A relayed address names the relay earlier on; the peer still goes on
        // the end.
        let relayed = format!("/ip4/10.0.0.2/tcp/9000/p2p/{other}/p2p-circuit");
        let relayed_addr: Multiaddr = relayed.parse().unwrap();
        assert_eq!(
            peer_p2p_address(&relayed_addr, peer).to_string(),
            suffixed(&relayed)
        );

        // A trailing id naming someone else is replaced, not kept.
        let wrong: Multiaddr = format!("/ip4/10.0.0.1/tcp/9000/p2p/{other}")
            .parse()
            .unwrap();
        assert_eq!(
            peer_p2p_address(&wrong, peer).to_string(),
            suffixed("/ip4/10.0.0.1/tcp/9000")
        );
    }

    /// `connected_peers` and the Beacon API's peer table are written together,
    /// on a peer's first connection and when its last one closes, so the table
    /// never holds a peer that is gone.
    #[tokio::test]
    async fn the_peer_table_follows_a_peer_from_first_connection_to_last() {
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let mut server = test_support::unconnected_beacon_server(config, 0).await;
        let peer = random_peer();
        let remote: Multiaddr = "/ip4/10.0.0.1/tcp/9000".parse().unwrap();

        server.add_connected_peer(peer, ConnectionDirection::Inbound, &remote);
        let entry = server
            .peer_table
            .get(&peer.to_string())
            .expect("published on the first connection");
        assert_eq!(entry.direction, PeerDirection::Inbound);
        assert_eq!(
            entry.last_seen_p2p_address,
            format!("/ip4/10.0.0.1/tcp/9000/p2p/{peer}")
        );
        assert!(entry.enr.is_none(), "discovery supplied no record");
        assert_eq!(server.peer_table.len(), server.connected_peers.len());

        assert_eq!(
            server.remove_connected_peer(&peer),
            Some(ConnectionDirection::Inbound)
        );
        assert!(server.peer_table.get(&peer.to_string()).is_none());
        assert!(server.connected_peers.is_empty());
        assert_eq!(server.peer_table.len(), 0);
    }

    const LISTENER: &str = "/ip4/127.0.0.1/tcp/9000";

    fn test_swarm(beacon: bool, node_key_byte: u8, target_peers: usize) -> BuiltSwarm {
        let wire = if beacon {
            subscription_test_wire()
        } else {
            WireConfig::Lean(LeanWireConfig {
                validator_ids: Vec::new(),
                attestation_committee_count: 1,
                subscription_subnets: HashSet::new(),
                milliseconds_per_slot: DEFAULT_MILLISECONDS_PER_SLOT,
            })
        };
        build_swarm(SwarmConfig {
            wire,
            target_peers,
            ..subscription_test_swarm_config(node_key_byte)
        })
        .expect("swarm builds")
    }

    /// Hand `swarm` inbound connections from `remotes` until one is refused,
    /// and say how many it took. None is ever finished.
    fn pending_inbound_taken(
        built: &mut BuiltSwarm,
        remotes: impl Iterator<Item = Multiaddr>,
    ) -> usize {
        let local: Multiaddr = LISTENER.parse().unwrap();
        remotes
            .take(1_000)
            .take_while(|remote| {
                let id = ConnectionId::new_unchecked(usize::MAX - rand::random::<u32>() as usize);
                let limits = built.swarm.behaviour_mut();
                limits
                    .handle_pending_inbound_connection(id, &local, remote)
                    .is_ok()
            })
            .count()
    }

    fn host(n: u32) -> Multiaddr {
        let ip = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 0, 0, 0)) + n);
        format!("/ip4/{ip}/tcp/9000").parse().unwrap()
    }

    /// The swarm each chain really runs, not the limits on their own: how many
    /// handshakes it holds at once from everyone, and from one host.
    #[tokio::test]
    async fn both_chains_bound_the_handshakes_they_hold() {
        for target_peers in [0, 7, 200] {
            for (beacon, most) in [(true, 64), (false, 32)] {
                let mut built = test_swarm(beacon, 1, target_peers);
                let taken = pending_inbound_taken(&mut built, (1..).map(host));
                assert_eq!(taken, most, "beacon: {beacon}, target {target_peers}");
            }
        }
        for beacon in [true, false] {
            let mut built = test_swarm(beacon, 1, 200);
            let one_host = std::iter::repeat_with(|| host(1));
            assert_eq!(pending_inbound_taken(&mut built, one_host), 4);
            // Loopback is every node of a local devnet.
            let mut built = test_swarm(beacon, 1, 200);
            let local = std::iter::repeat_with(|| LISTENER.parse().unwrap());
            let most = if beacon { 64 } else { 32 };
            assert_eq!(pending_inbound_taken(&mut built, local), most);
        }
    }

    /// A node that admits nobody refuses a peer at the end of its handshake,
    /// and keeps nothing of it: no connection, no gossipsub peer, no request
    /// handler, and the handshake's place is free again.
    #[tokio::test]
    async fn a_refused_connection_leaves_nothing_behind() {
        for beacon in [true, false] {
            let mut node = test_swarm(beacon, 1, 0);
            let mut peer = test_swarm(beacon, 2, 200);
            let peer_id = peer.local_peer_id;
            let address = loop {
                if let SwarmEvent::NewListenAddr { address, .. } =
                    node.swarm.select_next_some().await
                {
                    break address.with_p2p(node.local_peer_id).expect("a peer id");
                }
            };
            peer.swarm.dial(address).expect("the dial is taken");
            let refused = async {
                loop {
                    tokio::select! {
                        event = node.swarm.select_next_some() => match event {
                            SwarmEvent::IncomingConnectionError { error, .. } => {
                                return inbound_refusal(&error);
                            }
                            SwarmEvent::ConnectionEstablished { .. } => {
                                panic!("a node with no room took a connection");
                            }
                            _ => {}
                        },
                        _ = peer.swarm.select_next_some() => {}
                    }
                }
            };
            let refusal = tokio::time::timeout(Duration::from_secs(10), refused)
                .await
                .expect("the node answers within the timeout");
            assert_eq!(refusal, Some("refused_at_capacity"));

            assert!(!node.swarm.is_connected(&peer_id));
            let behaviour = node.swarm.behaviour();
            assert_eq!(behaviour.gossipsub.all_peers().count(), 0);
            let req_resp = &behaviour.req_resp;
            assert!(!req_resp.lean_status.is_connected(&peer_id));
            assert!(!req_resp.beacon_status_v1.is_connected(&peer_id));
            let most = if beacon { 64 } else { 32 };
            let taken = pending_inbound_taken(&mut node, (1..).map(host));
            assert_eq!(taken, most, "the refused handshake gave its place back");
        }
    }

    /// The same for a connection past what its network prefix may hold, which
    /// is the other limit's to refuse: asked of the whole behaviour, as the
    /// swarm asks it, on either chain.
    #[tokio::test]
    async fn a_connection_past_its_prefixs_share_leaves_nothing_behind() {
        use libp2p::core::ConnectedPoint;
        use libp2p::swarm::ListenError;
        use libp2p::swarm::behaviour::{ConnectionEstablished, FromSwarm, ListenFailure};

        for beacon in [true, false] {
            let mut node = test_swarm(beacon, 1, 200);
            let behaviour = node.swarm.behaviour_mut();
            let local: Multiaddr = LISTENER.parse().unwrap();
            let remote = host(1);
            let endpoint = ConnectedPoint::Listener {
                local_addr: local.clone(),
                send_back_addr: remote.clone(),
            };
            let mut taken = 0;
            let (refused, cause) = loop {
                let id = ConnectionId::new_unchecked(taken);
                let peer = random_peer();
                let asked =
                    behaviour.handle_established_inbound_connection(id, peer, &local, &remote);
                if let Err(cause) = asked {
                    let error = ListenError::Denied { cause };
                    behaviour.on_swarm_event(FromSwarm::ListenFailure(ListenFailure {
                        local_addr: &local,
                        send_back_addr: &remote,
                        error: &error,
                        connection_id: id,
                        peer_id: Some(peer),
                    }));
                    let ListenError::Denied { cause } = error else {
                        unreachable!("built as a denial");
                    };
                    break (peer, cause);
                }
                behaviour.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                    peer_id: peer,
                    connection_id: id,
                    endpoint: &endpoint,
                    failed_addresses: &[],
                    other_established: 0,
                }));
                taken += 1;
            };
            assert_eq!(taken, 8, "beacon: {beacon}");
            let refusal = cause.downcast_ref::<AdmissionDenied>();
            assert!(matches!(refusal, Some(AdmissionDenied::Prefix(_))));

            let req_resp = &behaviour.req_resp;
            assert!(!req_resp.lean_status.is_connected(&refused));
            assert!(!req_resp.lean_blocks_by_root.is_connected(&refused));
            assert!(!req_resp.beacon_status_v1.is_connected(&refused));
            assert!(!req_resp.beacon_blocks_by_range.is_connected(&refused));
            assert!(
                behaviour
                    .gossipsub
                    .all_peers()
                    .all(|(peer, _)| *peer != refused)
            );
        }
    }

    /// `node`'s QUIC listen address, for a test that dials it again right after
    /// closing the first connection. Over TCP that second dial can fail: both
    /// leave from the dialer's own listen port, so they share one address pair,
    /// and macOS answers `EADDRINUSE` while the closed one is in `TIME_WAIT`.
    async fn next_quic_listen_addr(node: &mut BuiltSwarm) -> Multiaddr {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.swarm.select_next_some().await
                && address.iter().any(|p| matches!(p, Protocol::QuicV1))
            {
                return address;
            }
        }
    }

    /// A disconnect closes the connections it names and no others: one asked
    /// for during an earlier stay of the peer, and carried out only once it has
    /// come back, leaves the connection it came back over open.
    #[tokio::test]
    async fn a_disconnect_that_comes_late_spares_the_peer_that_came_back() {
        let mut listener = test_swarm(true, 1, 200);
        let mut dialer = test_swarm(true, 2, 200);
        let listener_id = listener.local_peer_id;
        let address = next_quic_listen_addr(&mut listener)
            .await
            .with_p2p(listener_id)
            .expect("a peer id");
        let disconnect = |connections| swarm_adapter::SwarmCommand::Disconnect {
            peer: listener_id,
            connections,
        };
        let stays = async {
            let mut connections: Vec<ConnectionId> = Vec::new();
            dialer
                .swarm
                .dial(address.clone())
                .expect("the dial is taken");
            loop {
                tokio::select! {
                    event = dialer.swarm.select_next_some() => match event {
                        SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                            connections.push(connection_id);
                            let asked = disconnect(vec![connections[0]]);
                            swarm_adapter::execute_command(&mut dialer.swarm, asked);
                            if connections.len() == 2 {
                                break;
                            }
                        }
                        SwarmEvent::ConnectionClosed { connection_id, .. } => {
                            assert_eq!(connection_id, connections[0]);
                            dialer.swarm.dial(address.clone()).expect("the dial is taken");
                        }
                        SwarmEvent::OutgoingConnectionError { error, .. } => {
                            panic!("a dial failed: {error:?}");
                        }
                        _ => {}
                    },
                    _ = listener.swarm.select_next_some() => {}
                }
            }
            // Long enough for a close to have been reported, had there been one.
            let quiet = tokio::time::sleep(Duration::from_secs(2));
            tokio::pin!(quiet);
            loop {
                tokio::select! {
                    _ = &mut quiet => break,
                    event = dialer.swarm.select_next_some() => {
                        if let SwarmEvent::ConnectionClosed { .. } = event {
                            panic!("the disconnect closed a connection it did not name");
                        }
                    }
                    _ = listener.swarm.select_next_some() => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), stays)
            .await
            .expect("both stays happen within the timeout");
        assert!(dialer.swarm.is_connected(&listener_id));
    }

    /// The same for a request, through a running swarm: a `Goodbye` and a probe
    /// asked for during an earlier stay of the peer are dropped though it is
    /// connected again, and only what is asked during the stay it is in reaches
    /// it.
    #[tokio::test]
    async fn a_request_that_comes_late_is_not_sent_to_the_peer_that_came_back() {
        use crate::beacon::messages::{Goodbye, Ping};
        use libp2p::request_response::{Event, Message as ReqRespMessage};
        use libp2p::swarm::dial_opts::DialOpts;

        let mut listener = test_swarm(true, 1, 200);
        let dialer = test_swarm(true, 2, 200);
        let listener_id = listener.local_peer_id;
        let address = next_quic_listen_addr(&mut listener).await;
        let (heard_tx, mut heard) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                if let SwarmEvent::Behaviour(BehaviourEvent::ReqResp(
                    ReqRespEvent::BeaconGoodbye(Event::Message {
                        message: ReqRespMessage::Request { request, .. },
                        ..
                    })
                    | ReqRespEvent::BeaconPing(Event::Message {
                        message: ReqRespMessage::Request { request, .. },
                        ..
                    }),
                )) = listener.swarm.select_next_some().await
                {
                    let _ = heard_tx.send(request);
                }
            }
        });

        let (events, handle) = swarm_adapter::start_swarm_adapter(dialer.swarm, HashMap::new());
        let stays = async {
            tokio::pin!(events);
            let mut connections = Vec::new();
            while connections.len() < 2 {
                let opts = DialOpts::peer_id(listener_id)
                    .addresses(vec![address.clone()])
                    .build();
                let class = admission_limits::DialClass::Ordinary;
                let outcome = handle.dial_outcome(opts, class).await;
                assert_eq!(outcome, swarm_adapter::DialOutcome::Queued);
                // Closed as soon as it is up, the first time.
                loop {
                    let swarm_adapter::AdapterEvent::Swarm(event) =
                        events.next().await.expect("the swarm runs")
                    else {
                        continue;
                    };
                    match event {
                        SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                            connections.push(connection_id);
                            if connections.len() == 2 {
                                break;
                            }
                            handle.disconnect(listener_id, vec![connection_id]);
                        }
                        SwarmEvent::ConnectionClosed { .. } => break,
                        SwarmEvent::OutgoingConnectionError { error, .. } => {
                            panic!("a dial failed: {error:?}");
                        }
                        _ => {}
                    }
                }
            }
            let [left, back] = connections[..] else {
                panic!("two stays: {connections:?}");
            };
            let goodbye = |reason| Request::Goodbye(Goodbye { reason });
            let ping = Request::Ping(Ping { seq_number: 0 });
            let over = |connection, request, protocol| {
                handle.send_request_over(listener_id, vec![connection], request, protocol)
            };
            let farewell = ReqRespProtocol::BeaconGoodbye;
            assert!(over(left, goodbye(1), farewell).await.is_none());
            let probe = ReqRespProtocol::BeaconPing;
            assert!(over(left, ping, probe).await.is_none());
            assert!(over(back, goodbye(2), farewell).await.is_some());
            let first = heard.recv().await.expect("the listener runs");
            assert!(
                matches!(first, Request::Goodbye(Goodbye { reason: 2 })),
                "{first:?}"
            );
        };
        tokio::time::timeout(Duration::from_secs(10), stays)
            .await
            .expect("both stays happen within the timeout");
    }

    /// `Goodbye` goes both ways between beacon nodes: the one sending it has the
    /// other read the reason, and reads back the single `uint64` chunk the
    /// specification answers it with, written by the handler a node runs. A
    /// lean node has no such request to send.
    #[tokio::test]
    async fn only_beacon_nodes_say_goodbye() {
        use crate::beacon::messages::Goodbye;
        use crate::req_resp::{Response, ResponsePayload};
        use libp2p::request_response::{Event, Message as ReqRespMessage, OutboundFailure};

        for beacon in [true, false] {
            let mut listener = test_swarm(beacon, 1, 200);
            let mut dialer = test_swarm(beacon, 2, 200);
            // What answers on the listener's behalf: the handlers, with what
            // they send handed to the listener's swarm.
            let mut server = test_support::scheduled_beacon_server().await;
            let (handle, mut commands) = SwarmHandle::capturing();
            server.swarm_handle = handle;
            let context = req_resp::handlers::tests::elsewhere().await;
            let listener_id = listener.local_peer_id;
            let address = loop {
                if let SwarmEvent::NewListenAddr { address, .. } =
                    listener.swarm.select_next_some().await
                {
                    break address.with_p2p(listener_id).expect("a peer id");
                }
            };
            dialer.swarm.dial(address).expect("the dial is taken");
            let exchange = async {
                let mut heard = None;
                loop {
                    tokio::select! {
                        event = dialer.swarm.select_next_some() => match event {
                            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                                swarm_adapter::execute_command(
                                    &mut dialer.swarm,
                                    swarm_adapter::SwarmCommand::SendRequest {
                                        peer: peer_id,
                                        request: Request::Goodbye(Goodbye::IRRELEVANT_NETWORK),
                                        protocol: ReqRespProtocol::BeaconGoodbye,
                                        only_over: None,
                                        request_id_tx: None,
                                    },
                                );
                            }
                            SwarmEvent::Behaviour(BehaviourEvent::ReqResp(
                                ReqRespEvent::BeaconGoodbye(event),
                            )) => match event {
                                Event::Message {
                                    message: ReqRespMessage::Response {
                                        response: Response::Success {
                                            payload: ResponsePayload::Goodbye(answer),
                                        },
                                        ..
                                    },
                                    ..
                                } => return Some((heard.expect("asked first"), answer.reason)),
                                Event::OutboundFailure {
                                    error: OutboundFailure::UnsupportedProtocols,
                                    ..
                                } => return None,
                                Event::OutboundFailure { error, .. } => {
                                    panic!("the Goodbye got no answer: {error}");
                                }
                                other => panic!("not a Goodbye answer: {other:?}"),
                            },
                            _ => {}
                        },
                        event = listener.swarm.select_next_some() => {
                            if let SwarmEvent::Behaviour(BehaviourEvent::ReqResp(
                                ReqRespEvent::BeaconGoodbye(event),
                            )) = event
                            {
                                if let Event::Message {
                                    message: ReqRespMessage::Request {
                                        request: Request::Goodbye(goodbye),
                                        ..
                                    },
                                    ..
                                } = &event
                                {
                                    heard = Some(goodbye.reason);
                                }
                                let protocol = ReqRespProtocol::BeaconGoodbye;
                                let ctx = context.context();
                                req_resp::handle_req_resp_message(&mut server, protocol, event, &ctx)
                                    .await;
                                while let Ok(command) = commands.try_recv() {
                                    swarm_adapter::execute_command(&mut listener.swarm, command);
                                }
                            }
                        }
                    }
                }
            };
            let exchanged = tokio::time::timeout(Duration::from_secs(10), exchange)
                .await
                .expect("the exchange ends within the timeout");
            assert_eq!(exchanged, beacon.then_some((2, 2)));
            // And the peer that said it is not dialed for a while.
            let (holds, dialer_id) = (&server.redial_holds, dialer.local_peer_id);
            assert_eq!(holds.is_held(&dialer_id, false, Instant::now()), beacon);
        }
    }

    /// A whole node, started the way the binary starts it, reaches the one it is
    /// given as a bootnode with discovery off: nothing but the actor dials.
    #[tokio::test]
    async fn a_started_node_dials_its_bootnode_with_discovery_off() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_types::state::State;

        async fn start(node_key_byte: u8, port: u16, bootnodes: Vec<Bootnode>) -> P2P {
            let listening_socket = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let built = build_swarm(SwarmConfig {
                node_key: vec![node_key_byte; 32],
                bootnodes,
                listening_socket,
                target_peers: 200,
                agent_version: "ethlambda/test",
                wire: WireConfig::Lean(LeanWireConfig {
                    validator_ids: Vec::new(),
                    attestation_committee_count: 1,
                    subscription_subnets: HashSet::new(),
                    milliseconds_per_slot: DEFAULT_MILLISECONDS_PER_SLOT,
                }),
            });
            let store = Store::from_anchor_state(
                Arc::new(InMemoryBackend::new()),
                State::from_genesis(0, vec![]),
                DEFAULT_MILLISECONDS_PER_SLOT,
            );
            P2P::spawn(
                built.expect("swarm builds"),
                store,
                HashMap::new(),
                None,
                Default::default(),
                Default::default(),
                Default::default(),
                None,
            )
            .await
            .expect("the node starts")
        }

        // A port free for both transports a moment ago.
        let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a free port");
        let port = tcp.local_addr().expect("an address").port();
        drop(tcp);
        let key = secp256k1::SecretKey::try_from_bytes(vec![21u8; 32]).expect("a key");
        let public_key: PublicKey = secp256k1::Keypair::from(key).public().clone().into();
        let bootnode = Bootnode {
            ip: Ipv4Addr::LOCALHOST.into(),
            quic_port: Some(port),
            tcp_port: Some(port),
            udp_port: None,
            public_key,
            fork: None,
        };
        let listener = start(21, port, Vec::new()).await;
        let dialer = start(22, 0, vec![bootnode]).await;
        let connected = async {
            while dialer.peer_table().is_empty() || listener.peer_table().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), connected)
            .await
            .expect("the bootnode is reached within the timeout");
    }

    /// A beacon data directory's store over `backend`, as a start finds it
    /// when `P2P::spawn` runs.
    fn beacon_store_on(backend: Arc<dyn ethlambda_storage::StorageBackend>) -> Store {
        let config = ethlambda_types::beacon::config::Config::mainnet();
        Store::init_beacon(
            backend,
            config.genesis_time,
            config,
            H256::ZERO,
            ethlambda_types::checkpoint::Checkpoint::default(),
            0,
        )
    }

    /// A beacon node started on `store` the way the binary starts one, with
    /// discovery off.
    async fn spawn_beacon_node(store: Store) -> Result<P2P, SpawnError> {
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let built =
            build_swarm(test_support::beacon_test_swarm_config(&config)).expect("swarm builds");
        P2P::spawn(
            built,
            store,
            HashMap::new(),
            None,
            Default::default(),
            Default::default(),
            Default::default(),
            None,
        )
        .await
    }

    /// A started beacon node serves `MetaData` above the number its data
    /// directory recorded, and has recorded what it serves, by the time
    /// `P2P::spawn` returns: before any peer can be answered. Above rather
    /// than one past, since the actor's first fork schedule step may already
    /// have bumped it.
    #[tokio::test]
    async fn a_started_beacon_node_serves_metadata_above_the_recorded_number() {
        use ethlambda_storage::backend::InMemoryBackend;

        let store = beacon_store_on(Arc::new(InMemoryBackend::new()));
        store.raise_p2p_metadata_seq_number(41).expect("writes");

        let p2p = spawn_beacon_node(store.clone())
            .await
            .expect("the node starts");

        let served = p2p
            .local_metadata()
            .expect("a beacon node serves MetaData")
            .get()
            .seq_number;
        assert!(served > 41, "serves {served}");
        let recorded = store
            .p2p_metadata_seq_number()
            .expect("the record reads")
            .expect("a number is recorded");
        assert!(recorded >= served, "records {recorded}, serves {served}");
    }

    /// A beacon node whose recorded `MetaData` sequence number does not
    /// decode refuses to start, and leaves the row as it was.
    #[tokio::test]
    async fn a_beacon_node_refuses_to_start_on_a_corrupt_metadata_seq_number() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_storage::{StorageBackend, Table};

        let key: &[u8] = b"p2p_metadata_seq_number";
        let corrupt = vec![1, 2, 3];
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = beacon_store_on(Arc::clone(&backend));
        let mut batch = backend.begin_write().expect("write batch");
        let entries = vec![(key.to_vec(), corrupt.clone())];
        batch.put_batch(Table::Metadata, entries).expect("put");
        batch.commit().expect("commit");

        let Err(err) = spawn_beacon_node(store).await else {
            panic!("the node started on a corrupt MetaData sequence number");
        };

        assert!(
            matches!(
                err,
                SpawnError::MetadataSeqNumber(ethlambda_storage::Error::CorruptMetadata(_))
            ),
            "{err}"
        );
        let view = backend.begin_read().expect("read view");
        let row = view.get(Table::Metadata, key).expect("reads");
        assert_eq!(row, Some(corrupt));
    }

    /// What `server` sent the swarm since the last call, as each request's
    /// protocol or a `None` for a disconnect.
    fn sent(
        commands: &mut tokio::sync::mpsc::UnboundedReceiver<swarm_adapter::SwarmCommand>,
    ) -> Vec<(PeerId, Option<ReqRespProtocol>)> {
        use swarm_adapter::SwarmCommand;
        let mut sent = Vec::new();
        while let Ok(command) = commands.try_recv() {
            match command {
                SwarmCommand::SendRequest { peer, protocol, .. } => {
                    sent.push((peer, Some(protocol)));
                }
                SwarmCommand::Disconnect { peer, .. } => sent.push((peer, None)),
                _ => {}
            }
        }
        sent
    }

    /// The whole of a silent peer's stay, on either chain and whichever side
    /// dialed: probed with a request every peer of that chain answers, then
    /// disconnected.
    #[tokio::test]
    async fn a_silent_peer_is_probed_and_disconnected_on_either_chain() {
        let beacon = test_support::scheduled_beacon_server().await;
        let lean = req_resp::handlers::tests::unconnected_server().await;
        for (mut server, probe) in [
            (beacon, ReqRespProtocol::BeaconPing),
            (lean, ReqRespProtocol::LeanStatus),
        ] {
            let (handle, mut commands) = SwarmHandle::capturing();
            server.swarm_handle = handle;
            let start = Instant::now();
            let at = |seconds| start + Duration::from_secs(seconds);
            let peer = random_peer();
            let connection = ConnectionId::new_unchecked(1);
            let outbound = ConnectionDirection::Outbound;
            server.connection_opened(peer, connection, outbound, start);
            server.lifecycles.status_accepted(&peer, &connection, start);

            server.sweep_peer_lifecycles_at(at(44));
            assert_eq!(sent(&mut commands), []);
            for seconds in [45, 60, 75] {
                server.sweep_peer_lifecycles_at(at(seconds));
                assert_eq!(sent(&mut commands), [(peer, Some(probe))]);
            }
            server.sweep_peer_lifecycles_at(at(90));
            assert_eq!(sent(&mut commands), [(peer, None)]);

            // One that never gave a Status does not get that far.
            let mute = random_peer();
            let connection = ConnectionId::new_unchecked(2);
            let inbound = ConnectionDirection::Inbound;
            server.lifecycles = Default::default();
            server.connection_opened(mute, connection, inbound, start);
            server.sweep_peer_lifecycles_at(at(25));
            assert_eq!(sent(&mut commands), [(mute, None)]);
        }
    }

    /// A lean probe is a `Status`, and so is the refresh. A silent peer has a
    /// refresh out most of the time, so a probe that waited for it would be
    /// counted towards the close without having been sent. Any other reason to
    /// ask does wait.
    #[tokio::test]
    async fn a_lean_probe_goes_out_beside_a_status_already_out() {
        let mut server = req_resp::handlers::tests::unconnected_server().await;
        let (handle, mut commands) = SwarmHandle::capturing();
        server.swarm_handle = handle;
        let peer = random_peer();
        let status = (peer, Some(ReqRespProtocol::LeanStatus));
        server.ask_for_status(peer);
        assert_eq!(sent(&mut commands), [status]);
        server.ask_for_status(peer);
        assert_eq!(sent(&mut commands), []);
        server.probe_peer(peer);
        assert_eq!(sent(&mut commands), [status]);
    }

    /// `connection` of `peer` closing while another stays, as the swarm reports
    /// it.
    fn one_of_two_closed(
        peer_id: PeerId,
        connection_id: ConnectionId,
    ) -> SwarmEvent<BehaviourEvent> {
        SwarmEvent::ConnectionClosed {
            peer_id,
            connection_id,
            endpoint: libp2p::core::ConnectedPoint::Listener {
                local_addr: LISTENER.parse().unwrap(),
                send_back_addr: host(1),
            },
            num_established: 1,
            cause: None,
        }
    }

    /// A probe lost with the transport it went out over is not waited for: the
    /// next goes out over the one left, on either chain. Nor is the first
    /// `Status`, which is asked for again at once, within the one deadline.
    #[tokio::test]
    async fn a_probe_lost_with_its_transport_is_followed_by_another() {
        let context = req_resp::handlers::tests::elsewhere().await;
        let beacon = test_support::scheduled_beacon_server().await;
        let lean = req_resp::handlers::tests::unconnected_server().await;
        let (ping, v2) = (ReqRespProtocol::BeaconPing, ReqRespProtocol::BeaconStatusV2);
        let lean_status = ReqRespProtocol::LeanStatus;
        for (mut server, probe, status) in [(beacon, ping, v2), (lean, lean_status, lean_status)] {
            let (handle, mut commands) = SwarmHandle::capturing();
            server.swarm_handle = handle;
            let start = Instant::now();
            let at = |seconds| start + Duration::from_secs(seconds);
            let inbound = ConnectionDirection::Inbound;
            let [first, second] = [1, 2].map(ConnectionId::new_unchecked);

            let peer = random_peer();
            server.connected_peers.insert(peer, inbound);
            server.connection_opened(peer, first, inbound, start);
            server.connection_opened(peer, second, inbound, start);
            assert!(server.lifecycles.status_accepted(&peer, &first, start));
            server.sweep_peer_lifecycles_at(at(45));
            assert_eq!(sent(&mut commands), [(peer, Some(probe))]);
            let closed = one_of_two_closed(peer, first);
            handle_swarm_event(&mut server, closed, &context.context()).await;
            server.sweep_peer_lifecycles_at(at(60));
            assert_eq!(sent(&mut commands), [(peer, Some(probe))]);

            let newcomer = random_peer();
            server.lifecycles = Default::default();
            server.connected_peers.insert(newcomer, inbound);
            server.connection_opened(newcomer, first, inbound, start);
            server.connection_opened(newcomer, second, inbound, start);
            server.peer_heads.begin_status_request(newcomer, 0);
            let closed = one_of_two_closed(newcomer, first);
            handle_swarm_event(&mut server, closed, &context.context()).await;
            assert_eq!(sent(&mut commands), [(newcomer, Some(status))]);
            server.sweep_peer_lifecycles_at(at(25));
            assert_eq!(sent(&mut commands), [(newcomer, None)]);
        }
    }

    /// The swarm's report of a dial its limits refused once the connection was
    /// up reads as this node's refusal, not as a peer it could not reach.
    #[tokio::test]
    async fn a_refusal_reported_after_the_dial_went_out_is_not_a_failed_dial() {
        use libp2p::swarm::{ConnectionDenied, DialError};

        let context = req_resp::handlers::tests::elsewhere().await;
        let mut server = test_support::scheduled_beacon_server().await;
        let bootnode = random_peer();
        server.bootnode_addrs.insert(bootnode, vec![host(1)]);
        let prefix = admission_limits::limited_prefix(&host(1)).expect("a limited host");
        let denied = |_| SwarmEvent::OutgoingConnectionError {
            connection_id: ConnectionId::new_unchecked(1),
            peer_id: Some(bootnode),
            error: DialError::Denied {
                cause: ConnectionDenied::new(AdmissionDenied::Prefix(prefix)),
            },
        };
        for refusals in 1..=3 {
            handle_swarm_event(&mut server, denied(refusals), &context.context()).await;
            assert_eq!(server.bootnode_dials.denials(&bootnode), refusals);
        }
        let aborted = SwarmEvent::OutgoingConnectionError {
            connection_id: ConnectionId::new_unchecked(2),
            peer_id: Some(bootnode),
            error: DialError::Aborted,
        };
        handle_swarm_event(&mut server, aborted, &context.context()).await;
        assert_eq!(server.bootnode_dials.denials(&bootnode), 0);
    }

    /// A peer whose record named another next fork is kept, and asked where it
    /// stands when the boundary comes.
    #[tokio::test]
    async fn a_peer_with_another_next_fork_is_asked_again_at_the_boundary() {
        let mut server = test_support::scheduled_beacon_server().await;
        let (handle, mut commands) = SwarmHandle::capturing();
        server.swarm_handle = handle;
        let now = Instant::now();
        let connection = ConnectionId::new_unchecked(1);
        let outbound = ConnectionDirection::Outbound;
        let wire = server.wire.beacon().expect("a beacon wire");
        let epoch = beacon::transition::epoch_at_ms(&wire.config, wire.genesis_time, unix_now_ms());

        // A boundary ahead: nothing yet, and nobody sent away.
        let later = random_peer();
        let discovery = server.discovery.as_mut().expect("discovery runs");
        discovery.note_fork_recheck(later, epoch + 1_000);
        server.connection_opened(later, connection, outbound, now);
        server.sweep_peer_lifecycles_at(now);
        assert_eq!(sent(&mut commands), []);

        // One that has come.
        let due = random_peer();
        let discovery = server.discovery.as_mut().expect("discovery runs");
        discovery.note_fork_recheck(due, epoch);
        server.connection_opened(due, connection, outbound, now);
        server.sweep_peer_lifecycles_at(now);
        let status = (due, Some(ReqRespProtocol::BeaconStatusV2));
        assert_eq!(sent(&mut commands), [status]);
        server.sweep_peer_lifecycles_at(now);
        assert_eq!(sent(&mut commands), []);
    }

    /// A bootnode is judged by the record it was configured with, as a
    /// discovered peer is by the one discovery found: without discovery there
    /// is nothing else to say its next fork is another.
    #[tokio::test]
    async fn a_bootnode_with_another_next_fork_is_asked_again_with_discovery_off() {
        use crate::discovery::enr::{ETH2_ENR_KEY, NFD_ENR_KEY};
        use libssz::SszEncode;

        let mut server = test_support::scheduled_beacon_server().await;
        server.discovery = None;
        let (handle, mut commands) = SwarmHandle::capturing();
        server.swarm_handle = handle;
        let now = Instant::now();
        let outbound = ConnectionDirection::Outbound;
        let wire = server.wire.beacon().expect("a beacon wire");
        let epoch = beacon::transition::epoch_at_ms(&wire.config, wire.genesis_time, unix_now_ms());
        let ours = wire.schedule.enr_fork_id(epoch);
        let our_next = wire.schedule.enr_next_fork_digest(epoch);
        let other = EnrForkId {
            next_fork_version: [9; 4],
            next_fork_epoch: epoch,
            ..ours
        };

        // Through the record's text, as the bootnode list gives it.
        let parsed = |fork_id: EnrForkId| {
            let signer = ::secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
            let mut pairs = ethrex_p2p::types::NodeRecordPairs {
                ip: Some(Ipv4Addr::LOCALHOST),
                tcp_port: Some(9000),
                ..Default::default()
            };
            pairs.set_extra(ETH2_ENR_KEY, fork_id.to_ssz());
            if let Some(next) = our_next {
                pairs.set_extra(NFD_ENR_KEY, next.to_vec());
            }
            let record = NodeRecord::from_pairs(1, &signer, pairs).expect("an ENR");
            let url = record.enr_url().expect("an ENR");
            parse_enrs(vec![url]).pop().expect("a usable bootnode").fork
        };
        for (fork_id, asked) in [(ours, false), (other, true)] {
            let fork = parsed(fork_id).expect("the record has an eth2 entry");
            assert_eq!(fork, (fork_id, our_next));
            let peer = random_peer();
            server.bootnode_forks.insert(peer, fork);
            let connection = ConnectionId::new_unchecked(1);
            server.connection_opened(peer, connection, outbound, now);
            server.sweep_peer_lifecycles_at(now);
            let status = (peer, Some(ReqRespProtocol::BeaconStatusV2));
            let expected = if asked { vec![status] } else { vec![] };
            assert_eq!(sent(&mut commands), expected);
        }

        // A second transport does not replace a question already due.
        let later = EnrForkId {
            next_fork_epoch: epoch + 1_000,
            ..other
        };
        let peer = random_peer();
        server.bootnode_forks.insert(peer, (later, our_next));
        let [first, second] = [1, 2].map(ConnectionId::new_unchecked);
        server.connection_opened(peer, first, outbound, now);
        server.lifecycles.recheck_soon(&peer, now);
        server.connection_opened(peer, second, outbound, now);
        server.sweep_peer_lifecycles_at(now);
        let status = (peer, Some(ReqRespProtocol::BeaconStatusV2));
        assert_eq!(sent(&mut commands), [status]);
    }

    /// A server whose timer has yet to move it off a digest the chain has left,
    /// and the digest it should be on.
    async fn late_to_switch() -> (P2PServer, [u8; 4], [u8; 4]) {
        let mut server = test_support::scheduled_beacon_server().await;
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        let retired = [0xde, 0xad, 0xbe, 0xef];
        let due = std::mem::replace(&mut wire.fork_digest, retired);
        (server, retired, due)
    }

    /// What a node says of itself goes by the wall clock, cached or not.
    #[tokio::test]
    async fn a_late_digest_switch_is_not_advertised() {
        let (mut server, _, due) = late_to_switch().await;
        for _ in 0..2 {
            let status = server.beacon_status_v2().expect("a Status");
            assert_eq!(status.fork_digest, due);
        }
    }

    /// And so does what it counts of its peers.
    #[tokio::test]
    async fn a_late_digest_switch_does_not_move_the_subnet_count() {
        let (mut server, retired, due) = late_to_switch().await;
        let schedule = server.wire.beacon().expect("beacon").schedule.clone();
        let peer = random_peer();
        let inbound = ConnectionDirection::Inbound;
        server.connected_peers.insert(peer, inbound);
        let topic = beacon::topics::attestation_topic_name(due, 7);
        server.coverage.subscribed(&schedule, peer, &topic);
        let peers_on =
            |server: &P2PServer| discovery::subnets::peers_per_subnet(server, &HashMap::new());
        server.coverage.status_accepted(peer, retired);
        assert!(peers_on(&server).is_empty());
        server.coverage.status_accepted(peer, due);
        assert_eq!(peers_on(&server), HashMap::from([(7, 1)]));
    }

    /// The disconnect a sweep or the end of a `Goodbye` asks for names the
    /// connections of the stay it is about.
    #[tokio::test]
    async fn a_close_names_the_connections_of_its_own_stay() {
        use swarm_adapter::SwarmCommand;

        let mut server = test_support::scheduled_beacon_server().await;
        let (handle, mut commands) = SwarmHandle::capturing();
        server.swarm_handle = handle;
        let start = Instant::now();
        let peer = random_peer();
        let inbound = ConnectionDirection::Inbound;
        let [first, second, later] = [1, 2, 3].map(ConnectionId::new_unchecked);
        server.connection_opened(peer, first, inbound, start);
        server.connection_opened(peer, second, inbound, start);
        server.sweep_peer_lifecycles_at(start + Duration::from_secs(25));
        // It comes back before the swarm gets to it.
        server.lifecycles.disconnected(&peer, &first);
        server.lifecycles.disconnected(&peer, &second);
        let back = start + Duration::from_secs(26);
        server.connection_opened(peer, later, inbound, back);
        server.sweep_peer_lifecycles_at(back);

        let Ok(SwarmCommand::Disconnect { connections, .. }) = commands.try_recv() else {
            panic!("one disconnect");
        };
        let named: HashSet<ConnectionId> = connections.into_iter().collect();
        assert_eq!(named, HashSet::from([first, second]));
        assert!(
            commands.try_recv().is_err(),
            "nothing for the stay that began"
        );
    }

    /// Gossipsub's own reports are what move a peer's coverage, and one about a
    /// peer already gone moves nothing.
    #[tokio::test]
    async fn gossipsub_reports_move_a_connected_peers_coverage() {
        let mut server = test_support::scheduled_beacon_server().await;
        let wire = server.wire.beacon().expect("a beacon wire");
        let digest = wire.fork_digest;
        let topic = beacon::topics::attestation_topic_name(digest, 7);
        let peer = random_peer();
        let covered = |server: &P2PServer| server.coverage.peers_per_attestation_subnet(digest);
        server.coverage.status_accepted(peer, digest);

        server.peer_joined_topic(peer, &topic);
        assert!(covered(&server).is_empty());
        let inbound = ConnectionDirection::Inbound;
        server.connected_peers.insert(peer, inbound);
        server.peer_joined_topic(peer, &topic);
        assert_eq!(covered(&server), HashMap::from([(7, 1)]));
        server.peer_left_topic(&peer, &topic);
        assert!(covered(&server).is_empty());
    }

    /// Zero backbone subnets (a lean node, or a beacon node that backbones
    /// none) must not shrink the cache to a useless zero capacity, and every
    /// additional subnet scales it by the same per-subnet, per-epoch bound.
    #[test]
    fn seen_attestations_capacity_floors_at_one_subnet_and_scales_with_more() {
        let per_subnet = 2 * slots_per_epoch() as usize * MAX_VALIDATORS_PER_COMMITTEE;
        assert_eq!(seen_attestations_capacity(0).get(), per_subnet);
        assert_eq!(seen_attestations_capacity(1).get(), per_subnet);
        assert_eq!(seen_attestations_capacity(3).get(), per_subnet * 3);
    }

    /// The split the specified `reason` label cannot make. Each of these is a
    /// distinct answer to "who ended this and why", and all but the first two
    /// collapse into `error` next door.
    #[test]
    fn a_close_is_labelled_by_the_cause_libp2p_reported() {
        assert_eq!(disconnect_cause(None), "clean_close");
        assert_eq!(
            disconnect_cause(Some(&ConnectionError::KeepAliveTimeout)),
            "keep_alive_timeout"
        );
        for (kind, label) in [
            (io::ErrorKind::ConnectionReset, "connection_reset"),
            (io::ErrorKind::ConnectionAborted, "connection_aborted"),
            (io::ErrorKind::BrokenPipe, "broken_pipe"),
            (io::ErrorKind::NotConnected, "not_connected"),
            (io::ErrorKind::TimedOut, "timed_out"),
            (io::ErrorKind::UnexpectedEof, "unexpected_eof"),
        ] {
            let err = ConnectionError::IO(io::Error::new(kind, "test"));
            assert_eq!(disconnect_cause(Some(&err)), label, "{kind:?}");
        }
    }

    /// `io::ErrorKind` is `#[non_exhaustive]`, and an error that is neither a
    /// named kind nor one of the two muxers' errors has to land somewhere, so
    /// the residue is a real bucket rather than an unreachable arm.
    #[test]
    fn an_unclassified_io_error_falls_to_the_residue() {
        for kind in [io::ErrorKind::Other, io::ErrorKind::InvalidData] {
            let err = ConnectionError::IO(io::Error::new(kind, "some other close"));
            assert_eq!(disconnect_cause(Some(&err)), "io_other", "{kind:?}");
        }
    }

    /// The shape nine closes in ten actually take on mainnet: the muxer's
    /// error boxed inside an `io::Error` of kind `Other`, the way
    /// `StreamMuxerBox` wraps it. Reading only the outer kind put every one of
    /// these in `io_other`.
    #[test]
    fn a_muxer_error_inside_an_other_io_error_is_read_through() {
        let boxed = |err: Either<libp2p::yamux::Error, io::Error>| {
            ConnectionError::IO(io::Error::other(err))
        };
        for (kind, label) in [
            (io::ErrorKind::UnexpectedEof, "unexpected_eof"),
            (io::ErrorKind::ConnectionReset, "connection_reset"),
            (io::ErrorKind::Other, "mplex_other"),
        ] {
            let err = boxed(Either::Right(io::Error::new(kind, "mplex")));
            assert_eq!(disconnect_cause(Some(&err)), label, "mplex {kind:?}");
        }

        // `libp2p::quic::Error::Connection` cannot be built outside its crate
        // (the quinn error is a private field), so its reading is pinned
        // through `quic_close_label` below; these are the variants that can.
        let quic = |err: libp2p::quic::Error| ConnectionError::IO(io::Error::other(err));
        let reset = io::Error::new(io::ErrorKind::ConnectionReset, "quic socket");
        assert_eq!(
            disconnect_cause(Some(&quic(libp2p::quic::Error::Io(reset)))),
            "connection_reset"
        );
        assert_eq!(
            disconnect_cause(Some(&quic(libp2p::quic::Error::HandshakeTimedOut))),
            "quic_other"
        );
    }

    /// quinn-proto 0.11's `ConnectionError` messages, as a mainnet follower
    /// logs them. The last case is the one the prefix match exists for: the
    /// reason is the peer's to choose, so it must not be able to pass for
    /// another variant.
    #[test]
    fn a_quic_close_is_labelled_by_quinns_prefix_not_the_peers_reason() {
        for (display, label) in [
            (
                "closed by peer: connection gated (code 4103)",
                "quic_application_close",
            ),
            ("closed by peer: 0", "quic_application_close"),
            ("aborted by peer: NO_ERROR", "quic_transport_close"),
            ("reset by peer", "quic_reset"),
            ("timed out", "quic_timed_out"),
            ("closed", "quic_local_close"),
            ("CIDs exhausted", "quic_other"),
            (
                "closed by peer: reset by peer (code 1)",
                "quic_application_close",
            ),
        ] {
            assert_eq!(quic_close_label(display), label, "{display}");
        }
    }

    /// Proves the TCP transport `build_swarm` now adds actually completes a
    /// connection end to end, rather than only compiling. Builds two real
    /// swarms via the production entry point (port `0`, so this cannot
    /// collide with a running node or a sibling test), learns the first
    /// swarm's TCP listen address off its own `NewListenAddr` event, dials it
    /// from the second swarm, and polls both until each reports
    /// `ConnectionEstablished`. A regression to QUIC-only, or a
    /// misconfigured TCP transport, hangs here until the timeout rather than
    /// racing to a false positive.
    #[tokio::test]
    async fn two_lean_swarms_connect_over_tcp() {
        fn build(node_key_byte: u8) -> BuiltSwarm {
            build_swarm(SwarmConfig {
                node_key: vec![node_key_byte; 32],
                bootnodes: Vec::new(),
                listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
                target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
                agent_version: "ethlambda/test",
                wire: WireConfig::Lean(LeanWireConfig {
                    validator_ids: Vec::new(),
                    attestation_committee_count: 1,
                    subscription_subnets: HashSet::new(),
                    milliseconds_per_slot: DEFAULT_MILLISECONDS_PER_SLOT,
                }),
            })
            .expect("swarm builds")
        }

        let mut dialer = build(1);
        let mut listener = build(2);

        // Both a QUIC and a TCP `NewListenAddr` arrive for `listener`; only
        // the TCP one is wanted here.
        let listener_tcp_addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } =
                listener.swarm.select_next_some().await
                && address.iter().any(|p| matches!(p, Protocol::Tcp(_)))
            {
                break address
                    .with_p2p(listener.local_peer_id)
                    .expect("failed to add peer ID to multiaddr");
            }
        };

        dialer
            .swarm
            .dial(listener_tcp_addr)
            .expect("dial is accepted");

        let (mut dialer_connected, mut listener_connected) = (false, false);
        let both_connect = async {
            while !(dialer_connected && listener_connected) {
                tokio::select! {
                    event = dialer.swarm.select_next_some() => {
                        if let SwarmEvent::ConnectionEstablished { endpoint, .. } = event {
                            assert_eq!(transport_label(endpoint.get_remote_address()), "tcp");
                            dialer_connected = true;
                        }
                    }
                    event = listener.swarm.select_next_some() => {
                        if let SwarmEvent::ConnectionEstablished { endpoint, .. } = event {
                            assert_eq!(transport_label(endpoint.get_remote_address()), "tcp");
                            listener_connected = true;
                        }
                    }
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), both_connect)
            .await
            .expect("both swarms must connect over TCP within the timeout");
    }

    /// The identify reply carries `SwarmConfig::agent_version`, not
    /// rust-libp2p's default `rust-libp2p/<version>`.
    #[tokio::test]
    async fn identify_reports_the_configured_agent_version() {
        fn build(node_key_byte: u8) -> BuiltSwarm {
            build_swarm(SwarmConfig {
                node_key: vec![node_key_byte; 32],
                bootnodes: Vec::new(),
                listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
                target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
                agent_version: "ethlambda/test",
                wire: WireConfig::Lean(LeanWireConfig {
                    validator_ids: Vec::new(),
                    attestation_committee_count: 1,
                    subscription_subnets: HashSet::new(),
                    milliseconds_per_slot: DEFAULT_MILLISECONDS_PER_SLOT,
                }),
            })
            .expect("swarm builds")
        }

        let mut dialer = build(1);
        let mut listener = build(2);

        let listener_addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } =
                listener.swarm.select_next_some().await
            {
                break address
                    .with_p2p(listener.local_peer_id)
                    .expect("failed to add peer ID to multiaddr");
            }
        };
        dialer.swarm.dial(listener_addr).expect("dial is accepted");

        let received = async {
            loop {
                tokio::select! {
                    event = dialer.swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(BehaviourEvent::Identify(
                            libp2p::identify::Event::Received { info, .. },
                        )) = event
                        {
                            return info.agent_version;
                        }
                    }
                    _ = listener.swarm.select_next_some() => {}
                }
            }
        };
        let agent_version = tokio::time::timeout(Duration::from_secs(10), received)
            .await
            .expect("identify must complete within the timeout");
        assert_eq!(agent_version, "ethlambda/test");
    }

    #[test]
    fn gossip_is_held_for_a_verdict_only_when_asked() {
        let ttl = Duration::from_secs(1);
        assert!(gossipsub_config(ttl, true).validate_messages());
        assert!(!gossipsub_config(ttl, false).validate_messages());
    }

    #[test]
    fn rejoining_a_topic_waits_out_the_backoff_peers_apply_to_a_leaver() {
        // Lighthouse leaves gossipsub's prune backoff at its default.
        let peers_backoff = libp2p::gossipsub::Config::default().prune_backoff();
        let config = gossipsub_config(Duration::from_secs(1), true);
        assert!(config.unsubscribe_backoff() >= peers_backoff);
        assert!(config.unsubscribe_backoff() >= config.prune_backoff());
    }

    /// A peer on gossipsub's defaults (Lodestar, Prysm, Teku, Nimbus) leaves a
    /// topic with the default unsubscribe backoff in its PRUNE and grafts again
    /// once that is over. What this node holds such a peer to is its own prune
    /// backoff, which gossipsub applies on the UNSUBSCRIBE before reading the
    /// PRUNE, so it must be no longer.
    #[test]
    fn a_peer_leaving_on_the_defaults_may_graft_again_once_its_backoff_ends() {
        let peers_backoff = libp2p::gossipsub::Config::default().unsubscribe_backoff();
        let config = gossipsub_config(Duration::from_secs(1), true);
        assert!(config.prune_backoff() <= peers_backoff);
    }

    /// A proposal's data columns go to the mesh rather than to every
    /// subscriber, and neither a forward queued behind them nor a column
    /// asked for by IWANT is held against a peer for arriving late.
    #[test]
    fn a_burst_of_columns_is_not_charged_to_honest_peers() {
        let config = gossipsub_config(Duration::from_secs(1), true);
        assert!(!config.flood_publish());
        assert!(config.forward_queue_duration() >= config.publish_queue_duration());
        assert!(config.iwant_followup_time() >= Duration::from_secs(12));
    }

    /// The Lodestar sequence from lambdaclass/ethlambda#1061 on two real
    /// swarms. A peer on gossipsub's defaults (10 s unsubscribe backoff, 60 s
    /// prune backoff) leaves topics on which it is in this node's mesh, then
    /// joins them again 10.5 s later, once its own backoff is over, and grafts
    /// this node. This node, the built beacon swarm with its own gossipsub
    /// config and peer scoring, must take every graft rather than refuse it
    /// with a behaviour penalty.
    ///
    /// Ten attestation subnets: past the behaviour penalty's threshold (6), so
    /// ten refused grafts would also take the score below zero. Gossipsub's
    /// backoffs run on the wall clock, so this takes about 11 s.
    #[tokio::test]
    async fn a_peer_regrafting_after_the_default_unsubscribe_backoff_keeps_its_score() {
        use libp2p::gossipsub::{ConfigBuilder, IdentTopic};

        const DIGEST: [u8; 4] = [0x8c, 0x9f, 0x62, 0xfe];
        const SUBNETS: u64 = 10;
        /// When Lodestar grafted again after leaving, in the live reproduction.
        const REGRAFT_AFTER: Duration = Duration::from_millis(10_500);

        let config = ethlambda_types::beacon::config::Config::mainnet();
        let mut node = build_swarm(SwarmConfig {
            node_key: vec![7u8; 32],
            bootnodes: Vec::new(),
            listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
            target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
            agent_version: "ethlambda/test",
            wire: WireConfig::Beacon(Box::new(crate::beacon::swarm::BeaconWireConfig {
                fork_digest: DIGEST,
                fork: ethlambda_types::beacon::fork::ForkName::Fulu,
                genesis_time: config.genesis_time,
                config,
                genesis_validators_root: ethlambda_types::beacon::primitives::Root::ZERO,
                custody_columns: Vec::new(),
                custody_group_count: ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
                custody_since_slot: 0,
                attached_validators: Default::default(),
                attestation_subnets: Vec::new(),
            })),
        })
        .expect("beacon swarm builds");

        // Gossipsub's defaults for every backoff. The short heartbeat only
        // makes the peer notice its own backoff is over promptly, as
        // gossipsub checks backoffs on its heartbeat.
        let peer_config = ConfigBuilder::default()
            .validation_mode(ValidationMode::Anonymous)
            .heartbeat_interval(Duration::from_millis(100))
            .heartbeat_initial_delay(Duration::ZERO)
            .build()
            .expect("valid gossipsub config");
        assert_eq!(peer_config.unsubscribe_backoff(), Duration::from_secs(10));
        assert_eq!(peer_config.prune_backoff(), Duration::from_secs(60));
        let peer_gossipsub =
            libp2p::gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, peer_config)
                .expect("peer gossipsub builds");
        let mut peer = libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_quic()
            .with_behaviour(|_| peer_gossipsub)
            .expect("peer behaviour builds")
            .with_swarm_config(|swarm| swarm.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        let peer_id = *peer.local_peer_id();

        let topics: Vec<IdentTopic> = (0..SUBNETS)
            .map(|subnet| IdentTopic::new(beacon::topics::attestation_topic_name(DIGEST, subnet)))
            .collect();
        for topic in &topics {
            let gossipsub = &mut node.swarm.behaviour_mut().gossipsub;
            gossipsub.subscribe(topic).expect("node subscribes");
            assert!(
                gossipsub.get_topic_params(topic).is_some(),
                "the subnet is scored"
            );
            peer.behaviour_mut()
                .subscribe(topic)
                .expect("peer subscribes");
        }

        let node_quic_addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.swarm.select_next_some().await
                && address.iter().any(|p| matches!(p, Protocol::QuicV1))
            {
                break address
                    .with_p2p(node.local_peer_id)
                    .expect("failed to add peer ID to multiaddr");
            }
        };
        peer.dial(node_quic_addr).expect("dial is accepted");

        // Drives both swarms until `done` holds of the node's gossipsub, for
        // at most `limit`, and returns whether it did.
        async fn drive_until(
            node: &mut BuiltSwarm,
            peer: &mut libp2p::Swarm<libp2p::gossipsub::Behaviour>,
            limit: Duration,
            done: impl Fn(&Gossipsub) -> bool,
        ) -> bool {
            let deadline = tokio::time::Instant::now() + limit;
            while tokio::time::Instant::now() < deadline {
                if done(&node.swarm.behaviour().gossipsub) {
                    return true;
                }
                tokio::select! {
                    _ = node.swarm.select_next_some() => {}
                    _ = peer.select_next_some() => {}
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
            done(&node.swarm.behaviour().gossipsub)
        }
        let peer_in_every_mesh = |gossipsub: &Gossipsub| {
            topics
                .iter()
                .all(|topic| gossipsub.mesh_peers(&topic.hash()).any(|id| *id == peer_id))
        };
        let peer_in_no_mesh = |gossipsub: &Gossipsub| {
            topics
                .iter()
                .all(|topic| gossipsub.mesh_peers(&topic.hash()).all(|id| *id != peer_id))
        };

        let meshed = drive_until(
            &mut node,
            &mut peer,
            Duration::from_secs(10),
            peer_in_every_mesh,
        )
        .await;
        assert!(meshed, "the peer joins the node's mesh on every subnet");

        // The peer leaves: an UNSUBSCRIBE, then a PRUNE carrying its 10 s.
        for topic in &topics {
            peer.behaviour_mut().unsubscribe(topic);
        }
        let left = drive_until(
            &mut node,
            &mut peer,
            Duration::from_secs(5),
            peer_in_no_mesh,
        )
        .await;
        assert!(left, "the node sees the peer leave every subnet");
        // Timed from when the node saw the leave, so its own backoff for the
        // peer started no later than this.
        let left_at = tokio::time::Instant::now();

        drive_until(&mut node, &mut peer, REGRAFT_AFTER, |_| false).await;
        let elapsed = left_at.elapsed();
        assert!(
            elapsed >= Duration::from_secs(10),
            "rejoined after {elapsed:?}"
        );
        for topic in &topics {
            peer.behaviour_mut()
                .subscribe(topic)
                .expect("peer subscribes again");
        }

        let regrafted = drive_until(
            &mut node,
            &mut peer,
            Duration::from_secs(5),
            peer_in_every_mesh,
        )
        .await;
        let score = node
            .swarm
            .behaviour()
            .gossipsub
            .peer_score(&peer_id)
            .expect("the beacon swarm scores peers");
        assert!(
            regrafted,
            "the node refused the peer's grafts after its unsubscribe backoff (score {score})"
        );
        assert!(
            score >= 0.0,
            "the node charged the peer for grafting after its backoff: score {score}"
        );
    }

    /// An honest go-libp2p-pubsub peer answers an IWANT with every message it
    /// named in one RPC, and gossipsub refuses an RPC over
    /// `max_publish_messages` whole. Asking one peer for more ids in a
    /// heartbeat than that cap would have the answer refused and the peer
    /// charged for the promises it did keep.
    #[test]
    fn an_iwant_never_asks_for_more_than_one_rpc_may_carry() {
        let config = gossipsub_config(Duration::from_secs(1), true);
        assert!(config.max_control_messages_sent() <= config.max_publish_messages());
    }

    /// Mainnet's schedule with gloas added after its last blob-parameter
    /// boundary, so the last two digests are a fulu one and the gloas one: the
    /// two a peer holds around the gloas boundary.
    fn subscription_test_config() -> ethlambda_types::beacon::config::Config {
        use ethlambda_types::beacon::fork::ForkName;

        let config = ethlambda_types::beacon::config::Config::mainnet();
        let last_boundary = beacon::fork_schedule::ForkSchedule::new(
            &config,
            ethlambda_types::beacon::primitives::Root::ZERO,
        )
        .entries()
        .last()
        .expect("a schedule is never empty")
        .activation_epoch;
        config.with_fork_epoch(ForkName::Gloas, last_boundary + 1_000)
    }

    /// A wire on a digest of the test's own making, which is on no schedule:
    /// the allowlist then lists every scheduled digest.
    fn subscription_test_wire() -> WireConfig {
        let fork = subscription_test_config().fork_at_epoch(0);
        subscription_test_wire_on([0u8; 4], fork)
    }

    /// [`subscription_test_config`]'s wire for a node started on `fork_digest`.
    fn subscription_test_wire_on(
        fork_digest: [u8; 4],
        fork: ethlambda_types::beacon::fork::ForkName,
    ) -> WireConfig {
        let config = subscription_test_config();
        WireConfig::Beacon(Box::new(crate::beacon::swarm::BeaconWireConfig {
            fork_digest,
            fork,
            genesis_time: config.genesis_time,
            config,
            genesis_validators_root: ethlambda_types::beacon::primitives::Root::ZERO,
            custody_columns: Vec::new(),
            custody_group_count: ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
            custody_since_slot: 0,
            attached_validators: Default::default(),
            attestation_subnets: Vec::new(),
        }))
    }

    fn subscription_test_swarm_config(node_key_byte: u8) -> SwarmConfig {
        SwarmConfig {
            node_key: vec![node_key_byte; 32],
            bootnodes: Vec::new(),
            listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
            target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
            agent_version: "ethlambda/test",
            wire: subscription_test_wire(),
        }
    }

    /// Every topic of the last `count` digests of [`subscription_test_config`]'s
    /// schedule, one list per digest, oldest first: what a peer on every
    /// subnet subscribes to under each.
    fn every_topic_of_the_last_digests(count: usize) -> Vec<Vec<libp2p::gossipsub::IdentTopic>> {
        let config = subscription_test_config();
        let schedule = beacon::fork_schedule::ForkSchedule::new(
            &config,
            ethlambda_types::beacon::primitives::Root::ZERO,
        );
        let subnets = config.attestation_subnet_count;
        let entries = schedule.entries();
        entries[entries.len() - count..]
            .iter()
            .map(|entry| beacon::topics::every_topic(entry.fork, entry.digest, subnets))
            .collect()
    }

    /// Topics another client subscribes to under `fork_digest` and this node
    /// does not list: light client updates, and the kinds of proposals this
    /// node does not follow.
    fn foreign_topics(fork_digest: [u8; 4]) -> Vec<libp2p::gossipsub::IdentTopic> {
        [
            "light_client_finality_update",
            "light_client_optimistic_update",
            "execution_proof",
            "inclusion_list",
            "blob_sidecar_0",
            "blob_sidecar_1",
        ]
        .into_iter()
        .map(|kind| beacon::topics::topic_name(fork_digest, kind))
        .map(libp2p::gossipsub::IdentTopic::new)
        .collect()
    }

    /// Connects a fresh peer subscribed to `hello` to a fresh node, has the
    /// peer subscribe to `afterwards` once they are connected, and answers
    /// with the peer's topics as the node recorded them once it has heard
    /// every topic of `awaited`. `None` if that does not happen in time.
    ///
    /// The peer subscribes to `hello` before it dials, so those subscriptions
    /// reach the node the way a connecting peer's do: all at once, in the one
    /// hello RPC gossipsub sends a new connection (rust-libp2p since gossipsub
    /// 0.50, go-libp2p-pubsub always; Teku's jvm-libp2p splits it into RPCs of
    /// at most 200). That RPC is never resent. `afterwards` travels in a later
    /// RPC on the same stream, so a node that has heard it has already dealt
    /// with the hello, whatever it did with it.
    ///
    /// The node runs the filter [`build_swarm`] gives it. The peer accepts
    /// exactly the topics it is told to subscribe to, with no limit on their
    /// number, so it can stand in for a peer running another client.
    async fn recorded_subscriptions(
        hello: &[libp2p::gossipsub::IdentTopic],
        afterwards: &[libp2p::gossipsub::IdentTopic],
        awaited: &[libp2p::gossipsub::IdentTopic],
    ) -> Option<HashSet<libp2p::gossipsub::TopicHash>> {
        recorded_subscriptions_by(subscription_test_wire(), hello, afterwards, awaited).await
    }

    /// [`recorded_subscriptions`] with the node on `node_wire`.
    async fn recorded_subscriptions_by(
        node_wire: WireConfig,
        hello: &[libp2p::gossipsub::IdentTopic],
        afterwards: &[libp2p::gossipsub::IdentTopic],
        awaited: &[libp2p::gossipsub::IdentTopic],
    ) -> Option<HashSet<libp2p::gossipsub::TopicHash>> {
        let node_config = SwarmConfig {
            wire: node_wire,
            ..subscription_test_swarm_config(1)
        };
        let mut node = build_swarm(node_config).expect("the node's swarm builds");
        // The topics the swarm joins by itself as it is built.
        let fork = subscription_test_config().fork_at_epoch(0);
        let joined_by_itself = beacon::topics::every_topic(fork, [0u8; 4], 0);
        let accepted = hello.iter().chain(afterwards).chain(&joined_by_itself);
        let accepts_what_it_is_told = subscription_filter::Allowlist::of(accepted.cloned());
        let mut peer =
            build_swarm_with_filter(subscription_test_swarm_config(2), accepts_what_it_is_told)
                .expect("the peer's swarm builds");
        let peer_id = peer.local_peer_id;
        // Leave the topics the swarm joined as it was built, so the hello
        // carries `hello` and nothing else. Nothing is connected yet, so
        // leaving them sends nothing.
        let gossipsub = &mut peer.swarm.behaviour_mut().gossipsub;
        let joined_at_build: Vec<_> = gossipsub.topics().cloned().collect();
        for topic in joined_at_build {
            gossipsub.unsubscribe(&libp2p::gossipsub::IdentTopic::new(topic.into_string()));
        }
        for topic in hello {
            gossipsub.subscribe(topic).expect("peer subscribes");
        }

        let node_addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.swarm.select_next_some().await {
                break address
                    .with_p2p(node.local_peer_id)
                    .expect("failed to add peer ID to multiaddr");
            }
        };
        peer.swarm.dial(node_addr).expect("dial is accepted");

        let recorded = |gossipsub: &Gossipsub| -> Option<HashSet<libp2p::gossipsub::TopicHash>> {
            let (_, topics) = gossipsub.all_peers().find(|(id, _)| **id == peer_id)?;
            Some(topics.into_iter().cloned().collect())
        };
        let heard = async {
            let mut sent_afterwards = false;
            loop {
                let connected = peer.swarm.is_connected(&node.local_peer_id);
                if connected && !sent_afterwards {
                    for topic in afterwards {
                        let gossipsub = &mut peer.swarm.behaviour_mut().gossipsub;
                        gossipsub.subscribe(topic).expect("peer subscribes");
                    }
                    sent_afterwards = true;
                }
                if let Some(topics) = recorded(&node.swarm.behaviour().gossipsub)
                    && awaited.iter().all(|topic| topics.contains(&topic.hash()))
                {
                    return topics;
                }
                tokio::select! {
                    _ = node.swarm.select_next_some() => {}
                    _ = peer.swarm.select_next_some() => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), heard)
            .await
            .ok()
    }

    /// A peer on every subnet sends a hello of well over 16 KiB once it holds
    /// two digests' topics, which every peer does for the epochs around a fork
    /// or blob-parameter boundary. libp2p-gossipsub 0.50 caps the
    /// subscriptions and control messages of one RPC at 16 KiB by default and
    /// refuses a bigger one outright, closing the stream it came on, so such a
    /// peer would be left out of every mesh. The lambdaclass fork had no such
    /// cap; its only bound was the frame size.
    ///
    /// One digest's topics fit under that default, which is the control: a
    /// failure on two digests is the size and nothing else.
    ///
    /// The subscription filter must not refuse that hello either, and a peer
    /// running another client adds topics this node does not list to it. With
    /// those, every listed topic is still heard and none of the others is
    /// kept.
    #[tokio::test]
    async fn a_peer_on_every_subnet_of_two_digests_is_heard_subscribing() {
        let digests = every_topic_of_the_last_digests(2);
        let one_digest = digests[1].clone();
        assert!(
            recorded_subscriptions(&one_digest, &[], &one_digest)
                .await
                .is_some(),
            "a peer on every subnet of one digest is heard"
        );

        let two_digests: Vec<_> = digests.concat();
        let topic_bytes: usize = two_digests
            .iter()
            .map(|topic| topic.hash().as_str().len())
            .sum();
        assert!(topic_bytes > 16 * 1024, "the names alone pass 16 KiB");
        assert!(
            recorded_subscriptions(&two_digests, &[], &two_digests)
                .await
                .is_some(),
            "a peer on every subnet of two digests is heard"
        );

        let foreign: Vec<_> = digests
            .iter()
            .flat_map(|topics| {
                let digest = beacon::topics::topic_digest(topics[0].hash().as_str())
                    .expect("a beacon topic names its digest");
                foreign_topics(digest)
            })
            .collect();
        let mut hello = two_digests.clone();
        hello.extend(foreign.iter().cloned());
        let recorded = recorded_subscriptions(&hello, &[], &two_digests)
            .await
            .expect("the listed topics of a hello that carries others too are heard");
        let listed: HashSet<_> = two_digests.iter().map(|topic| topic.hash()).collect();
        assert_eq!(recorded, listed, "only the listed topics are kept");
    }

    /// A subscription to a topic outside the allowlist is dropped before it is
    /// stored, which is what keeps a peer from growing this node's memory with
    /// topics of its own invention, however long their names. The listed topic
    /// in the same hello is the control: it is kept, so the hello was read.
    #[tokio::test]
    async fn a_subscription_to_an_unlisted_topic_is_not_stored() {
        use ethlambda_types::beacon::constants::DATA_COLUMN_SIDECAR_SUBNET_COUNT;

        let digests = every_topic_of_the_last_digests(1);
        let listed = digests[0][0].clone();
        let digest = beacon::topics::topic_digest(listed.hash().as_str())
            .expect("a beacon topic names its digest");

        let unlisted = [
            // A kind this node has no use for.
            beacon::topics::topic_name(digest, "light_client_finality_update"),
            // A digest the schedule never produces.
            beacon::topics::topic_name([0xde, 0xad, 0xbe, 0xef], "beacon_block"),
            // The first subnet past a family.
            beacon::topics::data_column_topic_name(digest, DATA_COLUMN_SIDECAR_SUBNET_COUNT),
            // A name far longer than any real topic's.
            beacon::topics::topic_name(digest, &"x".repeat(64 * 1024)),
            // Not shaped like a topic at all.
            "anything".to_owned(),
        ]
        .map(libp2p::gossipsub::IdentTopic::new);

        let mut hello = unlisted.to_vec();
        hello.push(listed.clone());
        let recorded = recorded_subscriptions(&hello, &[], std::slice::from_ref(&listed))
            .await
            .expect("the listed topic is heard");
        assert_eq!(recorded, HashSet::from([listed.hash()]));
    }

    /// How many bytes protobuf's varint encoding of `value` takes.
    fn varint_len(value: usize) -> usize {
        let mut len = 1;
        let mut rest = value >> 7;
        while rest > 0 {
            len += 1;
            rest >>= 7;
        }
        len
    }

    /// One length-delimited protobuf field carrying `len` bytes, with its
    /// one-byte tag and its length prefix: every field below has a tag under
    /// 16, which fits one byte.
    fn field_len(len: usize) -> usize {
        1 + varint_len(len) + len
    }

    /// What gossipsub's decoder counts against `max_control_message_size`
    /// for a hello naming `topics`: one `subscriptions` field per topic, each
    /// a `SubOpts` holding `topic_id` and three bools (`subscribe` and, in
    /// this gossipsub release, the two partial-message flags), two bytes each.
    fn hello_control_size(topics: &[libp2p::gossipsub::IdentTopic]) -> usize {
        topics
            .iter()
            .map(|topic| field_len(3 * 2 + field_len(topic.hash().as_str().len())))
            .sum()
    }

    /// The same count for an RPC whose `control` holds one IHAVE naming `ids`
    /// 20-byte message ids on a topic named `topic_len` bytes long.
    fn ihave_control_size(topic_len: usize, ids: usize) -> usize {
        let ihave = field_len(topic_len) + ids * field_len(20);
        field_len(field_len(ihave))
    }

    /// The control cap is the constant, and the largest control RPCs an honest
    /// peer sends fit under it: a go-libp2p-pubsub peer's batched IHAVEs,
    /// which it splits at 512 KiB of control from v0.17.0 on; and, computed
    /// here from the protobuf encoding, the hello of a peer holding every
    /// topic of five digests together with an IHAVE naming
    /// go-libp2p-pubsub's default `MaxIHaveLength` of 5,000 ids. And an IWANT
    /// under it names fewer than 48,000 ids, where under the frame bound it
    /// named over half a million.
    #[test]
    fn the_control_cap_holds_the_largest_honest_control_rpcs() {
        /// go-libp2p-pubsub's `DefaultMaxControlMessageSize` (v0.17.0 on):
        /// where it splits the control section of an RPC it sends.
        const GO_PUBSUB_CONTROL_SPLIT: usize = 512 * 1024;

        // The cap is pinned by value, not only by name, so a change to the
        // constant cannot move this test along with it.
        assert_eq!(MAX_CONTROL_MESSAGE_SIZE, 1_048_576);
        let config = gossipsub_config(Duration::from_secs(1), true);
        assert_eq!(config.max_control_message_size(), 1_048_576);
        const _: () = assert!(MAX_CONTROL_MESSAGE_SIZE >= 2 * GO_PUBSUB_CONTROL_SPLIT);

        let five_digests: Vec<_> = every_topic_of_the_last_digests(5).concat();
        let hello = hello_control_size(&five_digests);
        let longest_topic = five_digests
            .iter()
            .map(|topic| topic.hash().as_str().len())
            .max()
            .expect("five digests have topics");
        let ihave = ihave_control_size(longest_topic, 5_000);
        eprintln!(
            "hello of {} topics: {hello} bytes; IHAVE of 5000 ids: {ihave} bytes; cap {MAX_CONTROL_MESSAGE_SIZE}",
            five_digests.len()
        );
        assert!(
            hello + ihave <= MAX_CONTROL_MESSAGE_SIZE,
            "a five-digest hello ({hello} bytes) and a full IHAVE ({ihave} bytes) must fit"
        );

        let iwant_ids = |cap: usize| cap / field_len(20);
        assert!(iwant_ids(MAX_CONTROL_MESSAGE_SIZE) < 48_000);
        assert!(iwant_ids(MAX_COMPRESSED_PAYLOAD_SIZE) > 550_000);

        // Batched IHAVEs across topics, as one heartbeat of a peer that does
        // not split them: nine topics at the 5,000-id limit fit under the
        // cap, ten do not.
        let batched = |topics: usize| topics * ihave_control_size(longest_topic, 5_000);
        assert!(
            batched(9) <= 1_048_576,
            "nine full IHAVEs: {} bytes",
            batched(9)
        );
        assert!(
            batched(10) > 1_048_576,
            "ten full IHAVEs: {} bytes",
            batched(10)
        );
    }

    /// A hello whose control section passes [`MAX_CONTROL_MESSAGE_SIZE`] is
    /// refused whole, the listed topic in it included, and one just under the
    /// cap with the same listed topic is heard. Each pads the listed topic
    /// with one unlisted topic of the length that puts the hello where it
    /// should be; the filter drops that topic only after the size check, so
    /// the two hellos differ in size alone. The hello is never resent, so a
    /// refused one is not heard however long the node waits.
    #[tokio::test]
    async fn a_hello_over_the_control_cap_is_refused_whole() {
        let digests = every_topic_of_the_last_digests(1);
        let listed = digests[0][0].clone();
        let digest = beacon::topics::topic_digest(listed.hash().as_str())
            .expect("a beacon topic names its digest");
        let hello_with = |kind_len: usize| {
            let padding = beacon::topics::topic_name(digest, &"x".repeat(kind_len));
            let hello = vec![libp2p::gossipsub::IdentTopic::new(padding), listed.clone()];
            (hello_control_size(&hello), hello)
        };
        // Kept 64 bytes clear of the cap on each side, so an error of a few
        // bytes in `hello_control_size` cannot put either on the wrong side.
        let mut kind_len = MAX_CONTROL_MESSAGE_SIZE - 1024;
        while hello_with(kind_len + 1).0 <= MAX_CONTROL_MESSAGE_SIZE - 64 {
            kind_len += 1;
        }
        let (under_size, under) = hello_with(kind_len);
        let mut over_len = kind_len;
        while hello_with(over_len).0 <= MAX_CONTROL_MESSAGE_SIZE + 64 {
            over_len += 1;
        }
        let (over_size, over) = hello_with(over_len);
        assert!(under_size <= MAX_CONTROL_MESSAGE_SIZE && over_size > MAX_CONTROL_MESSAGE_SIZE);

        let heard_under = recorded_subscriptions(&under, &[], std::slice::from_ref(&listed))
            .await
            .expect("a hello under the control cap is heard");
        assert_eq!(heard_under, HashSet::from([listed.hash()]));

        let heard_over = recorded_subscriptions(&over, &[], std::slice::from_ref(&listed)).await;
        assert!(
            heard_over.is_none(),
            "a hello of {over_size} bytes, over the {MAX_CONTROL_MESSAGE_SIZE}-byte control cap, was heard"
        );

        // The same with the padding spread over many topics, the shape of a
        // peer holding many subnets: the cap counts the whole control
        // section, however many topics it is split into.
        const TOPICS: usize = 64;
        let many_with = |kind_len: usize| {
            let hello: Vec<_> = (0..TOPICS)
                .map(|topic| {
                    let kind = format!("{topic:02}{}", "x".repeat(kind_len));
                    libp2p::gossipsub::IdentTopic::new(beacon::topics::topic_name(digest, &kind))
                })
                .chain([listed.clone()])
                .collect();
            (hello_control_size(&hello), hello)
        };
        let mut kind_len = 1_048_576 / TOPICS - 1024;
        while many_with(kind_len + 1).0 <= 1_048_576 - 64 {
            kind_len += 1;
        }
        let (many_under_size, many_under) = many_with(kind_len);
        let mut over_len = kind_len;
        while many_with(over_len).0 <= 1_048_576 + 64 {
            over_len += 1;
        }
        let (many_over_size, many_over) = many_with(over_len);
        assert!(many_under_size <= 1_048_576 && many_over_size > 1_048_576);
        let heard_under = recorded_subscriptions(&many_under, &[], std::slice::from_ref(&listed))
            .await
            .expect("a hello of many topics under the control cap is heard");
        assert_eq!(heard_under, HashSet::from([listed.hash()]));
        let heard_over =
            recorded_subscriptions(&many_over, &[], std::slice::from_ref(&listed)).await;
        assert!(
            heard_over.is_none(),
            "a hello of {TOPICS} topics and {many_over_size} bytes was heard"
        );
    }

    /// The tests around this one start the node on a digest of their own
    /// making, for which every scheduled digest is listed. A node on the
    /// chain's current digest lists that one, the one before it and the ones
    /// to come, and keeps no subscription under a digest the chain left
    /// before: here the last blob-parameter digest of mainnet's schedule, with
    /// gloas scheduled after it. Building the node's swarm is half the test,
    /// since its own subscriptions go through the same filter.
    #[tokio::test]
    async fn a_node_on_a_scheduled_digest_keeps_nothing_under_one_the_chain_left() {
        let config = subscription_test_config();
        let schedule = beacon::fork_schedule::ForkSchedule::new(
            &config,
            ethlambda_types::beacon::primitives::Root::ZERO,
        );
        let [.., left, previous, start, next] = schedule.entries() else {
            panic!("mainnet's schedule with gloas added has more than four digests");
        };
        assert_eq!(
            [left.fork, previous.fork, start.fork],
            [ethlambda_types::beacon::fork::ForkName::Fulu; 3],
            "fulu's own digest and its two blob-parameter ones"
        );
        let block = |entry: &beacon::fork_schedule::ScheduledDigest| {
            let name = beacon::topics::topic_name(entry.digest, "beacon_block");
            libp2p::gossipsub::IdentTopic::new(name)
        };

        let listed = [block(previous), block(start), block(next)];
        let mut hello = vec![block(left)];
        hello.extend(listed.iter().cloned());
        let node_wire = subscription_test_wire_on(start.digest, start.fork);
        let recorded = recorded_subscriptions_by(node_wire, &hello, &[], &listed)
            .await
            .expect("the topics of the listed digests are heard");
        let expected: HashSet<_> = listed.iter().map(|topic| topic.hash()).collect();
        assert_eq!(recorded, expected, "nothing under the digest left is kept");
    }

    /// A peer that joins a digest while it still holds every topic of four
    /// others is heard joining. Four is the most this node's own join and
    /// leave rules ever hold at once (a boundary at every epoch), and both a
    /// join counted before the leaves that follow it and another client that
    /// holds digests longer than this node go past it. A refused join is never
    /// resent, so a per-peer limit sized from this node's own window would
    /// leave such a peer out of the new digest for good.
    #[tokio::test]
    async fn a_peer_joining_a_digest_while_holding_four_others_is_heard() {
        let digests = every_topic_of_the_last_digests(5);
        let (joined, held) = digests.split_last().expect("five digests");
        let held = held.concat();
        let every: Vec<_> = held.iter().chain(joined).cloned().collect();

        let recorded = recorded_subscriptions(&held, joined, &every)
            .await
            .expect("every topic of the fifth digest is heard");
        assert_eq!(recorded.len(), every.len());
    }

    /// No count limits a hello. One padded with far more unlisted topics than
    /// any client's hello cap (500, Prysm's and Teku's) or the whole allowlist
    /// is read like any other: its listed topic is kept and the rest dropped.
    /// Gossipsub's own per-RPC limit would refuse it whole instead, logging an
    /// `ERROR` line for every such RPC a peer cared to send.
    #[tokio::test]
    async fn a_hello_padded_with_unlisted_topics_keeps_its_listed_one() {
        let listed = every_topic_of_the_last_digests(1).concat();
        let in_hello = listed[0].clone();

        let mut hello: Vec<_> = (0..10_000)
            .map(|n| libp2p::gossipsub::IdentTopic::new(format!("unlisted_{n}")))
            .collect();
        hello.push(in_hello.clone());
        let recorded = recorded_subscriptions(&hello, &[], std::slice::from_ref(&in_hello))
            .await
            .expect("the listed topic is heard");
        assert_eq!(recorded, HashSet::from([in_hello.hash()]));
    }

    /// How many times [`concurrent_beacon_requests_on_different_protocols_never_cross`]
    /// repeats its connect-and-fire cycle.
    ///
    /// The crossing this proves against is timing-dependent: which of two
    /// substreams negotiates first depends on scheduling, not on send order
    /// (see `Behaviour`'s doc comment), so one repetition proves nothing on
    /// its own. A fresh connection per repetition, rather than reusing one
    /// connection for every pair, is what gives each repetition its own
    /// independent chance at the race.
    const CROSSING_TEST_REPETITIONS: usize = 64;

    /// Regression test for the defect this branch exists to fix: two
    /// outbound requests, on two different protocols, fired back to back on
    /// one connection — exactly [`beacon::handler::send_status`] then
    /// [`beacon::handler::request_metadata`]'s real call pattern from
    /// `ConnectionEstablished` below — must each reach the wire under their
    /// own protocol's framing, never swapped.
    ///
    /// Before the per-protocol split, both requests travelled through one
    /// shared `req_resp: request_response::Behaviour<Codec>` field via the
    /// since-dropped lambdaclass libp2p fork's `send_request_with_protocol`,
    /// which only narrows the *offered* protocol per call; the outbound
    /// `Handler` still pairs a negotiated substream with the *next unpaired*
    /// queued request (`requested_outbound.pop_front()` in
    /// libp2p-request-response's `src/handler.rs`), which is the send
    /// order only when negotiation happens to complete in send order too.
    /// When it doesn't, `write_request` is handed the wrong (protocol,
    /// request) pair: a `Status` value written under the `metadata/3`
    /// protocol is refused by `beacon_encoding::encode_status` (wrong
    /// version), which fails the write locally, and a `MetaData` value
    /// written under `status/1` encodes to an empty payload regardless of
    /// protocol and reaches the peer, which then fails to decode it as a
    /// real `Status` body. Either way, this test's answering side never
    /// manages to echo the right payload back, and the `Some(true)`
    /// assertions below fail.
    ///
    /// Splitting the shared field into one per protocol (this branch's
    /// change) makes this structurally unreachable rather than merely less
    /// likely: each protocol's own `Handler` has its own queue, with never
    /// more than the one request this test ever puts on it, so there is no
    /// shared FIFO left to reorder.
    #[tokio::test]
    async fn concurrent_beacon_requests_on_different_protocols_never_cross() {
        use crate::beacon::messages::{BeaconMetaData, BeaconStatus, MetaDataV3, StatusV1};
        use crate::beacon::protocols;
        use crate::req_resp::{Response, ResponsePayload};
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::fork::ForkName;
        use ethlambda_types::beacon::primitives::Root;
        use libp2p::request_response::{self, ResponseChannel};

        fn build(node_key_byte: u8) -> BuiltSwarm {
            build_swarm(SwarmConfig {
                node_key: vec![node_key_byte; 32],
                bootnodes: Vec::new(),
                listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
                target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
                agent_version: "ethlambda/test",
                wire: WireConfig::Beacon(Box::new(beacon::swarm::BeaconWireConfig {
                    fork_digest: [0x11, 0x22, 0x33, 0x44],
                    fork: ForkName::Fulu,
                    config: Config::mainnet(),
                    genesis_time: 0,
                    genesis_validators_root: Root::ZERO,
                    custody_columns: Vec::new(),
                    custody_group_count: ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
                    custody_since_slot: 0,
                    attached_validators: Default::default(),
                    attestation_subnets: Vec::new(),
                })),
            })
            .expect("swarm builds")
        }

        /// Every [`BehaviourEvent`] variant that carries a req/resp event,
        /// tagged with the [`ReqRespProtocol`] that names it.
        fn tag_req_resp_event(
            event: BehaviourEvent,
        ) -> Option<(ReqRespProtocol, request_response::Event<Request, Response>)> {
            let BehaviourEvent::ReqResp(event) = event else {
                return None;
            };
            Some(event.into_tagged())
        }

        /// Answer whatever the listener actually decoded, so even a garbled,
        /// crossed request gets *some* answer back rather than leaving the
        /// dialer to time out. `send_response` is a passthrough to the
        /// channel's own oneshot sender (see `execute_command`'s doc comment
        /// on its `SendResponse` arm), so any field answers it identically.
        fn answer(
            swarm: &mut libp2p::Swarm<Behaviour>,
            request: Request,
            channel: ResponseChannel<Response>,
        ) {
            let response = match request {
                Request::Status(status) => Response::success(ResponsePayload::Status(status)),
                Request::MetaData(_) => {
                    Response::success(ResponsePayload::MetaData(BeaconMetaData::V3(MetaDataV3 {
                        seq_number: 0,
                        attnets: Default::default(),
                        syncnets: Default::default(),
                        custody_group_count: 4,
                    })))
                }
                // Neither protocol this test sends is ever requested by the
                // peer here, so any other shape means the wire pairing has
                // already scrambled the request into a third variant
                // entirely; drop the channel rather than guess an answer.
                _ => return,
            };
            let _ = swarm
                .behaviour_mut()
                .req_resp
                .beacon_status_v1
                .send_response(channel, response);
        }

        let mut crossings = 0usize;

        for _ in 0..CROSSING_TEST_REPETITIONS {
            let mut dialer = build(1);
            let mut listener = build(2);

            let listener_addr = loop {
                if let SwarmEvent::NewListenAddr { address, .. } =
                    listener.swarm.select_next_some().await
                    && address.iter().any(|p| matches!(p, Protocol::Tcp(_)))
                {
                    break address
                        .with_p2p(listener.local_peer_id)
                        .expect("adds a peer id");
                }
            };
            dialer.swarm.dial(listener_addr).expect("dial is accepted");

            let (mut dialer_connected, mut listener_connected) = (false, false);
            while !(dialer_connected && listener_connected) {
                tokio::select! {
                    event = dialer.swarm.select_next_some() => {
                        if matches!(event, SwarmEvent::ConnectionEstablished { .. }) {
                            dialer_connected = true;
                        }
                    }
                    event = listener.swarm.select_next_some() => {
                        if matches!(event, SwarmEvent::ConnectionEstablished { .. }) {
                            listener_connected = true;
                        }
                    }
                }
            }

            // Fired back to back, with no `.await` of anything but the send
            // call itself in between: the same pattern `ConnectionEstablished`
            // uses for `send_status` then `request_metadata` in production.
            let status = Request::Status(BeaconStatus::V1(StatusV1 {
                fork_digest: [0x11, 0x22, 0x33, 0x44],
                finalized_root: Root::ZERO,
                finalized_epoch: 0,
                head_root: Root::ZERO,
                head_slot: 0,
            }));
            // Sent on the fields directly, as the adapter's `send_on_swarm`
            // does, so the ids are libp2p's own.
            let status_id = (
                ReqRespProtocol::BeaconStatusV1,
                dialer
                    .swarm
                    .behaviour_mut()
                    .req_resp
                    .beacon_status_v1
                    .send_request(&listener.local_peer_id, status),
            );
            let metadata_id = (
                ReqRespProtocol::BeaconMetadataV3,
                dialer
                    .swarm
                    .behaviour_mut()
                    .req_resp
                    .beacon_metadata_v3
                    .send_request(
                        &listener.local_peer_id,
                        Request::MetaData(protocols::METADATA_V3),
                    ),
            );

            let (mut status_correct, mut metadata_correct) = (None, None);
            let drive = async {
                loop {
                    if status_correct.is_some() && metadata_correct.is_some() {
                        return;
                    }
                    tokio::select! {
                        event = dialer.swarm.select_next_some() => {
                            let SwarmEvent::Behaviour(event) = event else { continue };
                            let Some((protocol, event)) = tag_req_resp_event(event) else { continue };
                            match event {
                                request_response::Event::Message {
                                    message: request_response::Message::Response { request_id, response },
                                    ..
                                } => {
                                    let id = (protocol, request_id);
                                    // Correct means both "answered" and
                                    // "answered with the payload shape this
                                    // id's own request expects": a response
                                    // that arrives but names the wrong
                                    // payload is exactly what a crossed
                                    // request looks like from here.
                                    if id == status_id {
                                        status_correct = Some(matches!(
                                            response,
                                            Response::Success {
                                                payload: ResponsePayload::Status(_)
                                            }
                                        ));
                                    } else if id == metadata_id {
                                        metadata_correct = Some(matches!(
                                            response,
                                            Response::Success {
                                                payload: ResponsePayload::MetaData(_)
                                            }
                                        ));
                                    }
                                }
                                request_response::Event::OutboundFailure { request_id, .. } => {
                                    let id = (protocol, request_id);
                                    if id == status_id {
                                        status_correct = Some(false);
                                    } else if id == metadata_id {
                                        metadata_correct = Some(false);
                                    }
                                }
                                _ => {}
                            }
                        }
                        event = listener.swarm.select_next_some() => {
                            if let SwarmEvent::Behaviour(event) = event
                                && let Some((_, request_response::Event::Message {
                                    message: request_response::Message::Request { request, channel, .. },
                                    ..
                                })) = tag_req_resp_event(event)
                            {
                                answer(&mut listener.swarm, request, channel);
                            }
                        }
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(5), drive)
                .await
                .expect("both requests must resolve within the timeout");

            if status_correct != Some(true) || metadata_correct != Some(true) {
                crossings += 1;
            }
        }

        assert_eq!(
            crossings, 0,
            "{crossings}/{CROSSING_TEST_REPETITIONS} repetitions crossed protocols"
        );
    }

    #[test]
    fn a_lean_wire_reports_its_topics_and_no_beacon_wire() {
        // The enum is what makes "subscribed to lean topics and beacon topics
        // at once" unrepresentable. `P2PServer` dispatches on it once per
        // handler, the same way `BlockChainServer` dispatches on the state
        // variant.
        let wire = Wire::Lean(LeanWire {
            attestation_topics: HashMap::new(),
            attestation_committee_count: 4,
            block_topic: block_topic(),
            aggregation_topic: aggregation_topic(),
        });
        assert!(wire.beacon().is_none());
        let lean = wire.lean().expect("a lean wire");
        assert_eq!(lean.attestation_committee_count, 4);
        assert!(lean.block_topic.to_string().starts_with("/leanconsensus/"));
    }

    /// A bootnode file naming one peer twice must not abort the node.
    ///
    /// `DialOpts::peer_id` dials under the default `DisconnectedAndNotDialing`
    /// condition, so a second dial while the first is in flight comes back as
    /// `Err(DialPeerConditionFalse)` synchronously. Two file entries decode to
    /// one `PeerId` whenever they share a secp256k1 key: the same ENR pasted
    /// twice, or an old and a new record for one node. `parse_enrs` does not
    /// dedup, so `build_swarm` has to, and it merges the address lists rather
    /// than dropping whichever entry came second.
    ///
    /// Asserting the map is asserting the dial: the actor dials one `DialOpts`
    /// per map entry, so what is checked here is the list the initial dial
    /// works through. The pure merge itself is pinned separately
    /// by [`merging_bootnodes_keeps_every_address_for_the_initial_dial`].
    ///
    /// The QUIC-only condition (`From<Multiaddr>`) this replaced was `Always`,
    /// which is why the duplicate went unnoticed before.
    #[tokio::test]
    async fn a_bootnode_named_twice_is_dialed_once_with_both_addresses() {
        let key = secp256k1::Keypair::generate();
        let public_key: PublicKey = key.public().clone().into();
        let peer_id = PeerId::from_public_key(&public_key);
        let ip = IpAddr::from(Ipv4Addr::new(203, 0, 113, 1));
        // Two records for one key: the first advertising QUIC only, the second
        // having since added TCP. Neither port is listening, which is fine —
        // the dial only has to be *taken*.
        let bootnodes = vec![
            Bootnode {
                ip,
                quic_port: Some(9001),
                tcp_port: None,
                udp_port: Some(9000),
                public_key: public_key.clone(),
                fork: None,
            },
            Bootnode {
                ip,
                quic_port: Some(9001),
                tcp_port: Some(9001),
                udp_port: Some(9000),
                public_key,
                fork: None,
            },
        ];

        let built = build_swarm(SwarmConfig {
            node_key: vec![7u8; 32],
            bootnodes,
            listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
            target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
            agent_version: "ethlambda/test",
            wire: WireConfig::Lean(LeanWireConfig {
                validator_ids: Vec::new(),
                attestation_committee_count: 1,
                subscription_subnets: HashSet::new(),
                milliseconds_per_slot: DEFAULT_MILLISECONDS_PER_SLOT,
            }),
        })
        .expect("a duplicated bootnode entry must not fail the build");

        assert_eq!(
            built.bootnode_addrs.len(),
            1,
            "the two entries name one peer, so they must collapse to one dial target"
        );
        let addrs = built
            .bootnode_addrs
            .get(&peer_id)
            .expect("the bootnode is tracked under its peer id");
        let expected: HashSet<Multiaddr> = HashSet::from([
            quic_multiaddr(ip, 9001, peer_id),
            tcp_multiaddr(ip, 9001, peer_id),
        ]);
        assert_eq!(
            addrs.iter().cloned().collect::<HashSet<_>>(),
            expected,
            "the merged list must carry every address the duplicate entries offered"
        );
    }

    /// The merge has to happen before the dial, not during it.
    ///
    /// The case that distinguishes them: a stale QUIC-only record listed ahead
    /// of a newer one for the same key that has since added a live TCP port,
    /// with the QUIC port dead. Merging while dialing takes only the first
    /// entry's addresses, so startup races a dead address alone and reaches the
    /// live one a redial interval later; merging first puts both into the one
    /// attempt the peer gets.
    #[test]
    fn merging_bootnodes_keeps_every_address_for_the_initial_dial() {
        let key = secp256k1::Keypair::generate();
        let public_key: PublicKey = key.public().clone().into();
        let peer_id = PeerId::from_public_key(&public_key);
        let ip = IpAddr::from(Ipv4Addr::new(203, 0, 113, 1));
        let bootnodes = vec![
            Bootnode {
                ip,
                quic_port: Some(9001),
                tcp_port: None,
                udp_port: Some(9000),
                public_key: public_key.clone(),
                fork: None,
            },
            Bootnode {
                ip,
                quic_port: None,
                tcp_port: Some(9002),
                udp_port: Some(9000),
                public_key,
                fork: None,
            },
            // A discv5-only seed: nothing to dial, counted separately so the
            // caller can tell "no bootnode is dialable" from "no bootnodes".
            Bootnode {
                ip,
                quic_port: None,
                tcp_port: None,
                udp_port: Some(9000),
                public_key: secp256k1::Keypair::generate().public().clone().into(),
                fork: None,
            },
        ];

        let (merged, undialable) = merge_bootnode_dial_addrs(bootnodes, random_peer());

        assert_eq!(undialable, 1, "the transport-less entry must be counted");
        assert_eq!(merged.len(), 1, "the two records name one peer");
        let addrs = merged
            .get(&peer_id)
            .expect("the peer is keyed by its peer id");
        let expected: HashSet<Multiaddr> = HashSet::from([
            quic_multiaddr(ip, 9001, peer_id),
            tcp_multiaddr(ip, 9002, peer_id),
        ]);
        assert_eq!(
            addrs.iter().cloned().collect::<HashSet<_>>(),
            expected,
            "the address only the second entry offered must reach the first dial"
        );
    }

    /// Our own key in a bootnode list is a dial to ourselves, which
    /// `Swarm::dial` refuses as `LocalPeerId`. Dropping it in the merge keeps it
    /// out of `bootnode_addrs`, so the redial path never retries it either.
    #[test]
    fn merging_bootnodes_drops_our_own_record() {
        let key = secp256k1::Keypair::generate();
        let public_key: PublicKey = key.public().clone().into();
        let local_peer_id = PeerId::from_public_key(&public_key);
        let bootnodes = vec![Bootnode {
            ip: IpAddr::from(Ipv4Addr::new(203, 0, 113, 1)),
            quic_port: Some(9001),
            tcp_port: Some(9001),
            udp_port: Some(9000),
            public_key,
            fork: None,
        }];

        let (merged, undialable) = merge_bootnode_dial_addrs(bootnodes, local_peer_id);

        assert!(merged.is_empty(), "we must not be a dial target");
        assert_eq!(
            undialable, 0,
            "our own record is not an undialable bootnode, it is not a bootnode"
        );
    }

    #[test]
    fn range_sync_state_merges_new_peer_ranges() {
        let first_peer = random_peer();
        let second_peer = random_peer();
        let mut state = RangeSyncState::new(10..101, first_peer, 100);

        state.merge_peer(second_peer, 150, 151);

        assert_eq!(state.current_range, 10..151);
        assert_eq!(state.peer_set.get(&first_peer), Some(&100));
        assert_eq!(state.peer_set.get(&second_peer), Some(&150));
    }

    #[test]
    fn range_sync_state_allows_only_one_batch_in_flight() {
        let first_peer = random_peer();
        let second_peer = random_peer();
        let mut state = RangeSyncState::new(10..3000, first_peer, 500);
        state.merge_peer(second_peer, 2000, 3000);

        let (selected_peer, batch) = state.next_batch(&[]).expect("batch available");
        assert_eq!(selected_peer, second_peer);
        assert_eq!(batch, 10..(10 + MAX_REQUEST_BLOCKS));

        state.in_flight = true;
        assert!(state.next_batch(&[]).is_none());
    }

    #[test]
    fn range_sync_state_advances_and_drops_stale_peers() {
        let stale_peer = random_peer();
        let current_peer = random_peer();
        let mut state = RangeSyncState::new(10..3000, stale_peer, 100);
        state.merge_peer(current_peer, 2999, 3000);
        state.in_flight = true;

        state.complete_batch(1033);

        assert_eq!(state.current_range, 1034..3000);
        assert!(!state.in_flight);
        assert!(!state.peer_set.contains_key(&stale_peer));
        assert_eq!(state.peer_set.get(&current_peer), Some(&2999));
    }

    /// Finding: the cached `Status` was keyed on the head's slot, so a reorg
    /// onto a sibling at the same slot, or finality moving under a head that
    /// stayed, went on advertising the old roots until the next slot.
    #[tokio::test]
    async fn the_cached_status_follows_the_head_root_and_finality_within_a_slot() {
        use ethlambda_storage::ForkCheckpoints;
        use ethlambda_types::beacon::containers::{SignedBeaconBlock, phase0};
        use ethlambda_types::beacon::primitives::Root;
        use ethlambda_types::checkpoint::Checkpoint;

        let mut server = crate::test_support::unconnected_beacon_server(
            ethlambda_types::beacon::config::Config::mainnet(),
            0,
        )
        .await;
        let block = |slot: u64, graffiti: u8| {
            SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
                message: phase0::BeaconBlock {
                    slot,
                    proposer_index: 0,
                    parent_root: Root::ZERO,
                    state_root: Root::ZERO,
                    body: phase0::BeaconBlockBody {
                        randao_reveal: Default::default(),
                        eth1_data: Default::default(),
                        graffiti: Root::repeat_byte(graffiti),
                        proposer_slashings: Default::default(),
                        attester_slashings: Default::default(),
                        attestations: Default::default(),
                        deposits: Default::default(),
                        voluntary_exits: Default::default(),
                    },
                },
                signature: Default::default(),
            })
        };
        // Before the anchor block the store was initialized with is stored,
        // the head names no block: that all-zero `Status` is not kept past
        // the block's arrival, which changes no part of the key.
        let status = server.beacon_status_v2().expect("a beacon node");
        assert_eq!(status.head_slot, 0);
        server
            .store
            .insert_signed_block(H256::ZERO, block(7, 0))
            .expect("insert anchor");
        let status = server.beacon_status_v2().expect("a beacon node");
        assert_eq!(status.head_slot, 7);

        // Two siblings at one slot, told apart by their graffiti.
        let mut siblings = Vec::new();
        for graffiti in [1, 2] {
            let block = block(9, graffiti);
            let root = block.message_hash_tree_root();
            server
                .store
                .insert_signed_block(root, block)
                .expect("insert");
            siblings.push(root);
        }
        let head = ForkCheckpoints::head_only(siblings[0]);
        server.store.update_checkpoints(head).expect("head");
        let status = server.beacon_status_v2().expect("a beacon node");
        assert_eq!(status.head_root, siblings[0]);

        // Within the slot, and with the judged head slot never set (nor would it
        // change: the slot is the same).
        let head = ForkCheckpoints::head_only(siblings[1]);
        server.store.update_checkpoints(head).expect("reorg");
        let status = server.beacon_status_v2().expect("a beacon node");
        assert_eq!(status.head_root, siblings[1]);
        assert_eq!(status.head_slot, 9);

        let finalized = Checkpoint {
            root: siblings[1],
            slot: 9,
        };
        let finality = ForkCheckpoints::new(siblings[1], None, Some(finalized));
        server.store.update_checkpoints(finality).expect("finality");
        let status = server.beacon_status_v2().expect("a beacon node");
        assert_eq!(status.finalized_root, siblings[1]);
        assert_eq!(status.finalized_epoch, 0);

        // An epoch with no block finalizes on the same root: only the epoch
        // moves.
        let finalized = Checkpoint {
            root: siblings[1],
            slot: slots_per_epoch(),
        };
        let finality = ForkCheckpoints::new(siblings[1], None, Some(finalized));
        server.store.update_checkpoints(finality).expect("finality");
        let status = server.beacon_status_v2().expect("a beacon node");
        assert_eq!(status.finalized_epoch, 1);
    }

    #[test]
    fn a_batch_held_for_custody_waits_until_its_deadline_and_no_longer() {
        let mut state = RangeSyncState::new(10..3000, random_peer(), 500);
        let start = Instant::now();

        // Only the first hold starts the wait, which is what schedules the
        // deadline once rather than on every re-check.
        assert_eq!(state.wait_for_custody(start), CustodyWait::Started);
        assert!(state.is_waiting_for_custody());
        let halfway = start + RANGE_BATCH_CUSTODY_WAIT / 2;
        assert_eq!(state.wait_for_custody(halfway), CustodyWait::Waiting);
        let deadline = start + RANGE_BATCH_CUSTODY_WAIT;
        assert_eq!(state.wait_for_custody(deadline), CustodyWait::Expired);

        assert_eq!(
            state.end_custody_wait(deadline),
            Some(RANGE_BATCH_CUSTODY_WAIT)
        );
        assert!(!state.is_waiting_for_custody());
        assert_eq!(state.end_custody_wait(deadline), None);
    }

    #[test]
    fn each_batch_gets_a_custody_wait_of_its_own() {
        let mut state = RangeSyncState::new(10..3000, random_peer(), 500);
        let start = Instant::now();
        state.wait_for_custody(start);
        let sent_at = start + 2 * RANGE_BATCH_CUSTODY_WAIT;
        assert_eq!(state.wait_for_custody(sent_at), CustodyWait::Expired);
        state.end_custody_wait(sent_at);

        // A later batch that finds custody uncovered again waits in full,
        // rather than inheriting the expired wait of the batch before it.
        assert_eq!(state.wait_for_custody(sent_at), CustodyWait::Started);
    }

    #[test]
    fn parse_enrs_extracts_ip_port_and_public_key() {
        // Values taken from a local devnet run with lean-quickstart
        let enrs = vec![
            "enr:-IW4QGGifTt9ypyMtChDISUNX3z4z5iPdiEPOmBoILvnDuWIKbWVmKXxZERPnw0piQyaBNCENFEPoIi-vxsnsrBig9MBgmlkgnY0gmlwhH8AAAGEcXVpY4IjKYlzZWNwMjU2azGhAhMMnGF1rmIPQ9tWgqfkNmvsG-aIyc9EJU5JFo3Tegys".to_string(),
            "enr:-IW4QPjoNZjNpzdjOqAR2rGguVAWmqpNCUCfbr-pp3rr6Dk6YO2KK5VWARr7BGr8BdmGmG75cBeVC2buzvtQ_nEWLKEBgmlkgnY0gmlwhH8AAAGEcXVpY4IjKolzZWNwMjU2azGhA5_HplOwUZ8wpF4O3g4CBsjRMI6kQYT7ph5LkeKzLgTS".to_string(),
            "enr:-IW4QNQN_PFdTfuYLGmdAWNivEJLT2tSZtn5jdBOImvh0QlLAJ1p8wHvvfD7aOa1lH88oJ8ddGK_a_FWqAQT_QY4qdMBgmlkgnY0gmlwhH8AAAGEcXVpY4IjK4lzZWNwMjU2azGhA7NTxgfOmGE2EQa4HhsXxFOeHdTLYIc2MEBczymm9IUN".to_string(),
            "enr:-IW4QI9EXVDvUIxTrCV51Gs2RtpmZu71S7ZP7RRg1OoSBVvGFeXkc5WleBffXwTcWX1Qa9F_N6MhH28TsGFhXkMCGvUBgmlkgnY0gmlwhH8AAAGEcXVpY4IjL4lzZWNwMjU2azGhA6Dm1X9PyyCNAm3RUGcZtG5U3imbj_MDPU5CtPnpeaKS".to_string(),
        ];

        let bootnodes = parse_enrs(enrs);

        assert_eq!(bootnodes.len(), 4);

        // All ENRs encode 127.0.0.1 as the IPv4 address
        for bootnode in &bootnodes {
            assert_eq!(bootnode.ip, IpAddr::from(Ipv4Addr::LOCALHOST));
        }

        // Each ENR encodes a distinct QUIC port
        assert_eq!(bootnodes[0].quic_port, Some(9001));
        assert_eq!(bootnodes[1].quic_port, Some(9002));
        assert_eq!(bootnodes[2].quic_port, Some(9003));
        assert_eq!(bootnodes[3].quic_port, Some(9007));

        // Verify the secp256k1 public keys (33-byte compressed format)
        let expected_pubkeys: Vec<[u8; 33]> = vec![
            hex::decode("02130c9c6175ae620f43db5682a7e4366bec1be688c9cf44254e49168dd37a0cac")
                .unwrap()
                .try_into()
                .unwrap(),
            hex::decode("039fc7a653b0519f30a45e0ede0e0206c8d1308ea44184fba61e4b91e2b32e04d2")
                .unwrap()
                .try_into()
                .unwrap(),
            hex::decode("03b353c607ce9861361106b81e1b17c4539e1dd4cb60873630405ccf29a6f4850d")
                .unwrap()
                .try_into()
                .unwrap(),
            hex::decode("03a0e6d57f4fcb208d026dd1506719b46e54de299b8ff3033d4e42b4f9e979a292")
                .unwrap()
                .try_into()
                .unwrap(),
        ];

        for (bootnode, expected) in bootnodes.iter().zip(expected_pubkeys.iter()) {
            let secp_key = secp256k1::PublicKey::try_from_bytes(expected).unwrap();
            let expected_key: PublicKey = secp_key.into();
            assert_eq!(bootnode.public_key, expected_key);
        }

        // Devnet ENRs from lean-quickstart carry no `udp` entry, so they cannot
        // seed discv5 even though they remain dialable over QUIC.
        for bootnode in &bootnodes {
            assert_eq!(bootnode.udp_port, None);
        }
    }

    #[test]
    fn parse_enrs_extracts_the_udp_port_when_present() {
        // `secp256k1` is already bound in this module to `libp2p::identity::secp256k1`
        // (see the top-of-file `use`), so reach the raw `secp256k1` crate that
        // `ethrex_p2p::types::NodeRecord::from_pairs` expects via an explicit
        // crate-root path instead of the shadowed name.
        use ::secp256k1 as raw_secp256k1;

        // Build an ENR the way ethlambda does once discovery is enabled: udp for
        // discv5, quic for libp2p, no tcp.
        let signer = raw_secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let mut pairs = ethrex_p2p::types::NodeRecordPairs {
            ip: Some(Ipv4Addr::LOCALHOST),
            udp_port: Some(9010),
            tcp_port: None,
            ..Default::default()
        };
        pairs.set_extra_int(b"quic", 9001);
        let record = NodeRecord::from_pairs(1, &signer, pairs).unwrap();

        let bootnodes = parse_enrs(vec![record.enr_url().unwrap()]);

        assert_eq!(bootnodes.len(), 1);
        assert_eq!(bootnodes[0].ip, IpAddr::from(Ipv4Addr::LOCALHOST));
        assert_eq!(bootnodes[0].quic_port, Some(9001));
        assert_eq!(bootnodes[0].udp_port, Some(9010));
    }

    #[test]
    fn parse_enrs_treats_a_zero_udp_port_as_absent() {
        use ::secp256k1 as raw_secp256k1;

        // `udp: 0` names no listener, exactly as `quic: 0` does not. Reading it
        // verbatim would seed discv5 with an undialable contact, so the record
        // survives only as a static dial target.
        let signer = raw_secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let mut pairs = ethrex_p2p::types::NodeRecordPairs {
            ip: Some(Ipv4Addr::LOCALHOST),
            udp_port: Some(0),
            tcp_port: None,
            ..Default::default()
        };
        pairs.set_extra_int(b"quic", 9001);
        let record = NodeRecord::from_pairs(1, &signer, pairs).unwrap();

        let bootnodes = parse_enrs(vec![record.enr_url().unwrap()]);

        assert_eq!(bootnodes.len(), 1);
        assert_eq!(bootnodes[0].quic_port, Some(9001));
        assert_eq!(bootnodes[0].udp_port, None);
        assert!(
            bootnodes[0].as_discovery_node().is_none(),
            "a zero udp port must not become a discv5 seed"
        );
    }

    /// The bootnode `parse_enrs` makes of a signed record holding `ip`, `ip6`,
    /// `tcp`, `udp`, and `extra_ports` under their own keys.
    fn bootnode_of(
        ip: Option<Ipv4Addr>,
        ip6: Option<std::net::Ipv6Addr>,
        tcp_port: Option<u16>,
        udp_port: Option<u16>,
        extra_ports: &[(&[u8], u64)],
    ) -> Option<Bootnode> {
        let signer = ::secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let mut pairs = ethrex_p2p::types::NodeRecordPairs {
            ip,
            ip6,
            tcp_port,
            udp_port,
            ..Default::default()
        };
        for (key, port) in extra_ports {
            assert!(pairs.set_extra_int(key, *port));
        }
        let record = NodeRecord::from_pairs(1, &signer, pairs).unwrap();
        parse_enrs(vec![record.enr_url().unwrap()]).pop()
    }

    #[test]
    fn parse_enrs_reads_an_ipv6_records_ports_as_the_ipv6_ones() {
        let v6: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
        let ports = |bootnode: &Bootnode| {
            assert_eq!(bootnode.ip, IpAddr::from(v6));
            (bootnode.tcp_port, bootnode.udp_port, bootnode.quic_port)
        };

        let own: [(&[u8], u64); 3] = [(b"tcp6", 9001), (b"udp6", 9000), (b"quic6", 9002)];
        let bootnode = bootnode_of(None, Some(v6), None, None, &own).expect("kept");
        assert_eq!(ports(&bootnode), (Some(9001), Some(9000), Some(9002)));
        let peer_id = bootnode.peer_id();
        assert_eq!(
            bootnode_dial_addrs(&bootnode, peer_id),
            [
                format!("/ip6/2001:db8::7/udp/9002/quic-v1/p2p/{peer_id}"),
                format!("/ip6/2001:db8::7/tcp/9001/p2p/{peer_id}"),
            ]
            .map(|addr| addr.parse::<Multiaddr>().unwrap())
        );
        let seed = bootnode.as_discovery_node().expect("seeds discv5");
        assert_eq!((seed.ip, seed.udp_port), (v6.into(), 9000));

        // Its own entries win over the shared ones, which fill in for a missing
        // `tcp6` or `udp6`. Nothing fills in for a missing `quic6`.
        let both = bootnode_of(None, Some(v6), Some(1), Some(2), &own).expect("kept");
        assert_eq!(ports(&both), (Some(9001), Some(9000), Some(9002)));
        let shared = bootnode_of(None, Some(v6), Some(1), Some(2), &[(b"quic", 3)]).expect("kept");
        assert_eq!(ports(&shared), (Some(1), Some(2), None));

        // So a record with `quic` alone names no port at its IPv6 address.
        assert!(bootnode_of(None, Some(v6), None, None, &[(b"quic", 3)]).is_none());
    }

    #[test]
    fn parse_enrs_keeps_a_dual_stack_record_at_the_address_it_can_reach() {
        let v4 = Ipv4Addr::new(203, 0, 113, 7);
        let v6: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
        let v6_ports: [(&[u8], u64); 2] = [(b"tcp6", 9001), (b"udp6", 9000)];

        let bootnode = bootnode_of(Some(v4), Some(v6), Some(1), Some(2), &v6_ports).expect("kept");
        assert_eq!(bootnode.ip, IpAddr::from(v4));
        assert_eq!((bootnode.tcp_port, bootnode.udp_port), (Some(1), Some(2)));

        // With no port for the IPv4 address there is nothing to reach there.
        let bootnode = bootnode_of(Some(v4), Some(v6), None, None, &v6_ports).expect("kept");
        assert_eq!(bootnode.ip, IpAddr::from(v6));
        assert_eq!(
            (bootnode.tcp_port, bootnode.udp_port),
            (Some(9001), Some(9000))
        );
    }

    #[test]
    fn parse_enrs_drops_a_record_whose_only_ports_are_zero() {
        use ::secp256k1 as raw_secp256k1;

        // Neither port is dialable, so nothing downstream can ever use this
        // record: the same outcome as a record carrying no ports at all.
        let signer = raw_secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let mut pairs = ethrex_p2p::types::NodeRecordPairs {
            ip: Some(Ipv4Addr::LOCALHOST),
            udp_port: Some(0),
            tcp_port: None,
            ..Default::default()
        };
        pairs.set_extra_int(b"quic", 0);
        let record = NodeRecord::from_pairs(1, &signer, pairs).unwrap();

        assert!(parse_enrs(vec![record.enr_url().unwrap()]).is_empty());
    }

    #[test]
    fn parse_enrs_keeps_a_quic_less_record_and_dials_it_over_tcp() {
        // Some nodes advertise `tcp` and `udp` but no `quic`, so requiring
        // `quic` here would drop the entire mainnet bootstrap list and leave
        // discv5 with nothing to seed from. Now that TCP is a transport we
        // speak, such a record is not merely kept as a seed: the one that
        // carries `tcp` becomes a static dial target too, over that port alone.
        //
        // The two ENRs are from eth-clients/mainnet's `bootstrap_nodes.yaml`,
        // and they differ in exactly the way that matters here: the first
        // advertises `tcp` and the second does not.
        let enrs = vec![
            "enr:-Iu4QLm7bZGdAt9NSeJG0cEnJohWcQTQaI9wFLu3Q7eHIDfrI4cwtzvEW3F3VbG9XdFXlrHyFGeXPn9snTCQJ9bnMRABgmlkgnY0gmlwhAOTJQCJc2VjcDI1NmsxoQIZdZD6tDYpkpEfVo5bgiU8MGRjhcOmHGD2nErK0UKRrIN0Y3CCIyiDdWRwgiMo".to_string(),
            "enr:-Le4QPUXJS2BTORXxyx2Ia-9ae4YqA_JWX3ssj4E_J-3z1A-HmFGrU8BpvpqhNabayXeOZ2Nq_sbeDgtzMJpLLnXFgAChGV0aDKQtTA_KgEAAAAAIgEAAAAAAIJpZIJ2NIJpcISsaa0Zg2lwNpAkAIkHAAAAAPA8kv_-awoTiXNlY3AyNTZrMaEDHAD2JKYevx89W0CcFJFiskdcEzkH_Wdv9iW42qLK79ODdWRwgiMohHVkcDaCI4I".to_string(),
        ];

        let bootnodes = parse_enrs(enrs);

        assert_eq!(bootnodes.len(), 2, "a quic-less ENR is still a valid seed");
        for bootnode in &bootnodes {
            assert_eq!(bootnode.quic_port, None);
            // The whole point of keeping them: a `udp` port means discv5 can
            // use them, which is what `as_discovery_node` reports.
            assert_eq!(bootnode.udp_port, Some(9000));
            assert!(bootnode.as_discovery_node().is_some());
        }

        // What the TCP transport changed: the first record's `tcp` entry is now
        // a dial target, where before it produced no address and the bootnode
        // was a discv5 seed and nothing more.
        assert_eq!(bootnodes[0].tcp_port, Some(9000));
        let peer_id = PeerId::from_public_key(&bootnodes[0].public_key);
        assert_eq!(
            bootnode_dial_addrs(&bootnodes[0], peer_id),
            vec![
                format!("/ip4/3.147.37.0/tcp/9000/p2p/{peer_id}")
                    .parse::<Multiaddr>()
                    .unwrap()
            ],
            "a tcp-only bootnode is dialed over tcp alone"
        );

        // The second advertises neither, so it stays a seed with nothing to
        // dial: this is the case the `warn` in `build_swarm` counts.
        assert_eq!(bootnodes[1].tcp_port, None);
        let seed_only = PeerId::from_public_key(&bootnodes[1].public_key);
        assert!(bootnode_dial_addrs(&bootnodes[1], seed_only).is_empty());
    }

    #[test]
    fn a_peer_advertising_both_transports_is_dialed_over_quic_first() {
        // Position in this list used to decide nothing, because libp2p raced
        // every address at once. `DIAL_ADDRESS_CONCURRENCY` made it decide
        // which transport the peer is reached over whenever it answers on
        // both, so the order is asserted rather than left to read like
        // incidental construction order.
        let peer_id = random_peer();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

        let addrs = dial_addrs(ip, Some(9000), Some(9001), peer_id);

        assert_eq!(
            addrs,
            vec![
                quic_multiaddr(ip, 9000, peer_id),
                tcp_multiaddr(ip, 9001, peer_id),
            ],
            "quic has to come first, or the reservation is the wrong way round"
        );
    }

    #[test]
    fn parse_enrs_skips_malformed_records_but_keeps_the_valid_one() {
        // The rewrite's whole point is that one bad line in the bootnode file
        // must not take the others down with it. Feed it a mix of the ways an
        // entry can be malformed, plus one genuinely valid ENR (reused from
        // `parse_enrs_extracts_ip_port_and_public_key`), and check the valid
        // one survives and nothing panics along the way.
        let enrs = vec![
            "not-an-enr-at-all".to_string(), // missing "enr:" prefix
            "enr:not valid base64!!!".to_string(), // non-base64 garbage
            "enr:AAAAAAAAAAAAAAAA".to_string(), // valid base64, not valid RLP
            "enr:-IW4QGGifTt9ypyMtChDISUNX3z4z5iPdiEPOmBoILvnDuWIKbWVmKXxZERPnw0piQyaBNCENFEPoIi-vxsnsrBig9MBgmlkgnY0gmlwhH8AAAGEcXVpY4IjKYlzZWNwMjU2azGhAhMMnGF1rmIPQ9tWgqfkNmvsG-aIyc9EJU5JFo3Tegys".to_string(),
        ];

        let bootnodes = parse_enrs(enrs);

        assert_eq!(bootnodes.len(), 1, "exactly the one valid ENR must survive");
        assert_eq!(bootnodes[0].ip, IpAddr::from(Ipv4Addr::LOCALHOST));
        assert_eq!(bootnodes[0].quic_port, Some(9001));
    }

    /// A secp256k1 peer id, the kind every lean and beacon node runs with.
    fn secp256k1_peer_id() -> PeerId {
        PeerId::from_public_key(&Keypair::generate_secp256k1().public())
    }

    /// The address `run_node` binds discovery to.
    const IPV4_DISCOVERY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

    /// The reason `parse_bootnode` refuses `entry`, panicking if it accepts it.
    fn bootnode_refusal(entry: &str) -> String {
        parse_bootnode(entry, IPV4_DISCOVERY).expect_err("the entry must be refused")
    }

    #[test]
    fn parse_bootnode_reads_an_enr_with_or_without_its_prefix() {
        // Reused from `parse_enrs_extracts_ip_port_and_public_key`.
        let enr = "enr:-IW4QGGifTt9ypyMtChDISUNX3z4z5iPdiEPOmBoILvnDuWIKbWVmKXxZERPnw0piQyaBNCENFEPoIi-vxsnsrBig9MBgmlkgnY0gmlwhH8AAAGEcXVpY4IjKYlzZWNwMjU2azGhAhMMnGF1rmIPQ9tWgqfkNmvsG-aIyc9EJU5JFo3Tegys";

        let prefixed = parse_bootnode(enr, IPV4_DISCOVERY).unwrap();
        assert_eq!(prefixed.ip, IpAddr::from(Ipv4Addr::LOCALHOST));
        assert_eq!(prefixed.quic_port, Some(9001));

        let bare = parse_bootnode(enr.strip_prefix("enr:").unwrap(), IPV4_DISCOVERY).unwrap();
        assert_eq!(bare.ip, prefixed.ip);
        assert_eq!(bare.quic_port, prefixed.quic_port);
        assert_eq!(bare.tcp_port, prefixed.tcp_port);
        assert_eq!(bare.udp_port, prefixed.udp_port);
        assert_eq!(bare.public_key, prefixed.public_key);
    }

    #[test]
    fn parse_bootnode_reads_a_tcp_multiaddr_as_a_tcp_dial_target() {
        let peer_id = secp256k1_peer_id();
        // Surrounding whitespace, as a comma-separated list leaves it, is trimmed.
        let entry = format!("  /ip4/1.2.3.4/tcp/9000/p2p/{peer_id} ");

        let bootnode = parse_bootnode(&entry, IPV4_DISCOVERY).unwrap();

        assert_eq!(bootnode.ip, IpAddr::from(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(bootnode.tcp_port, Some(9000));
        assert_eq!(bootnode.quic_port, None);
        assert_eq!(bootnode.udp_port, None);
    }

    #[test]
    fn parse_bootnode_reads_a_quic_v1_multiaddr_as_a_quic_dial_target() {
        let peer_id = secp256k1_peer_id();
        let entry = format!("/ip4/1.2.3.4/udp/9001/quic-v1/p2p/{peer_id}");

        let bootnode = parse_bootnode(&entry, IPV4_DISCOVERY).unwrap();

        assert_eq!(bootnode.quic_port, Some(9001));
        assert_eq!(bootnode.tcp_port, None);
        assert_eq!(bootnode.udp_port, None);
    }

    #[test]
    fn parse_bootnode_reads_a_bare_udp_multiaddr_as_a_discv5_seed() {
        let peer_id = secp256k1_peer_id();
        let entry = format!("/ip4/1.2.3.4/udp/9000/p2p/{peer_id}");

        let bootnode = parse_bootnode(&entry, IPV4_DISCOVERY).unwrap();

        assert_eq!(bootnode.udp_port, Some(9000));
        assert_eq!(bootnode.quic_port, None);
        assert_eq!(bootnode.tcp_port, None);
        let node = bootnode
            .as_discovery_node()
            .expect("a secp256k1 UDP bootnode must seed discv5");
        assert_eq!(node.udp_port, 9000);
    }

    #[test]
    fn parse_bootnode_reads_an_ip6_multiaddr() {
        let peer_id = secp256k1_peer_id();
        let entry = format!("/ip6/2001:db8::1/tcp/9000/p2p/{peer_id}");

        let bootnode = parse_bootnode(&entry, IPV4_DISCOVERY).unwrap();

        assert_eq!(bootnode.ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(bootnode.tcp_port, Some(9000));
    }

    /// The swarm dials an IPv6 address, but discovery bound to IPv4 cannot
    /// reach one, so an IPv6 entry that is only a discv5 contact is refused
    /// there and kept when discovery binds IPv6.
    #[test]
    fn parse_bootnode_refuses_an_ip6_discv5_contact_only_for_ipv4_discovery() {
        let peer_id = secp256k1_peer_id();
        let quic_entry = format!("/ip6/2001:db8::1/udp/9001/quic-v1/p2p/{peer_id}");
        let discv5_entry = format!("/ip6/2001:db8::1/udp/9000/p2p/{peer_id}");

        let quic = parse_bootnode(&quic_entry, IPV4_DISCOVERY)
            .expect("an IPv6 QUIC entry is dialed by the swarm");
        assert_eq!(quic.quic_port, Some(9001));

        let reason = bootnode_refusal(&discv5_entry);
        assert!(reason.contains("IPv6"), "{reason}");
        assert!(reason.contains("IPv4 (0.0.0.0)"), "{reason}");

        let ipv6_discovery = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let discv5 = parse_bootnode(&discv5_entry, ipv6_discovery)
            .expect("discovery bound to IPv6 can reach an IPv6 contact");
        assert_eq!(discv5.udp_port, Some(9000));
        // A `::` socket is dual-stack by default, so an IPv4 contact is kept too.
        let ipv4_entry = format!("/ip4/1.2.3.4/udp/9000/p2p/{peer_id}");
        parse_bootnode(&ipv4_entry, ipv6_discovery).expect("an IPv4 contact is not refused");
    }

    #[test]
    fn parse_bootnode_takes_the_public_key_from_the_peer_id() {
        let peer_id = secp256k1_peer_id();
        let entry = format!("/ip4/1.2.3.4/tcp/9000/p2p/{peer_id}");

        let bootnode = parse_bootnode(&entry, IPV4_DISCOVERY).unwrap();

        assert_eq!(PeerId::from_public_key(&bootnode.public_key), peer_id);
    }

    /// `beacon` adds its `--bootnodes` entries to the network's ENR list and
    /// leaves duplicates to this merge, so a multiaddr typed for a peer the
    /// network also lists must land in that peer's one dial: the two parse paths
    /// have to key the peer alike.
    #[test]
    fn a_multiaddr_and_an_enr_for_one_peer_merge_into_one_dial() {
        // Reused from `parse_enrs_extracts_ip_port_and_public_key`: localhost,
        // `quic` 9001, no `tcp`.
        let enr = parse_bootnode("enr:-IW4QGGifTt9ypyMtChDISUNX3z4z5iPdiEPOmBoILvnDuWIKbWVmKXxZERPnw0piQyaBNCENFEPoIi-vxsnsrBig9MBgmlkgnY0gmlwhH8AAAGEcXVpY4IjKYlzZWNwMjU2azGhAhMMnGF1rmIPQ9tWgqfkNmvsG-aIyc9EJU5JFo3Tegys", IPV4_DISCOVERY).unwrap();
        let peer_id = enr.peer_id();
        let typed = parse_bootnode(
            &format!("/ip4/203.0.113.7/tcp/9000/p2p/{peer_id}"),
            IPV4_DISCOVERY,
        )
        .unwrap();
        assert_eq!(typed.peer_id(), peer_id);

        let (merged, undialable) = merge_bootnode_dial_addrs(vec![typed, enr], random_peer());

        assert_eq!(undialable, 0);
        assert_eq!(merged.len(), 1, "the two entries name one peer");
        let addrs = merged
            .get(&peer_id)
            .expect("the peer is keyed by its peer id");
        let expected: HashSet<Multiaddr> = HashSet::from([
            tcp_multiaddr(IpAddr::from(Ipv4Addr::new(203, 0, 113, 7)), 9000, peer_id),
            quic_multiaddr(IpAddr::from(Ipv4Addr::LOCALHOST), 9001, peer_id),
        ]);
        assert_eq!(addrs.iter().cloned().collect::<HashSet<_>>(), expected);
    }

    #[test]
    fn parse_bootnode_refuses_a_multiaddr_without_a_peer_id() {
        for entry in [
            "/ip4/1.2.3.4/tcp/9000",
            "/ip4/1.2.3.4/udp/9001/quic-v1",
            "/ip4/1.2.3.4/udp/9000",
        ] {
            let reason = bootnode_refusal(entry);
            assert!(reason.contains("missing /p2p"), "{entry}: {reason}");
        }
    }

    #[test]
    fn parse_bootnode_refuses_a_dns_multiaddr() {
        let peer_id = secp256k1_peer_id();
        let reason = bootnode_refusal(&format!("/dns4/boot.example.com/tcp/9000/p2p/{peer_id}"));
        assert!(reason.contains("DNS"), "{reason}");
    }

    #[test]
    fn parse_bootnode_refuses_draft_quic() {
        let peer_id = secp256k1_peer_id();
        let reason = bootnode_refusal(&format!("/ip4/1.2.3.4/udp/9001/quic/p2p/{peer_id}"));
        assert!(reason.contains("quic-v1"), "{reason}");
    }

    #[test]
    fn parse_bootnode_refuses_port_zero() {
        let peer_id = secp256k1_peer_id();
        for entry in [
            format!("/ip4/1.2.3.4/tcp/0/p2p/{peer_id}"),
            format!("/ip4/1.2.3.4/udp/0/quic-v1/p2p/{peer_id}"),
            format!("/ip4/1.2.3.4/udp/0/p2p/{peer_id}"),
        ] {
            let reason = bootnode_refusal(&entry);
            assert!(reason.contains("port 0"), "{entry}: {reason}");
        }
    }

    #[test]
    fn parse_bootnode_refuses_transports_it_does_not_speak() {
        let peer_id = secp256k1_peer_id();
        for (entry, expected) in [
            (
                format!("/ip4/1.2.3.4/tcp/9000/ws/p2p/{peer_id}"),
                "unsupported /ws",
            ),
            (
                format!("/ip4/1.2.3.4/tcp/9000/wss/p2p/{peer_id}"),
                "unsupported /wss",
            ),
            (
                format!("/ip4/1.2.3.4/udp/9001/quic-v1/webtransport/p2p/{peer_id}"),
                "unsupported /webtransport",
            ),
            (
                format!("/ip4/1.2.3.4/tcp/9000/p2p/{peer_id}/p2p-circuit"),
                "unexpected /p2p-circuit",
            ),
            (
                format!("/ip4/1.2.3.4/tcp/9000/tcp/9001/p2p/{peer_id}"),
                "unsupported /tcp",
            ),
            (format!("/ip4/1.2.3.4/p2p/{peer_id}"), "names no transport"),
            (
                format!("/ip4/1.2.3.4/sctp/9000/p2p/{peer_id}"),
                "unsupported transport",
            ),
        ] {
            let reason = bootnode_refusal(&entry);
            assert!(reason.contains(expected), "{entry}: {reason}");
        }
    }

    #[test]
    fn parse_bootnode_refuses_garbage_an_empty_entry_and_a_malformed_enr() {
        assert!(bootnode_refusal("").contains("empty"));
        assert!(bootnode_refusal("   ").contains("empty"));
        assert!(bootnode_refusal("1.2.3.4:9000").contains("neither a multiaddr"));
        assert!(bootnode_refusal("enr:not valid base64!!!").contains("invalid ENR"));
        assert!(bootnode_refusal("/not/a/multiaddr").contains("invalid multiaddr"));
    }

    #[test]
    fn parse_bootnode_refuses_a_peer_id_that_hashes_its_key() {
        // An RSA key is too long to inline, so its peer id is a sha256 digest
        // and there is no key to read back. Any digest stands in for one here.
        const SHA2_256_MULTIHASH_CODE: u64 = 0x12;
        let digest =
            libp2p::multihash::Multihash::<64>::wrap(SHA2_256_MULTIHASH_CODE, &[7; 32]).unwrap();
        let peer_id = PeerId::from_multihash(digest).unwrap();

        let reason = bootnode_refusal(&format!("/ip4/1.2.3.4/tcp/9000/p2p/{peer_id}"));

        assert!(reason.contains("does not embed its public key"), "{reason}");
    }

    #[test]
    fn parse_bootnode_refuses_a_peer_id_that_is_not_its_keys_canonical_encoding() {
        // A secp256k1 key encodes as its type (field 1: `08 02`), then its
        // data (field 2). The decoder takes the fields in either order, so
        // swapping them embeds the same key under a different id.
        let canonical = Keypair::generate_secp256k1().public().encode_protobuf();
        assert_eq!(canonical[..2], [0x08, 0x02], "the type field leads");
        let reordered = [&canonical[2..], &canonical[..2]].concat();
        const IDENTITY_MULTIHASH_CODE: u64 = 0;
        let multihash =
            libp2p::multihash::Multihash::<64>::wrap(IDENTITY_MULTIHASH_CODE, &reordered).unwrap();
        let peer_id = PeerId::from_multihash(multihash).unwrap();
        let key = PublicKey::try_decode_protobuf(&reordered).expect("the key still decodes");
        assert_ne!(PeerId::from_public_key(&key), peer_id);

        let reason = bootnode_refusal(&format!("/ip4/1.2.3.4/tcp/9000/p2p/{peer_id}"));

        assert!(reason.contains("not the canonical encoding"), "{reason}");
    }

    #[test]
    fn parse_bootnode_refuses_a_bare_udp_multiaddr_with_a_key_discv5_cannot_use() {
        let peer_id = PeerId::from_public_key(&Keypair::generate_ed25519().public());

        // Dialable transports take any key libp2p can authenticate.
        let tcp = parse_bootnode(
            &format!("/ip4/1.2.3.4/tcp/9000/p2p/{peer_id}"),
            IPV4_DISCOVERY,
        )
        .unwrap();
        assert_eq!(tcp.tcp_port, Some(9000));

        // A discv5 contact cannot: discv5 speaks secp256k1 only, so nothing
        // could use this entry at all.
        let reason = bootnode_refusal(&format!("/ip4/1.2.3.4/udp/9000/p2p/{peer_id}"));
        assert!(reason.contains("secp256k1"), "{reason}");
    }

    /// A connection the limits refuse must leave no trace in any
    /// request/response field.
    ///
    /// `request_response::Behaviour` records a connection when its handler is
    /// built and forgets it only on `ConnectionClosed`. A refused connection
    /// never gets one: the swarm reports it with a `ListenFailure` and nothing
    /// else. So a field asked before the limits keeps a connection the swarm
    /// never had, and once the peer's real connections close it still counts
    /// one. With debug assertions that trips request-response's own
    /// `debug_assert` in `on_connection_closed` and kills the P2P task; without
    /// them, requests to that peer can be routed to the phantom and vanish
    /// without an `OutboundFailure`.
    ///
    /// Drives the composed [`Behaviour`] the way the swarm does: a peer
    /// already holding [`beacon::swarm::MAX_CONNECTIONS_PER_PEER`] connections
    /// opens one more, then the ones it held close.
    #[tokio::test]
    async fn a_connection_the_limits_refuse_leaves_no_request_response_state() {
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::fork::ForkName;
        use ethlambda_types::beacon::primitives::Root;
        use libp2p::core::ConnectedPoint;
        use libp2p::swarm::{
            ConnectionId, ListenError,
            behaviour::{ConnectionClosed, ConnectionEstablished, FromSwarm, ListenFailure},
        };

        let mut built = build_swarm(SwarmConfig {
            node_key: vec![7u8; 32],
            bootnodes: Vec::new(),
            listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
            target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
            agent_version: "ethlambda/test",
            wire: WireConfig::Beacon(Box::new(beacon::swarm::BeaconWireConfig {
                fork_digest: [0x11, 0x22, 0x33, 0x44],
                fork: ForkName::Fulu,
                config: Config::mainnet(),
                genesis_time: 0,
                genesis_validators_root: Root::ZERO,
                custody_columns: Vec::new(),
                custody_group_count: ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
                custody_since_slot: 0,
                attached_validators: Default::default(),
                attestation_subnets: Vec::new(),
            })),
        })
        .expect("swarm builds");
        let behaviour = built.swarm.behaviour_mut();

        let peer = random_peer();
        let local_addr: Multiaddr = "/ip4/127.0.0.1/tcp/9001".parse().expect("valid multiaddr");
        let send_back_addr: Multiaddr = "/ip4/192.0.2.1/tcp/9001".parse().expect("valid multiaddr");
        let endpoint = ConnectedPoint::Listener {
            local_addr: local_addr.clone(),
            send_back_addr: send_back_addr.clone(),
        };

        let max_per_peer = beacon::swarm::MAX_CONNECTIONS_PER_PEER as usize;
        let held: Vec<ConnectionId> = (0..max_per_peer).map(ConnectionId::new_unchecked).collect();
        for (other_established, &connection_id) in held.iter().enumerate() {
            let admitted = behaviour.handle_established_inbound_connection(
                connection_id,
                peer,
                &local_addr,
                &send_back_addr,
            );
            assert!(admitted.is_ok(), "within the per-peer limit");
            behaviour.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id: peer,
                connection_id,
                endpoint: &endpoint,
                failed_addresses: &[],
                other_established,
            }));
        }

        let refused = ConnectionId::new_unchecked(max_per_peer);
        let cause = behaviour
            .handle_established_inbound_connection(refused, peer, &local_addr, &send_back_addr)
            .err()
            .expect("the per-peer limit refuses one connection too many");
        let error = ListenError::Denied { cause };
        behaviour.on_swarm_event(FromSwarm::ListenFailure(ListenFailure {
            local_addr: &local_addr,
            send_back_addr: &send_back_addr,
            error: &error,
            connection_id: refused,
            peer_id: Some(peer),
        }));

        for (closed, &connection_id) in held.iter().enumerate() {
            behaviour.on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
                peer_id: peer,
                connection_id,
                endpoint: &endpoint,
                cause: None,
                remaining_established: held.len() - closed - 1,
            }));
        }

        let blocks_by_range = &behaviour.req_resp.beacon_blocks_by_range;
        assert!(
            !blocks_by_range.is_connected(&peer),
            "a request/response field still holds the connection the limits refused"
        );
    }

    /// A column ask for `block_root`'s `columns`, alone, as `fetch_block`
    /// hands it over.
    async fn fetch_missing_columns(server: &mut P2PServer, block_root: H256, columns: Vec<u64>) {
        fetch_missing(server, vec![column_fetch(block_root, columns)]).await;
    }

    fn column_fetch(block_root: H256, columns: Vec<u64>) -> FetchRequest {
        FetchRequest {
            block_root,
            needs_block: false,
            needs_envelope: false,
            columns,
        }
    }

    /// Each `DataColumnsByRoot` request on the wire, as the blocks it asks
    /// about with the columns asked of each.
    fn column_requests(server: &P2PServer) -> Vec<Vec<(H256, Vec<u64>)>> {
        server
            .outbound_requests
            .values()
            .filter_map(|kind| match kind {
                PendingRequestKind::Columns(asks) => Some(
                    asks.iter()
                        .map(|ask| (ask.block_root, ask.columns.clone()))
                        .collect(),
                ),
                _ => None,
            })
            .collect()
    }

    /// A beacon server with a custodian of column 1 and a peer that has said
    /// nothing about its custody.
    async fn column_server() -> (P2PServer, PeerId, PeerId) {
        let mut server = test_support::unconnected_beacon_server(
            ethlambda_types::beacon::config::Config::mainnet(),
            0,
        )
        .await;
        let holder = random_peer();
        let silent = random_peer();
        for peer in [holder, silent] {
            server
                .connected_peers
                .insert(peer, ConnectionDirection::Inbound);
        }
        server.peer_custody.insert(holder, vec![1]);
        (server, holder, silent)
    }

    #[tokio::test]
    async fn columns_nobody_could_be_asked_for_are_asked_of_the_first_peer_that_keeps_them() {
        let (mut server, holder, silent) = column_server().await;
        server.connected_peers.clear();
        let root = H256::repeat_byte(0x71);
        fetch_missing_columns(&mut server, root, vec![1, 2]).await;
        assert!(server.outbound_requests.is_empty(), "nobody is connected");

        server
            .connected_peers
            .insert(holder, ConnectionDirection::Inbound);
        ask_new_custodian(&mut server, &[7]).await;
        assert!(server.outbound_requests.is_empty(), "not a missing column");

        ask_new_custodian(&mut server, &[1]).await;
        assert_eq!(column_requests(&server), vec![vec![(root, vec![1])]]);
        assert_eq!(server.unasked_columns[&root].1, vec![2], "2 still waits");

        // The same news again asks nothing: 1 is no longer unasked.
        ask_new_custodian(&mut server, &[1]).await;
        assert_eq!(server.outbound_requests.len(), 1);

        // A custodian of 2 joins the lookup that is open by now.
        server
            .connected_peers
            .insert(silent, ConnectionDirection::Inbound);
        server.peer_custody.insert(silent, vec![2]);
        ask_new_custodian(&mut server, &[2]).await;
        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.asked, HashMap::from([(1, holder), (2, silent)]));
        assert!(server.unasked_columns.is_empty());
    }

    #[tokio::test]
    async fn an_open_lookup_asks_a_new_custodian_for_what_nobody_covered() {
        let (mut server, holder, silent) = column_server().await;
        server.connected_peers.remove(&silent);
        let root = H256::repeat_byte(0x72);
        let mut pending = PendingColumnRequest::new(vec![1, 2], 5);
        pending.asked.insert(1, holder);
        server.pending_column_requests.insert(root, pending);

        server
            .connected_peers
            .insert(silent, ConnectionDirection::Inbound);
        server.peer_custody.insert(silent, vec![2]);
        ask_new_custodian(&mut server, &[2]).await;

        assert_eq!(column_requests(&server), vec![vec![(root, vec![2])]]);
    }

    /// An ask for one of a block's columns that reaches nobody puts it back
    /// beside the ones that were not asked for, each once. The wait goes on from
    /// where it was, and one that has run out leaves nothing behind.
    #[tokio::test]
    async fn a_failed_ask_for_one_column_keeps_the_others_waiting() {
        let (mut server, _, _) = column_server().await;
        server.connected_peers.clear();
        let root = H256::repeat_byte(0x75);
        let since = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("the clock is past a second");
        server.unasked_columns.insert(root, (since, vec![1, 2]));

        for _ in 0..2 {
            ask_new_custodian(&mut server, &[1]).await;
            assert!(server.outbound_requests.is_empty(), "nobody is connected");
            let (kept_since, mut kept) = server.unasked_columns[&root].clone();
            kept.sort_unstable();
            assert_eq!((kept_since, kept), (since, vec![1, 2]));
        }

        let old = Instant::now()
            .checked_sub(UNASKED_COLUMNS_KEPT + Duration::from_secs(1))
            .expect("the clock is past the window");
        server.unasked_columns.insert(root, (old, vec![2]));
        remember_unasked_columns(&mut server, root, vec![1, 1], Instant::now());
        let (kept_since, kept) = &server.unasked_columns[&root];
        assert!(*kept_since > old);
        assert_eq!(*kept, vec![1]);
    }

    /// The same when the ask took the block's last waiting column, which leaves
    /// nothing beside it to put it back to.
    #[tokio::test]
    async fn a_failed_ask_for_a_blocks_last_column_does_not_start_its_wait_over() {
        let (mut server, _, _) = column_server().await;
        server.connected_peers.clear();
        let root = H256::repeat_byte(0x76);
        let since = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("the clock is past a second");
        server.unasked_columns.insert(root, (since, vec![1]));

        for _ in 0..2 {
            ask_new_custodian(&mut server, &[1]).await;
            assert!(server.outbound_requests.is_empty(), "nobody is connected");
            assert_eq!(server.unasked_columns[&root], (since, vec![1]));
        }
    }

    /// Nor does an ask that a peer took and failed: the lookup it set off ends
    /// with nobody left to ask, and its columns wait on from where they were. A
    /// wait that has run out by then is over, and one the chain actor asked for
    /// again meanwhile starts anew.
    #[tokio::test]
    async fn an_ask_its_peer_failed_does_not_start_the_wait_over() {
        let ago = |seconds: u64| {
            Instant::now()
                .checked_sub(Duration::from_secs(seconds))
                .expect("the clock is past it")
        };
        for (asked_again, run_out) in [(false, false), (true, false), (false, true)] {
            let (mut server, holder, silent) = column_server().await;
            server.connected_peers.remove(&silent);
            let root = H256::repeat_byte(0x77);
            let since = ago(1);
            server.unasked_columns.insert(root, (since, vec![1]));
            ask_new_custodian(&mut server, &[1]).await;
            assert_eq!(column_requests(&server), vec![vec![(root, vec![1])]]);
            assert!(server.unasked_columns.is_empty(), "asked");
            if asked_again {
                fetch_missing_columns(&mut server, root, vec![1]).await;
            }

            // Its request failed, and it is the only peer there is.
            let pending = server.pending_column_requests.get_mut(&root).unwrap();
            pending.failed_peers.insert(holder);
            pending.asked.clear();
            if run_out {
                pending.unasked_since = Some(ago(UNASKED_COLUMNS_KEPT.as_secs()));
            }
            let mut batch = ColumnBatch::default();
            queue_unasked_columns(&mut server, root, &mut batch);
            send_column_batch(&mut server, batch).await;

            assert!(server.pending_column_requests.is_empty());
            let kept = server.unasked_columns.get(&root);
            assert_eq!(kept.is_none(), run_out, "asked again: {asked_again}");
            if let Some((kept_since, kept)) = kept {
                assert_eq!(*kept, vec![1]);
                assert_eq!(*kept_since == since, !asked_again);
            }
        }
    }

    #[tokio::test]
    async fn unasked_columns_the_chain_actor_stopped_asking_about_are_dropped() {
        let (mut server, _, _) = column_server().await;
        let old = Instant::now()
            .checked_sub(UNASKED_COLUMNS_KEPT + Duration::from_secs(1))
            .expect("the clock is past the window");
        let root = H256::repeat_byte(0x73);
        server.unasked_columns.insert(root, (old, vec![1]));

        ask_new_custodian(&mut server, &[1]).await;

        assert!(server.unasked_columns.is_empty());
        assert!(server.outbound_requests.is_empty());
    }

    #[tokio::test]
    async fn a_re_ask_that_merges_a_column_asks_for_it_at_once() {
        // It used to be left for the lookup's next retry, which a hung
        // request could hold back for its whole timeout.
        let (mut server, holder, silent) = column_server().await;
        let root = H256::repeat_byte(0x61);

        fetch_missing_columns(&mut server, root, vec![1]).await;
        let lookup = server.pending_column_requests[&root].lookup;
        fetch_missing_columns(&mut server, root, vec![1, 2]).await;

        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.lookup, lookup, "merged, not replaced");
        assert_eq!(pending.asked, HashMap::from([(1, holder), (2, silent)]));
        assert_eq!(server.outbound_requests.len(), 2, "1 is not asked twice");
    }

    #[tokio::test]
    async fn a_re_ask_replaces_a_lookup_that_stopped_asking() {
        let (mut server, _, _) = column_server().await;
        let root = H256::repeat_byte(0x62);

        fetch_missing_columns(&mut server, root, vec![1]).await;
        let pending = server
            .pending_column_requests
            .get_mut(&root)
            .expect("a lookup");
        let stale = pending.lookup;
        pending.last_asked = Instant::now()
            .checked_sub(STALE_COLUMN_LOOKUP + Duration::from_secs(1))
            .expect("the clock is past the stale window");
        fetch_missing_columns(&mut server, root, vec![1]).await;

        // A new id, so the stale lookup's requests, still open, settle nothing
        // of this one's.
        assert_ne!(server.pending_column_requests[&root].lookup, stale);
        assert_eq!(server.outbound_requests.len(), 2);
    }

    #[tokio::test]
    async fn held_roots_re_asked_together_cost_each_peer_one_request() {
        // The once-a-slot re-ask of three held blocks used to send each
        // custodian three requests at once, one past the two a peer takes.
        let (mut server, holder, silent) = column_server().await;
        let roots = [0x63, 0x64, 0x65].map(H256::repeat_byte);

        let requests = roots
            .iter()
            .map(|&root| column_fetch(root, vec![1, 2]))
            .collect();
        fetch_missing(&mut server, requests).await;

        let mut sent = column_requests(&server);
        assert_eq!(sent.len(), 2, "one request per peer: {sent:?}");
        sent.sort_by_key(|asks| asks[0].1.clone());
        for (asks, column) in sent.iter().zip([1, 2]) {
            let expected: Vec<(H256, Vec<u64>)> =
                roots.iter().map(|&root| (root, vec![column])).collect();
            assert_eq!(*asks, expected, "every block, in the order asked");
        }
        // Each block keeps a lookup of its own, as if asked on its own.
        let lookups: HashSet<u64> = roots
            .iter()
            .map(|root| {
                let pending = &server.pending_column_requests[root];
                assert_eq!(pending.asked, HashMap::from([(1, holder), (2, silent)]));
                pending.lookup
            })
            .collect();
        assert_eq!(lookups.len(), roots.len());
    }

    #[tokio::test]
    async fn a_lone_ask_goes_out_at_once_in_a_request_of_its_own() {
        // A block asked about on its own (a fresh hold) waits for nothing: two
        // such asks are two requests to each peer, as they always were.
        let (mut server, _, _) = column_server().await;

        fetch_missing_columns(&mut server, H256::repeat_byte(0x66), vec![1, 2]).await;
        assert_eq!(column_requests(&server).len(), 2);
        fetch_missing_columns(&mut server, H256::repeat_byte(0x67), vec![1, 2]).await;

        let sent = column_requests(&server);
        assert_eq!(sent.len(), 4);
        assert!(sent.iter().all(|asks| asks.len() == 1));
    }

    #[tokio::test]
    async fn one_root_twice_in_one_batch_is_one_lookup_asked_once() {
        // A held block and a held envelope can name the same root; the second
        // ask merges into the lookup the first started.
        let (mut server, holder, silent) = column_server().await;
        let root = H256::repeat_byte(0x68);

        let requests = vec![column_fetch(root, vec![1]), column_fetch(root, vec![1, 2])];
        fetch_missing(&mut server, requests).await;

        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.columns, vec![1, 2]);
        assert_eq!(pending.asked, HashMap::from([(1, holder), (2, silent)]));
        let sent = column_requests(&server);
        assert_eq!(sent.len(), 2, "one request per peer: {sent:?}");
        assert!(sent.iter().all(|asks| asks.len() == 1));
    }
}
